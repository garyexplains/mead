//! Root signature 1.0/1.1 descriptor table translation.
use super::{E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER, Guid, Object, State, host, output};
use crate::d3dcompiler::{Blob, dxbc};
use std::{mem::size_of, ptr, sync::Arc};

const SUPPORTED_ROOT_FLAGS: u32 = 0x33f;
const DENIED_GRAPHICS_STAGES: u32 = 0x3e;

pub(super) fn allowed_stages(flags: u32, visibility: u32) -> u32 {
    let declared = if visibility == 0 { 0x3f } else { 1 << (visibility - 1) };
    declared & !((flags & DENIED_GRAPHICS_STAGES) >> 1)
}

const ROOT: Guid = Guid(
    0xc54a6b66,
    0x72df,
    0x4ee8,
    [0x8b, 0xe5, 0xa9, 0x46, 0xa1, 0x42, 0x92, 0x14],
);

pub(super) fn supports(iid: &Guid) -> bool {
    [ROOT, super::descriptors::OBJECT, super::descriptors::CHILD].contains(iid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Range {
    pub kind: u32,
    pub(super) register: u32,
    pub(super) space: u32,
    pub count: u32,
    pub heap_offset: u32,
    pub(super) append_offset: bool,
    pub(super) flags: u32,
}

impl Range {
    fn serialized_heap_offset(&self) -> u32 {
        if self.append_offset { u32::MAX } else { self.heap_offset }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RootDescriptor {
    kind: u32,
    register: u32,
    space: u32,
    flags: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Table {
    pub(super) visibility: u32,
    pub ranges: Vec<Range>,
    pub constants: Option<[u32; 3]>,
    pub descriptor: Option<RootDescriptor>,
}

impl Table {
    pub(super) fn root_buffer_kind(&self) -> Option<u32> {
        self.descriptor.map(|descriptor| match descriptor.kind {
            2 => 2, // CBV
            3 => 0, // SRV
            4 => 1, // UAV
            _ => unreachable!(),
        })
    }

    pub(super) fn heap_kind(&self) -> usize {
        usize::from(self.ranges[0].kind == 3)
    }

    pub(super) fn shader_stages(&self) -> u32 {
        match self.visibility {
            0 => 0x3f, // Graphics and compute stages available in Vulkan 1.0.
            1..=5 => 1 << (self.visibility - 1),
            _ => unreachable!(),
        }
    }
}

pub(super) struct Root {
    // Vulkan layouts must be released before the final device COM reference.
    pub native: host::layout::Layout,
    pub tables: Vec<Table>,
    pub(super) flags: u32,
    pub(super) device: Arc<Object>,
}

impl Root {
    pub(super) fn descriptor_binding(
        &self,
        kind: u32,
        space: u32,
        register: u32,
        stages: u32,
    ) -> Option<(usize, (u32, u32))> {
        for (index, table) in self.tables.iter().enumerate() {
            if allowed_stages(self.flags, table.visibility) & stages != stages {
                continue;
            }
            if let Some(binding) = table.ranges.iter().position(|range| {
                range.kind == kind
                    && range.space == space
                    && range.register == register
                    && range.count == 1
            }) {
                return Some((index, (self.native.set_number(index)?, binding as u32)));
            }
        }
        None
    }

    pub(super) fn constant_offset(&self, space: u32, register: u32) -> Option<(usize, u32)> {
        let mut offset = 0;
        for (index, table) in self.tables.iter().enumerate() {
            if let Some([bound_register, bound_space, count]) = table.constants {
                if bound_space == space && bound_register == register && allowed_stages(self.flags, table.visibility) & 0x20 != 0 {
                    return Some((index, offset));
                }
                offset += count * 4;
            }
        }
        None
    }
}

fn read_word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn at(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(length)?)
}

fn root_chunk(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.get(..4)? != b"DXBC" || read_word(bytes, 24)? as usize != bytes.len() {
        return None;
    }
    let count = read_word(bytes, 28)? as usize;
    let directory = at(bytes, 32, count.checked_mul(4)?)?;
    for entry in directory.chunks_exact(4) {
        let offset = read_word(entry, 0)? as usize;
        let length = read_word(bytes, offset.checked_add(4)?)? as usize;
        if at(bytes, offset, 4)? == b"RTS0" {
            return at(bytes, offset.checked_add(8)?, length);
        }
    }
    None
}

// Win64 D3D12_STATIC_SAMPLER_DESC consists of thirteen DWORDs, including
// the raw IEEE-754 bits for its floating-point fields.
pub(super) type StaticSampler = [u32; 13];
const MAX_STATIC_SAMPLERS: usize = 2032;

fn parse(chunk: &[u8]) -> Result<(Vec<Table>, Vec<StaticSampler>), i32> {
    let w = |offset| read_word(chunk, offset).ok_or(E_INVALIDARG);
    let version = w(0)?;
    let range_stride = match version {
        1 => 20,
        2 => 24,
        _ => return Err(E_NOTIMPL),
    };
    let count = w(4)? as usize;
    let offset = w(8)? as usize;
    if count > 64 {
        return Err(E_INVALIDARG);
    }
    if w(20)? & !SUPPORTED_ROOT_FLAGS != 0 {
        return Err(E_NOTIMPL);
    }
    let sampler_count = w(12)? as usize;
    if sampler_count > MAX_STATIC_SAMPLERS {
        return Err(E_INVALIDARG);
    }
    let samplers = if sampler_count == 0 {
        Vec::new()
    } else {
        let stride = size_of::<StaticSampler>();
        at(chunk, w(16)? as usize, sampler_count * stride)
            .ok_or(E_INVALIDARG)?
            .chunks_exact(stride)
            .map(|bytes| std::array::from_fn(|index| read_word(bytes, index * 4).unwrap()))
            .collect()
    };
    let parameters = at(chunk, offset, count * 12).ok_or(E_INVALIDARG)?;
    let mut tables = Vec::with_capacity(count);
    for param in parameters.chunks_exact(12) {
        let word = |offset| read_word(param, offset).unwrap();
        let visibility = word(4);
        if visibility > 5 {
            return Err(E_NOTIMPL);
        }
        let data_offset = word(8) as usize;
        match word(0) {
            0 => {}
            1 => {
                tables.push(constants_parameter(
                    visibility,
                    [w(data_offset)?, w(data_offset + 4)?, w(data_offset + 8)?],
                )?);
                continue;
            }
            kind @ 2..=4 => {
                let register = w(data_offset)?;
                let space = w(data_offset + 4)?;
                let flags = if version == 2 { w(data_offset + 8)? } else { 0 };
                tables.push(descriptor_parameter(kind, visibility, register, space, flags)?);
                continue;
            }
            _ => return Err(E_NOTIMPL),
        }
        let table = word(8) as usize;
        let count = w(table)? as usize;
        let ranges = w(table + 4)? as usize;
        if count == 0 || count > 2048 {
            return Err(E_INVALIDARG);
        }
        let ranges = at(chunk, ranges, count * range_stride).ok_or(E_INVALIDARG)?;
        let mut converted = Vec::new();
        let mut next = 0;
        for range in ranges.chunks_exact(range_stride) {
            let word = |offset| read_word(range, offset).unwrap();
            if word(0) > 3 {
                return Err(E_NOTIMPL);
            }
            let flags = if version == 2 { word(16) } else { 0 };
            append_range(
                &mut converted,
                &mut next,
                word(0),
                word(4),
                word(8),
                word(12),
                word(range_stride - 4),
                flags,
            )?;
        }
        tables.push(Table {
            visibility,
            ranges: converted,
            constants: None,
            descriptor: None,
        });
    }
    validate_registers(&tables, &samplers)?;
    Ok((tables, samplers))
}

fn constants_parameter(visibility: u32, constants: [u32; 3]) -> Result<Table, i32> {
    if constants[0] == u32::MAX || !(1..=64).contains(&constants[2]) {
        return Err(E_INVALIDARG);
    }
    Ok(Table {
        visibility,
        ranges: Vec::new(),
        constants: Some(constants),
        descriptor: None,
    })
}

pub(super) fn descriptor_parameter(kind: u32, visibility: u32, register: u32, space: u32, flags: u32) -> Result<Table, i32> {
    if register == u32::MAX || flags & !0xe != 0 || flags.count_ones() > 1 {
        return Err(E_INVALIDARG);
    }
    Ok(Table {
        visibility,
        ranges: Vec::new(),
        constants: None,
        descriptor: Some(RootDescriptor { kind, register, space, flags }),
    })
}

fn validate_registers(tables: &[Table], samplers: &[StaticSampler]) -> Result<(), i32> {
    let mut registers = std::collections::BTreeMap::<(u32, u32, u32), Vec<(u32, u32)>>::new();
    let cost: u32 = tables.iter().map(|table| {
        if let Some([_, _, count]) = table.constants { count }
        else if table.descriptor.is_some() { 2 }
        else { 1 }
    }).sum();
    if cost > 64 {
        return Err(E_INVALIDARG);
    }
    for table in tables {
        let stages = table.shader_stages();
        if let Some([register, space, _]) = table.constants {
            for bit in (0..6).filter(|&bit| stages & (1 << bit) != 0) {
                registers
                    .entry((2, space, bit))
                    .or_default()
                    .push((register, register + 1));
            }
        }
        if let Some(RootDescriptor { kind, register, space, .. }) = table.descriptor {
            let range_kind = match kind { 2 => 2, 3 => 0, 4 => 1, _ => unreachable!() };
            for bit in (0..6).filter(|&bit| stages & (1 << bit) != 0) {
                registers.entry((range_kind, space, bit)).or_default().push((register, register + 1));
            }
        }
        for range in &table.ranges {
            for bit in (0..6).filter(|&bit| stages & (1 << bit) != 0) {
                registers
                    .entry((range.kind, range.space, bit))
                    .or_default()
                    .push((range.register, range.register + range.count));
            }
        }
    }
    for sampler in samplers {
        let (register, space, visibility) = (sampler[10], sampler[11], sampler[12]);
        if register == u32::MAX || visibility > 5 {
            return Err(E_INVALIDARG);
        }
        let stages = if visibility == 0 { 0x3f } else { 1 << (visibility - 1) };
        for bit in (0..6).filter(|&bit| stages & (1 << bit) != 0) {
            registers.entry((3, space, bit)).or_default().push((register, register + 1));
        }
    }
    for ranges in registers.values_mut() {
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(E_INVALIDARG);
        }
    }
    Ok(())
}

fn append_range(
    ranges: &mut Vec<Range>,
    next: &mut u32,
    kind: u32,
    count: u32,
    register: u32,
    space: u32,
    offset: u32,
    flags: u32,
) -> Result<(), i32> {
    const DESCRIPTORS_VOLATILE: u32 = 1;
    const DATA_FLAGS: u32 = 0xe;
    const DATA_STATIC: u32 = 8;
    const KEEP_BOUNDS: u32 = 0x1_0000;
    if flags & !(DESCRIPTORS_VOLATILE | DATA_FLAGS | KEEP_BOUNDS) != 0
        || (flags & DATA_FLAGS).count_ones() > 1
        || kind == 3 && flags & !DESCRIPTORS_VOLATILE != 0
        || flags & DESCRIPTORS_VOLATILE != 0 && flags & (DATA_STATIC | KEEP_BOUNDS) != 0
    {
        return Err(E_INVALIDARG);
    }
    if count == u32::MAX
        || ranges
            .first()
            .is_some_and(|range| (range.kind == 3) != (kind == 3))
    {
        return Err(E_NOTIMPL);
    }
    let heap_offset = if offset == u32::MAX { *next } else { offset };
    *next = heap_offset
        .checked_add(count)
        .filter(|&end| end <= if kind == 3 { 2048 } else { 1_000_000 })
        .ok_or(E_INVALIDARG)?;
    if count == 0 || register.checked_add(count).is_none() {
        return Err(E_INVALIDARG);
    }
    ranges.push(Range {
        kind,
        register,
        space,
        count,
        heap_offset,
        append_offset: offset == u32::MAX,
        flags,
    });
    Ok(())
}

#[repr(C)]
pub(crate) struct RootDesc {
    count: u32,
    parameters: *const Parameter,
    sampler_count: u32,
    samplers: *const StaticSampler,
    flags: u32,
}

#[repr(C)]
struct Parameter {
    kind: u32,
    payload: ParameterValue,
    visibility: u32,
}

#[repr(C)]
union ParameterValue {
    table: ParameterTable,
    constants: [u32; 3],
    descriptor: [u32; 2],
    descriptor1: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ParameterTable {
    count: u32,
    ranges: *const [u32; 5],
}

#[repr(C)]
pub(crate) struct VersionedRootDesc {
    version: u32,
    // The 1.0 and 1.1 descriptions have the same Win64 header and
    // parameter layout. Descriptor range elements differ in stride.
    desc: RootDesc,
}

unsafe fn read_parameters(desc: &RootDesc, version: u32) -> Result<Vec<Table>, i32> {
    if desc.count > 64 || desc.count != 0 && desc.parameters.is_null() {
        return Err(E_INVALIDARG);
    }
    if desc.flags & !SUPPORTED_ROOT_FLAGS != 0 {
        return Err(E_NOTIMPL);
    }
    let mut tables = Vec::with_capacity(desc.count as usize);
    for i in 0..desc.count as usize {
        let parameter = unsafe { &*desc.parameters.add(i) };
        super::trace!(format_args!(
            "D3D12 root parameter {i}: kind={}, visibility={}",
            parameter.kind, parameter.visibility
        ));
        if parameter.visibility > 5 {
            return Err(E_NOTIMPL);
        }
        match parameter.kind {
            0 => {}
            1 => {
                tables.push(constants_parameter(parameter.visibility, unsafe {
                    parameter.payload.constants
                })?);
                continue;
            }
            kind @ 2..=4 => {
                let [register, space, flags] = unsafe {
                    if version == 2 {
                        parameter.payload.descriptor1
                    } else {
                        let [register, space] = parameter.payload.descriptor;
                        [register, space, 0]
                    }
                };
                tables.push(descriptor_parameter(kind, parameter.visibility, register, space, flags)?);
                continue;
            }
            _ => return Err(E_NOTIMPL),
        }
        let ParameterTable { count, ranges } = unsafe { parameter.payload.table };
        if count == 0 || count > 2048 || ranges.is_null() {
            return Err(E_INVALIDARG);
        }
        let mut converted = Vec::new();
        let mut next = 0;
        let ranges = unsafe {
            std::slice::from_raw_parts(ranges.cast::<u32>(), count as usize * (4 + version as usize))
        };
        for range in ranges.chunks_exact(4 + version as usize) {
            let [kind, count, register, space] = [range[0], range[1], range[2], range[3]];
            let offset = range[range.len() - 1];
            let flags = if version == 2 { range[4] } else { 0 };
            super::trace!(format_args!(
                "D3D12 range: kind={kind}, count={count}, register={register}, space={space}, offset={offset}"
            ));
            if kind > 3 {
                return Err(E_NOTIMPL);
            }
            append_range(
                &mut converted,
                &mut next,
                kind,
                count,
                register,
                space,
                offset,
                flags,
            )?;
        }
        tables.push(Table {
            visibility: parameter.visibility,
            ranges: converted,
            constants: None,
            descriptor: None,
        });
    }
    Ok(tables)
}

pub(super) fn serialize(tables: &[Table], flags: u32) -> Vec<u8> {
    serialize_version(tables, &[], flags, 1)
}

fn serialize_version(tables: &[Table], samplers: &[StaticSampler], flags: u32, version: u32) -> Vec<u8> {
    let mut words = vec![version, tables.len() as u32, 24, samplers.len() as u32, 0, flags];
    words.resize(6 + tables.len() * 3, 0);
    for (index, table) in tables.iter().enumerate() {
        words[6 + index * 3 + 1] = table.visibility;
        words[6 + index * 3 + 2] = (words.len() * 4) as u32;
        if let Some(constants) = table.constants {
            words[6 + index * 3] = 1;
            words.extend(constants);
            continue;
        }
        if let Some(RootDescriptor { kind, register, space, flags }) = table.descriptor {
            words[6 + index * 3] = kind;
            words.extend([register, space]);
            if version == 2 {
                words.push(flags);
            }
            continue;
        }
        let ranges_offset = ((words.len() + 2) * 4) as u32;
        words.extend([table.ranges.len() as u32, ranges_offset]);
        for range in &table.ranges {
            words.extend([
                range.kind,
                range.count,
                range.register,
                range.space,
            ]);
            if version == 2 {
                words.push(range.flags);
            }
            words.push(range.serialized_heap_offset());
        }
    }
    if !samplers.is_empty() {
        words[4] = (words.len() * 4) as u32;
        words.extend(samplers.iter().flatten().copied());
    }
    let bytes: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    dxbc::container([(b"RTS0", bytes)])
}

pub(crate) unsafe extern "win64" fn D3D12SerializeRootSignature(
    desc: *const RootDesc,
    version: u32,
    blob: *mut *mut Blob,
    errors: *mut *mut Blob,
) -> i32 {
    unsafe { serialize_output(desc, version, false, blob, errors) }
}

pub(crate) unsafe extern "win64" fn D3D12SerializeVersionedRootSignature(
    desc: *const VersionedRootDesc,
    blob: *mut *mut Blob,
    errors: *mut *mut Blob,
) -> i32 {
    let (desc, version) = unsafe { desc.as_ref() }.map_or((ptr::null(), 0), |desc| {
        (ptr::from_ref(&desc.desc), desc.version)
    });
    unsafe { serialize_output(desc, version, true, blob, errors) }
}

unsafe fn serialize_output(
    desc: *const RootDesc, version: u32, versioned: bool,
    blob: *mut *mut Blob, errors: *mut *mut Blob,
) -> i32 {
    if !errors.is_null() {
        unsafe { errors.write(ptr::null_mut()) };
    }
    if blob.is_null() {
        return E_POINTER;
    }
    unsafe { blob.write(ptr::null_mut()) };
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let desc = unsafe { &*desc };
    let result = (|| {
        if version != 1 && !(versioned && version == 2) {
            return Err(E_NOTIMPL);
        }
        let count = desc.sampler_count as usize;
        if count > MAX_STATIC_SAMPLERS || count != 0 && desc.samplers.is_null() {
            return Err(E_INVALIDARG);
        }
        let samplers = if count == 0 { &[][..] } else {
            unsafe { std::slice::from_raw_parts(desc.samplers, count) }
        };
        let tables = unsafe { read_parameters(desc, version)? };
        validate_registers(&tables, samplers)?;
        Ok((tables, samplers))
    })();
    match result {
        Ok((tables, samplers)) => {
            let bytes = if version == 1 && samplers.is_empty() { serialize(&tables, desc.flags) }
                else { serialize_version(&tables, samplers, desc.flags, version) };
            unsafe { blob.write(Blob::from_bytes(bytes)) };
            0
        }
        Err(error) => {
            if !errors.is_null() {
                unsafe {
                    errors.write(Blob::from_bytes(
                        b"Mead supports root signature 1.0 and 1.1 descriptor tables, root constants, root descriptors, and static samplers.\n\0"
                            .to_vec(),
                    ))
                };
            }
            error
        }
    }
}

const DESERIALIZER: Guid = Guid(
    0x34ab647b, 0x3cc8, 0x46ac, [0x84, 0x1b, 0xc0, 0x96, 0x56, 0x45, 0xc0, 0x46],
);
const VERSIONED_DESERIALIZER: Guid = Guid(
    0x7f91ce67, 0x090c, 0x4bb7, [0xb7, 0x8e, 0xed, 0x8f, 0xf2, 0xe3, 0x1d, 0xa0],
);

struct OwnedDescription {
    value: VersionedRootDesc,
    _parameters: Box<[Parameter]>,
    _ranges: Vec<Box<[u32]>>,
    _samplers: Arc<[StaticSampler]>,
}

impl OwnedDescription {
    fn new(tables: &[Table], samplers: Arc<[StaticSampler]>, flags: u32, original: u32, version: u32) -> Self {
        let mut ranges = Vec::new();
        let parameters: Box<[_]> = tables.iter().map(|table| {
            let (kind, payload) = if let Some(constants) = table.constants {
                (1, ParameterValue { constants })
            } else if let Some(RootDescriptor { kind, register, space, flags }) = table.descriptor {
                let payload = if version == 2 {
                    let flags = if original == 1 { 2 } else { flags }; // DATA_VOLATILE
                    ParameterValue { descriptor1: [register, space, flags] }
                } else {
                    ParameterValue { descriptor: [register, space] }
                };
                (kind, payload)
            } else {
                let mut words = Vec::with_capacity(table.ranges.len() * (4 + version as usize));
                for range in &table.ranges {
                    words.extend([range.kind, range.count, range.register, range.space]);
                    if version == 2 {
                        let flags = if original == 2 {
                            range.flags
                        } else if range.kind == 3 {
                            1 // DESCRIPTORS_VOLATILE
                        } else {
                            3 // DESCRIPTORS_VOLATILE | DATA_VOLATILE
                        };
                        words.push(flags);
                    }
                    words.push(range.serialized_heap_offset());
                }
                ranges.push(words.into_boxed_slice());
                let table = ParameterTable {
                    count: table.ranges.len() as u32,
                    ranges: ranges.last().unwrap().as_ptr().cast(),
                };
                (0, ParameterValue { table })
            };
            Parameter { kind, payload, visibility: table.visibility }
        }).collect();
        let value = VersionedRootDesc {
            version,
            desc: RootDesc {
                count: parameters.len() as u32,
                parameters: if parameters.is_empty() { ptr::null() } else { parameters.as_ptr() },
                sampler_count: samplers.len() as u32,
                samplers: if samplers.is_empty() { ptr::null() } else { samplers.as_ptr() },
                flags,
            },
        };
        Self { value, _parameters: parameters, _ranges: ranges, _samplers: samplers }
    }
}

#[repr(C)]
struct Deserializer {
    table: *const (),
    refs: std::sync::atomic::AtomicU32,
    iid: Guid,
    original: usize,
    descriptions: [OwnedDescription; 2],
}

unsafe extern "win64" fn deserializer_query(this: &Deserializer, iid: *const Guid, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { iid.read_unaligned() };
    if iid != this.iid && iid != super::UNKNOWN {
        return E_NOINTERFACE;
    }
    deserializer_add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn deserializer_add_ref(this: &Deserializer) -> u32 {
    this.refs.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

unsafe extern "win64" fn deserializer_release(this: *mut Deserializer) -> u32 {
    let remaining = unsafe { (*this).refs.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) } - 1;
    if remaining == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    remaining
}

extern "win64" fn unconverted_description(this: &Deserializer) -> *const VersionedRootDesc {
    &this.descriptions[this.original].value
}

extern "win64" fn legacy_description(this: &Deserializer) -> *const RootDesc {
    &this.descriptions[0].value.desc
}

unsafe extern "win64" fn description_at_version(
    this: &Deserializer, version: u32, out: *mut *const VersionedRootDesc,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(ptr::null()) };
    if !matches!(version, 1 | 2) {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(&this.descriptions[version as usize - 1].value) };
    0
}

struct DeserializerTable<const N: usize>([*const (); N]);
// The static COM vtables only contain immutable function pointers.
unsafe impl<const N: usize> Sync for DeserializerTable<N> {}

static LEGACY_DESERIALIZER_TABLE: DeserializerTable<4> = DeserializerTable([
    deserializer_query as _, deserializer_add_ref as _, deserializer_release as _, legacy_description as _,
]);
static VERSIONED_DESERIALIZER_TABLE: DeserializerTable<5> = DeserializerTable([
    deserializer_query as _, deserializer_add_ref as _, deserializer_release as _,
    description_at_version as _, unconverted_description as _,
]);

unsafe fn create_deserializer(
    bytes: *const u8, size: usize, iid: *const Guid, out: *mut usize, versioned: bool,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if bytes.is_null() || size < 32 || size > isize::MAX as usize || iid.is_null() {
        return E_INVALIDARG;
    }
    let requested = unsafe { iid.read_unaligned() };
    let supported = if versioned { VERSIONED_DESERIALIZER } else { DESERIALIZER };
    if requested != supported && requested != super::UNKNOWN {
        return E_NOINTERFACE;
    }
    let Some(chunk) = root_chunk(unsafe { std::slice::from_raw_parts(bytes, size) }) else {
        return E_INVALIDARG;
    };
    let (tables, samplers) = match parse(chunk) {
        Ok(signature) => signature,
        Err(error) => return error,
    };
    let samplers: Arc<[StaticSampler]> = samplers.into();
    let original = read_word(chunk, 0).unwrap();
    let flags = read_word(chunk, 20).unwrap();
    let object = Box::new(Deserializer {
        table: if versioned { VERSIONED_DESERIALIZER_TABLE.0.as_ptr().cast() }
            else { LEGACY_DESERIALIZER_TABLE.0.as_ptr().cast() },
        refs: std::sync::atomic::AtomicU32::new(1),
        iid: supported,
        original: original as usize - 1,
        descriptions: [1, 2].map(|version| OwnedDescription::new(&tables, samplers.clone(), flags, original, version)),
    });
    unsafe { out.write_unaligned(Box::into_raw(object) as usize) };
    0
}

pub(crate) unsafe extern "win64" fn D3D12CreateRootSignatureDeserializer(
    bytes: *const u8, size: usize, iid: *const Guid, out: *mut usize,
) -> i32 {
    unsafe { create_deserializer(bytes, size, iid, out, false) }
}

pub(crate) unsafe extern "win64" fn D3D12CreateVersionedRootSignatureDeserializer(
    bytes: *const u8, size: usize, iid: *const Guid, out: *mut usize,
) -> i32 {
    unsafe { create_deserializer(bytes, size, iid, out, true) }
}

pub(super) unsafe extern "win64" fn create(
    this: *const Object,
    node: u32,
    bytes: *const u8,
    size: usize,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if node > 1 || bytes.is_null() || size < 32 || size > isize::MAX as usize || iid.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { &*iid };
    if *iid != super::UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    let Some(chunk) = root_chunk(unsafe { std::slice::from_raw_parts(bytes, size) }) else {
        return E_INVALIDARG;
    };
    super::trace!(format_args!("D3D12 CreateRootSignature({size})"));
    let (mut tables, samplers) = match parse(chunk) {
        Ok(signature) => signature,
        Err(error) => {
            super::trace!(format_args!(
                "D3D12 root signature parse failed: {error:#x}"
            ));
            return error;
        }
    };
    for table in &mut tables {
        if let Some(descriptor) = table.descriptor {
            table.ranges.push(Range {
                kind: table.root_buffer_kind().unwrap(), register: descriptor.register, space: descriptor.space, count: 1,
                heap_offset: 0, append_offset: false, flags: 0,
            });
        }
    }
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let flags = read_word(chunk, 20).unwrap();
    let Some(native) = host::layout::Layout::new(&device.native, &tables, &samplers, flags) else {
        super::trace!(format_args!("D3D12 Vulkan pipeline layout creation failed"));
        return E_NOTIMPL;
    };
    let device = unsafe {
        Arc::increment_strong_count(this);
        Arc::from_raw(this)
    };
    unsafe {
        out.write(Object::new_ptr(State::RootSignature(Root {
            native,
            tables,
            flags,
            device,
        })))
    };
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::RootSignature(root) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    unsafe { super::query(Arc::as_ptr(&root.device), iid, out) }
}

const _: () = assert!(size_of::<Parameter>() == 32 && size_of::<RootDesc>() == 40);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d3d12::{D3D12CreateDevice, DEVICE, UNKNOWN, command, descriptors, release};

    #[test]
    fn static_sampler_layout_binds_on_vulkan_without_a_guest_heap() {
        unsafe {
            let mut device = ptr::null();
            let status = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(status, 0);
            let sampler: StaticSampler = [
                0x15, 1, 2, 4, 0, 1, 8, 1, 0, 16f32.to_bits(), 0, 0, 5,
            ];
            let data = serialize_version(&[], &[sampler], 0, 2);
            let mut root = ptr::null();
            assert_eq!(create(device, 0, data.as_ptr(), data.len(), &ROOT, &mut root), 0);
            let mut allocator = ptr::null();
            let mut commands = ptr::null();
            assert_eq!(command::create_allocator(device, 0, &UNKNOWN, &mut allocator), 0);
            assert_eq!(command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut commands), 0);
            command::graphics_root(commands, root);
            command::graphics_root(commands, ptr::null());
            release(root);
            assert_eq!(command::close(commands), 0);
            assert!(command::submit(&*device, &*commands));
            for object in [commands, allocator, device] {
                release(object);
            }
        }
    }

    #[test]
    fn static_sampler_round_trips_and_conflicting_bindings_are_rejected() {
        let sampler: StaticSampler = [
            0x15, 1, 2, 3, 0.5f32.to_bits(), 1, 8, 0, 0, 16f32.to_bits(), 5, 2, 5,
        ];
        let desc = VersionedRootDesc {
            version: 2,
            desc: RootDesc { count: 0, parameters: ptr::null(), sampler_count: 1, samplers: &sampler, flags: 0 },
        };
        let mut blob = ptr::null_mut();
        let mut object = 0;
        unsafe {
            assert_eq!(D3D12SerializeVersionedRootSignature(&desc, &mut blob, ptr::null_mut()), 0);
            let (data, length) = (crate::d3dcompiler::buffer(blob), crate::d3dcompiler::size(blob));
            let chunk = root_chunk(std::slice::from_raw_parts(data, length)).unwrap();
            assert_eq!(read_word(chunk, 12), Some(1));
            assert_eq!(read_word(chunk, 16), Some(24));
            assert_eq!(D3D12CreateVersionedRootSignatureDeserializer(data, length, &VERSIONED_DESERIALIZER, &mut object), 0);
            crate::d3dcompiler::release(blob);
            let object = object as *mut Deserializer;
            let mut converted = ptr::null();
            assert_eq!(description_at_version(&*object, 1, &mut converted), 0);
            assert_eq!((*converted).desc.sampler_count, 1);
            assert_eq!((*converted).desc.samplers.read(), sampler);
            assert_eq!(deserializer_release(object), 0);
        }

        let ranges = [[3u32, 1, 5, 2, 0, 0]];
        let parameter = Parameter {
            kind: 0,
            payload: ParameterValue { table: ParameterTable { count: 1, ranges: ranges.as_ptr().cast() } },
            visibility: 5,
        };
        let desc = VersionedRootDesc { desc: RootDesc { count: 1, parameters: &parameter, ..desc.desc }, ..desc };
        assert_eq!(unsafe { D3D12SerializeVersionedRootSignature(&desc, &mut blob, ptr::null_mut()) }, E_INVALIDARG);
        assert!(blob.is_null());
    }

    #[test]
    fn versioned_root_descriptors_round_trip_and_convert() {
        let parameters = [2, 3, 4].map(|kind| Parameter {
            kind,
            payload: ParameterValue { descriptor1: [7, 2, 4] },
            visibility: 0,
        });
        let desc = VersionedRootDesc {
            version: 2,
            desc: RootDesc { count: 3, parameters: parameters.as_ptr(), sampler_count: 0, samplers: ptr::null(), flags: 0 },
        };
        let mut blob = ptr::null_mut();
        let mut object = 0;
        unsafe {
            assert_eq!(D3D12SerializeVersionedRootSignature(&desc, &mut blob, ptr::null_mut()), 0);
            let (data, length) = (crate::d3dcompiler::buffer(blob), crate::d3dcompiler::size(blob));
            assert_eq!(D3D12CreateVersionedRootSignatureDeserializer(data, length, &VERSIONED_DESERIALIZER, &mut object), 0);
            crate::d3dcompiler::release(blob);
            let object = object as *mut Deserializer;
            let original = &*unconverted_description(&*object);
            assert_eq!(original.version, 2);
            let mut converted = ptr::null();
            assert_eq!(description_at_version(&*object, 1, &mut converted), 0);
            for index in 0..3 {
                let original = &*original.desc.parameters.add(index);
                let converted = &*(*converted).desc.parameters.add(index);
                assert_eq!(original.kind, 2 + index as u32);
                assert_eq!(converted.kind, original.kind);
                assert_eq!(original.payload.descriptor1, [7, 2, 4]);
                assert_eq!(converted.payload.descriptor, [7, 2]);
            }
            assert_eq!(deserializer_release(object), 0);
        }
    }

    #[test]
    fn root_signature_deserializers_own_and_convert_com_descriptions() {
        let tables = [Table {
            visibility: 5,
            constants: None,
            descriptor: None,
            ranges: vec![Range {
                kind: 0, register: 7, space: 1, count: 2, heap_offset: 0, append_offset: true, flags: 0,
            }],
        }];
        let data = serialize(&tables, 1);
        let mut legacy = 0;
        let mut versioned = 0;
        unsafe {
            assert_eq!(D3D12CreateRootSignatureDeserializer(
                data.as_ptr(), data.len(), &DESERIALIZER, &mut legacy,
            ), 0);
            assert_eq!(D3D12CreateVersionedRootSignatureDeserializer(
                data.as_ptr(), data.len(), &VERSIONED_DESERIALIZER, &mut versioned,
            ), 0);
            drop(data);
            let legacy = legacy as *mut Deserializer;
            let versioned = versioned as *mut Deserializer;
            let legacy_slot = (*legacy).table.cast::<[*const (); 4]>();
            let legacy_get: extern "win64" fn(&Deserializer) -> *const RootDesc =
                std::mem::transmute((*legacy_slot)[3]);
            let desc = &*legacy_get(&*legacy);
            assert_eq!(desc.flags, 1);
            let table = (*desc.parameters).payload.table;
            assert_eq!(table.ranges.read(), [0, 2, 7, 1, u32::MAX]);
            let slot = (*versioned).table.cast::<[*const (); 5]>();
            let get: unsafe extern "win64" fn(&Deserializer, u32, *mut *const VersionedRootDesc) -> i32 =
                std::mem::transmute((*slot)[3]);
            let original: extern "win64" fn(&Deserializer) -> *const VersionedRootDesc =
                std::mem::transmute((*slot)[4]);
            assert_eq!((*original(&*versioned)).version, 1);
            let mut converted = ptr::null();
            assert_eq!(get(&*versioned, 2, &mut converted), 0);
            let converted = &*converted;
            assert_eq!(converted.version, 2);
            let range = (*converted.desc.parameters).payload.table.ranges.cast::<[u32; 6]>();
            assert_eq!(range.read(), [0, 2, 7, 1, 3, u32::MAX]);
            assert_eq!(deserializer_release(legacy), 0);
            assert_eq!(deserializer_release(versioned), 0);
        }
    }

    #[test]
    fn versioned_serializer_preserves_v11_descriptor_range_layout() {
        let ranges = [
            [0u32, 1, 2, 0, 3, 3],
            [0u32, 2, 4, 0, 0x1_0008, u32::MAX],
        ];
        let parameter = Parameter {
            kind: 0,
            payload: ParameterValue { table: ParameterTable { count: 2, ranges: ranges.as_ptr().cast() } },
            visibility: 5,
        };
        let desc = VersionedRootDesc {
            version: 2,
            desc: RootDesc { count: 1, parameters: &parameter, sampler_count: 0, samplers: ptr::null(), flags: 3 },
        };
        assert_eq!(std::mem::offset_of!(VersionedRootDesc, desc), 8);
        assert_eq!(size_of::<VersionedRootDesc>(), 48);
        let mut blob = ptr::null_mut();
        let mut errors = ptr::null_mut();
        unsafe {
            assert_eq!(D3D12SerializeVersionedRootSignature(&desc, &mut blob, &mut errors), 0);
            assert!(errors.is_null());
            let bytes = std::slice::from_raw_parts(crate::d3dcompiler::buffer(blob), crate::d3dcompiler::size(blob));
            let chunk = root_chunk(bytes).unwrap();
            assert_eq!(read_word(chunk, 0), Some(2));
            assert_eq!(read_word(chunk, 20), Some(3));
            let (tables, _) = parse(chunk).unwrap();
            assert_eq!(tables[0].visibility, 5);
            assert_eq!(tables[0].ranges.iter().map(|range| range.heap_offset).collect::<Vec<_>>(), [3, 4]);
            assert!(tables[0].ranges[1].append_offset);
            assert_eq!(tables[0].ranges.iter().map(|range| range.flags).collect::<Vec<_>>(), [3, 0x1_0008]);
            let mut device = ptr::null();
            let status = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if status == 0 || std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_some() {
                assert_eq!(status, 0);
                let mut root = ptr::null();
                assert_eq!(create(device, 0, bytes.as_ptr(), bytes.len(), &ROOT, &mut root), 0);
                release(root);
                release(device);
            }
            crate::d3dcompiler::release(blob);
        }
    }

    #[test]
    fn parses_sampler_tables_and_rejects_damaged_signatures() {
        let tables = [Table {
            visibility: 5,
            constants: None,
            descriptor: None,
            ranges: vec![Range {
                kind: 3,
                register: 4,
                space: 2,
                count: 2,
                heap_offset: 3,
                append_offset: false,
                flags: 0,
            }],
        }];
        let container = serialize(&tables, 0);
        assert_eq!(parse(root_chunk(&container).unwrap()).unwrap().0, tables);
        let chunk = root_chunk(&container).unwrap();
        assert_eq!(parse(&chunk[..chunk.len() - 1]), Err(E_INVALIDARG));
        assert!(root_chunk(&container[..container.len() - 1]).is_none());
    }

    #[test]
    fn sampler_table_binds_on_a_real_vulkan_command_buffer() {
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);

            let ranges = [[3, 1, 0, 0, u32::MAX]];
            let parameter = Parameter {
                kind: 0,
                payload: ParameterValue {
                    table: ParameterTable {
                        count: 1,
                        ranges: ranges.as_ptr(),
                    },
                },
                visibility: 5,
            };
            let desc = RootDesc {
                count: 1,
                parameters: &parameter,
                sampler_count: 0,
                samplers: ptr::null(),
                flags: 0,
            };
            let mut blob = ptr::null_mut();
            assert_eq!(
                D3D12SerializeRootSignature(&desc, 1, &mut blob, ptr::null_mut()),
                0
            );
            let mut root = ptr::null();
            let bytes = crate::d3dcompiler::buffer(blob);
            let length = crate::d3dcompiler::size(blob);
            assert_eq!(create(device, 0, bytes, length, &ROOT, &mut root), 0);
            assert_eq!(crate::d3dcompiler::release(blob), 0);

            let mut heap = ptr::null();
            // D3D12_DESCRIPTOR_HEAP_DESC with one shader-visible sampler.
            let heap_desc = [1u32, 1, 1, 0];
            assert_eq!(
                descriptors::create_heap(device, heap_desc.as_ptr().cast(), &UNKNOWN, &mut heap),
                0
            );
            let mut cpu = 0;
            let mut gpu = 0;
            descriptors::cpu_start(heap, &mut cpu);
            descriptors::gpu_start(heap, &mut gpu);
            let sampler = [0x15u32, 3, 3, 3, 0, 1, 1, 0, 0, 0, 0, 0, 8.0f32.to_bits()];
            descriptors::sampler(device, sampler.as_ptr().cast(), cpu);

            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(
                command::create_allocator(device, 0, &UNKNOWN, &mut allocator),
                0
            );
            assert_eq!(
                command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list),
                0
            );
            command::heaps(list, 1, &heap);
            command::graphics_root(list, root);
            command::graphics_table(list, 0, gpu);
            release(root);
            release(heap);
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));

            assert_eq!(command::reset(list, allocator, 0), 0);
            command::graphics_table(list, 0, gpu); // Reset cleared the selected heap and root.
            assert_eq!(command::close(list), E_INVALIDARG);
            assert!(!command::submit(&*device, &*list));
            assert_eq!(release(list), 0);
            assert_eq!(release(allocator), 0);
            assert_eq!(release(device), 0);
        }
    }
    #[test]
    fn bind_uniform_buffer_and_copy_to_readback_on_vulkan() {
        use crate::d3d12::resource;
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let buffer_desc = resource::Desc {
                dimension: 1,
                alignment: 0,
                width: 512,
                height: 1,
                depth: 1,
                mip_levels: 1,
                format: 0,
                samples: 1,
                sample_quality: 0,
                layout: 1,
                flags: 0,
            };
            let create_buffer = |kind, initial, flags| {
                let props = resource::HeapProperties {
                    kind,
                    cpu_page: 0,
                    memory_pool: 0,
                    creation_node: 1,
                    visible_nodes: 1,
                };
                let mut buffer = ptr::null();
                assert_eq!(
                    resource::committed(
                        device,
                        &props,
                        0,
                        &resource::Desc { flags, ..buffer_desc },
                        initial,
                        ptr::null(),
                        &UNKNOWN,
                        &mut buffer
                    ),
                    0
                );
                buffer
            };
            let upload = create_buffer(2, 0xac3, 0);
            let readback = create_buffer(3, 0x400, 0);
            let address = resource::address(upload);
            assert!(resource::resolve(&*device, address + 256, 256).is_some());
            assert!(resource::resolve(&*device, address + 256, 257).is_none());
            let mut mapped = ptr::null_mut();
            assert_eq!(resource::map(upload, 0, ptr::null(), &mut mapped), 0);
            mapped.cast::<u32>().write(0x12345678);
            mapped.cast::<u32>().add(64).write(0xaabbccdd);
            resource::unmap(upload, 0, ptr::null());

            let signature = serialize(
                &[Table {
                    visibility: 0,
                    constants: None,
                    descriptor: None,
                    ranges: vec![Range {
                        kind: 2,
                        register: 0,
                        space: 0,
                        count: 1,
                        heap_offset: 0,
                        append_offset: false,
                        flags: 0,
                    }],
                }],
                0,
            );
            let mut root = ptr::null();
            assert_eq!(
                create(
                    device,
                    0,
                    signature.as_ptr(),
                    signature.len(),
                    &ROOT,
                    &mut root
                ),
                0
            );
            let heap_desc = [0u32, 1, 1, 0];
            let mut heap = ptr::null();
            assert_eq!(
                descriptors::create_heap(device, heap_desc.as_ptr().cast(), &UNKNOWN, &mut heap),
                0
            );
            let mut cpu = 0;
            let mut gpu = 0;
            descriptors::cpu_start(heap, &mut cpu);
            descriptors::gpu_start(heap, &mut gpu);
            let cbv = [address + 256, 256];
            descriptors::constant_buffer(device, cbv.as_ptr().cast(), cpu);
            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(
                command::create_allocator(device, 0, &UNKNOWN, &mut allocator),
                0
            );
            assert_eq!(
                command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list),
                0
            );
            let cbv_signature = serialize(&[descriptor_parameter(2, 0, 0, 0, 0).unwrap()], 0x02);
            let mut cbv_root = ptr::null();
            assert_eq!(create(device, 0, cbv_signature.as_ptr(), cbv_signature.len(), &ROOT, &mut cbv_root), 0);
            let State::RootSignature(cbv_layout) = &(*cbv_root).state else { unreachable!() };
            assert_eq!(cbv_layout.descriptor_binding(2, 0, 0, 1), None);
            assert_eq!(cbv_layout.descriptor_binding(2, 0, 0, 0x10), Some((0, (0, 0))));
            assert_eq!(cbv_layout.descriptor_binding(2, 0, 0, 0x20), Some((0, (0, 0))));
            command::compute_root(list, cbv_root);
            command::graphics_root(list, cbv_root);
            for slot in [37, 38] {
                let bind: unsafe extern "win64" fn(*const Object, u32, u64) =
                    std::mem::transmute(super::super::command_list_vtable()[slot]);
                bind(list, 0, address + 256);
            }
            release(cbv_root);
            command::heaps(list, 1, &heap);
            command::graphics_root(list, root);
            command::graphics_table(list, 0, gpu);
            let copy: unsafe extern "win64" fn(*const Object, *const Object, *const Object) =
                std::mem::transmute(super::super::command_list_vtable()[17]);
            copy(list, readback, upload);
            assert_eq!(command::close(list), 0);

            // The recording keeps the bound resources alive through submission.
            assert_ne!(release(upload), 0);
            assert!(command::submit(&*device, &*list));
            assert_eq!(resource::map(readback, 0, ptr::null(), &mut mapped), 0);
            assert_eq!(mapped.cast::<u32>().read(), 0x12345678);
            assert_eq!(mapped.cast::<u32>().add(64).read(), 0xaabbccdd);
            assert_eq!(command::reset(list, allocator, 0), 0);
            let target = create_buffer(1, 8, 4);
            let mut cpu_heap = ptr::null();
            let cpu_desc = [0u32, 1, 0, 0];
            assert_eq!(descriptors::create_heap(device, cpu_desc.as_ptr().cast(), &UNKNOWN, &mut cpu_heap), 0);
            let mut cpu_uav = 0;
            descriptors::cpu_start(cpu_heap, &mut cpu_uav);
            let clear: unsafe extern "win64" fn(*const Object, u64, u64, *const Object, *const [u32; 4], u32, *const [i32; 4]) =
                std::mem::transmute(crate::d3d12::command_list_vtable()[49]);
            command::heaps(list, 1, &heap);
            for (first, count, value) in [(0, 128, 0), (3, 2, 0xa123_4567)] {
                let uav = [39u32, 1, first, 0, count, 0, 0, 0, 1, 0];
                for handle in [cpu, cpu_uav] {
                    descriptors::unordered_access(device, target as usize, 0, uav.as_ptr().cast(), handle);
                }
                let barrier = command::Barrier {
                    kind: 2, flags: 0,
                    value: command::BarrierValue { uav_resource: target },
                };
                command::resource_barriers(list, 1, &barrier);
                let rect = [0, -1, 1, 1];
                let (rect_count, rects) = if first == 0 { (0, ptr::null()) } else { (1, &rect as *const _) };
                clear(list, gpu, cpu_uav, target, &[value, 1, 2, 3], rect_count, rects);
            }
            let typed_uav = [41u32, 1, 6, 0, 2, 0, 0, 0, 0, 0];
            for handle in [cpu, cpu_uav] {
                descriptors::unordered_access(device, target as usize, 0, typed_uav.as_ptr().cast(), handle);
            }
            let clear_float: unsafe extern "win64" fn(*const Object, u64, u64, *const Object, *const [f32; 4], u32, *const [i32; 4]) =
                std::mem::transmute(crate::d3d12::command_list_vtable()[50]);
            clear_float(list, gpu, cpu_uav, target, &[-1.25, 0.0, 0.0, 0.0], 1, &[1, 0, 3, 1]);
            for (format, first, value) in [(42, 9, 0x8123_4567), (43, 11, (-29i32) as u32)] {
                let typed_uav = [format, 1, first, 0, 2, 0, 0, 0, 0, 0];
                for handle in [cpu, cpu_uav] {
                    descriptors::unordered_access(device, target as usize, 0, typed_uav.as_ptr().cast(), handle);
                }
                clear(list, gpu, cpu_uav, target, &[value, 0, 0, 0], 1, &[1, 0, 2, 1]);
            }
            copy(list, readback, target);
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            for (index, expected) in [(2, 0), (3, 0xa123_4567), (4, 0), (5, 0), (6, 0), (7, (-1.25f32).to_bits()), (8, 0), (9, 0), (10, 0x8123_4567), (11, 0), (12, (-29i32) as u32)] {
                assert_eq!(mapped.cast::<u32>().add(index).read(), expected);
            }
            assert_eq!(release(cpu_heap), 0);
            assert_ne!(release(target), 0);
            assert_eq!(release(list), 0);
            assert!(resource::resolve(&*device, address, 256).is_none());
            assert_eq!(release(readback), 0);
            assert_eq!(release(allocator), 0);
            assert_eq!(release(root), 0);
            assert_eq!(release(heap), 0);
            assert_eq!(release(device), 0);
        }
    }
    #[test]
    fn texture_upload_readback_and_image_descriptors_use_vulkan() {
        use crate::d3d12::{
            command::{
                Barrier, BarrierValue, PlacedFootprint, TextureLocation, TextureLocationValue,
                Transition,
            },
            resource,
        };
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let buffer_desc = resource::Desc {
                dimension: 1,
                alignment: 0,
                width: 1536,
                height: 1,
                depth: 1,
                mip_levels: 1,
                format: 0,
                samples: 1,
                sample_quality: 0,
                layout: 1,
                flags: 0,
            };
            let texture_desc = resource::Desc {
                dimension: 3,
                width: 2,
                height: 2,
                format: 28,
                mip_levels: 2,
                layout: 0,
                flags: 5,
                ..buffer_desc
            };
            let allocate = |kind, state, desc| {
                let heap = resource::HeapProperties {
                    kind,
                    cpu_page: 0,
                    memory_pool: 0,
                    creation_node: 1,
                    visible_nodes: 1,
                };
                let mut buffer = ptr::null();
                assert_eq!(
                    resource::committed(
                        device,
                        &heap,
                        0,
                        desc,
                        state,
                        ptr::null(),
                        &UNKNOWN,
                        &mut buffer
                    ),
                    0
                );
                buffer
            };
            let texture = allocate(1, 0x400, &texture_desc);
            let copied = allocate(1, 0x400, &resource::Desc { format: 29, flags: 0, ..texture_desc });
            assert_eq!(resource::address(texture), 0);
            let upload = allocate(2, 0xac3, &buffer_desc);
            let readback = allocate(3, 0x400, &buffer_desc);
            let mut mapped = ptr::null_mut();
            assert_eq!(resource::map(upload, 0, ptr::null(), &mut mapped), 0);
            for (index, pixel) in [
                (0, 0xff112233),
                (1, 0xff445566),
                (64, 0xff778899),
                (65, 0xffaabbcc),
            ] {
                mapped.cast::<u32>().add(index).write(pixel);
            }

            mapped.cast::<u32>().add(128).write(0xffdecafe);

            let signature = serialize(
                &[Table {
                    visibility: 5,
                    constants: None,
                    descriptor: None,
                    ranges: (0..2)
                        .map(|kind| Range {
                            kind,
                            count: 1,
                            register: 0,
                            space: 0,
                            heap_offset: kind,
                            append_offset: false,
                            flags: 0,
                        })
                        .collect(),
                }],
                0,
            );
            let mut root = ptr::null();
            assert_eq!(
                create(
                    device,
                    0,
                    signature.as_ptr(),
                    signature.len(),
                    &ROOT,
                    &mut root
                ),
                0
            );
            let heap_desc = [0u32, 2, 1, 0];
            let mut heap = ptr::null();
            assert_eq!(
                descriptors::create_heap(device, heap_desc.as_ptr().cast(), &UNKNOWN, &mut heap),
                0
            );
            let mut cpu = 0;
            let mut gpu = 0;
            descriptors::cpu_start(heap, &mut cpu);
            descriptors::gpu_start(heap, &mut gpu);
            let stride = u64::from(descriptors::increment(device, 0));
            // Explicit 2D view descriptors exercise D3D12 union field offsets.
            let srv = [28u32, 4, 0x1688, 0, 0, 1, 0, 0, 0, 0];
            let uav = [28u32, 4, 0, 0, 0, 0, 0, 0, 0, 0];
            descriptors::shader_resource(device, texture as usize, srv.as_ptr().cast(), cpu);
            descriptors::unordered_access(
                device,
                texture as usize,
                0,
                uav.as_ptr().cast(),
                cpu + stride,
            );
            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(
                command::create_allocator(device, 0, &UNKNOWN, &mut allocator),
                0
            );
            assert_eq!(
                command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list),
                0
            );

            let discard: unsafe extern "win64" fn(*const Object, *const Object, *const command::DiscardRegion) =
                std::mem::transmute(crate::d3d12::command_list_vtable()[51]);
            discard(list, texture, ptr::null());

            let image = TextureLocation {
                resource: texture,
                kind: 0,
                location: TextureLocationValue { mip: 0 },
            };
            let mut placement = std::mem::MaybeUninit::<PlacedFootprint>::uninit();
            let mut rows = 0;
            let mut row_size = 0;
            let mut total = 0;
            resource::copyable_footprints(
                device,
                &texture_desc,
                0,
                1,
                0,
                placement.as_mut_ptr(),
                &mut rows,
                &mut row_size,
                &mut total,
            );
            let placement = placement.assume_init();
            assert_eq!((placement.pitch, rows, row_size, total), (256, 2, 8, 264));
            let footprint = |resource| TextureLocation {
                resource,
                kind: 1,
                location: TextureLocationValue {
                    footprint: placement,
                },
            };
            let mip = |resource, mip| TextureLocation {
                resource, kind: 0, location: TextureLocationValue { mip },
            };
            let mip_footprint = |resource, offset, format| TextureLocation {
                resource,
                kind: 1,
                location: TextureLocationValue { footprint: PlacedFootprint {
                    offset, format, width: 1, height: 1, ..placement
                } },
            };
            let source_mip = mip(texture, 1);
            let copied_mip = mip(copied, 1);
            command::copy_texture(list, &source_mip, 0, 0, 0,
                &mip_footprint(upload, 512, 28), ptr::null());
            command::copy_texture(list, &image, 0, 0, 0, &footprint(upload), ptr::null());
            let transition = Barrier {
                kind: 0,
                flags: 0,
                value: BarrierValue {
                    transition: Transition {
                        resource: texture,
                        subresource: 0,
                        before: 0x400,
                        after: 0x80,
                    },
                },
            };
            command::resource_barriers(list, 1, &transition);
            command::heaps(list, 1, &heap);
            command::graphics_root(list, root);
            command::graphics_table(list, 0, gpu);
            let copy: unsafe extern "win64" fn(*const Object, *const Object, *const Object) =
                std::mem::transmute(super::super::command_list_vtable()[17]);
            copy(list, copied, texture);
            let copied_image = TextureLocation {
                resource: copied,
                kind: 0,
                location: TextureLocationValue { mip: 0 },
            };
            let region = command::Box3d { left: 0, top: 0, front: 0, right: 1, bottom: 1, back: 1 };
            command::copy_texture(list, &copied_image, 1, 1, 0, &image, &region);
            let copied_footprint = TextureLocation {
                resource: readback,
                kind: 1,
                location: TextureLocationValue { footprint: PlacedFootprint { format: 29, ..placement } },
            };
            command::copy_texture(list, &copied_footprint, 0, 0, 0, &copied_image, ptr::null());
            command::copy_texture(list, &mip_footprint(readback, 512, 29), 0, 0, 0,
                &copied_mip, ptr::null());
            command::copy_texture(list, &copied_mip, 0, 0, 0, &image, &region);
            command::copy_texture(list, &mip_footprint(readback, 1024, 29), 0, 0, 0,
                &copied_mip, ptr::null());
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            assert_eq!(resource::map(readback, 0, ptr::null(), &mut mapped), 0);
            for (index, pixel) in [
                (0, 0xff112233),
                (1, 0xff445566),
                (64, 0xff778899),
                (65, 0xff112233),
                (128, 0xffdecafe),
                (256, 0xff112233),
            ] {
                assert_eq!(mapped.cast::<u32>().add(index).read(), pixel);
            }
            assert_eq!(command::reset(list, allocator, 0), 0);
            let cpu_heap_desc = [2u32, 1, 0, 0];
            let mut targets = ptr::null();
            assert_eq!(
                descriptors::create_heap(
                    device,
                    cpu_heap_desc.as_ptr().cast(),
                    &UNKNOWN,
                    &mut targets
                ),
                0
            );
            let mut target_handle = 0;
            descriptors::cpu_start(targets, &mut target_handle);
            descriptors::render_target(device, texture as usize, ptr::null(), target_handle);
            let mut cpu_uav = ptr::null();
            let cpu_uav_desc = [0u32, 1, 0, 0];
            assert_eq!(descriptors::create_heap(device, cpu_uav_desc.as_ptr().cast(), &UNKNOWN, &mut cpu_uav), 0);
            let mut cpu_uav_handle = 0;
            descriptors::cpu_start(cpu_uav, &mut cpu_uav_handle);
            descriptors::unordered_access(device, texture as usize, 0, uav.as_ptr().cast(), cpu_uav_handle);
            command::heaps(list, 1, &heap);
            let clear: unsafe extern "win64" fn(*const Object, u64, u64, *const Object, *const [f32; 4], u32, *const [i32; 4]) =
                std::mem::transmute(crate::d3d12::command_list_vtable()[50]);
            clear(list, gpu + stride, cpu_uav_handle, texture, &[0.0, 1.0, 0.0, 1.0], 0, ptr::null());
            command::clear_render_target(list, target_handle, &[1.0, 0.0, 0.0, 1.0], 1, &[1, 0, 2, 1]);
            let clear_uint: unsafe extern "win64" fn(*const Object, u64, u64, *const Object, *const [u32; 4], u32, *const [i32; 4]) =
                std::mem::transmute(crate::d3d12::command_list_vtable()[49]);
            let barrier = command::Barrier {
                kind: 2, flags: 0,
                value: command::BarrierValue { uav_resource: texture },
            };
            command::resource_barriers(list, 1, &barrier);
            clear_uint(list, gpu + stride, cpu_uav_handle, texture, &[0x12, 0x34, 0x56, 0x78], 1, &[0, 1, 1, 2]);
            command::resource_barriers(list, 1, &barrier);
            clear(list, gpu + stride, cpu_uav_handle, texture, &[0.0, 0.0, 1.0, 1.0], 1, &[1, 1, 2, 2]);
            command::copy_texture(list, &footprint(readback), 0, 0, 0, &image, ptr::null());
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            for (index, pixel) in [(0, 0xff00ff00), (1, 0xff0000ff), (64, 0x78563412), (65, 0xffff0000)] {
                assert_eq!(mapped.cast::<u32>().add(index).read(), pixel);
            }
            assert_eq!(release(cpu_uav), 0);
            assert_eq!(release(targets), 0);

            for item in [
                list, allocator, heap, root, texture, copied, upload, readback, device,
            ] {
                assert_eq!(release(item), 0);
            }
        }
    }
    #[test]
    fn wgpu_sampler_aliases_and_structured_index_buffer_submit() {
        use crate::d3d12::resource;
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            let required = std::env::var_os("MEAD_TEST_REQUIRE_INDEXING").is_some();
            if result != 0 && !required {
                return;
            }
            assert_eq!(result, 0);
            let State::Device(state) = &(*device).state else {
                unreachable!();
            };
            if !state
                .native
                .indexing
                .is_some_and(|limits| limits.supports_wgpu_tier2())
            {
                release(device);
                assert!(!required, "Tier 2 Vulkan descriptor features unavailable");
                return;
            }
            let properties = resource::HeapProperties {
                kind: 2,
                cpu_page: 0,
                memory_pool: 0,
                creation_node: 1,
                visible_nodes: 1,
            };
            let desc = resource::Desc {
                dimension: 1,
                alignment: 0,
                width: 4,
                height: 1,
                depth: 1,
                mip_levels: 1,
                format: 0,
                samples: 1,
                sample_quality: 0,
                layout: 1,
                flags: 0,
            };
            let mut index_buffer = ptr::null();
            assert_eq!(
                resource::committed(
                    device,
                    &properties,
                    0,
                    &desc,
                    0xac3,
                    ptr::null(),
                    &UNKNOWN,
                    &mut index_buffer
                ),
                0
            );
            let mut mapping = ptr::null_mut();
            assert_eq!(resource::map(index_buffer, 0, ptr::null(), &mut mapping), 0);
            mapping.cast::<u32>().write(2047);

            let tables = [
                Table {
                    visibility: 0,
                    constants: None,
                    descriptor: None,
                    ranges: vec![Range {
                        kind: 0,
                        register: 0,
                        space: 0,
                        count: 1,
                        heap_offset: 0,
                        append_offset: false,
                        flags: 0,
                    }],
                },
                Table {
                    visibility: 0,
                    constants: None,
                    descriptor: None,
                    ranges: [0, 2048]
                        .into_iter()
                        .map(|register| Range {
                            kind: 3,
                            register,
                            space: 0,
                            count: 2048,
                            heap_offset: 0,
                            append_offset: false,
                            flags: 0,
                        })
                        .collect(),
                },
            ];
            let serialized = serialize(&tables, 1);
            assert_eq!(parse(root_chunk(&serialized).unwrap()).unwrap().0, tables);
            let mut root = ptr::null();
            assert_eq!(
                create(
                    device,
                    0,
                    serialized.as_ptr(),
                    serialized.len(),
                    &ROOT,
                    &mut root
                ),
                0
            );

            let heap = |kind, count| {
                let desc: [u32; 4] = [kind, count, 1, 0];
                let mut out = ptr::null();
                assert_eq!(
                    descriptors::create_heap(device, desc.as_ptr().cast(), &UNKNOWN, &mut out),
                    0
                );
                let mut cpu = 0;
                let mut gpu = 0;
                descriptors::cpu_start(out, &mut cpu);
                descriptors::gpu_start(out, &mut gpu);
                (out, cpu, gpu)
            };
            let (views, cpu_view, gpu_view) = heap(0, 1_000_000);
            let (samplers, cpu_sampler, gpu_sampler) = heap(1, 2048);
            let srv = [0u32, 1, 0x1688, 0, 0, 0, 1, 4, 0, 0];
            descriptors::shader_resource(
                device,
                index_buffer as usize,
                srv.as_ptr().cast(),
                cpu_view,
            );

            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(
                command::create_allocator(device, 0, &UNKNOWN, &mut allocator),
                0
            );
            assert_eq!(
                command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list),
                0
            );
            command::heaps(list, 2, [views, samplers].as_ptr());
            command::graphics_root(list, root);
            command::graphics_table(list, 0, gpu_view);
            command::graphics_table(list, 1, gpu_sampler);
            assert_eq!(command::close(list), 0);

            // wgpu can populate a new global sampler slot after recording.
            let sampler = [0x95u32, 3, 3, 3, 0, 1, 4, 0, 0, 0, 0, 0, 8.0f32.to_bits()];
            let offset = u64::from(descriptors::increment(device, 1)) * 2047;
            descriptors::sampler(device, sampler.as_ptr().cast(), cpu_sampler + offset);
            let ranges =
                descriptors::gpu_table(&*device, &*samplers, gpu_sampler, &tables[1]).unwrap();
            for range in ranges {
                assert_eq!(range.count, 2048);
                assert_eq!(range.values.len(), 1);
                assert_eq!(range.values[0].0, 2047);
            }
            assert!(command::submit(&*device, &*list));
            for object in [list, allocator, views, samplers, root, index_buffer, device] {
                assert_eq!(release(object), 0);
            }
        }
    }
}
