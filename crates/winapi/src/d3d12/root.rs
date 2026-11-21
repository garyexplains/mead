//! Root signature 1.0/1.1 descriptor table translation.
use super::{E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER, Guid, Object, State, host, output};
use crate::d3dcompiler::{Blob, dxbc};
use std::{mem::size_of, ptr, sync::Arc};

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
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Table {
    pub(super) visibility: u32,
    pub ranges: Vec<Range>,
    pub constants: Option<[u32; 3]>,
}

impl Table {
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
    pub(super) device: Arc<Object>,
}

impl Root {
    pub(super) fn descriptor_binding(
        &self,
        kind: u32,
        space: u32,
        register: u32,
    ) -> Option<(usize, (u32, u32))> {
        for (index, table) in self.tables.iter().enumerate() {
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
                if bound_space == space && bound_register == register {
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

fn parse(chunk: &[u8]) -> Result<Vec<Table>, i32> {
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
    if w(12)? != 0 || w(20)? & !1 != 0 {
        return Err(E_NOTIMPL);
    }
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
            if word(0) > 3 || version == 2 && word(16) != 0 {
                return Err(E_NOTIMPL);
            }
            append_range(
                &mut converted,
                &mut next,
                word(0),
                word(4),
                word(8),
                word(12),
                word(range_stride - 4),
            )?;
        }
        tables.push(Table {
            visibility,
            ranges: converted,
            constants: None,
        });
    }
    validate_registers(&tables)?;
    Ok(tables)
}

fn constants_parameter(visibility: u32, constants: [u32; 3]) -> Result<Table, i32> {
    if constants[0] == u32::MAX || !(1..=64).contains(&constants[2]) {
        return Err(E_INVALIDARG);
    }
    Ok(Table {
        visibility,
        ranges: Vec::new(),
        constants: Some(constants),
    })
}

fn validate_registers(tables: &[Table]) -> Result<(), i32> {
    let mut registers = std::collections::BTreeMap::<(u32, u32, u32), Vec<(u32, u32)>>::new();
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
        for range in &table.ranges {
            for bit in (0..6).filter(|&bit| stages & (1 << bit) != 0) {
                registers
                    .entry((range.kind, range.space, bit))
                    .or_default()
                    .push((range.register, range.register + range.count));
            }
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
) -> Result<(), i32> {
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
    });
    Ok(())
}

#[repr(C)]
pub(crate) struct RootDesc {
    count: u32,
    parameters: *const Parameter,
    sampler_count: u32,
    samplers: *const u8,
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
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ParameterTable {
    count: u32,
    ranges: *const [u32; 5],
}

unsafe fn read_parameters(desc: &RootDesc) -> Result<Vec<Table>, i32> {
    if desc.count > 64 || desc.count != 0 && desc.parameters.is_null() {
        return Err(E_INVALIDARG);
    }
    if desc.sampler_count != 0 || desc.flags & !1 != 0 {
        return Err(E_NOTIMPL);
    }
    let mut tables = Vec::with_capacity(desc.count as usize);
    for i in 0..desc.count as usize {
        let parameter = unsafe { &*desc.parameters.add(i) };
        super::trace(format_args!(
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
            _ => return Err(E_NOTIMPL),
        }
        let ParameterTable { count, ranges } = unsafe { parameter.payload.table };
        if count == 0 || count > 2048 || ranges.is_null() {
            return Err(E_INVALIDARG);
        }
        let mut converted = Vec::new();
        let mut next = 0;
        for &[kind, count, register, space, offset] in
            unsafe { std::slice::from_raw_parts(ranges, count as usize) }
        {
            super::trace(format_args!(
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
            )?;
        }
        tables.push(Table {
            visibility: parameter.visibility,
            ranges: converted,
            constants: None,
        });
    }
    validate_registers(&tables)?;
    Ok(tables)
}

pub(super) fn serialize(tables: &[Table], flags: u32) -> Vec<u8> {
    let mut words = vec![1, tables.len() as u32, 24, 0, 0, flags];
    words.resize(6 + tables.len() * 3, 0);
    for (index, table) in tables.iter().enumerate() {
        words[6 + index * 3 + 1] = table.visibility;
        words[6 + index * 3 + 2] = (words.len() * 4) as u32;
        if let Some(constants) = table.constants {
            words[6 + index * 3] = 1;
            words.extend(constants);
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
                range.heap_offset,
            ]);
        }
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
    let result = if version == 1 {
        unsafe { read_parameters(desc) }
    } else {
        Err(E_NOTIMPL)
    };
    match result {
        Ok(tables) => {
            unsafe { blob.write(Blob::from_bytes(serialize(&tables, desc.flags))) };
            0
        }
        Err(error) => {
            if !errors.is_null() {
                unsafe {
                    errors.write(Blob::from_bytes(
                        b"Mead supports root signature 1.0 serialization for descriptor tables and root constants.\n\0"
                            .to_vec(),
                    ))
                };
            }
            error
        }
    }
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
    super::trace(format_args!("D3D12 CreateRootSignature({size})"));
    let tables = match parse(chunk) {
        Ok(tables) => tables,
        Err(error) => {
            super::trace(format_args!(
                "D3D12 root signature parse failed: {error:#x}"
            ));
            return error;
        }
    };
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let Some(native) = host::layout::Layout::new(&device.native, &tables) else {
        super::trace(format_args!("D3D12 Vulkan pipeline layout creation failed"));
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
    fn parses_sampler_tables_and_rejects_damaged_signatures() {
        let tables = [Table {
            visibility: 5,
            constants: None,
            ranges: vec![Range {
                kind: 3,
                register: 4,
                space: 2,
                count: 2,
                heap_offset: 3,
            }],
        }];
        let container = serialize(&tables, 0);
        assert_eq!(parse(root_chunk(&container).unwrap()).unwrap(), tables);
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
            let create_buffer = |kind, initial| {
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
                        &buffer_desc,
                        initial,
                        ptr::null(),
                        &UNKNOWN,
                        &mut buffer
                    ),
                    0
                );
                buffer
            };
            let upload = create_buffer(2, 0xac3);
            let readback = create_buffer(3, 0x400);
            let address = resource::address(upload);
            assert!(resource::resolve(&*device, address + 256, 256).is_some());
            assert!(resource::resolve(&*device, address + 256, 257).is_none());
            let mut mapped = ptr::null_mut();
            assert_eq!(resource::map(upload, 0, ptr::null(), &mut mapped), 0);
            mapped.cast::<u32>().add(64).write(0xaabbccdd);
            resource::unmap(upload, 0, ptr::null());

            let signature = serialize(
                &[Table {
                    visibility: 0,
                    constants: None,
                    ranges: vec![Range {
                        kind: 2,
                        register: 0,
                        space: 0,
                        count: 1,
                        heap_offset: 0,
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
            command::heaps(list, 1, &heap);
            command::graphics_root(list, root);
            command::graphics_table(list, 0, gpu);
            command::copy_buffer(list, readback, 0, upload, 256, 256);
            assert_eq!(command::close(list), 0);

            // The recording keeps the bound resources alive through submission.
            assert_ne!(release(upload), 0);
            assert!(command::submit(&*device, &*list));
            assert_eq!(resource::map(readback, 0, ptr::null(), &mut mapped), 0);
            assert_eq!(mapped.cast::<u32>().read(), 0xaabbccdd);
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
            let texture_desc = resource::Desc {
                dimension: 3,
                width: 2,
                height: 2,
                format: 28,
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

            let signature = serialize(
                &[Table {
                    visibility: 5,
                    constants: None,
                    ranges: (0..2)
                        .map(|kind| Range {
                            kind,
                            count: 1,
                            register: 0,
                            space: 0,
                            heap_offset: kind,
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
            command::copy_texture(list, &footprint(readback), 0, 0, 0, &image, ptr::null());
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            assert_eq!(resource::map(readback, 0, ptr::null(), &mut mapped), 0);
            for (index, pixel) in [
                (0, 0xff112233),
                (1, 0xff445566),
                (64, 0xff778899),
                (65, 0xffaabbcc),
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
            command::clear_render_target(
                list,
                target_handle,
                &[0.0, 1.0, 0.0, 1.0],
                0,
                ptr::null(),
            );
            command::copy_texture(list, &footprint(readback), 0, 0, 0, &image, ptr::null());
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            for index in [0, 1, 64, 65] {
                assert_eq!(mapped.cast::<u32>().add(index).read(), 0xff00ff00);
            }
            assert_eq!(release(targets), 0);

            for item in [
                list, allocator, heap, root, texture, upload, readback, device,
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
                    ranges: vec![Range {
                        kind: 0,
                        register: 0,
                        space: 0,
                        count: 1,
                        heap_offset: 0,
                    }],
                },
                Table {
                    visibility: 0,
                    constants: None,
                    ranges: [0, 2048]
                        .into_iter()
                        .map(|register| Range {
                            kind: 3,
                            register,
                            space: 0,
                            count: 2048,
                            heap_offset: 0,
                        })
                        .collect(),
                },
            ];
            let serialized = serialize(&tables, 1);
            assert_eq!(parse(root_chunk(&serialized).unwrap()).unwrap(), tables);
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
