//! D3D12 CPU descriptor storage and guest-visible heap handles.
use super::{output, Guid, Object, State, E_INVALIDARG, E_NOINTERFACE};
use std::{
    collections::BTreeMap,
    mem::MaybeUninit,
    ptr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

const INCREMENT: u64 = 32;
const GPU_HANDLE_BIT: u64 = 1 << 62;
const OUT_OF_MEMORY: i32 = 0x8007000eu32 as i32;
const HEAP: Guid = Guid(
    0x8efb471d,
    0x616c,
    0x4f49,
    [0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51],
);
pub(super) const OBJECT: Guid = Guid(
    0xc4fec28f,
    0x7966,
    0x4e95,
    [0x9f, 0x94, 0xf4, 0x31, 0xcb, 0x56, 0xc3, 0xb8],
);
pub(super) const CHILD: Guid = Guid(
    0x905db94b,
    0xa00c,
    0x4140,
    [0x9d, 0xf5, 0x2b, 0x64, 0xca, 0x9e, 0xa3, 0x57],
);
pub(super) const PAGEABLE: Guid = Guid(
    0x63ee58fb,
    0x1268,
    0x4835,
    [0x86, 0xda, 0xf0, 0x08, 0xce, 0x62, 0xf0, 0xd6],
);

pub(super) fn supports(iid: &Guid) -> bool {
    [HEAP, OBJECT, CHILD, PAGEABLE].contains(iid)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HeapDesc {
    kind: u32,
    count: u32,
    flags: u32,
    node_mask: u32,
}

impl HeapDesc {
    fn valid(self) -> bool {
        self.kind < 4
            && self.count > 0
            && self.node_mask <= 1
            && (self.flags == 0 || self.flags == 1 && self.kind <= 1)
            && (self.flags == 0 || self.count <= if self.kind == 1 { 2048 } else { 1_000_000 })
    }
}

#[derive(Clone, Copy)]
enum ViewKind {
    ConstantBuffer,
    ShaderResource,
    UnorderedAccess,
    RenderTarget,
    DepthStencil,
    Sampler,
}

impl ViewKind {
    fn heap_kind(self) -> u32 {
        match self {
            Self::ConstantBuffer | Self::ShaderResource | Self::UnorderedAccess => 0,
            Self::Sampler => 1,
            Self::RenderTarget => 2,
            Self::DepthStencil => 3,
        }
    }
}

// Preserve the caller's active union member without interpreting padding or
// inactive fields. Resource and counter handles are borrowed, as in D3D12.
#[derive(Clone, Copy)]
struct Descriptor {
    _kind: ViewKind,
    _resource: usize,
    _counter: usize,
    _data: Option<MaybeUninit<[u8; 52]>>,
}

struct Slots {
    desc: HeapDesc,
    entries: BTreeMap<u32, Descriptor>,
}

#[derive(Default)]
pub(super) struct Store(Mutex<BTreeMap<u64, Slots>>);

pub(super) struct Heap {
    device: Arc<Object>,
    cpu: u64,
    desc: HeapDesc,
}

impl Drop for Heap {
    fn drop(&mut self) {
        store(&self.device).0.lock().unwrap().remove(&self.cpu);
    }
}

fn store(object: &Object) -> &Store {
    let State::Device(device) = &object.state else {
        unreachable!()
    };
    &device.descriptors
}

unsafe fn heap<'a>(object: *const Object) -> &'a Heap {
    let State::DescriptorHeap(heap) = (unsafe { &(*object).state }) else {
        unreachable!()
    };
    heap
}

pub(super) unsafe extern "win64" fn create_heap(
    this: *const Object,
    desc: *const HeapDesc,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if iid.is_null() || desc.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { &*iid };
    if *iid != super::UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    let desc = unsafe { desc.read_unaligned() };
    super::trace(format_args!(
        "D3D12 CreateDescriptorHeap(type={}, count={}, flags={:#x})",
        desc.kind, desc.count, desc.flags
    ));
    if !desc.valid() {
        return E_INVALIDARG;
    }
    // Reserve a unique, nonzero range for this heap. Never recycle handles:
    // a stale descriptor must not resolve into a different heap or device.
    static NEXT: AtomicU64 = AtomicU64::new(INCREMENT);
    let Ok(cpu) = NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
        start
            .checked_add(u64::from(desc.count) * INCREMENT)
            .filter(|end| *end <= GPU_HANDLE_BIT)
    }) else {
        return OUT_OF_MEMORY;
    };
    let device = unsafe {
        Arc::increment_strong_count(this);
        Arc::from_raw(this)
    };
    store(&device).0.lock().unwrap().insert(
        cpu,
        Slots {
            desc,
            entries: BTreeMap::new(),
        },
    );
    unsafe {
        out.write(Object::new_ptr(State::DescriptorHeap(Heap {
            device,
            cpu,
            desc,
        })))
    };
    0
}

pub(super) extern "win64" fn increment(_: *const Object, kind: u32) -> u32 {
    if kind < 4 {
        INCREMENT as u32
    } else {
        0
    }
}

pub(super) unsafe extern "win64" fn get_desc(
    heap_ptr: *const Object,
    out: *mut HeapDesc,
) -> *mut HeapDesc {
    unsafe { out.write(heap(heap_ptr).desc) };
    out
}

pub(super) unsafe extern "win64" fn cpu_start(heap_ptr: *const Object, out: *mut u64) -> *mut u64 {
    unsafe { out.write(heap(heap_ptr).cpu) };
    out
}

pub(super) unsafe extern "win64" fn gpu_start(heap_ptr: *const Object, out: *mut u64) -> *mut u64 {
    let heap = unsafe { heap(heap_ptr) };
    unsafe {
        out.write(if heap.desc.flags == 1 {
            heap.cpu | GPU_HANDLE_BIT
        } else {
            0
        })
    };
    out
}

pub(super) unsafe extern "win64" fn get_device(
    heap_ptr: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let device = &unsafe { heap(heap_ptr) }.device;
    unsafe { super::query(Arc::as_ptr(device), iid, out) }
}

fn locate(heaps: &BTreeMap<u64, Slots>, handle: u64, count: u32, kind: u32) -> Option<(u64, u32)> {
    let (&base, slots) = heaps.range(..=handle).next_back()?;
    let offset = handle - base;
    let index = u32::try_from(offset / INCREMENT).ok()?;
    (offset % INCREMENT == 0
        && slots.desc.kind == kind
        && index < slots.desc.count
        && count <= slots.desc.count - index)
        .then_some((base, index))
}

unsafe fn write_view(
    device: *const Object,
    handle: u64,
    kind: ViewKind,
    resource: usize,
    counter: usize,
    data: *const u8,
    size: usize,
) {
    let mut heaps = store(unsafe { &*device }).0.lock().unwrap();
    let Some((base, index)) = locate(&heaps, handle, 1, kind.heap_kind()) else {
        return;
    };
    let data = (!data.is_null()).then(|| {
        let mut payload = MaybeUninit::<[u8; 52]>::uninit();
        unsafe { ptr::copy_nonoverlapping(data, payload.as_mut_ptr().cast(), size) };
        payload
    });
    heaps.get_mut(&base).unwrap().entries.insert(
        index,
        Descriptor {
            _kind: kind,
            _resource: resource,
            _counter: counter,
            _data: data,
        },
    );
}

pub(super) unsafe extern "win64" fn constant_buffer(
    device: *const Object,
    desc: *const u8,
    dest: u64,
) {
    unsafe { write_view(device, dest, ViewKind::ConstantBuffer, 0, 0, desc, 16) };
}

pub(super) unsafe extern "win64" fn sampler(device: *const Object, desc: *const u8, dest: u64) {
    if !desc.is_null() {
        unsafe { write_view(device, dest, ViewKind::Sampler, 0, 0, desc, 52) };
    }
}

pub(super) unsafe extern "win64" fn shader_resource(
    device: *const Object,
    resource: usize,
    desc: *const u8,
    dest: u64,
) {
    unsafe {
        write_view(
            device,
            dest,
            ViewKind::ShaderResource,
            super::resource::descriptor_key(device, resource),
            0,
            desc,
            40,
        )
    };
}

pub(super) unsafe extern "win64" fn unordered_access(
    device: *const Object,
    resource: usize,
    counter: usize,
    desc: *const u8,
    dest: u64,
) {
    unsafe {
        write_view(
            device,
            dest,
            ViewKind::UnorderedAccess,
            super::resource::descriptor_key(device, resource),
            counter,
            desc,
            40,
        )
    };
}

pub(super) unsafe extern "win64" fn render_target(
    device: *const Object,
    resource: usize,
    desc: *const u8,
    dest: u64,
) {
    unsafe {
        write_view(
            device,
            dest,
            ViewKind::RenderTarget,
            super::resource::descriptor_key(device, resource),
            0,
            desc,
            24,
        )
    };
}

pub(super) unsafe extern "win64" fn depth_stencil(
    device: *const Object,
    resource: usize,
    desc: *const u8,
    dest: u64,
) {
    unsafe { write_view(device, dest, ViewKind::DepthStencil, resource, 0, desc, 24) };
}

type Range = (u64, u32, u32);

fn copy(device: &Object, kind: u32, destinations: &[(u64, u32)], sources: &[(u64, u32)]) {
    let mut heaps = store(device).0.lock().unwrap();
    let ranges = |ranges: &[(u64, u32)], source: bool| -> Option<Vec<Range>> {
        ranges
            .iter()
            .filter(|(_, count)| *count != 0)
            .map(|&(handle, count)| {
                let (base, index) = locate(&heaps, handle, count, kind)?;
                if source && heaps[&base].desc.flags != 0 {
                    return None;
                }
                Some((base, index, count))
            })
            .collect()
    };
    let Some(destinations) = ranges(destinations, false) else {
        return;
    };
    let Some(sources) = ranges(sources, true) else {
        return;
    };
    let total = |ranges: &[Range]| ranges.iter().map(|range| u64::from(range.2)).sum::<u64>();
    if total(&destinations) != total(&sources) {
        return;
    }
    // Snapshot sparse initialized entries, including for overlapping ranges.
    let mut relative = 0;
    let mut copied = BTreeMap::new();
    for (base, start, count) in sources {
        for (&index, &descriptor) in heaps[&base].entries.range(start..start + count) {
            copied.insert(relative + u64::from(index - start), descriptor);
        }
        relative += u64::from(count);
    }
    relative = 0;
    for (base, start, count) in destinations {
        let entries = &mut heaps.get_mut(&base).unwrap().entries;
        let replaced: Vec<_> = entries
            .range(start..start + count)
            .map(|(&index, _)| index)
            .collect();
        for index in replaced {
            entries.remove(&index);
        }
        for (&index, &descriptor) in copied.range(relative..relative + u64::from(count)) {
            entries.insert(start + (index - relative) as u32, descriptor);
        }
        relative += u64::from(count);
    }
}

pub(super) unsafe extern "win64" fn copy_simple(
    device: *const Object,
    count: u32,
    dest: u64,
    source: u64,
    kind: u32,
) {
    copy(
        unsafe { &*device },
        kind,
        &[(dest, count)],
        &[(source, count)],
    );
}

unsafe fn read_ranges(
    count: u32,
    offsets: *const u64,
    sizes: *const u32,
) -> Option<Vec<(u64, u32)>> {
    if count != 0 && offsets.is_null() {
        return None;
    }
    let mut ranges = Vec::new();
    ranges.try_reserve_exact(count as usize).ok()?;
    for index in 0..count as usize {
        let offset = unsafe { offsets.add(index).read_unaligned() };
        let size = if sizes.is_null() {
            1
        } else {
            unsafe { sizes.add(index).read_unaligned() }
        };
        ranges.push((offset, size));
    }
    Some(ranges)
}

pub(super) unsafe extern "win64" fn copy_ranges(
    device: *const Object,
    dest_count: u32,
    dest_offsets: *const u64,
    dest_sizes: *const u32,
    src_count: u32,
    src_offsets: *const u64,
    src_sizes: *const u32,
    kind: u32,
) {
    let Some(destinations) = (unsafe { read_ranges(dest_count, dest_offsets, dest_sizes) }) else {
        return;
    };
    let Some(sources) = (unsafe { read_ranges(src_count, src_offsets, src_sizes) }) else {
        return;
    };
    copy(unsafe { &*device }, kind, &destinations, &sources);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_heaps_copy_sparse_ranges_and_keep_device_alive() {
        unsafe {
            let mut device = ptr::null();
            let result = super::super::D3D12CreateDevice(
                ptr::null(),
                0xb000,
                &super::super::DEVICE,
                &mut device,
            );
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let mut source = ptr::null();
            let mut destination = ptr::null();
            let desc = HeapDesc {
                kind: 1,
                count: 4,
                flags: 0,
                node_mask: 0,
            };
            let slot =
                |object: *const Object, index| *((*object).vtable as *const usize).add(index);
            type CreateHeap = unsafe extern "win64" fn(
                *const Object,
                *const HeapDesc,
                *const Guid,
                *mut *const Object,
            ) -> i32;
            let create: CreateHeap = std::mem::transmute(slot(device, 14));
            assert_eq!(create(device, &desc, &HEAP, &mut source), 0);
            assert_eq!(
                create(
                    device,
                    &HeapDesc { flags: 1, ..desc },
                    &HEAP,
                    &mut destination
                ),
                0
            );
            let get_desc: unsafe extern "win64" fn(*const Object, *mut HeapDesc) -> *mut HeapDesc =
                std::mem::transmute(slot(source, 8));
            let mut returned = MaybeUninit::uninit();
            get_desc(source, returned.as_mut_ptr());
            assert_eq!(returned.assume_init(), desc);
            type Start = unsafe extern "win64" fn(*const Object, *mut u64) -> *mut u64;
            let get_cpu: Start = std::mem::transmute(slot(source, 9));
            let get_gpu: Start = std::mem::transmute(slot(source, 10));
            let mut src = 0;
            let mut dst = 0;
            let mut gpu = 0;
            get_cpu(source, &mut src);
            get_cpu(destination, &mut dst);
            get_gpu(source, &mut gpu);
            assert_eq!(gpu, 0);
            get_gpu(destination, &mut gpu);
            assert_ne!(gpu, 0);
            assert_ne!(gpu, dst);
            let stride_proc: extern "win64" fn(*const Object, u32) -> u32 =
                std::mem::transmute(slot(device, 15));
            let stride = u64::from(stride_proc(device, 1));

            let write: unsafe extern "win64" fn(*const Object, *const u8, u64) =
                std::mem::transmute(slot(device, 22));
            let sample = |value: u32| [value; 13];
            write(device, sample(7).as_ptr().cast(), src);
            write(device, sample(11).as_ptr().cast(), src + 3 * stride);
            write(device, sample(13).as_ptr().cast(), dst + stride);

            let copy_two_ranges: unsafe extern "win64" fn(
                *const Object,
                u32,
                *const u64,
                *const u32,
                u32,
                *const u64,
                *const u32,
                u32,
            ) = std::mem::transmute(slot(device, 23));
            copy_two_ranges(
                device,
                1,
                &dst,
                &3,
                2,
                [src, src + 3 * stride].as_ptr(),
                [2, 1].as_ptr(),
                1,
            );
            let verify = |first, last| {
                let heaps = store(&*device).0.lock().unwrap();
                let entries = &heaps[&dst].entries;
                assert!(!entries.contains_key(&1));
                let filter = |index| {
                    entries[&index]
                        ._data
                        .as_ref()
                        .unwrap()
                        .as_ptr()
                        .cast::<u32>()
                        .read_unaligned()
                };
                assert_eq!((filter(0), filter(2)), (first, last));
            };
            verify(7, 11);
            copy_simple(device, 1, src, dst, 1); // A shader-visible heap cannot be a source.
            copy_simple(device, 2, dst + 3 * stride, src, 1); // The range crosses its heap bound.
            copy_simple(device, 1, dst, src, 0); // Incompatible descriptor type.
            copy_simple(device, 1, dst, src + 3 * stride, 1);
            verify(11, 11);

            assert_eq!(super::super::release(device), 2);
            assert_eq!(super::super::release(source), 0);
            assert!(!store(&*device).0.lock().unwrap().contains_key(&src));
            let mut parent = ptr::null();
            assert_eq!(
                get_device(destination, &super::super::DEVICE, &mut parent),
                0
            );
            assert_eq!(parent, device);
            assert_eq!(super::super::release(destination), 0);
            assert_eq!(super::super::release(parent), 0);
        }
    }
}

pub(super) struct GpuRange {
    pub kind: u32,
    pub count: u32,
    pub values: Vec<(u32, GpuDescriptor)>,
}

pub(super) enum GpuDescriptor {
    Sampler([u32; 13]),
    Buffer {
        resource: Arc<Object>,
        offset: u64,
        length: u64,
        uniform: bool,
    },
    Image(TextureView),
}

pub(super) struct TextureView {
    pub resource: Arc<Object>,
    pub first_mip: u32,
    pub mips: u32,
}

struct TextureSelection {
    format: u32,
    first_mip: u32,
    mips: u32,
}

fn select_texture(
    descriptor: &Descriptor,
    storage: bool,
) -> Option<(u64, Option<TextureSelection>)> {
    if storage {
        if !matches!(descriptor._kind, ViewKind::UnorderedAccess) || descriptor._counter != 0 {
            return None;
        }
    } else if !matches!(descriptor._kind, ViewKind::ShaderResource) {
        return None;
    }
    let key = descriptor._resource as u64;
    let Some(data) = descriptor._data.as_ref() else {
        return Some((key, None));
    };
    let word = |index| unsafe { data.as_ptr().cast::<u32>().add(index).read_unaligned() };
    // D3D12_{SRV,UAV}_DIMENSION_TEXTURE2D.
    if word(1) != 4 {
        return None;
    }
    let (first_mip, mips) = if storage {
        if word(3) != 0 {
            return None;
        } // PlaneSlice
        (word(2), 1)
    } else {
        if word(2) != 0x1688 || word(6) != 0 || f32::from_bits(word(7)) != 0.0 {
            return None;
        }
        (word(4), word(5))
    };
    Some((
        key,
        Some(TextureSelection {
            format: word(0),
            first_mip,
            mips,
        }),
    ))
}

fn texture_view(
    device: &Object,
    key: u64,
    selection: Option<TextureSelection>,
    storage: bool,
) -> Option<TextureView> {
    let resource = super::resource::lookup(device, key)?;
    let State::Resource(texture) = &resource.state else {
        return None;
    };
    if !matches!(texture.native, super::resource::Native::Image(_))
        || storage && texture.desc.flags & 4 == 0
        || !storage && texture.desc.flags & 8 != 0
    {
        return None;
    }
    let total = u32::from(texture.desc.mip_levels);
    let selection = selection.unwrap_or(TextureSelection {
        format: texture.desc.format,
        first_mip: 0,
        mips: if storage { 1 } else { total },
    });
    let mips = if selection.mips == u32::MAX {
        total.checked_sub(selection.first_mip)?
    } else {
        selection.mips
    };
    if selection.format != texture.desc.format
        || mips == 0
        || selection.first_mip.checked_add(mips)? > total
    {
        return None;
    }
    Some(TextureView {
        resource,
        first_mip: selection.first_mip,
        mips,
    })
}

pub(super) fn gpu_table(
    device: &Object,
    heap_object: &Object,
    handle: u64,
    table: &super::root::Table,
) -> Option<Vec<GpuRange>> {
    let State::DescriptorHeap(heap) = &heap_object.state else {
        return None;
    };
    if !ptr::eq(Arc::as_ptr(&heap.device), device)
        || heap.desc.kind as usize != table.heap_kind()
        || heap.desc.flags != 1
        || handle & GPU_HANDLE_BIT == 0
    {
        return None;
    }
    let offset = (handle & !GPU_HANDLE_BIT).checked_sub(heap.cpu)?;
    if offset % INCREMENT != 0 {
        return None;
    }
    let index = u32::try_from(offset / INCREMENT).ok()?;
    // Copy sparse records before resolving resource lifetimes. Inactive
    // elements in an indexed Vulkan layout remain partially bound.
    let records = {
        let heaps = store(device).0.lock().unwrap();
        let slots = heaps.get(&heap.cpu)?;
        table
            .ranges
            .iter()
            .map(|range| {
                let start = index.checked_add(range.heap_offset)?;
                let end = start.checked_add(range.count)?;
                if end > slots.desc.count {
                    return None;
                }
                Some(
                    slots
                        .entries
                        .range(start..end)
                        .map(|(&slot, &descriptor)| (slot - start, descriptor))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Option<Vec<_>>>()?
    };
    table
        .ranges
        .iter()
        .zip(records)
        .map(|(range, records)| {
            let values = records
                .iter()
                .map(|(slot, record)| Some((*slot, gpu_descriptor(device, range.kind, record)?)))
                .collect::<Option<Vec<_>>>()?;
            Some(GpuRange {
                kind: range.kind,
                count: range.count,
                values,
            })
        })
        .collect()
}

fn gpu_descriptor(device: &Object, kind: u32, record: &Descriptor) -> Option<GpuDescriptor> {
    match (kind, record._kind) {
        (3, ViewKind::Sampler) => {
            let data = record._data.as_ref()?.as_ptr();
            Some(GpuDescriptor::Sampler(unsafe {
                data.cast::<[u32; 13]>().read_unaligned()
            }))
        }
        (2, ViewKind::ConstantBuffer) => {
            let data = record._data.as_ref()?.as_ptr().cast::<u8>();
            let address = unsafe { data.cast::<u64>().read_unaligned() };
            let size = unsafe { data.add(8).cast::<u32>().read_unaligned() };
            if address % 256 != 0 || size % 256 != 0 || !(256..=16384).contains(&size) {
                return None;
            }
            let (resource, offset) = super::resource::resolve(device, address, u64::from(size))?;
            Some(GpuDescriptor::Buffer {
                resource,
                offset,
                length: u64::from(size),
                uniform: true,
            })
        }
        (0, ViewKind::ShaderResource) | (1, ViewKind::UnorderedAccess) => {
            let storage = kind == 1;
            let resource = super::resource::lookup(device, record._resource as u64)?;
            let State::Resource(native) = &resource.state else {
                return None;
            };
            if matches!(native.native, super::resource::Native::Buffer(_)) {
                let (offset, length) = buffer_range(record, storage)?;
                if !native.contains(offset, length) || storage && native.desc.flags & 4 == 0 {
                    return None;
                }
                return Some(GpuDescriptor::Buffer {
                    resource,
                    offset,
                    length,
                    uniform: false,
                });
            }
            let (key, selection) = select_texture(record, storage)?;
            Some(GpuDescriptor::Image(texture_view(
                device, key, selection, storage,
            )?))
        }
        _ => None,
    }
}

fn buffer_range(record: &Descriptor, storage: bool) -> Option<(u64, u64)> {
    let data = record._data.as_ref()?.as_ptr().cast::<u8>();
    let word = |offset| unsafe { data.add(offset).cast::<u32>().read_unaligned() };
    if word(4) != 1 || !storage && word(8) != 0x1688 || record._counter != 0 {
        return None;
    }
    let start = if storage { 8 } else { 16 };
    let first = unsafe { data.add(start).cast::<u64>().read_unaligned() };
    let count = word(start + 8);
    let stride = word(start + 12);
    let flags = word(32);
    if storage && unsafe { data.add(24).cast::<u64>().read_unaligned() } != 0 {
        return None;
    }
    let stride = match (word(0), flags, stride) {
        (39, 1, 0) => 4, // Raw R32_TYPELESS
        (0, 0, stride) if stride != 0 && stride % 4 == 0 => u64::from(stride),
        _ => return None,
    };
    let offset = first.checked_mul(stride)?;
    let length = u64::from(count).checked_mul(stride)?;
    // Stay inside Vulkan 1.0's guaranteed storage-buffer size and alignment.
    (offset % 256 == 0 && (1..=134_217_728).contains(&length)).then_some((offset, length))
}

pub(super) fn shader_heap_kind(device: &Object, heap: &Object) -> Option<usize> {
    let State::DescriptorHeap(heap) = &heap.state else {
        return None;
    };
    (ptr::eq(Arc::as_ptr(&heap.device), device) && heap.desc.kind <= 1 && heap.desc.flags == 1)
        .then_some(heap.desc.kind as usize)
}

pub(super) fn render_target_view(device: &Object, handle: u64) -> Option<TextureView> {
    let descriptor = {
        let heaps = store(device).0.lock().unwrap();
        let (base, index) = locate(&heaps, handle, 1, 2)?;
        *heaps.get(&base)?.entries.get(&index)?
    };
    let resource = super::resource::lookup(device, descriptor._resource as u64)?;
    let State::Resource(texture) = &resource.state else {
        return None;
    };
    if !matches!(texture.native, super::resource::Native::Image(_)) || texture.desc.flags & 1 == 0 {
        return None;
    }
    let first_mip = if let Some(data) = &descriptor._data {
        let field = |index| unsafe { data.as_ptr().cast::<u32>().add(index).read_unaligned() };
        if field(0) != texture.desc.format || field(1) != 4 || field(3) != 0 {
            return None;
        }
        field(2)
    } else {
        0
    };
    (first_mip < u32::from(texture.desc.mip_levels)).then_some(TextureView {
        resource,
        first_mip,
        mips: 1,
    })
}
