//! Committed D3D12 resources and per-device address resolution.
use super::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, Guid, Object, State, UNKNOWN, descriptors, host, output,
};
use std::{
    collections::BTreeMap,
    ffi::c_void,
    ptr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

const RESOURCE: Guid = Guid(
    0x696442be,
    0xa72e,
    0x4059,
    [0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad],
);
const OUT_OF_MEMORY: i32 = 0x8007000eu32 as i32;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct HeapProperties {
    pub(super) kind: u32,
    pub(super) cpu_page: u32,
    pub(super) memory_pool: u32,
    pub(super) creation_node: u32,
    pub(super) visible_nodes: u32,
}

impl HeapProperties {
    fn memory_kind(&self) -> Option<u32> {
        match (self.kind, self.cpu_page, self.memory_pool) {
            (1..=3, 0, 0) => Some(self.kind),
            (4, 1, 1 | 2) => Some(1),
            (4, 2, 1) => Some(2),
            (4, 3, 1) => Some(3),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Desc {
    pub(super) dimension: u32,
    pub(super) alignment: u64,
    pub(super) width: u64,
    pub(super) height: u32,
    pub(super) depth: u16,
    pub(super) mip_levels: u16,
    pub(super) format: u32,
    pub(super) samples: u32,
    pub(super) sample_quality: u32,
    pub(super) layout: u32,
    pub(super) flags: u32,
}

#[derive(Default)]
pub(super) struct Addresses(Mutex<BTreeMap<u64, Weak<Object>>>);

pub(super) enum Native {
    Buffer(host::buffer::Buffer),
    Image(host::image::Image),
}

pub(super) struct Resource {
    pub native: Native,
    pub device: Arc<Object>,
    pub desc: Desc,
    properties: HeapProperties,
    flags: u32,
    address: u64,
    placement: Mutex<Option<Placement>>,
    pub(super) guest_refs: std::sync::atomic::AtomicU32,
}

impl Resource {
    pub(super) fn retire_placement(&self) {
        self.placement.lock().unwrap().take();
    }
}

pub(super) fn supports(iid: &Guid) -> bool {
    [
        RESOURCE,
        descriptors::OBJECT,
        descriptors::CHILD,
        descriptors::PAGEABLE,
    ]
    .contains(iid)
}

fn addresses(device: &Object) -> &Addresses {
    let State::Device(device) = &device.state else {
        unreachable!();
    };
    &device.addresses
}

impl Drop for Resource {
    fn drop(&mut self) {
        addresses(&self.device)
            .0
            .lock()
            .unwrap()
            .remove(&self.address);
    }
}

pub(super) fn resolve(device: &Object, address: u64, length: u64) -> Option<(Arc<Object>, u64)> {
    // Release the table lock before upgrading or dropping the resource.
    let (base, entry) = {
        let registry = addresses(device).0.lock().unwrap();
        let (&base, entry) = registry.range(..=address).next_back()?;
        (base, entry.clone())
    };
    let resource = entry.upgrade()?;
    let offset = address - base;
    let State::Resource(buffer) = &resource.state else {
        return None;
    };
    (matches!(buffer.native, Native::Buffer(_))
        && length != 0
        && offset.checked_add(length)? <= buffer.desc.width)
        .then_some((resource, offset))
}

pub(super) fn lookup(device: &Object, address: u64) -> Option<Arc<Object>> {
    let entry = addresses(device).0.lock().unwrap().get(&address)?.clone();
    entry.upgrade()
}

pub(super) unsafe fn from_ptr<'a>(
    device: *const Object,
    pointer: *const Object,
) -> Option<&'a Resource> {
    if pointer.is_null()
        || unsafe { pointer.cast::<usize>().read() } != super::resource_vtable().as_ptr() as usize
    {
        return None;
    }
    let State::Resource(resource) = (unsafe { &(*pointer).state }) else {
        return None;
    };
    ptr::eq(Arc::as_ptr(&resource.device), device).then_some(resource)
}

pub(super) unsafe fn descriptor_key(device: *const Object, resource: usize) -> usize {
    unsafe { from_ptr(device, resource as *const Object) }
        .map_or(0, |resource| resource.address as usize)
}

impl Resource {
    pub(super) fn contains(&self, offset: u64, amount: u64) -> bool {
        offset
            .checked_add(amount)
            .is_some_and(|end| end <= self.desc.width)
    }

    pub(super) fn can_copy_from(&self) -> bool {
        self.properties.memory_kind() != Some(3)
    }

    pub(super) fn can_copy_to(&self) -> bool {
        self.properties.memory_kind() != Some(2)
    }
}

unsafe fn object<'a>(this: *const Object) -> &'a Resource {
    let State::Resource(resource) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    resource
}

pub(super) unsafe extern "win64" fn committed(
    this: *const Object,
    heap: *const HeapProperties,
    heap_flags: u32,
    desc: *const Desc,
    initial: u32,
    clear: *const c_void,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if heap.is_null() || desc.is_null() || iid.is_null() {
        return E_INVALIDARG;
    }
    if unsafe { *iid != UNKNOWN && !supports(&*iid) } {
        return E_NOINTERFACE;
    }
    let mut desc = unsafe { desc.read_unaligned() };
    let properties = unsafe { heap.read_unaligned() };
    super::trace(format_args!(
        "D3D12 CreateCommittedResource(dim={}, width={}, heap={}, page={}, pool={}, state={:#x})",
        desc.dimension,
        desc.width,
        properties.kind,
        properties.cpu_page,
        properties.memory_pool,
        initial
    ));
    let Some(memory_kind) = properties.memory_kind() else {
        return E_INVALIDARG;
    };
    let device_local = memory_kind == 1;
    if properties.creation_node > 1 || properties.visible_nodes > 1 {
        return E_INVALIDARG;
    }
    if desc.width == 0
        || desc.height == 0
        || desc.depth == 0
        || desc.samples == 0
        || !matches!(desc.alignment, 0 | 65536)
    {
        return E_INVALIDARG;
    }
    match desc.dimension {
        1 => {
            if !matches!(heap_flags, 0 | 0xc0)
                || desc.flags & !4 != 0
                || !device_local && desc.flags != 0
            {
                return E_NOTIMPL;
            }
            if desc.height != 1
                || desc.depth != 1
                || desc.mip_levels != 1
                || desc.format != 0
                || desc.samples != 1
                || desc.sample_quality != 0
                || desc.layout != 1
                || !clear.is_null()
                || memory_kind == 2 && initial != 0xac3
                || memory_kind == 3 && initial != 0x400
            {
                return E_INVALIDARG;
            }
        }
        3 => {
            if properties.kind != 1
                || heap_flags != 0
                || desc.flags & !0xd != 0
                || desc.depth != 1
                || desc.samples != 1
                || desc.sample_quality != 0
                || desc.layout != 0
                || !clear.is_null()
            {
                return E_NOTIMPL;
            }
            let max_mips = (u64::max(desc.width, u64::from(desc.height))).ilog2() + 1;
            if desc.mip_levels == 0 {
                desc.mip_levels = max_mips as u16;
            }
            if u32::from(desc.mip_levels) > max_mips {
                return E_INVALIDARG;
            }
        }
        _ => return E_NOTIMPL,
    }
    let this = unsafe { &*this };
    let State::Device(device) = &this.state else {
        unreachable!();
    };
    let adapter = &host::adapters()[device.index];
    let native = if desc.dimension == 1 {
        let buffer = match host::buffer::Buffer::new(
            &device.native,
            adapter.physical,
            desc.width,
            memory_kind,
        ) {
            Ok(buffer) => buffer,
            Err(error) => return error,
        };
        if device_local {
            let Some(recording) = host::command::Recording::new(&device.native, adapter.family)
            else {
                return E_NOTIMPL;
            };
            recording.zero_buffer(buffer.handle);
            let _queue = device.queue_lock.lock().unwrap();
            if !recording.close() || !recording.submit(device.native.queue) {
                return E_NOTIMPL;
            }
        }
        Native::Buffer(buffer)
    } else {
        let Some(image) = host::image::Image::new(&device.native, adapter.physical, &desc) else {
            return E_NOTIMPL;
        };
        if !initialize_image(device, &image, desc.mip_levels, true) {
            return E_NOTIMPL;
        }
        Native::Image(image)
    };
    unsafe { register_resource(this, native, desc, properties, heap_flags, None, out) }
}

fn initialize_image(
    device: &super::Device,
    image: &host::image::Image,
    mips: u16,
    zero: bool,
) -> bool {
    let family = host::adapters()[device.index].family;
    let Some(recording) = host::command::Recording::new(&device.native, family) else {
        return false;
    };
    recording.initialize_image(image.handle, u32::from(mips));
    if zero {
        for mip in 0..u32::from(mips) {
            recording.clear_color(image.handle, mip, &[0.0; 4]);
        }
    }
    let _queue = device.queue_lock.lock().unwrap();
    recording.close() && recording.submit(device.native.queue)
}

fn placed_image_desc(desc: &Desc) -> bool {
    desc.dimension == 3
        && desc.width != 0
        && desc.height != 0
        && desc.depth == 1
        && desc.mip_levels != 0
        && u32::from(desc.mip_levels) <= desc.width.max(u64::from(desc.height)).ilog2() + 1
        && desc.samples == 1
        && desc.sample_quality == 0
        && desc.layout == 0
        && desc.flags & !0xd == 0
        && matches!(desc.alignment, 0 | 4096 | 65536)
}

fn image_allocation_requirements(device: &super::Device, desc: &Desc) -> Option<(u64, u64)> {
    let adapter = &host::adapters()[device.index];
    let (bytes, alignment) =
        host::image::Image::allocation_requirements(&device.native, adapter.physical, desc)?;
    let d3d_alignment = if desc.alignment == 4096 { 4096 } else { 65536 };
    // An optimal image in a mixed heap cannot share a granularity page with a buffer.
    Some((
        bytes,
        alignment
            .max(d3d_alignment)
            .max(adapter.buffer_image_granularity),
    ))
}

unsafe fn register_resource(
    this: &Object,
    native: Native,
    desc: Desc,
    properties: HeapProperties,
    flags: u32,
    placement: Option<Placement>,
    out: *mut *const Object,
) -> i32 {
    const ALIGNMENT: u64 = 65536;
    static NEXT_ADDRESS: AtomicU64 = AtomicU64::new(0x1_0000_0000);
    let width = if desc.dimension == 1 { desc.width } else { 1 };
    let Some(size) = width.checked_next_multiple_of(ALIGNMENT) else {
        return OUT_OF_MEMORY;
    };
    let Ok(address) = NEXT_ADDRESS.try_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
        start.checked_add(size)
    }) else {
        return OUT_OF_MEMORY;
    };
    let pointer = std::ptr::from_ref(this);
    let parent = unsafe {
        Arc::increment_strong_count(pointer);
        Arc::from_raw(pointer)
    };
    let resource = Object::new_ptr(State::Resource(Resource {
        native,
        device: parent,
        desc,
        properties,
        flags,
        address,
        guest_refs: std::sync::atomic::AtomicU32::new(if placement.is_some() {
            1
        } else {
            u32::MAX
        }),
        placement: Mutex::new(placement),
    }));
    let reference = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(resource) });
    addresses(this)
        .0
        .lock()
        .unwrap()
        .insert(address, Arc::downgrade(&reference));
    unsafe { out.write(resource) };
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    unsafe { super::query(Arc::as_ptr(&object(this).device), iid, out) }
}

pub(super) unsafe extern "win64" fn map(
    this: *const Object,
    subresource: u32,
    _range: *const usize,
    out: *mut *mut c_void,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write(ptr::null_mut()) };
    }
    if subresource != 0 {
        return E_INVALIDARG;
    }
    let Native::Buffer(buffer) = &unsafe { object(this) }.native else {
        return E_INVALIDARG;
    };
    let Some(mapping) = buffer.mapping() else {
        return E_INVALIDARG;
    };
    if !out.is_null() {
        unsafe { out.write(mapping) };
    }
    0
}

pub(super) extern "win64" fn unmap(_: *const Object, _: u32, _: *const usize) {
    // Allocations are coherent and are kept mapped until destruction.
}

pub(super) unsafe extern "win64" fn get_desc(this: *const Object, out: *mut Desc) -> *mut Desc {
    unsafe { out.write(object(this).desc) };
    out
}

pub(super) unsafe extern "win64" fn address(this: *const Object) -> u64 {
    let resource = unsafe { object(this) };
    if matches!(resource.native, Native::Buffer(_)) {
        resource.address
    } else {
        0
    }
}

pub(super) unsafe extern "win64" fn get_heap(
    this: *const Object,
    out: *mut HeapProperties,
    flags: *mut u32,
) -> i32 {
    let resource = unsafe { object(this) };
    if !out.is_null() {
        unsafe { out.write(resource.properties) };
    }
    if !flags.is_null() {
        unsafe { flags.write(resource.flags) };
    }
    0
}

const _: () = assert!(std::mem::size_of::<Desc>() == 56);

pub(super) unsafe extern "win64" fn copyable_footprints(
    _: *const Object,
    desc: *const Desc,
    first: u32,
    count: u32,
    base: u64,
    layouts: *mut super::command::PlacedFootprint,
    rows: *mut u32,
    row_sizes: *mut u64,
    total: *mut u64,
) {
    if !total.is_null() {
        unsafe { total.write(u64::MAX) };
    }
    let Some(desc) = (unsafe { desc.as_ref() }) else {
        return;
    };
    if desc.width == 0 || desc.height == 0 || desc.depth != 1 || desc.samples != 1 {
        return;
    }
    let (pixel, mips) = match desc.dimension {
        1 if desc.height == 1 && desc.format == 0 && desc.mip_levels == 1 => (1, 1),
        3 => {
            let Some(pixel) = host::image::pixel_size(desc.format) else {
                return;
            };
            let maximum = desc.width.max(u64::from(desc.height)).ilog2() + 1;
            let requested = u32::from(desc.mip_levels);
            if requested > maximum {
                return;
            }
            (pixel, if requested == 0 { maximum } else { requested })
        }
        _ => return,
    };
    let Some(end) = first.checked_add(count).filter(|&end| end <= mips) else {
        return;
    };
    let mut values = Vec::new();
    let mut consumed = 0u64;
    for index in first..end {
        let Some(layout) = (|| {
            let relative = consumed.checked_next_multiple_of(512)?;
            let width = u32::try_from((desc.width >> index).max(1)).ok()?;
            let height = desc.height.checked_shr(index).unwrap_or(0).max(1);
            let row_size = width.checked_mul(pixel)?;
            let pitch = row_size.checked_next_multiple_of(256)?;
            let size = u64::from(height - 1) * u64::from(pitch) + u64::from(row_size);
            consumed = relative.checked_add(size)?;
            Some((
                super::command::PlacedFootprint {
                    offset: base.checked_add(relative)?,
                    format: desc.format,
                    width,
                    height,
                    depth: 1,
                    pitch,
                },
                u64::from(row_size),
            ))
        })() else {
            return;
        };
        values.push(layout);
    }
    for (index, (layout, row_size)) in values.into_iter().enumerate() {
        unsafe {
            if !layouts.is_null() {
                layouts.add(index).write(layout);
            }
            if !rows.is_null() {
                rows.add(index).write(layout.height);
            }
            if !row_sizes.is_null() {
                row_sizes.add(index).write(row_size);
            }
        }
    }
    if !total.is_null() {
        unsafe { total.write(consumed) };
    }
}

#[repr(C)]
pub(super) struct AllocationInfo {
    size: u64,
    alignment: u64,
}

pub(super) unsafe extern "win64" fn allocation_info(
    this: *const Object,
    out: *mut AllocationInfo,
    node: u32,
    count: u32,
    descs: *const Desc,
) -> *mut AllocationInfo {
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    let computed = (|| {
        if descs.is_null() || count == 0 || node > 1 {
            return None;
        }
        let mut total = 0u64;
        let mut group_alignment = 1;
        for desc in unsafe { std::slice::from_raw_parts(descs, count as usize) } {
            let (bytes, alignment) = if placed_image_desc(desc) {
                image_allocation_requirements(device, desc)?
            } else if desc.dimension == 1
                && desc.width != 0
                && matches!(desc.alignment, 0 | 65536)
                && desc.height == 1
                && desc.depth == 1
                && desc.mip_levels == 1
                && desc.samples == 1
                && desc.format == 0
                && desc.layout == 1
                && desc.flags & !4 == 0
            {
                let (bytes, alignment) =
                    host::buffer::allocation_requirements(&device.native, desc.width)?;
                (bytes, alignment.max(65536))
            } else {
                return None;
            };
            let bytes = bytes.checked_next_multiple_of(alignment)?;
            total = total
                .checked_next_multiple_of(alignment)?
                .checked_add(bytes)?;
            group_alignment = group_alignment.max(alignment);
        }
        Some(AllocationInfo {
            size: total.checked_next_multiple_of(group_alignment)?,
            alignment: group_alignment,
        })
    })();
    let info = computed.unwrap_or(AllocationInfo {
        size: u64::MAX,
        alignment: 65536,
    });
    super::trace(format_args!(
        "D3D12 GetResourceAllocationInfo(count={count}) -> size={}, alignment={}",
        info.size, info.alignment
    ));
    unsafe { out.write(info) };
    out
}

pub(super) unsafe extern "win64" fn custom_heap_properties(
    this: *const Object,
    out: *mut HeapProperties,
    node: u32,
    kind: u32,
) -> *mut HeapProperties {
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    let uma = matches!(host::adapters()[device.index].kind, 1 | 4);
    let (cpu_page, memory_pool) = match kind {
        1 => (1, if uma { 1 } else { 2 }),
        2 => (2, 1),
        3 => (3, 1),
        _ => (0, 0),
    };
    super::trace(format_args!(
        "D3D12 GetCustomHeapProperties(node={node}, type={kind})"
    ));
    let properties = HeapProperties {
        kind: 4,
        cpu_page,
        memory_pool,
        creation_node: u32::from(node <= 1),
        visible_nodes: u32::from(node <= 1),
    };
    unsafe { out.write(properties) };
    out
}

const RESOURCE_HEAP: Guid = Guid(
    0x6b3b2502,
    0x6e51,
    0x45b3,
    [0x90, 0xee, 0x98, 0x84, 0x26, 0x5e, 0x8d, 0xf3],
);
const NOT_ZEROED: u32 = 0x1000;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct HeapDesc {
    size: u64,
    properties: HeapProperties,
    alignment: u64,
    flags: u32,
}

pub(super) struct Heap {
    native: Arc<host::buffer::HeapMemory>,
    device: Arc<Object>,
    desc: HeapDesc,
    allocations: Mutex<BTreeMap<u64, u64>>,
}

struct Placement {
    heap: Arc<Object>,
    offset: u64,
}

impl Drop for Placement {
    fn drop(&mut self) {
        let State::ResourceHeap(heap) = &self.heap.state else {
            unreachable!();
        };
        heap.allocations.lock().unwrap().remove(&self.offset);
    }
}

pub(super) fn heap_supports(iid: &Guid) -> bool {
    [
        RESOURCE_HEAP,
        descriptors::OBJECT,
        descriptors::CHILD,
        descriptors::PAGEABLE,
    ]
    .contains(iid)
}

pub(super) unsafe extern "win64" fn create_heap(
    this: *const Object,
    desc: *const HeapDesc,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write(ptr::null()) };
    }
    let (Some(desc), Some(iid)) = (unsafe { desc.as_ref() }, unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if *iid != UNKNOWN && !heap_supports(iid) {
        return E_NOINTERFACE;
    }
    let mut desc = *desc;
    super::trace(format_args!(
        "D3D12 CreateHeap(size={}, alignment={}, type={}, page={}, pool={}, flags={:#x})",
        desc.size,
        desc.alignment,
        desc.properties.kind,
        desc.properties.cpu_page,
        desc.properties.memory_pool,
        desc.flags
    ));
    let Some(kind) = desc.properties.memory_kind() else {
        return E_INVALIDARG;
    };
    if !matches!(desc.flags & !NOT_ZEROED, 0 | 0xc0 | 0x44 | 0x84) {
        return E_NOTIMPL;
    }
    if desc.alignment == 0 {
        desc.alignment = 65536;
    }
    if !matches!(desc.alignment, 65536 | 4194304)
        || desc.size == 0
        || desc.size % desc.alignment != 0
        || desc.properties.creation_node > 1
        || desc.properties.visible_nodes > 1
    {
        return E_INVALIDARG;
    }
    if out.is_null() {
        return 1;
    }
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let native = match host::buffer::HeapMemory::for_buffers(
        &device.native,
        host::adapters()[device.index].physical,
        desc.size,
        kind,
    ) {
        Ok(memory) => memory,
        Err(error) => {
            super::trace(format_args!(
                "D3D12 CreateHeap allocation failed: {error:#x}"
            ));
            return error;
        }
    };
    let device = unsafe {
        Arc::increment_strong_count(this);
        Arc::from_raw(this)
    };
    let heap = Heap {
        native,
        device,
        desc,
        allocations: Mutex::default(),
    };
    unsafe { out.write(Object::new_ptr(State::ResourceHeap(heap))) };
    0
}

pub(super) unsafe extern "win64" fn heap_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::ResourceHeap(heap) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    unsafe { super::query(Arc::as_ptr(&heap.device), iid, out) }
}

pub(super) unsafe extern "win64" fn heap_desc(
    this: *const Object,
    out: *mut HeapDesc,
) -> *mut HeapDesc {
    let State::ResourceHeap(heap) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    unsafe { out.write(heap.desc) };
    out
}

pub(super) unsafe extern "win64" fn placed(
    this: *const Object,
    heap_ptr: *const Object,
    offset: u64,
    desc: *const Desc,
    initial: u32,
    clear: *const c_void,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write(ptr::null()) };
    }
    let (Some(desc), Some(iid)) = (unsafe { desc.as_ref() }, unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if *iid != UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    if heap_ptr.is_null()
        || unsafe { heap_ptr.cast::<usize>().read() }
            != super::resource_heap_vtable().as_ptr() as usize
    {
        return E_INVALIDARG;
    }
    let State::ResourceHeap(heap) = (unsafe { &(*heap_ptr).state }) else {
        unreachable!();
    };
    if !ptr::eq(Arc::as_ptr(&heap.device), this) {
        return E_INVALIDARG;
    }
    let heap_type = heap.desc.properties.kind;
    super::trace(format_args!(
        "D3D12 CreatePlacedResource(offset={offset}, width={}, state={initial:#x})",
        desc.width
    ));
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let physical = host::adapters()[device.index].physical;
    let is_image = desc.dimension == 3;
    let heap_flags = heap.desc.flags;
    let requirements = if is_image {
        let deny_texture = if desc.flags & 1 != 0 { 0x40 } else { 0x80 };
        if !placed_image_desc(desc)
            || heap.desc.properties.memory_kind() != Some(1)
            || heap_flags & deny_texture != 0
            || !clear.is_null()
        {
            return E_NOTIMPL;
        }
        image_allocation_requirements(device, desc)
    } else {
        if desc.dimension != 1 || desc.flags & !4 != 0 || heap_flags & 4 != 0 {
            return E_NOTIMPL;
        }
        if desc.width == 0
            || desc.height != 1
            || desc.depth != 1
            || desc.mip_levels != 1
            || desc.samples != 1
            || desc.sample_quality != 0
            || desc.format != 0
            || desc.layout != 1
            || !matches!(desc.alignment, 0 | 65536)
            || !clear.is_null()
            || heap_type == 2 && initial != 0xac3
            || heap_type == 3 && initial != 0x400
        {
            return E_INVALIDARG;
        }
        host::buffer::allocation_requirements(&device.native, desc.width)
            .map(|(size, alignment)| (size, alignment.max(65536)))
    };
    let Some((size, alignment)) = requirements else {
        return E_NOTIMPL;
    };
    let Some(end) = size
        .checked_next_multiple_of(alignment)
        .and_then(|size| offset.checked_add(size))
    else {
        return E_INVALIDARG;
    };
    if offset % alignment != 0 || end > heap.desc.size {
        return E_INVALIDARG;
    }
    if out.is_null() {
        return 1;
    }

    {
        let mut allocations = heap.allocations.lock().unwrap();
        if allocations
            .range(..end)
            .next_back()
            .is_some_and(|(_, &other_end)| other_end > offset)
        {
            return E_NOTIMPL; // Aliasing barriers are not supported.
        }
        allocations.insert(offset, end);
    }
    let parent = unsafe {
        Arc::increment_strong_count(heap_ptr);
        Arc::from_raw(heap_ptr)
    };
    let placement = Placement {
        heap: parent,
        offset,
    };
    let native = if is_image {
        let Some(image) = host::image::Image::placed(
            &device.native,
            physical,
            desc,
            Arc::clone(&heap.native),
            offset,
        ) else {
            return E_NOTIMPL;
        };
        if !initialize_image(
            device,
            &image,
            desc.mip_levels,
            heap_flags & NOT_ZEROED == 0,
        ) {
            return E_NOTIMPL;
        }
        Native::Image(image)
    } else {
        let buffer = match host::buffer::Buffer::placed(
            &device.native,
            desc.width,
            Arc::clone(&heap.native),
            offset,
        ) {
            Ok(buffer) => buffer,
            Err(error) => return error,
        };
        if heap.desc.flags & NOT_ZEROED == 0 {
            if let Some(mapping) = buffer.mapping() {
                unsafe { mapping.cast::<u8>().write_bytes(0, desc.width as usize) };
            } else {
                let family = host::adapters()[device.index].family;
                let Some(commands) = host::command::Recording::new(&device.native, family) else {
                    return E_NOTIMPL;
                };
                commands.zero_buffer(buffer.handle);
                let _guard = device.queue_lock.lock().unwrap();
                if !commands.close() || !commands.submit(device.native.queue) {
                    return E_NOTIMPL;
                }
            }
        }
        Native::Buffer(buffer)
    };
    unsafe {
        register_resource(
            &*this,
            native,
            *desc,
            heap.desc.properties,
            heap.desc.flags,
            Some(placement),
            out,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placed_buffers_use_disjoint_native_heap_ranges_and_reuse_released_space() {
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
            let mut properties = std::mem::MaybeUninit::<HeapProperties>::uninit();
            custom_heap_properties(device, properties.as_mut_ptr(), 0, 2);
            let properties = properties.assume_init();
            let heap_desc = HeapDesc {
                size: 131072,
                properties,
                alignment: 0,
                flags: 0xc0,
            };
            let mut heap = ptr::null();
            assert_eq!(
                create_heap(device, &heap_desc, &RESOURCE_HEAP, &mut heap),
                0
            );
            let desc = Desc {
                dimension: 1,
                alignment: 0,
                width: 64,
                height: 1,
                depth: 1,
                mip_levels: 1,
                format: 0,
                samples: 1,
                sample_quality: 0,
                layout: 1,
                flags: 0,
            };
            let mut allocation = std::mem::MaybeUninit::<AllocationInfo>::uninit();
            allocation_info(device, allocation.as_mut_ptr(), 0, 1, &desc);
            let allocation = allocation.assume_init();
            assert_eq!((allocation.size, allocation.alignment), (65536, 65536));
            let create = |offset, out| {
                placed(
                    device,
                    heap,
                    offset,
                    &desc,
                    0xac3,
                    ptr::null(),
                    &RESOURCE,
                    out,
                )
            };
            let mut first = ptr::null();
            let mut second = ptr::null();
            let mut duplicate = ptr::null();
            assert_eq!(create(0, &mut first), 0);
            assert_eq!(create(65536, &mut second), 0);
            assert_eq!(create(0, &mut duplicate), E_NOTIMPL);
            assert!(duplicate.is_null());
            assert_eq!(create(131072, &mut duplicate), E_INVALIDARG);
            let mut first_address = ptr::null_mut();
            let mut second_address = ptr::null_mut();
            assert_eq!(map(first, 0, ptr::null(), &mut first_address), 0);
            assert_eq!(map(second, 0, ptr::null(), &mut second_address), 0);
            assert_eq!(second_address as usize - first_address as usize, 65536);
            first_address.cast::<u32>().write(0xfeedface);
            second_address.cast::<u32>().write(0xcafebabe);
            // An already submitted native recording can still hold this object.
            Arc::increment_strong_count(first);
            let recorded = Arc::from_raw(first);
            assert_eq!(super::super::release(first), 0);
            assert_eq!(create(0, &mut duplicate), 0);
            drop(recorded);
            let mut overlap = ptr::null();
            assert_eq!(create(0, &mut overlap), E_NOTIMPL);
            let mut reused = ptr::null_mut();
            assert_eq!(map(duplicate, 0, ptr::null(), &mut reused), 0);
            assert_eq!(reused.cast::<u32>().read(), 0);
            assert_eq!(second_address.cast::<u32>().read(), 0xcafebabe);
            assert_eq!(super::super::release(heap), 2);
            assert_eq!(super::super::release(second), 0);
            assert_eq!(super::super::release(duplicate), 0);
            assert_eq!(super::super::release(device), 0);
        }
    }
}
