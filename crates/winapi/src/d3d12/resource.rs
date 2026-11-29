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
const MSAA_PLACEMENT_ALIGNMENT: u64 = 4 * 1024 * 1024;
const SHARED: u32 = 1;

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

impl Desc {
    pub(super) fn subresource_count(&self) -> u32 {
        u32::from(self.mip_levels) * u32::from(self.depth)
    }

    pub(super) fn mip_and_layer(&self, index: u32) -> Option<(u32, u32)> {
        (index < self.subresource_count()).then(|| {
            let mips = u32::from(self.mip_levels);
            (index % mips, index / mips)
        })
    }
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
    pub(super) fn shareable(&self) -> bool {
        self.flags & SHARED != 0 && self.guest_refs.load(Ordering::Relaxed) == u32::MAX
    }

    pub(super) fn owns_allocation(&self) -> bool {
        self.placement.lock().unwrap().is_none()
    }

    pub(super) fn is_default_heap(&self) -> bool {
        self.properties.kind == 1
    }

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
    super::trace!(format_args!(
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
    if heap_flags & SHARED != 0 && !device_local {
        return E_INVALIDARG;
    }
    if properties.creation_node > 1 || properties.visible_nodes > 1 {
        return E_INVALIDARG;
    }
    if desc.width == 0
        || desc.height == 0
        || desc.depth == 0
        || desc.samples == 0
        || !(desc.alignment == 0
            || desc.samples == 1 && desc.alignment == 65536
            || desc.samples > 1 && desc.alignment == MSAA_PLACEMENT_ALIGNMENT)
    {
        return E_INVALIDARG;
    }
    match desc.dimension {
        1 => {
            if !matches!(heap_flags & !SHARED, 0 | 0xc0)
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
            let cpu_accessible = properties.kind == 4 && matches!(memory_kind, 2 | 3) && initial == 0;
            if !(device_local || cpu_accessible)
                || heap_flags & !SHARED != 0
                || desc.flags & !0xd != 0
                || !matches!(desc.samples, 1 | 2 | 4 | 8 | 16 | 32)
                || desc.samples != 1 && (cpu_accessible || desc.flags & 5 != 1 || desc.mip_levels != 1)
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
            if !recording.close() || !recording.submit(&device.native) {
                return E_NOTIMPL;
            }
        }
        Native::Buffer(buffer)
    } else {
        let Some(image) = host::image::Image::new_d3d12(&device.native, adapter.physical, &desc) else {
            return E_NOTIMPL;
        };
        if !initialize_image(device, &image, &desc, true) {
            return E_NOTIMPL;
        }
        Native::Image(image)
    };
    unsafe { register_resource(this, native, desc, properties, heap_flags, None, out) }
}

fn initialize_image(
    device: &super::Device,
    image: &host::image::Image,
    desc: &Desc,
    zero: bool,
) -> bool {
    let family = host::adapters()[device.index].family;
    let Some(recording) = host::command::Recording::new(&device.native, family) else {
        return false;
    };
    let layers = u32::from(desc.depth);
    recording.initialize_image_layers(image.handle, u32::from(desc.mip_levels), layers);
    if zero {
        for mip in 0..u32::from(desc.mip_levels) {
            recording.clear_color_layers(image.handle, mip, &[0.0; 4], [0, layers]);
        }
    }
    let _queue = device.queue_lock.lock().unwrap();
    recording.close() && recording.submit(&device.native)
}

fn placed_image_desc(desc: &Desc) -> bool {
    desc.dimension == 3
        && desc.width != 0
        && desc.height != 0
        && desc.depth != 0
        && desc.mip_levels != 0
        && u32::from(desc.mip_levels) <= desc.width.max(u64::from(desc.height)).ilog2() + 1
        && desc.sample_quality == 0
        && desc.layout == 0
        && desc.flags & !0xd == 0
        && match desc.samples {
            1 => matches!(desc.alignment, 0 | 4096 | 65536),
            2 | 4 | 8 | 16 | 32 => desc.mip_levels == 1 && desc.flags & 5 == 1
                && matches!(desc.alignment, 0 | MSAA_PLACEMENT_ALIGNMENT),
            _ => false,
        }
}

fn image_allocation_requirements(device: &super::Device, desc: &Desc) -> Option<(u64, u64)> {
    let adapter = &host::adapters()[device.index];
    let (bytes, alignment) =
        host::image::Image::allocation_requirements(&device.native, adapter.physical, desc)?;
    let d3d_alignment = match (desc.samples, desc.alignment) {
        (1, 4096) => 4096,
        (1, _) => 65536,
        _ => MSAA_PLACEMENT_ALIGNMENT,
    };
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
    let resource = unsafe { object(this) };
    if subresource >= resource.desc.subresource_count() {
        return E_INVALIDARG;
    }
    let Native::Buffer(buffer) = &resource.native else {
        // Opaque textures can be mapped without requesting a CPU address.
        return if out.is_null() && cpu_texture(resource) { 0 } else { E_INVALIDARG };
    };
    let Some(mapping) = buffer.mapping() else {
        return E_INVALIDARG;
    };
    if !out.is_null() {
        unsafe { out.write(mapping) };
    }
    0
}

fn cpu_texture(resource: &Resource) -> bool {
    resource.properties.kind == 4 && matches!(resource.properties.memory_kind(), Some(2 | 3))
}

pub(super) unsafe extern "win64" fn write_subresource(
    this: *const Object, subresource: u32, region: *const super::command::Box3d,
    data: *const u8, row_pitch: u32, _: u32,
) -> i32 {
    unsafe { transfer_subresource(this, subresource, region, data.cast_mut(), row_pitch, true) }
}

pub(super) unsafe extern "win64" fn read_subresource(
    this: *const Object, data: *mut u8, row_pitch: u32, _: u32,
    subresource: u32, region: *const super::command::Box3d,
) -> i32 {
    unsafe { transfer_subresource(this, subresource, region, data, row_pitch, false) }
}

unsafe fn transfer_subresource(
    this: *const Object, subresource: u32, region: *const super::command::Box3d,
    data: *mut u8, row_pitch: u32, upload: bool,
) -> i32 {
    const FAIL: i32 = 0x8000_4005u32 as i32;
    let resource = unsafe { object(this) };
    let Native::Image(image) = &resource.native else { return E_INVALIDARG };
    let Some((mip, layer)) = resource.desc.mip_and_layer(subresource) else { return E_INVALIDARG };
    let width = (resource.desc.width >> mip).max(1) as u32;
    let height = resource.desc.height.checked_shr(mip).unwrap_or(0).max(1);
    let (left, top, right, bottom) = if region.is_null() {
        (0, 0, width, height)
    } else {
        let region = unsafe { region.read_unaligned() };
        if region.right > width || region.bottom > height || region.back > 1 {
            return E_INVALIDARG;
        }
        if region.left >= region.right || region.top >= region.bottom || region.front >= region.back {
            return 0;
        }
        (region.left, region.top, region.right, region.bottom)
    };
    if !cpu_texture(resource) {
        return E_NOTIMPL;
    }
    let Some(pixel_size) = host::image::pixel_size(resource.desc.format) else { return E_NOTIMPL };
    let Some(row_bytes) = (right - left).checked_mul(pixel_size) else { return E_INVALIDARG };
    if data.is_null() || row_pitch < row_bytes {
        return E_INVALIDARG;
    }
    let rows = bottom - top;
    let State::Device(device) = &resource.device.state else { unreachable!() };
    let adapter = &host::adapters()[device.index];
    let staging = match host::buffer::Buffer::new(
        &device.native, adapter.physical, u64::from(row_bytes) * u64::from(rows), 3,
    ) {
        Ok(staging) => staging,
        Err(error) => return error,
    };
    let Some(mapping) = staging.mapping() else { return FAIL };
    let mapping = mapping.cast::<u8>();
    let copy_rows = || {
        for row in 0..rows as usize {
            let external = unsafe { data.add(row * row_pitch as usize) };
            let staging = unsafe { mapping.add(row * row_bytes as usize) };
            let (source, destination) = if upload { (external, staging) } else { (staging, external) };
            unsafe { ptr::copy_nonoverlapping(source, destination, row_bytes as usize) };
        }
    };
    if upload {
        copy_rows();
    }
    let Some(recording) = host::command::Recording::new(&device.native, adapter.family) else { return FAIL };
    recording.resource_barrier();
    recording.copy_image(staging.handle, image.handle, upload, &host::command::ImageCopy {
        offset: 0, row_length: 0, image_height: 0,
        subresource: [1, mip, layer, 1], origin: [left as i32, top as i32, 0],
        extent: [right - left, rows, 1],
    });
    let _queue = device.queue_lock.lock().unwrap();
    if !recording.close() || !recording.submit(&device.native) {
        return if device.native.is_lost() { host::Device::REMOVED } else { FAIL };
    }
    if !upload {
        copy_rows();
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
    if desc.width == 0 || desc.height == 0 || desc.depth == 0 || desc.samples != 1 {
        return;
    }
    let (pixel, mips) = match desc.dimension {
        1 if desc.height == 1 && desc.depth == 1 && desc.format == 0 && desc.mip_levels == 1 => (1, 1),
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
    let Some(end) = first.checked_add(count).filter(|&end| end <= mips * u32::from(desc.depth)) else {
        return;
    };
    let mut values = Vec::new();
    let mut consumed = 0u64;
    for subresource in first..end {
        let index = subresource % mips;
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
    super::trace!(format_args!(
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
    super::trace!(format_args!(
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
    pub(super) device: Arc<Object>,
    desc: HeapDesc,
    allocations: Mutex<BTreeMap<u64, u64>>,
}

impl Heap {
    pub(super) fn shareable(&self) -> bool {
        self.desc.flags & SHARED != 0
    }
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
    super::trace!(format_args!(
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
    if desc.flags & SHARED != 0 && kind != 1 {
        return E_INVALIDARG;
    }
    if !matches!(desc.flags & !(NOT_ZEROED | SHARED), 0 | 0xc0 | 0x44 | 0x84) {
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
            super::trace!(format_args!(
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
    super::trace!(format_args!(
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
        if desc.samples > 1 && heap.desc.alignment < MSAA_PLACEMENT_ALIGNMENT {
            return E_INVALIDARG;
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
            desc,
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
                if !commands.close() || !commands.submit(&device.native) {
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
    fn resolves_a_multisampled_color_target_and_preserves_the_other_slice() {
        use super::super::{command, descriptors, release};

        unsafe {
            let mut device = ptr::null();
            let status = super::super::D3D12CreateDevice(ptr::null(), 0xb000, &super::super::DEVICE, &mut device);
            let required = std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_some();
            if status != 0 && !required {
                return;
            }
            assert_eq!(status, 0);
            let mut support = [28u32, 4, 0, 0];
            assert_eq!(super::super::device_check_feature(device, 4, support.as_mut_ptr().cast(), 16), 0);
            if support[3] == 0 && !required {
                release(device);
                return;
            }
            assert_eq!(support[3], 1);
            let local = HeapProperties { kind: 1, cpu_page: 0, memory_pool: 0, creation_node: 1, visible_nodes: 1 };
            let cpu = HeapProperties { kind: 4, cpu_page: 3, memory_pool: 1, ..local };
            let desc = Desc {
                dimension: 3, alignment: 0, width: 2, height: 2, depth: 2, mip_levels: 1,
                format: 28, samples: 1, sample_quality: 0, layout: 0, flags: 1,
            };
            let mut source = ptr::null();
            let mut dest = ptr::null();
            let mut readback = ptr::null();
            let msaa = Desc { samples: 4, ..desc };
            let mut allocation = std::mem::MaybeUninit::<AllocationInfo>::uninit();
            allocation_info(device, allocation.as_mut_ptr(), 0, 1, &msaa);
            let allocation = allocation.assume_init();
            assert_eq!(allocation.alignment, MSAA_PLACEMENT_ALIGNMENT);
            assert_ne!(allocation.size, u64::MAX);
            let mut memory = ptr::null();
            let heap_desc = HeapDesc {
                size: allocation.size, properties: local, alignment: allocation.alignment, flags: 0,
            };
            assert_eq!(create_heap(device, &heap_desc, &RESOURCE_HEAP, &mut memory), 0);
            assert_eq!(placed(device, memory, 65536, &msaa, 0, ptr::null(), &RESOURCE, &mut source), E_INVALIDARG);
            assert_eq!(placed(device, memory, 0, &msaa, 0, ptr::null(), &RESOURCE, &mut source), 0);
            assert_eq!(committed(device, &local, 0, &desc, 0, ptr::null(), &RESOURCE, &mut dest), 0);
            assert_eq!(committed(device, &cpu, 0, &desc, 0, ptr::null(), &RESOURCE, &mut readback), 0);
            let mut heap = ptr::null();
            assert_eq!(descriptors::create_heap(device, [2u32, 1, 0, 0].as_ptr().cast(), &UNKNOWN, &mut heap), 0);
            let mut handle = 0;
            descriptors::cpu_start(heap, &mut handle);
            let rtv = [28u32, 7, 1, 1, 0, 0];
            descriptors::render_target(device, source as usize, rtv.as_ptr().cast(), handle);
            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(command::create_allocator(device, 0, &UNKNOWN, &mut allocator), 0);
            assert_eq!(command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list), 0);
            command::clear_render_target(list, handle, &[0.0, 1.0, 0.0, 1.0], 1, &[0, 0, 1, 2]);
            command::resolve_subresource(list, dest, 1, source, 1, 28);
            command::copy_resource(list, readback, dest);
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            let mut pixels = [0u32; 4];
            assert_eq!(read_subresource(readback, pixels.as_mut_ptr().cast(), 8, 0, 1, ptr::null()), 0);
            assert_eq!(pixels, [0xff00ff00, 0, 0xff00ff00, 0]);
            assert_eq!(read_subresource(readback, pixels.as_mut_ptr().cast(), 8, 0, 0, ptr::null()), 0);
            assert_eq!(pixels, [0; 4]);
            assert_eq!(command::reset(list, allocator, 0), 0);
            let resolve: unsafe extern "win64" fn(
                *const Object, *const Object, u32, u32, u32, *const Object, u32,
                *const [i32; 4], u32, u32,
            ) = std::mem::transmute(super::super::command_list_vtable()[64]);
            resolve(list, source, 1, 0, 0, source, 1, &[0, 0, 1, 2], 28, 0);
            resolve(list, dest, 0, 1, 0, source, 1, &[0, 0, 1, 2], 28, 3);
            command::copy_resource(list, readback, dest);
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            assert_eq!(read_subresource(readback, pixels.as_mut_ptr().cast(), 8, 0, 0, ptr::null()), 0);
            assert_eq!(pixels, [0, 0xff00ff00, 0, 0xff00ff00]);

            let mut decompressed = ptr::null();
            assert_eq!(committed(device, &local, 0, &desc, 0, ptr::null(), &RESOURCE, &mut decompressed), 0);
            assert_eq!(command::reset(list, allocator, 0), 0);
            resolve(list, decompressed, 0, 0, 0, dest, 0, &[1, 0, 2, 2], 28, 0);
            command::copy_resource(list, readback, decompressed);
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            assert_eq!(read_subresource(readback, pixels.as_mut_ptr().cast(), 8, 0, 0, ptr::null()), 0);
            assert_eq!(pixels, [0xff00ff00, 0, 0xff00ff00, 0]);
            release(decompressed);

            for object in [list, allocator, heap, source, memory, dest, readback, device] {
                release(object);
            }
        }
    }

    #[test]
    fn array_views_clear_only_the_selected_layers() {
        use super::super::{command, descriptors, release};

        unsafe {
            let mut device = ptr::null();
            let status = super::super::D3D12CreateDevice(ptr::null(), 0xb000, &super::super::DEVICE, &mut device);
            if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(status, 0);
            let properties = HeapProperties {
                kind: 4, cpu_page: 3, memory_pool: 1, creation_node: 1, visible_nodes: 1,
            };
            let desc = Desc {
                dimension: 3, alignment: 0, width: 2, height: 2, depth: 3, mip_levels: 1,
                format: 28, samples: 1, sample_quality: 0, layout: 0, flags: 5,
            };
            let mut texture = ptr::null();
            assert_eq!(committed(device, &properties, 0, &desc, 0, ptr::null(), &RESOURCE, &mut texture), 0);
            let mut shader_heap = ptr::null();
            let mut cpu_heap = ptr::null();
            let mut rtv_heap = ptr::null();
            assert_eq!(descriptors::create_heap(device, [0u32, 1, 1, 0].as_ptr().cast(), &UNKNOWN, &mut shader_heap), 0);
            assert_eq!(descriptors::create_heap(device, [0u32, 1, 0, 0].as_ptr().cast(), &UNKNOWN, &mut cpu_heap), 0);
            assert_eq!(descriptors::create_heap(device, [2u32, 1, 0, 0].as_ptr().cast(), &UNKNOWN, &mut rtv_heap), 0);
            let mut shader_cpu = 0;
            let mut gpu = 0;
            let mut cpu = 0;
            let mut rtv_handle = 0;
            descriptors::cpu_start(shader_heap, &mut shader_cpu);
            descriptors::gpu_start(shader_heap, &mut gpu);
            descriptors::cpu_start(cpu_heap, &mut cpu);
            descriptors::cpu_start(rtv_heap, &mut rtv_handle);
            let uav = [28u32, 5, 0, 1, 2, 0, 0, 0, 0, 0];
            for handle in [shader_cpu, cpu] {
                descriptors::unordered_access(device, texture as usize, 0, uav.as_ptr().cast(), handle);
            }
            let rtv = [28u32, 5, 0, 2, 1, 0];
            descriptors::render_target(device, texture as usize, rtv.as_ptr().cast(), rtv_handle);
            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(command::create_allocator(device, 0, &UNKNOWN, &mut allocator), 0);
            assert_eq!(command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list), 0);
            command::heaps(list, 1, &shader_heap);
            command::clear_uav_float(list, gpu, cpu, texture, &[0.0, 1.0, 0.0, 1.0], 0, ptr::null());
            command::clear_uav_uint(list, gpu, cpu, texture, &[1, 2, 3, 4], 1, &[0, 0, 1, 1]);
            command::clear_uav_float(list, gpu, cpu, texture, &[1.0, 0.0, 0.0, 1.0], 1, &[1, 0, 2, 1]);
            command::clear_render_target(list, rtv_handle, &[0.0, 0.0, 1.0, 1.0], 0, ptr::null());
            command::clear_render_target(list, rtv_handle, &[1.0, 0.0, 0.0, 1.0], 1, &[0, 1, 1, 2]);
            assert_eq!(command::close(list), 0);
            assert!(command::submit(&*device, &*list));
            let mut pixels = [0u32; 4];
            for layer in 0..3 {
                assert_eq!(read_subresource(texture, pixels.as_mut_ptr().cast(), 8, 0, layer, ptr::null()), 0);
                let expected = match layer {
                    0 => [0; 4],
                    1 => [0x04030201, 0xff0000ff, 0xff00ff00, 0xff00ff00],
                    _ => [0xffff0000, 0xffff0000, 0xff0000ff, 0xffff0000],
                };
                assert_eq!(pixels, expected);
            }
            for object in [list, allocator, shader_heap, cpu_heap, rtv_heap, texture, device] {
                release(object);
            }
        }
    }

    #[test]
    fn cpu_texture_subresource_round_trips_an_array_mip_box_with_padded_rows() {
        unsafe {
            let mut device = ptr::null();
            let status = super::super::D3D12CreateDevice(ptr::null(), 0xb000, &super::super::DEVICE, &mut device);
            if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(status, 0);
            let properties = HeapProperties {
                kind: 4, cpu_page: 3, memory_pool: 1, creation_node: 1, visible_nodes: 1,
            };
            let desc = Desc {
                dimension: 3, alignment: 0, width: 8, height: 8, depth: 2, mip_levels: 2,
                format: 28, samples: 1, sample_quality: 0, layout: 0, flags: 0,
            };
            let mut texture = ptr::null();
            assert_eq!(committed(device, &properties, 0, &desc, 0, ptr::null(), &RESOURCE, &mut texture), 0);
            assert_eq!(map(texture, 3, ptr::null(), ptr::null_mut()), 0);
            assert_eq!(map(texture, 4, ptr::null(), ptr::null_mut()), E_INVALIDARG);
            let region = super::super::command::Box3d {
                left: 1, top: 1, front: 0, right: 3, bottom: 3, back: 1,
            };
            let source = [1u8, 2, 3, 4, 5, 6, 7, 8, 99, 99, 99, 99,
                11, 12, 13, 14, 15, 16, 17, 18];
            assert_eq!(write_subresource(texture, 3, &region, source.as_ptr(), 12, 0), 0);
            let mut full = [0xffu8; 64];
            assert_eq!(read_subresource(texture, full.as_mut_ptr(), 16, 0, 3, ptr::null()), 0);
            assert_eq!(&full[20..28], &source[..8]);
            assert_eq!(&full[36..44], &source[12..]);
            assert_eq!(&full[..20], &[0; 20]);
            assert_eq!(read_subresource(texture, full.as_mut_ptr(), 16, 0, 1, ptr::null()), 0);
            assert_eq!(full, [0; 64]);

            let mut allocation = std::mem::MaybeUninit::<AllocationInfo>::uninit();
            allocation_info(device, allocation.as_mut_ptr(), 0, 1, &desc);
            let allocation = allocation.assume_init();
            assert_ne!(allocation.size, u64::MAX);
            let heap_desc = HeapDesc {
                size: allocation.size, alignment: 0, flags: 0,
                properties: HeapProperties { kind: 1, cpu_page: 0, memory_pool: 0, ..properties },
            };
            let mut heap = ptr::null();
            assert_eq!(create_heap(device, &heap_desc, &RESOURCE_HEAP, &mut heap), 0);
            let mut placed_texture = ptr::null();
            assert_eq!(
                placed(device, heap, 0, &desc, 0, ptr::null(), &RESOURCE, &mut placed_texture),
                0,
            );
            let State::Device(state) = &(*device).state else { unreachable!() };
            let Native::Image(source_image) = &object(texture).native else { unreachable!() };
            let Native::Image(placed_image) = &object(placed_texture).native else { unreachable!() };
            {
                let recording = host::command::Recording::new(
                    &state.native, host::adapters()[state.index].family,
                ).unwrap();
                recording.copy_texture_layers(source_image.handle, placed_image.handle, 8, 8, 2, 2);
                assert!(recording.close() && recording.submit(&state.native));
            }
            assert_eq!(write_subresource(texture, 3, &region, [0u8; 16].as_ptr(), 8, 0), 0);
            {
                let recording = host::command::Recording::new(
                    &state.native, host::adapters()[state.index].family,
                ).unwrap();
                recording.copy_texture_layers(placed_image.handle, source_image.handle, 8, 8, 2, 2);
                assert!(recording.close() && recording.submit(&state.native));
            }
            assert_eq!(read_subresource(texture, full.as_mut_ptr(), 16, 0, 3, ptr::null()), 0);
            assert_eq!(&full[20..28], &source[..8]);
            assert_eq!(&full[36..44], &source[12..]);
            super::super::release(placed_texture);
            super::super::release(heap);
            super::super::release(texture);
            super::super::release(device);
        }
    }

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
            let resident: unsafe extern "win64" fn(*const Object, u32, *const *const Object) -> i32 =
                std::mem::transmute(super::super::device_vtable()[34]);
            let mut committed_buffer = ptr::null();
            assert_eq!(committed(
                device, &properties, 0xc0, &desc, 0xac3, ptr::null(), &RESOURCE, &mut committed_buffer,
            ), 0);
            assert_eq!(resident(device, 2, [heap, committed_buffer].as_ptr()), 0);
            assert_eq!(resident(device, 1, &first), E_INVALIDARG);
            assert_eq!(resident(device, 1, ptr::null()), E_INVALIDARG);
            assert_eq!(super::super::release(committed_buffer), 0);
            let local = HeapProperties { kind: 4, cpu_page: 1, memory_pool: 2, ..properties };
            let mut shared_buffer = ptr::null();
            let mut shared_heap = ptr::null();
            assert_eq!(committed(
                device, &properties, 0xc0 | SHARED, &desc, 0xac3, ptr::null(), &RESOURCE, &mut shared_buffer,
            ), E_INVALIDARG);
            assert_eq!(committed(
                device, &local, 0xc0 | SHARED, &desc, 0, ptr::null(), &RESOURCE, &mut shared_buffer,
            ), 0);
            assert_eq!(create_heap(
                device, &HeapDesc { properties: local, flags: 0xc0 | SHARED, ..heap_desc },
                &RESOURCE_HEAP, &mut shared_heap,
            ), 0);
            let mut factory = ptr::null();
            assert_eq!(super::super::CreateDXGIFactory1(&super::super::FACTORY2, &mut factory), 0);
            let shared_luid: unsafe extern "win64" fn(*const Object, usize, *mut u64) -> i32 =
                std::mem::transmute(super::super::factory_vtable()[17]);
            let mut expected_luid = 0;
            super::super::get_luid(device, &mut expected_luid);
            for (object, iid) in [(shared_buffer, RESOURCE), (shared_heap, RESOURCE_HEAP)] {
                let mut handle = 0;
                assert_eq!(super::super::fence::create_shared_handle(
                    device, object, ptr::null(), 0x1000_0000, ptr::null(), &mut handle,
                ), 0);
                assert_eq!(super::super::release(object), 1);
                let mut luid = 0;
                let invalid_call = 0x887a_0001u32 as i32;
                if iid == RESOURCE {
                    assert_eq!(shared_luid(factory, handle, &mut luid), 0);
                    assert_eq!(luid, expected_luid);
                } else {
                    assert_eq!(shared_luid(factory, handle, &mut luid), invalid_call);
                }
                let mut reopened = ptr::null();
                assert_eq!(super::super::fence::open_shared_handle(device, handle, &iid, &mut reopened), 0);
                assert_eq!(reopened, object);
                assert_eq!(crate::storage::CloseHandle(handle), 1);
                assert_eq!(shared_luid(factory, handle, &mut luid), invalid_call);
                assert_eq!(super::super::release(reopened), 0);
            }
            assert_eq!(super::super::release(factory), 0);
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
