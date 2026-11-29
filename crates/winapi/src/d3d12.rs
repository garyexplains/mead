//! Linux DXGI adapter discovery and D3D12 device/queue creation.
mod budget;
mod command;
mod descriptors;
pub(crate) mod debug;
mod fence;
pub(crate) use fence::{close_shared_handle, contains_shared_handle, duplicate_shared_handle, is_shared_handle};
mod graphics;
mod host;

pub(crate) fn display_adapter_identity() -> Option<(&'static str, u32, u32)> {
    let adapters = host::adapters();
    let index = display::primary_adapter().unwrap_or(0);
    let adapter = adapters.get(index)?;
    Some((&adapter.name, adapter.vendor, adapter.device))
}

pub(crate) mod d3d11;
pub(crate) mod d3d11_interop;
pub(crate) mod dcomp;
pub(crate) use host::read_present_image;
pub(crate) mod indirect_shader;
mod object;
mod pipeline;
mod resource;
mod root;
mod signature;
mod swapchain;
pub(crate) mod ui_shader;
pub(crate) use root::{
    D3D12CreateRootSignatureDeserializer, D3D12CreateVersionedRootSignatureDeserializer,
    D3D12SerializeRootSignature, D3D12SerializeVersionedRootSignature,
};

use std::{
    ptr,
    sync::{Arc, OnceLock},
};

const E_NOTIMPL: i32 = 0x80004001_u32 as i32;
const E_NOINTERFACE: i32 = 0x80004002_u32 as i32;
const E_POINTER: i32 = 0x80004003_u32 as i32;
const E_INVALIDARG: i32 = 0x80070057_u32 as i32;
const DXGI_NOT_FOUND: i32 = 0x887a0002_u32 as i32;
const DXGI_UNSUPPORTED: i32 = 0x887a0004_u32 as i32;

#[repr(C)]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct Guid(u32, u16, u16, [u8; 8]);
const UNKNOWN: Guid = Guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const FACTORY: Guid = Guid(
    0x7b7166ec,
    0x21c7,
    0x44ae,
    [0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69],
);
const FACTORY1: Guid = Guid(
    0x770aae78,
    0xf26f,
    0x4dba,
    [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
);
const FACTORY2: Guid = Guid(
    0x50c83a1c,
    0xe072,
    0x4c48,
    [0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0],
);
const FACTORY3: Guid = Guid(
    0x25483823,
    0xcd46,
    0x4c7d,
    [0x86, 0xca, 0x47, 0xaa, 0x95, 0xb8, 0x37, 0xbd],
);
const FACTORY4: Guid = Guid(
    0x1bc6ea02,
    0xef36,
    0x464f,
    [0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a],
);
const FACTORY5: Guid = Guid(
    0x7632e1f5,
    0xee65,
    0x4dca,
    [0x87, 0xfd, 0x84, 0xcd, 0x75, 0xf8, 0x83, 0x8d],
);
const FACTORY6: Guid = Guid(
    0xc1b6694f,
    0xff09,
    0x44a9,
    [0xb0, 0x3c, 0x77, 0x90, 0x0a, 0x0a, 0x1d, 0x17],
);
const ADAPTER: Guid = Guid(
    0x2411e7e1,
    0x12ac,
    0x4ccf,
    [0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0],
);
const ADAPTER1: Guid = Guid(
    0x29038f61,
    0x3839,
    0x4626,
    [0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05],
);
const ADAPTER2: Guid = Guid(
    0x0aa1ae0a,
    0xfa0e,
    0x4b84,
    [0x86, 0x44, 0xe0, 0x5f, 0xf8, 0xe5, 0xac, 0xb5],
);
const ADAPTER3: Guid = Guid(
    0x645967a4,
    0x1392,
    0x4310,
    [0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd],
);
const ADAPTER4: Guid = Guid(
    0x3c8d99d1,
    0x4fbf,
    0x4181,
    [0xa8, 0x2c, 0xaf, 0x66, 0xbf, 0x7b, 0xd2, 0x4e],
);
const DEVICE: Guid = Guid(
    0x189819f1,
    0x1db6,
    0x4b57,
    [0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7],
);
const QUEUE: Guid = Guid(
    0x0ec870a6,
    0x5d7e,
    0x4c22,
    [0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed],
);

#[repr(C)]
pub(crate) struct Object {
    vtable: usize,
    state: State,
    private_data: object::PrivateData,
}

enum State {
    Factory(FactoryState),
    Adapter(usize, Arc<Object>, std::sync::Mutex<NotificationSubscriptions>),
    Output(Arc<Object>),
    Device(Device),
    Queue(Arc<Object>, QueueDesc, Arc<fence::QueueWork>),
    DescriptorHeap(descriptors::Heap),
    RootSignature(root::Root),
    Resource(resource::Resource),
    ResourceHeap(resource::Heap),
    SwapChain(swapchain::Chain),
    Fence(fence::Fence),
    CommandAllocator(Arc<Object>, u32),
    CommandSignature(signature::Signature),
    QueryHeap(query_heap::Heap),
    ComputePipeline(pipeline::Pipeline),
    GraphicsPipeline(graphics::Pipeline),
    CommandList(command::List, u32),
}

#[derive(Default)]
struct FactoryState {
    flags: u32,
    window: std::sync::atomic::AtomicUsize,
    stereo: std::sync::Mutex<NotificationSubscriptions>,
    occlusion: Arc<std::sync::Mutex<NotificationSubscriptions>>,
}

#[derive(Default)]
struct NotificationSubscriptions {
    next: u32,
    listeners: std::collections::HashMap<u32, NotificationListener>,
}

enum NotificationListener {
    Window { hwnd: usize, message: u32 },
    Event(usize),
    OcclusionEvent { original: usize, duplicate: usize },
}

impl Drop for NotificationListener {
    fn drop(&mut self) {
        match *self {
            Self::Event(handle) | Self::OcclusionEvent { duplicate: handle, .. } => {
                crate::sync::close_sync_handle(handle);
            }
            Self::Window { .. } => {}
        }
    }
}

struct Device {
    index: usize,
    native: host::Device,
    descriptors: descriptors::Store,
    addresses: resource::Addresses,
    queue_lock: std::sync::Mutex<()>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct QueueDesc {
    kind: u32,
    priority: i32,
    flags: u32,
    node_mask: u32,
}

#[repr(C)]
struct AdapterDesc {
    description: [u16; 128],
    vendor: u32,
    device: u32,
    subsystem: u32,
    revision: u32,
    dedicated_video: usize,
    dedicated_system: usize,
    shared_system: usize,
    luid: u64,
}

#[repr(C)]
struct AdapterDesc1 {
    base: AdapterDesc,
    flags: u32,
}

impl Object {
    fn supports(state: &State, iid: &Guid) -> bool {
        *iid == UNKNOWN
            || match state {
                State::Factory(_) => [
                    FACTORY,
                    FACTORY1,
                    FACTORY2,
                    FACTORY3,
                    FACTORY4,
                    FACTORY5,
                    FACTORY6,
                    swapchain::DXGI_OBJECT,
                ]
                .contains(iid),
                State::Adapter(..) => adapter_supports(iid),
                State::Output(_) => display::supports(iid),
                State::Device(_) => [DEVICE, descriptors::OBJECT].contains(iid),
                State::Queue(..) => *iid == QUEUE,
                State::DescriptorHeap(_) => descriptors::supports(iid),
                State::RootSignature(_) => root::supports(iid),
                State::Resource(_) => resource::supports(iid),
                State::ResourceHeap(_) => resource::heap_supports(iid),
                State::SwapChain(_) => swapchain::supports(iid),
                State::Fence(_) => fence::supports(iid),
                State::CommandAllocator(..) => command::supports_allocator(iid),
                State::CommandSignature(_) => signature::supports(iid),
                State::QueryHeap(_) => query_heap::supports(iid),
                State::ComputePipeline(_) | State::GraphicsPipeline(_) => pipeline::supports(iid),
                State::CommandList(..) => command::supports_list(iid),
            }
    }

    fn new_ptr(state: State) -> *const Self {
        let vtable = match &state {
            State::Factory(_) => factory_vtable(),
            State::Adapter(..) => adapter_vtable(),
            State::Output(_) => display::vtable(),
            State::Device(_) => device_vtable(),
            State::Queue(..) => queue_vtable(),
            State::DescriptorHeap(_) => descriptor_heap_vtable(),
            State::RootSignature(_) => root_signature_vtable(),
            State::Resource(_) => resource_vtable(),
            State::ResourceHeap(_) => resource_heap_vtable(),
            State::SwapChain(_) => swapchain_vtable(),
            State::Fence(_) => fence_vtable(),
            State::CommandAllocator(..) => command_allocator_vtable(),
            State::CommandSignature(_) => command_signature_vtable(),
            State::QueryHeap(_) => query_heap_vtable(),
            State::ComputePipeline(_) => compute_pipeline_vtable(),
            State::GraphicsPipeline(_) => graphics_pipeline_vtable(),
            State::CommandList(..) => command_list_vtable(),
        };
        Arc::into_raw(Arc::new(Self {
            vtable: vtable.as_ptr() as usize,
            state,
            private_data: Default::default(),
        }))
    }
}

unsafe fn output(out: *mut *const Object) -> Result<(), i32> {
    if out.is_null() {
        return Err(E_POINTER);
    }
    unsafe { out.write(ptr::null()) };
    Ok(())
}

unsafe extern "win64" fn query(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if !Object::supports(unsafe { &(*this).state }, unsafe { &*iid }) {
        mead_rt::log!(format_args!(
            "DXGI/D3D12 QueryInterface: unsupported IID {:x?}",
            unsafe { &*iid }
        ));
        return E_NOINTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write(this);
    }
    0
}

unsafe extern "win64" fn add_ref(this: *const Object) -> u32 {
    unsafe {
        Arc::increment_strong_count(this);
        if let Some(count) = update_resource_refs(&*this, |count| count + 1) {
            return count;
        }
        let reference = std::mem::ManuallyDrop::new(Arc::from_raw(this));
        Arc::strong_count(&reference) as u32
    }
}

unsafe extern "win64" fn release(this: *const Object) -> u32 {
    let reference = unsafe { Arc::from_raw(this) };
    if let Some(count) = update_resource_refs(&reference, |count| count.saturating_sub(1)) {
        if count == 0 {
            let State::Resource(resource) = &reference.state else {
                unreachable!()
            };
            resource.retire_placement();
        }
        return count;
    }
    Arc::strong_count(&reference).saturating_sub(1) as u32
}

fn update_resource_refs(object: &Object, update: impl Fn(u32) -> u32) -> Option<u32> {
    let State::Resource(resource) = &object.state else {
        return None;
    };
    // Command recordings retain native objects internally. Only COM references
    // keep guest heap regions reserved or prevent DXGI from replacing its buffers.
    use std::sync::atomic::Ordering::Relaxed;
    resource
        .guest_refs
        .try_update(Relaxed, Relaxed, |count| {
            (count != u32::MAX).then(|| update(count))
        })
        .ok()
        .map(update)
}

extern "win64" fn unsupported() -> i32 {
    E_NOTIMPL
}
extern "win64" fn zero() -> u32 {
    0
}
extern "win64" fn one() -> u32 {
    1
}

fn vtable<const N: usize>(entries: &[(usize, usize)]) -> [usize; N] {
    let mut table = [unsupported as *const () as usize; N];
    table[0] = query as *const () as usize;
    table[1] = add_ref as *const () as usize;
    table[2] = release as *const () as usize;
    for &(slot, address) in entries {
        table[slot] = address;
    }
    table
}

fn d3d_vtable<const N: usize>(entries: &[(usize, usize)]) -> [usize; N] {
    let mut table = vtable(entries);
    table[3] = object::get as *const () as usize;
    table[4] = object::set as *const () as usize;
    table[5] = object::set_interface as *const () as usize;
    table[6] = object::set_name as *const () as usize;
    table
}

macro_rules! slots {
    ($($slot:literal => $function:path),* $(,)?) => {
        &[$(($slot, $function as *const () as usize)),*]
    };
}

mod display;
mod query_heap;

fn factory_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 30]> = OnceLock::new();
    TABLE.get_or_init(|| {
        vtable(slots!(
            3 => object::set, 4 => object::set_interface, 5 => object::get,
            6 => factory_get_parent, 7 => enum_adapters,
            8 => swapchain::associate_window, 9 => swapchain::associated_window,
            10 => swapchain::create_legacy, 12 => enum_adapters,
            13 => one,
            14 => zero,
            15 => swapchain::create_for_hwnd, 16 => swapchain::create_for_core_window,
            17 => fence::shared_resource_adapter_luid,
            18 => register_stereo_window, 19 => register_stereo_event,
            20 => unregister_stereo,
            25 => factory_creation_flags,
            26 => enum_adapter_by_luid, 27 => enum_warp_adapter,
            21 => register_occlusion_window, 22 => register_occlusion_event,
            23 => unregister_occlusion,
        28 => factory_check_feature,
        29 => enum_by_preference,
        ))
    })
}

fn swapchain_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 40]> = OnceLock::new();
    TABLE.get_or_init(|| vtable(slots!(
        3 => object::set, 4 => object::set_interface, 5 => object::get,
        6 => swapchain::get_parent, 7 => swapchain::get_device,
        8 => swapchain::present, 9 => swapchain::get_buffer, 10 => swapchain::fullscreen,
        11 => swapchain::get_fullscreen, 12 => swapchain::get_legacy_desc, 13 => swapchain::resize,
        14 => swapchain::resize_target, 15 => swapchain::containing_output, 16 => swapchain::frame_statistics, 17 => swapchain::present_count, 18 => swapchain::get_desc,
        19 => swapchain::get_fullscreen_desc, 20 => swapchain::get_hwnd,
        21 => swapchain::get_core_window, 22 => swapchain::present1,
        23 => zero, 24 => swapchain::get_restricted_output, 25 => swapchain::set_background,
        26 => swapchain::get_background, 27 => swapchain::set_rotation,
        28 => swapchain::get_rotation, 29 => swapchain::set_source_size,
        30 => swapchain::get_source_size, 31 => swapchain::set_maximum_latency,
        32 => swapchain::maximum_latency, 33 => swapchain::waitable,
        34 => swapchain::set_matrix_transform, 35 => swapchain::get_matrix_transform,
        36 => swapchain::current,
        37 => swapchain::check_color_space, 38 => swapchain::set_color_space, 39 => swapchain::resize1,
    )))
}

fn adapter_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 19]> = OnceLock::new();
    TABLE.get_or_init(|| {
        vtable(slots!(
            3 => object::set, 4 => object::set_interface, 5 => object::get,
            6 => adapter_get_parent, 7 => display::enumerate, 8 => get_desc,
            9 => check_adapter_interface_support, 10 => get_desc1, 11 => get_desc_extended,
            12 => register_protection_teardown, 13 => unregister_protection_teardown,
            14 => query_video_memory, 15 => set_video_memory_reservation,
            16 => budget::register, 17 => budget::unregister, 18 => get_desc_extended,
        ))
    })
}

macro_rules! trace {
    ($message:expr) => {
        if mead_rt::trace_enabled("MEAD_TRACE_D3D12") {
            mead_rt::log!($message);
        }
    };
}
use trace;

fn device_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 44]> = OnceLock::new();
    TABLE.get_or_init(|| {
        d3d_vtable(slots!(
            7 => one, 8 => create_queue, 9 => command::create_allocator,
            10 => graphics::create, 11 => pipeline::create, 12 => command::create_list, 13 => device_check_feature,
            14 => descriptors::create_heap, 15 => descriptors::increment, 16 => root::create,
            17 => descriptors::constant_buffer, 18 => descriptors::shader_resource,
            19 => descriptors::unordered_access, 20 => descriptors::render_target,
            21 => descriptors::depth_stencil, 22 => descriptors::sampler,
            23 => descriptors::copy_ranges, 24 => descriptors::copy_simple,
            25 => resource::allocation_info, 26 => resource::custom_heap_properties,
            27 => resource::committed, 28 => resource::create_heap, 29 => resource::placed,
            31 => fence::create_shared_handle, 32 => fence::open_shared_handle, 33 => fence::open_shared_handle_by_name,
            34 => make_resident,
            36 => fence::create, 37 => get_device_removed_reason, 38 => resource::copyable_footprints,
            39 => query_heap::create, 40 => set_stable_power_state, 41 => signature::create, 43 => get_luid,
        ))
    })
}

fn descriptor_heap_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 11]> = OnceLock::new();
    TABLE.get_or_init(|| {
        d3d_vtable(slots!(
            7 => descriptors::get_device, 8 => descriptors::get_desc,
            9 => descriptors::cpu_start, 10 => descriptors::gpu_start,
        ))
    })
}

unsafe extern "win64" fn get_device_removed_reason(this: *const Object) -> i32 {
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    device.native.removed_reason()
}

unsafe extern "win64" fn set_stable_power_state(this: *const Object, enable: i32) -> i32 {
    let removed = unsafe { get_device_removed_reason(this) };
    if removed != 0 {
        return removed;
    }
    // Vulkan does not expose clock control. The default power policy is
    // already active, so disabling stable power requires no host changes.
    if enable == 0 { 0 } else { E_NOTIMPL }
}

unsafe extern "win64" fn make_resident(
    this: *const Object, count: u32, objects: *const *const Object,
) -> i32 {
    if count != 0 && objects.is_null() {
        return E_INVALIDARG;
    }
    let removed = unsafe { get_device_removed_reason(this) };
    if removed != 0 {
        return removed;
    }
    for index in 0..count as usize {
        let object = unsafe { objects.add(index).read_unaligned() };
        if object.is_null() {
            return E_INVALIDARG;
        }
        let table = unsafe { object.cast::<usize>().read() };
        type GetDevice = unsafe extern "win64" fn(*const Object, *const Guid, *mut *const Object) -> i32;
        let get_device: GetDevice = if table == resource_vtable().as_ptr() as usize {
            let State::Resource(resource) = (unsafe { &(*object).state }) else {
                return E_INVALIDARG;
            };
            if !resource.owns_allocation() {
                return E_INVALIDARG;
            }
            resource::get_device
        } else if table == resource_heap_vtable().as_ptr() as usize {
            resource::heap_device
        } else if table == descriptor_heap_vtable().as_ptr() as usize {
            descriptors::get_device
        } else if table == query_heap_vtable().as_ptr() as usize {
            query_heap::get_device
        } else {
            return E_INVALIDARG;
        };
        let mut owner = ptr::null();
        let status = unsafe { get_device(object, &DEVICE, &mut owner) };
        if status < 0 {
            return status;
        }
        unsafe { release(owner) };
        if !ptr::eq(owner, this) {
            return E_INVALIDARG;
        }
    }
    // These objects retain their Vulkan allocations for their lifetime.
    0
}

fn resource_heap_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => resource::heap_device, 8 => resource::heap_desc)))
}

fn resource_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 15]> = OnceLock::new();
    TABLE.get_or_init(|| {
        d3d_vtable(slots!(
            7 => resource::get_device, 8 => resource::map, 9 => resource::unmap,
            10 => resource::get_desc, 11 => resource::address,
            12 => resource::write_subresource, 13 => resource::read_subresource,
            14 => resource::get_heap,
        ))
    })
}

fn root_signature_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 8]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => root::get_device)))
}

fn command_signature_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 8]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => signature::get_device)))
}

fn query_heap_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 8]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => query_heap::get_device)))
}

fn graphics_pipeline_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => graphics::get_device, 8 => get_cached_pipeline_blob)))
}

fn compute_pipeline_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => pipeline::get_device, 8 => get_cached_pipeline_blob)))
}

unsafe extern "win64" fn get_cached_pipeline_blob(
    this: *const Object, out: *mut *mut crate::d3dcompiler::Blob,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let cache = match unsafe { &(*this).state } {
        State::ComputePipeline(pipeline) => &pipeline.cache,
        State::GraphicsPipeline(pipeline) => &pipeline.cache,
        _ => return E_INVALIDARG,
    };
    let Some(cache) = cache else { return 0x8000_4005u32 as i32 };
    unsafe { out.write_unaligned(crate::d3dcompiler::Blob::from_bytes(cache.clone())) };
    0
}

fn command_allocator_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE
        .get_or_init(|| d3d_vtable(slots!(7 => command::get_device, 8 => command::reset_allocator)))
}

fn command_list_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 67]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = d3d_vtable(slots!(
            7 => command::get_device, 8 => command::get_type, 9 => command::close,
            10 => command::reset, 11 => command::clear_state, 12 => command::draw, 13 => command::draw_indexed, 14 => command::dispatch, 15 => command::copy_buffer, 16 => command::copy_texture, 17 => command::copy_resource, 19 => command::resolve_subresource, 20 => command::set_topology, 21 => command::set_viewports, 22 => command::set_scissors, 23 => command::set_blend_factor, 25 => command::set_pipeline, 26 => command::resource_barriers, 28 => command::heaps, 29 => command::compute_root,
            30 => command::graphics_root, 31 => command::compute_table, 32 => command::graphics_table,
            33 => command::compute_constant, 34 => command::graphics_constant,
            35 => command::compute_constants, 36 => command::graphics_constants,
            37 => command::compute_root_cbv, 38 => command::graphics_root_cbv,
            39 => command::compute_root_srv, 40 => command::graphics_root_srv,
            41 => command::compute_root_uav, 42 => command::graphics_root_uav, 43 => command::set_indices, 44 => command::set_vertices, 46 => command::set_targets, 48 => command::clear_render_target, 49 => command::clear_uav_uint, 50 => command::clear_uav_float, 51 => command::discard_resource, 52 => command::begin_query, 53 => command::end_query, 54 => command::resolve_query_data, 59 => command::execute_indirect,
            56 => set_marker, 57 => begin_event, 58 => end_event,
            64 => command::resolve_subresource_region, 66 => command::write_buffer_immediate,
        ));
        for slot in [18, 24, 27, 45, 47].into_iter().chain([55]).chain(60..64).chain([65]) {
            table[slot] = command::unsupported as *const () as usize;
        }
        table
    })
}

fn fence_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 12]> = OnceLock::new();
    TABLE.get_or_init(|| {
        d3d_vtable(slots!(
            7 => fence::get_device, 8 => fence::completed, 9 => fence::on_completion,
            10 => fence::signal, 11 => fence::creation_flags,
        ))
    })
}

fn queue_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 19]> = OnceLock::new();
    TABLE.get_or_init(|| {
        d3d_vtable(slots!(
            7 => queue_device, 10 => command::execute,
            11 => set_marker, 12 => begin_event, 13 => end_event, 14 => fence::queue_signal,
            15 => fence::queue_wait, 16 => queue_timestamp_frequency, 17 => queue_clock_calibration, 18 => queue_desc,
        ))
    })
}

unsafe fn trace_event(
    event: &str,
    this: *const Object,
    metadata: u32,
    data: *const u8,
    size: u32,
) {
    if !mead_rt::trace_enabled("MEAD_TRACE_D3D12") {
        return;
    }
    // PIX event payloads are opaque. Limit the preview in the diagnostic log.
    let preview = if data.is_null() || size == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(data, size.min(64) as usize) }
    };
    mead_rt::log!(format_args!(
        "D3D12 {event} object={this:p} metadata={metadata:#x} size={size} payload={preview:02x?}"
    ));
}

unsafe extern "win64" fn set_marker(
    this: *const Object, metadata: u32, data: *const u8, size: u32,
) {
    unsafe { trace_event("SetMarker", this, metadata, data, size) };
}

unsafe extern "win64" fn begin_event(
    this: *const Object, metadata: u32, data: *const u8, size: u32,
) {
    unsafe { trace_event("BeginEvent", this, metadata, data, size) };
}

extern "win64" fn end_event(this: *const Object) {
    trace!(format_args!("D3D12 EndEvent object={this:p}"));
}

pub(crate) unsafe extern "win64" fn CreateDXGIFactory1(
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    unsafe { CreateDXGIFactory2(0, iid, out) }
}

unsafe extern "win64" fn factory_get_parent(
    _: *const Object,
    _: *const Guid,
    out: *mut *const Object,
) -> i32 {
    match unsafe { output(out) } {
        Ok(()) => E_NOINTERFACE,
        Err(error) => error,
    }
}

pub(crate) unsafe extern "win64" fn CreateDXGIFactory2(
    flags: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    const DXGI_CREATE_FACTORY_DEBUG: u32 = 1;
    if flags & !DXGI_CREATE_FACTORY_DEBUG != 0 || iid.is_null() {
        return E_INVALIDARG;
    }
    let factory = State::Factory(FactoryState { flags, ..FactoryState::default() });
    if !Object::supports(&factory, unsafe { &*iid }) {
        mead_rt::log!(format_args!(
            "CreateDXGIFactory2: unsupported IID {:x?}",
            unsafe { &*iid }
        ));
        return E_NOINTERFACE;
    }
    unsafe { out.write(Object::new_ptr(factory)) };
    0
}

unsafe extern "win64" fn factory_creation_flags(this: *const Object) -> u32 {
    let State::Factory(factory) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    factory.flags
}

fn register_stereo(factory: &FactoryState, listener: NotificationListener) -> u32 {
    // Windowed stereo is permanently disabled on the current presentation backend.
    register_notification(&factory.stereo, listener)
}

fn register_notification(registry: &std::sync::Mutex<NotificationSubscriptions>, listener: NotificationListener) -> u32 {
    let mut state = registry.lock().unwrap();
    if let NotificationListener::OcclusionEvent { original, .. } = &listener {
        if state.listeners.values().any(|entry| {
            matches!(entry, NotificationListener::OcclusionEvent { original: existing, .. } if existing == original)
        }) {
            return 0;
        }
    }
    let cookie = loop {
        state.next = state.next.wrapping_add(1).max(1);
        if !state.listeners.contains_key(&state.next) {
            break state.next;
        }
    };
    state.listeners.insert(cookie, listener);
    cookie
}

unsafe extern "win64" fn register_protection_teardown(
    this: *const Object, event: usize, out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    let State::Adapter(_, _, subscriptions) = (unsafe { &(*this).state }) else {
        return E_INVALIDARG;
    };
    let event = match crate::sync::duplicate_event_for_signal(event) {
        Ok(event) => event,
        Err(error) => return (0x8007_0000 | error) as i32,
    };
    // The backend currently exposes no protected sessions, so there is no
    // protection teardown producer. Keep the registration until removal.
    let cookie = register_notification(subscriptions, NotificationListener::Event(event));
    unsafe { out.write_unaligned(cookie) };
    0
}

unsafe extern "win64" fn unregister_protection_teardown(this: *const Object, cookie: u32) {
    if let State::Adapter(_, _, subscriptions) = unsafe { &(*this).state } {
        subscriptions.lock().unwrap().listeners.remove(&cookie);
    }
}

unsafe extern "win64" fn register_stereo_window(
    this: *const Object, hwnd: usize, message: u32, out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    if crate::user32::IsWindow(hwnd) == 0 {
        return E_INVALIDARG;
    }
    let State::Factory(factory) = (unsafe { &(*this).state }) else { return E_INVALIDARG };
    let cookie = register_stereo(factory, NotificationListener::Window { hwnd, message });
    unsafe { out.write_unaligned(cookie) };
    0
}

unsafe extern "win64" fn register_stereo_event(this: *const Object, event: usize, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    let State::Factory(factory) = (unsafe { &(*this).state }) else { return E_INVALIDARG };
    let event = match crate::sync::duplicate_event_for_signal(event) {
        Ok(handle) => handle,
        Err(error) => return (0x8007_0000 | error) as i32,
    };
    let cookie = register_stereo(factory, NotificationListener::Event(event));
    unsafe { out.write_unaligned(cookie) };
    0
}

unsafe extern "win64" fn unregister_stereo(this: *const Object, cookie: u32) {
    if let State::Factory(factory) = unsafe { &(*this).state } {
        factory.stereo.lock().unwrap().listeners.remove(&cookie);
    }
}

static OCCLUSION_FACTORIES: std::sync::Mutex<Vec<std::sync::Weak<std::sync::Mutex<NotificationSubscriptions>>>> =
    std::sync::Mutex::new(Vec::new());

unsafe extern "win64" fn register_occlusion_window(
    this: *const Object, hwnd: usize, message: u32, out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    if crate::user32::IsWindow(hwnd) == 0 {
        return 0x887a_0001u32 as i32;
    }
    unsafe { register_occlusion(this, NotificationListener::Window { hwnd, message }, out) }
}

unsafe extern "win64" fn register_occlusion_event(
    this: *const Object, event: usize, out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    let Ok(handle) = crate::sync::duplicate_event_for_signal(event) else {
        return 0x887a_0001u32 as i32;
    };
    unsafe { register_occlusion(this, NotificationListener::OcclusionEvent { original: event, duplicate: handle }, out) }
}

unsafe fn register_occlusion(this: *const Object, listener: NotificationListener, out: *mut u32) -> i32 {
    let State::Factory(factory) = (unsafe { &(*this).state }) else { return E_INVALIDARG };
    let mut factories = OCCLUSION_FACTORIES.lock().unwrap();
    let weak = Arc::downgrade(&factory.occlusion);
    factories.retain(|entry| entry.strong_count() != 0);
    if !factories.iter().any(|entry| entry.ptr_eq(&weak)) {
        factories.push(weak);
    }
    let cookie = register_notification(&factory.occlusion, listener);
    if cookie == 0 {
        return 0x887a_0001u32 as i32;
    }
    unsafe { out.write_unaligned(cookie) };
    0
}

unsafe extern "win64" fn unregister_occlusion(this: *const Object, cookie: u32) {
    if let State::Factory(factory) = unsafe { &(*this).state } {
        factory.occlusion.lock().unwrap().listeners.remove(&cookie);
    }
}

pub(crate) fn notify_occlusion_change() {
    OCCLUSION_FACTORIES.lock().unwrap().retain(|entry| {
        let Some(subscriptions) = entry.upgrade() else { return false };
        for listener in subscriptions.lock().unwrap().listeners.values() {
            match *listener {
                NotificationListener::Window { hwnd, message } => {
                    crate::user32::PostMessageW(hwnd, message, 0, 0);
                }
                NotificationListener::Event(handle) | NotificationListener::OcclusionEvent { duplicate: handle, .. } => {
                    crate::sync::SetEvent(handle);
                }
            }
        }
        true
    });
}

fn adapter_supports(iid: &Guid) -> bool {
    [UNKNOWN, ADAPTER, ADAPTER1, ADAPTER2, ADAPTER3, ADAPTER4, swapchain::DXGI_OBJECT]
        .contains(iid)
}

unsafe fn retain_object(object: *const Object) -> Arc<Object> {
    unsafe {
        Arc::increment_strong_count(object);
        Arc::from_raw(object)
    }
}

unsafe extern "win64" fn adapter_get_parent(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::Adapter(_, factory, _) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    unsafe { query(Arc::as_ptr(factory), iid, out) }
}

unsafe extern "win64" fn enum_warp_adapter(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let Some(iid) = (unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if !adapter_supports(iid) {
        return E_NOINTERFACE;
    }
    let Some(index) = host::adapters().iter().position(|adapter| adapter.kind == 4) else {
        return DXGI_NOT_FOUND;
    };
    unsafe { enum_adapters(this, index as u32, out) }
}

unsafe extern "win64" fn enum_adapters(
    this: *const Object,
    index: u32,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if host::adapters().get(index as usize).is_none() {
        return DXGI_NOT_FOUND;
    }
    unsafe {
        let factory = retain_object(this);
        out.write(Object::new_ptr(State::Adapter(index as usize, factory, Default::default())));
    }
    0
}

unsafe extern "win64" fn enum_adapter_by_luid(
    this: *const Object,
    luid: u64,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if !adapter_supports(unsafe { &*iid }) {
        return E_NOINTERFACE;
    }
    let Some(index) = luid
        .checked_sub(1)
        .and_then(|value| u32::try_from(value).ok())
    else {
        return DXGI_NOT_FOUND;
    };
    unsafe { enum_adapters(this, index, out) }
}

unsafe extern "win64" fn factory_check_feature(
    _: *const Object,
    feature: u32,
    data: *mut u32,
    size: u32,
) -> i32 {
    if feature != 0 || size != 4 || data.is_null() {
        return E_INVALIDARG;
    }
    // The X11 backend can present immediately without waiting for vblank.
    unsafe { data.write_unaligned(1) };
    0
}

unsafe extern "win64" fn enum_by_preference(
    this: *const Object,
    index: u32,
    preference: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if iid.is_null() || preference > 2 {
        return E_INVALIDARG;
    }
    if !adapter_supports(unsafe { &*iid }) {
        return E_NOINTERFACE;
    }
    let mut adapters: Vec<_> = host::adapters().iter().enumerate().collect();
    if preference != 0 {
        let preferred_kind = if preference == 1 { 1 } else { 2 };
        adapters.sort_by_key(|(_, adapter)| (adapter.kind == 4, adapter.kind != preferred_kind));
    }
    let Some((index, _)) = adapters.get(index as usize) else {
        return DXGI_NOT_FOUND;
    };
    unsafe { enum_adapters(this, *index as u32, out) }
}

fn adapter_desc(this: &Object) -> AdapterDesc1 {
    let State::Adapter(index, ..) = this.state else {
        unreachable!()
    };
    let adapter = &host::adapters()[index];
    let mut description = [0; 128];
    for (slot, code) in description[..127]
        .iter_mut()
        .zip(adapter.name.encode_utf16())
    {
        *slot = code;
    }
    AdapterDesc1 {
        base: AdapterDesc {
            description,
            vendor: adapter.vendor,
            device: adapter.device,
            subsystem: 0,
            revision: 0,
            dedicated_video: if adapter.kind == 2 {
                adapter.local_memory as usize
            } else {
                0
            },
            dedicated_system: 0,
            shared_system: if adapter.kind == 2 {
                adapter.nonlocal_memory as usize
            } else {
                adapter.local_memory.saturating_add(adapter.nonlocal_memory) as usize
            },
            luid: index as u64 + 1,
        },
        flags: if adapter.kind == 4 { 2 } else { 0 },
    }
}

unsafe extern "win64" fn get_desc(this: *const Object, out: *mut AdapterDesc) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(adapter_desc(&*this).base) };
    0
}

unsafe extern "win64" fn check_adapter_interface_support(
    _: *const Object,
    iid: *const Guid,
    _driver_version: *mut i64,
) -> i32 {
    if iid.is_null() {
        return E_INVALIDARG;
    }
    // This legacy query covers Windows user-mode driver interfaces.
    // Mead's Vulkan adapters expose no Windows driver binary or version.
    DXGI_UNSUPPORTED
}

unsafe extern "win64" fn get_desc1(this: *const Object, out: *mut AdapterDesc1) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(adapter_desc(&*this)) };
    0
}

#[repr(C)]
struct ExtendedAdapterDesc {
    base: AdapterDesc,
    flags: u32,
    graphics_preemption: u32,
    compute_preemption: u32,
}

unsafe extern "win64" fn get_desc_extended(
    this: *const Object,
    out: *mut ExtendedAdapterDesc,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let desc = adapter_desc(unsafe { &*this });
    unsafe {
        out.write(ExtendedAdapterDesc {
            base: desc.base,
            flags: desc.flags,
            graphics_preemption: 0,
            compute_preemption: 0,
        })
    };
    0
}

unsafe extern "win64" fn query_video_memory(
    this: *const Object,
    node: u32,
    segment: u32,
    out: *mut [u64; 4],
) -> i32 {
    if node != 0 || segment > 1 || out.is_null() {
        return E_INVALIDARG;
    }
    let State::Adapter(index, ..) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let adapter = &host::adapters()[*index];
    let budget = budget::query(*index)[segment as usize];
    use std::sync::atomic::Ordering::Relaxed;
    let usage = adapter.memory_usage[segment as usize].load(Relaxed);
    let reservation = adapter.memory_reservation[segment as usize].load(Relaxed);
    unsafe { out.write_unaligned([budget, usage, budget.saturating_sub(reservation), reservation]) };
    0
}

unsafe extern "win64" fn set_video_memory_reservation(
    this: *const Object,
    node: u32,
    segment: u32,
    reservation: u64,
) -> i32 {
    if node != 0 || segment > 1 {
        return E_INVALIDARG;
    }
    let State::Adapter(index, ..) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let adapter = &host::adapters()[*index];
    if reservation > budget::query(*index)[segment as usize] {
        return DXGI_UNSUPPORTED;
    }
    // DXGI reservations are application working-set hints. Vulkan provides
    // no equivalent OS reservation, so preserve the hint across adapter views.
    adapter.memory_reservation[segment as usize]
        .store(reservation, std::sync::atomic::Ordering::Relaxed);
    0
}

pub(crate) unsafe extern "win64" fn D3D12CreateDevice(
    adapter: *const Object,
    min_feature_level: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write(ptr::null()) };
    }
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if ![UNKNOWN, DEVICE].contains(unsafe { &*iid }) {
        return E_NOINTERFACE;
    }
    if min_feature_level != 0xb000 {
        return DXGI_UNSUPPORTED;
    }
    let index = if adapter.is_null() {
        0
    } else {
        // An IUnknown from another implementation has only its own vtable contract.
        if unsafe { adapter.cast::<usize>().read() } != adapter_vtable().as_ptr() as usize {
            return E_INVALIDARG;
        }
        let State::Adapter(index, ..) = (unsafe { &(*adapter).state }) else {
            return E_INVALIDARG;
        };
        *index
    };
    let Some(adapter) = host::adapters().get(index) else {
        return DXGI_UNSUPPORTED;
    };
    let Some(native) = host::Device::new(adapter) else {
        return DXGI_UNSUPPORTED;
    };
    if out.is_null() {
        return 1;
    } // Capability probe.
    unsafe {
        out.write(Object::new_ptr(State::Device(Device {
            index,
            native,
            descriptors: Default::default(),
            addresses: Default::default(),
            queue_lock: Default::default(),
        })))
    };
    0
}

#[repr(C)]
struct FeatureLevels {
    count: u32,
    requested: *const u32,
    supported: u32,
}

unsafe extern "win64" fn device_check_feature(
    this: *const Object,
    feature: u32,
    data: *mut u8,
    size: u32,
) -> i32 {
    if data.is_null() {
        return E_INVALIDARG;
    }
    match (feature, size) {
        (0, 60) => {
            let State::Device(device) = (unsafe { &(*this).state }) else {
                unreachable!();
            };
            let mut options = [0u32; 15];
            if device
                .native
                .indexing
                .is_some_and(|caps| caps.supports_wgpu_tier2())
            {
                options[4] = 2; // ResourceBindingTier
            }
            unsafe { data.cast::<[u32; 15]>().write_unaligned(options) };
        }
        (1, 16) => {
            // ARCHITECTURE for the one node exposed by the device.
            if unsafe { data.cast::<u32>().read_unaligned() } != 0 {
                return E_INVALIDARG;
            }
            let State::Device(device) = (unsafe { &(*this).state }) else {
                unreachable!();
            };
            let kind = host::adapters()[device.index].kind;
            unsafe {
                data.cast::<[u32; 4]>()
                    .write_unaligned([0, 0, u32::from(matches!(kind, 1 | 4)), 0])
            };
        }
        (2, 24) => {
            let mut levels = unsafe { data.cast::<FeatureLevels>().read_unaligned() };
            if levels.count == 0 || levels.requested.is_null() {
                return E_INVALIDARG;
            }
            let requested =
                unsafe { std::slice::from_raw_parts(levels.requested, levels.count as usize) };
            levels.supported = if requested.contains(&0xb000) {
                0xb000
            } else {
                0
            };
            unsafe { data.cast::<FeatureLevels>().write_unaligned(levels) };
        }
        (3, 12) => {
            let State::Device(device) = (unsafe { &(*this).state }) else {
                unreachable!();
            };
            let format = unsafe { data.cast::<u32>().read_unaligned() };
            let (first, second) =
                host::image::format_support(host::adapters()[device.index].physical, format);
            trace!(format_args!(
                "D3D12 format {format}: {first:#x}, {second:#x}"
            ));
            unsafe {
                data.cast::<[u32; 3]>()
                    .write_unaligned([format, first, second])
            };
        }
        (4, 16) => {
            let State::Device(device) = (unsafe { &(*this).state }) else { unreachable!() };
            let [format, samples, flags, _] = unsafe { data.cast::<[u32; 4]>().read_unaligned() };
            let physical = host::adapters()[device.index].physical;
            let supported = flags == 0 && if samples == 1 {
                host::image::pixel_size(format).is_some()
            } else {
                host::image::color_sample_count_supported(physical, format, samples)
            };
            unsafe { data.add(12).cast::<u32>().write_unaligned(u32::from(supported)) };
        }
        (5, 8) => {
            let format = unsafe { data.cast::<u32>().read_unaligned() };
            if host::image::vk_format(format).is_none() {
                return E_INVALIDARG;
            }
            // All currently translated DXGI image formats have one plane.
            unsafe { data.add(4).write(1) };
        }
        (12, 4) => {
            let requested = unsafe { data.cast::<u32>().read_unaligned() };
            unsafe { data.cast::<u32>().write_unaligned(requested.min(2)) }; // 1.1
        }
        (20, 12) => {
            let [kind, priority, _] = unsafe { data.cast::<[u32; 3]>().read_unaligned() };
            if !matches!(kind, 0 | 2 | 3) {
                return E_INVALIDARG;
            }
            // Match CreateCommandQueue's supported types and normal priority.
            unsafe { data.add(8).cast::<u32>().write_unaligned(u32::from(priority == 0)) };
        }
        (21, 20) => {
            let State::Device(device) = (unsafe { &(*this).state }) else {
                unreachable!()
            };
            let timestamps = u32::from(device.native.timestamp_frequency.is_some());
            let immediate = if device.native.write_buffer_marker.is_some() { 0x0d } else { 0 };
            // DIRECT | COMPUTE | COPY, with all modes available.
            unsafe { data.cast::<[u32; 5]>().write_unaligned([timestamps, 0, immediate, 0, 0]) };
        }
        _ => return E_INVALIDARG,
    }
    0
}

unsafe extern "win64" fn get_luid(this: *const Object, out: *mut u64) -> *mut u64 {
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write_unaligned(device.index as u64 + 1) };
    out
}

unsafe extern "win64" fn create_queue(
    this: *const Object,
    desc: *const QueueDesc,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if desc.is_null() || iid.is_null() {
        return E_INVALIDARG;
    }
    if ![UNKNOWN, QUEUE].contains(unsafe { &*iid }) {
        return E_NOINTERFACE;
    }
    let desc = unsafe { desc.read() };
    trace!(format_args!(
        "D3D12 CreateCommandQueue(type={}, priority={}, flags={:#x}, node={})",
        desc.kind, desc.priority, desc.flags, desc.node_mask
    ));
    if !matches!(desc.kind, 0 | 2 | 3) || desc.priority != 0 || desc.flags != 0 || desc.node_mask > 1 {
        return E_NOTIMPL;
    }
    let State::Device(parent) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    debug_assert_ne!(parent.native.queue, 0);
    unsafe {
        Arc::increment_strong_count(this);
        let device = Arc::from_raw(this);
        out.write(Object::new_ptr(State::Queue(device, desc, Arc::default())));
    }
    0
}

unsafe extern "win64" fn queue_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if ![UNKNOWN, DEVICE].contains(unsafe { &*iid }) {
        return E_NOINTERFACE;
    }
    let State::Queue(device, ..) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write(Arc::into_raw(Arc::clone(device))) };
    0
}

unsafe extern "win64" fn queue_timestamp_frequency(this: *const Object, out: *mut u64) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let State::Queue(device, ..) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    let State::Device(device) = &device.state else {
        unreachable!()
    };
    let Some(frequency) = device.native.timestamp_frequency else {
        return E_NOTIMPL;
    };
    unsafe { out.write(frequency) };
    0
}

unsafe extern "win64" fn queue_clock_calibration(
    this: *const Object,
    gpu: *mut u64,
    cpu: *mut u64,
) -> i32 {
    if gpu.is_null() || cpu.is_null() {
        return E_INVALIDARG;
    }
    let State::Queue(parent, ..) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    let State::Device(device) = &parent.state else {
        unreachable!()
    };
    if device.native.timestamp_frequency.is_none() {
        return E_NOTIMPL;
    }
    let _queue = device.queue_lock.lock().unwrap();
    let Some((gpu_sample, cpu_sample)) =
        host::command::clock_sample(&device.native, host::adapters()[device.index].family)
    else {
        return 0x8000_4005u32 as i32; // E_FAIL
    };
    unsafe {
        gpu.write_unaligned(gpu_sample);
        cpu.write_unaligned(cpu_sample);
    }
    0
}

unsafe extern "win64" fn queue_desc(this: *const Object, out: *mut QueueDesc) -> *mut QueueDesc {
    let State::Queue(_, desc, _) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write(*desc) };
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn factory_occlusion_event_signals_until_unregistered() {
        use super::*;
        unsafe {
            let mut factory = ptr::null();
            assert_eq!(CreateDXGIFactory2(0, &FACTORY2, &mut factory), 0);
            let table = factory_vtable();
            let register: unsafe extern "win64" fn(*const Object, usize, *mut u32) -> i32 =
                std::mem::transmute(table[22]);
            let unregister: unsafe extern "win64" fn(*const Object, u32) =
                std::mem::transmute(table[23]);
            let event = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
            assert_ne!(event, 0);
            let (mut cookie, mut duplicate) = (0, 0);
            assert_eq!(register(factory, event, &mut cookie), 0);
            assert_eq!(register(factory, event, &mut duplicate), 0x887a_0001u32 as i32);
            assert_ne!(cookie, 0);
            assert_eq!(duplicate, 0);
            notify_occlusion_change();
            assert_eq!(crate::sync::WaitForSingleObject(event, 0), 0);
            unregister(factory, cookie);
            notify_occlusion_change();
            assert_eq!(crate::sync::WaitForSingleObject(event, 0), 258);
            crate::sync::close_sync_handle(event);
            assert_eq!(release(factory), 0);
        }
    }

    #[test]
    fn factory_stereo_registrations_own_events_until_unregistered() {
        use super::*;
        unsafe {
            let mut factory = ptr::null();
            assert_eq!(CreateDXGIFactory2(0, &FACTORY2, &mut factory), 0);
            let table = factory_vtable();
            let register: unsafe extern "win64" fn(*const Object, usize, *mut u32) -> i32 =
                std::mem::transmute(table[19]);
            let unregister: unsafe extern "win64" fn(*const Object, u32) =
                std::mem::transmute(table[20]);
            let event = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
            assert_ne!(event, 0);
            let (mut first, mut second) = (0, 0);
            assert_eq!(register(factory, event, &mut first), 0);
            assert_eq!(register(factory, event, &mut second), 0);
            assert_ne!(first, 0);
            assert_ne!(first, second);
            let State::Factory(state) = &(*factory).state else { unreachable!() };
            let handles: Vec<_> = [first, second].into_iter().map(|cookie| {
                match &state.stereo.lock().unwrap().listeners[&cookie] {
                    NotificationListener::Event(handle) => *handle,
                    _ => unreachable!(),
                }
            }).collect();
            crate::sync::close_sync_handle(event);
            assert_eq!(crate::sync::WaitForSingleObject(handles[0], 0), 258);
            unregister(factory, first);
            assert_eq!(crate::sync::WaitForSingleObject(handles[0], 0), u32::MAX);
            assert_eq!(release(factory), 0);
            assert_eq!(crate::sync::WaitForSingleObject(handles[1], 0), u32::MAX);
        }
    }

    use super::*;
    use std::mem::MaybeUninit;

    unsafe fn slot(object: *const Object, index: usize) -> usize {
        unsafe { *((*object).vtable as *const usize).add(index) }
    }

    #[test]
    fn adapter_protection_teardown_registrations_own_their_event_handles() {
        unsafe {
            let factory = Arc::from_raw(Object::new_ptr(State::Factory(Default::default())));
            let adapter = Object::new_ptr(State::Adapter(0, factory.clone(), Default::default()));
            let other = Object::new_ptr(State::Adapter(0, factory, Default::default()));
            let register: unsafe extern "win64" fn(*const Object, usize, *mut u32) -> i32 =
                std::mem::transmute(slot(adapter, 12));
            let unregister: unsafe extern "win64" fn(*const Object, u32) =
                std::mem::transmute(slot(adapter, 13));
            let mut first = u32::MAX;
            assert!(register(adapter, 0, &mut first) < 0);
            assert_eq!(first, 0);
            let event = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
            assert_ne!(event, 0);
            let mut second = 0;
            assert_eq!(register(adapter, event, &mut first), 0);
            assert_eq!(register(adapter, event, &mut second), 0);
            assert_ne!(first, 0);
            assert_ne!(first, second);
            let State::Adapter(_, _, subscriptions) = &(*adapter).state else { unreachable!() };
            let handles = [first, second].map(|cookie| {
                match subscriptions.lock().unwrap().listeners[&cookie] {
                    NotificationListener::Event(handle) => handle,
                    _ => unreachable!(),
                }
            });
            crate::sync::close_sync_handle(event);
            unregister(other, first);
            assert_eq!(crate::sync::WaitForSingleObject(handles[0], 0), 258);
            unregister(adapter, first);
            assert_eq!(crate::sync::WaitForSingleObject(handles[0], 0), u32::MAX);
            assert_eq!(release(adapter), 0);
            assert_eq!(crate::sync::WaitForSingleObject(handles[1], 0), u32::MAX);
            assert_eq!(release(other), 0);
        }
    }

    #[test]
    fn factory_validates_iids_and_enumeration_bounds() {
        unsafe {
            let mut factory = ptr::null();
            assert_eq!(CreateDXGIFactory2(0, &DEVICE, &mut factory), E_NOINTERFACE);
            assert!(factory.is_null());
            assert_eq!(CreateDXGIFactory2(0, &FACTORY2, &mut factory), 0);
            let mut result = ptr::null();
            assert_eq!(query(factory, &UNKNOWN, &mut result), 0);
            assert_eq!(factory, result);
            assert_eq!(release(result), 1);
            let get_parent: unsafe extern "win64" fn(
                *const Object, *const Guid, *mut *const Object,
            ) -> i32 = std::mem::transmute(slot(factory, 6));
            assert_eq!(get_parent(factory, &UNKNOWN, &mut result), E_NOINTERFACE);
            assert!(result.is_null());
            assert_eq!(
                enum_adapters(factory, u32::MAX, &mut result),
                DXGI_NOT_FOUND
            );
            assert!(result.is_null());
            assert_eq!(release(factory), 0);
        }
    }

    #[test]
    fn factory_reports_creation_flags_through_com() {
        unsafe {
            let mut factory = ptr::null();
            assert_eq!(CreateDXGIFactory2(2, &FACTORY3, &mut factory), E_INVALIDARG);
            assert!(factory.is_null());
            for flags in [0, 1] {
                assert_eq!(CreateDXGIFactory2(flags, &FACTORY3, &mut factory), 0);
                let get: unsafe extern "win64" fn(*const Object) -> u32 =
                    std::mem::transmute(slot(factory, 25));
                assert_eq!(get(factory), flags);
                assert_eq!(release(factory), 0);
            }
        }
    }

    #[test]
    fn vulkan_adapter_device_and_queue_round_trip() {
        unsafe {
            let mut factory = ptr::null();
            let module = "dxgi.dll".encode_utf16().chain([0]).collect::<Vec<_>>();
            let module = crate::kernel32::LoadLibraryExW(module.as_ptr(), 0, 0);
            assert_ne!(module, 0);
            let factory_fn =
                crate::kernel32::GetProcAddress(module, c"CreateDXGIFactory2".as_ptr().cast());
            assert_ne!(factory_fn, 0);
            let create_factory: unsafe extern "win64" fn(
                u32,
                *const Guid,
                *mut *const Object,
            ) -> i32 = std::mem::transmute(factory_fn);
            assert_eq!(create_factory(0, &FACTORY4, &mut factory), 0);
            let enumerate: unsafe extern "win64" fn(*const Object, u32, *mut *const Object) -> i32 =
                std::mem::transmute(slot(factory, 12));
            let mut adapter = ptr::null();
            let result = enumerate(factory, 0, &mut adapter);
            if result == DXGI_NOT_FOUND && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                release(factory);
                return;
            }
            assert_eq!(result, 0);
            let check_interface: unsafe extern "win64" fn(*const Object, *const Guid, *mut i64) -> i32 =
                std::mem::transmute(slot(adapter, 9));
            let mut driver_version = -1;
            assert_eq!(check_interface(adapter, &DEVICE, &mut driver_version), DXGI_UNSUPPORTED);
            assert_eq!(check_interface(adapter, &d3d11::DXGI_DEVICE, &mut driver_version), DXGI_UNSUPPORTED);
            assert_eq!(driver_version, -1);
            assert_eq!(check_interface(adapter, ptr::null(), ptr::null_mut()), E_INVALIDARG);
            let describe: unsafe extern "win64" fn(*const Object, *mut AdapterDesc1) -> i32 =
                std::mem::transmute(slot(adapter, 10));
            let mut info = MaybeUninit::<AdapterDesc1>::uninit();
            assert_eq!(describe(adapter, info.as_mut_ptr()), 0);
            let info = info.assume_init();
            assert_ne!(info.base.description[0], 0);
            let mut adapter_by_luid = ptr::null();
            assert_eq!(
                enum_adapter_by_luid(factory, info.base.luid, &ADAPTER1, &mut adapter_by_luid),
                0
            );
            release(adapter_by_luid);
            let mut device = ptr::null();
            assert_eq!(D3D12CreateDevice(adapter, 0xb000, &DEVICE, &mut device), 0);
            let stable_power: unsafe extern "win64" fn(*const Object, i32) -> i32 =
                std::mem::transmute(slot(device, 40));
            assert_eq!(stable_power(device, 0), 0);
            assert_eq!(stable_power(device, 1), E_NOTIMPL);
            {
                let State::Device(state) = &(*device).state else { unreachable!() };
                let State::Adapter(index, ..) = &(*adapter).state else { unreachable!() };
                let physical = host::adapters()[*index].physical;
                let buffer = host::buffer::Buffer::new(&state.native, physical, 4096, 1).unwrap();
                assert_eq!(buffer.device_local_memory(), Some(true));
                let query_memory: unsafe extern "win64" fn(*const Object, u32, u32, *mut [u64; 4]) -> i32 =
                    std::mem::transmute(slot(adapter, 14));
                let mut info = [0; 4];
                assert_eq!(query_memory(adapter, 0, 0, &mut info), 0);
                assert!(info[1] >= 4096);
                if info[0] >= 4096 {
                    let set_reservation: unsafe extern "win64" fn(*const Object, u32, u32, u64) -> i32 =
                        std::mem::transmute(slot(adapter, 15));
                    assert_eq!(set_reservation(adapter, 0, 0, 4096), 0);
                    assert_eq!(set_reservation(adapter, 0, 0, u64::MAX), DXGI_UNSUPPORTED);
                    let mut alias = ptr::null();
                    assert_eq!(enumerate(factory, 0, &mut alias), 0);
                    assert_eq!(query_memory(alias, 0, 0, &mut info), 0);
                    assert_eq!(info[3], 4096);
                    assert_eq!(info[2], info[0].saturating_sub(4096));
                    assert_eq!(set_reservation(alias, 0, 0, 0), 0);
                    assert_eq!(query_memory(adapter, 0, 0, &mut info), 0);
                    assert_eq!(info[3], 0);
                    release(alias);
                }
                drop(buffer);
            }
            {
                let event = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
                assert_ne!(event, 0);
                let register: unsafe extern "win64" fn(*const Object, usize, *mut u32) -> i32 =
                    std::mem::transmute(slot(adapter, 16));
                let unregister: unsafe extern "win64" fn(*const Object, u32) =
                    std::mem::transmute(slot(adapter, 17));
                let mut cookie = 0;
                assert_eq!(register(adapter, event, &mut cookie), 0);
                assert_ne!(cookie, 0);
                assert_eq!(crate::sync::WaitForSingleObject(event, 3000), 0);
                unregister(adapter, cookie);
                assert_eq!(crate::sync::close_sync_handle(event), Some(1));
            }
            let check: unsafe extern "win64" fn(*const Object, u32, *mut u8, u32) -> i32 =
                std::mem::transmute(slot(device, 13));
            let mut version = 3u32;
            assert_eq!(check(device, 12, (&mut version as *mut u32).cast(), 4), 0);
            assert_eq!(version, 2);
            version = 1;
            assert_eq!(check(device, 12, (&mut version as *mut u32).cast(), 4), 0);
            assert_eq!(version, 1);
            assert_eq!(check(device, 12, (&mut version as *mut u32).cast(), 3), E_INVALIDARG);
            let mut plane = [28u32, u32::MAX];
            assert_eq!(check(device, 5, plane.as_mut_ptr().cast(), 8), 0);
            assert_eq!(plane[1] & 0xff, 1);
            plane[0] = 0;
            assert_eq!(check(device, 5, plane.as_mut_ptr().cast(), 8), E_INVALIDARG);
            for kind in [0, 2, 3] {
                for priority in [0, 100, 10_000] {
                    let mut query = [kind, priority, u32::MAX];
                    assert_eq!(check(device, 20, query.as_mut_ptr().cast(), 12), 0);
                    assert_eq!(query[2], u32::from(priority == 0));
                }
            }
            let mut levels = FeatureLevels {
                count: 2,
                requested: [0xb000, 0xc000].as_ptr(),
                supported: 0,
            };
            assert_eq!(
                device_check_feature(device, 2, (&mut levels as *mut FeatureLevels).cast(), 24),
                0
            );
            assert_eq!(levels.supported, 0xb000);
            let mut options = [u32::MAX; 15];
            assert_eq!(
                device_check_feature(device, 0, options.as_mut_ptr().cast(), 60),
                0
            );
            let State::Device(native) = &(*device).state else {
                unreachable!();
            };
            assert_eq!(
                options[4],
                if native
                    .native
                    .indexing
                    .is_some_and(|limits| limits.supports_wgpu_tier2())
                {
                    2
                } else {
                    0
                }
            );
            options[4] = 0;
            assert_eq!(options, [0; 15]);
            let mut luid = 0;
            get_luid(device, &mut luid);
            assert_eq!(luid, info.base.luid);
            release(adapter);
            release(factory);

            let create: unsafe extern "win64" fn(
                *const Object,
                *const QueueDesc,
                *const Guid,
                *mut *const Object,
            ) -> i32 = std::mem::transmute(slot(device, 8));
            let desc = QueueDesc {
                kind: 0,
                priority: 0,
                flags: 0,
                node_mask: 0,
            };
            let mut queue = ptr::null();
            assert_eq!(create(device, &desc, &QUEUE, &mut queue), 0);
            type Marker = unsafe extern "win64" fn(*const Object, u32, *const u8, u32);
            let marker: Marker = std::mem::transmute(slot(queue, 11));
            let begin: Marker = std::mem::transmute(slot(queue, 12));
            let end: extern "win64" fn(*const Object) = std::mem::transmute(slot(queue, 13));
            begin(queue, 0, b"frame".as_ptr(), 5);
            marker(queue, 0, b"draw".as_ptr(), 4);
            end(queue);
            let timestamp_frequency: unsafe extern "win64" fn(*const Object, *mut u64) -> i32 =
                std::mem::transmute(slot(queue, 16));
            let calibration: unsafe extern "win64" fn(*const Object, *mut u64, *mut u64) -> i32 =
                std::mem::transmute(slot(queue, 17));
            let mut cpu = 0;
            let mut gpu = 0;
            assert_eq!(calibration(queue, ptr::null_mut(), &mut cpu), E_INVALIDARG);
            let mut frequency = 0;
            assert_eq!(timestamp_frequency(queue, ptr::null_mut()), E_INVALIDARG);
            if let Some(expected) = native.native.timestamp_frequency {
                assert_eq!(timestamp_frequency(queue, &mut frequency), 0);
                assert_eq!(frequency, expected);
                let mut before = 0;
                let mut after = 0;
                crate::host::QueryPerformanceCounter(&mut before);
                assert_eq!(calibration(queue, &mut gpu, &mut cpu), 0);
                crate::host::QueryPerformanceCounter(&mut after);
                assert!((before as u64..=after as u64).contains(&cpu));
                let previous_gpu = gpu;
                assert_eq!(calibration(queue, &mut gpu, &mut cpu), 0);
                assert_ne!(gpu, previous_gpu);
            } else {
                assert_eq!(timestamp_frequency(queue, &mut frequency), E_NOTIMPL);
            }
            let removed_reason: unsafe extern "win64" fn(*const Object) -> i32 =
                std::mem::transmute(slot(device, 37));
            assert_eq!(removed_reason(device), 0);
            assert!(!native.native.observe_queue_result(Err(-1))); // VK_ERROR_OUT_OF_HOST_MEMORY
            assert_eq!(removed_reason(device), 0);
            assert!(!native.native.observe_queue_result(Err(-4))); // VK_ERROR_DEVICE_LOST
            assert_eq!(removed_reason(device), 0x887a_0005u32 as i32);
            assert_eq!(release(device), 1);
            let get_device: unsafe extern "win64" fn(
                *const Object,
                *const Guid,
                *mut *const Object,
            ) -> i32 = std::mem::transmute(slot(queue, 7));
            let mut parent = ptr::null();
            assert_eq!(get_device(queue, &DEVICE, &mut parent), 0);
            assert_eq!(parent, device);
            assert_eq!(release(queue), 0);
            assert_eq!(release(parent), 0);
        }
    }
}

#[cfg(test)]
#[test]
fn dxgi_warp_adapter_keeps_its_original_factory_alive() {
    unsafe {
        let mut factory = ptr::null();
        assert_eq!(CreateDXGIFactory1(&FACTORY4, &mut factory), 0);
        let slot = *((*factory).vtable as *const usize).add(27);
        let enum_warp: unsafe extern "win64" fn(
            *const Object, *const Guid, *mut *const Object,
        ) -> i32 = std::mem::transmute(slot);
        let mut adapter = ptr::null();
        if !host::adapters().iter().any(|adapter| adapter.kind == 4) {
            assert_eq!(enum_warp(factory, &ADAPTER1, &mut adapter), DXGI_NOT_FOUND);
            assert!(adapter.is_null());
            release(factory);
            return;
        }
        assert_eq!(enum_warp(factory, &ADAPTER1, &mut adapter), 0);
        assert_eq!(release(factory), 1);
        let slot = *((*adapter).vtable as *const usize).add(6);
        let parent: unsafe extern "win64" fn(
            *const Object, *const Guid, *mut *const Object,
        ) -> i32 = std::mem::transmute(slot);
        let mut returned = ptr::null();
        assert_eq!(parent(adapter, &FACTORY4, &mut returned), 0);
        assert_eq!(returned, factory);
        assert_eq!(release(adapter), 0);
        assert_eq!(release(returned), 0);
    }
}
