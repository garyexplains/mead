//! Linux DXGI adapter discovery and D3D12 device/queue creation.
mod command;
mod descriptors;
mod fence;
mod graphics;
mod host;
pub(crate) use host::read_present_image;
pub(crate) mod indirect_shader;
mod object;
mod pipeline;
mod resource;
mod root;
mod signature;
mod swapchain;
pub(crate) mod ui_shader;
pub(crate) use root::D3D12SerializeRootSignature;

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
    private_data: std::sync::Mutex<std::collections::HashMap<Guid, Vec<u8>>>,
}

enum State {
    Factory(std::sync::atomic::AtomicUsize),
    Adapter(usize),
    Device(Device),
    Queue(Arc<Object>, QueueDesc),
    DescriptorHeap(descriptors::Heap),
    RootSignature(root::Root),
    Resource(resource::Resource),
    ResourceHeap(resource::Heap),
    SwapChain(swapchain::Chain),
    Fence(fence::Fence),
    CommandAllocator(Arc<Object>, u32),
    CommandSignature(signature::Signature),
    ComputePipeline(pipeline::Pipeline),
    GraphicsPipeline(graphics::Pipeline),
    CommandList(command::List, u32),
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
                State::Adapter(_) => [
                    ADAPTER,
                    ADAPTER1,
                    ADAPTER2,
                    ADAPTER3,
                    ADAPTER4,
                    swapchain::DXGI_OBJECT,
                ]
                .contains(iid),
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
                State::ComputePipeline(_) | State::GraphicsPipeline(_) => pipeline::supports(iid),
                State::CommandList(..) => command::supports_list(iid),
            }
    }

    fn new_ptr(state: State) -> *const Self {
        let vtable = match &state {
            State::Factory(_) => factory_vtable(),
            State::Adapter(_) => adapter_vtable(),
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
        mead_rt::log(format_args!(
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
    table[6] = object::set_name as *const () as usize;
    table
}

macro_rules! slots {
    ($($slot:literal => $function:path),* $(,)?) => {
        &[$(($slot, $function as *const () as usize)),*]
    };
}

fn factory_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 30]> = OnceLock::new();
    TABLE.get_or_init(|| {
        vtable(slots!(
            7 => enum_adapters, 8 => swapchain::associate_window, 9 => swapchain::associated_window,
            12 => enum_adapters,
            13 => one,
            14 => zero,
            15 => swapchain::create_for_hwnd,
            25 => zero,
            26 => enum_adapter_by_luid,
        28 => factory_check_feature,
        29 => enum_by_preference,
        ))
    })
}

fn swapchain_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 40]> = OnceLock::new();
    TABLE.get_or_init(|| vtable(slots!(
        6 => swapchain::get_parent, 7 => swapchain::get_device,
        8 => swapchain::present, 9 => swapchain::get_buffer, 10 => swapchain::fullscreen,
        11 => swapchain::get_fullscreen, 12 => swapchain::get_legacy_desc, 13 => swapchain::resize,
        15 => swapchain::no_output, 17 => swapchain::present_count, 18 => swapchain::get_desc,
        19 => swapchain::get_fullscreen_desc, 20 => swapchain::get_hwnd, 22 => swapchain::present1,
        23 => zero, 24 => swapchain::no_output, 31 => swapchain::set_maximum_latency,
        32 => swapchain::maximum_latency, 33 => swapchain::waitable, 36 => swapchain::current,
        37 => swapchain::check_color_space, 38 => swapchain::set_color_space,
    )))
}

fn adapter_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 19]> = OnceLock::new();
    TABLE.get_or_init(|| {
        vtable(slots!(
            8 => get_desc, 10 => get_desc1, 11 => get_desc_extended,
            14 => query_video_memory, 18 => get_desc_extended,
        ))
    })
}

fn trace(message: std::fmt::Arguments<'_>) {
    if std::env::var_os("MEAD_TRACE_D3D12").is_some() {
        mead_rt::log(message);
    }
}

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
            36 => fence::create, 37 => zero, 38 => resource::copyable_footprints, 41 => signature::create, 43 => get_luid,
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

fn resource_heap_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => resource::heap_device, 8 => resource::heap_desc)))
}

fn resource_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 15]> = OnceLock::new();
    TABLE.get_or_init(|| {
        d3d_vtable(slots!(
            7 => resource::get_device, 8 => resource::map, 9 => resource::unmap,
            10 => resource::get_desc, 11 => resource::address, 14 => resource::get_heap,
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

fn graphics_pipeline_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => graphics::get_device)))
}

fn compute_pipeline_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| d3d_vtable(slots!(7 => pipeline::get_device)))
}

fn command_allocator_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE
        .get_or_init(|| d3d_vtable(slots!(7 => command::get_device, 8 => command::reset_allocator)))
}

fn command_list_vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 60]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = d3d_vtable(slots!(
            7 => command::get_device, 8 => command::get_type, 9 => command::close,
            10 => command::reset, 13 => command::draw_indexed, 14 => command::dispatch, 15 => command::copy_buffer, 16 => command::copy_texture, 20 => command::set_topology, 21 => command::set_viewports, 22 => command::set_scissors, 25 => command::set_pipeline, 26 => command::resource_barriers, 28 => command::heaps, 29 => command::compute_root,
            30 => command::graphics_root, 31 => command::compute_table, 32 => command::graphics_table,
            33 => command::compute_constant, 34 => command::graphics_constant,
            35 => command::compute_constants, 36 => command::graphics_constants, 43 => command::set_indices, 44 => command::set_vertices, 46 => command::set_targets, 48 => command::clear_render_target, 59 => command::execute_indirect,
        ));
        for slot in [11, 12, 17, 18, 19, 23, 24, 27, 45, 47].into_iter().chain(37..43).chain(49..56) {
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
            7 => queue_device, 10 => command::execute, 14 => fence::queue_signal,
            15 => fence::queue_wait, 16 => queue_timestamp_frequency, 18 => queue_desc,
        ))
    })
}

pub(crate) unsafe extern "win64" fn CreateDXGIFactory1(
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    unsafe { CreateDXGIFactory2(0, iid, out) }
}

pub(crate) unsafe extern "win64" fn CreateDXGIFactory2(
    flags: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if flags != 0 || iid.is_null() {
        return E_INVALIDARG;
    }
    let factory = State::Factory(Default::default());
    if !Object::supports(&factory, unsafe { &*iid }) {
        mead_rt::log(format_args!(
            "CreateDXGIFactory2: unsupported IID {:x?}",
            unsafe { &*iid }
        ));
        return E_NOINTERFACE;
    }
    unsafe { out.write(Object::new_ptr(factory)) };
    0
}

unsafe extern "win64" fn enum_adapters(
    _: *const Object,
    index: u32,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if host::adapters().get(index as usize).is_none() {
        return DXGI_NOT_FOUND;
    }
    unsafe { out.write(Object::new_ptr(State::Adapter(index as usize))) };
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
    if !Object::supports(&State::Adapter(0), unsafe { &*iid }) {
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
    if !Object::supports(&State::Adapter(0), unsafe { &*iid }) {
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
    let State::Adapter(index) = this.state else {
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
    let State::Adapter(index) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let adapter = &host::adapters()[*index];
    let budget = if segment == 0 {
        adapter.local_memory
    } else {
        adapter.nonlocal_memory
    };
    // Use heap capacity as an estimate. Resource accounting and reservations
    // become meaningful when the backend can allocate D3D12 resources.
    unsafe { out.write([budget, 0, 0, 0]) };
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
        let State::Adapter(index) = (unsafe { &(*adapter).state }) else {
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
            trace(format_args!(
                "D3D12 format {format}: {first:#x}, {second:#x}"
            ));
            unsafe {
                data.cast::<[u32; 3]>()
                    .write_unaligned([format, first, second])
            };
        }
        (4, 16) => {
            // Multisample quality levels. Mead currently creates single-sample images.
            let format = unsafe { data.cast::<u32>().read_unaligned() };
            let samples = unsafe { data.add(4).cast::<u32>().read_unaligned() };
            unsafe {
                data.add(12).cast::<u32>().write_unaligned(u32::from(
                    samples == 1 && host::image::pixel_size(format).is_some(),
                ))
            };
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
    trace(format_args!(
        "D3D12 CreateCommandQueue(type={}, priority={}, flags={:#x}, node={})",
        desc.kind, desc.priority, desc.flags, desc.node_mask
    ));
    if desc.kind != 0 || desc.priority != 0 || desc.flags != 0 || desc.node_mask > 1 {
        return E_NOTIMPL;
    }
    let State::Device(parent) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    debug_assert_ne!(parent.native.queue, 0);
    unsafe {
        Arc::increment_strong_count(this);
        let device = Arc::from_raw(this);
        out.write(Object::new_ptr(State::Queue(device, desc)));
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
    let State::Queue(device, _) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write(Arc::into_raw(Arc::clone(device))) };
    0
}

unsafe extern "win64" fn queue_timestamp_frequency(this: *const Object, out: *mut u64) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let State::Queue(device, _) = (unsafe { &(*this).state }) else {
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

unsafe extern "win64" fn queue_desc(this: *const Object, out: *mut QueueDesc) -> *mut QueueDesc {
    let State::Queue(_, desc) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write(*desc) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    unsafe fn slot(object: *const Object, index: usize) -> usize {
        unsafe { *((*object).vtable as *const usize).add(index) }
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
            assert_eq!(
                enum_adapters(factory, u32::MAX, &mut result),
                DXGI_NOT_FOUND
            );
            assert!(result.is_null());
            assert_eq!(release(factory), 0);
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
            let timestamp_frequency: unsafe extern "win64" fn(*const Object, *mut u64) -> i32 =
                std::mem::transmute(slot(queue, 16));
            let mut frequency = 0;
            assert_eq!(timestamp_frequency(queue, ptr::null_mut()), E_INVALIDARG);
            if let Some(expected) = native.native.timestamp_frequency {
                assert_eq!(timestamp_frequency(queue, &mut frequency), 0);
                assert_eq!(frequency, expected);
            } else {
                assert_eq!(timestamp_frequency(queue, &mut frequency), E_NOTIMPL);
            }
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
