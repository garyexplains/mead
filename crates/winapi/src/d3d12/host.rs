//! Native Vulkan objects owned by the Linux D3D12 backend.
pub(super) mod buffer;
pub(super) mod command;
pub(super) mod compute;
pub(super) mod graphics;
pub(super) mod image;
mod indexing;
pub(super) mod layout;

use mead_host::linux_x11::HostLibrary;
use std::{ffi::c_void, ptr, sync::OnceLock};

type Handle = usize;
struct Vulkan {
    create_instance: unsafe extern "C" fn(*const InstanceInfo, *const c_void, *mut Handle) -> i32,
    enumerate: unsafe extern "C" fn(Handle, *mut u32, *mut Handle) -> i32,
    properties: unsafe extern "C" fn(Handle, *mut Properties),
    memory: unsafe extern "C" fn(Handle, *mut MemoryProperties),
    queues: unsafe extern "C" fn(Handle, *mut u32, *mut QueueProperties),
    create_device:
        unsafe extern "C" fn(Handle, *const DeviceInfo, *const c_void, *mut Handle) -> i32,
    get_queue: unsafe extern "C" fn(Handle, u32, u32, *mut Handle),
    destroy_device: unsafe extern "C" fn(Handle, *const c_void),
}

#[repr(C)]
struct ApplicationInfo {
    kind: u32,
    next: *const c_void,
    application: *const u8,
    application_version: u32,
    engine: *const u8,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct InstanceInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    application: *const c_void,
    layer_count: u32,
    layers: *const c_void,
    extension_count: u32,
    extensions: *const c_void,
}

#[repr(C, align(8))]
struct Properties {
    api_version: u32,
    driver_version: u32,
    vendor: u32,
    device: u32,
    kind: u32,
    name: [u8; 256],
    pipeline_cache_uuid: [u8; 16],
    // VkPhysicalDeviceLimits starts on an 8-byte boundary. Its x86-64 ABI
    // places timestampPeriod 424 bytes into the structure.
    limits_before_buffer_image_granularity: [u64; 6],
    buffer_image_granularity: u64,
    limits_before_timestamp_period: [u64; 46],
    timestamp_period: f32,
    remaining_limits_and_sparse_properties: [u8; 4096],
}

#[repr(C)]
struct MemoryHeap {
    size: u64,
    flags: u32,
}

#[repr(C)]
struct MemoryProperties {
    type_count: u32,
    types: [[u32; 2]; 32],
    heap_count: u32,
    heaps: [MemoryHeap; 16],
}

#[repr(C)]
#[derive(Clone, Default)]
struct QueueProperties {
    flags: u32,
    count: u32,
    timestamp_bits: u32,
    transfer_granularity: [u32; 3],
}

#[repr(C)]
struct QueueInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    family: u32,
    count: u32,
    priorities: *const f32,
}

#[repr(C)]
struct DeviceInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    queue_count: u32,
    queues: *const QueueInfo,
    layer_count: u32,
    layers: *const c_void,
    extension_count: u32,
    extensions: *const c_void,
    features: *const c_void,
}

pub(super) struct Adapter {
    pub physical: Handle,
    pub name: String,
    pub vendor: u32,
    pub device: u32,
    pub kind: u32,
    pub local_memory: u64,
    pub nonlocal_memory: u64,
    pub family: u32,
    pub buffer_image_granularity: u64,
    timestamp_frequency: Option<u64>,
    indexing: Option<indexing::Limits>,
}

struct Backend {
    vk: Vulkan,
    adapters: Vec<Adapter>,
}

fn backend() -> Option<&'static Backend> {
    static BACKEND: OnceLock<Option<Backend>> = OnceLock::new();
    BACKEND
        .get_or_init(|| {
            let library = HostLibrary::load("libvulkan.so.1")?;
            macro_rules! load {
                ($name:literal) => {
                    unsafe { std::mem::transmute(library.symbol($name)?) }
                };
            }
            let vk = Vulkan {
                create_instance: load!("vkCreateInstance"),
                enumerate: load!("vkEnumeratePhysicalDevices"),
                properties: load!("vkGetPhysicalDeviceProperties"),
                memory: load!("vkGetPhysicalDeviceMemoryProperties"),
                queues: load!("vkGetPhysicalDeviceQueueFamilyProperties"),
                create_device: load!("vkCreateDevice"),
                get_queue: load!("vkGetDeviceQueue"),
                destroy_device: load!("vkDestroyDevice"),
            };
            let mut instance = 0;
            // Keep the instance until process exit so adapter handles stay valid.
            let application = ApplicationInfo {
                kind: 0,
                api_version: indexing::API_1_2,
                ..unsafe { std::mem::zeroed() }
            };
            let mut info = InstanceInfo {
                kind: 1,
                application: (&application as *const ApplicationInfo).cast(),
                ..unsafe { std::mem::zeroed() }
            };
            let indexed = unsafe { (vk.create_instance)(&info, ptr::null(), &mut instance) } == 0;
            if !indexed {
                info.application = ptr::null();
                if unsafe { (vk.create_instance)(&info, ptr::null(), &mut instance) } != 0 {
                    return None;
                }
            }
            let mut count = 0;
            let mut physical = Vec::new();
            loop {
                if unsafe { (vk.enumerate)(instance, &mut count, ptr::null_mut()) } != 0
                    || count == 0
                {
                    break;
                }
                physical.resize(count as usize, 0);
                let result = unsafe { (vk.enumerate)(instance, &mut count, physical.as_mut_ptr()) };
                physical.truncate(count as usize);
                if result != 5 {
                    // VK_INCOMPLETE
                    if result != 0 {
                        physical.clear();
                    }
                    break;
                }
                physical.clear();
            }
            let mut adapters: Vec<_> = physical
                .into_iter()
                .filter_map(|physical| {
                    let mut count = 0;
                    unsafe { (vk.queues)(physical, &mut count, ptr::null_mut()) };
                    let mut queues = vec![QueueProperties::default(); count as usize];
                    unsafe { (vk.queues)(physical, &mut count, queues.as_mut_ptr()) };
                    let family = queues
                        .iter()
                        .position(|family| family.flags & 3 == 3 && family.count > 0)?;
                    let mut properties: Properties = unsafe { std::mem::zeroed() };
                    unsafe { (vk.properties)(physical, &mut properties) };
                    let end = properties
                        .name
                        .iter()
                        .position(|&byte| byte == 0)
                        .unwrap_or(256);
                    let mut memory: MemoryProperties = unsafe { std::mem::zeroed() };
                    unsafe { (vk.memory)(physical, &mut memory) };
                    let mut local_memory = 0u64;
                    let mut nonlocal_memory = 0u64;
                    for heap in memory.heaps.iter().take(memory.heap_count as usize) {
                        if heap.flags & 1 != 0 {
                            local_memory = local_memory.saturating_add(heap.size);
                        } else {
                            nonlocal_memory = nonlocal_memory.saturating_add(heap.size);
                        }
                    }
                    Some(Adapter {
                        physical,
                        name: String::from_utf8_lossy(&properties.name[..end]).into_owned(),
                        vendor: properties.vendor,
                        device: properties.device,
                        kind: properties.kind,
                        local_memory,
                        nonlocal_memory,
                        family: family as u32,
                        buffer_image_granularity: properties.buffer_image_granularity,
                        timestamp_frequency: (queues[family].timestamp_bits != 0
                            && properties.timestamp_period.is_finite()
                            && properties.timestamp_period > 0.0)
                            .then(|| (1e9 / f64::from(properties.timestamp_period)).round() as u64)
                            .filter(|frequency| *frequency != 0),
                        indexing: if indexed && properties.api_version >= indexing::API_1_2 {
                            indexing::query(&library, physical)
                        } else {
                            None
                        },
                    })
                })
                .collect();
            adapters.sort_by_key(|adapter| adapter.kind == 4);
            Some(Backend { vk, adapters })
        })
        .as_ref()
}

pub(super) fn adapters() -> &'static [Adapter] {
    backend().map_or(&[], |backend| backend.adapters.as_slice())
}

pub(super) struct Device {
    handle: Handle,
    pub queue: Handle,
    pub timestamp_frequency: Option<u64>,
    pub indexing: Option<indexing::Limits>,
}

impl Device {
    pub fn new(adapter: &Adapter) -> Option<Self> {
        let vk = &backend()?.vk;
        let queue_info = QueueInfo {
            kind: 2,
            next: ptr::null(),
            flags: 0,
            family: adapter.family,
            count: 1,
            priorities: &1.0,
        };
        let mut info = DeviceInfo {
            kind: 3,
            queue_count: 1,
            queues: &queue_info,
            ..unsafe { std::mem::zeroed() }
        };
        let mut handle = 0;
        let mut limits = adapter.indexing;
        if let Some(indexing) = limits.as_ref() {
            let mut mutable = indexing::Mutable::new(true);
            let features = indexing::Features::enable(&mut mutable);
            let extensions = [indexing::MUTABLE_EXTENSION.as_ptr()];
            info.next = (&features as *const indexing::Features).cast();
            info.extensions = extensions.as_ptr().cast();
            info.extension_count = 1;
            info.features = indexing.core_features.as_ptr().cast();
            if unsafe { (vk.create_device)(adapter.physical, &info, ptr::null(), &mut handle) } != 0
            {
                limits = None;
            }
        }
        if limits.is_none() {
            info.next = ptr::null();
            info.extensions = ptr::null();
            info.extension_count = 0;
            info.features = ptr::null();
            if unsafe { (vk.create_device)(adapter.physical, &info, ptr::null(), &mut handle) } != 0
            {
                return None;
            }
        }
        let mut device = Self {
            handle,
            queue: 0,
            timestamp_frequency: adapter.timestamp_frequency,
            indexing: limits,
        };
        unsafe { (vk.get_queue)(handle, adapter.family, 0, &mut device.queue) };
        (device.queue != 0).then_some(device)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Some(backend) = backend() {
            unsafe { (backend.vk.destroy_device)(self.handle, ptr::null()) };
        }
    }
}

/// Read a presentable image into host-visible memory before handing it to WSI.
/// None denotes a setup failure before consuming the caller's semaphores.
pub(crate) unsafe fn read_present_image(
    device: usize, physical: usize, queue: usize, family: u32, image: usize,
    width: u32, height: u32, waits: &[usize],
) -> Option<Result<Vec<u32>, i32>> {
    let pixels = (width as usize).checked_mul(height as usize)?;
    let buffer = buffer::Buffer::for_present_readback(device, physical, (pixels as u64).checked_mul(4)?)?;
    let mapping = buffer.mapping()?.cast::<u32>();
    let recording = command::Recording::new_on_device(device, family)?;
    recording.copy_present_image(image, buffer.handle, width, height);
    if !recording.close() { return None; }
    Some(recording.submit_waiting(queue, waits).map(|()| {
        unsafe { std::slice::from_raw_parts(mapping, pixels) }.to_vec()
    }))
}
