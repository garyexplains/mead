//! Native Vulkan objects owned by the Linux D3D12 backend.
pub(super) mod buffer;
pub(super) mod cache;
pub(super) mod command;
pub(super) mod compute;
pub(super) mod graphics;
pub(super) mod image;
mod indexing;
pub(super) mod layout;

use mead_host::linux_x11::HostLibrary;
use std::{ffi::c_void, ptr, sync::{OnceLock, atomic::AtomicU64}};

type Handle = usize;
pub(super) type WriteBufferMarker = unsafe extern "C" fn(Handle, u32, Handle, u64, u32);
const BUFFER_MARKER_EXTENSION: &std::ffi::CStr = c"VK_AMD_buffer_marker";
struct Vulkan {
    create_instance: unsafe extern "C" fn(*const InstanceInfo, *const c_void, *mut Handle) -> i32,
    enumerate: unsafe extern "C" fn(Handle, *mut u32, *mut Handle) -> i32,
    properties: unsafe extern "C" fn(Handle, *mut Properties),
    features: unsafe extern "C" fn(Handle, *mut [u32; 55]),
    memory: unsafe extern "C" fn(Handle, *mut MemoryProperties),
    memory2: Option<unsafe extern "C" fn(Handle, *mut MemoryProperties2)>,
    queues: unsafe extern "C" fn(Handle, *mut u32, *mut QueueProperties),
    create_device:
        unsafe extern "C" fn(Handle, *const DeviceInfo, *const c_void, *mut Handle) -> i32,
    device_proc: unsafe extern "C" fn(Handle, *const std::ffi::c_char) -> *const c_void,
    get_queue: unsafe extern "C" fn(Handle, u32, u32, *mut Handle),
    destroy_device: unsafe extern "C" fn(Handle, *const c_void),
    create_cache: unsafe extern "C" fn(Handle, *const cache::CreateInfo, *const c_void, *mut Handle) -> i32,
    cache_data: unsafe extern "C" fn(Handle, Handle, *mut usize, *mut u8) -> i32,
    destroy_cache: unsafe extern "C" fn(Handle, Handle, *const c_void),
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
    limits_before_buffer_ranges: [u64; 3],
    max_uniform_buffer_range: u32,
    max_storage_buffer_range: u32,
    limits_before_buffer_image_granularity: [u64; 2],
    buffer_image_granularity: u64,
    limits_before_buffer_alignments: [u64; 33],
    min_uniform_buffer_offset_alignment: u64,
    min_storage_buffer_offset_alignment: u64,
    limits_before_timestamp_period: [u64; 11],
    timestamp_period: f32,
    remaining_limits_and_sparse_properties: [u8; 4096],
}

const _: () = {
    assert!(std::mem::offset_of!(Properties, max_uniform_buffer_range) == 320);
    assert!(std::mem::offset_of!(Properties, min_uniform_buffer_offset_alignment) == 616);
    assert!(std::mem::offset_of!(Properties, min_storage_buffer_offset_alignment) == 624);
    assert!(std::mem::offset_of!(Properties, timestamp_period) == 720);
};

#[derive(Clone, Copy)]
pub(super) struct BufferBindingLimits {
    pub uniform_range: u64,
    pub storage_range: u64,
    pub uniform_alignment: u64,
    pub storage_alignment: u64,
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
struct MemoryProperties2 {
    kind: u32,
    next: *mut c_void,
    properties: MemoryProperties,
}

#[repr(C)]
struct MemoryBudget {
    kind: u32,
    next: *mut c_void,
    budgets: [u64; 16],
    usages: [u64; 16],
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
    cache_uuid: [u8; 16],
    pub kind: u32,
    pub local_memory: u64,
    pub nonlocal_memory: u64,
    pub memory_usage: [AtomicU64; 2],
    pub memory_reservation: [AtomicU64; 2],
    has_memory_budget: bool,
    has_buffer_marker: bool,
    pub family: u32,
    pub buffer_image_granularity: u64,
    binding_limits: BufferBindingLimits,
    timestamp_frequency: Option<u64>,
    indexing: Option<indexing::Limits>,
}

struct Backend {
    vk: Vulkan,
    adapters: Vec<Adapter>,
}

const VALIDATION_LAYER: &std::ffi::CStr = c"VK_LAYER_KHRONOS_validation";

pub(super) fn validation_available() -> bool {
    #[repr(C)]
    struct Layer {
        name: [u8; 256],
        versions: [u32; 2],
        description: [u8; 256],
    }
    type Enumerate = unsafe extern "C" fn(*mut u32, *mut Layer) -> i32;
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let Some(symbol) = HostLibrary::load("libvulkan.so.1")
            .and_then(|library| library.symbol("vkEnumerateInstanceLayerProperties"))
        else { return false };
        let enumerate = unsafe { std::mem::transmute::<usize, Enumerate>(symbol) };
        let mut count = 0;
        if unsafe { enumerate(&mut count, ptr::null_mut()) } != 0 || count == 0 {
            return false;
        }
        let mut layers = Vec::with_capacity(count as usize);
        let status = unsafe { enumerate(&mut count, layers.as_mut_ptr()) };
        if status != 0 {
            return false;
        }
        unsafe { layers.set_len(count as usize) };
        layers.iter().any(|layer| layer.name.starts_with(VALIDATION_LAYER.to_bytes_with_nul()))
    })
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
                features: load!("vkGetPhysicalDeviceFeatures"),
                memory: load!("vkGetPhysicalDeviceMemoryProperties"),
                memory2: library.symbol("vkGetPhysicalDeviceMemoryProperties2")
                    .map(|symbol| unsafe { std::mem::transmute(symbol) }),
                queues: load!("vkGetPhysicalDeviceQueueFamilyProperties"),
                create_device: load!("vkCreateDevice"),
                device_proc: load!("vkGetDeviceProcAddr"),
                get_queue: load!("vkGetDeviceQueue"),
                destroy_device: load!("vkDestroyDevice"),
                create_cache: load!("vkCreatePipelineCache"),
                cache_data: load!("vkGetPipelineCacheData"),
                destroy_cache: load!("vkDestroyPipelineCache"),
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
            let layer = VALIDATION_LAYER.as_ptr();
            if super::debug::requested() {
                info.layer_count = 1;
                info.layers = std::ptr::from_ref(&layer).cast();
            }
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
                        cache_uuid: properties.pipeline_cache_uuid,
                        kind: properties.kind,
                        local_memory,
                        nonlocal_memory,
                        memory_usage: Default::default(),
                        memory_reservation: Default::default(),
                        has_memory_budget: indexed && properties.api_version >= (1 << 22 | 1 << 12)
                            && indexing::supports_extension(&library, physical, c"VK_EXT_memory_budget")
                                == Some(true),
                        has_buffer_marker: indexing::supports_extension(&library, physical, BUFFER_MARKER_EXTENSION) == Some(true),
                        family: family as u32,
                        buffer_image_granularity: properties.buffer_image_granularity,
                        binding_limits: BufferBindingLimits {
                            uniform_range: u64::from(properties.max_uniform_buffer_range),
                            storage_range: u64::from(properties.max_storage_buffer_range),
                            uniform_alignment: properties.min_uniform_buffer_offset_alignment.max(1),
                            storage_alignment: properties.min_storage_buffer_offset_alignment.max(1),
                        },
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

impl Adapter {
    pub(super) fn memory_budget(&self, segment: u32) -> u64 {
        let fallback = if segment == 0 { self.local_memory } else { self.nonlocal_memory };
        let Some(query) = backend().and_then(|backend| backend.vk.memory2)
            .filter(|_| self.has_memory_budget)
        else {
            return fallback;
        };
        let mut budget = MemoryBudget {
            kind: 1000237000,
            next: ptr::null_mut(),
            budgets: [0; 16],
            usages: [0; 16],
        };
        let mut properties = MemoryProperties2 {
            kind: 1000059006,
            next: (&mut budget as *mut MemoryBudget).cast(),
            properties: unsafe { std::mem::zeroed() },
        };
        unsafe { query(self.physical, &mut properties) };
        if properties.properties.heap_count == 0 {
            return fallback;
        }
        let mut total = 0u64;
        for (heap, amount) in properties.properties.heaps.iter()
            .take(properties.properties.heap_count as usize)
            .zip(budget.budgets)
        {
            if u32::from(heap.flags & 1 == 0) == segment {
                total = total.saturating_add(amount);
            }
        }
        total
    }
}

pub(super) fn adapters() -> &'static [Adapter] {
    backend().map_or(&[], |backend| backend.adapters.as_slice())
}

pub(super) struct Device {
    handle: Handle,
    cache_header: [u8; 32],
    lost: std::sync::atomic::AtomicBool,
    fences: std::sync::Mutex<Vec<std::sync::Weak<super::fence::FenceProgress>>>,
    pub queue: Handle,
    pub timestamp_frequency: Option<u64>,
    pub indexing: Option<indexing::Limits>,
    pub cube_arrays: bool,
    pub pipeline_statistics: bool,
    pub write_buffer_marker: Option<WriteBufferMarker>,
    pub binding_limits: BufferBindingLimits,
}

impl Device {
    pub(super) const REMOVED: i32 = 0x887a_0005u32 as i32; // DXGI_ERROR_DEVICE_REMOVED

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
        let mut supported = [0; 55];
        unsafe { (vk.features)(adapter.physical, &mut supported) };
        let mut core = limits.as_ref().map_or([0; 55], |indexing| indexing.core_features);
        core[2] = supported[2]; // imageCubeArray
        core[24] = supported[24]; // pipelineStatisticsQuery
        let mut marker_enabled = adapter.has_buffer_marker;
        let mut create = |info: &mut DeviceInfo, mutable: bool| {
            // Keep the optional marker extension independent of descriptor indexing.
            let mut extensions = Vec::new();
            if mutable {
                extensions.push(indexing::MUTABLE_EXTENSION.as_ptr());
            }
            if marker_enabled {
                extensions.push(BUFFER_MARKER_EXTENSION.as_ptr());
            }
            info.extension_count = extensions.len() as u32;
            info.extensions = extensions.as_ptr().cast();
            let mut status = unsafe { (vk.create_device)(adapter.physical, info, ptr::null(), &mut handle) };
            if status != 0 && marker_enabled {
                marker_enabled = false;
                info.extension_count -= 1;
                status = unsafe { (vk.create_device)(adapter.physical, info, ptr::null(), &mut handle) };
            }
            status == 0
        };
        if limits.is_some() {
            let mut mutable = indexing::Mutable::new(true);
            let features = indexing::Features::enable(&mut mutable);
            info.next = (&features as *const indexing::Features).cast();
            info.features = core.as_ptr().cast();
            if !create(&mut info, true) {
                limits = None;
            }
        }
        if limits.is_none() {
            info.next = ptr::null();
            let mut fallback = [0u32; 55];
            fallback[2] = core[2];
            fallback[24] = core[24];
            info.features = fallback.as_ptr().cast();
            if !create(&mut info, false) {
                return None;
            }
        }
        let write_buffer_marker = if marker_enabled {
            let address = unsafe { (vk.device_proc)(handle, c"vkCmdWriteBufferMarkerAMD".as_ptr()) };
            (!address.is_null()).then(|| unsafe { std::mem::transmute::<_, WriteBufferMarker>(address) })
        } else {
            None
        };
        let mut cache_header = [0; 32];
        for (word, value) in cache_header[..16].chunks_exact_mut(4).zip([32u32, 1, adapter.vendor, adapter.device]) {
            word.copy_from_slice(&value.to_le_bytes());
        }
        cache_header[16..].copy_from_slice(&adapter.cache_uuid);
        let mut device = Self {
            handle,
            cache_header,
            lost: std::sync::atomic::AtomicBool::new(false),
            fences: std::sync::Mutex::default(),
            queue: 0,
            timestamp_frequency: adapter.timestamp_frequency,
            indexing: limits,
            cube_arrays: core[2] != 0,
            pipeline_statistics: core[24] != 0,
            write_buffer_marker,
            binding_limits: adapter.binding_limits,
        };
        unsafe { (vk.get_queue)(handle, adapter.family, 0, &mut device.queue) };
        (device.queue != 0).then_some(device)
    }

    pub(super) fn observe_queue_result(&self, result: Result<(), i32>) -> bool {
        if result == Err(-4) { // VK_ERROR_DEVICE_LOST
            self.observe_hresult(Self::REMOVED);
        }
        result.is_ok()
    }

    pub(super) fn is_lost(&self) -> bool {
        self.lost.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn observe_hresult(&self, result: i32) {
        if result == Self::REMOVED && !self.lost.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let fences = std::mem::take(&mut *self.fences.lock().unwrap());
            for fence in fences.into_iter().filter_map(|fence| fence.upgrade()) {
                super::fence::complete_removed(&fence);
            }
        }
    }

    pub(super) fn register_fence(&self, fence: &std::sync::Arc<super::fence::FenceProgress>) {
        let mut fences = self.fences.lock().unwrap();
        if self.is_lost() {
            drop(fences);
            super::fence::complete_removed(fence);
        } else {
            fences.retain(|fence| fence.strong_count() != 0);
            fences.push(std::sync::Arc::downgrade(fence));
        }
    }

    pub(super) fn removed_reason(&self) -> i32 {
        if self.is_lost() { Self::REMOVED } else { 0 }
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
