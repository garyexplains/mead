//! Vulkan buffers and dedicated memory for committed D3D12 buffers.
use super::{Device, Handle, MemoryProperties, backend};
use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::c_void,
    ptr,
    sync::{Arc, OnceLock, atomic::{AtomicU64, Ordering}},
};

type Destroy = unsafe extern "C" fn(Handle, Handle, *const c_void);
struct Api {
    create: unsafe extern "C" fn(Handle, *const BufferInfo, *const c_void, *mut Handle) -> i32,
    destroy: Destroy,
    requirements: unsafe extern "C" fn(Handle, Handle, *mut Requirements),
    allocate: unsafe extern "C" fn(Handle, *const MemoryInfo, *const c_void, *mut Handle) -> i32,
    free: Destroy,
    bind: unsafe extern "C" fn(Handle, Handle, Handle, u64) -> i32,
    map: unsafe extern "C" fn(Handle, Handle, u64, u64, u32, *mut *mut c_void) -> i32,
    unmap: unsafe extern "C" fn(Handle, Handle),
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let library = HostLibrary::load("libvulkan.so.1")?;
        macro_rules! load {
            ($name:literal) => {
                unsafe { std::mem::transmute(library.symbol($name)?) }
            };
        }
        Some(Api {
            create: load!("vkCreateBuffer"),
            destroy: load!("vkDestroyBuffer"),
            requirements: load!("vkGetBufferMemoryRequirements"),
            allocate: load!("vkAllocateMemory"),
            free: load!("vkFreeMemory"),
            bind: load!("vkBindBufferMemory"),
            map: load!("vkMapMemory"),
            unmap: load!("vkUnmapMemory"),
        })
    })
    .as_ref()
}

#[repr(C)]
struct BufferInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    size: u64,
    usage: u32,
    sharing: u32,
    family_count: u32,
    families: *const u32,
}

#[repr(C)]
#[derive(Default)]
pub(super) struct Requirements {
    pub(super) size: u64,
    pub(super) alignment: u64,
    pub(super) types: u32,
}

#[repr(C)]
struct MemoryInfo {
    kind: u32,
    next: *const c_void,
    size: u64,
    index: u32,
}

const INVALID: i32 = 0x80070057u32 as i32;
const UNSUPPORTED: i32 = 0x80004001u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007000eu32 as i32;

fn check(result: i32) -> Result<(), i32> {
    match result {
        0 => Ok(()),
        -1 | -2 => Err(OUT_OF_MEMORY),
        -4 => Err(Device::REMOVED),
        _ => Err(0x80004005u32 as i32),
    }
}

pub(in crate::d3d12) struct Buffer {
    api: &'static Api,
    device: Handle,
    pub handle: Handle,
    memory: Option<Arc<HeapMemory>>,
    offset: u64,
}

pub(in crate::d3d12) struct HeapMemory {
    api: &'static Api,
    device: Handle,
    handle: Handle,
    size: u64,
    index: u32,
    mapped: usize,
    pub(super) device_local: bool,
    usage: Option<&'static AtomicU64>,
    dynamic_budget: bool,
}

impl HeapMemory {
    pub(super) fn new(
        device: &Device,
        physical: Handle,
        requirements: &Requirements,
        heap: u32,
    ) -> Result<Arc<Self>, i32> {
        let query = backend().ok_or(UNSUPPORTED)?.vk.memory;
        Self::new_on_device(device.handle, physical, requirements, heap, query)
    }

    fn new_on_device(
        device: Handle, physical: Handle, requirements: &Requirements, heap: u32,
        query: unsafe extern "C" fn(Handle, *mut MemoryProperties),
    ) -> Result<Arc<Self>, i32> {
        let api = api().ok_or(UNSUPPORTED)?;
        let size = requirements.size;
        if heap != 1 && size > isize::MAX as u64 {
            return Err(OUT_OF_MEMORY);
        }
        let mut memory: MemoryProperties = unsafe { std::mem::zeroed() };
        unsafe { query(physical, &mut memory) };
        let required = if heap == 1 { 1 } else { 0x6 };
        let preferred = if heap == 3 { 0x8 } else { required };
        let index = memory
            .types
            .iter()
            .take(memory.type_count as usize)
            .enumerate()
            .filter(|(index, ty)| {
                requirements.types & (1 << index) != 0 && ty[0] & required == required
            })
            .min_by_key(|(_, ty)| u32::from(ty[0] & preferred != preferred))
            .map(|(index, _)| index as u32)
            .ok_or(UNSUPPORTED)?;
        let info = MemoryInfo {
            kind: 5,
            next: ptr::null(),
            size,
            index,
        };
        let heap_index = memory.types[index as usize][1] as usize;
        let segment = usize::from(memory.heaps[heap_index].flags & 1 == 0);
        let adapter = super::adapters().iter().find(|adapter| adapter.physical == physical);
        let usage = adapter.map(|adapter| &adapter.memory_usage[segment]);
        let mut memory = Self {
            api,
            device: device,
            handle: 0,
            size,
            index,
            mapped: 0,
            device_local: memory.types[index as usize][0] & 1 != 0,
            usage: None,
            dynamic_budget: adapter.is_some_and(|adapter| adapter.has_memory_budget),
        };
        let result = check(unsafe { (api.allocate)(device, &info, ptr::null(), &mut memory.handle) });
        if result == Err(OUT_OF_MEMORY) && memory.dynamic_budget {
            crate::d3d12::budget::allocation_changed();
        }
        result?;
        if heap != 1 {
            let mut mapping = ptr::null_mut();
            check(unsafe { (api.map)(device, memory.handle, 0, size, 0, &mut mapping) })?;
            memory.mapped = mapping as usize;
            unsafe { mapping.cast::<u8>().write_bytes(0, size as usize) };
        }
        if let Some(usage) = usage {
            usage.fetch_add(size, Ordering::Relaxed);
            memory.usage = Some(usage);
        }
        if memory.dynamic_budget {
            crate::d3d12::budget::allocation_changed();
        }
        Ok(Arc::new(memory))
    }

    pub(super) fn binding(&self, requirements: &Requirements, offset: u64) -> Option<Handle> {
        (requirements.types & (1 << self.index) != 0
            && offset % requirements.alignment == 0
            && offset.checked_add(requirements.size)? <= self.size)
            .then_some(self.handle)
    }

    pub(in crate::d3d12) fn for_buffers(
        device: &Device,
        physical: Handle,
        size: u64,
        heap: u32,
    ) -> Result<Arc<Self>, i32> {
        let (_, requirements) = Buffer::unbound(device, size)?;
        Self::new(device, physical, &requirements, heap)
    }
}

impl Drop for HeapMemory {
    fn drop(&mut self) {
        unsafe {
            if self.mapped != 0 {
                (self.api.unmap)(self.device, self.handle);
            }
            if self.handle != 0 {
                (self.api.free)(self.device, self.handle, ptr::null());
            }
        }
        if let Some(usage) = self.usage {
            usage.fetch_sub(self.size, Ordering::Relaxed);
        }
        if self.handle != 0 && self.dynamic_budget {
            crate::d3d12::budget::allocation_changed();
        }
    }
}

fn buffer_info(size: u64) -> Option<BufferInfo> {
    Some(BufferInfo {
        kind: 12,
        next: ptr::null(),
        flags: 0,
        size: size.checked_next_multiple_of(4)?,
        usage: 0xf3,
        sharing: 0,
        family_count: 0,
        families: ptr::null(),
    })
}

pub(in crate::d3d12) fn allocation_requirements(device: &Device, size: u64) -> Option<(u64, u64)> {
    let (_, requirements) = Buffer::unbound(device, size).ok()?;
    Some((requirements.size, requirements.alignment))
}

impl Buffer {
    fn unbound(device: &Device, size: u64) -> Result<(Self, Requirements), i32> {
        Self::unbound_on_device(device.handle, buffer_info(size).ok_or(OUT_OF_MEMORY)?)
    }

    fn unbound_on_device(device: Handle, info: BufferInfo) -> Result<(Self, Requirements), i32> {
        let api = api().ok_or(UNSUPPORTED)?;
        let mut buffer = Self {
            api,
            device: device,
            handle: 0,
            memory: None,
            offset: 0,
        };
        check(unsafe { (api.create)(device, &info, ptr::null(), &mut buffer.handle) })?;
        let mut requirements = Requirements::default();
        unsafe { (api.requirements)(device, buffer.handle, &mut requirements) };
        Ok((buffer, requirements))
    }

    fn bind(
        mut self,
        requirements: Requirements,
        memory: Arc<HeapMemory>,
        offset: u64,
    ) -> Result<Self, i32> {
        let handle = memory.binding(&requirements, offset).ok_or(INVALID)?;
        check(unsafe { (self.api.bind)(self.device, self.handle, handle, offset) })?;
        self.memory = Some(memory);
        self.offset = offset;
        Ok(self)
    }

    pub(in crate::d3d12) fn new(
        device: &Device,
        physical: Handle,
        size: u64,
        heap: u32,
    ) -> Result<Self, i32> {
        if device.is_lost() {
            return Err(Device::REMOVED);
        }
        let result = (|| {
            let (buffer, requirements) = Self::unbound(device, size)?;
            let memory = HeapMemory::new(device, physical, &requirements, heap)?;
            buffer.bind(requirements, memory, 0)
        })();
        if let Err(error) = result {
            device.observe_hresult(error);
        }
        result
    }

    pub(super) fn for_present_readback(device: Handle, physical: Handle, size: u64) -> Option<Self> {
        let library = HostLibrary::load("libvulkan.so.1")?;
        let query = unsafe { std::mem::transmute(library.symbol("vkGetPhysicalDeviceMemoryProperties")?) };
        let mut info = buffer_info(size)?;
        info.usage = 2; // VK_BUFFER_USAGE_TRANSFER_DST_BIT
        let (buffer, requirements) = Self::unbound_on_device(device, info).ok()?;
        let memory = HeapMemory::new_on_device(device, physical, &requirements, 3, query).ok()?;
        buffer.bind(requirements, memory, 0).ok()
    }

    pub(in crate::d3d12) fn placed(
        device: &Device,
        size: u64,
        memory: Arc<HeapMemory>,
        offset: u64,
    ) -> Result<Self, i32> {
        let (buffer, requirements) = Self::unbound(device, size)?;
        buffer.bind(requirements, memory, offset)
    }

    pub(in crate::d3d12) fn device_local_memory(&self) -> Option<bool> {
        self.memory.as_ref().map(|memory| memory.device_local)
    }

    pub(in crate::d3d12) fn mapping(&self) -> Option<*mut c_void> {
        let memory = self.memory.as_ref()?;
        if memory.mapped == 0 {
            return None;
        }
        Some(unsafe { (memory.mapped as *mut u8).add(self.offset as usize).cast() })
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe { (self.api.destroy)(self.device, self.handle, ptr::null()) };
        }
    }
}
