//! Vulkan command recording for the D3D12 descriptor binding path.
use super::{Device, Handle};
use mead_host::linux_x11::HostLibrary;
use std::{ffi::c_void, ptr, sync::OnceLock};

struct Api {
    create_pool: unsafe extern "C" fn(Handle, *const PoolInfo, *const c_void, *mut Handle) -> i32,
    destroy_pool: unsafe extern "C" fn(Handle, Handle, *const c_void),
    allocate: unsafe extern "C" fn(Handle, *const AllocateInfo, *mut Handle) -> i32,
    begin: unsafe extern "C" fn(Handle, *const BeginInfo) -> i32,
    end: unsafe extern "C" fn(Handle) -> i32,
    submit: unsafe extern "C" fn(Handle, u32, *const SubmitInfo, Handle) -> i32,
    wait_idle: unsafe extern "C" fn(Handle) -> i32,
    clear_image: unsafe extern "C" fn(Handle, Handle, u32, *const [f32; 4], u32, *const [u32; 5]),
    fill_buffer: unsafe extern "C" fn(Handle, Handle, u64, u64, u32),
    copy_buffer: unsafe extern "C" fn(Handle, Handle, Handle, u32, *const BufferCopy),
    upload_image: unsafe extern "C" fn(Handle, Handle, Handle, u32, u32, *const ImageCopy),
    download_image: unsafe extern "C" fn(Handle, Handle, u32, Handle, u32, *const ImageCopy),
    barrier: unsafe extern "C" fn(
        Handle,
        u32,
        u32,
        u32,
        u32,
        *const MemoryBarrier,
        u32,
        *const c_void,
        u32,
        *const ImageBarrier,
    ),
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
            create_pool: load!("vkCreateCommandPool"),
            destroy_pool: load!("vkDestroyCommandPool"),
            allocate: load!("vkAllocateCommandBuffers"),
            begin: load!("vkBeginCommandBuffer"),
            end: load!("vkEndCommandBuffer"),
            submit: load!("vkQueueSubmit"),
            wait_idle: load!("vkQueueWaitIdle"),
            clear_image: load!("vkCmdClearColorImage"),
            fill_buffer: load!("vkCmdFillBuffer"),
            copy_buffer: load!("vkCmdCopyBuffer"),
            upload_image: load!("vkCmdCopyBufferToImage"),
            download_image: load!("vkCmdCopyImageToBuffer"),
            barrier: load!("vkCmdPipelineBarrier"),
        })
    })
    .as_ref()
}

#[repr(C)]
struct PoolInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    family: u32,
}

#[repr(C)]
struct AllocateInfo {
    kind: u32,
    next: *const c_void,
    pool: Handle,
    level: u32,
    count: u32,
}

#[repr(C)]
struct BeginInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    inheritance: *const c_void,
}

#[repr(C)]
struct SubmitInfo {
    kind: u32,
    next: *const c_void,
    wait_count: u32,
    wait_semaphores: *const Handle,
    wait_stages: *const u32,
    command_count: u32,
    commands: *const Handle,
    signal_count: u32,
    signal_semaphores: *const Handle,
}

#[repr(C)]
struct BufferCopy {
    source_offset: u64,
    dest_offset: u64,
    size: u64,
}

#[repr(C)]
struct MemoryBarrier {
    kind: u32,
    next: *const c_void,
    from: u32,
    to: u32,
}

#[repr(C)]
pub(in crate::d3d12) struct ImageCopy {
    pub offset: u64,
    pub row_length: u32,
    pub image_height: u32,
    pub subresource: [u32; 4],
    pub origin: [i32; 3],
    pub extent: [u32; 3],
}

#[repr(C)]
struct ImageBarrier {
    kind: u32,
    next: *const c_void,
    source_access: u32,
    dest_access: u32,
    old_layout: u32,
    new_layout: u32,
    source_queue: u32,
    dest_queue: u32,
    image: Handle,
    range: [u32; 5],
}

pub(in crate::d3d12) struct Recording {
    api: &'static Api,
    device: Handle,
    pool: Handle,
    pub handle: Handle,
}

impl Recording {
    pub(in crate::d3d12) fn new(device: &Device, family: u32) -> Option<Self> {
        Self::new_on_device(device.handle, family)
    }

    pub(super) fn new_on_device(device: Handle, family: u32) -> Option<Self> {
        let api = api()?;
        let mut recording = Self {
            api,
            device,
            pool: 0,
            handle: 0,
        };
        let pool = PoolInfo {
            kind: 39,
            next: ptr::null(),
            flags: 0,
            family,
        };
        unsafe {
            if (api.create_pool)(device, &pool, ptr::null(), &mut recording.pool) != 0 {
                return None;
            }
            let allocate = AllocateInfo {
                kind: 40,
                next: ptr::null(),
                pool: recording.pool,
                level: 0,
                count: 1,
            };
            if (api.allocate)(device, &allocate, &mut recording.handle) != 0 {
                return None;
            }
            let begin = BeginInfo {
                kind: 42,
                next: ptr::null(),
                flags: 0,
                inheritance: ptr::null(),
            };
            if (api.begin)(recording.handle, &begin) != 0 {
                return None;
            }
        }
        Some(recording)
    }

    pub(in crate::d3d12) fn initialize_image(&self, image: Handle, mips: u32) {
        let barrier = ImageBarrier {
            kind: 45,
            next: ptr::null(),
            source_access: 0,
            dest_access: 0x18000,
            old_layout: 0,
            new_layout: 1,
            source_queue: u32::MAX,
            dest_queue: u32::MAX,
            image,
            range: [1, 0, mips, 0, 1],
        };
        unsafe {
            (self.api.barrier)(
                self.handle,
                1,
                0x10000,
                0,
                0,
                ptr::null(),
                0,
                ptr::null(),
                1,
                &barrier,
            )
        };
    }

    pub(in crate::d3d12) fn zero_buffer(&self, buffer: Handle) {
        unsafe { (self.api.fill_buffer)(self.handle, buffer, 0, u64::MAX, 0) };
        self.after_copy();
    }

    pub(in crate::d3d12) fn copy_buffer(
        &self,
        source: Handle,
        source_offset: u64,
        dest: Handle,
        dest_offset: u64,
        size: u64,
    ) {
        let copy = BufferCopy {
            source_offset,
            dest_offset,
            size,
        };
        unsafe { (self.api.copy_buffer)(self.handle, source, dest, 1, &copy) };
        self.after_copy();
    }

    pub(in crate::d3d12) fn copy_image(
        &self,
        buffer: Handle,
        image: Handle,
        upload: bool,
        copy: &ImageCopy,
    ) {
        unsafe {
            if upload {
                (self.api.upload_image)(self.handle, buffer, image, 1, 1, copy);
            } else {
                (self.api.download_image)(self.handle, image, 1, buffer, 1, copy);
            }
        }
        self.after_copy();
    }

    pub(in crate::d3d12) fn clear_color(&self, image: Handle, mip: u32, color: &[f32; 4]) {
        unsafe { (self.api.clear_image)(self.handle, image, 1, color, 1, &[1, mip, 1, 0, 1]) };
        self.after_copy();
    }

    fn after_copy(&self) {
        // Make copied data visible to later GPU operations and coherent host reads.
        let barrier = MemoryBarrier {
            kind: 46,
            next: ptr::null(),
            from: 0x1000,
            to: 0xa000,
        };
        unsafe {
            (self.api.barrier)(
                self.handle,
                0x1000,
                0x14000,
                0,
                1,
                &barrier,
                0,
                ptr::null(),
                0,
                ptr::null(),
            );
        }
    }

    pub(in crate::d3d12) fn resource_barrier(&self) {
        // This backend keeps images in GENERAL. Use a conservative memory
        // dependency for transitions and UAV ordering without changing layout.
        let barrier = MemoryBarrier {
            kind: 46,
            next: ptr::null(),
            from: 0x10000,
            to: 0x18000,
        };
        unsafe {
            (self.api.barrier)(
                self.handle,
                0x10000,
                0x10000,
                0,
                1,
                &barrier,
                0,
                ptr::null(),
                0,
                ptr::null(),
            );
        }
    }

    pub(super) fn copy_present_image(&self, image: Handle, buffer: Handle, width: u32, height: u32) {
        const PRESENT: u32 = 1_000_001_002;
        const TRANSFER_SRC: u32 = 6;
        let barrier = |from, to, source_access, dest_access| ImageBarrier {
            kind: 45, next: ptr::null(), source_access, dest_access,
            old_layout: from, new_layout: to, source_queue: u32::MAX, dest_queue: u32::MAX,
            image, range: [1, 0, 1, 0, 1],
        };
        let copy = ImageCopy {
            offset: 0, row_length: 0, image_height: 0, subresource: [1, 0, 0, 1],
            origin: [0; 3], extent: [width, height, 1],
        };
        unsafe {
            (self.api.barrier)(self.handle, 0x10000, 0x1000, 0, 0, ptr::null(), 0, ptr::null(),
                1, &barrier(PRESENT, TRANSFER_SRC, 0x10000, 0x800));
            (self.api.download_image)(self.handle, image, TRANSFER_SRC, buffer, 1, &copy);
            (self.api.barrier)(self.handle, 0x1000, 0x2000, 0, 0, ptr::null(), 0, ptr::null(),
                1, &barrier(TRANSFER_SRC, PRESENT, 0x800, 0));
        }
        self.after_copy();
    }

    pub(super) fn submit_waiting(&self, queue: Handle, waits: &[Handle]) -> Result<(), i32> {
        let stages = vec![0x10000u32; waits.len()]; // ALL_COMMANDS
        let submit = SubmitInfo {
            kind: 4, next: ptr::null(),
            wait_count: waits.len() as u32, wait_semaphores: waits.as_ptr(), wait_stages: stages.as_ptr(),
            command_count: 1, commands: &self.handle, signal_count: 0, signal_semaphores: ptr::null(),
        };
        let result = unsafe { (self.api.submit)(queue, 1, &submit, 0) };
        if result != 0 {
            return Err(result);
        }
        let result = unsafe { (self.api.wait_idle)(queue) };
        if result == 0 { Ok(()) } else { Err(result) }
    }

    pub(in crate::d3d12) fn submit(&self, queue: Handle) -> bool {
        let submit = SubmitInfo {
            kind: 4,
            next: ptr::null(),
            wait_count: 0,
            wait_semaphores: ptr::null(),
            wait_stages: ptr::null(),
            command_count: 1,
            commands: &self.handle,
            signal_count: 0,
            signal_semaphores: ptr::null(),
        };
        unsafe { (self.api.submit)(queue, 1, &submit, 0) == 0 && (self.api.wait_idle)(queue) == 0 }
    }

    pub(in crate::d3d12) fn close(&self) -> bool {
        unsafe { (self.api.end)(self.handle) == 0 }
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        if self.pool != 0 {
            unsafe { (self.api.destroy_pool)(self.device, self.pool, ptr::null()) };
        }
    }
}
