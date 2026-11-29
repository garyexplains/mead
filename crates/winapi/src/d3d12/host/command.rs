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
    create_fence: unsafe extern "C" fn(Handle, *const FenceInfo, *const c_void, *mut Handle) -> i32,
    destroy_fence: unsafe extern "C" fn(Handle, Handle, *const c_void),
    fence_status: unsafe extern "C" fn(Handle, Handle) -> i32,
    wait_fences: unsafe extern "C" fn(Handle, u32, *const Handle, u32, u64) -> i32,
    create_query_pool: unsafe extern "C" fn(Handle, *const QueryPoolInfo, *const c_void, *mut Handle) -> i32,
    destroy_query_pool: unsafe extern "C" fn(Handle, Handle, *const c_void),
    reset_query_pool: unsafe extern "C" fn(Handle, Handle, u32, u32),
    begin_query: unsafe extern "C" fn(Handle, Handle, u32, u32),
    end_query: unsafe extern "C" fn(Handle, Handle, u32),
    write_timestamp: unsafe extern "C" fn(Handle, u32, Handle, u32),
    copy_query_results: unsafe extern "C" fn(Handle, Handle, u32, u32, Handle, u64, u64, u32),
    query_results: unsafe extern "C" fn(Handle, Handle, u32, u32, usize, *mut u64, u64, u32) -> i32,
    clear_image: unsafe extern "C" fn(Handle, Handle, u32, *const [f32; 4], u32, *const [u32; 5]),
    fill_buffer: unsafe extern "C" fn(Handle, Handle, u64, u64, u32),
    copy_buffer: unsafe extern "C" fn(Handle, Handle, Handle, u32, *const BufferCopy),
    copy_texture: unsafe extern "C" fn(Handle, Handle, u32, Handle, u32, u32, *const TextureCopy),
    resolve_image: unsafe extern "C" fn(Handle, Handle, u32, Handle, u32, u32, *const TextureCopy),
    blit_image: unsafe extern "C" fn(Handle, Handle, u32, Handle, u32, u32, *const ImageBlit, u32),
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
            create_fence: load!("vkCreateFence"),
            destroy_fence: load!("vkDestroyFence"),
            fence_status: load!("vkGetFenceStatus"),
            wait_fences: load!("vkWaitForFences"),
            create_query_pool: load!("vkCreateQueryPool"),
            destroy_query_pool: load!("vkDestroyQueryPool"),
            reset_query_pool: load!("vkCmdResetQueryPool"),
            begin_query: load!("vkCmdBeginQuery"),
            end_query: load!("vkCmdEndQuery"),
            write_timestamp: load!("vkCmdWriteTimestamp"),
            copy_query_results: load!("vkCmdCopyQueryPoolResults"),
            query_results: load!("vkGetQueryPoolResults"),
            clear_image: load!("vkCmdClearColorImage"),
            fill_buffer: load!("vkCmdFillBuffer"),
            copy_buffer: load!("vkCmdCopyBuffer"),
            copy_texture: load!("vkCmdCopyImage"),
            resolve_image: load!("vkCmdResolveImage"),
            blit_image: load!("vkCmdBlitImage"),
            upload_image: load!("vkCmdCopyBufferToImage"),
            download_image: load!("vkCmdCopyImageToBuffer"),
            barrier: load!("vkCmdPipelineBarrier"),
        })
    })
    .as_ref()
}

#[repr(C)]
struct FenceInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
}

/// Fence for an empty queue submission that signals after prior work.
pub(in crate::d3d12) struct Completion {
    api: &'static Api,
    device: Handle,
    fence: Handle,
}

impl Completion {
    pub(in crate::d3d12) fn submit(device: &Device) -> Result<Self, i32> {
        Self::submit_commands(device, &[])
    }

    fn submit_commands(device: &Device, commands: &[Handle]) -> Result<Self, i32> {
        let api = api().ok_or(-3)?; // VK_ERROR_INITIALIZATION_FAILED
        let info = FenceInfo { kind: 8, next: ptr::null(), flags: 0 };
        let mut fence = 0;
        let result = unsafe { (api.create_fence)(device.handle, &info, ptr::null(), &mut fence) };
        if result != 0 {
            return Err(result);
        }
        let info = SubmitInfo {
            kind: 4, next: ptr::null(), wait_count: 0, wait_semaphores: ptr::null(),
            wait_stages: ptr::null(), command_count: commands.len() as u32,
            commands: commands.as_ptr(), signal_count: 0, signal_semaphores: ptr::null(),
        };
        let result = unsafe { (api.submit)(device.queue, 1, &info, fence) };
        if result != 0 {
            unsafe { (api.destroy_fence)(device.handle, fence, ptr::null()) };
            return Err(result);
        }
        Ok(Self { api, device: device.handle, fence })
    }

    pub(in crate::d3d12) fn ready(&self) -> Result<bool, i32> {
        match unsafe { (self.api.fence_status)(self.device, self.fence) } {
            0 => Ok(true),
            1 => Ok(false), // VK_NOT_READY
            error => Err(error),
        }
    }
}

#[cfg(test)]
impl Completion {
    pub(in crate::d3d12) fn wait_for_test(&self) -> i32 {
        const TIMEOUT_NS: u64 = 5_000_000_000;
        unsafe { (self.api.wait_fences)(self.device, 1, &self.fence, 1, TIMEOUT_NS) }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        unsafe {
            (self.api.wait_fences)(self.device, 1, &self.fence, 1, u64::MAX);
            (self.api.destroy_fence)(self.device, self.fence, ptr::null());
        }
    }
}

#[repr(C)]
struct QueryPoolInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    query_type: u32,
    count: u32,
    statistics: u32,
}

pub(in crate::d3d12) struct QueryPool {
    api: &'static Api,
    device: Handle,
    handle: Handle,
    stride: u64,
}

impl Drop for QueryPool {
    fn drop(&mut self) {
        unsafe { (self.api.destroy_query_pool)(self.device, self.handle, ptr::null()) };
    }
}

impl QueryPool {
    pub(in crate::d3d12) fn new(device: &Device, count: u32, statistics: bool) -> Option<Self> {
        let api = api()?;
        let info = QueryPoolInfo {
            kind: 11, // VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO
            next: ptr::null(),
            flags: 0,
            query_type: if statistics { 1 } else { 2 }, // PIPELINE_STATISTICS or TIMESTAMP
            count,
            statistics: if statistics { 0x7ff } else { 0 },
        };
        let mut handle = 0;
        if unsafe { (api.create_query_pool)(device.handle, &info, ptr::null(), &mut handle) } != 0 {
            return None;
        }
        Some(Self { api, device: device.handle, handle, stride: if statistics { 88 } else { 8 } })
    }

    pub(in crate::d3d12) fn record(&self, recording: &Recording, index: u32) {
        unsafe {
            (self.api.reset_query_pool)(recording.handle, self.handle, index, 1);
            (self.api.write_timestamp)(recording.handle, 0x2000, self.handle, index);
        }
    }

    pub(in crate::d3d12) fn stride(&self) -> u64 {
        self.stride
    }

    pub(in crate::d3d12) fn begin(&self, recording: &Recording, index: u32) {
        unsafe {
            (self.api.reset_query_pool)(recording.handle, self.handle, index, 1);
            (self.api.begin_query)(recording.handle, self.handle, index, 0);
        }
    }

    pub(in crate::d3d12) fn end(&self, recording: &Recording, index: u32) {
        unsafe { (self.api.end_query)(recording.handle, self.handle, index) };
    }

    pub(in crate::d3d12) fn resolve(
        &self, recording: &Recording, start: u32, count: u32, buffer: Handle, offset: u64, stride: u64,
    ) {
        const WAIT_AND_64BIT: u32 = 3;
        if stride > self.stride {
            // PIPELINE_STATISTICS1 appends three amplification and mesh shader
            // counters. Mead has no mesh shader stages, so these stay zero.
            recording.fill_buffer(buffer, offset, u64::from(count) * stride, 0);
        }
        unsafe {
            (self.api.copy_query_results)(
                recording.handle, self.handle, start, count, buffer, offset, stride, WAIT_AND_64BIT,
            );
        }
        recording.after_copy();
    }
}

pub(in crate::d3d12) struct TimestampSubmission {
    // The fence waits before the pool and command buffer are destroyed.
    completion: Completion,
    pool: QueryPool,
    _recording: Recording,
}

impl TimestampSubmission {
    pub(in crate::d3d12) fn submit(device: &Device, family: u32) -> Result<Self, i32> {
        let pool = QueryPool::new(device, 1, false).ok_or(-3)?;
        let recording = Recording::new(device, family).ok_or(-3)?;
        pool.record(&recording, 0);
        if !recording.close() {
            return Err(-3);
        }
        let completion = Completion::submit_commands(device, &[recording.handle])?;
        Ok(Self { completion, pool, _recording: recording })
    }

    #[cfg(test)]
    pub(in crate::d3d12) fn wait_for_test(&self) -> i32 {
        self.completion.wait_for_test()
    }

    pub(in crate::d3d12) fn read(&self) -> Result<Option<u64>, i32> {
        if !self.completion.ready()? {
            return Ok(None);
        }
        let pool = &self.pool;
        let mut value = 0;
        match unsafe { (pool.api.query_results)(pool.device, pool.handle, 0, 1, 8, &mut value, 8, 1) } {
            0 => Ok(Some(value)),
            1 => Ok(None),
            error => Err(error),
        }
    }
}

pub(in crate::d3d12) fn clock_sample(device: &Device, family: u32) -> Option<(u64, u64)> {
    let pool = QueryPool::new(device, 1, false)?;
    let api = pool.api;
    let recording = Recording::new(device, family)?;
    pool.record(&recording, 0);
    if !recording.close() {
        return None;
    }
    let mut before = 0;
    let mut after = 0;
    // Bound the GPU measurement in the same clock domain as guest QPC.
    unsafe { crate::host::QueryPerformanceCounter(&mut before) };
    if !recording.submit(device) {
        return None;
    }
    unsafe { crate::host::QueryPerformanceCounter(&mut after) };
    let mut gpu = 0;
    if unsafe { (api.query_results)(device.handle, pool.handle, 0, 1, 8, &mut gpu, 8, 1) } != 0 {
        return None;
    }
    Some((gpu, (before + (after - before) / 2) as u64))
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
pub(in crate::d3d12) struct TextureCopy {
    pub source_subresource: [u32; 4],
    pub source_offset: [i32; 3],
    pub dest_subresource: [u32; 4],
    pub dest_offset: [i32; 3],
    pub extent: [u32; 3],
}

#[repr(C)]
struct ImageBlit {
    source_subresource: [u32; 4],
    source_offsets: [[i32; 3]; 2],
    destination_subresource: [u32; 4],
    destination_offsets: [[i32; 3]; 2],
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
        self.initialize_image_layers(image, mips, 1);
    }

    pub(in crate::d3d12) fn initialize_image_layers(&self, image: Handle, mips: u32, layers: u32) {
        self.discard_image_range(image, [0, mips], [0, layers], 1);
    }

    pub(in crate::d3d12) fn discard_image(&self, image: Handle, mut first: u32, mut count: u32, mips: u32) {
        // D3D12 indexes mips within each array slice. Vulkan describes a
        // rectangle of mips and slices, so split at incomplete layer boundaries.
        while count != 0 {
            let (mip, layer) = (first % mips, first / mips);
            let (mip_count, layer_count) = if mip == 0 && count >= mips {
                (mips, count / mips)
            } else {
                (count.min(mips - mip), 1)
            };
            self.discard_image_range(image, [mip, mip_count], [layer, layer_count], 0x10000);
            let used = mip_count * layer_count;
            first += used;
            count -= used;
        }
    }

    fn discard_image_range(
        &self, image: Handle, [first_mip, mips]: [u32; 2], [first_layer, layers]: [u32; 2], stage: u32,
    ) {
        let barrier = ImageBarrier {
            kind: 45,
            next: ptr::null(),
            source_access: if stage == 1 { 0 } else { 0x10000 },
            dest_access: 0x18000,
            old_layout: 0,
            new_layout: 1,
            source_queue: u32::MAX,
            dest_queue: u32::MAX,
            image,
            range: [1, first_mip, mips, first_layer, layers],
        };
        unsafe {
            (self.api.barrier)(
                self.handle,
                stage,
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
        self.fill_buffer(buffer, 0, u64::MAX, 0);
    }

    pub(in crate::d3d12) fn fill_buffer(&self, buffer: Handle, offset: u64, size: u64, value: u32) {
        unsafe { (self.api.fill_buffer)(self.handle, buffer, offset, size, value) };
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

    pub(in crate::d3d12) fn copy_texture_layers(
        &self, source: Handle, dest: Handle, width: u32, height: u32, mip_levels: u16, layers: u32,
    ) {
        let regions: Vec<_> = (0..u32::from(mip_levels))
            .map(|mip| TextureCopy {
                source_subresource: [1, mip, 0, layers],
                source_offset: [0; 3],
                dest_subresource: [1, mip, 0, layers],
                dest_offset: [0; 3],
                extent: [(width >> mip).max(1), (height >> mip).max(1), 1],
            })
            .collect();
        self.copy_texture_regions(source, dest, &regions);
    }

    pub(in crate::d3d12) fn copy_texture_regions(
        &self,
        source: Handle,
        dest: Handle,
        regions: &[TextureCopy],
    ) {
        // Mead's D3D12 images remain in VK_IMAGE_LAYOUT_GENERAL.
        unsafe {
            (self.api.copy_texture)(
                self.handle, source, 1, dest, 1, regions.len() as u32, regions.as_ptr(),
            )
        };
        self.after_copy();
    }

    pub(in crate::d3d12) fn resolve_image(&self, source: Handle, dest: Handle, region: &TextureCopy) {
        unsafe { (self.api.resolve_image)(self.handle, source, 1, dest, 1, 1, region) };
        self.after_copy();
    }

    pub(in crate::d3d12) fn clear_color(&self, image: Handle, mip: u32, color: &[f32; 4]) {
        self.clear_color_layers(image, mip, color, [0, 1]);
    }

    pub(in crate::d3d12) fn clear_color_layers(
        &self, image: Handle, mip: u32, color: &[f32; 4], [first, count]: [u32; 2],
    ) {
        unsafe { (self.api.clear_image)(self.handle, image, 1, color, 1, &[1, mip, 1, first, count]) };
        self.after_copy();
    }

    pub(in crate::d3d12) fn blit_mip(
        &self, image: Handle, level: u32, width: u32, height: u32, [first, count]: [u32; 2],
    ) {
        let offsets = |level: u32| [[0; 3], [(width >> level).max(1) as i32, (height >> level).max(1) as i32, 1]];
        let region = ImageBlit {
            source_subresource: [1, level - 1, first, count],
            source_offsets: offsets(level - 1),
            destination_subresource: [1, level, first, count],
            destination_offsets: offsets(level),
        };
        unsafe { (self.api.blit_image)(self.handle, image, 1, image, 1, 1, &region, 1) };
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

    pub(in crate::d3d12) fn submit(&self, device: &Device) -> bool {
        !device.is_lost() && device.observe_queue_result(self.submit_waiting(device.queue, &[]))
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
