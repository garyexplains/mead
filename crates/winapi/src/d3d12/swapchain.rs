//! Windowed DXGI flip chains backed by Vulkan images. Presentation uses a
//! coherent staging buffer and the same X11 pixel upload as the Linux UI.
use super::{
    DXGI_NOT_FOUND, DXGI_UNSUPPORTED, E_INVALIDARG, E_POINTER, Guid, Object, State, host, output,
    query, resource,
};
use mead_host::linux_x11;
use std::{
    collections::HashSet,
    ptr,
    sync::{Arc, LazyLock, Mutex},
};

const INVALID_CALL: i32 = 0x887a0001u32 as i32;
const CORE_WINDOW_INTEROP: Guid = Guid(
    0x45d64a29, 0xa63e, 0x4cb6, [0xb4, 0x98, 0x57, 0x81, 0xd2, 0x98, 0xcb, 0x4f],
);

struct CoreWindow(usize);

impl CoreWindow {
    unsafe fn slot(&self, index: usize) -> usize {
        unsafe { (*(self.0 as *const *const usize)).add(index).read() }
    }

    unsafe fn query(object: usize, iid: *const Guid, out: *mut usize) -> i32 {
        let table = unsafe { *(object as *const *const usize) };
        let query: unsafe extern "win64" fn(usize, *const Guid, *mut usize) -> i32 =
            unsafe { std::mem::transmute(table.read()) };
        unsafe { query(object, iid, out) }
    }
}

impl Drop for CoreWindow {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(self.slot(2)) };
        unsafe { release(self.0) };
    }
}

pub(super) extern "win64" fn set_matrix_transform(
    _: *const Object,
    _: *const [f32; 6],
) -> i32 {
    // Matrix transforms are reserved for composition swap chains. Every
    // swap chain created by this module currently targets an HWND.
    INVALID_CALL
}

pub(super) extern "win64" fn get_matrix_transform(
    _: *const Object,
    _: *mut [f32; 6],
) -> i32 {
    INVALID_CALL
}

pub(super) unsafe extern "win64" fn get_core_window(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let Some(window) = &unsafe { chain(this) }.core_window else { return INVALID_CALL };
    if iid.is_null() {
        return E_INVALIDARG;
    }
    unsafe { CoreWindow::query(window.0, iid, out.cast()) }
}
const ALLOW_TEARING: u32 = 0x800;
const FRAME_LATENCY_WAITABLE_OBJECT: u32 = 0x40;
const PRESENT_ALLOW_TEARING: u32 = 0x200;
const PRESENT_DO_NOT_WAIT: u32 = 0x8;
const PRESENT_RESTRICT_TO_OUTPUT: u32 = 0x40;
const WAS_STILL_DRAWING: i32 = 0x887a_000au32 as i32;
const DEFAULT_BACKGROUND: [f32; 4] = [0., 0., 0., 1.];
const E_FAIL: i32 = 0x8000_4005u32 as i32;
const SWAP: Guid = Guid(
    0x310d36a0,
    0xd2e7,
    0x4c0a,
    [0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a],
);
const SWAP1: Guid = Guid(
    0x790a45f7,
    0x0d42,
    0x4876,
    [0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa],
);
const SWAP2: Guid = Guid(
    0xa8be2ac4,
    0x199f,
    0x4946,
    [0xb3, 0x31, 0x79, 0x59, 0x9f, 0xb9, 0x8d, 0xe7],
);
const SWAP3: Guid = Guid(
    0x94d99bdb,
    0xf1f8,
    0x4ab0,
    [0xb2, 0x36, 0x7d, 0xa0, 0x17, 0x0e, 0xda, 0xb1],
);
pub(super) const DXGI_OBJECT: Guid = Guid(
    0xaec22fb8,
    0x76f3,
    0x4639,
    [0x9b, 0xe0, 0x28, 0xeb, 0x43, 0xa6, 0x7a, 0x2e],
);
const DXGI_SUBOBJECT: Guid = Guid(
    0x3d3e0379,
    0xf9de,
    0x4d58,
    [0xbb, 0x6c, 0x18, 0xd6, 0x29, 0x92, 0xf1, 0xa6],
);

pub(super) fn supports(iid: &Guid) -> bool {
    [SWAP, SWAP1, SWAP2, SWAP3, DXGI_OBJECT, DXGI_SUBOBJECT].contains(iid)
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct Desc {
    width: u32,
    height: u32,
    format: u32,
    stereo: u32,
    sample_count: u32,
    sample_quality: u32,
    usage: u32,
    buffers: u32,
    scaling: u32,
    effect: u32,
    alpha: u32,
    flags: u32,
}

#[repr(C)]
pub(super) struct Fullscreen {
    refresh: [u32; 2],
    scanline: u32,
    scaling: u32,
    windowed: u32,
}

#[repr(C)]
pub(super) struct LegacyDesc {
    width: u32,
    height: u32,
    refresh: [u32; 2],
    format: u32,
    scanline: u32,
    scaling: u32,
    sample_count: u32,
    sample_quality: u32,
    usage: u32,
    buffers: u32,
    hwnd: usize,
    windowed: u32,
    effect: u32,
    flags: u32,
}

struct Frames {
    staging: host::buffer::Buffer,
    resources: Vec<Arc<Object>>,
    desc: Desc,
    source: [u32; 2],
    previous: Vec<u32>,
    pitch: u32,
    current: u32,
}

pub(super) struct Chain {
    frames: Mutex<FrameState>,
    factory: Arc<Object>,
    device: Arc<Object>,
    queue: Arc<super::fence::QueueWork>,
    availability: Option<FrameAvailability>,
    restricted_output: Option<Arc<Object>>,
    window: WindowLease,
    core_window: Option<CoreWindow>,
}

struct FrameAvailability(usize);

impl FrameAvailability {
    fn new(flags: u32) -> Result<Option<Self>, i32> {
        if flags & FRAME_LATENCY_WAITABLE_OBJECT == 0 {
            return Ok(None);
        }
        let event = unsafe { crate::sync::CreateEventW(ptr::null(), 1, 1, ptr::null()) };
        if event == 0 {
            return Err(0x8007_000eu32 as i32); // E_OUTOFMEMORY
        }
        Ok(Some(Self(event)))
    }

    fn duplicate(&self) -> usize {
        crate::sync::duplicate_sync_handle(self.0).unwrap_or(0)
    }

    fn begin_present(&self) -> PresentInFlight<'_> {
        crate::sync::ResetEvent(self.0);
        PresentInFlight(self)
    }
}

impl Drop for FrameAvailability {
    fn drop(&mut self) {
        crate::sync::close_sync_handle(self.0);
    }
}

struct PresentInFlight<'a>(&'a FrameAvailability);

impl Drop for PresentInFlight<'_> {
    fn drop(&mut self) {
        let Self(available) = self;
        crate::sync::SetEvent(available.0);
    }
}

struct FrameState {
    frames: Frames,
    presents: u32,
    statistics: Option<FrameStatistics>,
    last_interval: u32,
    maximum_latency: u32,
    rotation: u32,
    background: [f32; 4],
}

static WINDOWS: LazyLock<Mutex<HashSet<usize>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

struct WindowLease(usize);

impl WindowLease {
    fn acquire(hwnd: usize) -> Option<Self> {
        WINDOWS.lock().unwrap().insert(hwnd).then(|| Self(hwnd))
    }
}

impl Drop for WindowLease {
    fn drop(&mut self) {
        WINDOWS.lock().unwrap().remove(&self.0);
    }
}

unsafe fn retain(object: *const Object) -> Arc<Object> {
    unsafe {
        Arc::increment_strong_count(object);
        Arc::from_raw(object)
    }
}

unsafe fn chain<'a>(object: *const Object) -> &'a Chain {
    let State::SwapChain(chain) = (unsafe { &(*object).state }) else {
        unreachable!();
    };
    chain
}

fn size_for(hwnd: usize, desc: &mut Desc) -> Result<(), i32> {
    if desc.width == 0 || desc.height == 0 {
        let mut rect = [0i32; 4];
        if unsafe { crate::user32::GetClientRect(hwnd, rect.as_mut_ptr().cast()) } == 0 {
            return Err(INVALID_CALL);
        }
        if desc.width == 0 {
            desc.width = rect[2].saturating_sub(rect[0]).max(1) as u32;
        }
        if desc.height == 0 {
            desc.height = rect[3].saturating_sub(rect[1]).max(1) as u32;
        }
    }
    if u64::from(desc.width) * u64::from(desc.height) > 16_777_216 {
        return Err(E_INVALIDARG);
    }
    Ok(())
}

impl Frames {
    fn new(device: &Arc<Object>, desc: Desc) -> Result<Self, i32> {
        // Windowed, single-sample flip chains with ordinary 8-bit color.
        if desc.stereo != 0
            || desc.sample_count != 1
            || desc.sample_quality != 0
            || !matches!(desc.effect, 3 | 4)
            || !matches!(desc.format, 28 | 87)
            || desc.scaling > 1
            || desc.alpha > 3
            || desc.flags & !(FRAME_LATENCY_WAITABLE_OBJECT | ALLOW_TEARING) != 0
            || desc.usage & 0x20 == 0
            || desc.usage & !0x30 != 0
        {
            return Err(DXGI_UNSUPPORTED);
        }
        if !(2..=16).contains(&desc.buffers) || desc.width == 0 || desc.height == 0 {
            return Err(INVALID_CALL);
        }
        let State::Device(native) = &device.state else {
            unreachable!();
        };
        let adapter = &host::adapters()[native.index];
        let pitch = desc
            .width
            .checked_mul(4)
            .and_then(|row| row.checked_next_multiple_of(256))
            .ok_or(E_INVALIDARG)?;
        let staging = host::buffer::Buffer::new(
            &native.native,
            adapter.physical,
            u64::from(pitch) * u64::from(desc.height),
            3,
        )?;
        let texture = resource::Desc {
            dimension: 3,
            alignment: 0,
            width: u64::from(desc.width),
            height: desc.height,
            depth: 1,
            mip_levels: 1,
            format: desc.format,
            samples: 1,
            sample_quality: 0,
            layout: 0,
            flags: 1,
        };
        let properties = resource::HeapProperties {
            kind: 1,
            cpu_page: 0,
            memory_pool: 0,
            creation_node: 1,
            visible_nodes: 1,
        };
        let mut resources = Vec::with_capacity(desc.buffers as usize);
        for _ in 0..desc.buffers {
            let mut buffer = ptr::null();
            let result = unsafe {
                resource::committed(
                    Arc::as_ptr(device),
                    &properties,
                    0,
                    &texture,
                    0,
                    ptr::null(),
                    &super::UNKNOWN,
                    &mut buffer,
                )
            };
            if result != 0 {
                return Err(result);
            }
            let buffer = unsafe { Arc::from_raw(buffer) };
            let State::Resource(resource) = &buffer.state else {
                unreachable!();
            };
            resource
                .guest_refs
                .store(0, std::sync::atomic::Ordering::Relaxed);
            resources.push(buffer);
        }
        Ok(Self {
            staging,
            resources,
            source: [desc.width, desc.height],
            previous: Vec::new(),
            desc,
            pitch,
            current: 0,
        })
    }

    fn pixels(&self, device: &Object, do_not_wait: bool) -> Result<Vec<u32>, i32> {
        let State::Device(device) = &device.state else {
            return Err(E_FAIL);
        };
        let State::Resource(resource) = &self.resources[self.current as usize].state else {
            return Err(E_FAIL);
        };
        let resource::Native::Image(image) = &resource.native else {
            return Err(E_FAIL);
        };
        let _queue = if do_not_wait {
            device.queue_lock.try_lock().map_err(|_| WAS_STILL_DRAWING)?
        } else {
            device.queue_lock.lock().unwrap()
        };
        let recording =
            host::command::Recording::new(&device.native, host::adapters()[device.index].family)
                .ok_or(E_FAIL)?;
        let [width, height] = self.source;
        let copy = host::command::ImageCopy {
            offset: 0,
            row_length: self.pitch / 4,
            image_height: 0,
            subresource: [1, 0, 0, 1],
            origin: [0; 3],
            extent: [width, height, 1],
        };
        recording.resource_barrier();
        recording.copy_image(self.staging.handle, image.handle, false, &copy);
        if !recording.close() || !recording.submit(&device.native) {
            let reason = device.native.removed_reason();
            return Err(if reason != 0 { reason } else { E_FAIL });
        }
        let mapping = self.staging.mapping().ok_or(E_FAIL)?.cast::<u32>();
        let mut pixels = Vec::with_capacity(width as usize * height as usize);
        for row in 0..height as usize {
            let source = unsafe {
                std::slice::from_raw_parts(
                    mapping.add(row * (self.pitch / 4) as usize),
                    width as usize,
                )
            };
            if self.desc.format == 28 {
                pixels.extend(source.iter().map(|&pixel| {
                    (pixel & 0x0000_ff00) | ((pixel & 0xff) << 16) | ((pixel >> 16) & 0xff)
                }));
            } else {
                pixels.extend(source.iter().map(|&pixel| pixel & 0x00ff_ffff));
            }
        }
        Ok(pixels)
    }
}

pub(super) unsafe extern "win64" fn create_legacy(
    factory: *const Object,
    queue: *const Object,
    desc: *const LegacyDesc,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if desc.is_null() {
        return INVALID_CALL;
    }
    let legacy = unsafe { desc.read_unaligned() };
    let desc = Desc {
        width: legacy.width,
        height: legacy.height,
        format: legacy.format,
        stereo: 0,
        sample_count: legacy.sample_count,
        sample_quality: legacy.sample_quality,
        usage: legacy.usage,
        buffers: legacy.buffers,
        scaling: 0, // DXGI_SCALING_STRETCH
        effect: legacy.effect,
        alpha: 0,
        flags: legacy.flags,
    };
    let fullscreen = Fullscreen {
        refresh: legacy.refresh,
        scanline: legacy.scanline,
        scaling: legacy.scaling,
        windowed: legacy.windowed,
    };
    unsafe {
        create_for_hwnd(factory, queue, legacy.hwnd, &desc, &fullscreen, ptr::null(), out)
    }
}

pub(super) unsafe extern "win64" fn create_for_hwnd(
    factory: *const Object,
    queue: *const Object,
    hwnd: usize,
    desc: *const Desc,
    fullscreen: *const Fullscreen,
    restrict: *const Object,
    out: *mut *const Object,
) -> i32 {
    unsafe { create_window_chain(factory, queue, hwnd, desc, fullscreen, restrict, out, None) }
}

pub(super) unsafe extern "win64" fn create_for_core_window(
    factory: *const Object, queue: *const Object, window: usize, desc: *const Desc,
    restrict: *const Object, out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if window == 0 || queue.is_null() || desc.is_null() {
        return INVALID_CALL;
    }
    let mut interop = 0;
    let result = unsafe { CoreWindow::query(window, &CORE_WINDOW_INTEROP, &mut interop) };
    if result < 0 {
        return result;
    }
    if interop == 0 {
        return INVALID_CALL;
    }
    let window = CoreWindow(interop);
    let get_handle: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
        unsafe { std::mem::transmute(window.slot(3)) };
    let mut hwnd = 0;
    let result = unsafe { get_handle(interop, &mut hwnd) };
    if result < 0 {
        return result;
    }
    unsafe { create_window_chain(factory, queue, hwnd, desc, ptr::null(), restrict, out, Some(window)) }
}

unsafe fn create_window_chain(
    factory: *const Object, queue: *const Object, hwnd: usize, desc: *const Desc,
    fullscreen: *const Fullscreen, restrict: *const Object, out: *mut *const Object,
    core_window: Option<CoreWindow>,
) -> i32 {
    super::trace!(format_args!("DXGI CreateSwapChainForHwnd({hwnd:#x})"));
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if desc.is_null() || queue.is_null() || linux_x11::window_xid(hwnd).is_none() {
        return INVALID_CALL;
    }
    if unsafe { fullscreen.as_ref() }.is_some_and(|desc| desc.windowed == 0) {
        return DXGI_UNSUPPORTED;
    }
    if unsafe { queue.cast::<usize>().read() } != super::queue_vtable().as_ptr() as usize {
        return E_INVALIDARG;
    }
    let State::Queue(device, queue_desc, work) = (unsafe { &(*queue).state }) else {
        return E_INVALIDARG;
    };
    if queue_desc.kind != 0 {
        return INVALID_CALL;
    }
    let restricted_output = if restrict.is_null() {
        None
    } else {
        let State::Device(device) = &device.state else { return INVALID_CALL };
        match unsafe { retain_restricted_output(restrict, device.index) } {
            Ok(output) => Some(output),
            Err(error) => return error,
        }
    };
    let mut desc = unsafe { desc.read_unaligned() };
    super::trace!(format_args!("DXGI swap chain description {desc:?}"));
    if let Err(error) = size_for(hwnd, &mut desc) {
        return error;
    }
    let Some(window) = WindowLease::acquire(hwnd) else {
        return INVALID_CALL;
    };
    let frames = match Frames::new(device, desc) {
        Ok(frames) => frames,
        Err(error) => {
            super::trace!(format_args!("DXGI swap chain buffers failed: {error:#x}"));
            return error;
        }
    };
    let availability = match FrameAvailability::new(desc.flags) {
        Ok(availability) => availability,
        Err(error) => return error,
    };
    let chain = Chain {
        frames: Mutex::new(FrameState {
            frames,
            presents: 0,
            statistics: None,
            last_interval: 0,
            maximum_latency: 1,
            rotation: 1,
            background: DEFAULT_BACKGROUND,
        }),
        factory: unsafe { retain(factory) },
        device: Arc::clone(device),
        queue: Arc::clone(work),
        availability,
        restricted_output,
        window,
        core_window,
    };
    unsafe { out.write(Object::new_ptr(State::SwapChain(chain))) };
    0
}

pub(super) unsafe extern "win64" fn get_parent(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    unsafe { query(Arc::as_ptr(&chain(this).factory), iid, out) }
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    unsafe { query(Arc::as_ptr(&chain(this).device), iid, out) }
}

pub(super) unsafe extern "win64" fn get_buffer(
    this: *const Object,
    index: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let state = unsafe { chain(this) }.frames.lock().unwrap();
    let Some(resource) = state.frames.resources.get(index as usize) else {
        return INVALID_CALL;
    };
    unsafe { query(Arc::as_ptr(resource), iid, out) }
}

pub(super) unsafe extern "win64" fn get_desc(this: *const Object, out: *mut Desc) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(chain(this).frames.lock().unwrap().frames.desc) };
    0
}

pub(super) unsafe extern "win64" fn get_legacy_desc(
    this: *const Object,
    out: *mut LegacyDesc,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let chain = unsafe { chain(this) };
    let desc = chain.frames.lock().unwrap().frames.desc;
    unsafe {
        out.write(LegacyDesc {
            width: desc.width,
            height: desc.height,
            refresh: [0, 0],
            format: desc.format,
            scanline: 0,
            scaling: 0,
            sample_count: desc.sample_count,
            sample_quality: desc.sample_quality,
            usage: desc.usage,
            buffers: desc.buffers,
            hwnd: chain.window.0,
            windowed: 1,
            effect: desc.effect,
            flags: desc.flags,
        })
    };
    0
}

pub(super) unsafe extern "win64" fn get_hwnd(this: *const Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let chain = unsafe { chain(this) };
    if chain.core_window.is_some() {
        unsafe { out.write_unaligned(0) };
        return INVALID_CALL;
    }
    unsafe { out.write_unaligned(chain.window.0) };
    0
}

pub(super) unsafe extern "win64" fn fullscreen(
    _: *const Object,
    enabled: u32,
    target: *const Object,
) -> i32 {
    if enabled != 0 || !target.is_null() {
        DXGI_UNSUPPORTED
    } else {
        0
    }
}

pub(super) unsafe extern "win64" fn get_fullscreen(
    _: *const Object,
    enabled: *mut u32,
    target: *mut *const Object,
) -> i32 {
    unsafe {
        if !enabled.is_null() {
            enabled.write(0);
        }
        if !target.is_null() {
            target.write(ptr::null());
        }
    }
    0
}

pub(super) unsafe extern "win64" fn get_fullscreen_desc(
    _: *const Object,
    out: *mut Fullscreen,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        out.write(Fullscreen {
            refresh: [0, 0],
            scanline: 0,
            scaling: 0,
            windowed: 1,
        })
    };
    0
}

pub(super) unsafe extern "win64" fn resize(
    this: *const Object,
    count: u32,
    width: u32,
    height: u32,
    format: u32,
    flags: u32,
) -> i32 {
    resize_buffers(unsafe { chain(this) }, count, width, height, format, flags, None)
}

pub(super) unsafe extern "win64" fn resize1(
    this: *const Object,
    count: u32,
    width: u32,
    height: u32,
    format: u32,
    flags: u32,
    node_masks: *const u32,
    queues: *const *const Object,
) -> i32 {
    if node_masks.is_null() || queues.is_null() {
        return INVALID_CALL;
    }
    resize_buffers(unsafe { chain(this) }, count, width, height, format, flags, Some((node_masks, queues)))
}

fn resize_buffers(
    chain: &Chain,
    count: u32,
    width: u32,
    height: u32,
    format: u32,
    flags: u32,
    routing: Option<(*const u32, *const *const Object)>,
) -> i32 {
    let reason = unsafe { super::get_device_removed_reason(Arc::as_ptr(&chain.device)) };
    if reason != 0 {
        return reason;
    }
    let mut state = chain.frames.lock().unwrap();
    if linux_x11::window_xid(chain.window.0).is_none()
        || state.frames.desc.flags != flags
        || state.frames.resources.iter().any(|object| {
            let State::Resource(resource) = &object.state else {
                unreachable!()
            };
            resource
                .guest_refs
                .load(std::sync::atomic::Ordering::Relaxed)
                != 0
        })
    {
        super::trace!(format_args!(
            "DXGI ResizeBuffers rejected: width={width}, height={height}, flags={flags:#x}"
        ));
        return INVALID_CALL;
    }
    let mut desc = state.frames.desc;
    if count != 0 {
        desc.buffers = count;
    }
    if !(2..=16).contains(&desc.buffers) {
        return INVALID_CALL;
    }
    if let Some((node_masks, queues)) = routing {
        for index in 0..desc.buffers as usize {
            let mask = unsafe { node_masks.add(index).read_unaligned() };
            let queue = unsafe { queues.add(index).read_unaligned() };
            if mask > 1 || queue.is_null()
                || unsafe { queue.cast::<usize>().read_unaligned() }
                    != super::queue_vtable().as_ptr() as usize
            {
                return INVALID_CALL;
            }
            let State::Queue(device, queue_desc, _) = (unsafe { &(*queue).state }) else {
                return INVALID_CALL;
            };
            if queue_desc.kind != 0 || !Arc::ptr_eq(device, &chain.device) {
                return INVALID_CALL;
            }
        }
    }
    if format != 0 {
        desc.format = format;
    }
    desc.width = width;
    desc.height = height;
    desc.flags = flags;
    if let Err(error) = size_for(chain.window.0, &mut desc) {
        return error;
    }
    match Frames::new(&chain.device, desc) {
        Ok(frames) => {
            state.frames = frames;
            state.statistics = None;
            0
        }
        Err(error) => error,
    }
}

#[repr(C)]
pub(super) struct TargetMode {
    width: u32,
    height: u32,
    refresh: [u32; 2],
    format: u32,
    scanline: u32,
    scaling: u32,
}

pub(super) unsafe extern "win64" fn resize_target(
    this: *const Object,
    mode: *const TargetMode,
) -> i32 {
    let Some(mode) = (unsafe { mode.as_ref() }) else {
        return INVALID_CALL;
    };
    let hwnd = unsafe { chain(this) }.window.0;
    let mut outer = [0i32; 4];
    let mut client = [0i32; 4];
    if unsafe { crate::user32::GetWindowRect(hwnd, outer.as_mut_ptr().cast()) } == 0
        || unsafe { crate::user32::GetClientRect(hwnd, client.as_mut_ptr().cast()) } == 0
    {
        return INVALID_CALL;
    }
    let target_extent = |requested: u32, left: usize, right: usize| {
        let requested = i64::from(requested);
        let outer = i64::from(outer[right]) - i64::from(outer[left]);
        let client = i64::from(client[right]) - i64::from(client[left]);
        i32::try_from(requested + (outer - client).max(0)).ok()
    };
    let (Some(width), Some(height)) =
        (target_extent(mode.width, 0, 2), target_extent(mode.height, 1, 3))
    else {
        return INVALID_CALL;
    };
    if mode.width == 0 || mode.height == 0 {
        return INVALID_CALL;
    }

    // Windowed targets keep their desktop format and refresh mode.
    const NO_MOVE_ZORDER_OR_ACTIVATION: u32 = 0x0016;
    if crate::user32::SetWindowPos(hwnd, 0, 0, 0, width, height, NO_MOVE_ZORDER_OR_ACTIVATION) == 0 {
        return INVALID_CALL;
    }
    0
}

pub(super) unsafe extern "win64" fn set_background(
    this: *const Object,
    color: *const [f32; 4],
) -> i32 {
    if color.is_null() {
        return E_INVALIDARG;
    }
    let color = unsafe { color.read_unaligned() };
    if !color.iter().all(|value| (0.0..=1.0).contains(value)) {
        return E_INVALIDARG;
    }
    unsafe { chain(this) }.frames.lock().unwrap().background = color;
    0
}

pub(super) unsafe extern "win64" fn get_background(
    this: *const Object,
    color: *mut [f32; 4],
) -> i32 {
    if color.is_null() {
        return INVALID_CALL;
    }
    let background = unsafe { chain(this) }.frames.lock().unwrap().background;
    unsafe { color.write_unaligned(background) };
    0
}

fn background_pixels(
    source: &[u32],
    [width, height]: [u32; 2],
    [client_width, client_height]: [u32; 2],
    background: [f32; 4],
) -> Option<Vec<u32>> {
    if client_width <= width && client_height <= height {
        return None;
    }
    let area = u64::from(client_width) * u64::from(client_height);
    if area == 0 || area > 16_777_216 {
        return None;
    }
    let [red, green, blue, _] = background.map(|value| (value * 255.).round() as u8);
    let mut pixels = vec![u32::from_be_bytes([0, red, green, blue]); area as usize];
    let span = width.min(client_width) as usize;
    for (dest, source) in pixels
        .chunks_exact_mut(client_width as usize)
        .zip(source.chunks_exact(width as usize))
    {
        dest[..span].copy_from_slice(&source[..span]);
    }
    Some(pixels)
}

fn present_pixels(
    hwnd: usize,
    [width, height]: [u32; 2],
    pixels: &[u32],
    scaling: u32,
    background: [f32; 4],
) -> bool {
    if scaling == 1 {
        let mut rect = [0i32; 4];
        if unsafe { crate::user32::GetClientRect(hwnd, rect.as_mut_ptr().cast()) } != 0 {
            let extent = [
                rect[2].saturating_sub(rect[0]).max(0) as u32,
                rect[3].saturating_sub(rect[1]).max(0) as u32,
            ];
            if let Some(padded) = background_pixels(pixels, [width, height], extent, background) {
                return linux_x11::present_guest_rgb(hwnd, extent[0], extent[1], &padded);
            }
        }
    }
    linux_x11::present_guest_rgb(hwnd, width, height, pixels)
}

pub(super) unsafe extern "win64" fn set_rotation(this: *const Object, rotation: u32) -> i32 {
    if !(1..=4).contains(&rotation) {
        return E_INVALIDARG;
    }
    unsafe { chain(this) }.frames.lock().unwrap().rotation = rotation;
    0
}

pub(super) unsafe extern "win64" fn get_rotation(this: *const Object, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let rotation = unsafe { chain(this) }.frames.lock().unwrap().rotation;
    unsafe { out.write_unaligned(rotation) };
    0
}

fn rotate_pixels(mut pixels: Vec<u32>, [width, height]: [u32; 2], rotation: u32) -> ([u32; 2], Vec<u32>) {
    match rotation {
        2 | 4 => {
            let (w, h) = (width as usize, height as usize);
            let mut rotated = Vec::with_capacity(pixels.len());
            for y in 0..w {
                for x in 0..h {
                    let index = if rotation == 2 {
                        (h - 1 - x) * w + y
                    } else {
                        x * w + (w - 1 - y)
                    };
                    rotated.push(pixels[index]);
                }
            }
            ([height, width], rotated)
        }
        3 => {
            pixels.reverse();
            ([width, height], pixels)
        }
        _ => ([width, height], pixels),
    }
}

pub(super) unsafe extern "win64" fn set_source_size(
    this: *const Object,
    width: u32,
    height: u32,
) -> i32 {
    let mut state = unsafe { chain(this) }.frames.lock().unwrap();
    let desc = state.frames.desc;
    if width == 0 || height == 0 || width > desc.width || height > desc.height {
        return E_INVALIDARG;
    }
    if state.frames.source != [width, height] {
        state.frames.source = [width, height];
        state.frames.previous.clear();
    }
    0
}

pub(super) unsafe extern "win64" fn get_source_size(
    this: *const Object,
    width: *mut u32,
    height: *mut u32,
) -> i32 {
    if width.is_null() || height.is_null() {
        return E_INVALIDARG;
    }
    let [w, h] = unsafe { chain(this) }.frames.lock().unwrap().frames.source;
    unsafe {
        width.write_unaligned(w);
        height.write_unaligned(h);
    }
    0
}

pub(super) unsafe extern "win64" fn current(this: *const Object) -> u32 {
    unsafe { chain(this) }.frames.lock().unwrap().frames.current
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct FrameStatistics {
    present_count: u32,
    present_refresh_count: u32,
    sync_refresh_count: u32,
    sync_qpc_time: i64,
    sync_gpu_time: i64,
}

pub(super) unsafe extern "win64" fn frame_statistics(
    this: *const Object,
    out: *mut FrameStatistics,
) -> i32 {
    const FRAME_STATISTICS_DISJOINT: i32 = 0x887a_000b_u32 as i32;
    if out.is_null() {
        return E_POINTER;
    }
    let state = unsafe { chain(this) }.frames.lock().unwrap();
    let Some(statistics) = state.statistics else {
        return FRAME_STATISTICS_DISJOINT;
    };
    unsafe { out.write_unaligned(statistics) };
    0
}

pub(super) unsafe extern "win64" fn present_count(this: *const Object, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(chain(this).frames.lock().unwrap().presents) };
    0
}

pub(super) unsafe extern "win64" fn present(this: *const Object, interval: u32, flags: u32) -> i32 {
    unsafe { present_frame(this, interval, flags, 0, ptr::null(), None) }
}

unsafe fn present_frame(
    this: *const Object,
    interval: u32,
    flags: u32,
    count: u32,
    rects: *const [i32; 4],
    scroll: Option<([i32; 4], [i32; 2])>,
) -> i32 {
    if interval > 4 || flags & !(1 | PRESENT_ALLOW_TEARING | PRESENT_DO_NOT_WAIT | PRESENT_RESTRICT_TO_OUTPUT) != 0 {
        return INVALID_CALL;
    }
    let chain = unsafe { chain(this) };
    if flags & PRESENT_RESTRICT_TO_OUTPUT != 0 && chain.restricted_output.is_none() {
        return INVALID_CALL;
    }
    let reason = unsafe { super::get_device_removed_reason(Arc::as_ptr(&chain.device)) };
    if reason != 0 {
        return reason;
    }
    if linux_x11::window_xid(chain.window.0).is_none() {
        return INVALID_CALL;
    }
    if flags & 1 != 0 {
        return 0;
    }
    let do_not_wait = flags & PRESENT_DO_NOT_WAIT != 0;
    if do_not_wait && !chain.queue.is_idle() {
        return WAS_STILL_DRAWING;
    }
    if !do_not_wait && !chain.queue.finish() {
        return E_FAIL;
    }
    let mut state = if do_not_wait {
        let Ok(state) = chain.frames.try_lock() else { return WAS_STILL_DRAWING };
        state
    } else {
        chain.frames.lock().unwrap()
    };
    if flags & PRESENT_ALLOW_TEARING != 0
        && (interval != 0 || state.frames.desc.flags & ALLOW_TEARING == 0)
    {
        return INVALID_CALL;
    }
    let [width, height] = state.frames.source;
    if count != 0 && rects.is_null() {
        return INVALID_CALL;
    }
    let rects = (0..count as usize)
        .map(|index| unsafe { rects.add(index).read_unaligned() });
    let valid = |[left, top, right, bottom]: [i32; 4]| {
        left >= 0 && top >= 0 && left < right && top < bottom
            && right as u32 <= width && bottom as u32 <= height
    };
    if rects.clone().any(|rect| !valid(rect)) {
        return INVALID_CALL;
    }
    let scroll = match scroll {
        Some((dest, [dx, dy])) if valid(dest) => {
            let shift = [dx, dy, dx, dy];
            let mut source = [0; 4];
            for index in 0..4 {
                let Some(component) = dest[index].checked_sub(shift[index]) else {
                    return INVALID_CALL;
                };
                source[index] = component;
            }
            if !valid(source) {
                return INVALID_CALL;
            }
            Some((dest, source))
        }
        Some(_) => return INVALID_CALL,
        None => None,
    };
    if do_not_wait && interval != 0 {
        let (now, period) = super::display::refresh_clock();
        if state.statistics.is_some_and(|last| {
            now / period < last.sync_qpc_time as u64 / period + u64::from(state.last_interval)
        }) {
            return WAS_STILL_DRAWING;
        }
    }
    let _presenting = chain.availability.as_ref()
        .filter(|_| state.maximum_latency == 1)
        .map(FrameAvailability::begin_present);
    let mut pixels = match state.frames.pixels(&chain.device, do_not_wait) {
        Ok(pixels) => pixels,
        Err(error) => return error,
    };
    if count != 0 && state.frames.previous.len() == pixels.len() {
        let mut composed = state.frames.previous.clone();
        if let Some(([left, top, right, bottom], [source_left, source_top, _, _])) = scroll {
            let stride = width as usize;
            let span = (right - left) as usize;
            for offset in 0..(bottom - top) as usize {
                let src = (source_top as usize + offset) * stride + source_left as usize;
                let dst = (top as usize + offset) * stride + left as usize;
                composed[dst..dst + span].copy_from_slice(&state.frames.previous[src..src + span]);
            }
        }
        for [left, top, right, bottom] in rects {
            for row in top as usize..bottom as usize {
                let start = row * width as usize;
                let range = start + left as usize..start + right as usize;
                composed[range.clone()].copy_from_slice(&pixels[range]);
            }
        }
        pixels = composed;
    }
    let desc = state.frames.desc;
    if interval != 0 && !do_not_wait {
        let (now, period) = super::display::refresh_clock();
        let next_refresh = now / period + 1;
        let previous_release = state.statistics.map_or(0, |last| {
            last.sync_qpc_time as u64 / period + u64::from(state.last_interval)
        });
        super::display::wait_until_tick(next_refresh.max(previous_release) * period);
    }
    let result = if state.rotation == 1 {
        present_pixels(chain.window.0, [width, height], &pixels, desc.scaling, state.background)
    } else {
        let (size, rotated) = rotate_pixels(pixels.clone(), [width, height], state.rotation);
        present_pixels(chain.window.0, size, &rotated, desc.scaling, state.background)
    };
    if !result {
        return INVALID_CALL;
    }
    state.frames.previous = pixels;
    state.frames.current = (state.frames.current + 1) % desc.buffers;
    state.presents = state.presents.wrapping_add(1);
    let (ticks, period) = super::display::refresh_clock();
    let refresh = ticks / period;
    state.last_interval = interval;
    state.statistics = Some(FrameStatistics {
        present_count: state.presents,
        present_refresh_count: refresh as u32,
        sync_refresh_count: refresh as u32,
        sync_qpc_time: (refresh * period) as i64,
        sync_gpu_time: 0,
    });
    super::trace!(format_args!("DXGI presented frame {}", state.presents));
    0
}

#[repr(C)]
pub(super) struct PresentParams {
    count: u32,
    rects: *const c_void,
    scroll: *const c_void,
    offset: *const c_void,
}

use std::ffi::c_void;

pub(super) unsafe extern "win64" fn present1(
    this: *const Object,
    interval: u32,
    flags: u32,
    params: *const PresentParams,
) -> i32 {
    let Some(params) = (unsafe { params.as_ref() }) else {
        return unsafe { present(this, interval, flags) };
    };
    let scroll = if params.scroll.is_null() {
        if !params.offset.is_null() {
            return INVALID_CALL;
        }
        None
    } else {
        let rect = unsafe { params.scroll.cast::<[i32; 4]>().read_unaligned() };
        let offset = if params.offset.is_null() {
            [0; 2]
        } else {
            unsafe { params.offset.cast::<[i32; 2]>().read_unaligned() }
        };
        Some((rect, offset))
    };
    unsafe { present_frame(this, interval, flags, params.count, params.rects.cast(), scroll) }
}

pub(super) unsafe extern "win64" fn containing_output(
    this: *const Object,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let chain = unsafe { chain(this) };
    if linux_x11::window_xid(chain.window.0).is_none() {
        return INVALID_CALL;
    }
    let Some(index) = super::display::primary_adapter() else {
        return DXGI_NOT_FOUND;
    };
    let mut adapter = ptr::null();
    let status = unsafe { super::enum_adapters(Arc::as_ptr(&chain.factory), index as u32, &mut adapter) };
    if status != 0 {
        return status;
    }
    let adapter = unsafe { Arc::from_raw(adapter) };
    unsafe { super::display::enumerate(Arc::as_ptr(&adapter), 0, out) }
}

unsafe fn retain_restricted_output(output: *const Object, device_index: usize) -> Result<Arc<Object>, i32> {
    if unsafe { output.cast::<usize>().read() } != super::display::vtable().as_ptr() as usize {
        return Err(E_INVALIDARG);
    }
    let State::Output(adapter) = (unsafe { &(*output).state }) else {
        return Err(E_INVALIDARG);
    };
    if !matches!(adapter.state, State::Adapter(index, ..) if index == device_index)
        || super::display::primary_adapter() != Some(device_index)
    {
        return Err(INVALID_CALL);
    }
    Ok(unsafe { retain(output) })
}

pub(super) unsafe extern "win64" fn get_restricted_output(this: *const Object, out: *mut *const Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let restricted = unsafe { chain(this) }.restricted_output.as_ref();
    let output = restricted.map_or(ptr::null(), |output| Arc::into_raw(output.clone()));
    unsafe { out.write_unaligned(output) };
    0
}

pub(super) unsafe extern "win64" fn associate_window(
    this: *const Object,
    hwnd: usize,
    flags: u32,
) -> i32 {
    if flags & !7 != 0 || hwnd != 0 && linux_x11::window_xid(hwnd).is_none() {
        return INVALID_CALL;
    }
    let State::Factory(factory) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    factory.window.store(hwnd, std::sync::atomic::Ordering::Relaxed);
    0
}

pub(super) unsafe extern "win64" fn associated_window(this: *const Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let State::Factory(factory) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write(factory.window.load(std::sync::atomic::Ordering::Relaxed)) };
    0
}

pub(super) unsafe extern "win64" fn set_maximum_latency(this: *const Object, latency: u32) -> i32 {
    let chain = unsafe { chain(this) };
    let mut state = chain.frames.lock().unwrap();
    if !(1..=16).contains(&latency) || chain.availability.is_none() {
        return INVALID_CALL;
    }
    state.maximum_latency = latency;
    0
}

pub(super) unsafe extern "win64" fn maximum_latency(this: *const Object, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let chain = unsafe { chain(this) };
    if chain.availability.is_none() {
        return INVALID_CALL;
    }
    let state = chain.frames.lock().unwrap();
    unsafe { out.write(state.maximum_latency) };
    0
}

pub(super) unsafe extern "win64" fn waitable(this: *const Object) -> usize {
    unsafe { chain(this) }.availability.as_ref().map_or(0, FrameAvailability::duplicate)
}

pub(super) unsafe extern "win64" fn check_color_space(
    _: *const Object,
    space: u32,
    out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    // DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, the desktop SDR color space.
    unsafe { out.write(u32::from(space == 0)) };
    0
}

pub(super) extern "win64" fn set_color_space(_: *const Object, space: u32) -> i32 {
    if space == 0 { 0 } else { DXGI_UNSUPPORTED }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d3d12::{D3D12CreateDevice, DEVICE, UNKNOWN, command, descriptors, release};

    #[test]
    fn windowed_swapchain_rejects_matrix_transforms_through_vtable() {
        let table = super::super::swapchain_vtable();
        unsafe {
            let set: extern "win64" fn(*const Object, *const [f32; 6]) -> i32 =
                std::mem::transmute(table[34]);
            let get: extern "win64" fn(*const Object, *mut [f32; 6]) -> i32 =
                std::mem::transmute(table[35]);
            let mut matrix = [1.0, 0.0, 0.0, 1.0, 12.0, 20.0];
            assert_eq!(set(ptr::null(), &matrix), INVALID_CALL);
            assert_eq!(get(ptr::null(), &mut matrix), INVALID_CALL);
            assert_eq!(matrix, [1.0, 0.0, 0.0, 1.0, 12.0, 20.0]);
        }
    }

    #[test]
    fn swapchain_rotation_preserves_pixels_and_swaps_extent() {
        let image = vec![1, 2, 3, 4, 5, 6];
        for (rotation, size, pixels) in [
            (1, [3, 2], [1, 2, 3, 4, 5, 6]),
            (2, [2, 3], [4, 1, 5, 2, 6, 3]),
            (3, [3, 2], [6, 5, 4, 3, 2, 1]),
            (4, [2, 3], [3, 6, 2, 5, 1, 4]),
        ] {
            assert_eq!(rotate_pixels(image.clone(), [3, 2], rotation), (size, pixels.to_vec()));
        }
    }

    #[test]
    fn source_size_crops_vulkan_readback_without_reallocating_buffers() {
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let device = Arc::from_raw(device);
            let mut factory = ptr::null();
            assert_eq!(super::super::CreateDXGIFactory2(
                0, &super::super::FACTORY2, &mut factory,
            ), 0);
            let factory = Arc::from_raw(factory);
            let restricted_output = super::super::display::primary_adapter().map(|index| {
                let adapter = Arc::from_raw(Object::new_ptr(State::Adapter(index, factory.clone(), Default::default())));
                let output = Object::new_ptr(State::Output(adapter));
                assert_eq!(retain_restricted_output(output, usize::MAX).err(), Some(INVALID_CALL));
                let retained = retain_restricted_output(output, index).unwrap();
                assert_eq!(release(output), 1);
                retained
            });
            let expected_output = restricted_output.as_ref().map_or(ptr::null(), Arc::as_ptr);
            let desc = Desc {
                width: 8, height: 8, format: 28, stereo: 0, sample_count: 1,
                sample_quality: 0, usage: 0x20, buffers: 2, scaling: 0,
                effect: 4, alpha: 0, flags: 0,
            };
            let frames = Frames::new(&device, desc).unwrap();
            let first = Arc::as_ptr(&frames.resources[0]);
            let swap = Object::new_ptr(State::SwapChain(Chain {
                frames: Mutex::new(FrameState { frames, presents: 0, statistics: None, last_interval: 0, maximum_latency: 1, rotation: 1, background: DEFAULT_BACKGROUND }),
                factory,
                device: Arc::clone(&device),
                queue: Arc::default(),
                availability: None,
                restricted_output,
                window: WindowLease::acquire(usize::MAX - 58).unwrap(),
                core_window: None,
            }));
            let table = super::super::swapchain_vtable();
            let get_output: unsafe extern "win64" fn(*const Object, *mut *const Object) -> i32 =
                std::mem::transmute(table[24]);
            let mut output = ptr::null();
            assert_eq!(get_output(swap, ptr::null_mut()), E_INVALIDARG);
            assert_eq!(get_output(swap, &mut output), 0);
            assert_eq!(output, expected_output);
            if !output.is_null() {
                assert_eq!(release(output), 1);
            }
            let set: unsafe extern "win64" fn(*const Object, u32, u32) -> i32 =
                std::mem::transmute(table[29]);
            let get: unsafe extern "win64" fn(*const Object, *mut u32, *mut u32) -> i32 =
                std::mem::transmute(table[30]);
            let set_rotation: unsafe extern "win64" fn(*const Object, u32) -> i32 =
                std::mem::transmute(table[27]);
            let get_rotation: unsafe extern "win64" fn(*const Object, *mut u32) -> i32 =
                std::mem::transmute(table[28]);
            let set_background: unsafe extern "win64" fn(*const Object, *const [f32; 4]) -> i32 =
                std::mem::transmute(table[25]);
            let get_background: unsafe extern "win64" fn(*const Object, *mut [f32; 4]) -> i32 =
                std::mem::transmute(table[26]);
            let mut background = [0.; 4];
            assert_eq!(get_background(swap, &mut background), 0);
            assert_eq!(background, DEFAULT_BACKGROUND);
            assert_eq!(set_background(swap, &[1., 0., 0.5, 1.]), 0);
            assert_eq!(set_background(swap, &[0., f32::NAN, 0., 1.]), E_INVALIDARG);
            assert_eq!(get_background(swap, &mut background), 0);
            assert_eq!(background, [1., 0., 0.5, 1.]);
            assert_eq!(
                background_pixels(&[1, 2, 3, 4], [2, 2], [3, 1], background),
                Some(vec![1, 2, 0xff0080])
            );
            let mut rotation = 0;
            assert_eq!(get_rotation(swap, &mut rotation), 0);
            assert_eq!(rotation, 1);
            assert_eq!(set_rotation(swap, 2), 0);
            assert_eq!(set_rotation(swap, 0), E_INVALIDARG);
            assert_eq!(get_rotation(swap, &mut rotation), 0);
            assert_eq!(rotation, 2);
            let (mut width, mut height) = (0, 0);
            assert_eq!(get(swap, &mut width, &mut height), 0);
            assert_eq!((width, height), (8, 8));
            assert_eq!(set(swap, 3, 5), 0);
            assert_eq!(set(swap, 9, 5), E_INVALIDARG);
            assert_eq!(get(swap, &mut width, &mut height), 0);
            assert_eq!((width, height), (3, 5));

            let State::Device(native) = &device.state else { unreachable!() };
            let State::Resource(resource) = &(*first).state else { unreachable!() };
            let resource::Native::Image(image) = &resource.native else { unreachable!() };
            let recording =
                host::command::Recording::new(&native.native, host::adapters()[native.index].family)
                    .unwrap();
            recording.clear_color(image.handle, 0, &[1.0, 0.0, 0.0, 1.0]);
            assert!(recording.close());
            {
                let _queue = native.queue_lock.lock().unwrap();
                assert!(recording.submit(&native.native));
            }
            let chain = chain(swap);
            {
                let state = chain.frames.lock().unwrap();
                assert_eq!(Arc::as_ptr(&state.frames.resources[0]), first);
                {
                    let _busy = native.queue_lock.lock().unwrap();
                    assert_eq!(state.frames.pixels(&device, true), Err(WAS_STILL_DRAWING));
                }
                assert_eq!(state.frames.pixels(&device, true).unwrap(), [0xff0000; 15]);
            }
            drop(recording);
            native.native.observe_hresult(host::Device::REMOVED);
            assert_eq!(present(swap, 0, 0), host::Device::REMOVED);
            assert_eq!(present(swap, 0, 1), host::Device::REMOVED); // DXGI_PRESENT_TEST
            assert_eq!(resize(swap, 0, 8, 8, 0, 0), host::Device::REMOVED);
            assert_eq!(chain.frames.lock().unwrap().presents, 0);
            assert_eq!(release(swap), 0);
        }
    }

    #[test]
    fn frame_latency_handles_share_readiness_and_close_independently() {
        assert!(FrameAvailability::new(0).unwrap().is_none());
        let availability = FrameAvailability::new(FRAME_LATENCY_WAITABLE_OBJECT).unwrap().unwrap();
        let first = availability.duplicate();
        let second = availability.duplicate();
        assert_ne!(first, 0);
        assert_ne!(second, first);
        assert_eq!(crate::sync::WaitForSingleObject(first, 0), 0);
        let presenting = availability.begin_present();
        assert_eq!(crate::sync::WaitForSingleObject(first, 0), 258);
        assert_eq!(crate::sync::WaitForSingleObject(second, 0), 258);
        assert_eq!(crate::storage::CloseHandle(first), 1);
        drop(presenting);
        assert_eq!(crate::sync::WaitForSingleObject(second, 0), 0);
        drop(availability);
        assert_eq!(crate::sync::WaitForSingleObject(second, 0), 0);
        assert_eq!(crate::storage::CloseHandle(second), 1);
    }

    #[test]
    fn window_lease_survives_a_duplicate_request() {
        let first = WindowLease::acquire(usize::MAX - 50).unwrap();
        assert!(WindowLease::acquire(first.0).is_none());
        assert!(WindowLease::acquire(first.0).is_none());
        let hwnd = first.0;
        drop(first);
        assert!(WindowLease::acquire(hwnd).is_some());
    }

    #[test]
    fn flip_chain_presents_vulkan_pixels_and_resizes() {
        if std::env::var_os("MEAD_TEST_REQUIRE_X11").is_none() {
            return;
        }
        unsafe {
            const HWND: usize = usize::MAX - 51;
            let native = linux_x11::create_window("Mead DXGI smoke test", 64, 64, true)
                .expect("X11 display for DXGI presentation");
            linux_x11::register_guest_window(HWND, native);
            struct WindowCleanup;
            impl Drop for WindowCleanup {
                fn drop(&mut self) {
                    linux_x11::unregister_guest_window(HWND);
                }
            }
            let _window = WindowCleanup;
            std::thread::sleep(std::time::Duration::from_millis(150));

            let mut factory = ptr::null();
            assert_eq!(
                super::super::CreateDXGIFactory2(0, &super::super::FACTORY2, &mut factory),
                0
            );
            let mut device = ptr::null();
            assert_eq!(
                D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device),
                0
            );
            let mut queue = ptr::null();
            let queue_desc = super::super::QueueDesc {
                kind: 0,
                priority: 0,
                flags: 0,
                node_mask: 0,
            };
            assert_eq!(
                super::super::create_queue(device, &queue_desc, &super::super::QUEUE, &mut queue),
                0
            );

            let desc = Desc {
                width: 64,
                height: 64,
                format: 28,
                stereo: 0,
                sample_count: 1,
                sample_quality: 0,
                usage: 0x20,
                buffers: 2,
                scaling: 0,
                effect: 4,
                alpha: 0,
                flags: 0x40,
            };
            let slot =
                |object: *const Object, index| *((*object).vtable as *const usize).add(index);
            type Create = unsafe extern "win64" fn(
                *const Object,
                *const Object,
                usize,
                *const Desc,
                *const Fullscreen,
                *const Object,
                *mut *const Object,
            ) -> i32;
            let create_chain: Create = std::mem::transmute(slot(factory, 15));
            let mut swap = ptr::null();
            assert_eq!(
                create_chain(
                    factory,
                    queue,
                    HWND,
                    &desc,
                    ptr::null(),
                    ptr::null(),
                    &mut swap
                ),
                0
            );
            assert_eq!(associate_window(factory, HWND, 3), 0);
            let mut associated = 0;
            assert_eq!(associated_window(factory, &mut associated), 0);
            assert_eq!(associated, HWND);
            assert_eq!(set_maximum_latency(swap, 2), 0);
            let mut latency = 0;
            assert_eq!(maximum_latency(swap, &mut latency), 0);
            assert_eq!(latency, 2);
            let available = waitable(swap);
            assert_ne!(available, 0);
            for _ in 0..2 {
                assert_eq!(crate::sync::WaitForSingleObject(available, 0), 0);
            }
            crate::storage::CloseHandle(available);
            let mut held = ptr::null();
            assert_eq!(get_buffer(swap, 0, &UNKNOWN, &mut held), 0);
            assert_eq!(resize(swap, 2, 32, 32, 0, 0x40), INVALID_CALL);

            let heap_desc = [2u32, 1, 0, 0];
            let mut heap = ptr::null();
            assert_eq!(
                descriptors::create_heap(device, heap_desc.as_ptr().cast(), &UNKNOWN, &mut heap),
                0
            );
            let mut handle = 0;
            descriptors::cpu_start(heap, &mut handle);
            descriptors::render_target(device, held as usize, ptr::null(), handle);
            let mut allocator = ptr::null();
            let mut commands = ptr::null();
            assert_eq!(
                command::create_allocator(device, 0, &UNKNOWN, &mut allocator),
                0
            );
            assert_eq!(
                command::create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut commands),
                0
            );
            command::clear_render_target(commands, handle, &[1.0, 0.0, 0.0, 1.0], 0, ptr::null());
            assert_eq!(command::close(commands), 0);
            assert!(command::submit(&*device, &*commands));

            let present: unsafe extern "win64" fn(*const Object, u32, u32) -> i32 =
                std::mem::transmute(slot(swap, 8));
            let statistics: unsafe extern "win64" fn(*const Object, *mut FrameStatistics) -> i32 =
                std::mem::transmute(slot(swap, 16));
            let mut stats = std::mem::MaybeUninit::uninit();
            assert_eq!(statistics(swap, stats.as_mut_ptr()), 0x887a_000b_u32 as i32);
            assert_eq!(present(swap, 0, 1), 0);
            assert_eq!(current(swap), 0);
            assert_eq!(present(swap, 0, 0), 0);
            assert_eq!(current(swap), 1);
            let mut count = 0;
            assert_eq!(present_count(swap, &mut count), 0);
            assert_eq!(count, 1);
            assert_eq!(statistics(swap, stats.as_mut_ptr()), 0);
            let frame = stats.assume_init_read();
            assert_eq!(frame.present_count, 1);
            assert_eq!(frame.present_refresh_count, frame.sync_refresh_count);
            let (_, period) = super::super::display::refresh_clock();
            assert_eq!(frame.sync_qpc_time as u64 % period, 0);

            std::thread::sleep(std::time::Duration::from_millis(50));
            let shot = std::process::Command::new("xwd")
                .args(["-silent", "-id", &format!("0x{:x}", native.xid)])
                .output()
                .expect("capture X11 window");
            assert!(shot.status.success(), "{:?}", shot.stderr);
            let word =
                |offset| u32::from_be_bytes(shot.stdout[offset..offset + 4].try_into().unwrap());
            let offset = (word(0) + 12 * word(76) + 10 * word(48) + 4 * 10) as usize;
            let pixel = u32::from_le_bytes(shot.stdout[offset..offset + 4].try_into().unwrap());
            assert_eq!(pixel & 0x00ff_ffff, 0xff0000);

            let mut next = ptr::null();
            assert_eq!(get_buffer(swap, 1, &UNKNOWN, &mut next), 0);
            descriptors::render_target(device, next as usize, ptr::null(), handle);
            assert_eq!(command::reset(commands, allocator, 0), 0);
            command::clear_render_target(commands, handle, &[0.0, 1.0, 0.0, 1.0], 0, ptr::null());
            assert_eq!(command::close(commands), 0);
            assert!(command::submit(&*device, &*commands));
            let rect = [1i32, 1, 5, 5];
            let parameters = PresentParams {
                count: 1,
                rects: rect.as_ptr().cast(),
                scroll: ptr::null(),
                offset: ptr::null(),
            };
            let partial: unsafe extern "win64" fn(*const Object, u32, u32, *const PresentParams) -> i32 =
                std::mem::transmute(slot(swap, 22));
            assert_eq!(partial(swap, 2, 0, &parameters), 0);
            assert_eq!(statistics(swap, stats.as_mut_ptr()), 0);
            let paced = stats.assume_init_read();
            let shot = std::process::Command::new("xwd")
                .args(["-silent", "-id", &format!("0x{:x}", native.xid)])
                .output()
                .expect("capture X11 window");
            assert!(shot.status.success(), "{:?}", shot.stderr);
            let word = |offset| u32::from_be_bytes(shot.stdout[offset..offset + 4].try_into().unwrap());
            for (x, y, expected) in [(2, 2, 0x00ff00), (10, 10, 0xff0000)] {
                let offset = (word(0) + 12 * word(76) + y * word(48) + 4 * x) as usize;
                let pixel = u32::from_le_bytes(shot.stdout[offset..offset + 4].try_into().unwrap());
                assert_eq!(pixel & 0x00ff_ffff, expected);
            }
            descriptors::render_target(device, held as usize, ptr::null(), handle);
            assert_eq!(command::reset(commands, allocator, 0), 0);
            command::clear_render_target(commands, handle, &[0.0, 0.0, 1.0, 1.0], 0, ptr::null());
            assert_eq!(command::close(commands), 0);
            assert!(command::submit(&*device, &*commands));
            let rect = [8i32, 2, 9, 3];
            let scroll = [5i32, 0, 64, 64];
            let offset = [5i32, 0];
            let parameters = PresentParams {
                count: 1,
                rects: rect.as_ptr().cast(),
                scroll: scroll.as_ptr().cast(),
                offset: offset.as_ptr().cast(),
            };
            assert_eq!(partial(swap, 1, 0, &parameters), 0);
            assert_eq!(statistics(swap, stats.as_mut_ptr()), 0);
            let next_frame = stats.assume_init_read();
            assert!(next_frame.present_refresh_count.wrapping_sub(paced.present_refresh_count) >= 2);
            let shot = std::process::Command::new("xwd")
                .args(["-silent", "-id", &format!("0x{:x}", native.xid)])
                .output()
                .expect("capture scrolled X11 window");
            assert!(shot.status.success(), "{:?}", shot.stderr);
            let word = |offset| u32::from_be_bytes(shot.stdout[offset..offset + 4].try_into().unwrap());
            for (x, y, expected) in [(7, 2, 0x00ff00), (8, 2, 0x0000ff), (10, 10, 0xff0000)] {
                let offset = (word(0) + 12 * word(76) + y * word(48) + 4 * x) as usize;
                let pixel = u32::from_le_bytes(shot.stdout[offset..offset + 4].try_into().unwrap());
                assert_eq!(pixel & 0x00ff_ffff, expected);
            }
            release(next);

            release(held);
            type Resize1 = unsafe extern "win64" fn(
                *const Object, u32, u32, u32, u32, u32, *const u32, *const *const Object,
            ) -> i32;
            let resize1: Resize1 = std::mem::transmute(slot(swap, 39));
            let queues = [queue; 2];
            assert_eq!(resize1(swap, 0, 32, 32, 0, 0x40, [1, 2].as_ptr(), queues.as_ptr()), INVALID_CALL);
            assert_eq!(resize1(swap, 0, 32, 32, 0, 0x40, [1, 0].as_ptr(), queues.as_ptr()), 0);
            release(commands);
            assert_eq!(current(swap), 0);
            let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
            let title: Vec<_> = "Mead resize target".encode_utf16().chain([0]).collect();
            let hwnd = crate::user32::CreateWindowExW(
                0, class.as_ptr(), title.as_ptr(), 0x9000_0000,
                10, 10, 64, 64, 0, 0, 0, 0,
            );
            assert_ne!(hwnd, 0);
            let create_legacy: unsafe extern "win64" fn(
                *const Object, *const Object, *const LegacyDesc, *mut *const Object,
            ) -> i32 = std::mem::transmute(slot(factory, 10));
            let legacy = LegacyDesc {
                width: 64, height: 64, refresh: [0; 2], format: 28, scanline: 0,
                scaling: 0, sample_count: 1, sample_quality: 0, usage: 0x20,
                buffers: 2, hwnd, windowed: 1, effect: 4, flags: 0x40,
            };
            let mut target = swap;
            assert_eq!(create_legacy(factory, queue, ptr::null(), &mut target), INVALID_CALL);
            assert!(target.is_null());
            assert_eq!(create_legacy(factory, queue, &legacy, &mut target), 0);
            let mut actual = std::mem::MaybeUninit::uninit();
            assert_eq!(get_legacy_desc(target, actual.as_mut_ptr()), 0);
            let actual = actual.assume_init();
            assert_eq!((actual.hwnd, actual.buffers, actual.effect), (hwnd, 2, 4));
            let resize_target: unsafe extern "win64" fn(*const Object, *const TargetMode) -> i32 =
                std::mem::transmute(slot(target, 14));
            let mode = TargetMode { width: 48, height: 36, refresh: [0; 2], format: 0, scanline: 0, scaling: 0 };
            assert_eq!(resize_target(target, &mode), 0);
            let mut rectangle = [0i32; 4];
            let mut message = [0usize; 8];
            let waiter = crate::user32::linux_message_wait::Waiter::new().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
            loop {
                waiter.clear();
                crate::user32::PeekMessageW(message.as_mut_ptr().cast(), hwnd, 0, 0, 1);
                assert_eq!(crate::user32::GetWindowRect(hwnd, rectangle.as_mut_ptr().cast()), 1);
                let extent = (rectangle[2] - rectangle[0], rectangle[3] - rectangle[1]);
                if extent == (48, 36) {
                    break;
                }
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(!remaining.is_zero(), "window did not resize: {extent:?}");
                waiter.wait(remaining.as_nanos().div_ceil(1_000_000) as u64);
            }
            let mut back_buffer = std::mem::MaybeUninit::uninit();
            assert_eq!(get_desc(target, back_buffer.as_mut_ptr()), 0);
            let back_buffer = back_buffer.assume_init();
            assert_eq!((back_buffer.width, back_buffer.height), (64, 64));
            assert_eq!(release(target), 0);
            #[repr(C)]
            struct TestCoreWindow {
                table: *const usize,
                refs: std::cell::Cell<u32>,
                hwnd: usize,
            }
            unsafe extern "win64" fn query_window(
                window: &TestCoreWindow, iid: &Guid, out: *mut usize,
            ) -> i32 {
                if *iid != CORE_WINDOW_INTEROP && *iid != UNKNOWN {
                    return super::super::E_NOINTERFACE;
                }
                unsafe { out.write(window as *const TestCoreWindow as usize) };
                window.refs.set(window.refs.get() + 1);
                0
            }
            unsafe extern "win64" fn release_window(window: &TestCoreWindow) -> u32 {
                window.refs.set(window.refs.get() - 1);
                window.refs.get()
            }
            unsafe extern "win64" fn window_handle(window: &TestCoreWindow, out: *mut usize) -> i32 {
                unsafe { out.write(window.hwnd) };
                0
            }
            let table = [query_window as *const () as usize, 0, release_window as *const () as usize,
                window_handle as *const () as usize];
            let window = TestCoreWindow { table: table.as_ptr(), refs: 1.into(), hwnd };
            let window_ptr = &window as *const TestCoreWindow as usize;
            let create_core: unsafe extern "win64" fn(
                *const Object, *const Object, usize, *const Desc, *const Object, *mut *const Object,
            ) -> i32 = std::mem::transmute(slot(factory, 16));
            assert_eq!(create_core(factory, queue, window_ptr, &desc, ptr::null(), &mut target), 0);
            assert_eq!(window.refs.get(), 2);
            let mut core = ptr::null();
            assert_eq!(get_core_window(target, &UNKNOWN, &mut core), 0);
            assert_eq!(core as usize, window_ptr);
            assert_eq!(release_window(&window), 2);
            let mut native_hwnd = usize::MAX;
            assert_eq!(get_hwnd(target, &mut native_hwnd), INVALID_CALL);
            assert_eq!(native_hwnd, 0);
            assert_eq!(release(target), 0);
            assert_eq!(window.refs.get(), 1);
            crate::user32::DestroyWindow(hwnd);
            for object in [heap, allocator, swap, queue, factory, device] {
                assert_eq!(release(object), 0);
            }
        }
    }
}
