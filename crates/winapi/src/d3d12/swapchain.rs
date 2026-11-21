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
const ALLOW_TEARING: u32 = 0x800;
const PRESENT_ALLOW_TEARING: u32 = 0x200;
const DEVICE_REMOVED: i32 = 0x887a0005u32 as i32;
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
    pitch: u32,
    current: u32,
}

pub(super) struct Chain {
    frames: Mutex<FrameState>,
    factory: Arc<Object>,
    device: Arc<Object>,
    window: WindowLease,
}

struct FrameState {
    frames: Frames,
    presents: u32,
    maximum_latency: u32,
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
            || desc.flags & !(0x40 | ALLOW_TEARING) != 0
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
            desc,
            pitch,
            current: 0,
        })
    }

    fn pixels(&self, device: &Object) -> Option<Vec<u32>> {
        let State::Device(device) = &device.state else {
            return None;
        };
        let State::Resource(resource) = &self.resources[self.current as usize].state else {
            return None;
        };
        let resource::Native::Image(image) = &resource.native else {
            return None;
        };
        let recording =
            host::command::Recording::new(&device.native, host::adapters()[device.index].family)?;
        let copy = host::command::ImageCopy {
            offset: 0,
            row_length: self.pitch / 4,
            image_height: 0,
            subresource: [1, 0, 0, 1],
            origin: [0; 3],
            extent: [self.desc.width, self.desc.height, 1],
        };
        let _queue = device.queue_lock.lock().unwrap();
        recording.resource_barrier();
        recording.copy_image(self.staging.handle, image.handle, false, &copy);
        if !recording.close() || !recording.submit(device.native.queue) {
            return None;
        }
        let mapping = self.staging.mapping()?.cast::<u32>();
        let mut pixels = Vec::with_capacity(self.desc.width as usize * self.desc.height as usize);
        for row in 0..self.desc.height as usize {
            let source = unsafe {
                std::slice::from_raw_parts(
                    mapping.add(row * (self.pitch / 4) as usize),
                    self.desc.width as usize,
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
        Some(pixels)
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
    super::trace(format_args!("DXGI CreateSwapChainForHwnd({hwnd:#x})"));
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if desc.is_null() || queue.is_null() || linux_x11::window_xid(hwnd).is_none() {
        return INVALID_CALL;
    }
    if !restrict.is_null() || unsafe { fullscreen.as_ref() }.is_some_and(|desc| desc.windowed == 0)
    {
        return DXGI_UNSUPPORTED;
    }
    if unsafe { queue.cast::<usize>().read() } != super::queue_vtable().as_ptr() as usize {
        return E_INVALIDARG;
    }
    let State::Queue(device, _) = (unsafe { &(*queue).state }) else {
        return E_INVALIDARG;
    };
    let mut desc = unsafe { desc.read_unaligned() };
    super::trace(format_args!("DXGI swap chain description {desc:?}"));
    if let Err(error) = size_for(hwnd, &mut desc) {
        return error;
    }
    let Some(window) = WindowLease::acquire(hwnd) else {
        return INVALID_CALL;
    };
    let frames = match Frames::new(device, desc) {
        Ok(frames) => frames,
        Err(error) => {
            super::trace(format_args!("DXGI swap chain buffers failed: {error:#x}"));
            return error;
        }
    };
    let chain = Chain {
        frames: Mutex::new(FrameState {
            frames,
            presents: 0,
            maximum_latency: 1,
        }),
        factory: unsafe { retain(factory) },
        device: Arc::clone(device),
        window,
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
    unsafe { out.write(chain(this).window.0) };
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
    let chain = unsafe { chain(this) };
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
        super::trace(format_args!(
            "DXGI ResizeBuffers rejected: width={width}, height={height}, flags={flags:#x}"
        ));
        return INVALID_CALL;
    }
    let mut desc = state.frames.desc;
    if count != 0 {
        desc.buffers = count;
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
            0
        }
        Err(error) => error,
    }
}

pub(super) unsafe extern "win64" fn current(this: *const Object) -> u32 {
    unsafe { chain(this) }.frames.lock().unwrap().frames.current
}

pub(super) unsafe extern "win64" fn present_count(this: *const Object, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(chain(this).frames.lock().unwrap().presents) };
    0
}

pub(super) unsafe extern "win64" fn present(this: *const Object, interval: u32, flags: u32) -> i32 {
    if interval > 4 || flags & !(1 | PRESENT_ALLOW_TEARING) != 0 {
        return INVALID_CALL;
    }
    let chain = unsafe { chain(this) };
    if linux_x11::window_xid(chain.window.0).is_none() {
        return INVALID_CALL;
    }
    if flags & 1 != 0 {
        return 0;
    }
    let mut state = chain.frames.lock().unwrap();
    if flags & PRESENT_ALLOW_TEARING != 0
        && (interval != 0 || state.frames.desc.flags & ALLOW_TEARING == 0)
    {
        return INVALID_CALL;
    }
    let Some(pixels) = state.frames.pixels(&chain.device) else {
        return DEVICE_REMOVED;
    };
    let desc = state.frames.desc;
    if !linux_x11::present_guest_rgb(chain.window.0, desc.width, desc.height, &pixels) {
        return INVALID_CALL;
    }
    state.frames.current = (state.frames.current + 1) % desc.buffers;
    state.presents = state.presents.wrapping_add(1);
    super::trace(format_args!("DXGI presented frame {}", state.presents));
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
    if unsafe { params.as_ref() }
        .is_some_and(|params| params.count != 0 || !params.scroll.is_null())
    {
        return DXGI_UNSUPPORTED;
    }
    unsafe { present(this, interval, flags) }
}

pub(super) unsafe extern "win64" fn no_output(_: *const Object, out: *mut *const Object) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    DXGI_NOT_FOUND
}

pub(super) unsafe extern "win64" fn associate_window(
    this: *const Object,
    hwnd: usize,
    flags: u32,
) -> i32 {
    if flags & !7 != 0 || hwnd != 0 && linux_x11::window_xid(hwnd).is_none() {
        return INVALID_CALL;
    }
    let State::Factory(window) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    window.store(hwnd, std::sync::atomic::Ordering::Relaxed);
    0
}

pub(super) unsafe extern "win64" fn associated_window(this: *const Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let State::Factory(window) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { out.write(window.load(std::sync::atomic::Ordering::Relaxed)) };
    0
}

pub(super) unsafe extern "win64" fn set_maximum_latency(this: *const Object, latency: u32) -> i32 {
    let chain = unsafe { chain(this) };
    let mut state = chain.frames.lock().unwrap();
    if !(1..=16).contains(&latency) || state.frames.desc.flags & 0x40 == 0 {
        return INVALID_CALL;
    }
    state.maximum_latency = latency;
    0
}

pub(super) unsafe extern "win64" fn maximum_latency(this: *const Object, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let state = unsafe { chain(this) }.frames.lock().unwrap();
    if state.frames.desc.flags & 0x40 == 0 {
        return INVALID_CALL;
    }
    unsafe { out.write(state.maximum_latency) };
    0
}

pub(super) unsafe extern "win64" fn waitable(this: *const Object) -> usize {
    let state = unsafe { chain(this) }.frames.lock().unwrap();
    if state.frames.desc.flags & 0x40 == 0 {
        return 0;
    }
    // Present waits for its readback before returning, so there are no
    // queued frames. A manual-reset event remains ready for repeated waits.
    unsafe { crate::sync::CreateEventW(ptr::null(), 1, 1, ptr::null()) }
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
            assert_eq!(present(swap, 0, 1), 0);
            assert_eq!(current(swap), 0);
            assert_eq!(present(swap, 0, 0), 0);
            assert_eq!(current(swap), 1);
            let mut count = 0;
            assert_eq!(present_count(swap, &mut count), 0);
            assert_eq!(count, 1);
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

            release(held);
            assert_eq!(resize(swap, 2, 32, 32, 0, 0x40), 0);
            release(commands);
            assert_eq!(current(swap), 0);
            for object in [heap, allocator, swap, queue, factory, device] {
                assert_eq!(release(object), 0);
            }
        }
    }
}
