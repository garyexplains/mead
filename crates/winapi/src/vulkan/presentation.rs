//! Read back browser swapchain images from the confined Vulkan process.
use super::{dlsym, host_vulkan, VK_ERROR_INITIALIZATION_FAILED};
use crate::user32::linux_desktop;
use std::{
    collections::HashMap,
    ffi::CStr,
    ptr,
    sync::{LazyLock, Mutex},
};

#[derive(Clone, Copy)]
struct Swapchain {
    device: usize,
    physical: usize,
    hwnd: usize,
    width: u32,
    height: u32,
    format: u32,
}

#[derive(Default)]
struct State {
    surfaces: HashMap<usize, usize>,
    devices: HashMap<usize, usize>,
    queues: HashMap<usize, (usize, u32)>,
    swapchains: HashMap<usize, Swapchain>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);

fn native(name: &CStr) -> usize {
    host_vulkan().map_or(0, |host| unsafe {
        dlsym(host.library, name.as_ptr().cast())
    })
}

pub(super) fn register_surface(surface: usize, hwnd: usize) {
    STATE.lock().unwrap().surfaces.insert(surface, hwnd);
}

pub(super) fn export(name: &str) -> Option<usize> {
    if !linux_desktop::has_presentation_channel() {
        return None;
    }
    Some(match name {
        "vkCreateDevice" => create_device as *const () as usize,
        "vkDestroyDevice" => destroy_device as *const () as usize,
        "vkGetDeviceQueue" => get_device_queue as *const () as usize,
        "vkGetDeviceQueue2" => get_device_queue2 as *const () as usize,
        "vkDestroySurfaceKHR" => destroy_surface as *const () as usize,
        "vkCreateSwapchainKHR" => create_swapchain as *const () as usize,
        "vkDestroySwapchainKHR" => destroy_swapchain as *const () as usize,
        "vkQueuePresentKHR" => queue_present as *const () as usize,
        _ => return None,
    })
}

unsafe extern "win64" fn create_device(
    physical: usize,
    info: *const u8,
    allocator: *const u8,
    output: *mut usize,
) -> i32 {
    let address = native(c"vkCreateDevice");
    if address == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let call: unsafe extern "C" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
        unsafe { std::mem::transmute(address) };
    let result = unsafe { call(physical, info, allocator, output) };
    if result == 0 {
        STATE
            .lock()
            .unwrap()
            .devices
            .insert(unsafe { output.read() }, physical);
    }
    result
}

unsafe extern "win64" fn destroy_device(device: usize, allocator: *const u8) {
    {
        let mut state = STATE.lock().unwrap();
        state.devices.remove(&device);
        state.queues.retain(|_, (owner, _)| *owner != device);
        state.swapchains.retain(|_, info| info.device != device);
    }
    let address = native(c"vkDestroyDevice");
    if address != 0 {
        let call: unsafe extern "C" fn(usize, *const u8) = unsafe { std::mem::transmute(address) };
        unsafe { call(device, allocator) };
    }
}

unsafe extern "win64" fn get_device_queue(
    device: usize,
    family: u32,
    index: u32,
    output: *mut usize,
) {
    let address = native(c"vkGetDeviceQueue");
    if address != 0 {
        let call: unsafe extern "C" fn(usize, u32, u32, *mut usize) =
            unsafe { std::mem::transmute(address) };
        unsafe { call(device, family, index, output) };
        STATE
            .lock()
            .unwrap()
            .queues
            .insert(unsafe { output.read() }, (device, family));
    }
}

unsafe extern "win64" fn get_device_queue2(device: usize, info: *const u8, output: *mut usize) {
    let address = native(c"vkGetDeviceQueue2");
    if address != 0 {
        let call: unsafe extern "C" fn(usize, *const u8, *mut usize) =
            unsafe { std::mem::transmute(address) };
        unsafe { call(device, info, output) };
        let family = unsafe { info.add(20).cast::<u32>().read_unaligned() };
        STATE
            .lock()
            .unwrap()
            .queues
            .insert(unsafe { output.read() }, (device, family));
    }
}

unsafe extern "win64" fn destroy_surface(instance: usize, surface: usize, allocator: *const u8) {
    STATE.lock().unwrap().surfaces.remove(&surface);
    let address = native(c"vkDestroySurfaceKHR");
    if address != 0 {
        let call: unsafe extern "C" fn(usize, usize, *const u8) =
            unsafe { std::mem::transmute(address) };
        unsafe { call(instance, surface, allocator) };
    }
}

unsafe fn supports_readback(physical: usize, surface: usize) -> bool {
    let address = native(c"vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    if address == 0 {
        return false;
    }
    let call: unsafe extern "C" fn(usize, usize, *mut u32) -> i32 =
        unsafe { std::mem::transmute(address) };
    let mut capabilities = [0u32; 13];
    unsafe { call(physical, surface, capabilities.as_mut_ptr()) == 0 && capabilities[12] & 1 != 0 }
}

unsafe extern "win64" fn create_swapchain(
    device: usize,
    info: *const u8,
    allocator: *const u8,
    output: *mut usize,
) -> i32 {
    let address = native(c"vkCreateSwapchainKHR");
    if address == 0 || info.is_null() || output.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let call: unsafe extern "C" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
        unsafe { std::mem::transmute(address) };
    let surface = unsafe { info.add(24).cast::<usize>().read_unaligned() };
    let [format, _, width, height, layers, usage] =
        unsafe { info.add(36).cast::<[u32; 6]>().read_unaligned() };
    let flags = unsafe { info.add(16).cast::<u32>().read_unaligned() };
    let swapchain = {
        let state = STATE.lock().unwrap();
        state
            .devices
            .get(&device)
            .copied()
            .zip(state.surfaces.get(&surface).copied())
            .map(|(physical, hwnd)| Swapchain {
                device,
                physical,
                hwnd,
                width,
                height,
                format,
            })
    }
    .filter(|chain| {
        layers == 1
            && flags & 2 == 0
            && matches!(format, 37 | 43 | 44 | 50)
            && linux_desktop::presentation_pixel_count(width, height).is_some()
            && unsafe { supports_readback(chain.physical, surface) }
    });
    let result = if let Some(chain) = swapchain {
        let mut translated = [0usize; 13];
        let bytes = translated.as_mut_ptr().cast::<u8>();
        unsafe {
            ptr::copy_nonoverlapping(info, bytes, 104);
            bytes.add(56).cast::<u32>().write_unaligned(usage | 1);
        }
        let result = unsafe { call(device, bytes, allocator, output) };
        if result == 0 {
            STATE
                .lock()
                .unwrap()
                .swapchains
                .insert(unsafe { output.read() }, chain);
        }
        result
    } else {
        unsafe { call(device, info, allocator, output) }
    };
    mead_rt::log!(format_args!(
        "vkCreateSwapchainKHR(surface={surface:#x}, extent={width}x{height}, readback={}) -> {result}",
        swapchain.is_some()
    ));
    result
}

unsafe extern "win64" fn destroy_swapchain(device: usize, swapchain: usize, allocator: *const u8) {
    STATE.lock().unwrap().swapchains.remove(&swapchain);
    let address = native(c"vkDestroySwapchainKHR");
    if address != 0 {
        let call: unsafe extern "C" fn(usize, usize, *const u8) =
            unsafe { std::mem::transmute(address) };
        unsafe { call(device, swapchain, allocator) };
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PresentInfo {
    kind: u32,
    next: *const u8,
    wait_count: u32,
    waits: *const usize,
    swapchain_count: u32,
    swapchains: *const usize,
    indices: *const u32,
    results: *mut i32,
}

unsafe fn capture(queue: usize, info: &PresentInfo) -> Option<(Swapchain, Result<Vec<u32>, i32>)> {
    if info.swapchain_count != 1 || info.wait_count > 64 {
        return None;
    }
    let swapchain = unsafe { info.swapchains.read() };
    let index = unsafe { info.indices.read() };
    let (chain, family) = {
        let state = STATE.lock().unwrap();
        let chain = *state.swapchains.get(&swapchain)?;
        let &(device, family) = state.queues.get(&queue)?;
        if device != chain.device {
            return None;
        }
        (chain, family)
    };
    let address = native(c"vkGetSwapchainImagesKHR");
    if address == 0 {
        return None;
    }
    let call: unsafe extern "C" fn(usize, usize, *mut u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(address) };
    let mut count = 0;
    if unsafe { call(chain.device, swapchain, &mut count, ptr::null_mut()) } != 0 || count > 64 {
        return None;
    }
    let mut images = vec![0usize; count as usize];
    if unsafe { call(chain.device, swapchain, &mut count, images.as_mut_ptr()) } != 0
        || index >= count
    {
        return None;
    }
    let waits = if info.wait_count == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(info.waits, info.wait_count as usize) }
    };
    let mut pixels = unsafe {
        crate::d3d12::read_present_image(
            chain.device,
            chain.physical,
            queue,
            family,
            images[index as usize],
            chain.width,
            chain.height,
            waits,
        )
    }?;
    if matches!(chain.format, 37 | 43) {
        if let Ok(pixels) = &mut pixels {
            for pixel in pixels {
                *pixel = (*pixel & 0xff00_ff00) | ((*pixel & 0xff) << 16) | ((*pixel >> 16) & 0xff);
            }
        }
    }
    Some((chain, pixels))
}

unsafe extern "win64" fn queue_present(queue: usize, info: *const PresentInfo) -> i32 {
    let address = native(c"vkQueuePresentKHR");
    if address == 0 || info.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let call: unsafe extern "C" fn(usize, *const PresentInfo) -> i32 =
        unsafe { std::mem::transmute(address) };
    let Some((chain, pixels)) = (unsafe { capture(queue, &*info) }) else {
        return unsafe { call(queue, info) };
    };
    let pixels = match pixels {
        Ok(pixels) => pixels,
        Err(error) => return error,
    };
    let info = PresentInfo {
        wait_count: 0,
        waits: ptr::null(),
        ..unsafe { info.read() }
    };
    let result = unsafe { call(queue, &info) };
    if result >= 0 {
        let shown =
            linux_desktop::present_browser_frame(chain.hwnd, chain.width, chain.height, &pixels)
                .is_some();
        mead_rt::log!(format_args!(
            "vkQueuePresentKHR(hwnd={:#x}, extent={}x{}, displayed={shown}) -> {result}",
            chain.hwnd, chain.width, chain.height,
        ));
    }
    result
}
