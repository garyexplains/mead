//! The guest-facing `vulkan-1.dll` surface, translated to the host loader.
//!
//! Design (rung-3 renderer backend, Linux first):
//! 1. The guest's wgpu loads `vulkan-1.dll` and resolves everything through
//!    `GetProcAddress` → `vkGetInstanceProcAddr`-style lookup.
//! 2. Everything not in this module's custom table is answered with a
//!    Win64→SysV trampoline (`crate::shims`) that forwards to the same
//!    *name* resolved from the **host's** `libvulkan.so.1` via the host
//!    Vulkan proc-address and loader-export lookup functions. Core commands
//!    with scalar floating-point parameters use typed ABI wrappers.
//! 3. Three places need real translation because Windows-specific objects
//!    cannot exist on the host:
//!    - `vkCreateInstance`: the requested extension list is rewritten
//!      (`VK_KHR_win32_surface` → `VK_KHR_xlib_surface`), with a stable
//!      arena copy of the new list.
//!    - `vkEnumerateInstanceExtensionProperties`: the host list is reported
//!      *plus* `VK_KHR_win32_surface`, so the guest believes the platform
//!      surface extension exists.
//!    - `vkCreateWin32SurfaceKHR`: the guest HWND token is mapped to a real
//!      host X11 window and a native xlib surface is created instead.

use std::sync::OnceLock;

use mead_rt as rt;

use crate::shims;

/// `VK_ERROR_INITIALIZATION_FAILED`
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;
/// `VK_ERROR_SURFACE_LOST_KHR`
const VK_ERROR_SURFACE_LOST_KHR: i32 = -1000000000;
/// `VK_STRUCTURE_TYPE_XLIB_SURFACE_CREATE_INFO_KHR`
const VK_STRUCTURE_TYPE_XLIB_SURFACE_CREATE_INFO_KHR: u32 = 1_000_004_000;

/// The host loader library and its guest-callable dispatch entry point.
struct HostVulkan {
    library: usize,
    /// A trampoline that forwards a Win64 call to the host's
    /// `vkGetInstanceProcAddr`.
    get_instance_proc_addr: unsafe extern "win64" fn(usize, *const u8) -> usize,
    get_device_proc_addr: unsafe extern "C" fn(usize, *const u8) -> usize,
}

unsafe extern "C" {
    fn dlopen(path: *const u8, mode: i32) -> usize;
    fn dlsym(handle: usize, name: *const u8) -> usize;
}

/// `RTLD_NOW | RTLD_GLOBAL`
const RTLD_NOW_GLOBAL: i32 = 0x2 | 0x100;

/// Resolved host state, loaded once.
static HOST: OnceLock<Option<HostVulkan>> = OnceLock::new();
/// Shim pool base address, allocated once (leaked RWX mapping).
static SHIM_POOL: OnceLock<usize> = OnceLock::new();
/// Total bytes in the shim pool (checked against the cursor).
const SHIM_POOL_BYTES: usize = shims::SHIM_SIZE * 1024;
static SHIMS: std::sync::Mutex<std::collections::BTreeMap<usize, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn host_vulkan() -> Option<&'static HostVulkan> {
    HOST.get_or_init(|| {
        let handle = {
            let path = b"libvulkan.so.1\0".to_vec();
            let found = unsafe { dlopen(path.as_ptr(), RTLD_NOW_GLOBAL) };
            if found != 0 {
                found
            } else {
                let alt = b"libvulkan.so\0".to_vec();
                unsafe { dlopen(alt.as_ptr(), RTLD_NOW_GLOBAL) }
            }
        };
        if handle == 0 {
            return None;
        }
        let name = b"vkGetInstanceProcAddr\0".to_vec();
        let address = unsafe { dlsym(handle, name.as_ptr()) };
        let device_address = unsafe { dlsym(handle, c"vkGetDeviceProcAddr".as_ptr().cast()) };
        if address == 0 || device_address == 0 {
            return None;
        }
        // The host loader is called from guest (Win64) state, so resolve
        // it through a forwarding trampoline as well.
        type HostProc = unsafe extern "C" fn(usize, *const u8) -> usize;
        // SAFETY: dlsym returned the host loader's entry point.
        let host_fn: HostProc = unsafe { std::mem::transmute(address) };
        let trampoline = crate::host_executable_pool(shims::SHIM_SIZE);
        unsafe { shims::write(trampoline.as_mut_ptr(), host_fn as *const () as usize) };
        type GuestProc = unsafe extern "win64" fn(usize, *const u8) -> usize;
        // SAFETY: the pool was just filled with the forwarding shim.
        let guest_fn: GuestProc = unsafe { std::mem::transmute(trampoline.as_mut_ptr()) };
        Some(HostVulkan {
            library: handle,
            get_instance_proc_addr: guest_fn,
            get_device_proc_addr: unsafe { std::mem::transmute::<usize, HostProc>(device_address) },
        })
    })
    .as_ref()
}

/// The guest's `vkGetInstanceProcAddr`: custom table first, then the host.
unsafe extern "win64" fn guest_get_instance_proc_addr(instance: usize, name: *const u8) -> usize {
    if name.is_null() {
        return 0;
    }
    let text = unsafe { crate::kernel32::ms_string(name) };
    resolve(&text, instance).unwrap_or(0)
}

unsafe extern "win64" fn guest_get_device_proc_addr(device: usize, name: *const u8) -> usize {
    let Some(host) = host_vulkan() else { return 0 };
    if device == 0 || name.is_null() {
        return 0;
    }
    match unsafe { (host.get_device_proc_addr)(device, name) } {
        0 => 0,
        address => guest_command(&unsafe { crate::kernel32::ms_string(name) }, address),
    }
}

/// Resolve a `vk*` name for the guest.
///
/// `instance` may be 0 during instance creation; custom handlers do not need
/// it and host forwarding handles both states through the host loader.
pub fn resolve(name: &str, instance: usize) -> Option<usize> {
    let host = host_vulkan()?;
    match name {
        "vkGetInstanceProcAddr" => Some(guest_get_instance_proc_addr as *const () as usize),
        "vkGetDeviceProcAddr" => Some(guest_get_device_proc_addr as *const () as usize),
        "vkCreateInstance" => Some(vkCreateInstance as *const () as usize),
        "vkEnumerateInstanceExtensionProperties" => {
            Some(vkEnumerateInstanceExtensionProperties as *const () as usize)
        }
        "vkCreateWin32SurfaceKHR" => Some(vkCreateWin32SurfaceKHR as *const () as usize),
        "vkGetPhysicalDeviceWin32PresentationSupportKHR" => {
            Some(vkGetPhysicalDeviceWin32PresentationSupportKHR as *const () as usize)
        }
        _ => {
            // Everything else forwards to the host loader with the same name.
            let narrow = std::ffi::CString::new(name).ok()?;
            let address =
                unsafe { (host.get_instance_proc_addr)(instance, narrow.as_ptr().cast()) };
            if address == 0 {
                None
            } else {
                Some(guest_command(name, address))
            }
        }
    }
}

/// Resolve an entry exported by the loader DLL. Unlike a null-instance
/// vkGetInstanceProcAddr query, this also includes core dispatch commands.
pub fn resolve_export(name: &str) -> Option<usize> {
    if let Some(address) = resolve(name, 0) {
        return Some(address);
    }
    // Platform and extension dispatch still goes through Vulkan's proc-address APIs.
    if !name.starts_with("vk") || name.ends_with("KHR") || name.ends_with("EXT") {
        return None;
    }
    let host = host_vulkan()?;
    let narrow = std::ffi::CString::new(name).ok()?;
    let address = unsafe { dlsym(host.library, narrow.as_ptr().cast()) };
    (address != 0).then(|| guest_command(name, address))
}

fn guest_command(name: &str, address: usize) -> usize {
    // These core commands carry scalar floats in different registers on Win64 and SysV.
    match name {
        "vkCmdSetDepthBias" => cmd_set_depth_bias as *const () as usize,
        "vkCmdSetDepthBounds" => cmd_set_depth_bounds as *const () as usize,
        "vkCmdSetLineWidth" => cmd_set_line_width as *const () as usize,
        _ => presentation::export(name).unwrap_or_else(|| shim_for(address)),
    }
}

unsafe extern "win64" fn cmd_set_depth_bias(command: usize, constant: f32, clamp: f32, slope: f32) {
    static HOST: OnceLock<unsafe extern "C" fn(usize, f32, f32, f32)> = OnceLock::new();
    let host = HOST.get_or_init(|| unsafe {
        std::mem::transmute(dlsym(
            host_vulkan().unwrap().library,
            c"vkCmdSetDepthBias".as_ptr().cast(),
        ))
    });
    unsafe { host(command, constant, clamp, slope) };
}

unsafe extern "win64" fn cmd_set_depth_bounds(command: usize, minimum: f32, maximum: f32) {
    static HOST: OnceLock<unsafe extern "C" fn(usize, f32, f32)> = OnceLock::new();
    let host = HOST.get_or_init(|| unsafe {
        std::mem::transmute(dlsym(
            host_vulkan().unwrap().library,
            c"vkCmdSetDepthBounds".as_ptr().cast(),
        ))
    });
    unsafe { host(command, minimum, maximum) };
}

unsafe extern "win64" fn cmd_set_line_width(command: usize, width: f32) {
    static HOST: OnceLock<unsafe extern "C" fn(usize, f32)> = OnceLock::new();
    let host = HOST.get_or_init(|| unsafe {
        std::mem::transmute(dlsym(
            host_vulkan().unwrap().library,
            c"vkCmdSetLineWidth".as_ptr().cast(),
        ))
    });
    unsafe { host(command, width) };
}

#[test]
fn loader_exports_include_core_dispatch_commands() {
    if host_vulkan().is_none() {
        return;
    }
    assert!(resolve("vkEnumeratePhysicalDevices", 0).is_none());
    assert!(resolve_export("vkEnumeratePhysicalDevices").is_some());
    assert!(resolve_export("vkCmdSetDepthBias").is_some());
    assert!(resolve_export("vkCreateXlibSurfaceKHR").is_none());
    assert!(resolve_export("vkDoesNotExistMEAD").is_none());
}

mod presentation;

/// A guest-callable trampoline for `host_address` (a SysV function pointer).
fn shim_for(host_address: usize) -> usize {
    let mut shims = SHIMS.lock().unwrap();
    if let Some(&address) = shims.get(&host_address) {
        return address;
    }
    let base = *SHIM_POOL
        .get_or_init(|| crate::host_executable_pool(SHIM_POOL_BYTES).as_mut_ptr() as usize);
    let slot = shims.len() * shims::SHIM_SIZE;
    if slot + shims::SHIM_SIZE > SHIM_POOL_BYTES {
        panic!("vulkan shim pool exhausted");
    }
    // SAFETY: the slot is freshly reserved RWX memory.
    let address = base + slot;
    unsafe { shims::write(address as *mut u8, host_address) };
    shims.insert(host_address, address);
    address
}

// --- custom handlers ---------------------------------------------------------

/// `vkCreateInstance` — rewrite the extension list for the host.
///
/// `VK_KHR_win32_surface` cannot exist on the host, so it becomes
/// `VK_KHR_xlib_surface` or the headless equivalent for an isolated desktop.
pub unsafe extern "win64" fn vkCreateInstance(
    create_info: *const u8,
    _allocator: *const u8,
    instance_out: *mut usize,
) -> i32 {
    let Some(host) = host_vulkan() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    if create_info.is_null() || instance_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    // VkInstanceCreateInfo on x64: 0x00 sType, 0x08 pNext, 0x10 flags,
    // 0x18 pApplicationInfo, 0x20 enabledLayerCount, 0x28 ppEnabledLayerNames,
    // 0x30 enabledExtensionCount, 0x38 ppEnabledExtensionNames. Size 0x40.
    let mut names: Vec<usize> = Vec::new();
    let mut win32_requested = false;
    let surface_extension = if crate::user32::linux_desktop::interactive() {
        c"VK_KHR_xlib_surface"
    } else {
        c"VK_EXT_headless_surface"
    };
    let extension_count = unsafe { create_info.add(0x30).cast::<u32>().read() } as usize;
    let extension_names = unsafe { create_info.add(0x38).cast::<*const *const u8>().read() };
    for index in 0..extension_count {
        if extension_names.is_null() {
            break;
        }
        let name_ptr = unsafe { *extension_names.add(index) };
        if name_ptr.is_null() {
            continue;
        }
        let text = unsafe { crate::kernel32::ms_string(name_ptr) };
        if text == "VK_KHR_win32_surface" {
            win32_requested = true;
            let extension = surface_extension.as_ptr() as usize;
            if !names.contains(&extension) {
                names.push(extension);
            }
        } else {
            names.push(name_ptr as usize);
        }
    }

    // Shallow copy of the create info with the rewritten list, arena-owned so
    // the host instance can hold the pointers for its lifetime.
    let rewrite = rt::arena().alloc_tracked(0x40, 16);
    unsafe { std::ptr::copy_nonoverlapping(create_info, rewrite, 0x40) };
    unsafe {
        rewrite.add(0x30).cast::<u32>().write(names.len() as u32);
        let list = rt::arena().alloc_usize_array(names.len());
        for (index, name) in names.iter().enumerate() {
            list.add(index).write(*name);
        }
        rewrite.add(0x38).cast::<*mut usize>().write(list);
    }

    let narrow = crate::alloc_c_string(b"vkCreateInstance");
    let host_address = unsafe { (host.get_instance_proc_addr)(0, narrow as *const u8) };
    if host_address == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: the host's vkCreateInstance was resolved and has this signature.
    let host_create: unsafe extern "win64" fn(*const u8, *const u8, *mut usize) -> i32 =
        unsafe { std::mem::transmute(shim_for(host_address)) };
    let result = unsafe { host_create(rewrite as *const u8, std::ptr::null(), instance_out) };
    if result == 0 {
        rt::log!(format_args!(
            "vkCreateInstance -> success ({} extensions, Win32 surface mapped to {:?})",
            names.len(),
            win32_requested.then_some(surface_extension)
        ));
    } else {
        rt::log!(format_args!("vkCreateInstance -> {result}"));
    }
    result
}

/// `vkEnumerateInstanceExtensionProperties` — host list plus win32 surface.
///
/// The guest checks that `VK_KHR_win32_surface` is available before trying to
/// create a surface; reporting the host's real list with win32 added keeps
/// that check satisfied. `VkExtensionProperties` stride is 260 bytes
/// (`char[256] extensionName` + `uint32_t specVersion`).
pub unsafe extern "win64" fn vkEnumerateInstanceExtensionProperties(
    layer: *const u8,
    count_out: *mut u32,
    properties: *mut u8,
) -> i32 {
    const PROPERTY_STRIDE: usize = 260;
    let Some(host) = host_vulkan() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let narrow = crate::alloc_c_string(b"vkEnumerateInstanceExtensionProperties");
    let host_address = unsafe { (host.get_instance_proc_addr)(0, narrow as *const u8) };
    if host_address == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: the host function has this signature.
    let host_enum: unsafe extern "win64" fn(*const u8, *mut u32, *mut u8) -> i32 =
        unsafe { std::mem::transmute(shim_for(host_address)) };

    let mut host_count: u32 = 0;
    let result = unsafe { host_enum(layer, &mut host_count, std::ptr::null_mut()) };
    if result != 0 {
        return result;
    }
    if properties.is_null() {
        // Count-only query: the host count plus our win32 entry.
        if !count_out.is_null() {
            unsafe { count_out.write(host_count + 1) };
        }
        return 0;
    }
    let requested = unsafe { *count_out } as usize;
    let copy = requested.min(host_count as usize);
    let mut written = copy as u32;
    if copy > 0 {
        unsafe { host_enum(layer, &mut written, properties) };
    }
    // Append the win32 entry if the guest still has room.
    if requested > copy {
        let slot = unsafe { properties.add(copy * PROPERTY_STRIDE) };
        let name = b"VK_KHR_win32_surface\0";
        unsafe {
            std::ptr::copy_nonoverlapping(name.as_ptr(), slot, name.len());
            slot.add(256).cast::<u32>().write(0); // specVersion: pre-1.0 tag
        }
        written += 1;
    }
    if !count_out.is_null() {
        unsafe { count_out.write(written) };
    }
    0
}

/// `vkCreateWin32SurfaceKHR` — create a native xlib surface for the HWND.
pub unsafe extern "win64" fn vkCreateWin32SurfaceKHR(
    instance: usize,
    create_info: *const u8,
    _allocator: *const u8,
    surface_out: *mut usize,
) -> i32 {
    let Some(host) = host_vulkan() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    if create_info.is_null() || surface_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkWin32SurfaceCreateInfoKHR on x64: 0x00 sType, 0x08 pNext, 0x10 flags,
    // 0x18 hinstance, 0x20 hwnd.
    let hwnd = unsafe { create_info.add(0x20).cast::<usize>().read() };
    if !crate::user32::linux_desktop::interactive() {
        let known = crate::user32::IsWindow(hwnd) != 0;
        let visible = known && crate::user32::IsWindowVisible(hwnd) != 0;
        let browser_extent = if known && !visible {
            None
        } else {
            crate::user32::linux_desktop::presentation_extent(hwnd)
        };
        if (!known || visible) && browser_extent.is_none() {
            rt::log!(format_args!(
                "vkCreateWin32SurfaceKHR(hwnd 0x{hwnd:X}): rejected by isolated window lookup (known={known}, visible={visible})"
            ));
            return VK_ERROR_SURFACE_LOST_KHR;
        }
        let address = unsafe {
            (host.get_instance_proc_addr)(instance, c"vkCreateHeadlessSurfaceEXT".as_ptr().cast())
        };
        if address == 0 {
            rt::log!(format_args!(
                "vkCreateWin32SurfaceKHR(hwnd 0x{hwnd:X}): host has no headless surface entry point"
            ));
            return VK_ERROR_SURFACE_LOST_KHR;
        }
        // VkHeadlessSurfaceCreateInfoEXT contains only sType, pNext and flags.
        let info = [1_000_256_000u64, 0, 0];
        let create: unsafe extern "C" fn(usize, *const u64, *const u8, *mut usize) -> i32 =
            unsafe { std::mem::transmute(address) };
        let result = unsafe { create(instance, info.as_ptr(), std::ptr::null(), surface_out) };
        if result == 0 && browser_extent.is_some() {
            presentation::register_surface(unsafe { surface_out.read() }, hwnd);
        }
        rt::log!(format_args!(
            "vkCreateWin32SurfaceKHR(hwnd 0x{hwnd:X}, headless, browser={browser_extent:?}) -> {result}"
        ));
        return result;
    }
    let Some(xid) = mead_host::linux_x11::window_xid(hwnd) else {
        rt::log!(format_args!(
            "vkCreateWin32SurfaceKHR(hwnd 0x{hwnd:X}) -> no host window"
        ));
        return VK_ERROR_SURFACE_LOST_KHR;
    };
    let Some(display) = mead_host::linux_x11::display_pointer() else {
        return VK_ERROR_SURFACE_LOST_KHR;
    };
    // VkXlibSurfaceCreateInfoKHR on x64: 0x00 sType, 0x08 pNext, 0x10 flags,
    // 0x18 dpy, 0x20 window.
    let xlib_info = rt::arena().alloc_tracked(0x28, 16);
    unsafe {
        xlib_info
            .cast::<u32>()
            .write(VK_STRUCTURE_TYPE_XLIB_SURFACE_CREATE_INFO_KHR);
        xlib_info.add(0x18).cast::<usize>().write(display);
        xlib_info.add(0x20).cast::<usize>().write(xid);
    }
    let narrow = crate::alloc_c_string(b"vkCreateXlibSurfaceKHR");
    let host_address = unsafe { (host.get_instance_proc_addr)(instance, narrow as *const u8) };
    if host_address == 0 {
        return VK_ERROR_SURFACE_LOST_KHR;
    }
    // SAFETY: the host's vkCreateXlibSurfaceKHR has this signature.
    let host_create: unsafe extern "win64" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
        unsafe { std::mem::transmute(shim_for(host_address)) };
    let result = unsafe {
        host_create(
            instance,
            xlib_info as *const u8,
            std::ptr::null(),
            surface_out,
        )
    };
    rt::log!(format_args!(
        "vkCreateWin32SurfaceKHR(hwnd 0x{hwnd:X} -> xid 0x{xid:X}) -> {result}"
    ));
    result
}

/// `vkGetPhysicalDeviceWin32PresentationSupportKHR` — yes, always.
pub extern "win64" fn vkGetPhysicalDeviceWin32PresentationSupportKHR(
    _instance: usize,
    _physical_device: usize,
) -> u32 {
    1 // VK_TRUE
}
