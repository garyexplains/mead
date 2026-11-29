//! Apiset-forwarded core APIs (`api-ms-win-core-â€¦`): handlers identical to
//! their classic parents; the loader's apiset mapping reduces to name lookup.
#![allow(non_snake_case)]

use crate::host;
use mead_rt as rt;

pub extern "win64" fn Sleep(ms: u32) {
    unsafe { host::Sleep(ms) }
}

/// `sizeof(STARTUPINFOW)` on x64 is 104 (`0x68`):
/// - `0x00`: `cb` (`u32`, 104)
/// - `0x3C`: `dwFlags` (`u32`, `STARTF_USESHOWWINDOW = 1`)
/// - `0x40`: `wShowWindow` (`u16`, `SW_SHOWNORMAL = 1`)
/// - `0x50`: `hStdInput`, `0x58`: `hStdOutput`, `0x60`: `hStdError`
pub unsafe extern "win64" fn GetStartupInfoW(info: *mut u8) {
    const STARTUPINFO_SIZE: usize = 104;
    rt::log!(format_args!("GetStartupInfoW(info=0x{:X?})", info as usize));
    unsafe {
        std::ptr::write_bytes(info, 0, STARTUPINFO_SIZE);
        (info as *mut u32).write(STARTUPINFO_SIZE as u32);
        info.add(0x3C).cast::<u32>().write(1); // STARTF_USESHOWWINDOW
        info.add(0x40).cast::<u16>().write(1); // SW_SHOWNORMAL
        *info.add(0x50).cast::<*mut core::ffi::c_void>() = host::GetStdHandle(host::STD_INPUT);
        *info.add(0x58).cast::<*mut core::ffi::c_void>() = host::GetStdHandle(host::STD_OUTPUT);
        *info.add(0x60).cast::<*mut core::ffi::c_void>() = host::GetStdHandle(host::STD_ERROR);
    }
}

pub unsafe extern "win64" fn GetModuleHandleW(module_name: *const u16) -> usize {
    if module_name.is_null() {
        rt::guest_image_base() as usize
    } else {
        let name = unsafe { rt::wide_to_string(module_name) }.unwrap_or_default();
        if let Some(guest_dll) = crate::kernel32::find_loaded_guest_dll(&name) {
            return guest_dll;
        }
        #[cfg(target_os = "linux")]
        if let Some(module) = crate::kernel32::translated_module_handle(&name) {
            return module;
        }
        let lower = name.to_ascii_lowercase();
        let file = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
        let stem = file.strip_suffix(".dll").unwrap_or(file);
        if matches!(
            stem,
            "kernel32" | "kernelbase" | "ntdll" | "user32" | "gdi32" | "advapi32"
        ) || stem.starts_with("api-ms-win-")
        {
            return 0x2_0900;
        }
        rt::log!(format_args!(
            "GetModuleHandleW(\"{name}\") -> 0 (unimplemented for named modules)"
        ));
        0
    }
}
