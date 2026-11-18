//! Apiset-forwarded core APIs (`api-ms-win-core-â€¦`): handlers identical to
//! their classic parents; the loader's apiset mapping reduces to name lookup.
#![allow(non_snake_case)]

use crate::host;
use mead_rt as rt;

pub extern "win64" fn Sleep(ms: u32) {
    unsafe { host::Sleep(ms) }
}

/// `sizeof(STARTUPINFOW)` on x64 is 88: `cb` (4, padded 8), three pointers,
/// nine `DWORD`s, then three `HANDLE`s at offsets 64/72/80. CRT startup reads
/// `cb`; the handle fields are only honored when flags request them (they
/// will not here, but real std handles are more honest than zeros anyway).
pub unsafe extern "win64" fn GetStartupInfoW(info: *mut u8) {
    const STARTUPINFO_SIZE: usize = 88;
    rt::log(format_args!("GetStartupInfoW(info=0x{:X?})", info as usize));
    unsafe {
        std::ptr::write_bytes(info, 0, STARTUPINFO_SIZE);
        (info as *mut u32).write(STARTUPINFO_SIZE as u32);
        *info.add(64).cast::<*mut core::ffi::c_void>() = host::GetStdHandle(host::STD_INPUT);
        *info.add(72).cast::<*mut core::ffi::c_void>() = host::GetStdHandle(host::STD_OUTPUT);
        *info.add(80).cast::<*mut core::ffi::c_void>() = host::GetStdHandle(host::STD_ERROR);
    }
}

pub unsafe extern "win64" fn GetModuleHandleW(module_name: *const u16) -> usize {
    if module_name.is_null() {
        rt::guest_image_base() as usize
    } else {
        let name = unsafe { rt::wide_to_string(module_name) }.unwrap_or_default();
        rt::log(format_args!(
            "GetModuleHandleW(\"{name}\") -> 0 (unimplemented for named modules)"
        ));
        0
    }
}
