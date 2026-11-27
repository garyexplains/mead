//! Narrow registry entry points for Linux guests.

use super::*;
use std::ffi::CStr;

unsafe fn wide(text: *const u8) -> Vec<u16> {
    if text.is_null() {
        return vec![0];
    }
    unsafe { CStr::from_ptr(text.cast()) }
        .to_string_lossy()
        .encode_utf16()
        .chain([0])
        .collect()
}

pub unsafe extern "win64" fn RegOpenKeyA(key: usize, name: *const u8, output: *mut usize) -> i32 {
    unsafe { open_existing_key(key, wide(name).as_ptr(), output) }
}

pub unsafe extern "win64" fn RegCreateKeyA(key: usize, name: *const u8, output: *mut usize) -> i32 {
    if output.is_null() {
        return 87;
    }
    unsafe { RegCreateKeyW(key, wide(name).as_ptr(), output) }
}

pub unsafe extern "win64" fn RegOpenKeyExA(
    key: usize,
    name: *const u8,
    options: u32,
    access: u32,
    output: *mut usize,
) -> i32 {
    unsafe { RegOpenKeyExW(key, wide(name).as_ptr(), options, access, output) }
}

pub unsafe extern "win64" fn RegCreateKeyExA(
    key: usize,
    name: *const u8,
    reserved: u32,
    class: *const u8,
    options: u32,
    access: u32,
    security: *const u8,
    output: *mut usize,
    disposition: *mut u32,
) -> i32 {
    unsafe {
        RegCreateKeyExW(
            key,
            wide(name).as_ptr(),
            reserved,
            wide(class).as_ptr(),
            options,
            access,
            security,
            output,
            disposition,
        )
    }
}

pub unsafe extern "win64" fn GetUserNameA(dest: *mut u8, capacity: *mut u32) -> i32 {
    if capacity.is_null() {
        return 0;
    }
    let name = std::env::var("USER").unwrap_or_else(|_| "mead".into());
    let available = unsafe { capacity.read() } as usize;
    unsafe { capacity.write(name.len() as u32 + 1) };
    if dest.is_null() || available <= name.len() {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
        dest.add(name.len()).write(0);
    }
    1
}
