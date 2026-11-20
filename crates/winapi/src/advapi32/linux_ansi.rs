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

pub unsafe extern "win64" fn RegDeleteKeyA(key: usize, name: *const u8) -> i32 {
    RegDeleteKeyExW(key, unsafe { wide(name) }.as_ptr(), 0, 0)
}

pub unsafe extern "win64" fn RegEnumKeyA(
    key: usize,
    index: u32,
    dest: *mut u8,
    capacity: u32,
) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    let prefix = format!("{path}\\");
    let subkey = with_registry(false, |store| {
        let mut names: Vec<_> = store
            .keys()
            .filter_map(|key| key.strip_prefix(&prefix))
            .filter(|name| !name.contains('\\'))
            .collect();
        names.sort_unstable();
        names
            .get(index as usize)
            .map(|name| name.to_string())
            .ok_or(259)
    });
    let name = match subkey {
        Ok(name) => name,
        Err(status) => return status,
    };
    if dest.is_null() || capacity as usize <= name.len() {
        return 234;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
        dest.add(name.len()).write(0);
    }
    0
}

pub unsafe extern "win64" fn RegSetValueExA(
    key: usize,
    name: *const u8,
    reserved: u32,
    kind: u32,
    data: *const u8,
    size: u32,
) -> i32 {
    let name = unsafe { wide(name) };
    if matches!(kind, 1 | 2 | 7) && size != 0 {
        if data.is_null() {
            return 87;
        }
        let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
        let utf16: Vec<_> = String::from_utf8_lossy(bytes)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        return unsafe {
            RegSetValueExW(
                key,
                name.as_ptr(),
                reserved,
                kind,
                utf16.as_ptr(),
                utf16.len() as u32,
            )
        };
    }
    unsafe { RegSetValueExW(key, name.as_ptr(), reserved, kind, data, size) }
}

pub unsafe extern "win64" fn RegQueryValueExA(
    key: usize,
    name: *const u8,
    _reserved: *mut u32,
    kind: *mut u32,
    dest: *mut u8,
    capacity: *mut u32,
) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    let name = if name.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(name.cast()) }
            .to_string_lossy()
            .to_ascii_lowercase()
    };
    let value = with_registry(false, |store| {
        store
            .get(&path)
            .and_then(|values| values.get(&name))
            .cloned()
            .ok_or(2)
    });
    let value = match value {
        Ok(value) => value,
        Err(status) => return status,
    };
    if !kind.is_null() {
        unsafe { kind.write(value.kind) };
    }
    if capacity.is_null() {
        return if dest.is_null() { 0 } else { 87 };
    }
    let bytes = if matches!(value.kind, 1 | 2 | 7) {
        let units: Vec<_> = value
            .bytes
            .chunks_exact(2)
            .map(|word| u16::from_le_bytes([word[0], word[1]]))
            .collect();
        String::from_utf16_lossy(&units).into_bytes()
    } else {
        value.bytes
    };
    let max = if dest.is_null() {
        0
    } else {
        (unsafe { capacity.read() }) as usize
    };
    unsafe { capacity.write(bytes.len() as u32) };
    if dest.is_null() {
        return 0;
    }
    if max < bytes.len() {
        return 234;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len()) };
    0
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
