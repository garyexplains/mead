//! version.dll functions backed by the guest image's parsed RT_VERSION
//! resource. Phase 1 implements the root `VS_FIXEDFILEINFO` query used by
//! DiskPart; other version-resource sub-blocks can be added as guests need
//! them.

use std::sync::Mutex;

use mead_rt as rt;

const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const VS_FIXEDFILEINFO_SIZE: usize = 13 * 4;
const MAX_VERSION_BLOB_SIZE: usize = 16 * 1024 * 1024;

static VERSION_RESOURCE: Mutex<Option<Vec<u8>>> = Mutex::new(None);

/// Provide the current guest's RT_VERSION leaf to these API implementations.
/// The bytes are copied because the parser's `Image` borrow is owned by the
/// runner and this API is called later, from guest code.
pub fn set_version_resource(resource: Option<&[u8]>) {
    *VERSION_RESOURCE.lock().unwrap() = resource.map(<[u8]>::to_vec);
}

/// `GetFileVersionInfoSizeExW(flags, path, handle)`.
///
/// The runtime currently has one image resource context: the guest image
/// whose imports are being serviced. The path is therefore informational;
/// the selected RT_VERSION payload is the one parsed from that image.
pub unsafe extern "win64" fn GetFileVersionInfoSizeExW(
    _flags: u32,
    _path: *const u16,
    handle: *mut u32,
) -> u32 {
    if !handle.is_null() {
        handle.write(0);
    }
    let size = VERSION_RESOURCE
        .lock()
        .unwrap()
        .as_ref()
        .map_or(0, |resource| resource.len());
    if size == 0 {
        rt::log(format_args!(
            "version.dll!GetFileVersionInfoSizeExW -> no RT_VERSION resource"
        ));
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        0
    } else {
        rt::log(format_args!(
            "version.dll!GetFileVersionInfoSizeExW -> {size} bytes"
        ));
        rt::set_guest_last_error(0);
        size.min(u32::MAX as usize) as u32
    }
}

pub unsafe extern "win64" fn GetFileVersionInfoSizeW(path: *const u16, handle: *mut u32) -> u32 {
    unsafe { GetFileVersionInfoSizeExW(1, path, handle) } // FILE_VER_GET_LOCALISED
}

/// `GetFileVersionInfoExW(flags, path, handle, len, data)`.
pub unsafe extern "win64" fn GetFileVersionInfoExW(
    _flags: u32,
    _path: *const u16,
    _handle: u32,
    len: u32,
    data: *mut u8,
) -> i32 {
    if data.is_null() {
        rt::set_guest_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let resource = VERSION_RESOURCE.lock().unwrap();
    let Some(resource) = resource.as_ref() else {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    };
    if (len as usize) < resource.len() {
        rt::set_guest_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    std::ptr::copy_nonoverlapping(resource.as_ptr(), data, resource.len());
    rt::log(format_args!(
        "version.dll!GetFileVersionInfoExW copied {} bytes",
        resource.len()
    ));
    rt::set_guest_last_error(0);
    1
}

/// `VerQueryValueW` for the root `"\\"` query, returning a pointer to the
/// embedded `VS_FIXEDFILEINFO`. This is the first query DiskPart performs.
pub unsafe extern "win64" fn VerQueryValueW(
    block: *const u8,
    sub_block: *const u16,
    buffer: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    if block.is_null() || sub_block.is_null() || buffer.is_null() || size.is_null() {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    }
    let query = rt::wide_to_string(sub_block).unwrap_or_default();
    rt::log(format_args!("version.dll!VerQueryValueW({query:?})"));
    if query != "\\" {
        // StringFileInfo / VarFileInfo paths are not yet needed by this app.
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    }

    let total_len = u16::from_le_bytes([block.read(), block.add(1).read()]) as usize;
    if !(6..=MAX_VERSION_BLOB_SIZE).contains(&total_len) {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    }
    let bytes = std::slice::from_raw_parts(block, total_len);
    let Some((fixed_info_offset, fixed_info_len)) = fixed_file_info_range(bytes) else {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    };

    buffer.write(block.add(fixed_info_offset) as *mut u8);
    size.write(fixed_info_len as u32);
    rt::set_guest_last_error(0);
    1
}

/// Locate the `VS_FIXEDFILEINFO` value in a `VS_VERSION_INFO` block.
/// Returns its byte offset and length after validating the root header/key.
fn fixed_file_info_range(block: &[u8]) -> Option<(usize, usize)> {
    if block.len() < 6 {
        return None;
    }
    let root_len = read_u16(block, 0)? as usize;
    let value_len = read_u16(block, 2)? as usize;
    let value_type = read_u16(block, 4)?;
    if root_len > block.len() || root_len < 6 || value_type != 0 {
        return None;
    }

    // szKey starts at byte 6 and is NUL-terminated UTF-16.
    let mut cursor = 6usize;
    let mut key = Vec::new();
    loop {
        let unit = read_u16(block.get(..root_len)?, cursor)?;
        cursor = cursor.checked_add(2)?;
        if unit == 0 {
            break;
        }
        key.push(unit);
        if key.len() > 256 {
            return None;
        }
    }
    if String::from_utf16(&key).ok()?.as_str() != "VS_VERSION_INFO" {
        return None;
    }

    let value_offset = cursor.checked_add(3)? & !3;
    let value_end = value_offset.checked_add(value_len)?;
    if value_len < VS_FIXEDFILEINFO_SIZE || value_end > root_len {
        return None;
    }
    let signature = read_u32(block, value_offset)?;
    if signature != 0xFEEF_04BD {
        return None;
    }
    Some((value_offset, value_len))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let pair = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let word = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_version_resource() -> Vec<u8> {
        let key: Vec<u16> = "VS_VERSION_INFO".encode_utf16().chain([0]).collect();
        let value_offset = (6 + key.len() * 2 + 3) & !3;
        let total = value_offset + VS_FIXEDFILEINFO_SIZE;
        let mut blob = vec![0u8; total];
        blob[0..2].copy_from_slice(&(total as u16).to_le_bytes());
        blob[2..4].copy_from_slice(&(VS_FIXEDFILEINFO_SIZE as u16).to_le_bytes());
        blob[4..6].copy_from_slice(&0u16.to_le_bytes());
        for (index, unit) in key.iter().enumerate() {
            let offset = 6 + index * 2;
            blob[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        blob[value_offset..value_offset + 4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
        blob
    }

    #[test]
    fn root_query_returns_fixed_file_info() {
        let resource = synthetic_version_resource();
        set_version_resource(Some(&resource));
        let mut output = vec![0u8; resource.len()];
        let path: Vec<u16> = "guest.exe".encode_utf16().chain([0]).collect();
        let size = unsafe { GetFileVersionInfoSizeExW(0, path.as_ptr(), std::ptr::null_mut()) };
        assert_eq!(size as usize, resource.len());
        assert_eq!(
            unsafe { GetFileVersionInfoExW(0, path.as_ptr(), 0, size, output.as_mut_ptr()) },
            1
        );

        let query: Vec<u16> = "\\".encode_utf16().chain([0]).collect();
        let mut value = std::ptr::null_mut();
        let mut value_size = 0;
        assert_eq!(
            unsafe { VerQueryValueW(output.as_ptr(), query.as_ptr(), &mut value, &mut value_size) },
            1
        );
        assert_eq!(value_size as usize, VS_FIXEDFILEINFO_SIZE);
        assert_eq!(
            unsafe { u32::from_le((value as *const u32).read_unaligned()) },
            0xFEEF_04BD
        );
    }

    #[test]
    fn rejects_non_root_query() {
        let resource = synthetic_version_resource();
        let query: Vec<u16> = "\\StringFileInfo".encode_utf16().chain([0]).collect();
        let mut value = std::ptr::null_mut();
        let mut value_size = 0;
        assert_eq!(
            unsafe {
                VerQueryValueW(
                    resource.as_ptr(),
                    query.as_ptr(),
                    &mut value,
                    &mut value_size,
                )
            },
            0
        );
    }
}


pub unsafe extern "win64" fn GetFileVersionInfoW(
    path: *const u16, handle: u32, len: u32, data: *mut u8,
) -> i32 {
    unsafe { GetFileVersionInfoExW(1, path, handle, len, data) }
}
