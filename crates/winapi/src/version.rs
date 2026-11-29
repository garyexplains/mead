//! version.dll functions backed by the guest image's parsed RT_VERSION
//! resource, including fixed metadata, translations, and localized strings.

use std::sync::Mutex;

use mead_rt as rt;

const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const VS_FIXEDFILEINFO_SIZE: usize = 13 * 4;
const MAX_VERSION_BLOB_SIZE: usize = 16 * 1024 * 1024;

static VERSION_RESOURCE: Mutex<Option<Vec<u8>>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static VERSION_IMAGE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Provide the current guest's RT_VERSION leaf to these API implementations.
/// The bytes are copied because the parser's `Image` borrow is owned by the
/// runner and this API is called later, from guest code.
pub fn set_version_resource(resource: Option<&[u8]>) {
    *VERSION_RESOURCE.lock().unwrap() = resource.map(<[u8]>::to_vec);
}

#[cfg(target_os = "linux")]
pub fn set_version_image(path: &std::path::Path) {
    let _ = VERSION_IMAGE.set(path.to_owned());
}

fn with_version_resource<T>(path: &str, read: impl FnOnce(Option<&[u8]>) -> T) -> T {
    #[cfg(target_os = "linux")]
    if let Some(main) = VERSION_IMAGE.get() {
        let path_is_bare = !path.contains(['/', '\\', ':']);
        let host = crate::storage::host_path(path).ok();
        if host.as_deref() == Some(main)
            || (path_is_bare
                && main
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case(path)))
        {
            return read(VERSION_RESOURCE.lock().unwrap().as_deref());
        }
        let normalized = path.replace('/', "\\").to_ascii_lowercase();
        if matches!(
            normalized.as_str(),
            "kernel32.dll"
                | r"c:\windows\system32\kernel32.dll"
                | r"\\?\c:\windows\system32\kernel32.dll"
        ) {
            return read(Some(kernel32_version_resource()));
        }
        let data = host.and_then(|path| std::fs::read(path).ok());
        let image = data
            .as_deref()
            .and_then(|bytes| mead_pe::Image::parse(bytes).ok());
        let resource = image
            .as_ref()
            .and_then(|image| image.resources())
            .and_then(|resources| resources.find_data_by_id_path(&[mead_pe::RT_VERSION]));
        return read(resource.map(|resource| resource.bytes));
    }
    let _ = path;
    read(VERSION_RESOURCE.lock().unwrap().as_deref())
}

#[cfg(target_os = "linux")]
fn kernel32_version_resource() -> &'static [u8] {
    use std::sync::LazyLock;
    static RESOURCE: LazyLock<Vec<u8>> = LazyLock::new(|| {
        fn block(
            key: &str,
            value: &[u8],
            units: usize,
            text: bool,
            children: &[Vec<u8>],
        ) -> Vec<u8> {
            let mut bytes = vec![0; 6];
            bytes[2..4].copy_from_slice(&(units as u16).to_le_bytes());
            bytes[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
            for unit in key.encode_utf16().chain([0]) {
                bytes.extend(unit.to_le_bytes());
            }
            bytes.resize((bytes.len() + 3) & !3, 0);
            bytes.extend_from_slice(value);
            for child in children {
                bytes.resize((bytes.len() + 3) & !3, 0);
                bytes.extend_from_slice(child);
            }
            let length = bytes.len() as u16;
            bytes[..2].copy_from_slice(&length.to_le_bytes());
            bytes
        }
        let packed = crate::kernel32::GetVersion();
        let major = packed & 0xff;
        let minor = (packed >> 8) & 0xff;
        let build = packed >> 16;
        let version_ms = major << 16 | minor;
        let version_ls = build << 16;
        let fixed: Vec<u8> = [
            0xfeef04bd,
            0x10000,
            version_ms,
            version_ls,
            version_ms,
            version_ls,
            0x3f,
            0,
            0x0004_0004,
            2,
            0,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let version = format!("{major}.{minor}.{build}.0");
        let strings: Vec<_> = [
            ("FileVersion", version.as_str()),
            ("ProductVersion", version.as_str()),
            ("OriginalFilename", "kernel32.dll"),
        ]
        .into_iter()
        .map(|(key, value)| {
            let value: Vec<_> = value
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            block(key, &value, value.len() / 2, true, &[])
        })
        .collect();
        let strings = block(
            "StringFileInfo",
            &[],
            0,
            true,
            &[block("040904b0", &[], 0, true, &strings)],
        );
        let translations = block(
            "VarFileInfo",
            &[],
            0,
            true,
            &[block("Translation", &[9, 4, 0xb0, 4], 4, false, &[])],
        );
        block(
            "VS_VERSION_INFO",
            &fixed,
            fixed.len(),
            false,
            &[strings, translations],
        )
    });
    &RESOURCE
}

fn version_buffer_size(resource_len: usize) -> usize {
    // Mead uses UTF-8 for its ANSI code page. Allow up to three encoded
    // bytes per UTF-16 unit and keep independent slots for each value.
    resource_len * 3 + 4
}

/// `GetFileVersionInfoSizeExW(flags, path, handle)`.
pub unsafe extern "win64" fn GetFileVersionInfoSizeExW(
    _flags: u32,
    path: *const u16,
    handle: *mut u32,
) -> u32 {
    if !handle.is_null() {
        handle.write(0);
    }
    let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
    let size = with_version_resource(&path, |resource| resource.map_or(0, <[u8]>::len));
    if size == 0 {
        rt::log!(format_args!(
            "version.dll!GetFileVersionInfoSizeExW -> no RT_VERSION resource"
        ));
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        0
    } else {
        rt::log!(format_args!(
            "version.dll!GetFileVersionInfoSizeExW({path:?}) -> {size} bytes"
        ));
        rt::set_guest_last_error(0);
        version_buffer_size(size).min(u32::MAX as usize) as u32
    }
}

pub unsafe extern "win64" fn GetFileVersionInfoSizeW(path: *const u16, handle: *mut u32) -> u32 {
    unsafe { GetFileVersionInfoSizeExW(1, path, handle) } // FILE_VER_GET_LOCALISED
}

/// `GetFileVersionInfoExW(flags, path, handle, len, data)`.
pub unsafe extern "win64" fn GetFileVersionInfoExW(
    _flags: u32,
    path: *const u16,
    _handle: u32,
    len: u32,
    data: *mut u8,
) -> i32 {
    if data.is_null() {
        rt::set_guest_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
    with_version_resource(&path, |resource| {
        let Some(resource) = resource else {
            rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
            return 0;
        };
        if (len as usize) < version_buffer_size(resource.len()) {
            rt::set_guest_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(resource.as_ptr(), data, resource.len());
            // Reserve space in the caller's block for stable ANSI query results.
            data.add(resource.len())
                .write_bytes(0, version_buffer_size(resource.len()) - resource.len());
            if let Some(root_len) = read_u16(resource, 0).map(usize::from) {
                if (6..=resource.len()).contains(&root_len) {
                    std::ptr::copy_nonoverlapping(b"FE2X".as_ptr(), data.add(root_len), 4);
                }
            }
        }
        rt::log!(format_args!(
            "version.dll!GetFileVersionInfoExW copied {} bytes",
            resource.len()
        ));
        rt::set_guest_last_error(0);
        1
    })
}

/// Return a pointer to the requested value inside the caller's resource block.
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
    rt::log!(format_args!("version.dll!VerQueryValueW({query:?})"));
    let total_len = u16::from_le_bytes([block.read(), block.add(1).read()]) as usize;
    if !(6..=MAX_VERSION_BLOB_SIZE).contains(&total_len) {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    }
    let bytes = std::slice::from_raw_parts(block, total_len);
    let result = if query == "\\" {
        fixed_file_info_range(bytes)
    } else {
        version_value_range(bytes, &query).map(|(offset, length, _)| (offset, length))
    };
    let Some((offset, length)) = result else {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        return 0;
    };

    buffer.write(block.add(offset) as *mut u8);
    size.write(length as u32);
    rt::set_guest_last_error(0);
    1
}

unsafe fn version_ansi(input: *const u8) -> Option<String> {
    if input.is_null() {
        return None;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(input.cast()) }.to_bytes();
    Some(
        crate::kernel32::decode_code_page(bytes, crate::kernel32::GetACP())
            .0
            .into_owned(),
    )
}

pub unsafe extern "win64" fn GetFileVersionInfoSizeA(path: *const u8, handle: *mut u32) -> u32 {
    let path: Vec<u16> = unsafe { version_ansi(path) }
        .unwrap_or_default()
        .encode_utf16()
        .chain([0])
        .collect();
    unsafe { GetFileVersionInfoSizeW(path.as_ptr(), handle) }
}

pub unsafe extern "win64" fn GetFileVersionInfoA(
    path: *const u8,
    handle: u32,
    len: u32,
    data: *mut u8,
) -> i32 {
    let path: Vec<u16> = unsafe { version_ansi(path) }
        .unwrap_or_default()
        .encode_utf16()
        .chain([0])
        .collect();
    unsafe { GetFileVersionInfoW(path.as_ptr(), handle, len, data) }
}

pub unsafe extern "win64" fn VerQueryValueA(
    block: *const u8,
    sub_block: *const u8,
    buffer: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    let failure = || {
        rt::set_guest_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
        0
    };
    if block.is_null() || buffer.is_null() {
        return failure();
    }
    let query = unsafe { version_ansi(sub_block) }.unwrap_or_default();
    let total_len = unsafe { block.cast::<u16>().read_unaligned() } as usize;
    if total_len < 6 {
        return failure();
    }
    let bytes = unsafe { std::slice::from_raw_parts(block, total_len) };
    let result = if query.is_empty() || query == "\\" {
        fixed_file_info_range(bytes).map(|(offset, length)| (offset, length, false))
    } else {
        version_value_range(bytes, &query)
    };
    let Some((offset, mut length, is_text)) = result else {
        return failure();
    };
    let mut result = unsafe { block.add(offset).cast_mut() };
    if is_text {
        let units = bytes[offset..offset + length * 2]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect::<Vec<_>>();
        let text = String::from_utf16_lossy(&units);
        let encoded = crate::kernel32::encode_code_page(&text, crate::kernel32::GetACP(), b'?').0;
        if encoded.len() > (total_len - offset) * 2 {
            return failure();
        }
        result = unsafe { block.add(total_len + 4 + offset * 2).cast_mut() };
        unsafe { std::ptr::copy_nonoverlapping(encoded.as_ptr(), result, encoded.len()) };
        length = encoded.len();
    }
    unsafe {
        buffer.write(result);
        if !size.is_null() {
            size.write(length as u32);
        }
    }
    rt::set_guest_last_error(0);
    1
}

struct VersionNode {
    key: String,
    end: usize,
    value: usize,
    length: usize,
    is_text: bool,
    children: usize,
}

fn version_node(bytes: &[u8], start: usize, limit: usize) -> Option<VersionNode> {
    let length = usize::from(read_u16(bytes, start)?);
    let end = start.checked_add(length)?;
    if length < 8 || end > limit {
        return None;
    }
    let bytes = bytes.get(..end)?;
    let units = usize::from(read_u16(bytes, start + 2)?);
    let unit_size = match read_u16(bytes, start + 4)? {
        0 => 1,
        1 => 2,
        _ => return None,
    };
    let mut key = Vec::new();
    let mut cursor = start + 6;
    loop {
        let unit = read_u16(bytes, cursor)?;
        cursor += 2;
        if unit == 0 {
            break;
        }
        key.push(unit);
    }
    let value = (cursor + 3) & !3;
    let value_end = value + units * unit_size;
    if units != 0 && value_end > end {
        return None;
    }
    Some(VersionNode {
        key: String::from_utf16(&key).ok()?,
        end,
        value,
        length: units,
        is_text: unit_size == 2,
        children: (value_end + 3) & !3,
    })
}

fn version_value_range(bytes: &[u8], query: &str) -> Option<(usize, usize, bool)> {
    let path = query.strip_prefix('\\')?;
    let mut selected = version_node(bytes, 0, bytes.len())?;
    if selected.key != "VS_VERSION_INFO" {
        return None;
    }
    for key in path.split('\\') {
        if key.is_empty() {
            return None;
        }
        let mut offset = selected.children;
        selected = loop {
            let child = version_node(bytes, offset, selected.end)?;
            if child.key.eq_ignore_ascii_case(key) {
                break child;
            }
            offset = (child.end + 3) & !3;
        };
    }
    (selected.length != 0).then_some((selected.value, selected.length, selected.is_text))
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
        let mut output = vec![0u8; version_buffer_size(resource.len())];
        let path: Vec<u16> = "guest.exe".encode_utf16().chain([0]).collect();
        let size = unsafe { GetFileVersionInfoSizeExW(0, path.as_ptr(), std::ptr::null_mut()) };
        assert_eq!(size as usize, output.len());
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
    fn finds_version_translation_in_nested_resource() {
        fn node(key: &str, value: &[u8], children: &[u8]) -> Vec<u8> {
            let mut blob = vec![0; 6];
            for unit in key.encode_utf16().chain([0]) {
                blob.extend(unit.to_le_bytes());
            }
            blob.resize((blob.len() + 3) & !3, 0);
            blob.extend(value);
            blob.resize((blob.len() + 3) & !3, 0);
            blob.extend(children);
            let length = blob.len() as u16;
            blob[..2].copy_from_slice(&length.to_le_bytes());
            blob[2..4].copy_from_slice(&(value.len() as u16).to_le_bytes());
            blob
        }
        let value = [0x09, 0x04, 0xb0, 0x04];
        let translation = node("Translation", &value, &[]);
        let variable = node("VarFileInfo", &[], &translation);
        let resource = node("VS_VERSION_INFO", &[], &variable);
        let (offset, length, _) =
            version_value_range(&resource, r"\varfileinfo\translation").unwrap();
        assert_eq!(length, value.len());
        assert_eq!(&resource[offset..offset + length], &value);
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
    path: *const u16,
    handle: u32,
    len: u32,
    data: *mut u8,
) -> i32 {
    unsafe { GetFileVersionInfoExW(1, path, handle, len, data) }
}
