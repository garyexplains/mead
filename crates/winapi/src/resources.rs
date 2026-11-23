//! Guest resource helpers currently needed by kernel32's `LoadStringW`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use mead_pe::{ResourceDirectory, ResourceTarget, RT_STRING};

use mead_rt as rt;

static STRING_TABLE: OnceLock<Mutex<HashMap<u32, Vec<u16>>>> = OnceLock::new();
static RAW_RESOURCES: OnceLock<Mutex<HashMap<(u32, u32), usize>>> = OnceLock::new();
static NAMED_RESOURCES: OnceLock<Mutex<HashMap<(u32, String), usize>>> = OnceLock::new();

fn string_table() -> &'static Mutex<HashMap<u32, Vec<u16>>> {
    STRING_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn raw_resources() -> &'static Mutex<HashMap<(u32, u32), usize>> {
    RAW_RESOURCES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn named_resources() -> &'static Mutex<HashMap<(u32, String), usize>> {
    NAMED_RESOURCES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Install string-table entries and raw resource leaves (`RT_MENU`, `RT_DIALOG`,
/// `RT_ACCELERATOR`, etc.) from the guest image's parsed resource tree.
/// Each RT_STRING resource holds 16 length-prefixed UTF-16 strings. Resource
/// block ID `n` stores string IDs `(n - 1) * 16 .. (n * 16 - 1)`.
pub fn install_string_resources(root: Option<&ResourceDirectory<'_>>) -> usize {
    let strings = collect_string_resources(root);
    let count = strings.len();
    *string_table().lock().unwrap() = strings;
    raw_resources().lock().unwrap().clear();
    named_resources().lock().unwrap().clear();
    merge_raw_resources(root);
    rt::log(format_args!("installed {count} guest RT_STRING entries"));
    count
}

fn merge_raw_resources(root: Option<&ResourceDirectory<'_>>) -> usize {
    let mut id_table = raw_resources().lock().unwrap();
    let mut name_table = named_resources().lock().unwrap();
    let Some(root) = root else {
        return 0;
    };
    let mut added = 0usize;
    for type_entry in &root.entries {
        let Some(type_id) = type_entry.name.id() else {
            continue;
        };
        let Some(id_dir) = type_entry.directory() else {
            continue;
        };
        for item_entry in &id_dir.entries {
            let data = match &item_entry.target {
                ResourceTarget::Data(data) => Some(data),
                ResourceTarget::Directory(directory) => directory.first_data(),
            };
            let Some(data) = data else {
                continue;
            };
            let ptr = rt::arena().alloc_tracked(data.bytes.len().max(4), 8);
            unsafe {
                std::ptr::copy_nonoverlapping(data.bytes.as_ptr(), ptr, data.bytes.len());
            }
            match &item_entry.name {
                mead_pe::ResourceName::Id(item_id) => {
                    id_table.insert((type_id, *item_id), ptr as usize);
                }
                mead_pe::ResourceName::Name(name) => {
                    name_table.insert((type_id, name.to_ascii_lowercase()), ptr as usize);
                }
            }
            added += 1;
        }
    }
    added
}

/// Look up an arena-backed resource payload by `(type_id, resource_id)` and
/// return its `(pointer, size_in_bytes)`.
pub fn find_resource_in_memory(type_id: u32, item_id: u32) -> Option<(*const u8, usize)> {
    let ptr = *raw_resources().lock().unwrap().get(&(type_id, item_id))?;
    let size = rt::arena().tracked_size(ptr)?;
    Some((ptr as *const u8, size))
}

/// Look up an arena-backed resource payload by integer `MAKEINTRESOURCEW` or wide string name.
pub unsafe fn find_resource_by_name_or_id(
    type_id: u32,
    name_or_id: *const u16,
) -> Option<(*const u8, usize)> {
    let raw = name_or_id as usize;
    if raw == 0 {
        return None;
    }
    if raw <= 0xFFFF {
        return find_resource_in_memory(type_id, raw as u32);
    }
    let name = rt::wide_to_string(name_or_id)?.to_ascii_lowercase();
    if let Some(stripped) = name.strip_prefix('#') {
        if let Ok(id) = stripped.parse::<u32>() {
            return find_resource_in_memory(type_id, id);
        }
    }
    let ptr = *named_resources().lock().unwrap().get(&(type_id, name))?;
    let size = rt::arena().tracked_size(ptr)?;
    Some((ptr as *const u8, size))
}

/// Merge a satellite resource tree into the current guest string and raw resource tables.
/// Satellite values replace same-ID neutral values, matching language
/// preference behavior. Returns the total count of string and raw resource entries merged.
pub fn merge_string_resources(root: Option<&ResourceDirectory<'_>>) -> usize {
    let strings = collect_string_resources(root);
    let count = strings.len();
    string_table().lock().unwrap().extend(strings);
    let raw_count = merge_raw_resources(root);
    count + raw_count
}

/// Look up a message string by `message_id` in the guest's `RT_MESSAGETABLE` (`type_id = 11`).
pub fn lookup_message_table(message_id: u32) -> Option<String> {
    const RT_MESSAGETABLE: u32 = 11;
    let table = raw_resources().lock().unwrap();
    let ptr = table
        .iter()
        .find_map(|(&(type_id, _), &ptr)| (type_id == RT_MESSAGETABLE).then_some(ptr))?;
    drop(table);
    let size = rt::arena().tracked_size(ptr)?;
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) };
    decode_message_table_entry(bytes, message_id)
}

fn decode_message_table_entry(bytes: &[u8], target_id: u32) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let num_blocks = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    let blocks_end = 4usize.checked_add(num_blocks.checked_mul(12)?)?;
    if bytes.len() < blocks_end {
        return None;
    }
    for i in 0..num_blocks {
        let b_off = 4 + i * 12;
        let low_id = u32::from_le_bytes(bytes[b_off..b_off + 4].try_into().ok()?);
        let high_id = u32::from_le_bytes(bytes[b_off + 4..b_off + 8].try_into().ok()?);
        let entries_off =
            u32::from_le_bytes(bytes[b_off + 8..b_off + 12].try_into().ok()?) as usize;
        if target_id < low_id || target_id > high_id {
            continue;
        }
        let mut cursor = entries_off;
        for current_id in low_id..=high_id {
            if cursor + 4 > bytes.len() {
                return None;
            }
            let entry_len = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            let flags = u16::from_le_bytes([bytes[cursor + 2], bytes[cursor + 3]]);
            if entry_len < 4 || cursor + entry_len > bytes.len() {
                return None;
            }
            if current_id == target_id {
                let payload = &bytes[cursor + 4..cursor + entry_len];
                if flags & 0x0001 != 0 {
                    // MESSAGE_RESOURCE_UNICODE (UTF-16LE)
                    let mut units = Vec::with_capacity(payload.len() / 2);
                    for chunk in payload.as_chunks::<2>().0 {
                        let u = u16::from_le_bytes(*chunk);
                        if u == 0 {
                            break;
                        }
                        units.push(u);
                    }
                    return Some(String::from_utf16_lossy(&units));
                } else {
                    let end = payload
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(payload.len());
                    return Some(String::from_utf8_lossy(&payload[..end]).into_owned());
                }
            }
            cursor += entry_len;
        }
    }
    None
}

fn collect_string_resources(root: Option<&ResourceDirectory<'_>>) -> HashMap<u32, Vec<u16>> {
    let mut strings = HashMap::new();
    if let Some(root) = root {
        if let Some(blocks) = root.find_id(RT_STRING).and_then(|entry| entry.directory()) {
            for block in &blocks.entries {
                let Some(block_id) = block.name.id() else {
                    continue;
                };
                let data = match &block.target {
                    ResourceTarget::Data(data) => Some(data),
                    ResourceTarget::Directory(directory) => directory.first_data(),
                };
                let Some(data) = data else { continue };
                if let Some(decoded) = decode_string_block(block_id, data.bytes) {
                    strings.extend(decoded);
                }
            }
        }
    }
    strings
}

/// Load one guest resource string into a caller-provided UTF-16 buffer.
/// Returns the number of code units written, excluding the terminating NUL.
///
/// # Safety
/// If `buffer` is non-null, it must point to writable guest memory containing
/// at least `capacity` UTF-16 code units.
pub unsafe fn load_string(id: u32, buffer: *mut u16, capacity: i32) -> i32 {
    let strings = string_table().lock().unwrap();
    let Some(text) = strings.get(&id) else {
        rt::set_guest_last_error(1814); // ERROR_RESOURCE_NAME_NOT_FOUND
        rt::log(format_args!("LoadStringW(id={id}) -> missing"));
        return 0;
    };
    if buffer.is_null() || capacity < 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }

    if capacity == 0 {
        // Windows returns a read-only pointer to UTF-16 data for this form.
        // Arena storage survives a later resource-table replacement.
        let bytes = text.len() * std::mem::size_of::<u16>();
        let data = rt::arena().alloc_tracked(bytes.max(2), 2).cast::<u16>();
        unsafe {
            data.copy_from_nonoverlapping(text.as_ptr(), text.len());
            buffer.cast::<*const u16>().write_unaligned(data);
        }
        rt::set_guest_last_error(0);
        return text.len() as i32;
    }

    let copied = text.len().min((capacity as usize).saturating_sub(1));
    for (index, unit) in text.iter().take(copied).enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(copied).write(0);
    rt::set_guest_last_error(0);
    let rendered = String::from_utf16_lossy(&text[..copied]);
    rt::log(format_args!(
        "LoadStringW(id={id}) -> {copied} chars {rendered:?}"
    ));
    copied as i32
}

fn decode_string_block(block_id: u32, bytes: &[u8]) -> Option<HashMap<u32, Vec<u16>>> {
    let first_id = block_id.checked_sub(1)?.checked_mul(16)?;
    let mut cursor = 0usize;
    let mut decoded = HashMap::with_capacity(16);

    for index in 0..16u32 {
        let length_end = cursor.checked_add(2)?;
        let length_bytes = bytes.get(cursor..length_end)?;
        let length = u16::from_le_bytes([length_bytes[0], length_bytes[1]]) as usize;
        cursor = length_end;

        let byte_length = length.checked_mul(2)?;
        let value_end = cursor.checked_add(byte_length)?;
        let value = bytes.get(cursor..value_end)?;
        let (pairs, remainder) = value.as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        let units = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        decoded.insert(first_id + index, units);
        cursor = value_end;
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::{decode_string_block, load_string, string_table};

    #[test]
    fn zero_capacity_returns_pointer_to_full_resource() {
        let id = 0xffff;
        let value: Vec<_> = "version-directory".encode_utf16().collect();
        string_table().lock().unwrap().insert(id, value.clone());
        let mut address = std::ptr::null::<u16>();
        let count = unsafe { load_string(id, (&mut address as *mut *const u16).cast(), 0) };
        string_table().lock().unwrap().remove(&id);
        assert_eq!(count as usize, value.len());
        assert!(!address.is_null());
        assert_eq!(unsafe { std::slice::from_raw_parts(address, count as usize) }, value);
    }

    #[test]
    fn decodes_the_string_id_block_layout() {
        let mut bytes = Vec::new();
        for index in 0..16u16 {
            if index == 8 {
                bytes.extend_from_slice(&5u16.to_le_bytes());
                for unit in "hello".encode_utf16() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
            } else {
                bytes.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        let strings = decode_string_block(17, &bytes).unwrap();
        assert_eq!(
            strings.get(&0x108).unwrap(),
            &"hello".encode_utf16().collect::<Vec<_>>()
        );
        assert_eq!(strings.get(&0x107).unwrap(), &Vec::<u16>::new());
        assert!(decode_string_block(0, &bytes).is_none());
        assert!(decode_string_block(17, &bytes[..bytes.len() - 1]).is_none());
    }
}
