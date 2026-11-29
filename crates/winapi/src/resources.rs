//! Guest PE resource lookup and string decoding.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Mutex, OnceLock};

use mead_pe::{ResourceDirectory, ResourceName, ResourceTarget, RT_STRING};

use mead_rt as rt;

#[derive(Clone)]
struct ResourceKey(ResourceName);

impl PartialEq for ResourceKey {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (ResourceName::Name(left), ResourceName::Name(right)) => left.eq_ignore_ascii_case(right),
            _ => self.0 == other.0,
        }
    }
}

impl Eq for ResourceKey {}

impl Hash for ResourceKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match &self.0 {
            ResourceName::Id(id) => (0u8, id).hash(state),
            ResourceName::Name(name) => {
                (1u8, name.len()).hash(state);
                for byte in name.bytes() {
                    byte.to_ascii_lowercase().hash(state);
                }
            }
        }
    }
}

type ResourceTable = HashMap<ResourceKey, HashMap<ResourceKey, Vec<(u32, usize)>>>;
static RAW_RESOURCES: OnceLock<Mutex<ResourceTable>> = OnceLock::new();

static MODULE_RESOURCES: OnceLock<Mutex<HashMap<usize, ResourceTable>>> = OnceLock::new();

fn module_resources() -> &'static Mutex<HashMap<usize, ResourceTable>> {
    MODULE_RESOURCES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn install_module_resources(module: usize, root: Option<&ResourceDirectory<'_>>) {
    let mut table = ResourceTable::new();
    merge_raw_resources(&mut table, root);
    module_resources().lock().unwrap().insert(module, table);
}

pub fn remove_module_resources(module: usize) {
    module_resources().lock().unwrap().remove(&module);
}

fn raw_resources() -> &'static Mutex<ResourceTable> {
    RAW_RESOURCES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Install string-table entries and raw resource leaves (`RT_MENU`, `RT_DIALOG`,
/// `RT_ACCELERATOR`, etc.) from the guest image's parsed resource tree.
/// Each RT_STRING resource holds 16 length-prefixed UTF-16 strings. Resource
/// block ID `n` stores string IDs `(n - 1) * 16 .. (n * 16 - 1)`.
pub fn install_string_resources(root: Option<&ResourceDirectory<'_>>) -> usize {
    let (_, count) = {
        let mut resources = raw_resources().lock().unwrap();
        resources.clear();
        merge_raw_resources(&mut resources, root)
    };
    rt::log!(format_args!("installed {count} guest RT_STRING entries"));
    count
}

fn merge_raw_resources(table: &mut ResourceTable, root: Option<&ResourceDirectory<'_>>) -> (usize, usize) {
    let Some(root) = root else { return (0, 0) };
    let mut added = 0;
    let mut strings = 0;
    for type_entry in &root.entries {
        let Some(items) = type_entry.directory() else { continue };
        let item_table = table.entry(ResourceKey(type_entry.name.clone())).or_default();
        for item in &items.entries {
            let variants = item_table.entry(ResourceKey(item.name.clone())).or_default();
            let mut install = |language, bytes: &[u8]| {
                let ptr = rt::arena().alloc_tracked(bytes.len(), 8);
                unsafe { ptr.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
                if let Some((_, address)) = variants.iter_mut().find(|(id, _)| *id == language) {
                    *address = ptr as usize;
                } else {
                    variants.push((language, ptr as usize));
                }
                added += 1;
                if type_entry.name.id() == Some(RT_STRING)
                    && item.name.id().is_some_and(|id| (1..=4096).contains(&id))
                    && string_in_block(bytes, 15).is_some()
                {
                    strings += 16;
                }
            };
            match &item.target {
                ResourceTarget::Data(data) => install(0, data.bytes),
                ResourceTarget::Directory(languages) => {
                    for entry in &languages.entries {
                        if let (Some(id), ResourceTarget::Data(data)) = (entry.name.id(), &entry.target) {
                            install(id, data.bytes);
                        }
                    }
                }
            }
        }
    }
    (added, strings)
}

fn select_language(variants: &[(u32, usize)], language: u16) -> Option<usize> {
    let implicit = language & 0x03ff == 0;
    let find = |id| variants.iter().find(|(lang, _)| *lang == id).map(|&(_, ptr)| ptr);
    let match_language = |id| find(id).or_else(|| find(id & 0x03ff));
    let selected = if language == 0 {
        crate::kernel32::with_thread_ui_languages(|languages| {
            let explicit = languages.iter().find_map(|&id| match_language(u32::from(id)));
            #[cfg(target_os = "linux")]
            let explicit = explicit.or_else(|| {
                crate::kernel32::process_ui_languages().into_iter()
                    .find_map(|id| match_language(u32::from(id)))
            });
            explicit.or_else(|| {
                if languages.is_empty() { match_language(crate::kernel32::GetThreadLocale()) }
                else { None }
            })
        })
    } else {
        match_language(crate::kernel32::ConvertDefaultLocale(u32::from(language)))
    }.or_else(|| find(0));
    if implicit {
        selected
            .or_else(|| find(crate::kernel32::GetUserDefaultLCID()))
            .or_else(|| variants.first().map(|&(_, ptr)| ptr))
    } else {
        selected
    }
}

pub(crate) fn has_ui_language(language: u16) -> bool {
    let contains = |table: &ResourceTable| {
        table.values().flat_map(|items| items.values()).flatten()
            .any(|&(id, _)| id == u32::from(language))
    };
    if contains(&raw_resources().lock().unwrap()) {
        return true;
    }
    module_resources().lock().unwrap().values().any(contains)
}

unsafe fn name_or_id(value: *const u16) -> Option<ResourceName> {
    if value as usize <= 0xffff {
        return Some(ResourceName::Id(value as u32));
    }
    let name = unsafe { rt::wide_to_string(value) }?;
    Some(match name.strip_prefix('#').and_then(|id| id.parse::<u16>().ok()) {
        Some(id) => ResourceName::Id(u32::from(id)),
        None => ResourceName::Name(name),
    })
}

pub unsafe fn with_ansi_resource_name<T>(name: *const u8, call: impl FnOnce(*const u16) -> T) -> T {
    if name as usize <= 0xffff {
        return call(name.cast());
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes_with_nul();
    let wide: Vec<_> = bytes.iter().copied().map(u16::from).collect();
    call(wide.as_ptr())
}

fn find_raw(module: usize, kind: ResourceName, name: ResourceName, language: u16) -> Result<(*const u8, usize), u32> {
    with_table(module, |table| {
        let variants = variants(table, &ResourceKey(kind), &ResourceKey(name))?;
        let ptr = select_language(variants, language).ok_or(1815u32)?; // ERROR_RESOURCE_LANG_NOT_FOUND
        let size = rt::arena().tracked_size(ptr).ok_or(1812u32)?;
        Ok((ptr as *const u8, size))
    })
}

fn with_table<T>(module: usize, read: impl FnOnce(&ResourceTable) -> Result<T, u32>) -> Result<T, u32> {
    if module == 0 || module == rt::guest_image_base() as usize {
        read(&raw_resources().lock().unwrap())
    } else {
        let modules = module_resources().lock().unwrap();
        read(modules.get(&module).ok_or(1812u32)?)
    }
}

fn variants<'a>(table: &'a ResourceTable, kind: &ResourceKey, name: &ResourceKey) -> Result<&'a [(u32, usize)], u32> {
    let items = table.get(kind).ok_or(1813u32)?;
    Ok(items.get(name).ok_or(1814u32)?)
}

/// Look up an arena-backed resource payload by integer type and item ID.
pub fn find_resource_in_memory(module: usize, type_id: u32, item_id: u32) -> Option<(*const u8, usize)> {
    find_raw(module, ResourceName::Id(type_id), ResourceName::Id(item_id), 0).ok()
}

/// Look up an arena-backed resource payload by integer type and integer or named item.
pub unsafe fn find_resource_by_name_or_id(
    module: usize,
    type_id: u32,
    name: *const u16,
) -> Option<(*const u8, usize)> {
    find_raw(module, ResourceName::Id(type_id), unsafe { name_or_id(name) }?, 0).ok()
}

pub(crate) unsafe fn find_resource_with_language(
    module: usize,
    kind: *const u16,
    name: *const u16,
    language: u16,
) -> Result<(*const u8, usize), u32> {
    let kind = unsafe { name_or_id(kind) }.ok_or(1813u32)?;
    let name = unsafe { name_or_id(name) }.ok_or(1814u32)?;
    find_raw(module, kind, name, language)
}

fn ordered_names<'a>(keys: impl Iterator<Item = &'a ResourceKey>) -> Vec<ResourceName> {
    let mut names: Vec<_> = keys.map(|key| key.0.clone()).collect();
    names.sort_by(|left, right| match (left, right) {
        (ResourceName::Id(left), ResourceName::Id(right)) => left.cmp(right),
        (ResourceName::Name(left), ResourceName::Name(right)) => left.encode_utf16().cmp(right.encode_utf16()),
        (ResourceName::Name(_), ResourceName::Id(_)) => std::cmp::Ordering::Less,
        (ResourceName::Id(_), ResourceName::Name(_)) => std::cmp::Ordering::Greater,
    });
    names
}

fn with_wide_resource_name<T>(name: ResourceName, call: impl FnOnce(*const u16) -> T) -> T {
    match name {
        ResourceName::Id(id) => call(id as usize as *const u16),
        ResourceName::Name(name) => {
            let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
            call(wide.as_ptr())
        }
    }
}

fn enumerate<T>(entries: Result<Vec<T>, u32>, error_if_empty: u32, mut visit: impl FnMut(T) -> i32) -> i32 {
    match entries {
        Err(error) => rt::set_guest_last_error(error),
        Ok(entries) if entries.is_empty() => rt::set_guest_last_error(error_if_empty),
        Ok(entries) => {
            // The snapshot owns its keys, so callbacks can reenter the loader.
            for entry in entries {
                if visit(entry) == 0 {
                    rt::set_guest_last_error(15106); // ERROR_RESOURCE_ENUM_USER_STOP
                    return 0;
                }
            }
            return 1;
        }
    }
    0
}

fn enum_module(module: usize) -> usize {
    if module == 0 { rt::guest_image_base() as usize } else { module }
}

pub fn resource_types(module: usize) -> Result<Vec<ResourceName>, u32> {
    with_table(module, |table| {
        if table.is_empty() { return Err(1812); }
        Ok(ordered_names(table.keys()))
    })
}

pub unsafe fn resource_names(module: usize, kind: *const u16) -> Result<Vec<ResourceName>, u32> {
    let key = ResourceKey(unsafe { name_or_id(kind) }.ok_or(1813u32)?);
    with_table(module, |table| {
        let items = table.get(&key).filter(|items| !items.is_empty()).ok_or(1813u32)?;
        Ok(ordered_names(items.keys()))
    })
}

pub unsafe fn resource_languages(module: usize, kind: *const u16, name: *const u16) -> Result<Vec<u16>, u32> {
    let kind = ResourceKey(unsafe { name_or_id(kind) }.ok_or(1813u32)?);
    let name = ResourceKey(unsafe { name_or_id(name) }.ok_or(1814u32)?);
    with_table(module, |table| {
        let mut languages: Vec<_> = variants(table, &kind, &name)?
            .iter().filter_map(|(id, _)| u16::try_from(*id).ok()).collect();
        languages.sort_unstable();
        if languages.is_empty() { return Err(1815); }
        Ok(languages)
    })
}

type EnumTypeW = unsafe extern "win64" fn(usize, *const u16, isize) -> i32;
type EnumNameW = unsafe extern "win64" fn(usize, *const u16, *const u16, isize) -> i32;
type EnumLanguageW = unsafe extern "win64" fn(usize, *const u16, *const u16, u16, isize) -> i32;

pub unsafe extern "win64" fn EnumResourceTypesW(module: usize, callback: Option<EnumTypeW>, param: isize) -> i32 {
    let Some(callback) = callback else { rt::set_guest_last_error(87); return 0 };
    let entries = resource_types(module);
    enumerate(entries, 1812, |kind| {
        with_wide_resource_name(kind, |kind| unsafe { callback(enum_module(module), kind, param) })
    })
}

pub unsafe extern "win64" fn EnumResourceNamesW(
    module: usize, kind: *const u16, callback: Option<EnumNameW>, param: isize,
) -> i32 {
    let Some(callback) = callback else { rt::set_guest_last_error(87); return 0 };
    let entries = unsafe { resource_names(module, kind) };
    enumerate(entries, 1814, |name| {
        with_wide_resource_name(name, |name| unsafe { callback(enum_module(module), kind, name, param) })
    })
}

pub unsafe extern "win64" fn EnumResourceLanguagesW(
    module: usize, kind: *const u16, name: *const u16, callback: Option<EnumLanguageW>, param: isize,
) -> i32 {
    let Some(callback) = callback else { rt::set_guest_last_error(87); return 0 };
    let entries = unsafe { resource_languages(module, kind, name) };
    enumerate(entries, 1815, |language| unsafe {
        callback(enum_module(module), kind, name, language, param)
    })
}

type EnumTypeA = unsafe extern "win64" fn(usize, *const u8, isize) -> i32;
type EnumNameA = unsafe extern "win64" fn(usize, *const u8, *const u8, isize) -> i32;
type EnumLanguageA = unsafe extern "win64" fn(usize, *const u8, *const u8, u16, isize) -> i32;

fn with_narrow_resource_name<T>(name: ResourceName, call: impl FnOnce(*const u8) -> T) -> T {
    match name {
        ResourceName::Id(id) => call(id as usize as *const u8),
        ResourceName::Name(name) => {
            let bytes: Vec<_> = name.chars().map(|ch| u8::try_from(ch).unwrap_or(b'?')).chain([0]).collect();
            call(bytes.as_ptr())
        }
    }
}

pub unsafe extern "win64" fn EnumResourceTypesA(module: usize, callback: Option<EnumTypeA>, param: isize) -> i32 {
    let Some(callback) = callback else { rt::set_guest_last_error(87); return 0 };
    enumerate(resource_types(module), 1812, |kind| {
        with_narrow_resource_name(kind, |kind| unsafe { callback(enum_module(module), kind, param) })
    })
}

pub unsafe extern "win64" fn EnumResourceNamesA(
    module: usize, kind: *const u8, callback: Option<EnumNameA>, param: isize,
) -> i32 {
    let Some(callback) = callback else { rt::set_guest_last_error(87); return 0 };
    let entries = unsafe { with_ansi_resource_name(kind, |wide| resource_names(module, wide)) };
    enumerate(entries, 1814, |name| {
        with_narrow_resource_name(name, |name| unsafe { callback(enum_module(module), kind, name, param) })
    })
}

pub unsafe extern "win64" fn EnumResourceLanguagesA(
    module: usize, kind: *const u8, name: *const u8, callback: Option<EnumLanguageA>, param: isize,
) -> i32 {
    let Some(callback) = callback else { rt::set_guest_last_error(87); return 0 };
    let entries = unsafe {
        with_ansi_resource_name(kind, |wide_kind| {
            with_ansi_resource_name(name, |wide_name| resource_languages(module, wide_kind, wide_name))
        })
    };
    enumerate(entries, 1815, |language| unsafe {
        callback(enum_module(module), kind, name, language, param)
    })
}

/// Merge a satellite resource tree into the current guest string and raw resource tables.
/// Raw satellite values replace matching language variants. Returns the total
/// count of string and raw resource entries merged.
pub fn merge_string_resources(root: Option<&ResourceDirectory<'_>>) -> usize {
    let (raw_count, string_count) = merge_raw_resources(&mut raw_resources().lock().unwrap(), root);
    raw_count + string_count
}

/// Look up a message string by `message_id` in the guest's `RT_MESSAGETABLE` (`type_id = 11`).
pub fn lookup_message_table(message_id: u32) -> Option<String> {
    const RT_MESSAGETABLE: u32 = 11;
    let table = raw_resources().lock().unwrap();
    let items = table.get(&ResourceKey(ResourceName::Id(RT_MESSAGETABLE)))?;
    items.values().find_map(|variants| {
        let ptr = select_language(variants, 0)?;
        let size = rt::arena().tracked_size(ptr)?;
        let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) };
        decode_message_table_entry(bytes, message_id)
    })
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

fn string_in_block(mut bytes: &[u8], index: u32) -> Option<&[u8]> {
    for slot in 0..=index {
        let (length, payload) = bytes.split_at_checked(2)?;
        let length = u16::from_le_bytes(length.try_into().ok()?) as usize;
        let (text, remaining) = payload.split_at_checked(length * 2)?;
        if slot == index {
            return Some(text);
        }
        bytes = remaining;
    }
    None
}

fn localized_string(module: usize, id: u32) -> Option<&'static [u8]> {
    let id = id & 0xffff;
    let (block, size) = find_raw(module, ResourceName::Id(RT_STRING), ResourceName::Id(id / 16 + 1), 0).ok()?;
    // The arena keeps resource blocks alive after table replacement.
    let bytes = unsafe { std::slice::from_raw_parts(block, size) };
    string_in_block(bytes, id % 16)
}

pub(crate) unsafe fn load_string_ansi(module: usize, id: u32, buffer: *mut u8, capacity: i32) -> i32 {
    if capacity == 0 {
        return -1;
    }
    if capacity < 0 || buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { buffer.write(0) };
    let Some(text) = localized_string(module, id) else {
        rt::set_guest_last_error(1814);
        return 0;
    };
    let units = text.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair));
    let mut copied = 0;
    for character in char::decode_utf16(units).take(capacity as usize - 1) {
        let byte = character.ok().and_then(|ch| u8::try_from(ch).ok()).unwrap_or(b'?');
        unsafe { buffer.add(copied).write(byte) };
        copied += 1;
    }
    unsafe { buffer.add(copied).write(0) };
    rt::set_guest_last_error(0);
    copied as i32
}

/// Load one guest resource string into a caller-provided UTF-16 buffer.
/// Returns the number of code units written, excluding the terminating NUL.
///
/// # Safety
/// A positive capacity requires space for that many UTF-16 code units.
/// A zero capacity requires space for a pointer and returns a borrowed string.
pub unsafe fn load_string(module: usize, id: u32, buffer: *mut u16, capacity: i32) -> i32 {
    if buffer.is_null() || capacity < 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let Some(text) = localized_string(module, id) else {
        rt::set_guest_last_error(1814); // ERROR_RESOURCE_NAME_NOT_FOUND
        return 0;
    };
    let length = text.len() / 2;
    rt::set_guest_last_error(0);
    if capacity == 0 {
        // String payloads begin on a UTF-16 boundary in the arena block.
        unsafe { buffer.cast::<*const u16>().write_unaligned(text.as_ptr().cast()) };
        return length as i32;
    }
    let copied = length.min(capacity as usize - 1);
    for (index, pair) in text.as_chunks::<2>().0[..copied].iter().enumerate() {
        unsafe { buffer.add(index).write_unaligned(u16::from_le_bytes(*pair)) };
    }
    unsafe { buffer.add(copied).write_unaligned(0) };
    copied as i32
}

#[cfg(test)]
mod tests {
    use super::{load_string, string_in_block, ResourceKey};

    #[test]
    fn find_resource_ex_selects_language_and_preserves_payload_size() {
        use crate::kernel32::{FindResourceExW, FindResourceW, SetThreadLocale, SizeofResource};
        use mead_pe::{ResourceData, ResourceDirectory, ResourceEntry, ResourceName, ResourceTarget};

        let directory = |entries| ResourceDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            entries,
        };
        let leaf = |language, bytes: &'static [u8]| ResourceEntry {
            name: ResourceName::Id(language),
            target: ResourceTarget::Data(ResourceData {
                rva: 0,
                size: bytes.len() as u32,
                code_page: 0,
                reserved: 0,
                bytes,
            }),
        };
        let tree = directory(vec![ResourceEntry {
            name: ResourceName::Name("CUSTOM".into()),
            target: ResourceTarget::Directory(directory(vec![ResourceEntry {
                name: ResourceName::Id(42),
                target: ResourceTarget::Directory(directory(vec![
                    leaf(0x0409, b"en"),
                    leaf(0x040c, b"fr"),
                    leaf(0x007f, b"iv"),
                ])),
            }])),
        }, ResourceEntry {
            name: ResourceName::Id(mead_pe::RT_STRING),
            target: ResourceTarget::Directory(directory(vec![ResourceEntry {
                name: ResourceName::Id(4033),
                target: ResourceTarget::Directory(directory(vec![
                    leaf(0x0409, b"\x01\0E\0"),
                    leaf(0x007f, b"\x01\0I\0"),
                ])),
            }])),
        }, ResourceEntry {
            name: ResourceName::Id(mead_pe::RT_ACCELERATOR),
            target: ResourceTarget::Directory(directory(vec![
                leaf(42, b"\x81\0A\0\x12\0\0\0"),
            ])),
        }]);
        super::merge_raw_resources(&mut super::raw_resources().lock().unwrap(), Some(&tree));
        let kind: Vec<_> = "custom\0".encode_utf16().collect();
        let item = 42usize as *const u16;
        let read = |handle| unsafe { (handle as *const [u8; 2]).as_ref().copied() };
        let module = usize::MAX;
        super::install_module_resources(module, Some(&tree));
        unsafe extern "win64" fn record_type(_: usize, name: *const u16, param: isize) -> i32 {
            let Some(name) = (unsafe { super::name_or_id(name) }) else { return 0 };
            unsafe { &mut *(param as *mut Vec<ResourceName>) }.push(name);
            1
        }
        unsafe extern "win64" fn record_type_ansi(_: usize, name: *const u8, param: isize) -> i32 {
            if name as usize > 0xffff {
                let bytes = unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes();
                unsafe { &mut *(param as *mut Vec<u8>) }.extend_from_slice(bytes);
            }
            1
        }
        unsafe extern "win64" fn record_language(
            module: usize, kind: *const u16, name: *const u16, language: u16, param: isize,
        ) -> i32 {
            if unsafe { FindResourceExW(module, kind, name, language) } == 0 {
                return 0;
            }
            unsafe { &mut *(param as *mut Vec<u16>) }.push(language);
            1
        }
        unsafe extern "win64" fn stop(_: usize, _: *const u16, _: *const u16, _: isize) -> i32 { 0 }

        let mut types = Vec::<ResourceName>::new();
        assert_eq!(unsafe { super::EnumResourceTypesW(module, Some(record_type), (&mut types as *mut Vec<ResourceName>) as isize) }, 1);
        assert_eq!(types.first(), Some(&ResourceName::Name("CUSTOM".into())));
        let mut ansi_type = Vec::<u8>::new();
        assert_eq!(unsafe {
            super::EnumResourceTypesA(module, Some(record_type_ansi), (&mut ansi_type as *mut Vec<u8>) as isize)
        }, 1);
        assert_eq!(ansi_type, b"CUSTOM");
        let mut languages = Vec::<u16>::new();
        assert_eq!(unsafe {
            super::EnumResourceLanguagesW(module, kind.as_ptr(), item, Some(record_language), (&mut languages as *mut Vec<u16>) as isize)
        }, 1);
        assert_eq!(languages, [0x007f, 0x0409, 0x040c]);
        assert_eq!(unsafe { super::EnumResourceNamesW(module, kind.as_ptr(), Some(stop), 0) }, 0);
        assert_eq!(mead_rt::guest_last_error(), 15106);
        let module_resource = unsafe { FindResourceExW(module, kind.as_ptr(), item, 0x040c) };
        assert_eq!(read(module_resource), Some(*b"fr"));
        assert_eq!(unsafe { crate::kernel32::FindResourceExA(module, c"custom".as_ptr().cast(), item.cast(), 0x040c) }, module_resource);
        let mut module_text = [0xffff; 2];
        assert_eq!(unsafe { crate::kernel32::LoadStringW(module, 0xfc00, module_text.as_mut_ptr(), 2) }, 1);
        assert_eq!(module_text, [b'E' as u16, 0]);
        let mut narrow = [0xff; 2];
        assert_eq!(unsafe { crate::kernel32::LoadStringA(module, 0xfc00, narrow.as_mut_ptr(), 0) }, -1);
        assert_eq!(narrow, [0xff; 2]);
        assert_eq!(unsafe { crate::kernel32::LoadStringA(module, 0xfc00, narrow.as_mut_ptr(), 1) }, 0);
        assert_eq!(narrow, [0, 0xff]);
        assert_eq!(unsafe { crate::kernel32::LoadStringA(module, 0xfc00, narrow.as_mut_ptr(), 2) }, 1);
        assert_eq!(narrow, *b"E\0");
        let accelerator = unsafe { crate::user32::LoadAcceleratorsW(module, item) };
        assert_ne!(accelerator, 0);
        super::remove_module_resources(module);
        assert_eq!(unsafe { crate::user32::LoadAcceleratorsW(module, item) }, 0);
        assert_eq!(crate::user32::DestroyAcceleratorTable(accelerator), 1);
        assert_eq!(unsafe { FindResourceExW(module, kind.as_ptr(), item, 0x040c) }, 0);
        let french = unsafe { FindResourceExW(0, kind.as_ptr(), item, 0x040c) };
        assert_eq!(read(french), Some(*b"fr"));
        assert_ne!(french, module_resource);
        assert_eq!(SizeofResource(0, french), 2);
        assert_eq!(unsafe { FindResourceExW(0, kind.as_ptr(), item, 0x0407) }, 0);
        assert_eq!(mead_rt::guest_last_error(), 1815);
        assert_eq!(read(unsafe { FindResourceW(0, item, kind.as_ptr()) }), Some(*b"en"));
        let mut text = [0xffff; 2];
        assert_eq!(unsafe { load_string(0, 0xfc00, text.as_mut_ptr(), 2) }, 1);
        assert_eq!(text, [b'E' as u16, 0]);
        std::thread::spawn(move || {
            assert_ne!(SetThreadLocale(0x007f), 0);
            assert_eq!(read(unsafe { FindResourceW(0, 42usize as *const u16, kind.as_ptr()) }), Some(*b"iv"));
            assert_eq!(unsafe { load_string(0, 0xfc00, text.as_mut_ptr(), 2) }, 1);
            assert_eq!(text, [b'I' as u16, 0]);
            assert_eq!(crate::kernel32::SetThreadUILanguage(0x040c), 0x040c);
            assert_eq!(crate::kernel32::SetThreadUILanguage(0), 0x040c);
            assert_eq!(read(unsafe { FindResourceW(0, 42usize as *const u16, kind.as_ptr()) }), Some(*b"fr"));
            assert_eq!(crate::kernel32::SetThreadUILanguage(0xffff), 0);
            assert_eq!(crate::kernel32::GetThreadUILanguage(), 0x040c);
            #[cfg(target_os = "linux")]
            {
                let mut list = [0u16; 6];
                let mut size = list.len() as u32;
                let mut count = 0;
                assert_eq!(unsafe {
                    crate::kernel32::GetThreadPreferredUILanguages(0x44, &mut count, list.as_mut_ptr(), &mut size)
                }, 1);
                assert_eq!((count, size), (1, 6));
                assert_eq!(String::from_utf16_lossy(&list), "040c\0\0");
                let input: Vec<_> = "0409\0040c\00409\0\0".encode_utf16().collect();
                assert_eq!(unsafe {
                    crate::kernel32::SetThreadPreferredUILanguages(4, input.as_ptr(), &mut count)
                }, 1);
                assert_eq!(count, 2);
                assert_eq!(crate::kernel32::GetThreadUILanguage(), 0x0409);
                assert_eq!(super::select_language(&[(0x040c, 42), (0, 23)], 0), Some(42));
                let mut list = [0u16; 11];
                let mut size = list.len() as u32;
                assert_eq!(unsafe {
                    crate::kernel32::GetThreadPreferredUILanguages(0x44, &mut count, list.as_mut_ptr(), &mut size)
                }, 1);
                assert_eq!(String::from_utf16_lossy(&list), "0409\0040c\0\0");
                assert_eq!(unsafe {
                    crate::kernel32::SetThreadPreferredUILanguages(4, std::ptr::null(), &mut count)
                }, 1);
                assert_eq!(count, 0);
                assert_eq!(super::select_language(&[(0x040c, 42), (0, 23)], 0), Some(23));
            }
        }).join().unwrap();
        assert_eq!(crate::kernel32::GetThreadUILanguage(), crate::kernel32::GetUserDefaultUILanguage());
        let mut resources = super::raw_resources().lock().unwrap();
        resources.remove(&ResourceKey(ResourceName::Name("custom".into())));
        resources.remove(&ResourceKey(ResourceName::Id(mead_pe::RT_ACCELERATOR)));
        resources.get_mut(&ResourceKey(ResourceName::Id(mead_pe::RT_STRING))).unwrap().remove(&ResourceKey(ResourceName::Id(4033)));
    }

    #[test]
    fn zero_capacity_returns_pointer_to_full_resource() {
        let id = 0xffff;
        let value: Vec<_> = "version-directory".encode_utf16().collect();
        let mut bytes = vec![0u8; 30];
        bytes.extend((value.len() as u16).to_le_bytes());
        bytes.extend(value.iter().flat_map(|unit| unit.to_le_bytes()));
        let block = mead_rt::arena().alloc_tracked(bytes.len(), 8);
        unsafe { block.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        let mut table = super::raw_resources().lock().unwrap();
        let blocks = table.entry(ResourceKey(mead_pe::ResourceName::Id(mead_pe::RT_STRING))).or_default();
        let key = ResourceKey(mead_pe::ResourceName::Id(4096));
        blocks.insert(key.clone(), vec![(0, block as usize)]);
        drop(table);
        let mut address = std::ptr::null::<u16>();
        let count = unsafe { load_string(0, id, (&mut address as *mut *const u16).cast(), 0) };
        super::raw_resources().lock().unwrap().get_mut(&ResourceKey(mead_pe::ResourceName::Id(mead_pe::RT_STRING)))
            .unwrap().remove(&key);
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
        let expected: Vec<_> = "hello".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(string_in_block(&bytes, 8), Some(expected.as_slice()));
        assert_eq!(string_in_block(&bytes, 7), Some([].as_slice()));
        assert!(string_in_block(&bytes[..bytes.len() - 1], 15).is_none());
    }
}
