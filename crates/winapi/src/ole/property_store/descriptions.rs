use super::{
    allocate_text, Key, Table, ACCESSED, ATTRIBUTES, CANONICAL_NAMES, CREATED, ELEMENT_NOT_FOUND,
    FILE_EXTENSION, FILE_NAME, INVALID, ITEM_PATH, MODIFIED, NO_INTERFACE, POINTER, SIZE, UNKNOWN,
};
use std::{
    path::PathBuf,
    ptr,
    sync::Arc,
    sync::atomic::{AtomicU32, Ordering},
};

const PROPERTY_SYSTEM: u128 = 0xa33580dbb06fa488442bc3e6ca724e8a;
pub(crate) const PROPERTY_SYSTEM_CLASS: u128 = 0x4b8f7904795db29f4f4658aeb8967f85;
const LIST: u128 = 0x0e44d36719017f814b26c39b1f9fc1d0;
pub(super) const DESCRIPTION: u128 = 0x148828d2757dd1a145493e966f79d558;
const ENUM_TYPE_LIST: u128 = 0xa6c92cfb4212ba9445573d84a99400f4;
type Entry = (Key, Arc<str>, u16, Arc<str>, u32, DisplayMetadata);

#[derive(Clone)]
pub(super) struct DisplayMetadata {
    invitation: Arc<str>,
    column_width: u32,
    display_type: u32,
    hide_label: bool,
}

impl DisplayMetadata {
    fn for_type(kind: u16) -> Self {
        Self {
            invitation: "".into(),
            column_width: 20,
            display_type: match kind {
                2..=5 | 16..=23 => 1,
                11 => 2,
                64 => 3,
                _ => 0,
            },
            hide_label: false,
        }
    }
}
const SYSTEM_PROPERTY: u32 = 0x8000_0000;
const FULL_TEXT_PROPERTY: u32 = 0x40;
const VIEWABLE_PROPERTY: u32 = 0x80;
const QUERYABLE_PROPERTY: u32 = 0x100;
const SCHEMA_HEADER: &[u8] = b"MEAD-PROPDESC\x02";
const SCHEMA_FLAGS_HEADER: &[u8] = b"MEAD-PROPDESC\x01";
const SCHEMA_REGISTRY_KEY: &str = r"HKLM\software\mead\propertyschemas";

fn encode_entries(entries: &[Entry]) -> Vec<u8> {
    let mut bytes = SCHEMA_HEADER.to_vec();
    for (key, name, kind, label, flags, display) in entries {
        bytes.extend(key.format);
        bytes.extend(key.id.to_le_bytes());
        bytes.extend(kind.to_le_bytes());
        bytes.extend(flags.to_le_bytes());
        bytes.extend(display.column_width.to_le_bytes());
        bytes.extend(display.display_type.to_le_bytes());
        bytes.push(u8::from(display.hide_label));
        for text in [name, label, &display.invitation] {
            bytes.extend((text.len() as u64).to_le_bytes());
            bytes.extend(text.as_bytes());
        }
    }
    bytes
}

fn decode_entries(mut bytes: &[u8]) -> Option<Vec<Entry>> {
    fn text(bytes: &mut &[u8]) -> Option<Arc<str>> {
        let length = u64::from_le_bytes(bytes.split_off(..8)?.try_into().ok()?);
        let length = usize::try_from(length).ok()?;
        Some(str::from_utf8(bytes.split_off(..length)?).ok()?.into())
    }
    fn number(bytes: &mut &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?))
    }
    let has_display = bytes.strip_prefix(SCHEMA_HEADER).is_some();
    let has_flags = has_display || bytes.strip_prefix(SCHEMA_FLAGS_HEADER).is_some();
    if has_flags {
        bytes = &bytes[SCHEMA_HEADER.len()..];
    }
    let mut entries = Vec::new();
    while !bytes.is_empty() {
        let format = bytes.split_off(..16)?.try_into().ok()?;
        let id = u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?);
        let kind = u16::from_le_bytes(bytes.split_off(..2)?.try_into().ok()?);
        let flags = if has_flags {
            u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?)
        } else {
            0
        };
        let mut display = DisplayMetadata::for_type(kind);
        if has_display {
            display.column_width = number(&mut bytes)?;
            display.display_type = number(&mut bytes)?;
            display.hide_label = bytes.split_off(..1)?[0] != 0;
        }
        let name = text(&mut bytes)?;
        let label = text(&mut bytes)?;
        if has_display {
            display.invitation = text(&mut bytes)?;
        }
        entries.push((Key { format, id }, name, kind, label, flags, display));
    }
    Some(entries)
}

fn registered_entries() -> Vec<Entry> {
    crate::advapi32::registry_binary_values(SCHEMA_REGISTRY_KEY, false, |schemas| {
        let mut entries: Vec<_> = schemas.values().filter_map(|bytes| decode_entries(bytes))
            .flatten().collect();
        entries.sort_by_key(|entry| entry.0);
        Ok(entries)
    }).unwrap_or_default()
}

fn schema_value_name(path: &std::path::Path) -> String {
    use std::fmt::Write as _;
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut name = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(name, "{byte:02x}").unwrap();
    }
    name
}

fn registry_hresult(error: i32) -> i32 {
    (0x8007_0000 | error as u32) as i32
}

fn builtin_entries() -> impl Iterator<Item = Entry> {
    CANONICAL_NAMES.iter().map(|&(key, name)| {
        let kind = variant_type(key);
        (key, name.into(), kind, property_label(key).into(), SYSTEM_PROPERTY | 2, DisplayMetadata::for_type(kind))
    })
}

pub(super) fn entry_for_key(key: Key) -> Option<Entry> {
    builtin_entries().find(|entry| entry.0 == key).or_else(|| {
        registered_entries().into_iter().find(|entry| entry.0 == key)
    })
}

#[repr(C)]
struct Object<T> {
    table: *const (),
    refs: AtomicU32,
    iid: u128,
    value: T,
}

unsafe fn publish<T, const N: usize>(
    value: T,
    table: &'static Table<N>,
    supported: u128,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() || iid.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let iid = unsafe { iid.cast::<u128>().read_unaligned() };
    if iid != supported && iid != UNKNOWN {
        return NO_INTERFACE;
    }
    let object = Box::new(Object {
        table: ptr::from_ref(table).cast(),
        refs: AtomicU32::new(1),
        iid: supported,
        value,
    });
    unsafe { out.write_unaligned(Box::into_raw(object) as usize) };
    0
}

unsafe extern "win64" fn query<T>(this: &Object<T>, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let iid = unsafe { iid.read_unaligned() };
    if iid != this.iid && iid != UNKNOWN {
        return NO_INTERFACE;
    }
    add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn add_ref<T>(this: &Object<T>) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release<T>(this: *mut Object<T>) -> u32 {
    let refs = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if refs == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    refs
}

pub(super) fn entry_for_name(name: &str) -> Option<Entry> {
    builtin_entries().find(|entry| entry.1.eq_ignore_ascii_case(name)).or_else(|| {
        registered_entries().into_iter().find(|entry| entry.1.eq_ignore_ascii_case(name))
    })
}

pub unsafe extern "win64" fn PSEnumeratePropertyDescriptions(
    filter: u32, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let entries = match filter {
        0 => builtin_entries().chain(registered_entries()).collect(),
        1 | 6 => builtin_entries().collect(),
        2 => registered_entries(),
        3..=5 => {
            let mask = [VIEWABLE_PROPERTY, QUERYABLE_PROPERTY, FULL_TEXT_PROPERTY][(filter - 3) as usize];
            registered_entries().into_iter().filter(|entry| entry.4 & mask != 0).collect()
        }
        _ => return INVALID,
    };
    unsafe { publish(entries, &LIST_TABLE, LIST, iid, out) }
}

#[cfg(test)]
#[test]
fn property_description_enumeration_returns_com_lists_for_schema_filters() {
    let iid = LIST.to_le_bytes();
    for (filter, expected) in [(0, CANONICAL_NAMES.len()), (1, CANONICAL_NAMES.len()), (2, 0), (6, CANONICAL_NAMES.len())] {
        let mut raw = 0;
        assert_eq!(unsafe { PSEnumeratePropertyDescriptions(filter, iid.as_ptr(), &mut raw) }, 0);
        let list = raw as *mut Object<Vec<Entry>>;
        let mut length = 0;
        assert_eq!(unsafe { count(&*list, &mut length) }, 0);
        assert_eq!(length as usize, expected);
        if expected != 0 {
            let mut description = 0;
            assert_eq!(unsafe {
                at(&*list, 0, DESCRIPTION.to_le_bytes().as_ptr(), &mut description)
            }, 0);
            let description = description as *mut Object<Entry>;
            let mut property = SIZE;
            assert_eq!(unsafe { key(&*description, &mut property) }, 0);
            assert!(property == FILE_NAME);
            assert_eq!(unsafe { release(description) }, 0);
        }
        assert_eq!(unsafe { release(list) }, 0);
    }
    let mut invalid = usize::MAX;
    assert_eq!(unsafe { PSEnumeratePropertyDescriptions(7, iid.as_ptr(), &mut invalid) }, INVALID);
    assert_eq!(invalid, 0);
}

pub unsafe extern "win64" fn PSGetPropertyDescriptionListFromString(
    text: *const u16,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(text) = (unsafe { mead_rt::wide_to_string(text) }) else {
        return INVALID;
    };
    let Some(body) = text.strip_prefix("prop:") else {
        return INVALID;
    };
    let mut entries = Vec::new();
    for name in body
        .split(';')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let Some(entry) = entry_for_name(name.trim_start_matches('*')) else {
            return ELEMENT_NOT_FOUND;
        };
        entries.push(entry);
    }
    unsafe { publish(entries, &LIST_TABLE, LIST, iid, out) }
}

pub unsafe extern "win64" fn PSGetPropertyDescriptionByName(
    name: *const u16,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        return INVALID;
    };
    let canonical = match name.as_str() {
        "Access" => "System.DateAccessed",
        "Attrib" | "Attributes" => "System.FileAttributes",
        "Create" => "System.DateCreated",
        "Size" => "System.Size",
        "Write" => "System.DateModified",
        name => name,
    };
    let Some(entry) = entry_for_name(canonical).filter(|entry| &*entry.1 == canonical) else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { publish(entry, &DESCRIPTION_TABLE, DESCRIPTION, iid, out) }
}

pub unsafe extern "win64" fn PSGetPropertyDescription(
    key: *const u8,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if key.is_null() {
        return INVALID;
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    let Some(entry) = entry_for_key(key)
    else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { publish(entry, &DESCRIPTION_TABLE, DESCRIPTION, iid, out) }
}

unsafe extern "win64" fn count(this: &Object<Vec<Entry>>, out: *mut u32) -> i32 {
    unsafe { write(out, this.value.len() as u32) }
}

unsafe extern "win64" fn at(
    this: &Object<Vec<Entry>>,
    index: u32,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let Some(entry) = this.value.get(index as usize).cloned() else {
        return INVALID;
    };
    unsafe { publish(entry, &DESCRIPTION_TABLE, DESCRIPTION, iid, out) }
}

unsafe fn write<T>(out: *mut T, value: T) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(value) };
    0
}

unsafe fn write_text(out: *mut usize, text: &str) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let Some(text) = allocate_text(text) else {
        return 0x8007_000eu32 as i32;
    };
    unsafe { out.write_unaligned(text) };
    0
}

unsafe extern "win64" fn key(this: &Object<Entry>, out: *mut Key) -> i32 {
    unsafe { write(out, this.value.0) }
}

unsafe extern "win64" fn canonical_name(this: &Object<Entry>, out: *mut usize) -> i32 {
    unsafe { write_text(out, &this.value.1) }
}

fn variant_type(key: Key) -> u16 {
    match key {
        SIZE => 21,
        ATTRIBUTES => 19,
        MODIFIED | CREATED | ACCESSED => 64,
        _ => 31,
    }
}

unsafe extern "win64" fn property_type(this: &Object<Entry>, out: *mut u16) -> i32 {
    unsafe { write(out, this.value.2) }
}

unsafe extern "win64" fn display_name(this: &Object<Entry>, out: *mut usize) -> i32 {
    unsafe { write_text(out, &this.value.3) }
}

unsafe extern "win64" fn edit_invitation(this: &Object<Entry>, out: *mut usize) -> i32 {
    unsafe { write_text(out, &this.value.5.invitation) }
}

unsafe extern "win64" fn enum_type_list(
    _: &Object<Entry>, iid: *const u8, out: *mut usize,
) -> i32 {
    // These property descriptions have no enumerated values.
    unsafe { publish((), &ENUM_TYPE_TABLE, ENUM_TYPE_LIST, iid, out) }
}

unsafe extern "win64" fn enum_type_count(_: &Object<()>, out: *mut u32) -> i32 {
    unsafe { write(out, 0) }
}

unsafe extern "win64" fn enum_type_at(
    _: &Object<()>, _: u32, _: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    INVALID
}

unsafe extern "win64" fn enum_type_find(
    _: &Object<()>, value: *const u8, out: *mut u32,
) -> i32 {
    if out.is_null() || value.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(u32::MAX) };
    ELEMENT_NOT_FOUND
}

fn property_label(key: Key) -> &'static str {
    match key {
        FILE_NAME => "File name",
        FILE_EXTENSION => "File extension",
        ITEM_PATH => "Path",
        SIZE => "Size",
        ATTRIBUTES => "Attributes",
        MODIFIED => "Date modified",
        CREATED => "Date created",
        ACCESSED => "Date accessed",
        _ => unreachable!(),
    }
}

unsafe extern "win64" fn type_flags(this: &Object<Entry>, mask: u32, out: *mut u32) -> i32 {
    unsafe { write(out, mask & this.value.4) } // System property and innate.
}

unsafe extern "win64" fn view_flags(this: &Object<Entry>, out: *mut u32) -> i32 {
    let flags = if this.value.5.hide_label { 0x200 } else { 0 };
    unsafe { write(out, flags) }
}

unsafe extern "win64" fn default_column_width(this: &Object<Entry>, out: *mut u32) -> i32 {
    unsafe { write(out, this.value.5.column_width) }
}

unsafe extern "win64" fn column_state(this: &Object<Entry>, out: *mut u32) -> i32 {
    let flags = match this.value.0 {
        SIZE | ATTRIBUTES => 2, // SHCOLSTATE_TYPE_INT
        MODIFIED | CREATED | ACCESSED => 3, // SHCOLSTATE_TYPE_DATE
        _ => 1, // SHCOLSTATE_TYPE_STR
    };
    unsafe { write(out, flags) }
}

unsafe extern "win64" fn display_type(this: &Object<Entry>, out: *mut u32) -> i32 {
    unsafe { write(out, this.value.5.display_type) }
}

unsafe extern "win64" fn grouping_range(this: &Object<Entry>, out: *mut u32) -> i32 {
    let range = match this.value.0 {
        FILE_NAME | FILE_EXTENSION | ITEM_PATH => 1, // PDGR_ALPHANUMERIC
        SIZE => 2, // PDGR_SIZE
        MODIFIED | CREATED | ACCESSED => 4, // PDGR_DATE
        _ => 0, // PDGR_DISCRETE
    };
    unsafe { write(out, range) }
}

fn property_sort(key: Key) -> (u32, [&'static str; 2]) {
    match key {
        FILE_NAME | FILE_EXTENSION | ITEM_PATH => (1, ["A on top", "Z on top"]),
        SIZE => (3, ["Smallest on top", "Largest on top"]),
        MODIFIED | CREATED | ACCESSED => (4, ["Oldest on top", "Newest on top"]),
        _ => (0, ["Sort going up", "Sort going down"]),
    }
}

unsafe extern "win64" fn sort_description(this: &Object<Entry>, out: *mut u32) -> i32 {
    unsafe { write(out, property_sort(this.value.0).0) }
}

unsafe extern "win64" fn sort_description_label(
    this: &Object<Entry>,
    descending: i32,
    out: *mut usize,
) -> i32 {
    unsafe { write_text(out, property_sort(this.value.0).1[usize::from(descending != 0)]) }
}

unsafe extern "win64" fn aggregation_type(this: &Object<Entry>, out: *mut u32) -> i32 {
    let mode = match this.value.0 {
        SIZE => 2,
        MODIFIED => 4,
        _ => 0,
    };
    unsafe { write(out, mode) }
}

unsafe extern "win64" fn is_canonical(this: &Object<Entry>, value: *const u16) -> i32 {
    unsafe { is_canonical_type(this.value.2, value) }
}

unsafe fn is_canonical_type(target: u16, value: *const u16) -> i32 {
    if value.is_null() {
        return POINTER;
    }
    let kind = unsafe { value.read_unaligned() };
    if kind == 0 {
        return 0;
    }
    if kind != target {
        return 1;
    }
    match kind {
        31 => {
            let text = unsafe { super::super::propvariant_text(value.cast(), false) }.unwrap();
            i32::from(text.is_empty() || trim_property_text(&text).len() != text.len())
        }
        64 => i32::from(unsafe { value.add(4).cast::<u64>().read_unaligned() } < FILETIME_FIRST_DAY),
        _ => 0,
    }
}

const FILETIME_FIRST_DAY: u64 = 24 * 60 * 60 * 10_000_000;
const TYPE_MISMATCH: i32 = 0x8002_0005u32 as i32;

fn trim_property_text(text: &[u16]) -> &[u16] {
    let Some(start) = text.iter().position(|&unit| unit != 32) else { return &[] };
    let end = text.iter().rposition(|&unit| unit != 32).unwrap() + 1;
    &text[start..end]
}

pub unsafe extern "win64" fn PSCoerceToCanonicalValue(key: *const u8, value: *mut u8) -> i32 {
    if key.is_null() || value.is_null() {
        return POINTER;
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    let Some(entry) = entry_for_key(key) else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { coerce_to_type(entry.2, value) }
}

unsafe extern "win64" fn coerce_to_canonical_value(this: &Object<Entry>, value: *mut u8) -> i32 {
    unsafe { coerce_to_type(this.value.2, value) }
}

unsafe fn coerce_to_type(target: u16, value: *mut u8) -> i32 {
    if value.is_null() {
        return POINTER;
    }
    let kind = unsafe { value.cast::<u16>().read_unaligned() };
    if unsafe { is_canonical_type(target, value.cast()) } == 0 {
        return 0;
    }
    let replacement = unsafe { canonical_data(value, kind, target) };
    super::super::PropVariantClear(value);
    let (kind, data) = match replacement {
        Ok(replacement) => replacement,
        Err(status) => return status,
    };
    unsafe {
        value.write_bytes(0, 24);
        value.cast::<u16>().write_unaligned(kind);
        value.add(8).cast::<u64>().write_unaligned(data);
    }
    0
}

unsafe fn canonical_data(value: *const u8, kind: u16, target: u16) -> Result<(u16, u64), i32> {
    if kind == 1 || kind == 64
        && unsafe { value.add(8).cast::<u64>().read_unaligned() } < FILETIME_FIRST_DAY
    {
        return Ok((0, 0));
    }
    if kind == 7 && target == 64 {
        let mut ticks = 0;
        let status = unsafe { super::super::PropVariantToFileTime(value, 0, &mut ticks) };
        if status < 0 {
            return Err(status);
        }
        return Ok(if ticks < FILETIME_FIRST_DAY { (0, 0) } else { (64, ticks) });
    }
    if !matches!(kind, 2 | 3 | 8 | 16..=23 | 31) {
        return Err(TYPE_MISMATCH);
    }
    let text = unsafe { super::super::propvariant_text(value, false) }?;
    let text = trim_property_text(&text);
    if text.is_empty() {
        return Ok((0, 0));
    }
    match target {
        31 => {
            let mut address = 0;
            let status = unsafe { write_formatted_text(&mut address, text) };
            if status < 0 { Err(status) } else { Ok((31, address as u64)) }
        }
        19 | 21 => {
            let number = String::from_utf16_lossy(text).parse::<u64>().map_err(|_| TYPE_MISMATCH)?;
            if target == 19 && number > u64::from(u32::MAX) {
                return Err(0x8002_000au32 as i32); // DISP_E_OVERFLOW
            }
            Ok((target, number))
        }
        _ => Err(TYPE_MISMATCH),
    }
}

unsafe extern "win64" fn condition_type(
    this: &Object<Entry>, kind: *mut u32, default_operation: *mut u32,
) -> i32 {
    if kind.is_null() || default_operation.is_null() {
        return POINTER;
    }
    let condition = match this.value.0 {
        SIZE => 2, // PDCOT_SIZE
        MODIFIED | CREATED | ACCESSED => 3, // PDCOT_DATETIME
        ATTRIBUTES => 5, // PDCOT_NUMBER
        _ => 1, // PDCOT_STRING
    };
    unsafe {
        kind.write_unaligned(condition);
        default_operation.write_unaligned(0); // COP_IMPLICIT
    }
    0
}

unsafe fn format_value(key: Key, value: *const u8, flags: u32, x86: bool) -> Result<Vec<u16>, i32> {
    if value.is_null() || flags & !0x3fff != 0 {
        return Err(INVALID);
    }
    let kind = unsafe { value.cast::<u16>().read_unaligned() };
    let data = unsafe { value.add(8) };
    let formatted = match (key, kind) {
        (SIZE, 21) => {
            let bytes = unsafe { data.cast::<u64>().read_unaligned() };
            let text = if flags & 4 != 0 {
                format!("{} KB", bytes.div_ceil(1024))
            } else if bytes < 1024 {
                format!("{bytes} bytes")
            } else {
                let mut size = bytes as f64;
                let mut unit = "bytes";
                for next in ["KB", "MB", "GB", "TB", "PB", "EB"] {
                    if size < 1024.0 {
                        break;
                    }
                    size /= 1024.0;
                    unit = next;
                }
                format!("{size:.1} {unit}")
            };
            text.encode_utf16().collect()
        }
        (MODIFIED | CREATED | ACCESSED, 64) => {
            let mut fields = [0u16; 8];
            if unsafe { crate::kernel32::FileTimeToSystemTime(data.cast(), fields.as_mut_ptr()) }
                == 0
            {
                return Err(INVALID);
            }
            let [year, month, _, day, hour, minute, second, _] = fields;
            let date = if flags & 0x200 == 0 {
                format!("{year:04}-{month:02}-{day:02}")
            } else {
                String::new()
            };
            let time = if flags & 0x40 == 0 {
                if flags & 0x20 != 0 {
                    format!("{hour:02}:{minute:02}:{second:02}")
                } else {
                    format!("{hour:02}:{minute:02}")
                }
            } else {
                String::new()
            };
            let parts: Vec<_> = [date, time]
                .into_iter()
                .filter(|text| !text.is_empty())
                .collect();
            parts.join(" ").encode_utf16().collect()
        }
        _ => unsafe { super::super::propvariant_text(value, x86) }?,
    };
    if flags & 1 == 0 || formatted.is_empty() {
        return Ok(formatted);
    }
    let label = entry_for_key(key).map(|entry| entry.3).unwrap_or_default();
    Ok(format!("{label}: ")
        .encode_utf16()
        .chain(formatted)
        .collect())
}

unsafe fn format_allocated(key: Key, value: *const u8, flags: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let text = match unsafe { format_value(key, value, flags, false) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    unsafe { write_formatted_text(out, &text) }
}

unsafe fn write_formatted_text(out: *mut usize, text: &[u16]) -> i32 {
    let pointer = super::super::CoTaskMemAlloc((text.len() + 1) * 2) as *mut u16;
    if pointer.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(text.as_ptr(), pointer, text.len());
        pointer.add(text.len()).write(0);
        out.write_unaligned(pointer as usize);
    }
    0
}

fn relative_kind(key: Key) -> u32 {
    match key {
        MODIFIED | CREATED | ACCESSED => 1, // PDRDT_DATE
        SIZE => 2, // PDRDT_SIZE
        _ => 0, // PDRDT_GENERAL
    }
}

unsafe extern "win64" fn relative_description_type(this: &Object<Entry>, out: *mut u32) -> i32 {
    unsafe { write(out, relative_kind(this.value.0)) }
}

unsafe extern "win64" fn relative_description(
    this: &Object<Entry>,
    first: *const u8,
    second: *const u8,
    first_out: *mut usize,
    second_out: *mut usize,
) -> i32 {
    if first_out.is_null() || second_out.is_null() || first_out == second_out {
        return POINTER;
    }
    unsafe {
        first_out.write_unaligned(0);
        second_out.write_unaligned(0);
    }
    let key = this.value.0;
    let format = |value| unsafe { format_value(key, value, 0, false) };
    let (mut first_text, mut second_text) = match (format(first), format(second)) {
        (Ok(first), Ok(second)) => (first, second),
        (Err(error), _) | (_, Err(error)) => return error,
    };
    let kind = relative_kind(key);
    let value_type = variant_type(key);
    if kind != 0 && [first, second].into_iter().all(|value| unsafe {
        value.cast::<u16>().read_unaligned() == value_type
    }) {
        use std::cmp::Ordering;
        let read_value = |value: *const u8| unsafe {
            value.add(8).cast::<u64>().read_unaligned()
        };
        let labels = match (read_value(first).cmp(&read_value(second)), kind) {
            (Ordering::Less, 1) => ["Earlier", "Later"],
            (Ordering::Greater, 1) => ["Later", "Earlier"],
            (Ordering::Less, _) => ["Smaller", "Larger"],
            (Ordering::Greater, _) => ["Larger", "Smaller"],
            (Ordering::Equal, _) => ["", ""],
        };
        for (label, text) in labels.into_iter().zip([&mut first_text, &mut second_text]) {
            if !label.is_empty() {
                text.splice(..0, label.encode_utf16().chain(": ".encode_utf16()));
            }
        }
    }
    let mut first_allocated = 0;
    let status = unsafe { write_formatted_text(&mut first_allocated, &first_text) };
    if status < 0 {
        return status;
    }
    let status = unsafe { write_formatted_text(second_out, &second_text) };
    if status < 0 {
        super::super::CoTaskMemFree(first_allocated as *mut u8);
        return status;
    }
    unsafe { first_out.write_unaligned(first_allocated) };
    0
}

pub unsafe extern "win64" fn PSFormatForDisplayAlloc(
    key: *const u8,
    value: *const u8,
    flags: u32,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if key.is_null() {
        return POINTER;
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    if entry_for_key(key).is_none() {
        return ELEMENT_NOT_FOUND;
    }
    unsafe { format_allocated(key, value, flags, out) }
}

/// Format a known PROPERTYKEY and value using the selected guest layout.
pub unsafe fn property_display_text(
    key: *const u8,
    value: *const u8,
    flags: u32,
    x86: bool,
) -> Result<Vec<u16>, i32> {
    if key.is_null() {
        return Err(POINTER);
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    if entry_for_key(key).is_none() {
        return Err(ELEMENT_NOT_FOUND);
    }
    unsafe { format_value(key, value, flags, x86) }
}

pub unsafe fn property_display_into(
    key: *const u8,
    value: *const u8,
    flags: u32,
    out: *mut u16,
    capacity: u32,
    x86: bool,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    if capacity != 0 {
        unsafe { out.write_unaligned(0) };
    }
    let text = match unsafe { property_display_text(key, value, flags, x86) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    if text.len() >= capacity as usize {
        return 0x8007_007au32 as i32;
    }
    for (index, unit) in text.into_iter().chain([0]).enumerate() {
        unsafe { out.add(index).write_unaligned(unit) };
    }
    0
}

pub unsafe extern "win64" fn PSFormatForDisplay(
    key: *const u8,
    value: *const u8,
    flags: u32,
    out: *mut u16,
    capacity: u32,
) -> i32 {
    unsafe { property_display_into(key, value, flags, out, capacity, false) }
}

unsafe extern "win64" fn format_for_display(
    this: &Object<Entry>,
    value: *const u8,
    flags: u32,
    out: *mut usize,
) -> i32 {
    unsafe { format_allocated(this.value.0, value, flags, out) }
}

pub unsafe extern "win64" fn PSGetPropertySystem(iid: *const u8, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !super::super::COM_STATE.with(|state| state.get().0 != 0) {
        return 0x8004_01f0u32 as i32; // CO_E_NOTINITIALIZED
    }
    unsafe { publish((), &SYSTEM_TABLE, PROPERTY_SYSTEM, iid, out) }
}

macro_rules! property_system_method {
    ($method:ident, $export:ident, $($arg:ident: $ty:ty),+) => {
        unsafe extern "win64" fn $method(_: &Object<()>, $($arg: $ty),+) -> i32 {
            unsafe { $export($($arg),+) }
        }
    };
}

property_system_method!(system_description, PSGetPropertyDescription, key: *const u8, iid: *const u8, out: *mut usize);
property_system_method!(system_description_by_name, PSGetPropertyDescriptionByName, name: *const u16, iid: *const u8, out: *mut usize);
property_system_method!(system_list, PSGetPropertyDescriptionListFromString, text: *const u16, iid: *const u8, out: *mut usize);
property_system_method!(system_enumerate, PSEnumeratePropertyDescriptions, filter: u32, iid: *const u8, out: *mut usize);
property_system_method!(system_format, PSFormatForDisplay, key: *const u8, value: *const u8, flags: u32, out: *mut u16, capacity: u32);
property_system_method!(system_format_alloc, PSFormatForDisplayAlloc, key: *const u8, value: *const u8, flags: u32, out: *mut usize);

unsafe fn schema_path(path: *const u16) -> Result<PathBuf, i32> {
    let path = unsafe { mead_rt::wide_to_string(path) }.ok_or(INVALID)?;
    crate::storage::host_path(&crate::kernel32::expand_env_vars(&path)).map_err(|_| INVALID)
}

fn parse_schema(source: &str) -> Result<Vec<Entry>, i32> {
    const NAMESPACE: &str = "http://schemas.microsoft.com/windows/2006/propertydescription";
    let document = roxmltree::Document::parse(source).map_err(|_| INVALID)?;
    let root = document.root_element();
    if !root.has_tag_name((NAMESPACE, "schema")) {
        return Err(INVALID);
    }
    let list = root.children().find(|node| node.has_tag_name((NAMESPACE, "propertyDescriptionList")))
        .ok_or(INVALID)?;
    let entries: Vec<_> = list.children().filter(roxmltree::Node::is_element).map(|node| {
        if !node.has_tag_name((NAMESPACE, "propertyDescription")) {
            return Err(INVALID);
        }
        let name = node.attribute("name").filter(|name| !name.is_empty() && name.chars().count() <= 64)
            .ok_or(INVALID)?;
        let format = node.attribute("formatID").ok_or(INVALID)?;
        let mut format = super::super::parse_guid_from_wide(&format.encode_utf16().collect::<Vec<_>>())
            .ok_or(INVALID)?;
        format[..4].reverse();
        format[4..6].reverse();
        format[6..8].reverse();
        let id = node.attribute("propID").and_then(|id| id.parse().ok()).filter(|&id| id >= 2)
            .ok_or(INVALID)?;
        let type_info = node.children().find(|node| node.has_tag_name((NAMESPACE, "typeInfo")));
        let kind = match type_info.and_then(|node| node.attribute("type")).unwrap_or("Any")
        {
            "Any" => 0,
            "String" => 31,
            "Boolean" => 11,
            "Int32" => 3,
            "UInt32" => 19,
            "Int64" => 20,
            "UInt64" => 21,
            "Double" => 5,
            "DateTime" => 64,
            "Buffer" => 0x1011,
            "Blob" => 65,
            "Guid" => 72,
            _ => return Err(INVALID),
        };
        let label_info = node.children().rfind(|node| node.has_tag_name((NAMESPACE, "labelInfo")));
        let label = label_info.and_then(|node| node.attribute("label")).unwrap_or(name);
        let display_info = node.children().find(|node| node.has_tag_name((NAMESPACE, "displayInfo")));
        let mut display = DisplayMetadata::for_type(kind);
        if let Some(info) = label_info {
            display.invitation = info.attribute("invitationText").unwrap_or("").into();
            display.hide_label = matches!(info.attribute("hideLabel"), Some("true" | "1"));
        }
        if let Some(info) = display_info {
            if let Some(width) = info.attribute("defaultColumnWidth") {
                display.column_width = width.parse().map_err(|_| INVALID)?;
            }
            if let Some(kind) = info.attribute("displayType") {
                display.display_type = match kind {
                    "String" => 0,
                    "Number" => 1,
                    "Boolean" => 2,
                    "DateTime" | "Date" => 3,
                    "Enumerated" | "Enumeration" => 4,
                    _ => return Err(INVALID),
                };
            }
        }
        let mut flags = 0;
        if let Some(info) = type_info {
            for (attribute, flag) in [
                ("multipleValues", 1), ("isInnate", 2), ("isGroup", 4),
                ("canGroupBy", 8), ("canStackBy", 0x10), ("isTreeProperty", 0x20),
                ("includeInFullTextQuery", FULL_TEXT_PROPERTY),
                ("isViewable", VIEWABLE_PROPERTY), ("isQueryable", QUERYABLE_PROPERTY),
            ] {
                match info.attribute(attribute) {
                    Some("true" | "1") => flags |= flag,
                    Some("false" | "0") | None => {}
                    _ => return Err(INVALID),
                }
            }
        }
        let kind = if flags & 1 != 0 && kind != 0 { kind | 0x1000 } else { kind };
        Ok((Key { format, id }, Arc::from(name), kind, Arc::from(label), flags, display))
    }).collect::<Result<_, _>>()?;
    if entries.is_empty() {
        return Err(INVALID);
    }
    Ok(entries)
}

pub unsafe extern "win64" fn PSRegisterPropertySchema(path: *const u16) -> i32 {
    let path = match unsafe { schema_path(path) } {
        Ok(path) => path,
        Err(status) => return status,
    };
    let path = match path.canonicalize() {
        Ok(path) => path,
        Err(_) => return 0x8007_0002u32 as i32,
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => return INVALID,
    };
    let source = match bytes.as_slice() {
        [0xff, 0xfe, rest @ ..] | [0xfe, 0xff, rest @ ..] if rest.len() % 2 == 0 => {
            let little_endian = bytes[0] == 0xff;
            let units: Vec<_> = rest.chunks_exact(2).map(|pair| {
                let pair = [pair[0], pair[1]];
                if little_endian { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) }
            }).collect();
            String::from_utf16(&units).map_err(|_| INVALID)
        }
        _ => String::from_utf8(bytes).map_err(|_| INVALID),
    };
    let Ok(source) = source else {
        return INVALID;
    };
    let entries = match parse_schema(source.trim_start_matches('\u{feff}')) {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    let name = schema_value_name(&path);
    crate::advapi32::registry_binary_values(SCHEMA_REGISTRY_KEY, true, |schemas| {
        let mut occupied: Vec<_> = builtin_entries().chain(schemas.iter()
            .filter(|(other, _)| **other != name)
            .filter_map(|(_, bytes)| decode_entries(bytes)).flatten()).collect();
        let mut accepted = Vec::new();
        let mut status = 0;
        for entry in entries {
            if occupied.iter().any(|other| other.0 == entry.0 || other.1.eq_ignore_ascii_case(&entry.1)) {
                status = 0x0004_01a0; // INPLACE_S_TRUNCATED
            } else {
                occupied.push(entry.clone());
                accepted.push(entry);
            }
        }
        schemas.insert(name, encode_entries(&accepted));
        Ok(status)
    }).unwrap_or_else(registry_hresult)
}

pub unsafe extern "win64" fn PSUnregisterPropertySchema(path: *const u16) -> i32 {
    let path = match unsafe { schema_path(path) } {
        Ok(path) => path,
        Err(status) => return status,
    };
    let path = path.canonicalize().unwrap_or(path);
    let name = schema_value_name(&path);
    crate::advapi32::registry_binary_values(SCHEMA_REGISTRY_KEY, true, |schemas| {
        schemas.remove(&name).map(|_| 0).ok_or(1168) // ERROR_NOT_FOUND
    }).unwrap_or_else(|error| if error == 1168 { ELEMENT_NOT_FOUND } else { registry_hresult(error) })
}

pub extern "win64" fn PSRefreshPropertySchema() -> i32 {
    // The Windows export is callable and performs no refresh.
    0
}

extern "win64" fn system_refresh(_: &Object<()>) -> i32 {
    PSRefreshPropertySchema()
}

property_system_method!(system_register, PSRegisterPropertySchema, path: *const u16);
property_system_method!(system_unregister, PSUnregisterPropertySchema, path: *const u16);

static SYSTEM_TABLE: Table<12> = Table([
    query::<()> as _,
    add_ref::<()> as _,
    release::<()> as _,
    system_description as _,
    system_description_by_name as _,
    system_list as _,
    system_enumerate as _,
    system_format as _,
    system_format_alloc as _,
    system_register as _,
    system_unregister as _,
    system_refresh as _,
]);

#[cfg(test)]
#[test]
fn property_schema_registration_updates_lookups() {
    const CHILD: &str = "MEAD_TEST_PROPERTY_SCHEMA_CHILD";
    let run_child = |mode: &str, directory: &std::path::Path| {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ole::property_store::descriptions::property_schema_registration_updates_lookups"])
            .env(CHILD, mode)
            .env("MEAD_CONFIG_DIR", directory)
            .status().unwrap();
        assert!(status.success());
    };
    let mode = std::env::var(CHILD).unwrap_or_default();
    if mode.is_empty() {
        let directory = std::env::temp_dir().join(format!("mead-schema-reg-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        run_child("register", &directory);
        std::fs::remove_dir_all(directory).unwrap();
        return;
    }

    let directory = PathBuf::from(std::env::var_os("MEAD_CONFIG_DIR").unwrap());
    let name: Vec<_> = "Mead.Test.Count".encode_utf16().chain([0]).collect();
    let expected = Key::new(0x67452301efcdab905678123412345678, 2);
    if mode != "register" {
        let mut key = Key::new(0, 0);
        let status = unsafe { super::PSGetPropertyKeyFromName(name.as_ptr(), ptr::from_mut(&mut key).cast()) };
        if mode == "present" {
            assert_eq!(status, 0);
            assert!(key == expected);
        } else {
            assert_eq!(status, ELEMENT_NOT_FOUND);
        }
        return;
    }

    let path = directory.join("test.propdesc");
    std::fs::write(&path, r#"
        <schema xmlns="http://schemas.microsoft.com/windows/2006/propertydescription">
          <propertyDescriptionList>
            <propertyDescription name="Mead.Test.Count" formatID="{12345678-1234-5678-90AB-CDEF01234567}" propID="2">
              <typeInfo type="UInt32" isViewable="true" isQueryable="1"/>
              <labelInfo label="Test count" invitationText="Enter a count" hideLabel="true"/>
              <displayInfo defaultColumnWidth="32" displayType="String"/>
            </propertyDescription>
          </propertyDescriptionList>
        </schema>
    "#).unwrap();
    let wide_path: Vec<_> = path.to_str().unwrap().encode_utf16().chain([0]).collect();
    unsafe {
        assert_eq!(PSRegisterPropertySchema(wide_path.as_ptr()), 0);
        #[cfg(target_os = "linux")]
        run_child("present", &directory);
        let mut key = Key::new(0, 0);
        assert_eq!(super::PSGetPropertyKeyFromName(name.as_ptr(), ptr::from_mut(&mut key).cast()), 0);
        assert!(key == expected);
        let mut result = 0;
        assert_eq!(PSGetPropertyDescription(ptr::from_ref(&key).cast(), DESCRIPTION.to_le_bytes().as_ptr(), &mut result), 0);
        let object = result as *mut Object<Entry>;
        let mut kind = 0;
        assert_eq!(property_type(&*object, &mut kind), 0);
        assert_eq!(kind, 19);
        let mut flags = 0;
        assert_eq!(type_flags(&*object, u32::MAX, &mut flags), 0);
        assert_eq!(flags, VIEWABLE_PROPERTY | QUERYABLE_PROPERTY);
        let mut invitation = 0;
        assert_eq!(edit_invitation(&*object, &mut invitation), 0);
        assert_eq!(mead_rt::wide_to_string(invitation as *const u16).as_deref(), Some("Enter a count"));
        crate::ole::CoTaskMemFree(invitation as *mut u8);
        assert_eq!(default_column_width(&*object, &mut flags), 0);
        assert_eq!(flags, 32);
        assert_eq!(display_type(&*object, &mut flags), 0);
        assert_eq!(flags, 0);
        assert_eq!(view_flags(&*object, &mut flags), 0);
        assert_eq!(flags, 0x200);
        for (filter, expected) in [(3, 1), (4, 1), (5, 0)] {
            let mut list = 0;
            assert_eq!(PSEnumeratePropertyDescriptions(filter, LIST.to_le_bytes().as_ptr(), &mut list), 0);
            let list = list as *mut Object<Vec<Entry>>;
            assert_eq!((*list).value.len(), expected);
            assert_eq!(release(list), 0);
        }

        assert_eq!(PSUnregisterPropertySchema(wide_path.as_ptr()), 0);
        #[cfg(target_os = "linux")]
        run_child("absent", &directory);
        assert_eq!(super::PSGetPropertyKeyFromName(name.as_ptr(), ptr::from_mut(&mut key).cast()), ELEMENT_NOT_FOUND);
        assert_eq!(&*(*object).value.3, "Test count");
        assert_eq!(release(object), 0);
    }
    std::fs::remove_file(path).unwrap();
}

#[cfg(test)]
#[test]
fn property_system_com_object_enumerates_the_builtin_schema() {
    let iid = PROPERTY_SYSTEM.to_le_bytes();
    let mut system = usize::MAX;
    assert_eq!(unsafe { PSGetPropertySystem(iid.as_ptr(), &mut system) }, 0x8004_01f0u32 as i32);
    assert_eq!(system, 0);
    assert_eq!(crate::ole::CoInitializeEx(ptr::null_mut(), 2), 0);
    assert_eq!(unsafe { PSGetPropertySystem(iid.as_ptr(), &mut system) }, 0);
    unsafe {
        let object = &*(system as *const Object<()>);
        let enumerate: unsafe extern "win64" fn(&Object<()>, u32, *const u8, *mut usize) -> i32 =
            std::mem::transmute((*object.table.cast::<[*const (); 12]>())[6]);
        let mut list = 0;
        assert_eq!(enumerate(object, 1, LIST.to_le_bytes().as_ptr(), &mut list), 0);
        assert_eq!((*(list as *const Object<Vec<Entry>>)).value.len(), CANONICAL_NAMES.len());
        assert_eq!(release(list as *mut Object<Vec<Entry>>), 0);
        assert_eq!(release(system as *mut Object<()>), 0);
        let class = [0x85, 0x7f, 0x96, 0xb8, 0xae, 0x58, 0x46, 0x4f,
                     0x9f, 0xb2, 0x5d, 0x79, 0x04, 0x79, 0x8f, 0x4b];
        assert_eq!(crate::ole::CoCreateInstance(
            class.as_ptr(), ptr::null(), 1, iid.as_ptr(), (&mut system as *mut usize).cast(),
        ), 0);
        assert_eq!(release(system as *mut Object<()>), 0);

        let mut factory = 0usize;
        let factory_iid = 0x46000000000000c00000000000000001u128.to_le_bytes();
        assert_eq!(crate::ole::CoGetClassObject(
            class.as_ptr(), 1, ptr::null(), factory_iid.as_ptr(), &mut factory,
        ), 0);
        let table = (factory as *const *const usize).read();
        let create: unsafe extern "win64" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
            std::mem::transmute(table.add(3).read());
        let release_factory: unsafe extern "win64" fn(usize) -> u32 =
            std::mem::transmute(table.add(2).read());
        assert_eq!(create(factory, ptr::null(), iid.as_ptr(), &mut system), 0);
        assert_eq!(release(system as *mut Object<()>), 0);
        release_factory(factory);
    }
    crate::ole::CoUninitialize();
}

static LIST_TABLE: Table<5> = Table([
    query::<Vec<Entry>> as _,
    add_ref::<Vec<Entry>> as _,
    release::<Vec<Entry>> as _,
    count as _,
    at as _,
]);

static ENUM_TYPE_TABLE: Table<7> = Table([
    query::<()> as _,
    add_ref::<()> as _,
    release::<()> as _,
    enum_type_count as _,
    enum_type_at as _,
    enum_type_at as _,
    enum_type_find as _,
]);

static DESCRIPTION_TABLE: Table<24> = {
    let mut slots = [ptr::null(); 24];
    slots[0] = query::<Entry> as _;
    slots[1] = add_ref::<Entry> as _;
    slots[2] = release::<Entry> as _;
    slots[3] = key as _;
    slots[4] = canonical_name as _;
    slots[5] = property_type as _;
    slots[6] = display_name as _;
    slots[7] = edit_invitation as _;
    slots[8] = type_flags as _;
    slots[9] = view_flags as _;
    slots[10] = default_column_width as _;
    slots[11] = display_type as _;
    slots[12] = column_state as _;
    slots[13] = grouping_range as _;
    slots[14] = relative_description_type as _;
    slots[15] = relative_description as _;
    slots[16] = sort_description as _;
    slots[17] = sort_description_label as _;
    slots[18] = aggregation_type as _;
    slots[19] = condition_type as _;
    slots[20] = enum_type_list as _;
    slots[21] = coerce_to_canonical_value as _;
    slots[22] = format_for_display as _;
    slots[23] = is_canonical as _;
    Table(slots)
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_description_exposes_empty_edit_metadata() {
        unsafe {
            let mut address = 0;
            assert_eq!(publish(entry_for_key(SIZE).unwrap(), &DESCRIPTION_TABLE, DESCRIPTION,
                               ptr::from_ref(&DESCRIPTION).cast(), &mut address), 0);
            let description = address as *mut Object<Entry>;
            let invite: unsafe extern "win64" fn(&Object<Entry>, *mut usize) -> i32 =
                std::mem::transmute(DESCRIPTION_TABLE.0[7]);
            let types: unsafe extern "win64" fn(&Object<Entry>, *const u8, *mut usize) -> i32 =
                std::mem::transmute(DESCRIPTION_TABLE.0[20]);
            assert_eq!(invite(&*description, &mut address), 0);
            assert_eq!((address as *const u16).read_unaligned(), 0);
            crate::ole::CoTaskMemFree(address as *mut u8);
            assert_eq!(types(&*description, ptr::from_ref(&ENUM_TYPE_LIST).cast(), &mut address), 0);
            let list = address as *mut Object<()>;
            let mut count = u32::MAX;
            assert_eq!(enum_type_count(&*list, &mut count), 0);
            assert_eq!(count, 0);
            assert_eq!(enum_type_at(&*list, 0, ptr::from_ref(&UNKNOWN).cast(), &mut address), INVALID);
            assert_eq!(address, 0);
            assert_eq!(release(list), 0);
            assert_eq!(release(description), 0);
        }
    }

    #[test]
    fn property_byte_vector_extraction_accepts_safearray() {
        use crate::ole::{PropVariantClear, PropVariantToBuffer, automation_array::*};
        let array = SafeArrayCreateVector(17, -2, 3);
        assert!(!array.is_null());
        let mut variant = [0u8; 24];
        variant[..2].copy_from_slice(&0x2011u16.to_le_bytes());
        variant[8..16].copy_from_slice(&(array as usize).to_le_bytes());
        unsafe {
            let mut data = ptr::null_mut();
            assert_eq!(SafeArrayAccessData(array, &mut data), 0);
            data.cast::<[u8; 3]>().write_unaligned([7, 8, 9]);
            assert_eq!(PropVariantClear(variant.as_mut_ptr()), 0x8002_000du32 as i32);
            assert_eq!(&variant[..2], &0x2011u16.to_le_bytes());
            assert_eq!(SafeArrayUnaccessData(array), 0);
            let mut actual = [0; 4];
            assert_eq!(PropVariantToBuffer(variant.as_ptr(), actual.as_mut_ptr(), 4), 0x8000_4005u32 as i32);
            assert_eq!(actual, [0; 4]);
            assert_eq!(PropVariantToBuffer(variant.as_ptr(), actual.as_mut_ptr(), 3), 0);
            assert_eq!(actual, [7, 8, 9, 0]);
            let mut copy = [0u8; 24];
            assert_eq!(super::super::PropVariantCopy(copy.as_mut_ptr(), variant.as_ptr()), 0);
            assert_eq!(PropVariantClear(variant.as_mut_ptr()), 0);
            assert_eq!(variant, [0; 24]);
            actual.fill(0);
            assert_eq!(PropVariantToBuffer(copy.as_ptr(), actual.as_mut_ptr(), 3), 0);
            assert_eq!(actual, [7, 8, 9, 0]);
            assert_eq!(PropVariantClear(copy.as_mut_ptr()), 0);
        }
    }

    #[test]
    fn property_byte_vector_owns_buffer_after_source_clear() {
        use crate::ole::{InitPropVariantFromGUIDAsBuffer, PropVariantClear, PropVariantToGUID};
        use super::super::PropVariantCopy;
        let guid = [0x37; 16];
        let (mut source, mut copy) = ([0u8; 24], [0u8; 24]);
        unsafe {
            assert_eq!(InitPropVariantFromGUIDAsBuffer(guid.as_ptr(), source.as_mut_ptr()), 0);
            assert_eq!(PropVariantCopy(copy.as_mut_ptr(), source.as_ptr()), 0);
            assert_eq!(PropVariantClear(source.as_mut_ptr()), 0);
            assert_eq!(copy.as_ptr().cast::<u16>().read_unaligned(), 0x1011);
            assert_eq!(copy.as_ptr().add(8).cast::<u32>().read_unaligned(), 16);
            let data = copy.as_ptr().add(16).cast::<*const [u8; 16]>().read_unaligned();
            assert_eq!(data.read_unaligned(), guid);
            let mut extracted = [0; 16];
            assert_eq!(PropVariantToGUID(copy.as_ptr(), &mut extracted), 0);
            assert_eq!(extracted, guid);
            assert_eq!(PropVariantClear(copy.as_mut_ptr()), 0);
        }
    }

    #[test]
    fn guid_extraction_accepts_only_a_full_guid_from_byte_arrays() {
        use crate::ole::{PropVariantToGUID, VariantToGUID, automation_array::*};
        let guid = [0xcd; 16];
        for count in [15, 16, 17] {
            let array = SafeArrayCreateVector(17, 1, count);
            assert!(!array.is_null());
            let mut variant = [0u8; 24];
            variant[..2].copy_from_slice(&0x2011u16.to_le_bytes());
            variant[8..16].copy_from_slice(&(array as usize).to_le_bytes());
            unsafe {
                let mut data = ptr::null_mut();
                assert_eq!(SafeArrayAccessData(array, &mut data), 0);
                data.write_bytes(0xcd, count as usize);
                assert_eq!(SafeArrayUnaccessData(array), 0);
                for extract in [PropVariantToGUID, VariantToGUID] {
                    let mut output = [0; 16];
                    let result = extract(variant.as_ptr(), &mut output);
                    if count == 16 {
                        assert_eq!(result, 0);
                        assert_eq!(output, guid);
                    } else {
                        assert_eq!(result, INVALID);
                        assert_eq!(output, [0; 16]);
                    }
                }
                assert_eq!(SafeArrayDestroy(array), 0);
            }
        }
    }

    #[test]
    fn clsid_property_variant_owns_an_independent_copy() {
        use crate::ole::{InitPropVariantFromCLSID, PropVariantClear, PropVariantToGUID};
        use super::super::PropVariantCopy;
        let guid = [0xab; 16];
        let (mut source, mut copy) = ([0u8; 24], [0u8; 24]);
        let mut result = [0; 16];
        unsafe {
            assert_eq!(InitPropVariantFromCLSID(&guid, source.as_mut_ptr()), 0);
            assert_eq!(PropVariantCopy(copy.as_mut_ptr(), source.as_ptr()), 0);
            assert_ne!(&source[8..16], &copy[8..16]);
            assert_eq!(PropVariantClear(source.as_mut_ptr()), 0);
            assert_eq!(PropVariantToGUID(copy.as_ptr(), &mut result), 0);
            assert_eq!(result, guid);
            assert_eq!(PropVariantClear(copy.as_mut_ptr()), 0);
        }
        assert_eq!((source, copy), ([0; 24], [0; 24]));
        for (export, kind) in [
            ("InitPropVariantFromGUIDAsString", 31u16),
            ("InitVariantFromGUIDAsString", 8u16),
        ] {
            type Initialize = unsafe extern "win64" fn(*const u8, *mut u8) -> i32;
            let initialize: Initialize = unsafe {
                std::mem::transmute(crate::resolve_function(export).unwrap())
            };
            unsafe {
                assert_eq!(initialize(guid.as_ptr(), source.as_mut_ptr()), 0);
                assert_eq!(&source[..2], &kind.to_le_bytes());
                assert_eq!(PropVariantCopy(copy.as_mut_ptr(), source.as_ptr()), 0);
                assert_eq!(PropVariantClear(source.as_mut_ptr()), 0);
                assert_eq!(PropVariantToGUID(copy.as_ptr(), &mut result), 0);
                assert_eq!(result, guid);
                assert_eq!(PropVariantClear(copy.as_mut_ptr()), 0);
            }
        }
    }

    #[test]
    fn propvariant_boolean_conversion_clears_failure_and_preserves_false() {
        use crate::ole::{PropVariantToBoolean, PropVariantToBooleanWithDefault};
        let mut value = [0u8; 24];
        let mut out = 42;
        unsafe {
            assert_eq!(PropVariantToBoolean(value.as_ptr(), &mut out), 0);
            assert_eq!(out, 0);
            assert_eq!(PropVariantToBooleanWithDefault(value.as_ptr(), 1), 1);
            value[..2].copy_from_slice(&30u16.to_le_bytes());
            let text = c"#TRUE#";
            value[8..16].copy_from_slice(&(text.as_ptr() as usize).to_le_bytes());
            assert_eq!(PropVariantToBoolean(value.as_ptr(), &mut out), 0);
            assert_eq!(out, 1);
            let text = c"unknown";
            value[8..16].copy_from_slice(&(text.as_ptr() as usize).to_le_bytes());
            assert_eq!(PropVariantToBoolean(value.as_ptr(), &mut out), TYPE_MISMATCH);
            assert_eq!(out, 0);
            value[..2].copy_from_slice(&11u16.to_le_bytes());
            value[8..10].fill(0);
            assert_eq!(PropVariantToBooleanWithDefault(value.as_ptr(), 1), 0);
        }
    }

    #[test]
    fn propvariant_integer_defaults_preserve_zero_and_full_width_values() {
        type Convert = unsafe extern "win64" fn(*const u8, u64) -> u64;
        let convert: Convert = unsafe {
            std::mem::transmute(crate::resolve_function("PropVariantToUInt64WithDefault").unwrap())
        };
        let mut value = [0u8; 24];
        let fallback = 0x1234_5678_9abc_def0;
        unsafe {
            assert_eq!(convert(value.as_ptr(), fallback), fallback);
            value[..2].copy_from_slice(&21u16.to_le_bytes());
            assert_eq!(convert(value.as_ptr(), fallback), 0);
            value[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            assert_eq!(convert(value.as_ptr(), fallback), u64::MAX);
            assert_eq!(crate::ole::PropVariantToInt16WithDefault(value.as_ptr(), -123), -123);
        }
    }

    #[test]
    fn scalar_propvariant_integer_exports_check_signedness_and_overflow() {
        use crate::ole::{PropVariantToInt16, PropVariantToInt64, PropVariantToUInt16, PropVariantToUInt64};
        let mut value = [0u8; 24];
        let (mut small, mut signed, mut unsigned) = (0, 0, 0);
        unsafe {
            assert_eq!(PropVariantToInt16(value.as_ptr(), &mut small), 0);
            assert_eq!(small, 0);
            value[..2].copy_from_slice(&21u16.to_le_bytes());
            value[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            assert_eq!(PropVariantToUInt64(value.as_ptr(), &mut unsigned), 0);
            assert_eq!(unsigned, u64::MAX);
            assert_eq!(PropVariantToInt64(value.as_ptr(), &mut signed), 0x8007_0216u32 as i32);
            value[..2].copy_from_slice(&3u16.to_le_bytes());
            value[8..12].copy_from_slice(&(-17i32).to_le_bytes());
            assert_eq!(PropVariantToInt16(value.as_ptr(), &mut small), 0);
            assert_eq!(small, -17);
            let mut short_unsigned = 17;
            assert_eq!(PropVariantToUInt16(value.as_ptr(), &mut short_unsigned), 0x8007_0216u32 as i32);
            assert_eq!(short_unsigned, 0);
        }
    }

    #[test]
    fn automation_date_converts_to_filetime_and_canonical_timestamp() {
        const DAY: u64 = 864_000_000_000;
        let mut value = [0u8; 24];
        value[..2].copy_from_slice(&7u16.to_le_bytes());
        value[8..16].copy_from_slice(&(-1.25f64).to_le_bytes());
        let mut actual = 0;
        let expected = 109_204 * DAY + DAY / 4;
        type Convert = unsafe extern "win64" fn(*const u8, u32, *mut u64) -> i32;
        let convert: Convert = unsafe {
            std::mem::transmute(crate::resolve_function("PropVariantToFileTime").unwrap())
        };
        unsafe {
            assert_eq!(convert(value.as_ptr(), 0, &mut actual), 0);
            assert_eq!(actual, expected);
            let mut guest = [0xa5; 24];
            assert_eq!(crate::ole::init_filetime_variant(&expected, guest.as_mut_ptr(), true, false), 0);
            assert_eq!(u16::from_le_bytes(guest[..2].try_into().unwrap()), 7);
            assert_eq!(f64::from_le_bytes(guest[8..16].try_into().unwrap()), -1.25);
            assert_eq!(&guest[16..], &[0xa5; 8]);
            assert_eq!(crate::ole::InitPropVariantFromFileTime(&expected, guest.as_mut_ptr()), 0);
            assert_eq!(u16::from_le_bytes(guest[..2].try_into().unwrap()), 64);
            assert_eq!(convert(guest.as_ptr(), 0, &mut actual), 0);
            assert_eq!(actual, expected);
            let mut object = 0;
            let iid = DESCRIPTION.to_le_bytes();
            assert_eq!(PSGetPropertyDescription(
                ptr::from_ref(&MODIFIED).cast(), iid.as_ptr(), &mut object,
            ), 0);
            let description = &*(object as *const Object<Entry>);
            assert_eq!(coerce_to_canonical_value(description, value.as_mut_ptr()), 0);
            assert_eq!(u16::from_le_bytes(value[..2].try_into().unwrap()), 64);
            assert_eq!(u64::from_le_bytes(value[8..16].try_into().unwrap()), expected);
            assert_eq!(release(object as *mut Object<Entry>), 0);
        }
    }

    #[test]
    fn property_coercion_normalizes_text_and_converts_numeric_types() {
        let iid = DESCRIPTION.to_le_bytes();
        unsafe {
            for (key, expected_type) in [(FILE_NAME, 31u16), (SIZE, 21u16)] {
                let mut object = 0;
                assert_eq!(PSGetPropertyDescription(ptr::from_ref(&key).cast(), iid.as_ptr(), &mut object), 0);
                let description = &*(object as *const Object<Entry>);
                let mut value = [0u8; 24];
                value[..2].copy_from_slice(&31u16.to_le_bytes());
                let input = allocate_text(" 42 ").unwrap();
                value[8..16].copy_from_slice(&input.to_le_bytes());
                assert_eq!(is_canonical(description, value.as_ptr().cast()), 1);
                let status = if key == SIZE {
                    PSCoerceToCanonicalValue(ptr::from_ref(&key).cast(), value.as_mut_ptr())
                } else {
                    coerce_to_canonical_value(description, value.as_mut_ptr())
                };
                assert_eq!(status, 0);
                assert_eq!(u16::from_le_bytes(value[..2].try_into().unwrap()), expected_type);
                assert_eq!(is_canonical(description, value.as_ptr().cast()), 0);
                let data = u64::from_le_bytes(value[8..16].try_into().unwrap());
                if key == SIZE {
                    assert_eq!(data, 42);
                } else {
                    assert_eq!(mead_rt::wide_to_string(data as *const u16).as_deref(), Some("42"));
                }
                super::super::super::PropVariantClear(value.as_mut_ptr());
                assert_eq!(release(object as *mut Object<Entry>), 0);
            }
        }
    }

    #[test]
    fn relative_file_size_descriptions_compare_both_values() {
        type Describe = unsafe extern "win64" fn(
            usize, *const u8, *const u8, *mut usize, *mut usize,
        ) -> i32;
        let mut object = 0;
        let iid = DESCRIPTION.to_le_bytes();
        let variant = |bytes: u64| {
            let mut value = [0; 24];
            value[..2].copy_from_slice(&21u16.to_le_bytes());
            value[8..16].copy_from_slice(&bytes.to_le_bytes());
            value
        };
        unsafe {
            assert_eq!(PSGetPropertyDescription(ptr::from_ref(&SIZE).cast(), iid.as_ptr(), &mut object), 0);
            let table = (*(object as *const Object<Entry>)).table.cast::<*const ()>();
            let describe: Describe = std::mem::transmute(table.add(15).read());
            let first = variant(1536);
            let second = variant(2048);
            let (mut a, mut b) = (0, 0);
            assert_eq!(describe(object, first.as_ptr(), second.as_ptr(), &mut a, &mut b), 0);
            assert_eq!(mead_rt::wide_to_string(a as *const u16).as_deref(), Some("Smaller: 1.5 KB"));
            assert_eq!(mead_rt::wide_to_string(b as *const u16).as_deref(), Some("Larger: 2.0 KB"));
            super::super::super::CoTaskMemFree(a as *mut u8);
            super::super::super::CoTaskMemFree(b as *mut u8);
            assert_eq!(describe(object, first.as_ptr(), ptr::null(), &mut a, &mut b), INVALID);
            assert_eq!((a, b), (0, 0));
            assert_eq!(release(object as *mut Object<Entry>), 0);
        }
    }

    #[test]
    fn property_descriptions_expose_sorting_and_grouping() {
        unsafe {
            type Number = unsafe extern "win64" fn(usize, *mut u32) -> i32;
            type Text = unsafe extern "win64" fn(usize, i32, *mut usize) -> i32;
            let iid = DESCRIPTION.to_le_bytes();
            for (key, range, sort, descending) in [
                (FILE_NAME, 1, 1, "Z on top"),
                (SIZE, 2, 3, "Largest on top"),
                (MODIFIED, 4, 4, "Newest on top"),
                (ATTRIBUTES, 0, 0, "Sort going down"),
            ] {
                let mut object = 0;
                assert_eq!(PSGetPropertyDescription(ptr::from_ref(&key).cast(), iid.as_ptr(), &mut object), 0);
                let table = (*(object as *const Object<Entry>)).table.cast::<*const ()>();
                let group: Number = std::mem::transmute(table.add(13).read());
                let describe: Number = std::mem::transmute(table.add(16).read());
                let label: Text = std::mem::transmute(table.add(17).read());
                let mut value = u32::MAX;
                assert_eq!(group(object, &mut value), 0);
                assert_eq!(value, range);
                assert_eq!(describe(object, &mut value), 0);
                assert_eq!(value, sort);
                let mut text = 0;
                assert_eq!(label(object, 1, &mut text), 0);
                assert_eq!(mead_rt::wide_to_string(text as *const u16).as_deref(), Some(descending));
                super::super::super::CoTaskMemFree(text as *mut u8);
                assert_eq!(release(object as *mut Object<Entry>), 0);
            }
        }
    }

    #[test]
    fn property_descriptions_expose_column_metadata() {
        let iid = DESCRIPTION.to_le_bytes();
        for (key, name) in CANONICAL_NAMES.iter().copied() {
            let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let mut object = 0;
            unsafe {
                assert_eq!(PSGetPropertyDescriptionByName(name.as_ptr(), iid.as_ptr(), &mut object), 0);
                let object = object as *mut Object<Entry>;
                let table = (*object).table.cast::<*const ()>();
                for (slot, expected) in [
                    (9, 0),
                    (10, 20),
                    (12, match key {
                        SIZE | ATTRIBUTES => 2,
                        MODIFIED | CREATED | ACCESSED => 3,
                        _ => 1,
                    }),
                ] {
                    let method: unsafe extern "win64" fn(*mut Object<Entry>, *mut u32) -> i32 =
                        std::mem::transmute(table.add(slot).read());
                    let mut result = u32::MAX;
                    assert_eq!(method(object, &mut result), 0);
                    assert_eq!(result, expected);
                    assert_eq!(method(object, ptr::null_mut()), POINTER);
                }
                assert_eq!(release(object), 0);
            }
        }
    }

    #[test]
    fn description_lookup_resolves_legacy_and_canonical_names() {
        let iid = DESCRIPTION.to_le_bytes();
        for name in ["System.Size", "Size", "system.size"] {
            let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let mut object = usize::MAX;
            let status = unsafe {
                PSGetPropertyDescriptionByName(units.as_ptr(), iid.as_ptr(), &mut object)
            };
            if name == "system.size" {
                assert_eq!((status, object), (ELEMENT_NOT_FOUND, 0));
                continue;
            }
            assert_eq!(status, 0);
            let object = object as *mut Object<Entry>;
            unsafe {
                assert!((*object).value.0 == SIZE);
                assert_eq!(&*(*object).value.1, "System.Size");
                assert_eq!(release(object), 0);
            }
        }
    }

    #[test]
    fn formats_file_size_and_timestamp() {
        let mut variant = [0u8; 24];
        let mut output = 0;
        for (key, kind, data, flags, expected) in [
            (SIZE, 21u16, 1536u64, 1, "Size: 1.5 KB"),
            (MODIFIED, 64, 116_444_736_000_000_000, 0x40, "1970-01-01"),
        ] {
            variant[..2].copy_from_slice(&kind.to_le_bytes());
            variant[8..16].copy_from_slice(&data.to_le_bytes());
            unsafe {
                assert_eq!(
                    PSFormatForDisplayAlloc(
                        ptr::from_ref(&key).cast(),
                        variant.as_ptr(),
                        flags,
                        &mut output
                    ),
                    0
                );
                assert_eq!(
                    mead_rt::wide_to_string(output as *const u16).as_deref(),
                    Some(expected)
                );
                super::super::super::CoTaskMemFree(output as *mut u8);
            }
        }
    }

    #[test]
    fn description_list_returns_ordered_independent_com_descriptions() {
        let input: Vec<u16> = "prop:System.Size;System.FileName"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut list = 0;
        unsafe {
            assert_eq!(
                PSGetPropertyDescriptionListFromString(
                    input.as_ptr(),
                    LIST.to_le_bytes().as_ptr(),
                    &mut list
                ),
                0
            );
            let list = list as *mut Object<Vec<Entry>>;
            let table = &*((*list).table as *const Table<5>);
            type Get =
                unsafe extern "win64" fn(&Object<Vec<Entry>>, u32, *const u8, *mut usize) -> i32;
            let get: Get = std::mem::transmute(table.0[4]);
            let mut length = 0;
            assert_eq!(count(&*list, &mut length), 0);
            assert_eq!(length, 2);
            let mut first = 0;
            let mut second = 0;
            let iid = DESCRIPTION.to_le_bytes();
            assert_eq!(get(&*list, 0, iid.as_ptr(), &mut first), 0);
            assert_eq!(get(&*list, 1, iid.as_ptr(), &mut second), 0);
            assert_eq!(release(list), 0);
            for (address, expected, name, kind) in [
                (first, SIZE, "System.Size", 21),
                (second, FILE_NAME, "System.FileName", 31),
            ] {
                let description = address as *mut Object<Entry>;
                let mut canonical = 0;
                let mut value_type = 0;
                let mut property_key = Key::new(0, 0);
                assert_eq!(key(&*description, &mut property_key), 0);
                assert!(property_key == expected);
                assert_eq!(canonical_name(&*description, &mut canonical), 0);
                assert_eq!(
                    mead_rt::wide_to_string(canonical as *const u16).as_deref(),
                    Some(name)
                );
                super::super::super::CoTaskMemFree(canonical as *mut u8);
                assert_eq!(property_type(&*description, &mut value_type), 0);
                assert_eq!(value_type, kind);
                assert_eq!(release(description), 0);
            }
        }
    }
}
