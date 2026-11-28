//! Read-only Shell properties for filesystem items.

mod descriptions;
pub(super) use descriptions::PROPERTY_SYSTEM_CLASS;
pub use descriptions::{
    PSRefreshPropertySchema, PSRegisterPropertySchema, PSUnregisterPropertySchema,
    property_display_into, property_display_text, PSEnumeratePropertyDescriptions, PSGetPropertySystem, PSFormatForDisplay, PSFormatForDisplayAlloc,
    PSCoerceToCanonicalValue, PSGetPropertyDescription, PSGetPropertyDescriptionByName,
    PSGetPropertyDescriptionListFromString,
};

use std::{
    ptr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Mutex,
    },
};

const INVALID: i32 = 0x8007_0057u32 as i32;
const POINTER: i32 = 0x8000_4003u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const READ_ONLY: i32 = 0x8003_0005u32 as i32; // STG_E_ACCESSDENIED
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
pub(super) const PROPERTY_STORE: u128 = 0x99cfbd1dbacd028d44468cf2886d8eeb;
const PROPERTY_STORE_CACHE: u128 = 0x4fbfab726c747d934e909a913017056d;
const PROPERTY_BAG: u128 = 0x51b84b00aa00358111ce42cb55272a00;
const NAMED_PROPERTY_STORE: u128 = 0x22148ae9132f7785476497b071604b0f;
const CAPABILITIES: u128 = 0xcc6ad5ea096941bf4d49186ec8e2d566;
const STORAGE: u128 = 0xaceb9e8c6002f1a5101a47efb725f130;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
struct Key {
    format: [u8; 16],
    id: u32,
}

impl Key {
    const fn new(format: u128, id: u32) -> Self {
        Self {
            format: format.to_le_bytes(),
            id,
        }
    }
}

const FILE_NAME: Key = Key::new(0xb98e24d9c75987bd4806f75a41cf5ae0, 100);
const FILE_EXTENSION: Key = Key::new(0x6caaeed43ba28882405d49e6e4f10a3c, 100);
const ITEM_PATH: Key = Key::new(0xddacc9445a7f20bb4a5ab788e3e0584c, 7);
const SIZE: Key = Key::new(STORAGE, 12);
const ATTRIBUTES: Key = Key::new(STORAGE, 13);
const MODIFIED: Key = Key::new(STORAGE, 14);
const CREATED: Key = Key::new(STORAGE, 15);
const ACCESSED: Key = Key::new(STORAGE, 16);
const CANONICAL_NAMES: &[(Key, &str)] = &[
    (FILE_NAME, "System.FileName"),
    (FILE_EXTENSION, "System.FileExtension"),
    (ITEM_PATH, "System.ItemPathDisplay"),
    (SIZE, "System.Size"),
    (ATTRIBUTES, "System.FileAttributes"),
    (MODIFIED, "System.DateModified"),
    (CREATED, "System.DateCreated"),
    (ACCESSED, "System.DateAccessed"),
];
const ELEMENT_NOT_FOUND: i32 = 0x8002_802bu32 as i32;

pub unsafe extern "win64" fn PSGetPropertyKeyFromName(name: *const u16, out: *mut u8) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        return INVALID;
    };
    let Some((key, ..)) = descriptions::entry_for_name(&name) else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { out.cast::<Key>().write_unaligned(key) };
    0
}

/// Look up a canonical name from a readable 20-byte PROPERTYKEY.
pub unsafe fn canonical_property_name(key: *const u8) -> Result<std::sync::Arc<str>, i32> {
    if key.is_null() {
        return Err(INVALID);
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    descriptions::entry_for_key(key).map(|entry| entry.1).ok_or(ELEMENT_NOT_FOUND)
}

pub unsafe extern "win64" fn PSGetNameFromPropertyKey(key: *const u8, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let name = match unsafe { canonical_property_name(key) } {
        Ok(name) => name,
        Err(status) => return status,
    };
    let Some(allocation) = allocate_text(&name) else {
        return 0x8007_000eu32 as i32;
    };
    unsafe { out.write_unaligned(allocation) };
    0
}

pub unsafe extern "win64" fn PSPropertyKeyFromString(text: *const u16, out: *mut u8) -> i32 {
    if text.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_bytes(0, std::mem::size_of::<Key>()) };
    let Some(text) = (unsafe { mead_rt::wide_to_string(text) }) else {
        return INVALID;
    };
    let Some(guid) = text.get(..38).and_then(super::parse_com_guid) else {
        return INVALID;
    };
    let suffix = &text[38..];
    let Some(id) = suffix
        .strip_prefix(' ')
        .or_else(|| suffix.strip_prefix(','))
    else {
        return INVALID;
    };
    let id = id.trim_matches(' ');
    if id.is_empty() || !id.bytes().all(|digit| digit.is_ascii_digit()) {
        return INVALID;
    }
    let Ok(id) = id.parse::<u32>() else {
        return INVALID;
    };
    unsafe { out.cast::<Key>().write_unaligned(Key { format: guid, id }) };
    0
}

pub unsafe extern "win64" fn PSStringFromPropertyKey(
    key: *const u8,
    out: *mut u16,
    capacity: u32,
) -> i32 {
    const INSUFFICIENT_BUFFER: i32 = 0x8007_007au32 as i32;
    if out.is_null() {
        return POINTER;
    }
    if capacity != 0 {
        unsafe { out.write_unaligned(0) };
    }
    if key.is_null() {
        return INSUFFICIENT_BUFFER;
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    let id = key.id.to_string();
    // The GUID is 38 characters, followed by a space, decimal ID, and NUL.
    let needed = 40 + id.len();
    if (capacity as usize) < needed {
        return INSUFFICIENT_BUFFER;
    }
    unsafe {
        super::StringFromGUID2(key.format.as_ptr(), out, 39);
        out.add(38).write_unaligned(b' ' as u16);
        for (index, unit) in id.encode_utf16().chain([0]).enumerate() {
            out.add(39 + index).write_unaligned(unit);
        }
    }
    0
}

#[derive(PartialEq)]
enum Value {
    Text(String),
    U32(u32),
    U64(u64),
    FileTime(u64),
    DateRange(u64, u64),
    Guid([u8; 16]),
    Counted(u16, u32, Vec<u8>),
    Ansi(Option<Vec<u8>>),
    Multiple,
    Scalar(u16, u64),
    Decimal([u8; 16]),
    Clipboard(super::ClipboardValue),
    Wide(Vec<u16>),
    WideVector(Vec<Vec<u16>>),
    StringVector(u16, Vec<Option<Vec<u8>>>),
    Bstr(Option<Vec<u8>>),
}

#[repr(C)]
struct Store {
    table: &'static Table<12>,
    capabilities: Capabilities,
    named: NamedProperties,
    bag: PropertyBag,
    refs: AtomicU32,
    writable: bool,
    properties: Mutex<Vec<(Key, Value, u32)>>,
}

#[repr(C)]
struct Capabilities {
    table: &'static Table<4>,
}

#[repr(C)]
struct NamedProperties {
    table: &'static Table<7>,
    entries: Mutex<Vec<(String, Value)>>,
}

impl NamedProperties {
    fn new() -> Self {
        Self {
            table: &NAMED_TABLE,
            entries: Mutex::default(),
        }
    }
}

#[repr(C)]
struct PropertyBag {
    table: &'static Table<5>,
}

impl Store {
    fn interface(&self, iid: u128) -> Option<usize> {
        match iid {
            UNKNOWN | PROPERTY_STORE => Some(ptr::from_ref(self) as usize),
            PROPERTY_STORE_CACHE if self.writable => Some(ptr::from_ref(self) as usize),
            PROPERTY_BAG if self.writable => {
                Some(ptr::from_ref(self) as usize + std::mem::offset_of!(Store, bag))
            }
            NAMED_PROPERTY_STORE if self.writable => {
                Some(ptr::from_ref(self) as usize + std::mem::offset_of!(Store, named))
            }
            CAPABILITIES => {
                Some(ptr::from_ref(self) as usize + std::mem::offset_of!(Store, capabilities))
            }
            _ => None,
        }
    }
}

pub(super) unsafe fn open(path: &str, iid: *const u8, out: *mut usize) -> i32 {
    unsafe { open_array(&[path.to_owned()], 0, iid, out) }
}

pub(super) unsafe fn validate_request(
    flags: u32,
    iid: *const u8,
    out: *mut usize,
) -> Result<(), i32> {
    if out.is_null() {
        return Err(POINTER);
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return Err(INVALID);
    }
    if flags & !(0x8 | 0x20 | 0x40) != 0 {
        return Err(if flags & 2 != 0 { READ_ONLY } else { INVALID });
    }
    Ok(())
}

pub unsafe fn open_array(
    paths: &[String],
    flags: u32,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    unsafe { open_filtered(paths, flags, iid, out, |_| true) }
}

pub(super) unsafe fn open_for_keys(
    path: &String, keys: *const u8, count: u32, flags: u32, iid: *const u8, out: *mut usize,
) -> i32 {
    if count != 0 && keys.is_null() {
        if !out.is_null() {
            unsafe { out.write_unaligned(0) };
        }
        return INVALID;
    }
    unsafe {
        open_filtered(std::slice::from_ref(path), flags, iid, out, |key| {
            (0..count as usize).any(|index| keys.cast::<Key>().add(index).read_unaligned() == key)
        })
    }
}

unsafe fn open_filtered(
    paths: &[String], flags: u32, iid: *const u8, out: *mut usize, include: impl Fn(Key) -> bool,
) -> i32 {
    if let Err(status) = unsafe { validate_request(flags, iid, out) } {
        return status;
    }
    let iid = unsafe { iid.cast::<u128>().read_unaligned() };
    if !matches!(iid, UNKNOWN | PROPERTY_STORE | CAPABILITIES) {
        return NO_INTERFACE;
    }
    let mut properties = std::collections::BTreeMap::new();
    for path in paths {
        let entries = match read_properties(path) {
            Ok(entries) => entries,
            Err(_) if flags & 0x40 != 0 => continue, // GPS_BESTEFFORT
            Err(status) => return status,
        };
        for (key, value) in entries.into_iter().filter(|(key, _)| include(*key)) {
            use std::collections::btree_map::Entry;
            match properties.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert(value);
                }
                Entry::Occupied(mut entry) => {
                    let current = entry.get_mut();
                    match (&mut *current, value) {
                        (Value::U64(total), Value::U64(size)) if key == SIZE => {
                            *total = total.saturating_add(size);
                        }
                        (Value::FileTime(first), Value::FileTime(second))
                            if key == MODIFIED && *first != second =>
                        {
                            *current = Value::DateRange((*first).min(second), (*first).max(second));
                        }
                        (Value::DateRange(low, high), Value::FileTime(next)) => {
                            *low = (*low).min(next);
                            *high = (*high).max(next);
                        }
                        (old, next) if *old == next => {}
                        _ => *current = Value::Multiple,
                    }
                }
            }
        }
    }
    let store = Box::new(Store {
        table: &TABLE,
        capabilities: Capabilities {
            table: &CAPABILITIES_TABLE,
        },
        refs: AtomicU32::new(1),
        named: NamedProperties::new(),
        bag: PropertyBag { table: &BAG_TABLE },
        writable: false,
        properties: Mutex::new(
            properties
                .into_iter()
                .map(|(key, value)| (key, value, 0))
                .collect(),
        ),
    });
    let store = Box::into_raw(store);
    let interface = unsafe { (*store).interface(iid) }.unwrap();
    unsafe { out.write_unaligned(interface) };
    0
}

pub(super) const MEMORY_STORE_CLASS: u128 = 0xc59225800f63a1b94e1e63039a02e012;
const CLASS_FACTORY: u128 = 0x46000000000000c00000000000000001;

pub(super) unsafe fn create_memory_store_instance(
    outer: *const u8,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !outer.is_null() {
        return 0x8004_0110u32 as i32; // CLASS_E_NOAGGREGATION
    }
    unsafe { PSCreateMemoryPropertyStore(iid, out) }
}

#[cfg(test)]
#[test]
fn propsys_dll_class_exports_resolve_only_for_propsys() {
    let name: Vec<_> = "propsys.dll".encode_utf16().chain([0]).collect();
    let module = unsafe { crate::kernel32::LoadLibraryW(name.as_ptr()) };
    assert_ne!(module, 0);
    let symbol = c"DllGetClassObject";
    let address = unsafe { crate::kernel32::GetProcAddress(module, symbol.as_ptr().cast()) };
    assert_ne!(address, 0);
    assert!(crate::ole::resolve_propsys_export("ole32.dll", "DllGetClassObject").is_none());
    let class_object: unsafe extern "win64" fn(*const u8, *const u8, *mut usize) -> i32 =
        unsafe { std::mem::transmute(address) };
    let class = PROPERTY_SYSTEM_CLASS.to_le_bytes();
    let factory_iid = CLASS_FACTORY.to_le_bytes();
    let mut factory = 0;
    assert_eq!(unsafe { class_object(class.as_ptr(), factory_iid.as_ptr(), &mut factory) }, 0);
    assert_ne!(factory, 0);
    unsafe { factory_release(&*(factory as *const Factory)) };
    let absent = [0u8; 16];
    assert_eq!(unsafe { class_object(absent.as_ptr(), factory_iid.as_ptr(), &mut factory) }, 0x8004_0111u32 as i32);
    assert_eq!(factory, 0);
}

#[repr(C)]
pub(super) struct Factory {
    table: &'static Table<5>,
    refs: AtomicU32,
    create: unsafe fn(*const u8, *const u8, *mut usize) -> i32,
}

impl Factory {
    pub(super) const fn new(create: unsafe fn(*const u8, *const u8, *mut usize) -> i32) -> Self {
        Self { table: &FACTORY_TABLE, refs: AtomicU32::new(1), create }
    }

    pub(super) unsafe fn query(&'static self, iid: *const u8, out: *mut usize) -> i32 {
        unsafe { factory_query(self, iid.cast(), out) }
    }
}

pub(super) unsafe fn memory_store_factory(iid: *const u8, out: *mut usize) -> i32 {
    unsafe { factory_query(&MEMORY_STORE_FACTORY, iid.cast(), out) }
}

pub(super) unsafe fn property_system_factory(iid: *const u8, out: *mut usize) -> i32 {
    unsafe { factory_query(&PROPERTY_SYSTEM_FACTORY, iid.cast(), out) }
}

pub(super) unsafe fn create_property_system_instance(
    outer: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !outer.is_null() {
        return 0x8004_0110u32 as i32; // CLASS_E_NOAGGREGATION
    }
    unsafe { PSGetPropertySystem(iid, out) }
}

pub unsafe extern "win64" fn dll_get_class_object(
    class: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if class.is_null() || iid.is_null() {
        if !out.is_null() {
            unsafe { out.write_unaligned(0) };
        }
        return POINTER;
    }
    match unsafe { class.cast::<u128>().read_unaligned() } {
        MEMORY_STORE_CLASS => unsafe { memory_store_factory(iid, out) },
        PROPERTY_SYSTEM_CLASS => unsafe { property_system_factory(iid, out) },
        _ => {
            if out.is_null() {
                return POINTER;
            }
            unsafe { out.write_unaligned(0) };
            0x8004_0111u32 as i32 // CLASS_E_CLASSNOTAVAILABLE
        }
    }
}

pub extern "win64" fn dll_can_unload_now() -> i32 {
    1 // S_FALSE. The built-in factories are part of the runtime image.
}

unsafe extern "win64" fn factory_query(this: &Factory, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | CLASS_FACTORY) {
        return NO_INTERFACE;
    }
    factory_add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn factory_add_ref(this: &Factory) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "win64" fn factory_release(this: &Factory) -> u32 {
    this.refs.fetch_sub(1, Ordering::Relaxed) - 1
}

unsafe extern "win64" fn factory_create(
    this: &Factory,
    outer: *const u8,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    unsafe { (this.create)(outer, iid, out) }
}

extern "win64" fn factory_lock_server(_: &Factory, _: i32) -> i32 {
    0 // The built-in class factory remains loaded for the process lifetime.
}

static FACTORY_TABLE: Table<5> = Table([
    factory_query as _,
    factory_add_ref as _,
    factory_release as _,
    factory_create as _,
    factory_lock_server as _,
]);
static MEMORY_STORE_FACTORY: Factory = Factory::new(create_memory_store_instance);
static PROPERTY_SYSTEM_FACTORY: Factory = Factory::new(create_property_system_instance);

pub unsafe extern "win64" fn PSCreateMemoryPropertyStore(iid: *const u8, out: *mut usize) -> i32 {
    if let Err(status) = unsafe { validate_request(0, iid, out) } {
        return status;
    }
    let store = Box::new(Store {
        table: &TABLE,
        capabilities: Capabilities {
            table: &CAPABILITIES_TABLE,
        },
        refs: AtomicU32::new(1),
        named: NamedProperties::new(),
        bag: PropertyBag { table: &BAG_TABLE },
        writable: true,
        properties: Mutex::default(),
    });
    let Some(interface) = store.interface(unsafe { iid.cast::<u128>().read_unaligned() }) else {
        return NO_INTERFACE;
    };
    let _ = Box::into_raw(store);
    unsafe { out.write_unaligned(interface) };
    0
}

pub(super) unsafe fn invoke(object: usize, slot: usize, args: [usize; 3]) -> i32 {
    let table = unsafe { (object as *const *const usize).read() };
    let callback = unsafe { table.add(slot).read() };
    unsafe { crate::user32::call_guest_win64(callback, object, args[0], args[1], args[2]) as i32 }
}

pub(super) unsafe fn apply_to_store(source: usize, destination: usize) -> i32 {
    match unsafe { visit_properties(source, |key, value| {
        invoke(destination, 6, [ptr::from_ref(key) as usize, value as usize, 0])
    }) } {
        Ok(()) => unsafe { invoke(destination, 7, [0; 3]) },
        Err(status) => status,
    }
}

unsafe fn visit_properties(
    source: usize,
    mut visit: impl FnMut(&Key, *const u8) -> i32,
) -> Result<(), i32> {
    let mut count = 0u32;
    let status = unsafe { invoke(source, 3, [ptr::from_mut(&mut count) as usize, 0, 0]) };
    if status < 0 {
        return Err(status);
    }
    for index in 0..count {
        let mut key = Key::new(0, 0);
        let status = unsafe {
            invoke(source, 4, [index as usize, ptr::from_mut(&mut key) as usize, 0])
        };
        if status < 0 {
            return Err(status);
        }
        let mut value = [0u64; 3];
        let args = [ptr::from_ref(&key) as usize, value.as_mut_ptr() as usize, 0];
        let status = unsafe { invoke(source, 5, args) };
        let status = if status >= 0 { visit(&key, value.as_ptr().cast()) } else { status };
        super::PropVariantClear(value.as_mut_ptr().cast());
        if status < 0 {
            return Err(status);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) unsafe fn apply_to_path(source: usize, path: &str) -> i32 {
    let mut times = std::fs::FileTimes::new();
    let mut changed = false;
    let result = unsafe { visit_properties(source, |key, value| {
        if *key != ACCESSED && *key != MODIFIED {
            return READ_ONLY;
        }
        let Ok(Value::Scalar(64, ticks)) = decode_value(value) else {
            return INVALID;
        };
        let Some(time) = crate::kernel32::file_time::system_time(ticks) else {
            return INVALID;
        };
        times = if *key == ACCESSED { times.set_accessed(time) } else { times.set_modified(time) };
        changed = true;
        0
    }) };
    if let Err(status) = result {
        return status;
    }
    if !changed {
        return 0;
    }
    match crate::storage::host_path(path)
        .and_then(std::fs::File::open)
        .and_then(|file| file.set_times(times))
    {
        Ok(()) => 0,
        Err(error) => (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    }
}

pub(super) unsafe fn snapshot_for_dialog(list: usize, source: usize, out: *mut usize) -> i32 {
    use super::bind_context::GuestObject;
    let mut snapshot = 0;
    let status = unsafe {
        PSCreateMemoryPropertyStore(PROPERTY_STORE.to_le_bytes().as_ptr(), &mut snapshot)
    };
    if status < 0 {
        return status;
    }
    let result = (|| {
        if list == 0 || source == 0 {
            return Ok(());
        }
        let mut count = 0u32;
        let status = unsafe { invoke(list, 3, [ptr::from_mut(&mut count) as usize, 0, 0]) };
        if status < 0 {
            return Err(status);
        }
        for index in 0..count {
            let mut description = 0;
            let iid = descriptions::DESCRIPTION.to_le_bytes();
            let status = unsafe {
                invoke(list, 4, [
                    index as usize,
                    iid.as_ptr() as usize,
                    ptr::from_mut(&mut description) as usize,
                ])
            };
            if status < 0 {
                return Err(status);
            }
            if description == 0 {
                return Err(POINTER);
            }
            let description = GuestObject(description);
            let mut key = Key::new(0, 0);
            let status = unsafe { description.call(3, ptr::from_mut(&mut key) as usize) as i32 };
            if status < 0 {
                return Err(status);
            }
            let mut value = [0u64; 3];
            let key = ptr::from_ref(&key);
            let value = value.as_mut_ptr().cast::<u8>();
            let status = unsafe { invoke(source, 5, [key as usize, value as usize, 0]) };
            let status = if status >= 0 {
                unsafe { set(&*(snapshot as *const Store), key, value) }
            } else {
                status
            };
            super::PropVariantClear(value);
            if status < 0 {
                return Err(status);
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            unsafe { out.write_unaligned(snapshot) };
            0
        }
        Err(status) => {
            drop(GuestObject(snapshot));
            status
        }
    }
}

pub(super) unsafe fn read_item_property(path: &str, key: *const u8, out: *mut u8) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_bytes(0, 24) };
    if key.is_null() {
        return POINTER;
    }
    let key = unsafe { key.cast::<Key>().read_unaligned() };
    match read_properties(path) {
        Ok(properties) => properties.iter().find(|(entry, _)| *entry == key)
            .map_or(ELEMENT_NOT_FOUND, |(_, value)| unsafe { encode_value(value, out) }),
        Err(status) => status,
    }
}

fn read_properties(path: &str) -> Result<Vec<(Key, Value)>, i32> {
    let (host, metadata) = match crate::storage::host_path(path).and_then(|host| {
        let metadata = std::fs::metadata(&host)?;
        Ok((host, metadata))
    }) {
        Ok(file) => file,
        Err(error) => return Err((0x8007_0000 | crate::storage::file_error(&error)) as i32),
    };
    let filename = host
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = host
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_default();
    let mut properties = vec![
        (FILE_NAME, Value::Text(filename)),
        (FILE_EXTENSION, Value::Text(extension)),
        (ITEM_PATH, Value::Text(path.to_owned())),
        (
            ATTRIBUTES,
            Value::U32(crate::storage::file_attributes::for_path(&host, &metadata)),
        ),
    ];
    if metadata.is_file() {
        properties.push((SIZE, Value::U64(metadata.len())));
    }
    for (key, time) in [
        (MODIFIED, metadata.modified()),
        (CREATED, metadata.created()),
        (ACCESSED, metadata.accessed()),
    ] {
        if let Ok(time) = time {
            let (low, high) = crate::storage::filetime_from_system(time);
            properties.push((key, Value::FileTime(u64::from(high) << 32 | u64::from(low))));
        }
    }
    Ok(properties)
}

pub unsafe extern "win64" fn SHGetPropertyStoreFromParsingName(
    path: *const u16,
    _bind_context: usize,
    flags: u32,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if let Err(status) = unsafe { validate_request(flags, iid, out) } {
        return status;
    }
    match unsafe { mead_rt::wide_to_string(path) } {
        Some(path) => unsafe { open_array(&[path], flags, iid, out) },
        None => INVALID,
    }
}

unsafe extern "win64" fn query(this: &Store, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    let Some(interface) = this.interface(unsafe { iid.read_unaligned() }) else {
        return NO_INTERFACE;
    };
    add_ref(this);
    unsafe { out.write_unaligned(interface) };
    0
}

extern "win64" fn add_ref(this: &Store) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Store) -> u32 {
    let refs = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if refs == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    refs
}

unsafe extern "win64" fn count(this: &Store, out: *mut u32) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(this.properties.lock().unwrap().len() as u32) };
    0
}

unsafe extern "win64" fn at(this: &Store, index: u32, out: *mut Key) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let properties = this.properties.lock().unwrap();
    let Some((key, _, _)) = properties.get(index as usize) else {
        return INVALID;
    };
    unsafe { out.write_unaligned(*key) };
    0
}

unsafe extern "win64" fn get(this: &Store, key: *const Key, out: *mut u8) -> i32 {
    unsafe { get_value(this, key, out, None) }
}

unsafe fn get_value(this: &Store, key: *const Key, out: *mut u8, state: Option<*mut u32>) -> i32 {
    if out.is_null() || key.is_null() {
        return POINTER;
    }
    unsafe { out.write_bytes(0, 24) };
    if let Some(state) = state {
        unsafe { state.write_unaligned(0) };
    }
    let key = unsafe { key.read_unaligned() };
    let properties = this.properties.lock().unwrap();
    let Some((_, value, cached_state)) = properties.iter().find(|(entry, _, _)| *entry == key)
    else {
        return if state.is_some() {
            ELEMENT_NOT_FOUND
        } else {
            0
        };
    };
    if let Some(state) = state {
        unsafe { state.write_unaligned(*cached_state) };
    }
    unsafe { encode_value(value, out) }
}

unsafe fn encode_value(value: &Value, out: *mut u8) -> i32 {
    let (kind, data): (u16, u64) = match value {
        Value::U32(value) => (19, u64::from(*value)), // VT_UI4
        Value::U64(value) => (21, *value),            // VT_UI8
        Value::FileTime(value) => (64, *value),       // VT_FILETIME
        Value::Text(value) => match allocate_text(value) {
            Some(pointer) => (31, pointer as u64),
            None => return 0x8007_000eu32 as i32,
        },
        Value::Scalar(kind, value) => (*kind, *value),
        Value::Clipboard(value) => {
            return unsafe { value.write(out, false, |size| super::CoTaskMemAlloc(size), |p| super::CoTaskMemFree(p as *mut u8)) };
        }
        Value::Decimal(bytes) => {
            // DECIMAL overlays the type header and the first eight union bytes.
            unsafe { out.cast::<[u8; 16]>().write_unaligned(*bytes) };
            return 0;
        }
        Value::Bstr(value) => {
            let pointer = match value {
                Some(bytes) => {
                    let string = unsafe {
                        super::automation::SysAllocStringByteLen(bytes.as_ptr(), bytes.len() as u32)
                    };
                    if string.is_null() {
                        return 0x8007_000eu32 as i32;
                    }
                    string as u64
                }
                None => 0,
            };
            (8, pointer)
        }
        Value::Wide(units) => match allocate_wide(units) {
            Some(pointer) => (31, pointer as u64),
            None => return 0x8007_000eu32 as i32,
        },
        Value::WideVector(strings) => {
            let mut pointers = Vec::with_capacity(strings.len());
            for string in strings {
                let Some(pointer) = allocate_wide(string) else {
                    for pointer in pointers {
                        super::CoTaskMemFree(pointer as *mut u8);
                    }
                    return 0x8007_000eu32 as i32;
                };
                pointers.push(pointer as u64);
            }
            let status = unsafe { write_vector(out, 31, &pointers) };
            if status < 0 {
                for pointer in pointers {
                    super::CoTaskMemFree(pointer as *mut u8);
                }
            }
            return status;
        }
        Value::StringVector(base, strings) => {
            let mut pointers = Vec::with_capacity(strings.len());
            for string in strings {
                let address = match string {
                    None => 0,
                    Some(bytes) if *base == 8 => (unsafe {
                        super::automation::SysAllocStringByteLen(bytes.as_ptr(), bytes.len() as u32)
                    }) as usize,
                    Some(bytes) => {
                        let address = super::CoTaskMemAlloc(bytes.len());
                        if address != 0 {
                            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
                        }
                        address
                    }
                };
                if string.is_some() && address == 0 {
                    for pointer in pointers {
                        super::free_property_string(*base, pointer as usize);
                    }
                    return 0x8007_000eu32 as i32;
                }
                pointers.push(address as u64);
            }
            let status = unsafe { write_vector(out, *base, &pointers) };
            if status < 0 {
                for pointer in pointers {
                    super::free_property_string(*base, pointer as usize);
                }
            }
            return status;
        }
        Value::Guid(guid) => return unsafe { super::InitPropVariantFromCLSID(guid, out) },
        Value::Counted(kind, count, bytes) => {
            let width = super::propvariant_inline_sequence_width(*kind).unwrap();
            return unsafe {
                super::init_plain_property_vector(bytes.as_ptr(), *count, out, *kind, width)
            };
        }
        Value::Ansi(bytes) => {
            let pointer = if let Some(bytes) = bytes {
                let pointer = super::CoTaskMemAlloc(bytes.len()) as *mut u8;
                if pointer.is_null() {
                    return 0x8007_000eu32 as i32;
                }
                unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), pointer, bytes.len()) };
                pointer as u64
            } else {
                0
            };
            (30, pointer)
        }
        Value::DateRange(low, high) => {
            return unsafe { write_vector(out, 64, &[*low, *high]) };
        }
        Value::Multiple => {
            let Some(first) = allocate_text("Multiple") else {
                return 0x8007_000eu32 as i32;
            };
            let Some(second) = allocate_text("Values") else {
                super::CoTaskMemFree(first as *mut u8);
                return 0x8007_000eu32 as i32;
            };
            let status = unsafe { write_vector(out, 31, &[first as u64, second as u64]) };
            if status < 0 {
                super::CoTaskMemFree(first as *mut u8);
                super::CoTaskMemFree(second as *mut u8);
            }
            return status;
        }
    };
    unsafe {
        out.cast::<u16>().write_unaligned(kind);
        out.add(8).cast::<u64>().write_unaligned(data);
    }
    0
}

fn allocate_text(value: &str) -> Option<usize> {
    allocate_wide(&value.encode_utf16().collect::<Vec<_>>())
}

fn allocate_wide(units: &[u16]) -> Option<usize> {
    let allocation = super::CoTaskMemAlloc((units.len() + 1) * 2);
    if allocation == 0 {
        return None;
    }
    unsafe {
        ptr::copy_nonoverlapping(units.as_ptr(), allocation as *mut u16, units.len());
        (allocation as *mut u16).add(units.len()).write(0);
    }
    Some(allocation)
}

unsafe fn write_vector(out: *mut u8, base_type: u16, entries: &[u64]) -> i32 {
    let allocation = super::CoTaskMemAlloc(std::mem::size_of_val(entries).max(1));
    if allocation == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(entries.as_ptr(), allocation as *mut u64, entries.len());
        out.cast::<u16>().write_unaligned(0x1000 | base_type);
        out.add(8)
            .cast::<u32>()
            .write_unaligned(entries.len() as u32);
        out.add(16).cast::<usize>().write_unaligned(allocation);
    }
    0
}

unsafe extern "win64" fn set(this: &Store, key: *const Key, value: *const u8) -> i32 {
    unsafe { set_value(this, key, value, None) }
}

unsafe fn set_value(this: &Store, key: *const Key, value: *const u8, state: Option<u32>) -> i32 {
    if !this.writable {
        return READ_ONLY;
    }
    if key.is_null() || value.is_null() {
        return POINTER;
    }
    let key = unsafe { key.read_unaligned() };
    let value = match unsafe { decode_value(value) } {
        Ok(Value::Scalar(0, 0)) if state.is_none() => None,
        Ok(value) => Some(value),
        Err(status) => return status,
    };
    let mut properties = this.properties.lock().unwrap();
    match (
        properties
            .iter()
            .position(|(existing, _, _)| *existing == key),
        value,
    ) {
        (Some(index), Some(value)) => {
            properties[index].1 = value;
            if let Some(state) = state {
                properties[index].2 = state;
            }
        }
        (Some(index), None) => {
            properties.remove(index);
        }
        (None, Some(value)) => properties.push((key, value, state.unwrap_or(0))),
        (None, None) => {}
    }
    0
}

unsafe fn decode_value(value: *const u8) -> Result<Value, i32> {
    let kind = unsafe { value.cast::<u16>().read_unaligned() };
    let data = unsafe { value.add(8) };
    let read_wide = |text: *const u16| {
        let mut units = Vec::new();
        if !text.is_null() {
            loop {
                let unit = unsafe { text.add(units.len()).read_unaligned() };
                if unit == 0 {
                    break;
                }
                units.push(unit);
            }
        }
        units
    };
    let value = match kind {
        0 => Value::Scalar(0, 0),
        1 => Value::Scalar(kind, 0),
        16 | 17 => Value::Scalar(kind, u64::from(unsafe { data.read() })),
        2 | 11 | 18 => Value::Scalar(
            kind,
            u64::from(unsafe { data.cast::<u16>().read_unaligned() }),
        ),
        3 | 4 | 10 | 19 | 22 | 23 => Value::Scalar(
            kind,
            u64::from(unsafe { data.cast::<u32>().read_unaligned() }),
        ),
        5..=7 | 20 | 21 | 64 => Value::Scalar(kind, unsafe { data.cast::<u64>().read_unaligned() }),
        14 => Value::Decimal(unsafe { value.cast::<[u8; 16]>().read_unaligned() }),
        72 => {
            let guid = unsafe { data.cast::<*const [u8; 16]>().read_unaligned() };
            if guid.is_null() {
                return Err(INVALID);
            }
            Value::Guid(unsafe { guid.read_unaligned() })
        }
        8 => {
            let string = unsafe { data.cast::<*const u16>().read_unaligned() };
            Value::Bstr((!string.is_null()).then(|| unsafe {
                let bytes = super::automation::SysStringByteLen(string) as usize;
                std::slice::from_raw_parts(string.cast::<u8>(), bytes).to_vec()
            }))
        }
        31 => Value::Wide(read_wide(unsafe {
            data.cast::<*const u16>().read_unaligned()
        })),
        30 => {
            let string = unsafe { data.cast::<*const std::ffi::c_char>().read_unaligned() };
            Value::Ansi((!string.is_null()).then(|| unsafe {
                std::ffi::CStr::from_ptr(string).to_bytes_with_nul().to_vec()
            }))
        }
        kind if super::propvariant_inline_sequence_width(kind).is_some() => {
            let count = unsafe { data.cast::<u32>().read_unaligned() };
            let width = super::propvariant_inline_sequence_width(kind).unwrap();
            let size = (count as usize).checked_mul(width).ok_or(0x8007_000eu32 as i32)?;
            let bytes = unsafe { data.add(8).cast::<*const u8>().read_unaligned() };
            if size != 0 && bytes.is_null() {
                return Err(INVALID);
            }
            let payload = if size == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(bytes, size) }.to_vec()
            };
            Value::Counted(kind, count, payload)
        }
        kind if super::is_clipboard_variant(kind) => {
            Value::Clipboard(unsafe { super::ClipboardValue::read(value, false) }?)
        }
        0x1008 | 0x101e => {
            let count = unsafe { data.cast::<u32>().read_unaligned() } as usize;
            let strings = unsafe { data.add(8).cast::<*const *const u8>().read_unaligned() };
            if count != 0 && strings.is_null() {
                return Err(INVALID);
            }
            let mut values = Vec::new();
            values.try_reserve_exact(count).map_err(|_| 0x8007_000eu32 as i32)?;
            for index in 0..count {
                let address = unsafe { strings.add(index).read_unaligned() };
                let element = if address.is_null() {
                    None
                } else if kind == 0x1008 {
                    let bytes = unsafe { super::automation::SysStringByteLen(address.cast()) } as usize;
                    Some(unsafe { std::slice::from_raw_parts(address, bytes) }.to_vec())
                } else {
                    Some(unsafe { std::ffi::CStr::from_ptr(address.cast()) }.to_bytes_with_nul().to_vec())
                };
                values.push(element);
            }
            Value::StringVector(kind & 0xfff, values)
        }
        0x101f => {
            let count = unsafe { data.cast::<u32>().read_unaligned() };
            let strings = unsafe { data.add(8).cast::<*const *const u16>().read_unaligned() };
            if count != 0 && strings.is_null() {
                return Err(INVALID);
            }
            Value::WideVector(
                (0..count as usize)
                    .map(|index| read_wide(unsafe { strings.add(index).read_unaligned() }))
                    .collect(),
            )
        }
        _ => return Err(0x8002_0005u32 as i32), // DISP_E_TYPEMISMATCH
    };
    Ok(value)
}

pub unsafe extern "win64" fn PropVariantCopy(dest: *mut u8, source: *const u8) -> i32 {
    if dest.is_null() || source.is_null() {
        return INVALID;
    }
    if ptr::eq(dest.cast_const(), source) {
        return 0;
    }
    let kind = unsafe { source.cast::<u16>().read_unaligned() };
    if kind == 0x100c { // VT_VECTOR | VT_VARIANT
        let count = unsafe { source.add(8).cast::<u32>().read_unaligned() };
        let entries = unsafe { source.add(16).cast::<*const u8>().read_unaligned() };
        unsafe { dest.write_bytes(0, 24) };
        if count != 0 && entries.is_null() {
            return INVALID;
        }
        let copy = if count == 0 {
            ptr::null_mut()
        } else {
            let copy = super::CoTaskMemAlloc(count as usize * 24) as *mut u8;
            if copy.is_null() {
                return 0x8007_000eu32 as i32;
            }
            for index in 0..count as usize {
                let status = unsafe { PropVariantCopy(copy.add(index * 24), entries.add(index * 24)) };
                if status != 0 {
                    for completed in 0..index {
                        super::PropVariantClear(unsafe { copy.add(completed * 24) });
                    }
                    super::CoTaskMemFree(copy);
                    return status;
                }
            }
            copy
        };
        unsafe {
            dest.cast::<u16>().write_unaligned(kind);
            dest.add(8).cast::<u32>().write_unaligned(count);
            dest.add(16).cast::<*mut u8>().write_unaligned(copy);
        }
        return 0;
    }
    if kind & 0x6000 == 0x2000 {
        let array = unsafe { source.add(8).cast::<*const super::automation_array::SafeArray>().read_unaligned() };
        let mut copy = ptr::null_mut();
        let status = unsafe { super::automation_array::SafeArrayCopy(array, &mut copy) };
        if status == 0 {
            unsafe {
                dest.write_bytes(0, 24);
                dest.cast::<u16>().write_unaligned(kind);
                dest.add(8).cast::<usize>().write_unaligned(copy as usize);
            }
        }
        return status;
    }
    if super::propvariant_interface_kind(kind) {
        let object = unsafe { source.add(8).cast::<usize>().read_unaligned() };
        if object != 0 {
            unsafe { super::bind_context::GuestObject::reference(object, 1) };
        }
        unsafe {
            dest.write_bytes(0, 24);
            dest.cast::<u16>().write_unaligned(kind);
            dest.add(8).cast::<usize>().write_unaligned(object);
        }
        return 0;
    }
    // The destination is uninitialized. Decode before writing and never clear it.
    let value = unsafe { decode_value(source) };
    unsafe { dest.write_bytes(0, 24) };
    match value {
        Ok(value) => unsafe { encode_value(&value, dest) },
        Err(status) => status,
    }
}

extern "win64" fn commit(this: &Store) -> i32 {
    if this.writable {
        0
    } else {
        READ_ONLY
    }
}

unsafe extern "win64" fn get_state(this: &Store, key: *const Key, out: *mut u32) -> i32 {
    if !this.writable {
        return NO_INTERFACE;
    }
    if key.is_null() || out.is_null() {
        return POINTER;
    }
    let key = unsafe { key.read_unaligned() };
    let properties = this.properties.lock().unwrap();
    let state = properties
        .iter()
        .find(|(entry, _, _)| *entry == key)
        .map(|(_, _, state)| *state);
    unsafe { out.write_unaligned(state.unwrap_or(0)) };
    if state.is_some() {
        0
    } else {
        ELEMENT_NOT_FOUND
    }
}

unsafe extern "win64" fn get_value_and_state(
    this: &Store,
    key: *const Key,
    out: *mut u8,
    state: *mut u32,
) -> i32 {
    if !this.writable {
        return NO_INTERFACE;
    }
    if state.is_null() {
        return POINTER;
    }
    unsafe { get_value(this, key, out, Some(state)) }
}

unsafe extern "win64" fn set_state(this: &Store, key: *const Key, state: u32) -> i32 {
    if !this.writable {
        return READ_ONLY;
    }
    if key.is_null() {
        return POINTER;
    }
    let key = unsafe { key.read_unaligned() };
    let mut properties = this.properties.lock().unwrap();
    let Some((_, _, stored)) = properties.iter_mut().find(|(entry, _, _)| *entry == key) else {
        return ELEMENT_NOT_FOUND;
    };
    *stored = state;
    0
}

unsafe extern "win64" fn set_value_and_state(
    this: &Store,
    key: *const Key,
    value: *const u8,
    state: u32,
) -> i32 {
    unsafe { set_value(this, key, value, Some(state)) }
}

unsafe fn capabilities_owner(this: *const Capabilities) -> *mut Store {
    unsafe {
        this.cast::<u8>()
            .sub(std::mem::offset_of!(Store, capabilities))
            .cast_mut()
            .cast()
    }
}

unsafe extern "win64" fn capabilities_query(
    this: *const Capabilities,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(&*capabilities_owner(this), iid, out) }
}

unsafe extern "win64" fn capabilities_add_ref(this: *const Capabilities) -> u32 {
    unsafe { add_ref(&*capabilities_owner(this)) }
}

unsafe extern "win64" fn capabilities_release(this: *const Capabilities) -> u32 {
    unsafe { release(capabilities_owner(this)) }
}

unsafe extern "win64" fn is_property_writable(this: *const Capabilities, key: *const Key) -> i32 {
    if key.is_null() {
        POINTER
    } else {
        i32::from(!unsafe { (*capabilities_owner(this)).writable })
    }
}

unsafe fn named_owner(this: *const NamedProperties) -> *mut Store {
    unsafe {
        this.cast::<u8>()
            .sub(std::mem::offset_of!(Store, named))
            .cast_mut()
            .cast()
    }
}

unsafe extern "win64" fn named_query(
    this: *const NamedProperties,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(&*named_owner(this), iid, out) }
}

unsafe extern "win64" fn named_add_ref(this: *const NamedProperties) -> u32 {
    unsafe { add_ref(&*named_owner(this)) }
}

unsafe extern "win64" fn named_release(this: *const NamedProperties) -> u32 {
    unsafe { release(named_owner(this)) }
}

unsafe extern "win64" fn named_get(this: &NamedProperties, name: *const u16, out: *mut u8) -> i32 {
    if out.is_null() || name.is_null() {
        return POINTER;
    }
    unsafe { out.write_bytes(0, 24) };
    let name = unsafe { mead_rt::wide_to_string(name) }.unwrap();
    let entries = this.entries.lock().unwrap();
    match entries.iter().find(|(entry, _)| *entry == name) {
        Some((_, value)) => unsafe { encode_value(value, out) },
        None => 0,
    }
}

unsafe extern "win64" fn named_set(
    this: &NamedProperties,
    name: *const u16,
    value: *const u8,
) -> i32 {
    if name.is_null() || value.is_null() {
        return POINTER;
    }
    let name = unsafe { mead_rt::wide_to_string(name) }.unwrap();
    let value = match unsafe { decode_value(value) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut entries = this.entries.lock().unwrap();
    let index = entries.iter().position(|(entry, _)| *entry == name);
    match (index, value) {
        (Some(index), Value::Scalar(0, 0)) => {
            entries.remove(index);
        }
        (None, Value::Scalar(0, 0)) => {}
        (Some(index), value) => entries[index].1 = value,
        (None, value) => entries.push((name, value)),
    }
    0
}

unsafe extern "win64" fn named_count(this: &NamedProperties, out: *mut u32) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(this.entries.lock().unwrap().len() as u32) };
    0
}

unsafe extern "win64" fn named_at(this: &NamedProperties, index: u32, out: *mut *mut u16) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let entries = this.entries.lock().unwrap();
    let Some((name, _)) = entries.get(index as usize) else {
        return INVALID;
    };
    let units: Vec<u16> = name.encode_utf16().collect();
    let name = unsafe { super::automation::SysAllocStringLen(units.as_ptr(), units.len() as u32) };
    if name.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe { out.write_unaligned(name) };
    0
}

unsafe fn bag_owner(this: *const PropertyBag) -> *mut Store {
    unsafe {
        this.cast::<u8>()
            .sub(std::mem::offset_of!(Store, bag))
            .cast_mut()
            .cast()
    }
}

unsafe extern "win64" fn bag_query(
    this: *const PropertyBag,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(&*bag_owner(this), iid, out) }
}

unsafe extern "win64" fn bag_add_ref(this: *const PropertyBag) -> u32 {
    unsafe { add_ref(&*bag_owner(this)) }
}

unsafe extern "win64" fn bag_release(this: *const PropertyBag) -> u32 {
    unsafe { release(bag_owner(this)) }
}

unsafe extern "win64" fn bag_read(
    this: *const PropertyBag,
    name: *const u16,
    out: *mut u8,
    _: usize,
) -> i32 {
    if name.is_null() || out.is_null() {
        return POINTER;
    }
    let name = unsafe { mead_rt::wide_to_string(name) }.unwrap();
    let owner = unsafe { &*bag_owner(this) };
    let entries = owner.named.entries.lock().unwrap();
    let Some((_, value)) = entries.iter().find(|(entry, _)| *entry == name) else {
        return INVALID;
    };
    let requested = unsafe { out.cast::<u16>().read_unaligned() };
    let kind = match value {
        Value::Scalar(kind, _) if matches!(kind, 1..=5 | 11 | 16..=23) => *kind,
        Value::Bstr(_) | Value::Wide(_) => 8,
        _ => return 0x8002_0005u32 as i32,
    };
    if requested != 0 && requested != kind {
        return 0x8002_0005u32 as i32;
    }
    let status = unsafe { super::automation::VariantClear(out.cast()) };
    if status < 0 {
        return status;
    }
    if let Value::Wide(units) = value {
        let string =
            unsafe { super::automation::SysAllocStringLen(units.as_ptr(), units.len() as u32) };
        if string.is_null() {
            return 0x8007_000eu32 as i32;
        }
        unsafe {
            out.cast::<u16>().write_unaligned(8);
            out.add(8).cast::<usize>().write_unaligned(string as usize);
        }
        return 0;
    }
    unsafe { encode_value(value, out) }
}

unsafe extern "win64" fn bag_write(
    this: *const PropertyBag,
    name: *const u16,
    value: *const u8,
) -> i32 {
    if name.is_null() || value.is_null() {
        return POINTER;
    }
    let kind = unsafe { value.cast::<u16>().read_unaligned() };
    if !matches!(kind, 0..=5 | 8 | 11 | 16..=23) {
        return 0x8002_0005u32 as i32;
    }
    unsafe { named_set(&(*bag_owner(this)).named, name, value) }
}

static BAG_TABLE: Table<5> = Table([
    bag_query as _,
    bag_add_ref as _,
    bag_release as _,
    bag_read as _,
    bag_write as _,
]);

static NAMED_TABLE: Table<7> = Table([
    named_query as _,
    named_add_ref as _,
    named_release as _,
    named_get as _,
    named_set as _,
    named_count as _,
    named_at as _,
]);

static CAPABILITIES_TABLE: Table<4> = Table([
    capabilities_query as _,
    capabilities_add_ref as _,
    capabilities_release as _,
    is_property_writable as _,
]);

#[repr(transparent)]
struct Table<const N: usize>([*const (); N]);
unsafe impl<const N: usize> Sync for Table<N> {}
static TABLE: Table<12> = Table([
    query as _,
    add_ref as _,
    release as _,
    count as _,
    at as _,
    get as _,
    set as _,
    commit as _,
    get_state as _,
    get_value_and_state as _,
    set_state as _,
    set_value_and_state as _,
]);

#[cfg(test)]
mod tests {
    #[test]
    fn applying_filesystem_properties_validates_before_writing_timestamps() {
        use super::*;
        use super::super::bind_context::GuestObject;

        let path = std::env::temp_dir().join(format!(
            "mead-apply-properties-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        ));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
        let original = file.metadata().unwrap().modified().unwrap();
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let (low, high) = crate::storage::filetime_from_system(time);
        let timestamp = [64u64, (u64::from(high) << 32) | u64::from(low), 0];
        unsafe {
            let mut source = 0;
            assert_eq!(PSCreateMemoryPropertyStore(PROPERTY_STORE.to_le_bytes().as_ptr(), &mut source), 0);
            let source = GuestObject(source);
            let store = &*(source.0 as *const Store);
            assert_eq!(set(store, &MODIFIED, timestamp.as_ptr().cast()), 0);
            assert_eq!(set(store, &CREATED, timestamp.as_ptr().cast()), 0);
            assert_eq!(apply_to_path(source.0, path.to_str().unwrap()), READ_ONLY);
            assert_eq!(file.metadata().unwrap().modified().unwrap(), original);
            assert_eq!(set(store, &CREATED, [0u64; 3].as_ptr().cast()), 0);
            assert_eq!(apply_to_path(source.0, path.to_str().unwrap()), 0);
            assert_eq!(file.metadata().unwrap().modified().unwrap(), time);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dialog_snapshot_copies_only_requested_properties() {
        use super::*;
        use super::super::bind_context::GuestObject;

        unsafe {
            let mut source = 0;
            assert_eq!(PSCreateMemoryPropertyStore(PROPERTY_STORE.to_le_bytes().as_ptr(), &mut source), 0);
            let source = GuestObject(source);
            let source_store = &*(source.0 as *const Store);
            let value = [21u64, 144, 0]; // VT_UI8
            assert_eq!(set(source_store, &SIZE, value.as_ptr().cast()), 0);
            assert_eq!(set(source_store, &ATTRIBUTES, value.as_ptr().cast()), 0);

            let names: Vec<u16> = "prop:System.Size\0".encode_utf16().collect();
            let list_iid = 0x0e44d36719017f814b26c39b1f9fc1d0u128.to_le_bytes();
            let mut list = 0;
            assert_eq!(PSGetPropertyDescriptionListFromString(names.as_ptr(), list_iid.as_ptr(), &mut list), 0);
            let list = GuestObject(list);
            let mut snapshot = 0;
            assert_eq!(snapshot_for_dialog(list.0, source.0, &mut snapshot), 0);
            let snapshot = GuestObject(snapshot);
            let mut result = [0u64; 3];
            assert_eq!(get(&*(snapshot.0 as *const Store), &SIZE, result.as_mut_ptr().cast()), 0);
            assert_eq!(result, value);
            assert_eq!(get(&*(snapshot.0 as *const Store), &ATTRIBUTES, result.as_mut_ptr().cast()), 0);
            assert_eq!(result, [0; 3]);
            assert_eq!(apply_to_store(source.0, snapshot.0), 0);
            assert_eq!(get(&*(snapshot.0 as *const Store), &ATTRIBUTES, result.as_mut_ptr().cast()), 0);
            assert_eq!(result, value);
        }
    }
    use super::*;

    #[test]
    fn automation_variant_copy_and_clear_balance_com_references() {
        use super::super::automation::{VariantClear, VariantCopy};
        for kind in [9u16, 13] {
            let mut address = 0usize;
            let mut source = [0u64; 3];
            let mut dest = [0u64; 3];
            unsafe {
                assert_eq!(PSCreateMemoryPropertyStore(UNKNOWN.to_le_bytes().as_ptr(), &mut address), 0);
                let object = address as *const Store;
                source[0] = u64::from(kind);
                source[1] = address as u64;
                assert_eq!(VariantCopy(dest.as_mut_ptr().cast(), source.as_ptr().cast()), 0);
                assert_eq!((*object).refs.load(Ordering::Relaxed), 2);
                assert_eq!(VariantCopy(dest.as_mut_ptr().cast(), source.as_ptr().cast()), 0);
                assert_eq!((*object).refs.load(Ordering::Relaxed), 2);
                assert_eq!(VariantClear(source.as_mut_ptr().cast()), 0);
                assert_eq!(source, [0; 3]);
                assert_eq!((*object).refs.load(Ordering::Relaxed), 1);
                assert_eq!(VariantClear(dest.as_mut_ptr().cast()), 0);
                assert_eq!(dest, [0; 3]);
            }
        }
    }

    #[test]
    fn propvariant_interface_copy_retains_and_clears_one_reference() {
        for kind in [9u16, 13, 66, 67, 68, 69] {
            let mut address = 0;
            let mut source = [0u8; 24];
            let mut copy = [0u8; 24];
            unsafe {
                assert_eq!(
                    PSCreateMemoryPropertyStore(UNKNOWN.to_le_bytes().as_ptr(), &mut address),
                    0
                );
                let object = address as *const Store;
                source[..2].copy_from_slice(&kind.to_le_bytes());
                source[8..16].copy_from_slice(&address.to_le_bytes());
                assert_eq!(PropVariantCopy(copy.as_mut_ptr(), source.as_ptr()), 0);
                assert_eq!(copy, source);
                assert_eq!((*object).refs.load(Ordering::Relaxed), 2);
                assert_eq!(super::super::PropVariantClear(source.as_mut_ptr()), 0);
                assert_eq!(source, [0; 24]);
                assert_eq!((*object).refs.load(Ordering::Relaxed), 1);
                assert_eq!(super::super::PropVariantClear(copy.as_mut_ptr()), 0);
                assert_eq!(copy, [0; 24]);
            }
        }
    }

    #[test]
    fn propvariant_array_clears_supported_entries_on_either_side_of_an_invalid_type() {
        unsafe {
            let mut values = [[0u64; 3]; 3];
            let data = b"A\0B";
            assert_eq!(super::super::init_plain_property_vector(
                data.as_ptr(), 3, values[2].as_mut_ptr().cast(), 70, 1
            ), 0);
            let payload = values[2][2] as usize;
            let mut copied = [0u64; 3];
            assert_eq!(PropVariantCopy(copied.as_mut_ptr().cast(), values[2].as_ptr().cast()), 0);
            assert_eq!(copied[0], 70);
            assert_ne!(copied[2], payload as u64);
            assert_eq!(std::slice::from_raw_parts(copied[2] as *const u8, data.len()), data);
            assert_eq!(super::super::PropVariantClear(copied.as_mut_ptr().cast()), 0);
            values[0] = [3, 99, 0];
            values[1][0] = 0xffff;
            assert_eq!(
                super::super::FreePropVariantArray(3, values.as_mut_ptr().cast()),
                0x8003_0057u32 as i32
            );
            assert_eq!(values[0], [0; 3]);
            assert_eq!(values[2], [0; 3]);
            assert_eq!(mead_rt::arena().tracked_size(payload), None);
            assert_eq!(super::super::FreePropVariantArray(1, ptr::null_mut()), 0);
        }
    }

    #[test]
    fn propvariant_scalar_currency_error_and_decimal_round_trip() {
        let cases = [
            [6u64, (-123456i64) as u64],
            [10, 0x8000_4005],
            [0x0123_4567_8003_000e, 0x89ab_cdef_0123_4567],
        ];
        unsafe {
            for source in cases {
                let input = [source[0], source[1], 0];
                let mut copied = [u64::MAX; 3];
                assert_eq!(PropVariantCopy(copied.as_mut_ptr().cast(), input.as_ptr().cast()), 0);
                assert_eq!(copied, input);
                assert_eq!(super::super::PropVariantClear(copied.as_mut_ptr().cast()), 0);
                assert_eq!(copied, [0; 3]);
            }
        }
    }

    #[test]
    fn propvariant_copies_ansi_and_binary_bstr_vectors() {
        let bytes = [0xff, 0, 0x23];
        let string = unsafe { super::super::automation::SysAllocStringByteLen(bytes.as_ptr(), 3) };
        assert!(!string.is_null());
        unsafe {
            for (kind, first, expected) in [
                (0x1008u16, string.cast::<u8>().cast_const(), bytes.as_slice()),
                (0x101e, c"test".as_ptr().cast(), b"test\0".as_slice()),
            ] {
                let entries = [first, ptr::null()];
                let mut source = [0u8; 24];
                let mut copy = [0u8; 24];
                source.as_mut_ptr().cast::<u16>().write_unaligned(kind);
                source.as_mut_ptr().add(8).cast::<u32>().write_unaligned(2);
                source.as_mut_ptr().add(16).cast::<usize>().write_unaligned(entries.as_ptr() as usize);
                assert_eq!(PropVariantCopy(copy.as_mut_ptr(), source.as_ptr()), 0);
                let table = copy.as_ptr().add(16).cast::<*const [*const u8; 2]>().read_unaligned();
                let [value, missing] = table.read_unaligned();
                assert_ne!(value, first);
                assert!(missing.is_null());
                if kind == 0x1008 {
                    assert_eq!(super::super::automation::SysStringByteLen(value.cast()), 3);
                }
                assert_eq!(std::slice::from_raw_parts(value, expected.len()), expected);
                assert_eq!(super::super::PropVariantClear(copy.as_mut_ptr()), 0);
                assert_eq!(copy, [0; 24]);
            }
            super::super::automation::SysFreeString(string);
        }
    }

    #[test]
    fn propvariant_variant_vector_deep_copies_and_clears_elements() {
        use crate::ole::{CoTaskMemAlloc, PropVariantClear};
        let mut source = [0u8; 24];
        let mut dest = [0u8; 24];
        unsafe {
            let entries = CoTaskMemAlloc(48) as *mut u8;
            assert!(!entries.is_null());
            entries.write_bytes(0, 48);
            assert_eq!(encode_value(&Value::Wide(vec![65]), entries), 0);
            entries.add(24).cast::<u16>().write_unaligned(19); // VT_UI4
            entries.add(32).cast::<u32>().write_unaligned(42);
            source.as_mut_ptr().cast::<u16>().write_unaligned(0x100c);
            source.as_mut_ptr().add(8).cast::<u32>().write_unaligned(2);
            source.as_mut_ptr().add(16).cast::<*mut u8>().write_unaligned(entries);

            assert_eq!(PropVariantCopy(dest.as_mut_ptr(), source.as_ptr()), 0);
            let copy = dest.as_ptr().add(16).cast::<*const u8>().read_unaligned();
            assert_ne!(copy, entries);
            let original_text = entries.add(8).cast::<usize>().read_unaligned();
            let copied_text = copy.add(8).cast::<*const u16>().read_unaligned();
            assert_ne!(copied_text as usize, original_text);
            assert_eq!(PropVariantClear(source.as_mut_ptr()), 0);
            assert!(mead_rt::arena().tracked_size(entries as usize).is_none());
            assert_eq!(mead_rt::wide_to_string(copied_text).as_deref(), Some("A"));
            assert_eq!(copy.add(32).cast::<u32>().read_unaligned(), 42);
            assert_eq!(PropVariantClear(dest.as_mut_ptr()), 0);
            assert!(mead_rt::arena().tracked_size(copy as usize).is_none());
            assert_eq!(dest, [0; 24]);
        }
    }

    #[test]
    fn propvariant_copy_duplicates_string_and_filetime_vectors() {
        let mut source = [0u8; 24];
        let mut dest = [0xa5u8; 24];
        let text = [65u16, 0];
        unsafe {
            let strings = [text.as_ptr()];
            assert_eq!(
                super::super::InitPropVariantFromStringVector(
                    strings.as_ptr(),
                    1,
                    source.as_mut_ptr()
                ),
                0
            );
            assert_eq!(PropVariantCopy(dest.as_mut_ptr(), source.as_ptr()), 0);
            assert_ne!(&source[16..24], &dest[16..24]);
            assert_eq!(super::super::PropVariantClear(source.as_mut_ptr()), 0);
            let vector = u64::from_le_bytes(dest[16..24].try_into().unwrap()) as *const *const u16;
            assert_eq!(mead_rt::wide_to_string(vector.read()).as_deref(), Some("A"));
            assert_eq!(super::super::PropVariantClear(dest.as_mut_ptr()), 0);

            assert_eq!(super::super::InitPropVariantFromFileTimeVector(
                [123u64, 456].as_ptr(), 2, source.as_mut_ptr(),
            ), 0);
            assert_eq!(PropVariantCopy(dest.as_mut_ptr(), source.as_ptr()), 0);
            assert_ne!(&source[16..24], &dest[16..24]);
            assert_eq!(super::super::PropVariantClear(source.as_mut_ptr()), 0);
            let times = u64::from_le_bytes(dest[16..24].try_into().unwrap()) as *const [u64; 2];
            assert_eq!(times.read(), [123, 456]);
            let mut time = 0;
            assert_eq!(super::super::PropVariantGetFileTimeElem(dest.as_ptr(), 1, &mut time), 0);
            assert_eq!(time, 456);
            let mut output = [99; 2];
            let mut count = 99;
            assert_eq!(super::super::PropVariantToFileTimeVector(
                dest.as_ptr(), output.as_mut_ptr(), 1, &mut count,
            ), 0x8002_8016u32 as i32);
            assert_eq!((output, count), ([99; 2], 0));
            assert_eq!(super::super::PropVariantToFileTimeVector(
                dest.as_ptr(), output.as_mut_ptr(), 2, &mut count,
            ), 0);
            assert_eq!((output, count), ([123, 456], 2));
            assert_eq!(super::super::PropVariantGetFileTimeElem(dest.as_ptr(), 2, &mut time), INVALID);
            assert_eq!(time, 456);
            assert_eq!(super::super::PropVariantClear(dest.as_mut_ptr()), 0);
            assert_eq!(dest, [0; 24]);
        }
    }

    #[test]
    fn property_bag_reads_a_copy_of_an_automation_string() {
        let mut object = 0;
        let name = [65u16, 0];
        let text = [66u16, 0, 67];
        let mut variant = [0u64; 3];
        unsafe {
            assert_eq!(
                PSCreateMemoryPropertyStore(PROPERTY_BAG.to_le_bytes().as_ptr(), &mut object),
                0
            );
            let bag = object as *const PropertyBag;
            let string = super::super::automation::SysAllocStringLen(text.as_ptr(), 3);
            assert!(!string.is_null());
            variant[0] = 8;
            variant[1] = string as u64;
            assert_eq!(bag_write(bag, name.as_ptr(), variant.as_ptr().cast()), 0);
            assert_eq!(
                super::super::automation::VariantClear(variant.as_mut_ptr().cast()),
                0
            );
            assert_eq!(
                bag_read(bag, name.as_ptr(), variant.as_mut_ptr().cast(), 0),
                0
            );
            assert_eq!(variant[0], 8);
            let returned = variant[1] as *const u16;
            assert_eq!(super::super::automation::SysStringLen(returned), 3);
            assert_eq!(std::slice::from_raw_parts(returned, 3), text);
            assert_eq!(
                super::super::automation::VariantClear(variant.as_mut_ptr().cast()),
                0
            );
            assert_eq!(bag_release(bag), 0);
        }
    }

    #[test]
    fn named_store_enumerates_bstr_names_and_shares_com_identity() {
        let name = [65u16, 66, 0];
        let mut address = 0;
        let mut value = [0u8; 24];
        unsafe {
            assert_eq!(
                PSCreateMemoryPropertyStore(
                    NAMED_PROPERTY_STORE.to_le_bytes().as_ptr(),
                    &mut address
                ),
                0
            );
            let named = address as *const NamedProperties;
            let mut identity = 0;
            assert_eq!(named_query(named, &UNKNOWN, &mut identity), 0);
            assert_ne!(identity, address);
            value[..2].copy_from_slice(&19u16.to_le_bytes());
            value[8] = 42;
            assert_eq!(named_set(&*named, name.as_ptr(), value.as_ptr()), 0);
            let mut count_out = 0;
            assert_eq!(named_count(&*named, &mut count_out), 0);
            assert_eq!(count_out, 1);
            assert_eq!(count(&*(identity as *const Store), &mut count_out), 0);
            assert_eq!(count_out, 0);
            let mut text = ptr::null_mut();
            assert_eq!(named_at(&*named, 0, &mut text), 0);
            assert_eq!(super::super::automation::SysStringLen(text), 2);
            assert_eq!(named_get(&*named, text, value.as_mut_ptr()), 0);
            assert_eq!(value[8], 42);
            super::super::automation::SysFreeString(text);
            assert_eq!(named_release(named), 1);
            assert_eq!(release(identity as *mut Store), 0);
        }
    }

    #[test]
    fn cache_interface_tracks_value_and_state_together() {
        let mut object = 0;
        let mut value = [0u8; 24];
        let mut state = 99;
        unsafe {
            assert_eq!(
                PSCreateMemoryPropertyStore(
                    PROPERTY_STORE_CACHE.to_le_bytes().as_ptr(),
                    &mut object
                ),
                0
            );
            let store = &*(object as *const Store);
            let mut base = 0;
            assert_eq!(query(store, &PROPERTY_STORE, &mut base), 0);
            assert_eq!(base, object);
            assert_eq!(get_state(store, &SIZE, &mut state), ELEMENT_NOT_FOUND);
            assert_eq!(state, 0);
            let change: unsafe extern "win64" fn(&Store, *const Key, *const u8, u32) -> i32 =
                std::mem::transmute(store.table.0[11]);
            value[..2].copy_from_slice(&21u16.to_le_bytes());
            value[8..16].copy_from_slice(&42u64.to_le_bytes());
            assert_eq!(change(store, &SIZE, value.as_ptr(), 2), 0);
            assert_eq!(set_state(store, &SIZE, 3), 0);
            value.fill(0);
            assert_eq!(
                get_value_and_state(store, &SIZE, value.as_mut_ptr(), &mut state),
                0
            );
            assert_eq!(state, 3);
            assert_eq!(u64::from_le_bytes(value[8..16].try_into().unwrap()), 42);
            assert_eq!(release(base as *mut Store), 1);
            assert_eq!(release(object as *mut Store), 0);
        }
    }

    #[test]
    fn memory_property_store_activates_through_com_and_class_factory() {
        let class = MEMORY_STORE_CLASS.to_le_bytes();
        let iid = PROPERTY_STORE.to_le_bytes();
        let factory_iid = CLASS_FACTORY.to_le_bytes();
        let mut direct = 0usize;
        let mut factory = 0;
        let mut created = 0;
        unsafe {
            assert_eq!(
                super::super::CoCreateInstance(
                    class.as_ptr(),
                    ptr::null(),
                    1,
                    iid.as_ptr(),
                    ptr::from_mut(&mut direct).cast()
                ),
                0
            );
            assert_eq!(
                super::super::CoGetClassObject(
                    class.as_ptr(),
                    1,
                    ptr::null(),
                    factory_iid.as_ptr(),
                    &mut factory
                ),
                0
            );
            let factory = &*(factory as *const Factory);
            type Create =
                unsafe extern "win64" fn(&Factory, *const u8, *const u8, *mut usize) -> i32;
            let create: Create = std::mem::transmute(factory.table.0[3]);
            assert_eq!(
                create(factory, ptr::dangling(), iid.as_ptr(), &mut created),
                0x8004_0110u32 as i32
            );
            assert_eq!(created, 0);
            assert_eq!(create(factory, ptr::null(), iid.as_ptr(), &mut created), 0);
            assert_ne!(created, direct);
            factory_release(factory);
            assert_eq!(release(created as *mut Store), 0);
            assert_eq!(release(direct as *mut Store), 0);
        }
    }

    #[test]
    fn propvariant_memory_store_preserves_strings_and_counted_payloads() {
        unsafe {
            let mut address = 0;
            assert_eq!(PSCreateMemoryPropertyStore(PROPERTY_STORE.to_le_bytes().as_ptr(), &mut address), 0);
            let store = &*(address as *const Store);
            for (kind, offset, count, data) in [
                (30u16, 8, 0, b"\xffX\0".as_slice()),
                (65, 16, 3, b"A\0B".as_slice()),
                (0x1012, 16, 2, &[0x34, 0x12, 0xcd, 0xab]),
                (0x1048, 16, 1, &[0x5a; 16]),
            ] {
                let mut source = [0u8; 24];
                let mut copied = [0u8; 24];
                let mut result = [0u8; 24];
                source.as_mut_ptr().cast::<u16>().write_unaligned(kind);
                if offset == 16 {
                    source.as_mut_ptr().add(8).cast::<u32>().write_unaligned(count);
                }
                source.as_mut_ptr().add(offset).cast::<usize>().write_unaligned(data.as_ptr() as usize);
                assert_eq!(PropVariantCopy(copied.as_mut_ptr(), source.as_ptr()), 0);
                assert_eq!(set(store, &FILE_NAME, copied.as_ptr()), 0);
                assert_eq!(super::super::PropVariantClear(copied.as_mut_ptr()), 0);
                assert_eq!(copied, [0; 24]);
                assert_eq!(get(store, &FILE_NAME, result.as_mut_ptr()), 0);
                assert_eq!(result.as_ptr().cast::<u16>().read_unaligned(), kind);
                if offset == 16 {
                    assert_eq!(result.as_ptr().add(8).cast::<u32>().read_unaligned(), count);
                }
                let payload = result.as_ptr().add(offset).cast::<*const u8>().read_unaligned();
                assert_ne!(payload, data.as_ptr());
                assert_eq!(std::slice::from_raw_parts(payload, data.len()), data);
                assert_eq!(super::super::PropVariantClear(result.as_mut_ptr()), 0);
                assert_eq!(result, [0; 24]);
            }
            assert_eq!(release(address as *mut Store), 0);
        }
    }

    #[test]
    fn memory_store_copies_values_and_removes_empty_properties() {
        let mut address = 0;
        let mut source = [0u8; 24];
        let mut result = [0u8; 24];
        let text = [65u16, 0];
        unsafe {
            assert_eq!(
                PSCreateMemoryPropertyStore(PROPERTY_STORE.to_le_bytes().as_ptr(), &mut address),
                0
            );
            let store = &*(address as *const Store);
            let strings = [text.as_ptr()];
            assert_eq!(
                super::super::InitPropVariantFromStringVector(
                    strings.as_ptr(),
                    1,
                    source.as_mut_ptr()
                ),
                0
            );
            assert_eq!(set(store, &FILE_NAME, source.as_ptr()), 0);
            assert_eq!(super::super::PropVariantClear(source.as_mut_ptr()), 0);
            assert_eq!(commit(store), 0);
            assert_eq!(get(store, &FILE_NAME, result.as_mut_ptr()), 0);
            let vector =
                u64::from_le_bytes(result[16..24].try_into().unwrap()) as *const *const u16;
            assert_eq!(mead_rt::wide_to_string(vector.read()).as_deref(), Some("A"));
            assert_eq!(super::super::PropVariantClear(result.as_mut_ptr()), 0);
            let mut entries = 0;
            assert_eq!(count(store, &mut entries), 0);
            assert_eq!(entries, 1);
            assert_eq!(set(store, &FILE_NAME, source.as_ptr()), 0);
            assert_eq!(count(store, &mut entries), 0);
            assert_eq!(entries, 0);
            assert_eq!(release(address as *mut Store), 0);
        }
    }

    #[test]
    fn property_key_text_round_trips_unregistered_keys_without_overwriting_short_buffers() {
        let key = Key::new(0xd9b3272b000891ab10684ff9f29f85e0, u32::MAX);
        let mut output = [0xaaaau16; 51];
        let mut parsed = Key::new(0, 0);
        unsafe {
            assert_eq!(
                PSStringFromPropertyKey(ptr::from_ref(&key).cast(), output.as_mut_ptr(), 49),
                0x8007_007au32 as i32
            );
            assert_eq!(output[0], 0);
            assert!(output[1..].iter().all(|unit| *unit == 0xaaaa));
            assert_eq!(
                PSStringFromPropertyKey(ptr::from_ref(&key).cast(), output.as_mut_ptr(), 50),
                0
            );
            assert_eq!(output[50], 0xaaaa);
            assert_eq!(
                mead_rt::wide_to_string(output.as_ptr()).as_deref(),
                Some("{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 4294967295")
            );
            assert_eq!(
                PSPropertyKeyFromString(output.as_ptr(), ptr::from_mut(&mut parsed).cast()),
                0
            );
            assert!(parsed == key);
            let invalid: Vec<u16> = "{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 4294967296"
                .encode_utf16()
                .chain([0])
                .collect();
            assert_eq!(
                PSPropertyKeyFromString(invalid.as_ptr(), ptr::from_mut(&mut parsed).cast()),
                INVALID
            );
            assert!(parsed == Key::new(0, 0));
        }
    }

    #[test]
    fn canonical_names_round_trip_through_propsys_exports() {
        type GetKey = unsafe extern "win64" fn(*const u16, *mut u8) -> i32;
        type GetName = unsafe extern "win64" fn(*const u8, *mut usize) -> i32;
        let dll: Vec<u16> = "propsys.dll".encode_utf16().chain([0]).collect();
        unsafe {
            let module = crate::kernel32::LoadLibraryW(dll.as_ptr());
            assert_ne!(module, 0);
            let key = crate::kernel32::GetProcAddress(
                module,
                c"PSGetPropertyKeyFromName".as_ptr().cast(),
            );
            let name = crate::kernel32::GetProcAddress(
                module,
                c"PSGetNameFromPropertyKey".as_ptr().cast(),
            );
            assert_ne!(key, 0);
            assert_ne!(name, 0);
            let get_key: GetKey = std::mem::transmute(key);
            let get_name: GetName = std::mem::transmute(name);
            let mut bytes = [0u8; 20];
            let mut result = 0;
            for (expected, name) in CANONICAL_NAMES {
                let input: Vec<u16> = name
                    .to_ascii_lowercase()
                    .encode_utf16()
                    .chain([0])
                    .collect();
                assert_eq!(get_key(input.as_ptr(), bytes.as_mut_ptr()), 0);
                assert!(bytes.as_ptr().cast::<Key>().read_unaligned() == *expected);
                assert_eq!(get_name(bytes.as_ptr(), &mut result), 0);
                assert_eq!(
                    mead_rt::wide_to_string(result as *const u16).as_deref(),
                    Some(*name)
                );
                super::super::CoTaskMemFree(result as *mut u8);
            }
            assert_eq!(get_name([0; 20].as_ptr(), &mut result), ELEMENT_NOT_FOUND);
            assert_eq!(result, 0);
        }
    }

    #[test]
    fn property_capabilities_share_store_identity_and_ownership() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let mut capability = 0;
        unsafe {
            assert_eq!(
                open(
                    &path.to_string_lossy(),
                    CAPABILITIES.to_le_bytes().as_ptr(),
                    &mut capability
                ),
                0
            );
            let capability = capability as *const Capabilities;
            let table = (*capability).table;
            let writable: unsafe extern "win64" fn(*const Capabilities, *const Key) -> i32 =
                std::mem::transmute(table.0[3]);
            assert_eq!(writable(capability, &Key::new(STORAGE, 12)), 1);
            assert_eq!(writable(capability, ptr::null()), POINTER);
            let mut identity = 0;
            let mut store = 0;
            assert_eq!(capabilities_query(capability, &UNKNOWN, &mut identity), 0);
            assert_eq!(
                capabilities_query(capability, &PROPERTY_STORE, &mut store),
                0
            );
            assert_eq!(identity, store);
            assert_ne!(store, capability as usize);
            assert_eq!(capabilities_release(capability), 2);
            assert_eq!(release(identity as *mut Store), 1);
            assert_eq!(release(store as *mut Store), 0);
        }
    }

    #[test]
    fn shell_property_store_returns_typed_filesystem_values() {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let path: Vec<u16> = file.to_string_lossy().encode_utf16().chain([0]).collect();
        let iid = PROPERTY_STORE.to_le_bytes();
        let mut object = 0;
        unsafe {
            assert_eq!(
                SHGetPropertyStoreFromParsingName(path.as_ptr(), 0, 0, iid.as_ptr(), &mut object),
                0
            );
            let store = &*(object as *const Store);
            let mut entries = 0;
            assert_eq!(count(store, &mut entries), 0);
            assert!(entries >= 6);
            let mut key = Key::new(0, 0);
            let mut variant = [0u8; 24];
            let mut value_types = Vec::new();
            for index in 0..entries {
                assert_eq!(at(store, index, &mut key), 0);
                assert_eq!(get(store, &key, variant.as_mut_ptr()), 0);
                value_types.push(u16::from_le_bytes(variant[..2].try_into().unwrap()));
                assert_eq!(super::super::PropVariantClear(variant.as_mut_ptr()), 0);
                assert_eq!(variant, [0; 24]);
            }
            assert!(value_types.contains(&64));
            assert_eq!(get(store, &Key::new(STORAGE, 12), variant.as_mut_ptr()), 0);
            assert_eq!(u16::from_le_bytes(variant[..2].try_into().unwrap()), 21);
            assert_eq!(
                u64::from_le_bytes(variant[8..16].try_into().unwrap()),
                file.metadata().unwrap().len()
            );
            assert_eq!(get(store, &Key::new(0, 0), variant.as_mut_ptr()), 0);
            assert_eq!(variant, [0; 24]);
            assert_eq!(commit(store), READ_ONLY);
            assert_eq!(release(object as *mut Store), 0);

            let item_iid = 0xfe7bc361e2a155bc42eee71843826d1eu128.to_le_bytes();
            let mut item = 0;
            assert_eq!(
                super::super::file_dialog::item_from_path(
                    path.as_ptr(),
                    item_iid.as_ptr(),
                    &mut item
                ),
                0
            );
            let table = *(item as *const *const usize);
            type Bind =
                unsafe extern "win64" fn(usize, usize, *const u8, *const u8, *mut usize) -> i32;
            let bind: Bind = std::mem::transmute(table.add(3).read());
            let handler = 0x86f5521091abc8a4439c15230384e1a4u128.to_le_bytes();
            assert_eq!(
                bind(item, 0, handler.as_ptr(), iid.as_ptr(), &mut object),
                0
            );
            let item_release: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(table.add(2).read());
            assert_eq!(item_release(item), 0);
            let store = &*(object as *const Store);
            let filename = Key::new(0xb98e24d9c75987bd4806f75a41cf5ae0, 100);
            assert_eq!(get(store, &filename, variant.as_mut_ptr()), 0);
            let value = u64::from_le_bytes(variant[8..16].try_into().unwrap()) as *const u16;
            assert_eq!(
                mead_rt::wide_to_string(value).as_deref(),
                Some("Cargo.toml")
            );
            assert_eq!(super::super::PropVariantClear(variant.as_mut_ptr()), 0);
            assert_eq!(release(object as *mut Store), 0);
        }
    }
}
