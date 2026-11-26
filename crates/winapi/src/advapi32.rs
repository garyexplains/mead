//! advapi32 — ETW providers plus mead's self-contained Win32 Registry store.
//!
//! Linux guests share a host-backed registry. Open HKEY handles are process-local.

#[cfg(target_os = "linux")]
mod registry_file;
#[cfg(target_os = "linux")]
pub(crate) mod group_policy;

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use mead_rt as rt;

#[cfg(windows)]
macro_rules! native_account_lookup {
    ($name:ident($($argument:ident: $ty:ty),+)) => {
        pub unsafe extern "win64" fn $name($($argument: $ty),+) -> i32 {
            #[link(name = "advapi32")]
            unsafe extern "system" {
                #[link_name = stringify!($name)]
                fn native_lookup($($argument: $ty),+) -> i32;
            }
            let result = unsafe { native_lookup($($argument),+) };
            if result == 0 {
                rt::set_guest_last_error(
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32,
                );
            }
            result
        }
    };
}

#[cfg(windows)]
native_account_lookup!(LookupAccountSidW(
    system: *const u16, sid: *const u8, name: *mut u16, name_size: *mut u32,
    domain: *mut u16, domain_size: *mut u32, use_type: *mut u32
));
#[cfg(windows)]
native_account_lookup!(LookupAccountSidA(
    system: *const u8, sid: *const u8, name: *mut u8, name_size: *mut u32,
    domain: *mut u8, domain_size: *mut u32, use_type: *mut u32
));
#[cfg(windows)]
native_account_lookup!(LookupAccountNameW(
    system: *const u16, name: *const u16, sid: *mut u8, sid_size: *mut u32,
    domain: *mut u16, domain_size: *mut u32, use_type: *mut u32
));
#[cfg(windows)]
native_account_lookup!(LookupAccountNameA(
    system: *const u8, name: *const u8, sid: *mut u8, sid_size: *mut u32,
    domain: *mut u8, domain_size: *mut u32, use_type: *mut u32
));

/// Base handle for open registry keys allocated by mead.
const REG_KEY_BASE: usize = 0x8001_0000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegValue {
    kind: u32,
    bytes: Vec<u8>,
}

/// Open `HKEY` handle → normalized key path (e.g. `"HKCU\\software\\mead"`).
static OPEN_KEYS: LazyLock<Mutex<HashMap<usize, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Normalized key path → (lowercase value name → typed value).
type Registry = HashMap<String, HashMap<String, RegValue>>;

#[cfg(target_os = "linux")]
const WINDOWS_FONTS: &str = r"HKLM\software\microsoft\windows nt\currentversion\fonts";

fn with_registry<T>(
    write: bool,
    operation: impl FnOnce(&mut Registry) -> Result<T, i32>,
) -> Result<T, i32> {
    #[cfg(target_os = "linux")]
    return registry_file::access(write, |store| {
        if !write {
            // Keep the system TCP/IP key available to registry watchers on
            // existing prefixes as well as newly initialized ones.
            store.entry(TCPIP_PARAMETERS.into()).or_default();
            // Windows enumerates installed font names and filenames through this key.
            let fonts = crate::user32::linux_fonts::fonts();
            if !fonts.is_empty() {
                let values = store.entry(WINDOWS_FONTS.into())
                    .or_default();
                for font in fonts {
                    let name = format!("{} (TrueType)", font.metadata.full_name);
                    if !values.contains_key(&name.to_ascii_lowercase()) {
                        values.entry(name).or_insert_with(|| RegValue {
                            kind: 1, // REG_SZ
                            bytes: font.filename.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
                        });
                    }
                }
            }
        }
        operation(store)
    });
    #[cfg(not(target_os = "linux"))]
    {
        static STORE: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::new()));
        let _ = write;
        operation(&mut STORE.lock().unwrap())
    }
}

#[cfg(target_os = "linux")]
const TCPIP_PARAMETERS: &str = r"HKLM\system\currentcontrolset\services\tcpip\parameters";

#[cfg(target_os = "linux")]
fn add_tcpip_defaults(values: &mut HashMap<String, RegValue>) {
    let config = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let mut servers = Vec::new();
    let mut search = Vec::new();
    for line in config.lines() {
        let mut fields = line.split(['#', ';']).next().unwrap_or("").split_whitespace();
        match fields.next() {
            Some("nameserver") => servers.extend(fields.take(1)),
            Some("search") => search = fields.collect(),
            Some("domain") => search = fields.take(1).collect(),
            _ => {}
        }
    }
    for (name, value) in [("nameserver", servers.join(" ")), ("searchlist", search.join(","))] {
        if !value.is_empty() {
            values.entry(name.into()).or_insert_with(|| RegValue {
                kind: 1,
                bytes: value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
            });
        }
    }
}

#[cfg(target_os = "linux")]
const WINDOWS_CURRENT_VERSION: &str = r"HKLM\software\microsoft\windows\currentversion";

#[cfg(target_os = "linux")]
fn windows_directory_value(name: &str) -> Option<RegValue> {
    let path = match name {
        "programfilesdir" => crate::storage::PROGRAM_FILES,
        "commonfilesdir" => r"C:\Program Files\Common Files",
        _ => return None,
    };
    Some(RegValue {
        kind: 1, // REG_SZ
        bytes: path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
    })
}

#[cfg(target_os = "linux")]
fn initial_registry() -> Registry {
    HashMap::from([(
        WINDOWS_CURRENT_VERSION.into(),
        ["programfilesdir", "commonfilesdir"].into_iter()
            .filter_map(|name| windows_directory_value(name).map(|value| (name.into(), value)))
            .collect(),
    )])
}

fn create_key(store: &mut Registry, path: &str) -> bool {
    let existed = store.contains_key(path);
    let mut prefix = path;
    while let Some((parent, _)) = prefix.rsplit_once('\\') {
        store.entry(prefix.to_owned()).or_default();
        prefix = parent;
    }
    store.entry(prefix.to_owned()).or_default();
    existed
}

#[cfg(target_os = "linux")]
fn installer_key(path: &str) -> String {
    path.split_once('\\').map_or_else(|| path.to_owned(), |(hive, subkey)| {
        format!("{hive}\\{}", subkey.to_ascii_lowercase())
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn registry_values(path: &str, names: &[&str]) -> Result<Vec<Option<(u32, Vec<u8>)>>, i32> {
    let path = installer_key(path);
    with_registry(false, |store| {
        let key = store.get(&path);
        Ok(names.iter().map(|name| {
            let value = key?.get(&name.to_ascii_lowercase())?;
            Some((value.kind, value.bytes.clone()))
        }).collect())
    })
}

#[cfg(target_os = "linux")]
pub fn installer_registry_string(path: &str, name: &str) -> std::io::Result<Option<String>> {
    with_registry(false, |store| {
        let value = store.get(&installer_key(path))
            .and_then(|values| values.get(&name.to_ascii_lowercase()));
        Ok(value.filter(|value| matches!(value.kind, 1 | 2)).map(|value| {
            let units: Vec<_> = value.bytes.chunks_exact(2)
                .map(|word| u16::from_le_bytes([word[0], word[1]]))
                .take_while(|&unit| unit != 0).collect();
            String::from_utf16_lossy(&units)
        }))
    }).map_err(|status| std::io::Error::other(format!("Mead registry read failed ({status})")))
}

#[cfg(target_os = "linux")]
pub fn installer_registry_write_strings(entries: Vec<(String, String, String)>) -> std::io::Result<()> {
    with_registry(true, |store| {
        for (path, name, text) in entries {
            let path = installer_key(&path);
            create_key(store, &path);
            let bytes = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            store.get_mut(&path).unwrap().insert(name.to_ascii_lowercase(), RegValue { kind: 1, bytes });
        }
        Ok(())
    }).map_err(|status| std::io::Error::other(format!("Mead registry write failed ({status})")))
}

#[cfg(target_os = "linux")]
pub(crate) fn remove_registry_value(path: &str, name: &str) -> Result<(), i32> {
    let path = installer_key(path);
    with_registry(true, |store| {
        if let Some(values) = store.get_mut(&path) {
            values.remove(&name.to_ascii_lowercase());
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
pub enum InstallerRegistryValue {
    String(String),
    Dword(u32),
}

#[cfg(target_os = "linux")]
pub fn installer_registry_write(
    entries: Vec<(String, Option<(String, InstallerRegistryValue)>)>,
) -> std::io::Result<()> {
    with_registry(true, |store| {
        for (path, entry) in entries {
            let path = installer_key(&path);
            create_key(store, &path);
            if let Some((name, value)) = entry {
                let value = match value {
                    InstallerRegistryValue::String(text) => RegValue {
                        kind: 1,
                        bytes: text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
                    },
                    InstallerRegistryValue::Dword(number) => RegValue {
                        kind: 4, bytes: number.to_le_bytes().to_vec(),
                    },
                };
                store.get_mut(&path).unwrap().insert(name.to_ascii_lowercase(), value);
            }
        }
        Ok(())
    }).map_err(|status| std::io::Error::other(format!("Mead registry write failed ({status})")))
}

#[cfg(target_os = "linux")]
pub fn installer_add_source(product: &str, kind: &str, source: String, index: u32) -> u32 {
    with_registry(true, |store| {
        if !store.get(&installer_key(product)).is_some_and(|values| values.contains_key("upgradecode")) {
            return Err(1605);
        }
        let path = installer_key(&format!(r"{product}\SourceList\{kind}"));
        create_key(store, &path);
        let values = store.get_mut(&path).unwrap();
        let count = values.len() as u32;
        let position = if index == 0 { count + 1 } else { index.min(count + 1) };
        for number in (position..=count).rev() {
            if let Some(value) = values.remove(&number.to_string()) {
                values.insert((number + 1).to_string(), value);
            }
        }
        let bytes = source.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        values.insert(position.to_string(), RegValue { kind: 2, bytes });
        Ok(0)
    }).unwrap_or_else(|status| status) as u32
}

#[cfg(target_os = "linux")]
pub fn installer_registry_children(path: &str) -> std::io::Result<Vec<String>> {
    let prefix = format!("{}\\", installer_key(path));
    with_registry(false, |store| {
        let children: std::collections::BTreeSet<_> = store.keys()
            .filter_map(|path| path.strip_prefix(&prefix)?.split('\\').next())
            .map(str::to_owned).collect();
        Ok(children.into_iter().collect())
    }).map_err(|status| std::io::Error::other(format!("Mead registry read failed ({status})")))
}

static NEXT_HKEY: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(REG_KEY_BASE);

fn resolve_key_path(parent: usize, subkey: *const u16) -> String {
    let base = match parent {
        0x8000_0000 | 0xFFFF_FFFF_8000_0000 => String::from("HKCR"),
        0x8000_0001 | 0xFFFF_FFFF_8000_0001 => String::from("HKCU"),
        0x8000_0002 | 0xFFFF_FFFF_8000_0002 => String::from("HKLM"),
        0x8000_0003 | 0xFFFF_FFFF_8000_0003 => String::from("HKU"),
        other => OPEN_KEYS
            .lock()
            .unwrap()
            .get(&other)
            .cloned()
            .unwrap_or_else(|| format!("HKEY_{other:X}")),
    };
    let sub = unsafe { rt::wide_to_string(subkey) }
        .unwrap_or_default()
        .trim_matches('\\')
        .to_ascii_lowercase();
    if sub.is_empty() {
        base
    } else {
        format!("{base}\\{sub}")
    }
}

fn allocate_key_handle(path: String) -> usize {
    let handle = NEXT_HKEY.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    OPEN_KEYS.lock().unwrap().insert(handle, path);
    handle
}

mod etw;
pub use etw::{
    EventActivityIdControl, EventEnabled, EventProviderEnabled, EventRegister, EventSetInformation, EventUnregister,
    EventWrite, EventWriteEx, EventWriteString, EventWriteTransfer,
    local_etw_trace_enabled, register_etw_provider,
};

pub unsafe extern "win64" fn RegOpenKeyW(
    parent: usize,
    subkey: *const u16,
    result: *mut usize,
) -> i32 {
    let path = resolve_key_path(parent, subkey);
    let handle = allocate_key_handle(path);
    if !result.is_null() {
        unsafe { *result = handle };
    }
    rt::set_guest_last_error(0);
    0 // ERROR_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn open_existing_key(
    parent: usize, subkey: *const u16, result: *mut usize,
) -> i32 {
    if result.is_null() {
        return 87;
    }
    let path = resolve_key_path(parent, subkey);
    if !matches!(path.as_str(), "HKLM" | "HKCU" | "HKCR" | "HKU") {
        let prefix = format!("{path}\\");
        match with_registry(false, |store| {
            Ok(store.contains_key(&path) || store.keys().any(|child| child.starts_with(&prefix)))
        }) {
            Ok(true) => {}
            Ok(false) => return 2,
            Err(status) => return status,
        }
    }
    let handle = allocate_key_handle(path);
    unsafe { result.write_unaligned(handle) };
    0
}

pub unsafe extern "win64" fn RegOpenKeyExW(
    parent: usize,
    subkey: *const u16,
    _options: u32,
    _desired: u32,
    result: *mut usize,
) -> i32 {
    RegOpenKeyW(parent, subkey, result)
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn RegCreateKeyExW(
    parent: usize,
    subkey: *const u16,
    _reserved: u32,
    _class: *const u16,
    _options: u32,
    _desired: u32,
    _security: *const u8,
    result: *mut usize,
    disposition: *mut u32,
) -> i32 {
    let path = resolve_key_path(parent, subkey);
    let existed = match with_registry(true, |store| Ok(create_key(store, &path))) {
        Ok(existed) => existed,
        Err(status) => return status,
    };
    let handle = allocate_key_handle(path);
    if !result.is_null() {
        unsafe { *result = handle };
    }
    if !disposition.is_null() {
        // REG_CREATED_NEW_KEY = 1, REG_OPENED_EXISTING_KEY = 2
        unsafe { *disposition = if existed { 2 } else { 1 } };
    }
    rt::set_guest_last_error(0);
    0 // ERROR_SUCCESS
}

pub unsafe extern "win64" fn RegCreateKeyW(
    parent: usize,
    subkey: *const u16,
    result: *mut usize,
) -> i32 {
    RegCreateKeyExW(
        parent,
        subkey,
        0,
        std::ptr::null(),
        0,
        0,
        std::ptr::null(),
        result,
        std::ptr::null_mut(),
    )
}

pub unsafe extern "win64" fn RegSetValueExW(
    key: usize,
    value_name: *const u16,
    _reserved: u32,
    kind: u32,
    data: *const u8,
    size: u32,
) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    let name = unsafe { rt::wide_to_string(value_name) }
        .unwrap_or_default()
        .to_ascii_lowercase();
    let bytes = if data.is_null() || size == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data, size as usize).to_vec() }
    };
    if let Err(status) = with_registry(true, |store| {
        create_key(store, &path);
        store
            .get_mut(&path)
            .unwrap()
            .insert(name, RegValue { kind, bytes });
        Ok(())
    }) {
        return status;
    }
    rt::set_guest_last_error(0);
    0 // ERROR_SUCCESS
}

pub unsafe extern "win64" fn RegQueryValueExW(
    key: usize,
    value_name: *const u16,
    _reserved: *mut u32,
    kind_out: *mut u32,
    data_out: *mut u8,
    size_inout: *mut u32,
) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    let name = unsafe { rt::wide_to_string(value_name) }
        .unwrap_or_default()
        .to_ascii_lowercase();
    let val = match with_registry(false, |store| {
        #[cfg(target_os = "linux")]
        if path == TCPIP_PARAMETERS && matches!(name.as_str(), "nameserver" | "searchlist") {
            add_tcpip_defaults(store.entry(path.clone()).or_default());
        }
        let value = store.get(&path).and_then(|values| values.get(&name)).cloned();
        #[cfg(target_os = "linux")]
        let value = value.or_else(|| {
            if path == WINDOWS_CURRENT_VERSION {
                windows_directory_value(&name)
            } else if path == WINDOWS_FONTS {
                store.get(&path)?.iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(&name))
                    .map(|(_, value)| value.clone())
            } else {
                None
            }
        });
        value.ok_or(2)
    }) {
        Ok(value) => value,
        Err(status) => return status,
    };
    if !kind_out.is_null() {
        unsafe { *kind_out = val.kind };
    }
    let needed = val.bytes.len() as u32;
    if size_inout.is_null() {
        return 0;
    }
    let capacity = unsafe { *size_inout };
    unsafe { *size_inout = needed };
    if data_out.is_null() {
        return 0;
    }
    if capacity < needed {
        return 234; // ERROR_MORE_DATA
    }
    unsafe {
        std::ptr::copy_nonoverlapping(val.bytes.as_ptr(), data_out, val.bytes.len());
    }
    0 // ERROR_SUCCESS
}

pub unsafe extern "win64" fn RegGetValueW(
    key: usize,
    subkey: *const u16,
    value_name: *const u16,
    _flags: u32,
    kind_out: *mut u32,
    data_out: *mut u8,
    size_inout: *mut u32,
) -> i32 {
    let path = resolve_key_path(key, subkey);
    let temp_key = allocate_key_handle(path);
    let status = RegQueryValueExW(
        temp_key,
        value_name,
        std::ptr::null_mut(),
        kind_out,
        data_out,
        size_inout,
    );
    let _ = RegCloseKey(temp_key);
    status
}

pub unsafe extern "win64" fn RegDeleteValueW(key: usize, value_name: *const u16) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    let name = unsafe { rt::wide_to_string(value_name) }
        .unwrap_or_default()
        .to_ascii_lowercase();
    with_registry(true, |store| {
        store
            .get_mut(&path)
            .and_then(|values| values.remove(&name))
            .ok_or(2)
    })
    .map_or_else(|status| status, |_| 0)
}

pub extern "win64" fn RegCloseKey(handle: usize) -> i32 {
    OPEN_KEYS.lock().unwrap().remove(&handle);
    0 // ERROR_SUCCESS
}

#[cfg(target_os = "linux")]
fn registry_watch_snapshot(
    path: &str, recursive: bool, filter: u32,
) -> Result<(bool, Registry), i32> {
    registry_file::access(false, |store| {
        if path == TCPIP_PARAMETERS || recursive && TCPIP_PARAMETERS.strip_prefix(path)
            .is_some_and(|suffix| suffix.starts_with('\\'))
        {
            add_tcpip_defaults(store.entry(TCPIP_PARAMETERS.into()).or_default());
        }
        let mut snapshot = Registry::new();
        for (key, values) in store.iter() {
            let child = key.strip_prefix(path).and_then(|suffix| suffix.strip_prefix('\\'));
            let direct_child = child.is_some_and(|suffix| !suffix.contains('\\'));
            let watch_values = filter & 4 != 0 && (key == path || recursive && child.is_some());
            let watch_names = filter & 1 != 0 && (direct_child || recursive && child.is_some());
            if watch_values || watch_names {
                snapshot.insert(key.clone(), if watch_values { values.clone() } else { HashMap::new() });
            }
        }
        Ok((store.contains_key(path), snapshot))
    })
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RegNotifyChangeKeyValue(
    key: usize, subtree: i32, filter: u32, event: usize, asynchronous: i32,
) -> i32 {
    const THREAD_AGNOSTIC: u32 = 0x1000_0000;
    // Attribute and security bits are accepted. The registry currently
    // models key existence and values, so those are the changes it emits.
    const SUPPORTED: u32 = 0xf;
    if filter & SUPPORTED == 0 || filter & !(SUPPORTED | THREAD_AGNOSTIC) != 0 {
        return 87;
    }
    let predefined = matches!(key as u32, 0x8000_0000..=0x8000_0003)
        && (key == key as u32 as usize || key == key as u32 as i32 as isize as usize);
    if !predefined && !OPEN_KEYS.lock().unwrap().contains_key(&key) {
        return 6;
    }
    let path = resolve_key_path(key, std::ptr::null());
    let snapshot = match registry_watch_snapshot(&path, subtree != 0, filter) {
        Ok(snapshot) => snapshot,
        Err(error) => return error,
    };
    let wait = move || loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if !predefined && !OPEN_KEYS.lock().unwrap().contains_key(&key) {
            return 0;
        }
        match registry_watch_snapshot(&path, subtree != 0, filter) {
            Ok(current) if current == snapshot => {}
            Ok(_) => return 0,
            Err(error) => return error,
        }
    };
    if asynchronous == 0 {
        return wait();
    }
    let event = match crate::sync::duplicate_event_for_signal(event) {
        Ok(event) => event,
        Err(error) => return error as i32,
    };
    crate::sync::ResetEvent(event);
    if std::thread::Builder::new().name("mead-registry-watch".into()).spawn(move || {
        let _ = wait();
        crate::sync::SetEvent(event);
        crate::storage::CloseHandle(event);
    }).is_err() {
        crate::storage::CloseHandle(event);
        return 8;
    }
    0
}

pub unsafe extern "win64" fn RegSetKeyValueW(
    key: usize,
    subkey: *const u16,
    value_name: *const u16,
    kind: u32,
    data: *const u8,
    size: u32,
) -> i32 {
    let path = resolve_key_path(key, subkey);
    let temp = allocate_key_handle(path);
    let rc = RegSetValueExW(temp, value_name, 0, kind, data, size);
    let _ = RegCloseKey(temp);
    rc
}

pub extern "win64" fn RegQueryInfoKeyW(
    key: usize,
    class: *mut u16,
    cch_class: *mut u32,
    _reserved: *mut u32,
    subkeys: *mut u32,
    max_subkey_len: *mut u32,
    max_class_len: *mut u32,
    values: *mut u32,
    max_value_name_len: *mut u32,
    max_value_len: *mut u32,
    sec_desc: *mut u32,
    last_write: *mut u8,
) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    with_registry(false, |store| {
        let prefix = format!("{path}\\");
        let children: std::collections::HashSet<_> = store.keys()
            .filter_map(|name| name.strip_prefix(&prefix).and_then(|name| name.split('\\').next()))
            .collect();
        let entries = store.get(&path);
        for (output, value) in [
            (subkeys, children.len()),
            (max_subkey_len, children.iter().map(|name| name.encode_utf16().count()).max().unwrap_or(0)),
            (max_class_len, 0),
            (values, entries.map_or(0, HashMap::len)),
            (max_value_name_len, entries.into_iter().flat_map(|values| values.keys())
                .map(|name| name.encode_utf16().count()).max().unwrap_or(0)),
            (max_value_len, entries.into_iter().flat_map(|values| values.values())
                .map(|value| value.bytes.len()).max().unwrap_or(0)),
            (sec_desc, 0),
        ] {
            if !output.is_null() {
                unsafe { output.write_unaligned(value as u32) };
            }
        }
        if !cch_class.is_null() {
            if !class.is_null() && unsafe { cch_class.read_unaligned() } != 0 {
                unsafe { class.write_unaligned(0) };
            }
            unsafe { cch_class.write_unaligned(0) };
        }
        if !last_write.is_null() {
            unsafe { last_write.cast::<u64>().write_unaligned(0) };
        }
        Ok(0)
    }).unwrap_or_else(|status| status)
}

pub extern "win64" fn RegDeleteKeyExW(
    key: usize,
    subkey: *const u16,
    _sam_desired: u32,
    _reserved: u32,
) -> i32 {
    let path = resolve_key_path(key, subkey);
    if path == resolve_key_path(key, std::ptr::null()) {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let prefix = format!("{path}\\");
    with_registry(true, |store| {
        if store.keys().any(|child| child.starts_with(&prefix)) {
            return Err(5); // ERROR_ACCESS_DENIED
        }
        store.remove(&path).ok_or(2)
    })
    .map_or_else(|status| status, |_| 0)
}

pub extern "win64" fn RegEnumValueW(
    key: usize,
    index: u32,
    value_name: *mut u16,
    cch_value_name: *mut u32,
    _reserved: *mut u32,
    kind: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    if value_name.is_null() || cch_value_name.is_null() || (!data.is_null() && cb_data.is_null()) {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let path = resolve_key_path(key, std::ptr::null());
    with_registry(false, |store| {
        let values = store.get(&path).ok_or(259)?;
        let mut values: Vec<_> = values.iter().collect();
        values.sort_unstable_by_key(|&(name, _)| name);
        let &(name, value) = values.get(index as usize).ok_or(259)?;
        if path.ends_with(r"\fonts") && std::env::var_os("MEAD_TRACE_FONTS").is_some() {
            rt::log(format_args!("RegEnumValueW({path:?}, {index}) -> {name:?}"));
        }
        let units: Vec<_> = name.encode_utf16().chain([0]).collect();
        if unsafe { cch_value_name.read_unaligned() } < units.len() as u32 {
            return Err(234); // ERROR_MORE_DATA
        }
        unsafe {
            for (offset, unit) in units.iter().enumerate() {
                value_name.add(offset).write_unaligned(*unit);
            }
            cch_value_name.write_unaligned(units.len() as u32 - 1);
            if !kind.is_null() {
                kind.write_unaligned(value.kind);
            }
            if !cb_data.is_null() {
                let capacity = cb_data.read_unaligned();
                cb_data.write_unaligned(value.bytes.len() as u32);
                if !data.is_null() {
                    if (capacity as usize) < value.bytes.len() {
                        return Err(234);
                    }
                    data.copy_from_nonoverlapping(value.bytes.as_ptr(), value.bytes.len());
                }
            }
        }
        Ok(0)
    }).unwrap_or_else(|status| status)
}

#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {
    #[link_name = "DecryptFileW"]
    fn host_decrypt_file(file: *const u16, reserved: u32) -> i32;
    #[link_name = "EncryptFileW"]
    fn host_encrypt_file(file: *const u16) -> i32;
    #[link_name = "FileEncryptionStatusW"]
    fn host_file_encryption_status(file: *const u16, status: *mut u32) -> i32;
    #[link_name = "DuplicateEncryptionInfoFile"]
    fn host_duplicate_encryption_info(
        source: *const u16, destination: *const u16, disposition: u32,
        attributes: u32, security: *const u8,
    ) -> u32;
}

#[cfg(not(windows))]
unsafe fn guest_efs_path_exists(file: *const u16) -> bool {
    let path = unsafe { rt::wide_to_string(file) }.unwrap_or_default();
    match crate::storage::host_path(&path).and_then(std::fs::metadata) {
        Ok(_) => true,
        Err(error) => {
            rt::set_guest_last_error(crate::storage::file_error(&error));
            false
        }
    }
}

pub unsafe extern "win64" fn EncryptFileW(file: *const u16) -> i32 {
    if file.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_encrypt_file(file) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        if unsafe { guest_efs_path_exists(file) } {
            rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
        }
        0
    }
}

pub unsafe extern "win64" fn EncryptFileA(file: *const u8) -> i32 {
    let path = unsafe { crate::storage::ansi_path(file) };
    unsafe { EncryptFileW(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

pub unsafe extern "win64" fn DecryptFileA(file: *const u8, reserved: u32) -> i32 {
    let path = unsafe { crate::storage::ansi_path(file) };
    unsafe { DecryptFileW(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), reserved) }
}

pub unsafe extern "win64" fn FileEncryptionStatusA(file: *const u8, status: *mut u32) -> i32 {
    let path = unsafe { crate::storage::ansi_path(file) };
    unsafe { FileEncryptionStatusW(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), status) }
}

pub unsafe extern "win64" fn FileEncryptionStatusW(file: *const u16, status: *mut u32) -> i32 {
    if file.is_null() || status.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_file_encryption_status(file, status) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        if !unsafe { guest_efs_path_exists(file) } {
            return 0;
        }
        unsafe { status.write_unaligned(6) }; // FILE_SYSTEM_NOT_SUPPORT
        1
    }
}

pub unsafe extern "win64" fn DecryptFileW(file: *const u16, reserved: u32) -> i32 {
    if file.is_null() || reserved != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_decrypt_file(file, reserved) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        // An existing file needs no change on a backend without EFS.
        i32::from(unsafe { guest_efs_path_exists(file) })
    }
}

pub unsafe extern "win64" fn DuplicateEncryptionInfoFile(
    source: *const u16,
    destination: *const u16,
    disposition: u32,
    attributes: u32,
    security: *const u8,
) -> u32 {
    if source.is_null() || destination.is_null() {
        return 87;
    }
    #[cfg(windows)]
    return unsafe { host_duplicate_encryption_info(source, destination, disposition, attributes, security) };
    #[cfg(not(windows))]
    {
        let _ = (disposition, attributes, security);
        50 // ERROR_NOT_SUPPORTED
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn efs_exports_report_unencrypted_files_and_unsupported_metadata() {
    let path: Vec<_> = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")
        .encode_utf16().chain([0]).collect();
    unsafe {
        let mut status = 0;
        assert_eq!(FileEncryptionStatusW(path.as_ptr(), &mut status), 1);
        assert_eq!(status, 6);
        assert_eq!(EncryptFileW(path.as_ptr()), 0);
        assert_eq!(rt::guest_last_error(), 50);
        assert_eq!(DecryptFileW(path.as_ptr(), 0), 1);
        assert_eq!(DecryptFileW(path.as_ptr(), 1), 0);
        assert_eq!(rt::guest_last_error(), 87);
        assert_eq!(DuplicateEncryptionInfoFile(path.as_ptr(), path.as_ptr(), 2, 0, std::ptr::null()), 50);
    }
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn RegEnumKeyExW(
    key: usize,
    index: u32,
    name: *mut u16,
    cch_name: *mut u32,
    _reserved: *mut u32,
    class: *mut u16,
    cch_class: *mut u32,
    last_write: *mut u8,
) -> i32 {
    if name.is_null() || cch_name.is_null() { return 87; }
    let parent = resolve_key_path(key, std::ptr::null());
    with_registry(false, |store| {
        let prefix = format!("{parent}\\");
        let children: std::collections::BTreeSet<_> = store.keys()
            .filter_map(|path| path.strip_prefix(&prefix)?.split('\\').next())
            .collect();
        let selected = children.into_iter().nth(index as usize).ok_or(259)?;
        let wide: Vec<_> = selected.encode_utf16().collect();
        if unsafe { cch_name.read_unaligned() } as usize <= wide.len() { return Err(234); }
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), name, wide.len());
            name.add(wide.len()).write_unaligned(0);
            cch_name.write_unaligned(wide.len() as u32);
            if !cch_class.is_null() {
                if !class.is_null() && cch_class.read_unaligned() != 0 { class.write_unaligned(0); }
                cch_class.write_unaligned(0);
            }
            if !last_write.is_null() { last_write.cast::<u64>().write_unaligned(0); }
        }
        Ok(0)
    }).unwrap_or_else(|status| status)
}

pub unsafe extern "win64" fn GetFileSecurityW(
    _file_name: *const u16,
    _requested_info: u32,
    _security_descriptor: *mut u8,
    _length: u32,
    needed: *mut u32,
) -> i32 {
    if !needed.is_null() {
        needed.write(0);
    }
    0
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn GetSecurityDescriptorOwner(
    _security_descriptor: *const u8,
    owner: *mut usize,
    owner_defaulted: *mut i32,
) -> i32 {
    if !owner.is_null() {
        owner.write(0);
    }
    if !owner_defaulted.is_null() {
        owner_defaulted.write(0);
    }
    1
}

pub extern "win64" fn RevertToSelf() -> i32 {
    #[cfg(target_os = "linux")]
    return unsafe { crate::kernel32::linux_tokens::SetThreadToken(std::ptr::null(), 0) };
    #[cfg(not(target_os = "linux"))]
    1
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_ansi;

#[cfg(target_os = "linux")]
static ALLOCATED_SIDS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<usize, Box<[u8]>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn AllocateAndInitializeSid(
    authority: *const [u8; 6], count: u8,
    first: u32, second: u32, third: u32, fourth: u32,
    fifth: u32, sixth: u32, seventh: u32, eighth: u32, output: *mut usize,
) -> i32 {
    if authority.is_null() || output.is_null() || count > 8 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let mut sid = Vec::with_capacity(8 + 4 * usize::from(count));
    sid.extend([1, count]);
    sid.extend(unsafe { authority.read_unaligned() });
    for value in [first,second,third,fourth,fifth,sixth,seventh,eighth].into_iter().take(count.into()) {
        sid.extend(value.to_le_bytes());
    }
    let sid = sid.into_boxed_slice();
    let address = sid.as_ptr() as usize;
    ALLOCATED_SIDS.lock().unwrap().insert(address, sid);
    unsafe { output.write_unaligned(address) };
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn FreeSid(sid: usize) -> usize {
    ALLOCATED_SIDS.lock().unwrap().remove(&sid);
    0
}

pub unsafe extern "win64" fn GetSidSubAuthorityCount(sid: *mut u8) -> *mut u8 {
    if sid.is_null() {
        std::ptr::null_mut()
    } else {
        unsafe { sid.add(1) }
    }
}

pub unsafe extern "win64" fn GetSidSubAuthority(sid: *mut u8, index: u32) -> *mut u32 {
    if sid.is_null() || index >= u32::from(unsafe { sid.add(1).read() }) {
        return std::ptr::null_mut();
    }
    unsafe { sid.add(8 + index as usize * 4).cast() }
}


#[cfg(target_os = "linux")]
static TOKEN_OBJECT_POLICY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

#[cfg(target_os = "linux")]
pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(OPEN_KEYS.lock().unwrap().keys().copied());
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetSecurityInfo(
    handle: usize,
    kind: u32,
    information: u32,
    _owner: *const u8,
    _group: *const u8,
    _dacl: *const u8,
    sacl: *const u8,
) -> u32 {
    if kind == 7 && information == 0x10 {
        return unsafe { crate::user32::linux_desktop::set_label(handle, sacl) };
    }
    if kind != 6 || information != 0x10 {
        if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
            rt::log(format_args!(
                "SetSecurityInfo(handle={handle:#x}, type={kind}, information={information:#x}) -> ERROR_NOT_SUPPORTED"
            ));
        }
        return 50;
    }
    let Some(token) = crate::kernel32::process_token(handle) else {
        return 6;
    };
    if token.access & 0x0008_0000 == 0 { // WRITE_OWNER
        return 5;
    }
    if !token.current_process {
        return 50;
    }
    let mut size_info = [0u32; 3];
    let mut ace = 0;
    if unsafe { security_descriptor::GetAclInformation(sacl, size_info.as_mut_ptr().cast(), 12, 2) } == 0
        || size_info[0] != 1
        || unsafe { security_descriptor::GetAce(sacl, 0, &mut ace) } == 0
    {
        return 1336;
    }
    let ace = ace as *const u8;
    if unsafe { ace.cast::<[u8; 4]>().read_unaligned() } != [0x11, 0, 20, 0] {
        return 1336;
    }
    let mask = unsafe { ace.add(4).cast::<u32>().read_unaligned() };
    let sid = unsafe { ace.add(8).cast::<[u8; 12]>().read_unaligned() };
    if mask & !7 != 0 {
        return 1336;
    }
    if sid != crate::kernel32::MEDIUM_INTEGRITY_SID {
        return 50;
    }
    TOKEN_OBJECT_POLICY.store(mask, std::sync::atomic::Ordering::Relaxed);
    rt::log(format_args!("SetSecurityInfo: current token object policy = {mask:#x}"));
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetSecurityInfo(
    handle: usize,
    kind: u32,
    information: u32,
    owner: *mut usize,
    group: *mut usize,
    dacl: *mut usize,
    sacl: *mut usize,
    descriptor: *mut usize,
) -> u32 {
    for output in [owner, group, dacl, sacl, descriptor] {
        if !output.is_null() {
            unsafe { output.write_unaligned(0) };
        }
    }
    if descriptor.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    const SE_KERNEL_OBJECT: u32 = 6;
    const LABEL_SECURITY_INFORMATION: u32 = 0x10;
    const READ_CONTROL: u32 = 0x0002_0000;
    if kind == SE_KERNEL_OBJECT && information == LABEL_SECURITY_INFORMATION {
        if let Some(token) = crate::kernel32::process_token(handle) {
            if token.access & READ_CONTROL == 0 {
                return 5;
            }

            // SECURITY_DESCRIPTOR_RELATIVE, ACL, then SYSTEM_MANDATORY_LABEL_ACE.
            let mut data = [0u8; 48];
            data[0] = 1;
            data[2..4].copy_from_slice(&0x8010u16.to_le_bytes()); // SELF_RELATIVE | SACL_PRESENT
            data[12..16].copy_from_slice(&20u32.to_le_bytes());
            data[20..28].copy_from_slice(&[2, 0, 28, 0, 1, 0, 0, 0]);
            data[28..32].copy_from_slice(&[0x11, 0, 20, 0]);
            let policy = if token.current_process {
                TOKEN_OBJECT_POLICY.load(std::sync::atomic::Ordering::Relaxed)
            } else {
                1 // NO_WRITE_UP
            };
            data[32..36].copy_from_slice(&policy.to_le_bytes());
            data[36..].copy_from_slice(&crate::kernel32::MEDIUM_INTEGRITY_SID);
            let address = crate::kernel32::LocalAlloc(0, data.len());
            if address == 0 {
                return 8;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), address as *mut u8, data.len());
                descriptor.write_unaligned(address);
                if !sacl.is_null() {
                    sacl.write_unaligned(address + 20);
                }
            }
            return 0;
        }
        if (0x6400_0000..0x6500_0000).contains(&handle) || handle == 0 {
            return 6;
        }
    }
    if let Some(status) = unsafe {
        crate::user32::linux_desktop::get_security(handle, kind, information, dacl, sacl, descriptor)
    } {
        return status;
    }
    rt::log(format_args!(
        "GetSecurityInfo(handle={handle:#X}, type={kind}, information={information:#X}) -> ERROR_NOT_SUPPORTED"
    ));
    50 // ERROR_NOT_SUPPORTED
}

#[cfg(all(test, target_os = "linux"))]
mod security_info_tests {
    use super::*;

    #[test]
    fn token_integrity_label_requires_read_control_and_returns_a_relative_sacl() {
        let mut token = 0;
        let mut sacl = 0;
        let mut descriptor = 0;
        let process = crate::kernel32::GetCurrentProcess();
        unsafe {
            assert_eq!(crate::kernel32::OpenProcessToken(process, 0x20000, &mut token), 1);
            let query = |token, sacl, descriptor| {
                GetSecurityInfo(
                    token, 6, 0x10, std::ptr::null_mut(), std::ptr::null_mut(),
                    std::ptr::null_mut(), sacl, descriptor,
                )
            };
            assert_eq!(query(token, &mut sacl, &mut descriptor), 0);
            assert_eq!(sacl, descriptor + 20);
            let header = (descriptor as *const [u8; 20]).read_unaligned();
            assert_eq!(&header[..4], &[1, 0, 0x10, 0x80]);
            assert_eq!(&header[12..16], &20u32.to_le_bytes());
            let acl = (sacl as *const [u8; 28]).read_unaligned();
            assert_eq!(&acl[..16], &[2, 0, 28, 0, 1, 0, 0, 0, 0x11, 0, 20, 0, 1, 0, 0, 0]);
            assert_eq!(&acl[16..], &crate::kernel32::MEDIUM_INTEGRITY_SID);
            assert_eq!(crate::kernel32::LocalFree(descriptor), 0);
            assert_eq!(crate::kernel32::close_process_token(token), Some(1));
            assert_eq!(query(token, &mut sacl, &mut descriptor), 6);
            assert_eq!((sacl, descriptor), (0, 0));
            assert_eq!(crate::kernel32::OpenProcessToken(process, 8, &mut token), 1);
            assert_eq!(query(token, &mut sacl, &mut descriptor), 5);
            assert_eq!(crate::kernel32::close_process_token(token), Some(1));
        }
    }
}

pub(crate) mod security_descriptor;
pub extern "win64" fn GetSidLengthRequired(count: u8) -> u32 {
    crate::ntdll::RtlLengthRequiredSid(u32::from(count))
}

pub unsafe extern "win64" fn InitializeSid(sid: *mut u8, authority: *const u8, count: u8) -> i32 {
    let status = unsafe { crate::ntdll::RtlInitializeSid(sid, authority, count) };
    if status != 0 {
        mead_rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status));
    }
    i32::from(status == 0)
}

pub unsafe extern "win64" fn EqualPrefixSid(left: *const u8, right: *const u8) -> i32 {
    i32::from(unsafe { crate::ntdll::RtlEqualPrefixSid(left, right) })
}

pub unsafe extern "win64" fn SetAclInformation(
    acl: *mut u8, input: *const u32, size: u32, class: u32,
) -> i32 {
    let status = unsafe { crate::ntdll::RtlSetInformationAcl(acl, input, size, class) };
    if status != 0 {
        mead_rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status));
    }
    i32::from(status == 0)
}

pub unsafe extern "win64" fn DeleteAce(acl: *mut u8, index: u32) -> i32 {
    let status = unsafe { crate::ntdll::RtlDeleteAce(acl, index) };
    if status != 0 {
        mead_rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status));
    }
    i32::from(status == 0)
}

pub unsafe fn find_first_free_ace(acl: *const u8, output: *mut u8, x86: bool) -> i32 {
    if output.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let result = unsafe { crate::ntdll::rtl_first_free_ace(acl, output, x86) };
    if result == 0 {
        mead_rt::set_guest_last_error(1336);
    }
    i32::from(result)
}

pub unsafe extern "win64" fn FindFirstFreeAce(acl: *const u8, output: *mut u8) -> i32 {
    unsafe { find_first_free_ace(acl, output, false) }
}

fn ace_win32_result(status: i32) -> i32 {
    if status != 0 {
        mead_rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status));
    }
    i32::from(status == 0)
}

pub unsafe extern "win64" fn AddAccessAllowedAce(
    acl: *mut u8, revision: u32, mask: u32, sid: *const u8,
) -> i32 {
    ace_win32_result(unsafe { crate::ntdll::RtlAddAccessAllowedAce(acl, revision, mask, sid) })
}

pub unsafe extern "win64" fn AddAccessAllowedAceEx(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8,
) -> i32 {
    ace_win32_result(unsafe { crate::ntdll::RtlAddAccessAllowedAceEx(acl, revision, flags, mask, sid) })
}

pub unsafe extern "win64" fn AddAccessDeniedAce(
    acl: *mut u8, revision: u32, mask: u32, sid: *const u8,
) -> i32 {
    ace_win32_result(unsafe { crate::ntdll::RtlAddAccessDeniedAce(acl, revision, mask, sid) })
}

pub unsafe extern "win64" fn AddAccessDeniedAceEx(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8,
) -> i32 {
    ace_win32_result(unsafe { crate::ntdll::RtlAddAccessDeniedAceEx(acl, revision, flags, mask, sid) })
}

pub unsafe extern "win64" fn AddAccessAllowedObjectAce(
    acl: *mut u8, revision: u32, flags: u32, mask: u32,
    object: *const u8, inherited: *const u8, sid: *const u8,
) -> i32 {
    if flags & !0x1f != 0 {
        mead_rt::set_guest_last_error(1004); // ERROR_INVALID_FLAGS
        return 0;
    }
    ace_win32_result(unsafe { crate::ntdll::RtlAddAccessAllowedObjectAce(acl, revision, flags, mask, object, inherited, sid) })
}

pub unsafe extern "win64" fn AddAccessDeniedObjectAce(
    acl: *mut u8, revision: u32, flags: u32, mask: u32,
    object: *const u8, inherited: *const u8, sid: *const u8,
) -> i32 {
    if flags & !0x1f != 0 {
        mead_rt::set_guest_last_error(1004); // ERROR_INVALID_FLAGS
        return 0;
    }
    ace_win32_result(unsafe { crate::ntdll::RtlAddAccessDeniedObjectAce(acl, revision, flags, mask, object, inherited, sid) })
}

pub unsafe extern "win64" fn AddAuditAccessObjectAce(
    acl: *mut u8, revision: u32, flags: u32, mask: u32,
    object: *const u8, inherited: *const u8, sid: *const u8, success: i32, failure: i32,
) -> i32 {
    if flags & !0xdf != 0 {
        mead_rt::set_guest_last_error(1004); // ERROR_INVALID_FLAGS
        return 0;
    }
    ace_win32_result(unsafe {
        crate::ntdll::RtlAddAuditAccessObjectAce(
            acl, revision, flags, mask, object, inherited, sid,
            u8::from(success != 0), u8::from(failure != 0),
        )
    })
}

pub unsafe extern "win64" fn AddAuditAccessAceEx(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8,
    success: i32, failure: i32,
) -> i32 {
    ace_win32_result(unsafe {
        crate::ntdll::RtlAddAuditAccessAceEx(
            acl, revision, flags, mask, sid, u8::from(success != 0), u8::from(failure != 0),
        )
    })
}

pub unsafe extern "win64" fn AddAuditAccessAce(
    acl: *mut u8, revision: u32, mask: u32, sid: *const u8, success: i32, failure: i32,
) -> i32 {
    unsafe { AddAuditAccessAceEx(acl, revision, 0, mask, sid, success, failure) }
}

pub unsafe extern "win64" fn AddAce(
    acl: *mut u8, revision: u32, index: u32, list: *const u8, length: u32,
) -> i32 {
    match unsafe { crate::ntdll::RtlAddAce(acl, revision, index, list, length) } as u32 {
        0 => 1,
        status => {
            mead_rt::set_guest_last_error(if status == 0xc000_0099 { 122 } else { 87 });
            0
        }
    }
}

pub use security_descriptor::{
    AddMandatoryAce,
    CreateWellKnownSid, EqualDomainSid, GetWindowsAccountDomainSid, IsWellKnownSid, parse_sid_text, sid_conversion_data, CopySid, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorRMControl, IsValidAcl,
    IsValidSid, SetSecurityDescriptorRMControl,
};
#[cfg(target_os = "linux")]
pub use security_descriptor::{
    LookupAccountNameA, LookupAccountNameW,
    LookupAccountSidA, LookupAccountSidLocalA, LookupAccountSidLocalW, LookupAccountSidW,
};

#[cfg(target_os = "linux")]
pub(crate) mod file_security;
