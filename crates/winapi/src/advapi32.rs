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
native_account_lookup!(LookupPrivilegeValueA(
    system: *const u8, name: *const u8, luid: *mut u64
));
#[cfg(windows)]
native_account_lookup!(LookupPrivilegeValueW(
    system: *const u16, name: *const u16, luid: *mut u64
));

#[cfg(target_os = "linux")]
fn is_local_security_system(system: &str) -> bool {
    let name = system.strip_prefix(r"\\").unwrap_or(system);
    name.is_empty() || name.eq_ignore_ascii_case(crate::kernel32::COMPUTER_NAME)
}

#[cfg(target_os = "linux")]
unsafe fn security_ansi_string(input: *const u8) -> String {
    if input.is_null() {
        return String::new();
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(input.cast()) }.to_bytes();
    crate::kernel32::decode_code_page(bytes, crate::kernel32::GetACP())
        .0
        .into_owned()
}

#[cfg(target_os = "linux")]
fn lookup_privilege_value(system: &str, name: &str, luid: *mut u64) -> i32 {
    const PRIVILEGES: &[&str] = &[
        "SeCreateTokenPrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeLockMemoryPrivilege",
        "SeIncreaseQuotaPrivilege",
        "SeMachineAccountPrivilege",
        "SeTcbPrivilege",
        "SeSecurityPrivilege",
        "SeTakeOwnershipPrivilege",
        "SeLoadDriverPrivilege",
        "SeSystemProfilePrivilege",
        "SeSystemtimePrivilege",
        "SeProfileSingleProcessPrivilege",
        "SeIncreaseBasePriorityPrivilege",
        "SeCreatePagefilePrivilege",
        "SeCreatePermanentPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeShutdownPrivilege",
        "SeDebugPrivilege",
        "SeAuditPrivilege",
        "SeSystemEnvironmentPrivilege",
        "SeChangeNotifyPrivilege",
        "SeRemoteShutdownPrivilege",
        "SeUndockPrivilege",
        "SeSyncAgentPrivilege",
        "SeEnableDelegationPrivilege",
        "SeManageVolumePrivilege",
        "SeImpersonatePrivilege",
        "SeCreateGlobalPrivilege",
        "SeTrustedCredManAccessPrivilege",
        "SeRelabelPrivilege",
        "SeIncreaseWorkingSetPrivilege",
        "SeTimeZonePrivilege",
        "SeCreateSymbolicLinkPrivilege",
        "SeDelegateSessionUserImpersonatePrivilege",
    ];
    if !is_local_security_system(system) {
        rt::set_guest_last_error(1722); // RPC_S_SERVER_UNAVAILABLE
        return 0;
    }
    if luid.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let Some(index) = PRIVILEGES.iter().position(|entry| entry.eq_ignore_ascii_case(name)) else {
        rt::set_guest_last_error(1313); // ERROR_NO_SUCH_PRIVILEGE
        return 0;
    };
    // Standard privilege identifiers start at 2. The high LUID word is zero.
    unsafe { luid.write_unaligned(index as u64 + 2) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn LookupPrivilegeValueW(
    system: *const u16,
    name: *const u16,
    luid: *mut u64,
) -> i32 {
    let system = unsafe { rt::wide_to_string(system) }.unwrap_or_default();
    let name = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
    lookup_privilege_value(&system, &name, luid)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn LookupPrivilegeValueA(
    system: *const u8,
    name: *const u8,
    luid: *mut u64,
) -> i32 {
    let system = unsafe { security_ansi_string(system) };
    let name = unsafe { security_ansi_string(name) };
    lookup_privilege_value(&system, &name, luid)
}

#[cfg(target_os = "linux")]
fn deny_guest_shutdown(system: &str) -> i32 {
    // Mead's guest tokens lack SeShutdownPrivilege. System-wide shutdown
    // requests have no authority over the Linux host.
    let error = if is_local_security_system(system) {
        1314 // ERROR_PRIVILEGE_NOT_HELD
    } else {
        1722 // RPC_S_SERVER_UNAVAILABLE
    };
    rt::set_guest_last_error(error);
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn InitiateSystemShutdownA(
    system: *const u8,
    _message: *const u8,
    _timeout: u32,
    _force_apps_closed: i32,
    _reboot: i32,
) -> i32 {
    deny_guest_shutdown(&unsafe { security_ansi_string(system) })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn AbortSystemShutdownA(system: *const u8) -> i32 {
    deny_guest_shutdown(&unsafe { security_ansi_string(system) })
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

pub(crate) fn registry_binary_values<T>(
    path: &str,
    write: bool,
    operation: impl FnOnce(&mut HashMap<String, Vec<u8>>) -> Result<T, i32>,
) -> Result<T, i32> {
    with_registry(write, |store| {
        let mut values = store.get(path).into_iter().flatten()
            .filter(|(_, value)| value.kind == 3)
            .map(|(name, value)| (name.clone(), value.bytes.clone()))
            .collect();
        let result = operation(&mut values)?;
        if write {
            #[cfg(target_os = "linux")]
            create_key(store, path);
            let key = store.entry(path.to_owned()).or_default();
            key.retain(|_, value| value.kind != 3);
            key.extend(values.into_iter().map(|(name, bytes)| (name, RegValue { kind: 3, bytes })));
        }
        Ok(result)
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
pub(crate) fn set_com_treat_as(original: &str, target: Option<&str>, restore_default: bool) -> i32 {
    const CLASS_NOT_REGISTERED: i32 = 0x8004_0154u32 as i32;
    const WRITE_REGISTRY: i32 = 0x8004_0151u32 as i32;
    with_registry(true, |store| {
        let class = [r"HKCU\Software\Classes", "HKCR", r"HKLM\Software\Classes"]
            .into_iter()
            .map(|hive| installer_key(&format!(r"{hive}\CLSID\{original}")))
            .find(|key| store.contains_key(key));
        let Some(class) = class else { return Ok(CLASS_NOT_REGISTERED) };
        let key = format!(r"{class}\treatas");
        let value = if restore_default {
            let default_key = format!(r"{class}\autotreatas");
            store.get(&default_key).and_then(|values| values.get(""))
                .filter(|value| matches!(value.kind, 1 | 2))
                .and_then(|value| {
                    let units: Vec<_> = value.bytes.chunks_exact(2)
                        .map(|word| u16::from_le_bytes([word[0], word[1]]))
                        .take_while(|&unit| unit != 0).collect();
                    String::from_utf16(&units).ok()
                })
                .filter(|text| crate::ole::parse_com_guid(text).is_some())
        } else {
            target.map(str::to_owned)
        };
        match value {
            Some(value) => {
                let bytes = value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
                store.entry(key).or_default().insert(String::new(), RegValue { kind: 1, bytes });
            }
            None => {
                store.remove(&key);
            }
        }
        Ok(0)
    }).unwrap_or(WRITE_REGISTRY)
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

fn open_key_path(key: usize) -> Option<String> {
    match key {
        0x8000_0000 | 0xFFFF_FFFF_8000_0000 => Some("HKCR".into()),
        0x8000_0001 | 0xFFFF_FFFF_8000_0001 => Some("HKCU".into()),
        0x8000_0002 | 0xFFFF_FFFF_8000_0002 => Some("HKLM".into()),
        0x8000_0003 | 0xFFFF_FFFF_8000_0003 => Some("HKU".into()),
        other => OPEN_KEYS.lock().unwrap().get(&other).cloned(),
    }
}

fn resolve_key_path(parent: usize, subkey: *const u16) -> String {
    let base = open_key_path(parent).unwrap_or_else(|| format!("HKEY_{parent:X}"));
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

pub extern "win64" fn SHRegDuplicateHKey(key: usize) -> usize {
    open_key_path(key).map_or(0, allocate_key_handle)
}

pub unsafe extern "win64" fn SHDeleteEmptyKeyW(key: usize, subkey: *const u16) -> i32 {
    let Some(parent) = open_key_path(key) else { return 6 };
    let name = unsafe { rt::wide_to_string(subkey) }.unwrap_or_default();
    let name = name.trim_matches('\\').to_ascii_lowercase();
    if name.is_empty() {
        return 87;
    }
    let path = format!("{parent}\\{name}");
    let prefix = format!("{path}\\");
    with_registry(true, |store| {
        if store.keys().any(|child| child.starts_with(&prefix)) {
            return Err(1020); // ERROR_KEY_HAS_CHILDREN
        }
        let values = store.get(&path).ok_or(2)?;
        if !values.is_empty() {
            return Err(5); // ERROR_ACCESS_DENIED
        }
        store.remove(&path);
        Ok(0)
    }).unwrap_or_else(|error| error)
}

pub unsafe extern "win64" fn SHDeleteEmptyKeyA(key: usize, subkey: *const u8) -> i32 {
    let units = unsafe { crate::storage::shell_string_units(subkey, false) };
    unsafe { SHDeleteEmptyKeyW(key, units.as_ref().map_or(std::ptr::null(), |name| name.as_ptr())) }
}

fn copy_shell_registry_tree(store: &mut Registry, source: &str, destination: &str) -> i32 {
    let prefix = format!("{source}\\");
    // Snapshot before writing so overlapping paths cannot copy newly created keys.
    let entries: Vec<_> = store.iter().filter_map(|(key, values)| {
        let relative = if key == source { "" } else { key.strip_prefix(&prefix)? };
        Some((relative.to_owned(), values.clone()))
    }).collect();
    if entries.is_empty() && !matches!(source, "HKCR" | "HKCU" | "HKLM" | "HKU") {
        return 2;
    }
    for (relative, values) in entries {
        let target = if relative.is_empty() {
            destination.to_owned()
        } else {
            format!("{destination}\\{relative}")
        };
        create_key(store, &target);
        store.get_mut(&target).unwrap().extend(values);
    }
    0
}

pub unsafe extern "win64" fn SHCopyKeyW(source: usize, subkey: *const u16, destination: usize, reserved: u32) -> i32 {
    if reserved != 0 {
        return 87;
    }
    let Some(source) = open_key_path(source) else { return 6 };
    let Some(destination) = open_key_path(destination) else { return 6 };
    let name = unsafe { rt::wide_to_string(subkey) }.unwrap_or_default();
    let name = name.trim_matches('\\').to_ascii_lowercase();
    let source = if name.is_empty() { source } else { format!("{source}\\{name}") };
    with_registry(true, |store| {
        match copy_shell_registry_tree(store, &source, &destination) {
            0 => Ok(0),
            error => Err(error),
        }
    }).unwrap_or_else(|error| error)
}

pub unsafe extern "win64" fn SHCopyKeyA(source: usize, subkey: *const u8, destination: usize, reserved: u32) -> i32 {
    if subkey.is_null() {
        return unsafe { SHCopyKeyW(source, std::ptr::null(), destination, reserved) };
    }
    let Some(units) = (unsafe { crate::storage::shell_string_units(subkey, false) }) else {
        return 87;
    };
    unsafe { SHCopyKeyW(source, units.as_ptr(), destination, reserved) }
}

#[test]
fn shell_registry_copy_merges_typed_values_and_preserves_empty_subkeys() {
    let mut store = Registry::new();
    let binary = RegValue { kind: 3, bytes: vec![0xff, 0, 1] };
    let target_value = RegValue { kind: 4, bytes: vec![7, 0, 0, 0] };
    store.insert(r"HKCU\source".into(), HashMap::from([("copy".into(), binary.clone())]));
    store.insert(r"HKCU\source\child".into(), HashMap::new());
    store.insert(r"HKCU\target".into(), HashMap::from([("keep".into(), target_value.clone())]));
    assert_eq!(copy_shell_registry_tree(&mut store, r"HKCU\source", r"HKCU\target"), 0);
    assert_eq!(store[r"HKCU\target"]["copy"], binary);
    assert_eq!(store[r"HKCU\target"]["keep"], target_value);
    assert!(store[r"HKCU\target\child"].is_empty());
    assert_eq!(copy_shell_registry_tree(&mut store, r"HKCU\missing", r"HKCU\target"), 2);
}

fn delete_registry_tree(store: &mut Registry, path: &str, keep_root: bool) -> i32 {
    let prefix = format!("{path}\\");
    let mut found = false;
    store.retain(|key, values| {
        if key == path {
            found = true;
            if keep_root {
                values.clear();
            }
            keep_root
        } else if key.starts_with(&prefix) {
            found = true;
            false
        } else {
            true
        }
    });
    if found || keep_root { 0 } else { 2 }
}

pub unsafe extern "win64" fn RegDeleteTreeW(key: usize, subkey: *const u16) -> i32 {
    let Some(parent) = open_key_path(key) else { return 6 };
    let name = unsafe { rt::wide_to_string(subkey) }.unwrap_or_default();
    let name = name.trim_matches('\\').to_ascii_lowercase();
    let keep_root = name.is_empty();
    let path = if keep_root { parent } else { format!("{parent}\\{name}") };
    with_registry(true, |store| {
        let status = delete_registry_tree(store, &path, keep_root);
        if status == 0 { Ok(0) } else { Err(status) }
    }).unwrap_or_else(|error| error)
}

pub unsafe extern "win64" fn RegDeleteTreeA(key: usize, subkey: *const u8) -> i32 {
    if subkey.is_null() {
        return unsafe { RegDeleteTreeW(key, std::ptr::null()) };
    }
    let Some(units) = (unsafe { crate::storage::shell_string_units(subkey, false) }) else {
        return 87;
    };
    unsafe { RegDeleteTreeW(key, units.as_ptr()) }
}

#[test]
fn registry_tree_deletion_respects_path_boundaries_and_keeps_open_root() {
    let mut registry = Registry::new();
    for path in [r"HKCU\example", r"HKCU\example\child", r"HKCU\example\child\grandchild", r"HKCU\examples"] {
        registry.entry(path.into()).or_default().insert("value".into(), RegValue { kind: 1, bytes: vec![0, 0] });
    }
    assert_eq!(delete_registry_tree(&mut registry, r"HKCU\example", true), 0);
    assert!(registry[r"HKCU\example"].is_empty());
    assert!(registry.contains_key(r"HKCU\examples"));
    assert_eq!(registry.len(), 2);
    assert_eq!(delete_registry_tree(&mut registry, r"HKCU\example", false), 0);
    assert_eq!(delete_registry_tree(&mut registry, r"HKCU\example", false), 2);
    assert_eq!(registry.len(), 1);
}

#[test]
fn shell_registry_duplicate_has_an_independent_handle_lifetime() {
    let source = SHRegDuplicateHKey(0x8000_0001);
    let duplicate = SHRegDuplicateHKey(source);
    assert_ne!(source, 0);
    assert_ne!(duplicate, 0);
    assert_ne!(source, duplicate);
    assert_eq!(RegCloseKey(source), 0);
    assert_eq!(SHRegDuplicateHKey(source), 0);
    assert_eq!(open_key_path(duplicate).as_deref(), Some("HKCU"));
    assert_eq!(RegCloseKey(duplicate), 0);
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
    let val = match query_registry_value(&path, &name) {
        Ok(value) => value,
        Err(status) => return status,
    };
    unsafe { write_registry_value(&val, kind_out, data_out, size_inout) }
}

pub unsafe extern "win64" fn RegSetValueW(
    key: usize, subkey: *const u16, kind: u32, data: *const u16, _size: u32,
) -> i32 {
    if kind != 1 || data.is_null() {
        return 87;
    }
    // The legacy API measures the terminated UTF-16 string itself.
    let mut units = 0;
    while unsafe { data.add(units).read_unaligned() } != 0 {
        units += 1;
    }
    let Ok(bytes) = u32::try_from((units + 1) * size_of::<u16>()) else {
        return 87;
    };
    unsafe { SHSetValueW(key, subkey, std::ptr::null(), kind, data.cast(), bytes) }
}

pub unsafe extern "win64" fn RegQueryValueW(
    key: usize, subkey: *const u16, data: *mut u16, size: *mut i32,
) -> i32 {
    if open_key_path(key).is_none() {
        return 6;
    }
    if !data.is_null() && (size.is_null() || unsafe { size.read_unaligned() } < 0) {
        return 87;
    }
    let path = resolve_key_path(key, subkey);
    let value = with_registry(false, |store| {
        if !matches!(path.as_str(), "HKLM" | "HKCU" | "HKCR" | "HKU")
            && !store.contains_key(&path)
        {
            return Err(2);
        }
        match registry_value_in(store, &path, "") {
            Err(2) => Ok(RegValue { kind: 1, bytes: vec![0, 0] }),
            result => result,
        }
    });
    match value {
        Ok(value) => unsafe { write_registry_value(&value, std::ptr::null_mut(), data.cast(), size.cast()) },
        Err(status) => status,
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn legacy_registry_values_use_the_unnamed_utf16_value() {
    const CHILD: &str = "MEAD_TEST_LEGACY_REGISTRY_VALUE";
    if std::env::var_os(CHILD).is_none() {
        let directory = std::env::temp_dir().join(format!("mead-legacy-registry-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "advapi32::legacy_registry_values_use_the_unnamed_utf16_value"])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &directory)
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(directory);
        assert!(status.success());
        return;
    }

    let subkey: Vec<u16> = "Software\\LegacyValue".encode_utf16().chain([0]).collect();
    let value = [0x00e9u16, 0];
    let mut data = [0u16; 2];
    let mut size = 0;
    let key = 0x8000_0001;
    unsafe {
        assert_eq!(RegQueryValueW(key, subkey.as_ptr(), std::ptr::null_mut(), &mut size), 2);
        assert_eq!(RegSetValueW(key, subkey.as_ptr(), 1, value.as_ptr(), 0), 0);
        assert_eq!(RegQueryValueW(key, subkey.as_ptr(), std::ptr::null_mut(), &mut size), 0);
        assert_eq!(size, 4);
        size = 2;
        assert_eq!(RegQueryValueW(key, subkey.as_ptr(), data.as_mut_ptr(), &mut size), 234);
        assert_eq!(size, 4);
        assert_eq!(RegQueryValueW(key, subkey.as_ptr(), data.as_mut_ptr(), &mut size), 0);
        assert_eq!(data, value);
    }
}

fn query_registry_value(path: &str, name: &str) -> Result<RegValue, i32> {
    with_registry(false, |store| registry_value_in(store, path, name))
}

fn registry_value_in(store: &mut Registry, path: &str, name: &str) -> Result<RegValue, i32> {
    #[cfg(target_os = "linux")]
    if path == TCPIP_PARAMETERS && matches!(name, "nameserver" | "searchlist") {
        add_tcpip_defaults(store.entry(path.to_owned()).or_default());
    }
    let value = store.get(path).and_then(|values| values.get(name)).cloned();
    #[cfg(target_os = "linux")]
    let value = value.or_else(|| {
        if path == WINDOWS_CURRENT_VERSION {
            windows_directory_value(name)
        } else if path == WINDOWS_FONTS {
            store.get(path)?.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        } else {
            None
        }
    });
    value.ok_or(2)
}

unsafe fn write_registry_value(
    val: &RegValue, kind_out: *mut u32, data_out: *mut u8, size_inout: *mut u32,
) -> i32 {
    if !kind_out.is_null() {
        unsafe { kind_out.write_unaligned(val.kind) };
    }
    let needed = val.bytes.len() as u32;
    if size_inout.is_null() {
        return 0;
    }
    let capacity = unsafe { size_inout.read_unaligned() };
    unsafe { size_inout.write_unaligned(needed) };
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

fn expand_shell_registry_string(value: &mut RegValue, lookup: impl Fn(&str) -> Option<String>) {
    if value.kind != 2 {
        return;
    }
    let units: Vec<_> = value.bytes.chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    let text = String::from_utf16_lossy(&units);
    let mut rest = text.as_str();
    let mut expanded = String::new();
    while let Some((prefix, after)) = rest.split_once('%') {
        expanded.push_str(prefix);
        let Some((name, next)) = after.split_once('%') else {
            expanded.push('%');
            rest = after;
            break;
        };
        if let Some(replacement) = lookup(name) {
            expanded.push_str(&replacement);
        } else {
            expanded.push('%');
            expanded.push_str(name);
            expanded.push('%');
        }
        rest = next;
    }
    expanded.push_str(rest);
    value.kind = 1;
    value.bytes = expanded.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
}

pub unsafe extern "win64" fn SHGetValueW(
    key: usize, subkey: *const u16, name: *const u16, kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    if open_key_path(key).is_none() {
        return 6;
    }
    if !data.is_null() && size.is_null() {
        return 87;
    }
    let path = resolve_key_path(key, subkey);
    let name = unsafe { rt::wide_to_string(name) }.unwrap_or_default().to_ascii_lowercase();
    let mut value = match query_registry_value(&path, &name) {
        Ok(value) => value,
        Err(error) => return error,
    };
    expand_shell_registry_string(&mut value, crate::storage::lookup_guest_env);
    unsafe { write_registry_value(&value, kind, data, size) }
}

pub unsafe extern "win64" fn SHQueryValueExW(
    key: usize, name: *const u16, _reserved: *mut u32, kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    unsafe { SHGetValueW(key, std::ptr::null(), name, kind, data, size) }
}

pub unsafe extern "win64" fn SHSetValueW(
    key: usize, subkey: *const u16, name: *const u16, kind: u32, data: *const u8, size: u32,
) -> i32 {
    if open_key_path(key).is_none() {
        return 6;
    }
    if data.is_null() && size != 0 {
        return 87;
    }
    let target = allocate_key_handle(resolve_key_path(key, subkey));
    let status = unsafe { RegSetValueExW(target, name, 0, kind, data, size) };
    RegCloseKey(target);
    status
}

pub unsafe extern "win64" fn SHDeleteValueW(key: usize, subkey: *const u16, name: *const u16) -> i32 {
    if open_key_path(key).is_none() {
        return 6;
    }
    let target = allocate_key_handle(resolve_key_path(key, subkey));
    let status = unsafe { RegDeleteValueW(target, name) };
    RegCloseKey(target);
    status
}

fn registry_string_kind(kind: u32) -> bool {
    matches!(kind, 1 | 2 | 7)
}

fn shell_registry_ansi_data(value: &mut RegValue) {
    if registry_string_kind(value.kind) {
        let units: Vec<_> = value.bytes.chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        // Mead's active ANSI code page is UTF-8. Preserve embedded NULs
        // including the final empty member in REG_MULTI_SZ.
        value.bytes = String::from_utf16_lossy(&units).into_bytes();
    }
}

pub unsafe extern "win64" fn SHGetValueA(
    key: usize, subkey: *const u8, name: *const u8, kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    if open_key_path(key).is_none() {
        return 6;
    }
    if !data.is_null() && size.is_null() {
        return 87;
    }
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    let path = resolve_key_path(key, subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr));
    let name = name.as_deref().map_or_else(String::new, |units| {
        String::from_utf16_lossy(&units[..units.len() - 1]).to_ascii_lowercase()
    });
    let mut value = match query_registry_value(&path, &name) {
        Ok(value) => value,
        Err(error) => return error,
    };
    expand_shell_registry_string(&mut value, crate::storage::lookup_guest_env);
    shell_registry_ansi_data(&mut value);
    unsafe { write_registry_value(&value, kind, data, size) }
}

pub unsafe extern "win64" fn SHQueryValueExA(
    key: usize, name: *const u8, _reserved: *mut u32, kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    unsafe { SHGetValueA(key, std::ptr::null(), name, kind, data, size) }
}

pub unsafe extern "win64" fn SHSetValueA(
    key: usize, subkey: *const u8, name: *const u8, kind: u32, data: *const u8, size: u32,
) -> i32 {
    if data.is_null() && size != 0 {
        return 87;
    }
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    let subkey = subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr);
    let name = name.as_ref().map_or(std::ptr::null(), Vec::as_ptr);
    if size == 0 || !registry_string_kind(kind) {
        return unsafe { SHSetValueW(key, subkey, name, kind, data, size) };
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
    let wide: Vec<_> = String::from_utf8_lossy(bytes).encode_utf16().flat_map(u16::to_le_bytes).collect();
    let Ok(size) = u32::try_from(wide.len()) else { return 87 };
    unsafe { SHSetValueW(key, subkey, name, kind, wide.as_ptr(), size) }
}

pub unsafe extern "win64" fn SHDeleteValueA(key: usize, subkey: *const u8, name: *const u8) -> i32 {
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    unsafe {
        SHDeleteValueW(
            key,
            subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            name.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        )
    }
}

pub unsafe extern "win64" fn SHRegGetIntW(key: usize, name: *const u16, default: i32) -> i32 {
    let mut buffer = [0u16; 32];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    let mut kind = 0;
    let status = unsafe { SHQueryValueExW(key, name, std::ptr::null_mut(), &mut kind, buffer.as_mut_ptr().cast(), &mut size) };
    if status != 0 || kind != 1 || !matches!(buffer[0], 48..=57) {
        return default;
    }
    buffer.into_iter().take_while(|unit| matches!(unit, 48..=57))
        .fold(0i32, |value, unit| value.saturating_mul(10).saturating_add(i32::from(unit - 48)))
}

pub unsafe extern "win64" fn SHRegGetPathW(
    key: usize, subkey: *const u16, name: *const u16, out: *mut u16, _flags: u32,
) -> i32 {
    if out.is_null() {
        return 87;
    }
    let mut buffer = [0u16; 260];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    let mut kind = 0;
    let status = unsafe { SHGetValueW(key, subkey, name, &mut kind, buffer.as_mut_ptr().cast(), &mut size) };
    if status != 0 {
        return status;
    }
    let count = size as usize / 2;
    if kind != 1 || size % 2 != 0 {
        return 13;
    }
    let length = buffer[..count].iter().position(|&unit| unit == 0).unwrap_or(count);
    if length == buffer.len() {
        return 234;
    }
    unsafe {
        out.copy_from_nonoverlapping(buffer.as_ptr(), length);
        out.add(length).write(0);
    }
    0
}

pub unsafe extern "win64" fn SHRegGetPathA(
    key: usize, subkey: *const u8, name: *const u8, out: *mut u8, _flags: u32,
) -> i32 {
    if out.is_null() {
        return 87;
    }
    let mut buffer = [0u8; 260];
    let mut size = buffer.len() as u32;
    let mut kind = 0;
    let status = unsafe { SHGetValueA(key, subkey, name, &mut kind, buffer.as_mut_ptr(), &mut size) };
    if status != 0 {
        return status;
    }
    if kind != 1 {
        return 13;
    }
    let length = buffer[..size as usize].iter().position(|&unit| unit == 0).unwrap_or(size as usize);
    if length == buffer.len() {
        return 234;
    }
    unsafe {
        out.copy_from_nonoverlapping(buffer.as_ptr(), length);
        out.add(length).write(0);
    }
    0
}

pub unsafe extern "win64" fn SHRegSetPathW(
    key: usize, subkey: *const u16, name: *const u16, path: *const u16, _flags: u32,
) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return 87 };
    let replacement = crate::storage::unexpand_shell_path(&path, crate::storage::lookup_guest_env);
    let kind = if replacement.is_some() { 2 } else { 1 };
    let units: Vec<_> = replacement.unwrap_or(path).encode_utf16().chain([0]).collect();
    unsafe { SHSetValueW(key, subkey, name, kind, units.as_ptr().cast(), (units.len() * 2) as u32) }
}

pub unsafe extern "win64" fn SHRegSetPathA(
    key: usize, subkey: *const u8, name: *const u8, path: *const u8, flags: u32,
) -> i32 {
    let Some(path) = (unsafe { crate::storage::shell_string_units(path, false) }) else { return 87 };
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    unsafe {
        SHRegSetPathW(key, subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            name.as_ref().map_or(std::ptr::null(), Vec::as_ptr), path.as_ptr(), flags)
    }
}

fn filter_shell_registry_value(mut value: RegValue, flags: u32) -> Result<RegValue, i32> {
    const NO_EXPAND: u32 = 0x1000_0000;
    const TYPE_MASK: u32 = 0xffff;
    let types = flags & TYPE_MASK;
    if types == 0 || (types != TYPE_MASK && types & !0x7f != 0)
        || (types != TYPE_MASK && types & 4 != 0 && flags & NO_EXPAND == 0)
    {
        return Err(87);
    }
    if flags & NO_EXPAND == 0 {
        expand_shell_registry_string(&mut value, crate::storage::lookup_guest_env);
    }
    let kind = match value.kind {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 16,
        7 => 32,
        11 => 64,
        _ => 0,
    };
    if types != TYPE_MASK && types & kind == 0 {
        return Err(1630); // ERROR_UNSUPPORTED_TYPE
    }
    if kind == 8 && ((types == 0x18 && value.bytes.len() != 4)
        || (types == 0x48 && value.bytes.len() != 8))
    {
        return Err(1629); // ERROR_DATATYPE_MISMATCH
    }
    Ok(value)
}

fn terminate_registry_string(value: &mut RegValue) {
    if !registry_string_kind(value.kind) {
        return;
    }
    if value.bytes.len() % 2 != 0 {
        value.bytes.push(0);
    }
    let required: usize = if value.kind == 7 { 2 } else { 1 };
    let present = value.bytes.rchunks_exact(2).take_while(|unit| *unit == [0, 0]).count();
    value.bytes.resize(value.bytes.len() + required.saturating_sub(present) * 2, 0);
}

unsafe fn write_filtered_shell_value(
    result: Result<RegValue, i32>, flags: u32, kind: *mut u32, data: *mut u8,
    size: *mut u32, ansi: bool,
) -> i32 {
    if !data.is_null() && size.is_null() {
        return 87;
    }
    let capacity = if data.is_null() { 0 } else { unsafe { size.read_unaligned() } };
    let status = match result.and_then(|value| filter_shell_registry_value(value, flags)) {
        Ok(mut value) => {
            terminate_registry_string(&mut value);
            if ansi {
                shell_registry_ansi_data(&mut value);
            }
            unsafe { write_registry_value(&value, kind, data, size) }
        }
        Err(error) => error,
    };
    if status != 0 && flags & 0x2000_0000 != 0 && capacity != 0 {
        unsafe { data.write_bytes(0, capacity as usize) };
    }
    status
}

fn shell_value_at(key: usize, subkey: *const u16, name: *const u16) -> Result<RegValue, i32> {
    if open_key_path(key).is_none() {
        return Err(6);
    }
    let path = resolve_key_path(key, subkey);
    let name = unsafe { rt::wide_to_string(name) }.unwrap_or_default().to_ascii_lowercase();
    query_registry_value(&path, &name)
}

pub unsafe extern "win64" fn SHRegGetValueW(
    key: usize, subkey: *const u16, name: *const u16, flags: u32,
    kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    unsafe { write_filtered_shell_value(shell_value_at(key, subkey, name), flags, kind, data, size, false) }
}

pub unsafe extern "win64" fn SHRegGetValueA(
    key: usize, subkey: *const u8, name: *const u8, flags: u32,
    kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    let result = shell_value_at(key, subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        name.as_ref().map_or(std::ptr::null(), Vec::as_ptr));
    unsafe { write_filtered_shell_value(result, flags, kind, data, size, true) }
}

pub unsafe extern "win64" fn SHRegGetValueFromHKCUHKLM(
    subkey: *const u16, name: *const u16, flags: u32,
    kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    unsafe { write_filtered_shell_value(user_or_machine_value(subkey, name, false), flags, kind, data, size, false) }
}

#[test]
fn shell_registry_filters_zero_the_original_buffer_on_failure() {
    let value = RegValue { kind: 3, bytes: vec![1, 2, 3, 4] };
    let mut size = 2u32;
    let mut data = [0xffu8; 3];
    assert_eq!(unsafe {
        write_filtered_shell_value(Ok(value), 0x2000_0008, std::ptr::null_mut(), data.as_mut_ptr(), &mut size, false)
    }, 234);
    assert_eq!(data, [0, 0, 0xff]);
    assert_eq!(size, 4);
    assert!(matches!(filter_shell_registry_value(RegValue { kind: 4, bytes: vec![0; 4] }, 2), Err(1630)));
}

fn user_or_machine_value(subkey: *const u16, name: *const u16, ignore_user: bool) -> Result<RegValue, i32> {
    let name = unsafe { rt::wide_to_string(name) }.unwrap_or_default().to_ascii_lowercase();
    if !ignore_user {
        let path = resolve_key_path(0x8000_0001, subkey);
        match query_registry_value(&path, &name) {
            Err(2) => {}
            result => return result,
        }
    }
    let path = resolve_key_path(0x8000_0002, subkey);
    query_registry_value(&path, &name)
}

unsafe fn write_user_or_machine_value(
    result: Result<RegValue, i32>, kind: *mut u32, data: *mut u8, size: *mut u32,
    fallback: *const u8, fallback_size: u32, ansi: bool,
) -> i32 {
    if !data.is_null() && size.is_null() {
        return 87;
    }
    match result {
        Ok(mut value) => {
            if ansi {
                shell_registry_ansi_data(&mut value);
            }
            unsafe { write_registry_value(&value, kind, data, size) }
        }
        Err(2) if !fallback.is_null() && fallback_size != 0 => {
            if !size.is_null() {
                let count = if data.is_null() { fallback_size } else {
                    let count = unsafe { size.read_unaligned() }.min(fallback_size);
                    unsafe { std::ptr::copy(fallback, data, count as usize) };
                    count
                };
                unsafe { size.write_unaligned(count) };
            }
            0
        }
        Err(error) => error,
    }
}

pub unsafe extern "win64" fn SHRegGetUSValueW(
    subkey: *const u16, name: *const u16, kind: *mut u32, data: *mut u8, size: *mut u32,
    ignore_user: i32, fallback: *const u8, fallback_size: u32,
) -> i32 {
    let value = user_or_machine_value(subkey, name, ignore_user != 0);
    unsafe { write_user_or_machine_value(value, kind, data, size, fallback, fallback_size, false) }
}

pub unsafe extern "win64" fn SHRegGetUSValueA(
    subkey: *const u8, name: *const u8, kind: *mut u32, data: *mut u8, size: *mut u32,
    ignore_user: i32, fallback: *const u8, fallback_size: u32,
) -> i32 {
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    let value = user_or_machine_value(
        subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        name.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        ignore_user != 0,
    );
    unsafe { write_user_or_machine_value(value, kind, data, size, fallback, fallback_size, true) }
}

fn shell_registry_bool(value: &RegValue, default: i32) -> i32 {
    match (value.kind, value.bytes.as_slice()) {
        (4, [a, b, c, d]) => i32::from(u32::from_le_bytes([*a, *b, *c, *d]) != 0),
        (3, [byte]) => i32::from(*byte != 0),
        (1, bytes) => {
            let units: Vec<_> = bytes.chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0)
                .collect();
            match String::from_utf16_lossy(&units).to_ascii_lowercase().as_str() {
                "yes" | "true" => 1,
                "no" | "false" => 0,
                _ => default,
            }
        }
        _ => 0,
    }
}

pub unsafe extern "win64" fn SHRegGetBoolUSValueW(
    subkey: *const u16, name: *const u16, ignore_user: i32, default: i32,
) -> i32 {
    user_or_machine_value(subkey, name, ignore_user != 0)
        .map_or(default, |value| shell_registry_bool(&value, default))
}

pub unsafe extern "win64" fn SHRegGetBoolUSValueA(
    subkey: *const u8, name: *const u8, ignore_user: i32, default: i32,
) -> i32 {
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    unsafe { SHRegGetBoolUSValueW(
        subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        name.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        ignore_user, default,
    ) }
}

#[test]
fn shell_user_registry_values_keep_default_bytes_and_parse_booleans() {
    let mut buffer = [0u8; 2];
    let mut size = 2;
    let mut kind = 3;
    assert_eq!(unsafe {
        write_user_or_machine_value(Err(2), &mut kind, buffer.as_mut_ptr(), &mut size, [7, 8, 9].as_ptr(), 3, false)
    }, 0);
    assert_eq!((buffer, size, kind), ([7, 8], 2, 3));
    assert_eq!(shell_registry_bool(&RegValue { kind: 4, bytes: vec![0, 1, 0, 0] }, 0), 1);
    let bytes = "FaLsE".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    assert_eq!(shell_registry_bool(&RegValue { kind: 1, bytes }, 1), 0);
}

#[test]
fn shell_registry_ansi_conversion_preserves_multistring_delimiters() {
    let text = "é\0a\0\0";
    let mut value = RegValue {
        kind: 7,
        bytes: text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    };
    shell_registry_ansi_data(&mut value);
    assert_eq!(&value.bytes, text.as_bytes());
    let mut binary = RegValue { kind: 3, bytes: vec![0xff, 0, 0xfe] };
    shell_registry_ansi_data(&mut binary);
    assert_eq!(binary.bytes, [0xff, 0, 0xfe]);
}

#[test]
fn shell_registry_expands_known_variables_and_preserves_unknown_tokens() {
    let mut value = RegValue {
        kind: 2,
        bytes: "%HOME%/%UNKNOWN%/%".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
    };
    expand_shell_registry_string(&mut value, |name| (name == "HOME").then(|| "C:".into()));
    assert_eq!(value.kind, 1);
    let expected: Vec<_> = "C:/%UNKNOWN%/%".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    assert_eq!(value.bytes, expected);
}

fn registry_read_flags(flags: u32) -> Result<u32, i32> {
    if flags & 0x0003_0000 == 0x0003_0000 {
        return Err(87);
    }
    Ok(if flags & 0xffff == 0 { flags | 0xffff } else { flags })
}

pub unsafe extern "win64" fn RegGetValueW(
    key: usize, subkey: *const u16, name: *const u16, flags: u32,
    kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    let (result, flags) = match registry_read_flags(flags) {
        Ok(flags) => (shell_value_at(key, subkey, name), flags),
        Err(error) => (Err(error), flags),
    };
    unsafe { write_filtered_shell_value(result, flags, kind, data, size, false) }
}

pub unsafe extern "win64" fn RegGetValueA(
    key: usize, subkey: *const u8, name: *const u8, flags: u32,
    kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    let subkey = unsafe { crate::storage::shell_string_units(subkey, false) };
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    let (result, flags) = match registry_read_flags(flags) {
        Ok(flags) => (shell_value_at(key, subkey.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            name.as_ref().map_or(std::ptr::null(), Vec::as_ptr)), flags),
        Err(error) => (Err(error), flags),
    };
    unsafe { write_filtered_shell_value(result, flags, kind, data, size, true) }
}

#[test]
fn registry_get_value_supplies_missing_string_terminators() {
    let mut value = RegValue { kind: 7, bytes: vec![b'a', 0, 0, 0] };
    terminate_registry_string(&mut value);
    assert_eq!(value.bytes, [b'a', 0, 0, 0, 0, 0]);
    terminate_registry_string(&mut value);
    assert_eq!(value.bytes.len(), 6);
    assert_eq!(registry_read_flags(0), Ok(0xffff));
    assert_eq!(registry_read_flags(0x30000), Err(87));
}

pub unsafe extern "win64" fn RegSetValueExA(
    key: usize, name: *const u8, reserved: u32, kind: u32, data: *const u8, size: u32,
) -> i32 {
    if reserved != 0 {
        return 87;
    }
    unsafe { SHSetValueA(key, std::ptr::null(), name, kind, data, size) }
}

pub unsafe extern "win64" fn RegQueryValueExA(
    key: usize, name: *const u8, reserved: *mut u32, kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    if !reserved.is_null() || (!data.is_null() && size.is_null()) {
        return 87;
    }
    let name = unsafe { crate::storage::shell_string_units(name, false) };
    let mut value = match shell_value_at(key, std::ptr::null(), name.as_ref().map_or(std::ptr::null(), Vec::as_ptr)) {
        Ok(value) => value,
        Err(error) => return error,
    };
    shell_registry_ansi_data(&mut value);
    unsafe { write_registry_value(&value, kind, data, size) }
}

pub unsafe extern "win64" fn RegDeleteValueA(key: usize, name: *const u8) -> i32 {
    unsafe { SHDeleteValueA(key, std::ptr::null(), name) }
}

/// Query a VALENT array using the caller's pointer width.
///
/// # Safety
///
/// All non-null guest pointers must point to readable or writable storage
/// for the declared array, names, and output capacity.
pub unsafe fn query_multiple_registry_values(
    key: usize, entries: *mut u8, count: u32, data: *mut u8, size: *mut u32,
    ansi: bool, pe32: bool,
) -> i32 {
    const LIMIT: usize = 1024 * 1024;
    if size.is_null() || (entries.is_null() && count != 0) {
        return 87;
    }
    let capacity = unsafe { size.read_unaligned() } as usize;
    if data.is_null() && capacity != 0 {
        return 87;
    }
    let Some(path) = open_key_path(key) else { return 6 };
    let (stride, len_offset, pointer_offset, type_offset) = if pe32 { (16, 4, 8, 12) } else { (32, 8, 16, 24) };
    let array_size = stride * count as usize;
    if array_size > LIMIT {
        return 111; // ERROR_BUFFER_OVERFLOW
    }
    let queried = with_registry(false, |store| {
        let mut total = 0usize;
        let mut result = Vec::with_capacity(count as usize);
        for index in 0..count as usize {
            let entry = unsafe { entries.add(index * stride) };
            let name = if pe32 {
                unsafe { entry.cast::<u32>().read_unaligned() as usize }
            } else {
                unsafe { entry.cast::<usize>().read_unaligned() }
            };
            let name = if ansi {
                unsafe { crate::storage::shell_string_units(name as *const u8, false) }
                    .map(|units| String::from_utf16_lossy(&units[..units.len() - 1]))
            } else {
                unsafe { rt::wide_to_string(name as *const u16) }
            };
            let mut value = registry_value_in(store, &path, &name.unwrap_or_default().to_ascii_lowercase())?;
            if ansi {
                shell_registry_ansi_data(&mut value);
            }
            total += value.bytes.len();
            if total > LIMIT - array_size {
                return Err(111); // ERROR_BUFFER_OVERFLOW
            }
            result.push(value);
        }
        Ok((result, total))
    });
    let (values, total) = match queried {
        Ok(result) => result,
        Err(error) => return error,
    };
    unsafe { size.write_unaligned(total as u32) };
    if data.is_null() || capacity < total {
        for (index, value) in values.iter().enumerate() {
            unsafe { entries.add(index * stride + len_offset).cast::<u32>().write_unaligned(value.bytes.len() as u32) };
        }
        return 234;
    }
    let mut offset = 0;
    for (index, value) in values.into_iter().enumerate() {
        let entry = unsafe { entries.add(index * stride) };
        let target = unsafe { data.add(offset) };
        unsafe {
            target.copy_from_nonoverlapping(value.bytes.as_ptr(), value.bytes.len());
            entry.add(len_offset).cast::<u32>().write_unaligned(value.bytes.len() as u32);
            entry.add(type_offset).cast::<u32>().write_unaligned(value.kind);
            if pe32 {
                entry.add(pointer_offset).cast::<u32>().write_unaligned(target as u32);
            } else {
                entry.add(pointer_offset).cast::<usize>().write_unaligned(target as usize);
            }
        }
        offset += value.bytes.len();
    }
    0
}

pub unsafe extern "win64" fn RegQueryMultipleValuesW(
    key: usize, entries: *mut u8, count: u32, data: *mut u8, size: *mut u32,
) -> i32 {
    unsafe { query_multiple_registry_values(key, entries, count, data, size, false, false) }
}

pub unsafe extern "win64" fn RegQueryMultipleValuesA(
    key: usize, entries: *mut u8, count: u32, data: *mut u8, size: *mut u32,
) -> i32 {
    unsafe { query_multiple_registry_values(key, entries, count, data, size, true, false) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn registry_multiple_values_reports_size_and_packs_value_pointers() {
    const CHILD: &str = "MEAD_TEST_MULTI_REGISTRY_VALUES";
    if std::env::var_os(CHILD).is_none() {
        let directory = std::env::temp_dir().join(format!("mead-multi-registry-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "advapi32::registry_multiple_values_reports_size_and_packs_value_pointers"])
            .env(CHILD, "1").env("MEAD_CONFIG_DIR", &directory).status().unwrap();
        let _ = std::fs::remove_dir_all(directory);
        assert!(status.success());
        return;
    }
    let key = 0x8000_0001;
    let mut entries = [0usize; 8];
    entries[0] = c"one".as_ptr() as usize;
    entries[4] = c"two".as_ptr() as usize;
    let mut size = 0;
    unsafe {
        assert_eq!(RegSetValueExA(key, c"one".as_ptr().cast(), 0, 3, [1u8, 2].as_ptr(), 2), 0);
        assert_eq!(RegSetValueExA(key, c"two".as_ptr().cast(), 0, 1, c"é".as_ptr().cast(), 3), 0);
        assert_eq!(RegQueryMultipleValuesA(key, entries.as_mut_ptr().cast(), 2, std::ptr::null_mut(), &mut size), 234);
        assert_eq!(size, 5);
        let mut data = [0u8; 5];
        assert_eq!(RegQueryMultipleValuesA(key, entries.as_mut_ptr().cast(), 2, data.as_mut_ptr(), &mut size), 0);
        assert_eq!(data, [1, 2, 0xc3, 0xa9, 0]);
        assert_eq!(entries[2], data.as_ptr() as usize);
        assert_eq!(entries[6], data.as_ptr().add(2) as usize);
    }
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

pub extern "win64" fn RegFlushKey(key: usize) -> i32 {
    if open_key_path(key).is_none() {
        return 6;
    }
    #[cfg(target_os = "linux")]
    return registry_file::flush().map_or_else(|error| error, |_| 0);
    #[cfg(not(target_os = "linux"))]
    0
}

pub unsafe extern "win64" fn RegOpenCurrentUser(_access: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return 87;
    }
    unsafe { output.write_unaligned(allocate_key_handle("HKCU".into())) };
    0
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

fn registry_key_sizes(store: &Registry, path: &str, ansi: bool) -> [usize; 7] {
    let prefix = format!("{path}\\");
    let children: std::collections::HashSet<_> = store.keys()
        .filter_map(|key| key.strip_prefix(&prefix)?.split('\\').next())
        .collect();
    let entries = store.get(path);
    let name_len = |name: &str| if ansi { name.len() } else { name.encode_utf16().count() };
    [
        children.len(),
        children.iter().map(|name| name_len(name)).max().unwrap_or(0),
        0,
        entries.map_or(0, HashMap::len),
        entries.into_iter().flat_map(|values| values.keys())
            .map(|name| name_len(name)).max().unwrap_or(0),
        entries.into_iter().flat_map(|values| values.values()).map(|value| {
            if ansi && registry_string_kind(value.kind) {
                let mut value = value.clone();
                shell_registry_ansi_data(&mut value);
                value.bytes.len()
            } else {
                value.bytes.len()
            }
        }).max().unwrap_or(0),
        0,
    ]
}

fn registry_key_info<Unit: Default>(
    key: usize, class: *mut Unit, class_length: *mut u32, last_write: *mut u8,
    outputs: [*mut u32; 7], ansi: bool,
) -> i32 {
    let path = resolve_key_path(key, std::ptr::null());
    let sizes = match with_registry(false, |store| Ok(registry_key_sizes(store, &path, ansi))) {
        Ok(sizes) => sizes,
        Err(error) => return error,
    };
    for (output, size) in outputs.into_iter().zip(sizes) {
        if !output.is_null() {
            unsafe { output.write_unaligned(size as u32) };
        }
    }
    if !class_length.is_null() {
        if !class.is_null() && unsafe { class_length.read_unaligned() } != 0 {
            unsafe { class.write_unaligned(Unit::default()) };
        }
        unsafe { class_length.write_unaligned(0) };
    }
    if !last_write.is_null() {
        unsafe { last_write.cast::<u64>().write_unaligned(0) };
    }
    0
}

pub extern "win64" fn RegQueryInfoKeyW(
    key: usize, class: *mut u16, class_length: *mut u32, _reserved: *mut u32,
    subkeys: *mut u32, max_subkey_len: *mut u32, max_class_len: *mut u32,
    values: *mut u32, max_value_name_len: *mut u32, max_value_len: *mut u32,
    sec_desc: *mut u32, last_write: *mut u8,
) -> i32 {
    registry_key_info(key, class, class_length, last_write,
        [subkeys, max_subkey_len, max_class_len, values, max_value_name_len, max_value_len, sec_desc],
        false)
}

pub extern "win64" fn RegQueryInfoKeyA(
    key: usize, class: *mut u8, class_length: *mut u32, reserved: *mut u32,
    subkeys: *mut u32, max_subkey_len: *mut u32, max_class_len: *mut u32,
    values: *mut u32, max_value_name_len: *mut u32, max_value_len: *mut u32,
    sec_desc: *mut u32, last_write: *mut u8,
) -> i32 {
    if !reserved.is_null() || (!class.is_null() && class_length.is_null()) {
        return 87;
    }
    if open_key_path(key).is_none() {
        return 6;
    }
    registry_key_info(key, class, class_length, last_write,
        [subkeys, max_subkey_len, max_class_len, values, max_value_name_len, max_value_len, sec_desc],
        true)
}

#[test]
fn registry_key_sizes_match_ansi_enumeration_encoding() {
    let bytes = "あ".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    let store = Registry::from([
        ("HKCU".into(), HashMap::from([("é".into(), RegValue { kind: 1, bytes })])),
        (r"HKCU\あ".into(), HashMap::new()),
    ]);
    assert_eq!(registry_key_sizes(&store, "HKCU", false), [1, 1, 0, 1, 1, 4, 0]);
    assert_eq!(registry_key_sizes(&store, "HKCU", true), [1, 3, 0, 1, 2, 4, 0]);
}

pub extern "win64" fn RegDeleteKeyExW(
    key: usize, subkey: *const u16, view: u32, reserved: u32,
) -> i32 {
    if reserved != 0 || !matches!(view, 0 | 0x100 | 0x200) {
        return 87;
    }
    let Some(parent) = open_key_path(key) else { return 6 };
    let name = unsafe { rt::wide_to_string(subkey) }.unwrap_or_default();
    let name = name.trim_matches('\\').to_ascii_lowercase();
    if name.is_empty() {
        return 87;
    }
    let path = format!("{parent}\\{name}");
    let prefix = format!("{path}\\");
    with_registry(true, |store| {
        if store.keys().any(|child| child.starts_with(&prefix)) {
            return Err(5); // ERROR_ACCESS_DENIED
        }
        store.remove(&path).ok_or(2)
    }).map_or_else(|status| status, |_| 0)
}

pub unsafe extern "win64" fn RegDeleteKeyExA(
    key: usize, subkey: *const u8, view: u32, reserved: u32,
) -> i32 {
    let Some(units) = (unsafe { crate::storage::shell_string_units(subkey, false) }) else {
        return 87;
    };
    RegDeleteKeyExW(key, units.as_ptr(), view, reserved)
}

pub extern "win64" fn RegDeleteKeyW(key: usize, subkey: *const u16) -> i32 {
    RegDeleteKeyExW(key, subkey, 0, 0)
}

pub unsafe extern "win64" fn RegDeleteKeyA(key: usize, subkey: *const u8) -> i32 {
    unsafe { RegDeleteKeyExA(key, subkey, 0, 0) }
}

fn enumerated_registry_value(key: usize, index: u32) -> Result<(String, RegValue), i32> {
    let path = resolve_key_path(key, std::ptr::null());
    with_registry(false, |store| {
        let values = store.get(&path).ok_or(259)?;
        let mut values: Vec<_> = values.iter().collect();
        values.sort_unstable_by_key(|&(name, _)| name);
        let &(name, value) = values.get(index as usize).ok_or(259)?;
        if path.ends_with(r"\fonts") && std::env::var_os("MEAD_TRACE_FONTS").is_some() {
            rt::log(format_args!("RegEnumValue({path:?}, {index}) -> {name:?}"));
        }
        Ok((name.clone(), value.clone()))
    })
}

pub unsafe extern "win64" fn RegEnumValueA(
    key: usize, index: u32, name: *mut u8, name_length: *mut u32, reserved: *mut u32,
    kind: *mut u32, data: *mut u8, size: *mut u32,
) -> i32 {
    if name.is_null() || name_length.is_null() || !reserved.is_null() || (!data.is_null() && size.is_null()) {
        return 87;
    }
    if open_key_path(key).is_none() {
        return 6;
    }
    let (selected, mut value) = match enumerated_registry_value(key, index) {
        Ok(entry) => entry,
        Err(error) => return error,
    };
    if unsafe { name_length.read_unaligned() } as usize <= selected.len() {
        return 234;
    }
    unsafe {
        name.copy_from_nonoverlapping(selected.as_ptr(), selected.len());
        name.add(selected.len()).write(0);
        name_length.write_unaligned(selected.len() as u32);
    }
    shell_registry_ansi_data(&mut value);
    unsafe { write_registry_value(&value, kind, data, size) }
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
    let (name, value) = match enumerated_registry_value(key, index) {
        Ok(entry) => entry,
        Err(error) => return error,
    };
    let units: Vec<_> = name.encode_utf16().chain([0]).collect();
    if (unsafe { cch_value_name.read_unaligned() } as usize) < units.len() {
        return 234;
    }
    unsafe {
        value_name.copy_from_nonoverlapping(units.as_ptr(), units.len());
        cch_value_name.write_unaligned(units.len() as u32 - 1);
        write_registry_value(&value, kind, data, cb_data)
    }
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
fn enumerated_registry_subkey(key: usize, index: u32) -> Result<String, i32> {
    let parent = resolve_key_path(key, std::ptr::null());
    with_registry(false, |store| {
        let prefix = format!("{parent}\\");
        let children: std::collections::BTreeSet<_> = store.keys()
            .filter_map(|path| path.strip_prefix(&prefix)?.split('\\').next())
            .collect();
        children.into_iter().nth(index as usize).map(str::to_owned).ok_or(259)
    })
}

pub unsafe extern "win64" fn RegEnumKeyA(key: usize, index: u32, name: *mut u8, capacity: u32) -> i32 {
    let mut capacity = capacity;
    unsafe { RegEnumKeyExA(key, index, name, &mut capacity, std::ptr::null_mut(),
        std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) }
}

pub unsafe extern "win64" fn RegEnumKeyExA(
    key: usize, index: u32, name: *mut u8, name_length: *mut u32, reserved: *mut u32,
    class: *mut u8, class_length: *mut u32, last_write: *mut u8,
) -> i32 {
    if name.is_null() || name_length.is_null() || !reserved.is_null() || (!class.is_null() && class_length.is_null()) {
        return 87;
    }
    if open_key_path(key).is_none() {
        return 6;
    }
    let selected = match enumerated_registry_subkey(key, index) {
        Ok(name) => name,
        Err(error) => return error,
    };
    if unsafe { name_length.read_unaligned() } as usize <= selected.len() {
        return 234;
    }
    unsafe {
        name.copy_from_nonoverlapping(selected.as_ptr(), selected.len());
        name.add(selected.len()).write(0);
        name_length.write_unaligned(selected.len() as u32);
        if !class_length.is_null() {
            if !class.is_null() && class_length.read_unaligned() != 0 {
                class.write(0);
            }
            class_length.write_unaligned(0);
        }
        if !last_write.is_null() {
            last_write.cast::<u64>().write_unaligned(0);
        }
    }
    0
}

pub extern "win64" fn RegEnumKeyW(key: usize, index: u32, name: *mut u16, mut capacity: u32) -> i32 {
    RegEnumKeyExW(key, index, name, &mut capacity, std::ptr::null_mut(),
        std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
}

pub extern "win64" fn RegEnumKeyExW(
    key: usize,
    index: u32,
    name: *mut u16,
    cch_name: *mut u32,
    reserved: *mut u32,
    class: *mut u16,
    cch_class: *mut u32,
    last_write: *mut u8,
) -> i32 {
    if name.is_null() || cch_name.is_null() || !reserved.is_null()
        || (!class.is_null() && cch_class.is_null())
    {
        return 87;
    }
    if open_key_path(key).is_none() {
        return 6;
    }
    let selected = match enumerated_registry_subkey(key, index) {
        Ok(name) => name,
        Err(error) => return error,
    };
    let wide: Vec<_> = selected.encode_utf16().collect();
    if unsafe { cch_name.read_unaligned() } as usize <= wide.len() { return 234; }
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
    0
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
pub use linux_ansi::{RegCreateKeyA, RegCreateKeyExA, RegOpenKeyA};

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
