//! Guest MSI records and UI callback registration.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{
    LazyLock, Mutex,
    atomic::{AtomicU32, Ordering},
};

#[derive(Clone)]
enum Value {
    Number(i32),
    Text(String),
}

struct State {
    records: HashMap<u32, Vec<Option<Value>>>,
    ui_level: u32,
    owner: u32,
    external_ui: (u32, u32, u32),
    log: Option<std::fs::File>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| {
    Mutex::new(State {
        records: HashMap::new(),
        ui_level: 5, // INSTALLUILEVEL_FULL
        owner: 0,
        external_ui: (0, 0, 0),
        log: None,
    })
});
static NEXT_RECORD: AtomicU32 = AtomicU32::new(0x5200_0000);

pub fn ordinal(ordinal: u16) -> Option<&'static str> {
    Some(match ordinal {
        8 => "MsiCloseHandle",
        17 => "MsiCreateRecord",
        45 => "MsiEnumProductsW",
        70 => "MsiGetProductInfoW",
        205 => "MsiEnumRelatedProductsW",
        88 => "MsiInstallProductW",
        115 => "MsiRecordGetFieldCount",
        116 => "MsiRecordGetInteger",
        118 => "MsiRecordGetStringW",
        121 => "MsiRecordSetInteger",
        125 => "MsiRecordSetStringW",
        137 => "MsiSetExternalUIW",
        141 => "MsiSetInternalUI",
        169 => "MsiEnableLogW",
        171 => "MsiFormatRecordW",
        _ => return None,
    })
}

pub fn record(name: &str, a: &[u32]) -> Option<(u32, u32)> {
    const NULL_INTEGER: u32 = i32::MIN as u32;
    const INVALID_HANDLE: u32 = 6;
    const INVALID_PARAMETER: u32 = 87;
    if name == "MsiInstallProductW" {
        let Some(path) = (unsafe { mead_rt::wide_to_string(a[0] as *const u16) }) else {
            return Some((2, INVALID_PARAMETER));
        };
        if let Some(log) = STATE.lock().unwrap().log.as_mut() {
            let _ = writeln!(log, "Installing {path}");
        }
        let result = crate::install_runtime_msi::run(&path);
        if let Some(log) = STATE.lock().unwrap().log.as_mut() {
            let _ = writeln!(log, "Package result: {result:?}");
        }
        return Some((
            2,
            match result {
                Ok(()) => 0,
                Err(error) => {
                    mead_rt::log!(format_args!("MsiInstallProductW({path:?}): {error}"));
                    match error.kind() {
                        std::io::ErrorKind::NotFound => 1619,
                        std::io::ErrorKind::AlreadyExists => 1638,
                        _ => 1603,
                    }
                }
            },
        ));
    }
    if let Some(result) = product_query(name, a) {
        return Some(result);
    }
    let mut state = STATE.lock().unwrap();
    Some(match name {
        "MsiCreateRecord" => {
            if a[0] > u16::MAX as u32 {
                return Some((1, 0));
            }
            let handle = NEXT_RECORD.fetch_add(1, Ordering::Relaxed);
            state.records.insert(handle, vec![None; a[0] as usize + 1]);
            (1, handle)
        }
        "MsiCloseHandle" => (
            1,
            if a[0] == 0 || state.records.remove(&a[0]).is_some() {
                0
            } else {
                INVALID_HANDLE
            },
        ),
        "MsiRecordGetFieldCount" => (
            1,
            state
                .records
                .get(&a[0])
                .map_or(0, |record| record.len() as u32 - 1),
        ),
        "MsiRecordGetInteger" => {
            let value = state
                .records
                .get(&a[0])
                .and_then(|record| record.get(a[1] as usize))
                .and_then(Option::as_ref);
            (
                2,
                match value {
                    Some(Value::Number(number)) => *number as u32,
                    Some(Value::Text(text)) => text
                        .parse::<i32>()
                        .map_or(NULL_INTEGER, |number| number as u32),
                    None => NULL_INTEGER,
                },
            )
        }
        "MsiRecordSetInteger" | "MsiRecordSetStringW" => {
            let Some(record) = state.records.get_mut(&a[0]) else {
                return Some((3, INVALID_HANDLE));
            };
            let Some(field) = record.get_mut(a[1] as usize) else {
                return Some((3, 1627));
            };
            *field = if name == "MsiRecordSetInteger" {
                (a[2] != NULL_INTEGER).then_some(Value::Number(a[2] as i32))
            } else {
                unsafe { mead_rt::wide_to_string(a[2] as *const u16) }
                    .filter(|text| !text.is_empty())
                    .map(Value::Text)
            };
            (3, 0)
        }
        "MsiRecordGetStringW" => {
            let Some(record) = state.records.get(&a[0]) else {
                return Some((4, INVALID_HANDLE));
            };
            if a[3] == 0 {
                return Some((4, INVALID_PARAMETER));
            }
            let value = field_text(record.get(a[1] as usize).and_then(Option::as_ref));
            (4, wide_result(a[2], a[3], &value))
        }
        "MsiFormatRecordW" => {
            let Some(record) = state.records.get(&a[1]) else {
                return Some((4, INVALID_HANDLE));
            };
            let value = if let Some(Some(Value::Text(template))) = record.first() {
                let mut value = String::new();
                let mut rest = template.as_str();
                while let Some((prefix, field)) = rest.split_once('[') {
                    value.push_str(prefix);
                    let Some((index, suffix)) = field.split_once(']') else {
                        value.push('[');
                        rest = field;
                        break;
                    };
                    if let Ok(index) = index.parse::<usize>() {
                        value.push_str(&field_text(record.get(index).and_then(Option::as_ref)));
                    } else {
                        value.push('[');
                        value.push_str(index);
                        value.push(']');
                    }
                    rest = suffix;
                }
                value.push_str(rest);
                value
            } else {
                record
                    .iter()
                    .enumerate()
                    .skip(1)
                    .map(|(index, value)| format!("{index}: {}", field_text(value.as_ref())))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            (4, wide_result(a[2], a[3], &value))
        }
        "MsiSetInternalUI" => {
            let previous = state.ui_level;
            // INSTALLUILEVEL_NOCHANGE leaves the current mode in place.
            if a[0] != 0 {
                state.ui_level = a[0];
            }
            if a[1] != 0 {
                let owner = a[1] as *mut u32;
                let requested = unsafe { owner.read_unaligned() };
                unsafe { owner.write_unaligned(state.owner) };
                state.owner = requested;
            }
            (2, previous)
        }
        "MsiEnableLogW" => {
            let path = unsafe { mead_rt::wide_to_string(a[1] as *const u16) };
            if a[0] == 0 || path.as_deref().is_none_or(str::is_empty) {
                state.log = None;
                return Some((3, 0));
            }
            let path = match mead_winapi::storage::installer_destination(path.as_deref().unwrap()) {
                Ok(path) => path,
                Err(_) => return Some((3, 1622)),
            };
            let append = a[2] & 1 != 0;
            match std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .append(append)
                .truncate(!append)
                .open(path)
            {
                Ok(log) => {
                    state.log = Some(log);
                    (3, 0)
                }
                Err(_) => (3, 1622),
            }
        }
        "MsiSetExternalUIW" => {
            let old = std::mem::replace(&mut state.external_ui, (a[0], a[1], a[2]));
            (3, old.0)
        }
        _ => return None,
    })
}

fn field_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Text(text)) => text.clone(),
        None => String::new(),
    }
}

fn wide_result(output: u32, length: u32, value: &str) -> u32 {
    if length == 0 {
        return 87;
    }
    let units: Vec<_> = value.encode_utf16().collect();
    let count = length as *mut u32;
    let capacity = unsafe { count.read_unaligned() } as usize;
    unsafe { count.write_unaligned(units.len() as u32) };
    if output != 0 && capacity != 0 {
        let length = units.len().min(capacity - 1);
        unsafe {
            mead_winapi::kernel32::write_wide_zero_terminated(output as *mut u16, &units[..length])
        };
    }
    if (output != 0 && capacity > units.len()) || units.is_empty() {
        0
    } else {
        234
    }
}

const PRODUCTS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

fn product_query(name: &str, a: &[u32]) -> Option<(u32, u32)> {
    use mead_winapi::advapi32;
    match name {
        "MsiEnumProductsW" | "MsiEnumRelatedProductsW" => {
            let related = name == "MsiEnumRelatedProductsW";
            let (count, index, output) = if related {
                (4, a[2], a[3])
            } else {
                (2, a[0], a[1])
            };
            if output == 0 || (related && (a[0] == 0 || a[1] != 0)) {
                return Some((count, 87));
            }
            let upgrade = if related {
                unsafe { mead_rt::wide_to_string(a[0] as *const u16) }
            } else {
                None
            };
            let Ok(products) = advapi32::installer_registry_children(PRODUCTS) else {
                return Some((count, 5));
            };
            let product = products
                .into_iter()
                .filter(|product| {
                    if product.len() != 38 || !product.starts_with('{') || !product.ends_with('}') {
                        return false;
                    }
                    if let Some(upgrade) = &upgrade {
                        advapi32::installer_registry_string(
                            &format!(r"{PRODUCTS}\{product}"),
                            "UpgradeCode",
                        )
                        .ok()
                        .flatten()
                        .is_some_and(|code| code.eq_ignore_ascii_case(upgrade))
                    } else {
                        advapi32::installer_registry_string(
                            &format!(r"{PRODUCTS}\{product}"),
                            "DisplayVersion",
                        )
                        .ok()
                        .flatten()
                        .is_some()
                    }
                })
                .nth(index as usize);
            let Some(product) = product else {
                return Some((count, 259));
            };
            let units: Vec<_> = product.to_ascii_uppercase().encode_utf16().collect();
            unsafe {
                mead_winapi::kernel32::write_wide_zero_terminated(output as *mut u16, &units)
            };
            Some((count, 0))
        }
        "MsiSourceListAddSourceExW" => {
            let product = unsafe { mead_rt::wide_to_string(a[0] as *const u16) };
            let source = unsafe { mead_rt::wide_to_string(a[4] as *const u16) };
            let (Some(product), Some(mut source)) = (product, source) else {
                return Some((6, 87));
            };
            if a[1] != 0 || a[2] != 4 || source.is_empty() || !valid_product_code(&product) {
                return Some((6, 87));
            }
            let (kind, separator) = match a[3] {
                1 => ("Net", '\\'),
                2 => ("URL", '/'),
                _ => return Some((6, 87)),
            };
            if !source.ends_with(separator) {
                source.push(separator);
            }
            Some((
                6,
                advapi32::installer_add_source(
                    &format!(r"{PRODUCTS}\{product}"),
                    kind,
                    source,
                    a[5],
                ),
            ))
        }
        "MsiGetProductInfoW" => {
            if a[0] == 0 || a[1] == 0 {
                return Some((4, 87));
            }
            let product =
                unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
            let property =
                unsafe { mead_rt::wide_to_string(a[1] as *const u16) }.unwrap_or_default();
            if product.len() != 38 || product.contains(['\\', '/']) {
                return Some((4, 87));
            }
            let path = format!(r"{PRODUCTS}\{product}");
            if advapi32::installer_registry_string(&path, "DisplayVersion")
                .ok()
                .flatten()
                .is_none()
            {
                return Some((4, 1605));
            }
            let name = match property.as_str() {
                "VersionString" | "Version" => "DisplayVersion",
                "InstalledProductName" | "ProductName" => "DisplayName",
                "Publisher" => "Publisher",
                _ => return Some((4, 1608)),
            };
            let value = advapi32::installer_registry_string(&path, name)
                .ok()
                .flatten()
                .unwrap_or_default();
            Some((4, wide_result(a[2], a[3], &value)))
        }
        _ => None,
    }
}

fn valid_product_code(code: &str) -> bool {
    code.len() == 38
        && code.bytes().enumerate().all(|(index, byte)| match index {
            0 => byte == b'{',
            37 => byte == b'}',
            9 | 14 | 19 | 24 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}
