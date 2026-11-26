//! PE32 shell-link COM object and .lnk serialization.
use super::{f, k, low_allocate, Allocations, Runtime};
use mead_host::linux::ExecutableMapping;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::ptr;
use std::sync::Mutex;

const SHELL_LINK: u128 = 0x46000000000000c00000000000021401;
const SHELL_LINK_W: u128 = 0x46000000000000c000000000000214f9;
const PROPERTY_STORE: u128 = 0x99cfbd1dbacd028d44468cf2886d8eeb;
#[cfg(test)]
const APP_MODEL: u128 = 0xf3d5e12dd4e1d0a84b399f799f4c2855;
const PERSIST_FILE: u128 = 0x46000000000000c0000000000000010b;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const NO_INTERFACE: u32 = 0x8000_4002;
// This serialized property set uses string names instead of numeric PIDs.
const STRING_NAMED_PROPERTIES: u128 = 0xaef92c2b00089793_101b2e9cd5cdd505;
type Properties = BTreeMap<(u128, u32), Property>;

const NOT_IMPLEMENTED: u32 = 0x8000_4001;

const LINK: usize = 0;
const PERSIST: usize = 4;
const PROPERTY: usize = 8;
const LINK_TABLE: usize = 16;
const PERSIST_TABLE: usize = LINK_TABLE + 21 * 4;
const PROPERTY_TABLE: usize = PERSIST_TABLE + 9 * 4;

pub const METHODS: &[(&str, u32)] = &[
    ("QueryInterface", 3),
    ("AddRef", 1),
    ("Release", 1),
    ("GetPath", 5),
    ("GetIDList", 2),
    ("SetIDList", 2),
    ("GetDescription", 3),
    ("SetDescription", 2),
    ("GetWorkingDirectory", 3),
    ("SetWorkingDirectory", 2),
    ("GetArguments", 3),
    ("SetArguments", 2),
    ("GetHotkey", 2),
    ("SetHotkey", 2),
    ("GetShowCmd", 2),
    ("SetShowCmd", 2),
    ("GetIconLocation", 4),
    ("SetIconLocation", 3),
    ("SetRelativePath", 3),
    ("Resolve", 3),
    ("SetPath", 2),
    ("GetClassID", 2),
    ("IsDirty", 1),
    ("Load", 3),
    ("Save", 3),
    ("SaveCompleted", 2),
    ("GetCurFile", 2),
    ("GetCount", 2),
    ("GetAt", 3),
    ("GetValue", 3),
    ("SetValue", 3),
    ("Commit", 1),
];

pub type Links = HashMap<u32, Link>;

pub struct Link {
    _memory: ExecutableMapping,
    refs: u32,
    description: Vec<u16>,
    target: Vec<u16>,
    working_dir: Vec<u16>,
    arguments: Vec<u16>,
    icon: Vec<u16>,
    icon_index: u32,
    show: u32,
    hotkey: u16,
    dirty: bool,
    current_file: Option<Vec<u16>>,
    relative_base: Option<Vec<u16>>,
    relative_target: Vec<u16>,
    properties: Properties,
}

unsafe fn guid(address: u32) -> u128 {
    if address == 0 {
        0
    } else {
        unsafe { (address as *const u128).read_unaligned() }
    }
}

fn interface(base: u32, id: u128) -> u32 {
    match id {
        UNKNOWN | SHELL_LINK_W => base + LINK as u32,
        PERSIST_FILE => base + PERSIST as u32,
        PROPERTY_STORE => base + PROPERTY as u32,
        _ => 0,
    }
}

pub unsafe fn create(runtime: &Runtime, a: &[u32]) -> u32 {
    if a[4] == 0 {
        return 0x8000_4003;
    }
    let output = a[4] as *mut u32;
    unsafe { output.write_unaligned(0) };
    if unsafe { guid(a[0]) } != SHELL_LINK {
        return 0x8004_0154;
    }
    if a[1] != 0 {
        return 0x8004_0110;
    }
    let id = unsafe { guid(a[3]) };
    if interface(0x10000, id) == 0 {
        return NO_INTERFACE;
    }
    let Ok(mut memory) = ExecutableMapping::allocate_x86(4096, 0) else {
        return 0x8007_000e;
    };
    let base = memory.base() as u32;
    let write = |address: *mut u8, offset: usize, value| unsafe {
        address.add(offset).cast::<u32>().write_unaligned(value);
    };
    let data = memory.as_mut_ptr();
    write(data, LINK, base + LINK_TABLE as u32);
    write(data, PERSIST, base + PERSIST_TABLE as u32);
    write(data, PROPERTY, base + PROPERTY_TABLE as u32);
    for index in 0..21 {
        write(
            data,
            LINK_TABLE + index * 4,
            runtime.gates.import(runtime.com_offset + index),
        );
    }
    for (index, method) in (0..3).chain(21..27).enumerate() {
        write(
            data,
            PERSIST_TABLE + index * 4,
            runtime.gates.import(runtime.com_offset + method),
        );
    }
    for (index, method) in (0..3).chain(27..METHODS.len()).enumerate() {
        write(
            data,
            PROPERTY_TABLE + index * 4,
            runtime.gates.import(runtime.com_offset + method),
        );
    }
    runtime.shell_links.lock().unwrap().insert(
        base,
        Link {
            _memory: memory,
            refs: 1,
            description: Vec::new(),
            target: Vec::new(),
            working_dir: Vec::new(),
            arguments: Vec::new(),
            icon: Vec::new(),
            icon_index: 0,
            show: 1,
            hotkey: 0,
            dirty: false,
            current_file: None,
            relative_base: None,
            relative_target: Vec::new(),
            properties: BTreeMap::new(),
        },
    );
    unsafe { output.write_unaligned(interface(base, id)) };
    0
}

fn wide(address: u32) -> Vec<u16> {
    unsafe { mead_rt::wide_to_string(address as *const u16) }
        .unwrap_or_default()
        .encode_utf16()
        .collect()
}

unsafe fn copy_wide(text: &[u16], output: *mut u16, capacity: i32) -> u32 {
    if output.is_null() || capacity <= 0 {
        return 0x8007_0057;
    }
    let count = text.len().min(capacity as usize - 1);
    unsafe {
        ptr::copy_nonoverlapping(text.as_ptr().cast::<u8>(), output.cast(), count * 2);
        output.add(count).write_unaligned(0);
    }
    0
}

pub unsafe fn call(runtime: &Runtime, method: &str, a: &[u32]) -> u32 {
    let base = a[0] & 0xffff_0000;
    let mut links = runtime.shell_links.lock().unwrap();
    let Some(link) = links.get_mut(&base) else {
        return 0x8000_4003;
    };
    if matches!(
        method,
        "SetPath" | "SetDescription" | "SetWorkingDirectory" | "SetArguments"
            | "SetIconLocation" | "SetHotkey" | "SetShowCmd"
    ) {
        link.dirty = true;
    }
    match method {
        "QueryInterface" if a[2] != 0 => {
            let requested = interface(base, unsafe { guid(a[1]) });
            unsafe { (a[2] as *mut u32).write_unaligned(requested) };
            if requested == 0 {
                return NO_INTERFACE;
            }
            link.refs += 1;
        }
        "AddRef" => {
            link.refs += 1;
            return link.refs;
        }
        "Release" => {
            link.refs -= 1;
            let refs = link.refs;
            if refs == 0 {
                links.remove(&base);
            }
            return refs;
        }
        "SetPath" => {
            link.target = wide(a[1]);
            link.relative_target.clear();
        }
        "SetDescription" => link.description = wide(a[1]),
        "SetWorkingDirectory" => link.working_dir = wide(a[1]),
        "SetArguments" => link.arguments = wide(a[1]),
        "SetIconLocation" => {
            link.icon = wide(a[1]);
            link.icon_index = a[2];
        }
        "SetHotkey" => link.hotkey = a[1] as u16,
        "SetShowCmd" => link.show = a[1],
        "GetPath" => {
            let relative = (a[4] & 8 != 0).then(|| link.relative_candidate()).flatten();
            return unsafe {
                get_path(relative.as_deref().unwrap_or(&link.target), a[1] as *mut u16, a[2] as i32, a[3] as *mut u8)
            };
        }
        "SetRelativePath" => {
            if a[1] == 0 || a[2] != 0 {
                return 0x8007_0057;
            }
            let base = wide(a[1]);
            if shortcut_directory(&String::from_utf16_lossy(&base)).is_none() {
                return 0x8007_0057;
            }
            if link.relative_target.is_empty() {
                let original = link.current_file.as_deref().unwrap_or(&base);
                link.relative_target = relative_target(original, &link.target).unwrap_or_default();
            }
            link.relative_base = Some(base);
        }
        "Resolve" => {
            let exists = |target: &[u16]| {
                !target.is_empty()
                    && f::host_path(&String::from_utf16_lossy(target)).is_ok_and(|path| path.exists())
            };
            if !is_relative_target(&String::from_utf16_lossy(&link.target)) && exists(&link.target) {
                return 0;
            }
            if let Some(target) = link.relative_candidate().filter(|target| exists(target)) {
                if a[2] & 8 == 0 {
                    link.target = target;
                    link.dirty = true;
                }
                return 0;
            }
            return 0x8007_0002;
        }
        "GetIDList" => {
            if a[1] == 0 {
                return 0x8000_4003;
            }
            let output = a[1] as *mut u32;
            unsafe { output.write_unaligned(0) };
            if link.target.is_empty() {
                return 1;
            }
            let Some(units) = mead_winapi::shell32::filesystem_item_units(&link.target) else {
                return 0x8007_0057;
            };
            let address = low_allocate(&runtime.allocations, units.len() * 2);
            if address == 0 {
                return 0x8007_000e;
            }
            unsafe {
                (address as *mut u16).copy_from_nonoverlapping(units.as_ptr(), units.len());
                output.write_unaligned(address);
            }
        }
        "SetIDList" => {
            let folders = runtime.folders.lock().unwrap();
            let target = if let Some((_, path)) = folders.get(&a[1]) {
                path.strip_suffix(&[0]).unwrap_or(path).to_vec()
            } else if let Some(path) = unsafe {
                mead_winapi::shell32::item_path(a[1] as *const u16)
            } {
                path.encode_utf16().collect()
            } else {
                return 0x8007_0057;
            };
            link.target = target;
            link.relative_target.clear();
            link.dirty = true;
        }
        "GetDescription" | "GetWorkingDirectory" | "GetArguments" | "GetIconLocation" => {
            let text = match method {
                "GetDescription" => &link.description,
                "GetWorkingDirectory" => &link.working_dir,
                "GetArguments" => &link.arguments,
                _ => {
                    if a[3] == 0 {
                        return 0x8007_0057;
                    }
                    &link.icon
                }
            };
            let status = unsafe { copy_wide(text, a[1] as *mut u16, a[2] as i32) };
            if status == 0 && method == "GetIconLocation" {
                unsafe { (a[3] as *mut u32).write_unaligned(link.icon_index) };
            }
            return status;
        }
        "GetHotkey" | "GetShowCmd" => {
            if a[1] == 0 {
                return 0x8007_0057;
            }
            if method == "GetHotkey" {
                unsafe { (a[1] as *mut u16).write_unaligned(link.hotkey) };
            } else {
                unsafe { (a[1] as *mut u32).write_unaligned(link.show) };
            }
        }
        "GetClassID" if a[1] != 0 => unsafe { (a[1] as *mut u128).write_unaligned(SHELL_LINK) },
        "IsDirty" => return u32::from(!link.dirty),
        "Load" => {
            if a[1] == 0 {
                return 0x8007_0057;
            }
            if a[2] & 3 != 0 && a[2] & 3 != 2 {
                return 0x8003_0057;
            }
            let name = wide(a[1]);
            let path = String::from_utf16_lossy(&name);
            let file = match f::host_path(&path).and_then(std::fs::File::open) {
                Ok(file) => file,
                Err(error) => return match error.kind() {
                    std::io::ErrorKind::NotFound => 0x8007_0002,
                    std::io::ErrorKind::PermissionDenied => 0x8007_0005,
                    _ => 0x8000_4005,
                },
            };
            const MAX_LINK_SIZE: usize = 16 * 1024 * 1024;
            let mut bytes = Vec::new();
            if file.take(MAX_LINK_SIZE as u64 + 1).read_to_end(&mut bytes).is_err()
                || bytes.len() > MAX_LINK_SIZE
                || link.deserialize(&bytes).is_none()
            {
                return 0x8003_00fb;
            }
            link.current_file = Some(name);
            link.dirty = false;
        }
        "GetCurFile" => {
            if a[1] == 0 {
                return 0x8000_4003;
            }
            let prompt = [b'*' as u16, b'.' as u16, b'l' as u16, b'n' as u16, b'k' as u16];
            let name = link.current_file.as_deref().unwrap_or(&prompt);
            let address = low_allocate(&runtime.allocations, (name.len() + 1) * 2);
            unsafe { (a[1] as *mut u32).write_unaligned(address) };
            if address == 0 {
                return 0x8007_000e;
            }
            unsafe { copy_wide(name, address as *mut u16, (name.len() + 1) as i32) };
            return u32::from(link.current_file.is_none());
        }
        "Save" => {
            let remember = a[1] == 0 || a[2] != 0;
            let mut name = if a[1] == 0 {
                let Some(name) = &link.current_file else {
                    return 0x8007_0057;
                };
                name.clone()
            } else {
                wide(a[1])
            };
            let Some(bytes) = link.serialize() else {
                return 0x8007_0057;
            };
            name.push(0);
            let status = unsafe { super::write_guest_file(name.as_ptr(), &bytes) };
            if status == 0 && remember {
                name.pop();
                link.current_file = Some(name);
                link.dirty = false;
            }
            return status;
        }
        "GetCount" if a[1] != 0 => unsafe {
            (a[1] as *mut u32).write_unaligned(link.properties.len() as u32);
        },
        "GetAt" if a[2] != 0 => {
            let Some((&(format, id), _)) = link.properties.iter().nth(a[1] as usize) else {
                return 0x8007_0057;
            };
            unsafe {
                (a[2] as *mut u128).write_unaligned(format);
                ((a[2] + 16) as *mut u32).write_unaligned(id);
            }
        }
        "GetValue" => {
            if a[1] == 0 || a[2] == 0 {
                return 0x8007_0057;
            }
            let id = unsafe { ((a[1] + 16) as *const u32).read_unaligned() };
            let property = link.properties.get(&(unsafe { guid(a[1]) }, id));
            return unsafe {
                read_property(&runtime.allocations, property, a[2] as *mut u8)
            };
        }
        "SetValue" if a[1] != 0 && a[2] != 0 => {
            let format = unsafe { guid(a[1]) };
            if format == STRING_NAMED_PROPERTIES {
                return NOT_IMPLEMENTED;
            }
            let id = unsafe { ((a[1] + 16) as *const u32).read_unaligned() };
            let variant = a[2] as *const u8;
            let kind = unsafe { variant.cast::<u16>().read_unaligned() };
            let value = unsafe { variant.add(8) };
            let property = match kind {
                0 => {
                    link.dirty |= link.properties.remove(&(format, id)).is_some();
                    return 0;
                }
                8 | 31 => {
                    let pointer = unsafe { value.cast::<u32>().read_unaligned() };
                    Property::Text(wide(pointer))
                }
                11 => Property::Bool(unsafe { value.cast::<i16>().read_unaligned() } != 0),
                72 => {
                    let pointer = unsafe { value.cast::<u32>().read_unaligned() };
                    if pointer == 0 {
                        return 0x8007_0057;
                    }
                    Property::Guid(unsafe { guid(pointer) })
                }
                _ => {
                    let Some(width) = scalar_width(kind) else { return NOT_IMPLEMENTED };
                    let mut bits = [0; 8];
                    unsafe { ptr::copy_nonoverlapping(value, bits.as_mut_ptr(), width) };
                    Property::Scalar(kind, u64::from_le_bytes(bits))
                }
            };
            link.properties.insert((format, id), property);
            link.dirty = true;
        }
        "Commit" => {} // The containing IPersistFile::Save writes the store.
        "SaveCompleted" => {}
        _ => return NOT_IMPLEMENTED,
    }
    0
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

unsafe fn get_path(target: &[u16], output: *mut u16, capacity: i32, data: *mut u8) -> u32 {
    let status = unsafe { copy_wide(target, output, capacity.min(260)) };
    if status != 0 {
        return status;
    }
    if !data.is_null() {
        // WIN32_FIND_DATAW has the same layout in PE32 and PE32+.
        unsafe { data.write_bytes(0, 592) };
        if !target.is_empty() && !target.iter().any(|&unit| unit == 42 || unit == 63) {
            let path: Vec<_> = target.iter().copied().chain([0]).collect();
            let last_error = mead_rt::guest_last_error();
            let handle = unsafe { f::FindFirstFileW(path.as_ptr(), data) };
            if handle != usize::MAX {
                f::FindClose(handle);
            }
            mead_rt::set_guest_last_error(last_error);
        }
    }
    u32::from(target.is_empty())
}

fn push_wide(output: &mut Vec<u8>, value: &[u16]) {
    for &word in value {
        output.extend_from_slice(&word.to_le_bytes());
    }
}

enum Property {
    Text(Vec<u16>),
    Bool(bool),
    Scalar(u16, u64),
    Guid(u128),
}

fn scalar_width(kind: u16) -> Option<usize> {
    match kind {
        16 | 17 => Some(1), // I1, UI1
        2 | 18 => Some(2), // I2, UI2
        3 | 4 | 19 => Some(4), // I4, R4, UI4
        5 | 7 | 20 | 21 | 64 => Some(8), // R8, DATE, I8, UI8, FILETIME
        _ => None,
    }
}

unsafe fn read_property(
    allocations: &Mutex<Allocations>,
    property: Option<&Property>,
    output: *mut u8,
) -> u32 {
    unsafe { output.write_bytes(0, 16) };
    let (kind, value) = match property {
        None => return 0,
        Some(Property::Bool(value)) => (11u16, if *value { 0xffff } else { 0 }),
        Some(Property::Scalar(kind, bits)) => (*kind, *bits),
        Some(Property::Text(text)) => {
            let address = low_allocate(allocations, (text.len() + 1) * 2);
            if address == 0 {
                return 0x8007_000e;
            }
            let destination = address as *mut u16;
            unsafe {
                ptr::copy_nonoverlapping(text.as_ptr(), destination, text.len());
                destination.add(text.len()).write(0);
            }
            (31, u64::from(address))
        }
        Some(Property::Guid(value)) => {
            let address = low_allocate(allocations, 16);
            if address == 0 {
                return 0x8007_000e;
            }
            unsafe { (address as *mut u128).write_unaligned(*value) };
            (72, u64::from(address))
        }
    };
    unsafe {
        output.cast::<u16>().write_unaligned(kind);
        output.add(8).cast::<u64>().write_unaligned(value);
    }
    0
}

fn write_properties(output: &mut Vec<u8>, properties: &Properties) {
    if properties.is_empty() {
        return;
    }
    // MS-SHLLINK 2.5.7 and MS-PROPSTORE 2.2: group numeric IDs by FMTID.
    let block = output.len();
    push_u32(output, 0);
    push_u32(output, 0xa000_0009);
    let mut current = None;
    for (&(format, id), property) in properties {
        if !current.is_some_and(|(key, _)| key == format) {
            if let Some((_, offset)) = current {
                push_u32(output, 0); // End of stored values.
                write_size(output, offset);
            }
            current = Some((format, output.len()));
            push_u32(output, 0);
            push_u32(output, 0x5350_5331);
            output.extend_from_slice(&format.to_le_bytes());
        }
        let start = output.len();
        push_u32(output, 0);
        push_u32(output, id);
        output.push(0); // Reserved.
        match property {
            Property::Text(text) => {
                push_u32(output, 31); // VT_LPWSTR
                push_u32(output, text.len() as u32 + 1);
                push_wide(output, text);
                output.extend_from_slice(&[0, 0]);
                if text.len() % 2 == 0 {
                    output.extend_from_slice(&[0, 0]);
                }
            }
            Property::Bool(value) => {
                push_u32(output, 11);
                push_u32(output, if *value { 0xffff } else { 0 });
            }
            Property::Scalar(kind, bits) => {
                push_u32(output, u32::from(*kind));
                let width = scalar_width(*kind).unwrap();
                output.extend_from_slice(&bits.to_le_bytes()[..width]);
                output.resize(output.len() + width.next_multiple_of(4) - width, 0);
            }
            Property::Guid(value) => {
                push_u32(output, 72);
                output.extend_from_slice(&value.to_le_bytes());
            }
        }
        write_size(output, start);
    }
    if let Some((_, offset)) = current {
        push_u32(output, 0); // End of stored values.
        write_size(output, offset);
    }
    push_u32(output, 0); // End of stored property sets.
    write_size(output, block);
}

fn write_size(output: &mut [u8], start: usize) {
    let size = (output.len() - start) as u32;
    output[start..start + 4].copy_from_slice(&size.to_le_bytes());
}

fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (data, rest) = bytes.split_at_checked(count)?;
    *bytes = rest;
    Some(data)
}

fn dword(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes.chunks_exact(2).map(|word| u16::from_le_bytes([word[0], word[1]])).collect()
}

fn is_relative_target(path: &str) -> bool {
    !path.starts_with(['\\', '/']) && path.as_bytes().get(1) != Some(&b':')
}

fn shortcut_directory(path: &str) -> Option<&str> {
    if is_relative_target(path) {
        return None;
    }
    path.rsplit_once(['\\', '/']).map(|(directory, _)| directory)
}

fn relative_target(base: &[u16], target: &[u16]) -> Option<Vec<u16>> {
    let target = String::from_utf16_lossy(target);
    if is_relative_target(&target) {
        return Some(target.encode_utf16().collect());
    }
    let base = String::from_utf16_lossy(base);
    let mut directory = shortcut_directory(&base)?.split(['\\', '/']).peekable();
    let mut target = target.split(['\\', '/']).peekable();
    if !directory.peek()?.ends_with(':') || !directory.peek()?.eq_ignore_ascii_case(target.peek()?) {
        return None;
    }
    while matches!((directory.peek(), target.peek()), (Some(left), Some(right)) if left.eq_ignore_ascii_case(right)) {
        directory.next();
        target.next();
    }
    let parents = directory.map(|_| "..");
    Some(parents.chain(target).collect::<Vec<_>>().join("\\").encode_utf16().collect())
}

fn ansi(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let length = i32::try_from(bytes.len()).ok()?;
    let mut output = vec![0; bytes.len()];
    let written = unsafe {
        k::MultiByteToWideChar(0, 0, bytes.as_ptr(), length, output.as_mut_ptr(), length)
    };
    if written <= 0 {
        return None;
    }
    output.truncate(written as usize);
    Some(output)
}

fn local_link_info(info: &[u8]) -> Option<Vec<u16>> {
    let header = dword(info, 4)? as usize;
    if (header != 28 && header < 36) || header > info.len() || dword(info, 8)? & 1 == 0 {
        return None;
    }
    let string = |ansi_field, wide_field| {
        let wide = if header >= 36 { dword(info, wide_field)? as usize } else { 0 };
        let offset = if wide == 0 { dword(info, ansi_field)? as usize } else { wide };
        let bytes = info.get(offset..).filter(|_| offset >= header)?;
        if wide != 0 {
            let count = bytes.chunks_exact(2).position(|word| word == [0, 0])?;
            Some(utf16(&bytes[..count * 2]))
        } else {
            ansi(&bytes[..bytes.iter().position(|&byte| byte == 0)?])
        }
    };
    let mut path = string(16, 28)?;
    path.extend(string(24, 32)?);
    Some(path)
}

fn read_properties(mut bytes: &[u8], properties: &mut Properties) -> Option<()> {
    loop {
        let size = dword(bytes, 0)? as usize;
        if size == 0 {
            return Some(());
        }
        let storage = take(&mut bytes, size)?;
        if dword(storage, 4)? != 0x5350_5331 {
            continue;
        }
        let format = u128::from_le_bytes(storage.get(8..24)?.try_into().ok()?);
        if format == STRING_NAMED_PROPERTIES {
            continue;
        }
        let mut values = storage.get(24..)?;
        loop {
            let size = dword(values, 0)? as usize;
            if size == 0 {
                break;
            }
            let entry = take(&mut values, size)?;
            let id = dword(entry, 4)?;
            let value = match dword(entry, 9)? {
                11 => Property::Bool(dword(entry, 13)? as u16 != 0),
                31 => {
                    let count = dword(entry, 13)? as usize;
                    let text = utf16(entry.get(17..17 + count.checked_mul(2)?)?);
                    Property::Text(text.strip_suffix(&[0])?.to_vec())
                }
                72 => Property::Guid(u128::from_le_bytes(entry.get(13..29)?.try_into().ok()?)),
                kind => {
                    let Some(width) = u16::try_from(kind).ok().and_then(scalar_width) else {
                        continue;
                    };
                    entry.get(13..13 + width.next_multiple_of(4))?;
                    let mut bits = [0; 8];
                    bits[..width].copy_from_slice(entry.get(13..13 + width)?);
                    Property::Scalar(kind as u16, u64::from_le_bytes(bits))
                }
            };
            properties.insert((format, id), value);
        }
    }
}

impl Link {
    fn relative_candidate(&self) -> Option<Vec<u16>> {
        let base = String::from_utf16_lossy(self.relative_base.as_ref().or(self.current_file.as_ref())?);
        let directory = shortcut_directory(&base)?;
        let relative = if self.relative_target.is_empty() { &self.target } else { &self.relative_target };
        let relative = String::from_utf16_lossy(relative);
        if relative.is_empty() || !is_relative_target(&relative) {
            return None;
        }
        Some(format!("{directory}\\{relative}").encode_utf16().collect())
    }

    fn deserialize(&mut self, mut bytes: &[u8]) -> Option<()> {
        let header = take(&mut bytes, 76)?;
        if dword(header, 0)? != 76 || header[4..20] != SHELL_LINK.to_le_bytes() {
            return None;
        }
        let flags = dword(header, 20)?;
        if flags & 1 != 0 {
            let size = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().ok()?);
            take(&mut bytes, usize::from(size))?;
        }
        let local_target = if flags & 2 != 0 {
            let size = dword(bytes, 0)? as usize;
            let info = take(&mut bytes, size)?;
            if flags & 0x100 == 0 && dword(info, 8)? & 1 != 0 {
                Some(local_link_info(info)?)
            } else {
                None
            }
        } else {
            None
        };
        let mut strings = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for (text, bit) in strings.iter_mut().zip([4, 8, 16, 32, 64]) {
            if flags & bit != 0 {
                let count = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().ok()?);
                *text = if flags & 0x80 != 0 {
                    utf16(take(&mut bytes, usize::from(count) * 2)?)
                } else {
                    ansi(take(&mut bytes, usize::from(count))?)?
                };
            }
        }
        let relative = strings[1].clone();
        if let Some(target) = local_target {
            strings[1] = target;
        }
        if strings[1].is_empty() {
            return None;
        }
        let mut properties = BTreeMap::new();
        loop {
            let size = dword(bytes, 0)? as usize;
            if size == 0 {
                break;
            }
            let block = take(&mut bytes, size)?;
            if dword(block, 4)? == 0xa000_0009 {
                read_properties(block.get(8..)?, &mut properties)?;
            }
        }
        [self.description, self.target, self.working_dir, self.arguments, self.icon] = strings;
        self.relative_target = relative;
        self.relative_base = None;
        self.icon_index = dword(header, 56)?;
        self.show = dword(header, 60)?;
        self.hotkey = u16::from_le_bytes(header[64..66].try_into().ok()?);
        self.properties = properties;
        Some(())
    }

    fn serialize(&self) -> Option<Vec<u8>> {
        if self.target.is_empty() {
            return None;
        }
        // A Unicode StringData target is also understood by guests that skip LinkInfo.
        let strings = [
            (&self.description, 4),
            (&self.target, 8),
            (&self.working_dir, 16),
            (&self.arguments, 32),
            (&self.icon, 64),
        ];
        let mut output = Vec::new();
        push_u32(&mut output, 76);
        output.extend_from_slice(&SHELL_LINK.to_le_bytes());
        let flags = strings
            .iter()
            .filter(|(text, _)| !text.is_empty())
            .fold(0x80, |flags, (_, bit)| flags | bit);
        push_u32(&mut output, flags);
        output.resize(56, 0);
        push_u32(&mut output, self.icon_index);
        push_u32(&mut output, self.show);
        output.extend_from_slice(&self.hotkey.to_le_bytes());
        output.resize(76, 0);
        for (text, _) in strings {
            if text.is_empty() {
                continue;
            }
            output.extend_from_slice(&u16::try_from(text.len()).ok()?.to_le_bytes());
            push_wide(&mut output, text);
        }
        write_properties(&mut output, &self.properties);
        push_u32(&mut output, 0); // TerminalBlock
        Some(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_link_relative_target_uses_shortcut_directory() {
        let wide = |path: &str| path.encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            relative_target(&wide(r"C:\Links\Editor.lnk"), &wide(r"c:\Apps\Editor.exe")),
            Some(wide(r"..\Apps\Editor.exe"))
        );
        assert_eq!(
            relative_target(&wide(r"C:\Editor.lnk"), &wide(r"C:\Apps\Editor.exe")),
            Some(wide(r"Apps\Editor.exe"))
        );
        assert!(relative_target(&wide(r"C:\Editor.lnk"), &wide(r"D:\Editor.exe")).is_none());
    }

    #[test]
    fn shell_link_get_path_returns_empty_status_and_clears_find_data() {
        let mut output = [0xffff; 2];
        let mut data = [0xff; 592];
        unsafe {
            assert_eq!(get_path(&[], output.as_mut_ptr(), 2, data.as_mut_ptr()), 1);
            assert_eq!(get_path(&[65], output.as_mut_ptr(), 2, ptr::null_mut()), 0);
        }
        assert_eq!(output, [65, 0]);
        assert_eq!(data, [0; 592]);
    }

    #[test]
    fn shell_link_info_prefers_unicode_and_checks_offsets() {
        let mut info = vec![0; 36];
        info[4..8].copy_from_slice(&36u32.to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes());
        info[16..20].copy_from_slice(&36u32.to_le_bytes());
        info[24..28].copy_from_slice(&39u32.to_le_bytes());
        info[28..32].copy_from_slice(&40u32.to_le_bytes());
        info[32..36].copy_from_slice(&48u32.to_le_bytes());
        info.extend_from_slice(b"C:\0\0");
        push_wide(&mut info, &[67, 58, 92, 0]);
        push_wide(&mut info, &[0x03bb, 0]);
        write_size(&mut info, 0);
        assert_eq!(local_link_info(&info), Some(vec![67, 58, 92, 0x03bb]));
        assert!(local_link_info(&info[..50]).is_none());
        info[32..36].copy_from_slice(&4u32.to_le_bytes());
        assert!(local_link_info(&info).is_none());
    }

    #[test]
    fn shell_link_load_round_trips_and_rejects_truncated_data() {
        let target: Vec<_> = r"C:\Editor.exe".encode_utf16().collect();
        let mut link = Link {
            _memory: ExecutableMapping::allocate_x86(1, 0).unwrap(),
            refs: 1,
            description: vec![0x03bb],
            target: target.clone(),
            working_dir: Vec::new(),
            arguments: vec![b'x' as u16],
            icon: Vec::new(),
            icon_index: u32::MAX,
            show: 3,
            hotkey: 0x241,
            dirty: false,
            current_file: None,
            relative_base: None,
            relative_target: Vec::new(),
            properties: BTreeMap::from([
                ((APP_MODEL, 5), Property::Text(vec![0x03bb])),
                ((APP_MODEL, 6), Property::Bool(true)),
                ((APP_MODEL, 7), Property::Scalar(19, 42)),
                ((APP_MODEL, 8), Property::Guid(APP_MODEL)),
                ((APP_MODEL + 1, 5), Property::Scalar(19, 43)),
                ((APP_MODEL + 1, 6), Property::Scalar(2, 0xff80)),
                ((APP_MODEL + 1, 7), Property::Scalar(64, 0x01db_fffe_ffff_abcd)),
            ]),
        };
        let bytes = link.serialize().unwrap();
        link.target.clear();
        link.properties.clear();
        for end in 0..bytes.len() {
            assert!(link.deserialize(&bytes[..end]).is_none());
            assert!(link.target.is_empty());
            assert!(link.properties.is_empty());
        }
        assert_eq!(link.deserialize(&bytes), Some(()));
        assert_eq!(link.target, target);
        assert!(matches!(link.properties.get(&(APP_MODEL + 1, 5)), Some(Property::Scalar(19, 43))));
        assert_eq!(link.serialize().unwrap(), bytes);
    }

    #[test]
    fn shell_link_property_readback_uses_clearable_guest_allocations() {
        let allocations = Mutex::new(Allocations::default());
        let variant = low_allocate(&allocations, 16);
        assert_ne!(variant, 0);
        let output = variant as *mut u8;
        let text = Property::Text(vec![0x03bb]);
        unsafe {
            assert_eq!(read_property(&allocations, Some(&text), output), 0);
            assert_eq!(output.cast::<u16>().read_unaligned(), 31);
            let address = output.add(8).cast::<u32>().read_unaligned();
            assert_eq!(std::slice::from_raw_parts(address as *const u16, 2), &[0x03bb, 0]);
            assert_eq!(super::super::clear_guest_variant(&allocations, variant), 0);
            assert!(!allocations.lock().unwrap().contains_key(&address));
            assert_eq!(read_property(&allocations, None, output), 0);
            assert_eq!(std::slice::from_raw_parts(output, 16), &[0; 16]);
        }
    }

    #[test]
    fn shell_link_wide_output_respects_capacity() {
        let text: Vec<_> = "C:\\Editor.exe".encode_utf16().collect();
        let mut output = [0xffff; 4];
        unsafe {
            assert_eq!(copy_wide(&text, output.as_mut_ptr(), -1), 0x8007_0057);
            assert_eq!(output, [0xffff; 4]);
            assert_eq!(copy_wide(&text, output.as_mut_ptr(), 3), 0);
        }
        assert_eq!(output, [b'C' as u16, b':' as u16, 0, 0xffff]);
    }

    #[test]
    fn writes_app_id_as_a_serialized_unicode_property() {
        let mut block = Vec::new();
        let properties = BTreeMap::from([((APP_MODEL, 5), Property::Text("Editor".encode_utf16().collect()))]);
        write_properties(&mut block, &properties);
        let dword = |offset| u32::from_le_bytes(block[offset..offset + 4].try_into().unwrap());
        assert_eq!(dword(0) as usize, block.len());
        assert_eq!(dword(4), 0xa000_0009);
        assert_eq!(dword(8) as usize, block.len() - 12);
        assert_eq!(&block[16..32], &APP_MODEL.to_le_bytes());
        assert_eq!(dword(36), 5);
        assert_eq!(dword(41), 31);
        assert_eq!(dword(45), 7);
        assert_eq!(&block[49..61], b"E\0d\0i\0t\0o\0r\0");
        assert_eq!(dword(block.len() - 4), 0);
    }
}
