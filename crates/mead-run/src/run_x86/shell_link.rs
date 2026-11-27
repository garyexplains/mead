//! PE32 shell-link COM object and .lnk serialization.
use super::{f, k, low_allocate, Allocations, Runtime};
use mead_host::linux::ExecutableMapping;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::ptr;
use std::sync::{Arc, Mutex};

const CLASS_FACTORY: u128 = 0x46000000000000c00000000000000001;
const SHELL_LINK: u128 = 0x46000000000000c00000000000021401;
const DATA_LIST_IID: u128 = 0xe11203c9a0002fb911d0b1c345e2b4ae;
const SHELL_LINK_A: u128 = 0x46000000000000c000000000000214ee;
const SHELL_LINK_W: u128 = 0x46000000000000c000000000000214f9;
const PROPERTY_STORE: u128 = 0x99cfbd1dbacd028d44468cf2886d8eeb;
#[cfg(test)]
const APP_MODEL: u128 = 0xf3d5e12dd4e1d0a84b399f799f4c2855;
const PERSIST_STREAM: u128 = 0x46000000000000c00000000000000109;
const PERSIST_IID: u128 = 0x46000000000000c0000000000000010c;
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
const ANSI_LINK: usize = 12;
const LINK_TABLE: usize = 16;
const PERSIST_TABLE: usize = LINK_TABLE + 21 * 4;
const PROPERTY_TABLE: usize = PERSIST_TABLE + 9 * 4;
const DATA_LIST: usize = 256;
const DATA_LIST_TABLE: usize = DATA_LIST + 4;
const DATA_LIST_METHODS: usize = 32;
const STREAM_METHODS: usize = 37;
const FACTORY_METHODS: usize = 40;
const STREAM_PERSIST: usize = DATA_LIST_TABLE + 8 * 4;
const STREAM_PERSIST_TABLE: usize = STREAM_PERSIST + 4;
const MAX_LINK_SIZE: usize = 16 * 1024 * 1024;
const PROPERTY_BLOCK: u32 = 0xa000_0009;
const ENVIRONMENT_BLOCK: u32 = 0xa000_0001;
const STRUCTURAL_FLAGS: u32 = 0xff | 0x200;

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
    ("AddDataBlock", 2),
    ("CopyDataBlock", 3),
    ("RemoveDataBlock", 2),
    ("GetFlags", 2),
    ("SetFlags", 2),
    ("StreamLoad", 2),
    ("StreamSave", 3),
    ("GetSizeMax", 2),
    ("FactoryQueryInterface", 3),
    ("FactoryAddRef", 1),
    ("FactoryRelease", 1),
    ("FactoryCreateInstance", 4),
    ("FactoryLockServer", 2),
];

pub type Links = HashMap<u32, Link>;

pub(super) type Factories = HashMap<u32, Factory>;

pub(super) struct Factory {
    _mapping: ExecutableMapping,
    refs: u32,
    class: u128,
}

pub(super) unsafe fn class_object(runtime: &Runtime, args: &[u32]) -> Option<u32> {
    let class = unsafe { guid(args[0]) };
    if class != SHELL_LINK && !super::msxml::is_document_class(class) {
        return None;
    }
    let output = args[4] as *mut u32;
    if output.is_null() {
        return Some(0x8000_4003);
    }
    unsafe { output.write_unaligned(0) };
    if args[3] == 0 {
        return Some(0x8007_0057);
    }
    if args[1] & 1 == 0 {
        return Some(0x8004_0154);
    }
    if !matches!(unsafe { guid(args[3]) }, UNKNOWN | CLASS_FACTORY) {
        return Some(NO_INTERFACE);
    }
    let Ok(mut mapping) = ExecutableMapping::allocate_x86(24, 0) else {
        return Some(0x8007_000e);
    };
    let base = mapping.base() as u32;
    let table = mapping.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(base + 4);
        for (index, method) in (FACTORY_METHODS..METHODS.len()).enumerate() {
            table.add(index + 1).write(runtime.gates.import(runtime.com_offset + method));
        }
    }
    runtime.builtin_class_factories.lock().unwrap().insert(base, Factory { _mapping: mapping, refs: 1, class });
    unsafe { output.write_unaligned(base) };
    Some(0)
}

pub(super) fn has_xml_factories(runtime: &Runtime) -> bool {
    runtime.builtin_class_factories.lock().unwrap().values()
        .any(|factory| super::msxml::is_document_class(factory.class))
}

unsafe fn call_class_factory(runtime: &Runtime, method: &str, args: &[u32]) -> u32 {
    let this = args[0];
    let mut factories = runtime.builtin_class_factories.lock().unwrap();
    let Some(factory) = factories.get_mut(&this) else {
        return 0x8000_4003;
    };
    match method {
        "FactoryQueryInterface" => {
            if args[2] == 0 {
                return 0x8000_4003;
            }
            let output = args[2] as *mut u32;
            unsafe { output.write_unaligned(0) };
            if !matches!(unsafe { guid(args[1]) }, UNKNOWN | CLASS_FACTORY) {
                return NO_INTERFACE;
            }
            factory.refs += 1;
            unsafe { output.write_unaligned(this) };
            0
        }
        "FactoryAddRef" => {
            factory.refs += 1;
            factory.refs
        }
        "FactoryRelease" => {
            factory.refs -= 1;
            let refs = factory.refs;
            if refs == 0 {
                factories.remove(&this);
            }
            refs
        }
        "FactoryCreateInstance" => {
            let class = factory.class;
            drop(factories);
            if class == SHELL_LINK {
                unsafe { create_instance(runtime, args[1], args[2], args[3]) }
            } else {
                super::msxml::create_instance(runtime, class, args[1], args[2], args[3])
            }
        }
        "FactoryLockServer" => {
            if super::msxml::is_document_class(factory.class) {
                let mut locks = runtime.xml_server_locks.lock().unwrap();
                *locks = if args[1] != 0 { locks.saturating_add(1) } else { locks.saturating_sub(1) };
            }
            0
        }
        _ => unreachable!(),
    }
}

pub struct Link {
    _memory: ExecutableMapping,
    refs: u32,
    description: Vec<u16>,
    target: Vec<u16>,
    target_id_list: Option<Vec<u8>>,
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
    extra_blocks: BTreeMap<u32, Vec<u8>>,
    link_flags: u32,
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
        SHELL_LINK_A => base + ANSI_LINK as u32,
        DATA_LIST_IID => base + DATA_LIST as u32,
        PERSIST_IID | PERSIST_FILE => base + PERSIST as u32,
        PERSIST_STREAM => base + STREAM_PERSIST as u32,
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
    unsafe { create_instance(runtime, a[1], a[3], a[4]) }
}

unsafe fn create_instance(runtime: &Runtime, outer: u32, iid: u32, output: u32) -> u32 {
    let output = output as *mut u32;
    if output.is_null() {
        return 0x8000_4003;
    }
    unsafe { output.write_unaligned(0) };
    if outer != 0 {
        return 0x8004_0110;
    }
    let id = unsafe { guid(iid) };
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
    write(data, ANSI_LINK, base + LINK_TABLE as u32);
    write(data, PERSIST, base + PERSIST_TABLE as u32);
    write(data, PROPERTY, base + PROPERTY_TABLE as u32);
    write(data, DATA_LIST, base + DATA_LIST_TABLE as u32);
    write(data, STREAM_PERSIST, base + STREAM_PERSIST_TABLE as u32);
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
    for (index, method) in (0..3).chain(27..DATA_LIST_METHODS).enumerate() {
        write(
            data,
            PROPERTY_TABLE + index * 4,
            runtime.gates.import(runtime.com_offset + method),
        );
    }
    for (index, method) in (0..3).chain(DATA_LIST_METHODS..STREAM_METHODS).enumerate() {
        write(data, DATA_LIST_TABLE + index * 4, runtime.gates.import(runtime.com_offset + method));
    }
    for (index, method) in (0..3).chain(21..23).chain(STREAM_METHODS..FACTORY_METHODS).enumerate() {
        write(data, STREAM_PERSIST_TABLE + index * 4, runtime.gates.import(runtime.com_offset + method));
    }
    runtime.shell_links.lock().unwrap().insert(
        base,
        Link {
            _memory: memory,
            refs: 1,
            description: Vec::new(),
            target: Vec::new(),
            target_id_list: None,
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
            extra_blocks: BTreeMap::new(),
            link_flags: 0,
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

fn ansi_input(address: u32) -> Vec<u16> {
    if address == 0 {
        return Vec::new();
    }
    let address = address as *const u8;
    let count = unsafe { k::MultiByteToWideChar(0, 0, address, -1, ptr::null_mut(), 0) };
    if count <= 1 {
        return Vec::new();
    }
    let mut value = vec![0; count as usize];
    let written = unsafe { k::MultiByteToWideChar(0, 0, address, -1, value.as_mut_ptr(), count) };
    value.truncate(written.saturating_sub(1).max(0) as usize);
    value
}

unsafe fn copy_ansi(text: &[u16], output: *mut u8, capacity: i32) -> u32 {
    if output.is_null() || capacity <= 0 {
        return 0x8007_0057;
    }
    let mut count = 0usize;
    for scalar in char::decode_utf16(text.iter().copied()) {
        let mut units = [0u16; 2];
        let units = scalar.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf16(&mut units);
        let mut encoded = [0u8; 8];
        let size = unsafe {
            k::WideCharToMultiByte(0, 0, units.as_ptr(), units.len() as i32,
                encoded.as_mut_ptr(), encoded.len() as i32, ptr::null(), ptr::null_mut())
        } as usize;
        if count + size >= capacity as usize {
            break;
        }
        unsafe { ptr::copy_nonoverlapping(encoded.as_ptr(), output.add(count), size) };
        count += size;
    }
    unsafe { output.add(count).write(0) };
    0
}

unsafe fn get_path_ansi(target: &[u16], output: *mut u8, capacity: i32, data: *mut u8) -> u32 {
    let status = unsafe { copy_ansi(target, output, capacity.min(260)) };
    if status != 0 {
        return status;
    }
    if !data.is_null() {
        // WIN32_FIND_DATAA is 320 bytes on PE32.
        unsafe { data.write_bytes(0, 320) };
        if !target.is_empty() && !target.iter().any(|&unit| unit == 42 || unit == 63) {
            let path = String::from_utf16_lossy(target);
            if let Ok(path) = std::ffi::CString::new(path) {
                let last_error = mead_rt::guest_last_error();
                let handle = unsafe { f::FindFirstFileA(path.as_ptr().cast(), data) };
                if handle != usize::MAX {
                    f::FindClose(handle);
                }
                mead_rt::set_guest_last_error(last_error);
            }
        }
    }
    u32::from(target.is_empty())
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

pub unsafe fn call(runtime: &Arc<Runtime>, method: &str, a: &[u32]) -> u32 {
    if method.starts_with("Factory") {
        return unsafe { call_class_factory(runtime, method, a) };
    }
    let base = a[0] & 0xffff_0000;
    if matches!(method, "StreamLoad" | "StreamSave") {
        return unsafe { persist_stream(runtime, method, base, &a[1..]) };
    }

    let ansi = a[0] == base + ANSI_LINK as u32;
    let input = |address| if ansi { ansi_input(address) } else { wide(address) };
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
            link.target = input(a[1]);
            link.target_id_list = None;
            link.relative_target.clear();
        }
        "SetDescription" => link.description = input(a[1]),
        "SetWorkingDirectory" => link.working_dir = input(a[1]),
        "SetArguments" => link.arguments = input(a[1]),
        "SetIconLocation" => {
            link.icon = input(a[1]);
            link.icon_index = a[2];
        }
        "SetHotkey" => link.hotkey = a[1] as u16,
        "SetShowCmd" => link.show = a[1],
        "GetPath" => {
            let relative = (a[4] & 8 != 0).then(|| link.relative_candidate()).flatten();
            return unsafe {
                let target = relative.as_deref().unwrap_or(&link.target);
                if ansi {
                    get_path_ansi(target, a[1] as *mut u8, a[2] as i32, a[3] as *mut u8)
                } else {
                    get_path(target, a[1] as *mut u16, a[2] as i32, a[3] as *mut u8)
                }
            };
        }
        "SetRelativePath" => {
            if a[1] == 0 || a[2] != 0 {
                return 0x8007_0057;
            }
            let base = input(a[1]);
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
                    link.target_id_list = None;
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
            let bytes = if let Some(bytes) = &link.target_id_list {
                std::borrow::Cow::Borrowed(bytes.as_slice())
            } else {
                if link.target.is_empty() {
                    return 1;
                }
                let Some(units) = mead_winapi::shell32::filesystem_item_units(&link.target) else {
                    return 0x8007_0057;
                };
                std::borrow::Cow::Owned(units.into_iter().flat_map(u16::to_le_bytes).collect())
            };
            let address = low_allocate(&runtime.allocations, bytes.len());
            if address == 0 {
                return 0x8007_000e;
            }
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
                output.write_unaligned(address);
            }
        }
        "SetIDList" => {
            if a[1] == 0 {
                return 0x8007_0057;
            }
            let folders = runtime.folders.lock().unwrap();
            let (target, bytes) = if let Some((_, path)) = folders.get(&a[1]) {
                let path = path.strip_suffix(&[0]).unwrap_or(path);
                let Some(units) = mead_winapi::shell32::filesystem_item_units(path) else {
                    return 0x8007_0057;
                };
                (path.to_vec(), units.into_iter().flat_map(u16::to_le_bytes).collect())
            } else {
                let address = a[1] as *const u16;
                let Some(length) = (unsafe { mead_winapi::shell32::serialized_pidl_size(address) }) else {
                    return 0x8007_0057;
                };
                let bytes = unsafe { std::slice::from_raw_parts(address.cast::<u8>(), length as usize) };
                let path = unsafe { mead_winapi::shell32::item_path(address) }.unwrap_or_default();
                (path.encode_utf16().collect(), bytes.to_vec())
            };
            link.target = target;
            link.target_id_list = Some(bytes);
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
            let status = unsafe {
                if ansi {
                    copy_ansi(text, a[1] as *mut u8, a[2] as i32)
                } else {
                    copy_wide(text, a[1] as *mut u16, a[2] as i32)
                }
            };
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
        "GetClassID" => {
            if a[1] == 0 {
                return 0x8000_4003;
            }
            unsafe { (a[1] as *mut u128).write_unaligned(SHELL_LINK) };
        }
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
        "AddDataBlock" => {
            if a[1] == 0 {
                return 0x8007_0057;
            }
            let address = a[1] as *const u8;
            let size = unsafe { address.cast::<u32>().read_unaligned() } as usize;
            if !(8..=16 * 1024 * 1024).contains(&size) {
                return 0x8007_0057;
            }
            let block = unsafe { std::slice::from_raw_parts(address, size) };
            return link.add_data_block(block);
        }
        "CopyDataBlock" => {
            if a[2] == 0 {
                return 0x8000_4003;
            }
            let output = a[2] as *mut u32;
            unsafe { output.write_unaligned(0) };
            let Some(block) = link.data_block(a[1]) else { return 0x8000_4005 };
            let address = low_allocate(&runtime.allocations, block.len());
            if address == 0 {
                return 0x8007_000e;
            }
            unsafe {
                ptr::copy_nonoverlapping(block.as_ptr(), address as *mut u8, block.len());
                output.write_unaligned(address);
            }
        }
        "RemoveDataBlock" => {
            if !link.remove_data_block(a[1]) {
                return 0x8000_4005;
            }
        }
        "GetFlags" => {
            if a[1] == 0 {
                return 0x8000_4003;
            }
            unsafe { (a[1] as *mut u32).write_unaligned(link.effective_flags()) };
        }
        "SetFlags" => {
            let flags = a[1] & !STRUCTURAL_FLAGS;
            link.dirty |= link.link_flags != flags;
            link.link_flags = flags;
        }
        "GetSizeMax" => {
            if a[1] == 0 {
                return 0x8000_4003;
            }
            let size = link.serialize().map_or(0, |bytes| bytes.len() as u64);
            unsafe { (a[1] as *mut u64).write_unaligned(size) };
        }
        "Commit" => {} // The containing IPersistFile::Save writes the store.
        "SaveCompleted" => {
            if a[1] != 0 {
                let name = wide(a[1]);
                if !name.is_empty() {
                    link.current_file = Some(name);
                }
            }
        }
        _ => return NOT_IMPLEMENTED,
    }
    0
}

unsafe fn persist_stream(runtime: &Arc<Runtime>, method: &str, base: u32, args: &[u32]) -> u32 {
    const READ_FAULT: u32 = 0x8003_001e;
    const WRITE_FAULT: u32 = 0x8003_001d;
    const INVALID_HEADER: u32 = 0x8003_00fb;
    let stream = args[0];
    if stream == 0 {
        return 0x8000_4003;
    }
    let Ok(scratch) = ExecutableMapping::allocate_x86(4096 + 4, 0) else {
        return 0x8007_000e;
    };
    let buffer = scratch.base() as u32;
    let count = buffer + 4096;
    let transfer = |slot, requested: usize, failure| -> Result<usize, u32> {
        unsafe { (count as *mut u32).write_unaligned(0) };
        let status = unsafe {
            super::shell_folder::object_method(runtime, slot, &[stream, buffer, requested as u32, count])
        }.map_err(|_| failure)?;
        if (status as i32) < 0 {
            return Err(status);
        }
        let used = unsafe { (count as *const u32).read_unaligned() } as usize;
        if used == 0 || used > requested {
            return Err(failure);
        }
        Ok(used)
    };
    if method == "StreamSave" {
        let bytes = {
            let links = runtime.shell_links.lock().unwrap();
            let Some(link) = links.get(&base) else { return 0x8000_4003 };
            let Some(bytes) = link.serialize() else { return 0x8007_0057 };
            bytes
        };
        let mut position = 0;
        while position < bytes.len() {
            let amount = (bytes.len() - position).min(4096);
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr().add(position), buffer as *mut u8, amount) };
            match transfer(4, amount, WRITE_FAULT) {
                Ok(written) => position += written,
                Err(status) => return status,
            }
        }
        if args[1] != 0 {
            let mut links = runtime.shell_links.lock().unwrap();
            if let Some(link) = links.get_mut(&base) {
                if link.serialize().as_deref() == Some(bytes.as_slice()) {
                    link.dirty = false;
                }
            }
        }
        return 0;
    }
    let bytes = match read_stream_link(|destination| {
        let mut position = 0;
        while position < destination.len() {
            let read = transfer(3, (destination.len() - position).min(4096), READ_FAULT)?;
            unsafe { ptr::copy_nonoverlapping(buffer as *const u8, destination.as_mut_ptr().add(position), read) };
            position += read;
        }
        Ok(())
    }) {
        Ok(bytes) => bytes,
        Err(error) => return error,
    };
    let mut links = runtime.shell_links.lock().unwrap();
    let Some(link) = links.get_mut(&base) else { return 0x8000_4003 };
    if link.deserialize(&bytes).is_none() {
        return INVALID_HEADER;
    }
    link.current_file = None;
    link.dirty = false;
    0
}

fn read_stream_link(mut read: impl FnMut(&mut [u8]) -> Result<(), u32>) -> Result<Vec<u8>, u32> {
    const INVALID_HEADER: u32 = 0x8003_00fb;
    let mut bytes = Vec::new();
    let mut append = |bytes: &mut Vec<u8>, count: usize| -> Result<usize, u32> {
        let position = bytes.len();
        let end = position.checked_add(count).filter(|&end| end <= MAX_LINK_SIZE).ok_or(INVALID_HEADER)?;
        bytes.resize(end, 0);
        read(&mut bytes[position..])?;
        Ok(position)
    };
    append(&mut bytes, 76)?;
    if dword(&bytes, 0) != Some(76) || bytes[4..20] != SHELL_LINK.to_le_bytes() {
        return Err(INVALID_HEADER);
    }
    let flags = dword(&bytes, 20).unwrap();
    if flags & 1 != 0 {
        let start = append(&mut bytes, 2)?;
        let size = u16::from_le_bytes([bytes[start], bytes[start + 1]]);
        append(&mut bytes, size.into())?;
    }
    if flags & 2 != 0 {
        let start = append(&mut bytes, 4)?;
        let size = dword(&bytes, start).unwrap() as usize;
        append(&mut bytes, size.checked_sub(4).ok_or(INVALID_HEADER)?)?;
    }
    for bit in [4, 8, 16, 32, 64] {
        if flags & bit != 0 {
            let start = append(&mut bytes, 2)?;
            let count = usize::from(u16::from_le_bytes([bytes[start], bytes[start + 1]]));
            append(&mut bytes, if flags & 0x80 != 0 { count * 2 } else { count })?;
        }
    }
    loop {
        let start = append(&mut bytes, 4)?;
        let size = dword(&bytes, start).unwrap() as usize;
        if size == 0 {
            return Ok(bytes);
        }
        if size < 8 {
            return Err(INVALID_HEADER);
        }
        append(&mut bytes, size - 4)?;
    }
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
    fn add_data_block(&mut self, bytes: &[u8]) -> u32 {
        let Some(signature) = dword(bytes, 4).filter(|&signature| signature != 0) else {
            return 0x8007_0057;
        };
        if dword(bytes, 0) != Some(bytes.len() as u32) {
            return 0x8007_0057;
        }
        if signature == PROPERTY_BLOCK {
            let mut properties = BTreeMap::new();
            if read_properties(&bytes[8..], &mut properties).is_none() {
                return 0x8007_0057;
            }
            self.properties = properties;
        } else {
            self.extra_blocks.insert(signature, bytes.to_vec());
        }
        self.dirty = true;
        0
    }

    fn data_block(&self, signature: u32) -> Option<std::borrow::Cow<'_, [u8]>> {
        if signature == PROPERTY_BLOCK && !self.properties.is_empty() {
            let mut block = Vec::new();
            write_properties(&mut block, &self.properties);
            return Some(std::borrow::Cow::Owned(block));
        }
        self.extra_blocks.get(&signature).map(|block| std::borrow::Cow::Borrowed(block.as_slice()))
    }

    fn remove_data_block(&mut self, signature: u32) -> bool {
        let removed = if signature == PROPERTY_BLOCK && !self.properties.is_empty() {
            self.properties.clear();
            true
        } else {
            self.extra_blocks.remove(&signature).is_some()
        };
        self.dirty |= removed;
        removed
    }

    fn effective_flags(&self) -> u32 {
        let mut flags = self.link_flags | 0x80 | u32::from(self.target_id_list.is_some());
        for (text, bit) in [
            (&self.description, 4), (&self.target, 8), (&self.working_dir, 16),
            (&self.arguments, 32), (&self.icon, 64),
        ] {
            if !text.is_empty() { flags |= bit; }
        }
        if self.extra_blocks.contains_key(&ENVIRONMENT_BLOCK) { flags |= 0x200; }
        flags
    }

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
        let link = mead_winapi::shell32::link_file::read_link_data(bytes)?;
        let (header, strings, relative) = (link.header, link.strings, link.relative);
        bytes = link.extra;
        if strings[1].is_empty() && link.id_list.is_none() {
            return None;
        }
        let mut properties = BTreeMap::new();
        let mut extra_blocks = BTreeMap::new();
        loop {
            let size = dword(bytes, 0)? as usize;
            if size == 0 {
                break;
            }
            let block = take(&mut bytes, size)?;
            let signature = dword(block, 4)?;
            if signature == PROPERTY_BLOCK {
                read_properties(block.get(8..)?, &mut properties)?;
            } else {
                extra_blocks.insert(signature, block.to_vec());
            }
        }
        [self.description, self.target, self.working_dir, self.arguments, self.icon] = strings;
        self.relative_target = relative;
        self.target_id_list = link.id_list.map(<[u8]>::to_vec);
        self.relative_base = None;
        self.icon_index = dword(header, 56)?;
        self.show = dword(header, 60)?;
        self.hotkey = u16::from_le_bytes(header[64..66].try_into().ok()?);
        self.properties = properties;
        self.extra_blocks = extra_blocks;
        self.link_flags = dword(header, 20)? & !STRUCTURAL_FLAGS;
        Some(())
    }

    fn serialize(&self) -> Option<Vec<u8>> {
        if self.target.is_empty() && self.target_id_list.is_none() {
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
        push_u32(&mut output, self.effective_flags());
        output.resize(56, 0);
        push_u32(&mut output, self.icon_index);
        push_u32(&mut output, self.show);
        output.extend_from_slice(&self.hotkey.to_le_bytes());
        output.resize(76, 0);
        if let Some(list) = &self.target_id_list {
            output.extend_from_slice(&u16::try_from(list.len()).ok()?.to_le_bytes());
            output.extend_from_slice(list);
        }
        for (text, _) in strings {
            if text.is_empty() {
                continue;
            }
            output.extend_from_slice(&u16::try_from(text.len()).ok()?.to_le_bytes());
            push_wide(&mut output, text);
        }
        for block in self.extra_blocks.values() {
            output.extend_from_slice(block);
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
    fn shell_link_ansi_path_uses_byte_capacity_and_ansi_find_data() {
        let target: Vec<_> = r"C:\*".encode_utf16().collect();
        let mut output = [0xa5; 8];
        let mut data = [0xa5; 324];
        unsafe {
            assert_eq!(get_path_ansi(&target, output.as_mut_ptr(), 4, data.as_mut_ptr()), 0);
        }
        assert_eq!(&output[..4], b"C:\\\0");
        assert_eq!(&output[4..], &[0xa5; 4]);
        assert_eq!(&data[..320], &[0; 320]);
        assert_eq!(&data[320..], &[0xa5; 4]);
        assert_ne!(interface(0x10000, SHELL_LINK_A), interface(0x10000, SHELL_LINK_W));
        assert_eq!(interface(0x10000, UNKNOWN), interface(0x10000, SHELL_LINK_W));
    }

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
        use mead_winapi::shell32::link_file::local_link_info;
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
            target_id_list: None,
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
            extra_blocks: BTreeMap::new(),
            link_flags: 0,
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

        let signature = 0xa000_0004u32;
        let mut extra = Vec::new();
        push_u32(&mut extra, 12);
        push_u32(&mut extra, signature);
        push_u32(&mut extra, 65001);
        assert_eq!(link.add_data_block(&extra), 0);
        assert_eq!(link.data_block(signature).unwrap().as_ref(), extra);
        assert!(link.data_block(PROPERTY_BLOCK).is_some());
        link.link_flags = 0x2000;
        let with_extra = link.serialize().unwrap();
        link.extra_blocks.clear();
        assert_eq!(link.deserialize(&with_extra), Some(()));
        assert_eq!(link.data_block(signature).unwrap().as_ref(), extra);
        assert_ne!(link.effective_flags() & 0x2000, 0);
        assert!(link.remove_data_block(signature));
        assert!(link.data_block(signature).is_none());
        assert!(link.dirty);

        // A namespace item can have a valid ID list without a filesystem path.
        let opaque = vec![4, 0, 0x42, 0x99, 0, 0];
        link.target.clear();
        link.target_id_list = Some(opaque.clone());
        let bytes = link.serialize().unwrap();
        link.target_id_list = None;
        assert_eq!(link.deserialize(&bytes), Some(()));
        assert!(link.target.is_empty());
        assert_eq!(link.target_id_list.as_deref(), Some(opaque.as_slice()));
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

#[cfg(test)]
pub(super) fn verify_stream_persistence(runtime: &Arc<Runtime>) {
    use super::shell_folder::object_method;
    let scratch = low_allocate(&runtime.allocations, 128);
    assert_ne!(scratch, 0);
    unsafe {
        (scratch as *mut u128).write_unaligned(SHELL_LINK);
        ((scratch + 16) as *mut u128).write_unaligned(PERSIST_STREAM);
        let output = scratch + 32;
        assert_eq!(create(runtime, &[scratch, 0, 1, scratch + 16, output]), 0);
        let persist = (output as *const u32).read_unaligned();
        ((scratch + 16) as *mut u128).write_unaligned(PERSIST_IID);
        assert_eq!(object_method(runtime, 0, &[persist, scratch + 16, output]).unwrap(), 0);
        let base_persist = (output as *const u32).read_unaligned();
        assert_eq!(object_method(runtime, 3, &[base_persist, 0]).unwrap(), 0x8000_4003);
        assert_eq!(object_method(runtime, 3, &[base_persist, scratch]).unwrap(), 0);
        assert_eq!((scratch as *const u128).read_unaligned(), SHELL_LINK);
        assert_eq!(object_method(runtime, 2, &[base_persist]).unwrap(), 1);
        ((scratch + 16) as *mut u128).write_unaligned(SHELL_LINK_W);
        assert_eq!(object_method(runtime, 0, &[persist, scratch + 16, output]).unwrap(), 0);
        let item = (output as *const u32).read_unaligned();
        let text = scratch + 48;
        let target: Vec<_> = r"C:\Files\test.txt".encode_utf16().chain([0]).collect();
        ptr::copy_nonoverlapping(target.as_ptr(), text as *mut u16, target.len());
        assert_eq!(object_method(runtime, 20, &[item, text]).unwrap(), 0);
        assert_eq!(object_method(runtime, 4, &[persist]).unwrap(), 0);
        assert_eq!(object_method(runtime, 7, &[persist, scratch + 40]).unwrap(), 0);
        let size = ((scratch + 40) as *const u64).read_unaligned();
        assert!(size > 76);

        let stream = super::lock_bytes::create_memory_stream(runtime, 0, 0);
        assert_ne!(stream, 0);
        assert_eq!(object_method(runtime, 6, &[persist, stream, 1]).unwrap(), 0);
        assert_eq!(object_method(runtime, 4, &[persist]).unwrap(), 1);
        (text as *mut u8).write(0xa5);
        assert_eq!(object_method(runtime, 4, &[stream, text, 1, 0]).unwrap(), 0);
        assert_eq!(object_method(runtime, 5, &[stream, 0, 0, 0, 0]).unwrap(), 0);
        assert_eq!(object_method(runtime, 20, &[item, 0]).unwrap(), 0);
        assert_eq!(object_method(runtime, 5, &[persist, stream]).unwrap(), 0);
        assert_eq!(object_method(runtime, 4, &[persist]).unwrap(), 1);
        assert_eq!(object_method(runtime, 3, &[item, text, 32, 0, 0]).unwrap(), 0);
        assert_eq!(mead_rt::wide_to_string(text as *const u16).as_deref(), Some(r"C:\Files\test.txt"));
        assert_eq!(object_method(runtime, 3, &[stream, text, 1, 0]).unwrap(), 0);
        assert_eq!((text as *const u8).read(), 0xa5);
        ((scratch + 16) as *mut u128).write_unaligned(PERSIST_FILE);
        assert_eq!(object_method(runtime, 0, &[persist, scratch + 16, output]).unwrap(), 0);
        let file = (output as *const u32).read_unaligned();
        let filename: Vec<_> = r"C:\Files\saved.lnk".encode_utf16().chain([0]).collect();
        ptr::copy_nonoverlapping(filename.as_ptr(), text as *mut u16, filename.len());
        assert_eq!(object_method(runtime, 7, &[file, text]).unwrap(), 0);
        assert_eq!(object_method(runtime, 8, &[file, output]).unwrap(), 0);
        let remembered = (output as *const u32).read_unaligned();
        assert_eq!(mead_rt::wide_to_string(remembered as *const u16).as_deref(), Some(r"C:\Files\saved.lnk"));
        runtime.allocations.lock().unwrap().remove(&remembered);
        assert_eq!(object_method(runtime, 2, &[file]).unwrap(), 2);

        assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 1);
        assert_eq!(object_method(runtime, 2, &[persist]).unwrap(), 0);
        assert_eq!(object_method(runtime, 2, &[stream]).unwrap(), 0);
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
}
