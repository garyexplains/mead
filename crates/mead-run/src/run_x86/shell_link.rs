//! PE32 shell-link COM object and .lnk serialization.
use super::{f, Runtime};
use mead_host::linux::ExecutableMapping;
use std::collections::{BTreeMap, HashMap};
use std::ptr;

const SHELL_LINK: u128 = 0x46000000000000c00000000000021401;
const SHELL_LINK_W: u128 = 0x46000000000000c000000000000214f9;
const PROPERTY_STORE: u128 = 0x99cfbd1dbacd028d44468cf2886d8eeb;
const APP_MODEL: u128 = 0xf3d5e12dd4e1d0a84b399f799f4c2855;
const PERSIST_FILE: u128 = 0x46000000000000c0000000000000010b;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const NO_INTERFACE: u32 = 0x8000_4002;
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
    properties: BTreeMap<u32, Property>,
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

pub unsafe fn call(runtime: &Runtime, method: &str, a: &[u32]) -> u32 {
    let base = a[0] & 0xffff_0000;
    let mut links = runtime.shell_links.lock().unwrap();
    let Some(link) = links.get_mut(&base) else {
        return 0x8000_4003;
    };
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
        "SetPath" => link.target = wide(a[1]),
        "SetDescription" => link.description = wide(a[1]),
        "SetWorkingDirectory" => link.working_dir = wide(a[1]),
        "SetArguments" => link.arguments = wide(a[1]),
        "SetIconLocation" => {
            link.icon = wide(a[1]);
            link.icon_index = a[2];
        }
        "SetHotkey" => link.hotkey = a[1] as u16,
        "SetShowCmd" => link.show = a[1],
        "GetClassID" if a[1] != 0 => unsafe { (a[1] as *mut u128).write_unaligned(SHELL_LINK) },
        "Save" if a[1] != 0 => {
            let Some(bytes) = link.serialize() else {
                return 0x8007_0057;
            };
            drop(links);
            return unsafe { save(a[1] as *const u16, &bytes) };
        }
        "GetCount" if a[1] != 0 => unsafe {
            (a[1] as *mut u32).write_unaligned(link.properties.len() as u32);
        },
        "GetAt" if a[2] != 0 => {
            let Some((&id, _)) = link.properties.iter().nth(a[1] as usize) else {
                return 0x8007_0057;
            };
            unsafe {
                (a[2] as *mut u128).write_unaligned(APP_MODEL);
                ((a[2] + 16) as *mut u32).write_unaligned(id);
            }
        }
        "SetValue" if a[1] != 0 && a[2] != 0 => {
            if unsafe { guid(a[1]) } != APP_MODEL {
                return NOT_IMPLEMENTED;
            }
            let id = unsafe { ((a[1] + 16) as *const u32).read_unaligned() };
            let variant = a[2] as *const u8;
            let kind = unsafe { variant.cast::<u16>().read_unaligned() };
            let value = unsafe { variant.add(8) };
            let property = match kind {
                0 => {
                    link.properties.remove(&id);
                    return 0;
                }
                8 | 31 => {
                    let pointer = unsafe { value.cast::<u32>().read_unaligned() };
                    Property::Text(wide(pointer))
                }
                11 => Property::Bool(unsafe { value.cast::<i16>().read_unaligned() } != 0),
                19 => Property::Number(unsafe { value.cast::<u32>().read_unaligned() }),
                72 => {
                    let pointer = unsafe { value.cast::<u32>().read_unaligned() };
                    if pointer == 0 {
                        return 0x8007_0057;
                    }
                    Property::Guid(unsafe { guid(pointer) })
                }
                _ => return NOT_IMPLEMENTED,
            };
            link.properties.insert(id, property);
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

fn push_wide(output: &mut Vec<u8>, value: &[u16]) {
    for &word in value {
        output.extend_from_slice(&word.to_le_bytes());
    }
}

enum Property {
    Text(Vec<u16>),
    Bool(bool),
    Number(u32),
    Guid(u128),
}

fn write_properties(output: &mut Vec<u8>, properties: &BTreeMap<u32, Property>) {
    if properties.is_empty() {
        return;
    }
    // PropertyStoreDataBlock (MS-SHLLINK 2.5.7), containing integer-named
    // values for the AppUserModel property set (MS-PROPSTORE 2.2 and 2.3.2).
    let block = output.len();
    push_u32(output, 0);
    push_u32(output, 0xa000_0009);
    let storage = output.len();
    push_u32(output, 0);
    push_u32(output, 0x5350_5331);
    output.extend_from_slice(&APP_MODEL.to_le_bytes());
    for (id, property) in properties {
        let start = output.len();
        push_u32(output, 0);
        push_u32(output, *id);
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
            Property::Number(value) => {
                push_u32(output, 19);
                push_u32(output, *value);
            }
            Property::Guid(value) => {
                push_u32(output, 72);
                output.extend_from_slice(&value.to_le_bytes());
            }
        }
        write_size(output, start);
    }
    push_u32(output, 0); // End of stored values.
    write_size(output, storage);
    push_u32(output, 0); // End of stored property sets.
    write_size(output, block);
}

fn write_size(output: &mut [u8], start: usize) {
    let size = (output.len() - start) as u32;
    output[start..start + 4].copy_from_slice(&size.to_le_bytes());
}

impl Link {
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

unsafe fn save(path: *const u16, bytes: &[u8]) -> u32 {
    let handle = unsafe { f::CreateFileW(path, 0x4000_0000, 0, ptr::null(), 2, 0x80, 0) };
    if handle == usize::MAX {
        return 0x8007_0000 | mead_rt::guest_last_error();
    }
    let mut written = 0;
    let result = unsafe {
        f::WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            ptr::null_mut(),
        )
    };
    let error = mead_rt::guest_last_error();
    f::CloseHandle(handle);
    if result == 0 || written as usize != bytes.len() {
        return 0x8007_0000 | error.max(1);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_app_id_as_a_serialized_unicode_property() {
        let mut block = Vec::new();
        let properties = BTreeMap::from([(5, Property::Text("Editor".encode_utf16().collect()))]);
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
