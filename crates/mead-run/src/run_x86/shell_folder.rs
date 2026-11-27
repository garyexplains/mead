//! PE32 filesystem IShellFolder objects.

use super::{
    Allocations, ExecutableMapping, Runtime, copy_pidl32, filesystem_pidl32, low_allocate,
};
use mead_winapi::shell32 as shell;
use std::{
    collections::HashMap,
    ptr,
    sync::{Arc, Mutex},
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const ENUM_ID_LIST: u128 = 0x46000000000000c000000000000214f2;
const FOLDER: u128 = 0x46000000000000c000000000000214e6;
const QUERY_INFO: u128 = 0x46000000000000c00000000000021500;
const INVALID: u32 = 0x8007_0057;
const NO_INTERFACE: u32 = 0x8000_4002;
const OUT_OF_MEMORY: u32 = 0x8007_000e;
const PATH_NOT_FOUND: u32 = 0x8007_0003;
const NOT_IMPLEMENTED: u32 = 0x8000_4001;

pub(super) const ARGS: [u32; 13] = [3, 1, 1, 7, 4, 5, 5, 4, 4, 4, 7, 4, 6];
pub(super) const ENUM_ARGS: [u32; 7] = [3, 1, 1, 4, 2, 1, 2];
pub(super) const INFO_ARGS: [u32; 5] = [3, 1, 1, 3, 2];
pub(super) type InfoObjects = HashMap<u32, FolderInfo>;

pub(super) struct FolderInfo {
    _mapping: ExecutableMapping,
    references: u32,
    name: String,
}

pub(super) type Enumerators = HashMap<u32, Enumerator>;

pub(super) struct Enumerator {
    _mapping: ExecutableMapping,
    references: u32,
    paths: Arc<[String]>,
    cursor: usize,
}

pub(super) type Objects = HashMap<u32, Folder>;

pub(super) struct Folder {
    _mapping: ExecutableMapping,
    references: u32,
    path: Option<String>,
}

fn allocate_folder(
    path: Option<String>,
    gate: impl Fn(usize) -> u32,
) -> Result<(u32, Folder), u32> {
    let mut memory =
        ExecutableMapping::allocate_x86((ARGS.len() + 1) * 4, 0).map_err(|_| OUT_OF_MEMORY)?;
    let address = memory.base() as u32;
    let table = memory.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(address + 4);
        for slot in 0..ARGS.len() {
            table.add(slot + 1).write(gate(slot));
        }
    }
    Ok((
        address,
        Folder {
            _mapping: memory,
            references: 1,
            path,
        },
    ))
}

unsafe fn write_output(output: u32, value: u32) {
    if output != 0 {
        unsafe { (output as *mut u32).write_unaligned(value) };
    }
}

unsafe fn supported(iid: u32) -> Result<(), u32> {
    if iid == 0 {
        return Err(INVALID);
    }
    if matches!(
        unsafe { (iid as *const u128).read_unaligned() },
        FOLDER | UNKNOWN
    ) {
        Ok(())
    } else {
        Err(NO_INTERFACE)
    }
}

unsafe fn make(runtime: &Runtime, path: Option<String>, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write_output(output, 0) };
    if path
        .as_ref()
        .is_some_and(|path| !mead_winapi::storage::host_path(path).is_ok_and(|path| path.is_dir()))
    {
        return PATH_NOT_FOUND;
    }
    match allocate_folder(path, |slot| {
        runtime.gates.import(runtime.shell_folder_offset + slot)
    }) {
        Ok((address, folder)) => {
            runtime
                .shell_folders
                .lock()
                .unwrap()
                .insert(address, folder);
            unsafe { write_output(output, address) };
            0
        }
        Err(status) => status,
    }
}

pub(super) unsafe fn object_method(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> std::io::Result<u32> {
    let table = unsafe { (args[0] as *const u32).read_unaligned() } as *const u32;
    let method = unsafe { table.add(slot).read_unaligned() };
    runtime.call_guest(method, args)
}

unsafe fn data_object_pidl(runtime: &Arc<Runtime>, object: u32, format: u32, medium: u32) -> std::io::Result<Option<Vec<u8>>> {
    unsafe {
        read_data_object_selection(runtime, object, format, medium, true, |cida, bytes| {
            if cida {
                mead_winapi::ole::shell_id_list_pidl(bytes)
            } else {
                let path = shell::drop_file_paths(bytes, true, 1)?.pop()?;
                make_pidl_bytes(&path)
            }
        })
    }
}

pub(super) unsafe fn read_data_object_selection<T>(
    runtime: &Arc<Runtime>, object: u32, format: u32, medium: u32,
    allow_hdrop: bool, parse: impl Fn(bool, &[u8]) -> Option<T>,
) -> std::io::Result<Option<T>> {
    let shell_id_list = mead_winapi::ole::shell_id_list_format();
    let hdrop = if allow_hdrop { 15 } else { 0 };
    for kind in [shell_id_list, hdrop].into_iter().filter(|&kind| kind != 0) {
        unsafe {
            // FORMATETC: null target device, DVASPECT_CONTENT, lindex=-1, TYMED_HGLOBAL.
            (format as *mut [u32; 5]).write([u32::from(kind), 0, 1, u32::MAX, 1]);
            (medium as *mut [u32; 3]).write([0; 3]);
        }
        let status = unsafe { object_method(runtime, 3, &[object, format, medium]) }?;
        if (status as i32) < 0 {
            continue;
        }
        let storage = unsafe { (medium as *const [u32; 3]).read() };
        let path = if storage[0] == 1 {
            let allocations = runtime.allocations.lock().unwrap();
            allocations.get(&storage[1]).and_then(|item| {
                let bytes = unsafe { std::slice::from_raw_parts(storage[1] as *const u8, item.requested) };
                parse(kind == shell_id_list, bytes)
            })
        } else {
            None
        };
        unsafe { super::release_storage_medium_value(&runtime.allocations, storage, |method, object| {
            runtime.call_guest(method, &[object]).map(|_| ())
        }) }?;
        if path.is_some() {
            return Ok(path);
        }
    }
    Ok(None)
}

fn make_pidl_bytes(path: &str) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    let units = shell::filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>())?;
    Some(units.into_iter().flat_map(u16::to_le_bytes).collect())
}

pub(super) unsafe fn id_list_from_object(runtime: &Arc<Runtime>, object: u32, output: u32) -> std::io::Result<u32> {
    const PERSIST_IDLIST: u128 = 0xd537684fc0000d8e11d329bd1079acfc;
    const PERSIST_FOLDER: u128 = 0x4fea97976000be9511d1175c1ac3d9f0;
    const FOLDER_VIEW: u128 = 0xceb4fa725d327e914519ccc9cde725b0;
    const SHELL_ITEM: u128 = 0xfe7bc361e2a155bc42eee71843826d1e;
    const DATA_OBJECT: u128 = 0x46000000000000c0000000000000010e;
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write_output(output, 0) };
    if object == 0 {
        return Ok(NO_INTERFACE);
    }
    let scratch = ExecutableMapping::allocate_x86(64, 0)?;
    let iid_address = scratch.base() as u32;
    let result_address = iid_address + 16;
    let format = iid_address + 24;
    let medium = iid_address + 44;
    for iid in [PERSIST_IDLIST, PERSIST_FOLDER, DATA_OBJECT, FOLDER_VIEW, SHELL_ITEM] {
        unsafe {
            (iid_address as *mut u128).write_unaligned(iid);
            write_output(result_address, 0);
        }
        let status = unsafe { object_method(runtime, 0, &[object, iid_address, result_address]) }?;
        let mut target = unsafe { (result_address as *const u32).read() };
        if (status as i32) < 0 || target == 0 {
            continue;
        }
        if iid == FOLDER_VIEW {
            unsafe {
                (iid_address as *mut u128).write_unaligned(PERSIST_FOLDER);
                write_output(result_address, 0);
            }
            let result = unsafe { object_method(runtime, 5, &[target, iid_address, result_address]) };
            unsafe { object_method(runtime, 2, &[target]) }?;
            target = unsafe { (result_address as *const u32).read() };
            if (result? as i32) < 0 || target == 0 {
                continue;
            }
        }

        let item = if iid == DATA_OBJECT {
            let result = unsafe { data_object_pidl(runtime, target, format, medium) };
            unsafe { object_method(runtime, 2, &[target]) }?;
            result?
        } else {
            unsafe { write_output(result_address, 0) };
            let result = if iid == SHELL_ITEM {
                unsafe { object_method(runtime, 5, &[target, 0x8005_8000, result_address]) }
            } else {
                unsafe { object_method(runtime, 5, &[target, result_address]) }
            };
            unsafe { object_method(runtime, 2, &[target]) }?;
            let status = result?;
            if (status as i32) < 0 {
                continue;
            }
            let result = unsafe { (result_address as *const u32).read() };
            if result == 0 {
                continue;
            }
            if iid != SHELL_ITEM {
                unsafe { write_output(output, result) };
                return Ok(status);
            }
            let path = unsafe { mead_rt::wide_to_string(result as *const u16) };
            runtime.allocations.lock().unwrap().remove(&result);
            path.as_deref().and_then(make_pidl_bytes)
        };
        let Some(item) = item else { continue };
        let address = low_allocate(&runtime.allocations, item.len());
        if address == 0 {
            return Ok(OUT_OF_MEMORY);
        }
        unsafe {
            ptr::copy_nonoverlapping(item.as_ptr(), address as *mut u8, item.len());
            write_output(output, address);
        }
        return Ok(0);
    }
    Ok(NO_INTERFACE)
}

pub(super) fn path_for_folder(runtime: &Runtime, folder: u32) -> Option<Option<String>> {
    runtime.shell_folders.lock().unwrap().get(&folder).map(|folder| folder.path.clone())
}

pub(super) unsafe fn desktop(runtime: &Runtime, output: u32) -> u32 {
    unsafe { make(runtime, None, output) }
}

pub(super) unsafe fn bind_parent(runtime: &Arc<Runtime>, folder: u32, args: &[u32]) -> u32 {
    let [item, iid, output, last] = args[..4].try_into().unwrap();
    unsafe {
        write_output(last, 0);
        write_output(output, 0)
    };
    let pidl = item as *const u16;
    if output == 0 || iid == 0 || unsafe { shell::ILGetSize(pidl) } == 0 {
        return INVALID;
    }
    let child = unsafe { shell::ILFindLastID(pidl) } as u32;
    let status = if folder != 0 {
        let table = unsafe { (folder as *const u32).read_unaligned() };
        if table == 0 {
            return INVALID;
        }
        if child == item {
            let query = unsafe { (table as *const u32).read_unaligned() };
            if query == 0 {
                return INVALID;
            }
            runtime
                .call_guest(query, &[folder, iid, output])
                .unwrap_or(INVALID)
        } else {
            let bind = unsafe { ((table + 20) as *const u32).read_unaligned() };
            if bind == 0 {
                return INVALID;
            }
            let parent = unsafe { copy_pidl32(&runtime.allocations, item, 0, false) };
            if parent == 0 {
                return OUT_OF_MEMORY;
            }
            unsafe { shell::ILRemoveLastID(parent as *mut u16) };
            let status = runtime
                .call_guest(bind, &[folder, parent, 0, iid, output])
                .unwrap_or(INVALID);
            runtime.allocations.lock().unwrap().remove(&parent);
            status
        }
    } else {
        if let Err(status) = unsafe { supported(iid) } {
            return status;
        }
        let parent = if child == item {
            if unsafe { pidl.read_unaligned() } == 0 {
                None
            } else {
                let Some(path) = (unsafe { shell::item_path(pidl) }) else {
                    return INVALID;
                };
                shell::filesystem_parent_path(&path)
            }
        } else {
            let parent = unsafe { copy_pidl32(&runtime.allocations, item, 0, false) };
            if parent == 0 {
                return OUT_OF_MEMORY;
            }
            unsafe { shell::ILRemoveLastID(parent as *mut u16) };
            let path = unsafe { shell::item_path(parent as *const u16) };
            runtime.allocations.lock().unwrap().remove(&parent);
            let Some(path) = path else { return INVALID };
            Some(path)
        };
        unsafe { make(runtime, parent, output) }
    };
    if status as i32 >= 0 {
        unsafe { write_output(last, child) };
    }
    status
}

pub(super) unsafe fn call(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> u32 {
    let address = args[0];
    let mut objects = runtime.shell_folders.lock().unwrap();
    let Some(folder) = objects.get_mut(&address) else {
        return INVALID;
    };
    match slot {
        0 => {
            if args[2] == 0 {
                return INVALID;
            }
            unsafe { write_output(args[2], 0) };
            if let Err(status) = unsafe { supported(args[1]) } {
                return status;
            }
            folder.references += 1;
            unsafe { write_output(args[2], address) };
            0
        }
        1 => {
            folder.references += 1;
            folder.references
        }
        2 => {
            folder.references -= 1;
            let remaining = folder.references;
            if remaining == 0 {
                objects.remove(&address);
            }
            remaining
        }
        3 => {
            let Some(input) = (unsafe { mead_rt::wide_to_string(args[3] as *const u16) }) else {
                return INVALID;
            };
            let path = match &folder.path {
                Some(base)
                    if !input.starts_with(['/', '\\'])
                        && input.as_bytes().get(1) != Some(&b':') =>
                {
                    let separator = if base.starts_with('/') { '/' } else { '\\' };
                    format!("{}{separator}{input}", base.trim_end_matches(['/', '\\']))
                }
                _ => input.clone(),
            };
            drop(objects);
            let requested = if args[6] != 0 {
                unsafe { (args[6] as *const u32).read_unaligned() }
            } else {
                0
            };
            let units: Vec<_> = path.encode_utf16().chain([0]).collect();
            let buffer = low_allocate(&runtime.allocations, units.len() * 2);
            if buffer == 0 {
                return OUT_OF_MEMORY;
            }
            unsafe { ptr::copy_nonoverlapping(units.as_ptr(), buffer as *mut u16, units.len()) };
            let status = unsafe {
                filesystem_pidl32(
                    "SHParseDisplayName",
                    &[buffer, 0, args[5], requested, args[6]],
                    &runtime.allocations,
                )
            }
            .1;
            runtime.allocations.lock().unwrap().remove(&buffer);
            if status == 0 {
                unsafe { write_output(args[4], input.encode_utf16().count() as u32) };
            }
            status
        }
        4 => {
            let output = args[3];
            if output == 0 {
                return INVALID;
            }
            unsafe { write_output(output, 0) };
            let path = folder.path.clone();
            drop(objects);
            let paths = match shell::enumeration_paths(path.as_deref(), args[2]) {
                Ok(paths) => paths,
                Err(status) => return status as u32,
            };
            unsafe { make_enumerator(runtime, paths.into(), 0, output) }
        }
        5 => {
            let output = args[4];
            if output == 0 {
                return INVALID;
            }
            unsafe { write_output(output, 0) };
            if let Err(status) = unsafe { supported(args[3]) } {
                return status;
            }
            let path = unsafe { shell::item_path(args[1] as *const u16) };
            if path.is_none() && unsafe { shell::ILGetSize(args[1] as *const u16) } != 2 {
                return PATH_NOT_FOUND;
            }
            drop(objects);
            unsafe { make(runtime, path, output) }
        }
        7 => {
            let left = unsafe { shell::item_path(args[2] as *const u16) };
            let right = unsafe { shell::item_path(args[3] as *const u16) };
            match left.zip(right) {
                Some((left, right)) => match left.to_lowercase().cmp(&right.to_lowercase()) {
                    std::cmp::Ordering::Less => 0xffff,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                },
                None => INVALID,
            }
        }
        9 => {
            let count = args[1] as usize;
            let items = args[2] as *const u32;
            let output = args[3] as *mut u32;
            if output.is_null() || (count != 0 && items.is_null()) {
                return INVALID;
            }
            let mut flags = unsafe { output.read_unaligned() };
            unsafe { output.write_unaligned(0) };
            if count == 0 {
                match &folder.path {
                    Some(path) => match shell::filesystem_pidl_from_path(path, flags) {
                        Ok((_, attributes)) => flags = attributes,
                        Err(status) => return status as u32,
                    },
                    None => flags &= 0xa000_0000,
                }
            } else {
                for index in 0..count {
                    let item = unsafe { items.add(index).read_unaligned() };
                    let Some(path) = (unsafe { shell::item_path(item as *const u16) }) else {
                        return INVALID;
                    };
                    match shell::filesystem_pidl_from_path(&path, flags) {
                        Ok((_, attributes)) => flags &= attributes,
                        Err(status) => return status as u32,
                    }
                }
            }
            unsafe { output.write_unaligned(flags) };
            0
        }
        11 => {
            let Some(path) = (unsafe { shell::item_path(args[1] as *const u16) }) else {
                return INVALID;
            };
            unsafe { display_name(&runtime.allocations, &path, args[2], args[3]) }
        }
        6 => {
            let [item, context, iid, output] = args[1..5].try_into().unwrap();
            drop(objects);
            unsafe { bind_storage(runtime, item, context, iid, output) }
        }
        8 => {
            unsafe { write_output(args[3], 0) };
            if args[2] == 0 || args[3] == 0 {
                return INVALID;
            }
            let iid = unsafe { (args[2] as *const u128).read_unaligned() };
            if iid != QUERY_INFO {
                return NO_INTERFACE;
            }
            let name = folder.path.as_deref().map_or("Desktop", |path| {
                path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(path)
            }).to_owned();
            drop(objects);
            unsafe { make_info(runtime, name, args[3]) }
        }
        10 => {
            drop(objects);
            unsafe { super::shell_data::selection(runtime, args[2], args[3], args[4], args[6]) }
        }
        12 => {
            let folder = folder.path.clone();
            drop(objects);
            unsafe { set_name(runtime, folder.as_deref(), args[2], args[3], args[5]) }
        }
        _ => NOT_IMPLEMENTED,
    }
}

unsafe fn make_info(runtime: &Runtime, name: String, output: u32) -> u32 {
    let Ok(mut memory) = ExecutableMapping::allocate_x86((INFO_ARGS.len() + 1) * 4, 0) else {
        return OUT_OF_MEMORY;
    };
    let address = memory.base() as u32;
    let table = memory.as_mut_ptr().cast::<u32>();
    let offset = super::shell_item::gate_offset(runtime) - INFO_ARGS.len();
    unsafe {
        table.write(address + 4);
        for slot in 0..INFO_ARGS.len() {
            table.add(slot + 1).write(runtime.gates.import(offset + slot));
        }
    }
    runtime.shell_folder_info.lock().unwrap().insert(address, FolderInfo {
        _mapping: memory,
        references: 1,
        name,
    });
    unsafe { write_output(output, address) };
    0
}

pub(super) unsafe fn info_call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let mut objects = runtime.shell_folder_info.lock().unwrap();
    let Some(info) = objects.get_mut(&args[0]) else {
        return INVALID;
    };
    match slot {
        0 => {
            unsafe { write_output(args[2], 0) };
            if args[1] == 0 || args[2] == 0 {
                return INVALID;
            }
            if !matches!(unsafe { (args[1] as *const u128).read_unaligned() }, UNKNOWN | QUERY_INFO) {
                return NO_INTERFACE;
            }
            info.references += 1;
            unsafe { write_output(args[2], args[0]) };
            0
        }
        1 => {
            info.references += 1;
            info.references
        }
        2 => {
            info.references -= 1;
            let remaining = info.references;
            if remaining == 0 {
                objects.remove(&args[0]);
            }
            remaining
        }
        3 => {
            if args[2] == 0 {
                return INVALID;
            }
            unsafe { write_output(args[2], 0) };
            let units: Vec<_> = info.name.encode_utf16().chain([0]).collect();
            drop(objects);
            let text = low_allocate(&runtime.allocations, units.len() * 2);
            if text == 0 {
                return OUT_OF_MEMORY;
            }
            unsafe {
                ptr::copy_nonoverlapping(units.as_ptr(), text as *mut u16, units.len());
                write_output(args[2], text);
            }
            0
        }
        4 if args[1] != 0 => {
            unsafe { write_output(args[1], 0) };
            0
        }
        _ => INVALID,
    }
}

unsafe fn display_name(
    allocations: &Mutex<Allocations>,
    path: &str,
    flags: u32,
    output: u32,
) -> u32 {
    if output == 0 {
        return INVALID;
    }
    let name = if flags & 0x8000 != 0 && flags & 1 == 0 {
        path
    } else {
        path.trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(path)
    };
    let units: Vec<_> = name.encode_utf16().chain([0]).collect();
    let buffer = low_allocate(allocations, units.len() * 2);
    if buffer == 0 {
        return OUT_OF_MEMORY;
    }
    unsafe {
        ptr::copy_nonoverlapping(units.as_ptr(), buffer as *mut u16, units.len());
        (output as *mut u32).write_unaligned(0); // STRRET_WSTR
        ((output + 4) as *mut u32).write_unaligned(buffer);
    }
    0
}

pub(super) unsafe fn bind_folder_path(runtime: &Runtime, path: &str, iid: u32, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write_output(output, 0) };
    if let Err(status) = unsafe { supported(iid) } {
        return status;
    }
    unsafe { make(runtime, Some(path.to_owned()), output) }
}

unsafe fn bind_storage(
    runtime: &Arc<Runtime>,
    item: u32,
    context: u32,
    iid: u32,
    output: u32,
) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write_output(output, 0) };
    if iid == 0 || item == 0 {
        return INVALID;
    }
    let Some(path) = (unsafe { shell::item_path(item as *const u16) }) else {
        return INVALID;
    };
    unsafe { bind_stream_path(runtime, path, context, iid, output) }
}

pub(super) unsafe fn bind_stream_path(
    runtime: &Arc<Runtime>, path: String, context: u32, iid: u32, output: u32,
) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write_output(output, 0) };
    if iid == 0 {
        return INVALID;
    }
    const STREAM: u128 = 0x46000000000000c0000000000000000c;
    const SEQUENTIAL_STREAM: u128 = 0x3d774400aa00e5ad11ce2a1c0c733a30;
    if !matches!(
        unsafe { (iid as *const u128).read_unaligned() },
        UNKNOWN | STREAM | SEQUENTIAL_STREAM
    ) {
        return NO_INTERFACE;
    }
    let mode = if context == 0 {
        0
    } else {
        let table = unsafe { (context as *const u32).read_unaligned() };
        if table == 0 {
            return INVALID;
        }
        let get_options = unsafe { (table as *const u32).add(7).read_unaligned() };
        if get_options == 0 {
            return INVALID;
        }
        let options = low_allocate(&runtime.allocations, 16);
        if options == 0 {
            return OUT_OF_MEMORY;
        }
        unsafe { write_output(options, 16) };
        let status = runtime
            .call_guest(get_options, &[context, options])
            .unwrap_or(INVALID);
        let mode = unsafe { ((options + 8) as *const u32).read_unaligned() };
        runtime.allocations.lock().unwrap().remove(&options);
        if (status as i32) < 0 {
            return status;
        }
        mode
    };
    if mode & !0x73 != 0 || mode & 3 == 3 || mode & 0x70 > 0x40 {
        return 0x8003_00ff; // STG_E_INVALIDFLAG
    }
    unsafe { super::lock_bytes::open_file_stream(runtime, path, mode, 0, false, 0, output) }
}

unsafe fn make_enumerator(
    runtime: &Runtime,
    paths: Arc<[String]>,
    cursor: usize,
    output: u32,
) -> u32 {
    let Ok(mut mapping) = ExecutableMapping::allocate_x86((ENUM_ARGS.len() + 1) * 4, 0) else {
        return OUT_OF_MEMORY;
    };
    let address = mapping.base() as u32;
    let table = mapping.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(address + 4);
        for slot in 0..ENUM_ARGS.len() {
            table.add(slot + 1).write(
                runtime
                    .gates
                    .import(runtime.shell_folder_offset + ARGS.len() + slot),
            );
        }
    }
    runtime.shell_enumerators.lock().unwrap().insert(
        address,
        Enumerator {
            _mapping: mapping,
            references: 1,
            paths,
            cursor,
        },
    );
    unsafe { write_output(output, address) };
    0
}

pub(super) unsafe fn enumerator_call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let address = args[0];
    let mut objects = runtime.shell_enumerators.lock().unwrap();
    let Some(object) = objects.get_mut(&address) else {
        return INVALID;
    };
    match slot {
        0 => {
            let [iid, output] = args[1..3].try_into().unwrap();
            if output == 0 {
                return INVALID;
            }
            unsafe { write_output(output, 0) };
            if iid == 0 {
                return INVALID;
            }
            if !matches!(
                unsafe { (iid as *const u128).read_unaligned() },
                UNKNOWN | ENUM_ID_LIST
            ) {
                return NO_INTERFACE;
            }
            object.references += 1;
            unsafe { write_output(output, address) };
            0
        }
        1 => {
            object.references += 1;
            object.references
        }
        2 => {
            object.references -= 1;
            let remaining = object.references;
            if remaining == 0 {
                objects.remove(&address);
            }
            remaining
        }
        3 => {
            let [count, output, fetched] = args[1..4].try_into().unwrap();
            if output == 0 || (fetched == 0 && count != 1) {
                return INVALID;
            }
            unsafe { write_output(fetched, 0) };
            let available = (object.paths.len() - object.cursor).min(count as usize);
            let mut items = Vec::with_capacity(available);
            for path in &object.paths[object.cursor..object.cursor + available] {
                let item = match allocate_path_item(&runtime.allocations, path) {
                    Ok(item) => item,
                    Err(status) => {
                        let mut allocations = runtime.allocations.lock().unwrap();
                        for item in items {
                            allocations.remove(&item);
                        }
                        return status;
                    }
                };
                items.push(item);
            }
            for (index, item) in items.into_iter().enumerate() {
                unsafe { (output as *mut u32).add(index).write_unaligned(item) };
            }
            object.cursor += available;
            unsafe { write_output(fetched, available as u32) };
            u32::from(available < count as usize)
        }
        4 => {
            let count = args[1] as usize;
            let available = (object.paths.len() - object.cursor).min(count);
            object.cursor += available;
            u32::from(available < count)
        }
        5 => {
            object.cursor = 0;
            0
        }
        6 => {
            let output = args[1];
            if output == 0 {
                return INVALID;
            }
            unsafe { write_output(output, 0) };
            let (paths, cursor) = (object.paths.clone(), object.cursor);
            drop(objects);
            unsafe { make_enumerator(runtime, paths, cursor, output) }
        }
        _ => unreachable!(),
    }
}

fn allocate_path_item(allocations: &Mutex<Allocations>, path: &str) -> Result<u32, u32> {
    let units = path.encode_utf16().collect::<Vec<_>>();
    let item = shell::filesystem_item_units(&units).ok_or(0x8007_006fu32)?;
    let address = low_allocate(allocations, item.len() * 2);
    if address == 0 {
        return Err(OUT_OF_MEMORY);
    }
    unsafe { ptr::copy_nonoverlapping(item.as_ptr(), address as *mut u16, item.len()) };
    Ok(address)
}

unsafe fn set_name(
    runtime: &Runtime,
    folder: Option<&str>,
    item: u32,
    name: u32,
    output: u32,
) -> u32 {
    unsafe { write_output(output, 0) };
    let (Some(path), Some(name)) = (unsafe { shell::item_path(item as *const u16) }, unsafe {
        mead_rt::wide_to_string(name as *const u16)
    }) else {
        return INVALID;
    };
    let mut renamed = 0;
    let result = shell::rename_folder_child(folder, &path, &name, |target| {
        if output != 0 {
            renamed =
                allocate_path_item(&runtime.allocations, target).map_err(|status| status as i32)?;
        }
        Ok(())
    });
    if let Err(status) = result {
        if renamed != 0 {
            runtime.allocations.lock().unwrap().remove(&renamed);
        }
        return status as u32;
    }
    unsafe { write_output(output, renamed) };
    0
}
