//! PE32 data objects for filesystem Shell selections.

use super::{ExecutableMapping, Runtime, low_allocate, release_storage_medium_value};
use std::{
    collections::{BTreeMap, HashMap},
    io, ptr,
    sync::Arc,
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const DATA_OBJECT: u128 = 0x46000000000000c0000000000000010e;
const ENUM_FORMAT: u128 = 0x46000000000000c00000000000000103;
const POINTER: u32 = 0x8000_4003;
const INVALID: u32 = 0x8007_0057;
const NO_INTERFACE: u32 = 0x8000_4002;
const OUT_OF_MEMORY: u32 = 0x8007_000e;
const FORMAT_ERROR: u32 = 0x8004_0064;
const MEDIUM_ERROR: u32 = 0x8004_0069;
const ADVISE_UNSUPPORTED: u32 = 0x8004_0003;

pub(super) const ARGS: [u32; 19] = [3, 1, 1, 3, 3, 2, 3, 4, 3, 5, 2, 2, 3, 1, 1, 4, 2, 1, 2];
const DATA_SLOTS: usize = 12;

pub(super) type Objects = HashMap<u32, Object>;

pub(super) struct Object {
    _mapping: ExecutableMapping,
    refs: u32,
    kind: Kind,
}

enum Kind {
    Data(BTreeMap<u16, Vec<u8>>),
    Formats { formats: Arc<[u16]>, cursor: usize },
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Format {
    id: u16,
    padding: u16,
    target: u32,
    aspect: u32,
    index: i32,
    medium: u32,
}

fn write<T>(address: u32, value: T) {
    if address != 0 {
        unsafe { (address as *mut T).write_unaligned(value) };
    }
}

fn make(runtime: &Runtime, kind: Kind, output: u32) -> u32 {
    let slots = if matches!(kind, Kind::Data(_)) {
        0..DATA_SLOTS
    } else {
        DATA_SLOTS..ARGS.len()
    };
    let Ok(mut memory) = ExecutableMapping::allocate_x86((1 + slots.len()) * 4, 0) else {
        return OUT_OF_MEMORY;
    };
    let address = memory.base() as u32;
    let table = memory.as_mut_ptr().cast::<u32>();
    let offset = runtime.shell_folder_offset
        + super::shell_folder::ARGS.len()
        + super::shell_folder::ENUM_ARGS.len();
    unsafe {
        table.write(address + 4);
        for (index, slot) in slots.enumerate() {
            table
                .add(index + 1)
                .write(runtime.gates.import(offset + slot));
        }
    }
    runtime.shell_data.lock().unwrap().insert(
        address,
        Object {
            _mapping: memory,
            refs: 1,
            kind,
        },
    );
    write(output, address);
    0
}

pub(super) unsafe fn selection(
    runtime: &Runtime,
    count: u32,
    items: u32,
    iid: u32,
    output: u32,
) -> u32 {
    write(output, 0u32);
    if output == 0 || iid == 0 || items == 0 || count == 0 {
        return INVALID;
    }
    if unsafe { (iid as *const u128).read_unaligned() } != DATA_OBJECT {
        return NO_INTERFACE;
    }
    let mut paths = Vec::new();
    for index in 0..count as usize {
        let item = unsafe { (items as *const u32).add(index).read_unaligned() };
        let Some(path) = (unsafe { mead_winapi::shell32::item_path(item as *const u16) }) else {
            return INVALID;
        };
        paths.push(path);
    }
    unsafe { selection_paths(runtime, &paths, iid, output) }
}

pub(super) unsafe fn selection_paths(runtime: &Runtime, paths: &[String], iid: u32, output: u32) -> u32 {
    write(output, 0u32);
    if output == 0 || iid == 0 || paths.is_empty() {
        return INVALID;
    }
    if unsafe { (iid as *const u128).read_unaligned() } != DATA_OBJECT {
        return NO_INTERFACE;
    }
    make(runtime, Kind::Data(mead_winapi::ole::shell_selection_formats(paths)), output)
}

fn validate(format: Format) -> u32 {
    match format {
        Format { id: 0, .. } => FORMAT_ERROR,
        Format { target, .. } if target != 0 => 0x8004_0065,
        Format { aspect, .. } if aspect != 1 => 0x8004_006b,
        Format { index, .. } if index != -1 => 0x8004_0068,
        Format { medium, .. } if medium & 1 == 0 => MEDIUM_ERROR,
        _ => 0,
    }
}

pub(super) unsafe fn call(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> io::Result<u32> {
    let mut objects = runtime.shell_data.lock().unwrap();
    let Some(object) = objects.get_mut(&args[0]) else {
        return Ok(POINTER);
    };
    let data = matches!(object.kind, Kind::Data(_));
    if (slot < DATA_SLOTS) != data {
        return Ok(INVALID);
    }
    let method = if data { slot } else { slot - DATA_SLOTS };
    let value = match method {
        0 => {
            let output = args[2];
            write(output, 0u32);
            if output == 0 || args[1] == 0 {
                return Ok(POINTER);
            }
            let iid = unsafe { (args[1] as *const u128).read_unaligned() };
            if iid != UNKNOWN && iid != if data { DATA_OBJECT } else { ENUM_FORMAT } {
                return Ok(NO_INTERFACE);
            }
            object.refs += 1;
            write(output, args[0]);
            0
        }
        1 => {
            object.refs += 1;
            object.refs
        }
        2 => {
            object.refs -= 1;
            let refs = object.refs;
            if refs == 0 {
                objects.remove(&args[0]);
            }
            refs
        }
        _ => match &mut object.kind {
            Kind::Data(formats) => match method {
                3..=5 => unsafe { get(runtime, formats, method, args) },
                6 => {
                    if args[2] == 0 {
                        return Ok(POINTER);
                    }
                    write(args[2] + 4, 0u32);
                    0x0004_0130
                }
                7 => {
                    if args[1] == 0 || args[2] == 0 {
                        return Ok(POINTER);
                    }
                    let format = unsafe { (args[1] as *const Format).read_unaligned() };
                    let status = validate(format);
                    if status != 0 {
                        return Ok(status);
                    }
                    let medium = unsafe { (args[2] as *const [u32; 3]).read_unaligned() };
                    let [kind, handle, _] = medium;
                    if kind != 1 || format.medium != 1 {
                        return Ok(MEDIUM_ERROR);
                    }
                    let bytes = {
                        let allocations = runtime.allocations.lock().unwrap();
                        let Some(allocation) = allocations.get(&handle) else {
                            return Ok(MEDIUM_ERROR);
                        };
                        unsafe {
                            std::slice::from_raw_parts(handle as *const u8, allocation.requested)
                        }
                        .to_vec()
                    };
                    formats.insert(format.id, bytes);
                    drop(objects);
                    if args[3] != 0 {
                        // Release the transferred reference without changing the caller's structure.
                        unsafe {
                            release_storage_medium_value(
                                &runtime.allocations,
                                medium,
                                |method, object| runtime.call_guest(method, &[object]).map(|_| ()),
                            )
                        }?;
                    }
                    0
                }
                8 => {
                    let output = args[2];
                    write(output, 0u32);
                    if output == 0 {
                        return Ok(POINTER);
                    }
                    if !matches!(args[1], 1 | 2) {
                        return Ok(INVALID);
                    }
                    let formats = formats.keys().copied().collect::<Vec<_>>().into();
                    drop(objects);
                    make(runtime, Kind::Formats { formats, cursor: 0 }, output)
                }
                9..=11 => {
                    if method == 9 {
                        write(args[4], 0u32);
                    }
                    if method == 11 {
                        write(args[1], 0u32);
                    }
                    ADVISE_UNSUPPORTED
                }
                _ => unreachable!(),
            },
            Kind::Formats { formats, cursor } => match method {
                3 => {
                    let [count, output, fetched] = args[1..4].try_into().unwrap();
                    write(fetched, 0u32);
                    if output == 0 || (count != 1 && fetched == 0) {
                        return Ok(POINTER);
                    }
                    let copied = (formats.len() - *cursor).min(count as usize);
                    let output = output as *mut Format;
                    for (index, &id) in formats[*cursor..*cursor + copied].iter().enumerate() {
                        unsafe {
                            output.add(index).write_unaligned(Format {
                                id,
                                padding: 0,
                                target: 0,
                                aspect: 1,
                                index: -1,
                                medium: 1,
                            })
                        };
                    }
                    *cursor += copied;
                    write(fetched, copied as u32);
                    u32::from(copied != count as usize)
                }
                4 => {
                    let count = args[1] as usize;
                    let skipped = (formats.len() - *cursor).min(count);
                    *cursor += skipped;
                    u32::from(skipped != count)
                }
                5 => {
                    *cursor = 0;
                    0
                }
                6 => {
                    let output = args[1];
                    if output == 0 {
                        return Ok(POINTER);
                    }
                    write(output, 0u32);
                    let kind = Kind::Formats {
                        formats: formats.clone(),
                        cursor: *cursor,
                    };
                    drop(objects);
                    make(runtime, kind, output)
                }
                _ => unreachable!(),
            },
        },
    };
    Ok(value)
}

unsafe fn get(
    runtime: &Runtime,
    formats: &BTreeMap<u16, Vec<u8>>,
    method: usize,
    args: &[u32],
) -> u32 {
    if method == 3 {
        if args[2] == 0 {
            return POINTER;
        }
        write(args[2], [0u32; 3]);
    }
    if args[1] == 0 || (method == 4 && args[2] == 0) {
        return POINTER;
    }
    let format = unsafe { (args[1] as *const Format).read_unaligned() };
    let Some(bytes) = formats.get(&format.id) else {
        return FORMAT_ERROR;
    };
    let status = validate(format);
    if status != 0 || method == 5 {
        return status;
    }
    if method == 3 {
        let handle = low_allocate(&runtime.allocations, bytes.len());
        if handle == 0 {
            return OUT_OF_MEMORY;
        }
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), handle as *mut u8, bytes.len()) };
        write(args[2], [1, handle, 0]);
    } else {
        let [kind, handle, owner] = unsafe { (args[2] as *const [u32; 3]).read_unaligned() };
        if kind != 1 || owner != 0 || format.medium != 1 {
            return MEDIUM_ERROR;
        }
        let allocations = runtime.allocations.lock().unwrap();
        if allocations
            .get(&handle)
            .is_none_or(|entry| entry.requested < bytes.len())
        {
            return 0x8003_0070; // STG_E_MEDIUMFULL
        }
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), handle as *mut u8, bytes.len()) };
    }
    0
}


#[cfg(test)]
pub(super) fn remove_selection_format(runtime: &Runtime, object: u32, format: u16) {
    let mut objects = runtime.shell_data.lock().unwrap();
    let Kind::Data(formats) = &mut objects.get_mut(&object).unwrap().kind else { panic!("expected data object"); };
    assert!(formats.remove(&format).is_some());
}
