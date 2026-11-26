//! PE32 ILockBytes and IStream over guest global memory and host files.

use super::{low_allocate, low_reallocate, Allocations, ExecutableMapping, Runtime};
use std::{
    collections::HashMap,
    fs::File,
    os::unix::fs::FileExt,
    ptr,
    sync::{Arc, Mutex},
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const LOCK_BYTES: u128 = 0x46000000000000c0000000000000000a;
const INVALID: u32 = 0x8007_0057;
const NO_INTERFACE: u32 = 0x8000_4002;
const OUT_OF_MEMORY: u32 = 0x8007_000e;
const INVALID_FUNCTION: u32 = 0x8003_0001;
const INVALID_FLAG: u32 = 0x8003_00ff;
const WRITE_FAULT: u32 = 0x8003_001d;

const STREAM: u128 = 0x46000000000000c0000000000000000c;
const SEQUENTIAL_STREAM: u128 = 0x3d774400aa00e5ad11ce2a1c0c733a30;
pub(super) const STREAM_ARGS: [u32; 14] = [3, 1, 1, 4, 4, 5, 3, 6, 2, 1, 6, 6, 3, 2];
pub(super) const ARGS: [u32; 10] = [3, 1, 1, 6, 6, 1, 3, 6, 6, 3];
pub(super) type Objects = HashMap<u32, Object>;

pub(super) struct Object {
    _mapping: ExecutableMapping,
    refs: u32,
    backing: Arc<Mutex<Backing>>,
    stream: bool,
    position: u64,
}

enum Backing {
    Memory(Memory),
    Registry {
        memory: mead_winapi::ole::RegistryStreamMemory,
        mode: u32,
    },
    File {
        file: File,
        path: String,
        mode: u32,
    },
}

struct Memory {
    memory: u32,
    length: usize,
    owned: bool,
    expose_handle: bool,
}

impl Memory {
    fn resize(&mut self, allocations: &Mutex<Allocations>, size: usize) -> bool {
        let handle = low_reallocate(allocations, self.memory, size.max(1), 8);
        if handle == 0 {
            return false;
        }
        if size > self.length {
            unsafe {
                (handle as *mut u8)
                    .add(self.length)
                    .write_bytes(0, size - self.length)
            };
        }
        self.memory = handle;
        self.length = size;
        true
    }
}

impl Backing {
    fn length(&self) -> Result<u64, u32> {
        match self {
            Self::Memory(memory) => Ok(memory.length as u64),
            Self::Registry { memory, .. } => Ok(memory.size()),
            Self::File { file, .. } => file
                .metadata()
                .map(|info| info.len())
                .map_err(|_| 0x8003_001e),
        }
    }

    fn mode(&self) -> u32 {
        match self {
            Self::Memory(_) => 2,
            Self::File { mode, .. } | Self::Registry { mode, .. } => *mode,
        }
    }

    fn resize(&mut self, allocations: &Mutex<Allocations>, size: u64) -> bool {
        match self {
            Self::Memory(memory) if size <= u64::from(u32::MAX) => {
                memory.resize(allocations, size as usize)
            }
            Self::Memory(_) => false,
            Self::Registry { memory, mode } => *mode & 3 != 0 && memory.set_len(size).is_ok(),
            Self::File { file, mode, .. } => *mode & 3 != 0 && file.set_len(size).is_ok(),
        }
    }

    unsafe fn transfer(
        &mut self,
        allocations: &Mutex<Allocations>,
        write: bool,
        offset: u64,
        buffer: u32,
        bytes: usize,
    ) -> Result<usize, u32> {
        if !write
            && matches!(self, Self::Registry { memory, .. } if memory.registry_read_unavailable())
        {
            return Err(0x8000_4001);
        }
        if bytes == 0 {
            return Ok(0);
        }
        if buffer == 0 {
            return Err(INVALID);
        }
        let access = self.mode() & 3;
        if (write && access == 0) || (!write && access == 1) {
            return Err(0x8003_0005); // STG_E_ACCESSDENIED
        }
        let memory = match self {
            Self::Memory(memory) => memory,
            Self::Registry { memory, .. } => {
                return if write {
                    let input = unsafe { std::slice::from_raw_parts(buffer as *const u8, bytes) };
                    memory.write_at(input, offset).map_err(|_| WRITE_FAULT)
                } else {
                    let output =
                        unsafe { std::slice::from_raw_parts_mut(buffer as *mut u8, bytes) };
                    Ok(memory.read_at(output, offset))
                };
            }
            Self::File { file, .. } => {
                return if write {
                    let input = unsafe { std::slice::from_raw_parts(buffer as *const u8, bytes) };
                    file.write_at(input, offset).map_err(|_| WRITE_FAULT)
                } else {
                    let output =
                        unsafe { std::slice::from_raw_parts_mut(buffer as *mut u8, bytes) };
                    file.read_at(output, offset).map_err(|_| 0x8003_001e)
                }
            }
        };
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        if !write {
            let available = memory.length.saturating_sub(offset).min(bytes);
            if available != 0 {
                unsafe {
                    ptr::copy(
                        (memory.memory as *const u8).add(offset),
                        buffer as *mut u8,
                        available,
                    )
                };
            }
            return Ok(available);
        }
        let end = offset
            .checked_add(bytes)
            .filter(|&end| end <= u32::MAX as usize)
            .ok_or(WRITE_FAULT)?;
        let source = buffer as usize;
        let old = memory.memory as usize;
        let mut copy = Vec::new();
        let source = if end > memory.length
            && source < old + memory.length.max(1)
            && source.saturating_add(bytes) > old
        {
            copy.try_reserve_exact(bytes).map_err(|_| OUT_OF_MEMORY)?;
            copy.extend_from_slice(unsafe {
                std::slice::from_raw_parts(source as *const u8, bytes)
            });
            copy.as_ptr()
        } else {
            source as *const u8
        };
        if end > memory.length && !memory.resize(allocations, end) {
            return Err(WRITE_FAULT);
        }
        unsafe { ptr::copy(source, (memory.memory as *mut u8).add(offset), bytes) };
        Ok(bytes)
    }
}

pub(super) unsafe fn create(runtime: &Runtime, args: &[u32], stream: bool) -> u32 {
    if args[2] == 0 {
        return INVALID;
    }
    unsafe { (args[2] as *mut u32).write_unaligned(0) };
    match allocate_object(
        &runtime.allocations,
        args[0],
        args[1] != 0,
        stream,
        |slot| {
            runtime
                .gates
                .import(runtime.lock_bytes_offset + if stream { ARGS.len() + slot } else { slot })
        },
    ) {
        Ok((address, object)) => {
            runtime.lock_bytes.lock().unwrap().insert(address, object);
            unsafe { (args[2] as *mut u32).write_unaligned(address) };
            0
        }
        Err(status) => status,
    }
}

fn allocate_object(
    allocations: &Mutex<Allocations>,
    memory: u32,
    owned: bool,
    stream: bool,
    gate: impl Fn(usize) -> u32,
) -> Result<(u32, Object), u32> {
    let (address, mapping) = vtable(stream, gate)?;
    let (memory, length) = if memory == 0 {
        let memory = low_allocate(allocations, 1);
        if memory == 0 {
            return Err(OUT_OF_MEMORY);
        }
        (memory, 0)
    } else {
        let allocations = allocations.lock().unwrap();
        let allocation = allocations.get(&memory).ok_or(INVALID)?;
        (memory, allocation.requested)
    };
    Ok((
        address,
        Object {
            _mapping: mapping,
            refs: 1,
            backing: Arc::new(Mutex::new(Backing::Memory(Memory {
                memory,
                length,
                owned,
                expose_handle: true,
            }))),
            stream,
            position: 0,
        },
    ))
}

pub(super) unsafe fn create_memory_stream(runtime: &Runtime, input: u32, size: u32) -> u32 {
    let result = unsafe {
        allocate_memory_stream(&runtime.allocations, input, size, |slot| {
            runtime
                .gates
                .import(runtime.lock_bytes_offset + ARGS.len() + slot)
        })
    };
    match result {
        Ok((address, object)) => {
            runtime.lock_bytes.lock().unwrap().insert(address, object);
            address
        }
        Err(_) => 0,
    }
}

unsafe fn allocate_memory_stream(
    allocations: &Mutex<Allocations>,
    input: u32,
    size: u32,
    gate: impl Fn(usize) -> u32,
) -> Result<(u32, Object), u32> {
    if input == 0 && size != 0 {
        return Err(INVALID);
    }
    let memory = if size == 0 {
        0
    } else {
        let memory = low_allocate(allocations, size as usize);
        if memory == 0 {
            return Err(OUT_OF_MEMORY);
        }
        unsafe { ptr::copy_nonoverlapping(input as *const u8, memory as *mut u8, size as usize) };
        memory
    };
    match allocate_object(allocations, memory, true, true, gate) {
        Ok((address, object)) => {
            if let Backing::Memory(memory) = &mut *object.backing.lock().unwrap() {
                memory.expose_handle = false;
            }
            Ok((address, object))
        }
        Err(status) => {
            if memory != 0 {
                allocations.lock().unwrap().remove(&memory);
            }
            Err(status)
        }
    }
}

pub(super) unsafe fn create_registry_stream(runtime: &Runtime, name: &str, args: &[u32]) -> u32 {
    let to_wide = |address| {
        if address == 0 {
            None
        } else {
            let text = unsafe { std::ffi::CStr::from_ptr(address as *const i8) }.to_string_lossy();
            Some(text.encode_utf16().chain([0]).collect::<Vec<_>>())
        }
    };
    let (subkey, value);
    let (subkey_ptr, name_ptr) = if name.ends_with('A') {
        subkey = to_wide(args[1]);
        value = to_wide(args[2]);
        (
            subkey.as_ref().map_or(ptr::null(), |value| value.as_ptr()),
            value.as_ref().map_or(ptr::null(), |value| value.as_ptr()),
        )
    } else {
        (args[1] as *const u16, args[2] as *const u16)
    };
    let Ok((address, mapping)) = vtable(true, |slot| {
        runtime
            .gates
            .import(runtime.lock_bytes_offset + ARGS.len() + slot)
    }) else {
        return 0;
    };
    let mode = args[3];
    let memory = unsafe {
        mead_winapi::ole::open_registry_stream_memory(args[0] as usize, subkey_ptr, name_ptr, mode)
    };
    let (memory, mode) = match memory {
        Some(memory) => (memory, mode),
        None if matches!(name, "SHOpenRegStreamA" | "SHOpenRegStreamW") => (
            mead_winapi::ole::RegistryStreamMemory::unavailable_registry(),
            2,
        ),
        None => return 0,
    };
    let object = Object {
        _mapping: mapping,
        refs: 1,
        backing: Arc::new(Mutex::new(Backing::Registry { memory, mode })),
        stream: true,
        position: 0,
    };
    runtime.lock_bytes.lock().unwrap().insert(address, object);
    address
}

pub(super) unsafe fn create_file_stream(runtime: &Runtime, name: &str, args: &[u32]) -> u32 {
    let (attributes, create, template, output) = if name == "SHCreateStreamOnFileEx" {
        (args[2], args[3] != 0, args[4] as usize, args[5])
    } else {
        (0, false, 0, args[2])
    };
    if output == 0 {
        return INVALID;
    }
    unsafe { (output as *mut u32).write_unaligned(0) };
    let path = if name.ends_with('A') {
        if args[0] == 0 {
            return 0x8007_0003;
        }
        unsafe { std::ffi::CStr::from_ptr(args[0] as *const i8) }
            .to_string_lossy()
            .into_owned()
    } else {
        let Some(path) = (unsafe { mead_rt::wide_to_string(args[0] as *const u16) }) else {
            return INVALID;
        };
        path
    };
    unsafe { open_file_stream(runtime, path, args[1], attributes, create, template, output) }
}

pub(super) unsafe fn open_file_stream(
    runtime: &Runtime, path: String, mode: u32, attributes: u32, create: bool, template: usize, output: u32,
) -> u32 {
    let result = allocate_file_stream(path, mode, attributes, create, template, |slot| {
        runtime
            .gates
            .import(runtime.lock_bytes_offset + ARGS.len() + slot)
    });
    match result {
        Ok((address, object)) => {
            runtime.lock_bytes.lock().unwrap().insert(address, object);
            unsafe { (output as *mut u32).write_unaligned(address) };
            0
        }
        Err(status) => status,
    }
}

fn allocate_file_stream(
    path: String,
    mode: u32,
    attributes: u32,
    create: bool,
    template: usize,
    gate: impl Fn(usize) -> u32,
) -> Result<(u32, Object), u32> {
    let (address, mapping) = vtable(true, gate)?;
    let (file, mode) =
        mead_winapi::ole::open_shell_stream_file(&path, mode, attributes, create, template)
            .map_err(|status| status as u32)?;
    Ok((
        address,
        Object {
            _mapping: mapping,
            refs: 1,
            stream: true,
            position: 0,
            backing: Arc::new(Mutex::new(Backing::File { file, path, mode })),
        },
    ))
}

fn vtable(stream: bool, gate: impl Fn(usize) -> u32) -> Result<(u32, ExecutableMapping), u32> {
    let length = if stream {
        STREAM_ARGS.len()
    } else {
        ARGS.len()
    };
    let mut mapping =
        ExecutableMapping::allocate_x86(4 + length * 4, 0).map_err(|_| OUT_OF_MEMORY)?;
    let address = mapping.base() as u32;
    let table = mapping.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(address + 4);
        for slot in 0..length {
            table.add(slot + 1).write(gate(slot));
        }
    }
    Ok((address, mapping))
}

pub(super) unsafe fn get_memory(runtime: &Runtime, args: &[u32], stream: bool) -> u32 {
    unsafe {
        get(
            &runtime.lock_bytes.lock().unwrap(),
            args[0],
            args[1],
            stream,
        )
    }
}

unsafe fn get(objects: &Objects, object: u32, output: u32, stream: bool) -> u32 {
    if output == 0 {
        return INVALID;
    }
    let memory = objects
        .get(&object)
        .filter(|object| object.stream == stream)
        .map_or(0, |object| {
            let backing = object.backing.lock().unwrap();
            match &*backing {
                Backing::Memory(memory) if memory.expose_handle => memory.memory,
                _ => 0,
            }
        });
    unsafe { (output as *mut u32).write_unaligned(memory) };
    if memory == 0 {
        INVALID
    } else {
        0
    }
}

pub(super) unsafe fn call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    unsafe {
        invoke(
            &mut runtime.lock_bytes.lock().unwrap(),
            &runtime.allocations,
            slot,
            args,
        )
    }
}

fn wide_value(args: &[u32]) -> u64 {
    u64::from(args[0]) | (u64::from(args[1]) << 32)
}

unsafe fn invoke(
    objects: &mut Objects,
    allocations: &Mutex<Allocations>,
    slot: usize,
    args: &[u32],
) -> u32 {
    let Some(object) = objects.get_mut(&args[0]) else {
        return INVALID;
    };
    match slot {
        0 => {
            if args[2] == 0 {
                return INVALID;
            }
            unsafe { (args[2] as *mut u32).write_unaligned(0) };
            if args[1] == 0 {
                return INVALID;
            }
            let iid = unsafe { (args[1] as *const u128).read_unaligned() };
            if iid != UNKNOWN
                && if object.stream {
                    !matches!(iid, STREAM | SEQUENTIAL_STREAM)
                } else {
                    iid != LOCK_BYTES
                }
            {
                return NO_INTERFACE;
            }
            object.refs += 1;
            unsafe { (args[2] as *mut u32).write_unaligned(args[0]) };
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
                let object = objects.remove(&args[0]).unwrap();
                if let Ok(backing) = Arc::try_unwrap(object.backing) {
                    let backing = backing.into_inner().unwrap();
                    if let Backing::Memory(memory) = backing {
                        if memory.owned {
                            allocations.lock().unwrap().remove(&memory.memory);
                        }
                    }
                }
            }
            refs
        }
        3 | 4 => {
            let count = args[5] as *mut u32;
            if !count.is_null() {
                unsafe { count.write_unaligned(0) };
            }
            let copied = match unsafe {
                object.backing.lock().unwrap().transfer(
                    allocations,
                    slot == 4,
                    wide_value(&args[1..3]),
                    args[3],
                    args[4] as usize,
                )
            } {
                Ok(copied) => copied,
                Err(status) => return status,
            };
            if !count.is_null() {
                unsafe { count.write_unaligned(copied as u32) };
            }
            0
        }
        5 => 0,
        6 => {
            let size = wide_value(&args[1..3]);
            if object.backing.lock().unwrap().resize(allocations, size) {
                0
            } else {
                WRITE_FAULT
            }
        }
        7 | 8 => INVALID_FUNCTION,
        9 => {
            let output = args[1] as *mut u8;
            if output.is_null() {
                return INVALID;
            }
            if args[2] > 1 {
                return INVALID_FLAG;
            }
            let backing = object.backing.lock().unwrap();
            let length = match backing.length() {
                Ok(length) => length,
                Err(status) => return status,
            };
            let name = match &*backing {
                Backing::File { path, .. } if args[2] == 0 => {
                    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
                    let name = low_allocate(allocations, units.len() * 2);
                    if name == 0 {
                        return OUT_OF_MEMORY;
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(units.as_ptr(), name as *mut u16, units.len())
                    };
                    name
                }
                _ => 0,
            };
            unsafe {
                output.write_bytes(0, 72);
                output.cast::<u32>().write_unaligned(name);
                output
                    .add(4)
                    .cast::<u32>()
                    .write_unaligned(if object.stream { 2 } else { 3 });
                output.add(8).cast::<u64>().write_unaligned(length);
                output.add(40).cast::<u32>().write_unaligned(backing.mode());
            }
            0
        }
        _ => INVALID_FUNCTION,
    }
}

pub(super) unsafe fn call_stream(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> u32 {
    if slot == 7 {
        return unsafe { copy_to(runtime, args) };
    }
    unsafe {
        stream_call(
            &mut runtime.lock_bytes.lock().unwrap(),
            &runtime.allocations,
            slot,
            args,
            |index| {
                runtime
                    .gates
                    .import(runtime.lock_bytes_offset + ARGS.len() + index)
            },
        )
    }
}

unsafe fn stream_call(
    objects: &mut Objects,
    allocations: &Mutex<Allocations>,
    slot: usize,
    args: &[u32],
    gate: impl Fn(usize) -> u32,
) -> u32 {
    let Some(object) = objects.get_mut(&args[0]).filter(|object| object.stream) else {
        return INVALID;
    };
    match slot {
        0..=2 => unsafe { invoke(objects, allocations, slot, args) },
        3 | 4 => {
            let count = args[3] as *mut u32;
            if !count.is_null() {
                unsafe { count.write_unaligned(0) };
            }
            let result = unsafe {
                object.backing.lock().unwrap().transfer(
                    allocations,
                    slot == 4,
                    object.position,
                    args[1],
                    args[2] as usize,
                )
            };
            let copied = match result {
                Ok(copied) => copied,
                Err(status) => return status,
            };
            object.position += copied as u64;
            if !count.is_null() {
                unsafe { count.write_unaligned(copied as u32) };
            }
            if slot == 3 {
                u32::from(copied < args[2] as usize)
            } else if copied == args[2] as usize {
                0
            } else {
                WRITE_FAULT
            }
        }
        5 => {
            let delta = wide_value(&args[1..3]) as i64;
            let base = match args[3] {
                0 => 0,
                1 => object.position,
                2 => match object.backing.lock().unwrap().length() {
                    Ok(length) => length,
                    Err(status) => return status,
                },
                _ => return INVALID_FUNCTION,
            };
            let Some(position) = base
                .checked_add_signed(delta)
                .filter(|&pos| pos <= i64::MAX as u64)
            else {
                return INVALID_FUNCTION;
            };
            object.position = position;
            if args[4] != 0 {
                unsafe { (args[4] as *mut u64).write_unaligned(position) };
            }
            0
        }
        6 => unsafe { invoke(objects, allocations, 6, args) },
        8 => match &mut *object.backing.lock().unwrap() {
            Backing::Registry { memory, .. } => memory.sync().map_or(WRITE_FAULT, |()| 0),
            Backing::File { file, mode, .. } if *mode & 3 != 0 => {
                file.sync_all().map_or(WRITE_FAULT, |()| 0)
            }
            _ => 0,
        },
        9 => 0,
        10 | 11 => INVALID_FUNCTION,
        12 => unsafe { invoke(objects, allocations, 9, args) },
        13 => {
            if args[1] == 0 {
                return INVALID;
            }
            unsafe { (args[1] as *mut u32).write_unaligned(0) };
            let (address, mapping) = match vtable(true, gate) {
                Ok(value) => value,
                Err(status) => return status,
            };
            let clone = Object {
                _mapping: mapping,
                refs: 1,
                backing: object.backing.clone(),
                stream: true,
                position: object.position,
            };
            objects.insert(address, clone);
            unsafe { (args[1] as *mut u32).write_unaligned(address) };
            0
        }
        _ => INVALID_FUNCTION,
    }
}

unsafe fn copy_to(runtime: &Arc<Runtime>, args: &[u32]) -> u32 {
    let (mut read, mut written) = (0u64, 0u64);
    let status = (|| {
        if args[1] == 0 {
            return INVALID;
        }
        let table = unsafe { (args[1] as *const u32).read_unaligned() };
        if table == 0 {
            return INVALID;
        }
        let write = unsafe { ((table + 16) as *const u32).read_unaligned() };
        if write == 0 {
            return INVALID;
        }
        let Ok(scratch) = ExecutableMapping::allocate_x86(4100, 0) else {
            return OUT_OF_MEMORY;
        };
        let buffer = scratch.base() as u32;
        let count = buffer + 4096;
        let amount = wide_value(&args[2..4]);
        while read < amount {
            let len = (amount - read).min(4096) as u32;
            let status = unsafe { call_stream_read(runtime, &[args[0], buffer, len, count]) };
            if status > 1 {
                return status;
            }
            let actual = unsafe { (count as *const u32).read_unaligned() };
            if actual == 0 {
                return 1;
            }
            read += u64::from(actual);
            unsafe { (count as *mut u32).write_unaligned(0) };
            let result = runtime.call_guest(write, &[args[1], buffer, actual, count]);
            let stored = unsafe { (count as *const u32).read_unaligned() }.min(actual);
            written += u64::from(stored);
            match result {
                Ok(code) if code as i32 >= 0 && stored == actual => {}
                Ok(code) if (code as i32) < 0 => return code,
                _ => return WRITE_FAULT,
            }
            if status == 1 {
                return 1;
            }
        }
        0
    })();
    for (index, total) in [(4, read), (5, written)] {
        if args[index] != 0 {
            unsafe { (args[index] as *mut u64).write_unaligned(total) };
        }
    }
    status
}

unsafe fn call_stream_read(runtime: &Runtime, args: &[u32]) -> u32 {
    unsafe {
        stream_call(
            &mut runtime.lock_bytes.lock().unwrap(),
            &runtime.allocations,
            3,
            args,
            |_| 0,
        )
    }
}

#[test]
fn pe32_lock_bytes_dispatches_offsets_and_stat_layout() {
    let allocations = Mutex::new(Allocations::default());
    let (address, object) =
        allocate_object(&allocations, 0, true, false, |slot| slot as u32 + 100).unwrap();
    let mut objects = HashMap::from([(address, object)]);
    let scratch = low_allocate(&allocations, 96);
    assert_ne!(scratch, 0);
    unsafe {
        assert_eq!(((address + 4 + 9 * 4) as *const u32).read(), 109);
        (scratch as *mut u8).write(42);
        assert_eq!(
            invoke(
                &mut objects,
                &allocations,
                4,
                &[address, 3, 0, scratch, 1, scratch + 8]
            ),
            0
        );
        assert_eq!(((scratch + 8) as *const u32).read(), 1);
        assert_eq!(
            invoke(
                &mut objects,
                &allocations,
                3,
                &[address, 2, 0, scratch + 1, 4, scratch + 8]
            ),
            0
        );
        assert_eq!(((scratch + 8) as *const u32).read(), 2);
        assert_eq!(((scratch + 1) as *const [u8; 2]).read(), [0, 42]);
        assert_eq!(
            invoke(&mut objects, &allocations, 9, &[address, scratch, 1]),
            0
        );
        assert_eq!(((scratch + 4) as *const u32).read(), 3);
        assert_eq!(((scratch + 8) as *const u64).read_unaligned(), 4);
        assert_eq!(get(&objects, address, scratch, false), 0);
        let memory = (scratch as *const u32).read();
        assert_eq!(invoke(&mut objects, &allocations, 2, &[address]), 0);
        assert!(!allocations.lock().unwrap().contains_key(&memory));
    }
}

#[test]
fn pe32_global_stream_clone_has_independent_cursor_and_shared_backing() {
    let allocations = Mutex::new(Allocations::default());
    let gate = |slot| slot as u32 + 100;
    let (stream, object) = allocate_object(&allocations, 0, true, true, gate).unwrap();
    let mut objects = HashMap::from([(stream, object)]);
    let scratch = low_allocate(&allocations, 96);
    unsafe {
        (scratch as *mut u8).write(42);
        assert_eq!(
            stream_call(
                &mut objects,
                &allocations,
                4,
                &[stream, scratch, 1, 0],
                gate
            ),
            0
        );
        assert_eq!(
            stream_call(&mut objects, &allocations, 13, &[stream, scratch + 4], gate),
            0
        );
        let clone = ((scratch + 4) as *const u32).read();
        assert_eq!(objects[&clone].position, 1);
        assert_eq!(
            stream_call(&mut objects, &allocations, 5, &[clone, 0, 0, 0, 0], gate),
            0
        );
        assert_eq!(objects[&stream].position, 1);
        assert_eq!(
            stream_call(
                &mut objects,
                &allocations,
                3,
                &[clone, scratch + 8, 2, scratch + 12],
                gate
            ),
            1
        );
        assert_eq!(((scratch + 8) as *const u8).read(), 42);
        assert_eq!(((scratch + 12) as *const u32).read(), 1);
        assert_eq!(get(&objects, clone, scratch + 16, true), 0);
        let memory = ((scratch + 16) as *const u32).read();
        assert_eq!(
            stream_call(&mut objects, &allocations, 2, &[stream], gate),
            0
        );
        assert!(allocations.lock().unwrap().contains_key(&memory));
        assert_eq!(
            stream_call(&mut objects, &allocations, 2, &[clone], gate),
            0
        );
        assert!(!allocations.lock().unwrap().contains_key(&memory));
    }
}

#[test]
fn pe32_stream_copy_to_runs_destination_write_through_guest_gate() {
    use super::{Gates, Import};

    let xml_args: Vec<_> = super::msxml::args().collect();
    let xml_offset = 3; // Context and APC imports precede the COM gates.
    let lock_bytes_offset = xml_offset + xml_args.len();
    let count = lock_bytes_offset + STREAM_ARGS.len() + ARGS.len();
    let total = count + super::shell_folder::ARGS.len() + super::shell_folder::ENUM_ARGS.len() + super::shell_data::ARGS.len() + super::error_info::ARGS.len();
    let runtime = Arc::new(Runtime {
        _image: Mutex::new(ExecutableMapping::allocate_x86(1, 0).unwrap()),
        _command_line: Mutex::new(ExecutableMapping::allocate_x86(1, 0).unwrap()),
        gates: Gates::new(total).unwrap(),
        tls: None,
        table: [
            Import { dll: "ntdll.dll".into(), name: "NtContinue".into() },
            Import { dll: "kernel32.dll".into(), name: "QueueUserAPC".into() },
            Import { dll: "kernel32.dll".into(), name: "SleepEx".into() },
        ].into_iter().chain((xml_offset..total).map(|slot| Import {
            dll: "IStream".into(),
            name: format!("slot {slot}"),
        })).collect(),
        base: 0,
        command_line: [0; 2],
        main_thread: super::k::GetCurrentThreadId(),
        dynamic_offset: 0,
        com_offset: xml_offset,
        cabinet_offset: 0,
        cabinets: Default::default(),
        dlls: Default::default(),
        xml_offset,

        xml_args,
        xml_objects: Default::default(),
        lock_bytes_offset,
        shell_folder_offset: count,
        shell_folders: Default::default(),
        shell_enumerators: Default::default(),
        shell_data: Default::default(),
        lock_bytes: Default::default(),
        shell_links: Default::default(),
        allocations: Default::default(),
        hstring_buffers: Default::default(),
        error_contexts: Default::default(),
        crt: Default::default(),
        suspended: Default::default(),
        folders: Default::default(),
        error: Default::default(),
        trace: false,
    });
    super::error_info::verify_pe32_reference_transfer(&runtime);
    let workspace = low_allocate(&runtime.allocations, 64);
    let items = workspace + 16;
    let out = workspace + 20;
    let path = r"C:\Docs\report.txt";
    let item = mead_winapi::shell32::filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>()).unwrap();
    let pidl = low_allocate(&runtime.allocations, item.len() * 2);
    unsafe {
        (workspace as *mut u128).write_unaligned(0x46000000000000c0000000000000010e);
        ptr::copy_nonoverlapping(item.as_ptr(), pidl as *mut u16, item.len());
        (items as *mut u32).write(pidl);
        assert_eq!(super::shell_data::selection(&runtime, 1, items, workspace, out), 0);
        let data = (out as *const u32).read();
        assert_ne!(data, 0);
        (out as *mut [u32; 2]).write([0, 0xfeed_beef]);
        assert_eq!(super::shell_folder::id_list_from_object(&runtime, data, out).unwrap(), 0);
        let [result, guard] = (out as *const [u32; 2]).read();
        assert_eq!(guard, 0xfeed_beef);
        assert_eq!(mead_winapi::shell32::item_path(result as *const u16).as_deref(), Some(path));
        super::shell_data::remove_drop_files_format(&runtime, data);
        assert_eq!(super::shell_folder::id_list_from_object(&runtime, data, out).unwrap(), 0);
        let result = (out as *const u32).read();
        assert_eq!(mead_winapi::shell32::item_path(result as *const u16).as_deref(), Some(path));
        let table = (data as *const u32).read();
        let release = ((table + 8) as *const u32).read();
        assert_eq!(runtime.call_guest(release, &[data]).unwrap(), 0);
    }

    let continue_gate = runtime.gates.import(0);
    assert_eq!(runtime.call_guest(continue_gate, &[0, 0]).unwrap(), 0xc000_0005);
    let context = low_allocate(&runtime.allocations, 1024);
    assert_ne!(context, 0);
    let mut state = super::Registers::default().exception_context(runtime.gates.exit(), context + 992);
    state[44] = 0xcafe_1234;
    unsafe { (context as *mut [u32; 179]).write_unaligned(state) };
    assert_eq!(runtime.call_guest(continue_gate, &[context, 0]).unwrap(), 0xcafe_1234);
    runtime.allocations.lock().unwrap().remove(&context);
    let mut callback = ExecutableMapping::allocate_x86(9, 0).unwrap();
    let instructions = [0x8b, 0x44, 0x24, 4, 0xff, 0, 0xc2, 4, 0]; // mov eax,[esp+4]; inc [eax]; ret 4
    unsafe { ptr::copy_nonoverlapping(instructions.as_ptr(), callback.as_mut_ptr(), instructions.len()) };
    let count = low_allocate(&runtime.allocations, 4);
    assert_ne!(count, 0);
    let queue = runtime.gates.import(1);
    let sleep = runtime.gates.import(2);
    let thread = mead_winapi::kernel32::CURRENT_THREAD as u32;
    for _ in 0..2 {
        assert_eq!(runtime.call_guest(queue, &[callback.base() as u32, thread, count]).unwrap(), 1);
    }
    assert_eq!(runtime.call_guest(sleep, &[0, 0]).unwrap(), 0);
    assert_eq!(unsafe { (count as *const u32).read() }, 0);
    assert_eq!(runtime.call_guest(sleep, &[0, 1]).unwrap(), 0xc0);
    assert_eq!(unsafe { (count as *const u32).read() }, 2);
    runtime.allocations.lock().unwrap().remove(&count);
    verify_vectored_exception_callback(&runtime);
    verify_etw_callback(&runtime);
    super::msxml::verify_document_nodes(&runtime);
    let gate = |slot| runtime.gates.import(lock_bytes_offset + ARGS.len() + slot);
    let scratch = low_allocate(&runtime.allocations, 8192);
    assert_ne!(scratch, 0);
    for output in [scratch, scratch + 4] {
        assert_eq!(unsafe { create(&runtime, &[0, 1, output], true) }, 0);
    }
    let source = unsafe { (scratch as *const u32).read() };
    let destination = unsafe { ((scratch + 4) as *const u32).read() };
    let call = |slot, args: &[u32]| runtime.call_guest(gate(slot), args).unwrap();
    let data = scratch + 64;
    let bytes = 5000;
    unsafe { (data as *mut u8).write_bytes(0x5a, bytes as usize) };
    assert_eq!(call(4, &[source, data, bytes, scratch + 8]), 0);
    assert_eq!(call(5, &[source, 0, 0, 0, 0]), 0);
    assert_eq!(
        call(
            7,
            &[
                source,
                destination,
                bytes + 3,
                0,
                scratch + 16,
                scratch + 24
            ]
        ),
        1
    );
    assert_eq!(
        unsafe { ((scratch + 16) as *const u64).read() },
        u64::from(bytes)
    );
    assert_eq!(
        unsafe { ((scratch + 24) as *const u64).read() },
        u64::from(bytes)
    );
    assert_eq!(call(5, &[destination, 0, 0, 0, 0]), 0);
    unsafe { (data as *mut u8).write_bytes(0, bytes as usize) };
    assert_eq!(call(3, &[destination, data, bytes, scratch + 8]), 0);
    assert!(
        unsafe { std::slice::from_raw_parts(data as *const u8, bytes as usize) }
            .iter()
            .all(|&byte| byte == 0x5a)
    );
    // A PE32 stdcall callback that reports one byte written and returns S_OK.
    let stub = [
        0x8bu8, 0x54, 0x24, 0x10, 0xc7, 0x02, 1, 0, 0, 0, 0x31, 0xc0, 0xc2, 0x10, 0,
    ];
    let mut callback = ExecutableMapping::allocate_x86(stub.len(), 0).unwrap();
    let fake_stream = scratch + 32;
    let fake_table = scratch + 36;
    unsafe {
        ptr::copy_nonoverlapping(stub.as_ptr(), callback.as_mut_ptr(), stub.len());
        (fake_stream as *mut u32).write(fake_table);
        ((fake_table + 16) as *mut u32).write(callback.base() as u32);
    }
    assert_eq!(call(5, &[source, 0, 0, 0, 0]), 0);
    assert_eq!(
        call(7, &[source, fake_stream, 4, 0, scratch + 16, scratch + 24]),
        WRITE_FAULT
    );
    assert_eq!(unsafe { ((scratch + 16) as *const u64).read() }, 4);
    assert_eq!(unsafe { ((scratch + 24) as *const u64).read() }, 1);
    unsafe {
        assert_eq!(
            shell_stream_helper(&runtime, "IStream_Size", &[source, scratch + 16]),
            (2, 0)
        );
        assert_eq!(((scratch + 16) as *const u64).read(), u64::from(bytes));
        assert_eq!(
            shell_stream_helper(&runtime, "IStream_Reset", &[source]),
            (1, 0)
        );
        assert_eq!(
            shell_stream_helper(&runtime, "IStream_Read", &[source, data, bytes + 3]),
            (3, 0x8000_4005)
        );
    }
    assert_eq!(call(6, &[destination, 0, 0]), 0);
    assert_eq!(call(5, &[destination, 0, 0, 0, 0]), 0);
    let item = mead_winapi::shell32::filesystem_item_units(&[67, 58, 92]).unwrap();
    unsafe {
        ptr::copy_nonoverlapping(item.as_ptr(), data as *mut u16, item.len());
        assert_eq!(pidl_stream(&runtime, true, destination, data), 0);
        assert_eq!(call(5, &[destination, 0, 0, 0, 0]), 0);
        assert_eq!(pidl_stream(&runtime, false, destination, scratch + 56), 0);
        let loaded = ((scratch + 56) as *const u32).read();
        assert_eq!(
            std::slice::from_raw_parts(loaded as *const u16, item.len()),
            item
        );
        runtime.allocations.lock().unwrap().remove(&loaded);
    }
    let path = env!("CARGO_MANIFEST_DIR");
    let item =
        mead_winapi::shell32::filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>())
            .unwrap();
    let iid = 0x46000000000000c000000000000214e6u128;
    unsafe {
        ptr::copy_nonoverlapping(item.as_ptr(), data as *mut u16, item.len());
        ((scratch + 6000) as *mut u128).write_unaligned(iid);
        assert_eq!(
            super::shell_folder::bind_parent(
                &runtime,
                0,
                &[data, scratch + 6000, scratch + 6016, scratch + 6020]
            ),
            0
        );
        let folder = ((scratch + 6016) as *const u32).read_unaligned();
        assert_eq!(((scratch + 6020) as *const u32).read_unaligned(), data);
        let attributes = scratch + 6024;
        (attributes as *mut u32).write(0x6000_0000);
        let method = runtime.gates.import(runtime.shell_folder_offset + 9);
        assert_eq!(
            runtime
                .call_guest(method, &[folder, 0, 0, attributes])
                .unwrap(),
            0
        );
        assert_eq!((attributes as *const u32).read(), 0x6000_0000);
        let call_method = |object: u32, slot: usize, arguments: &[u32]| {
            let table = (object as *const u32).read() as *const u32;
            let words: Vec<_> = std::iter::once(object).chain(arguments.iter().copied()).collect();
            runtime.call_guest(table.add(slot).read(), &words).unwrap()
        };
        let output = scratch + 6032;
        assert_eq!(call_method(folder, 4, &[0, 0x20, output]), 0);
        let enumerator = (output as *const u32).read();
        assert_eq!(call_method(enumerator, 3, &[1, output, 0]), 0);
        let child = (output as *const u32).read();
        let child_path = mead_winapi::shell32::item_path(child as *const u16).unwrap();
        assert!(std::path::Path::new(&child_path).is_dir());
        assert_eq!(call_method(enumerator, 5, &[]), 0);
        assert_eq!(call_method(enumerator, 6, &[output]), 0);
        let clone = (output as *const u32).read();
        assert_eq!(call_method(clone, 3, &[1, output, 0]), 0);
        let cloned_child = (output as *const u32).read();
        assert_eq!(mead_winapi::shell32::item_path(cloned_child as *const u16).as_deref(), Some(child_path.as_str()));
        assert_eq!(call_method(clone, 2, &[]), 0);
        assert_eq!(call_method(enumerator, 2, &[]), 0);
        for item in [child, cloned_child] {
            runtime.allocations.lock().unwrap().remove(&item);
        }
        let file = format!("{path}/Cargo.toml");
        let item = mead_winapi::shell32::filesystem_item_units(&file.encode_utf16().collect::<Vec<_>>()).unwrap();
        ptr::copy_nonoverlapping(item.as_ptr(), data as *mut u16, item.len());
        ((scratch + 6000) as *mut u128).write_unaligned(0x46000000000000c0000000000000010e);
        let selection = scratch + 6128;
        (selection as *mut u32).write(data);
        assert_eq!(call_method(folder, 10, &[0, 1, selection, scratch + 6000, 0, output]), 0);
        let object = (output as *const u32).read();
        let format = scratch + 6144;
        (format as *mut [u32; 5]).write([15, 0, 1, u32::MAX, 1]);
        let medium = scratch + 6176;
        assert_eq!(call_method(object, 3, &[format, medium]), 0);
        let [kind, handle, owner] = (medium as *const [u32; 3]).read();
        assert_eq!((kind, owner), (1, 0));
        {
            let allocations = runtime.allocations.lock().unwrap();
            let bytes = std::slice::from_raw_parts(handle as *const u8, allocations.get(&handle).unwrap().requested);
            let mut result = [0u16; 512];
            assert_ne!(mead_winapi::shell32::query_drop_file_w(bytes, 0, result.as_mut_ptr(), 512), 0);
            assert_eq!(mead_rt::wide_to_string(result.as_ptr()).as_deref(), Some(file.as_str()));
        }
        super::release_storage_medium(&runtime.allocations, medium, |_, _| unreachable!()).unwrap();
        assert_eq!(call_method(object, 8, &[1, output]), 0);
        let formats = (output as *const u32).read();
        assert_eq!(call_method(formats, 3, &[1, format, 0]), 0);
        assert_eq!((format as *const [u32; 5]).read(), [15, 0, 1, u32::MAX, 1]);
        assert_eq!(call_method(formats, 2, &[]), 0);
        assert_eq!(call_method(object, 2, &[]), 0);
        ((scratch + 6000) as *mut u128).write_unaligned(STREAM);
        assert_eq!(call_method(folder, 6, &[data, 0, scratch + 6000, output]), 0);
        let stream = (output as *const u32).read();
        assert_eq!(call_method(stream, 3, &[data, 1, output]), 0);
        assert_eq!((data as *const u8).read(), std::fs::read(file).unwrap()[0]);
        assert_eq!((output as *const u32).read(), 1);
        assert_eq!(call_method(stream, 2, &[]), 0);
        let directory = std::env::temp_dir().join(format!("mead-pe32-shell-rename-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("old.txt");
        let destination = directory.join("new.txt");
        let occupied = directory.join("taken.txt");
        std::fs::write(&source, b"payload").unwrap();
        std::fs::write(&occupied, b"existing file").unwrap();
        let item = mead_winapi::shell32::filesystem_item_units(
            &source.to_str().unwrap().encode_utf16().collect::<Vec<_>>(),
        ).unwrap();
        ptr::copy_nonoverlapping(item.as_ptr(), data as *mut u16, item.len());
        ((scratch + 6000) as *mut u128).write_unaligned(iid);
        assert_eq!(
            super::shell_folder::bind_parent(&runtime, 0, &[data, scratch + 6000, output, 0]),
            0
        );
        let rename_folder = (output as *const u32).read();
        let name = scratch + 6040;
        for (target, status) in [("taken.txt", 0x8007_00b7), ("new.txt", 0)] {
            let units: Vec<_> = target.encode_utf16().chain([0]).collect();
            ptr::copy_nonoverlapping(units.as_ptr(), name as *mut u16, units.len());
            assert_eq!(call_method(rename_folder, 12, &[0, data, name, 0, output]), status);
            let result = (output as *const u32).read();
            if status == 0 {
                assert_eq!(
                    mead_winapi::shell32::item_path(result as *const u16).as_deref(),
                    destination.to_str(),
                );
                runtime.allocations.lock().unwrap().remove(&result);
            } else {
                assert_eq!(result, 0);
                assert_eq!(std::fs::read(&source).unwrap(), b"payload");
            }
        }
        assert!(!source.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), b"payload");
        assert_eq!(std::fs::read(&occupied).unwrap(), b"existing file");
        assert_eq!(call_method(rename_folder, 2, &[]), 0);
        std::fs::remove_dir_all(directory).unwrap();
        let release = runtime.gates.import(runtime.shell_folder_offset + 2);
        assert_eq!(runtime.call_guest(release, &[folder]).unwrap(), 0);
    }
    assert_eq!(call(2, &[source]), 0);
    assert_eq!(call(2, &[destination]), 0);
}

#[cfg(test)]
fn verify_vectored_exception_callback(runtime: &Arc<Runtime>) {
    use mead_winapi::kernel32 as api;
    let instructions = [
        0x8b, 0x44, 0x24, 0x04,             // mov eax, [esp+4] ; EXCEPTION_POINTERS
        0x8b, 0x50, 0x04,                   // mov edx, [eax+4] ; CONTEXT
        0x8b, 0x00,                         // mov eax, [eax]   ; EXCEPTION_RECORD
        0x8b, 0x00,                         // mov eax, [eax]   ; ExceptionCode
        0x89, 0x82, 0xb0, 0x00, 0x00, 0x00, // mov [edx+0xb0], eax ; CONTEXT.Eax
        0x83, 0xc8, 0xff,                   // or eax, -1
        0xc2, 0x04, 0x00,                   // ret 4
    ];
    let mut code = ExecutableMapping::allocate_x86(instructions.len(), 0).unwrap();
    unsafe { ptr::copy_nonoverlapping(instructions.as_ptr(), code.as_mut_ptr(), instructions.len()) };
    let address = code.base() as usize;
    let first = api::AddVectoredExceptionHandler(0, address);
    let next = api::AddVectoredExceptionHandler(1, address);
    assert_ne!(first, 0);
    assert_ne!(first, next);
    let mut continue_instructions = instructions;
    continue_instructions[13] = 0xa8; // CONTEXT.Edx
    continue_instructions[17..20].copy_from_slice(&[0x31, 0xc0, 0x90]); // xor eax,eax; nop
    let mut continue_code = ExecutableMapping::allocate_x86(continue_instructions.len(), 0).unwrap();
    unsafe {
        ptr::copy_nonoverlapping(continue_instructions.as_ptr(), continue_code.as_mut_ptr(), continue_instructions.len());
    }
    let continuation = api::AddVectoredContinueHandler(0, continue_code.base() as usize);
    assert_ne!(continuation, 0);
    assert_eq!(api::RemoveVectoredContinueHandler(first), 0);
    let mut registers = super::Registers::default();
    registers.sp = 0x1000;
    let mut words = [0u32; 17];
    words[..5].copy_from_slice(&[0x2000, 0xe001_1234, 0, 0, 0]);
    assert!(runtime.dispatch_raised_exception(&mut registers, &words).unwrap());
    assert_eq!((registers.ax, registers.ip, registers.sp), (0xe001_1234, 0x2000, 0x1014));
    assert_eq!(registers.dx, 0xe001_1234);
    registers.dx = 0;
    words[2] = 1;
    assert!(!runtime.dispatch_raised_exception(&mut registers, &words).unwrap());
    assert_eq!(registers.dx, 0);
    assert_eq!(api::RemoveVectoredContinueHandler(continuation), 1);
    assert_eq!(api::RemoveVectoredExceptionHandler(first), 1);
    assert_eq!(api::RemoveVectoredExceptionHandler(first), 0);
    assert_eq!(api::RemoveVectoredExceptionHandler(next), 1);
}

#[cfg(test)]
fn verify_etw_callback(runtime: &Arc<Runtime>) {
    use mead_winapi::advapi32 as api;
    let mut code = ExecutableMapping::allocate_x86(13, 0).unwrap();
    let instructions = [
        0x8b, 0x44, 0x24, 0x24, // mov eax, [esp+36]  ; callback context
        0x8b, 0x4c, 0x24, 0x08, // mov ecx, [esp+8]   ; enable flag
        0x89, 0x08,             // mov [eax], ecx
        0xc2, 0x24, 0x00,       // ret 36
    ];
    unsafe { ptr::copy_nonoverlapping(instructions.as_ptr(), code.as_mut_ptr(), instructions.len()) };
    let scratch = low_allocate(&runtime.allocations, 32);
    assert_ne!(scratch, 0);
    let (context, output) = (scratch + 16, scratch + 24);
    assert_eq!(runtime.register_etw_provider(&[scratch, code.base() as u32, context, output]), 0);
    let notified = unsafe { (context as *const u32).read_unaligned() };
    let handle = unsafe { (output as *const u64).read_unaligned() };
    assert_eq!(notified, u32::from(api::local_etw_trace_enabled()));
    assert_eq!(api::EventUnregister(handle), 0);
    runtime.allocations.lock().unwrap().remove(&scratch);
}

#[test]
fn pe32_shell_memory_stream_copies_initial_bytes_and_hides_hglobal() {
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 16);
    assert_ne!(scratch, 0);
    unsafe {
        (scratch as *mut u8).write(42);
        let gate = |slot| slot as u32 + 100;
        let (address, object) = allocate_memory_stream(&allocations, scratch, 1, gate).unwrap();
        let backing_memory = match &*object.backing.lock().unwrap() {
            Backing::Memory(memory) => memory.memory,
            _ => unreachable!(),
        };
        let mut objects = HashMap::from([(address, object)]);
        (scratch as *mut u8).write(0);
        assert_eq!(
            stream_call(
                &mut objects,
                &allocations,
                3,
                &[address, scratch, 1, 0],
                gate
            ),
            0
        );
        assert_eq!((scratch as *const u8).read(), 42);
        assert_eq!(get(&objects, address, scratch + 4, true), INVALID);
        assert_eq!(((scratch + 4) as *const u32).read(), 0);
        assert_eq!(
            stream_call(&mut objects, &allocations, 2, &[address], gate),
            0
        );
        assert!(!allocations.lock().unwrap().contains_key(&backing_memory));
    }
}

#[test]
fn pe32_shell_file_stream_writes_and_reports_stat_name() {
    let path = std::env::temp_dir().join(format!("mead-x86-shell-stream-{}", std::process::id()));
    let path_text = path.to_string_lossy().into_owned();
    let gate = |slot| slot as u32 + 100;
    let (address, object) =
        allocate_file_stream(path_text.clone(), 0x1002, 0, false, 0, gate).unwrap();
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 96);
    assert_ne!(scratch, 0);
    let mut objects = HashMap::from([(address, object)]);
    unsafe {
        ptr::copy_nonoverlapping(b"abc".as_ptr(), scratch as *mut u8, 3);
        assert_eq!(
            stream_call(
                &mut objects,
                &allocations,
                4,
                &[address, scratch, 3, 0],
                gate
            ),
            0
        );
        assert_eq!(
            stream_call(&mut objects, &allocations, 8, &[address, 0], gate),
            0
        );
        assert_eq!(
            stream_call(&mut objects, &allocations, 12, &[address, scratch, 0], gate),
            0
        );
        let name = (scratch as *const u32).read() as *const u16;
        assert_eq!(mead_rt::wide_to_string(name).unwrap(), path_text);
        assert_eq!(((scratch + 8) as *const u64).read(), 3);
        assert_eq!(
            stream_call(&mut objects, &allocations, 2, &[address], gate),
            0
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"abc");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pe32_registry_stream_uses_shared_persistence() {
    const CHILD: &str = "MEAD_TEST_X86_REGISTRY_STREAM_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir =
            std::env::temp_dir().join(format!("mead-x86-registry-stream-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "run_x86::lock_bytes::pe32_registry_stream_uses_shared_persistence",
            ])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &dir)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::remove_dir_all(dir).unwrap();
        return;
    }
    let key: Vec<_> = "Software\\MeadX86Stream"
        .encode_utf16()
        .chain([0])
        .collect();
    let value: Vec<_> = "Data".encode_utf16().chain([0]).collect();
    let open = |mode| unsafe {
        mead_winapi::ole::open_registry_stream_memory(
            0x8000_0001,
            key.as_ptr(),
            value.as_ptr(),
            mode,
        )
    };
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 16);
    assert_ne!(scratch, 0);
    let gate = |slot| slot as u32 + 100;
    let (address, mapping) = vtable(true, gate).unwrap();
    let object = Object {
        _mapping: mapping,
        refs: 1,
        backing: Arc::new(Mutex::new(Backing::Registry {
            memory: open(2).unwrap(),
            mode: 2,
        })),
        stream: true,
        position: 0,
    };
    let mut objects = HashMap::from([(address, object)]);
    unsafe {
        (scratch as *mut [u8; 2]).write(*b"ab");
        assert_eq!(
            stream_call(
                &mut objects,
                &allocations,
                4,
                &[address, scratch, 1, 0],
                gate
            ),
            0
        );
        assert_eq!(
            stream_call(&mut objects, &allocations, 8, &[address, 0], gate),
            0
        );
        assert_eq!(open(0).unwrap().size(), 1);
        assert_eq!(
            stream_call(
                &mut objects,
                &allocations,
                4,
                &[address, scratch + 1, 1, 0],
                gate
            ),
            0
        );
        assert_eq!(
            stream_call(&mut objects, &allocations, 2, &[address], gate),
            0
        );
    }
    let mut result = [0; 2];
    assert_eq!(open(0).unwrap().read_at(&mut result, 0), 2);
    assert_eq!(&result, b"ab");
}

pub(super) unsafe fn shell_stream_helper(
    runtime: &Arc<Runtime>,
    name: &str,
    args: &[u32],
) -> (u32, u32) {
    let (count, slot) = match name {
        "IStream_Read" => (3, 3),
        "IStream_Write" => (3, 4),
        "IStream_Reset" => (1, 5),
        "IStream_Size" => (2, 12),
        _ => unreachable!(),
    };
    let status = (|| {
        let stream = args[0];
        if stream == 0 {
            return INVALID;
        }
        let table = unsafe { (stream as *const u32).read_unaligned() };
        if table == 0 {
            return INVALID;
        }
        let method = unsafe { ((table + slot * 4) as *const u32).read_unaligned() };
        if method == 0 {
            return INVALID;
        }
        let call = |args: &[u32]| runtime.call_guest(method, args).unwrap_or(0x8000_4005);
        if slot == 5 {
            return call(&[stream, 0, 0, 0, 0]);
        }
        let Ok(scratch) = ExecutableMapping::allocate_x86(72, 0) else {
            return OUT_OF_MEMORY;
        };
        let address = scratch.base() as u32;
        if slot == 12 {
            let status = call(&[stream, address, 1]);
            if status as i32 >= 0 && args[1] != 0 {
                let size = unsafe { ((address + 8) as *const u64).read_unaligned() };
                unsafe { (args[1] as *mut u64).write_unaligned(size) };
            }
            return status;
        }
        let status = call(&[stream, args[1], args[2], address]);
        let transferred = unsafe { (address as *const u32).read_unaligned() };
        if status as i32 >= 0 && transferred != args[2] {
            0x8000_4005
        } else {
            status
        }
    })();
    (count, status)
}

pub(super) unsafe fn pidl_stream(
    runtime: &Arc<Runtime>,
    save: bool,
    stream: u32,
    pidl: u32,
) -> u32 {
    const FAIL: u32 = 0x8000_4005;
    if !save {
        if pidl == 0 {
            return INVALID;
        }
        unsafe { (pidl as *mut u32).write_unaligned(0) };
    }
    let Ok(scratch) = ExecutableMapping::allocate_x86(2, 0) else {
        return OUT_OF_MEMORY;
    };
    let prefix = scratch.base() as u32;
    let call =
        |op, buffer, size| unsafe { shell_stream_helper(runtime, op, &[stream, buffer, size]).1 };
    if save {
        let Some(size) =
            (unsafe { mead_winapi::shell32::serialized_pidl_size(pidl as *const u16) })
        else {
            return INVALID;
        };
        unsafe { (prefix as *mut u16).write_unaligned(size) };
        let status = call("IStream_Write", prefix, 2);
        return if (status as i32) < 0 || size == 0 {
            status
        } else {
            call("IStream_Write", pidl, u32::from(size))
        };
    }
    let status = call("IStream_Read", prefix, 2);
    let size = unsafe { (prefix as *const u16).read_unaligned() };
    if (status as i32) < 0 || size == 0 {
        return status;
    }
    let address = low_allocate(&runtime.allocations, usize::from(size));
    if address == 0 {
        return OUT_OF_MEMORY;
    }
    let status = call("IStream_Read", address, u32::from(size));
    if (status as i32) < 0
        || !mead_winapi::shell32::valid_serialized_pidl(unsafe {
            std::slice::from_raw_parts(address as *const u8, usize::from(size))
        })
    {
        runtime.allocations.lock().unwrap().remove(&address);
        return if (status as i32) < 0 { status } else { FAIL };
    }
    unsafe { (pidl as *mut u32).write_unaligned(address) };
    status
}
