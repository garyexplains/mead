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

pub(super) unsafe fn create_stream_wrapper(runtime: &Runtime, args: &[u32]) -> u32 {
    let [data, length, reserved, output] = args[..4].try_into().unwrap();
    if output == 0 {
        return INVALID;
    }
    unsafe { (output as *mut u32).write_unaligned(0) };
    if reserved != 0 || (data == 0 && length != 0) {
        return INVALID;
    }
    let result = allocate_object(&runtime.allocations, data, true, true, |slot| {
        runtime.gates.import(runtime.lock_bytes_offset + ARGS.len() + slot)
    });
    let (address, object) = match result {
        Ok(object) => object,
        Err(status) => return status,
    };
    if let Backing::Memory(memory) = &mut *object.backing.lock().unwrap() {
        if length as usize > memory.length {
            // Releasing the unpublished object leaves the caller's allocation intact.
            return INVALID;
        }
        memory.length = length as usize;
        memory.expose_handle = false;
    }
    runtime.lock_bytes.lock().unwrap().insert(address, object);
    unsafe { (output as *mut u32).write_unaligned(address) };
    0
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

#[cfg(test)]
fn verify_x86_teb_error_slots(runtime: &Arc<Runtime>) {
    let mut mapping = ExecutableMapping::allocate_x86(4096, 0).unwrap();
    let base = mapping.base() as u32;
    let output = base + 128;
    let mut code = vec![0x68, 0x4b, 0x01, 0x00, 0xc0, 0xb8]; // push STATUS_PIPE_BROKEN; mov eax, setter
    code.extend_from_slice(&runtime.gates.import(24).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]); // call eax
    for (offset, destination) in [(0x34u32, output), (0xbf4, output + 4)] {
        code.extend_from_slice(&[0x64, 0xa1]); // mov eax, fs:[offset]
        code.extend_from_slice(&offset.to_le_bytes());
        code.push(0xa3); // mov [destination], eax
        code.extend_from_slice(&destination.to_le_bytes());
    }
    code.extend_from_slice(&[0x64, 0xc7, 0x05, 0x34, 0, 0, 0, 42, 0, 0, 0]); // mov fs:[34h], 42
    code.push(0xb8); // mov eax, getter
    code.extend_from_slice(&runtime.gates.import(25).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0, 0xc3]); // call eax; ret
    let stack = ExecutableMapping::allocate_x86(128 * 1024, 0).unwrap();
    let start = stack.base() as u32;
    let end = start + stack.size() as u32;
    let mut registers = super::Registers::default();
    registers.ip = base;
    registers.sp = end - 128;
    unsafe {
        ptr::copy_nonoverlapping(code.as_ptr(), mapping.as_mut_ptr(), code.len());
        (registers.sp as *mut u32).write(runtime.gates.exit());
    }
    assert_eq!(runtime.run_thread(&mut registers, start, end, 0, 0).unwrap(), 42);
    assert_eq!(unsafe { (output as *const [u32; 2]).read() }, [109, 0xc000_014b]);
}

#[cfg(test)]
fn verify_stream_dll_imports(runtime: &Arc<Runtime>, offset: usize) {
    let scratch = low_allocate(&runtime.allocations, 64);
    assert_ne!(scratch, 0);
    let word = scratch as *mut u32;
    let call = |index, args: &[u32]| {
        runtime.call_guest(runtime.gates.import(offset + index), args).unwrap()
    };
    unsafe {
        word.add(1).write(0xfeed_beef);
        assert_eq!(call(0, &[0, 1, scratch]), 0);
        let stream = word.read();
        assert_ne!(stream, 0);
        assert_eq!(call(1, &[stream, scratch + 8]), 0);
        let memory = word.add(2).read();
        assert_ne!(memory, 0);
        assert_eq!(word.add(1).read(), 0xfeed_beef);
        let table = (stream as *const u32).read_unaligned() as *const u32;
        assert_eq!(runtime.call_guest(table.add(2).read(), &[stream]).unwrap(), 0);
        assert!(!runtime.allocations.lock().unwrap().contains_key(&memory));

        // Each file export must use the output slot for its own signature.
        for (index, args, expected) in [
            (2, &[0, 0, scratch][..], 0x8007_0003),
            (3, &[0, 0, scratch][..], INVALID),
            (4, &[0, 0, 0, 0, 0, scratch][..], INVALID),
        ] {
            word.write(0xdead_beef);
            assert_eq!(call(index, args), expected);
            assert_eq!(word.read(), 0);
            assert_eq!(word.add(1).read(), 0xfeed_beef);
        }
    }
    runtime.allocations.lock().unwrap().remove(&scratch);
}

#[test]
fn pe32_stream_copy_to_runs_destination_write_through_guest_gate() {
    use super::{Gates, Import};

    const CHILD: &str = "MEAD_TEST_PE32_STREAM_GATES_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("mead-test-stream-gates-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "run_x86::lock_bytes::pe32_stream_copy_to_runs_destination_write_through_guest_gate"])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &dir)
            .status().unwrap();
        if dir.exists() {
            std::fs::remove_dir_all(dir).unwrap();
        }
        assert!(status.success());
        return;
    }
    mead_winapi::advapi32::installer_registry_write_strings(vec![(
        r"HKCU\Software\Classes\CLSID\{EB774941-004D-42FC-ABC1-95A06BD9973C}\TreatAs".into(),
        String::new(),
        "{9A02E012-6303-4E1E-B9A1-630F802592C5}".into(),
    )]).unwrap();

    let xml_args: Vec<_> = super::msxml::args().collect();
    let stream_imports = [
        ("combase.dll", "CreateStreamOnHGlobal"),
        ("combase.dll", "GetHGlobalFromStream"),
        ("shcore.dll", "SHCreateStreamOnFileA"),
        ("shcore.dll", "SHCreateStreamOnFileW"),
        ("shcore.dll", "SHCreateStreamOnFileEx"),
        ("ole32.dll", "CoGetMalloc"),
        ("combase.dll", "CoGetMalloc"),
        ("shell32.dll", "SHGetMalloc"),
    ];
    let stream_import_offset = 26;
    let lookup_offset = stream_import_offset + stream_imports.len();
    let lookup_imports = ["GetModuleHandleA", "GetProcAddress"];
    let dynamic_offset = lookup_offset + lookup_imports.len();
    let com_offset = dynamic_offset + super::DYNAMIC.len();
    let xml_offset = com_offset + super::shell_link::METHODS.len();
    let lock_bytes_offset = xml_offset + xml_args.len();
    let count = lock_bytes_offset + STREAM_ARGS.len() + ARGS.len();
    let total = count + super::shell_folder::ARGS.len() + super::shell_folder::ENUM_ARGS.len() + super::shell_data::ARGS.len() + super::shell_folder::INFO_ARGS.len() + super::shell_item::ARGS.len() + super::shell_item::STORE_ARGS.len() + super::shell_item::LIST_ARGS.len() + super::shell_item::DESCRIPTION_ARGS.len() + super::shell_item::ENUM_TYPE_ARGS.len() + super::shell_item::SYSTEM_ARGS.len() + super::shell_item::FACTORY_ARGS.len() + super::shell_item::CAPABILITY_ARGS.len() + super::shell_item::NAMED_ARGS.len() + super::shell_item::BAG_ARGS.len() + super::shell_item::ENUM_ARGS.len() + super::shell_item::ARRAY_ARGS.len() + super::error_info::ARGS.len() + super::threading_info::ARGS.len() + super::site::THREAD_REF_ARGS.len() + super::task_allocator::ARGS.len();
    let runtime = Arc::new(Runtime {
        _image: Mutex::new(ExecutableMapping::allocate_x86(1, 0).unwrap()),
        _command_line: Mutex::new(ExecutableMapping::allocate_x86(1, 0).unwrap()),
        gates: Gates::new(total).unwrap(),
        tls: None,
        table: [
            Import { dll: "ntdll.dll".into(), name: "NtContinue".into() },
            Import { dll: "kernel32.dll".into(), name: "QueueUserAPC".into() },
            Import { dll: "kernel32.dll".into(), name: "SleepEx".into() },
            Import { dll: "propsys.dll".into(), name: "PSGetPropertyDescription".into() },
            Import { dll: "propsys.dll".into(), name: "PSGetPropertyDescriptionByName".into() },
            Import { dll: "propsys.dll".into(), name: "PSGetPropertyDescriptionListFromString".into() },
            Import { dll: "propsys.dll".into(), name: "PSEnumeratePropertyDescriptions".into() },
            Import { dll: "propsys.dll".into(), name: "PSGetPropertySystem".into() },
            Import { dll: "propsys.dll".into(), name: "DllGetClassObject".into() },
            Import { dll: "propsys.dll".into(), name: "DllCanUnloadNow".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateItemInKnownFolder".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateItemFromRelativeName".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateShellItemArrayFromIDLists".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateShellItemArrayFromShellItem".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateShellItemArrayFromDataObject".into() },
            Import { dll: "shell32.dll".into(), name: "SHGetItemFromObject".into() },
            Import { dll: "shell32.dll".into(), name: "SHGetItemFromDataObject".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateItemWithParent".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateShellItem".into() },
            Import { dll: "shell32.dll".into(), name: "SHCreateShellItemArray".into() },
            Import { dll: "propsys.dll".into(), name: "PSCreateMemoryPropertyStore".into() },
            Import { dll: "ole32.dll".into(), name: "CoCreateInstance".into() },
            Import { dll: "ole32.dll".into(), name: "CoGetClassObject".into() },
            Import { dll: "ntdll.dll".into(), name: "RtlPcToFileHeader".into() },
            Import { dll: "ntdll.dll".into(), name: "RtlSetLastWin32ErrorAndNtStatusFromNtStatus".into() },
            Import { dll: "ntdll.dll".into(), name: "RtlGetLastWin32Error".into() },
        ].into_iter().chain(stream_imports.map(|(dll, name)| {
            assert!(super::DYNAMIC.contains(&(dll, name)));
            Import { dll: dll.into(), name: name.into() }
        })).chain(lookup_imports.map(|name| Import {
            dll: "kernel32.dll".into(), name: name.into(),
        })).chain(super::DYNAMIC.iter().map(|&(dll, name)| Import {
            dll: dll.into(), name: name.into(),
        })).chain((com_offset..total).map(|slot| Import {
            dll: "IStream".into(),
            name: format!("slot {slot}"),
        })).collect(),
        base: 0,
        command_line: [0; 2],
        main_thread: super::k::GetCurrentThreadId(),
        dynamic_offset,
        com_offset,
        cabinet_offset: 0,
        cabinets: Default::default(),
        dlls: Default::default(),
        xml_offset,

        xml_args,
        xml_objects: Default::default(),
        xml_server_locks: Default::default(),
        lock_bytes_offset,
        shell_folder_offset: count,
        shell_folders: Default::default(),
        shell_enumerators: Default::default(),
        shell_data: Default::default(),
        shell_folder_info: Default::default(),
        shell_items: Default::default(),
        shell_item_enums: Default::default(),
        shell_item_arrays: Default::default(),
        shell_stores: Default::default(),
        lock_bytes: Default::default(),
        shell_links: Default::default(),
        builtin_class_factories: Default::default(),
        allocations: Default::default(),
        hstring_buffers: Default::default(),
        error_contexts: Default::default(),
        threading_contexts: Default::default(),
        crt: Default::default(),
        suspended: Default::default(),
        folders: Default::default(),
        error: Default::default(),
        trace: false,
    });
    verify_stream_dll_imports(&runtime, stream_import_offset);
    unsafe {
        let mut callbacks = ExecutableMapping::allocate_x86(32, 0).unwrap();
        let address = callbacks.base() as u32;
        // Each stdcall method returns its receiver XOR the final argument.
        let get_ids = [0x8bu8, 0x44, 0x24, 4, 0x33, 0x44, 0x24, 16, 0xc2, 16, 0];
        let invoke = [0x8bu8, 0x44, 0x24, 4, 0x33, 0x44, 0x24, 32, 0xc2, 32, 0];
        ptr::copy_nonoverlapping(get_ids.as_ptr(), callbacks.as_mut_ptr(), get_ids.len());
        ptr::copy_nonoverlapping(invoke.as_ptr(), callbacks.as_mut_ptr().add(16), invoke.len());
        let info = low_allocate(&runtime.allocations, 56);
        assert_ne!(info, 0);
        (info as *mut u32).write(info + 4);
        ((info + 44) as *mut u32).write(address);
        ((info + 48) as *mut u32).write(address + 16);
        let lookup = runtime.gates.import(lookup_offset + 1);
        let module = super::module_token("oleaut32.dll");
        let get_ids = runtime.call_guest(lookup, &[module, 29]).unwrap();
        let invoke = runtime.call_guest(lookup, &[module, 30]).unwrap();
        assert_ne!(get_ids, 0);
        assert_ne!(invoke, 0);
        assert_eq!(runtime.call_guest(get_ids, &[info, 0, 0, 42]).unwrap(), info ^ 42);
        assert_eq!(runtime.call_guest(invoke, &[77, info, 9, 2, 0, 0, 0, 43]).unwrap(), info ^ 43);
        let convert = runtime.call_guest(lookup, &[module, 12]).unwrap();
        let convert_ex = runtime.call_guest(lookup, &[module, 147]).unwrap();
        assert_ne!(convert, 0);
        assert_ne!(convert_ex, 0);
        let variant = info + 16;
        let scalar = info + 32;
        let fields = variant as *mut [u32; 4];
        (scalar as *mut f64).write_unaligned(3.5);
        fields.write([0x4005, 0, scalar, 0]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 3]).unwrap(), 0);
        assert_eq!(fields.read(), [3, 0, 4, 0]);
        assert_eq!(runtime.call_guest(convert_ex, &[variant, variant, 0x409, 0, 11]).unwrap(), 0);
        assert_eq!(fields.read(), [11, 0, 0xffff, 0]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 9]).unwrap(), 0x8002_0005);
        assert_eq!(fields.read(), [11, 0, 0xffff, 0]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 21]).unwrap(), 0);
        assert_eq!(fields.read(), [21, 0, u32::MAX, u32::MAX]);
        fields.write([21, 0, 1, 0x0020_0000]); // 2^53 + 1
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 20]).unwrap(), 0);
        assert_eq!(fields.read(), [20, 0, 1, 0x0020_0000]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 2]).unwrap(), 0x8002_000a);
        assert_eq!(fields.read(), [20, 0, 1, 0x0020_0000]);
        fields.write([3, 0, 3, 0]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 4]).unwrap(), 0);
        assert_eq!(fields.read(), [4, 0, 3.0f32.to_bits(), 0]);
        for (text, target, expected) in [("9007199254740993", 20, [20, 0, 1, 0x0020_0000]),
            ("#TRUE#", 11, [11, 0, 0xffff, 0]), ("-2.5", 3, [3, 0, (-2i32) as u32, 0])]
        {
            let units: Vec<_> = text.encode_utf16().collect();
            let string = super::allocate_bstr(&runtime.allocations, 0, units.len() as u32);
            assert_ne!(string, 0);
            ptr::copy_nonoverlapping(units.as_ptr(), string as *mut u16, units.len());
            fields.write([8, 0, string, 0]);
            assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, target]).unwrap(), 0);
            assert_eq!(fields.read(), expected);
            assert!(!runtime.allocations.lock().unwrap().contains_key(&(string - 4)));
        }
        for (input, flags, expected) in [
            ([21, 0, u32::MAX, u32::MAX], 0, "18446744073709551615"),
            ([11, 0, 0xffff, 0], 0, "-1"),
            ([11, 0, 0xffff, 0], 2, "True"),
            ([11, 0, 0, 0], 2, "False"),
        ] {
            fields.write(input);
            assert_eq!(runtime.call_guest(convert, &[variant, variant, flags, 8]).unwrap(), 0);
            let [kind, _, string, high] = fields.read();
            assert_eq!((kind, high), (8, 0));
            assert_eq!(mead_rt::wide_to_string(string as *const u16).as_deref(), Some(expected));
            super::free_bstr(&runtime.allocations, string);
        }
        fields.write([3, 0, 42, 0]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 6]).unwrap(), 0);
        assert_eq!(fields.read(), [6, 0, 420_000, 0]);
        fields.write([6, 0, 25_000, 0]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 3]).unwrap(), 0);
        assert_eq!(fields.read(), [3, 0, 2, 0]);
        fields.write([6, 0, 0, 0x8000_0000]);
        assert_eq!(runtime.call_guest(convert, &[variant, variant, 0, 8]).unwrap(), 0);
        let string = fields.read()[2];
        assert_eq!(mead_rt::wide_to_string(string as *const u16).as_deref(), Some("-922337203685477.5808"));
        super::free_bstr(&runtime.allocations, string);
        let param = runtime.call_guest(lookup, &[module, 28]).unwrap();
        assert_ne!(param, 0);
        let scratch = low_allocate(&runtime.allocations, 80);
        assert_ne!(scratch, 0);
        let values = scratch + 16;
        let named = scratch + 48;
        let result = scratch + 52;
        let argument_error = scratch + 68;
        (scratch as *mut [u32; 4]).write([values, named, 2, 1]);
        (values as *mut [u32; 8]).write([3, 0, 17, 0, 3, 0, 29, 0]);
        (named as *mut i32).write(-3); // DISPID_PROPERTYPUT
        assert_eq!(runtime.call_guest(param, &[scratch, 0, 3, result, 0]).unwrap(), 0);
        assert_eq!(((result + 8) as *const u32).read(), 29);
        assert_eq!(runtime.call_guest(param, &[scratch, (-3i32) as u32, 3, result, 0]).unwrap(), 0);
        assert_eq!(((result + 8) as *const u32).read(), 17);
        assert_eq!(runtime.call_guest(param, &[scratch, 0, 9, result, argument_error]).unwrap(), 0x8002_0005);
        assert_eq!((argument_error as *const u32).read(), 1);
        assert_eq!(((result + 8) as *const u32).read(), 17);
        assert_eq!(runtime.call_guest(param, &[scratch, 99, 3, result, 0]).unwrap(), 0x8002_0004);
        runtime.allocations.lock().unwrap().remove(&scratch);
        let array_create = runtime.call_guest(lookup, &[module, 42]).unwrap();
        let vector_create = runtime.call_guest(lookup, &[module, 43]).unwrap();
        assert_ne!(array_create, 0);
        assert_ne!(vector_create, 0);
        (info as *mut [u32; 4]).write([2, 0, 3, 1]);
        let array = runtime.call_guest(array_create, &[19, 2, info, 0]).unwrap();
        let vector = runtime.call_guest(vector_create, &[8, 0, 3, 0]).unwrap();
        assert_ne!(array, 0);
        assert_ne!(vector, 0);
        let dimensions = runtime.call_guest(lookup, &[module, 17]).unwrap();
        let destroy = runtime.call_guest(lookup, &[module, 16]).unwrap();
        assert_ne!(dimensions, 0);
        assert_ne!(destroy, 0);
        assert_eq!(runtime.call_guest(dimensions, &[array]).unwrap(), 2);
        assert_eq!(runtime.call_guest(dimensions, &[vector]).unwrap(), 1);
        assert_eq!(runtime.call_guest(destroy, &[array]).unwrap(), 0);
        assert_eq!(runtime.call_guest(destroy, &[vector]).unwrap(), 0);
        assert_eq!(runtime.call_guest(lookup, &[module, 0xffff]).unwrap(), 0);
        let descriptor = runtime.call_guest(lookup, &[module, 41]).unwrap();
        let alloc_data = runtime.call_guest(lookup, &[module, 37]).unwrap();
        let destroy_data = runtime.call_guest(lookup, &[module, 39]).unwrap();
        let destroy_desc = runtime.call_guest(lookup, &[module, 38]).unwrap();
        assert_eq!(runtime.call_guest(descriptor, &[3, 1, info]).unwrap(), 0);
        let array = (info as *const u32).read();
        assert_ne!(array, 0);
        let data = (array + 12) as *mut u32;
        ((array + 16) as *mut [u32; 2]).write([2, (-3i32) as u32]);
        assert_eq!(data.read(), 0);
        assert_eq!(runtime.call_guest(alloc_data, &[array]).unwrap(), 0);
        let storage = data.read();
        assert_ne!(storage, 0);
        (storage as *mut u32).write(42);
        assert_eq!(runtime.call_guest(destroy_data, &[array]).unwrap(), 0);
        assert_eq!(data.read(), 0);
        assert_eq!(runtime.call_guest(alloc_data, &[array]).unwrap(), 0);
        assert_eq!((data.read() as *const u32).read(), 0);
        assert_eq!(((array + 20) as *const i32).read(), -3);
        assert_eq!(runtime.call_guest(destroy_desc, &[array]).unwrap(), 0);
        let shcore = super::module_token("shcore.dll");
        let shlwapi = super::module_token("shlwapi.dll");
        let network_path = runtime.call_guest(lookup, &[shcore, 170]).unwrap();
        assert_ne!(network_path, 0);
        let unc: Vec<_> = r"\\server\share".encode_utf16().chain([0]).collect();
        ptr::copy_nonoverlapping(unc.as_ptr(), info as *mut u16, unc.len());
        assert_eq!(runtime.call_guest(network_path, &[info]).unwrap(), 1);
        for ordinal in [1, 2] {
            let parse_url = runtime.call_guest(lookup, &[shlwapi, ordinal]).unwrap();
            assert_ne!(parse_url, 0);
            assert_eq!(runtime.call_guest(parse_url, &[0, 0]).unwrap(), 0x8007_0057);
        }
        let controls = super::module_token("comctl32.dll");
        let init = runtime.call_guest(lookup, &[controls, 17]).unwrap();
        assert_ne!(init, 0);
        runtime.call_guest(init, &[]).unwrap();
        let resolve = |name: &[u8]| {
            ptr::copy_nonoverlapping(name.as_ptr(), info as *mut u8, name.len());
            let address = runtime.call_guest(lookup, &[controls, info]).unwrap();
            assert_ne!(address, 0);
            address
        };
        assert_eq!(init, resolve(b"InitCommonControls\0"));
        let create_image_list = resolve(b"ImageList_Create\0");
        let destroy_image_list = resolve(b"ImageList_Destroy\0");
        let list = runtime.call_guest(create_image_list, &[16, 16, 0, 1, 1]).unwrap();
        assert_ne!(list, 0);
        let get_color = resolve(b"ImageList_GetBkColor\0");
        let set_color = resolve(b"ImageList_SetBkColor\0");
        let get_count = resolve(b"ImageList_GetImageCount\0");
        let replace_icon = resolve(b"ImageList_ReplaceIcon\0");
        assert_eq!(runtime.call_guest(get_color, &[list]).unwrap(), u32::MAX);
        assert_eq!(runtime.call_guest(set_color, &[list, 0x123456]).unwrap(), u32::MAX);
        assert_eq!(runtime.call_guest(get_color, &[list]).unwrap(), 0x123456);
        assert_eq!(runtime.call_guest(get_count, &[list]).unwrap(), 0);
        let set_count = resolve(b"ImageList_SetImageCount\0");
        assert_eq!(runtime.call_guest(set_count, &[list, 3]).unwrap(), 1);
        assert_eq!(runtime.call_guest(get_count, &[list]).unwrap(), 3);
        let set_overlay = resolve(b"ImageList_SetOverlayImage\0");
        assert_eq!(runtime.call_guest(set_overlay, &[list, 2, 15]).unwrap(), 1);
        assert_eq!(runtime.call_guest(set_overlay, &[list, 2, 16]).unwrap(), 0);
        let get_rect = resolve(b"ImageList_GetImageRect\0");
        assert_eq!(runtime.call_guest(get_rect, &[list, 2, info]).unwrap(), 1);
        assert_eq!((info as *const [i32; 4]).read_unaligned(), [32, 0, 48, 16]);
        assert_eq!(runtime.call_guest(get_rect, &[list, 3, info]).unwrap(), 0);
        assert_eq!((info as *const [i32; 4]).read_unaligned(), [32, 0, 48, 16]);
        let get_image_info = resolve(b"ImageList_GetImageInfo\0");
        assert_eq!(runtime.call_guest(get_image_info, &[list, 2, info]).unwrap(), 1);
        let fields = (info as *const [u32; 8]).read_unaligned();
        let atlas = fields[0] as usize;
        assert_ne!(atlas, 0);
        assert_eq!(fields[1..], [0, 0, 0, 32, 0, 48, 16]);
        let gdi = super::module_token("gdi32.dll");
        for name in [b"GetObjectA\0", b"GetObjectW\0"] {
            ptr::copy_nonoverlapping(name.as_ptr(), info as *mut u8, name.len());
            let get_object = runtime.call_guest(lookup, &[gdi, info]).unwrap();
            assert_ne!(get_object, 0);
            assert_eq!(runtime.call_guest(get_object, &[atlas as u32, 24, info]).unwrap(), 24);
            assert_eq!((info as *const [u32; 6]).read_unaligned(), [0, 64, 16, 256, 0x200001, 0]);
        }
        assert_eq!(mead_winapi::user32::DeleteObject(atlas), 0);
        let merge = resolve(b"ImageList_Merge\0");
        let merged = runtime.call_guest(merge, &[list, 0, list, 2, u32::MAX, 1]).unwrap();
        assert_ne!(merged, 0);
        assert_eq!(runtime.call_guest(get_count, &[merged]).unwrap(), 1);
        assert_eq!(runtime.call_guest(destroy_image_list, &[merged]).unwrap(), 1);
        let copy = resolve(b"ImageList_Copy\0");
        assert_eq!(runtime.call_guest(copy, &[list, 2, list, 0, 0]).unwrap(), 1);
        assert_eq!(runtime.call_guest(copy, &[list, 3, list, 0, 1]).unwrap(), 0);
        assert_eq!(runtime.call_guest(set_count, &[list, 1]).unwrap(), 1);
        assert_eq!(runtime.call_guest(get_count, &[list]).unwrap(), 1);
        assert_eq!(runtime.call_guest(replace_icon, &[list, u32::MAX, 0]).unwrap(), u32::MAX);
        let add = resolve(b"ImageList_Add\0");
        let replace = resolve(b"ImageList_Replace\0");
        let bitmap = mead_winapi::user32::CreateBitmap(16, 16, 1, 32, ptr::null()) as u32;
        assert_ne!(bitmap, 0);
        assert_eq!(runtime.call_guest(add, &[list, bitmap, 0]).unwrap(), 1);
        assert_eq!(runtime.call_guest(replace, &[list, 1, bitmap, 0]).unwrap(), 1);
        assert_eq!(runtime.call_guest(get_count, &[list]).unwrap(), 2);
        let draw_ex = resolve(b"ImageList_DrawEx\0");
        let dc = mead_winapi::user32::CreateCompatibleDC(0);
        let previous = mead_winapi::user32::SelectObject(dc, bitmap as usize);
        assert_ne!(previous, 0);
        assert_eq!(runtime.call_guest(draw_ex, &[list, 1, dc as u32, 0, 0, 1, 1, u32::MAX, 0, 0]).unwrap(), 1);
        let draw_indirect = resolve(b"ImageList_DrawIndirect\0");
        let params = [56, list, 1, dc as u32, 0, 0, 1, 1, 1, 0, u32::MAX, 0, 0, 0];
        ptr::copy_nonoverlapping(params.as_ptr().cast::<u8>(), info as *mut u8, 56);
        assert_eq!(runtime.call_guest(draw_indirect, &[info]).unwrap(), 1);
        (info as *mut u32).write_unaligned(52);
        assert_eq!(runtime.call_guest(draw_indirect, &[info]).unwrap(), 0);
        ptr::copy_nonoverlapping(b"GetObjectType\0".as_ptr(), info as *mut u8, 14);
        let object_type = runtime.call_guest(lookup, &[gdi, info]).unwrap();
        assert_ne!(object_type, 0);
        assert_eq!(runtime.call_guest(object_type, &[dc as u32]).unwrap(), 10);
        assert_eq!(runtime.call_guest(object_type, &[bitmap]).unwrap(), 7);
        ptr::copy_nonoverlapping(b"GetCurrentObject\0".as_ptr(), info as *mut u8, 17);
        let current_object = runtime.call_guest(lookup, &[gdi, info]).unwrap();
        assert_ne!(current_object, 0);
        assert_eq!(runtime.call_guest(current_object, &[dc as u32, 7]).unwrap(), bitmap);
        let name = b"StretchDIBits\0";
        ptr::copy_nonoverlapping(name.as_ptr(), info as *mut u8, name.len());
        let stretch_dibits = runtime.call_guest(lookup, &[gdi, info]).unwrap();
        assert_ne!(stretch_dibits, 0);
        (info as *mut [u32; 11]).write_unaligned([40, 1, 1, 0x0020_0001, 0, 4, 0, 0, 0, 0, 0xff]);
        let args = [dc as u32, 0, 0, 2, 2, 0, 0, 1, 1, info + 40, info, 0, 0x00cc_0020];
        assert_eq!(runtime.call_guest(stretch_dibits, &args).unwrap(), 1);
        assert_eq!(mead_winapi::user32::GetPixel(dc, 1, 1), 0xff0000);
        assert_eq!(mead_winapi::user32::SelectObject(dc, previous), bitmap as usize);
        assert_eq!(mead_winapi::user32::DeleteDC(dc), 1);
        assert_eq!(mead_winapi::user32::DeleteObject(bitmap as usize), 1);
        let duplicate_image_list = resolve(b"ImageList_Duplicate\0");
        let duplicate = runtime.call_guest(duplicate_image_list, &[list]).unwrap();
        assert_ne!(duplicate, 0);
        assert_ne!(duplicate, list);
        assert_eq!(runtime.call_guest(set_color, &[list, 0xabcdef]).unwrap(), 0x123456);
        assert_eq!(runtime.call_guest(destroy_image_list, &[list]).unwrap(), 1);
        assert_eq!(mead_winapi::user32::GetObjectW32(atlas, 0, ptr::null_mut()), 0);
        assert_eq!(runtime.call_guest(get_color, &[duplicate]).unwrap(), 0x123456);
        assert_eq!(runtime.call_guest(destroy_image_list, &[duplicate]).unwrap(), 1);
        assert_eq!(runtime.call_guest(duplicate_image_list, &[list]).unwrap(), 0);
        runtime.allocations.lock().unwrap().remove(&info);
    }
    unsafe {
        let original = 0x3c97d96ba095c1ab_42fc004deb774941u128;
        let factory_iid = 0x46000000000000c0_0000000000000001u128;
        let scratch = low_allocate(&runtime.allocations, 36);
        assert_ne!(scratch, 0);
        (scratch as *mut u128).write_unaligned(original);
        ((scratch + 16) as *mut u128).write_unaligned(factory_iid);
        let output = scratch + 32;
        let factory = runtime.gates.import(22);
        assert_eq!(runtime.call_guest(factory, &[scratch, 1, 0, scratch + 16, output]).unwrap(), 0);
        let object = (output as *const u32).read();
        assert_ne!(object, 0);
        let methods = (object as *const u32).read() as *const u32;
        runtime.call_guest(methods.add(2).read(), &[object]).unwrap();
        assert_eq!(runtime.call_guest(factory, &[scratch, 0x0040_0001, 0, scratch + 16, output]).unwrap(), 0x8004_0154);
        assert_eq!((output as *const u32).read(), 0);

        let unknown = 0x46000000000000c0_0000000000000000u128;
        ((scratch + 16) as *mut u128).write_unaligned(unknown);
        assert_eq!(runtime.call_guest(runtime.gates.import(21), &[scratch, 0, 1, scratch + 16, output]).unwrap(), 0);
        let object = (output as *const u32).read();
        assert_ne!(object, 0);
        let methods = (object as *const u32).read() as *const u32;
        runtime.call_guest(methods.add(2).read(), &[object]).unwrap();
        runtime.allocations.lock().unwrap().remove(&scratch);

        let mut object = 0usize;
        assert_eq!(mead_winapi::ole::CoCreateInstance(
            original.to_le_bytes().as_ptr(), ptr::null(), 1, unknown.to_le_bytes().as_ptr(),
            ptr::addr_of_mut!(object).cast(),
        ), 0);
        let methods = (object as *const *const usize).read();
        let release: unsafe extern "win64" fn(usize) -> u32 = std::mem::transmute(methods.add(2).read());
        release(object);
    }
    unsafe {
        let scratch = low_allocate(&runtime.allocations, 64);
        assert_ne!(scratch, 0);
        let module_name = b"kernel32.dll\0";
        let export_name = b"GetSystemPowerStatus\0";
        let export = scratch + 16;
        let output = scratch + 40;
        ptr::copy_nonoverlapping(module_name.as_ptr(), scratch as *mut u8, module_name.len());
        ptr::copy_nonoverlapping(export_name.as_ptr(), export as *mut u8, export_name.len());
        let module = runtime.call_guest(runtime.gates.import(lookup_offset), &[scratch]).unwrap();
        assert_ne!(module, 0);
        let get_proc = runtime.gates.import(lookup_offset + 1);
        let address = runtime.call_guest(get_proc, &[module, export]).unwrap();
        assert_ne!(address, 0);
        ((output + 12) as *mut u32).write(0xfeed_beef);
        assert_eq!(runtime.call_guest(address, &[output]).unwrap(), 1);
        assert!(matches!((output as *const u8).read(), 0 | 1 | 255));
        assert_eq!(((output + 12) as *const u32).read(), 0xfeed_beef);
        (export as *mut u8).write(b'X');
        assert_eq!(runtime.call_guest(get_proc, &[module, export]).unwrap(), 0);
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
    unsafe {
        let scratch = low_allocate(&runtime.allocations, 32);
        assert_ne!(scratch, 0);
        let call = |index, args: &[u32]| {
            runtime.call_guest(runtime.gates.import(stream_import_offset + index), args).unwrap()
        };
        let out = scratch as *mut u32;
        out.add(1).write(0xfeed_beef);
        assert_eq!(call(5, &[2, scratch]), 0x8007_0057);
        assert_eq!(out.read(), 0);
        assert_eq!(call(5, &[1, scratch]), 0);
        let object = out.read();
        assert_ne!(object, 0);
        assert_eq!(call(6, &[1, scratch]), 0);
        assert_eq!(out.read(), object);
        assert_eq!(call(7, &[scratch]), 0);
        assert_eq!(out.read(), object);
        assert_eq!(out.add(1).read(), 0xfeed_beef);
        let table = (object as *const u32).read() as *const u32;
        let method = |slot, args: &[u32]| runtime.call_guest(table.add(slot).read(), args).unwrap();
        (out.add(4) as *mut u128).write_unaligned(0x46000000000000c00000000000000002);
        assert_eq!(method(0, &[object, scratch + 16, scratch]), 0);
        assert_eq!(out.read(), object);
        let block = method(3, &[object, 4]);
        assert_ne!(block, 0);
        (block as *mut u32).write(0x1234_5678);
        assert_eq!(method(6, &[object, block]), 4);
        let resized = method(4, &[object, block, 16]);
        assert_ne!(resized, 0);
        assert_eq!((resized as *const u32).read(), 0x1234_5678);
        assert_eq!(method(7, &[object, resized]), 1);
        method(5, &[object, resized]);
        assert_eq!(method(6, &[object, resized]), u32::MAX);
        assert_eq!(method(2, &[object]), 1);
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
    unsafe {
        let scratch = low_allocate(&runtime.allocations, 52);
        assert_ne!(scratch, 0);
        let class = scratch as *mut u128;
        let factory_iid = scratch + 16;
        let unknown_iid = scratch + 32;
        let output = scratch + 48;
        let out = output as *const u32;
        (factory_iid as *mut u128).write_unaligned(0x46000000000000c0_0000000000000001);
        (unknown_iid as *mut u128).write_unaligned(0x46000000000000c0_0000000000000000);
        for clsid in [
            0x603e984fc0000eb2_11d27b362933bf90,
            0xb40b994fc0002eb3_11d39c73f6d90f11,
            0x21e21ff80000b989_11d3c551f5078f32,
            0xe551329640005fa6_11d4f19288d96a05,
        ] {
            class.write_unaligned(clsid);
            let dll = if clsid == 0xe551329640005fa6_11d4f19288d96a05 { "msxml6.dll" } else { "msxml3.dll" };
            let lookup = runtime.gates.import(lookup_offset + 1);
            let name = low_allocate(&runtime.allocations, 32);
            assert_ne!(name, 0);
            let export = b"DllGetClassObject\0";
            ptr::copy_nonoverlapping(export.as_ptr(), name as *mut u8, export.len());
            let direct = runtime.call_guest(lookup, &[super::module_token(dll), name]).unwrap();
            let export = b"DllCanUnloadNow\0";
            ptr::copy_nonoverlapping(export.as_ptr(), name as *mut u8, export.len());
            let can_unload = runtime.call_guest(lookup, &[super::module_token(dll), name]).unwrap();
            assert_ne!(can_unload, 0);
            assert_eq!(runtime.call_guest(can_unload, &[]).unwrap(), 0);
            assert_ne!(direct, 0);
            assert_eq!(runtime.call_guest(direct, &[scratch, factory_iid, output]).unwrap(), 0);
            let direct_factory = out.read();
            assert_ne!(direct_factory, 0);
            let table = (direct_factory as *const u32).read() as *const u32;
            assert_eq!(runtime.call_guest(can_unload, &[]).unwrap(), 1);
            assert_eq!(runtime.call_guest(table.add(4).read(), &[direct_factory, 1]).unwrap(), 0);
            assert_eq!(runtime.call_guest(table.add(2).read(), &[direct_factory]).unwrap(), 0);
            assert_eq!(runtime.call_guest(can_unload, &[]).unwrap(), 1);
            runtime.allocations.lock().unwrap().remove(&name);
            assert_eq!(runtime.call_guest(runtime.gates.import(22), &[scratch, 1, 0, factory_iid, output]).unwrap(), 0);
            let factory = out.read();
            assert_ne!(factory, 0);
            let table = (factory as *const u32).read() as *const u32;
            let create = table.add(3).read();
            assert_eq!(runtime.call_guest(table.add(4).read(), &[factory, 0]).unwrap(), 0);
            assert_eq!(runtime.call_guest(create, &[factory, 1, unknown_iid, output]).unwrap(), 0x8004_0110);
            assert_eq!(out.read(), 0);
            assert_eq!(runtime.call_guest(create, &[factory, 0, unknown_iid, output]).unwrap(), 0);
            let document = out.read();
            assert_ne!(document, 0);
            let methods = (document as *const u32).read() as *const u32;
            assert_eq!(runtime.call_guest(table.add(2).read(), &[factory]).unwrap(), 0);
            assert_eq!(runtime.call_guest(can_unload, &[]).unwrap(), 1);
            assert_eq!(runtime.call_guest(methods.add(2).read(), &[document]).unwrap(), 0);
            assert_eq!(runtime.call_guest(can_unload, &[]).unwrap(), 0);
        }
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
    super::error_info::verify_pe32_reference_transfer(&runtime);
    super::threading_info::verify_vtable(&runtime);
    super::shell_item::verify_vtable(&runtime);
    super::shell_link::verify_stream_persistence(&runtime);
    unsafe {
        let fields = low_allocate(&runtime.allocations, 8);
        let count = fields as *const u32;
        assert_eq!(super::site::create_thread_ref(&runtime, fields, fields + 4), 0);
        assert_eq!(count.read(), 1);
        let object = count.add(1).read();
        let table = (object as *const u32).read() as *const u32;
        assert_eq!(runtime.call_guest(table.add(1).read(), &[object]).unwrap(), 2);
        assert_eq!(count.read(), 2);
        let release = table.add(2).read();
        assert_eq!(runtime.call_guest(release, &[object]).unwrap(), 1);
        assert_eq!(runtime.call_guest(release, &[object]).unwrap(), 0);
        assert_eq!(count.read(), 0);
        assert!(!runtime.allocations.lock().unwrap().contains_key(&object));
    }

    unsafe {
        let mut code = ExecutableMapping::allocate_x86(64, 0).unwrap();
        let base = code.base() as u32;
        // stdcall callback stores 42, then the thread procedure reads it.
        let callback = [0x8bu8, 0x44, 0x24, 4, 0xc7, 0, 42, 0, 0, 0, 0xc2, 4, 0];
        let procedure = [0x8bu8, 0x44, 0x24, 4, 0x8b, 0, 0xc2, 4, 0];
        ptr::copy_nonoverlapping(callback.as_ptr(), code.as_mut_ptr(), callback.len());
        ptr::copy_nonoverlapping(procedure.as_ptr(), code.as_mut_ptr().add(16), procedure.len());
        let data = low_allocate(&runtime.allocations, 8);
        assert_eq!(super::site::create_shell_thread(&runtime, &[base + 16, data, 0x1000, base, data + 4], true).unwrap(), 1);
        let handle = ((data + 4) as *const u32).read() as usize;
        assert_eq!((data as *const u32).read(), 42);
        assert_eq!(mead_winapi::sync::WaitForSingleObject(handle, 5000), 0);
        let mut status = 0;
        assert_eq!(super::k::GetExitCodeThread(handle, &mut status), 1);
        assert_eq!(status, 42);
        super::f::CloseHandle(handle);
    }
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
        super::shell_data::remove_selection_format(&runtime, data, 15);
        assert_eq!(super::shell_folder::id_list_from_object(&runtime, data, out).unwrap(), 0);
        let result = (out as *const u32).read();
        assert_eq!(mead_winapi::shell32::item_path(result as *const u16).as_deref(), Some(path));
        let table = (data as *const u32).read();
        let release = ((table + 8) as *const u32).read();
        assert_eq!(runtime.call_guest(release, &[data]).unwrap(), 0);
    }

    unsafe {
        use super::shell_folder::{desktop, object_method};

        assert_eq!(desktop(&runtime, out), 0);
        let folder = (out as *const u32).read();
        (workspace as *mut u128).write_unaligned(0x46000000000000c00000000000021500);
        assert_eq!(object_method(&runtime, 8, &[folder, 0, workspace, out]).unwrap(), 0);
        let info = (out as *const u32).read();
        assert_eq!(object_method(&runtime, 2, &[folder]).unwrap(), 0);
        assert_eq!(object_method(&runtime, 3, &[info, 0, out]).unwrap(), 0);
        let text = (out as *const u32).read();
        let tip = mead_rt::wide_to_string(text as *const u16).unwrap();
        assert_eq!(tip, "Desktop");
        assert!(runtime.allocations.lock().unwrap().remove(&text).is_some());
        assert_eq!(object_method(&runtime, 4, &[info, out]).unwrap(), 0);
        assert_eq!((out as *const u32).read(), 0);
        assert_eq!(object_method(&runtime, 2, &[info]).unwrap(), 0);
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
    let image = runtime._image.lock().unwrap().base() as u32;
    let output = low_allocate(&runtime.allocations, 8);
    assert_ne!(output, 0);
    unsafe { (output as *mut [u32; 2]).write_unaligned([0, u32::MAX]) };
    let lookup = runtime.gates.import(23);
    assert_eq!(runtime.call_guest(lookup, &[image + 1, output]).unwrap(), image);
    assert_eq!(unsafe { (output as *const [u32; 2]).read_unaligned() }, [image, u32::MAX]);
    assert_eq!(runtime.call_guest(lookup, &[1, output]).unwrap(), 0);
    assert_eq!(unsafe { (output as *const [u32; 2]).read_unaligned() }, [0, u32::MAX]);
    runtime.allocations.lock().unwrap().remove(&output);
    verify_x86_teb_error_slots(&runtime);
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
    let wrapped_data = low_allocate(&runtime.allocations, 8);
    assert_ne!(wrapped_data, 0);
    unsafe {
        assert_eq!(create_stream_wrapper(&runtime, &[wrapped_data, 9, 0, scratch + 8]), INVALID);
        assert!(runtime.allocations.lock().unwrap().contains_key(&wrapped_data));
        assert_eq!(create_stream_wrapper(&runtime, &[wrapped_data, 4, 0, scratch + 8]), 0);
        let wrapper = ((scratch + 8) as *const u32).read_unaligned();
        (wrapped_data as *mut [u8; 4]).write(*b"test");
        assert_eq!(call(3, &[wrapper, data, 4, scratch + 8]), 0);
        assert_eq!((data as *const [u8; 4]).read(), *b"test");
        assert_eq!(call(2, &[wrapper]), 0);
        assert!(!runtime.allocations.lock().unwrap().contains_key(&wrapped_data));
    }
    unsafe {
        assert_eq!(shell_stream_helper(&runtime, "SHIsEmptyStream", &[destination]), (1, 1));
    }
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
    unsafe {
        assert_eq!(shell_stream_helper(&runtime, "IStream_Reset", &[source]), (1, 0));
        assert_eq!(shell_stream_helper(&runtime, "SHIsEmptyStream", &[source]), (1, 0));
        assert_eq!(shell_stream_helper(&runtime, "IStream_Copy", &[source, destination, bytes]), (3, 0));
        assert_eq!(shell_stream_helper(&runtime, "SHIsEmptyStream", &[destination]), (1, 0));
        assert_eq!(shell_stream_helper(&runtime, "IStream_Copy", &[source, destination, 1]), (3, 0x8000_4005));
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
    if name == "SHIsEmptyStream" {
        let Ok(scratch) = ExecutableMapping::allocate_x86(8, 0) else {
            return (1, 1);
        };
        let stream = args[0];
        let output = scratch.base() as u32;
        let call = |name, args: &[u32]| unsafe { shell_stream_helper(runtime, name, args).1 as i32 };
        if call("IStream_Size", &[stream, output]) >= 0 {
            return (1, u32::from(unsafe { (output as *const u64).read_unaligned() } == 0));
        }
        if call("IStream_Read", &[stream, output, 4]) < 0 {
            return (1, 1);
        }
        call("IStream_Reset", &[stream]);
        return (1, 0);
    }
    let (count, slot) = match name {
        "IStream_Read" => (3, 3),
        "IStream_Write" => (3, 4),
        "IStream_Copy" => (3, 7),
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
        if slot == 7 {
            if args[1] == 0 {
                return INVALID;
            }
            let status = call(&[stream, args[1], args[2], 0, address, address + 8]);
            let read = unsafe { (address as *const u64).read_unaligned() };
            let written = unsafe { ((address + 8) as *const u64).read_unaligned() };
            return mead_winapi::ole::shell_stream_copy_result(status as i32, args[2], read, written) as u32;
        }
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
