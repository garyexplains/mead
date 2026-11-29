//! OLE Automation and WinRT error information for PE32 guests.
use super::{ExecutableMapping, Runtime, allocate_bstr, free_bstr, low_allocate};
use std::{cell::Cell, io, sync::Arc};

const INVALID_ARG: u32 = 0x8007_0057;
const POINTER: u32 = 0x8000_4003;
const IUNKNOWN: u128 = 0x4600_0000_0000_00c0_0000_0000_0000_0000;
const IERROR_INFO: u128 = 0x4600_0000_0000_00c0_0000_0000_1cf2_b120;
const IRESTRICTED_ERROR_INFO: u128 = 0x7eb6_fe93_dd16_bca7_427d_4c88_82ba_7092;

thread_local! {
    static ERROR_INFO: Cell<u32> = const { Cell::new(0) };
}

unsafe fn invoke(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> io::Result<u32> {
    let table = unsafe { (args[0] as *const u32).read_unaligned() };
    let method = unsafe { (table as *const u32).add(slot).read_unaligned() };
    runtime.call_guest(method, args)
}

fn replace(runtime: &Arc<Runtime>, object: u32) -> io::Result<()> {
    let previous = ERROR_INFO.replace(object);
    if previous != 0 {
        unsafe { invoke(runtime, 2, &[previous]) }?;
    }
    Ok(())
}

pub(super) fn clear(runtime: &Arc<Runtime>) -> io::Result<()> {
    replace(runtime, 0)
}

unsafe fn query(runtime: &Arc<Runtime>, object: u32, iid: u128) -> io::Result<(u32, u32)> {
    let mut scratch = ExecutableMapping::allocate_x86(20, 0)?;
    let address = scratch.base() as u32;
    unsafe {
        scratch
            .as_mut_ptr()
            .cast::<u128>()
            .write_unaligned(iid.to_le())
    };
    let output = unsafe { scratch.as_mut_ptr().add(16).cast::<u32>() };
    unsafe { output.write_unaligned(0) };
    let status = unsafe { invoke(runtime, 0, &[object, address, address + 16]) }?;
    Ok((status, unsafe { output.read_unaligned() }))
}

pub(super) const ARGS: [u32; 13] = [3, 1, 1, 5, 2, 3, 1, 1, 2, 2, 2, 2, 2];

pub(super) fn gate_offset(runtime: &Runtime) -> usize {
    super::shell_item::array_offset(runtime) + super::shell_item::ARRAY_ARGS.len()
}

const ERROR_TABLE_OFFSET: u32 = 8 * 4;
const TEXT_OFFSET: u32 = ERROR_TABLE_OFFSET + ARGS.len() as u32 * 4;

fn originate(runtime: &Runtime, status: u32, fields: [&[u16]; 4]) -> u32 {
    let bytes = fields.iter().map(|field| field.len() * 2).sum::<usize>();
    if bytes > u32::MAX as usize - TEXT_OFFSET as usize {
        return 0;
    }
    let object = low_allocate(&runtime.allocations, TEXT_OFFSET as usize + bytes);
    if object == 0 {
        return 0;
    }
    let offset = gate_offset(runtime);
    let table = object + ERROR_TABLE_OFFSET;
    let lengths = fields.map(|field| field.len() as u32);
    unsafe {
        (object as *mut [u32; 4]).write([table, table + 20, 1, status]);
        ((object + 16) as *mut [u32; 4]).write(lengths);
        let mut text = (object + TEXT_OFFSET) as *mut u16;
        for field in fields {
            std::ptr::copy_nonoverlapping(field.as_ptr(), text, field.len());
            text = text.add(field.len());
        }
        for slot in 0..ARGS.len() {
            (table as *mut u32)
                .add(slot)
                .write(runtime.gates.import(offset + slot));
        }
    }
    object
}

pub(super) unsafe fn call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    let object = if slot < 5 { args[0] } else { args[0] - 4 };
    let refs = unsafe { &*((object + 8) as *const AtomicU32) };
    match slot {
        0 | 5 => {
            if args[2] == 0 {
                return POINTER;
            }
            let output = args[2] as *mut u32;
            unsafe { output.write_unaligned(0) };
            if args[1] == 0 {
                return POINTER;
            }
            let interface = match unsafe { (args[1] as *const u128).read_unaligned() } {
                IUNKNOWN | IRESTRICTED_ERROR_INFO => object,
                IERROR_INFO => object + 4,
                _ => return 0x8000_4002,
            };
            refs.fetch_add(1, Ordering::Relaxed);
            unsafe { output.write_unaligned(interface) };
            0
        }
        1 | 6 => refs.fetch_add(1, Ordering::Relaxed) + 1,
        2 | 7 => {
            let count = refs.fetch_sub(1, Ordering::AcqRel) - 1;
            if count == 0 {
                runtime.error_contexts.lock().unwrap().remove(&object);
                runtime.allocations.lock().unwrap().remove(&object);
            }
            count
        }
        3 => {
            if args[2] != 0 {
                unsafe {
                    (args[2] as *mut u32).write_unaligned(((object + 12) as *const u32).read())
                };
            }
            let mut result = 0;
            for (field, output) in [args[1], args[3], args[4]].into_iter().enumerate() {
                if output != 0 {
                    let status = unsafe { copy_error_text(runtime, object, field, output) };
                    if status != 0 {
                        result = status;
                    }
                }
            }
            result
        }
        _ if args[1] == 0 => POINTER,
        4 => unsafe { copy_error_text(runtime, object, 3, args[1]) },
        10 => unsafe { copy_error_text(runtime, object, 0, args[1]) },
        8 => {
            unsafe { (args[1] as *mut u128).write_unaligned(0) };
            0
        }
        _ => {
            unsafe { (args[1] as *mut u32).write_unaligned(0) };
            0
        }
    }
}

unsafe fn copy_error_text(runtime: &Runtime, object: u32, field: usize, output: u32) -> u32 {
    let lengths = unsafe { &*((object + 16) as *const [u32; 4]) };
    let offset = lengths[..field].iter().sum::<u32>() * 2;
    let count = lengths[field];
    let bstr = if count == 0 {
        0
    } else {
        unsafe { allocate_bstr(&runtime.allocations, object + TEXT_OFFSET + offset, count) }
    };
    unsafe { (output as *mut u32).write_unaligned(bstr) };
    if bstr == 0 && count != 0 {
        0x8007_000e
    } else {
        0
    }
}

unsafe fn report_error(
    runtime: &Arc<Runtime>,
    old: Option<u32>,
    status: u32,
    limit: u32,
    address: u32,
) -> io::Result<u32> {
    if old == Some(status) || (old.unwrap_or(0) as i32 >= 0 && status as i32 >= 0) {
        return Ok(0);
    }
    let text = unsafe {
        mead_winapi::ole::originate_error_message(status as i32, limit, address as *const u16)
    };
    if text.is_empty() {
        return Ok(0);
    }
    let mut flags = 0;
    unsafe { mead_winapi::ole::RoGetErrorReportingFlags(&mut flags) };
    if flags & 2 != 0 {
        let code = if old.is_some() {
            0x4008_0202
        } else {
            0x4008_0201
        };
        let count = if old.is_some() { 4 } else { 3 };
        let bytes = count * 4;
        let mut scratch = ExecutableMapping::allocate_x86(bytes + (text.len() + 1) * 2, 0)?;
        let base = scratch.base() as u32;
        let message = base + bytes as u32;
        let args = [old.unwrap_or(0), status, text.len() as u32, message];
        unsafe {
            std::ptr::copy_nonoverlapping(
                args.as_ptr().add(4 - count),
                scratch.as_mut_ptr().cast::<u32>(),
                count,
            );
            std::ptr::copy_nonoverlapping(text.as_ptr(), message as *mut u16, text.len());
        }
        let index = super::DYNAMIC
            .iter()
            .position(|&entry| entry == ("kernel32.dll", "RaiseException"))
            .unwrap();
        runtime.call_guest(
            runtime.gates.import(runtime.dynamic_offset + index),
            &[code, 0, count as u32, base],
        )?;
    }
    let (mut apartment, mut qualifier) = (0, 0);
    if flags & 0xc == 4
        && unsafe { mead_winapi::ole::CoGetApartmentType(&mut apartment, &mut qualifier) } >= 0
    {
        let (context, frames) = if let Some(old) = old.filter(|old| (*old as i32) < 0) {
            unsafe { inherited_context(runtime, old) }?
        } else {
            Default::default()
        };
        let object = originate(
            runtime,
            status,
            [&text, &context[0], &context[1], &context[2]],
        );
        if object == 0 {
            return Ok(0);
        }
        if !frames.is_empty() {
            runtime
                .error_contexts
                .lock()
                .unwrap()
                .insert(object, frames);
        }
        // The TLS slot takes the initial reference through IErrorInfo.
        replace(runtime, object + 4)?;
    }
    Ok(1)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HString {
    flags: u32,
    length: u32,
    reserved: [u32; 2],
    text: u32,
}

// The reference count follows the public 32-bit header for owned strings only.
const HSTRING_REFS_OFFSET: u32 = std::mem::size_of::<HString>() as u32;

unsafe fn string_refs(handle: u32) -> *const std::sync::atomic::AtomicU32 {
    (handle + HSTRING_REFS_OFFSET) as *const std::sync::atomic::AtomicU32
}

unsafe fn string_parts(handle: u32) -> (u32, u32) {
    if handle == 0 {
        (0, 0)
    } else {
        let header = unsafe { (handle as *const HString).read_unaligned() };
        (header.text, header.length)
    }
}

fn empty_string_buffer() -> io::Result<u32> {
    static EMPTY: std::sync::Mutex<Option<ExecutableMapping>> = std::sync::Mutex::new(None);
    let mut empty = EMPTY.lock().unwrap();
    if let Some(mapping) = empty.as_ref() {
        return Ok(mapping.base() as u32);
    }
    // Anonymous mappings are zero-filled. Keep this terminator at a stable address.
    let mapping = ExecutableMapping::allocate_x86(2, 0)?;
    let address = mapping.base() as u32;
    *empty = Some(mapping);
    Ok(address)
}

unsafe fn create_string(
    runtime: &Runtime,
    text: u32,
    length: u32,
    header: Option<u32>,
    output: u32,
) -> u32 {
    if output == 0 || header == Some(0) {
        return INVALID_ARG;
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    if length == 0 {
        return 0;
    }
    if text == 0 {
        return POINTER;
    }
    let (flags, address, text) = if let Some(header) = header {
        if unsafe { (text as *const u16).add(length as usize).read_unaligned() } != 0 {
            return INVALID_ARG;
        }
        (1, header, text)
    } else {
        return unsafe {
            allocate_owned_string(runtime, &[(text as usize, length)], length, output)
        };
    };
    unsafe {
        (address as *mut HString).write_unaligned(HString {
            flags,
            length,
            reserved: [0; 2],
            text,
        });
        output.write_unaligned(address);
    }
    0
}

unsafe fn substring(
    runtime: &Runtime,
    handle: u32,
    start: u32,
    count: Option<u32>,
    output: u32,
) -> u32 {
    if output == 0 {
        return INVALID_ARG;
    }
    let (text, length) = unsafe { string_parts(handle) };
    match mead_winapi::ole::hstring_substring_length(length, start, count) {
        Ok(0) => {
            unsafe { (output as *mut u32).write_unaligned(0) };
            0
        }
        Ok(count) => unsafe { create_string(runtime, text + start * 2, count, None, output) },
        Err(status) => status as u32,
    }
}

unsafe fn duplicate_string(runtime: &Runtime, handle: u32, output: u32) -> u32 {
    if handle != 0 {
        let header = unsafe { (handle as *const HString).read_unaligned() };
        if header.flags & 1 != 0 {
            return unsafe { create_string(runtime, header.text, header.length, None, output) };
        }
        unsafe { (*string_refs(handle)).fetch_add(1, std::sync::atomic::Ordering::Relaxed) };
    }
    unsafe { (output as *mut u32).write_unaligned(handle) };
    0
}

unsafe fn allocate_owned_string(
    runtime: &Runtime,
    parts: &[(usize, u32)],
    length: u32,
    output: *mut u32,
) -> u32 {
    let header_size = HSTRING_REFS_OFFSET as usize + 4;
    let size = header_size + (length as usize + 1) * 2;
    if size > u32::MAX as usize {
        return 0x8007_000e;
    }
    let address = low_allocate(&runtime.allocations, size);
    if address == 0 {
        return 0x8007_000e;
    }
    let text = address + header_size as u32;
    let mut destination = text as *mut u16;
    for &(source, count) in parts {
        unsafe {
            std::ptr::copy_nonoverlapping(
                source as *const u8,
                destination.cast::<u8>(),
                count as usize * 2,
            );
            destination = destination.add(count as usize);
        }
    }
    unsafe {
        string_refs(address).cast_mut().write(1.into());
        (address as *mut HString).write(HString {
            flags: 0,
            length,
            reserved: [0; 2],
            text,
        });
        output.write_unaligned(address);
    }
    0
}

unsafe fn take_restricted(runtime: &Arc<Runtime>) -> io::Result<u32> {
    let object = ERROR_INFO.replace(0);
    if object == 0 {
        return Ok(0);
    }
    let result = unsafe { query(runtime, object, IRESTRICTED_ERROR_INFO) };
    unsafe { invoke(runtime, 2, &[object]) }?;
    let (status, restricted) = result?;
    Ok(if (status as i32) < 0 { 0 } else { restricted })
}

unsafe fn reported_status(runtime: &Arc<Runtime>, object: u32) -> io::Result<Option<u32>> {
    let scratch = ExecutableMapping::allocate_x86(16, 0)?;
    let base = scratch.base() as u32;
    let result = unsafe { invoke(runtime, 3, &[object, base, base + 4, base + 8, base + 12]) };
    for offset in [0, 8, 12] {
        free_bstr(&runtime.allocations, unsafe {
            ((base + offset) as *const u32).read()
        });
    }
    Ok(((result? as i32) >= 0).then(|| unsafe { ((base + 4) as *const u32).read() }))
}

unsafe fn inherited_context(
    runtime: &Arc<Runtime>,
    old: u32,
) -> io::Result<([Vec<u16>; 3], Vec<u32>)> {
    let object = unsafe { take_restricted(runtime) }?;
    if object == 0 {
        return Ok(Default::default());
    }
    let context = (|| {
        let frame = ExecutableMapping::allocate_x86(20, 0)?;
        let base = frame.base() as u32;
        let result = unsafe { invoke(runtime, 3, &[object, base, base + 4, base + 8, base + 12]) };
        let fields = unsafe { (base as *const [u32; 5]).read() };
        let take = |bstr, success| {
            let text = if success && bstr != 0 {
                let bytes = unsafe { ((bstr - 4) as *const u32).read_unaligned() };
                (0..bytes / 2)
                    .map(|index| unsafe {
                        (bstr as *const u16).add(index as usize).read_unaligned()
                    })
                    .collect()
            } else {
                Vec::new()
            };
            free_bstr(&runtime.allocations, bstr);
            text
        };
        let matches = result.as_ref().is_ok_and(|hr| (*hr as i32) >= 0) && fields[1] == old;
        let description = take(fields[0], matches);
        let restricted = take(fields[2], matches);
        let capability = take(fields[3], matches);
        result?;
        if !matches {
            return Ok(Default::default());
        }
        let reference_status = unsafe { invoke(runtime, 4, &[object, base + 16]) };
        let reference = take(
            unsafe { ((base + 16) as *const u32).read() },
            reference_status.as_ref().is_ok_and(|hr| (*hr as i32) >= 0),
        );
        reference_status?;
        let frames = runtime
            .error_contexts
            .lock()
            .unwrap()
            .get(&object)
            .cloned()
            .unwrap_or_default();
        Ok((
            [
                if description.is_empty() {
                    restricted
                } else {
                    description
                },
                capability,
                reference,
            ],
            frames,
        ))
    })();
    unsafe { invoke(runtime, 2, &[object]) }?;
    context
}

unsafe fn matching(runtime: &Arc<Runtime>, status: u32, output: u32) -> io::Result<u32> {
    if output == 0 {
        return Ok(POINTER);
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    if (status as i32) >= 0 {
        return Ok(1);
    }
    let mut object = unsafe { take_restricted(runtime) }?;
    if object != 0 {
        let matches =
            unsafe { reported_status(runtime, object) }.map(|value| value == Some(status));
        if !matches.as_ref().is_ok_and(|matched| *matched) {
            unsafe { invoke(runtime, 2, &[object]) }?;
            object = 0;
        }
        matches?;
    }
    if object == 0 {
        object = originate(runtime, status, [&[]; 4]);
        if object == 0 {
            return Ok(0x8007_000e);
        }
    }
    let result = unsafe { query(runtime, object, IERROR_INFO) };
    match result {
        Ok((hr, classic)) if (hr as i32) >= 0 && classic != 0 => {
            replace(runtime, classic)?;
            unsafe { output.write_unaligned(object) };
            Ok(0)
        }
        other => {
            unsafe { invoke(runtime, 2, &[object]) }?;
            other.map(|(hr, _)| if (hr as i32) < 0 { hr } else { 0x8000_4002 })
        }
    }
}

pub(super) fn capture(
    runtime: &Arc<Runtime>,
    status: u32,
    caller: u32,
    mut frame: u32,
    stack: u32,
    end: u32,
) -> io::Result<u32> {
    let mut output = ExecutableMapping::allocate_x86(4, 0)?;
    let address = output.base() as u32;
    let result = unsafe { matching(runtime, status, address) }?;
    if result != 0 {
        return Ok(result);
    }
    let object = unsafe { output.as_mut_ptr().cast::<u32>().read() };
    if object != 0 {
        let table = unsafe { (object as *const u32).read_unaligned() };
        let query = unsafe { (table as *const u32).read_unaligned() };
        if query == runtime.gates.import(gate_offset(runtime)) {
            let mut frames = vec![caller];
            while frames.len() < 32
                && frame >= stack
                && frame & 3 == 0
                && frame.checked_add(8).is_some_and(|last| last <= end)
            {
                let [next, address] = unsafe { (frame as *const [u32; 2]).read() };
                if address == 0 {
                    break;
                }
                frames.push(address);
                if next <= frame {
                    break;
                }
                frame = next;
            }
            runtime
                .error_contexts
                .lock()
                .unwrap()
                .insert(object, frames);
        }
        unsafe { invoke(runtime, 2, &[object]) }?;
    }
    Ok(0)
}

unsafe fn inspect_string(runtime: &Arc<Runtime>, args: &[u32], wide: bool) -> u32 {
    let (handle, args) = if wide {
        (u64::from(args[0]) | (u64::from(args[1]) << 32), &args[2..])
    } else {
        (u64::from(args[0]), &args[1..])
    };
    let [machine, callback, context, length, address] = args[..5].try_into().unwrap();
    if length == 0 || address == 0 {
        return INVALID_ARG;
    }
    unsafe {
        (length as *mut u32).write_unaligned(0);
        if wide {
            (address as *mut u64).write_unaligned(0);
        } else {
            (address as *mut u32).write_unaligned(0);
        }
    }
    if callback == 0 || (!wide && machine as u16 == 0x8664) {
        return INVALID_ARG;
    }
    match mead_winapi::ole::inspect_hstring(handle, machine as u16, |target, bytes| {
        let Ok(mut scratch) = ExecutableMapping::allocate_x86(bytes.len(), 0) else {
            return 0x8007_000eu32 as i32;
        };
        let target_args = [context, target as u32, (target >> 32) as u32, bytes.len() as u32, scratch.base() as u32];
        let callback_args = if wide {
            target_args.to_vec()
        } else {
            vec![target_args[0], target_args[1], target_args[3], target_args[4]]
        };
        match runtime.call_guest(callback, &callback_args) {
            Ok(0) => {
                unsafe { std::ptr::copy_nonoverlapping(scratch.as_mut_ptr(), bytes.as_mut_ptr(), bytes.len()) };
                0
            }
            Ok(status) => status as i32,
            Err(_) => 0x8000_4005u32 as i32,
        }
    }) {
        Ok((count, buffer)) => {
            unsafe {
                (length as *mut u32).write_unaligned(count);
                if wide {
                    (address as *mut u64).write_unaligned(buffer);
                } else {
                    (address as *mut u32).write_unaligned(buffer as u32);
                }
            }
            0
        }
        Err(status) => status as u32,
    }
}

pub(super) unsafe fn dispatch(
    runtime: &Arc<Runtime>,
    name: &str,
    args: &[u32],
) -> io::Result<(u32, u32)> {
    Ok(match name {
        "WindowsInspectString" => (6, unsafe { inspect_string(runtime, args, false) }),
        "WindowsInspectString2" => (7, unsafe { inspect_string(runtime, args, true) }),
        "SetErrorInfo" if args[0] != 0 => (2, INVALID_ARG),
        "SetErrorInfo" => {
            if args[1] != 0 {
                unsafe { invoke(runtime, 1, &[args[1]]) }?;
            }
            replace(runtime, args[1])?;
            (2, 0)
        }
        "GetErrorInfo" if args[0] != 0 || args[1] == 0 => (2, INVALID_ARG),
        "GetErrorInfo" => {
            let object = ERROR_INFO.replace(0);
            unsafe { (args[1] as *mut u32).write_unaligned(object) };
            (2, u32::from(object == 0))
        }
        "SetRestrictedErrorInfo" if args[0] == 0 => {
            clear(runtime)?;
            (1, 0)
        }
        "SetRestrictedErrorInfo" => {
            let (status, object) = unsafe { query(runtime, args[0], IERROR_INFO) }?;
            if (status as i32) >= 0 && object != 0 {
                replace(runtime, object)?;
            }
            (1, status)
        }
        "RoFailFastWithErrorContext" => {
            if let Ok(contexts) = runtime.error_contexts.try_lock() {
                if let Some(frames) = contexts.get(&ERROR_INFO.get().wrapping_sub(4)) {
                    mead_rt::log!(format_args!("WinRT fail-fast stack: {frames:08x?}"));
                }
            }
            mead_winapi::ole::terminate_winrt_error(args[0])
        }
        "RoReportUnhandledError" if args[0] == 0 => (1, POINTER),
        "RoReportUnhandledError" => {
            let (status, classic) = unsafe { query(runtime, args[0], IERROR_INFO) }?;
            if (status as i32) >= 0 && classic != 0 {
                replace(runtime, classic)?;
                if let Some(error) = unsafe { reported_status(runtime, args[0]) }? {
                    mead_rt::log!(format_args!(
                        "Unhandled WinRT error (HRESULT {error:#010x})"
                    ));
                }
            }
            (1, status)
        }
        "GetRestrictedErrorInfo" if args[0] == 0 => (1, POINTER),
        "GetRestrictedErrorInfo" => {
            let output = args[0] as *mut u32;
            unsafe { output.write_unaligned(0) };
            let object = unsafe { take_restricted(runtime) }?;
            unsafe { output.write_unaligned(object) };
            (1, u32::from(object == 0))
        }
        "RoGetErrorReportingFlags" => (1, unsafe {
            mead_winapi::ole::RoGetErrorReportingFlags(args[0] as *mut u32) as u32
        }),
        "RoSetErrorReportingFlags" => (
            1,
            mead_winapi::ole::RoSetErrorReportingFlags(args[0]) as u32,
        ),
        "RoOriginateError" => {
            let (length, text) = if args[1] == 0 {
                (0, 0)
            } else if (args[0] as i32) >= 0 {
                return Ok((2, 0));
            } else {
                let string = unsafe { (args[1] as *const HString).read_unaligned() };
                (string.length, string.text)
            };
            (2, unsafe {
                report_error(runtime, None, args[0], length, text)
            }?)
        }
        "RoOriginateErrorW" => (3, unsafe {
            report_error(runtime, None, args[0], args[1], args[2])
        }?),
        "RoTransformError"
            if args[0] == args[1] || (args[0] as i32 >= 0 && args[1] as i32 >= 0) =>
        {
            (3, 0)
        }
        "RoTransformError" => {
            let (text, length) = unsafe { string_parts(args[2]) };
            (3, unsafe {
                report_error(runtime, Some(args[0]), args[1], length, text)
            }?)
        }
        "RoTransformErrorW" => (4, unsafe {
            report_error(runtime, Some(args[0]), args[1], args[2], args[3])
        }?),
        "WindowsCreateString" => (3, unsafe {
            create_string(runtime, args[0], args[1], None, args[2])
        }),
        "WindowsCreateStringReference" => (4, unsafe {
            create_string(runtime, args[0], args[1], Some(args[2]), args[3])
        }),
        "WindowsGetStringLen" => (1, unsafe { string_parts(args[0]).1 }),
        "WindowsGetStringRawBuffer" => {
            let (address, length) = unsafe { string_parts(args[0]) };
            if args[1] != 0 {
                unsafe { (args[1] as *mut u32).write_unaligned(length) };
            }
            (
                2,
                if address == 0 {
                    empty_string_buffer()?
                } else {
                    address
                },
            )
        }
        "WindowsStringHasEmbeddedNull" if args[1] == 0 => (2, INVALID_ARG),
        "WindowsStringHasEmbeddedNull" => {
            let (address, length) = unsafe { string_parts(args[0]) };
            let embedded = (0..length as usize)
                .any(|index| unsafe { (address as *const u16).add(index).read_unaligned() } == 0);
            unsafe { (args[1] as *mut u32).write_unaligned(u32::from(embedded)) };
            (2, 0)
        }
        "WindowsIsStringEmpty" => (1, u32::from(unsafe { string_parts(args[0]).1 } == 0)),
        "WindowsPreallocateStringBuffer" if args[1] == 0 || args[2] == 0 => (3, POINTER),
        "WindowsPreallocateStringBuffer" => {
            let mut handle = 0;
            let data = if args[0] == 0 {
                empty_string_buffer()?
            } else {
                let status = unsafe { allocate_owned_string(runtime, &[], args[0], &mut handle) };
                if status != 0 {
                    return Ok((3, status));
                }
                let (data, _) = unsafe { string_parts(handle) };
                runtime.hstring_buffers.lock().unwrap().insert(data, handle);
                data
            };
            unsafe {
                (args[1] as *mut u32).write_unaligned(data);
                (args[2] as *mut u32).write_unaligned(if handle == 0 { 0 } else { data });
            }
            (3, 0)
        }
        "WindowsPromoteStringBuffer" if args[1] == 0 => (2, POINTER),
        "WindowsPromoteStringBuffer" => {
            let mut buffers = runtime.hstring_buffers.lock().unwrap();
            let string = if args[0] == 0 {
                0
            } else {
                let Some(&string) = buffers.get(&args[0]) else {
                    return Ok((2, INVALID_ARG));
                };
                let (data, length) = unsafe { string_parts(string) };
                if unsafe { (data as *const u16).add(length as usize).read() } != 0 {
                    return Ok((2, INVALID_ARG));
                }
                buffers.remove(&args[0]);
                string
            };
            unsafe { (args[1] as *mut u32).write_unaligned(string) };
            (2, 0)
        }
        "WindowsDeleteStringBuffer" if args[0] == 0 => (1, 0),
        "WindowsDeleteStringBuffer" => {
            let Some(string) = runtime.hstring_buffers.lock().unwrap().remove(&args[0]) else {
                return Ok((1, INVALID_ARG));
            };
            runtime.allocations.lock().unwrap().remove(&string);
            (1, 0)
        }
        "WindowsDuplicateString" if args[1] == 0 => (2, INVALID_ARG),
        "WindowsDuplicateString" => (2, unsafe { duplicate_string(runtime, args[0], args[1]) }),
        "WindowsCompareStringOrdinal" if args[2] == 0 => (3, INVALID_ARG),
        "WindowsCompareStringOrdinal" => {
            let (left, left_len) = unsafe { string_parts(args[0]) };
            let (right, right_len) = unsafe { string_parts(args[1]) };
            let order = unsafe {
                mead_winapi::ole::compare_hstring_units(
                    left as *const u16,
                    left_len,
                    right as *const u16,
                    right_len,
                )
            };
            unsafe { (args[2] as *mut i32).write_unaligned(order) };
            (3, 0)
        }
        "WindowsReplaceString" if args[3] == 0 => (4, INVALID_ARG),
        "WindowsReplaceString" => {
            let parts = |handle| {
                let (data, length) = unsafe { string_parts(handle) };
                (data as *const u16, length)
            };
            let result = unsafe {
                mead_winapi::ole::replace_hstring_units(
                    parts(args[0]),
                    parts(args[1]),
                    parts(args[2]),
                )
            };
            (
                4,
                match result {
                    Ok(None) => unsafe { duplicate_string(runtime, args[0], args[3]) },
                    Ok(Some(text)) => {
                        let length = text.len() as u32;
                        let output = args[3] as *mut u32;
                        unsafe { output.write_unaligned(0) };
                        if length == 0 {
                            0
                        } else {
                            // The source may be host memory. Only the returned string needs a low address.
                            unsafe {
                                allocate_owned_string(
                                    runtime,
                                    &[(text.as_ptr() as usize, length)],
                                    length,
                                    output,
                                )
                            }
                        }
                    }
                    Err(status) => status as u32,
                },
            )
        }
        "WindowsTrimStringStart" | "WindowsTrimStringEnd" => {
            let (set, set_len) = unsafe { string_parts(args[1]) };
            if args[2] == 0 || set_len == 0 {
                return Ok((3, INVALID_ARG));
            }
            let (source, length) = unsafe { string_parts(args[0]) };
            let (start, count) = unsafe {
                mead_winapi::ole::hstring_trim_range(
                    source as *const u16,
                    length,
                    set as *const u16,
                    set_len,
                    name == "WindowsTrimStringEnd",
                )
            };
            (
                3,
                if count == length {
                    unsafe { duplicate_string(runtime, args[0], args[2]) }
                } else {
                    unsafe { create_string(runtime, source + start * 2, count, None, args[2]) }
                },
            )
        }
        "WindowsSubstring" => (3, unsafe {
            substring(runtime, args[0], args[1], None, args[2])
        }),
        "WindowsSubstringWithSpecifiedLength" => (4, unsafe {
            substring(runtime, args[0], args[1], Some(args[2]), args[3])
        }),
        "WindowsConcatString" if args[2] == 0 => (3, INVALID_ARG),
        "WindowsConcatString" if args[0] == 0 || args[1] == 0 => (3, unsafe {
            duplicate_string(runtime, args[0] | args[1], args[2])
        }),
        "WindowsConcatString" => {
            let left = unsafe { string_parts(args[0]) };
            let right = unsafe { string_parts(args[1]) };
            let Some(length) = left.1.checked_add(right.1) else {
                return Ok((3, INVALID_ARG));
            };
            (3, unsafe {
                allocate_owned_string(
                    runtime,
                    &[(left.0 as usize, left.1), (right.0 as usize, right.1)],
                    length,
                    args[2] as *mut u32,
                )
            })
        }
        "WindowsDeleteString" => {
            if args[0] != 0
                && unsafe { (args[0] as *const HString).read_unaligned().flags } & 1 == 0
                && unsafe {
                    (*string_refs(args[0])).fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
                } == 1
            {
                runtime.allocations.lock().unwrap().remove(&args[0]);
            }
            (1, 0)
        }
        "RoClearError" => {
            clear(runtime)?;
            (0, 0)
        }
        "RoGetMatchingRestrictedErrorInfo" => (2, unsafe { matching(runtime, args[0], args[1]) }?),
        _ => unreachable!("unknown COM error export"),
    })
}

#[cfg(test)]
pub(super) fn verify_pe32_reference_transfer(runtime: &Arc<Runtime>) {
    let mut memory = ExecutableMapping::allocate_x86(128, 0).unwrap();
    let address = memory.base() as u32;
    let object = address + 64;
    let table = address + 72;
    let output = address + 84;
    // stdcall IUnknown methods. The mock supports both error-info interfaces.
    let query = [
        0x8b, 0x44, 0x24, 0x04, // mov eax, [esp+4] (this)
        0xff, 0x40, 0x04, // inc dword [eax+4] (refcount)
        0x8b, 0x54, 0x24, 0x0c, // mov edx, [esp+12] (output)
        0x89, 0x02, // mov [edx], eax
        0x31, 0xc0, 0xc2, 0x0c, 0x00, // return S_OK
    ];
    let add_ref = [0x8b, 0x44, 0x24, 0x04, 0xff, 0x40, 0x04, 0xc2, 0x04, 0x00];
    let release = [0x8b, 0x44, 0x24, 0x04, 0xff, 0x48, 0x04, 0xc2, 0x04, 0x00];
    unsafe {
        for (offset, code) in [(0, query.as_slice()), (24, &add_ref), (40, &release)] {
            std::ptr::copy_nonoverlapping(
                code.as_ptr(),
                memory.as_mut_ptr().add(offset),
                code.len(),
            );
        }
        (object as *mut [u32; 2]).write([table, 1]);
        (table as *mut [u32; 3]).write([address, address + 24, address + 40]);
        (output as *mut [u32; 2]).write([0, 0xfeed_beef]);
        let call = |name, args: &[u32]| dispatch(runtime, name, args).unwrap();
        assert_eq!(call("RoGetErrorReportingFlags", &[output]), (1, 0));
        assert_eq!((output as *const [u32; 2]).read(), [4, 0xfeed_beef]);
        assert_eq!(call("RoSetErrorReportingFlags", &[9]), (1, 0));
        assert_eq!(call("RoSetErrorReportingFlags", &[16]), (1, INVALID_ARG));
        assert_eq!(call("RoGetErrorReportingFlags", &[0]), (1, POINTER));
        let flags = std::thread::spawn(|| {
            let mut flags = 0;
            assert_eq!(mead_winapi::ole::RoGetErrorReportingFlags(&mut flags), 0);
            flags
        })
        .join()
        .unwrap();
        assert_eq!(flags, 9);
        assert_eq!(call("RoSetErrorReportingFlags", &[4]), (1, 0));

        assert_eq!(call("SetErrorInfo", &[0, object]), (2, 0));
        assert_eq!(((object + 4) as *const u32).read(), 2);
        assert_eq!(call("GetRestrictedErrorInfo", &[output]), (1, 0));
        assert_eq!((output as *const [u32; 2]).read(), [object, 0xfeed_beef]);
        assert_eq!(((object + 4) as *const u32).read(), 2);
        invoke(runtime, 2, &[object]).unwrap();
        assert_eq!(call("GetErrorInfo", &[0, output]), (2, 1));
        assert_eq!((output as *const [u32; 2]).read(), [0, 0xfeed_beef]);
        assert_eq!(call("SetRestrictedErrorInfo", &[object]), (1, 0));
        assert_eq!(((object + 4) as *const u32).read(), 2);
        assert_eq!(call("RoClearError", &[]), (0, 0));
        assert_eq!(((object + 4) as *const u32).read(), 1);
        assert_eq!(call("GetRestrictedErrorInfo", &[output]), (1, 1));
        let denied = 0x8007_0005;
        assert_eq!(
            call("RoGetMatchingRestrictedErrorInfo", &[denied, output]),
            (2, 0)
        );
        let first = (output as *const u32).read();
        assert_ne!(first, 0);
        assert_eq!(
            call("RoGetMatchingRestrictedErrorInfo", &[denied, output]),
            (2, 0)
        );
        assert_eq!((output as *const [u32; 2]).read(), [first, 0xfeed_beef]);
        assert_eq!(invoke(runtime, 2, &[first]).unwrap(), 2);
        let invalid = 0x8007_0057;
        assert_eq!(
            call("RoGetMatchingRestrictedErrorInfo", &[invalid, output]),
            (2, 0)
        );
        let second = (output as *const u32).read();
        assert_ne!(second, first);
        assert_eq!(reported_status(runtime, second).unwrap(), Some(invalid));
        assert_eq!(invoke(runtime, 2, &[first]).unwrap(), 0);
        assert_eq!(call("GetErrorInfo", &[0, output]), (2, 0));
        assert_eq!((output as *const u32).read(), second + 4);
        assert_eq!(invoke(runtime, 2, &[second + 4]).unwrap(), 1);
        assert_eq!(call("RoReportUnhandledError", &[0]), (1, POINTER));
        assert_eq!(call("RoReportUnhandledError", &[second]), (1, 0));
        assert_eq!(call("GetRestrictedErrorInfo", &[output]), (1, 0));
        assert_eq!((output as *const u32).read(), second);
        assert_eq!(invoke(runtime, 2, &[second]).unwrap(), 1);
        assert_eq!(invoke(runtime, 2, &[second]).unwrap(), 0);
        let text = address + 92;
        (text as *mut [u16; 4]).write([65, 66, 67, 0]);
        assert!(mead_winapi::ole::CoInitializeEx(std::ptr::null_mut(), 2) >= 0);
        assert_eq!(call("RoOriginateErrorW", &[denied, 2, text]), (3, 1));
        assert_eq!(call("GetRestrictedErrorInfo", &[output]), (1, 0));
        let reported = (output as *const u32).read();
        assert_eq!(
            invoke(runtime, 3, &[reported, output, output + 4, 0, 0]).unwrap(),
            0
        );
        let bstr = (output as *const u32).read();
        assert_ne!(bstr, 0);
        assert_eq!((bstr as *const [u16; 3]).read(), [65, 66, 0]);
        assert_eq!(((output + 4) as *const u32).read(), denied);
        free_bstr(&runtime.allocations, bstr);
        assert_eq!(invoke(runtime, 2, &[reported]).unwrap(), 0);

        assert_eq!(call("WindowsCreateString", &[text, 3, output]), (3, 0));
        let hstring = (output as *const u32).read();
        assert_eq!(call("WindowsGetStringLen", &[hstring]), (1, 3));
        assert_eq!(call("WindowsIsStringEmpty", &[hstring]), (1, 0));
        assert_eq!(call("WindowsIsStringEmpty", &[0]), (1, 1));
        assert_eq!(call("WindowsDuplicateString", &[hstring, output]), (2, 0));
        assert_eq!((output as *const u32).read(), hstring);
        assert_eq!(call("WindowsDeleteString", &[hstring]), (1, 0));
        let (count, raw) = call("WindowsGetStringRawBuffer", &[hstring, output]);
        assert_eq!(count, 2);
        assert_eq!((output as *const u32).read(), 3);
        assert_eq!((raw as *const [u16; 4]).read(), [65, 66, 67, 0]);
        let (_, empty) = call("WindowsGetStringRawBuffer", &[0, output]);
        assert_ne!(empty, 0);
        assert_eq!((empty as *const u16).read(), 0);
        assert_eq!((output as *const u32).read(), 0);
        (text as *mut [u16; 4]).write([65, 0, 67, 0]);
        assert_eq!(
            call(
                "WindowsCreateStringReference",
                &[text, 3, address + 104, output]
            ),
            (4, 0)
        );
        assert_eq!(
            call("WindowsStringHasEmbeddedNull", &[address + 104, output]),
            (2, 0)
        );
        assert_eq!((output as *const u32).read(), 1);
        assert_eq!(
            call("WindowsDuplicateString", &[address + 104, output]),
            (2, 0)
        );
        let copied = (output as *const u32).read();
        assert_ne!(copied, address + 104);
        (text as *mut u16).write(90);
        let (_, copied_raw) = call("WindowsGetStringRawBuffer", &[copied, 0]);
        assert_eq!((copied_raw as *const [u16; 4]).read(), [65, 0, 67, 0]);
        // Copy the debugger's requested bytes from the target to its output buffer.
        let reader = [
            0x56, 0x57, // push esi; push edi
            0x8b, 0x74, 0x24, 0x10, // mov esi, [esp+16] (target)
            0x8b, 0x4c, 0x24, 0x14, // mov ecx, [esp+20] (size)
            0x8b, 0x7c, 0x24, 0x18, // mov edi, [esp+24] (buffer)
            0xf3, 0xa4, // rep movsb
            0x5f, 0x5e, 0x31, 0xc0, 0xc2, 0x10, 0x00,
        ];
        let mut reader_code = ExecutableMapping::allocate_x86(reader.len(), 0).unwrap();
        std::ptr::copy_nonoverlapping(reader.as_ptr(), reader_code.as_mut_ptr(), reader.len());
        let callback = reader_code.base() as u32;
        assert_eq!(call("WindowsInspectString", &[copied, 0x014c, callback, 0, output, output + 4]), (6, 0));
        assert_eq!((output as *const [u32; 2]).read_unaligned(), [3, copied_raw]);
        assert_eq!(call("WindowsInspectString", &[copied, 0x8664, callback, 0, output, output + 4]), (6, INVALID_ARG));
        assert_eq!((output as *const [u32; 2]).read_unaligned(), [0, 0]);
        for (name, expected) in [
            ("WindowsTrimStringStart", [0, 67, 0]),
            ("WindowsTrimStringEnd", [65, 0, 0]),
        ] {
            assert_eq!(call(name, &[copied, hstring, output]), (3, 0));
            let trimmed = (output as *const u32).read();
            let (_, raw) = call("WindowsGetStringRawBuffer", &[trimmed, output]);
            assert_eq!((output as *const u32).read(), 2);
            assert_eq!((raw as *const [u16; 3]).read(), expected);
            assert_eq!(call("WindowsDeleteString", &[trimmed]), (1, 0));
            assert_eq!(call(name, &[hstring, hstring, output]), (3, 0));
            assert_eq!((output as *const u32).read(), 0);
            assert_eq!(call(name, &[hstring, 0, output]), (3, INVALID_ARG));
        }
        assert_eq!(
            call("WindowsCompareStringOrdinal", &[copied, hstring, output]),
            (3, 0)
        );
        assert_eq!((output as *const i32).read(), -1);
        assert_eq!(
            call("WindowsConcatString", &[copied, hstring, output]),
            (3, 0)
        );
        let combined = (output as *const u32).read();
        let (_, combined_raw) = call("WindowsGetStringRawBuffer", &[combined, output]);
        assert_eq!((output as *const u32).read(), 6);
        assert_eq!(
            (combined_raw as *const [u16; 7]).read(),
            [65, 0, 67, 65, 66, 67, 0]
        );
        assert_eq!(
            call(
                "WindowsSubstringWithSpecifiedLength",
                &[combined, 1, 3, output]
            ),
            (4, 0)
        );
        let slice = (output as *const u32).read();
        let (_, raw) = call("WindowsGetStringRawBuffer", &[slice, output]);
        assert_eq!((output as *const u32).read(), 3);
        assert_eq!((raw as *const [u16; 4]).read(), [0, 67, 65, 0]);
        assert_eq!(call("WindowsDeleteString", &[slice]), (1, 0));
        assert_eq!(call("WindowsSubstring", &[combined, 6, output]), (3, 0));
        assert_eq!((output as *const u32).read(), 0);
        assert_eq!(
            call("WindowsSubstring", &[combined, 7, output]),
            (3, 0x8000_000b)
        );
        assert_eq!(
            call(
                "WindowsSubstringWithSpecifiedLength",
                &[combined, 6, 1, output]
            ),
            (4, 0x8000_000b)
        );
        assert_eq!(
            call(
                "WindowsSubstringWithSpecifiedLength",
                &[combined, 1, u32::MAX, output]
            ),
            (4, INVALID_ARG)
        );
        assert_eq!(
            call("WindowsReplaceString", &[combined, copied, hstring, output]),
            (4, 0)
        );
        let replaced = (output as *const u32).read();
        let (_, raw) = call("WindowsGetStringRawBuffer", &[replaced, output]);
        assert_eq!((output as *const u32).read(), 6);
        assert_eq!((raw as *const [u16; 7]).read(), [65, 66, 67, 65, 66, 67, 0]);
        assert_eq!(
            call("WindowsReplaceString", &[replaced, hstring, 0, output]),
            (4, 0)
        );
        assert_eq!((output as *const u32).read(), 0);
        assert_eq!(
            call("WindowsReplaceString", &[replaced, 0, hstring, output]),
            (4, INVALID_ARG)
        );
        assert_eq!(call("WindowsDeleteString", &[replaced]), (1, 0));
        assert_eq!(call("WindowsDeleteString", &[combined]), (1, 0));
        assert_eq!(call("WindowsDeleteString", &[copied]), (1, 0));
        assert_eq!(call("RoOriginateError", &[denied, hstring]), (2, 1));
        assert_eq!(call("WindowsDeleteString", &[hstring]), (1, 0));
        assert!(!runtime.allocations.lock().unwrap().contains_key(&hstring));
        assert_eq!(call("GetRestrictedErrorInfo", &[output]), (1, 0));
        let reported = (output as *const u32).read();
        assert_eq!(invoke(runtime, 3, &[reported, output, 0, 0, 0]).unwrap(), 0);
        let bstr = (output as *const u32).read();
        assert_ne!(bstr, 0);
        assert_eq!((bstr as *const [u16; 4]).read(), [65, 66, 67, 0]);
        free_bstr(&runtime.allocations, bstr);
        assert_eq!(invoke(runtime, 2, &[reported]).unwrap(), 0);
        (text as *mut [u16; 4]).write([65, 66, 67, 0]);
        assert_eq!(call("RoOriginateErrorW", &[denied, 2, text]), (3, 1));
        let frame = address + 104;
        (frame as *mut [u32; 2]).write([0, 0x5678]);
        assert_eq!(
            capture(runtime, denied, 0x1234, frame, frame, frame + 8).unwrap(),
            0
        );
        assert_eq!(
            call("RoTransformErrorW", &[denied, invalid, 3, text]),
            (4, 1)
        );
        assert_eq!(call("GetRestrictedErrorInfo", &[output]), (1, 0));
        let transformed = (output as *const u32).read();
        assert_eq!(
            runtime
                .error_contexts
                .lock()
                .unwrap()
                .get(&transformed)
                .unwrap(),
            &[0x1234, 0x5678]
        );
        assert_eq!(
            invoke(runtime, 3, &[transformed, output, 0, output + 4, 0]).unwrap(),
            0
        );
        let [description, restricted] = (output as *const [u32; 2]).read();
        assert_eq!(
            reported_status(runtime, transformed).unwrap(),
            Some(invalid)
        );
        assert_ne!(description, 0);
        assert_ne!(restricted, 0);
        assert_eq!((description as *const [u16; 4]).read(), [65, 66, 67, 0]);
        assert_eq!((restricted as *const [u16; 3]).read(), [65, 66, 0]);
        free_bstr(&runtime.allocations, description);
        free_bstr(&runtime.allocations, restricted);
        assert_eq!(invoke(runtime, 2, &[transformed]).unwrap(), 0);

        assert_eq!(
            call("WindowsPreallocateStringBuffer", &[2, output, output + 4]),
            (3, 0)
        );
        let [data, buffer] = (output as *const [u32; 2]).read();
        (data as *mut [u16; 3]).write([65, 0, 90]);
        assert_eq!(
            call("WindowsPromoteStringBuffer", &[buffer, output]),
            (2, INVALID_ARG)
        );
        (data as *mut u16).add(2).write(0);
        assert_eq!(
            call("WindowsPromoteStringBuffer", &[buffer, output]),
            (2, 0)
        );
        let promoted = (output as *const u32).read();
        assert_eq!(call("WindowsGetStringRawBuffer", &[promoted, 0]), (2, data));
        assert_eq!(call("WindowsGetStringLen", &[promoted]), (1, 2));
        assert_eq!(
            call("WindowsDeleteStringBuffer", &[buffer]),
            (1, INVALID_ARG)
        );
        assert_eq!(call("WindowsDeleteString", &[promoted]), (1, 0));
        assert_eq!(
            call("WindowsPreallocateStringBuffer", &[2, output, output + 4]),
            (3, 0)
        );
        let buffer = ((output + 4) as *const u32).read();
        assert_eq!(call("WindowsDeleteStringBuffer", &[buffer]), (1, 0));
        assert_eq!(
            call("WindowsPromoteStringBuffer", &[buffer, output]),
            (2, INVALID_ARG)
        );
        mead_winapi::ole::CoUninitialize();
    }
}
