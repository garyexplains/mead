//! ntdll file-I/O surface.
//!
//! Native Windows Rust standard library opens the console through
//! `NtCreateNamedPipeFile` / `NtOpenFile` and then uses `NtReadFile` /
//! `NtWriteFile` for I/O. Mead models those handles directly on host file
//! descriptors, so the guest's stdio works unchanged.
//!
//! Argument layouts follow the real x64 NT API: nine arguments
//! `(Handle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length,
//! ByteOffset, Key)` for reads and writes — the first four in registers, the
//! rest homed on the stack by the Win64 caller.

use std::io::{Read, Write};

use mead_rt as rt;

/// NTSTATUS: zero means success.
pub type NtStatus = i32;

/// `STATUS_SUCCESS`
pub const STATUS_SUCCESS: NtStatus = 0;
/// `STATUS_UNSUCCESSFUL`
pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001u32 as i32;
/// `STATUS_OBJECT_NAME_NOT_FOUND`
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034u32 as i32;
/// `STATUS_ACCESS_DENIED`
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0005u32 as i32;
/// `STATUS_INVALID_PARAMETER`
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000Du32 as i32;

/// Guest file handle for the host's standard input.
pub const HANDLE_STDIN: usize = 0x1_0001;
/// Guest file handle for the host's standard output.
pub const HANDLE_STDOUT: usize = 0x1_0002;
/// Guest file handle for the host's standard error.
pub const HANDLE_STDERR: usize = 0x1_0003;

/// Map a guest console handle to a host file descriptor.
fn host_fd(handle: usize) -> Option<i32> {
    match handle {
        HANDLE_STDIN => Some(0),
        HANDLE_STDOUT => Some(1),
        HANDLE_STDERR => Some(2),
        _ => None,
    }
}

/// `UNICODE_STRING` on x64: length, maximum length, buffer pointer.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _padding: u32,
    buffer: *const u16,
}

/// `OBJECT_ATTRIBUTES` on x64: length, root, name, attributes, security,
/// security quality of service.
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _padding: u32,
    root_directory: usize,
    object_name: *const UnicodeString,
    _attributes: u32,
    _padding2: u32,
    _security: usize,
    _security_qos: usize,
}

/// The guest-visible name from an `OBJECT_ATTRIBUTES`, or `None`.
unsafe fn object_name(attributes: *const u8) -> Option<String> {
    if attributes.is_null() {
        return None;
    }
    let attributes = attributes.cast::<ObjectAttributes>();
    let name = unsafe { (*attributes).object_name };
    if name.is_null() {
        return None;
    }
    let name = unsafe { &*name };
    if name.buffer.is_null() || name.length == 0 {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(name.buffer, (name.length / 2) as usize) };
    let text = String::from_utf16_lossy(units);
    // NT paths arrive with the `\??\` device prefix; strip it for matching.
    Some(
        text.trim_start_matches("\\??\\")
            .trim_start_matches("\\\\?\\")
            .to_string(),
    )
}

/// Fill an `IO_STATUS_BLOCK` (Status dword, Information usize at +8).
unsafe fn write_io_status(io_status: *mut u8, status: NtStatus, information: usize) {
    if io_status.is_null() {
        return;
    }
    unsafe {
        io_status.cast::<i32>().write(status);
        io_status.add(8).cast::<usize>().write(information);
    }
}

/// `NtCreateNamedPipeFile` — the guest creates the console pipe this way.
///
/// Real signature (16 args): `(FileHandle, DesiredAccess, ObjectAttributes,
/// IoStatusBlock, ShareAccess, CreateDisposition, CreateOptions,
/// NamedPipeType, ReadMode, CompletionMode, MaximumInstances, InboundQuota,
/// OutboundQuota, DefaultTimeout, EaList, EaListLength)`. Mead recognizes the
/// console names and hands back the matching pseudo handle.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtCreateNamedPipeFile(
    file_handle: *mut usize,
    desired_access: u32,
    object_attributes: *const u8,
    io_status: *mut u8,
    _share_access: u32,
    _create_disposition: u32,
    _create_options: u32,
    _named_pipe_type: u32,
    _read_mode: u32,
    _completion_mode: u32,
    _maximum_instances: u32,
    _inbound_quota: u32,
    _outbound_quota: u32,
    _default_timeout: *mut i64,
    _ea_list: *mut u8,
    _ea_list_length: u32,
) -> NtStatus {
    if file_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let name = unsafe { object_name(object_attributes) }.unwrap_or_default();
    let writing = desired_access & 0x4000_0000 != 0; // GENERIC_WRITE
    let handle = if writing { HANDLE_STDOUT } else { HANDLE_STDIN };
    unsafe { file_handle.write(handle) };
    unsafe { write_io_status(io_status, STATUS_SUCCESS, 0) };
    rt::log(format_args!(
        "ntdll!NtCreateNamedPipeFile(name={name:?}, access=0x{desired_access:X}) -> 0x{handle:X}"
    ));
    STATUS_SUCCESS
}

/// `NtOpenFile` — used for `CONIN$` / `CONOUT$` and ordinary files.
///
/// Real signature (9 args): `(FileHandle, DesiredAccess, ObjectAttributes,
/// IoStatusBlock, ShareAccess, CreateDisposition, CreateOptions, EaBuffer,
/// EaLength)`. The console names map to the standard streams; other names are
/// not backed by storage yet and fail with `STATUS_OBJECT_NAME_NOT_FOUND`,
/// exactly like a missing path on Windows.
pub unsafe extern "win64" fn NtOpenFile(
    file_handle: *mut usize,
    desired_access: u32,
    object_attributes: *const u8,
    io_status: *mut u8,
    _share_access: u32,
    _create_disposition: u32,
    _create_options: u32,
    _ea_buffer: *mut u8,
    _ea_length: u32,
) -> NtStatus {
    if file_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let name = unsafe { object_name(object_attributes) }.unwrap_or_default();
    let handle = match name.to_ascii_uppercase().as_str() {
        "CONIN$" | "\\DEVICE\\CONDRV\\CONIN$" | "CONSOLE" => HANDLE_STDIN,
        "CONOUT$" | "\\DEVICE\\CONDRV\\CONOUT$" | "CONSOLE-OUT" => HANDLE_STDOUT,
        _ => {
            rt::log(format_args!("ntdll!NtOpenFile({name:?}) -> not found"));
            unsafe { write_io_status(io_status, STATUS_OBJECT_NAME_NOT_FOUND, 0) };
            rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    };
    let _ = desired_access;
    unsafe { file_handle.write(handle) };
    unsafe { write_io_status(io_status, STATUS_SUCCESS, 0) };
    rt::log(format_args!("ntdll!NtOpenFile({name:?}) -> 0x{handle:X}"));
    STATUS_SUCCESS
}

/// `NtWriteFile` — write guest bytes to the host descriptor.
///
/// Real signature (9 args). Rust's standard library on Windows reaches this
/// for console I/O; a wrong layout here silently turns a real write into a
/// zero-length one (the `ApcContext` landing in the length slot).
pub unsafe extern "win64" fn NtWriteFile(
    file_handle: usize,
    _event: usize,
    _apc_routine: usize,
    _apc_context: usize,
    io_status: *mut u8,
    buffer: *const u8,
    length: u32,
    _byte_offset: *mut i64,
    _key: *mut u32,
) -> NtStatus {
    if buffer.is_null() {
        unsafe { write_io_status(io_status, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer, length as usize) };
    let result = match host_fd(file_handle) {
        Some(2) => std::io::stderr().write_all(bytes),
        Some(_) => std::io::stdout().write_all(bytes),
        None => {
            rt::log(format_args!(
                "ntdll!NtWriteFile(handle 0x{file_handle:X}) unknown handle"
            ));
            unsafe { write_io_status(io_status, STATUS_UNSUCCESSFUL, 0) };
            return STATUS_UNSUCCESSFUL;
        }
    };
    match result {
        Ok(()) => {
            unsafe { write_io_status(io_status, STATUS_SUCCESS, length as usize) };
            STATUS_SUCCESS
        }
        Err(err) => {
            rt::log(format_args!(
                "ntdll!NtWriteFile(fd={}) failed: {err}",
                host_fd(file_handle).unwrap_or(-1)
            ));
            unsafe { write_io_status(io_status, STATUS_UNSUCCESSFUL, 0) };
            STATUS_UNSUCCESSFUL
        }
    }
}

/// `NtReadFile` — read guest bytes from the host descriptor.
///
/// Real signature (9 args), mirroring `NtWriteFile`.
pub unsafe extern "win64" fn NtReadFile(
    file_handle: usize,
    _event: usize,
    _apc_routine: usize,
    _apc_context: usize,
    io_status: *mut u8,
    buffer: *mut u8,
    length: u32,
    _byte_offset: *mut i64,
    _key: *mut u32,
) -> NtStatus {
    if buffer.is_null() || host_fd(file_handle) != Some(0) {
        unsafe { write_io_status(io_status, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    let target = unsafe { std::slice::from_raw_parts_mut(buffer, length as usize) };
    match std::io::stdin().read(target) {
        Ok(count) => {
            unsafe { write_io_status(io_status, STATUS_SUCCESS, count) };
            STATUS_SUCCESS
        }
        Err(err) => {
            rt::log(format_args!("ntdll!NtReadFile failed: {err}"));
            unsafe { write_io_status(io_status, STATUS_UNSUCCESSFUL, 0) };
            STATUS_UNSUCCESSFUL
        }
    }
}

/// `RtlNtStatusToDosError` — map an NTSTATUS to a Win32 error code.
pub extern "win64" fn RtlNtStatusToDosError(status: NtStatus) -> u32 {
    match status {
        STATUS_SUCCESS => 0,
        STATUS_OBJECT_NAME_NOT_FOUND => 2,
        STATUS_ACCESS_DENIED => 5,
        STATUS_INVALID_PARAMETER => 87,
        _ => 1, // ERROR_INVALID_FUNCTION as the generic fallback
    }
}
