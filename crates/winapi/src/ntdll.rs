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

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlGetDeviceFamilyInfoEnum(
    version: *mut u64, family: *mut u32, form: *mut u32,
) {
    if !version.is_null() {
        let winver = u64::from(crate::kernel32::GetVersion());
        let packed = ((winver & 0xff) << 48) | (((winver >> 8) & 0xff) << 32)
            | ((winver >> 16) << 16);
        unsafe { version.write_unaligned(packed) };
    }
    if !family.is_null() {
        unsafe { family.write_unaligned(3) }; // DEVICEFAMILYINFOENUM_DESKTOP
    }
    if !form.is_null() {
        unsafe { form.write_unaligned(3) }; // DEVICEFAMILYDEVICEFORM_DESKTOP
    }
}

pub unsafe extern "win64" fn RtlGetVersion(info: *mut u8) -> NtStatus {
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let size = unsafe { info.cast::<u32>().read_unaligned() };
    if !matches!(size, 276 | 284) {
        return STATUS_INVALID_PARAMETER;
    }
    let previous = rt::guest_last_error();
    let result = crate::kernel32::GetVersionExW(info);
    rt::set_guest_last_error(previous);
    if result != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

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
pub struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _padding: u32,
    buffer: *const u16,
}

type UnicodeBuffers = std::collections::HashMap<usize, Box<[u16]>>;
static UNICODE_BUFFERS: std::sync::LazyLock<std::sync::Mutex<UnicodeBuffers>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(UnicodeBuffers::new()));

fn allocate_unicode_string(text: &str) -> Option<UnicodeString> {
    let units: Box<[u16]> = text.encode_utf16().chain([0]).collect();
    let maximum_length = u16::try_from(units.len().checked_mul(2)?).ok()?;
    let buffer = units.as_ptr();
    UNICODE_BUFFERS.lock().unwrap().insert(buffer as usize, units);
    Some(UnicodeString {
        length: maximum_length - 2,
        maximum_length,
        _padding: 0,
        buffer,
    })
}

pub(crate) fn free_unicode_buffer(pointer: usize) -> bool {
    UNICODE_BUFFERS.lock().unwrap().remove(&pointer).is_some()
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

#[cfg(target_os = "linux")]
pub unsafe fn query_file_attributes(
    attributes: *const u8, output: *mut u8, full: bool, guest_x86: bool,
) -> NtStatus {
    if attributes.is_null() || output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let length = unsafe { attributes.cast::<u32>().read_unaligned() };
    let (root, name, buffer_offset) = if guest_x86 && length == 24 {
        unsafe {
            (attributes.add(4).cast::<u32>().read_unaligned() as usize,
             attributes.add(8).cast::<u32>().read_unaligned() as usize, 4)
        }
    } else if !guest_x86 && length == 48 {
        unsafe {
            (attributes.add(8).cast::<usize>().read_unaligned(),
             attributes.add(16).cast::<usize>().read_unaligned(), 8)
        }
    } else {
        return STATUS_INVALID_PARAMETER;
    };
    if name == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = name as *const u8;
    let length = unsafe { name.cast::<u16>().read_unaligned() };
    let maximum = unsafe { name.add(2).cast::<u16>().read_unaligned() };
    if length == 0 || length % 2 != 0 || length > maximum {
        return STATUS_INVALID_PARAMETER;
    }
    let buffer = unsafe {
        if guest_x86 {
            name.add(buffer_offset).cast::<u32>().read_unaligned() as usize
        } else {
            name.add(buffer_offset).cast::<usize>().read_unaligned()
        }
    } as *const u16;
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units: Vec<u16> = (0..usize::from(length / 2))
        .map(|index| unsafe { buffer.add(index).read_unaligned() })
        .collect();
    let name = String::from_utf16_lossy(&units);
    let path = if root == 0 { name.strip_prefix("\\??\\").unwrap_or(&name) } else { &name };
    let fields = match crate::storage::nt_path_information(root, path) {
        Ok(fields) => fields,
        Err(status) => return status,
    };
    unsafe {
        if full {
            output.cast::<[u64; 7]>().write_unaligned(fields);
        } else {
            let [created, accessed, modified, changed, _, _, attributes] = fields;
            output.cast::<[u64; 5]>().write_unaligned([created, accessed, modified, changed, attributes]);
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryAttributesFile(attributes: *const u8, output: *mut u8) -> NtStatus {
    unsafe { query_file_attributes(attributes, output, false, false) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryFullAttributesFile(attributes: *const u8, output: *mut u8) -> NtStatus {
    unsafe { query_file_attributes(attributes, output, true, false) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nt_path_attribute_queries_report_basic_and_full_metadata() {
    let path: Vec<u16> = "\\??\\/proc/self/exe".encode_utf16().collect();
    let byte_length = (path.len() * 2) as u16;
    let name = UnicodeString {
        length: byte_length,
        maximum_length: byte_length,
        _padding: 0,
        buffer: path.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        _padding: 0,
        root_directory: 0,
        object_name: &name,
        _attributes: 0x40, // OBJ_CASE_INSENSITIVE
        _padding2: 0,
        _security: 0,
        _security_qos: 0,
    };
    let attributes = std::ptr::from_ref(&attributes).cast();
    let mut basic = [0u64; 5];
    let mut full = [0u64; 7];
    assert_eq!(unsafe { NtQueryAttributesFile(attributes, basic.as_mut_ptr().cast()) }, 0);
    assert_eq!(unsafe { NtQueryFullAttributesFile(attributes, full.as_mut_ptr().cast()) }, 0);
    assert_eq!(basic[..4], full[..4]);
    assert_eq!(basic[4], full[6]);
    assert_eq!(full[5], std::fs::metadata("/proc/self/exe").unwrap().len());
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

thread_local! {
    static THREAD_ERROR_MODE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[test]
fn thread_error_mode_translates_flags_and_is_thread_local() {
    use crate::kernel32 as k;
    let mut old = u32::MAX;
    assert_eq!(unsafe { k::SetThreadErrorMode(0x8001, &mut old) }, 1);
    assert_eq!(old, 0);
    assert_eq!(RtlGetThreadErrorMode(), 0x50);
    assert_eq!(std::thread::spawn(|| k::GetThreadErrorMode()).join().unwrap(), 0);
    assert_eq!(unsafe { k::SetThreadErrorMode(4, &mut old) }, 0);
    assert_eq!(old, 0);
    assert_eq!(k::GetThreadErrorMode(), 0x8001);
    assert_eq!(unsafe { RtlSetThreadErrorMode(0x20, &mut old) }, STATUS_SUCCESS);
    assert_eq!(old, 0x50);
    assert_eq!(k::GetThreadErrorMode(), 2);
    assert_eq!(unsafe { k::SetThreadErrorMode(0, std::ptr::null_mut()) }, 1);
}

pub extern "win64" fn RtlGetThreadErrorMode() -> u32 {
    THREAD_ERROR_MODE.get()
}

pub unsafe extern "win64" fn RtlSetThreadErrorMode(mode: u32, old: *mut u32) -> NtStatus {
    if mode & !0x70 != 0 {
        return 0xc000_00efu32 as i32; // STATUS_INVALID_PARAMETER_1
    }
    let previous = THREAD_ERROR_MODE.replace(mode);
    if !old.is_null() {
        unsafe { old.write_unaligned(previous) };
    }
    STATUS_SUCCESS
}

/// `RtlNtStatusToDosError` — map an NTSTATUS to a Win32 error code.
pub extern "win64" fn RtlNtStatusToDosError(status: NtStatus) -> u32 {
    let mut status = status as u32;
    if status & 0x2000_0000 != 0 {
        return status; // Customer-defined values are preserved.
    }
    if status >> 28 == 0xd {
        status &= !0x1000_0000;
    }
    if matches!(status >> 16, 0xc001 | 0x8007 | 0xc007) {
        return status & 0xffff; // Embedded Win32 or legacy facility error.
    }
    match status {
        0 => 0,
        0x102 => 1460, // STATUS_TIMEOUT
        0x103 => 997,  // STATUS_PENDING
        0x8000_0005 => 234, // STATUS_BUFFER_OVERFLOW
        0x8000_0006 => 18,  // STATUS_NO_MORE_FILES
        0xc000_0001 => 31,  // STATUS_UNSUCCESSFUL
        0xc000_0004 => 24, // STATUS_INFO_LENGTH_MISMATCH
        0xc000_0008 => 6,   // STATUS_INVALID_HANDLE
        0xc000_000d => 87,  // STATUS_INVALID_PARAMETER
        0xc000_000f => 2, // STATUS_NO_SUCH_FILE
        0xc000_0011 => 38,  // STATUS_END_OF_FILE
        0xc000_0022 => 5,   // STATUS_ACCESS_DENIED
        0xc000_0034 => 2,   // STATUS_OBJECT_NAME_NOT_FOUND
        0xc000_009a => 1450, // STATUS_INSUFFICIENT_RESOURCES
        0xc000_00b0 => 233, // STATUS_PIPE_DISCONNECTED
        0xc000_00b1 => 232, // STATUS_PIPE_CLOSING
        0xc000_00b2 => 535, // STATUS_PIPE_CONNECTED
        0xc000_00b3 => 536, // STATUS_PIPE_LISTENING
        0xc000_00b4 => 230, // STATUS_INVALID_READ_MODE
        0xc000_00b5 => 121, // STATUS_IO_TIMEOUT
        0xc000_0103 => 267, // STATUS_NOT_A_DIRECTORY
        0xc000_0120 => 995, // STATUS_CANCELLED
        0xc000_014b => 109, // STATUS_PIPE_BROKEN
        0xc000_0185 => 1117, // STATUS_IO_DEVICE_ERROR
        _ => 317, // ERROR_MR_MID_NOT_FOUND
    }
}

#[test]
fn converts_native_and_embedded_pipe_errors() {
    assert_eq!(RtlNtStatusToDosError(0xc000_014bu32 as i32), 109);
    assert_eq!(RtlNtStatusToDosError(0xc007_0006u32 as i32), 6);
    assert_eq!(RtlNtStatusToDosError(0xd000_0120u32 as i32), 995);
    assert_eq!(RtlNtStatusToDosError(0xe000_0001u32 as i32), 0xe000_0001);
}

// --- cmd.exe ntdll surface --------------------------------------------------

pub extern "win64" fn NtClose(handle: usize) -> NtStatus {
    #[cfg(target_os = "linux")]
    if crate::kernel32::strict_handle_check_enabled() {
        let _ = crate::storage::close_guest_handle(handle);
        return STATUS_SUCCESS;
    }
    let _ = crate::storage::CloseHandle(handle);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtOpenProcessToken(
    _process: usize,
    _desired_access: u32,
    token_handle: *mut usize,
) -> NtStatus {
    let previous_error = rt::guest_last_error();
    let result = unsafe { crate::kernel32::OpenProcessToken(_process, _desired_access, token_handle) };
    let status = if result != 0 {
        STATUS_SUCCESS
    } else if rt::guest_last_error() == 6 {
        0xc000_0008_u32 as i32 // STATUS_INVALID_HANDLE
    } else {
        STATUS_INVALID_PARAMETER
    };
    rt::set_guest_last_error(previous_error);
    status
}

#[cfg(target_os = "linux")]
unsafe fn valid_open_object_attributes(attributes: *const u8) -> bool {
    attributes.is_null()
        || !(unsafe { attributes.cast::<u32>().read_unaligned() } < 48
            || unsafe { attributes.add(8).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(16).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(24).cast::<u32>().read_unaligned() } != 0
            || unsafe { attributes.add(32).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(40).cast::<usize>().read_unaligned() } != 0)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenProcess(
    output: *mut usize, access: u32, attributes: *const u8, client_id: *const usize,
) -> NtStatus {
    if output.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if !unsafe { valid_open_object_attributes(attributes) } {
        return STATUS_INVALID_PARAMETER;
    }
    let pid = unsafe { client_id.read_unaligned() };
    let Ok(pid) = u32::try_from(pid) else { return 0xc000_000bu32 as i32 };
    if pid == 0 {
        return 0xc000_000bu32 as i32; // STATUS_INVALID_CID
    }
    match crate::kernel32::open_query_process(pid, access) {
        Ok(handle) => {
            unsafe { output.write_unaligned(handle) };
            STATUS_SUCCESS
        }
        Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        Err(8) => 0xc000_0017u32 as i32, // STATUS_NO_MEMORY
        Err(_) => 0xc000_000bu32 as i32, // STATUS_INVALID_CID
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenThread(
    output: *mut usize, access: u32, attributes: *const u8, client_id: *const usize,
) -> NtStatus {
    if output.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if !unsafe { valid_open_object_attributes(attributes) } {
        return STATUS_INVALID_PARAMETER;
    }
    let pid = unsafe { client_id.read_unaligned() };
    let tid = unsafe { client_id.add(1).read_unaligned() };
    match crate::kernel32::open_child_thread(pid, tid, access) {
        Ok(handle) => {
            unsafe { output.write_unaligned(handle) };
            STATUS_SUCCESS
        }
        Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        Err(_) => 0xc000_000bu32 as i32, // STATUS_INVALID_CID
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtSetInformationThread(
    thread: usize, class: u32, information: *const u8, length: u32,
) -> NtStatus {
    const THREAD_IMPERSONATION_TOKEN: u32 = 5;
    if class != THREAD_IMPERSONATION_TOKEN {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if length as usize != std::mem::size_of::<usize>() {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let thread = if thread == (-2isize) as usize { crate::kernel32::CURRENT_THREAD } else { thread };
    let token = unsafe { information.cast::<usize>().read_unaligned() };
    let previous = rt::guest_last_error();
    let result = unsafe { crate::kernel32::linux_tokens::SetThreadToken(&thread, token) };
    let status = match (result, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        (_, 6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
        (_, 50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
        (_, 109) => 0xc000_014bu32 as i32, // STATUS_PIPE_BROKEN
        (_, 1349) => 0xc000_00a8u32 as i32, // STATUS_BAD_TOKEN_TYPE
        _ => STATUS_INVALID_PARAMETER,
    };
    rt::set_guest_last_error(previous);
    status
}

pub unsafe extern "win64" fn NtOpenThreadToken(
    _thread: usize,
    _desired_access: u32,
    _open_as_self: u32,
    token_handle: *mut usize,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    {
        let previous = rt::guest_last_error();
        let result = unsafe {
            crate::kernel32::linux_tokens::OpenThreadToken(
                _thread, _desired_access, _open_as_self as i32, token_handle,
            )
        };
        let status = match (result, rt::guest_last_error()) {
            (1, _) => STATUS_SUCCESS,
            (_, 5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
            (_, 6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
            (_, 1008) => 0xc000_007cu32 as i32, // STATUS_NO_TOKEN
            (_, 50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
            (_, 8) => 0xc000_0017u32 as i32, // STATUS_NO_MEMORY
            _ => STATUS_INVALID_PARAMETER,
        };
        rt::set_guest_last_error(previous);
        return status;
    }
    #[cfg(not(target_os = "linux"))]
    {
    if !token_handle.is_null() {
        token_handle.write(0);
    }
    0xC000_007Cu32 as i32 // STATUS_NO_TOKEN
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenProcessTokenEx(
    process: usize, access: u32, attributes: u32, token: *mut usize,
) -> NtStatus {
    if token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { token.write_unaligned(0) };
    if attributes != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { NtOpenProcessToken(process, access, token) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenThreadTokenEx(
    thread: usize, access: u32, open_as_self: u32, attributes: u32, token: *mut usize,
) -> NtStatus {
    if token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { token.write_unaligned(0) };
    if attributes != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { NtOpenThreadToken(thread, access, open_as_self, token) }
}

pub unsafe extern "win64" fn NtQueryInformationToken(
    _token: usize,
    _info_class: u32,
    info: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if matches!(_info_class, 1 | 2 | 3 | 6 | 8 | 9 | 10 | 11 | 21 | 25 | 28 | 40) {
        let previous_error = rt::guest_last_error();
        let result = unsafe { crate::kernel32::GetTokenInformation(_token, _info_class, info, info_len, return_len) };
        let status = match (result, rt::guest_last_error()) {
            (1, _) => STATUS_SUCCESS,
            (_, 122) => 0xc000_0023_u32 as i32, // STATUS_BUFFER_TOO_SMALL
            (_, 5) => 0xc000_0022_u32 as i32, // STATUS_ACCESS_DENIED
            (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
            _ => STATUS_INVALID_PARAMETER,
        };
        rt::set_guest_last_error(previous_error);
        return status;
    }
    if !return_len.is_null() {
        return_len.write(4);
    }
    if info.is_null() || info_len < 4 {
        return 0xC000_0023u32 as i32; // STATUS_BUFFER_TOO_SMALL
    }
    std::ptr::write_bytes(info, 0, info_len as usize);
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
unsafe fn query_process_string_information(
    process: usize, class: u32, info: *mut u8, capacity: u32, returned: *mut u32, guest_x86: bool,
) -> NtStatus {
    let value = match class {
        27 => crate::kernel32::process_image_name(process, 1),
        43 => crate::kernel32::process_image_name(process, 0),
        60 => crate::kernel32::process_command_line(process),
        _ => return 0xc000_0003u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    let path = match value {
        Ok(path) => path,
        Err(6) => return 0xc000_0008u32 as i32,
        Err(50) => return 0xc000_00bbu32 as i32,
        Err(_) => return 0xc000_000fu32 as i32,
    };
    let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let Ok(bytes) = u16::try_from(path.len().saturating_mul(2)) else {
        return 0xc000_0106u32 as i32; // STATUS_NAME_TOO_LONG
    };
    let header = if guest_x86 { 8 } else { 16 };
    let required = header + u32::from(bytes);
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required) };
    }
    if capacity < required {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        info.write_bytes(0, header as usize);
        info.cast::<[u16; 2]>().write_unaligned([bytes - 2, bytes]);
        let text = info.add(header as usize).cast::<u16>();
        if guest_x86 {
            info.add(4).cast::<u32>().write_unaligned(text as u32);
        } else {
            info.add(8).cast::<usize>().write_unaligned(text as usize);
        }
        std::ptr::copy_nonoverlapping(path.as_ptr(), text, path.len());
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn query_process_information_linux(
    process: usize, class: u32, info: *mut u8, capacity: u32, returned: *mut u32, guest_x86: bool,
) -> Option<NtStatus> {
    if class == 0 && !guest_x86 {
        let peb = mead_host::linux::GuestThreadEnvironment::active_peb_base();
        return Some(unsafe { query_basic_process_information(process, info, capacity, returned, false, peb) });
    }
    if matches!(class, 27 | 43 | 60) {
        return Some(unsafe { query_process_string_information(process, class, info, capacity, returned, guest_x86) });
    }
    if class == 23 { // ProcessDeviceMap
        return Some(unsafe { query_process_device_map(process, info, capacity, returned) });
    }
    let required = match class {
        2 => 48, // ProcessIoCounters
        3 => match (guest_x86, capacity) { // ProcessVmCounters
            (true, 44) => 44,
            (true, _) => 48,
            (false, 88) => 88,
            (false, _) => 96,
        },
        4 => 32, // ProcessTimes
        18 => 2, // ProcessPriorityClass
        12 | 20 | 24 => 4, // ProcessDefaultHardErrorMode, ProcessHandleCount, ProcessSessionInformation
        21 => if guest_x86 { 4 } else { 8 }, // ProcessAffinityMask
        _ => return None,
    };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required) };
    }
    if capacity != required {
        return Some(0xc000_0004u32 as i32); // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return Some(0xc000_0005u32 as i32); // STATUS_ACCESS_VIOLATION
    }
    let process = if process == usize::MAX { crate::kernel32::GetCurrentProcess() } else { process };
    let previous_error = rt::guest_last_error();
    let mut data = [0u64; 6];
    let success = unsafe {
        use crate::kernel32 as k;
        match class {
            2 => k::GetProcessIoCounters(process, &mut data),
            3 => k::write_vm_counters(process, info, required, guest_x86),
            4 => {
                let [creation, exit, kernel, user, ..] = &mut data;
                k::GetProcessTimes(process, creation, exit, kernel, user)
            }
            12 => {
                let pid = k::GetProcessId(process);
                if pid == k::GetCurrentProcessId() {
                    data[0] = u64::from(k::GetErrorMode());
                    1
                } else {
                    if pid != 0 {
                        rt::set_guest_last_error(5);
                    }
                    0
                }
            }
            18 => match k::process_priority_class(process) {
                Some((class, _)) => {
                    data[0] = u64::from(class) << 8; // Foreground is false.
                    1
                }
                None => 0,
            },
            20 | 24 => {
                let mut value = 0;
                let result = if class == 20 {
                    k::GetProcessHandleCount(process, &mut value)
                } else {
                    let pid = k::GetProcessId(process);
                    if pid == 0 { 0 } else { k::ProcessIdToSessionId(pid, &mut value) }
                };
                data[0] = u64::from(value);
                result
            }
            21 if guest_x86 => {
                let (mut mask, mut system) = (0, 0);
                let result = k::GetProcessAffinityMask32(process, &mut mask, &mut system);
                data[0] = u64::from(mask);
                result
            }
            21 => {
                let (mut mask, mut system) = (0, 0);
                let result = k::GetProcessAffinityMask(process, &mut mask, &mut system);
                data[0] = mask as u64;
                result
            }
            _ => unreachable!(),
        }
    };
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous_error);
    if success == 0 {
        return Some(match error {
            6 => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
            5 => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
            _ => 0xc000_0001u32 as i32, // STATUS_UNSUCCESSFUL
        });
    }
    if class != 3 {
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().cast::<u8>(), info, required as usize) };
    }
    Some(STATUS_SUCCESS)
}

#[cfg(target_os = "linux")]
unsafe fn query_process_device_map(
    process: usize, info: *mut u8, capacity: u32, returned: *mut u32,
) -> NtStatus {
    // The query arm is a ULONG and 32 drive-type bytes on both guest ABIs.
    const SIZE: u32 = 36;
    if !returned.is_null() {
        unsafe { returned.write_unaligned(SIZE) };
    }
    if capacity < SIZE {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    let previous_error = rt::guest_last_error();
    let pid = crate::kernel32::GetProcessId(process);
    rt::set_guest_last_error(previous_error);
    if pid == 0 {
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    }
    let mask = crate::storage::GetLogicalDrives();
    let types: [u8; 32] = std::array::from_fn(|drive| {
        // Mead drive mappings are exposed as fixed disks.
        if mask & (1 << drive) != 0 { 3 } else { 0 }
    });
    unsafe {
        info.cast::<u32>().write_unaligned(mask);
        info.add(4).cast::<[u8; 32]>().write_unaligned(types);
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn query_basic_process_information(
    process: usize, info: *mut u8, capacity: u32, returned: *mut u32,
    guest_x86: bool, current_peb: usize,
) -> NtStatus {
    let required = if guest_x86 { 24 } else { 48 };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required) };
    }
    if capacity != required {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    use crate::kernel32 as k;
    let previous = rt::guest_last_error();
    let pid = k::GetProcessId(process);
    if pid == 0 {
        rt::set_guest_last_error(previous);
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    }
    let current = k::GetCurrentProcessId();
    let (peb, exit, parent) = if pid == current {
        (current_peb, 259, unsafe { libc::getppid() } as u32)
    } else if let Some((_, peb, exit)) = k::child_basic_information(process) {
        (peb, exit, current)
    } else {
        let mut exit = 259;
        unsafe { k::GetExitCodeProcess(process, &mut exit) };
        (0, exit, 0)
    };
    let priority = match k::GetPriorityClass(process) {
        0x40 => 4,
        0x4000 => 6,
        0x8000 => 10,
        0x80 => 13,
        0x100 => 24,
        _ => 8,
    };
    let mut affinity = 0;
    if guest_x86 {
        let (mut mask, mut system) = (0, 0);
        unsafe { k::GetProcessAffinityMask32(process, &mut mask, &mut system) };
        affinity = mask as usize;
    } else {
        let mut system = 0;
        unsafe { k::GetProcessAffinityMask(process, &mut affinity, &mut system) };
    }
    rt::set_guest_last_error(previous);
    if guest_x86 {
        let peb = u32::try_from(peb).unwrap_or(0);
        unsafe { info.cast::<[u32; 6]>().write_unaligned([exit, peb, affinity as u32, priority, pid, parent]) };
    } else {
        unsafe { info.cast::<[u64; 6]>().write_unaligned([
            u64::from(exit), peb as u64, affinity as u64, u64::from(priority), u64::from(pid), u64::from(parent),
        ]) };
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQueryInformationProcess(
    _process: usize,
    _info_class: u32,
    info: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if let Some(status) = unsafe {
        query_process_information_linux(_process, _info_class, info, info_len, return_len, false)
    } {
        return status;
    }
    #[cfg(target_os = "linux")]
    if _info_class == 58 { // ProcessHandleTable
        if _process != crate::kernel32::GetCurrentProcess() {
            return if crate::kernel32::GetProcessId(_process) == 0 {
                0xc000_0008u32 as i32 // STATUS_INVALID_HANDLE
            } else {
                0xc000_0022u32 as i32 // STATUS_ACCESS_DENIED
            };
        }
        if info.is_null() && info_len >= 4 {
            return STATUS_INVALID_PARAMETER;
        }
        let handles = crate::kernel32::current_process_handle_table();
        let capacity = info_len as usize / size_of::<u32>();
        let entries = handles.len().min(capacity);
        for (index, &handle) in handles[..entries].iter().enumerate() {
            unsafe { info.cast::<u32>().add(index).write_unaligned(handle) };
        }
        if !return_len.is_null() {
            unsafe { return_len.write_unaligned((entries * size_of::<u32>()) as u32) };
        }
        return STATUS_SUCCESS;
    }
    if !info.is_null() && info_len > 0 {
        std::ptr::write_bytes(info, 0, info_len as usize);
    }
    if !return_len.is_null() {
        return_len.write(info_len);
    }
    STATUS_SUCCESS
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn native_hard_error_mode_round_trips_through_win32() {
    use crate::kernel32 as k;
    let old = k::SetErrorMode(1);
    let result = (|| {
        for x86 in [false, true] {
            let mut output = [u32::MAX; 2];
            let mut returned = 0;
            assert_eq!(unsafe {
                query_process_information_linux(
                    usize::MAX, 12, output.as_mut_ptr().cast(), 4, &mut returned, x86,
                )
            }, Some(STATUS_SUCCESS));
            assert_eq!(returned, 4);
            assert_eq!(output, [1 | (old & 4), u32::MAX]);
        }
        let mode = 0x8000u32;
        unsafe { NtSetInformationProcess(usize::MAX, 12, std::ptr::from_ref(&mode).cast(), 4) }
    })();
    let observed = k::SetErrorMode(old);
    assert_eq!(result, STATUS_SUCCESS);
    assert_eq!(observed, 0x8000 | (old & 4));
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn process_device_map_reports_configured_drive_mask_and_types() {
    let mask = crate::storage::GetLogicalDrives();
    for x86 in [false, true] {
        let mut output = [0xffu8; 40];
        let mut returned = 0;
        let query = |output: &mut [u8], returned: &mut u32| unsafe {
            query_process_information_linux(usize::MAX, 23, output.as_mut_ptr(), output.len() as u32, returned, x86)
        };
        assert_eq!(query(&mut output[..35], &mut returned), Some(0xc000_0004u32 as i32));
        assert_eq!(returned, 36);
        assert_eq!(output, [0xff; 40]);
        assert_eq!(query(&mut output, &mut returned), Some(STATUS_SUCCESS));
        assert_eq!(returned, 36);
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), mask);
        for (index, value) in output[4..36].iter().copied().enumerate() {
            assert_eq!(value, if mask & (1 << index) != 0 { 3 } else { 0 });
        }
        assert_eq!(&output[36..], &[0xff; 4]);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn basic_process_information_returns_guest_peb_and_process_identity() {
    let environment = mead_host::linux::GuestThreadEnvironment::new(0);
    let _active = environment.activate().unwrap();
    let mut result = [u64::MAX; 7];
    let mut returned = 0;
    assert_eq!(unsafe {
        NtQueryInformationProcess(usize::MAX, 0, result.as_mut_ptr().cast(), 48, &mut returned)
    }, STATUS_SUCCESS);
    assert_eq!(returned, 48);
    assert_eq!(result[0], 259);
    assert_eq!(result[1], environment.peb_base() as u64);
    assert_ne!(result[2], 0);
    assert_eq!(result[4], u64::from(crate::kernel32::GetCurrentProcessId()));
    assert_eq!(result[6], u64::MAX);
    let mut x86 = [u32::MAX; 7];
    assert_eq!(unsafe {
        query_basic_process_information(usize::MAX, x86.as_mut_ptr().cast(), 24, &mut returned, true, 0x1234_0000)
    }, STATUS_SUCCESS);
    assert_eq!(returned, 24);
    assert_eq!(x86[1], 0x1234_0000);
    assert_eq!(x86[4], result[4] as u32);
    assert_eq!(x86[6], u32::MAX);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn native_process_counters_return_real_data_and_preserve_last_error() {
    let mut data = [u64::MAX; 7];
    let mut returned = 0;
    let query = |process, class, data: &mut [u64; 7], size, returned: &mut u32| unsafe {
        NtQueryInformationProcess(process, class, data.as_mut_ptr().cast(), size, returned)
    };
    assert_eq!(query(usize::MAX, 4, &mut data, 16, &mut returned), 0xc000_0004u32 as i32);
    assert_eq!(returned, 32);
    assert_eq!(data, [u64::MAX; 7]);
    rt::set_guest_last_error(123);
    assert_eq!(query(0, 4, &mut data, 32, &mut returned), 0xc000_0008u32 as i32);
    assert_eq!(rt::guest_last_error(), 123);
    assert_eq!(query(usize::MAX, 4, &mut data, 32, &mut returned), STATUS_SUCCESS);
    assert!(data[0] != 0 && data[0] != u64::MAX);
    assert_eq!(data[1], 0);
    assert_eq!(data[4], u64::MAX);
    assert_eq!(query(usize::MAX, 2, &mut data, 48, &mut returned), STATUS_SUCCESS);
    assert_eq!(returned, 48);
    assert!(data[0] > 0 && data[3] > 0);
    assert_eq!(data[6], u64::MAX);
    for guest_x86 in [false, true] {
        let mut priority = [0xff; 3];
        assert_eq!(unsafe {
            query_process_information_linux(
                usize::MAX, 18, priority.as_mut_ptr(), 2, &mut returned, guest_x86,
            )
        }, Some(STATUS_SUCCESS));
        assert_eq!(returned, 2);
        assert_eq!(priority[0], 0);
        let flags = [0, 0x40, 0x20, 0x80, 0x100, 0x4000, 0x8000];
        assert_eq!(flags[priority[1] as usize], crate::kernel32::GetPriorityClass(usize::MAX));
        assert_eq!(priority[2], 0xff);
        if priority[1] != 4 {
            assert_eq!(unsafe { NtSetInformationProcess(usize::MAX, 18, priority.as_ptr(), 2) }, STATUS_SUCCESS);
        }
        assert_eq!(unsafe { NtSetInformationProcess(0, 18, [0, 2].as_ptr(), 2) } as u32, 0xc000_0008);
        for (class, length) in [(20, 4), (21, if guest_x86 { 4 } else { 8 }), (24, 4)] {
            let mut bytes = [0xff; 16];
            assert_eq!(unsafe {
                query_process_information_linux(
                    usize::MAX, class, bytes.as_mut_ptr(), length, &mut returned, guest_x86,
                )
            }, Some(STATUS_SUCCESS));
            assert_eq!(returned, length);
            assert!(bytes[length as usize..].iter().all(|&byte| byte == 0xff));
            let low = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            if class == 24 {
                assert_eq!(low, 1);
            } else if class == 21 {
                assert_ne!(low, 0);
            }
        }
    }
    assert_eq!(rt::guest_last_error(), 123);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn native_vm_counters_use_both_guest_layouts() {
    for (x86, length, word) in [(false, 88, 8), (false, 96, 8), (true, 44, 4), (true, 48, 4)] {
        let mut bytes = [0xffu8; 104];
        let mut returned = 0;
        assert_eq!(unsafe {
            query_process_information_linux(
                usize::MAX, 3, bytes.as_mut_ptr(), length, &mut returned, x86,
            )
        }, Some(STATUS_SUCCESS));
        assert_eq!(returned, length);
        let value = |index| {
            let mut slot = [0; 8];
            slot[..word].copy_from_slice(&bytes[index * word..(index + 1) * word]);
            u64::from_le_bytes(slot)
        };
        assert!(value(0) >= value(1) && value(1) > 0);
        assert!(value(3) >= value(4) && value(4) > 0);
        if !x86 {
            assert_eq!(&bytes[20..24], &[0; 4]);
        }
        if length as usize == word * 12 {
            assert_eq!(value(9), value(11)); // PagefileUsage and PrivateUsage
        }
        assert!(bytes[length as usize..].iter().all(|&byte| byte == 0xff));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn process_handle_table_lists_live_handles_and_reports_bytes_written() {
    let handle = unsafe { crate::sync::CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    assert_ne!(handle, 0);
    let process = crate::kernel32::GetCurrentProcess();
    let mut count = 0;
    assert_eq!(unsafe { crate::kernel32::GetProcessHandleCount(process, &mut count) }, 1);
    assert_ne!(count, 0);
    let mut handles = vec![0u32; count as usize + 1000];
    let mut returned = 0;
    let query = |handles: &mut [u32], returned: &mut u32| unsafe {
        NtQueryInformationProcess(
            process, 58, handles.as_mut_ptr().cast(), size_of_val(handles) as u32, returned,
        )
    };
    assert_eq!(query(&mut handles, &mut returned), STATUS_SUCCESS);
    assert!(handles[..returned as usize / 4].contains(&(handle as u32)));
    assert_eq!(query(&mut handles[..1], &mut returned), STATUS_SUCCESS);
    assert_eq!(returned, 4);
    assert_eq!(crate::storage::CloseHandle(handle), 1);
    assert_eq!(query(&mut handles, &mut returned), STATUS_SUCCESS);
    assert!(!handles[..returned as usize / 4].contains(&(handle as u32)));
}

pub unsafe extern "win64" fn NtSetInformationProcess(
    _process: usize,
    _info_class: u32,
    _info: *const u8,
    _info_len: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if _info_class == 21 {
        return unsafe { set_process_affinity_information(_process, _info, _info_len, false) };
    }
    #[cfg(target_os = "linux")]
    if _info_class == 12 {
        if _info_len != 4 {
            return STATUS_INVALID_PARAMETER;
        }
        if _info.is_null() {
            return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
        }
        if _process != crate::kernel32::GetCurrentProcess() {
            let previous = rt::guest_last_error();
            let pid = crate::kernel32::GetProcessId(_process);
            rt::set_guest_last_error(previous);
            return if pid == 0 { 0xc000_0008u32 as i32 } else { 0xc000_0022u32 as i32 };
        }
        crate::kernel32::SetErrorMode(unsafe { _info.cast::<u32>().read_unaligned() });
        return STATUS_SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if _info_class == 18 {
        if _info_len != 2 {
            return 0xc000_0004u32 as i32;
        }
        if _info.is_null() {
            return 0xc000_0005u32 as i32;
        }
        let class = match unsafe { _info.add(1).read() } {
            1 => 0x40,
            2 => 0x20,
            3 => 0x80,
            4 => 0x100,
            5 => 0x4000,
            6 => 0x8000,
            _ => return STATUS_INVALID_PARAMETER,
        };
        let previous = rt::guest_last_error();
        let result = crate::kernel32::SetPriorityClass(_process, class);
        let error = rt::guest_last_error();
        rt::set_guest_last_error(previous);
        return if result != 0 { STATUS_SUCCESS } else {
            match error {
                5 => 0xc000_0022u32 as i32,
                6 => 0xc000_0008u32 as i32,
                50 => 0xc000_00bbu32 as i32,
                87 => STATUS_INVALID_PARAMETER,
                _ => STATUS_UNSUCCESSFUL,
            }
        };
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn set_process_affinity_information(
    process: usize, info: *const u8, length: u32, x86: bool,
) -> NtStatus {
    if length != if x86 { 4 } else { 8 } {
        return STATUS_INVALID_PARAMETER;
    }
    if info.is_null() {
        return 0xc000_0005u32 as i32;
    }
    let previous = rt::guest_last_error();
    let result = unsafe {
        if x86 {
            crate::kernel32::SetProcessAffinityMask32(process, info.cast::<u32>().read_unaligned())
        } else {
            crate::kernel32::SetProcessAffinityMask(process, info.cast::<usize>().read_unaligned())
        }
    };
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous);
    if result != 0 {
        return STATUS_SUCCESS;
    }
    match error {
        5 => 0xc000_0022u32 as i32,
        6 => 0xc000_0008u32 as i32,
        87 => STATUS_INVALID_PARAMETER,
        _ => STATUS_UNSUCCESSFUL,
    }
}

pub unsafe extern "win64" fn NtQueryVolumeInformationFile(
    _file: usize,
    io_status: *mut u8,
    fs_info: *mut u8,
    length: u32,
    _fs_info_class: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    {
        let result = (|| {
            let size = match _fs_info_class {
                1 => 24, // FileFsVolumeInformation
                3 => 24, // FileFsSizeInformation
                4 => 8, // FileFsDeviceInformation
                5 => 16, // FileFsAttributeInformation
                7 => 32, // FileFsFullSizeInformation
                _ => return Err(0xc000_0003u32 as i32), // STATUS_INVALID_INFO_CLASS
            };
            if io_status.is_null() || fs_info.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if length < size {
                return Err(0xc000_0004u32 as i32); // STATUS_INFO_LENGTH_MISMATCH
            }
            if _fs_info_class == 4 {
                let fields = crate::storage::disk_device_information(_file)
                    .map_err(volume_information_error)?;
                unsafe { fs_info.cast::<[u32; 2]>().write_unaligned(fields) };
                return Ok((STATUS_SUCCESS, size as usize));
            }
            if matches!(_fs_info_class, 1 | 5) {
                if crate::storage::disk_handle_access(_file).is_none() {
                    return Err(0xc000_0008u32 as i32); // STATUS_INVALID_HANDLE
                }
                return Ok(unsafe { write_volume_identity(fs_info, length as usize, _fs_info_class == 1) });
            }
            let space = crate::storage::disk_volume_space(_file).map_err(volume_information_error)?;
            let sector = if space.unit % 512 == 0 { 512 } else { space.unit.max(1) };
            unsafe {
                fs_info.cast::<u64>().write_unaligned(space.total);
                fs_info.add(8).cast::<u64>().write_unaligned(space.available);
                if size == 32 {
                    fs_info.add(16).cast::<u64>().write_unaligned(space.free);
                }
                fs_info.add(size as usize - 8).cast::<[u32; 2]>()
                    .write_unaligned([(space.unit / sector) as u32, sector as u32]);
            }
            Ok((STATUS_SUCCESS, size as usize))
        })();
        let (status, transferred) = match result {
            Ok(result) => result,
            Err(status) => (status, 0),
        };
        unsafe { write_io_status(io_status, status, transferred) };
        status
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !fs_info.is_null() && length > 0 {
            unsafe { std::ptr::write_bytes(fs_info, 0, length as usize) };
        }
        unsafe { write_io_status(io_status, STATUS_SUCCESS, 0) };
        STATUS_SUCCESS
    }
}

#[cfg(target_os = "linux")]
fn volume_information_error(error: u32) -> NtStatus {
    match error {
        6 => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
        5 => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        _ => STATUS_UNSUCCESSFUL,
    }
}

#[cfg(target_os = "linux")]
unsafe fn write_volume_identity(output: *mut u8, capacity: usize, volume: bool) -> (NtStatus, usize) {
    use crate::storage;

    let (prefix, name) = if volume {
        let label = storage::VOLUME_LABEL;
        unsafe {
            output.cast::<u64>().write_unaligned(0); // VolumeCreationTime
            output.add(8).cast::<u32>().write_unaligned(storage::VOLUME_SERIAL);
            output.add(12).cast::<u32>().write_unaligned((label.len() * 2) as u32);
            output.add(16).cast::<u16>().write_unaligned(0); // SupportsObjects and padding
        }
        (18, label)
    } else {
        let name = storage::VOLUME_FILESYSTEM;
        unsafe {
            output.cast::<[u32; 3]>().write_unaligned([
                storage::VOLUME_ATTRIBUTES, storage::VOLUME_MAX_COMPONENT, (name.len() * 2) as u32,
            ]);
        }
        (12, name)
    };
    let units = (capacity - prefix) / 2;
    let mut size = prefix;
    for (index, unit) in name.encode_utf16().enumerate() {
        if index == units {
            return (0x8000_0005u32 as i32, size); // STATUS_BUFFER_OVERFLOW
        }
        unsafe { output.add(size).cast::<u16>().write_unaligned(unit) };
        size += 2;
    }
    (STATUS_SUCCESS, size)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtFlushBuffersFile(file: usize, io_status: *mut u8) -> NtStatus {
    unsafe { NtFlushBuffersFileEx(file, 0, std::ptr::null(), 0, io_status) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtFlushBuffersFileEx(
    file: usize, flags: u32, parameters: *const u8, parameter_size: u32, io_status: *mut u8,
) -> NtStatus {
    if io_status.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let status = if !parameters.is_null() || parameter_size != 0 {
        STATUS_INVALID_PARAMETER
    } else {
        match flags {
            0 | 4 => match crate::storage::flush_disk_buffers(file, flags == 4) {
                Ok(()) => STATUS_SUCCESS,
                Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
                Err(6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
                Err(50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
                Err(87) => STATUS_INVALID_PARAMETER,
                Err(112) => 0xc000_007fu32 as i32, // STATUS_DISK_FULL
                Err(_) => STATUS_UNSUCCESSFUL,
            },
            1 | 2 => 0xc000_00bbu32 as i32, // Linux lacks equivalent file-wide no-sync flushes.
            _ => STATUS_INVALID_PARAMETER,
        }
    };
    unsafe { write_io_status(io_status, status, 0) };
    status
}

pub unsafe extern "win64" fn NtSetInformationFile(
    _file: usize,
    io_status: *mut u8,
    _file_info: *const u8,
    _length: u32,
    _file_info_class: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if matches!(_file_info_class, 4 | 13 | 14 | 19 | 20 | 71) {
        use crate::storage;
        let minimum = match _file_info_class {
            4 => 40,
            13 => 1,
            71 => 4,
            _ => 8,
        };
        let status = if _file_info.is_null() {
            STATUS_INVALID_PARAMETER
        } else if _length < minimum {
            0xc000_0004u32 as i32 // STATUS_INFO_LENGTH_MISMATCH
        } else if _file_info_class == 14 { // FilePositionInformation
            let offset = unsafe { _file_info.cast::<i64>().read_unaligned() };
            match storage::crt_seek(_file, offset, 0, i64::MAX as u64) {
                Ok(_) => STATUS_SUCCESS,
                Err(error) => match error.kind() {
                    std::io::ErrorKind::NotSeekable => 0xc000_0008u32 as i32,
                    std::io::ErrorKind::InvalidInput => STATUS_INVALID_PARAMETER,
                    _ => STATUS_UNSUCCESSFUL,
                },
            }
        } else {
            let previous_error = rt::guest_last_error();
            let class = match _file_info_class {
                4 => 0, // FileBasicInformation
                13 => 4, // FileDispositionInformation
                19 => 5, // FileAllocationInformation
                71 => 23, // FileCaseSensitiveInformation
                20 => 6, // FileEndOfFileInformation
                _ => unreachable!(),
            };
            let result = unsafe { storage::SetFileInformationByHandle(_file, class, _file_info, _length) };
            let error = rt::guest_last_error();
            rt::set_guest_last_error(previous_error);
            match (result, error) {
                (1, _) => STATUS_SUCCESS,
                (_, 5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
                (_, 6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
                (_, 50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
                (_, 87) => STATUS_INVALID_PARAMETER,
                (_, 267) => 0xc000_0103u32 as i32, // STATUS_NOT_A_DIRECTORY
                (_, 112) => 0xc000_007fu32 as i32, // STATUS_DISK_FULL
                _ => STATUS_UNSUCCESSFUL,
            }
        };
        unsafe { write_io_status(io_status, status, 0) };
        return status;
    }
    write_io_status(io_status, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtFsControlFile(
    _file: usize,
    _event: usize,
    _apc_routine: usize,
    _apc_context: usize,
    io_status: *mut u8,
    _fs_control_code: u32,
    _input_buffer: *const u8,
    _input_length: u32,
    _output_buffer: *mut u8,
    _output_length: u32,
) -> NtStatus {
    if crate::storage::supports_file_control(_fs_control_code) {
        if io_status.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        if _apc_routine != 0 {
            let status = 0xc000_00bbu32 as i32; // STATUS_NOT_SUPPORTED
            unsafe { write_io_status(io_status, status, 0) };
            return status;
        }
        let result = unsafe {
            crate::storage::file_control(_file, _fs_control_code, _input_buffer, _input_length,
                _output_buffer, _output_length)
        };
        let (status, bytes) = match result {
            Ok(bytes) => (STATUS_SUCCESS, bytes),
            Err((error, bytes)) => {
                let status = match error {
                    1 => 0xc000_0010u32 as i32, // STATUS_INVALID_DEVICE_REQUEST
                    5 => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
                    6 => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
                    50 => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
                    87 => STATUS_INVALID_PARAMETER,
                    122 => 0xc000_0023u32 as i32, // STATUS_BUFFER_TOO_SMALL
                    234 => 0x8000_0005u32 as i32, // STATUS_BUFFER_OVERFLOW
                    _ => STATUS_UNSUCCESSFUL,
                };
                (status, bytes)
            }
        };
        unsafe { write_io_status(io_status, status, bytes as usize) };
        if _event != 0 {
            let previous_error = rt::guest_last_error();
            crate::sync::SetEvent(_event);
            rt::set_guest_last_error(previous_error);
        }
        return status;
    }
    write_io_status(io_status, STATUS_UNSUCCESSFUL, 0);
    STATUS_UNSUCCESSFUL
}

pub unsafe extern "win64" fn NtCancelSynchronousIoFile(
    _thread: usize,
    _io_request: *const u8,
    io_status: *mut u8,
) -> NtStatus {
    write_io_status(io_status, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQueryPerformanceCounter(counter: *mut i64, frequency: *mut i64) -> NtStatus {
    const ACCESS_VIOLATION: NtStatus = 0xc000_0005u32 as i32;
    if counter.is_null() {
        return ACCESS_VIOLATION;
    }
    let mut ticks = 0;
    if unsafe { crate::host::QueryPerformanceCounter(&mut ticks) } == 0 {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe { counter.write_unaligned(ticks) };
    if !frequency.is_null() {
        unsafe { frequency.write_unaligned(crate::host::performance_frequency()) };
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQuerySystemTime(output: *mut u64) -> NtStatus {
    if output.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    unsafe { output.write_unaligned(RtlGetSystemTimePrecise()) };
    STATUS_SUCCESS
}

pub extern "win64" fn RtlGetSystemTimePrecise() -> u64 {
    crate::kernel32::guest_filetime_now()
}

#[cfg(target_os = "linux")]
pub fn object_wait_status(wait: impl FnOnce() -> u32) -> NtStatus {
    let previous_error = rt::guest_last_error();
    let result = wait();
    let status = if result == crate::sync::WAIT_FAILED {
        match rt::guest_last_error() {
            5 => 0xc000_0022, // STATUS_ACCESS_DENIED
            6 => 0xc000_0008, // STATUS_INVALID_HANDLE
            50 => 0xc000_00bb, // STATUS_NOT_SUPPORTED
            87 => 0xc000_000d, // STATUS_INVALID_PARAMETER
            288 => 0xc000_0046, // STATUS_MUTANT_NOT_OWNED
            298 => 0xc000_0047, // STATUS_SEMAPHORE_LIMIT_EXCEEDED
            _ => 0xc000_0001, // STATUS_UNSUCCESSFUL
        }
    } else {
        // WAIT_OBJECT_0, WAIT_ABANDONED_0, WAIT_TIMEOUT and their
        // indexed forms have the same numeric values as NTSTATUS.
        result
    };
    rt::set_guest_last_error(previous_error);
    status as NtStatus
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtWaitForSingleObject(
    handle: usize, alertable: u8, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    object_wait_status(|| crate::sync::WaitForSingleObjectEx(handle, millis, i32::from(alertable != 0)))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtWaitForMultipleObjects(
    count: u32, handles: *const usize, wait_type: u32, alertable: u8, timeout: *const i64,
) -> NtStatus {
    if wait_type > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    let millis = unsafe { wait_timeout_millis(timeout) };
    object_wait_status(|| unsafe {
        crate::sync::WaitForMultipleObjectsEx(
            count, handles, i32::from(wait_type == 0), millis, i32::from(alertable != 0),
        )
    })
}

#[cfg(target_os = "linux")]
unsafe fn update_event(handle: usize, state: bool, previous: *mut i32) -> NtStatus {
    match crate::sync::update_event(handle, state) {
        Ok(was_signaled) => {
            if !previous.is_null() {
                unsafe { previous.write_unaligned(i32::from(was_signaled)) };
            }
            STATUS_SUCCESS
        }
        Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        Err(6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
        Err(_) => 0xc000_0001u32 as i32, // STATUS_UNSUCCESSFUL
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryEvent(
    handle: usize, class: u32, output: *mut i32, length: u32, returned: *mut u32,
) -> NtStatus {
    unsafe {
        query_sync_information(class, output, length, returned, || {
            crate::sync::query_event(handle)
                .map(|(manual, signaled)| (i32::from(!manual), i32::from(signaled)))
        })
    }
}

#[cfg(target_os = "linux")]
unsafe fn sync_object_name(attributes: *const u8, x86: bool) -> Result<(Vec<u16>, u32), NtStatus> {
    let invalid = STATUS_INVALID_PARAMETER;
    let (root, name, flags) = if attributes.is_null() {
        (0, 0, 0)
    } else if x86 {
        let fields = attributes.cast::<u32>();
        if unsafe { fields.read_unaligned() } != 24 {
            return Err(invalid);
        }
        unsafe {
            (fields.add(1).read_unaligned() as usize, fields.add(2).read_unaligned() as usize,
             fields.add(3).read_unaligned())
        }
    } else {
        if unsafe { attributes.cast::<u32>().read_unaligned() } != 48 {
            return Err(invalid);
        }
        unsafe {
            (attributes.add(8).cast::<usize>().read_unaligned(),
             attributes.add(16).cast::<usize>().read_unaligned(),
             attributes.add(24).cast::<u32>().read_unaligned())
        }
    };
    if root != 0 {
        return Err(0xc000_0008u32 as i32); // STATUS_INVALID_HANDLE
    }
    let wide = if name == 0 {
        Vec::new()
    } else {
        let name = name as *const u8;
        let length = unsafe { name.cast::<u16>().read_unaligned() };
        let maximum = unsafe { name.add(2).cast::<u16>().read_unaligned() };
        let buffer = unsafe {
            if x86 {
                name.add(4).cast::<u32>().read_unaligned() as usize
            } else {
                name.add(8).cast::<usize>().read_unaligned()
            }
        } as *const u16;
        if length == 0 || length % 2 != 0 || length > maximum || buffer.is_null() {
            return Err(0xc000_0033u32 as i32); // STATUS_OBJECT_NAME_INVALID
        }
        let units: Vec<u16> = (0..usize::from(length / 2))
            .map(|i| unsafe { buffer.add(i).read_unaligned() })
            .collect();
        let prefix: Vec<u16> = "\\BaseNamedObjects\\".encode_utf16().collect();
        let units = units.strip_prefix(prefix.as_slice()).unwrap_or(&units);
        if units.is_empty() || units.contains(&0) {
            return Err(0xc000_0033u32 as i32);
        }
        units.iter().copied().chain([0]).collect()
    };
    Ok((wide, flags))
}

#[cfg(target_os = "linux")]
pub unsafe fn semaphore_handle(
    access: u32, attributes: *const u8, initial: Option<(i32, i32)>, x86: bool,
) -> Result<(usize, NtStatus), NtStatus> {
    unsafe {
        sync_object_handle(attributes, x86, initial.is_some(), |name| match initial {
            Some((count, maximum)) => crate::sync::CreateSemaphoreExW(
                std::ptr::null(), count, maximum, name, 0, access,
            ),
            None => crate::sync::OpenSemaphoreW(access, 0, name),
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn event_handle(
    access: u32, attributes: *const u8, initial: Option<(u32, bool)>, x86: bool,
) -> Result<(usize, NtStatus), NtStatus> {
    if initial.is_some_and(|(event_type, _)| event_type > 1) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        sync_object_handle(attributes, x86, initial.is_some(), |name| match initial {
            Some((event_type, signaled)) => crate::sync::CreateEventExW(
                std::ptr::null(), name, u32::from(event_type == 0) | (u32::from(signaled) << 1), access,
            ),
            None => crate::sync::OpenEventW(access, 0, name),
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn mutant_handle(
    access: u32, attributes: *const u8, initial_owner: Option<bool>, x86: bool,
) -> Result<(usize, NtStatus), NtStatus> {
    unsafe {
        sync_object_handle(attributes, x86, initial_owner.is_some(), |name| match initial_owner {
            Some(owned) => crate::sync::CreateMutexExW(
                std::ptr::null(), name, u32::from(owned), access,
            ),
            None => crate::sync::OpenMutexW(access, 0, name),
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtCreateMutant(
    output: *mut usize, access: u32, attributes: *const u8, initial_owner: u8,
) -> NtStatus {
    unsafe {
        publish_sync_handle(output, || mutant_handle(access, attributes, Some(initial_owner != 0), false))
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenMutant(
    output: *mut usize, access: u32, attributes: *const u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || mutant_handle(access, attributes, None, false)) }
}

#[cfg(target_os = "linux")]
unsafe fn sync_object_handle(
    attributes: *const u8, x86: bool, create: bool, open: impl FnOnce(*const u16) -> usize,
) -> Result<(usize, NtStatus), NtStatus> {
    let (wide, flags) = unsafe { sync_object_name(attributes, x86) }?;
    if !create && wide.is_empty() {
        return Err(0xc000_0033u32 as i32);
    }
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    let previous = rt::guest_last_error();
    rt::set_guest_last_error(0);
    let handle = open(name);
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous);
    match (handle, error) {
        (0, 2) => Err(0xc000_0034u32 as i32), // STATUS_OBJECT_NAME_NOT_FOUND
        (0, 5) => Err(0xc000_0022u32 as i32),
        (0, 87) => Err(STATUS_INVALID_PARAMETER),
        (0, _) => Err(0xc000_0001u32 as i32),
        (_, 183) if flags & 0x80 == 0 => {
            crate::storage::CloseHandle(handle);
            Err(0xc000_0035u32 as i32) // STATUS_OBJECT_NAME_COLLISION
        }
        (_, 183) => Ok((handle, 0x4000_0000)), // STATUS_OBJECT_NAME_EXISTS
        _ => Ok((handle, STATUS_SUCCESS)),
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtCreateEvent(
    output: *mut usize, access: u32, attributes: *const u8, event_type: u32, state: u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || event_handle(access, attributes, Some((event_type, state != 0)), false)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenEvent(
    output: *mut usize, access: u32, attributes: *const u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || event_handle(access, attributes, None, false)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtCreateSemaphore(
    output: *mut usize, access: u32, attributes: *const u8, count: i32, maximum: i32,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || semaphore_handle(access, attributes, Some((count, maximum)), false)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenSemaphore(
    output: *mut usize, access: u32, attributes: *const u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || semaphore_handle(access, attributes, None, false)) }
}

#[cfg(target_os = "linux")]
unsafe fn publish_sync_handle(
    output: *mut usize, open: impl FnOnce() -> Result<(usize, NtStatus), NtStatus>,
) -> NtStatus {
    if output.is_null() {
        return 0xc000_0005u32 as i32;
    }
    match open() {
        Ok((handle, status)) => {
            unsafe { output.write_unaligned(handle) };
            status
        }
        Err(status) => status,
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySemaphore(
    handle: usize, class: u32, output: *mut i32, length: u32, returned: *mut u32,
) -> NtStatus {
    unsafe {
        query_sync_information(class, output, length, returned, || {
            crate::sync::query_semaphore(handle)
        })
    }
}

#[cfg(target_os = "linux")]
unsafe fn query_sync_information(
    class: u32, output: *mut i32, length: u32, returned: *mut u32,
    query: impl FnOnce() -> Result<(i32, i32), NtStatus>,
) -> NtStatus {
    const BASIC_INFORMATION_SIZE: u32 = 8;
    if class != 0 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if length != BASIC_INFORMATION_SIZE {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if output.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    let (first, second) = match query() {
        Ok(values) => values,
        Err(status) => return status,
    };
    unsafe {
        output.write_unaligned(first);
        output.add(1).write_unaligned(second);
        if !returned.is_null() {
            returned.write_unaligned(BASIC_INFORMATION_SIZE);
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtReleaseMutant(handle: usize, previous: *mut i32) -> NtStatus {
    match crate::sync::release_mutant(handle) {
        Ok(count) => {
            if !previous.is_null() {
                unsafe { previous.write_unaligned(count) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtReleaseSemaphore(
    handle: usize, count: i32, previous: *mut i32,
) -> NtStatus {
    object_wait_status(|| {
        if unsafe { crate::sync::ReleaseSemaphore(handle, count, previous) } != 0 {
            0
        } else {
            crate::sync::WAIT_FAILED
        }
    })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtSetEvent(handle: usize, previous: *mut i32) -> NtStatus {
    unsafe { update_event(handle, true, previous) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtSetEventBoostPriority(handle: usize) -> NtStatus {
    // A guest event can wake a waiter through the normal event path. Linux
    // supplies the scheduling policy for the awakened host thread.
    unsafe { NtSetEvent(handle, std::ptr::null_mut()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtResetEvent(handle: usize, previous: *mut i32) -> NtStatus {
    unsafe { update_event(handle, false, previous) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtClearEvent(handle: usize) -> NtStatus {
    unsafe { NtResetEvent(handle, std::ptr::null_mut()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtSignalAndWaitForSingleObject(
    signal: usize, wait: usize, alertable: u8, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    object_wait_status(|| crate::sync::SignalObjectAndWait(signal, wait, millis, i32::from(alertable != 0)))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtYieldExecution() -> NtStatus {
    fn switches() -> Option<(libc::c_long, libc::c_long)> {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        if unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) } != 0 {
            return None;
        }
        let usage = unsafe { usage.assume_init() };
        Some((usage.ru_nvcsw, usage.ru_nivcsw))
    }

    let before = switches();
    if unsafe { libc::sched_yield() } != 0 {
        return 0x4000_0024; // STATUS_NO_YIELD_PERFORMED
    }
    match (before, switches()) {
        (Some(before), Some(after)) if before == after => 0x4000_0024,
        _ => STATUS_SUCCESS,
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtDelayExecution(alertable: u8, timeout: *const i64) -> NtStatus {
    let duration = unsafe { delay_execution_timeout(timeout) };
    if alertable != 0 {
        use crate::kernel32::linux_apc::{dispatch_pending_apcs, take_apc_for};
        if dispatch_pending_apcs(take_apc_for(duration)) {
            return 0xc0; // STATUS_USER_APC
        }
    } else {
        match duration {
            Some(duration) if duration.is_zero() => {
                let status = NtYieldExecution();
                if unsafe { timeout.read_unaligned() } == 0 {
                    return status;
                }
            }
            Some(duration) => std::thread::sleep(duration),
            None => crate::kernel32::linux_apc::sleep_nonalertable(u32::MAX),
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn delay_execution_timeout(timeout: *const i64) -> Option<std::time::Duration> {
    if timeout.is_null() {
        return None;
    }
    let interval = unsafe { timeout.read_unaligned() };
    if interval == i64::MAX {
        return None;
    }
    let ticks = remaining_wait_ticks(interval);
    Some(std::time::Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100))
}

#[cfg(target_os = "linux")]
pub unsafe fn wait_timeout_millis(timeout: *const i64) -> u32 {
    if timeout.is_null() {
        return u32::MAX;
    }
    let remaining = remaining_wait_ticks(unsafe { timeout.read_unaligned() });
    remaining.div_ceil(10_000).min(u64::from(u32::MAX - 1)) as u32
}

#[cfg(target_os = "linux")]
fn remaining_wait_ticks(value: i64) -> u64 {
    if value > 0 {
        let mut now = 0;
        unsafe { crate::host::GetSystemTimeAsFileTime(&mut now) };
        (value as u64).saturating_sub(now)
    } else {
        value.unsigned_abs()
    }
}

#[cfg(target_os = "linux")]
pub fn win32_wait_status(wait: impl FnOnce() -> i32) -> NtStatus {
    let last_error = rt::guest_last_error();
    let status = if wait() != 0 {
        STATUS_SUCCESS
    } else if rt::guest_last_error() == 1460 {
        0x102 // STATUS_TIMEOUT
    } else {
        STATUS_INVALID_PARAMETER
    };
    rt::set_guest_last_error(last_error);
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlWaitOnAddress(
    address: *const u8, expected: *const u8, size: usize, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    win32_wait_status(|| unsafe { crate::sync::WaitOnAddress(address, expected, size, millis) })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlSleepConditionVariableCS(
    condition: *mut usize, lock: *mut u8, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    win32_wait_status(|| unsafe { crate::sync::SleepConditionVariableCS(condition, lock, millis) })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlSleepConditionVariableSRW(
    condition: *mut usize, lock: *mut usize, timeout: *const i64, flags: u32,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    win32_wait_status(|| unsafe { crate::sync::SleepConditionVariableSRW(condition, lock, millis, flags) })
}

pub extern "win64" fn RtlDeleteCriticalSection(cs: *mut u8) -> NtStatus {
    crate::kernel32::DeleteCriticalSection(cs);
    STATUS_SUCCESS
}

pub extern "win64" fn RtlEnterCriticalSection(cs: *mut u8) -> NtStatus {
    crate::kernel32::EnterCriticalSection(cs);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeCriticalSection(cs: *mut u8) -> NtStatus {
    unsafe { crate::kernel32::InitializeCriticalSection(cs) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeCriticalSectionAndSpinCount(cs: *mut u8, spin: u32) -> NtStatus {
    unsafe { crate::kernel32::InitializeCriticalSectionAndSpinCount(cs, spin) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeCriticalSectionEx(cs: *mut u8, spin: u32, flags: u32) -> NtStatus {
    unsafe { crate::kernel32::InitializeCriticalSectionEx(cs, spin, flags) };
    STATUS_SUCCESS
}

pub extern "win64" fn RtlLeaveCriticalSection(cs: *mut u8) -> NtStatus {
    crate::kernel32::LeaveCriticalSection(cs);
    STATUS_SUCCESS
}

pub extern "win64" fn RtlTryEnterCriticalSection(cs: *mut u8) -> u8 {
    crate::kernel32::TryEnterCriticalSection(cs) as u8
}

pub extern "win64" fn RtlValidateHeap(heap: usize, flags: u32, pointer: usize) -> u8 {
    crate::kernel32::HeapValidate(heap, flags, pointer) as u8
}

pub extern "win64" fn RtlFreeHeap(_heap: usize, _flags: u32, _base: usize) -> u8 {
    crate::kernel32::HeapFree(_heap, _flags, _base) as u8
}

pub unsafe extern "win64" fn RtlCreateUnicodeStringFromAsciiz(
    dest: *mut UnicodeString,
    src: *const u8,
) -> u8 {
    if dest.is_null() || src.is_null() {
        return 0;
    }
    let text = unsafe { std::ffi::CStr::from_ptr(src.cast()) }.to_string_lossy();
    let Some(string) = allocate_unicode_string(&text) else {
        return 0;
    };
    unsafe { dest.write_unaligned(string) };
    1
}

pub unsafe extern "win64" fn RtlFreeUnicodeString(string: *mut UnicodeString) {
    if string.is_null() {
        return;
    }
    let buffer = unsafe { std::ptr::addr_of!((*string).buffer).read_unaligned() };
    if !buffer.is_null() {
        crate::kernel32::HeapFree(crate::kernel32::GetProcessHeap(), 0, buffer as usize);
    }
    unsafe { string.cast::<u8>().write_bytes(0, std::mem::size_of::<UnicodeString>()) };
}

#[cfg(test)]
#[test]
fn rtl_unicode_strings_release_owned_buffers_and_clear_the_descriptor() {
    unsafe {
        let mut descriptor = std::mem::MaybeUninit::uninit();
        assert_eq!(RtlCreateUnicodeStringFromAsciiz(descriptor.as_mut_ptr(), c"sample".as_ptr().cast()), 1);
        let mut string = descriptor.assume_init();
        assert_eq!((string.length, string.maximum_length), (12, 14));
        let buffer = string.buffer as usize;
        RtlFreeUnicodeString(&mut string);
        assert_eq!((string.length, string.maximum_length), (0, 0));
        assert!(string.buffer.is_null());
        assert!(!free_unicode_buffer(buffer));
        RtlFreeUnicodeString(&mut string);
    }
    assert!(allocate_unicode_string(&"a".repeat(32_767)).is_none());
}

/// Translate the path and return the file-part index in UTF-16 code units.
pub fn dos_path_to_nt_string(path: &str) -> Option<(String, Option<usize>)> {
    let full = crate::kernel32::guest_absolute_path(path)?;
    let nt_text = if full.starts_with(r"\??\") { full } else {
        let stripped = full.strip_prefix(r"\\?\").unwrap_or(&full);
        format!(r"\??\{stripped}")
    };
    let file_part = (!nt_text.ends_with('\\')).then(|| {
        nt_text
            .rfind(['\\', '/'])
            .map(|idx| nt_text[..=idx].encode_utf16().count())
            .unwrap_or(0)
    });
    Some((nt_text, file_part))
}

pub unsafe extern "win64" fn RtlDosPathNameToNtPathName_U(
    dos_name: *const u16,
    nt_name: *mut UnicodeString,
    file_part: *mut *const u16,
    relative_name: *mut u8,
) -> u8 {
    if nt_name.is_null() {
        return 0;
    }
    let Some((nt_text, part_offset)) = unsafe { rt::wide_to_string(dos_name) }
        .as_deref().and_then(dos_path_to_nt_string)
    else {
        return 0;
    };
    let Some(string) = allocate_unicode_string(&nt_text) else {
        return 0;
    };
    let buf = string.buffer;
    unsafe { nt_name.write_unaligned(string) };
    if !file_part.is_null() {
        let part = part_offset.map_or(std::ptr::null(), |start| unsafe { buf.add(start) });
        unsafe { file_part.write_unaligned(part) };
    }
    if !relative_name.is_null() {
        std::ptr::write_bytes(relative_name, 0, 32);
    }
    1
}

pub unsafe extern "win64" fn RtlDosPathNameToRelativeNtPathName_U_WithStatus(
    dos_name: *const u16,
    nt_name: *mut UnicodeString,
    file_part: *mut *const u16,
    relative_name: *mut u8,
) -> NtStatus {
    if RtlDosPathNameToNtPathName_U(dos_name, nt_name, file_part, relative_name) != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

pub extern "win64" fn RtlReleaseRelativeName(_relative_name: *mut u8) {}

pub extern "win64" fn RtlFindLeastSignificantBit(ul: u64) -> i8 {
    if ul == 0 {
        -1
    } else {
        ul.trailing_zeros() as i8
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtDeviceIoControlFile(
    handle: usize,
    _event: usize,
    _apc: usize,
    _apc_context: usize,
    io_status: *mut u8,
    code: u32,
    input: *const u8,
    input_length: u32,
    output: *mut u8,
    output_length: u32,
) -> NtStatus {
    let previous_error = rt::guest_last_error();
    let mut transferred = 0;
    let success = unsafe {
        crate::kernel32::DeviceIoControl(
            handle, code, input, input_length, output, output_length,
            &mut transferred, std::ptr::null_mut(),
        )
    };
    let status = match (success, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 5) => STATUS_ACCESS_DENIED,
        (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
        (_, 87) => STATUS_INVALID_PARAMETER,
        _ => 0xc000_0010_u32 as i32, // STATUS_INVALID_DEVICE_REQUEST
    };
    unsafe { write_io_status(io_status, status, transferred as usize) };
    rt::set_guest_last_error(previous_error);
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryInformationFile(
    file: usize,
    io_status: *mut u8,
    information: *mut u8,
    length: u32,
    information_class: u32,
) -> NtStatus {
    if information_class == 34 { // FileNetworkOpenInformation
        const SIZE: usize = size_of::<[u64; 7]>();
        let result = if information.is_null() {
            Err(STATUS_INVALID_PARAMETER)
        } else if (length as usize) < SIZE {
            Err(0xc000_0004u32 as i32) // STATUS_INFO_LENGTH_MISMATCH
        } else {
            crate::storage::nt_file_network_open_information(file)
        };
        let (status, transferred) = match result {
            Ok(fields) => {
                unsafe { information.cast::<[u64; 7]>().write_unaligned(fields) };
                (STATUS_SUCCESS, SIZE)
            }
            Err(status) => (status, 0),
        };
        unsafe { write_io_status(io_status, status, transferred) };
        return status;
    }
    if information_class == 18 { // FileAllInformation
        let (status, transferred) = if information.is_null() {
            (STATUS_INVALID_PARAMETER, 0)
        } else {
            let output = unsafe { std::slice::from_raw_parts_mut(information, length as usize) };
            crate::storage::nt_file_all_information(file, output)
        };
        unsafe { write_io_status(io_status, status, transferred) };
        return status;
    }
    if matches!(information_class, 6 | 8 | 14 | 16) {
        let size = if matches!(information_class, 8 | 16) { 4 } else { 8 };
        let result = if information.is_null() {
            Err(STATUS_INVALID_PARAMETER)
        } else if length < size {
            Err(0xc000_0004u32 as i32) // STATUS_INFO_LENGTH_MISMATCH
        } else {
            crate::storage::nt_file_scalar_information(file, information_class)
        };
        let (status, transferred) = match result {
            Ok(value) => {
                if size == 4 {
                    unsafe { information.cast::<u32>().write_unaligned(value as u32) };
                } else {
                    unsafe { information.cast::<u64>().write_unaligned(value) };
                }
                (STATUS_SUCCESS, size as usize)
            }
            Err(status) => (status, 0),
        };
        unsafe { write_io_status(io_status, status, transferred) };
        return status;
    }
    let (class, size) = match information_class {
        4 => (0, 40), // FileBasicInformation
        5 => (1, 24), // FileStandardInformation
        9 => (2, 0),  // FileNameInformation
        17 => (17, 4), // FileAlignmentInformation
        22 => (7, 0), // FileStreamInformation
        28 => (8, 16), // FileCompressionInformation
        35 => (9, 8), // FileAttributeTagInformation
        59 => (18, 24), // FileIdInformation
        71 => (23, 4), // FileCaseSensitiveInformation
        _ => return 0xc000_0003_u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    let previous_error = rt::guest_last_error();
    let result = unsafe {
        crate::storage::GetFileInformationByHandleEx(file, class, information, length)
    };
    let status = match (result, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 38) if class == 7 => STATUS_SUCCESS, // Valid handle with no data streams.
        (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
        (_, 122) => 0xc000_0004_u32 as i32, // STATUS_INFO_LENGTH_MISMATCH
        (_, 267) => 0xc000_0103u32 as i32, // STATUS_NOT_A_DIRECTORY
        (_, 234) => 0x8000_0005_u32 as i32, // STATUS_BUFFER_OVERFLOW
        _ => STATUS_INVALID_PARAMETER,
    };
    let transferred = match (result, class) {
        (1, 2) => 4 + unsafe { information.cast::<u32>().read_unaligned() } as usize,
        // Linux exposes one stream record. StreamNameLength follows NextEntryOffset.
        (1, 7) => 24 + unsafe { information.add(4).cast::<u32>().read_unaligned() } as usize,
        (1, _) => size,
        _ => 0,
    };
    unsafe { write_io_status(io_status, status, transferred) };
    rt::set_guest_last_error(previous_error);
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryObject(
    handle: usize, class: u32, output: *mut u8, length: u32, returned: *mut u32,
) -> NtStatus {
    const TYPE_HEADER_SIZE: usize = 104;
    if class == 0 {
        const BASIC_SIZE: u32 = 56;
        if !returned.is_null() {
            unsafe { returned.write_unaligned(BASIC_SIZE) };
        }
        if length < BASIC_SIZE {
            return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
        }
        if output.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(access) = crate::storage::disk_handle_access(handle) else {
            return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
        };
        let previous_error = rt::guest_last_error();
        let mut flags = 0;
        unsafe { crate::storage::GetHandleInformation(handle, &mut flags) };
        rt::set_guest_last_error(previous_error);
        unsafe {
            output.write_bytes(0, BASIC_SIZE as usize);
            output.cast::<u32>().write_unaligned((flags & 1) << 1); // OBJ_INHERIT
            output.add(4).cast::<u32>().write_unaligned(access);
            output.add(8).cast::<u32>().write_unaligned(1);
            output.add(12).cast::<u32>().write_unaligned(1);
        }
        return STATUS_SUCCESS;
    }
    if class != 2 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    let name = if crate::storage::named_pipe::contains(handle) || crate::storage::can_complete_io(handle) {
        "File"
    } else if crate::storage::file_mapping_size(handle).is_some() {
        "Section"
    } else if crate::kernel32::process_token(handle).is_some() {
        "Token"
    } else {
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    };
    let units: Vec<_> = name.encode_utf16().chain([0]).collect();
    let string_bytes = units.len() * 2;
    let required = TYPE_HEADER_SIZE + string_bytes;
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required as u32) };
    }
    if (length as usize) < required {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output.write_bytes(0, required);
        let text = output.add(TYPE_HEADER_SIZE).cast::<u16>();
        output.cast::<u16>().write_unaligned((string_bytes - 2) as u16);
        output.add(2).cast::<u16>().write_unaligned(string_bytes as u16);
        output.add(8).cast::<*mut u16>().write_unaligned(text);
        for (index, unit) in units.into_iter().enumerate() {
            text.add(index).write_unaligned(unit);
        }
    }
    STATUS_SUCCESS
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nt_query_object_reports_file_access() {
    let name = [b'N' as u16, b'U' as u16, b'L' as u16, 0];
    unsafe {
        let file = crate::storage::CreateFileW(name.as_ptr(), 0x8000_0000, 0, std::ptr::null(), 3, 0, 0);
        assert_ne!(file, usize::MAX);
        let mut output = [0u32; 14];
        let mut required = 0;
        assert_eq!(NtQueryObject(file, 0, output.as_mut_ptr().cast(), 55, &mut required),
            0xc000_0004u32 as i32);
        assert_eq!(required, 56);
        assert_eq!(NtQueryObject(file, 0, output.as_mut_ptr().cast(), 56, &mut required), 0);
        assert_eq!(output[1], 0x0012_0089);
        assert_eq!(crate::storage::CloseHandle(file), 1);
        assert_eq!(NtQueryObject(file, 0, output.as_mut_ptr().cast(), 56, &mut required),
            0xc000_0008u32 as i32);
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtMapViewOfSection(
    section: usize, process: usize, base: *mut usize, zero_bits: usize, commit: usize,
    offset: *mut i64, view_size: *mut usize, inherit: u32, allocation: u32, protection: u32,
) -> NtStatus {
    if base.is_null() || view_size.is_null() || !matches!(inherit, 1 | 2) {
        return STATUS_INVALID_PARAMETER;
    }
    if process != crate::kernel32::GetCurrentProcess() {
        return 0xc000_0022u32 as i32; // STATUS_ACCESS_DENIED
    }
    if zero_bits != 0 || commit != 0 || allocation != 0 || unsafe { base.read_unaligned() } != 0 {
        return 0xc000_00bbu32 as i32; // STATUS_NOT_SUPPORTED
    }
    let Some(size) = crate::storage::backed_section_size(section) else {
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    };
    let access = match protection {
        2 => 4, 4 => 2, 8 => 1, 0x20 => 0x24, 0x40 => 0x22, 0x80 => 0x21,
        _ => return 0xc000_0045u32 as i32, // STATUS_INVALID_PAGE_PROTECTION
    };
    let file_offset = if offset.is_null() { 0 } else { unsafe { offset.read_unaligned() } };
    let Ok(file_offset) = usize::try_from(file_offset) else { return STATUS_INVALID_PARAMETER };
    let file_offset = file_offset & !0xffff;
    let available = size.saturating_sub(file_offset);
    let requested = unsafe { view_size.read_unaligned() };
    let length = if requested == 0 { available } else { requested };
    let Some(rounded) = length.checked_next_multiple_of(4096) else {
        return STATUS_INVALID_PARAMETER;
    };
    if length == 0 || length > available {
        return STATUS_INVALID_PARAMETER;
    }
    let previous = rt::guest_last_error();
    let address = crate::storage::MapViewOfFile(
        section, access, (file_offset >> 32) as u32, file_offset as u32, length,
    );
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous);
    if address == 0 {
        return match error {
            5 => 0xc000_0022u32 as i32,
            6 => 0xc000_0008u32 as i32,
            8 => 0xc000_0017u32 as i32,
            _ => STATUS_INVALID_PARAMETER,
        };
    }
    unsafe {
        base.write_unaligned(address);
        view_size.write_unaligned(rounded);
        if !offset.is_null() {
            offset.write_unaligned(file_offset as i64);
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtUnmapViewOfSection(process: usize, base: usize) -> NtStatus {
    if process != crate::kernel32::GetCurrentProcess() {
        return 0xc000_0022u32 as i32; // STATUS_ACCESS_DENIED
    }
    if crate::storage::unmap_section_view(base) {
        STATUS_SUCCESS
    } else {
        0xc000_0019u32 as i32 // STATUS_NOT_MAPPED_VIEW
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySection(
    section: usize, class: u32, output: *mut u8, length: usize, returned: *mut usize,
) -> NtStatus {
    const BASIC_SIZE: usize = 24;
    if class != 0 {
        return 0xc000_0003_u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    let Some(size) = crate::storage::file_mapping_size(section) else {
        return 0xc000_0008_u32 as i32; // STATUS_INVALID_HANDLE
    };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(BASIC_SIZE) };
    }
    if length < BASIC_SIZE {
        return 0xc000_0004_u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output.cast::<[u64; 3]>().write_unaligned([0, 0x0800_0000, size as u64]);
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryDirectoryFile(
    file: usize,
    event: usize,
    apc: usize,
    _apc_context: usize,
    io_status: *mut u8,
    output: *mut u8,
    length: u32,
    class: u32,
    single: u8,
    filename: *const u8,
    restart: u8,
) -> NtStatus {
    unsafe {
        query_directory_file(file, event, apc, io_status, output, length, class, single, filename, restart, false)
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
unsafe fn query_directory_file(
    file: usize, event: usize, apc: usize, io_status: *mut u8, output: *mut u8,
    length: u32, class: u32, single: u8, filename: *const u8, restart: u8, no_cursor_update: bool,
) -> NtStatus {
    if output.is_null() || apc != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let pattern = if filename.is_null() {
        None
    } else {
        let bytes = unsafe { filename.cast::<u16>().read_unaligned() } as usize;
        let buffer = unsafe { filename.add(8).cast::<*const u16>().read_unaligned() };
        if bytes % 2 != 0 || (bytes != 0 && buffer.is_null()) {
            return STATUS_INVALID_PARAMETER;
        }
        (bytes != 0).then(|| {
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(buffer, bytes / 2) })
        })
    };
    let output = unsafe { std::slice::from_raw_parts_mut(output, length as usize) };
    let result = if no_cursor_update {
        crate::storage::nt_directory::query_without_cursor(file, class, pattern, single != 0, output)
    } else {
        crate::storage::nt_directory::query(file, class, pattern, restart != 0, single != 0, output)
    };
    let (status, bytes) = match result {
        Ok(bytes) => (STATUS_SUCCESS, bytes),
        Err(failure) => failure,
    };
    unsafe { write_io_status(io_status, status, bytes) };
    if event != 0 {
        crate::sync::SetEvent(event);
    }
    status
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtQueryDirectoryFileEx(
    file: usize, event: usize, apc: usize, _apc_context: usize, io_status: *mut u8,
    output: *mut u8, length: u32, class: u32, flags: u32, filename: *const u8,
) -> NtStatus {
    const RESTART_SCAN: u32 = 1;
    const RETURN_SINGLE_ENTRY: u32 = 2;
    const NO_CURSOR_UPDATE: u32 = 0x10;
    if flags & !(RESTART_SCAN | RETURN_SINGLE_ENTRY | NO_CURSOR_UPDATE) != 0 {
        let status = 0xc000_00bbu32 as i32; // STATUS_NOT_SUPPORTED
        unsafe { write_io_status(io_status, status, 0) };
        return status;
    }
    unsafe {
        query_directory_file(
            file, event, apc, io_status, output, length, class,
            u8::from(flags & RETURN_SINGLE_ENTRY != 0), filename,
            u8::from(flags & RESTART_SCAN != 0), flags & NO_CURSOR_UPDATE != 0,
        )
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySystemInformation(
    class: u32,
    information: *mut u8,
    length: u32,
    returned: *mut u32,
) -> NtStatus {
    unsafe { query_system_information(class, information, length, returned, false) }
}

#[cfg(target_os = "linux")]
pub unsafe fn query_system_information(
    class: u32, information: *mut u8, length: u32, returned: *mut u32, x86: bool,
) -> NtStatus {
    if class == 73 {
        let records = crate::kernel32::native_processor_records(None, x86).unwrap();
        return unsafe { copy_topology_information(&records, information, length, returned) };
    }
    let size = match class {
        0 if x86 => 44, // SystemBasicInformation with 32-bit pointers
        0 => 64, // SystemBasicInformation
        1 => 12, // SystemProcessorInformation
        _ => return 0xc000_0003_u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(size) };
    }
    if length < size {
        return 0xc000_0004_u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut system = [0u8; 48];
    unsafe { crate::kernel32::GetSystemInfo(system.as_mut_ptr()) };
    let value = |offset| u32::from_le_bytes(system[offset..offset + 4].try_into().unwrap());
    let output = unsafe { std::slice::from_raw_parts_mut(information, size as usize) };
    output.fill(0);
    if class == 0 {
        let page_size = value(4);
        let pages = std::fs::read_to_string("/proc/meminfo").ok()
            .map_or(0, |info| crate::kernel32::linux_memory_bytes(&info, "MemTotal"))
            / u64::from(page_size);
        let pages = pages.min(u64::from(u32::MAX)) as u32;
        output[4..8].copy_from_slice(&156250u32.to_le_bytes());
        output[8..12].copy_from_slice(&page_size.to_le_bytes());
        output[12..16].copy_from_slice(&pages.to_le_bytes());
        output[20..24].copy_from_slice(&pages.saturating_sub(1).to_le_bytes());
        output[24..28].copy_from_slice(&system[40..44]);
        if x86 {
            let count = crate::kernel32::x86_processor_count();
            output[28..32].copy_from_slice(&value(8).to_le_bytes());
            output[32..36].copy_from_slice(&crate::kernel32::X86_MAX_APPLICATION_ADDRESS.to_le_bytes());
            output[36..40].copy_from_slice(&(u32::MAX >> (32 - count)).to_le_bytes());
            output[40] = count as u8;
        } else {
            output[32..56].copy_from_slice(&system[8..32]);
            output[56] = value(32).min(255) as u8;
        }
    } else {
        if !x86 {
            output[..2].copy_from_slice(&system[..2]);
        }
        output[2..6].copy_from_slice(&system[44..48]);
        let count = if x86 { crate::kernel32::x86_processor_count() } else { value(32) };
        output[6..8].copy_from_slice(&(count as u16).to_le_bytes());
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
unsafe fn copy_topology_information(
    records: &[u8], information: *mut u8, length: u32, returned: *mut u32,
) -> NtStatus {
    let size = records.len() as u32;
    if !returned.is_null() {
        unsafe { returned.write_unaligned(size) };
    }
    if length < size {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if size != 0 {
        if information.is_null() {
            return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
        }
        unsafe { std::ptr::copy_nonoverlapping(records.as_ptr(), information, records.len()) };
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySystemInformationEx(
    class: u32, query: *const u8, query_length: u32, information: *mut u8, length: u32,
    returned: *mut u32,
) -> NtStatus {
    unsafe { query_system_information_ex(class, query, query_length, information, length, returned, false) }
}

#[cfg(target_os = "linux")]
pub unsafe fn query_system_information_ex(
    class: u32, query: *const u8, query_length: u32, information: *mut u8, length: u32,
    returned: *mut u32, x86: bool,
) -> NtStatus {
    if class != 107 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if query.is_null() || query_length < 4 {
        return STATUS_INVALID_PARAMETER;
    }
    let relationship = unsafe { query.cast::<u32>().read_unaligned() };
    let Some(records) = crate::kernel32::native_processor_records(Some(relationship), x86) else {
        return STATUS_INVALID_PARAMETER;
    };
    unsafe { copy_topology_information(&records, information, length, returned) }
}
