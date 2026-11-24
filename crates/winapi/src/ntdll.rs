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

// --- cmd.exe ntdll surface --------------------------------------------------

pub extern "win64" fn NtClose(handle: usize) -> NtStatus {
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

pub unsafe extern "win64" fn NtOpenThreadToken(
    _thread: usize,
    _desired_access: u32,
    _open_as_self: u32,
    token_handle: *mut usize,
) -> NtStatus {
    if !token_handle.is_null() {
        token_handle.write(0);
    }
    0xC000_007Cu32 as i32 // STATUS_NO_TOKEN
}

pub unsafe extern "win64" fn NtQueryInformationToken(
    _token: usize,
    _info_class: u32,
    info: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if matches!(_info_class, 1 | 2 | 3 | 6 | 8 | 9 | 11 | 21 | 25 | 28 | 40) {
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

pub unsafe extern "win64" fn NtQueryInformationProcess(
    _process: usize,
    _info_class: u32,
    info: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NtStatus {
    if !info.is_null() && info_len > 0 {
        std::ptr::write_bytes(info, 0, info_len as usize);
    }
    if !return_len.is_null() {
        return_len.write(info_len);
    }
    STATUS_SUCCESS
}

pub extern "win64" fn NtSetInformationProcess(
    _process: usize,
    _info_class: u32,
    _info: *const u8,
    _info_len: u32,
) -> NtStatus {
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQueryVolumeInformationFile(
    _file: usize,
    io_status: *mut u8,
    fs_info: *mut u8,
    length: u32,
    _fs_info_class: u32,
) -> NtStatus {
    if !fs_info.is_null() && length > 0 {
        std::ptr::write_bytes(fs_info, 0, length as usize);
    }
    write_io_status(io_status, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtSetInformationFile(
    _file: usize,
    io_status: *mut u8,
    _file_info: *const u8,
    _length: u32,
    _file_info_class: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if _file_info_class == 4 { // FileBasicInformation
        let status = if _file_info.is_null() || _length < 40 {
            STATUS_INVALID_PARAMETER
        } else {
            let result = unsafe {
                crate::storage::SetFileTime(
                    _file, _file_info, _file_info.add(8), _file_info.add(16),
                )
            };
            if result != 0 { STATUS_SUCCESS } else { STATUS_UNSUCCESSFUL }
        };
        write_io_status(io_status, status, 0);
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

pub extern "win64" fn RtlFreeHeap(_heap: usize, _flags: u32, _base: usize) -> u8 {
    1
}

pub unsafe extern "win64" fn RtlCreateUnicodeStringFromAsciiz(
    dest: *mut UnicodeString,
    src: *const u8,
) -> u8 {
    if dest.is_null() {
        return 0;
    }
    let text = crate::kernel32::ms_string(src);
    let mut units: Vec<u16> = text.encode_utf16().collect();
    let byte_len = (units.len() * 2) as u16;
    units.push(0);
    let max_len = (units.len() * 2) as u16;
    let buf = rt::arena().alloc_tracked(max_len as usize, 8) as *mut u16;
    std::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
    (*dest).length = byte_len;
    (*dest).maximum_length = max_len;
    (*dest)._padding = 0;
    (*dest).buffer = buf;
    1
}

pub extern "win64" fn RtlFreeUnicodeString(_unicode_string: *mut u8) {}

pub unsafe extern "win64" fn RtlDosPathNameToNtPathName_U(
    dos_name: *const u16,
    nt_name: *mut UnicodeString,
    file_part: *mut *const u16,
    relative_name: *mut u8,
) -> u8 {
    if nt_name.is_null() {
        return 0;
    }
    let raw = rt::wide_to_string(dos_name).unwrap_or_default();
    let Some(full) = crate::kernel32::guest_absolute_path(&raw) else {
        return 0;
    };
    let nt_text = if full.starts_with(r"\??\") { full } else {
        let stripped = full.strip_prefix(r"\\?\").unwrap_or(&full);
        format!(r"\??\{stripped}")
    };
    let mut units: Vec<u16> = nt_text.encode_utf16().collect();
    let byte_len = (units.len() * 2) as u16;
    units.push(0);
    let max_len = (units.len() * 2) as u16;
    let buf = rt::arena().alloc_tracked(max_len as usize, 8) as *mut u16;
    std::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
    (*nt_name).length = byte_len;
    (*nt_name).maximum_length = max_len;
    (*nt_name)._padding = 0;
    (*nt_name).buffer = buf;
    if !file_part.is_null() {
        if nt_text.ends_with('\\') {
            file_part.write(std::ptr::null());
        } else {
            let start = nt_text
                .rfind(['\\', '/'])
                .map(|idx| nt_text[..=idx].encode_utf16().count())
                .unwrap_or(0);
            file_part.write(buf.add(start));
        }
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
    let (class, size) = match information_class {
        4 => (0, 40), // FileBasicInformation
        5 => (1, 24), // FileStandardInformation
        9 => (2, 0),  // FileNameInformation
        _ => return 0xc000_0003_u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    let previous_error = rt::guest_last_error();
    let result = unsafe {
        crate::storage::GetFileInformationByHandleEx(file, class, information, length)
    };
    let status = match (result, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
        (_, 122) => 0xc000_0004_u32 as i32, // STATUS_INFO_LENGTH_MISMATCH
        (_, 234) => 0x8000_0005_u32 as i32, // STATUS_BUFFER_OVERFLOW
        _ => STATUS_INVALID_PARAMETER,
    };
    let transferred = match (result, size) {
        (1, 0) => 4 + unsafe { information.cast::<u32>().read_unaligned() } as usize,
        (1, size) => size,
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
    let (status, bytes) =
        match crate::storage::nt_directory::query(file, class, pattern, restart != 0, single != 0, output) {
            Ok(bytes) => (STATUS_SUCCESS, bytes),
            Err(status) => (status, 0),
        };
    unsafe { write_io_status(io_status, status, bytes) };
    if event != 0 {
        crate::sync::SetEvent(event);
    }
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySystemInformation(
    class: u32,
    information: *mut u8,
    length: u32,
    returned: *mut u32,
) -> NtStatus {
    let size = match class {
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
        output[32..56].copy_from_slice(&system[8..32]);
        output[56] = value(32).min(255) as u8;
    } else {
        output[..2].copy_from_slice(&system[..2]);
        output[2..6].copy_from_slice(&system[44..48]);
        output[6..8].copy_from_slice(&(value(32) as u16).to_le_bytes());
    }
    STATUS_SUCCESS
}
