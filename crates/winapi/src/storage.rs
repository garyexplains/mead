//! Host-backed file storage for guest Win32 file APIs.
//!
//! Guest handles are mead-owned tokens; the bytes live in the host file
//! system. This is deliberately small: open/create, read, write, close,
//! attributes, and directory enumeration — enough for applications that keep
//! a settings or state file next to their executable.

use std::fs::File;
use std::io::{Read, Write};

use mead_rt as rt;

#[cfg(target_os = "linux")]
pub(crate) mod drives;
#[cfg(target_os = "linux")]
pub(crate) mod named_mapping;
#[cfg(target_os = "linux")]
pub mod named_pipe;
#[cfg(target_os = "linux")]
mod anonymous_mapping;
#[cfg(target_os = "linux")]
pub mod anonymous_pipe;
#[cfg(target_os = "linux")]
pub(crate) mod directory_changes;
#[cfg(target_os = "linux")]
pub(crate) mod nt_directory;

#[cfg(target_os = "linux")]
pub(crate) fn config_dir() -> std::io::Result<std::path::PathBuf> {
    use std::path::PathBuf;

    static CONFIG: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    if let Some(path) = CONFIG.get() {
        return Ok(path.clone());
    }
    let path = std::env::var_os("MEAD_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".mead")))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "HOME is unset"))?;
    let path = std::path::absolute(path)?;
    Ok(CONFIG.get_or_init(|| path).clone())
}

#[cfg(target_os = "linux")]
pub fn initialize_drives(image: &std::path::Path) -> std::io::Result<(std::path::PathBuf, String)> {
    drives::initialize(image)
}

#[cfg(target_os = "linux")]
pub const VC_REDIST_X64_DIRECTORY: &str = r"C:\Runtimes\VC14\x64";

#[cfg(target_os = "linux")]
pub fn installer_destination(path: &str) -> std::io::Result<std::path::PathBuf> {
    if !path.get(..3).is_some_and(|prefix| prefix.eq_ignore_ascii_case("C:\\")) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "installer destination must be on guest C:"));
    }
    writable_host_path(path)
}

pub fn host_path(path: &str) -> std::io::Result<std::path::PathBuf> {
    translated_path(path, false)
}

pub(crate) fn writable_host_path(path: &str) -> std::io::Result<std::path::PathBuf> {
    translated_path(path, true)
}

fn translated_path(path: &str, _write: bool) -> std::io::Result<std::path::PathBuf> {
    if path.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "empty file path"));
    }
    #[cfg(target_os = "linux")]
    if let Some(path) = drives::host_path(path, _write) {
        return path;
    }
    #[cfg(target_os = "linux")]
    return Ok(path.replace('\\', "/").into());
    #[cfg(not(target_os = "linux"))]
    Ok(path.into())
}

pub(crate) fn file_error(error: &std::io::Error) -> u32 {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => 5,
        std::io::ErrorKind::AlreadyExists => 183,
        std::io::ErrorKind::InvalidInput => 123,
        std::io::ErrorKind::NotADirectory => 3,
        _ => 2,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn dos_path(path: &std::path::Path) -> Option<String> {
    drives::guest_path(path).unwrap_or_else(|| {
        Some(format!("C:{}", path.to_string_lossy().replace('/', "\\")))
    })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetFinalPathNameByHandleW(
    handle: usize, buffer: *mut u16, count: u32, flags: u32,
) -> u32 {
    use std::os::fd::AsRawFd;
    if flags & !12 != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(path) = with_file(handle, |entry| match entry {
        HostFile::Disk { file, path, .. } if !path.is_empty() => {
            std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
        }
        _ => None,
    }).flatten() else {
        rt::set_guest_last_error(6);
        return 0;
    };
    let Some(dos) = dos_path(&path) else {
        rt::set_guest_last_error(3);
        return 0;
    };
    let text = if flags & 4 != 0 { dos[2..].to_owned() } else { format!(r"\\?\{dos}") };
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    if buffer.is_null() || (count as usize) < units.len() {
        return units.len() as u32;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len()) };
    units.len() as u32 - 1
}

pub(crate) const PROGRAM_FILES: &str = r"C:\Program Files";

/// Handle namespace for real files. Console pseudo-handles live below this.
const FILE_HANDLE_BASE: usize = 0x4000;

/// What a guest file handle refers to.
enum HostFile {
    /// A host file plus the guest-visible path.
    Disk {
        file: File,
        path: String,
        #[cfg(target_os = "linux")]
        delete_on_close: bool,
        #[cfg(target_os = "linux")]
        granted_access: u32,
    },
    /// The console input stream.
    ConsoleIn,
    /// The console output stream.
    ConsoleOut,
    /// The console error stream.
    ConsoleErr,
}

/// The open-handle table.
static FILES: std::sync::Mutex<Vec<Option<HostFile>>> = std::sync::Mutex::new(Vec::new());

fn push_file(host: HostFile) -> usize {
    let mut files = FILES.lock().unwrap();
    files.push(Some(host));
    FILE_HANDLE_BASE + files.len() - 1
}

#[cfg(target_os = "linux")]
pub(crate) mod file_lock;

fn with_file<T>(handle: usize, f: impl FnOnce(&mut HostFile) -> T) -> Option<T> {
    let mut files = FILES.lock().unwrap();
    if handle < FILE_HANDLE_BASE {
        return None;
    }
    let index = handle - FILE_HANDLE_BASE;
    files.get_mut(index)?.as_mut().map(f)
}

#[cfg(target_os = "linux")]
pub(crate) fn duplicate_file_handle(handle: usize) -> std::io::Result<usize> {
    match handle {
        mead_console::HSTD_INPUT => return Ok(push_file(HostFile::ConsoleIn)),
        mead_console::HSTD_OUTPUT => return Ok(push_file(HostFile::ConsoleOut)),
        mead_console::HSTD_ERROR => return Ok(push_file(HostFile::ConsoleErr)),
        _ => {}
    }
    let copy = with_file(handle, |entry| {
        Ok(match entry {
            HostFile::Disk { file, path, delete_on_close: false, granted_access } => HostFile::Disk {
                file: file.try_clone()?,
                path: path.clone(),
                delete_on_close: false,
                granted_access: *granted_access,
            },
            HostFile::Disk { delete_on_close: true, .. } => {
                return Err(std::io::Error::from(std::io::ErrorKind::Unsupported));
            }
            HostFile::ConsoleIn => HostFile::ConsoleIn,
            HostFile::ConsoleOut => HostFile::ConsoleOut,
            HostFile::ConsoleErr => HostFile::ConsoleErr,
        })
    }).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))??;
    Ok(push_file(copy))
}

/// Register the three console pseudo-handles so file APIs can recognise them.
pub fn register_console_handles() {
    let mut files = FILES.lock().unwrap();
    files.push(Some(HostFile::ConsoleIn));
    files.push(Some(HostFile::ConsoleOut));
    files.push(Some(HostFile::ConsoleErr));
}

/// Is this handle one of the console pseudo-handles?
pub fn is_console_handle(handle: usize) -> bool {
    handle == mead_console::HSTD_INPUT
        || handle == mead_console::HSTD_OUTPUT
        || handle == mead_console::HSTD_ERROR
}

#[cfg(target_os = "linux")]
pub(crate) fn stdio_index(handle: usize) -> Option<u32> {
    match handle {
        mead_console::HSTD_INPUT => Some(0),
        mead_console::HSTD_OUTPUT => Some(1),
        mead_console::HSTD_ERROR => Some(2),
        _ => with_file(handle, |file| match file {
            HostFile::ConsoleIn => Some(0),
            HostFile::ConsoleOut => Some(1),
            HostFile::ConsoleErr => Some(2),
            _ => None,
        }).flatten(),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn is_terminal(index: u32) -> bool {
    use std::io::IsTerminal;
    match index {
        0 => std::io::stdin().is_terminal(),
        1 => std::io::stdout().is_terminal(),
        2 => std::io::stderr().is_terminal(),
        _ => false,
    }
}

pub(crate) unsafe fn ansi_path(path: *const u8) -> Option<Vec<u16>> {
    if path.is_null() {
        return None;
    }
    let text = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_string_lossy();
    Some(text.encode_utf16().chain([0]).collect())
}

pub unsafe extern "win64" fn CreateFileA(
    name: *const u8, access: u32, share: u32, security: *const u8,
    disposition: u32, flags: u32, template: usize,
) -> usize {
    let wide = unsafe { ansi_path(name) };
    unsafe { CreateFileW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
        access, share, security, disposition, flags, template) }
}

pub unsafe extern "win64" fn GetFileAttributesA(path: *const u8) -> u32 {
    let wide = unsafe { ansi_path(path) };
    unsafe { GetFileAttributesW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

pub unsafe extern "win64" fn DeleteFileA(path: *const u8) -> i32 {
    let wide = unsafe { ansi_path(path) };
    unsafe { DeleteFileW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

/// `CreateFileW` — open or create a host file for the guest.
pub unsafe extern "win64" fn CreateFileW(
    name: *const u16,
    desired_access: u32,
    _share_mode: u32,
    _security_attributes: *const u8,
    creation_disposition: u32,
    _flags_and_attributes: u32,
    _template_file: usize,
) -> usize {
    let path = rt::wide_to_string(name).unwrap_or_default();
    #[cfg(target_os = "linux")]
    if named_pipe::is_pipe_path(&path) {
        let handle = named_pipe::open(&path);
        if handle != usize::MAX && !_security_attributes.is_null()
            && unsafe { _security_attributes.cast::<u32>().read_unaligned() } >= 24
            && unsafe { _security_attributes.add(16).cast::<i32>().read_unaligned() } != 0
            && named_pipe::inheritable(handle)
        {
            inherited_files::mark(handle);
        }
        return handle;
    }
    if path.is_empty() {
        rt::set_guest_last_error(123); // ERROR_ENVVAR_NOT_FOUND
        return usize::MAX; // INVALID_HANDLE_VALUE
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_DATA: u32 = 1;
    const FILE_WRITE_DATA: u32 = 2;
    const FILE_APPEND_DATA: u32 = 4;
    const CREATE_NEW: u32 = 1;
    const CREATE_ALWAYS: u32 = 2;
    const OPEN_EXISTING: u32 = 3;
    const OPEN_ALWAYS: u32 = 4;
    const TRUNCATE_EXISTING: u32 = 5;

    let wants_read = desired_access & (GENERIC_READ | FILE_READ_DATA) != 0;
    let can_overwrite = desired_access & (GENERIC_WRITE | FILE_WRITE_DATA) != 0;
    let append_only = desired_access & FILE_APPEND_DATA != 0 && !can_overwrite;
    let wants_write = can_overwrite || append_only;
    rt::log(format_args!(
        "CreateFileW({path:?}) access=0x{desired_access:X} disposition={creation_disposition} flags=0x{_flags_and_attributes:X}"
    ));
    if creation_disposition == OPEN_EXISTING {
        if path.eq_ignore_ascii_case("CONIN$") {
            return mead_console::HSTD_INPUT;
        }
        if path.eq_ignore_ascii_case("CONOUT$") {
            return mead_console::HSTD_OUTPUT;
        }
    }
    #[cfg(target_os = "linux")]
    if path.eq_ignore_ascii_case("NUL") || path.eq_ignore_ascii_case(r"\\.\NUL") {
        return match std::fs::OpenOptions::new()
            .read(wants_read || !wants_write)
            .write(wants_write)
            .open("/dev/null")
        {
            Ok(file) => {
                rt::set_guest_last_error(0);
                push_file(HostFile::Disk { file, path: "NUL".into(), delete_on_close: false,
                    granted_access: file_granted_access(desired_access, false),
                })
            }
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                usize::MAX
            }
        };
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(wants_read || !wants_write);
    options.write(wants_write);
    match creation_disposition {
        CREATE_NEW => {
            options.write(true).create_new(true);
        }
        CREATE_ALWAYS => {
            options.write(true).create(true).truncate(true);
        }
        OPEN_EXISTING => {
            options.read(true);
        }
        OPEN_ALWAYS => {
            options.read(true).write(wants_write).create(true);
        }
        TRUNCATE_EXISTING => {
            options.write(true).truncate(true);
        }
        _ => {
            options.read(true);
        }
    }

    if append_only {
        options.append(true);
    }

    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    let delete_on_close = _flags_and_attributes & FILE_FLAG_DELETE_ON_CLOSE != 0;
    let writing = wants_write || delete_on_close
        || matches!(creation_disposition, CREATE_NEW | CREATE_ALWAYS | OPEN_ALWAYS | TRUNCATE_EXISTING);
    let host = translated_path(&path, writing);
    match host.and_then(|host| {
        #[cfg(target_os = "linux")]
        if creation_disposition == OPEN_EXISTING
            && _flags_and_attributes & 0x0200_0000 != 0 // FILE_FLAG_BACKUP_SEMANTICS
            && host.is_dir()
        {
            // Linux opens directory descriptors read-only. They still support futimens.
            return File::open(host);
        }
        options.open(host)
    }) {
        Ok(file) => {
            let handle = push_file(HostFile::Disk {
                file,
                path: path.clone(),
                #[cfg(target_os = "linux")]
                delete_on_close,
                #[cfg(target_os = "linux")]
                granted_access: file_granted_access(desired_access, delete_on_close),
            });
            rt::log(format_args!("CreateFileW({path:?}) -> handle {handle:#X}"));
            rt::set_guest_last_error(0);
            handle
        }
        Err(err) => {
            rt::log(format_args!("CreateFileW({path:?}) failed: {err}"));
            rt::set_guest_last_error(file_error(&err));
            usize::MAX
        }
    }
}

unsafe fn disk_io_at_offset(
    file: &mut File,
    overlapped: *mut u8,
    write: bool,
    operation: impl FnOnce(&mut File) -> std::io::Result<usize>,
) -> std::io::Result<usize> {
    use std::io::{Seek, SeekFrom};

    if overlapped.is_null() {
        return operation(file);
    }
    let offset = unsafe { overlapped.add(16).cast::<u64>().read_unaligned() };
    let seek = if write && offset == u64::MAX { SeekFrom::End(0) } else { SeekFrom::Start(offset) };
    let start = file.seek(seek)?;
    let count = operation(file)?;
    unsafe {
        overlapped.cast::<usize>().write_unaligned(0); // STATUS_SUCCESS
        overlapped.add(8).cast::<usize>().write_unaligned(count);
        overlapped.add(16).cast::<u64>().write_unaligned(start + count as u64);
        let event = overlapped.add(24).cast::<usize>().read_unaligned() & !1;
        if event != 0 {
            crate::sync::SetEvent(event);
        }
    }
    Ok(count)
}

/// `ReadFile` — read guest bytes from a host file.
pub unsafe extern "win64" fn ReadFile(
    handle: usize,
    buffer: *mut u8,
    bytes: u32,
    read: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    rt::log(format_args!("ReadFile(handle={handle:#X}, bytes={bytes})"));
    if !read.is_null() {
        unsafe { read.write_unaligned(0) };
    }
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = anonymous_pipe::read(
        handle,
        unsafe { std::slice::from_raw_parts_mut(buffer, bytes as usize) },
    ) {
        return pipe_io_result(result, read);
    }
    // The console pseudo-handles are not in the file table; serve them
    // directly so guest diagnostics (panic messages) reach the terminal.
    #[cfg(target_os = "linux")]
    if named_pipe::contains(handle) {
        if !overlapped.is_null() {
            return unsafe { named_pipe::overlapped::read(handle, buffer, bytes, read, overlapped) };
        }
        if buffer.is_null() && bytes != 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let buffer = if bytes == 0 { &mut [][..] }
            else { unsafe { std::slice::from_raw_parts_mut(buffer, bytes as usize) } };
        return match named_pipe::read(handle, buffer).unwrap_or(Err(6)) {
            Ok((count, more)) => {
                if !read.is_null() { unsafe { read.write_unaligned(count as u32) }; }
                if more { rt::set_guest_last_error(234); 0 }
                else if count == 0 && bytes != 0 { rt::set_guest_last_error(109); 0 }
                else { 1 }
            }
            Err(error) => { rt::set_guest_last_error(error); 0 }
        };
    }
    if is_console_handle(handle) {
        let target = std::slice::from_raw_parts_mut(buffer, bytes as usize);
        let result = match handle {
            mead_console::HSTD_INPUT => std::io::stdin().read(target),
            _ => Ok(0),
        };
        return match result {
            Ok(count) => {
                if !read.is_null() {
                    *read = count as u32;
                }
                rt::set_guest_last_error(0);
                1
            }
            Err(err) => {
                rt::log(format_args!("ReadFile(console) failed: {err}"));
                rt::set_guest_last_error(5);
                0
            }
        };
    }

    let target = std::slice::from_raw_parts_mut(buffer, bytes as usize);
    let result = with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => unsafe {
            disk_io_at_offset(file, overlapped, false, |file| file.read(target))
        },
        HostFile::ConsoleIn => std::io::stdin().read(target),
        _ => Ok(0),
    });
    match result {
        Some(Ok(count)) => {
            #[cfg(target_os = "linux")]
            crate::sync::io_completion::complete_file(handle, count, overlapped);
            if !read.is_null() {
                *read = count as u32;
            }
            rt::set_guest_last_error(0);
            1
        }
        Some(Err(err)) => {
            rt::log(format_args!("ReadFile(handle {handle:#X}) failed: {err}"));
            rt::set_guest_last_error(5);
            0
        }
        None => {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            0
        }
    }
}

/// `WriteFile` — write guest bytes to a host file or console stream.
pub unsafe extern "win64" fn WriteFile(
    handle: usize,
    buffer: *const u8,
    bytes: u32,
    written: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    if !written.is_null() {
        unsafe { written.write_unaligned(0) };
    }
    let shown = (bytes as usize).min(64);
    let preview = match buffer.is_null() {
        true => "(null)".to_string(),
        false => {
            let slice = std::slice::from_raw_parts(buffer, shown);
            String::from_utf8_lossy(slice).trim_end().to_string()
        }
    };
    rt::log(format_args!(
        "WriteFile(h=0x{handle:X}, n={bytes}) {preview:?}"
    ));
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let source = std::slice::from_raw_parts(buffer, bytes as usize);
    #[cfg(target_os = "linux")]
    if let Some(result) = anonymous_pipe::write(handle, source) {
        return pipe_io_result(result, written);
    }
    // Console pseudo-handles bypass the file table.
    #[cfg(target_os = "linux")]
    if named_pipe::contains(handle) {
        if !overlapped.is_null() {
            return unsafe { named_pipe::overlapped::write(handle, buffer, bytes, written, overlapped) };
        }
        if buffer.is_null() && bytes != 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let buffer = if bytes == 0 { &[][..] }
            else { unsafe { std::slice::from_raw_parts(buffer, bytes as usize) } };
        return match named_pipe::write(handle, buffer).unwrap_or(Err(6)) {
            Ok(count) => {
                if !written.is_null() { unsafe { written.write_unaligned(count as u32) }; }
                1
            }
            Err(error) => { rt::set_guest_last_error(error); 0 }
        };
    }
    if is_console_handle(handle) {
        let result = match handle {
            mead_console::HSTD_OUTPUT => std::io::stdout().write_all(source).map(|()| source.len()),
            mead_console::HSTD_ERROR => std::io::stderr().write_all(source).map(|()| source.len()),
            _ => Ok(0),
        };
        return match result {
            Ok(count) => {
                if !written.is_null() {
                    *written = count as u32;
                }
                rt::set_guest_last_error(0);
                1
            }
            Err(err) => {
                rt::log(format_args!("WriteFile(console) failed: {err}"));
                rt::set_guest_last_error(5);
                0
            }
        };
    }

    let result = with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => unsafe {
            disk_io_at_offset(file, overlapped, true, |file| file.write(source))
        },
        HostFile::ConsoleOut => std::io::stdout().write_all(source).map(|()| source.len()),
        HostFile::ConsoleErr => std::io::stderr().write_all(source).map(|()| source.len()),
        HostFile::ConsoleIn => Ok(0),
    });
    match result {
        Some(Ok(count)) => {
            #[cfg(target_os = "linux")]
            crate::sync::io_completion::complete_file(handle, count, overlapped);
            if !written.is_null() {
                *written = count as u32;
            }
            rt::set_guest_last_error(0);
            1
        }
        Some(Err(err)) => {
            rt::log(format_args!("WriteFile(handle {handle:#X}) failed: {err}"));
            rt::set_guest_last_error(5);
            0
        }
        None => {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            0
        }
    }
}

#[cfg(target_os = "linux")]
fn pipe_io_result(result: Result<usize, u32>, transferred: *mut u32) -> i32 {
    match result {
        Ok(count) => {
            if !transferred.is_null() {
                unsafe { transferred.write_unaligned(count as u32) };
            }
            1
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(target_os = "linux")]
fn file_granted_access(requested: u32, delete_on_close: bool) -> u32 {
    let mut access = requested & 0x0fff_ffff;
    for (generic, specific) in [
        (0x8000_0000, 0x0012_0089), // FILE_GENERIC_READ
        (0x4000_0000, 0x0012_0116), // FILE_GENERIC_WRITE
        (0x2000_0000, 0x0012_00a0), // FILE_GENERIC_EXECUTE
        (0x1000_0000, 0x001f_01ff), // FILE_ALL_ACCESS
    ] {
        if requested & generic != 0 {
            access |= specific;
        }
    }
    if delete_on_close {
        access |= 0x0001_0000; // DELETE
    }
    access
}

#[cfg(target_os = "linux")]
fn descriptor_granted_access(file: &File) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn fcntl(fd: i32, command: i32, ...) -> i32;
    }
    let flags = unsafe { fcntl(file.as_raw_fd(), 3) }; // F_GETFL
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(match flags & 3 {
        0 => 0x0012_0089,
        1 => 0x0012_0116,
        _ => 0x0012_019f,
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn disk_handle_access(handle: usize) -> Option<u32> {
    with_file(handle, |file| match file {
        HostFile::Disk { granted_access, .. } => Some(*granted_access),
        _ => None,
    }).flatten()
}

#[cfg(target_os = "linux")]
pub(crate) fn can_complete_io(handle: usize) -> bool {
    crate::winsock::is_socket(handle) || named_pipe::completion_capable(handle) || with_file(handle, |file| matches!(file, HostFile::Disk { .. })).unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetOverlappedResult(
    handle: usize, overlapped: *const u8, count: *mut u32, wait: i32,
) -> i32 {
    if overlapped.is_null() || count.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if !can_complete_io(handle) {
        rt::set_guest_last_error(6);
        return 0;
    }
    if wait != 0 {
        if crate::winsock::is_socket(handle) {
            crate::winsock::overlapped::wait_for_completion(handle, overlapped as usize);
        } else {
            directory_changes::wait(handle, overlapped as usize);
        }
    }
    unsafe { named_pipe::overlapped::result(handle, overlapped, count, wait != 0) }
}

#[cfg(target_os = "linux")]
pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(FILES.lock().unwrap().iter().enumerate().filter_map(|(index, file)| {
        file.as_ref().map(|_| FILE_HANDLE_BASE + index)
    }));
    handles.extend(FILE_MAPPINGS.lock().unwrap().keys().copied());
    named_mapping::append_handles(handles);
    named_pipe::append_handles(handles);
    anonymous_pipe::append_handles(handles);
}

#[cfg(target_os = "linux")]
pub(crate) fn export_disk_file(handle: usize) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;
    with_file(handle, |entry| {
        let HostFile::Disk { file, path, .. } = entry else {
            return Err(ErrorKind::Unsupported.into());
        };
        if path.is_empty() {
            return Err(ErrorKind::Unsupported.into());
        }
        let host = drives::host_path(path, true).ok_or(ErrorKind::Unsupported)??;
        let opened = file.metadata()?;
        let current = std::fs::metadata(host)?;
        if !opened.is_file() || opened.dev() != current.dev() || opened.ino() != current.ino() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(file.try_clone()?.into())
    }).unwrap_or_else(|| Err(ErrorKind::NotFound.into()))
}

#[cfg(target_os = "linux")]
pub(crate) fn receive_disk_file(fd: std::os::fd::OwnedFd) -> std::io::Result<usize> {
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let granted_access = descriptor_granted_access(&file)?;
    Ok(push_file(HostFile::Disk { file, path: String::new(), delete_on_close: false, granted_access }))
}

/// `CloseHandle` — close a guest file handle.
pub extern "win64" fn CloseHandle(handle: usize) -> i32 {
    #[cfg(target_os = "linux")]
    if named_pipe::close(handle) {
        crate::sync::io_completion::detach_file(handle);
        return 1;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::kernel32::linux_jobs::close(handle) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::kernel32::close_query_process_handle(handle) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::sync::io_completion::close(handle) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::kernel32::close_process_token(handle) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = anonymous_pipe::close(handle) { return result; }
    #[cfg(target_os = "linux")]
    if named_mapping::close(handle) { return 1; }
    if (0x6500_0000..0x6600_0000).contains(&handle) {
        let closed = FILE_MAPPINGS.lock().unwrap().remove(&handle).is_some();
        #[cfg(target_os = "linux")]
        inherited_files::forget(handle);
        if !closed {
            rt::set_guest_last_error(6);
        }
        return i32::from(closed);
    }
    if let Some(result) = crate::sync::close_sync_handle(handle) {
        #[cfg(not(windows))]
        if result != 0 {
            crate::kernel32::forget_thread_handle(handle);
            #[cfg(target_os = "linux")]
            crate::kernel32::forget_child_process_handle(handle);
        }
        return result;
    }
    if handle < FILE_HANDLE_BASE {
        return 1;
    }
    let index = handle - FILE_HANDLE_BASE;
    #[cfg(target_os = "linux")]
    inherited_files::forget(handle);
    #[cfg(target_os = "linux")]
    nt_directory::close(handle);
    let entry = FILES.lock().unwrap().get_mut(index).and_then(Option::take);
    #[cfg(target_os = "linux")]
    {
        directory_changes::close(handle);
        crate::sync::io_completion::detach_file(handle);
    }
    let Some(_entry) = entry else {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    };
    #[cfg(target_os = "linux")]
    if let HostFile::Disk { file, path, delete_on_close: true, .. } = &_entry {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(open_file), Ok(host)) = (file.metadata(), writable_host_path(path)) {
            if std::fs::metadata(&host).is_ok_and(|current| {
                open_file.dev() == current.dev() && open_file.ino() == current.ino()
            }) {
                let _ = std::fs::remove_file(host);
            }
        }
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn close_guest_handle(handle: usize) -> i32 {
    if !crate::kernel32::strict_handle_check_enabled() {
        return CloseHandle(handle);
    }
    if handle >= FILE_HANDLE_BASE && CloseHandle(handle) != 0 {
        return 1;
    }
    // Strict handle checks raise STATUS_INVALID_HANDLE. Until guest exception
    // dispatch is available, terminate the guest on the unhandled exception.
    const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
    rt::log(format_args!("CloseHandle({handle:#x}): strict handle violation"));
    std::process::exit(STATUS_INVALID_HANDLE as i32);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateNamedPipeA(
    name: *const u8, open_mode: u32, pipe_mode: u32, max_instances: u32,
    out_buffer: u32, in_buffer: u32, timeout: u32, attributes: *const u8,
) -> usize {
    if name.is_null() {
        rt::set_guest_last_error(87);
        return usize::MAX;
    }
    let units: Vec<u16> = unsafe { std::ffi::CStr::from_ptr(name.cast()) }
        .to_bytes().iter().copied().map(u16::from).chain([0]).collect();
    unsafe { CreateNamedPipeW(units.as_ptr(), open_mode, pipe_mode, max_instances,
        out_buffer, in_buffer, timeout, attributes) }
}

/// `GetFileType` — disk for files, character for the console.
#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateNamedPipeW(
    name: *const u16,
    open_mode: u32,
    pipe_mode: u32,
    max_instances: u32,
    _out_buffer: u32,
    _in_buffer: u32,
    _timeout: u32,
    attributes: *const u8,
) -> usize {
    if !attributes.is_null() {
        if unsafe { attributes.cast::<u32>().read_unaligned() } < 24 {
            rt::set_guest_last_error(87);
            return usize::MAX;
        }
        let descriptor = unsafe { attributes.add(8).cast::<*const u8>().read_unaligned() };
        if !descriptor.is_null()
            && !unsafe { named_pipe::uses_default_access(descriptor) }
        {
            rt::set_guest_last_error(50);
            return usize::MAX;
        }
    }
    let Some(path) = (unsafe { rt::wide_to_string(name) }) else {
        rt::set_guest_last_error(87);
        return usize::MAX;
    };
    let handle = named_pipe::create(&path, open_mode, pipe_mode, max_instances);
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        if handle == usize::MAX {
            let error = rt::guest_last_error();
            rt::log(format_args!(
                "CreateNamedPipeW({path:?}, open={open_mode:#x}, mode={pipe_mode:#x}, instances={max_instances}) failed: {error}"
            ));
        } else {
            rt::log(format_args!("CreateNamedPipeW({path:?}) -> {handle:#x}"));
        }
    }
    handle
}

#[cfg(target_os = "linux")]
pub extern "win64" fn ConnectNamedPipe(handle: usize, overlapped: usize) -> i32 {
    let result = named_pipe::connect(handle, overlapped);
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        let error = if result == 0 { rt::guest_last_error() } else { 0 };
        rt::log(format_args!(
            "ConnectNamedPipe(handle={handle:#x}, overlapped={overlapped:#x}) -> {result}, error={error}"
        ));
    }
    result
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetHandleInformation(handle: usize, mask: u32, flags: u32) -> i32 {
    let result = match anonymous_pipe::set_flags(handle, mask, flags) {
        Err(6) if mask & !1 != 0 => Err(87),
        Err(6) if named_pipe::inheritable(handle) || section_inheritable(handle)
            || with_file(handle, |file| matches!(file, HostFile::Disk { .. })).unwrap_or(false) =>
        {
            if mask & 1 != 0 {
                inherited_files::set_inherit(handle, flags & 1 != 0);
            }
            Ok(())
        }
        result => result,
    };
    match result {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetHandleInformation(handle: usize, flags: *mut u32) -> i32 {
    if flags.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let value = anonymous_pipe::flags(handle).or_else(|| {
        let valid = named_pipe::contains(handle)
            || file_mapping_size(handle).is_some()
            || with_file(handle, |_| ()).is_some()
            || is_console_handle(handle)
            || crate::sync::contains_handle(handle)
            || crate::kernel32::process_token(handle).is_some();
        valid.then(|| u32::from(inherited_files::is_inheritable(handle)))
    });
    let Some(value) = value else {
        rt::set_guest_last_error(6);
        return 0;
    };
    unsafe { flags.write_unaligned(value) };
    1
}

pub extern "win64" fn GetFileType(handle: usize) -> u32 {
    #[cfg(target_os = "linux")]
    if let Some(fd) = stdio_index(handle) {
        use std::os::unix::fs::FileTypeExt;
        return match std::fs::metadata(format!("/proc/self/fd/{fd}")) {
            Ok(metadata) => {
                let kind = metadata.file_type();
                if kind.is_fifo() || kind.is_socket() { 3 }
                else if kind.is_char_device() { 2 }
                else { 1 }
            }
            Err(_) => {
                rt::set_guest_last_error(6);
                0
            }
        };
    }
    #[cfg(target_os = "linux")]
    if named_pipe::contains(handle) || anonymous_pipe::flags(handle).is_some() {
        return 3; // FILE_TYPE_PIPE
    }
    #[cfg(target_os = "linux")]
    if with_file(handle, |file| matches!(file, HostFile::Disk { path, .. } if path == "NUL")).unwrap_or(false) {
        return 2; // FILE_TYPE_CHAR
    }
    if is_console_handle(handle) {
        2 // FILE_TYPE_CHAR
    } else {
        1 // FILE_TYPE_DISK
    }
}

/// `GetFileAttributesW` — attributes of a host path.
pub unsafe extern "win64" fn GetFileAttributesW(name: *const u16) -> u32 {
    let path = rt::wide_to_string(name).unwrap_or_default();
    match host_path(&path).and_then(std::fs::metadata) {
        Ok(metadata) => {
            const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
            const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
            if metadata.is_dir() {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            }
        }
        Err(_) => {
            rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
            0xFFFF_FFFF // INVALID_FILE_ATTRIBUTES
        }
    }
}

/// `GetFileInformationByHandle` — fill a `BY_HANDLE_FILE_INFORMATION`.
///
/// The x64 layout is:
/// `0x00` attributes, `0x04` creation FILETIME, `0x0C` access FILETIME,
/// `0x14` write FILETIME, `0x1C` volume serial, `0x20` size high,
/// `0x24` size low, `0x28` links, `0x2C` index high, `0x30` index low.
/// FILETIME is **eight** bytes (low dword, high dword) — getting this wrong
/// makes the guest read a counter as a pointer.
pub unsafe extern "win64" fn GetFileInformationByHandle(
    handle: usize,
    information: *mut u8,
) -> i32 {
    rt::log(format_args!(
        "GetFileInformationByHandle(handle={handle:#X}, info={information:?})"
    ));
    with_file(handle, |host| {
        if let HostFile::Disk { file, path, .. } = host {
            let Ok(_metadata) = file.metadata() else {
                return 0;
            };
            let info = information as *mut u32;
            let file_time = filetime(&_metadata);
            info.write(0x80); // dwFileAttributes: FILE_ATTRIBUTE_NORMAL
            info.add(1).write(file_time.0); // ftCreationTime low
            info.add(2).write(file_time.1); // ftCreationTime high
            info.add(3).write(file_time.0); // ftLastAccessTime low
            info.add(4).write(file_time.1); // ftLastAccessTime high
            info.add(5).write(file_time.0); // ftLastWriteTime low
            info.add(6).write(file_time.1); // ftLastWriteTime high
            info.add(7).write(0); // dwVolumeSerialNumber
            info.add(8).write((_metadata.len() >> 32) as u32); // nFileSizeHigh
            info.add(9).write(_metadata.len() as u32); // nFileSizeLow
            info.add(10).write(1); // nNumberOfLinks
            info.add(11).write(0); // nFileIndexHigh
            info.add(12).write(0); // nFileIndexLow
            let _ = path;
        }
        1
    })
    .unwrap_or(0)
}

/// Windows FILETIME (low dword, high dword) for a file's timestamp.
fn filetime(metadata: &std::fs::Metadata) -> (u32, u32) {
    use std::time::UNIX_EPOCH;
    let modified = metadata
        .modified()
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // FILETIME counts 100 ns ticks from 1601-01-01.
    const TICKS_1601_TO_1970: u64 = 116_444_736_000_000_000;
    let ticks = TICKS_1601_TO_1970 + (modified.as_nanos() / 100) as u64;
    ((ticks & 0xFFFF_FFFF) as u32, (ticks >> 32) as u32)
}

#[cfg(target_os = "linux")]
pub(crate) fn nt_file_all_information(handle: usize, output: &mut [u8]) -> (i32, usize) {
    use std::{io::Seek, os::unix::fs::MetadataExt};

    const NAME_OFFSET: usize = 96;
    const FIXED_SIZE: usize = NAME_OFFSET + 4;
    if output.len() < FIXED_SIZE {
        return (0xc000_0004u32 as i32, 0); // STATUS_INFO_LENGTH_MISMATCH
    }
    with_file(handle, |host| {
        let HostFile::Disk { file, path, delete_on_close, .. } = host else {
            return (0xc000_0008u32 as i32, 0);
        };
        let Ok(metadata) = file.metadata() else {
            return (0xc000_0001u32 as i32, 0);
        };
        let name: Vec<_> = path.encode_utf16().collect();
        let available = (output.len() - FIXED_SIZE) / 2;
        let written = FIXED_SIZE + 2 * available.min(name.len());
        output[..written].fill(0);
        let (low, high) = filetime(&metadata);
        let time = (u64::from(low) | u64::from(high) << 32).to_le_bytes();
        for field in output[..32].chunks_exact_mut(8) {
            field.copy_from_slice(&time);
        }
        let is_directory = metadata.is_dir();
        let attributes = if is_directory { 0x10u32 } else { 0x80 };
        output[32..36].copy_from_slice(&attributes.to_le_bytes());
        output[40..48].copy_from_slice(&(metadata.blocks() * 512).to_le_bytes());
        output[48..56].copy_from_slice(&metadata.len().to_le_bytes());
        output[56..60].copy_from_slice(&(metadata.nlink() as u32).to_le_bytes());
        output[60] = u8::from(*delete_on_close);
        output[61] = u8::from(is_directory);
        output[64..72].copy_from_slice(&metadata.ino().to_le_bytes());
        output[80..88].copy_from_slice(&file.stream_position().unwrap_or(0).to_le_bytes());
        output[NAME_OFFSET..FIXED_SIZE].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
        for (slot, unit) in output[FIXED_SIZE..written].chunks_exact_mut(2).zip(name.iter()) {
            slot.copy_from_slice(&unit.to_le_bytes());
        }
        let status = if available < name.len() { 0x8000_0005u32 as i32 } else { 0 };
        (status, written)
    }).unwrap_or((0xc000_0008u32 as i32, 0))
}

/// `GetFileInformationByHandleEx` — only the file-name and standard-info
/// classes the guests ask for are answered.
pub unsafe extern "win64" fn GetFileInformationByHandleEx(
    handle: usize,
    info_class: u32,
    information: *mut u8,
    size: u32,
) -> i32 {
    if information.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let result = with_file(handle, |host| {
        let HostFile::Disk {
            file,
            path,
            #[cfg(target_os = "linux")]
            delete_on_close,
            ..
        } = host else { return Err(6) };
        let metadata = file.metadata().map_err(|error| file_error(&error))?;
        let is_dir = metadata.is_dir();
        match info_class {
            0 if size >= 40 => { // FileBasicInfo
                let (low, high) = filetime(&metadata);
                let time = u64::from(low) | u64::from(high) << 32;
                unsafe {
                    information.cast::<[u64; 4]>().write_unaligned([time; 4]);
                    information.add(32).cast::<u64>().write_unaligned(if is_dir { 0x10 } else { 0x80 });
                }
            }
            1 if size >= 24 => { // FileStandardInfo
                #[cfg(target_os = "linux")]
                let (blocks, links, pending) = {
                    use std::os::unix::fs::MetadataExt;
                    (metadata.blocks() * 512, metadata.nlink() as u32, *delete_on_close)
                };
                #[cfg(not(target_os = "linux"))]
                let (blocks, links, pending) = (metadata.len(), 1u32, false);
                unsafe {
                    information.cast::<[u64; 2]>().write_unaligned([blocks, metadata.len()]);
                    information.add(16).cast::<u32>().write_unaligned(links);
                    information.add(20).write(u8::from(pending));
                    information.add(21).write(u8::from(is_dir));
                    information.add(22).cast::<u16>().write_unaligned(0);
                }
            }
            2 => { // FileNameInfo
                let units: Vec<u16> = path.encode_utf16().collect();
                let bytes = (units.len() * 2) as u32;
                if bytes + 4 > size {
                    return Err(234);
                }
                unsafe {
                    information.cast::<u32>().write_unaligned(bytes);
                    for (index, unit) in units.into_iter().enumerate() {
                        information.add(4 + index * 2).cast::<u16>().write_unaligned(unit);
                    }
                }
            }
            0 | 1 => return Err(122),
            _ => return Err(87),
        }
        Ok(())
    }).unwrap_or(Err(6));
    match result {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn SetFileInformationByHandle(
    _handle: usize,
    _class: u32,
    _information: *const u8,
    _size: u32,
) -> i32 {
    #[cfg(target_os = "linux")]
    if matches!(_class, 3 | 4) {
        if _information.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        let result = if _class == 3 { // FileRenameInfo
            unsafe { rename_open_file(_handle, _information, _size) }
        } else if _size >= 1 { // FileDispositionInfo
            with_file(_handle, |host| match host {
                HostFile::Disk { delete_on_close, .. } => {
                    *delete_on_close = unsafe { _information.read() } != 0;
                    Ok(())
                }
                _ => Err(6),
            }).unwrap_or(Err(6))
        } else {
            Err(87)
        };
        return match result {
            Ok(()) => 1,
            Err(error) => {
                rt::set_guest_last_error(error);
                0
            }
        };
    }
    1
}

#[cfg(target_os = "linux")]
unsafe fn rename_open_file(handle: usize, information: *const u8, size: u32) -> Result<(), u32> {
    if size < 20 {
        return Err(87);
    }
    let length = unsafe { information.add(16).cast::<u32>().read_unaligned() };
    if length == 0 || length % 2 != 0 || length > size - 20 {
        return Err(87);
    }
    let root = unsafe { information.add(8).cast::<usize>().read_unaligned() };
    let units: Vec<u16> = (0..length as usize / 2)
        .map(|i| unsafe { information.add(20 + i * 2).cast::<u16>().read_unaligned() })
        .collect();
    let mut target = String::from_utf16_lossy(&units);
    if root != 0 {
        let directory = with_file(root, |file| match file {
            HostFile::Disk { path, .. } if !path.is_empty() => Some(path.clone()),
            _ => None,
        }).flatten().ok_or(6u32)?;
        target = format!("{}\\{target}", directory.trim_end_matches('\\'));
    }

    let replace = unsafe { information.read() } != 0;
    with_file(handle, |host| {
        let HostFile::Disk { path, .. } = host else { return Err(6) };
        if path.is_empty() {
            return Err(5);
        }
        let from = writable_host_path(path).map_err(|error| file_error(&error))?;
        let to = writable_host_path(&target).map_err(|error| file_error(&error))?;
        let result = if replace {
            std::fs::rename(from, to)
        } else {
            rename_without_replacement(&from, &to)
        };
        result.map_err(|error| file_error(&error))?;
        *path = target;
        Ok(())
    }).unwrap_or(Err(6))
}

#[cfg(target_os = "linux")]
fn rename_without_replacement(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::{CString, c_char, c_int};
    unsafe extern "C" {
        fn renameat2(fd_from: c_int, from: *const c_char, fd_to: c_int, to: *const c_char, flags: u32) -> c_int;
    }
    let from = CString::new(from.as_os_str().as_encoded_bytes())?;
    let to = CString::new(to.as_os_str().as_encoded_bytes())?;
    const AT_FDCWD: c_int = -100;
    const RENAME_NOREPLACE: u32 = 1;
    if unsafe { renameat2(AT_FDCWD, from.as_ptr(), AT_FDCWD, to.as_ptr(), RENAME_NOREPLACE) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Set access and modification times on an open disk file.
pub unsafe extern "win64" fn SetFileTime(
    _handle: usize,
    _creation: *const u8,
    _access: *const u8,
    _write: *const u8,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let mut times = std::fs::FileTimes::new();
        for (pointer, modified) in [(_access, false), (_write, true)] {
            if pointer.is_null() {
                continue;
            }
            let ticks = unsafe { pointer.cast::<u64>().read_unaligned() };
            if ticks == 0 || ticks == u64::MAX {
                continue;
            }
            let Some(time) = crate::kernel32::file_time::system_time(ticks) else {
                rt::set_guest_last_error(87);
                return 0;
            };
            times = if modified { times.set_modified(time) } else { times.set_accessed(time) };
        }
        return disk_file_result(_handle, |file| file.set_times(times));
    }
    #[cfg(not(target_os = "linux"))]
    1
}

#[cfg(target_os = "linux")]
fn disk_file_result(handle: usize, operation: impl FnOnce(&mut File) -> std::io::Result<()>) -> i32 {
    match with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => Some(operation(file)),
        _ => None,
    }).flatten() {
        Some(Ok(())) => 1,
        Some(Err(error)) => {
            rt::set_guest_last_error(file_error(&error));
            0
        }
        None => {
            rt::set_guest_last_error(6);
            0
        }
    }
}

/// `DeleteFileW` — delete a host path.
pub unsafe extern "win64" fn DeleteFileW(name: *const u16) -> i32 {
    let path = rt::wide_to_string(name).unwrap_or_default();
    match writable_host_path(&path).and_then(std::fs::remove_file) {
        Ok(()) => 1,
        Err(_) => {
            rt::set_guest_last_error(2);
            0
        }
    }
}

/// `MoveFileExW` — move or rename a host path.
pub unsafe extern "win64" fn MoveFileExW(
    existing: *const u16,
    new_name: *const u16,
    _flags: u32,
) -> i32 {
    let from = rt::wide_to_string(existing).unwrap_or_default();
    let to = rt::wide_to_string(new_name).unwrap_or_default();
    match writable_host_path(&from)
        .and_then(|from| writable_host_path(&to).and_then(|to| std::fs::rename(from, to)))
    {
        Ok(()) => 1,
        Err(err) => {
            rt::log(format_args!(
                "MoveFileExW({from:?} -> {to:?}) failed: {err}"
            ));
            rt::set_guest_last_error(2);
            0
        }
    }
}

#[derive(Clone, Debug)]
struct SearchEntry {
    name: String,
    is_dir: bool,
    size: u64,
    ft: (u32, u32),
}

static SEARCH_HANDLES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, std::collections::VecDeque<SearchEntry>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

static NEXT_SEARCH_HANDLE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0x1000);

unsafe fn write_find_data(data: *mut u8, entry: &SearchEntry) {
    if data.is_null() {
        return;
    }
    // WIN32_FIND_DATAW (592 bytes):
    // 0x00 dwFileAttributes, 0x04 ftCreationTime, 0x0C ftLastAccessTime,
    // 0x14 ftLastWriteTime, 0x1C nFileSizeHigh, 0x20 nFileSizeLow,
    // 0x24 dwReserved0, 0x28 dwReserved1, 0x2C cFileName[260].
    std::ptr::write_bytes(data, 0, 592);
    let attrs = if entry.is_dir { 0x10u32 } else { 0x80u32 };
    data.cast::<u32>().write(attrs);
    data.add(0x04).cast::<u32>().write(entry.ft.0);
    data.add(0x08).cast::<u32>().write(entry.ft.1);
    data.add(0x0C).cast::<u32>().write(entry.ft.0);
    data.add(0x10).cast::<u32>().write(entry.ft.1);
    data.add(0x14).cast::<u32>().write(entry.ft.0);
    data.add(0x18).cast::<u32>().write(entry.ft.1);
    data.add(0x1C)
        .cast::<u32>()
        .write((entry.size >> 32) as u32);
    data.add(0x20).cast::<u32>().write(entry.size as u32);
    let name_wide: Vec<u16> = entry.name.encode_utf16().collect();
    let name_ptr = data.add(0x2C) as *mut u16;
    let take = name_wide.len().min(259);
    for (index, unit) in name_wide.iter().take(take).enumerate() {
        name_ptr.add(index).write(*unit);
    }
    name_ptr.add(take).write(0);
}

fn wildcard_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*.*" {
        return true;
    }
    let pattern = if !name.contains('.') {
        pattern.strip_suffix(".*").unwrap_or(pattern)
    } else {
        pattern
    };
    let pattern = pattern.as_bytes();
    let name = name.as_bytes();
    let (mut p, mut n) = (0, 0);
    let mut star = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                star = Some((p, n));
            }
            Some(ch) if *ch == b'?' || ch.eq_ignore_ascii_case(&name[n]) => {
                p += 1;
                n += 1;
            }
            _ => {
                let Some((after, start)) = star else { return false };
                n = start + 1;
                p = after;
                star = Some((after, n));
            }
        }
    }
    pattern[p..].iter().all(|&ch| ch == b'*')
}

fn find_directory(pattern: &str) -> std::io::Result<(std::path::PathBuf, String)> {
    #[cfg(target_os = "linux")]
    if let Some(result) = drives::search_path(pattern) {
        return result;
    }
    let clean = pattern.trim_start_matches(r"\\?\").trim_start_matches(r"\??\");
    let path = host_path(clean)?;
    let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let wanted = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    Ok((directory.to_owned(), wanted))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn FindFirstChangeNotificationW(
    _path: *const u16,
    _subtree: i32,
    _notify_filter: u32,
) -> usize {
    // Report the unavailable notification backend with the Win32 failure handle.
    rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
    usize::MAX
}

/// `FindFirstFileExW` — enumerate matching directory entries.
pub unsafe extern "win64" fn FindFirstFileExW(
    pattern: *const u16,
    _info_class: u32,
    data: *mut u8,
    _search_op: u32,
    _filter: *mut u8,
    _additional_flags: u32,
) -> usize {
    let pattern = rt::wide_to_string(pattern).unwrap_or_default();
    rt::log(format_args!("FindFirstFileExW({pattern:?})"));
    if data.is_null() {
        rt::set_guest_last_error(87);
        return usize::MAX;
    }
    let (directory, wanted) = match find_directory(&pattern) {
        Ok(result) => result,
        Err(error) => {
            rt::set_guest_last_error(file_error(&error));
            return usize::MAX;
        }
    };
    let Ok(entries) = std::fs::read_dir(&directory) else {
        rt::set_guest_last_error(2);
        return usize::MAX;
    };
    let mut matched = std::collections::VecDeque::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if wildcard_matches(&wanted, &name) {
            let meta = entry.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let ft = meta
                .as_ref()
                .map(filetime)
                .unwrap_or((0xD550_0000, 0x01DB_3A00));
            matched.push_back(SearchEntry {
                name,
                is_dir,
                size,
                ft,
            });
        }
    }
    let Some(first) = matched.pop_front() else {
        rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
        return usize::MAX;
    };
    write_find_data(data, &first);
    let handle = NEXT_SEARCH_HANDLE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    SEARCH_HANDLES.lock().unwrap().insert(handle, matched);
    rt::set_guest_last_error(0);
    handle
}

#[cfg(target_os = "linux")]
static STREAM_SEARCHES: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

/// `FindClose` — close a search handle.
pub extern "win64" fn FindClose(handle: usize) -> i32 {
    #[cfg(target_os = "linux")]
    STREAM_SEARCHES.lock().unwrap().retain(|&search| search != handle);
    SEARCH_HANDLES.lock().unwrap().remove(&handle);
    1
}

/// `FindNextFileW` — return the next entry from an open search handle.
pub unsafe extern "win64" fn FindNextFileW(handle: usize, data: *mut u8) -> i32 {
    let next = SEARCH_HANDLES
        .lock()
        .unwrap()
        .get_mut(&handle)
        .and_then(|q| q.pop_front());
    match next {
        Some(entry) => {
            write_find_data(data, &entry);
            rt::set_guest_last_error(0);
            1
        }
        None => {
            rt::set_guest_last_error(18); // ERROR_NO_MORE_FILES
            0
        }
    }
}

/// `FlushFileBuffers` — flush buffered writes for a file or console handle.
pub extern "win64" fn FlushFileBuffers(handle: usize) -> i32 {
    if is_console_handle(handle) {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        return 1;
    }
    let _ = with_file(handle, |host| {
        if let HostFile::Disk { file, .. } = host {
            let _ = file.flush();
        }
    });
    1
}

/// `SetFilePointerEx` — seek within an open host file.
pub unsafe extern "win64" fn SetFilePointerEx(
    handle: usize,
    distance: i64,
    new_pointer: *mut i64,
    move_method: u32,
) -> i32 {
    use std::io::{Seek, SeekFrom};
    if is_console_handle(handle) {
        if !new_pointer.is_null() {
            new_pointer.write(0);
        }
        return 1;
    }
    let seek_from = match move_method {
        0 => SeekFrom::Start(distance.max(0) as u64),
        1 => SeekFrom::Current(distance),
        2 => SeekFrom::End(distance),
        _ => {
            rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
            return 0;
        }
    };
    match with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => file.seek(seek_from).ok(),
        _ => Some(0),
    })
    .flatten()
    {
        Some(pos) => {
            if !new_pointer.is_null() {
                new_pointer.write(pos as i64);
            }
            rt::set_guest_last_error(0);
            1
        }
        None => {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            0
        }
    }
}

pub extern "win64" fn SetEndOfFile(_handle: usize) -> i32 {
    #[cfg(target_os = "linux")]
    {
        use std::io::Seek;
        return disk_file_result(_handle, |file| {
            let position = file.stream_position()?;
            file.set_len(position)
        });
    }
    #[cfg(not(target_os = "linux"))]
    1
}

pub unsafe extern "win64" fn GetFileAttributesExW(
    name: *const u16,
    _info_level: u32,
    file_info: *mut u8,
) -> i32 {
    if file_info.is_null() {
        return 0;
    }
    let path = rt::wide_to_string(name).unwrap_or_default();
    let Ok(metadata) = host_path(&path).and_then(std::fs::metadata) else {
        rt::set_guest_last_error(2);
        return 0;
    };
    // WIN32_FILE_ATTRIBUTE_DATA (36 bytes): dwFileAttributes, ftCreationTime, ftLastAccessTime, ftLastWriteTime, nFileSizeHigh, nFileSizeLow
    std::ptr::write_bytes(file_info, 0, 36);
    let attrs = if metadata.is_dir() { 0x10u32 } else { 0x80u32 };
    let ft = filetime(&metadata);
    let out = file_info.cast::<u32>();
    out.write(attrs);
    out.add(1).write(ft.0);
    out.add(2).write(ft.1);
    out.add(3).write(ft.0);
    out.add(4).write(ft.1);
    out.add(5).write(ft.0);
    out.add(6).write(ft.1);
    out.add(7).write((metadata.len() >> 32) as u32);
    out.add(8).write(metadata.len() as u32);
    1
}

pub unsafe extern "win64" fn FindFirstFileA(pattern: *const u8, data: *mut u8) -> usize {
    if pattern.is_null() || data.is_null() {
        rt::set_guest_last_error(87);
        return usize::MAX;
    }
    let pattern = unsafe { crate::kernel32::ms_string(pattern) };
    let wide: Vec<u16> = pattern.encode_utf16().chain([0]).collect();
    let mut result = [0_u32; 148];
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), result.as_mut_ptr().cast()) };
    if handle != usize::MAX {
        unsafe { find_data_to_ansi(result.as_ptr().cast(), data) };
    }
    handle
}

pub unsafe extern "win64" fn FindNextFileA(handle: usize, data: *mut u8) -> i32 {
    if data.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let mut result = [0_u32; 148];
    let status = unsafe { FindNextFileW(handle, result.as_mut_ptr().cast()) };
    if status != 0 {
        unsafe { find_data_to_ansi(result.as_ptr().cast(), data) };
    }
    status
}

unsafe fn find_data_to_ansi(wide: *const u8, ansi: *mut u8) {
    unsafe {
        std::ptr::write_bytes(ansi, 0, 320);
        std::ptr::copy_nonoverlapping(wide, ansi, 44);
        let name = rt::wide_to_string(wide.add(44).cast()).unwrap_or_default();
        let mut len = name.len().min(259);
        while !name.is_char_boundary(len) {
            len -= 1;
        }
        std::ptr::copy_nonoverlapping(name.as_ptr(), ansi.add(44), len);
    }
}

pub unsafe extern "win64" fn FindFirstFileW(pattern: *const u16, data: *mut u8) -> usize {
    FindFirstFileExW(pattern, 0, data, 0, std::ptr::null_mut(), 0)
}

pub unsafe extern "win64" fn GetDiskFreeSpaceExW(
    _dir: *const u16,
    free_caller: *mut u64,
    total_bytes: *mut u64,
    total_free: *mut u64,
) -> i32 {
    const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
    if !free_caller.is_null() {
        free_caller.write(TEN_GIB);
    }
    if !total_bytes.is_null() {
        total_bytes.write(TEN_GIB * 10);
    }
    if !total_free.is_null() {
        total_free.write(TEN_GIB);
    }
    1
}

pub unsafe extern "win64" fn GetDiskFreeSpaceW(
    directory: *const u16, sectors_per_cluster: *mut u32, bytes_per_sector: *mut u32,
    free_clusters: *mut u32, total_clusters: *mut u32,
) -> i32 {
    let mut total = 0;
    let mut free = 0;
    let result = unsafe { GetDiskFreeSpaceExW(directory, std::ptr::null_mut(), &mut total, &mut free) };
    if result == 0 { return 0; }
    for (output, value) in [
        (sectors_per_cluster, 8), (bytes_per_sector, 512),
        (free_clusters, (free / 4096).min(u64::from(u32::MAX)) as u32),
        (total_clusters, (total / 4096).min(u64::from(u32::MAX)) as u32),
    ] {
        if !output.is_null() { unsafe { output.write(value) }; }
    }
    1
}

pub unsafe extern "win64" fn SetCurrentDirectoryW(path: *const u16) -> i32 {
    let dir = rt::wide_to_string(path).unwrap_or_default();
    if dir.is_empty() {
        rt::set_guest_last_error(123);
        return 0;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = drives::set_current(&dir) {
        return match result {
            Ok(()) => 1,
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                0
            }
        };
    }
    i32::from(std::env::set_current_dir(dir).is_ok())
}

/// Memory-mapped file backing: maps `file_handle` into an arena buffer so
/// `MapViewOfFile` returns a direct pointer to the file's contents.
#[derive(Clone)]
struct FileMapping {
    base: usize,
    size: usize,
    access: u32,
    #[cfg(target_os = "linux")]
    backing: Option<std::sync::Arc<std::fs::File>>,
}

static FILE_MAPPINGS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, FileMapping>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "linux")]
pub(crate) fn file_mapping_size(handle: usize) -> Option<usize> {
    FILE_MAPPINGS.lock().unwrap().get(&handle).map(|mapping| mapping.size)
}

#[cfg(target_os = "linux")]
fn section_inheritable(handle: usize) -> bool {
    FILE_MAPPINGS.lock().unwrap().get(&handle).is_some_and(|mapping| mapping.backing.is_some())
}

#[cfg(target_os = "linux")]
fn export_section(handle: usize) -> std::io::Result<(std::os::fd::OwnedFd, u32)> {
    export_section_with_access(handle, None)
}

#[cfg(target_os = "linux")]
pub(crate) fn export_section_with_access(
    handle: usize, requested: Option<u32>,
) -> std::io::Result<(std::os::fd::OwnedFd, u32)> {
    use std::os::fd::AsRawFd;
    let mappings = FILE_MAPPINGS.lock().unwrap();
    let mapping = mappings.get(&handle).ok_or(std::io::ErrorKind::NotFound)?;
    let backing = mapping.backing.as_ref().ok_or(std::io::ErrorKind::Unsupported)?;
    let access = requested.unwrap_or(mapping.access);
    if access & !mapping.access != 0 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let file = if access & 2 == 0 {
        std::fs::File::open(format!("/proc/self/fd/{}", backing.as_raw_fd()))?
    } else {
        backing.try_clone()?
    };
    Ok((file.into(), access))
}

#[cfg(target_os = "linux")]
pub(crate) fn receive_duplicated_section(
    fd: std::os::fd::OwnedFd, access: u32,
) -> std::io::Result<usize> {
    let handle = NEXT_MAP_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if restore_section(handle, fd, access) {
        Ok(handle)
    } else {
        Err(std::io::ErrorKind::InvalidInput.into())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn receive_exported_section(
    fd: std::os::fd::OwnedFd, access: u32,
) -> std::io::Result<usize> {
    if !anonymous_mapping::has_fixed_length(&fd) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    // Shared data returned by a confined child can be mapped for data access.
    receive_duplicated_section(fd, access & !8)
}

#[cfg(target_os = "linux")]
fn restore_section(handle: usize, descriptor: std::os::fd::OwnedFd, access: u32) -> bool {
    use std::sync::atomic::Ordering;
    if !(0x6500_0000..0x6600_0000).contains(&handle) || access & !0x1f != 0 {
        return false;
    }
    let file = std::fs::File::from(descriptor);
    let Ok(metadata) = file.metadata() else { return false };
    let Ok(size) = usize::try_from(metadata.len()) else { return false };
    if !metadata.is_file() || size == 0 {
        return false;
    }
    let mut mappings = FILE_MAPPINGS.lock().unwrap();
    if mappings.contains_key(&handle) {
        return false;
    }
    mappings.insert(handle, FileMapping { base: 0, size, access, backing: Some(file.into()) });
    NEXT_MAP_HANDLE.fetch_max(handle + 1, Ordering::Relaxed);
    true
}

#[cfg(target_os = "linux")]
pub(crate) fn duplicate_file_mapping(
    handle: usize, desired: u32, same_access: bool, inherit: bool,
) -> Option<Result<usize, u32>> {
    let mut mappings = FILE_MAPPINGS.lock().unwrap();
    let mut mapping = mappings.get(&handle)?.clone();
    if inherit && mapping.backing.is_none() {
        return Some(Err(50));
    }
    if !same_access {
        if desired & !mapping.access != 0 {
            return Some(Err(5));
        }
        mapping.access = desired;
    }
    let duplicate = NEXT_MAP_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    mappings.insert(duplicate, mapping);
    drop(mappings);
    if inherit { inherited_files::mark(duplicate); }
    Some(Ok(duplicate))
}

#[cfg(target_os = "linux")]
static FILE_VIEWS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, (usize, usize, Option<u32>)>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "linux")]
pub(crate) fn unmap_section_view(address: usize) -> bool {
    let mut views = FILE_VIEWS.lock().unwrap();
    let Some((&base, _)) = views.iter().filter(|&(&base, &(size, _, backing))| {
        backing.is_some() && address.checked_sub(base).is_some_and(|offset| offset < size)
    }).max_by_key(|&(&base, _)| base) else {
        return false;
    };
    let (size, _, _) = views[&base];
    if !anonymous_mapping::unmap(base, size) {
        return false;
    }
    views.remove(&base);
    true
}

#[cfg(target_os = "linux")]
pub(crate) fn backed_section_size(handle: usize) -> Option<usize> {
    FILE_MAPPINGS.lock().unwrap().get(&handle)
        .filter(|mapping| mapping.backing.is_some()).map(|mapping| mapping.size)
}

#[cfg(target_os = "linux")]
pub(crate) fn query_file_view(address: usize) -> Option<(usize, usize, u32)> {
    let views = FILE_VIEWS.lock().unwrap();
    views.iter().filter_map(|(&base, &(size, _, protection))| {
        let offset = address.checked_sub(base)?;
        (offset < size).then_some((base, size, protection.unwrap_or(4)))
    }).max_by_key(|&(base, ..)| base)
}

static NEXT_MAP_HANDLE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0x6500_0000);

pub unsafe extern "win64" fn CreateFileMappingW(
    file_handle: usize,
    _attributes: *const u8,
    _protect: u32,
    max_size_high: u32,
    max_size_low: u32,
    _name: *const u16,
) -> usize {
    let requested = ((max_size_high as usize) << 32) | (max_size_low as usize);
    #[cfg(target_os = "linux")]
    if let Some(name) = (unsafe { rt::wide_to_string(_name) }).filter(|name| !name.is_empty()) {
        if file_handle != usize::MAX {
            rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
            return 0;
        }
        return named_mapping::create(&name, requested);
    }
    let access = match _protect & 0xff {
        2 => 5,
        0x20 => 0xd,
        _ => 0x1f,
    };
    #[cfg(target_os = "linux")]
    if file_handle == usize::MAX {
        if requested == 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let backing = match anonymous_mapping::create(requested) {
            Ok(file) => file,
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                return 0;
            }
        };
        let handle = NEXT_MAP_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        FILE_MAPPINGS.lock().unwrap().insert(handle, FileMapping {
            base: 0, size: requested, access, backing: Some(backing.into()),
        });
        return handle;
    }
    let mut contents = Vec::new();
    let _ = with_file(file_handle, |host| {
        if let HostFile::Disk { file, .. } = host {
            use std::io::Seek;
            let _ = file.seek(std::io::SeekFrom::Start(0));
            let _ = file.read_to_end(&mut contents);
        }
    });
    let alloc_len = contents.len().max(requested).max(4096);
    let ptr = rt::arena().alloc_tracked(alloc_len, if cfg!(target_os = "linux") { 65536 } else { 16 });
    if !contents.is_empty() {
        std::ptr::copy_nonoverlapping(contents.as_ptr(), ptr, contents.len());
    }
    let map_handle = NEXT_MAP_HANDLE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    FILE_MAPPINGS
        .lock()
        .unwrap()
        .insert(map_handle, FileMapping {
            base: ptr as usize,
            size: alloc_len,
            access,
            #[cfg(target_os = "linux")]
            backing: None,
        });
    map_handle
}

pub extern "win64" fn MapViewOfFile(
    mapping_handle: usize,
    _desired_access: u32,
    _offset_high: u32,
    offset_low: u32,
    _bytes_to_map: usize,
) -> usize {
    #[cfg(target_os = "linux")]
    if let Some(result) = named_mapping::view(mapping_handle, _desired_access,
        (u64::from(_offset_high) << 32) | u64::from(offset_low), _bytes_to_map) {
        return result;
    }
    let mappings = FILE_MAPPINGS.lock().unwrap();
    let Some(mapping) = mappings.get(&mapping_handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    let (base, size, access) = (mapping.base, mapping.size, mapping.access);
    let required = if _desired_access & 0x000f_001f == 0x000f_001f {
        0x1f
    } else {
        (_desired_access & 6)
            | if _desired_access & 1 != 0 { 4 } else { 0 }
            | if _desired_access & 0x20 != 0 { 8 } else { 0 }
    };
    if required & !access != 0 {
        rt::set_guest_last_error(5);
        return 0;
    }
    let offset = (u64::from(_offset_high) << 32) | u64::from(offset_low);
    if offset >= size as u64 || _bytes_to_map > size - offset as usize {
        rt::set_guest_last_error(87);
        return 0;
    }
    let available = size - offset as usize;
    let mapped_size = if _bytes_to_map != 0 { _bytes_to_map } else { available };
    let address = base + offset as usize;
    #[cfg(target_os = "linux")]
    let address = {
        let (address, protection) = if let Some(backing) = &mapping.backing {
            match anonymous_mapping::view(backing, offset, mapped_size, _desired_access) {
                Ok((address, protection)) => (address, Some(protection)),
                Err(error) => {
                    rt::set_guest_last_error(file_error(&error));
                    return 0;
                }
            }
        } else {
            (address, None)
        };
        let mut views = FILE_VIEWS.lock().unwrap();
        let view = views.entry(address).or_insert((mapped_size, 0, protection));
        view.0 = view.0.max(mapped_size);
        view.1 += 1;
        address
    };
    #[cfg(not(target_os = "linux"))]
    let _ = mapped_size;
    address
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ImageNtHeader(base: *const u8) -> *const u8 {
    let base_addr = base as usize;
    let length = if base_addr == rt::guest_image_base() as usize && !base.is_null() {
        rt::guest_image_size() as usize
    } else {
        FILE_VIEWS.lock().unwrap().get(&base_addr).map_or(0, |&(size, _, _)| size)
    };
    if length < 64 || unsafe { base.cast::<u16>().read_unaligned() } != 0x5a4d {
        return std::ptr::null();
    }
    let offset = unsafe { base.add(0x3c).cast::<u32>().read_unaligned() } as usize;
    if offset < 64 || offset.checked_add(24).is_none_or(|end| end > length) {
        return std::ptr::null();
    }
    let header = unsafe { base.add(offset) };
    if unsafe { header.cast::<u32>().read_unaligned() } != 0x0000_4550 {
        return std::ptr::null();
    }
    header
}

pub extern "win64" fn UnmapViewOfFile(_base_address: usize) -> i32 {
    #[cfg(target_os = "linux")]
    if let Some(result) = named_mapping::unmap(_base_address) { return result; }
    #[cfg(target_os = "linux")]
    {
        let mut views = FILE_VIEWS.lock().unwrap();
        if let Some((size, count, protection)) = views.get_mut(&_base_address) {
            if protection.is_some() && !anonymous_mapping::unmap(_base_address, *size) {
                rt::set_guest_last_error(487);
                return 0;
            }
            *count -= 1;
            if *count == 0 {
                views.remove(&_base_address);
            }
        }
    }
    1
}

pub unsafe extern "win64" fn PathFileExistsW(path: *const u16) -> i32 {
    let p = rt::wide_to_string(path).unwrap_or_default();
    i32::from(host_path(&p).is_ok_and(|path| path.exists()))
}

pub unsafe extern "win64" fn PathIsFileSpecW(path: *const u16) -> i32 {
    let p = rt::wide_to_string(path).unwrap_or_default();
    (!p.contains('\\') && !p.contains('/') && !p.contains(':')) as i32
}

pub unsafe extern "win64" fn PathRemoveFileSpecW(path: *mut u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let length = unsafe { crate::kernel32::lstrlenW(path) } as usize;
    let units: Vec<_> = (0..length).map(|index| unsafe { path.add(index).read_unaligned() }).collect();
    let slash = u16::from(b'\\');
    let drive_prefix = |units: &[u16]| {
        units.get(1) == Some(&u16::from(b':'))
            && u8::try_from(units[0]).is_ok_and(|letter| letter.is_ascii_alphabetic())
    };
    let mut root = if units.starts_with(&[slash, slash, b'?' as u16, slash])
        && drive_prefix(&units[4..])
    {
        6
    } else if drive_prefix(&units) {
        2
    } else if units.starts_with(&[slash, slash]) {
        2
    } else {
        0
    };
    if units.get(root) == Some(&slash) {
        root += 1;
    }
    if root == length {
        return 0;
    }
    let mut end = units[root..].iter().rposition(|&ch| ch == slash)
        .map_or(root, |index| root + index);
    if end > root && units[end - 1] == slash {
        end -= 1;
    }
    unsafe { path.add(end).write_unaligned(0) };
    1
}

fn matches_path_mask(path: &[u16], mask: &[u16]) -> bool {
    const STAR: u16 = b'*' as u16;
    const ANY: u16 = b'?' as u16;

    fn upper(unit: u16) -> u16 {
        if let Some(ch) = char::from_u32(u32::from(unit)) {
            let mut uppercase = ch.to_uppercase();
            let first = uppercase.next().unwrap() as u32;
            if uppercase.next().is_none() && first <= u16::MAX as u32 {
                return first as u16;
            }
        }
        unit
    }

    let (mut position, mut pattern) = (0, 0);
    let mut retry = None;
    while position < path.len() {
        match mask.get(pattern).copied() {
            Some(STAR) => {
                pattern += 1;
                retry = Some((position, pattern));
            }
            Some(unit) if unit == ANY || upper(unit) == upper(path[position]) => {
                position += 1;
                pattern += 1;
            }
            _ => {
                let Some((last, after_star)) = retry else { return false };
                position = last + 1;
                pattern = after_star;
                retry = Some((position, pattern));
            }
        }
    }
    mask[pattern..].iter().all(|&unit| unit == STAR)
}

fn path_matches_spec(path: &[u16], mask: &[u16]) -> bool {
    const DOT_STAR: &[u16] = &[b'*' as u16, b'.' as u16, b'*' as u16];
    if mask == DOT_STAR {
        return true;
    }
    if mask.is_empty() {
        return false;
    }
    let mask = mask.strip_suffix(&[b';' as u16]).unwrap_or(mask);
    mask.split(|&unit| unit == b';' as u16)
        .any(|pattern| {
            let start = pattern.iter().position(|&unit| unit != b' ' as u16).unwrap_or(pattern.len());
            matches_path_mask(path, &pattern[start..])
        })
}

pub unsafe extern "win64" fn PathMatchSpecW(path: *const u16, mask: *const u16) -> i32 {
    if path.is_null() || mask.is_null() {
        return 0;
    }
    let read = |text: *const u16| {
        let length = unsafe { crate::kernel32::lstrlenW(text) } as usize;
        (0..length).map(|index| unsafe { text.add(index).read_unaligned() }).collect::<Vec<_>>()
    };
    i32::from(path_matches_spec(&read(path), &read(mask)))
}

pub unsafe extern "win64" fn PathFindFileNameW(path: *const u16) -> *const u16 {
    if path.is_null() {
        return path;
    }
    let is_slash = |unit| unit == u16::from(b'\\') || unit == u16::from(b'/');
    let mut file_name = path;
    let mut cursor = path;
    loop {
        let unit = unsafe { cursor.read_unaligned() };
        if unit == 0 {
            return file_name;
        }
        let next = unsafe { cursor.add(1) };
        if is_slash(unit) || unit == u16::from(b':') {
            let unit = unsafe { next.read_unaligned() };
            if unit != 0 && !is_slash(unit) {
                file_name = next;
            }
        }
        cursor = next;
    }
}

pub unsafe extern "win64" fn PathFindExtensionW(path: *const u16) -> *const u16 {
    if path.is_null() {
        return std::ptr::null();
    }
    let mut len = 0usize;
    let mut last_dot: Option<usize> = None;
    loop {
        let ch = path.add(len).read_unaligned();
        if ch == 0 {
            break;
        }
        if ch == b'.' as u16 {
            last_dot = Some(len);
        } else if ch == b'\\' as u16 || ch == b'/' as u16 {
            last_dot = None;
        }
        len += 1;
    }
    path.add(last_dot.unwrap_or(len))
}

pub unsafe extern "win64" fn PathRemoveExtensionW(path: *mut u16) {
    let extension = unsafe { PathFindExtensionW(path) };
    if !extension.is_null() {
        unsafe { extension.cast_mut().write_unaligned(0) };
    }
}

pub unsafe extern "win64" fn SHStrDupW(src: *const u16, ppwsz: *mut *mut u16) -> i32 {
    if ppwsz.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let text = rt::wide_to_string(src).unwrap_or_default();
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    let dst = rt::arena().alloc_tracked(units.len() * 2, 8) as *mut u16;
    std::ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len());
    ppwsz.write(dst);
    0 // S_OK
}

pub extern "win64" fn ShcoreOrdinal170(_a: usize, _b: usize) -> i32 {
    0
}

// --- cmd.exe storage / filesystem / environment surface ---------------------

pub extern "win64" fn GetLogicalDrives() -> u32 {
    #[cfg(target_os = "linux")]
    if let Some(mask) = drives::mask() {
        return mask;
    }
    1 << 2 // C:
}

pub unsafe extern "win64" fn GetLogicalDriveStringsW(size: u32, output: *mut u16) -> u32 {
    let mask = GetLogicalDrives();
    let mut units = Vec::new();
    for index in 0..26 {
        if mask & (1 << index) != 0 {
            units.extend([u16::from(b'A' + index), u16::from(b':'), u16::from(b'\\'), 0]);
        }
    }
    units.push(0);
    if output.is_null() || size < units.len() as u32 {
        return units.len() as u32;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    units.len() as u32 - 1
}

pub extern "win64" fn GetDriveTypeW(root_path: *const u16) -> u32 {
    if root_path.is_null() {
        return 3;
    }
    let path = unsafe { rt::wide_to_string(root_path) }.unwrap_or_default();
    if host_path(&path).is_ok_and(|root| root.is_dir()) { 3 } else { 1 }
}

pub extern "win64" fn SetFileAttributesW(_file_name: *const u16, _attributes: u32) -> i32 {
    1
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn GetVolumeInformationW(
    _root_path: *const u16,
    vol_name: *mut u16,
    vol_name_size: u32,
    serial_number: *mut u32,
    max_component_len: *mut u32,
    fs_flags: *mut u32,
    fs_name: *mut u16,
    fs_name_size: u32,
) -> i32 {
    if !vol_name.is_null() && vol_name_size > 0 {
        let name: Vec<u16> = "MEAD".encode_utf16().collect();
        let take = name.len().min((vol_name_size as usize).saturating_sub(1));
        std::ptr::copy_nonoverlapping(name.as_ptr(), vol_name, take);
        vol_name.add(take).write(0);
    }
    if !serial_number.is_null() {
        serial_number.write(0x1234_5678);
    }
    if !max_component_len.is_null() {
        max_component_len.write(255);
    }
    if !fs_flags.is_null() {
        fs_flags.write(0x0000_0003);
    }
    if !fs_name.is_null() && fs_name_size > 0 {
        let fs: Vec<u16> = "NTFS".encode_utf16().collect();
        let take = fs.len().min((fs_name_size as usize).saturating_sub(1));
        std::ptr::copy_nonoverlapping(fs.as_ptr(), fs_name, take);
        fs_name.add(take).write(0);
    }
    1
}

pub unsafe extern "win64" fn GetVolumePathNameW(
    _file_name: *const u16,
    volume_path_name: *mut u16,
    cch_buffer_length: u32,
) -> i32 {
    if volume_path_name.is_null() || cch_buffer_length < 4 {
        return 0;
    }
    #[allow(unused_mut)]
    let mut root: [u16; 4] = [b'C' as u16, b':' as u16, b'\\' as u16, 0];
    #[cfg(target_os = "linux")]
    if !_file_name.is_null() {
        let name = unsafe { rt::wide_to_string(_file_name) }.unwrap_or_default();
        if let Some(result) = drives::absolute(&name) {
            match result {
                Ok(path) => root[0] = u16::from(path.as_bytes()[0]),
                Err(error) => {
                    rt::set_guest_last_error(file_error(&error));
                    return 0;
                }
            }
        }
    }
    std::ptr::copy_nonoverlapping(root.as_ptr(), volume_path_name, 4);
    1
}

pub unsafe extern "win64" fn GetFileSizeEx(handle: usize, size: *mut i64) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    match with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => file.metadata().ok().map(|info| info.len()),
        _ => None,
    }).flatten() {
        Some(bytes) => {
            unsafe { size.write_unaligned(bytes as i64) };
            1
        }
        None => {
            rt::set_guest_last_error(6);
            0
        }
    }
}

pub unsafe extern "win64" fn GetFileSize(handle: usize, file_size_high: *mut u32) -> u32 {
    let size = with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => file.metadata().ok().map(|m| m.len()),
        _ => Some(0),
    })
    .flatten()
    .unwrap_or(0);
    if !file_size_high.is_null() {
        file_size_high.write((size >> 32) as u32);
    }
    (size & 0xFFFF_FFFF) as u32
}

pub unsafe extern "win64" fn SetFilePointer(
    handle: usize,
    distance_to_move: i32,
    distance_to_move_high: *mut i32,
    move_method: u32,
) -> u32 {
    let high = if distance_to_move_high.is_null() {
        0i64
    } else {
        (distance_to_move_high.read() as i64) << 32
    };
    let distance = high | (distance_to_move as u32 as i64);
    let mut new_pos = 0i64;
    if SetFilePointerEx(handle, distance, &mut new_pos, move_method) == 0 {
        return 0xFFFF_FFFF;
    }
    if !distance_to_move_high.is_null() {
        distance_to_move_high.write((new_pos >> 32) as i32);
    }
    (new_pos & 0xFFFF_FFFF) as u32
}

pub unsafe extern "win64" fn RemoveDirectoryW(path: *const u16) -> i32 {
    let p = rt::wide_to_string(path).unwrap_or_default();
    i32::from(writable_host_path(&p).and_then(std::fs::remove_dir).is_ok())
}

pub unsafe extern "win64" fn CopyFileW(
    existing: *const u16,
    new_file: *const u16,
    _fail_if_exists: i32,
) -> i32 {
    let src = rt::wide_to_string(existing).unwrap_or_default();
    let dst = rt::wide_to_string(new_file).unwrap_or_default();
    i32::from(
        host_path(&src).and_then(|from| {
            writable_host_path(&dst).and_then(|to| std::fs::copy(from, to))
        }).is_ok()
    )
}

pub unsafe extern "win64" fn MoveFileWithProgressW(
    existing: *const u16,
    new_file: *const u16,
    _progress_routine: usize,
    _data: usize,
    flags: u32,
) -> i32 {
    MoveFileExW(existing, new_file, flags)
}

pub extern "win64" fn CreateHardLinkW(
    _file_name: *const u16,
    _existing_file_name: *const u16,
    _security_attributes: *const u8,
) -> i32 {
    0
}

pub extern "win64" fn CreateSymbolicLinkW(
    _symlink_file_name: *const u16,
    _target_file_name: *const u16,
    _flags: u32,
) -> u8 {
    0
}

static GUEST_ENV: std::sync::LazyLock<std::sync::Mutex<Vec<(String, String)>>> =
    std::sync::LazyLock::new(|| {
        let mut vars: Vec<(String, String)> = Vec::new();
        #[cfg(target_os = "linux")]
        for (name, value) in [
            ("windir", r"C:\Windows"),
            ("SystemRoot", r"C:\Windows"),
            ("USERPROFILE", r"C:\Users\Default"),
            ("USERNAME", "Default"),
        ] {
            vars.push((name.into(), value.into()));
        }
        if let Some(cwd_str) = current_guest_directory() {
            if let Some(drive) = cwd_str.get(0..2) {
                if drive.ends_with(':') {
                    vars.push((format!("={}", drive.to_ascii_uppercase()), cwd_str));
                }
            }
        }
        for (k, v) in std::env::vars() {
            if !vars.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
                vars.push((k, v));
            }
        }
        std::sync::Mutex::new(vars)
    });

#[cfg(target_os = "linux")]
pub fn prepare_xnview_environment() {
    // XnView's Qt 6 Windows plugin defaults to DirectWrite. Use its own
    // FreeType backend while Mead has no DirectWrite font renderer.
    let mut env = GUEST_ENV.lock().unwrap();
    if !env.iter().any(|(name, _)| name.eq_ignore_ascii_case("QT_QPA_PLATFORM")) {
        env.push(("QT_QPA_PLATFORM".into(), "windows:fontengine=freetype".into()));
    }
    drop(env);
    if let Err(error) = crate::user32::linux_fonts::prepare_default_font() {
        rt::log(format_args!("Cannot prepare a guest system font for XnView MP: {error}"));
    }
}

pub fn lookup_guest_env(name: &str) -> Option<String> {
    let env = GUEST_ENV.lock().unwrap();
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

pub unsafe extern "win64" fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> i32 {
    let Some(key) = rt::wide_to_string(name) else {
        return 0;
    };
    if key.is_empty() {
        return 0;
    }
    let mut env = GUEST_ENV.lock().unwrap();
    if value.is_null() {
        env.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
    } else if let Some(val) = rt::wide_to_string(value) {
        if let Some((_, existing_val)) = env.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(&key))
        {
            *existing_val = val;
        } else {
            env.push((key, val));
        }
    }
    1
}

pub extern "win64" fn SetEnvironmentStringsW(_new_env: *const u16) -> i32 {
    1
}

pub unsafe extern "win64" fn SearchPathW(
    _path: *const u16,
    file_name: *const u16,
    _extension: *const u16,
    buffer_length: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    let name = rt::wide_to_string(file_name).unwrap_or_default();
    if host_path(&name).is_ok_and(|path| path.exists()) {
        return crate::kernel32::GetFullPathNameW(file_name, buffer_length, buffer, file_part);
    }
    rt::set_guest_last_error(2);
    0
}

pub unsafe extern "win64" fn SetCurrentDirectoryA(path: *const u8) -> i32 {
    let wide = unsafe { ansi_path(path) };
    unsafe { SetCurrentDirectoryW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

pub unsafe extern "win64" fn GetCurrentDirectoryA(size: u32, buffer: *mut u8) -> u32 {
    let Some(path) = current_guest_directory() else { return 0 };
    let bytes = path.as_bytes();
    if buffer.is_null() || (size as usize) <= bytes.len() {
        return bytes.len() as u32 + 1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len());
        buffer.add(bytes.len()).write(0);
    }
    bytes.len() as u32
}

pub(crate) fn current_guest_directory() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Some(current) = drives::current() {
        return Some(current);
    }
    std::env::current_dir().ok().map(|path| path.to_string_lossy().into_owned())
}

/// `GetCurrentDirectoryW` — the host process's working directory.
pub unsafe extern "win64" fn GetCurrentDirectoryW(size: u32, buffer: *mut u16) -> u32 {
    let Some(path) = current_guest_directory() else {
        return 0;
    };
    let units: Vec<u16> = path.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    if buffer.is_null() || size < needed {
        rt::set_guest_last_error(122);
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    rt::set_guest_last_error(0);
    units.len() as u32
}

/// `GetWindowsDirectoryW` — a Windows-shaped path for guests that need one.
pub unsafe extern "win64" fn GetWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32 {
    const WINDOWS_DIR: &str = "C:\\Windows";
    let units: Vec<u16> = WINDOWS_DIR.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    if buffer.is_null() || size < needed {
        rt::set_guest_last_error(122);
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    rt::set_guest_last_error(0);
    units.len() as u32
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetSystemDirectoryA(buffer: *mut u8, size: u32) -> u32 {
    let path = b"C:\\Windows\\System32\0";
    if buffer.is_null() || size < path.len() as u32 { return path.len() as u32; }
    unsafe { std::ptr::copy_nonoverlapping(path.as_ptr(), buffer, path.len()) };
    (path.len() - 1) as u32
}

/// `GetSystemDirectoryW` — a Windows-shaped system path.
pub unsafe extern "win64" fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32 {
    const SYSTEM_DIR: &str = "C:\\Windows\\System32";
    let units: Vec<u16> = SYSTEM_DIR.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    if buffer.is_null() || size < needed {
        rt::set_guest_last_error(122);
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    rt::set_guest_last_error(0);
    units.len() as u32
}

#[cfg(target_os = "linux")]
pub(crate) const MAX_ENVIRONMENT_UNITS: usize = 1 << 20;

#[cfg(target_os = "linux")]
pub(crate) fn replace_guest_environment(block: &[u16]) -> std::io::Result<()> {
    let variables = parse_environment(block)?;
    *GUEST_ENV.lock().unwrap() = variables;
    Ok(())
}

#[cfg(target_os = "linux")]
fn parse_environment(block: &[u16]) -> std::io::Result<Vec<(String, String)>> {
    use std::io::ErrorKind::InvalidData;
    if !block.ends_with(&[0, 0]) {
        return Err(InvalidData.into());
    }
    let mut variables: Vec<(String, String)> = Vec::new();
    if block.len() == 2 {
        return Ok(variables);
    }
    for entry in block[..block.len() - 2].split(|&unit| unit == 0) {
        let text = String::from_utf16_lossy(entry);
        // Drive current directories have names such as "=C:".
        let start = usize::from(text.starts_with('='));
        let separator = text[start..].find('=').ok_or(InvalidData)? + start;
        if separator == start {
            return Err(InvalidData.into());
        }
        let (key, value) = (&text[..separator], &text[separator + 1..]);
        if let Some((_, old)) = variables.iter_mut().find(|(name, _)| name.eq_ignore_ascii_case(key)) {
            *old = value.into();
        } else {
            variables.push((key.into(), value.into()));
        }
    }
    Ok(variables)
}

#[cfg(target_os = "linux")]
pub(crate) unsafe fn read_process_environment(
    source: *const u8,
    unicode: bool,
) -> Result<Vec<u16>, u32> {
    let limit = if unicode { MAX_ENVIRONMENT_UNITS } else { 32_767 };
    let mut block = Vec::new();
    for index in 0..limit {
        let unit = if unicode {
            unsafe { source.cast::<u16>().add(index).read_unaligned() }
        } else {
            u16::from(unsafe { source.add(index).read() })
        };
        let end = unit == 0 && block.last() == Some(&0);
        block.push(unit);
        if end {
            parse_environment(&block).map_err(|_| 87u32)?;
            return Ok(block);
        }
    }
    Err(87) // ERROR_INVALID_PARAMETER
}

pub fn guest_environment_block() -> Vec<u16> {
    let env = GUEST_ENV.lock().unwrap();
    let mut wide: Vec<u16> = Vec::new();
    for (key, value) in env.iter() {
        wide.extend(key.encode_utf16());
        wide.push(b'=' as u16);
        wide.extend(value.encode_utf16());
        wide.push(0);
    }
    if wide.is_empty() {
        wide.push(0);
    }
    wide.push(0);
    wide
}

/// `GetEnvironmentStringsW` — the guest environment as a double-NUL wide block.
pub unsafe extern "win64" fn GetEnvironmentStringsW() -> usize {
    rt::arena().alloc_utf16(&guest_environment_block()) as usize
}

/// `FreeEnvironmentStringsW` — the block is arena-owned.
pub extern "win64" fn FreeEnvironmentStringsW(_block: usize) -> i32 {
    1
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn process_environment_preserves_drive_entries_and_empty_values() {
        let text = "=C:=C:\\Work\0Path=one\0PATH=two\0EMPTY=\0\0";
        let wide: Vec<_> = text.encode_utf16().collect();
        assert_eq!(
            super::parse_environment(&wide).unwrap(),
            [
                ("=C:".into(), "C:\\Work".into()),
                ("Path".into(), "two".into()),
                ("EMPTY".into(), "".into()),
            ],
        );
        assert!(super::parse_environment(&[0, 0]).unwrap().is_empty());
        let malformed: Vec<_> = "missing delimiter\0\0".encode_utf16().collect();
        assert!(super::parse_environment(&malformed).is_err());
    }

    #[test]
    fn path_masks_support_lists_and_windows_wildcards() {
        let matches = |path: &str, mask: &str| {
            super::path_matches_spec(&path.encode_utf16().collect::<Vec<_>>(), &mask.encode_utf16().collect::<Vec<_>>())
        };
        assert!(matches("C:\\report.LOG", "*.txt; *.l?g"));
        assert!(matches("README", "*.*"));
        assert!(matches("Étage.TXT", "é*.txt"));
        assert!(matches("abcabc.txt", "*abc.txt"));
        assert!(!matches("README", "*.txt;*.*"));
        assert!(!matches("x.txt", "*.txt "));
        assert!(!matches("abc", "a?"));
    }

    use super::*;

    #[test]
    fn console_handles_are_recognised() {
        register_console_handles();
        assert!(is_console_handle(mead_console::HSTD_INPUT));
        assert!(is_console_handle(mead_console::HSTD_OUTPUT));
        assert!(is_console_handle(mead_console::HSTD_ERROR));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(GetFileType(mead_console::HSTD_OUTPUT), 2);
        #[cfg(target_os = "linux")]
        {
            let alias = duplicate_file_handle(mead_console::HSTD_OUTPUT).unwrap();
            assert_eq!(stdio_index(alias), Some(1));
            assert_eq!(GetFileType(mead_console::HSTD_OUTPUT), GetFileType(alias));
            assert_eq!(CloseHandle(alias), 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn duplicated_section_keeps_backing_and_limits_view_access() {
        let source = unsafe { CreateFileMappingW(usize::MAX, std::ptr::null(), 4, 0, 4096, std::ptr::null()) };
        assert_ne!(source, 0);
        let duplicate = duplicate_file_mapping(source, 5, false, false).unwrap().unwrap();
        assert_ne!(source, duplicate);
        assert_eq!(MapViewOfFile(duplicate, 2, 0, 0, 0), 0);
        assert_eq!(rt::guest_last_error(), 5);
        assert_eq!(CloseHandle(source), 1);
        assert_eq!(file_mapping_size(duplicate), Some(4096));
        let view = MapViewOfFile(duplicate, 4, 0, 0, 0);
        assert_ne!(view, 0);
        let mut information = [0u8; 48];
        assert_eq!(
            unsafe { crate::kernel32::VirtualQuery(view, information.as_mut_ptr(), information.len()) },
            48
        );
        assert_eq!(u64::from_le_bytes(information[24..32].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(information[40..44].try_into().unwrap()), 0x40000);
        assert_eq!(UnmapViewOfFile(view), 1);
        assert_eq!(CloseHandle(duplicate), 1);
    }

    #[test]
    fn file_round_trip_uses_the_host_filesystem() {
        let path = std::env::temp_dir().join("mead-storage-test.bin");
        let path_wide: Vec<u16> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                0x4000_0000 | 0x8000_0000,
                3,
                std::ptr::null(),
                2, // CREATE_ALWAYS
                0x80,
                0,
            )
        };
        assert_ne!(handle, usize::MAX);
        let payload = b"mead";
        let mut written = 0u32;
        assert_eq!(
            unsafe {
                WriteFile(
                    handle,
                    payload.as_ptr(),
                    payload.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            },
            1
        );
        assert_eq!(written, 4);
        let mut info = [0xab; 40];
        assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 1, info.as_mut_ptr(), 24) }, 1);
        assert_eq!(u64::from_le_bytes(info[8..16].try_into().unwrap()), 4);
        assert_eq!(info[24..], [0xab; 16]);
        #[cfg(target_os = "linux")]
        {
            let mut all = [0xab; 104];
            let (status, used) = nt_file_all_information(handle, &mut all);
            assert_eq!(status as u32, 0x8000_0005); // The fixed fields fit.
            assert_eq!(used, all.len());
            assert_eq!(u64::from_le_bytes(all[48..56].try_into().unwrap()), 4);
            assert!(u32::from_le_bytes(all[96..100].try_into().unwrap()) > 4);
        }
        let mut overlapped = [0u64, 0, 1, 0]; // Read from offset one.
        let mut data = [0u8; 2];
        let mut read = 0;
        assert_eq!(
            unsafe { ReadFile(handle, data.as_mut_ptr(), 2, &mut read, overlapped.as_mut_ptr().cast()) },
            1
        );
        assert_eq!(data, *b"ea");
        assert_eq!(read, 2);
        assert_eq!(overlapped[1..3], [2, 3]);
        assert_eq!(CloseHandle(handle), 1);

        let contents = std::fs::read(&path).expect("file written");
        assert_eq!(contents, b"mead");
        let _ = std::fs::remove_file(&path);
    }
}


#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathIsNetworkPathW(path: *const u16) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return 0 };
    i32::from(path.starts_with(r"\\"))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathIsRelativeW(path: *const u16) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return 1 };
    i32::from(!path.starts_with('\\') && path.as_bytes().get(1) != Some(&b':'))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathCanonicalizeW(output: *mut u16, path: *const u16) -> i32 {
    if output.is_null() || path.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
    let mut prefix = String::new();
    let mut rest = path.as_str();
    let unc = rest.starts_with(r"\\");
    if unc {
        prefix.push_str(r"\\");
        rest = &rest[2..];
    } else if rest.as_bytes().get(1) == Some(&b':') && rest.is_char_boundary(2) {
        prefix.push_str(&rest[..2]);
        rest = &rest[2..];
    }
    if let Some(tail) = rest.strip_prefix('\\') {
        prefix.push('\\');
        rest = tail;
    }
    let mut parts = Vec::new();
    for part in rest.split('\\') {
        match part {
            "." | "" => {}
            ".." if parts.len() > if unc { 2 } else { 0 } => { parts.pop(); }
            ".." if prefix.ends_with('\\') => {}
            _ => parts.push(part),
        }
    }
    prefix.push_str(&parts.join("\\"));
    if prefix.is_empty() || prefix.ends_with(':') || (path.ends_with('\\') && !prefix.ends_with('\\')) {
        prefix.push('\\');
    }
    let units: Vec<_> = prefix.encode_utf16().chain([0]).collect();
    if units.len() > 260 {
        unsafe { output.write_unaligned(0) };
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn FindFirstStreamW(
    path: *const u16, level: i32, output: *mut u8, flags: u32,
) -> usize {
    if level != 0 || output.is_null() || flags != 0 || path.is_null() {
        rt::set_guest_last_error(87);
        return usize::MAX;
    }
    let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
    let size = match host_path(&path).and_then(std::fs::metadata) {
        Ok(metadata) if metadata.is_file() => metadata.len(),
        Ok(_) => { rt::set_guest_last_error(38); return usize::MAX; }
        Err(error) => { rt::set_guest_last_error(file_error(&error)); return usize::MAX; }
    };
    unsafe {
        output.cast::<u64>().write_unaligned(size);
        for (index, unit) in "::$DATA".encode_utf16().chain([0]).enumerate() {
            output.add(8 + index * 2).cast::<u16>().write_unaligned(unit);
        }
    }
    let handle = NEXT_SEARCH_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    STREAM_SEARCHES.lock().unwrap().push(handle);
    handle
}

#[cfg(target_os = "linux")]
pub extern "win64" fn FindNextStreamW(handle: usize, output: *mut u8) -> i32 {
    let error = if !STREAM_SEARCHES.lock().unwrap().contains(&handle) { 6 }
        else if output.is_null() { 87 } else { 38 };
    rt::set_guest_last_error(error);
    0
}

#[cfg(target_os = "linux")]
pub(crate) mod inherited_files {
    use super::{HostFile, FILES, FILE_HANDLE_BASE};
    use std::collections::BTreeSet;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::sync::Mutex;

    const ENV: &str = "MEAD_INHERITED_FILES";
    const F_GETFD: i32 = 1;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    static HANDLES: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());

    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }

    pub(crate) fn mark(handle: usize) {
        HANDLES.lock().unwrap().insert(handle);
    }

    pub(super) fn is_inheritable(handle: usize) -> bool {
        HANDLES.lock().unwrap().contains(&handle)
    }

    pub(super) fn set_inherit(handle: usize, inherit: bool) {
        let mut handles = HANDLES.lock().unwrap();
        if inherit {
            handles.insert(handle);
        } else {
            handles.remove(&handle);
        }
    }

    pub(super) fn forget(handle: usize) {
        HANDLES.lock().unwrap().remove(&handle);
    }

    pub(crate) fn export_isolated(selected: &[usize]) -> io::Result<Vec<(usize, u32, OwnedFd)>> {
        if selected.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let handles = HANDLES.lock().unwrap();
        let selected: BTreeSet<_> = selected.iter().copied().collect();
        selected.into_iter().map(|handle| {
            if !handles.contains(&handle) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if super::section_inheritable(handle) {
                let (descriptor, access) = super::export_section(handle)?;
                Ok((handle, access, descriptor))
            } else if super::named_pipe::inheritable(handle) {
                Ok((handle, u32::MAX, super::named_pipe::export_client(handle)?))
            } else {
                Err(io::ErrorKind::Unsupported.into())
            }
        }).collect()
    }

    pub(crate) fn restore_isolated(handle: usize, access: u32, descriptor: OwnedFd) -> bool {
        let restored = if access == u32::MAX {
            super::named_pipe::restore_client(handle, descriptor)
        } else {
            super::restore_section(handle, descriptor, access)
        };
        if restored {
            set_inherit(handle, true);
        }
        restored
    }

    pub(crate) fn pass(
        command: &mut std::process::Command, inherit: bool, selected: Option<&[usize]>,
    ) -> io::Result<()> {
        command.env_remove(ENV);
        if !inherit {
            return if selected.is_some() { Err(io::ErrorKind::InvalidInput.into()) } else { Ok(()) };
        }
        let handles = HANDLES.lock().unwrap();
        let selected = match selected {
            Some(selected) => {
                if selected.iter().any(|handle| !handles.contains(handle)) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                selected.iter().copied().collect()
            }
            None => handles.clone(),
        };
        let files = FILES.lock().unwrap();
        let mut descriptors: Vec<OwnedFd> = Vec::new();
        let mut exported = Vec::new();
        for &handle in &selected {
            if let Some(Some(HostFile::Disk { file, .. })) = files.get(handle - FILE_HANDLE_BASE) {
                let descriptor = file.try_clone()?;
                exported.push(format!("{handle}:{}", descriptor.as_raw_fd()));
                descriptors.push(descriptor.into());
            } else if super::section_inheritable(handle) {
                let (descriptor, access) = super::export_section(handle)?;
                exported.push(format!("s{handle}.{access}:{}", descriptor.as_raw_fd()));
                descriptors.push(descriptor);
            } else if super::named_pipe::contains(handle) {
                let descriptor = super::named_pipe::export_client(handle)?;
                exported.push(format!("p{handle}:{}", descriptor.as_raw_fd()));
                descriptors.push(descriptor);
            } else {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        if !descriptors.is_empty() {
            command.env(ENV, exported.join(","));
            unsafe {
                command.pre_exec(move || {
                    for descriptor in &descriptors {
                        if fcntl(descriptor.as_raw_fd(), F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
        }
        Ok(())
    }

    pub fn restore() {
        let Ok(entries) = std::env::var(ENV) else { return };
        let mut files = FILES.lock().unwrap();
        let mut seen = BTreeSet::new();
        let mut inherited = Vec::new();
        for entry in entries.split(',') {
            let Some((handle, fd)) = entry.split_once(':') else { continue };
            let pipe = handle.starts_with('p');
            let (handle, section_access) = if let Some(section) = handle.strip_prefix('s') {
                let Some((handle, access)) = section.split_once('.') else { continue };
                let Ok(access) = access.parse::<u32>() else { continue };
                (handle, Some(access))
            } else {
                (handle.strip_prefix('p').unwrap_or(handle), None)
            };
            let (Ok(handle), Ok(fd)) = (handle.parse::<usize>(), fd.parse::<i32>()) else {
                continue;
            };
            let valid = if pipe { (0x6100_0000..0x6200_0000).contains(&handle) }
                else if section_access.is_some() { (0x6500_0000..0x6600_0000).contains(&handle) }
                else { (FILE_HANDLE_BASE..=FILE_HANDLE_BASE + 65_535).contains(&handle) };
            if !valid || fd < 3 || !seen.insert(fd)
            {
                continue;
            }
            let flags = unsafe { fcntl(fd, F_GETFD) };
            if flags < 0 || flags & FD_CLOEXEC != 0 || unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
                continue;
            }
            let descriptor = unsafe { OwnedFd::from_raw_fd(fd) };
            if pipe {
                if super::named_pipe::restore_client(handle, descriptor) {
                    inherited.push(handle);
                }
                continue;
            }
            if let Some(access) = section_access {
                if super::restore_section(handle, descriptor, access) {
                    inherited.push(handle);
                }
                continue;
            }
            let file = std::fs::File::from(descriptor);
            let path = std::fs::read_link(format!("/proc/self/fd/{fd}"))
                .ok().and_then(|path| super::dos_path(&path)).unwrap_or_default();
            let index = handle - FILE_HANDLE_BASE;
            if files.len() <= index {
                files.resize_with(index + 1, || None);
            }
            if files[index].is_none() {
                let Ok(granted_access) = super::descriptor_granted_access(&file) else { continue };
                files[index] = Some(HostFile::Disk { file, path, delete_on_close: false, granted_access });
                inherited.push(handle);
            }
        }
        drop(files);
        HANDLES.lock().unwrap().extend(inherited);
    }
}

#[cfg(target_os = "linux")]
pub fn restore_inherited_files() {
    inherited_files::restore();
}

#[cfg(target_os = "linux")]
pub fn mark_inherited_file(handle: usize) {
    if handle >= FILE_HANDLE_BASE {
        inherited_files::mark(handle);
    }
}

#[cfg(target_os = "linux")]
pub fn guest_dll_allowed(path: &std::path::Path) -> bool {
    drives::external_dll_allowed(path)
}

#[cfg(target_os = "linux")]
pub fn guest_file_path(path: &std::path::Path) -> Option<String> {
    dos_path(path)
}
