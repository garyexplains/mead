//! Host-backed file storage for guest Win32 file APIs.
//!
//! Guest handles are mead-owned tokens; the bytes live in the host file
//! system. This is deliberately small: open/create, read, write, close,
//! attributes, and directory enumeration — enough for applications that keep
//! a settings or state file next to their executable.

use std::fs::File;
use std::io::{Read, Write};

use mead_rt as rt;

/// Handle namespace for real files. Console pseudo-handles live below this.
const FILE_HANDLE_BASE: usize = 0x4000;

/// What a guest file handle refers to.
enum HostFile {
    /// A host file plus the guest-visible path.
    Disk { file: File, path: String },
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

fn with_file<T>(handle: usize, f: impl FnOnce(&mut HostFile) -> T) -> Option<T> {
    let mut files = FILES.lock().unwrap();
    if handle < FILE_HANDLE_BASE {
        return None;
    }
    let index = handle - FILE_HANDLE_BASE;
    files.get_mut(index)?.as_mut().map(f)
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
    if path.is_empty() {
        rt::set_guest_last_error(123); // ERROR_ENVVAR_NOT_FOUND
        return usize::MAX; // INVALID_HANDLE_VALUE
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const CREATE_ALWAYS: u32 = 2;
    const OPEN_EXISTING: u32 = 3;
    const OPEN_ALWAYS: u32 = 4;
    const TRUNCATE_EXISTING: u32 = 5;

    let wants_read = desired_access & GENERIC_READ != 0;
    let wants_write = desired_access & GENERIC_WRITE != 0;
    rt::log(format_args!(
        "CreateFileW({path:?}) access=0x{desired_access:X} disposition={creation_disposition} flags=0x{_flags_and_attributes:X}"
    ));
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

    match options.open(&path) {
        Ok(file) => {
            let handle = push_file(HostFile::Disk {
                file,
                path: path.clone(),
            });
            rt::log(format_args!("CreateFileW({path:?}) -> handle {handle:#X}"));
            rt::set_guest_last_error(0);
            handle
        }
        Err(err) => {
            rt::log(format_args!("CreateFileW({path:?}) failed: {err}"));
            rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
            usize::MAX
        }
    }
}

/// `ReadFile` — read guest bytes from a host file.
pub unsafe extern "win64" fn ReadFile(
    handle: usize,
    buffer: *mut u8,
    bytes: u32,
    read: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    rt::log(format_args!("ReadFile(handle={handle:#X}, bytes={bytes})"));
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    // The console pseudo-handles are not in the file table; serve them
    // directly so guest diagnostics (panic messages) reach the terminal.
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
        HostFile::Disk { file, .. } => file.read(target),
        HostFile::ConsoleIn => std::io::stdin().read(target),
        _ => Ok(0),
    });
    match result {
        Some(Ok(count)) => {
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
    _overlapped: *mut u8,
) -> i32 {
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
    // Console pseudo-handles bypass the file table.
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
        HostFile::Disk { file, .. } => file.write(source),
        HostFile::ConsoleOut => std::io::stdout().write_all(source).map(|()| source.len()),
        HostFile::ConsoleErr => std::io::stderr().write_all(source).map(|()| source.len()),
        HostFile::ConsoleIn => Ok(0),
    });
    match result {
        Some(Ok(_)) => {
            if !written.is_null() {
                *written = bytes;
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

/// `CloseHandle` — close a guest file handle.
pub extern "win64" fn CloseHandle(handle: usize) -> i32 {
    if let Some(result) = crate::sync::close_native_sync_handle(handle) {
        return result;
    }
    if handle < FILE_HANDLE_BASE {
        return 1;
    }
    let mut files = FILES.lock().unwrap();
    let index = handle - FILE_HANDLE_BASE;
    if let Some(slot) = files.get_mut(index) {
        *slot = None;
        1
    } else {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        0
    }
}

/// `GetFileType` — disk for files, character for the console.
pub extern "win64" fn GetFileType(handle: usize) -> u32 {
    if is_console_handle(handle) {
        2 // FILE_TYPE_CHAR
    } else {
        1 // FILE_TYPE_DISK
    }
}

/// `GetFileAttributesW` — attributes of a host path.
pub unsafe extern "win64" fn GetFileAttributesW(name: *const u16) -> u32 {
    let path = rt::wide_to_string(name).unwrap_or_default();
    match std::fs::metadata(&path) {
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
        if let HostFile::Disk { file, path } = host {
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

/// `GetFileInformationByHandleEx` — only the file-name and standard-info
/// classes the guests ask for are answered.
pub unsafe extern "win64" fn GetFileInformationByHandleEx(
    handle: usize,
    info_class: u32,
    information: *mut u8,
    size: u32,
) -> i32 {
    const FILE_STANDARD_INFO: u32 = 1;
    const FILE_NAME_INFO: u32 = 2;
    with_file(handle, |host| {
        if let HostFile::Disk { file, path } = host {
            match info_class {
                FILE_STANDARD_INFO => {
                    let Ok(_metadata) = file.metadata() else {
                        return 0;
                    };
                    let info = information as *mut u64;
                    info.write(0); // AllocationSize
                    info.add(1).write(0); // EndOfFile
                    info.add(2).write(1); // NumberOfLinks
                    info.add(3).write(0); // DeletePending
                    info.add(4).write(0); // Directory
                }
                FILE_NAME_INFO => {
                    let units: Vec<u16> = path.encode_utf16().collect();
                    let needed = (units.len() + 1) * 2;
                    if (needed as u32) > size {
                        return 0;
                    }
                    let info = information as *mut u32;
                    info.write(needed as u32);
                    let name = info.add(1) as *mut u16;
                    for (index, unit) in units.iter().enumerate() {
                        name.add(index).write(*unit);
                    }
                }
                _ => return 0,
            }
        }
        1
    })
    .unwrap_or(0)
}

/// `SetFileInformationByHandle` — mead does not persist metadata changes.
pub unsafe extern "win64" fn SetFileInformationByHandle(
    _handle: usize,
    _class: u32,
    _information: *const u8,
    _size: u32,
) -> i32 {
    1
}

/// `SetFileTime` — timestamps are not persisted in phase 1.
pub unsafe extern "win64" fn SetFileTime(
    _handle: usize,
    _creation: *const u8,
    _access: *const u8,
    _write: *const u8,
) -> i32 {
    1
}

/// `DeleteFileW` — delete a host path.
pub unsafe extern "win64" fn DeleteFileW(name: *const u16) -> i32 {
    let path = rt::wide_to_string(name).unwrap_or_default();
    match std::fs::remove_file(&path) {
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
    match std::fs::rename(&from, &to) {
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

/// `FindFirstFileExW` — enumerate the first matching directory entry.
pub unsafe extern "win64" fn FindFirstFileExW(
    pattern: *const u16,
    _info_class: u32,
    _filter: u32,
    _search: u32,
    _search_attributes: u32,
    data: *mut u8,
) -> usize {
    let pattern = rt::wide_to_string(pattern).unwrap_or_default();
    let directory = std::path::Path::new(&pattern)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_default();
    let wanted = std::path::Path::new(&pattern)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Ok(entries) = std::fs::read_dir(&directory) else {
        rt::set_guest_last_error(2);
        return usize::MAX;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if wanted == "*" || wanted == name {
            // WIN32_FIND_DATAW: attributes at 0x00, name (UTF-16) at 0x14.
            data.cast::<u32>().write(0x80); // FILE_ATTRIBUTE_NORMAL
            let name_wide: Vec<u16> = name.encode_utf16().collect();
            let name_ptr = data.add(0x14) as *mut u16;
            for (index, unit) in name_wide.iter().enumerate() {
                name_ptr.add(index).write(*unit);
            }
            name_ptr.add(name_wide.len()).write(0);
            return 0x1000; // a stable synthetic search handle
        }
    }
    rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
    usize::MAX
}

/// `FindClose` — close a search handle.
pub extern "win64" fn FindClose(_handle: usize) -> i32 {
    1
}

/// `FindNextFileW` — phase-1 search returns at most one entry in `FindFirstFileExW`.
pub unsafe extern "win64" fn FindNextFileW(_handle: usize, _data: *mut u8) -> i32 {
    rt::set_guest_last_error(18); // ERROR_NO_MORE_FILES
    0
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

/// `GetCurrentDirectoryW` — the host process's working directory.
pub unsafe extern "win64" fn GetCurrentDirectoryW(size: u32, buffer: *mut u16) -> u32 {
    let Ok(current) = std::env::current_dir() else {
        return 0;
    };
    let path = current.to_string_lossy().into_owned();
    let units: Vec<u16> = path.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    if buffer.is_null() {
        return needed;
    }
    if size < needed {
        rt::set_guest_last_error(122);
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    needed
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
    needed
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
    needed
}

/// `GetEnvironmentStringsW` — the host environment as a double-NUL wide block.
pub unsafe extern "win64" fn GetEnvironmentStringsW() -> usize {
    static BLOCK: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BLOCK.get_or_init(|| {
        let mut wide: Vec<u16> = Vec::new();
        for (key, value) in std::env::vars() {
            wide.extend(key.encode_utf16());
            wide.push(b'=' as u16);
            wide.extend(value.encode_utf16());
            wide.push(0);
        }
        wide.push(0);
        rt::arena().alloc_utf16(&wide) as usize
    })
}

/// `FreeEnvironmentStringsW` — the block is arena-owned.
pub extern "win64" fn FreeEnvironmentStringsW(_block: usize) -> i32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_handles_are_recognised() {
        register_console_handles();
        assert!(is_console_handle(mead_console::HSTD_INPUT));
        assert!(is_console_handle(mead_console::HSTD_OUTPUT));
        assert!(is_console_handle(mead_console::HSTD_ERROR));
        assert_eq!(GetFileType(mead_console::HSTD_OUTPUT), 2);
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
        assert_eq!(CloseHandle(handle), 1);

        let contents = std::fs::read(&path).expect("file written");
        assert_eq!(contents, b"mead");
        let _ = std::fs::remove_file(&path);
    }
}
