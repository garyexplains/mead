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
pub(crate) mod file_attributes;
#[cfg(target_os = "linux")]
pub(crate) mod named_mapping;
#[cfg(target_os = "linux")]
pub mod named_pipe;
#[cfg(target_os = "linux")]
mod anonymous_mapping;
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

pub fn file_error(error: &std::io::Error) -> u32 {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => 5,
        std::io::ErrorKind::AlreadyExists => 183,
        std::io::ErrorKind::InvalidInput => 123,
        std::io::ErrorKind::NotADirectory => 3,
        _ => 2,
    }
}

#[cfg(target_os = "linux")]
fn binary_type(path: &std::path::Path, mut file: File) -> std::io::Result<Option<u32>> {
    use std::io::{Seek, SeekFrom};

    let mut dos = Vec::with_capacity(64);
    Read::by_ref(&mut file).take(64).read_to_end(&mut dos)?;
    if !dos.starts_with(b"MZ") {
        let extension = path.extension().and_then(|value| value.to_str()).unwrap_or("");
        return Ok(match extension.to_ascii_lowercase().as_str() {
            "com" => Some(1), // SCS_DOS_BINARY
            "pif" => Some(3), // SCS_PIF_BINARY
            _ => None,
        });
    }
    let Ok(header) = mead_pe::DosHeader::parse(&dos) else {
        return Ok(None);
    };
    if header.pe_header_offset < 64 {
        return Ok(Some(1));
    }
    let offset = u64::from(header.pe_header_offset);
    let file_size = file.metadata()?.len();
    file.seek(SeekFrom::Start(offset))?;
    let mut header = Vec::with_capacity(64);
    file.take(64).read_to_end(&mut header)?;
    if header.starts_with(b"PE\0\0") {
        let Ok(coff) = mead_pe::CoffHeader::parse(&header, 4) else {
            return Ok(None);
        };
        if coff.characteristics & 0x2002 != 0x0002
            || coff.size_of_optional_header < 2
            || offset + 24 + u64::from(coff.size_of_optional_header) > file_size
        {
            return Ok(None);
        }
        return Ok(match (coff.machine.raw(), header.get(24..26)) {
            (0x014c | 0x01c4, Some([0x0b, 0x01])) => Some(0),
            (0x8664 | 0xaa64, Some([0x0b, 0x02])) => Some(6),
            _ => None,
        });
    }
    if header.starts_with(b"NE") {
        return Ok(match header.get(0x36) {
            Some(2) => Some(2), // SCS_WOW_BINARY
            Some(5) => Some(1),
            Some(_) => Some(5), // SCS_OS216_BINARY
            None => None,
        });
    }
    Ok(Some(1))
}

#[cfg(target_os = "linux")]
fn get_binary_type(path: &str, output: *mut u32) -> i32 {
    if path.is_empty() || output.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let kind = host_path(path).and_then(|path| {
        let file = File::open(&path)?;
        binary_type(&path, file)
    });
    match kind {
        Ok(Some(kind)) => {
            unsafe { output.write_unaligned(kind) };
            1
        }
        Ok(None) => {
            rt::set_guest_last_error(193); // ERROR_BAD_EXE_FORMAT
            0
        }
        Err(error) => {
            rt::set_guest_last_error(file_error(&error));
            0
        }
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetBinaryTypeW(path: *const u16, output: *mut u32) -> i32 {
    let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
    get_binary_type(&path, output)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetBinaryTypeA(path: *const u8, output: *mut u32) -> i32 {
    let Some(path) = (!path.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(path.cast()) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let (path, _) = crate::kernel32::decode_code_page(path.to_bytes(), crate::kernel32::GetACP());
    get_binary_type(&path, output)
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

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileDisposition {
    Keep,
    DeletePending,
    DeleteOnClose,
}

/// What a guest file handle refers to.
enum HostFile {
    /// A host file plus the guest-visible path.
    Disk {
        file: File,
        path: String,
        #[cfg(target_os = "linux")]
        disposition: FileDisposition,
        #[cfg(target_os = "linux")]
        granted_access: u32,
        #[cfg(target_os = "linux")]
        mode: u32,
    },
    /// The console input stream.
    ConsoleIn,
    /// The console output stream.
    ConsoleOut,
    /// The console error stream.
    ConsoleErr,
}

// Duplicate handles share the same open file object, including its cursor.
struct OpenFile(std::sync::Mutex<HostFile>);

impl Drop for OpenFile {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let HostFile::Disk {
            file, path, disposition: FileDisposition::DeleteOnClose | FileDisposition::DeletePending, ..
        } = self.0.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner) {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(open_file), Ok(host)) = (file.metadata(), writable_host_path(path)) {
                if std::fs::metadata(&host).is_ok_and(|current| {
                    open_file.dev() == current.dev() && open_file.ino() == current.ino()
                }) {
                    let _ = std::fs::remove_file(host);
                }
            }
        }
    }
}

type FileEntry = std::sync::Arc<OpenFile>;

static FILES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, FileEntry>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
static NEXT_FILE_HANDLE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(FILE_HANDLE_BASE);

fn insert_file(entry: FileEntry) -> usize {
    let handle = NEXT_FILE_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    FILES.lock().unwrap().insert(handle, entry);
    handle
}

fn push_file(host: HostFile) -> usize {
    insert_file(std::sync::Arc::new(OpenFile(std::sync::Mutex::new(host))))
}

#[cfg(target_os = "linux")]
pub(crate) mod file_lock;
pub mod url_hash;

fn file_entry(handle: usize) -> Option<FileEntry> {
    FILES.lock().unwrap().get(&handle).cloned()
}

fn with_file<T>(handle: usize, f: impl FnOnce(&mut HostFile) -> T) -> Option<T> {
    let entry = file_entry(handle)?;
    let mut object = entry.0.lock().unwrap();
    Some(f(&mut object))
}

pub(crate) fn duplicate_file_handle(handle: usize) -> std::io::Result<usize> {
    match handle {
        mead_console::HSTD_INPUT => return Ok(push_file(HostFile::ConsoleIn)),
        mead_console::HSTD_OUTPUT => return Ok(push_file(HostFile::ConsoleOut)),
        mead_console::HSTD_ERROR => return Ok(push_file(HostFile::ConsoleErr)),
        _ => {}
    }
    let entry = file_entry(handle).ok_or(std::io::ErrorKind::NotFound)?;
    #[cfg(target_os = "linux")]
    if matches!(*entry.0.lock().unwrap(), HostFile::Disk {
        disposition: FileDisposition::DeleteOnClose | FileDisposition::DeletePending, ..
    }) {
        return Err(std::io::ErrorKind::Unsupported.into());
    }
    Ok(insert_file(entry))
}

#[test]
fn file_operations_on_distinct_objects_do_not_share_a_lock() {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    let first = push_file(HostFile::ConsoleOut);
    let second = push_file(HostFile::ConsoleOut);
    let alias = duplicate_file_handle(first).unwrap();
    assert!(std::sync::Arc::ptr_eq(&file_entry(first).unwrap(), &file_entry(alias).unwrap()));
    let (entered, active) = channel();
    let (release, unblocked) = channel();
    let first_operation = std::thread::spawn(move || {
        with_file(first, |_| {
            entered.send(()).unwrap();
            unblocked.recv().unwrap();
        }).unwrap();
    });
    active.recv().unwrap();
    let (completed, result) = channel();
    let second_operation = std::thread::spawn(move || {
        completed.send(with_file(second, |_| ())).unwrap();
    });
    let parallel = result.recv_timeout(Duration::from_secs(2));
    release.send(()).unwrap();
    first_operation.join().unwrap();
    second_operation.join().unwrap();
    assert_eq!(parallel, Ok(Some(())));
    for handle in [first, alias, second] {
        assert_eq!(CloseHandle(handle), 1);
    }
}

pub(crate) fn is_crt_file_handle(handle: usize) -> bool {
    if anonymous_pipe::flags(handle).is_some() {
        return true;
    }
    #[cfg(target_os = "linux")]
    if named_pipe::contains(handle) {
        return true;
    }
    is_console_handle(handle) || with_file(handle, |_| ()).is_some()
}

pub(crate) fn file_flush_target(handle: usize) -> std::io::Result<Option<File>> {
    if is_console_handle(handle) {
        return Ok(None);
    }
    with_file(handle, |entry| match entry {
        HostFile::Disk {
            file,
            #[cfg(target_os = "linux")]
            granted_access,
            ..
        } => {
            #[cfg(target_os = "linux")]
            if *granted_access & 6 == 0 { // FILE_WRITE_DATA | FILE_APPEND_DATA
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            file.try_clone().map(Some)
        }
        HostFile::ConsoleIn | HostFile::ConsoleOut | HostFile::ConsoleErr => Ok(None),
    })
    .unwrap_or_else(|| Err(std::io::ErrorKind::NotSeekable.into()))
}

#[cfg(target_os = "linux")]
pub(crate) fn clone_crt_stream_file(handle: usize) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    if let Some(fd) = stdio_index(handle) {
        let duplicate = unsafe { libc::fcntl(fd as i32, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) });
    }
    with_file(handle, |entry| match entry {
        HostFile::Disk { file, .. } => file.try_clone().map(Into::into),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }).unwrap_or_else(|| Err(std::io::ErrorKind::InvalidInput.into()))
}

#[cfg(target_os = "linux")]
pub(crate) fn crt_disk_metadata(handle: usize) -> std::io::Result<(std::fs::Metadata, String)> {
    if let Some(fd) = stdio_index(handle) {
        return Ok((std::fs::metadata(format!("/proc/self/fd/{fd}"))?, String::new()));
    }
    with_file(handle, |entry| match entry {
        HostFile::Disk { file, path, .. } => Ok((file.metadata()?, path.clone())),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }).unwrap_or_else(|| Err(std::io::ErrorKind::InvalidInput.into()))
}

pub(crate) fn crt_end_of_file(handle: usize) -> std::io::Result<bool> {
    use std::io::{ErrorKind, Seek};
    with_file(handle, |entry| match entry {
        HostFile::Disk { file, .. } => {
            Ok(file.stream_position()? == file.metadata()?.len())
        }
        _ => Err(ErrorKind::NotSeekable.into()),
    })
    .unwrap_or_else(|| Err(ErrorKind::NotSeekable.into()))
}

pub(crate) fn crt_seek(
    handle: usize,
    offset: i64,
    origin: u32,
    max_position: u64,
) -> std::io::Result<u64> {
    use std::io::{ErrorKind, Seek, SeekFrom};
    with_file(handle, |entry| {
        let HostFile::Disk { file, .. } = entry else {
            return Err(ErrorKind::NotSeekable.into());
        };
        let base = match origin {
            0 => 0,
            1 => file.stream_position()?,
            2 => file.metadata()?.len(),
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        let position = base
            .checked_add_signed(offset)
            .filter(|&position| position <= max_position)
            .ok_or(ErrorKind::InvalidInput)?;
        file.seek(SeekFrom::Start(position))
    })
    .unwrap_or_else(|| Err(ErrorKind::NotSeekable.into()))
}

/// Register the three console pseudo-handles so file APIs can recognise them.
pub fn register_console_handles() {
    push_file(HostFile::ConsoleIn);
    push_file(HostFile::ConsoleOut);
    push_file(HostFile::ConsoleErr);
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

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateFile2(
    name: *const u16,
    access: u32,
    share: u32,
    disposition: u32,
    parameters: *const u8,
) -> usize {
    let (flags, security, template) = if parameters.is_null() {
        (0, std::ptr::null(), 0)
    } else {
        let get = |offset| unsafe { parameters.add(offset).cast::<u32>().read_unaligned() };
        if get(0) != 32 {
            rt::set_guest_last_error(87);
            return usize::MAX;
        }
        let security_qos = get(12);
        (
            get(4) | get(8) | security_qos | if security_qos != 0 { 0x0010_0000 } else { 0 },
            unsafe { parameters.add(16).cast::<*const u8>().read_unaligned() },
            unsafe { parameters.add(24).cast::<usize>().read_unaligned() },
        )
    };
    unsafe { CreateFileW(name, access, share, security, disposition, flags, template) }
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
    rt::log!(format_args!(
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
        let mut options = std::fs::OpenOptions::new();
        options.read(wants_read || !wants_write).write(wants_write);
        apply_file_open_mode(&mut options, _flags_and_attributes);
        return match options.open("/dev/null") {
            Ok(file) => {
                rt::set_guest_last_error(0);
                push_file(HostFile::Disk { file, path: "NUL".into(), disposition: FileDisposition::Keep,
                    granted_access: file_granted_access(desired_access, false),
                    mode: file_open_mode(_flags_and_attributes),
                })
            }
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                usize::MAX
            }
        };
    }
    let mut options = std::fs::OpenOptions::new();
    #[cfg(target_os = "linux")]
    apply_file_open_mode(&mut options, _flags_and_attributes);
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
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    #[cfg(windows)]
    if _flags_and_attributes & 1 != 0 {
        use std::os::windows::fs::OpenOptionsExt;
        options.attributes(1); // FILE_ATTRIBUTE_READONLY
    }
    #[cfg(windows)]
    if desired_access & (0x0001_0000 | 0x100) != 0
        || _flags_and_attributes & (FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE) != 0
    {
        use std::os::windows::fs::OpenOptionsExt;

        let access = desired_access | if delete_on_close { 0x0001_0000 } else { 0 };
        options.access_mode(access).share_mode(_share_mode).custom_flags(
            _flags_and_attributes & (FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE),
        );
    }
    let writing = wants_write || delete_on_close
        || matches!(creation_disposition, CREATE_NEW | CREATE_ALWAYS | OPEN_ALWAYS | TRUNCATE_EXISTING);
    let host = translated_path(&path, writing);
    match host.and_then(|host| {
        #[cfg(target_os = "linux")]
        if wants_write || delete_on_close || matches!(creation_disposition, CREATE_ALWAYS | TRUNCATE_EXISTING) {
            file_attributes::reject_readonly(&host)?;
        }
        #[cfg(target_os = "linux")]
        if host.is_dir() {
            if creation_disposition != OPEN_EXISTING
                || _flags_and_attributes & FILE_FLAG_BACKUP_SEMANTICS == 0
            {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            // Linux opens directory descriptors read-only. They still support futimens.
            let mut directory = std::fs::OpenOptions::new();
            apply_file_open_mode(&mut directory, _flags_and_attributes);
            return directory.read(true).open(host);
        }
        #[cfg(target_os = "linux")]
        if _flags_and_attributes & 1 != 0
            && matches!(creation_disposition, CREATE_NEW | CREATE_ALWAYS | OPEN_ALWAYS)
        {
            // Distinguish a newly created file from an existing destination
            // without a separate existence check.
            options.create_new(true);
            match options.open(&host) {
                Ok(file) => {
                    if let Err(error) = file_attributes::set_for_handle(&file, 1) {
                        if error.kind() != std::io::ErrorKind::Unsupported {
                            return Err(error);
                        }
                        use std::os::unix::fs::PermissionsExt;
                        let mode = file.metadata()?.permissions().mode();
                        file.set_permissions(std::fs::Permissions::from_mode(mode & !0o222))?;
                    }
                    return Ok(file);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists
                    && creation_disposition != CREATE_NEW =>
                {
                    options.create_new(false);
                }
                Err(error) => return Err(error),
            }
        }
        options.open(host)
    }) {
        Ok(file) => {
            #[cfg(target_os = "linux")]
            advise_file_access(&file, _flags_and_attributes);
            let handle = push_file(HostFile::Disk {
                file,
                path: path.clone(),
                #[cfg(target_os = "linux")]
                disposition: if delete_on_close { FileDisposition::DeleteOnClose } else { FileDisposition::Keep },
                #[cfg(target_os = "linux")]
                granted_access: file_granted_access(desired_access, delete_on_close),
                #[cfg(target_os = "linux")]
                mode: file_open_mode(_flags_and_attributes),
            });
            rt::log!(format_args!("CreateFileW({path:?}) -> handle {handle:#X}"));
            rt::set_guest_last_error(0);
            handle
        }
        Err(err) => {
            rt::log!(format_args!("CreateFileW({path:?}) failed: {err}"));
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
    rt::log!(format_args!("ReadFile(handle={handle:#X}, bytes={bytes})"));
    if !read.is_null() {
        unsafe { read.write_unaligned(0) };
    }
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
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
            mead_console::HSTD_INPUT => crate::kernel32::read_guest_console(target),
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
                rt::log!(format_args!("ReadFile(console) failed: {err}"));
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
        HostFile::ConsoleIn => crate::kernel32::read_guest_console(target),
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
            rt::log!(format_args!("ReadFile(handle {handle:#X}) failed: {err}"));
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
    rt::log!(format_args!(
        "WriteFile(h=0x{handle:X}, n={bytes}) {:?}",
        if buffer.is_null() {
            "(null)".into()
        } else {
            let slice = unsafe { std::slice::from_raw_parts(buffer, (bytes as usize).min(64)) };
            String::from_utf8_lossy(slice).trim_end().to_owned()
        }
    ));
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let source = std::slice::from_raw_parts(buffer, bytes as usize);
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
            mead_console::HSTD_OUTPUT => crate::kernel32::write_guest_console(false, source),
            mead_console::HSTD_ERROR => crate::kernel32::write_guest_console(true, source),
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
                rt::log!(format_args!("WriteFile(console) failed: {err}"));
                rt::set_guest_last_error(5);
                0
            }
        };
    }

    let result = with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => unsafe {
            disk_io_at_offset(file, overlapped, true, |file| file.write(source))
        },
        HostFile::ConsoleOut => crate::kernel32::write_guest_console(false, source),
        HostFile::ConsoleErr => crate::kernel32::write_guest_console(true, source),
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
            rt::log!(format_args!("WriteFile(handle {handle:#X}) failed: {err}"));
            rt::set_guest_last_error(5);
            0
        }
        None => {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            0
        }
    }
}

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
const FILE_WRITE_THROUGH: u32 = 0x2;
#[cfg(target_os = "linux")]
pub(crate) const FILE_SEQUENTIAL_ONLY: u32 = 0x4;
#[cfg(target_os = "linux")]
pub(crate) const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
#[cfg(target_os = "linux")]
const LINUX_O_SYNC: i32 = 0x101000;
#[cfg(target_os = "linux")]
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
#[cfg(target_os = "linux")]
const FILE_FLAG_RANDOM_ACCESS: u32 = 0x1000_0000;

#[cfg(target_os = "linux")]
fn advise_file_access(file: &File, flags: u32) {
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    }
    let advice = match flags & (FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_RANDOM_ACCESS) {
        FILE_FLAG_SEQUENTIAL_SCAN => 2, // POSIX_FADV_SEQUENTIAL
        FILE_FLAG_RANDOM_ACCESS => 1, // POSIX_FADV_RANDOM
        _ => return,
    };
    unsafe { posix_fadvise(file.as_raw_fd(), 0, 0, advice) };
}

#[cfg(target_os = "linux")]
fn apply_file_open_mode(options: &mut std::fs::OpenOptions, flags: u32) {
    use std::os::unix::fs::OpenOptionsExt;

    if file_open_mode(flags) & FILE_WRITE_THROUGH != 0 {
        options.custom_flags(LINUX_O_SYNC);
    }
}

#[cfg(target_os = "linux")]
fn file_open_mode(flags: u32) -> u32 {
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    let synchronous = if flags & FILE_FLAG_OVERLAPPED == 0 { FILE_SYNCHRONOUS_IO_NONALERT } else { 0 };
    let write_through = if flags & FILE_FLAG_WRITE_THROUGH != 0 { FILE_WRITE_THROUGH } else { 0 };
    let sequential = if flags & FILE_FLAG_SEQUENTIAL_SCAN != 0 { FILE_SEQUENTIAL_ONLY } else { 0 };
    synchronous | write_through | sequential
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
fn descriptor_access_and_mode(file: &File) -> std::io::Result<(u32, u32)> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn fcntl(fd: i32, command: i32, ...) -> i32;
    }
    let flags = unsafe { fcntl(file.as_raw_fd(), 3) }; // F_GETFL
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let access = match flags & 3 {
        0 => 0x0012_0089,
        1 => 0x0012_0116,
        _ => 0x0012_019f,
    };
    let mode = if flags & LINUX_O_SYNC != 0 { FILE_WRITE_THROUGH } else { 0 };
    Ok((access, mode))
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
    handles.extend(FILES.lock().unwrap().keys().copied());
    handles.extend(FILE_MAPPINGS.lock().unwrap().keys().copied());
    named_mapping::append_handles(handles);
    named_pipe::append_handles(handles);
    anonymous_pipe::append_handles(handles);
}

#[cfg(target_os = "linux")]
pub(crate) fn export_disk_file(handle: usize) -> std::io::Result<(std::os::fd::OwnedFd, u32)> {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;
    with_file(handle, |entry| {
        let HostFile::Disk { file, path, mode, .. } = entry else {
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
        Ok((file.try_clone()?.into(), *mode))
    }).unwrap_or_else(|| Err(ErrorKind::NotFound.into()))
}

#[cfg(target_os = "linux")]
pub(crate) fn receive_disk_file(fd: std::os::fd::OwnedFd, mode: u32) -> std::io::Result<usize> {
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let (granted_access, descriptor_mode) = descriptor_access_and_mode(&file)?;
    Ok(push_file(HostFile::Disk {
        file, path: String::new(), disposition: FileDisposition::Keep, granted_access,
        mode: descriptor_mode | (mode & (FILE_SYNCHRONOUS_IO_NONALERT | FILE_SEQUENTIAL_ONLY)),
    }))
}

/// `CloseHandle` — close a guest file handle.
pub extern "win64" fn CloseHandle(handle: usize) -> i32 {
    #[cfg(target_os = "linux")]
    if let Some(result) = directory_changes::close_notification(handle) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::d3d12::close_shared_handle(handle) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if named_pipe::close(handle) {
        crate::sync::io_completion::detach_file(handle);
        return 1;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::kernel32::toolhelp::close(handle) {
        return result;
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
    #[cfg(target_os = "linux")]
    inherited_files::forget(handle);
    #[cfg(target_os = "linux")]
    nt_directory::close(handle);
    let entry = FILES.lock().unwrap().remove(&handle);
    #[cfg(target_os = "linux")]
    {
        directory_changes::close(handle);
        crate::sync::io_completion::detach_file(handle);
    }
    if entry.is_none() {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    drop(entry);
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
    rt::log!(format_args!("CloseHandle({handle:#x}): strict handle violation"));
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
    let handle = named_pipe::create_with_timeout(&path, open_mode, pipe_mode, max_instances, _timeout);
    if mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD") {
        if handle == usize::MAX {
            let error = rt::guest_last_error();
            rt::log!(format_args!(
                "CreateNamedPipeW({path:?}, open={open_mode:#x}, mode={pipe_mode:#x}, instances={max_instances}) failed: {error}"
            ));
        } else {
            rt::log!(format_args!("CreateNamedPipeW({path:?}) -> {handle:#x}"));
        }
    }
    handle
}

#[cfg(target_os = "linux")]
pub extern "win64" fn ConnectNamedPipe(handle: usize, overlapped: usize) -> i32 {
    let result = named_pipe::connect(handle, overlapped);
    if mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD") {
        let error = if result == 0 { rt::guest_last_error() } else { 0 };
        rt::log!(format_args!(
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
            || crate::kernel32::process_token(handle).is_some()
            || crate::d3d12::contains_shared_handle(handle);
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
    if anonymous_pipe::flags(handle).is_some() {
        return 3; // FILE_TYPE_PIPE
    }
    #[cfg(target_os = "linux")]
    if named_pipe::contains(handle) {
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

#[cfg(target_os = "linux")]
pub(crate) fn disk_device_information(handle: usize) -> Result<[u32; 2], u32> {
    use std::{os::fd::AsRawFd, os::unix::fs::FileTypeExt};

    const NAMED_PIPE: u32 = 0x11;
    const CONSOLE: u32 = 0x50;
    if named_pipe::contains(handle) || anonymous_pipe::flags(handle).is_some() {
        return Ok([NAMED_PIPE, 0]);
    }
    if stdio_index(handle).is_some() {
        let last_error = rt::guest_last_error();
        let kind = GetFileType(handle);
        rt::set_guest_last_error(last_error);
        return match kind {
            1 => Ok([8, 0x20]), // FILE_DEVICE_DISK_FILE_SYSTEM, FILE_DEVICE_IS_MOUNTED
            2 => Ok([CONSOLE, 0]),
            3 => Ok([NAMED_PIPE, 0]),
            _ => Err(6),
        };
    }
    with_file(handle, |host| {
        let HostFile::Disk { file, path, .. } = host else { return Err(6) };
        if path == "NUL" {
            return Ok([0x15, 0]); // FILE_DEVICE_NULL
        }
        let kind = file.metadata().map_err(|error| file_error(&error))?.file_type();
        if kind.is_fifo() || kind.is_socket() {
            return Ok([NAMED_PIPE, 0]);
        }
        if kind.is_char_device() {
            return Ok([0x22, 0]); // FILE_DEVICE_UNKNOWN
        }
        if kind.is_block_device() {
            return Ok([7, 0]); // FILE_DEVICE_DISK
        }
        let space = VolumeSpace::read(|out| unsafe { libc::fstatvfs(file.as_raw_fd(), out) })
            .map_err(|error| file_error(&error))?;
        let read_only = space.read_only || (!path.is_empty() && drives::is_read_only(path));
        Ok([8, 0x20 | if read_only { 2 } else { 0 }])
    }).unwrap_or(Err(6))
}

fn path_attributes(_path: &std::path::Path, metadata: &std::fs::Metadata) -> u32 {
    #[cfg(target_os = "linux")]
    return file_attributes::for_path(_path, metadata);
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes()
    }
}

/// `GetFileAttributesW` — attributes of a host path.
pub unsafe extern "win64" fn GetFileAttributesW(name: *const u16) -> u32 {
    let path = rt::wide_to_string(name).unwrap_or_default();
    match host_path(&path).and_then(|host| Ok(path_attributes(&host, &host.metadata()?))) {
        Ok(attributes) => attributes,
        Err(error) => {
            rt::set_guest_last_error(file_error(&error));
            u32::MAX
        }
    }
}

#[cfg(target_os = "linux")]
fn file_volume_serial(device: u64) -> u32 {
    device as u32 ^ (device >> 32) as u32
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
    if information.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }

    let result = with_file(handle, |host| {
        let HostFile::Disk { file, .. } = host else {
            return Err(6);
        };

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;

            let metadata = file.metadata().map_err(|error| file_error(&error))?;
            let [created, accessed, written] = file_timestamps(&metadata);
            let device = metadata.dev();
            let size = metadata.len();
            let index = metadata.ino();
            Ok([
                file_attributes::for_handle(file, &metadata),
                created as u32, (created >> 32) as u32,
                accessed as u32, (accessed >> 32) as u32,
                written as u32, (written >> 32) as u32,
                file_volume_serial(device),
                (size >> 32) as u32, size as u32,
                metadata.nlink().min(u64::from(u32::MAX)) as u32,
                (index >> 32) as u32, index as u32,
            ])
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            #[link(name = "kernel32")]
            unsafe extern "system" {
                #[link_name = "GetFileInformationByHandle"]
                fn native_file_info(handle: std::os::windows::io::RawHandle, out: *mut u32) -> i32;
            }
            let mut info = [0u32; 13];
            if unsafe { native_file_info(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(6) as u32)
            } else {
                Ok(info)
            }
        }
    }).unwrap_or(Err(6));
    match result {
        Ok(info) => {
            unsafe { information.cast::<[u32; 13]>().write_unaligned(info) };
            1
        }
        Err(code) => {
            rt::set_guest_last_error(code);
            0
        }
    }
}

/// Windows FILETIME (low dword, high dword) for a file's timestamp.
fn file_timestamps(metadata: &std::fs::Metadata) -> [u64; 3] {
    let ticks = |time| {
        let (low, high) = filetime_from_system(time);
        u64::from(low) | (u64::from(high) << 32)
    };
    let written = metadata.modified().map(ticks).unwrap_or(FILETIME_UNIX_EPOCH as u64);
    [
        metadata.created().map(ticks).unwrap_or(written),
        metadata.accessed().map(ticks).unwrap_or(written),
        written,
    ]
}

const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;

#[cfg(target_os = "linux")]
fn file_basic_times(metadata: &std::fs::Metadata) -> [u64; 4] {
    use std::os::unix::fs::MetadataExt;

    let [created, accessed, modified] = file_timestamps(metadata);
    let changed = FILETIME_UNIX_EPOCH
        + i128::from(metadata.ctime()) * 10_000_000
        + i128::from(metadata.ctime_nsec()) / 100;
    [
        created,
        accessed,
        modified,
        changed.clamp(0, u64::MAX as i128) as u64,
    ]
}

pub(crate) fn filetime_from_system(time: std::time::SystemTime) -> (u32, u32) {
    use std::time::UNIX_EPOCH;
    // FILETIME counts 100 ns ticks from 1601-01-01.
    let ticks = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => FILETIME_UNIX_EPOCH + (duration.as_nanos() / 100) as i128,
        Err(error) => FILETIME_UNIX_EPOCH - error.duration().as_nanos().div_ceil(100) as i128,
    }
    .clamp(0, u64::MAX as i128) as u64;
    (ticks as u32, (ticks >> 32) as u32)
}

#[cfg(target_os = "linux")]
pub(crate) fn nt_file_scalar_information(handle: usize, class: u32) -> Result<u64, i32> {
    use std::{io::Seek, os::unix::fs::MetadataExt};

    with_file(handle, |host| {
        let HostFile::Disk { file, granted_access, mode, .. } = host else {
            return Err(0xc000_0008u32 as i32); // STATUS_INVALID_HANDLE
        };
        match class {
            6 => file.metadata().map(|metadata| metadata.ino()),
            8 => Ok(u64::from(*granted_access)),
            14 => file.stream_position(),
            16 => Ok(u64::from(*mode)),
            _ => unreachable!(),
        }
        .map_err(|_| 0xc000_0001u32 as i32) // STATUS_UNSUCCESSFUL
    }).unwrap_or(Err(0xc000_0008u32 as i32))
}

#[cfg(target_os = "linux")]
fn nt_relative_path(root: usize, name: &str) -> Result<String, i32> {
    const INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
    if root == 0 {
        Ok(name.to_owned())
    } else {
        if name.starts_with(['\\', '/']) || name.as_bytes().get(1) == Some(&b':') {
            return Err(0xc000_003bu32 as i32); // STATUS_OBJECT_PATH_SYNTAX_BAD
        }
        let root_path = with_file(root, |host| {
            let HostFile::Disk { file, path, .. } = host else { return Err(INVALID_HANDLE) };
            if !file.metadata().is_ok_and(|metadata| metadata.is_dir()) {
                return Err(0xc000_0103u32 as i32); // STATUS_NOT_A_DIRECTORY
            }
            Ok(path.clone())
        }).unwrap_or(Err(INVALID_HANDLE))?;
        if name.is_empty() { Ok(root_path) } else { Ok(format!("{root_path}\\{name}")) }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn nt_open_existing(root: usize, name: &str, access: u32, share: u32, options: u32) -> Result<usize, i32> {
    let name = name.strip_prefix("\\??\\").unwrap_or(name);
    let path = nt_relative_path(root, name)?;
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut flags = 0;
    if options & 1 != 0 || options & 0x40 == 0 {
        flags |= 0x0200_0000; // FILE_FLAG_BACKUP_SEMANTICS permits a directory handle.
    }
    let handle = unsafe { CreateFileW(path.as_ptr(), access, share, std::ptr::null(), 3, flags, 0) };
    if handle == usize::MAX {
        Err(ntstatus_for_file_error(rt::guest_last_error()) as i32)
    } else {
        Ok(handle)
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn nt_write_file_sync(handle: usize, buffer: *const u8, length: u32, offset: Option<i64>) -> Result<u32, u32> {
    use std::io::{Seek, SeekFrom};
    let bytes = if length == 0 { &[] } else { unsafe { std::slice::from_raw_parts(buffer, length as usize) } };
    if let Some(result) = with_file(handle, |host| {
        let HostFile::Disk { file, granted_access, .. } = host else { return None };
        if *granted_access & (2 | 4) == 0 {
            return Some(Err(0xc000_0022));
        }
        Some((|| {
            match offset {
                Some(-1) => { file.seek(SeekFrom::End(0))?; }
                Some(position) if position >= 0 => { file.seek(SeekFrom::Start(position as u64))?; }
                _ => {}
            }
            file.write(bytes)
        })().map(|count| count as u32).map_err(|error| ntstatus_for_file_error(file_error(&error))))
    }).flatten() {
        return result;
    }
    let mut written = 0;
    let result = unsafe { WriteFile(handle, bytes.as_ptr(), length, &mut written, std::ptr::null_mut()) };
    if result == 0 { Err(ntstatus_for_file_error(rt::guest_last_error())) } else { Ok(written) }
}

#[cfg(target_os = "linux")]
fn ntstatus_for_file_error(error: u32) -> u32 {
    match error {
        2 => 0xc000_0034, // STATUS_OBJECT_NAME_NOT_FOUND
        3 => 0xc000_003a, // STATUS_OBJECT_PATH_NOT_FOUND
        5 => 0xc000_0022, // STATUS_ACCESS_DENIED
        6 => 0xc000_0008, // STATUS_INVALID_HANDLE
        32 => 0xc000_0043, // STATUS_SHARING_VIOLATION
        87 => 0xc000_000d, // STATUS_INVALID_PARAMETER
        997 => 0x103, // STATUS_PENDING
        _ => 0xc000_0001, // STATUS_UNSUCCESSFUL
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn nt_path_information(root: usize, name: &str) -> Result<[u64; 7], i32> {
    let path = host_path(&nt_relative_path(root, name)?);
    let fields = path.and_then(|path| {
        let metadata = path.metadata()?;
        Ok(network_open_fields(&metadata, path_attributes(&path, &metadata)))
    });
    fields.map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => 0xc000_0034u32 as i32, // STATUS_OBJECT_NAME_NOT_FOUND
        std::io::ErrorKind::PermissionDenied => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        std::io::ErrorKind::NotADirectory => 0xc000_003au32 as i32, // STATUS_OBJECT_PATH_NOT_FOUND
        _ => 0xc000_0001u32 as i32, // STATUS_UNSUCCESSFUL
    })
}

#[cfg(target_os = "linux")]
fn network_open_fields(metadata: &std::fs::Metadata, attributes: u32) -> [u64; 7] {
    use std::os::unix::fs::MetadataExt;

    let [created, accessed, modified, changed] = file_basic_times(metadata);
    [created, accessed, modified, changed, metadata.blocks() * 512, metadata.len(), u64::from(attributes)]
}

#[cfg(target_os = "linux")]
pub(crate) fn nt_file_network_open_information(handle: usize) -> Result<[u64; 7], i32> {
    const INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
    with_file(handle, |host| {
        let HostFile::Disk { file, .. } = host else {
            return Err(INVALID_HANDLE);
        };
        let metadata = file.metadata().map_err(|_| 0xc000_0001u32 as i32)?;
        Ok(network_open_fields(&metadata, file_attributes::for_handle(file, &metadata)))
    }).unwrap_or(Err(INVALID_HANDLE))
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
        let HostFile::Disk { file, path, disposition, granted_access, mode } = host else {
            return (0xc000_0008u32 as i32, 0);
        };
        let Ok(metadata) = file.metadata() else {
            return (0xc000_0001u32 as i32, 0);
        };
        let name: Vec<_> = path.encode_utf16().collect();
        let available = (output.len() - FIXED_SIZE) / 2;
        let written = FIXED_SIZE + 2 * available.min(name.len());
        output[..written].fill(0);
        for (field, time) in output[..32].chunks_exact_mut(8).zip(file_basic_times(&metadata)) {
            field.copy_from_slice(&time.to_le_bytes());
        }
        let is_directory = metadata.is_dir();
        let attributes = file_attributes::for_handle(file, &metadata);
        output[32..36].copy_from_slice(&attributes.to_le_bytes());
        output[40..48].copy_from_slice(&(metadata.blocks() * 512).to_le_bytes());
        output[48..56].copy_from_slice(&metadata.len().to_le_bytes());
        output[56..60].copy_from_slice(&(metadata.nlink() as u32).to_le_bytes());
        output[60] = u8::from(*disposition != FileDisposition::Keep);
        output[61] = u8::from(is_directory);
        output[64..72].copy_from_slice(&metadata.ino().to_le_bytes());
        output[76..80].copy_from_slice(&granted_access.to_le_bytes());
        output[80..88].copy_from_slice(&file.stream_position().unwrap_or(0).to_le_bytes());
        output[88..92].copy_from_slice(&mode.to_le_bytes());
        output[NAME_OFFSET..FIXED_SIZE].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
        for (slot, unit) in output[FIXED_SIZE..written].chunks_exact_mut(2).zip(name.iter()) {
            slot.copy_from_slice(&unit.to_le_bytes());
        }
        let status = if available < name.len() { 0x8000_0005u32 as i32 } else { 0 };
        (status, written)
    }).unwrap_or((0xc000_0008u32 as i32, 0))
}

#[cfg(windows)]
fn native_file_info_ex(file: &File, class: u32, output: &mut [u64]) -> Result<(), u32> {
    unsafe {
        native_file_info_ex_raw(file, class, output.as_mut_ptr().cast(), std::mem::size_of_val(output) as u32)
    }
}

#[cfg(windows)]
unsafe fn native_file_info_ex_raw(file: &File, class: u32, output: *mut u8, size: u32) -> Result<(), u32> {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "GetFileInformationByHandleEx"]
        fn query(handle: RawHandle, class: u32, output: *mut u8, size: u32) -> i32;
    }
    if unsafe { query(file.as_raw_handle(), class, output, size) } == 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(6) as u32)
    } else {
        Ok(())
    }
}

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
    #[cfg(target_os = "linux")]
    if let Some((class, restart)) = match info_class {
        10 | 11 => Some((37, info_class == 11)), // FileIdBothDirectoryInfo
        14 | 15 => Some((2, info_class == 15)), // FileFullDirectoryInfo
        19 | 20 => Some((60, info_class == 20)), // FileIdExtdDirectoryInfo
        _ => None,
    } {
        let output = unsafe { std::slice::from_raw_parts_mut(information, size as usize) };
        return match nt_directory::query(handle, class, None, restart, false, output) {
            Ok(0) => {
                rt::set_guest_last_error(234);
                0
            }
            Ok(_) => 1,
            Err((status, _)) => {
                rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status));
                0
            }
        };
    }
    let result = with_file(handle, |host| {
        let HostFile::Disk {
            file,
            path,
            #[cfg(target_os = "linux")]
            disposition,
            ..
        } = host else { return Err(6) };
        #[cfg(target_os = "linux")]
        let metadata = file.metadata().map_err(|error| file_error(&error))?;
        match info_class {
            0 if size >= 40 => { // FileBasicInfo
                #[cfg(target_os = "linux")]
                let basic = {
                    let [created, accessed, modified, changed] = file_basic_times(&metadata);
                    [created, accessed, modified, changed, u64::from(file_attributes::for_handle(file, &metadata))]
                };
                #[cfg(windows)]
                let basic = {
                    let mut basic = [0u64; 5];
                    native_file_info_ex(file, 0, &mut basic)?;
                    basic
                };
                unsafe { information.cast::<[u64; 5]>().write_unaligned(basic) };
            }
            1 if size >= 24 => { // FileStandardInfo
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::MetadataExt;
                    let links = metadata.nlink().min(u64::from(u32::MAX)) as u32;
                    unsafe {
                        information.cast::<[u64; 2]>().write_unaligned([metadata.blocks() * 512, metadata.len()]);
                        information.add(16).cast::<u32>().write_unaligned(links);
                        information.add(20).write(u8::from(*disposition != FileDisposition::Keep));
                        information.add(21).write(u8::from(metadata.is_dir()));
                        information.add(22).cast::<u16>().write_unaligned(0);
                    }
                }
                #[cfg(windows)]
                {
                    let mut standard = [0u64; 3];
                    native_file_info_ex(file, 1, &mut standard)?;
                    unsafe { information.cast::<[u64; 3]>().write_unaligned(standard) };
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
            7 => { // FileStreamInfo
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::MetadataExt;
                    if !metadata.is_file() {
                        return Err(38); // ERROR_HANDLE_EOF
                    }
                    const PREFIX: u32 = 24;
                    const NAME_BYTES: u32 = DEFAULT_DATA_STREAM.len() as u32 * 2;
                    if size < PREFIX {
                        return Err(122);
                    }
                    if size < PREFIX + NAME_BYTES {
                        return Err(234);
                    }
                    unsafe {
                        information.cast::<[u32; 2]>().write_unaligned([0, NAME_BYTES]);
                        information.add(8).cast::<[u64; 2]>()
                            .write_unaligned([metadata.len(), metadata.blocks() * 512]);
                        for (index, unit) in DEFAULT_DATA_STREAM.encode_utf16().enumerate() {
                            information.add(PREFIX as usize + index * 2).cast::<u16>()
                                .write_unaligned(unit);
                        }
                    }
                }
                #[cfg(windows)]
                unsafe { native_file_info_ex_raw(file, 7, information, size)? };
            }
            8 if size >= 16 => { // FileCompressionInfo
                #[cfg(target_os = "linux")]
                let compression = [compressed_file_size(&metadata), 0u64]; // COMPRESSION_FORMAT_NONE
                #[cfg(windows)]
                let compression = {
                    let mut compression = [0u64; 2];
                    native_file_info_ex(file, 8, &mut compression)?;
                    compression
                };
                unsafe { information.cast::<[u64; 2]>().write_unaligned(compression) };
            }
            9 if size >= 8 => { // FileAttributeTagInfo
                #[cfg(target_os = "linux")]
                let tag = u64::from(file_attributes::for_handle(file, &metadata));
                #[cfg(windows)]
                let tag = {
                    let mut tag = [0u64; 1];
                    native_file_info_ex(file, 9, &mut tag)?;
                    tag[0]
                };
                unsafe { information.cast::<u64>().write_unaligned(tag) };
            }
            17 | 23 if size >= 4 => { // FileAlignmentInfo / FileCaseSensitiveInfo
                #[cfg(target_os = "linux")]
                let value = {
                    if info_class == 23 && !metadata.is_dir() {
                        return Err(267); // ERROR_DIRECTORY
                    }
                    // Buffered I/O has byte alignment and DOS lookup is case-insensitive.
                    0u32
                };
                #[cfg(windows)]
                let value = {
                    let mut value = 0u32;
                    unsafe { native_file_info_ex_raw(file, info_class, std::ptr::from_mut(&mut value).cast(), 4)? };
                    value
                };
                unsafe { information.cast::<u32>().write_unaligned(value) };
            }
            18 if size >= 24 => { // FileIdInfo
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::MetadataExt;
                    // Linux provides a 64-bit inode, stored in the low half
                    // of FILE_ID_128. Its volume serial matches the legacy API.
                    let id = [u64::from(file_volume_serial(metadata.dev())), metadata.ino(), 0];
                    unsafe { information.cast::<[u64; 3]>().write_unaligned(id) };
                }
                #[cfg(windows)]
                {
                    let mut id = [0u64; 3];
                    native_file_info_ex(file, 18, &mut id)?;
                    unsafe { information.cast::<[u64; 3]>().write_unaligned(id) };
                }
            }
            #[cfg(windows)]
            10 | 11 | 14 | 15 | 19 | 20 => {
                unsafe { native_file_info_ex_raw(file, info_class, information, size)? };
            }
            0 | 1 | 8 | 9 | 17 | 18 | 23 => return Err(122),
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

fn set_file_basic_info(handle: usize, basic: [u64; 5]) -> Result<(), u32> {
    with_file(handle, |host| {
        let HostFile::Disk {
            file,
            #[cfg(target_os = "linux")]
            granted_access,
            ..
        } = host else { return Err(6) };

        #[cfg(target_os = "linux")]
        {
            if *granted_access & 0x100 == 0 { // FILE_WRITE_ATTRIBUTES
                return Err(5);
            }
            let [creation, access, write, change, attributes] = basic;
            if creation != 0 || change != 0 {
                return Err(50);
            }
            let mut times = std::fs::FileTimes::new();
            for (ticks, modified) in [(access, false), (write, true)] {
                if ticks == 0 {
                    continue;
                }
                if ticks == u64::MAX || ticks == u64::MAX - 1 {
                    return Err(50);
                }
                let time = crate::kernel32::file_time::system_time(ticks).ok_or(87u32)?;
                times = if modified { times.set_modified(time) } else { times.set_accessed(time) };
            }
            if attributes as u32 != 0 {
                file_attributes::set_for_handle(file, attributes as u32)
                    .map_err(disk_resize_error)?;
            }
            if access != 0 || write != 0 {
                file.set_times(times).map_err(|error| file_error(&error))?;
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsRawHandle, RawHandle};
            #[link(name = "kernel32")]
            unsafe extern "system" {
                #[link_name = "SetFileInformationByHandle"]
                fn native_set_file_info(file: RawHandle, class: u32, data: *const u64, size: u32) -> i32;
            }
            if unsafe { native_set_file_info(file.as_raw_handle(), 0, basic.as_ptr(), 40) } == 0 {
                Err(disk_resize_error(std::io::Error::last_os_error()))
            } else {
                Ok(())
            }
        }
    }).unwrap_or(Err(6))
}

fn set_file_case_sensitivity(handle: usize, flags: u32) -> Result<(), u32> {
    if flags & !1 != 0 {
        return Err(87);
    }
    with_file(handle, |host| {
        let HostFile::Disk {
            file,
            #[cfg(target_os = "linux")]
            granted_access,
            ..
        } = host else { return Err(6) };
        #[cfg(target_os = "linux")]
        {
            if !file.metadata().map_err(|error| file_error(&error))?.is_dir() {
                return Err(267);
            }
            if *granted_access & 0x100 == 0 {
                return Err(5);
            }
            if flags == 0 { Ok(()) } else { Err(50) }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsRawHandle, RawHandle};
            #[link(name = "kernel32")]
            unsafe extern "system" {
                #[link_name = "SetFileInformationByHandle"]
                fn native_set_file_info(file: RawHandle, class: u32, data: *const u64, size: u32) -> i32;
            }
            if unsafe { native_set_file_info(file.as_raw_handle(), 23, &u64::from(flags), 4) } != 0 {
                Ok(())
            } else {
                Err(disk_resize_error(std::io::Error::last_os_error()))
            }
        }
    }).unwrap_or(Err(6))
}

pub unsafe extern "win64" fn SetFileInformationByHandle(
    _handle: usize,
    _class: u32,
    _information: *const u8,
    _size: u32,
) -> i32 {
    if _class == 23 { // FileCaseSensitiveInfo
        let result = if _information.is_null() || _size < 4 {
            Err(87)
        } else {
            set_file_case_sensitivity(_handle, unsafe { _information.cast::<u32>().read_unaligned() })
        };
        return match result {
            Ok(()) => 1,
            Err(code) => {
                rt::set_guest_last_error(code);
                0
            }
        };
    }
    if _class == 0 { // FileBasicInfo
        let result = if _information.is_null() || _size < 40 {
            Err(87)
        } else {
            let basic = unsafe { _information.cast::<[u64; 5]>().read_unaligned() };
            set_file_basic_info(_handle, basic)
        };
        return match result {
            Ok(()) => 1,
            Err(code) => {
                rt::set_guest_last_error(code);
                0
            }
        };
    }
    if matches!(_class, 5 | 6) { // FileAllocationInfo / FileEndOfFileInfo
        if _information.is_null() || _size < 8 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let size = unsafe { _information.cast::<i64>().read_unaligned() };
        let result = u64::try_from(size)
            .map_err(|_| 87)
            .and_then(|size| {
                if _class == 5 {
                    set_disk_file_allocation(_handle, size)
                } else {
                    resize_disk_file(_handle, Some(size))
                }
            });
        return match result {
            Ok(()) => 1,
            Err(code) => {
                rt::set_guest_last_error(code);
                0
            }
        };
    }
    #[cfg(windows)]
    if _class == 4 { // FileDispositionInfo
        use std::os::windows::io::{AsRawHandle, RawHandle};
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "SetFileInformationByHandle"]
            fn native_set_file_info(file: RawHandle, class: u32, data: *const u64, size: u32) -> i32;
        }
        let result = if _information.is_null() || _size < 1 {
            Err(87)
        } else {
            let delete = u64::from(unsafe { _information.read() } != 0);
            with_file(_handle, |host| {
                let HostFile::Disk { file, .. } = host else { return Err(6) };
                if unsafe { native_set_file_info(file.as_raw_handle(), 4, &delete, 1) } == 0 {
                    Err(disk_resize_error(std::io::Error::last_os_error()))
                } else {
                    Ok(())
                }
            }).unwrap_or(Err(6))
        };
        return match result {
            Ok(()) => 1,
            Err(code) => {
                rt::set_guest_last_error(code);
                0
            }
        };
    }
    #[cfg(target_os = "linux")]
    if _class == 21 { // FileDispositionInfoEx
        let result = if _information.is_null() || _size < 4 {
            Err(87)
        } else {
            set_file_disposition_ex(_handle, unsafe { _information.cast::<u32>().read_unaligned() })
        };
        return set_file_information_result(result);
    }
    #[cfg(target_os = "linux")]
    if matches!(_class, 3 | 4 | 22) {
        if _information.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        let result = if matches!(_class, 3 | 22) {
            unsafe { rename_open_file(_handle, _information, _size, _class == 22, false) }
        } else if _size >= 1 { // FileDispositionInfo
            let delete = unsafe { _information.read() } != 0;
            with_file(_handle, |host| {
                let HostFile::Disk { file, path, disposition, granted_access, .. } = host else {
                    return Err(6);
                };
                if delete {
                    if *granted_access & 0x0001_0000 == 0 || path.is_empty() { // DELETE
                        return Err(5);
                    }
                    writable_host_path(path).map_err(|error| file_error(&error))?;
                    let metadata = file.metadata().map_err(|error| file_error(&error))?;
                    if !metadata.is_file() {
                        return Err(50);
                    }
                    if file_attributes::for_handle(file, &metadata) & 1 != 0 {
                        return Err(5);
                    }
                }
                if *disposition != FileDisposition::DeleteOnClose {
                    *disposition = if delete { FileDisposition::DeletePending } else { FileDisposition::Keep };
                }
                Ok(())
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
fn set_file_information_result(result: Result<(), u32>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(target_os = "linux")]
fn set_file_disposition_ex(handle: usize, flags: u32) -> Result<(), u32> {
    const DELETE: u32 = 1;
    const POSIX: u32 = 2;
    const IGNORE_READONLY: u32 = 16;
    if flags & !(DELETE | POSIX | IGNORE_READONLY) != 0 {
        return Err(50);
    }
    with_file(handle, |host| {
        let HostFile::Disk { file, path, disposition, granted_access, .. } = host else { return Err(6) };
        if *granted_access & 0x0001_0000 == 0 || path.is_empty() {
            return Err(5);
        }
        if flags & DELETE == 0 {
            if *disposition == FileDisposition::DeletePending {
                *disposition = FileDisposition::Keep;
            }
            return Ok(());
        }
        let host_path = writable_host_path(path).map_err(|error| file_error(&error))?;
        let opened = file.metadata().map_err(|error| file_error(&error))?;
        if flags & IGNORE_READONLY == 0 && file_attributes::for_handle(file, &opened) & 1 != 0 {
            return Err(5);
        }
        if flags & POSIX != 0 {
            use std::os::unix::fs::MetadataExt;
            let current = host_path.metadata().map_err(|error| file_error(&error))?;
            if opened.dev() != current.dev() || opened.ino() != current.ino() {
                return Err(2);
            }
            let result = if opened.is_dir() { std::fs::remove_dir(host_path) } else { std::fs::remove_file(host_path) };
            result.map_err(|error| file_error(&error))?;
            *disposition = FileDisposition::Keep;
        } else if opened.is_file() {
            if *disposition != FileDisposition::DeleteOnClose {
                *disposition = FileDisposition::DeletePending;
            }
        } else {
            return Err(50);
        }
        Ok(())
    }).unwrap_or(Err(6))
}

#[cfg(target_os = "linux")]
pub unsafe fn set_file_information32(handle: usize, class: u32, information: *const u8, size: u32) -> i32 {
    match class {
        3 | 22 => set_file_information_result(unsafe { rename_open_file(handle, information, size, class == 22, true) }),
        0 | 4 | 5 | 6 | 21 | 23 => unsafe { SetFileInformationByHandle(handle, class, information, size) },
        _ => set_file_information_result(Err(87)),
    }
}

#[cfg(target_os = "linux")]
unsafe fn rename_open_file(
    handle: usize, information: *const u8, size: u32, extended: bool, x86: bool,
) -> Result<(), u32> {
    let header = if x86 { 12 } else { 20 };
    if information.is_null() || size < header {
        return Err(87);
    }
    let flags = if extended {
        unsafe { information.cast::<u32>().read_unaligned() }
    } else {
        u32::from(unsafe { information.read() } != 0)
    };
    if flags & !3 != 0 {
        return Err(50);
    }
    let length = unsafe { information.add(header as usize - 4).cast::<u32>().read_unaligned() };
    if length == 0 || length % 2 != 0 || length > size - header {
        return Err(87);
    }
    let root = unsafe {
        if x86 { information.add(4).cast::<u32>().read_unaligned() as usize }
        else { information.add(8).cast::<usize>().read_unaligned() }
    };
    let units: Vec<u16> = (0..length as usize / 2)
        .map(|i| unsafe { information.add(header as usize + i * 2).cast::<u16>().read_unaligned() })
        .collect();
    let mut target = String::from_utf16_lossy(&units);
    if root != 0 {
        let directory = with_file(root, |file| match file {
            HostFile::Disk { path, .. } if !path.is_empty() => Some(path.clone()),
            _ => None,
        }).flatten().ok_or(6u32)?;
        target = format!("{}\\{target}", directory.trim_end_matches('\\'));
    }

    let replace = flags & 1 != 0;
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
pub(crate) fn rename_without_replacement(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    rename_with_flags(from, to, libc::RENAME_NOREPLACE)
}

#[cfg(target_os = "linux")]
fn rename_with_flags(from: &std::path::Path, to: &std::path::Path, flags: u32) -> std::io::Result<()> {
    let from = std::ffi::CString::new(from.as_os_str().as_encoded_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_encoded_bytes())?;
    if unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ReplaceFileW(
    replaced: *const u16, replacement: *const u16, backup: *const u16, flags: u32,
    exclude: *const u8, reserved: *const u8,
) -> i32 {
    static REPLACEMENTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _replacement_gate = REPLACEMENTS.lock().unwrap();
    let operation = || -> Result<(), u32> {
        if flags & !7 != 0 || !exclude.is_null() || !reserved.is_null() {
            return Err(87);
        }
        let path = |name| -> Result<std::path::PathBuf, u32> {
            let name = unsafe { rt::wide_to_string(name) }.ok_or(87u32)?;
            writable_host_path(&name).map_err(|error| file_error(&error))
        };
        let replaced = path(replaced)?;
        let replacement = path(replacement)?;
        let backup = (!backup.is_null()).then(|| path(backup)).transpose()?;
        if replaced == replacement || backup.as_ref().is_some_and(|name| *name == replacement || *name == replaced) {
            return Err(87);
        }
        use std::os::unix::fs::MetadataExt;
        let metadata = |path: &std::path::Path| -> Result<_, u32> {
            let metadata = std::fs::symlink_metadata(path).map_err(|error| file_error(&error))?;
            if !metadata.is_file() { return Err(5); }
            Ok(metadata)
        };
        let original = metadata(&replaced)?;
        let incoming = metadata(&replacement)?;
        if original.dev() == incoming.dev() && original.ino() == incoming.ino() {
            return Err(87);
        }
        file_attributes::reject_readonly(&replaced).map_err(|error| file_error(&error))?;
        let Some(backup) = backup else {
            return std::fs::rename(&replacement, &replaced).map_err(|error| file_error(&error));
        };
        if let Ok(existing) = metadata(&backup) {
            if [(original.dev(), original.ino()), (incoming.dev(), incoming.ino())]
                .contains(&(existing.dev(), existing.ino()))
            {
                return Err(87);
            }
            file_attributes::reject_readonly(&backup).map_err(|error| file_error(&error))?;
        }
        // Keep the original at the replacement path until the backup rename succeeds.
        rename_with_flags(&replacement, &replaced, libc::RENAME_EXCHANGE)
            .map_err(|error| file_error(&error))?;
        if std::fs::rename(&replacement, &backup).is_err() {
            return if rename_with_flags(&replacement, &replaced, libc::RENAME_EXCHANGE).is_ok() {
                Err(1176) // ERROR_UNABLE_TO_MOVE_REPLACEMENT
            } else {
                Err(1177) // Original contents remain at the replacement path.
            };
        }
        Ok(())
    };
    match operation() {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn replace_file_preserves_backup_and_rolls_back_failed_backup_move() {
    let dir = std::env::temp_dir().join(format!("mead-replace-backup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let original = dir.join("original");
    let replacement = dir.join("staged");
    let backup = dir.join("backup");
    let missing_parent = dir.join("missing").join("backup");
    let wide = |path: &std::path::Path| path.to_str().unwrap().encode_utf16().chain([0]).collect::<Vec<_>>();
    let replace = |backup: &std::path::Path| unsafe {
        ReplaceFileW(wide(&original).as_ptr(), wide(&replacement).as_ptr(), wide(backup).as_ptr(), 0,
            std::ptr::null(), std::ptr::null())
    };
    std::fs::write(&original, b"old").unwrap();
    std::fs::write(&replacement, b"new").unwrap();
    assert_eq!(replace(&missing_parent), 0);
    assert_eq!(std::fs::read(&original).unwrap(), b"old");
    assert_eq!(std::fs::read(&replacement).unwrap(), b"new");
    assert_eq!(replace(&backup), 1);
    assert_eq!(std::fs::read(&backup).unwrap(), b"old");
    assert_eq!(std::fs::read(&original).unwrap(), b"new");
    assert!(!replacement.exists());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Set access and modification times on an open disk file.
pub unsafe extern "win64" fn GetFileTime(
    handle: usize,
    creation: *mut u8,
    access: *mut u8,
    write: *mut u8,
) -> i32 {
    let mut info = [0u32; 13];
    if unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr().cast()) } == 0 {
        return 0;
    }
    for (pointer, field) in [(creation, 1), (access, 3), (write, 5)] {
        if !pointer.is_null() {
            unsafe { pointer.cast::<[u32; 2]>().write_unaligned([info[field], info[field + 1]]) };
        }
    }
    1
}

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
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, RawHandle};
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "SetFileTime"]
            fn native_set_file_time(
                file: RawHandle, creation: *const u64, access: *const u64, write: *const u64,
            ) -> i32;
        }
        let [creation, access, write] = [_creation, _access, _write]
            .map(|pointer| (!pointer.is_null()).then(|| unsafe { pointer.cast::<u64>().read_unaligned() }));
        let pointer = |value: &Option<u64>| value.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
        let result = with_file(_handle, |host| {
            let HostFile::Disk { file, .. } = host else { return Err(6) };
            if unsafe { native_set_file_time(file.as_raw_handle(), pointer(&creation), pointer(&access), pointer(&write)) } == 0 {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(6) as u32)
            } else {
                Ok(())
            }
        }).unwrap_or(Err(6));
        match result {
            Ok(()) => 1,
            Err(code) => {
                rt::set_guest_last_error(code);
                0
            }
        }
    }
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
fn temp_file_name(path: &str, prefix: &str, unique: u32, ansi: bool) -> Result<(u32, String), u32> {
    let attributes = std::fs::metadata(host_path(path).map_err(|_| 267u32)?).map_err(|_| 267u32)?;
    if !attributes.is_dir() {
        return Err(267); // ERROR_DIRECTORY
    }
    let prefix: String = prefix.chars().take(3).collect();
    if prefix.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        return Err(123); // ERROR_INVALID_NAME
    }
    let separator = if path.ends_with(['\\', '/']) { "" } else { "\\" };
    let candidate = |id| {
        let name = format!("{path}{separator}{prefix}{id:X}.tmp");
        let length = if ansi { name.len() } else { name.encode_utf16().count() };
        if length >= 260 { Err(206u32) } else { Ok(name) }
    };
    let unique = unique & 0xffff;
    if unique != 0 {
        return candidate(unique).map(|name| (unique, name));
    }

    static NEXT_TEMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let first = NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 0xffff;
    for index in 0..0xffff {
        let id = (first + index) % 0xffff + 1;
        let name = candidate(id)?;
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        let handle = unsafe { CreateFileW(wide.as_ptr(), 0x4000_0000, 0, std::ptr::null(), 1, 0x80, 0) };
        if handle != usize::MAX {
            CloseHandle(handle);
            return Ok((id, name));
        }
        let error = rt::guest_last_error();
        if !matches!(error, 32 | 80 | 183) {
            return Err(error);
        }
    }
    Err(80) // ERROR_FILE_EXISTS
}

pub unsafe extern "win64" fn GetTempFileNameW(
    path: *const u16, prefix: *const u16, unique: u32, output: *mut u16,
) -> u32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }).filter(|_| !output.is_null()) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let prefix = unsafe { rt::wide_to_string(prefix) }.unwrap_or_default();
    match temp_file_name(&path, &prefix, unique, false) {
        Ok((id, name)) => {
            for (index, unit) in name.encode_utf16().chain([0]).enumerate() {
                unsafe { output.add(index).write_unaligned(unit) };
            }
            id
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn GetTempFileNameA(
    path: *const u8, prefix: *const u8, unique: u32, output: *mut u8,
) -> u32 {
    if path.is_null() || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let path = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_string_lossy();
    let prefix = if prefix.is_null() {
        std::borrow::Cow::Borrowed("")
    } else {
        unsafe { std::ffi::CStr::from_ptr(prefix.cast()) }.to_string_lossy()
    };
    match temp_file_name(&path, &prefix, unique, true) {
        Ok((id, name)) => {
            unsafe {
                output.copy_from_nonoverlapping(name.as_ptr(), name.len());
                output.add(name.len()).write(0);
            }
            id
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn DeleteFileW(name: *const u16) -> i32 {
    let path = rt::wide_to_string(name).unwrap_or_default();
    match writable_host_path(&path).and_then(|host| {
        #[cfg(target_os = "linux")]
        file_attributes::reject_readonly(&host)?;
        std::fs::remove_file(host)
    }) {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(file_error(&error));
            0
        }
    }
}

#[cfg(target_os = "linux")]
fn move_file_no_replace(from: &std::path::Path, to: &std::path::Path, cross_drive: bool) -> std::io::Result<()> {
    use std::io::{self, ErrorKind};
    if !cross_drive {
        match rename_without_replacement(from, to) {
            Err(error) if error.kind() == ErrorKind::CrossesDevices => {}
            result => return result,
        }
    }
    // Cross-volume moves can copy regular files, but must leave directories in place.
    let metadata = from.symlink_metadata()?;
    if !metadata.is_file() {
        return Err(ErrorKind::CrossesDevices.into());
    }
    let mut source = std::fs::File::open(from)?;
    let mut target = std::fs::OpenOptions::new().write(true).create_new(true).open(to)?;
    let result = (|| {
        io::copy(&mut source, &mut target)?;
        target.set_times(std::fs::FileTimes::new().set_modified(metadata.modified()?))?;
        std::fs::remove_file(from)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(to);
    }
    result
}

pub unsafe extern "win64" fn GetLongPathNameW(
    path: *const u16,
    output: *mut u16,
    capacity: u32,
) -> u32 {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetLongPathNameW"]
            fn host_long_path(path: *const u16, output: *mut u16, capacity: u32) -> u32;
        }
        let result = unsafe { host_long_path(path, output, capacity) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(2) as u32);
        }
        result
    }
    #[cfg(target_os = "linux")]
    {
        let Some(raw) = (unsafe { rt::wide_to_string(path) }).filter(|raw| !raw.is_empty()) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        let long = match guest_path_without_short_alias(raw) {
            Ok(long) => long,
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                return 0;
            }
        };
        let units: Vec<_> = long.encode_utf16().chain([0]).collect();
        if capacity < units.len() as u32 {
            return units.len() as u32;
        }
        if output.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        unsafe { output.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
        units.len() as u32 - 1
    }
}

#[cfg(target_os = "linux")]
fn guest_path_without_short_alias(path: String) -> std::io::Result<String> {
    drives::long_path(&path).unwrap_or_else(|| {
        host_path(&path)?.metadata()?;
        Ok(path)
    })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetShortPathNameW(
    path: *const u16, output: *mut u16, capacity: u32,
) -> u32 {
    // Mead guest drives have no on-disk short aliases.
    unsafe { GetLongPathNameW(path, output, capacity) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetShortPathNameA(
    path: *const u8, output: *mut u8, capacity: u32,
) -> u32 {
    if path.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let path = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_string_lossy();
    if path.is_empty() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let text = match guest_path_without_short_alias(path.into_owned()) {
        Ok(text) => text,
        Err(error) => {
            rt::set_guest_last_error(file_error(&error));
            return 0;
        }
    };
    let needed = text.len() as u32 + 1;
    if capacity < needed {
        return needed;
    }
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), output, text.len());
        output.add(text.len()).write(0);
    }
    needed - 1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn short_path_fallback_uses_each_apis_buffer_units() {
    let path = std::env::temp_dir().join(format!("mead-long name é-{}", std::process::id()));
    std::fs::write(&path, b"").unwrap();
    let text = path.to_str().unwrap();
    let ansi = std::ffi::CString::new(text).unwrap();
    let wide: Vec<_> = text.encode_utf16().chain([0]).collect();
    let mut output = vec![0; text.len() + 1];
    unsafe {
        assert_eq!(GetShortPathNameA(ansi.as_ptr().cast(), std::ptr::null_mut(), 0), output.len() as u32);
        assert_eq!(GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0), wide.len() as u32);
        assert_eq!(GetShortPathNameA(ansi.as_ptr().cast(), output.as_mut_ptr(), output.len() as u32), text.len() as u32);
    }
    assert_eq!(output, ansi.as_bytes_with_nul());
    std::fs::remove_file(path).unwrap();
}

pub unsafe extern "win64" fn MoveFileA(existing: *const u8, new_name: *const u8) -> i32 {
    let existing = unsafe { ansi_path(existing) };
    let new_name = unsafe { ansi_path(new_name) };
    unsafe {
        MoveFileW(
            existing.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
            new_name.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
        )
    }
}

pub unsafe extern "win64" fn MoveFileW(existing: *const u16, new_name: *const u16) -> i32 {
    if existing.is_null() || new_name.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "MoveFileW"]
            fn host_move_file(existing: *const u16, new_name: *const u16) -> i32;
        }
        let result = unsafe { host_move_file(existing, new_name) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(2) as u32);
        }
        result
    }
    #[cfg(target_os = "linux")]
    {
        let from = unsafe { rt::wide_to_string(existing) }.unwrap_or_default();
        let to = unsafe { rt::wide_to_string(new_name) }.unwrap_or_default();
        let result = drives::move_file(&from, &to).unwrap_or_else(|| {
            move_file_no_replace(&writable_host_path(&from)?, &writable_host_path(&to)?, false)
        });
        match result {
            Ok(()) => 1,
            Err(error) => {
                let code = match error.kind() {
                    std::io::ErrorKind::AlreadyExists => 183,
                    std::io::ErrorKind::CrossesDevices => 17,
                    _ => file_error(&error),
                };
                rt::set_guest_last_error(code);
                0
            }
        }
    }
}

pub unsafe extern "win64" fn MoveFileExA(existing: *const u8, new_name: *const u8, flags: u32) -> i32 {
    let existing = unsafe { ansi_path(existing) };
    let new_name = unsafe { ansi_path(new_name) };
    unsafe {
        MoveFileExW(
            existing.as_ref().map_or(std::ptr::null(), |value| value.as_ptr()),
            new_name.as_ref().map_or(std::ptr::null(), |value| value.as_ptr()),
            flags,
        )
    }
}

/// `MoveFileExW` — move or rename a host path.
pub unsafe extern "win64" fn MoveFileExW(
    existing: *const u16,
    new_name: *const u16,
    flags: u32,
) -> i32 {
    if existing.is_null() || new_name.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if flags & !0x0b != 0 {
        rt::set_guest_last_error(50);
        return 0;
    }
    if flags & 1 == 0 {
        return unsafe { MoveFileW(existing, new_name) };
    }
    let from = rt::wide_to_string(existing).unwrap_or_default();
    let to = rt::wide_to_string(new_name).unwrap_or_default();
    match writable_host_path(&from)
        .and_then(|from| writable_host_path(&to).and_then(|to| std::fs::rename(from, to)))
    {
        Ok(()) => 1,
        Err(err) => {
            rt::log!(format_args!(
                "MoveFileExW({from:?} -> {to:?}) failed: {err}"
            ));
            rt::set_guest_last_error(file_error(&err));
            0
        }
    }
}

#[derive(Clone, Debug)]
struct SearchEntry {
    name: String,
    attributes: u32,
    size: u64,
    times: [u64; 3],
}

struct FileSearch {
    entries: std::fs::ReadDir,
    pattern: String,
}

impl FileSearch {
    fn next_match(&mut self) -> Option<SearchEntry> {
        for entry in self.entries.by_ref().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if wildcard_matches(&self.pattern, &name) {
                let metadata = entry.metadata().ok();
                return Some(SearchEntry {
                    name,
                    attributes: metadata.as_ref().map_or(0x80, |meta| path_attributes(&entry.path(), meta)),
                    size: metadata.as_ref().map_or(0, |meta| meta.len()),
                    times: metadata.as_ref().map_or([0; 3], file_timestamps),
                });
            }
        }
        None
    }
}

type SearchHandle = std::sync::Arc<std::sync::Mutex<FileSearch>>;

static SEARCH_HANDLES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, SearchHandle>>,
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
    data.cast::<u32>().write(entry.attributes);
    for (index, time) in entry.times.into_iter().enumerate() {
        data.add(4 + index * 8).cast::<u64>().write_unaligned(time);
    }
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

pub(crate) fn wildcard_matches(pattern: &str, name: &str) -> bool {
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

pub(crate) fn find_directory(pattern: &str) -> std::io::Result<(std::path::PathBuf, String)> {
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

pub(crate) fn expand_argument_pattern(pattern: &str) -> Vec<String> {
    let prefix_len = pattern.rfind(['/', '\\']).map_or_else(
        || if pattern.as_bytes().get(1) == Some(&b':') { 2 } else { 0 },
        |index| index + 1,
    );
    let (prefix, name) = pattern.split_at(prefix_len);
    if !name.contains(['*', '?']) {
        return Vec::new();
    }
    let Ok((directory, wanted)) = find_directory(pattern) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut matches: Vec<_> = entries.flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| wildcard_matches(&wanted, name))
        .map(|name| format!("{prefix}{name}"))
        .collect();
    matches.sort_by_cached_key(|name| name.to_lowercase());
    matches
}

#[test]
fn crt_argument_patterns_preserve_prefix_and_sort_matches() {
    let directory = std::env::temp_dir().join(format!("mead-argv-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    for name in ["zeta.txt", "Alpha.TXT", "skip.ini"] {
        std::fs::write(directory.join(name), []).unwrap();
    }
    let path = directory.to_string_lossy();
    let actual = expand_argument_pattern(&format!("{path}/*.txt"));
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(actual, [format!("{path}/Alpha.TXT"), format!("{path}/zeta.txt")]);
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
    rt::log!(format_args!("FindFirstFileExW({pattern:?})"));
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
    let mut search = FileSearch { entries, pattern: wanted };
    let Some(first) = search.next_match() else {
        rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
        return usize::MAX;
    };
    write_find_data(data, &first);
    let handle = NEXT_SEARCH_HANDLE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    SEARCH_HANDLES.lock().unwrap().insert(handle, std::sync::Arc::new(std::sync::Mutex::new(search)));
    rt::set_guest_last_error(0);
    handle
}

#[cfg(target_os = "linux")]
static STREAM_SEARCHES: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

#[cfg(windows)]
static NATIVE_STREAM_SEARCHES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, usize>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "FindFirstStreamW"]
    fn host_find_first_stream(path: *const u16, level: i32, output: *mut u8, flags: u32) -> usize;
    #[link_name = "FindNextStreamW"]
    fn host_find_next_stream(handle: usize, output: *mut u8) -> i32;
    #[link_name = "FindClose"]
    fn host_find_close(handle: usize) -> i32;
}

#[cfg(windows)]
fn stream_search_error() {
    rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
}

/// `FindClose` — close a search handle.
pub extern "win64" fn FindClose(handle: usize) -> i32 {
    #[cfg(windows)]
    if let Some(native) = NATIVE_STREAM_SEARCHES.lock().unwrap().remove(&handle) {
        let result = unsafe { host_find_close(native) };
        if result == 0 {
            stream_search_error();
        }
        return result;
    }
    #[cfg(target_os = "linux")]
    STREAM_SEARCHES.lock().unwrap().retain(|&search| search != handle);
    SEARCH_HANDLES.lock().unwrap().remove(&handle);
    1
}

/// `FindNextFileW` — return the next entry from an open search handle.
pub unsafe extern "win64" fn FindNextFileW(handle: usize, data: *mut u8) -> i32 {
    let search = SEARCH_HANDLES.lock().unwrap().get(&handle).cloned();
    let next = search.and_then(|search| search.lock().unwrap().next_match());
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

/// `FlushFileBuffers` — synchronize a writable disk handle's data and metadata.
pub extern "win64" fn FlushFileBuffers(handle: usize) -> i32 {
    match flush_disk_buffers(handle, false) {
        Ok(()) => 1,
        Err(code) => {
            rt::set_guest_last_error(code);
            0
        }
    }
}

pub(crate) fn flush_disk_buffers(handle: usize, data_only: bool) -> Result<(), u32> {
    let is_pipe = anonymous_pipe::flags(handle).is_some();
    #[cfg(target_os = "linux")]
    let is_pipe = is_pipe || named_pipe::contains(handle);
    if is_pipe {
        return Err(50); // ERROR_NOT_SUPPORTED
    }

    let result = match file_flush_target(handle) {
        Ok(Some(file)) if data_only => file.metadata().and_then(|metadata| {
            if metadata.is_dir() {
                Err(std::io::ErrorKind::InvalidInput.into())
            } else {
                file.sync_data()
            }
        }),
        Ok(Some(file)) => file.sync_all(),
        Ok(None) => Err(std::io::ErrorKind::NotSeekable.into()),
        Err(error) => Err(error),
    };
    result.map_err(|error| {
        use std::io::ErrorKind;
        match error.kind() {
            ErrorKind::NotSeekable => 6, // ERROR_INVALID_HANDLE
            ErrorKind::StorageFull => 112, // ERROR_DISK_FULL
            ErrorKind::PermissionDenied => 5, // ERROR_ACCESS_DENIED
            ErrorKind::InvalidInput => 87, // ERROR_INVALID_PARAMETER
            _ => 29, // ERROR_WRITE_FAULT
        }
    })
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

pub extern "win64" fn SetEndOfFile(handle: usize) -> i32 {
    match resize_disk_file(handle, None) {
        Ok(()) => 1,
        Err(code) => {
            rt::set_guest_last_error(code);
            0
        }
    }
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
    let (host, metadata) = match host_path(&path).and_then(|host| {
        let metadata = host.metadata()?;
        Ok((host, metadata))
    }) {
        Ok(pair) => pair,
        Err(error) => {
            rt::set_guest_last_error(file_error(&error));
            return 0;
        }
    };
    // WIN32_FILE_ATTRIBUTE_DATA (36 bytes): dwFileAttributes, ftCreationTime, ftLastAccessTime, ftLastWriteTime, nFileSizeHigh, nFileSizeLow
    std::ptr::write_bytes(file_info, 0, 36);
    let attrs = path_attributes(&host, &metadata);
    let out = file_info.cast::<u32>();
    out.write_unaligned(attrs);
    for (index, time) in file_timestamps(&metadata).into_iter().enumerate() {
        file_info.add(4 + index * 8).cast::<u64>().write_unaligned(time);
    }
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

pub unsafe extern "win64" fn FindFirstFileExA(
    pattern: *const u8, info_class: u32, data: *mut u8, search_op: u32, filter: *mut u8, flags: u32,
) -> usize {
    let Some(pattern) = (unsafe { ansi_path(pattern) }) else {
        rt::set_guest_last_error(87);
        return usize::MAX;
    };
    if data.is_null() {
        rt::set_guest_last_error(87);
        return usize::MAX;
    }
    let mut result = [0u32; 148];
    let handle = unsafe {
        FindFirstFileExW(pattern.as_ptr(), info_class, result.as_mut_ptr().cast(), search_op, filter, flags)
    };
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

#[cfg(target_os = "linux")]
pub(crate) struct VolumeSpace {
    pub total: u64,
    pub available: u64,
    pub free: u64,
    pub unit: u64,
    read_only: bool,
}

#[cfg(target_os = "linux")]
impl VolumeSpace {
    fn read(query: impl FnOnce(*mut libc::statvfs) -> i32) -> std::io::Result<Self> {
        let mut result = std::mem::MaybeUninit::uninit();
        if query(result.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let result = unsafe { result.assume_init() };
        Ok(Self {
            total: result.f_blocks,
            available: result.f_bavail,
            free: result.f_bfree,
            unit: if result.f_frsize == 0 { result.f_bsize } else { result.f_frsize },
            read_only: result.f_flag & libc::ST_RDONLY != 0,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn disk_volume_space(handle: usize) -> Result<VolumeSpace, u32> {
    use std::os::fd::AsRawFd;
    with_file(handle, |host| {
        let HostFile::Disk { file, .. } = host else { return Err(6) };
        VolumeSpace::read(|out| unsafe { libc::fstatvfs(file.as_raw_fd(), out) })
            .map_err(|error| file_error(&error))
    }).unwrap_or(Err(6))
}

pub unsafe extern "win64" fn GetDiskFreeSpaceExW(
    _dir: *const u16,
    free_caller: *mut u64,
    total_bytes: *mut u64,
    total_free: *mut u64,
) -> i32 {
    #[cfg(target_os = "linux")]
    let (available, total, free) = {
        use std::os::unix::ffi::OsStrExt;
        let dir = unsafe { rt::wide_to_string(_dir) }.unwrap_or_else(|| ".".to_owned());
        let space = host_path(&dir).and_then(|path| {
            let host = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            VolumeSpace::read(|out| unsafe { libc::statvfs(host.as_ptr(), out) })
        });
        let space = match space {
            Ok(space) => space,
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                return 0;
            }
        };
        (
            space.available.saturating_mul(space.unit),
            space.total.saturating_mul(space.unit),
            space.free.saturating_mul(space.unit),
        )
    };
    #[cfg(not(target_os = "linux"))]
    const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
    #[cfg(not(target_os = "linux"))]
    let (available, total, free) = (TEN_GIB, TEN_GIB * 10, TEN_GIB);
    if !free_caller.is_null() {
        free_caller.write_unaligned(available);
    }
    if !total_bytes.is_null() {
        total_bytes.write_unaligned(total);
    }
    if !total_free.is_null() {
        total_free.write_unaligned(free);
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

pub unsafe extern "win64" fn GetDiskFreeSpaceExA(
    directory: *const u8, available: *mut u64, total: *mut u64, free: *mut u64,
) -> i32 {
    let wide = unsafe { ansi_path(directory) };
    unsafe { GetDiskFreeSpaceExW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
        available, total, free) }
}

pub unsafe extern "win64" fn GetDiskFreeSpaceA(
    directory: *const u8, sectors: *mut u32, sector_size: *mut u32,
    free_clusters: *mut u32, total_clusters: *mut u32,
) -> i32 {
    let wide = unsafe { ansi_path(directory) };
    unsafe { GetDiskFreeSpaceW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
        sectors, sector_size, free_clusters, total_clusters) }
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

/// Backing shared by the views of a file mapping.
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

pub unsafe extern "win64" fn CreateFileMappingA(
    file: usize, attributes: *const u8, protect: u32, size_high: u32, size_low: u32, name: *const u8,
) -> usize {
    let name = unsafe { ansi_path(name) };
    unsafe {
        CreateFileMappingW(file, attributes, protect, size_high, size_low,
            name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()))
    }
}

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
    #[cfg(target_os = "linux")]
    {
        let mapping = with_file(file_handle, |host| {
            let HostFile::Disk { file, granted_access, .. } = host else { return Err(6) };
            let writable = matches!(_protect & 0xff, 4 | 0x40);
            if *granted_access & 1 == 0 || (writable && *granted_access & 2 == 0) {
                return Err(5);
            }
            let metadata = file.metadata().map_err(|error| file_error(&error))?;
            if !metadata.is_file() {
                return Err(6);
            }
            let size = if requested == 0 {
                usize::try_from(metadata.len()).map_err(|_| 87u32)?
            } else {
                requested
            };
            if size == 0 {
                return Err(1006); // ERROR_FILE_INVALID
            }
            if size as u64 > metadata.len() {
                if !writable {
                    return Err(5);
                }
                file.set_len(size as u64).map_err(|error| file_error(&error))?;
            }
            let backing = file.try_clone().map_err(|error| file_error(&error))?;
            Ok(FileMapping { base: 0, size, access, backing: Some(backing.into()) })
        }).unwrap_or(Err(6));
        return match mapping {
            Ok(mapping) => {
                let handle = NEXT_MAP_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                FILE_MAPPINGS.lock().unwrap().insert(handle, mapping);
                handle
            }
            Err(error) => {
                rt::set_guest_last_error(error);
                0
            }
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut contents = Vec::new();
        let _ = with_file(file_handle, |host| {
            if let HostFile::Disk { file, .. } = host {
                use std::io::Seek;
                let _ = file.seek(std::io::SeekFrom::Start(0));
                let _ = file.read_to_end(&mut contents);
            }
        });
        let alloc_len = contents.len().max(requested).max(4096);
        let ptr = rt::arena().alloc_tracked(alloc_len, 16);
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
            });
        map_handle
    }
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

#[cfg(target_os = "linux")]
pub extern "win64" fn FlushViewOfFile(address: usize, bytes: usize) -> i32 {
    if let Some(status) = named_mapping::flush(address, bytes) {
        return status;
    }
    let views = FILE_VIEWS.lock().unwrap();
    let Some((&base, &(size, _, _))) = views.iter().find(|&(&base, &(size, _, _))| {
        address.checked_sub(base).is_some_and(|offset| offset < size)
    }) else {
        rt::set_guest_last_error(487);
        return 0;
    };
    anonymous_mapping::flush(base, size, address, bytes)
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

pub unsafe extern "win64" fn PathFileExistsA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(0, |wide| PathFileExistsW(wide.as_ptr())) }
}

pub unsafe extern "win64" fn PathIsDirectoryW(path: *const u16) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return 0 };
    if host_path(&path).is_ok_and(|path| path.is_dir()) { 0x10 } else { 0 }
}

pub unsafe extern "win64" fn PathIsDirectoryA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(0, |wide| PathIsDirectoryW(wide.as_ptr())) }
}

fn shell_system_folder_attributes(attributes: u32) -> i32 {
    i32::from(attributes != u32::MAX && attributes & 0x10 != 0 && attributes & 5 != 0)
}

pub unsafe extern "win64" fn PathIsSystemFolderA(path: *const u8, attributes: u32) -> i32 {
    let attributes = if !path.is_null() && unsafe { path.read() } != 0 {
        unsafe { GetFileAttributesA(path) }
    } else {
        attributes
    };
    shell_system_folder_attributes(attributes)
}

pub unsafe extern "win64" fn PathIsSystemFolderW(path: *const u16, attributes: u32) -> i32 {
    let attributes = if !path.is_null() && unsafe { path.read_unaligned() } != 0 {
        unsafe { GetFileAttributesW(path) }
    } else {
        attributes
    };
    shell_system_folder_attributes(attributes)
}

#[test]
fn shell_system_folder_query_requires_directory_and_system_or_readonly() {
    unsafe {
        assert_eq!(PathIsSystemFolderA(std::ptr::null(), 0x11), 1);
        assert_eq!(PathIsSystemFolderW([0].as_ptr(), 0x14), 1);
        assert_eq!(PathIsSystemFolderW(std::ptr::null(), 0x12), 0);
        assert_eq!(PathIsSystemFolderW(std::ptr::null(), 0x04), 0);
        assert_eq!(PathIsSystemFolderW(std::ptr::null(), u32::MAX), 0);
    }
}

pub unsafe extern "win64" fn PathMakeSystemFolderW(path: *const u16) -> i32 {
    let Some(name) = (unsafe { rt::wide_to_string(path) }).filter(|name| !name.is_empty()) else {
        return 0;
    };
    let mut directory = [0; 260];
    let system_directories: [unsafe extern "win64" fn(*mut u16, u32) -> u32; 2] = [GetSystemDirectoryW, GetWindowsDirectoryW];
    for get_directory in system_directories {
        let units = unsafe { get_directory(directory.as_mut_ptr(), directory.len() as u32) } as usize;
        if units < directory.len() && name.encode_utf16().eq(directory[..units].iter().copied()) {
            return 1;
        }
    }
    let attributes = unsafe { GetFileAttributesW(path) };
    if attributes == u32::MAX || attributes & 0x10 == 0 {
        return 0;
    }
    let key: Vec<_> = r"Software\Microsoft\Windows\CurrentVersion\Explorer".encode_utf16().chain([0]).collect();
    let value: Vec<_> = "UseSystemForSystemFolders".encode_utf16().chain([0]).collect();
    let use_system = unsafe {
        crate::advapi32::SHGetValueW(
            0x8000_0002, key.as_ptr(), value.as_ptr(), std::ptr::null_mut(),
            std::ptr::null_mut(), std::ptr::null_mut(),
        )
    } == 0;
    let flag = if use_system { 4 } else { 1 };
    unsafe { SetFileAttributesW(path, (attributes & !7) | flag) }
}

pub unsafe extern "win64" fn PathMakeSystemFolderA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(0, |wide| PathMakeSystemFolderW(wide.as_ptr())) }
}

pub unsafe extern "win64" fn PathUnmakeSystemFolderW(path: *const u16) -> i32 {
    if path.is_null() || unsafe { path.read_unaligned() } == 0 {
        return 0;
    }
    let attributes = unsafe { GetFileAttributesW(path) };
    if attributes == u32::MAX || attributes & 0x10 == 0 {
        return 0;
    }
    unsafe { SetFileAttributesW(path, attributes & !6) }
}

pub unsafe extern "win64" fn PathUnmakeSystemFolderA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(0, |wide| PathUnmakeSystemFolderW(wide.as_ptr())) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shell_system_folder_mutation_uses_guest_attributes() {
    let path = std::env::temp_dir().join(format!("mead-system-folder-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
    unsafe {
        assert_eq!(PathMakeSystemFolderW(wide.as_ptr()), 1);
        assert_eq!(PathIsSystemFolderW(wide.as_ptr(), 0), 1);
        assert_eq!(SetFileAttributesW(wide.as_ptr(), 0x17), 1);
        assert_eq!(PathUnmakeSystemFolderW(wide.as_ptr()), 1);
        assert_eq!(GetFileAttributesW(wide.as_ptr()) & 7, 1);
    }
    std::fs::remove_dir(path).unwrap();
}

pub unsafe extern "win64" fn PathIsDirectoryEmptyW(path: *const u16) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return 0 };
    let suffix = if path.ends_with('\\') { 4 } else { 5 };
    if path.is_empty() || path.encode_utf16().count() + suffix > 260 {
        return 0;
    }
    i32::from(host_path(&path).and_then(std::fs::read_dir).is_ok_and(|mut entries| entries.next().is_none()))
}

pub unsafe extern "win64" fn PathIsDirectoryEmptyA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(0, |wide| PathIsDirectoryEmptyW(wide.as_ptr())) }
}

pub unsafe extern "win64" fn PathFileExistsAndAttributesW(path: *const u16, output: *mut u32) -> i32 {
    let attributes = if path.is_null() { u32::MAX } else { unsafe { GetFileAttributesW(path) } };
    if !output.is_null() {
        unsafe { output.write_unaligned(attributes) };
    }
    i32::from(attributes != u32::MAX)
}

pub unsafe extern "win64" fn PathFileExistsAndAttributesA(path: *const u8, output: *mut u32) -> i32 {
    let attributes = if path.is_null() { u32::MAX } else { unsafe { GetFileAttributesA(path) } };
    if !output.is_null() {
        unsafe { output.write_unaligned(attributes) };
    }
    i32::from(attributes != u32::MAX)
}

#[test]
fn shell_path_filesystem_queries_distinguish_empty_directories_and_files() {
    let directory = std::env::temp_dir().join(format!("mead-empty-dir-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let path: Vec<_> = directory.to_string_lossy().encode_utf16().chain([0]).collect();
    let file = directory.join(".hidden");
    let mut attributes = 0;
    unsafe {
        assert_eq!(PathIsDirectoryEmptyW(path.as_ptr()), 1);
        assert_eq!(PathFileExistsAndAttributesW(path.as_ptr(), &mut attributes), 1);
        assert_ne!(attributes & 0x10, 0);
        std::fs::write(&file, []).unwrap();
        assert_eq!(PathIsDirectoryEmptyW(path.as_ptr()), 0);
        let ansi = std::ffi::CString::new(file.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(PathIsDirectoryEmptyA(ansi.as_ptr().cast()), 0);
        assert_eq!(PathFileExistsAndAttributesA(ansi.as_ptr().cast(), &mut attributes), 1);
        assert_eq!(attributes & 0x10, 0);
        std::fs::remove_file(file).unwrap();
        assert_eq!(PathFileExistsAndAttributesA(ansi.as_ptr().cast(), &mut attributes), 0);
        assert_eq!(attributes, u32::MAX);
    }
    std::fs::remove_dir(directory).unwrap();
}

pub unsafe extern "win64" fn PathMakePrettyA(path: *mut u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let page = crate::kernel32::GetACP();
    if shell_ansi_chunks(bytes, page).any(|(start, end)| {
        end - start != 1 || bytes[start].is_ascii_lowercase()
    }) {
        return 0;
    }
    for index in 1..bytes.len() {
        let pointer = unsafe { path.add(index) };
        unsafe { pointer.write(pointer.read().to_ascii_lowercase()) };
    }
    1
}

pub unsafe extern "win64" fn PathMakePrettyW(path: *mut u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let units = (0..).map(|index| unsafe { path.add(index).read_unaligned() })
        .take_while(|&unit| unit != 0);
    let mut length = 0;
    for unit in units {
        if char::from_u32(u32::from(unit)).is_some_and(char::is_lowercase) {
            return 0;
        }
        length += 1;
    }
    for index in 1..length {
        let pointer = unsafe { path.add(index) };
        let unit = unsafe { pointer.read_unaligned() };
        if let Some(lower) = char::from_u32(u32::from(unit)).and_then(|c| c.to_lowercase().next())
            .and_then(|c| u16::try_from(u32::from(c)).ok())
        {
            unsafe { pointer.write_unaligned(lower) };
        }
    }
    1
}

#[test]
fn shell_path_make_pretty_only_changes_uppercase_paths() {
    let mut ansi = *b"C:\\FILE.TXT\0";
    let mut wide = [65, 0x00c9, 0];
    unsafe {
        assert_eq!(PathMakePrettyA(ansi.as_mut_ptr()), 1);
        assert_eq!(&ansi, b"C:\\file.txt\0");
        assert_eq!(PathMakePrettyA(ansi.as_mut_ptr()), 0);
        assert_eq!(&ansi, b"C:\\file.txt\0");
        assert_eq!(PathMakePrettyW(wide.as_mut_ptr()), 1);
        assert_eq!(wide, [65, 0x00e9, 0]);
        assert_eq!(PathMakePrettyW(std::ptr::null_mut()), 0);
    }
}

fn shell_requires_long_filename(units: impl IntoIterator<Item = u16>) -> bool {
    let mut limit = 8;
    let mut length = 0;
    for unit in units {
        match unit {
            32 => return true,
            46 if limit == 3 => return true,
            46 => {
                limit = 3;
                length = 0;
            }
            _ => {
                length += 1;
                if length > limit {
                    return true;
                }
            }
        }
    }
    false
}

pub unsafe extern "win64" fn PathIsLFNFileSpecA(path: *const u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let units = shell_ansi_chunks(bytes, crate::kernel32::GetACP())
        .map(|(start, _)| u16::from(bytes[start]));
    i32::from(shell_requires_long_filename(units))
}

pub unsafe extern "win64" fn PathIsLFNFileSpecW(path: *const u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let units = (0..).map(|i| unsafe { path.add(i).read_unaligned() }).take_while(|&unit| unit != 0);
    i32::from(shell_requires_long_filename(units))
}

#[test]
fn shell_long_filename_checks_dos_component_limits() {
    unsafe {
        assert_eq!(PathIsLFNFileSpecA(c"ABCDEFGH.TXT".as_ptr().cast()), 0);
        assert_eq!(PathIsLFNFileSpecA(c"ABCDEFGHI.TXT".as_ptr().cast()), 1);
        assert_eq!(PathIsLFNFileSpecA(c"A.JPEG".as_ptr().cast()), 1);
        assert_eq!(PathIsLFNFileSpecA(c"éééééééé.txt".as_ptr().cast()), 0);
        assert_eq!(PathIsLFNFileSpecW([65, 46, 66, 46, 67, 0].as_ptr()), 1);
        assert_eq!(PathIsLFNFileSpecW([65, 32, 66, 0].as_ptr()), 1);
    }
}

pub unsafe extern "win64" fn PathIsFileSpecA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(0, |wide| PathIsFileSpecW(wide.as_ptr())) }
}

pub unsafe extern "win64" fn PathIsFileSpecW(path: *const u16) -> i32 {
    let Some(p) = (unsafe { rt::wide_to_string(path) }) else { return 0 };
    (!p.contains('\\') && !p.contains('/') && !p.contains(':')) as i32
}

pub unsafe extern "win64" fn PathRemoveFileSpecW(path: *mut u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let length = unsafe { crate::kernel32::lstrlenW(path) } as usize;
    let units: Vec<_> = (0..length).map(|index| unsafe { path.add(index).read_unaligned() }).collect();
    let Some(end) = path_file_spec_offset(&units, true) else { return 0 };
    unsafe { path.add(end).write_unaligned(0) };
    1
}

pub unsafe extern "win64" fn PathRemoveFileSpecA(path: *mut u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    // Preserve byte offsets and keep DBCS trail bytes out of separator matching.
    let mut units = Vec::with_capacity(bytes.len());
    let mut remaining = bytes.iter().copied();
    while let Some(byte) = remaining.next() {
        units.push(u16::from(byte));
        if crate::kernel32::IsDBCSLeadByte(byte) != 0 && remaining.next().is_some() {
            units.push(0xffff);
        }
    }
    let Some(end) = path_file_spec_offset(&units, false) else { return 0 };
    unsafe { path.add(end).write(0) };
    1
}

fn path_file_spec_offset(units: &[u16], extended_drive: bool) -> Option<usize> {
    let slash = u16::from(b'\\');
    let drive_prefix = |units: &[u16]| {
        units.get(1) == Some(&u16::from(b':'))
            && u8::try_from(units[0]).is_ok_and(|letter| letter.is_ascii_alphabetic())
    };
    let mut root = if extended_drive && units.starts_with(&[slash, slash, b'?' as u16, slash])
        && drive_prefix(&units[4..])
    {
        6
    } else if drive_prefix(units) {
        2
    } else if units.starts_with(&[slash, slash]) {
        2
    } else {
        0
    };
    if units.get(root) == Some(&slash) {
        root += 1;
    }
    if root == units.len() {
        return None;
    }
    let mut end = units[root..].iter().rposition(|&ch| ch == slash)
        .map_or(root, |index| root + index);
    if end > root && units[end - 1] == slash {
        end -= 1;
    }
    Some(end)
}

#[test]
fn shell_remove_file_spec_preserves_drive_roots() {
    for (path, expected, changed) in [
        (r"C:\folder\file.txt", r"C:\folder", 1),
        (r"C:\file.txt", r"C:\", 1),
        (r"C:\", r"C:\", 0),
        ("file.txt", "", 1),
        ("", "", 0),
    ] {
        let mut ansi = path.as_bytes().iter().copied().chain([0]).collect::<Vec<_>>();
        let mut wide = path.encode_utf16().chain([0]).collect::<Vec<_>>();
        unsafe {
            assert_eq!(PathRemoveFileSpecA(ansi.as_mut_ptr()), changed);
            assert_eq!(PathRemoveFileSpecW(wide.as_mut_ptr()), changed);
            assert_eq!(std::ffi::CStr::from_ptr(ansi.as_ptr().cast()).to_bytes(), expected.as_bytes());
            assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(expected));
        }
    }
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

fn path_matches_spec(path: &[u16], mask: &[u16], flags: u32) -> bool {
    const DOT_STAR: &[u16] = &[b'*' as u16, b'.' as u16, b'*' as u16];
    if mask == DOT_STAR {
        return true;
    }
    if mask.is_empty() {
        return false;
    }
    let multiple = flags & 1 != 0;
    let mask = if multiple { mask.strip_suffix(&[b';' as u16]).unwrap_or(mask) } else { mask };
    mask.split(|&unit| multiple && unit == b';' as u16)
        .any(|pattern| {
            let start = if flags & 0x10000 == 0 {
                pattern.iter().position(|&unit| unit != b' ' as u16).unwrap_or(pattern.len())
            } else {
                0
            };
            matches_path_mask(path, &pattern[start..])
        })
}

pub unsafe extern "win64" fn PathMatchSpecExW(path: *const u16, mask: *const u16, flags: u32) -> i32 {
    if path.is_null() || mask.is_null() || flags & !0x10001 != 0 {
        return 0x8007_0057u32 as i32;
    }
    let read = |text: *const u16| {
        let length = unsafe { crate::kernel32::lstrlenW(text) } as usize;
        (0..length).map(|index| unsafe { text.add(index).read_unaligned() }).collect::<Vec<_>>()
    };
    i32::from(!path_matches_spec(&read(path), &read(mask), flags))
}

pub unsafe extern "win64" fn PathMatchSpecExA(path: *const u8, mask: *const u8, flags: u32) -> i32 {
    let (Some(path), Some(mask)) = (unsafe { ansi_path(path) }, unsafe { ansi_path(mask) }) else {
        return 0x8007_0057u32 as i32;
    };
    unsafe { PathMatchSpecExW(path.as_ptr(), mask.as_ptr(), flags) }
}

pub unsafe extern "win64" fn PathMatchSpecW(path: *const u16, mask: *const u16) -> i32 {
    i32::from(unsafe { PathMatchSpecExW(path, mask, 1) } == 0)
}

pub unsafe extern "win64" fn PathMatchSpecA(path: *const u8, mask: *const u8) -> i32 {
    i32::from(unsafe { PathMatchSpecExA(path, mask, 1) } == 0)
}

#[test]
fn shell_path_match_ex_respects_multiple_patterns_and_spaces() {
    let file = c"sample.TXT".as_ptr().cast();
    let patterns = c"*.png; *.txt".as_ptr().cast();
    unsafe {
        assert_eq!(PathMatchSpecExA(file, patterns, 0), 1);
        assert_eq!(PathMatchSpecExA(file, patterns, 1), 0);
        assert_eq!(PathMatchSpecExA(file, patterns, 0x10001), 1);
        assert_eq!(PathMatchSpecExA(file, patterns, 2), 0x8007_0057u32 as i32);
        assert_eq!(PathMatchSpecA(file, patterns), 1);
        let file = [65, 59, 66, 0];
        assert_eq!(PathMatchSpecExW(file.as_ptr(), file.as_ptr(), 0), 0);
    }
}


/// Offset immediately past a DOS drive root or classic UNC server/share prefix.
fn path_skip_root_offset(read: impl Fn(usize) -> u16) -> Option<usize> {
    const BACKSLASH: u16 = b'\\' as u16;
    let first = read(0);
    if first == 0 {
        return None;
    }
    let second = read(1);
    if first == BACKSLASH && second == BACKSLASH {
        let mut index = 2;
        for _ in 0..2 {
            loop {
                let unit = read(index);
                if unit == 0 {
                    return None;
                }
                index += 1;
                if unit == BACKSLASH {
                    break;
                }
            }
        }
        return Some(index);
    }
    (second == u16::from(b':') && read(2) == BACKSLASH).then_some(3)
}

pub unsafe extern "win64" fn PathSkipRootA(path: *const u8) -> *const u8 {
    if path.is_null() {
        return path;
    }
    path_skip_root_offset(|index| u16::from(unsafe { path.add(index).read() }))
        .map_or(std::ptr::null(), |offset| unsafe { path.add(offset) })
}

pub unsafe extern "win64" fn PathSkipRootW(path: *const u16) -> *const u16 {
    if path.is_null() {
        return path;
    }
    path_skip_root_offset(|index| unsafe { path.add(index).read_unaligned() })
        .map_or(std::ptr::null(), |offset| unsafe { path.add(offset) })
}

#[test]
fn path_skip_root_returns_pointer_into_original_buffer() {
    for (path, expected) in [
        (r"C:\", Some(3usize)),
        (r"c:\data", Some(3)),
        (r"\\server\share\file", Some(15)),
        (r"\\server\share", None),
        (r"C:relative", None),
        (r"\rooted", None),
        ("", None),
    ] {
        let ansi: Vec<_> = path.bytes().chain([0]).collect();
        let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
        unsafe {
            assert_eq!(PathSkipRootA(ansi.as_ptr()), expected.map_or(std::ptr::null(), |offset| ansi.as_ptr().add(offset)));
            assert_eq!(PathSkipRootW(wide.as_ptr()), expected.map_or(std::ptr::null(), |offset| wide.as_ptr().add(offset)));
        }
    }
}

const PATHCCH_MAX_CCH: usize = 0x8000;
const PATHCCH_INVALID: i32 = 0x8007_0057u32 as i32;

fn pathcch_has_prefix(path: &[u16], ascii: &[u8]) -> bool {
    path.get(..ascii.len()).is_some_and(|units| {
        units.iter().zip(ascii).all(|(&unit, expected)| {
            u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(expected))
        })
    })
}

fn pathcch_drive_spec(path: &[u16], at: usize) -> bool {
    path.get(at).and_then(|&unit| u8::try_from(unit).ok()).is_some_and(|unit| unit.is_ascii_alphabetic())
        && path.get(at + 1) == Some(&u16::from(b':'))
}

fn pathcch_root(path: &[u16]) -> Option<(usize, bool)> {
    const SLASH: u16 = b'\\' as u16;
    let drive = |at| pathcch_drive_spec(path, at);
    let prefix = |ascii| pathcch_has_prefix(path, ascii);
    let next_segment = |at: usize| {
        path[at..].iter().position(|&unit| unit == SLASH)
            .map_or(path.len(), |offset| at + offset + 1)
    };
    if prefix(b"\\\\?") {
        if prefix(b"\\\\?\\UNC\\") {
            return Some((next_segment(next_segment(8)), path.len() > 8));
        }
        if prefix(b"\\\\?\\") && drive(4) {
            return Some((6 + usize::from(path.get(6) == Some(&SLASH)), false));
        }
        if prefix(b"\\\\?\\Volume{") && path.get(47) == Some(&u16::from(b'}')) {
            let valid = path[11..47].iter().enumerate().all(|(index, &unit)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    unit == u16::from(b'-')
                } else {
                    u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_hexdigit())
                }
            });
            if valid {
                return Some((48 + usize::from(path.get(48) == Some(&SLASH)), false));
            }
        }
        return None;
    }
    if path.starts_with(&[SLASH, SLASH]) {
        let server_end = next_segment(2);
        let root = if path.get(server_end) == Some(&SLASH) { server_end }
            else { next_segment(server_end) };
        return Some((root, path.len() > 2));
    }
    if path.first() == Some(&SLASH) {
        return Some((1, false));
    }
    drive(0).then(|| (2 + usize::from(path.get(2) == Some(&SLASH)), false))
}

unsafe fn bounded_path(path: *const u16, capacity: usize) -> Option<Vec<u16>> {
    if path.is_null() || capacity == 0 || capacity > PATHCCH_MAX_CCH {
        return None;
    }
    let mut units = Vec::new();
    for index in 0..capacity {
        let unit = unsafe { path.add(index).read_unaligned() };
        if unit == 0 {
            return Some(units);
        }
        units.push(unit);
    }
    None
}

pub unsafe fn pathcch_skip_root(path: *const u16) -> Option<*const u16> {
    let units = unsafe { bounded_path(path, PATHCCH_MAX_CCH) }?;
    let (offset, _) = pathcch_root(&units)?;
    Some(unsafe { path.add(offset) })
}

pub unsafe extern "win64" fn PathIsUNCA(path: *const u8) -> i32 {
    i32::from(!path.is_null() && unsafe { path.read() == 0x5c && path.add(1).read() == 0x5c })
}

pub unsafe extern "win64" fn PathIsUNCW(path: *const u16) -> i32 {
    i32::from(!path.is_null() && unsafe {
        path.read_unaligned() == 0x5c && path.add(1).read_unaligned() == 0x5c
    })
}

fn unc_server_or_share(read: impl Fn(usize) -> u16, share: bool) -> bool {
    const SLASH: u16 = 0x5c;
    if read(0) != SLASH || read(1) != SLASH {
        return false;
    }
    if matches!(read(2), 0 | SLASH | 0x3f) {
        return false;
    }
    if read(2) == 0x2e && matches!(read(3), 0 | SLASH) {
        return false;
    }
    let mut index = 2;
    while !matches!(read(index), 0 | SLASH) {
        index += 1;
    }
    if !share {
        return read(index) == 0;
    }
    if read(index) == 0 || matches!(read(index + 1), 0 | SLASH) {
        return false;
    }
    index += 1;
    while !matches!(read(index), 0 | SLASH) {
        index += 1;
    }
    read(index) == 0
}

pub unsafe extern "win64" fn PathIsUNCServerA(path: *const u8) -> i32 {
    i32::from(!path.is_null() && unc_server_or_share(
        |index| u16::from(unsafe { path.add(index).read() }), false,
    ))
}

pub unsafe extern "win64" fn PathIsUNCServerW(path: *const u16) -> i32 {
    i32::from(!path.is_null() && unc_server_or_share(
        |index| unsafe { path.add(index).read_unaligned() }, false,
    ))
}

pub unsafe extern "win64" fn PathIsUNCServerShareA(path: *const u8) -> i32 {
    i32::from(!path.is_null() && unc_server_or_share(
        |index| u16::from(unsafe { path.add(index).read() }), true,
    ))
}

pub unsafe extern "win64" fn PathIsUNCServerShareW(path: *const u16) -> i32 {
    i32::from(!path.is_null() && unc_server_or_share(
        |index| unsafe { path.add(index).read_unaligned() }, true,
    ))
}

pub unsafe fn unc_server_pointer(path: *const u16) -> Option<*const u16> {
    const EXTENDED_UNC: [u8; 6] = [b'?', 0x5c, b'U', b'N', b'C', 0x5c];
    if unsafe { PathIsUNCW(path) } == 0 {
        return None;
    }
    if unsafe { path.add(2).read_unaligned() } != u16::from(b'?') {
        return Some(unsafe { path.add(2) });
    }
    EXTENDED_UNC.iter().enumerate().all(|(index, expected)| {
        let unit = unsafe { path.add(index + 2).read_unaligned() };
        u8::try_from(unit).is_ok_and(|byte| byte.eq_ignore_ascii_case(expected))
    }).then(|| unsafe { path.add(8) })
}

pub unsafe extern "win64" fn PathIsUNCEx(path: *const u16, server: *mut *const u16) -> i32 {
    let result = unsafe { unc_server_pointer(path) };
    if !server.is_null() {
        unsafe { server.write_unaligned(result.unwrap_or(std::ptr::null())) };
    }
    i32::from(result.is_some())
}

#[test]
fn unc_path_predicates_distinguish_extended_drive_and_server_prefixes() {
    for (path, server, share) in [
        (r"\\server", 1, 0),
        (r"\\server\share", 0, 1),
        (r"\\server\share\", 0, 0),
        (r"\\server\share\file", 0, 0),
        (r"\\server\", 0, 0),
        (r"\\", 0, 0),
        (r"\\.\pipe", 0, 0),
    ] {
        let ansi: Vec<_> = path.bytes().chain([0]).collect();
        let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
        unsafe {
            assert_eq!(PathIsUNCServerA(ansi.as_ptr()), server);
            assert_eq!(PathIsUNCServerW(wide.as_ptr()), server);
            assert_eq!(PathIsUNCServerShareA(ansi.as_ptr()), share);
            assert_eq!(PathIsUNCServerShareW(wide.as_ptr()), share);
        }
    }
    let classic = [0x5c, 0x5c, u16::from(b's'), 0];
    let extended = [0x5c, 0x5c, 63, 0x5c, 117, 110, 99, 0x5c, 115, 0];
    let drive = [0x5c, 0x5c, 63, 0x5c, 67, 58, 0x5c, 0];
    let mut server = std::ptr::null();
    unsafe {
        assert_eq!(PathIsUNCA([0x5c, 0x5c, b's', 0].as_ptr()), 1);
        assert_eq!(PathIsUNCW(drive.as_ptr()), 1);
        assert_eq!(PathIsUNCEx(classic.as_ptr(), &mut server), 1);
        assert_eq!(server, classic.as_ptr().add(2));
        assert_eq!(PathIsUNCEx(extended.as_ptr(), &mut server), 1);
        assert_eq!(server, extended.as_ptr().add(8));
        assert_eq!(PathIsUNCEx(drive.as_ptr(), &mut server), 0);
        assert!(server.is_null());
        assert_eq!(PathIsUNCEx(std::ptr::null(), &mut server), 0);
    }
}

pub unsafe extern "win64" fn PathCchIsRoot(path: *const u16) -> i32 {
    const SLASH: u16 = 0x5c;
    let Some(units) = (unsafe { bounded_path(path, PATHCCH_MAX_CCH) }) else { return 0 };
    let Some((offset, _)) = pathcch_root(&units) else { return 0 };
    let unc_start = if pathcch_has_prefix(&units, b"\\\\?\\UNC\\") {
        Some(8)
    } else if units.starts_with(&[SLASH, SLASH]) && units.get(2) != Some(&u16::from(b'?')) {
        Some(2)
    } else {
        None
    };
    if let Some(start) = unc_start {
        let tail = &units[start..];
        return i32::from(tail.is_empty()
            || (tail.last() != Some(&SLASH) && tail.iter().filter(|&&unit| unit == SLASH).count() <= 1));
    }
    i32::from(offset == units.len() && units.last() == Some(&SLASH))
}

pub unsafe extern "win64" fn PathIsRootW(path: *const u16) -> i32 {
    unsafe { PathCchIsRoot(path) }
}

pub unsafe extern "win64" fn PathIsRootA(path: *const u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let mut wide = [0u16; 260];
    let length = unsafe { crate::kernel32::MultiByteToWideChar(0, 0, path, -1, wide.as_mut_ptr(), wide.len() as i32) };
    if length == 0 {
        return 0;
    }
    unsafe { PathCchIsRoot(wide.as_ptr()) }
}

pub unsafe extern "win64" fn PathCchSkipRoot(path: *const u16, output: *mut *const u16) -> i32 {
    if output.is_null() {
        return PATHCCH_INVALID;
    }
    let root = unsafe { pathcch_skip_root(path) };
    unsafe { output.write_unaligned(root.unwrap_or(std::ptr::null())) };
    if root.is_some() { 0 } else { PATHCCH_INVALID }
}

unsafe fn add_or_remove_path_backslash(path: *mut u16, capacity: usize, add: bool) -> Result<(i32, usize), i32> {
    const SLASH: u16 = 0x5c;
    const INSUFFICIENT_BUFFER: i32 = 0x8007_007au32 as i32;
    if path.is_null() {
        return Err(PATHCCH_INVALID);
    }
    let Some(units) = (unsafe { bounded_path(path, capacity) }) else {
        return Err(if add && capacity <= PATHCCH_MAX_CCH { INSUFFICIENT_BUFFER } else { PATHCCH_INVALID });
    };
    let length = units.len();
    if add {
        if length == 0 || units.last() == Some(&SLASH) {
            return Ok((1, length));
        }
        if length + 1 >= capacity {
            return Err(INSUFFICIENT_BUFFER);
        }
        unsafe {
            path.add(length).write_unaligned(SLASH);
            path.add(length + 1).write_unaligned(0);
        }
        return Ok((0, length + 1));
    }
    if units.last() != Some(&SLASH) {
        return Ok((1, length));
    }
    let end = length - 1;
    if pathcch_root(&units).is_some_and(|(offset, unc)| offset == length && !unc) {
        return Ok((1, end));
    }
    unsafe { path.add(end).write_unaligned(0) };
    Ok((0, end))
}

unsafe fn path_backslash_ex(
    path: *mut u16, capacity: usize, end: *mut *mut u16, remaining: *mut usize, add: bool,
) -> i32 {
    let result = if !add && (end.is_null() || remaining.is_null()) {
        Err(PATHCCH_INVALID)
    } else {
        unsafe { add_or_remove_path_backslash(path, capacity, add) }
    };
    if !end.is_null() {
        let value = result.map_or(std::ptr::null_mut(), |(_, offset)| unsafe { path.add(offset) });
        unsafe { end.write_unaligned(value) };
    }
    if !remaining.is_null() {
        unsafe { remaining.write_unaligned(result.map_or(0, |(_, offset)| capacity - offset)) };
    }
    result.map_or_else(|error| error, |(status, _)| status)
}

const LEGACY_MAX_PATH: usize = 260;

pub unsafe extern "win64" fn PathAddBackslashW(path: *mut u16) -> *mut u16 {
    unsafe { add_or_remove_path_backslash(path, LEGACY_MAX_PATH, true) }
        .map_or(std::ptr::null_mut(), |(_, offset)| unsafe { path.add(offset) })
}

pub unsafe extern "win64" fn PathAddBackslashA(path: *mut u8) -> *mut u8 {
    if path.is_null() {
        return path;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let length = bytes.len();
    let add = bytes.last().is_some_and(|&byte| byte != 0x5c);
    let end = length + usize::from(add);
    if end >= LEGACY_MAX_PATH {
        return std::ptr::null_mut();
    }
    if add {
        unsafe {
            path.add(length).write(0x5c);
            path.add(end).write(0);
        }
    }
    unsafe { path.add(end) }
}

pub unsafe extern "win64" fn PathRemoveBackslashW(path: *mut u16) -> *mut u16 {
    let Some(units) = (unsafe { bounded_path(path, LEGACY_MAX_PATH) }) else {
        return std::ptr::null_mut();
    };
    let last = unsafe { path.add(units.len().saturating_sub(1)) };
    if units.last() == Some(&0x5c) && unsafe { PathIsRootW(path) } == 0 {
        unsafe { last.write_unaligned(0) };
    }
    last
}

pub unsafe extern "win64" fn PathRemoveBackslashA(path: *mut u8) -> *mut u8 {
    if path.is_null() {
        return path;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let offset = std::str::from_utf8(bytes).ok()
        .and_then(|text| text.char_indices().next_back().map(|(index, _)| index))
        .unwrap_or_else(|| bytes.len().saturating_sub(1));
    let last = unsafe { path.add(offset) };
    if bytes.last() == Some(&0x5c) && unsafe { PathIsRootA(path) } == 0 {
        unsafe { last.write(0) };
    }
    last
}

#[test]
fn legacy_backslash_helpers_return_the_expected_buffer_position() {
    let mut narrow = [0u8; 260];
    let mut wide = [0u16; 260];
    narrow[..4].copy_from_slice(&[67, 58, 92, 65]);
    wide[..4].copy_from_slice(&[67, 58, 92, 65]);
    unsafe {
        assert_eq!(PathAddBackslashA(narrow.as_mut_ptr()), narrow.as_mut_ptr().add(5));
        assert_eq!(PathAddBackslashW(wide.as_mut_ptr()), wide.as_mut_ptr().add(5));
        assert_eq!(PathRemoveBackslashA(narrow.as_mut_ptr()), narrow.as_mut_ptr().add(4));
        assert_eq!(PathRemoveBackslashW(wide.as_mut_ptr()), wide.as_mut_ptr().add(4));
        assert_eq!((narrow[4], wide[4]), (0, 0));
        assert_eq!(PathRemoveBackslashW(wide.as_mut_ptr()), wide.as_mut_ptr().add(3));
        narrow[3] = 0;
        wide[3] = 0;
        assert_eq!(PathRemoveBackslashA(narrow.as_mut_ptr()), narrow.as_mut_ptr().add(2));
        assert_eq!(PathRemoveBackslashW(wide.as_mut_ptr()), wide.as_mut_ptr().add(2));
        assert_eq!((narrow[2], wide[2]), (92, 92));
    }
}

pub unsafe extern "win64" fn PathCchAddBackslash(path: *mut u16, capacity: usize) -> i32 {
    unsafe { add_or_remove_path_backslash(path, capacity, true) }.map_or_else(|err| err, |(status, _)| status)
}

pub unsafe extern "win64" fn PathCchRemoveBackslash(path: *mut u16, capacity: usize) -> i32 {
    unsafe { add_or_remove_path_backslash(path, capacity, false) }.map_or_else(|err| err, |(status, _)| status)
}

pub unsafe extern "win64" fn PathCchAddBackslashEx(
    path: *mut u16, capacity: usize, end: *mut *mut u16, remaining: *mut usize,
) -> i32 {
    unsafe { path_backslash_ex(path, capacity, end, remaining, true) }
}

pub unsafe extern "win64" fn PathCchRemoveBackslashEx(
    path: *mut u16, capacity: usize, end: *mut *mut u16, remaining: *mut usize,
) -> i32 {
    unsafe { path_backslash_ex(path, capacity, end, remaining, false) }
}

#[test]
fn pathcch_backslash_helpers_report_capacity_and_preserve_drive_root() {
    let mut path = [67, 58, 0x5c, 65, 0, 0, 0, 0];
    let mut end = std::ptr::null_mut();
    let mut remaining = 0;
    unsafe {
        assert_eq!(PathCchAddBackslashEx(path.as_mut_ptr(), 5, &mut end, &mut remaining), 0x8007_007au32 as i32);
        assert!(end.is_null());
        assert_eq!(remaining, 0);
        assert_eq!(PathCchAddBackslashEx(path.as_mut_ptr(), 8, &mut end, &mut remaining), 0);
        assert_eq!(end, path.as_mut_ptr().add(5));
        assert_eq!(remaining, 3);
        assert_eq!(PathCchRemoveBackslashEx(path.as_mut_ptr(), 8, &mut end, &mut remaining), 0);
        assert_eq!(end, path.as_mut_ptr().add(4));
        assert_eq!(remaining, 4);
        path[3] = 0;
        assert_eq!(PathCchRemoveBackslash(path.as_mut_ptr(), 8), 1);
        assert_eq!(&path[..4], &[67, 58, 0x5c, 0]);
    }
}

fn pathcch_extension_offset(path: &[u16]) -> usize {
    for (offset, &unit) in path.iter().enumerate().rev() {
        match unit {
            0x2e => return offset, // dot
            0x5c | 0x20 => break, // backslash or space
            _ => {}
        }
    }
    path.len()
}

pub unsafe fn pathcch_find_extension(path: *const u16, capacity: usize) -> Option<*const u16> {
    let units = unsafe { bounded_path(path, capacity) }?;
    Some(unsafe { path.add(pathcch_extension_offset(&units)) })
}

pub unsafe extern "win64" fn PathCchFindExtension(path: *const u16, capacity: usize, output: *mut *const u16) -> i32 {
    if output.is_null() {
        return PATHCCH_INVALID;
    }
    let extension = unsafe { pathcch_find_extension(path, capacity) };
    unsafe { output.write_unaligned(extension.unwrap_or(std::ptr::null())) };
    if extension.is_some() { 0 } else { PATHCCH_INVALID }
}

unsafe fn pathcch_set_extension(path: *mut u16, capacity: usize, suffix: *const u16, replace: bool) -> i32 {
    const DOT: u16 = 0x2e;
    let Some(extension) = (unsafe { bounded_path(suffix, PATHCCH_MAX_CCH) }) else { return PATHCCH_INVALID };
    if extension.iter().enumerate().any(|(index, &unit)| {
        matches!(unit, 0x20 | 0x5c) || (unit == DOT && index != 0)
    }) {
        return PATHCCH_INVALID;
    }
    let Some(units) = (unsafe { bounded_path(path, capacity) }) else { return PATHCCH_INVALID };
    let offset = pathcch_extension_offset(&units);
    if !replace && offset != units.len() {
        return 1;
    }
    let dot = usize::from(extension.first() != Some(&DOT));
    if offset + dot + extension.len() + 1 > capacity {
        return 0x8007_007au32 as i32;
    }
    let mut output = unsafe { path.add(offset) };
    if !extension.is_empty() && extension != [DOT] {
        if dot != 0 {
            unsafe { output.write_unaligned(DOT) };
            output = unsafe { output.add(1) };
        }
        unsafe {
            std::ptr::copy_nonoverlapping(extension.as_ptr().cast::<u8>(), output.cast::<u8>(), extension.len() * 2);
            output = output.add(extension.len());
        }
    }
    unsafe { output.write_unaligned(0) };
    0
}

pub unsafe extern "win64" fn PathCchAddExtension(path: *mut u16, capacity: usize, extension: *const u16) -> i32 {
    unsafe { pathcch_set_extension(path, capacity, extension, false) }
}

pub unsafe extern "win64" fn PathCchRenameExtension(path: *mut u16, capacity: usize, extension: *const u16) -> i32 {
    unsafe { pathcch_set_extension(path, capacity, extension, true) }
}

pub unsafe extern "win64" fn PathCchRemoveExtension(path: *mut u16, capacity: usize) -> i32 {
    let Some(units) = (unsafe { bounded_path(path, capacity) }) else { return PATHCCH_INVALID };
    let offset = pathcch_extension_offset(&units);
    if offset == units.len() {
        return 1;
    }
    unsafe { path.add(offset).cast::<u8>().write_bytes(0, (units.len() - offset) * 2) };
    0
}

#[test]
fn pathcch_extension_apis_respect_capacity_and_preserve_the_directory() {
    let mut path = [0u16; 32];
    let original = [67, 58, 92, 65, 46, 66, 92, 67];
    path[..original.len()].copy_from_slice(&original);
    let txt = [116u16, 120, 116, 0];
    let mut end = std::ptr::null();
    unsafe {
        assert_eq!(PathCchFindExtension(path.as_ptr(), 32, &mut end), 0);
        assert_eq!(end, path.as_ptr().add(original.len()));
        assert_eq!(PathCchAddExtension(path.as_mut_ptr(), 32, txt.as_ptr()), 0);
        assert_eq!(PathCchFindExtension(path.as_ptr(), 32, &mut end), 0);
        assert_eq!(end, path.as_ptr().add(original.len()));
        assert_eq!(rt::wide_to_string(end).as_deref(), Some(".txt"));
        assert_eq!(PathCchRenameExtension(path.as_mut_ptr(), 14, [65, 66, 67, 68, 69, 0].as_ptr()), 0x8007_007au32 as i32);
        assert_eq!(rt::wide_to_string(end).as_deref(), Some(".txt"));
        assert_eq!(PathCchRemoveExtension(path.as_mut_ptr(), 32), 0);
        assert_eq!(&path[..original.len()], &original);
        assert_eq!(PathCchRemoveExtension(path.as_mut_ptr(), 32), 1);
    }
}

pub unsafe extern "win64" fn PathCchStripPrefix(path: *mut u16, capacity: usize) -> i32 {
    let Some(units) = (unsafe { bounded_path(path, capacity) }) else { return PATHCCH_INVALID };
    let (source, destination) = if pathcch_has_prefix(&units, b"\\\\?\\UNC\\") {
        (8, 2)
    } else if pathcch_has_prefix(&units, b"\\\\?\\") && pathcch_drive_spec(&units, 4) {
        (4, 0)
    } else {
        return 1;
    };
    unsafe {
        std::ptr::copy(path.add(source).cast::<u8>(), path.add(destination).cast::<u8>(),
            (units.len() - source + 1) * 2);
    }
    0
}

pub unsafe extern "win64" fn PathCchRemoveFileSpec(path: *mut u16, capacity: usize) -> i32 {
    const SLASH: u16 = 0x5c;
    let Some(units) = (unsafe { bounded_path(path, capacity) }) else { return PATHCCH_INVALID };
    let (mut root, unc) = pathcch_root(&units).unwrap_or((0, false));
    if unc && units.get(root - 1) == Some(&SLASH) {
        root -= 1;
    }
    let mut end = units[root..].iter().rposition(|&unit| unit == SLASH)
        .map_or(root, |offset| root + offset);
    if end > root && units[end - 1] == SLASH && units.get(end + 1) != Some(&u16::from(b'?')) {
        end -= 1;
    }
    if end == units.len() {
        return 1;
    }
    unsafe { path.add(end).write_unaligned(0) };
    0
}

pub unsafe extern "win64" fn PathCchStripToRoot(path: *mut u16, capacity: usize) -> i32 {
    let Some(units) = (unsafe { bounded_path(path, capacity) }) else { return PATHCCH_INVALID };
    let Some((mut offset, unc)) = pathcch_root(&units) else {
        unsafe { path.write_unaligned(0) };
        return PATHCCH_INVALID;
    };
    if unc && units.get(offset - 1) == Some(&u16::from(b'\\')) {
        offset -= 1;
    }
    if offset == units.len() {
        return 1;
    }
    unsafe { path.add(offset).write_unaligned(0) };
    0
}

#[test]
fn pathcch_strip_prefix_and_remove_file_spec_keep_the_root() {
    for (path, stripped, root) in [
        (r"\\?\C:\file", r"C:\file", r"C:\"),
        (r"\\?\UNC\host\share\file", r"\\host\share\file", r"\\host\share"),
    ] {
        let mut units: Vec<_> = path.encode_utf16().chain([0]).collect();
        unsafe {
            assert_eq!(PathCchStripPrefix(units.as_mut_ptr(), units.len()), 0);
            assert_eq!(rt::wide_to_string(units.as_ptr()).as_deref(), Some(stripped));
            assert_eq!(PathCchStripPrefix(units.as_mut_ptr(), units.len()), 1);
            assert_eq!(PathCchRemoveFileSpec(units.as_mut_ptr(), units.len()), 0);
            assert_eq!(rt::wide_to_string(units.as_ptr()).as_deref(), Some(root));
            assert_eq!(PathCchRemoveFileSpec(units.as_mut_ptr(), units.len()), 1);
        }
    }
}

#[test]
fn pathcch_roots_handle_extended_drive_unc_and_volume_paths() {
    for (path, root) in [
        (r"C:\", 1),
        (r"C:", 0),
        (r"\", 1),
        (r"\file", 0),
        (r"\\", 1),
        (r"\\server\share", 1),
        (r"\\server\share\", 0),
        (r"\\?\unc\server", 1),
        (r"\\?\C:\", 1),
        (r"relative", 0),
    ] {
        let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
        let ansi: Vec<_> = path.bytes().chain([0]).collect();
        unsafe {
            assert_eq!(PathCchIsRoot(wide.as_ptr()), root, "{path}");
            assert_eq!(PathIsRootW(wide.as_ptr()), root, "{path}");
            assert_eq!(PathIsRootA(ansi.as_ptr()), root, "{path}");
        }
    }
    for (path, expected) in [
        (r"\\?\C:\folder", r"\\?\C:\"),
        (r"\\?\UNC\server\share\file", r"\\?\UNC\server\share"),
        (r"\\?\Volume{e51a1864-6f2d-4019-b73d-f4e60e600c26}\file", r"\\?\Volume{e51a1864-6f2d-4019-b73d-f4e60e600c26}\"),
        (r"\file", r"\"),
    ] {
        let mut units: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut result = std::ptr::null();
        unsafe {
            assert_eq!(PathCchSkipRoot(units.as_ptr(), &mut result), 0);
            assert_eq!(rt::wide_to_string(result).as_deref(), Some(path.rsplit('\\').next().unwrap()));
            assert_eq!(PathCchStripToRoot(units.as_mut_ptr(), units.len()), 0);
            assert_eq!(rt::wide_to_string(units.as_ptr()).as_deref(), Some(expected));
            assert_eq!(PathCchStripToRoot(units.as_mut_ptr(), units.len()), 1);
        }
    }
}

fn path_filename_offset(read: impl Fn(usize) -> u16) -> usize {
    let is_slash = |unit| matches!(unit, 0x5c | 0x2f);
    let mut name = 0;
    for index in 0.. {
        let unit = read(index);
        if unit == 0 {
            break;
        }
        if is_slash(unit) || unit == u16::from(b':') {
            let next = read(index + 1);
            if next != 0 && !is_slash(next) {
                name = index + 1;
            }
        }
    }
    name
}

pub unsafe extern "win64" fn PathFindFileNameW(path: *const u16) -> *const u16 {
    if path.is_null() {
        return path;
    }
    let offset = path_filename_offset(|index| unsafe { path.add(index).read_unaligned() });
    unsafe { path.add(offset) }
}

pub unsafe extern "win64" fn PathFindFileNameA(path: *const u8) -> *const u8 {
    if path.is_null() {
        return path;
    }
    let offset = path_filename_offset(|index| u16::from(unsafe { path.add(index).read() }));
    unsafe { path.add(offset) }
}

pub unsafe extern "win64" fn PathStripPathW(path: *mut u16) {
    let name = unsafe { PathFindFileNameW(path) };
    if name != path {
        let length = unsafe { crate::kernel32::lstrlenW(name) } as usize;
        unsafe { std::ptr::copy(name.cast::<u8>(), path.cast::<u8>(), (length + 1) * 2) };
    }
}

pub unsafe extern "win64" fn PathStripPathA(path: *mut u8) {
    let name = unsafe { PathFindFileNameA(path) };
    if name != path {
        let length = unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes_with_nul().len();
        unsafe { std::ptr::copy(name, path, length) };
    }
}

pub unsafe extern "win64" fn PathStripToRootW(path: *mut u16) -> i32 {
    i32::from(unsafe { PathCchStripToRoot(path, PATHCCH_MAX_CCH) } >= 0)
}

pub unsafe extern "win64" fn PathStripToRootA(path: *mut u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let mut wide = [0u16; LEGACY_MAX_PATH];
    let length = unsafe { crate::kernel32::MultiByteToWideChar(0, 0, path, -1, wide.as_mut_ptr(), wide.len() as i32) };
    if length == 0 {
        return 0;
    }
    unsafe { path.write(0) };
    let units = &wide[..length as usize - 1];
    let extended = units.starts_with(&[0x5c, 0x5c, 0x3f, 0x5c]);
    if extended || unsafe { PathStripToRootW(wide.as_mut_ptr()) } == 0 {
        return 0;
    }
    i32::from(unsafe {
        crate::kernel32::WideCharToMultiByte(
            0, 0, wide.as_ptr(), -1, path, LEGACY_MAX_PATH as i32, std::ptr::null(), std::ptr::null_mut(),
        )
    } != 0)
}

#[test]
fn legacy_path_strip_preserves_root_or_filename() {
    let bytes = [67u8, 58, 92, 100, 105, 114, 92, 102, 105, 108, 101, 0];
    let wide: Vec<u16> = bytes.iter().map(|&byte| u16::from(byte)).collect();
    let mut narrow = bytes;
    let mut units = wide.clone();
    unsafe {
        assert_eq!(PathFindFileNameA(narrow.as_ptr()), narrow.as_ptr().add(7));
        assert_eq!(PathFindFileNameW(units.as_ptr()), units.as_ptr().add(7));
        PathStripPathA(narrow.as_mut_ptr());
        PathStripPathW(units.as_mut_ptr());
        assert_eq!(&narrow[..5], b"file\0");
        assert_eq!(rt::wide_to_string(units.as_ptr()).as_deref(), Some("file"));
        narrow = bytes;
        units = wide;
        assert_eq!(PathStripToRootA(narrow.as_mut_ptr()), 1);
        assert_eq!(PathStripToRootW(units.as_mut_ptr()), 1);
        assert_eq!(&narrow[..4], &[67, 58, 92, 0]);
        assert_eq!(&units[..4], &[67, 58, 92, 0]);
    }
}

unsafe fn shell_common_prefix<T: Copy + Default + From<u8> + PartialEq>(
    first: *const T, second: *const T, output: *mut T, fold: impl Fn(T) -> T,
) -> i32 {
    let slash = T::from(b'\\');
    let nul = T::default();
    let mut length = 0;
    if !first.is_null() && !second.is_null() {
        let unc = |path: *const T| unsafe {
            path.read_unaligned() == slash && path.add(1).read_unaligned() == slash
        };
        let first_unc = unc(first);
        if first_unc == unc(second) {
            for offset in usize::from(first_unc) * 2.. {
                let left = unsafe { first.add(offset).read_unaligned() };
                let right = unsafe { second.add(offset).read_unaligned() };
                if (left == nul || left == slash) && (right == nul || right == slash) {
                    length = offset;
                }
                if left == nul || right == nul || fold(left) != fold(right) {
                    break;
                }
            }
        }
    }
    // SHLWAPI includes the separator when the common prefix is two units.
    if length == 2 {
        length = 3;
    }
    if !output.is_null() {
        unsafe {
            if length != 0 {
                std::ptr::copy(first.cast::<u8>(), output.cast::<u8>(), length * std::mem::size_of::<T>());
            }
            output.add(length).write_unaligned(nul);
        }
    }
    length as i32
}

pub unsafe extern "win64" fn PathCommonPrefixA(first: *const u8, second: *const u8, output: *mut u8) -> i32 {
    unsafe { shell_common_prefix(first, second, output, |unit| unit.to_ascii_uppercase()) }
}

pub unsafe extern "win64" fn PathCommonPrefixW(first: *const u16, second: *const u16, output: *mut u16) -> i32 {
    unsafe { shell_common_prefix(first, second, output, crate::kernel32::ordinal_uppercase_unit) }
}

pub unsafe extern "win64" fn PathIsPrefixA(prefix: *const u8, path: *const u8) -> i32 {
    i32::from(!prefix.is_null() && !path.is_null() && unsafe {
        PathCommonPrefixA(path, prefix, std::ptr::null_mut()) as usize
            == std::ffi::CStr::from_ptr(prefix.cast()).to_bytes().len()
    })
}

pub unsafe extern "win64" fn PathIsPrefixW(prefix: *const u16, path: *const u16) -> i32 {
    i32::from(!prefix.is_null() && !path.is_null() && unsafe {
        PathCommonPrefixW(path, prefix, std::ptr::null_mut()) == crate::kernel32::lstrlenW(prefix)
    })
}

pub unsafe extern "win64" fn PathIsSameRootA(first: *const u8, second: *const u8) -> i32 {
    let root = unsafe { PathSkipRootA(first) };
    i32::from(!root.is_null() && !second.is_null() && unsafe {
        root.offset_from(first) <= PathCommonPrefixA(first, second, std::ptr::null_mut()) as isize + 1
    })
}

pub unsafe extern "win64" fn PathIsSameRootW(first: *const u16, second: *const u16) -> i32 {
    let root = unsafe { PathSkipRootW(first) };
    i32::from(!root.is_null() && !second.is_null() && unsafe {
        root.offset_from(first) <= PathCommonPrefixW(first, second, std::ptr::null_mut()) as isize + 1
    })
}

#[test]
fn shell_paths_compare_prefixes_at_component_boundaries() {
    let path = c"C:\\Work\\one".as_ptr().cast();
    let other = c"c:\\work\\two".as_ptr().cast();
    let mut prefix = [0; 16];
    unsafe {
        assert_eq!(PathCommonPrefixA(path, other, prefix.as_mut_ptr()), 7);
        assert_eq!(&prefix[..8], b"C:\\Work\0");
        assert_eq!(PathIsPrefixA(prefix.as_ptr(), path), 1);
        assert_eq!(PathIsPrefixA(c"C:\\Wor".as_ptr().cast(), path), 0);
        assert_eq!(PathIsSameRootA(path, other), 1);
        assert_eq!(PathIsSameRootA(path, c"D:\\Work".as_ptr().cast()), 0);
    }
}

fn relative_shell_path(
    mut from: Vec<u16>, from_attributes: u32, to: Vec<u16>, to_attributes: u32,
) -> Option<Vec<u16>> {
    const SLASH: u16 = b'\\' as u16;
    const DOT: u16 = b'.' as u16;
    if from_attributes & 0x10 == 0 {
        if let Some(offset) = path_file_spec_offset(&from, true) {
            from.truncate(offset);
        }
    }
    let to_directory = if to_attributes & 0x10 == 0 {
        path_file_spec_offset(&to, true).unwrap_or(to.len())
    } else {
        to.len()
    };
    fn root(path: &[u16]) -> &[u16] {
        pathcch_root(path).map_or(&path[..0], |(length, _)| {
            let root = &path[..length];
            root.strip_suffix(&[SLASH]).filter(|root| !root.is_empty()).unwrap_or(root)
        })
    }
    // Compare drive or share roots before comparing directory components.
    let root_from = root(&from);
    let root_to = root(&to);
    let fold = crate::kernel32::ordinal_uppercase_unit;
    if !root_from.iter().copied().map(fold).eq(root_to.iter().copied().map(fold)) {
        return None;
    }
    let from_length = from.len();
    from.push(0);
    let mut destination = to[..to_directory].to_vec();
    destination.push(0);
    let common = unsafe { PathCommonPrefixW(from.as_ptr(), destination.as_ptr(), std::ptr::null_mut()) } as usize;
    if common == 0 {
        return None;
    }
    let remaining = &from[common.min(from_length)..from_length];
    let mut result = Vec::new();
    for _ in remaining.split(|&unit| unit == SLASH).filter(|part| !part.is_empty()) {
        if !result.is_empty() {
            result.push(SLASH);
        }
        result.extend([DOT, DOT]);
    }
    if result.is_empty() {
        result.push(DOT);
    }
    let suffix = &to[common.min(to.len())..];
    if !suffix.is_empty() {
        if suffix[0] != SLASH {
            result.push(SLASH);
        }
        result.extend_from_slice(suffix);
    }
    (result.len() < 260).then_some(result)
}

pub unsafe extern "win64" fn PathRelativePathToW(
    output: *mut u16, from: *const u16, from_attributes: u32, to: *const u16, to_attributes: u32,
) -> i32 {
    if output.is_null() || from.is_null() || to.is_null() {
        return 0;
    }
    let result = unsafe { bounded_path(from, 260).zip(bounded_path(to, 260)) }
        .and_then(|(from, to)| relative_shell_path(from, from_attributes, to, to_attributes));
    unsafe { output.write_unaligned(0) };
    let Some(result) = result else { return 0 };
    for (offset, unit) in result.into_iter().chain([0]).enumerate() {
        unsafe { output.add(offset).write_unaligned(unit) };
    }
    1
}

pub unsafe extern "win64" fn PathRelativePathToA(
    output: *mut u8, from: *const u8, from_attributes: u32, to: *const u8, to_attributes: u32,
) -> i32 {
    if output.is_null() || from.is_null() || to.is_null() {
        return 0;
    }
    let (Some(from), Some(to)) = (unsafe { ansi_path(from) }, unsafe { ansi_path(to) }) else { return 0 };
    let mut wide = [0u16; 260];
    unsafe { output.write(0) };
    if unsafe { PathRelativePathToW(wide.as_mut_ptr(), from.as_ptr(), from_attributes, to.as_ptr(), to_attributes) } == 0 {
        return 0;
    }
    unsafe { crate::kernel32::WideCharToMultiByte(0, 0, wide.as_ptr(), -1, output, 260, std::ptr::null(), std::ptr::null_mut()) }
        .ne(&0) as i32
}

#[test]
fn shell_relative_paths_handle_files_and_different_roots() {
    let mut output = [0u8; 260];
    let from = c"C:\\Work\\from.txt".as_ptr().cast();
    unsafe {
        assert_eq!(PathRelativePathToA(output.as_mut_ptr(), from, 0, c"c:\\Work\\to.txt".as_ptr().cast(), 0), 1);
        assert_eq!(&output[..9], b".\\to.txt\0");
        assert_eq!(PathRelativePathToA(output.as_mut_ptr(), from, 0, c"C:\\Other\\to.txt".as_ptr().cast(), 0), 1);
        assert_eq!(&output[..16], b"..\\Other\\to.txt\0");
        assert_eq!(PathRelativePathToA(output.as_mut_ptr(), from, 0, c"D:\\Other".as_ptr().cast(), 0x10), 0);
        assert_eq!(output[0], 0);
    }
}

fn shell_pixel_compaction(
    path: &[u16], filename: usize, pixels: u32, measure: impl Fn(&[u16]) -> Option<u32>,
) -> Option<(Vec<u16>, bool)> {
    const DOTS: [u16; 3] = [46; 3];
    let fits = |units: &[u16]| measure(units).is_some_and(|width| width <= pixels);
    if measure(path)? <= pixels {
        return Some((path.to_vec(), true));
    }
    let boundary = |end: usize| !matches!(path.get(end), Some(0xdc00..=0xdfff));
    if filename != 0 {
        let suffix = &path[filename - 1..];
        for end in (1..filename.saturating_sub(3)).rev().filter(|&end| boundary(end)) {
            let candidate = [&path[..end], &DOTS, suffix].concat();
            if fits(&candidate) {
                return Some((candidate, true));
            }
        }
        let candidate = [&DOTS[..], suffix].concat();
        return Some((candidate, false));
    }
    for end in (1..path.len().saturating_sub(2)).rev().filter(|&end| boundary(end)) {
        let candidate = [&path[..end], &DOTS].concat();
        if fits(&candidate) {
            return Some((candidate, true));
        }
    }
    let dots = (0..=3).rev().find(|&count| fits(&DOTS[..count])).unwrap_or(0);
    Some((DOTS[..dots].to_vec(), false))
}

pub unsafe extern "win64" fn PathCompactPathW(dc: usize, path: *mut u16, pixels: u32) -> i32 {
    let Some(units) = (unsafe { bounded_path(path, 260) }) else { return 0 };
    let owned = dc == 0;
    let dc = if owned { crate::user32::GetDC(0) } else { dc };
    if dc == 0 {
        return 0;
    }
    let filename = unsafe { PathFindFileNameW(path).offset_from(path) } as usize;
    let result = shell_pixel_compaction(&units, filename, pixels, |text| {
        let mut size = [0i32; 2];
        let measured = unsafe {
            crate::user32::GetTextExtentPoint32W(dc, text.as_ptr(), text.len() as i32, size.as_mut_ptr())
        };
        (measured != 0).then_some(size[0].max(0) as u32)
    });
    if owned {
        crate::user32::ReleaseDC(0, dc);
    }
    let Some((result, fit)) = result.filter(|(units, _)| units.len() < 260) else { return 0 };
    for (offset, unit) in result.into_iter().chain([0]).enumerate() {
        unsafe { path.add(offset).write_unaligned(unit) };
    }
    i32::from(fit)
}

pub unsafe extern "win64" fn PathSetDlgItemPathW(dialog: usize, item_id: i32, path: *const u16) {
    use crate::user32::{GetClientRect, GetDC, GetDlgItem, ReleaseDC, SelectObject, SendMessageW, SetWindowTextW};

    let item = GetDlgItem(dialog, item_id);
    if item == 0 {
        return;
    }
    let mut text = [0u16; 260];
    if !path.is_null() {
        unsafe { shell_copy_terminated(text.as_mut_ptr(), path, text.len()) };
    }

    let mut rect = [0i32; 4];
    if unsafe { GetClientRect(item, rect.as_mut_ptr().cast()) } != 0 {
        let dc = GetDC(dialog);
        if dc != 0 {
            const WM_GETFONT: u32 = 0x0031;
            let font = SendMessageW(item, WM_GETFONT, 0, 0) as usize;
            let previous = if font == 0 { 0 } else { SelectObject(dc, font) };
            let width = rect[2].saturating_sub(rect[0]).max(0) as u32;
            unsafe { PathCompactPathW(dc, text.as_mut_ptr(), width) };
            if previous != 0 && previous != usize::MAX {
                SelectObject(dc, previous);
            }
            ReleaseDC(dialog, dc);
        }
    }
    unsafe { SetWindowTextW(item, text.as_ptr()) };
}

pub unsafe extern "win64" fn PathSetDlgItemPathA(dialog: usize, item_id: i32, path: *const u8) {
    let path = unsafe { ansi_path(path) };
    unsafe { PathSetDlgItemPathW(dialog, item_id, path.as_ref().map_or(std::ptr::null(), |text| text.as_ptr())) };
}

pub unsafe extern "win64" fn PathCompactPathA(dc: usize, path: *mut u8, pixels: u32) -> i32 {
    let Some(mut wide) = (unsafe { ansi_path(path) }).filter(|text| text.len() <= 260) else { return 0 };
    wide.resize(260, 0);
    let fit = unsafe { PathCompactPathW(dc, wide.as_mut_ptr(), pixels) };
    let Some(text) = (unsafe { rt::wide_to_string(wide.as_ptr()) }) else { return 0 };
    let (bytes, _) = crate::kernel32::encode_code_page(&text, crate::kernel32::GetACP(), b'?');
    if bytes.len() >= 260 {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), path, bytes.len());
        path.add(bytes.len()).write(0);
    }
    fit
}

#[test]
fn shell_pixel_compaction_uses_the_measured_width() {
    let path = r"C:\Folder\file.txt".encode_utf16().collect::<Vec<_>>();
    let measure = |text: &[u16]| Some(text.len() as u32 * 8);
    let (compact, fit) = shell_pixel_compaction(&path, 10, 112, measure).unwrap();
    assert!(fit);
    assert_eq!(String::from_utf16_lossy(&compact), r"C:...\file.txt");
    let (compact, fit) = shell_pixel_compaction(&path, 10, 8, measure).unwrap();
    assert!(!fit);
    assert_eq!(String::from_utf16_lossy(&compact), r"...\file.txt");
}

fn compact_shell_path<T: Copy>(
    path: &[T], filename: usize, limit: usize, dot: T, prefix_length: impl Fn(&[T], usize) -> usize,
) -> Vec<T> {
    if path.len() <= limit {
        return path.to_vec();
    }
    if limit <= 3 {
        return vec![dot; limit];
    }
    let dots = [dot; 3];
    if filename == 0 {
        let end = prefix_length(path, limit - 3);
        return [&path[..end], &dots].concat();
    }
    let suffix = &path[filename - 1..];
    if suffix.len() + dots.len() <= limit {
        let end = prefix_length(path, limit - suffix.len() - dots.len());
        return [&path[..end], &dots, suffix].concat();
    }
    let mut result = dots.to_vec();
    result.push(suffix[0]);
    let remaining = limit - result.len();
    if remaining <= 3 {
        result.extend_from_slice(&dots[..remaining]);
    } else {
        let filename = &path[filename..];
        let end = prefix_length(filename, remaining - dots.len());
        result.extend_from_slice(&filename[..end]);
        result.extend_from_slice(&dots);
    }
    result
}

pub unsafe extern "win64" fn PathCompactPathExW(
    output: *mut u16, path: *const u16, capacity: u32, _flags: u32,
) -> i32 {
    if output.is_null() || path.is_null() {
        return 0;
    }
    if capacity == 0 {
        return 1;
    }
    let units: Vec<_> = (0..).map(|i| unsafe { path.add(i).read_unaligned() })
        .take_while(|&unit| unit != 0).collect();
    let filename = unsafe { PathFindFileNameW(path).offset_from(path) } as usize;
    let units = compact_shell_path(&units, filename, capacity as usize - 1, 46, |units, end| {
        if end > 0 && matches!(units.get(end), Some(0xdc00..=0xdfff))
            && matches!(units[end - 1], 0xd800..=0xdbff) { end - 1 } else { end }
    });
    for (index, unit) in units.into_iter().chain([0]).enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    1
}

pub unsafe extern "win64" fn PathCompactPathExA(
    output: *mut u8, path: *const u8, capacity: u32, _flags: u32,
) -> i32 {
    if output.is_null() || path.is_null() {
        return 0;
    }
    if capacity == 0 {
        return 1;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let filename = unsafe { PathFindFileNameA(path).offset_from(path) } as usize;
    let page = crate::kernel32::GetACP();
    let bytes = compact_shell_path(bytes, filename, capacity as usize - 1, b'.', |bytes, end| {
        shell_ansi_chunks(bytes, page).take_while(|&(_, boundary)| boundary <= end)
            .last().map_or(0, |(_, boundary)| boundary)
    });
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        output.add(bytes.len()).write(0);
    }
    1
}

#[test]
fn shell_compact_path_ex_keeps_the_filename_when_it_fits() {
    let mut ansi = [0; 32];
    let path = c"C:\\long-folder\\file.txt".as_ptr().cast();
    unsafe {
        assert_eq!(PathCompactPathExA(ansi.as_mut_ptr(), path, 15, 0), 1);
        assert_eq!(&ansi[..15], b"C:...\\file.txt\0");
        assert_eq!(PathCompactPathExA(ansi.as_mut_ptr(), path, 4, 0), 1);
        assert_eq!(&ansi[..4], b"...\0");
        let mut wide = [0; 8];
        assert_eq!(PathCompactPathExW(wide.as_mut_ptr(), [65, 66, 0].as_ptr(), 3, 0), 1);
        assert_eq!(&wide[..3], &[65, 66, 0]);
    }
}

pub unsafe extern "win64" fn PathFindNextComponentA(path: *const u8) -> *const u8 {
    if path.is_null() || unsafe { path.read() } == 0 {
        return std::ptr::null();
    }
    let slash = unsafe { StrChrA(path, u16::from(b'\\')) };
    if slash.is_null() {
        let length = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes().len();
        return unsafe { path.add(length) };
    }
    unsafe { slash.add(1 + usize::from(slash.add(1).read() == b'\\')) }
}

pub unsafe extern "win64" fn PathFindNextComponentW(path: *const u16) -> *const u16 {
    if path.is_null() || unsafe { path.read_unaligned() } == 0 {
        return std::ptr::null();
    }
    let slash = unsafe { StrChrW(path, u16::from(b'\\')) };
    if slash.is_null() {
        let length = unsafe { crate::kernel32::lstrlenW(path) } as usize;
        return unsafe { path.add(length) };
    }
    unsafe { slash.add(1 + usize::from(slash.add(1).read_unaligned() == u16::from(b'\\'))) }
}

pub extern "win64" fn PathGetCharTypeW(unit: u16) -> u32 {
    if unit >= 126 {
        return 3;
    }
    let byte = unit as u8;
    match byte {
        0..=31 | b'<' | b'>' | b'"' | b'|' | b'/' => 0,
        b'*' | b'?' => 4,
        b'\\' | b':' => 8,
        _ => {
            let short = (byte & 1 != 0 && byte != b';')
                || byte.is_ascii_alphanumeric()
                || b"$&(.@^'`".contains(&byte);
            1 | (u32::from(short) << 1)
        }
    }
}

pub extern "win64" fn PathGetCharTypeA(byte: u8) -> u32 {
    PathGetCharTypeW(u16::from(byte))
}

pub extern "win64" fn PathIsValidCharW(unit: u16, classes: u32) -> u32 {
    let class = match u8::try_from(unit) {
        Ok(0..=31 | b'/' | b'<' | b'>' | b'|') => 0,
        Ok(b'?') => 0x001,
        Ok(b'*') => 0x002,
        Ok(b'.') => 0x004,
        Ok(b'\\') => 0x008,
        Ok(b':') => 0x010,
        Ok(b';') => 0x020,
        Ok(b',') => 0x040,
        Ok(b' ') => 0x080,
        Ok(b'"') => 0x200,
        Ok(byte) if byte.is_ascii_alphabetic() => u32::MAX,
        _ => 0x100,
    };
    classes & class
}

pub extern "win64" fn PathIsValidCharA(byte: u8, classes: u32) -> u32 {
    PathIsValidCharW(u16::from(byte), classes)
}

#[test]
fn shell_path_character_classes_preserve_wildcards_and_class_masks() {
    assert_eq!(PathGetCharTypeA(b'?'), 4);
    assert_eq!(PathGetCharTypeW(u16::from(b'\\')), 8);
    assert_eq!(PathGetCharTypeW(0x00e9), 3);
    assert_eq!(PathGetCharTypeA(b';'), 1);
    assert_eq!(PathIsValidCharA(b'A', 0x20), 0x20);
    assert_eq!(PathIsValidCharA(b';', 0x21), 0x20);
    assert_eq!(PathIsValidCharW(0x00e9, 0x100), 0x100);
    assert_eq!(PathIsValidCharA(b'/', u32::MAX), 0);
}

fn shell_drive_root(drive: i32) -> Option<[u8; 4]> {
    (0..26).contains(&drive).then(|| [b'A' + drive as u8, b':', b'\\', 0])
}

pub unsafe extern "win64" fn PathBuildRootA(output: *mut u8, drive: i32) -> *mut u8 {
    if !output.is_null() {
        if let Some(root) = shell_drive_root(drive) {
            unsafe { output.cast::<[u8; 4]>().write(root) };
        }
    }
    output
}

pub unsafe extern "win64" fn PathBuildRootW(output: *mut u16, drive: i32) -> *mut u16 {
    if !output.is_null() {
        if let Some(root) = shell_drive_root(drive) {
            unsafe { output.cast::<[u16; 4]>().write_unaligned(root.map(u16::from)) };
        }
    }
    output
}

pub unsafe extern "win64" fn PathSkipLeadingSlashesA(path: *const u8) -> *const u8 {
    if !path.is_null() && unsafe { path.read() == b'/' && path.add(1).read() == b'/' } {
        return unsafe { path.add(2) };
    }
    path
}

#[test]
fn shell_path_root_helpers_handle_drive_bounds_and_leading_slashes() {
    let mut ansi = [0xff; 5];
    let mut wide = [0xffff; 5];
    let path = c"///server".as_ptr().cast::<u8>();
    unsafe {
        assert_eq!(PathBuildRootA(ansi.as_mut_ptr(), 2), ansi.as_mut_ptr());
        assert_eq!(ansi, [67, 58, 92, 0, 0xff]);
        assert_eq!(PathBuildRootW(wide.as_mut_ptr(), 25), wide.as_mut_ptr());
        assert_eq!(wide, [90, 58, 92, 0, 0xffff]);
        PathBuildRootW(wide.as_mut_ptr(), 26);
        assert_eq!(wide, [90, 58, 92, 0, 0xffff]);
        assert_eq!(PathSkipLeadingSlashesA(path), path.add(2));
        assert_eq!(PathSkipLeadingSlashesA(path.add(2)), path.add(2));
    }
}

fn shell_drive_number(letter: u16, colon: u16) -> i32 {
    match u8::try_from(letter) {
        Ok(letter) if letter.is_ascii_alphabetic() && colon == u16::from(b':') => {
            i32::from(letter.to_ascii_uppercase() - b'A')
        }
        _ => -1,
    }
}

pub unsafe extern "win64" fn PathGetDriveNumberA(path: *const u8) -> i32 {
    if path.is_null() || unsafe { path.read() } == 0 {
        return -1;
    }
    unsafe { shell_drive_number(u16::from(path.read()), u16::from(path.add(1).read())) }
}

pub unsafe extern "win64" fn PathGetDriveNumberW(mut path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let extended = b"\\\\?\\".iter().enumerate()
        .all(|(i, &unit)| unsafe { path.add(i).read_unaligned() } == u16::from(unit));
    if extended {
        path = unsafe { path.add(4) };
    }
    let letter = unsafe { path.read_unaligned() };
    if letter == 0 { -1 } else { shell_drive_number(letter, unsafe { path.add(1).read_unaligned() }) }
}

#[test]
fn shell_path_component_and_drive_queries_preserve_offsets() {
    let path = c"a\\\\b".as_ptr().cast::<u8>();
    let wide: Vec<u16> = r"\\?\z:\file".encode_utf16().chain([0]).collect();
    unsafe {
        assert_eq!(PathFindNextComponentA(path), path.add(3));
        assert_eq!(PathFindNextComponentA(path.add(3)), path.add(4));
        assert_eq!(PathFindNextComponentW(wide.as_ptr()), wide.as_ptr().add(2));
        assert_eq!(PathGetDriveNumberW(wide.as_ptr()), 25);
        assert_eq!(PathGetDriveNumberA(c"c:relative".as_ptr().cast()), 2);
        assert_eq!(PathGetDriveNumberA(c"1:".as_ptr().cast()), -1);
    }
}

unsafe fn undecorate_shell_path<T: Copy + Default + From<u8> + PartialOrd>(
    path: *mut T, extension: *const T,
) {
    if path.is_null() {
        return;
    }
    let offset = unsafe { extension.offset_from(path) } as usize;
    if offset < 3 || unsafe { path.add(offset - 1).read_unaligned() } != T::from(b']') {
        return;
    }
    let read = |i| unsafe { path.add(i).read_unaligned() };
    let mut opening = offset - 2;
    while opening > 0 && (T::from(b'0')..=T::from(b'9')).contains(&read(opening)) {
        opening -= 1;
    }
    if opening == 0 || read(opening) != T::from(b'[') || read(opening - 1) == T::from(b'\\') {
        return;
    }
    let suffix = (0..).take_while(|&i| unsafe { extension.add(i).read_unaligned() } != T::default()).count();
    unsafe {
        std::ptr::copy(
            extension.cast::<u8>(), path.add(opening).cast::<u8>(),
            (suffix + 1) * std::mem::size_of::<T>(),
        );
    }
}

pub unsafe extern "win64" fn PathUndecorateA(path: *mut u8) {
    if !path.is_null() {
        unsafe { undecorate_shell_path(path, PathFindExtensionA(path)) };
    }
}

pub unsafe extern "win64" fn PathUndecorateW(path: *mut u16) {
    if !path.is_null() {
        unsafe { undecorate_shell_path(path, PathFindExtensionW(path)) };
    }
}

#[test]
fn shell_path_undecorate_preserves_extension_and_bare_brackets() {
    let mut ansi = *b"dir\\file[12].txt\0";
    let mut wide: Vec<_> = r"dir\[12].txt".encode_utf16().chain([0]).collect();
    unsafe {
        PathUndecorateA(ansi.as_mut_ptr());
        assert_eq!(&ansi[..13], b"dir\\file.txt\0");
        PathUndecorateW(wide.as_mut_ptr());
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(r"dir\[12].txt"));
    }
}

pub unsafe fn find_shell_suffix<T: Copy + Default + PartialEq>(
    path: *const T, count: i32, entry: impl Fn(usize) -> *const T,
) -> *const T {
    if path.is_null() || count <= 0 {
        return std::ptr::null();
    }
    let length = |text: *const T| {
        (0..).take_while(|&i| unsafe { text.add(i).read_unaligned() } != T::default()).count()
    };
    let path_len = length(path);
    for i in 0..count as usize {
        let suffix = entry(i);
        if suffix.is_null() {
            continue;
        }
        let suffix_len = length(suffix);
        if suffix_len < path_len && (0..suffix_len).all(|offset| unsafe {
            path.add(path_len - suffix_len + offset).read_unaligned() == suffix.add(offset).read_unaligned()
        }) {
            return suffix;
        }
    }
    std::ptr::null()
}

pub unsafe extern "win64" fn PathFindSuffixArrayA(
    path: *const u8, suffixes: *const *const u8, count: i32,
) -> *const u8 {
    if suffixes.is_null() {
        return std::ptr::null();
    }
    unsafe { find_shell_suffix(path, count, |i| suffixes.add(i).read_unaligned()) }
}

pub unsafe extern "win64" fn PathFindSuffixArrayW(
    path: *const u16, suffixes: *const *const u16, count: i32,
) -> *const u16 {
    if suffixes.is_null() {
        return std::ptr::null();
    }
    unsafe { find_shell_suffix(path, count, |i| suffixes.add(i).read_unaligned()) }
}

#[test]
fn shell_suffix_array_returns_the_first_matching_entry() {
    let lower = c".txt".as_ptr().cast();
    let upper = c".TXT".as_ptr().cast();
    let short = c"XT".as_ptr().cast();
    let suffixes = [lower, upper, short];
    unsafe {
        assert_eq!(PathFindSuffixArrayA(c"report.TXT".as_ptr().cast(), suffixes.as_ptr(), 3), upper);
        assert!(PathFindSuffixArrayA(c".txt".as_ptr().cast(), suffixes.as_ptr(), 1).is_null());
        let suffix = [0x00e9, 0];
        let entries = [suffix.as_ptr()];
        assert_eq!(PathFindSuffixArrayW([65, 0x00e9, 0].as_ptr(), entries.as_ptr(), 1), suffix.as_ptr());
    }
}

#[cfg(target_os = "linux")]
unsafe fn shell_path_has_content_type(
    path: *const u16, content_type: *const u16, lookup: impl FnOnce(&str) -> Option<String>,
) -> bool {
    let Some(requested) = (unsafe { rt::wide_to_string(content_type) }) else { return false };
    let suffix = unsafe { PathFindExtensionW(path) };
    let Some(suffix) = (unsafe { rt::wide_to_string(suffix) }) else { return false };
    !suffix.is_empty() && lookup(&suffix).is_some_and(|value| value.eq_ignore_ascii_case(&requested))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathIsContentTypeW(path: *const u16, content_type: *const u16) -> i32 {
    i32::from(unsafe { shell_path_has_content_type(path, content_type, |suffix| {
        crate::shell32::association_registry_string(suffix, "Content Type")
    }) })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathIsContentTypeA(path: *const u8, content_type: *const u8) -> i32 {
    let (Some(path), Some(content_type)) = (unsafe { ansi_path(path) }, unsafe { ansi_path(content_type) }) else {
        return 0;
    };
    unsafe { PathIsContentTypeW(path.as_ptr(), content_type.as_ptr()) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shell_content_type_query_uses_the_extension_and_ignores_type_case() {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let path = wide(r"C:\directory.name\file.txt");
    let requested = wide("TEXT/PLAIN");
    unsafe {
        assert!(shell_path_has_content_type(path.as_ptr(), requested.as_ptr(), |suffix| {
            assert_eq!(suffix, ".txt");
            Some("text/plain".into())
        }));
        assert!(!shell_path_has_content_type(path.as_ptr(), requested.as_ptr(), |_| None));
        let path = wide(r"C:\directory.name\file");
        assert!(!shell_path_has_content_type(path.as_ptr(), requested.as_ptr(), |_| panic!("no extension")));
    }
}

pub unsafe extern "win64" fn PathFindExtensionA(path: *const u8) -> *const u8 {
    if path.is_null() {
        return path;
    }
    let mut current = path;
    let mut extension = None;
    loop {
        let byte = unsafe { current.read() };
        match byte {
            0 => return extension.unwrap_or(current),
            b'.' => extension = Some(current),
            b'\\' | b'/' | b' ' => extension = None,
            _ if crate::kernel32::IsDBCSLeadByte(byte) != 0
                && unsafe { current.add(1).read() } != 0 =>
            {
                current = unsafe { current.add(1) };
            }
            _ => {}
        }
        current = unsafe { current.add(1) };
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
        } else if [b'\\' as u16, b'/' as u16, b' ' as u16].contains(&ch) {
            last_dot = None;
        }
        len += 1;
    }
    path.add(last_dot.unwrap_or(len))
}

fn compare_url_units<T: Ord + Copy>(left: &[T], right: &[T], slash: Option<T>) -> i32 {
    let trim_slash = |value: &[T]| usize::from(slash.is_some_and(|slash| value.last() == Some(&slash)));
    let left = &left[..left.len() - trim_slash(left)];
    let right = &right[..right.len() - trim_slash(right)];
    match left.cmp(right) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

pub unsafe extern "win64" fn UrlCompareA(left: *const u8, right: *const u8, ignore_slash: i32) -> i32 {
    let bytes = |address: *const u8| {
        if address.is_null() {
            &[][..]
        } else {
            unsafe { std::ffi::CStr::from_ptr(address.cast()) }.to_bytes()
        }
    };
    compare_url_units(bytes(left), bytes(right), (ignore_slash != 0).then_some(b'/'))
}

pub unsafe extern "win64" fn UrlCompareW(left: *const u16, right: *const u16, ignore_slash: i32) -> i32 {
    let units = |address: *const u16| -> Vec<u16> {
        if address.is_null() {
            return Vec::new();
        }
        (0..).map(|index| unsafe { address.add(index).read_unaligned() })
            .take_while(|&unit| unit != 0).collect()
    };
    compare_url_units(&units(left), &units(right), (ignore_slash != 0).then_some(u16::from(b'/')))
}

#[cfg(test)]
#[test]
fn url_compare_is_case_sensitive_and_ignores_only_one_final_slash() {
    let compare = |left: &std::ffi::CStr, right: &std::ffi::CStr, ignore| unsafe {
        UrlCompareA(left.as_ptr().cast(), right.as_ptr().cast(), ignore)
    };
    assert_eq!(compare(c"http://host/a", c"http://host/a/", 1), 0);
    assert!(compare(c"http://host/a", c"http://host/a/", 0) < 0);
    assert!(compare(c"http://host/a//", c"http://host/a", 1) > 0);
    assert_ne!(compare(c"http://host/A", c"http://host/a", 1), 0);
    assert_eq!(compare(c"", c"/", 1), 0);
    let left = [0xd800, 0];
    let right = [0xd801, 0];
    assert!(unsafe { UrlCompareW(left.as_ptr(), right.as_ptr(), 0) } < 0);
}

fn url_scheme(url: &str) -> Option<(&str, &str)> {
    let (scheme, suffix) = url.split_once(':')?;
    (scheme.len() > 1 && scheme.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
    })).then_some((scheme, suffix))
}

fn apply_url_scheme(input: &str, flags: u32, default_prefix: impl FnOnce() -> String) -> Option<String> {
    let has_scheme = url_scheme(input).is_some();
    let bytes = input.as_bytes();
    let drive = matches!(bytes, [letter, b':', ..] if letter.is_ascii_alphabetic());
    if flags & 4 != 0 && (drive || input.starts_with("\\\\")) {
        return Some(url_from_path(input).0);
    }
    if !has_scheme && flags & 2 != 0 {
        for (name, prefix) in [("ftp.", "ftp://"), ("www.", "http://")] {
            if input.get(..name.len()).is_some_and(|head| head.eq_ignore_ascii_case(name)) {
                return Some(format!("{prefix}{input}"));
            }
        }
    }
    if flags & 1 != 0 && (!has_scheme || flags & 8 != 0) {
        return Some(format!("{}{input}", default_prefix()));
    }
    None
}

fn default_url_prefix() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(Some(prefix)) = crate::advapi32::installer_registry_string(
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\URL\DefaultPrefix", "",
    ) {
        return prefix;
    }
    "http://".into()
}

pub unsafe extern "win64" fn UrlApplySchemeW(
    input: *const u16, output: *mut u16, length: *mut u32, flags: u32,
) -> i32 {
    if output.is_null() || length.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let Some(input) = (unsafe { read_url_text(input as usize, true) }) else { return 0x8007_0057u32 as i32 };
    let Some(url) = apply_url_scheme(&input, flags, default_url_prefix) else { return 1 };
    let units: Vec<_> = url.encode_utf16().collect();
    unsafe { write_path_url(&units, output, length, 0) }
}

pub unsafe extern "win64" fn UrlApplySchemeA(
    input: *const u8, output: *mut u8, length: *mut u32, flags: u32,
) -> i32 {
    if output.is_null() || length.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let Some(input) = (unsafe { read_url_text(input as usize, false) }) else { return 0x8007_0057u32 as i32 };
    let Some(url) = apply_url_scheme(&input, flags, default_url_prefix) else { return 1 };
    let bytes: Vec<_> = url.chars().map(|ch| u8::try_from(ch).unwrap_or(b'?')).collect();
    unsafe { write_path_url(&bytes, output, length, 0) }
}

#[cfg(test)]
#[test]
fn url_apply_scheme_distinguishes_guess_default_and_force() {
    let apply = |input, flags| apply_url_scheme(input, flags, || "https://".into());
    assert_eq!(apply("ftp.example.com", 2).as_deref(), Some("ftp://ftp.example.com"));
    assert_eq!(apply("example.com", 2), None);
    assert_eq!(apply("example.com", 1).as_deref(), Some("https://example.com"));
    assert_eq!(apply("http://example.com", 1), None);
    assert_eq!(apply("http://example.com", 9).as_deref(), Some("https://http://example.com"));
    assert_eq!(apply(r"C:\a b", 4).as_deref(), Some("file:///C:/a%20b"));
    assert_eq!(apply(r"\\server\share", 4).as_deref(), Some("file://server/share"));
    let mut length = 8;
    let mut buffer = *b"initial\0";
    assert_eq!(unsafe {
        UrlApplySchemeA(c"https://example.com".as_ptr().cast(), buffer.as_mut_ptr(), &mut length, 1)
    }, 1);
    assert_eq!(buffer, *b"initial\0");
    assert_eq!(length, 8);
}

unsafe fn read_url_text(address: usize, wide: bool) -> Option<String> {
    if address == 0 {
        return None;
    }
    if wide {
        return unsafe { mead_rt::wide_to_string(address as *const u16) };
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(address as *const std::ffi::c_char) }.to_bytes();
    Some(bytes.iter().copied().map(char::from).collect())
}

pub unsafe extern "win64" fn PathIsURLW(path: *const u16) -> i32 {
    i32::from(unsafe { read_url_text(path as usize, true) }.is_some_and(|text| url_scheme(&text).is_some()))
}

pub unsafe extern "win64" fn PathIsURLA(path: *const u8) -> i32 {
    i32::from(unsafe { read_url_text(path as usize, false) }.is_some_and(|text| url_scheme(&text).is_some()))
}

fn url_is(text: &str, kind: u32) -> bool {
    let parsed = url_scheme(text);
    let scheme_is = |names: &[&str]| parsed.is_some_and(|(scheme, _)| {
        names.iter().any(|name| scheme.eq_ignore_ascii_case(name))
    });
    match kind {
        0 => parsed.is_some(),
        1 => scheme_is(&["mailto", "shell", "javascript", "vbscript", "about"]),
        2 => scheme_is(&["javascript", "vbscript", "about"]),
        3 => scheme_is(&["file"]),
        4 => parsed.is_some() || text.split(['/', '\\', '?', '#']).next().is_some_and(|host| {
            host.contains('.') && host.split('.').all(|label| {
                !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        }),
        5 => text.ends_with(['/', '\\']),
        6 => parsed.is_some_and(|(_, suffix)| suffix.split('#').next().is_some_and(|s| s.contains('?'))),
        _ => false,
    }
}

pub unsafe extern "win64" fn UrlIsA(url: *const u8, kind: u32) -> i32 {
    i32::from(unsafe { read_url_text(url as usize, false) }.is_some_and(|text| url_is(&text, kind)))
}

pub unsafe extern "win64" fn UrlIsW(url: *const u16, kind: u32) -> i32 {
    i32::from(unsafe { read_url_text(url as usize, true) }.is_some_and(|text| url_is(&text, kind)))
}

pub unsafe extern "win64" fn UrlIsOpaqueA(url: *const u8) -> i32 { unsafe { UrlIsA(url, 1) } }
pub unsafe extern "win64" fn UrlIsOpaqueW(url: *const u16) -> i32 { unsafe { UrlIsW(url, 1) } }
pub unsafe extern "win64" fn UrlIsNoHistoryA(url: *const u8) -> i32 { unsafe { UrlIsA(url, 2) } }
pub unsafe extern "win64" fn UrlIsNoHistoryW(url: *const u16) -> i32 { unsafe { UrlIsW(url, 2) } }

unsafe fn url_location_offset(url: usize, wide: bool) -> Option<usize> {
    let text = unsafe { read_url_text(url, wide) }?;
    let (scheme, _) = url_scheme(&text)?;
    if scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let prefix = text.split_once('#')?.0;
    Some(if wide { prefix.encode_utf16().count() } else { prefix.chars().count() })
}

pub unsafe extern "win64" fn UrlGetLocationA(url: *const u8) -> *const u8 {
    unsafe { url_location_offset(url as usize, false) }
        .map_or(std::ptr::null(), |offset| unsafe { url.add(offset) })
}

pub unsafe extern "win64" fn UrlGetLocationW(url: *const u16) -> *const u16 {
    unsafe { url_location_offset(url as usize, true) }
        .map_or(std::ptr::null(), |offset| unsafe { url.add(offset) })
}

fn url_part(input: &str, part: u32, flags: u32) -> Result<(String, i32), i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const FAIL: i32 = 0x8000_4005u32 as i32;
    if !(1..=6).contains(&part) {
        return Err(INVALID);
    }
    let parsed = url_scheme(input);
    let (scheme, suffix) = parsed.unwrap_or(("", ""));
    if part == 1 {
        return Ok((scheme.to_ascii_lowercase(), i32::from(scheme.is_empty())));
    }
    let authority = suffix.as_bytes().get(..2)
        .filter(|prefix| prefix.iter().all(|byte| matches!(byte, b'/' | b'\\')))
        .map(|_| &suffix[2..]);
    if part == 6 {
        let query = authority.and_then(|tail| tail.split_once('?')).map_or("", |(_, query)| query);
        return Ok((query.to_owned(), i32::from(query.is_empty())));
    }
    let file = scheme.eq_ignore_ascii_case("file");
    let allows_authority_parts = ["ftp", "gopher", "http", "https", "telnet", "news", "nntp", "snews"]
        .iter().any(|name| scheme.eq_ignore_ascii_case(name));
    if file && part != 2 || !file && !allows_authority_parts {
        return Err(FAIL);
    }
    let authority = match authority {
        Some(tail) => tail.split(['/', '\\', '?', '#']).next().unwrap_or(""),
        None if file => "",
        None => return Err(FAIL),
    };
    let value = if file {
        if authority.as_bytes().get(1) == Some(&b':') { "" } else { authority }
    } else {
        let (credentials, host) = authority.split_once('@')
            .map_or((None, authority), |(credentials, host)| (Some(credentials), host));
        let (user, password) = credentials.map_or((None, None), |value| {
            value.split_once(':').map_or((Some(value), None), |(user, pass)| (Some(user), Some(pass)))
        });
        let (hostname, port) = if host.starts_with('[') {
            if let Some(bracket) = host.find(']') {
                (&host[..=bracket], host[bracket + 1..].strip_prefix(':'))
            } else {
                (host, None)
            }
        } else {
            host.split_once(':').map_or((host, None), |(name, port)| (name, Some(port)))
        };
        match part {
            2 => hostname,
            3 => user.ok_or(INVALID)?,
            4 => password.ok_or(INVALID)?,
            5 => port.ok_or(INVALID)?,
            _ => unreachable!(),
        }
    };
    if flags == 1 && !file {
        return Ok((format!("{scheme}:{value}"), 0));
    }
    Ok((value.to_owned(), i32::from(value.is_empty())))
}

pub unsafe extern "win64" fn UrlGetPartW(
    input: *const u16, output: *mut u16, length: *mut u32, part: u32, flags: u32,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if output.is_null() || length.is_null() || unsafe { length.read_unaligned() } == 0 {
        return INVALID;
    }
    let Some(input) = (unsafe { read_url_text(input as usize, true) }) else { return INVALID };
    let (part, status) = match url_part(&input, part, flags) {
        Ok(result) => result,
        Err(error) => return error,
    };
    let units: Vec<_> = part.encode_utf16().collect();
    unsafe { write_path_url(&units, output, length, status) }
}

pub unsafe extern "win64" fn UrlGetPartA(
    input: *const u8, output: *mut u8, length: *mut u32, part: u32, flags: u32,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if output.is_null() || length.is_null() || unsafe { length.read_unaligned() } == 0 {
        return INVALID;
    }
    let Some(input) = (unsafe { read_url_text(input as usize, false) }) else { return INVALID };
    let (part, status) = match url_part(&input, part, flags) {
        Ok(result) => result,
        Err(error) => return error,
    };
    let bytes: Vec<_> = part.chars().map(|ch| ch as u8).collect();
    unsafe { write_path_url(&bytes, output, length, status) }
}

#[cfg(test)]
#[test]
fn url_get_part_handles_authority_components_and_buffer_sizes() {
    let input = "HTTP://user:secret@localhost:8080/a?query=x";
    for (part, expected) in [(1, "http"), (2, "localhost"), (3, "user"), (4, "secret"), (5, "8080"), (6, "query=x")] {
        assert_eq!(url_part(input, part, 0).unwrap(), (expected.into(), 0));
    }
    assert_eq!(url_part("file:///C:/file", 2, 0).unwrap(), (String::new(), 1));
    assert_eq!(url_part("http://[::1]:80", 2, 0).unwrap(), ("[::1]".into(), 0));
    let mut output = [0u8; 32];
    let mut size = 1;
    let input = c"http://host/a";
    let get = |output: &mut [u8], size: &mut u32| unsafe {
        UrlGetPartA(input.as_ptr().cast(), output.as_mut_ptr(), size, 2, 1)
    };
    assert_eq!(get(&mut output, &mut size), 0x8000_4003u32 as i32);
    assert_eq!(size, 10);
    assert_eq!(get(&mut output, &mut size), 0);
    assert_eq!(&output[..10], b"http:host\0");
}

#[cfg(test)]
#[test]
fn url_classification_and_location_use_the_original_string() {
    assert!(url_is("MAILTO:user@example.com", 1));
    assert!(url_is("file:///C:/folder/", 3));
    assert!(url_is("https://example.com/?query#fragment", 6));
    assert!(!url_is("https://example.com/#fragment?text", 6));
    let input: Vec<_> = "https://example.com/😀#section\0".encode_utf16().collect();
    let location = unsafe { UrlGetLocationW(input.as_ptr()) };
    assert_eq!(location, unsafe { input.as_ptr().add(22) });
    assert!(unsafe { UrlGetLocationA(c"file:///C:/a#b".as_ptr().cast()) }.is_null());
}

#[repr(C)]
#[derive(Default)]
pub struct ParsedUrl {
    size: u32,
    protocol: usize,
    protocol_len: u32,
    suffix: usize,
    suffix_len: u32,
    scheme: u32,
}

unsafe fn parsed_url(address: usize, wide: bool) -> Option<ParsedUrl> {
    const SCHEMES: &[&str] = &[
        "ftp", "http", "gopher", "mailto", "news", "nntp", "telnet", "wais", "file",
        "mk", "https", "shell", "snews", "local", "javascript", "vbscript", "about",
        "res", "ms-shell-rooted", "ms-shell-idlist", "ms-help", "ms-shell-device",
        "*", "search-ms", "search", "knownfolder",
    ];
    let text = unsafe { read_url_text(address, wide) }?;
    let (scheme, suffix) = url_scheme(&text)?;
    let unit_size = if wide { 2 } else { 1 };
    let suffix_len = if wide { suffix.encode_utf16().count() } else { suffix.chars().count() };
    Some(ParsedUrl {
        size: std::mem::size_of::<ParsedUrl>() as u32,
        protocol: address,
        protocol_len: u32::try_from(scheme.len()).ok()?,
        suffix: address.checked_add((scheme.len() + 1).checked_mul(unit_size)?)?,
        suffix_len: u32::try_from(suffix_len).ok()?,
        scheme: SCHEMES.iter().position(|name| scheme.eq_ignore_ascii_case(name))
            .map_or(0, |index| index as u32 + 1),
    })
}

unsafe fn parse_url(address: usize, output: *mut ParsedUrl, wide: bool) -> i32 {
    if output.is_null() || address == 0
        || unsafe { output.cast::<u32>().read_unaligned() } != std::mem::size_of::<ParsedUrl>() as u32
    {
        return 0x8007_0057u32 as i32;
    }
    let Some(result) = (unsafe { parsed_url(address, wide) }) else {
        unsafe { std::ptr::addr_of_mut!((*output).protocol).write_unaligned(0) };
        return 0x8004_1001u32 as i32;
    };
    unsafe { output.write_unaligned(result) };
    0
}

pub unsafe extern "win64" fn ParseURLW(url: *const u16, output: *mut ParsedUrl) -> i32 {
    unsafe { parse_url(url as usize, output, true) }
}

pub unsafe extern "win64" fn ParseURLA(url: *const u8, output: *mut ParsedUrl) -> i32 {
    unsafe { parse_url(url as usize, output, false) }
}

pub unsafe fn parse_url_x86(address: u32, output: *mut u32, wide: bool) -> i32 {
    if output.is_null() || address == 0 || unsafe { output.read_unaligned() } != 24 {
        return 0x8007_0057u32 as i32;
    }
    let Some(parsed) = (unsafe { parsed_url(address as usize, wide) }) else {
        unsafe { output.add(1).write_unaligned(0) };
        return 0x8004_1001u32 as i32;
    };
    let fields = [24, address, parsed.protocol_len, parsed.suffix as u32, parsed.suffix_len, parsed.scheme];
    unsafe { output.cast::<[u32; 6]>().write_unaligned(fields) };
    0
}

pub(crate) fn url_from_path(path: &str) -> (String, i32) {
    if url_scheme(path).is_some() {
        return (path.to_owned(), 1); // S_FALSE, already a URL.
    }
    let normalized = path.replace('\\', "/");
    let mut url = String::from("file:");
    if normalized.as_bytes().get(1) == Some(&b':') && normalized.as_bytes()[0].is_ascii_alphabetic() {
        url.push_str("///");
    } else if normalized.starts_with('/') && !normalized.starts_with("//") {
        url.push_str("//");
    }
    for byte in normalized.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&byte) {
            url.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(url, "%{byte:02X}");
        }
    }
    (url, 0)
}

#[cfg(test)]
#[test]
fn parse_url_preserves_borrowed_guest_pointers_and_units() {
    let input: Vec<u16> = "FiLe:😀\0".encode_utf16().collect();
    let mut result = ParsedUrl { size: 40, ..ParsedUrl::default() };
    assert_eq!(unsafe { ParseURLW(input.as_ptr(), &mut result) }, 0);
    assert_eq!(result.protocol, input.as_ptr() as usize);
    assert_eq!(result.protocol_len, 4);
    assert_eq!(result.suffix, unsafe { input.as_ptr().add(5) } as usize);
    assert_eq!((result.suffix_len, result.scheme), (2, 9));
    assert_eq!(unsafe { PathIsURLA(c"C:\\folder".as_ptr().cast()) }, 0);
    assert_eq!(unsafe { PathIsURLA(c"custom:".as_ptr().cast()) }, 1);
    assert_eq!(unsafe { ParseURLA(c"C:\\folder".as_ptr().cast(), &mut result) }, 0x8004_1001u32 as i32);
    assert_eq!(result.protocol, 0);
}

fn percent_byte(input: &[u16]) -> Option<u8> {
    let [0x25, high, low, ..] = input else { return None };
    let digit = |unit| char::from_u32(u32::from(unit))?.to_digit(16);
    Some((digit(*high)? * 16 + digit(*low)?) as u8)
}

fn unescape_url(mut input: &[u16], flags: u32, wide: bool) -> Vec<u16> {
    const AS_UTF8: u32 = 0x0004_0000;
    const KEEP_EXTRA_INFO: u32 = 0x0200_0000;
    let mut decoded = Vec::with_capacity(input.len());
    while let Some((&first, tail)) = input.split_first() {
        if flags & KEEP_EXTRA_INFO != 0 && matches!(first, 0x23 | 0x3f) {
            decoded.extend_from_slice(input);
            break;
        }
        if let Some(byte) = percent_byte(input) {
            input = &input[3..];
            if wide && flags & AS_UTF8 != 0 && byte >= 128 {
                let mut bytes = [byte, 0, 0, 0];
                let width = match byte {
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => 1,
                };
                let mut count = 1;
                while count < width {
                    let Some(next @ 0x80..=0xbf) = percent_byte(input) else { break };
                    bytes[count] = next;
                    input = &input[3..];
                    count += 1;
                }
                decoded.extend(String::from_utf8_lossy(&bytes[..count]).encode_utf16());
            } else {
                decoded.push(u16::from(byte));
            }
        } else {
            decoded.push(first);
            input = tail;
        }
    }
    decoded
}

const URL_UNESCAPE_INPLACE: u32 = 0x0010_0000;

unsafe fn finish_unescape<T: Copy + Default>(
    source: *mut T, output: *mut T, length: *mut u32, flags: u32, value: &[T],
) -> i32 {
    if flags & URL_UNESCAPE_INPLACE != 0 {
        for (index, unit) in value.iter().copied().chain([T::default()]).enumerate() {
            unsafe { source.add(index).write_unaligned(unit) };
        }
        0
    } else {
        unsafe { write_path_url(value, output, length, 0) }
    }
}

pub unsafe extern "win64" fn UrlUnescapeW(
    url: *mut u16, output: *mut u16, length: *mut u32, flags: u32,
) -> i32 {
    if url.is_null() || flags & URL_UNESCAPE_INPLACE == 0 && (output.is_null() || length.is_null()) {
        return 0x8007_0057u32 as i32;
    }
    let input: Vec<_> = (0..).map(|index| unsafe { url.add(index).read_unaligned() })
        .take_while(|&unit| unit != 0).collect();
    let decoded = unescape_url(&input, flags, true);
    unsafe { finish_unescape(url, output, length, flags, &decoded) }
}

pub unsafe extern "win64" fn UrlUnescapeA(
    url: *mut u8, output: *mut u8, length: *mut u32, flags: u32,
) -> i32 {
    if url.is_null() || flags & URL_UNESCAPE_INPLACE == 0 && (output.is_null() || length.is_null()) {
        return 0x8007_0057u32 as i32;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(url.cast()) }.to_bytes();
    let input: Vec<_> = bytes.iter().copied().map(u16::from).collect();
    let decoded: Vec<_> = unescape_url(&input, flags, false).into_iter().map(|unit| unit as u8).collect();
    unsafe { finish_unescape(url, output, length, flags, &decoded) }
}

#[cfg(test)]
#[test]
fn url_unescape_decodes_utf8_in_place_and_can_preserve_the_query() {
    let mut input: Vec<_> = "x%F0%9F%98%80?x=%20\0".encode_utf16().collect();
    let flags = URL_UNESCAPE_INPLACE | 0x0004_0000 | 0x0200_0000;
    assert_eq!(unsafe { UrlUnescapeW(input.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), flags) }, 0);
    assert_eq!(unsafe { mead_rt::wide_to_string(input.as_ptr()) }.as_deref(), Some("x😀?x=%20"));
    let mut input = *b"a%20b%GG\0";
    let mut output = [0; 8];
    let mut size = 1;
    assert_eq!(unsafe { UrlUnescapeA(input.as_mut_ptr(), output.as_mut_ptr(), &mut size, 0) }, 0x8000_4003u32 as i32);
    assert_eq!(size, 7);
    assert_eq!(unsafe { UrlUnescapeA(input.as_mut_ptr(), output.as_mut_ptr(), &mut size, 0) }, 0);
    assert_eq!(&output[..7], b"a b%GG\0");
}

unsafe fn write_path_url<T: Copy + Default>(value: &[T], output: *mut T, length: *mut u32, status: i32) -> i32 {
    let capacity = unsafe { length.read_unaligned() } as usize;
    let Ok(required) = u32::try_from(value.len().saturating_add(1)) else { return 0x8007_0057u32 as i32 };
    if capacity < required as usize {
        unsafe { length.write_unaligned(required) };
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    for (index, unit) in value.iter().copied().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    unsafe {
        output.add(value.len()).write_unaligned(T::default());
        length.write_unaligned(required - 1);
    }
    status
}

fn escape_url(input: &str, flags: u32) -> String {
    use std::fmt::Write;

    let spaces_only = flags & 0x0400_0000 != 0;
    let component = !spaces_only && flags & 0x0008_0000 != 0;
    let segment = !spaces_only && flags & 0x0000_2000 != 0;
    let utf8 = !spaces_only && flags & 0x0004_0000 != 0;
    let escape_percent = flags & 0x0000_1000 != 0;
    let parsed = url_scheme(input).filter(|_| !segment && !component && !spaces_only);
    let scheme_is = |name: &str| parsed.is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(name));
    let file = scheme_is("file");
    let mail = scheme_is("mailto");
    let web = scheme_is("http") || scheme_is("https");
    let escape_slash = segment || mail || parsed.is_some_and(|(_, suffix)| {
        !file && !suffix.starts_with('/') && !(web && suffix.starts_with('\\'))
    });
    let mut result = String::with_capacity(input.len());
    let mut body = input;
    if file {
        let (scheme, suffix) = parsed.unwrap();
        result.push_str(scheme);
        result.push(':');
        body = suffix.trim_start_matches(['/', '\\']);
        let slashes = suffix.len() - body.len();
        if slashes == 2 && body.get(..9).is_some_and(|prefix| prefix.eq_ignore_ascii_case("localhost"))
            && body[9..].starts_with(['/', '\\'])
        {
            result.push_str("///");
            body = &body[10..];
        } else {
            result.push_str(match slashes {
                0 => "",
                1 | 3 => "///",
                _ => "//",
            });
        }
    }
    for (position, mut ch) in body.char_indices() {
        if !segment && !component && !spaces_only && !mail && (ch == '?' || ch == '#' && !file) {
            result.push_str(&body[position..]);
            break;
        }
        if (file || web) && ch == '\\' {
            ch = '/';
        }
        let escape = if spaces_only {
            ch == ' '
        } else if component && ch.is_ascii() {
            !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '.' | '_' | '~')
        } else {
            ch.is_ascii_control() || ('\u{7f}'..='\u{ff}').contains(&ch)
                || utf8 && !ch.is_ascii()
                || " <>\"{}|\\^[]`&".contains(ch)
                || ch == '%' && escape_percent
                || ch == '/' && escape_slash
                || ch == '?' && (segment || mail)
                || ch == '#' && (segment || mail || file)
        };
        if !escape {
            result.push(ch);
        } else if utf8 {
            let mut buffer = [0; 4];
            for byte in ch.encode_utf8(&mut buffer).bytes() {
                let _ = write!(result, "%{byte:02X}");
            }
        } else {
            let _ = write!(result, "%{:02X}", ch as u32);
        }
    }
    result
}

pub unsafe extern "win64" fn UrlEscapeW(url: *const u16, output: *mut u16, length: *mut u32, flags: u32) -> i32 {
    if output.is_null() || length.is_null() || unsafe { length.read_unaligned() } == 0 {
        return 0x8007_0057u32 as i32;
    }
    let Some(url) = (unsafe { read_url_text(url as usize, true) }) else { return 0x8007_0057u32 as i32 };
    let escaped: Vec<_> = escape_url(&url, flags).encode_utf16().collect();
    unsafe { write_path_url(&escaped, output, length, 0) }
}

pub unsafe extern "win64" fn UrlEscapeA(url: *const u8, output: *mut u8, length: *mut u32, flags: u32) -> i32 {
    if output.is_null() || length.is_null() || unsafe { length.read_unaligned() } == 0 {
        return 0x8007_0057u32 as i32;
    }
    let Some(url) = (unsafe { read_url_text(url as usize, false) }) else { return 0x8007_0057u32 as i32 };
    let escaped: Vec<_> = escape_url(&url, flags).chars().map(|ch| ch as u8).collect();
    unsafe { write_path_url(&escaped, output, length, 0) }
}

#[cfg(test)]
#[test]
fn url_escape_handles_segments_utf8_and_query_boundaries() {
    assert_eq!(escape_url("https://host/a b?x=a b", 0), "https://host/a%20b?x=a b");
    assert_eq!(escape_url("file://localhost/C:/a#b", 0), "file:///C:/a%23b");
    assert_eq!(escape_url("a/b?c#d%", 0x3000), "a%2Fb%3Fc%23d%25");
    assert_eq!(escape_url("😀/a", 0x000c_0000), "%F0%9F%98%80%2Fa");
    assert_eq!(escape_url("a?x=a b%", 0x0400_1000), "a?x=a%20b%");
}

pub unsafe extern "win64" fn UrlCreateFromPathW(
    path: *const u16, output: *mut u16, length: *mut u32, reserved: u32,
) -> i32 {
    if path.is_null() || output.is_null() || length.is_null() || reserved != 0 {
        return 0x8007_0057u32 as i32;
    }
    let (url, status) = url_from_path(&unsafe { mead_rt::wide_to_string(path) }.unwrap_or_default());
    let units: Vec<_> = url.encode_utf16().collect();
    unsafe { write_path_url(&units, output, length, status) }
}

pub unsafe extern "win64" fn UrlCreateFromPathA(
    path: *const u8, output: *mut u8, length: *mut u32, reserved: u32,
) -> i32 {
    if path.is_null() || output.is_null() || length.is_null() || reserved != 0 {
        return 0x8007_0057u32 as i32;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let path: String = bytes.iter().copied().map(char::from).collect();
    let (url, status) = url_from_path(&path);
    let bytes: Vec<_> = url.chars().map(|ch| u8::try_from(ch).unwrap_or(b'?')).collect();
    unsafe { write_path_url(&bytes, output, length, status) }
}

pub fn path_from_file_url(url: &str) -> Option<String> {
    let (scheme, tail) = url.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let normalized = tail.replace('/', "\\");
    let body = normalized.trim_start_matches('\\');
    let slashes = normalized.len() - body.len();
    let drive = |value: &str| {
        matches!(value.as_bytes(), [letter, b':' | b'|', ..] if letter.is_ascii_alphabetic())
    };
    let mut path = match slashes {
        0 => body.to_owned(),
        1 | 3 if drive(body) => body.to_owned(),
        1 | 3 => format!("\\{body}"),
        2 if drive(body) => body.to_owned(),
        2 => {
            if let Some((authority, rest)) = body.split_once('\\') {
                if authority.eq_ignore_ascii_case("localhost") {
                    rest.to_owned()
                } else if drive(rest) {
                    format!("\\\\{authority}{rest}")
                } else {
                    format!("\\\\{body}")
                }
            } else {
                format!("\\\\{body}")
            }
        }
        4 if drive(body) => body.to_owned(),
        _ => format!("\\\\{body}"),
    };
    if drive(&path) && path.as_bytes()[1] == b'|' {
        path.replace_range(1..2, ":");
    }
    if slashes == 4 || (slashes == 2 && drive(body)) {
        return Some(path); // These legacy forms are already unescaped.
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (char::from(bytes[i + 1]).to_digit(16), char::from(bytes[i + 2]).to_digit(16)) {
                let byte = (high * 16 + low) as u8;
                if byte == 0 {
                    return None;
                }
                decoded.push(byte);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    Some(String::from_utf8(decoded).unwrap_or_else(|error| {
        error.into_bytes().into_iter().map(char::from).collect()
    }))
}

pub unsafe extern "win64" fn PathCreateFromUrlW(
    url: *const u16, output: *mut u16, length: *mut u32, _: u32,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if output.is_null() || length.is_null() || unsafe { length.read_unaligned() } == 0 {
        return INVALID;
    }
    let Some(path) = unsafe { mead_rt::wide_to_string(url) }.and_then(|url| path_from_file_url(&url)) else {
        return INVALID;
    };
    let units: Vec<_> = path.encode_utf16().collect();
    unsafe { write_path_url(&units, output, length, 0) }
}

pub unsafe extern "win64" fn PathCreateFromUrlA(
    url: *const u8, output: *mut u8, length: *mut u32, _: u32,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if url.is_null() || output.is_null() || length.is_null() || unsafe { length.read_unaligned() } == 0 {
        return INVALID;
    }
    let url: String = unsafe { std::ffi::CStr::from_ptr(url.cast()) }.to_bytes()
        .iter().copied().map(char::from).collect();
    let Some(path) = path_from_file_url(&url) else { return INVALID };
    let bytes: Vec<_> = path.chars().map(|ch| u8::try_from(ch).unwrap_or(b'?')).collect();
    unsafe { write_path_url(&bytes, output, length, 0) }
}

pub unsafe extern "win64" fn PathCreateFromUrlAlloc(
    url: *const u16, output: *mut *mut u16, _: u32,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(std::ptr::null_mut()) };
    let Some(path) = unsafe { mead_rt::wide_to_string(url) }.and_then(|url| path_from_file_url(&url)) else {
        return INVALID;
    };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    let address = crate::kernel32::LocalAlloc(0, std::mem::size_of_val(units.as_slice())) as *mut u16;
    if address.is_null() {
        return 0x8007_000eu32 as i32; // E_OUTOFMEMORY
    }
    unsafe {
        address.copy_from_nonoverlapping(units.as_ptr(), units.len());
        output.write_unaligned(address);
    }
    0
}

#[cfg(test)]
#[test]
fn path_create_from_url_round_trips_windows_paths() {
    for path in [r"C:\Données\100% #.txt", r"\\server\share\foo bar", r"\folder\a", r"relative\file"] {
        assert_eq!(path_from_file_url(&url_from_path(path).0).as_deref(), Some(path));
    }
    assert_eq!(path_from_file_url("FILE://localhost/c|/a%2fb").as_deref(), Some(r"c:\a/b"));
    assert_eq!(path_from_file_url("file://c:/a%20b").as_deref(), Some(r"c:\a%20b"));
    assert!(path_from_file_url("https://example.com/a").is_none());
    assert!(path_from_file_url("file:///C:/a%00b").is_none());
    let mut buffer = [0u8; 16];
    let mut size = 1;
    let url = c"file:///C:/a%20b";
    let convert = |buffer: &mut [u8], size: &mut u32| unsafe {
        PathCreateFromUrlA(url.as_ptr().cast(), buffer.as_mut_ptr(), size, 0)
    };
    assert_eq!(convert(&mut buffer, &mut size), 0x8000_4003u32 as i32);
    assert_eq!(size, 7);
    assert_eq!(convert(&mut buffer, &mut size), 0);
    assert_eq!(&buffer[..7], b"C:\\a b\0");
    assert_eq!(size, 6);

    let wide: Vec<_> = "file:///C:/a%20b\0".encode_utf16().collect();
    let mut allocated = std::ptr::null_mut();
    assert_eq!(unsafe { PathCreateFromUrlAlloc(wide.as_ptr(), &mut allocated, 0) }, 0);
    assert_eq!(unsafe { mead_rt::wide_to_string(allocated) }.as_deref(), Some(r"C:\a b"));
    assert_eq!(crate::kernel32::LocalFree(allocated as usize), 0);
}

fn shell_time_interval_text(milliseconds: u32, digits: i32) -> String {
    use std::fmt::Write;

    let seconds = (u64::from(milliseconds) + 500) / 1000;
    let mut digits = if digits < 0 { usize::MAX } else { digits as usize };
    let mut text = String::new();
    for (value, unit) in [(seconds / 3600, "hr"), (seconds / 60 % 60, "min"), (seconds % 60, "sec")] {
        if digits == 0 {
            break;
        }
        if value == 0 && unit != "sec" {
            continue;
        }
        let number = value.to_string();
        let shown = digits.min(number.len());
        let zeros = number.len() - shown;
        write!(&mut text, " {}{:0<zeros$} {unit}", &number[..shown], "").unwrap();
        digits -= shown;
    }
    text
}

pub unsafe extern "win64" fn StrFromTimeIntervalW(
    output: *mut u16, capacity: u32, milliseconds: u32, digits: i32,
) -> i32 {
    if output.is_null() || capacity == 0 {
        return 0;
    }
    let text = shell_time_interval_text(milliseconds, digits);
    let length = text.len().min(capacity as usize - 1);
    for (index, unit) in text.encode_utf16().take(length).chain([0]).enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    length as i32
}

pub unsafe extern "win64" fn StrFromTimeIntervalA(
    output: *mut u8, capacity: u32, milliseconds: u32, digits: i32,
) -> i32 {
    let text = shell_time_interval_text(milliseconds, digits);
    if output.is_null() || text.len() >= capacity as usize {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), output, text.len());
        output.add(text.len()).write(0);
    }
    text.len() as i32
}

#[test]
fn shell_time_interval_respects_digit_budget_and_rounds_milliseconds() {
    let mut wide = [0; 32];
    let mut ansi = [0; 32];
    unsafe {
        assert_eq!(StrFromTimeIntervalW(wide.as_mut_ptr(), 32, 1_000_000, 1), 7);
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(" 10 min"));
        assert_eq!(StrFromTimeIntervalW(wide.as_mut_ptr(), 6, 3999997, 3), 5);
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(" 1 hr"));
        assert_eq!(StrFromTimeIntervalA(ansi.as_mut_ptr(), 32, 59_500, 3), 12);
        assert_eq!(&ansi[..13], b" 1 min 0 sec\0");
    }
}

fn shell_kilobyte_text(bytes: i64) -> String {
    // Round toward positive infinity without overflowing the byte count.
    let total = bytes.div_euclid(1024) + i64::from(bytes.rem_euclid(1024) != 0);
    let digits = total.unsigned_abs().to_string();
    let mut text = String::new();
    if total < 0 {
        text.push('-');
    }
    for (index, digit) in digits.bytes().enumerate() {
        if index != 0 && (digits.len() - index) % 3 == 0 {
            text.push(',');
        }
        text.push(char::from(digit));
    }
    text
}

pub unsafe extern "win64" fn StrFormatKBSizeA(bytes: i64, output: *mut u8, capacity: u32) -> *mut u8 {
    let mut text = shell_kilobyte_text(bytes);
    text.push_str(" KB\0");
    if output.is_null() || (capacity as usize) < text.len() {
        return std::ptr::null_mut();
    }
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), output, text.len()) };
    output
}

pub unsafe extern "win64" fn StrFormatKBSizeW(bytes: i64, output: *mut u16, capacity: u32) -> *mut u16 {
    let text = shell_kilobyte_text(bytes);
    if output.is_null() || (capacity as usize) <= text.len() {
        return std::ptr::null_mut();
    }
    let suffix_fits = (capacity as usize) >= text.len() + 4;
    let suffix = if suffix_fits { " KB" } else { "" };
    for (index, unit) in text.encode_utf16().chain(suffix.encode_utf16()).chain([0]).enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    if suffix_fits { output } else { std::ptr::null_mut() }
}

#[test]
fn shell_kilobyte_format_rounds_up_and_groups_digits() {
    let mut ansi = [0u8; 16];
    let mut wide = [0u16; 16];
    unsafe {
        assert_eq!(StrFormatKBSizeA(1025, ansi.as_mut_ptr(), 16), ansi.as_mut_ptr());
        assert_eq!(&ansi[..5], b"2 KB\0");
        assert_eq!(StrFormatKBSizeW(1_024_000, wide.as_mut_ptr(), 16), wide.as_mut_ptr());
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some("1,000 KB"));
        assert!(StrFormatKBSizeW(1_024_000, wide.as_mut_ptr(), 6).is_null());
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some("1,000"));
        assert!(StrFormatKBSizeA(i64::MAX, ansi.as_mut_ptr(), 16).is_null());
    }
}

fn shell_byte_size_text(bytes: i64, round: bool) -> (String, &'static str) {
    if bytes < 1024 {
        return (bytes.to_string(), " bytes");
    }
    let bytes = bytes as u128;
    let mut scale = 1024u128;
    for suffix in [" KB", " MB", " GB", " TB", " PB", " EB"] {
        if bytes < 1000 * scale || suffix == " EB" {
            let decimals = if bytes < 10 * scale || suffix == " EB" { 2 }
                else if bytes < 100 * scale { 1 } else { 0 };
            let factor = 10u128.pow(decimals);
            let scaled = (bytes * factor + if round { scale / 2 } else { 0 }) / scale;
            let whole = scaled / factor;
            let number = if decimals == 0 { whole.to_string() } else {
                format!("{whole}.{:0width$}", scaled % factor, width = decimals as usize)
            };
            return (number, suffix);
        }
        scale *= 1024;
    }
    unreachable!()
}

pub unsafe extern "win64" fn StrFormatByteSizeEx(
    bytes: i64, flags: u32, output: *mut u16, capacity: u32,
) -> i32 {
    if output.is_null() || capacity == 0 || !matches!(flags, 1 | 2) {
        return 0x8007_0057u32 as i32;
    }
    let (number, suffix) = shell_byte_size_text(bytes, flags == 1);
    if bytes >= 1024 && capacity as usize <= number.len() {
        return 0x8000_4005u32 as i32;
    }
    for (index, unit) in number.encode_utf16().chain(suffix.encode_utf16())
        .take(capacity as usize - 1).chain([0]).enumerate()
    {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    0
}

pub unsafe extern "win64" fn StrFormatByteSizeW(
    bytes: i64, output: *mut u16, capacity: u32,
) -> *mut u16 {
    if !output.is_null() && capacity != 0
        && unsafe { StrFormatByteSizeEx(bytes, 2, output, capacity) } < 0
    {
        return std::ptr::null_mut();
    }
    output
}

pub unsafe extern "win64" fn StrFormatByteSize64A(
    bytes: i64, output: *mut u8, capacity: u32,
) -> *mut u8 {
    if !output.is_null() {
        let (mut number, suffix) = shell_byte_size_text(bytes, false);
        number.push_str(suffix);
        if (capacity as usize) > number.len() {
            unsafe {
                std::ptr::copy_nonoverlapping(number.as_ptr(), output, number.len());
                output.add(number.len()).write(0);
            }
        }
    }
    output
}

pub unsafe extern "win64" fn StrFormatByteSizeA(
    bytes: u32, output: *mut u8, capacity: u32,
) -> *mut u8 {
    unsafe { StrFormatByteSize64A(i64::from(bytes), output, capacity) }
}

#[test]
fn shell_byte_size_format_uses_windows_thresholds_and_rounding() {
    let mut output = [0u16; 32];
    unsafe {
        for (bytes, expected) in [(309, "309 bytes"), (10191, "9.95 KB"), (100353, "98.0 KB"), (1046862, "0.99 MB")] {
            assert_eq!(StrFormatByteSizeW(bytes, output.as_mut_ptr(), 32), output.as_mut_ptr());
            assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some(expected));
        }
        assert_eq!(StrFormatByteSizeEx(1023 * 10, 1, output.as_mut_ptr(), 32), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some("9.99 KB"));
        assert_eq!(StrFormatByteSizeEx(10239, 1, output.as_mut_ptr(), 32), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some("10.00 KB"));
    }
}

unsafe fn shell_copy_terminated<T: Copy + Default + PartialEq>(
    destination: *mut T, source: *const T, capacity: usize,
) -> usize {
    let length = (0..capacity - 1)
        .take_while(|&i| unsafe { source.add(i).read_unaligned() } != T::default())
        .count();
    unsafe {
        std::ptr::copy(source.cast::<u8>(), destination.cast::<u8>(), length * std::mem::size_of::<T>());
        destination.add(length).write_unaligned(T::default());
    }
    length
}

unsafe fn shell_copy_next<T: Copy + Default + PartialEq>(
    destination: *mut T, source: *const T, capacity: i32,
) -> *mut T {
    if destination.is_null() || source.is_null() || capacity <= 0 {
        return destination;
    }
    let length = unsafe { shell_copy_terminated(destination, source, capacity as usize) };
    unsafe { destination.add(length) }
}

pub unsafe extern "win64" fn StrCpyNXA(
    destination: *mut u8, source: *const u8, capacity: i32,
) -> *mut u8 {
    unsafe { shell_copy_next(destination, source, capacity) }
}

pub unsafe extern "win64" fn StrCpyNXW(
    destination: *mut u16, source: *const u16, capacity: i32,
) -> *mut u16 {
    unsafe { shell_copy_next(destination, source, capacity) }
}

pub unsafe extern "win64" fn StrCpyNW(
    destination: *mut u16, source: *const u16, capacity: i32,
) -> *mut u16 {
    if !destination.is_null() && capacity != 0 {
        if source.is_null() || capacity < 0 {
            unsafe { destination.write_unaligned(0) };
        } else {
            unsafe { shell_copy_terminated(destination, source, capacity as usize) };
        }
    }
    destination
}

#[test]
fn shell_copy_returns_the_documented_pointer_and_respects_capacity() {
    let mut ansi = [0xff; 4];
    let mut wide = [0xffff; 4];
    unsafe {
        assert_eq!(StrCpyNXA(ansi.as_mut_ptr(), c"abcd".as_ptr().cast(), 3), ansi.as_mut_ptr().add(2));
        assert_eq!(ansi, [97, 98, 0, 0xff]);
        assert_eq!(StrCpyNXW(wide.as_mut_ptr(), [88, 0].as_ptr(), 3), wide.as_mut_ptr().add(1));
        assert_eq!(wide, [88, 0, 0xffff, 0xffff]);
        assert_eq!(StrCpyNW(wide.as_mut_ptr(), std::ptr::null(), 0), wide.as_mut_ptr());
        assert_eq!(wide[0], 88);
        assert_eq!(StrCpyNW(wide.as_mut_ptr(), std::ptr::null(), 3), wide.as_mut_ptr());
        assert_eq!(wide[0], 0);
    }
}

pub unsafe extern "win64" fn StrCatW(destination: *mut u16, source: *const u16) -> *mut u16 {
    if !destination.is_null() && !source.is_null() {
        unsafe { crate::kernel32::lstrcatW(destination, source) };
    }
    destination
}

pub unsafe extern "win64" fn StrCpyW(destination: *mut u16, source: *const u16) -> *mut u16 {
    if !destination.is_null() && !source.is_null() {
        unsafe { crate::kernel32::lstrcpyW(destination, source) };
    }
    destination
}

pub unsafe extern "win64" fn StrNCatA(destination: *mut u8, source: *const u8, count: i32) -> *mut u8 {
    if !destination.is_null() && !source.is_null() && count > 0 {
        let len = unsafe { std::ffi::CStr::from_ptr(destination.cast()) }.to_bytes().len();
        unsafe { shell_copy_terminated(destination.add(len), source, count as usize) };
    }
    destination
}

pub unsafe extern "win64" fn StrNCatW(destination: *mut u16, source: *const u16, count: i32) -> *mut u16 {
    if !destination.is_null() && count != 0 {
        let len = unsafe { crate::kernel32::lstrlenW(destination) } as usize;
        unsafe { StrCpyNW(destination.add(len), source, count) };
    }
    destination
}

#[test]
fn shell_ncat_counts_only_the_appended_part() {
    let mut ansi = *b"abc\0____";
    let mut wide = [0; 8];
    unsafe {
        assert_eq!(StrNCatA(ansi.as_mut_ptr(), c"def".as_ptr().cast(), 3), ansi.as_mut_ptr());
        assert_eq!(&ansi, b"abcde\0__");
        assert_eq!(StrCpyW(wide.as_mut_ptr(), [65, 0].as_ptr()), wide.as_mut_ptr());
        assert_eq!(StrCatW(wide.as_mut_ptr(), [66, 67, 0].as_ptr()), wide.as_mut_ptr());
        assert_eq!(StrNCatW(wide.as_mut_ptr(), [68, 69, 70, 0].as_ptr(), 2), wide.as_mut_ptr());
        assert_eq!(&wide[..5], &[65, 66, 67, 68, 0]);
    }
}

unsafe fn shell_cat_buffer<T: Copy + Default + PartialEq>(
    destination: *mut T, source: *const T, capacity: i32,
) -> *mut T {
    if !destination.is_null() && !source.is_null() && capacity > 0 {
        let capacity = capacity as usize;
        if let Some(end) = (0..capacity)
            .find(|&i| unsafe { destination.add(i).read_unaligned() } == T::default())
        {
            unsafe { shell_copy_terminated(destination.add(end), source, capacity - end) };
        }
    }
    destination
}

pub unsafe extern "win64" fn StrCatBuffA(
    destination: *mut u8, source: *const u8, capacity: i32,
) -> *mut u8 {
    unsafe { shell_cat_buffer(destination, source, capacity) }
}

pub unsafe extern "win64" fn StrCatBuffW(
    destination: *mut u16, source: *const u16, capacity: i32,
) -> *mut u16 {
    unsafe { shell_cat_buffer(destination, source, capacity) }
}

pub unsafe extern "win64" fn StrCatChainW(
    destination: *mut u16, capacity: u32, mut offset: u32, source: *const u16,
) -> u32 {
    if offset == u32::MAX {
        offset = unsafe { crate::kernel32::lstrlenW(destination) } as u32;
    }
    if capacity != 0 && offset == capacity {
        offset -= 1;
    }
    if !destination.is_null() && !source.is_null() && offset < capacity {
        offset += unsafe {
            shell_copy_terminated(destination.add(offset as usize), source, (capacity - offset) as usize)
        } as u32;
    }
    offset
}

#[test]
fn shell_cat_respects_capacity_and_chain_offset() {
    let mut ansi = *b"a\0___";
    let mut wide = [65, 0, 0, 0, 0xeeee];
    unsafe {
        assert_eq!(StrCatBuffA(ansi.as_mut_ptr(), c"bcdef".as_ptr().cast(), 4), ansi.as_mut_ptr());
        assert_eq!(&ansi, b"abc\0_");
        assert_eq!(StrCatBuffW(wide.as_mut_ptr(), [66, 67, 0].as_ptr(), 3), wide.as_mut_ptr());
        assert_eq!(wide, [65, 66, 0, 0, 0xeeee]);
        assert_eq!(StrCatChainW(wide.as_mut_ptr(), 4, u32::MAX, [67, 68, 0].as_ptr()), 3);
        assert_eq!(wide, [65, 66, 67, 0, 0xeeee]);
        assert_eq!(StrCatChainW(wide.as_mut_ptr(), 4, 4, [68, 0].as_ptr()), 3);
    }
}

fn shell_ansi_character_width(page: u32, tail: &[u8]) -> usize {
    if page == 65001 {
        let width = match tail[0] {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        if tail.get(..width).is_some_and(|bytes| std::str::from_utf8(bytes).is_ok()) {
            width
        } else {
            1
        }
    } else if tail.len() > 1 && crate::kernel32::IsDBCSLeadByteEx(page, tail[0]) != 0 {
        2
    } else {
        1
    }
}

unsafe fn truncate_shell_string(buffer: *mut u8, size: u32, page: u32) -> u32 {
    if buffer.is_null() || size == 0 {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer, size as usize) };
    let mut offset = 0;
    while offset < bytes.len() {
        let tail = &bytes[offset..];
        let incomplete = if page == 65001 && tail.len() < 4 {
            std::str::from_utf8(tail).is_err_and(|error| {
                error.valid_up_to() == 0 && error.error_len().is_none()
            })
        } else {
            tail.len() == 1 && crate::kernel32::IsDBCSLeadByteEx(page, tail[0]) != 0
        };
        if incomplete {
            unsafe { buffer.add(offset).write(0) };
            return offset as u32;
        }
        offset += shell_ansi_character_width(page, tail);
    }
    size
}

pub unsafe extern "win64" fn SHTruncateString(buffer: *mut u8, size: u32) -> u32 {
    unsafe { truncate_shell_string(buffer, size, crate::kernel32::GetACP()) }
}

#[test]
fn shell_truncate_string_removes_only_incomplete_final_characters() {
    let mut utf8 = [b'a', 0xe2, 0x82, 0xac];
    let mut dbcs = [0x81, 0x81, 0x81, 0x40];
    unsafe {
        assert_eq!(SHTruncateString(utf8.as_mut_ptr(), 4), 4);
        assert_eq!(SHTruncateString(utf8.as_mut_ptr(), 3), 1);
        assert_eq!(utf8, [b'a', 0, 0x82, 0xac]);
        assert_eq!(truncate_shell_string(dbcs.as_mut_ptr(), 2, 932), 2);
        assert_eq!(truncate_shell_string(dbcs.as_mut_ptr(), 3, 932), 2);
        assert_eq!(dbcs, [0x81, 0x81, 0, 0x40]);
        assert_eq!(SHTruncateString(std::ptr::null_mut(), 10), 0);
    }
}

unsafe fn find_shell_ansi_string(
    source: *const u8, needle: *const u8, starts: usize, ignore_case: bool, reverse: bool,
) -> *mut u8 {
    if source.is_null() || needle.is_null() {
        return std::ptr::null_mut();
    }
    let source_bytes = unsafe { std::ffi::CStr::from_ptr(source.cast()) }.to_bytes();
    let needle_bytes = unsafe { std::ffi::CStr::from_ptr(needle.cast()) }.to_bytes();
    if needle_bytes.is_empty() || needle_bytes.len() > source_bytes.len() {
        return std::ptr::null_mut();
    }
    let page = crate::kernel32::GetACP();
    let folded = if ignore_case {
        let (decoded, invalid) = crate::kernel32::decode_code_page(needle_bytes, page);
        (!invalid).then(|| decoded.to_lowercase())
    } else {
        None
    };
    let mut found = std::ptr::null_mut();
    let mut offset = 0;
    while offset < starts && offset <= source_bytes.len() - needle_bytes.len() {
        let tail = &source_bytes[offset..];
        let candidate = &tail[..needle_bytes.len()];
        if candidate == needle_bytes || folded.as_ref().is_some_and(|expected| {
            let (decoded, invalid) = crate::kernel32::decode_code_page(candidate, page);
            !invalid && decoded.to_lowercase() == *expected
        }) {
            found = unsafe { source.add(offset).cast_mut() };
            if !reverse {
                break;
            }
        }
        let width = shell_ansi_character_width(page, tail);
        offset += width;
    }
    found
}

pub unsafe extern "win64" fn StrStrA(source: *const u8, needle: *const u8) -> *mut u8 {
    unsafe { find_shell_ansi_string(source, needle, usize::MAX, false, false) }
}

pub unsafe extern "win64" fn StrStrIA(source: *const u8, needle: *const u8) -> *mut u8 {
    unsafe { find_shell_ansi_string(source, needle, usize::MAX, true, false) }
}

pub unsafe extern "win64" fn StrRStrIA(
    source: *const u8, end: *const u8, needle: *const u8,
) -> *mut u8 {
    let starts = if end.is_null() { usize::MAX } else { (end as usize).saturating_sub(source as usize) };
    unsafe { find_shell_ansi_string(source, needle, starts, true, true) }
}

#[test]
fn shell_ansi_search_preserves_byte_offsets_and_skips_utf8_continuations() {
    let source = c"é-ÉZ";
    let source = source.as_ptr().cast::<u8>();
    unsafe {
        assert_eq!(StrStrIA(source, c"éz".as_ptr().cast()), source.add(3).cast_mut());
        assert!(StrStrA(source, c"éz".as_ptr().cast()).is_null());
        assert!(StrStrA(source, [0xa9, 0].as_ptr()).is_null());
        assert!(StrStrIA(source, c"".as_ptr().cast()).is_null());
    }
}

/// Keep the span from the first non-trim character through the last one.
fn shell_trim_range(characters: impl Iterator<Item = (usize, usize, bool)>) -> (usize, usize) {
    let mut kept = characters.filter(|&(_, _, trim)| !trim);
    let Some((start, first_end, _)) = kept.next() else {
        return (0, 0);
    };
    (start, kept.last().map_or(first_end, |(_, end, _)| end))
}

unsafe fn finish_shell_trim<T: Copy + Default>(
    source: *mut T, original_len: usize, (start, end): (usize, usize),
) -> i32 {
    if start == 0 && end == original_len {
        return 0;
    }
    unsafe {
        std::ptr::copy(
            source.add(start).cast::<u8>(),
            source.cast::<u8>(),
            (end - start) * std::mem::size_of::<T>(),
        );
        source.add(end - start).write_unaligned(T::default());
    }
    1
}

fn shell_ansi_chunks(input: &[u8], page: u32) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut offset = 0;
    std::iter::from_fn(move || {
        let tail = input.get(offset..).filter(|tail| !tail.is_empty())?;
        let start = offset;
        offset += shell_ansi_character_width(page, tail);
        Some((start, offset))
    })
}

unsafe fn shell_ansi_span(
    source: *const u8, set: *const u8, accept: bool, ignore_case: bool,
) -> Option<usize> {
    if source.is_null() || set.is_null() {
        return None;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(source.cast()) }.to_bytes();
    let set = unsafe { std::ffi::CStr::from_ptr(set.cast()) }.to_bytes();
    let page = crate::kernel32::GetACP();
    let fold = |bytes: &[u8]| {
        let (text, invalid) = crate::kernel32::decode_code_page(bytes, page);
        (!invalid).then(|| text.to_lowercase())
    };
    let choices: Vec<_> = shell_ansi_chunks(set, page).map(|(start, end)| {
        let choice = &set[start..end];
        (choice, if ignore_case { fold(choice) } else { None })
    }).collect();
    let end = shell_ansi_chunks(bytes, page).find_map(|(start, end)| {
        let candidate = &bytes[start..end];
        let folded = if ignore_case { fold(candidate) } else { None };
        let contains = choices.iter().any(|(choice, expected)| {
            candidate == *choice || (folded.is_some() && folded == *expected)
        });
        (contains != accept).then_some(start)
    });
    Some(end.unwrap_or(bytes.len()))
}

unsafe fn shell_wide_span(
    source: *const u16, set: *const u16, accept: bool, ignore_case: bool,
) -> Option<usize> {
    if source.is_null() || set.is_null() {
        return None;
    }
    let fold = |unit| if ignore_case { crate::kernel32::ordinal_uppercase_unit(unit) } else { unit };
    let choices: Vec<_> = (0..).map(|i| unsafe { set.add(i).read_unaligned() })
        .take_while(|&unit| unit != 0).map(fold).collect();
    Some((0..).find(|&i| {
        let unit = unsafe { source.add(i).read_unaligned() };
        unit == 0 || choices.contains(&fold(unit)) != accept
    }).unwrap())
}

pub unsafe extern "win64" fn StrSpnA(source: *const u8, set: *const u8) -> i32 {
    unsafe { shell_ansi_span(source, set, true, false) }.unwrap_or(0) as i32
}

pub unsafe extern "win64" fn StrCSpnA(source: *const u8, set: *const u8) -> i32 {
    unsafe { shell_ansi_span(source, set, false, false) }.unwrap_or(0) as i32
}

pub unsafe extern "win64" fn StrCSpnIA(source: *const u8, set: *const u8) -> i32 {
    unsafe { shell_ansi_span(source, set, false, true) }.unwrap_or(0) as i32
}

pub unsafe extern "win64" fn StrSpnW(source: *const u16, set: *const u16) -> i32 {
    unsafe { shell_wide_span(source, set, true, false) }.unwrap_or(0) as i32
}

pub unsafe extern "win64" fn StrCSpnW(source: *const u16, set: *const u16) -> i32 {
    unsafe { shell_wide_span(source, set, false, false) }.unwrap_or(0) as i32
}

pub unsafe extern "win64" fn StrCSpnIW(source: *const u16, set: *const u16) -> i32 {
    unsafe { shell_wide_span(source, set, false, true) }.unwrap_or(0) as i32
}

pub unsafe extern "win64" fn StrPBrkA(source: *const u8, set: *const u8) -> *mut u8 {
    let Some(offset) = (unsafe { shell_ansi_span(source, set, false, false) }) else {
        return std::ptr::null_mut();
    };
    let pointer = unsafe { source.add(offset) };
    if unsafe { pointer.read_unaligned() } == 0 { std::ptr::null_mut() } else { pointer.cast_mut() }
}

pub unsafe extern "win64" fn StrPBrkW(source: *const u16, set: *const u16) -> *mut u16 {
    let Some(offset) = (unsafe { shell_wide_span(source, set, false, false) }) else {
        return std::ptr::null_mut();
    };
    let pointer = unsafe { source.add(offset) };
    if unsafe { pointer.read_unaligned() } == 0 { std::ptr::null_mut() } else { pointer.cast_mut() }
}

#[test]
fn shell_character_sets_count_bytes_and_wide_units() {
    let ansi = c"é-ab".as_ptr().cast::<u8>();
    let wide = [0x00c9, 45, 97, 98, 0];
    let wide = wide.as_ptr();
    unsafe {
        assert_eq!(StrSpnA(ansi, c"é-".as_ptr().cast()), 3);
        assert_eq!(StrCSpnA(ansi, c"a".as_ptr().cast()), 3);
        assert_eq!(StrCSpnIA(ansi, c"É".as_ptr().cast()), 0);
        assert_eq!(StrPBrkA(ansi, c"a".as_ptr().cast()), ansi.add(3).cast_mut());
        assert_eq!(StrSpnW(wide, [0x00c9, 45, 0].as_ptr()), 2);
        assert_eq!(StrCSpnW(wide, [97, 0].as_ptr()), 2);
        assert_eq!(StrCSpnIW(wide, [0x00e9, 0].as_ptr()), 0);
        assert_eq!(StrPBrkW(wide, [97, 0].as_ptr()), wide.add(2).cast_mut());
        assert!(StrPBrkW(wide, [0].as_ptr()).is_null());
    }
}

unsafe fn find_shell_ansi_character(
    source: *const u8, end: *const u8, target: u16, ignore_case: bool, reverse: bool,
) -> *mut u8 {
    let target = target.to_le_bytes();
    if source.is_null() || target[0] == 0 {
        return std::ptr::null_mut();
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(source.cast()) }.to_bytes();
    let limit = if end.is_null() {
        bytes.len()
    } else {
        (end as usize).saturating_sub(source as usize).min(bytes.len())
    };
    let page = crate::kernel32::GetACP();
    let target = &target[..shell_ansi_character_width(page, &target)];
    let folded = if ignore_case {
        let (text, invalid) = crate::kernel32::decode_code_page(target, page);
        (!invalid).then(|| text.to_lowercase())
    } else {
        None
    };
    let mut matches = shell_ansi_chunks(bytes, page)
        .take_while(|&(_, end)| end <= limit)
        .filter(|&(start, end)| {
            let candidate = &bytes[start..end];
            candidate == target || folded.as_ref().is_some_and(|expected| {
                let (text, invalid) = crate::kernel32::decode_code_page(candidate, page);
                !invalid && text.to_lowercase() == *expected
            })
        });
    match if reverse { matches.last() } else { matches.next() } {
        Some((offset, _)) => unsafe { source.add(offset).cast_mut() },
        None => std::ptr::null_mut(),
    }
}

pub unsafe extern "win64" fn StrChrA(source: *const u8, target: u16) -> *mut u8 {
    unsafe { find_shell_ansi_character(source, std::ptr::null(), target, false, false) }
}

pub unsafe extern "win64" fn StrChrIA(source: *const u8, target: u16) -> *mut u8 {
    unsafe { find_shell_ansi_character(source, std::ptr::null(), target, true, false) }
}

pub unsafe extern "win64" fn StrRChrA(source: *const u8, end: *const u8, target: u16) -> *mut u8 {
    unsafe { find_shell_ansi_character(source, end, target, false, true) }
}

pub unsafe extern "win64" fn StrRChrIA(source: *const u8, end: *const u8, target: u16) -> *mut u8 {
    unsafe { find_shell_ansi_character(source, end, target, true, true) }
}

#[test]
fn shell_ansi_character_search_uses_packed_bytes_and_byte_offsets() {
    let data = c"é-ÉZ";
    let source = data.as_ptr().cast::<u8>();
    unsafe {
        assert_eq!(StrChrA(source, u16::from_le_bytes([0xc3, 0x89])), source.add(3).cast_mut());
        assert_eq!(StrChrIA(source, u16::from_le_bytes([0xc3, 0x89])), source.cast_mut());
        assert!(StrChrA(source, 0xa9).is_null());
        assert!(StrChrA(source, 0).is_null());
    }
}

pub unsafe extern "win64" fn StrTrimA(source: *mut u8, trim: *const u8) -> i32 {
    if source.is_null() || trim.is_null() {
        return 0;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(source.cast()) }.to_bytes();
    let trim = unsafe { std::ffi::CStr::from_ptr(trim.cast()) }.to_bytes();
    let page = crate::kernel32::GetACP();
    let trim_chunks = shell_ansi_chunks(trim, page).collect::<Vec<_>>();
    let range = shell_trim_range(shell_ansi_chunks(bytes, page).map(|(start, end)| {
        let matched = trim_chunks.iter().any(|&(a, b)| trim[a..b] == bytes[start..end]);
        (start, end, matched)
    }));
    unsafe { finish_shell_trim(source, bytes.len(), range) }
}

pub unsafe extern "win64" fn StrTrimW(source: *mut u16, trim: *const u16) -> i32 {
    if source.is_null() || trim.is_null() {
        return 0;
    }
    let length = unsafe { crate::kernel32::lstrlenW(source) } as usize;
    let trim_len = unsafe { crate::kernel32::lstrlenW(trim) } as usize;
    let range = shell_trim_range((0..length).map(|index| {
        let unit = unsafe { source.add(index).read_unaligned() };
        let matched = (0..trim_len).any(|i| unsafe { trim.add(i).read_unaligned() } == unit);
        (index, index + 1, matched)
    }));
    unsafe { finish_shell_trim(source, length, range) }
}

#[test]
fn shell_trim_strips_only_edge_characters_and_reports_changes() {
    let mut wide = [88, 88, 89, 88, 90, 88, 0];
    let trim = [88, 0];
    let mut ansi = *b"\xc3\xa9-a-\xc3\xa9\0";
    unsafe {
        assert_eq!(StrTrimW(wide.as_mut_ptr(), trim.as_ptr()), 1);
        assert_eq!(&wide[..4], &[89, 88, 90, 0]);
        assert_eq!(StrTrimW(wide.as_mut_ptr(), trim.as_ptr()), 0);
        assert_eq!(StrTrimA(ansi.as_mut_ptr(), c"é-".as_ptr().cast()), 1);
        assert_eq!(&ansi[..2], b"a\0");
        assert_eq!(StrTrimA(ansi.as_mut_ptr(), c"a".as_ptr().cast()), 1);
        assert_eq!(ansi[0], 0);
    }
}

unsafe fn find_shell_wide_character(
    source: *const u16, target: u16, count: u32, ignore_case: bool, include_nul: bool,
) -> *mut u16 {
    if source.is_null() {
        return std::ptr::null_mut();
    }
    let fold = |unit| if ignore_case { crate::kernel32::ordinal_uppercase_unit(unit) } else { unit };
    let target = fold(target);
    for index in 0..count as usize {
        let pointer = unsafe { source.add(index) };
        let unit = unsafe { pointer.read_unaligned() };
        if (unit != 0 || include_nul) && fold(unit) == target {
            return pointer.cast_mut();
        }
        if unit == 0 {
            break;
        }
    }
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn StrChrW(source: *const u16, target: u16) -> *mut u16 {
    unsafe { find_shell_wide_character(source, target, u32::MAX, false, true) }
}

pub unsafe extern "win64" fn StrChrIW(source: *const u16, target: u16) -> *mut u16 {
    unsafe { find_shell_wide_character(source, target, u32::MAX, true, false) }
}

pub unsafe extern "win64" fn StrChrNW(source: *const u16, target: u16, count: u32) -> *mut u16 {
    unsafe { find_shell_wide_character(source, target, count, false, false) }
}

pub unsafe extern "win64" fn StrChrNIW(source: *const u16, target: u16, count: u32) -> *mut u16 {
    unsafe { find_shell_wide_character(source, target, count, true, false) }
}

#[test]
fn shell_wide_character_search_stops_at_limit_or_terminator() {
    let data = [88, 0x00c9, 0, 90];
    let source = data.as_ptr();
    unsafe {
        assert!(StrChrNW(source, 88, 0).is_null());
        assert!(StrChrNW(source, 0x00c9, 1).is_null());
        assert_eq!(StrChrNW(source, 0x00c9, 2), source.add(1).cast_mut());
        assert_eq!(StrChrNIW(source, 0x00e9, 2), source.add(1).cast_mut());
        assert_eq!(StrChrIW(source, 0x00e9), source.add(1).cast_mut());
        assert_eq!(StrChrW(source, 0), source.add(2).cast_mut());
        assert!(StrChrNW(source, 90, 4).is_null());
    }
}

unsafe fn find_last_shell_wide_character(
    source: *const u16, end: *const u16, target: u16, ignore_case: bool,
) -> *mut u16 {
    if source.is_null() {
        return std::ptr::null_mut();
    }
    let count = if end.is_null() {
        usize::MAX
    } else {
        (end as usize).saturating_sub(source as usize) / std::mem::size_of::<u16>()
    };
    let fold = |unit| if ignore_case { crate::kernel32::ordinal_uppercase_unit(unit) } else { unit };
    let target = fold(target);
    let mut found = std::ptr::null_mut();
    for index in 0..count {
        let pointer = unsafe { source.add(index) };
        let unit = unsafe { pointer.read_unaligned() };
        if unit == 0 {
            break;
        }
        if fold(unit) == target {
            found = pointer.cast_mut();
        }
    }
    found
}

pub unsafe extern "win64" fn StrRChrW(source: *const u16, end: *const u16, target: u16) -> *mut u16 {
    unsafe { find_last_shell_wide_character(source, end, target, false) }
}

pub unsafe extern "win64" fn StrRChrIW(source: *const u16, end: *const u16, target: u16) -> *mut u16 {
    unsafe { find_last_shell_wide_character(source, end, target, true) }
}

#[test]
fn shell_reverse_character_search_respects_the_exclusive_end() {
    let ansi = c"a-A-a".as_ptr().cast::<u8>();
    let wide = [65, 97, 65, 0, 65];
    let wide = wide.as_ptr();
    unsafe {
        assert_eq!(StrRChrA(ansi, std::ptr::null(), 97), ansi.add(4).cast_mut());
        assert_eq!(StrRChrIA(ansi, ansi.add(4), 97), ansi.add(2).cast_mut());
        assert_eq!(StrRChrW(wide, wide.add(4), 65), wide.add(2).cast_mut());
        assert_eq!(StrRChrIW(wide, wide.add(2), 65), wide.add(1).cast_mut());
        assert!(StrRChrW(wide, wide, 65).is_null());
    }
}

/// Search up to `starts` candidate positions, allowing the match to extend past
/// that bound. All offsets are UTF-16 units, including isolated surrogates.
unsafe fn find_shell_wide_string(
    source: *const u16, needle: *const u16, starts: usize, ignore_case: bool, reverse: bool,
) -> *mut u16 {
    if source.is_null() || needle.is_null() || starts == 0 {
        return std::ptr::null_mut();
    }
    let needle_len = unsafe { crate::kernel32::lstrlenW(needle) };
    if needle_len <= 0 {
        return std::ptr::null_mut();
    }
    let limit = starts.saturating_add(needle_len as usize - 1);
    let source_len = (0..limit)
        .take_while(|&index| unsafe { source.add(index).read_unaligned() } != 0)
        .count();
    let Ok(source_len) = i32::try_from(source_len) else {
        return std::ptr::null_mut();
    };
    let flags = if reverse { 0x0080_0000 } else { 0x0040_0000 };
    let last_error = rt::guest_last_error();
    let offset = unsafe {
        crate::kernel32::FindStringOrdinal(
            flags, source, source_len, needle, needle_len, i32::from(ignore_case),
        )
    };
    rt::set_guest_last_error(last_error);
    if offset < 0 {
        std::ptr::null_mut()
    } else {
        unsafe { source.add(offset as usize).cast_mut() }
    }
}

pub unsafe extern "win64" fn StrStrNW(
    source: *const u16, needle: *const u16, starts: u32,
) -> *mut u16 {
    unsafe { find_shell_wide_string(source, needle, starts as usize, false, false) }
}

pub unsafe extern "win64" fn StrStrNIW(
    source: *const u16, needle: *const u16, starts: u32,
) -> *mut u16 {
    unsafe { find_shell_wide_string(source, needle, starts as usize, true, false) }
}

pub unsafe extern "win64" fn StrStrW(source: *const u16, needle: *const u16) -> *mut u16 {
    unsafe { StrStrNW(source, needle, u32::MAX) }
}

pub unsafe extern "win64" fn StrStrIW(source: *const u16, needle: *const u16) -> *mut u16 {
    unsafe { StrStrNIW(source, needle, u32::MAX) }
}

pub unsafe extern "win64" fn StrRStrIW(
    source: *const u16, end: *const u16, needle: *const u16,
) -> *mut u16 {
    let starts = if end.is_null() {
        usize::MAX
    } else {
        (end as usize).saturating_sub(source as usize) / std::mem::size_of::<u16>()
    };
    unsafe { find_shell_wide_string(source, needle, starts, true, true) }
}

#[test]
fn shell_reverse_substring_search_limits_match_start() {
    let ansi = c"ABABAB".as_ptr().cast::<u8>();
    let wide = [65, 66, 65, 66, 65, 66, 0];
    let wide = wide.as_ptr();
    unsafe {
        assert_eq!(StrRStrIA(ansi, ansi.add(3), c"ab".as_ptr().cast()), ansi.add(2).cast_mut());
        assert_eq!(StrRStrIA(ansi, std::ptr::null(), c"ab".as_ptr().cast()), ansi.add(4).cast_mut());
        assert_eq!(StrRStrIW(wide, wide.add(3), [97, 98, 0].as_ptr()), wide.add(2).cast_mut());
        assert_eq!(StrRStrIW(wide, wide.add(2), [97, 98, 0].as_ptr()), wide.cast_mut());
        assert!(StrRStrIW(wide, wide, [97, 98, 0].as_ptr()).is_null());
    }
}

#[test]
fn shell_wide_search_bounds_candidate_starts_and_preserves_guest_error() {
    let source = [0xd800, b'X' as u16, 0x00c9, b'Z' as u16, 0];
    let needle = [0x00e9, b'z' as u16, 0];
    rt::set_guest_last_error(42);
    unsafe {
        assert!(StrStrNIW(source.as_ptr(), needle.as_ptr(), 2).is_null());
        assert_eq!(StrStrNIW(source.as_ptr(), needle.as_ptr(), 3), source.as_ptr().add(2).cast_mut());
        assert_eq!(StrStrIW(source.as_ptr(), needle.as_ptr()), source.as_ptr().add(2).cast_mut());
        assert!(StrStrW(source.as_ptr(), needle.as_ptr()).is_null());
        assert_eq!(StrStrNW(source.as_ptr(), source.as_ptr(), 1), source.as_ptr().cast_mut());
        assert!(StrStrW(source.as_ptr(), [0].as_ptr()).is_null());
    }
    assert_eq!(rt::guest_last_error(), 42);
}

unsafe fn shell_compare_ansi(
    left: *const u8, right: *const u8, count: i32, ignore_case: bool,
) -> i32 {
    if left.is_null() || right.is_null() {
        if ignore_case {
            rt::set_guest_last_error(87);
            return -2;
        }
        return 0;
    }
    let prefix = |pointer: *const u8| {
        let length = (0..count as u32 as usize)
            .take_while(|&i| unsafe { pointer.add(i).read() } != 0)
            .count();
        unsafe { std::slice::from_raw_parts(pointer, length) }
    };
    let (left, right) = (prefix(left), prefix(right));
    let page = crate::kernel32::GetACP();
    let (left_text, invalid_left) = crate::kernel32::decode_code_page(left, page);
    let (right_text, invalid_right) = crate::kernel32::decode_code_page(right, page);
    let order = if invalid_left || invalid_right {
        left.cmp(right)
    } else if ignore_case {
        left_text.to_lowercase().cmp(&right_text.to_lowercase())
    } else {
        left_text.cmp(&right_text)
    };
    order as i32
}

unsafe fn shell_compare_wide(
    left: *const u16, right: *const u16, count: i32, ignore_case: bool,
) -> i32 {
    if left.is_null() || right.is_null() {
        rt::set_guest_last_error(87);
        return -2;
    }
    let units = |pointer: *const u16| {
        (0..count as u32 as usize)
            .map(move |i| unsafe { pointer.add(i).read_unaligned() })
            .take_while(|&unit| unit != 0)
            .map(move |unit| if ignore_case { crate::kernel32::ordinal_uppercase_unit(unit) } else { unit })
    };
    units(left).cmp(units(right)) as i32
}

pub unsafe extern "win64" fn StrIsIntlEqualA(
    case_sensitive: i32, left: *const u8, right: *const u8, count: i32,
) -> i32 {
    // The case-sensitive ANSI comparison API treats null operands as equal.
    // This export rejects them in either mode.
    if left.is_null() || right.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    i32::from(unsafe { shell_compare_ansi(left, right, count, case_sensitive == 0) } == 0)
}

pub unsafe extern "win64" fn StrIsIntlEqualW(
    case_sensitive: i32, left: *const u16, right: *const u16, count: i32,
) -> i32 {
    i32::from(unsafe { shell_compare_wide(left, right, count, case_sensitive == 0) } == 0)
}

#[test]
fn shell_international_equality_checks_prefix_case_and_null_arguments() {
    unsafe {
        let a = c"Abc".as_ptr().cast();
        let b = c"aBx".as_ptr().cast();
        assert_eq!(StrIsIntlEqualA(0, a, b, 2), 1);
        assert_eq!(StrIsIntlEqualA(0, a, b, 3), 0);
        assert_eq!(StrIsIntlEqualA(1, a, b, 2), 0);
        assert_eq!(StrIsIntlEqualA(1, a, b, 0), 1);
        assert_eq!(StrIsIntlEqualA(1, a, std::ptr::null(), 0), 0);
        assert_eq!(rt::guest_last_error(), 87);
        assert_eq!(StrIsIntlEqualW(0, [0x00c9, 0].as_ptr(), [0x00e9, 0].as_ptr(), 2), 1);
        assert_eq!(StrIsIntlEqualW(1, [65, 0, 88].as_ptr(), [65, 0, 89].as_ptr(), 3), 1);
    }
}

pub extern "win64" fn ChrCmpIA(left: u16, right: u16) -> i32 {
    let page = crate::kernel32::GetACP();
    let pack = |word: u16| {
        let [low, high] = word.to_le_bytes();
        let length = shell_ansi_character_width(page, &[low, high]);
        [low, if length == 2 { high } else { 0 }, 0]
    };
    let (left, right) = (pack(left), pack(right));
    unsafe { shell_compare_ansi(left.as_ptr(), right.as_ptr(), -1, true) }
}

pub extern "win64" fn ChrCmpIW(left: u16, right: u16) -> i32 {
    use crate::kernel32::ordinal_uppercase_unit;
    ordinal_uppercase_unit(left).cmp(&ordinal_uppercase_unit(right)) as i32
}

#[test]
fn shell_character_comparisons_fold_packed_ansi_and_wide_units() {
    assert_eq!(ChrCmpIA(65, 97), 0);
    assert_eq!(ChrCmpIA(0x89c3, 0xa9c3), 0);
    assert_ne!(ChrCmpIA(65, 98), 0);
    assert_eq!(ChrCmpIW(0x00c9, 0x00e9), 0);
    assert_ne!(ChrCmpIW(0xd800, 0xd801), 0);
}

pub unsafe extern "win64" fn StrCmpNA(left: *const u8, right: *const u8, count: i32) -> i32 {
    unsafe { shell_compare_ansi(left, right, count, false) }
}

pub unsafe extern "win64" fn StrCmpNIA(left: *const u8, right: *const u8, count: i32) -> i32 {
    unsafe { shell_compare_ansi(left, right, count, true) }
}

pub unsafe extern "win64" fn StrCmpNW(left: *const u16, right: *const u16, count: i32) -> i32 {
    unsafe { shell_compare_wide(left, right, count, false) }
}

pub unsafe extern "win64" fn StrCmpNIW(left: *const u16, right: *const u16, count: i32) -> i32 {
    unsafe { shell_compare_wide(left, right, count, true) }
}

pub unsafe extern "win64" fn StrCmpCA(left: *const u8, right: *const u8) -> i32 {
    if left.is_null() || right.is_null() {
        return i32::from(right.is_null()) - i32::from(left.is_null());
    }
    unsafe { shell_compare_ansi(left, right, -1, false) }
}

pub unsafe extern "win64" fn StrCmpICA(left: *const u8, right: *const u8) -> i32 {
    if left.is_null() || right.is_null() {
        return i32::from(right.is_null()) - i32::from(left.is_null());
    }
    unsafe { shell_compare_ansi(left, right, -1, true) }
}

pub unsafe extern "win64" fn StrCmpCW(left: *const u16, right: *const u16) -> i32 {
    if left.is_null() || right.is_null() {
        return i32::from(right.is_null()) - i32::from(left.is_null());
    }
    unsafe { shell_compare_wide(left, right, -1, false) }
}

pub unsafe extern "win64" fn StrCmpICW(left: *const u16, right: *const u16) -> i32 {
    if left.is_null() || right.is_null() {
        return i32::from(right.is_null()) - i32::from(left.is_null());
    }
    unsafe { shell_compare_wide(left, right, -1, true) }
}

pub unsafe extern "win64" fn StrCmpW(left: *const u16, right: *const u16) -> i32 {
    unsafe { shell_compare_wide(left, right, -1, false) }
}

pub unsafe extern "win64" fn StrCmpIW(left: *const u16, right: *const u16) -> i32 {
    unsafe { shell_compare_wide(left, right, -1, true) }
}

#[test]
fn shell_unbounded_compare_preserves_null_order_and_case_modes() {
    unsafe {
        assert_eq!(StrCmpCA(std::ptr::null(), c"".as_ptr().cast()), -1);
        assert_eq!(StrCmpICA(c"É".as_ptr().cast(), c"é".as_ptr().cast()), 0);
        assert_eq!(StrCmpCW([0].as_ptr(), std::ptr::null()), 1);
        assert_eq!(StrCmpICW([0x00c9, 0].as_ptr(), [0x00e9, 0].as_ptr()), 0);
        assert_eq!(StrCmpW([65, 0].as_ptr(), [97, 0].as_ptr()), -1);
        assert_eq!(StrCmpIW([65, 0].as_ptr(), [97, 0].as_ptr()), 0);
    }
}

#[test]
fn shell_bounded_compare_respects_count_and_nul() {
    let left = [0x00c9, 65, 0, 90];
    let right = [0x00e9, 66, 0, 65];
    unsafe {
        assert_eq!(StrCmpNIW(left.as_ptr(), right.as_ptr(), 1), 0);
        assert_eq!(StrCmpNIW(left.as_ptr(), right.as_ptr(), 2), -1);
        assert_eq!(StrCmpNW(left.as_ptr(), [0x00c9, 65, 0, 65].as_ptr(), 4), 0);
        assert_eq!(StrCmpNIA(c"Éx".as_ptr().cast(), c"éy".as_ptr().cast(), 2), 0);
        assert_eq!(StrCmpNA(c"ab".as_ptr().cast(), c"aa".as_ptr().cast(), 2), 1);
        assert_eq!(StrCmpNW(std::ptr::null(), right.as_ptr(), 1), -2);
    }
}

/// Compare case-insensitively, treating each consecutive run of digits as a number.
pub unsafe extern "win64" fn StrCmpLogicalW(left: *const u16, right: *const u16) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }

    #[cfg(windows)]
    {
        #[link(name = "shlwapi")]
        unsafe extern "system" {
            #[link_name = "StrCmpLogicalW"]
            fn native_compare(left: *const u16, right: *const u16) -> i32;
        }
        let result = unsafe { native_compare(left, right) };
        crate::kernel32::refresh_guest_static_tls_after_host_call();
        result
    }

    #[cfg(not(windows))]
    {
        let left = unsafe { mead_rt::wide_to_string(left) }.unwrap_or_default().to_lowercase();
        let right = unsafe { mead_rt::wide_to_string(right) }.unwrap_or_default().to_lowercase();
        compare_logical(&left, &right) as i32
    }
}

#[cfg(not(windows))]
fn compare_logical(mut left: &str, mut right: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    loop {
        let (Some(a), Some(b)) = (left.chars().next(), right.chars().next()) else {
            return right.is_empty().cmp(&left.is_empty());
        };
        let order = match (a.is_ascii_digit(), b.is_ascii_digit()) {
            (true, true) => {
                let (a, tail_left) = left.split_at(left.bytes().take_while(u8::is_ascii_digit).count());
                let (b, tail_right) = right.split_at(right.bytes().take_while(u8::is_ascii_digit).count());
                left = tail_left;
                right = tail_right;
                let a = a.trim_start_matches('0');
                let b = b.trim_start_matches('0');
                a.len().cmp(&b.len()).then_with(|| a.cmp(b))
            }
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => {
                left = &left[a.len_utf8()..];
                right = &right[b.len_utf8()..];
                a.cmp(&b)
            }
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

#[cfg(not(windows))]
#[test]
fn shell_logical_comparison_orders_digit_runs_without_overflow() {
    let compare = |left: &str, right: &str| {
        let left: Vec<u16> = left.encode_utf16().chain([0]).collect();
        let right: Vec<u16> = right.encode_utf16().chain([0]).collect();
        unsafe { StrCmpLogicalW(left.as_ptr(), right.as_ptr()) }
    };
    assert_eq!(compare("File2.TXT", "file10.txt"), -1);
    assert_eq!(compare("File0002.TXT", "file2.txt"), 0);
    assert_eq!(compare("File2a", "file002b"), -1);
    assert_eq!(compare("file999999999999999999999", "file1000000000000000000000"), -1);
    assert_eq!(compare("É3-1", "é3"), 1);
    assert_eq!(compare("", "1"), -1);
}

unsafe fn path_arguments<T: Copy + Default + PartialEq>(
    mut path: *const T, quote: T, space: T, lead_byte: impl Fn(T) -> bool,
) -> *const T {
    if path.is_null() {
        return path;
    }
    let nul = T::default();
    let mut quoted = false;
    loop {
        let unit = unsafe { path.read_unaligned() };
        if unit == nul {
            return path;
        }
        if unit == space && !quoted {
            return unsafe { path.add(1) };
        }
        if unit == quote {
            quoted = !quoted;
        }
        path = unsafe { path.add(1) };
        if lead_byte(unit) && unsafe { path.read_unaligned() } != nul {
            path = unsafe { path.add(1) };
        }
    }
}

pub unsafe extern "win64" fn PathGetArgsA(path: *const u8) -> *const u8 {
    unsafe { path_arguments(path, b'"', b' ', |byte| crate::kernel32::IsDBCSLeadByte(byte) != 0) }
}

pub unsafe extern "win64" fn PathGetArgsW(path: *const u16) -> *const u16 {
    unsafe { path_arguments(path, u16::from(b'"'), u16::from(b' '), |_| false) }
}

pub unsafe extern "win64" fn PathRemoveArgsA(path: *mut u8) {
    let args = unsafe { PathGetArgsA(path) };
    if args != path && unsafe { args.sub(1).read() } == b' ' {
        unsafe { args.sub(1).cast_mut().write(0) };
    }
}

pub unsafe extern "win64" fn PathRemoveArgsW(path: *mut u16) {
    let args = unsafe { PathGetArgsW(path) };
    if args != path && unsafe { args.sub(1).read_unaligned() } == u16::from(b' ') {
        unsafe { args.sub(1).cast_mut().write_unaligned(0) };
    }
}

#[test]
fn shell_path_arguments_skip_spaces_inside_quotes() {
    for (command, path, arguments) in [
        (r#""C:\Program Files\app.exe" /open file.txt"#, r#""C:\Program Files\app.exe""#, "/open file.txt"),
        ("app.exe  /open", "app.exe", " /open"),
        ("app.exe ", "app.exe", ""),
        ("app.exe", "app.exe", ""),
        ("", "", ""),
    ] {
        let mut ansi = command.bytes().chain([0]).collect::<Vec<_>>();
        let mut wide = command.encode_utf16().chain([0]).collect::<Vec<_>>();
        unsafe {
            let args = PathGetArgsA(ansi.as_ptr());
            assert_eq!(std::ffi::CStr::from_ptr(args.cast()).to_bytes(), arguments.as_bytes());
            assert_eq!(rt::wide_to_string(PathGetArgsW(wide.as_ptr())).as_deref(), Some(arguments));
            PathRemoveArgsA(ansi.as_mut_ptr());
            PathRemoveArgsW(wide.as_mut_ptr());
            assert_eq!(std::ffi::CStr::from_ptr(ansi.as_ptr().cast()).to_bytes(), path.as_bytes());
            assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(path));
        }
    }
}

/// Quote an entire path in its caller-provided MAX_PATH buffer.
unsafe fn quote_path<T: Copy + Default + PartialEq>(path: *mut T, quote: T, space: T) -> i32 {
    if path.is_null() {
        return 0;
    }
    const MAX_PATH: usize = 260;
    let nul = T::default();
    let mut has_space = false;
    for length in 0..MAX_PATH - 2 {
        let unit = unsafe { path.add(length).read_unaligned() };
        if unit == nul {
            if !has_space {
                return 0;
            }
            unsafe {
                let bytes = path.cast::<u8>();
                std::ptr::copy(bytes, bytes.add(std::mem::size_of::<T>()), length * std::mem::size_of::<T>());
                path.write_unaligned(quote);
                path.add(length + 1).write_unaligned(quote);
                path.add(length + 2).write_unaligned(nul);
            }
            return 1;
        }
        has_space |= unit == space;
    }
    0
}

unsafe fn unquote_path<T: Copy + Default + PartialEq>(path: *mut T, quote: T) {
    if path.is_null() || unsafe { path.read_unaligned() } != quote {
        return;
    }
    let nul = T::default();
    let length = (1..).find(|&index| unsafe { path.add(index).read_unaligned() } == nul).unwrap();
    if length >= 2 && unsafe { path.add(length - 1).read_unaligned() } == quote {
        unsafe {
            let bytes = path.cast::<u8>();
            std::ptr::copy(bytes.add(std::mem::size_of::<T>()), bytes, (length - 2) * std::mem::size_of::<T>());
            path.add(length - 2).write_unaligned(nul);
        }
    }
}

pub unsafe extern "win64" fn PathQuoteSpacesA(path: *mut u8) -> i32 {
    unsafe { quote_path(path, b'"', b' ') }
}

pub unsafe extern "win64" fn PathQuoteSpacesW(path: *mut u16) -> i32 {
    unsafe { quote_path(path, u16::from(b'"'), u16::from(b' ')) }
}

pub unsafe extern "win64" fn PathRemoveBlanksA(path: *mut u8) {
    unsafe { StrTrimA(path, b" \0".as_ptr()) };
}

pub unsafe extern "win64" fn PathRemoveBlanksW(path: *mut u16) {
    unsafe { StrTrimW(path, [32, 0].as_ptr()) };
}

pub unsafe extern "win64" fn PathParseIconLocationA(path: *mut u8) -> i32 {
    let comma = unsafe { StrChrA(path, u16::from(b',')) };
    let index = if comma.is_null() {
        0
    } else {
        unsafe {
            comma.write(0);
            StrToIntA(comma.add(1))
        }
    };
    unsafe {
        PathUnquoteSpacesA(path);
        PathRemoveBlanksA(path);
    }
    index
}

pub unsafe extern "win64" fn PathParseIconLocationW(path: *mut u16) -> i32 {
    let comma = unsafe { StrChrW(path, u16::from(b',')) };
    let index = if comma.is_null() {
        0
    } else {
        unsafe {
            comma.write_unaligned(0);
            StrToIntW(comma.add(1))
        }
    };
    unsafe {
        PathUnquoteSpacesW(path);
        PathRemoveBlanksW(path);
    }
    index
}

#[test]
fn shell_icon_locations_extract_signed_indices_and_trim_paths() {
    let mut ansi = *b"  app.dll  ,-12\0";
    let mut spaced_index = *b"app.dll, -12\0";
    let mut wide: Vec<_> = "\"C:\\Program Files\\app.dll\",3".encode_utf16().chain([0]).collect();
    unsafe {
        assert_eq!(PathParseIconLocationA(ansi.as_mut_ptr()), -12);
        assert_eq!(&ansi[..8], b"app.dll\0");
        assert_eq!(PathParseIconLocationA(spaced_index.as_mut_ptr()), 0);
        assert_eq!(PathParseIconLocationW(wide.as_mut_ptr()), 3);
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(r"C:\Program Files\app.dll"));
        assert_eq!(PathParseIconLocationW(std::ptr::null_mut()), 0);
    }
}

pub unsafe extern "win64" fn PathUnquoteSpacesA(path: *mut u8) {
    unsafe { unquote_path(path, b'"') };
}

pub unsafe extern "win64" fn PathUnquoteSpacesW(path: *mut u16) {
    unsafe { unquote_path(path, u16::from(b'"')) };
}

#[test]
fn shell_path_quotes_roundtrip_and_preserve_oversized_input() {
    let mut ansi = [0u8; 260];
    ansi[..4].copy_from_slice(b"a b\0");
    unsafe {
        assert_eq!(PathQuoteSpacesA(ansi.as_mut_ptr()), 1);
        assert_eq!(&ansi[..6], b"\"a b\"\0");
        PathUnquoteSpacesA(ansi.as_mut_ptr());
        assert_eq!(&ansi[..4], b"a b\0");

        let mut wide = [u16::from(b'x'); 260];
        wide[0] = u16::from(b' ');
        wide[258] = 0;
        let original = wide;
        assert_eq!(PathQuoteSpacesW(wide.as_mut_ptr()), 0);
        assert_eq!(wide, original);
        wide[257] = 0;
        assert_eq!(PathQuoteSpacesW(wide.as_mut_ptr()), 1);
        assert_eq!(&wide[258..], &[u16::from(b'"'), 0]);
        PathUnquoteSpacesW(wide.as_mut_ptr());
        assert_eq!(wide[257], 0);
        assert_eq!(wide[0], u16::from(b' '));
    }
}

/// Replace the suffix in a caller-provided MAX_PATH buffer.
unsafe fn write_path_extension<T: Copy + Default + PartialEq>(
    path: *mut T, suffix: *const T, extension: *const T, add_only: bool,
) -> i32 {
    if suffix.is_null() || extension.is_null() {
        return 0;
    }
    let nul = T::default();
    if add_only && unsafe { suffix.read_unaligned() } != nul {
        return 0;
    }
    const MAX_PATH: usize = 260;
    let prefix = unsafe { suffix.offset_from(path) } as usize;
    let Some(available) = MAX_PATH.checked_sub(prefix) else {
        return 0;
    };
    let length = (0..available).find(|&index| unsafe { extension.add(index).read_unaligned() } == nul);
    let Some(length) = length else {
        return 0;
    };
    unsafe {
        std::ptr::copy(
            extension.cast::<u8>(),
            suffix.cast_mut().cast::<u8>(),
            (length + 1) * std::mem::size_of::<T>(),
        )
    };
    1
}

pub unsafe extern "win64" fn PathRenameExtensionA(path: *mut u8, extension: *const u8) -> i32 {
    unsafe { write_path_extension(path, PathFindExtensionA(path), extension, false) }
}

pub unsafe extern "win64" fn PathRenameExtensionW(path: *mut u16, extension: *const u16) -> i32 {
    unsafe { write_path_extension(path, PathFindExtensionW(path), extension, false) }
}

pub unsafe extern "win64" fn PathAddExtensionA(path: *mut u8, extension: *const u8) -> i32 {
    let extension = if extension.is_null() { b".exe\0".as_ptr() } else { extension };
    unsafe { write_path_extension(path, PathFindExtensionA(path), extension, true) }
}

pub unsafe extern "win64" fn PathAddExtensionW(path: *mut u16, extension: *const u16) -> i32 {
    static EXE: [u16; 5] = [46, 101, 120, 101, 0];
    let extension = if extension.is_null() { EXE.as_ptr() } else { extension };
    unsafe { write_path_extension(path, PathFindExtensionW(path), extension, true) }
}

pub unsafe extern "win64" fn PathRemoveExtensionA(path: *mut u8) {
    let extension = unsafe { PathFindExtensionA(path) };
    if !extension.is_null() {
        unsafe { extension.cast_mut().write(0) };
    }
}

pub unsafe extern "win64" fn PathRemoveExtensionW(path: *mut u16) {
    let extension = unsafe { PathFindExtensionW(path) };
    if !extension.is_null() {
        unsafe { extension.cast_mut().write_unaligned(0) };
    }
}

#[test]
fn shell_path_extensions_preserve_buffers_on_failure() {
    let mut ansi = [0u8; 260];
    let path = b"C:\\a.b\\file old";
    ansi[..path.len()].copy_from_slice(path);
    let address = ansi.as_mut_ptr();
    unsafe {
        assert_eq!(PathFindExtensionA(address), address.add(path.len()));
        assert_eq!(PathAddExtensionA(address, std::ptr::null()), 1);
        assert_eq!(PathAddExtensionA(address, c".new".as_ptr().cast()), 0);
        assert_eq!(std::ffi::CStr::from_ptr(address.cast()).to_bytes(), b"C:\\a.b\\file old.exe");
        assert_eq!(PathRenameExtensionA(address, c".new".as_ptr().cast()), 1);
        PathRemoveExtensionA(address);
        assert_eq!(std::ffi::CStr::from_ptr(address.cast()).to_bytes(), path);

        let mut wide = [b'x' as u16; 260];
        wide[255] = 0;
        assert_eq!(PathAddExtensionW(wide.as_mut_ptr(), std::ptr::null()), 1);
        assert_eq!(&wide[255..], &[46, 101, 120, 101, 0]);
        let snapshot = wide;
        let too_long = [46u16, 97, 98, 99, 100, 0];
        assert_eq!(PathRenameExtensionW(wide.as_mut_ptr(), too_long.as_ptr()), 0);
        assert_eq!(wide, snapshot);
        PathRemoveExtensionW(wide.as_mut_ptr());
        assert_eq!(wide[255], 0);
    }
}

/// Read the source of a Shell string duplication, including its terminator.
///
/// # Safety
///
/// A non-null source must point to a readable NUL-terminated guest string.
pub unsafe fn shell_string_units(source: *const u8, wide: bool) -> Option<Vec<u16>> {
    if source.is_null() {
        return None;
    }
    if wide {
        let mut units = Vec::new();
        for index in 0.. {
            let unit = unsafe { source.cast::<u16>().add(index).read_unaligned() };
            units.push(unit);
            if unit == 0 {
                return Some(units);
            }
        }
        unreachable!()
    }
    let count = unsafe {
        crate::kernel32::MultiByteToWideChar(0, 0, source, -1, std::ptr::null_mut(), 0)
    };
    if count == 0 {
        return None;
    }
    let mut units = vec![0; count as usize];
    let written = unsafe {
        crate::kernel32::MultiByteToWideChar(0, 0, source, -1, units.as_mut_ptr(), count)
    };
    (written == count).then_some(units)
}

fn parse_shell_integer(text: &str, hex: bool) -> Option<i64> {
    let text = text.trim_start_matches([' ', '\t', '\n']);
    let negative = text.starts_with('-');
    let text = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (digits, radix) = if hex && (text.starts_with("0x") || text.starts_with("0X")) {
        (&text[2..], 16)
    } else {
        (text, 10)
    };
    let mut digits = digits.chars().map_while(|digit| digit.to_digit(radix));
    let first = digits.next()? as i64;
    let value = digits.fold(first, |value, digit| {
        value.wrapping_mul(i64::from(radix)).wrapping_add(i64::from(digit))
    });
    Some(if negative && radix == 10 { value.wrapping_neg() } else { value })
}

macro_rules! shell_integer_exports {
    ($unit:ty, $read:expr, $plain:ident, $extended:ident, $extended64:ident) => {
        pub unsafe extern "win64" fn $plain(source: *const $unit) -> i32 {
            let Some(text) = (unsafe { ($read)(source) }) else { return 0 };
            if !text.as_bytes().first().is_some_and(|c| *c == b'-' || c.is_ascii_digit()) {
                return 0;
            }
            parse_shell_integer(&text, false).unwrap_or(0) as i32
        }

        pub unsafe extern "win64" fn $extended(source: *const $unit, flags: u32, out: *mut i32) -> i32 {
            if out.is_null() {
                return 0;
            }
            let mut value = 0;
            let status = unsafe { $extended64(source, flags, &mut value) };
            if status != 0 {
                unsafe { out.write_unaligned(value as i32) };
            }
            status
        }

        pub unsafe extern "win64" fn $extended64(source: *const $unit, flags: u32, out: *mut i64) -> i32 {
            if out.is_null() {
                return 0;
            }
            let Some(text) = (unsafe { ($read)(source) }) else { return 0 };
            let Some(value) = parse_shell_integer(&text, flags & 1 != 0) else { return 0 };
            unsafe { out.write_unaligned(value) };
            1
        }
    };
}

shell_integer_exports!(u16, rt::wide_to_string, StrToIntW, StrToIntExW, StrToInt64ExW);
shell_integer_exports!(u8, |source: *const u8| {
    (!source.is_null()).then(|| crate::kernel32::ms_string(source))
}, StrToIntA, StrToIntExA, StrToInt64ExA);

#[test]
fn shell_integer_conversion_handles_signed_decimal_and_hex_prefixes() {
    assert_eq!(parse_shell_integer(" -42junk", true), Some(-42));
    assert_eq!(parse_shell_integer("-0x10!", true), Some(16));
    assert_eq!(parse_shell_integer("0x10", false), Some(0));
    assert_eq!(parse_shell_integer("0x", true), None);
    assert_eq!(parse_shell_integer("18446744073709551615", false), Some(-1));
}

pub(crate) fn unexpand_shell_path(path: &str, lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut best = None;
    for name in ["ALLUSERSPROFILE", "APPDATA", "ProgramFiles", "SystemRoot", "SystemDrive", "USERPROFILE"] {
        let Some(prefix) = lookup(name).filter(|prefix| !prefix.is_empty()) else { continue };
        let length = prefix.len();
        if path.get(..length).is_some_and(|start| start.eq_ignore_ascii_case(&prefix))
            && best.is_none_or(|(_, previous)| length > previous)
        {
            best = Some((name, length));
        }
    }
    best.map(|(name, length)| format!("%{name}%{}", &path[length..]))
}

pub unsafe extern "win64" fn PathUnExpandEnvStringsW(source: *const u16, out: *mut u16, capacity: u32) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(source) }) else { return 0 };
    let Some(path) = unexpand_shell_path(&path, lookup_guest_env) else { return 0 };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    if out.is_null() || units.len() > capacity as usize {
        return 0;
    }
    unsafe { out.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    1
}

pub unsafe extern "win64" fn PathUnExpandEnvStringsA(source: *const u8, out: *mut u8, capacity: u32) -> i32 {
    let Some(units) = (unsafe { shell_string_units(source, false) }) else { return 0 };
    let path = String::from_utf16_lossy(&units[..units.len() - 1]);
    let Some(path) = unexpand_shell_path(&path, lookup_guest_env) else { return 0 };
    if out.is_null() || path.len() >= capacity as usize {
        return 0;
    }
    unsafe {
        out.copy_from_nonoverlapping(path.as_ptr(), path.len());
        out.add(path.len()).write(0);
    }
    1
}

#[test]
fn shell_path_unexpansion_prefers_the_longest_environment_prefix() {
    let result = unexpand_shell_path(r"c:\windows\system32", |name| match name {
        "SystemRoot" => Some(r"C:\Windows".into()),
        "SystemDrive" => Some("C:".into()),
        _ => None,
    });
    assert_eq!(result.as_deref(), Some(r"%SystemRoot%\system32"));
}

pub unsafe extern "win64" fn SHAnsiToUnicodeCP(
    code_page: u32, source: *const u8, output: *mut u16, capacity: i32,
) -> i32 {
    unsafe { crate::kernel32::MultiByteToWideChar(code_page, 0, source, -1, output, capacity) }
}

pub unsafe extern "win64" fn SHUnicodeToAnsiCP(
    code_page: u32, source: *const u16, output: *mut u8, capacity: i32,
) -> i32 {
    use crate::kernel32::WideCharToMultiByte;

    if output.is_null() || capacity <= 0 {
        return 0;
    }
    unsafe { output.write(0) };
    if source.is_null() {
        return 1;
    }
    let page = if code_page == 1200 { 65001 } else { code_page };
    let Some(units) = (unsafe { shell_string_units(source.cast(), true) }) else {
        return 0;
    };
    let encode = |units: i32, out: *mut u8, size: i32| unsafe {
        WideCharToMultiByte(page, 0, source, units, out, size, std::ptr::null(), std::ptr::null_mut())
    };
    let needed = encode(-1, std::ptr::null_mut(), 0);
    if needed <= capacity {
        return if needed == 0 { 0 } else { encode(-1, output, capacity) };
    }

    // Count encoding sizes only at complete UTF-16 character boundaries.
    let mut boundaries = vec![0];
    let mut index = 0;
    let end = units.len() - 1;
    while index < end {
        index += if (0xd800..=0xdbff).contains(&units[index])
            && index + 1 < end && (0xdc00..=0xdfff).contains(&units[index + 1])
        { 2 } else { 1 };
        boundaries.push(index);
    }
    let fits = boundaries.partition_point(|&units| {
        units == 0 || encode(units as i32, std::ptr::null_mut(), 0) < capacity
    });
    let prefix = boundaries[fits - 1];
    let written = if prefix == 0 { 0 } else { encode(prefix as i32, output, capacity - 1) };
    unsafe { output.add(written as usize).write(0) };
    if matches!(page, 50000 | 65000 | 65001) { 0 } else { written + 1 }
}

pub unsafe extern "win64" fn SHAnsiToUnicode(source: *const u8, output: *mut u16, capacity: i32) -> i32 {
    if output.is_null() || capacity <= 0 {
        return 0;
    }
    let units = unsafe { shell_string_units(source, false) }.unwrap_or_else(|| vec![0]);
    unsafe { copy_shell_wide(&units, output, capacity) }
}

unsafe fn copy_shell_wide(units: &[u16], output: *mut u16, capacity: i32) -> i32 {
    let count = (units.len() - 1).min(capacity as usize - 1);
    unsafe {
        std::ptr::copy(units.as_ptr(), output, count);
        output.add(count).write_unaligned(0);
    }
    (count + 1) as i32
}

pub unsafe extern "win64" fn SHAnsiToAnsi(source: *const u8, output: *mut u8, capacity: i32) -> i32 {
    if source.is_null() || output.is_null() || capacity <= 0 {
        return 0;
    }
    let capacity = capacity as usize;
    let complete = (0..capacity).any(|index| unsafe { source.add(index).read() } == 0);
    let copied = unsafe { shell_copy_terminated(output, source, capacity) };
    if complete { (copied + 1) as i32 } else { 0 }
}

#[test]
fn shell_ansi_copy_preserves_bytes_and_reports_truncation() {
    let mut buffer = [0xff; 4];
    unsafe {
        assert_eq!(SHAnsiToAnsi([0xe9, 0].as_ptr(), buffer.as_mut_ptr(), 4), 2);
        assert_eq!(buffer, [0xe9, 0, 0xff, 0xff]);
        assert_eq!(SHAnsiToAnsi(c"abc".as_ptr().cast(), buffer.as_mut_ptr(), 3), 0);
        assert_eq!(buffer, [97, 98, 0, 0xff]);
    }
}

pub unsafe extern "win64" fn SHUnicodeToUnicode(source: *const u16, output: *mut u16, capacity: i32) -> i32 {
    if output.is_null() || capacity <= 0 {
        return 0;
    }
    let Some(units) = (unsafe { shell_string_units(source.cast(), true) }) else {
        return 0;
    };
    let written = unsafe { copy_shell_wide(&units, output, capacity) };
    if units.len() > capacity as usize { 0 } else { written }
}

pub unsafe extern "win64" fn SHUnicodeToAnsi(source: *const u16, output: *mut u8, capacity: i32) -> i32 {
    if output.is_null() || capacity <= 0 {
        return 0;
    }
    let text = unsafe { rt::wide_to_string(source) }.unwrap_or_default();
    // The active guest ANSI code page is UTF-8. Never split a multibyte character.
    let mut count = text.len().min(capacity as usize - 1);
    while !text.is_char_boundary(count) {
        count -= 1;
    }
    unsafe {
        output.copy_from_nonoverlapping(text.as_ptr(), count);
        output.add(count).write(0);
    }
    (count + 1) as i32
}

#[test]
fn shell_unicode_to_ansi_cp_keeps_multibyte_characters_intact() {
    let wide = [0x3042, b'x' as u16, 0];
    let mut out = [0xcc; 4];
    unsafe {
        assert_eq!(SHUnicodeToAnsiCP(932, wide.as_ptr(), out.as_mut_ptr(), 4), 4);
        assert_eq!(out, [0x82, 0xa0, b'x', 0]);
        assert_eq!(SHUnicodeToAnsiCP(932, wide.as_ptr(), out.as_mut_ptr(), 2), 1);
        assert_eq!(out[0], 0);
        assert_eq!(SHUnicodeToAnsiCP(65001, wide.as_ptr(), out.as_mut_ptr(), 4), 0);
        assert_eq!(out, [0xe3, 0x81, 0x82, 0]);
    }
}

#[test]
fn shell_code_page_conversions_terminate_truncated_strings() {
    let mut wide = [0xffff; 2];
    let mut narrow = [0xff; 2];
    unsafe {
        assert_eq!(SHAnsiToUnicode(c"test".as_ptr().cast(), wide.as_mut_ptr(), 2), 2);
        assert_eq!(wide, [b't' as u16, 0]);
        assert_eq!(SHUnicodeToAnsi(wide.as_ptr(), narrow.as_mut_ptr(), 2), 2);
        assert_eq!(narrow, *b"t\0");
        assert_eq!(SHUnicodeToAnsi([0xe9, 0].as_ptr(), narrow.as_mut_ptr(), 2), 1);
        assert_eq!(narrow[0], 0);
        assert_eq!(SHAnsiToUnicodeCP(1252, [0xe9, 0].as_ptr(), wide.as_mut_ptr(), 2), 2);
        assert_eq!(wide, [0xe9, 0]);
    }
}

pub unsafe fn duplicate_local_shell_string(
    source: *const u8, wide: bool, allocate: impl FnOnce(usize) -> usize,
) -> usize {
    let bytes = if source.is_null() {
        if wide { 2 } else { 1 }
    } else if wide {
        let source = source.cast::<u16>();
        let units = (0..).take_while(|&i| unsafe { source.add(i).read_unaligned() } != 0).count();
        (units + 1) * 2
    } else {
        unsafe { std::ffi::CStr::from_ptr(source.cast()) }.to_bytes_with_nul().len()
    };
    let address = allocate(bytes);
    if address != 0 {
        unsafe {
            if source.is_null() {
                (address as *mut u8).write_bytes(0, bytes);
            } else {
                std::ptr::copy_nonoverlapping(source, address as *mut u8, bytes);
            }
        }
    }
    address
}

pub unsafe extern "win64" fn StrDupA(source: *const u8) -> *mut u8 {
    unsafe { duplicate_local_shell_string(source, false, |bytes| crate::kernel32::LocalAlloc(0, bytes)) as *mut u8 }
}

pub unsafe extern "win64" fn StrDupW(source: *const u16) -> *mut u16 {
    unsafe { duplicate_local_shell_string(source.cast(), true, |bytes| crate::kernel32::LocalAlloc(0, bytes)) as *mut u16 }
}

#[test]
fn shell_local_duplication_preserves_encoding_and_null_input() {
    unsafe {
        let ansi = StrDupA([0xff, 0].as_ptr());
        assert!(!ansi.is_null());
        assert_eq!((ansi as *const [u8; 2]).read(), [0xff, 0]);
        assert_eq!(crate::kernel32::LocalFree(ansi as usize), 0);
        let wide = StrDupW([0xd800, 0].as_ptr());
        assert!(!wide.is_null());
        assert_eq!((wide as *const [u16; 2]).read(), [0xd800, 0]);
        assert_eq!(crate::kernel32::LocalFree(wide as usize), 0);
        let empty = StrDupW(std::ptr::null());
        assert!(!empty.is_null());
        assert_eq!(empty.read(), 0);
        assert_eq!(crate::kernel32::LocalFree(empty as usize), 0);
    }
}

unsafe fn duplicate_shell_string(source: *const u8, output: *mut *mut u16, wide: bool) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(std::ptr::null_mut()) };
    let Some(units) = (unsafe { shell_string_units(source, wide) }) else {
        return INVALID;
    };
    let destination = crate::ole::CoTaskMemAlloc(units.len() * 2) as *mut u16;
    if destination.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        destination.copy_from_nonoverlapping(units.as_ptr(), units.len());
        output.write_unaligned(destination);
    }
    0
}

pub unsafe extern "win64" fn SHStrDupA(source: *const u8, output: *mut *mut u16) -> i32 {
    unsafe { duplicate_shell_string(source, output, false) }
}

pub unsafe extern "win64" fn SHStrDupW(source: *const u16, output: *mut *mut u16) -> i32 {
    unsafe { duplicate_shell_string(source.cast(), output, true) }
}

#[test]
fn shell_string_duplication_converts_ansi_and_preserves_wide_units() {
    let raw = [0xd800u16, 0];
    let mut output = std::ptr::null_mut();
    unsafe {
        assert_eq!(SHStrDupW(raw.as_ptr(), &mut output), 0);
        assert_eq!(output.cast::<[u16; 2]>().read(), raw);
        crate::ole::CoTaskMemFree(output.cast());
        assert_eq!(SHStrDupA(c"é".as_ptr().cast(), &mut output), 0);
        assert_eq!(output.cast::<[u16; 2]>().read(), [0xe9, 0]);
        crate::ole::CoTaskMemFree(output.cast());
        assert_eq!(SHStrDupW(std::ptr::null(), &mut output) as u32, 0x8007_0057);
        assert!(output.is_null());
    }
}

// --- cmd.exe storage / filesystem / environment surface ---------------------

pub extern "win64" fn GetLogicalDrives() -> u32 {
    #[cfg(target_os = "linux")]
    if let Some(mask) = drives::mask() {
        return mask | dos_drive_mask();
    }
    1 << 2 // C:
}

pub unsafe extern "win64" fn GetLogicalDriveStringsW(size: u32, output: *mut u16) -> u32 {
    unsafe { logical_drive_strings(size, output) }
}

pub unsafe extern "win64" fn GetLogicalDriveStringsA(size: u32, output: *mut u8) -> u32 {
    unsafe { logical_drive_strings(size, output) }
}

unsafe fn logical_drive_strings<T: From<u8>>(size: u32, output: *mut T) -> u32 {
    let mask = GetLogicalDrives();
    let required = mask.count_ones() * 4 + 1;
    if output.is_null() || size < required {
        return required;
    }
    let mut offset = 0;
    for index in 0..26 {
        if mask & (1 << index) != 0 {
            for byte in [b'A' + index, b':', b'\\', 0] {
                unsafe { output.add(offset).write_unaligned(T::from(byte)) };
                offset += 1;
            }
        }
    }
    unsafe { output.add(offset).write_unaligned(T::from(0)) };
    required - 1
}

#[cfg(target_os = "linux")]
static DOS_DEVICES: std::sync::Mutex<std::collections::BTreeMap<String, Vec<String>>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(target_os = "linux")]
fn dos_device_names(name: Option<&str>, mask: u32) -> Result<String, u32> {
    use std::fmt::Write;

    let definitions = DOS_DEVICES.lock().unwrap();
    let mut result = String::new();
    let Some(name) = name else {
        let mut names = definitions
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        for drive in 0..26 {
            if mask & (1 << drive) != 0 {
                names.insert(format!("{}:", char::from(b'A' + drive)));
            }
        }
        for name in names {
            let _ = write!(result, "{name}\0");
        }
        result.push('\0');
        return Ok(result);
    };
    if let Some(targets) = definitions.get(&name.to_uppercase()) {
        for target in targets.iter().rev() {
            let _ = write!(result, "{target}\0");
        }
    }
    if let [letter, b':'] = name.as_bytes() {
        if letter.is_ascii_alphabetic() {
            let drive = letter.to_ascii_uppercase() - b'A';
            if mask & (1 << drive) != 0 {
                let _ = write!(result, "\\Device\\HarddiskVolume{}\0", drive + 1);
            }
        }
    }
    if result.is_empty() {
        Err(2)
    } else {
        Ok(result)
    }
}

#[cfg(target_os = "linux")]
fn define_dos_device(flags: u32, name: Option<&str>, target: Option<&str>) -> i32 {
    const RAW: u32 = 1;
    const REMOVE: u32 = 2;
    const EXACT: u32 = 4;
    const NO_BROADCAST: u32 = 8;
    let fail = |error| {
        rt::set_guest_last_error(error);
        0
    };
    let Some(name) = name.filter(|name| !name.is_empty() && !name.contains(['\\', '/'])) else {
        return fail(87);
    };
    if flags & !(RAW | REMOVE | EXACT | NO_BROADCAST) != 0
        || flags & EXACT != 0 && (flags & REMOVE == 0 || target.is_none())
        || flags & REMOVE == 0 && target.is_none()
    {
        return fail(87);
    }
    let target = match target {
        Some(path) if flags & RAW != 0 => Some(path.to_owned()),
        Some(path) => match drives::dos_device_target(path) {
            Some(path) => Some(path),
            None => return fail(123),
        },
        None => None,
    };
    let name = name.to_uppercase();
    let mut definitions = DOS_DEVICES.lock().unwrap();
    if flags & REMOVE == 0 {
        definitions.entry(name).or_default().push(target.unwrap());
        return 1;
    }
    let Some(stack) = definitions.get_mut(&name) else {
        return fail(2);
    };
    let matching = stack.iter().rposition(|existing| match target.as_deref() {
        None => true,
        Some(target) if flags & EXACT != 0 => existing.eq_ignore_ascii_case(target),
        Some(target) => existing
            .get(..target.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(target)),
    });
    let Some(index) = matching else {
        return fail(2);
    };
    stack.remove(index);
    if stack.is_empty() {
        definitions.remove(&name);
    }
    1
}

#[cfg(target_os = "linux")]
fn dos_drive_mask() -> u32 {
    DOS_DEVICES
        .lock()
        .unwrap()
        .keys()
        .fold(0, |mask, name| match name.as_bytes() {
            [letter @ b'A'..=b'Z', b':'] => mask | 1 << (letter - b'A'),
            _ => mask,
        })
}

#[cfg(target_os = "linux")]
fn dos_drive_target(drive: u8) -> Option<String> {
    let key = format!("{}:", char::from(drive));
    DOS_DEVICES.lock().unwrap().get(&key)?.last().cloned()
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DefineDosDeviceW(
    flags: u32,
    name: *const u16,
    target: *const u16,
) -> i32 {
    let name = unsafe { rt::wide_to_string(name) };
    let target = unsafe { rt::wide_to_string(target) };
    define_dos_device(flags, name.as_deref(), target.as_deref())
}

#[cfg(target_os = "linux")]
unsafe fn dos_device_ansi(input: *const u8) -> Option<String> {
    if input.is_null() {
        return None;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(input.cast()) }.to_bytes();
    Some(
        crate::kernel32::decode_code_page(bytes, crate::kernel32::GetACP())
            .0
            .into_owned(),
    )
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DefineDosDeviceA(
    flags: u32,
    name: *const u8,
    target: *const u8,
) -> i32 {
    let name = unsafe { dos_device_ansi(name) };
    let target = unsafe { dos_device_ansi(target) };
    define_dos_device(flags, name.as_deref(), target.as_deref())
}

#[cfg(target_os = "linux")]
unsafe fn query_dos_device<T: Copy + Default>(
    name: Option<&str>,
    output: *mut T,
    size: u32,
    encode: impl FnOnce(&str) -> Vec<T>,
) -> u32 {
    let fail = |error| {
        rt::set_guest_last_error(error);
        0
    };
    if size == 0 {
        return fail(122);
    }
    if output.is_null() {
        return fail(87);
    }
    let names = match dos_device_names(name, drives::mask().unwrap_or(1 << 2)) {
        Ok(names) => names,
        Err(error) => return fail(error),
    };
    let mut units = encode(&names);
    if units.len() > size as usize {
        return fail(122);
    }
    if name.is_some() && units.len() < size as usize {
        units.push(T::default());
    }
    for (index, unit) in units.iter().copied().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    units.len() as u32
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn QueryDosDeviceW(name: *const u16, output: *mut u16, size: u32) -> u32 {
    let name = (!name.is_null()).then(|| unsafe { rt::wide_to_string(name) }.unwrap_or_default());
    unsafe {
        query_dos_device(name.as_deref(), output, size, |text| {
            text.encode_utf16().collect()
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn QueryDosDeviceA(name: *const u8, output: *mut u8, size: u32) -> u32 {
    let name = unsafe { dos_device_ansi(name) };
    unsafe {
        query_dos_device(name.as_deref(), output, size, |text| {
            crate::kernel32::encode_code_page(text, crate::kernel32::GetACP(), b'?').0
        })
    }
}

pub extern "win64" fn GetDriveTypeW(root_path: *const u16) -> u32 {
    #[cfg(target_os = "linux")]
    {
        let root = if root_path.is_null() {
            match drives::active_drive_root() {
                Some(Ok(root)) => root,
                Some(Err(_)) => return 1,
                None => return 3,
            }
        } else {
            let Some(path) = (unsafe { rt::wide_to_string(root_path) }) else { return 1 };
            let Ok(root) = host_path(&path) else { return 1 };
            root
        };
        if !root.is_dir() {
            return 1; // DRIVE_NO_ROOT_DIR
        }
        return if matches!(drives::smb_connection(&root), Ok(Some(_))) {
            4 // DRIVE_REMOTE
        } else {
            3 // DRIVE_FIXED
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        if root_path.is_null() {
            return 3;
        }
        let path = unsafe { rt::wide_to_string(root_path) }.unwrap_or_default();
        if host_path(&path).is_ok_and(|root| root.is_dir()) { 3 } else { 1 }
    }
}

pub unsafe extern "win64" fn GetDriveTypeA(root_path: *const u8) -> u32 {
    let wide = unsafe { ansi_path(root_path) };
    GetDriveTypeW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()))
}

pub unsafe extern "win64" fn SetFileAttributesA(name: *const u8, attributes: u32) -> i32 {
    let Some(name) = (unsafe { ansi_path(name) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    unsafe { SetFileAttributesW(name.as_ptr(), attributes) }
}

pub unsafe extern "win64" fn SetFileAttributesW(file_name: *const u16, attributes: u32) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let path = rt::wide_to_string(file_name).unwrap_or_default();
        match writable_host_path(&path).and_then(|host| file_attributes::set(&host, attributes)) {
            Ok(()) => 1,
            Err(error) => {
                rt::set_guest_last_error(if error.kind() == std::io::ErrorKind::Unsupported {
                    50 // ERROR_NOT_SUPPORTED
                } else {
                    file_error(&error)
                });
                0
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "SetFileAttributesW"]
            fn native_set_attributes(name: *const u16, attributes: u32) -> i32;
        }
        let result = native_set_attributes(file_name, attributes);
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(2) as u32);
        }
        result
    }
}

pub(crate) const VOLUME_LABEL: &str = "MEAD";
pub(crate) const VOLUME_SERIAL: u32 = 0x1234_5678;
pub(crate) const VOLUME_MAX_COMPONENT: u32 = 255;
pub(crate) const VOLUME_ATTRIBUTES: u32 = 0x0000_0003;
pub(crate) const VOLUME_FILESYSTEM: &str = "NTFS";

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
        let name: Vec<u16> = VOLUME_LABEL.encode_utf16().collect();
        let take = name.len().min((vol_name_size as usize).saturating_sub(1));
        std::ptr::copy_nonoverlapping(name.as_ptr(), vol_name, take);
        vol_name.add(take).write(0);
    }
    if !serial_number.is_null() {
        serial_number.write(VOLUME_SERIAL);
    }
    if !max_component_len.is_null() {
        max_component_len.write(VOLUME_MAX_COMPONENT);
    }
    if !fs_flags.is_null() {
        fs_flags.write(VOLUME_ATTRIBUTES);
    }
    if !fs_name.is_null() && fs_name_size > 0 {
        let fs: Vec<u16> = VOLUME_FILESYSTEM.encode_utf16().collect();
        let take = fs.len().min((fs_name_size as usize).saturating_sub(1));
        std::ptr::copy_nonoverlapping(fs.as_ptr(), fs_name, take);
        fs_name.add(take).write(0);
    }
    1
}

pub unsafe extern "win64" fn GetVolumeInformationA(
    root: *const u8,
    label: *mut u8,
    label_capacity: u32,
    serial: *mut u32,
    max_component: *mut u32,
    flags: *mut u32,
    filesystem: *mut u8,
    filesystem_capacity: u32,
) -> i32 {
    let buffers = [(label, label_capacity, VOLUME_LABEL), (filesystem, filesystem_capacity, VOLUME_FILESYSTEM)];
    if buffers.iter().any(|(output, capacity, value)| !output.is_null() && *capacity as usize <= value.len()) {
        rt::set_guest_last_error(24); // ERROR_BAD_LENGTH
        return 0;
    }
    let wide = unsafe { ansi_path(root) };
    let result = unsafe { GetVolumeInformationW(
        wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), std::ptr::null_mut(), 0,
        serial, max_component, flags, std::ptr::null_mut(), 0,
    ) };
    if result != 0 {
        for (output, _, value) in buffers {
            if !output.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len());
                    output.add(value.len()).write(0);
                }
            }
        }
    }
    result
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetVolumeInformationByHandleW(
    file: usize,
    vol_name: *mut u16,
    vol_name_size: u32,
    serial_number: *mut u32,
    max_component_len: *mut u32,
    fs_flags: *mut u32,
    fs_name: *mut u16,
    fs_name_size: u32,
) -> i32 {
    if disk_handle_access(file).is_none() {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    if (!vol_name.is_null() && vol_name_size as usize <= VOLUME_LABEL.encode_utf16().count())
        || (!fs_name.is_null() && fs_name_size as usize <= VOLUME_FILESYSTEM.encode_utf16().count())
    {
        rt::set_guest_last_error(24); // ERROR_BAD_LENGTH
        return 0;
    }
    unsafe {
        GetVolumeInformationW(std::ptr::null(), vol_name, vol_name_size, serial_number,
            max_component_len, fs_flags, fs_name, fs_name_size)
    }
}

#[cfg(target_os = "linux")]
fn guest_volume_name(drive: u8) -> String {
    format!(r"\\?\Volume{{5a7d34ab-cceb-4563-9dfa-0000000000{drive:02x}}}\")
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetVolumeNameForVolumeMountPointW(
    mount: *const u16, output: *mut u16, capacity: u32,
) -> i32 {
    let fail = |error| { rt::set_guest_last_error(error); 0 };
    if output.is_null() {
        return fail(87);
    }
    let Some(mount) = (unsafe { rt::wide_to_string(mount) }) else {
        return fail(87);
    };
    let mount = mount.strip_prefix(r"\\?\").unwrap_or(&mount);
    let drive = match mount.as_bytes() {
        [letter, b':', b'\\'] if letter.is_ascii_alphabetic() => letter.to_ascii_uppercase() - b'A',
        _ => return fail(123),
    };
    if GetLogicalDrives() & (1 << drive) == 0 {
        return fail(3);
    }
    let units: Vec<_> = guest_volume_name(drive).encode_utf16().chain([0]).collect();
    if (capacity as usize) < units.len() {
        return fail(206);
    }
    for (index, unit) in units.into_iter().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetVolumePathNamesForVolumeNameW(
    volume: *const u16, output: *mut u16, capacity: u32, required: *mut u32,
) -> i32 {
    let fail = |error| { rt::set_guest_last_error(error); 0 };
    if required.is_null() || (output.is_null() && capacity != 0) {
        return fail(87);
    }
    let Some(volume) = (unsafe { rt::wide_to_string(volume) }) else {
        return fail(87);
    };
    let drives = GetLogicalDrives();
    let Some(drive) = (0..26).find(|&drive| {
        drives & (1 << drive) != 0 && guest_volume_name(drive).eq_ignore_ascii_case(&volume)
    }) else {
        return fail(3);
    };
    let paths = [u16::from(b'A' + drive), b':' as u16, b'\\' as u16, 0, 0];
    unsafe { required.write_unaligned(paths.len() as u32) };
    if (capacity as usize) < paths.len() {
        return fail(234); // ERROR_MORE_DATA
    }
    for (index, unit) in paths.into_iter().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateDirectoryExW(
    template: *const u16, destination: *const u16, security: *const u8,
) -> i32 {
    let fail = |error| { rt::set_guest_last_error(error); 0 };
    if template.is_null() {
        return crate::kernel32::CreateDirectoryW(destination, security);
    }
    let Some(template) = (unsafe { rt::wide_to_string(template) }) else {
        return fail(87);
    };
    let Some(destination) = (unsafe { rt::wide_to_string(destination) }) else {
        return fail(87);
    };
    let result = (|| {
        let template = host_path(&template)?;
        let metadata = std::fs::metadata(&template)?;
        if !metadata.is_dir() {
            return Err(std::io::ErrorKind::NotADirectory.into());
        }
        let attributes = file_attributes::for_path(&template, &metadata);
        let destination = writable_host_path(&destination)?;
        std::fs::create_dir(&destination)?;
        if attributes & !0x10 != 0 {
            if let Err(error) = file_attributes::set(&destination, attributes) {
                let _ = std::fs::remove_dir(&destination);
                return Err(error);
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => 1,
        Err(error) => fail(file_error(&error)),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn guest_volume_guid_round_trips_to_a_multistring_drive_root() {
    let drive = GetLogicalDrives().trailing_zeros();
    assert!(drive < 26);
    let root = [u16::from(b'A' + drive as u8), 58, 92, 0];
    let mut volume = [0u16; 50];
    let mut needed = 0;
    let mut output = [0xffffu16; 6];
    unsafe {
        assert_eq!(GetVolumeNameForVolumeMountPointW(root.as_ptr(), volume.as_mut_ptr(), 50), 1);
        assert_eq!(GetVolumePathNamesForVolumeNameW(volume.as_ptr(), std::ptr::null_mut(), 0, &mut needed), 0);
        assert_eq!(rt::guest_last_error(), 234);
        assert_eq!(needed, 5);
        assert_eq!(GetVolumePathNamesForVolumeNameW(volume.as_ptr(), output.as_mut_ptr(), 5, &mut needed), 1);
    }
    assert_eq!(output[..4], root);
    assert_eq!(output[4..], [0, 0xffff]);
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

pub unsafe extern "win64" fn GetVolumePathNameA(
    file: *const u8, output: *mut u8, capacity: u32,
) -> i32 {
    if file.is_null() || output.is_null() || capacity == 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    if capacity < 3 {
        rt::set_guest_last_error(206); // ERROR_FILENAME_EXCED_RANGE
        return 0;
    }
    let name = unsafe { ansi_path(file) };
    let mut root = [0u16; 4];
    let status = unsafe { GetVolumePathNameW(
        name.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), root.as_mut_ptr(), 4,
    ) };
    if status != 0 {
        let mut root = root.map(|unit| unit as u8);
        let written = usize::min(capacity as usize, root.len());
        root[written - 1] = 0;
        unsafe { std::ptr::copy_nonoverlapping(root.as_ptr(), output, written) };
    }
    status
}

fn set_disk_file_allocation(handle: usize, length: u64) -> Result<(), u32> {
    with_file(handle, |host| {
        let HostFile::Disk {
            file,
            #[cfg(target_os = "linux")]
            granted_access,
            ..
        } = host else { return Err(6) };
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            unsafe extern "C" {
                fn fallocate(fd: i32, mode: i32, offset: i64, length: i64) -> i32;
            }
            if *granted_access & 2 == 0 {
                return Err(5);
            }
            let size = file.metadata().map_err(disk_resize_error)?.len();
            const KEEP_SIZE: i32 = 1;
            if length != 0 && unsafe { fallocate(file.as_raw_fd(), KEEP_SIZE, 0, length as i64) } != 0 {
                return Err(disk_resize_error(std::io::Error::last_os_error()));
            }
            if length <= size {
                file.set_len(length).map_err(disk_resize_error)?;
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsRawHandle, RawHandle};
            #[link(name = "kernel32")]
            unsafe extern "system" {
                #[link_name = "SetFileInformationByHandle"]
                fn native_set_file_info(handle: RawHandle, class: u32, data: *const u64, size: u32) -> i32;
            }
            if unsafe { native_set_file_info(file.as_raw_handle(), 5, &length, 8) } == 0 {
                Err(disk_resize_error(std::io::Error::last_os_error()))
            } else {
                Ok(())
            }
        }
    }).unwrap_or(Err(6))
}

fn disk_resize_error(error: std::io::Error) -> u32 {
    use std::io::ErrorKind;
    #[cfg(windows)]
    if let Some(code) = error.raw_os_error() {
        return code as u32;
    }
    match error.kind() {
        ErrorKind::StorageFull => 112,
        ErrorKind::PermissionDenied => 5,
        ErrorKind::InvalidInput => 87,
        ErrorKind::Unsupported => 50,
        _ => 29,
    }
}

fn resize_disk_file(handle: usize, length: Option<u64>) -> Result<(), u32> {
    use std::io::Seek;

    with_file(handle, |host| {
        let HostFile::Disk {
            file,
            #[cfg(target_os = "linux")]
            granted_access,
            ..
        } = host else {
            return Err(6);
        };
        #[cfg(target_os = "linux")]
        if *granted_access & 2 == 0 { // FILE_WRITE_DATA
            return Err(5);
        }
        let length = match length {
            Some(length) => length,
            None => file.stream_position().map_err(disk_resize_error)?,
        };
        file.set_len(length).map_err(disk_resize_error)
    }).unwrap_or(Err(6))
}

pub(crate) fn crt_set_file_length(handle: usize, length: u64) -> Result<(), i32> {
    resize_disk_file(handle, Some(length)).map_err(|code| match code {
        5 | 6 => 9, // EBADF
        32 | 33 => 13, // EACCES
        39 | 112 => 28, // ENOSPC
        87 => 22, // EINVAL
        _ => 5, // EIO
    })
}

pub(crate) fn disk_file_size(handle: usize) -> std::io::Result<u64> {
    with_file(handle, |host| match host {
        HostFile::Disk { file, .. } => file.metadata().map(|info| info.len()),
        _ => Err(std::io::ErrorKind::NotSeekable.into()),
    })
    .unwrap_or_else(|| Err(std::io::ErrorKind::NotSeekable.into()))
}

pub fn supports_file_control(code: u32) -> bool {
    matches!(code, 0x900c4 | 0x980c8 | 0x940cf)
}

#[cfg(target_os = "linux")]
pub(crate) unsafe fn file_control(
    handle: usize, code: u32, input: *const u8, size: u32, output: *mut u8, capacity: u32,
) -> Result<u32, (u32, u32)> {
    if code != 0x940cf {
        return unsafe { modify_file_control(handle, code, input, size) }
            .map(|()| 0)
            .map_err(|code| (code, 0));
    }
    if input.is_null() || size < 16 || (capacity != 0 && output.is_null()) {
        return Err((87, 0));
    }
    let [offset, length] = unsafe { input.cast::<[i64; 2]>().read_unaligned() };
    let end = offset.checked_add(length).filter(|_| offset >= 0 && length >= 0).ok_or((87, 0))?;
    unsafe { query_allocated_ranges(handle, offset, end, output, capacity) }
}

#[cfg(windows)]
pub(crate) unsafe fn file_control(
    handle: usize, code: u32, input: *const u8, size: u32, output: *mut u8, capacity: u32,
) -> Result<u32, (u32, u32)> {
    use std::os::windows::io::{AsRawHandle, RawHandle};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "DeviceIoControl"]
        fn native_control(
            handle: RawHandle, code: u32, input: *const u8, size: u32, output: *mut u8,
            capacity: u32, written: *mut u32, overlapped: *mut u8,
        ) -> i32;
    }

    let file = with_file(handle, |entry| match entry {
        HostFile::Disk { file, .. } => file.try_clone().map_err(|error| (disk_resize_error(error), 0)),
        _ => Err((6, 0)),
    }).unwrap_or(Err((6, 0)))?;

    let mut written = 0;
    let result = unsafe {
        native_control(file.as_raw_handle(), code, input, size, output, capacity, &mut written,
            std::ptr::null_mut())
    };
    if result == 0 {
        Err((disk_resize_error(std::io::Error::last_os_error()), written))
    } else {
        Ok(written)
    }
}

#[cfg(target_os = "linux")]
unsafe fn query_allocated_ranges(
    handle: usize, offset: i64, end: i64, output: *mut u8, capacity: u32,
) -> Result<u32, (u32, u32)> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    }

    let (end, scan) = with_file(handle, |entry| {
        let HostFile::Disk { file, granted_access, .. } = entry else { return Err((6, 0)) };
        if *granted_access & 1 == 0 {
            return Err((5, 0));
        }
        let metadata = file.metadata().map_err(|error| (disk_resize_error(error), 0))?;
        if !metadata.is_file() {
            return Err((1, 0));
        }
        let end = (end as u64).min(metadata.len()) as i64;
        let scan = if offset < end && file_attributes::for_handle(file, &metadata) & 0x200 != 0 {
            // Reopen the file description so SEEK_DATA and SEEK_HOLE never alter the guest cursor.
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            Some(File::open(path).map_err(|error| (file_error(&error), 0))?)
        } else {
            None
        };
        Ok((end, scan))
    }).unwrap_or(Err((6, 0)))?;

    let mut position = offset;
    let mut written = 0;
    while position < end {
        let (start, limit) = if let Some(file) = &scan {
            const SEEK_DATA: i32 = 3;
            const SEEK_HOLE: i32 = 4;
            let data = unsafe { lseek(file.as_raw_fd(), position, SEEK_DATA) };
            if data < 0 {
                let error = std::io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(6) => break, // ENXIO: no data at or after the offset.
                    Some(22 | 95) => (position, end), // Treat the remaining bytes as allocated.
                    _ => return Err((file_error(&error), written)),
                }
            } else if data >= end {
                break;
            } else {
                let hole = unsafe { lseek(file.as_raw_fd(), data, SEEK_HOLE) };
                if hole <= data {
                    return Err((29, written));
                }
                (data, hole.min(end))
            }
        } else {
            (position, end)
        };

        if capacity - written < 16 {
            return Err((234, written));
        }
        unsafe { output.add(written as usize).cast::<[i64; 2]>().write_unaligned([start, limit - start]) };
        written += 16;
        position = limit;
    }
    Ok(written)
}

#[cfg(target_os = "linux")]
unsafe fn modify_file_control(handle: usize, code: u32, input: *const u8, size: u32) -> Result<(), u32> {
    match code {
        0x900c4 => unsafe { set_sparse_control(handle, input, size) },
        0x980c8 => {
            if input.is_null() || size < 16 {
                return Err(87);
            }
            let [offset, end] = unsafe { input.cast::<[i64; 2]>().read_unaligned() };
            if offset < 0 || end < offset {
                return Err(87);
            }
            zero_file_range(handle, offset as u64, end as u64)
        }
        _ => Err(1),
    }
}

#[cfg(target_os = "linux")]
fn zero_file_range(handle: usize, offset: u64, end: u64) -> Result<(), u32> {
    use std::os::{fd::AsRawFd, unix::fs::FileExt};
    unsafe extern "C" {
        fn fallocate(fd: i32, mode: i32, offset: i64, length: i64) -> i32;
    }

    with_file(handle, |entry| {
        let HostFile::Disk { file, granted_access, .. } = entry else { return Err(6) };
        if *granted_access & 2 == 0 {
            return Err(5);
        }
        let metadata = file.metadata().map_err(disk_resize_error)?;
        if !metadata.is_file() {
            return Err(1);
        }
        let end = end.min(metadata.len());
        if offset >= end {
            return Ok(());
        }
        const KEEP_SIZE: i32 = 1;
        const PUNCH_HOLE: i32 = 2;
        const ZERO_RANGE: i32 = 16;
        let mode = if file_attributes::for_handle(file, &metadata) & 0x200 != 0 {
            PUNCH_HOLE
        } else {
            ZERO_RANGE
        };
        if unsafe { fallocate(file.as_raw_fd(), KEEP_SIZE | mode, offset as i64, (end - offset) as i64) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if !matches!(error.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput) {
            return Err(disk_resize_error(error));
        }
        let zeros = [0u8; 16 * 1024];
        let mut position = offset;
        while position < end {
            let length = (end - position).min(zeros.len() as u64) as usize;
            file.write_all_at(&zeros[..length], position).map_err(disk_resize_error)?;
            position += length as u64;
        }
        Ok(())
    }).unwrap_or(Err(6))
}

#[cfg(target_os = "linux")]
unsafe fn set_sparse_control(handle: usize, input: *const u8, size: u32) -> Result<(), u32> {
    let sparse = if size == 0 {
        true
    } else if input.is_null() {
        return Err(87);
    } else {
        unsafe { input.read() != 0 }
    };
    with_file(handle, |entry| {
        let HostFile::Disk { file, granted_access, .. } = entry else { return Err(6) };
        if *granted_access & 2 == 0 {
            return Err(5);
        }
        let metadata = file.metadata().map_err(disk_resize_error)?;
        if !metadata.is_file() {
            return Err(1);
        }
        if !sparse && file_attributes::for_handle(file, &metadata) & 0x200 != 0
            && compressed_file_size(&metadata) < metadata.len()
        {
            return Err(50);
        }
        file_attributes::set_sparse(file, sparse).map_err(disk_resize_error)
    }).unwrap_or(Err(6))
}

#[cfg(target_os = "linux")]
fn compressed_file_size(metadata: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.len().min(metadata.blocks().saturating_mul(512))
}

pub unsafe extern "win64" fn GetCompressedFileSizeA(path: *const u8, high: *mut u32) -> u32 {
    let wide = unsafe { ansi_path(path) };
    unsafe { GetCompressedFileSizeW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), high) }
}

pub unsafe extern "win64" fn GetCompressedFileSizeW(path: *const u16, high: *mut u32) -> u32 {
    if path.is_null() {
        rt::set_guest_last_error(87);
        return u32::MAX;
    }
    #[cfg(target_os = "linux")]
    {
        let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
        let size = match host_path(&path).and_then(std::fs::metadata) {
            Ok(metadata) if metadata.is_file() => compressed_file_size(&metadata),
            Ok(_) => {
                rt::set_guest_last_error(5);
                return u32::MAX;
            }
            Err(error) => {
                rt::set_guest_last_error(file_error(&error));
                return u32::MAX;
            }
        };
        if !high.is_null() {
            unsafe { high.write_unaligned((size >> 32) as u32) };
        }
        if size as u32 == u32::MAX {
            rt::set_guest_last_error(0);
        }
        size as u32
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetCompressedFileSizeW"]
            fn native_size(path: *const u16, high: *mut u32) -> u32;
        }
        let result = unsafe { native_size(path, high) };
        if result == u32::MAX {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32);
        }
        result
    }
}

pub unsafe extern "win64" fn GetFileSizeEx(handle: usize, size: *mut i64) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    match disk_file_size(handle) {
        Ok(bytes) => {
            unsafe { size.write_unaligned(bytes as i64) };
            1
        }
        Err(_) => {
            rt::set_guest_last_error(6);
            0
        }
    }
}

pub unsafe extern "win64" fn GetFileSize(handle: usize, file_size_high: *mut u32) -> u32 {
    let size = disk_file_size(handle).unwrap_or(0);
    if !file_size_high.is_null() {
        file_size_high.write((size >> 32) as u32);
    }
    size as u32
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
    let Some(path) = (unsafe { rt::wide_to_string(path) }).filter(|path| !path.is_empty()) else {
        rt::set_guest_last_error(123);
        return 0;
    };
    match writable_host_path(&path).and_then(std::fs::remove_dir) {
        Ok(()) => 1,
        Err(error) => {
            let code = match error.kind() {
                std::io::ErrorKind::NotFound => 3,
                std::io::ErrorKind::DirectoryNotEmpty => 145,
                _ => file_error(&error),
            };
            rt::set_guest_last_error(code);
            0
        }
    }
}

pub unsafe extern "win64" fn CopyFileA(existing: *const u8, new_name: *const u8, fail_if_exists: i32) -> i32 {
    let existing = unsafe { ansi_path(existing) };
    let new_name = unsafe { ansi_path(new_name) };
    unsafe {
        CopyFileW(
            existing.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
            new_name.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()),
            fail_if_exists,
        )
    }
}

pub unsafe extern "win64" fn CopyFileW(
    existing: *const u16,
    new_file: *const u16,
    fail_if_exists: i32,
) -> i32 {
    if existing.is_null() || new_file.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "CopyFileW"]
            fn native_copy_file(existing: *const u16, new_file: *const u16, fail: i32) -> i32;
        }
        let status = unsafe { native_copy_file(existing, new_file, fail_if_exists) };
        if status == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(2) as u32);
        }
        status
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;

        let src = rt::wide_to_string(existing).unwrap_or_default();
        let dst = rt::wide_to_string(new_file).unwrap_or_default();
        let copy = || -> std::io::Result<()> {
            let mut source = File::open(host_path(&src)?)?;
            let metadata = source.metadata()?;
            if !metadata.is_file() {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            let mut destination = File::options()
                .write(true)
                .create(fail_if_exists == 0)
                .create_new(fail_if_exists != 0)
                .open(writable_host_path(&dst)?)?;
            let target = destination.metadata()?;
            let target_attributes = file_attributes::for_handle(&destination, &target);
            if target_attributes & 0x3 != 0
                || (target.dev() == metadata.dev() && target.ino() == metadata.ino())
            {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            destination.set_len(0)?;
            std::io::copy(&mut source, &mut destination)?;
            destination.set_permissions(metadata.permissions())?;
            let attributes = file_attributes::for_handle(&source, &metadata);
            match file_attributes::set_for_handle(&destination, attributes) {
                Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {}
                result => result?,
            }
            Ok(())
        };
        match copy() {
            Ok(()) => 1,
            Err(error) => {
                rt::set_guest_last_error(if error.kind() == std::io::ErrorKind::AlreadyExists {
                    80 // ERROR_FILE_EXISTS
                } else {
                    file_error(&error)
                });
                0
            }
        }
    }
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

fn create_hard_link(source: &std::path::Path, destination: &std::path::Path) -> std::io::Result<()> {
    if source.symlink_metadata()?.is_dir() {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    std::fs::hard_link(source, destination)
}

pub unsafe extern "win64" fn CreateHardLinkW(
    file_name: *const u16,
    existing_file_name: *const u16,
    security_attributes: *const u8,
) -> i32 {
    if !security_attributes.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let source = rt::wide_to_string(existing_file_name).unwrap_or_default();
    let destination = rt::wide_to_string(file_name).unwrap_or_default();
    if source.is_empty() || destination.is_empty() {
        rt::set_guest_last_error(3);
        return 0;
    }
    let link = || {
        #[cfg(target_os = "linux")]
        if let Some(result) = drives::hard_link(&source, &destination) {
            return result;
        }
        create_hard_link(&writable_host_path(&source)?, &writable_host_path(&destination)?)
    };
    match link() {
        Ok(()) => 1,
        Err(error) => {
            #[cfg(windows)]
            let code = error.raw_os_error().map(|code| code as u32);
            #[cfg(not(windows))]
            let code = None;
            rt::set_guest_last_error(code.unwrap_or_else(|| match error.kind() {
                std::io::ErrorKind::CrossesDevices => 17,
                _ => file_error(&error),
            }));
            0
        }
    }
}

pub unsafe extern "win64" fn CreateSymbolicLinkW(
    symlink_file_name: *const u16,
    target_file_name: *const u16,
    flags: u32,
) -> u8 {
    if symlink_file_name.is_null() || target_file_name.is_null() || flags & !3 != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "CreateSymbolicLinkW"]
            fn host_create_symbolic_link(link: *const u16, target: *const u16, flags: u32) -> u8;
        }
        let result = unsafe { host_create_symbolic_link(symlink_file_name, target_file_name, flags) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
        0
    }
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
            ("COMPUTERNAME", "MEAD"),
            ("TEMP", r"C:\Windows\Temp"),
            ("TMP", r"C:\Windows\Temp"),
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
        rt::log!(format_args!("Cannot prepare a guest system font for XnView MP: {error}"));
    }
}

pub fn lookup_guest_env(name: &str) -> Option<String> {
    let env = GUEST_ENV.lock().unwrap();
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

pub unsafe extern "win64" fn SetEnvironmentVariableA(name: *const u8, value: *const u8) -> i32 {
    let name = unsafe { ansi_path(name) };
    let value = unsafe { ansi_path(value) };
    unsafe {
        SetEnvironmentVariableW(
            name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()),
            value.as_ref().map_or(std::ptr::null(), |value| value.as_ptr()),
        )
    }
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

pub unsafe extern "win64" fn SetEnvironmentStringsW(new_env: *const u16) -> i32 {
    let block = match unsafe { read_process_environment(new_env.cast(), true) } {
        Ok(block) => block,
        Err(error) => {
            rt::set_guest_last_error(error);
            return 0;
        }
    };
    if replace_guest_environment(&block).is_err() {
        rt::set_guest_last_error(87);
        return 0;
    }
    1
}

fn shell_existing_path_with_extension(path: &str, flags: u32) -> Option<String> {
    let exists = |path: &str| host_path(path).is_ok_and(|host| host.is_file());
    let leaf = path.rsplit(['\\', '/', ':']).next().unwrap_or_default();
    if flags == 0 || (leaf.contains('.') && flags & 0x40 == 0) {
        return exists(path).then(|| path.to_owned());
    }
    if path.encode_utf16().count() + 4 >= 260 {
        return None;
    }
    [".pif", ".com", ".exe", ".bat", ".lnk", ".cmd"].into_iter()
        .enumerate()
        .filter(|(bit, _)| flags & (1 << bit) != 0)
        .map(|(_, extension)| format!("{path}{extension}"))
        .find(|candidate| exists(candidate))
}

pub unsafe extern "win64" fn PathFileExistsDefExtW(path: *mut u16, flags: u32) -> i32 {
    let Some(input) = (unsafe { bounded_path(path, 260) }) else { return 0 };
    let input = String::from_utf16_lossy(&input);
    let Some(extended) = shell_existing_path_with_extension(&input, flags) else { return 0 };
    if extended != input {
        for (offset, unit) in extended.encode_utf16().chain([0]).enumerate() {
            unsafe { path.add(offset).write_unaligned(unit) };
        }
    }
    1
}

pub unsafe extern "win64" fn PathFileExistsDefExtA(path: *mut u8, flags: u32) -> i32 {
    if path.is_null() {
        return 0;
    }
    let original = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let page = crate::kernel32::GetACP();
    let (input, _) = crate::kernel32::decode_code_page(original, page);
    let Some(extended) = shell_existing_path_with_extension(&input, flags) else { return 0 };
    if extended != input {
        let (bytes, _) = crate::kernel32::encode_code_page(&extended, page, b'?');
        if bytes.len() >= 260 {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), path, bytes.len());
            path.add(bytes.len()).write(0);
        }
    }
    1
}

fn find_existing_shell_file<'a>(file: &str, directories: impl IntoIterator<Item = &'a str>, extensions: u32) -> Option<String> {
    for directory in directories {
        let candidate = if directory.is_empty() {
            file.to_owned()
        } else {
            format!("{}\\{file}", directory.trim_end_matches(['\\', '/']))
        };
        if let Some(candidate) = shell_existing_path_with_extension(&candidate, extensions) {
            return crate::kernel32::guest_absolute_path(&candidate);
        }
    }
    None
}

fn find_shell_file_on_path(file: &str, directories: impl Iterator<Item = String>, extensions: u32) -> Option<String> {
    if file.is_empty() || file.contains(['\\', '/', ':']) {
        return None;
    }
    for directory in directories.take_while(|directory| !directory.is_empty()) {
        if let Some(path) = find_existing_shell_file(file, [directory.as_str()], extensions) {
            return Some(path);
        }
    }
    let search_path = lookup_guest_env("PATH").unwrap_or_default();
    let directories = [r"C:\Windows\System32", r"C:\Windows\System", r"C:\Windows"]
        .into_iter()
        .chain(search_path.split(';').map(|item| item.trim_start().trim_matches('"')).filter(|item| !item.is_empty()));
    find_existing_shell_file(file, directories, extensions)
}

pub unsafe fn find_on_shell_path_wide(file: *mut u16, other: impl Fn(usize) -> *const u16, extensions: u32) -> i32 {
    let Some(name) = (unsafe { bounded_path(file, 260) }) else { return 0 };
    let name = String::from_utf16_lossy(&name);
    let directories = (0..).map_while(|index| unsafe { rt::wide_to_string(other(index)) });
    let Some(path) = find_shell_file_on_path(&name, directories, extensions) else { return 0 };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    if units.len() > 260 {
        return 0;
    }
    for (index, unit) in units.into_iter().enumerate() {
        unsafe { file.add(index).write_unaligned(unit) };
    }
    1
}

pub unsafe fn find_on_shell_path_ansi(file: *mut u8, other: impl Fn(usize) -> *const u8, extensions: u32) -> i32 {
    let page = crate::kernel32::GetACP();
    let read = |pointer: *const u8| {
        if pointer.is_null() {
            return None;
        }
        let bytes = unsafe { std::ffi::CStr::from_ptr(pointer.cast()) }.to_bytes();
        Some(crate::kernel32::decode_code_page(bytes, page).0.into_owned())
    };
    let Some(name) = read(file) else { return 0 };
    let directories = (0..).map_while(|index| read(other(index)));
    let Some(path) = find_shell_file_on_path(&name, directories, extensions) else { return 0 };
    let (bytes, _) = crate::kernel32::encode_code_page(&path, page, b'?');
    if bytes.len() >= 260 {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), file, bytes.len());
        file.add(bytes.len()).write(0);
    }
    1
}

pub unsafe extern "win64" fn PathFindOnPathExW(file: *mut u16, other: *const *const u16, extensions: u32) -> i32 {
    unsafe { find_on_shell_path_wide(file, |index| {
        if other.is_null() { std::ptr::null() } else { other.add(index).read_unaligned() }
    }, extensions) }
}

pub unsafe extern "win64" fn PathFindOnPathExA(file: *mut u8, other: *const *const u8, extensions: u32) -> i32 {
    unsafe { find_on_shell_path_ansi(file, |index| {
        if other.is_null() { std::ptr::null() } else { other.add(index).read_unaligned() }
    }, extensions) }
}

pub unsafe extern "win64" fn PathFindOnPathW(file: *mut u16, other: *const *const u16) -> i32 {
    unsafe { PathFindOnPathExW(file, other, 0) }
}

pub unsafe extern "win64" fn PathFindOnPathA(file: *mut u8, other: *const *const u8) -> i32 {
    unsafe { PathFindOnPathExA(file, other, 0) }
}

#[test]
fn shell_find_on_path_extensions_only_try_selected_suffixes() {
    let root = std::env::temp_dir().join(format!("mead-path-ext-{}", std::process::id()));
    let executable = root.with_extension("exe");
    std::fs::write(&executable, []).unwrap();
    let path = root.to_string_lossy();
    assert!(shell_existing_path_with_extension(&path, 2).is_none());
    assert_eq!(shell_existing_path_with_extension(&path, 4).as_deref(), executable.to_str());
    std::fs::remove_file(executable).unwrap();
}

#[test]
fn shell_find_on_path_searches_explicit_directories_and_preserves_failures() {
    let directory = std::env::temp_dir();
    let directory = std::ffi::CString::new(directory.to_string_lossy().as_bytes()).unwrap();
    let entries = [directory.as_ptr().cast(), std::ptr::null()];
    let mut file = [0u8; 260];
    file[..9].copy_from_slice(b"dir\\file\0");
    assert_eq!(unsafe { PathFindOnPathA(file.as_mut_ptr(), entries.as_ptr()) }, 0);
    assert_eq!(&file[..9], b"dir\\file\0");
    let directory_path = std::env::temp_dir();
    let name = format!("mead-path-test-{}", std::process::id());
    let host = directory_path.join(&name);
    std::fs::write(&host, []).unwrap();
    file.fill(0);
    file[..name.len()].copy_from_slice(name.as_bytes());
    let found = unsafe { PathFindOnPathA(file.as_mut_ptr(), entries.as_ptr()) };
    std::fs::remove_file(host).unwrap();
    assert_eq!(found, 1);
    assert!(unsafe { std::ffi::CStr::from_ptr(file.as_ptr().cast()) }.to_string_lossy().ends_with(&name));
}

fn shell_search_and_qualify(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    if path.contains(['\\', '/', ':']) {
        return crate::kernel32::guest_absolute_path(path);
    }

    let arguments = rt::guest_args();
    let application = arguments.first().and_then(|name| name.rsplit_once(['\\', '/']))
        .map(|(directory, _)| directory);
    let search_path = lookup_guest_env("PATH").unwrap_or_default();
    let current = lookup_guest_env("NoDefaultCurrentDirectoryInExePath").is_none();
    let directories = application.into_iter()
        .chain(current.then_some(""))
        .chain([r"C:\Windows\System32", r"C:\Windows\System", r"C:\Windows"])
        .chain(search_path.split(';').map(|item| item.trim_matches('"')).filter(|item| !item.is_empty()));
    find_existing_shell_file(path, directories, 0)
        .or_else(|| crate::kernel32::guest_absolute_path(path))
}

pub unsafe extern "win64" fn PathSearchAndQualifyW(
    path: *const u16, output: *mut u16, capacity: u32,
) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }).and_then(|path| shell_search_and_qualify(&path)) else {
        return 0;
    };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    if output.is_null() || units.len() > capacity as usize {
        return 0;
    }
    for (index, unit) in units.into_iter().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    1
}

pub unsafe extern "win64" fn PathSearchAndQualifyA(
    path: *const u8, output: *mut u8, capacity: u32,
) -> i32 {
    if path.is_null() {
        return 0;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let page = crate::kernel32::GetACP();
    let (path, _) = crate::kernel32::decode_code_page(bytes, page);
    let Some(path) = shell_search_and_qualify(&path) else { return 0 };
    let (bytes, _) = crate::kernel32::encode_code_page(&path, page, b'?');
    if output.is_null() || bytes.len() >= capacity as usize {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        output.add(bytes.len()).write(0);
    }
    1
}

#[test]
fn shell_path_search_and_qualify_accepts_missing_leaf_and_bounds_output() {
    let path = c".\\mead-absent-leaf".as_ptr().cast();
    let mut output = [0x55u8; 512];
    unsafe {
        assert_eq!(PathSearchAndQualifyA(path, output.as_mut_ptr(), 1), 0);
        assert_eq!(output[0], 0x55);
        assert_eq!(PathSearchAndQualifyA(path, output.as_mut_ptr(), 512), 1);
        let qualified = std::ffi::CStr::from_ptr(output.as_ptr().cast()).to_string_lossy();
        assert_eq!(qualified.as_ref(), crate::kernel32::guest_absolute_path(".\\mead-absent-leaf").unwrap());
    }
}

fn search_path(path: Option<&str>, name: &str, extension: Option<&str>) -> Option<String> {
    let leaf = name.rsplit(['\\', '/']).next()?;
    if leaf.is_empty() {
        return None;
    }
    let name = if !leaf.contains('.') {
        format!("{name}{}", extension.unwrap_or_default())
    } else {
        name.to_owned()
    };
    let exists = |candidate: &str| {
        if !host_path(candidate).is_ok_and(|path| path.is_file()) {
            return None;
        }
        crate::kernel32::guest_absolute_path(candidate)
    };
    if name.contains(['\\', '/', ':']) {
        return exists(&name);
    }

    let mut directories = Vec::new();
    if let Some(path) = path {
        directories.extend(path.split(';').map(str::to_owned));
    } else {
        if let Some(application) = rt::guest_args().first() {
            if let Some((directory, _)) = application.rsplit_once(['\\', '/']) {
                directories.push(directory.to_owned());
            }
        }
        directories.extend([String::new(), r"C:\Windows\System32".into(), r"C:\Windows".into()]);
        if let Some(path) = lookup_guest_env("PATH") {
            directories.extend(path.split(';').map(str::to_owned));
        }
    }
    directories.iter().find_map(|directory| {
        let directory = directory.trim_matches('"');
        let candidate = if directory.is_empty() {
            name.clone()
        } else {
            format!("{}\\{name}", directory.trim_end_matches(['\\', '/']))
        };
        exists(&candidate)
    })
}

pub unsafe extern "win64" fn SearchPathW(
    path: *const u16,
    file_name: *const u16,
    extension: *const u16,
    buffer_length: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    let path = unsafe { rt::wide_to_string(path) };
    let name = unsafe { rt::wide_to_string(file_name) }.unwrap_or_default();
    let extension = unsafe { rt::wide_to_string(extension) };
    let Some(found) = search_path(path.as_deref(), &name, extension.as_deref()) else {
        rt::set_guest_last_error(2);
        return 0;
    };
    let found: Vec<_> = found.encode_utf16().chain([0]).collect();
    unsafe { crate::kernel32::GetFullPathNameW(found.as_ptr(), buffer_length, buffer, file_part) }
}

pub unsafe extern "win64" fn SearchPathA(
    path: *const u8,
    file_name: *const u8,
    extension: *const u8,
    buffer_length: u32,
    buffer: *mut u8,
    file_part: *mut *mut u8,
) -> u32 {
    let decode = |pointer: *const u8| {
        (!pointer.is_null()).then(|| {
            let bytes = unsafe { std::ffi::CStr::from_ptr(pointer.cast()) }.to_bytes();
            crate::kernel32::decode_code_page(bytes, crate::kernel32::GetACP()).0.into_owned()
        })
    };
    let path = decode(path);
    let name = decode(file_name).unwrap_or_default();
    let extension = decode(extension);
    let Some(found) = search_path(path.as_deref(), &name, extension.as_deref()) else {
        rt::set_guest_last_error(2);
        return 0;
    };
    let (bytes, _) = crate::kernel32::encode_code_page(&found, crate::kernel32::GetACP(), b'?');
    let needed = bytes.len() as u32 + 1;
    if buffer.is_null() || buffer_length < needed {
        return needed;
    }
    unsafe {
        buffer.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        buffer.add(bytes.len()).write(0);
        if !file_part.is_null() {
            let offset = bytes.iter().rposition(|byte| matches!(byte, b'\\' | b'/')).map_or(0, |index| index + 1);
            file_part.write_unaligned(buffer.add(offset));
        }
    }
    needed - 1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn archive_ansi_file_exports_search_and_move_without_overwriting() {
    let directory = std::env::temp_dir().join(format!("mead-archive-path-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let source = directory.join("input.arc");
    let destination = directory.join("output.arc");
    std::fs::write(&source, b"source").unwrap();
    std::fs::write(&destination, b"destination").unwrap();
    let c_path = |path: &std::path::Path| std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let search = c_path(&directory);
    let source_arg = c_path(&source);
    let destination_arg = c_path(&destination);

    let mut output = [0u8; 512];
    let mut part = std::ptr::null_mut();
    let (found, leaf, no_replace, replace) = unsafe {
        assert_eq!(CopyFileA(source_arg.as_ptr().cast(), destination_arg.as_ptr().cast(), 1), 0);
        assert_eq!(rt::guest_last_error(), 80);
        assert_eq!(std::fs::read(&destination).unwrap(), b"destination");
        assert_eq!(CopyFileA(source_arg.as_ptr().cast(), source_arg.as_ptr().cast(), 0), 0);
        assert_eq!(std::fs::read(&source).unwrap(), b"source");
        assert_eq!(SetFileAttributesA(destination_arg.as_ptr().cast(), 1), 1);
        assert_eq!(CopyFileA(source_arg.as_ptr().cast(), destination_arg.as_ptr().cast(), 0), 0);
        assert_eq!(SetFileAttributesA(destination_arg.as_ptr().cast(), 0x80), 1);
        assert_eq!(CopyFileA(source_arg.as_ptr().cast(), destination_arg.as_ptr().cast(), 0), 1);
        assert_eq!(std::fs::read(&destination).unwrap(), b"source");
        assert_eq!(MoveFileA(source_arg.as_ptr().cast(), destination_arg.as_ptr().cast()), 0);
        let found = SearchPathA(
            search.as_ptr().cast(), c"input".as_ptr().cast(), c".arc".as_ptr().cast(),
            output.len() as u32, output.as_mut_ptr(), &mut part,
        );
        let leaf = (!part.is_null()).then(|| std::ffi::CStr::from_ptr(part.cast()).to_bytes().to_vec());
        let no_replace = MoveFileExA(source_arg.as_ptr().cast(), destination_arg.as_ptr().cast(), 0);
        let replace = MoveFileExA(source_arg.as_ptr().cast(), destination_arg.as_ptr().cast(), 1);
        (found, leaf, no_replace, replace)
    };
    let final_contents = std::fs::read(destination).unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    assert_ne!(found, 0);
    assert_eq!(leaf.as_deref(), Some(b"input.arc".as_slice()));
    assert_eq!((no_replace, replace), (0, 1));
    assert_eq!(final_contents, b"source");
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

pub unsafe extern "win64" fn GetWindowsDirectoryA(buffer: *mut u8, size: u32) -> u32 {
    let path = b"C:\\Windows\0";
    if buffer.is_null() || size < path.len() as u32 {
        return path.len() as u32;
    }
    unsafe { std::ptr::copy_nonoverlapping(path.as_ptr(), buffer, path.len()) };
    (path.len() - 1) as u32
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProfileIntW(
    section: *const u16, key: *const u16, default_value: i32,
) -> u32 {
    let (Some(section), Some(key)) = (
        unsafe { rt::wide_to_string(section) }, unsafe { rt::wide_to_string(key) },
    ) else {
        return default_value as u32;
    };
    let Ok(bytes) = host_path(r"C:\Windows\win.ini").and_then(std::fs::read) else {
        return default_value as u32;
    };
    let text = if let Some((encoding, skip)) = encoding_rs::Encoding::for_bom(&bytes) {
        encoding.decode_without_bom_handling(&bytes[skip..]).0
    } else {
        crate::kernel32::decode_code_page(&bytes, crate::kernel32::GetACP()).0
    };
    profile_integer(&text, &section, &key, default_value as u32)
}

#[cfg(target_os = "linux")]
fn profile_integer(text: &str, section: &str, key: &str, default_value: u32) -> u32 {
    let equal = |left: &str, right: &str| {
        let fold = crate::kernel32::ordinal_uppercase_unit;
        left.encode_utf16().map(fold).eq(right.encode_utf16().map(fold))
    };
    let mut in_section = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|line| line.rsplit_once(']')) {
            in_section = equal(name.0.trim(), section.trim());
        } else if in_section {
            if let Some((name, value)) = line.split_once('=') {
                if equal(name.trim(), key.trim()) {
                    let value = value.trim();
                    let value = value.strip_prefix('"').and_then(|value| value.strip_suffix('"'))
                        .or_else(|| value.strip_prefix('\'').and_then(|value| value.strip_suffix('\'')))
                        .unwrap_or(value);
                    return if value.is_empty() {
                        default_value
                    } else {
                        crate::ntdll::parse_integer(value.encode_utf16().take(29), 0)
                    };
                }
            }
        }
    }
    default_value
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn profile_integer_reads_case_insensitive_sections_and_signed_values() {
    let sample = "[other]\nCount=10\n[Settings]\n Count = \"-21\"\nZero=none\nEmpty=\n";
    assert_eq!(profile_integer(sample, "settings", "COUNT", 42), (-21i32) as u32);
    assert_eq!(profile_integer(sample, "settings", "zero", 42), 0);
    assert_eq!(profile_integer(sample, "settings", "empty", 42), 42);
    assert_eq!(profile_integer(sample, "settings", "missing", 42), 42);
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

pub(crate) const MAX_ENVIRONMENT_UNITS: usize = 1 << 20;

pub(crate) fn replace_guest_environment(block: &[u16]) -> std::io::Result<()> {
    let variables = parse_environment(block)?;
    *GUEST_ENV.lock().unwrap() = variables;
    Ok(())
}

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

pub(crate) unsafe fn read_process_environment(
    source: *const u8,
    unicode: bool,
) -> Result<Vec<u16>, u32> {
    if source.is_null() {
        return Err(87);
    }
    if !unicode {
        let mut previous_zero = false;
        for index in 0..32_767 {
            let zero = unsafe { source.add(index).read() } == 0;
            if zero && previous_zero {
                let bytes = unsafe { std::slice::from_raw_parts(source, index + 1) };
                let text = crate::kernel32::decode_code_page(bytes, crate::kernel32::GetACP()).0;
                let block: Vec<_> = text.encode_utf16().collect();
                parse_environment(&block).map_err(|_| 87u32)?;
                return Ok(block);
            }
            previous_zero = zero;
        }
        return Err(87);
    }
    let mut block = Vec::new();
    for index in 0..MAX_ENVIRONMENT_UNITS {
        let unit = unsafe { source.cast::<u16>().add(index).read_unaligned() };
        let end = unit == 0 && block.last() == Some(&0);
        block.push(unit);
        if end {
            parse_environment(&block).map_err(|_| 87u32)?;
            return Ok(block);
        }
    }
    Err(87) // ERROR_INVALID_PARAMETER
}

#[cfg(test)]
#[test]
fn ansi_process_environment_decodes_using_guest_code_page() {
    let text = "MEAD_CHILD_TEST=café\0\0";
    let (bytes, _) = crate::kernel32::encode_code_page(text, crate::kernel32::GetACP(), b'?');
    let wide = unsafe { read_process_environment(bytes.as_ptr(), false) }.unwrap();
    assert_eq!(String::from_utf16(&wide).unwrap(), text);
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

pub fn guest_environment_block_oem() -> Vec<u8> {
    let text = String::from_utf16_lossy(&guest_environment_block());
    crate::kernel32::encode_code_page(&text, crate::kernel32::GetOEMCP(), b'?').0
}

type EnvironmentSnapshots =
    std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<usize, usize>>>;

static NARROW_ENVIRONMENT_SNAPSHOTS: EnvironmentSnapshots =
    std::sync::LazyLock::new(Default::default);
static WIDE_ENVIRONMENT_SNAPSHOTS: EnvironmentSnapshots =
    std::sync::LazyLock::new(Default::default);

fn record_environment_snapshot<T>(snapshots: &EnvironmentSnapshots, block: Vec<T>) -> usize {
    let block = block.into_boxed_slice();
    let length = block.len();
    let address = Box::into_raw(block) as *mut T as usize;
    snapshots.lock().unwrap().insert(address, length);
    address
}

fn free_environment_snapshot<T>(snapshots: &EnvironmentSnapshots, address: usize) -> i32 {
    let Some(length) = snapshots.lock().unwrap().remove(&address) else {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    };
    let block = std::ptr::slice_from_raw_parts_mut(address as *mut T, length);
    // Each map contains only snapshots allocated with its own element type.
    drop(unsafe { Box::from_raw(block) });
    1
}

pub extern "win64" fn GetEnvironmentStringsA() -> usize {
    record_environment_snapshot(&NARROW_ENVIRONMENT_SNAPSHOTS, guest_environment_block_oem())
}

pub extern "win64" fn FreeEnvironmentStringsA(block: usize) -> i32 {
    free_environment_snapshot::<u8>(&NARROW_ENVIRONMENT_SNAPSHOTS, block)
}

/// The guest environment as a double-NUL-terminated UTF-16 block.
pub unsafe extern "win64" fn GetEnvironmentStringsW() -> usize {
    record_environment_snapshot(&WIDE_ENVIRONMENT_SNAPSHOTS, guest_environment_block())
}

pub extern "win64" fn FreeEnvironmentStringsW(block: usize) -> i32 {
    free_environment_snapshot::<u16>(&WIDE_ENVIRONMENT_SNAPSHOTS, block)
}

#[cfg(test)]
mod tests {
    #[test]
    fn environment_snapshots_can_be_freed_independently() {
        let first = unsafe { super::GetEnvironmentStringsW() };
        let second = unsafe { super::GetEnvironmentStringsW() };
        assert_ne!(first, second);
        assert_eq!(super::FreeEnvironmentStringsW(first + 2), 0);
        assert_eq!(super::FreeEnvironmentStringsW(first), 1);
        assert_eq!(super::FreeEnvironmentStringsW(first), 0);
        assert_eq!(super::FreeEnvironmentStringsW(second), 1);
    }

    #[test]
    fn environment_exports_replace_the_guest_block_and_apply_search_policy() {
        const CHILD: &str = "MEAD_TEST_ENVIRONMENT_EXPORTS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "storage::tests::environment_exports_replace_the_guest_block_and_apply_search_policy"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
            return;
        }

        use crate::kernel32::NeedCurrentDirectoryForExePathW;
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
        let bare = wide("program.exe");
        let relative = wide(r".\program.exe");
        let old = wide("Old=old\0");
        let replacement = wide("NODEFAULTCURRENTDIRECTORYINEXEPATH=\0=C:=C:\\demo\0");
        let malformed = wide("MissingEquals\0");
        unsafe {
            assert_eq!(super::SetEnvironmentStringsW(old.as_ptr()), 1);
            let narrow = super::GetEnvironmentStringsA();
            assert_ne!(narrow, 0);
            assert_eq!(NeedCurrentDirectoryForExePathW(bare.as_ptr()), 1);
            assert_eq!(super::SetEnvironmentStringsW(replacement.as_ptr()), 1);
            assert_eq!(NeedCurrentDirectoryForExePathW(bare.as_ptr()), 0);
            assert_eq!(NeedCurrentDirectoryForExePathW(relative.as_ptr()), 1);
            assert_eq!(super::lookup_guest_env("Old"), None);
            assert_eq!(super::lookup_guest_env("=c:").as_deref(), Some(r"C:\demo"));
            assert_eq!(super::SetEnvironmentStringsW(malformed.as_ptr()), 0);
            assert_eq!(super::SetEnvironmentStringsW(std::ptr::null()), 0);
            assert_eq!(super::guest_environment_block(), replacement);
            let old_bytes = b"Old=old\0\0";
            assert_eq!(std::slice::from_raw_parts(narrow as *const u8, old_bytes.len()), old_bytes);
            assert_eq!(super::FreeEnvironmentStringsW(narrow), 0);
            assert_eq!(super::FreeEnvironmentStringsA(narrow), 1);
            assert_eq!(super::FreeEnvironmentStringsA(narrow), 0);
            let unicode = wide("Value=é\0");
            assert_eq!(super::SetEnvironmentStringsW(unicode.as_ptr()), 1);
            assert_eq!(super::guest_environment_block_oem(), "Value=é\0\0".as_bytes());
            assert_eq!(super::SetEnvironmentStringsW([0u16; 2].as_ptr()), 1);
            assert_eq!(super::guest_environment_block_oem(), [0, 0]);
            assert_eq!(NeedCurrentDirectoryForExePathW(bare.as_ptr()), 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[cfg(target_os = "linux")]
    #[test]
    fn move_file_preserves_existing_destinations_and_moves_cross_volume_files() {
        let directory = std::env::temp_dir().join(format!("mead-move-file-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("source");
        let target = directory.join("target");
        let occupied = directory.join("occupied");
        std::fs::write(&source, b"source").unwrap();
        std::fs::write(&occupied, b"existing").unwrap();
        let wide = |path: &std::path::Path| path.to_str().unwrap().encode_utf16().chain([0]).collect::<Vec<_>>();
        let from = wide(&source);
        let existing = wide(&occupied);
        assert_eq!(unsafe { MoveFileW(from.as_ptr(), existing.as_ptr()) }, 0);
        assert_eq!(rt::guest_last_error(), 183);
        assert_eq!(std::fs::read(&occupied).unwrap(), b"existing");
        assert_eq!(std::fs::read(&source).unwrap(), b"source");
        move_file_no_replace(&source, &target, true).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"source");
        assert!(!source.exists());
        let from = wide(&target);
        let to = wide(&source);
        assert_eq!(unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) }, 1);
        assert!(!target.exists());
        std::fs::remove_dir_all(directory).unwrap();
    }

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
            super::path_matches_spec(&path.encode_utf16().collect::<Vec<_>>(), &mask.encode_utf16().collect::<Vec<_>>(), 1)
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

    #[cfg(target_os = "linux")]
    #[test]
    fn temp_file_names_create_unique_files_only_for_zero_id() {
        let path = std::env::temp_dir().join(format!("mead-temp-name-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        let directory = path.to_str().unwrap();
        let (id, candidate) = temp_file_name(directory, "prefix", 0x1_00ab, true).unwrap();
        assert_eq!(id, 0xab);
        assert!(candidate.ends_with(r"\preAB.tmp"));
        assert!(!host_path(&candidate).unwrap().exists());
        let (first, first_name) = temp_file_name(directory, "prefix", 0, false).unwrap();
        let (second, second_name) = temp_file_name(directory, "prefix", 0, false).unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::metadata(host_path(&first_name).unwrap()).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(host_path(&second_name).unwrap()).unwrap().len(), 0);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn flush_file_view_writes_shared_changes_and_leaves_copy_private() {
        let path = std::env::temp_dir().join(format!("mead-flush-view-{}", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let mapping = unsafe {
            let file = CreateFileW(wide.as_ptr(), 0xc000_0000, 7, std::ptr::null(), 3, 0, 0);
            assert_ne!(file, usize::MAX);
            let mapping = CreateFileMappingW(file, std::ptr::null(), 4, 0, 0, std::ptr::null());
            assert_eq!(CloseHandle(file), 1);
            mapping
        };
        assert_ne!(mapping, 0);
        let shared = MapViewOfFile(mapping, 2, 0, 0, 0);
        let private = MapViewOfFile(mapping, 1, 0, 0, 0);
        assert_ne!(shared, 0);
        assert_ne!(private, 0);
        assert_eq!(CloseHandle(mapping), 1);
        unsafe { ((shared + 1) as *mut u8).write(b'X') };
        assert_eq!(FlushViewOfFile(shared + 1, 0), 1);
        unsafe { ((private + 2) as *mut u8).write(b'Y') };
        assert_eq!(FlushViewOfFile(private + 2, 1), 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"aXcdef");
        assert_eq!(FlushViewOfFile(shared + 1, 6), 0);
        assert_eq!(UnmapViewOfFile(shared), 1);
        assert_eq!(FlushViewOfFile(shared, 0), 0);
        assert_eq!(UnmapViewOfFile(private), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn file_information_reports_hard_link_identity() {
        let path = std::env::temp_dir().join(format!("mead-file-id-{}", std::process::id()));
        let link = path.with_extension("link");
        std::fs::write(&path, b"data").unwrap();
        std::fs::hard_link(&path, &link).unwrap();
        unsafe {
            let open = |path: &std::path::Path| {
                let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
                CreateFileW(wide.as_ptr(), 0x8000_0000, 7, std::ptr::null(), 3, 0, 0)
            };
            let first = open(&path);
            let second = open(&link);
            let mut a = [0u32; 13];
            let mut b = [0u32; 13];
            assert_eq!(GetFileInformationByHandle(first, a.as_mut_ptr().cast()), 1);
            assert_eq!(GetFileInformationByHandle(second, b.as_mut_ptr().cast()), 1);
            assert_eq!(a[7], b[7]);
            assert_eq!(a[9], 4);
            assert_eq!(a[10], 2);
            assert_eq!(b[10], 2);
            assert_eq!(a[11..], b[11..]);
            assert_ne!(a[11..], [0, 0]);
            let mut extended = [u64::MAX; 4];
            assert_eq!(GetFileInformationByHandleEx(first, 18, extended.as_mut_ptr().cast(), 23), 0);
            assert_eq!(rt::guest_last_error(), 122);
            assert_eq!(extended, [u64::MAX; 4]);
            assert_eq!(GetFileInformationByHandleEx(first, 18, extended.as_mut_ptr().cast(), 32), 1);
            assert_eq!(extended[0], u64::from(a[7]));
            assert_eq!(extended[1], (u64::from(a[11]) << 32) | u64::from(a[12]));
            assert_eq!(extended[2..], [0, u64::MAX]);
            let mut extended_link = [0; 3];
            assert_eq!(GetFileInformationByHandleEx(second, 18, extended_link.as_mut_ptr().cast(), 24), 1);
            assert_eq!(extended_link, extended[..3]);
            assert_eq!(GetFileInformationByHandle(first, std::ptr::null_mut()), 0);
            assert_eq!(rt::guest_last_error(), 87);
            assert_eq!(CloseHandle(first), 1);
            assert_eq!(CloseHandle(second), 1);
            assert_eq!(GetFileInformationByHandle(first, a.as_mut_ptr().cast()), 0);
            assert_eq!(rt::guest_last_error(), 6);
        }
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nt_disposition_requires_delete_access_and_removes_file_on_close() {
        let path = std::env::temp_dir().join(format!("mead-disposition-{}", std::process::id()));
        std::fs::write(&path, b"data").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let mut status = [0usize; 2];
        let delete = 1u8;
        unsafe {
            let open = |access| CreateFileW(wide.as_ptr(), access, 7, std::ptr::null(), 3, 0, 0);
            let read = open(0x8000_0000);
            assert_eq!(
                crate::ntdll::NtSetInformationFile(read, status.as_mut_ptr().cast(), &delete, 1, 13) as u32,
                0xc000_0022
            );
            assert_eq!(CloseHandle(read), 1);
            let handle = open(0x8001_0000);
            assert_eq!(
                crate::ntdll::NtSetInformationFile(handle, status.as_mut_ptr().cast(), &delete, 1, 13),
                0
            );
            assert_eq!(status[0] as u32, 0);
            assert_eq!(status[1], 0);
            assert!(path.is_file());
            assert_eq!(CloseHandle(handle), 1);
            assert!(!path.exists());

            std::fs::write(&path, b"data").unwrap();
            let handle = open(0x8001_0000);
            assert_eq!(SetFileInformationByHandle(handle, 4, &delete, 1), 1);
            let keep = 0u8;
            assert_eq!(SetFileInformationByHandle(handle, 4, &keep, 1), 1);
            assert_eq!(CloseHandle(handle), 1);
            assert!(path.is_file());

            let handle = CreateFileW(wide.as_ptr(), 0x8000_0000, 7, std::ptr::null(), 3, 0x0400_0000, 0);
            assert_ne!(handle, usize::MAX);
            assert_eq!(SetFileInformationByHandle(handle, 4, &keep, 1), 1);
            let mut info = [0u8; 24];
            assert_eq!(GetFileInformationByHandleEx(handle, 1, info.as_mut_ptr(), 24), 1);
            assert_eq!(info[20], 1);
            assert_eq!(CloseHandle(handle), 1);
            assert!(!path.exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_data_preserves_file_length_offset_and_surrounding_bytes() {
        let path = std::env::temp_dir().join(format!("mead-zero-range-{}", std::process::id()));
        std::fs::write(&path, [7u8; 12_288]).unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let handle = unsafe { CreateFileW(wide.as_ptr(), 0xc000_0000, 7, std::ptr::null(), 3, 0, 0) };
        assert_ne!(handle, usize::MAX);
        unsafe {
            assert_eq!(SetFilePointerEx(handle, 19, std::ptr::null_mut(), 0), 1);
            assert_eq!(modify_file_control(handle, 0x900c4, std::ptr::null(), 0), Ok(()));
            let range = [4096i64, 8192];
            assert_eq!(modify_file_control(handle, 0x980c8, range.as_ptr().cast(), 16), Ok(()));
            let requested = [0i64, 12_288];
            let mut allocated = [[-1i64; 2]; 2];
            let mut returned = 0;
            assert_eq!(crate::kernel32::DeviceIoControl(
                handle, 0x940cf, requested.as_ptr().cast(), 16, allocated.as_mut_ptr().cast(),
                16, &mut returned, std::ptr::null_mut(),
            ), 0);
            assert_eq!(rt::guest_last_error(), 234);
            assert_eq!(returned, 16);
            assert_eq!(allocated, [[0, 4096], [-1, -1]]);
            assert_eq!(crate::kernel32::DeviceIoControl(
                handle, 0x940cf, requested.as_ptr().cast(), 16, allocated.as_mut_ptr().cast(),
                32, &mut returned, std::ptr::null_mut(),
            ), 1);
            assert_eq!(returned, 32);
            assert_eq!(allocated, [[0, 4096], [8192, 4096]]);
            let mut range_status = [usize::MAX; 2];
            allocated.fill([-1, -1]);
            rt::set_guest_last_error(1234);
            assert_eq!(
                crate::ntdll::NtFsControlFile(
                    handle, 0, 0, 0, range_status.as_mut_ptr().cast(), 0x940cf,
                    requested.as_ptr().cast(), 16, allocated.as_mut_ptr().cast(), 16,
                ) as u32,
                0x8000_0005
            );
            assert_eq!(range_status[0] as u32, 0x8000_0005);
            assert_eq!(range_status[1], 16);
            assert_eq!(allocated, [[0, 4096], [-1, -1]]);
            assert_eq!(rt::guest_last_error(), 1234);
            let mut position = 0;
            assert_eq!(SetFilePointerEx(handle, 0, &mut position, 1), 1);
            assert_eq!(position, 19);
            let range = [12_287i64, 20_000];
            let mut status = [usize::MAX; 2];
            assert_eq!(crate::ntdll::NtFsControlFile(handle, 0, 0, 0, status.as_mut_ptr().cast(),
                0x980c8, range.as_ptr().cast(), 16, std::ptr::null_mut(), 0), 0);
            assert_eq!(status[1], 0);
        }
        let contents = std::fs::read(&path).unwrap();
        assert_eq!(contents.len(), 12_288);
        assert!(contents[..4096].iter().all(|&byte| byte == 7));
        assert!(contents[4096..8192].iter().all(|&byte| byte == 0));
        assert!(contents[8192..12_287].iter().all(|&byte| byte == 7));
        assert_eq!(contents[12_287], 0);
        assert_eq!(CloseHandle(handle), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compressed_size_reports_storage_for_sparse_files() {
        use std::os::unix::fs::MetadataExt;
        let path = std::env::temp_dir().join(format!("mead-compressed-size-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        file.set_len(1 << 30).unwrap();
        drop(file);
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let ansi = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let expected = std::fs::metadata(&path).unwrap().blocks() * 512;
        assert!(expected < 1 << 30);
        let mut high = u32::MAX;
        assert_eq!(unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) }, expected as u32);
        assert_eq!(high, 0);
        assert_eq!(unsafe { GetCompressedFileSizeA(ansi.as_ptr().cast(), &mut high) }, expected as u32);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) }, u32::MAX);
        assert_eq!(rt::guest_last_error(), 2);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn write_through_disk_modes_use_synchronous_host_io() {
        let path: Vec<_> = "/proc/self/exe".encode_utf16().chain([0]).collect();
        for (flags, expected) in [
            (0x8000_0000, 0x22),
            (0xc000_0000, 0x2),
            (0x8800_0000, 0x26),
            (0xc800_0000, 0x6),
        ] {
            let handle = unsafe { CreateFileW(path.as_ptr(), 0x8000_0000, 3, std::ptr::null(), 3, flags, 0) };
            assert_ne!(handle, usize::MAX);
            assert_eq!(nt_file_scalar_information(handle, 16), Ok(expected));
            let fd = with_file(handle, |host| {
                let HostFile::Disk { file, .. } = host else { unreachable!() };
                let (_, mode) = descriptor_access_and_mode(file).unwrap();
                assert_eq!(mode, FILE_WRITE_THROUGH);
                file.try_clone().unwrap().into()
            }).unwrap();
            let imported = receive_disk_file(fd, file_open_mode(flags)).unwrap();
            assert_eq!(nt_file_scalar_information(imported, 16), Ok(expected));
            assert_eq!(CloseHandle(imported), 1);
            assert_eq!(CloseHandle(handle), 1);
        }
    }

    #[test]
    fn ansi_drive_queries_match_wide_drive_queries() {
        let capacity = unsafe { GetLogicalDriveStringsW(0, std::ptr::null_mut()) };
        let mut wide = vec![0xffff; capacity as usize];
        let mut ansi = vec![0xff; capacity as usize];
        unsafe {
            assert_eq!(GetLogicalDriveStringsA(capacity - 1, ansi.as_mut_ptr()), capacity);
            assert!(ansi.iter().all(|&byte| byte == 0xff));
            assert_eq!(GetLogicalDriveStringsA(capacity, ansi.as_mut_ptr()), capacity - 1);
            assert_eq!(GetLogicalDriveStringsW(capacity, wide.as_mut_ptr()), capacity - 1);
            assert!(wide.iter().copied().eq(ansi.iter().copied().map(u16::from)));
            assert_eq!(GetDriveTypeA(std::ptr::null()), GetDriveTypeW(std::ptr::null()));
            let mut root = [0; 4];
            let mut wide_root = [0; 4];
            let path = c"C:\\";
            let wide_path = ansi_path(path.as_ptr().cast()).unwrap();
            assert_eq!(GetVolumePathNameA(path.as_ptr().cast(), root.as_mut_ptr(), 4), 1);
            assert_eq!(GetVolumePathNameW(wide_path.as_ptr(), wide_root.as_mut_ptr(), 4), 1);
            assert_eq!(root.map(u16::from), wide_root);
            assert_eq!(GetVolumePathNameA(path.as_ptr().cast(), root.as_mut_ptr(), 3), 1);
            assert_eq!(&root[..3], b"C:\0");
        }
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
        #[cfg(target_os = "linux")]
        {
            let mut info = [u64::MAX; 5];
            let mut status = [0usize; 2];
            let query = |class, size, info: &mut [u64; 5], status: &mut [usize; 2]| unsafe {
                crate::ntdll::NtQueryVolumeInformationFile(
                    handle, status.as_mut_ptr().cast(), info.as_mut_ptr().cast(), size, class,
                )
            };
            assert_eq!(query(7, 31, &mut info, &mut status) as u32, 0xc000_0004);
            assert_eq!(status[1], 0);
            assert_eq!(info, [u64::MAX; 5]);
            assert_eq!(query(7, 32, &mut info, &mut status), 0);
            assert_eq!(status, [0, 32]);
            assert!(info[1] <= info[2] && info[2] <= info[0]);
            let unit = (info[3] & u64::from(u32::MAX)) * (info[3] >> 32);
            assert!(unit > 0);
            assert_eq!(info[4], u64::MAX);
            let directory: Vec<u16> = std::env::temp_dir().to_string_lossy()
                .encode_utf16().chain([0]).collect();
            let mut total = 0;
            assert_eq!(unsafe { GetDiskFreeSpaceExW(
                directory.as_ptr(), std::ptr::null_mut(), &mut total, std::ptr::null_mut(),
            ) }, 1);
            assert_eq!(total, info[0] * unit);
            let ansi_directory = std::ffi::CString::new(std::env::temp_dir().to_string_lossy().as_bytes()).unwrap();
            let mut ansi_total = 0;
            assert_eq!(unsafe { GetDiskFreeSpaceExA(
                ansi_directory.as_ptr().cast(), std::ptr::null_mut(), &mut ansi_total, std::ptr::null_mut(),
            ) }, 1);
            assert_eq!(ansi_total, total);
            let (mut sectors, mut sector_size, mut clusters) = (0, 0, 0);
            assert_eq!(unsafe { GetDiskFreeSpaceA(
                ansi_directory.as_ptr().cast(), &mut sectors, &mut sector_size, std::ptr::null_mut(), &mut clusters,
            ) }, 1);
            assert_eq!(clusters, (total / (u64::from(sectors) * u64::from(sector_size))).min(u64::from(u32::MAX)) as u32);
            let mut ansi_label = [0u8; 5];
            assert_eq!(unsafe { GetVolumeInformationA(
                std::ptr::null(), ansi_label.as_mut_ptr(), ansi_label.len() as u32,
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0,
            ) }, 1);
            assert_eq!(&ansi_label, b"MEAD\0");
            assert_eq!(query(3, 24, &mut info, &mut status), 0);
            assert_eq!(status, [0, 24]);
            assert_eq!(info[2], info[3]);
            assert_eq!(query(5, 16, &mut info, &mut status) as u32, 0x8000_0005);
            assert_eq!(status[1], 16);
            assert_eq!(query(5, 20, &mut info, &mut status), 0);
            assert_eq!(status, [0, 20]);
            assert_eq!(info[0], (u64::from(VOLUME_MAX_COMPONENT) << 32) | u64::from(VOLUME_ATTRIBUTES));
            assert_eq!(info[1] as u32, 8);
            assert_eq!(info[1] >> 32, 0x0054_004e); // NT
            assert_eq!(info[2] as u32, 0x0053_0046); // FS
            assert_eq!(query(1, 26, &mut info, &mut status), 0);
            assert_eq!(status, [0, 26]);
            assert_eq!(info[0], 0);
            assert_eq!(info[1], (8 << 32) | u64::from(VOLUME_SERIAL));
            assert_eq!(info[2], 0x0041_0045_004d_0000); // MEA after SupportsObjects
            assert_eq!(info[3] as u16, b'D' as u16);
            let mut label = [0xffffu16; 5];
            let mut filesystem = [0xffffu16; 5];
            let mut serial = 0;
            let mut max_component = 0;
            let mut flags = 0;
            let mut volume_by_handle = |file, capacity, output: &mut [u16; 5]| unsafe {
                GetVolumeInformationByHandleW(file, output.as_mut_ptr(), capacity,
                    &mut serial, &mut max_component, &mut flags, filesystem.as_mut_ptr(), 5)
            };
            assert_eq!(volume_by_handle(handle, 4, &mut label), 0);
            assert_eq!(rt::guest_last_error(), 24);
            assert_eq!(label, [0xffff; 5]);
            assert_eq!(volume_by_handle(usize::MAX, 5, &mut label), 0);
            assert_eq!(rt::guest_last_error(), 6);
            assert_eq!(volume_by_handle(handle, 5, &mut label), 1);
            assert_eq!(String::from_utf16(&label[..4]).unwrap(), VOLUME_LABEL);
            assert_eq!(String::from_utf16(&filesystem[..4]).unwrap(), VOLUME_FILESYSTEM);
            assert_eq!((label[4], filesystem[4]), (0, 0));
            assert_eq!((serial, max_component, flags), (VOLUME_SERIAL, VOLUME_MAX_COMPONENT, VOLUME_ATTRIBUTES));
            assert_eq!(query(4, 8, &mut info, &mut status), 0);
            assert_eq!(status, [0, 8]);
            assert_eq!(info[0], (0x20u64 << 32) | 8);
            let (mut reader, mut writer) = (0, 0);
            assert_eq!(unsafe { anonymous_pipe::CreatePipe(&mut reader, &mut writer, std::ptr::null(), 0) }, 1);
            assert_eq!(unsafe { crate::ntdll::NtQueryVolumeInformationFile(
                reader, status.as_mut_ptr().cast(), info.as_mut_ptr().cast(), 8, 4,
            ) }, 0);
            assert_eq!(status, [0, 8]);
            assert_eq!(info[0], 0x11);
            assert_eq!(CloseHandle(reader), 1);
            assert_eq!(CloseHandle(writer), 1);
        }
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
        #[cfg(target_os = "linux")]
        {
            let mut returned = u32::MAX;
            assert_eq!(unsafe {
                crate::kernel32::DeviceIoControl(handle, 0x900c4, std::ptr::null(), 0,
                    std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut())
            }, 1);
            assert_eq!(returned, 0);
            assert_eq!(unsafe { GetFileAttributesW(path_wide.as_ptr()) }, 0x200);
            let clear = 0u8;
            let mut status = [usize::MAX; 2];
            rt::set_guest_last_error(1234);
            assert_eq!(unsafe {
                crate::ntdll::NtFsControlFile(handle, 0, 0, 0, status.as_mut_ptr().cast(),
                    0x900c4, &clear, 1, std::ptr::null_mut(), 0)
            }, 0);
            assert_eq!(status[0] as u32, 0);
            assert_eq!(status[1], 0);
            assert_eq!(rt::guest_last_error(), 1234);
            assert_eq!(unsafe { GetFileAttributesW(path_wide.as_ptr()) }, 0x80);
        }
        assert_eq!(FlushFileBuffers(handle), 1);
        #[cfg(target_os = "linux")]
        {
            let mut status = [usize::MAX; 2];
            rt::set_guest_last_error(1234);
            assert_eq!(unsafe { crate::ntdll::NtFlushBuffersFile(handle, status.as_mut_ptr().cast()) }, 0);
            assert_eq!(status[0] as u32, 0);
            assert_eq!(status[1], 0);
            assert_eq!(rt::guest_last_error(), 1234);
            for (flags, expected) in [(0, 0), (4, 0), (1, 0xc000_00bbu32), (8, 0xc000_000du32)] {
                assert_eq!(unsafe {
                    crate::ntdll::NtFlushBuffersFileEx(handle, flags, std::ptr::null(), 0, status.as_mut_ptr().cast())
                } as u32, expected);
                assert_eq!(status[0] as u32, expected);
                assert_eq!(status[1], 0);
                assert_eq!(rt::guest_last_error(), 1234);
            }
            let expected = 0xc000_0008u32;
            assert_eq!(unsafe { crate::ntdll::NtFlushBuffersFile(usize::MAX, status.as_mut_ptr().cast()) } as u32, expected);
            assert_eq!(status[0] as u32, expected);
            assert_eq!(status[1], 0);
            assert_eq!(rt::guest_last_error(), 1234);
        }
        let mut info = [0xab; 40];
        assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 1, info.as_mut_ptr(), 24) }, 1);
        assert_eq!(u64::from_le_bytes(info[8..16].try_into().unwrap()), 4);
        assert_eq!(info[24..], [0xab; 16]);
        #[cfg(target_os = "linux")]
        {
            let requested = [
                0,
                FILETIME_UNIX_EPOCH as u64 + 123 * 10_000_000,
                FILETIME_UNIX_EPOCH as u64 + 456 * 10_000_000,
                0,
                0,
            ];
            assert_eq!(unsafe { SetFileInformationByHandle(handle, 0, requested.as_ptr().cast(), 40) }, 1);
            let mut basic = [0u64; 5];
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 0, basic.as_mut_ptr().cast(), 40) }, 1);
            assert_eq!(basic[1], FILETIME_UNIX_EPOCH as u64 + 123 * 10_000_000);
            assert_eq!(basic[2], FILETIME_UNIX_EPOCH as u64 + 456 * 10_000_000);
            assert_ne!(basic[3], basic[2]);
            let mut accessed = 0u64;
            let mut written = 0u64;
            assert_eq!(unsafe {
                GetFileTime(handle, std::ptr::null_mut(), std::ptr::from_mut(&mut accessed).cast(),
                    std::ptr::from_mut(&mut written).cast())
            }, 1);
            assert_eq!([accessed, written], [requested[1], requested[2]]);
            let mut find_data = [0u32; 148];
            let search = unsafe { FindFirstFileW(path_wide.as_ptr(), find_data.as_mut_ptr().cast()) };
            assert_ne!(search, usize::MAX);
            assert_eq!(FindClose(search), 1);
            let mut attrs = [0u32; 9];
            assert_eq!(unsafe { GetFileAttributesExW(path_wide.as_ptr(), 0, attrs.as_mut_ptr().cast()) }, 1);
            for (index, expected) in basic[..3].iter().enumerate() {
                assert_eq!(u64::from(find_data[1 + index * 2]) | u64::from(find_data[2 + index * 2]) << 32, *expected);
                assert_eq!(u64::from(attrs[1 + index * 2]) | u64::from(attrs[2 + index * 2]) << 32, *expected);
            }
            let attributes = [0u64, 0, 0, 0, 0x22];
            let mut io_status = [0usize; 2];
            rt::set_guest_last_error(1234);
            for (length, expected) in [(39, 0xc000_0004u32), (40, 0)] {
                assert_eq!(unsafe {
                    crate::ntdll::NtSetInformationFile(
                        handle, io_status.as_mut_ptr().cast(), attributes.as_ptr().cast(), length, 4,
                    )
                } as u32, expected);
                assert_eq!(io_status[0] as u32, expected);
                assert_eq!(io_status[1], 0);
                assert_eq!(rt::guest_last_error(), 1234);
            }
            assert_eq!(unsafe { GetFileAttributesW(path_wide.as_ptr()) }, 0x22);
            let mut tag = [u32::MAX; 3];
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 9, tag.as_mut_ptr().cast(), 7) }, 0);
            assert_eq!(rt::guest_last_error(), 122);
            assert_eq!(tag, [u32::MAX; 3]);
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 9, tag.as_mut_ptr().cast(), 12) }, 1);
            assert_eq!(tag, [0x22, 0, u32::MAX]);
            let normal = [0u64, 0, 0, 0, 0x80];
            assert_eq!(unsafe { SetFileInformationByHandle(handle, 0, normal.as_ptr().cast(), 40) }, 1);
            assert_eq!(unsafe { GetFileAttributesW(path_wide.as_ptr()) }, 0x80);
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 0, basic.as_mut_ptr().cast(), 40) }, 1);
            assert_eq!(basic[1], requested[1]);
            assert_eq!(basic[2], requested[2]);
            let mut alignment = [u32::MAX; 2];
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 17, alignment.as_mut_ptr().cast(), 3) }, 0);
            assert_eq!(rt::guest_last_error(), 122);
            assert_eq!(alignment, [u32::MAX; 2]);
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 17, alignment.as_mut_ptr().cast(), 8) }, 1);
            assert_eq!(alignment, [0, u32::MAX]);
            let mut stream = [0xabu8; 40];
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 7, stream.as_mut_ptr(), 37) }, 0);
            assert_eq!(rt::guest_last_error(), 234);
            assert_eq!(stream, [0xab; 40]);
            assert_eq!(unsafe { GetFileInformationByHandleEx(handle, 7, stream.as_mut_ptr(), 40) }, 1);
            assert_eq!(u32::from_le_bytes(stream[..4].try_into().unwrap()), 0);
            assert_eq!(u32::from_le_bytes(stream[4..8].try_into().unwrap()), 14);
            assert_eq!(u64::from_le_bytes(stream[8..16].try_into().unwrap()), 4);
            let name: Vec<_> = stream[24..38].chunks_exact(2)
                .map(|unit| u16::from_le_bytes(unit.try_into().unwrap())).collect();
            assert_eq!(String::from_utf16(&name).unwrap(), "::$DATA");
            assert_eq!(stream[38..], [0xab; 2]);
            for (nt_class, win32_class, bytes_written) in [
                (17, 17, 4),
                (22, 7, 38),
                (35, 9, 8),
                (59, 18, 24),
                (28, 8, 16),
            ] {
                let mut nt = [0xabu8; 48];
                let mut win32 = nt;
                let mut io_status = [0usize; 2];
                rt::set_guest_last_error(1234);
                assert_eq!(unsafe {
                    crate::ntdll::NtQueryInformationFile(
                        handle, io_status.as_mut_ptr().cast(), nt.as_mut_ptr(), 48, nt_class,
                    )
                }, 0);
                assert_eq!(io_status, [0, bytes_written]);
                assert_eq!(rt::guest_last_error(), 1234);
                assert_eq!(unsafe {
                    GetFileInformationByHandleEx(handle, win32_class, win32.as_mut_ptr(), 48)
                }, 1);
                if nt_class == 28 {
                    assert_eq!(u64::from_le_bytes(nt[..8].try_into().unwrap()), 4);
                    assert_eq!(nt[8..16], [0; 8]);
                    assert!(nt[16..].iter().all(|&byte| byte == 0xab));
                }
                assert_eq!(nt, win32);
            }
            let mut all = [0xab; 104];
            let (status, used) = nt_file_all_information(handle, &mut all);
            assert_eq!(status as u32, 0x8000_0005); // The fixed fields fit.
            assert_eq!(used, all.len());
            assert_eq!(u32::from_le_bytes(all[76..80].try_into().unwrap()), disk_handle_access(handle).unwrap());
            assert_eq!(u32::from_le_bytes(all[88..92].try_into().unwrap()), 0x20);
            for (field, expected) in all[..32].chunks_exact(8).zip(basic) {
                assert_eq!(u64::from_le_bytes(field.try_into().unwrap()), expected);
            }
            assert_eq!(u64::from_le_bytes(all[48..56].try_into().unwrap()), 4);
            assert!(u32::from_le_bytes(all[96..100].try_into().unwrap()) > 4);
            let mut network = [0xabu8; 64];
            let mut io_status = [usize::MAX; 2];
            let query_network = |network: &mut [u8], io_status: &mut [usize; 2]| unsafe {
                crate::ntdll::NtQueryInformationFile(
                    handle, io_status.as_mut_ptr().cast(), network.as_mut_ptr(), network.len() as u32, 34,
                )
            };
            assert_eq!(query_network(&mut network[..55], &mut io_status) as u32, 0xc000_0004);
            assert_eq!(io_status[1], 0);
            assert_eq!(network, [0xab; 64]);
            assert_eq!(query_network(&mut network, &mut io_status), 0);
            assert_eq!(io_status[0] as u32, 0);
            assert_eq!(io_status[1], 56);
            assert_eq!(network[..32], all[..32]);
            assert_eq!(network[32..48], all[40..56]);
            assert_eq!(network[48..52], all[32..36]);
            assert_eq!(network[52..56], [0; 4]);
            assert_eq!(network[56..], [0xab; 8]);
            let position = 4i64;
            let mut status = [usize::MAX; 2];
            for (class, value, length) in [(14, position, 4), (19, 65_536, 4), (20, 6, 6), (20, 4, 4)] {
                rt::set_guest_last_error(1234);
                assert_eq!(unsafe {
                    crate::ntdll::NtSetInformationFile(
                        handle, status.as_mut_ptr().cast(), std::ptr::from_ref(&value).cast(), 8, class,
                    )
                }, 0);
                assert_eq!(status[0] as u32, 0);
                assert_eq!(status[1], 0);
                assert_eq!(rt::guest_last_error(), 1234);
                assert_eq!(std::fs::metadata(&path).unwrap().len(), length);
            }
            for (class, length, expected) in [
                (6, 8, {
                    use std::os::unix::fs::MetadataExt;
                    std::fs::metadata(&path).unwrap().ino()
                }),
                (8, 4, u64::from(disk_handle_access(handle).unwrap())),
                (16, 4, 0x20),
                (14, 8, position as u64),
            ] {
                let mut output = [0xabu8; 12];
                let mut status = [0usize; 2];
                assert_eq!(unsafe {
                    crate::ntdll::NtQueryInformationFile(
                        handle, status.as_mut_ptr().cast(), output.as_mut_ptr(), length, class,
                    )
                }, 0);
                let length = length as usize;
                assert_eq!(status, [0, length]);
                assert_eq!(&output[..length], &expected.to_le_bytes()[..length]);
                assert!(output[length..].iter().all(|&byte| byte == 0xab));
            }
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
        let length = |length: &i64| std::ptr::from_ref(length).cast::<u8>();
        let mut position = 0;
        assert_eq!(unsafe { SetFilePointerEx(handle, 4, &mut position, 0) }, 1);
        assert_eq!(position, 4);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(unsafe { SetFileInformationByHandle(handle, 5, length(&65_536), 8) }, 1);
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!(metadata.len(), 4);
            assert!(metadata.blocks() * 512 >= 65_536);
            assert_eq!(unsafe { SetFileInformationByHandle(handle, 5, length(&2), 8) }, 1);
            assert_eq!(std::fs::read(&path).unwrap(), b"me");
            assert_eq!(unsafe { SetFileInformationByHandle(handle, 6, length(&4), 8) }, 1);
        }
        assert_eq!(unsafe { SetFileInformationByHandle(handle, 6, length(&2), 7) }, 0);
        assert_eq!(rt::guest_last_error(), 87);
        assert_eq!(unsafe { SetFileInformationByHandle(handle, 6, length(&-1), 8) }, 0);
        assert_eq!(rt::guest_last_error(), 87);
        assert_eq!(unsafe { SetFileInformationByHandle(handle, 6, length(&2), 8) }, 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"me");
        assert_eq!(unsafe { SetFileInformationByHandle(handle, 6, length(&4), 8) }, 1);
        assert_eq!(unsafe { SetFilePointerEx(handle, 0, &mut position, 1) }, 1);
        assert_eq!(position, 4);
        assert_eq!(overlapped[1..3], [2, 3]);
        assert_eq!(unsafe { SetFilePointerEx(handle, 2, &mut position, 0) }, 1);
        assert_eq!(SetEndOfFile(handle), 1);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 2);
        assert_eq!(unsafe { SetFilePointerEx(handle, 4, &mut position, 0) }, 1);
        assert_eq!(SetEndOfFile(handle), 1);
        assert_eq!(unsafe { SetFilePointerEx(handle, 0, &mut position, 1) }, 1);
        assert_eq!(position, 4);

        assert_eq!(CloseHandle(handle), 1);
        assert_eq!(FlushFileBuffers(handle), 0);
        assert_eq!(rt::guest_last_error(), 6);
        assert_eq!(FlushFileBuffers(mead_console::HSTD_OUTPUT), 0);
        assert_eq!(rt::guest_last_error(), 6);
        let readonly = unsafe {
            CreateFileW(path_wide.as_ptr(), 0x8000_0000, 3, std::ptr::null(), 3, 0, 0)
        };
        assert_ne!(readonly, usize::MAX);
        assert_eq!(SetEndOfFile(readonly), 0);
        assert_eq!(rt::guest_last_error(), 5);
        assert_eq!(FlushFileBuffers(readonly), 0);
        assert_eq!(rt::guest_last_error(), 5);
        assert_eq!(unsafe { SetFileInformationByHandle(readonly, 6, length(&0), 8) }, 0);
        assert_eq!(rt::guest_last_error(), 5);
        assert_eq!(CloseHandle(readonly), 1);

        let contents = std::fs::read(&path).expect("file written");
        assert_eq!(contents, b"me\0\0");
        let _ = std::fs::remove_file(&path);
    }
}


pub unsafe extern "win64" fn PathIsNetworkPathW(path: *const u16) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return 0 };
    if path.starts_with(r"\\") {
        return 1;
    }
    let [letter, b':', ..] = path.as_bytes() else { return 0 };
    if !letter.is_ascii_alphabetic() {
        return 0;
    }
    IsNetDrive(i32::from(letter.to_ascii_uppercase() - b'A'))
}

pub unsafe extern "win64" fn PathIsNetworkPathA(path: *const u8) -> i32 {
    if unsafe { PathIsUNCA(path) } != 0 {
        return 1;
    }
    IsNetDrive(unsafe { PathGetDriveNumberA(path) })
}

pub extern "win64" fn IsNetDrive(drive: i32) -> i32 {
    if !(0..26).contains(&drive) {
        return 0;
    }
    let letter = b'A' + drive as u8;
    #[cfg(target_os = "linux")]
    return i32::from(matches!(drives::network_connection(letter), Ok(_) | Err(1201)));
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetDriveTypeW"]
            fn host_get_drive_type(root: *const u16) -> u32;
        }
        let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
        return i32::from(unsafe { host_get_drive_type(root.as_ptr()) } == 4);
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = letter;
        0
    }
}

pub unsafe extern "win64" fn PathIsRelativeW(path: *const u16) -> i32 {
    if path.is_null() {
        return 1;
    }
    let first = unsafe { path.read_unaligned() };
    i32::from(first == 0 || (first != 0x5c && unsafe { path.add(1).read_unaligned() } != 0x3a))
}

pub unsafe extern "win64" fn PathIsRelativeA(path: *const u8) -> i32 {
    unsafe { ansi_path(path).map_or(1, |wide| PathIsRelativeW(wide.as_ptr())) }
}

#[test]
fn shlwapi_basic_path_predicates_support_ansi_and_unicode() {
    let directory = std::env::temp_dir();
    let text = std::ffi::CString::new(directory.to_string_lossy().as_bytes()).unwrap();
    let wide: Vec<_> = directory.to_string_lossy().encode_utf16().chain([0]).collect();
    unsafe {
        assert_ne!(PathIsDirectoryA(text.as_ptr().cast()), 0);
        assert_ne!(PathIsDirectoryW(wide.as_ptr()), 0);
        assert_ne!(PathFileExistsA(text.as_ptr().cast()), 0);
        assert_eq!(PathIsFileSpecA(std::ptr::null()), 0);
        assert_eq!(PathIsFileSpecW(std::ptr::null()), 0);
        assert_eq!(PathIsRelativeA(c"file.txt".as_ptr().cast()), 1);
        assert_eq!(PathIsRelativeA(c"C:relative".as_ptr().cast()), 0);
        assert_eq!(PathIsRelativeW([0xe9, 0x3a, 0].as_ptr()), 0);
        assert_eq!(PathMatchSpecA(c"Report.TXT".as_ptr().cast(), c"*.txt".as_ptr().cast()), 1);
    }
}

const PATHCCH_TOO_LONG: i32 = 0x8007_00ceu32 as i32;
const PATHCCH_SMALL_BUFFER: i32 = 0x8007_007au32 as i32;

fn pathcch_output_valid(output: *mut u16, capacity: usize) -> bool {
    !output.is_null() && (1..=PATHCCH_MAX_CCH).contains(&capacity)
}

unsafe fn pathcch_input(path: *const u16, capacity: usize) -> Result<Option<String>, i32> {
    if path.is_null() {
        return Ok(None);
    }
    let units = unsafe { bounded_path(path, capacity) }.ok_or(PATHCCH_TOO_LONG)?;
    let text = if pathcch_has_prefix(&units, b"\\\\?\\UNC\\") {
        format!(r"\\{}", String::from_utf16_lossy(&units[8..]))
    } else if pathcch_has_prefix(&units, b"\\\\?\\") && pathcch_drive_spec(&units, 4) {
        String::from_utf16_lossy(&units[4..])
    } else {
        String::from_utf16_lossy(&units)
    };
    Ok(Some(text))
}

const PATHCCH_ALLOW_LONG: u32 = 0x01;
const PATHCCH_FORCE_LONG_ENABLED: u32 = 0x02;
const PATHCCH_FORCE_LONG_DISABLED: u32 = 0x04;
const PATHCCH_KEEP_SEGMENTS: u32 = 0x08;
const PATHCCH_EXTENDED: u32 = 0x10;
const PATHCCH_TRAILING_SLASH: u32 = 0x20;
const PATHCCH_CANONICALIZE_SLASHES: u32 = 0x40;

fn pathcch_limit(flags: u32) -> Result<usize, i32> {
    let process_flags = flags & (PATHCCH_FORCE_LONG_ENABLED | PATHCCH_FORCE_LONG_DISABLED);
    let long = flags & PATHCCH_ALLOW_LONG != 0;
    let extended = flags & PATHCCH_EXTENDED != 0;
    if flags & !0x7f != 0 || process_flags == 6 || (process_flags != 0 && !long) || (long && extended) {
        return Err(PATHCCH_INVALID);
    }
    Ok(if long || extended { PATHCCH_MAX_CCH } else { 260 })
}

fn normalize_pathcch_input(input: String, flags: u32) -> String {
    if flags & PATHCCH_CANONICALIZE_SLASHES != 0 {
        input.replace('/', "\\")
    } else {
        input
    }
}

fn canonical_pathcch(input: &str, flags: u32, limit: usize) -> Result<Vec<u16>, i32> {
    if input.encode_utf16().count() >= limit {
        return Err(PATHCCH_TOO_LONG);
    }
    let mut path = canonical_shell_path(input);
    if flags & (PATHCCH_KEEP_SEGMENTS | PATHCCH_EXTENDED) == 0 {
        let trimmed = path.trim_end_matches(['.', ' ']);
        let end = trimmed.len() + usize::from(trimmed.ends_with('*') && path.as_bytes().get(trimmed.len()) == Some(&b'.'));
        path.truncate(end);
        if path.is_empty() || path.ends_with(':') {
            path.push('\\');
        }
    }
    let has_extended_prefix = path.starts_with(r"\\?\") || path.starts_with(r"\\.\");
    let needs_extended_prefix = flags & PATHCCH_EXTENDED != 0
        || (flags & PATHCCH_FORCE_LONG_ENABLED == 0 && path.encode_utf16().count() >= 260);
    if needs_extended_prefix && !has_extended_prefix {
        if let Some(unc) = path.strip_prefix(r"\\") {
            path = format!(r"\\?\UNC\{unc}");
        } else if path.as_bytes().get(1..3) == Some(b":\\") {
            path.insert_str(0, r"\\?\");
        }
    }
    if flags & PATHCCH_TRAILING_SLASH != 0 && !path.ends_with('\\') {
        path.push('\\');
    }
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    if units.len() > limit {
        return Err(PATHCCH_TOO_LONG);
    }
    Ok(units)
}

unsafe fn pathcch_write(output: *mut u16, capacity: usize, units: &[u16]) -> i32 {
    if units.len() > capacity {
        return PATHCCH_SMALL_BUFFER;
    }
    for (index, &unit) in units.iter().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    0
}

pub unsafe extern "win64" fn PathCchCanonicalize(
    output: *mut u16, capacity: usize, input: *const u16,
) -> i32 {
    unsafe { PathCchCanonicalizeEx(output, capacity, input, 0) }
}

pub unsafe extern "win64" fn PathCchCanonicalizeEx(
    output: *mut u16, capacity: usize, input: *const u16, flags: u32,
) -> i32 {
    if !pathcch_output_valid(output, capacity) {
        return PATHCCH_INVALID;
    }
    let result = unsafe { pathcch_canonical_result(input, flags) };
    match result {
        Ok(units) => unsafe { pathcch_write(output, capacity, &units) },
        Err(error) => error,
    }
}

unsafe fn pathcch_canonical_result(input: *const u16, flags: u32) -> Result<Vec<u16>, i32> {
    let limit = pathcch_limit(flags)?;
    let input = unsafe { pathcch_input(input, limit) }?.ok_or(PATHCCH_INVALID)?;
    let input = normalize_pathcch_input(input, flags);
    canonical_pathcch(&input, flags, limit)
}

unsafe fn pathcch_combined_result(
    base: *const u16, more: *const u16, flags: u32, append_capacity: Option<usize>,
) -> Result<Vec<u16>, i32> {
    let limit = pathcch_limit(flags)?;
    let base = unsafe { pathcch_input(base, append_capacity.map_or(limit, |capacity| capacity.min(limit))) }?;
    let more = unsafe { pathcch_input(more, limit) }?;
    let base = base.map(|path| normalize_pathcch_input(path, flags));
    let more = more.map(|path| normalize_pathcch_input(path, flags));
    let base = base.as_deref().unwrap_or("");
    let more = more.as_deref().unwrap_or("");
    let more = if append_capacity.is_some() && !more.starts_with(r"\\") {
        more.trim_start_matches('\\')
    } else {
        more
    };
    let path = join_shell_paths(Some(base), Some(more), false).ok_or(PATHCCH_TOO_LONG)?;
    canonical_pathcch(&path, flags, limit)
}

/// Build a NUL-terminated PathAlloc result using the caller's LocalFree-compatible allocator.
pub unsafe fn path_alloc(
    base: *const u16, more: Option<*const u16>, flags: u32,
    allocate: impl FnOnce(usize) -> usize,
) -> Result<usize, i32> {
    let units = match more {
        None => unsafe { pathcch_canonical_result(base, flags) }?,
        Some(more) if !base.is_null() || !more.is_null() => {
            unsafe { pathcch_combined_result(base, more, flags, None) }?
        }
        Some(_) => return Err(PATHCCH_INVALID),
    };
    let address = allocate(units.len() * std::mem::size_of::<u16>());
    if address == 0 {
        return Err(0x8007_000eu32 as i32);
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len()) };
    Ok(address)
}

unsafe fn path_alloc_native(
    base: *const u16, more: Option<*const u16>, flags: u32, output: *mut *mut u16,
) -> i32 {
    if output.is_null() {
        return PATHCCH_INVALID;
    }
    let result = unsafe { path_alloc(base, more, flags, |size| crate::kernel32::LocalAlloc(0, size)) };
    match result {
        Ok(address) => {
            unsafe { output.write_unaligned(address as *mut u16) };
            0
        }
        Err(error) => {
            unsafe { output.write_unaligned(std::ptr::null_mut()) };
            error
        }
    }
}

pub unsafe extern "win64" fn PathAllocCanonicalize(
    path: *const u16, flags: u32, output: *mut *mut u16,
) -> i32 {
    unsafe { path_alloc_native(path, None, flags, output) }
}

pub unsafe extern "win64" fn PathAllocCombine(
    base: *const u16, more: *const u16, flags: u32, output: *mut *mut u16,
) -> i32 {
    unsafe { path_alloc_native(base, Some(more), flags, output) }
}

unsafe fn pathcch_combine(
    output: *mut u16, capacity: usize, base: *const u16, more: *const u16, flags: u32, append: bool,
) -> i32 {
    if !pathcch_output_valid(output, capacity) {
        return PATHCCH_INVALID;
    }
    let result = unsafe { pathcch_combined_result(base, more, flags, append.then_some(capacity)) };
    let status = match result {
        Ok(units) => unsafe { pathcch_write(output, capacity, &units) },
        Err(error) => error,
    };
    if status < 0 && !append {
        unsafe { output.write_unaligned(0) };
    }
    status
}

pub unsafe extern "win64" fn PathCchCombine(
    output: *mut u16, capacity: usize, base: *const u16, more: *const u16,
) -> i32 {
    unsafe { PathCchCombineEx(output, capacity, base, more, 0) }
}

pub unsafe extern "win64" fn PathCchCombineEx(
    output: *mut u16, capacity: usize, base: *const u16, more: *const u16, flags: u32,
) -> i32 {
    unsafe { pathcch_combine(output, capacity, base, more, flags, false) }
}

pub unsafe extern "win64" fn PathCchAppend(path: *mut u16, capacity: usize, more: *const u16) -> i32 {
    unsafe { PathCchAppendEx(path, capacity, more, 0) }
}

pub unsafe extern "win64" fn PathCchAppendEx(path: *mut u16, capacity: usize, more: *const u16, flags: u32) -> i32 {
    unsafe { pathcch_combine(path, capacity, path, more, flags, true) }
}

#[test]
fn pathcch_allocation_returns_local_memory_and_clears_failed_output() {
    let path: Vec<_> = r"C:\folder\..\file".encode_utf16().chain([0]).collect();
    let mut output = std::ptr::null_mut();
    unsafe {
        assert_eq!(PathAllocCanonicalize(path.as_ptr(), 0, &mut output), 0);
        assert_eq!(rt::wide_to_string(output).as_deref(), Some(r"C:\file"));
        assert_eq!(crate::kernel32::LocalFree(output as usize), 0);
        assert_eq!(PathAllocCombine(std::ptr::null(), std::ptr::null(), 0, &mut output), PATHCCH_INVALID);
        assert!(output.is_null());
        assert_eq!(path_alloc(path.as_ptr(), None, 0, |_| 0), Err(0x8007_000eu32 as i32));
    }
}

#[test]
fn pathcch_ex_normalizes_slashes_and_controls_extended_prefixes() {
    let wide = |value: &str| value.encode_utf16().chain([0]).collect::<Vec<_>>();
    let path = wide("C:/folder/../file.");
    let mut output = [0u16; 512];
    let flags = PATHCCH_CANONICALIZE_SLASHES | PATHCCH_EXTENDED | PATHCCH_TRAILING_SLASH;
    unsafe {
        assert_eq!(PathCchCanonicalizeEx(output.as_mut_ptr(), output.len(), path.as_ptr(), flags), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some(r"\\?\C:\file.\"));
        let long_path = format!(r"C:\{}\{}", "a".repeat(140), "b".repeat(140));
        let input = wide(&long_path);
        assert_eq!(PathCchCanonicalize(output.as_mut_ptr(), output.len(), input.as_ptr()), PATHCCH_TOO_LONG);
        assert_eq!(PathCchCanonicalizeEx(output.as_mut_ptr(), output.len(), input.as_ptr(), PATHCCH_ALLOW_LONG), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()), Some(format!(r"\\?\{long_path}")));
        let flags = PATHCCH_ALLOW_LONG | PATHCCH_FORCE_LONG_ENABLED;
        assert_eq!(PathCchCanonicalizeEx(output.as_mut_ptr(), output.len(), input.as_ptr(), flags), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some(long_path.as_str()));
        let snapshot = output;
        assert_eq!(PathCchAppendEx(output.as_mut_ptr(), output.len(), path.as_ptr(), PATHCCH_FORCE_LONG_ENABLED), PATHCCH_INVALID);
        assert_eq!(output, snapshot);
    }
}

#[test]
fn pathcch_combination_honors_capacity_and_extended_roots() {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let base = wide(r"\\?\UNC\server\share\folder");
    let more = wide(r"\file");
    let mut output = [0u16; 64];
    unsafe {
        assert_eq!(PathCchCombine(output.as_mut_ptr(), output.len(), base.as_ptr(), more.as_ptr()), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some(r"\\server\share\file"));
        let saved = output;
        assert_eq!(PathCchAppend(output.as_mut_ptr(), r"\\server\share\file".len() + 1, more.as_ptr()), PATHCCH_SMALL_BUFFER);
        assert_eq!(output, saved);
        assert_eq!(PathCchCombine(output.as_mut_ptr(), 2, base.as_ptr(), more.as_ptr()), PATHCCH_SMALL_BUFFER);
        assert_eq!(output[0], 0);
        let input = wide(r"\\?\C:\folder\..\file");
        assert_eq!(PathCchCanonicalize(output.as_mut_ptr(), output.len(), input.as_ptr()), 0);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some(r"C:\file"));
    }
}

fn join_shell_paths(directory: Option<&str>, file: Option<&str>, append: bool) -> Option<String> {
    Some(match (directory, file) {
        (None, None) => return None,
        (Some(directory), None | Some("")) => directory.to_owned(),
        (None | Some(""), Some(file)) => file.to_owned(),
        (Some(directory), Some(file)) => {
            if file.starts_with(r"\\") || file.as_bytes().get(1) == Some(&b':') {
                file.to_owned()
            } else {
                let root_relative = file.starts_with('\\') && !append;
                let root;
                let directory = if root_relative {
                    let units: Vec<_> = directory.encode_utf16().collect();
                    let (length, _) = pathcch_root(&units).unwrap_or((0, false));
                    root = String::from_utf16_lossy(&units[..length]);
                    root.as_str()
                } else {
                    directory
                };
                let directory = if append && directory.starts_with("..\\") {
                    &directory[2..]
                } else {
                    directory
                };
                let file = file.trim_start_matches('\\');
                let separator = if directory.ends_with('\\') { "" } else { "\\" };
                format!("{directory}{separator}{file}")
            }
        }
    })
}

fn combine_shell_paths(directory: Option<&str>, file: Option<&str>, append: bool) -> Option<String> {
    let source = join_shell_paths(directory, file, append)?;
    if source.encode_utf16().count() >= 260 {
        return None;
    }
    Some(canonical_shell_path(&source))
}

unsafe fn combine_path_w(output: *mut u16, directory: *const u16, file: *const u16, append: bool) -> *mut u16 {
    if output.is_null() {
        return output;
    }
    let directory = unsafe { rt::wide_to_string(directory) };
    let file = unsafe { rt::wide_to_string(file) };
    if let Some(path) = combine_shell_paths(directory.as_deref(), file.as_deref(), append) {
        let units: Vec<_> = path.encode_utf16().chain([0]).collect();
        if units.len() <= 260 {
            for (index, unit) in units.into_iter().enumerate() {
                unsafe { output.add(index).write_unaligned(unit) };
            }
            return output;
        }
    }
    unsafe { output.write_unaligned(0) };
    std::ptr::null_mut()
}

unsafe fn combine_path_a(output: *mut u8, directory: *const u8, file: *const u8, append: bool) -> *mut u8 {
    if output.is_null() {
        return output;
    }
    let page = crate::kernel32::GetACP();
    let decode = |path: *const u8| {
        (!path.is_null()).then(|| {
            let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
            crate::kernel32::decode_code_page(bytes, page).0
        })
    };
    let directory = decode(directory);
    let file = decode(file);
    if let Some(path) = combine_shell_paths(directory.as_deref(), file.as_deref(), append) {
        let (mut bytes, _) = crate::kernel32::encode_code_page(&path, page, b'?');
        if bytes.len() < 260 {
            bytes.push(0);
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
            return output;
        }
    }
    unsafe { output.write(0) };
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn PathCombineW(output: *mut u16, directory: *const u16, file: *const u16) -> *mut u16 {
    unsafe { combine_path_w(output, directory, file, false) }
}

pub unsafe extern "win64" fn PathCombineA(output: *mut u8, directory: *const u8, file: *const u8) -> *mut u8 {
    unsafe { combine_path_a(output, directory, file, false) }
}

pub unsafe extern "win64" fn PathAppendW(path: *mut u16, file: *const u16) -> i32 {
    i32::from(!file.is_null() && !unsafe { combine_path_w(path, path, file, true) }.is_null())
}

pub unsafe extern "win64" fn PathAppendA(path: *mut u8, file: *const u8) -> i32 {
    i32::from(!file.is_null() && !unsafe { combine_path_a(path, path, file, true) }.is_null())
}

#[test]
fn shell_combine_and_append_distinguish_root_relative_paths() {
    let mut ansi = [0u8; 260];
    let mut wide = [0u16; 260];
    let dir = r"C:\folder";
    let file = r"\child";
    let wide_dir: Vec<u16> = dir.encode_utf16().chain([0]).collect();
    let wide_file: Vec<u16> = file.encode_utf16().chain([0]).collect();
    let ansi_dir = c"C:\\folder";
    let ansi_file = c"\\child";
    unsafe {
        assert_eq!(PathCombineA(ansi.as_mut_ptr(), ansi_dir.as_ptr().cast(), ansi_file.as_ptr().cast()), ansi.as_mut_ptr());
        assert_eq!(std::ffi::CStr::from_ptr(ansi.as_ptr().cast()), c"C:\\child");
        assert_eq!(PathCombineW(wide.as_mut_ptr(), wide_dir.as_ptr(), wide_file.as_ptr()), wide.as_mut_ptr());
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(r"C:\child"));
        ansi[..ansi_dir.to_bytes_with_nul().len()].copy_from_slice(ansi_dir.to_bytes_with_nul());
        wide[..wide_dir.len()].copy_from_slice(&wide_dir);
        assert_eq!(PathAppendA(ansi.as_mut_ptr(), ansi_file.as_ptr().cast()), 1);
        assert_eq!(PathAppendW(wide.as_mut_ptr(), wide_file.as_ptr()), 1);
        assert_eq!(std::ffi::CStr::from_ptr(ansi.as_ptr().cast()), c"C:\\folder\\child");
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(r"C:\folder\child"));
        assert_eq!(PathAppendW(wide.as_mut_ptr(), [u16::from(b'x'); 259].into_iter().chain([0]).collect::<Vec<_>>().as_ptr()), 0);
        assert_eq!(wide[0], 0);
    }
}

fn canonical_shell_path(path: &str) -> String {
    let mut prefix = String::new();
    let mut rest = path;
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
    prefix
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathCanonicalizeA(output: *mut u8, path: *const u8) -> i32 {
    if output.is_null() || path.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let page = crate::kernel32::GetACP();
    let bytes = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_bytes();
    let path = crate::kernel32::decode_code_page(bytes, page).0;
    let (mut bytes, _) = crate::kernel32::encode_code_page(&canonical_shell_path(&path), page, b'?');
    if bytes.len() >= 260 {
        unsafe { output.write(0) };
        rt::set_guest_last_error(122);
        return 0;
    }
    bytes.push(0);
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PathCanonicalizeW(output: *mut u16, path: *const u16) -> i32 {
    if output.is_null() || path.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let path = unsafe { rt::wide_to_string(path) }.unwrap_or_default();
    let units: Vec<_> = canonical_shell_path(&path).encode_utf16().chain([0]).collect();
    if units.len() > 260 {
        unsafe { output.write_unaligned(0) };
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn canonical_shell_paths_preserve_roots_and_allow_aliased_buffers() {
    let input = c"C:\\cache\\.\\temp\\..\\report.txt";
    let mut ansi = [0u8; 260];
    ansi[..input.to_bytes_with_nul().len()].copy_from_slice(input.to_bytes_with_nul());
    let path = ansi.as_mut_ptr();
    unsafe {
        assert_eq!(PathCanonicalizeA(path, path), 1);
        assert_eq!(std::ffi::CStr::from_ptr(path.cast()), c"C:\\cache\\report.txt");

        let input: Vec<_> = r"\\server\share\..\directory".encode_utf16().chain([0]).collect();
        let mut wide = [0u16; 260];
        assert_eq!(PathCanonicalizeW(wide.as_mut_ptr(), input.as_ptr()), 1);
        assert_eq!(rt::wide_to_string(wide.as_ptr()).as_deref(), Some(r"\\server\share\directory"));

        let mut oversized = [b'x'; 261];
        oversized[260] = 0;
        assert_eq!(PathCanonicalizeA(path, oversized.as_ptr()), 0);
        assert_eq!(ansi[0], 0);
        assert_eq!(rt::guest_last_error(), 122);
    }
}

#[cfg(target_os = "linux")]
const DEFAULT_DATA_STREAM: &str = "::$DATA";

#[cfg(windows)]
pub unsafe extern "win64" fn FindFirstStreamW(
    path: *const u16, level: i32, output: *mut u8, flags: u32,
) -> usize {
    if path.is_null() || output.is_null() || level != 0 || flags != 0 {
        rt::set_guest_last_error(87);
        return usize::MAX;
    }
    let native = unsafe { host_find_first_stream(path, level, output, flags) };
    if native == usize::MAX {
        stream_search_error();
        return usize::MAX;
    }
    let handle = NEXT_SEARCH_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    NATIVE_STREAM_SEARCHES.lock().unwrap().insert(handle, native);
    handle
}

#[cfg(windows)]
pub extern "win64" fn FindNextStreamW(handle: usize, output: *mut u8) -> i32 {
    let searches = NATIVE_STREAM_SEARCHES.lock().unwrap();
    let Some(&native) = searches.get(&handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let result = unsafe { host_find_next_stream(native, output) };
    if result == 0 {
        stream_search_error();
    }
    result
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
        for (index, unit) in DEFAULT_DATA_STREAM.encode_utf16().chain([0]).enumerate() {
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

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shell_stream_aliases_enumerate_and_close_default_data_stream() {
    type First = unsafe extern "win64" fn(*const u16, i32, *mut u8, u32) -> usize;
    type Next = extern "win64" fn(usize, *mut u8) -> i32;
    let first: First = unsafe {
        std::mem::transmute(crate::resolve_function("FindFirstStreamWStub").unwrap())
    };
    let next: Next = unsafe {
        std::mem::transmute(crate::resolve_function("FindNextStreamWStub").unwrap())
    };
    let path: Vec<u16> = "/proc/self/exe".encode_utf16().chain([0]).collect();
    let mut result = [0; 600];
    let handle = unsafe { first(path.as_ptr(), 0, result.as_mut_ptr(), 0) };
    assert_ne!(handle, usize::MAX);
    let size = u64::from_le_bytes(result[..8].try_into().unwrap());
    assert_eq!(size, std::fs::metadata("/proc/self/exe").unwrap().len());
    let name: Vec<u16> = result[8..].chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    assert_eq!(String::from_utf16(&name).unwrap(), DEFAULT_DATA_STREAM);
    assert_eq!(next(handle, result.as_mut_ptr()), 0);
    assert_eq!(rt::guest_last_error(), 38);
    assert_eq!(FindClose(handle), 1);
    assert_eq!(next(handle, result.as_mut_ptr()), 0);
    assert_eq!(rt::guest_last_error(), 6);
}

#[cfg(target_os = "linux")]
pub(crate) mod inherited_files {
    use super::{FileDisposition, HostFile, OpenFile, FILES, FILE_HANDLE_BASE, NEXT_FILE_HANDLE};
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
        let mut descriptors: Vec<OwnedFd> = Vec::new();
        let mut exported = Vec::new();
        for &handle in &selected {
            let disk = super::with_file(handle, |entry| match entry {
                HostFile::Disk { file, mode, .. } => Some(file.try_clone().map(|file| (file, *mode))),
                _ => None,
            }).flatten().transpose()?;
            if let Some((descriptor, mode)) = disk {
                exported.push(format!("{handle}.{mode}:{}", descriptor.as_raw_fd()));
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
            let (handle, mode) = if !pipe && section_access.is_none() {
                match handle.split_once('.') {
                    Some((handle, mode)) => {
                        let Ok(mode) = mode.parse::<u32>() else { continue };
                        if mode & !(super::FILE_WRITE_THROUGH | super::FILE_SEQUENTIAL_ONLY | super::FILE_SYNCHRONOUS_IO_NONALERT) != 0 {
                            continue;
                        }
                        (handle, mode)
                    }
                    None => (handle, super::file_open_mode(0)),
                }
            } else {
                (handle, 0)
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
            if let std::collections::hash_map::Entry::Vacant(entry) = files.entry(handle) {
                let Ok((granted_access, descriptor_mode)) = super::descriptor_access_and_mode(&file) else { continue };
                entry.insert(std::sync::Arc::new(OpenFile(std::sync::Mutex::new(HostFile::Disk {
                    file, path, disposition: FileDisposition::Keep, granted_access,
                    mode: (mode & (super::FILE_SYNCHRONOUS_IO_NONALERT | super::FILE_SEQUENTIAL_ONLY)) | descriptor_mode,
                }))));
                NEXT_FILE_HANDLE.fetch_max(handle + 1, std::sync::atomic::Ordering::Relaxed);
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
