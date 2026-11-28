//! Noninteractive filesystem operations for the guest shell.

use crate::storage;
use std::ffi::{CString, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[repr(C)]
pub(crate) struct FileOperation {
    window: usize,
    function: u32,
    from: *const u16,
    to: *const u16,
    flags: u16,
    aborted: i32,
    mappings: usize,
    title: *const u16,
}

unsafe fn paths(mut list: *const u16) -> Option<Vec<String>> {
    if list.is_null() {
        return None;
    }
    let mut remaining = 1_048_576;
    let mut result = Vec::new();
    let mut units = Vec::new();
    while remaining != 0 {
        let unit = unsafe { list.read_unaligned() };
        list = unsafe { list.add(1) };
        remaining -= 1;
        if unit == 0 {
            if units.is_empty() {
                return Some(result);
            }
            result.push(String::from_utf16(&units).ok()?);
            units.clear();
        } else {
            units.push(unit);
        }
    }
    None
}

#[test]
fn copy_collision_and_unconfirmed_delete_preserve_files() {
    let directory = std::env::temp_dir().join(format!("mead-shell-file-op-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let source = directory.join("source");
    let target = directory.join("target");
    std::fs::write(&source, b"source").unwrap();
    std::fs::write(&target, b"target").unwrap();
    let from: Vec<_> = source
        .to_str()
        .unwrap()
        .encode_utf16()
        .chain([0, 0])
        .collect();
    let to: Vec<_> = target
        .to_str()
        .unwrap()
        .encode_utf16()
        .chain([0, 0])
        .collect();
    let mut request = FileOperation {
        window: 0,
        function: 2,
        from: from.as_ptr(),
        to: to.as_ptr(),
        flags: 0,
        aborted: 0,
        mappings: 0,
        title: std::ptr::null(),
    };
    assert_ne!(unsafe { SHFileOperationW(&mut request) }, 0);
    assert_eq!(request.aborted, 1);
    assert_eq!(std::fs::read(&target).unwrap(), b"target");
    request.function = 3;
    request.flags = 0x40;
    assert_eq!(unsafe { SHFileOperationW(&mut request) }, 1223);
    assert_eq!(std::fs::read(&source).unwrap(), b"source");
    std::fs::remove_dir_all(directory).unwrap();
}

fn copy_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    if !source.metadata()?.is_file() {
        return Err(std::io::Error::from_raw_os_error(libc::EISDIR));
    }
    let mut input = std::fs::File::open(source)?;
    let mut output = std::fs::File::create_new(destination)?;
    let result = std::io::copy(&mut input, &mut output);
    if result.is_err() {
        drop(output);
        let _ = std::fs::remove_file(destination);
    }
    result.map(|_| ())
}

fn copy_directory_entries(
    source: &Path,
    destination: &Path,
    recursive: bool,
) -> std::io::Result<()> {
    let mut directories = vec![(source.to_path_buf(), destination.to_path_buf())];
    while let Some((source, destination)) = directories.pop() {
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            let target = destination.join(entry.file_name());
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if recursive {
                    std::fs::create_dir(&target)?;
                    directories.push((entry.path(), target));
                }
            } else if kind.is_file() {
                copy_file(&entry.path(), &target)?;
            } else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unsupported entry in directory copy",
                ));
            }
        }
    }
    Ok(())
}

fn copy(source: &Path, destination: &Path, recursive: bool) -> std::io::Result<()> {
    if !source.symlink_metadata()?.is_dir() {
        return copy_file(source, destination);
    }
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.canonicalize()?.starts_with(source.canonicalize()?) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot copy a directory into itself",
        ));
    }
    std::fs::create_dir(destination)?;
    if let Err(error) = copy_directory_entries(source, destination, recursive) {
        let _ = std::fs::remove_dir_all(destination);
        return Err(error);
    }
    Ok(())
}

#[repr(C)]
struct GioError {
    domain: u32,
    code: i32,
    message: *mut c_char,
}

struct GioTrash {
    file_new: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    trash: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut GioError) -> i32,
    unref: unsafe extern "C" fn(*mut c_void),
    error_free: unsafe extern "C" fn(*mut GioError),
    error_quark: unsafe extern "C" fn() -> u32,
    error_from_errno: unsafe extern "C" fn(i32) -> i32,
}

impl GioTrash {
    fn load() -> Option<Self> {
        let library = unsafe {
            libc::dlopen(
                c"libgio-2.0.so.0".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        if library.is_null() {
            return None;
        }
        macro_rules! symbol {
            ($name:literal) => {{
                let address = unsafe { libc::dlsym(library, $name.as_ptr()) };
                if address.is_null() {
                    unsafe { libc::dlclose(library) };
                    return None;
                }
                unsafe { std::mem::transmute(address) }
            }};
        }
        Some(Self {
            file_new: symbol!(c"g_file_new_for_path"),
            trash: symbol!(c"g_file_trash"),
            unref: symbol!(c"g_object_unref"),
            error_free: symbol!(c"g_error_free"),
            error_quark: symbol!(c"g_io_error_quark"),
            error_from_errno: symbol!(c"g_io_error_from_errno"),
        })
    }
}

fn recycle(path: &Path) -> std::io::Result<()> {
    static GIO: OnceLock<Option<GioTrash>> = OnceLock::new();
    let gio = GIO
        .get_or_init(GioTrash::load)
        .as_ref()
        .ok_or(std::io::ErrorKind::Unsupported)?;
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let file = unsafe { (gio.file_new)(path.as_ptr()) };
    if file.is_null() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut error = std::ptr::null_mut();
    let success = unsafe { (gio.trash)(file, std::ptr::null_mut(), &mut error) };
    unsafe { (gio.unref)(file) };
    if success != 0 {
        return Ok(());
    }
    let mut kind = std::io::ErrorKind::Other;
    if !error.is_null() {
        unsafe {
            if (*error).domain == (gio.error_quark)() {
                for (errno, mapped) in [
                    (libc::ENOENT, std::io::ErrorKind::NotFound),
                    (libc::EACCES, std::io::ErrorKind::PermissionDenied),
                    (libc::ENOTSUP, std::io::ErrorKind::Unsupported),
                ] {
                    if (*error).code == (gio.error_from_errno)(errno) {
                        kind = mapped;
                        break;
                    }
                }
            }
            (gio.error_free)(error);
        }
    }
    Err(kind.into())
}

fn delete_path(path: &str) -> std::io::Result<PathBuf> {
    if let Some(result) = storage::drives::writable_directory_entry(path) {
        return result;
    }
    let path = storage::writable_host_path(path)?;
    if path.file_name().is_none() {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

fn has_wildcard(path: &str) -> bool {
    path.strip_prefix(r"\\?\")
        .unwrap_or(path)
        .contains(['*', '?'])
}

fn expand_source(path: &str, files_only: bool) -> Result<Vec<String>, u32> {
    let prefix_len = path.rfind(['/', '\\']).map_or_else(
        || usize::from(path.as_bytes().get(1) == Some(&b':')) * 2,
        |index| index + 1,
    );
    let (prefix, pattern) = path.split_at(prefix_len);
    if has_wildcard(prefix) || !has_wildcard(pattern) {
        return Err(87);
    }
    let (directory, pattern) =
        storage::find_directory(path).map_err(|error| storage::file_error(&error))?;
    let entries = std::fs::read_dir(directory).map_err(|error| storage::file_error(&error))?;
    let mut matches = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| storage::file_error(&error))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !storage::wildcard_matches(&pattern, &name) {
            continue;
        }
        if files_only
            && entry
                .file_type()
                .map_err(|error| storage::file_error(&error))?
                .is_dir()
        {
            continue;
        }
        matches.push(format!("{prefix}{name}"));
    }
    matches.sort_by_cached_key(|name| name.to_lowercase());
    Ok(matches)
}

fn run(request: &FileOperation) -> Result<(), u32> {
    const MOVE: u32 = 1;
    const COPY: u32 = 2;
    const DELETE: u32 = 3;
    const RENAME: u32 = 4;
    const MULTI_DEST: u16 = 1;
    const NO_CONFIRM: u16 = 0x10;
    const ALLOW_UNDO: u16 = 0x40;
    const FILES_ONLY: u16 = 0x80;
    const NO_RECURSION: u16 = 0x1000;
    const SUPPORTED: u16 = MULTI_DEST
        | 4
        | NO_CONFIRM
        | ALLOW_UNDO
        | FILES_ONLY
        | 0x200
        | 0x400
        | 0x800
        | NO_RECURSION
        | 0x2000
        | 0x8000;
    if request.flags & !SUPPORTED != 0
        || (request.function != DELETE && request.flags & ALLOW_UNDO != 0)
    {
        return Err(50);
    }
    if !matches!(request.function, MOVE | COPY | DELETE | RENAME) {
        return Err(87);
    }
    let source_patterns = unsafe { paths(request.from) }
        .filter(|paths| !paths.is_empty())
        .ok_or(87u32)?;
    let wildcards = source_patterns.iter().any(|path| has_wildcard(path));
    if wildcards && (request.function == RENAME || request.flags & MULTI_DEST != 0) {
        return Err(87);
    }
    if request.function == DELETE && request.flags & NO_CONFIRM == 0 {
        return Err(1223);
    }
    let mut sources = Vec::new();
    for path in source_patterns {
        if has_wildcard(&path) {
            sources.extend(expand_source(&path, request.flags & FILES_ONLY != 0)?);
        } else {
            sources.push(path);
        }
    }
    if request.function == DELETE {
        let sources = sources
            .iter()
            .map(|path| delete_path(path))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|error| storage::file_error(&error))?;
        for source in sources {
            let result = (|| {
                let directory = source.symlink_metadata()?.is_dir();
                if directory && request.flags & FILES_ONLY != 0 {
                    return Ok(());
                }
                let recursive = request.flags & NO_RECURSION == 0;
                if request.flags & ALLOW_UNDO != 0 {
                    if directory
                        && !recursive
                        && std::fs::read_dir(&source)?.next().transpose()?.is_some()
                    {
                        return Err(std::io::ErrorKind::DirectoryNotEmpty.into());
                    }
                    recycle(&source)
                } else if !directory {
                    std::fs::remove_file(source)
                } else if recursive {
                    std::fs::remove_dir_all(source)
                } else {
                    std::fs::remove_dir(source)
                }
            })();
            result.map_err(|error| match error.kind() {
                std::io::ErrorKind::DirectoryNotEmpty => 145,
                std::io::ErrorKind::Unsupported => 50,
                std::io::ErrorKind::Other => 31,
                _ => storage::file_error(&error),
            })?;
        }
        return Ok(());
    }
    let targets = unsafe { paths(request.to) }.ok_or(87u32)?;
    if targets.iter().any(|path| has_wildcard(path)) {
        return Err(87);
    }
    if sources.is_empty() {
        return Err(2);
    }
    let multi = request.flags & MULTI_DEST != 0;
    if (multi && targets.len() != sources.len())
        || (!multi && targets.len() != 1)
        || (request.function == RENAME && sources.len() != 1)
    {
        return Err(87);
    }
    for (index, source) in sources.iter().enumerate() {
        let target = &targets[if multi { index } else { 0 }];
        let source_path = if request.function == COPY {
            storage::host_path(source)
        } else {
            storage::writable_host_path(source)
        }
        .map_err(|error| storage::file_error(&error))?;
        if request.flags & FILES_ONLY != 0 && source_path.is_dir() {
            continue;
        }
        let destination =
            storage::writable_host_path(target).map_err(|error| storage::file_error(&error))?;
        let into_directory = request.function != RENAME && !multi && destination.is_dir();
        if !multi && (wildcards || sources.len() > 1) && !into_directory {
            return Err(3);
        }
        let target = if into_directory {
            let name = source_path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(87u32)?;
            format!("{}\\{name}", target.trim_end_matches(['/', '\\']))
        } else {
            target.clone()
        };
        if request.function == COPY {
            let destination = storage::writable_host_path(&target)
                .map_err(|error| storage::file_error(&error))?;
            copy(
                &source_path,
                &destination,
                request.flags & NO_RECURSION == 0,
            )
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::Unsupported {
                    50
                } else {
                    storage::file_error(&error)
                }
            })?;
        } else {
            let source: Vec<_> = source.encode_utf16().chain([0]).collect();
            let target: Vec<_> = target.encode_utf16().chain([0]).collect();
            if unsafe { storage::MoveFileW(source.as_ptr(), target.as_ptr()) } == 0 {
                return Err(mead_rt::guest_last_error());
            }
        }
    }
    Ok(())
}

pub(crate) unsafe extern "win64" fn SHFileOperationW(request: *mut FileOperation) -> i32 {
    if request.is_null() {
        return 87;
    }
    let result = run(&unsafe { request.read_unaligned() });
    unsafe {
        std::ptr::addr_of_mut!((*request).aborted).write_unaligned(i32::from(result.is_err()));
        std::ptr::addr_of_mut!((*request).mappings).write_unaligned(0);
    }
    result.err().unwrap_or(0) as i32
}
