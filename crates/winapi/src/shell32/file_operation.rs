//! Noninteractive filesystem operations for the guest shell.

use crate::storage;
use std::path::Path;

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
            let path = String::from_utf16(&units).ok()?;
            if path.strip_prefix(r"\\?\").unwrap_or(&path).contains(['*', '?']) {
                return None;
            }
            result.push(path);
            units.clear();
        } else {
            units.push(unit);
        }
    }
    None
}

#[test]
fn copy_collision_preserves_destination_and_recycle_preserves_source() {
    let directory = std::env::temp_dir().join(format!("mead-shell-file-op-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let source = directory.join("source");
    let target = directory.join("target");
    std::fs::write(&source, b"source").unwrap();
    std::fs::write(&target, b"target").unwrap();
    let from: Vec<_> = source.to_str().unwrap().encode_utf16().chain([0, 0]).collect();
    let to: Vec<_> = target.to_str().unwrap().encode_utf16().chain([0, 0]).collect();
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
    request.flags = 0x50;
    assert_eq!(unsafe { SHFileOperationW(&mut request) }, 50);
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

fn run(request: &FileOperation) -> Result<(), u32> {
    const MOVE: u32 = 1;
    const COPY: u32 = 2;
    const DELETE: u32 = 3;
    const RENAME: u32 = 4;
    const MULTI_DEST: u16 = 1;
    const NO_CONFIRM: u16 = 0x10;
    const FILES_ONLY: u16 = 0x80;
    const SUPPORTED: u16 =
        MULTI_DEST | 4 | NO_CONFIRM | FILES_ONLY | 0x200 | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x8000;
    if request.flags & !SUPPORTED != 0 {
        return Err(50);
    }
    if !matches!(request.function, MOVE | COPY | DELETE | RENAME) {
        return Err(87);
    }
    let sources = unsafe { paths(request.from) }
        .filter(|paths| !paths.is_empty())
        .ok_or(87u32)?;
    if request.function == DELETE {
        if request.flags & NO_CONFIRM == 0 {
            return Err(1223);
        }
        let sources = sources
            .iter()
            .map(|path| storage::writable_host_path(path))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|error| storage::file_error(&error))?;
        for source in sources {
            let result = (|| {
                if source.symlink_metadata()?.is_dir() {
                    if request.flags & FILES_ONLY != 0 {
                        return Ok(());
                    }
                    std::fs::remove_dir(source)
                } else {
                    std::fs::remove_file(source)
                }
            })();
            result.map_err(|error| storage::file_error(&error))?;
        }
        return Ok(());
    }
    let targets = unsafe { paths(request.to) }.ok_or(87u32)?;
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
        if !multi && sources.len() > 1 && !into_directory {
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
            copy_file(&source_path, &destination).map_err(|error| storage::file_error(&error))?;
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
