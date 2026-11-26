//! CRT file descriptor ownership over Mead's Win32 handles.

use crate::{msvcrt, storage};
use std::sync::{LazyLock, Mutex};

const EBADF: i32 = 9;
const EMFILE: i32 = 24;
const EINVAL: i32 = 22;
const O_TEXT: i32 = 0x4000;
const O_BINARY: i32 = 0x8000;
const LIMIT: usize = 8192;

#[derive(Clone, Copy)]
struct Descriptor {
    handle: usize,
    mode: i32,
}

static DESCRIPTORS: LazyLock<Mutex<Vec<Option<Descriptor>>>> = LazyLock::new(|| {
    Mutex::new(
        [
            mead_console::HSTD_INPUT,
            mead_console::HSTD_OUTPUT,
            mead_console::HSTD_ERROR,
        ]
        .map(|handle| {
            Some(Descriptor {
                handle,
                mode: O_TEXT,
            })
        })
        .to_vec(),
    )
});

fn errno(code: i32) -> i32 {
    unsafe { (msvcrt::_errno() as *mut i32).write(code) };
    -1
}

fn allocate(table: &mut Vec<Option<Descriptor>>, descriptor: Descriptor) -> Result<i32, i32> {
    if let Some(index) = table.iter().position(Option::is_none) {
        table[index] = Some(descriptor);
        return Ok(index as i32);
    }
    if table.len() == LIMIT {
        return Err(EMFILE);
    }
    table.push(Some(descriptor));
    Ok((table.len() - 1) as i32)
}

fn lookup(table: &[Option<Descriptor>], fd: i32) -> Result<Descriptor, i32> {
    table
        .get(fd as usize)
        .copied()
        .flatten()
        .filter(|entry| storage::is_crt_file_handle(entry.handle))
        .ok_or(EBADF)
}

fn duplicate(entry: Descriptor) -> Result<Descriptor, i32> {
    if let Some(handle) = storage::anonymous_pipe::duplicate(entry.handle) {
        return Ok(Descriptor { handle, ..entry });
    }
    let handle = storage::duplicate_file_handle(entry.handle).map_err(|error| {
        match error.raw_os_error() {
            Some(23 | 24) => EMFILE,
            _ => EBADF,
        }
    })?;
    Ok(Descriptor { handle, ..entry })
}

fn mode(flags: i32) -> i32 {
    if flags & O_BINARY != 0 {
        O_BINARY
    } else {
        O_TEXT
    }
}

pub extern "win64" fn get_osfhandle(fd: i32) -> usize {
    lookup(&DESCRIPTORS.lock().unwrap(), fd).map_or_else(
        |error| {
            errno(error);
            usize::MAX
        },
        |entry| entry.handle,
    )
}

pub extern "win64" fn open_osfhandle(handle: usize, flags: i32) -> i32 {
    if !storage::is_crt_file_handle(handle) {
        return errno(EBADF);
    }
    allocate(
        &mut DESCRIPTORS.lock().unwrap(),
        Descriptor {
            handle,
            mode: mode(flags),
        },
    )
    .unwrap_or_else(errno)
}

pub extern "win64" fn setmode(fd: i32, mode: i32) -> i32 {
    if !matches!(mode, O_TEXT | O_BINARY | 0x10000 | 0x20000 | 0x40000) {
        return errno(EINVAL);
    }
    let mut table = DESCRIPTORS.lock().unwrap();
    if lookup(&table, fd).is_err() {
        return errno(EBADF);
    }
    std::mem::replace(&mut table[fd as usize].as_mut().unwrap().mode, mode)
}

pub extern "win64" fn dup(fd: i32) -> i32 {
    let mut table = DESCRIPTORS.lock().unwrap();
    let result = lookup(&table, fd).and_then(duplicate).and_then(|entry| {
        allocate(&mut table, entry).inspect_err(|_| {
            storage::CloseHandle(entry.handle);
        })
    });
    result.unwrap_or_else(errno)
}

pub extern "win64" fn dup2(source: i32, target: i32) -> i32 {
    if !(0..LIMIT as i32).contains(&target) {
        return errno(EBADF);
    }
    let old = {
        let mut table = DESCRIPTORS.lock().unwrap();
        let entry = match lookup(&table, source) {
            Ok(_) if source == target => return 0,
            Ok(entry) => entry,
            Err(error) => return errno(error),
        };
        let entry = match duplicate(entry) {
            Ok(entry) => entry,
            Err(error) => return errno(error),
        };
        if table.len() <= target as usize {
            table.resize(target as usize + 1, None);
        }
        table[target as usize].replace(entry)
    };
    if let Some(old) = old {
        storage::CloseHandle(old.handle);
    }
    0
}

pub extern "win64" fn close_fd(fd: i32) -> i32 {
    let entry = DESCRIPTORS
        .lock()
        .unwrap()
        .get_mut(fd as usize)
        .and_then(Option::take);
    match entry {
        Some(entry) if storage::CloseHandle(entry.handle) != 0 => 0,
        _ => errno(EBADF),
    }
}

fn seek(fd: i32, offset: i64, origin: u32, max_position: u64) -> i64 {
    let table = DESCRIPTORS.lock().unwrap();
    let result = lookup(&table, fd).and_then(|entry| {
        if origin > 2 {
            return Err(EINVAL);
        }
        storage::crt_seek(entry.handle, offset, origin, max_position)
            .map(|position| position as i64)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotSeekable => 29, // ESPIPE
                std::io::ErrorKind::InvalidInput => EINVAL,
                _ => 5, // EIO
            })
    });
    result.unwrap_or_else(|error| i64::from(errno(error)))
}

pub extern "win64" fn seek_fd(fd: i32, offset: i32, origin: u32) -> i32 {
    seek(fd, i64::from(offset), origin, i32::MAX as u64) as i32
}

pub extern "win64" fn seek_fd64(fd: i32, offset: i64, origin: u32) -> i64 {
    seek(fd, offset, origin, i64::MAX as u64)
}

pub extern "win64" fn tell_fd(fd: i32) -> i32 {
    seek_fd(fd, 0, 1)
}

pub extern "win64" fn tell_fd64(fd: i32) -> i64 {
    seek_fd64(fd, 0, 1)
}

pub extern "win64" fn commit_fd(fd: i32) -> i32 {
    use std::io::ErrorKind;

    let flush_error = |error: std::io::Error| match error.kind() {
        ErrorKind::NotSeekable => 29,      // ESPIPE
        ErrorKind::PermissionDenied => 13, // EACCES
        ErrorKind::StorageFull => 28,      // ENOSPC
        _ => 5,                            // EIO
    };
    let target = {
        let table = DESCRIPTORS.lock().unwrap();
        lookup(&table, fd)
            .and_then(|entry| storage::file_flush_target(entry.handle).map_err(flush_error))
    };
    // The duplicate keeps the file alive without holding either handle table
    // locked over a potentially slow disk flush.
    match target {
        Ok(Some(file)) => file
            .sync_all()
            .map_or_else(|error| errno(flush_error(error)), |()| 0),
        Ok(None) => 0,
        Err(code) => errno(code),
    }
}

pub extern "win64" fn eof_fd(fd: i32) -> i32 {
    let table = DESCRIPTORS.lock().unwrap();
    let result = lookup(&table, fd).and_then(|entry| {
        storage::crt_end_of_file(entry.handle)
            .map(i32::from)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotSeekable => 29, // ESPIPE
                _ => 5,                                // EIO
            })
    });
    result.unwrap_or_else(errno)
}

fn length(fd: i32, max_length: u64) -> i64 {
    let table = DESCRIPTORS.lock().unwrap();
    let result = lookup(&table, fd).and_then(|entry| {
        let length = storage::disk_file_size(entry.handle).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotSeekable => 29, // ESPIPE
            _ => 5,                                // EIO
        })?;
        if length > max_length {
            return Err(EINVAL);
        }
        Ok(length as i64)
    });
    result.unwrap_or_else(|error| i64::from(errno(error)))
}

pub extern "win64" fn length_fd(fd: i32) -> i32 {
    length(fd, i32::MAX as u64) as i32
}

pub extern "win64" fn length_fd64(fd: i32) -> i64 {
    length(fd, i64::MAX as u64)
}

pub extern "win64" fn resize_fd64(fd: i32, size: i64) -> i32 {
    let result = u64::try_from(size).map_err(|_| EINVAL).and_then(|size| {
        let table = DESCRIPTORS.lock().unwrap();
        let entry = lookup(&table, fd)?;
        storage::crt_set_file_length(entry.handle, size)
    });
    match result {
        Ok(()) => 0,
        Err(code) => {
            errno(code);
            code
        }
    }
}

pub extern "win64" fn resize_fd(fd: i32, size: i32) -> i32 {
    if resize_fd64(fd, i64::from(size)) == 0 {
        0
    } else {
        -1
    }
}

pub unsafe extern "win64" fn pipe_fds(output: *mut i32, _size: u32, flags: i32) -> i32 {
    if output.is_null() {
        return errno(EINVAL);
    }
    let mut table = DESCRIPTORS.lock().unwrap();
    if table.len() - table.iter().filter(|entry| entry.is_none()).count() > LIMIT - 2 {
        return errno(EMFILE);
    }
    let (reader, writer) = match storage::anonymous_pipe::create(flags & 0x80 == 0) {
        Ok(handles) => handles,
        Err(error) => return errno(if error == 5 { 13 } else { EMFILE }),
    };
    unsafe {
        output.write_unaligned(
            allocate(
                &mut table,
                Descriptor {
                    handle: reader,
                    mode: mode(flags),
                },
            )
            .unwrap(),
        );
        output.add(1).write_unaligned(
            allocate(
                &mut table,
                Descriptor {
                    handle: writer,
                    mode: mode(flags),
                },
            )
            .unwrap(),
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    static TEST_DESCRIPTORS: Mutex<()> = Mutex::new(());

    #[test]
    fn crt_resize_preserves_offsets_and_zero_fills_extended_files() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        let path = std::env::temp_dir().join(format!("mead-crt-resize-{}", std::process::id()));
        std::fs::write(&path, b"contents").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let handle =
            unsafe { storage::CreateFileW(wide.as_ptr(), 0xc000_0000, 7, ptr::null(), 3, 0, 0) };
        let fd = open_osfhandle(handle, O_BINARY);
        assert!(fd >= 3);
        assert_eq!(seek_fd(fd, 7, 0), 7);
        assert_eq!(resize_fd(fd, 3), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(eof_fd(fd), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(std::fs::read(&path).unwrap(), b"con");
        assert_eq!(resize_fd64(fd, 5), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(std::fs::read(&path).unwrap(), b"con\0\0");
        assert_eq!(resize_fd64(fd, -1), EINVAL);
        assert_eq!(resize_fd(fd, -1), -1);
        assert_eq!(length_fd(fd), 5);
        assert_eq!(commit_fd(fd), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(seek_fd(fd, -1, 2), 4);
        assert_eq!(eof_fd(fd), 0);
        assert_eq!(seek_fd(fd, 0, 2), 5);
        assert_eq!(eof_fd(fd), 1);
        assert_eq!(tell_fd(fd), 5);
        assert_eq!(close_fd(fd), 0);
        assert_eq!(eof_fd(fd), -1);
        assert_eq!(commit_fd(fd), -1);
        assert_eq!(unsafe { (msvcrt::_errno() as *const i32).read() }, EBADF);
        assert_eq!(resize_fd64(fd, 0), EBADF);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn crt_descriptors_own_handles_and_share_file_offsets_after_duplication() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        let path =
            std::env::temp_dir().join(format!("mead-crt-descriptors-{}", std::process::id()));
        std::fs::write(&path, b"contents").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        unsafe {
            let original =
                storage::CreateFileW(wide.as_ptr(), 0x8000_0000, 7, ptr::null(), 3, 0, 0);
            let fd = open_osfhandle(original, O_BINARY);
            assert!(fd >= 3);
            assert_eq!(get_osfhandle(fd), original);
            let duplicate = dup(fd);
            assert!(duplicate >= 3 && duplicate != fd);
            assert_ne!(get_osfhandle(duplicate), original);
            assert_eq!(
                storage::SetFilePointerEx(original, 4, ptr::null_mut(), 0),
                1
            );
            assert_eq!(tell_fd(duplicate), 4);
            assert_eq!(resize_fd64(fd, 3), EBADF);
            assert_eq!(length_fd(duplicate), 8);
            assert_eq!(length_fd64(fd), 8);
            assert_eq!(tell_fd(fd), 4);
            assert_eq!(seek_fd(duplicate, -1, 2), 7);
            assert_eq!(tell_fd(fd), 7);
            let large_offset = 1i64 << 33;
            assert_eq!(seek_fd64(fd, large_offset, 0), large_offset);
            assert_eq!(tell_fd64(duplicate), large_offset);
            assert_eq!(tell_fd(fd), -1);
            assert_eq!(seek_fd(fd, 1, 1), -1);
            assert_eq!(tell_fd64(fd), large_offset);
            assert_eq!(seek_fd64(fd, -1, 0), -1);
            assert_eq!(seek_fd64(fd, 0, 3), -1);
            assert_eq!(tell_fd64(fd), large_offset);
            #[cfg(target_os = "linux")]
            {
                let backing = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                backing.set_len(large_offset as u64 + 17).unwrap();
                assert_eq!(length_fd64(duplicate), large_offset + 17);
                assert_eq!(length_fd(fd), -1);
                assert_eq!(tell_fd64(fd), large_offset);
                backing.set_len(8).unwrap();
            }
            assert_eq!(seek_fd(fd, 4, 0), 4);
            assert_eq!(dup2(fd, fd), 0);

            let mut pipe = [-1; 2];
            assert_eq!(pipe_fds(pipe.as_mut_ptr(), 0, O_BINARY), 0);
            assert_eq!(tell_fd(pipe[0]), -1);
            assert_eq!(length_fd64(pipe[0]), -1);
            let writer = get_osfhandle(pipe[1]);
            let writer_copy = dup(pipe[1]);
            assert!(writer_copy >= 3);
            assert_eq!(dup2(fd, pipe[1]), 0);
            assert!(!storage::is_crt_file_handle(writer));
            let mut count = 0;
            assert_eq!(
                storage::WriteFile(
                    get_osfhandle(writer_copy),
                    b"x".as_ptr(),
                    1,
                    &mut count,
                    ptr::null_mut()
                ),
                1
            );
            assert_eq!(count, 1);
            let mut byte = 0;
            assert_eq!(
                storage::ReadFile(
                    get_osfhandle(pipe[0]),
                    &mut byte,
                    1,
                    &mut count,
                    ptr::null_mut()
                ),
                1
            );
            assert_eq!(byte, b'x');
            assert_eq!(close_fd(fd), 0);
            assert_eq!(close_fd(fd), -1);
            assert_eq!(length_fd(fd), -1);
            assert_eq!((msvcrt::_errno() as *const i32).read(), EBADF);
            assert_eq!(tell_fd(pipe[1]), 4);
            assert_eq!(tell_fd(duplicate), 4);
            assert_eq!(close_fd(writer_copy), 0);
            assert_eq!(
                storage::ReadFile(
                    get_osfhandle(pipe[0]),
                    &mut byte,
                    1,
                    &mut count,
                    ptr::null_mut(),
                ),
                0
            );
            assert_eq!(count, 0);
            assert_eq!(mead_rt::guest_last_error(), 109);
            for fd in [duplicate, pipe[0], pipe[1]] {
                assert_eq!(close_fd(fd), 0);
            }
        }
        std::fs::remove_file(path).unwrap();
    }
}
