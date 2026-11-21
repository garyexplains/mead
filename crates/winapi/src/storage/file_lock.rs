//! Byte-range locks owned by individual open Windows file handles.

use std::ffi::c_int;
use std::os::fd::AsRawFd;

use super::{HostFile, with_file};

const SHARED: i16 = 0;
const EXCLUSIVE: i16 = 1;
const UNLOCK: i16 = 2;
const OFD_SETLK: c_int = 37;
const OFD_SETLKW: c_int = 38;

#[repr(C)]
struct Lock {
    kind: i16,
    whence: i16,
    start: i64,
    length: i64,
    pid: i32,
}

unsafe extern "C" {
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
}

fn offset(low: u32, high: u32) -> u64 {
    u64::from(low) | u64::from(high) << 32
}

fn fail(code: u32) -> i32 {
    mead_rt::set_guest_last_error(code);
    0
}

fn lock(handle: usize, start: u64, length: u64, kind: i16, blocking: bool) -> i32 {
    let Some(Ok(file)) = with_file(handle, |file| match file {
        HostFile::Disk { file, .. } => file.try_clone(),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }) else {
        return fail(6); // ERROR_INVALID_HANDLE
    };
    if length == 0 {
        return 1;
    }
    if length > i64::MAX as u64
        || start
            .checked_add(length - 1)
            .is_none_or(|end| end > i64::MAX as u64)
    {
        return fail(87);
    }
    // A duplicate descriptor refers to the same open file description.
    // The guest handle table can stay unlocked while we wait on another process.
    let request = Lock {
        kind,
        whence: 0,
        start: start as i64,
        length: length as i64,
        pid: 0,
    };
    let command = if blocking { OFD_SETLKW } else { OFD_SETLK };
    loop {
        if unsafe { fcntl(file.as_raw_fd(), command, &request as *const Lock) } == 0 {
            return 1;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(4) => continue,              // EINTR
            Some(11 | 13) => return fail(33), // ERROR_LOCK_VIOLATION
            Some(9) => return fail(5),        // ERROR_ACCESS_DENIED
            _ => return fail(87),
        }
    }
}

pub extern "win64" fn LockFile(
    handle: usize,
    low: u32,
    high: u32,
    len_low: u32,
    len_high: u32,
) -> i32 {
    lock(
        handle,
        offset(low, high),
        offset(len_low, len_high),
        EXCLUSIVE,
        false,
    )
}

pub extern "win64" fn UnlockFile(
    handle: usize,
    low: u32,
    high: u32,
    len_low: u32,
    len_high: u32,
) -> i32 {
    lock(
        handle,
        offset(low, high),
        offset(len_low, len_high),
        UNLOCK,
        false,
    )
}

pub unsafe extern "win64" fn LockFileEx(
    handle: usize,
    flags: u32,
    reserved: u32,
    low: u32,
    high: u32,
    overlapped: *const u8,
) -> i32 {
    if overlapped.is_null() || reserved != 0 || flags & !3 != 0 {
        return fail(87);
    }
    let start = unsafe { overlapped.add(16).cast::<u64>().read_unaligned() };
    let kind = if flags & 2 != 0 { EXCLUSIVE } else { SHARED };
    lock(handle, start, offset(low, high), kind, flags & 1 == 0)
}

pub unsafe extern "win64" fn UnlockFileEx(
    handle: usize,
    reserved: u32,
    low: u32,
    high: u32,
    overlapped: *const u8,
) -> i32 {
    if overlapped.is_null() || reserved != 0 {
        return fail(87);
    }
    let start = unsafe { overlapped.add(16).cast::<u64>().read_unaligned() };
    lock(handle, start, offset(low, high), UNLOCK, false)
}
