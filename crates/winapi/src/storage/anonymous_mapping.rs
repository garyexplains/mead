//! Linux backing for unnamed page-file sections.
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
    ptr,
};

unsafe extern "C" {
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn memfd_create(name: *const i8, flags: u32) -> i32;
    fn mmap(
        address: *mut c_void,
        length: usize,
        protection: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> i32;
    fn msync(address: *mut c_void, length: usize, flags: i32) -> i32;
}

pub(super) fn create(length: usize) -> io::Result<File> {
    let fd = unsafe { memfd_create(c"mead-section".as_ptr(), 3) }; // CLOEXEC | ALLOW_SEALING
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    file.set_len(length as u64)?;
    if unsafe { fcntl(file.as_raw_fd(), 1033, 7) } == -1 { // F_ADD_SEALS: SEAL | SHRINK | GROW
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

pub(super) fn has_fixed_length(fd: &std::os::fd::OwnedFd) -> bool {
    let seals = unsafe { fcntl(fd.as_raw_fd(), 1034) }; // F_GET_SEALS
    seals >= 0 && seals & 6 == 6
}

pub(super) fn view(
    file: &File,
    offset: u64,
    length: usize,
    access: u32,
) -> io::Result<(usize, u32)> {
    if offset % 65536 != 0 || offset > i64::MAX as u64 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let copy = access & 7 == 1;
    let writable = access & 2 != 0 || copy;
    let executable = access & 0x20 != 0;
    let protection = 1 | (i32::from(writable) << 1) | (i32::from(executable) << 2);
    let page_flags = match (writable, executable, copy) {
        (true, true, true) => 0x80,
        (true, true, false) => 0x40,
        (false, true, _) => 0x20,
        (true, false, true) => 8,
        (true, false, false) => 4,
        (false, false, _) => 2,
    };
    let size = length
        .checked_next_multiple_of(4096)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let reservation = size.checked_add(65536).ok_or(io::ErrorKind::InvalidInput)?;
    let start = unsafe { mmap(ptr::null_mut(), reservation, 0, 0x22, -1, 0) } as usize;
    if start == usize::MAX {
        return Err(io::Error::last_os_error());
    }
    let aligned = start.next_multiple_of(65536);
    let mode = if copy { 2 } else { 1 };
    let result = unsafe {
        mmap(
            aligned as *mut c_void,
            size,
            protection,
            mode | 0x10,
            file.as_raw_fd(),
            offset as i64,
        )
    } as usize;
    if result == usize::MAX {
        let error = io::Error::last_os_error();
        unsafe { munmap(start as *mut c_void, reservation) };
        return Err(error);
    }
    let prefix = aligned - start;
    let suffix = reservation - prefix - size;
    unsafe {
        if prefix != 0 {
            munmap(start as *mut c_void, prefix);
        }
        if suffix != 0 {
            munmap((aligned + size) as *mut c_void, suffix);
        }
    }
    Ok((aligned, page_flags))
}

pub(super) fn unmap(address: usize, size: usize) -> bool {
    unsafe { munmap(address as *mut c_void, size) == 0 }
}

pub(super) fn flush(base: usize, size: usize, address: usize, bytes: usize) -> i32 {
    let remaining = size - (address - base);
    let length = if bytes == 0 { remaining } else { bytes };
    if length > remaining {
        mead_rt::set_guest_last_error(487); // ERROR_INVALID_ADDRESS
        return 0;
    }
    let aligned = address & !4095;
    if unsafe { msync(aligned as *mut c_void, length + (address - aligned), 4) } == 0 {
        return 1;
    }
    let error = io::Error::last_os_error();
    mead_rt::set_guest_last_error(match error.raw_os_error() {
        Some(5) => 1117, // ERROR_IO_DEVICE
        Some(12 | 22) => 487,
        _ => super::file_error(&error),
    });
    0
}
