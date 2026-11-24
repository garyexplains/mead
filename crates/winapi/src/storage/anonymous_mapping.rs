//! Linux backing for unnamed page-file sections.
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
    ptr,
};

unsafe extern "C" {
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
}

pub(super) fn create(length: usize) -> io::Result<File> {
    let fd = unsafe { memfd_create(c"mead-section".as_ptr(), 1) }; // MFD_CLOEXEC
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    file.set_len(length as u64)?;
    Ok(file)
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
