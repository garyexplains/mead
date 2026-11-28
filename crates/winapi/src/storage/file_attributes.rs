//! Persistent DOS attributes on Linux files and directories.

use std::{
    ffi::{c_char, c_void, CString},
    fs::{File, Metadata},
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
};

const KEY: &std::ffi::CStr = c"user.mead.dos_attributes";
const SPARSE_KEY: &std::ffi::CStr = c"user.mead.sparse";
const SPARSE: u32 = 0x200;
const MUTABLE: u32 = 0x3127; // READONLY, HIDDEN, SYSTEM, ARCHIVE, TEMPORARY, OFFLINE, NOT_CONTENT_INDEXED

unsafe extern "C" {
    fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize)
        -> isize;
    fn fgetxattr(fd: i32, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    fn fsetxattr(
        fd: i32,
        name: *const c_char,
        value: *const c_void,
        size: usize,
        flags: i32,
    ) -> i32;
    fn setxattr(
        path: *const c_char,
        name: *const c_char,
        value: *const c_void,
        size: usize,
        flags: i32,
    ) -> i32;
}

fn attributes(metadata: &Metadata, read: impl FnOnce(*mut c_void) -> isize, sparse: bool) -> u32 {
    let mut raw = [0u8; 4];
    let stored = if read(raw.as_mut_ptr().cast()) == raw.len() as isize {
        u32::from_le_bytes(raw) & MUTABLE
    } else {
        u32::from(!metadata.is_dir() && metadata.permissions().readonly())
    };
    let flags = stored | if metadata.is_dir() { 0x10 } else { 0 } | if sparse { SPARSE } else { 0 };
    if flags == 0 {
        0x80
    } else {
        flags
    }
}

pub(crate) fn for_path(path: &Path, metadata: &Metadata) -> u32 {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return 0x80;
    };
    let sparse = is_sparse(|out| unsafe { getxattr(path.as_ptr(), SPARSE_KEY.as_ptr(), out, 1) });
    attributes(
        metadata,
        |out| unsafe { getxattr(path.as_ptr(), KEY.as_ptr(), out, 4) },
        sparse,
    )
}

pub(super) fn for_handle(file: &File, metadata: &Metadata) -> u32 {
    let fd = file.as_raw_fd();
    let sparse = is_sparse(|out| unsafe { fgetxattr(fd, SPARSE_KEY.as_ptr(), out, 1) });
    attributes(
        metadata,
        |out| unsafe { fgetxattr(fd, KEY.as_ptr(), out, 4) },
        sparse,
    )
}

fn is_sparse(read: impl FnOnce(*mut c_void) -> isize) -> bool {
    let mut value = 0u8;
    read(std::ptr::from_mut(&mut value).cast()) == 1 && value == 1
}

pub(super) fn set_sparse(file: &File, sparse: bool) -> io::Result<()> {
    let value = u8::from(sparse);
    if unsafe {
        fsetxattr(
            file.as_raw_fd(),
            SPARSE_KEY.as_ptr(),
            std::ptr::from_ref(&value).cast(),
            1,
            0,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn set(path: &Path, flags: u32) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let raw = (flags & MUTABLE).to_le_bytes();
    if unsafe {
        setxattr(
            path.as_ptr(),
            KEY.as_ptr(),
            raw.as_ptr().cast(),
            raw.len(),
            0,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn set_for_handle(file: &File, flags: u32) -> io::Result<()> {
    let raw = (flags & MUTABLE).to_le_bytes();
    if unsafe {
        fsetxattr(
            file.as_raw_fd(),
            KEY.as_ptr(),
            raw.as_ptr().cast(),
            raw.len(),
            0,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn reject_readonly(path: &Path) -> io::Result<()> {
    if let Ok(metadata) = path.metadata() {
        if !metadata.is_dir() && for_path(path, &metadata) & 1 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn win32_file_attributes_round_trip_across_queries_and_protect_writes() {
        let path =
            std::env::temp_dir().join(format!("mead-file-attributes-{}", std::process::id()));
        std::fs::write(&path, b"contents").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let name = wide.as_ptr();
        let mut info = [0u32; 9];
        unsafe {
            assert_eq!(SetFileAttributesW(name, 0x13), 1);
            assert_eq!(GetFileAttributesW(name), 3);
            assert_eq!(GetFileAttributesExW(name, 0, info.as_mut_ptr().cast()), 1);
            assert_eq!(info[0], 3);
            let handle = CreateFileW(name, 0x8000_0000, 7, std::ptr::null(), 3, 0, 0);
            assert_ne!(handle, usize::MAX);
            let mut basic = [0u64; 5];
            assert_eq!(
                GetFileInformationByHandleEx(handle, 0, basic.as_mut_ptr().cast(), 40),
                1
            );
            assert_eq!(basic[4], 3);
            assert_eq!(CloseHandle(handle), 1);
            assert_eq!(
                CreateFileW(name, 0x4000_0000, 7, std::ptr::null(), 3, 0, 0),
                usize::MAX
            );
            assert_eq!(rt::guest_last_error(), 5);
            assert_eq!(DeleteFileW(name), 0);
            assert_eq!(rt::guest_last_error(), 5);
            assert_eq!(SetFileAttributesW(name, 0x80), 1);
            assert_eq!(GetFileAttributesW(name), 0x80);
            assert_eq!(DeleteFileW(name), 1);
            assert_eq!(SetFileAttributesW(name, 0x20), 0);
            assert_eq!(rt::guest_last_error(), 2);
        }
    }
}
