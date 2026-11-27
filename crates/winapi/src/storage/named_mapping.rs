//! Linux backing for named, page-file-backed Win32 file mappings.

use crate::linux_named_objects::NamedFile;
use mead_rt as rt;
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

static NEXT: AtomicUsize = AtomicUsize::new(0x6000_0000);
static MAPPINGS: LazyLock<Mutex<HashMap<usize, Arc<NamedFile>>>> = LazyLock::new(Default::default);
static VIEWS: LazyLock<Mutex<HashMap<usize, (usize, Arc<NamedFile>)>>> =
    LazyLock::new(Default::default);

unsafe extern "C" {
    fn mmap(
        address: *mut c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> i32;
}

pub(super) fn create(name: &str, size: usize) -> usize {
    if size == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    open(name, Some(|file: &File| file.set_len(size as u64)))
}

fn open(name: &str, initialize: Option<impl FnOnce(&File) -> std::io::Result<()>>) -> usize {
    match NamedFile::open("mapping-", name, initialize) {
        Ok((file, created)) => {
            let handle = NEXT.fetch_add(1, Ordering::Relaxed);
            MAPPINGS.lock().unwrap().insert(handle, Arc::new(file));
            rt::set_guest_last_error(if created { 0 } else { 183 });
            handle
        }
        Err(error) => {
            rt::set_guest_last_error(super::file_error(&error));
            0
        }
    }
}

pub(crate) unsafe extern "win64" fn OpenFileMappingA(access: u32, inherit: i32, name: *const u8) -> usize {
    let name = unsafe { super::ansi_path(name) };
    unsafe { OpenFileMappingW(access, inherit, name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr())) }
}

pub(crate) unsafe extern "win64" fn OpenFileMappingW(
    _desired_access: u32,
    _inherit_handle: i32,
    name: *const u16,
) -> usize {
    let Some(name) = (unsafe { rt::wide_to_string(name) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let handle = open(&name, None::<fn(&File) -> std::io::Result<()>>);
    if handle != 0 {
        rt::set_guest_last_error(0);
    }
    handle
}

pub(super) fn close(handle: usize) -> bool {
    MAPPINGS.lock().unwrap().remove(&handle).is_some()
}

pub(super) fn view(handle: usize, access: u32, offset: u64, length: usize) -> Option<usize> {
    let file = MAPPINGS.lock().unwrap().get(&handle)?.clone();
    let available = file
        .file
        .metadata()
        .ok()
        .and_then(|meta| meta.len().checked_sub(offset))
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0);
    let length = if length == 0 { available } else { length };
    if length == 0 || length > available || offset > i64::MAX as u64 {
        rt::set_guest_last_error(87);
        return Some(0);
    }
    let writable = access & 3 != 0;
    let prot = 1 | if writable { 2 } else { 0 }; // PROT_READ | PROT_WRITE
    let flags = if access == 1 { 2 } else { 1 }; // MAP_PRIVATE for FILE_MAP_COPY
    let pointer = unsafe {
        mmap(
            std::ptr::null_mut(),
            length,
            prot,
            flags,
            file.file.as_raw_fd(),
            offset as i64,
        )
    };
    if pointer as usize == usize::MAX {
        rt::set_guest_last_error(87);
        return Some(0);
    }
    VIEWS
        .lock()
        .unwrap()
        .insert(pointer as usize, (length, file));
    Some(pointer as usize)
}

pub(super) fn unmap(address: usize) -> Option<i32> {
    let (length, _file) = VIEWS.lock().unwrap().remove(&address)?;
    Some(i32::from(
        unsafe { munmap(address as *mut c_void, length) } == 0,
    ))
}

pub(super) fn flush(address: usize, bytes: usize) -> Option<i32> {
    let views = VIEWS.lock().unwrap();
    let (&base, &(size, _)) = views.iter().find(|&(&base, &(size, _))| {
        address.checked_sub(base).is_some_and(|offset| offset < size)
    })?;
    Some(super::anonymous_mapping::flush(base, size, address, bytes))
}

pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(MAPPINGS.lock().unwrap().keys().copied());
}
