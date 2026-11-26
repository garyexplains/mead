//! Descriptor-backed state for events duplicated into a suspended guest.

use std::{
    ffi::c_void,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
};

const SIGNALED: u32 = 1;
const MANUAL: u32 = 2;
pub(super) const EVENT_RIGHTS: u32 = 0x001f_0003;
pub(super) const QUERY: u32 = 1;
pub(super) const MODIFY: u32 = 2;
pub(super) const WAIT: u32 = 0x0010_0000;

pub(super) struct Event {
    file: File,
    state: NonNull<AtomicU32>,
    pub(super) access: u32,
}

// The mapping is shared and its entire mutable state is a single atomic word.
unsafe impl Send for Event {}

unsafe extern "C" {
    fn memfd_create(name: *const i8, flags: u32) -> i32;
    fn mmap(
        address: *mut c_void,
        size: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, size: usize) -> i32;
}

impl Event {
    pub(super) fn create(manual: bool, signaled: bool) -> io::Result<Self> {
        let fd = unsafe { memfd_create(c"mead-event".as_ptr(), 1) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(4)?;
        let event = Self::map(file, EVENT_RIGHTS)?;
        event.state().store(
            u32::from(signaled) | (u32::from(manual) << 1),
            Ordering::Release,
        );
        Ok(event)
    }

    pub(super) fn restore(fd: OwnedFd, access: u32) -> io::Result<Self> {
        let file = File::from(fd);
        if access & !EVENT_RIGHTS != 0 || file.metadata()?.len() != 4 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::map(file, access)
    }

    fn map(file: File, access: u32) -> io::Result<Self> {
        let pointer = unsafe { mmap(std::ptr::null_mut(), 4, 3, 1, file.as_raw_fd(), 0) };
        if pointer as usize == usize::MAX {
            return Err(io::Error::last_os_error());
        }
        let state = NonNull::new(pointer.cast()).expect("non-null event mapping");
        Ok(Self {
            file,
            state,
            access,
        })
    }

    fn state(&self) -> &AtomicU32 {
        unsafe { self.state.as_ref() }
    }

    pub(super) fn export(&self) -> io::Result<OwnedFd> {
        self.file.try_clone().map(Into::into)
    }

    pub(super) fn set(&self, signaled: bool) -> Result<bool, u32> {
        if self.access & MODIFY == 0 {
            return Err(5);
        }
        let previous = if signaled {
            self.state().fetch_or(SIGNALED, Ordering::AcqRel)
        } else {
            self.state().fetch_and(!SIGNALED, Ordering::AcqRel)
        };
        Ok(previous & SIGNALED != 0)
    }

    pub(super) fn snapshot(&self) -> (bool, bool) {
        let state = self.state().load(Ordering::Acquire);
        (state & MANUAL != 0, state & SIGNALED != 0)
    }

    pub(super) fn signaled(&self, consume: bool) -> bool {
        let state = self.state().load(Ordering::Acquire);
        if consume && state & MANUAL == 0 {
            return self.state().fetch_and(!SIGNALED, Ordering::AcqRel) & SIGNALED != 0;
        }
        state & SIGNALED != 0
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { munmap(self.state.as_ptr().cast(), 4) };
    }
}
