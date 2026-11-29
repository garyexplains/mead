//! Wait for X11 input and guest queue changes without continuously polling USER32.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

struct Wake {
    fd: OwnedFd,
    active: AtomicUsize,
}

static WAITERS: Mutex<Vec<Weak<Wake>>> = Mutex::new(Vec::new());

thread_local! {
    static LOCAL: Option<Arc<Wake>> = {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            None
        } else {
            let wake = Arc::new(Wake {
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
                active: AtomicUsize::new(0),
            });
            let mut waiters = WAITERS.lock().unwrap();
            waiters.retain(|waiter| waiter.strong_count() != 0);
            waiters.push(Arc::downgrade(&wake));
            Some(wake)
        }
    };
}

pub(crate) fn notify() {
    let waiters = WAITERS.lock().unwrap();
    let one = 1u64;
    for wake in waiters.iter().filter_map(Weak::upgrade) {
        if wake.active.load(Ordering::Acquire) != 0 {
            unsafe { libc::write(wake.fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
        }
    }
}

pub(super) struct Waiter(Option<Arc<Wake>>);

impl Waiter {
    pub(super) fn new() -> Self {
        let wake = LOCAL.with(Clone::clone);
        if let Some(wake) = &wake {
            wake.active.fetch_add(1, Ordering::AcqRel);
        }
        Self(wake)
    }

    pub(super) fn clear(&self) {
        if let Some(wake) = &self.0 {
            let mut count = 0u64;
            unsafe { libc::read(wake.fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8) };
        }
    }

    pub(super) fn wait(&self, milliseconds: u64) {
        let mut fds = [
            libc::pollfd {
                fd: self.0.as_ref().map_or(-1, |wake| wake.fd.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: mead_host::linux_x11::connection_fd().unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // Keep a bounded retry for cross-process objects and sources whose
        // producers do not notify the local queue, such as device discovery.
        let limit = if self.0.is_some() { 50 } else { 10 };
        let timeout = super::linux_timers::next_delay_ms()
            .unwrap_or(limit)
            .min(milliseconds)
            .min(limit);
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout as i32) };
        if fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            unsafe { libc::poll(fds.as_mut_ptr(), 1, timeout as i32) };
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        if let Some(wake) = &self.0 {
            wake.active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
