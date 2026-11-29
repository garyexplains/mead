//! A sticky cancellation wakeup for workers blocked on Linux readiness.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub(crate) struct Wake(OwnedFd);

impl AsRawFd for Wake {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Wake {
    pub(crate) fn new() -> io::Result<Self> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub(crate) fn signal(&self) {
        let one = 1u64;
        loop {
            if unsafe { libc::write(self.0.as_raw_fd(), std::ptr::from_ref(&one).cast(), 8) } >= 0
                || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
            {
                return;
            }
        }
    }

    pub(crate) fn clear(&self) {
        let mut count = 0u64;
        loop {
            if unsafe { libc::read(self.0.as_raw_fd(), std::ptr::from_mut(&mut count).cast(), 8) }
                >= 0
                || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
            {
                return;
            }
        }
    }

    /// Wait for I/O readiness. False means cancellation won the race.
    pub(crate) fn wait(&self, fd: RawFd, events: i16) -> io::Result<bool> {
        let mut descriptors = [
            libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
        ];
        loop {
            if unsafe { libc::poll(descriptors.as_mut_ptr(), 2, -1) } > 0 {
                return if descriptors[0].revents != 0 {
                    Ok(false)
                } else if descriptors[1].revents & libc::POLLNVAL != 0 {
                    Err(io::Error::from_raw_os_error(libc::EBADF))
                } else {
                    Ok(true)
                };
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}
