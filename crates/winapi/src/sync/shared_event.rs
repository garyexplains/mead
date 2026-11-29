//! Descriptor-backed state for events duplicated into a suspended guest.

use std::{
    ffi::c_void,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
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
    size: usize,
    pub(super) access: u32,
}

// The shared mapping is accessed through atomic words and remains mapped
// while any waiter retains the Event.
unsafe impl Send for Event {}
unsafe impl Sync for Event {}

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
        file.set_len(8)?;
        let event = Self::map(file, EVENT_RIGHTS, 8)?;
        event.state().store(
            u32::from(signaled) | (u32::from(manual) << 1),
            Ordering::Release,
        );
        Ok(event)
    }

    pub(super) fn restore(fd: OwnedFd, access: u32) -> io::Result<Self> {
        let file = File::from(fd);
        let size = file.metadata()?.len();
        if access & !EVENT_RIGHTS != 0 || !matches!(size, 4 | 8) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::map(file, access, size as usize)
    }

    fn map(file: File, access: u32, size: usize) -> io::Result<Self> {
        let pointer = unsafe { mmap(std::ptr::null_mut(), size, 3, 1, file.as_raw_fd(), 0) };
        if pointer as usize == usize::MAX {
            return Err(io::Error::last_os_error());
        }
        let state = NonNull::new(pointer.cast()).expect("non-null event mapping");
        Ok(Self {
            file,
            state,
            size,
            access,
        })
    }

    fn state(&self) -> &AtomicU32 {
        unsafe { self.state.as_ref() }
    }

    pub(super) fn file_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }

    pub(super) fn export(&self) -> io::Result<OwnedFd> {
        self.file.try_clone().map(Into::into)
    }

    pub(super) fn set(&self, signaled: bool) -> Result<bool, u32> {
        if self.access & MODIFY == 0 {
            return Err(5);
        }
        let previous = if signaled {
            self.state().fetch_or(SIGNALED, Ordering::SeqCst)
        } else {
            self.state().fetch_and(!SIGNALED, Ordering::AcqRel)
        };
        if signaled && previous & SIGNALED == 0 {
            self.wake();
            // Mapped atomic writes do not emit inotify events. Touch the
            // memfd metadata to wake mixed waits without changing its layout.
            loop {
                if unsafe { libc::futimens(self.file_fd(), std::ptr::null()) } == 0 {
                    break;
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(crate::storage::file_error(&error));
                }
            }
        }
        Ok(previous & SIGNALED != 0)
    }

    fn waiters(&self) -> Option<&AtomicU32> {
        // Older four-byte descriptors use the inotify wakeup path.
        (self.size == 8).then(|| unsafe { &*self.state.as_ptr().add(1) })
    }

    pub(super) fn wait_value(&self) -> u32 {
        self.state().load(Ordering::Acquire)
    }

    pub(super) fn wait(&self, value: u32, timeout: Option<Duration>) -> bool {
        let Some(waiters) = self.waiters() else {
            return false;
        };
        if value & SIGNALED != 0 {
            return true;
        }
        let time = timeout.map(|time| libc::timespec {
            tv_sec: time.as_secs() as libc::time_t,
            tv_nsec: time.subsec_nanos().into(),
        });
        // Publish waiter interest before the kernel compares the state word.
        // The signaler's sequentially consistent operations ensure it either
        // sees us or the comparison sees the signal.
        waiters.fetch_add(1, Ordering::SeqCst);
        let result = unsafe {
            libc::syscall(
                libc::SYS_futex,
                self.state.as_ptr(),
                libc::FUTEX_WAIT,
                value,
                time.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
            )
        };
        let error = (result < 0).then(io::Error::last_os_error);
        waiters.fetch_sub(1, Ordering::SeqCst);
        error.is_none_or(|error| {
            matches!(
                error.raw_os_error(),
                Some(libc::EAGAIN | libc::EINTR | libc::ETIMEDOUT)
            )
        })
    }

    pub(super) fn handle_closed(&self) {
        if self.waiters().is_some() {
            // Change the comparison word so a waiter entering the kernel
            // after the wake also rechecks its handle. Keep the flag bits.
            self.state().fetch_add(4, Ordering::SeqCst);
            self.wake();
        }
    }

    fn wake(&self) {
        if self
            .waiters()
            .is_some_and(|waiters| waiters.load(Ordering::SeqCst) != 0)
        {
            // Waiters recheck the signal under the existing object logic.
            // Only one can consume an auto-reset event.
            unsafe {
                libc::syscall(
                    libc::SYS_futex,
                    self.state.as_ptr(),
                    libc::FUTEX_WAKE,
                    i32::MAX,
                );
            }
        }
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
        unsafe { munmap(self.state.as_ptr().cast(), self.size) };
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        restore_event, wait_single, CreateEventW, MsgWaitForMultipleObjectsEx, SetEvent,
        WaitForMultipleObjects, WaitForSingleObjectEx, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    #[test]
    fn shared_event_waits_across_processes() {
        const TEST: &str = "sync::shared_event::tests::shared_event_waits_across_processes";
        const DESCRIPTOR: &str = "MEAD_TEST_SHARED_EVENT_DESCRIPTOR";
        const MODE: &str = "MEAD_TEST_SHARED_EVENT_MODE";
        let restore = |file: File| restore_event(file.into(), EVENT_RIGHTS).unwrap();
        if let Some(path) = std::env::var_os(DESCRIPTOR) {
            let event = restore(File::options().read(true).write(true).open(path).unwrap());
            assert_eq!(wait_single(event, 10), WAIT_TIMEOUT);
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            println!("ready {tid}");
            std::io::stdout().flush().unwrap();
            let result = match std::env::var(MODE).unwrap().as_str() {
                "mixed" => {
                    let other = unsafe {
                        CreateEventW(std::ptr::null(), 1, 0, std::ptr::null())
                    };
                    unsafe { WaitForMultipleObjects(2, [event, other].as_ptr(), 0, 5_000) }
                }
                "message" => unsafe { MsgWaitForMultipleObjectsEx(1, &event, 5_000, 8, 0) },
                "alertable" => WaitForSingleObjectEx(event, 5_000, 1),
                _ => wait_single(event, 5_000),
            };
            assert_eq!(result, WAIT_OBJECT_0);
            return;
        }

        for (manual, legacy, mode) in [
            (false, false, "single"),
            (true, false, "single"),
            (false, true, "single"),
            (false, false, "mixed"),
            (false, false, "message"),
            (false, false, "alertable"),
        ] {
            let event = if legacy {
                let fd = unsafe { memfd_create(c"mead-legacy-test-event".as_ptr(), 1) };
                assert!(fd >= 0);
                let file = unsafe { File::from_raw_fd(fd) };
                file.set_len(4).unwrap();
                Event::map(file, EVENT_RIGHTS, 4).unwrap()
            } else {
                Event::create(manual, false).unwrap()
            };
            let descriptor = format!("/proc/{}/fd/{}", std::process::id(), event.file.as_raw_fd());
            let handle = restore(
                File::options()
                    .read(true)
                    .write(true)
                    .open(&descriptor)
                    .unwrap(),
            );
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(DESCRIPTOR, descriptor)
                .env(MODE, mode)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let tid = (&mut stdout)
                .lines()
                .find_map(|line| {
                    let line = line.unwrap();
                    line.split_once("ready ")?.1.parse::<u32>().ok()
                })
                .expect("child entered the shared event wait");
            let status_path = format!("/proc/{}/task/{tid}/status", child.id());
            let switches = || {
                std::fs::read_to_string(&status_path)
                    .unwrap()
                    .lines()
                    .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
                    .unwrap()
                    .trim()
                    .parse::<u64>()
                    .unwrap()
            };
            std::thread::sleep(Duration::from_millis(30));
            let before = switches();
            std::thread::sleep(Duration::from_millis(300));
            let idle_wakeups = switches() - before;
            println!(
                "shared event {mode} legacy={legacy} manual={manual}: {idle_wakeups} idle wakeups over 300 ms"
            );
            assert!(idle_wakeups <= 3);
            assert_eq!(SetEvent(handle), 1);
            assert!(child.wait().unwrap().success());
            assert_eq!(
                wait_single(handle, 0),
                if manual { WAIT_OBJECT_0 } else { WAIT_TIMEOUT }
            );
            super::super::close_sync_handle(handle).unwrap();
        }
    }
}
