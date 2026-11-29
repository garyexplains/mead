//! Wait for X11 input and guest queue changes without continuously polling USER32.

use crate::linux_wake::Wake;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};
use std::{
    cell::RefCell,
    io,
    os::fd::{AsRawFd, RawFd},
};

struct ThreadWake {
    wake: Wake,
    messages: AtomicUsize,
    pending: AtomicBool,
}

static WAITERS: LazyLock<Mutex<HashMap<u32, Weak<ThreadWake>>>> = LazyLock::new(Default::default);

thread_local! {
    static LOCAL: RefCell<Option<Arc<ThreadWake>>> = const { RefCell::new(None) };
}

pub(crate) fn notify() {
    let waiters = WAITERS.lock().unwrap();
    for wake in waiters.values().filter_map(Weak::upgrade) {
        if wake.messages.load(Ordering::Acquire) != 0 {
            wake.signal();
        }
    }
}

pub(crate) fn notify_thread(thread: u32) {
    let waiters = WAITERS.lock().unwrap();
    if let Some(wake) = waiters.get(&thread).and_then(Weak::upgrade) {
        if wake.messages.load(Ordering::Acquire) != 0 {
            wake.signal();
        }
    }
}

impl ThreadWake {
    fn signal(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            self.wake.signal();
        }
    }
}

pub(crate) struct ObjectWake(Arc<ThreadWake>);

impl ObjectWake {
    pub(crate) fn signal(&self) {
        self.0.signal();
    }
}

pub(crate) struct Waiter {
    wake: Arc<ThreadWake>,
    messages: bool,
    _apc_wake: Option<Arc<ObjectWake>>,
}

impl Waiter {
    pub(crate) fn new() -> io::Result<Self> {
        Self::for_messages(false)
    }

    pub(crate) fn for_messages(alertable: bool) -> io::Result<Self> {
        let waiter = Self::register(true, alertable)?;
        mead_host::linux_x11::set_event_wake(notify);
        Ok(waiter)
    }

    pub(crate) fn for_objects(alertable: bool) -> io::Result<Self> {
        Self::register(false, alertable)
    }

    fn register(messages: bool, alertable: bool) -> io::Result<Self> {
        let wake = LOCAL.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some(wake) = &*slot {
                return Ok::<_, io::Error>(wake.clone());
            }
            let wake = Arc::new(ThreadWake {
                wake: Wake::new()?,
                messages: AtomicUsize::new(0),
                pending: AtomicBool::new(false),
            });
            let mut waiters = WAITERS.lock().unwrap();
            waiters.retain(|_, waiter| waiter.strong_count() != 0);
            waiters.insert(crate::kernel32::GetCurrentThreadId(), Arc::downgrade(&wake));
            *slot = Some(wake.clone());
            Ok(wake)
        })?;
        if messages {
            wake.messages.fetch_add(1, Ordering::AcqRel);
        }
        let apc_wake = alertable.then(|| {
            let target = Arc::new(ObjectWake(wake.clone()));
            crate::kernel32::linux_apc::subscribe(&target);
            target
        });
        Ok(Self {
            wake,
            messages,
            _apc_wake: apc_wake,
        })
    }

    pub(crate) fn object_wake(&self) -> Arc<ObjectWake> {
        Arc::new(ObjectWake(self.wake.clone()))
    }

    pub(crate) fn clear(&self) {
        self.wake.wake.clear();
        // The caller rechecks its predicates after clearing. Any sender
        // coalesced before this exchange has already published its change.
        self.wake.pending.swap(false, Ordering::AcqRel);
    }

    pub(crate) fn wait_on(&self, file: RawFd, timeout: Option<Duration>) {
        let mut fds = [readable(self.fd()), readable(file)];
        let timeout = timeout.map_or(-1, |delay| {
            delay.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
        });
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
    }

    fn fd(&self) -> RawFd {
        self.wake.wake.as_raw_fd()
    }

    pub(crate) fn wait(&self, milliseconds: u64) {
        self.wait_with_file(milliseconds, -1);
    }

    pub(crate) fn wait_with_file(&self, milliseconds: u64, file: RawFd) {
        let delay = super::linux_buffered_paint::next_animation_delay_ms()
            .into_iter()
            .chain(super::linux_caret::next_blink_delay_ms())
            .min()
            .map_or(milliseconds, |delay| delay.min(milliseconds));
        self.wait_until(delay, file);
    }

    fn wait_until(&self, milliseconds: u64, file: RawFd) {
        if mead_host::linux_x11::input_pending() {
            return;
        }
        let x11 = mead_host::linux_x11::connection_fd().unwrap_or(-1);
        let timeout = super::linux_timers::next_delay_ms()
            .unwrap_or(milliseconds)
            .min(milliseconds);
        let delay = (timeout != u64::MAX).then(|| Duration::from_millis(timeout));
        wait_for_message_sources(self.fd(), file, x11, delay);
    }
}

fn wait_for_message_sources(wake: RawFd, file: RawFd, x11: RawFd, delay: Option<Duration>) {
    let mut fds = [readable(wake), readable(file), readable(x11)];
    let start = delay.filter(|_| x11 >= 0).map(|_| Instant::now());
    let milliseconds = |delay: Option<Duration>| {
        delay.map_or(-1, |remaining| {
            remaining.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
        })
    };
    let result = unsafe { libc::poll(fds.as_mut_ptr(), 3, milliseconds(delay)) };
    let failure = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
    if result > 0 && fds[2].revents & failure != 0
        && fds[0].revents == 0 && fds[1].revents == 0
    {
        // Once the X socket fails, preserve the caller's deadline while
        // blocking on guest and backing-file notifications.
        let remaining = delay
            .zip(start)
            .map(|(delay, start)| delay.saturating_sub(start.elapsed()));
        unsafe { libc::poll(fds.as_mut_ptr(), 2, milliseconds(remaining)) };
    }
}

fn readable(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        if self.messages {
            self.wake.messages.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[test]
fn message_wait_recovers_after_descriptor_exhaustion() {
    use crate::user32::{GetMessageW, PostQuitMessage};
    use std::process::Command;

    const CHILD: &str = "MEAD_TEST_MESSAGE_FD_LIMIT";
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "user32::linux_message_wait::message_wait_recovers_after_descriptor_exhaustion",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved) },
        0
    );
    let exhausted = libc::rlimit {
        rlim_cur: 0,
        ..saved
    };
    let mut message = [0u8; 48];
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &exhausted) },
        0
    );
    let result = unsafe { GetMessageW(message.as_mut_ptr(), usize::MAX, 0, 0) };
    let error = mead_rt::guest_last_error();
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) }, 0);
    assert_eq!(result, -1);
    assert_eq!(error, 8);

    PostQuitMessage(0);
    assert_eq!(
        unsafe { GetMessageW(message.as_mut_ptr(), usize::MAX, 0, 0) },
        0
    );
}

#[test]
fn message_and_object_waits_wake_only_for_subscribed_sources() {
    const CHILD: &str = "MEAD_TEST_WAKE_INTEREST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "user32::linux_message_wait::message_and_object_waits_wake_only_for_subscribed_sources"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    fn pending(waiter: &Waiter) -> bool {
        let mut fd = readable(waiter.fd());
        (unsafe { libc::poll(&mut fd, 1, 0) }) == 1
    }

    let messages = Waiter::register(true, false).unwrap();
    messages.clear();
    notify();
    assert!(pending(&messages));
    messages.clear();
    drop(messages);

    let objects = Waiter::for_objects(true).unwrap();
    notify();
    assert!(!pending(&objects));

    use crate::sync::{close_sync_handle, duplicate_sync_handle, CreateEventW, SetEvent};
    use std::ptr::null;
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    let unrelated = unsafe { CreateEventW(null(), 1, 0, null()) };
    let alias = duplicate_sync_handle(event).unwrap();
    let registration = crate::sync::subscribe_object_wait(&[event], &objects);
    assert_eq!(SetEvent(unrelated), 1);
    assert!(!pending(&objects));
    assert_eq!(SetEvent(alias), 1);
    assert!(pending(&objects));
    objects.clear();
    assert_eq!(SetEvent(alias), 1);
    assert!(!pending(&objects));
    drop(registration);
    close_sync_handle(event);
    close_sync_handle(alias);
    close_sync_handle(unrelated);
    assert!(!pending(&objects));
    let (ready, wait_ready) = std::sync::mpsc::channel();
    let (queued, wait_queued) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let other = Waiter::for_objects(true).unwrap();
            ready.send(()).unwrap();
            wait_queued.recv().unwrap();
            assert!(!pending(&other));
        });
        wait_ready.recv().unwrap();
        use crate::kernel32::{linux_apc, CURRENT_THREAD};
        assert_eq!(linux_apc::QueueUserAPC(1, CURRENT_THREAD, 42), 1);
        queued.send(()).unwrap();
        assert!(pending(&objects));
        assert_eq!(linux_apc::take_apc(0).unwrap().data, 42);
    });
    objects.clear();
    let own_messages = Waiter::register(true, false).unwrap();
    let own_thread = crate::kernel32::GetCurrentThreadId();
    let (ready, wait_ready) = std::sync::mpsc::channel();
    let (posted, wait_posted) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let other = Waiter::register(true, false).unwrap();
            ready.send(()).unwrap();
            wait_posted.recv().unwrap();
            assert!(!pending(&other));
        });
        wait_ready.recv().unwrap();
        assert_eq!(
            crate::user32::PostThreadMessageW(own_thread, 0x8000, 0, 0),
            1
        );
        posted.send(()).unwrap();
        assert!(pending(&own_messages));
    });
}

#[test]
fn disconnected_x11_preserves_the_message_wait_deadline() {
    use std::os::unix::net::UnixStream;

    let wake = Wake::new().unwrap();
    let (x11, server) = UnixStream::pair().unwrap();
    let delay = Duration::from_millis(600);
    let start = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(server);
        });
        wait_for_message_sources(wake.as_raw_fd(), -1, x11.as_raw_fd(), Some(delay));
        let elapsed = start.elapsed();
        assert!(elapsed >= delay, "wait ended early after X11 closed: {elapsed:?}");
        assert!(
            elapsed < delay + Duration::from_millis(300),
            "X11 disconnect restarted the timeout: {elapsed:?}"
        );
    });

    // A guest wake that arrives with the disconnect still takes precedence.
    wake.signal();
    wait_for_message_sources(wake.as_raw_fd(), -1, x11.as_raw_fd(), None);
}
