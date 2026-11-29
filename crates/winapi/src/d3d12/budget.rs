//! DXGI video-memory notifications over the Vulkan adapter budget.
use super::{host, Object, State, E_INVALIDARG};
use crate::{linux_wake::Wake, sync};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        LazyLock, Mutex, OnceLock,
    },
};

struct Notification {
    adapter: usize,
    event: usize,
    previous: Option<[u64; 2]>,
}

impl Notification {
    fn update(&mut self, current: [u64; 2]) {
        if self.previous.replace(current) != Some(current) {
            sync::SetEvent(self.event);
        }
    }
}

impl Drop for Notification {
    fn drop(&mut self) {
        sync::close_sync_handle(self.event);
    }
}

#[derive(Default)]
struct Notifications {
    next: u32,
    running: bool,
    entries: HashMap<u32, Notification>,
}

static NOTIFICATIONS: LazyLock<Mutex<Notifications>> = LazyLock::new(Mutex::default);

struct ChangeSignal {
    wake: Wake,
    pending: AtomicBool,
}

impl ChangeSignal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            wake: Wake::new()?,
            pending: AtomicBool::new(false),
        })
    }

    fn signal(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            self.wake.signal();
        }
    }

    fn clear(&self) {
        self.wake.clear();
        self.pending.store(false, Ordering::Release);
    }
}

static WAKE: OnceLock<ChangeSignal> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub(super) fn allocation_changed() {
    if ACTIVE.load(Ordering::Acquire) {
        if let Some(wake) = WAKE.get() {
            wake.signal();
        }
    }
}

fn pressure_monitor() -> Option<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/pressure/memory")
        .ok()?;
    // Trigger after 50 ms of partial stalls in a 2 s window. The kernel only
    // monitors while pressure is present, and permits this window unprivileged.
    file.write_all(b"some 50000 2000000\n").ok()?;
    Some(file)
}

fn watch(
    wake: &ChangeSignal,
    mut pressure: Option<File>,
    mut refresh: impl FnMut() -> bool,
) -> bool {
    loop {
        wake.clear();
        if !refresh() {
            return true;
        }
        let mut descriptors = [
            libc::pollfd {
                fd: wake.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pressure.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLPRI,
                revents: 0,
            },
        ];
        loop {
            if unsafe { libc::poll(descriptors.as_mut_ptr(), 2, -1) } >= 0 {
                break;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return false;
            }
        }
        if descriptors[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            pressure = None;
        }
    }
}

fn monitor(wake: &ChangeSignal) {
    let completed = watch(wake, pressure_monitor(), || {
        let mut state = NOTIFICATIONS.lock().unwrap();
        if state.entries.is_empty() {
            state.running = false;
            ACTIVE.store(false, Ordering::Release);
            return false;
        }
        let mut budgets = HashMap::new();
        for entry in state.entries.values_mut() {
            let current = budgets
                .entry(entry.adapter)
                .or_insert_with(|| host::adapters()[entry.adapter].memory_budgets());
            entry.update(*current);
        }
        true
    });
    if !completed {
        NOTIFICATIONS.lock().unwrap().running = false;
    }
}

pub(super) fn query(adapter: usize) -> [u64; 2] {
    if !ACTIVE.load(Ordering::Acquire) {
        return host::adapters()[adapter].memory_budgets();
    }
    let mut state = NOTIFICATIONS.lock().unwrap();
    let current = host::adapters()[adapter].memory_budgets();
    for entry in state
        .entries
        .values_mut()
        .filter(|entry| entry.adapter == adapter)
    {
        entry.update(current);
    }
    current
}

pub(super) unsafe extern "win64" fn register(
    this: *const Object,
    event: usize,
    out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    let State::Adapter(adapter, ..) = (unsafe { &(*this).state }) else {
        return E_INVALIDARG;
    };
    let event = match sync::duplicate_event_for_signal(event) {
        Ok(event) => event,
        Err(error) => return (0x8007_0000 | error) as i32,
    };
    let wake = match WAKE.get() {
        Some(wake) => wake,
        None => match ChangeSignal::new() {
            Ok(wake) => WAKE.get_or_init(|| wake),
            Err(_) => {
                sync::close_sync_handle(event);
                return 0x8007_000e_u32 as i32;
            }
        },
    };
    let mut state = NOTIFICATIONS.lock().unwrap();
    let cookie = loop {
        state.next = state.next.wrapping_add(1).max(1);
        if !state.entries.contains_key(&state.next) {
            break state.next;
        }
    };
    state.entries.insert(
        cookie,
        Notification {
            adapter: *adapter,
            event,
            previous: None,
        },
    );
    if !state.running {
        if std::thread::Builder::new()
            .name("mead-dxgi-budget".into())
            .spawn(move || monitor(wake))
            .is_err()
        {
            state.entries.remove(&cookie);
            return 0x8007_000e_u32 as i32;
        }
        state.running = true;
        ACTIVE.store(true, Ordering::Release);
    }
    wake.signal();
    unsafe { out.write_unaligned(cookie) };
    0
}

pub(super) unsafe extern "win64" fn unregister(this: *const Object, cookie: u32) {
    let State::Adapter(adapter, ..) = (unsafe { &(*this).state }) else {
        return;
    };
    let mut state = NOTIFICATIONS.lock().unwrap();
    if state
        .entries
        .get(&cookie)
        .is_some_and(|entry| entry.adapter == *adapter)
    {
        state.entries.remove(&cookie);
        if state.entries.is_empty() {
            if let Some(wake) = WAKE.get() {
                wake.signal();
            }
        }
    }
}

#[test]
fn budget_monitor_checks_only_on_notifications() {
    use std::sync::{atomic::AtomicU64, mpsc};
    use std::time::Duration;

    struct Stop<'a>(&'a ChangeSignal, &'a AtomicU64);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.1.store(0, Ordering::Release);
            self.0.signal();
        }
    }

    let wake = ChangeSignal::new().unwrap();
    let usage = AtomicU64::new(16);
    let event = unsafe { sync::CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    let duplicate = sync::duplicate_event_for_signal(event).unwrap();
    let mut notification = Notification {
        adapter: 0,
        event: duplicate,
        previous: None,
    };
    let (checked, checks) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            watch(&wake, None, || {
                let budget = usage.load(Ordering::Acquire);
                notification.update([budget, 0]);
                checked.send(budget).unwrap();
                budget != 0
            });
        });
        let _stop = Stop(&wake, &usage);
        assert_eq!(checks.recv_timeout(Duration::from_secs(2)).unwrap(), 16);
        assert_eq!(sync::wait_single(event, 0), sync::WAIT_OBJECT_0);
        assert_eq!(
            checks.recv_timeout(Duration::from_millis(1_100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );

        wake.signal();
        assert_eq!(checks.recv_timeout(Duration::from_secs(2)).unwrap(), 16);
        assert_eq!(sync::wait_single(event, 0), sync::WAIT_TIMEOUT);

        usage.store(32, Ordering::Release);
        wake.signal();
        assert_eq!(checks.recv_timeout(Duration::from_secs(2)).unwrap(), 32);
        assert_eq!(sync::wait_single(event, 0), sync::WAIT_OBJECT_0);
    });
    assert_eq!(sync::close_sync_handle(event), Some(1));
}
