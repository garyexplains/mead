//! Relay robust-futex wakeups to a pollable descriptor on hosts without thread pidfds.

use super::shared_mutex::MutexWatch;
use crate::linux_wake::Wake;
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Arc, LazyLock, Mutex, Weak,
};
use std::thread::{self, JoinHandle};
use std::{collections::HashMap, io};

pub(super) struct Relay {
    stop: Arc<AtomicU32>,
    worker: Option<JoinHandle<()>>,
}

impl Relay {
    pub(super) fn start(
        watches: Vec<(MutexWatch, u32)>,
        ready: Arc<Wake>,
        unsupported: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicU32::new(0));
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("mead-mutex-wake".into())
            .spawn(move || observe(&watches, &worker_stop, &ready, &unsupported))?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    pub(super) fn is_running(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(1, Ordering::Release);
        wake_word(&self.stop, libc::FUTEX_PRIVATE_FLAG);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn wake_word(word: &AtomicU32, flags: i32) {
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            std::ptr::from_ref(word),
            libc::FUTEX_WAKE | flags,
            i32::MAX,
        );
    }
}

fn entry(word: &AtomicU32, value: u32, flags: i32) -> libc::futex_waitv {
    let mut entry: libc::futex_waitv = unsafe { std::mem::zeroed() };
    entry.val = u64::from(value);
    entry.uaddr = std::ptr::from_ref(word) as usize as u64;
    entry.flags = (libc::FUTEX2_SIZE_U32 | flags) as u32;
    entry
}

fn observe(
    watches: &[(MutexWatch, u32)],
    stop: &AtomicU32,
    ready: &Wake,
    unsupported: &AtomicBool,
) {
    let mut entries = Vec::with_capacity(watches.len() + 1);
    entries.push(entry(stop, 0, libc::FUTEX_PRIVATE_FLAG));
    for (mutex, observed) in watches {
        let lock = mutex.futex_word();
        let Some(word) = mark_waiters(lock, *observed) else {
            publish(watches, stop, ready);
            return;
        };
        entries.push(entry(lock, word, 0));
    }
    loop {
        let result = unsafe {
            libc::syscall(
                libc::SYS_futex_waitv,
                entries.as_ptr(),
                entries.len() as libc::c_uint,
                0u32,
                std::ptr::null::<libc::timespec>(),
                libc::CLOCK_MONOTONIC,
            )
        };
        if result >= 0 {
            break;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => break,
            _ => {
                unsupported.store(true, Ordering::Release);
                break;
            }
        }
    }
    publish(watches, stop, ready);
}

fn mark_waiters(lock: &AtomicU32, observed: u32) -> Option<u32> {
    // Mark interest only while the same owner holds the lock. Both the
    // kernel's robust-list cleanup and pthread unlock honor this flag.
    let expected = observed & !libc::FUTEX_WAITERS;
    let marked = expected | libc::FUTEX_WAITERS;
    let mut current = lock.load(Ordering::Acquire);
    while current & !libc::FUTEX_WAITERS == expected {
        if current == marked {
            return Some(marked);
        }
        match lock.compare_exchange_weak(current, marked, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(marked),
            Err(next) => current = next,
        }
    }
    None
}

fn publish(watches: &[(MutexWatch, u32)], stop: &AtomicU32, ready: &Wake) {
    for (mutex, _) in watches {
        // Robust-list cleanup wakes one waiter per mutex. Relay it to other
        // wait groups without taking ownership from a guest thread.
        if mutex.owner_word() & libc::FUTEX_OWNER_DIED != 0 {
            wake_word(mutex.futex_word(), 0);
        }
    }
    if stop.load(Ordering::Acquire) == 0 {
        ready.signal();
    }
}

type LegacyObservers = HashMap<(usize, u32), Vec<Weak<Wake>>>;
static LEGACY: LazyLock<Mutex<LegacyObservers>> = LazyLock::new(Default::default);
static LEGACY_UNAVAILABLE: AtomicBool = AtomicBool::new(false);

/// A classic futex wait cannot also wait for cancellation. Share one observer
/// per mapping and ownership snapshot until the mutex is released or abandoned.
pub(super) fn subscribe_legacy(
    mutex: MutexWatch,
    observed: u32,
    ready: &Arc<Wake>,
) -> io::Result<()> {
    if LEGACY_UNAVAILABLE.load(Ordering::Acquire) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let key = (
        std::ptr::from_ref(mutex.futex_word()) as usize,
        observed & !libc::FUTEX_WAITERS,
    );
    let mut observers = LEGACY.lock().unwrap();
    if let Some(subscribers) = observers.get_mut(&key) {
        subscribers.retain(|subscriber| subscriber.strong_count() != 0);
        let ready = Arc::downgrade(ready);
        if !subscribers
            .iter()
            .any(|subscriber| subscriber.ptr_eq(&ready))
        {
            subscribers.push(ready);
        }
        return Ok(());
    }
    thread::Builder::new()
        .name("mead-mutex-legacy".into())
        .spawn(move || {
            let lock = mutex.futex_word();
            while let Some(word) = mark_waiters(lock, observed) {
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_futex,
                        std::ptr::from_ref(lock),
                        libc::FUTEX_WAIT,
                        word,
                        std::ptr::null::<libc::timespec>(),
                    )
                };
                if result == 0 {
                    break;
                }
                match io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => {}
                    _ => LEGACY_UNAVAILABLE.store(true, Ordering::Release),
                }
                break;
            }
            if (mutex.owner_word() ^ observed) & !libc::FUTEX_WAITERS != 0 {
                // Both unlock and owner death may initially wake only one
                // kernel waiter. Pass the transition on to other processes.
                wake_word(lock, 0);
            }
            let subscribers = LEGACY.lock().unwrap().remove(&key).unwrap();
            for subscriber in subscribers.into_iter().filter_map(|ready| ready.upgrade()) {
                subscriber.signal();
            }
        })?;
    observers.insert(key, vec![Arc::downgrade(ready)]);
    Ok(())
}

#[cfg(test)]
pub(super) fn force_legacy() -> bool {
    std::env::var_os("MEAD_TEST_MUTEX_LEGACY").is_some()
}
