//! Queue WM_TIMER for the owning Linux USER32 message pump.

use super::{enqueue_message, linux_message_wait, WINDOWS};
use crate::kernel32::GetCurrentThreadId;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

struct Timer {
    next: Instant,
    interval: Duration,
    callback: usize,
}

type TimerKey = (u32, usize, usize);
static TIMERS: LazyLock<Mutex<HashMap<TimerKey, Timer>>> = LazyLock::new(Default::default);

pub(super) fn set(window: usize, id: usize, interval: u32, callback: usize) -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
    let id = if id == 0 {
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    } else {
        id
    };
    let windows = WINDOWS.lock().unwrap();
    let owner = if window == 0 {
        GetCurrentThreadId()
    } else {
        let Some(entry) = windows
            .iter()
            .find(|entry| entry.hwnd == window && !entry.destroying)
        else {
            mead_rt::set_guest_last_error(1400);
            return 0;
        };
        entry.owner_thread
    };
    let interval = Duration::from_millis(u64::from(interval.clamp(10, 0x7fff_ffff)));
    TIMERS.lock().unwrap().insert(
        (owner, window, id),
        Timer {
            next: Instant::now() + interval,
            interval,
            callback,
        },
    );
    drop(windows);
    linux_message_wait::notify_thread(owner);
    id
}

pub(super) fn kill(window: usize, id: usize) -> i32 {
    let windows = WINDOWS.lock().unwrap();
    let owner = if window == 0 {
        GetCurrentThreadId()
    } else {
        let Some(entry) = windows.iter().find(|entry| entry.hwnd == window) else {
            return 0;
        };
        entry.owner_thread
    };
    i32::from(
        TIMERS
            .lock()
            .unwrap()
            .remove(&(owner, window, id))
            .is_some(),
    )
}

pub(super) fn forget(window: usize) {
    TIMERS
        .lock()
        .unwrap()
        .retain(|&(_, hwnd, _), _| hwnd != window);
}

pub(super) fn pump() {
    let now = Instant::now();
    let thread = GetCurrentThreadId();
    for (&(owner, window, id), timer) in TIMERS.lock().unwrap().iter_mut() {
        if owner != thread || timer.next > now {
            continue;
        }
        timer.next = now + timer.interval;
        enqueue_message(window, 0x0113, id, timer.callback as isize);
    }
}

pub(super) fn next_delay_ms() -> Option<u64> {
    let now = Instant::now();
    let thread = GetCurrentThreadId();
    TIMERS
        .lock()
        .unwrap()
        .iter()
        .filter(|(key, _)| key.0 == thread)
        .map(|(_, timer)| {
            // Round up to avoid spinning just before a timer becomes due.
            u64::try_from(
                timer
                    .next
                    .saturating_duration_since(now)
                    .as_nanos()
                    .div_ceil(1_000_000),
            )
            .unwrap_or(u64::MAX)
        })
        .min()
}

#[test]
fn timers_with_the_same_id_stay_with_their_owning_threads() {
    const TIMER: usize = 0x123;
    const MESSAGE: u32 = 0x0113;
    let (owner, ready) = std::sync::mpsc::channel();
    let (checked, resume) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let thread = GetCurrentThreadId();
            assert_eq!(set(0, TIMER, 100_000, 1), TIMER);
            TIMERS
                .lock()
                .unwrap()
                .get_mut(&(thread, 0, TIMER))
                .unwrap()
                .next = Instant::now();
            owner.send(()).unwrap();
            resume.recv().unwrap();
            assert_eq!(next_delay_ms(), Some(0));
            pump();
            let message = super::queued_message(0, MESSAGE, MESSAGE, true).unwrap();
            assert_eq!((message.wp, message.lp), (TIMER, 1));
            assert_eq!(kill(0, TIMER), 1);
        });
        ready.recv().unwrap();
        assert!(next_delay_ms().is_none());
        pump();
        assert!(super::queued_message(0, MESSAGE, MESSAGE, true).is_none());
        assert_eq!(set(0, TIMER, 100_000, 2), TIMER);
        assert_eq!(kill(0, TIMER), 1);
        checked.send(()).unwrap();
    });
}
