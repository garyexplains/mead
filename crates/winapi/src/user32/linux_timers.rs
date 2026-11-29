//! Queue WM_TIMER for the Linux USER32 message pump.

use super::post_queued;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

struct Timer {
    next: Instant,
    interval: Duration,
    callback: usize,
}

static TIMERS: LazyLock<Mutex<HashMap<(usize, usize), Timer>>> = LazyLock::new(Default::default);

pub(super) fn set(window: usize, id: usize, interval: u32, callback: usize) -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
    let id = if id == 0 {
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    } else {
        id
    };
    let interval = Duration::from_millis(u64::from(interval.clamp(10, 0x7fff_ffff)));
    TIMERS.lock().unwrap().insert(
        (window, id),
        Timer {
            next: Instant::now() + interval,
            interval,
            callback,
        },
    );
    super::linux_message_wait::notify();
    id
}

pub(super) fn kill(window: usize, id: usize) -> i32 {
    i32::from(TIMERS.lock().unwrap().remove(&(window, id)).is_some())
}

pub(super) fn forget(window: usize) {
    TIMERS
        .lock()
        .unwrap()
        .retain(|&(hwnd, _), _| hwnd != window);
}

pub(super) fn pump() {
    let now = Instant::now();
    for (&(window, id), timer) in TIMERS.lock().unwrap().iter_mut() {
        if timer.next > now {
            continue;
        }
        timer.next = now + timer.interval;
        post_queued(window, 0x0113, id, timer.callback as isize);
    }
}

pub(super) fn next_delay_ms() -> Option<u64> {
    let now = Instant::now();
    TIMERS.lock().unwrap().values().map(|timer| {
        // Round up to avoid spinning just before a timer becomes due.
        u64::try_from(timer.next.saturating_duration_since(now).as_nanos().div_ceil(1_000_000))
            .unwrap_or(u64::MAX)
    }).min()
}
