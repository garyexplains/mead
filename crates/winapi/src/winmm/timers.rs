//! Multimedia timers dispatched on guest worker threads.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::{kernel32, storage, sync};

const PERIODIC: u32 = 1;
const EVENT_SET: u32 = 0x10;
const EVENT_PULSE: u32 = 0x20;
const KILL_SYNCHRONOUS: u32 = 0x100;
const TIMERR_NOCANDO: u32 = 97;

static TIMERS: LazyLock<Mutex<Timers>> = LazyLock::new(|| Mutex::new(Timers::default()));

#[derive(Default)]
struct Timers {
    next_id: u32,
    active: HashMap<u32, Arc<Timer>>,
}

struct Timer {
    duration: Duration,
    target: usize,
    user: usize,
    flags: u32,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    canceled: bool,
    worker: usize,
    worker_id: u32,
}

impl Drop for Timer {
    fn drop(&mut self) {
        let worker = self.state.get_mut().unwrap().worker;
        if worker != 0 {
            storage::CloseHandle(worker);
        }
    }
}

pub extern "win64" fn timeSetEvent(
    delay: u32,
    _resolution: u32,
    target: usize,
    user: usize,
    flags: u32,
) -> u32 {
    if !(1..=65535).contains(&delay)
        || target == 0
        || flags & EVENT_PULSE != 0
        || flags & !(PERIODIC | EVENT_SET | KILL_SYNCHRONOUS) != 0
    {
        return 0;
    }
    let timer = Arc::new(Timer {
        duration: Duration::from_millis(u64::from(delay)),
        target,
        user,
        flags,
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    });
    let id = {
        let mut timers = TIMERS.lock().unwrap();
        loop {
            timers.next_id = timers.next_id.wrapping_add(1).max(1);
            if !timers.active.contains_key(&timers.next_id) {
                break;
            }
        }
        let id = timers.next_id;
        timers.active.insert(id, timer.clone());
        id
    };
    let mut state = timer.state.lock().unwrap();
    let mut worker_id = 0;
    let worker = unsafe {
        kernel32::CreateThread(
            std::ptr::null(),
            0,
            timer_worker as *const () as usize,
            id as usize,
            0,
            &mut worker_id,
        )
    };
    state.worker = worker;
    state.worker_id = worker_id;
    drop(state);
    if worker == 0 {
        TIMERS.lock().unwrap().active.remove(&id);
        return 0;
    }
    id
}

pub extern "win64" fn timeKillEvent(id: u32) -> u32 {
    // Hold an owning reference until the synchronous wait finishes.
    let Some(timer) = TIMERS.lock().unwrap().active.remove(&id) else {
        return TIMERR_NOCANDO;
    };
    let mut state = timer.state.lock().unwrap();
    state.canceled = true;
    timer.changed.notify_one();
    let worker = state.worker;
    let worker_id = state.worker_id;
    drop(state);
    if timer.flags & KILL_SYNCHRONOUS != 0 && worker_id != kernel32::GetCurrentThreadId() {
        sync::WaitForSingleObject(worker, u32::MAX);
    }
    0
}

extern "win64" fn timer_worker(parameter: usize) -> u32 {
    let id = parameter as u32;
    let Some(timer) = TIMERS.lock().unwrap().active.get(&id).cloned() else {
        return 0;
    };
    let mut deadline = Instant::now() + timer.duration;
    let mut state = timer.state.lock().unwrap();
    while !state.canceled {
        let now = Instant::now();
        if now < deadline {
            state = timer.changed.wait_timeout(state, deadline - now).unwrap().0;
            continue;
        }
        drop(state);
        if timer.flags & EVENT_SET != 0 {
            sync::SetEvent(timer.target);
        } else {
            let callback: unsafe extern "win64" fn(u32, u32, usize, usize, usize) =
                unsafe { std::mem::transmute(timer.target) };
            unsafe { callback(id, 0, timer.user, 0, 0) };
        }
        if timer.flags & PERIODIC == 0 {
            break;
        }
        state = timer.state.lock().unwrap();
        deadline = (deadline + timer.duration).max(Instant::now());
    }
    TIMERS.lock().unwrap().active.remove(&id);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periodic_timer_signals_an_event_and_cancels() {
        let event = unsafe { sync::CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        let id = timeSetEvent(10, 1, event, 0, EVENT_SET | PERIODIC | KILL_SYNCHRONOUS);
        assert_ne!(id, 0);
        for _ in 0..2 {
            assert_eq!(sync::WaitForSingleObject(event, 2000), 0);
        }
        assert_eq!(timeKillEvent(id), 0);
        sync::ResetEvent(event);
        assert_eq!(sync::WaitForSingleObject(event, 30), 258);
        assert_eq!(timeKillEvent(id), TIMERR_NOCANDO);
        storage::CloseHandle(event);
    }
}
