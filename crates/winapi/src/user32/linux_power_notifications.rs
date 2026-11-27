//! Window subscriptions to the display's power state.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use super::{WINDOWS, dispatch_window_message};

const MONITOR_POWER: u128 = 0xea1abd7ea1e5e699_4526451002731015;

struct Subscription {
    window: usize,
    thread: u32,
    last_value: Option<u32>,
}

#[derive(Default)]
struct State {
    subscriptions: HashMap<usize, Subscription>,
    next: usize,
    last_poll: Option<Instant>,
    monitor_on: bool,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

pub unsafe extern "win64" fn RegisterPowerSettingNotification(
    window: usize,
    setting: *const u128,
    flags: u32,
) -> usize {
    if setting.is_null() || flags > 1 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    if flags != 0 || unsafe { setting.read_unaligned() } != MONITOR_POWER {
        mead_rt::set_guest_last_error(50);
        return 0;
    }
    let windows = WINDOWS.lock().unwrap();
    let Some(window) = windows
        .iter()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        mead_rt::set_guest_last_error(1400);
        return 0;
    };
    let mut state = STATE.lock().unwrap();
    state.next += 1;
    let handle = 0x1451_0000 + state.next;
    state.subscriptions.insert(
        handle,
        Subscription {
            window: window.hwnd,
            thread: window.owner_thread,
            last_value: None,
        },
    );
    handle
}

pub extern "win64" fn UnregisterPowerSettingNotification(handle: usize) -> i32 {
    if STATE
        .lock()
        .unwrap()
        .subscriptions
        .remove(&handle)
        .is_some()
    {
        1
    } else {
        mead_rt::set_guest_last_error(6);
        0
    }
}

pub(super) fn forget(window: usize) {
    STATE
        .lock()
        .unwrap()
        .subscriptions
        .retain(|_, registration| registration.window != window);
}

pub(super) fn pump() {
    let mut state = STATE.lock().unwrap();
    if state.subscriptions.is_empty() {
        state.last_poll = None;
        return;
    }
    let now = Instant::now();
    if state
        .last_poll
        .is_none_or(|last| now.duration_since(last) >= Duration::from_millis(500))
    {
        state.monitor_on = mead_host::linux_x11::monitor_power_on();
        state.last_poll = Some(now);
    }
    let value = u32::from(state.monitor_on);
    let thread = crate::kernel32::GetCurrentThreadId();
    let changes: Vec<_> = state
        .subscriptions
        .iter_mut()
        .filter_map(|(&handle, registration)| {
            if registration.thread != thread || registration.last_value == Some(value) {
                return None;
            }
            registration.last_value = Some(value);
            Some((handle, registration.window))
        })
        .collect();
    drop(state);

    for (handle, window) in changes {
        if !STATE.lock().unwrap().subscriptions.contains_key(&handle) {
            continue;
        }
        // POWERBROADCAST_SETTING is a GUID, DWORD byte count, then the value.
        let mut payload = [0u32; 6];
        for (word, bytes) in payload
            .iter_mut()
            .zip(MONITOR_POWER.to_le_bytes().chunks_exact(4))
        {
            *word = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        payload[4] = 4;
        payload[5] = value;
        dispatch_window_message(window, 0x0218, 0x8013, payload.as_ptr() as isize);
    }
}
