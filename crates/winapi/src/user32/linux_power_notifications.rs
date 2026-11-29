//! Window subscriptions to the display's power state.

mod dpms;

use crate::linux_wake::Wake;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use super::{dispatch_window_message, WINDOWS};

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
    source: Source,
    monitor_on: bool,
}

#[derive(Default)]
enum Source {
    #[default]
    Idle,
    Snapshot,
    Events(Arc<Wake>),
}

impl State {
    fn start(&mut self) {
        let monitor = dpms::Monitor::open();
        // Subscribe before sampling the initial value so changes can wake us
        // as soon as the source starts. Older servers provide only a snapshot.
        self.monitor_on = mead_host::linux_x11::monitor_power_on().unwrap_or(true);
        self.source = Source::Snapshot;
        let Some(monitor) = monitor else {
            return;
        };
        let Ok(stop) = Wake::new().map(Arc::new) else {
            return;
        };
        let worker_stop = stop.clone();
        if std::thread::Builder::new()
            .name("mead-display-power".into())
            .spawn(move || watch(monitor, worker_stop))
            .is_ok()
        {
            self.source = Source::Events(stop);
        }
    }

    fn stop_if_empty(&mut self) {
        if self.subscriptions.is_empty() {
            if let Source::Events(stop) = std::mem::take(&mut self.source) {
                stop.signal();
            }
        }
    }
}

fn watch(monitor: dpms::Monitor, stop: Arc<Wake>) {
    let current = |state: &State| matches!(&state.source, Source::Events(active) if Arc::ptr_eq(active, &stop));
    monitor.run(&stop, |on| {
        let mut state = STATE.lock().unwrap();
        if !current(&state) {
            return false;
        }
        let changed = state.monitor_on != on;
        state.monitor_on = on;
        drop(state);
        if changed {
            super::linux_message_wait::notify();
        }
        true
    });
    let mut state = STATE.lock().unwrap();
    if current(&state) {
        state.source = Source::Snapshot;
    }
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
    if state.subscriptions.is_empty() {
        state.start();
    }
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
    drop(state);
    super::linux_message_wait::notify();
    handle
}

pub extern "win64" fn UnregisterPowerSettingNotification(handle: usize) -> i32 {
    let mut state = STATE.lock().unwrap();
    if state.subscriptions.remove(&handle).is_some() {
        state.stop_if_empty();
        1
    } else {
        mead_rt::set_guest_last_error(6);
        0
    }
}

pub(super) fn forget(window: usize) {
    let mut state = STATE.lock().unwrap();
    state
        .subscriptions
        .retain(|_, registration| registration.window != window);
    state.stop_if_empty();
}

pub(super) fn pump() {
    let mut state = STATE.lock().unwrap();
    if state.subscriptions.is_empty() {
        return;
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

#[test]
fn display_without_dpms_uses_an_initial_snapshot() {
    if mead_host::linux_x11::monitor_power_on().is_some() {
        return;
    }
    let mut state = State::default();
    state.start();
    assert!(state.monitor_on);
    assert!(matches!(state.source, Source::Snapshot));
    state.stop_if_empty();
    assert!(matches!(state.source, Source::Idle));
}
