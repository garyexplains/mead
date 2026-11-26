//! DXGI video-memory notifications over the Vulkan adapter budget.
use super::{E_INVALIDARG, Object, State, host};
use crate::sync;
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::Duration,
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

fn poll() {
    loop {
        {
            let mut state = NOTIFICATIONS.lock().unwrap();
            if state.entries.is_empty() {
                state.running = false;
                return;
            }
            let mut budgets = HashMap::new();
            for entry in state.entries.values_mut() {
                let current = budgets.entry(entry.adapter).or_insert_with(|| {
                    let adapter = &host::adapters()[entry.adapter];
                    [adapter.memory_budget(0), adapter.memory_budget(1)]
                });
                entry.update(*current);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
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
    let mut state = NOTIFICATIONS.lock().unwrap();
    let cookie = loop {
        state.next = state.next.wrapping_add(1).max(1);
        if !state.entries.contains_key(&state.next) {
            break state.next;
        }
    };
    state.entries.insert(cookie, Notification { adapter: *adapter, event, previous: None });
    if !state.running {
        if std::thread::Builder::new().name("mead-dxgi-budget".into()).spawn(poll).is_err() {
            state.entries.remove(&cookie);
            return 0x8007_000e_u32 as i32;
        }
        state.running = true;
    }
    unsafe { out.write_unaligned(cookie) };
    0
}

pub(super) unsafe extern "win64" fn unregister(this: *const Object, cookie: u32) {
    let State::Adapter(adapter, ..) = (unsafe { &(*this).state }) else {
        return;
    };
    let mut state = NOTIFICATIONS.lock().unwrap();
    if state.entries.get(&cookie).is_some_and(|entry| entry.adapter == *adapter) {
        state.entries.remove(&cookie);
    }
}
