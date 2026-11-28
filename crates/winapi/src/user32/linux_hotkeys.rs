use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use super::{MESSAGE_QUEUE, QueuedMessage, WINDOWS, message_ticks, pointer_position};

const NO_REPEAT: u32 = 0x4000;
const WM_HOTKEY: u32 = 0x0312;

#[derive(Clone, Copy)]
struct Registration {
    window: usize,
    thread: u32,
    desktop: usize,
    id: i32,
    modifiers: u32,
    key: u32,
}

#[derive(Default)]
struct State {
    entries: Vec<Registration>,
    pressed: HashSet<u32>,
}

static HOTKEYS: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

struct Owner(u32);

impl Drop for Owner {
    fn drop(&mut self) {
        HOTKEYS
            .lock()
            .unwrap()
            .entries
            .retain(|entry| entry.thread != self.0);
    }
}

thread_local! {
    static OWNER: Owner = Owner(crate::kernel32::GetCurrentThreadId());
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

pub extern "win64" fn RegisterHotKey(window: usize, id: i32, modifiers: u32, key: u32) -> i32 {
    if modifiers & !(0xf | NO_REPEAT) != 0 || !(1..=254).contains(&key) {
        return fail(87);
    }
    if key == 0x7b {
        return fail(1409); // F12 is reserved for the debugger on Windows.
    }
    let thread = OWNER.with(|owner| owner.0);
    let windows = WINDOWS.lock().unwrap();
    if window != 0 {
        let Some(entry) = windows
            .iter()
            .find(|entry| entry.hwnd == window && !entry.destroying)
        else {
            return fail(1400);
        };
        if entry.owner_thread != thread {
            return fail(5);
        }
    }
    let mut state = HOTKEYS.lock().unwrap();
    let desktop = super::linux_desktop::current();
    if state.entries.iter().any(|entry| {
        entry.desktop == desktop && entry.key == key && entry.modifiers & 0xf == modifiers & 0xf
    }) {
        return fail(1409);
    }
    state.entries.push(Registration {
        window,
        thread,
        desktop,
        id,
        modifiers,
        key,
    });
    1
}

pub extern "win64" fn UnregisterHotKey(window: usize, id: i32) -> i32 {
    let thread = OWNER.with(|owner| owner.0);
    let mut state = HOTKEYS.lock().unwrap();
    let before = state.entries.len();
    state
        .entries
        .retain(|entry| !(entry.thread == thread && entry.window == window && entry.id == id));
    if before == state.entries.len() {
        fail(1419)
    } else {
        1
    }
}

pub(super) fn forget(window: usize) {
    HOTKEYS
        .lock()
        .unwrap()
        .entries
        .retain(|entry| entry.window != window);
}

pub(super) fn reset_keys() {
    HOTKEYS.lock().unwrap().pressed.clear();
}

pub(super) fn release(key: u32) {
    HOTKEYS.lock().unwrap().pressed.remove(&key);
}

pub(super) fn press(key: u32, x_modifiers: u32) -> bool {
    let modifiers = u32::from(x_modifiers & 8 != 0)
        | (u32::from(x_modifiers & 4 != 0) << 1)
        | (u32::from(x_modifiers & 1 != 0) << 2)
        | (u32::from(x_modifiers & 64 != 0) << 3);
    let desktop = super::linux_desktop::current();
    let mut state = HOTKEYS.lock().unwrap();
    let first_press = state.pressed.insert(key);
    let entry = state
        .entries
        .iter()
        .find(|entry| {
            entry.desktop == desktop && entry.key == key && entry.modifiers & 0xf == modifiers
        })
        .copied();
    drop(state);
    let Some(entry) = entry else { return false };
    if first_press || entry.modifiers & NO_REPEAT == 0 {
        MESSAGE_QUEUE.lock().unwrap().push_front(QueuedMessage {
            seen: 0,
            thread: entry.thread,
            hwnd: entry.window,
            message: WM_HOTKEY,
            wp: entry.id as isize as usize,
            lp: ((key << 16) | modifiers) as isize,
            time: message_ticks(),
            extra: 0,
            point: pointer_position(),
            pointer: None,
        });
    }
    true
}

#[test]
fn registered_hotkey_posts_one_message_until_release() {
    let key = u32::from(b'Q');
    assert_eq!(RegisterHotKey(0, 42, 2 | NO_REPEAT, key), 1);
    assert_eq!(RegisterHotKey(0, 43, 2, key), 0);
    assert!(press(key, 4));
    assert!(press(key, 4));
    release(key);
    assert!(press(key, 4));
    let thread = crate::kernel32::GetCurrentThreadId();
    let mut queue = MESSAGE_QUEUE.lock().unwrap();
    let matching: Vec<_> = queue
        .iter()
        .filter(|message| message.thread == thread && message.message == WM_HOTKEY)
        .collect();
    assert_eq!(matching.len(), 2);
    assert_eq!(
        (matching[0].hwnd, matching[0].wp, matching[0].lp),
        (0, 42, ((key << 16) | 2) as isize)
    );
    queue.retain(|message| !(message.thread == thread && message.message == WM_HOTKEY));
    drop(queue);
    release(key);
    assert_eq!(UnregisterHotKey(0, 42), 1);
    assert!(!press(key, 4));
    release(key);
}
