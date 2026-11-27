use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
struct State {
    queues: BTreeSet<u32>,
    edges: BTreeSet<(u32, u32)>,
    keys: BTreeMap<u32, [u8; 256]>,
}

impl State {
    fn group(&self, thread: u32) -> BTreeSet<u32> {
        let mut visited = BTreeSet::from([thread]);
        let mut pending = vec![thread];
        while let Some(thread) = pending.pop() {
            for &(a, b) in &self.edges {
                let next = if a == thread {
                    b
                } else if b == thread {
                    a
                } else {
                    continue;
                };
                if visited.insert(next) {
                    pending.push(next);
                }
            }
        }
        visited
    }
}

static STATE: Mutex<State> = Mutex::new(State {
    queues: BTreeSet::new(),
    edges: BTreeSet::new(),
    keys: BTreeMap::new(),
});
static USED: AtomicBool = AtomicBool::new(false);

struct Queue(u32);
impl Drop for Queue {
    fn drop(&mut self) {
        let mut state = STATE.lock().unwrap();
        state.queues.remove(&self.0);
        state.keys.remove(&self.0);
        state.edges.retain(|&(a, b)| a != self.0 && b != self.0);
    }
}

thread_local! {
    static QUEUE: Queue = {
        let thread = crate::kernel32::GetCurrentThreadId();
        STATE.lock().unwrap().queues.insert(thread);
        Queue(thread)
    };
}

pub(super) fn register_queue() {
    QUEUE.with(|_| {});
}

pub(super) fn connected(first: u32, second: u32) -> bool {
    first == second
        || (USED.load(Ordering::Acquire) && STATE.lock().unwrap().group(first).contains(&second))
}

pub(super) fn keys(thread: u32) -> Option<[u8; 256]> {
    if !USED.load(Ordering::Acquire) {
        return None;
    }
    STATE.lock().unwrap().keys.get(&thread).copied()
}

pub(super) fn update_keys(thread: u32, update: impl FnOnce(&mut [u8; 256])) -> bool {
    if !USED.load(Ordering::Acquire) {
        return false;
    }
    let mut state = STATE.lock().unwrap();
    let Some(mut keys) = state.keys.get(&thread).copied() else {
        return false;
    };
    update(&mut keys);
    for member in state.group(thread) {
        state.keys.insert(member, keys);
    }
    true
}

pub extern "win64" fn AttachThreadInput(first: u32, second: u32, attach: i32) -> i32 {
    let failure = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if first == 0 || second == 0 || first == second {
        return failure(87);
    }
    if ![first, second]
        .into_iter()
        .all(super::linux_desktop::window_owner_is_on_current_desktop)
    {
        return failure(5);
    }
    let edge = (first.min(second), first.max(second));
    let mut state = STATE.lock().unwrap();
    if !state.queues.contains(&first) || !state.queues.contains(&second) {
        return failure(1444);
    }
    if attach != 0 {
        state.edges.insert(edge);
    } else if !state.edges.remove(&edge) {
        return failure(87);
    }
    // Windows clears the keyboard state when input queues are attached or split.
    let mut members = state.group(first);
    members.extend(state.group(second));
    for member in members {
        state.keys.insert(member, [0; 256]);
    }
    USED.store(true, Ordering::Release);
    1
}

#[test]
fn attaching_input_shares_keyboard_state_and_detaching_resets_it() {
    register_queue();
    let first = crate::kernel32::GetCurrentThreadId();
    let (send, receive) = std::sync::mpsc::channel();
    let (stop, wait) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        register_queue();
        send.send(crate::kernel32::GetCurrentThreadId()).unwrap();
        wait.recv().unwrap();
    });
    let second = receive.recv().unwrap();
    assert_eq!(AttachThreadInput(first, second, 1), 1);
    assert!(connected(first, second));
    assert!(update_keys(first, |keys| keys[65] = 0x80));
    assert_eq!(keys(second).unwrap()[65], 0x80);
    assert_eq!(AttachThreadInput(first, second, 0), 1);
    assert!(!connected(first, second));
    assert_eq!(keys(second).unwrap()[65], 0);
    stop.send(()).unwrap();
    worker.join().unwrap();
}
