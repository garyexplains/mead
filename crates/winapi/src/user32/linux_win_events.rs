//! In-process accessibility event hooks.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use super::{IsWindow, message_ticks, rt};
use crate::kernel32::{GetCurrentProcessId, GetCurrentThreadId};

const SKIP_OWN_THREAD: u32 = 1;
const SKIP_OWN_PROCESS: u32 = 2;
const IN_CONTEXT: u32 = 4;
const QUEUE_BITS: u32 = 0x0108; // QS_POSTMESSAGE | QS_ALLPOSTMESSAGE

#[derive(Clone, Copy)]
struct Hook {
    handle: usize,
    callback: usize,
    owner: u32,
    desktop: usize,
    first: u32,
    last: u32,
    process: u32,
    thread: u32,
    flags: u32,
}

#[derive(Clone, Copy)]
struct Event {
    code: u32,
    hwnd: usize,
    object: i32,
    child: i32,
    thread: u32,
    time: u32,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<(Hook, Event)>,
    changed: u32,
}

#[derive(Default)]
struct Registry {
    hooks: Vec<Hook>,
    queues: HashMap<u32, Queue>,
}

static NEXT: AtomicUsize = AtomicUsize::new(0x1009_0001);
static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

struct ThreadHooks(u32);
impl Drop for ThreadHooks {
    fn drop(&mut self) {
        let mut registry = REGISTRY.lock().unwrap();
        registry.hooks.retain(|hook| hook.owner != self.0);
        registry.queues.remove(&self.0);
    }
}

thread_local! {
    static THREAD_HOOKS: ThreadHooks = ThreadHooks(GetCurrentThreadId());
}

pub(super) fn register(
    first: u32,
    last: u32,
    module: usize,
    callback: usize,
    process: u32,
    thread: u32,
    flags: u32,
) -> usize {
    if first > last {
        rt::set_guest_last_error(1426); // ERROR_INVALID_HOOK_FILTER
        return 0;
    }
    if callback == 0 || flags & !(SKIP_OWN_THREAD | SKIP_OWN_PROCESS | IN_CONTEXT) != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if flags & IN_CONTEXT != 0 && module == 0 {
        rt::set_guest_last_error(1428); // ERROR_HOOK_NEEDS_HMOD
        return 0;
    }
    let owner = THREAD_HOOKS.with(|owner| owner.0);
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    REGISTRY.lock().unwrap().hooks.push(Hook {
        handle,
        callback,
        owner,
        desktop: super::linux_desktop::current(),
        first,
        last,
        process,
        thread,
        flags,
    });
    handle
}

pub(super) fn unregister(handle: usize) -> i32 {
    let owner = GetCurrentThreadId();
    let mut registry = REGISTRY.lock().unwrap();
    let Some(index) = registry
        .hooks
        .iter()
        .position(|hook| hook.handle == handle && hook.owner == owner)
    else {
        rt::set_guest_last_error(1404); // ERROR_INVALID_HOOK_HANDLE
        return 0;
    };
    registry.hooks.remove(index);
    if let Some(queue) = registry.queues.get_mut(&owner) {
        queue.pending.retain(|(hook, _)| hook.handle != handle);
        if queue.pending.is_empty() {
            registry.queues.remove(&owner);
        }
    }
    1
}

pub(super) fn thread_has_hooks(thread: u32) -> bool {
    REGISTRY
        .lock()
        .unwrap()
        .hooks
        .iter()
        .any(|hook| hook.owner == thread)
}

pub(super) fn notify(code: u32, hwnd: usize, object: i32, child: i32) {
    let mut registry = REGISTRY.lock().unwrap();
    if registry.hooks.is_empty() {
        return;
    }
    let thread = GetCurrentThreadId();
    let process = GetCurrentProcessId();
    let desktop = super::linux_desktop::current();
    let targets: Vec<_> = registry
        .hooks
        .iter()
        .copied()
        .filter(|hook| {
            (hook.first..=hook.last).contains(&code)
                && hook.desktop == desktop
                && (hook.process == 0 || hook.process == process)
                && (hook.thread == 0 || hook.thread == thread)
                && hook.flags & SKIP_OWN_PROCESS == 0
                && (hook.flags & SKIP_OWN_THREAD == 0 || hook.owner != thread)
        })
        .collect();
    let event = Event {
        code,
        hwnd,
        object,
        child,
        thread,
        time: message_ticks(),
    };
    let mut synchronous = Vec::new();
    let mut recipients = Vec::new();
    for hook in targets {
        if hook.flags & IN_CONTEXT != 0 {
            synchronous.push(hook);
        } else {
            let queue = registry.queues.entry(hook.owner).or_default();
            queue.pending.push_back((hook, event));
            queue.changed = QUEUE_BITS;
            recipients.push(hook.owner);
        }
    }
    drop(registry);
    recipients.sort_unstable();
    recipients.dedup();
    for owner in recipients {
        super::linux_message_wait::notify_thread(owner);
    }
    for hook in synchronous {
        if REGISTRY
            .lock()
            .unwrap()
            .hooks
            .iter()
            .any(|entry| entry.handle == hook.handle)
        {
            invoke(hook, event);
        }
    }
}

pub(super) fn notify_explicit(code: u32, hwnd: usize, object: i32, child: i32) {
    if IsWindow(hwnd) == 0 {
        rt::set_guest_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
        return;
    }
    notify(code, hwnd, object, child);
}

pub(super) fn queue_status(thread: u32, mask: u32, observe: bool) -> (u32, u32) {
    if mask & QUEUE_BITS == 0 {
        return (0, 0);
    }
    let mut registry = REGISTRY.lock().unwrap();
    let Some(queue) = registry.queues.get_mut(&thread) else {
        return (0, 0);
    };
    let changed = queue.changed & mask;
    if observe {
        queue.changed &= !mask;
    }
    (QUEUE_BITS & mask, changed)
}

pub(super) fn pump() {
    let owner = GetCurrentThreadId();
    let count = REGISTRY
        .lock()
        .unwrap()
        .queues
        .get(&owner)
        .map_or(0, |queue| queue.pending.len());
    for _ in 0..count {
        let item = {
            let mut registry = REGISTRY.lock().unwrap();
            let Some(queue) = registry.queues.get_mut(&owner) else {
                break;
            };
            let item = queue.pending.pop_front();
            if queue.pending.is_empty() {
                registry.queues.remove(&owner);
            }
            item
        };
        if let Some((hook, event)) = item {
            invoke(hook, event);
        }
    }
}

fn invoke(hook: Hook, event: Event) {
    if let Some((context, _, dispatch)) = super::X86_WINDOW_CALLBACK.get() {
        let args = [
            hook.handle as u32,
            event.code,
            event.hwnd as u32,
            event.object as u32,
            event.child as u32,
            event.thread,
            event.time,
        ];
        unsafe { dispatch(context, hook.callback as u32, &args) };
        return;
    }
    let callback: unsafe extern "win64" fn(usize, u32, usize, i32, i32, u32, u32) =
        unsafe { std::mem::transmute(hook.callback) };
    unsafe {
        callback(
            hook.handle,
            event.code,
            event.hwnd,
            event.object,
            event.child,
            event.thread,
            event.time,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    type Delivery = (usize, u32, usize, i32, i32, u32, u32);
    thread_local! {
        static DELIVERIES: std::cell::RefCell<Vec<Delivery>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    unsafe extern "win64" fn receive(
        hook: usize,
        code: u32,
        hwnd: usize,
        object: i32,
        child: i32,
        source: u32,
        _time: u32,
    ) {
        DELIVERIES.with_borrow_mut(|events| {
            events.push((
                hook,
                code,
                hwnd,
                object,
                child,
                source,
                GetCurrentThreadId(),
            ));
        });
    }

    #[test]
    fn win_event_hook_dispatches_fifo_on_installing_thread() {
        use crate::user32::{
            GetDesktopWindow, NotifyWinEvent, PeekMessageW, SetWinEventHook, UnhookWinEvent,
        };

        let owner = GetCurrentThreadId();
        let hwnd = GetDesktopWindow();
        let proc = receive as *const () as usize;
        let first = SetWinEventHook(
            0x800b,
            0x800c,
            0,
            proc,
            GetCurrentProcessId(),
            0,
            SKIP_OWN_THREAD,
        );
        let second = SetWinEventHook(0x800b, 0x800b, 0, proc, 0, 0, SKIP_OWN_PROCESS);
        assert_ne!(first, 0);
        assert_ne!(second, first);
        NotifyWinEvent(0x800b, hwnd, -4, 1); // Excluded by SKIPOWNTHREAD.
        let source = std::thread::spawn(move || {
            assert_eq!(UnhookWinEvent(first), 0);
            NotifyWinEvent(0x800c, hwnd, -4, 2);
            NotifyWinEvent(0x800a, hwnd, -4, 3); // Outside the hook's range.
            NotifyWinEvent(0x800b, hwnd, -4, 4);
            assert!(DELIVERIES.with_borrow(Vec::is_empty));
            GetCurrentThreadId()
        })
        .join()
        .unwrap();
        assert!(DELIVERIES.with_borrow(Vec::is_empty));
        assert_eq!(
            queue_status(owner, QUEUE_BITS, false),
            (QUEUE_BITS, QUEUE_BITS)
        );
        let mut message = [0u8; 48];
        unsafe { PeekMessageW(message.as_mut_ptr(), 0, 0, 0, 1) };
        assert_eq!(
            DELIVERIES.with_borrow_mut(std::mem::take),
            [
                (first, 0x800c, hwnd, -4, 2, source, owner),
                (first, 0x800b, hwnd, -4, 4, source, owner),
            ]
        );
        assert_eq!(UnhookWinEvent(first), 1);
        assert_eq!(UnhookWinEvent(second), 1);
        assert_eq!(UnhookWinEvent(first), 0);
    }

    #[test]
    fn win_event_hook_passes_seven_x86_words_synchronously() {
        use crate::user32::{GetDesktopWindow, NotifyWinEvent, SetWinEventHook, UnhookWinEvent};

        unsafe fn unused(_: usize, _: u32, _: [usize; 4]) -> usize {
            unreachable!()
        }
        unsafe fn copy_args(context: usize, address: u32, args: &[u32]) {
            assert_eq!(address, 0x400000);
            let words = unsafe { &mut *(context as *mut [u32; 7]) };
            words.copy_from_slice(args);
        }

        let source = GetCurrentThreadId();
        let hwnd = GetDesktopWindow();
        let hook = SetWinEventHook(0x8010, 0x8010, 1, 0x400000, 0, source, IN_CONTEXT);
        assert_ne!(hook, 0);
        let mut words = [0u32; 7];
        unsafe {
            crate::user32::with_x86_window_callback(
                words.as_mut_ptr() as usize,
                unused,
                copy_args,
                || NotifyWinEvent(0x8010, hwnd, -4, 7),
            );
        }
        assert_eq!(
            words[..6],
            [hook as u32, 0x8010, hwnd as u32, (-4i32) as u32, 7, source]
        );
        assert_eq!(UnhookWinEvent(hook), 1);
    }
}
