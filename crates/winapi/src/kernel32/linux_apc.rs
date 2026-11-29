//! Process-local APC queues shared by native and PE32 guest threads.

use crate::user32::linux_message_wait::ObjectWake;
use super::{CURRENT_THREAD, GetCurrentProcessId, child_thread_handle};
use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex, Weak},
    time::Duration,
};

#[derive(Clone, Copy)]
pub struct Apc {
    pub callback: usize,
    pub data: usize,
}

#[derive(Default)]
struct QueueState {
    pending: VecDeque<Apc>,
    closed: bool,
    waiters: Vec<Weak<ObjectWake>>,
}

#[derive(Default)]
pub(super) struct Queue {
    state: Mutex<QueueState>,
    changed: Condvar,
}

thread_local! {
    static CURRENT: Arc<Queue> = Arc::default();
}

pub(super) fn current_queue() -> Arc<Queue> {
    CURRENT.with(Arc::clone)
}

impl Queue {
    pub(super) fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.pending.clear();
        self.changed.notify_all();
    }

    fn push(&self, entry: Apc) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return false;
        }
        state.pending.push_back(entry);
        self.changed.notify_one();
        state.waiters.retain(|entry| {
            if let Some(wake) = entry.upgrade() {
                wake.signal();
                true
            } else {
                false
            }
        });
        true
    }

    fn take(&self, timeout: Option<Duration>) -> Option<Apc> {
        let state = self.state.lock().unwrap();
        let pending = |state: &mut QueueState| state.pending.is_empty() && !state.closed;
        let mut state = match timeout {
            Some(Duration::ZERO) => state,
            None => self.changed.wait_while(state, pending).unwrap(),
            Some(timeout) => {
                self.changed
                    .wait_timeout_while(state, timeout, pending)
                    .unwrap()
                    .0
            }
        };
        state.pending.pop_front()
    }
}

pub extern "win64" fn QueueUserAPC(callback: usize, thread: usize, data: usize) -> u32 {
    let result = (|| -> Result<(), u32> {
        if callback == 0 {
            return Err(87);
        }
        let queue = if thread == CURRENT_THREAD {
            current_queue()
        } else {
            let handle = child_thread_handle(thread).ok_or(6u32)?;
            if handle.access & 0x0010 == 0 {
                return Err(5);
            }
            if handle.thread.process_id != GetCurrentProcessId() {
                return Err(50);
            }
            handle.thread.apc.clone().ok_or(6u32)?
        };
        if queue.push(Apc { callback, data }) {
            Ok(())
        } else {
            Err(31)
        }
    })();
    match result {
        Ok(()) => 1,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}

pub(crate) fn subscribe(wake: &Arc<ObjectWake>) {
    CURRENT.with(|queue| {
        let mut state = queue.state.lock().unwrap();
        state.waiters.retain(|entry| entry.strong_count() != 0);
        state.waiters.push(Arc::downgrade(wake));
    });
}

pub(crate) fn has_pending_apc() -> bool {
    CURRENT.with(|queue| !queue.state.lock().unwrap().pending.is_empty())
}

pub fn take_apc(milliseconds: u32) -> Option<Apc> {
    take_apc_for((milliseconds != u32::MAX).then(|| Duration::from_millis(u64::from(milliseconds))))
}

pub fn take_apc_for(timeout: Option<Duration>) -> Option<Apc> {
    CURRENT.with(|queue| queue.take(timeout))
}

pub fn sleep_nonalertable(milliseconds: u32) {
    if milliseconds == u32::MAX {
        loop {
            std::thread::park();
        }
    }
    std::thread::sleep(Duration::from_millis(u64::from(milliseconds)));
}

pub(crate) fn dispatch_apcs(milliseconds: u32) -> bool {
    dispatch_pending_apcs(take_apc(milliseconds))
}

pub(crate) fn dispatch_pending_apcs(first: Option<Apc>) -> bool {
    let Some(mut entry) = first else {
        return false;
    };
    loop {
        let callback: unsafe extern "win64" fn(usize) =
            unsafe { std::mem::transmute(entry.callback) };
        unsafe { callback(entry.data) };
        let Some(next) = take_apc(0) else { return true };
        entry = next;
    }
}

pub extern "win64" fn NtTestAlert() -> i32 {
    dispatch_apcs(0);
    0
}

pub extern "win64" fn SleepEx(milliseconds: u32, alertable: i32) -> u32 {
    if alertable == 0 {
        sleep_nonalertable(milliseconds);
        0
    } else if dispatch_apcs(milliseconds) {
        0xc0 // WAIT_IO_COMPLETION
    } else {
        0
    }
}

#[test]
fn alertable_sleep_wakes_and_delivers_apcs_on_target_thread() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static ORDER: AtomicU32 = AtomicU32::new(0);
    unsafe extern "win64" fn callback(value: usize) {
        let _ = ORDER.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |stored| {
            Some(stored * 10 + value as u32)
        });
    }
    let (ready, thread) = std::sync::mpsc::channel();
    let (proceed, start) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let handle = super::duplicate_current_thread(super::THREAD_ALL_ACCESS).unwrap();
        ready.send(handle).unwrap();
        start.recv().unwrap();
        assert_eq!(SleepEx(0, 0), 0);
        assert_eq!(ORDER.load(Ordering::SeqCst), 0);
        assert_eq!(SleepEx(2000, 1), 0xc0);
    });
    let handle = thread.recv().unwrap();
    for value in [1, 2] {
        assert_eq!(
            QueueUserAPC(callback as *const () as usize, handle, value),
            1
        );
    }
    proceed.send(()).unwrap();
    worker.join().unwrap();
    assert_eq!(ORDER.load(Ordering::SeqCst), 12);
    assert_eq!(QueueUserAPC(callback as *const () as usize, handle, 3), 0);
    crate::storage::CloseHandle(handle);
}

#[test]
fn alertable_object_wait_dispatches_apcs_without_consuming_event() {
    use crate::sync::{CreateEventW, SetEvent, WaitForMultipleObjectsEx, WaitForSingleObjectEx};
    use std::cell::Cell;
    thread_local! {
        static VALUE: Cell<usize> = const { Cell::new(0) };
    }
    unsafe extern "win64" fn callback(value: usize) {
        VALUE.set(value);
    }

    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    assert_ne!(event, 0);
    let handle = super::duplicate_current_thread(super::THREAD_ALL_ACCESS).unwrap();
    let sender = std::thread::spawn(move || {
        assert_eq!(QueueUserAPC(callback as *const () as usize, handle, 42), 1);
    });
    assert_eq!(WaitForSingleObjectEx(event, 2000, 1), 0xc0);
    sender.join().unwrap();
    assert_eq!(VALUE.get(), 42);

    assert_eq!(SetEvent(event), 1);
    assert_eq!(QueueUserAPC(callback as *const () as usize, handle, 43), 1);
    assert_eq!(unsafe { WaitForMultipleObjectsEx(1, &event, 0, 0, 1) }, 0xc0);
    assert_eq!(VALUE.get(), 43);
    assert_eq!(WaitForSingleObjectEx(event, 0, 0), 0);
    assert_eq!(WaitForSingleObjectEx(event, 0, 0), 0x102);
    crate::storage::CloseHandle(event);
    crate::storage::CloseHandle(handle);
}

#[test]
fn nt_delay_execution_dispatches_apcs_only_when_alertable() {
    use crate::ntdll::NtDelayExecution;
    use std::cell::Cell;
    thread_local! {
        static CALLED: Cell<bool> = const { Cell::new(false) };
    }
    unsafe extern "win64" fn callback(_: usize) {
        CALLED.set(true);
    }

    assert_eq!(QueueUserAPC(callback as *const () as usize, CURRENT_THREAD, 0), 1);
    assert!(matches!(unsafe { NtDelayExecution(0, &0) }, 0 | 0x4000_0024));
    assert!(!CALLED.get());
    assert_eq!(unsafe { NtDelayExecution(1, std::ptr::null()) }, 0xc0);
    assert!(CALLED.get());
    assert_eq!(unsafe { NtDelayExecution(1, &-1) }, 0);
}
