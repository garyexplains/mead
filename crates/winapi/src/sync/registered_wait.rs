use super::{KernelObject, OBJECTS, SetEvent, duplicate_sync_handle, wait_objects};
use crate::{kernel32, storage::CloseHandle};
use std::collections::HashMap;
use std::ptr::{null, null_mut};
use std::sync::{
    Arc, Condvar, LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};

type Callback = unsafe extern "win64" fn(usize, u8);

#[derive(Default)]
struct State {
    cancelled: bool,
    callback_thread: Option<u32>,
    finished: bool,
    completion_event: Option<usize>,
}

struct Registration {
    object: usize,
    stop: usize,
    callback: Callback,
    context: usize,
    timeout: u32,
    once: bool,
    state: Mutex<State>,
    changed: Condvar,
}

impl Drop for Registration {
    fn drop(&mut self) {
        CloseHandle(self.object);
        CloseHandle(self.stop);
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0x6b00_0000);
static WAITS: LazyLock<Mutex<HashMap<usize, Arc<Registration>>>> = LazyLock::new(Default::default);

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

unsafe extern "win64" fn worker(parameter: usize) -> u32 {
    let registration = unsafe { Arc::from_raw(parameter as *const Registration) };
    let handles = [registration.stop, registration.object];
    loop {
        let timed_out = match wait_objects(&handles, false, registration.timeout) {
            1 => 0,
            super::WAIT_TIMEOUT => 1,
            _ => break,
        };
        {
            let mut state = registration.state.lock().unwrap();
            if state.cancelled {
                break;
            }
            state.callback_thread = Some(kernel32::GetCurrentThreadId());
        }
        unsafe { (registration.callback)(registration.context, timed_out) };
        registration.state.lock().unwrap().callback_thread = None;
        if registration.once {
            break;
        }
    }
    let mut state = registration.state.lock().unwrap();
    if let Some(event) = state.completion_event.take() {
        SetEvent(event);
        CloseHandle(event);
    }
    state.finished = true;
    registration.changed.notify_all();
    0
}

pub unsafe extern "win64" fn RegisterWaitForSingleObject(
    output: *mut usize,
    object: usize,
    callback: Option<Callback>,
    context: usize,
    timeout: u32,
    flags: u32,
) -> i32 {
    let Some(callback) = callback.filter(|_| !output.is_null()) else {
        return fail(87);
    };
    if !kernel32::child_thread_can_wait(object) {
        return fail(5);
    }
    {
        let objects = OBJECTS.lock().unwrap();
        match objects.get(&object) {
            None => return fail(6),
            Some(KernelObject::Mutex { .. } | KernelObject::SharedMutex(_)) => return fail(87),
            Some(KernelObject::SharedEvent(event))
                if event.access & super::shared_event::WAIT == 0 =>
            {
                return fail(5);
            }
            _ => {}
        }
    }
    let Some(object) = duplicate_sync_handle(object) else {
        return fail(6);
    };
    let stop = unsafe { super::CreateEventW(null(), 1, 0, null()) };
    let registration = Arc::new(Registration {
        object,
        stop,
        callback,
        context,
        timeout,
        once: flags & 8 != 0,
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    });
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    WAITS.lock().unwrap().insert(handle, registration.clone());
    unsafe { output.write_unaligned(handle) };
    let parameter = Arc::into_raw(registration);
    let thread = unsafe {
        kernel32::CreateThread(
            null(),
            0,
            worker as *const () as usize,
            parameter as usize,
            0,
            null_mut(),
        )
    };
    if thread == 0 {
        WAITS.lock().unwrap().remove(&handle);
        unsafe { drop(Arc::from_raw(parameter)) };
        unsafe { output.write_unaligned(0) };
        return fail(8);
    }
    CloseHandle(thread);
    1
}

pub extern "win64" fn UnregisterWait(handle: usize) -> i32 {
    UnregisterWaitEx(handle, 0)
}

pub extern "win64" fn UnregisterWaitEx(handle: usize, completion: usize) -> i32 {
    let mut waits = WAITS.lock().unwrap();
    let Some(registration) = waits.get(&handle).cloned() else {
        return fail(6);
    };
    let mut state = registration.state.lock().unwrap();
    if completion == usize::MAX && state.callback_thread == Some(kernel32::GetCurrentThreadId()) {
        return fail(87);
    }
    if completion != 0 && completion != usize::MAX {
        {
            let objects = OBJECTS.lock().unwrap();
            match objects.get(&completion) {
                Some(KernelObject::Event { .. } | KernelObject::NamedEvent(_)) => {}
                Some(KernelObject::SharedEvent(event)) => {
                    if event.access & super::shared_event::MODIFY == 0 {
                        return fail(5);
                    }
                }
                _ => return fail(6),
            }
        }
        let Some(event) = duplicate_sync_handle(completion) else {
            return fail(6);
        };
        if state.finished {
            let result = SetEvent(event);
            CloseHandle(event);
            if result == 0 {
                return 0;
            }
        } else {
            state.completion_event = Some(event);
        }
    }
    waits.remove(&handle);
    drop(waits);
    state.cancelled = true;
    SetEvent(registration.stop);
    if completion == usize::MAX {
        drop(
            registration
                .changed
                .wait_while(state, |state| !state.finished)
                .unwrap(),
        );
    } else if (completion != 0 && !state.finished) || state.callback_thread.is_some() {
        return fail(997); // ERROR_IO_PENDING
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};

    unsafe extern "win64" fn record(context: usize, timed_out: u8) {
        let result = unsafe { &*(context as *const AtomicU8) };
        result.store(1 + timed_out, Ordering::Release);
    }

    #[test]
    fn wait_callback_runs_once_with_timeout_status() {
        for (signaled, timeout, expected) in [(1, u32::MAX, 1), (0, 0, 2)] {
            let event = unsafe { super::super::CreateEventW(null(), 1, signaled, null()) };
            let result = AtomicU8::new(0);
            let mut wait = 0;
            let context = &result as *const AtomicU8 as usize;
            assert_eq!(
                unsafe {
                    RegisterWaitForSingleObject(&mut wait, event, Some(record), context, timeout, 8)
                },
                1
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while result.load(Ordering::Acquire) == 0 && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
            assert_eq!(UnregisterWaitEx(wait, usize::MAX), 1);
            assert_eq!(result.load(Ordering::Acquire), expected);
            assert_eq!(CloseHandle(event), 1);
        }
    }
}
