//! One-shot threadpool waits on guest synchronization handles.
use super::{
    CreateThread, rt,
    threadpool_timer::{delay, validate_environment},
};
use crate::{storage::CloseHandle, sync};
use std::collections::{BTreeMap, HashMap};
use std::sync::{
    Arc, Condvar, LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Instant;

type Callback = unsafe extern "win64" fn(usize, usize, usize, u32);

struct Wait {
    handle: usize,
    callback: Callback,
    context: usize,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    closed: bool,
    registration: Option<Arc<Registration>>,
    sequence: u64,
    callbacks: BTreeMap<u64, bool>,
}

struct Registration {
    target: usize,
    cancel: usize,
    deadline: Option<Instant>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        CloseHandle(self.target);
        CloseHandle(self.cancel);
    }
}

struct Invocation {
    wait: Arc<Wait>,
    ticket: u64,
    result: u32,
}

static WAITS: LazyLock<Mutex<HashMap<usize, Arc<Wait>>>> = LazyLock::new(Default::default);
static NEXT: AtomicUsize = AtomicUsize::new(0x1461_0000);

fn lookup(handle: usize) -> Option<Arc<Wait>> {
    WAITS.lock().unwrap().get(&handle).cloned()
}

pub unsafe extern "win64" fn CreateThreadpoolWait(
    callback: usize,
    context: usize,
    environment: *const u8,
) -> usize {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if let Err(error) = unsafe { validate_environment(environment, false) } {
        rt::set_guest_last_error(error);
        return 0;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    WAITS.lock().unwrap().insert(
        handle,
        Arc::new(Wait {
            handle,
            callback: unsafe { std::mem::transmute::<usize, Callback>(callback) },
            context,
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        }),
    );
    handle
}

fn cancel(state: &mut State) {
    if let Some(previous) = state.registration.take() {
        sync::SetEvent(previous.cancel);
    }
}

pub unsafe extern "win64" fn SetThreadpoolWait(handle: usize, object: usize, due: *const i64) {
    let Some(wait) = lookup(handle) else { return };
    let mut state = wait.state.lock().unwrap();
    if state.closed {
        return;
    }
    cancel(&mut state);
    if object == 0 {
        return;
    }
    let Some(target) = sync::duplicate_sync_handle(object) else {
        rt::set_guest_last_error(6);
        return;
    };
    let cancel_handle = unsafe { sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if cancel_handle == 0 {
        CloseHandle(target);
        return;
    }
    let deadline = if due.is_null() {
        None
    } else {
        Instant::now().checked_add(delay(unsafe { due.read_unaligned() }))
    };
    let registration = Arc::new(Registration {
        target,
        cancel: cancel_handle,
        deadline,
    });
    state.registration = Some(registration.clone());
    let worker = wait.clone();
    if std::thread::Builder::new()
        .name("mead-threadpool-wait".into())
        .spawn(move || wait_for_trigger(worker, registration))
        .is_err()
    {
        cancel(&mut state);
        rt::set_guest_last_error(8);
    }
}

fn wait_for_trigger(wait: Arc<Wait>, registration: Arc<Registration>) {
    let handles = [registration.cancel, registration.target];
    let raw = loop {
        let timeout = registration.deadline.map_or(u32::MAX, |deadline| {
            let remaining = deadline.saturating_duration_since(Instant::now());
            remaining
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(u32::MAX - 1)) as u32
        });
        let raw = unsafe { sync::WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) };
        if raw != 258
            || registration
                .deadline
                .is_none_or(|deadline| Instant::now() >= deadline)
        {
            break raw;
        }
    };
    let ticket = {
        let mut state = wait.state.lock().unwrap();
        if !state
            .registration
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &registration))
        {
            return;
        }
        state.registration = None;
        if !matches!(raw, 1 | 0x81 | 258) {
            return;
        }
        state.sequence += 1;
        let ticket = state.sequence;
        state.callbacks.insert(ticket, false);
        ticket
    };
    let result = if raw == 258 { raw } else { raw - 1 };
    let invocation = Box::into_raw(Box::new(Invocation {
        wait: wait.clone(),
        ticket,
        result,
    }));
    let thread = unsafe {
        CreateThread(
            std::ptr::null(),
            0,
            invoke as *const () as usize,
            invocation as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread == 0 {
        drop(unsafe { Box::from_raw(invocation) });
        completed(&wait, ticket);
    } else {
        CloseHandle(thread);
    }
}

unsafe extern "win64" fn invoke(parameter: usize) -> u32 {
    let invocation = unsafe { Box::from_raw(parameter as *mut Invocation) };
    let wait = &invocation.wait;
    {
        let mut state = wait.state.lock().unwrap();
        let Some(started) = state.callbacks.get_mut(&invocation.ticket) else {
            return 0;
        };
        *started = true;
    }
    super::threadpool_callback::invoke(parameter, || unsafe {
        (wait.callback)(parameter, wait.context, wait.handle, invocation.result)
    });
    completed(wait, invocation.ticket);
    0
}

fn completed(wait: &Wait, ticket: u64) {
    wait.state.lock().unwrap().callbacks.remove(&ticket);
    wait.changed.notify_all();
}

pub extern "win64" fn WaitForThreadpoolWaitCallbacks(handle: usize, cancel_pending: i32) {
    let Some(wait) = lookup(handle) else { return };
    let mut state = wait.state.lock().unwrap();
    let ticket = state.sequence;
    if cancel_pending != 0 {
        state.callbacks.retain(|_, started| *started);
        wait.changed.notify_all();
    }
    drop(
        wait.changed
            .wait_while(state, |state| {
                state
                    .callbacks
                    .first_key_value()
                    .is_some_and(|(&first, _)| first <= ticket)
            })
            .unwrap(),
    );
}

pub extern "win64" fn CloseThreadpoolWait(handle: usize) {
    let Some(wait) = WAITS.lock().unwrap().remove(&handle) else {
        return;
    };
    let mut state = wait.state.lock().unwrap();
    state.closed = true;
    cancel(&mut state);
}

#[test]
fn threadpool_wait_delivers_signal_and_timeout() {
    use std::{sync::mpsc, time::Duration};

    unsafe extern "win64" fn callback(_: usize, context: usize, _: usize, result: u32) {
        let sender = unsafe { &*(context as *const mpsc::Sender<u32>) };
        sender.send(result).unwrap();
    }

    let (sender, receiver) = mpsc::channel::<u32>();
    let wait = unsafe {
        CreateThreadpoolWait(
            callback as *const () as usize,
            &sender as *const _ as usize,
            std::ptr::null(),
        )
    };
    assert_ne!(wait, 0);
    let event = unsafe { sync::CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    assert_ne!(event, 0);
    unsafe { SetThreadpoolWait(wait, event, std::ptr::null()) };
    assert_eq!(sync::SetEvent(event), 1);
    assert_eq!(receiver.recv_timeout(Duration::from_secs(2)), Ok(0));
    unsafe { SetThreadpoolWait(wait, event, &-100_000) };
    assert_eq!(receiver.recv_timeout(Duration::from_secs(2)), Ok(258));
    unsafe { SetThreadpoolWait(wait, 0, std::ptr::null()) };
    WaitForThreadpoolWaitCallbacks(wait, 1);
    CloseThreadpoolWait(wait);
    CloseHandle(event);
}
