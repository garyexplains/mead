//! Guest threadpool work objects and callback lifetime tracking.

use std::collections::{BTreeMap, HashMap};
use std::sync::{
    Arc, Condvar, LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use super::{CreateThread, rt, threadpool_timer::validate_environment};

type Callback = unsafe extern "win64" fn(usize, usize, usize);

struct Work {
    callback: Callback,
    context: usize,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    sequence: u64,
    pending: BTreeMap<u64, bool>,
}

struct Invocation {
    work: Arc<Work>,
    handle: usize,
    sequence: u64,
}

static WORK: LazyLock<Mutex<HashMap<usize, Arc<Work>>>> = LazyLock::new(Default::default);
static NEXT: AtomicUsize = AtomicUsize::new(0x1460_0000);

fn work(handle: usize) -> Option<Arc<Work>> {
    WORK.lock().unwrap().get(&handle).cloned()
}

pub unsafe extern "win64" fn CreateThreadpoolWork(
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
    WORK.lock().unwrap().insert(
        handle,
        Arc::new(Work {
            callback: unsafe { std::mem::transmute::<usize, Callback>(callback) },
            context,
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        }),
    );
    handle
}

pub extern "win64" fn SubmitThreadpoolWork(handle: usize) {
    let Some(work) = work(handle) else { return };
    let sequence = {
        let mut state = work.state.lock().unwrap();
        state.sequence += 1;
        let sequence = state.sequence;
        state.pending.insert(sequence, false);
        sequence
    };
    let argument = Box::into_raw(Box::new(Invocation {
        work: work.clone(),
        handle,
        sequence,
    }));
    let thread = unsafe {
        CreateThread(
            std::ptr::null(),
            0,
            invoke as *const () as usize,
            argument as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread != 0 {
        crate::storage::CloseHandle(thread);
    } else {
        drop(unsafe { Box::from_raw(argument) });
        finish(&work, sequence);
    }
}

unsafe extern "win64" fn invoke(argument: usize) -> u32 {
    let invocation = unsafe { Box::from_raw(argument as *mut Invocation) };
    let work = &invocation.work;
    {
        let mut state = work.state.lock().unwrap();
        let Some(started) = state.pending.get_mut(&invocation.sequence) else {
            return 0;
        };
        *started = true;
    }
    super::threadpool_callback::invoke(argument, || unsafe {
        (work.callback)(argument, work.context, invocation.handle)
    });
    finish(work, invocation.sequence);
    0
}

fn finish(work: &Work, sequence: u64) {
    work.state.lock().unwrap().pending.remove(&sequence);
    work.changed.notify_all();
}

pub extern "win64" fn WaitForThreadpoolWorkCallbacks(handle: usize, cancel_pending: i32) {
    let Some(work) = work(handle) else { return };
    let mut state = work.state.lock().unwrap();
    let sequence = state.sequence;
    if cancel_pending != 0 {
        state.pending.retain(|_, started| *started);
        work.changed.notify_all();
    }
    drop(
        work.changed
            .wait_while(state, |state| {
                state
                    .pending
                    .first_key_value()
                    .is_some_and(|(&ticket, _)| ticket <= sequence)
            })
            .unwrap(),
    );
}

pub extern "win64" fn CloseThreadpoolWork(handle: usize) {
    // Already submitted callbacks own the object until their work is complete.
    WORK.lock().unwrap().remove(&handle);
}

#[test]
fn work_delivers_context_and_waits_for_two_submissions() {
    use std::sync::atomic::{AtomicU32, Ordering};
    unsafe extern "win64" fn callback(_: usize, context: usize, work: usize) {
        assert_ne!(work, 0);
        unsafe { &*(context as *const AtomicU32) }.fetch_add(1, Ordering::Relaxed);
    }
    let calls = AtomicU32::new(0);
    let handle = unsafe {
        CreateThreadpoolWork(
            callback as *const () as usize,
            &calls as *const _ as usize,
            std::ptr::null(),
        )
    };
    assert_ne!(handle, 0);
    SubmitThreadpoolWork(handle);
    SubmitThreadpoolWork(handle);
    WaitForThreadpoolWorkCallbacks(handle, 0);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    CloseThreadpoolWork(handle);
}
