use super::{CreateThread, host, rt};
use std::collections::{BTreeMap, HashMap};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

type Callback = unsafe extern "win64" fn(usize, usize, usize);

struct Timer {
    handle: usize,
    callback: Box<dyn Fn(usize, usize) + Send + Sync>,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    schedule: Option<Schedule>,
    closed: bool,
    armed: bool,
    sequence: u64,
    // False until the guest worker starts running the callback.
    outstanding: BTreeMap<u64, bool>,
}

#[derive(Clone, Copy)]
struct Schedule {
    deadline: Instant,
    period: Duration,
    window: Duration,
}

static COALESCING_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn coalesced_deadline(deadline: Instant, window: Duration, epoch: Instant) -> Instant {
    const QUANTUM_NS: u128 = 16_000_000;
    let Some(elapsed) = deadline.checked_duration_since(epoch) else {
        return deadline;
    };
    let remainder = elapsed.as_nanos() % QUANTUM_NS;
    let adjustment = Duration::from_nanos(((QUANTUM_NS - remainder) % QUANTUM_NS) as u64);
    if adjustment <= window {
        deadline.checked_add(adjustment).unwrap_or(deadline)
    } else {
        deadline
    }
}

struct Invocation {
    timer: Arc<Timer>,
    sequence: u64,
}

static NEXT_HANDLE: AtomicUsize = AtomicUsize::new(1);
static TIMERS: LazyLock<Mutex<HashMap<usize, Arc<Timer>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn timer(handle: usize) -> Option<Arc<Timer>> {
    TIMERS.lock().unwrap().get(&handle).cloned()
}

pub unsafe extern "win64" fn CreateThreadpoolTimer(
    callback: usize,
    context: usize,
    environment: usize,
) -> usize {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let callback = unsafe { std::mem::transmute::<usize, Callback>(callback) };
    unsafe {
        create_threadpool_timer(environment, false, move |instance, handle| {
            callback(instance, context, handle);
        })
    }
}

pub(super) unsafe fn validate_environment(environment: *const u8, pe32: bool) -> Result<(), u32> {
    if environment.is_null() {
        return Ok(());
    }
    let slot = if pe32 { 4 } else { 8 };
    let field = |offset| unsafe { environment.add(offset).cast::<u32>().read_unaligned() };
    let version = field(0);
    let flags_offset = 7 * slot;
    match version {
        1 => {}
        3 => {
            let size = if pe32 { 40 } else { 72 };
            if field(flags_offset + 8) != size {
                return Err(87);
            }
            if field(flags_offset + 4) != 1 {
                // TP_CALLBACK_PRIORITY_NORMAL
                return Err(50);
            }
        }
        _ => return Err(87),
    }
    let customized = (1..7).any(|index| {
        let offset = index * slot;
        field(offset) != 0 || (!pe32 && field(offset + 4) != 0)
    });
    if customized || field(flags_offset) != 0 {
        return Err(50);
    }
    Ok(())
}

/// The environment must be null or point to a guest TP_CALLBACK_ENVIRON.
pub unsafe fn create_threadpool_timer(
    environment: usize,
    pe32: bool,
    callback: impl Fn(usize, usize) + Send + Sync + 'static,
) -> usize {
    if let Err(error) = unsafe { validate_environment(environment as *const u8, pe32) } {
        rt::set_guest_last_error(error);
        return 0;
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let timer = Arc::new(Timer {
        handle,
        callback: Box::new(callback),
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    });
    let worker = timer.clone();
    if std::thread::Builder::new()
        .name("mead-timer".into())
        .spawn(move || schedule(worker))
        .is_err()
    {
        rt::set_guest_last_error(8);
        return 0;
    }
    TIMERS.lock().unwrap().insert(handle, timer);
    handle
}

pub(super) fn delay(file_time: i64) -> Duration {
    let ticks = if file_time < 0 {
        file_time.unsigned_abs()
    } else {
        let mut now = 0;
        unsafe { host::GetSystemTimeAsFileTime(&mut now) };
        (file_time as u64).saturating_sub(now)
    };
    Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100)
}

pub unsafe extern "win64" fn SetThreadpoolTimer(
    handle: usize,
    due: *const u8,
    period: u32,
    window: u32,
) {
    unsafe { set_timer(handle, due, period, window, false) };
}

pub unsafe extern "win64" fn SetThreadpoolTimerEx(
    handle: usize,
    due: *const u8,
    period: u32,
    window: u32,
) -> i32 {
    unsafe { set_timer(handle, due, period, window, true) }
}

unsafe fn set_timer(handle: usize, due: *const u8, period: u32, window: u32, recall: bool) -> i32 {
    let Some(timer) = timer(handle) else { return 0 };
    let mut state = timer.state.lock().unwrap();
    if state.closed {
        return 0;
    }
    if recall {
        state.outstanding.retain(|_, started| *started);
    }
    let canceled = state.armed && state.outstanding.is_empty();
    if window != 0 {
        LazyLock::force(&COALESCING_EPOCH);
    }
    state.armed = !due.is_null();
    state.schedule = state.armed.then(|| {
        let due = unsafe { due.cast::<i64>().read_unaligned() };
        Schedule {
            deadline: Instant::now() + delay(due),
            period: Duration::from_millis(u64::from(period)),
            window: Duration::from_millis(u64::from(window)),
        }
    });
    timer.changed.notify_all();
    i32::from(canceled)
}

pub extern "win64" fn IsThreadpoolTimerSet(handle: usize) -> i32 {
    i32::from(timer(handle).is_some_and(|timer| timer.state.lock().unwrap().armed))
}

pub extern "win64" fn WaitForThreadpoolTimerCallbacks(handle: usize, cancel_pending: i32) {
    let Some(timer) = timer(handle) else { return };
    let mut state = timer.state.lock().unwrap();
    let sequence = state.sequence;
    if cancel_pending != 0 {
        state.outstanding.retain(|_, started| *started);
        timer.changed.notify_all();
    }
    drop(
        timer
            .changed
            .wait_while(state, |state| {
                state
                    .outstanding
                    .first_key_value()
                    .is_some_and(|(ticket, _)| *ticket <= sequence)
            })
            .unwrap(),
    );
}

pub extern "win64" fn CloseThreadpoolTimer(handle: usize) {
    let Some(timer) = TIMERS.lock().unwrap().remove(&handle) else {
        return;
    };
    let mut state = timer.state.lock().unwrap();
    state.closed = true;
    state.schedule = None;
    timer.changed.notify_all();
}

fn schedule(timer: Arc<Timer>) {
    let mut state = timer.state.lock().unwrap();
    while !state.closed {
        let Some(mut scheduled) = state.schedule else {
            state = timer.changed.wait(state).unwrap();
            continue;
        };
        let deadline = if scheduled.window.is_zero() {
            scheduled.deadline
        } else {
            coalesced_deadline(scheduled.deadline, scheduled.window, *COALESCING_EPOCH)
        };
        let now = Instant::now();
        if deadline > now {
            state = timer.changed.wait_timeout(state, deadline - now).unwrap().0;
            continue;
        }
        if state.outstanding.len() >= 32 {
            state = timer.changed.wait(state).unwrap();
            continue;
        }
        state.schedule = (!scheduled.period.is_zero()).then(|| {
            let next = scheduled.deadline + scheduled.period;
            scheduled.deadline = if next > now {
                next
            } else {
                now + scheduled.period
            };
            scheduled
        });
        state.sequence += 1;
        let sequence = state.sequence;
        state.outstanding.insert(sequence, false);
        drop(state);
        let invocation = Box::into_raw(Box::new(Invocation {
            timer: timer.clone(),
            sequence,
        }));
        let thread = unsafe {
            CreateThread(
                ptr::null(),
                0,
                invoke as *const () as usize,
                invocation as usize,
                0,
                ptr::null_mut(),
            )
        };
        if thread == 0 {
            drop(unsafe { Box::from_raw(invocation) });
        } else {
            crate::storage::CloseHandle(thread);
        }
        state = timer.state.lock().unwrap();
        if thread == 0 {
            state.outstanding.remove(&sequence);
            timer.changed.notify_all();
        }
    }
}

unsafe extern "win64" fn invoke(parameter: usize) -> u32 {
    let invocation = unsafe { Box::from_raw(parameter as *mut Invocation) };
    let timer = &invocation.timer;
    {
        let mut state = timer.state.lock().unwrap();
        let Some(started) = state.outstanding.get_mut(&invocation.sequence) else {
            return 0;
        };
        *started = true;
    }
    super::threadpool_callback::invoke(parameter, || (timer.callback)(parameter, timer.handle));
    timer
        .state
        .lock()
        .unwrap()
        .outstanding
        .remove(&invocation.sequence);
    timer.changed.notify_all();
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{self, Receiver, Sender};

    struct Signals {
        started: Sender<usize>,
        finish: Mutex<Receiver<()>>,
    }

    unsafe extern "win64" fn callback(_: usize, context: usize, timer: usize) {
        let signals = unsafe { &*(context as *const Signals) };
        signals.started.send(timer).unwrap();
        signals.finish.lock().unwrap().recv().unwrap();
    }

    #[test]
    fn validates_pe32_callback_environment_layouts() {
        let mut environment = [0u32; 10];
        environment[0] = 1;
        let validate = |environment: &[u32]| unsafe {
            validate_environment(environment.as_ptr().cast(), true)
        };
        assert_eq!(validate(&environment[..8]), Ok(()));
        environment[0] = 3;
        environment[8] = 1;
        environment[9] = 40;
        assert_eq!(validate(&environment), Ok(()));
        environment[2] = 42; // Custom cleanup group
        assert_eq!(validate(&environment), Err(50));
        environment[9] = 32;
        assert_eq!(validate(&environment), Err(87));
    }

    #[test]
    fn coalescing_respects_each_timers_slack() {
        let epoch = Instant::now();
        let ms = Duration::from_millis;
        let first = epoch + ms(10);
        let second = epoch + ms(14);
        assert_eq!(coalesced_deadline(first, ms(6), epoch), epoch + ms(16));
        assert_eq!(coalesced_deadline(second, ms(2), epoch), epoch + ms(16));
        assert_eq!(coalesced_deadline(first, ms(5), epoch), first);
        assert_eq!(coalesced_deadline(second, Duration::ZERO, epoch), second);
    }

    #[test]
    fn threadpool_timer_fires_and_waits_for_running_callback() {
        let (started, notified) = mpsc::channel();
        let (release, finish) = mpsc::channel();
        let signals = Signals {
            started,
            finish: Mutex::new(finish),
        };
        let mut environment = [0u32; 18];
        environment[0] = 3;
        environment[15] = 1;
        environment[16] = 72;
        let handle = unsafe {
            CreateThreadpoolTimer(
                callback as *const () as usize,
                &signals as *const _ as usize,
                environment.as_ptr() as usize,
            )
        };
        assert_ne!(handle, 0);
        assert_eq!(IsThreadpoolTimerSet(handle), 0);
        let later = -600_000_000i64;
        unsafe {
            assert_eq!(
                SetThreadpoolTimerEx(handle, (&later as *const i64).cast(), 0, 0),
                0
            );
            assert_eq!(SetThreadpoolTimerEx(handle, ptr::null(), 0, 0), 1);
        }
        let due = -10_000i64;
        unsafe { SetThreadpoolTimer(handle, (&due as *const i64).cast(), 0, 0) };
        assert_eq!(
            notified.recv_timeout(Duration::from_secs(5)).unwrap(),
            handle
        );
        assert_eq!(IsThreadpoolTimerSet(handle), 1);
        assert_eq!(
            unsafe { SetThreadpoolTimerEx(handle, ptr::null(), 0, 0) },
            0
        );
        assert_eq!(IsThreadpoolTimerSet(handle), 0);
        let (done, completed) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            WaitForThreadpoolTimerCallbacks(handle, 1);
            done.send(()).unwrap();
        });
        assert!(completed.recv_timeout(Duration::from_millis(30)).is_err());
        release.send(()).unwrap();
        completed.recv_timeout(Duration::from_secs(5)).unwrap();
        waiter.join().unwrap();
        CloseThreadpoolTimer(handle);
        assert!(timer(handle).is_none());
    }
}
