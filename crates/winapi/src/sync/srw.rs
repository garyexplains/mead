//! Slim reader/writer locks and condition variables.

#[cfg(windows)]
mod backend {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn InitializeSRWLock(lock: *mut usize);
        pub fn AcquireSRWLockExclusive(lock: *mut usize);
        pub fn AcquireSRWLockShared(lock: *mut usize);
        pub fn TryAcquireSRWLockExclusive(lock: *mut usize) -> u8;
        pub fn TryAcquireSRWLockShared(lock: *mut usize) -> u8;
        pub fn ReleaseSRWLockExclusive(lock: *mut usize);
        pub fn ReleaseSRWLockShared(lock: *mut usize);
        pub fn InitializeConditionVariable(condition: *mut usize);
        pub fn SleepConditionVariableSRW(
            condition: *mut usize,
            lock: *mut usize,
            milliseconds: u32,
            flags: u32,
        ) -> i32;
        pub fn WakeConditionVariable(condition: *mut usize);
        pub fn WakeAllConditionVariable(condition: *mut usize);
        pub fn GetLastError() -> u32;
    }
}

macro_rules! forward {
    ($(fn $name:ident($($arg:ident: $ty:ty),*) $(-> $result:ty)?;)*) => {
        $(
            pub unsafe extern "win64" fn $name($($arg: $ty),*) $(-> $result)? {
                unsafe { backend::$name($($arg),*) }
            }
        )*
    };
}

forward! {
    fn InitializeSRWLock(lock: *mut usize);
    fn AcquireSRWLockExclusive(lock: *mut usize);
    fn AcquireSRWLockShared(lock: *mut usize);
    fn TryAcquireSRWLockExclusive(lock: *mut usize) -> u8;
    fn TryAcquireSRWLockShared(lock: *mut usize) -> u8;
    fn ReleaseSRWLockExclusive(lock: *mut usize);
    fn ReleaseSRWLockShared(lock: *mut usize);
    fn InitializeConditionVariable(condition: *mut usize);
    fn WakeConditionVariable(condition: *mut usize);
    fn WakeAllConditionVariable(condition: *mut usize);
}

pub unsafe extern "win64" fn SleepConditionVariableSRW(
    condition: *mut usize,
    lock: *mut usize,
    milliseconds: u32,
    flags: u32,
) -> i32 {
    #[cfg(all(target_os = "linux", debug_assertions))]
    let _span = crate::hang_trace::Span::begin(
        "SleepConditionVariableSRW",
        format_args!("condition={condition:p} lock={lock:p} timeout_ms={milliseconds} flags={flags:#x}"),
    );
    let result =
        unsafe { backend::SleepConditionVariableSRW(condition, lock, milliseconds, flags) };
    #[cfg(windows)]
    if result == 0 {
        mead_rt::set_guest_last_error(unsafe { backend::GetLastError() });
    }
    result
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SleepConditionVariableCS(
    condition: *mut usize,
    lock: *mut u8,
    milliseconds: u32,
) -> i32 {
    #[cfg(debug_assertions)]
    let _span = crate::hang_trace::Span::begin(
        "SleepConditionVariableCS",
        format_args!("condition={condition:p} lock={lock:p} timeout_ms={milliseconds}"),
    );
    unsafe { backend::SleepConditionVariableCS(condition as usize, lock, milliseconds, 8) }
}

#[cfg(target_os = "linux")]
pub unsafe fn sleep_condition_variable_cs32(
    condition: *mut u32, lock: *mut u8, milliseconds: u32,
) -> i32 {
    unsafe { backend::SleepConditionVariableCS(condition as usize, lock, milliseconds, 4) }
}

#[cfg(target_os = "linux")]
pub use backend::{
    acquire_srw_exclusive32, acquire_srw_shared32, initialize_srw_lock32,
    release_srw_exclusive32, release_srw_shared32, sleep_condition_variable_srw32,
    try_acquire_srw_exclusive32, try_acquire_srw_shared32,
};

#[cfg(not(windows))]
mod backend {
    use std::collections::{HashMap, VecDeque};
    use std::sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        Arc, Condvar, LazyLock, Mutex, MutexGuard,
    };
    use std::time::Duration;

    const ERROR_TIMEOUT: u32 = 1460;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const CONDITION_VARIABLE_LOCKMODE_SHARED: u32 = 1;

    #[derive(Default)]
    struct Waiter {
        ready: AtomicBool,
        changed: Condvar,
    }

    type Queues = HashMap<usize, VecDeque<Arc<Waiter>>>;
    type Guard = MutexGuard<'static, WaitQueues>;

    #[derive(Default)]
    struct WaitQueues {
        conditions: Queues,
        locks: HashMap<usize, LockWaiters>,
    }

    #[derive(Default)]
    struct LockWaiters {
        released: Arc<Condvar>,
        count: usize,
    }

    // One gate covers waiter enrollment, release/reacquisition of the SRW
    // word, and wake operations. A wake cannot land in the gap between
    // unlocking the caller's SRW lock and parking on the condition variable.
    static GATE: LazyLock<Mutex<WaitQueues>> = LazyLock::new(Default::default);
    #[cfg(test)]
    static LOCK_WAITER_REGISTERED: Condvar = Condvar::new();

    #[derive(Clone, Copy)]
    enum Word<'a> {
        Native(&'a AtomicUsize),
        Pe32(&'a AtomicU32),
    }

    impl Word<'_> {
        fn address(self) -> usize {
            match self {
                Self::Native(word) => word.as_ptr() as usize,
                Self::Pe32(word) => word.as_ptr() as usize,
            }
        }

        fn exclusive(self) -> usize {
            match self {
                Self::Native(_) => usize::MAX,
                Self::Pe32(_) => u32::MAX as usize,
            }
        }

        fn load(self) -> usize {
            match self {
                Self::Native(word) => word.load(Ordering::Relaxed),
                Self::Pe32(word) => word.load(Ordering::Relaxed) as usize,
            }
        }

        fn store(self, value: usize) {
            match self {
                Self::Native(word) => word.store(value, Ordering::Relaxed),
                Self::Pe32(word) => word.store(value as u32, Ordering::Relaxed),
            }
        }
    }

    unsafe fn lock_word<'a>(lock: *mut usize) -> Option<Word<'a>> {
        (!lock.is_null() && lock.is_aligned())
            .then(|| Word::Native(unsafe { AtomicUsize::from_ptr(lock) }))
    }

    unsafe fn lock_word32<'a>(lock: *mut u32) -> Option<Word<'a>> {
        (!lock.is_null() && lock.is_aligned())
            .then(|| Word::Pe32(unsafe { AtomicU32::from_ptr(lock) }))
    }

    #[derive(Clone, Copy)]
    enum Mode {
        Exclusive,
        Shared,
    }

    /// Called with GATE held. The guest word is zero, a reader count, or the exclusive sentinel.
    fn try_acquire(word: Word<'_>, mode: Mode) -> bool {
        let state = word.load();
        let new = match mode {
            Mode::Exclusive if state == 0 => word.exclusive(),
            Mode::Shared if state < word.exclusive() - 1 => state + 1,
            _ => return false,
        };
        word.store(new);
        true
    }

    fn acquire(word: Word<'_>, mode: Mode, mut gate: Guard) -> Guard {
        if try_acquire(word, mode) {
            return gate;
        }
        let key = word.address();
        let waiters = gate.locks.entry(key).or_default();
        waiters.count += 1;
        #[cfg(test)]
        LOCK_WAITER_REGISTERED.notify_all();
        let released = waiters.released.clone();
        gate = released
            .wait_while(gate, |_| !try_acquire(word, mode))
            .unwrap();

        let waiters = gate.locks.get_mut(&key).unwrap();
        waiters.count -= 1;
        if waiters.count == 0 {
            gate.locks.remove(&key);
        }
        gate
    }

    fn release(word: Word<'_>, mode: Mode, gate: &WaitQueues) -> bool {
        let state = word.load();
        let new = match mode {
            Mode::Exclusive if state == word.exclusive() => 0,
            Mode::Shared if state > 0 && state != word.exclusive() => state - 1,
            _ => return false,
        };
        word.store(new);
        if new == 0 {
            if let Some(waiters) = gate.locks.get(&(word.address())) {
                // A release can admit multiple readers. The wait predicate
                // still enforces exclusivity for writers.
                waiters.released.notify_all();
            }
        }
        true
    }

    pub unsafe fn InitializeSRWLock(lock: *mut usize) {
        if let Some(word) = unsafe { lock_word(lock) } {
            word.store(0);
        }
    }

    pub unsafe fn InitializeConditionVariable(condition: *mut usize) {
        if let Some(word) = unsafe { lock_word(condition) } {
            word.store(0);
        }
    }

    pub unsafe fn initialize_srw_lock32(lock: *mut u32) {
        if let Some(word) = unsafe { lock_word32(lock) } {
            word.store(0);
        }
    }

    macro_rules! lock_api {
        ($word:ident, $ty:ty, $mode:ident, $acquire:ident, $try:ident, $release:ident) => {
            pub unsafe fn $acquire(lock: *mut $ty) {
                if let Some(word) = unsafe { $word(lock) } {
                    drop(acquire(word, Mode::$mode, GATE.lock().unwrap()));
                }
            }
            pub unsafe fn $try(lock: *mut $ty) -> u8 {
                let Some(word) = (unsafe { $word(lock) }) else {
                    return 0;
                };
                let _gate = GATE.lock().unwrap();
                u8::from(try_acquire(word, Mode::$mode))
            }
            pub unsafe fn $release(lock: *mut $ty) {
                if let Some(word) = unsafe { $word(lock) } {
                    let gate = GATE.lock().unwrap();
                    release(word, Mode::$mode, &gate);
                }
            }
        };
    }

    lock_api!(
        lock_word, usize,
        Exclusive,
        AcquireSRWLockExclusive,
        TryAcquireSRWLockExclusive,
        ReleaseSRWLockExclusive
    );
    lock_api!(
        lock_word, usize,
        Shared,
        AcquireSRWLockShared,
        TryAcquireSRWLockShared,
        ReleaseSRWLockShared
    );

    lock_api!(lock_word32, u32, Exclusive, acquire_srw_exclusive32, try_acquire_srw_exclusive32, release_srw_exclusive32);
    lock_api!(lock_word32, u32, Shared, acquire_srw_shared32, try_acquire_srw_shared32, release_srw_shared32);

    pub unsafe fn SleepConditionVariableSRW(
        condition: *mut usize, lock: *mut usize, milliseconds: u32, flags: u32,
    ) -> i32 {
        sleep_srw(condition as usize, 8, unsafe { lock_word(lock) }, milliseconds, flags)
    }

    pub unsafe fn sleep_condition_variable_srw32(
        condition: *mut u32, lock: *mut u32, milliseconds: u32, flags: u32,
    ) -> i32 {
        sleep_srw(condition as usize, 4, unsafe { lock_word32(lock) }, milliseconds, flags)
    }

    fn sleep_srw(condition: usize, alignment: usize, word: Option<Word<'_>>, milliseconds: u32, flags: u32) -> i32 {
        let (Some(word), true) = (word, condition != 0 && condition.is_multiple_of(alignment)) else {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let mode = match flags {
            0 => Mode::Exclusive,
            CONDITION_VARIABLE_LOCKMODE_SHARED => Mode::Shared,
            _ => {
                mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        };

        let gate = GATE.lock().unwrap();
        if !release(word, mode, &gate) {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let (gate, woke) = wait_for_condition(condition, milliseconds, gate);
        // Both success and timeout return with the original SRW mode held.
        drop(acquire(word, mode, gate));
        sleep_result(woke)
    }

    #[cfg(target_os = "linux")]
    pub unsafe fn SleepConditionVariableCS(
        condition: usize,
        lock: *mut u8,
        milliseconds: u32,
        alignment: usize,
    ) -> i32 {
        if condition == 0 || !condition.is_multiple_of(alignment) || lock.is_null() {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let gate = GATE.lock().unwrap();
        if !crate::kernel32::release_critical_section_for_wait(lock) {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let (gate, woke) = wait_for_condition(condition, milliseconds, gate);
        drop(gate);
        crate::kernel32::EnterCriticalSection(lock);
        sleep_result(woke)
    }

    fn wait_for_condition(key: usize, milliseconds: u32, mut gate: Guard) -> (Guard, bool) {
        let waiter = Arc::new(Waiter::default());
        gate.conditions
            .entry(key)
            .or_default()
            .push_back(waiter.clone());
        let notified = |_: &mut WaitQueues| !waiter.ready.load(Ordering::Relaxed);
        gate = if milliseconds == super::super::WAIT_INFINITE {
            waiter.changed.wait_while(gate, notified).unwrap()
        } else {
            waiter
                .changed
                .wait_timeout_while(
                    gate,
                    Duration::from_millis(u64::from(milliseconds)),
                    notified,
                )
                .unwrap()
                .0
        };

        let woke = waiter.ready.load(Ordering::Relaxed);
        if !woke {
            if let Some(queue) = gate.conditions.get_mut(&key) {
                queue.retain(|other| !Arc::ptr_eq(other, &waiter));
                if queue.is_empty() {
                    gate.conditions.remove(&key);
                }
            }
        }
        (gate, woke)
    }

    fn sleep_result(woke: bool) -> i32 {
        if !woke {
            mead_rt::set_guest_last_error(ERROR_TIMEOUT);
        }
        i32::from(woke)
    }

    fn wake(condition: *mut usize, all: bool) {
        let key = condition as usize;
        let mut gate = GATE.lock().unwrap();
        if let Some(queue) = gate.conditions.get_mut(&key) {
            while let Some(waiter) = queue.pop_front() {
                waiter.ready.store(true, Ordering::Relaxed);
                waiter.changed.notify_one();
                if !all {
                    break;
                }
            }
            if queue.is_empty() {
                gate.conditions.remove(&key);
            }
        }
    }

    pub unsafe fn WakeConditionVariable(condition: *mut usize) {
        wake(condition, false);
    }

    pub unsafe fn WakeAllConditionVariable(condition: *mut usize) {
        wake(condition, true);
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::mpsc;

        #[test]
        fn srw_waiters_are_registered_per_lock_and_removed_after_acquisition() {
            let first = Arc::new(AtomicUsize::new(0));
            let second = Arc::new(AtomicUsize::new(0));
            unsafe {
                AcquireSRWLockExclusive(first.as_ptr());
                AcquireSRWLockShared(second.as_ptr());
            }
            let (tx, rx) = mpsc::channel();
            let threads: Vec<_> = [
                (first.clone(), Mode::Shared, 1),
                (first.clone(), Mode::Shared, 2),
                (second.clone(), Mode::Exclusive, 3),
            ]
            .into_iter()
            .map(|(word, mode, id)| {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let gate = acquire(Word::Native(&word), mode, GATE.lock().unwrap());
                    assert!(release(Word::Native(&word), mode, &gate));
                    drop(gate);
                    tx.send(id).unwrap();
                })
            })
            .collect();
            let first_key = first.as_ptr() as usize;
            let second_key = second.as_ptr() as usize;
            let (gate, timeout) = LOCK_WAITER_REGISTERED
                .wait_timeout_while(
                    GATE.lock().unwrap(),
                    Duration::from_secs(3),
                    |gate| {
                        gate.locks.get(&first_key).map(|waiters| waiters.count) != Some(2)
                            || gate.locks.get(&second_key).map(|waiters| waiters.count) != Some(1)
                    },
                )
                .unwrap();
            assert!(!timeout.timed_out(), "waiters did not enroll");
            assert!(!Arc::ptr_eq(
                &gate.locks[&first_key].released,
                &gate.locks[&second_key].released,
            ));
            drop(gate);
            unsafe { ReleaseSRWLockExclusive(first.as_ptr()) };
            let mut awakened = [
                rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            ];
            awakened.sort_unstable();
            assert_eq!(awakened, [1, 2]);
            assert!(rx.try_recv().is_err());
            unsafe { ReleaseSRWLockShared(second.as_ptr()) };
            assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), 3);
            for thread in threads {
                thread.join().unwrap();
            }
            let gate = GATE.lock().unwrap();
            assert!(!gate.locks.contains_key(&first_key));
            assert!(!gate.locks.contains_key(&second_key));
        }

        #[test]
        fn srw_condition_wait_reacquires_shared_lock_after_wake_and_timeout() {
            let word = Arc::new(AtomicUsize::new(0));
            let condition = Arc::new(AtomicUsize::new(0));
            unsafe { AcquireSRWLockShared(word.as_ptr()) };
            let (tx, rx) = mpsc::channel();
            let waker = {
                let word = word.clone();
                let condition = condition.clone();
                std::thread::spawn(move || unsafe {
                    AcquireSRWLockExclusive(word.as_ptr());
                    WakeConditionVariable(condition.as_ptr());
                    ReleaseSRWLockExclusive(word.as_ptr());
                    tx.send(()).unwrap();
                })
            };
            unsafe {
                assert_eq!(
                    SleepConditionVariableSRW(condition.as_ptr(), word.as_ptr(), 3000, 1),
                    1
                );
                assert_eq!(TryAcquireSRWLockExclusive(word.as_ptr()), 0);
                assert_eq!(
                    SleepConditionVariableSRW(condition.as_ptr(), word.as_ptr(), 0, 1),
                    0
                );
                assert_eq!(TryAcquireSRWLockExclusive(word.as_ptr()), 0);
                ReleaseSRWLockShared(word.as_ptr());
                assert_eq!(TryAcquireSRWLockExclusive(word.as_ptr()), 1);
                ReleaseSRWLockExclusive(word.as_ptr());
            }
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
            waker.join().unwrap();
        }
    }
}
