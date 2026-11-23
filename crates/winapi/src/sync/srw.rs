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
    unsafe { backend::SleepConditionVariableCS(condition, lock, milliseconds) }
}

#[cfg(not(windows))]
mod backend {
    use std::collections::{HashMap, VecDeque};
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Condvar, LazyLock, Mutex, MutexGuard,
    };
    use std::time::Duration;

    const EXCLUSIVE: usize = usize::MAX;
    const ERROR_TIMEOUT: u32 = 1460;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const CONDITION_VARIABLE_LOCKMODE_SHARED: u32 = 1;

    #[derive(Default)]
    struct Waiter {
        ready: AtomicBool,
        changed: Condvar,
    }

    type Queues = HashMap<usize, VecDeque<Arc<Waiter>>>;
    type Guard = MutexGuard<'static, Queues>;

    // One gate covers waiter enrollment, release/reacquisition of the SRW
    // word, and wake operations. A wake cannot land in the gap between
    // unlocking the caller's SRW lock and parking on the condition variable.
    static GATE: LazyLock<Mutex<Queues>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    static LOCK_RELEASED: Condvar = Condvar::new();

    unsafe fn lock_word<'a>(lock: *mut usize) -> Option<&'a AtomicUsize> {
        if lock.is_null() || !lock.is_aligned() {
            return None;
        }
        Some(unsafe { AtomicUsize::from_ptr(lock) })
    }

    #[derive(Clone, Copy)]
    enum Mode {
        Exclusive,
        Shared,
    }

    /// Called with GATE held. The guest word is zero, a reader count, or EXCLUSIVE.
    fn try_acquire(word: &AtomicUsize, mode: Mode) -> bool {
        let state = word.load(Ordering::Relaxed);
        let new = match mode {
            Mode::Exclusive if state == 0 => EXCLUSIVE,
            Mode::Shared if state < EXCLUSIVE - 1 => state + 1,
            _ => return false,
        };
        word.store(new, Ordering::Relaxed);
        true
    }

    fn acquire(word: &AtomicUsize, mode: Mode, mut gate: Guard) -> Guard {
        while !try_acquire(word, mode) {
            gate = LOCK_RELEASED.wait(gate).unwrap();
        }
        gate
    }

    fn release(word: &AtomicUsize, mode: Mode) -> bool {
        let state = word.load(Ordering::Relaxed);
        let new = match mode {
            Mode::Exclusive if state == EXCLUSIVE => 0,
            Mode::Shared if state > 0 && state != EXCLUSIVE => state - 1,
            _ => return false,
        };
        word.store(new, Ordering::Relaxed);
        if new == 0 {
            LOCK_RELEASED.notify_all();
        }
        true
    }

    pub unsafe fn InitializeSRWLock(lock: *mut usize) {
        if let Some(word) = unsafe { lock_word(lock) } {
            word.store(0, Ordering::Relaxed);
        }
    }

    pub unsafe fn InitializeConditionVariable(condition: *mut usize) {
        if let Some(word) = unsafe { lock_word(condition) } {
            word.store(0, Ordering::Relaxed);
        }
    }

    macro_rules! lock_api {
        ($mode:ident, $acquire:ident, $try:ident, $release:ident) => {
            pub unsafe fn $acquire(lock: *mut usize) {
                if let Some(word) = unsafe { lock_word(lock) } {
                    drop(acquire(word, Mode::$mode, GATE.lock().unwrap()));
                }
            }
            pub unsafe fn $try(lock: *mut usize) -> u8 {
                let Some(word) = (unsafe { lock_word(lock) }) else {
                    return 0;
                };
                let _gate = GATE.lock().unwrap();
                u8::from(try_acquire(word, Mode::$mode))
            }
            pub unsafe fn $release(lock: *mut usize) {
                if let Some(word) = unsafe { lock_word(lock) } {
                    let _gate = GATE.lock().unwrap();
                    release(word, Mode::$mode);
                }
            }
        };
    }

    lock_api!(
        Exclusive,
        AcquireSRWLockExclusive,
        TryAcquireSRWLockExclusive,
        ReleaseSRWLockExclusive
    );
    lock_api!(
        Shared,
        AcquireSRWLockShared,
        TryAcquireSRWLockShared,
        ReleaseSRWLockShared
    );

    pub unsafe fn SleepConditionVariableSRW(
        condition: *mut usize,
        lock: *mut usize,
        milliseconds: u32,
        flags: u32,
    ) -> i32 {
        let (Some(word), false) = (
            unsafe { lock_word(lock) },
            condition.is_null() || !condition.is_aligned(),
        ) else {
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
        if !release(word, mode) {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let (gate, woke) = wait_for_condition(condition as usize, milliseconds, gate);
        // Both success and timeout return with the original SRW mode held.
        drop(acquire(word, mode, gate));
        sleep_result(woke)
    }

    #[cfg(target_os = "linux")]
    pub unsafe fn SleepConditionVariableCS(
        condition: *mut usize,
        lock: *mut u8,
        milliseconds: u32,
    ) -> i32 {
        if condition.is_null() || !condition.is_aligned() || lock.is_null() {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let gate = GATE.lock().unwrap();
        if !crate::kernel32::release_critical_section_for_wait(lock) {
            mead_rt::set_guest_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let (gate, woke) = wait_for_condition(condition as usize, milliseconds, gate);
        drop(gate);
        crate::kernel32::EnterCriticalSection(lock);
        sleep_result(woke)
    }

    fn wait_for_condition(key: usize, milliseconds: u32, mut gate: Guard) -> (Guard, bool) {
        let waiter = Arc::new(Waiter::default());
        gate.entry(key).or_default().push_back(waiter.clone());
        let notified = |_: &mut Queues| !waiter.ready.load(Ordering::Relaxed);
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
            if let Some(queue) = gate.get_mut(&key) {
                queue.retain(|other| !Arc::ptr_eq(other, &waiter));
                if queue.is_empty() {
                    gate.remove(&key);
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
        if let Some(queue) = gate.get_mut(&key) {
            while let Some(waiter) = queue.pop_front() {
                waiter.ready.store(true, Ordering::Relaxed);
                waiter.changed.notify_one();
                if !all {
                    break;
                }
            }
            if queue.is_empty() {
                gate.remove(&key);
            }
        }
    }

    pub unsafe fn WakeConditionVariable(condition: *mut usize) {
        wake(condition, false);
    }

    pub unsafe fn WakeAllConditionVariable(condition: *mut usize) {
        wake(condition, true);
    }
}
