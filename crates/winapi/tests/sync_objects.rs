//! Kernel wait-object semantics pinned against the guest-visible contract.

use std::time::{Duration, Instant};

use mead_winapi::sync::*;

/// Creating an event and waiting on an initially-signaled auto-reset event
/// returns WAIT_OBJECT_0.
#[test]
fn signaled_event_waits_immediately() {
    unsafe {
        let handle = CreateEventW(
            std::ptr::null(),
            1, // manual reset
            1, // signaled
            std::ptr::null(),
        );
        assert_ne!(handle, 0);
        assert_eq!(WaitForSingleObject(handle, 0), WAIT_OBJECT_0);
        // Manual reset: still signaled after the wait.
        assert_eq!(WaitForSingleObject(handle, 0), WAIT_OBJECT_0);
    }
}

/// ResetEvent clears and a bounded wait returns WAIT_TIMEOUT. The synthetic
/// non-Windows backend caps otherwise-unsignaled waits; Windows uses the real
/// kernel wait and honors its requested timeout.
#[test]
fn cleared_event_times_out_quickly() {
    #[cfg(windows)]
    const TEST_TIMEOUT_MS: u32 = 50;
    #[cfg(not(windows))]
    const TEST_TIMEOUT_MS: u32 = 5_000;

    unsafe {
        let handle = CreateEventW(std::ptr::null(), 1, 1, std::ptr::null());
        assert_eq!(ResetEvent(handle), 1);
        let started = Instant::now();
        assert_eq!(WaitForSingleObject(handle, TEST_TIMEOUT_MS), WAIT_TIMEOUT);
        assert!(
            started.elapsed() < Duration::from_millis(1000),
            "bounded unsignaled wait should complete promptly"
        );
        #[cfg(not(windows))]
        assert!(
            started.elapsed() < Duration::from_millis(TEST_TIMEOUT_MS as u64),
            "synthetic backend should cap an unsignaled wait"
        );
        assert_eq!(SetEvent(handle), 1);
        assert_eq!(WaitForSingleObject(handle, 0), WAIT_OBJECT_0);
    }
}

/// A timer armed 20 ms in the future fires through the capped sleep.
#[test]
fn waitable_timer_fires_through_a_wait() {
    unsafe {
        let handle = CreateWaitableTimerExW(
            std::ptr::null(),
            std::ptr::null(),
            0x2, // CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
            0x1F0003,
        );
        assert_ne!(handle, 0);
        // Before arming: timeout.
        assert_eq!(WaitForSingleObject(handle, 0), WAIT_TIMEOUT);
        let due_time: i64 = -(20 * 10_000); // 20 ms in 100 ns ticks
        assert_eq!(
            SetWaitableTimer(handle, &due_time, 0, 0, std::ptr::null_mut(), 0),
            1
        );
        assert_eq!(WaitForSingleObject(handle, 5000), WAIT_OBJECT_0);
        assert_eq!(CancelWaitableTimer(handle), 1);
    }
}

/// MsgWaitForMultipleObjectsEx with a timer reports the timer through
/// WAIT_OBJECT_0 (the pacing primitive winit relies on).
#[test]
fn msg_wait_reports_a_fired_timer() {
    unsafe {
        let timer = CreateWaitableTimerExW(std::ptr::null(), std::ptr::null(), 0x2, 0x1F0003);
        let due_time: i64 = -(8 * 10_000); // 8 ms
        assert_eq!(
            SetWaitableTimer(timer, &due_time, 0, 0, std::ptr::null_mut(), 0),
            1
        );
        let handles = [timer];
        let started = Instant::now();
        assert_eq!(
            MsgWaitForMultipleObjectsEx(1, handles.as_ptr(), 4000, 0x1FF, 4),
            WAIT_OBJECT_0
        );
        assert!(started.elapsed() >= Duration::from_millis(8));
    }
}

/// Waiting on an unknown handle is WAIT_FAILED with a last error, not a hang.
#[test]
fn unknown_handle_fails() {
    assert_eq!(WaitForSingleObject(0xDEAD_BEEF, 0), WAIT_FAILED);
}

/// Multiple-object wait returns the index of the first signaled object.
#[test]
fn multiple_objects_report_the_signaled_index() {
    unsafe {
        let signaled = CreateEventW(std::ptr::null(), 1, 1, std::ptr::null());
        let cleared = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        let handles = [cleared, signaled];
        assert_eq!(
            WaitForMultipleObjects(2, handles.as_ptr(), 0, 0),
            WAIT_OBJECT_0 + 1
        );
    }
}

/// `WaitOnAddress` wakes after the compared value changes and the matching
/// address wake is issued.
#[test]
fn wait_on_address_wakes_after_value_change() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let value = Arc::new(AtomicUsize::new(1));
    let waiter_value = value.clone();
    let waiter = std::thread::spawn(move || {
        let compare = 1usize;
        unsafe {
            WaitOnAddress(
                (&*waiter_value as *const AtomicUsize).cast::<u8>(),
                (&compare as *const usize).cast::<u8>(),
                std::mem::size_of::<usize>(),
                2_000,
            )
        }
    });

    std::thread::sleep(Duration::from_millis(10));
    value.store(0, Ordering::Release);
    unsafe { WakeByAddressSingle((&*value as *const AtomicUsize).cast_mut().cast::<u8>()) };
    assert_eq!(waiter.join().expect("waiter thread"), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn srw_condition_signals_one_then_all_and_reacquires_exclusive() {
    let lock = std::sync::atomic::AtomicUsize::new(0);
    let condition = std::sync::atomic::AtomicUsize::new(0);
    let lock_addr = lock.as_ptr() as usize;
    let condition_addr = condition.as_ptr() as usize;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| unsafe {
        for _ in 0..2 {
            let ready = ready_tx.clone();
            let result = result_tx.clone();
            scope.spawn(move || {
                let lock = lock_addr as *mut usize;
                AcquireSRWLockExclusive(lock);
                ready.send(()).unwrap();
                let woke = SleepConditionVariableSRW(condition_addr as *mut usize, lock, 3000, 0);
                let held = TryAcquireSRWLockShared(lock) == 0;
                ReleaseSRWLockExclusive(lock);
                result.send((woke, held)).unwrap();
            });
        }
        let deadline = Duration::from_secs(2);
        ready_rx.recv_timeout(deadline).unwrap();
        ready_rx.recv_timeout(deadline).unwrap();
        // Taking the lock after both ready signals ensures both waits have
        // released it and are enrolled before the wake.
        AcquireSRWLockExclusive(lock.as_ptr());
        WakeConditionVariable(condition.as_ptr());
        ReleaseSRWLockExclusive(lock.as_ptr());
        assert_eq!(result_rx.recv_timeout(deadline).unwrap(), (1, true));
        assert!(result_rx.recv_timeout(Duration::from_millis(20)).is_err());
        AcquireSRWLockExclusive(lock.as_ptr());
        WakeAllConditionVariable(condition.as_ptr());
        ReleaseSRWLockExclusive(lock.as_ptr());
        assert_eq!(result_rx.recv_timeout(deadline).unwrap(), (1, true));
    });
}

#[cfg(target_os = "linux")]
#[test]
fn srw_condition_timeout_reacquires_shared_and_does_not_consume_old_wake() {
    let lock = std::sync::atomic::AtomicUsize::new(0);
    let condition = std::sync::atomic::AtomicUsize::new(0);
    unsafe {
        WakeAllConditionVariable(condition.as_ptr());
        AcquireSRWLockShared(lock.as_ptr());
        assert_eq!(SleepConditionVariableSRW(condition.as_ptr(), lock.as_ptr(), 0, 1), 0);
        assert_eq!(mead_winapi::kernel32::GetLastError(), 1460);
        assert_eq!(TryAcquireSRWLockExclusive(lock.as_ptr()), 0);
        assert_eq!(TryAcquireSRWLockShared(lock.as_ptr()), 1);
        ReleaseSRWLockShared(lock.as_ptr());
        ReleaseSRWLockShared(lock.as_ptr());
        assert_eq!(TryAcquireSRWLockExclusive(lock.as_ptr()), 1);
        ReleaseSRWLockExclusive(lock.as_ptr());
    }
}
