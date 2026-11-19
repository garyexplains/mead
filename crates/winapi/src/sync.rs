//! Kernel wait objects: events, mutexes, waitable timers.
//!
//! Phase-1 semantics, documented honestly:
//! - The guest is single-threaded, so a mutex is always owned by it and an
//!   event's signaled state is only changed through `SetEvent`/`ResetEvent`.
//! - Timer due times drive real host sleeps inside the wait, which gives
//!   egui-style animation loops their pacing without a second thread.
//! - Unsignaled waits sleep the *remaining* timeout (capped) and return
//!   `WAIT_TIMEOUT`; nothing deadlocks the guest forever because nothing but
//!   a timer can wake it.
//!
//! Windows cfg branches return directly through native host APIs, while the
//! synthetic object paths compile only for non-Windows hosts.
#![allow(clippy::needless_return)]

#[cfg(not(windows))]
use std::time::{Duration, Instant};

use mead_rt as rt;

/// `WAIT_OBJECT_0`
pub const WAIT_OBJECT_0: u32 = 0;
/// `WAIT_TIMEOUT`
pub const WAIT_TIMEOUT: u32 = 0x102;
/// `WAIT_FAILED`
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
/// `INFINITE`
pub const WAIT_INFINITE: u32 = 0xFFFF_FFFF;

/// First handle in the kernel-object namespace.
#[cfg(not(windows))]
const OBJECT_HANDLE_BASE: usize = 0x3_0000;

/// Cap on how long an unsignaled wait sleeps before returning `WAIT_TIMEOUT`,
/// so a single-threaded guest can never hang the host process forever.
#[cfg(not(windows))]
const MAX_UNSIGNALED_SLEEP: Duration = Duration::from_millis(15);

/// Per-address wait state for hosts without a native WaitOnAddress API.
#[cfg(not(windows))]
type AddressWaiter = std::sync::Arc<(std::sync::Mutex<()>, std::sync::Condvar)>;

#[cfg(not(windows))]
static ADDRESS_WAITERS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, AddressWaiter>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "CreateEventW"]
    fn host_create_event_w(
        security: *const u8,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut std::ffi::c_void;
    #[link_name = "CreateEventA"]
    fn host_create_event_a(
        security: *const u8,
        manual_reset: i32,
        initial_state: i32,
        name: *const u8,
    ) -> *mut std::ffi::c_void;
    #[link_name = "CreateMutexW"]
    fn host_create_mutex_w(
        security: *const u8,
        initial_owner: i32,
        name: *const u16,
    ) -> *mut std::ffi::c_void;
    #[link_name = "CreateMutexA"]
    fn host_create_mutex_a(
        security: *const u8,
        initial_owner: i32,
        name: *const u8,
    ) -> *mut std::ffi::c_void;
    #[link_name = "CreateWaitableTimerExW"]
    fn host_create_waitable_timer_ex_w(
        security: *const u8,
        name: *const u16,
        flags: u32,
        access: u32,
    ) -> *mut std::ffi::c_void;
    #[link_name = "CreateWaitableTimerW"]
    fn host_create_waitable_timer_w(
        security: *const u8,
        manual_reset: i32,
        name: *const u16,
    ) -> *mut std::ffi::c_void;
    #[link_name = "SetWaitableTimer"]
    fn host_set_waitable_timer(
        handle: *mut std::ffi::c_void,
        due_time: *const i64,
        period_ms: i32,
        completion: usize,
        arg: *mut u8,
        resume: i32,
    ) -> i32;
    #[link_name = "CancelWaitableTimer"]
    fn host_cancel_waitable_timer(handle: *mut std::ffi::c_void) -> i32;
    #[link_name = "SetEvent"]
    fn host_set_event(handle: *mut std::ffi::c_void) -> i32;
    #[link_name = "ResetEvent"]
    fn host_reset_event(handle: *mut std::ffi::c_void) -> i32;
    #[link_name = "ReleaseMutex"]
    fn host_release_mutex(handle: *mut std::ffi::c_void) -> i32;
    #[link_name = "WaitForSingleObject"]
    fn host_wait_for_single_object(handle: *mut std::ffi::c_void, timeout_ms: u32) -> u32;
    #[link_name = "WaitForSingleObjectEx"]
    fn host_wait_for_single_object_ex(
        handle: *mut std::ffi::c_void,
        timeout_ms: u32,
        alertable: i32,
    ) -> u32;
    #[link_name = "WaitForMultipleObjects"]
    fn host_wait_for_multiple_objects(
        count: u32,
        handles: *const *mut std::ffi::c_void,
        wait_all: i32,
        timeout_ms: u32,
    ) -> u32;
    #[link_name = "CloseHandle"]
    fn host_close_handle(handle: *mut std::ffi::c_void) -> i32;
    #[link_name = "WaitOnAddress"]
    fn host_wait_on_address(
        address: *const u8,
        compare_address: *const u8,
        address_size: usize,
        milliseconds: u32,
    ) -> i32;
    #[link_name = "WakeByAddressSingle"]
    fn host_wake_by_address_single(address: *mut u8);
    #[link_name = "WakeByAddressAll"]
    fn host_wake_by_address_all(address: *mut u8);
}

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    #[link_name = "MsgWaitForMultipleObjectsEx"]
    fn host_msg_wait_for_multiple_objects_ex(
        count: u32,
        handles: *const *mut std::ffi::c_void,
        timeout_ms: u32,
        wake_mask: u32,
        flags: u32,
    ) -> u32;
}

#[cfg(windows)]
static NATIVE_SYNC_HANDLES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<usize>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

#[cfg(windows)]
fn track_native_handle(handle: *mut std::ffi::c_void) -> usize {
    let handle = handle as usize;
    if handle != 0 && handle != usize::MAX {
        NATIVE_SYNC_HANDLES.lock().unwrap().insert(handle);
    }
    handle
}

/// Close a synchronization handle created by this module, if applicable.
/// `storage::CloseHandle` uses this before checking the file handle table.
pub fn close_sync_handle(handle: usize) -> Option<i32> {
    #[cfg(windows)]
    {
        if NATIVE_SYNC_HANDLES.lock().unwrap().remove(&handle) {
            return Some(unsafe { host_close_handle(handle as *mut std::ffi::c_void) });
        }
    }
    #[cfg(not(windows))]
    if OBJECTS.lock().unwrap().remove(&handle).is_some() {
        return Some(1);
    }
    let _ = handle;
    None
}

/// Read a 1/2/4/8-byte value without imposing alignment on guest memory.
#[cfg(not(windows))]
unsafe fn address_value(address: *const u8, size: usize) -> Option<u64> {
    if address.is_null() {
        return None;
    }
    let mut value = 0u64;
    unsafe {
        std::ptr::copy_nonoverlapping(address, (&mut value as *mut u64).cast::<u8>(), size);
    }
    Some(value)
}

/// `WaitOnAddress` — wait while `*address == *compare_address`.
///
/// On Windows, delegate the blocking primitive to the host's kernel wait
/// (same process/address space; this is a runtime synchronization primitive,
/// not a guest service). Other hosts poll with a short sleep until a wake or
/// timeout.
pub unsafe extern "win64" fn WaitOnAddress(
    address: *const u8,
    compare_address: *const u8,
    address_size: usize,
    milliseconds: u32,
) -> i32 {
    if !matches!(address_size, 1 | 2 | 4 | 8) || address.is_null() || compare_address.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    #[cfg(windows)]
    {
        return unsafe {
            host_wait_on_address(address, compare_address, address_size, milliseconds)
        };
    }
    #[cfg(not(windows))]
    {
        let Some(expected) = (unsafe { address_value(compare_address, address_size) }) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        let timeout = if milliseconds == WAIT_INFINITE {
            None
        } else {
            Some(Duration::from_millis(u64::from(milliseconds)))
        };
        let waiter = {
            let mut waiters = ADDRESS_WAITERS.lock().unwrap();
            waiters
                .entry(address as usize)
                .or_insert_with(|| {
                    std::sync::Arc::new((std::sync::Mutex::new(()), std::sync::Condvar::new()))
                })
                .clone()
        };
        let (lock, condition) = &*waiter;
        let mut guard = lock.lock().unwrap();
        let start = Instant::now();
        loop {
            let Some(current) = (unsafe { address_value(address, address_size) }) else {
                rt::set_guest_last_error(87);
                return 0;
            };
            if current != expected {
                return 1;
            }
            let remaining = timeout.map(|timeout| timeout.saturating_sub(start.elapsed()));
            if remaining == Some(Duration::ZERO) {
                rt::set_guest_last_error(1460); // ERROR_TIMEOUT
                return 0;
            }
            let wait = remaining
                .unwrap_or(MAX_UNSIGNALED_SLEEP)
                .min(MAX_UNSIGNALED_SLEEP);
            let (new_guard, _) = condition.wait_timeout(guard, wait).unwrap();
            guard = new_guard;
        }
    }
}

/// `WakeByAddressSingle` — wake one waiter keyed by this address.
pub unsafe extern "win64" fn WakeByAddressSingle(address: *mut u8) {
    #[cfg(windows)]
    unsafe {
        host_wake_by_address_single(address);
    }
    #[cfg(not(windows))]
    if let Some(waiter) = ADDRESS_WAITERS
        .lock()
        .unwrap()
        .get(&(address as usize))
        .cloned()
    {
        waiter.1.notify_one();
    }
}

/// `WakeByAddressAll` — wake all waiters keyed by this address.
pub unsafe extern "win64" fn WakeByAddressAll(address: *mut u8) {
    #[cfg(windows)]
    unsafe {
        host_wake_by_address_all(address);
    }
    #[cfg(not(windows))]
    if let Some(waiter) = ADDRESS_WAITERS
        .lock()
        .unwrap()
        .get(&(address as usize))
        .cloned()
    {
        waiter.1.notify_all();
    }
}

/// The waitable kernel objects mead tracks.
#[cfg(not(windows))]
#[derive(Debug, Clone)]
enum KernelObject {
    /// An event with a signaled flag and manual/auto reset mode.
    Event { manual_reset: bool, signaled: bool },
    /// A mutex; phase 1 treats the guest thread as the only owner.
    Mutex {
        #[allow(dead_code)] // owned is bookkeeping for the thread milestone
        owned: bool,
    },
    /// A waitable timer with an absolute due time and repeat period.
    Timer {
        /// When the timer fires (None = canceled/never set).
        due: Option<Instant>,
        /// Repeat period in milliseconds (0 = one-shot).
        period_ms: u32,
    },
}

/// Handles → objects. Keyed by synthetic handle value.
#[cfg(not(windows))]
static OBJECTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, KernelObject>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(not(windows))]
fn next_handle() -> usize {
    use std::sync::atomic::Ordering;
    static NEXT: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(OBJECT_HANDLE_BASE);
    NEXT.fetch_add(1, Ordering::SeqCst)
}

#[cfg(not(windows))]
fn with_object<T>(handle: usize, f: impl FnOnce(&mut KernelObject) -> T) -> Option<T> {
    let mut objects = OBJECTS.lock().unwrap();
    objects.get_mut(&handle).map(f)
}

/// `CreateEventA` / `CreateEventW` — a signaled-or-clear event.
pub unsafe extern "win64" fn CreateEventW(
    _security: *const u8,
    manual_reset: i32,
    initial_state: i32,
    name: *const u16,
) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe {
            host_create_event_w(_security, manual_reset, initial_state, name)
        });
    }
    #[cfg(not(windows))]
    {
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(
            handle,
            KernelObject::Event {
                manual_reset: manual_reset != 0,
                signaled: initial_state != 0,
            },
        );
        let text = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
        if !text.is_empty() {
            rt::log(format_args!("CreateEventW({text:?}) -> 0x{handle:X}"));
        }
        handle
    }
}

/// `CreateEventA` — narrow form of `CreateEventW`.
pub unsafe extern "win64" fn CreateEventA(
    _security: *const u8,
    manual_reset: i32,
    initial_state: i32,
    name: *const u8,
) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe {
            host_create_event_a(_security, manual_reset, initial_state, name)
        });
    }
    #[cfg(not(windows))]
    {
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(
            handle,
            KernelObject::Event {
                manual_reset: manual_reset != 0,
                signaled: initial_state != 0,
            },
        );
        let text = unsafe { crate::kernel32::ms_string(name) };
        if !text.is_empty() {
            rt::log(format_args!("CreateEventA({text:?}) -> 0x{handle:X}"));
        }
        handle
    }
}

/// `SetEvent` — signal an event.
pub extern "win64" fn SetEvent(handle: usize) -> i32 {
    #[cfg(windows)]
    {
        return unsafe { host_set_event(handle as *mut std::ffi::c_void) };
    }
    #[cfg(not(windows))]
    match with_object(handle, |object| match object {
        KernelObject::Event { signaled, .. } => {
            *signaled = true;
            1
        }
        _ => 0,
    }) {
        Some(result) => result,
        None => {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            0
        }
    }
}

/// `ResetEvent` — clear an event.
pub extern "win64" fn ResetEvent(handle: usize) -> i32 {
    #[cfg(windows)]
    {
        return unsafe { host_reset_event(handle as *mut std::ffi::c_void) };
    }
    #[cfg(not(windows))]
    match with_object(handle, |object| match object {
        KernelObject::Event { signaled, .. } => {
            *signaled = false;
            1
        }
        _ => 0,
    }) {
        Some(result) => result,
        None => {
            rt::set_guest_last_error(6);
            0
        }
    }
}

/// `CreateMutexA` / `CreateMutexW` — phase 1: the guest owns every mutex.
pub unsafe extern "win64" fn CreateMutexW(
    _security: *const u8,
    initial_owner: i32,
    name: *const u16,
) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe { host_create_mutex_w(_security, initial_owner, name) });
    }
    #[cfg(not(windows))]
    {
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(
            handle,
            KernelObject::Mutex {
                owned: initial_owner != 0,
            },
        );
        let text = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
        if !text.is_empty() {
            rt::log(format_args!("CreateMutexW({text:?}) -> 0x{handle:X}"));
        }
        handle
    }
}

/// `CreateMutexA` — narrow form.
pub unsafe extern "win64" fn CreateMutexA(
    _security: *const u8,
    initial_owner: i32,
    name: *const u8,
) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe { host_create_mutex_a(_security, initial_owner, name) });
    }
    #[cfg(not(windows))]
    {
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(
            handle,
            KernelObject::Mutex {
                owned: initial_owner != 0,
            },
        );
        let text = unsafe { crate::kernel32::ms_string(name) };
        if !text.is_empty() {
            rt::log(format_args!("CreateMutexA({text:?}) -> 0x{handle:X}"));
        }
        handle
    }
}

/// `ReleaseMutex` — the guest always owns the mutex it releases.
pub extern "win64" fn ReleaseMutex(handle: usize) -> i32 {
    #[cfg(windows)]
    {
        return unsafe { host_release_mutex(handle as *mut std::ffi::c_void) };
    }
    #[cfg(not(windows))]
    match with_object(handle, |object| match object {
        KernelObject::Mutex { owned } => {
            *owned = false;
            1
        }
        _ => 0,
    }) {
        Some(result) => result,
        None => {
            rt::set_guest_last_error(6);
            0
        }
    }
}

/// `CreateWaitableTimerExW` — a timer object.
///
/// `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` (0x2) is the flag winit passes;
/// mead's timer precision equals the host sleep precision either way.
pub unsafe extern "win64" fn CreateWaitableTimerExW(
    _security: *const u8,
    name: *const u16,
    _flags: u32,
    _access: u32,
) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe {
            host_create_waitable_timer_ex_w(_security, name, _flags, _access)
        });
    }
    #[cfg(not(windows))]
    {
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(
            handle,
            KernelObject::Timer {
                due: None,
                period_ms: 0,
            },
        );
        let text = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
        if !text.is_empty() {
            rt::log(format_args!(
                "CreateWaitableTimerExW({text:?}) -> 0x{handle:X}"
            ));
        }
        handle
    }
}

/// `CreateWaitableTimerW` — the classic form.
pub unsafe extern "win64" fn CreateWaitableTimerW(
    _security: *const u8,
    manual_reset: i32,
    name: *const u16,
) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe {
            host_create_waitable_timer_w(_security, manual_reset, name)
        });
    }
    #[cfg(not(windows))]
    {
        let _ = manual_reset;
        unsafe { CreateWaitableTimerExW(_security, name, 0, 0x1F0003) }
    }
}

/// `SetWaitableTimer` — arm a timer.
///
/// `due_time` is in 100 ns ticks: negative means relative to now, positive
/// means absolute (Windows epoch). `period_ms` repeats the timer.
pub unsafe extern "win64" fn SetWaitableTimer(
    handle: usize,
    due_time: *const i64,
    period_ms: u32,
    completion: usize,
    _arg: *mut u8,
    _resume: i32,
) -> i32 {
    #[cfg(windows)]
    {
        return unsafe {
            host_set_waitable_timer(
                handle as *mut std::ffi::c_void,
                due_time,
                period_ms as i32,
                completion,
                _arg,
                _resume,
            )
        };
    }
    #[cfg(not(windows))]
    {
        if due_time.is_null() {
            rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
            return 0;
        }
        if completion != 0 {
            rt::log(format_args!(
                "SetWaitableTimer(completion=0x{completion:X}) APCs are not delivered in phase 1"
            ));
        }
        let due_ticks = unsafe { *due_time };
        let due = if due_ticks < 0 {
            // Relative: now + |ticks| * 100 ns.
            let delay = Duration::from_nanos((due_ticks.unsigned_abs()) * 100);
            Instant::now() + delay
        } else {
            // Absolute Windows epoch ticks; treat distant absolutes as "now".
            Instant::now()
        };
        let updated = with_object(handle, |object| match object {
            KernelObject::Timer {
                due: slot,
                period_ms: slot_period,
            } => {
                *slot = Some(due);
                *slot_period = period_ms;
                1
            }
            _ => 0,
        });
        match updated {
            Some(1) => {
                rt::log(format_args!(
                "SetWaitableTimer(handle 0x{handle:X}) due in {delay_ms:?} ms, period={period_ms}",
                delay_ms = (due - Instant::now()).as_millis()
            ));
                1
            }
            _ => {
                rt::set_guest_last_error(6);
                0
            }
        }
    }
}

/// `CancelWaitableTimer` — disarm a timer.
pub extern "win64" fn CancelWaitableTimer(handle: usize) -> i32 {
    #[cfg(windows)]
    {
        return unsafe { host_cancel_waitable_timer(handle as *mut std::ffi::c_void) };
    }
    #[cfg(not(windows))]
    match with_object(handle, |object| match object {
        KernelObject::Timer { due, period_ms } => {
            *due = None;
            *period_ms = 0;
            1
        }
        _ => 0,
    }) {
        Some(1) => 1,
        _ => {
            rt::set_guest_last_error(6);
            0
        }
    }
}

/// Is the object signaled right now?
#[cfg(not(windows))]
fn signaled(object: &KernelObject) -> bool {
    match object {
        KernelObject::Event { signaled, .. } => *signaled,
        // Phase 1: the guest thread always owns mutexes, so waiting succeeds.
        KernelObject::Mutex { .. } => true,
        KernelObject::Timer { due, .. } => match due {
            Some(due) => *due <= Instant::now(),
            None => false,
        },
    }
}

/// The remaining time until a timer fires, if armed.
#[cfg(not(windows))]
fn timer_remaining(object: &KernelObject) -> Option<Duration> {
    match object {
        KernelObject::Timer { due, period_ms } => {
            let due = (*due)?;
            let remaining = due.saturating_duration_since(Instant::now());
            if *period_ms == 0 {
                Some(remaining)
            } else {
                // Repeating timers fire from `due` onward every period.
                let period = Duration::from_millis(u64::from((*period_ms).max(1)));
                Some(Duration::from_millis(
                    remaining.as_millis() as u64 % period.as_millis() as u64,
                ))
            }
        }
        _ => None,
    }
}

/// Consume the signaled state the way Windows does: an auto-reset event
/// clears when its wait succeeds; manual-reset events and mutexes stay.
#[cfg(not(windows))]
fn consume_signal(object: &mut KernelObject) -> bool {
    match object {
        KernelObject::Event {
            manual_reset,
            signaled,
        } => {
            let was_signaled = *signaled;
            if was_signaled && !*manual_reset {
                *signaled = false;
            }
            was_signaled
        }
        _ => signaled(object),
    }
}

/// Wait on one object: sleep only as long as the object requires.
///
/// Returns `WAIT_OBJECT_0` when signaled, `WAIT_TIMEOUT` after sleeping, or
/// `WAIT_FAILED` for an unknown handle. An armed timer's own due time bounds
/// the sleep (it *will* fire), so the safety cap only applies to objects that
/// cannot self-wake — events and mutexes, where a single-threaded guest would
/// otherwise hang forever.
#[cfg(not(windows))]
pub fn wait_single(handle: usize, timeout_ms: u32) -> u32 {
    let probe = with_object(handle, |object| {
        let is_signaled = consume_signal(object);
        (is_signaled, timer_remaining(object))
    });
    let (is_signaled, timer_wake) = match probe {
        Some(pair) => pair,
        None => {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            return WAIT_FAILED;
        }
    };
    if is_signaled {
        return WAIT_OBJECT_0;
    }
    let timeout = if timeout_ms == WAIT_INFINITE {
        None
    } else {
        Some(Duration::from_millis(u64::from(timeout_ms)))
    };
    let sleep_for = match (timer_wake, timeout) {
        // The timer fires on its own; respect the caller's timeout if finite.
        (Some(remaining), Some(timeout)) => remaining.min(timeout),
        (Some(remaining), None) => remaining,
        // No self-wake: sleep the capped slice so the loop stays responsive.
        (None, Some(timeout)) => timeout.min(MAX_UNSIGNALED_SLEEP),
        (None, None) => MAX_UNSIGNALED_SLEEP,
    };
    if sleep_for > Duration::ZERO {
        std::thread::sleep(sleep_for);
    }
    // The object may have been signaled or fired while sleeping; consume it.
    let still = with_object(handle, |object| {
        let fired = consume_signal(object);
        (fired, timer_remaining(object))
    })
    .unwrap_or((false, None));
    if still.0 {
        WAIT_OBJECT_0
    } else {
        WAIT_TIMEOUT
    }
}

/// `WaitForSingleObject` — wait on one handle.
pub extern "win64" fn WaitForSingleObject(handle: usize, timeout_ms: u32) -> u32 {
    #[cfg(windows)]
    {
        return unsafe { host_wait_for_single_object(handle as *mut std::ffi::c_void, timeout_ms) };
    }
    #[cfg(not(windows))]
    {
        let result = wait_single(handle, timeout_ms);
        rt::log(format_args!(
            "WaitForSingleObject(handle 0x{handle:X}, {timeout_ms} ms) -> 0x{result:X}"
        ));
        result
    }
}

/// `WaitForSingleObjectEx` — alertable waits ignore APCs in phase 1.
pub extern "win64" fn WaitForSingleObjectEx(
    handle: usize,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    #[cfg(windows)]
    {
        return unsafe {
            host_wait_for_single_object_ex(handle as *mut std::ffi::c_void, timeout_ms, _alertable)
        };
    }
    #[cfg(not(windows))]
    {
        WaitForSingleObject(handle, timeout_ms)
    }
}

/// `WaitForMultipleObjects` — the first signaled handle wins (phase 1).
///
/// `wait_all` is accepted but only "any" behavior is implemented: correct for
/// the common single-object-with-timer pattern, a documented simplification
/// otherwise.
pub unsafe extern "win64" fn WaitForMultipleObjects(
    count: u32,
    handles: *const usize,
    wait_all: i32,
    timeout_ms: u32,
) -> u32 {
    #[cfg(windows)]
    {
        return unsafe {
            host_wait_for_multiple_objects(
                count,
                handles.cast::<*mut std::ffi::c_void>(),
                wait_all,
                timeout_ms,
            )
        };
    }
    #[cfg(not(windows))]
    {
        if count == 0 || handles.is_null() {
            rt::set_guest_last_error(87);
            return WAIT_FAILED;
        }
        let _ = wait_all;
        let list = unsafe { std::slice::from_raw_parts(handles, count as usize) };
        for (index, &handle) in list.iter().enumerate() {
            if wait_single(handle, 0) == WAIT_OBJECT_0 {
                return WAIT_OBJECT_0 + index as u32;
            }
        }
        // Nothing signaled: sleep the capped remainder like a single wait.
        let limit = if timeout_ms == WAIT_INFINITE {
            MAX_UNSIGNALED_SLEEP
        } else {
            Duration::from_millis(u64::from(timeout_ms)).min(MAX_UNSIGNALED_SLEEP)
        };
        if limit > Duration::ZERO {
            std::thread::sleep(limit);
        }
        for (index, &handle) in list.iter().enumerate() {
            if wait_single(handle, 0) == WAIT_OBJECT_0 {
                return WAIT_OBJECT_0 + index as u32;
            }
        }
        WAIT_TIMEOUT
    }
}

/// `MsgWaitForMultipleObjectsEx` — winit's pacing primitive.
///
/// With a timer handle present, sleeps until the timer fires (or the timeout
/// expires) and returns `WAIT_OBJECT_0`; the timeout-only path returns
/// `WAIT_TIMEOUT`. Input wake masks are not backed by message sources yet.
pub unsafe extern "win64" fn MsgWaitForMultipleObjectsEx(
    count: u32,
    handles: *const usize,
    timeout_ms: u32,
    _wake_mask: u32,
    _flags: u32,
) -> u32 {
    #[cfg(windows)]
    {
        return unsafe {
            host_msg_wait_for_multiple_objects_ex(
                count,
                handles.cast::<*mut std::ffi::c_void>(),
                timeout_ms,
                _wake_mask,
                _flags,
            )
        };
    }
    #[cfg(not(windows))]
    {
        if count != 0 && !handles.is_null() {
            let list = unsafe { std::slice::from_raw_parts(handles, count as usize) };
            for (index, &handle) in list.iter().enumerate() {
                let result = wait_single(handle, timeout_ms);
                if result == WAIT_OBJECT_0 {
                    return WAIT_OBJECT_0 + index as u32;
                }
            }
            return WAIT_TIMEOUT;
        }
        // No handles: bounded sleep so a ControlFlow::Wait loop stays responsive.
        if timeout_ms != 0 {
            let limit = if timeout_ms == WAIT_INFINITE {
                MAX_UNSIGNALED_SLEEP
            } else {
                Duration::from_millis(u64::from(timeout_ms)).min(MAX_UNSIGNALED_SLEEP)
            };
            std::thread::sleep(limit);
        }
        WAIT_TIMEOUT
    }
}

pub extern "win64" fn AcquireSRWLockExclusive(_lock: *mut usize) {}
pub extern "win64" fn ReleaseSRWLockExclusive(_lock: *mut usize) {}
pub extern "win64" fn AcquireSRWLockShared(_lock: *mut usize) {}
pub extern "win64" fn ReleaseSRWLockShared(_lock: *mut usize) {}
pub extern "win64" fn TryAcquireSRWLockExclusive(_lock: *mut usize) -> u8 {
    1
}

pub unsafe extern "win64" fn InitOnceBeginInitialize(
    init_once: *mut usize,
    flags: u32,
    pending: *mut i32,
    context: *mut usize,
) -> i32 {
    if init_once.is_null() {
        return 0;
    }
    let val = init_once.read();
    if (val & 3) == 2 {
        if !pending.is_null() {
            pending.write(0);
        }
        if !context.is_null() {
            context.write(val & !3);
        }
        return 1;
    }
    if flags & 1 != 0 {
        // INIT_ONCE_CHECK_ONLY
        return 0;
    }
    if !pending.is_null() {
        pending.write(1);
    }
    1
}

pub unsafe extern "win64" fn InitOnceComplete(
    init_once: *mut usize,
    _flags: u32,
    context: usize,
) -> i32 {
    if !init_once.is_null() {
        init_once.write((context & !3) | 2);
    }
    1
}

pub unsafe extern "win64" fn CreateEventExW(
    security: *const u8,
    name: *const u16,
    flags: u32,
    _desired_access: u32,
) -> usize {
    let manual_reset = (flags & 0x0000_0001) as i32;
    let initial_state = ((flags & 0x0000_0002) != 0) as i32;
    CreateEventW(security, manual_reset, initial_state, name)
}

pub unsafe extern "win64" fn CreateMutexExW(
    security: *const u8,
    name: *const u16,
    flags: u32,
    _desired_access: u32,
) -> usize {
    let initial_owner = (flags & 0x0000_0001) as i32;
    CreateMutexW(security, initial_owner, name)
}

pub unsafe extern "win64" fn CreateSemaphoreW(
    security: *const u8,
    initial_count: i32,
    maximum_count: i32,
    name: *const u16,
) -> usize {
    CreateSemaphoreExW(security, initial_count, maximum_count, name, 0, 0)
}

pub unsafe extern "win64" fn CreateSemaphoreExW(
    security: *const u8,
    initial_count: i32,
    _maximum_count: i32,
    name: *const u16,
    _flags: u32,
    _desired_access: u32,
) -> usize {
    CreateEventW(security, 1, (initial_count > 0) as i32, name)
}

pub unsafe extern "win64" fn OpenSemaphoreW(
    _desired_access: u32,
    _inherit_handle: i32,
    name: *const u16,
) -> usize {
    CreateEventW(std::ptr::null(), 1, 1, name)
}

pub unsafe extern "win64" fn ReleaseSemaphore(
    handle: usize,
    _release_count: i32,
    previous_count: *mut i32,
) -> i32 {
    if !previous_count.is_null() {
        previous_count.write(0);
    }
    SetEvent(handle)
}
