//! Kernel wait objects: events, mutexes, waitable timers.
//!
//! Windows cfg branches return directly through native host APIs, while the
//! synthetic object paths compile only for non-Windows hosts.
#![allow(clippy::needless_return)]

#[cfg(not(windows))]
use std::time::{Duration, Instant};

use mead_rt as rt;

#[cfg(target_os = "linux")]
mod named_event;
#[cfg(target_os = "linux")]
mod object_changes;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod mutex_futex;
#[cfg(target_os = "linux")]
pub(crate) use object_changes::ObjectWaitFiles;
#[cfg(target_os = "linux")]
mod named_semaphore;
#[cfg(target_os = "linux")]
mod shared_event;
#[cfg(target_os = "linux")]
mod shared_mutex;
#[cfg(target_os = "linux")]
pub(crate) mod io_completion;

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
    #[link_name = "CreateEventExW"]
    fn host_create_event_ex_w(
        security: *const u8, name: *const u16, flags: u32, desired_access: u32,
    ) -> *mut std::ffi::c_void;
    #[link_name = "OpenEventW"]
    fn host_open_event_w(access: u32, inherit: i32, name: *const u16) -> *mut std::ffi::c_void;
    #[link_name = "CreateSemaphoreExW"]
    fn host_create_semaphore(
        security: *const u8,
        initial_count: i32,
        maximum_count: i32,
        name: *const u16,
        flags: u32,
        access: u32,
    ) -> *mut std::ffi::c_void;
    #[link_name = "OpenSemaphoreW"]
    fn host_open_semaphore(
        access: u32, inherit: i32, name: *const u16,
    ) -> *mut std::ffi::c_void;
    #[link_name = "ReleaseSemaphore"]
    fn host_release_semaphore(
        handle: *mut std::ffi::c_void, count: i32, previous: *mut i32,
    ) -> i32;
    #[link_name = "CreateMutexExW"]
    fn host_create_mutex_ex_w(
        security: *const u8, name: *const u16, flags: u32, access: u32,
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
    #[link_name = "OpenMutexW"]
    fn host_open_mutex_w(access: u32, inherit: i32, name: *const u16) -> *mut std::ffi::c_void;
    #[link_name = "OpenMutexA"]
    fn host_open_mutex_a(access: u32, inherit: i32, name: *const u8) -> *mut std::ffi::c_void;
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
    #[link_name = "SignalObjectAndWait"]
    fn host_signal_object_and_wait(
        signal: *mut std::ffi::c_void,
        wait: *mut std::ffi::c_void,
        timeout_ms: u32,
        alertable: i32,
    ) -> u32;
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
    #[link_name = "WaitForMultipleObjectsEx"]
    fn host_wait_for_multiple_objects_ex(
        count: u32,
        handles: *const *mut std::ffi::c_void,
        wait_all: i32,
        timeout_ms: u32,
        alertable: i32,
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
    if OBJECTS.lock().unwrap().close(handle) {
        #[cfg(not(target_os = "linux"))]
        OBJECT_CHANGED.notify_all();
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
/// not a guest service). Other hosts wait for a wake or timeout.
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
    #[cfg(all(target_os = "linux", debug_assertions))]
    let _span = (milliseconds != 0).then(|| {
        crate::hang_trace::Span::begin(
            "WaitOnAddress",
            format_args!("address={address:p} size={address_size} timeout_ms={milliseconds}"),
        )
    });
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
        let result = loop {
            let Some(current) = (unsafe { address_value(address, address_size) }) else {
                rt::set_guest_last_error(87);
                break 0;
            };
            if current != expected {
                break 1;
            }
            let remaining = timeout.map(|timeout| timeout.saturating_sub(start.elapsed()));
            if remaining == Some(Duration::ZERO) {
                rt::set_guest_last_error(1460); // ERROR_TIMEOUT
                break 0;
            }
            match remaining {
                None => {
                    guard = condition.wait(guard).unwrap();
                    break 1;
                }
                Some(wait) => {
                    let (next, wake) = condition.wait_timeout(guard, wait).unwrap();
                    guard = next;
                    if !wake.timed_out() {
                        break 1;
                    }
                }
            }
        };
        drop(guard);
        let mut waiters = ADDRESS_WAITERS.lock().unwrap();
        if std::sync::Arc::strong_count(&waiter) == 2 {
            waiters.remove(&(address as usize));
        }
        drop(waiter);
        result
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
    {
        let _guard = waiter.0.lock().unwrap();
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
    {
        let _guard = waiter.0.lock().unwrap();
        waiter.1.notify_all();
    }
}

/// The waitable kernel objects mead tracks.
#[cfg(not(windows))]
enum KernelObject {
    /// An event with a signaled flag and manual/auto reset mode.
    Event { manual_reset: bool, signaled: bool },
    #[cfg(target_os = "linux")]
    NamedEvent(named_event::Event),
    #[cfg(target_os = "linux")]
    SharedEvent(std::sync::Arc<shared_event::Event>),
    #[cfg(target_os = "linux")]
    SharedMutex(shared_mutex::Mutex),
    Semaphore { count: i32, maximum: i32 },
    #[cfg(target_os = "linux")]
    NamedSemaphore(named_semaphore::Semaphore),
    /// A mutex; phase 1 treats the guest thread as the only owner.
    #[cfg(not(target_os = "linux"))]
    Mutex {
        name: Option<String>,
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

#[cfg(all(target_os = "linux", debug_assertions))]
impl KernelObject {
    fn trace_state(&self) -> String {
        match self {
            Self::Event { manual_reset, signaled } => format!("event(manual={manual_reset},signaled={signaled})"),
            Self::NamedEvent(_) => "named_event".into(),
            Self::SharedEvent(_) => "shared_event".into(),
            Self::SharedMutex(_) => "mutex".into(),
            Self::Semaphore { count, maximum } => format!("semaphore(count={count},max={maximum})"),
            Self::NamedSemaphore(_) => "named_semaphore".into(),
            Self::Timer { due, .. } => format!("timer(armed={})", due.is_some()),
        }
    }
}

/// Each handle refers to an object ID, which is retained until its last handle closes.
#[cfg(not(windows))]
#[derive(Default)]
struct ObjectTable {
    handles: std::collections::HashMap<usize, usize>,
    objects: std::collections::HashMap<usize, (KernelObject, usize)>,
    #[cfg(target_os = "linux")]
    wakes: std::collections::HashMap<usize, Vec<std::sync::Weak<crate::user32::linux_message_wait::ObjectWake>>>,
}

#[cfg(not(windows))]
impl ObjectTable {
    fn insert(&mut self, handle: usize, object: KernelObject) {
        self.handles.insert(handle, handle);
        self.objects.insert(handle, (object, 1));
    }

    fn close(&mut self, handle: usize) -> bool {
        let Some(id) = self.handles.remove(&handle) else { return false };
        let (object, count) = self.objects.get_mut(&id).unwrap();
        #[cfg(target_os = "linux")]
        if let KernelObject::SharedEvent(event) = object {
            event.handle_closed();
        }
        let _ = object;
        *count -= 1;
        let last = *count == 0;
        #[cfg(target_os = "linux")]
        self.notify(id);
        if last {
            self.objects.remove(&id);
            #[cfg(target_os = "linux")]
            self.wakes.remove(&id);
        }
        true
    }

    #[cfg(target_os = "linux")]
    fn subscribe(
        &mut self, handles: &[usize], wake: &std::sync::Arc<crate::user32::linux_message_wait::ObjectWake>,
    ) {
        let weak = std::sync::Arc::downgrade(wake);
        for id in handles.iter().filter_map(|handle| self.handles.get(handle)) {
            let list = self.wakes.entry(*id).or_default();
            list.retain(|entry| entry.strong_count() != 0);
            if !list.iter().any(|entry| entry.ptr_eq(&weak)) {
                list.push(weak.clone());
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn notify(&mut self, id: usize) {
        if let Some(list) = self.wakes.get_mut(&id) {
            list.retain(|entry| {
                if let Some(wake) = entry.upgrade() {
                    wake.signal();
                    true
                } else {
                    false
                }
            });
        }
    }

    fn get(&self, handle: &usize) -> Option<&KernelObject> {
        let id = self.handles.get(handle)?;
        self.objects.get(id).map(|(object, _)| object)
    }

    fn get_mut(&mut self, handle: &usize) -> Option<&mut KernelObject> {
        let id = self.handles.get(handle)?;
        self.objects.get_mut(id).map(|(object, _)| object)
    }
}

#[cfg(not(windows))]
static OBJECTS: std::sync::LazyLock<std::sync::Mutex<ObjectTable>> =
    std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "linux")]
pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(OBJECTS.lock().unwrap().handles.keys().copied());
}

#[cfg(target_os = "linux")]
pub(crate) fn contains_handle(handle: usize) -> bool {
    OBJECTS.lock().unwrap().handles.contains_key(&handle)
}

#[cfg(target_os = "linux")]
pub(crate) mod registered_wait;

#[cfg(target_os = "linux")]
pub(crate) fn duplicate_event_for_signal(handle: usize) -> Result<usize, u32> {
    let mut table = OBJECTS.lock().unwrap();
    let id = *table.handles.get(&handle).ok_or(6u32)?;
    let (object, references) = table.objects.get_mut(&id).ok_or(6u32)?;
    match object {
        KernelObject::Event { .. } => {}
        KernelObject::NamedEvent(event) if event.access & shared_event::MODIFY != 0 => {}
        KernelObject::NamedEvent(_) => return Err(5),
        KernelObject::SharedEvent(event) if event.access & shared_event::MODIFY != 0 => {}
        KernelObject::SharedEvent(_) => return Err(5),
        _ => return Err(6),
    }
    *references += 1;
    let duplicate = next_handle();
    table.handles.insert(duplicate, id);
    Ok(duplicate)
}

#[cfg(target_os = "linux")]
pub(crate) fn duplicate_sync_handle(handle: usize) -> Option<usize> {
    let mut table = OBJECTS.lock().unwrap();
    let id = *table.handles.get(&handle)?;
    let duplicate = next_handle();
    table.objects.get_mut(&id)?.1 += 1;
    table.handles.insert(duplicate, id);
    #[cfg(debug_assertions)]
    crate::hang_trace::event(format_args!(
        "DuplicateHandle source={handle:#x} handle={duplicate:#x} object_id={id:#x}"
    ));
    Some(duplicate)
}

#[cfg(target_os = "linux")]
pub(crate) fn export_event(
    handle: usize, access: u32, same_access: bool,
) -> Result<(std::os::fd::OwnedFd, u32), u32> {
    let mut table = OBJECTS.lock().unwrap();
    let id = *table.handles.get(&handle).ok_or(6u32)?;
    if !same_access && access & !shared_event::EVENT_RIGHTS != 0 {
        return Err(5);
    }
    let object = &mut table.objects.get_mut(&id).ok_or(6u32)?.0;
    if let KernelObject::Event { manual_reset, signaled } = object {
        let event = shared_event::Event::create(*manual_reset, *signaled)
            .map_err(|error| crate::storage::file_error(&error))?;
        *object = KernelObject::SharedEvent(std::sync::Arc::new(event));
        object_changes::event_exported();
        table.notify(id);
    }
    let object = table.get_mut(&handle).ok_or(6u32)?;
    let KernelObject::SharedEvent(event) = object else { return Err(50) };
    let access = if same_access { event.access } else { access };
    if access & !event.access != 0 {
        return Err(5);
    }
    let fd = event.export().map_err(|error| crate::storage::file_error(&error))?;
    Ok((fd, access))
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_event(fd: std::os::fd::OwnedFd, access: u32) -> std::io::Result<usize> {
    let event = shared_event::Event::restore(fd, access)?;
    let handle = next_handle();
    OBJECTS.lock().unwrap().insert(handle, KernelObject::SharedEvent(std::sync::Arc::new(event)));
    Ok(handle)
}

#[cfg(target_os = "linux")]
pub(crate) fn export_mutex(
    handle: usize, access: u32, same_access: bool,
) -> Result<(std::os::fd::OwnedFd, u32), u32> {
    let table = OBJECTS.lock().unwrap();
    let Some(KernelObject::SharedMutex(mutex)) = table.get(&handle) else { return Err(50) };
    let access = if same_access { mutex.access } else { access };
    if access & !mutex.access != 0 {
        return Err(5);
    }
    let fd = mutex.export().map_err(|error| crate::storage::file_error(&error))?;
    Ok((fd, access))
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_mutex(fd: std::os::fd::OwnedFd, access: u32) -> std::io::Result<usize> {
    let mutex = shared_mutex::Mutex::restore(fd, access)?;
    let handle = next_handle();
    OBJECTS.lock().unwrap().insert(handle, KernelObject::SharedMutex(mutex));
    Ok(handle)
}

#[cfg(not(any(windows, target_os = "linux")))]
static OBJECT_CHANGED: std::sync::Condvar = std::sync::Condvar::new();

#[cfg(target_os = "linux")]
pub(crate) fn subscribe_object_wait(
    handles: &[usize], waiter: &crate::user32::linux_message_wait::Waiter,
) -> std::sync::Arc<crate::user32::linux_message_wait::ObjectWake> {
    let wake = waiter.object_wake();
    OBJECTS.lock().unwrap().subscribe(handles, &wake);
    wake
}

#[cfg(not(windows))]
fn notify_object_changed(_handle: usize) {
    #[cfg(not(target_os = "linux"))]
    OBJECT_CHANGED.notify_all();
    #[cfg(target_os = "linux")]
    {
        let mut table = OBJECTS.lock().unwrap();
        if let Some(id) = table.handles.get(&_handle).copied() {
            table.notify(id);
        }
    }
}

#[cfg(not(windows))]
fn next_handle() -> usize {
    use std::sync::atomic::Ordering;
    static NEXT: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(OBJECT_HANDLE_BASE);
    // OVERLAPPED.hEvent uses the low bit as a flag.
    NEXT.fetch_add(4, Ordering::SeqCst)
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
        #[cfg(target_os = "linux")]
        if let Some(name) = (unsafe { rt::wide_to_string(name) }).filter(|name| !name.is_empty()) {
            return named_event_handle(&name, Some((manual_reset != 0, initial_state != 0)), shared_event::EVENT_RIGHTS);
        }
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
            rt::log!(format_args!("CreateEventW({text:?}) -> 0x{handle:X}"));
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
        #[cfg(target_os = "linux")]
        if !name.is_null() {
            let name = unsafe { crate::kernel32::ms_string(name) };
            if !name.is_empty() {
                return named_event_handle(&name, Some((manual_reset != 0, initial_state != 0)), shared_event::EVENT_RIGHTS);
            }
        }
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
            rt::log!(format_args!("CreateEventA({text:?}) -> 0x{handle:X}"));
        }
        handle
    }
}

#[cfg(target_os = "linux")]
fn event_access(access: u32) -> u32 {
    if access & 0x1000_0000 != 0 { shared_event::EVENT_RIGHTS } else { access }
}

#[cfg(target_os = "linux")]
fn named_event_handle(name: &str, initial: Option<(bool, bool)>, access: u32) -> usize {
    match named_event::Event::open(name, initial, event_access(access)) {
        Ok((event, created)) => {
            let handle = next_handle();
            OBJECTS.lock().unwrap().insert(handle, KernelObject::NamedEvent(event));
            rt::set_guest_last_error(if initial.is_some() && !created { 183 } else { 0 });
            handle
        }
        Err(error) => {
            rt::set_guest_last_error(crate::storage::file_error(&error));
            0
        }
    }
}

pub unsafe extern "win64" fn OpenEventW(_access: u32, _inherit: i32, name: *const u16) -> usize {
    #[cfg(windows)]
    return track_native_handle(unsafe { host_open_event_w(_access, _inherit, name) });
    #[cfg(target_os = "linux")]
    {
        let Some(name) = (unsafe { rt::wide_to_string(name) }) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        named_event_handle(&name, None, _access)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        rt::set_guest_last_error(2);
        0
    }
}

pub unsafe extern "win64" fn OpenEventA(access: u32, inherit: i32, name: *const u8) -> usize {
    let Ok(wide) = (unsafe { wide_object_name(name) }) else { return 0 };
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    unsafe { OpenEventW(access, inherit, name) }
}

#[cfg(not(windows))]
fn set_event_state(object: &mut KernelObject, state: bool) -> Result<bool, u32> {
    match object {
        KernelObject::Event { signaled, .. } => Ok(std::mem::replace(signaled, state)),
        #[cfg(target_os = "linux")]
        KernelObject::NamedEvent(event) if event.access & shared_event::MODIFY != 0 => {
            event.set(state).map_err(|_| 31)
        }
        #[cfg(target_os = "linux")]
        KernelObject::NamedEvent(_) => Err(5),
        #[cfg(target_os = "linux")]
        KernelObject::SharedEvent(event) => event.set(state),
        _ => Err(6), // ERROR_INVALID_HANDLE
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn query_event(handle: usize) -> Result<(bool, bool), i32> {
    let objects = OBJECTS.lock().unwrap();
    match objects.get(&handle) {
        Some(KernelObject::Event { manual_reset, signaled }) => Ok((*manual_reset, *signaled)),
        Some(KernelObject::NamedEvent(event)) if event.access & shared_event::QUERY != 0 => {
            event.snapshot().map_err(|_| 0xc000_0001u32 as i32)
        }
        Some(KernelObject::NamedEvent(_)) => Err(0xc000_0022u32 as i32),
        Some(KernelObject::SharedEvent(event)) if event.access & shared_event::QUERY != 0 => {
            Ok(event.snapshot())
        }
        Some(KernelObject::SharedEvent(_)) => Err(0xc000_0022u32 as i32), // STATUS_ACCESS_DENIED
        Some(_) => Err(0xc000_0024u32 as i32), // STATUS_OBJECT_TYPE_MISMATCH
        None => Err(0xc000_0008u32 as i32), // STATUS_INVALID_HANDLE
    }
}

#[cfg(not(windows))]
pub(crate) fn update_event(handle: usize, state: bool) -> Result<bool, u32> {
    #[cfg(all(target_os = "linux", debug_assertions))]
    let _trace = crate::hang_trace::Span::begin(
        "UpdateEvent",
        format_args!("handle={handle:#x} signaled={state}"),
    );
    let mut objects = OBJECTS.lock().unwrap();
    let previous = set_event_state(objects.get_mut(&handle).ok_or(6u32)?, state)?;
    if state && !previous {
        #[cfg(target_os = "linux")]
        if let Some(id) = objects.handles.get(&handle).copied() {
            objects.notify(id);
        }
        #[cfg(not(target_os = "linux"))]
        notify_object_changed(handle);
    }
    Ok(previous)
}

#[cfg(not(windows))]
fn update_event_win32(handle: usize, state: bool) -> i32 {
    match update_event(handle, state) {
        Ok(_) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

/// Signal an event.
pub extern "win64" fn SetEvent(handle: usize) -> i32 {
    #[cfg(windows)]
    return unsafe { host_set_event(handle as *mut std::ffi::c_void) };
    #[cfg(not(windows))]
    update_event_win32(handle, true)
}

/// Clear an event.
pub extern "win64" fn ResetEvent(handle: usize) -> i32 {
    #[cfg(windows)]
    return unsafe { host_reset_event(handle as *mut std::ffi::c_void) };
    #[cfg(not(windows))]
    update_event_win32(handle, false)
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
    create_mutex(initial_owner, unsafe { rt::wide_to_string(name) }, 0x001f_0003)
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
    create_mutex(initial_owner, Some(unsafe { crate::kernel32::ms_string(name) }), 0x001f_0003)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn open_mutex(table: &mut ObjectTable, name: &str) -> Option<usize> {
    let (&id, (_, count)) = table.objects.iter_mut().find(|(_, (object, _))| {
        matches!(object, KernelObject::Mutex { name: Some(existing), .. } if existing == name)
    })?;
    let handle = next_handle();
    *count += 1;
    table.handles.insert(handle, id);
    Some(handle)
}

#[cfg(not(windows))]
fn create_mutex(initial_owner: i32, name: Option<String>, _access: u32) -> usize {
    let name = name.filter(|name| !name.is_empty());
    #[cfg(target_os = "linux")]
    {
        return linux_mutex_handle(name.as_deref(), Some(initial_owner != 0), _access);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut table = OBJECTS.lock().unwrap();
        if let Some(handle) = name.as_deref().and_then(|name| open_mutex(&mut table, name)) {
            rt::set_guest_last_error(183);
            return handle;
        }
        let handle = next_handle();
        table.insert(handle, KernelObject::Mutex { owned: initial_owner != 0, name });
        rt::set_guest_last_error(0);
        handle
    }
}

#[cfg(not(windows))]
fn open_named_mutex(name: Option<String>, _access: u32) -> usize {
    let Some(name) = name.filter(|name| !name.is_empty()) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    #[cfg(target_os = "linux")]
    return linux_mutex_handle(Some(&name), None, _access);
    #[cfg(not(target_os = "linux"))]
    open_mutex(&mut OBJECTS.lock().unwrap(), &name).unwrap_or_else(|| {
        rt::set_guest_last_error(2);
        0
    })
}

#[cfg(target_os = "linux")]
fn linux_mutex_handle(name: Option<&str>, initial_owner: Option<bool>, access: u32) -> usize {
    let access = if access & 0x1000_0000 != 0 { shared_mutex::RIGHTS } else { access };
    let result = if let Some(name) = name {
        shared_mutex::Mutex::open_named(name, initial_owner, access)
    } else {
        shared_mutex::Mutex::create(initial_owner.unwrap_or(false)).map(|mut mutex| {
            mutex.access = access;
            (mutex, true)
        })
    };
    match result {
        Ok((mutex, created)) => {
            let handle = next_handle();
            OBJECTS.lock().unwrap().insert(handle, KernelObject::SharedMutex(mutex));
            rt::set_guest_last_error(if initial_owner.is_some() && !created { 183 } else { 0 });
            handle
        }
        Err(error) => {
            rt::set_guest_last_error(crate::storage::file_error(&error));
            0
        }
    }
}

pub unsafe extern "win64" fn OpenMutexW(_access: u32, _inherit: i32, name: *const u16) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe { host_open_mutex_w(_access, _inherit, name) });
    }
    #[cfg(not(windows))]
    open_named_mutex(unsafe { rt::wide_to_string(name) }, _access)
}

pub unsafe extern "win64" fn OpenMutexA(_access: u32, _inherit: i32, name: *const u8) -> usize {
    #[cfg(windows)]
    {
        return track_native_handle(unsafe { host_open_mutex_a(_access, _inherit, name) });
    }
    #[cfg(not(windows))]
    open_named_mutex((!name.is_null()).then(|| unsafe { crate::kernel32::ms_string(name) }), _access)
}

#[cfg(target_os = "linux")]
pub(crate) fn release_mutant(handle: usize) -> Result<i32, i32> {
    let result = with_object(handle, |object| match object {
        KernelObject::SharedMutex(mutex) => {
            if mutex.access & 1 == 0 {
                return Err(0xc000_0022u32 as i32); // STATUS_ACCESS_DENIED
            }
            let depth = mutex.owned_depth();
            if depth == 0 || !mutex.release() {
                return Err(0xc000_0046u32 as i32); // STATUS_MUTANT_NOT_OWNED
            }
            Ok(1 - depth as i32)
        }
        _ => Err(0xc000_0024u32 as i32), // STATUS_OBJECT_TYPE_MISMATCH
    }).ok_or(0xc000_0008u32 as i32)?;
    if result.is_ok() {
        notify_object_changed(handle);
    }
    result
}

/// `ReleaseMutex` — the guest always owns the mutex it releases.
pub extern "win64" fn ReleaseMutex(handle: usize) -> i32 {
    #[cfg(windows)]
    {
        return unsafe { host_release_mutex(handle as *mut std::ffi::c_void) };
    }
    #[cfg(not(windows))]
    match with_object(handle, |object| match object {
        #[cfg(not(target_os = "linux"))]
        KernelObject::Mutex { owned, .. } => {
            *owned = false;
            1
        }
        #[cfg(target_os = "linux")]
        KernelObject::SharedMutex(mutex) => {
            if mutex.access & 1 == 0 {
                rt::set_guest_last_error(5);
                0
            } else if mutex.release() {
                1
            } else {
                rt::set_guest_last_error(288); // ERROR_NOT_OWNER
                0
            }
        }
        _ => 0,
    }) {
        Some(1) => {
            notify_object_changed(handle);
            1
        }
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
            rt::log!(format_args!(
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
            rt::log!(format_args!(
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
                notify_object_changed(handle);
                rt::log!(format_args!(
                "SetWaitableTimer(handle 0x{handle:X}) due in {delay_ms:?} ms, period={period_ms}",
                delay_ms = due.saturating_duration_since(Instant::now()).as_millis()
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
        #[cfg(target_os = "linux")]
        KernelObject::NamedEvent(event) => event.signaled(false),
        #[cfg(target_os = "linux")]
        KernelObject::SharedEvent(event) => event.signaled(false),
        #[cfg(target_os = "linux")]
        KernelObject::SharedMutex(_) => false, // Acquired by wait_objects.
        KernelObject::Semaphore { count, .. } => *count > 0,
        #[cfg(target_os = "linux")]
        KernelObject::NamedSemaphore(semaphore) => semaphore.query().is_ok_and(|(count, _)| count > 0),
        // Phase 1: the guest thread always owns mutexes, so waiting succeeds.
        #[cfg(not(target_os = "linux"))]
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
        KernelObject::Timer { due, .. } => {
            Some((*due)?.saturating_duration_since(Instant::now()))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn message_object_delay(handles: &[usize]) -> Option<u64> {
    let objects = OBJECTS.lock().unwrap();
    handles.iter().filter_map(|handle| {
        let object = objects.get(handle)?;
        let remaining = timer_remaining(object)?;
        (!remaining.is_zero()).then(|| remaining.as_nanos().div_ceil(1_000_000) as u64)
    }).min()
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
        #[cfg(target_os = "linux")]
        KernelObject::NamedEvent(event) => event.signaled(true),
        #[cfg(target_os = "linux")]
        KernelObject::SharedEvent(event) => event.signaled(true),
        #[cfg(target_os = "linux")]
        KernelObject::NamedSemaphore(semaphore) => semaphore.take(),
        KernelObject::Semaphore { count, .. } if *count > 0 => {
            *count -= 1;
            true
        }
        _ => signaled(object),
    }
}

/// Wait for objects or an APC. The caller dispatches callbacks using the guest ABI.
#[cfg(not(windows))]
pub fn wait_objects(handles: &[usize], wait_all: bool, timeout_ms: u32, _alertable: bool) -> u32 {
    wait_objects_with_signal(handles, wait_all, timeout_ms, _alertable, None)
}

#[cfg(not(windows))]
fn wait_objects_with_signal(
    handles: &[usize], wait_all: bool, timeout_ms: u32, _alertable: bool, mut signal: Option<usize>,
) -> u32 {
    if handles.is_empty() || handles.len() > 64 {
        rt::set_guest_last_error(87);
        return WAIT_FAILED;
    }
    #[cfg(target_os = "linux")]
    if !handles.iter().copied().all(crate::kernel32::child_thread_can_wait) {
        rt::set_guest_last_error(5); // ERROR_ACCESS_DENIED
        return WAIT_FAILED;
    }
    #[cfg(all(target_os = "linux", debug_assertions))]
    let _span = (timeout_ms != 0).then(|| {
        crate::hang_trace::Span::begin(
            "WaitForObjects",
            format_args!("handles={handles:x?} timeout_ms={timeout_ms} all={wait_all} alertable={_alertable} signal={signal:x?}"),
        )
    });
    let start = Instant::now();
    let timeout = (timeout_ms != WAIT_INFINITE)
        .then(|| Duration::from_millis(u64::from(timeout_ms)));
    let mut objects = OBJECTS.lock().unwrap();
    #[cfg(all(target_os = "linux", debug_assertions))]
    if timeout_ms != 0 && crate::hang_trace::enabled() {
        for handle in handles {
            let state = objects.get(handle).map(KernelObject::trace_state);
            let object_id = objects.handles.get(handle);
            crate::hang_trace::event(format_args!(
                "wait object handle={handle:#x} object_id={object_id:x?} state={state:?}"
            ));
        }
    }
    #[cfg(target_os = "linux")]
    let mut futex_unavailable = false;
    #[cfg(target_os = "linux")]
    let mut file_wait: Option<(
        ObjectWaitFiles, crate::user32::linux_message_wait::Waiter,
        std::sync::Arc<crate::user32::linux_message_wait::ObjectWake>,
    )> = None;
    loop {
        if handles.iter().any(|handle| objects.get(handle).is_none()) {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            return WAIT_FAILED;
        }
        #[cfg(target_os = "linux")]
        if handles.iter().any(|handle| {
            match objects.get(handle) {
                Some(KernelObject::SharedEvent(event)) => event.access & shared_event::WAIT == 0,
                Some(KernelObject::NamedEvent(event)) => event.access & shared_event::WAIT == 0,
                Some(KernelObject::SharedMutex(mutex)) => mutex.access & shared_mutex::WAIT == 0,
                Some(KernelObject::NamedSemaphore(semaphore)) => semaphore.access & 0x0010_0000 == 0,
                _ => false,
            }
        }) {
            rt::set_guest_last_error(5);
            return WAIT_FAILED;
        }
        #[cfg(target_os = "linux")]
        if wait_all && handles.len() > 1 && handles.iter().any(|handle| {
            matches!(objects.get(handle), Some(KernelObject::SharedMutex(_)))
        }) {
            rt::set_guest_last_error(50);
            return WAIT_FAILED;
        }
        #[cfg(target_os = "linux")]
        if let Some((changes, waiter, _)) = &mut file_wait {
            if let Err(error) = changes.refresh_locked(&objects, handles) {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return WAIT_FAILED;
            }
            waiter.clear();
        }
        if let Some(handle) = signal.take() {
            let result = match objects.get_mut(&handle) {
                #[cfg(not(target_os = "linux"))]
                Some(KernelObject::Mutex { owned, .. }) if *owned => {
                    *owned = false;
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                Some(KernelObject::Mutex { .. }) => Err(288),
                #[cfg(target_os = "linux")]
                Some(KernelObject::SharedMutex(mutex)) => {
                    if mutex.access & 1 == 0 {
                        Err(5)
                    } else {
                        mutex.release().then_some(()).ok_or(288)
                    }
                }
                #[cfg(target_os = "linux")]
                Some(KernelObject::NamedSemaphore(semaphore)) => semaphore.release(1).map(|_| ()),
                Some(KernelObject::Semaphore { count, maximum }) if *count < *maximum => {
                    *count += 1;
                    Ok(())
                }
                Some(KernelObject::Semaphore { .. }) => Err(298),
                Some(object) => set_event_state(object, true).map(|_| ()),
                None => Err(6),
            };
            if let Err(error) = result {
                rt::set_guest_last_error(error);
                return WAIT_FAILED;
            }
            #[cfg(target_os = "linux")]
            if let Some(id) = objects.handles.get(&handle).copied() {
                objects.notify(id);
            }
            #[cfg(not(target_os = "linux"))]
            notify_object_changed(handle);
        }
        #[cfg(target_os = "linux")]
        if _alertable && crate::kernel32::linux_apc::has_pending_apc() {
            return 0xc0; // WAIT_IO_COMPLETION
        }
        // Snapshot future deadlines before probing readiness so a timer that
        // becomes due between the two checks cannot lose its wakeup.
        let timer = handles.iter()
            .filter_map(|handle| timer_remaining(objects.get(handle).unwrap()))
            .filter(|remaining| !remaining.is_zero())
            .min();
        if wait_all && handles.len() > 1 {
            if handles.iter().all(|handle| signaled(objects.get(handle).unwrap())) {
                for handle in handles {
                    consume_signal(objects.get_mut(handle).unwrap());
                }
                return WAIT_OBJECT_0;
            }
        } else {
            for (index, handle) in handles.iter().enumerate() {
                let object = objects.get_mut(handle).unwrap();
                #[cfg(target_os = "linux")]
                if let KernelObject::SharedMutex(mutex) = object {
                    if let Some(abandoned) = mutex.acquire() {
                        return if abandoned { 0x80 } else { WAIT_OBJECT_0 } + index as u32;
                    }
                    continue;
                }
                if consume_signal(object) {
                    return WAIT_OBJECT_0 + index as u32;
                }
            }
        }

        let remaining = timeout.map(|timeout| timeout.saturating_sub(start.elapsed()));
        if remaining == Some(Duration::ZERO) {
            return WAIT_TIMEOUT;
        }
        #[cfg(target_os = "linux")]
        if !_alertable && handles.len() == 1 && !futex_unavailable {
            if let Some(KernelObject::SharedEvent(event)) = objects.get(&handles[0]) {
                let event = std::sync::Arc::clone(event);
                let value = event.wait_value();
                drop(objects);
                futex_unavailable = !event.wait(value, remaining);
                objects = OBJECTS.lock().unwrap();
                continue;
            }
        }
        let delay = remaining.into_iter().chain(timer).min();
        #[cfg(target_os = "linux")]
        {
            if file_wait.is_none() {
                let changes = match ObjectWaitFiles::install(&objects, handles) {
                    Ok(changes) => changes,
                    Err(error) => {
                        rt::set_guest_last_error(crate::storage::file_error(&error));
                        return WAIT_FAILED;
                    }
                };
                let Ok(waiter) = crate::user32::linux_message_wait::Waiter::for_objects(_alertable) else {
                    rt::set_guest_last_error(8);
                    return WAIT_FAILED;
                };
                let wake = waiter.object_wake();
                objects.subscribe(handles, &wake);
                file_wait = Some((changes, waiter, wake));
                continue; // Recheck now that the wakeups are armed.
            }
            let (changes, waiter, _) = file_wait.as_ref().unwrap();
            if changes.changed() {
                continue;
            }
            let fd = changes.fd();
            drop(objects);
            waiter.wait_on(fd, delay);
            objects = OBJECTS.lock().unwrap();
        }
        #[cfg(not(target_os = "linux"))]
        {
            objects = match delay {
                Some(delay) => OBJECT_CHANGED.wait_timeout(objects, delay).unwrap().0,
                None => OBJECT_CHANGED.wait(objects).unwrap(),
            };
        }
    }
}

#[cfg(not(windows))]
pub fn wait_single(handle: usize, timeout_ms: u32) -> u32 {
    wait_objects(&[handle], false, timeout_ms, false)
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
        rt::log!(format_args!(
            "WaitForSingleObject(handle 0x{handle:X}, {timeout_ms} ms) -> 0x{result:X}"
        ));
        result
    }
}

#[cfg(not(windows))]
fn wait_objects_native(handles: &[usize], wait_all: bool, timeout_ms: u32, alertable: bool) -> u32 {
    let result = wait_objects(handles, wait_all, timeout_ms, alertable);
    #[cfg(target_os = "linux")]
    if result == 0xc0 {
        crate::kernel32::linux_apc::dispatch_apcs(0);
    }
    result
}

/// Signal one object and begin waiting under the same object-table lock.
#[cfg(not(windows))]
pub fn signal_and_wait(signal: usize, wait: usize, timeout_ms: u32, alertable: bool) -> u32 {
    wait_objects_with_signal(&[wait], false, timeout_ms, alertable, Some(signal))
}

pub extern "win64" fn SignalObjectAndWait(
    signal: usize, wait: usize, timeout_ms: u32, alertable: i32,
) -> u32 {
    #[cfg(windows)]
    return unsafe { host_signal_object_and_wait(signal as *mut _, wait as *mut _, timeout_ms, alertable) };
    #[cfg(not(windows))]
    {
        let result = signal_and_wait(signal, wait, timeout_ms, alertable != 0);
        #[cfg(target_os = "linux")]
        if result == 0xc0 {
            crate::kernel32::linux_apc::dispatch_apcs(0);
        }
        result
    }
}

/// Wait for one object, optionally dispatching queued user APCs.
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
        wait_objects_native(&[handle], false, timeout_ms, _alertable != 0)
    }
}

/// Wait for any one or all of the supplied handles.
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
        if count == 0 || count > 64 || handles.is_null() {
            rt::set_guest_last_error(87);
            return WAIT_FAILED;
        }
        let list = unsafe { std::slice::from_raw_parts(handles, count as usize) };
        wait_objects(list, wait_all != 0, timeout_ms, false)
    }
}

pub unsafe extern "win64" fn WaitForMultipleObjectsEx(
    count: u32, handles: *const usize, wait_all: i32, timeout_ms: u32, _alertable: i32,
) -> u32 {
    #[cfg(windows)]
    return unsafe {
        host_wait_for_multiple_objects_ex(count, handles.cast(), wait_all, timeout_ms, _alertable)
    };
    #[cfg(not(windows))]
    {
        if count == 0 || count > 64 || handles.is_null() {
            rt::set_guest_last_error(87);
            return WAIT_FAILED;
        }
        let list = unsafe { std::slice::from_raw_parts(handles, count as usize) };
        wait_objects_native(list, wait_all != 0, timeout_ms, _alertable != 0)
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
    #[cfg(target_os = "linux")]
    if _wake_mask != 0 {
        return unsafe { crate::user32::wait_for_objects_or_messages(count, handles, timeout_ms, _wake_mask, _flags) };
    }
    #[cfg(not(windows))]
    {
        let alertable = i32::from(_flags & 2 != 0);
        if count != 0 {
            return unsafe { WaitForMultipleObjectsEx(count, handles, (_flags & 1) as i32, timeout_ms, alertable) };
        }
        #[cfg(target_os = "linux")]
        if crate::kernel32::linux_apc::SleepEx(timeout_ms, alertable) != 0 {
            return 0xc0; // WAIT_IO_COMPLETION
        }
        #[cfg(not(target_os = "linux"))]
        if timeout_ms == WAIT_INFINITE {
            loop { std::thread::park(); }
        } else if timeout_ms != 0 {
            std::thread::sleep(Duration::from_millis(u64::from(timeout_ms)));
        }
        WAIT_TIMEOUT
    }
}

mod srw;
#[cfg(target_os = "linux")]
pub use srw::{SleepConditionVariableCS, sleep_condition_variable_cs32};
#[cfg(target_os = "linux")]
pub use srw::{
    acquire_srw_exclusive32, acquire_srw_shared32, initialize_srw_lock32,
    release_srw_exclusive32, release_srw_shared32, sleep_condition_variable_srw32,
    try_acquire_srw_exclusive32, try_acquire_srw_shared32,
};
pub use srw::{
    AcquireSRWLockExclusive, AcquireSRWLockShared, InitializeConditionVariable,
    InitializeSRWLock, ReleaseSRWLockExclusive, ReleaseSRWLockShared,
    SleepConditionVariableSRW, TryAcquireSRWLockExclusive, TryAcquireSRWLockShared,
    WakeAllConditionVariable, WakeConditionVariable,
};

const INIT_ONCE_CHECK_ONLY: u32 = 1;
const INIT_ONCE_ASYNC: u32 = 2;
const INIT_ONCE_INIT_FAILED: u32 = 4;
static INIT_ONCE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static INIT_ONCE_CHANGED: std::sync::Condvar = std::sync::Condvar::new();

unsafe fn read_once(address: *mut u8, pe32: bool) -> usize {
    unsafe {
        if pe32 { address.cast::<u32>().read_unaligned() as usize }
        else { address.cast::<usize>().read_unaligned() }
    }
}

unsafe fn write_once(address: *mut u8, pe32: bool, value: usize) {
    unsafe {
        if pe32 { address.cast::<u32>().write_unaligned(value as u32) }
        else { address.cast::<usize>().write_unaligned(value) }
    }
}

/// A successful result contains the published context, or None for the initializer.
pub unsafe fn begin_init_once(address: *mut u8, flags: u32, pe32: bool) -> Result<Option<usize>, u32> {
    if address.is_null() || !matches!(flags, 0 | INIT_ONCE_CHECK_ONLY | INIT_ONCE_ASYNC) {
        return Err(87);
    }
    let mut lock = INIT_ONCE_LOCK.lock().unwrap();
    let in_progress = if flags == INIT_ONCE_ASYNC { 3 } else { 1 };
    loop {
        let value = unsafe { read_once(address, pe32) };
        match value & 3 {
            2 => return Ok(Some(value & !3)),
            _ if flags == INIT_ONCE_CHECK_ONLY => return Err(31),
            0 => unsafe { write_once(address, pe32, in_progress) },
            1 if in_progress == 1 => {
                lock = INIT_ONCE_CHANGED.wait(lock).unwrap();
                continue;
            }
            3 if in_progress == 3 => {}
            _ => return Err(87),
        }
        return Ok(None);
    }
}

pub unsafe fn complete_init_once(address: *mut u8, flags: u32, context: usize, pe32: bool) -> Result<(), u32> {
    if address.is_null() || context & 3 != 0
        || !matches!(flags, 0 | INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED)
        || (flags == INIT_ONCE_INIT_FAILED && context != 0)
    {
        return Err(87);
    }
    let _lock = INIT_ONCE_LOCK.lock().unwrap();
    let expected = if flags == INIT_ONCE_ASYNC { 3 } else { 1 };
    if unsafe { read_once(address, pe32) } != expected {
        return Err(31);
    }
    let value = if flags == INIT_ONCE_INIT_FAILED { 0 } else { context | 2 };
    unsafe { write_once(address, pe32, value) };
    INIT_ONCE_CHANGED.notify_all();
    Ok(())
}

pub unsafe extern "win64" fn InitOnceInitialize(address: *mut usize) {
    if !address.is_null() {
        unsafe { address.write_unaligned(0) };
    }
}

pub unsafe extern "win64" fn InitOnceBeginInitialize(
    init_once: *mut usize, flags: u32, pending: *mut i32, context: *mut usize,
) -> i32 {
    if pending.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    match unsafe { begin_init_once(init_once.cast(), flags, false) } {
        Ok(value) => {
            unsafe { pending.write_unaligned(i32::from(value.is_none())) };
            if let (Some(value), false) = (value, context.is_null()) {
                unsafe { context.write_unaligned(value) };
            }
            1
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn InitOnceComplete(init_once: *mut usize, flags: u32, context: usize) -> i32 {
    match unsafe { complete_init_once(init_once.cast(), flags, context, false) } {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub fn run_once_status(error: u32) -> u32 {
    if error == 87 { 0xc000_000d } else { 0xc000_0001 }
}

pub unsafe extern "win64" fn RtlRunOnceBeginInitialize(
    address: *mut usize, flags: u32, context: *mut usize,
) -> u32 {
    match unsafe { begin_init_once(address.cast(), flags, false) } {
        Ok(None) => 0x103, // STATUS_PENDING
        Ok(Some(value)) => {
            if !context.is_null() {
                unsafe { context.write_unaligned(value) };
            }
            0
        }
        Err(error) => run_once_status(error),
    }
}

pub unsafe extern "win64" fn RtlRunOnceComplete(address: *mut usize, flags: u32, context: usize) -> u32 {
    unsafe { complete_init_once(address.cast(), flags, context, false) }
        .map_or_else(run_once_status, |()| 0)
}

pub unsafe extern "win64" fn RtlRunOnceExecuteOnce(
    address: *mut usize,
    callback: Option<unsafe extern "win64" fn(*mut usize, usize, *mut usize) -> i32>,
    parameter: usize,
    context: *mut usize,
) -> u32 {
    let Some(callback) = callback else { return run_once_status(87) };
    let result = unsafe { RtlRunOnceBeginInitialize(address, 0, context) };
    if result != 0x103 {
        return result;
    }
    let mut value = 0;
    let status = if unsafe { callback(address, parameter, &mut value) } != 0 {
        unsafe { RtlRunOnceComplete(address, 0, value) }
    } else {
        run_once_status(31)
    };
    if status == 0 {
        if !context.is_null() {
            unsafe { context.write_unaligned(value) };
        }
    } else {
        unsafe { RtlRunOnceComplete(address, INIT_ONCE_INIT_FAILED, 0) };
    }
    status
}

pub unsafe extern "win64" fn InitOnceExecuteOnce(
    init_once: *mut usize,
    callback: Option<unsafe extern "win64" fn(*mut usize, usize, *mut usize) -> i32>,
    parameter: usize,
    context: *mut usize,
) -> i32 {
    let Some(callback) = callback else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let mut pending = 0;
    let result = unsafe { InitOnceBeginInitialize(init_once, 0, &mut pending, context) };
    if result == 0 || pending == 0 {
        return result;
    }

    let mut value = 0;
    if unsafe { callback(init_once, parameter, &mut value) } == 0 {
        unsafe { InitOnceComplete(init_once, INIT_ONCE_INIT_FAILED, 0) };
        return 0;
    }
    let result = unsafe { InitOnceComplete(init_once, 0, value) };
    if result != 0 && !context.is_null() {
        unsafe { context.write(value) };
    } else if result == 0 {
        unsafe { InitOnceComplete(init_once, INIT_ONCE_INIT_FAILED, 0) };
    }
    result
}

pub unsafe extern "win64" fn CreateEventExA(
    security: *const u8, name: *const u8, flags: u32, access: u32,
) -> usize {
    let Ok(wide) = (unsafe { wide_object_name(name) }) else { return 0 };
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    unsafe { CreateEventExW(security, name, flags, access) }
}

pub unsafe extern "win64" fn CreateEventExW(
    _security: *const u8,
    name: *const u16,
    flags: u32,
    _desired_access: u32,
) -> usize {
    #[cfg(windows)]
    return track_native_handle(unsafe { host_create_event_ex_w(_security, name, flags, _desired_access) });
    #[cfg(not(windows))]
    let manual_reset = (flags & 0x0000_0001) as i32;
    #[cfg(not(windows))]
    let initial_state = ((flags & 0x0000_0002) != 0) as i32;
    #[cfg(target_os = "linux")]
    {
        let initial = (manual_reset != 0, initial_state != 0);
        if let Some(name) = (unsafe { rt::wide_to_string(name) }).filter(|name| !name.is_empty()) {
            return named_event_handle(&name, Some(initial), _desired_access);
        }
        let mut event = match shared_event::Event::create(initial.0, initial.1) {
            Ok(event) => event,
            Err(error) => {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
        };
        event.access = event_access(_desired_access);
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(handle, KernelObject::SharedEvent(std::sync::Arc::new(event)));
        rt::set_guest_last_error(0);
        handle
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    CreateEventW(_security, manual_reset, initial_state, name)
}

pub unsafe extern "win64" fn CreateMutexExA(
    security: *const u8, name: *const u8, flags: u32, access: u32,
) -> usize {
    let Ok(wide) = (unsafe { wide_object_name(name) }) else { return 0 };
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    unsafe { CreateMutexExW(security, name, flags, access) }
}

pub unsafe extern "win64" fn CreateMutexExW(
    _security: *const u8,
    name: *const u16,
    flags: u32,
    access: u32,
) -> usize {
    #[cfg(windows)]
    return track_native_handle(unsafe { host_create_mutex_ex_w(_security, name, flags, access) });
    #[cfg(not(windows))]
    {
        if flags & !1 != 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        create_mutex((flags & 1) as i32, unsafe { rt::wide_to_string(name) }, access)
    }
}

pub unsafe extern "win64" fn CreateSemaphoreA(
    security: *const u8,
    count: i32,
    maximum: i32,
    name: *const u8,
) -> usize {
    unsafe { CreateSemaphoreExA(security, count, maximum, name, 0, 0x001f_0003) }
}

unsafe fn wide_object_name(name: *const u8) -> Result<Vec<u16>, ()> {
    use crate::kernel32::MultiByteToWideChar;

    if name.is_null() {
        return Ok(Vec::new());
    }
    let length = unsafe { MultiByteToWideChar(0, 0, name, -1, std::ptr::null_mut(), 0) };
    if length == 0 {
        return Err(());
    }
    let mut wide = vec![0; length as usize];
    if unsafe { MultiByteToWideChar(0, 0, name, -1, wide.as_mut_ptr(), length) } == 0 {
        return Err(());
    }
    Ok(wide)
}

pub unsafe extern "win64" fn CreateSemaphoreExA(
    security: *const u8,
    count: i32,
    maximum: i32,
    name: *const u8,
    flags: u32,
    access: u32,
) -> usize {
    let Ok(wide) = (unsafe { wide_object_name(name) }) else { return 0 };
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    unsafe { CreateSemaphoreExW(security, count, maximum, name, flags, access) }
}

pub unsafe extern "win64" fn OpenSemaphoreA(access: u32, inherit: i32, name: *const u8) -> usize {
    let Ok(wide) = (unsafe { wide_object_name(name) }) else { return 0 };
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    unsafe { OpenSemaphoreW(access, inherit, name) }
}

pub unsafe extern "win64" fn CreateSemaphoreW(
    security: *const u8,
    initial_count: i32,
    maximum_count: i32,
    name: *const u16,
) -> usize {
    CreateSemaphoreExW(security, initial_count, maximum_count, name, 0, 0x001f_0003)
}

pub unsafe extern "win64" fn CreateSemaphoreExW(
    _security: *const u8,
    initial_count: i32,
    maximum_count: i32,
    _name: *const u16,
    _flags: u32,
    _desired_access: u32,
) -> usize {
    #[cfg(windows)]
    return track_native_handle(unsafe {
        host_create_semaphore(_security, initial_count, maximum_count, _name, _flags, _desired_access)
    });
    #[cfg(not(windows))]
    {
        if initial_count < 0 || maximum_count <= 0 || initial_count > maximum_count {
            rt::set_guest_last_error(87);
            return 0;
        }
        #[cfg(target_os = "linux")]
        if let Some(name) = unsafe { rt::wide_to_string(_name) } {
            return named_semaphore_handle(&name, Some((initial_count, maximum_count)), _desired_access);
        }
        let handle = next_handle();
        OBJECTS.lock().unwrap().insert(handle, KernelObject::Semaphore {
            count: initial_count,
            maximum: maximum_count,
        });
        rt::set_guest_last_error(0);
        handle
    }
}

pub unsafe extern "win64" fn OpenSemaphoreW(
    _desired_access: u32,
    _inherit_handle: i32,
    _name: *const u16,
) -> usize {
    #[cfg(windows)]
    return track_native_handle(unsafe {
        host_open_semaphore(_desired_access, _inherit_handle, _name)
    });
    #[cfg(target_os = "linux")]
    {
        let Some(name) = (unsafe { rt::wide_to_string(_name) }) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        named_semaphore_handle(&name, None, _desired_access)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        rt::set_guest_last_error(2);
        0
    }
}

#[cfg(target_os = "linux")]
fn named_semaphore_handle(name: &str, initial: Option<(i32, i32)>, access: u32) -> usize {
    let access = if access & 0x1000_0000 != 0 { 0x001f_0003 } else { access };
    match named_semaphore::Semaphore::open(name, initial, access) {
        Ok((semaphore, created)) => {
            let handle = next_handle();
            OBJECTS.lock().unwrap().insert(handle, KernelObject::NamedSemaphore(semaphore));
            rt::set_guest_last_error(if initial.is_some() && !created { 183 } else { 0 });
            handle
        }
        Err(error) => {
            rt::set_guest_last_error(crate::storage::file_error(&error));
            0
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn query_semaphore(handle: usize) -> Result<(i32, i32), i32> {
    let objects = OBJECTS.lock().unwrap();
    match objects.get(&handle) {
        Some(KernelObject::Semaphore { count, maximum }) => Ok((*count, *maximum)),
        Some(KernelObject::NamedSemaphore(semaphore)) if semaphore.access & 1 != 0 => {
            semaphore.query().map_err(|_| 0xc000_0001u32 as i32)
        }
        Some(KernelObject::NamedSemaphore(_)) => Err(0xc000_0022u32 as i32),
        Some(_) => Err(0xc000_0024u32 as i32), // STATUS_OBJECT_TYPE_MISMATCH
        None => Err(0xc000_0008u32 as i32), // STATUS_INVALID_HANDLE
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SHGlobalCounterGetValue(handle: usize) -> i32 {
    query_semaphore(handle).map_or(0, |(count, _)| count)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SHGlobalCounterIncrement(handle: usize) -> i32 {
    let mut previous = 0;
    unsafe { ReleaseSemaphore(handle, 1, &mut previous) };
    previous + 1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SHGlobalCounterDecrement(handle: usize) -> i32 {
    with_object(handle, |object| match object {
        KernelObject::NamedSemaphore(semaphore) if semaphore.access & 0x0010_0000 != 0 => {
            semaphore.decrement().unwrap_or(-1)
        }
        KernelObject::Semaphore { count, .. } if *count > 0 => {
            *count -= 1;
            *count
        }
        _ => -1,
    }).unwrap_or(-1)
}

#[cfg(target_os = "linux")]
fn create_shell_counter(name: &[u16], initial: u32) -> usize {
    let mut qualified: Vec<_> = "shell.".encode_utf16().collect();
    qualified.extend(name.iter().copied().take(253));
    qualified.push(0);
    unsafe { CreateSemaphoreW(std::ptr::null(), initial as i32, i32::MAX, qualified.as_ptr()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SHGlobalCounterCreateNamedW(name: *const u16, initial: u32) -> usize {
    let units = unsafe { crate::storage::shell_string_units(name.cast(), true) };
    create_shell_counter(units.as_deref().and_then(|units| units.split_last().map(|(_, rest)| rest)).unwrap_or_default(), initial)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SHGlobalCounterCreateNamedA(name: *const u8, initial: u32) -> usize {
    let units = unsafe { crate::storage::shell_string_units(name, false) };
    create_shell_counter(units.as_deref().and_then(|units| units.split_last().map(|(_, rest)| rest)).unwrap_or_default(), initial)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SHGlobalCounterCreate(guid: *const u8) -> usize {
    let mut name = [0u16; 39];
    if unsafe { crate::ole::StringFromGUID2(guid, name.as_mut_ptr(), 39) } == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    create_shell_counter(&name[..38], 0)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shell_counter_reports_new_values_and_does_not_underflow() {
    let handle = unsafe { CreateSemaphoreW(std::ptr::null(), 0, i32::MAX, std::ptr::null()) };
    assert_ne!(handle, 0);
    assert_eq!(SHGlobalCounterDecrement(handle), -1);
    assert_eq!(SHGlobalCounterIncrement(handle), 1);
    assert_eq!(SHGlobalCounterGetValue(handle), 1);
    assert_eq!(SHGlobalCounterDecrement(handle), 0);
    crate::storage::CloseHandle(handle);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn named_shell_counter_is_shared_with_a_child_process() {
    const CHILD: &str = "MEAD_TEST_NAMED_SHELL_COUNTER";
    if let Ok(name) = std::env::var(CHILD) {
        let name = std::ffi::CString::new(name).unwrap();
        let handle = unsafe { SHGlobalCounterCreateNamedA(name.as_ptr().cast(), 99) };
        assert_ne!(handle, 0);
        assert_eq!(SHGlobalCounterGetValue(handle), 7);
        assert_eq!(SHGlobalCounterIncrement(handle), 8);
        assert_eq!(SHGlobalCounterIncrement(handle), 9);
        crate::storage::CloseHandle(handle);
        return;
    }

    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let name = format!("mead-test-counter-{}-{nonce}", std::process::id());
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    let handle = unsafe { SHGlobalCounterCreateNamedW(wide.as_ptr(), 7) };
    assert_ne!(handle, 0);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", "sync::named_shell_counter_is_shared_with_a_child_process"])
        .env(CHILD, &name);
    crate::linux_named_objects::inherit(&mut child);
    assert!(child.status().unwrap().success());
    assert_eq!(SHGlobalCounterGetValue(handle), 9);
    assert_eq!(SHGlobalCounterDecrement(handle), 8);
    crate::storage::CloseHandle(handle);
}

pub unsafe extern "win64" fn ReleaseSemaphore(
    handle: usize,
    release_count: i32,
    previous_count: *mut i32,
) -> i32 {
    #[cfg(windows)]
    return unsafe { host_release_semaphore(handle as *mut _, release_count, previous_count) };
    #[cfg(not(windows))]
    {
        if release_count <= 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        match with_object(handle, |object| {
            #[cfg(target_os = "linux")]
            if let KernelObject::NamedSemaphore(semaphore) = object {
                return semaphore.release(release_count);
            }
            let KernelObject::Semaphore { count, maximum } = object else {
                return Err(6);
            };
            if release_count > *maximum - *count {
                return Err(298); // ERROR_TOO_MANY_POSTS
            }
            let previous = *count;
            *count += release_count;
            Ok(previous)
        }).unwrap_or(Err(6)) {
            Ok(previous) => {
                if !previous_count.is_null() {
                    unsafe { previous_count.write_unaligned(previous) };
                }
                #[cfg(all(target_os = "linux", debug_assertions))]
                crate::hang_trace::event(format_args!(
                    "ReleaseSemaphore handle={handle:#x} count={release_count} previous={previous}"
                ));
                notify_object_changed(handle);
                1
            }
            Err(error) => {
                rt::set_guest_last_error(error);
                0
            }
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn signal_and_wait_consumes_auto_reset_event_and_validates_handles() {
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        assert_ne!(event, 0);
        assert_eq!(SignalObjectAndWait(event, 0, 0, 0), WAIT_FAILED);
        assert_eq!(rt::guest_last_error(), 6);
        assert_eq!(WaitForSingleObject(event, 0), WAIT_TIMEOUT);
        assert_eq!(SignalObjectAndWait(event, event, 0, 0), WAIT_OBJECT_0);
        assert_eq!(WaitForSingleObject(event, 0), WAIT_TIMEOUT);
        crate::storage::CloseHandle(event);
    }

    #[test]
    fn init_once_shares_completed_context_across_threads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        unsafe extern "win64" fn initialize(_: *mut usize, counter: usize, context: *mut usize) -> i32 {
            unsafe {
                (&*(counter as *const AtomicUsize)).fetch_add(1, Ordering::Relaxed);
                context.write(16);
            }
            1
        }
        let once = std::sync::Mutex::new(0usize);
        let counter = AtomicUsize::new(0);
        // The separate InitOnce lock serializes access to the guest word.
        let address = (&mut *once.lock().unwrap() as *mut usize) as usize;
        let parameter = &counter as *const AtomicUsize as usize;
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(move || {
                    let mut context = 0;
                    assert_eq!(unsafe {
                        InitOnceExecuteOnce(address as *mut usize, Some(initialize), parameter, &mut context)
                    }, 1);
                    assert_eq!(context, 16);
                });
            }
        });
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_mutex_can_be_opened_until_its_last_handle_closes() {
        let name: Vec<_> = "MeadMutexLifetimeTest".encode_utf16().chain([0]).collect();
        let first = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        let second = unsafe { OpenMutexA(0x100000, 0, c"MeadMutexLifetimeTest".as_ptr().cast()) };
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);
        assert_eq!(WaitForSingleObject(first, 0), WAIT_OBJECT_0);
        assert_eq!(WaitForSingleObject(second, 0), WAIT_OBJECT_0);
        assert_eq!(ReleaseMutex(second), 0);
        assert_eq!(rt::guest_last_error(), 5);
        assert_eq!(release_mutant(first), Ok(-1));
        let blocked = std::thread::spawn(move || WaitForSingleObject(second, 0));
        assert_eq!(blocked.join().unwrap(), WAIT_TIMEOUT);
        assert_eq!(release_mutant(first), Ok(0));
        assert_eq!(close_sync_handle(first), Some(1));
        let third = unsafe { OpenMutexW(0x100000, 0, name.as_ptr()) };
        assert_ne!(third, 0);
        assert_eq!(close_sync_handle(second), Some(1));
        assert_eq!(close_sync_handle(third), Some(1));
        assert_eq!(unsafe { OpenMutexW(0x100000, 0, name.as_ptr()) }, 0);
    }

    #[test]
    fn semaphore_wait_consumes_one_count_and_wakes_after_release() {
        let handle = unsafe { CreateSemaphoreW(std::ptr::null(), 1, 2, std::ptr::null()) };
        assert_eq!(wait_single(handle, 0), WAIT_OBJECT_0);
        assert_eq!(wait_single(handle, 0), WAIT_TIMEOUT);
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            let mut previous = -1;
            assert_eq!(unsafe { ReleaseSemaphore(handle, 2, &mut previous) }, 1);
            assert_eq!(previous, 0);
        });
        assert_eq!(wait_single(handle, 1_000), WAIT_OBJECT_0);
        worker.join().unwrap();
        assert_eq!(wait_single(handle, 0), WAIT_OBJECT_0);
        assert_eq!(wait_single(handle, 0), WAIT_TIMEOUT);
        assert_eq!(close_sync_handle(handle), Some(1));
    }
}
