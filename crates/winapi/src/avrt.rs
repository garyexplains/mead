//! Per-thread multimedia task registration and priority.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

const TASKS: &[&str] = &[
    "Audio",
    "Capture",
    "Distribution",
    "Games",
    "Playback",
    "Pro Audio",
    "Window Manager",
];
static NEXT: AtomicUsize = AtomicUsize::new(0x1060_0000);

#[derive(Clone, Copy)]
struct Registration {
    handle: usize,
    task: usize,
    policy: i32,
    priority: i32,
    changed: bool,
}

thread_local! {
    static REGISTRATION: Cell<Option<Registration>> = const { Cell::new(None) };
}

fn fail(error: u32) -> usize {
    mead_rt::set_guest_last_error(error);
    0
}

fn schedule(policy: i32, priority: i32) -> Result<(), u32> {
    let params = libc::sched_param {
        sched_priority: priority,
    };
    if unsafe { libc::sched_setscheduler(0, policy, &params) } == 0 {
        return Ok(());
    }
    Err(match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => 5,
        Some(libc::EINVAL) => 87,
        _ => 31,
    })
}

unsafe fn register(task: &str, index: *mut u32) -> usize {
    if index.is_null() || task.is_empty() {
        return fail(87);
    }
    let Some(task) = TASKS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(task))
    else {
        return fail(1550); // ERROR_INVALID_TASK_NAME
    };
    let requested = unsafe { index.read_unaligned() };
    if requested != 0 && requested != task as u32 + 1 {
        return fail(1551); // ERROR_INVALID_TASK_INDEX
    }
    if REGISTRATION.get().is_some() {
        return fail(1552); // ERROR_THREAD_ALREADY_IN_TASK
    }
    let policy = unsafe { libc::sched_getscheduler(0) };
    let mut params = libc::sched_param { sched_priority: 0 };
    if policy < 0 || unsafe { libc::sched_getparam(0, &mut params) } != 0 {
        return fail(31);
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    REGISTRATION.set(Some(Registration {
        handle,
        task,
        policy,
        priority: params.sched_priority,
        changed: false,
    }));
    unsafe { index.write_unaligned(task as u32 + 1) };
    handle
}

pub unsafe extern "win64" fn AvSetMmThreadCharacteristicsA(
    task: *const u8,
    index: *mut u32,
) -> usize {
    if task.is_null() {
        return fail(87);
    }
    let name = unsafe { std::ffi::CStr::from_ptr(task.cast()) };
    match name.to_str() {
        Ok(name) => unsafe { register(name, index) },
        Err(_) => fail(1550),
    }
}

pub unsafe extern "win64" fn AvSetMmThreadCharacteristicsW(
    task: *const u16,
    index: *mut u32,
) -> usize {
    match unsafe { mead_rt::wide_to_string(task) } {
        Some(name) => unsafe { register(&name, index) },
        None => fail(87),
    }
}

pub extern "win64" fn AvSetMmThreadPriority(handle: usize, priority: i32) -> i32 {
    let Some(mut registration) = REGISTRATION.get().filter(|entry| entry.handle == handle) else {
        return fail(6) as i32;
    };
    if !(-1..=2).contains(&priority) {
        return fail(87) as i32;
    }
    // Keep the requested RT level in the low end of the Linux scheduler range.
    let base = if TASKS[registration.task] == "Pro Audio" {
        5
    } else {
        2
    };
    if let Err(error) = schedule(libc::SCHED_RR, base + priority) {
        return fail(error) as i32;
    }
    registration.changed = true;
    REGISTRATION.set(Some(registration));
    1
}

pub extern "win64" fn AvRevertMmThreadCharacteristics(handle: usize) -> i32 {
    let Some(entry) = REGISTRATION.get().filter(|entry| entry.handle == handle) else {
        return fail(6) as i32;
    };
    if entry.changed {
        if let Err(error) = schedule(entry.policy, entry.priority) {
            return fail(error) as i32;
        }
    }
    REGISTRATION.set(None);
    1
}

#[test]
fn multimedia_task_handles_belong_to_the_calling_thread() {
    let mut index = 0;
    let handle = unsafe { AvSetMmThreadCharacteristicsA(c"Audio".as_ptr().cast(), &mut index) };
    assert_ne!(handle, 0);
    assert_ne!(index, 0);
    assert_eq!(AvSetMmThreadPriority(handle, 3), 0);
    assert_eq!(mead_rt::guest_last_error(), 87);
    std::thread::spawn(move || {
        assert_eq!(AvRevertMmThreadCharacteristics(handle), 0);
        assert_eq!(mead_rt::guest_last_error(), 6);
    })
    .join()
    .unwrap();
    assert_eq!(AvRevertMmThreadCharacteristics(handle), 1);
    assert_eq!(AvRevertMmThreadCharacteristics(handle), 0);
}
