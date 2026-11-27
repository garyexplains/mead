//! Interactive guest session notifications.

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        collections::BTreeSet,
        process::Command,
        sync::{Condvar, Mutex},
        time::Duration,
    };

    const WM_WTSSESSION_CHANGE: u32 = 0x02b1;
    const WTS_SESSION_LOCK: usize = 7;
    const WTS_SESSION_UNLOCK: usize = 8;
    const POLL_INTERVAL: Duration = Duration::from_secs(1);

    #[derive(Default)]
    struct Subscriptions {
        windows: BTreeSet<usize>,
        running: bool,
    }

    static SUBSCRIPTIONS: Mutex<Subscriptions> = Mutex::new(Subscriptions {
        windows: BTreeSet::new(),
        running: false,
    });
    static CHANGED: Condvar = Condvar::new();

    pub(super) fn locked_hint() -> Option<bool> {
        let output = Command::new("loginctl")
            .args(["show-session", "self", "--property=LockedHint", "--value"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        match str::from_utf8(&output.stdout).ok()?.trim() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        }
    }

    fn notification(previous: bool, current: bool) -> Option<usize> {
        (previous != current).then_some(if current {
            WTS_SESSION_LOCK
        } else {
            WTS_SESSION_UNLOCK
        })
    }

    fn monitor(mut locked: bool) {
        let mut subscriptions = SUBSCRIPTIONS.lock().unwrap();
        loop {
            if subscriptions.windows.is_empty() {
                subscriptions.running = false;
                return;
            }
            let (next, wait) = CHANGED.wait_timeout(subscriptions, POLL_INTERVAL).unwrap();
            subscriptions = next;
            if !wait.timed_out() {
                continue;
            }
            drop(subscriptions);
            let current = locked_hint();
            subscriptions = SUBSCRIPTIONS.lock().unwrap();
            if let Some(current) = current {
                if let Some(event) = notification(locked, current) {
                    for &window in &subscriptions.windows {
                        crate::user32::PostMessageW(
                            window,
                            WM_WTSSESSION_CHANGE,
                            event,
                            super::INTERACTIVE_SESSION as isize,
                        );
                    }
                }
                locked = current;
            }
        }
    }

    pub(super) fn register(window: usize, scope: u32) -> Result<(), u32> {
        if scope > 1 {
            return Err(87);
        }
        if crate::user32::IsWindow(window) == 0 {
            return Err(1400);
        }
        let mut subscriptions = SUBSCRIPTIONS.lock().unwrap();
        if !subscriptions.running {
            let locked = locked_hint().ok_or(1722u32)?; // RPC_S_SERVER_UNAVAILABLE
            std::thread::Builder::new()
                .name("mead-session".into())
                .spawn(move || monitor(locked))
                .map_err(|_| 8u32)?;
            subscriptions.running = true;
        }
        subscriptions.windows.insert(window);
        Ok(())
    }

    pub(crate) fn forget(window: usize) -> bool {
        let removed = SUBSCRIPTIONS.lock().unwrap().windows.remove(&window);
        if removed {
            CHANGED.notify_one();
        }
        removed
    }

    #[test]
    fn reports_lock_and_unlock_transitions_only() {
        assert_eq!(notification(false, false), None);
        assert_eq!(notification(true, true), None);
        assert_eq!(notification(false, true), Some(WTS_SESSION_LOCK));
        assert_eq!(notification(true, false), Some(WTS_SESSION_UNLOCK));
        assert_eq!(register(0, 0), Err(1400));
        assert_eq!(register(0, 2), Err(87));
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::forget;

#[cfg(target_os = "linux")]
pub(crate) const INTERACTIVE_SESSION: u32 = 1;

#[cfg(target_os = "linux")]
pub extern "win64" fn WTSGetActiveConsoleSessionId() -> u32 {
    INTERACTIVE_SESSION
}

#[cfg(target_os = "linux")]
fn session_text(value: &str) -> Vec<u8> {
    value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

#[cfg(target_os = "linux")]
fn session_info_ex() -> Vec<u8> {
    // WTSINFOEXW has an aligned level-1 payload after its DWORD level.
    let mut bytes = vec![0; 232];
    bytes[..4].copy_from_slice(&1u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&INTERACTIVE_SESSION.to_le_bytes());
    let lock_state = linux::locked_hint().map_or(u32::MAX, |locked| u32::from(!locked));
    bytes[16..20].copy_from_slice(&lock_state.to_le_bytes());
    for (offset, value) in [(20, "Console"), (86, crate::kernel32::GUEST_PROFILE_USER), (128, "MEAD")] {
        let value = session_text(value);
        bytes[offset..offset + value.len()].copy_from_slice(&value);
    }
    let mut now = 0;
    unsafe { crate::kernel32::GetSystemTimeAsFileTime(&mut now) };
    bytes[200..208].copy_from_slice(&now.to_le_bytes());
    bytes
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WTSQuerySessionInformationW(
    server: usize, session: u32, class: u32, output: *mut *mut u8, length: *mut u32,
) -> i32 {
    if output.is_null() || length.is_null() {
        mead_rt::set_guest_last_error(1784); // ERROR_INVALID_USER_BUFFER
        return 0;
    }
    unsafe {
        output.write_unaligned(std::ptr::null_mut());
        length.write_unaligned(0);
    }
    if server != 0 || !matches!(session, INTERACTIVE_SESSION | u32::MAX) {
        mead_rt::set_guest_last_error(if server != 0 { 6 } else { 7022 }); // ERROR_CTX_WINSTATION_NOT_FOUND
        return 0;
    }
    let bytes = match class {
        4 => INTERACTIVE_SESSION.to_le_bytes().to_vec(),
        5 => session_text(crate::kernel32::GUEST_PROFILE_USER),
        6 => session_text("Console"),
        7 => session_text("MEAD"),
        8 | 29 => 0u32.to_le_bytes().to_vec(), // WTSActive / local session
        16 => 0u16.to_le_bytes().to_vec(), // Console protocol
        25 => session_info_ex(),
        _ => {
            mead_rt::set_guest_last_error(50);
            return 0;
        }
    };
    let buffer = unsafe { libc::malloc(bytes.len()) }.cast::<u8>();
    if buffer.is_null() {
        mead_rt::set_guest_last_error(8);
        return 0;
    }
    unsafe {
        buffer.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        output.write_unaligned(buffer);
        length.write_unaligned(bytes.len() as u32);
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WTSFreeMemory(buffer: *mut u8) {
    unsafe { libc::free(buffer.cast()) };
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn session_query_returns_level_one_data_and_owned_buffers() {
    let mut buffer = std::ptr::null_mut();
    let mut length = 0;
    unsafe {
        assert_eq!(WTSQuerySessionInformationW(0, u32::MAX, 25, &mut buffer, &mut length), 1);
        assert_eq!(length, 232);
        assert_eq!(buffer.cast::<u32>().read_unaligned(), 1);
        assert_eq!(buffer.add(8).cast::<u32>().read_unaligned(), INTERACTIVE_SESSION);
        assert!(matches!(buffer.add(16).cast::<u32>().read_unaligned(), 0 | 1 | u32::MAX));
        assert_ne!(buffer.add(200).cast::<u64>().read_unaligned(), 0);
        WTSFreeMemory(buffer);
        assert_eq!(WTSQuerySessionInformationW(0, 999, 25, &mut buffer, &mut length), 0);
        assert!(buffer.is_null());
        assert_eq!(length, 0);
    }
}

#[cfg(windows)]
#[link(name = "wtsapi32")]
unsafe extern "system" {
    #[link_name = "WTSRegisterSessionNotification"]
    fn host_register(window: usize, scope: u32) -> i32;
    #[link_name = "WTSUnRegisterSessionNotification"]
    fn host_unregister(window: usize) -> i32;
}

pub extern "win64" fn WTSRegisterSessionNotification(window: usize, scope: u32) -> i32 {
    #[cfg(windows)]
    return unsafe { host_register(window, scope) };
    #[cfg(target_os = "linux")]
    {
        match linux::register(window, scope) {
            Ok(()) => 1,
            Err(error) => {
                mead_rt::set_guest_last_error(error);
                0
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (window, scope);
        mead_rt::set_guest_last_error(50);
        0
    }
}

pub extern "win64" fn WTSUnRegisterSessionNotification(window: usize) -> i32 {
    #[cfg(windows)]
    return unsafe { host_unregister(window) };
    #[cfg(target_os = "linux")]
    {
        if linux::forget(window) {
            return 1;
        }
        mead_rt::set_guest_last_error(1400);
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = window;
        mead_rt::set_guest_last_error(50);
        0
    }
}
