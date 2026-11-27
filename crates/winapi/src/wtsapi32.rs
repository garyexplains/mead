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

    fn locked_hint() -> Option<bool> {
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
