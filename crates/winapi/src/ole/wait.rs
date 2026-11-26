//! COM apartment-aware waits on guest handles.
use crate::{sync, user32};
use std::time::Instant;

const INVALID_ARGUMENT: i32 = 0x8007_0057u32 as i32;
const NO_SYNC: i32 = 0x8001_0120u32 as i32;
const CALL_PENDING: i32 = 0x8001_0115u32 as i32;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "GetLastError"]
    fn host_last_error() -> u32;
}

fn wait_error() -> i32 {
    #[cfg(windows)]
    let error = unsafe { host_last_error() };
    #[cfg(not(windows))]
    let error = mead_rt::guest_last_error();
    if error == 0 {
        return 0x8000_4005u32 as i32;
    }
    (0x8007_0000 | (error & 0xffff)) as i32
}

struct QuitMessage(Option<i32>);

impl Drop for QuitMessage {
    fn drop(&mut self) {
        if let Some(code) = self.0 {
            user32::PostQuitMessage(code);
        }
    }
}

pub unsafe extern "win64" fn CoWaitForMultipleHandles(
    flags: u32,
    timeout: u32,
    count: u32,
    handles: *const usize,
    index: *mut u32,
) -> i32 {
    if index.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { index.write_unaligned(0) };
    if handles.is_null() || flags & !0x1f != 0 || count > 64 {
        return INVALID_ARGUMENT;
    }
    if count == 0 {
        return NO_SYNC;
    }

    let sta = super::COM_STATE.with(|state| {
        let (count, sta) = state.get();
        count != 0 && sta
    });
    let dispatch_all = flags & 0x10 != 0;
    let mask = if dispatch_all { 0x04ff } else { 0x0160 }; // QS_ALLINPUT or sent/paint/posted.
    let start = Instant::now();
    let mut quit = QuitMessage(None);
    let mut wait_flags = flags & 7;
    loop {
        let remaining = if timeout == sync::WAIT_INFINITE {
            timeout
        } else {
            timeout.saturating_sub(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
        };
        let result = if sta {
            unsafe {
                sync::MsgWaitForMultipleObjectsEx(count, handles, remaining, mask, wait_flags)
            }
        } else {
            unsafe {
                sync::WaitForMultipleObjectsEx(
                    count,
                    handles,
                    (flags & 1) as i32,
                    remaining,
                    (flags & 2) as i32,
                )
            }
        };
        match result {
            sync::WAIT_FAILED => return wait_error(),
            sync::WAIT_TIMEOUT => return CALL_PENDING,
            result if sta && result == count => {
                if unsafe { !dispatch_messages(dispatch_all, &mut quit) } {
                    // A posted message outside COM's dispatch set can remain queued.
                    wait_flags &= !4;
                }
                if remaining == 0 {
                    let result = unsafe {
                        sync::MsgWaitForMultipleObjectsEx(count, handles, 0, mask, wait_flags)
                    };
                    return match result {
                        sync::WAIT_FAILED => wait_error(),
                        sync::WAIT_TIMEOUT => CALL_PENDING,
                        result if result == count => CALL_PENDING,
                        result => {
                            unsafe { index.write_unaligned(result) };
                            0
                        }
                    };
                }
            }
            result => {
                unsafe { index.write_unaligned(result) };
                return 0;
            }
        }
    }
}

unsafe fn dispatch_messages(dispatch_all: bool, quit: &mut QuitMessage) -> bool {
    let mut dispatched = false;
    // Bound each batch so a busy window cannot starve handle checks.
    for _ in 0..100 {
        let mut message = [0usize; 6];
        let raw = message.as_mut_ptr().cast::<u8>();
        let ranges: &[(u32, u32)] = if dispatch_all {
            &[(0, 0)]
        } else {
            &[(0x000f, 0x000f), (0x03e0, 0x03e8)]
        };
        if !ranges
            .iter()
            .any(|&(first, last)| unsafe { user32::PeekMessageW(raw, 0, first, last, 3) != 0 })
        {
            break;
        }
        dispatched = true;
        if unsafe { raw.add(8).cast::<u32>().read_unaligned() } == 0x0012 {
            quit.0 = Some(message[2] as i32);
        } else {
            unsafe {
                user32::TranslateMessage(raw);
                user32::DispatchMessageW(raw);
            }
        }
    }
    dispatched
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::ole::{CoInitializeEx, CoUninitialize, RoInitialize, RoUninitialize};
    use std::ptr::{null, null_mut};

    #[test]
    fn com_wait_reports_the_index_timeout_and_invalid_handles() {
        unsafe {
            let first = sync::CreateEventW(null(), 1, 0, null());
            let second = sync::CreateEventW(null(), 1, 1, null());
            let handles = [first, second];
            let mut index = u32::MAX;
            assert_eq!(
                CoWaitForMultipleHandles(0, 0, 2, handles.as_ptr(), &mut index),
                0
            );
            assert_eq!(index, 1);
            assert_eq!(
                CoWaitForMultipleHandles(1, 1, 2, handles.as_ptr(), &mut index),
                CALL_PENDING
            );
            assert_eq!(index, 0);
            assert_eq!(
                CoWaitForMultipleHandles(0, 0, 0, handles.as_ptr(), &mut index),
                NO_SYNC
            );
            assert_eq!(
                CoWaitForMultipleHandles(0, 0, 1, [0].as_ptr(), &mut index),
                0x8007_0006u32 as i32
            );
            assert_eq!(crate::storage::CloseHandle(first), 1);
            assert_eq!(crate::storage::CloseHandle(second), 1);
        }
    }

    #[test]
    fn com_wait_preserves_quit_and_apartment_state_is_per_thread() {
        std::thread::spawn(|| unsafe {
            assert_eq!(RoInitialize(0), 0);
            assert_eq!(CoInitializeEx(null_mut(), 2), 1);
            assert_eq!(RoInitialize(1), 0x8001_0106u32 as i32);
            let event = sync::CreateEventW(null(), 1, 0, null());
            user32::PostQuitMessage(38);
            let mut index = u32::MAX;
            assert_eq!(
                CoWaitForMultipleHandles(0, 10, 1, &event, &mut index),
                CALL_PENDING
            );
            let mut message = [0usize; 6];
            assert_eq!(
                user32::PeekMessageW(message.as_mut_ptr().cast(), 0, 0, 0, 1),
                1
            );
            assert_eq!(message[1] as u32, 0x0012);
            assert_eq!(message[2], 38);
            unsafe extern "win64" fn signal_timer(
                _hwnd: usize,
                _message: usize,
                event: usize,
                _time: usize,
            ) -> usize {
                sync::SetEvent(event);
                0
            }
            let thread = crate::kernel32::GetCurrentThreadId();
            assert_eq!(
                user32::PostThreadMessageW(
                    thread,
                    0x0113,
                    event,
                    signal_timer as *const () as isize,
                ),
                1
            );
            assert_eq!(
                CoWaitForMultipleHandles(0x10, 100, 1, &event, &mut index),
                0
            );
            assert_eq!(index, 0);
            assert_eq!(crate::storage::CloseHandle(event), 1);
            assert_eq!(
                std::thread::spawn(|| {
                    let initialized = CoInitializeEx(null_mut(), 0);
                    CoUninitialize();
                    initialized
                })
                .join()
                .unwrap(),
                0
            );
            RoUninitialize();
            CoUninitialize();
            assert_eq!(CoInitializeEx(null_mut(), 0), 0);
            CoUninitialize();
        })
        .join()
        .unwrap();
    }
}
