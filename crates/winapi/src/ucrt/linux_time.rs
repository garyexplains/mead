//! Win64 UCRT time types backed by the host clock and time zone.

use crate::msvcrt;
use std::cell::UnsafeCell;
use std::ffi::{c_char, c_long};
use std::time::{SystemTime, UNIX_EPOCH};

const EINVAL: i32 = 22;
const MAX_CRT_TIME: i64 = 32_535_215_999;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CrtTm {
    second: i32,
    minute: i32,
    hour: i32,
    day: i32,
    month: i32,
    year: i32,
    weekday: i32,
    yearday: i32,
    is_dst: i32,
}

const INVALID_TM: CrtTm = CrtTm {
    second: -1,
    minute: -1,
    hour: -1,
    day: -1,
    month: -1,
    year: -1,
    weekday: -1,
    yearday: -1,
    is_dst: -1,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct HostTm {
    tm: CrtTm,
    offset_east: c_long,
    zone: *const c_char,
}

#[repr(C)]
pub struct Timeb64 {
    time: i64,
    milliseconds: u16,
    minutes_west: i16,
    dst: i16,
}

// Linux x86-64 uses a 64-bit time_t. The host tm has two fields after the
// common nine integers, so never hand libc the smaller guest structure.
unsafe extern "C" {
    fn localtime_r(time: *const i64, result: *mut HostTm) -> *mut HostTm;
    fn mktime(time: *mut HostTm) -> i64;
}

thread_local! {
    static TM_BUFFER: UnsafeCell<CrtTm> = const { UnsafeCell::new(INVALID_TM) };
}

fn local_time(seconds: i64) -> Option<HostTm> {
    if !(0..=MAX_CRT_TIME).contains(&seconds) {
        return None;
    }
    let mut result = std::mem::MaybeUninit::uninit();
    if unsafe { localtime_r(&seconds, result.as_mut_ptr()) }.is_null() {
        None
    } else {
        Some(unsafe { result.assume_init() })
    }
}

fn set_errno(code: i32) {
    unsafe { (msvcrt::_errno() as *mut i32).write(code) };
}

pub unsafe extern "win64" fn time64(output: *mut i64) -> i64 {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(-1);
    if !output.is_null() {
        unsafe { output.write_unaligned(time) };
    }
    time
}

pub unsafe extern "win64" fn ftime64(output: *mut Timeb64) {
    if output.is_null() {
        set_errno(EINVAL);
        return;
    }
    let mut result = Timeb64 {
        time: -1,
        milliseconds: 0,
        minutes_west: 0,
        dst: 0,
    };
    if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
        result.time = now.as_secs() as i64;
        result.milliseconds = now.subsec_millis() as u16;
        if let Some(mut local) = local_time(result.time) {
            result.dst = i16::from(local.tm.is_dst > 0);
            let mut standard_offset = local.offset_east;
            if result.dst != 0 {
                // Interpret the same wall time without DST to recover the
                // standard offset, including zones with non-hour DST shifts.
                local.tm.is_dst = 0;
                let standard = unsafe { mktime(&mut local) };
                if standard != -1 {
                    standard_offset -= standard - result.time;
                }
            }
            result.minutes_west = (-standard_offset / 60) as i16;
        }
    }
    unsafe { output.write_unaligned(result) };
}

pub unsafe extern "win64" fn localtime64_s(output: *mut CrtTm, input: *const i64) -> i32 {
    if !output.is_null() {
        if !input.is_null() {
            let seconds = unsafe { input.read_unaligned() };
            if let Some(local) = local_time(seconds) {
                unsafe { output.write_unaligned(local.tm) };
                return 0;
            }
        }
        unsafe { output.write_unaligned(INVALID_TM) };
    }
    set_errno(EINVAL);
    EINVAL
}

pub unsafe extern "win64" fn localtime64(input: *const i64) -> *mut CrtTm {
    TM_BUFFER.with(|buffer| {
        let output = buffer.get();
        if unsafe { localtime64_s(output, input) } == 0 {
            output
        } else {
            std::ptr::null_mut()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeb_and_tm_match_the_guest_layout() {
        assert_eq!(std::mem::size_of::<Timeb64>(), 16);
        assert_eq!(std::mem::offset_of!(Timeb64, milliseconds), 8);
        assert_eq!(std::mem::offset_of!(Timeb64, minutes_west), 10);
        assert_eq!(std::mem::offset_of!(Timeb64, dst), 12);
        assert_eq!(std::mem::size_of::<CrtTm>(), 36);
        assert_eq!(std::mem::offset_of!(CrtTm, day), 12);
    }

    #[test]
    fn localtime_validates_time_and_reuses_this_threads_buffer() {
        let date = 946_728_000; // 2000-01-01 12:00 UTC.
        unsafe {
            let tm = localtime64(&date);
            assert!(!tm.is_null());
            assert!((0..12).contains(&(*tm).month));
            assert_eq!(localtime64(&date), tm);
            let mut result = INVALID_TM;
            assert_eq!(localtime64_s(&mut result, &date), 0);
            assert_eq!(result.year, (*tm).year);
            assert_eq!(result.day, (*tm).day);
            assert!(localtime64(&(-1)).is_null());
            assert_eq!(localtime64_s(&mut result, &(MAX_CRT_TIME + 1)), EINVAL);
            assert_eq!(result.year, -1);
        }
    }
}
