//! FILETIME and packed DOS date conversions for Linux guests.

use crate::ucrt::linux_time::{local_offset, local_to_utc, utc_components, utc_seconds};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EPOCH_SECONDS: i64 = 11_644_473_600;
const TICKS_PER_SECOND: u64 = 10_000_000;

fn unix_seconds(ticks: u64) -> i64 {
    (ticks / TICKS_PER_SECOND) as i64 - EPOCH_SECONDS
}

fn file_ticks(seconds: i64) -> Option<u64> {
    u64::try_from(seconds.checked_add(EPOCH_SECONDS)?)
        .ok()?
        .checked_mul(TICKS_PER_SECOND)
}

pub(crate) fn system_time(ticks: u64) -> Option<SystemTime> {
    let whole = unix_seconds(ticks);
    let fraction = Duration::from_nanos(ticks % TICKS_PER_SECOND * 100);
    let time = if whole < 0 {
        UNIX_EPOCH.checked_sub(Duration::from_secs(whole.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_add(Duration::from_secs(whole as u64))
    }?;
    time.checked_add(fraction)
}

fn invalid() -> i32 {
    mead_rt::set_guest_last_error(87);
    0
}

pub unsafe extern "win64" fn GetSystemTime(output: *mut u16) {
    if output.is_null() {
        return;
    }
    let mut ticks = 0u64;
    unsafe {
        crate::host::GetSystemTimeAsFileTime(&mut ticks);
        FileTimeToSystemTime((&ticks as *const u64).cast(), output);
    }
}

pub unsafe extern "win64" fn GetLocalTime(output: *mut u16) {
    if output.is_null() {
        return;
    }
    let mut ticks = 0u64;
    let mut local = 0u64;
    unsafe {
        crate::host::GetSystemTimeAsFileTime(&mut ticks);
        if FileTimeToLocalFileTime(&ticks, &mut local) != 0 {
            FileTimeToSystemTime((&local as *const u64).cast(), output);
        }
    }
}

pub unsafe extern "win64" fn SystemTimeToFileTime(input: *const u16, output: *mut u32) -> i32 {
    if input.is_null() || output.is_null() {
        return invalid();
    }
    let [year, month, _, day, hour, minute, second, millis] =
        unsafe { input.cast::<[u16; 8]>().read_unaligned() };
    if millis > 999 {
        return invalid();
    }
    let Some(ticks) = utc_seconds(year, month, day, hour, minute, second)
        .and_then(file_ticks)
        .and_then(|ticks| ticks.checked_add(u64::from(millis) * 10_000))
    else {
        return invalid();
    };
    unsafe { output.cast::<u64>().write_unaligned(ticks) };
    1
}

pub unsafe extern "win64" fn FileTimeToSystemTime(input: *const u32, output: *mut u16) -> i32 {
    if input.is_null() || output.is_null() {
        return invalid();
    }
    let ticks = unsafe { input.cast::<u64>().read_unaligned() };
    let Some(fields) = utc_components(unix_seconds(ticks)) else {
        return invalid();
    };
    unsafe {
        std::ptr::copy_nonoverlapping(fields.as_ptr(), output, fields.len());
        output
            .add(7)
            .write((ticks % TICKS_PER_SECOND / 10_000) as u16);
    }
    1
}

pub unsafe extern "win64" fn FileTimeToDosDateTime(
    input: *const u64,
    date: *mut u16,
    time: *mut u16,
) -> i32 {
    if input.is_null() || date.is_null() || time.is_null() {
        return invalid();
    }
    let seconds = unix_seconds(unsafe { input.read_unaligned() });
    let Some([year, month, _, day, hour, minute, second]) = utc_components(seconds) else {
        return invalid();
    };
    if !(1980..=2107).contains(&year) {
        return invalid();
    }
    unsafe {
        date.write((year - 1980) << 9 | month << 5 | day);
        time.write(hour << 11 | minute << 5 | second / 2);
    }
    1
}

pub unsafe extern "win64" fn DosDateTimeToFileTime(date: u16, time: u16, output: *mut u64) -> i32 {
    if output.is_null() {
        return invalid();
    }
    let Some(ticks) = utc_seconds(
        1980 + (date >> 9),
        (date >> 5) & 15,
        date & 31,
        time >> 11,
        (time >> 5) & 63,
        (time & 31) * 2,
    )
    .and_then(file_ticks) else {
        return invalid();
    };
    unsafe { output.write_unaligned(ticks) };
    1
}

unsafe fn convert_zone(
    input: *const u64,
    output: *mut u64,
    convert: impl FnOnce(i64) -> Option<i64>,
) -> i32 {
    if input.is_null() || output.is_null() {
        return invalid();
    }
    let ticks = unsafe { input.read_unaligned() };
    let Some(converted) = convert(unix_seconds(ticks))
        .and_then(file_ticks)
        .and_then(|whole| whole.checked_add(ticks % TICKS_PER_SECOND))
    else {
        return invalid();
    };
    unsafe { output.write_unaligned(converted) };
    1
}

pub unsafe extern "win64" fn FileTimeToLocalFileTime(input: *const u64, output: *mut u64) -> i32 {
    unsafe {
        convert_zone(input, output, |seconds| {
            seconds.checked_add(local_offset(seconds)?)
        })
    }
}

pub unsafe extern "win64" fn LocalFileTimeToFileTime(input: *const u64, output: *mut u64) -> i32 {
    unsafe { convert_zone(input, output, local_to_utc) }
}

pub unsafe extern "win64" fn SystemTimeToTzSpecificLocalTime(
    zone: *const u8,
    input: *const u16,
    output: *mut u16,
) -> i32 {
    if input.is_null() || output.is_null() {
        return invalid();
    }
    let [year, month, _, day, hour, minute, second, millis] =
        unsafe { input.cast::<[u16; 8]>().read_unaligned() };
    let Some(seconds) = utc_seconds(year, month, day, hour, minute, second) else {
        return invalid();
    };
    let offset = if zone.is_null() {
        local_offset(seconds)
    } else {
        // A fixed-bias TIME_ZONE_INFORMATION has zero transition months.
        if unsafe { zone.add(70).cast::<u16>().read_unaligned() } != 0
            || unsafe { zone.add(154).cast::<u16>().read_unaligned() } != 0
        {
            mead_rt::set_guest_last_error(50);
            return 0;
        }
        Some(-60 * i64::from(unsafe { zone.cast::<i32>().read_unaligned() }))
    };
    let Some(fields) = offset
        .and_then(|offset| seconds.checked_add(offset))
        .and_then(utc_components)
    else {
        return invalid();
    };
    let [year, month, weekday, day, hour, minute, second] = fields;
    unsafe {
        output
            .cast::<[u16; 8]>()
            .write_unaligned([year, month, weekday, day, hour, minute, second, millis])
    };
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_time_round_trips_fractional_seconds() {
        let input = [2024, 2, 0, 29, 23, 59, 58, 975];
        let mut ticks = 0u64;
        let mut output = [0u16; 8];
        unsafe {
            assert_eq!(
                SystemTimeToFileTime(input.as_ptr(), (&mut ticks as *mut u64).cast()),
                1
            );
            assert_eq!(
                FileTimeToSystemTime((&ticks as *const u64).cast(), output.as_mut_ptr()),
                1
            );
        }
        assert_eq!(output, [2024, 2, 4, 29, 23, 59, 58, 975]);
    }
}
