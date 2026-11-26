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

pub unsafe extern "win64" fn GetTimeZoneInformation(output: *mut u8) -> u32 {
    if output.is_null() {
        invalid();
        return u32::MAX;
    }
    let now = unix_seconds(super::guest_filetime_now());
    let Some(bias) = local_offset(now).and_then(|offset| i32::try_from(-offset / 60).ok()) else {
        mead_rt::set_guest_last_error(31);
        return u32::MAX;
    };
    // Expose the current host offset as a fixed bias. Host-local conversions
    // with a null zone continue to use the host's rules for the requested date.
    unsafe {
        output.write_bytes(0, 172);
        output.cast::<i32>().write_unaligned(bias);
    }
    0 // TIME_ZONE_ID_UNKNOWN
}

pub unsafe extern "win64" fn GetDynamicTimeZoneInformation(output: *mut u8) -> u32 {
    let status = unsafe { GetTimeZoneInformation(output) };
    if status != u32::MAX {
        unsafe {
            output.add(172).write_bytes(0, 432 - 172);
            output.add(428).write(1);
        }
    }
    status
}

pub unsafe extern "win64" fn GetTimeZoneInformationForYear(
    year: u16, zone: *const u8, output: *mut u8,
) -> i32 {
    if output.is_null() {
        return invalid();
    }
    if zone.is_null() {
        return i32::from(unsafe { GetTimeZoneInformation(output) } != u32::MAX);
    }
    let Some(rules) = (unsafe { dynamic_zone_rules(zone, year) }) else {
        return 0;
    };
    unsafe { output.cast::<[u8; 172]>().write_unaligned(rules) };
    1
}

pub unsafe extern "win64" fn SystemTimeToTzSpecificLocalTime(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    unsafe { convert_system_time_zone(zone, input, output, false) }
}

pub unsafe extern "win64" fn TzSpecificLocalTimeToSystemTime(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    unsafe { convert_system_time_zone(zone, input, output, true) }
}

pub unsafe extern "win64" fn SystemTimeToTzSpecificLocalTimeEx(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    unsafe { convert_dynamic_zone(zone, input, output, false) }
}

pub unsafe extern "win64" fn TzSpecificLocalTimeToSystemTimeEx(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    unsafe { convert_dynamic_zone(zone, input, output, true) }
}

unsafe fn convert_dynamic_zone(
    zone: *const u8, input: *const u16, output: *mut u16, to_utc: bool,
) -> i32 {
    if zone.is_null() {
        return unsafe { convert_system_time_zone(zone, input, output, to_utc) };
    }
    if input.is_null() || output.is_null() {
        return invalid();
    }
    let year = unsafe { input.read_unaligned() };
    let Some(rules) = (unsafe { dynamic_zone_rules(zone, year) }) else {
        return 0;
    };
    unsafe { convert_system_time_zone(rules.as_ptr(), input, output, to_utc) }
}

unsafe fn dynamic_zone_rules(zone: *const u8, year: u16) -> Option<[u8; 172]> {
    let key = unsafe { dynamic_zone_key(zone) };
    let disabled = unsafe { zone.add(428).read() } != 0;
    let mut rules = unsafe { zone.cast::<[u8; 172]>().read_unaligned() };
    if !key.is_empty() {
        let Some(data) = registry_zone_rules(&key, year, disabled) else {
            mead_rt::set_guest_last_error(2);
            return None;
        };
        copy_zone_rule_data(&mut rules, &data);
    }
    if disabled {
        rules[70..72].fill(0);
        rules[154..156].fill(0);
    }
    Some(rules)
}

unsafe fn dynamic_zone_key(zone: *const u8) -> String {
    let units: Vec<u16> = (0..128)
        .map(|index| unsafe { zone.add(172 + index * 2).cast::<u16>().read_unaligned() })
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

const TIME_ZONE_REGISTRY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones";

fn registry_zone_path(key: &str) -> String {
    format!(r"{TIME_ZONE_REGISTRY}\{key}")
}

fn copy_zone_rule_data(rules: &mut [u8], data: &[u8; 44]) {
    rules[..4].copy_from_slice(&data[..4]);
    rules[84..88].copy_from_slice(&data[4..8]);
    rules[168..172].copy_from_slice(&data[8..12]);
    rules[68..84].copy_from_slice(&data[12..28]);
    rules[152..168].copy_from_slice(&data[28..44]);
}

pub unsafe extern "win64" fn EnumDynamicTimeZoneInformation(index: u32, output: *mut u8) -> u32 {
    use crate::advapi32::{installer_registry_children, registry_values};
    if output.is_null() {
        return 87;
    }
    let Ok(keys) = installer_registry_children(TIME_ZONE_REGISTRY) else {
        return 31;
    };
    let Some(key) = keys.get(index as usize) else {
        return 259; // ERROR_NO_MORE_ITEMS
    };
    let Some(data) = registry_zone_rules(key, 0, true) else {
        return 2;
    };
    let mut result = [0; 432];
    copy_zone_rule_data(&mut result, &data);
    if let Ok(values) = registry_values(&registry_zone_path(key), &["Std", "Dlt"]) {
        for (value, offset) in values.into_iter().zip([4, 88]) {
            if let Some((1 | 2, bytes)) = value {
                for (index, unit) in bytes.chunks_exact(2).take(31).enumerate() {
                    result[offset + index * 2..offset + index * 2 + 2].copy_from_slice(unit);
                }
            }
        }
    }
    for (index, unit) in key.encode_utf16().enumerate() {
        if index >= 127 {
            return 234; // ERROR_MORE_DATA
        }
        result[172 + index * 2..174 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    unsafe { output.cast::<[u8; 432]>().write_unaligned(result) };
    0
}

fn dynamic_year_bounds(path: &str) -> Option<(u32, u32)> {
    let values = crate::advapi32::registry_values(path, &["FirstEntry", "LastEntry"]).ok()?;
    let read = |index: usize| {
        let (kind, bytes) = values.get(index)?.as_ref()?;
        if *kind != 4 {
            return None;
        }
        Some(u32::from_le_bytes(bytes.as_slice().try_into().ok()?))
    };
    let (first, last) = (read(0)?, read(1)?);
    (first <= last).then_some((first, last))
}

pub unsafe extern "win64" fn GetDynamicTimeZoneInformationEffectiveYears(
    zone: *const u8, first: *mut u32, last: *mut u32,
) -> u32 {
    if zone.is_null() || first.is_null() || last.is_null() {
        return 87;
    }
    let key = unsafe { dynamic_zone_key(zone) };
    if key.is_empty() {
        return 2;
    }
    let path = format!(r"{}\Dynamic DST", registry_zone_path(&key));
    let Some((first_year, last_year)) = dynamic_year_bounds(&path) else {
        return 2;
    };
    unsafe {
        first.write_unaligned(first_year);
        last.write_unaligned(last_year);
    }
    0
}

fn registry_zone_rules(key: &str, year: u16, disabled: bool) -> Option<[u8; 44]> {
    use crate::advapi32::registry_values;
    let path = registry_zone_path(key);
    fn binary(values: Vec<Option<(u32, Vec<u8>)>>) -> Option<[u8; 44]> {
        let (kind, data) = values.into_iter().next()??;
        if kind != 3 {
            return None;
        }
        data.try_into().ok()
    }
    if !disabled {
        let dynamic = format!(r"{path}\Dynamic DST");
        let year = dynamic_year_bounds(&dynamic)
            .map_or(u32::from(year), |(first, last)| u32::from(year).clamp(first, last))
            .to_string();
        if let Some(data) = registry_values(&dynamic, &[&year]).ok().and_then(binary) {
            return Some(data);
        }
    }
    binary(registry_values(&path, &["TZI"]).ok()?)
}

unsafe fn convert_system_time_zone(
    zone: *const u8, input: *const u16, output: *mut u16, to_utc: bool,
) -> i32 {
    if input.is_null() || output.is_null() {
        return invalid();
    }
    let [year, month, _, day, hour, minute, second, millis] =
        unsafe { input.cast::<[u16; 8]>().read_unaligned() };
    if millis > 999 {
        return invalid();
    }
    let Some(seconds) = utc_seconds(year, month, day, hour, minute, second) else {
        return invalid();
    };
    let converted = if zone.is_null() {
        if to_utc {
            local_to_utc(seconds)
        } else {
            local_offset(seconds).and_then(|offset| seconds.checked_add(offset))
        }
    } else {
        unsafe { explicit_zone_offset(zone, seconds, millis, to_utc) }
            .and_then(|offset| seconds.checked_add(offset))
    };
    let Some([year, month, weekday, day, hour, minute, second]) = converted.and_then(utc_components)
    else {
        return invalid();
    };
    unsafe {
        output.cast::<[u16; 8]>()
            .write_unaligned([year, month, weekday, day, hour, minute, second, millis])
    };
    1
}

// Transition dates are expressed in the local time in effect just before the change.
unsafe fn explicit_zone_offset(
    zone: *const u8, seconds: i64, millis: u16, to_utc: bool,
) -> Option<i64> {
    let read_bias = |offset| i64::from(unsafe { zone.add(offset).cast::<i32>().read_unaligned() }) * 60;
    let read_date = |offset| unsafe { zone.add(offset).cast::<[u16; 8]>().read_unaligned() };
    let bias = read_bias(0);
    let standard = read_date(68);
    let daylight = read_date(152);
    if standard[1] == 0 && daylight[1] == 0 {
        return Some(if to_utc { bias } else { -bias });
    }
    let standard_bias = bias + read_bias(84);
    let daylight_bias = bias + read_bias(168);
    let year = utc_components(if to_utc { seconds } else { seconds - bias })?[0];
    let standard_start = transition_millis(standard, year)?;
    let daylight_start = transition_millis(daylight, year)?;
    let northern = daylight_start < standard_start;
    let input = seconds * 1000 + i64::from(millis);
    let (standard_start, daylight_start) = if to_utc {
        (standard_start, daylight_start)
    } else {
        (standard_start + daylight_bias * 1000, daylight_start + standard_bias * 1000)
    };
    let in_daylight = if northern {
        input >= daylight_start && input < standard_start
    } else {
        input >= daylight_start || input < standard_start
    };
    let bias = if in_daylight { daylight_bias } else { standard_bias };
    Some(if to_utc { bias } else { -bias })
}

fn transition_millis(date: [u16; 8], current_year: u16) -> Option<i64> {
    let [year, month, weekday, day, hour, minute, second, millis] = date;
    if millis > 999 || !(1..=12).contains(&month) {
        return None;
    }
    let (year, day) = if year == 0 {
        if weekday > 6 || !(1..=5).contains(&day) {
            return None;
        }
        let first = utc_components(utc_seconds(current_year, month, 1, 0, 0, 0)?)?[2];
        let candidate = 1 + (7 + weekday - first) % 7 + 7 * (day - 1);
        let day = if day == 5 && utc_seconds(current_year, month, candidate, 0, 0, 0).is_none() {
            candidate - 7
        } else {
            candidate
        };
        (current_year, day)
    } else {
        (year, day)
    };
    Some(utc_seconds(year, month, day, hour, minute, second)? * 1000 + i64::from(millis))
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
