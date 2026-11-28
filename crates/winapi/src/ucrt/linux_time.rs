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
    fn gmtime_r(time: *const i64, result: *mut HostTm) -> *mut HostTm;
    fn timegm(time: *mut HostTm) -> i64;
    fn localtime_r(time: *const i64, result: *mut HostTm) -> *mut HostTm;
    fn mktime(time: *mut HostTm) -> i64;
    fn tzset();
}

thread_local! {
    static TM_BUFFER: UnsafeCell<CrtTm> = const { UnsafeCell::new(INVALID_TM) };
    static ASCTIME_BUFFER: UnsafeCell<[u8; 26]> = const { UnsafeCell::new([0; 26]) };
    static CTIME_BUFFER: UnsafeCell<[u8; 26]> = const { UnsafeCell::new([0; 26]) };
}

fn local_time(seconds: i64) -> Option<HostTm> {
    if !(0..=MAX_CRT_TIME).contains(&seconds) {
        return None;
    }
    broken_down(seconds, localtime_r)
}

fn broken_down(
    seconds: i64,
    convert: unsafe extern "C" fn(*const i64, *mut HostTm) -> *mut HostTm,
) -> Option<HostTm> {
    let mut result = std::mem::MaybeUninit::uninit();
    if unsafe { convert(&seconds, result.as_mut_ptr()) }.is_null() {
        None
    } else {
        Some(unsafe { result.assume_init() })
    }
}

pub(crate) fn utc_components(seconds: i64) -> Option<[u16; 7]> {
    let tm = broken_down(seconds, gmtime_r)?.tm;
    Some([
        u16::try_from(tm.year.checked_add(1900)?).ok()?,
        (tm.month + 1) as u16,
        tm.weekday as u16,
        tm.day as u16,
        tm.hour as u16,
        tm.minute as u16,
        tm.second as u16,
    ])
}

pub(crate) fn utc_seconds(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
) -> Option<i64> {
    let mut host = HostTm {
        tm: CrtTm {
            second: second.into(),
            minute: minute.into(),
            hour: hour.into(),
            day: day.into(),
            month: i32::from(month) - 1,
            year: i32::from(year) - 1900,
            weekday: 0,
            yearday: 0,
            is_dst: 0,
        },
        offset_east: 0,
        zone: std::ptr::null(),
    };
    let seconds = unsafe { timegm(&mut host) };
    let actual = utc_components(seconds)?;
    (actual == [year, month, actual[2], day, hour, minute, second]).then_some(seconds)
}

pub(crate) fn local_offset(seconds: i64) -> Option<i64> {
    Some(broken_down(seconds, localtime_r)?.offset_east)
}

pub(crate) fn local_to_utc(seconds: i64) -> Option<i64> {
    let mut local = broken_down(seconds, gmtime_r)?;
    local.tm.is_dst = -1;
    Some(unsafe { mktime(&mut local) })
}

fn set_errno(code: i32) {
    unsafe { (msvcrt::_errno() as *mut i32).write(code) };
}

static TZNAME_SLOT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
static TZNAME_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn tzname_slot() -> usize {
    let _guard = TZNAME_UPDATE.lock().unwrap();
    *TZNAME_SLOT.get_or_init(|| {
        let slot = mead_rt::arena().alloc_usize_array(2);
        update_tzname(slot);
        slot as usize
    })
}

fn update_tzname(slot: *mut usize) {
    for index in 0..2 {
        let name = timezone_name(index);
        let output = mead_rt::arena().alloc_bytes_aligned(name.len() + 1, 1);
        unsafe {
            output.copy_from_nonoverlapping(name.as_ptr(), name.len());
            output.add(name.len()).write(0);
            slot.add(index as usize).write(output as usize);
        }
    }
}

pub extern "win64" fn crt_tzset() {
    let _guard = TZNAME_UPDATE.lock().unwrap();
    unsafe { tzset() };
    if let Some(&slot) = TZNAME_SLOT.get() {
        update_tzname(slot as *mut usize);
    }
}

fn standard_offset(seconds: i64, mut local: HostTm) -> i64 {
    let mut offset = local.offset_east;
    if local.tm.is_dst > 0 {
        local.tm.is_dst = 0;
        let standard = unsafe { mktime(&mut local) };
        if standard != -1 {
            offset -= standard - seconds;
        }
    }
    offset
}

pub unsafe extern "win64" fn get_timezone(output: *mut i32) -> i32 {
    if output.is_null() {
        set_errno(EINVAL);
        return EINVAL;
    }
    let now = unsafe { time64(std::ptr::null_mut()) };
    let Some(local) = local_time(now) else {
        set_errno(EINVAL);
        return EINVAL;
    };
    let west = -standard_offset(now, local);
    unsafe { output.write_unaligned(west as i32) };
    0
}

static CRT_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub fn initialize_clock() {
    CRT_START.get_or_init(std::time::Instant::now);
}

pub extern "win64" fn clock() -> i32 {
    let start = CRT_START.get_or_init(std::time::Instant::now);
    i32::try_from(start.elapsed().as_millis()).unwrap_or(-1)
}

unsafe fn normalize_tm(input: *mut CrtTm, convert: unsafe extern "C" fn(*mut HostTm) -> i64) -> i64 {
    if input.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let mut host = HostTm {
        tm: unsafe { input.read_unaligned() },
        offset_east: 0,
        zone: std::ptr::null(),
    };
    let timestamp = unsafe { convert(&mut host) };
    if !(0..=MAX_CRT_TIME).contains(&timestamp) {
        set_errno(EINVAL);
        return -1;
    }
    unsafe { input.write_unaligned(host.tm) };
    timestamp
}

pub unsafe extern "win64" fn mktime64(input: *mut CrtTm) -> i64 {
    unsafe { normalize_tm(input, mktime) }
}

pub unsafe extern "win64" fn mkgmtime64(input: *mut CrtTm) -> i64 {
    unsafe { normalize_tm(input, timegm) }
}

const TIME_UTC: i32 = 1;
const NANOS_PER_SECOND: i128 = 1_000_000_000;

fn timespec_parts(now: SystemTime) -> Option<(i64, i32)> {
    let nanos = match now.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i128::try_from(elapsed.as_nanos()).ok()?,
        Err(error) => -i128::try_from(error.duration().as_nanos()).ok()?,
    };
    Some((
        nanos.div_euclid(NANOS_PER_SECOND).try_into().ok()?,
        nanos.rem_euclid(NANOS_PER_SECOND) as i32,
    ))
}

#[repr(C)]
pub struct CrtTimespec64 {
    seconds: i64,
    nanoseconds: i32,
}

pub unsafe extern "win64" fn timespec64_get(output: *mut CrtTimespec64, base: i32) -> i32 {
    if output.is_null() || base != TIME_UTC {
        return 0;
    }
    let Some((seconds, nanoseconds)) = timespec_parts(SystemTime::now()) else {
        return 0;
    };
    unsafe {
        (&raw mut (*output).seconds).write_unaligned(seconds);
        (&raw mut (*output).nanoseconds).write_unaligned(nanoseconds);
    }
    base
}

pub unsafe extern "win64" fn timespec32_get(output: *mut [i32; 2], base: i32) -> i32 {
    if output.is_null() || base != TIME_UTC {
        return 0;
    }
    let Some((seconds, nanoseconds)) = timespec_parts(SystemTime::now()) else {
        return 0;
    };
    let Ok(seconds) = i32::try_from(seconds) else {
        return 0;
    };
    unsafe { output.write_unaligned([seconds, nanoseconds]) };
    base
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
        if let Some(local) = local_time(result.time) {
            result.dst = i16::from(local.tm.is_dst > 0);
            result.minutes_west = (-standard_offset(result.time, local) / 60) as i16;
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

fn formatted_ctime(tm: CrtTm) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {:04}\n",
        DAYS[tm.weekday as usize], MONTHS[tm.month as usize], tm.day,
        tm.hour, tm.minute, tm.second, tm.year + 1900,
    )
}

pub unsafe extern "win64" fn asctime(input: *const CrtTm) -> *mut u8 {
    if input.is_null() {
        set_errno(EINVAL);
        return std::ptr::null_mut();
    }
    let tm = unsafe { input.read_unaligned() };
    if !(0..60).contains(&tm.second)
        || !(0..60).contains(&tm.minute)
        || !(0..24).contains(&tm.hour)
        || !(0..12).contains(&tm.month)
        || !(0..7).contains(&tm.weekday)
        || !(0..=8099).contains(&tm.year)
    {
        set_errno(EINVAL);
        return std::ptr::null_mut();
    }
    let year = tm.year + 1900;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [31, 28 + i32::from(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(0..=days[tm.month as usize]).contains(&tm.day) {
        set_errno(EINVAL);
        return std::ptr::null_mut();
    }
    let text = formatted_ctime(tm);
    ASCTIME_BUFFER.with(|buffer| {
        let output = buffer.get().cast::<u8>();
        unsafe {
            output.copy_from_nonoverlapping(text.as_ptr(), 25);
            if tm.day < 10 {
                output.add(8).write(b'0'); // Legacy MSVCRT day padding.
            }
            output.add(25).write(0);
        }
        output
    })
}

pub unsafe extern "win64" fn ctime64_s(output: *mut u8, capacity: usize, input: *const i64) -> i32 {
    if !output.is_null() && capacity != 0 {
        unsafe { output.write(0) };
    }
    if output.is_null() || capacity < 26 {
        set_errno(EINVAL);
        return EINVAL;
    }
    let mut tm = INVALID_TM;
    let error = unsafe { localtime64_s(&mut tm, input) };
    if error != 0 {
        return error;
    }
    let text = formatted_ctime(tm);
    unsafe {
        output.copy_from_nonoverlapping(text.as_ptr(), 25);
        output.add(25).write(0);
    }
    0
}

pub unsafe extern "win64" fn ctime64(input: *const i64) -> *mut u8 {
    CTIME_BUFFER.with(|buffer| {
        let output = buffer.get().cast::<u8>();
        if unsafe { ctime64_s(output, 26, input) } == 0 {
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
    fn archive_time_exports_normalize_utc_and_bound_output() {
        let mut tm = CrtTm { year: 70, month: 0, day: 1, hour: 25, ..INVALID_TM };
        tm.minute = 0;
        tm.second = 0;
        let timestamp = unsafe { mkgmtime64(&mut tm) };
        assert_eq!(timestamp, 90_000);
        assert_eq!((tm.day, tm.hour, tm.is_dst), (2, 1, 0));

        let mut output = [0xcc; 27];
        assert_eq!(unsafe { ctime64_s(output.as_mut_ptr(), 25, &timestamp) }, EINVAL);
        assert_eq!(output[0], 0);
        assert_eq!(unsafe { ctime64_s(output.as_mut_ptr(), 26, &timestamp) }, 0);
        assert_eq!(output[24..], [b'\n', 0, 0xcc]);
        let mut west = 0;
        assert_eq!(unsafe { get_timezone(&mut west) }, 0);
        assert!((-86_400..86_400).contains(&west));
        let start = clock();
        assert!(start >= 0 && clock() >= start);
    }

    #[test]
    fn ctime64_formats_local_time_and_reuses_the_thread_buffer() {
        let input = 4 * 86_400;
        unsafe {
            let result = ctime64(&input);
            assert!(!result.is_null());
            let text = std::ffi::CStr::from_ptr(result.cast()).to_bytes();
            let local = local_time(input).unwrap().tm;
            assert_eq!(text.len(), 25);
            assert_eq!(&text[8..10], format!("{:2}", local.day).as_bytes());
            assert_eq!(text[24], b'\n');
            assert_eq!(ctime64(&(input + 86_400)), result);
            assert!(ctime64(&-1).is_null());
        }
    }

    #[test]
    fn utc_calendar_and_wide_format_use_guest_layouts() {
        let timestamp = 946_728_000;
        let mut tm = INVALID_TM;
        assert_eq!(unsafe { gmtime64_s(&mut tm, &timestamp) }, 0);
        let format: Vec<_> = "%Y-%m-%d %H:%M 😀".encode_utf16().chain([0]).collect();
        let mut output = [0u16; 32];
        let count =
            unsafe { locale_wcsftime(output.as_mut_ptr(), output.len(), format.as_ptr(), &tm, 0) };
        assert_eq!(
            String::from_utf16_lossy(&output[..count]),
            "2000-01-01 12:00 😀"
        );
        assert_eq!(output[count], 0);
        assert_eq!(unsafe { gmtime64_s(&mut tm, &-1) }, EINVAL);
        assert_eq!(tm.year, -1);
    }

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
    fn mktime64_round_trips_and_normalizes_the_guest_tm() {
        let timestamp = 946_728_000;
        let mut tm = local_time(timestamp).unwrap().tm;
        tm.minute -= 60;
        tm.hour += 1;
        assert_eq!(unsafe { mktime64(&mut tm) }, timestamp);
        assert!((0..60).contains(&tm.minute));
        assert_eq!(unsafe { mktime64(std::ptr::null_mut()) }, -1);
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

pub unsafe extern "win64" fn gmtime64_s(output: *mut CrtTm, input: *const i64) -> i32 {
    if !output.is_null() {
        if !input.is_null() {
            let seconds = unsafe { input.read_unaligned() };
            if (0..=MAX_CRT_TIME).contains(&seconds) {
                if let Some(utc) = broken_down(seconds, gmtime_r) {
                    unsafe { output.write_unaligned(utc.tm) };
                    return 0;
                }
            }
        }
        unsafe { output.write_unaligned(INVALID_TM) };
    }
    set_errno(EINVAL);
    EINVAL
}

pub unsafe extern "win64" fn gmtime64(input: *const i64) -> *mut CrtTm {
    TM_BUFFER.with(|buffer| {
        let output = buffer.get();
        if unsafe { gmtime64_s(output, input) } == 0 {
            output
        } else {
            std::ptr::null_mut()
        }
    })
}

pub extern "win64" fn difftime64(end: i64, start: i64) -> f64 {
    (i128::from(end) - i128::from(start)) as f64
}

fn timezone_name(index: i32) -> Vec<u8> {
    let now = unsafe { time64(std::ptr::null_mut()) };
    if let Some(mut current) = local_time(now) {
        for month in 0..12 {
            current.tm.month = month;
            current.tm.day = 15;
            current.tm.is_dst = -1;
            unsafe { mktime(&mut current) };
            if !current.zone.is_null() && i32::from(current.tm.is_dst > 0) == index {
                return unsafe { std::ffi::CStr::from_ptr(current.zone) }.to_bytes().to_vec();
            }
        }
    }
    Vec::new()
}

pub unsafe extern "win64" fn get_tzname(
    required: *mut usize,
    output: *mut u8,
    capacity: usize,
    index: i32,
) -> i32 {
    if required.is_null() || output.is_null() != (capacity == 0) || !matches!(index, 0 | 1) {
        set_errno(EINVAL);
        return EINVAL;
    }
    let name = timezone_name(index);
    unsafe { required.write_unaligned(name.len() + 1) };
    if capacity == 0 {
        return 0;
    }
    if capacity <= name.len() {
        unsafe { output.write(0) };
        set_errno(34); // ERANGE
        return 34;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(name.as_ptr(), output, name.len());
        output.add(name.len()).write(0);
    }
    0
}

unsafe extern "C" {
    #[link_name = "strftime"]
    fn host_strftime(
        output: *mut u8,
        capacity: usize,
        format: *const u8,
        tm: *const HostTm,
    ) -> usize;
}

pub unsafe extern "win64" fn strftime(
    output: *mut u8,
    capacity: usize,
    format: *const u8,
    tm: *const CrtTm,
) -> usize {
    if output.is_null() || format.is_null() || tm.is_null() || capacity == 0 {
        set_errno(EINVAL);
        return 0;
    }
    let tm = unsafe { tm.read_unaligned() };
    let mut host = HostTm {
        tm,
        offset_east: 0,
        zone: std::ptr::null(),
    };
    unsafe { mktime(&mut host) };
    host.tm = tm;
    let count = unsafe { host_strftime(output, capacity, format, &host) };
    if count == 0 {
        unsafe { output.write(0) };
    }
    count
}

pub unsafe extern "win64" fn locale_strftime(
    output: *mut u8,
    capacity: usize,
    format: *const u8,
    tm: *const CrtTm,
    _time_data: usize,
) -> usize {
    // Mead's guest CRT exposes the C locale.
    unsafe { strftime(output, capacity, format, tm) }
}

pub unsafe extern "win64" fn wcsftime(
    output: *mut u16, capacity: usize, format: *const u16, tm: *const CrtTm,
) -> usize {
    unsafe { locale_wcsftime(output, capacity, format, tm, 0) }
}

pub unsafe extern "win64" fn locale_wcsftime(
    output: *mut u16,
    capacity: usize,
    format: *const u16,
    tm: *const CrtTm,
    _time_data: usize,
) -> usize {
    if output.is_null() || capacity == 0 || tm.is_null() {
        set_errno(EINVAL);
        return 0;
    }
    unsafe { output.write_unaligned(0) };
    let Some(format) = (unsafe { mead_rt::wide_to_string(format) })
        .and_then(|value| std::ffi::CString::new(value).ok())
    else {
        set_errno(EINVAL);
        return 0;
    };
    let Some(buffer_size) = capacity.checked_mul(4) else {
        return 0;
    };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(buffer_size).is_err() {
        set_errno(12);
        return 0;
    }
    bytes.resize(buffer_size, 0);
    let count = unsafe { strftime(bytes.as_mut_ptr(), bytes.len(), format.as_ptr().cast(), tm) };
    let units: Vec<_> = String::from_utf8_lossy(&bytes[..count])
        .encode_utf16()
        .collect();
    if units.len() >= capacity {
        return 0;
    }
    for (index, unit) in units.iter().copied().chain([0]).enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    units.len()
}

const DAYS: [(&str, &str); 7] = [
    ("Sun", "Sunday"),
    ("Mon", "Monday"),
    ("Tue", "Tuesday"),
    ("Wed", "Wednesday"),
    ("Thu", "Thursday"),
    ("Fri", "Friday"),
    ("Sat", "Saturday"),
];

const MONTHS: [(&str, &str); 12] = [
    ("Jan", "January"),
    ("Feb", "February"),
    ("Mar", "March"),
    ("Apr", "April"),
    ("May", "May"),
    ("Jun", "June"),
    ("Jul", "July"),
    ("Aug", "August"),
    ("Sep", "September"),
    ("Oct", "October"),
    ("Nov", "November"),
    ("Dec", "December"),
];

fn locale_names(names: &[(&str, &str)], wide: bool) -> usize {
    let mut text = String::new();
    for (short, full) in names {
        text.push(':');
        text.push_str(short);
        text.push(':');
        text.push_str(full);
    }
    let data: Vec<u8> = if wide {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        text.bytes().chain([0]).collect()
    };
    let output = unsafe { msvcrt::malloc(data.len()) };
    if !output.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len()) };
    }
    output as usize
}

pub extern "win64" fn get_days() -> usize {
    locale_names(&DAYS, false)
}
pub extern "win64" fn get_months() -> usize {
    locale_names(&MONTHS, false)
}
pub extern "win64" fn wide_get_days() -> usize {
    locale_names(&DAYS, true)
}
pub extern "win64" fn wide_get_months() -> usize {
    locale_names(&MONTHS, true)
}

#[repr(C)]
struct TimeNames {
    narrow: [usize; 43],
    calendar_type: i32,
    references: i32,
    wide: [usize; 43],
    locale: usize,
}

pub extern "win64" fn get_time_names() -> usize {
    let names: Vec<_> = DAYS
        .iter()
        .map(|name| name.0)
        .chain(DAYS.iter().map(|name| name.1))
        .chain(MONTHS.iter().map(|name| name.0))
        .chain(MONTHS.iter().map(|name| name.1))
        .chain(["AM", "PM", "MM/dd/yy", "dddd, MMMM dd, yyyy", "HH:mm:ss"])
        .collect();
    let narrow_size: usize = names.iter().map(|name| name.len() + 1).sum();
    let wide_offset = (size_of::<TimeNames>() + narrow_size).next_multiple_of(2);
    let locale = [
        b'e' as u16,
        b'n' as u16,
        b'-' as u16,
        b'U' as u16,
        b'S' as u16,
        0,
    ];
    let total = wide_offset + 2 * (narrow_size + locale.len());
    let block = unsafe { msvcrt::malloc(total) };
    if block.is_null() {
        return 0;
    }
    let mut narrow_cursor = unsafe { block.add(size_of::<TimeNames>()) };
    let mut wide_cursor = unsafe { block.add(wide_offset).cast::<u16>() };
    let mut time_names = TimeNames {
        narrow: [0; 43],
        calendar_type: 1,
        references: -1,
        wide: [0; 43],
        locale: 0,
    };
    for (index, name) in names.into_iter().enumerate() {
        time_names.narrow[index] = narrow_cursor as usize;
        time_names.wide[index] = wide_cursor as usize;
        for byte in name.bytes().chain([0]) {
            unsafe {
                narrow_cursor.write(byte);
                wide_cursor.write(u16::from(byte));
                narrow_cursor = narrow_cursor.add(1);
                wide_cursor = wide_cursor.add(1);
            }
        }
    }
    time_names.locale = wide_cursor as usize;
    unsafe {
        std::ptr::copy_nonoverlapping(locale.as_ptr(), wide_cursor, locale.len());
        block.cast::<TimeNames>().write(time_names);
    }
    block as usize
}

#[test]
fn crt_time_names_own_both_string_tables() {
    let first = get_time_names();
    let second = get_time_names();
    assert_ne!(first, 0);
    assert_ne!(first, second);
    assert_eq!(std::mem::offset_of!(TimeNames, wide), 352);
    let names = unsafe { &*(second as *const TimeNames) };
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(names.narrow[7] as *const c_char) }.to_bytes(),
        b"Sunday"
    );
    msvcrt::free(first as *mut u8);
    assert_eq!(
        unsafe { mead_rt::wide_to_string(names.wide[26] as *const u16) }.as_deref(),
        Some("January")
    );
    assert_eq!(
        unsafe { mead_rt::wide_to_string(names.locale as *const u16) }.as_deref(),
        Some("en-US")
    );
    msvcrt::free(second as *mut u8);
}
