//! OLE Automation DATE and DOS date/time conversions for Linux guests.

use crate::ucrt::linux_time::{utc_components, utc_seconds};

const DAY: i64 = 86_400;
const EPOCH: i64 = -2_209_161_600;

fn to_date(fields: [u16; 7]) -> Option<f64> {
    let [year, month, _, day, hour, minute, second] = fields;
    if !(100..=9999).contains(&year) || day > 31 {
        return None;
    }
    let start = utc_seconds(year, month, 1, hour, minute, second)?;
    let seconds = start + (i64::from(day) - 1) * DAY - EPOCH;
    let days = seconds.div_euclid(DAY);
    let fraction = seconds.rem_euclid(DAY) as f64 / DAY as f64;
    let date = days as f64 + if days < 0 { -fraction } else { fraction };
    from_date(date).map(|_| date)
}

fn from_date(date: f64) -> Option<[u16; 7]> {
    if !(-657_435.0 < date && date < 2_958_466.0) {
        return None;
    }
    let days = date.trunc() as i64;
    let seconds = (date.fract().abs() * DAY as f64).round() as i64;
    let fields = utc_components(EPOCH + days * DAY + seconds)?;
    (100..=9999).contains(&fields[0]).then_some(fields)
}

pub unsafe extern "win64" fn SystemTimeToVariantTime(time: *const u16, output: *mut f64) -> i32 {
    if time.is_null() || output.is_null() {
        return 0;
    }
    let fields = unsafe { time.cast::<[u16; 7]>().read_unaligned() };
    let Some(date) = to_date(fields) else {
        return 0;
    };
    unsafe { output.write_unaligned(date) };
    1
}

pub unsafe extern "win64" fn VariantTimeToSystemTime(date: f64, output: *mut u16) -> i32 {
    if output.is_null() {
        return 0;
    }
    let Some([year, month, weekday, day, hour, minute, second]) = from_date(date) else {
        return 0;
    };
    unsafe {
        output
            .cast::<[u16; 8]>()
            .write_unaligned([year, month, weekday, day, hour, minute, second, 0])
    };
    1
}

pub unsafe extern "win64" fn DosDateTimeToVariantTime(
    date: u16,
    time: u16,
    output: *mut f64,
) -> i32 {
    if output.is_null() || date >> 9 > 119 {
        return 0;
    }
    let date = to_date([
        1980 + (date >> 9),
        (date >> 5) & 15,
        0,
        date & 31,
        time >> 11,
        (time >> 5) & 63,
        (time & 31) * 2,
    ]);
    let Some(date) = date else {
        return 0;
    };
    unsafe { output.write_unaligned(date) };
    1
}

pub unsafe extern "win64" fn VariantTimeToDosDateTime(
    value: f64,
    date: *mut u16,
    time: *mut u16,
) -> i32 {
    if date.is_null() || time.is_null() {
        return 0;
    }
    let Some([year, month, _, day, hour, minute, second]) = from_date(value) else {
        return 0;
    };
    if !(1980..=2099).contains(&year) {
        return 0;
    }
    unsafe {
        date.write_unaligned(((year - 1980) << 9) | (month << 5) | day);
        time.write_unaligned((hour << 11) | (minute << 5) | (second / 2));
    }
    1
}

const INVALID: i32 = 0x8007_0057u32 as i32;
const TIME_ONLY: u32 = 1;
const DATE_ONLY: u32 = 2;
const VALID_DATE: u32 = 4;
const GREGORIAN: u32 = 0x100;

pub unsafe extern "win64" fn VarDateFromUdate(
    input: *const u16,
    flags: u32,
    output: *mut f64,
) -> i32 {
    unsafe { VarDateFromUdateEx(input, 0x0409, flags, output) }
}

pub unsafe extern "win64" fn VarDateFromUdateEx(
    input: *const u16,
    _locale: u32,
    flags: u32,
    output: *mut f64,
) -> i32 {
    if input.is_null()
        || output.is_null()
        || flags & !(TIME_ONLY | DATE_ONLY | VALID_DATE | GREGORIAN) != 0
    {
        return INVALID;
    }
    let [year, month, weekday, day, hour, minute, second] =
        unsafe { input.cast::<[u16; 7]>().read_unaligned() };
    let Some(value) = to_date([year, month, weekday, day, hour, minute, second]) else {
        return INVALID;
    };
    let value = if flags & TIME_ONLY != 0 {
        value.fract().abs()
    } else if flags & DATE_ONLY != 0 {
        value.trunc()
    } else {
        value
    };
    unsafe { output.write_unaligned(value) };
    0
}

pub unsafe extern "win64" fn VarUdateFromDate(value: f64, flags: u32, output: *mut u16) -> i32 {
    if output.is_null() || flags & !(TIME_ONLY | DATE_ONLY | VALID_DATE | GREGORIAN) != 0 {
        return INVALID;
    }
    let Some([year, month, weekday, day, hour, minute, second]) = from_date(value) else {
        return INVALID;
    };
    let day_of_year = match (
        utc_seconds(year, 1, 1, 0, 0, 0),
        utc_seconds(year, month, day, 0, 0, 0),
    ) {
        (Some(start), Some(date)) => ((date - start) / DAY + 1) as u16,
        _ => return INVALID,
    };
    unsafe {
        output.cast::<[u16; 9]>().write_unaligned([
            year,
            month,
            weekday,
            day,
            hour,
            minute,
            second,
            0,
            day_of_year,
        ]);
    }
    0
}

#[test]
fn unpacked_automation_dates_report_day_of_year_and_value_flags() {
    let input = [2024u16, 3, 0, 1, 6, 0, 0, 0, 0];
    let mut output = [0u16; 9];
    let mut value = 0.0;
    unsafe {
        assert_eq!(VarDateFromUdate(input.as_ptr(), 0, &mut value), 0);
        assert_eq!(VarUdateFromDate(value, 0, output.as_mut_ptr()), 0);
        assert_eq!(
            (output[0], output[1], output[3], output[4], output[8]),
            (2024, 3, 1, 6, 61)
        );
        assert_eq!(
            VarDateFromUdateEx(input.as_ptr(), 0x409, TIME_ONLY, &mut value),
            0
        );
        assert_eq!(value, 0.25);
        assert_eq!(VarDateFromUdate(input.as_ptr(), DATE_ONLY, &mut value), 0);
        assert_eq!(value.fract(), 0.0);
    }
}

#[test]
fn automation_dates_handle_negative_fractions_rollover_and_dos_fields() {
    let mut time = [0u16; 8];
    let mut date = 0.0;
    unsafe {
        assert_eq!(VariantTimeToSystemTime(-1.25, time.as_mut_ptr()), 1);
        assert_eq!((time[0], time[1], time[3], time[4]), (1899, 12, 29, 6));
        assert_eq!(SystemTimeToVariantTime(time.as_ptr(), &mut date), 1);
        assert_eq!(date, -1.25);
        let rolled = [2001u16, 2, 0, 29, 0, 0, 0, 0];
        assert_eq!(SystemTimeToVariantTime(rolled.as_ptr(), &mut date), 1);
        assert_eq!(VariantTimeToSystemTime(date, time.as_mut_ptr()), 1);
        assert_eq!((time[1], time[3]), (3, 1));
        let (mut dos_date, mut dos_time) = (0, 0);
        assert_eq!(DosDateTimeToVariantTime(0x5021, 0x6083, &mut date), 1);
        assert_eq!(
            VariantTimeToDosDateTime(date, &mut dos_date, &mut dos_time),
            1
        );
        assert_eq!((dos_date, dos_time), (0x5021, 0x6083));
    }
}
