//! Locale APIs for Mead's configured English and invariant locales.

use mead_rt as rt;

const EN_US: u32 = 0x0409;
const INVARIANT: u32 = 0x007f;

fn locale(id: *const u16) -> Option<u32> {
    match unsafe { rt::wide_to_string(id) }.as_deref() {
        None => Some(EN_US),
        Some("") => Some(INVARIANT),
        Some(name) if name.eq_ignore_ascii_case("en-US") => Some(EN_US),
        _ => None,
    }
}

fn locale_name(id: u32) -> Option<&'static str> {
    match id {
        0x0400 | 0x0800 | EN_US => Some("en-US"),
        INVARIANT => Some(""),
        _ => None,
    }
}

pub(super) fn locale_name_for_lcid(id: u32) -> Option<&'static [u16]> {
    const EN_US_NAME: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16, 0];
    match locale_name(super::ConvertDefaultLocale(id))? {
        "" => Some(&[0]),
        _ => Some(EN_US_NAME),
    }
}

unsafe fn write(text: &str, output: *mut u16, len: i32, terminate: bool) -> i32 {
    let mut units: Vec<_> = text.encode_utf16().collect();
    if terminate {
        units.push(0);
    }
    if len == 0 {
        return units.len() as i32;
    }
    if len < 0 || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if (len as usize) < units.len() {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    units.len() as i32
}

pub unsafe extern "win64" fn GetUserDefaultLocaleName(output: *mut u16, len: i32) -> i32 {
    unsafe { write("en-US", output, len, true) }
}

pub unsafe extern "win64" fn IsValidLocaleName(name: *const u16) -> i32 {
    i32::from(!name.is_null() && locale(name).is_some())
}

pub unsafe extern "win64" fn LCIDToLocaleName(
    id: u32,
    output: *mut u16,
    len: i32,
    flags: u32,
) -> i32 {
    if flags & !0x0800_0000 != 0 {
        return 0;
    }
    let Some(name) = locale_name(id) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    unsafe { write(name, output, len, true) }
}

pub unsafe extern "win64" fn LocaleNameToLCID(name: *const u16, flags: u32) -> u32 {
    if flags & !0x0800_0000 != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    locale(name).unwrap_or_else(|| {
        rt::set_guest_last_error(87);
        0
    })
}

pub unsafe extern "win64" fn EnumSystemLocalesEx(
    callback: usize,
    flags: u32,
    data: isize,
    reserved: *const u8,
) -> i32 {
    if callback == 0 || !reserved.is_null() || flags & !0x3f != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let callback: unsafe extern "win64" fn(*mut u16, u32, isize) -> i32 =
        unsafe { std::mem::transmute(callback) };
    let mut name = [101, 110, 45, 85, 83, 0];
    const ENGLISH_FLAGS: u32 = 0x21; // LOCALE_WINDOWS | LOCALE_SPECIFICDATA
    if flags == 0 || flags & ENGLISH_FLAGS != 0 {
        unsafe { callback(name.as_mut_ptr(), ENGLISH_FLAGS, data) };
    }
    1
}

enum LocaleValue {
    Text(&'static str),
    Number(u32),
}

fn locale_value(id: u32, kind: u32) -> Option<LocaleValue> {
    const RETURN_NUMBER: u32 = 0x2000_0000;
    let field = kind & 0xffff;
    let value = match field {
        0x0001 => {
            if id == INVARIANT {
                "007f"
            } else {
                "0409"
            }
        }
        0x0002 | 0x1001 => "English (United States)",
        0x0003 => "ENU",
        0x0004 => "English",
        0x0005 | 0x000a => "1",
        0x0006 | 0x1002 => "United States",
        0x000b => "437",
        0x1004 => "1252",
        0x1003 => "h:mm:ss tt",
        0x000c => ",",
        0x000e => ".",
        0x000f => ",",
        0x0010 => "3;0",
        0x0011 => "2",
        0x0012 => "1",
        0x0013 => "0123456789",
        0x0014 => "$",
        0x0015 => "USD",
        0x0016 => ".",
        0x0017 => ",",
        0x0018 => "3;0",
        0x0019 | 0x001a => "2",
        0x001b | 0x001c => "0",
        0x001d => "/",
        0x001e => ":",
        0x001f => "M/d/yyyy",
        0x0020 => "dddd, MMMM d, yyyy",
        0x0028 => "AM",
        0x0029 => "PM",
        0x005a => "en",
        0x005c => locale_name(id).unwrap(),
        _ => return None,
    };
    if kind & RETURN_NUMBER == 0 {
        return Some(LocaleValue::Text(value));
    }
    let number = if field == 1 {
        u32::from_str_radix(value, 16).ok()?
    } else {
        value.parse().ok()?
    };
    Some(LocaleValue::Number(number))
}

unsafe fn write_locale_number(number: u32, output: *mut u8, count: i32, units: i32) -> i32 {
    if count == 0 {
        return units;
    }
    if count < 0 || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if count < units {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { output.cast::<u32>().write_unaligned(number) };
    units
}

pub unsafe extern "win64" fn GetLocaleInfoEx(
    name: *const u16,
    kind: u32,
    output: *mut u16,
    count: i32,
) -> i32 {
    match locale(name).and_then(|id| locale_value(id, kind)) {
        Some(LocaleValue::Text(value)) => unsafe { write(value, output, count, true) },
        Some(LocaleValue::Number(number)) => unsafe { write_locale_number(number, output.cast(), count, 2) },
        None => {
            rt::set_guest_last_error(87);
            0
        }
    }
}

pub(super) unsafe fn locale_info_ansi(
    lcid: u32, kind: u32, output: *mut u8, count: i32,
) -> i32 {
    let id = super::ConvertDefaultLocale(lcid);
    match locale_name(id).and_then(|_| locale_value(id, kind)) {
        Some(LocaleValue::Text(value)) => {
            // All current values in Mead's English and invariant tables are ASCII.
            let needed = value.len() as i32 + 1;
            if count == 0 {
                return needed;
            }
            if count < 0 || output.is_null() {
                rt::set_guest_last_error(87);
                return 0;
            }
            if count < needed {
                rt::set_guest_last_error(122);
                return 0;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len());
                output.add(value.len()).write(0);
            }
            needed
        }
        Some(LocaleValue::Number(number)) => unsafe { write_locale_number(number, output, count, 4) },
        None => {
            rt::set_guest_last_error(87);
            0
        }
    }
}

fn time_fields(input: *const u16) -> Option<[u16; 7]> {
    if input.is_null() {
        let mut fields = [0; 8];
        unsafe { super::GetLocalTime(fields.as_mut_ptr()) };
        return (fields[0] != 0).then(|| fields[..7].try_into().unwrap());
    }
    Some(unsafe { input.cast::<[u16; 7]>().read_unaligned() })
}

fn format_fields(pattern: &str, fields: [u16; 7], date: bool) -> String {
    const WEEKDAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let [year, month, weekday, day, hour, minute, second] = fields;
    let mut output = String::new();
    let mut pattern = pattern.chars().peekable();
    let mut literal = false;
    while let Some(ch) = pattern.next() {
        if ch == '\'' {
            if pattern.next_if_eq(&ch).is_some() {
                output.push(ch);
            } else {
                literal = !literal;
            }
            continue;
        }
        let tokens = if date { "dMyg" } else { "hHmst" };
        if literal || !tokens.contains(ch) {
            output.push(ch);
            continue;
        }
        let mut count = 1;
        while pattern.next_if_eq(&ch).is_some() {
            count += 1;
        }
        let name = match ch {
            'd' if count >= 3 => WEEKDAYS.get(weekday as usize).copied(),
            'M' if count >= 3 => MONTHS.get(month.saturating_sub(1) as usize).copied(),
            'g' => Some("AD"),
            't' => Some(if hour < 12 { "AM" } else { "PM" }),
            _ => None,
        };
        if let Some(name) = name {
            let length = if ch == 't' && count == 1 {
                1
            } else if count == 3 && matches!(ch, 'd' | 'M') {
                3
            } else {
                name.len()
            };
            output.push_str(&name[..length]);
        } else {
            let value = match ch {
                'd' => day,
                'M' => month,
                'y' if count < 3 => year % 100,
                'y' => year,
                'h' => (hour + 11) % 12 + 1,
                'H' => hour,
                'm' => minute,
                's' => second,
                _ => 0,
            };
            let padding = if ch == 'y' && count >= 3 {
                4
            } else {
                count.min(2)
            };
            output.push_str(&format!("{value:0padding$}"));
        }
    }
    output
}

pub unsafe extern "win64" fn GetTimeFormatEx(
    name: *const u16,
    flags: u32,
    time: *const u16,
    format: *const u16,
    output: *mut u16,
    count: i32,
) -> i32 {
    let Some(fields) =
        time_fields(time).filter(|fields| fields[4] < 24 && fields[5] < 60 && fields[6] < 60)
    else {
        rt::set_guest_last_error(87);
        return 0;
    };
    if locale(name).is_none() || flags & !0x8000_000f != 0 || (!format.is_null() && flags != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let pattern = unsafe { rt::wide_to_string(format) }.unwrap_or_else(|| {
        let hour = if flags & 8 != 0 { "H" } else { "h" };
        let minutes = if flags & 1 != 0 {
            ""
        } else if flags & 2 != 0 {
            ":mm"
        } else {
            ":mm:ss"
        };
        let marker = if flags & 4 != 0 { "" } else { " tt" };
        format!("{hour}{minutes}{marker}")
    });
    unsafe { write(&format_fields(&pattern, fields, false), output, count, true) }
}

pub unsafe extern "win64" fn GetDateFormatEx(
    name: *const u16,
    flags: u32,
    date: *const u16,
    format: *const u16,
    output: *mut u16,
    count: i32,
    calendar: *const u16,
) -> i32 {
    use crate::ucrt::linux_time::{utc_components, utc_seconds};
    let Some(mut fields) = time_fields(date) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let Some(actual) =
        utc_seconds(fields[0], fields[1], fields[3], 0, 0, 0).and_then(utc_components)
    else {
        rt::set_guest_last_error(87);
        return 0;
    };
    const DATE_STYLE: u32 = 0x8b;
    let style = flags & DATE_STYLE;
    if locale(name).is_none()
        || flags & !0xc000_00ff != 0
        || style.count_ones() > 1
        || (!format.is_null() && flags & 0xff != 0)
        || !calendar.is_null()
        || actual[..2] != fields[..2]
        || actual[3] != fields[3]
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    fields[2] = actual[2];
    let pattern = unsafe { rt::wide_to_string(format) }.unwrap_or_else(|| {
        match style {
            2 => "dddd, MMMM d, yyyy",
            8 => "MMMM yyyy",
            0x80 => "MMMM d",
            _ => "M/d/yyyy",
        }
        .into()
    });
    unsafe { write(&format_fields(&pattern, fields, true), output, count, true) }
}

fn counted_text(input: *const u16, length: i32) -> Option<String> {
    if input.is_null() || length < -1 {
        return None;
    }
    if length == -1 {
        return unsafe { rt::wide_to_string(input) };
    }
    let units = (0..length as usize)
        .map(|index| unsafe { input.add(index).read_unaligned() })
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&units))
}

pub unsafe extern "win64" fn CompareStringEx(
    name: *const u16,
    flags: u32,
    left: *const u16,
    left_len: i32,
    right: *const u16,
    right_len: i32,
    version: *const u8,
    reserved: *const u8,
    param: isize,
) -> i32 {
    if locale(name).is_none()
        || !version.is_null()
        || !reserved.is_null()
        || param != 0
        || flags & !0x1001 != 0
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    let (Some(mut left), Some(mut right)) =
        (counted_text(left, left_len), counted_text(right, right_len))
    else {
        rt::set_guest_last_error(87);
        return 0;
    };
    if flags & 1 != 0 {
        left = left.to_lowercase();
        right = right.to_lowercase();
    }
    match left.encode_utf16().cmp(right.encode_utf16()) {
        std::cmp::Ordering::Less => 1,
        std::cmp::Ordering::Equal => 2,
        std::cmp::Ordering::Greater => 3,
    }
}

pub unsafe extern "win64" fn LCMapStringEx(
    name: *const u16,
    flags: u32,
    input: *const u16,
    length: i32,
    output: *mut u16,
    capacity: i32,
    version: *const u8,
    reserved: *const u8,
    param: isize,
) -> i32 {
    if locale(name).is_none()
        || !version.is_null()
        || !reserved.is_null()
        || param != 0
        || length == 0
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(input) = counted_text(input, length) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let mapped = match flags & !0x0100_0000 {
        0x100 => input.to_lowercase(),
        0x200 => input.to_uppercase(),
        _ => {
            rt::set_guest_last_error(1004);
            return 0;
        }
    };
    unsafe { write(&mapped, output, capacity, length == -1) }
}

pub unsafe extern "win64" fn GetStringTypeExW(
    _locale: u32,
    kind: u32,
    input: *const u16,
    length: i32,
    output: *mut u16,
) -> i32 {
    if input.is_null() || output.is_null() || length == 0 || length < -1 || kind != 1 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let count = if length == -1 {
        (unsafe { super::lstrlenW(input) }) as usize + 1
    } else {
        length as usize
    };
    for index in 0..count {
        let unit = unsafe { input.add(index).read_unaligned() };
        let flags = char::from_u32(u32::from(unit)).map_or(0, |ch| {
            u16::from(ch.is_uppercase())
                | u16::from(ch.is_lowercase()) << 1
                | u16::from(ch.is_ascii_digit()) << 2
                | u16::from(ch.is_whitespace()) << 3
                | u16::from(ch.is_ascii_punctuation()) << 4
                | u16::from(ch.is_control()) << 5
                | u16::from(ch == '\t' || ch == ' ') << 6
                | u16::from(ch.is_ascii_hexdigit()) << 7
                | u16::from(ch.is_alphabetic()) << 8
                | 0x200
        });
        unsafe { output.add(index).write_unaligned(flags) };
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_windows_patterns_with_english_months_and_quoted_literals() {
        let fields = [2026, 11, 5, 20, 15, 5, 9];
        assert_eq!(format_fields("ddd, MMM d, yyyy", fields, true), "Fri, Nov 20, 2026");
        assert_eq!(format_fields("h:mm:ss tt 'local'", fields, false), "3:05:09 PM local");
    }
}
