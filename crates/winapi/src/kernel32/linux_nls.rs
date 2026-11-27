//! Locale APIs for Mead's configured English and invariant locales.

mod number;
pub use number::{GetCurrencyFormatA, GetCurrencyFormatW, GetCurrencyFormatEx, GetNumberFormatA, GetNumberFormatEx, GetNumberFormatW, number_format};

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

pub unsafe extern "win64" fn GetSystemDefaultLocaleName(output: *mut u16, len: i32) -> i32 {
    unsafe { write("en-US", output, len, true) }
}

pub unsafe extern "win64" fn ResolveLocaleName(name: *const u16, output: *mut u16, len: i32) -> i32 {
    let Some(name) = (unsafe { rt::wide_to_string(name) }) else {
        return unsafe { GetUserDefaultLocaleName(output, len) };
    };
    if !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let english = name.split(['-', '_']).next().is_some_and(|language| language.eq_ignore_ascii_case("en"));
    unsafe { write(if english { "en-US" } else { "" }, output, len, true) }
}

#[test]
fn locale_resolution_supports_fallback_and_buffer_queries() {
    let input: Vec<_> = "en-XA".encode_utf16().chain([0]).collect();
    let unknown: Vec<_> = "qq-ZZ".encode_utf16().chain([0]).collect();
    let mut output = [0u16; 6];
    unsafe {
        assert_eq!(ResolveLocaleName(input.as_ptr(), std::ptr::null_mut(), 0), 6);
        assert_eq!(ResolveLocaleName(input.as_ptr(), output.as_mut_ptr(), 5), 0);
        assert_eq!(ResolveLocaleName(input.as_ptr(), output.as_mut_ptr(), 6), 6);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some("en-US"));
        assert_eq!(ResolveLocaleName(unknown.as_ptr(), output.as_mut_ptr(), 6), 1);
        assert_eq!(output[0], 0);
        assert_eq!(GetSystemDefaultLocaleName(output.as_mut_ptr(), 6), 6);
    }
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

pub fn enum_ui_language_name(flags: u32) -> Option<&'static str> {
    match flags {
        0 | 4 => Some("0409"),
        8 => Some("en-US"),
        _ => {
            rt::set_guest_last_error(1004);
            None
        }
    }
}

macro_rules! enum_ui_languages {
    ($name:ident, $unit:ty, $encode:expr) => {
        pub unsafe extern "win64" fn $name(callback: usize, flags: u32, data: isize) -> i32 {
            if callback == 0 {
                rt::set_guest_last_error(87);
                return 0;
            }
            let Some(name) = enum_ui_language_name(flags) else { return 0; };
            let mut text: Vec<$unit> = $encode(name);
            text.push(0);
            let callback: unsafe extern "win64" fn(*mut $unit, isize) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(text.as_mut_ptr(), data) };
            1
        }
    };
}

enum_ui_languages!(EnumUILanguagesA, u8, |name: &str| name.as_bytes().to_vec());
enum_ui_languages!(EnumUILanguagesW, u16, |name: &str| name.encode_utf16().collect());

#[test]
fn ui_language_enumeration_formats_names_and_identifiers() {
    extern "win64" fn ansi(name: *mut u8, data: isize) -> i32 {
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes(), b"0409");
        assert_eq!(data, -42);
        0
    }
    extern "win64" fn wide(name: *mut u16, data: isize) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(name) }.as_deref(), Some("en-US"));
        assert_eq!(data, 42);
        0
    }
    unsafe {
        assert_eq!(EnumUILanguagesA(ansi as *const () as usize, 0, -42), 1);
        assert_eq!(EnumUILanguagesW(wide as *const () as usize, 8, 42), 1);
        assert_eq!(EnumUILanguagesW(wide as *const () as usize, 12, 42), 0);
        assert_eq!(rt::guest_last_error(), 1004);
    }
}

pub fn enum_system_lcid_names(flags: u32) -> Option<impl Iterator<Item = String>> {
    if flags & !7 != 0 || flags & 3 == 3 {
        rt::set_guest_last_error(1004);
        return None;
    }
    Some([EN_US].into_iter().map(|id| format!("{id:08x}")))
}

pub fn enum_system_locale_name(flags: u32) -> Result<Option<(&'static str, u32)>, u32> {
    if flags & !0x3f != 0 {
        return Err(1004);
    }
    const ENGLISH_FLAGS: u32 = 0x21;
    Ok((flags == 0 || flags & ENGLISH_FLAGS != 0).then_some(("en-US", ENGLISH_FLAGS)))
}

pub unsafe extern "win64" fn EnumSystemLocalesA(callback: usize, flags: u32) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(names) = enum_system_lcid_names(flags) else { return 0; };
    let callback: unsafe extern "win64" fn(*mut u8) -> i32 = unsafe { std::mem::transmute(callback) };
    for name in names {
        let mut bytes = name.into_bytes();
        bytes.push(0);
        if unsafe { callback(bytes.as_mut_ptr()) } == 0 {
            break;
        }
    }
    1
}

pub unsafe extern "win64" fn EnumSystemLocalesW(callback: usize, flags: u32) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(names) = enum_system_lcid_names(flags) else { return 0; };
    let callback: unsafe extern "win64" fn(*mut u16) -> i32 = unsafe { std::mem::transmute(callback) };
    for name in names {
        let mut units: Vec<_> = name.encode_utf16().chain([0]).collect();
        if unsafe { callback(units.as_mut_ptr()) } == 0 {
            break;
        }
    }
    1
}

pub unsafe extern "win64" fn EnumSystemLocalesEx(
    callback: usize,
    flags: u32,
    data: isize,
    reserved: *const u8,
) -> i32 {
    if callback == 0 || !reserved.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let entry = match enum_system_locale_name(flags) {
        Ok(entry) => entry,
        Err(error) => {
            rt::set_guest_last_error(error);
            return 0;
        }
    };
    let callback: unsafe extern "win64" fn(*mut u16, u32, isize) -> i32 =
        unsafe { std::mem::transmute(callback) };
    if let Some((name, flags)) = entry {
        let mut units: Vec<_> = name.encode_utf16().chain([0]).collect();
        unsafe { callback(units.as_mut_ptr(), flags, data) };
    }
    1
}

#[test]
fn locale_enumeration_uses_lcid_strings_and_extended_flags() {
    extern "win64" fn legacy(name: *mut u8) -> i32 {
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes(), b"00000409");
        0
    }
    extern "win64" fn extended(name: *mut u16, flags: u32, data: isize) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(name) }.as_deref(), Some("en-US"));
        assert_eq!((flags, data), (0x21, -17));
        0
    }
    unsafe {
        assert_eq!(EnumSystemLocalesA(legacy as *const () as usize, 0), 1);
        assert_eq!(EnumSystemLocalesEx(extended as *const () as usize, 0, -17, std::ptr::null()), 1);
        assert_eq!(EnumSystemLocalesA(legacy as *const () as usize, 3), 0);
        assert_eq!(rt::guest_last_error(), 1004);
    }
}

const CAL_RETURN_NUMBER: u32 = 0x2000_0000;

fn gregorian_field(kind: u32) -> Option<&'static str> {
    if kind & !(0x6000_0000 | 0x8000_0000 | 0xffff) != 0 {
        return None;
    }
    const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
    const SHORT_DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const SHORTEST_DAYS: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
    const MONTHS: [&str; 13] = [
        "January", "February", "March", "April", "May", "June", "July", "August",
        "September", "October", "November", "December", "",
    ];
    const SHORT_MONTHS: [&str; 13] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "",
    ];
    let field = (kind & 0xffff) as usize;
    Some(match field {
        1 => "1",
        2 => "Gregorian Calendar",
        3 => "1",
        4 => "A.D.",
        5 => "M/d/yyyy",
        6 => "dddd, MMMM d, yyyy",
        7..=13 => DAYS[field - 7],
        14..=20 => SHORT_DAYS[field - 14],
        21..=33 => MONTHS[field - 21],
        34..=46 => SHORT_MONTHS[field - 34],
        47 => "MMMM yyyy",
        48 => "2049",
        49..=55 => SHORTEST_DAYS[field - 49],
        _ => return None,
    })
}

pub fn enum_calendar_value(locale: u32, calendar: u32, kind: u32) -> Option<&'static str> {
    if locale_name(locale).is_some() && matches!(calendar, 1 | u32::MAX) && kind & CAL_RETURN_NUMBER == 0 {
        if let Some(value) = gregorian_field(kind) {
            return Some(value);
        }
    }
    rt::set_guest_last_error(87);
    None
}

unsafe fn calendar_info(
    calendar: u32, kind: u32, output: *mut u8, count: i32, number: *mut u32, wide: bool,
) -> i32 {
    let Some(value) = gregorian_field(kind).filter(|_| calendar == 1) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    if kind & CAL_RETURN_NUMBER != 0 {
        let Ok(value) = value.parse::<u32>() else {
            rt::set_guest_last_error(87);
            return 0;
        };
        if number.is_null() || !output.is_null() || count != 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        unsafe { number.write_unaligned(value) };
        return if wide { 2 } else { 4 };
    }
    if wide {
        return unsafe { write(value, output.cast(), count, true) };
    }
    let required = value.len() as i32 + 1;
    if count == 0 {
        return required;
    }
    if count < 0 || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if count < required {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len());
        output.add(value.len()).write(0);
    }
    required
}

macro_rules! calendar_info_lcid {
    ($name:ident, $unit:ty, $wide:literal) => {
        pub unsafe extern "win64" fn $name(
            locale: u32, calendar: u32, kind: u32, output: *mut $unit, count: i32, number: *mut u32,
        ) -> i32 {
            if locale_name(locale).is_none() {
                rt::set_guest_last_error(87);
                return 0;
            }
            unsafe { calendar_info(calendar, kind, output.cast(), count, number, $wide) }
        }
    };
}

calendar_info_lcid!(GetCalendarInfoA, u8, false);
calendar_info_lcid!(GetCalendarInfoW, u16, true);

pub unsafe extern "win64" fn GetCalendarInfoEx(
    name: *const u16, calendar: u32, reserved: *const u16, kind: u32,
    output: *mut u16, count: i32, number: *mut u32,
) -> i32 {
    if !reserved.is_null() || locale(name).is_none() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { calendar_info(calendar, kind, output.cast(), count, number, true) }
}

macro_rules! enum_calendar_info {
    ($name:ident, $unit:ty, $encode:expr) => {
        pub unsafe extern "win64" fn $name(callback: usize, locale: u32, calendar: u32, kind: u32) -> i32 {
            if callback == 0 {
                rt::set_guest_last_error(87);
                return 0;
            }
            let Some(value) = enum_calendar_value(locale, calendar, kind) else { return 0; };
            let mut units: Vec<$unit> = $encode(value);
            units.push(0);
            let callback: unsafe extern "win64" fn(*mut $unit) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(units.as_mut_ptr()) };
            1
        }
    };
}

enum_calendar_info!(EnumCalendarInfoA, u8, |text: &str| text.as_bytes().to_vec());
enum_calendar_info!(EnumCalendarInfoW, u16, |text: &str| text.encode_utf16().collect());

pub unsafe fn enum_calendar_value_by_name(
    name: *const u16, calendar: u32, reserved: *const u16, kind: u32,
) -> Option<&'static str> {
    if !reserved.is_null() {
        rt::set_guest_last_error(87);
        return None;
    }
    let Some(id) = locale(name) else {
        rt::set_guest_last_error(87);
        return None;
    };
    enum_calendar_value(id, calendar, kind)
}

macro_rules! enum_calendar_info_ex {
    ($name:ident, $unit:ty, $encode:expr) => {
        pub unsafe extern "win64" fn $name(callback: usize, locale: u32, calendar: u32, kind: u32) -> i32 {
            if callback == 0 {
                rt::set_guest_last_error(87);
                return 0;
            }
            let Some(value) = enum_calendar_value(locale, calendar, kind) else { return 0; };
            let mut units: Vec<$unit> = $encode(value);
            units.push(0);
            let callback: unsafe extern "win64" fn(*mut $unit, u32) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(units.as_mut_ptr(), 1) };
            1
        }
    };
}

enum_calendar_info_ex!(EnumCalendarInfoExA, u8, |value: &str| value.as_bytes().to_vec());
enum_calendar_info_ex!(EnumCalendarInfoExW, u16, |value: &str| value.encode_utf16().collect());

pub unsafe extern "win64" fn EnumCalendarInfoExEx(
    callback: usize, name: *const u16, calendar: u32, reserved: *const u16, kind: u32, data: isize,
) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(value) = (unsafe { enum_calendar_value_by_name(name, calendar, reserved, kind) }) else {
        return 0;
    };
    let mut units: Vec<_> = value.encode_utf16().chain([0]).collect();
    let callback: unsafe extern "win64" fn(*mut u16, u32, *mut u16, isize) -> i32 =
        unsafe { std::mem::transmute(callback) };
    unsafe { callback(units.as_mut_ptr(), 1, std::ptr::null_mut(), data) };
    1
}

#[test]
fn calendar_queries_and_enumeration_share_gregorian_fields() {
    extern "win64" fn first(value: *mut u16) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(value) }.as_deref(), Some("A.D."));
        0
    }
    extern "win64" fn extended(value: *mut u16, calendar: u32, reserved: *mut u16, data: isize) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(value) }.as_deref(), Some("Gregorian Calendar"));
        assert_eq!(calendar, 1);
        assert!(reserved.is_null());
        assert_eq!(data, -42);
        0
    }
    let mut number = 0;
    let mut name = [0u8; 8];
    unsafe {
        assert_eq!(GetCalendarInfoW(EN_US, 1, CAL_RETURN_NUMBER | 1, std::ptr::null_mut(), 0, &mut number), 2);
        assert_eq!(number, 1);
        assert_eq!(GetCalendarInfoA(EN_US, 1, 7, name.as_mut_ptr(), 8, std::ptr::null_mut()), 7);
        assert_eq!(&name[..7], b"Monday\0");
        assert_eq!(EnumCalendarInfoW(first as *const () as usize, EN_US, u32::MAX, 4), 1);
        assert_eq!(EnumCalendarInfoExEx(
            extended as *const () as usize, std::ptr::null(), u32::MAX, std::ptr::null(), 2, -42,
        ), 1);
    }
}

const UNITED_STATES_GEO_ID: i32 = 244;

pub fn enum_geo_id(class: u32, parent: i32) -> Result<Option<i32>, u32> {
    if !matches!(class, 14 | 16) {
        return Err(1004);
    }
    Ok((class == 16 && parent == 0).then_some(UNITED_STATES_GEO_ID))
}

pub fn enum_geo_name(class: u32) -> Result<Option<&'static str>, u32> {
    match class {
        0 | 16 => Ok(Some("US")),
        14 => Ok(None),
        _ => Err(1004),
    }
}

pub unsafe extern "win64" fn EnumSystemGeoID(class: u32, parent: i32, callback: usize) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    match enum_geo_id(class, parent) {
        Ok(Some(id)) => {
            let callback: unsafe extern "win64" fn(i32) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(id) };
        }
        Ok(None) => {}
        Err(error) => {
            rt::set_guest_last_error(error);
            return 0;
        }
    }
    1
}

pub unsafe extern "win64" fn EnumSystemGeoNames(class: u32, callback: usize, data: isize) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    match enum_geo_name(class) {
        Ok(Some(name)) => {
            let mut text: Vec<_> = name.encode_utf16().chain([0]).collect();
            let callback: unsafe extern "win64" fn(*mut u16, isize) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(text.as_mut_ptr(), data) };
        }
        Ok(None) => {}
        Err(error) => {
            rt::set_guest_last_error(error);
            return 0;
        }
    }
    1
}

#[test]
fn geography_enumeration_respects_class_and_passes_callback_data() {
    extern "win64" fn id(value: i32) -> i32 {
        assert_eq!(value, UNITED_STATES_GEO_ID);
        0
    }
    extern "win64" fn name(value: *mut u16, data: isize) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(value) }.as_deref(), Some("US"));
        assert_eq!(data, -3);
        0
    }
    unsafe {
        assert_eq!(EnumSystemGeoID(16, 0, id as *const () as usize), 1);
        assert_eq!(EnumSystemGeoNames(0, name as *const () as usize, -3), 1);
    }
    assert_eq!(enum_geo_id(16, 5), Ok(None));
    assert_eq!(enum_geo_name(14), Ok(None));
    assert_eq!(enum_geo_name(99), Err(1004));
}

pub extern "win64" fn GetUserGeoID(class: u32) -> i32 {
    match class {
        16 => UNITED_STATES_GEO_ID,
        14 => -1,
        _ => {
            rt::set_guest_last_error(1004);
            -1
        }
    }
}

pub unsafe extern "win64" fn GetUserDefaultGeoName(output: *mut u16, capacity: i32) -> i32 {
    unsafe { write("US", output, capacity, true) }
}

fn geographic_value(id: i32, kind: u32, language: u32) -> Result<&'static str, u32> {
    if id != UNITED_STATES_GEO_ID {
        return Err(87);
    }
    if language != 0 && locale_name(language).is_none() && language != 9 {
        return Err(87);
    }
    Ok(match kind {
        1 | 18 => "244",
        4 | 17 => "US",
        5 => "USA",
        6 => "en-us",
        7 => "00000409",
        8 => "United States",
        9 => "United States of America",
        12 => "840",
        14 => "1",
        15 => "USD",
        16 => "$",
        _ => return Err(1004),
    })
}

pub unsafe extern "win64" fn GetGeoInfoW(
    id: i32, kind: u32, output: *mut u16, capacity: i32, language: u32,
) -> i32 {
    match geographic_value(id, kind, language) {
        Ok(value) => unsafe { write(value, output, capacity, true) },
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn GetGeoInfoA(
    id: i32, kind: u32, output: *mut u8, capacity: i32, language: u32,
) -> i32 {
    let value = match geographic_value(id, kind, language) {
        Ok(value) => value,
        Err(error) => {
            rt::set_guest_last_error(error);
            return 0;
        }
    };
    let required = value.len() as i32 + 1;
    if capacity == 0 {
        return required;
    }
    if capacity < 0 || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if capacity < required {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len());
        output.add(value.len()).write(0);
    }
    required
}

pub unsafe extern "win64" fn GetGeoInfoEx(
    name: *const u16, kind: u32, output: *mut u16, capacity: i32,
) -> i32 {
    let name = unsafe { rt::wide_to_string(name) };
    if !name.is_some_and(|name| name.eq_ignore_ascii_case("US") || name == "840") {
        rt::set_guest_last_error(87);
        return 0;
    }
    if matches!(kind, 1 | 6 | 7) {
        rt::set_guest_last_error(1004);
        return 0;
    }
    unsafe { GetGeoInfoW(UNITED_STATES_GEO_ID, kind, output, capacity, 0) }
}

#[test]
fn geography_queries_agree_on_the_configured_country() {
    let mut output = [0u16; 8];
    let mut ansi = [0u8; 4];
    let id = GetUserGeoID(16);
    assert_eq!(id, 244);
    unsafe {
        assert_eq!(GetUserDefaultGeoName(output.as_mut_ptr(), 8), 3);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some("US"));
        assert_eq!(GetGeoInfoA(id, 5, ansi.as_mut_ptr(), 4, 0), 4);
        assert_eq!(&ansi, b"USA\0");
        let name = [b'U' as u16, b'S' as u16, 0];
        assert_eq!(GetGeoInfoEx(name.as_ptr(), 15, output.as_mut_ptr(), 8), 4);
        assert_eq!(rt::wide_to_string(output.as_ptr()).as_deref(), Some("USD"));
        assert_eq!(GetGeoInfoW(id, 4, output.as_mut_ptr(), 2, 0), 0);
        assert_eq!(rt::guest_last_error(), 122);
    }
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

pub fn enum_date_time_pattern(
    locale_id: u32, flags: u32, date: bool,
) -> Option<&'static str> {
    const USE_ACP: u32 = 0x4000_0000;
    if locale_name(locale_id).is_none() {
        rt::set_guest_last_error(87);
        return None;
    }
    let pattern = match (date, flags & !USE_ACP) {
        (true, 0 | 1) => "M/d/yyyy",
        (true, 2) => "dddd, MMMM d, yyyy",
        (true, 8) => "MMMM yyyy",
        (false, 0) => "h:mm:ss tt",
        (false, 2) => "h:mm tt",
        _ => {
            rt::set_guest_last_error(1004);
            return None;
        }
    };
    Some(pattern)
}

pub unsafe fn enum_date_time_pattern_by_name(
    name: *const u16, flags: u32, date: bool,
) -> Option<&'static str> {
    let Some(id) = locale(name) else {
        rt::set_guest_last_error(87);
        return None;
    };
    enum_date_time_pattern(id, flags, date)
}

macro_rules! enum_format_lcid {
    ($name:ident, $unit:ty, $encode:expr, $date:literal) => {
        pub unsafe extern "win64" fn $name(callback: usize, locale: u32, flags: u32) -> i32 {
            if callback == 0 {
                rt::set_guest_last_error(87);
                return 0;
            }
            let Some(pattern) = enum_date_time_pattern(locale, flags, $date) else { return 0; };
            let mut units: Vec<$unit> = $encode(pattern);
            units.push(0);
            let callback: unsafe extern "win64" fn(*mut $unit) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(units.as_mut_ptr()) };
            1
        }
    };
}

enum_format_lcid!(EnumDateFormatsA, u8, |text: &str| text.as_bytes().to_vec(), true);
enum_format_lcid!(EnumDateFormatsW, u16, |text: &str| text.encode_utf16().collect(), true);
enum_format_lcid!(EnumTimeFormatsA, u8, |text: &str| text.as_bytes().to_vec(), false);
enum_format_lcid!(EnumTimeFormatsW, u16, |text: &str| text.encode_utf16().collect(), false);

macro_rules! enum_date_format_ex {
    ($name:ident, $unit:ty, $encode:expr) => {
        pub unsafe extern "win64" fn $name(callback: usize, locale: u32, flags: u32) -> i32 {
            if callback == 0 {
                rt::set_guest_last_error(87);
                return 0;
            }
            let Some(pattern) = enum_date_time_pattern(locale, flags, true) else { return 0; };
            let mut units: Vec<$unit> = $encode(pattern);
            units.push(0);
            let callback: unsafe extern "win64" fn(*mut $unit, u32) -> i32 =
                unsafe { std::mem::transmute(callback) };
            unsafe { callback(units.as_mut_ptr(), 1) };
            1
        }
    };
}

enum_date_format_ex!(EnumDateFormatsExA, u8, |text: &str| text.as_bytes().to_vec());
enum_date_format_ex!(EnumDateFormatsExW, u16, |text: &str| text.encode_utf16().collect());

pub unsafe extern "win64" fn EnumDateFormatsExEx(
    callback: usize, name: *const u16, flags: u32, data: isize,
) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(pattern) = (unsafe { enum_date_time_pattern_by_name(name, flags, true) }) else { return 0; };
    let mut units: Vec<_> = pattern.encode_utf16().chain([0]).collect();
    let callback: unsafe extern "win64" fn(*mut u16, u32, isize) -> i32 =
        unsafe { std::mem::transmute(callback) };
    unsafe { callback(units.as_mut_ptr(), 1, data) };
    1
}

pub unsafe extern "win64" fn EnumTimeFormatsEx(
    callback: usize, name: *const u16, flags: u32, data: isize,
) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(pattern) = (unsafe { enum_date_time_pattern_by_name(name, flags, false) }) else { return 0; };
    let mut units: Vec<_> = pattern.encode_utf16().chain([0]).collect();
    let callback: unsafe extern "win64" fn(*mut u16, isize) -> i32 =
        unsafe { std::mem::transmute(callback) };
    unsafe { callback(units.as_mut_ptr(), data) };
    1
}

#[test]
fn date_and_time_format_enumeration_dispatches_configured_patterns() {
    extern "win64" fn date(value: *mut u16, calendar: u32, data: isize) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(value) }.as_deref(), Some("MMMM yyyy"));
        assert_eq!((calendar, data), (1, -7));
        0
    }
    extern "win64" fn time(value: *mut u16, data: isize) -> i32 {
        assert_eq!(unsafe { rt::wide_to_string(value) }.as_deref(), Some("h:mm tt"));
        assert_eq!(data, 31);
        0
    }
    unsafe {
        assert_eq!(EnumDateFormatsExEx(date as *const () as usize, std::ptr::null(), 8, -7), 1);
        assert_eq!(EnumTimeFormatsEx(time as *const () as usize, std::ptr::null(), 2, 31), 1);
    }
    assert!(enum_date_time_pattern(EN_US, 3, true).is_none());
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

pub unsafe extern "win64" fn CompareStringW(
    locale_id: u32, flags: u32, left: *const u16, left_len: i32, right: *const u16, right_len: i32,
) -> i32 {
    let Some(name) = locale_name_for_lcid(locale_id) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    unsafe {
        CompareStringEx(name.as_ptr(), flags, left, left_len, right, right_len,
            std::ptr::null(), std::ptr::null(), 0)
    }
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
    if matches!(kind, 2 | 4) {
        return unsafe { super::GetStringTypeW(kind, input, length, output) };
    }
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
