//! Decimal formatting for the configured NLS locales.

use mead_rt as rt;

struct Format {
    places: usize,
    leading_zero: bool,
    grouping: Vec<usize>,
    decimal: String,
    thousands: String,
    negative: u32,
    currency: Option<(String, u32)>,
}

unsafe fn text(address: usize, wide: bool) -> Option<String> {
    if address == 0 {
        return None;
    }
    if wide {
        unsafe { rt::wide_to_string(address as *const u16) }
    } else {
        let bytes = unsafe { std::ffi::CStr::from_ptr(address as *const i8) }.to_bytes();
        Some(
            super::super::decode_code_page(bytes, super::super::GetACP())
                .0
                .into_owned(),
        )
    }
}

impl Format {
    unsafe fn from_guest(format: *const u8, wide: bool, x86: bool, currency: bool) -> Option<Self> {
        if format.is_null() {
            return Some(Self {
                places: 2,
                leading_zero: true,
                grouping: vec![3],
                decimal: ".".into(),
                thousands: ",".into(),
                negative: u32::from(!currency),
                currency: currency.then(|| ("$".into(), 0)),
            });
        }
        let word = |offset| unsafe { format.add(offset).cast::<u32>().read_unaligned() };
        let pointer = |offset| {
            if x86 {
                word(offset) as usize
            } else {
                unsafe { format.add(offset).cast::<usize>().read_unaligned() }
            }
        };
        let places = word(0) as usize;
        let leading = word(4);
        let grouping = word(8);
        let negative = word(if x86 { 20 } else { 32 });
        if places > 9 || leading > 1 || grouping > 999 || negative > if currency { 15 } else { 4 } {
            return None;
        }
        let groups = if grouping == 0 {
            Vec::new()
        } else {
            let groups: Vec<_> = grouping
                .to_string()
                .bytes()
                .map(|byte| usize::from(byte - b'0'))
                .collect();
            if groups.iter().take(groups.len() - 1).any(|&size| size == 0) {
                return None;
            }
            groups
        };
        let currency = if currency {
            let positive = word(if x86 { 24 } else { 36 });
            if positive > 3 {
                return None;
            }
            let symbol = unsafe { text(pointer(if x86 { 28 } else { 40 }), wide) }?;
            Some((symbol, positive))
        } else {
            None
        };
        Some(Self {
            places,
            leading_zero: leading != 0,
            grouping: groups,
            decimal: unsafe { text(pointer(if x86 { 12 } else { 16 }), wide) }?,
            thousands: unsafe { text(pointer(if x86 { 16 } else { 24 }), wide) }?,
            negative,
            currency,
        })
    }

    fn format(&self, input: &str) -> Option<String> {
        let (negative, input) = input
            .strip_prefix('-')
            .map_or((false, input), |text| (true, text));
        let (integer, fractional) = input.split_once('.').unwrap_or((input, ""));
        if integer.is_empty() && fractional.is_empty()
            || !integer
                .bytes()
                .chain(fractional.bytes())
                .all(|byte| byte.is_ascii_digit())
        {
            return None;
        }

        let integer = integer.trim_start_matches('0');
        let mut digits = if integer.is_empty() {
            vec![b'0']
        } else {
            integer.as_bytes().to_vec()
        };
        digits.extend(fractional.bytes().take(self.places));
        digits.resize(
            digits.len() + self.places.saturating_sub(fractional.len()),
            b'0',
        );
        if fractional
            .as_bytes()
            .get(self.places)
            .is_some_and(|&digit| digit >= b'5')
        {
            let mut carry = true;
            for digit in digits.iter_mut().rev() {
                if *digit == b'9' {
                    *digit = b'0';
                } else {
                    *digit += 1;
                    carry = false;
                    break;
                }
            }
            if carry {
                digits.insert(0, b'1');
            }
        }

        let point = digits.len() - self.places;
        let integer = std::str::from_utf8(&digits[..point]).unwrap();
        let fraction = std::str::from_utf8(&digits[point..]).unwrap();
        let mut parts = Vec::new();
        if integer != "0" || self.leading_zero || self.places == 0 {
            let mut end = integer.len();
            let mut groups = self.grouping.iter().copied();
            let mut size = groups.next().unwrap_or(0);
            while size != 0 && end > size {
                parts.push(&integer[end - size..end]);
                end -= size;
                size = groups.next().unwrap_or(size);
            }
            parts.push(&integer[..end]);
        }
        parts.reverse();
        let mut result = parts.join(&self.thousands);
        if self.places != 0 {
            result.push_str(&self.decimal);
            result.push_str(fraction);
        }
        let negative = negative && digits.iter().any(|&digit| digit != b'0');
        if let Some((symbol, positive)) = &self.currency {
            const POSITIVE: [&str; 4] = ["$n", "n$", "$ n", "n $"];
            const NEGATIVE: [&str; 16] = [
                "($n)", "-$n", "$-n", "$n-", "(n$)", "-n$", "n-$", "n$-", "-n $", "-$ n", "n $-",
                "$ n-", "$ -n", "n- $", "($ n)", "(n $)",
            ];
            let pattern = if negative {
                NEGATIVE[self.negative as usize]
            } else {
                POSITIVE[*positive as usize]
            };
            let mut output = String::new();
            for token in pattern.chars() {
                match token {
                    '$' => output.push_str(symbol),
                    'n' => output.push_str(&result),
                    character => output.push(character),
                }
            }
            return Some(output);
        }
        Some(if negative {
            match self.negative {
                0 => format!("({result})"),
                1 => format!("-{result}"),
                2 => format!("- {result}"),
                3 => format!("{result}-"),
                _ => format!("{result} -"),
            }
        } else {
            result
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn number_format(
    locale: usize,
    named: bool,
    flags: u32,
    value: usize,
    format: *const u8,
    output: *mut u8,
    capacity: i32,
    wide: bool,
    x86: bool,
    currency: bool,
) -> i32 {
    let valid_locale = if named {
        super::locale(locale as *const u16).is_some()
    } else {
        super::locale_name(super::super::ConvertDefaultLocale(locale as u32)).is_some()
    };
    if !valid_locale || capacity < 0 || (capacity > 0 && output.is_null()) {
        rt::set_guest_last_error(87);
        return 0;
    }
    if flags != 0 && (flags != 0x8000_0000 || !format.is_null()) {
        rt::set_guest_last_error(1004);
        return 0;
    }
    let rendered = unsafe { Format::from_guest(format, wide, x86, currency) }
        .zip(unsafe { text(value, wide) })
        .and_then(|(format, value)| format.format(&value));
    let Some(rendered) = rendered else {
        rt::set_guest_last_error(87);
        return 0;
    };
    if wide {
        return unsafe { super::write(&rendered, output.cast(), capacity, true) };
    }
    let mut bytes = super::super::encode_code_page(&rendered, super::super::GetACP(), b'?').0;
    bytes.push(0);
    let Ok(required) = i32::try_from(bytes.len()) else {
        return 0;
    };
    if capacity != 0 {
        if capacity < required {
            rt::set_guest_last_error(122);
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    }
    required
}

macro_rules! format_api {
    ($name:ident, $locale:ty, $unit:ty, $named:literal, $wide:literal, $currency:literal) => {
        pub unsafe extern "win64" fn $name(
            locale: $locale,
            flags: u32,
            value: *const $unit,
            format: *const u8,
            output: *mut $unit,
            capacity: i32,
        ) -> i32 {
            unsafe {
                number_format(
                    locale as usize,
                    $named,
                    flags,
                    value as usize,
                    format,
                    output.cast(),
                    capacity,
                    $wide,
                    false,
                    $currency,
                )
            }
        }
    };
}

format_api!(GetNumberFormatA, u32, u8, false, false, false);
format_api!(GetNumberFormatW, u32, u16, false, true, false);
format_api!(GetNumberFormatEx, *const u16, u16, true, true, false);
format_api!(GetCurrencyFormatA, u32, u8, false, false, true);
format_api!(GetCurrencyFormatW, u32, u16, false, true, true);
format_api!(GetCurrencyFormatEx, *const u16, u16, true, true, true);

#[test]
fn number_format_rounds_decimal_strings_without_float_conversion() {
    let mut buffer = [0u8; 40];
    let value = c"-9999999999999999.995";
    let count = unsafe {
        GetNumberFormatA(
            0x409,
            0,
            value.as_ptr().cast(),
            std::ptr::null(),
            buffer.as_mut_ptr(),
            40,
        )
    };
    assert_eq!(&buffer[..count as usize], b"-10,000,000,000,000,000.00\0");
    let custom = Format {
        places: 2,
        leading_zero: false,
        grouping: vec![3, 2],
        decimal: ",".into(),
        thousands: ".".into(),
        negative: 0,
        currency: None,
    };
    assert_eq!(
        custom.format("-123456789.5").as_deref(),
        Some("(12.34.56.789,50)")
    );
    assert_eq!(custom.format(".5").as_deref(), Some(",50"));
}

#[test]
fn currency_format_applies_currency_symbol_and_sign_order() {
    let mut buffer = [0u8; 40];
    let value = c"-1234.995";
    let count = unsafe {
        GetCurrencyFormatA(
            0x409,
            0,
            value.as_ptr().cast(),
            std::ptr::null(),
            buffer.as_mut_ptr(),
            40,
        )
    };
    assert_eq!(&buffer[..count as usize], b"($1,235.00)\0");
    let custom = Format {
        places: 2,
        leading_zero: true,
        grouping: vec![3],
        decimal: ",".into(),
        thousands: ".".into(),
        negative: 8,
        currency: Some(("€".into(), 3)),
    };
    assert_eq!(custom.format("-1234.5").as_deref(), Some("-1.234,50 €"));
    assert_eq!(custom.format("1234.5").as_deref(), Some("1.234,50 €"));
}
