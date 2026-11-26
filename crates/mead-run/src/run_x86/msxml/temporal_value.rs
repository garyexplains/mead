//! XDR date, time and fixed-point values in their Automation representation.

const MISMATCH: u32 = 0x8002_0005;
const SECONDS_PER_DAY: f64 = 86_400.0;
const MONTHS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

pub(super) fn currency(text: &str) -> Result<u64, u32> {
    let (sign, digits) = match text.as_bytes().first() {
        Some(b'-') => (-1, &text[1..]),
        Some(b'+') => (1, &text[1..]),
        _ => (1, text),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if digits.is_empty()
        || whole.trim_start_matches('0').len() > 14
        || fraction.len() > 4
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
        || (whole.is_empty() && fraction.is_empty())
    {
        return Err(MISMATCH);
    }
    let whole = if whole.is_empty() {
        0
    } else {
        whole.parse::<i64>().map_err(|_| MISMATCH)?
    };
    let fraction = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<i64>().map_err(|_| MISMATCH)? * 10_i64.pow(4 - fraction.len() as u32)
    };
    Ok(((whole * 10_000 + fraction) * sign) as u64)
}

pub(super) fn currency_text(value: i64) -> String {
    let sign = if value < 0 { "-" } else { "" };
    let amount = value.unsigned_abs();
    format!("{sign}{}.{:04}", amount / 10_000, amount % 10_000)
}

#[derive(Clone, Copy)]
pub(super) struct DateType {
    date: bool,
    time: bool,
    timezone: bool,
}

impl DateType {
    pub fn from_datatype(name: &str) -> Option<Self> {
        let (name, timezone) = name
            .strip_suffix(".tz")
            .map_or((name, false), |name| (name, true));
        let (date, time) = match name {
            "date" => (true, false),
            "dateTime" => (true, true),
            "time" => (false, true),
            _ => return None,
        };
        Some(Self {
            date,
            time,
            timezone,
        })
    }

    pub fn parse(self, text: &str) -> Result<f64, u32> {
        let number = |value: &str, len: usize| {
            if value.len() != len || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(MISMATCH);
            }
            value.parse::<i64>().map_err(|_| MISMATCH)
        };
        let mut day = 0;
        let mut rest = text;
        if self.date {
            let date = text.get(..10).ok_or(MISMATCH)?;
            let mut fields = date.split('-');
            let year = number(fields.next().ok_or(MISMATCH)?, 4)?;
            let month = number(fields.next().ok_or(MISMATCH)?, 2)?;
            let date = number(fields.next().ok_or(MISMATCH)?, 2)?;
            if fields.next().is_some()
                || !(100..=9999).contains(&year)
                || !(1..=12).contains(&month)
                || !(1..=month_days(year, month)).contains(&date)
            {
                return Err(MISMATCH);
            }
            day = ordinal(year, month, date) - epoch();
            rest = &text[10..];
            if self.time {
                rest = rest.strip_prefix('T').ok_or(MISMATCH)?;
            }
        }
        let mut seconds = 0.0;
        if self.time {
            let clock = rest.get(..8).ok_or(MISMATCH)?;
            let mut fields = clock.split(':');
            let hour = number(fields.next().ok_or(MISMATCH)?, 2)?;
            let minute = number(fields.next().ok_or(MISMATCH)?, 2)?;
            let second = number(fields.next().ok_or(MISMATCH)?, 2)?;
            if fields.next().is_some() || hour > 23 || minute > 59 || second > 59 {
                return Err(MISMATCH);
            }
            seconds = (hour * 3600 + minute * 60 + second) as f64;
            rest = &rest[8..];
            if let Some(fraction) = rest.strip_prefix('.') {
                let count = fraction.bytes().take_while(u8::is_ascii_digit).count();
                if count == 0 {
                    return Err(MISMATCH);
                }
                seconds += format!("0.{}", &fraction[..count])
                    .parse::<f64>()
                    .map_err(|_| MISMATCH)?;
                rest = &fraction[count..];
            }
        }
        match rest {
            "" if !self.timezone => {}
            "Z" if self.timezone => {}
            offset if self.timezone => {
                let sign = match offset.as_bytes().first() {
                    Some(b'+') => 1,
                    Some(b'-') => -1,
                    _ => return Err(MISMATCH),
                };
                let (hour, minute) = offset[1..].split_once(':').ok_or(MISMATCH)?;
                let hour = number(hour, 2)?;
                let minute = number(minute, 2)?;
                if hour > 14 || minute > 59 || (hour == 14 && minute != 0) {
                    return Err(MISMATCH);
                }
                seconds -= (sign * (hour * 3600 + minute * 60)) as f64;
            }
            _ => return Err(MISMATCH),
        }
        if self.date {
            day += (seconds / SECONDS_PER_DAY).floor() as i64;
            if !(ordinal(100, 1, 1)..=ordinal(9999, 12, 31)).contains(&(day + epoch())) {
                return Err(MISMATCH);
            }
        }
        let fraction = seconds.rem_euclid(SECONDS_PER_DAY) / SECONDS_PER_DAY;
        Ok(day as f64 + if day < 0 { -fraction } else { fraction })
    }

    pub fn format(self, value: f64) -> Result<String, u32> {
        if !value.is_finite() {
            return Err(MISMATCH);
        }
        let mut day = value.trunc() as i64;
        let mut millis = (value.fract().abs() * SECONDS_PER_DAY * 1000.0).round() as u64;
        if millis == 86_400_000 {
            day = day.checked_add(1).ok_or(MISMATCH)?;
            millis = 0;
        }
        let mut output = String::new();
        if self.date {
            let calendar_day = day.checked_add(epoch()).ok_or(MISMATCH)?;
            if !(ordinal(100, 1, 1)..=ordinal(9999, 12, 31)).contains(&calendar_day) {
                return Err(MISMATCH);
            }
            let (mut low, mut high) = (100, 10_000);
            while low + 1 < high {
                let mid = (low + high) / 2;
                if ordinal(mid, 1, 1) <= calendar_day {
                    low = mid
                } else {
                    high = mid
                }
            }
            let mut remaining = calendar_day - ordinal(low, 1, 1);
            let mut month = 1;
            while remaining >= month_days(low, month) {
                remaining -= month_days(low, month);
                month += 1;
            }
            output = format!("{low:04}-{month:02}-{:02}", remaining + 1);
        }
        if self.time {
            if self.date {
                output.push('T');
            }
            let seconds = millis / 1000;
            use std::fmt::Write;
            let _ = write!(
                output,
                "{:02}:{:02}:{:02}",
                seconds / 3600,
                seconds / 60 % 60,
                seconds % 60
            );
            if millis % 1000 != 0 {
                let _ = write!(output, ".{:03}", millis % 1000);
            }
        }
        if self.timezone {
            output.push('Z');
        }
        Ok(output)
    }
}

fn month_days(year: i64, month: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    MONTHS[(month - 1) as usize] + i64::from(month == 2 && leap)
}

fn ordinal(year: i64, month: i64, day: i64) -> i64 {
    let previous = year - 1;
    previous * 365 + previous / 4 - previous / 100
        + previous / 400
        + (1..month).map(|month| month_days(year, month)).sum::<i64>()
        + day
        - 1
}

fn epoch() -> i64 {
    ordinal(1899, 12, 30)
}

#[test]
fn automation_dates_and_currency_keep_sign_and_precision() {
    let date = DateType::from_datatype("dateTime").unwrap();
    assert_eq!(date.parse("1899-12-29T06:00:00"), Ok(-1.25));
    assert_eq!(date.format(-1.25).as_deref(), Ok("1899-12-29T06:00:00"));
    assert_eq!(date.parse("1900-02-29T00:00:00"), Err(MISMATCH));
    let zoned = DateType::from_datatype("dateTime.tz").unwrap();
    let value = zoned.parse("2000-02-29T00:30:15.250+01:00").unwrap();
    assert_eq!(
        zoned.format(value).as_deref(),
        Ok("2000-02-28T23:30:15.250Z")
    );
    assert_eq!(
        currency("-99999999999999.9999")
            .map(|value| currency_text(value as i64))
            .as_deref(),
        Ok("-99999999999999.9999")
    );
    assert_eq!(currency("1.23456"), Err(MISMATCH));
}
