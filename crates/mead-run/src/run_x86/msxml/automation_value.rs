//! Scalar conversion for PE32 Automation arguments.

use super::text;

const TYPE_MISMATCH: u32 = 0x8002_0005;
const OVERFLOW: u32 = 0x8002_000a;
const BYREF: u16 = 0x4000;
const BSTR: u16 = 8;
const VARIANT: u16 = 12;

pub(super) struct Value {
    pub kind: u16,
    pub data: u64,
}

enum Number {
    Signed(i64),
    Unsigned(u64),
    Float(f64),
}

impl Number {
    fn as_f64(&self) -> f64 {
        match *self {
            Self::Signed(value) => value as f64,
            Self::Unsigned(value) => value as f64,
            Self::Float(value) => value,
        }
    }

    fn decimal(&self) -> String {
        match self {
            Self::Signed(value) => value.to_string(),
            Self::Unsigned(value) => value.to_string(),
            Self::Float(value) => value.to_string(),
        }
    }
}

impl Value {
    pub fn read(mut words: [u32; 4]) -> Result<Self, u32> {
        if words[0] as u16 == BYREF | VARIANT {
            let pointer = words[2] as *const [u32; 4];
            if pointer.is_null() {
                return Err(TYPE_MISMATCH);
            }
            words = unsafe { pointer.read_unaligned() };
        }
        let kind = words[0] as u16;
        let data = if kind & BYREF == 0 {
            u64::from(words[2]) | (u64::from(words[3]) << 32)
        } else {
            let pointer = words[2] as *const u8;
            if pointer.is_null() {
                return Err(TYPE_MISMATCH);
            }
            unsafe {
                match kind & !BYREF {
                    16 | 17 => u64::from(pointer.read()),
                    2 | 11 | 18 => u64::from(pointer.cast::<u16>().read_unaligned()),
                    3 | 4 | BSTR | 9 | 13 | 19 | 22 | 23 => {
                        u64::from(pointer.cast::<u32>().read_unaligned())
                    }
                    5 | 6 | 7 | 20 | 21 => pointer.cast::<u64>().read_unaligned(),
                    _ => return Err(TYPE_MISMATCH),
                }
            }
        };
        Ok(Self {
            kind: kind & !BYREF,
            data,
        })
    }

    fn number(&self) -> Result<Number, u32> {
        let value = self.data;
        Ok(match self.kind {
            0 => Number::Signed(0), // VT_EMPTY
            2 | 11 => Number::Signed(i64::from(value as i16)),
            3 | 22 => Number::Signed(i64::from(value as i32)),
            4 => Number::Float(f64::from(f32::from_bits(value as u32))),
            5 => Number::Float(f64::from_bits(value)),
            6 => Number::Float((value as i64) as f64 / 10_000.0), // VT_CY
            16 => Number::Signed(i64::from(value as i8)),
            17 => Number::Unsigned(u64::from(value as u8)),
            18 => Number::Unsigned(u64::from(value as u16)),
            19 | 23 => Number::Unsigned(u64::from(value as u32)),
            20 => Number::Signed(value as i64),
            21 => Number::Unsigned(value),
            BSTR => {
                let string = text(value as u32);
                Number::Float(string.trim().parse().map_err(|_| TYPE_MISMATCH)?)
            }
            _ => return Err(TYPE_MISMATCH),
        })
    }

    pub fn long(&self) -> Result<u32, u32> {
        let rounded = self.number()?.as_f64().round_ties_even();
        if !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded) {
            return Err(OVERFLOW);
        }
        Ok(rounded as i32 as u32)
    }

    pub fn boolean(&self) -> Result<u32, u32> {
        if self.kind == BSTR {
            let value = text(self.data as u32);
            match value.trim() {
                value if value.eq_ignore_ascii_case("true") || value == "#TRUE#" => {
                    return Ok(0xffff);
                }
                value if value.eq_ignore_ascii_case("false") || value == "#FALSE#" => return Ok(0),
                _ => {}
            }
        }
        let value = self.number()?.as_f64();
        if value.is_nan() {
            return Err(TYPE_MISMATCH);
        }
        Ok(if value == 0.0 { 0 } else { 0xffff })
    }

    pub fn string(&self) -> Result<String, u32> {
        match self.kind {
            0 => Ok(String::new()),
            BSTR => Ok(text(self.data as u32)),
            _ => Ok(self.number()?.decimal()),
        }
    }
}

#[test]
fn scalar_coercions_use_automation_rounding_and_signed_widths() {
    let float = |value: f64| Value {
        kind: 5,
        data: value.to_bits(),
    };
    assert_eq!(float(2.5).long(), Ok(2));
    assert_eq!(float(3.5).long(), Ok(4));
    assert_eq!(float(-2.5).long(), Ok((-2i32) as u32));
    assert_eq!(float(2_147_483_647.5).long(), Err(OVERFLOW));
    assert_eq!(float(-0.0).boolean(), Ok(0));
    assert_eq!(float(-0.5).boolean(), Ok(0xffff));
    assert_eq!(
        Value {
            kind: 16,
            data: 0xff
        }
        .string()
        .as_deref(),
        Ok("-1")
    );
    assert_eq!(
        Value {
            kind: 21,
            data: u64::MAX
        }
        .string()
        .as_deref(),
        Ok("18446744073709551615")
    );
}
