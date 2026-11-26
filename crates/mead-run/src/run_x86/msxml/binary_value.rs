//! XDR binary lexical forms.

const TYPE_MISMATCH: u32 = 0x8002_0005;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Clone, Copy)]
pub(super) enum Encoding {
    Hex,
    Base64,
}

impl Encoding {
    pub fn from_datatype(name: &str) -> Option<Self> {
        match name {
            "bin.hex" => Some(Self::Hex),
            "bin.base64" => Some(Self::Base64),
            _ => None,
        }
    }

    pub fn decode(self, text: &str) -> Result<Vec<u8>, u32> {
        let bytes: Vec<_> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        match self {
            Self::Hex => {
                if bytes.len() % 2 != 0 {
                    return Err(TYPE_MISMATCH);
                }
                bytes
                    .chunks_exact(2)
                    .map(|pair| {
                        let digit = |byte: u8| char::from(byte).to_digit(16).ok_or(TYPE_MISMATCH);
                        Ok(((digit(pair[0])? << 4) | digit(pair[1])?) as u8)
                    })
                    .collect()
            }
            Self::Base64 => {
                if bytes.len() % 4 != 0 {
                    return Err(TYPE_MISMATCH);
                }
                let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
                let mut groups = bytes.chunks_exact(4).peekable();
                let digit = |byte| {
                    BASE64
                        .iter()
                        .position(|&digit| digit == byte)
                        .map(|i| i as u8)
                        .ok_or(TYPE_MISMATCH)
                };
                while let Some(group) = groups.next() {
                    let first = digit(group[0])?;
                    let second = digit(group[1])?;
                    output.push((first << 2) | (second >> 4));
                    if group[2] == b'=' {
                        if group[3] != b'=' || second & 15 != 0 || groups.peek().is_some() {
                            return Err(TYPE_MISMATCH);
                        }
                        continue;
                    }
                    let third = digit(group[2])?;
                    output.push((second << 4) | (third >> 2));
                    if group[3] == b'=' {
                        if third & 3 != 0 || groups.peek().is_some() {
                            return Err(TYPE_MISMATCH);
                        }
                    } else {
                        output.push((third << 6) | digit(group[3])?);
                    }
                }
                Ok(output)
            }
        }
    }

    pub fn encode(self, bytes: &[u8]) -> String {
        match self {
            Self::Hex => {
                use std::fmt::Write;
                let mut output = String::with_capacity(bytes.len() * 2);
                for byte in bytes {
                    let _ = write!(output, "{byte:02X}");
                }
                output
            }
            Self::Base64 => {
                let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
                for group in bytes.chunks(3) {
                    let first = group[0];
                    let second = group.get(1).copied().unwrap_or_default();
                    let third = group.get(2).copied().unwrap_or_default();
                    let indices = [
                        first >> 2,
                        (first & 3) << 4 | second >> 4,
                        (second & 15) << 2 | third >> 6,
                        third & 63,
                    ];
                    for (index, digit) in indices.into_iter().enumerate() {
                        output.push(if index > group.len() {
                            '='
                        } else {
                            char::from(BASE64[digit as usize])
                        });
                    }
                }
                output
            }
        }
    }
}

#[test]
fn lexical_binary_forms_round_trip_and_validate_padding() {
    let bytes = [0, 0xff, 0x42, 0x73];
    assert_eq!(Encoding::Hex.encode(&bytes), "00FF4273");
    assert_eq!(Encoding::Hex.decode("00 ff\n4273"), Ok(bytes.to_vec()));
    for input in [b"".as_slice(), b"f", b"fo", b"foo", b"foob", &bytes] {
        assert_eq!(
            Encoding::Base64.decode(&Encoding::Base64.encode(input)),
            Ok(input.to_vec())
        );
    }
    assert_eq!(Encoding::Base64.encode(b"fo"), "Zm8=");
    for invalid in ["Zm9=", "Zg==AAAA", "Zg=", "Zg=A", "Z!AA"] {
        assert_eq!(Encoding::Base64.decode(invalid), Err(TYPE_MISMATCH));
    }
}
