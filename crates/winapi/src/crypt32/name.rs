//! X.500 distinguished-name strings to DER.

use super::encode::{oid, tlv};

const INVALID_NAME: u32 = 0x8009_2023;

fn attribute_oid(key: &str) -> Option<(Vec<u8>, bool)> {
    let key = key.trim();
    let known = match key.to_ascii_uppercase().as_str() {
        "CN" => "2.5.4.3",
        "SN" => "2.5.4.4",
        "SERIALNUMBER" => "2.5.4.5",
        "C" => "2.5.4.6",
        "L" => "2.5.4.7",
        "S" | "ST" => "2.5.4.8",
        "STREET" => "2.5.4.9",
        "O" => "2.5.4.10",
        "OU" => "2.5.4.11",
        "T" | "TITLE" => "2.5.4.12",
        "G" | "GN" => "2.5.4.42",
        "I" | "INITIALS" => "2.5.4.43",
        "E" | "EMAIL" | "EMAILADDRESS" => "1.2.840.113549.1.9.1",
        "DC" => "0.9.2342.19200300.100.1.25",
        "UID" => "0.9.2342.19200300.100.1.1",
        _ => key,
    };
    let ia5 = matches!(known, "1.2.840.113549.1.9.1" | "0.9.2342.19200300.100.1.25");
    Some((oid(known.as_bytes())?, ia5))
}

fn encode_name(text: &str, flags: u32) -> Result<Vec<u8>, usize> {
    let separator = |character| {
        let rdn = if flags & 0x0400_0000 != 0 {
            character == ','
        } else if flags & 0x4000_0000 != 0 {
            character == ';'
        } else if flags & 0x0800_0000 != 0 {
            matches!(character, '\r' | '\n')
        } else {
            matches!(character, ',' | ';' | '\r' | '\n')
        };
        rdn || flags & 0x2000_0000 == 0 && character == '+'
    };
    let mut rdns = Vec::new();
    let mut rdn: Vec<Vec<u8>> = Vec::new();
    let mut cursor = 0;
    while cursor < text.len() {
        let left = &text[cursor..];
        cursor += left.len() - left.trim_start().len();
        if cursor == text.len() {
            break;
        }
        let key_start = cursor;
        let equals = text[cursor..].find('=').ok_or(cursor)? + cursor;
        let key = text[cursor..equals].trim();
        let (mut attribute, ia5) = attribute_oid(key).ok_or(key_start)?;
        cursor = equals + 1;
        let left = &text[cursor..];
        cursor += left.len() - left.trim_start().len();
        let value_start = cursor;
        let value = if flags & 0x1000_0000 == 0 && text[cursor..].starts_with('"') {
            cursor += 1;
            let mut value = String::new();
            loop {
                let end = text[cursor..].find('"').ok_or(cursor)? + cursor;
                value.push_str(&text[cursor..end]);
                cursor = end + 1;
                if !text[cursor..].starts_with('"') {
                    break;
                }
                value.push('"');
                cursor += 1;
            }
            while text[cursor..].starts_with([' ', '\t']) {
                cursor += 1;
            }
            value
        } else {
            let end = text[cursor..]
                .find(separator)
                .map_or(text.len(), |end| cursor + end);
            let value = text[cursor..end].trim_end().to_owned();
            cursor = end;
            value
        };
        let printable = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte));
        let encoded_value = if ia5 {
            if !value.is_ascii() {
                return Err(value_start);
            }
            tlv(0x16, value.as_bytes())
        } else if printable {
            tlv(0x13, value.as_bytes())
        } else if flags & 0x0004_0000 != 0 {
            tlv(0x0c, value.as_bytes())
        } else {
            let bytes: Vec<_> = value.encode_utf16().flat_map(u16::to_be_bytes).collect();
            tlv(0x1e, &bytes)
        };
        attribute.extend(encoded_value);
        rdn.push(tlv(0x30, &attribute));
        let next = text[cursor..].chars().next();
        if next.is_some_and(|character| !separator(character)) {
            return Err(cursor);
        }
        if next != Some('+') {
            rdn.sort();
            rdns.push(tlv(0x31, &rdn.concat()));
            rdn.clear();
        }
        if let Some(next) = next {
            cursor += next.len_utf8();
        }
    }
    if !rdn.is_empty() {
        return Err(cursor);
    }
    if flags & 0x0200_0000 != 0 {
        rdns.reverse();
    }
    Ok(tlv(0x30, &rdns.concat()))
}

unsafe fn convert(
    encoding: u32,
    name: &str,
    flags: u32,
    output: *mut u8,
    size: *mut u32,
) -> Result<(), (u32, Option<usize>)> {
    if encoding & 0xffff != 1 || size.is_null() {
        return Err((87, None));
    }
    let data = encode_name(name, flags).map_err(|offset| (INVALID_NAME, Some(offset)))?;
    let needed = u32::try_from(data.len()).map_err(|_| (8, None))?;
    if !output.is_null() {
        if unsafe { size.read_unaligned() } < needed {
            unsafe { size.write_unaligned(needed) };
            return Err((234, None));
        }
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len()) };
    }
    unsafe { size.write_unaligned(needed) };
    Ok(())
}

pub unsafe extern "win64" fn CertStrToNameA(
    encoding: u32,
    name: *const u8,
    flags: u32,
    _reserved: usize,
    output: *mut u8,
    size: *mut u32,
    error_at: *mut *const u8,
) -> i32 {
    if name.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let input = unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes();
    let (text, _) = crate::kernel32::decode_code_page(input, crate::kernel32::GetACP());
    match unsafe { convert(encoding, &text, flags, output, size) } {
        Ok(()) => {
            if !error_at.is_null() {
                unsafe { error_at.write_unaligned(std::ptr::null()) };
            }
            1
        }
        Err((error, offset)) => {
            if !error_at.is_null() {
                let position = offset.map_or(std::ptr::null(), |offset| unsafe {
                    name.add(offset.min(input.len()))
                });
                unsafe { error_at.write_unaligned(position) };
            }
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn CertStrToNameW(
    encoding: u32,
    name: *const u16,
    flags: u32,
    _reserved: usize,
    output: *mut u8,
    size: *mut u32,
    error_at: *mut *const u16,
) -> i32 {
    let Some(text) = (unsafe { mead_rt::wide_to_string(name) }) else {
        mead_rt::set_guest_last_error(87);
        return 0;
    };
    match unsafe { convert(encoding, &text, flags, output, size) } {
        Ok(()) => {
            if !error_at.is_null() {
                unsafe { error_at.write_unaligned(std::ptr::null()) };
            }
            1
        }
        Err((error, offset)) => {
            if !error_at.is_null() {
                let position = offset.map_or(std::ptr::null(), |offset| unsafe {
                    name.add(text[..offset].encode_utf16().count())
                });
                unsafe { error_at.write_unaligned(position) };
            }
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}
