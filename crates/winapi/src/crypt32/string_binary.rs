//! Crypt32 conversion of PEM, base64, and hexadecimal strings.

fn base64(input: &[u8], url: bool, strict: bool) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut state = 0usize;
    let mut carry = 0;
    let mut padding = 0;
    let mut input = input
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace());
    while let Some(byte) = input.next() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' if !url => 62,
            b'/' if !url => 63,
            b'-' if url => 62,
            b'_' if url => 63,
            b'=' => {
                padding = 1;
                let required = (4 - state) % 4;
                while padding < required && input.next() == Some(b'=') {
                    padding += 1;
                }
                if padding < required
                    || strict && (padding != required || input.next().is_some() || carry != 0)
                {
                    return None;
                }
                break;
            }
            _ => return None,
        };
        match state {
            0 => output.push(value << 2),
            1 => *output.last_mut()? |= value >> 4,
            2 => output.push((carry << 4) | (value >> 2)),
            _ => output.push((carry << 6) | value),
        }
        carry = match state {
            1 => value & 15,
            2 => value & 3,
            3 => 0,
            _ => value,
        };
        state = (state + 1) % 4;
    }
    if strict && (state == 1 || padding == 0 && state != 0) {
        return None;
    }
    Some(output)
}

fn find(input: &[u8], needle: &[u8]) -> Option<usize> {
    input
        .windows(needle.len())
        .position(|window| window == needle)
}

fn pem(input: &[u8], strict: bool) -> Option<(Vec<u8>, usize)> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";
    let skip = find(input, BEGIN)?;
    let header = &input[skip + BEGIN.len()..];
    let delimiter = find(header, b"-----")?;
    let data = &header[delimiter + 5..];
    let end = find(data, END)?;
    let trailer = &data[end + END.len()..];
    let close = find(trailer, b"-----")?;
    if strict && header[..delimiter] != trailer[..close] {
        return None;
    }
    Some((base64(&data[..end], false, strict)?, skip))
}

fn hex(input: &[u8], raw: bool) -> Option<Vec<u8>> {
    let mut high = None;
    let mut bytes = Vec::new();
    for &byte in input {
        if !raw && (byte.is_ascii_whitespace() || matches!(byte, b'-' | b',')) {
            if high.is_some() {
                return None;
            }
            continue;
        }
        let digit = (byte as char).to_digit(16)? as u8;
        if let Some(high) = high.take() {
            bytes.push(high | digit);
        } else {
            high = Some(digit << 4);
        }
    }
    high.is_none().then_some(bytes)
}

fn decode(input: &[u8], flags: u32) -> Option<(Vec<u8>, usize, u32)> {
    let strict = flags & 0x2000_0000 != 0;
    let format = flags & 0xf;
    match format {
        0 | 3 | 9 => pem(input, strict).map(|(bytes, skip)| (bytes, skip, format)),
        1 | 13 => base64(input, format == 13, strict).map(|bytes| (bytes, 0, format)),
        4 | 12 => hex(input, format == 12).map(|bytes| (bytes, 0, format)),
        6 | 7 => pem(input, strict)
            .map(|(bytes, skip)| (bytes, skip, 0))
            .or_else(|| base64(input, false, strict).map(|bytes| (bytes, 0, 1))),
        _ => None,
    }
}

unsafe fn convert(
    input: &[u8],
    binary: impl FnOnce() -> Vec<u8>,
    flags: u32,
    output: *mut u8,
    size: *mut u32,
    skip: *mut u32,
    format: *mut u32,
) -> i32 {
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if size.is_null() {
        return fail(87);
    }
    if flags & !0x2000_000f != 0 {
        return fail(13);
    }
    let mode = flags & 0xf;
    if !matches!(mode, 0..=4 | 6 | 7 | 9 | 12 | 13) {
        return fail(87);
    }
    let result = decode(input, flags).or_else(|| matches!(mode, 2 | 7).then(|| (binary(), 0, 2)));
    let Some((decoded, skipped, used)) = result else {
        return fail(13);
    };
    let Ok(needed) = u32::try_from(decoded.len()) else {
        return fail(87);
    };
    if !output.is_null() {
        if unsafe { size.read_unaligned() } < needed {
            return fail(122);
        }
        unsafe { std::ptr::copy_nonoverlapping(decoded.as_ptr(), output, decoded.len()) };
    }
    unsafe {
        size.write_unaligned(needed);
        if !skip.is_null() {
            skip.write_unaligned(skipped as u32);
        }
        if !format.is_null() {
            format.write_unaligned(used);
        }
    }
    1
}

pub unsafe extern "win64" fn CryptStringToBinaryA(
    input: *const u8,
    length: u32,
    flags: u32,
    output: *mut u8,
    size: *mut u32,
    skip: *mut u32,
    format: *mut u32,
) -> i32 {
    if input.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let bytes = if length == 0 {
        unsafe { std::ffi::CStr::from_ptr(input.cast()) }.to_bytes()
    } else {
        unsafe { std::slice::from_raw_parts(input, length as usize) }
    };
    unsafe { convert(bytes, || bytes.to_vec(), flags, output, size, skip, format) }
}

pub unsafe extern "win64" fn CryptStringToBinaryW(
    input: *const u16,
    length: u32,
    flags: u32,
    output: *mut u8,
    size: *mut u32,
    skip: *mut u32,
    format: *mut u32,
) -> i32 {
    if input.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let length = if length == 0 {
        (0..)
            .take_while(|&i| unsafe { input.add(i).read_unaligned() } != 0)
            .count()
    } else {
        length as usize
    };
    let units = (0..length).map(|i| unsafe { input.add(i).read_unaligned() });
    let bytes: Vec<_> = units
        .clone()
        .map(|unit| u8::try_from(unit).unwrap_or(0xff))
        .collect();
    unsafe {
        convert(
            &bytes,
            || units.flat_map(u16::to_le_bytes).collect(),
            flags,
            output,
            size,
            skip,
            format,
        )
    }
}
