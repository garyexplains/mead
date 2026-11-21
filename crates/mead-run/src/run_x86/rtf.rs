//! Extract the visible text of a Rich Edit RTF stream.
#[derive(Clone, Copy)]
struct Group {
    hidden: bool,
    fallback: usize,
}

pub fn plain_text(bytes: &[u8]) -> Vec<u16> {
    let mut text = Vec::new();
    let mut cursor = 0;
    let mut stack = Vec::new();
    let mut current = Group {
        hidden: false,
        fallback: 1,
    };
    let mut skip = 0;
    while let Some(&byte) = bytes.get(cursor) {
        cursor += 1;
        match byte {
            b'{' => stack.push(current),
            b'}' => {
                if let Some(parent) = stack.pop() {
                    current = parent;
                }
            }
            b'\r' | b'\n' => {}
            b'\\' => {
                let Some(&symbol) = bytes.get(cursor) else {
                    break;
                };
                cursor += 1;
                if symbol == b'*' {
                    current.hidden = true;
                } else if symbol == b'\'' {
                    if let Some(hex) = bytes.get(cursor..cursor + 2) {
                        if let Some(value) = std::str::from_utf8(hex)
                            .ok()
                            .and_then(|s| u8::from_str_radix(s, 16).ok())
                        {
                            emit_byte(value, current, &mut skip, &mut text);
                        }
                        cursor += 2;
                    }
                } else if !symbol.is_ascii_alphabetic() {
                    let value = match symbol {
                        b'\\' | b'{' | b'}' => Some(u16::from(symbol)),
                        b'~' => Some(0x00a0),
                        b'_' => Some(0x2011),
                        _ => None,
                    };
                    if let Some(value) = value {
                        emit(value, current, &mut skip, &mut text);
                    }
                } else {
                    let start = cursor - 1;
                    while bytes.get(cursor).is_some_and(u8::is_ascii_alphabetic) {
                        cursor += 1;
                    }
                    let command = &bytes[start..cursor];
                    let number_start = cursor;
                    if bytes.get(cursor) == Some(&b'-') {
                        cursor += 1;
                    }
                    while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
                        cursor += 1;
                    }
                    let number = std::str::from_utf8(&bytes[number_start..cursor])
                        .ok()
                        .and_then(|number| number.parse::<i32>().ok());
                    if bytes.get(cursor) == Some(&b' ') {
                        cursor += 1;
                    }
                    match command {
                        b"fonttbl" | b"colortbl" | b"stylesheet" | b"info" | b"pict"
                        | b"object" | b"fldinst" | b"listtable" | b"listoverridetable" => {
                            current.hidden = true
                        }
                        b"uc" => current.fallback = number.unwrap_or(1).clamp(0, 32) as usize,
                        b"u" if !current.hidden => {
                            if let Some(number) = number {
                                text.push(number as u16);
                                skip = current.fallback;
                            }
                        }
                        b"par" | b"line" => emit(b'\n' as u16, current, &mut skip, &mut text),
                        b"tab" => emit(b'\t' as u16, current, &mut skip, &mut text),
                        b"endash" => emit(0x2013, current, &mut skip, &mut text),
                        b"emdash" => emit(0x2014, current, &mut skip, &mut text),
                        b"bullet" => emit(0x2022, current, &mut skip, &mut text),
                        b"bin" => {
                            cursor = cursor.saturating_add(number.unwrap_or(0).max(0) as usize)
                        }
                        _ => {}
                    }
                }
            }
            value => emit_byte(value, current, &mut skip, &mut text),
        }
    }
    text
}

fn emit_byte(value: u8, group: Group, skip: &mut usize, text: &mut Vec<u16>) {
    let bytes = [value];
    let (decoded, _, _) = encoding_rs::WINDOWS_1252.decode(&bytes);
    for unit in decoded.encode_utf16() {
        emit(unit, group, skip, text);
    }
}

fn emit(value: u16, group: Group, skip: &mut usize, text: &mut Vec<u16>) {
    if group.hidden {
        return;
    }
    if *skip > 0 {
        *skip -= 1;
    } else if value != 0 {
        text.push(value);
    }
}
