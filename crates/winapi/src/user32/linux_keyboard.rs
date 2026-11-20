//! Bridge X11's translated key text to guests calling ToUnicodeEx directly.

use std::cell::Cell;

thread_local! {
    static CURRENT: Cell<Option<(u32, usize)>> = const { Cell::new(None) };
    static STATE: Cell<[u8; 256]> = const { Cell::new([0; 256]) };
}

pub(super) fn dispatch<T>(message: u32, key: usize, data: isize, call: impl FnOnce() -> T) -> T {
    if !matches!(message, 0x100 | 0x101) {
        return call();
    }
    let previous = CURRENT.replace(Some((key as u32, data as usize)));
    let result = call();
    CURRENT.set(previous);
    result
}

pub(super) fn key_state(key: i32) -> i16 {
    if !(0..256).contains(&key) {
        return 0;
    }
    let mut keys = [0u8; 256];
    unsafe { get_state(keys.as_mut_ptr()) };
    let value = keys[key as usize];
    (i16::from(value & 0x80) << 8) | i16::from(value & 1)
}

pub(super) unsafe fn get_state(state: *mut u8) -> i32 {
    if state.is_null() {
        return 0;
    }
    let mut bytes = STATE.get();
    if let Some((key, data)) = CURRENT.get() {
        if let Some(value) = bytes.get_mut(key as usize) {
            *value = (*value & 1) | if data & 0x8000_0000 == 0 { 0x80 } else { 0 };
        }
        for (key, flag) in [
            (0x10, super::linux_edit::KEY_SHIFT),
            (0x11, super::linux_edit::KEY_CONTROL),
        ] {
            bytes[key] = (bytes[key] & 1) | if data & flag != 0 { 0x80 } else { 0 };
        }
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), state, bytes.len()) };
    1
}

pub(crate) unsafe extern "win64" fn SetKeyboardState(state: *const u8) -> i32 {
    if state.is_null() {
        return 0;
    }
    STATE.set(unsafe { state.cast::<[u8; 256]>().read_unaligned() });
    1
}

pub(super) unsafe fn translate(key: u32, state: *const u8, output: *mut u16, size: i32) -> i32 {
    if output.is_null() || size <= 0 {
        return 0;
    }
    if CURRENT.get().is_some_and(|(_, data)| data & 0x8000_0000 != 0) {
        return 0;
    }
    let is_down = |key| !state.is_null() && (unsafe { state.add(key).read() } & 0x80 != 0);
    let supplied = CURRENT
        .get()
        .filter(|&(current, _)| current == key)
        .and_then(|(_, data)| char::from_u32(((data >> 32) & 0x1f_ffff) as u32))
        .filter(|&ch| ch != '\0');
    let ch = if let Some(ch) = supplied {
        ch
    } else if (0x41..=0x5a).contains(&key) {
        if is_down(0x11) {
            (key as u8 - b'A' + 1) as char
        } else if is_down(0x10) {
            key as u8 as char
        } else {
            (key as u8).to_ascii_lowercase() as char
        }
    } else {
        match key {
            0x08 | 0x09 | 0x0d | 0x1b | 0x20 | 0x30..=0x39 => key as u8 as char,
            _ => return 0,
        }
    };
    let mut encoded = [0u16; 2];
    let units = ch.encode_utf16(&mut encoded);
    if units.len() > size as usize {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    units.len() as i32
}

pub(crate) unsafe extern "win64" fn ToAsciiEx(
    key: u32,
    _scan: u32,
    state: *const u8,
    output: *mut u16,
    _flags: u32,
    _layout: usize,
) -> i32 {
    if output.is_null() {
        return 0;
    }
    let mut unit = 0;
    if unsafe { translate(key, state, &mut unit, 1) } != 1 || unit > 255 {
        return 0;
    }
    unsafe { output.write(unit) };
    1
}
