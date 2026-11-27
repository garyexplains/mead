use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{
    GetAncestor, GetFocus, GetForegroundWindow, MapVirtualKeyW, POINTER_CAPTURE, POINTER_POSITION,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_RBUTTONDOWN,
    WM_RBUTTONUP,
};

pub(super) const PACKET_KEY: u32 = 0xe7;
const INPUT_SIZE: i32 = 40;
static VIRTUAL_POINTER: AtomicBool = AtomicBool::new(false);

thread_local! {
    static KEY_FLAGS: Cell<u8> = const { Cell::new(0) };
    static BUTTONS: Cell<u32> = const { Cell::new(0) };
}

pub(super) fn real_pointer_event() {
    VIRTUAL_POINTER.store(false, Ordering::Relaxed);
}

pub(super) fn cursor_position() -> [i32; 2] {
    if VIRTUAL_POINTER.load(Ordering::Relaxed) {
        super::pointer_position()
    } else {
        mead_host::linux_x11::pointer_position().unwrap_or_else(super::pointer_position)
    }
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(data[at..at + 2].try_into().unwrap())
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn keyboard(input: &[u8]) -> bool {
    let vk = u16_at(input, 8) as u32;
    let scan = u16_at(input, 10) as u32;
    let flags = u32_at(input, 12);
    let packet = flags & 4 != 0;
    let extended = flags & 1 != 0;
    let released = flags & 2 != 0;
    if flags & !0xf != 0 || (packet && (vk != 0 || flags & 9 != 0)) {
        return false;
    }
    let key = if packet {
        PACKET_KEY
    } else if flags & 8 != 0 {
        MapVirtualKeyW((scan & 0xff) | if extended { 0xe000 } else { 0 }, 3)
    } else {
        vk
    };
    if !(1..=254).contains(&key) {
        return false;
    }
    let foreground = GetForegroundWindow();
    let target = if foreground != 0 {
        super::linux_edit::key_target(foreground)
    } else {
        GetFocus()
    };
    if target == 0 {
        return false;
    }
    let before = KEY_FLAGS.get();
    let modifier = match key {
        0x10 | 0xa0 | 0xa1 => 1,
        0x11 | 0xa2 | 0xa3 => 2,
        0x12 | 0xa4 | 0xa5 => 4,
        _ => 0,
    };
    let after = if released {
        before & !modifier
    } else {
        before | modifier
    };
    KEY_FLAGS.set(after);
    let (message, mut bits) = super::host_key_message(key, !packet && before & 4 != 0, released);
    if flags & 8 != 0 || scan != 0 {
        bits = (bits & !(0xff << 16)) | ((scan as usize & 0xff) << 16);
    }
    if extended {
        bits |= 1 << 24;
    }
    if !released {
        if packet {
            bits |= (scan as usize) << 32;
        } else if after & 6 == 0 {
            let mut state = [0u8; 256];
            if after & 1 != 0 {
                state[0x10] = 0x80;
                bits |= super::linux_edit::KEY_SHIFT;
            }
            state[0x14] = (super::linux_keyboard::key_state(0x14) & 1) as u8;
            let mut unit = 0;
            if unsafe { super::linux_keyboard::translate(key, state.as_ptr(), &mut unit, 1) } == 1 {
                bits |= usize::from(unit) << 32;
            }
        }
    }
    super::post_queued(target, message, key as usize, bits as isize);
    true
}

fn mouse(input: &[u8]) -> bool {
    let flags = u32_at(input, 20);
    const SUPPORTED: u32 = 0xf87f; // move, three buttons, wheels, and positioning flags
    if flags & !SUPPORTED != 0 || flags & 0x1800 == 0x1800 {
        return false;
    }
    let mut point = cursor_position();
    if flags & 1 != 0 {
        let x = u32_at(input, 8) as i32;
        let y = u32_at(input, 12) as i32;
        let (width, height) = super::guest_screen_size();
        point = if flags & 0x8000 != 0 {
            let absolute = |coordinate: i32, extent: i32| {
                ((i64::from(coordinate.clamp(0, 65535)) * i64::from((extent - 1).max(0))) / 65535)
                    as i32
            };
            [absolute(x, width), absolute(y, height)]
        } else {
            [
                point[0].saturating_add(x).clamp(0, (width - 1).max(0)),
                point[1].saturating_add(y).clamp(0, (height - 1).max(0)),
            ]
        };
    }
    let [x, y] = point;
    let capture = POINTER_CAPTURE.get();
    let hit = if capture != 0 {
        capture
    } else {
        super::window_from_point(x, y)
    };
    if hit == 0 {
        return false;
    }
    let root = GetAncestor(hit, 2);
    let root = if root == 0 { hit } else { root };
    let mut client = point;
    if unsafe { super::ScreenToClient(root, client.as_mut_ptr().cast()) } == 0 {
        return false;
    }
    let packed = u64::from(x as u32) | (u64::from(y as u32) << 32);
    POINTER_POSITION.store(packed, Ordering::Relaxed);
    VIRTUAL_POINTER.store(true, Ordering::Relaxed);
    let keys = KEY_FLAGS.get();
    let modifiers = u32::from(keys & 1 != 0) | (u32::from(keys & 2 != 0) << 2);
    let mut pressed = BUTTONS.get();
    for (flag, message, mask, down) in [
        (1, WM_MOUSEMOVE, 0, false),
        (2, WM_LBUTTONDOWN, 0x100, true),
        (4, WM_LBUTTONUP, 0x100, false),
        (8, WM_RBUTTONDOWN, 0x400, true),
        (16, WM_RBUTTONUP, 0x400, false),
        (32, WM_MBUTTONDOWN, 0x200, true),
        (64, WM_MBUTTONUP, 0x200, false),
    ] {
        if flags & flag != 0 {
            super::post_pointer(
                root,
                message,
                client[0],
                client[1],
                pressed | modifiers,
                None,
            );
            pressed = if down {
                pressed | mask
            } else {
                pressed & !mask
            };
        }
    }
    BUTTONS.set(pressed);
    let state = (pressed & 0x100 != 0) as u32
        | ((pressed & 0x400 != 0) as u32) << 1
        | ((keys & 1 != 0) as u32) << 2
        | ((keys & 2 != 0) as u32) << 3
        | ((pressed & 0x200 != 0) as u32) << 4;
    for (flag, message) in [(0x800, 0x020a), (0x1000, 0x020e)] {
        if flags & flag != 0 {
            let delta = (u32_at(input, 16) & 0xffff) << 16;
            super::post_queued(
                hit,
                message,
                (state | delta) as usize,
                super::pack_mouse_lparam(x, y),
            );
        }
    }
    true
}

pub(super) unsafe fn send(count: u32, inputs: *const u8, size: i32) -> u32 {
    if size != INPUT_SIZE || inputs.is_null() || count == 0 || !super::linux_desktop::interactive()
    {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    for index in 0..count {
        let input = unsafe {
            std::slice::from_raw_parts(
                inputs.add(index as usize * INPUT_SIZE as usize),
                INPUT_SIZE as usize,
            )
        };
        let ok = match u32_at(input, 0) {
            0 => mouse(input),
            1 => keyboard(input),
            _ => false,
        };
        if !ok {
            mead_rt::set_guest_last_error(87);
            return index;
        }
    }
    count
}

#[test]
fn sendinput_unicode_preserves_utf16_surrogates() {
    use super::{
        fill_message_buffer, queued_message, CreateWindowExW, DestroyWindow, SetFocus,
        TranslateMessage,
    };
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let window = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            80,
            40,
            0,
            0,
            0,
            0,
        )
    };
    assert_ne!(window, 0);
    SetFocus(window);
    assert_eq!(GetFocus(), window);
    let mut input = [[0u8; INPUT_SIZE as usize]; 2];
    for (event, unit) in input.iter_mut().zip([0xd83du16, 0xde00]) {
        event[..4].copy_from_slice(&1u32.to_le_bytes());
        event[10..12].copy_from_slice(&unit.to_le_bytes());
        event[12..16].copy_from_slice(&4u32.to_le_bytes());
    }
    assert_eq!(unsafe { send(2, input.as_ptr().cast(), INPUT_SIZE) }, 2);
    for expected in [0xd83d, 0xde00] {
        let queued = queued_message(window, super::WM_KEYDOWN, super::WM_KEYDOWN, true).unwrap();
        assert_eq!(queued.wp, PACKET_KEY as usize);
        let mut buffer = [0u64; 6];
        unsafe {
            fill_message_buffer(buffer.as_mut_ptr().cast(), queued);
            assert_eq!(TranslateMessage(buffer.as_ptr().cast()), 1);
        }
        let code = super::linux_edit::WM_CHAR;
        assert_eq!(
            queued_message(window, code, code, true).unwrap().wp,
            expected
        );
    }
    assert_eq!(DestroyWindow(window), 1);
}
