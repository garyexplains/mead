//! ANSI entry points for guests that use the Linux USER32 backend.

use super::*;

unsafe fn wide(text: *const u8) -> Vec<u16> {
    unsafe { crate::kernel32::ms_string(text) }
        .encode_utf16()
        .chain([0])
        .collect()
}

pub unsafe extern "win64" fn RegisterClassA(class: *const u8) -> u16 {
    if class.is_null() {
        return 0;
    }
    let mut fields = unsafe { class.cast::<[usize; 9]>().read_unaligned() };
    let menu = unsafe {
        wide(if fields[7] >= 0x10000 {
            fields[7] as *const u8
        } else {
            std::ptr::null()
        })
    };
    let name = unsafe { wide(fields[8] as *const u8) };
    if fields[7] >= 0x10000 {
        fields[7] = menu.as_ptr() as usize;
    }
    fields[8] = name.as_ptr() as usize;
    unsafe { RegisterClassW(fields.as_ptr().cast()) }
}

pub unsafe extern "win64" fn CreateWindowExA(
    ex: u32,
    class: *const u8,
    title: *const u8,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: usize,
    menu: usize,
    instance: usize,
    parameter: usize,
) -> usize {
    let class_text = unsafe {
        wide(if class as usize >= 0x10000 {
            class
        } else {
            std::ptr::null()
        })
    };
    let class = if class as usize >= 0x10000 {
        class_text.as_ptr()
    } else {
        class.cast()
    };
    let title = unsafe { wide(title) };
    unsafe {
        CreateWindowExW(
            ex,
            class,
            title.as_ptr(),
            style,
            x,
            y,
            width,
            height,
            parent,
            menu,
            instance,
            parameter,
        )
    }
}

pub unsafe extern "win64" fn DialogBoxParamA(
    instance: usize,
    name: *const u8,
    parent: usize,
    proc: usize,
    param: isize,
) -> isize {
    if (name as usize) < 0x10000 {
        return unsafe { DialogBoxParamW(instance, name.cast(), parent, proc, param) };
    }
    unsafe { DialogBoxParamW(instance, wide(name).as_ptr(), parent, proc, param) }
}

pub unsafe extern "win64" fn CreateDialogParamA(
    instance: usize,
    name: *const u8,
    parent: usize,
    proc: usize,
    param: isize,
) -> usize {
    if (name as usize) < 0x10000 {
        return unsafe { CreateDialogParamW(instance, name.cast(), parent, proc, param) };
    }
    unsafe { CreateDialogParamW(instance, wide(name).as_ptr(), parent, proc, param) }
}

pub unsafe extern "win64" fn MessageBoxA(
    parent: usize,
    text: *const u8,
    title: *const u8,
    flags: u32,
) -> i32 {
    unsafe { MessageBoxW(parent, wide(text).as_ptr(), wide(title).as_ptr(), flags) }
}

pub unsafe extern "win64" fn SetWindowTextA(hwnd: usize, text: *const u8) -> i32 {
    unsafe { SetWindowTextW(hwnd, wide(text).as_ptr()) }
}

pub unsafe extern "win64" fn SetDlgItemTextA(hwnd: usize, id: i32, text: *const u8) -> i32 {
    unsafe { SetWindowTextA(GetDlgItem(hwnd, id), text) }
}

fn text(hwnd: usize) -> String {
    let windows = WINDOWS.lock().unwrap();
    windows
        .iter()
        .find(|window| window.hwnd == hwnd)
        .map_or_else(String::new, |window| String::from_utf16_lossy(&window.text))
}

pub extern "win64" fn GetWindowTextLengthA(hwnd: usize) -> i32 {
    text(hwnd).len() as i32
}

pub unsafe extern "win64" fn GetWindowTextA(hwnd: usize, dest: *mut u8, capacity: i32) -> i32 {
    if dest.is_null() || capacity <= 0 {
        return 0;
    }
    let text = text(hwnd);
    let mut size = text.len().min(capacity as usize - 1);
    while !text.is_char_boundary(size) {
        size -= 1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), dest, size);
        dest.add(size).write(0);
    }
    size as i32
}

pub unsafe extern "win64" fn SendMessageA(
    hwnd: usize,
    message: u32,
    wp: usize,
    lp: isize,
) -> isize {
    match message {
        0x000c => unsafe { SetWindowTextA(hwnd, lp as *const u8) as isize },
        0x000d => unsafe { GetWindowTextA(hwnd, lp as *mut u8, wp as i32) as isize },
        0x000e => GetWindowTextLengthA(hwnd) as isize,
        0x0143 | 0x0180 | 0x0181 | 0x018c => {
            let label = unsafe { wide(lp as *const u8) };
            SendMessageW(hwnd, message, wp, label.as_ptr() as isize)
        }
        _ => SendMessageW(hwnd, message, wp, lp),
    }
}

pub unsafe extern "win64" fn SendDlgItemMessageA(
    hwnd: usize,
    id: i32,
    message: u32,
    wp: usize,
    lp: isize,
) -> isize {
    unsafe { SendMessageA(GetDlgItem(hwnd, id), message, wp, lp) }
}

pub unsafe extern "win64" fn InsertMenuA(
    menu: usize,
    position: u32,
    flags: u32,
    id: usize,
    text: *const u8,
) -> i32 {
    if flags & 0x104 != 0 {
        return unsafe { InsertMenuW(menu, position, flags, id, text.cast()) };
    }
    unsafe { InsertMenuW(menu, position, flags, id, wide(text).as_ptr()) }
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateFontA(
    h: i32,
    w: i32,
    esc: i32,
    orient: i32,
    weight: i32,
    italic: u32,
    underline: u32,
    strike: u32,
    charset: u32,
    out: u32,
    clip: u32,
    quality: u32,
    pitch: u32,
    face: *const u8,
) -> usize {
    unsafe {
        CreateFontW(
            h,
            w,
            esc,
            orient,
            weight,
            italic,
            underline,
            strike,
            charset,
            out,
            clip,
            quality,
            pitch,
            wide(face).as_ptr(),
        )
    }
}

pub unsafe extern "win64" fn GetTextMetricsA(hdc: usize, output: *mut u8) -> i32 {
    if output.is_null() {
        return 0;
    }
    let (height, ascent, width) = linux_gdi::font_metrics(hdc);
    unsafe {
        output.write_bytes(0, 56);
        let words = output.cast::<i32>();
        for (i, value) in [
            height,
            ascent,
            height - ascent,
            0,
            0,
            width,
            width,
            400,
            0,
            96,
            96,
        ]
        .into_iter()
        .enumerate()
        {
            words.add(i).write_unaligned(value);
        }
        output.add(44).write(32);
        output.add(45).write(255);
        output.add(46).write(b'?');
        output.add(47).write(b' ');
    }
    1
}

pub unsafe extern "win64" fn ExtTextOutA(
    hdc: usize,
    x: i32,
    y: i32,
    flags: u32,
    rect: *const u8,
    text: *const u8,
    count: u32,
    dx: *const i32,
) -> i32 {
    if count != 0 && text.is_null() {
        return 0;
    }
    let bytes = if count == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(text, count as usize) }
    };
    let text: Vec<u16> = bytes.iter().map(|&byte| u16::from(byte)).collect();
    unsafe { ExtTextOutW(hdc, x, y, flags, rect, text.as_ptr(), count, dx) }
}

pub unsafe extern "win64" fn TextOutA(
    hdc: usize,
    x: i32,
    y: i32,
    text: *const u8,
    count: i32,
) -> i32 {
    if count < 0 {
        return 0;
    }
    unsafe {
        ExtTextOutA(
            hdc,
            x,
            y,
            0,
            std::ptr::null(),
            text,
            count as u32,
            std::ptr::null(),
        )
    }
}

pub unsafe extern "win64" fn GetTextExtentPoint32A(
    hdc: usize,
    _text: *const u8,
    count: i32,
    output: *mut i32,
) -> i32 {
    if output.is_null() {
        return 0;
    }
    let (height, _, width) = linux_gdi::font_metrics(hdc);
    unsafe {
        output.write(count.max(0).saturating_mul(width));
        output.add(1).write(height);
    }
    1
}

pub unsafe extern "win64" fn LoadCursorA(instance: usize, name: *const u8) -> usize {
    if name as usize <= 0xffff {
        return unsafe { LoadCursorW(instance, name.cast()) };
    }
    unsafe { LoadCursorW(instance, wide(name).as_ptr()) }
}

pub unsafe extern "win64" fn LoadIconA(instance: usize, name: *const u8) -> usize {
    if name as usize <= 0xffff {
        return unsafe { LoadIconW(instance, name.cast()) };
    }
    unsafe { LoadIconW(instance, wide(name).as_ptr()) }
}
