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

pub unsafe extern "win64" fn GetDlgItemTextA(
    dialog: usize,
    item: i32,
    output: *mut u8,
    capacity: i32,
) -> u32 {
    unsafe { GetWindowTextA(GetDlgItem(dialog, item), output, capacity) as u32 }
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

pub unsafe extern "win64" fn CreateFontIndirectA(font: *const u8) -> usize {
    if font.is_null() {
        return 0;
    }
    let fields = unsafe { font.cast::<[u8; 28]>().read_unaligned() };
    let face = unsafe { font.add(28).cast::<[u8; 32]>().read_unaligned() };
    let end = face.iter().position(|&ch| ch == 0).unwrap_or(face.len());
    linux_gdi::create_font(fields, String::from_utf8_lossy(&face[..end]).into_owned())
}

pub unsafe extern "win64" fn GetTextExtentExPointA(
    hdc: usize,
    text: *const u8,
    count: i32,
    max_extent: i32,
    fit: *mut i32,
    advances: *mut i32,
    output: *mut i32,
) -> i32 {
    if count < 0 || max_extent < -1 || output.is_null() || (count != 0 && text.is_null()) {
        return 0;
    }
    let input = if count == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(text, count as usize) }
    };
    let measurement = linux_gdi::with_measurement(hdc, |canvas| {
        let max = if fit.is_null() || max_extent == -1 {
            i32::MAX
        } else {
            max_extent
        };
        let mut offset = 0;
        let mut width = 0i32;
        let mut fitted = 0;
        let mut within = true;
        let mut advance = |ch: &str, byte_count: usize| {
            width = width.saturating_add(canvas.text_width(ch));
            within &= width <= max;
            if within {
                fitted = offset + byte_count;
                if !advances.is_null() {
                    for index in offset..fitted {
                        unsafe { advances.add(index).write_unaligned(width) };
                    }
                }
            }
            offset += byte_count;
        };
        for chunk in input.utf8_chunks() {
            for ch in chunk.valid().chars() {
                let mut buffer = [0; 4];
                advance(ch.encode_utf8(&mut buffer), ch.len_utf8());
            }
            if !chunk.invalid().is_empty() {
                advance("�", chunk.invalid().len());
            }
        }
        (
            width,
            if input.is_empty() {
                0
            } else {
                canvas.line_height()
            },
            fitted,
        )
    });
    let Some((width, height, count)) = measurement else {
        return 0;
    };
    unsafe {
        output.write_unaligned(width);
        output.add(1).write_unaligned(height);
        if !fit.is_null() {
            fit.write_unaligned(count as i32);
        }
    }
    1
}

pub unsafe extern "win64" fn GetTextExtentPoint32A(
    hdc: usize,
    text: *const u8,
    count: i32,
    output: *mut i32,
) -> i32 {
    unsafe {
        GetTextExtentExPointA(
            hdc,
            text,
            count,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            output,
        )
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_round_trips_and_advances_respect_byte_boundaries() {
        let mut input = [0u8; 60];
        input[..4].copy_from_slice(&(-19i32).to_le_bytes());
        input[16..20].copy_from_slice(&700i32.to_le_bytes());
        input[20] = 1;
        input[28..37].copy_from_slice(b"monospace");
        let font = unsafe { CreateFontIndirectA(input.as_ptr()) };
        assert_ne!(font, 0);
        assert_eq!(
            unsafe { linux_gdi::GetObjectA(font, 0, std::ptr::null_mut()) },
            60
        );
        let mut output = [0x55; 64];
        assert_eq!(
            unsafe { linux_gdi::GetObjectA(font, 64, output.as_mut_ptr()) },
            60
        );
        assert_eq!(&output[..60], &input);
        assert_eq!(&output[60..], &[0x55; 4]);

        let dc = CreateCompatibleDC(0);
        let previous = SelectObject(dc, font);
        let text = "MéX";
        let mut size = [0; 2];
        let mut fit = -1;
        let mut advances = [-1; 4];
        assert_eq!(
            unsafe {
                GetTextExtentExPointA(
                    dc,
                    text.as_ptr(),
                    4,
                    -1,
                    &mut fit,
                    advances.as_mut_ptr(),
                    size.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(fit, 4);
        assert_eq!(advances[1], advances[2]);
        assert_eq!(advances[3], size[0]);
        let first_width = advances[0];
        advances.fill(-1);
        assert_eq!(
            unsafe {
                GetTextExtentExPointA(
                    dc,
                    text.as_ptr(),
                    4,
                    first_width,
                    &mut fit,
                    advances.as_mut_ptr(),
                    size.as_mut_ptr(),
                )
            },
            1
        );
        assert_eq!(fit, 1);
        assert_eq!(advances, [first_width, -1, -1, -1]);
        assert_eq!(
            unsafe {
                GetTextExtentExPointA(
                    dc,
                    text.as_ptr(),
                    -1,
                    0,
                    &mut fit,
                    advances.as_mut_ptr(),
                    size.as_mut_ptr(),
                )
            },
            0
        );
        SelectObject(dc, previous);
        assert_eq!(DeleteObject(font), 1);
        assert_eq!(DeleteDC(dc), 1);
    }
}
