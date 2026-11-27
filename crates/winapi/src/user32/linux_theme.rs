//! Built-in theme parts for explicit UxTheme drawing requests.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    CreateRectRgn, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, FrameRect, SetBkMode,
    SetTextColor, linux_gdi,
};

type Rect = [i32; 4];
const HANDLE: i32 = 0x8007_0006u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const UNSUPPORTED: i32 = super::NO_THEME_PROPERTY as i32;

#[derive(Clone, Copy)]
enum Class {
    Button,
    Edit,
}

static THEMES: Mutex<BTreeMap<usize, Class>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicUsize = AtomicUsize::new(0x1062_0000);

pub(super) fn open(class_list: &str) -> Option<usize> {
    let class = class_list.split(';').find_map(|name| {
        if name.eq_ignore_ascii_case("BUTTON") {
            Some(Class::Button)
        } else if name.eq_ignore_ascii_case("EDIT") {
            Some(Class::Edit)
        } else {
            None
        }
    })?;
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    THEMES.lock().unwrap().insert(handle, class);
    Some(handle)
}

pub(super) fn close(theme: usize) -> i32 {
    if THEMES.lock().unwrap().remove(&theme).is_some() {
        0
    } else {
        HANDLE
    }
}

struct Style {
    fill: u32,
    border: u32,
    text: u32,
    size: [i32; 2],
    margins: [i32; 4],
}

fn style(theme: usize, part: i32, state: i32) -> Result<Style, i32> {
    let class = THEMES.lock().unwrap().get(&theme).copied().ok_or(HANDLE)?;
    if part != 1 {
        return Err(UNSUPPORTED);
    }
    let disabled = state == 4;
    let (fill, border, size, margins) = match class {
        Class::Button if (0..=6).contains(&state) => {
            let colors = match state {
                2 => (0x00fa_f1e5, 0x00d7_7800),
                3 => (0x00f7_e4cc, 0x00a1_5400),
                4 => (0x00f0_f0f0, 0x00bf_bfbf),
                5 | 6 => (0x00e1_e1e1, 0x00d7_7800),
                _ => (0x00e1_e1e1, 0x00ad_adad),
            };
            (colors.0, colors.1, [75, 23], [4, 4, 3, 3])
        }
        Class::Edit if (0..=8).contains(&state) => (
            if disabled || state == 6 {
                0x00f0_f0f0
            } else {
                0x00ff_ffff
            },
            if matches!(state, 2 | 5) {
                0x00d7_7800
            } else {
                0x0082_827a
            },
            [20, 20],
            [3, 3, 2, 2],
        ),
        _ => return Err(UNSUPPORTED),
    };
    Ok(Style {
        fill,
        border,
        text: if disabled { 0x006d_6d6d } else { 0 },
        size,
        margins,
    })
}

enum Property {
    Color(u32),
    Int(i32),
    Enum(i32),
    Bool(i32),
    Margins(Rect),
}

fn property(style: &Style, id: i32) -> Result<Property, i32> {
    Ok(match id {
        2201 => Property::Bool(0), // TMT_TRANSPARENT
        2403 => Property::Int(1),  // TMT_BORDERSIZE
        3601 => Property::Margins([1; 4]),
        3602 => Property::Margins(style.margins),
        3801 => Property::Color(style.border),
        3802 => Property::Color(style.fill),
        3803 => Property::Color(style.text),
        4001 => Property::Enum(1), // BT_BORDERFILL
        4002 => Property::Enum(0), // BT_RECT
        _ => return Err(UNSUPPORTED),
    })
}

unsafe fn write<T>(output: *mut T, result: Result<T, i32>) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    match result {
        Ok(value) => {
            unsafe { output.write_unaligned(value) };
            0
        }
        Err(error) => error,
    }
}

macro_rules! scalar {
    ($name:ident, $kind:ident, $type:ty) => {
        pub unsafe extern "win64" fn $name(
            theme: usize,
            part: i32,
            state: i32,
            id: i32,
            out: *mut $type,
        ) -> i32 {
            let result = style(theme, part, state).and_then(|style| match property(&style, id)? {
                Property::$kind(value) => Ok(value),
                _ => Err(UNSUPPORTED),
            });
            unsafe { write(out, result) }
        }
    };
}

scalar!(GetThemeColor, Color, u32);
scalar!(GetThemeInt, Int, i32);
scalar!(GetThemeBool, Bool, i32);
scalar!(GetThemeEnumValue, Enum, i32);

pub unsafe extern "win64" fn GetThemeMargins(
    theme: usize,
    _dc: usize,
    part: i32,
    state: i32,
    id: i32,
    _rect: *const Rect,
    out: *mut Rect,
) -> i32 {
    let result = style(theme, part, state).and_then(|style| match property(&style, id)? {
        Property::Margins(value) => Ok(value),
        _ => Err(UNSUPPORTED),
    });
    unsafe { write(out, result) }
}

pub unsafe extern "win64" fn GetThemePartSize(
    theme: usize,
    _dc: usize,
    part: i32,
    state: i32,
    rect: *const Rect,
    mode: i32,
    out: *mut [i32; 2],
) -> i32 {
    let result = style(theme, part, state).and_then(|style| {
        Ok(match mode {
            0 => [
                style.margins[0] + style.margins[1],
                style.margins[2] + style.margins[3],
            ],
            1 | 2 if mode == 1 || rect.is_null() => style.size,
            2 => {
                let [l, t, r, b] = unsafe { rect.read_unaligned() };
                [r.saturating_sub(l).max(0), b.saturating_sub(t).max(0)]
            }
            _ => return Err(INVALID),
        })
    });
    unsafe { write(out, result) }
}

pub unsafe extern "win64" fn GetThemePropertyOrigin(
    theme: usize,
    part: i32,
    state: i32,
    id: i32,
    out: *mut i32,
) -> i32 {
    let result = style(theme, part, state).and_then(|style| {
        property(&style, id).map(|property| i32::from(!matches!(property, Property::Color(_))))
    });
    unsafe { write(out, result) }
}

pub unsafe extern "win64" fn GetThemeTransitionDuration(
    theme: usize,
    part: i32,
    from: i32,
    to: i32,
    property: i32,
    out: *mut u32,
) -> i32 {
    let result = style(theme, part, from)
        .and_then(|_| style(theme, part, to))
        .and_then(|_| {
            if property == 6000 {
                Ok(0)
            } else {
                Err(UNSUPPORTED)
            }
        });
    unsafe { write(out, result) }
}

pub extern "win64" fn IsThemeBackgroundPartiallyTransparent(
    _theme: usize,
    _part: i32,
    _state: i32,
) -> i32 {
    0 // All supported parts use opaque fills and rectangular borders.
}

pub unsafe extern "win64" fn GetThemeBackgroundRegion(
    theme: usize,
    _dc: usize,
    part: i32,
    state: i32,
    rect: *const Rect,
    out: *mut usize,
) -> i32 {
    if rect.is_null() || out.is_null() {
        return INVALID;
    }
    let result = style(theme, part, state).map(|_| {
        let [l, t, r, b] = unsafe { rect.read_unaligned() };
        CreateRectRgn(l, t, r, b)
    });
    unsafe { write(out, result) }
}

fn background(
    theme: usize,
    dc: usize,
    part: i32,
    state: i32,
    rect: Rect,
    clip: Option<Rect>,
    flags: u32,
) -> i32 {
    let style = match style(theme, part, state) {
        Ok(style) => style,
        Err(error) => return error,
    };
    let level = linux_gdi::SaveDC(dc);
    if level == 0 {
        return HANDLE;
    }
    if let Some([l, t, r, b]) = clip {
        linux_gdi::IntersectClipRect(dc, l, t, r, b);
    }
    let draw = |color, frame| {
        let ptr = rect.as_ptr().cast();
        let brush = CreateSolidBrush(color);
        let status = unsafe {
            if frame {
                FrameRect(dc, ptr, brush)
            } else {
                FillRect(dc, ptr, brush)
            }
        };
        DeleteObject(brush);
        status != 0
    };
    let successful =
        (flags & 8 != 0 || draw(style.fill, false)) && (flags & 4 != 0 || draw(style.border, true));
    linux_gdi::RestoreDC(dc, level);
    if successful { 0 } else { INVALID }
}

pub unsafe extern "win64" fn DrawThemeBackground(
    theme: usize,
    dc: usize,
    part: i32,
    state: i32,
    rect: *const Rect,
    clip: *const Rect,
) -> i32 {
    if rect.is_null() {
        return INVALID;
    }
    let clip = (!clip.is_null()).then(|| unsafe { clip.read_unaligned() });
    background(
        theme,
        dc,
        part,
        state,
        unsafe { rect.read_unaligned() },
        clip,
        0,
    )
}

pub unsafe extern "win64" fn DrawThemeBackgroundEx(
    theme: usize,
    dc: usize,
    part: i32,
    state: i32,
    rect: *const Rect,
    options: *const u32,
) -> i32 {
    if rect.is_null() {
        return INVALID;
    }
    let (flags, clip) = if options.is_null() {
        (0, None)
    } else {
        if unsafe { options.read_unaligned() } != 24 {
            return INVALID;
        }
        let flags = unsafe { options.add(1).read_unaligned() };
        if flags & !0x0f != 0 {
            return UNSUPPORTED;
        }
        (
            flags,
            (flags & 1 != 0).then(|| unsafe { options.add(2).cast::<Rect>().read_unaligned() }),
        )
    };
    background(
        theme,
        dc,
        part,
        state,
        unsafe { rect.read_unaligned() },
        clip,
        flags,
    )
}

pub unsafe extern "win64" fn DrawThemeTextEx(
    theme: usize,
    dc: usize,
    part: i32,
    state: i32,
    text: *const u16,
    count: i32,
    mut flags: u32,
    rect: *mut u8,
    options: *const u32,
) -> i32 {
    if text.is_null() || rect.is_null() {
        return INVALID;
    }
    let style = match style(theme, part, state) {
        Ok(style) => style,
        Err(error) => return error,
    };
    let mut color = style.text;
    if !options.is_null() {
        if unsafe { options.read_unaligned() } != 72 {
            return INVALID;
        }
        let requested = unsafe { options.add(1).read_unaligned() };
        if requested & !0x201 != 0 {
            return UNSUPPORTED;
        }
        if requested & 1 != 0 {
            color = unsafe { options.add(2).read_unaligned() };
        }
        if requested & 0x200 != 0 {
            flags |= 0x400;
        }
    }
    let level = linux_gdi::SaveDC(dc);
    if level == 0 {
        return HANDLE;
    }
    SetBkMode(dc, 1);
    SetTextColor(dc, color);
    let result = unsafe { DrawTextW(dc, text, count, rect, flags) };
    linux_gdi::RestoreDC(dc, level);
    if result != 0 || count == 0 {
        0
    } else {
        INVALID
    }
}

#[test]
fn builtin_button_paints_background_and_reports_properties() {
    let theme = open("Unknown;Button").unwrap();
    let dc = super::CreateCompatibleDC(0);
    let bitmap = linux_gdi::image_list_bitmap(4, 4, &[0; 16]).unwrap();
    super::SelectObject(dc, bitmap);
    assert_eq!(
        unsafe { DrawThemeBackground(theme, dc, 1, 1, &[0, 0, 4, 4], std::ptr::null()) },
        0
    );
    let pixels = linux_gdi::bitmap_image(bitmap).unwrap().pixels;
    assert_eq!(pixels[0] & 0xffffff, 0xadadad);
    assert_eq!(pixels[5] & 0xffffff, 0xe1e1e1);
    let mut border = 0;
    assert_eq!(unsafe { GetThemeInt(theme, 1, 1, 2403, &mut border) }, 0);
    assert_eq!(border, 1);
    assert_eq!(close(theme), 0);
    assert_eq!(
        unsafe { GetThemeInt(theme, 1, 1, 2403, &mut border) },
        HANDLE
    );
    super::DeleteDC(dc);
    linux_gdi::release_image_list_bitmap(bitmap);
}
