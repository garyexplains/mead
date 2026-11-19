//! Window-backed GDI drawing and the USER32 update rectangle on Linux.

use super::{Window, NEXT_HDC, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::collections::HashMap;
use std::sync::{atomic::Ordering, LazyLock, Mutex};

type Rect = [i32; 4];
const WHITE_BRUSH: usize = 0x1100_0000;
const DEFAULT_FONT: usize = 0x1100_0011;
const INVALID_COLOR: u32 = u32::MAX;

#[derive(Default)]
pub(super) struct PaintState {
    update: Option<Rect>,
    erase: bool,
    pub(super) surface: Option<Surface>,
}

pub(super) struct Surface {
    pub(super) size: (u32, u32),
    pub(super) pixels: Vec<u32>,
    pub(super) drawn: bool,
}

pub(super) fn pixel_count(size: (u32, u32)) -> Option<usize> {
    let area = u64::from(size.0) * u64::from(size.1);
    (area > 0 && area <= 16_777_216).then_some(area as usize)
}

pub(super) fn client_rect(window: &Window) -> Rect {
    if window.ui.size != (0, 0) {
        let (w, h) = window.ui.size;
        [
            0,
            0,
            w as i32,
            h.saturating_sub(window.ui.menu_height() as u32) as i32,
        ]
    } else {
        let [l, t, r, b] = window.bounds;
        [0, 0, r.saturating_sub(l).max(0), b.saturating_sub(t).max(0)]
    }
}

pub(super) unsafe fn read_rect(rect: *const u8) -> Option<Rect> {
    (!rect.is_null()).then(|| unsafe { rect.cast::<Rect>().read_unaligned() })
}

fn intersection(a: Rect, b: Rect) -> Option<Rect> {
    let [l, t, r, bottom] = [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ];
    (l < r && t < bottom).then_some([l, t, r, bottom])
}

pub(super) fn invalidate(window: &mut Window, rect: Option<Rect>, erase: bool) {
    let client = client_rect(window);
    if let Some(rect) = intersection(client, rect.unwrap_or(client)) {
        let [l, t, r, b] = rect;
        window.paint.update = Some(
            window
                .paint
                .update
                .map_or(rect, |[left, top, right, bottom]| {
                    [left.min(l), top.min(t), right.max(r), bottom.max(b)]
                }),
        );
        window.paint.erase |= erase;
    }
}

pub(super) fn validate(window: &mut Window, rect: Option<Rect>) {
    // Pending damage is represented by a bounding rectangle.
    if rect.is_none()
        || window
            .paint
            .update
            .is_some_and(|update| intersection(update, rect.unwrap()) == Some(update))
    {
        window.paint.update = None;
        window.paint.erase = false;
    }
}

pub(super) fn pending_paint(hwnd: usize) -> Option<usize> {
    WINDOWS
        .lock()
        .unwrap()
        .iter()
        .find(|window| {
            (hwnd == 0 || window.hwnd == hwnd)
                && !window.destroying
                && window.ui.size != (0, 0)
                && window.paint.update.is_some()
        })
        .map(|window| window.hwnd)
}

struct Font {
    family: String,
    height: i32,
    bold: bool,
    italic: bool,
}

enum Object {
    Brush(Option<u32>),
    Font(Font),
}

struct Dc {
    hwnd: usize,
    clip: Rect,
    paint: bool,
    brush: usize,
    font: usize,
    text_color: u32,
    bk_color: u32,
    bk_mode: i32,
}

struct Gdi {
    next_object: usize,
    objects: HashMap<usize, Object>,
    dcs: HashMap<usize, Dc>,
}

static GDI: LazyLock<Mutex<Gdi>> = LazyLock::new(|| {
    let mut objects = HashMap::new();
    for (index, color) in [0xffffff, 0xc0c0c0, 0x808080, 0x404040, 0]
        .into_iter()
        .enumerate()
    {
        objects.insert(WHITE_BRUSH + index, Object::Brush(Some(color)));
    }
    objects.insert(WHITE_BRUSH + 5, Object::Brush(None));
    for index in [10, 11, 12, 13, 14, 16, 17] {
        objects.insert(
            WHITE_BRUSH + index,
            Object::Font(Font {
                family: if matches!(index, 10 | 11 | 16) {
                    "monospace"
                } else {
                    "sans-serif"
                }
                .into(),
                height: 14,
                bold: false,
                italic: false,
            }),
        );
    }
    Mutex::new(Gdi {
        next_object: 0x1101_0000,
        objects,
        dcs: HashMap::new(),
    })
});

fn allocate_dc(window: &mut Window, clip: Rect, paint: bool) -> usize {
    let [_, _, w, h] = client_rect(window);
    let size = (w as u32, h as u32);
    let Some(area) = pixel_count(size) else {
        return 0;
    };
    if window
        .paint
        .surface
        .as_ref()
        .is_none_or(|surface| surface.size != size)
    {
        window.paint.surface = Some(Surface {
            size,
            pixels: vec![0x203040; area],
            drawn: false,
        });
    }
    let hdc = NEXT_HDC.fetch_add(1, Ordering::Relaxed);
    GDI.lock().unwrap().dcs.insert(
        hdc,
        Dc {
            hwnd: window.hwnd,
            clip,
            paint,
            brush: WHITE_BRUSH,
            font: DEFAULT_FONT,
            text_color: 0,
            bk_color: 0xffffff,
            bk_mode: 2,
        },
    );
    hdc
}

pub(super) unsafe fn begin_paint(hwnd: usize, paint: *mut u8) -> usize {
    if paint.is_null() {
        return 0;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && !window.destroying)
    else {
        return 0;
    };
    let rect = window.paint.update.unwrap_or([0; 4]);
    let hdc = allocate_dc(window, rect, true);
    if hdc == 0 {
        return 0;
    }
    let erase = window.paint.erase;
    validate(window, None);

    // Win64 PAINTSTRUCT: HDC, BOOL, RECT, two BOOLs and 32 reserved bytes.
    unsafe {
        std::ptr::write_bytes(paint, 0, 72);
        paint.cast::<usize>().write_unaligned(hdc);
        paint.add(8).cast::<i32>().write_unaligned(i32::from(erase));
        paint.add(12).cast::<Rect>().write_unaligned(rect);
    }
    hdc
}

pub(super) fn get_dc(hwnd: usize) -> Option<usize> {
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && !window.destroying && window.parent.is_none())?;
    Some(allocate_dc(window, client_rect(window), false))
}

pub(super) fn release_dc(hwnd: usize, hdc: usize, paint: bool) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let mut gdi = GDI.lock().unwrap();
    if !gdi
        .dcs
        .get(&hdc)
        .is_some_and(|dc| dc.hwnd == hwnd && dc.paint == paint)
    {
        return false;
    }
    gdi.dcs.remove(&hdc);
    if let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) {
        window.ui.dirty = true;
    }
    true
}

pub(super) fn destroy_window(hwnd: usize) {
    GDI.lock().unwrap().dcs.retain(|_, dc| dc.hwnd != hwnd);
}

fn create_object(object: Object) -> usize {
    let mut gdi = GDI.lock().unwrap();
    let handle = gdi.next_object;
    gdi.next_object += 1;
    gdi.objects.insert(handle, object);
    handle
}

pub(super) fn create_brush(color: u32) -> usize {
    create_object(Object::Brush(Some(to_rgb(color))))
}

pub(super) fn create_font(height: i32, weight: i32, italic: bool, family: String) -> usize {
    create_object(Object::Font(Font {
        family: if family.is_empty() {
            "sans-serif".into()
        } else {
            family
        },
        height: if height == 0 {
            14
        } else {
            height.saturating_abs().min(512)
        },
        bold: weight >= 700,
        italic,
    }))
}

pub(super) fn stock_object(index: i32) -> usize {
    let handle = WHITE_BRUSH.wrapping_add(index as usize);
    if GDI.lock().unwrap().objects.contains_key(&handle) && (0..=17).contains(&index) {
        handle
    } else {
        0
    }
}

pub(super) fn delete_object(handle: usize) -> Option<bool> {
    let mut gdi = GDI.lock().unwrap();
    if !gdi.objects.contains_key(&handle) {
        // Other GDI stubs share DeleteObject and still return synthetic handles.
        return (handle >= 0x1100_0000).then_some(false);
    }
    if handle < 0x1101_0000 {
        return Some(true);
    }
    if gdi
        .dcs
        .values()
        .any(|dc| dc.font == handle || dc.brush == handle)
    {
        return Some(false);
    }
    Some(gdi.objects.remove(&handle).is_some())
}

pub(super) fn select_object(hdc: usize, handle: usize) -> Option<usize> {
    let mut gdi = GDI.lock().unwrap();
    let font = gdi
        .objects
        .get(&handle)
        .map(|object| matches!(object, Object::Font(_)));
    let dc = gdi.dcs.get_mut(&hdc)?;
    Some(match font {
        Some(true) => std::mem::replace(&mut dc.font, handle),
        Some(false) => std::mem::replace(&mut dc.brush, handle),
        None => 0,
    })
}

pub(super) fn set_bk_mode(hdc: usize, mode: i32) -> i32 {
    if !matches!(mode, 1 | 2) {
        return 0;
    }
    GDI.lock()
        .unwrap()
        .dcs
        .get_mut(&hdc)
        .map_or(1, |dc| std::mem::replace(&mut dc.bk_mode, mode))
}

fn to_rgb(color: u32) -> u32 {
    ((color & 0xff) << 16) | (color & 0xff00) | ((color >> 16) & 0xff)
}

pub(super) fn set_color(hdc: usize, color: u32, background: bool) -> u32 {
    GDI.lock()
        .unwrap()
        .dcs
        .get_mut(&hdc)
        .map_or(INVALID_COLOR, |dc| {
            let current = if background {
                &mut dc.bk_color
            } else {
                &mut dc.text_color
            };
            std::mem::replace(current, color & 0xffffff)
        })
}

fn with_canvas<T>(
    hdc: usize,
    drawing: bool,
    draw: impl FnOnce(&Canvas<'_>, &Dc, &Gdi) -> Option<T>,
) -> Option<T> {
    let mut windows = WINDOWS.lock().unwrap();
    let gdi = GDI.lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    let window = windows.iter_mut().find(|window| window.hwnd == dc.hwnd)?;
    let surface = window.paint.surface.as_mut()?;
    let canvas = Canvas::new(&mut surface.pixels, surface.size.0, surface.size.1)?;
    canvas.clip(dc.clip);
    let result = draw(&canvas, dc, &gdi);
    drop(canvas);
    if drawing && result.is_some() {
        surface.drawn = true;
        if !dc.paint {
            window.ui.dirty = true;
        }
    }
    result
}

pub(super) fn fill_rect(hdc: usize, rect: Rect, brush: usize, frame: bool) -> bool {
    with_canvas(hdc, true, |canvas, _, gdi| {
        let Object::Brush(color) = gdi.objects.get(&brush)? else {
            return None;
        };
        let [l, t, r, b] = rect;
        if let Some(color) = color.filter(|_| l < r && t < b) {
            if frame {
                canvas.fill([l, t, r, t + 1], color);
                canvas.fill([l, b - 1, r, b], color);
                canvas.fill([l, t, l + 1, b], color);
                canvas.fill([r - 1, t, r, b], color);
            } else {
                canvas.fill(rect, color);
            }
        }
        Some(())
    })
    .is_some()
}

unsafe fn read_text(text: *const u16, count: i32) -> Option<String> {
    let text = if count == -1 {
        unsafe { super::rt::wide_to_string(text) }?
    } else if count == 0 {
        String::new()
    } else if count > 0 && !text.is_null() {
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, count as usize) })
    } else {
        return None;
    };
    Some(text.replace('\0', ""))
}

pub(super) fn apply_font(canvas: &Canvas<'_>, handle: usize) {
    if let Some(Object::Font(font)) = GDI.lock().unwrap().objects.get(&handle) {
        let family = if font.family.eq_ignore_ascii_case("Consolas") {
            "monospace"
        } else {
            &font.family
        };
        canvas.set_font(family, font.height, font.bold, font.italic);
    }
}

fn select_font(canvas: &Canvas<'_>, dc: &Dc, gdi: &Gdi) {
    if let Some(Object::Font(font)) = gdi.objects.get(&dc.font) {
        canvas.set_font(&font.family, font.height, font.bold, font.italic);
    }
}

fn paint_text(canvas: &Canvas<'_>, dc: &Dc, text: &str, x: i32, y: i32, width: i32, height: i32) {
    if dc.bk_mode == 2 {
        canvas.fill(
            [x, y, x.saturating_add(width), y.saturating_add(height)],
            to_rgb(dc.bk_color),
        );
    }
    canvas.text_at(x, y, text, to_rgb(dc.text_color));
}

pub(super) unsafe fn text_out(hdc: usize, x: i32, y: i32, text: *const u16, count: i32) -> bool {
    let Some(text) = (unsafe { read_text(text, count) }) else {
        return false;
    };
    with_canvas(hdc, true, |canvas, dc, gdi| {
        select_font(canvas, dc, gdi);
        paint_text(
            canvas,
            dc,
            &text,
            x,
            y,
            canvas.text_width(&text),
            canvas.line_height(),
        );
        Some(())
    })
    .is_some()
}

pub(super) unsafe fn draw_text(
    hdc: usize,
    text: *const u16,
    count: i32,
    rect: *mut u8,
    flags: u32,
) -> i32 {
    let Some([l, t, r, b]) = (unsafe { read_rect(rect) }) else {
        return 0;
    };
    let Some(mut text) = (unsafe { read_text(text, count) }) else {
        return 0;
    };
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_NOCLIP: u32 = 0x0100;
    const DT_CALCRECT: u32 = 0x0400;
    const DT_NOPREFIX: u32 = 0x0800;
    if flags & DT_NOPREFIX == 0 {
        // Access-key marker. A doubled ampersand represents a literal one.
        let mut chars = text.chars();
        let mut label = String::new();
        while let Some(ch) = chars.next() {
            label.extend(if ch == '&' { chars.next() } else { Some(ch) });
        }
        text = label;
    }
    if flags & DT_SINGLELINE != 0 {
        text = text.replace(['\r', '\n'], " ");
    }
    with_canvas(hdc, flags & DT_CALCRECT == 0, |canvas, dc, gdi| {
        select_font(canvas, dc, gdi);
        let line_height = canvas.line_height();
        let lines: Vec<_> = text
            .split('\n')
            .map(|line| line.trim_end_matches('\r'))
            .collect();
        let height = line_height.saturating_mul(lines.len() as i32);
        if flags & DT_CALCRECT != 0 {
            let width = lines
                .iter()
                .map(|line| canvas.text_width(line))
                .max()
                .unwrap_or(0);
            unsafe {
                rect.cast::<Rect>().write_unaligned([
                    l,
                    t,
                    l.saturating_add(width),
                    t.saturating_add(height),
                ])
            };
        } else {
            if flags & DT_NOCLIP == 0 {
                canvas.clip([l, t, r, b]);
            }
            let mut y = if flags & DT_SINGLELINE != 0 && flags & 4 != 0 {
                t.saturating_add(b.saturating_sub(t).saturating_sub(height) / 2)
            } else if flags & DT_SINGLELINE != 0 && flags & 8 != 0 {
                b.saturating_sub(height)
            } else {
                t
            };
            for line in lines {
                let width = canvas.text_width(line);
                let x = if flags & 1 != 0 {
                    l.saturating_add(r.saturating_sub(l).saturating_sub(width) / 2)
                } else if flags & 2 != 0 {
                    r.saturating_sub(width)
                } else {
                    l
                };
                paint_text(canvas, dc, line, x, y, width, line_height);
                y = y.saturating_add(line_height);
            }
        }
        Some(height)
    })
    .unwrap_or(0)
}
