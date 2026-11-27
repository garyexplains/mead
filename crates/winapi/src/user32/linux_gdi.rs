//! Window-backed GDI drawing and the USER32 update rectangle on Linux.

use super::{Window, NEXT_HDC, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::sync::{atomic::Ordering, Mutex, OnceLock};

type Rect = [i32; 4];
const WHITE_BRUSH: usize = 0x1100_0000;
const DEFAULT_FONT: usize = 0x1100_0011;
const DEFAULT_PALETTE: usize = WHITE_BRUSH + 15;
const DEFAULT_BITMAP: usize = 0x1100_0012;
const INVALID_COLOR: u32 = u32::MAX;

#[derive(Default)]
pub(super) struct PaintState {
    update: Option<Rect>,
    erase: bool,
    internal: bool,
    observed: bool,
    pub(super) surface: Option<Surface>,
    pub(super) background: Option<u32>,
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
        window.paint.observed = false;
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

pub(super) fn pending_paint(hwnd: usize, remove: bool) -> Option<usize> {
    pending_paint_for_thread(hwnd, remove, None)
}

fn paint_pending(window: &Window) -> bool {
    !window.destroying
        && (window.paint.internal
            || window.paint.update.is_some()
                && (window.ui.size != (0, 0)
                    || window.parent.is_some()
                        && window.style & 0x1000_0000 != 0
                        && super::wndproc_for(window.hwnd).is_some()))
}

pub(super) fn paint_queue_status(thread: u32, observe: bool) -> (bool, bool) {
    let (mut present, mut fresh) = (false, false);
    for window in WINDOWS.lock().unwrap().iter_mut().filter(|window| {
        window.owner_thread == thread && paint_pending(window)
    }) {
        present = true;
        fresh |= !window.paint.observed;
        if observe {
            window.paint.observed = true;
        }
    }
    (present, fresh)
}

pub(super) fn pending_paint_for_thread(
    hwnd: usize,
    remove: bool,
    owner: Option<u32>,
) -> Option<usize> {
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows.iter_mut().find(|window| {
        (hwnd == 0 || window.hwnd == hwnd)
            && owner.is_none_or(|thread| window.owner_thread == thread)
            && paint_pending(window)
    })?;
    if remove {
        window.paint.internal = false;
    }
    Some(window.hwnd)
}

pub(super) fn redraw(hwnd: usize, rect: Option<Rect>, region: usize, flags: u32) -> bool {
    let rect = if region == 0 {
        rect
    } else {
        let gdi = gdi().lock().unwrap();
        match gdi.objects.get(&region) {
            Some(Object::Region(bounds)) => Some(bounds.unwrap_or_default()),
            _ => {
                super::rt::set_guest_last_error(6);
                return false;
            }
        }
    };
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) else {
        super::rt::set_guest_last_error(1400);
        return false;
    };
    if flags & 0x0008 != 0 {
        // RDW_VALIDATE
        validate(window, rect);
    }
    if flags & 0x0001 != 0 {
        // RDW_INVALIDATE
        invalidate(window, rect, flags & 0x0004 != 0);
    }
    if flags & 0x0010 != 0 {
        // RDW_NOINTERNALPAINT
        window.paint.internal = false;
    } else if flags & 0x0002 != 0 {
        // RDW_INTERNALPAINT
        window.paint.internal = true;
        window.paint.observed = false;
    }
    if flags & 0x0020 != 0 {
        // RDW_NOERASE
        window.paint.erase = false;
    }
    true
}

pub(super) unsafe fn get_update_rect(hwnd: usize, rect: *mut u8, erase: bool) -> bool {
    let (damage, hdc) = {
        let mut windows = WINDOWS.lock().unwrap();
        let Some(window) = windows.iter_mut().find(|w| w.hwnd == hwnd && !w.destroying) else {
            super::rt::set_guest_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
            return false;
        };
        let damage = window.paint.update;
        let hdc = match damage {
            Some(clip) if erase && window.paint.erase => allocate_dc(window, clip, false),
            _ => 0,
        };
        if hdc != 0 {
            window.paint.erase = false;
        }
        (damage, hdc)
    };

    if !rect.is_null() {
        unsafe {
            rect.cast::<Rect>()
                .write_unaligned(damage.unwrap_or_default())
        };
    }
    if hdc != 0 {
        // The guest procedure may invalidate the window again or destroy it.
        let erased = super::dispatch_to_wndproc(hwnd, 0x0014, hdc, 0) != 0; // WM_ERASEBKGND
        release_dc(hwnd, hdc, false);
        if !erased {
            let mut windows = WINDOWS.lock().unwrap();
            if let Some(window) = windows.iter_mut().find(|w| w.hwnd == hwnd && !w.destroying) {
                window.paint.erase |= window.paint.update.is_some();
            }
        }
    }
    damage.is_some()
}

struct Font {
    logical: [u8; 28],
    face: String,
    family: String,
    height: i32,
    bold: bool,
    italic: bool,
}

struct Bitmap {
    width: u32,
    height: u32,
    top_down: bool,
    pixels: BitmapPixels,
    packed: Option<PackedDib>,
    image_list_owned: bool,
    dib_compression: Option<u32>,
}

struct PackedDib {
    bits: mead_host::linux::ExecutableMapping,
    stride: usize,
    depth: u16,
    palette: Vec<u32>,
}

impl PackedDib {
    fn index_at(&self, x: usize) -> (usize, u8, u8) {
        let per_byte = 8 / self.depth as usize;
        let shift = ((per_byte - 1 - x % per_byte) * self.depth as usize) as u8;
        (x / per_byte, shift, (u16::MAX >> (16 - self.depth)) as u8)
    }

    unsafe fn read_pixel(&self, row: *const u8, x: usize) -> u32 {
        if self.depth == 24 {
            let pixel = unsafe { row.add(x * 3) };
            return u32::from_le_bytes(unsafe {
                [pixel.read(), pixel.add(1).read(), pixel.add(2).read(), 0]
            });
        }
        let (offset, shift, mask) = self.index_at(x);
        let index = unsafe { row.add(offset).read() } >> shift & mask;
        self.palette.get(index as usize).copied().unwrap_or(0)
    }

    unsafe fn write_pixel(&self, row: *mut u8, x: usize, color: u32) {
        if self.depth == 24 {
            let [b, g, r, _] = color.to_le_bytes();
            unsafe { std::ptr::copy_nonoverlapping([b, g, r].as_ptr(), row.add(x * 3), 3) };
            return;
        }
        let (offset, shift, mask) = self.index_at(x);
        let slot = unsafe { row.add(offset) };
        let old = unsafe { slot.read() };
        if self.palette.get((old >> shift & mask) as usize) == Some(&color) {
            return;
        }
        if let Some((index, _)) = self.palette.iter().enumerate().min_by_key(|(_, entry)| {
            [0, 8, 16]
                .into_iter()
                .map(|shift| {
                    let delta = ((color >> shift) & 255) as i32 - ((**entry >> shift) & 255) as i32;
                    delta * delta
                })
                .sum::<i32>()
        }) {
            unsafe { slot.write(old & !(mask << shift) | ((index as u8) << shift)) };
        }
    }
}

enum BitmapPixels {
    Native(Box<[UnsafeCell<u32>]>),
    X86(mead_host::linux::ExecutableMapping, usize),
}

impl std::ops::Deref for BitmapPixels {
    type Target = [UnsafeCell<u32>];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Native(pixels) => pixels,
            Self::X86(mapping, length) => unsafe {
                std::slice::from_raw_parts(mapping.base() as *const UnsafeCell<u32>, *length)
            },
        }
    }
}

impl Bitmap {
    fn new(width: i32, height: i32) -> Option<Self> {
        Self::with_pixels(width, height, false)
    }

    fn with_pixels(width: i32, height: i32, x86: bool) -> Option<Self> {
        if width <= 0 {
            return None;
        }
        let size = (width as u32, height.unsigned_abs());
        let area = pixel_count(size)?;
        let pixels = if x86 {
            let mapping =
                mead_host::linux::ExecutableMapping::allocate_x86(area.checked_mul(4)?, 0).ok()?;
            BitmapPixels::X86(mapping, area)
        } else {
            let mut pixels = Vec::new();
            pixels.try_reserve_exact(area).ok()?;
            pixels.resize_with(area, || UnsafeCell::new(0));
            BitmapPixels::Native(pixels.into_boxed_slice())
        };
        Some(Self {
            width: size.0,
            height: size.1,
            top_down: height < 0,
            pixels,
            packed: None,
            image_list_owned: false,
            dib_compression: None,
        })
    }

    fn refresh_packed_pixels(&self) {
        let Some(dib) = &self.packed else { return };
        let bits = dib.bits.base() as *const u8;
        for (y, row) in self.pixels.chunks_exact(self.width as usize).enumerate() {
            let source = unsafe { bits.add(y * dib.stride) };
            for (x, pixel) in row.iter().enumerate() {
                unsafe { pixel.get().write(dib.read_pixel(source, x)) };
            }
        }
    }

    fn commit_packed_pixels(&self) {
        let Some(dib) = &self.packed else { return };
        let bits = dib.bits.base() as *mut u8;
        for (y, row) in self.pixels.chunks_exact(self.width as usize).enumerate() {
            let destination = unsafe { bits.add(y * dib.stride) };
            for (x, pixel) in row.iter().enumerate() {
                let color = unsafe { pixel.get().read() } & 0xffffff;
                unsafe { dib.write_pixel(destination, x, color) };
            }
        }
    }

    fn row(&self, y: usize) -> &[UnsafeCell<u32>] {
        let y = if self.top_down {
            y
        } else {
            self.height as usize - 1 - y
        };
        let width = self.width as usize;
        &self.pixels[y * width..(y + 1) * width]
    }
}

enum Object {
    Brush(Option<u32>),
    Font(Font),
    Bitmap(Bitmap),
    Region(Option<Rect>),
    Palette(Vec<u32>),
    Pen { style: i32, width: i32, color: u32 },
}

#[derive(Clone)]
struct Dc {
    hwnd: usize,
    owned: bool,
    clip: Rect,
    excluded: Vec<Rect>,
    paint: bool,
    brush: usize,
    font: usize,
    bitmap: usize,
    palette: usize,
    pen: usize,
    position: [i32; 2],
    rop2: i32,
    stretch_mode: i32,
    window_origin: [i32; 2],
    viewport_origin: [i32; 2],
    brush_origin: [i32; 2],
    text_color: u32,
    bk_color: u32,
    bk_mode: i32,
    text_align: u32,
    saved: Vec<Dc>,
}

impl Dc {
    fn logical_offset(&self) -> [i32; 2] {
        [
            self.viewport_origin[0].saturating_sub(self.window_origin[0]),
            self.viewport_origin[1].saturating_sub(self.window_origin[1]),
        ]
    }

    fn new(hwnd: usize, clip: Rect, paint: bool) -> Self {
        Self {
            hwnd,
            owned: hwnd == 0,
            clip,
            excluded: Vec::new(),
            paint,
            brush: WHITE_BRUSH,
            font: DEFAULT_FONT,
            bitmap: DEFAULT_BITMAP,
            palette: DEFAULT_PALETTE,
            pen: WHITE_BRUSH + 7,
            position: [0; 2],
            rop2: 13,
            stretch_mode: 1,
            window_origin: [0; 2],
            viewport_origin: [0; 2],
            brush_origin: [0; 2],
            text_color: 0,
            bk_color: 0xffffff,
            bk_mode: 2,
            text_align: 0,
            saved: Vec::new(),
        }
    }

    fn visible_rectangles(&self, clip: Rect) -> Vec<Rect> {
        let Some(clip) = intersection(self.clip, clip) else {
            return Vec::new();
        };
        let mut visible = vec![clip];
        for &exclude in &self.excluded {
            visible = visible
                .into_iter()
                .flat_map(|rect| subtract_rect(rect, exclude))
                .collect();
        }
        visible
    }
}

pub(super) fn subtract_rect(rect: Rect, exclude: Rect) -> impl Iterator<Item = Rect> {
    let pieces = if let Some([l, t, r, b]) = intersection(rect, exclude) {
        [
            [rect[0], rect[1], rect[2], t],
            [rect[0], b, rect[2], rect[3]],
            [rect[0], t, l, b],
            [r, t, rect[2], b],
        ]
    } else {
        [rect, [0; 4], [0; 4], [0; 4]]
    };
    pieces.into_iter().filter(|rect| rect[0] < rect[2] && rect[1] < rect[3])
}

pub(super) fn inherit_buffer_clip(target: usize, buffer: usize, logical: Rect) -> Option<()> {
    let mut gdi = gdi().lock().unwrap();
    let target = gdi.dcs.get(&target)?;
    let bounds = translate_rect(logical, target.logical_offset());
    let local = |[left, top, right, bottom]: Rect| {
        [
            left.saturating_sub(bounds[0]), top.saturating_sub(bounds[1]),
            right.saturating_sub(bounds[0]), bottom.saturating_sub(bounds[1]),
        ]
    };
    let clip = intersection(target.clip, bounds).map(local).unwrap_or_default();
    let excluded = target.excluded.iter().copied()
        .filter_map(|rect| intersection(rect, bounds)).map(local).collect();
    let buffer = gdi.dcs.get_mut(&buffer)?;
    buffer.clip = clip;
    buffer.excluded = excluded;
    Some(())
}

pub(super) fn buffered_destination(
    handle: usize, bounds: Rect, exclude: Rect,
) -> Option<([i32; 2], Vec<Rect>)> {
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&handle)?;
    let offset = dc.logical_offset();
    let bounds = translate_rect(bounds, offset);
    let exclude = translate_rect(exclude, offset);
    let visible = dc.visible_rectangles(bounds).into_iter()
        .flat_map(|rect| subtract_rect(rect, exclude)).collect();
    Some(([bounds[0], bounds[1]], visible))
}

fn translate_rect([left, top, right, bottom]: Rect, [x, y]: [i32; 2]) -> Rect {
    [left.saturating_add(x), top.saturating_add(y), right.saturating_add(x), bottom.saturating_add(y)]
}

struct Gdi {
    next_object: usize,
    objects: HashMap<usize, Object>,
    dcs: HashMap<usize, Dc>,
}

fn gdi() -> &'static Mutex<Gdi> {
    static GDI: OnceLock<Mutex<Gdi>> = OnceLock::new();
    GDI.get_or_init(|| {
        let mut objects = HashMap::new();
        for (index, color) in [0xffffff, 0xc0c0c0, 0x808080, 0x404040, 0]
            .into_iter()
            .enumerate()
        {
            objects.insert(WHITE_BRUSH + index, Object::Brush(Some(color)));
        }
        objects.insert(WHITE_BRUSH + 5, Object::Brush(None));
        for (index, style, color) in [(6, 0, 0xffffff), (7, 0, 0), (8, 5, 0)] {
            objects.insert(
                WHITE_BRUSH + index,
                Object::Pen {
                    style,
                    width: 1,
                    color,
                },
            );
        }
        for index in [10, 11, 12, 13, 14, 16, 17] {
            let family = match index {
                10 | 16 => "Fixedsys",
                11 => "Courier",
                12 => "MS Sans Serif",
                13 => "System",
                14 => "monospace",
                _ => "Tahoma",
            };
            objects.insert(
                WHITE_BRUSH + index,
                Object::Font(Font {
                    logical: font_fields([14, 0, 0, 0, 400], [0; 8]),
                    face: family.into(),
                    family: family.into(),
                    height: 14,
                    bold: false,
                    italic: false,
                }),
            );
        }
        let system_colors = [
            0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0,
            0xc0dcc0, 0xa6caf0, 0xfffbf0, 0xa0a0a4,
            0x808080, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
        ];
        objects.insert(DEFAULT_PALETTE, Object::Palette(system_colors.into_iter().map(to_rgb).collect()));
        Mutex::new(Gdi {
            next_object: 0x1101_0000,
            objects,
            dcs: HashMap::new(),
        })
    })
}

fn allocate_dc(window: &mut Window, clip: Rect, paint: bool) -> usize {
    let [_, _, w, h] = client_rect(window);
    let size = (w as u32, h as u32);
    // A window can query DC properties before it has a drawable client area.
    let needs_surface = window
        .paint
        .surface
        .as_ref()
        .is_none_or(|surface| surface.size != size);
    if let Some(area) = pixel_count(size).filter(|_| needs_surface) {
        window.paint.surface = Some(Surface {
            size,
            pixels: vec![window.paint.background.unwrap_or(0x203040); area],
            drawn: false,
        });
    }
    let hdc = NEXT_HDC.fetch_add(1, Ordering::Relaxed);
    gdi()
        .lock()
        .unwrap()
        .dcs
        .insert(hdc, Dc::new(window.hwnd, clip, paint));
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

pub(super) fn dc_window(hdc: usize) -> Option<usize> {
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    (!dc.owned).then_some(dc.hwnd)
}

pub(super) fn get_dc(hwnd: usize) -> Option<usize> {
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && !window.destroying)?;
    Some(allocate_dc(window, client_rect(window), false))
}

pub(super) fn get_desktop_dc(bounds: Rect) -> usize {
    desktop_dc(bounds, false)
}

pub(super) fn desktop_dc(bounds: Rect, owned: bool) -> usize {
    let hdc = NEXT_HDC.fetch_add(1, Ordering::Relaxed);
    let mut dc = Dc::new(super::GetDesktopWindow(), bounds, false);
    dc.owned = owned;
    gdi().lock().unwrap().dcs.insert(hdc, dc);
    hdc
}

pub(super) fn release_dc(hwnd: usize, hdc: usize, paint: bool) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let mut gdi = gdi().lock().unwrap();
    if !gdi
        .dcs
        .get(&hdc)
        .is_some_and(|dc| !dc.owned && dc.hwnd == hwnd && dc.paint == paint)
    {
        return false;
    }
    gdi.dcs.remove(&hdc);
    super::linux_ui::invalidate(&mut windows, hwnd);
    true
}

pub(super) fn destroy_window(hwnd: usize) {
    gdi().lock().unwrap().dcs.retain(|_, dc| dc.hwnd != hwnd);
}

fn create_object(object: Object) -> usize {
    let mut gdi = gdi().lock().unwrap();
    let handle = gdi.next_object;
    gdi.next_object += 1;
    gdi.objects.insert(handle, object);
    handle
}

pub(super) fn image_list_bitmap(width: i32, height: i32, pixels: &[u32]) -> Option<usize> {
    let mut bitmap = Bitmap::new(width, -height)?;
    bitmap.image_list_owned = true;
    for (pixel, value) in bitmap.pixels.iter().zip(pixels) {
        unsafe { pixel.get().write(*value) };
    }
    Some(create_object(Object::Bitmap(bitmap)))
}

pub(super) fn release_image_list_bitmap(handle: usize) {
    let mut gdi = gdi().lock().unwrap();
    if gdi.objects.remove(&handle).is_some() {
        for dc in gdi.dcs.values_mut().filter(|dc| dc.bitmap == handle) {
            dc.bitmap = DEFAULT_BITMAP;
        }
    }
}

pub(super) fn create_brush(color: u32) -> usize {
    create_object(Object::Brush(Some(to_rgb(color))))
}

pub(super) fn font_fields(metrics: [i32; 5], options: [u8; 8]) -> [u8; 28] {
    let mut fields = [0; 28];
    for (field, value) in fields[..20].chunks_exact_mut(4).zip(metrics) {
        field.copy_from_slice(&value.to_le_bytes());
    }
    fields[20..].copy_from_slice(&options);
    fields
}

pub(super) fn create_font(logical: [u8; 28], mut face: String) -> usize {
    let height = i32::from_le_bytes(logical[..4].try_into().unwrap());
    let weight = i32::from_le_bytes(logical[16..20].try_into().unwrap());
    let mut length = 0;
    let end = face.char_indices().find_map(|(offset, ch)| {
        length += ch.len_utf16();
        (length >= 32).then_some(offset)
    });
    if let Some(end) = end {
        face.truncate(end);
    }
    create_object(Object::Font(Font {
        family: if face.is_empty() {
            "sans-serif".into()
        } else {
            face.clone()
        },
        logical,
        face,
        height: if height == 0 {
            14
        } else {
            height.saturating_abs().min(512)
        },
        bold: weight >= 700,
        italic: logical[20] != 0,
    }))
}

const OBJ_PEN: u32 = 1;
const OBJ_BRUSH: u32 = 2;
const OBJ_DC: u32 = 3;
const OBJ_PAL: u32 = 5;
const OBJ_FONT: u32 = 6;
const OBJ_BITMAP: u32 = 7;
const OBJ_REGION: u32 = 8;
const OBJ_MEMDC: u32 = 10;

pub extern "win64" fn GetObjectType(handle: usize) -> u32 {
    let gdi = gdi().lock().unwrap();
    if let Some(dc) = gdi.dcs.get(&handle) {
        return if dc.hwnd == 0 { OBJ_MEMDC } else { OBJ_DC };
    }
    match gdi.objects.get(&handle) {
        Some(Object::Pen { .. }) => OBJ_PEN,
        Some(Object::Brush(_)) => OBJ_BRUSH,
        Some(Object::Palette(_)) => OBJ_PAL,
        Some(Object::Font(_)) => OBJ_FONT,
        Some(Object::Bitmap(_)) => OBJ_BITMAP,
        Some(Object::Region(_)) => OBJ_REGION,
        None if handle == DEFAULT_BITMAP => OBJ_BITMAP,
        None => 0,
    }
}

pub extern "win64" fn GetCurrentObject(handle: usize, object_type: u32) -> usize {
    let gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get(&handle) else {
        return 0;
    };
    match object_type {
        OBJ_PEN => dc.pen,
        OBJ_BRUSH => dc.brush,
        OBJ_PAL => dc.palette,
        OBJ_FONT => dc.font,
        OBJ_BITMAP if dc.hwnd == 0 => dc.bitmap,
        _ => 0,
    }
}

pub(crate) unsafe extern "win64" fn GetObjectA(handle: usize, count: i32, buffer: *mut u8) -> i32 {
    let gdi = gdi().lock().unwrap();
    let Some(object) = gdi.objects.get(&handle) else {
        return 0;
    };
    if let Some(written) = unsafe { non_font_object(object, count, buffer, false) } {
        return written;
    }
    let Object::Font(font) = object else {
        return 0;
    };
    const SIZE: usize = 60; // LOGFONTA
    if buffer.is_null() {
        return SIZE as i32;
    }
    if count <= 0 {
        return 0;
    }
    let count = (count as usize).min(SIZE);
    let mut data = [0; SIZE];
    data[..28].copy_from_slice(&font.logical);
    let mut bytes = font.face.len().min(31);
    while !font.face.is_char_boundary(bytes) {
        bytes -= 1;
    }
    data[28..28 + bytes].copy_from_slice(&font.face.as_bytes()[..bytes]);
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buffer, count) };
    count as i32
}

pub(super) unsafe fn object32(handle: usize, count: i32, output: *mut u8) -> Option<i32> {
    let gdi = gdi().lock().unwrap();
    unsafe { non_font_object(gdi.objects.get(&handle)?, count, output, true) }
}

unsafe fn non_font_object(object: &Object, count: i32, output: *mut u8, x86: bool) -> Option<i32> {
    let mut data = [0u8; 16];
    let size = match object {
        Object::Bitmap(bitmap) => return Some(unsafe { bitmap_object(bitmap, count, output, x86) }),
        Object::Brush(color) => {
            let style = u32::from(color.is_none());
            let color = color.map_or(0, to_rgb);
            data[..4].copy_from_slice(&style.to_le_bytes());
            data[4..8].copy_from_slice(&color.to_le_bytes());
            if x86 { 12 } else { 16 }
        }
        Object::Pen { style, width, color } => {
            let fields = [*style as u32, *width as u32, 0, to_rgb(*color)];
            unsafe { data.as_mut_ptr().cast::<[u32; 4]>().write_unaligned(fields) };
            16
        }
        Object::Palette(entries) => {
            data[..2].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            2
        }
        Object::Region(_) => return Some(0),
        Object::Font(_) => return None,
    };
    if output.is_null() {
        return Some(size);
    }
    if count < size {
        return Some(0);
    }
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, size as usize) };
    Some(size)
}

unsafe fn bitmap_object(bitmap: &Bitmap, count: i32, output: *mut u8, x86: bool) -> i32 {
    let (bitmap_size, section_size, pointer_offset) = if x86 { (24, 84, 20) } else { (32, 104, 24) };
    if output.is_null() {
        return bitmap_size;
    }
    if count < bitmap_size {
        return 0;
    }

    let (stride, depth, bits) = if let Some(dib) = &bitmap.packed {
        (dib.stride as u32, u32::from(dib.depth), dib.bits.base())
    } else {
        let bits = bitmap.dib_compression.map_or(0, |_| UnsafeCell::raw_get(bitmap.pixels.as_ptr()) as u64);
        (bitmap.width * 4, 32, bits)
    };
    let planes_and_depth = (depth << 16) | 1;
    let fields = [0, bitmap.width, bitmap.height, stride, planes_and_depth];
    let mut data = [0u8; 104];
    unsafe { data.as_mut_ptr().cast::<[u32; 5]>().write_unaligned(fields) };
    if x86 {
        data[pointer_offset..pointer_offset + 4].copy_from_slice(&(bits as u32).to_le_bytes());
    } else {
        data[pointer_offset..pointer_offset + 8].copy_from_slice(&(bits as u64).to_le_bytes());
    }

    let written = match bitmap.dib_compression {
        Some(compression) if count >= section_size => {
            let height = if bitmap.top_down { -(bitmap.height as i32) } else { bitmap.height as i32 };
            let masks = if compression == 3 { [0xff0000, 0x00ff00, 0x0000ff] } else { [0; 3] };
            let info = [
                40, bitmap.width, height as u32, planes_and_depth, compression,
                stride * bitmap.height, 0, 0,
                bitmap.packed.as_ref().map_or(0, |dib| dib.palette.len() as u32), 0,
                masks[0], masks[1], masks[2],
            ];
            unsafe { data.as_mut_ptr().add(bitmap_size as usize).cast::<[u32; 13]>().write_unaligned(info) };
            section_size
        }
        _ => bitmap_size,
    };
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, written as usize) };
    written
}

pub(crate) unsafe extern "win64" fn GetObjectW(handle: usize, count: i32, buffer: *mut u8) -> i32 {
    let gdi = gdi().lock().unwrap();
    let Some(object) = gdi.objects.get(&handle) else {
        return 0;
    };
    if let Some(written) = unsafe { non_font_object(object, count, buffer, false) } {
        return written;
    }
    let Object::Font(font) = object else {
        return 0;
    };
    const SIZE: usize = 92; // LOGFONTW
    if buffer.is_null() {
        return SIZE as i32;
    }
    if count <= 0 {
        return 0;
    }
    let mut data = [0; SIZE];
    data[..28].copy_from_slice(&font.logical);
    for (unit, slot) in font
        .face
        .encode_utf16()
        .take(31)
        .zip(data[28..].chunks_exact_mut(2))
    {
        slot.copy_from_slice(&unit.to_le_bytes());
    }
    let count = (count as usize).min(SIZE);
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buffer, count) };
    count as i32
}

pub(crate) unsafe extern "win64" fn GetTextExtentExPointW(
    dc: usize,
    text: *const u16,
    count: i32,
    maximum: i32,
    fit: *mut i32,
    advances: *mut i32,
    size: *mut i32,
) -> i32 {
    if count < 0 || maximum < -1 || size.is_null() || (count != 0 && text.is_null()) {
        return 0;
    }
    let units = (0..count as usize).map(|index| unsafe { text.add(index).read_unaligned() });
    let Some(()) = with_measurement(dc, |canvas| {
        let mut width = 0i32;
        let mut offset = 0;
        let mut fitted = 0;
        for scalar in char::decode_utf16(units) {
            let ch = scalar.unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0; 4];
            width = width.saturating_add(canvas.text_width(ch.encode_utf8(&mut buf)));
            let end = offset + ch.len_utf16();
            if fit.is_null() || maximum == -1 || (fitted == offset && width <= maximum) {
                fitted = end;
                if !advances.is_null() {
                    for index in offset..end {
                        unsafe { advances.add(index).write_unaligned(width) };
                    }
                }
            }
            offset = end;
        }
        unsafe {
            size.write_unaligned(width);
            size.add(1)
                .write_unaligned(if count == 0 { 0 } else { canvas.line_height() });
            if !fit.is_null() {
                fit.write_unaligned(fitted as i32);
            }
        }
    }) else {
        return 0;
    };
    1
}

pub(super) fn stock_object(index: i32) -> usize {
    let handle = WHITE_BRUSH.wrapping_add(index as usize);
    if gdi().lock().unwrap().objects.contains_key(&handle) && (0..=17).contains(&index) {
        handle
    } else {
        0
    }
}

pub(super) unsafe fn dib_color_table(
    hdc: usize,
    start: u32,
    count: u32,
    entries: *mut u32,
    set: bool,
) -> u32 {
    if entries.is_null() {
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(bitmap) = gdi.dcs.get(&hdc).map(|dc| dc.bitmap) else {
        return 0;
    };
    let Some(Object::Bitmap(Bitmap {
        packed: Some(dib), ..
    })) = gdi.objects.get_mut(&bitmap)
    else {
        return 0;
    };
    let Some(palette) = dib.palette.get_mut(start as usize..) else {
        return 0;
    };
    let count = (count as usize).min(palette.len());
    for (index, color) in palette[..count].iter_mut().enumerate() {
        let entry = unsafe { entries.add(index) };
        if set {
            *color = unsafe { entry.read_unaligned() } & 0xffffff;
        } else {
            unsafe { entry.write_unaligned(*color) };
        }
    }
    count as u32
}

pub(super) fn create_pen(style: i32, width: i32, color: u32) -> usize {
    create_object(Object::Pen {
        style,
        width: width.saturating_abs(),
        color: to_rgb(color),
    })
}

pub(super) fn position(hdc: usize, next: Option<[i32; 2]>) -> Option<[i32; 2]> {
    let mut gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get_mut(&hdc)?;
    let previous = dc.position;
    if let Some(next) = next {
        dc.position = next;
    }
    Some(previous)
}

pub(super) fn origin(hdc: usize, kind: u32, next: Option<[i32; 2]>) -> Option<[i32; 2]> {
    let mut gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get_mut(&hdc)?;
    let field = match kind {
        0 => &mut dc.window_origin,
        1 => &mut dc.viewport_origin,
        2 => &mut dc.brush_origin,
        _ => return None,
    };
    Some(next.map_or(*field, |point| std::mem::replace(field, point)))
}

pub(super) fn set_rop2(hdc: usize, value: i32) -> i32 {
    if !(1..=16).contains(&value) {
        return 0;
    }
    gdi()
        .lock()
        .unwrap()
        .dcs
        .get_mut(&hdc)
        .map_or(0, |dc| std::mem::replace(&mut dc.rop2, value))
}

pub(super) fn line_to(hdc: usize, end: [i32; 2]) -> bool {
    let Some(start) = position(hdc, Some(end)) else {
        return false;
    };
    with_canvas(hdc, true, |canvas, dc, gdi| {
        let Some(Object::Pen {
            style,
            width,
            color,
        }) = gdi.objects.get(&dc.pen)
        else {
            return None;
        };
        let color = match dc.rop2 {
            1 => 0,
            4 => !color & 0xffffff,
            11 => return Some(()),
            16 => 0xffffff,
            _ => *color,
        };
        if *style != 5 {
            canvas.line(start, end, (*width).max(1), color);
        }
        Some(())
    })
    .is_some()
}

pub(super) fn unrealize_object(handle: usize) -> bool {
    // Brushes and palettes in the software renderer have no device cache.
    matches!(
        gdi().lock().unwrap().objects.get(&handle),
        Some(Object::Brush(_) | Object::Palette(_))
    )
}

pub(super) fn create_palette(entries: Vec<u32>) -> usize {
    create_object(Object::Palette(entries))
}

pub(super) fn select_palette(hdc: usize, palette: usize) -> usize {
    let mut gdi = gdi().lock().unwrap();
    if !matches!(gdi.objects.get(&palette), Some(Object::Palette(_))) {
        return 0;
    }
    gdi.dcs
        .get_mut(&hdc)
        .map_or(0, |dc| std::mem::replace(&mut dc.palette, palette))
}

pub(super) fn palette_entries(palette: usize, start: usize, count: usize, out: *mut u32) -> u32 {
    let gdi = gdi().lock().unwrap();
    let Some(Object::Palette(entries)) = gdi.objects.get(&palette) else {
        return 0;
    };
    if out.is_null() {
        return entries.len() as u32;
    }
    let Some(entries) = entries.get(start..) else {
        return 0;
    };
    let copied = count.min(entries.len());
    for (index, entry) in entries.iter().take(copied).enumerate() {
        unsafe { out.add(index).write_unaligned(*entry) };
    }
    copied as u32
}

/// # Safety
/// A non-null input points to at least `count` readable PALETTEENTRY values.
pub unsafe extern "win64" fn SetPaletteEntries(
    palette: usize, start: u32, count: u32, entries: *const u32,
) -> u32 {
    if palette == DEFAULT_PALETTE || entries.is_null() {
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Palette(colors)) = gdi.objects.get_mut(&palette) else {
        return 0;
    };
    let Some(colors) = colors.get_mut(start as usize..) else {
        return 0;
    };
    let count = count.min(colors.len() as u32);
    for (index, color) in colors.iter_mut().take(count as usize).enumerate() {
        *color = unsafe { entries.add(index).read_unaligned() };
    }
    count
}

pub extern "win64" fn GetNearestPaletteIndex(palette: usize, color: u32) -> u32 {
    let gdi = gdi().lock().unwrap();
    let Some(Object::Palette(colors)) = gdi.objects.get(&palette) else {
        return u32::MAX;
    };
    nearest_color_entry(colors, color).map_or(u32::MAX, |(index, _)| index as u32)
}

fn nearest_color_entry(entries: &[u32], color: u32) -> Option<(usize, u32)> {
    entries.iter().copied().enumerate().min_by_key(|(_, entry)| {
        [0, 8, 16].into_iter().map(|shift| {
            let delta = ((*entry >> shift) & 255) as i32 - ((color >> shift) & 255) as i32;
            delta * delta
        }).sum::<i32>()
    })
}

pub extern "win64" fn GetNearestColor(hdc: usize, color: u32) -> u32 {
    const CLR_INVALID: u32 = u32::MAX;
    const RGB_MASK: u32 = 0x00ff_ffff;
    let gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get(&hdc) else {
        return CLR_INVALID;
    };
    let color = match color >> 24 {
        1 | 2 => {
            let Some(Object::Palette(entries)) = gdi.objects.get(&dc.palette) else {
                return CLR_INVALID;
            };
            let entry = if color >> 24 == 1 {
                entries.get((color & 0xffff) as usize).or_else(|| entries.first()).copied()
            } else {
                nearest_color_entry(entries, color).map(|(_, entry)| entry)
            };
            let Some(entry) = entry else {
                return CLR_INVALID;
            };
            entry & RGB_MASK
        }
        _ => color & RGB_MASK,
    };
    if dc.hwnd == 0 {
        if dc.bitmap == DEFAULT_BITMAP {
            return if color == dc.bk_color & RGB_MASK { RGB_MASK } else { 0 };
        }
        if let Some(Object::Bitmap(bitmap)) = gdi.objects.get(&dc.bitmap) {
            if let Some(dib) = &bitmap.packed {
                if !dib.palette.is_empty() {
                    return nearest_color_entry(&dib.palette, to_rgb(color))
                        .map_or(CLR_INVALID, |(_, entry)| to_rgb(entry));
                }
            }
        }
    }
    color
}

pub extern "win64" fn ResizePalette(palette: usize, count: u32) -> i32 {
    if palette == DEFAULT_PALETTE || count == 0 || count > u16::MAX.into() {
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Palette(colors)) = gdi.objects.get_mut(&palette) else {
        return 0;
    };
    let count = count as usize;
    if colors.try_reserve_exact(count.saturating_sub(colors.len())).is_err() {
        return 0;
    }
    colors.resize(count, 0);
    1
}

/// # Safety
/// A non-null input points to `count` readable PALETTEENTRY values.
pub unsafe extern "win64" fn AnimatePalette(
    palette: usize, start: u32, count: u32, entries: *const u32,
) -> i32 {
    const PC_RESERVED: u32 = 0x0100_0000;
    if count != 0 && entries.is_null() {
        return 0;
    }
    if palette == DEFAULT_PALETTE {
        return 1;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Palette(colors)) = gdi.objects.get_mut(&palette) else {
        return 0;
    };
    if start as usize >= colors.len() {
        return 0;
    }
    for (index, color) in colors[start as usize..].iter_mut().take(count as usize).enumerate() {
        if *color & PC_RESERVED != 0 {
            *color = unsafe { entries.add(index).read_unaligned() };
        }
    }
    1
}

pub(super) fn delete_object(handle: usize) -> Option<bool> {
    let mut gdi = gdi().lock().unwrap();
    if !gdi.objects.contains_key(&handle) {
        // Other GDI stubs share DeleteObject and still return synthetic handles.
        return (handle >= 0x1100_0000).then_some(false);
    }
    if matches!(gdi.objects.get(&handle), Some(Object::Bitmap(bitmap)) if bitmap.image_list_owned) {
        return Some(false);
    }
    if handle < 0x1101_0000 {
        return Some(true);
    }
    if gdi
        .dcs
        .values()
        .any(|dc| dc.font == handle || dc.brush == handle || dc.bitmap == handle || dc.palette == handle)
    {
        return Some(false);
    }
    Some(gdi.objects.remove(&handle).is_some())
}

pub(super) fn select_object(hdc: usize, handle: usize) -> Option<usize> {
    let mut gdi = gdi().lock().unwrap();
    let Gdi { objects, dcs, .. } = &mut *gdi;
    let object = objects.get(&handle);
    if matches!(object, Some(Object::Bitmap(_)))
        && dcs
            .iter()
            .any(|(&other, dc)| other != hdc && dc.bitmap == handle)
    {
        return Some(0);
    }
    let dc = dcs.get_mut(&hdc)?;
    let slot = match object {
        Some(Object::Brush(_)) => &mut dc.brush,
        Some(Object::Font(_)) => &mut dc.font,
        Some(Object::Pen { .. }) => &mut dc.pen,
        Some(Object::Bitmap(_)) if dc.hwnd == 0 => &mut dc.bitmap,
        None if handle == DEFAULT_BITMAP && dc.hwnd == 0 => &mut dc.bitmap,
        _ => return Some(0),
    };
    Some(std::mem::replace(slot, handle))
}

pub(crate) fn with_native_bitmap(
    handle: usize,
    access: impl FnOnce(&mut [UnsafeCell<u32>], usize),
) -> bool {
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Bitmap(bitmap)) = gdi.objects.get_mut(&handle) else {
        return false;
    };
    let BitmapPixels::Native(pixels) = &mut bitmap.pixels else {
        return false;
    };
    access(pixels, bitmap.width as usize);
    true
}

pub(super) fn create_compatible_dc(hdc: usize) -> usize {
    let mut gdi = gdi().lock().unwrap();
    if hdc != 0 && !gdi.dcs.contains_key(&hdc) {
        return 0;
    }
    let handle = NEXT_HDC.fetch_add(1, Ordering::Relaxed);
    gdi.dcs
        .insert(handle, Dc::new(0, [0, 0, i32::MAX, i32::MAX], false));
    handle
}

pub(super) fn delete_dc(hdc: usize) -> bool {
    let mut gdi = gdi().lock().unwrap();
    if gdi.dcs.get(&hdc).is_some_and(|dc| dc.owned) {
        gdi.dcs.remove(&hdc);
        true
    } else {
        false
    }
}

pub(super) unsafe fn create_dib_section(
    info: *const u8,
    usage: u32,
    bits: *mut *mut u8,
    section: usize,
    offset: u32,
    x86: bool,
) -> usize {
    if bits.is_null() {
        return 0;
    }
    unsafe { bits.write_unaligned(std::ptr::null_mut()) };
    if info.is_null() || usage != 0 || section != 0 || offset != 0 {
        return 0;
    }
    let header_size = unsafe { info.cast::<u32>().read_unaligned() };
    if header_size < 40 {
        return 0;
    }
    let width = unsafe { info.add(4).cast::<i32>().read_unaligned() };
    let height = unsafe { info.add(8).cast::<i32>().read_unaligned() };
    let planes = unsafe { info.add(12).cast::<u16>().read_unaligned() };
    let depth = unsafe { info.add(14).cast::<u16>().read_unaligned() };
    let compression = unsafe { info.add(16).cast::<u32>().read_unaligned() };
    if width > 0 && planes == 1 && compression == 0
        && (depth == 1 || (x86 && matches!(depth, 4 | 8 | 24)))
    {
        let Some(mut bitmap) = Bitmap::new(width, height) else {
            return 0;
        };
        let stride = (width as usize * depth as usize).div_ceil(32) * 4;
        let size = stride * bitmap.height as usize;
        let mapping = if x86 {
            mead_host::linux::ExecutableMapping::allocate_x86(size, 0)
        } else {
            mead_host::linux::ExecutableMapping::allocate(size, 0)
        };
        let Ok(mapping) = mapping else {
            return 0;
        };
        let color_count = unsafe { info.add(32).cast::<u32>().read_unaligned() };
        let count = if depth == 24 {
            0
        } else if color_count == 0 {
            1 << depth
        } else {
            color_count.min(1 << depth)
        };
        let palette_start = unsafe { info.add(header_size as usize).cast::<u32>() };
        let palette = (0..count)
            .map(|index| unsafe { palette_start.add(index as usize).read_unaligned() } & 0xffffff)
            .collect();
        unsafe { bits.write_unaligned(mapping.base() as *mut u8) };
        bitmap.dib_compression = Some(compression);
        bitmap.packed = Some(PackedDib {
            bits: mapping,
            stride,
            depth,
            palette,
        });
        return create_object(Object::Bitmap(bitmap));
    }
    if width <= 0 || planes != 1 || depth != 32 {
        if x86 && std::env::var_os("MEAD_TRACE_X86").is_some() {
            mead_rt::log(format_args!(
                "CreateDIBSection: unsupported {width}x{height}, depth {depth}, planes {planes}"
            ));
        }
        return 0;
    }
    match compression {
        0 => {}
        3 => {
            // BI_BITFIELDS keeps the three masks at offset 40, including
            // when they are part of a BITMAPV4HEADER or BITMAPV5HEADER.
            let masks = unsafe { info.add(40).cast::<[u32; 3]>().read_unaligned() };
            if masks != [0x00ff_0000, 0x0000_ff00, 0x0000_00ff] {
                return 0;
            }
        }
        _ => return 0,
    }
    let Some(mut bitmap) = Bitmap::with_pixels(width, height, x86) else {
        return 0;
    };
    bitmap.dib_compression = Some(compression);
    let pixel_ptr = UnsafeCell::raw_get(bitmap.pixels.as_ptr()).cast::<u8>();
    let handle = create_object(Object::Bitmap(bitmap));
    unsafe { bits.write_unaligned(pixel_ptr) };
    handle
}

pub(super) fn load_bitmap(image: super::linux_toolbar_bitmap::Image) -> usize {
    let bitmap = Bitmap {
        width: image.width as u32,
        height: image.height as u32,
        top_down: true,
        pixels: BitmapPixels::Native(image.pixels.into_iter().map(UnsafeCell::new).collect()),
        packed: None,
        image_list_owned: false,
        dib_compression: None,
    };
    create_object(Object::Bitmap(bitmap))
}

pub(super) fn bitmap_image(handle: usize) -> Option<super::linux_toolbar_bitmap::Image> {
    let gdi = gdi().lock().unwrap();
    let Object::Bitmap(bitmap) = gdi.objects.get(&handle)? else {
        return None;
    };
    bitmap.refresh_packed_pixels();
    let mut pixels = Vec::with_capacity(bitmap.pixels.len());
    for y in 0..bitmap.height as usize {
        pixels.extend(
            bitmap
                .row(y)
                .iter()
                .map(|pixel| unsafe { pixel.get().read() }),
        );
    }
    if pixels.iter().all(|pixel| pixel >> 24 == 0) {
        for pixel in &mut pixels {
            *pixel |= 0xff00_0000;
        }
    }
    Some(super::linux_toolbar_bitmap::Image {
        width: bitmap.width as usize,
        height: bitmap.height as usize,
        pixels,
    })
}

pub(super) fn create_compatible_bitmap(hdc: usize, width: i32, height: i32) -> usize {
    if !gdi().lock().unwrap().dcs.contains_key(&hdc) {
        return 0;
    }
    if height <= 0 {
        return 0;
    }
    Bitmap::new(width, -height).map_or(0, |bitmap| create_object(Object::Bitmap(bitmap)))
}

pub(super) unsafe fn get_dibits(
    hdc: usize,
    handle: usize,
    start: u32,
    lines: u32,
    bits: *mut u8,
    info: *mut u8,
    usage: u32,
) -> i32 {
    if info.is_null() || usage != 0 || unsafe { info.cast::<u32>().read_unaligned() } < 40 {
        return 0;
    }
    let gdi = gdi().lock().unwrap();
    if !gdi.dcs.contains_key(&hdc) || gdi.dcs.values().any(|dc| dc.bitmap == handle) {
        return 0;
    }
    let Some(Object::Bitmap(bitmap)) = gdi.objects.get(&handle) else {
        return 0;
    };
    if bits.is_null() {
        // A null output asks for the format, even when the scan-line count is zero.
        let fields = [
            bitmap.width,
            bitmap.height,
            (32 << 16) | 1,
            0,
            bitmap.width * bitmap.height * 4,
            0,
            0,
            0,
            0,
        ];
        for (i, field) in fields.into_iter().enumerate() {
            unsafe { info.add(4 + i * 4).cast::<u32>().write_unaligned(field) };
        }
        return 1;
    }

    let width = unsafe { info.add(4).cast::<u32>().read_unaligned() };
    let height = unsafe { info.add(8).cast::<i32>().read_unaligned() };
    let format = unsafe { info.add(12).cast::<u32>().read_unaligned() };
    let compression = unsafe { info.add(16).cast::<u32>().read_unaligned() };
    if width != bitmap.width
        || height.unsigned_abs() != bitmap.height
        || format != (32 << 16) | 1
        || compression != 0
    {
        return 0;
    }
    bitmap.refresh_packed_pixels();
    let rows = lines.min(bitmap.height.saturating_sub(start));
    for line in 0..rows {
        let y = start + line;
        let y = if height < 0 { y } else { bitmap.height - 1 - y };
        let output = unsafe { bits.cast::<u32>().add(line as usize * width as usize) };
        for (x, pixel) in bitmap.row(y as usize).iter().enumerate() {
            unsafe { output.add(x).write_unaligned(pixel.get().read()) };
        }
    }
    rows as i32
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bit_blt(
    dest: usize,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    src: usize,
    src_x: i32,
    src_y: i32,
    rop: u32,
) -> Option<()> {
    let mut windows = WINDOWS.lock().unwrap();
    let gdi = gdi().lock().unwrap();
    let dest = gdi.dcs.get(&dest)?;
    let src = gdi.dcs.get(&src)?;
    let Object::Bitmap(bitmap) = gdi.objects.get(&src.bitmap)? else {
        return None;
    };
    bitmap.refresh_packed_pixels();
    if rop != 0x00cc_0020 || width < 0 || height < 0 {
        return None;
    }
    if dest.hwnd == 0 {
        let Object::Bitmap(target) = gdi.objects.get(&dest.bitmap)? else {
            return None;
        };
        target.refresh_packed_pixels();
        let Some([left, top, right, bottom]) =
            intersection(dest.clip, [0, 0, target.width as i32, target.height as i32])
        else {
            return Some(());
        };
        let columns = blit_span(x, src_x, width, left, right, bitmap.width);
        let rows = blit_span(y, src_y, height, top, bottom, bitmap.height);
        let copy_row = |row| {
            let input = bitmap.row((i64::from(src_y) + row) as usize);
            let output = target.row((i64::from(y) + row) as usize);
            let source_start = (i64::from(src_x) + columns.start) as usize;
            let target_start = (i64::from(x) + columns.start) as usize;
            let count = (columns.end - columns.start) as usize;
            // ptr::copy also preserves overlapping scan lines in the same bitmap.
            unsafe {
                std::ptr::copy(input[source_start].get(), output[target_start].get(), count);
            }
        };
        if columns.is_empty() {
            return Some(());
        }
        if dest.bitmap == src.bitmap && y > src_y {
            rows.rev().for_each(copy_row);
        } else {
            rows.for_each(copy_row);
        }
        target.commit_packed_pixels();
        return Some(());
    }
    let window = windows.iter_mut().find(|window| window.hwnd == dest.hwnd)?;
    let surface = window.paint.surface.as_mut()?;
    let clip = intersection(
        dest.clip,
        [0, 0, surface.size.0 as i32, surface.size.1 as i32],
    );
    let Some([left, top, right, bottom]) = clip else {
        return Some(());
    };
    let columns = blit_span(x, src_x, width, left, right, bitmap.width);
    let rows = blit_span(y, src_y, height, top, bottom, bitmap.height);
    if columns.is_empty() || rows.is_empty() {
        return Some(());
    }
    for row in rows {
        let bitmap_row = bitmap.row((i64::from(src_y) + row) as usize);
        let surface_start = (i64::from(y) + row) as usize * surface.size.0 as usize;
        for col in columns.clone() {
            let pixel = bitmap_row[(i64::from(src_x) + col) as usize].get();
            // The guest finishes its writes before blitting the bitmap, as with GDI.
            surface.pixels[surface_start + (i64::from(x) + col) as usize] =
                unsafe { pixel.read() } & 0x00ff_ffff;
        }
    }
    surface.drawn = true;
    if !dest.paint {
        let hwnd = window.hwnd;
        super::linux_ui::invalidate(&mut windows, hwnd);
    }
    Some(())
}

fn blit_span(
    dest: i32,
    src: i32,
    length: i32,
    start: i32,
    end: i32,
    src_length: u32,
) -> std::ops::Range<i64> {
    let (dest, src) = (i64::from(dest), i64::from(src));
    0.max(i64::from(start) - dest).max(-src)
        ..i64::from(length)
            .min(i64::from(end) - dest)
            .min(i64::from(src_length) - src)
}

pub(super) fn set_bk_mode(hdc: usize, mode: i32) -> i32 {
    if !matches!(mode, 1 | 2) {
        return 0;
    }
    gdi()
        .lock()
        .unwrap()
        .dcs
        .get_mut(&hdc)
        .map_or(1, |dc| std::mem::replace(&mut dc.bk_mode, mode))
}

fn to_rgb(color: u32) -> u32 {
    ((color & 0xff) << 16) | (color & 0xff00) | ((color >> 16) & 0xff)
}

pub(super) fn set_color(hdc: usize, color: u32, background: bool) -> u32 {
    gdi()
        .lock()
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
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    let origin = dc.logical_offset();
    if dc.hwnd == 0 {
        let Some(Object::Bitmap(bitmap)) = gdi.objects.get(&dc.bitmap) else {
            return None;
        };
        bitmap.refresh_packed_pixels();
        let clip = intersection(dc.clip, [0, 0, bitmap.width as i32, bitmap.height as i32])
            .unwrap_or([0; 4]);
        if bitmap.top_down && bitmap.packed.is_none() {
            // The GDI lock serializes host drawing into selected bitmaps.
            let pixels = unsafe {
                std::slice::from_raw_parts_mut(
                    bitmap.pixels.as_ptr().cast::<u32>().cast_mut(),
                    bitmap.pixels.len(),
                )
            };
            let canvas = Canvas::new(pixels, bitmap.width, bitmap.height)?;
            canvas.clip_rectangles(&dc.visible_rectangles(clip));
            canvas.translate(origin[0], origin[1]);
            return draw(&canvas, dc, &gdi);
        }

        // Cairo uses top-down rows. Preserve the exposed layout of bottom-up DIBs.
        let mut pixels = Vec::with_capacity(bitmap.pixels.len());
        for y in 0..bitmap.height as usize {
            pixels.extend(
                bitmap
                    .row(y)
                    .iter()
                    .map(|pixel| unsafe { pixel.get().read() }),
            );
        }
        let canvas = Canvas::new(&mut pixels, bitmap.width, bitmap.height)?;
        canvas.clip_rectangles(&dc.visible_rectangles(clip));
        canvas.translate(origin[0], origin[1]);
        let result = draw(&canvas, dc, &gdi);
        drop(canvas);
        if drawing && result.is_some() {
            for (y, row) in pixels.chunks_exact(bitmap.width as usize).enumerate() {
                for (value, dest) in row.iter().zip(bitmap.row(y)) {
                    unsafe { dest.get().write(*value) };
                }
            }
        }
        if drawing && result.is_some() {
            bitmap.commit_packed_pixels();
        }
        return result;
    }
    let window = windows.iter_mut().find(|window| window.hwnd == dc.hwnd)?;
    let surface = window.paint.surface.as_mut()?;
    let canvas = Canvas::new(&mut surface.pixels, surface.size.0, surface.size.1)?;
    canvas.clip(dc.clip);
    let result = draw(&canvas, dc, &gdi);
    drop(canvas);
    if drawing && result.is_some() {
        surface.drawn = true;
        if !dc.paint {
            let hwnd = window.hwnd;
            super::linux_ui::invalidate(&mut windows, hwnd);
        }
    }
    result
}

pub extern "win64" fn GetStretchBltMode(hdc: usize) -> i32 {
    gdi()
        .lock()
        .unwrap()
        .dcs
        .get(&hdc)
        .map_or(0, |dc| dc.stretch_mode)
}

pub extern "win64" fn SetStretchBltMode(hdc: usize, mode: i32) -> i32 {
    if !(1..=4).contains(&mode) {
        return 0;
    }
    gdi()
        .lock()
        .unwrap()
        .dcs
        .get_mut(&hdc)
        .map_or(0, |dc| std::mem::replace(&mut dc.stretch_mode, mode))
}

pub extern "win64" fn PatBlt(hdc: usize, x: i32, y: i32, width: i32, height: i32, rop: u32) -> i32 {
    if width <= 0 || height <= 0 {
        return 0;
    }
    let rect = [x, y, x.saturating_add(width), y.saturating_add(height)];
    i32::from(
        with_canvas(hdc, true, |canvas, dc, gdi| {
            let color = match rop {
                0x0000_0042 => Some(0),
                0x00ff_0062 => Some(0xffffff),
                0x00f0_0021 => match gdi.objects.get(&dc.brush)? {
                    Object::Brush(color) => *color,
                    _ => return None,
                },
                _ => return None,
            };
            if let Some(color) = color {
                canvas.fill(rect, color);
            }
            Some(())
        })
        .is_some(),
    )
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
    if let Some(Object::Font(font)) = gdi().lock().unwrap().objects.get(&handle) {
        font.apply(canvas);
    }
}

impl Font {
    fn apply(&self, canvas: &Canvas<'_>) {
        let family = match self.family.to_ascii_lowercase().as_str() {
            "ms shell dlg" | "microsoft sans serif" => "MS Sans Serif",
            "ms shell dlg 2" => "Tahoma",
            "courier new" => "Courier",
            "terminal" => "Fixedsys",
            "consolas" => "monospace",
            _ => &self.family,
        };
        canvas.set_font(family, self.height, self.bold, self.italic);
    }
}

fn select_font(canvas: &Canvas<'_>, dc: &Dc, gdi: &Gdi) {
    if let Some(Object::Font(font)) = gdi.objects.get(&dc.font) {
        font.apply(canvas);
    }
}

pub(super) fn with_measurement<T>(hdc: usize, measure: impl FnOnce(&Canvas<'_>) -> T) -> Option<T> {
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    let mut pixel = [0];
    let canvas = Canvas::new(&mut pixel, 1, 1)?;
    select_font(&canvas, dc, &gdi);
    Some(measure(&canvas))
}

pub(crate) fn selected_logical_font(hdc: usize) -> Option<(String, u32, bool)> {
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    let Object::Font(font) = gdi.objects.get(&dc.font)? else {
        return None;
    };
    let weight = i32::from_le_bytes(font.logical[16..20].try_into().unwrap());
    Some((font.family.clone(), weight.clamp(0, 1000) as u32, font.italic))
}

pub(super) fn selected_font_name(hdc: usize) -> Option<String> {
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    match gdi.objects.get(&dc.font) {
        Some(Object::Font(font)) => Some(font.face.clone()),
        _ => Some(String::new()),
    }
}

pub(super) fn font_metrics(hdc: usize) -> (i32, i32, i32) {
    let gdi = gdi().lock().unwrap();
    let mut pixel = [0];
    let Some(canvas) = Canvas::new(&mut pixel, 1, 1) else {
        return (16, 12, 8);
    };
    if let Some(dc) = gdi.dcs.get(&hdc) {
        select_font(&canvas, dc, &gdi);
    }
    (
        canvas.line_height().max(1),
        canvas.ascent().max(1),
        canvas.text_width("M").max(1),
    )
}

pub(crate) extern "win64" fn SetTextAlign(hdc: usize, align: u32) -> u32 {
    gdi()
        .lock()
        .unwrap()
        .dcs
        .get_mut(&hdc)
        .map_or(u32::MAX, |dc| std::mem::replace(&mut dc.text_align, align))
}

pub(super) unsafe fn ext_text_out(
    hdc: usize,
    x: i32,
    y: i32,
    options: u32,
    rect: *const u8,
    text: *const u16,
    count: u32,
    advances: *const i32,
) -> bool {
    let Some(text) = (unsafe { read_text(text, i32::try_from(count).unwrap_or(-2)) }) else {
        return false;
    };
    if std::env::var_os("MEAD_TRACE_WINDOW").is_some() && !text.trim().is_empty() {
        super::rt::log(format_args!(
            "ExtTextOut hdc={hdc:x} ({x},{y}) options={options:x} text={text:?}"
        ));
    }
    with_canvas(hdc, true, |canvas, dc, gdi| {
        select_font(canvas, dc, gdi);
        if let Some(rect) = unsafe { read_rect(rect) } {
            if options & 4 != 0 {
                canvas.clip(rect);
            }
            if options & 2 != 0 {
                canvas.fill(rect, to_rgb(dc.bk_color));
            }
        }
        let y = match dc.text_align & 24 {
            24 => y.saturating_sub(canvas.ascent()),
            8 => y.saturating_sub(canvas.line_height()),
            _ => y,
        };
        let color = to_rgb(dc.text_color);
        if advances.is_null() || options & 0x2000 != 0 {
            canvas.text_at(x, y, &text, color);
        } else {
            let mut x = x;
            let mut offset = 0;
            for ch in text.chars() {
                let mut glyph = [0; 4];
                canvas.text_at(x, y, ch.encode_utf8(&mut glyph), color);
                for _ in 0..ch.len_utf16() {
                    if offset < count as usize {
                        x = x.saturating_add(unsafe { advances.add(offset).read_unaligned() });
                    }
                    offset += 1;
                }
            }
        }
        Some(())
    })
    .is_some()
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

#[cfg(test)]
mod bitmap_tests {
    use super::*;
    use crate::user32::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject,
    };

    #[test]
    fn nearest_color_resolves_logical_and_indexed_bitmap_palettes() {
        let dc = CreateCompatibleDC(0);
        let screen = desktop_dc([0, 0, 1, 1], true);
        assert_eq!(GetNearestColor(screen, 0x123456), 0x123456);
        assert_eq!(GetNearestColor(screen, 0x0100_000d), 0xff);
        let header = [40u32, 1, 1, 0x0001_0001, 0, 4, 0, 0, 2, 0, 0x000000ff, 0x00ff0000];
        let mut bits = std::ptr::null_mut();
        let bitmap = unsafe { CreateDIBSection(0, header.as_ptr().cast(), 0, &mut bits, 0, 0) };
        assert_ne!(bitmap, 0);
        let previous = SelectObject(dc, bitmap);
        assert_ne!(previous, 0);
        assert_eq!(GetNearestColor(dc, 0x0000_00fa), 0x0000_00ff);
        assert_eq!(GetNearestColor(dc, 0x00fa_0000), 0x00ff_0000);
        assert_eq!(GetNearestColor(0, 0), u32::MAX);
        assert_eq!(SelectObject(dc, previous), bitmap);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteDC(screen), 1);
    }

    #[test]
    fn palette_resize_and_animation_preserve_unreserved_entries() {
        let palette = create_palette(vec![0x0000_00ff, 0x0100_ff00]);
        assert_eq!(ResizePalette(palette, 3), 1);
        let replacements = [0x0100_ff00, 0x01ff_0000, 0x0100_0000];
        assert_eq!(unsafe { AnimatePalette(palette, 0, 3, replacements.as_ptr()) }, 1);
        let mut entries = [u32::MAX; 3];
        assert_eq!(palette_entries(palette, 0, 3, entries.as_mut_ptr()), 3);
        assert_eq!(entries, [0x0000_00ff, 0x01ff_0000, 0]);
        assert_eq!(ResizePalette(palette, 1), 1);
        assert_eq!(palette_entries(palette, 0, 0, std::ptr::null_mut()), 1);
        assert_eq!(ResizePalette(DEFAULT_PALETTE, 1), 0);
        assert_eq!(DeleteObject(palette), 1);
    }

    #[test]
    fn default_palette_is_selected_and_custom_entries_can_be_changed() {
        let dc = CreateCompatibleDC(0);
        assert_eq!(GetCurrentObject(dc, OBJ_PAL), stock_object(15));
        assert_eq!(palette_entries(DEFAULT_PALETTE, 0, 0, std::ptr::null_mut()), 20);
        assert_eq!(GetNearestPaletteIndex(DEFAULT_PALETTE, 0xff), 13);
        let custom = create_palette(vec![0, 0x0000ff]);
        assert_eq!(select_palette(dc, custom), DEFAULT_PALETTE);
        assert_eq!(GetCurrentObject(dc, OBJ_PAL), custom);
        assert_eq!(DeleteObject(custom), 0);
        let replacement = [0x0100_ff00];
        assert_eq!(unsafe { SetPaletteEntries(custom, 1, 1, replacement.as_ptr()) }, 1);
        let mut actual = 0;
        assert_eq!(palette_entries(custom, 1, 1, &mut actual), 1);
        assert_eq!(actual, replacement[0]);
        assert_eq!(GetNearestPaletteIndex(custom, 0x0000_fe00), 1);
        assert_eq!(select_palette(dc, DEFAULT_PALETTE), custom);
        assert_eq!(DeleteObject(custom), 1);
        assert_eq!(GetNearestPaletteIndex(custom, 0), u32::MAX);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn get_object_reports_brush_pen_and_palette_metadata() {
        let brush = create_brush(0x123456);
        let pen = create_pen(0, 0, 0x654321);
        let palette = create_palette(vec![0, 0xffffff]);
        let mut output = [0u32; 4];
        unsafe {
            let buffer = output.as_mut_ptr().cast();
            assert_eq!(GetObjectW(brush, 16, buffer), 16);
            assert_eq!(output, [0, 0x123456, 0, 0]);
            output[3] = u32::MAX;
            assert_eq!(object32(brush, 12, buffer), Some(12));
            assert_eq!(output, [0, 0x123456, 0, u32::MAX]);
            assert_eq!(GetObjectA(pen, 16, buffer), 16);
            assert_eq!(output, [0, 0, 0, 0x654321]);
            assert_eq!(GetObjectW(WHITE_BRUSH + 5, 16, buffer), 16);
            assert_eq!(output, [1, 0, 0, 0]);
            assert_eq!(GetObjectW(palette, 2, buffer), 2);
            assert_eq!(output[0], 2);
        }
        for handle in [brush, pen, palette] {
            assert_eq!(DeleteObject(handle), 1);
        }
    }

    #[test]
    fn get_object_win64_reports_bitmap_and_dibsection_layouts() {
        let header = [40u32, 3, (-2i32) as u32, (32 << 16) | 1, 0, 24, 0, 0, 0, 0];
        let mut bits = std::ptr::null_mut();
        let bitmap = unsafe { CreateDIBSection(0, header.as_ptr().cast(), 0, &mut bits, 0, 0) };
        assert_ne!(bitmap, 0);
        assert!(!bits.is_null());
        let mut output = [0xaau8; 108];
        for get_object in [GetObjectW, GetObjectA] {
            assert_eq!(unsafe { get_object(bitmap, 0, std::ptr::null_mut()) }, 32);
            assert_eq!(unsafe { get_object(bitmap, 31, output.as_mut_ptr()) }, 0);
            assert_eq!(unsafe { get_object(bitmap, 32, output.as_mut_ptr()) }, 32);
            assert_eq!(&output[20..24], &[0; 4]);
            assert_eq!(u64::from_le_bytes(output[24..32].try_into().unwrap()), bits as u64);
            assert_eq!(unsafe { get_object(bitmap, 104, output.as_mut_ptr()) }, 104);
            assert_eq!(&output[32..44], &[
                40, 0, 0, 0, 3, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff,
            ]);
            assert_eq!(&output[104..], &[0xaa; 4]);
        }
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn packed_pe32_dib_exposes_bgr_rows_and_padding() {
        let info = [40u32, 2, (-2i32) as u32, (24 << 16) | 1, 0, 16, 0, 0, 0, 0];
        let mut bits = 0;
        let bitmap = unsafe {
            super::super::CreateDIBSection32(0, info.as_ptr().cast(), 0, &mut bits, 0, 0)
        };
        assert_ne!(bitmap, 0);
        assert_ne!(bits, 0);
        let packed = [1u8, 2, 3, 4, 5, 6, 0, 0, 7, 8, 9, 10, 11, 12, 0, 0];
        unsafe { std::ptr::copy_nonoverlapping(packed.as_ptr(), bits as *mut u8, packed.len()) };
        assert_eq!(
            bitmap_image(bitmap).unwrap().pixels,
            [0xff030201, 0xff060504, 0xff090807, 0xff0c0b0a]
        );
        assert_eq!(delete_object(bitmap), Some(true));
    }

    #[test]
    fn compatible_dc_draws_into_the_selected_bitmap() {
        use crate::user32::{CreateCompatibleBitmap, CreateSolidBrush, FillRect, GetDIBits};

        let dc = CreateCompatibleDC(0);
        let bitmap = CreateCompatibleBitmap(dc, 2, 2);
        let previous = SelectObject(dc, bitmap);
        let brush = CreateSolidBrush(0x0000ff);
        let rectangle = [0i32, 0, 1, 1];
        assert_ne!(unsafe { FillRect(dc, rectangle.as_ptr().cast(), brush) }, 0);
        assert_eq!(SelectObject(dc, previous), bitmap);
        let mut info = [40u32, 2, (-2i32) as u32, (32 << 16) | 1, 0, 0, 0, 0, 0, 0];
        let mut pixels = [0u32; 4];
        assert_eq!(
            unsafe {
                GetDIBits(
                    dc,
                    bitmap,
                    0,
                    2,
                    pixels.as_mut_ptr().cast(),
                    info.as_mut_ptr().cast(),
                    0,
                )
            },
            2
        );
        assert_eq!(pixels.map(|pixel| pixel & 0xffffff), [0xff0000, 0, 0, 0]);
        assert_eq!(DeleteObject(brush), 1);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn dibits_queries_compatible_bitmap_and_reads_scan_lines() {
        use crate::user32::{CreateCompatibleBitmap, GetDIBits};

        let dc = CreateCompatibleDC(0);
        let compatible = CreateCompatibleBitmap(dc, 2, 3);
        assert_ne!(compatible, 0);
        let mut info = [0_u32; 10];
        info[0] = 40;
        let header = info.as_mut_ptr().cast();
        assert_eq!(
            unsafe { GetDIBits(dc, compatible, 0, 0, std::ptr::null_mut(), header, 0) },
            1
        );
        assert_eq!(info, [40, 2, 3, 0x0020_0001, 0, 24, 0, 0, 0, 0]);
        assert_eq!(DeleteObject(compatible), 1);

        info[2] = (-3_i32) as u32;
        let mut bits = std::ptr::null_mut();
        let bitmap = unsafe { CreateDIBSection(dc, header, 0, &mut bits, 0, 0) };
        assert_ne!(bitmap, 0);
        unsafe {
            [1_u32, 2, 3, 4, 5, 6]
                .as_ptr()
                .copy_to_nonoverlapping(bits.cast(), 6)
        };
        info[2] = 3;
        let mut output = [0_u32; 4];
        assert_eq!(
            unsafe { GetDIBits(dc, bitmap, 1, 2, output.as_mut_ptr().cast(), header, 0) },
            2
        );
        assert_eq!(output, [3, 4, 1, 2]);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    fn add_test_window(hwnd: usize) {
        WINDOWS.lock().unwrap().push(Window {
            owner_thread: crate::kernel32::GetCurrentThreadId(),
            owner_window: 0,
            control_class: 0,
            hwnd,
            class: 0,
            parent: None,
            control_id: 0,
            style: 0,
            bounds: [0, 0, 2, 2],
            normal_bounds: [0, 0, 2, 2],
            text: Vec::new(),
            destroying: false,
            ui: Default::default(),
            paint: Default::default(),
            edit: None,
            progress: None,
            listbox: None,
            listview: None,
            bar: None,
            window_longs: Default::default(),
            properties: Default::default(),
        });
    }

    #[test]
    fn internal_paint_is_delivered_once_without_client_damage() {
        let hwnd = usize::MAX - 79;
        add_test_window(hwnd);
        unsafe {
            assert_eq!(super::super::RedrawWindow(hwnd, std::ptr::null(), 0, 2), 1);
            assert!(!get_update_rect(hwnd, std::ptr::null_mut(), false));
        }
        assert_eq!(pending_paint(hwnd, false), Some(hwnd));
        assert_eq!(pending_paint(hwnd, true), Some(hwnd));
        assert_eq!(pending_paint(hwnd, true), None);
        WINDOWS.lock().unwrap().retain(|window| window.hwnd != hwnd);
    }

    #[test]
    fn zero_sized_window_can_query_dc_properties() {
        let hwnd = usize::MAX - 2;
        add_test_window(hwnd);
        {
            let mut windows = WINDOWS.lock().unwrap();
            let window = windows
                .iter_mut()
                .find(|window| window.hwnd == hwnd)
                .unwrap();
            window.bounds = [0; 4];
        }

        let hdc = GetDC(hwnd);
        assert_ne!(hdc, 0);
        assert_eq!(dc_window(hdc), Some(hwnd));
        assert_eq!(crate::user32::GetDeviceCaps(hdc, 88), 96);
        assert_eq!(ReleaseDC(hwnd, hdc), 1);
        assert_eq!(dc_window(hdc), None);
        WINDOWS.lock().unwrap().retain(|window| window.hwnd != hwnd);
    }

    #[test]
    fn update_rect_reports_clipped_damage_until_validated() {
        use crate::user32::{GetUpdateRect, InvalidateRect, ValidateRect};

        let hwnd = usize::MAX - 1;
        add_test_window(hwnd);
        let mut rect = [-1_i32; 4];
        let output = rect.as_mut_ptr().cast();
        unsafe {
            assert_eq!(GetUpdateRect(hwnd, output, 0), 0);
            assert_eq!(rect, [0, 0, 0, 0]);
            let damage = [-4_i32, 1, 7, 4];
            assert_eq!(InvalidateRect(hwnd, damage.as_ptr().cast(), 0), 1);
            assert_eq!(GetUpdateRect(hwnd, std::ptr::null_mut(), 0), 1);
            assert_eq!(GetUpdateRect(hwnd, output, 0), 1);
            assert_eq!(rect, [0, 1, 2, 2]);
            assert_eq!(ValidateRect(hwnd, std::ptr::null()), 1);
            assert_eq!(GetUpdateRect(hwnd, output, 0), 0);
            assert_eq!(rect, [0, 0, 0, 0]);
        }
        WINDOWS.lock().unwrap().retain(|window| window.hwnd != hwnd);
    }

    #[test]
    fn dib_pixels_blit_with_row_order_clipping_and_bitmap_lifetime() {
        let hwnd = usize::MAX;
        add_test_window(hwnd);
        let dest = GetDC(hwnd);
        let src = CreateCompatibleDC(dest);
        let other = CreateCompatibleDC(0);
        assert_ne!(src, 0);
        assert_ne!(other, 0);
        for (height, compression, expected) in [(2_i32, 0, [4, 2]), (-2, 3, [2, 4])] {
            let mut info = [0_u32; 13];
            info[0] = 40;
            info[1] = 2;
            info[2] = height as u32;
            info[3] = (32 << 16) | 1;
            info[4] = compression;
            info[10..].copy_from_slice(&[0xff0000, 0x00ff00, 0x0000ff]);
            let mut bits = std::ptr::null_mut();
            let bitmap =
                unsafe { CreateDIBSection(dest, info.as_ptr().cast(), 0, &mut bits, 0, 0) };
            assert_ne!(bitmap, 0);
            assert!(!bits.is_null());
            unsafe {
                [0xff00_0001_u32, 2, 3, 4]
                    .as_ptr()
                    .copy_to_nonoverlapping(bits.cast(), 4);
            }
            let previous = SelectObject(src, bitmap);
            assert_ne!(previous, 0);
            assert_eq!(SelectObject(other, bitmap), 0);
            assert_eq!(DeleteObject(bitmap), 0);
            assert_eq!(BitBlt(dest, -1, 0, 2, 2, src, 0, 0, 0x00cc_0020), 1);
            {
                let windows = WINDOWS.lock().unwrap();
                let window = windows.iter().find(|window| window.hwnd == hwnd).unwrap();
                let surface = window.paint.surface.as_ref().unwrap();
                assert!(surface.drawn);
                assert!(window.ui.dirty);
                assert_eq!(
                    surface.pixels,
                    [expected[0], 0x203040, expected[1], 0x203040]
                );
            }
            assert_eq!(SelectObject(src, previous), bitmap);
            assert_eq!(DeleteObject(bitmap), 1);
        }
        assert_eq!(DeleteDC(src), 1);
        assert_eq!(DeleteDC(other), 1);
        assert_eq!(ReleaseDC(hwnd, dest), 1);
        WINDOWS.lock().unwrap().retain(|window| window.hwnd != hwnd);
    }
}

pub extern "win64" fn SaveDC(handle: usize) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&handle) else {
        return 0;
    };
    let mut saved = std::mem::take(&mut dc.saved);
    saved.push(dc.clone());
    dc.saved = saved;
    dc.saved.len() as i32
}

pub extern "win64" fn RestoreDC(handle: usize, level: i32) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&handle) else {
        return 0;
    };
    let index = if level > 0 {
        Some(level as usize - 1)
    } else if level < 0 {
        dc.saved.len().checked_sub(level.unsigned_abs() as usize)
    } else {
        None
    };
    let Some(index) = index.filter(|&index| index < dc.saved.len()) else {
        return 0;
    };
    let mut saved = std::mem::take(&mut dc.saved);
    let state = saved.swap_remove(index);
    saved.truncate(index);
    *dc = state;
    dc.saved = saved;
    1
}

pub unsafe extern "win64" fn RectVisible(hdc: usize, rect: *const [i32; 4]) -> i32 {
    if rect.is_null() {
        return 0;
    }
    let rect = unsafe { rect.read_unaligned() };
    let gdi = gdi().lock().unwrap();
    i32::from(
        gdi.dcs
            .get(&hdc)
            .is_some_and(|dc| !dc.visible_rectangles(rect).is_empty()),
    )
}

pub unsafe extern "win64" fn GetClipBox(hdc: usize, rect: *mut [i32; 4]) -> i32 {
    if rect.is_null() {
        return 0;
    }
    let gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get(&hdc) else {
        return 0;
    };
    unsafe { rect.write_unaligned(dc.clip) };
    if dc.clip[0] >= dc.clip[2] || dc.clip[1] >= dc.clip[3] {
        1
    } else {
        2
    }
}

pub extern "win64" fn ExcludeClipRect(
    hdc: usize,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&hdc) else {
        return 0;
    };
    dc.excluded.push([left, top, right, bottom]);
    match dc.visible_rectangles(dc.clip).len() {
        0 => 1,
        1 => 2,
        _ => 3,
    }
}

pub extern "win64" fn IntersectClipRect(
    handle: usize,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&handle) else {
        return 0;
    };
    let clip = intersection(dc.clip, [left, top, right, bottom]);
    dc.clip = clip.unwrap_or_default();
    if clip.is_some() {
        2
    } else {
        1
    }
}

pub(crate) unsafe extern "win64" fn CreateRectRgnIndirect(rect: *const u8) -> usize {
    let Some(rect) = (unsafe { read_rect(rect) }) else {
        return 0;
    };
    let [x1, y1, x2, y2] = rect;
    let bounds = (x1 != x2 && y1 != y2).then_some([x1.min(x2), y1.min(y2), x1.max(x2), y1.max(y2)]);
    create_object(Object::Region(bounds))
}

pub(crate) extern "win64" fn GetUpdateRgn(window: usize, region: usize, erase: i32) -> i32 {
    let mut rect = [0i32; 4];
    let damage = unsafe { get_update_rect(window, rect.as_mut_ptr().cast(), erase != 0) };
    if super::IsWindow(window) == 0 {
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Region(output)) = gdi.objects.get_mut(&region) else {
        return 0;
    };
    *output = damage.then_some(rect);
    if damage {
        2
    } else {
        1
    }
}

pub unsafe extern "win64" fn CreateBitmap(
    width: i32,
    height: i32,
    planes: u32,
    depth: u32,
    bits: *const u8,
) -> usize {
    if width < 0 || height < 0 || planes != 1 || !matches!(depth, 1 | 32) {
        return 0;
    }
    let (width, height) = if width == 0 || height == 0 {
        (1, 1)
    } else {
        (width, height)
    };
    let Some(bitmap) = Bitmap::new(width, -height) else {
        return 0;
    };
    if !bits.is_null() {
        let stride = (width as usize * depth as usize).div_ceil(16) * 2;
        for y in 0..height as usize {
            let row = unsafe { bits.add(y * stride) };
            for (x, pixel) in bitmap.row(y).iter().enumerate() {
                let color = if depth == 32 {
                    unsafe { row.add(x * 4).cast::<u32>().read_unaligned() }
                } else if unsafe { row.add(x / 8).read() } & (128 >> (x % 8)) != 0 {
                    0xffffff
                } else {
                    0
                };
                unsafe { pixel.get().write(color) };
            }
        }
    }
    create_object(Object::Bitmap(bitmap))
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn StretchBlt(
    dest: usize,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    src: usize,
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    rop: u32,
) -> i32 {
    if rop != 0x00cc_0020 {
        return 0;
    }
    if (width, height) == (sw, sh) {
        return i32::from(bit_blt(dest, x, y, width, height, src, sx, sy, rop).is_some());
    }
    GdiAlphaBlend(dest, x, y, width, height, src, sx, sy, sw, sh, 0x00ff0000)
}

pub extern "win64" fn GdiAlphaBlend(
    dest: usize,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    src: usize,
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    blend: u32,
) -> i32 {
    let [operation, flags, opacity, alpha] = blend.to_le_bytes();
    if operation != 0 || flags != 0 || alpha > 1 || width <= 0 || height <= 0 || sw <= 0 || sh <= 0
    {
        return 0;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let gdi = gdi().lock().unwrap();
    let (Some(dest), Some(src)) = (gdi.dcs.get(&dest), gdi.dcs.get(&src)) else {
        return 0;
    };
    let Some(Object::Bitmap(source)) = gdi.objects.get(&src.bitmap) else {
        return 0;
    };
    source.refresh_packed_pixels();
    if sx < 0
        || sy < 0
        || sx.saturating_add(sw) > source.width as i32
        || sy.saturating_add(sh) > source.height as i32
        || (dest.hwnd == 0 && src.bitmap == dest.bitmap)
    {
        return 0;
    }

    let blend_pixel = |column: i32, row: i32, old: u32| {
        let source_x = i64::from(sx) + i64::from(column) * i64::from(sw) / i64::from(width);
        let source_y = i64::from(sy) + i64::from(row) * i64::from(sh) / i64::from(height);
        let pixel = unsafe {
            source.row(source_y as usize)[source_x as usize]
                .get()
                .read()
        };
        let opacity = u32::from(opacity);
        let effective = if alpha == 1 {
            ((pixel >> 24) * opacity + 127) / 255
        } else {
            opacity
        };
        let channel = |shift: u32| -> u32 {
            let foreground = (pixel >> shift) & 255u32;
            let background = (old >> shift) & 255u32;
            ((foreground * opacity + background * (255 - effective) + 127) / 255).min(255) << shift
        };
        channel(0) | channel(8) | channel(16)
    };

    let bounds = [x, y, x.saturating_add(width), y.saturating_add(height)];
    let Some(clipped) = intersection(bounds, dest.clip) else {
        return 1;
    };
    if dest.hwnd == 0 {
        let Some(Object::Bitmap(target)) = gdi.objects.get(&dest.bitmap) else {
            return 0;
        };
        target.refresh_packed_pixels();
        if let Some([l, t, r, b]) =
            intersection(clipped, [0, 0, target.width as i32, target.height as i32])
        {
            for row in t..b {
                for column in l..r {
                    let pixel = target.row(row as usize)[column as usize].get();
                    unsafe { pixel.write(blend_pixel(column - x, row - y, pixel.read())) };
                }
            }
        }
        target.commit_packed_pixels();
    } else {
        let Some(window) = windows.iter_mut().find(|window| window.hwnd == dest.hwnd) else {
            return 0;
        };
        let Some(target) = window.paint.surface.as_mut() else {
            return 0;
        };
        if let Some([l, t, r, b]) =
            intersection(clipped, [0, 0, target.size.0 as i32, target.size.1 as i32])
        {
            for row in t..b {
                for column in l..r {
                    let index = row as usize * target.size.0 as usize + column as usize;
                    target.pixels[index] = blend_pixel(column - x, row - y, target.pixels[index]);
                }
            }
            target.drawn = true;
            if !dest.paint {
                super::linux_ui::invalidate(&mut windows, dest.hwnd);
            }
        }
    }
    1
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_image_list_entry(
    dc: usize,
    image: &super::linux_toolbar_bitmap::Image,
    [x, y]: [i32; 2],
    (width, height): (i32, i32),
    (full_width, full_height): (i32, i32),
    (source_x, source_y): (i32, i32),
    opacity: u32,
    background: Option<u32>,
    foreground: Option<u32>,
    blend: u32,
    mask_only: bool,
    image_only: bool,
) -> bool {
    with_canvas(dc, true, |canvas, dc, _| {
        let blend_color = to_rgb(foreground.unwrap_or(dc.text_color));
        if let Some(background) = background.filter(|_| !mask_only && !image_only) {
            canvas.fill([x, y, x.saturating_add(width), y.saturating_add(height)], to_rgb(background));
        }
        for dy in 0..height {
            let row = (source_y + dy) as usize * image.height / full_height as usize * image.width;
            for dx in 0..width {
                let mut pixel = image.pixels[row + (source_x + dx) as usize * image.width / full_width as usize];
                if mask_only {
                    pixel = if pixel >> 24 == 0 { u32::MAX } else { 0xff00_0000 };
                } else if image_only {
                    pixel |= 0xff00_0000;
                }
                let alpha = (((pixel >> 24) * opacity + 127) / 255) << 24;
                pixel = (pixel & 0x00ff_ffff) | alpha;
                if alpha == 0 {
                    continue;
                }
                if blend != 0 && !mask_only {
                    let original = pixel;
                    pixel = alpha;
                    for shift in [0, 8, 16] {
                        let source = (original >> shift) & 255;
                        let target = (blend_color >> shift) & 255;
                        pixel |= ((source * (256 - blend) + target * blend + 128) / 256) << shift;
                    }
                }
                let (left, top) = (x.saturating_add(dx), y.saturating_add(dy));
                canvas.fill_argb([left, top, left.saturating_add(1), top.saturating_add(1)], pixel);
            }
        }
        Some(())
    })
    .is_some()
}

pub(super) fn draw_image(
    dc: usize,
    image: &super::linux_toolbar_bitmap::Image,
    bounds: Rect,
    size: (i32, i32),
) -> bool {
    with_canvas(dc, true, |canvas, dc, _| {
        image.draw(canvas, bounds, size, to_rgb(dc.bk_color), true);
        Some(())
    })
    .is_some()
}
