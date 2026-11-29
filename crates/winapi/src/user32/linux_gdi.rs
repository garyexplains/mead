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
        let wake = window.paint.update.is_none() || window.paint.observed;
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
        if wake {
            super::linux_message_wait::notify_thread(window.owner_thread);
        }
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
            Some(Object::Region(bounds)) => Some(region_bounds(bounds)),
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
        super::linux_message_wait::notify_thread(window.owner_thread);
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

    fn monochrome(width: i32, height: i32) -> Option<Self> {
        let mut bitmap = Self::new(width, -height)?;
        let stride = (width as usize).div_ceil(16) * 2;
        let bits = mead_host::linux::ExecutableMapping::allocate(stride * height as usize, 0).ok()?;
        bitmap.packed = Some(PackedDib {
            bits,
            stride,
            depth: 1,
            palette: vec![0, 0xffffff],
        });
        Some(bitmap)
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
    Region(Vec<Rect>),
    Palette(Vec<u32>),
    Pen { style: i32, width: i32, color: u32, extended: Option<ExtendedPen> },
}

struct ExtendedPen {
    brush: u32,
    pattern: Vec<u32>,
}

const IDENTITY_TRANSFORM: [f32; 6] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

#[derive(Clone, Copy)]
struct PrinterDc {
    defaults: crate::winspool::PrinterMode,
    mode: crate::winspool::PrinterMode,
}

impl PrinterDc {
    fn bounds(self) -> Rect {
        [0, 0, self.mode.caps(8), self.mode.caps(10)]
    }
}

#[derive(Clone)]
struct Dc {
    hwnd: usize,
    layout: u32,
    printer: Option<PrinterDc>,
    owned: bool,
    clip: Rect,
    application_clip: Option<Vec<Rect>>,
    excluded: Vec<Rect>,
    paint: bool,
    brush: usize,
    font: usize,
    bitmap: usize,
    palette: usize,
    pen: usize,
    position: [i32; 2],
    path: Option<(bool, Vec<mead_host::linux_canvas::PathElement>)>,
    poly_fill_mode: i32,
    rop2: i32,
    stretch_mode: i32,
    graphics_mode: i32,
    world_transform: [f32; 6],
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
            layout: 0,
            printer: None,
            owned: hwnd == 0,
            clip,
            application_clip: None,
            excluded: Vec::new(),
            paint,
            brush: WHITE_BRUSH,
            font: DEFAULT_FONT,
            bitmap: DEFAULT_BITMAP,
            palette: DEFAULT_PALETTE,
            pen: WHITE_BRUSH + 7,
            position: [0; 2],
            path: None,
            poly_fill_mode: 1,
            rop2: 13,
            stretch_mode: 1,
            graphics_mode: 1,
            world_transform: IDENTITY_TRANSFORM,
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

    fn world_point(&self, [x, y]: [i32; 2]) -> [f64; 2] {
        let [a, b, c, d, tx, ty] = self.world_transform.map(f64::from);
        let (x, y) = (f64::from(x), f64::from(y));
        [a * x + c * y + tx, b * x + d * y + ty]
    }

    fn rtl(&self) -> bool {
        self.layout & 1 != 0
    }

    fn layout_x(&self, x: i32, extent: i32, surface_width: i32) -> i32 {
        if self.rtl() {
            surface_width.saturating_sub(x).saturating_sub(extent)
        } else {
            x
        }
    }

    fn configure_canvas(&self, canvas: &Canvas<'_>, width: u32) {
        if self.rtl() {
            canvas.transform([-1.0, 0.0, 0.0, 1.0, width as f32, 0.0]);
        }
        let [x, y] = self.logical_offset();
        canvas.translate(x, y);
        if self.world_transform != IDENTITY_TRANSFORM {
            canvas.transform(self.world_transform);
        }
    }

    fn visible_rectangles(&self, clip: Rect) -> Vec<Rect> {
        let Some(clip) = intersection(self.clip, clip) else {
            return Vec::new();
        };
        let mut visible = if let Some(application) = &self.application_clip {
            application.iter().filter_map(|&rect| intersection(clip, rect)).collect()
        } else {
            vec![clip]
        };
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
                    extended: None,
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
        if let Some(bitmap) = Bitmap::monochrome(1, 1) {
            objects.insert(DEFAULT_BITMAP, Object::Bitmap(bitmap));
        }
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

pub(super) unsafe fn create_printer_dc(
    defaults: crate::winspool::PrinterMode, devmode: *const u8,
) -> Result<usize, u32> {
    let printer = PrinterDc { defaults, mode: unsafe { defaults.apply(devmode)? } };
    let mut dc = Dc::new(0, printer.bounds(), false);
    dc.printer = Some(printer);
    let handle = NEXT_HDC.fetch_add(1, Ordering::Relaxed);
    gdi().lock().unwrap().dcs.insert(handle, dc);
    Ok(handle)
}

pub(super) unsafe fn reset_printer_dc(handle: usize, devmode: *const u8) -> Result<(), u32> {
    let mut gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get_mut(&handle).ok_or(6u32)?;
    let printer = dc.printer.as_mut().ok_or(50u32)?;
    let mode = unsafe { printer.defaults.apply(devmode)? };
    printer.mode = mode;
    dc.clip = printer.bounds();
    Ok(())
}

pub(super) fn printer_dc_caps(handle: usize, index: i32) -> Option<i32> {
    gdi().lock().unwrap().dcs.get(&handle)?.printer.map(|printer| printer.mode.caps(index))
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

pub extern "win64" fn GetLayout(handle: usize) -> u32 {
    gdi().lock().unwrap().dcs.get(&handle).map_or(u32::MAX, |dc| dc.layout)
}

pub extern "win64" fn SetLayout(handle: usize, layout: u32) -> u32 {
    if layout & !9 != 0 {
        super::rt::set_guest_last_error(87);
        return u32::MAX;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&handle) else {
        super::rt::set_guest_last_error(6);
        return u32::MAX;
    };
    std::mem::replace(&mut dc.layout, layout)
}

fn layout_width(dc: &Dc, gdi: &Gdi, windows: &[Window]) -> Option<i32> {
    if dc.hwnd == 0 {
        let Object::Bitmap(bitmap) = gdi.objects.get(&dc.bitmap)? else { return None };
        Some(bitmap.width as i32)
    } else {
        let window = windows.iter().find(|window| window.hwnd == dc.hwnd)?;
        Some(window.paint.surface.as_ref().map_or(window.ui.size.0, |surface| surface.size.0) as i32)
    }
}

pub extern "win64" fn GetObjectType(handle: usize) -> u32 {
    if super::linux_metafile::is_recording(handle) {
        return 12; // OBJ_ENHMETADC
    }
    if super::linux_metafile::contains(handle) {
        return 13; // OBJ_ENHMETAFILE
    }
    let gdi = gdi().lock().unwrap();
    if let Some(dc) = gdi.dcs.get(&handle) {
        return if dc.hwnd == 0 && dc.printer.is_none() { OBJ_MEMDC } else { OBJ_DC };
    }
    match gdi.objects.get(&handle) {
        Some(Object::Pen { extended: Some(_), .. }) => 11, // OBJ_EXTPEN
        Some(Object::Pen { .. }) => OBJ_PEN,
        Some(Object::Brush(_)) => OBJ_BRUSH,
        Some(Object::Palette(_)) => OBJ_PAL,
        Some(Object::Font(_)) => OBJ_FONT,
        Some(Object::Bitmap(_)) => OBJ_BITMAP,
        Some(Object::Region(_)) => OBJ_REGION,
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
        Object::Pen { style, width, color, extended: Some(pen) } => {
            let pattern_offset = if x86 { 24 } else { 28 };
            let size = (pattern_offset + pen.pattern.len().max(1) * 4) as i32;
            if output.is_null() || count < size {
                return Some(if output.is_null() { size } else { 0 });
            }
            unsafe {
                output.write_bytes(0, size as usize);
                output.cast::<[u32; 4]>().write_unaligned([*style as u32, *width as u32, pen.brush, to_rgb(*color)]);
                output.add(pattern_offset - 4).cast::<u32>().write_unaligned(pen.pattern.len() as u32);
                for (index, entry) in pen.pattern.iter().enumerate() {
                    output.add(pattern_offset + index * 4).cast::<u32>().write_unaligned(*entry);
                }
            }
            return Some(size);
        }
        Object::Pen { style, width, color, .. } => {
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
        let bits = bitmap.dib_compression.map_or(0, |_| dib.bits.base());
        (dib.stride as u32, u32::from(dib.depth), bits)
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

#[repr(C)]
pub struct AbcWidth {
    before: i32,
    black_box: u32,
    after: i32,
}

fn integer_abc([a, b, c]: [f64; 3]) -> AbcWidth {
    let before = a.floor() as i32;
    let end = (a + b).ceil() as i32;
    let advance = (a + b + c).round() as i32;
    AbcWidth {
        before,
        black_box: end.saturating_sub(before).max(0) as u32,
        after: advance.saturating_sub(end),
    }
}

unsafe fn measure_widths<T>(
    dc: usize, count: u32, output: *mut T,
    measure: impl Fn(&Canvas<'_>, u32) -> [f64; 3],
    format: impl Fn([f64; 3]) -> T,
) -> i32 {
    if output.is_null() || count > 65536 { return 0; }
    i32::from(with_measurement(dc, |canvas| {
        for index in 0..count {
            unsafe { output.add(index as usize).write_unaligned(format(measure(canvas, index))) };
        }
    }).is_some())
}

unsafe fn character_widths<T>(
    dc: usize, first: u32, last: u32, output: *mut T, format: impl Fn([f64; 3]) -> T,
) -> i32 {
    if first > last || last > u16::MAX.into() { return 0; }
    unsafe { measure_widths(dc, last - first + 1, output, |canvas, index| {
        canvas.character_abc(char::from_u32(first + index).unwrap_or(char::REPLACEMENT_CHARACTER))
    }, format) }
}

unsafe fn glyph_widths<T>(
    dc: usize, first: u32, count: u32, glyphs: *const u16, output: *mut T,
    format: impl Fn([f64; 3]) -> T,
) -> i32 {
    if glyphs.is_null() && first.checked_add(count).is_none_or(|end| end > 65536) { return 0; }
    unsafe { measure_widths(dc, count, output, |canvas, index| {
        let glyph = if glyphs.is_null() { (first + index) as u16 } else { glyphs.add(index as usize).read_unaligned() };
        canvas.glyph_abc(glyph)
    }, format) }
}

fn total_advance(abc: [f64; 3]) -> i32 {
    abc.into_iter().sum::<f64>().round() as i32
}

pub unsafe extern "win64" fn GetCharWidthW(dc: usize, first: u32, last: u32, output: *mut i32) -> i32 {
    unsafe { character_widths(dc, first, last, output, total_advance) }
}

pub unsafe extern "win64" fn GetCharWidthI(dc: usize, first: u32, count: u32, glyphs: *const u16, output: *mut i32) -> i32 {
    unsafe { glyph_widths(dc, first, count, glyphs, output, total_advance) }
}

pub unsafe extern "win64" fn GetCharABCWidthsW(dc: usize, first: u32, last: u32, output: *mut AbcWidth) -> i32 {
    unsafe { character_widths(dc, first, last, output, integer_abc) }
}

pub unsafe extern "win64" fn GetCharABCWidthsI(dc: usize, first: u32, count: u32, glyphs: *const u16, output: *mut AbcWidth) -> i32 {
    unsafe { glyph_widths(dc, first, count, glyphs, output, integer_abc) }
}

pub unsafe extern "win64" fn GetCharABCWidthsFloatW(dc: usize, first: u32, last: u32, output: *mut [f32; 3]) -> i32 {
    unsafe { character_widths(dc, first, last, output, |abc| abc.map(|value| value as f32)) }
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
        packed: Some(dib), dib_compression: Some(_), ..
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
        extended: None,
    })
}

pub unsafe extern "win64" fn ExtCreatePen(
    style: u32, width: u32, brush: *const u32, length: u32, pattern: *const u32,
) -> usize {
    let kind = style & 0xf;
    let geometric = style & 0x10000 != 0;
    if brush.is_null() || width > i32::MAX as u32 || (!geometric && width != 1)
        || style & !0x1330f != 0
        || style & 0x300 == 0x300 || style & 0x3000 == 0x3000
        || kind > 8 || (kind == 7 && (pattern.is_null() || !(1..=16).contains(&length)))
        || (kind != 7 && length != 0)
    {
        super::rt::set_guest_last_error(87);
        return 0;
    }
    let [brush, color] = unsafe { brush.cast::<[u32; 2]>().read_unaligned() };
    if !matches!(brush, 0 | 1) {
        super::rt::set_guest_last_error(50);
        return 0;
    }
    let entries = (0..length as usize).map(|index| unsafe { pattern.add(index).read_unaligned() })
        .collect::<Vec<_>>();
    if !entries.is_empty() && entries.iter().all(|&entry| entry == 0) {
        super::rt::set_guest_last_error(87);
        return 0;
    }
    let style = if brush == 1 { (style & !0xf) | 5 } else { style };
    create_object(Object::Pen {
        style: style as i32, width: width as i32, color: to_rgb(color),
        extended: Some(ExtendedPen { brush, pattern: entries }),
    })
}

fn configure_extended_stroke(canvas: &Canvas<'_>, style: i32, width: i32, pen: &ExtendedPen) {
    let cap = match style & 0x300 { 0x100 => 2, 0x200 => 0, _ => 1 };
    let join = match style & 0x3000 { 0x1000 => 2, 0x2000 => 0, _ => 1 };
    let units = match style & 0xf {
        1 => &[3, 1][..], 2 | 8 => &[1, 1], 3 => &[3, 1, 1, 1],
        4 => &[3, 1, 1, 1, 1, 1], 7 => &pen.pattern, _ => &[],
    };
    let scale = if style & 0xf == 7 { 1 } else { width.max(1) };
    let dashes = units.iter().map(|&unit| f64::from(unit) * f64::from(scale)).collect::<Vec<_>>();
    canvas.set_stroke_geometry(cap, join, &dashes);
}

#[test]
fn extended_pen_exposes_its_geometry_and_owned_dash_pattern() {
    let brush = [0u32, 0x123456, 0, 0];
    let mut entries = [4u32, 2];
    let pen = unsafe { ExtCreatePen(0x10207, 3, brush.as_ptr(), 2, entries.as_ptr()) };
    assert_ne!(pen, 0);
    entries.fill(0);
    assert_eq!(GetObjectType(pen), 11);
    let mut info = [0u32; 9];
    assert_eq!(unsafe { GetObjectW(pen, 36, info.as_mut_ptr().cast()) }, 36);
    assert_eq!(&info[..4], &[0x10207, 3, 0, 0x123456]);
    assert_eq!(&info[6..], &[2, 4, 2]);
    assert_eq!(super::DeleteObject(pen), 1);
}

pub(super) fn position(hdc: usize, next: Option<[i32; 2]>) -> Option<[i32; 2]> {
    let mut gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get_mut(&hdc)?;
    let previous = dc.position;
    if let Some(next) = next {
        dc.position = next;
        if let Some((true, path)) = &mut dc.path {
            path.push(mead_host::linux_canvas::PathElement::Move(next));
        }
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

pub extern "win64" fn SetGraphicsMode(hdc: usize, mode: i32) -> i32 {
    if !matches!(mode, 1 | 2) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&hdc) else {
        mead_rt::set_guest_last_error(6);
        return 0;
    };
    if mode == 1 && dc.world_transform != IDENTITY_TRANSFORM {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    std::mem::replace(&mut dc.graphics_mode, mode)
}

pub unsafe extern "win64" fn SetWorldTransform(hdc: usize, transform: *const [f32; 6]) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&hdc) else {
        mead_rt::set_guest_last_error(6);
        return 0;
    };
    if dc.graphics_mode != 2 || transform.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let transform = unsafe { transform.read_unaligned() };
    let [a, b, c, d, _, _] = transform.map(f64::from);
    if !transform.iter().all(|value| value.is_finite()) || a * d == b * c {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    dc.world_transform = transform;
    1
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
    use mead_host::linux_canvas::PathElement;
    let start = {
        let mut gdi = gdi().lock().unwrap();
        let Some(dc) = gdi.dcs.get_mut(&hdc) else { return false };
        let start = std::mem::replace(&mut dc.position, end);
        if let Some((true, path)) = &mut dc.path {
            if path.is_empty() { path.push(PathElement::Move(start)); }
            path.push(PathElement::Line(end));
            return true;
        }
        start
    };
    with_canvas(hdc, true, |canvas, dc, gdi| {
        let Some(Object::Pen {
            style,
            width,
            color,
            extended,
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
        if *style & 0xf != 5 {
            canvas.save();
            if let Some(pen) = extended {
                configure_extended_stroke(canvas, *style, *width, pen);
            }
            canvas.line(start, end, (*width).max(1), color);
            canvas.restore();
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

pub extern "win64" fn CreateHalftonePalette(hdc: usize) -> usize {
    let mut entries = Vec::with_capacity(256);
    {
        let gdi = gdi().lock().unwrap();
        if !gdi.dcs.contains_key(&hdc) {
            return 0;
        }
        let Some(Object::Palette(default)) = gdi.objects.get(&DEFAULT_PALETTE) else {
            return 0;
        };
        entries.extend_from_slice(&default[..10]);
        // The intermediate entries use a 3:3:2 RGB color cube.
        for index in 10u32..246 {
            let red = (index & 7) << 5;
            let green = ((index >> 3) & 7) << 5;
            let blue = (index >> 6) << 6;
            entries.push(red | (green << 8) | (blue << 16));
        }
        entries.extend_from_slice(&default[10..]);
    }
    create_palette(entries)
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
    let gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get(&hdc) else {
        return CLR_INVALID;
    };
    nearest_dc_color(&gdi, dc, color)
}

fn nearest_dc_color(gdi: &Gdi, dc: &Dc, color: u32) -> u32 {
    const CLR_INVALID: u32 = u32::MAX;
    const RGB_MASK: u32 = 0x00ff_ffff;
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

pub extern "win64" fn GetPixel(hdc: usize, x: i32, y: i32) -> u32 {
    access_dc_pixel(hdc, x, y, None).unwrap_or(u32::MAX)
}

pub extern "win64" fn SetPixel(hdc: usize, x: i32, y: i32, color: u32) -> u32 {
    access_dc_pixel(hdc, x, y, Some(color)).unwrap_or(u32::MAX)
}

pub extern "win64" fn SetPixelV(hdc: usize, x: i32, y: i32, color: u32) -> i32 {
    i32::from(access_dc_pixel(hdc, x, y, Some(color)).is_some())
}

fn access_dc_pixel(hdc: usize, x: i32, y: i32, color: Option<u32>) -> Option<u32> {
    let mut windows = WINDOWS.lock().unwrap();
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    let [offset_x, offset_y] = dc.logical_offset();
    let [x, y] = dc.world_point([x, y]).map(|value| value.round() as i32);
    let x = x.checked_add(offset_x)?;
    let x = if dc.rtl() { dc.layout_x(x, 1, layout_width(dc, &gdi, &windows)?) } else { x };
    let y = y.checked_add(offset_y)?;
    let contains = |[left, top, right, bottom]: Rect| {
        (left..right).contains(&x) && (top..bottom).contains(&y)
    };
    if x < 0 || y < 0 || !contains(dc.clip)
        || dc.application_clip.as_ref().is_some_and(|region| !region.iter().copied().any(contains))
        || dc.excluded.iter().copied().any(contains)
    {
        return None;
    }
    let color = match color {
        Some(color) => {
            let color = nearest_dc_color(&gdi, dc, color);
            if color == u32::MAX {
                return None;
            }
            Some(to_rgb(color))
        }
        None => None,
    };

    let (x, y) = (x as usize, y as usize);
    if dc.hwnd == 0 {
        let Object::Bitmap(bitmap) = gdi.objects.get(&dc.bitmap)? else {
            return None;
        };
        if x >= bitmap.width as usize || y >= bitmap.height as usize {
            return None;
        }
        if let Some(dib) = &bitmap.packed {
            let row_index = if bitmap.top_down { y } else { bitmap.height as usize - 1 - y };
            let row = unsafe { (dib.bits.base() as *mut u8).add(row_index * dib.stride) };
            if let Some(color) = color {
                unsafe { dib.write_pixel(row, x, color) };
            }
            return Some(to_rgb(unsafe { dib.read_pixel(row, x) }));
        }
        let pixel = bitmap.row(y)[x].get();
        if let Some(color) = color {
            unsafe { pixel.write(color) };
        }
        return Some(to_rgb(unsafe { pixel.read() }));
    }

    let window = windows.iter_mut().find(|window| window.hwnd == dc.hwnd)?;
    let surface = window.paint.surface.as_mut()?;
    if x >= surface.size.0 as usize || y >= surface.size.1 as usize {
        return None;
    }
    let pixel = &mut surface.pixels[y * surface.size.0 as usize + x];
    if let Some(color) = color {
        *pixel = color;
        surface.drawn = true;
        if !dc.paint {
            super::linux_ui::invalidate(&mut windows, dc.hwnd);
        }
        return Some(to_rgb(color));
    }
    Some(to_rgb(*pixel))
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
    if handle != DEFAULT_BITMAP && matches!(object, Some(Object::Bitmap(_)))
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
        if x86 && mead_rt::trace_enabled("MEAD_TRACE_X86") {
            mead_rt::log!(format_args!(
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

pub(super) fn dc_bitmap_image(dc: usize) -> Option<super::linux_toolbar_bitmap::Image> {
    let handle = gdi().lock().unwrap().dcs.get(&dc)?.bitmap;
    bitmap_image(handle)
}

pub(crate) fn picture_bitmap_size(handle: usize) -> Option<(u32, u32)> {
    let gdi = gdi().lock().unwrap();
    let Object::Bitmap(bitmap) = gdi.objects.get(&handle)? else { return None };
    Some((bitmap.width, bitmap.height))
}

pub(crate) fn picture_bitmap_pixels(handle: usize) -> Option<(u32, u32, Vec<u32>)> {
    let image = bitmap_image(handle)?;
    Some((image.width as u32, image.height as u32, image.pixels))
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

pub(super) fn create_compatible_bitmap(hdc: usize, width: i32, height: i32, x86: bool) -> usize {
    if width < 0 || height < 0 {
        return 0;
    }
    let (compression, depth, palette) = {
        let gdi = gdi().lock().unwrap();
        let Some(dc) = gdi.dcs.get(&hdc) else {
            return 0;
        };
        if width == 0 || height == 0 {
            return DEFAULT_BITMAP;
        }
        match gdi.objects.get(&dc.bitmap).filter(|_| dc.hwnd == 0) {
            Some(Object::Bitmap(bitmap)) => {
                let (depth, palette) = bitmap.packed.as_ref()
                    .map_or((32, Vec::new()), |packed| (packed.depth, packed.palette.clone()));
                (bitmap.dib_compression, depth, palette)
            }
            _ => (None, 32, Vec::new()),
        }
    };

    let bitmap = match (compression, depth) {
        (None, 1) => Bitmap::monochrome(width, height),
        (None, _) => Bitmap::new(width, -height),
        (Some(compression), depth) => {
            let Some(mut bitmap) = Bitmap::with_pixels(width, height, x86 && depth == 32) else {
                return 0;
            };
            bitmap.dib_compression = Some(compression);
            if depth != 32 {
                let stride = (width as usize * depth as usize).div_ceil(32) * 4;
                let size = stride * height as usize;
                let bits = if x86 {
                    mead_host::linux::ExecutableMapping::allocate_x86(size, 0)
                } else {
                    mead_host::linux::ExecutableMapping::allocate(size, 0)
                };
                let Ok(bits) = bits else {
                    return 0;
                };
                bitmap.packed = Some(PackedDib { bits, stride, depth, palette });
            }
            Some(bitmap)
        }
    };
    bitmap.map_or(0, |bitmap| create_object(Object::Bitmap(bitmap)))
}

/// # Safety
/// The header and, when CBM_INIT is set, the bitmap info and pixels must be readable.
pub unsafe extern "win64" fn CreateDIBitmap(
    dc: usize, header: *const u8, init: u32, bits: *const u8, info: *const u8, usage: u32,
) -> usize {
    unsafe { create_dibitmap(dc, header, init, bits, info, usage, false) }
}

/// # Safety
/// The header and, when CBM_INIT is set, the bitmap info and pixels must be readable.
pub unsafe extern "win64" fn CreateDIBitmap32(
    dc: usize, header: *const u8, init: u32, bits: *const u8, info: *const u8, usage: u32,
) -> usize {
    unsafe { create_dibitmap(dc, header, init, bits, info, usage, true) }
}

unsafe fn create_dibitmap(
    dc: usize, header: *const u8, init: u32, bits: *const u8, info: *const u8, usage: u32,
    x86: bool,
) -> usize {
    const CBM_INIT: u32 = 4;
    if header.is_null() || usage > 1 {
        return 0;
    }
    let read = |offset| unsafe { header.add(offset).cast::<u32>().read_unaligned() };
    let (width, height) = match read(0) {
        12 => {
            let dimensions = read(4);
            ((dimensions & 0xffff) as i32, (dimensions >> 16) as i32)
        }
        size if size >= 40 && !matches!(read(16), 4 | 5) => (read(4) as i32, read(8) as i32),
        _ => return 0,
    };
    let Some(height) = height.checked_abs() else {
        return 0;
    };
    if width < 0 {
        return 0;
    }
    if width == 0 || height == 0 {
        return DEFAULT_BITMAP;
    }

    let bitmap = if dc == 0 {
        Bitmap::monochrome(width, height).map_or(0, |bitmap| create_object(Object::Bitmap(bitmap)))
    } else {
        create_compatible_bitmap(dc, width, height, x86)
    };
    if bitmap == 0 || init & CBM_INIT == 0 {
        return bitmap;
    }
    if unsafe { SetDIBits(dc, bitmap, 0, height as u32, bits, info, usage) } == 0 {
        delete_object(bitmap);
        return 0;
    }
    bitmap
}

/// # Safety
/// A non-null output points to storage for the requested bitmap bytes.
pub unsafe extern "win64" fn GetBitmapBits(handle: usize, count: i32, output: *mut u8) -> i32 {
    unsafe { transfer_bitmap_bits(handle, count, output, false) }
}

/// # Safety
/// A non-null input points to readable storage for the requested bitmap bytes.
pub unsafe extern "win64" fn SetBitmapBits(handle: usize, count: i32, input: *const u8) -> i32 {
    unsafe { transfer_bitmap_bits(handle, count, input.cast_mut(), true) }
}

unsafe fn transfer_bitmap_bits(handle: usize, count: i32, buffer: *mut u8, write: bool) -> i32 {
    let gdi = gdi().lock().unwrap();
    let Some(Object::Bitmap(bitmap)) = gdi.objects.get(&handle) else {
        return 0;
    };
    let depth = bitmap.packed.as_ref().map_or(32, |dib| usize::from(dib.depth));
    let stride = (bitmap.width as usize * depth).div_ceil(16) * 2;
    let capacity = stride * bitmap.height as usize;
    if buffer.is_null() {
        return if write { 0 } else { capacity as i32 };
    }
    let count = if !write && count < 0 { capacity } else { (count.unsigned_abs() as usize).min(capacity) };
    for offset in (0..count).step_by(stride) {
        let y = offset / stride;
        let row = if let Some(dib) = &bitmap.packed {
            let y = if bitmap.top_down { y } else { bitmap.height as usize - 1 - y };
            unsafe { (dib.bits.base() as *mut u8).add(y * dib.stride) }
        } else {
            bitmap.row(y)[0].get().cast::<u8>()
        };
        let bytes = stride.min(count - offset);
        let guest = unsafe { buffer.add(offset) };
        if write {
            // An incomplete final pixel is left unchanged.
            let bytes = if depth >= 8 { bytes / (depth / 8) * (depth / 8) } else { bytes };
            unsafe { std::ptr::copy(guest, row, bytes) };
        } else {
            unsafe { std::ptr::copy(row, guest, bytes) };
        }
    }
    count as i32
}

struct DibChannel {
    mask: u32,
    shift: u32,
    max: u32,
}

impl DibChannel {
    fn new(mask: u32) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let shift = mask.trailing_zeros();
        let max = mask >> shift;
        if max & max.wrapping_add(1) != 0 {
            return None;
        }
        Some(Self { mask, shift, max })
    }

    fn decode(&self, pixel: u32) -> u32 {
        let value = u64::from((pixel & self.mask) >> self.shift);
        let max = u64::from(self.max);
        ((value * 255 + max / 2) / max) as u32
    }
}

fn dib_rgb_channels(masks: [u32; 3], depth: u32) -> Option<[DibChannel; 3]> {
    let [red, green, blue] = masks;
    if (red | green | blue) & (u32::MAX >> (32 - depth)) != red | green | blue
        || red & green != 0 || red & blue != 0 || green & blue != 0
    {
        return None;
    }
    Some([DibChannel::new(red)?, DibChannel::new(green)?, DibChannel::new(blue)?])
}

// Rows are stored in the order encoded by the bottom-up DIB.
fn decode_dib_rle(
    mut data: &[u8], width: usize, height: usize, depth: u32,
) -> Option<Vec<Option<u8>>> {
    let mut pixels = Vec::new();
    let count = width.checked_mul(height)?;
    pixels.try_reserve_exact(count).ok()?;
    pixels.resize(count, None);
    let (mut x, mut y) = (0, 0);
    loop {
        let ([length, value], rest) = data.split_first_chunk::<2>()?;
        data = rest;
        let (length, value) = (*length as usize, *value);
        let run = match (length, value) {
            (0, 0) => {
                y += 1;
                x = 0;
                if y > height {
                    return None;
                }
                continue;
            }
            (0, 1) => return Some(pixels),
            (0, 2) => {
                let ([dx, dy], rest) = data.split_first_chunk::<2>()?;
                data = rest;
                x += usize::from(*dx);
                y += usize::from(*dy);
                if x > width || y >= height {
                    return None;
                }
                continue;
            }
            (0, count) => usize::from(count),
            _ => length,
        };
        if y >= height || run > width - x {
            return None;
        }
        let literal = if length == 0 {
            let bytes = if depth == 4 { run.div_ceil(2) } else { run };
            let padded = bytes.next_multiple_of(2);
            let payload = data.get(..padded)?;
            data = &data[padded..];
            Some(payload)
        } else {
            None
        };
        for (offset, pixel) in pixels[y * width + x..y * width + x + run].iter_mut().enumerate() {
            let byte = literal.map_or(value, |payload| payload[if depth == 4 { offset / 2 } else { offset }]);
            *pixel = Some(if depth == 8 { byte } else if offset % 2 == 0 { byte >> 4 } else { byte & 15 });
        }
        x += run;
    }
}

/// # Safety
/// The header, any color table, and the supplied scan lines must be readable.
pub unsafe extern "win64" fn SetDIBits(
    hdc: usize,
    handle: usize,
    start: u32,
    lines: u32,
    bits: *const u8,
    info: *const u8,
    usage: u32,
) -> i32 {
    if info.is_null() || bits.is_null() || usage > 1 {
        return 0;
    }
    let read = |offset| unsafe { info.add(offset).cast::<u32>().read_unaligned() };
    let header_size = read(0);
    let (width, height, format, compression, used_colors) = match header_size {
        12 => {
            let dimensions = read(4);
            ((dimensions & 0xffff) as i32, (dimensions >> 16) as i32, read(8), 0, 0)
        }
        40.. => (read(4) as i32, read(8) as i32, read(12), read(16), read(32)),
        _ => return 0,
    };
    let depth = format >> 16;
    if width <= 0 || height == 0 || format & 0xffff != 1
        || !matches!(depth, 1 | 4 | 8 | 16 | 24 | 32)
    {
        return 0;
    }
    let channels = match (compression, depth) {
        (0, 16) => dib_rgb_channels([0x7c00, 0x03e0, 0x001f], depth),
        (0, _) => None,
        (1, 8) | (2, 4) if height > 0 => None,
        (3, 16 | 32) if header_size == 40 || header_size >= 52 => {
            let Some(channels) = dib_rgb_channels([read(40), read(44), read(48)], depth) else {
                return 0;
            };
            Some(channels)
        }
        _ => return 0,
    };
    let source_height = height.unsigned_abs();
    if pixel_count((width as u32, source_height)).is_none() {
        return 0;
    }
    let rows = lines.min(source_height.saturating_sub(start));
    if rows == 0 {
        return 0;
    }

    let rle = if matches!(compression, 1 | 2) {
        let size = read(20) as usize;
        if size == 0 || size > isize::MAX as usize {
            return 0;
        }
        let data = unsafe { std::slice::from_raw_parts(bits, size) };
        let Some(decoded) = decode_dib_rle(data, width as usize, source_height as usize, depth) else {
            return 0;
        };
        Some(decoded)
    } else {
        None
    };

    let gdi = gdi().lock().unwrap();
    let Some(Object::Bitmap(bitmap)) = gdi.objects.get(&handle) else {
        return 0;
    };
    if gdi.dcs.values().any(|dc| dc.bitmap == handle) {
        return 0;
    }
    let mut palette = Vec::new();
    if depth <= 8 {
        let available = 1 << depth;
        let count = if used_colors == 0 { available } else { used_colors.min(available) };
        let table = unsafe { info.add(header_size as usize) };
        if usage == 0 {
            if header_size == 12 {
                palette.extend((0..count as usize).map(|index| {
                    let entry = unsafe { table.add(index * 3) };
                    u32::from_le_bytes(unsafe {
                        [entry.read(), entry.add(1).read(), entry.add(2).read(), 0]
                    })
                }));
            } else {
                palette.extend((0..count as usize).map(|index| unsafe {
                    table.add(index * 4).cast::<u32>().read_unaligned() & 0xffffff
                }));
            }
        } else {
            let Some(dc) = gdi.dcs.get(&hdc) else { return 0 };
            let Some(Object::Palette(entries)) = gdi.objects.get(&dc.palette) else { return 0 };
            palette.extend((0..count as usize).map(|index| {
                let index = unsafe { table.add(index * 2).cast::<u16>().read_unaligned() };
                to_rgb(entries.get(index as usize).copied().unwrap_or(0))
            }));
        }
    }
    let stride = (width as usize * depth as usize).div_ceil(32) * 4;
    let first = i64::from(source_height) - i64::from(start) - i64::from(rows);
    bitmap.refresh_packed_pixels();
    for line in 0..rows {
        let dest_y = first + i64::from(line);
        if dest_y >= i64::from(bitmap.height) {
            break;
        }
        let source_y = if height < 0 { line } else { rows - line - 1 };
        if let Some(decoded) = &rle {
            let row = (start + source_y) as usize * width as usize;
            let source = &decoded[row..row + width as usize];
            for (pixel, index) in bitmap.row(dest_y as usize).iter().zip(source) {
                if let Some(index) = index {
                    let color = palette.get(*index as usize).copied().unwrap_or(0);
                    unsafe { pixel.get().write(color) };
                }
            }
            continue;
        }
        let source = unsafe { bits.add(source_y as usize * stride) };
        for (x, pixel) in bitmap.row(dest_y as usize).iter().take(width as usize).enumerate() {
            let value = if let Some([red, green, blue]) = &channels {
                let pixel = if depth == 16 {
                    u32::from(unsafe { source.add(x * 2).cast::<u16>().read_unaligned() })
                } else {
                    unsafe { source.add(x * 4).cast::<u32>().read_unaligned() }
                };
                (red.decode(pixel) << 16) | (green.decode(pixel) << 8) | blue.decode(pixel)
            } else {
                match depth {
                    32 => unsafe { source.add(x * 4).cast::<u32>().read_unaligned() },
                    24 => {
                        let p = unsafe { source.add(x * 3) };
                        u32::from_le_bytes(unsafe { [p.read(), p.add(1).read(), p.add(2).read(), 0] })
                    }
                    _ => {
                        let depth = depth as usize;
                        let offset = x * depth;
                        let byte = unsafe { source.add(offset / 8).read() } as usize;
                        let index = (byte >> (8 - depth - offset % 8)) & ((1 << depth) - 1);
                        palette.get(index).copied().unwrap_or(0)
                    }
                }
            };
            unsafe { pixel.get().write(value) };
        }
    }
    bitmap.commit_packed_pixels();
    rows as i32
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
    if !gdi.dcs.contains_key(&hdc) {
        return 0;
    }
    let Some(Object::Bitmap(bitmap)) = gdi.objects.get(&handle) else {
        return 0;
    };
    // A DIB section has directly readable backing storage even while selected.
    // Qt uses this to read back an icon it just drew into a memory DC.
    if bitmap.dib_compression.is_none() && gdi.dcs.values().any(|dc| dc.bitmap == handle) {
        return 0;
    }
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
    let dest_handle = dest;
    let src_handle = src;
    let dest = gdi.dcs.get(&dest)?;
    let src = gdi.dcs.get(&src)?;
    if width < 0 || height < 0 {
        return None;
    }
    if width == 0 || height == 0 {
        return Some(());
    }
    if dest.rtl() != src.rtl() && dest.layout & 8 == 0 && rop & 0x8000_0000 == 0 {
        let code = (rop >> 16) as u8;
        drop(gdi);
        drop(windows);
        return (stretch_pixels(dest_handle, [x, y, width, height], src_handle,
            [src_x, src_y, width, height], [false; 2], Some(code),
            |source, old, brush| raster_pixel(code, source, old, brush)) != 0).then_some(());
    }
    let x = if dest.rtl() { dest.layout_x(x, width, layout_width(dest, &gdi, &windows)?) } else { x };
    let src_x = if src.rtl() { src.layout_x(src_x, width, layout_width(src, &gdi, &windows)?) } else { src_x };
    let code = (rop >> 16) as u8;
    let Some(pattern) = raster_pattern(&gdi, dest, code) else {
        return Some(());
    };
    let captured;
    let (bitmap, x, y, width, height, src_x, src_y) = if src.hwnd == 0 {
        let Object::Bitmap(bitmap) = gdi.objects.get(&src.bitmap)? else {
            return None;
        };
        (bitmap, x, y, width, height, src_x, src_y)
    } else {
        let window = windows.iter().find(|window| window.hwnd == src.hwnd)?;
        let surface = window.paint.surface.as_ref()?;
        let [left, top, right, bottom] = dest.clip;
        let columns = blit_span(x, src_x, width, left, right, surface.size.0);
        let rows = blit_span(y, src_y, height, top, bottom, surface.size.1);
        if columns.is_empty() || rows.is_empty() {
            return Some(());
        }
        let width = (columns.end - columns.start) as i32;
        let height = (rows.end - rows.start) as i32;
        captured = Bitmap::new(width, -height)?;
        // Snapshot before touching the destination, which can be the same window.
        let source_x = (i64::from(src_x) + columns.start) as usize;
        for (index, row) in rows.clone().enumerate() {
            let source_y = (i64::from(src_y) + row) as usize;
            let start = source_y * surface.size.0 as usize + source_x;
            for (dest, source) in captured.row(index).iter().zip(&surface.pixels[start..start + width as usize]) {
                unsafe { dest.get().write(*source) };
            }
        }
        (
            &captured, (i64::from(x) + columns.start) as i32, (i64::from(y) + rows.start) as i32,
            width, height, 0, 0,
        )
    };
    bitmap.refresh_packed_pixels();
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
            if code == 0xcc {
                // ptr::copy preserves horizontal overlap within the same scan line.
                unsafe { std::ptr::copy(input[source_start].get(), output[target_start].get(), count) };
                return;
            }
            let apply = |column: usize| {
                let source = input[source_start + column].get();
                let target = output[target_start + column].get();
                unsafe { target.write(raster_pixel(code, source.read(), target.read(), pattern)) };
            };
            if dest.bitmap == src.bitmap && x > src_x {
                (0..count).rev().for_each(apply);
            } else {
                (0..count).for_each(apply);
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
            let target = &mut surface.pixels[surface_start + (i64::from(x) + col) as usize];
            *target = raster_pixel(code, unsafe { pixel.read() }, *target, pattern) & 0x00ff_ffff;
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

pub extern "win64" fn GetBkMode(hdc: usize) -> i32 {
    gdi().lock().unwrap().dcs.get(&hdc).map_or(0, |dc| dc.bk_mode)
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
            dc.configure_canvas(&canvas, bitmap.width);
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
        dc.configure_canvas(&canvas, bitmap.width);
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
    canvas.clip_rectangles(&dc.visible_rectangles(dc.clip));
    dc.configure_canvas(&canvas, surface.size.0);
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

pub unsafe extern "win64" fn ExtEscape(
    hdc: usize,
    escape: i32,
    input_size: i32,
    input: *const u8,
    output_size: i32,
    output: *mut u8,
) -> i32 {
    const QUERY_ESCAPE_SUPPORT: i32 = 8;
    if dc_window(hdc).is_none() {
        mead_rt::set_guest_last_error(6);
        return -1;
    }
    if input_size < 0 || output_size < 0
        || (input_size > 0 && input.is_null())
        || (output_size > 0 && output.is_null())
    {
        mead_rt::set_guest_last_error(87);
        return -1;
    }
    if escape == QUERY_ESCAPE_SUPPORT {
        let requested = match input_size {
            0 | 1 => {
                mead_rt::set_guest_last_error(87);
                return -1;
            }
            2 | 3 => i32::from(unsafe { input.cast::<u16>().read_unaligned() }),
            _ => unsafe { input.cast::<i32>().read_unaligned() },
        };
        return i32::from(requested == QUERY_ESCAPE_SUPPORT);
    }
    // Display and memory contexts have no printer-driver escape provider.
    0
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
        if super::linux_fonts::apply_resource_font(canvas, &self.family, self.height, self.bold, self.italic) {
            return;
        }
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

pub unsafe extern "win64" fn GetGlyphOutlineW(
    hdc: usize,
    value: u32,
    format: u32,
    metrics: *mut u8,
    capacity: u32,
    output: *mut u8,
    matrix: *const [u32; 4],
) -> u32 {
    const ERROR: u32 = u32::MAX;
    let kind = format & !0x80;
    if !matches!(kind, 0 | 1 | 4..=6)
        || metrics.is_null()
        || matrix.is_null()
        || value > u16::MAX as u32
        || unsafe { matrix.read_unaligned() } != [0x10000, 0, 0, 0x10000]
    {
        return ERROR;
    }
    let indexed = format & 0x80 != 0;
    let value = value as u16;
    let gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get(&hdc) else { return ERROR };
    let mut probe = [0];
    let Some(canvas) = Canvas::new(&mut probe, 1, 1) else { return ERROR };
    select_font(&canvas, dc, &gdi);
    let Some(([left, top, right, bottom], [advance_x, advance_y])) =
        canvas.glyph_bounds(value, indexed) else { return ERROR };
    drop(canvas);
    let width = right.saturating_sub(left).max(0) as u32;
    let height = bottom.saturating_sub(top).max(0) as u32;
    unsafe {
        metrics.cast::<u32>().write_unaligned(width);
        metrics.add(4).cast::<u32>().write_unaligned(height);
        metrics.add(8).cast::<i32>().write_unaligned(left);
        metrics.add(12).cast::<i32>().write_unaligned(top.saturating_neg());
        metrics.add(16).cast::<i16>().write_unaligned(advance_x as i16);
        metrics.add(18).cast::<i16>().write_unaligned(advance_y as i16);
    }
    if kind == 0 || width == 0 || height == 0 {
        return 0;
    }
    let pitch = if kind == 1 { width.div_ceil(32) * 4 } else { width.div_ceil(4) * 4 };
    let Some(needed) = pitch.checked_mul(height) else { return ERROR };
    if output.is_null() || capacity == 0 {
        return needed;
    }
    if capacity < needed {
        return ERROR;
    }
    let Some(count) = pixel_count((width, height)) else { return ERROR };
    let mut pixels = vec![0; count];
    {
        let Some(canvas) = Canvas::new(&mut pixels, width, height) else { return ERROR };
        select_font(&canvas, dc, &gdi);
        canvas.draw_glyph_mask(value, indexed, left.saturating_neg(), top.saturating_neg());
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(output, needed as usize) };
    bytes.fill(0);
    for (y, row) in pixels.chunks_exact(width as usize).enumerate() {
        let dest = &mut bytes[y * pitch as usize..][..pitch as usize];
        for (x, &pixel) in row.iter().enumerate() {
            let coverage = pixel & 255;
            if kind == 1 {
                if coverage >= 128 {
                    dest[x / 8] |= 0x80 >> (x % 8);
                }
            } else {
                let levels = 1 << ((kind - 3) * 2);
                dest[x] = ((coverage * levels + 127) / 255) as u8;
            }
        }
    }
    needed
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

pub(super) fn selected_outline_font(hdc: usize) -> Option<(String, i32, bool, bool)> {
    let gdi = gdi().lock().unwrap();
    let dc = gdi.dcs.get(&hdc)?;
    match gdi.objects.get(&dc.font) {
        Some(Object::Font(font)) => Some((font.face.clone(), font.height, font.bold, font.italic)),
        _ => Some((String::new(), 14, false, false)),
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
    if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") && !text.trim().is_empty() {
        super::rt::log!(format_args!(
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
            layout_text_at(canvas, dc, x, y, &text, color);
        } else {
            let mut x = x;
            let mut offset = 0;
            for ch in text.chars() {
                let mut glyph = [0; 4];
                layout_text_at(canvas, dc, x, y, ch.encode_utf8(&mut glyph), color);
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

fn layout_text_at(canvas: &Canvas<'_>, dc: &Dc, x: i32, y: i32, text: &str, color: u32) {
    if dc.rtl() {
        canvas.save();
        let right = x.saturating_add(canvas.text_width(text));
        canvas.transform([-1.0, 0.0, 0.0, 1.0, right as f32, 0.0]);
        canvas.text_at(0, y, text, color);
        canvas.restore();
    } else {
        canvas.text_at(x, y, text, color);
    }
}

fn paint_text(canvas: &Canvas<'_>, dc: &Dc, text: &str, x: i32, y: i32, width: i32, height: i32) {
    if dc.bk_mode == 2 {
        canvas.fill(
            [x, y, x.saturating_add(width), y.saturating_add(height)],
            to_rgb(dc.bk_color),
        );
    }
    layout_text_at(canvas, dc, x, y, text, to_rgb(dc.text_color));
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
    fn memory_dc_stock_bitmap_supports_pixel_io_and_reselection() {
        let dc = CreateCompatibleDC(0);
        let other_dc = CreateCompatibleDC(0);
        let stock = GetCurrentObject(dc, OBJ_BITMAP);
        assert_eq!(stock, DEFAULT_BITMAP);
        assert_eq!(GetCurrentObject(other_dc, OBJ_BITMAP), stock);
        let mut metadata = [u32::MAX; 8];
        assert_eq!(unsafe { GetObjectW(stock, 32, metadata.as_mut_ptr().cast()) }, 32);
        assert_eq!(metadata, [0, 1, 1, 2, 0x0001_0001, 0, 0, 0]);

        assert_eq!(SetPixel(dc, 0, 0, 0xffffff), 0xffffff);
        assert_eq!(GetPixel(dc, 0, 0), 0xffffff);
        assert_eq!(SetPixel(dc, 1, 0, 0), u32::MAX);
        let replacement = unsafe { CreateBitmap(1, 1, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dc, replacement), stock);
        assert_eq!(SelectObject(dc, stock), replacement);
        assert_eq!(GetPixel(dc, 0, 0), 0xffffff);
        assert_eq!(SetPixel(dc, 0, 0, 0), 0);
        assert_eq!(DeleteObject(replacement), 1);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteDC(other_dc), 1);
    }

    #[test]
    fn path_recording_defers_drawing_and_consumes_finished_path() {
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(8, 8, 1, 32, std::ptr::null()) };
        let old = SelectObject(dc, bitmap);
        assert_eq!(BeginPath(dc), 1);
        position(dc, Some([1, 1]));
        assert!(line_to(dc, [6, 1]));
        assert!(line_to(dc, [6, 6]));
        assert!(line_to(dc, [1, 6]));
        assert_eq!(CloseFigure(dc), 1);
        assert_eq!(GetPixel(dc, 3, 3), 0);
        assert_eq!(EndPath(dc), 1);
        assert_eq!(FillPath(dc), 1);
        assert_eq!(GetPixel(dc, 3, 3), 0xffffff);
        assert_eq!(FillPath(dc), 0);
        assert_eq!(SelectObject(dc, old), bitmap);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn glyph_outline_returns_a_dword_aligned_coverage_mask() {
        let dc = CreateCompatibleDC(0);
        let matrix = [0x10000, 0, 0, 0x10000];
        let mut metrics = [0u8; 20];
        let size = unsafe {
            GetGlyphOutlineW(dc, u32::from('A'), 6, metrics.as_mut_ptr(), 0,
                             std::ptr::null_mut(), &matrix)
        };
        assert_ne!(size, u32::MAX);
        let width = u32::from_le_bytes(metrics[..4].try_into().unwrap());
        let height = u32::from_le_bytes(metrics[4..8].try_into().unwrap());
        assert!(width > 0 && height > 0);
        assert_eq!(size, width.div_ceil(4) * 4 * height);
        let mut bitmap = vec![255; size as usize];
        assert_eq!(unsafe {
            GetGlyphOutlineW(dc, u32::from('A'), 6, metrics.as_mut_ptr(), size,
                             bitmap.as_mut_ptr(), &matrix)
        }, size);
        assert!(bitmap.iter().all(|&value| value <= 64));
        assert!(bitmap.iter().any(|&value| value > 0));
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn measured_character_advances_match_the_abc_components() {
        let dc = CreateCompatibleDC(0);
        let mut widths = [0i32; 2];
        let mut abc: [[i32; 3]; 2] = [[0; 3]; 2];
        unsafe {
            assert_eq!(GetCharWidthW(dc, 65, 66, widths.as_mut_ptr()), 1);
            assert_eq!(GetCharABCWidthsW(dc, 65, 66, abc.as_mut_ptr().cast()), 1);
        }
        assert!(widths.iter().all(|width| *width > 0));
        assert_eq!(widths, abc.map(|parts| parts.into_iter().sum::<i32>()));
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn selected_path_clips_to_polygon_and_consumes_the_path() {
        let dc = CreateCompatibleDC(0);
        assert_eq!(BeginPath(dc), 1);
        position(dc, Some([0, 0])).unwrap();
        assert!(line_to(dc, [8, 0]));
        assert!(line_to(dc, [0, 8]));
        assert_eq!(CloseFigure(dc), 1);
        assert_eq!(EndPath(dc), 1);
        assert_eq!(SelectClipPath(dc, 5), 1);
        assert_eq!(unsafe { RectVisible(dc, &[1, 1, 2, 2]) }, 1);
        assert_eq!(unsafe { RectVisible(dc, &[6, 6, 7, 7]) }, 0);
        assert_eq!(SelectClipPath(dc, 5), 0);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn selected_path_clip_stays_in_transformed_device_space() {
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(16, 16, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        assert_eq!(SetGraphicsMode(dc, 2), 1);
        let matrix = [0.0, 1.0, -1.0, 0.0, 10.0, 2.0];
        assert_eq!(unsafe { SetWorldTransform(dc, &matrix) }, 1);
        assert_eq!(BeginPath(dc), 1);
        position(dc, Some([0, 0])).unwrap();
        assert!(line_to(dc, [8, 0]));
        assert!(line_to(dc, [0, 8]));
        assert_eq!(CloseFigure(dc), 1);
        assert_eq!(EndPath(dc), 1);
        assert_eq!(SelectClipPath(dc, 5), 1);
        assert_eq!(unsafe { SetWorldTransform(dc, &IDENTITY_TRANSFORM) }, 1);
        assert_eq!(SetPixelV(dc, 8, 3, 0xff), 1);
        assert_eq!(SetPixelV(dc, 1, 1, 0xff), 0);
        assert_eq!(SetPixelV(dc, 3, 8, 0xff), 0);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn combined_regions_preserve_holes_when_selected_as_a_clip() {
        let dc = CreateCompatibleDC(0);
        let left = unsafe { CreateRectRgnIndirect([0i32, 0, 1, 1].as_ptr().cast()) };
        let right = unsafe { CreateRectRgnIndirect([2i32, 0, 3, 1].as_ptr().cast()) };
        assert_eq!(CombineRgn(left, left, right, 2), 3);
        assert_eq!(SelectClipRgn(dc, left), 3);
        assert_eq!(unsafe { RectVisible(dc, &[0, 0, 1, 1]) }, 1);
        assert_eq!(unsafe { RectVisible(dc, &[1, 0, 2, 1]) }, 0);
        assert_eq!(unsafe { RectVisible(dc, &[2, 0, 3, 1]) }, 1);
        let mut data = [0i32; 16];
        assert_eq!(unsafe { GetRegionData(left, 64, data.as_mut_ptr().cast()) }, 64);
        assert_eq!(data, [32, 1, 2, 32, 0, 0, 3, 1, 0, 0, 1, 1, 2, 0, 3, 1]);
        assert_eq!(CombineRgn(left, left, right, 4), 2);
        assert_eq!(CombineRgn(right, left, right, 1), 1);
        assert_eq!(DeleteObject(left), 1);
        assert_eq!(DeleteObject(right), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn selected_clip_copies_region_and_can_be_cleared() {
        let dc = CreateCompatibleDC(0);
        let region = unsafe { CreateRectRgnIndirect([1i32, 0, 2, 1].as_ptr().cast()) };
        assert_eq!(OffsetRgn(region, -1, 0), 2);
        let mut output = [0i32; 12];
        assert_eq!(unsafe { GetRegionData(region, 48, output.as_mut_ptr().cast()) }, 48);
        assert_eq!(&output[..8], &[32, 1, 1, 16, 0, 0, 1, 1]);
        assert_eq!(SelectClipRgn(dc, region), 2);
        assert_eq!(OffsetRgn(region, 1, 0), 2);
        assert_eq!(unsafe { RectVisible(dc, &[0, 0, 1, 1]) }, 1);
        assert_eq!(unsafe { RectVisible(dc, &[1, 0, 2, 1]) }, 0);
        assert_eq!(SelectClipRgn(dc, 0), 2);
        assert_eq!(unsafe { RectVisible(dc, &[1, 0, 2, 1]) }, 1);
        assert_eq!(DeleteObject(region), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn advanced_graphics_transforms_drawn_and_addressed_pixels() {
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(12, 12, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        let matrix = [2.0, 0.0, 0.0, 2.0, 3.0, 4.0];
        assert_eq!(unsafe { SetWorldTransform(dc, &matrix) }, 0);
        assert_eq!(SetGraphicsMode(dc, 2), 1);
        assert_eq!(unsafe { SetWorldTransform(dc, &matrix) }, 1);
        assert_eq!(SetGraphicsMode(dc, 1), 0);
        with_canvas(dc, true, |canvas, _, _| {
            canvas.fill([1, 1, 2, 2], 0xff0000);
            Some(())
        }).unwrap();
        assert_eq!(GetPixel(dc, 1, 1), 0x0000ff);
        assert_eq!(unsafe { SetWorldTransform(dc, &IDENTITY_TRANSFORM) }, 1);
        assert_eq!(SetGraphicsMode(dc, 1), 2);
        assert_eq!(GetPixel(dc, 5, 6), 0x0000ff);
        assert_ne!(GetPixel(dc, 1, 1), 0x0000ff);
        assert!(delete_dc(dc));
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn pixel_apis_write_packed_bitmap_bits_and_honor_clipping() {
        let header = [40u32, 2, 2, 0x0001_0001, 0, 8, 0, 0, 2, 0, 0, 0x00ff_ffff];
        let mut bits = std::ptr::null_mut();
        let bitmap = unsafe { CreateDIBSection(0, header.as_ptr().cast(), 0, &mut bits, 0, 0) };
        assert_ne!(bitmap, 0);
        let dc = CreateCompatibleDC(0);
        let previous = SelectObject(dc, bitmap);
        assert_ne!(previous, 0);
        assert_eq!(SetPixel(dc, 1, 0, 0x00fe_ffff), 0x00ff_ffff);
        assert_eq!(GetPixel(dc, 1, 0), 0x00ff_ffff);
        assert_eq!(unsafe { bits.add(4).read() }, 0x40);
        assert_eq!(GetPixel(dc, 2, 0), u32::MAX);
        assert_ne!(ExcludeClipRect(dc, 1, 0, 2, 1), 0);
        assert_eq!(SetPixelV(dc, 1, 0, 0), 0);
        assert_eq!(SetPixelV(dc, 0, 0, 0x00ff_ffff), 1);
        assert_eq!(unsafe { bits.add(4).read() }, 0xc0);
        assert_eq!(SelectObject(dc, previous), bitmap);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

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
    fn halftone_palette_has_system_endpoints_and_rgb_cube() {
        assert_eq!(CreateHalftonePalette(0), 0);
        let dc = CreateCompatibleDC(0);
        let palette = CreateHalftonePalette(dc);
        assert_ne!(palette, 0);
        let mut colors = [u32::MAX; 256];
        let mut system = [0u32; 20];
        assert_eq!(palette_entries(palette, 0, 256, colors.as_mut_ptr()), 256);
        assert_eq!(palette_entries(DEFAULT_PALETTE, 0, 20, system.as_mut_ptr()), 20);
        assert_eq!(colors[..10], system[..10]);
        assert_eq!(colors[246..], system[10..]);
        assert_eq!(colors[10], 0x002040);
        assert_eq!(colors[64], 0x400000);
        assert_eq!(colors[245], 0xc0c0a0);
        assert_eq!(DeleteObject(palette), 1);
        assert_eq!(DeleteDC(dc), 1);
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
    fn set_dibits_to_device_places_a_band_at_its_scan_line_offset() {
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(1, 4, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        let mut header = [40u32, 1, 4, 0x0020_0001, 0, 16, 0, 0, 0, 0];
        let band = [0xff0000u32, 0x00ff00];
        let draw = |header: &[u32; 10]| unsafe {
            SetDIBitsToDevice(dc, 0, 0, 1, 4, 0, 0, 1, 2, band.as_ptr().cast(), header.as_ptr().cast(), 0)
        };
        assert_eq!(draw(&header), 2);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0xff000000, 0xff00ff00, 0xffff0000, 0xff000000]);
        header[2] = (-4i32) as u32;
        assert_eq!(draw(&header), 2);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0xff000000, 0xffff0000, 0xff00ff00, 0xff000000]);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn bit_blt_raster_operation_preserves_overlapping_source_pixels() {
        let dc = CreateCompatibleDC(0);
        let source = [1u32, 2, 4, 8];
        let bitmap = unsafe { CreateBitmap(4, 1, 1, 32, source.as_ptr().cast()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        assert_eq!(BitBlt(dc, 1, 0, 3, 1, dc, 0, 0, 0x0066_0046), 1); // SRCINVERT
        let mut output = [0u32; 4];
        assert_eq!(unsafe { GetBitmapBits(bitmap, 16, output.as_mut_ptr().cast()) }, 16);
        assert_eq!(output, [1, 3, 6, 12]);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn stretch_blt_mirrors_and_applies_raster_operation() {
        let src = CreateCompatibleDC(0);
        let dst = CreateCompatibleDC(0);
        let source_pixels = [0xff00u32, 0x00ff];
        let source = unsafe { CreateBitmap(2, 1, 1, 32, source_pixels.as_ptr().cast()) };
        let dest = unsafe { CreateBitmap(4, 1, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(src, source), DEFAULT_BITMAP);
        assert_eq!(SelectObject(dst, dest), DEFAULT_BITMAP);
        assert_eq!(StretchBlt(dst, 3, 0, -4, 1, src, 0, 0, 2, 1, 0x0066_0046), 1);
        assert_eq!(bitmap_image(dest).unwrap().pixels, [0xff0000ff, 0xff0000ff, 0xff00ff00, 0xff00ff00]);
        assert_eq!(bitmap_image(source).unwrap().pixels, [0xff00ff00, 0xff0000ff]);
        assert_eq!(DeleteDC(src), 1);
        assert_eq!(DeleteDC(dst), 1);
        assert_eq!(DeleteObject(source), 1);
        assert_eq!(DeleteObject(dest), 1);
    }

    #[test]
    fn stretch_dibits_combines_source_destination_and_brush_bits() {
        let dc = CreateCompatibleDC(0);
        let initial = [0x8888_8888u32; 2];
        let bitmap = unsafe { CreateBitmap(2, 1, 1, 32, initial.as_ptr().cast()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        let brush = create_brush(0x0034_5678);
        let old_brush = SelectObject(dc, brush);
        let header = [40u32, 1, (-1i32) as u32, 0x0020_0001, 0, 4, 0, 0, 0, 0];
        let source = [0xfedc_ba98u32];
        let draw = |rop| unsafe {
            StretchDIBits(dc, 0, 0, 2, 1, 0, 0, 1, 1, source.as_ptr().cast(),
                header.as_ptr().cast(), 0, rop)
        };
        assert_eq!(draw(0x0066_0046), 1); // SRCINVERT
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0x7654_3210; 2]);
        assert_eq!(draw(0x00c0_00ca), 1); // MERGECOPY
        let mut bits = [0u32; 2];
        assert_eq!(unsafe { GetBitmapBits(bitmap, 8, bits.as_mut_ptr().cast()) }, 8);
        assert_eq!(bits, [0x0058_1210; 2]);
        assert_eq!(SelectObject(dc, old_brush), brush);
        assert_eq!(DeleteObject(brush), 1);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn stretch_dibits_mirrors_when_extent_signs_differ() {
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(2, 2, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        let header = [40u32, 2, (-2i32) as u32, 0x0020_0001, 0, 16, 0, 0, 0, 0];
        let source = [1u32, 2, 3, 4];
        let draw = |source_x, source_width| unsafe {
            StretchDIBits(dc, 1, 1, -2, -2, source_x, 0, source_width, 2,
                source.as_ptr().cast(), header.as_ptr().cast(), 0, 0x00cc_0020)
        };
        assert_eq!(draw(0, 2), 2);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [4, 3, 2, 1].map(|p| p | 0xff00_0000));
        assert_eq!(draw(1, -2), 2);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [3, 4, 1, 2].map(|p| p | 0xff00_0000));
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn stretch_dibits_scales_a_bottom_up_source_rectangle() {
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(2, 2, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dc, bitmap), DEFAULT_BITMAP);
        let header = [40u32, 1, 2, 0x0020_0001, 0, 8, 0, 0, 0, 0];
        let source = [0x00ff0000u32, 0x000000ff];
        let result = unsafe {
            StretchDIBits(dc, 0, 0, 2, 2, 0, 0, 1, 1, source.as_ptr().cast(),
                header.as_ptr().cast(), 0, 0x00cc_0020)
        };
        assert_eq!(result, 1);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0xffff0000; 4]);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn rle4_and_rle8_decode_runs_literals_and_deltas() {
        let rle4 = [0, 5, 0x12, 0x34, 0x50, 0, 0, 0, 5, 0x67, 0, 1];
        assert_eq!(decode_dib_rle(&rle4, 5, 2, 4).unwrap(), [
            Some(1), Some(2), Some(3), Some(4), Some(5),
            Some(6), Some(7), Some(6), Some(7), Some(6),
        ]);
        let encoded = [1, 1, 0, 2, 1, 0, 2, 1, 0, 0, 0, 3, 1, 0, 1, 0, 0, 1];
        let header = [40u32, 4, 2, 0x0008_0001, 1, encoded.len() as u32, 0, 0, 2, 0, 0, 0xff0000];
        let bitmap = unsafe { CreateBitmap(4, 2, 1, 32, std::ptr::null()) };
        assert_eq!(unsafe { SetDIBits(0, bitmap, 0, 2, encoded.as_ptr(), header.as_ptr().cast(), 0) }, 2);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [
            0xffff0000, 0xff000000, 0xffff0000, 0xff000000,
            0xffff0000, 0xff000000, 0xffff0000, 0xffff0000,
        ]);
        assert!(decode_dib_rle(&encoded[..encoded.len() - 1], 4, 2, 8).is_none());
        assert!(decode_dib_rle(&[5, 1, 0, 1], 4, 1, 8).is_none());
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn create_dibitmap_reads_core_header_and_rgb_triples() {
        let dc = desktop_dc([0, 0, 1, 1], true);
        let mut core = [0u8; 18];
        core[..4].copy_from_slice(&12u32.to_le_bytes());
        core[4..12].copy_from_slice(&[2, 0, 1, 0, 1, 0, 1, 0]);
        core[12..].copy_from_slice(&[0xff, 0, 0, 0, 0, 0xff]);
        let row = [0x80, 0, 0, 0];
        let bitmap = unsafe { CreateDIBitmap(dc, core.as_ptr(), 4, row.as_ptr(), core.as_ptr(), 0) };
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0xffff0000, 0xff0000ff]);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn create_dibitmap_uses_dc_format_and_initializes_pixels() {
        let dc = desktop_dc([0, 0, 1, 1], true);
        let header = [40u32, 2, 1, 0x0018_0001, 0, 8, 0, 0, 0, 0];
        let bits = [0u8, 0, 255, 255, 0, 0, 0, 0];
        let header = header.as_ptr().cast();
        let bitmap = unsafe { CreateDIBitmap(dc, header, 4, bits.as_ptr(), header, 0) };
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0xffff0000, 0xff0000ff]);
        assert_eq!(unsafe { CreateDIBitmap(dc, header, 4, std::ptr::null(), header, 0) }, 0);
        let mono = unsafe { CreateDIBitmap(0, header, 0, std::ptr::null(), std::ptr::null(), 0) };
        let mut metadata = [0u32; 8];
        assert_eq!(unsafe { GetObjectW(mono, 32, metadata.as_mut_ptr().cast()) }, 32);
        assert_eq!(metadata[1..5], [2, 1, 2, 0x0001_0001]);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteObject(mono), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn set_dibits_decodes_rgb565_and_rejects_overlapping_masks() {
        let bitmap = unsafe { CreateBitmap(3, 1, 1, 32, std::ptr::null()) };
        let mut header = [40u32, 3, 1, 0x0010_0001, 3, 8, 0, 0, 0, 0, 0xf800, 0x07e0, 0x001f];
        let row = [0xf800u16, 0x07e0, 0x001f, 0];
        assert_eq!(unsafe { SetDIBits(0, bitmap, 0, 1, row.as_ptr().cast(), header.as_ptr().cast(), 0) }, 1);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [0xffff0000, 0xff00ff00, 0xff0000ff]);
        header[11] = header[10];
        assert_eq!(unsafe { SetDIBits(0, bitmap, 0, 1, row.as_ptr().cast(), header.as_ptr().cast(), 0) }, 0);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn set_dibits_places_bottom_up_scan_lines_and_decodes_indexed_color() {
        let bitmap = unsafe { CreateBitmap(2, 3, 1, 32, std::ptr::null()) };
        let header = [40u32, 2, 3, 0x0004_0001, 0, 12, 0, 0, 2, 0, 0, 0xff0000];
        let line = [0x10u8, 0, 0, 0];
        assert_eq!(unsafe { SetDIBits(0, bitmap, 1, 1, line.as_ptr(), header.as_ptr().cast(), 0) }, 1);
        assert_eq!(bitmap_image(bitmap).unwrap().pixels, [
            0xff000000, 0xff000000, 0xffff0000, 0xff000000, 0xff000000, 0xff000000,
        ]);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn bitmap_bits_use_word_aligned_top_down_rows() {
        let header = [40u32, 2, 2, 0x0001_0001, 0, 8, 0, 0, 2, 0, 0, 0x00ff_ffff];
        let mut bits = std::ptr::null_mut();
        let bitmap = unsafe { CreateDIBSection(0, header.as_ptr().cast(), 0, &mut bits, 0, 0) };
        assert_ne!(bitmap, 0);
        let input = [0x80, 0, 0x40, 0];
        let mut output = [0xaau8; 5];
        unsafe {
            assert_eq!(GetBitmapBits(bitmap, 0, std::ptr::null_mut()), 4);
            assert_eq!(SetBitmapBits(bitmap, 4, input.as_ptr()), 4);
            assert_eq!(bits.read(), 0x40);
            assert_eq!(bits.add(4).read(), 0x80);
            assert_eq!(GetBitmapBits(bitmap, -1, output.as_mut_ptr()), 4);
        }
        assert_eq!(output, [0x80, 0, 0x40, 0, 0xaa]);
        assert_eq!(DeleteObject(bitmap), 1);
    }

    #[test]
    fn compatible_bitmap_inherits_memory_dc_format() {
        let dc = CreateCompatibleDC(0);
        let mono = create_compatible_bitmap(dc, 3, 2, false);
        let mut metadata = [0u32; 26];
        assert_eq!(unsafe { GetObjectW(mono, 104, metadata.as_mut_ptr().cast()) }, 32);
        assert_eq!(metadata[1..5], [3, 2, 2, 0x0001_0001]);
        assert_eq!(create_compatible_bitmap(dc, 0, 4, false), DEFAULT_BITMAP);
        let header = [40u32, 1, 1, 0x0001_0001, 0, 4, 0, 0, 2, 0, 0xff, 0xff0000];
        let mut bits = std::ptr::null_mut();
        let dib = unsafe { CreateDIBSection(dc, header.as_ptr().cast(), 0, &mut bits, 0, 0) };
        assert_eq!(SelectObject(dc, dib), DEFAULT_BITMAP);
        let clone = create_compatible_bitmap(dc, 5, 2, true);
        assert_eq!(unsafe { object32(clone, 84, metadata.as_mut_ptr().cast()) }, Some(84));
        assert_eq!(metadata[1..5], [5, 2, 4, 0x0001_0001]);
        assert_ne!(metadata[5], 0);
        assert_eq!(metadata[14], 2);
        assert_eq!(bitmap_image(clone).unwrap().pixels, [0xff00_00ff; 10]);
        assert_eq!(DeleteDC(dc), 1);
        for bitmap in [mono, dib, clone] {
            assert_eq!(DeleteObject(bitmap), 1);
        }
    }

    #[test]
    fn draw_icon_ex_blends_into_the_destination() {
        let address = crate::resolve_function("DrawIconEx").unwrap();
        let draw: extern "win64" fn(usize, i32, i32, usize, i32, i32, u32, usize, u32) -> i32 =
            unsafe { std::mem::transmute(address) };
        let dc = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(2, 1, 1, 32, std::ptr::null()) };
        let previous = SelectObject(dc, bitmap);
        assert_ne!(SetPixel(dc, 0, 0, 0xff0000), u32::MAX);
        assert_ne!(SetPixel(dc, 1, 0, 0x00ff00), u32::MAX);
        let icon = super::super::linux_imagelist::store_icon(2, 1, vec![0x80ff0000, 0]);
        let copy = super::super::CopyIcon(icon);
        assert_ne!(copy, 0);
        assert_ne!(copy, icon);
        assert_eq!(super::super::DestroyIcon(icon), 1);
        assert_eq!(draw(dc, 0, 0, copy, 0, 0, 0, 0, 3), 1);
        assert_eq!(GetPixel(dc, 0, 0), 0x7f0080);
        assert_eq!(GetPixel(dc, 1, 0), 0x00ff00);
        assert_eq!(super::super::DrawIcon(dc, 0, 0, copy), 1);
        assert_eq!(GetPixel(dc, 1, 0), 0x007f80);
        assert_eq!(super::super::DestroyIcon(copy), 1);
        assert_eq!(SelectObject(dc, previous), bitmap);
        assert_eq!(DeleteObject(bitmap), 1);
        assert_eq!(DeleteDC(dc), 1);
    }

    #[test]
    fn compatible_dc_draws_into_the_selected_bitmap() {
        use crate::user32::{CreateCompatibleBitmap, CreateSolidBrush, FillRect, GetDIBits};

        let dc = CreateCompatibleDC(0);
        let screen = desktop_dc([0, 0, 2, 3], true);
        let bitmap = CreateCompatibleBitmap(screen, 2, 2);
        assert_eq!(DeleteDC(screen), 1);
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
        let screen = desktop_dc([0, 0, 2, 3], true);
        let compatible = CreateCompatibleBitmap(screen, 2, 3);
        assert_eq!(DeleteDC(screen), 1);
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
            shutdown_block_reason: None,
            dpi_context: -1,
            message_activity: super::super::MESSAGE_ACTIVITY.with(std::sync::Arc::clone),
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
    fn monitor_power_subscription_delivers_initial_value_once() {
        use crate::user32::{SetWindowLongPtrW, linux_power_notifications as notifications};
        use std::sync::atomic::{AtomicU32, Ordering};
        static RECEIVED: AtomicU32 = AtomicU32::new(0);

        unsafe extern "win64" fn procedure(_: usize, msg: usize, wp: usize, lp: usize) -> usize {
            if msg == 0x0218 && wp == 0x8013 {
                let data = unsafe { (lp as *const [u32; 6]).read_unaligned() };
                if data[..5] == [0x02731015, 0x45264510, 0xa1e5e699, 0xea1abd7e, 4]
                    && data[5] <= 1
                {
                    RECEIVED.fetch_add(1, Ordering::Relaxed);
                }
            }
            0
        }

        let hwnd = usize::MAX - 87;
        add_test_window(hwnd);
        SetWindowLongPtrW(hwnd, -4, procedure as *const () as isize);
        let setting = 0xea1abd7ea1e5e699_4526451002731015;
        let handle = unsafe { notifications::RegisterPowerSettingNotification(hwnd, &setting, 0) };
        assert_ne!(handle, 0);
        notifications::pump();
        notifications::pump();
        assert_eq!(RECEIVED.load(Ordering::Relaxed), 1);
        assert_eq!(notifications::UnregisterPowerSettingNotification(handle), 1);
        assert_eq!(notifications::UnregisterPowerSettingNotification(handle), 0);
        crate::user32::DestroyWindow(hwnd);
    }

    #[test]
    fn window_shape_owns_the_region_and_layered_alpha_follows_the_style() {
        use crate::user32::{
            GetLayeredWindowAttributes, GetWindowRgn, SetLayeredWindowAttributes,
            SetWindowLongPtrW, SetWindowRgn, WS_EX_LAYERED,
        };

        let hwnd = usize::MAX - 86;
        add_test_window(hwnd);
        let bounds = [1i32, 2, 30, 40];
        let region = unsafe { CreateRectRgnIndirect(bounds.as_ptr().cast()) };
        let copy = unsafe { CreateRectRgnIndirect(bounds.as_ptr().cast()) };
        assert_eq!(SetWindowRgn(hwnd, region, 0), 1);
        assert_eq!(DeleteObject(region), 0);
        assert_eq!(GetWindowRgn(hwnd, copy), 2);
        assert_eq!(SetWindowRgn(hwnd, 0, 0), 1);
        assert_eq!(GetWindowRgn(hwnd, copy), 0);
        assert_eq!(DeleteObject(copy), 1);

        assert_eq!(SetLayeredWindowAttributes(hwnd, 0, 128, 2), 0);
        assert_eq!(SetWindowLongPtrW(hwnd, -20, WS_EX_LAYERED), 0);
        assert_eq!(SetLayeredWindowAttributes(hwnd, 0, 128, 2), 1);
        let (mut alpha, mut flags) = (0, 0);
        assert_eq!(unsafe {
            GetLayeredWindowAttributes(hwnd, std::ptr::null_mut(), &mut alpha, &mut flags)
        }, 1);
        assert_eq!((alpha, flags), (128, 2));
        let mut key = 0;
        assert_eq!(SetLayeredWindowAttributes(hwnd, 0x0000_00ff, 64, 3), 1);
        assert_eq!(unsafe {
            GetLayeredWindowAttributes(hwnd, &mut key, &mut alpha, &mut flags)
        }, 1);
        assert_eq!((key, alpha, flags), (0x0000_00ff, 64, 3));
        assert_eq!(SetWindowLongPtrW(hwnd, -20, 0), WS_EX_LAYERED);
        assert_eq!(unsafe {
            GetLayeredWindowAttributes(hwnd, std::ptr::null_mut(), &mut alpha, &mut flags)
        }, 0);
        WINDOWS.lock().unwrap().retain(|window| window.hwnd != hwnd);
    }

    #[test]
    fn bit_blt_reads_a_window_surface_into_a_memory_dc() {
        let hwnd = usize::MAX - 81;
        add_test_window(hwnd);
        let source = GetDC(hwnd);
        let dest = CreateCompatibleDC(0);
        let bitmap = unsafe { CreateBitmap(2, 2, 1, 32, std::ptr::null()) };
        assert_eq!(SelectObject(dest, bitmap), DEFAULT_BITMAP);
        assert_eq!(SetPixel(source, 0, 0, 0xff), 0xff);
        assert_eq!(SetPixel(source, 1, 0, 0xff00), 0xff00);
        assert_eq!(BitBlt(dest, 0, 0, 2, 1, source, -1, 0, 0x00cc_0020), 1);
        assert_eq!(GetPixel(dest, 0, 0), 0);
        assert_eq!(GetPixel(dest, 1, 0), 0xff);
        assert_eq!(BitBlt(source, 1, 0, 1, 1, source, 0, 0, 0x00cc_0020), 1);
        assert_eq!(GetPixel(source, 1, 0), 0xff);
        assert_eq!(ReleaseDC(hwnd, source), 1);
        assert_eq!(DeleteDC(dest), 1);
        assert_eq!(DeleteObject(bitmap), 1);
        WINDOWS.lock().unwrap().retain(|window| window.hwnd != hwnd);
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
    let mut state = saved.swap_remove(index);
    saved.truncate(index);
    if let Some(printer) = dc.printer {
        state.printer = Some(printer);
        state.clip = printer.bounds();
    }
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
    let visible = dc.visible_rectangles(dc.clip);
    let bounds = visible.iter().copied().reduce(|a, b| [
        a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3])
    ]).unwrap_or([0; 4]);
    unsafe { rect.write_unaligned(bounds) };
    (visible.len().min(2) + 1) as i32
}

pub extern "win64" fn SelectClipRgn(hdc: usize, region: usize) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let selected = if region == 0 {
        None
    } else {
        let Some(Object::Region(bounds)) = gdi.objects.get(&region) else {
            return 0;
        };
        Some(bounds.clone())
    };
    let Some(dc) = gdi.dcs.get_mut(&hdc) else {
        return 0;
    };
    dc.application_clip = selected;
    dc.excluded.clear();
    (dc.visible_rectangles(dc.clip).len().min(2) + 1) as i32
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

pub extern "win64" fn BeginPath(hdc: usize) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&hdc) else { return 0 };
    dc.path = Some((true, Vec::new()));
    1
}

pub extern "win64" fn EndPath(hdc: usize) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some((recording, _)) = gdi.dcs.get_mut(&hdc).and_then(|dc| dc.path.as_mut()) else { return 0 };
    i32::from(std::mem::replace(recording, false))
}

pub extern "win64" fn CloseFigure(hdc: usize) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some((true, path)) = gdi.dcs.get_mut(&hdc).and_then(|dc| dc.path.as_mut()) else { return 0 };
    if !path.is_empty() {
        path.push(mead_host::linux_canvas::PathElement::Close);
    }
    1
}

pub extern "win64" fn SetPolyFillMode(hdc: usize, mode: i32) -> i32 {
    if !matches!(mode, 1 | 2) { return 0; }
    gdi().lock().unwrap().dcs.get_mut(&hdc)
        .map_or(0, |dc| std::mem::replace(&mut dc.poly_fill_mode, mode))
}

pub unsafe extern "win64" fn PolyBezierTo(hdc: usize, points: *const [i32; 2], count: u32) -> i32 {
    use mead_host::linux_canvas::PathElement;
    if points.is_null() || count == 0 || count % 3 != 0 { return 0; }
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&hdc) else { return 0 };
    let start = dc.position;
    let mut standalone = Vec::new();
    let path = if let Some((true, path)) = dc.path.as_mut() { path } else { &mut standalone };
    if path.is_empty() {
        path.push(PathElement::Move(start));
    }
    for index in (0..count as usize).step_by(3) {
        let curve = unsafe { points.add(index).cast::<[[i32; 2]; 3]>().read_unaligned() };
        path.push(PathElement::Curve(curve));
        dc.position = curve[2];
    }
    drop(gdi);
    if standalone.is_empty() { 1 } else { render_path(hdc, standalone, false) }
}

fn render_path(hdc: usize, path: Vec<mead_host::linux_canvas::PathElement>, fill: bool) -> i32 {
    i32::from(with_canvas(hdc, true, |canvas, dc, gdi| {
        if fill {
            if let Some(Object::Brush(Some(color))) = gdi.objects.get(&dc.brush) {
                canvas.draw_path(&path, Some((*color, dc.poly_fill_mode == 2)), None);
            }
        } else if let Some(Object::Pen { style, color, width, extended }) = gdi.objects.get(&dc.pen) {
            if *style & 0xf != 5 {
                canvas.save();
                if let Some(pen) = extended {
                    configure_extended_stroke(canvas, *style, *width, pen);
                }
                canvas.draw_path(&path, None, Some((*color, *width)));
                canvas.restore();
            }
        }
        Some(())
    }).is_some())
}

fn finish_path(hdc: usize, fill: bool) -> i32 {
    let path = {
        let mut gdi = gdi().lock().unwrap();
        let Some(dc) = gdi.dcs.get_mut(&hdc) else { return 0 };
        if !matches!(dc.path, Some((false, _))) { return 0; }
        dc.path.take().unwrap().1
    };
    render_path(hdc, path, fill)
}

pub extern "win64" fn FillPath(hdc: usize) -> i32 { finish_path(hdc, true) }
pub extern "win64" fn StrokePath(hdc: usize) -> i32 { finish_path(hdc, false) }

fn rasterize_clip_path(
    path: &[mead_host::linux_canvas::PathElement], dc: &Dc,
) -> Option<Vec<Rect>> {
    use mead_host::linux_canvas::PathElement;
    let origin = dc.logical_offset();
    let points = path.iter().flat_map(|element| match element {
        PathElement::Move(point) | PathElement::Line(point) => std::slice::from_ref(point),
        PathElement::Curve(points) => points.as_slice(),
        PathElement::Close => &[],
    });
    // The transformed Bezier control points bound the curve in device space.
    let bounds = points.map(|&point| {
        let [x, y] = dc.world_point(point);
        let x = x + f64::from(origin[0]);
        let y = y + f64::from(origin[1]);
        [x.floor() as i32, y.floor() as i32, x.ceil() as i32, y.ceil() as i32]
    }).reduce(|a, b| [
        a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3]),
    ]);
    let Some([left, top, right, bottom]) = bounds
        .and_then(|bounds| intersection(bounds, dc.clip))
    else {
        return Some(Vec::new());
    };
    let width = right.abs_diff(left);
    let height = bottom.abs_diff(top);
    let count = pixel_count((width, height))?;
    let mut pixels = Vec::new();
    pixels.try_reserve_exact(count).ok()?;
    pixels.resize(count, 0);
    {
        let canvas = Canvas::new(&mut pixels, width, height)?;
        canvas.disable_antialiasing();
        canvas.translate(origin[0].saturating_sub(left), origin[1].saturating_sub(top));
        if dc.world_transform != IDENTITY_TRANSFORM {
            canvas.transform(dc.world_transform);
        }
        canvas.draw_path(path, Some((0xffffff, dc.poly_fill_mode == 2)), None);
    }
    let mut rectangles: Vec<Rect> = Vec::new();
    let mut previous_band = 0;
    let mut spans = Vec::new();
    for (row, pixels) in pixels.chunks_exact(width as usize).enumerate() {
        let y = top + row as i32;
        spans.clear();
        let mut x = left;
        for run in pixels.chunk_by(|a, b| (*a & 0xffffff != 0) == (*b & 0xffffff != 0)) {
            let end = x + run.len() as i32;
            if run[0] & 0xffffff != 0 {
                spans.push((x, end));
            }
            x = end;
        }
        append_region_band(&mut rectangles, &mut previous_band, y, y + 1, &spans);
    }
    Some(rectangles)
}

pub extern "win64" fn SelectClipPath(hdc: usize, mode: i32) -> i32 {
    if !(1..=5).contains(&mode) {
        super::rt::set_guest_last_error(87);
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(dc) = gdi.dcs.get_mut(&hdc) else {
        super::rt::set_guest_last_error(6);
        return 0;
    };
    let Some((false, path)) = dc.path.as_ref() else {
        super::rt::set_guest_last_error(1003); // ERROR_CAN_NOT_COMPLETE
        return 0;
    };
    let Some(path_region) = rasterize_clip_path(path, dc) else {
        super::rt::set_guest_last_error(8);
        return 0;
    };
    let selected = if mode == 5 {
        path_region
    } else {
        combine_regions(&dc.visible_rectangles(dc.clip), &path_region, mode)
    };
    dc.application_clip = Some(selected);
    dc.excluded.clear();
    dc.path = None;
    1
}

fn region_bounds(rectangles: &[Rect]) -> Rect {
    rectangles.iter().copied().reduce(|a, b| [
        a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3]),
    ]).unwrap_or_default()
}

fn append_region_band(
    rectangles: &mut Vec<Rect>, previous_band: &mut usize, top: i32, bottom: i32, spans: &[(i32, i32)],
) {
    let previous = &mut rectangles[*previous_band..];
    if previous.len() == spans.len() && previous.iter().zip(spans)
        .all(|(rect, &(left, right))| rect[0] == left && rect[2] == right && rect[3] == top)
    {
        for rect in previous {
            rect[3] = bottom;
        }
    } else {
        *previous_band = rectangles.len();
        rectangles.extend(spans.iter().map(|&(left, right)| [left, top, right, bottom]));
    }
}

fn combine_regions(left: &[Rect], right: &[Rect], mode: i32) -> Vec<Rect> {
    let mut y_edges: Vec<_> = left.iter().chain(right).flat_map(|rect| [rect[1], rect[3]]).collect();
    y_edges.sort_unstable();
    y_edges.dedup();
    let mut result: Vec<Rect> = Vec::new();
    let mut previous_band = 0;
    let mut edges = Vec::new();
    let mut spans = Vec::new();
    for band in y_edges.windows(2) {
        let [top, bottom] = [band[0], band[1]];
        edges.clear();
        spans.clear();
        for (side, rectangles) in [left, right].into_iter().enumerate() {
            for &[x1, y1, x2, y2] in rectangles {
                if y1 <= top && y2 >= bottom {
                    edges.extend([(x1, side, 1), (x2, side, -1)]);
                }
            }
        }
        edges.sort_unstable();
        let mut active = [0, 0];
        let mut span_start = None;
        for changes in edges.chunk_by(|a, b| a.0 == b.0) {
            let x = changes[0].0;
            for &(_, side, delta) in changes {
                active[side] += delta;
            }
            let [a, b] = active.map(|count| count != 0);
            let inside = match mode {
                1 => a && b,
                2 => a || b,
                3 => a != b,
                4 => a && !b,
                _ => unreachable!(),
            };
            if inside {
                span_start.get_or_insert(x);
            } else if let Some(start) = span_start.take() {
                spans.push((start, x));
            }
        }
        append_region_band(&mut result, &mut previous_band, top, bottom, &spans);
    }
    result
}

pub extern "win64" fn CombineRgn(destination: usize, first: usize, second: usize, mode: i32) -> i32 {
    if !(1..=5).contains(&mode) {
        super::rt::set_guest_last_error(87);
        return 0;
    }
    let mut gdi = gdi().lock().unwrap();
    let result = match (gdi.objects.get(&first), gdi.objects.get(&second), mode) {
        (Some(Object::Region(left)), _, 5) => left.clone(),
        (Some(Object::Region(left)), Some(Object::Region(right)), _) => combine_regions(left, right, mode),
        _ => return 0,
    };
    let Some(Object::Region(output)) = gdi.objects.get_mut(&destination) else { return 0 };
    let complexity = (result.len().min(2) + 1) as i32;
    *output = result;
    complexity
}

pub extern "win64" fn OffsetRgn(handle: usize, x: i32, y: i32) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Region(bounds)) = gdi.objects.get_mut(&handle) else {
        return 0;
    };
    let moved: Option<Vec<_>> = bounds.iter().map(|&[left, top, right, bottom]| {
        Some([left.checked_add(x)?, top.checked_add(y)?, right.checked_add(x)?, bottom.checked_add(y)?])
    }).collect();
    let Some(moved) = moved else { return 0 };
    *bounds = moved;
    (bounds.len().min(2) + 1) as i32
}

pub unsafe extern "win64" fn GetRegionData(handle: usize, size: u32, output: *mut u8) -> u32 {
    let gdi = gdi().lock().unwrap();
    let Some(Object::Region(bounds)) = gdi.objects.get(&handle) else {
        return 0;
    };
    const HEADER: u32 = 32;
    const RECT: u32 = 16;
    let count = bounds.len() as u32;
    let required = HEADER + count * RECT;
    if output.is_null() {
        return required;
    }
    if size < required {
        return 0;
    }
    unsafe {
        output.cast::<[u32; 4]>().write_unaligned([HEADER, 1, count, count * RECT]);
        output.add(16).cast::<Rect>().write_unaligned(region_bounds(bounds));
        for (index, &rect) in bounds.iter().enumerate() {
            output.add(32 + index * 16).cast::<Rect>().write_unaligned(rect);
        }
    }
    required
}

pub(super) fn region_rectangles(handle: usize) -> Option<Vec<Rect>> {
    match gdi().lock().unwrap().objects.get(&handle) {
        Some(Object::Region(rectangles)) => Some(rectangles.clone()),
        _ => None,
    }
}

pub(super) fn with_window_region(
    handle: usize,
    apply: impl FnOnce(Option<Option<Rect>>) -> bool,
) -> Result<(), u32> {
    if handle == 0 {
        return if apply(None) { Ok(()) } else { Err(50) };
    }
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Region(bounds)) = gdi.objects.get(&handle) else {
        return Err(6);
    };
    if bounds.len() > 1 || !apply(Some(bounds.first().copied())) {
        return Err(50);
    }
    gdi.objects.remove(&handle);
    Ok(())
}

pub(super) fn copy_window_region(handle: usize, bounds: Option<Rect>) -> i32 {
    let mut gdi = gdi().lock().unwrap();
    let Some(Object::Region(destination)) = gdi.objects.get_mut(&handle) else {
        return 0;
    };
    *destination = bounds.into_iter().collect();
    if bounds.is_some() { 2 } else { 1 }
}

pub(crate) unsafe extern "win64" fn CreateRectRgnIndirect(rect: *const u8) -> usize {
    let Some(rect) = (unsafe { read_rect(rect) }) else {
        return 0;
    };
    let [x1, y1, x2, y2] = rect;
    let bounds = (x1 != x2 && y1 != y2).then_some([x1.min(x2), y1.min(y2), x1.max(x2), y1.max(y2)]);
    create_object(Object::Region(bounds.into_iter().collect()))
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
    *output = damage.then_some(rect).into_iter().collect();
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
    if depth == 1 {
        let Some(bitmap) = Bitmap::monochrome(width, height) else {
            return 0;
        };
        if let (false, Some(dib)) = (bits.is_null(), &bitmap.packed) {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bits, dib.bits.base() as *mut u8, dib.stride * height as usize,
                );
            }
        }
        return create_object(Object::Bitmap(bitmap));
    }
    let Some(bitmap) = Bitmap::new(width, -height) else {
        return 0;
    };
    if !bits.is_null() {
        let stride = (width as usize * depth as usize).div_ceil(16) * 2;
        for y in 0..height as usize {
            let row = unsafe { bits.add(y * stride) };
            for (x, pixel) in bitmap.row(y).iter().enumerate() {
                let color = unsafe { row.add(x * 4).cast::<u32>().read_unaligned() };
                unsafe { pixel.get().write(color) };
            }
        }
    }
    create_object(Object::Bitmap(bitmap))
}

/// # Safety
/// The bitmap info and supplied band of scan lines must be readable.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn SetDIBitsToDevice(
    dc: usize, x: i32, y: i32, width: u32, height: u32,
    source_x: i32, source_y: i32, start: u32, lines: u32,
    bits: *const u8, info: *const u8, usage: u32,
) -> i32 {
    if width == 0 || height == 0 || lines == 0 || bits.is_null() || info.is_null() {
        return 0;
    }
    let read = |offset| unsafe { info.add(offset).cast::<u32>().read_unaligned() };
    let (bitmap_width, signed_height) = match read(0) {
        12 => {
            let dimensions = read(4);
            ((dimensions & 0xffff) as i32, (dimensions >> 16) as i32)
        }
        40.. if matches!(read(16), 0 | 3) => (read(4) as i32, read(8) as i32),
        _ => return 0,
    };
    let Some(bitmap_height) = signed_height.checked_abs() else { return 0 };
    if bitmap_width <= 0 || bitmap_height == 0 {
        return 0;
    }
    let rows = lines.min((bitmap_height as u32).saturating_sub(start));
    if rows == 0 {
        return 0;
    }

    let band_top = i64::from(bitmap_height) - i64::from(start) - i64::from(rows);
    let requested_left = i64::from(source_x);
    let requested_top = i64::from(bitmap_height) - i64::from(source_y) - i64::from(height);
    let left = requested_left.max(0);
    let top = requested_top.max(band_top);
    let right = (requested_left + i64::from(width)).min(i64::from(bitmap_width));
    let bottom = (requested_top + i64::from(height)).min(band_top + i64::from(rows));
    if left >= right || top >= bottom {
        return 0;
    }
    let origin = {
        let gdi = gdi().lock().unwrap();
        let Some(destination) = gdi.dcs.get(&dc) else { return 0 };
        destination.logical_offset()
    };
    let Ok(dest_x) = i32::try_from(i64::from(x) + i64::from(origin[0]) + left - requested_left) else {
        return 0;
    };
    let Ok(dest_y) = i32::try_from(i64::from(y) + i64::from(origin[1]) + top - requested_top) else {
        return 0;
    };
    let bitmap = unsafe { CreateBitmap(bitmap_width, bitmap_height, 1, 32, std::ptr::null()) };
    if bitmap == 0 {
        return 0;
    }
    let mut copied = false;
    if unsafe { SetDIBits(dc, bitmap, start, rows, bits, info, usage) } != 0 {
        let source_dc = create_compatible_dc(dc);
        if select_object(source_dc, bitmap).is_some_and(|previous| previous != 0) {
            copied = bit_blt(dc, dest_x, dest_y, (right - left) as i32, (bottom - top) as i32,
                source_dc, left as i32, top as i32, 0x00cc_0020).is_some();
        }
        delete_dc(source_dc);
    }
    delete_object(bitmap);
    if !copied {
        return 0;
    }
    let skipped = if signed_height > 0 { (requested_top - band_top).max(0) as u32 } else { 0 };
    rows.saturating_sub(skipped) as i32
}

/// # Safety
/// The input bitmap header, its color table, and the bitmap data must be readable.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn StretchDIBits(
    dc: usize, x: i32, y: i32, width: i32, height: i32,
    source_x: i32, source_y: i32, source_width: i32, source_height: i32,
    bits: *const u8, info: *const u8, usage: u32, rop: u32,
) -> i32 {
    if let Some(lines) = unsafe {
        super::linux_metafile::record_dib(dc, [x, y, width, height],
            [source_x, source_y, source_width, source_height], bits, info, usage, rop)
    } {
        return lines;
    }
    if info.is_null() || bits.is_null() {
        return 0;
    }
    let flip_x = (width < 0) != (source_width < 0);
    let flip_y = (height < 0) != (source_height < 0);
    let Some((x, width)) = normalize_stretch_axis(x, width) else { return 0 };
    let Some((y, height)) = normalize_stretch_axis(y, height) else { return 0 };
    let Some((source_x, source_width)) = normalize_stretch_axis(source_x, source_width) else { return 0 };
    let Some((source_y, source_height)) = normalize_stretch_axis(source_y, source_height) else { return 0 };
    if source_x < 0 || source_y < 0 {
        return 0;
    }
    let read = |offset| unsafe { info.add(offset).cast::<u32>().read_unaligned() };
    let (bitmap_width, signed_height) = match read(0) {
        12 => {
            let dimensions = read(4);
            ((dimensions & 0xffff) as i32, (dimensions >> 16) as i32)
        }
        40.. => (read(4) as i32, read(8) as i32),
        _ => return 0,
    };
    let Some(bitmap_height) = signed_height.checked_abs() else {
        return 0;
    };
    if source_x.saturating_add(source_width) > bitmap_width
        || source_y.saturating_add(source_height) > bitmap_height
    {
        return 0;
    }
    let bitmap = unsafe { CreateBitmap(bitmap_width, bitmap_height, 1, 32, std::ptr::null()) };
    if bitmap == 0 {
        return 0;
    }
    let lines = unsafe { SetDIBits(dc, bitmap, 0, bitmap_height as u32, bits, info, usage) };
    let result = if lines != 0 {
        let top = if signed_height > 0 { bitmap_height - source_y - source_height } else { source_y };
        let source_dc = create_compatible_dc(dc);
        let copied = if source_dc != 0 && select_object(source_dc, bitmap).is_some_and(|old| old != 0) {
            stretch_raster(dc, [x, y, width, height], source_dc,
                [source_x, top, source_width, source_height], [flip_x, flip_y], rop)
        } else {
            0
        };
        delete_dc(source_dc);
        if copied != 0 { source_height } else { 0 }
    } else {
        0
    };
    delete_object(bitmap);
    result
}

fn normalize_stretch_axis(origin: i32, extent: i32) -> Option<(i32, i32)> {
    let size = extent.checked_abs()?;
    if size == 0 {
        return None;
    }
    let origin = if extent < 0 { origin.checked_add(extent + 1)? } else { origin };
    origin.checked_add(size)?;
    Some((origin, size))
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
    let flip = [(width < 0) != (sw < 0), (height < 0) != (sh < 0)];
    let Some((x, width)) = normalize_stretch_axis(x, width) else { return 0 };
    let Some((y, height)) = normalize_stretch_axis(y, height) else { return 0 };
    let Some((sx, sw)) = normalize_stretch_axis(sx, sw) else { return 0 };
    let Some((sy, sh)) = normalize_stretch_axis(sy, sh) else { return 0 };
    stretch_raster(dest, [x, y, width, height], src, [sx, sy, sw, sh], flip, rop)
}

fn stretch_raster(
    dest: usize, [x, y, width, height]: [i32; 4],
    src: usize, [sx, sy, sw, sh]: [i32; 4], flip: [bool; 2], rop: u32,
) -> i32 {
    const SRCCOPY: u32 = 0x00cc_0020;
    if rop == SRCCOPY && (width, height) == (sw, sh) && flip == [false; 2] {
        return i32::from(bit_blt(dest, x, y, width, height, src, sx, sy, rop).is_some());
    }
    let code = (rop >> 16) as u8;
    stretch_pixels(dest, [x, y, width, height], src, [sx, sy, sw, sh], flip, Some(code),
        |source, old, brush| raster_pixel(code, source, old, brush))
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
    stretch_pixels(dest, [x, y, width, height], src, [sx, sy, sw, sh], [false; 2], None, |pixel, old, _| {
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
    })
}

fn raster_pattern(gdi: &Gdi, dc: &Dc, code: u8) -> Option<u32> {
    if code & 15 == code >> 4 {
        return Some(0);
    }
    match gdi.objects.get(&dc.brush) {
        Some(Object::Brush(Some(color))) => Some(*color),
        _ => None,
    }
}

fn raster_pixel(code: u8, source: u32, dest: u32, pattern: u32) -> u32 {
    let apply = |table: u8| {
        let mut result = 0;
        for (index, bits) in [!source & !dest, !source & dest, source & !dest, source & dest]
            .into_iter().enumerate()
        {
            if table & (1 << index) != 0 {
                result |= bits;
            }
        }
        result
    };
    (!pattern & apply(code & 15)) | (pattern & apply(code >> 4))
}

fn stretch_pixels(
    dest: usize, [x, y, width, height]: [i32; 4],
    src: usize, [sx, sy, sw, sh]: [i32; 4],
    [flip_x, flip_y]: [bool; 2], raster: Option<u8>, combine: impl Fn(u32, u32, u32) -> u32,
) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let gdi = gdi().lock().unwrap();
    let (Some(dest), Some(src)) = (gdi.dcs.get(&dest), gdi.dcs.get(&src)) else {
        return 0;
    };
    let Some(Object::Bitmap(source)) = gdi.objects.get(&src.bitmap) else {
        return 0;
    };
    let mut x = x;
    let mut sx = sx;
    let mut flip_x = flip_x;
    if dest.rtl() {
        let Some(width_in_pixels) = layout_width(dest, &gdi, &windows) else { return 0 };
        x = dest.layout_x(x, width, width_in_pixels);
    }
    if src.rtl() {
        sx = src.layout_x(sx, sw, source.width as i32);
    }
    if dest.layout & 8 == 0 {
        flip_x ^= dest.rtl() != src.rtl();
    }
    if sx < 0
        || sy < 0
        || sx.saturating_add(sw) > source.width as i32
        || sy.saturating_add(sh) > source.height as i32
        || (dest.hwnd == 0 && src.bitmap == dest.bitmap)
    {
        return 0;
    }
    let pattern = match raster {
        Some(code) => {
            let Some(pattern) = raster_pattern(&gdi, dest, code) else { return 1 };
            pattern
        }
        None => 0,
    };
    source.refresh_packed_pixels();
    let blend_pixel = |column: i32, row: i32, old: u32| {
        let column = (i64::from(column) * i64::from(sw) / i64::from(width)) as i32;
        let row = (i64::from(row) * i64::from(sh) / i64::from(height)) as i32;
        let source_x = sx + if flip_x { sw - 1 - column } else { column };
        let source_y = sy + if flip_y { sh - 1 - row } else { row };
        let pixel = unsafe { source.row(source_y as usize)[source_x as usize].get().read() };
        combine(pixel, old, pattern)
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

#[test]
fn rtl_layout_reflects_bitmap_position_and_respects_orientation_flag() {
    let source = create_compatible_dc(0);
    let dest = create_compatible_dc(0);
    let input = image_list_bitmap(2, 1, &[0xffff_0000, 0xff00_00ff]).unwrap();
    let output = image_list_bitmap(4, 1, &[0xff00_0000; 4]).unwrap();
    assert_ne!(select_object(source, input), Some(0));
    assert_ne!(select_object(dest, output), Some(0));
    assert_eq!(SetLayout(dest, 1), 0);
    assert_eq!(GetLayout(dest), 1);
    assert!(bit_blt(dest, 0, 0, 2, 1, source, 0, 0, 0x00cc_0020).is_some());
    assert_eq!(&bitmap_image(output).unwrap().pixels[2..], &[0xff00_00ff, 0xffff_0000]);
    assert_eq!(SetLayout(dest, 9), 1);
    assert!(bit_blt(dest, 0, 0, 2, 1, source, 0, 0, 0x00cc_0020).is_some());
    assert_eq!(&bitmap_image(output).unwrap().pixels[2..], &[0xffff_0000, 0xff00_00ff]);
    assert_eq!(SetPixelV(dest, 0, 0, 0x0000_ff00), 1);
    assert_eq!(bitmap_image(output).unwrap().pixels[3] & 0x00ff_ffff, 0x0000_ff00);
    assert!(delete_dc(source));
    assert!(delete_dc(dest));
    release_image_list_bitmap(input);
    release_image_list_bitmap(output);
}
