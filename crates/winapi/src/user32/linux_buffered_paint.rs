//! UxTheme buffered paint backed by GDI memory DCs.
use super::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, SelectObject,
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    ptr,
};

const INVALID: i32 = 0x8007_0057u32 as i32;
const FAIL: i32 = 0x8000_4005u32 as i32;

struct Buffer {
    target: usize,
    dc: usize,
    bitmap: usize,
    rect: [i32; 4],
    pixels: *mut u8,
    format: u32,
    blend: Option<u32>,
    exclude: [i32; 4],
}

impl Drop for Buffer {
    fn drop(&mut self) {
        DeleteDC(self.dc);
        DeleteObject(self.bitmap);
    }
}

thread_local! {
    static INITIALIZED: Cell<u32> = const { Cell::new(0) };
    static BUFFERS: RefCell<HashMap<usize, Buffer>> = RefCell::new(HashMap::new());
}

pub extern "win64" fn BufferedPaintInit() -> i32 {
    INITIALIZED.with(|depth| depth.set(depth.get().saturating_add(1)));
    0
}

pub extern "win64" fn BufferedPaintUnInit() -> i32 {
    INITIALIZED.with(|depth| {
        let remaining = depth.get().saturating_sub(1);
        depth.set(remaining);
        if remaining == 0 {
            BUFFERS.with(|buffers| buffers.borrow_mut().clear());
            PENDING.with(|pending| pending.borrow_mut().clear());
            ACTIVE.with(|active| active.borrow_mut().clear());
        }
    });
    0
}

pub unsafe extern "win64" fn BeginBufferedPaint(
    target: usize,
    rect: *const [i32; 4],
    format: u32,
    params: *const u8,
    output: *mut usize,
) -> usize {
    if output.is_null() {
        return 0;
    }
    let handle = unsafe { begin(target, rect, format, params, false) };
    unsafe { output.write_unaligned(handle) };
    handle
}

pub unsafe fn begin_buffered_paint32(
    target: usize,
    rect: *const [i32; 4],
    format: u32,
    params: *const u8,
    output: *mut u32,
) -> usize {
    if output.is_null() {
        return 0;
    }
    let handle = unsafe { begin(target, rect, format, params, true) };
    unsafe { output.write_unaligned(handle as u32) };
    handle
}

unsafe fn begin(
    target: usize,
    rect: *const [i32; 4],
    format: u32,
    params: *const u8,
    x86: bool,
) -> usize {
    if rect.is_null() || target == 0 || format > 3 {
        return 0;
    }
    let mut blend = None;
    let mut exclude = [0; 4];
    let mut no_clip = false;
    if !params.is_null() {
        let expected = if x86 { 16 } else { 24 };
        let size = unsafe { params.cast::<u32>().read_unaligned() };
        if size != expected {
            return 0;
        }
        let flags = unsafe { params.add(4).cast::<u32>().read_unaligned() };
        let [exclude_ptr, blend_ptr] = if x86 {
            unsafe {
                params
                    .add(8)
                    .cast::<[u32; 2]>()
                    .read_unaligned()
                    .map(|value| value as usize)
            }
        } else {
            unsafe { params.add(8).cast::<[usize; 2]>().read_unaligned() }
        };
        if flags & !3 != 0 {
            return 0;
        }
        no_clip = flags & 2 != 0;
        if exclude_ptr != 0 {
            exclude = unsafe { (exclude_ptr as *const [i32; 4]).read_unaligned() };
        }
        if blend_ptr != 0 {
            let value = unsafe { (blend_ptr as *const u32).read_unaligned() };
            let [operation, flags, _, alpha] = value.to_le_bytes();
            if operation != 0 || flags != 0 || alpha > 1 || (alpha == 1 && format == 3) {
                return 0;
            }
            blend = Some(value);
        }
    }
    let rect = unsafe { rect.read_unaligned() };
    let [left, top, right, bottom] = rect;
    let (Some(width), Some(height)) = (right.checked_sub(left), bottom.checked_sub(top)) else {
        return 0;
    };
    if width <= 0 || height <= 0 || super::linux_gdi::origin(target, 0, None).is_none() {
        return 0;
    }
    let dc = CreateCompatibleDC(target);
    if dc == 0 {
        return 0;
    }
    let mut pixels = ptr::null_mut();
    let bitmap = if format == 0 {
        CreateCompatibleBitmap(target, width, height)
    } else {
        let mut header = [0u8; 48];
        header[..4].copy_from_slice(&40u32.to_le_bytes());
        header[4..8].copy_from_slice(&width.to_le_bytes());
        let signed_height = if format == 1 { height } else { -height };
        header[8..12].copy_from_slice(&signed_height.to_le_bytes());
        header[12..14].copy_from_slice(&1u16.to_le_bytes());
        let bits = if format == 3 { 1u16 } else { 32 };
        header[14..16].copy_from_slice(&bits.to_le_bytes());
        header[44..48].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
        unsafe { super::linux_gdi::create_dib_section(header.as_ptr(), 0, &mut pixels, 0, 0, x86) }
    };
    if bitmap == 0 {
        DeleteDC(dc);
        return 0;
    }
    SelectObject(dc, bitmap);
    super::linux_gdi::origin(dc, 0, Some([left, top]));
    if !no_clip && super::linux_gdi::inherit_buffer_clip(target, dc, rect).is_none() {
        DeleteDC(dc);
        DeleteObject(bitmap);
        return 0;
    }
    let [x0, y0, x1, y1] = exclude;
    if x0 < x1 && y0 < y1 {
        super::linux_gdi::ExcludeClipRect(
            dc,
            x0.saturating_sub(left),
            y0.saturating_sub(top),
            x1.saturating_sub(left),
            y1.saturating_sub(top),
        );
    }
    BUFFERS.with(|buffers| {
        buffers.borrow_mut().insert(
            dc,
            Buffer {
                target,
                dc,
                bitmap,
                rect,
                pixels,
                format,
                blend,
                exclude,
            },
        )
    });
    dc
}

pub extern "win64" fn EndBufferedPaint(handle: usize, update: i32) -> i32 {
    let Some(buffer) = BUFFERS.with(|buffers| buffers.borrow_mut().remove(&handle)) else {
        return INVALID;
    };
    if update == 0 {
        return 0;
    }
    commit_buffer(&buffer, buffer.target, buffer.blend)
}

fn commit_buffer(buffer: &Buffer, target: usize, blend: Option<u32>) -> i32 {
    let Some(([origin_x, origin_y], visible)) =
        super::linux_gdi::buffered_destination(target, buffer.rect, buffer.exclude)
    else {
        return FAIL;
    };
    for [left, top, right, bottom] in visible {
        let width = right - left;
        let height = bottom - top;
        let sx = left - origin_x;
        let sy = top - origin_y;
        let result = if let Some(blend) = blend {
            super::linux_gdi::GdiAlphaBlend(
                target, left, top, width, height, buffer.dc, sx, sy, width, height, blend,
            )
        } else {
            BitBlt(
                target,
                left,
                top,
                width,
                height,
                buffer.dc,
                sx,
                sy,
                0x00cc_0020,
            )
        };
        if result == 0 {
            return FAIL;
        }
    }
    0
}

pub extern "win64" fn GetBufferedPaintDC(handle: usize) -> usize {
    BUFFERS.with(|buffers| buffers.borrow().get(&handle).map_or(0, |buffer| buffer.dc))
}

pub extern "win64" fn GetBufferedPaintTargetDC(handle: usize) -> usize {
    BUFFERS.with(|buffers| {
        buffers
            .borrow()
            .get(&handle)
            .map_or(0, |buffer| buffer.target)
    })
}

pub unsafe extern "win64" fn GetBufferedPaintTargetRect(handle: usize, out: *mut [i32; 4]) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    BUFFERS.with(|buffers| {
        let buffers = buffers.borrow();
        let Some(buffer) = buffers.get(&handle) else {
            return INVALID;
        };
        unsafe { out.write_unaligned(buffer.rect) };
        0
    })
}

fn buffer_bits(handle: usize) -> Option<(*mut u8, i32)> {
    BUFFERS.with(|buffers| {
        let buffers = buffers.borrow();
        let buffer = buffers.get(&handle)?;
        if buffer.pixels.is_null() {
            return None;
        }
        let width = buffer.rect[2] - buffer.rect[0];
        let stride = if buffer.format == 3 {
            ((i64::from(width) + 31) & !31) as i32
        } else {
            width
        };
        Some((buffer.pixels, stride))
    })
}

pub unsafe extern "win64" fn GetBufferedPaintBits(
    handle: usize,
    out: *mut *mut u8,
    stride: *mut i32,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(ptr::null_mut()) };
    }
    if !stride.is_null() {
        unsafe { stride.write_unaligned(0) };
    }
    if out.is_null() || stride.is_null() {
        return INVALID;
    }
    let Some((pixels, width)) = buffer_bits(handle) else {
        return FAIL;
    };
    unsafe {
        out.write_unaligned(pixels);
        stride.write_unaligned(width);
    }
    0
}

pub unsafe fn get_buffered_paint_bits32(handle: usize, out: *mut u32, stride: *mut i32) -> i32 {
    let mut pixels = ptr::null_mut();
    let native_out = if out.is_null() {
        ptr::null_mut()
    } else {
        &mut pixels
    };
    let status = unsafe { GetBufferedPaintBits(handle, native_out, stride) };
    if !out.is_null() {
        let Ok(address) = u32::try_from(pixels as usize) else {
            unsafe {
                out.write_unaligned(0);
                stride.write_unaligned(0);
            }
            return FAIL;
        };
        unsafe { out.write_unaligned(address) };
    }
    status
}

unsafe fn edit_pixels(handle: usize, rect: *const [i32; 4], alpha: Option<u8>) -> i32 {
    BUFFERS.with(|buffers| {
        let buffers = buffers.borrow();
        let Some(buffer) = buffers.get(&handle) else {
            return INVALID;
        };
        if buffer.pixels.is_null() || (buffer.format == 3 && alpha.is_some()) {
            return FAIL;
        }
        let [left, top, right, bottom] = buffer.rect;
        let [x0, y0, x1, y1] = if rect.is_null() {
            buffer.rect
        } else {
            unsafe { rect.read_unaligned() }
        };
        let width = (right - left) as usize;
        if buffer.format == 3 {
            let stride = width.div_ceil(32) * 4;
            for y in y0.max(top)..y1.min(bottom) {
                let row = unsafe { buffer.pixels.add((y - top) as usize * stride) };
                for x in x0.max(left)..x1.min(right) {
                    let column = (x - left) as usize;
                    let byte = unsafe { row.add(column / 8) };
                    unsafe { byte.write(byte.read() & !(0x80 >> (column % 8))) };
                }
            }
            return 0;
        }
        for y in y0.max(top)..y1.min(bottom) {
            let row = if buffer.format == 1 {
                bottom - 1 - y
            } else {
                y - top
            };
            for x in x0.max(left)..x1.min(right) {
                let pixel = unsafe {
                    buffer
                        .pixels
                        .cast::<u32>()
                        .add(row as usize * width + (x - left) as usize)
                };
                let value = if let Some(alpha) = alpha {
                    (unsafe { pixel.read() } & 0x00ff_ffff) | (u32::from(alpha) << 24)
                } else {
                    0
                };
                unsafe { pixel.write(value) };
            }
        }
        0
    })
}

#[test]
fn buffered_paint_monochrome_clear_respects_packed_rows() {
    unsafe {
        let target = CreateCompatibleDC(0);
        let mut dc = 0;
        let paint = BeginBufferedPaint(target, &[4, 5, 17, 7], 3, ptr::null(), &mut dc);
        assert_ne!(paint, 0);
        let mut pixels = ptr::null_mut();
        let mut stride = 0;
        assert_eq!(GetBufferedPaintBits(paint, &mut pixels, &mut stride), 0);
        assert_eq!(stride, 32);
        pixels.write_bytes(0xff, 8);
        assert_eq!(BufferedPaintClear(paint, &[11, 6, 15, 7]), 0);
        assert_eq!(
            std::slice::from_raw_parts(pixels, 8),
            &[255, 255, 255, 255, 254, 31, 255, 255]
        );
        assert_eq!(EndBufferedPaint(paint, 0), 0);
        DeleteDC(target);
    }
}

pub unsafe extern "win64" fn BufferedPaintClear(handle: usize, rect: *const [i32; 4]) -> i32 {
    unsafe { edit_pixels(handle, rect, None) }
}

pub unsafe extern "win64" fn BufferedPaintSetAlpha(
    handle: usize,
    rect: *const [i32; 4],
    alpha: u8,
) -> i32 {
    unsafe { edit_pixels(handle, rect, Some(alpha)) }
}

#[test]
fn buffered_paint_commits_at_target_origin_and_can_discard() {
    unsafe {
        let target = CreateCompatibleDC(0);
        assert_ne!(target, 0);
        let mut info = [0u32; 10];
        info[..4].copy_from_slice(&[40, 8, (-8i32) as u32, 0x0020_0001]);
        let mut pixels = ptr::null_mut();
        let bitmap = super::CreateDIBSection(target, info.as_ptr().cast(), 0, &mut pixels, 0, 0);
        assert_ne!(bitmap, 0);
        SelectObject(target, bitmap);
        assert_eq!(BufferedPaintInit(), 0);
        let rect = [2, 3, 5, 6];
        let mut dc = 0;
        let paint = BeginBufferedPaint(target, &rect, 2, ptr::null(), &mut dc);
        assert_ne!(paint, 0);
        assert_eq!(GetBufferedPaintDC(paint), dc);
        assert_eq!(GetBufferedPaintTargetDC(paint), target);
        let mut bounds = [0; 4];
        assert_eq!(GetBufferedPaintTargetRect(paint, &mut bounds), 0);
        assert_eq!(bounds, rect);
        let brush = super::CreateSolidBrush(0x0000_00ff);
        assert_eq!(super::FillRect(dc, rect.as_ptr().cast(), brush), 1);
        let mut source = ptr::null_mut();
        let mut stride = 0;
        assert_eq!(GetBufferedPaintBits(paint, &mut source, &mut stride), 0);
        assert_eq!(stride, 3);
        assert_eq!(BufferedPaintSetAlpha(paint, ptr::null(), 0x80), 0);
        assert_eq!(source.cast::<u32>().read(), 0x80ff_0000);
        assert_eq!(BufferedPaintClear(paint, [3, 4, 4, 5].as_ptr().cast()), 0);
        assert_eq!(source.cast::<u32>().add(4).read(), 0);
        assert_eq!(EndBufferedPaint(paint, 1), 0);
        let pixels = pixels.cast::<u32>();
        assert_eq!(pixels.read() & 0xffffff, 0);
        assert_eq!(pixels.add(3 * 8 + 2).read() & 0xffffff, 0xff0000);
        assert_eq!(pixels.add(4 * 8 + 3).read(), 0);
        let paint = BeginBufferedPaint(target, &rect, 2, ptr::null(), &mut dc);
        assert_ne!(paint, 0);
        assert_eq!(EndBufferedPaint(paint, 0), 0);
        assert_eq!(pixels.add(3 * 8 + 2).read() & 0xffffff, 0xff0000);
        let blend = 0x0080_0000u32; // SourceConstantAlpha = 128
        let params = [24usize, 0, ptr::from_ref(&blend) as usize];
        let paint = BeginBufferedPaint(target, &rect, 2, params.as_ptr().cast(), &mut dc);
        assert_ne!(paint, 0);
        assert_eq!(super::FillRect(dc, rect.as_ptr().cast(), brush), 1);
        assert_eq!(EndBufferedPaint(paint, 1), 0);
        assert_eq!(pixels.add(4 * 8 + 3).read() & 0xffffff, 0x800000);
        let excluded = [3i32, 4, 4, 5];
        let params = [24usize, excluded.as_ptr() as usize, 0];
        let paint = BeginBufferedPaint(target, &rect, 2, params.as_ptr().cast(), &mut dc);
        assert_ne!(paint, 0);
        assert_eq!(super::FillRect(dc, rect.as_ptr().cast(), brush), 1);
        assert_eq!(GetBufferedPaintBits(paint, &mut source, &mut stride), 0);
        assert_eq!(source.cast::<u32>().add(4).read(), 0);
        source.cast::<u32>().add(4).write(0x123456);
        assert_eq!(EndBufferedPaint(paint, 1), 0);
        assert_eq!(pixels.add(4 * 8 + 3).read() & 0xffffff, 0x800000);
        assert_eq!(pixels.add(4 * 8 + 4).read() & 0xffffff, 0xff0000);
        super::linux_gdi::IntersectClipRect(target, 2, 3, 4, 6);
        let blue = super::CreateSolidBrush(0x00ff_0000);
        for flags in [0, 2] {
            let params = [24usize | (flags << 32), 0, 0];
            let paint = BeginBufferedPaint(target, &rect, 2, params.as_ptr().cast(), &mut dc);
            assert_ne!(paint, 0);
            assert_eq!(super::FillRect(dc, rect.as_ptr().cast(), blue), 1);
            assert_eq!(GetBufferedPaintBits(paint, &mut source, &mut stride), 0);
            assert_eq!(
                source.cast::<u32>().add(2).read() & 0xffffff,
                if flags == 0 { 0 } else { 0xff }
            );
            assert_eq!(EndBufferedPaint(paint, 1), 0);
            assert_eq!(pixels.add(3 * 8 + 3).read() & 0xffffff, 0xff);
            assert_eq!(pixels.add(3 * 8 + 4).read() & 0xffffff, 0xff0000);
        }
        DeleteObject(blue);
        super::linux_gdi::origin(target, 0, Some([10, 10]));
        super::linux_gdi::origin(target, 1, Some([2, 3]));
        let logical = [10, 10, 13, 13];
        let paint = BeginBufferedPaint(target, &logical, 2, ptr::null(), &mut dc);
        assert_ne!(paint, 0);
        assert_eq!(super::FillRect(dc, logical.as_ptr().cast(), brush), 1);
        assert_eq!(EndBufferedPaint(paint, 1), 0);
        assert_eq!(pixels.add(3 * 8 + 2).read() & 0xffffff, 0xff0000);
        assert_eq!(pixels.add(3 * 8 + 3).read() & 0xffffff, 0xff0000);
        assert_eq!(BufferedPaintUnInit(), 0);
        DeleteObject(brush);
        DeleteDC(target);
        DeleteObject(bitmap);
    }
}

struct Animation {
    window: usize,
    from: Option<Buffer>,
    to: Buffer,
    style: u32,
    duration: std::time::Duration,
    start: std::time::Instant,
    next: std::time::Instant,
}

thread_local! {
    static PENDING: RefCell<HashMap<usize, Animation>> = RefCell::new(HashMap::new());
    static ACTIVE: RefCell<HashMap<usize, Animation>> = RefCell::new(HashMap::new());
}

unsafe fn begin_animation(
    window: usize,
    target: usize,
    rect: *const [i32; 4],
    format: u32,
    paint: *const u8,
    animation: *const [u32; 4],
    x86: bool,
) -> (usize, usize) {
    if animation.is_null() || super::IsWindow(window) == 0 {
        return (0, 0);
    }
    let [size, flags, style, millis] = unsafe { animation.read_unaligned() };
    if size != 16 || flags != 0 || style > 3 {
        return (0, 0);
    }
    let to = unsafe { begin(target, rect, format, paint, x86) };
    if to == 0 {
        return (0, 0);
    }
    let to_buffer = BUFFERS.with(|buffers| buffers.borrow_mut().remove(&to).unwrap());
    let from = if millis != 0 && style != 0 {
        unsafe { begin(target, rect, format, paint, x86) }
    } else {
        0
    };
    if millis != 0 && style != 0 && from == 0 {
        return (0, 0);
    }
    let from_buffer = BUFFERS.with(|buffers| buffers.borrow_mut().remove(&from));
    let now = std::time::Instant::now();
    PENDING.with(|pending| {
        pending.borrow_mut().insert(
            to,
            Animation {
                window,
                from: from_buffer,
                to: to_buffer,
                style,
                duration: std::time::Duration::from_millis(u64::from(millis)),
                start: now,
                next: now,
            },
        );
    });
    (from, to)
}

pub unsafe extern "win64" fn BeginBufferedAnimation(
    window: usize,
    target: usize,
    rect: *const [i32; 4],
    format: u32,
    paint: *const u8,
    animation: *const [u32; 4],
    from: *mut usize,
    to: *mut usize,
) -> usize {
    let (first, last) =
        unsafe { begin_animation(window, target, rect, format, paint, animation, false) };
    if !from.is_null() {
        unsafe { from.write_unaligned(first) };
    }
    if !to.is_null() {
        unsafe { to.write_unaligned(last) };
    }
    last
}

pub unsafe fn begin_buffered_animation32(
    window: usize,
    target: usize,
    rect: *const [i32; 4],
    format: u32,
    paint: *const u8,
    animation: *const [u32; 4],
    from: *mut u32,
    to: *mut u32,
) -> usize {
    let (first, last) =
        unsafe { begin_animation(window, target, rect, format, paint, animation, true) };
    if !from.is_null() {
        unsafe { from.write_unaligned(first as u32) };
    }
    if !to.is_null() {
        unsafe { to.write_unaligned(last as u32) };
    }
    last
}

pub extern "win64" fn EndBufferedAnimation(handle: usize, update: i32) -> i32 {
    let Some(mut animation) = PENDING.with(|pending| pending.borrow_mut().remove(&handle)) else {
        return INVALID;
    };
    if update == 0 {
        return 0;
    }
    if animation.from.is_none() {
        let target = animation.to.target;
        return commit_buffer(&animation.to, target, animation.to.blend);
    }
    animation.start = std::time::Instant::now();
    animation.next = animation.start;
    ACTIVE.with(|active| active.borrow_mut().insert(animation.window, animation));
    0
}

pub extern "win64" fn BufferedPaintRenderAnimation(window: usize, target: usize) -> i32 {
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        let Some(animation) = active.get(&window) else {
            return 0;
        };
        let elapsed = animation.start.elapsed();
        if elapsed >= animation.duration {
            let animation = active.remove(&window).unwrap();
            return i32::from(commit_buffer(&animation.to, target, animation.to.blend) == 0);
        }
        let progress = elapsed.as_secs_f64() / animation.duration.as_secs_f64();
        let progress = match animation.style {
            2 => progress * progress * (3.0 - 2.0 * progress),
            3 => (1.0 - (std::f64::consts::PI * progress).cos()) * 0.5,
            _ => progress,
        };
        let opacity = (progress * 255.0).round() as u32;
        let from = animation.from.as_ref().unwrap();
        i32::from(
            commit_buffer(from, target, from.blend) == 0
                && commit_buffer(&animation.to, target, Some(opacity << 16)) == 0,
        )
    })
}

pub extern "win64" fn BufferedPaintStopAllAnimations(window: usize) -> i32 {
    if super::IsWindow(window) == 0 {
        return INVALID;
    }
    forget_animations(window);
    0
}

pub(super) fn forget_animations(window: usize) {
    ACTIVE.with(|active| active.borrow_mut().remove(&window));
    PENDING.with(|pending| {
        pending
            .borrow_mut()
            .retain(|_, animation| animation.window != window)
    });
}

pub(super) fn next_animation_delay_ms() -> Option<u64> {
    ACTIVE.with(|active| {
        let now = std::time::Instant::now();
        active.borrow().values().map(|animation| {
            animation.next.saturating_duration_since(now).as_nanos().div_ceil(1_000_000) as u64
        }).min()
    })
}

pub(super) fn pump_animations() {
    ACTIVE.with(|active| {
        let now = std::time::Instant::now();
        active.borrow_mut().retain(|&window, animation| {
            if super::IsWindow(window) == 0 {
                return false;
            }
            if now >= animation.next {
                animation.next = now + std::time::Duration::from_millis(16);
                if unsafe { super::InvalidateRect(window, animation.to.rect.as_ptr().cast(), 0) }
                    == 0
                {
                    return false;
                }
            }
            true
        });
    });
}

#[test]
fn buffered_paint_animation_commits_final_frame_and_can_stop() {
    unsafe {
        let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
        let window =
            super::CreateWindowExW(0, class.as_ptr(), ptr::null(), 0, 0, 0, 8, 8, 0, 0, 0, 0);
        assert_ne!(window, 0);
        let target = CreateCompatibleDC(0);
        let mut info = [0u32; 10];
        info[..4].copy_from_slice(&[40, 8, (-8i32) as u32, 0x0020_0001]);
        let mut pixels = ptr::null_mut();
        let bitmap = super::CreateDIBSection(target, info.as_ptr().cast(), 0, &mut pixels, 0, 0);
        assert_ne!(bitmap, 0);
        SelectObject(target, bitmap);
        let rect = [0, 0, 8, 8];
        let params = [16, 0, 1, 100];
        let (mut first, mut last) = (0, 0);
        for stop in [true, false] {
            let handle = BeginBufferedAnimation(
                window,
                target,
                &rect,
                2,
                ptr::null(),
                &params,
                &mut first,
                &mut last,
            );
            assert_ne!(handle, 0);
            assert_ne!(first, 0);
            assert_ne!(last, 0);
            let red = super::CreateSolidBrush(0xff);
            assert_eq!(super::FillRect(last, rect.as_ptr().cast(), red), 1);
            DeleteObject(red);
            assert_eq!(EndBufferedAnimation(handle, 1), 0);
            if stop {
                assert_eq!(BufferedPaintStopAllAnimations(window), 0);
                assert_eq!(BufferedPaintRenderAnimation(window, target), 0);
                assert_eq!(pixels.cast::<u32>().read() & 0xffffff, 0);
            } else {
                ACTIVE.with(|active| {
                    active.borrow_mut().get_mut(&window).unwrap().start -=
                        std::time::Duration::from_millis(100)
                });
                assert_eq!(BufferedPaintRenderAnimation(window, target), 1);
                assert_eq!(pixels.cast::<u32>().read() & 0xffffff, 0xff0000);
                assert_eq!(BufferedPaintRenderAnimation(window, target), 0);
            }
        }
        DeleteDC(target);
        DeleteObject(bitmap);
        assert_eq!(super::DestroyWindow(window), 1);
    }
}
