use super::{MoveWindow, WINDOWS, WS_CHILD, WS_EX_LAYERED, linux_gdi};
use mead_host::linux_x11;
use mead_rt as rt;

#[repr(C)]
pub struct Update {
    size: u32,
    dest: usize,
    dest_origin: *const [i32; 2],
    extent: *const [i32; 2],
    source: usize,
    source_origin: *const [i32; 2],
    key: u32,
    blend: *const [u8; 4],
    flags: u32,
    dirty: *const [i32; 4],
}

pub(super) struct LayeredImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

#[derive(Clone, Copy)]
pub(super) struct Attributes {
    pub color_key: u32,
    pub alpha: u8,
    pub flags: u32,
}

impl Attributes {
    pub(super) fn opacity(self) -> u8 {
        if self.flags & 2 != 0 { self.alpha } else { 255 }
    }
}

fn colorref_to_rgb(color: u32) -> u32 {
    ((color & 0xff) << 16) | (color & 0xff00) | ((color >> 16) & 0xff)
}

pub(super) fn present(
    window: &super::Window,
    host: linux_x11::HostWindow,
    (width, height): (u32, u32),
    pixels: &[u32],
) {
    if let Some(attributes) = window.ui.layered_attributes.filter(|attributes| attributes.flags & 1 != 0) {
        let key = colorref_to_rgb(attributes.color_key);
        let stride = (width as usize).div_ceil(8);
        let mut mask = vec![0; stride * height as usize];
        let bounds = window.ui.shape.unwrap_or(Some([0, 0, width as i32, height as i32]));
        if let Some([left, top, right, bottom]) = bounds {
            for (y, row) in pixels.chunks_exact(width as usize).enumerate() {
                if !(top..bottom).contains(&(y as i32)) {
                    continue;
                }
                for (x, pixel) in row.iter().enumerate() {
                    if (left..right).contains(&(x as i32)) && pixel & 0xffffff != key {
                        mask[y * stride + x / 8] |= 1 << (x % 8);
                    }
                }
            }
        }
        linux_x11::set_guest_window_bitmap_shape(window.hwnd, width, height, &mask);
    }
    linux_x11::present_rgb(host, width, height, pixels);
}

fn fail(error: u32) -> i32 {
    rt::set_guest_last_error(error);
    0
}

unsafe fn read_optional<T: Copy>(pointer: *const T) -> Option<T> {
    (!pointer.is_null()).then(|| unsafe { pointer.read_unaligned() })
}

fn shape_for(image: &LayeredImage) -> (Option<Vec<u8>>, u8) {
    let mut alpha = 0;
    let mut transparent = false;
    for pixel in &image.pixels {
        let value = (pixel >> 24) as u8;
        alpha = alpha.max(value);
        transparent |= value == 0;
    }
    let mask = if transparent && alpha != 0 {
        let stride = (image.width as usize).div_ceil(8);
        let mut mask = vec![0; stride * image.height as usize];
        for (y, row) in image.pixels.chunks_exact(image.width as usize).enumerate() {
            for (x, &pixel) in row.iter().enumerate() {
                if pixel >> 24 != 0 {
                    mask[y * stride + x / 8] |= 1 << (x % 8);
                }
            }
        }
        Some(mask)
    } else {
        None
    };
    (mask, alpha)
}

unsafe fn update(hwnd: usize, params: &Update) -> i32 {
    let (old_bounds, old_image) = {
        let windows = WINDOWS.lock().unwrap();
        let Some(window) = windows
            .iter()
            .find(|entry| entry.hwnd == hwnd && !entry.destroying)
        else {
            return fail(1400);
        };
        if window.window_longs.get(&-20).copied().unwrap_or(0) & WS_EX_LAYERED == 0
            || window.ui.layered_attributes.is_some()
        {
            return fail(87);
        }
        if window.style & WS_CHILD != 0 {
            return fail(50);
        }
        let previous = if !params.dirty.is_null() {
            window
                .ui
                .layered_image
                .as_ref()
                .map(|image| (image.width, image.height, image.pixels.clone()))
        } else {
            None
        };
        (window.bounds, previous)
    };
    let [left, top, right, bottom] = old_bounds;
    let old_size = [right.saturating_sub(left), bottom.saturating_sub(top)];
    let [x, y] = unsafe { read_optional(params.dest_origin) }.unwrap_or([left, top]);
    let [width, height] = unsafe { read_optional(params.extent) }.unwrap_or(old_size);
    let mode = params.flags & 7;
    if params.flags & !15 != 0 || !matches!(mode, 0 | 1 | 2 | 4) {
        return fail(87);
    }
    if params.flags & 8 != 0 && [width, height] != old_size {
        return fail(87);
    }
    if params.source == 0 {
        if !params.extent.is_null() || !params.source_origin.is_null() {
            return fail(87);
        }
        return MoveWindow(hwnd, x, y, width, height, 0);
    }
    if width <= 0 || height <= 0 {
        return fail(87);
    }
    let size = (width as u32, height as u32);
    let Some(area) = linux_gdi::pixel_count(size) else {
        return fail(8);
    };
    let Some(source) = linux_gdi::dc_bitmap_image(params.source) else {
        return fail(6);
    };
    let [sx, sy] = unsafe { read_optional(params.source_origin) }.unwrap_or([0, 0]);
    if sx < 0
        || sy < 0
        || sx as usize + width as usize > source.width
        || sy as usize + height as usize > source.height
    {
        return fail(87);
    }
    let (constant, pixel_alpha) = if mode == 2 {
        match unsafe { read_optional(params.blend) } {
            Some([0, 0, alpha, format @ (0 | 1)]) => (alpha, format == 1),
            _ => return fail(87),
        }
    } else {
        (255, false)
    };
    let key = colorref_to_rgb(params.key);
    let mut pixels;
    let dirty;
    if let Some((w, h, previous)) = old_image.filter(|(w, h, _)| (*w, *h) == size) {
        pixels = previous;
        let [l, t, r, b] = unsafe { params.dirty.read_unaligned() };
        dirty = [
            l.clamp(0, w as i32),
            t.clamp(0, h as i32),
            r.clamp(0, w as i32),
            b.clamp(0, h as i32),
        ];
    } else {
        pixels = vec![0; area];
        dirty = [0, 0, width, height];
    }
    for row in dirty[1]..dirty[3] {
        for column in dirty[0]..dirty[2] {
            let input = source.pixels[(sy + row) as usize * source.width + (sx + column) as usize];
            let color = input & 0xffffff;
            let mut output = color;
            let alpha = if pixel_alpha {
                let alpha = input >> 24;
                if alpha != 0 && alpha != 255 {
                    output = [0, 8, 16]
                        .into_iter()
                        .map(|shift| {
                            ((((color >> shift) & 0xff) * 255 + alpha / 2) / alpha).min(255)
                                << shift
                        })
                        .sum();
                }
                (alpha * u32::from(constant) + 127) / 255
            } else if mode == 1 && color == key {
                0
            } else {
                u32::from(constant)
            };
            pixels[row as usize * width as usize + column as usize] = output | (alpha << 24);
        }
    }
    let image = LayeredImage {
        width: size.0,
        height: size.1,
        pixels,
    };
    let (mask, opacity) = shape_for(&image);
    if ([x, y] != [left, top] || [width, height] != old_size)
        && MoveWindow(hwnd, x, y, width, height, 0) == 0
    {
        return 0;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && !window.destroying)
    else {
        return fail(1400);
    };
    if window.window_longs.get(&-20).copied().unwrap_or(0) & WS_EX_LAYERED == 0
        || window.ui.layered_attributes.is_some()
    {
        return fail(87);
    }
    if let Some(mask) = mask {
        if !linux_x11::set_guest_window_bitmap_shape(hwnd, size.0, size.1, &mask) {
            return fail(50);
        }
    } else {
        linux_x11::set_guest_window_shape(hwnd, window.ui.shape);
    }
    linux_x11::set_guest_window_opacity(hwnd, opacity);
    window.ui.layered_image = Some(image);
    window.ui.dirty = true;
    1
}

pub unsafe extern "win64" fn UpdateLayeredWindow(
    hwnd: usize,
    dest: usize,
    dest_origin: *const [i32; 2],
    extent: *const [i32; 2],
    source: usize,
    source_origin: *const [i32; 2],
    key: u32,
    blend: *const [u8; 4],
    flags: u32,
) -> i32 {
    let params = Update {
        size: std::mem::size_of::<Update>() as u32,
        dest,
        dest_origin,
        extent,
        source,
        source_origin,
        key,
        blend,
        flags,
        dirty: std::ptr::null(),
    };
    unsafe { update(hwnd, &params) }
}

pub unsafe extern "win64" fn UpdateLayeredWindowIndirect(
    hwnd: usize,
    params: *const Update,
) -> i32 {
    if params.is_null()
        || unsafe { params.cast::<u32>().read_unaligned() } != std::mem::size_of::<Update>() as u32
    {
        return fail(87);
    }
    unsafe { update(hwnd, &params.read_unaligned()) }
}

#[test]
fn layered_shape_preserves_binary_transparency_and_uniform_opacity() {
    let image = LayeredImage {
        width: 9,
        height: 2,
        pixels: vec![
            0,
            0x8000_0000,
            0,
            0,
            0,
            0,
            0,
            0,
            0x4000_0000,
            0x8000_0000,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
    };
    assert_eq!(shape_for(&image), (Some(vec![2, 1, 1, 0]), 128));
    assert_eq!(std::mem::size_of::<Update>(), 80);
}

#[test]
fn layered_window_copies_source_pixels_and_keeps_unmodified_damage() {
    use super::{CreateCompatibleDC, CreateWindowExW, DeleteDC, DestroyWindow, SelectObject};
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let window = unsafe {
        CreateWindowExW(
            WS_EX_LAYERED as u32,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            2,
            1,
            0,
            0,
            0,
            0,
        )
    };
    assert_ne!(window, 0);
    let dc = CreateCompatibleDC(0);
    let bitmap = linux_gdi::image_list_bitmap(2, 1, &[0xff00_00ff, 0xffff_0000]).unwrap();
    assert_ne!(SelectObject(dc, bitmap), 0);
    let mut params = Update {
        size: std::mem::size_of::<Update>() as u32,
        dest: 0,
        dest_origin: std::ptr::null(),
        extent: std::ptr::null(),
        source: dc,
        source_origin: std::ptr::null(),
        key: 0,
        blend: std::ptr::null(),
        flags: 4,
        dirty: std::ptr::null(),
    };
    assert_eq!(unsafe { UpdateLayeredWindowIndirect(window, &params) }, 1);
    let replacement = linux_gdi::image_list_bitmap(2, 1, &[0xff00_ff00, 0xff00_ff00]).unwrap();
    assert_eq!(SelectObject(dc, replacement), bitmap);
    let dirty = [0, 0, 1, 1];
    params.dirty = &dirty;
    assert_eq!(unsafe { UpdateLayeredWindowIndirect(window, &params) }, 1);
    let windows = WINDOWS.lock().unwrap();
    let image = windows
        .iter()
        .find(|entry| entry.hwnd == window)
        .unwrap()
        .ui
        .layered_image
        .as_ref()
        .unwrap();
    assert_eq!(image.pixels, [0xff00_ff00, 0xffff_0000]);
    drop(windows);
    assert_eq!(DeleteDC(dc), 1);
    linux_gdi::release_image_list_bitmap(bitmap);
    linux_gdi::release_image_list_bitmap(replacement);
    assert_eq!(DestroyWindow(window), 1);
}
