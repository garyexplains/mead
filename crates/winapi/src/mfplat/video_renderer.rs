//! Software rendering of uncompressed Media Foundation frames to a guest window.

use super::{
    media_type,
    renderer::{attribute, new_media_type, BAD_TYPE, MAJOR, SUBTYPE},
    Unknown,
};
use crate::user32;
use std::sync::{Arc, Mutex, OnceLock};

pub(super) const WINDOW: u128 = 0xd38276373168b9824162f57e9a2dbbdd;
pub(super) const VIDEO: u128 = 0x719b3800aa0000800010000073646976;
const FRAME_SIZE: u128 = 0x7da34908037234b84012d6b21652c33d;
const STRIDE: u128 = 0xc69ad4a91cc0ebb045161e02644b4e48;
const RGB24: u128 = 0x719b3800aa0000800010000000000014;
const RGB32: u128 = 0x719b3800aa0000800010000000000016;
const ARGB32: u128 = 0x719b3800aa0000800010000000000015;
const NV12: u128 = 0x719b3800aa000080001000003231564e;
const YUY2: u128 = 0x719b3800aa0000800010000032595559;
pub(super) const TYPES: [u128; 5] = [RGB32, ARGB32, RGB24, NV12, YUY2];
const DRAW_FAILED: i32 = 0x80004005u32 as i32;
const INVALID_WINDOW: i32 = 0x80070578u32 as i32;

#[derive(Clone, Copy)]
pub(super) struct Format {
    subtype: u128,
    width: usize,
    height: usize,
    stride: i32,
}

impl Format {
    pub(super) fn read(media: usize) -> Result<Self, i32> {
        let parse = || {
            if attribute::<u128>(media, 10, &MAJOR)? != VIDEO {
                return Err(BAD_TYPE);
            }
            let subtype = attribute::<u128>(media, 10, &SUBTYPE)?;
            let size = attribute::<u64>(media, 8, &FRAME_SIZE)?;
            let (width, height) = ((size >> 32) as usize, size as u32 as usize);
            if width == 0
                || height == 0
                || width > 8192
                || height > 8192
                || width * height > 16 * 1024 * 1024
            {
                return Err(BAD_TYPE);
            }
            let row = match subtype {
                RGB24 => width * 3,
                RGB32 | ARGB32 => width * 4,
                NV12 if width % 2 == 0 && height % 2 == 0 => width,
                YUY2 if width % 2 == 0 => width * 2,
                _ => return Err(BAD_TYPE),
            };
            let fallback = if matches!(subtype, RGB24 | RGB32 | ARGB32) {
                -(row.next_multiple_of(4) as i32)
            } else {
                row as i32
            };
            let stride =
                attribute::<u32>(media, 7, &STRIDE).map_or(fallback, |stride| stride as i32);
            if (stride.unsigned_abs() as usize) < row
                || stride.unsigned_abs() > 32768
                || (stride < 0 && matches!(subtype, NV12 | YUY2))
            {
                return Err(BAD_TYPE);
            }
            Ok(Self {
                subtype,
                width,
                height,
                stride,
            })
        };
        parse().map_err(|_| BAD_TYPE)
    }

    pub(super) fn media_type(subtype: u128) -> Result<Unknown, i32> {
        let owner = new_media_type()?;
        let media = unsafe { &*(owner.0 as *const media_type::MediaType) };
        unsafe {
            media_type::set_guid(media, &MAJOR, &VIDEO);
            media_type::set_guid(media, &SUBTYPE, &subtype);
        }
        Ok(owner)
    }

    pub(super) fn dimensions(self) -> (usize, usize) {
        (self.width, self.height)
    }

    pub(super) fn i420(self, bytes: &[u8]) -> Result<[Vec<u8>; 3], i32> {
        let (width, height) = self.dimensions();
        if width % 2 != 0 || height % 2 != 0 {
            return Err(BAD_TYPE);
        }
        let stride = self.stride.unsigned_abs() as usize;
        let rows = height + if self.subtype == NV12 { height / 2 } else { 0 };
        if bytes.len() < stride * rows {
            return Err(BAD_TYPE);
        }
        let (mut y, mut u, mut v) = (
            Vec::with_capacity(width * height),
            Vec::with_capacity(width * height / 4),
            Vec::with_capacity(width * height / 4),
        );
        match self.subtype {
            NV12 => {
                for row in bytes[..stride * height].chunks_exact(stride) {
                    y.extend_from_slice(&row[..width]);
                }
                for row in bytes[stride * height..stride * rows].chunks_exact(stride) {
                    for pair in row[..width].chunks_exact(2) {
                        u.push(pair[0]);
                        v.push(pair[1]);
                    }
                }
            }
            YUY2 => {
                for row in bytes[..stride * height].chunks_exact(stride) {
                    y.extend(row[..width * 2].iter().step_by(2));
                }
                for rows in bytes[..stride * height].chunks_exact(stride * 2) {
                    for col in (0..width * 2).step_by(4) {
                        u.push(
                            ((u16::from(rows[col + 1]) + u16::from(rows[stride + col + 1]) + 1) / 2)
                                as u8,
                        );
                        v.push(
                            ((u16::from(rows[col + 3]) + u16::from(rows[stride + col + 3]) + 1) / 2)
                                as u8,
                        );
                    }
                }
            }
            _ => {
                let pixels = self.bgra(bytes)?;
                for pixel in pixels.chunks_exact(4) {
                    let (b, g, r) = (
                        i32::from(pixel[0]),
                        i32::from(pixel[1]),
                        i32::from(pixel[2]),
                    );
                    y.push(((66 * r + 129 * g + 25 * b + 128) / 256 + 16) as u8);
                }
                for rows in pixels.chunks_exact(width * 8) {
                    for col in (0..width * 4).step_by(8) {
                        let mut sum = [0i32; 3];
                        for index in [col, col + 4, col + width * 4, col + width * 4 + 4] {
                            for channel in 0..3 {
                                sum[channel] += i32::from(rows[index + channel]);
                            }
                        }
                        let [b, g, r] = sum;
                        u.push((((112 * b - 74 * g - 38 * r + 512) >> 10) + 128) as u8);
                        v.push((((112 * r - 94 * g - 18 * b + 512) >> 10) + 128) as u8);
                    }
                }
            }
        }
        Ok([y, u, v])
    }

    fn bgra(self, bytes: &[u8]) -> Result<Vec<u8>, i32> {
        let stride = self.stride.unsigned_abs() as usize;
        let height = self.height;
        let rows = height + if self.subtype == NV12 { height / 2 } else { 0 };
        if bytes.len() < stride * rows {
            return Err(BAD_TYPE);
        }
        let mut output = Vec::with_capacity(self.width * height * 4);
        for y in 0..height {
            let source_y = if self.stride < 0 { height - y - 1 } else { y };
            let row = &bytes[source_y * stride..][..stride];
            match self.subtype {
                RGB24 | RGB32 | ARGB32 => {
                    let pixel_size = if self.subtype == RGB24 { 3 } else { 4 };
                    for pixel in row[..self.width * pixel_size].chunks_exact(pixel_size) {
                        output.extend_from_slice(&[pixel[0], pixel[1], pixel[2], 255]);
                    }
                }
                YUY2 => {
                    for pair in row[..self.width * 2].chunks_exact(4) {
                        output.extend_from_slice(&yuv(pair[0], pair[1], pair[3]));
                        output.extend_from_slice(&yuv(pair[2], pair[1], pair[3]));
                    }
                }
                NV12 => {
                    let uv = &bytes[(height + y / 2) * stride..][..self.width];
                    for (luma, uv) in row[..self.width].chunks_exact(2).zip(uv.chunks_exact(2)) {
                        output.extend_from_slice(&yuv(luma[0], uv[0], uv[1]));
                        output.extend_from_slice(&yuv(luma[1], uv[0], uv[1]));
                    }
                }
                _ => return Err(BAD_TYPE),
            }
        }
        Ok(output)
    }

    pub(super) fn frame(self, bytes: &[u8], time: i64) -> Result<Frame, i32> {
        Ok(Frame {
            width: self.width as i32,
            height: self.height as i32,
            pixels: self.bgra(bytes)?,
            time,
        })
    }
}

fn yuv(y: u8, u: u8, v: u8) -> [u8; 4] {
    let y = (i32::from(y) - 16).max(0) * 298;
    let u = i32::from(u) - 128;
    let v = i32::from(v) - 128;
    let clamp = |value: i32| ((value + 128) >> 8).clamp(0, 255) as u8;
    [
        clamp(y + 516 * u),
        clamp(y - 100 * u - 208 * v),
        clamp(y + 409 * v),
        255,
    ]
}

pub(super) const RENDER_SERVICE: u128 = 0xff114dbc1f8336a3459aab1a1092a86c;
const DISPLAY_CONTROL: u128 = 0x7a07b1031e18b2a14d31ab84a490b1e4;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const NOT_INITIALIZED: i32 = 0xc00d36b6u32 as i32;
use super::{topology_node::write_output, INVALID, POINTER};

pub(super) struct Frame {
    width: i32,
    height: i32,
    pixels: Vec<u8>,
    time: i64,
}

#[derive(Clone, Copy)]
struct Position {
    window: usize,
    source: [f32; 4],
    destination: Option<[i32; 4]>,
    aspect: u32,
    border: u32,
    prefs: u32,
}

struct Presentation {
    position: Position,
    frame: Option<Arc<Frame>>,
    size: Option<[i32; 2]>,
}

#[repr(C)]
pub(super) struct Display {
    table: &'static [usize; 19],
    state: Mutex<Presentation>,
}

impl Display {
    pub(super) fn new(window: usize) -> Arc<Self> {
        static TABLE: OnceLock<[usize; 19]> = OnceLock::new();
        macro_rules! slots {
            ($($method:ident),+ $(,)?) => { [$($method as *const () as usize),+] };
        }
        Arc::new(Self {
            table: TABLE.get_or_init(|| {
                slots!(
                    query,
                    keep,
                    release,
                    native_size,
                    ideal_size,
                    set_position,
                    position,
                    set_aspect,
                    aspect,
                    set_window,
                    get_window,
                    repaint,
                    image,
                    set_border,
                    border,
                    set_prefs,
                    prefs,
                    set_fullscreen,
                    fullscreen,
                )
            }),
            state: Mutex::new(Presentation {
                position: Position {
                    window,
                    source: [0.0, 0.0, 1.0, 1.0],
                    destination: None,
                    aspect: 1,
                    border: 0,
                    prefs: 0,
                },
                frame: None,
                size: None,
            }),
        })
    }

    pub(super) fn interface(self: &Arc<Self>, iid: *const u128, out: *mut usize) -> i32 {
        if out.is_null() || iid.is_null() {
            return POINTER;
        }
        write_output(out, 0);
        if !matches!(unsafe { iid.read_unaligned() }, DISPLAY_CONTROL | UNKNOWN) {
            return 0x80004002u32 as i32;
        }
        write_output(out, Arc::into_raw(self.clone()) as usize)
    }

    pub(super) fn set_format(&self, format: Format) {
        let mut state = self.state.lock().unwrap();
        state.size = Some([format.width as i32, format.height as i32]);
        state.frame = None;
    }

    pub(super) fn present(&self, frame: Frame) -> i32 {
        let frame = Arc::new(frame);
        let position = {
            let mut state = self.state.lock().unwrap();
            state.frame = Some(frame.clone());
            state.position
        };
        frame.draw(position)
    }

    pub(super) fn clear(&self) {
        self.state.lock().unwrap().frame = None;
    }
}

fn client(window: usize) -> Result<[i32; 4], i32> {
    let mut bounds = [0; 4];
    if window == 0 || unsafe { user32::GetClientRect(window, bounds.as_mut_ptr().cast()) } == 0 {
        Err(INVALID_WINDOW)
    } else {
        Ok(bounds)
    }
}

impl Frame {
    fn header(&self) -> [i32; 10] {
        [
            40,
            self.width,
            -self.height,
            0x00200001,
            0,
            self.pixels.len() as i32,
            0,
            0,
            0,
            0,
        ]
    }

    fn draw(&self, position: Position) -> i32 {
        let window = position.window;
        let client = match client(window) {
            Ok(bounds) => bounds,
            Err(status) => return status,
        };
        let [left, top, right, bottom] = position.destination.unwrap_or(client);
        let [sl, st, sr, sb] = position.source;
        let sx = ((sl * self.width as f32).floor() as i32).min(self.width - 1);
        let sy = ((st * self.height as f32).floor() as i32).min(self.height - 1);
        let sw = ((sr * self.width as f32).ceil() as i32 - sx).max(1);
        let sh = ((sb * self.height as f32).ceil() as i32 - sy).max(1);
        let (mut width, mut height) = (right - left, bottom - top);
        if width <= 0 || height <= 0 {
            return 0;
        }
        let (mut x, mut y) = (left, top);
        if position.aspect & 3 != 0 {
            let fitted_width = i64::from(height) * i64::from(sw) / i64::from(sh);
            if fitted_width < i64::from(width) {
                let fitted = (fitted_width as i32).max(1);
                x += (width - fitted) / 2;
                width = fitted;
            } else {
                let fitted = (i64::from(width) * i64::from(sh) / i64::from(sw)).max(1) as i32;
                y += (height - fitted) / 2;
                height = fitted;
            }
        }
        let dc = user32::GetDC(window);
        if dc == 0 {
            return DRAW_FAILED;
        }
        if position.prefs & 1 == 0 {
            let bars = [
                [left, top, right, y],
                [left, y + height, right, bottom],
                [left, y, x, y + height],
                [x + width, y, right, y + height],
            ];
            let mut bars = bars
                .iter()
                .filter(|rect| rect[0] < rect[2] && rect[1] < rect[3])
                .peekable();
            if bars.peek().is_some() {
                let brush = user32::CreateSolidBrush(position.border);
                for rect in bars {
                    unsafe { user32::FillRect(dc, rect.as_ptr().cast(), brush) };
                }
                user32::DeleteObject(brush);
            }
        }
        let info = self.header();
        let lines = unsafe {
            user32::StretchDIBits(
                dc,
                x,
                y,
                width,
                height,
                sx,
                sy,
                sw,
                sh,
                self.pixels.as_ptr(),
                info.as_ptr().cast(),
                0,
                0x00cc0020,
            )
        };
        user32::ReleaseDC(window, dc);
        if lines > 0 {
            0
        } else {
            DRAW_FAILED
        }
    }
}

unsafe extern "win64" fn query(this: *const Display, iid: *const u128, out: *mut usize) -> i32 {
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    owner.interface(iid, out)
}

unsafe extern "win64" fn keep(this: *const Display) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn release(this: *const Display) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

extern "win64" fn native_size(this: &Display, out: *mut [i32; 2], aspect: *mut [i32; 2]) -> i32 {
    let Some(size) = this.state.lock().unwrap().size else {
        return NOT_INITIALIZED;
    };
    write_output(out, size);
    write_output(aspect, size);
    0
}

extern "win64" fn ideal_size(_: &Display, min: *mut [i32; 2], max: *mut [i32; 2]) -> i32 {
    write_output(min, [1, 1]);
    write_output(max, [8192, 8192]);
    0
}

unsafe extern "win64" fn set_position(
    this: &Display,
    source: *const [f32; 4],
    dest: *const [i32; 4],
) -> i32 {
    let source = (!source.is_null()).then(|| unsafe { source.read_unaligned() });
    let destination = (!dest.is_null()).then(|| unsafe { dest.read_unaligned() });
    if source.is_none() && destination.is_none() {
        return POINTER;
    }
    if source.is_some_and(|[l, t, r, b]| {
        !(l >= 0.0 && t >= 0.0 && r <= 1.0 && b <= 1.0 && l < r && t < b)
    }) || destination.is_some_and(|[l, t, r, b]| {
        r.checked_sub(l).is_none_or(|width| width < 0)
            || b.checked_sub(t).is_none_or(|height| height < 0)
    }) {
        return INVALID;
    }
    let mut state = this.state.lock().unwrap();
    if let Some(source) = source {
        state.position.source = source;
    }
    if let Some(destination) = destination {
        state.position.destination = Some(destination);
    }
    0
}

extern "win64" fn position(this: &Display, source: *mut [f32; 4], dest: *mut [i32; 4]) -> i32 {
    if source.is_null() || dest.is_null() {
        return POINTER;
    }
    let position = this.state.lock().unwrap().position;
    let bounds = position
        .destination
        .unwrap_or_else(|| client(position.window).unwrap_or([0; 4]));
    write_output(source, position.source);
    write_output(dest, bounds)
}

extern "win64" fn set_aspect(this: &Display, mode: u32) -> i32 {
    if mode & !3 != 0 {
        return INVALID;
    }
    this.state.lock().unwrap().position.aspect = mode;
    0
}

extern "win64" fn aspect(this: &Display, out: *mut u32) -> i32 {
    write_output(out, this.state.lock().unwrap().position.aspect)
}

extern "win64" fn set_window(this: &Display, window: usize) -> i32 {
    if client(window).is_err() {
        return INVALID_WINDOW;
    }
    this.state.lock().unwrap().position.window = window;
    0
}

extern "win64" fn get_window(this: &Display, out: *mut usize) -> i32 {
    write_output(out, this.state.lock().unwrap().position.window)
}

extern "win64" fn repaint(this: &Display) -> i32 {
    let (frame, position) = {
        let state = this.state.lock().unwrap();
        (state.frame.clone(), state.position)
    };
    frame.map_or(0, |frame| frame.draw(position))
}

extern "win64" fn image(
    this: &Display,
    header: *mut [i32; 10],
    dib: *mut usize,
    length: *mut u32,
    time: *mut i64,
) -> i32 {
    if header.is_null() || dib.is_null() || length.is_null() {
        return POINTER;
    }
    write_output(dib, 0);
    write_output(length, 0);
    let Some(frame) = this.state.lock().unwrap().frame.clone() else {
        return NOT_INITIALIZED;
    };
    let buffer = crate::ole::CoTaskMemAlloc(frame.pixels.len());
    if buffer == 0 {
        return 0x8007000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(frame.pixels.as_ptr(), buffer as *mut u8, frame.pixels.len())
    };
    write_output(header, frame.header());
    write_output(dib, buffer);
    write_output(length, frame.pixels.len() as u32);
    write_output(time, frame.time);
    0
}

extern "win64" fn set_border(this: &Display, color: u32) -> i32 {
    this.state.lock().unwrap().position.border = color;
    0
}
extern "win64" fn border(this: &Display, out: *mut u32) -> i32 {
    write_output(out, this.state.lock().unwrap().position.border)
}
extern "win64" fn set_prefs(this: &Display, value: u32) -> i32 {
    if value & !0x1ff != 0 {
        return INVALID;
    }
    this.state.lock().unwrap().position.prefs = value;
    0
}
extern "win64" fn prefs(this: &Display, out: *mut u32) -> i32 {
    write_output(out, this.state.lock().unwrap().position.prefs)
}
extern "win64" fn set_fullscreen(_: &Display, _: i32) -> i32 {
    0x80004001u32 as i32
}
extern "win64" fn fullscreen(_: &Display, out: *mut i32) -> i32 {
    write_output(out, 0)
}
