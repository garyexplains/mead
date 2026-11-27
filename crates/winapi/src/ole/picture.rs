//! Bitmap-backed OLE IPicture objects.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

use crate::user32::{self, linux_gdi};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const PICTURE: u128 = 0xab0c3000aa00bb8b101abf327bf80980;
const INVALID: i32 = 0x8007_0057u32 as i32;
const POINTER: i32 = 0x8000_4003u32 as i32;
const UNSUPPORTED: i32 = 0x8000_4001u32 as i32;

#[repr(C)]
struct Picture {
    vtable: *const usize,
    refs: AtomicU32,
    bitmap: usize,
    palette: AtomicU32,
    own: bool,
    keep: AtomicBool,
    selected: Mutex<Option<(usize, usize)>>,
    extent: [i32; 2],
}

fn table() -> &'static [usize; 17] {
    static TABLE: OnceLock<[usize; 17]> = OnceLock::new();
    macro_rules! slots {
        ($($name:ident),+) => { [$($name as *const () as usize),+] }
    }
    TABLE.get_or_init(|| {
        slots!(
            query,
            add_ref,
            release,
            handle,
            palette,
            kind,
            width,
            height,
            render,
            set_palette,
            current_dc,
            select_picture,
            keep,
            set_keep,
            changed,
            save,
            attributes
        )
    })
}

pub unsafe extern "win64" fn OleCreatePictureIndirect(
    desc: *const u8,
    iid: *const u128,
    own: i32,
    out: *mut usize,
) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | PICTURE) {
        return 0x8000_4002u32 as i32;
    }
    let mut bitmap = 0;
    let mut palette = 0;
    let mut extent = [0; 2];
    if !desc.is_null() {
        let [size, kind] = unsafe { desc.cast::<[u32; 2]>().read_unaligned() };
        if kind != 1 {
            return UNSUPPORTED;
        }
        if size < 24 {
            return INVALID;
        }
        [bitmap, palette] = unsafe { desc.add(8).cast::<[usize; 2]>().read_unaligned() };
        let Some((width, height)) = linux_gdi::picture_bitmap_size(bitmap) else {
            return INVALID;
        };
        extent = [width, height].map(|pixels| (i64::from(pixels) * 2540 / 96) as i32);
    }
    let picture = Box::new(Picture {
        vtable: table().as_ptr(),
        refs: AtomicU32::new(1),
        bitmap,
        palette: AtomicU32::new(palette as u32),
        own: own != 0,
        keep: AtomicBool::new(true),
        selected: Mutex::new(None),
        extent,
    });
    unsafe { out.write_unaligned(Box::into_raw(picture) as usize) };
    0
}

unsafe extern "win64" fn query(picture: &Picture, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | PICTURE) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(picture);
    unsafe { out.write_unaligned(picture as *const Picture as usize) };
    0
}
extern "win64" fn add_ref(picture: &Picture) -> u32 {
    picture.refs.fetch_add(1, Ordering::Relaxed) + 1
}
unsafe extern "win64" fn release(picture: *mut Picture) -> u32 {
    let count = unsafe { (*picture).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        let picture = unsafe { Box::from_raw(picture) };
        if let Some((dc, previous)) = picture.selected.lock().unwrap().take() {
            user32::SelectObject(dc, previous);
        }
        if picture.own && picture.bitmap != 0 {
            user32::DeleteObject(picture.bitmap);
            let palette = picture.palette.load(Ordering::Relaxed);
            if palette != 0 {
                user32::DeleteObject(palette as usize);
            }
        }
    }
    count
}

unsafe fn write<T>(out: *mut T, value: T) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(value) };
    0
}

unsafe extern "win64" fn handle(picture: &Picture, out: *mut u32) -> i32 {
    unsafe { write(out, picture.bitmap as u32) }
}
unsafe extern "win64" fn palette(picture: &Picture, out: *mut u32) -> i32 {
    unsafe { write(out, picture.palette.load(Ordering::Relaxed)) }
}
unsafe extern "win64" fn kind(picture: &Picture, out: *mut i16) -> i32 {
    unsafe { write(out, if picture.bitmap == 0 { -1 } else { 1 }) }
}
unsafe extern "win64" fn width(picture: &Picture, out: *mut i32) -> i32 {
    unsafe { write(out, picture.extent[0]) }
}
unsafe extern "win64" fn height(picture: &Picture, out: *mut i32) -> i32 {
    unsafe { write(out, picture.extent[1]) }
}
extern "win64" fn set_palette(picture: &Picture, palette: u32) -> i32 {
    let previous = picture.palette.swap(palette, Ordering::Relaxed);
    if picture.own && previous != 0 && previous != palette {
        user32::DeleteObject(previous as usize);
    }
    0
}
unsafe extern "win64" fn current_dc(picture: &Picture, out: *mut usize) -> i32 {
    unsafe {
        write(
            out,
            picture.selected.lock().unwrap().map_or(0, |(dc, _)| dc),
        )
    }
}
unsafe extern "win64" fn select_picture(
    picture: &Picture,
    dc: usize,
    old: *mut usize,
    bitmap: *mut u32,
) -> i32 {
    if picture.bitmap == 0 {
        return INVALID;
    }
    let mut selection = picture.selected.lock().unwrap();
    let previous = *selection;
    if previous.map_or(0, |(dc, _)| dc) != dc {
        if let Some((dc, bitmap)) = previous {
            user32::SelectObject(dc, bitmap);
        }
        *selection = None;
        if dc != 0 {
            let old_bitmap = user32::SelectObject(dc, picture.bitmap);
            if old_bitmap == 0 {
                if let Some((old_dc, _)) = previous {
                    if user32::SelectObject(old_dc, picture.bitmap) != 0 {
                        *selection = previous;
                    }
                }
                return INVALID;
            }
            *selection = Some((dc, old_bitmap));
        }
    }
    unsafe {
        if !old.is_null() {
            old.write_unaligned(previous.map_or(0, |(old_dc, _)| old_dc));
        }
        if !bitmap.is_null() {
            bitmap.write_unaligned(picture.bitmap as u32);
        }
    }
    0
}
unsafe extern "win64" fn keep(picture: &Picture, out: *mut i32) -> i32 {
    unsafe { write(out, i32::from(picture.keep.load(Ordering::Relaxed))) }
}
extern "win64" fn set_keep(picture: &Picture, keep: i32) -> i32 {
    picture.keep.store(keep != 0, Ordering::Relaxed);
    0
}
extern "win64" fn changed(_picture: &Picture) -> i32 {
    0
}
unsafe extern "win64" fn attributes(_picture: &Picture, out: *mut u32) -> i32 {
    unsafe { write(out, 0) }
}

unsafe extern "win64" fn render(
    picture: &Picture,
    dc: usize,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    _bounds: *const i32,
) -> i32 {
    let Some((width, height, pixels)) = linux_gdi::picture_bitmap_pixels(picture.bitmap) else {
        return INVALID;
    };
    let scale = |value: i32, pixels: u32, extent: i32| -> Option<i32> {
        i32::try_from(i64::from(value) * i64::from(pixels) / i64::from(extent.max(1))).ok()
    };
    let convert = || {
        Some((
            scale(sx, width, picture.extent[0])?,
            scale(sy, height, picture.extent[1])?,
            scale(sx.checked_add(sw)?, width, picture.extent[0])?,
            scale(sy.checked_add(sh)?, height, picture.extent[1])?,
        ))
    };
    let Some((left, bottom, right, top)) = convert() else {
        return INVALID;
    };
    let (width_px, height_px) = (width as i32, height as i32);
    if ![left, right]
        .into_iter()
        .all(|x| (0..=width_px).contains(&x))
        || ![top, bottom]
            .into_iter()
            .all(|y| (0..=height_px).contains(&y))
        || left == right
        || top == bottom
    {
        return INVALID;
    }
    let dx = right - left;
    let dy = bottom - top;
    let source_x = if dx < 0 { left - 1 } else { left };
    let source_y = if dy < 0 {
        height_px - bottom - 1
    } else {
        height_px - bottom
    };
    let info = [
        40,
        width,
        (-(height as i32)) as u32,
        0x0020_0001,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let status = unsafe {
        linux_gdi::StretchDIBits(
            dc,
            x,
            y,
            cx,
            cy,
            source_x,
            source_y,
            dx,
            dy,
            pixels.as_ptr().cast(),
            info.as_ptr().cast(),
            0,
            0x00cc_0020,
        )
    };
    if status == 0 { INVALID } else { 0 }
}

unsafe extern "win64" fn save(
    picture: &Picture,
    stream: usize,
    _memory_copy: i32,
    out: *mut i32,
) -> i32 {
    if stream == 0 {
        return POINTER;
    }
    let Some((width, height, pixels)) = linux_gdi::picture_bitmap_pixels(picture.bitmap) else {
        return INVALID;
    };
    let size = 54 + pixels.len() * 4;
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(b"BM");
    bytes.extend_from_slice(&(size as u32).to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&54u32.to_le_bytes());
    for word in [
        40,
        width,
        (-(height as i32)) as u32,
        0x0020_0001,
        0,
        pixels.len() as u32 * 4,
        0,
        0,
        0,
        0,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for pixel in pixels {
        bytes.extend_from_slice(&pixel.to_le_bytes());
    }
    let table = unsafe { (stream as *const *const usize).read() };
    let mut written = 0u32;
    let status = unsafe {
        user32::call_guest_win64(
            table.add(4).read(),
            stream,
            bytes.as_ptr() as usize,
            size,
            &mut written as *mut u32 as usize,
        )
    } as i32;
    if status < 0 {
        return status;
    }
    if !out.is_null() {
        unsafe { out.write_unaligned(written as i32) };
    }
    if written as usize == size {
        0
    } else {
        0x8003_001du32 as i32
    }
}

#[test]
fn picture_releases_owned_bitmap_and_retains_borrowed_bitmap() {
    unsafe {
        for own in [0, 1] {
            let bitmap = linux_gdi::CreateBitmap(2, 1, 1, 32, std::ptr::null());
            let desc = [24usize | (1usize << 32), bitmap, 0];
            let mut out = 0;
            assert_eq!(
                OleCreatePictureIndirect(desc.as_ptr().cast(), &PICTURE, own, &mut out),
                0
            );
            let picture = &*(out as *const Picture);
            let mut extent = 0;
            assert_eq!(width(picture, &mut extent), 0);
            assert_eq!(extent, 52);
            let source_dc = user32::CreateCompatibleDC(0);
            user32::SelectObject(source_dc, bitmap);
            assert_eq!(linux_gdi::SetPixelV(source_dc, 0, 0, 0xff00), 1);
            user32::DeleteDC(source_dc);
            let dest_dc = user32::CreateCompatibleDC(0);
            let dest = linux_gdi::CreateBitmap(2, 1, 1, 32, std::ptr::null());
            user32::SelectObject(dest_dc, dest);
            assert_eq!(
                render(
                    picture,
                    dest_dc,
                    0,
                    0,
                    2,
                    1,
                    0,
                    26,
                    52,
                    -26,
                    std::ptr::null()
                ),
                0
            );
            assert_eq!(linux_gdi::GetPixel(dest_dc, 0, 0), 0xff00);
            user32::DeleteDC(dest_dc);
            user32::DeleteObject(dest);
            assert_eq!(release(out as *mut Picture), 0);
            assert_eq!(
                linux_gdi::GetObjectType(bitmap),
                if own == 0 { 7 } else { 0 }
            );
            if own == 0 {
                user32::DeleteObject(bitmap);
            }
        }
    }
}
