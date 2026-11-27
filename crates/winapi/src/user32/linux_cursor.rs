use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct Cursor {
    size: [u32; 2],
    hotspot: [u32; 2],
    source: Vec<u8>,
    mask: Vec<u8>,
}

static CURSORS: Mutex<BTreeMap<usize, Arc<Cursor>>> = Mutex::new(BTreeMap::new());
static NEXT_CURSOR: AtomicUsize = AtomicUsize::new(0x1006_1000);

pub unsafe extern "win64" fn CreateCursor(
    _instance: usize,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    and_plane: *const u8,
    xor_plane: *const u8,
) -> usize {
    if !(1..=1024).contains(&width)
        || !(1..=1024).contains(&height)
        || !(0..width).contains(&x)
        || !(0..height).contains(&y)
        || and_plane.is_null()
        || xor_plane.is_null()
    {
        super::rt::set_guest_last_error(87);
        return 0;
    }
    let width = width as usize;
    let height = height as usize;
    let input_stride = width.div_ceil(16) * 2;
    let output_stride = width.div_ceil(8);
    let and_plane = unsafe { std::slice::from_raw_parts(and_plane, input_stride * height) };
    let xor_plane = unsafe { std::slice::from_raw_parts(xor_plane, input_stride * height) };
    let mut cursor = Cursor {
        size: [width as u32, height as u32],
        hotspot: [x as u32, y as u32],
        source: Vec::with_capacity(output_stride * height),
        mask: Vec::with_capacity(output_stride * height),
    };
    for (and_row, xor_row) in and_plane
        .chunks_exact(input_stride)
        .zip(xor_plane.chunks_exact(input_stride))
    {
        for (&and, &xor) in and_row.iter().zip(xor_row).take(output_stride) {
            cursor.source.push(xor.reverse_bits());
            // X11 monochrome cursors cannot invert the background. Use white
            // for Win32's inversion pixels and preserve the transparent pixels.
            cursor.mask.push((!and | xor).reverse_bits());
        }
    }
    let handle = NEXT_CURSOR.fetch_add(1, Ordering::Relaxed);
    CURSORS.lock().unwrap().insert(handle, Arc::new(cursor));
    handle
}

pub extern "win64" fn DestroyCursor(cursor: usize) -> i32 {
    if cursor != 0 && super::DISPLAY_CURSOR.load(Ordering::Relaxed) == cursor {
        super::rt::set_guest_last_error(170);
        return 0;
    }
    if CURSORS.lock().unwrap().remove(&cursor).is_none() {
        super::rt::set_guest_last_error(1402);
        return 0;
    }
    1
}

pub(super) fn apply(windows: &[usize], handle: usize) {
    if windows.is_empty() {
        return;
    }
    let cursor = CURSORS.lock().unwrap().get(&handle).cloned();
    let bitmap = match cursor.as_deref() {
        Some(cursor) => Some((
            cursor.size,
            cursor.hotspot,
            cursor.source.as_slice(),
            cursor.mask.as_slice(),
        )),
        None if handle == 0 => Some(([1, 1], [0, 0], &[0][..], &[0][..])),
        None => None,
    };
    mead_host::linux_x11::set_guest_cursor(windows, bitmap);
}

#[test]
fn cursor_owns_word_aligned_planes_and_reverses_bits_for_x11() {
    let and_plane = [0x30, 0xff, 0x80, 0xff];
    let xor_plane = [0x50, 0xff, 0, 0xff];
    let handle = unsafe { CreateCursor(0, 1, 0, 4, 2, and_plane.as_ptr(), xor_plane.as_ptr()) };
    assert_ne!(handle, 0);
    let cursor = CURSORS.lock().unwrap().get(&handle).cloned().unwrap();
    assert_eq!(cursor.hotspot, [1, 0]);
    assert_eq!(cursor.source, [0x0a, 0]);
    assert_eq!(cursor.mask, [0xfb, 0xfe]);
    assert_eq!(DestroyCursor(handle), 1);
    assert_eq!(DestroyCursor(handle), 0);
}
