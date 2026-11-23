//! GDI+ startup and PNG bitmap bridging for PE32 guests.

use super::{low_allocate, Allocations};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Mutex,
};

type Bitmap = (usize, usize, Vec<u32>);
static BITMAPS: Mutex<Option<HashMap<u32, Bitmap>>> = Mutex::new(None);
static NEXT: AtomicU32 = AtomicU32::new(0x5100_0000);
static STARTUPS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

const INVALID: u32 = 2;
const OUT_OF_MEMORY: u32 = 3;
const NOT_INITIALIZED: u32 = 18;

fn handle() -> u32 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn store(image: Bitmap) -> u32 {
    let handle = handle();
    BITMAPS
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(handle, image);
    handle
}

unsafe fn output(address: u32, value: u32) {
    unsafe { (address as *mut u32).write_unaligned(value) };
}

pub fn startup(a: &[u32], hook: u32, unhook: u32) -> u32 {
    if a[0] == 0 || a[1] == 0 {
        return INVALID;
    }
    let input = unsafe { (a[1] as *const [u32; 4]).read_unaligned() };
    if input[0] != 1 {
        return 17;
    }
    if input[2] != 0 {
        if a[2] == 0 {
            return INVALID;
        }
        unsafe {
            output(a[2], hook);
            output(a[2] + 4, unhook);
        }
    }
    let token = handle();
    STARTUPS.lock().unwrap().push(token);
    unsafe { output(a[0], token) };
    0
}

pub unsafe fn dispatch(
    name: &str,
    a: &[u32],
    allocations: &Mutex<Allocations>,
) -> Option<(u32, u32)> {
    Some(match name {
        "NotificationHook" => {
            if a[0] == 0 {
                return Some((1, INVALID));
            }
            if STARTUPS.lock().unwrap().is_empty() {
                return Some((1, NOT_INITIALIZED));
            }
            unsafe { output(a[0], handle()) };
            (1, 0)
        }
        "NotificationUnhook" => (1, 0),
        "GdiplusShutdown" => {
            let mut startups = STARTUPS.lock().unwrap();
            startups.retain(|&token| token != a[0]);
            if startups.is_empty() {
                *BITMAPS.lock().unwrap() = None;
            }
            (1, 0)
        }
        "GdipAlloc" => (1, low_allocate(allocations, a[0] as usize)),
        "GdipFree" => {
            allocations.lock().unwrap().remove(&a[0]);
            (1, 0)
        }
        "GdipCreateBitmapFromFile" => {
            if a[0] == 0 || a[1] == 0 {
                return Some((2, INVALID));
            }
            unsafe { output(a[1], 0) };
            if STARTUPS.lock().unwrap().is_empty() {
                return Some((2, NOT_INITIALIZED));
            }
            let path = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
            let bytes = match mead_winapi::storage::host_path(&path).and_then(std::fs::read) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some((2, 10)),
                Err(_) => return Some((2, 1)),
            };
            let Some(image) = mead_winapi::user32::decode_png_pixels(&bytes) else {
                return Some((2, 13));
            };
            unsafe { output(a[1], store(image)) };
            (2, 0)
        }
        "GdipCloneImage" => {
            if a[1] == 0 {
                return Some((2, INVALID));
            }
            let image = BITMAPS
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|items| items.get(&a[0]))
                .cloned();
            let Some(image) = image else {
                return Some((2, INVALID));
            };
            unsafe { output(a[1], store(image)) };
            (2, 0)
        }
        "GdipDisposeImage" => {
            let removed = BITMAPS
                .lock()
                .unwrap()
                .as_mut()
                .and_then(|items| items.remove(&a[0]));
            (1, if removed.is_some() { 0 } else { INVALID })
        }
        "GdipCreateHBITMAPFromBitmap" => {
            if a[1] == 0 {
                return Some((3, INVALID));
            }
            let images = BITMAPS.lock().unwrap();
            let Some((width, height, pixels)) = images.as_ref().and_then(|items| items.get(&a[0]))
            else {
                return Some((3, INVALID));
            };
            let info = [
                40,
                *width as u32,
                (-(*height as i32)) as u32,
                0x0020_0001,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            let mut bits = std::ptr::null_mut();
            let bitmap = unsafe {
                mead_winapi::user32::CreateDIBSection(0, info.as_ptr().cast(), 0, &mut bits, 0, 0)
            };
            if bitmap == 0 || bits.is_null() {
                return Some((3, OUT_OF_MEMORY));
            }
            let background = a[2];
            for (index, &pixel) in pixels.iter().enumerate() {
                let alpha = pixel >> 24;
                let channel = |shift| {
                    ((((pixel >> shift) & 255u32) * alpha
                        + ((background >> shift) & 255u32) * (255 - alpha)
                        + 127u32)
                        / 255u32)
                        << shift
                };
                let opaque = 0xff00_0000u32 | channel(16) | channel(8) | channel(0);
                unsafe { bits.cast::<u32>().add(index).write_unaligned(opaque) };
            }
            unsafe { output(a[1], bitmap as u32) };
            (3, 0)
        }
        _ => return None,
    })
}
