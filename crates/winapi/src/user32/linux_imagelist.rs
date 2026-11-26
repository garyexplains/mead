//! Owned common-controls image lists on Linux.

use super::{linux_gdi, linux_toolbar_bitmap::Image};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    LazyLock, Mutex,
};

struct ImageList {
    size: (i32, i32),
    images: Vec<Image>,
    background: u32,
}

static LISTS: LazyLock<Mutex<HashMap<usize, ImageList>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static ICONS: LazyLock<Mutex<HashMap<usize, Image>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicUsize = AtomicUsize::new(0x100a_1000);

fn dims(width: i32, height: i32) -> bool {
    (1..=4096).contains(&width) && (1..=4096).contains(&height)
}

pub(super) fn load_icon(module: usize, name: *const u16, width: i32, height: i32) -> Option<usize> {
    let (bytes, size) = unsafe { crate::resources::find_resource_by_name_or_id(module, 14, name) }?;
    let bytes = unsafe { std::slice::from_raw_parts(bytes, size) };
    let count = u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?) as usize;
    let entries = bytes.get(6..6 + count * 14)?.chunks_exact(14);
    let desired = if width <= 0 { 32 } else { width };
    let desired_height = if height <= 0 { desired } else { height };
    let dim = |value| if value == 0 { 256 } else { i32::from(value) };
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|entry| {
        (
            dim(entry[0]).abs_diff(desired) + dim(entry[1]).abs_diff(desired_height),
            std::cmp::Reverse(u16::from_le_bytes([entry[6], entry[7]])),
        )
    });
    for entry in entries {
        let id = u16::from_le_bytes(entry[12..14].try_into().ok()?);
        let Some((bytes, size)) = crate::resources::find_resource_in_memory(module, 3, id.into()) else {
            continue;
        };
        let bytes = unsafe { std::slice::from_raw_parts(bytes, size) };
        if let Some(image) = Image::from_icon_dib(bytes).or_else(|| decode_png(bytes)) {
            let handle = NEXT.fetch_add(1, Ordering::Relaxed);
            ICONS.lock().unwrap().insert(handle, image);
            return Some(handle);
        }
    }
    None
}

pub(super) fn icon_image(handle: usize) -> Option<Image> {
    ICONS.lock().unwrap().get(&handle).cloned()
}

pub(super) fn destroy_icon(handle: usize) -> bool {
    ICONS.lock().unwrap().remove(&handle).is_some()
}

pub extern "win64" fn ImageList_Create(
    width: i32,
    height: i32,
    _flags: u32,
    initial: i32,
    _grow: i32,
) -> usize {
    if !dims(width, height) || initial < 0 {
        return 0;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    LISTS.lock().unwrap().insert(
        handle,
        ImageList {
            size: (width, height),
            images: Vec::new(),
            background: u32::MAX,
        },
    );
    handle
}

pub extern "win64" fn ImageList_AddMasked(handle: usize, bitmap: usize, mask: u32) -> i32 {
    let Some(bitmap) = super::linux_gdi::bitmap_image(bitmap) else {
        return -1;
    };
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return -1;
    };
    let (width, height) = (list.size.0 as usize, list.size.1 as usize);
    if bitmap.width < width || bitmap.height < height {
        return -1;
    }
    let match_color = ((mask & 255) << 16) | (mask & 0xff00) | ((mask >> 16) & 255);
    let first = list.images.len() as i32;
    for left in (0..bitmap.width / width).map(|i| i * width) {
        let mut pixels = Vec::with_capacity(width * height);
        for row in bitmap.pixels.chunks_exact(bitmap.width).take(height) {
            pixels.extend(row[left..left + width].iter().map(|&pixel| {
                if mask != u32::MAX && pixel & 0xffffff == match_color {
                    0
                } else {
                    pixel | 0xff000000
                }
            }));
        }
        list.images.push(Image {
            width,
            height,
            pixels,
        });
    }
    first
}

pub extern "win64" fn ImageList_Destroy(handle: usize) -> i32 {
    i32::from(LISTS.lock().unwrap().remove(&handle).is_some())
}

pub extern "win64" fn ImageList_SetBkColor(handle: usize, color: u32) -> u32 {
    LISTS
        .lock()
        .unwrap()
        .get_mut(&handle)
        .map_or(u32::MAX, |list| {
            std::mem::replace(&mut list.background, color)
        })
}

pub extern "win64" fn ImageList_SetIconSize(handle: usize, width: i32, height: i32) -> i32 {
    if !dims(width, height) {
        return 0;
    }
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    list.size = (width, height);
    list.images.clear();
    1
}

pub unsafe extern "win64" fn ImageList_GetIconSize(
    handle: usize,
    width: *mut i32,
    height: *mut i32,
) -> i32 {
    let lists = LISTS.lock().unwrap();
    let Some(list) = lists.get(&handle) else {
        return 0;
    };
    if width.is_null() || height.is_null() {
        return 0;
    }
    unsafe {
        width.write_unaligned(list.size.0);
        height.write_unaligned(list.size.1);
    }
    1
}

pub extern "win64" fn ImageList_Remove(handle: usize, index: i32) -> i32 {
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    if index == -1 {
        list.images.clear();
    } else if let Some(index) = usize::try_from(index)
        .ok()
        .filter(|&index| index < list.images.len())
    {
        list.images.remove(index);
    } else {
        return 0;
    }
    1
}

pub extern "win64" fn ImageList_ReplaceIcon(handle: usize, index: i32, icon: usize) -> i32 {
    let Some(image) = ICONS.lock().unwrap().get(&icon).cloned() else {
        return -1;
    };
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return -1;
    };
    if index == -1 {
        let index = list.images.len() as i32;
        list.images.push(image);
        index
    } else if let Some(target) = list.images.get_mut(index as usize) {
        *target = image;
        index
    } else {
        -1
    }
}

pub(super) fn image(handle: usize, index: i32) -> Option<(Image, (i32, i32))> {
    let lists = LISTS.lock().unwrap();
    let list = lists.get(&handle)?;
    Some((list.images.get(index as usize)?.clone(), list.size))
}

pub extern "win64" fn ImageList_Draw(
    handle: usize,
    index: i32,
    dc: usize,
    x: i32,
    y: i32,
    _style: u32,
) -> i32 {
    let Some((image, (width, height))) = image(handle, index) else {
        return 0;
    };
    i32::from(linux_gdi::draw_image(
        dc,
        &image,
        [x, y, x.saturating_add(width), y.saturating_add(height)],
        (width, height),
    ))
}

pub(super) fn decode_png(bytes: &[u8]) -> Option<Image> {
    use mead_host::linux_x11::HostLibrary;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    #[repr(C)]
    struct PngImage {
        state: *mut u8,
        version: u32,
        width: u32,
        height: u32,
        format: u32,
        flags: u32,
        colors: u32,
        error: u32,
        message: [u8; 64],
    }
    struct Png {
        begin: unsafe extern "C" fn(*mut PngImage, *const u8, usize) -> i32,
        finish: unsafe extern "C" fn(*mut PngImage, *const u8, *mut u8, i32, *mut u8) -> i32,
        free: unsafe extern "C" fn(*mut PngImage),
    }
    static PNG: LazyLock<Option<Png>> = LazyLock::new(|| {
        let lib = HostLibrary::load("libpng16.so.16")?;
        Some(unsafe {
            Png {
                begin: std::mem::transmute(lib.symbol("png_image_begin_read_from_memory")?),
                finish: std::mem::transmute(lib.symbol("png_image_finish_read")?),
                free: std::mem::transmute(lib.symbol("png_image_free")?),
            }
        })
    });
    let png = PNG.as_ref()?;
    let mut image: PngImage = unsafe { std::mem::zeroed() };
    image.version = 1;
    if unsafe { (png.begin)(&mut image, bytes.as_ptr(), bytes.len()) } == 0 {
        unsafe { (png.free)(&mut image) };
        return None;
    }
    if !dims(image.width as i32, image.height as i32) {
        unsafe { (png.free)(&mut image) };
        return None;
    }
    let (width, height) = (image.width as usize, image.height as usize);
    image.format = 3; // PNG_FORMAT_RGBA
    let mut rgba = vec![0; width * height * 4];
    let success = unsafe {
        (png.finish)(
            &mut image,
            std::ptr::null(),
            rgba.as_mut_ptr(),
            0,
            std::ptr::null_mut(),
        )
    };
    unsafe { (png.free)(&mut image) };
    (success != 0).then(|| Image {
        width,
        height,
        pixels: rgba
            .chunks_exact(4)
            .map(|pixel| u32::from_be_bytes([pixel[3], pixel[0], pixel[1], pixel[2]]))
            .collect(),
    })
}
