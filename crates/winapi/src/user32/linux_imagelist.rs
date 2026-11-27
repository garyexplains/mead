//! Owned common-controls image lists on Linux.

use super::{linux_gdi, linux_toolbar_bitmap::Image};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    LazyLock, Mutex,
};

const OVERLAY_COUNT: usize = 15;
const ILD_TRANSPARENT: u32 = 1;
const ILD_BLEND25: u32 = 2;
const ILD_BLEND50: u32 = 4;
const ILD_MASK: u32 = 0x10;
const ILD_IMAGE: u32 = 0x20;
const ILD_OVERLAYMASK: u32 = 0x0f00;
const CLR_NONE: u32 = u32::MAX;
const CLR_DEFAULT: u32 = 0xff00_0000;

const ATLAS_COLUMNS: usize = 4;

struct ImageList {
    size: (i32, i32),
    images: Vec<Image>,
    background: u32,
    masked: bool,
    overlays: [Option<usize>; OVERLAY_COUNT],
    atlas: Option<ImageAtlas>,
}

struct ImageAtlas {
    color: usize,
    mask: usize,
}

impl Drop for ImageAtlas {
    fn drop(&mut self) {
        linux_gdi::release_image_list_bitmap(self.color);
        linux_gdi::release_image_list_bitmap(self.mask);
    }
}

impl Clone for ImageList {
    fn clone(&self) -> Self {
        Self {
            size: self.size,
            images: self.images.clone(),
            background: self.background,
            masked: self.masked,
            overlays: self.overlays,
            atlas: None,
        }
    }
}

impl ImageList {
    fn image_rect(&self, index: usize) -> Option<[i32; 4]> {
        self.images.get(index)?;
        let (width, height) = self.size;
        let left = (index % ATLAS_COLUMNS) as i32 * width;
        let bottom = i32::try_from(index / ATLAS_COLUMNS + 1).ok()?.checked_mul(height)?;
        Some([left, bottom - height, left + width, bottom])
    }

    fn build_atlas(&self) -> Option<ImageAtlas> {
        let width = self.size.0 as usize * ATLAS_COLUMNS;
        let height = (self.size.1 as usize).checked_mul(self.images.len().div_ceil(ATLAS_COLUMNS))?;
        let area = linux_gdi::pixel_count((width.try_into().ok()?, height.try_into().ok()?))?;
        let mut pixels = Vec::new();
        pixels.try_reserve_exact(area).ok()?;
        pixels.resize(area, 0);
        for (index, image) in self.images.iter().enumerate() {
            let [left, top, right, bottom] = self.image_rect(index)?;
            let (tile_width, tile_height) = ((right - left) as usize, (bottom - top) as usize);
            for y in 0..tile_height {
                let source_row = y * image.height / tile_height * image.width;
                let target_row = (top as usize + y) * width + left as usize;
                for x in 0..tile_width {
                    pixels[target_row + x] = image.pixels[source_row + x * image.width / tile_width];
                }
            }
        }
        let mut atlas = ImageAtlas {
            color: linux_gdi::image_list_bitmap(width as i32, height as i32, &pixels)?,
            mask: 0,
        };
        if self.masked {
            for pixel in &mut pixels {
                *pixel = if *pixel >> 24 == 0 { u32::MAX } else { 0xff00_0000 };
            }
            atlas.mask = linux_gdi::image_list_bitmap(width as i32, height as i32, &pixels)?;
        }
        Some(atlas)
    }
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

pub(crate) fn store_icon(width: usize, height: usize, pixels: Vec<u32>) -> usize {
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    ICONS.lock().unwrap().insert(handle, Image { width, height, pixels });
    handle
}

pub(crate) unsafe extern "win64" fn CreateIconFromResource(
    data: *const u8, length: u32, icon: i32, version: u32,
) -> usize {
    unsafe { CreateIconFromResourceEx(data, length, icon, version, 0, 0, 0x8040) }
}

pub(crate) unsafe extern "win64" fn CreateIconFromResourceEx(
    data: *const u8, length: u32, icon: i32, version: u32,
    width: i32, height: i32, flags: u32,
) -> usize {
    if data.is_null() || length == 0 || version != 0x0003_0000 || width < 0 || height < 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    if icon == 0 || flags & 1 != 0 {
        mead_rt::set_guest_last_error(50); // Cursor resources and monochrome conversion need separate handling.
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, length as usize) };
    let Some(image) = Image::from_icon_dib(bytes).or_else(|| decode_png(bytes)) else {
        mead_rt::set_guest_last_error(13);
        return 0;
    };
    let default_size = flags & 0x40 != 0;
    let width = if width > 0 { width as usize } else if default_size { 32 } else { image.width };
    let height = if height > 0 { height as usize } else if default_size { 32 } else { image.height };
    if linux_gdi::pixel_count((width as u32, height as u32)).is_none() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    store_sized_icon(image, width, height).unwrap_or_else(|| {
        mead_rt::set_guest_last_error(8);
        0
    })
}

fn store_sized_icon(image: Image, width: usize, height: usize) -> Option<usize> {
    if (width, height) == (image.width, image.height) {
        return Some(store_icon(width, height, image.pixels));
    }
    let count = linux_gdi::pixel_count((width as u32, height as u32))?;
    let mut pixels = Vec::new();
    pixels.try_reserve_exact(count).ok()?;
    for y in 0..height {
        let row = (y * image.height / height) * image.width;
        for x in 0..width {
            pixels.push(image.pixels[row + x * image.width / width]);
        }
    }
    Some(store_icon(width, height, pixels))
}

#[test]
fn icon_resource_decodes_dib_and_honors_requested_dimensions() {
    let mut dib = [0u8; 48];
    dib[..4].copy_from_slice(&40u32.to_le_bytes());
    dib[4..8].copy_from_slice(&1u32.to_le_bytes());
    dib[8..12].copy_from_slice(&2u32.to_le_bytes());
    dib[12..14].copy_from_slice(&1u16.to_le_bytes());
    dib[14..16].copy_from_slice(&32u16.to_le_bytes());
    dib[40..44].copy_from_slice(&[0, 0, 255, 255]);
    let handle = unsafe {
        CreateIconFromResourceEx(dib.as_ptr(), dib.len() as u32, 1, 0x30000, 2, 3, 0)
    };
    assert_ne!(handle, 0);
    {
        let icons = ICONS.lock().unwrap();
        let icon = &icons[&handle];
        assert_eq!((icon.width, icon.height), (2, 3));
        assert_eq!(icon.pixels, [0xffff_0000; 6]);
    }
    assert!(destroy_icon(handle));
}

pub(crate) fn file_icon_count(bytes: &[u8]) -> usize {
    if bytes.starts_with(&[0, 0, 1, 0]) {
        let Some(count) = bytes.get(4..6) else { return 0 };
        let count = u16::from_le_bytes([count[0], count[1]]) as usize;
        return usize::from(count != 0 && bytes.get(6..6 + count * 16).is_some());
    }
    let Ok(image) = mead_pe::Image::parse(bytes) else { return 0 };
    image.resources()
        .and_then(|resources| resources.find_id(14)?.directory())
        .map_or(0, |directory| directory.entries.len())
}

pub(crate) fn decode_file_icon(bytes: &[u8], index: i32, size: i32) -> Option<usize> {
    fn best<'a>(entries: impl Iterator<Item = (i32, i32, &'a [u8])>, size: i32) -> Option<usize> {
        let size = size.clamp(1, 256);
        let mut entries: Vec<_> = entries.collect();
        entries.sort_by_key(|&(width, height, _)| width.abs_diff(size) + height.abs_diff(size));
        for (_, _, bytes) in entries {
            if let Some(image) = Image::from_icon_dib(bytes).or_else(|| decode_png(bytes)) {
                return store_sized_icon(image, size as usize, size as usize);
            }
        }
        None
    }
    let dim = |value: u8| if value == 0 { 256 } else { i32::from(value) };
    if bytes.starts_with(&[0, 0, 1, 0]) && index == 0 {
        let count = u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?) as usize;
        return best(bytes.get(6..6 + count * 16)?.chunks_exact(16).filter_map(|entry| {
            let length = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
            Some((dim(entry[0]), dim(entry[1]), bytes.get(offset..offset.checked_add(length)?)?))
        }), size);
    }

    let pe = mead_pe::Image::parse(bytes).ok()?;
    let resources = pe.resources()?;
    let groups = resources.find_id(14)?.directory()?;
    let group = if index < 0 { groups.find_id(index.unsigned_abs())? }
        else { groups.entries.get(index as usize)? };
    let group = group.directory()?.first_data()?.bytes;
    let count = u16::from_le_bytes(group.get(4..6)?.try_into().ok()?) as usize;
    best(group.get(6..6 + 14 * count)?.chunks_exact(14).filter_map(|entry| {
        let id = u16::from_le_bytes(entry[12..14].try_into().ok()?);
        let icon = resources.find_data_by_id_path(&[3, u32::from(id)])?;
        Some((dim(entry[0]), dim(entry[1]), icon.bytes))
    }), size)
}

pub(crate) fn icon_pixels(handle: usize) -> Option<(usize, usize, Vec<u32>)> {
    icon_image(handle).map(|image| (image.width, image.height, image.pixels))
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
    flags: u32,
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
            masked: flags & 1 != 0,
            overlays: [None; OVERLAY_COUNT],
            atlas: None,
        },
    );
    handle
}

fn bitmap_pixel(bitmap: &Image, mask: Option<&Image>, x: usize, y: usize) -> u32 {
    if let Some(mask) = mask {
        if x < mask.width && y < mask.height
            && mask.pixels[y * mask.width + x] & 0xffffff != 0
        {
            return 0;
        }
    }
    bitmap.pixels[y * bitmap.width + x]
}

pub extern "win64" fn ImageList_Add(handle: usize, bitmap: usize, mask: usize) -> i32 {
    let Some(bitmap) = linux_gdi::bitmap_image(bitmap) else {
        return -1;
    };
    let mask_image = linux_gdi::bitmap_image(mask);
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return -1;
    };
    if list.masked && mask != 0 && mask_image.is_none() {
        return -1;
    }
    let mask = mask_image.as_ref().filter(|_| list.masked);
    let (width, height) = (list.size.0 as usize, list.size.1 as usize);
    let count = bitmap.width / width;
    let first = list.images.len();
    if count > (i32::MAX as usize).saturating_sub(first)
        || list.images.try_reserve(count).is_err()
    {
        return -1;
    }
    list.atlas = None;
    for index in 0..count {
        let mut pixels = vec![0; width * height];
        for (y, row) in pixels.chunks_exact_mut(width).take(bitmap.height).enumerate() {
            for (x, pixel) in row.iter_mut().enumerate() {
                *pixel = bitmap_pixel(&bitmap, mask, index * width + x, y);
            }
        }
        list.images.push(Image { width, height, pixels });
    }
    first as i32
}

pub extern "win64" fn ImageList_Replace(handle: usize, index: i32, bitmap: usize, mask: usize) -> i32 {
    let Some(bitmap) = linux_gdi::bitmap_image(bitmap) else {
        return 0;
    };
    let mask_image = linux_gdi::bitmap_image(mask);
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    if list.masked && mask != 0 && mask_image.is_none() {
        return 0;
    }
    let Some(target) = list.images.get_mut(index as usize) else {
        return 0;
    };
    let mask = mask_image.as_ref().filter(|_| list.masked);
    let (width, height) = (list.size.0 as usize, list.size.1 as usize);
    let mut pixels = Vec::with_capacity(width * height);
    for y in 0..height {
        for x in 0..width {
            pixels.push(bitmap_pixel(&bitmap, mask, x * bitmap.width / width, y * bitmap.height / height));
        }
    }
    *target = Image { width, height, pixels };
    list.atlas = None;
    1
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
    list.atlas = None;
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

pub extern "win64" fn ImageList_Duplicate(handle: usize) -> usize {
    let mut lists = LISTS.lock().unwrap();
    let Some(copy) = lists.get(&handle).cloned() else {
        return 0;
    };
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    lists.insert(handle, copy);
    handle
}

pub extern "win64" fn ImageList_Copy(
    destination: usize,
    destination_index: i32,
    source: usize,
    source_index: i32,
    flags: u32,
) -> i32 {
    const ILCF_MOVE: u32 = 0;
    const ILCF_SWAP: u32 = 1;

    if destination != source || destination_index < 0 || source_index < 0 {
        return 0;
    }
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&destination) else {
        return 0;
    };
    let (destination_index, source_index) = (destination_index as usize, source_index as usize);
    if destination_index >= list.images.len() || source_index >= list.images.len() {
        return 0;
    }
    match flags {
        ILCF_MOVE => {
            if destination_index != source_index {
                list.images[destination_index] = list.images[source_index].clone();
            }
        }
        ILCF_SWAP => list.images.swap(destination_index, source_index),
        _ => return 0,
    }
    list.atlas = None;
    1
}

pub extern "win64" fn ImageList_Destroy(handle: usize) -> i32 {
    i32::from(LISTS.lock().unwrap().remove(&handle).is_some())
}

pub extern "win64" fn ImageList_GetBkColor(handle: usize) -> u32 {
    LISTS.lock().unwrap().get(&handle).map_or(u32::MAX, |list| list.background)
}

pub extern "win64" fn ImageList_GetImageCount(handle: usize) -> i32 {
    LISTS.lock().unwrap().get(&handle).map_or(0, |list| list.images.len() as i32)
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

pub extern "win64" fn ImageList_SetImageCount(handle: usize, count: u32) -> i32 {
    if count > i32::MAX as u32 {
        return 0;
    }
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    let count = count as usize;
    if list.images.try_reserve_exact(count.saturating_sub(list.images.len())).is_err() {
        return 0;
    }
    list.atlas = None;
    for slot in &mut list.overlays {
        if slot.is_some_and(|index| index >= count) {
            *slot = None;
        }
    }
    list.images.resize_with(count, || Image { width: 1, height: 1, pixels: vec![0] });
    1
}

pub extern "win64" fn ImageList_SetIconSize(handle: usize, width: i32, height: i32) -> i32 {
    if !dims(width, height) {
        return 0;
    }
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    list.atlas = None;
    list.size = (width, height);
    list.images.clear();
    list.overlays.fill(None);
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

/// # Safety
/// A non-null output points to a writable Win32 RECT.
pub unsafe extern "win64" fn ImageList_GetImageRect(
    handle: usize,
    index: i32,
    output: *mut [i32; 4],
) -> i32 {
    if output.is_null() || index < 0 {
        return 0;
    }
    let lists = LISTS.lock().unwrap();
    let Some(list) = lists.get(&handle) else {
        return 0;
    };
    let Some(rect) = list.image_rect(index as usize) else {
        return 0;
    };
    unsafe { output.write_unaligned(rect) };
    1
}

pub unsafe extern "win64" fn ImageList_GetImageInfo(handle: usize, index: i32, output: *mut u8) -> i32 {
    unsafe { get_image_info(handle, index, output, false) }
}

/// # Safety
/// A non-null output points to a writable IMAGEINFO for the specified guest ABI.
pub unsafe fn get_image_info(handle: usize, index: i32, output: *mut u8, x86: bool) -> i32 {
    if output.is_null() {
        return 0;
    }
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    let Some(rect) = list.image_rect(index as usize) else {
        return 0;
    };
    if list.atlas.is_none() {
        list.atlas = list.build_atlas();
    }
    let Some(atlas) = &list.atlas else {
        return 0;
    };
    let pointer_size = if x86 { 4 } else { 8 };
    for (slot, bitmap) in [atlas.color, atlas.mask].into_iter().enumerate() {
        let field = unsafe { output.add(slot * pointer_size) };
        if x86 {
            unsafe { field.cast::<u32>().write_unaligned(bitmap as u32) };
        } else {
            unsafe { field.cast::<u64>().write_unaligned(bitmap as u64) };
        }
    }
    unsafe {
        let fields = output.add(2 * pointer_size);
        fields.cast::<[i32; 6]>().write_unaligned([0, 0, rect[0], rect[1], rect[2], rect[3]]);
    }
    1
}

pub extern "win64" fn ImageList_Remove(handle: usize, index: i32) -> i32 {
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    if index == -1 {
        list.atlas = None;
        list.images.clear();
        list.overlays.fill(None);
    } else if let Some(index) = usize::try_from(index)
        .ok()
        .filter(|&index| index < list.images.len())
    {
        list.atlas = None;
        list.images.remove(index);
        for slot in &mut list.overlays {
            *slot = match *slot {
                Some(overlay) if overlay == index => None,
                Some(overlay) if overlay > index => Some(overlay - 1),
                value => value,
            };
        }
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
        list.atlas = None;
        list.images.push(image);
        index
    } else if let Some(target) = list.images.get_mut(index as usize) {
        *target = image;
        list.atlas = None;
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

pub extern "win64" fn ImageList_GetIcon(handle: usize, index: i32, _flags: u32) -> usize {
    let Some((mut image, (width, height))) = image(handle, index) else {
        return 0;
    };
    let (width, height) = (width as usize, height as usize);
    if (image.width, image.height) != (width, height) {
        let mut pixels = Vec::with_capacity(width * height);
        for y in 0..height {
            let row = y * image.height / height * image.width;
            for x in 0..width {
                pixels.push(image.pixels[row + x * image.width / width]);
            }
        }
        image = Image { width, height, pixels };
    }
    let icon = NEXT.fetch_add(1, Ordering::Relaxed);
    ICONS.lock().unwrap().insert(icon, image);
    icon
}

pub extern "win64" fn ImageList_SetOverlayImage(handle: usize, index: i32, overlay: i32) -> i32 {
    let mut lists = LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&handle) else {
        return 0;
    };
    if !(1..=OVERLAY_COUNT as i32).contains(&overlay) {
        return 0;
    }
    let image = match index {
        -1 => None,
        index if (index as usize) < list.images.len() => Some(index as usize),
        _ => return 0,
    };
    list.overlays[overlay as usize - 1] = image;
    1
}

fn composite_pixel(base: u32, overlay: u32) -> u32 {
    let opacity = overlay >> 24;
    let base_weight = (base >> 24) * (255 - opacity);
    let overlay_weight = opacity * 255;
    let weight = base_weight + overlay_weight;
    if weight == 0 {
        return 0;
    }
    let mut result = ((weight + 127) / 255) << 24;
    for shift in [0, 8, 16] {
        let base_channel = (base >> shift) & 255;
        let overlay_channel = (overlay >> shift) & 255;
        let channel = (base_channel * base_weight + overlay_channel * overlay_weight + weight / 2)
            / weight;
        result |= channel << shift;
    }
    result
}

pub extern "win64" fn ImageList_Merge(
    first: usize,
    first_index: i32,
    second: usize,
    second_index: i32,
    dx: i32,
    dy: i32,
) -> usize {
    let mut lists = LISTS.lock().unwrap();
    let (Some(first), Some(second)) = (lists.get(&first), lists.get(&second)) else {
        return 0;
    };

    let left = dx.min(0);
    let top = dy.min(0);
    let right = first.size.0.max(dx.saturating_add(second.size.0));
    let bottom = first.size.1.max(dy.saturating_add(second.size.1));
    let size = (right.saturating_sub(left), bottom.saturating_sub(top));
    if !dims(size.0, size.1) {
        return 0;
    }
    let (width, height) = (size.0 as usize, size.1 as usize);
    let mut pixels = Vec::new();
    if pixels.try_reserve_exact(width * height).is_err() {
        return 0;
    }
    pixels.resize(width * height, 0);
    for (list, index, x, y) in [
        (first, first_index, -left, -top),
        (second, second_index, dx - left, dy - top),
    ] {
        let Some(image) = list.images.get(index as usize) else {
            continue;
        };
        let (entry_width, entry_height) = (list.size.0 as usize, list.size.1 as usize);
        for row in 0..entry_height {
            let source_row = row * image.height / entry_height * image.width;
            let destination_row = (y as usize + row) * width + x as usize;
            for column in 0..entry_width {
                let source = image.pixels[source_row + column * image.width / entry_width];
                let destination = &mut pixels[destination_row + column];
                *destination = composite_pixel(*destination, source);
            }
        }
    }

    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    lists.insert(handle, ImageList {
        size,
        images: vec![Image { width, height, pixels }],
        background: CLR_NONE,
        masked: true,
        overlays: [None; OVERLAY_COUNT],
        atlas: None,
    });
    handle
}

fn draw_entry(handle: usize, index: i32, style: u32) -> Option<(Image, (i32, i32), u32, bool)> {
    let lists = LISTS.lock().unwrap();
    let list = lists.get(&handle)?;
    let base = list.images.get(index as usize)?;
    let overlay_slot = ((style & ILD_OVERLAYMASK) >> 8) as usize;
    let overlay = overlay_slot.checked_sub(1)
        .and_then(|slot| list.overlays[slot])
        .and_then(|index| list.images.get(index));
    let Some(overlay) = overlay else {
        return Some((base.clone(), list.size, list.background, list.masked));
    };
    let (width, height) = (list.size.0 as usize, list.size.1 as usize);
    let mut pixels = Vec::with_capacity(width * height);
    for y in 0..height {
        let base_row = y * base.height / height * base.width;
        let overlay_row = y * overlay.height / height * overlay.width;
        for x in 0..width {
            let under = base.pixels[base_row + x * base.width / width];
            let over = overlay.pixels[overlay_row + x * overlay.width / width];
            pixels.push(composite_pixel(under, over));
        }
    }
    Some((Image { width, height, pixels }, list.size, list.background, list.masked))
}

pub extern "win64" fn ImageList_Draw(
    handle: usize,
    index: i32,
    dc: usize,
    x: i32,
    y: i32,
    style: u32,
) -> i32 {
    ImageList_DrawEx(handle, index, dc, x, y, 0, 0, CLR_DEFAULT, CLR_DEFAULT, style)
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn ImageList_DrawEx(
    handle: usize,
    index: i32,
    dc: usize,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    background: u32,
    foreground: u32,
    style: u32,
) -> i32 {
    draw_parameters(DrawParameters {
        handle, index, dc, origin: [x, y], extent: (width, height), offset: (0, 0),
        background, foreground, style, opacity: 255,
    })
}

struct DrawParameters {
    handle: usize,
    index: i32,
    dc: usize,
    origin: [i32; 2],
    extent: (i32, i32),
    offset: (i32, i32),
    background: u32,
    foreground: u32,
    style: u32,
    opacity: u32,
}

pub unsafe extern "win64" fn ImageList_DrawIndirect(parameters: *const u8) -> i32 {
    unsafe { draw_indirect(parameters, false) }
}

/// # Safety
/// The guest pointer must address a readable IMAGELISTDRAWPARAMS of the declared size.
pub unsafe fn draw_indirect(parameters: *const u8, x86: bool) -> i32 {
    unsafe { draw_indirect_with_list(parameters, x86, None) }
}

pub(crate) unsafe fn draw_indirect_with_list(
    parameters: *const u8,
    x86: bool,
    list: Option<usize>,
) -> i32 {
    if parameters.is_null() {
        return 0;
    }
    let read = |offset| unsafe { parameters.add(offset).cast::<u32>().read_unaligned() };
    let size = read(0);
    let (handle_offset, index_offset, dc_offset, fields_offset, full_size) = if x86 {
        (4, 8, 12, 16, 68)
    } else {
        (8, 16, 24, 32, 88)
    };
    if size < (fields_offset + 40) as u32 {
        return 0;
    }
    let handle = |offset| {
        if x86 { read(offset) as usize }
        else { unsafe { parameters.add(offset).cast::<u64>().read_unaligned() as usize } }
    };
    let field = |index: usize| read(fields_offset + index * 4);
    let style = field(8);
    const ILD_ROP: u32 = 0x40;
    const SRCCOPY: u32 = 0x00cc_0020;
    const ILS_ALPHA: u32 = 8;
    if style & ILD_ROP != 0 && field(9) != SRCCOPY {
        return 0;
    }
    let opacity = if size >= full_size && field(10) & ILS_ALPHA != 0 {
        field(11).min(255)
    } else {
        255
    };
    draw_parameters(DrawParameters {
        handle: list.unwrap_or_else(|| handle(handle_offset)),
        index: read(index_offset) as i32,
        dc: handle(dc_offset),
        origin: [field(0) as i32, field(1) as i32],
        extent: (field(2) as i32, field(3) as i32),
        offset: (field(4) as i32, field(5) as i32),
        background: field(6),
        foreground: field(7),
        style,
        opacity,
    })
}

fn draw_parameters(parameters: DrawParameters) -> i32 {
    let DrawParameters {
        handle, index, dc, origin, extent: (width, height), offset,
        background, foreground, style, opacity,
    } = parameters;
    if width < 0 || height < 0 || offset.0 < 0 || offset.1 < 0 {
        return 0;
    }
    let Some((image, size, list_background, masked)) = draw_entry(handle, index, style) else {
        return 0;
    };
    let available = (size.0 - offset.0, size.1 - offset.1);
    if available.0 <= 0 || available.1 <= 0 {
        return 0;
    }
    let width = if width == 0 { available.0 } else { width.min(available.0) };
    let height = if height == 0 { available.1 } else { height.min(available.1) };
    let background = if masked && style & ILD_TRANSPARENT != 0 {
        CLR_NONE
    } else if background == CLR_DEFAULT {
        list_background
    } else {
        background
    };
    let foreground = if foreground == CLR_DEFAULT { super::GetSysColor(13) } else { foreground };
    let blend = if !masked { 0 } else if style & ILD_BLEND50 != 0 { 128 }
        else if style & ILD_BLEND25 != 0 { 64 } else { 0 };
    i32::from(linux_gdi::draw_image_list_entry(
        dc, &image, origin, (width, height), size, offset, opacity,
        (background != CLR_NONE).then_some(background),
        (foreground != CLR_NONE).then_some(foreground),
        blend, masked && style & ILD_MASK != 0, style & ILD_IMAGE != 0,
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

#[test]
fn duplicate_image_list_owns_independent_images_and_settings() {
    let original = ImageList_Create(1, 1, 0, 1, 1);
    LISTS.lock().unwrap().get_mut(&original).unwrap().images.push(Image {
        width: 1, height: 1, pixels: vec![0xff12_3456],
    });
    ImageList_SetBkColor(original, 0x123456);
    let duplicate = ImageList_Duplicate(original);
    assert_ne!(duplicate, 0);
    assert_ne!(duplicate, original);
    assert_eq!(ImageList_Remove(original, 0), 1);
    assert_eq!(ImageList_Destroy(original), 1);
    assert_eq!(ImageList_GetImageCount(duplicate), 1);
    assert_eq!(ImageList_GetBkColor(duplicate), 0x123456);
    assert_eq!(LISTS.lock().unwrap()[&duplicate].images[0].pixels, [0xff12_3456]);
    assert_eq!(ImageList_Destroy(duplicate), 1);
    assert_eq!(ImageList_Duplicate(original), 0);
}

#[test]
fn extracted_image_list_icon_outlives_list_and_uses_list_dimensions() {
    let list = ImageList_Create(2, 2, 0, 1, 1);
    LISTS.lock().unwrap().get_mut(&list).unwrap().images.push(Image {
        width: 1, height: 1, pixels: vec![0x8012_3456],
    });
    assert_eq!(ImageList_GetIcon(list, 1, 0), 0);
    let icon = ImageList_GetIcon(list, 0, 0);
    assert_ne!(icon, 0);
    assert_eq!(ImageList_Destroy(list), 1);
    let image = icon_image(icon).unwrap();
    assert_eq!((image.width, image.height), (2, 2));
    assert_eq!(image.pixels, [0x8012_3456; 4]);
    assert!(destroy_icon(icon));
}

#[test]
fn image_list_copy_duplicates_or_swaps_pixels_in_place() {
    let list = ImageList_Create(1, 1, 0, 1, 1);
    let other = ImageList_Duplicate(list);
    assert_eq!(ImageList_SetImageCount(other, 1), 1);
    LISTS.lock().unwrap().get_mut(&list).unwrap().images = [0x8012_3456, 0xffab_cdef, 0]
        .into_iter()
        .map(|pixel| Image { width: 1, height: 1, pixels: vec![pixel] })
        .collect();
    assert_eq!(ImageList_Copy(list, 0, other, 0, 0), 0);
    assert_eq!(ImageList_Copy(list, -1, list, 0, 1), 0);
    assert_eq!(ImageList_Copy(list, 0, list, 3, 0), 0);
    assert_eq!(ImageList_Copy(list, 0, list, 1, 1), 1);
    assert_eq!(ImageList_Copy(list, 2, list, 1, 0), 1);
    let pixels: Vec<_> = LISTS.lock().unwrap()[&list].images.iter().map(|image| image.pixels[0]).collect();
    assert_eq!(pixels, [0xffab_cdef, 0x8012_3456, 0x8012_3456]);
    assert_eq!(ImageList_Destroy(list), 1);
    assert_eq!(ImageList_Destroy(other), 1);
}

#[test]
fn bitmap_image_list_add_and_replace_preserve_masks_and_copy_pixels() {
    let list = ImageList_Create(2, 1, 1, 0, 1);
    let pixels = [0xff00_0001u32, 0x8000_0002, 0xff00_0003, 0xff00_0004];
    let bitmap = unsafe { linux_gdi::CreateBitmap(4, 1, 1, 32, pixels.as_ptr().cast()) };
    let mask = unsafe { linux_gdi::CreateBitmap(4, 1, 1, 1, [0x20, 0].as_ptr()) };
    assert_eq!(ImageList_Add(list, bitmap, mask), 0);
    assert_eq!(ImageList_GetImageCount(list), 2);
    assert_eq!(image(list, 0).unwrap().0.pixels, pixels[..2]);
    assert_eq!(image(list, 1).unwrap().0.pixels, [0, pixels[3]]);
    assert_eq!(ImageList_Replace(list, 0, bitmap, mask), 1);
    assert_eq!(ImageList_Replace(list, 2, bitmap, mask), 0);
    assert_eq!(super::DeleteObject(bitmap), 1);
    assert_eq!(super::DeleteObject(mask), 1);
    assert_eq!(image(list, 0).unwrap().0.pixels, [pixels[0], 0]);
    assert_eq!(ImageList_Destroy(list), 1);
}

#[test]
fn image_list_overlays_composite_and_follow_image_removal() {
    let list = ImageList_Create(2, 1, 1, 0, 1);
    LISTS.lock().unwrap().get_mut(&list).unwrap().images = [
        [0xff00_00ff, 0xff00_00ff],
        [0, 0],
        [0, 0x80ff_0000],
    ].into_iter().map(|pixels| Image { width: 2, height: 1, pixels: pixels.to_vec() }).collect();
    assert_eq!(ImageList_SetOverlayImage(list, 2, 0), 0);
    assert_eq!(ImageList_SetOverlayImage(list, 3, 15), 0);
    assert_eq!(ImageList_SetOverlayImage(list, 2, 15), 1);
    let duplicate = ImageList_Duplicate(list);
    assert_eq!(ImageList_Remove(list, 1), 1);
    assert_eq!(draw_entry(list, 0, 15 << 8).unwrap().0.pixels, [0xff00_00ff, 0xff80_007f]);
    assert_eq!(ImageList_SetImageCount(list, 1), 1);
    assert_eq!(ImageList_SetImageCount(list, 2), 1);
    assert_eq!(LISTS.lock().unwrap()[&list].overlays[14], None);
    assert_eq!(draw_entry(duplicate, 0, 15 << 8).unwrap().0.pixels, [0xff00_00ff, 0xff80_007f]);
    assert_eq!(ImageList_SetOverlayImage(duplicate, -1, 15), 1);
    assert_eq!(draw_entry(duplicate, 0, 15 << 8).unwrap().0.pixels, [0xff00_00ff; 2]);
    assert_eq!(ImageList_Destroy(duplicate), 1);
    assert_eq!(ImageList_Destroy(list), 1);
}

#[test]
fn draw_ex_crops_and_blends_into_a_bitmap_dc() {
    let list = ImageList_Create(2, 1, 1, 0, 1);
    let source = [0xffff_0000u32, 0xff00_ff00];
    let bitmap = unsafe { linux_gdi::CreateBitmap(2, 1, 1, 32, source.as_ptr().cast()) };
    assert_eq!(ImageList_Add(list, bitmap, 0), 0);
    let target = unsafe { linux_gdi::CreateBitmap(2, 1, 1, 32, std::ptr::null()) };
    let dc = super::CreateCompatibleDC(0);
    let previous = super::SelectObject(dc, target);
    assert_ne!(previous, 0);
    assert_eq!(ImageList_DrawEx(list, 0, dc, 0, 0, 1, 0, CLR_NONE, 0xff0000, ILD_BLEND50), 1);
    let pixels = linux_gdi::bitmap_image(target).unwrap().pixels;
    assert_eq!(pixels[0] & 0xffffff, 0x800080);
    assert_eq!(pixels[1] & 0xffffff, 0);
    assert_eq!(super::SelectObject(dc, previous), target);
    assert_eq!(super::DeleteDC(dc), 1);
    assert_eq!(super::DeleteObject(target), 1);
    assert_eq!(super::DeleteObject(bitmap), 1);
    assert_eq!(ImageList_Destroy(list), 1);
}

#[test]
fn draw_indirect_reads_win64_offsets_and_alpha() {
    let list = ImageList_Create(2, 1, 0, 0, 1);
    let source = [0xffff_0000u32, 0xff00_ff00];
    let bitmap = unsafe { linux_gdi::CreateBitmap(2, 1, 1, 32, source.as_ptr().cast()) };
    assert_eq!(ImageList_Add(list, bitmap, 0), 0);
    let target = unsafe { linux_gdi::CreateBitmap(2, 1, 1, 32, std::ptr::null()) };
    let dc = super::CreateCompatibleDC(0);
    let previous = super::SelectObject(dc, target);
    let mut params = [0u32; 22];
    params[0] = 88;
    params[2] = list as u32;
    params[6] = dc as u32;
    params[12] = 1; // xBitmap
    params[14] = CLR_NONE;
    params[18] = 8; // ILS_ALPHA
    params[19] = 128;
    assert_eq!(unsafe { ImageList_DrawIndirect(params.as_ptr().cast()) }, 1);
    let pixels = linux_gdi::bitmap_image(target).unwrap().pixels;
    assert_eq!(pixels[0] & 0xffffff, 0x008000);
    assert_eq!(pixels[1] & 0xffffff, 0);
    assert_eq!(super::SelectObject(dc, previous), target);
    assert_eq!(super::DeleteDC(dc), 1);
    assert_eq!(super::DeleteObject(target), 1);
    assert_eq!(super::DeleteObject(bitmap), 1);
    assert_eq!(ImageList_Destroy(list), 1);
}

#[test]
fn image_list_merge_offsets_and_composites_independent_sources() {
    let first = ImageList_Create(2, 1, 0, 0, 1);
    let second = ImageList_Create(2, 1, 0, 0, 1);
    for (handle, pixels) in [(first, vec![0xff00_00ff; 2]), (second, vec![0, 0x80ff_0000])] {
        LISTS.lock().unwrap().get_mut(&handle).unwrap().images.push(Image {
            width: 2, height: 1, pixels,
        });
    }
    assert_eq!(ImageList_Merge(first, 0, second, 0, i32::MIN, 0), 0);
    let merged = ImageList_Merge(first, 0, second, 0, -1, 0);
    let empty = ImageList_Merge(first, -1, second, 15, 0, 2);
    assert_eq!(ImageList_Destroy(first), 1);
    assert_eq!(ImageList_Destroy(second), 1);
    assert_eq!(ImageList_GetImageCount(merged), 1);
    let (merged_image, size) = image(merged, 0).unwrap();
    assert_eq!(size, (3, 1));
    assert_eq!(merged_image.pixels, [0, 0xff80_007f, 0xff00_00ff]);
    assert_eq!(image(empty, 0).unwrap().0.pixels, [0; 6]);
    assert_eq!(ImageList_Destroy(merged), 1);
    assert_eq!(ImageList_Destroy(empty), 1);
}
