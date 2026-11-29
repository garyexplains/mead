//! Shell icon queries for the Linux guest desktop.

use crate::user32::{self, linux_imagelist as images};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

const SMALL_ICON: u32 = 1;
const ICON: u32 = 0x100;
const SYSTEM_INDEX: u32 = 0x4000;
const SHELL_MODULE: &str = r"C:\Windows\System32\shell32.dll";

fn icon(kind: usize, size: usize) -> usize {
    let mut pixels = vec![0; size * size];
    for y in 0..size {
        for x in 0..size {
            let (x16, y16) = (x * 16 / size, y * 16 / size);
            let pixel = match kind {
                1 if (2..14).contains(&x16) && (5..13).contains(&y16) => 0xffed_b24e,
                1 if (2..7).contains(&x16) && (3..5).contains(&y16) => 0xffd3_9131,
                2 if (2..14).contains(&x16) && (3..13).contains(&y16) => {
                    if y16 < 6 {
                        0xff3c_71a7
                    } else {
                        0xffb0_cde7
                    }
                }
                0 if (4..12).contains(&x16) && (2..14).contains(&y16) && x16 + 8 >= y16 => {
                    if x16 == 4 || x16 == 11 || y16 == 2 || y16 == 13 {
                        0xff90_9eae
                    } else {
                        0xffee_f2f7
                    }
                }
                _ => 0,
            };
            pixels[y * size + x] = pixel;
        }
    }
    images::store_icon(size, size, pixels)
}

fn system_images(size: usize) -> usize {
    static SMALL: OnceLock<usize> = OnceLock::new();
    static LARGE: OnceLock<usize> = OnceLock::new();
    static EXTRA_LARGE: OnceLock<usize> = OnceLock::new();
    static JUMBO: OnceLock<usize> = OnceLock::new();
    let slot = match size {
        16 => &SMALL,
        48 => &EXTRA_LARGE,
        256 => &JUMBO,
        _ => &LARGE,
    };
    *slot.get_or_init(|| {
        let list = images::ImageList_Create(size as i32, size as i32, 1, 3, 1);
        for kind in 0..3 {
            let handle = icon(kind, size);
            images::ImageList_ReplaceIcon(list, -1, handle);
            user32::DestroyIcon(handle);
        }
        list
    })
}

const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

// GUID bytes in Windows memory order.
const IUNKNOWN: u128 = 0x46000000000000c0_0000000000000000;
const IIMAGELIST: u128 = 0x5009aa8d99e8df9f_4017582e46eb5926;
const IIMAGELIST2: u128 = 0xe1dab5a8822ba090_457b50fc192b9d83;

#[repr(C)]
struct ShellImageList {
    vtable: *const usize,
    references: AtomicU32,
    handle: usize,
    size: i32,
}

unsafe fn check_interface(iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return E_POINTER;
    }
    match unsafe { iid.read_unaligned() } {
        IUNKNOWN | IIMAGELIST | IIMAGELIST2 => 0,
        _ => E_NOINTERFACE,
    }
}

unsafe extern "win64" fn list_query(
    this: &ShellImageList,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    let result = unsafe { check_interface(iid, out) };
    if result == 0 {
        list_add_ref(this);
        unsafe { out.write_unaligned(this as *const ShellImageList as usize) };
    }
    result
}

extern "win64" fn list_add_ref(this: &ShellImageList) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn list_release(this: *mut ShellImageList) -> u32 {
    let remaining = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if remaining == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    remaining
}

extern "win64" fn list_unsupported() -> i32 {
    E_NOTIMPL
}

unsafe extern "win64" fn list_draw(this: &ShellImageList, parameters: *const u8) -> i32 {
    if parameters.is_null() {
        return E_POINTER;
    }
    if unsafe { images::draw_indirect_with_list(parameters, false, Some(this.handle)) } == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

unsafe extern "win64" fn list_icon(
    this: &ShellImageList,
    index: i32,
    flags: u32,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let icon = images::ImageList_GetIcon(this.handle, index, flags);
    unsafe { out.write_unaligned(icon) };
    if icon == 0 { E_INVALIDARG } else { 0 }
}

unsafe extern "win64" fn list_image_info(this: &ShellImageList, index: i32, out: *mut u8) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    if unsafe { images::ImageList_GetImageInfo(this.handle, index, out) } == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

unsafe extern "win64" fn list_image_rect(this: &ShellImageList, index: i32, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    if unsafe { images::ImageList_GetImageRect(this.handle, index, out.cast()) } == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

unsafe extern "win64" fn list_icon_size(
    this: &ShellImageList,
    width: *mut i32,
    height: *mut i32,
) -> i32 {
    if width.is_null() || height.is_null() {
        return E_POINTER;
    }
    unsafe {
        width.write_unaligned(this.size);
        height.write_unaligned(this.size);
    }
    0
}

unsafe extern "win64" fn list_image_count(this: &ShellImageList, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(images::ImageList_GetImageCount(this.handle)) };
    0
}

unsafe extern "win64" fn list_original_size(
    this: &ShellImageList,
    index: i32,
    _flags: u32,
    width: *mut i32,
    height: *mut i32,
) -> i32 {
    let result = list_force_image_present(this, index, 0);
    if result != 0 {
        return result;
    }
    unsafe { list_icon_size(this, width, height) }
}

extern "win64" fn list_force_image_present(this: &ShellImageList, index: i32, _flags: u32) -> i32 {
    if (0..images::ImageList_GetImageCount(this.handle)).contains(&index) {
        0
    } else {
        E_INVALIDARG
    }
}

pub unsafe extern "win64" fn SHGetImageList(
    size_type: i32,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    let result = unsafe { check_interface(iid, out) };
    if result != 0 {
        return result;
    }
    let size = match size_type {
        0 => 32,
        1 | 3 => 16,
        2 => 48,
        4 => 256,
        _ => return E_INVALIDARG,
    };
    static VTABLE: OnceLock<[usize; 44]> = OnceLock::new();
    let vtable = VTABLE.get_or_init(|| {
        let mut entries = [list_unsupported as *const () as usize; 44];
        entries[0] = list_query as *const () as usize;
        entries[1] = list_add_ref as *const () as usize;
        entries[2] = list_release as *const () as usize;
        entries[8] = list_draw as *const () as usize;
        entries[10] = list_icon as *const () as usize;
        entries[11] = list_image_info as *const () as usize;
        entries[15] = list_image_rect as *const () as usize;
        entries[16] = list_icon_size as *const () as usize;
        entries[18] = list_image_count as *const () as usize;
        entries[33] = list_original_size as *const () as usize;
        entries[37] = list_force_image_present as *const () as usize;
        entries
    });
    let list = Box::new(ShellImageList {
        vtable: vtable.as_ptr(),
        references: AtomicU32::new(1),
        handle: system_images(size),
        size: size as i32,
    });
    unsafe { out.write_unaligned(Box::into_raw(list) as usize) };
    0
}

fn wide<const N: usize>(value: &str) -> [u16; N] {
    let mut buffer = [0; N];
    for (dest, source) in buffer.iter_mut().take(N - 1).zip(value.encode_utf16()) {
        *dest = source;
    }
    buffer
}

#[repr(C)]
pub struct FileInfo {
    icon: usize,
    index: i32,
    attributes: u32,
    display_name: [u16; 260],
    type_name: [u16; 80],
}

pub unsafe extern "win64" fn SHGetFileInfoW(
    path: *const u16,
    supplied_attributes: u32,
    info: *mut FileInfo,
    size: u32,
    flags: u32,
) -> usize {
    if path.is_null()
        || info.is_null()
        || (size as usize) < size_of::<FileInfo>()
        || flags & 0x2000 != 0
    {
        return 0;
    }
    let path_text = if flags & 8 != 0 {
        unsafe { super::item_path(path) }
    } else {
        unsafe { mead_rt::wide_to_string(path) }
    };
    let Some(path_text) = path_text else { return 0 };
    let attrs = if flags & 0x10 != 0 {
        supplied_attributes
    } else {
        let terminated: Vec<_> = path_text.encode_utf16().chain([0]).collect();
        unsafe { crate::storage::GetFileAttributesW(terminated.as_ptr()) }
    };
    if attrs == u32::MAX {
        return 0;
    }

    let folder = attrs & 0x10 != 0;
    let name = super::filesystem_display_name_text(&path_text, 0).unwrap_or_default();
    let extension = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    let executable = extension.eq_ignore_ascii_case("exe");
    let kind = if folder {
        1
    } else if executable {
        2
    } else {
        0
    };
    let icon_size = if flags & SMALL_ICON != 0 { 16 } else { 32 };
    let stock = [0, 3, 2][kind];
    let mut shell_attributes = 0x4000_0000 | 0x0040_0000 | 0x1f;
    if folder {
        shell_attributes |= 0xa000_0000;
    }
    if attrs & 1 != 0 {
        shell_attributes |= 0x0004_0000;
    }
    if attrs & 2 != 0 {
        shell_attributes |= 0x0008_0000;
    }
    if flags & 0x20000 != 0 {
        shell_attributes &= unsafe { std::ptr::addr_of!((*info).attributes).read_unaligned() };
    }
    let type_name = if folder {
        "File folder".into()
    } else if executable {
        "Application".into()
    } else if extension.is_empty() {
        "File".into()
    } else {
        format!("{} File", extension.to_ascii_uppercase())
    };
    let icon_handle = if flags & ICON != 0 {
        icon(kind, icon_size)
    } else {
        0
    };
    let (display_name, index) = if flags & 0x1000 != 0 {
        (wide(SHELL_MODULE), -(stock + 1))
    } else {
        (
            if flags & 0x200 != 0 {
                wide(&name)
            } else {
                [0; 260]
            },
            kind as i32,
        )
    };
    unsafe {
        info.write_unaligned(FileInfo {
            icon: icon_handle,
            index,
            attributes: if flags & 0x800 != 0 {
                shell_attributes
            } else {
                0
            },
            display_name,
            type_name: if flags & 0x400 != 0 {
                wide(&type_name)
            } else {
                [0; 80]
            },
        })
    };
    if flags & SYSTEM_INDEX != 0 {
        system_images(icon_size)
    } else {
        1
    }
}

#[repr(C)]
pub struct StockIconInfo {
    size: u32,
    icon: usize,
    system_index: i32,
    index: i32,
    path: [u16; 260],
}

fn stock_kind(id: i32) -> usize {
    match id {
        2 => 2,
        3 | 4 | 5..=12 => 1,
        _ => 0,
    }
}

pub unsafe extern "win64" fn SHGetStockIconInfo(
    id: i32,
    flags: u32,
    info: *mut StockIconInfo,
) -> i32 {
    if info.is_null()
        || unsafe { std::ptr::addr_of!((*info).size).read_unaligned() } as usize
            != size_of::<StockIconInfo>()
        || !(0..181).contains(&id)
    {
        return 0x8007_0057u32 as i32;
    }
    let kind = stock_kind(id);
    let size = if flags & SMALL_ICON != 0 { 16 } else { 32 };
    unsafe {
        info.write_unaligned(StockIconInfo {
            size: size_of::<StockIconInfo>() as u32,
            icon: if flags & ICON != 0 {
                icon(kind, size)
            } else {
                0
            },
            system_index: if flags & SYSTEM_INDEX != 0 {
                kind as i32
            } else {
                -1
            },
            index: -(id + 1),
            path: wide(SHELL_MODULE),
        })
    };
    0
}

pub unsafe extern "win64" fn SHDefExtractIconW(
    path: *const u16,
    index: i32,
    _flags: u32,
    large: *mut usize,
    small: *mut usize,
    size: u32,
) -> i32 {
    let Some(path) = (unsafe { mead_rt::wide_to_string(path) }) else {
        return 0x8007_0057u32 as i32;
    };
    for output in [large, small] {
        if !output.is_null() {
            unsafe { output.write_unaligned(0) };
        }
    }
    let shell = path.eq_ignore_ascii_case(SHELL_MODULE) || path.eq_ignore_ascii_case("shell32.dll");
    let bytes = if shell {
        None
    } else {
        crate::storage::host_path(&path)
            .ok()
            .and_then(|path| std::fs::read(path).ok())
    };
    let mut found = false;
    for (output, requested_size, default_size) in
        [(large, size & 0xffff, 32), (small, size >> 16, 16)]
    {
        if output.is_null() {
            continue;
        }
        let size = if requested_size == 0 {
            default_size
        } else {
            requested_size.min(256)
        } as i32;
        let value = if shell {
            let id = if index < 0 {
                index.unsigned_abs() - 1
            } else {
                index as u32
            };
            (id < 181).then(|| icon(stock_kind(id as i32), size as usize))
        } else {
            bytes
                .as_deref()
                .and_then(|bytes| images::decode_file_icon(bytes, index, size))
        };
        if let Some(value) = value {
            unsafe { output.write_unaligned(value) };
            found = true;
        }
    }
    i32::from(!found)
}

pub unsafe extern "win64" fn ExtractIconW(
    _instance: usize, path: *const u16, index: u32,
) -> usize {
    let mut handle = 0;
    let count_query = index == u32::MAX;
    let large = if count_query { std::ptr::null_mut() } else { &mut handle };
    let count = unsafe { ExtractIconExW(path, index as i32, large, std::ptr::null_mut(), 1) };
    if count_query && count != u32::MAX { count as usize } else { handle }
}

pub unsafe extern "win64" fn ExtractIconExW(
    path: *const u16, index: i32, large: *mut usize, small: *mut usize, requested: u32,
) -> u32 {
    let Some(path) = (unsafe { mead_rt::wide_to_string(path) }).filter(|path| !path.is_empty()) else {
        mead_rt::set_guest_last_error(87);
        return u32::MAX;
    };
    let shell = path.eq_ignore_ascii_case(SHELL_MODULE) || path.eq_ignore_ascii_case("shell32.dll");
    let bytes = if shell {
        Vec::new()
    } else {
        match crate::storage::host_path(&path).and_then(std::fs::read) {
            Ok(bytes) => bytes,
            Err(error) => {
                mead_rt::set_guest_last_error(crate::storage::file_error(&error));
                return u32::MAX;
            }
        }
    };
    let available = if shell { 181 } else { images::file_icon_count(&bytes) };
    if index == -1 && large.is_null() && small.is_null() {
        return available as u32;
    }
    if large.is_null() && small.is_null() {
        return 0;
    }
    let limit = if index < 0 {
        requested.min(1) as usize
    } else {
        (requested as usize).min(available.saturating_sub(index as usize))
    };
    let extract = |index: i32, size| {
        if shell {
            let id = if index < 0 { index.unsigned_abs() - 1 } else { index as u32 };
            (id < 181).then(|| icon(stock_kind(id as i32), size as usize))
        } else {
            images::decode_file_icon(&bytes, index, size)
        }
    };
    let mut extracted = 0;
    for offset in 0..limit {
        let Some(index) = index.checked_add(offset as i32) else { break };
        let big = if large.is_null() { None } else { extract(index, 32) };
        let little = if small.is_null() { None } else { extract(index, 16) };
        if !large.is_null() {
            unsafe { large.add(extracted).write_unaligned(big.unwrap_or(0)) };
        }
        if !small.is_null() {
            unsafe { small.add(extracted).write_unaligned(little.unwrap_or(0)) };
        }
        if big.is_some() || little.is_some() {
            extracted += 1;
        }
    }
    extracted as u32
}

#[test]
fn extract_icon_counts_an_ico_and_returns_owned_handles() {
    let path = std::env::temp_dir().join(format!("mead-extract-icon-{}.ico", std::process::id()));
    let mut bytes = [0u8; 70];
    bytes[..8].copy_from_slice(&[0, 0, 1, 0, 1, 0, 1, 1]);
    bytes[14..18].copy_from_slice(&48u32.to_le_bytes());
    bytes[18..22].copy_from_slice(&22u32.to_le_bytes());
    bytes[22..26].copy_from_slice(&40u32.to_le_bytes());
    bytes[26..30].copy_from_slice(&1u32.to_le_bytes());
    bytes[30..34].copy_from_slice(&2u32.to_le_bytes());
    bytes[34..38].copy_from_slice(&[1, 0, 32, 0]);
    bytes[62..66].copy_from_slice(&[0, 0, 255, 255]);
    std::fs::write(&path, bytes).unwrap();
    let wide: Vec<u16> = path.to_str().unwrap().encode_utf16().chain([0]).collect();
    let mut large = 0;
    let mut small = 0;
    unsafe {
        assert_eq!(ExtractIconW(0, wide.as_ptr(), u32::MAX), 1);
        assert_eq!(ExtractIconExW(wide.as_ptr(), 0, &mut large, &mut small, 1), 1);
    }
    assert_ne!(large, 0);
    assert_ne!(small, 0);
    assert_ne!(large, small);
    assert_eq!(user32::DestroyIcon(large), 1);
    assert_eq!(user32::DestroyIcon(small), 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn folder_icon_query_provides_a_valid_image_list_slot_and_icon_info() {
    let name = wide::<32>(r"C:\photos demo");
    let mut info = std::mem::MaybeUninit::<FileInfo>::uninit();
    let list = unsafe {
        SHGetFileInfoW(
            name.as_ptr(),
            0x10,
            info.as_mut_ptr(),
            size_of::<FileInfo>() as u32,
            0x10 | ICON | SYSTEM_INDEX | SMALL_ICON | 0x200 | 0x400,
        )
    };
    assert_ne!(list, 0);
    let info = unsafe { info.assume_init() };
    assert_eq!(info.display_name, wide("photos demo"));
    assert_eq!(info.type_name, wide("File folder"));
    let from_list = images::ImageList_GetIcon(list, info.index, 0);
    assert_ne!(from_list, 0);
    let mut icon_info = [0usize; 4];
    assert_eq!(
        unsafe { user32::GetIconInfo(info.icon, icon_info.as_mut_ptr().cast()) },
        1
    );
    assert_eq!(icon_info[0], 1 | (8 << 32));
    assert_eq!(icon_info[1], 8);
    let mut icon_info32 = [0; 5];
    assert_eq!(unsafe { user32::GetIconInfo32(info.icon, &mut icon_info32) }, 1);
    assert_eq!(&icon_info32[..3], &[1, 8, 8]);
    assert_eq!(user32::DeleteObject(icon_info32[3] as usize), 1);
    assert_eq!(user32::DeleteObject(icon_info32[4] as usize), 1);
    assert_eq!(user32::DeleteObject(icon_info[2]), 1);
    assert_eq!(user32::DeleteObject(icon_info[3]), 1);
    let dc = user32::CreateCompatibleDC(0);
    let mut header = [40u32, 16, (-16i32) as u32, (32 << 16) | 1, 0, 0, 0, 0, 0, 0];
    let mut bits = std::ptr::null_mut();
    let bitmap = unsafe {
        user32::CreateDIBSection(dc, header.as_ptr().cast(), 0, &mut bits, 0, 0)
    };
    assert_ne!(bitmap, 0);
    let previous = user32::SelectObject(dc, bitmap);
    assert_eq!(user32::DrawIconEx(dc, 0, 0, info.icon, 16, 16, 0, 0, 3), 1);
    let mut pixels = [0u32; 16 * 16];
    assert_eq!(
        unsafe {
            user32::GetDIBits(dc, bitmap, 0, 16, pixels.as_mut_ptr().cast(), header.as_mut_ptr().cast(), 0)
        },
        16,
    );
    assert_eq!(pixels[8 * 16 + 8], 0xffed_b24e);
    assert_eq!(user32::SelectObject(dc, previous), bitmap);
    assert_eq!(user32::DeleteObject(bitmap), 1);
    assert_eq!(user32::DeleteDC(dc), 1);
    assert_eq!(user32::DestroyIcon(info.icon), 1);
    assert_eq!(user32::DestroyIcon(from_list), 1);
}

#[test]
fn shell_image_list_exposes_icons_through_com() {
    let mut output = 0;
    assert_eq!(unsafe { SHGetImageList(2, &IIMAGELIST, &mut output) }, 0);
    let list = unsafe { &*(output as *const ShellImageList) };
    let get_icon: unsafe extern "win64" fn(&ShellImageList, i32, u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(*list.vtable.add(10)) };
    let mut icon = 0;
    assert_eq!(unsafe { get_icon(list, 1, 0, &mut icon) }, 0);
    assert_eq!(user32::DestroyIcon(icon), 1);
    let (mut width, mut height) = (0, 0);
    assert_eq!(unsafe { list_icon_size(list, &mut width, &mut height) }, 0);
    assert_eq!((width, height), (48, 48));
    assert_eq!(unsafe { list_release(output as *mut ShellImageList) }, 0);
    assert_eq!(unsafe { SHGetImageList(0, &0, &mut output) }, E_NOINTERFACE);
    assert_eq!(output, 0);
}
