//! Filesystem PIDLs for shell folders exposed by Mead.

use mead_rt as rt;

const INVALID_ARGUMENT: i32 = 0x8007_0057u32 as i32;
const PATH_ITEM: u16 = 0x4d50;
const MAX_PATH: usize = 260;

pub unsafe extern "win64" fn SHGetSpecialFolderLocation(
    window: usize,
    folder: i32,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(0) };
    if folder & 0xff == 0 {
        let desktop = crate::ole::CoTaskMemAlloc(2) as *mut u16;
        unsafe {
            desktop.write(0);
            output.write_unaligned(desktop as usize);
        }
        return 0;
    }
    let mut path = [0u16; MAX_PATH];
    let status = unsafe { super::SHGetFolderPathW(window, folder, 0, 0, path.as_mut_ptr()) };
    if status != 0 {
        return status;
    }
    let path = unsafe { rt::wide_to_string(path.as_ptr()) }.unwrap_or_default();
    unsafe { output.write_unaligned(path_item(&path) as usize) };
    0
}

pub(super) fn path_item(path: &str) -> *mut u16 {
    let Some(units) = filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>()) else {
        return std::ptr::null_mut();
    };
    let item = crate::ole::CoTaskMemAlloc(units.len() * 2) as *mut u16;
    unsafe { item.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    item
}

pub fn filesystem_item_units(path: &[u16]) -> Option<Vec<u16>> {
    let size = u16::try_from(path.len().checked_add(3)?.checked_mul(2)?).ok()?;
    Some([size, PATH_ITEM].into_iter().chain(path.iter().copied()).chain([0, 0]).collect())
}

/// The caller must supply a readable, terminated item ID list.
pub unsafe fn item_path(item: *const u16) -> Option<String> {
    if item.is_null() {
        return None;
    }
    unsafe { item_bytes(item) }?;
    let item = unsafe { ILFindLastID(item) };
    let size = usize::from(unsafe { item.read_unaligned() });
    if size < 6
        || size % 2 != 0
        || unsafe { item.add(1).read_unaligned() } != PATH_ITEM
        || unsafe { item.add(size / 2 - 1).read_unaligned() } != 0
        || unsafe { item.add(size / 2).read_unaligned() } != 0
    {
        return None;
    }
    let units: Vec<_> = (2..size / 2 - 1)
        .map(|index| unsafe { item.add(index).read_unaligned() })
        .collect();
    String::from_utf16(&units).ok()
}

pub unsafe extern "win64" fn SHGetNameFromIDList(
    item: *const u16,
    form: u32,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(0) };
    let Some(path) = (unsafe { item_path(item) }) else {
        return INVALID_ARGUMENT;
    };
    unsafe { crate::ole::file_dialog::filesystem_display_name(&path, form, output) }
}

pub unsafe extern "win64" fn SHGetPathFromIDListW(item: *const u16, output: *mut u16) -> i32 {
    unsafe { SHGetPathFromIDListEx(item, output, MAX_PATH as u32, 0) }
}

pub unsafe extern "win64" fn SHGetPathFromIDListEx(
    item: *const u16,
    output: *mut u16,
    capacity: u32,
    flags: u32,
) -> i32 {
    if output.is_null() || capacity == 0 {
        return 0;
    }
    unsafe { output.write_unaligned(0) };
    // Filesystem PIDLs store a long path. UNC printer inclusion does not
    // affect these items, and DOS aliases are unavailable.
    if flags & !2 != 0 {
        return 0;
    }
    let Some(path) = (unsafe { item_path(item) }) else {
        return 0;
    };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    if units.len() > capacity as usize {
        return 0;
    }
    unsafe { output.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    1
}

pub unsafe extern "win64" fn SHGetPathFromIDListA(item: *const u16, output: *mut u8) -> i32 {
    if output.is_null() {
        return 0;
    }
    unsafe { output.write(0) };
    let mut wide = [0u16; MAX_PATH];
    if unsafe { SHGetPathFromIDListW(item, wide.as_mut_ptr()) } == 0 {
        return 0;
    }
    let converted = unsafe {
        crate::kernel32::WideCharToMultiByte(
            0, 0, wide.as_ptr(), -1, output, MAX_PATH as i32, std::ptr::null(), std::ptr::null_mut(),
        )
    };
    i32::from(converted != 0)
}

type Guid = [u8; 16];
const IUNKNOWN: Guid = [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const IMALLOC: Guid = [2, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

#[repr(C)]
struct Allocator {
    query: unsafe extern "win64" fn(usize, *const Guid, *mut usize) -> i32,
    add_ref: extern "win64" fn(usize) -> u32,
    release: extern "win64" fn(usize) -> u32,
    alloc: extern "win64" fn(usize, usize) -> usize,
    realloc: unsafe extern "win64" fn(usize, usize, usize) -> usize,
    free: extern "win64" fn(usize, *mut u8),
    get_size: extern "win64" fn(usize, usize) -> usize,
    did_alloc: extern "win64" fn(usize, usize) -> i32,
    heap_minimize: extern "win64" fn(usize),
}

static ALLOCATOR: &Allocator = &Allocator {
    query,
    add_ref: immortal,
    release: immortal,
    alloc,
    realloc,
    free,
    get_size,
    did_alloc,
    heap_minimize,
};

pub unsafe extern "win64" fn SHGetMalloc(output: *mut usize) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(&ALLOCATOR as *const _ as usize) };
    0
}

unsafe extern "win64" fn query(_: usize, iid: *const Guid, output: *mut usize) -> i32 {
    if iid.is_null() || output.is_null() {
        return INVALID_ARGUMENT;
    }
    if matches!(unsafe { iid.read_unaligned() }, IUNKNOWN | IMALLOC) {
        return unsafe { SHGetMalloc(output) };
    }
    unsafe { output.write_unaligned(0) };
    0x8000_4002u32 as i32 // E_NOINTERFACE
}

extern "win64" fn immortal(_: usize) -> u32 {
    1
}

extern "win64" fn alloc(_: usize, size: usize) -> usize {
    crate::ole::CoTaskMemAlloc(size.max(1))
}

unsafe extern "win64" fn realloc(this: usize, pointer: usize, size: usize) -> usize {
    if pointer == 0 {
        return alloc(this, size);
    }
    if size == 0 {
        free(this, pointer as *mut u8);
        return 0;
    }
    let Some(old_size) = rt::arena().tracked_size(pointer) else {
        return 0;
    };
    let new = alloc(this, size);
    if new != 0 {
        unsafe {
            (new as *mut u8).copy_from_nonoverlapping(pointer as *const u8, size.min(old_size))
        };
        free(this, pointer as *mut u8);
    }
    new
}

extern "win64" fn free(_: usize, pointer: *mut u8) {
    rt::arena().forget_tracked(pointer as usize);
    crate::ole::CoTaskMemFree(pointer);
}

extern "win64" fn get_size(_: usize, pointer: usize) -> usize {
    rt::arena().tracked_size(pointer).unwrap_or(usize::MAX)
}

extern "win64" fn did_alloc(_: usize, pointer: usize) -> i32 {
    match pointer {
        0 => 0,
        _ if rt::arena().tracked_size(pointer).is_some() => 1,
        _ => -1,
    }
}

extern "win64" fn heap_minimize(_: usize) {}

pub unsafe extern "win64" fn CoGetMalloc(context: u32, output: *mut usize) -> i32 {
    if context != 1 {
        if !output.is_null() {
            unsafe { output.write_unaligned(0) };
        }
        return INVALID_ARGUMENT;
    }
    unsafe { SHGetMalloc(output) }
}

unsafe fn item_bytes(item: *const u16) -> Option<usize> {
    if item.is_null() {
        return None;
    }
    let mut length = 0usize;
    loop {
        let size =
            usize::from(unsafe { item.cast::<u8>().add(length).cast::<u16>().read_unaligned() });
        if size == 0 {
            return Some(length);
        }
        length += size;
        if size < 2 || length > usize::from(u16::MAX) {
            return None;
        }
    }
}

unsafe fn copy_items(
    left: *const u16,
    left_bytes: usize,
    right: *const u16,
    right_bytes: usize,
) -> *mut u16 {
    let output = crate::ole::CoTaskMemAlloc(left_bytes + right_bytes + 2) as *mut u8;
    unsafe {
        if left_bytes != 0 {
            output.copy_from_nonoverlapping(left.cast(), left_bytes);
        }
        if right_bytes != 0 {
            output
                .add(left_bytes)
                .copy_from_nonoverlapping(right.cast(), right_bytes);
        }
        output
            .add(left_bytes + right_bytes)
            .cast::<u16>()
            .write_unaligned(0);
    }
    output.cast()
}

pub unsafe extern "win64" fn ILClone(item: *const u16) -> *mut u16 {
    let Some(bytes) = (unsafe { item_bytes(item) }) else {
        return std::ptr::null_mut();
    };
    unsafe { copy_items(item, bytes, std::ptr::null(), 0) }
}

pub unsafe extern "win64" fn ILCloneFirst(item: *const u16) -> *mut u16 {
    if item.is_null() {
        return std::ptr::null_mut();
    }
    let bytes = unsafe { item.read_unaligned() } as usize;
    if bytes == 1 {
        return std::ptr::null_mut();
    }
    unsafe { copy_items(item, bytes, std::ptr::null(), 0) }
}

pub unsafe extern "win64" fn ILCombine(left: *const u16, right: *const u16) -> *mut u16 {
    if left.is_null() {
        return unsafe { ILClone(right) };
    }
    if right.is_null() {
        return unsafe { ILClone(left) };
    }
    let (Some(left_bytes), Some(right_bytes)) =
        (unsafe { item_bytes(left) }, unsafe { item_bytes(right) })
    else {
        return std::ptr::null_mut();
    };
    if left_bytes + right_bytes > usize::from(u16::MAX) {
        return std::ptr::null_mut();
    }
    unsafe { copy_items(left, left_bytes, right, right_bytes) }
}

pub unsafe extern "win64" fn ILFindLastID(item: *const u16) -> *const u16 {
    let mut last = item;
    let mut next = item;
    while !next.is_null() {
        last = next;
        next = unsafe { ILGetNext(next) };
        if !next.is_null() && unsafe { next.read_unaligned() } == 0 {
            break;
        }
    }
    last
}

pub unsafe extern "win64" fn ILRemoveLastID(item: *mut u16) -> i32 {
    if item.is_null() || unsafe { item.read_unaligned() } == 0 {
        return 0;
    }
    let last = unsafe { ILFindLastID(item) };
    unsafe { last.cast_mut().write_unaligned(0) };
    1
}

pub unsafe extern "win64" fn ILGetNext(item: *const u16) -> *const u16 {
    if !item.is_null() {
        let bytes = unsafe { item.read_unaligned() } as usize;
        if bytes >= 2 {
            return unsafe { item.cast::<u8>().add(bytes).cast() };
        }
    }
    std::ptr::null()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidl_name_and_extended_path_respect_output_capacity() {
        let path = format!(r"C:\{}\é.txt", r"directory\".repeat(30).trim_end_matches('\\'));
        let item = path_item(&path);
        let mut units = vec![0xffff; path.encode_utf16().count() + 1];
        let mut name = 0;
        unsafe {
            assert_eq!(SHGetPathFromIDListW(item, units.as_mut_ptr()), 0);
            assert_eq!(SHGetPathFromIDListEx(item, units.as_mut_ptr(), 1, 0), 0);
            assert_eq!(&units[..2], &[0, 0xffff]);
            assert_eq!(
                SHGetPathFromIDListEx(item, units.as_mut_ptr(), units.len() as u32, 0),
                1
            );
            assert_eq!(rt::wide_to_string(units.as_ptr()).as_deref(), Some(path.as_str()));
            assert_eq!(SHGetNameFromIDList(item, 0x8003_1001, &mut name), 0);
            assert_eq!(rt::wide_to_string(name as *const u16).as_deref(), Some("é.txt"));
            crate::ole::CoTaskMemFree(name as *mut u8);
            crate::ole::CoTaskMemFree(item.cast());

            let item = path_item(r"C:\é.txt");
            let mut narrow = [0; MAX_PATH];
            assert_eq!(SHGetPathFromIDListA(item, narrow.as_mut_ptr()), 1);
            assert_eq!(&narrow[..9], b"C:\\\xe9.txt\0");
            crate::ole::CoTaskMemFree(item.cast());
        }
    }

    #[test]
    fn shell_factories_copy_filesystem_item_ids() {
        type ArrayFactory = unsafe extern "win64" fn(u32, *const *const u16, *mut usize) -> i32;
        type ItemFactory = unsafe extern "win64" fn(*const u16, *const u8, *mut usize) -> i32;
        type DisplayName = unsafe extern "win64" fn(usize, u32, *mut usize) -> i32;
        type ItemAt = unsafe extern "win64" fn(usize, u32, *mut usize) -> i32;
        type Release = unsafe extern "win64" fn(usize) -> u32;

        unsafe fn method(object: usize, slot: usize) -> usize {
            let table = unsafe { (object as *const *const usize).read() };
            unsafe { table.add(slot).read() }
        }

        let names = [r"C:\one.txt", r"C:\two.txt"];
        let ids = names.map(|name| path_item(name) as *const u16);
        let shell_iid = 0xfe7bc361e2a155bc42eee71843826d1e_u128.to_le_bytes();
        let mut array = usize::MAX;
        let mut single = 0;
        unsafe {
            let create_array: ArrayFactory = std::mem::transmute(
                crate::resolve_function("SHCreateShellItemArrayFromIDLists").unwrap(),
            );
            let create_item: ItemFactory = std::mem::transmute(
                crate::resolve_function("SHCreateItemFromIDList").unwrap(),
            );
            let invalid = [ids[0], std::ptr::null()];
            assert_eq!(create_array(2, invalid.as_ptr(), &mut array), INVALID_ARGUMENT);
            assert_eq!(array, 0);
            assert_eq!(create_array(2, ids.as_ptr(), &mut array), 0);
            assert_eq!(create_item(ids[0], shell_iid.as_ptr(), &mut single), 0);
            for id in ids {
                crate::ole::CoTaskMemFree(id.cast_mut().cast());
            }
            let at: ItemAt = std::mem::transmute(method(array, 8));
            let mut second = 0;
            assert_eq!(at(array, 1, &mut second), 0);
            for (item, expected) in [single, second].into_iter().zip(names) {
                let display: DisplayName = std::mem::transmute(method(item, 5));
                let release: Release = std::mem::transmute(method(item, 2));
                let mut name = 0;
                assert_eq!(display(item, 0x8005_8000, &mut name), 0);
                assert_eq!(rt::wide_to_string(name as *const u16).as_deref(), Some(expected));
                crate::ole::CoTaskMemFree(name as *mut u8);
                assert_eq!(release(item), 0);
            }
            let release: Release = std::mem::transmute(method(array, 2));
            assert_eq!(release(array), 0);
        }
    }
}
