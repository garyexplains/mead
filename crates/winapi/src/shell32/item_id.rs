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
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    let size = (units.len() + 2) * 2;
    let Ok(size_word) = u16::try_from(size) else {
        return std::ptr::null_mut();
    };
    let item = crate::ole::CoTaskMemAlloc(size + 2) as *mut u16;
    unsafe {
        item.write(size_word);
        item.add(1).write(PATH_ITEM);
        item.add(2)
            .copy_from_nonoverlapping(units.as_ptr(), units.len());
        item.add(size / 2).write(0);
    }
    item
}

pub(super) unsafe fn item_path(item: *const u16) -> Option<String> {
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

pub unsafe extern "win64" fn SHGetPathFromIDListW(item: *const u16, output: *mut u16) -> i32 {
    if output.is_null() {
        return 0;
    }
    unsafe { output.write_unaligned(0) };
    let Some(path) = (unsafe { item_path(item) }) else {
        return 0;
    };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    if units.len() > MAX_PATH {
        return 0;
    }
    unsafe { output.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    1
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
