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
    let mut path = [0u16; MAX_PATH];
    let status = unsafe { super::SHGetFolderPathW(window, folder, 0, 0, path.as_mut_ptr()) };
    if status != 0 {
        return status;
    }
    let length = path
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(MAX_PATH - 1);
    let item_size = (length + 3) * 2;
    let item = crate::ole::CoTaskMemAlloc(item_size + 2) as *mut u16;
    unsafe {
        item.write(item_size as u16);
        item.add(1).write(PATH_ITEM);
        item.add(2)
            .copy_from_nonoverlapping(path.as_ptr(), length + 1);
        item.add(item_size / 2).write(0);
        output.write_unaligned(item as usize);
    }
    0
}

pub unsafe extern "win64" fn SHGetPathFromIDListW(item: *const u16, output: *mut u16) -> i32 {
    if output.is_null() {
        return 0;
    }
    unsafe { output.write_unaligned(0) };
    if item.is_null() {
        return 0;
    }
    let size = usize::from(unsafe { item.read_unaligned() });
    if !(6..=(MAX_PATH + 2) * 2).contains(&size)
        || size % 2 != 0
        || unsafe { item.add(1).read_unaligned() } != PATH_ITEM
        || unsafe { item.add(size / 2 - 1).read_unaligned() } != 0
        || unsafe { item.add(size / 2).read_unaligned() } != 0
    {
        return 0;
    }
    unsafe {
        output
            .cast::<u8>()
            .copy_from_nonoverlapping(item.add(2).cast(), size - 4)
    };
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
