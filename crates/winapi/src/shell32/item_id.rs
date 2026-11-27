//! Filesystem PIDLs for shell folders exposed by Mead.

use mead_rt as rt;

const INVALID_ARGUMENT: i32 = 0x8007_0057u32 as i32;
const PATH_ITEM: u16 = 0x4d50;
const MAX_PATH: usize = 260;

pub fn folder_location_units(window: usize, folder: i32, token: usize, flags: u32) -> Result<Vec<u16>, i32> {
    if flags != 0 || (token != 0 && token != usize::MAX) {
        return Err(INVALID_ARGUMENT);
    }
    if folder & 0xff == 0 {
        return Ok(vec![0]); // Root of the shell namespace.
    }
    let mut path = [0u16; MAX_PATH];
    let status = unsafe { super::SHGetFolderPathW(window, folder, 0, 0, path.as_mut_ptr()) };
    if status < 0 {
        return Err(status);
    }
    let length = path.iter().position(|&unit| unit == 0).unwrap_or(path.len());
    filesystem_item_units(&path[..length]).ok_or(0x8007_000eu32 as i32)
}

pub unsafe extern "win64" fn SHGetFolderLocation(
    window: usize, folder: i32, token: usize, flags: u32, output: *mut usize,
) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(0) };
    let units = match folder_location_units(window, folder, token, flags) {
        Ok(units) => units,
        Err(status) => return status,
    };
    let item = alloc_item(&units);
    if item.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe { output.write_unaligned(item as usize) };
    0
}

pub unsafe extern "win64" fn SHGetSpecialFolderLocation(
    window: usize, folder: i32, output: *mut usize,
) -> i32 {
    unsafe { SHGetFolderLocation(window, folder, 0, 0, output) }
}

pub(crate) fn path_item(path: &str) -> *mut u16 {
    let Some(units) = filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>()) else {
        return std::ptr::null_mut();
    };
    alloc_item(&units)
}

fn alloc_item(units: &[u16]) -> *mut u16 {
    let item = crate::ole::CoTaskMemAlloc(units.len() * 2) as *mut u16;
    if !item.is_null() {
        unsafe { item.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    }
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

pub unsafe fn child_item_path(parent: *const u16, child: *const u16) -> Option<String> {
    let child = unsafe { item_path(child) }?;
    if parent.is_null() || unsafe { parent.read_unaligned() } == 0
        || child.starts_with(['/', '\\']) || child.as_bytes().get(1) == Some(&b':')
    {
        return Some(child);
    }
    let parent = unsafe { item_path(parent) }?;
    Some(join_item_path(&parent, &child))
}

pub fn join_item_path(parent: &str, child: &str) -> String {
    if child.starts_with(['/', '\\']) || child.as_bytes().get(1) == Some(&b':') {
        return child.to_owned();
    }
    let separator = if parent.starts_with('/') { '/' } else { '\\' };
    format!("{}{separator}{child}", parent.trim_end_matches(['/', '\\']))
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

pub unsafe fn append_id_bytes(list: *const u16, item: *const u16, append: bool) -> Option<Vec<u8>> {
    if item.is_null() {
        return None;
    }
    let item_size = unsafe { item.read_unaligned() } as usize;
    if item_size == 1 {
        return None;
    }
    let list_size = if list.is_null() { 0 } else { unsafe { item_bytes(list) }? };
    let full_size = list_size.checked_add(item_size)?.checked_add(2)?;
    if full_size > u16::MAX as usize {
        return None;
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(full_size).ok()?;
    let parts = if append { [(list, list_size), (item, item_size)] }
        else { [(item, item_size), (list, list_size)] };
    for (source, size) in parts {
        if size != 0 {
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(source.cast::<u8>(), size) });
        }
    }
    bytes.extend([0, 0]);
    Some(bytes)
}

pub unsafe extern "win64" fn ILAppendID(list: *mut u16, item: *const u16, append: i32) -> *mut u16 {
    let Some(bytes) = (unsafe { append_id_bytes(list, item, append != 0) }) else {
        return std::ptr::null_mut();
    };
    let output = crate::ole::CoTaskMemAlloc(bytes.len()) as *mut u8;
    if !output.is_null() {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
            crate::ole::CoTaskMemFree(list.cast());
        }
    }
    output.cast()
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

/// Serialized byte length including the zero SHITEMID terminator.
pub unsafe fn serialized_pidl_size(item: *const u16) -> Option<u16> {
    if item.is_null() {
        return Some(0);
    }
    let items = unsafe { item_bytes(item) }?;
    u16::try_from(items + 2).ok()
}

pub fn valid_serialized_pidl(mut bytes: &[u8]) -> bool {
    while let Some(header) = bytes.get(..2) {
        let length = usize::from(u16::from_le_bytes([header[0], header[1]]));
        match length {
            0 => return bytes.len() == 2,
            1 => return false,
            length => {
                let Some(rest) = bytes.get(length..) else { return false };
                bytes = rest;
            }
        }
    }
    false
}

pub unsafe extern "win64" fn ILGetSize(item: *const u16) -> u32 {
    unsafe { item_bytes(item) }.map_or(0, |size| (size + 2) as u32)
}

fn comparable_path(item: &[u8]) -> Option<String> {
    let payload = item.get(2..)?;
    if !payload.starts_with(&PATH_ITEM.to_le_bytes()) || payload.len() < 4 || payload.len() % 2 != 0 {
        return None;
    }
    let mut units: Vec<_> = payload[2..].chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
    if units.pop() != Some(0) || units.contains(&0) {
        return None;
    }
    Some(String::from_utf16(&units).ok()?.replace('/', "\\").to_lowercase())
}

/// Return the byte offset at which the child list diverges from its parent.
/// Both arguments are readable, zero-terminated ITEMIDLISTs.
unsafe fn child_offset(parent: *const u16, child: *const u16) -> Option<usize> {
    let parent_length = unsafe { item_bytes(parent) }?;
    let child_length = unsafe { item_bytes(child) }?;
    let mut offset = 0;
    let mut remaining = unsafe { std::slice::from_raw_parts(child.cast::<u8>(), child_length) };
    let mut prefix = unsafe { std::slice::from_raw_parts(parent.cast::<u8>(), parent_length) };
    while !prefix.is_empty() {
        let first = usize::from(u16::from_le_bytes(prefix[..2].try_into().ok()?));
        let second = usize::from(u16::from_le_bytes(remaining.get(..2)?.try_into().ok()?));
        let (left, rest) = prefix.split_at(first);
        let (right, child_rest) = remaining.split_at(second);
        if left != right && !comparable_path(left).zip(comparable_path(right)).is_some_and(|(a, b)| a == b) {
            return None;
        }
        prefix = rest;
        remaining = child_rest;
        offset += second;
    }
    Some(offset)
}

pub unsafe extern "win64" fn ILIsEqual(left: *const u16, right: *const u16) -> i32 {
    let Some(offset) = (unsafe { child_offset(left, right) }) else {
        return 0;
    };
    let item = unsafe { right.cast::<u8>().add(offset).cast::<u16>().read_unaligned() };
    i32::from(item == 0)
}

pub unsafe extern "win64" fn ILFindChild(parent: *const u16, child: *const u16) -> *const u16 {
    if parent.is_null() {
        return child;
    }
    let Some(offset) = (unsafe { child_offset(parent, child) }) else {
        return std::ptr::null();
    };
    unsafe { child.cast::<u8>().add(offset).cast() }
}

pub unsafe extern "win64" fn ILIsParent(parent: *const u16, child: *const u16, immediate: i32) -> i32 {
    let Some(offset) = (unsafe { child_offset(parent, child) }) else {
        return 0;
    };
    if immediate == 0 {
        return 1;
    }
    let relative = unsafe { child.cast::<u8>().add(offset) };
    let size = unsafe { relative.cast::<u16>().read_unaligned() };
    i32::from(size != 0 && unsafe { relative.add(usize::from(size)).cast::<u16>().read_unaligned() } == 0)
}

#[test]
fn pidl_navigation_preserves_child_pointer_and_distinguishes_immediate_descendants() {
    let parent = [3u8, 0, 11, 0, 0];
    let child = [3u8, 0, 11, 3, 0, 22, 0, 0];
    let grandchild = [3u8, 0, 11, 3, 0, 22, 3, 0, 33, 0, 0];
    let (parent, child, grandchild) = (parent.as_ptr().cast(), child.as_ptr().cast(), grandchild.as_ptr().cast());
    unsafe {
        assert_eq!(ILGetSize(child), 8);
        assert_eq!(ILIsEqual(parent, parent), 1);
        assert_eq!(ILIsEqual(parent, child), 0);
        assert_eq!(ILIsParent(parent, child, 1), 1);
        assert_eq!(ILIsParent(parent, grandchild, 1), 0);
        assert_eq!(ILIsParent(parent, grandchild, 0), 1);
        assert_eq!(ILFindChild(parent, child), child.cast::<u8>().add(3).cast());
        assert!(ILFindChild(child, parent).is_null());
    }
}

pub fn filesystem_pidl_from_path(path: &str, mask: u32) -> Result<(Vec<u16>, u32), i32> {
    if path.is_empty() {
        return Err(INVALID_ARGUMENT);
    }
    let resolved = if path.starts_with('/') {
        path.to_owned()
    } else {
        crate::kernel32::guest_absolute_path(path).ok_or_else(|| {
            (0x8007_0000 | rt::guest_last_error().max(1)) as i32
        })?
    };
    let metadata = super::folder::host_metadata(&resolved)
        .map_err(|error| (0x8007_0000 | crate::storage::file_error(&error)) as i32)?;
    let attributes = super::folder::item_attributes(&resolved, &metadata) & mask;
    let item = filesystem_item_units(&resolved.encode_utf16().collect::<Vec<_>>())
        .ok_or(0x8007_006fu32 as i32)?;
    Ok((item, attributes))
}

pub unsafe extern "win64" fn SHParseDisplayName(
    path: *const u16, _bind: usize, output: *mut usize, mask: u32, attributes: *mut u32,
) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(0) };
    if !attributes.is_null() {
        unsafe { attributes.write_unaligned(0) };
    }
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else {
        return INVALID_ARGUMENT;
    };
    let (item, flags) = match filesystem_pidl_from_path(&path, mask) {
        Ok(result) => result,
        Err(status) => return status,
    };
    let address = crate::ole::CoTaskMemAlloc(item.len() * 2);
    if address == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(item.as_ptr(), address as *mut u16, item.len());
        output.write_unaligned(address);
        if !attributes.is_null() {
            attributes.write_unaligned(flags);
        }
    }
    0
}

pub unsafe extern "win64" fn SHILCreateFromPath(
    path: *const u16, output: *mut usize, attributes: *mut u32,
) -> i32 {
    let mask = if attributes.is_null() { 0 } else { unsafe { attributes.read_unaligned() } };
    unsafe { SHParseDisplayName(path, 0, output, mask, attributes) }
}

pub unsafe extern "win64" fn ILCreateFromPathW(path: *const u16) -> usize {
    let mut output = 0;
    unsafe { SHParseDisplayName(path, 0, &mut output, 0, std::ptr::null_mut()) };
    output
}

pub unsafe extern "win64" fn ILCreateFromPathA(path: *const u8) -> usize {
    let Some(path) = (unsafe { crate::storage::ansi_path(path) }) else { return 0 };
    unsafe { ILCreateFromPathW(path.as_ptr()) }
}

#[test]
fn filesystem_path_parser_allocates_pidls_and_masks_attributes() {
    let temp = std::env::temp_dir();
    let wide: Vec<_> = temp.to_string_lossy().encode_utf16().chain([0]).collect();
    let mut output = 0;
    let mut flags = 0;
    unsafe {
        assert_eq!(SHParseDisplayName(wide.as_ptr(), 0, &mut output, 0x6000_0000, &mut flags), 0);
        assert_eq!(flags, 0x6000_0000);
        assert_eq!(item_path(output as *const u16).as_deref(), temp.to_str());
        crate::ole::CoTaskMemFree(output as *mut u8);
        let missing: Vec<_> = temp.join(format!("mead-pidl-missing-{}", std::process::id()))
            .to_string_lossy().encode_utf16().chain([0]).collect();
        assert_ne!(SHParseDisplayName(missing.as_ptr(), 0, &mut output, u32::MAX, &mut flags), 0);
        assert_eq!((output, flags), (0, 0));
    }
}
