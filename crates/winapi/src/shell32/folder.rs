//! IShellFolder and IEnumIDList backed by the guest filesystem.

use super::item_id::{item_path, path_item};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU32, Ordering},
};

type Guid = [u8; 16];
const fn shell_iid(number: u8) -> Guid {
    [number, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]
}
const IUNKNOWN: Guid = 0x46000000000000c00000000000000000_u128.to_le_bytes();
const ISHELLFOLDER: Guid = shell_iid(0xe6);
const IENUMIDLIST: Guid = shell_iid(0xf2);
const INVALID: i32 = 0x8007_0057_u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002_u32 as i32;

#[repr(C)]
struct Folder {
    vtable: &'static FolderVtable,
    refs: AtomicU32,
    path: Option<String>,
}

#[repr(C)]
struct EnumItems {
    vtable: &'static EnumVtable,
    refs: AtomicU32,
    paths: Arc<[String]>,
    cursor: Mutex<usize>,
}

#[repr(C)]
struct FolderVtable {
    query: unsafe extern "win64" fn(&Folder, *const Guid, *mut usize) -> i32,
    add_ref: extern "win64" fn(&Folder) -> u32,
    release: unsafe extern "win64" fn(*mut Folder) -> u32,
    parse: unsafe extern "win64" fn(
        &Folder,
        usize,
        usize,
        *const u16,
        *mut u32,
        *mut usize,
        *mut u32,
    ) -> i32,
    enumerate: unsafe extern "win64" fn(&Folder, usize, u32, *mut usize) -> i32,
    bind: unsafe extern "win64" fn(&Folder, *const u16, usize, *const Guid, *mut usize) -> i32,
    storage: unsafe extern "win64" fn(&Folder, *const u16, usize, *const Guid, *mut usize) -> i32,
    compare: unsafe extern "win64" fn(&Folder, isize, *const u16, *const u16) -> i32,
    create_view: unsafe extern "win64" fn(&Folder, usize, *const Guid, *mut usize) -> i32,
    attributes: unsafe extern "win64" fn(&Folder, u32, *const *const u16, *mut u32) -> i32,
    ui_object: unsafe extern "win64" fn(
        &Folder,
        usize,
        u32,
        *const *const u16,
        *const Guid,
        *mut u32,
        *mut usize,
    ) -> i32,
    display_name: unsafe extern "win64" fn(&Folder, *const u16, u32, *mut u8) -> i32,
    set_name:
        unsafe extern "win64" fn(&Folder, usize, *const u16, *const u16, u32, *mut usize) -> i32,
}

#[repr(C)]
struct EnumVtable {
    query: unsafe extern "win64" fn(&EnumItems, *const Guid, *mut usize) -> i32,
    add_ref: extern "win64" fn(&EnumItems) -> u32,
    release: unsafe extern "win64" fn(*mut EnumItems) -> u32,
    next: unsafe extern "win64" fn(&EnumItems, u32, *mut usize, *mut u32) -> i32,
    skip: extern "win64" fn(&EnumItems, u32) -> i32,
    reset: extern "win64" fn(&EnumItems) -> i32,
    clone: unsafe extern "win64" fn(&EnumItems, *mut usize) -> i32,
}

static FOLDER_VTABLE: FolderVtable = FolderVtable {
    query: folder_query,
    add_ref: folder_add_ref,
    release: folder_release,
    parse,
    enumerate,
    bind,
    storage,
    compare,
    create_view,
    attributes,
    ui_object,
    display_name,
    set_name,
};
static ENUM_VTABLE: EnumVtable = EnumVtable {
    query: enum_query,
    add_ref: enum_add_ref,
    release: enum_release,
    next,
    skip,
    reset,
    clone: clone_enum,
};

fn new_folder(path: Option<String>) -> usize {
    Box::into_raw(Box::new(Folder {
        vtable: &FOLDER_VTABLE,
        refs: AtomicU32::new(1),
        path,
    })) as usize
}

fn new_enum(paths: Arc<[String]>, cursor: usize) -> usize {
    Box::into_raw(Box::new(EnumItems {
        vtable: &ENUM_VTABLE,
        refs: AtomicU32::new(1),
        paths,
        cursor: Mutex::new(cursor),
    })) as usize
}

pub unsafe extern "win64" fn SHGetDesktopFolder(output: *mut usize) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(new_folder(None)) };
    0
}

unsafe fn query(
    iid: *const Guid,
    output: *mut usize,
    expected: Guid,
    object: usize,
    refs: &AtomicU32,
) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return INVALID;
    }
    let iid = unsafe { iid.read_unaligned() };
    if iid != IUNKNOWN && iid != expected {
        return NO_INTERFACE;
    }
    refs.fetch_add(1, Ordering::Relaxed);
    unsafe { output.write_unaligned(object) };
    0
}

unsafe extern "win64" fn folder_query(this: &Folder, iid: *const Guid, output: *mut usize) -> i32 {
    unsafe {
        query(
            iid,
            output,
            ISHELLFOLDER,
            this as *const _ as usize,
            &this.refs,
        )
    }
}

extern "win64" fn folder_add_ref(this: &Folder) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn folder_release(this: *mut Folder) -> u32 {
    let refs = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if refs == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    refs
}

unsafe extern "win64" fn enum_query(this: &EnumItems, iid: *const Guid, output: *mut usize) -> i32 {
    unsafe {
        query(
            iid,
            output,
            IENUMIDLIST,
            this as *const _ as usize,
            &this.refs,
        )
    }
}

extern "win64" fn enum_add_ref(this: &EnumItems) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn enum_release(this: *mut EnumItems) -> u32 {
    let refs = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if refs == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    refs
}

pub(crate) fn host_metadata(path: &str) -> std::io::Result<std::fs::Metadata> {
    crate::storage::host_path(path).and_then(std::fs::metadata)
}

pub(crate) fn item_attributes(path: &str, metadata: &std::fs::Metadata) -> u32 {
    const FILESYSTEM: u32 = 0x4000_0000;
    const FOLDER: u32 = 0x2000_0000;
    const FILESYSANCESTOR: u32 = 0x1000_0000;
    const HASSUBFOLDER: u32 = 0x8000_0000;
    const STREAM: u32 = 0x0040_0000;
    const READONLY: u32 = 0x0004_0000;
    const HIDDEN: u32 = 0x0008_0000;
    let mut flags = FILESYSTEM;
    if metadata.is_dir() {
        flags |= FOLDER | FILESYSANCESTOR;
        if crate::storage::host_path(path)
            .and_then(std::fs::read_dir)
            .is_ok_and(|mut entries| {
                entries.any(|entry| {
                    entry.is_ok_and(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                })
            })
        {
            flags |= HASSUBFOLDER;
        }
    } else {
        flags |= STREAM;
    }
    if metadata.permissions().readonly() {
        flags |= READONLY;
    }
    if path
        .rsplit('\\')
        .next()
        .is_some_and(|name| name.starts_with('.'))
    {
        flags |= HIDDEN;
    }
    flags
}

unsafe extern "win64" fn parse(
    this: &Folder,
    _: usize,
    _: usize,
    name: *const u16,
    eaten: *mut u32,
    output: *mut usize,
    attrs: *mut u32,
) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    let Some(mut path) = (unsafe { mead_rt::wide_to_string(name) }).filter(|path| !path.is_empty())
    else {
        return INVALID;
    };
    let length = path.encode_utf16().count() as u32;
    path = path.replace('/', "\\");
    if let Some(parent) = &this.path {
        if path.as_bytes().get(1) != Some(&b':') && !path.starts_with('\\') {
            path = format!("{}\\{path}", parent.trim_end_matches('\\'));
        }
    }
    if let Some(result) = crate::storage::drives::absolute(&path) {
        match result {
            Ok(absolute) => path = absolute,
            Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
        }
    }
    let metadata = match host_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    };
    if !attrs.is_null() {
        unsafe {
            attrs.write_unaligned(attrs.read_unaligned() & item_attributes(&path, &metadata))
        };
    }
    if !eaten.is_null() {
        unsafe { eaten.write_unaligned(length) };
    }
    unsafe { output.write_unaligned(path_item(&path) as usize) };
    0
}

unsafe extern "win64" fn enumerate(this: &Folder, _: usize, flags: u32, output: *mut usize) -> i32 {
    const FOLDERS: u32 = 0x20;
    const NONFOLDERS: u32 = 0x40;
    const INCLUDEHIDDEN: u32 = 0x80;
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    let mut paths = Vec::new();
    if let Some(path) = &this.path {
        let entries = match crate::storage::host_path(path).and_then(std::fs::read_dir) {
            Ok(entries) => entries,
            Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.contains('\\') || (name.starts_with('.') && flags & INCLUDEHIDDEN == 0) {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let kind = if metadata.is_dir() {
                FOLDERS
            } else {
                NONFOLDERS
            };
            if flags & kind != 0 {
                paths.push(format!("{}\\{name}", path.trim_end_matches('\\')));
            }
        }
        paths.sort_unstable_by_key(|path| path.to_lowercase());
    } else if flags & FOLDERS != 0 {
        let drives = crate::storage::GetLogicalDrives();
        paths.extend(
            (0..26)
                .filter(|&drive| drives & (1 << drive) != 0)
                .map(|drive| format!("{}:\\", char::from(b'A' + drive))),
        );
    }
    unsafe { output.write_unaligned(new_enum(paths.into(), 0)) };
    0
}

unsafe extern "win64" fn bind(
    _: &Folder,
    item: *const u16,
    _: usize,
    iid: *const Guid,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return INVALID;
    }
    if !matches!(unsafe { iid.read_unaligned() }, ISHELLFOLDER | IUNKNOWN) {
        return NO_INTERFACE;
    }
    if !item.is_null() && unsafe { item.read_unaligned() } == 0 {
        unsafe { output.write_unaligned(new_folder(None)) };
        return 0;
    }
    let Some(path) = (unsafe { item_path(item) })
        .filter(|path| host_metadata(path).is_ok_and(|meta| meta.is_dir()))
    else {
        return 0x8007_0003_u32 as i32;
    };
    unsafe { output.write_unaligned(new_folder(Some(path))) };
    0
}

unsafe extern "win64" fn attributes(
    this: &Folder,
    count: u32,
    items: *const *const u16,
    output: *mut u32,
) -> i32 {
    if output.is_null() || (count != 0 && items.is_null()) {
        return INVALID;
    }
    let mut requested = unsafe { output.read_unaligned() };
    if count == 0 {
        requested &= this
            .path
            .as_deref()
            .and_then(|path| Some(item_attributes(path, &host_metadata(path).ok()?)))
            .unwrap_or(0xa000_0000);
    }
    for index in 0..count as usize {
        let Some(path) = (unsafe { item_path(items.add(index).read_unaligned()) }) else {
            return INVALID;
        };
        let Ok(metadata) = host_metadata(&path) else {
            return 0x8007_0002_u32 as i32;
        };
        requested &= item_attributes(&path, &metadata);
    }
    unsafe { output.write_unaligned(requested) };
    0
}

unsafe extern "win64" fn display_name(
    _: &Folder,
    item: *const u16,
    flags: u32,
    output: *mut u8,
) -> i32 {
    let Some(path) = (unsafe { item_path(item) }) else {
        return INVALID;
    };
    if output.is_null() {
        return INVALID;
    }
    let trimmed = path.trim_end_matches('\\');
    let name = if flags & 0x8000 == 0 {
        trimmed.rsplit('\\').next().unwrap_or(trimmed)
    } else {
        &path
    };
    let units: Vec<_> = name.encode_utf16().chain([0]).collect();
    let buffer = crate::ole::CoTaskMemAlloc(units.len() * 2) as *mut u16;
    unsafe {
        buffer.copy_from_nonoverlapping(units.as_ptr(), units.len());
        output.cast::<u32>().write_unaligned(0); // STRRET_WSTR
        output.add(8).cast::<*mut u16>().write_unaligned(buffer);
    }
    0
}

unsafe extern "win64" fn compare(_: &Folder, _: isize, left: *const u16, right: *const u16) -> i32 {
    let (Some(left), Some(right)) = (unsafe { item_path(left) }, unsafe { item_path(right) })
    else {
        return INVALID;
    };
    left.to_lowercase().cmp(&right.to_lowercase()) as i16 as u16 as i32
}

unsafe fn unsupported(output: *mut usize, error: i32) -> i32 {
    if !output.is_null() {
        unsafe { output.write_unaligned(0) };
    }
    error
}

unsafe extern "win64" fn storage(
    _: &Folder,
    _: *const u16,
    _: usize,
    _: *const Guid,
    output: *mut usize,
) -> i32 {
    unsafe { unsupported(output, NO_INTERFACE) }
}

unsafe extern "win64" fn create_view(
    _: &Folder,
    _: usize,
    _: *const Guid,
    output: *mut usize,
) -> i32 {
    unsafe { unsupported(output, NO_INTERFACE) }
}

unsafe extern "win64" fn ui_object(
    _: &Folder,
    _: usize,
    _: u32,
    _: *const *const u16,
    _: *const Guid,
    _: *mut u32,
    output: *mut usize,
) -> i32 {
    unsafe { unsupported(output, NO_INTERFACE) }
}

unsafe extern "win64" fn set_name(
    this: &Folder,
    _: usize,
    item: *const u16,
    name: *const u16,
    _: u32,
    output: *mut usize,
) -> i32 {
    if !output.is_null() {
        unsafe { output.write_unaligned(0) };
    }
    let (Some(path), Some(name)) =
        (unsafe { item_path(item) }, unsafe { mead_rt::wide_to_string(name) })
    else {
        return INVALID;
    };
    let Some((parent, old)) = path.rsplit_once('\\') else {
        return INVALID;
    };
    let valid_component = |name: &str| {
        !name.is_empty()
            && !name.ends_with([' ', '.'])
            && !name.chars().any(|ch| ch < ' ' || "\\/:*?\"<>|".contains(ch))
    };
    if !valid_component(old)
        || !valid_component(&name)
        || this.path.as_ref().is_none_or(|folder| {
            !folder.trim_end_matches('\\').eq_ignore_ascii_case(parent)
        })
    {
        return INVALID;
    }

    let target = format!("{parent}\\{name}");
    let renamed = if output.is_null() { std::ptr::null_mut() } else { path_item(&target) };
    if !output.is_null() && renamed.is_null() {
        return INVALID;
    }
    let directory = &path[..parent.len() + 1];
    let rename = || {
        #[cfg(target_os = "linux")]
        if let Some(result) = crate::storage::drives::rename_child(directory, old, &name) {
            return result;
        }
        let parent = crate::storage::writable_host_path(directory)?;
        crate::storage::rename_without_replacement(&parent.join(old), &parent.join(&name))
    };
    if let Err(error) = rename() {
        crate::ole::CoTaskMemFree(renamed.cast());
        return (0x8007_0000 | crate::storage::file_error(&error)) as i32;
    }
    if !output.is_null() {
        unsafe { output.write_unaligned(renamed as usize) };
    }
    0
}

unsafe extern "win64" fn next(
    this: &EnumItems,
    count: u32,
    output: *mut usize,
    fetched: *mut u32,
) -> i32 {
    if output.is_null() || (count != 1 && fetched.is_null()) {
        return INVALID;
    }
    let mut cursor = this.cursor.lock().unwrap();
    let available = (this.paths.len() - *cursor).min(count as usize);
    for (index, path) in this.paths[*cursor..*cursor + available].iter().enumerate() {
        unsafe { output.add(index).write_unaligned(path_item(path) as usize) };
    }
    *cursor += available;
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(available as u32) };
    }
    i32::from(available < count as usize)
}

extern "win64" fn skip(this: &EnumItems, count: u32) -> i32 {
    let mut cursor = this.cursor.lock().unwrap();
    let available = (this.paths.len() - *cursor).min(count as usize);
    *cursor += available;
    i32::from(available < count as usize)
}

extern "win64" fn reset(this: &EnumItems) -> i32 {
    *this.cursor.lock().unwrap() = 0;
    0
}

unsafe extern "win64" fn clone_enum(this: &EnumItems, output: *mut usize) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(new_enum(this.paths.clone(), *this.cursor.lock().unwrap())) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_rename_returns_new_pidl_and_preserves_existing_destination() {
        use std::fs;
        let directory = std::env::temp_dir().join(format!("mead-shell-rename-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let source = directory.join("old.txt");
        let taken = directory.join("taken.txt");
        fs::write(&source, b"original").unwrap();
        fs::write(&taken, b"unrelated").unwrap();

        let guest_directory = directory.to_str().unwrap().replace('/', "\\");
        let folder = new_folder(Some(guest_directory.clone())) as *mut Folder;
        let item = path_item(&format!("{guest_directory}\\old.txt"));
        let mut output = usize::MAX;
        for (name, status) in [
            ("taken.txt", 0x8007_00b7_u32 as i32),
            ("..\\new.txt", INVALID),
            ("new.txt", 0),
        ] {
            let name: Vec<_> = name.encode_utf16().chain([0]).collect();
            assert_eq!(
                unsafe { ((*folder).vtable.set_name)(&*folder, 0, item, name.as_ptr(), 0, &mut output) },
                status
            );
            if status != 0 {
                assert_eq!(output, 0);
                assert_eq!(fs::read(&source).unwrap(), b"original");
            }
        }
        assert_eq!(
            unsafe { item_path(output as *const u16) }.unwrap(),
            format!("{guest_directory}\\new.txt")
        );
        assert!(!source.exists());
        assert_eq!(fs::read(directory.join("new.txt")).unwrap(), b"original");
        assert_eq!(fs::read(taken).unwrap(), b"unrelated");
        crate::ole::CoTaskMemFree(output as *mut u8);
        crate::ole::CoTaskMemFree(item.cast());
        unsafe { ((*folder).vtable.release)(folder) };
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn desktop_folder_enumerates_drive_pidls() {
        let mut folder = 0;
        assert_eq!(unsafe { SHGetDesktopFolder(&mut folder) }, 0);
        let folder = folder as *mut Folder;
        let mut entries = 0;
        assert_eq!(
            unsafe { ((*folder).vtable.enumerate)(&*folder, 0, 0x20, &mut entries) },
            0
        );
        let entries = entries as *mut EnumItems;
        let mut item = 0;
        assert_eq!(
            unsafe { ((*entries).vtable.next)(&*entries, 1, &mut item, std::ptr::null_mut()) },
            0
        );
        let mut path = [0u16; 260];
        assert_eq!(
            unsafe {
                super::super::item_id::SHGetPathFromIDListW(item as *const u16, path.as_mut_ptr())
            },
            1
        );
        let drive = unsafe { mead_rt::wide_to_string(path.as_ptr()) }.unwrap();
        assert!(matches!(drive.as_bytes(), [b'A'..=b'Z', b':', b'\\']));
        crate::ole::CoTaskMemFree(item as *mut u8);
        assert_eq!(unsafe { ((*entries).vtable.release)(entries) }, 0);
        assert_eq!(unsafe { ((*folder).vtable.release)(folder) }, 0);
    }
}
