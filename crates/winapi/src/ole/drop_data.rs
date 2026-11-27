//! IDataObject for filesystem selections and clipboard HGLOBAL data.
use std::{
    collections::BTreeMap,
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

pub(crate) const DATA_OBJECT: u128 = 0x46000000000000c0000000000000010e;
const ENUM_FORMAT: u128 = 0x46000000000000c00000000000000103;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const POINTER: i32 = 0x8000_4003u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const FORMAT_ERROR: i32 = 0x8004_0064u32 as i32;
const MEDIUM_ERROR: i32 = 0x8004_0069u32 as i32;
const ADVISE_UNSUPPORTED: i32 = 0x8004_0003u32 as i32;

#[repr(C)]
struct DataObject {
    table: *const *const (),
    refs: AtomicU32,
    formats: Mutex<BTreeMap<u16, Vec<u8>>>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Format {
    format: u16,
    target: *const u8,
    aspect: u32,
    index: i32,
    medium: u32,
}

const DROP_FORMAT: Format = Format {
    format: 15,
    target: ptr::null(),
    aspect: 1,
    index: -1,
    medium: 1,
};

pub fn shell_id_list_format() -> u16 {
    let name: Vec<_> = "Shell IDList Array".encode_utf16().chain([0]).collect();
    (unsafe { crate::user32::RegisterClipboardFormatW(name.as_ptr()) }) as u16
}

fn make_shell_id_list_array(paths: &[String]) -> Option<Vec<u8>> {
    if paths.is_empty() {
        return None;
    }
    let header = paths.len().checked_add(2)?.checked_mul(4)?;
    let mut block = vec![0; header];
    block[..4].copy_from_slice(&u32::try_from(paths.len()).ok()?.to_le_bytes());
    block[4..8].copy_from_slice(&u32::try_from(header).ok()?.to_le_bytes());
    block.extend_from_slice(&[0, 0]); // Desktop parent. The children are absolute PIDLs.
    for (index, path) in paths.iter().enumerate() {
        let units: Vec<_> = path.encode_utf16().collect();
        let item = crate::shell32::filesystem_item_units(&units)?;
        let offset = u32::try_from(block.len()).ok()?.to_le_bytes();
        let start = 8 + index * 4;
        block[start..start + 4].copy_from_slice(&offset);
        block.extend(item.into_iter().flat_map(u16::to_le_bytes));
    }
    Some(block)
}

#[repr(C)]
struct FormatEnumerator {
    table: *const *const (),
    refs: AtomicU32,
    formats: Vec<u16>,
    cursor: Mutex<usize>,
}

fn format_enumerator(formats: Vec<u16>, cursor: usize) -> usize {
    Box::into_raw(Box::new(FormatEnumerator {
        table: ENUM_TABLE.0.as_ptr(),
        refs: AtomicU32::new(1),
        formats,
        cursor: Mutex::new(cursor),
    })) as usize
}

#[repr(C)]
pub(super) struct Medium {
    kind: u32,
    handle: usize,
    release: usize,
}

pub unsafe extern "win64" fn ReleaseStgMedium(medium: *mut u8) {
    let medium = medium.cast::<Medium>();
    if medium.is_null() {
        return;
    }
    let value = unsafe { medium.read_unaligned() };
    unsafe {
        medium.write_unaligned(Medium {
            kind: 0,
            handle: 0,
            release: 0,
        })
    };
    match value.kind {
        1 if value.release == 0 => {
            crate::kernel32::GlobalFree(value.handle);
        }
        2 if value.handle != 0 => unsafe {
            if value.release == 0 {
                crate::storage::DeleteFileW(value.handle as *const u16);
            }
            super::CoTaskMemFree(value.handle as *mut u8);
        },
        4 | 8 if value.handle != 0 => {
            drop(super::bind_context::GuestObject(value.handle));
        }
        16 if value.release == 0 => {
            crate::user32::DeleteObject(value.handle);
        }
        _ => {}
    }
    if value.release != 0 {
        drop(super::bind_context::GuestObject(value.release));
    }
}

pub(crate) unsafe fn create(paths: &[String], iid: *const u8, out: *mut usize) -> i32 {
    let iid = unsafe { iid.cast::<u128>().read_unaligned() };
    if !matches!(iid, UNKNOWN | DATA_OBJECT) {
        return NO_INTERFACE;
    }
    unsafe { out.write_unaligned(create_data_object(shell_selection_formats(paths))) };
    0
}

pub(super) fn create_data_object(formats: BTreeMap<u16, Vec<u8>>) -> usize {
    Box::into_raw(Box::new(DataObject {
        table: TABLE.0.as_ptr(),
        refs: AtomicU32::new(1),
        formats: Mutex::new(formats),
    })) as usize
}

pub fn shell_selection_formats(paths: &[String]) -> BTreeMap<u16, Vec<u8>> {
    let mut drop_files = vec![0; 20];
    drop_files[0] = 20;
    drop_files[16] = 1;
    for path in paths {
        for unit in path.encode_utf16().chain([0]) {
            drop_files.extend_from_slice(&unit.to_le_bytes());
        }
    }
    drop_files.extend_from_slice(&[0, 0]);
    let mut formats = BTreeMap::new();
    if let Some(items) = make_shell_id_list_array(paths) {
        let format = shell_id_list_format();
        if format != 0 {
            formats.insert(format, items);
        }
    }
    formats.insert(DROP_FORMAT.format, drop_files);
    formats
}

unsafe fn with_global_data<T>(
    object: usize, format: &Format, read: impl FnOnce(usize) -> Option<T>,
) -> Option<T> {
    let table = unsafe { (object as *const *const usize).read() };
    let mut medium = Medium { kind: 0, handle: 0, release: 0 };
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.add(3).read(), object, format as *const Format as usize,
            &mut medium as *mut Medium as usize, 0,
        )
    } as i32;
    if status < 0 {
        return None;
    }
    let value = (medium.kind == 1 && medium.handle != 0).then(|| read(medium.handle)).flatten();
    unsafe { ReleaseStgMedium((&mut medium as *mut Medium).cast()) };
    value
}

pub(super) unsafe fn snapshot_global_formats(object: usize) -> Result<BTreeMap<u16, Vec<u8>>, i32> {
    let table = unsafe { (object as *const *const usize).read() };
    let mut enumerator = 0usize;
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.add(8).read(), object, 1, &mut enumerator as *mut usize as usize, 0,
        )
    } as i32;
    if status < 0 {
        return Err(status);
    }
    if enumerator == 0 {
        return Err(POINTER);
    }
    let enumerator = super::bind_context::GuestObject(enumerator);
    let table = unsafe { (enumerator.0 as *const *const usize).read() };
    let mut formats = BTreeMap::new();
    loop {
        let mut format = DROP_FORMAT;
        let status = unsafe {
            crate::user32::call_guest_win64(
                table.add(3).read(), enumerator.0, 1, &mut format as *mut Format as usize, 0,
            )
        } as i32;
        if status != 0 {
            return if status < 0 { Err(status) } else { Ok(formats) };
        }
        if !format.target.is_null() {
            super::CoTaskMemFree(format.target.cast_mut());
            continue;
        }
        if format.medium & 1 == 0 || format.aspect != 1 || format.index != -1 {
            continue;
        }
        format.medium = 1;
        if let Some(bytes) = unsafe {
            with_global_data(object, &format, |handle| {
                let size = crate::kernel32::GlobalSize(handle);
                (size != 0).then(|| std::slice::from_raw_parts(handle as *const u8, size).to_vec())
            })
        } {
            formats.insert(format.format, bytes);
        }
    }
}

#[test]
fn clipboard_snapshot_copies_global_data_before_releasing_the_object() {
    let expected = BTreeMap::from([(13, vec![65, 0, 0, 0]), (1, vec![65, 0])]);
    let source = super::bind_context::GuestObject(create_data_object(expected.clone()));
    let actual = unsafe { snapshot_global_formats(source.0) }.unwrap();
    drop(source);
    assert_eq!(actual, expected);
}

fn cida_items(block: &[u8], only_one: bool, limit: usize) -> Option<(&[u8], Vec<&[u8]>)> {
    let word = |offset: usize| {
        Some(u32::from_le_bytes(block.get(offset..offset + 4)?.try_into().ok()?) as usize)
    };
    let count = word(0)?;
    let header = count.checked_add(2)?.checked_mul(4)?;
    if count == 0 || header > block.len() || (only_one && count != 1) {
        return None;
    }
    let read_item = |offset: usize| {
        if offset < header {
            return None;
        }
        let item = block.get(offset..)?;
        let mut rest = item;
        loop {
            let size = u16::from_le_bytes(rest.get(..2)?.try_into().ok()?) as usize;
            match size {
                0 => return item.get(..item.len() - rest.len() + 2),
                1 => return None,
                _ => rest = rest.get(size..)?,
            }
        }
    };
    let parent = read_item(word(4)?)?;
    let children = (0..count.min(limit))
        .map(|index| read_item(word(8 + index * 4)?))
        .collect::<Option<Vec<_>>>()?;
    Some((parent, children))
}

fn cida_filesystem_path(parent: &[u8], child: &[u8]) -> Option<String> {
    let path = unsafe { crate::shell32::item_id::item_path(child.as_ptr().cast()) }?;
    if path.starts_with(['\\', '/']) || path.as_bytes().get(1) == Some(&b':') || parent == [0, 0] {
        return Some(path);
    }
    let parent = unsafe { crate::shell32::item_id::item_path(parent.as_ptr().cast()) }?;
    let separator = if parent.starts_with('/') { '/' } else { '\\' };
    Some(format!("{}{separator}{path}", parent.trim_end_matches(['/', '\\'])))
}

pub fn shell_id_list_paths(block: &[u8], only_one: bool, limit: usize) -> Option<Vec<String>> {
    let (parent, children) = cida_items(block, only_one, limit)?;
    children.into_iter().map(|child| cida_filesystem_path(parent, child)).collect()
}

pub fn shell_id_list_pidl(block: &[u8]) -> Option<Vec<u8>> {
    let (parent, children) = cida_items(block, true, 1)?;
    let child = children[0];
    if let Some(path) = cida_filesystem_path(parent, child) {
        let units = crate::shell32::filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>())?;
        return Some(units.into_iter().flat_map(u16::to_le_bytes).collect());
    }
    Some(parent[..parent.len() - 2].iter().copied().chain(child.iter().copied()).collect())
}

pub(super) unsafe fn data_object_pidl(object: usize) -> Option<Vec<u8>> {
    let format = shell_id_list_format();
    if format == 0 {
        return None;
    }
    unsafe { with_global_data(object, &Format { format, ..DROP_FORMAT }, |handle| {
        let size = crate::kernel32::GlobalSize(handle);
        if size == 0 {
            return None;
        }
        shell_id_list_pidl(std::slice::from_raw_parts(handle as *const u8, size))
    }) }
}

#[test]
fn cida_preserves_opaque_parent_and_child_item_bytes() {
    let mut block: Vec<u8> = [1u32, 12, 17].into_iter().flat_map(u32::to_le_bytes).collect();
    block.extend([3, 0, 0xa5, 0, 0, 4, 0, 0x55, 0xf0, 0, 0]);
    assert_eq!(shell_id_list_pidl(&block).unwrap(), [3, 0, 0xa5, 4, 0, 0x55, 0xf0, 0, 0]);
    assert!(shell_id_list_paths(&block, true, 1).is_none());
    assert!(shell_id_list_pidl(&block[..block.len() - 1]).is_none());
}

pub(super) unsafe fn first_file_path(object: usize, only_one: bool, allow_hdrop: bool) -> Option<String> {
    unsafe { file_paths(object, only_one, allow_hdrop, 1) }?.into_iter().next()
}

pub(super) unsafe fn file_paths(
    object: usize, only_one: bool, allow_hdrop: bool, limit: usize,
) -> Option<Vec<String>> {
    let format = shell_id_list_format();
    if format != 0 {
        let format = Format { format, ..DROP_FORMAT };
        let path = unsafe { with_global_data(object, &format, |handle| {
            let size = crate::kernel32::GlobalSize(handle);
            if size == 0 { return None; }
            let block = std::slice::from_raw_parts(handle as *const u8, size);
            shell_id_list_paths(block, only_one, limit)
        }) };
        if path.is_some() {
            return path;
        }
    }
    if !allow_hdrop {
        return None;
    }
    unsafe { with_global_data(object, &DROP_FORMAT, |handle| {
        let size = crate::kernel32::GlobalSize(handle);
        if size == 0 { return None; }
        let block = std::slice::from_raw_parts(handle as *const u8, size);
        crate::shell32::drop_file_paths(block, only_one, limit)
    }) }
}

unsafe extern "win64" fn query(this: &DataObject, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | DATA_OBJECT) {
        return NO_INTERFACE;
    }
    add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn add_ref(this: &DataObject) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut DataObject) -> u32 {
    let count = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    count
}

fn validate_format(format: &Format) -> i32 {
    if format.format == 0 {
        return FORMAT_ERROR;
    }
    if !format.target.is_null() {
        return 0x8004_0065u32 as i32; // DV_E_DVTARGETDEVICE
    }
    if format.aspect != DROP_FORMAT.aspect {
        return 0x8004_006bu32 as i32; // DV_E_DVASPECT
    }
    if format.index != DROP_FORMAT.index {
        return 0x8004_0068u32 as i32; // DV_E_LINDEX
    }
    if format.medium & DROP_FORMAT.medium == 0 {
        return MEDIUM_ERROR;
    }
    0
}

unsafe extern "win64" fn query_data(this: &DataObject, format: *const Format) -> i32 {
    if format.is_null() {
        return POINTER;
    }
    let format = unsafe { format.read_unaligned() };
    if !this.formats.lock().unwrap().contains_key(&format.format) {
        return FORMAT_ERROR;
    }
    validate_format(&format)
}

unsafe extern "win64" fn get_data(
    this: &DataObject,
    format: *const Format,
    out: *mut Medium,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe {
        out.write_unaligned(Medium {
            kind: 0,
            handle: 0,
            release: 0,
        })
    };
    let status = unsafe { query_data(this, format) };
    if status != 0 {
        return status;
    }
    let format = unsafe { format.read_unaligned() };
    let formats = this.formats.lock().unwrap();
    let bytes = &formats[&format.format];
    let handle = crate::kernel32::GlobalAlloc(2, bytes.len());
    if handle == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), handle as *mut u8, bytes.len());
        out.write_unaligned(Medium {
            kind: 1,
            handle,
            release: 0,
        });
    }
    0
}

unsafe extern "win64" fn get_here(
    this: &DataObject,
    format: *const Format,
    medium: *mut Medium,
) -> i32 {
    if medium.is_null() {
        return POINTER;
    }
    let status = unsafe { query_data(this, format) };
    if status != 0 {
        return status;
    }
    let requested = unsafe { ptr::addr_of!((*format).medium).read_unaligned() };
    let provided = unsafe { medium.read_unaligned() };
    if requested != DROP_FORMAT.medium || provided.kind != requested || provided.release != 0 {
        return MEDIUM_ERROR;
    }
    let format = unsafe { format.read_unaligned() };
    let formats = this.formats.lock().unwrap();
    let bytes = &formats[&format.format];
    if crate::kernel32::GlobalSize(provided.handle) < bytes.len() {
        return 0x8003_0070u32 as i32; // STG_E_MEDIUMFULL
    }
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), provided.handle as *mut u8, bytes.len()) };
    0
}
unsafe extern "win64" fn canonical(_: &DataObject, _: *const Format, out: *mut Format) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { ptr::addr_of_mut!((*out).target).write_unaligned(ptr::null()) };
    0x0004_0130 // DATA_S_SAMEFORMATETC
}
unsafe extern "win64" fn set(
    this: &DataObject,
    format: *const Format,
    medium: *mut Medium,
    release: i32,
) -> i32 {
    if format.is_null() || medium.is_null() {
        return POINTER;
    }
    let format = unsafe { format.read_unaligned() };
    let status = validate_format(&format);
    if status != 0 {
        return status;
    }
    let mut value = unsafe { medium.read_unaligned() };
    if format.medium != DROP_FORMAT.medium || value.kind != format.medium || value.handle == 0 {
        return MEDIUM_ERROR;
    }
    let len = crate::kernel32::GlobalSize(value.handle);
    if len == 0 {
        return MEDIUM_ERROR;
    }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        return 0x8007_000eu32 as i32;
    }
    let data = crate::kernel32::GlobalLock(value.handle) as *const u8;
    if data.is_null() {
        return MEDIUM_ERROR;
    }
    bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    crate::kernel32::GlobalUnlock(value.handle);
    this.formats.lock().unwrap().insert(format.format, bytes);
    if release != 0 {
        unsafe { ReleaseStgMedium(ptr::from_mut(&mut value).cast()) };
    }
    0
}

unsafe extern "win64" fn enumerate(this: &DataObject, direction: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !matches!(direction, 1 | 2) {
        return 0x8007_0057u32 as i32;
    }
    let stored = this.formats.lock().unwrap();
    let mut formats: Vec<_> = stored.keys().copied().collect();
    if let Ok(index) = formats.binary_search(&DROP_FORMAT.format) {
        formats[..=index].rotate_right(1);
    }
    unsafe { out.write_unaligned(format_enumerator(formats, 0)) };
    0
}

unsafe extern "win64" fn enum_query(
    this: &FormatEnumerator,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | ENUM_FORMAT) {
        return NO_INTERFACE;
    }
    enum_add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn enum_add_ref(this: &FormatEnumerator) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn enum_release(this: *mut FormatEnumerator) -> u32 {
    let count = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    count
}

unsafe extern "win64" fn enum_next(
    this: &FormatEnumerator,
    count: u32,
    out: *mut Format,
    fetched: *mut u32,
) -> i32 {
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(0) };
    }
    if count == 0 {
        return 0;
    }
    if out.is_null() || (count != 1 && fetched.is_null()) {
        return POINTER;
    }
    let mut cursor = this.cursor.lock().unwrap();
    let entries = &this.formats[*cursor..];
    let copied = entries.len().min(count as usize);
    for (index, &format) in entries[..copied].iter().enumerate() {
        unsafe {
            out.add(index).write_unaligned(Format {
                format,
                ..DROP_FORMAT
            })
        };
    }
    *cursor += copied;
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(copied as u32) };
    }
    i32::from(copied != count as usize)
}

extern "win64" fn enum_skip(this: &FormatEnumerator, count: u32) -> i32 {
    let mut cursor = this.cursor.lock().unwrap();
    let skipped = (this.formats.len() - *cursor).min(count as usize);
    *cursor += skipped;
    i32::from(skipped != count as usize)
}

extern "win64" fn enum_reset(this: &FormatEnumerator) -> i32 {
    *this.cursor.lock().unwrap() = 0;
    0
}

unsafe extern "win64" fn enum_clone(this: &FormatEnumerator, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let cursor = *this.cursor.lock().unwrap();
    unsafe { out.write_unaligned(format_enumerator(this.formats.clone(), cursor)) };
    0
}
unsafe extern "win64" fn advise(
    _: &DataObject,
    _: *const Format,
    _: u32,
    _: usize,
    out: *mut u32,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    ADVISE_UNSUPPORTED
}
extern "win64" fn unadvise(_: &DataObject, _: u32) -> i32 {
    ADVISE_UNSUPPORTED
}
unsafe extern "win64" fn enum_advise(_: &DataObject, out: *mut usize) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    ADVISE_UNSUPPORTED
}

struct Table<const N: usize>([*const (); N]);
unsafe impl<const N: usize> Sync for Table<N> {}

static ENUM_TABLE: Table<7> = Table([
    enum_query as _,
    enum_add_ref as _,
    enum_release as _,
    enum_next as _,
    enum_skip as _,
    enum_reset as _,
    enum_clone as _,
]);

static TABLE: Table<12> = Table([
    query as _,
    add_ref as _,
    release as _,
    get_data as _,
    get_here as _,
    query_data as _,
    canonical as _,
    set as _,
    enumerate as _,
    advise as _,
    unadvise as _,
    enum_advise as _,
]);

#[test]
fn shell_drop_data_copies_and_enumerates_set_formats() {
    unsafe {
        let mut object = 0;
        assert_eq!(
            create(&[], DATA_OBJECT.to_le_bytes().as_ptr(), &mut object),
            0
        );
        let object = object as *mut DataObject;
        let format = Format {
            format: 0xc001,
            ..DROP_FORMAT
        };
        assert_eq!(query_data(&*object, &format), FORMAT_ERROR);
        for transfer in [0, 1] {
            let handle = crate::kernel32::GlobalAlloc(2, 1);
            assert_ne!(handle, 0);
            (handle as *mut u8).write(42 + transfer as u8);
            let mut input = Medium {
                kind: 1,
                handle,
                release: 0,
            };
            assert_eq!(set(&*object, &format, &mut input, transfer), 0);
            assert_eq!(
                crate::kernel32::GlobalSize(handle),
                usize::from(transfer == 0)
            );
            if transfer == 0 {
                ReleaseStgMedium(ptr::from_mut(&mut input).cast());
            }
            assert_eq!(query_data(&*object, &format), 0);
            let mut output = Medium {
                kind: 0,
                handle: 0,
                release: 0,
            };
            assert_eq!(get_data(&*object, &format, &mut output), 0);
            assert_eq!((output.handle as *const u8).read(), 42 + transfer as u8);
            ReleaseStgMedium(ptr::from_mut(&mut output).cast());
        }
        for direction in [1, 2] {
            let mut enumerator = 0;
            assert_eq!(enumerate(&*object, direction, &mut enumerator), 0);
            let enumerator = enumerator as *mut FormatEnumerator;
            let mut formats = [DROP_FORMAT; 2];
            let mut fetched = 0;
            assert_eq!(
                enum_next(&*enumerator, 2, formats.as_mut_ptr(), &mut fetched),
                0
            );
            assert_eq!(fetched, 2);
            assert_eq!(formats.map(|entry| entry.format), [15, format.format]);
            assert_eq!(enum_release(enumerator), 0);
        }
        assert_eq!(release(object), 0);
    }
}

#[test]
fn shell_array_drop_data_round_trips_unicode_paths() {
    unsafe {
        let paths = [String::from(r"C:\λ.txt"), String::from(r"C:\other.txt")];
        let mut object = 0;
        assert_eq!(
            create(&paths, DATA_OBJECT.to_le_bytes().as_ptr(), &mut object),
            0
        );
        let object = object as *mut DataObject;
        let mut item = usize::MAX;
        let array_iid = 0x8b85fa9e15489ca1456f1f85b63ea76du128.to_le_bytes();
        let mut array = 0;
        assert_eq!(super::file_dialog::SHCreateShellItemArrayFromDataObject(
            object as usize, array_iid.as_ptr(), &mut array,
        ), 0);
        let table = (array as *const *const usize).read();
        let count: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
            std::mem::transmute(table.add(7).read());
        let mut length = 0;
        assert_eq!(count(array, &mut length), 0);
        assert_eq!(length, 2);
        drop(super::bind_context::GuestObject(array));
        assert_eq!(file_paths(object as usize, false, false, usize::MAX).as_deref(), Some(paths.as_slice()));
        assert_eq!(with_global_data(object as usize, &DROP_FORMAT, |handle| {
            let block = std::slice::from_raw_parts(handle as *const u8, crate::kernel32::GlobalSize(handle));
            crate::shell32::drop_file_paths(block, false, usize::MAX)
        }).as_deref(), Some(paths.as_slice()));
        assert_eq!(super::file_dialog::SHGetIDListFromObject(object as usize, &mut item), NO_INTERFACE);
        assert_eq!(item, 0);
        let shell_item = 0xfe7bc361e2a155bc42eee71843826d1e_u128.to_le_bytes();
        let get_item = super::file_dialog::SHGetItemFromDataObject;
        assert_eq!(get_item(object as usize, 8, shell_item.as_ptr(), &mut item) as u32, 0x8000_4005);
        assert_eq!(item, 0);
        assert_eq!(get_item(object as usize, 0, shell_item.as_ptr(), &mut item), 0);
        let mut pidl = 0;
        assert_eq!(super::file_dialog::SHGetIDListFromObject(item, &mut pidl), 0);
        assert_eq!(crate::shell32::item_id::item_path(pidl as *const u16).as_deref(), Some(paths[0].as_str()));
        super::CoTaskMemFree(pidl as *mut u8);
        drop(super::bind_context::GuestObject(item));
        let mut enumerator = 0;
        let enumerate: unsafe extern "win64" fn(&DataObject, u32, *mut usize) -> i32 =
            std::mem::transmute(TABLE.0[8]);
        assert_eq!(enumerate(&*object, 1, &mut enumerator), 0);
        let enumerator = enumerator as *mut FormatEnumerator;
        let mut formats = [std::mem::MaybeUninit::<Format>::uninit(); 2];
        let mut fetched = 0;
        assert_eq!(
            enum_next(&*enumerator, 2, formats.as_mut_ptr().cast(), &mut fetched),
            0
        );
        assert_eq!(fetched, 2);
        let format = formats[0].assume_init();
        assert_eq!(formats[1].assume_init().format, shell_id_list_format());
        assert_eq!(first_file_path(object as usize, false, false).as_deref(), Some(paths[0].as_str()));
        assert_eq!(
            (format.format, format.aspect, format.index, format.medium),
            (15, 1, -1, 1)
        );
        assert!(format.target.is_null());
        let mut clone = 0;
        assert_eq!(enum_clone(&*enumerator, &mut clone), 0);
        let clone = clone as *mut FormatEnumerator;
        assert_eq!(enum_skip(&*clone, 1), 1);
        assert_eq!(enum_reset(&*clone), 0);
        assert_eq!(enum_skip(&*clone, 1), 0);
        assert_eq!(enum_release(clone), 0);
        assert_eq!(enum_release(enumerator), 0);
        let mut medium = Medium {
            kind: 0,
            handle: 0,
            release: 0,
        };
        assert_eq!(get_data(&*object, &format, &mut medium), 0);
        let small = crate::kernel32::GlobalAlloc(2, 1);
        assert_ne!(small, 0);
        (small as *mut u8).write(0x7f);
        let mut supplied = Medium {
            kind: 1,
            handle: small,
            release: 0,
        };
        assert_eq!(
            get_here(&*object, &format, &mut supplied),
            0x8003_0070u32 as i32
        );
        assert_eq!(supplied.handle, small);
        assert_eq!((small as *const u8).read(), 0x7f);
        ReleaseStgMedium(ptr::from_mut(&mut supplied).cast());
        let supplied_handle = crate::kernel32::GlobalAlloc(2, (&*object).formats.lock().unwrap()[&DROP_FORMAT.format].len());
        assert_ne!(supplied_handle, 0);
        supplied = Medium {
            kind: 1,
            handle: supplied_handle,
            release: 0,
        };
        assert_eq!(get_here(&*object, &format, &mut supplied), 0);
        assert_eq!(supplied.handle, supplied_handle);
        assert_eq!(
            crate::shell32::DragQueryFileW(supplied_handle, u32::MAX, ptr::null_mut(), 0),
            2
        );
        ReleaseStgMedium(ptr::from_mut(&mut supplied).cast());
        assert_eq!(release(object), 0);
        let handle = medium.handle;
        assert_eq!(
            crate::shell32::DragQueryFileW(handle, u32::MAX, ptr::null_mut(), 0),
            2
        );
        let mut name = [0; 32];
        let count = crate::shell32::DragQueryFileW(handle, 0, name.as_mut_ptr(), 32);
        assert_eq!(String::from_utf16_lossy(&name[..count as usize]), paths[0]);
        ReleaseStgMedium(ptr::from_mut(&mut medium).cast());
        assert_eq!(crate::kernel32::GlobalSize(handle), 0);
    }
}

#[test]
fn shell_id_list_array_resolves_relative_child_and_rejects_truncation() {
    let encode = |path: &str| {
        let units: Vec<_> = path.encode_utf16().collect();
        crate::shell32::filesystem_item_units(&units).unwrap()
            .into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>()
    };
    let parent = encode(r"C:\parent");
    let child = encode("λ.txt");
    let mut payload: Vec<u8> = [1u32, 12, 12 + parent.len() as u32]
        .into_iter().flat_map(u32::to_le_bytes).collect();
    payload.extend(parent);
    payload.extend(child);
    assert_eq!(shell_id_list_paths(&payload, true, 1), Some(vec![r"C:\parent\λ.txt".into()]));
    assert_eq!(shell_id_list_paths(&payload[..payload.len() - 1], true, 1), None);

    let name: Vec<_> = "Shell IDList Array".encode_utf16().chain([0]).collect();
    let mut object = 0;
    unsafe {
        assert_eq!(create(&[], DATA_OBJECT.to_le_bytes().as_ptr(), &mut object), 0);
        let format = crate::user32::RegisterClipboardFormatW(name.as_ptr()) as u16;
        (&*(object as *const DataObject)).formats.lock().unwrap().insert(format, payload);
        assert_eq!(first_file_path(object, true, false).as_deref(), Some(r"C:\parent\λ.txt"));
        drop(super::bind_context::GuestObject(object));
    }
}
