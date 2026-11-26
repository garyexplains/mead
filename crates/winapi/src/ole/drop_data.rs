//! IDataObject for filesystem shell selections and associated HGLOBAL data.
use std::{
    collections::BTreeMap,
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

const DATA_OBJECT: u128 = 0x46000000000000c0000000000000010e;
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
    drop_files: Vec<u8>,
    additional: Mutex<BTreeMap<u16, Vec<u8>>>,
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

pub(super) unsafe fn create(paths: &[String], iid: *const u8, out: *mut usize) -> i32 {
    let iid = unsafe { iid.cast::<u128>().read_unaligned() };
    if !matches!(iid, UNKNOWN | DATA_OBJECT) {
        return NO_INTERFACE;
    }
    let mut drop_files = vec![0; 20];
    drop_files[0] = 20;
    drop_files[16] = 1;
    for path in paths {
        for unit in path.encode_utf16().chain([0]) {
            drop_files.extend_from_slice(&unit.to_le_bytes());
        }
    }
    drop_files.extend_from_slice(&[0, 0]);
    let object = Box::new(DataObject {
        table: TABLE.0.as_ptr(),
        refs: AtomicU32::new(1),
        drop_files,
        additional: Mutex::default(),
    });
    unsafe { out.write_unaligned(Box::into_raw(object) as usize) };
    0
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
    if format.format != DROP_FORMAT.format
        && !this.additional.lock().unwrap().contains_key(&format.format)
    {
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
    let additional = this.additional.lock().unwrap();
    let bytes = additional.get(&format.format).unwrap_or(&this.drop_files);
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
    let additional = this.additional.lock().unwrap();
    let bytes = additional.get(&format.format).unwrap_or(&this.drop_files);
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
    this.additional.lock().unwrap().insert(format.format, bytes);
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
    let mut formats = vec![DROP_FORMAT.format];
    formats.extend(
        this.additional
            .lock()
            .unwrap()
            .keys()
            .copied()
            .filter(|id| *id != DROP_FORMAT.format),
    );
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
        let mut enumerator = 0;
        let enumerate: unsafe extern "win64" fn(&DataObject, u32, *mut usize) -> i32 =
            std::mem::transmute(TABLE.0[8]);
        assert_eq!(enumerate(&*object, 1, &mut enumerator), 0);
        let enumerator = enumerator as *mut FormatEnumerator;
        let mut formats = [std::mem::MaybeUninit::<Format>::uninit(); 2];
        let mut fetched = 0;
        assert_eq!(
            enum_next(&*enumerator, 2, formats.as_mut_ptr().cast(), &mut fetched),
            1
        );
        assert_eq!(fetched, 1);
        let format = formats[0].assume_init();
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
        let supplied_handle = crate::kernel32::GlobalAlloc(2, (*object).drop_files.len());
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
