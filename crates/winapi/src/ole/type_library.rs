//! Read MSFT type-library metadata from loose files and PE TYPELIB resources.
use std::sync::Arc;

use mead_pe::resource::ResourceName;

use super::automation::{SysAllocStringLen, SysFreeString};

const INVALID: i32 = 0x8007_0057u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007_000eu32 as i32;
const CANNOT_LOAD: i32 = 0x8002_9c4au32 as i32;
const ELEMENT_NOT_FOUND: i32 = 0x8002_802bu32 as i32;

#[repr(C)]
#[derive(Clone, Copy)]
struct LibAttr {
    guid: [u8; 16],
    lcid: u32,
    syskind: u32,
    major: u16,
    minor: u16,
    flags: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TypeAttr {
    guid: [u8; 16],
    lcid: u32,
    reserved: u32,
    constructor: i32,
    destructor: i32,
    schema: usize,
    size: u32,
    kind: u32,
    funcs: u16,
    vars: u16,
    impl_types: u16,
    vtable_size: u16,
    alignment: u16,
    flags: u16,
    major: u16,
    minor: u16,
    alias: [usize; 2],
    idl: [usize; 2],
}

#[derive(Default)]
struct Documentation {
    name: String,
    text: Option<String>,
    context: u32,
}

struct Type {
    attr: TypeAttr,
    doc: Documentation,
    reference: u32,
    base: Option<u32>,
}

struct Library {
    attr: LibAttr,
    doc: Documentation,
    helpfile: Option<String>,
    types: Vec<Type>,
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn dword(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn segment(bytes: &[u8], directory: usize, index: usize) -> Option<&[u8]> {
    let entry = directory + index * 16;
    let start = dword(bytes, entry)? as usize;
    let len = dword(bytes, entry + 4)? as usize;
    if len == 0 {
        return Some(&[]);
    }
    bytes.get(start..start.checked_add(len)?)
}

fn text(bytes: &[u8]) -> String {
    encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned()
}

fn name(bytes: &[u8], at: u32) -> Option<String> {
    let at = at as usize;
    let len = (dword(bytes, at + 8)? & 0xff) as usize;
    Some(text(bytes.get(at + 12..at + 12 + len)?))
}

fn string(bytes: &[u8], at: u32) -> Option<String> {
    let at = at as usize;
    let len = word(bytes, at)? as usize;
    Some(text(bytes.get(at + 2..at + 2 + len)?))
}

fn guid(bytes: &[u8], at: u32) -> Option<[u8; 16]> {
    if at == u32::MAX {
        return Some([0; 16]);
    }
    let at = at as usize;
    bytes.get(at..at + 16)?.try_into().ok()
}

fn parse(bytes: &[u8]) -> Option<Library> {
    if bytes.get(..8)? != b"MSFT\x02\x00\x01\x00" {
        return None;
    }
    let count = dword(bytes, 0x20)? as usize;
    let varflags = dword(bytes, 0x14)?;
    let syskind = varflags & 0xf;
    if syskind > 3 {
        return None;
    }
    let offsets = if varflags & 0x100 != 0 { 88usize } else { 84 };
    let directory = offsets.checked_add(count.checked_mul(4)?)?;
    bytes.get(directory..directory + 240)?;
    let entries = segment(bytes, directory, 0)?;
    let guids = segment(bytes, directory, 5)?;
    let names = segment(bytes, directory, 7)?;
    let strings = segment(bytes, directory, 8)?;
    let mut types = Vec::new();
    types.try_reserve_exact(count).ok()?;
    let version = dword(bytes, 0x18)?;
    let attr = LibAttr {
        guid: guid(guids, dword(bytes, 8)?)?,
        lcid: dword(bytes, 0x0c)?,
        syskind,
        major: version as u16,
        minor: (version >> 16) as u16,
        flags: dword(bytes, 0x1c)? as u16,
    };
    for index in 0..count {
        let reference = dword(bytes, offsets + index * 4)?;
        let begin = reference as usize;
        let entry = entries.get(begin..begin + 100)?;
        let kind = dword(entry, 0)? & 0xf;
        if kind > 7 {
            return None;
        }
        let version = dword(entry, 0x38)?;
        let base = dword(entry, 0x54)?;
        types.push(Type {
            attr: TypeAttr {
                guid: guid(guids, dword(entry, 0x2c)?)?,
                lcid: attr.lcid,
                reserved: 0,
                constructor: -1,
                destructor: -1,
                schema: 0,
                size: dword(entry, 0x50)?,
                kind,
                funcs: word(entry, 0x18)?,
                vars: word(entry, 0x1a)?,
                impl_types: word(entry, 0x4c)?,
                vtable_size: word(entry, 0x4e)?,
                alignment: ((dword(entry, 0)? >> 11) & 0x1f) as u16,
                flags: word(entry, 0x30)?,
                major: version as u16,
                minor: (version >> 16) as u16,
                alias: [0; 2],
                idl: [0; 2],
            },
            doc: Documentation {
                name: name(names, dword(entry, 0x34)?)?,
                text: string(strings, dword(entry, 0x3c)?),
                context: dword(entry, 0x44)?,
            },
            reference,
            base: (matches!(kind, 3 | 4) && base != u32::MAX).then_some(base),
        });
    }
    Some(Library {
        attr,
        doc: Documentation {
            name: name(names, dword(bytes, 0x38)?)?,
            text: string(strings, dword(bytes, 0x24)?),
            context: dword(bytes, 0x2c)?,
        },
        helpfile: string(strings, dword(bytes, 0x3c)?),
        types,
    })
}

fn read(path: &str) -> Option<(Vec<u8>, Option<u32>)> {
    let read_file = |path: &str| std::fs::read(crate::storage::host_path(path).ok()?).ok();
    if let Some(data) = read_file(path) {
        return Some((data, None));
    }
    let (file, resource) = path.rsplit_once(['\\', '/'])?;
    Some((read_file(file)?, Some(resource.parse().ok()?)))
}

fn load(path: &str) -> Option<Library> {
    let (data, id) = read(path)?;
    if data.starts_with(b"MSFT") && id.is_none() {
        return parse(&data);
    }
    let image = mead_pe::Image::parse(&data).ok()?;
    let resources = image.resources()?;
    let entries = resources.entries.iter().find(|entry| {
        matches!(&entry.name, ResourceName::Name(name) if name.eq_ignore_ascii_case("TYPELIB"))
    })?.directory()?;
    let resource = match id {
        Some(id) => entries
            .entries
            .iter()
            .find(|entry| entry.name.id() == Some(id)),
        None => entries
            .entries
            .iter()
            .find(|entry| entry.name.id() == Some(1))
            .or_else(|| entries.entries.first()),
    }?;
    let payload = resource
        .data()
        .or_else(|| resource.directory()?.first_data())?;
    parse(payload.bytes)
}

#[repr(C)]
struct LibObject {
    table: &'static Table<13>,
    library: Arc<Library>,
}

#[repr(C)]
struct TypeObject {
    table: &'static Table<22>,
    library: Arc<Library>,
    index: usize,
}

#[repr(transparent)]
struct Table<const N: usize>([*const (); N]);
unsafe impl<const N: usize> Sync for Table<N> {}

fn library_object(library: Arc<Library>) -> usize {
    Arc::into_raw(Arc::new(LibObject {
        table: &LIB_TABLE,
        library,
    })) as usize
}

fn type_object(library: Arc<Library>, index: usize) -> usize {
    Arc::into_raw(Arc::new(TypeObject {
        table: &TYPE_TABLE,
        library,
        index,
    })) as usize
}

unsafe extern "win64" fn add_ref<T>(this: *const T) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn release<T>(this: *const T) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

unsafe fn query<T>(this: *const T, iid: *const u128, out: *mut usize, supported: u128) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return INVALID;
    }
    let iid = unsafe { iid.read_unaligned() };
    if iid != supported && iid != 0x46000000000000c00000000000000000 {
        return NO_INTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn library_query(
    this: *const LibObject,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(this, iid, out, 0x46000000000000c00000000000020402) }
}

unsafe extern "win64" fn type_query(
    this: *const TypeObject,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(this, iid, out, 0x46000000000000c00000000000020401) }
}

extern "win64" fn count(this: &LibObject) -> u32 {
    this.library.types.len() as u32
}

unsafe fn get_type(this: &LibObject, index: Option<usize>, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(index) = index.filter(|&index| index < this.library.types.len()) else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { out.write_unaligned(type_object(this.library.clone(), index)) };
    0
}

unsafe extern "win64" fn indexed_type(this: &LibObject, index: u32, out: *mut usize) -> i32 {
    unsafe { get_type(this, Some(index as usize), out) }
}

unsafe extern "win64" fn type_by_guid(
    this: &LibObject,
    guid: *const [u8; 16],
    out: *mut usize,
) -> i32 {
    if guid.is_null() {
        return INVALID;
    }
    let guid = unsafe { guid.read_unaligned() };
    unsafe {
        get_type(
            this,
            this.library
                .types
                .iter()
                .position(|ty| ty.attr.guid == guid),
            out,
        )
    }
}

unsafe extern "win64" fn type_kind(this: &LibObject, index: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(ty) = this.library.types.get(index as usize) else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { out.write_unaligned(ty.attr.kind) };
    0
}

unsafe extern "win64" fn lib_attr(this: &LibObject, out: *mut *mut LibAttr) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(Box::into_raw(Box::new(this.library.attr))) };
    0
}

unsafe extern "win64" fn type_attr(this: &TypeObject, out: *mut *mut TypeAttr) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(Box::into_raw(Box::new(this.library.types[this.index].attr))) };
    0
}

unsafe extern "win64" fn release_attr<T>(_this: usize, attr: *mut T) {
    if !attr.is_null() {
        drop(unsafe { Box::from_raw(attr) });
    }
}

unsafe fn write_doc(
    doc: &Documentation,
    helpfile: Option<&str>,
    name: *mut *mut u16,
    description: *mut *mut u16,
    context: *mut u32,
    help: *mut *mut u16,
) -> i32 {
    let outputs = [
        (name, Some(doc.name.as_str())),
        (description, doc.text.as_deref()),
        (help, helpfile),
    ];
    let mut allocated = [std::ptr::null_mut(); 3];
    for (index, (output, value)) in outputs.into_iter().enumerate() {
        if output.is_null() {
            continue;
        }
        if let Some(value) = value {
            let units: Vec<_> = value.encode_utf16().collect();
            allocated[index] = unsafe { SysAllocStringLen(units.as_ptr(), units.len() as u32) };
            if allocated[index].is_null() {
                for string in allocated {
                    unsafe { SysFreeString(string) };
                }
                return OUT_OF_MEMORY;
            }
        }
    }
    for ((output, _), value) in outputs.into_iter().zip(allocated) {
        if !output.is_null() {
            unsafe { output.write_unaligned(value) };
        }
    }
    if !context.is_null() {
        unsafe { context.write_unaligned(doc.context) };
    }
    0
}

unsafe extern "win64" fn library_doc(
    this: &LibObject,
    index: i32,
    name: *mut *mut u16,
    description: *mut *mut u16,
    context: *mut u32,
    help: *mut *mut u16,
) -> i32 {
    let doc = if index == -1 {
        &this.library.doc
    } else {
        let Some(ty) = this.library.types.get(index as usize) else {
            return ELEMENT_NOT_FOUND;
        };
        &ty.doc
    };
    unsafe {
        write_doc(
            doc,
            this.library.helpfile.as_deref(),
            name,
            description,
            context,
            help,
        )
    }
}

unsafe extern "win64" fn type_doc(
    this: &TypeObject,
    id: i32,
    name: *mut *mut u16,
    description: *mut *mut u16,
    context: *mut u32,
    help: *mut *mut u16,
) -> i32 {
    if id != -1 {
        return ELEMENT_NOT_FOUND;
    }
    unsafe {
        write_doc(
            &this.library.types[this.index].doc,
            this.library.helpfile.as_deref(),
            name,
            description,
            context,
            help,
        )
    }
}

unsafe extern "win64" fn containing_lib(
    this: &TypeObject,
    out: *mut usize,
    index: *mut u32,
) -> i32 {
    if out.is_null() || index.is_null() {
        return INVALID;
    }
    unsafe {
        out.write_unaligned(library_object(this.library.clone()));
        index.write_unaligned(this.index as u32);
    }
    0
}

unsafe extern "win64" fn ref_of_impl(this: &TypeObject, index: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(base) = this.library.types[this.index].base.filter(|_| index == 0) else {
        return NOT_IMPLEMENTED;
    };
    unsafe { out.write_unaligned(base) };
    0
}

unsafe extern "win64" fn ref_type(this: &TypeObject, reference: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(index) = this
        .library
        .types
        .iter()
        .position(|ty| ty.reference == reference)
    else {
        return ELEMENT_NOT_FOUND;
    };
    unsafe { out.write_unaligned(type_object(this.library.clone(), index)) };
    0
}

unsafe extern "win64" fn is_name(
    this: &LibObject,
    name: *const u16,
    _hash: u32,
    out: *mut i32,
) -> i32 {
    if out.is_null() || name.is_null() {
        return INVALID;
    }
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        return INVALID;
    };
    let matched = this
        .library
        .types
        .iter()
        .any(|ty| ty.doc.name.eq_ignore_ascii_case(&name));
    unsafe { out.write_unaligned(i32::from(matched)) };
    0
}

unsafe extern "win64" fn find_name(
    this: &LibObject,
    name: *const u16,
    _hash: u32,
    out: *mut usize,
    ids: *mut i32,
    count: *mut u16,
) -> i32 {
    if out.is_null() || ids.is_null() || count.is_null() || name.is_null() {
        return INVALID;
    }
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        return INVALID;
    };
    let capacity = unsafe { count.read_unaligned() } as usize;
    let matches = this
        .library
        .types
        .iter()
        .enumerate()
        .filter(|(_, ty)| ty.doc.name.eq_ignore_ascii_case(&name))
        .take(capacity);
    let mut found = 0;
    for (index, _) in matches {
        unsafe {
            out.add(found)
                .write_unaligned(type_object(this.library.clone(), index));
            ids.add(found).write_unaligned(-1);
        }
        found += 1;
    }
    unsafe { count.write_unaligned(found as u16) };
    0
}

extern "win64" fn unavailable() -> i32 {
    NOT_IMPLEMENTED
}
extern "win64" fn nothing_to_release() {}

static LIB_TABLE: Table<13> = Table([
    library_query as _,
    add_ref::<LibObject> as _,
    release::<LibObject> as _,
    count as _,
    indexed_type as _,
    type_kind as _,
    type_by_guid as _,
    lib_attr as _,
    unavailable as _,
    library_doc as _,
    is_name as _,
    find_name as _,
    release_attr::<LibAttr> as _,
]);

static TYPE_TABLE: Table<22> = Table([
    type_query as _,
    add_ref::<TypeObject> as _,
    release::<TypeObject> as _,
    type_attr as _,
    unavailable as _,
    unavailable as _,
    unavailable as _,
    unavailable as _,
    ref_of_impl as _,
    unavailable as _,
    unavailable as _,
    unavailable as _,
    type_doc as _,
    unavailable as _,
    ref_type as _,
    unavailable as _,
    unavailable as _,
    unavailable as _,
    containing_lib as _,
    release_attr::<TypeAttr> as _,
    nothing_to_release as _,
    nothing_to_release as _,
]);

pub unsafe extern "win64" fn LoadTypeLib(path: *const u16, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(path) = (unsafe { mead_rt::wide_to_string(path) }) else {
        return INVALID;
    };
    let Some(library) = load(&path) else {
        return CANNOT_LOAD;
    };
    unsafe { out.write_unaligned(library_object(Arc::new(library))) };
    0
}

#[test]
fn msft_typelib_loads_metadata_and_keeps_typeinfo_alive() {
    const DIRECTORY: usize = 92;
    const TYPES: usize = DIRECTORY + 240;
    const GUIDS: usize = TYPES + 100;
    const NAMES: usize = GUIDS + 48;
    let mut bytes = vec![0; NAMES + 31];
    bytes[0..8].copy_from_slice(b"MSFT\x02\x00\x01\x00");
    let put = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    for (offset, value) in [
        (0x0c, 1033),
        (0x14, 0x103),
        (0x18, 0x20001),
        (0x20, 1),
        (0x24, u32::MAX),
        (0x3c, u32::MAX),
        (84, u32::MAX),
        (TYPES, 3),
        (TYPES + 0x2c, 24),
        (TYPES + 0x34, 15),
        (TYPES + 0x3c, u32::MAX),
        (TYPES + 0x54, u32::MAX),
        (NAMES + 8, 3),
        (NAMES + 23, 4),
    ] {
        put(&mut bytes, offset, value);
    }
    for (index, offset, size) in [(0, TYPES, 100), (5, GUIDS, 48), (7, NAMES, 31)] {
        put(&mut bytes, DIRECTORY + index * 16, offset as u32);
        put(&mut bytes, DIRECTORY + index * 16 + 4, size);
    }
    bytes[GUIDS..GUIDS + 16].fill(7);
    bytes[GUIDS + 24..GUIDS + 40].fill(8);
    bytes[NAMES + 12..NAMES + 15].copy_from_slice(b"Lib");
    bytes[NAMES + 27..NAMES + 31].copy_from_slice(b"Type");
    assert!(parse(&bytes[..NAMES + 28]).is_none());
    let parsed = parse(&bytes).unwrap();
    let library = library_object(Arc::new(parsed)) as *const LibObject;
    unsafe {
        assert_eq!(count(&*library), 1);
        let mut attr = std::ptr::null_mut();
        assert_eq!(lib_attr(&*library, &mut attr), 0);
        assert_eq!(
            ((*attr).guid, (*attr).major, (*attr).minor),
            ([7; 16], 1, 2)
        );
        release_attr(0, attr);
        let mut info = 0;
        assert_eq!(type_by_guid(&*library, &[8; 16], &mut info), 0);
        let info = info as *const TypeObject;
        release(library);
        let mut doc_name = std::ptr::null_mut();
        assert_eq!(
            type_doc(
                &*info,
                -1,
                &mut doc_name,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        assert_eq!(mead_rt::wide_to_string(doc_name).as_deref(), Some("Type"));
        SysFreeString(doc_name);
        release(info);
    }
}
