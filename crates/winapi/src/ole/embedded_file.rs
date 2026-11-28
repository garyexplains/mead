//! OLE object activation and persistence through storage and streams.
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Mutex;

const INVALID: i32 = 0x8007_0057u32 as i32;
const CANNOT_BIND: i32 = 0x8004_000au32 as i32;
const CLASS_NOT_REGISTERED: i32 = 0x8004_0154u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const READ_FAULT: i32 = 0x8003_001eu32 as i32;
const WRITE_FAULT: i32 = 0x8003_001du32 as i32;

const IUNKNOWN: [u8; 16] = 0x46000000000000c00000000000000000u128.to_le_bytes();
const ICLASS_FACTORY: [u8; 16] = 0x46000000000000c00000000000000001u128.to_le_bytes();
const IPERSIST_STORAGE: [u8; 16] = 0x46000000000000c0000000000000010au128.to_le_bytes();
const IOLE_OBJECT: [u8; 16] = 0x46000000000000c00000000000000112u128.to_le_bytes();

const IPERSIST_STREAM: [u8; 16] = 0x46000000000000c00000000000000109u128.to_le_bytes();

pub unsafe extern "win64" fn OleSaveToStream(persist: usize, stream: usize) -> i32 {
    if persist == 0 || stream == 0 {
        return INVALID;
    }
    let mut clsid = [0u8; 16];
    let get_class_id: unsafe extern "win64" fn(usize, *mut u8) -> i32 =
        unsafe { std::mem::transmute(method(persist, 3)) };
    let status = unsafe { get_class_id(persist, clsid.as_mut_ptr()) };
    if status < 0 {
        return status;
    }
    let write: unsafe extern "win64" fn(usize, *const u8, u32, *mut u32) -> i32 =
        unsafe { std::mem::transmute(method(stream, 4)) };
    let mut written = 0;
    let status = unsafe { write(stream, clsid.as_ptr(), 16, &mut written) };
    if status < 0 {
        return status;
    }
    if written != 16 {
        return WRITE_FAULT;
    }
    let save: unsafe extern "win64" fn(usize, usize, i32) -> i32 =
        unsafe { std::mem::transmute(method(persist, 6)) };
    unsafe { save(persist, stream, 1) }
}

pub unsafe extern "win64" fn OleLoadFromStream(
    stream: usize,
    iid: *const u8,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if stream == 0 || iid.is_null() {
        return INVALID;
    }
    let mut clsid = [0u8; 16];
    let read: unsafe extern "win64" fn(usize, *mut u8, u32, *mut u32) -> i32 =
        unsafe { std::mem::transmute(method(stream, 3)) };
    let mut received = 0;
    let status = unsafe { read(stream, clsid.as_mut_ptr(), 16, &mut received) };
    if status < 0 {
        return status;
    }
    if received != 16 {
        return READ_FAULT;
    }
    let (library, object) = match create_object(&clsid) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let interface = match object.query(iid) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let persist = match interface.query(IPERSIST_STREAM.as_ptr()) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let load: unsafe extern "win64" fn(usize, usize) -> i32 =
        unsafe { std::mem::transmute(method(persist.0, 5)) };
    let status = unsafe { load(persist.0, stream) };
    if status >= 0 {
        if let Some(library) = library {
            super::libraries::register_automatic(library.0);
            std::mem::forget(library);
        }
        unsafe { output.write_unaligned(interface.detach()) };
    }
    status
}

struct ComObject(usize);

fn method(object: usize, slot: usize) -> usize {
    unsafe { (*(object as *const *const usize)).add(slot).read() }
}

impl Drop for ComObject {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(method(self.0, 2)) };
        unsafe { release(self.0) };
    }
}

fn result(status: i32, object: usize) -> Result<ComObject, i32> {
    if status < 0 {
        Err(status)
    } else if object == 0 {
        Err(CANNOT_BIND)
    } else {
        Ok(ComObject(object))
    }
}

impl ComObject {
    fn query(&self, iid: *const u8) -> Result<Self, i32> {
        let query: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
            unsafe { std::mem::transmute(method(self.0, 0)) };
        let mut object = 0;
        result(unsafe { query(self.0, iid, &mut object) }, object)
    }

    fn detach(self) -> usize {
        let pointer = self.0;
        std::mem::forget(self);
        pointer
    }
}

struct Library(usize);
impl Drop for Library {
    fn drop(&mut self) {
        crate::kernel32::FreeLibrary(self.0);
    }
}

fn create_object(clsid: &[u8; 16]) -> Result<(Option<Library>, ComObject), i32> {
    let mut object = 0;
    let status = unsafe {
        super::CoCreateInstance(
            clsid.as_ptr(),
            std::ptr::null(),
            1,
            IUNKNOWN.as_ptr(),
            (&mut object as *mut usize).cast(),
        )
    };
    if status >= 0 {
        return result(status, object).map(|object| (None, object));
    }
    let guid = super::clsid_registry_name(clsid);
    for hive in [r"HKCU\Software\Classes", "HKCR", r"HKLM\Software\Classes"] {
        let key = format!(r"{hive}\CLSID\{guid}\InprocServer32");
        let Ok(Some(path)) = crate::advapi32::installer_registry_string(&key, "") else {
            continue;
        };
        let model = crate::advapi32::installer_registry_string(&key, "ThreadingModel")
            .ok()
            .flatten();
        let (mut apartment, mut qualifier) = (0, 0);
        let status = unsafe { super::CoGetApartmentType(&mut apartment, &mut qualifier) };
        if status < 0 {
            return Err(status);
        }
        let compatible = match model.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("both") => true,
            Some("apartment") => matches!(apartment, 0 | 3),
            Some("free") => apartment == 1,
            None | Some("") => apartment == 3,
            _ => false,
        };
        if !compatible {
            return Err(NOT_IMPLEMENTED);
        }
        let name: Vec<_> = path
            .trim()
            .trim_matches('"')
            .encode_utf16()
            .chain([0])
            .collect();
        let module = unsafe { crate::kernel32::LoadLibraryW(name.as_ptr()) };
        if module == 0 {
            return Err(0x8004_01f8u32 as i32); // CO_E_DLLNOTFOUND
        }
        let library = Library(module);
        let address =
            crate::kernel32::resolve_guest_dll_export_by_name(module, "DllGetClassObject")
                .ok_or(CLASS_NOT_REGISTERED)?;
        let class_factory: unsafe extern "win64" fn(*const u8, *const u8, *mut usize) -> i32 =
            unsafe { std::mem::transmute(address) };
        let mut factory = 0;
        let status =
            unsafe { class_factory(clsid.as_ptr(), ICLASS_FACTORY.as_ptr(), &mut factory) };
        let factory = result(status, factory)?;
        let create: unsafe extern "win64" fn(usize, usize, *const u8, *mut usize) -> i32 =
            unsafe { std::mem::transmute(method(factory.0, 3)) };
        object = 0;
        let status = unsafe { create(factory.0, 0, IUNKNOWN.as_ptr(), &mut object) };
        let object = result(status, object)?;
        drop(factory);
        return Ok((Some(library), object));
    }
    Err(CLASS_NOT_REGISTERED)
}

#[derive(Default)]
pub(super) struct CopyExclusions {
    pub(super) streams: bool,
    pub(super) storages: bool,
    pub(super) names: Vec<String>,
}

pub(super) fn copy_document<R: Read + io::Seek>(
    source: &Mutex<cfb::CompoundFile<R>>,
    root: &Path,
    destination: usize,
    exclusions: &CopyExclusions,
) -> Result<(), i32> {
    let entry = source.lock().unwrap().entry(root).map_err(|_| READ_FAULT)?;
    set_metadata(destination, &entry)?;
    copy_children(source, root, destination, exclusions)
}

fn set_metadata(destination: usize, entry: &cfb::Entry) -> Result<(), i32> {
    let set_class: unsafe extern "win64" fn(usize, *const u8) -> i32 =
        unsafe { std::mem::transmute(method(destination, 15)) };
    let set_state: unsafe extern "win64" fn(usize, u32, u32) -> i32 =
        unsafe { std::mem::transmute(method(destination, 16)) };
    let status = unsafe { set_class(destination, entry.clsid().to_bytes_le().as_ptr()) };
    if status < 0 {
        return Err(status);
    }
    let status = unsafe { set_state(destination, entry.state_bits(), u32::MAX) };
    if status < 0 {
        Err(status)
    } else {
        Ok(())
    }
}

fn copy_storage_times(destination: usize, name: &[u16], entry: &cfb::Entry) {
    let set_times: unsafe extern "win64" fn(
        usize,
        *const u16,
        *const u64,
        *const u64,
        *const u64,
    ) -> i32 = unsafe { std::mem::transmute(method(destination, 14)) };
    let filetime = |time| {
        let (low, high) = crate::storage::filetime_from_system(time);
        (u64::from(high) << 32) | u64::from(low)
    };
    let created = filetime(entry.created());
    let modified = filetime(entry.modified());
    // Compound storage may be copied into another storage implementation.
    unsafe {
        set_times(
            destination,
            name.as_ptr(),
            &created,
            std::ptr::null(),
            &modified,
        )
    };
}

fn copy_children<R: Read + io::Seek>(
    source: &Mutex<cfb::CompoundFile<R>>,
    root: &Path,
    destination: usize,
    exclusions: &CopyExclusions,
) -> Result<(), i32> {
    let entries = |path: &Path| {
        source
            .lock()
            .unwrap()
            .read_storage(path)
            .map(|entries| entries.collect::<Vec<_>>().into_iter())
            .map_err(|_| READ_FAULT)
    };
    let excluded_names: Vec<_> = if exclusions.storages {
        Vec::new()
    } else {
        let file = source.lock().unwrap();
        exclusions
            .names
            .iter()
            .filter_map(|name| {
                let name_path = Path::new(name);
                if name_path.components().count() != 1 || name.contains(['/', '\\']) {
                    return None;
                }
                file.entry(root.join(name_path))
                    .ok()
                    .map(|entry| entry.name().to_owned())
            })
            .collect()
    };
    // Keep open child storages alive until their contents have been written.
    let mut stack = vec![(None, entries(root)?)];
    while let Some((object, level)) = stack.last_mut() {
        let Some(entry) = level.next() else {
            stack.pop();
            continue;
        };
        let top_level = object.is_none();
        if (entry.is_stream() && exclusions.streams)
            || (entry.is_storage() && exclusions.storages)
            || (top_level && excluded_names.iter().any(|name| name == entry.name()))
        {
            continue;
        }
        let parent = object
            .as_ref()
            .map_or(destination, |object: &ComObject| object.0);
        let name: Vec<_> = entry.name().encode_utf16().chain([0]).collect();
        let child = create_element(parent, &entry, &name, true)?;
        transfer_element(source, &entry, &child)?;
        if entry.is_storage() {
            copy_storage_times(parent, &name, &entry);
            stack.push((Some(child), entries(entry.path())?));
        }
    }
    Ok(())
}

fn create_element(
    parent: usize,
    entry: &cfb::Entry,
    name: &[u16],
    merge: bool,
) -> Result<ComObject, i32> {
    let slot = if entry.is_stream() { 3 } else { 5 };
    let create: unsafe extern "win64" fn(usize, *const u16, u32, u32, u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(parent, slot)) };

    let mut child = 0;
    let mode = if merge && entry.is_stream() {
        0x1012
    } else {
        0x12
    };
    let mut status = unsafe { create(parent, name.as_ptr(), mode, 0, 0, &mut child) };
    if merge && entry.is_storage() && status == 0x8003_0050u32 as i32 {
        let open: unsafe extern "win64" fn(
            usize,
            *const u16,
            usize,
            u32,
            usize,
            u32,
            *mut usize,
        ) -> i32 = unsafe { std::mem::transmute(method(parent, 6)) };
        status = unsafe { open(parent, name.as_ptr(), 0, 0x12, 0, 0, &mut child) };
    }
    result(status, child)
}

fn transfer_element<R: Read + io::Seek>(
    source: &Mutex<cfb::CompoundFile<R>>,
    entry: &cfb::Entry,
    child: &ComObject,
) -> Result<(), i32> {
    if entry.is_stream() {
        let mut stream = source
            .lock()
            .unwrap()
            .open_stream(entry.path())
            .map_err(|_| READ_FAULT)?;
        let mut bytes = [0u8; 8192];
        loop {
            let count = stream.read(&mut bytes).map_err(|_| READ_FAULT)?;
            if count == 0 {
                break;
            }
            let status =
                unsafe { super::file_stream::IStream_Write(child.0, bytes.as_ptr(), count as u32) };
            if status != 0 {
                return Err(if status < 0 { status } else { WRITE_FAULT });
            }
        }
    } else {
        set_metadata(child.0, entry)?;
    }
    Ok(())
}

pub(super) fn copy_element<R: Read + io::Seek>(
    source: &Mutex<cfb::CompoundFile<R>>,
    path: &Path,
    destination: usize,
    name: &[u16],
) -> Result<(), i32> {
    let entry = source
        .lock()
        .unwrap()
        .entry(path)
        .map_err(|_| 0x8003_0002u32 as i32)?;
    let child = create_element(destination, &entry, name, false)?;
    let result = transfer_element(source, &entry, &child).and_then(|()| {
        if entry.is_storage() {
            copy_storage_times(destination, name, &entry);
            copy_children(source, entry.path(), child.0, &CopyExclusions::default())
        } else {
            Ok(())
        }
    });
    drop(child);
    if result.is_err() {
        remove_element(destination, name);
    }
    result
}

pub(super) fn remove_element(destination: usize, name: &[u16]) {
    let destroy: unsafe extern "win64" fn(usize, *const u16) -> i32 =
        unsafe { std::mem::transmute(method(destination, 12)) };
    unsafe { destroy(destination, name.as_ptr()) };
}

pub unsafe extern "win64" fn OleCreateFromFile(
    _class: *const u8,
    filename: *const u16,
    iid: *const u8,
    render: u32,
    _format: usize,
    client_site: usize,
    destination: usize,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if filename.is_null() || iid.is_null() || destination == 0 {
        return INVALID;
    }
    if !matches!(render, 0 | 1) {
        return NOT_IMPLEMENTED; // Rendering through IOleCache is separate.
    }
    let Some(path) = (unsafe { mead_rt::wide_to_string(filename) }) else {
        return INVALID;
    };
    let file = match crate::storage::host_path(&path).and_then(File::open) {
        Ok(file) => file,
        Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    };
    let Ok(source) = cfb::CompoundFile::open(file) else {
        return CANNOT_BIND;
    };
    let Ok(root) = source.entry("/") else {
        return CANNOT_BIND;
    };
    let clsid = root.clsid().to_bytes_le();
    if clsid == [0; 16] {
        return CLASS_NOT_REGISTERED;
    }
    let clsid = super::activation_treat_as(clsid, 1).unwrap_or(clsid);
    let (library, object) = match create_object(&clsid) {
        Ok(instance) => instance,
        Err(status) => return status,
    };
    let source = Mutex::new(source);
    let load = || -> Result<ComObject, i32> {
        let persist = object.query(IPERSIST_STORAGE.as_ptr())?;
        let requested = object.query(iid)?;
        if client_site != 0 {
            let ole = object.query(IOLE_OBJECT.as_ptr())?;
            let set_site: unsafe extern "win64" fn(usize, usize) -> i32 =
                unsafe { std::mem::transmute(method(ole.0, 3)) };
            let status = unsafe { set_site(ole.0, client_site) };
            if status < 0 {
                return Err(status);
            }
        }
        copy_document(
            &source,
            Path::new("/"),
            destination,
            &CopyExclusions::default(),
        )?;
        let load: unsafe extern "win64" fn(usize, usize) -> i32 =
            unsafe { std::mem::transmute(method(persist.0, 6)) };
        let status = unsafe { load(persist.0, destination) };
        if status < 0 {
            return Err(status);
        }
        Ok(requested)
    };
    match load() {
        Ok(requested) => {
            if let Some(library) = library {
                super::libraries::register_automatic(library.0);
                std::mem::forget(library);
            }
            unsafe { out.write_unaligned(requested.detach()) };
            0
        }
        Err(status) => status,
    }
}

#[test]
fn embedded_compound_file_copies_metadata_and_nested_streams() {
    use super::compound::{StgCreateDocfileOnILockBytes, StgOpenStorageOnILockBytes};
    use super::file_stream::{CreateILockBytesOnHGlobal, IStream_Read};
    use std::io::Write;

    let mut source = cfb::CompoundFile::create(std::io::Cursor::new(Vec::new())).unwrap();
    source
        .set_storage_clsid("/", uuid::Uuid::from_bytes_le([7; 16]))
        .unwrap();
    source.create_storage("/Folder").unwrap();
    source.set_state_bits("/Folder", 17).unwrap();
    let mut stream = source.create_stream("/Folder/Contents").unwrap();
    stream.write_all(b"embedded bytes").unwrap();
    stream.flush().unwrap();
    drop(stream);
    let mut bytes = 0;
    let mut destination = 0;
    unsafe {
        assert_eq!(CreateILockBytesOnHGlobal(0, 1, &mut bytes), 0);
        assert_eq!(
            StgCreateDocfileOnILockBytes(bytes, 0x1012, 0, &mut destination),
            0
        );
    }
    let bytes = ComObject(bytes);
    let storage = ComObject(destination);
    let set_state: unsafe extern "win64" fn(usize, u32, u32) -> i32 =
        unsafe { std::mem::transmute(method(storage.0, 16)) };
    assert_eq!(unsafe { set_state(storage.0, u32::MAX, u32::MAX) }, 0);

    copy_document(
        &Mutex::new(source),
        Path::new("/"),
        storage.0,
        &CopyExclusions::default(),
    )
    .unwrap();
    drop(storage);

    let mut reopened = 0;
    assert_eq!(
        unsafe { StgOpenStorageOnILockBytes(bytes.0, 0, 0x10, 0, 0, &mut reopened) },
        0
    );
    let reopened = ComObject(reopened);
    let folder: Vec<_> = "Folder".encode_utf16().chain([0]).collect();
    let contents: Vec<_> = "Contents".encode_utf16().chain([0]).collect();
    let open_storage: unsafe extern "win64" fn(
        usize,
        *const u16,
        usize,
        u32,
        usize,
        u32,
        *mut usize,
    ) -> i32 = unsafe { std::mem::transmute(method(reopened.0, 6)) };
    let mut child = 0;
    assert_eq!(
        unsafe { open_storage(reopened.0, folder.as_ptr(), 0, 0x10, 0, 0, &mut child) },
        0
    );
    let child = ComObject(child);
    let stat = |object: usize| {
        let stat: unsafe extern "win64" fn(usize, *mut u8, u32) -> i32 =
            unsafe { std::mem::transmute(method(object, 17)) };
        let mut output = [0u8; 80];
        assert_eq!(unsafe { stat(object, output.as_mut_ptr(), 1) }, 0);
        output
    };
    let root = stat(reopened.0);
    assert_eq!(&root[56..72], &[7; 16]);
    assert_eq!(&root[72..76], &0u32.to_le_bytes());
    assert_eq!(&stat(child.0)[72..76], &17u32.to_le_bytes());
    let open_stream: unsafe extern "win64" fn(
        usize,
        *const u16,
        usize,
        u32,
        u32,
        *mut usize,
    ) -> i32 = unsafe { std::mem::transmute(method(child.0, 4)) };
    let mut stream = 0;
    assert_eq!(
        unsafe { open_stream(child.0, contents.as_ptr(), 0, 0x10, 0, &mut stream) },
        0
    );
    let stream = ComObject(stream);
    let mut data = [0; 14];
    assert_eq!(
        unsafe { IStream_Read(stream.0, data.as_mut_ptr(), data.len() as u32) },
        0
    );
    assert_eq!(&data, b"embedded bytes");
}

#[test]
fn ole_stream_writes_class_prefix_and_rejects_truncated_class() {
    use super::file_stream::{IStream_Read, IStream_Reset, IStream_Write, SHCreateMemStream};

    const CLASS: [u8; 16] = [0x5a; 16];
    const PAYLOAD: &[u8] = b"persisted";

    unsafe extern "win64" fn get_class(_: usize, output: *mut [u8; 16]) -> i32 {
        unsafe { output.write_unaligned(CLASS) };
        0
    }

    unsafe extern "win64" fn save(_: usize, stream: usize, clear_dirty: i32) -> i32 {
        if clear_dirty != 1 {
            return INVALID;
        }
        unsafe { IStream_Write(stream, PAYLOAD.as_ptr(), PAYLOAD.len() as u32) }
    }

    let mut vtable = [0usize; 7];
    vtable[3] = get_class as *const () as usize;
    vtable[6] = save as *const () as usize;
    let persist = vtable.as_ptr();
    unsafe {
        let stream = ComObject(SHCreateMemStream(std::ptr::null(), 0));
        assert_ne!(stream.0, 0);
        assert_eq!(OleSaveToStream((&persist as *const *const usize) as usize, stream.0), 0);
        assert_eq!(IStream_Reset(stream.0), 0);
        let mut bytes = [0; 16 + PAYLOAD.len()];
        assert_eq!(IStream_Read(stream.0, bytes.as_mut_ptr(), bytes.len() as u32), 0);
        assert_eq!(&bytes[..16], &CLASS);
        assert_eq!(&bytes[16..], PAYLOAD);

        let truncated = ComObject(SHCreateMemStream(CLASS.as_ptr(), 15));
        assert_ne!(truncated.0, 0);
        let mut output = usize::MAX;
        assert_eq!(OleLoadFromStream(truncated.0, IUNKNOWN.as_ptr(), &mut output), READ_FAULT);
        assert_eq!(output, 0);
    }
}
