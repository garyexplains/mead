//! Direct-mode OLE compound storage over a caller-supplied ILockBytes.
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cfb::{CompoundFile, Version};

const INVALID: i32 = 0x8003_0057u32 as i32;
const INVALID_FLAG: i32 = 0x8003_00ffu32 as i32;
const ACCESS_DENIED: i32 = 0x8003_0005u32 as i32;
const FILE_EXISTS: i32 = 0x8003_0050u32 as i32;
const FILE_NOT_FOUND: i32 = 0x8003_0002u32 as i32;
const INVALID_HEADER: i32 = 0x8003_00fbu32 as i32;
const WRITE_FAULT: i32 = 0x8003_001du32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const CREATE: u32 = 0x1000;

#[repr(C)]
struct Stat {
    name: usize,
    kind: u32,
    size: u64,
    times: [u64; 3],
    mode: u32,
    locks: u32,
    class: [u8; 16],
    state: u32,
    reserved: u32,
}

struct LockBytes {
    pointer: usize,
    position: u64,
}

impl LockBytes {
    fn method(&self, slot: usize) -> usize {
        unsafe { (*(self.pointer as *const *const usize)).add(slot).read() }
    }

    unsafe fn retain(pointer: usize) -> Self {
        let object = Self {
            pointer,
            position: 0,
        };
        let add_ref: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(object.method(1)) };
        unsafe { add_ref(pointer) };
        object
    }

    fn size(&self) -> io::Result<u64> {
        let stat: unsafe extern "win64" fn(usize, *mut Stat, u32) -> i32 =
            unsafe { std::mem::transmute(self.method(9)) };
        let mut data = std::mem::MaybeUninit::<Stat>::zeroed();
        check(unsafe { stat(self.pointer, data.as_mut_ptr(), 1) })?;
        Ok(unsafe { data.assume_init() }.size)
    }

    fn resize(&self, size: u64) -> io::Result<()> {
        let resize: unsafe extern "win64" fn(usize, u64) -> i32 =
            unsafe { std::mem::transmute(self.method(6)) };
        check(unsafe { resize(self.pointer, size) })
    }
}

fn check(status: i32) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("ILockBytes HRESULT {status:#x}")))
    }
}

impl Drop for LockBytes {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(self.method(2)) };
        unsafe { release(self.pointer) };
    }
}

impl Read for LockBytes {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read: unsafe extern "win64" fn(usize, u64, *mut u8, u32, *mut u32) -> i32 =
            unsafe { std::mem::transmute(self.method(3)) };
        let asked = buffer.len().min(u32::MAX as usize) as u32;
        let mut count = 0;
        check(unsafe {
            read(
                self.pointer,
                self.position,
                buffer.as_mut_ptr(),
                asked,
                &mut count,
            )
        })?;
        if count > asked {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.position = self
            .position
            .checked_add(u64::from(count))
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(count as usize)
    }
}

impl Write for LockBytes {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let write: unsafe extern "win64" fn(usize, u64, *const u8, u32, *mut u32) -> i32 =
            unsafe { std::mem::transmute(self.method(4)) };
        let asked = buffer.len().min(u32::MAX as usize) as u32;
        let mut count = 0;
        check(unsafe {
            write(
                self.pointer,
                self.position,
                buffer.as_ptr(),
                asked,
                &mut count,
            )
        })?;
        if count > asked {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.position = self
            .position
            .checked_add(u64::from(count))
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(count as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        let flush: unsafe extern "win64" fn(usize) -> i32 =
            unsafe { std::mem::transmute(self.method(5)) };
        check(unsafe { flush(self.pointer) })
    }
}

impl Seek for LockBytes {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.position = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
            SeekFrom::End(offset) => self.size()?.checked_add_signed(offset),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

type Document = Arc<Mutex<CompoundFile<LockBytes>>>;

pub(super) struct CompoundStream {
    document: Document,
    path: PathBuf,
}

impl CompoundStream {
    pub(super) fn len(&self) -> io::Result<u64> {
        Ok(self.document.lock().unwrap().entry(&self.path)?.len())
    }

    pub(super) fn read_at(&self, data: &mut [u8], offset: u64) -> io::Result<usize> {
        let mut file = self.document.lock().unwrap();
        let mut stream = file.open_stream(&self.path)?;
        if offset >= stream.len() {
            return Ok(0);
        }
        stream.seek(SeekFrom::Start(offset))?;
        stream.read(data)
    }

    pub(super) fn write_at(&self, data: &[u8], offset: u64) -> io::Result<usize> {
        let mut file = self.document.lock().unwrap();
        let mut stream = file.open_stream(&self.path)?;
        if offset > stream.len() {
            stream.set_len(offset)?;
        }
        stream.seek(SeekFrom::Start(offset))?;
        stream.write_all(data)?;
        stream.flush()?;
        Ok(data.len())
    }

    pub(super) fn set_len(&self, size: u64) -> io::Result<()> {
        self.document
            .lock()
            .unwrap()
            .open_stream(&self.path)?
            .set_len(size)
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        self.document.lock().unwrap().flush()
    }
}

#[repr(C)]
struct Storage {
    table: *const StorageTable,
    document: Document,
    path: PathBuf,
    mode: u32,
}

fn storage(document: Document, path: PathBuf, mode: u32) -> usize {
    Arc::into_raw(Arc::new(Storage {
        table: &TABLE,
        document,
        path,
        mode,
    })) as usize
}

fn valid_mode(mode: u32, creating: bool) -> bool {
    let allowed = 0x73 | if creating { CREATE } else { 0 };
    mode & !allowed == 0 && mode & 3 != 3 && matches!(mode & 0x70, 0x10 | 0x20 | 0x30 | 0x40)
}

pub unsafe extern "win64" fn StgCreateDocfileOnILockBytes(
    bytes: usize,
    mode: u32,
    reserved: u32,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let mode = mode & !0x0800_0000; // STGM_SIMPLE is ignored for ILockBytes.
    if bytes == 0 || reserved != 0 {
        return INVALID;
    }
    if !valid_mode(mode, true) || mode & 3 != 2 {
        return INVALID_FLAG;
    }
    let bytes = unsafe { LockBytes::retain(bytes) };
    let Ok(size) = bytes.size() else {
        return WRITE_FAULT;
    };
    if size != 0 && mode & CREATE == 0 {
        return FILE_EXISTS;
    }
    if bytes.resize(0).is_err() {
        return WRITE_FAULT;
    }
    let Ok(mut file) = CompoundFile::create_with_version(Version::V3, bytes) else {
        return WRITE_FAULT;
    };
    if file.flush().is_err() {
        return WRITE_FAULT;
    }
    unsafe {
        out.write_unaligned(storage(
            Arc::new(Mutex::new(file)),
            PathBuf::from("/"),
            mode & !CREATE,
        ))
    };
    0
}

pub unsafe extern "win64" fn StgOpenStorageOnILockBytes(
    bytes: usize,
    priority: usize,
    mode: u32,
    exclude: usize,
    reserved: u32,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if bytes == 0 || reserved != 0 {
        return INVALID;
    }
    if priority != 0 || exclude != 0 {
        return NOT_IMPLEMENTED;
    }
    if !valid_mode(mode, false) || mode & 3 == 1 {
        return INVALID_FLAG;
    }
    let Ok(file) = CompoundFile::open(unsafe { LockBytes::retain(bytes) }) else {
        return INVALID_HEADER;
    };
    unsafe {
        out.write_unaligned(storage(
            Arc::new(Mutex::new(file)),
            PathBuf::from("/"),
            mode,
        ))
    };
    0
}

unsafe extern "win64" fn query(this: *const Storage, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return INVALID;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000 | 0x46000000000000c0000000000000000b
    ) {
        return NO_INTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn add_ref(this: *const Storage) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn release(this: *const Storage) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

fn element_path(this: &Storage, name: *const u16) -> Result<PathBuf, i32> {
    let name = unsafe { mead_rt::wide_to_string(name) }.ok_or(INVALID)?;
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', ':', '!']) {
        return Err(INVALID);
    }
    Ok(this.path.join(name))
}

unsafe fn element(
    this: &Storage,
    name: *const u16,
    mode: u32,
    create: bool,
    stream: bool,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if !valid_mode(mode, create) || (create && mode & 3 == 0) {
        return INVALID_FLAG;
    }
    if this.mode & 3 == 0 && (create || mode & 3 != 0) {
        return ACCESS_DENIED;
    }
    let path = match element_path(this, name) {
        Ok(path) => path,
        Err(status) => return status,
    };
    let mut file = this.document.lock().unwrap();
    if create {
        if file.exists(&path) {
            if mode & CREATE == 0 || file.is_stream(&path) != stream {
                return FILE_EXISTS;
            }
            if !stream && file.remove_storage_all(&path).is_err() {
                return WRITE_FAULT;
            }
        }
        let result = if stream {
            file.create_stream(&path).map(drop)
        } else {
            file.create_storage(&path)
        };
        if result.is_err() {
            return WRITE_FAULT;
        }
    } else if if stream {
        !file.is_stream(&path)
    } else {
        !file.is_storage(&path)
    } {
        return FILE_NOT_FOUND;
    }
    let document = this.document.clone();
    let mode = mode & !CREATE;
    let object = if stream {
        super::file_stream::compound_stream(CompoundStream { document, path }, mode)
    } else {
        storage(document, path, mode)
    };
    unsafe { out.write_unaligned(object) };
    0
}

unsafe extern "win64" fn create_stream(
    this: &Storage,
    name: *const u16,
    mode: u32,
    a: u32,
    b: u32,
    out: *mut usize,
) -> i32 {
    if a != 0 || b != 0 {
        return invalid_output(out, INVALID);
    }
    unsafe { element(this, name, mode, true, true, out) }
}

unsafe extern "win64" fn open_stream(
    this: &Storage,
    name: *const u16,
    reserved: usize,
    mode: u32,
    b: u32,
    out: *mut usize,
) -> i32 {
    if reserved != 0 || b != 0 {
        return invalid_output(out, INVALID);
    }
    unsafe { element(this, name, mode, false, true, out) }
}

unsafe extern "win64" fn create_storage(
    this: &Storage,
    name: *const u16,
    mode: u32,
    a: u32,
    b: u32,
    out: *mut usize,
) -> i32 {
    if a != 0 || b != 0 {
        return invalid_output(out, INVALID);
    }
    unsafe { element(this, name, mode, true, false, out) }
}

unsafe extern "win64" fn open_storage(
    this: &Storage,
    name: *const u16,
    priority: usize,
    mode: u32,
    exclude: usize,
    reserved: u32,
    out: *mut usize,
) -> i32 {
    if reserved != 0 {
        return invalid_output(out, INVALID);
    }
    if priority != 0 || exclude != 0 {
        return invalid_output(out, NOT_IMPLEMENTED);
    }
    unsafe { element(this, name, mode, false, false, out) }
}

fn invalid_output(out: *mut usize, status: i32) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    status
}

extern "win64" fn commit(this: &Storage, flags: u32) -> i32 {
    if flags & !0x0f != 0 {
        return INVALID_FLAG;
    }
    if this.mode & 3 != 0 && this.document.lock().unwrap().flush().is_err() {
        return WRITE_FAULT;
    }
    0
}

extern "win64" fn revert(_: &Storage) -> i32 {
    0
}

extern "win64" fn destroy(this: &Storage, name: *const u16) -> i32 {
    if this.mode & 3 == 0 {
        return ACCESS_DENIED;
    }
    let path = match element_path(this, name) {
        Ok(path) => path,
        Err(status) => return status,
    };
    let mut file = this.document.lock().unwrap();
    let result = if file.is_stream(&path) {
        file.remove_stream(&path)
    } else if file.is_storage(&path) {
        file.remove_storage_all(&path)
    } else {
        return FILE_NOT_FOUND;
    };
    if result.is_ok() {
        0
    } else {
        WRITE_FAULT
    }
}

unsafe extern "win64" fn set_class(this: &Storage, class: *const [u8; 16]) -> i32 {
    if class.is_null() {
        return INVALID;
    }
    if this.mode & 3 == 0 {
        return ACCESS_DENIED;
    }
    let class = uuid::Uuid::from_bytes_le(unsafe { class.read_unaligned() });
    if this
        .document
        .lock()
        .unwrap()
        .set_storage_clsid(&this.path, class)
        .is_ok()
    {
        0
    } else {
        WRITE_FAULT
    }
}

extern "win64" fn set_state(this: &Storage, bits: u32, mask: u32) -> i32 {
    if this.mode & 3 == 0 {
        return ACCESS_DENIED;
    }
    let mut document = this.document.lock().unwrap();
    let Ok(entry) = document.entry(&this.path) else {
        return FILE_NOT_FOUND;
    };
    let state = (entry.state_bits() & !mask) | (bits & mask);
    if document.set_state_bits(&this.path, state).is_ok() {
        0
    } else {
        WRITE_FAULT
    }
}

unsafe extern "win64" fn stat(this: &Storage, out: *mut Stat, flags: u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    if flags > 1 {
        return INVALID_FLAG;
    }
    let Ok(entry) = this.document.lock().unwrap().entry(&this.path) else {
        return FILE_NOT_FOUND;
    };
    match entry_stat(&entry, this.mode, flags == 0 && this.path != Path::new("/")) {
        Ok(value) => {
            unsafe { out.write_unaligned(value) };
            0
        }
        Err(status) => status,
    }
}

fn entry_stat(entry: &cfb::Entry, mode: u32, named: bool) -> Result<Stat, i32> {
    let name = if named {
        let units: Vec<_> = entry.name().encode_utf16().chain([0]).collect();
        let name = super::CoTaskMemAlloc(units.len() * 2);
        if name == 0 {
            return Err(0x8003_0008u32 as i32); // STG_E_INSUFFICIENTMEMORY
        }
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), name as *mut u16, units.len()) };
        name
    } else {
        0
    };
    let filetime = |time| {
        let (low, high) = crate::storage::filetime_from_system(time);
        (u64::from(high) << 32) | u64::from(low)
    };
    Ok(Stat {
        name,
        kind: if entry.is_stream() { 2 } else { 1 },
        size: if entry.is_stream() { entry.len() } else { 0 },
        times: [filetime(entry.modified()), filetime(entry.created()), 0],
        mode,
        locks: 0,
        class: entry.clsid().to_bytes_le(),
        state: entry.state_bits(),
        reserved: 0,
    })
}

#[repr(C)]
struct StatEnumerator {
    table: &'static StatEnumeratorTable,
    entries: Arc<[cfb::Entry]>,
    position: Mutex<usize>,
}

#[repr(transparent)]
struct StatEnumeratorTable([*const (); 7]);
unsafe impl Sync for StatEnumeratorTable {}

static ENUM_TABLE: StatEnumeratorTable = StatEnumeratorTable([
    enum_query as _,
    enum_add_ref as _,
    enum_release as _,
    enum_next as _,
    enum_skip as _,
    enum_reset as _,
    enum_clone as _,
]);

fn stat_enumerator(entries: Arc<[cfb::Entry]>, position: usize) -> usize {
    Arc::into_raw(Arc::new(StatEnumerator {
        table: &ENUM_TABLE,
        entries,
        position: Mutex::new(position),
    })) as usize
}

unsafe extern "win64" fn enum_query(
    this: *const StatEnumerator,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() || iid.is_null() {
        return invalid_output(out, INVALID);
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000 | 0x46000000000000c0000000000000000d
    ) {
        return invalid_output(out, NO_INTERFACE);
    }
    unsafe {
        enum_add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn enum_add_ref(this: *const StatEnumerator) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn enum_release(this: *const StatEnumerator) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

unsafe extern "win64" fn enum_next(
    this: &StatEnumerator,
    count: u32,
    out: *mut Stat,
    fetched: *mut u32,
) -> i32 {
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(0) };
    }
    if out.is_null() || (count != 1 && fetched.is_null()) {
        return INVALID;
    }
    let mut pos = this.position.lock().unwrap();
    let count = count as usize;
    let available = count.min(this.entries.len() - *pos);
    for index in 0..available {
        match entry_stat(&this.entries[*pos + index], 0, true) {
            Ok(value) => unsafe { out.add(index).write_unaligned(value) },
            Err(status) => {
                for index in 0..index {
                    let name =
                        unsafe { std::ptr::addr_of!((*out.add(index)).name).read_unaligned() };
                    super::CoTaskMemFree(name as *mut u8);
                    unsafe {
                        out.add(index)
                            .cast::<u8>()
                            .write_bytes(0, std::mem::size_of::<Stat>())
                    };
                }
                return status;
            }
        }
    }
    *pos += available;
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(available as u32) };
    }
    i32::from(available != count) // S_FALSE on a short batch.
}

extern "win64" fn enum_skip(this: &StatEnumerator, count: u32) -> i32 {
    let mut pos = this.position.lock().unwrap();
    let skipped = (count as usize).min(this.entries.len() - *pos);
    *pos += skipped;
    i32::from(skipped != count as usize)
}

extern "win64" fn enum_reset(this: &StatEnumerator) -> i32 {
    *this.position.lock().unwrap() = 0;
    0
}

unsafe extern "win64" fn enum_clone(this: &StatEnumerator, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let position = *this.position.lock().unwrap();
    unsafe { out.write_unaligned(stat_enumerator(this.entries.clone(), position)) };
    0
}

extern "win64" fn copy_to(_: &Storage, _: u32, _: usize, _: usize, _: usize) -> i32 {
    NOT_IMPLEMENTED
}
extern "win64" fn move_element(_: &Storage, _: usize, _: usize, _: usize, _: u32) -> i32 {
    NOT_IMPLEMENTED
}
unsafe extern "win64" fn enumerate(
    this: &Storage,
    reserved1: u32,
    reserved2: usize,
    reserved3: u32,
    out: *mut usize,
) -> i32 {
    if out.is_null() || reserved1 != 0 || reserved2 != 0 || reserved3 != 0 {
        return invalid_output(out, INVALID);
    }
    if this.mode & 3 == 1 {
        return invalid_output(out, ACCESS_DENIED);
    }
    let file = this.document.lock().unwrap();
    let Ok(entries) = file.read_storage(&this.path) else {
        return invalid_output(out, FILE_NOT_FOUND);
    };
    unsafe { out.write_unaligned(stat_enumerator(entries.collect(), 0)) };
    0
}
extern "win64" fn rename(_: &Storage, _: usize, _: usize) -> i32 {
    NOT_IMPLEMENTED
}
extern "win64" fn set_times(_: &Storage, _: usize, _: usize, _: usize, _: usize) -> i32 {
    NOT_IMPLEMENTED
}

#[repr(transparent)]
struct StorageTable([*const (); 18]);
unsafe impl Sync for StorageTable {}
static TABLE: StorageTable = StorageTable([
    query as _,
    add_ref as _,
    release as _,
    create_stream as _,
    open_stream as _,
    create_storage as _,
    open_storage as _,
    copy_to as _,
    move_element as _,
    commit as _,
    revert as _,
    enumerate as _,
    destroy as _,
    rename as _,
    set_times as _,
    set_class as _,
    set_state as _,
    stat as _,
]);

#[test]
fn compound_storage_round_trips_through_guest_lock_bytes() {
    const READ_WRITE: u32 = 0x12;
    const READ_ONLY: u32 = 0x10;
    let folder: Vec<_> = "Folder".encode_utf16().chain([0]).collect();
    let name: Vec<_> = "Data".encode_utf16().chain([0]).collect();
    let class = [42; 16];
    unsafe {
        let mut bytes = 0;
        assert_eq!(
            super::file_stream::CreateILockBytesOnHGlobal(0, 1, &mut bytes),
            0
        );
        let mut root = 0;
        assert_eq!(
            StgCreateDocfileOnILockBytes(bytes, READ_WRITE, 0, &mut root),
            0
        );
        let mut child = 0;
        let root = root as *const Storage;
        assert_eq!(
            create_storage(&*root, folder.as_ptr(), READ_WRITE, 0, 0, &mut child),
            0
        );
        let child = child as *const Storage;
        assert_eq!(set_class(&*child, &class), 0);
        assert_eq!(set_state(&*child, 0x35, 0x0f), 0);
        let mut stream = 0;
        assert_eq!(
            create_stream(&*child, name.as_ptr(), READ_WRITE, 0, 0, &mut stream),
            0
        );
        assert_eq!(
            super::file_stream::IStream_Write(stream, b"hello".as_ptr(), 5),
            0
        );
        assert_eq!(commit(&*root, 0), 0);
        let stream_table = *(stream as *const *const usize);
        let release_stream: unsafe extern "win64" fn(usize) -> u32 =
            std::mem::transmute(*stream_table.add(2));
        release_stream(stream);
        release(child);
        release(root);

        let mut root = 0;
        assert_eq!(
            StgOpenStorageOnILockBytes(bytes, 0, READ_ONLY, 0, 0, &mut root),
            0
        );
        let bytes_table = *(bytes as *const *const usize);
        let release_bytes: unsafe extern "win64" fn(usize) -> u32 =
            std::mem::transmute(*bytes_table.add(2));
        assert_eq!(release_bytes(bytes), 1);
        let root = root as *const Storage;
        let mut child = 0;
        assert_eq!(
            open_storage(&*root, folder.as_ptr(), 0, READ_ONLY, 0, 0, &mut child),
            0
        );
        let child = child as *const Storage;
        let mut metadata = std::mem::MaybeUninit::uninit();
        assert_eq!(stat(&*child, metadata.as_mut_ptr(), 1), 0);
        let metadata = metadata.assume_init();
        assert_eq!(metadata.class, class);
        assert_eq!(metadata.state, 5);
        let mut stream = 0;
        assert_eq!(
            open_stream(&*child, name.as_ptr(), 0, READ_ONLY, 0, &mut stream),
            0
        );
        assert_eq!(destroy(&*child, name.as_ptr()), ACCESS_DENIED);
        let mut enumerator = 0;
        assert_eq!(enumerate(&*child, 0, 0, 0, &mut enumerator), 0);
        let enumerator = enumerator as *const StatEnumerator;
        release(child);
        release(root);
        let mut result = [0; 5];
        assert_eq!(
            super::file_stream::IStream_Read(stream, result.as_mut_ptr(), 5),
            0
        );
        assert_eq!(&result, b"hello");
        release_stream(stream);
        let mut results = [const { std::mem::MaybeUninit::<Stat>::uninit() }; 2];
        let mut fetched = 0;
        assert_eq!(
            enum_next(&*enumerator, 2, results.as_mut_ptr().cast(), &mut fetched),
            1
        );
        assert_eq!(fetched, 1);
        let entry = results[0].assume_init_ref();
        assert_eq!((entry.kind, entry.size), (2, 5));
        assert_eq!(
            mead_rt::wide_to_string(entry.name as *const u16).as_deref(),
            Some("Data")
        );
        super::CoTaskMemFree(entry.name as *mut u8);
        let mut cloned = 0;
        assert_eq!(enum_clone(&*enumerator, &mut cloned), 0);
        let cloned = cloned as *const StatEnumerator;
        assert_eq!(enum_skip(&*cloned, 1), 1);
        assert_eq!(enum_reset(&*enumerator), 0);
        assert_eq!(enum_skip(&*enumerator, 1), 0);
        enum_release(cloned);
        enum_release(enumerator);
    }
}
