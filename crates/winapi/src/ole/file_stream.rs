use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{FileExt, OpenOptionsExt},
    ptr,
    sync::{Arc, Mutex},
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const SEQUENTIAL_STREAM: u128 = 0x3d774400aa00e5ad11ce2a1c0c733a30;
const STREAM: u128 = 0x46000000000000c0000000000000000c;
const INVALID: i32 = 0x8007_0057u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const INVALID_FLAG: i32 = 0x8003_00ffu32 as i32;
const INVALID_FUNCTION: i32 = 0x8003_0001u32 as i32;
const ACCESS_DENIED: i32 = 0x8003_0005u32 as i32;
const WRITE_FAULT: i32 = 0x8003_001du32 as i32;
const READ_FAULT: i32 = 0x8003_001eu32 as i32;

enum Backing {
    File { file: File, name: String },
    Memory(Mutex<MemoryStream>),
    Global(Mutex<GlobalMemory>),
    Compound(super::compound::CompoundStream),
}

pub struct MemoryStream {
    bytes: Vec<u8>,
    registry: Option<RegistryTarget>,
    unavailable_registry: bool,
}

struct RegistryTarget {
    key: usize,
    name: Vec<u16>,
    dirty: bool,
}

impl MemoryStream {
    pub fn unavailable_registry() -> Self {
        Self { bytes: Vec::new(), registry: None, unavailable_registry: true }
    }

    pub fn registry_read_unavailable(&self) -> bool {
        self.unavailable_registry
    }


    pub fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn read_at(&self, output: &mut [u8], offset: u64) -> usize {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let available = self.bytes.get(offset..).unwrap_or_default();
        let count = available.len().min(output.len());
        output[..count].copy_from_slice(&available[..count]);
        count
    }

    pub fn write_at(&mut self, input: &[u8], offset: u64) -> io::Result<usize> {
        let offset = usize::try_from(offset).map_err(io::Error::other)?;
        let end = offset.checked_add(input.len()).ok_or(io::ErrorKind::OutOfMemory)?;
        if end > self.bytes.len() {
            resize_memory(&mut self.bytes, end)?;
        }
        self.bytes[offset..end].copy_from_slice(input);
        self.changed();
        Ok(input.len())
    }

    pub fn set_len(&mut self, length: u64) -> io::Result<()> {
        resize_memory(&mut self.bytes, usize::try_from(length).map_err(io::Error::other)?)?;
        self.changed();
        Ok(())
    }

    fn changed(&mut self) {
        if let Some(target) = &mut self.registry {
            target.dirty = true;
        }
    }

    pub fn sync(&mut self) -> io::Result<()> {
        let Some(target) = self.registry.as_mut().filter(|target| target.dirty) else {
            return Ok(());
        };
        let size = u32::try_from(self.bytes.len()).map_err(io::Error::other)?;
        let status = unsafe {
            if size == 0 {
                crate::advapi32::RegDeleteValueW(target.key, target.name.as_ptr())
            } else {
                crate::advapi32::RegSetValueExW(
                    target.key, target.name.as_ptr(), 0, 3, self.bytes.as_ptr(), size,
                )
            }
        };
        if status != 0 && !(size == 0 && status == 2) {
            return Err(io::Error::other(format!("registry write failed with status {status}")));
        }
        target.dirty = false;
        Ok(())
    }
}

impl Drop for MemoryStream {
    fn drop(&mut self) {
        let _ = self.sync();
        if let Some(target) = &self.registry {
            crate::advapi32::RegCloseKey(target.key);
        }
    }
}

struct GlobalMemory {
    expose_handle: bool,
    handle: usize,
    length: usize,
    delete_on_release: bool,
}

impl GlobalMemory {
    fn resize(&mut self, size: usize) -> io::Result<()> {
        let new_handle = crate::kernel32::GlobalReAlloc(self.handle, size.max(1), 2 | 0x40);
        if new_handle == 0 {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        if size > self.length {
            unsafe {
                (new_handle as *mut u8)
                    .add(self.length)
                    .write_bytes(0, size - self.length)
            };
        }
        self.handle = new_handle;
        self.length = size;
        Ok(())
    }
}

impl Drop for GlobalMemory {
    fn drop(&mut self) {
        if self.delete_on_release {
            crate::kernel32::GlobalFree(self.handle);
        }
    }
}

impl Backing {
    fn len(&self) -> io::Result<u64> {
        match self {
            Self::File { file, .. } => Ok(file.metadata()?.len()),
            Self::Memory(data) => Ok(data.lock().unwrap().size()),
            Self::Compound(stream) => stream.len(),
            Self::Global(data) => Ok(data.lock().unwrap().length as u64),
        }
    }

    fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
        match self {
            Self::File { file, .. } => file.read_at(bytes, offset),
            Self::Global(data) => {
                let data = data.lock().unwrap();
                let offset = usize::try_from(offset).unwrap_or(usize::MAX);
                let count = data.length.saturating_sub(offset).min(bytes.len());
                if count != 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            (data.handle as *const u8).add(offset),
                            bytes.as_mut_ptr(),
                            count,
                        )
                    };
                }
                Ok(count)
            }
            Self::Memory(data) => Ok(data.lock().unwrap().read_at(bytes, offset)),
            Self::Compound(stream) => stream.read_at(bytes, offset),
        }
    }

    fn write_at(&self, bytes: &[u8], offset: u64) -> io::Result<usize> {
        match self {
            Self::File { file, .. } => file.write_at(bytes, offset),
            Self::Global(data) => {
                let offset = usize::try_from(offset).map_err(io::Error::other)?;
                let end = offset
                    .checked_add(bytes.len())
                    .ok_or(io::ErrorKind::OutOfMemory)?;
                let mut data = data.lock().unwrap();
                if end > data.length {
                    data.resize(end)?;
                }
                unsafe {
                    ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        (data.handle as *mut u8).add(offset),
                        bytes.len(),
                    )
                };
                Ok(bytes.len())
            }
            Self::Memory(data) => data.lock().unwrap().write_at(bytes, offset),
            Self::Compound(stream) => stream.write_at(bytes, offset),
        }
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.set_len(size),
            Self::Global(data) => data
                .lock()
                .unwrap()
                .resize(usize::try_from(size).map_err(io::Error::other)?),
            Self::Memory(data) => data.lock().unwrap().set_len(size),
            Self::Compound(stream) => stream.set_len(size),
        }
    }

    fn sync(&self) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.sync_all(),
            Self::Memory(data) => data.lock().unwrap().sync(),
            Self::Global(_) => Ok(()),
            Self::Compound(stream) => stream.sync(),
        }
    }
}

fn resize_memory(data: &mut Vec<u8>, length: usize) -> io::Result<()> {
    data.try_reserve_exact(length.saturating_sub(data.len()))
        .map_err(io::Error::other)?;
    data.resize(length, 0);
    Ok(())
}

struct AgileInterface(usize);

impl Drop for AgileInterface {
    fn drop(&mut self) {
        unsafe { release_interface(self.0) };
    }
}

unsafe fn release_interface(pointer: usize) {
    let table = unsafe { *(pointer as *const *const usize) };
    let release: unsafe extern "win64" fn(usize) -> u32 =
        unsafe { std::mem::transmute(*table.add(2)) };
    unsafe { release(pointer) };
}

unsafe fn query_interface(pointer: usize, iid: *const u8, output: *mut usize) -> i32 {
    let table = unsafe { *(pointer as *const *const usize) };
    let query: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
        unsafe { std::mem::transmute(*table) };
    unsafe { query(pointer, iid, output) }
}

type Marshaled = Arc<Mutex<Option<AgileInterface>>>;

#[repr(C)]
struct Stream {
    table: usize,
    backing: Arc<Backing>,
    position: Mutex<u64>,
    mode: u32,
    marshaled: Option<Marshaled>,
}

fn object(backing: Arc<Backing>, position: u64, mode: u32) -> *const Stream {
    object_with_marshaled(backing, position, mode, None)
}

fn object_with_marshaled(
    backing: Arc<Backing>, position: u64, mode: u32, marshaled: Option<Marshaled>,
) -> *const Stream {
    Arc::into_raw(Arc::new(Stream {
        table: TABLE.0.as_ptr() as usize,
        backing,
        position: Mutex::new(position),
        mode,
        marshaled,
    }))
}

pub(super) fn compound_stream(stream: super::compound::CompoundStream, mode: u32) -> usize {
    object(Arc::new(Backing::Compound(stream)), 0, mode) as usize
}

fn supports(iid: u128) -> bool {
    matches!(iid, UNKNOWN | SEQUENTIAL_STREAM | STREAM)
}

unsafe fn bind_mode(context: usize) -> Result<u32, i32> {
    if context == 0 {
        return Ok(0);
    }
    let table = unsafe { (context as *const *const usize).read() };
    let get_options = unsafe { table.add(7).read() };
    let mut options = [16u32, 0, 0, 0]; // BIND_OPTS
    let status = unsafe {
        crate::user32::call_guest_win64(get_options, context, options.as_mut_ptr() as usize, 0, 0)
    } as i32;
    if status < 0 {
        return Err(status);
    }
    let mode = options[2];
    // Only streams opened on existing files in direct mode are supported.
    if mode & !0x73 != 0 || mode & 3 == 3 || mode & 0x70 > 0x40 {
        return Err(INVALID_FLAG);
    }
    Ok(mode)
}

const STGM_CREATE: u32 = 0x1000;

#[derive(Clone, Copy)]
enum Disposition {
    Existing,
    New,
    Replace,
}

pub(crate) unsafe fn open(path: &str, context: usize, iid: *const u8, out: *mut usize) -> i32 {
    if !supports(unsafe { iid.cast::<u128>().read_unaligned() }) {
        return NO_INTERFACE;
    }
    let mode = match unsafe { bind_mode(context) } {
        Ok(mode) => mode,
        Err(error) => return error,
    };
    unsafe { open_stream(path, mode, Disposition::Existing, out) }
}

unsafe fn open_stream(path: &str, mode: u32, disposition: Disposition, out: *mut usize) -> i32 {
    let result = open_file_backing(path, mode, disposition);
    match result {
        Ok(file) => {
            unsafe {
                out.write_unaligned(object(
                    Arc::new(Backing::File {
                        file,
                        name: path.to_owned(),
                    }),
                    0,
                    mode,
                ) as usize)
            };
            0
        }
        Err(error) => (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    }
}

fn open_file_backing(path: &str, mode: u32, disposition: Disposition) -> io::Result<File> {
    let access = mode & 3;
    let guest_path = if access == 0 {
        crate::storage::host_path(path)
    } else {
        crate::storage::writable_host_path(path)
    };
    guest_path.and_then(|path| {
        const O_NONBLOCK: i32 = 0x800;
        let mut options = OpenOptions::new();
        options
            .read(access != 1)
            .write(access != 0)
            .custom_flags(O_NONBLOCK);
        match disposition {
            Disposition::Existing => {}
            Disposition::New => {
                options.create_new(true);
            }
            Disposition::Replace => {
                options.create(true);
            }
        }
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        if matches!(disposition, Disposition::Replace) {
            file.set_len(0)?;
        }
        Ok(file)
    })
}

pub fn open_shell_stream_file(
    path: &str, mode: u32, attributes: u32, create: bool, template: usize,
) -> Result<(File, u32), i32> {
    if template != 0 || mode & !(0x73 | STGM_CREATE) != 0 || mode & 3 == 3 || mode & 0x70 > 0x40 {
        return Err(INVALID);
    }
    let disposition = if mode & STGM_CREATE != 0 {
        Disposition::Replace
    } else if create {
        Disposition::New
    } else {
        Disposition::Existing
    };
    if !matches!(disposition, Disposition::Existing) {
        if mode & 3 == 0 {
            return Err(ACCESS_DENIED);
        }
        if !matches!(attributes, 0 | 0x80) {
            return Err(INVALID_FLAG);
        }
    }
    let mode = mode & !STGM_CREATE;
    open_file_backing(path, mode, disposition)
        .map(|file| (file, mode))
        .map_err(|error| (0x8007_0000 | crate::storage::file_error(&error)) as i32)
}

pub unsafe extern "win64" fn SHCreateStreamOnFileEx(
    path: *const u16,
    mode: u32,
    attributes: u32,
    create: i32,
    template: usize,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(path) = (unsafe { mead_rt::wide_to_string(path) }) else {
        return INVALID;
    };
    let (file, mode) = match open_shell_stream_file(&path, mode, attributes, create != 0, template) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let backing = Backing::File { file, name: path };
    unsafe { out.write_unaligned(object(Arc::new(backing), 0, mode) as usize) };
    0
}

pub unsafe extern "win64" fn SHCreateStreamOnFileW(
    path: *const u16,
    mode: u32,
    out: *mut usize,
) -> i32 {
    unsafe { SHCreateStreamOnFileEx(path, mode, 0, 0, 0, out) }
}

pub unsafe extern "win64" fn SHCreateStreamOnFileA(
    path: *const u8,
    mode: u32,
    out: *mut usize,
) -> i32 {
    let Some(path) = (unsafe { crate::storage::ansi_path(path) }) else {
        if !out.is_null() {
            unsafe { out.write_unaligned(0) };
        }
        return 0x8007_0003u32 as i32; // ERROR_PATH_NOT_FOUND
    };
    unsafe { SHCreateStreamOnFileW(path.as_ptr(), mode, out) }
}

pub unsafe extern "win64" fn SHCreateMemStream(initial: *const u8, size: u32) -> usize {
    if initial.is_null() && size != 0 {
        return 0;
    }
    let mut bytes = Vec::new();
    if size != 0 {
        if resize_memory(&mut bytes, size as usize).is_err() {
            return 0;
        }
        unsafe { ptr::copy_nonoverlapping(initial, bytes.as_mut_ptr(), bytes.len()) };
    }
    object(Arc::new(Backing::Memory(Mutex::new(MemoryStream { bytes, registry: None, unavailable_registry: false }))), 0, 2) as usize
}

pub unsafe extern "win64" fn SHCreateStreamWrapper(
    data: usize, length: u32, reserved: u32, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if reserved != 0 || (data == 0 && length != 0) {
        return INVALID;
    }
    let mut backing = match global_backing(data, true) {
        Ok(Backing::Global(backing)) => backing.into_inner().unwrap(),
        Ok(_) => unreachable!(),
        Err(status) => return status,
    };
    if length as usize > backing.length {
        // Invalid input never transfers ownership.
        backing.delete_on_release = false;
        return INVALID;
    }
    backing.length = length as usize;
    backing.expose_handle = false;
    let stream = object(Arc::new(Backing::Global(Mutex::new(backing))), 0, 2);
    unsafe { out.write_unaligned(stream as usize) };
    0
}

#[cfg(test)]
#[test]
fn stream_wrapper_adopts_the_buffer_and_uses_the_requested_length() {
    use crate::kernel32::{GlobalAlloc, heap_block_size};

    let data = GlobalAlloc(0, 8);
    assert_ne!(data, 0);
    let mut stream = 0;
    unsafe {
        assert_eq!(SHCreateStreamWrapper(data, 9, 0, &mut stream), INVALID);
        assert_eq!(heap_block_size(data), Some(8));
        assert_eq!(SHCreateStreamWrapper(data, 4, 0, &mut stream), 0);
        assert_eq!(IStream_Write(stream, b"test".as_ptr(), 4), 0);
        assert_eq!((data as *const [u8; 4]).read(), *b"test");
        let mut size = 0;
        assert_eq!(IStream_Size(stream, &mut size), 0);
        assert_eq!(size, 4);
        assert_eq!(release(stream as *const Stream), 0);
    }
    assert_eq!(heap_block_size(data), None);
}

fn unavailable_registry_stream() -> usize {
    object(Arc::new(Backing::Memory(Mutex::new(MemoryStream::unavailable_registry()))), 0, 2) as usize
}

pub unsafe extern "win64" fn SHOpenRegStreamW(
    parent: usize, subkey: *const u16, value: *const u16, mode: u32,
) -> usize {
    let stream = unsafe { SHOpenRegStream2W(parent, subkey, value, mode) };
    if stream == 0 { unavailable_registry_stream() } else { stream }
}

pub unsafe extern "win64" fn SHOpenRegStreamA(
    parent: usize, subkey: *const u8, value: *const u8, mode: u32,
) -> usize {
    let stream = unsafe { SHOpenRegStream2A(parent, subkey, value, mode) };
    if stream == 0 { unavailable_registry_stream() } else { stream }
}

pub unsafe extern "win64" fn SHOpenRegStream2W(
    parent: usize, subkey: *const u16, value: *const u16, mode: u32,
) -> usize {
    let Some(backing) = (unsafe { open_registry_stream_memory(parent, subkey, value, mode) }) else {
        return 0;
    };
    object(Arc::new(Backing::Memory(Mutex::new(backing))), 0, mode) as usize
}

pub unsafe fn open_registry_stream_memory(
    parent: usize, subkey: *const u16, value: *const u16, mode: u32,
) -> Option<MemoryStream> {
    use crate::advapi32::{RegCloseKey, RegCreateKeyExW, RegQueryValueExW, open_existing_key};

    if mode & !0x73 != 0 || mode & 3 == 3 || mode & 0x70 > 0x40 {
        return None;
    }
    let access = mode & 3;
    let mut key = 0;
    let status = unsafe {
        if access == 0 {
            open_existing_key(parent, subkey, &mut key)
        } else {
            RegCreateKeyExW(parent, subkey, 0, ptr::null(), 0, 0x2001f, ptr::null(), &mut key, ptr::null_mut())
        }
    };
    if status != 0 {
        return None;
    }
    let mut bytes = Vec::new();
    if access != 1 {
        let mut size = 0;
        let status = unsafe { RegQueryValueExW(key, value, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut size) };
        if status == 0 && size != 0 {
            if resize_memory(&mut bytes, size as usize).is_err() {
                RegCloseKey(key);
                return None;
            }
            let status = unsafe {
                RegQueryValueExW(key, value, ptr::null_mut(), ptr::null_mut(), bytes.as_mut_ptr(), &mut size)
            };
            if status != 0 {
                RegCloseKey(key);
                return None;
            }
            bytes.truncate(size as usize);
        } else if status != 0 && !(status == 2 && access != 0) {
            RegCloseKey(key);
            return None;
        }
    }
    let registry = if access == 0 {
        RegCloseKey(key);
        None
    } else {
        let name: Vec<_> = unsafe { mead_rt::wide_to_string(value) }.unwrap_or_default().encode_utf16().chain([0]).collect();
        Some(RegistryTarget { key, name, dirty: access == 1 })
    };
    Some(MemoryStream { bytes, registry, unavailable_registry: false })
}

#[test]
fn registry_stream_persists_after_commit_and_final_release() {
    const CHILD: &str = "MEAD_TEST_REGISTRY_STREAM_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("mead-registry-stream-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ole::file_stream::registry_stream_persists_after_commit_and_final_release"])
            .env(CHILD, "1").env("MEAD_CONFIG_DIR", &dir).status().unwrap();
        assert!(status.success());
        std::fs::remove_dir_all(dir).unwrap();
        return;
    }
    let key: Vec<_> = "Software\\MeadStream".encode_utf16().chain([0]).collect();
    let name: Vec<_> = "Value".encode_utf16().chain([0]).collect();
    let open = |mode| unsafe {
        SHOpenRegStream2W(0x8000_0001, key.as_ptr(), name.as_ptr(), mode) as *const Stream
    };
    assert!(open(0).is_null());
    unsafe {
        let legacy = SHOpenRegStreamW(0x8000_0001, key.as_ptr(), name.as_ptr(), 0) as *const Stream;
        assert!(!legacy.is_null());
        let mut received = 99;
        let mut byte = 0xff;
        assert_eq!(read(&*legacy, &mut byte, 1, &mut received) as u32, 0x8000_4001);
        assert_eq!((received, byte), (0, 0xff));
        assert_eq!(release(legacy), 0);
    }
    assert!(open(0).is_null());
    unsafe {
        let writer = open(2);
        assert!(!writer.is_null());
        assert_eq!(write(&*writer, b"a".as_ptr(), 1, ptr::null_mut()), 0);
        assert_eq!(commit(&*writer, 0), 0);
        let reader = open(0);
        assert!(!reader.is_null());
        let mut bytes = [0; 2];
        assert_eq!(read(&*reader, bytes.as_mut_ptr(), 1, ptr::null_mut()), 0);
        assert_eq!(bytes[0], b'a');
        release(reader);
        assert_eq!(write(&*writer, b"b".as_ptr(), 1, ptr::null_mut()), 0);
        release(writer);
        let reader = open(0);
        assert!(!reader.is_null());
        assert_eq!(read(&*reader, bytes.as_mut_ptr(), 2, ptr::null_mut()), 0);
        assert_eq!(&bytes, b"ab");
        release(reader);
    }
}

pub unsafe extern "win64" fn SHOpenRegStream2A(
    parent: usize, subkey: *const u8, value: *const u8, mode: u32,
) -> usize {
    let subkey = unsafe { crate::storage::ansi_path(subkey) };
    let value = unsafe { crate::storage::ansi_path(value) };
    unsafe {
        SHOpenRegStream2W(
            parent,
            subkey.as_ref().map_or(ptr::null(), |path| path.as_ptr()),
            value.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
            mode,
        )
    }
}

pub unsafe extern "win64" fn CoMarshalInterThreadInterfaceInStream(
    iid: *const u8,
    unknown: usize,
    output: *mut usize,
) -> i32 {
    const AGILE: u128 = 0x905b8fca64eeffc049e0e9cc94ea2b94;
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() || unknown == 0 {
        return INVALID;
    }
    let mut token = 0;
    let status = unsafe { super::CoGetContextToken(&mut token) };
    if status < 0 {
        return status;
    }
    let mut agile = 0;
    let status = unsafe { query_interface(unknown, AGILE.to_le_bytes().as_ptr(), &mut agile) };
    if status < 0 || agile == 0 {
        return NO_INTERFACE;
    }
    unsafe { release_interface(agile) };
    let mut interface = 0;
    let status = unsafe { query_interface(unknown, iid, &mut interface) };
    if status < 0 {
        return status;
    }
    if interface == 0 {
        return NO_INTERFACE;
    }
    let reference = Arc::new(Mutex::new(Some(AgileInterface(interface))));
    let backing = Backing::Memory(Mutex::new(MemoryStream {
        bytes: Vec::new(),
        registry: None,
        unavailable_registry: false,
    }));
    let stream = object_with_marshaled(Arc::new(backing), 0, 2, Some(reference));
    unsafe { output.write_unaligned(stream as usize) };
    0
}

pub unsafe extern "win64" fn CoGetInterfaceAndReleaseStream(
    stream: usize, iid: *const u8, output: *mut usize,
) -> i32 {
    if stream == 0 {
        return INVALID;
    }
    let result = (|| {
        if output.is_null() {
            return INVALID;
        }
        unsafe { output.write_unaligned(0) };
        if iid.is_null() {
            return INVALID;
        }
        let mut token = 0;
        let status = unsafe { super::CoGetContextToken(&mut token) };
        if status < 0 {
            return status;
        }
        let table = unsafe { (stream as *const usize).read() };
        if table != TABLE.0.as_ptr() as usize {
            return 0x8000_4001u32 as i32; // E_NOTIMPL
        }
        let stream = unsafe { &*(stream as *const Stream) };
        let reference = stream.marshaled.as_ref().and_then(|reference| reference.lock().unwrap().take());
        let Some(reference) = reference else {
            return 0x8004_01fdu32 as i32; // CO_E_OBJNOTCONNECTED
        };
        unsafe { query_interface(reference.0, iid, output) }
    })();
    unsafe { release_interface(stream) };
    result
}

pub unsafe extern "win64" fn CreateStreamOnHGlobal(
    memory: usize,
    delete_on_release: i32,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let backing = match global_backing(memory, delete_on_release != 0) {
        Ok(backing) => backing,
        Err(status) => return status,
    };
    unsafe { out.write_unaligned(object(Arc::new(backing), 0, 2) as usize) };
    0
}

fn global_backing(memory: usize, delete_on_release: bool) -> Result<Backing, i32> {
    let (handle, length) = if memory == 0 {
        let handle = crate::kernel32::GlobalAlloc(2, 1);
        if handle == 0 {
            return Err(0x8007_000eu32 as i32);
        }
        (handle, 0)
    } else {
        let length = crate::kernel32::heap_block_size(memory).ok_or(INVALID)?;
        (memory, length)
    };
    Ok(Backing::Global(Mutex::new(GlobalMemory { handle, length, delete_on_release, expose_handle: true })))
}

pub unsafe extern "win64" fn GetHGlobalFromStream(stream: *const usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if stream.is_null() || unsafe { stream.read_unaligned() } != TABLE.0.as_ptr() as usize {
        return INVALID;
    }
    let stream = unsafe { &*stream.cast::<Stream>() };
    let Backing::Global(data) = &*stream.backing else {
        return INVALID;
    };
    let data = data.lock().unwrap();
    if !data.expose_handle {
        return INVALID;
    }
    unsafe { out.write_unaligned(data.handle) };
    0
}

unsafe extern "win64" fn query(this: *const Stream, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() || iid.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if !supports(unsafe { iid.read_unaligned() }) {
        return NO_INTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn add_ref(this: *const Stream) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn release(this: *const Stream) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

unsafe extern "win64" fn read(this: &Stream, data: *mut u8, size: u32, read: *mut u32) -> i32 {
    if !read.is_null() {
        unsafe { read.write_unaligned(0) };
    }
    if matches!(&*this.backing, Backing::Memory(memory) if memory.lock().unwrap().registry_read_unavailable()) {
        return 0x8000_4001u32 as i32; // E_NOTIMPL for the legacy fallback stream.
    }
    if this.mode & 3 == 1 {
        return ACCESS_DENIED;
    }
    if size == 0 {
        return 0;
    }
    if data.is_null() {
        return INVALID;
    }
    let mut position = this.position.lock().unwrap();
    let mut scratch = [0u8; 8192];
    let mut total = 0usize;
    let result = loop {
        let chunk = (size as usize - total).min(scratch.len());
        if chunk == 0 {
            break 0;
        }
        match this.backing.read_at(&mut scratch[..chunk], *position) {
            Ok(0) => break 1,
            Ok(count) => {
                unsafe { ptr::copy_nonoverlapping(scratch.as_ptr(), data.add(total), count) };
                *position += count as u64;
                total += count;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break READ_FAULT,
        }
    };
    if !read.is_null() {
        unsafe { read.write_unaligned(total as u32) };
    }
    result
}

unsafe extern "win64" fn write(
    this: &Stream,
    data: *const u8,
    size: u32,
    written: *mut u32,
) -> i32 {
    if !written.is_null() {
        unsafe { written.write_unaligned(0) };
    }
    if this.mode & 3 == 0 {
        return ACCESS_DENIED;
    }
    if size == 0 {
        return 0;
    }
    if data.is_null() {
        return INVALID;
    }
    let mut position = this.position.lock().unwrap();
    let mut total = 0usize;
    let result = loop {
        let chunk = (size as usize - total).min(8192);
        if chunk == 0 {
            break 0;
        }
        let mut bytes = [0u8; 8192];
        unsafe { ptr::copy_nonoverlapping(data.add(total), bytes.as_mut_ptr(), chunk) };
        match this.backing.write_at(&bytes[..chunk], *position) {
            Ok(0) => break WRITE_FAULT,
            Ok(count) => {
                *position += count as u64;
                total += count;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break WRITE_FAULT,
        }
    };
    if !written.is_null() {
        unsafe { written.write_unaligned(total as u32) };
    }
    result
}

unsafe extern "win64" fn seek(this: &Stream, offset: i64, origin: u32, out: *mut u64) -> i32 {
    let mut position = this.position.lock().unwrap();
    let base = match origin {
        0 => 0,
        1 => *position,
        2 => match this.backing.len() {
            Ok(size) => size,
            Err(_) => return READ_FAULT,
        },
        _ => return INVALID_FUNCTION,
    };
    let Some(next) = base
        .checked_add_signed(offset)
        .filter(|&value| value <= i64::MAX as u64)
    else {
        return INVALID_FUNCTION;
    };
    *position = next;
    if !out.is_null() {
        unsafe { out.write_unaligned(next) };
    }
    0
}

extern "win64" fn set_size(this: &Stream, size: u64) -> i32 {
    if this.mode & 3 == 0 {
        return ACCESS_DENIED;
    }
    if size > i64::MAX as u64 || this.backing.set_len(size).is_err() {
        return WRITE_FAULT;
    }
    0
}

unsafe extern "win64" fn copy_to(
    this: &Stream,
    target: *mut usize,
    mut size: u64,
    read_count: *mut u64,
    write_count: *mut u64,
) -> i32 {
    if !read_count.is_null() {
        unsafe { read_count.write_unaligned(0) };
    }
    if !write_count.is_null() {
        unsafe { write_count.write_unaligned(0) };
    }
    if target.is_null() {
        return INVALID;
    }
    let table = unsafe { target.cast::<*const usize>().read() };
    let write = unsafe { table.add(4).read() };
    let mut bytes = [0u8; 8192];
    let mut total_read = 0;
    let mut total_written = 0;
    let result = loop {
        let chunk = size.min(bytes.len() as u64) as u32;
        if chunk == 0 {
            break 0;
        }
        let mut actual = 0;
        let status = unsafe { read(this, bytes.as_mut_ptr(), chunk, &mut actual) };
        total_read += u64::from(actual);
        if status < 0 {
            break status;
        }
        if actual != 0 {
            let mut written = 0;
            let status = unsafe {
                crate::user32::call_guest_win64(
                    write,
                    target as usize,
                    bytes.as_ptr() as usize,
                    actual as usize,
                    ptr::from_mut(&mut written) as usize,
                )
            } as i32;
            total_written += u64::from(written);
            if status < 0 {
                break status;
            }
            if written != actual {
                break WRITE_FAULT;
            }
            size -= u64::from(actual);
        }
        if status == 1 {
            break 1;
        }
    };
    if !read_count.is_null() {
        unsafe { read_count.write_unaligned(total_read) };
    }
    if !write_count.is_null() {
        unsafe { write_count.write_unaligned(total_written) };
    }
    result
}

extern "win64" fn commit(this: &Stream, _: u32) -> i32 {
    if this.mode & 3 != 0 && this.backing.sync().is_err() {
        return WRITE_FAULT;
    }
    0
}

extern "win64" fn revert(_: &Stream) -> i32 {
    0
}

extern "win64" fn lock_region(_: &Stream, _: u64, _: u64, _: u32) -> i32 {
    INVALID_FUNCTION
}

#[repr(C)]
struct Stat {
    name: usize,
    kind: u32,
    size: u64,
    times: [[u32; 2]; 3],
    mode: u32,
    locks: u32,
    class: [u8; 16],
    state: u32,
    reserved: u32,
}

unsafe extern "win64" fn stat(this: &Stream, out: *mut Stat, flags: u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    if flags > 1 {
        return INVALID_FLAG;
    }
    let Ok(size) = this.backing.len() else {
        return READ_FAULT;
    };
    let name = if let (0, Backing::File { name, .. }) = (flags, &*this.backing) {
        let units: Vec<_> = name.encode_utf16().chain([0]).collect();
        let name = super::CoTaskMemAlloc(units.len() * 2);
        unsafe { ptr::copy_nonoverlapping(units.as_ptr(), name as *mut u16, units.len()) };
        name
    } else {
        0
    };
    unsafe {
        out.write_unaligned(Stat {
            name,
            kind: 2,
            size,
            times: [[0; 2]; 3],
            mode: this.mode,
            locks: 0,
            class: [0; 16],
            state: 0,
            reserved: 0,
        });
    }
    0
}

const LOCK_BYTES: u128 = 0x46000000000000c0000000000000000a;

#[repr(C)]
struct LockBytes {
    table: *const LockBytesTable,
    backing: Backing,
}

#[repr(C)]
struct LockBytesTable {
    query: unsafe extern "win64" fn(*const LockBytes, *const u128, *mut usize) -> i32,
    add_ref: unsafe extern "win64" fn(*const LockBytes) -> u32,
    release: unsafe extern "win64" fn(*const LockBytes) -> u32,
    read: unsafe extern "win64" fn(&LockBytes, u64, *mut u8, u32, *mut u32) -> i32,
    write: unsafe extern "win64" fn(&LockBytes, u64, *const u8, u32, *mut u32) -> i32,
    flush: extern "win64" fn(&LockBytes) -> i32,
    resize: extern "win64" fn(&LockBytes, u64) -> i32,
    lock: extern "win64" fn(&LockBytes, u64, u64, u32) -> i32,
    unlock: extern "win64" fn(&LockBytes, u64, u64, u32) -> i32,
    stat: unsafe extern "win64" fn(&LockBytes, *mut Stat, u32) -> i32,
}

pub unsafe extern "win64" fn CreateILockBytesOnHGlobal(
    memory: usize, delete_on_release: i32, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let backing = match global_backing(memory, delete_on_release != 0) {
        Ok(backing) => backing,
        Err(status) => return status,
    };
    let object = Arc::new(LockBytes { table: &LOCK_BYTES_TABLE, backing });
    unsafe { out.write_unaligned(Arc::into_raw(object) as usize) };
    0
}

pub unsafe extern "win64" fn GetHGlobalFromILockBytes(object: *const usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if object.is_null() || unsafe { object.read_unaligned() } != &LOCK_BYTES_TABLE as *const LockBytesTable as usize {
        return INVALID;
    }
    let object = unsafe { &*object.cast::<LockBytes>() };
    let Backing::Global(data) = &object.backing else { return INVALID };
    unsafe { out.write_unaligned(data.lock().unwrap().handle) };
    0
}

unsafe extern "win64" fn lock_bytes_query(this: *const LockBytes, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return INVALID;
    }
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | LOCK_BYTES) {
        return NO_INTERFACE;
    }
    unsafe {
        lock_bytes_add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn lock_bytes_add_ref(this: *const LockBytes) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let object = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&object) as u32
}

unsafe extern "win64" fn lock_bytes_release(this: *const LockBytes) -> u32 {
    let object = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&object) - 1) as u32
}

unsafe extern "win64" fn lock_bytes_read(
    this: &LockBytes, offset: u64, buffer: *mut u8, bytes: u32, count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { count.write_unaligned(0) };
    }
    if bytes == 0 {
        return 0;
    }
    if buffer.is_null() {
        return INVALID;
    }
    let output = unsafe { std::slice::from_raw_parts_mut(buffer, bytes as usize) };
    let Ok(read) = this.backing.read_at(output, offset) else { return READ_FAULT };
    if !count.is_null() {
        unsafe { count.write_unaligned(read as u32) };
    }
    0
}

unsafe extern "win64" fn lock_bytes_write(
    this: &LockBytes, offset: u64, buffer: *const u8, bytes: u32, count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { count.write_unaligned(0) };
    }
    if bytes == 0 {
        return 0;
    }
    if buffer.is_null() {
        return INVALID;
    }
    let input = unsafe { std::slice::from_raw_parts(buffer, bytes as usize) };
    let Ok(written) = this.backing.write_at(input, offset) else { return WRITE_FAULT };
    if !count.is_null() {
        unsafe { count.write_unaligned(written as u32) };
    }
    if written == bytes as usize { 0 } else { WRITE_FAULT }
}

extern "win64" fn lock_bytes_flush(_: &LockBytes) -> i32 {
    0 // Global-memory writes are immediately visible.
}

extern "win64" fn lock_bytes_resize(this: &LockBytes, size: u64) -> i32 {
    if this.backing.set_len(size).is_ok() { 0 } else { WRITE_FAULT }
}

extern "win64" fn lock_bytes_region(_: &LockBytes, _: u64, _: u64, _: u32) -> i32 {
    INVALID_FUNCTION
}

unsafe extern "win64" fn lock_bytes_stat(this: &LockBytes, output: *mut Stat, flags: u32) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    if flags > 1 {
        return INVALID_FLAG;
    }
    let Ok(size) = this.backing.len() else { return READ_FAULT };
    unsafe {
        output.write_unaligned(Stat {
            name: 0,
            kind: 3, // STGTY_LOCKBYTES
            size,
            times: [[0; 2]; 3],
            mode: 2,
            locks: 0,
            class: [0; 16],
            state: 0,
            reserved: 0,
        });
    }
    0
}

#[test]
fn hglobal_lock_bytes_reads_at_offsets_and_owns_the_current_handle() {
    let mut object = 0;
    unsafe {
        assert_eq!(CreateILockBytesOnHGlobal(0, 1, &mut object), 0);
        let pointer = object as *const LockBytes;
        let bytes = &*pointer;
        let table = &*bytes.table;
        let mut queried = 0;
        assert_eq!((table.query)(pointer, &LOCK_BYTES, &mut queried), 0);
        assert_eq!(queried, object);
        let mut count = 0;
        assert_eq!((table.write)(bytes, 3, b"data".as_ptr(), 4, &mut count), 0);
        assert_eq!(count, 4);
        let mut output = [0xffu8; 8];
        assert_eq!((table.read)(bytes, 1, output.as_mut_ptr(), 8, &mut count), 0);
        assert_eq!(count, 6);
        assert_eq!(&output[..6], b"\0\0data");
        let mut info = std::mem::MaybeUninit::uninit();
        assert_eq!((table.stat)(bytes, info.as_mut_ptr(), 1), 0);
        let info = info.assume_init();
        assert_eq!((info.kind, info.size, info.locks), (3, 7, 0));
        assert_eq!((table.resize)(bytes, 2), 0);
        let mut handle = 0;
        assert_eq!(GetHGlobalFromILockBytes(pointer.cast(), &mut handle), 0);
        assert_eq!((table.release)(queried as *const LockBytes), 1);
        assert_eq!((table.release)(pointer), 0);
        assert_eq!(crate::kernel32::GlobalSize(handle), 0);
    }
}

static LOCK_BYTES_TABLE: LockBytesTable = LockBytesTable {
    query: lock_bytes_query,
    add_ref: lock_bytes_add_ref,
    release: lock_bytes_release,
    read: lock_bytes_read,
    write: lock_bytes_write,
    flush: lock_bytes_flush,
    resize: lock_bytes_resize,
    lock: lock_bytes_region,
    unlock: lock_bytes_region,
    stat: lock_bytes_stat,
};

unsafe extern "win64" fn clone_stream(this: &Stream, out: *mut *const Stream) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let position = *this.position.lock().unwrap();
    unsafe { out.write_unaligned(object_with_marshaled(this.backing.clone(), position, this.mode, this.marshaled.clone())) };
    0
}

struct Table([*const (); 14]);
unsafe impl Sync for Table {}
static TABLE: Table = Table([
    query as *const (),
    add_ref as *const (),
    release as *const (),
    read as *const (),
    write as *const (),
    seek as *const (),
    set_size as *const (),
    copy_to as *const (),
    commit as *const (),
    revert as *const (),
    lock_region as *const (),
    lock_region as *const (),
    stat as *const (),
    clone_stream as *const (),
]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agile_interface_stream_can_be_consumed_on_another_apartment() {
        use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

        #[repr(C)]
        struct Agile {
            table: *const usize,
            references: AtomicU32,
        }
        extern "win64" fn retain(object: &Agile) -> u32 {
            object.references.fetch_add(1, Relaxed) + 1
        }
        extern "win64" fn release(object: &Agile) -> u32 {
            object.references.fetch_sub(1, Relaxed) - 1
        }
        unsafe extern "win64" fn query(object: &Agile, iid: *const u128, out: *mut usize) -> i32 {
            if !matches!(unsafe { iid.read_unaligned() },
                UNKNOWN | 0x905b8fca64eeffc049e0e9cc94ea2b94)
            {
                return NO_INTERFACE;
            }
            retain(object);
            unsafe { out.write_unaligned(object as *const Agile as usize) };
            0
        }

        let table = [query as *const () as usize, retain as *const () as usize, release as *const () as usize];
        let object = Agile { table: table.as_ptr(), references: AtomicU32::new(1) };
        let original = &object as *const Agile as usize;
        let mut stream = 0;
        assert_eq!(crate::ole::CoInitializeEx(ptr::null_mut(), 2), 0);
        assert_eq!(unsafe {
            CoMarshalInterThreadInterfaceInStream(UNKNOWN.to_le_bytes().as_ptr(), original, &mut stream)
        }, 0);
        assert_eq!(object.references.load(Relaxed), 2);
        std::thread::spawn(move || {
            assert_eq!(crate::ole::CoInitializeEx(ptr::null_mut(), 2), 0);
            let mut output = 0;
            assert_eq!(unsafe {
                CoGetInterfaceAndReleaseStream(stream, UNKNOWN.to_le_bytes().as_ptr(), &mut output)
            }, 0);
            assert_eq!(output, original);
            unsafe { release_interface(output) };
            crate::ole::CoUninitialize();
        }).join().unwrap();
        assert_eq!(object.references.load(Relaxed), 1);
        crate::ole::CoUninitialize();
    }

    #[test]
    fn global_stream_uses_caller_memory_and_publishes_reallocation_to_clones() {
        unsafe {
            let handle = crate::kernel32::GlobalAlloc(0, 3);
            ptr::copy_nonoverlapping(b"abc".as_ptr(), handle as *mut u8, 3);
            let mut stream = 0;
            assert_eq!(CreateStreamOnHGlobal(handle, 0, &mut stream), 0);
            let stream = stream as *const Stream;
            let mut backing = 0;
            assert_eq!(GetHGlobalFromStream(stream.cast(), &mut backing), 0);
            assert_eq!(backing, handle);
            let mut clone = ptr::null();
            assert_eq!(clone_stream(&*stream, &mut clone), 0);
            assert_eq!(seek(&*stream, 5, 0, ptr::null_mut()), 0);
            assert_eq!(write(&*stream, b"x".as_ptr(), 1, ptr::null_mut()), 0);
            assert_eq!(GetHGlobalFromStream(clone.cast(), &mut backing), 0);
            assert_eq!(crate::kernel32::GlobalSize(backing), 6);
            let bytes = std::slice::from_raw_parts(backing as *const u8, 6);
            assert_eq!(bytes, b"abc\0\0x");
            assert_eq!(release(stream), 0);
            assert_eq!(release(clone), 0);
            assert_eq!(crate::kernel32::GlobalSize(backing), 6);
            crate::kernel32::GlobalFree(backing);

            let mut owned = 0;
            assert_eq!(CreateStreamOnHGlobal(0, 1, &mut owned), 0);
            let owned = owned as *const Stream;
            assert_eq!(GetHGlobalFromStream(owned.cast(), &mut backing), 0);
            assert!(crate::kernel32::heap_block_size(backing).is_some());
            assert_eq!(release(owned), 0);
            assert_eq!(crate::kernel32::heap_block_size(backing), None);
        }
    }

    #[test]
    fn memory_stream_copies_input_and_clones_share_storage() {
        unsafe {
            let address = crate::resolve_ordinal("shlwapi", 12).unwrap();
            let create: unsafe extern "win64" fn(*const u8, u32) -> usize =
                std::mem::transmute(address);
            assert_eq!(create(ptr::null(), 1), 0);
            let mut initial = *b"abc";
            let stream = create(initial.as_ptr(), 3) as *const Stream;
            initial.fill(0);
            std::hint::black_box(initial);
            let mut clone = ptr::null();
            assert_eq!(clone_stream(&*stream, &mut clone), 0);
            assert_eq!(seek(&*stream, 5, 0, ptr::null_mut()), 0);
            let mut count = 0;
            assert_eq!(write(&*stream, b"x".as_ptr(), 1, &mut count), 0);
            assert_eq!(count, 1);
            let mut bytes = [0u8; 7];
            assert_eq!(read(&*clone, bytes.as_mut_ptr(), 7, &mut count), 1);
            assert_eq!(count, 6);
            assert_eq!(&bytes[..6], b"abc\0\0x");
            assert_eq!(release(clone), 0);
            assert_eq!(release(stream), 0);
        }
    }

    #[test]
    fn shell_file_exports_respect_creation_disposition() {
        let path =
            std::env::temp_dir().join(format!("mead-shell-create-stream-{}", std::process::id()));
        let path_w: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let path_a = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        unsafe {
            let create: unsafe extern "win64" fn(
                *const u16,
                u32,
                u32,
                i32,
                usize,
                *mut usize,
            ) -> i32 =
                std::mem::transmute(crate::resolve_function("SHCreateStreamOnFileEx").unwrap());
            let mut stream = 0;
            assert_eq!(create(path_w.as_ptr(), 2, 0x80, 1, 0, &mut stream), 0);
            let mut written = 0;
            assert_eq!(
                write(
                    &*(stream as *const Stream),
                    b"kept".as_ptr(),
                    4,
                    &mut written
                ),
                0
            );
            assert_eq!(written, 4);
            assert_eq!(release(stream as *const Stream), 0);
            assert_ne!(create(path_w.as_ptr(), 2, 0, 1, 0, &mut stream), 0);
            assert_eq!(stream, 0);
            assert_eq!(std::fs::read(&path).unwrap(), b"kept");
            assert_eq!(
                SHCreateStreamOnFileA(path_a.as_ptr().cast(), 0, &mut stream),
                0
            );
            assert_eq!(release(stream as *const Stream), 0);
            assert_eq!(
                SHCreateStreamOnFileW(path_w.as_ptr(), STGM_CREATE | 2, &mut stream),
                0
            );
            assert_eq!(release(stream as *const Stream), 0);
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn stream_bind_mode_allows_writes_and_copy_to_existing_file() {
        let path = std::env::temp_dir().join(format!("mead-file-stream-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let mut destination = 0;
        let mut source = 0;
        let iid = STREAM.to_le_bytes();
        unsafe {
            let address = crate::resolve_function("CreateBindCtx").unwrap();
            let create: unsafe extern "win64" fn(u32, *mut usize) -> i32 =
                std::mem::transmute(address);
            let mut context = 0;
            assert_eq!(create(0, &mut context), 0);
            let table = (context as *const *const usize).read();
            let set: unsafe extern "win64" fn(usize, *const u32) -> i32 =
                std::mem::transmute(table.add(6).read());
            let release_context: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(table.add(2).read());
            assert_eq!(set(context, [16, 0, 0x42, 0].as_ptr()), 0);
            assert_eq!(
                open(
                    path.to_str().unwrap(),
                    context,
                    iid.as_ptr(),
                    &mut destination
                ),
                0
            );
            assert_eq!(
                open(path.to_str().unwrap(), 0, iid.as_ptr(), &mut source),
                0
            );
            assert_eq!(release_context(context), 0);
            let destination = destination as *const Stream;
            let source = source as *const Stream;
            assert_eq!(seek(&*destination, 0, 2, ptr::null_mut()), 0);
            let mut read = 0;
            let mut written = 0;
            assert_eq!(
                copy_to(
                    &*source,
                    destination.cast_mut().cast(),
                    3,
                    &mut read,
                    &mut written
                ),
                0
            );
            assert_eq!((read, written), (3, 3));
            assert_eq!(set_size(&*source, 2), ACCESS_DENIED);
            assert_eq!(set_size(&*destination, 5), 0);
            assert_eq!(commit(&*destination, 0), 0);
            assert_eq!(release(source), 0);
            assert_eq!(release(destination), 0);
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"abcab");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn shell_stream_reads_and_clones_independent_positions() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let actual = std::fs::read(&path).unwrap();
        let path: Vec<u16> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let iid = 0xfe7bc361e2a155bc42eee71843826d1eu128.to_le_bytes();
        let handler = 0x83cbc416ca9217a4499a7c101cebb3abu128.to_le_bytes();
        unsafe {
            let mut item = 0;
            assert_eq!(
                super::super::file_dialog::item_from_path(path.as_ptr(), iid.as_ptr(), &mut item),
                0
            );
            let table = (item as *const *const usize).read();
            let bind: unsafe extern "win64" fn(
                usize,
                usize,
                *const u8,
                *const u8,
                *mut usize,
            ) -> i32 = std::mem::transmute(table.add(3).read());
            let mut result = 0;
            assert_eq!(
                bind(
                    item,
                    0,
                    handler.as_ptr(),
                    STREAM.to_le_bytes().as_ptr(),
                    &mut result
                ),
                0
            );
            let release_item: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(table.add(2).read());
            assert_eq!(release_item(item), 0);

            let stream = result as *const Stream;
            let table = (*stream).table as *const usize;
            let read: unsafe extern "win64" fn(&Stream, *mut u8, u32, *mut u32) -> i32 =
                std::mem::transmute(table.add(3).read());
            let mut bytes = [0u8; 8];
            let mut count = 0;
            assert_eq!(read(&*stream, bytes.as_mut_ptr(), 8, &mut count), 0);
            assert_eq!(count, 8);
            assert_eq!(bytes, actual[..8]);
            let mut clone = ptr::null();
            assert_eq!(clone_stream(&*stream, &mut clone), 0);
            assert_eq!(seek(&*stream, -2, 2, ptr::null_mut()), 0);
            assert_eq!(read(&*stream, bytes.as_mut_ptr(), 8, &mut count), 1);
            assert_eq!(count, 2);
            assert_eq!(bytes[..2], actual[actual.len() - 2..]);
            assert_eq!(read(&*clone, bytes.as_mut_ptr(), 8, &mut count), 0);
            assert_eq!(bytes, actual[8..16]);
            let mut info = std::mem::MaybeUninit::uninit();
            assert_eq!(stat(&*clone, info.as_mut_ptr(), 1), 0);
            assert_eq!(info.assume_init().size, actual.len() as u64);
            assert_eq!(release(clone), 0);
            assert_eq!(release(stream), 0);
        }
    }
}

unsafe fn stream_method(stream: usize, slot: usize) -> Option<usize> {
    if stream == 0 {
        return None;
    }
    let table = unsafe { (stream as *const usize).read_unaligned() };
    if table == 0 {
        return None;
    }
    let method = unsafe { (table as *const usize).add(slot).read_unaligned() };
    (method != 0).then_some(method)
}

unsafe fn stream_transfer(stream: usize, data: usize, bytes: u32, slot: usize) -> i32 {
    let Some(method) = (unsafe { stream_method(stream, slot) }) else { return INVALID };
    let mut transferred = 0u32;
    let status = unsafe {
        crate::user32::call_guest_win64(
            method, stream, data, bytes as usize, (&mut transferred as *mut u32) as usize,
        )
    } as i32;
    if status >= 0 && transferred != bytes { 0x8000_4005u32 as i32 } else { status }
}

pub unsafe extern "win64" fn IStream_Read(stream: usize, data: *mut u8, bytes: u32) -> i32 {
    unsafe { stream_transfer(stream, data as usize, bytes, 3) }
}

pub unsafe extern "win64" fn IStream_Write(stream: usize, data: *const u8, bytes: u32) -> i32 {
    unsafe { stream_transfer(stream, data as usize, bytes, 4) }
}

pub unsafe extern "win64" fn IStream_Copy(source: usize, dest: usize, bytes: u32) -> i32 {
    if dest == 0 {
        return INVALID;
    }
    let Some(method) = (unsafe { stream_method(source, 7) }) else { return INVALID };
    let copy: unsafe extern "win64" fn(usize, usize, u64, *mut u64, *mut u64) -> i32 =
        unsafe { std::mem::transmute(method) };
    let (mut read, mut written) = (0, 0);
    let status = unsafe { copy(source, dest, u64::from(bytes), &mut read, &mut written) };
    shell_stream_copy_result(status, bytes, read, written)
}

pub fn shell_stream_copy_result(status: i32, bytes: u32, read: u64, written: u64) -> i32 {
    if status < 0 {
        status
    } else if read == u64::from(bytes) && written == read {
        0
    } else {
        0x8000_4005u32 as i32
    }
}

pub unsafe extern "win64" fn IStream_Reset(stream: usize) -> i32 {
    let Some(method) = (unsafe { stream_method(stream, 5) }) else { return INVALID };
    unsafe { crate::user32::call_guest_win64(method, stream, 0, 0, 0) as i32 }
}

pub unsafe extern "win64" fn IStream_Size(stream: usize, output: *mut u64) -> i32 {
    let Some(method) = (unsafe { stream_method(stream, 12) }) else { return INVALID };
    let mut stat = std::mem::MaybeUninit::<Stat>::zeroed();
    let status = unsafe {
        crate::user32::call_guest_win64(method, stream, stat.as_mut_ptr() as usize, 1, 0)
    } as i32;
    if status >= 0 && !output.is_null() {
        unsafe { output.write_unaligned(stat.assume_init().size) };
    }
    status
}

pub unsafe extern "win64" fn SHIsEmptyStream(stream: usize) -> i32 {
    let mut size = 0;
    if unsafe { IStream_Size(stream, &mut size) } >= 0 {
        return i32::from(size == 0);
    }
    let mut probe = [0; 4];
    if unsafe { IStream_Read(stream, probe.as_mut_ptr(), 4) } < 0 {
        return 1;
    }
    unsafe { IStream_Reset(stream) };
    0
}

#[test]
fn shell_stream_copy_checks_the_requested_byte_count() {
    let source = unsafe { SHCreateMemStream(b"abc".as_ptr(), 3) };
    let dest = unsafe { SHCreateMemStream(std::ptr::null(), 0) };
    unsafe {
        assert_eq!(SHIsEmptyStream(source), 0);
        assert_eq!(SHIsEmptyStream(dest), 1);
        assert_eq!(IStream_Copy(source, dest, 2), 0);
        assert_eq!(SHIsEmptyStream(dest), 0);
        assert_eq!(IStream_Copy(source, dest, 2) as u32, 0x8000_4005);
        assert_eq!(IStream_Reset(dest), 0);
        let mut data = [0; 3];
        assert_eq!(IStream_Read(dest, data.as_mut_ptr(), 3), 0);
        assert_eq!(&data, b"abc");
        release(source as *const Stream);
        release(dest as *const Stream);
    }
}

#[test]
fn shell_stream_helpers_require_full_transfers_and_reset_position() {
    unsafe {
        let stream = SHCreateMemStream(b"abc".as_ptr(), 3);
        assert_ne!(stream, 0);
        let mut buffer = [0; 4];
        assert_eq!(IStream_Read(stream, buffer.as_mut_ptr(), 4) as u32, 0x8000_4005);
        assert_eq!(&buffer[..3], b"abc");
        assert_eq!(IStream_Reset(stream), 0);
        assert_eq!(IStream_Write(stream, b"xy".as_ptr(), 2), 0);
        let mut length = 0;
        assert_eq!(IStream_Size(stream, &mut length), 0);
        assert_eq!(length, 3);
        assert_eq!(IStream_Reset(stream), 0);
        assert_eq!(IStream_Read(stream, buffer.as_mut_ptr(), 3), 0);
        assert_eq!(&buffer[..3], b"xyc");
        assert_eq!(release(stream as *const Stream), 0);
    }
}

pub unsafe extern "win64" fn ILSaveToStream(stream: usize, pidl: *const u16) -> i32 {
    let Some(size) = (unsafe { crate::shell32::serialized_pidl_size(pidl) }) else { return INVALID };
    let status = unsafe { IStream_Write(stream, size.to_le_bytes().as_ptr(), 2) };
    if status < 0 || size == 0 {
        return status;
    }
    unsafe { IStream_Write(stream, pidl.cast(), u32::from(size)) }
}

pub unsafe extern "win64" fn ILLoadFromStream(stream: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let mut prefix = [0; 2];
    let status = unsafe { IStream_Read(stream, prefix.as_mut_ptr(), 2) };
    let size = u16::from_le_bytes(prefix);
    if status < 0 || size == 0 {
        return status;
    }
    let allocation = super::CoTaskMemAlloc(size as usize);
    if allocation == 0 {
        return 0x8007_000eu32 as i32;
    }
    let data = allocation as *mut u8;
    let status = unsafe { IStream_Read(stream, data, u32::from(size)) };
    if status < 0 || !crate::shell32::valid_serialized_pidl(unsafe { std::slice::from_raw_parts(data, size as usize) }) {
        super::CoTaskMemFree(data);
        return if status < 0 { status } else { 0x8000_4005u32 as i32 };
    }
    unsafe { out.write_unaligned(allocation) };
    status
}

#[test]
fn pidl_stream_round_trip_rejects_truncated_payload() {
    let item = crate::shell32::filesystem_item_units(&[67, 58, 92]).unwrap();
    unsafe {
        let stream = SHCreateMemStream(ptr::null(), 0);
        assert_eq!(ILSaveToStream(stream, item.as_ptr()), 0);
        assert_eq!(IStream_Reset(stream), 0);
        let mut loaded = 0;
        assert_eq!(ILLoadFromStream(stream, &mut loaded), 0);
        assert_eq!(std::slice::from_raw_parts(loaded as *const u16, item.len()), item);
        super::CoTaskMemFree(loaded as *mut u8);
        release(stream as *const Stream);

        let stream = SHCreateMemStream([4, 0, 2, 0].as_ptr(), 4);
        assert_eq!(ILLoadFromStream(stream, &mut loaded) as u32, 0x8000_4005);
        assert_eq!(loaded, 0);
        release(stream as *const Stream);
    }
}
