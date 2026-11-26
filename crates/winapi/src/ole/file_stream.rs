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
    Memory(Mutex<Vec<u8>>),
    Global(Mutex<GlobalMemory>),
}

struct GlobalMemory {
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
            Self::Memory(data) => Ok(data.lock().unwrap().len() as u64),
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
            Self::Memory(data) => {
                let data = data.lock().unwrap();
                let offset = usize::try_from(offset).unwrap_or(usize::MAX);
                let available = data.get(offset..).unwrap_or_default();
                let count = available.len().min(bytes.len());
                bytes[..count].copy_from_slice(&available[..count]);
                Ok(count)
            }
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
            Self::Memory(data) => {
                let offset = usize::try_from(offset).map_err(io::Error::other)?;
                let end = offset
                    .checked_add(bytes.len())
                    .ok_or(io::ErrorKind::OutOfMemory)?;
                let mut data = data.lock().unwrap();
                if end > data.len() {
                    resize_memory(&mut data, end)?;
                }
                data[offset..end].copy_from_slice(bytes);
                Ok(bytes.len())
            }
        }
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.set_len(size),
            Self::Global(data) => data
                .lock()
                .unwrap()
                .resize(usize::try_from(size).map_err(io::Error::other)?),
            Self::Memory(data) => resize_memory(
                &mut data.lock().unwrap(),
                usize::try_from(size).map_err(io::Error::other)?,
            ),
        }
    }

    fn sync(&self) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.sync_all(),
            Self::Memory(_) | Self::Global(_) => Ok(()),
        }
    }
}

fn resize_memory(data: &mut Vec<u8>, length: usize) -> io::Result<()> {
    data.try_reserve_exact(length.saturating_sub(data.len()))
        .map_err(io::Error::other)?;
    data.resize(length, 0);
    Ok(())
}

#[repr(C)]
struct Stream {
    table: usize,
    backing: Arc<Backing>,
    position: Mutex<u64>,
    mode: u32,
}

fn object(backing: Arc<Backing>, position: u64, mode: u32) -> *const Stream {
    Arc::into_raw(Arc::new(Stream {
        table: TABLE.0.as_ptr() as usize,
        backing,
        position: Mutex::new(position),
        mode,
    }))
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

pub(super) unsafe fn open(path: &str, context: usize, iid: *const u8, out: *mut usize) -> i32 {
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
    let access = mode & 3;
    let guest_path = if access == 0 {
        crate::storage::host_path(path)
    } else {
        crate::storage::writable_host_path(path)
    };
    let result = guest_path.and_then(|path| {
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
    });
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
    if template != 0 || mode & !(0x73 | STGM_CREATE) != 0 || mode & 3 == 3 || mode & 0x70 > 0x40 {
        return INVALID;
    }
    let disposition = if mode & STGM_CREATE != 0 {
        Disposition::Replace
    } else if create != 0 {
        Disposition::New
    } else {
        Disposition::Existing
    };
    if !matches!(disposition, Disposition::Existing) {
        if mode & 3 == 0 {
            return ACCESS_DENIED;
        }
        if !matches!(attributes, 0 | 0x80) {
            return INVALID_FLAG;
        }
    }
    unsafe { open_stream(&path, mode & !STGM_CREATE, disposition, out) }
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
    object(Arc::new(Backing::Memory(Mutex::new(bytes))), 0, 2) as usize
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
    let (handle, length) = if memory == 0 {
        let handle = crate::kernel32::GlobalAlloc(2, 1);
        if handle == 0 {
            return 0x8007_000eu32 as i32;
        }
        (handle, 0)
    } else {
        let Some(length) = crate::kernel32::heap_block_size(memory) else {
            return INVALID;
        };
        (memory, length)
    };
    let backing = Backing::Global(Mutex::new(GlobalMemory {
        handle,
        length,
        delete_on_release: delete_on_release != 0,
    }));
    unsafe { out.write_unaligned(object(Arc::new(backing), 0, 2) as usize) };
    0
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
    unsafe { out.write_unaligned(data.lock().unwrap().handle) };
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

unsafe extern "win64" fn clone_stream(this: &Stream, out: *mut *const Stream) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let position = *this.position.lock().unwrap();
    unsafe { out.write_unaligned(object(this.backing.clone(), position, this.mode)) };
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
