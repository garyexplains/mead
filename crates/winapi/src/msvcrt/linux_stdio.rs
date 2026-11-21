//! Linux-backed disk streams for the guest CRT.

use super::_errno;
use std::ffi::{c_void, CStr, CString};
use std::sync::Mutex;

static STREAMS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

unsafe extern "C" {
    static stdin: *mut c_void;
    static stdout: *mut c_void;
    static stderr: *mut c_void;
    #[link_name = "fopen"]
    fn host_open(path: *const std::ffi::c_char, mode: *const std::ffi::c_char) -> *mut c_void;
    #[link_name = "fclose"]
    fn host_close(stream: *mut c_void) -> i32;
    #[link_name = "fread"]
    fn host_read(buf: *mut c_void, size: usize, count: usize, stream: *mut c_void) -> usize;
    #[link_name = "fwrite"]
    fn host_write(buf: *const c_void, size: usize, count: usize, stream: *mut c_void) -> usize;
    #[link_name = "fgets"]
    fn host_gets(
        buf: *mut std::ffi::c_char,
        size: i32,
        stream: *mut c_void,
    ) -> *mut std::ffi::c_char;
    #[link_name = "fputc"]
    fn host_putc(ch: i32, stream: *mut c_void) -> i32;
    #[link_name = "fputs"]
    fn host_puts(text: *const std::ffi::c_char, stream: *mut c_void) -> i32;
    #[link_name = "ungetc"]
    fn host_ungetc(ch: i32, stream: *mut c_void) -> i32;
    #[link_name = "fgetc"]
    fn host_getc(stream: *mut c_void) -> i32;
    #[link_name = "fseeko"]
    fn host_seek(stream: *mut c_void, offset: i64, origin: i32) -> i32;
    #[link_name = "ftello"]
    fn host_tell(stream: *mut c_void) -> i64;
    #[link_name = "feof"]
    fn host_eof(stream: *mut c_void) -> i32;
    #[link_name = "ferror"]
    fn host_error(stream: *mut c_void) -> i32;
    #[link_name = "fflush"]
    fn host_flush(stream: *mut c_void) -> i32;
}

pub(super) fn set_errno(error: i32) {
    unsafe { (_errno() as *mut i32).write(error) };
}

fn set_io_errno(error: &std::io::Error) {
    set_errno(error.raw_os_error().unwrap_or_else(|| match error.kind() {
        std::io::ErrorKind::NotFound => 2,
        std::io::ErrorKind::PermissionDenied => 13,
        _ => 22,
    }));
}

fn host_errno() {
    let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(22);
    // The file errors used here share Windows errno values except for these.
    set_errno(match error {
        36 => 38, // ENAMETOOLONG
        39 => 41, // ENOTEMPTY
        _ => error,
    });
}

pub(crate) fn open(path: &str, mode: &str) -> usize {
    let Some(first @ (b'r' | b'w' | b'a')) = mode.bytes().next() else {
        set_errno(22);
        return 0;
    };
    let write = first != b'r' || mode.contains('+');
    let path = match if write {
        crate::storage::writable_host_path(path)
    } else {
        crate::storage::host_path(path)
    } {
        Ok(path) => path,
        Err(error) => {
            set_io_errno(&error);
            return 0;
        }
    };
    let Ok(native) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        set_errno(22);
        return 0;
    };
    let mode = [first, if mode.contains('+') { b'+' } else { 0 }, 0];
    let stream = unsafe { host_open(native.as_ptr(), mode.as_ptr().cast()) } as usize;
    if stream == 0 {
        host_errno();
        return 0;
    }
    // MSVC's streambuf needs stable addresses for these three fields.
    // A zero count makes it use the CRT calls for all actual I/O.
    let token = mead_rt::arena().alloc_usize_array(3) as usize;
    unsafe { std::ptr::write_bytes(token as *mut usize, 0, 3) };
    STREAMS.lock().unwrap().push((token, stream));
    mead_rt::log(format_args!("CRT open({path:?}) -> {token:#x}"));
    token
}

pub unsafe extern "win64" fn fopen(path: *const u8, mode: *const u8) -> usize {
    if path.is_null() || mode.is_null() {
        set_errno(22);
        return 0;
    }
    let path = unsafe { CStr::from_ptr(path.cast()) }.to_string_lossy();
    let mode = unsafe { CStr::from_ptr(mode.cast()) }.to_string_lossy();
    open(&path, &mode)
}

pub unsafe extern "win64" fn fsopen(path: *const u8, mode: *const u8, _share: i32) -> usize {
    unsafe { fopen(path, mode) }
}

pub unsafe extern "win64" fn fopen_s(output: *mut usize, path: *const u8, mode: *const u8) -> i32 {
    if output.is_null() {
        set_errno(22);
        return 22;
    }
    let stream = unsafe { fopen(path, mode) };
    unsafe { output.write_unaligned(stream) };
    if stream == 0 {
        unsafe { (_errno() as *const i32).read() }
    } else {
        0
    }
}

pub unsafe extern "win64" fn wfsopen(path: *const u16, mode: *const u16, _share: i32) -> usize {
    unsafe { super::_wfopen(path, mode) }
}

fn with_stream<T>(stream: usize, op: impl FnOnce(*mut c_void) -> T) -> Option<T> {
    if let Some(index) = super::std_files().iter().position(|&file| file == stream) {
        return Some(op(unsafe { [stdin, stdout, stderr][index] }));
    }
    let streams = STREAMS.lock().unwrap();
    streams
        .iter()
        .find(|&&(token, _)| token == stream)
        .map(|&(_, host)| op(host as *mut c_void))
}

pub(super) fn close(stream: usize) -> Option<i32> {
    let mut streams = STREAMS.lock().unwrap();
    let index = streams.iter().position(|&(token, _)| token == stream)?;
    let (_, host) = streams.swap_remove(index);
    Some(unsafe { host_close(host as *mut c_void) })
}

pub(super) fn eof(stream: usize) -> Option<i32> {
    with_stream(stream, |s| unsafe { host_eof(s) })
}

pub(super) fn error(stream: usize) -> Option<i32> {
    with_stream(stream, |s| unsafe { host_error(s) })
}

pub(super) fn flush(stream: usize) -> Option<i32> {
    if stream == 0 {
        let _streams = STREAMS.lock().unwrap();
        return Some(unsafe { host_flush(std::ptr::null_mut()) });
    }
    with_stream(stream, |s| unsafe { host_flush(s) })
}

pub(super) fn gets(buf: *mut u8, size: i32, stream: usize) -> *mut u8 {
    if buf.is_null() || size <= 0 {
        return std::ptr::null_mut();
    }
    with_stream(stream, |s| unsafe { host_gets(buf.cast(), size, s).cast() })
        .unwrap_or(std::ptr::null_mut())
}

pub extern "win64" fn fgetc(stream: usize) -> i32 {
    with_stream(stream, |s| unsafe { host_getc(s) }).unwrap_or(-1)
}

pub unsafe extern "win64" fn fread(
    buf: *mut u8,
    size: usize,
    count: usize,
    stream: usize,
) -> usize {
    with_stream(stream, |s| unsafe { host_read(buf.cast(), size, count, s) }).unwrap_or(0)
}

pub unsafe extern "win64" fn fwrite(
    buf: *const u8,
    size: usize,
    count: usize,
    stream: usize,
) -> usize {
    with_stream(stream, |s| unsafe {
        host_write(buf.cast(), size, count, s)
    })
    .unwrap_or(0)
}

pub(crate) fn write_text(stream: usize, text: &[u8]) -> Option<i32> {
    with_stream(stream, |s| {
        let written = unsafe { host_write(text.as_ptr().cast(), 1, text.len(), s) };
        if written == text.len() {
            written as i32
        } else {
            -1
        }
    })
}

pub extern "win64" fn fseeki64(stream: usize, offset: i64, origin: i32) -> i32 {
    with_stream(stream, |s| unsafe { host_seek(s, offset, origin) }).unwrap_or(-1)
}

pub extern "win64" fn ftelli64(stream: usize) -> i64 {
    with_stream(stream, |s| unsafe { host_tell(s) }).unwrap_or(-1)
}

pub extern "win64" fn fseek(stream: usize, offset: i32, origin: i32) -> i32 {
    fseeki64(stream, i64::from(offset), origin)
}

pub extern "win64" fn ftell(stream: usize) -> i32 {
    i32::try_from(ftelli64(stream)).unwrap_or_else(|_| {
        set_errno(34);
        -1
    })
}

pub unsafe extern "win64" fn getcwd(buffer: *mut u8, size: i32) -> *mut u8 {
    let Some(path) = crate::storage::drives::current().or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|path| crate::storage::dos_path(&path))
    }) else {
        set_errno(2);
        return std::ptr::null_mut();
    };
    let len = path.len() + 1;
    let buffer = if buffer.is_null() {
        unsafe { super::malloc(len.max(size.max(0) as usize)) }
    } else if size < 0 || (size as usize) < len {
        set_errno(34);
        return std::ptr::null_mut();
    } else {
        buffer
    };
    if !buffer.is_null() {
        unsafe {
            std::ptr::copy_nonoverlapping(path.as_ptr(), buffer, len - 1);
            buffer.add(len - 1).write(0);
        }
    }
    buffer
}

pub unsafe extern "win64" fn wfullpath(
    buffer: *mut u16,
    input: *const u16,
    size: usize,
) -> *mut u16 {
    let text = mead_rt::wide_to_string(input).unwrap_or_default();
    let Some(path) = crate::kernel32::guest_absolute_path(&text) else {
        set_errno(22);
        return std::ptr::null_mut();
    };
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    let buffer = if buffer.is_null() {
        unsafe { super::malloc(units.len() * 2) }.cast()
    } else if units.len() > size {
        set_errno(34);
        return std::ptr::null_mut();
    } else {
        buffer
    };
    if !buffer.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len()) };
    }
    buffer
}

pub unsafe extern "win64" fn stream_buffer_pointers(
    stream: usize,
    base: *mut *mut *mut u8,
    cursor: *mut *mut *mut u8,
    count: *mut *mut i32,
) -> i32 {
    static STD_FIELDS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let fields = if let Some(index) = super::std_files().iter().position(|&token| token == stream) {
        let address = *STD_FIELDS.get_or_init(|| {
            let address = mead_rt::arena().alloc_usize_array(9);
            unsafe { address.write_bytes(0, 9) };
            address as usize
        });
        address + index * 3 * size_of::<usize>()
    } else if with_stream(stream, |_| ()).is_some() {
        stream
    } else {
        return 22;
    } as *mut usize;
    unsafe {
        if !base.is_null() {
            base.write(fields.cast());
        }
        if !cursor.is_null() {
            cursor.write(fields.add(1).cast());
        }
        if !count.is_null() {
            count.write(fields.add(2).cast());
        }
    }
    0
}

pub extern "win64" fn fputc(ch: i32, stream: usize) -> i32 {
    with_stream(stream, |s| unsafe { host_putc(ch, s) }).unwrap_or(-1)
}

pub unsafe extern "win64" fn fputs(text: *const u8, stream: usize) -> i32 {
    if text.is_null() {
        return -1;
    }
    with_stream(stream, |s| unsafe { host_puts(text.cast(), s) }).unwrap_or(-1)
}

pub extern "win64" fn ungetc(ch: i32, stream: usize) -> i32 {
    with_stream(stream, |s| unsafe { host_ungetc(ch, s) }).unwrap_or(-1)
}

#[repr(C)]
struct Stat64i32 {
    dev: i32,
    ino: u16,
    mode: u16,
    nlink: i16,
    uid: i16,
    gid: i16,
    rdev: i32,
    size: i32,
    atime: i64,
    mtime: i64,
    ctime: i64,
}

pub unsafe extern "win64" fn stat64i32(path: *const u8, output: *mut u8) -> i32 {
    use std::os::unix::fs::MetadataExt;

    if path.is_null() || output.is_null() {
        set_errno(22);
        return -1;
    }
    let path = unsafe { CStr::from_ptr(path.cast()) }.to_string_lossy();
    let metadata = match crate::storage::host_path(&path).and_then(std::fs::metadata) {
        Ok(metadata) => metadata,
        Err(error) => {
            set_io_errno(&error);
            return -1;
        }
    };
    let Ok(size) = i32::try_from(if metadata.is_dir() { 0 } else { metadata.len() }) else {
        set_errno(132); // EOVERFLOW
        return -1;
    };
    let kind = if metadata.is_dir() { 0x4000 } else { 0x8000 };
    let value = Stat64i32 {
        dev: 2, // C:
        ino: 0,
        mode: kind | (metadata.mode() as u16 & 0o777),
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: 2,
        size,
        atime: metadata.atime(),
        mtime: metadata.mtime(),
        ctime: metadata.ctime(),
    };
    unsafe { output.cast::<Stat64i32>().write_unaligned(value) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_stream_reads_and_seeks_via_guest_fields() {
        let stream = open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"), "rb");
        assert_ne!(stream, 0);
        let (mut base, mut cursor, mut count) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert_eq!(
            unsafe { stream_buffer_pointers(stream, &mut base, &mut cursor, &mut count) },
            0
        );
        assert!(!base.is_null() && !cursor.is_null() && !count.is_null());
        assert_eq!(unsafe { count.read() }, 0);
        let mut first = [0; 4];
        assert_eq!(unsafe { fread(first.as_mut_ptr(), 1, 4, stream) }, 4);
        assert_eq!(ftelli64(stream), 4);
        assert_eq!(fseeki64(stream, 0, 0), 0);
        assert_eq!(fgetc(stream), i32::from(first[0]));
        assert_eq!(close(stream), Some(0));
        assert_eq!(close(stream), None);
    }

    #[test]
    fn windows_stat_reports_directory_and_uses_48_byte_layout() {
        let mut out = [0_u8; 49];
        out[48] = 0xcc;
        assert_eq!(
            unsafe { stat64i32(c".\\\\".as_ptr().cast(), out.as_mut_ptr()) },
            0
        );
        assert_eq!(
            u16::from_le_bytes(out[6..8].try_into().unwrap()) & 0xf000,
            0x4000
        );
        assert_eq!(out[48], 0xcc);
    }
}

fn wide_filesystem(
    path: *const u16,
    write: bool,
    operation: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) -> i32 {
    let result = unsafe { mead_rt::wide_to_string(path) }
        .ok_or(std::io::ErrorKind::InvalidInput.into())
        .and_then(|path| {
            if write {
                crate::storage::writable_host_path(&path)
            } else {
                crate::storage::host_path(&path)
            }
        })
        .and_then(|path| operation(&path));
    match result {
        Ok(()) => 0,
        Err(error) => {
            set_io_errno(&error);
            -1
        }
    }
}

pub extern "win64" fn wunlink(path: *const u16) -> i32 {
    wide_filesystem(path, true, |path| std::fs::remove_file(path))
}

pub extern "win64" fn wmkdir(path: *const u16) -> i32 {
    wide_filesystem(path, true, |path| std::fs::create_dir(path))
}

pub extern "win64" fn waccess(path: *const u16, mode: i32) -> i32 {
    if mode & !6 != 0 {
        set_errno(22);
        return -1;
    }
    let write = mode & 2 != 0;
    wide_filesystem(path, write, |path| {
        let metadata = std::fs::metadata(path)?;
        if write && metadata.permissions().readonly() {
            Err(std::io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    })
}

pub extern "win64" fn wchmod(path: *const u16, mode: i32) -> i32 {
    use std::os::unix::fs::PermissionsExt;

    const S_IWRITE: i32 = 0x80;
    const S_IREAD: i32 = 0x100;
    wide_filesystem(path, true, |path| {
        let permissions = std::fs::metadata(path)?.permissions().mode();
        let permissions = if mode & S_IWRITE != 0 {
            permissions | 0o200
        } else {
            permissions & !0o222
        };
        let permissions = if mode & S_IREAD != 0 {
            permissions | 0o400
        } else {
            permissions
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(permissions))
    })
}
