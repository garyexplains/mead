//! Linux-backed disk streams for the guest CRT.
pub(crate) mod scan;

use super::_errno;
use std::ffi::{c_void, CStr, CString};
use std::collections::HashMap;
use std::sync::{Condvar, LazyLock, Mutex};
use std::thread::{self, ThreadId};

static FILE_LOCKS: LazyLock<Mutex<HashMap<usize, (ThreadId, usize)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static FILE_UNLOCKED: Condvar = Condvar::new();

pub extern "win64" fn lock_file(stream: usize) {
    let thread = thread::current().id();
    let mut locks = FILE_UNLOCKED.wait_while(FILE_LOCKS.lock().unwrap(), |locks| {
        locks.get(&stream).is_some_and(|&(owner, _)| owner != thread)
    }).unwrap();
    locks.entry(stream).or_insert((thread, 0)).1 += 1;
}

pub extern "win64" fn unlock_file(stream: usize) {
    let thread = thread::current().id();
    let mut locks = FILE_LOCKS.lock().unwrap();
    if let Some((owner, depth)) = locks.get_mut(&stream) {
        if *owner == thread {
            *depth -= 1;
            if *depth == 0 {
                locks.remove(&stream);
                FILE_UNLOCKED.notify_all();
            }
        }
    }
}

struct FileAccess(usize);

impl FileAccess {
    fn new(stream: usize) -> Self {
        lock_file(stream);
        Self(stream)
    }
}

impl Drop for FileAccess {
    fn drop(&mut self) {
        unlock_file(self.0);
    }
}


static STREAMS: Mutex<Vec<DiskStream>> = Mutex::new(Vec::new());
static CLOSED_STANDARD_STREAMS: [std::sync::atomic::AtomicBool; 3] =
    [const { std::sync::atomic::AtomicBool::new(false) }; 3];

fn standard_index(stream: usize) -> Option<usize> {
    super::std_files().iter().position(|&file| file == stream)
}

pub(super) fn is_console_stream(stream: usize, index: usize) -> bool {
    super::std_files()[index] == stream
        && !CLOSED_STANDARD_STREAMS[index].load(std::sync::atomic::Ordering::Relaxed)
}

struct UnicodeStream {
    token: usize,
    fd: i32,
    eof: bool,
    error: bool,
    utf8: bool,
    high_surrogate: Option<u16>,
    pushed_wide: Option<u16>,
}

static UNICODE_STREAMS: Mutex<Vec<UnicodeStream>> = Mutex::new(Vec::new());

fn with_unicode<T>(stream: usize, op: impl FnOnce(&mut UnicodeStream) -> T) -> Option<T> {
    let _access = FileAccess::new(stream);
    UNICODE_STREAMS.lock().unwrap().iter_mut().find(|file| file.token == stream).map(op)
}

fn allocate_stream_token() -> usize {
    // MSVC's streambuf needs stable addresses for these fields. A zero
    // count makes it use the CRT calls for all actual I/O.
    let token = mead_rt::arena().alloc_usize_array(3);
    unsafe { token.write_bytes(0, 3) };
    token as usize
}

fn open_unicode(path: &str, first: u8, mode: &str, encoding: &str) -> usize {
    let translation = match encoding.trim().to_ascii_uppercase().as_str() {
        "UTF-8" => 0x40000,
        "UTF-16LE" | "UNICODE" => 0x20000,
        _ => {
            set_errno(22);
            return 0;
        }
    };
    let access = if mode.contains('+') { 2 } else { u32::from(first != b'r') };
    let flags = translation | access | match first {
        b'w' => 0x100 | if mode.contains('x') { 0x400 } else { 0x200 },
        b'a' => 0x100 | 8,
        _ => 0,
    };
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    let fd = unsafe { crate::ucrt::open_wide_fd(path.as_ptr(), flags as i32, 0x180) };
    if fd < 0 {
        return 0;
    }
    let token = allocate_stream_token();
    UNICODE_STREAMS.lock().unwrap().push(UnicodeStream {
        token,
        fd,
        eof: false,
        error: false,
        utf8: crate::ucrt::descriptor_uses_utf8(fd),
        high_surrogate: None,
        pushed_wide: None,
    });
    token
}

impl UnicodeStream {
    fn read(&mut self, output: *mut u8, bytes: usize) -> usize {
        let result = u32::try_from(bytes).ok().map_or(-1, |bytes| {
            unsafe { crate::ucrt::read_fd(self.fd, output, bytes) }
        });
        if result < 0 {
            self.error = true;
            return 0;
        }
        self.eof |= result == 0 || ((result as usize) < bytes && crate::ucrt::eof_fd(self.fd) == 1);
        result as usize
    }

    fn write(&mut self, input: &[u8]) -> usize {
        if !self.utf8 || input.is_empty() || input.len() % 2 != 0 {
            return self.write_units(input);
        }
        let mut consumed = 0;
        if let Some(high) = self.high_surrogate {
            let low = u16::from_le_bytes([input[0], input[1]]);
            if !(0xdc00..=0xdfff).contains(&low) {
                self.encoding_error();
                return 0;
            }
            let [h0, h1] = high.to_le_bytes();
            if self.write_units(&[h0, h1, input[0], input[1]]) != 4 {
                return 0;
            }
            self.high_surrogate = None;
            consumed = 2;
        }
        let remaining = &input[consumed..];
        if remaining.is_empty() {
            return consumed;
        }
        let last = u16::from_le_bytes(remaining[remaining.len() - 2..].try_into().unwrap());
        if (0xd800..=0xdbff).contains(&last) {
            let prefix = &remaining[..remaining.len() - 2];
            let written = self.write_units(prefix);
            consumed += written;
            if written == prefix.len() {
                self.high_surrogate = Some(last);
                consumed += 2;
            }
            consumed
        } else {
            consumed + self.write_units(remaining)
        }
    }

    fn encoding_error(&mut self) -> i32 {
        self.error = true;
        set_errno(42); // EILSEQ
        -1
    }

    fn write_units(&mut self, input: &[u8]) -> usize {
        let result = u32::try_from(input.len()).ok().map_or(-1, |bytes| {
            unsafe { crate::ucrt::write_fd(self.fd, input.as_ptr(), bytes) }
        });
        if result < 0 {
            self.error = true;
            return 0;
        }
        result as usize
    }
}

pub(super) fn get_unicode_char(stream: usize) -> Option<i32> {
    with_unicode(stream, |file| {
        if let Some(unit) = file.pushed_wide.take() {
            return i32::from(unit);
        }
        let mut unit = [0; 2];
        if file.read(unit.as_mut_ptr(), 2) == 2 {
            i32::from(u16::from_le_bytes(unit))
        } else {
            0xffff
        }
    })
}

pub(super) fn get_disk_wide_char(stream: usize) -> Option<i32> {
    with_disk_stream(stream, DiskStream::read_wide)
}

pub unsafe extern "win64" fn fgetws(output: *mut u16, capacity: i32, stream: usize) -> *mut u16 {
    if output.is_null() || capacity <= 0 || stream == 0 {
        set_errno(22);
        return std::ptr::null_mut();
    }
    let mut count = 0;
    while count < capacity as usize - 1 {
        let unit = unsafe { super::fgetwc(stream) };
        if unit == 0xffff {
            if count == 0 {
                return std::ptr::null_mut();
            }
            break;
        }
        unsafe { output.add(count).write_unaligned(unit as u16) };
        count += 1;
        if unit == i32::from(b'\n') {
            break;
        }
    }
    unsafe { output.add(count).write_unaligned(0) };
    output
}

pub unsafe extern "win64" fn fputws(input: *const u16, stream: usize) -> i32 {
    if input.is_null() || stream == 0 {
        set_errno(22);
        return -1;
    }
    let units: Vec<u16> = (0..).map(|index| unsafe { input.add(index).read_unaligned() })
        .take_while(|&unit| unit != 0).collect();
    write_wide_text(stream, &units)
}

pub(crate) fn write_wide_text(stream: usize, units: &[u16]) -> i32 {
    let raw: Vec<u8> = units.iter().copied().flat_map(u16::to_le_bytes).collect();
    if let Some(written) = with_unicode(stream, |file| file.write(&raw)) {
        return if written == raw.len() { 0 } else { -1 };
    }
    let text = || String::from_utf16_lossy(units);
    if let Some(result) = with_disk_stream(stream, |file| {
        let encoded;
        let bytes = if file.text {
            encoded = text();
            encoded.as_bytes()
        } else {
            &raw
        };
        file.write_bytes(bytes) == bytes.len()
    }) {
        return if result { 0 } else { -1 };
    }
    if write_text(stream, text().as_bytes()).is_some_and(|written| written >= 0) { 0 } else { -1 }
}

pub extern "win64" fn fputwc(unit: u16, stream: usize) -> u16 {
    if let Some(written) = with_unicode(stream, |file| file.write(&unit.to_le_bytes())) {
        return if written == 2 { unit } else { 0xffff };
    }
    if let Some(written) = with_disk_stream(stream, |file| {
        (!file.text).then(|| file.write_bytes(&unit.to_le_bytes()))
    }).flatten() {
        return if written == 2 { unit } else { 0xffff };
    }
    let Ok(text) = String::from_utf16(&[unit]) else {
        set_errno(42);
        return 0xffff;
    };
    if write_text(stream, text.as_bytes()).is_some_and(|count| count >= 0) { unit } else { 0xffff }
}

struct DiskStream {
    token: usize,
    descriptor: Option<(i32, usize)>,
    host: usize,
    text: bool,
    text_eof: bool,
    low_surrogate: Option<u16>,
    pushed_wide: Option<u16>,
}

impl DiskStream {
    fn host(&self) -> *mut c_void {
        self.host as *mut c_void
    }

    fn read_char(&mut self) -> i32 {
        if self.text_eof {
            return -1;
        }
        let host = self.host();
        let ch = unsafe { host_getc(host) };
        if !self.text {
            return ch;
        }
        if ch == 0x1a {
            self.text_eof = true;
            return -1;
        }
        if ch == i32::from(b'\r') {
            let next = unsafe { host_getc(host) };
            if next == i32::from(b'\n') {
                return next;
            }
            if next >= 0 {
                unsafe { host_ungetc(next, host) };
            }
        }
        ch
    }

    fn read_wide(&mut self) -> i32 {
        const WEOF: i32 = 0xffff;
        if let Some(unit) = self.pushed_wide.take() {
            return i32::from(unit);
        }
        if let Some(low) = self.low_surrogate.take() {
            return i32::from(low);
        }
        let first = self.read_char();
        if first < 0 {
            return WEOF;
        }
        if !self.text {
            let second = self.read_char();
            return if second < 0 { WEOF } else { first | (second << 8) };
        }
        let width = match first {
            0..=0x7f => return first,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 0,
        };
        let mut bytes = [first as u8, 0, 0, 0];
        for byte in bytes[1..width.max(1)].iter_mut() {
            let next = self.read_char();
            if next < 0 {
                set_errno(42);
                return WEOF;
            }
            *byte = next as u8;
        }
        let Some(ch) = std::str::from_utf8(&bytes[..width]).ok().and_then(|text| text.chars().next()) else {
            set_errno(42);
            return WEOF;
        };
        let mut units = [0; 2];
        let encoded = ch.encode_utf16(&mut units);
        if encoded.len() == 2 {
            self.low_surrogate = Some(encoded[1]);
        }
        i32::from(encoded[0])
    }

    fn write_bytes(&self, bytes: &[u8]) -> usize {
        let host = self.host();
        if !self.text {
            return unsafe { host_write(bytes.as_ptr().cast(), 1, bytes.len(), host) };
        }
        let mut written = 0;
        for part in bytes.split_inclusive(|&byte| byte == b'\n') {
            let newline = part.ends_with(b"\n");
            let prefix = &part[..part.len() - usize::from(newline)];
            let count = unsafe { host_write(prefix.as_ptr().cast(), 1, prefix.len(), host) };
            written += count;
            if count != prefix.len() {
                break;
            }
            if newline {
                if unsafe { host_write(b"\r\n".as_ptr().cast(), 2, 1, host) } != 1 {
                    break;
                }
                written += 1;
            }
        }
        written
    }
}

unsafe extern "C" {
    static stdin: *mut c_void;
    static stdout: *mut c_void;
    static stderr: *mut c_void;
    #[link_name = "fopen"]
    fn host_open(path: *const std::ffi::c_char, mode: *const std::ffi::c_char) -> *mut c_void;
    #[link_name = "tmpfile"]
    fn host_tmpfile() -> *mut c_void;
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
    #[link_name = "clearerr"]
    fn host_clearerr(stream: *mut c_void);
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

fn stream_text_mode(mode: &str) -> bool {
    if mode.contains('b') {
        false
    } else if mode.contains('t') {
        true
    } else {
        let mut default = 0;
        unsafe { crate::ucrt::get_fmode(&mut default) };
        default != 0x8000
    }
}

pub(crate) fn open(path: &str, mode: &str) -> usize {
    let Some(first @ (b'r' | b'w' | b'a')) = mode.bytes().next() else {
        set_errno(22);
        return 0;
    };
    if let Some((base, specification)) = mode.split_once(',') {
        let Some((key, encoding)) = specification.split_once('=') else {
            set_errno(22);
            return 0;
        };
        if !key.trim().eq_ignore_ascii_case("ccs") {
            set_errno(22);
            return 0;
        }
        return open_unicode(path, first, base, encoding);
    }
    let write = first != b'r' || mode.contains('+');
    let path = match if path.eq_ignore_ascii_case("NUL") || path.eq_ignore_ascii_case(r"\\.\NUL") {
        Ok(std::path::PathBuf::from("/dev/null"))
    } else if write {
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
    if path.is_dir() {
        set_errno(13); // EACCES
        return 0;
    }
    let Ok(native) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        set_errno(22);
        return 0;
    };
    let text = stream_text_mode(mode);
    let mode = [first, if mode.contains('+') { b'+' } else { 0 }, 0];
    let stream = unsafe { host_open(native.as_ptr(), mode.as_ptr().cast()) } as usize;
    if stream == 0 {
        host_errno();
        return 0;
    }
    let token = allocate_stream_token();
    STREAMS.lock().unwrap().push(DiskStream { token, descriptor: None, host: stream, text, text_eof: false, low_surrogate: None, pushed_wide: None });
    mead_rt::log!(format_args!("CRT open({path:?}) -> {token:#x}"));
    token
}

fn stream_from_descriptor(fd: i32, mode: &str) -> usize {
    use std::os::fd::{AsRawFd, IntoRawFd};

    let Some(first @ (b'r' | b'w' | b'a')) = mode.bytes().next() else {
        set_errno(22);
        return 0;
    };
    if mode.bytes().skip(1).any(|ch| !matches!(ch, b'+' | b'b' | b't' | b'n'))
        || (mode.contains('b') && mode.contains('t'))
    {
        set_errno(22);
        return 0;
    }
    let handle = crate::ucrt::get_osfhandle(fd);
    if handle == usize::MAX {
        return 0;
    }
    let native = match crate::storage::clone_crt_stream_file(handle) {
        Ok(file) => file,
        Err(error) => {
            set_io_errno(&error);
            return 0;
        }
    };
    let text = stream_text_mode(mode);
    let mode = [first, if mode.contains('+') { b'+' } else { 0 }, 0];
    let host = unsafe { libc::fdopen(native.as_raw_fd(), mode.as_ptr().cast()) };
    if host.is_null() {
        host_errno();
        return 0;
    }
    let _ = native.into_raw_fd(); // fdopen now owns the duplicate.
    let token = allocate_stream_token();
    STREAMS.lock().unwrap().push(DiskStream {
        token,
        descriptor: Some((fd, handle)),
        host: host as usize,
        text,
        text_eof: false,
        low_surrogate: None,
        pushed_wide: None,
    });
    token
}

pub unsafe extern "win64" fn fdopen(fd: i32, mode: *const u8) -> usize {
    if mode.is_null() {
        set_errno(22);
        return 0;
    }
    let mode = unsafe { CStr::from_ptr(mode.cast()) }.to_string_lossy();
    stream_from_descriptor(fd, &mode)
}

pub unsafe extern "win64" fn wfdopen(fd: i32, mode: *const u16) -> usize {
    let Some(mode) = (unsafe { mead_rt::wide_to_string(mode) }) else {
        set_errno(22);
        return 0;
    };
    stream_from_descriptor(fd, &mode)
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

pub extern "win64" fn tmpfile() -> usize {
    let host = unsafe { host_tmpfile() };
    if host.is_null() {
        host_errno();
        return 0;
    }
    let token = allocate_stream_token();
    STREAMS.lock().unwrap().push(DiskStream {
        descriptor: None,
        token,
        host: host as usize,
        text: false,
        text_eof: false,
        low_surrogate: None,
        pushed_wide: None,
    });
    token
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

pub unsafe extern "win64" fn freopen(path: *const u8, mode: *const u8, stream: usize) -> usize {
    if path.is_null() || mode.is_null() || stream == 0 {
        set_errno(22);
        return 0;
    }
    let _access = FileAccess::new(stream);
    let standard = standard_index(stream);
    let closed = close(stream);
    if closed.is_none() && standard.is_none() {
        set_errno(9);
        return 0;
    }
    let opened = unsafe { fopen(path, mode) };
    if opened == 0 {
        return 0;
    }
    if with_disk_stream(opened, |file| file.token = stream).is_none() {
        with_unicode(opened, |file| file.token = stream);
    }
    stream
}

pub unsafe extern "win64" fn freopen_s(
    output: *mut usize, path: *const u8, mode: *const u8, stream: usize,
) -> i32 {
    if output.is_null() {
        set_errno(22);
        return 22;
    }
    let opened = unsafe { freopen(path, mode, stream) };
    unsafe { output.write_unaligned(opened) };
    if opened == 0 {
        unsafe { (_errno() as *const i32).read() }
    } else {
        0
    }
}

#[test]
fn freopen_preserves_the_stream_token_and_replaces_its_backing_file() {
    let stream = tmpfile();
    assert_ne!(stream, 0);
    let path = std::env::temp_dir().join(format!("mead-freopen-{}", std::process::id()));
    let path_c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let mut reopened = 0;
    assert_eq!(unsafe {
        freopen_s(&mut reopened, path_c.as_ptr().cast(), c"wb".as_ptr().cast(), stream)
    }, 0);
    assert_eq!(reopened, stream);
    assert_eq!(write_text(stream, b"redirected"), Some(10));
    assert_eq!(close(stream), Some(0));
    assert_eq!(std::fs::read(&path).unwrap(), b"redirected");
    std::fs::remove_file(path).unwrap();
}

pub unsafe extern "win64" fn wfopen_s(
    output: *mut usize, path: *const u16, mode: *const u16,
) -> i32 {
    if output.is_null() {
        set_errno(22);
        return 22;
    }
    unsafe { output.write_unaligned(0) };
    if path.is_null() || mode.is_null() {
        set_errno(22);
        return 22;
    }
    let stream = unsafe { super::_wfopen(path, mode) };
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
    let _access = FileAccess::new(stream);
    if let Some(index) = standard_index(stream).filter(|&index| is_console_stream(stream, index)) {
        return Some(op(unsafe { [stdin, stdout, stderr][index] }));
    }
    with_disk_stream(stream, |disk| op(disk.host()))
}

fn with_disk_stream<T>(stream: usize, op: impl FnOnce(&mut DiskStream) -> T) -> Option<T> {
    let _access = FileAccess::new(stream);
    STREAMS.lock().unwrap().iter_mut().find(|disk| disk.token == stream).map(op)
}

pub extern "win64" fn fileno(stream: usize) -> i32 {
    use std::os::fd::{FromRawFd, OwnedFd};
    let _access = FileAccess::new(stream);
    if let Some(index) = standard_index(stream).filter(|&index| is_console_stream(stream, index)) {
        return index as i32;
    }
    if let Some(fd) = with_unicode(stream, |file| file.fd) {
        return fd;
    }
    with_disk_stream(stream, |disk| {
        if let Some((fd, _)) = disk.descriptor {
            return fd;
        }
        if unsafe { host_flush(disk.host()) } != 0 {
            host_errno();
            return -1;
        }
        let native = unsafe { libc::fileno(disk.host().cast()) };
        let duplicate = unsafe { libc::fcntl(native, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            host_errno();
            return -1;
        }
        let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let handle = match crate::storage::receive_disk_file(duplicate, 0) {
            Ok(handle) => handle,
            Err(error) => {
                set_io_errno(&error);
                return -1;
            }
        };
        let fd = crate::ucrt::open_osfhandle(handle, if disk.text { 0x4000 } else { 0x8000 });
        if fd < 0 {
            crate::storage::CloseHandle(handle);
            return fd;
        }
        disk.descriptor = Some((fd, handle));
        fd
    }).unwrap_or_else(|| {
        set_errno(9);
        -1
    })
}

#[test]
fn fdopen_preserves_offset_and_closes_the_original_descriptor() {
    let path = std::env::temp_dir().join(format!("mead-fdopen-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new().create_new(true).write(true).open(&path).unwrap();
    std::io::Write::write_all(&mut file, b"skiptext\r\n").unwrap();
    drop(file);
    let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let fd = unsafe { crate::ucrt::open_fd(name.as_ptr().cast(), 0x8000, 0) };
    std::fs::remove_file(path).unwrap();
    assert!(fd >= 0);
    assert_eq!(unsafe { fdopen(fd, c"w".as_ptr().cast()) }, 0);
    assert_eq!(crate::ucrt::seek_fd64(fd, 4, 0), 4);
    let stream = unsafe { fdopen(fd, c"rt".as_ptr().cast()) };
    assert_ne!(stream, 0);
    assert_eq!(fileno(stream), fd);
    let actual: Vec<_> = std::iter::from_fn(|| {
        let ch = fgetc(stream);
        (ch >= 0).then_some(ch as u8)
    }).collect();
    assert_eq!(actual, b"text\n");
    assert_eq!(close(stream), Some(0));
    assert_eq!(crate::ucrt::get_osfhandle(fd), usize::MAX);
}

#[test]
fn stream_descriptor_is_stable_and_closed_with_the_stream() {
    let stream = tmpfile();
    assert_ne!(stream, 0);
    assert_eq!(write_text(stream, b"mead"), Some(4));
    assert_eq!(fseek(stream, 0, 0), 0);
    let fd = fileno(stream);
    assert!(fd >= 3);
    assert_eq!(fileno(stream), fd);
    let mut bytes = [0u8; 4];
    assert_eq!(unsafe { crate::ucrt::read_fd(fd, bytes.as_mut_ptr(), 4) }, 4);
    assert_eq!(&bytes, b"mead");
    assert_eq!(close(stream), Some(0));
    assert_eq!(crate::ucrt::get_osfhandle(fd), usize::MAX);
}

pub(super) fn close(stream: usize) -> Option<i32> {
    let _access = FileAccess::new(stream);
    if let Some(index) = standard_index(stream) {
        if !CLOSED_STANDARD_STREAMS[index].swap(true, std::sync::atomic::Ordering::Relaxed) {
            return Some(unsafe { host_flush([stdin, stdout, stderr][index]) });
        }
    }
    let unicode = {
        let mut streams = UNICODE_STREAMS.lock().unwrap();
        streams.iter().position(|file| file.token == stream).map(|index| streams.swap_remove(index))
    };
    if let Some(mut file) = unicode {
        let status = crate::ucrt::close_fd(file.fd);
        return Some(if status == 0 && file.high_surrogate.is_some() {
            file.encoding_error()
        } else {
            status
        });
    }
    let mut streams = STREAMS.lock().unwrap();
    let index = streams.iter().position(|disk| disk.token == stream)?;
    let disk = streams.swap_remove(index);
    drop(streams);
    let result = unsafe { host_close(disk.host()) };
    if let Some((fd, handle)) = disk.descriptor {
        crate::ucrt::close_stream_descriptor(fd, handle);
    }
    Some(result)
}

fn open_stream_tokens() -> Vec<usize> {
    let mut streams: Vec<_> = STREAMS.lock().unwrap().iter().map(|file| file.token).collect();
    streams.extend(UNICODE_STREAMS.lock().unwrap().iter().map(|file| file.token));
    streams
}

pub extern "win64" fn fcloseall() -> i32 {
    open_stream_tokens()
        .into_iter()
        .filter(|&stream| standard_index(stream).is_none() && close(stream) == Some(0))
        .count() as i32
}

pub extern "win64" fn flushall() -> i32 {
    let mut streams = open_stream_tokens();
    streams.extend(super::std_files().into_iter().enumerate().filter_map(|(index, stream)| {
        is_console_stream(stream, index).then_some(stream)
    }));
    streams.into_iter().filter(|&stream| flush(stream).is_some()).count() as i32
}

pub extern "win64" fn setbuf(stream: usize, buffer: *mut u8) {
    let mode = if buffer.is_null() { libc::_IONBF } else { libc::_IOFBF };
    match with_stream(stream, |file| unsafe { libc::setvbuf(file.cast(), buffer.cast(), mode, 512) }) {
        Some(0) => {}
        Some(_) => host_errno(),
        None => set_errno(22),
    }
}

pub(super) fn eof(stream: usize) -> Option<i32> {
    if let Some(result) = with_unicode(stream, |file| i32::from(file.eof)) {
        return Some(result);
    }
    with_disk_stream(stream, |disk| {
        if disk.text_eof { 1 } else { unsafe { host_eof(disk.host()) } }
    }).or_else(|| with_stream(stream, |s| unsafe { host_eof(s) }))
}

pub(super) fn error(stream: usize) -> Option<i32> {
    if let Some(result) = with_unicode(stream, |file| i32::from(file.error)) {
        return Some(result);
    }
    with_stream(stream, |s| unsafe { host_error(s) })
}

pub extern "win64" fn clearerr_s(stream: usize) -> i32 {
    if with_unicode(stream, |file| {
        file.eof = false;
        file.error = false;
        crate::ucrt::clear_descriptor_eof(file.fd);
    }).is_some() {
        return 0;
    }
    if with_disk_stream(stream, |file| {
        file.text_eof = false;
        unsafe { host_clearerr(file.host()) };
    }).is_some() || with_stream(stream, |host| unsafe { host_clearerr(host) }).is_some() {
        return 0;
    }
    set_errno(22);
    22
}

pub extern "win64" fn clearerr(stream: usize) {
    clearerr_s(stream);
}

pub extern "win64" fn rewind(stream: usize) {
    fseeki64(stream, 0, 0);
    clearerr(stream);
}

pub(super) fn flush(stream: usize) -> Option<i32> {
    if let Some(result) = with_unicode(stream, |file| {
        if file.high_surrogate.is_some() {
            file.encoding_error()
        } else {
            crate::ucrt::commit_fd(file.fd)
        }
    }) {
        return Some(result);
    }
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
    if let Some(result) = with_disk_stream(stream, |disk| {
        if !disk.text {
            return unsafe { host_gets(buf.cast(), size, disk.host()).cast() };
        }
        let mut count = 0;
        while count < size as usize - 1 {
            let ch = disk.read_char();
            if ch < 0 {
                if count == 0 {
                    return std::ptr::null_mut();
                }
                break;
            }
            unsafe { buf.add(count).write(ch as u8) };
            count += 1;
            if ch == i32::from(b'\n') {
                break;
            }
        }
        unsafe { buf.add(count).write(0) };
        buf
    }) {
        return result;
    }
    with_stream(stream, |s| unsafe { host_gets(buf.cast(), size, s).cast() })
        .unwrap_or(std::ptr::null_mut())
}

pub unsafe extern "win64" fn gets_legacy(output: *mut u8) -> *mut u8 {
    if output.is_null() {
        set_errno(22);
        return std::ptr::null_mut();
    }
    let input = super::std_files()[0];
    let _access = FileAccess::new(input);
    let mut length = 0;
    loop {
        match fgetc(input) {
            -1 if length == 0 => return std::ptr::null_mut(),
            -1 | 10 => break,
            13 => {}
            byte => {
                unsafe { output.add(length).write(byte as u8) };
                length += 1;
            }
        }
    }
    unsafe { output.add(length).write(0) };
    output
}

pub extern "win64" fn putchar(ch: i32) -> i32 {
    fputc(ch, super::std_files()[1])
}

pub unsafe extern "win64" fn puts(text: *const u8) -> i32 {
    let output = super::std_files()[1];
    let _access = FileAccess::new(output);
    if unsafe { fputs(text, output) } < 0 || fputc(i32::from(b'\n'), output) < 0 {
        -1
    } else {
        0
    }
}

pub extern "win64" fn getchar() -> i32 {
    fgetc(super::std_files()[0])
}

pub extern "win64" fn fgetc(stream: usize) -> i32 {
    with_disk_stream(stream, DiskStream::read_char)
        .or_else(|| with_stream(stream, |s| unsafe { host_getc(s) })).unwrap_or(-1)
}

pub unsafe extern "win64" fn fread(
    buf: *mut u8,
    size: usize,
    count: usize,
    stream: usize,
) -> usize {
    let Some(length) = size.checked_mul(count).filter(|&length| length != 0 && length <= isize::MAX as usize) else {
        return 0;
    };
    if buf.is_null() {
        set_errno(22);
        return 0;
    }
    if let Some(bytes) = with_unicode(stream, |file| file.read(buf, length)) {
        return bytes / size;
    }
    if let Some(result) = with_disk_stream(stream, |disk| {
        if !disk.text {
            return unsafe { host_read(buf.cast(), size, count, disk.host()) };
        }
        let mut read = 0;
        while read < length {
            let ch = disk.read_char();
            if ch < 0 {
                break;
            }
            unsafe { buf.add(read).write(ch as u8) };
            read += 1;
        }
        read / size
    }) {
        return result;
    }
    with_stream(stream, |s| unsafe { host_read(buf.cast(), size, count, s) }).unwrap_or(0)
}

pub unsafe extern "win64" fn fwrite(
    buf: *const u8,
    size: usize,
    count: usize,
    stream: usize,
) -> usize {
    let Some(length) = size.checked_mul(count).filter(|&length| length != 0 && length <= isize::MAX as usize) else {
        return 0;
    };
    if buf.is_null() {
        set_errno(22);
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buf, length) };
    with_unicode(stream, |file| file.write(bytes))
        .or_else(|| write_stream(stream, bytes)).unwrap_or(0) / size
}

fn write_stream(stream: usize, bytes: &[u8]) -> Option<usize> {
    with_disk_stream(stream, |disk| disk.write_bytes(bytes)).or_else(|| {
        with_stream(stream, |s| unsafe { host_write(bytes.as_ptr().cast(), 1, bytes.len(), s) })
    })
}

pub(crate) fn write_text(stream: usize, text: &[u8]) -> Option<i32> {
    write_stream(stream, text).map(|written| {
        if written == text.len() { written as i32 } else { -1 }
    })
}

pub extern "win64" fn fseeki64(stream: usize, offset: i64, origin: i32) -> i32 {
    if let Some(result) = with_unicode(stream, |file| {
        if file.high_surrogate.is_some() {
            return file.encoding_error();
        }
        let position = crate::ucrt::seek_fd64(file.fd, offset, origin as u32);
        if position < 0 {
            return -1;
        }
        file.eof = false;
        file.pushed_wide = None;
        0
    }) {
        return result;
    }
    with_disk_stream(stream, |disk| {
        let status = unsafe { host_seek(disk.host(), offset, origin) };
        if status == 0 {
            disk.text_eof = false;
            disk.low_surrogate = None;
            disk.pushed_wide = None;
        }
        status
    }).or_else(|| with_stream(stream, |s| unsafe { host_seek(s, offset, origin) })).unwrap_or(-1)
}

pub extern "win64" fn ftelli64(stream: usize) -> i64 {
    if let Some(position) = with_unicode(stream, |file| crate::ucrt::tell_fd64(file.fd)) {
        return position;
    }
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

pub unsafe extern "win64" fn fgetpos(stream: usize, position: *mut i64) -> i32 {
    if stream == 0 || position.is_null() {
        set_errno(22);
        return -1;
    }
    let offset = ftelli64(stream);
    if offset < 0 {
        return -1;
    }
    unsafe { position.write_unaligned(offset) };
    0
}

pub unsafe extern "win64" fn fsetpos(stream: usize, position: *const i64) -> i32 {
    if stream == 0 || position.is_null() {
        set_errno(22);
        return -1;
    }
    fseeki64(stream, unsafe { position.read_unaligned() }, 0)
}

fn current_guest_directory() -> Option<String> {
    crate::storage::drives::current().or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|path| crate::storage::dos_path(&path))
    })
}

pub unsafe extern "win64" fn getcwd(buffer: *mut u8, size: i32) -> *mut u8 {
    let Some(path) = current_guest_directory() else {
        set_errno(2);
        return std::ptr::null_mut();
    };
    unsafe { write_narrow_directory(&path, buffer, size) }
}

pub unsafe extern "win64" fn getdcwd(drive: i32, buffer: *mut u8, size: i32) -> *mut u8 {
    if drive == 0 || drive == getdrive() {
        return unsafe { getcwd(buffer, size) };
    }
    let directory = (1..=26).contains(&drive)
        .then(|| crate::storage::drives::current_on_drive(b'A' + (drive - 1) as u8))
        .flatten();
    let Some(path) = directory else {
        set_errno(13); // EACCES
        return std::ptr::null_mut();
    };
    unsafe { write_narrow_directory(&path, buffer, size) }
}

unsafe fn write_narrow_directory(path: &str, buffer: *mut u8, size: i32) -> *mut u8 {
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

pub unsafe extern "win64" fn wgetcwd(buffer: *mut u16, size: i32) -> *mut u16 {
    let Some(path) = current_guest_directory() else {
        set_errno(2);
        return std::ptr::null_mut();
    };
    unsafe { copy_wide_directory(&path, buffer, size) }
}

pub unsafe extern "win64" fn wgetdcwd(drive: i32, buffer: *mut u16, size: i32) -> *mut u16 {
    if !(0..=26).contains(&drive) || size <= 0 {
        crate::ucrt::invalid_parameter_noinfo();
        set_errno(22);
        return std::ptr::null_mut();
    }
    if drive == 0 {
        return unsafe { wgetcwd(buffer, size) };
    }
    let letter = b'A' + (drive as u8 - 1);
    let Some(path) = crate::storage::drives::current_on_drive(letter) else {
        crate::ucrt::invalid_parameter_noinfo();
        set_errno(13);
        return std::ptr::null_mut();
    };
    unsafe { copy_wide_directory(&path, buffer, size) }
}

unsafe fn copy_wide_directory(path: &str, buffer: *mut u16, size: i32) -> *mut u16 {
    let units: Vec<_> = path.encode_utf16().chain([0]).collect();
    let buffer = if buffer.is_null() {
        let capacity = units.len().max(size.max(0) as usize);
        unsafe { super::malloc(capacity * size_of::<u16>()) }.cast()
    } else if size < 0 || (size as usize) < units.len() {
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
    } else if with_unicode(stream, |_| ()).is_some() || with_stream(stream, |_| ()).is_some() {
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
    let byte = ch as u8;
    if write_stream(stream, &[byte]) == Some(1) { i32::from(byte) } else { -1 }
}

pub unsafe extern "win64" fn fputs(text: *const u8, stream: usize) -> i32 {
    if text.is_null() {
        return -1;
    }
    write_text(stream, unsafe { CStr::from_ptr(text.cast()).to_bytes() }).unwrap_or(-1)
}

pub extern "win64" fn ungetc(ch: i32, stream: usize) -> i32 {
    with_disk_stream(stream, |disk| {
        let result = unsafe { host_ungetc(ch, disk.host()) };
        if result >= 0 {
            disk.text_eof = false;
        }
        result
    }).or_else(|| with_stream(stream, |s| unsafe { host_ungetc(ch, s) })).unwrap_or(-1)
}

pub extern "win64" fn ungetwc(unit: u16, stream: usize) -> u16 {
    const WEOF: u16 = 0xffff;
    if unit == WEOF {
        return WEOF;
    }
    if let Some(result) = with_unicode(stream, |file| {
        if file.pushed_wide.is_some() {
            return WEOF;
        }
        file.pushed_wide = Some(unit);
        file.eof = false;
        crate::ucrt::clear_descriptor_eof(file.fd);
        unit
    }) {
        return result;
    }
    if let Some(result) = with_disk_stream(stream, |file| {
        if file.pushed_wide.is_some() {
            return WEOF;
        }
        file.pushed_wide = Some(unit);
        file.text_eof = false;
        unsafe { host_clearerr(file.host()) };
        unit
    }) {
        return result;
    }
    if is_console_stream(stream, 0) {
        super::push_console_wide_char(unit);
        return unit;
    }
    set_errno(22);
    WEOF
}

#[repr(C)]
struct Stat<Size> {
    dev: i32,
    ino: u16,
    mode: u16,
    nlink: i16,
    uid: i16,
    gid: i16,
    rdev: i32,
    size: Size,
    atime: i64,
    mtime: i64,
    ctime: i64,
}

fn drive_number(path: &str) -> Option<i32> {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    match path.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => {
            Some(i32::from(drive.to_ascii_uppercase() - b'A') + 1)
        }
        _ => None,
    }
}

pub extern "win64" fn getdrive() -> i32 {
    crate::storage::current_guest_directory()
        .as_deref()
        .and_then(drive_number)
        .unwrap_or(3)
}

unsafe fn write_stat<Size: TryFrom<u64>>(path: Option<String>, output: *mut u8) -> i32 {
    let Some(path) = path.filter(|_| !output.is_null()) else {
        set_errno(22);
        return -1;
    };
    let metadata = match crate::storage::host_path(&path).and_then(std::fs::metadata) {
        Ok(metadata) => metadata,
        Err(error) => {
            set_io_errno(&error);
            return -1;
        }
    };
    unsafe { write_metadata_stat::<Size>(&metadata, &path, output) }
}

unsafe fn write_metadata_stat<Size: TryFrom<u64>>(
    metadata: &std::fs::Metadata, path: &str, output: *mut u8,
) -> i32 {
    use std::os::unix::fs::MetadataExt;
    let Ok(size) = Size::try_from(if metadata.is_dir() { 0 } else { metadata.len() }) else {
        set_errno(132); // EOVERFLOW
        return -1;
    };
    let kind = if metadata.is_dir() { 0x4000 } else { 0x8000 };
    let drive = drive_number(path).unwrap_or_else(|| getdrive()) - 1;
    let value = Stat {
        dev: drive,
        ino: 0,
        mode: kind | (metadata.mode() as u16 & 0o777),
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: drive,
        size,
        atime: metadata.atime(),
        mtime: metadata.mtime(),
        ctime: metadata.ctime(),
    };
    unsafe { output.cast::<Stat<Size>>().write_unaligned(value) };
    0
}

unsafe fn narrow_path(path: *const u8) -> Option<String> {
    (!path.is_null()).then(|| unsafe { CStr::from_ptr(path.cast()) }.to_string_lossy().into_owned())
}

pub unsafe extern "win64" fn stat64i32(path: *const u8, output: *mut u8) -> i32 {
    unsafe { write_stat::<i32>(narrow_path(path), output) }
}

pub unsafe extern "win64" fn stat64(path: *const u8, output: *mut u8) -> i32 {
    unsafe { write_stat::<i64>(narrow_path(path), output) }
}

unsafe fn descriptor_stat<Size: TryFrom<u64>>(fd: i32, output: *mut u8) -> i32 {
    if output.is_null() {
        set_errno(22);
        return -1;
    }
    let handle = crate::ucrt::get_osfhandle(fd);
    if handle == usize::MAX {
        return -1;
    }
    match crate::storage::GetFileType(handle) {
        1 => match crate::storage::crt_disk_metadata(handle) {
            Ok((metadata, path)) => unsafe { write_metadata_stat::<Size>(&metadata, &path, output) },
            Err(error) => {
                set_io_errno(&error);
                -1
            }
        },
        kind @ (2 | 3) => {
            let Ok(size) = Size::try_from(0) else { return -1 };
            let value = Stat {
                dev: fd, ino: 0, mode: if kind == 2 { 0x2000 } else { 0x1000 },
                nlink: 1, uid: 0, gid: 0, rdev: fd, size, atime: 0, mtime: 0, ctime: 0,
            };
            unsafe { output.cast::<Stat<Size>>().write_unaligned(value) };
            0
        }
        _ => {
            set_errno(9);
            -1
        }
    }
}

pub unsafe extern "win64" fn fstat64(fd: i32, output: *mut u8) -> i32 {
    unsafe { descriptor_stat::<i64>(fd, output) }
}

pub unsafe extern "win64" fn fstat64i32(fd: i32, output: *mut u8) -> i32 {
    unsafe { descriptor_stat::<i32>(fd, output) }
}

pub unsafe extern "win64" fn wstat64(path: *const u16, output: *mut u8) -> i32 {
    unsafe { write_stat::<i64>(mead_rt::wide_to_string(path), output) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tempnam_prefers_tmp_and_leaves_the_name_uncreated() {
        let tmp = std::env::temp_dir().join(format!("mead-tempnam-{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        let alternate = std::env::temp_dir();
        let name = |prefix| temporary_name(tmp.to_str(), alternate.to_str(), prefix).unwrap();
        let first = crate::storage::host_path(&name("ffmpeg")).unwrap();
        let second = crate::storage::host_path(&name("ffmpeg")).unwrap();
        assert_eq!(first.parent(), Some(tmp.as_path()));
        assert_ne!(first, second);
        assert!(first.file_name().unwrap().to_str().unwrap().starts_with("ffmpeg"));
        assert!(first.extension().is_none());
        assert!(!first.exists());
        assert!(!second.exists());
        std::fs::remove_dir(tmp).unwrap();
    }

    #[test]
    fn archive_time_exports_update_file_timestamps() {
        use std::os::unix::fs::MetadataExt;
        let path = std::env::temp_dir().join(format!("mead-utime-{}", std::process::id()));
        std::fs::OpenOptions::new().create_new(true).write(true).open(&path).unwrap();
        let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let timestamps = [1_700_000_000, 1_700_004_000];
        let result = unsafe { utime64(name.as_ptr().cast(), &timestamps) };
        let metadata = std::fs::metadata(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(result, 0);
        assert_eq!([metadata.atime(), metadata.mtime()], timestamps);
    }

    #[test]
    fn shared_open_stat_uses_open_descriptor_after_name_changes() {
        let path = std::env::temp_dir().join(format!("mead-fstat-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
        std::io::Write::write_all(&mut file, b"archive").unwrap();
        drop(file);
        let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let mut fd = 0;
        assert_eq!(unsafe { crate::ucrt::sopen_s(&mut fd, name.as_ptr().cast(), 0x8000, 0, 0) }, 22);
        assert_eq!(fd, -1);
        assert_eq!(unsafe { crate::ucrt::sopen_s(&mut fd, name.as_ptr().cast(), 0x8000, 0x40, 0) }, 0);
        std::fs::remove_file(&path).unwrap();
        let mut stat = [0u8; 56];
        assert_eq!(unsafe { fstat64(fd, stat.as_mut_ptr()) }, 0);
        assert_eq!(i64::from_le_bytes(stat[24..32].try_into().unwrap()), 7);
        assert_eq!(crate::ucrt::close_fd(fd), 0);
        assert_eq!(unsafe { fstat64(fd, stat.as_mut_ptr()) }, -1);
    }

    #[test]
    fn reentrant_file_lock_blocks_other_threads_until_final_unlock() {
        use std::{sync::mpsc, time::Duration};
        let stream = usize::MAX;
        lock_file(stream);
        lock_file(stream);
        let (entered, entered_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _access = FileAccess::new(stream);
            entered.send(()).unwrap();
        });
        unlock_file(stream);
        assert_eq!(entered_rx.recv_timeout(Duration::from_millis(30)), Err(mpsc::RecvTimeoutError::Timeout));
        unlock_file(stream);
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn stat64_preserves_sizes_above_the_32_bit_limit() {
        let path = std::env::temp_dir().join(format!("mead-stat64-{}", std::process::id()));
        let size = 5 * 1024 * 1024 * 1024;
        std::fs::File::create(&path).unwrap().set_len(size).unwrap();
        let wide: Vec<_> = path.to_str().unwrap().encode_utf16().chain([0]).collect();
        let mut output = std::mem::MaybeUninit::<Stat<i64>>::uninit();
        assert_eq!(unsafe { wstat64(wide.as_ptr(), output.as_mut_ptr().cast()) }, 0);
        assert_eq!(unsafe { output.assume_init() }.size, size as i64);
        assert_eq!(std::mem::offset_of!(Stat<i64>, size), 24);
        assert_eq!(std::mem::offset_of!(Stat<i32>, size), 20);
        assert_eq!(unsafe { wunlink(wide.as_ptr()) }, 0);
        assert!(!path.exists());
    }

    #[test]
    fn wide_pushback_clears_eof_and_seek_discards_it() {
        let stream = tmpfile();
        assert_ne!(stream, 0);
        assert_eq!(get_disk_wide_char(stream), Some(0xffff));
        assert_eq!(eof(stream), Some(1));
        assert_eq!(ungetwc(0x03a9, stream), 0x03a9);
        assert_eq!(eof(stream), Some(0));
        assert_eq!(get_disk_wide_char(stream), Some(0x03a9));
        assert_eq!(ungetwc(0x03a9, stream), 0x03a9);
        assert_eq!(fseeki64(stream, 0, 0), 0);
        assert_eq!(get_disk_wide_char(stream), Some(0xffff));
        assert_eq!(close(stream), Some(0));
    }

    #[test]
    fn stream_positions_round_trip_beyond_the_32_bit_limit() {
        let stream = tmpfile();
        assert_ne!(stream, 0);
        let offset = 5_i64 << 30;
        let mut position = 0;
        assert_eq!(fseeki64(stream, offset, 0), 0);
        assert_eq!(unsafe { fgetpos(stream, &mut position) }, 0);
        assert_eq!(position, offset);
        assert_eq!(fseeki64(stream, 0, 0), 0);
        assert_eq!(unsafe { fsetpos(stream, &position) }, 0);
        assert_eq!(ftelli64(stream), offset);
        assert_eq!(fputc(0x1a, stream), 0x1a);
        assert_eq!(unsafe { fsetpos(stream, &position) }, 0);
        assert_eq!(fgetc(stream), 0x1a);
        assert_eq!(close(stream), Some(0));
    }

    #[test]
    fn wide_line_io_uses_the_streams_encoding() {
        let path = std::env::temp_dir().join(format!("mead-crt-wide-line-{}", std::process::id()));
        let line: Vec<_> = "é😀\n".encode_utf16().chain([0]).collect();
        for (write_mode, read_mode) in [("wt", "rt"), ("wb", "rb"), ("w, ccs=UTF-8", "r, ccs=UTF-8")] {
            let stream = open(path.to_str().unwrap(), write_mode);
            assert_ne!(stream, 0);
            assert_eq!(unsafe { fputws(line.as_ptr(), stream) }, 0);
            assert_eq!(close(stream), Some(0));
            let stream = open(path.to_str().unwrap(), read_mode);
            assert_ne!(stream, 0);
            let mut buffer = [0xffff; 8];
            assert_eq!(unsafe { fgetws(buffer.as_mut_ptr(), buffer.len() as i32, stream) }, buffer.as_mut_ptr());
            assert_eq!(&buffer[..line.len()], line);
            assert!(unsafe { fgetws(buffer.as_mut_ptr(), buffer.len() as i32, stream) }.is_null());
            assert_eq!(close(stream), Some(0));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn utf8_stream_buffers_split_surrogate_pairs() {
        let path = std::env::temp_dir().join(format!("mead-crt-surrogate-stream-{}", std::process::id()));
        let stream = open(path.to_str().unwrap(), "w, ccs=UTF-8");
        assert_ne!(stream, 0);
        assert_eq!(fputwc(0xd83d, stream), 0xd83d);
        assert_eq!(flush(stream), Some(-1));
        assert_eq!(error(stream), Some(1));
        assert_eq!(clearerr_s(stream), 0);
        assert_eq!(error(stream), Some(0));
        assert_eq!(fputwc(0xde00, stream), 0xde00);
        assert_eq!(flush(stream), Some(0));
        assert_eq!(close(stream), Some(0));
        assert_eq!(std::fs::read(&path).unwrap(), "\u{feff}😀".as_bytes());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unicode_fopen_reuses_descriptor_bom_and_translation() {
        let path = std::env::temp_dir().join(format!("mead-crt-unicode-stream-{}", std::process::id()));
        let path_text = path.to_str().unwrap();
        let stream = open(path_text, "w, ccs=UTF-8");
        assert_ne!(stream, 0);
        let text: Vec<u8> = "é😀\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(unsafe { fwrite(text.as_ptr(), 2, text.len() / 2, stream) }, text.len() / 2);
        assert_eq!(flush(stream), Some(0));
        assert_eq!(close(stream), Some(0));
        assert_eq!(std::fs::read(&path).unwrap(), "\u{feff}é😀\r\n".as_bytes());

        let stream = open(path_text, "r, ccs=UTF-16LE");
        assert_ne!(stream, 0);
        assert_eq!(ftelli64(stream), 3);
        assert_eq!(get_unicode_char(stream), Some(i32::from('é' as u16)));
        let mut out = [0u8; 12];
        assert_eq!(unsafe { fread(out.as_mut_ptr(), 2, out.len() / 2, stream) }, 3);
        assert_eq!(&out[..6], &text[2..]);
        assert_eq!(eof(stream), Some(1));
        assert_eq!(fseeki64(stream, 3, 0), 0);
        assert_eq!(eof(stream), Some(0));
        assert_eq!(close(stream), Some(0));
        assert_eq!(open(path_text, "r, ccs=UNKNOWN"), 0);
        std::fs::remove_file(path).unwrap();
    }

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

fn filesystem_result(success: i32) -> i32 {
    if success != 0 {
        return 0;
    }
    let error = mead_rt::guest_last_error();
    unsafe { super::__doserrno().write(error) };
    set_errno(match error {
        2 | 3 | 15 | 53 => 2, // ENOENT
        17 => 18, // EXDEV
        32 | 33 | 5 => 13, // EACCES
        80 | 183 => 17, // EEXIST
        112 => 28, // ENOSPC
        145 => 41, // ENOTEMPTY
        206 => 38, // ENAMETOOLONG
        267 => 20, // ENOTDIR
        _ => 22, // EINVAL
    });
    -1
}

pub unsafe extern "win64" fn unlink(path: *const u8) -> i32 {
    let Some(path) = (unsafe { narrow_path(path) }) else {
        set_errno(22);
        return -1;
    };
    let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
    unsafe { wunlink(wide.as_ptr()) }
}

pub unsafe extern "win64" fn wunlink(path: *const u16) -> i32 {
    if path.is_null() {
        set_errno(22);
        return -1;
    }
    filesystem_result(unsafe { crate::storage::DeleteFileW(path) })
}

pub unsafe extern "win64" fn chdir(path: *const u8) -> i32 {
    let path = unsafe { crate::storage::ansi_path(path) };
    unsafe { wchdir(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

pub unsafe extern "win64" fn wchdir(path: *const u16) -> i32 {
    filesystem_result(unsafe { crate::storage::SetCurrentDirectoryW(path) })
}

pub unsafe extern "win64" fn rmdir(path: *const u8) -> i32 {
    let path = unsafe { crate::storage::ansi_path(path) };
    unsafe { wrmdir(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

pub unsafe extern "win64" fn wrmdir(path: *const u16) -> i32 {
    filesystem_result(unsafe { crate::storage::RemoveDirectoryW(path) })
}

pub unsafe extern "win64" fn wrename(from: *const u16, to: *const u16) -> i32 {
    filesystem_result(unsafe { crate::storage::MoveFileW(from, to) })
}

fn temporary_name(
    environment: Option<&str>, directory: Option<&str>, prefix: &str,
) -> Result<String, i32> {
    use std::sync::atomic::{AtomicU64, Ordering};

    if prefix.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        return Err(22);
    }
    let is_directory = |path: &str| {
        crate::storage::writable_host_path(path).is_ok_and(|host| host.is_dir())
    };
    let directory = if let Some(path) = environment.filter(|path| is_directory(path))
        .or_else(|| directory.filter(|path| is_directory(path)))
    {
        path.to_owned()
    } else if environment.is_some() && directory.is_some() {
        return Err(2);
    } else {
        crate::storage::current_guest_directory().filter(|path| is_directory(path)).ok_or(2)?
    };
    let separator = if directory.ends_with(['\\', '/']) { "" } else { "\\" };
    let pid = std::process::id();
    static NEXT_NAME: AtomicU64 = AtomicU64::new(0);
    for _ in 0..32_767 {
        let index = NEXT_NAME.fetch_add(1, Ordering::Relaxed);
        let candidate = format!("{directory}{separator}{prefix}{pid}-{index}");
        let host = crate::storage::writable_host_path(&candidate).map_err(|_| 13)?;
        match std::fs::symlink_metadata(host) {
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(error) => {
                set_io_errno(&error);
                return Err(unsafe { (_errno() as *const i32).read() });
            }
        }
    }
    Err(17)
}

fn temporary_name_for(directory: Option<String>, prefix: Option<String>) -> Option<String> {
    let tmp = crate::storage::lookup_guest_env("TMP");
    match temporary_name(tmp.as_deref(), directory.as_deref(), prefix.as_deref().unwrap_or("")) {
        Ok(name) => Some(name),
        Err(error) => {
            set_errno(error);
            None
        }
    }
}

pub unsafe extern "win64" fn mktemp(pattern: *mut u8) -> *mut u8 {
    if pattern.is_null() {
        set_errno(22);
        return std::ptr::null_mut();
    }
    let mut candidate = unsafe { CStr::from_ptr(pattern.cast()) }.to_bytes().to_vec();
    if !candidate.ends_with(b"XXXXXX") {
        set_errno(22);
        return std::ptr::null_mut();
    }
    let start = candidate.len() - 6;
    let digits = format!("{:05}", std::process::id() % 100_000);
    candidate[start + 1..].copy_from_slice(digits.as_bytes());
    for letter in b'a'..=b'z' {
        candidate[start] = letter;
        let guest_path = crate::kernel32::decode_code_page(&candidate, crate::kernel32::GetACP()).0;
        let host = match crate::storage::writable_host_path(&guest_path) {
            Ok(host) => host,
            Err(error) => {
                set_io_errno(&error);
                return std::ptr::null_mut();
            }
        };
        match std::fs::symlink_metadata(&host) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if host.parent().is_some_and(|parent| !parent.is_dir()) {
                    set_errno(2);
                    return std::ptr::null_mut();
                }
                unsafe { pattern.add(start).copy_from_nonoverlapping(candidate[start..].as_ptr(), 6) };
                return pattern;
            }
            Err(error) => {
                set_io_errno(&error);
                return std::ptr::null_mut();
            }
        }
    }
    set_errno(17); // EEXIST
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn tmpnam(output: *mut u8) -> *mut u8 {
    const L_TMPNAM: usize = 260;
    thread_local! {
        static NAME: std::cell::UnsafeCell<[u8; L_TMPNAM]> = const { std::cell::UnsafeCell::new([0; L_TMPNAM]) };
    }
    // Legacy MSVCRT uses a name rooted on the current drive.
    let name = match temporary_name(Some(r"\"), None, "s") {
        Ok(name) => name,
        Err(error) => {
            set_errno(error);
            return std::ptr::null_mut();
        }
    };
    let (bytes, _) = crate::kernel32::encode_code_page(&name, crate::kernel32::GetACP(), b'?');
    if bytes.len() >= L_TMPNAM {
        set_errno(34); // ERANGE
        return std::ptr::null_mut();
    }
    let output = if output.is_null() { NAME.with(|name| name.get().cast()) } else { output };
    unsafe {
        output.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        output.add(bytes.len()).write(0);
    }
    output
}

pub unsafe extern "win64" fn tempnam(directory: *const u8, prefix: *const u8) -> *mut u8 {
    let decode = |pointer: *const u8| {
        (!pointer.is_null()).then(|| {
            let bytes = unsafe { CStr::from_ptr(pointer.cast()) }.to_bytes();
            crate::kernel32::decode_code_page(bytes, crate::kernel32::GetOEMCP()).0.into_owned()
        })
    };
    let Some(name) = temporary_name_for(decode(directory), decode(prefix)) else {
        return std::ptr::null_mut();
    };
    let (mut bytes, _) = crate::kernel32::encode_code_page(&name, crate::kernel32::GetOEMCP(), b'?');
    bytes.push(0);
    let output = unsafe { super::malloc(bytes.len()) };
    if !output.is_null() {
        unsafe { output.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    }
    output
}

pub unsafe extern "win64" fn wtempnam(directory: *const u16, prefix: *const u16) -> *mut u16 {
    let Some(name) = temporary_name_for(
        unsafe { mead_rt::wide_to_string(directory) },
        unsafe { mead_rt::wide_to_string(prefix) },
    ) else {
        return std::ptr::null_mut();
    };
    let units: Vec<_> = name.encode_utf16().chain([0]).collect();
    let output = unsafe { super::malloc(units.len() * std::mem::size_of::<u16>()) }.cast::<u16>();
    if !output.is_null() {
        unsafe { output.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    }
    output
}

pub unsafe extern "win64" fn utime64(path: *const u8, times: *const [i64; 2]) -> i32 {
    let Some(path) = (unsafe { narrow_path(path) }) else {
        set_errno(22);
        return -1;
    };
    let path = match crate::storage::writable_host_path(&path) {
        Ok(path) => path,
        Err(error) => {
            set_io_errno(&error);
            return -1;
        }
    };
    let Ok(path) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        set_errno(22);
        return -1;
    };
    let timestamps = (!times.is_null()).then(|| unsafe { times.read_unaligned() }.map(|seconds| {
        libc::timespec { tv_sec: seconds, tv_nsec: 0 }
    }));
    let times = timestamps.as_ref().map_or(std::ptr::null(), |pair| pair.as_ptr());
    let result = unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times, 0) };
    if result != 0 {
        host_errno();
    }
    result
}

pub unsafe extern "win64" fn mkdir(path: *const u8) -> i32 {
    let path = unsafe { crate::storage::ansi_path(path) };
    wmkdir(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()))
}

pub extern "win64" fn wmkdir(path: *const u16) -> i32 {
    wide_filesystem(path, true, |path| std::fs::create_dir(path))
}

pub unsafe extern "win64" fn access(path: *const u8, mode: i32) -> i32 {
    let path = unsafe { crate::storage::ansi_path(path) };
    waccess(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), mode)
}

pub extern "win64" fn waccess(path: *const u16, mode: i32) -> i32 {
    if mode & !6 != 0 {
        set_errno(22);
        return -1;
    }
    let write = mode & 2 != 0;
    wide_filesystem(path, write, |path| {
        let metadata = std::fs::metadata(path)?;
        if write && crate::storage::file_attributes::for_path(path, &metadata) & 1 != 0 {
            Err(std::io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    })
}

pub unsafe extern "win64" fn chmod(path: *const u8, mode: i32) -> i32 {
    let path = unsafe { crate::storage::ansi_path(path) };
    wchmod(path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), mode)
}

pub extern "win64" fn wchmod(path: *const u16, mode: i32) -> i32 {
    const S_IWRITE: i32 = 0x80;
    const READONLY: u32 = 1;
    if path.is_null() {
        set_errno(22);
        return -1;
    }
    let attributes = unsafe { crate::storage::GetFileAttributesW(path) };
    if attributes == u32::MAX {
        return filesystem_result(0);
    }
    let updated = if mode & S_IWRITE != 0 {
        attributes & !READONLY
    } else {
        attributes | READONLY
    };
    if updated == attributes {
        return 0;
    }
    filesystem_result(unsafe { crate::storage::SetFileAttributesW(path, updated) })
}

#[test]
fn narrow_chmod_and_access_share_dos_file_attributes() {
    let directory = std::env::temp_dir().join(format!("mead-crt-access-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let file = directory.join("photo-é.jpg");
    std::fs::write(&file, b"metadata").unwrap();
    let name = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
    let folder = std::ffi::CString::new(directory.to_str().unwrap()).unwrap();
    let wide: Vec<_> = file.to_str().unwrap().encode_utf16().chain([0]).collect();
    unsafe {
        assert_eq!(crate::storage::SetFileAttributesW(wide.as_ptr(), 2), 1);
        assert_eq!(chmod(name.as_ptr().cast(), 0x100), 0);
        assert_eq!(crate::storage::GetFileAttributesW(wide.as_ptr()), 3);
        assert_eq!(access(name.as_ptr().cast(), 4), 0);
        assert_eq!(access(name.as_ptr().cast(), 2), -1);
        assert_eq!(chmod(name.as_ptr().cast(), 0x180), 0);
        assert_eq!(crate::storage::GetFileAttributesW(wide.as_ptr()), 2);
        assert_eq!(access(name.as_ptr().cast(), 6), 0);
        assert_eq!(rmdir(folder.as_ptr().cast()), -1);
        std::fs::remove_file(file).unwrap();
        assert_eq!(rmdir(folder.as_ptr().cast()), 0);
    }
}

#[test]
fn disk_stream_text_translation_preserves_binary_and_resets_eof_on_seek() {
    unsafe extern "C" {
        fn tmpfile() -> *mut c_void;
    }
    let host = unsafe { tmpfile() };
    assert!(!host.is_null());
    let token = mead_rt::arena().alloc_usize_array(3) as usize;
    STREAMS.lock().unwrap().push(DiskStream {
        descriptor: None,
        token,
        host: host as usize,
        text: true,
        text_eof: false,
        low_surrogate: None,
        pushed_wide: None,
    });
    let input = b"a\nb\x1ac";
    assert_eq!(unsafe { fwrite(input.as_ptr(), 1, input.len(), token) }, input.len());
    assert_eq!(fseeki64(token, 0, 0), 0);
    let mut buffer = [0; 8];
    assert_eq!(gets(buffer.as_mut_ptr(), buffer.len() as i32, token), buffer.as_mut_ptr());
    assert_eq!(&buffer[..3], b"a\n\0");
    assert_eq!(fgetc(token), i32::from(b'b'));
    assert_eq!(fgetc(token), -1);
    assert_eq!(eof(token), Some(1));
    clearerr(token);
    assert_eq!(eof(token), Some(0));
    assert_eq!(fgetc(token), i32::from(b'c'));
    assert_eq!(fgetc(token), -1);
    rewind(token);
    assert_eq!(eof(token), Some(0));
    assert_eq!(ftelli64(token), 0);
    with_disk_stream(token, |stream| stream.text = false);
    assert_eq!(unsafe { fread(buffer.as_mut_ptr(), 1, buffer.len(), token) }, 6);
    assert_eq!(&buffer[..6], b"a\r\nb\x1ac");
    assert_eq!(close(token), Some(0));
}
