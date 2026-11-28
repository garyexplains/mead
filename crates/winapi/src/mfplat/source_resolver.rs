//! IMFSourceResolver and local, read-only file byte streams.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU32, Ordering},
};

use super::{INVALID, POINTER, Unknown, async_result, topology_node::write_output};

mod handler;

const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const RESOLVER: u128 = 0xe3a648a8b19785bb4b61a497fbe5a32d;
const STREAM: u128 = 0x0d13d99366757591422f4bf7ad4c1b00;
const NOT_IMPLEMENTED: i32 = 0x80004001u32 as i32;
const UNSUPPORTED_SCHEME: i32 = 0xc00d36c3u32 as i32;
const UNSUPPORTED_TYPE: i32 = 0xc00d36c4u32 as i32;
const CANCELLED: i32 = 0xc00d36edu32 as i32;
const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
const SHUTDOWN: i32 = 0xc00d3e85u32 as i32;

#[repr(C)]
struct Object {
    vtable: *const usize,
    refs: AtomicU32,
}

#[repr(C)]
struct ByteStream {
    base: Object,
    inner: Mutex<StreamState>,
}

struct StreamState {
    file: Option<File>,
    pending: Option<Arc<()>>,
}

impl StreamState {
    fn take_read(&mut self, token: &Arc<()>) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| Arc::ptr_eq(pending, token))
        {
            self.pending = None;
            true
        } else {
            false
        }
    }
}

fn table<const N: usize>(methods: [*const (); N]) -> [usize; N] {
    methods.map(|method| method as usize)
}

fn resolver_table() -> &'static [usize; 10] {
    static TABLE: OnceLock<[usize; 10]> = OnceLock::new();
    TABLE.get_or_init(|| {
        table([
            query as *const (),
            add_ref as _,
            release_resolver as _,
            from_url as _,
            from_stream as _,
            begin_url as _,
            end_url as _,
            begin_stream as _,
            end_stream as _,
            cancel as _,
        ])
    })
}

fn stream_table() -> &'static [usize; 18] {
    static TABLE: OnceLock<[usize; 18]> = OnceLock::new();
    TABLE.get_or_init(|| {
        table([
            query as *const (),
            add_ref as _,
            release_stream as _,
            capabilities as _,
            length as _,
            set_length as _,
            position as _,
            set_position as _,
            eof as _,
            read as _,
            begin_read as _,
            end_read as _,
            write as _,
            begin_io as _,
            end_io as _,
            seek as _,
            flush as _,
            close as _,
        ])
    })
}

pub unsafe extern "win64" fn MFCreateSourceResolver(output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(
        output,
        Box::into_raw(Box::new(Object {
            vtable: resolver_table().as_ptr(),
            refs: AtomicU32::new(1),
        })) as usize,
    )
}

unsafe extern "win64" fn query(this: &Object, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if iid.is_null() {
        return POINTER;
    }
    let expected = if this.vtable == stream_table().as_ptr() {
        STREAM
    } else {
        RESOLVER
    };
    let iid = unsafe { iid.read_unaligned() };
    if iid != IUNKNOWN && iid != expected {
        return 0x80004002u32 as i32;
    }
    add_ref(this);
    write_output(output, this as *const Object as usize)
}

extern "win64" fn add_ref(this: &Object) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release_resolver(this: *mut Object) -> u32 {
    let refs = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if refs == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    refs
}

unsafe extern "win64" fn release_stream(this: *mut ByteStream) -> u32 {
    let refs = unsafe { (*this).base.refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if refs == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    refs
}

fn prepare(kind: *mut u32, object: *mut usize) -> Result<(), i32> {
    if kind.is_null() || object.is_null() {
        return Err(POINTER);
    }
    write_output(kind, 2); // MF_OBJECT_INVALID
    write_output(object, 0);
    Ok(())
}

fn io_error(error: std::io::Error) -> i32 {
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => 2,
        std::io::ErrorKind::PermissionDenied => 5,
        std::io::ErrorKind::InvalidInput => 87,
        _ => 31,
    };
    (0x80070000u32 | code) as i32
}

unsafe extern "win64" fn from_url(
    _: &Object,
    url: *const u16,
    flags: u32,
    properties: usize,
    kind: *mut u32,
    object: *mut usize,
) -> i32 {
    if let Err(error) = prepare(kind, object) {
        return error;
    }
    let Some(url) = (unsafe { mead_rt::wide_to_string(url) }) else {
        return POINTER;
    };
    if url.is_empty() || flags & 3 == 0 || flags & 3 == 3 {
        return INVALID;
    }
    let decoded;
    let path = if url
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:///"))
    {
        let Some(path) = decode_file_url(&url[8..]) else {
            return INVALID;
        };
        decoded = path;
        &decoded
    } else if url.contains("://") {
        return UNSUPPORTED_SCHEME;
    } else {
        &url
    };
    if flags & 0x20000 != 0 {
        return 0x80070005u32 as i32;
    }
    match crate::storage::host_path(path)
        .and_then(|path| {
            File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
        })
        .and_then(open_byte_stream)
    {
        Ok(pointer) if flags & 1 != 0 => {
            let pointer = Unknown(pointer);
            let url: Vec<_> = url.encode_utf16().chain([0]).collect();
            unsafe {
                handler::resolve(
                    pointer.0,
                    url.as_ptr(),
                    path,
                    flags,
                    properties,
                    kind,
                    object,
                )
            }
        }
        Ok(pointer) => {
            write_output(kind, 1); // MF_OBJECT_BYTESTREAM
            write_output(object, pointer)
        }
        Err(error) => io_error(error),
    }
}

pub(super) fn decode_file_url(path: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}

fn open_byte_stream(file: File) -> std::io::Result<usize> {
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(Box::into_raw(Box::new(ByteStream {
        base: Object {
            vtable: stream_table().as_ptr(),
            refs: AtomicU32::new(1),
        },
        inner: Mutex::new(StreamState {
            file: Some(file),
            pending: None,
        }),
    })) as usize)
}

unsafe extern "win64" fn from_stream(
    _: &Object,
    stream: usize,
    url: *const u16,
    flags: u32,
    properties: usize,
    kind: *mut u32,
    object: *mut usize,
) -> i32 {
    if let Err(error) = prepare(kind, object) {
        return error;
    }
    if stream == 0 {
        return POINTER;
    }
    match flags & 3 {
        1 => {
            let hint = unsafe { mead_rt::wide_to_string(url) }.unwrap_or_default();
            unsafe { handler::resolve(stream, url, &hint, flags, properties, kind, object) }
        }
        2 => {
            unsafe { Unknown::call_ref_method(stream, 1) };
            write_output(kind, 1);
            write_output(object, stream)
        }
        _ => INVALID,
    }
}

enum Source {
    Url(Vec<u16>),
    Stream(Unknown, Vec<u16>),
}

struct ResolveWork {
    resolver: usize,
    source: Source,
    flags: u32,
    properties: Option<Unknown>,
    result: Unknown,
}

unsafe extern "win64" fn resolve_worker(work: usize) -> u32 {
    let work = unsafe { Box::from_raw(work as *mut ResolveWork) };
    let resolver = unsafe { &*(work.resolver as *const Object) };
    let (mut kind, mut object) = (2, 0);
    let apartment = crate::ole::CoInitializeEx(std::ptr::null_mut(), 0);
    let properties = work.properties.as_ref().map_or(0, |value| value.0);
    let status = match &work.source {
        Source::Url(url) => unsafe {
            from_url(
                resolver,
                url.as_ptr(),
                work.flags,
                properties,
                &mut kind,
                &mut object,
            )
        },
        Source::Stream(stream, url) => unsafe {
            from_stream(
                resolver,
                stream.0,
                url.as_ptr(),
                work.flags,
                properties,
                &mut kind,
                &mut object,
            )
        },
    };
    let response = if status < 0 {
        Err(status)
    } else {
        Ok((kind, Unknown(object)))
    };
    let exit = unsafe {
        async_result::complete_resolution(work.result.0, response);
        async_result::invoke_worker(work.result.copy_pointer())
    };
    if apartment >= 0 {
        crate::ole::CoUninitialize();
    }
    exit
}

unsafe fn begin_resolve(
    this: &Object,
    source: Source,
    flags: u32,
    properties: usize,
    cookie: *mut usize,
    callback: usize,
    state: usize,
) -> i32 {
    if callback == 0 {
        return POINTER;
    }
    if super::STARTUPS.load(Ordering::Acquire) == 0 {
        return SHUTDOWN;
    }
    let resolver = this as *const Object as usize;
    let mut result = 0;
    let status =
        unsafe { async_result::MFCreateAsyncResult(resolver, callback, state, &mut result) };
    if status < 0 {
        return status;
    }
    unsafe { async_result::mark_resolution(result, matches!(source, Source::Url(_))) };
    let result = Unknown(result);
    let work = Box::into_raw(Box::new(ResolveWork {
        resolver,
        source,
        flags,
        properties: unsafe { Unknown::retain(properties) },
        result: Unknown(unsafe { result.copy_pointer() }),
    }));
    let worker = unsafe {
        crate::kernel32::CreateThread(
            std::ptr::null(),
            0,
            resolve_worker as *const () as usize,
            work as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if worker == 0 {
        let error = (mead_rt::guest_last_error() & 0xffff).max(1);
        drop(unsafe { Box::from_raw(work) });
        return (0x80070000 | error) as i32;
    }
    if !cookie.is_null() {
        write_output(cookie, unsafe { result.copy_pointer() });
    }
    crate::storage::CloseHandle(worker);
    0
}

unsafe extern "win64" fn begin_url(
    this: &Object,
    url: *const u16,
    flags: u32,
    properties: usize,
    cookie: *mut usize,
    callback: usize,
    state: usize,
) -> i32 {
    write_output(cookie, 0);
    let Some(url) = (unsafe { mead_rt::wide_to_string(url) }) else {
        return POINTER;
    };
    let url = url.encode_utf16().chain([0]).collect();
    unsafe {
        begin_resolve(
            this,
            Source::Url(url),
            flags,
            properties,
            cookie,
            callback,
            state,
        )
    }
}

unsafe extern "win64" fn begin_stream(
    this: &Object,
    stream: usize,
    url: *const u16,
    flags: u32,
    properties: usize,
    cookie: *mut usize,
    callback: usize,
    state: usize,
) -> i32 {
    write_output(cookie, 0);
    let Some(stream) = (unsafe { Unknown::retain(stream) }) else {
        return POINTER;
    };
    let url = unsafe { mead_rt::wide_to_string(url) }
        .unwrap_or_default()
        .encode_utf16()
        .chain([0])
        .collect();
    unsafe {
        begin_resolve(
            this,
            Source::Stream(stream, url),
            flags,
            properties,
            cookie,
            callback,
            state,
        )
    }
}

unsafe fn end_resolve(
    this: &Object,
    result: usize,
    kind: *mut u32,
    object: *mut usize,
    url: bool,
) -> i32 {
    if let Err(error) = prepare(kind, object) {
        return error;
    }
    match unsafe { async_result::finish_resolution(result, this as *const Object as usize, url) } {
        Ok((resolved_kind, resolved_object)) => {
            write_output(kind, resolved_kind);
            write_output(object, unsafe { resolved_object.copy_pointer() })
        }
        Err(status) => status,
    }
}

unsafe extern "win64" fn end_url(
    this: &Object,
    result: usize,
    kind: *mut u32,
    object: *mut usize,
) -> i32 {
    unsafe { end_resolve(this, result, kind, object, true) }
}
unsafe extern "win64" fn end_stream(
    this: &Object,
    result: usize,
    kind: *mut u32,
    object: *mut usize,
) -> i32 {
    unsafe { end_resolve(this, result, kind, object, false) }
}
unsafe extern "win64" fn cancel(this: &Object, cookie: usize) -> i32 {
    unsafe { async_result::cancel_resolution(cookie, this as *const Object as usize) }
        .err()
        .unwrap_or(0)
}

fn with_file(this: &ByteStream, action: impl FnOnce(&mut File) -> std::io::Result<i32>) -> i32 {
    let mut state = this.inner.lock().unwrap();
    let Some(file) = state.file.as_mut() else {
        return SHUTDOWN;
    };
    action(file).unwrap_or_else(io_error)
}

extern "win64" fn capabilities(this: &ByteStream, output: *mut u32) -> i32 {
    with_file(this, |_| Ok(write_output(output, 0x805)))
}
extern "win64" fn length(this: &ByteStream, output: *mut u64) -> i32 {
    with_file(this, |file| {
        Ok(write_output(output, file.metadata()?.len()))
    })
}
extern "win64" fn set_length(_: &ByteStream, _: u64) -> i32 {
    0x80070005u32 as i32
}
extern "win64" fn position(this: &ByteStream, output: *mut u64) -> i32 {
    with_file(this, |file| {
        Ok(write_output(output, file.stream_position()?))
    })
}
extern "win64" fn set_position(this: &ByteStream, offset: u64) -> i32 {
    with_file(this, |file| {
        file.seek(SeekFrom::Start(offset))?;
        Ok(0)
    })
}
extern "win64" fn eof(this: &ByteStream, output: *mut i32) -> i32 {
    with_file(this, |file| {
        Ok(write_output(
            output,
            i32::from(file.stream_position()? >= file.metadata()?.len()),
        ))
    })
}
unsafe extern "win64" fn read(this: &ByteStream, data: *mut u8, size: u32, count: *mut u32) -> i32 {
    if count.is_null() || (data.is_null() && size != 0) {
        return POINTER;
    }
    write_output(count, 0);
    with_file(this, |file| {
        let bytes = unsafe { read_bytes(file, data, size) }?;
        Ok(write_output(count, bytes))
    })
}

unsafe fn read_bytes(file: &mut File, data: *mut u8, size: u32) -> std::io::Result<u32> {
    if size == 0 {
        return Ok(0);
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(data, size as usize) };
    file.read(bytes).map(|count| count as u32)
}
extern "win64" fn write(_: &ByteStream, _: usize, _: u32, count: *mut u32) -> i32 {
    write_output(count, 0);
    0x80070005u32 as i32
}
struct ReadWork {
    stream: usize,
    buffer: usize,
    length: u32,
    result: Unknown,
    token: Arc<()>,
}

unsafe extern "win64" fn read_worker(work: usize) -> u32 {
    let work = unsafe { Box::from_raw(work as *mut ReadWork) };
    let stream = unsafe { &*(work.stream as *const ByteStream) };
    let (status, count) =
        match unsafe { run_read(stream, &work.token, work.buffer as *mut u8, work.length) } {
            Ok(count) => (0, count),
            Err(status) => (status, 0),
        };
    unsafe { async_result::complete_read(work.result.0, status, count) };
    // invoke_worker consumes one result reference.
    unsafe { async_result::invoke_worker(work.result.copy_pointer()) }
}

unsafe fn run_read(
    stream: &ByteStream,
    token: &Arc<()>,
    data: *mut u8,
    size: u32,
) -> Result<u32, i32> {
    let mut state = stream.inner.lock().unwrap();
    if !state.take_read(token) {
        return Err(CANCELLED);
    }
    let file = state.file.as_mut().ok_or(SHUTDOWN)?;
    unsafe { read_bytes(file, data, size) }.map_err(io_error)
}

fn reserve_read(stream: &ByteStream) -> Result<Arc<()>, i32> {
    let mut state = stream.inner.lock().unwrap();
    if state.file.is_none() {
        return Err(SHUTDOWN);
    }
    if state.pending.is_some() {
        return Err(INVALID_REQUEST);
    }
    let token = Arc::new(());
    state.pending = Some(token.clone());
    Ok(token)
}

unsafe extern "win64" fn begin_read(
    this: &ByteStream,
    buffer: *mut u8,
    length: u32,
    callback: usize,
    state: usize,
) -> i32 {
    if callback == 0 || (buffer.is_null() && length != 0) {
        return POINTER;
    }
    if super::STARTUPS.load(Ordering::Acquire) == 0 {
        return SHUTDOWN;
    }
    let token = match reserve_read(this) {
        Ok(token) => token,
        Err(status) => return status,
    };
    let stream = this as *const ByteStream as usize;
    let mut result = 0;
    let status = unsafe { async_result::MFCreateAsyncResult(stream, callback, state, &mut result) };
    if status < 0 {
        this.inner.lock().unwrap().take_read(&token);
        return status;
    }
    let work = Box::into_raw(Box::new(ReadWork {
        stream,
        buffer: buffer as usize,
        length,
        result: Unknown(result),
        token: token.clone(),
    }));
    let worker = unsafe {
        crate::kernel32::CreateThread(
            std::ptr::null(),
            0,
            read_worker as *const () as usize,
            work as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if worker == 0 {
        let error = (mead_rt::guest_last_error() & 0xffff).max(1);
        this.inner.lock().unwrap().take_read(&token);
        drop(unsafe { Box::from_raw(work) });
        return (0x80070000 | error) as i32;
    }
    crate::storage::CloseHandle(worker);
    0
}

unsafe extern "win64" fn end_read(this: &ByteStream, result: usize, count: *mut u32) -> i32 {
    if count.is_null() {
        return POINTER;
    }
    write_output(count, 0);
    match unsafe { async_result::finish_read(result, this as *const ByteStream as usize) } {
        Ok(bytes) => write_output(count, bytes),
        Err(error) => error,
    }
}

extern "win64" fn begin_io(_: &ByteStream, _: usize, _: u32, _: usize, _: usize) -> i32 {
    NOT_IMPLEMENTED
}
extern "win64" fn end_io(_: &ByteStream, _: usize, count: *mut u32) -> i32 {
    write_output(count, 0);
    NOT_IMPLEMENTED
}
extern "win64" fn seek(
    this: &ByteStream,
    origin: u32,
    offset: i64,
    flags: u32,
    output: *mut u64,
) -> i32 {
    let mode = match origin {
        0 if offset >= 0 => SeekFrom::Start(offset as u64),
        1 => SeekFrom::Current(offset),
        _ => return INVALID,
    };
    if flags & !1 != 0 {
        return INVALID;
    }
    let mut state = this.inner.lock().unwrap();
    let Some(file) = state.file.as_mut() else {
        return SHUTDOWN;
    };
    let position = match file.seek(mode) {
        Ok(position) => position,
        Err(error) => return io_error(error),
    };
    if flags & 1 != 0 {
        state.pending = None;
    }
    if !output.is_null() {
        write_output(output, position);
    }
    0
}
extern "win64" fn flush(this: &ByteStream) -> i32 {
    with_file(this, |_| Ok(0))
}
extern "win64" fn close(this: &ByteStream) -> i32 {
    let mut state = this.inner.lock().unwrap();
    state.pending = None;
    state.file = None;
    0
}

#[test]
fn local_byte_stream_reads_seeks_and_closes() {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("mead-mf-bytestream-{}", std::process::id()));
    let mut fixture = File::options()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    fixture.write_all(b"mead").unwrap();
    drop(fixture);
    let file = File::open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let stream = open_byte_stream(file).unwrap();
    let mut size = 0;
    let mut count = 0;
    let mut data = [0; 4];
    unsafe {
        let file = &*(stream as *const ByteStream);
        assert_eq!(length(file, &mut size), 0);
        assert_eq!(size, 4);
        assert_eq!(seek(file, 0, 1, 0, &mut size), 0);
        assert_eq!(read(file, data.as_mut_ptr(), 4, &mut count), 0);
        assert_eq!(&data[..count as usize], b"ead");
        let cancelled = reserve_read(file).unwrap();
        assert_eq!(seek(file, 0, 1, 1, &mut size), 0);
        let replacement = reserve_read(file).unwrap();
        assert_eq!(
            run_read(file, &cancelled, std::ptr::null_mut(), 1),
            Err(CANCELLED)
        );
        assert_eq!(run_read(file, &replacement, data.as_mut_ptr(), 1), Ok(1));
        assert_eq!(data[0], b'e');
        let closed = reserve_read(file).unwrap();
        assert_eq!(close(file), 0);
        assert_eq!(
            run_read(file, &closed, std::ptr::null_mut(), 1),
            Err(CANCELLED)
        );
        assert_eq!(position(file, &mut size), SHUTDOWN);
        assert_eq!(release_stream(stream as *mut ByteStream), 0);
    }
    assert_eq!(
        decode_file_url("C:/photos%20demo"),
        Some("C:/photos demo".into())
    );
}

#[test]
fn async_read_completion_is_consumed_once() {
    #[repr(C)]
    struct Callback {
        table: &'static [usize; 5],
        stream: usize,
        sender: std::sync::mpsc::Sender<(i32, u32, i32)>,
    }
    unsafe extern "win64" fn retain(callback: *const Callback) -> u32 {
        unsafe { std::sync::Arc::increment_strong_count(callback) };
        1
    }
    unsafe extern "win64" fn release(callback: *const Callback) -> u32 {
        unsafe { std::sync::Arc::decrement_strong_count(callback) };
        0
    }
    unsafe extern "win64" fn invoke(this: &Callback, result: usize) -> i32 {
        let stream = unsafe { &*(this.stream as *const ByteStream) };
        let mut count = 0;
        let status = unsafe { end_read(stream, result, &mut count) };
        let mut repeated = 0;
        let repeated = unsafe { end_read(stream, result, &mut repeated) };
        this.sender.send((status, count, repeated)).unwrap();
        0
    }

    let path = std::env::temp_dir().join(format!("mead-mf-async-read-{}", std::process::id()));
    std::fs::write(&path, b"mead").unwrap();
    let file = File::open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let stream = Unknown(open_byte_stream(file).unwrap());
    static TABLE: OnceLock<[usize; 5]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        [
            0,
            retain as *const () as usize,
            release as *const () as usize,
            0,
            invoke as *const () as usize,
        ]
    });
    let (sender, receiver) = std::sync::mpsc::channel();
    let callback = std::sync::Arc::new(Callback {
        table,
        stream: stream.0,
        sender,
    });
    let mut data = [0; 4];
    super::STARTUPS.fetch_add(1, Ordering::AcqRel);
    let status = unsafe {
        begin_read(
            &*(stream.0 as *const ByteStream),
            data.as_mut_ptr(),
            data.len() as u32,
            std::sync::Arc::as_ptr(&callback) as usize,
            0,
        )
    };
    super::STARTUPS.fetch_sub(1, Ordering::AcqRel);
    assert_eq!(status, 0);
    assert_eq!(
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap(),
        (0, 4, 0xc00d36b2u32 as i32)
    );
    assert_eq!(&data, b"mead");
}

#[test]
fn resolver_cancellation_and_wrong_end_method() {
    unsafe {
        let (mut resolver, mut result) = (0, 0);
        assert_eq!(MFCreateSourceResolver(&mut resolver), 0);
        let resolver = Unknown(resolver);
        let this = &*(resolver.0 as *const Object);
        assert_eq!(
            async_result::MFCreateAsyncResult(resolver.0, 0, 0, &mut result),
            0
        );
        let result = Unknown(result);
        async_result::mark_resolution(result.0, true);
        assert_eq!(cancel(this, result.0), 0);
        async_result::complete_resolution(result.0, Err(UNSUPPORTED_TYPE));
        let (mut kind, mut object) = (0, 1);
        assert_eq!(
            end_stream(this, result.0, &mut kind, &mut object),
            INVALID_REQUEST
        );
        assert_eq!(end_url(this, result.0, &mut kind, &mut object), CANCELLED);
        assert_eq!((kind, object), (2, 0));
        assert_eq!(
            end_url(this, result.0, &mut kind, &mut object),
            INVALID_REQUEST
        );
    }
}
