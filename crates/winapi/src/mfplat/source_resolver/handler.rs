//! Registry-backed Media Foundation byte-stream handlers.

use std::sync::{Arc, Condvar, Mutex, OnceLock};

use super::{INVALID, IUNKNOWN, POINTER, UNSUPPORTED_TYPE, Unknown, write_output};

const BYTE_STREAM_HANDLER: u128 = 0x4c9243a1a8d6fe914a1f765bbb420aa4;
const CALLBACK_IID: u128 = 0x7e4315ff7cab6a8d4f2a2354a27003cf;

fn handler(extension: &str) -> Option<Unknown> {
    use crate::advapi32::{RegCloseKey, RegEnumValueW, RegOpenKeyExW};
    use std::ptr::null_mut;
    let path =
        format!(r"Software\Microsoft\Windows Media Foundation\ByteStreamHandlers\{extension}");
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    for root in [0x80000001, 0x80000002] {
        let mut key = 0;
        if unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, 0x20019, &mut key) } != 0 {
            continue;
        }
        let mut result = None;
        for index in 0..u32::MAX {
            let mut name = [0u16; 39];
            let mut size = name.len() as u32;
            let mut kind = 0;
            let code = RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &mut size,
                null_mut(),
                &mut kind,
                null_mut(),
                null_mut(),
            );
            if code == 234 {
                continue;
            }
            if code != 0 {
                break;
            }
            if kind != 1 {
                continue;
            }
            let mut clsid = [0; 16];
            if unsafe { crate::ole::CLSIDFromString(name.as_ptr(), &mut clsid) } != 0 {
                continue;
            }
            let mut object = 0usize;
            let status = unsafe {
                crate::ole::CoCreateInstance(
                    clsid.as_ptr(),
                    std::ptr::null(),
                    1,
                    (&BYTE_STREAM_HANDLER as *const u128).cast(),
                    (&mut object as *mut usize).cast(),
                )
            };
            if status >= 0 && object != 0 {
                result = Some(Unknown(object));
                break;
            }
        }
        RegCloseKey(key);
        if result.is_some() {
            return result;
        }
    }
    None
}

#[repr(C)]
struct Callback {
    table: &'static [usize; 5],
    answer: Mutex<Option<Unknown>>,
    completed: Condvar,
}

unsafe extern "win64" fn query(this: *const Callback, iid: *const u128, output: *mut usize) -> i32 {
    if iid.is_null() || output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if !matches!(unsafe { iid.read_unaligned() }, IUNKNOWN | CALLBACK_IID) {
        return 0x80004002u32 as i32;
    }
    unsafe { retain(this) };
    write_output(output, this as usize)
}

unsafe extern "win64" fn retain(this: *const Callback) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    2
}

unsafe extern "win64" fn release(this: *const Callback) -> u32 {
    unsafe { Arc::decrement_strong_count(this) };
    1
}

extern "win64" fn parameters(_: usize, _: *mut u32, _: *mut u32) -> i32 {
    0x80004001u32 as i32
}

unsafe extern "win64" fn invoke(this: &Callback, result: usize) -> i32 {
    let Some(result) = (unsafe { Unknown::retain(result) }) else {
        return POINTER;
    };
    let mut answer = this.answer.lock().unwrap();
    if answer.is_some() {
        return INVALID;
    }
    *answer = Some(result);
    this.completed.notify_one();
    0
}

fn extension(url: &str) -> Option<&str> {
    let path = url.split(['?', '#']).next()?;
    let name = path.rsplit(['/', '\\']).next()?;
    let offset = name.rfind('.')?;
    (offset + 1 < name.len()).then_some(&name[offset..])
}

unsafe fn content_type(stream: usize) -> Option<String> {
    const ATTRIBUTES: u128 = 0xe347c2bfda4a3ca144a7c4472cd2d921;
    const CONTENT_TYPE: u128 = 0x5a37601268b624a4460c3cb6fc358289;
    let table = unsafe { *(stream as *const *const usize) };
    let query: unsafe extern "win64" fn(usize, *const u128, *mut usize) -> i32 =
        unsafe { std::mem::transmute(table.read()) };
    let mut attributes = 0;
    if unsafe { query(stream, &ATTRIBUTES, &mut attributes) } < 0 || attributes == 0 {
        return None;
    }
    let attributes = Unknown(attributes);
    let table = unsafe { *(attributes.0 as *const *const usize) };
    let get: unsafe extern "win64" fn(usize, *const u128, *mut *mut u16, *mut u32) -> i32 =
        unsafe { std::mem::transmute(table.add(13).read()) };
    let mut value = std::ptr::null_mut();
    let mut length = 0;
    if unsafe { get(attributes.0, &CONTENT_TYPE, &mut value, &mut length) } < 0 || value.is_null() {
        return None;
    }
    let value_string = unsafe { mead_rt::wide_to_string(value) };
    crate::ole::CoTaskMemFree(value.cast());
    value_string
        .map(|value| value.split(';').next().unwrap_or("").trim().to_owned())
        .filter(|value| !value.is_empty() && !value.contains('\\'))
}

fn signature(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        Some(".wav")
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"AVI ") {
        Some(".avi")
    } else if bytes.get(4..8) == Some(b"ftyp") {
        Some(".mp4")
    } else if bytes.starts_with(b"ID3") {
        Some(".mp3")
    } else if bytes.starts_with(b"fLaC") {
        Some(".flac")
    } else if bytes.starts_with(b"OggS") {
        Some(".ogg")
    } else {
        None
    }
}

unsafe fn sniff_extension(stream: usize) -> Option<&'static str> {
    let table = unsafe { *(stream as *const *const usize) };
    let capabilities: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
        unsafe { std::mem::transmute(table.add(3).read()) };
    let position: unsafe extern "win64" fn(usize, *mut u64) -> i32 =
        unsafe { std::mem::transmute(table.add(6).read()) };
    let seek: unsafe extern "win64" fn(usize, u64) -> i32 =
        unsafe { std::mem::transmute(table.add(7).read()) };
    let read: unsafe extern "win64" fn(usize, *mut u8, u32, *mut u32) -> i32 =
        unsafe { std::mem::transmute(table.add(9).read()) };
    let mut flags = 0;
    let mut original = 0;
    if unsafe { capabilities(stream, &mut flags) } < 0
        || flags & 5 != 5
        || unsafe { position(stream, &mut original) } < 0
        || unsafe { seek(stream, 0) } < 0
    {
        return None;
    }
    let mut bytes = [0; 16];
    let mut length = 0;
    let status = unsafe { read(stream, bytes.as_mut_ptr(), bytes.len() as u32, &mut length) };
    if unsafe { seek(stream, original) } < 0 || status < 0 {
        return None;
    }
    bytes.get(..length as usize).and_then(signature)
}

pub(super) unsafe fn resolve(
    stream: usize,
    url: *const u16,
    hint: &str,
    flags: u32,
    properties: usize,
    kind: *mut u32,
    object: *mut usize,
) -> i32 {
    let mime = unsafe { content_type(stream) };
    let registered = mime
        .as_deref()
        .and_then(handler)
        .or_else(|| extension(hint).and_then(handler));
    let Some(handler) = registered.or_else(|| unsafe { sniff_extension(stream) }.and_then(handler))
    else {
        return UNSUPPORTED_TYPE;
    };
    unsafe { invoke_handler(handler.0, stream, url, flags, properties, kind, object) }
}

unsafe fn invoke_handler(
    handler: usize,
    stream: usize,
    url: *const u16,
    flags: u32,
    properties: usize,
    kind: *mut u32,
    object: *mut usize,
) -> i32 {
    static TABLE: OnceLock<[usize; 5]> = OnceLock::new();
    let callback = Arc::new(Callback {
        table: TABLE.get_or_init(|| {
            [
                query as *const () as usize,
                retain as *const () as usize,
                release as *const () as usize,
                parameters as *const () as usize,
                invoke as *const () as usize,
            ]
        }),
        answer: Mutex::new(None),
        completed: Condvar::new(),
    });
    let table = unsafe { *(handler as *const *const usize) };
    let begin: unsafe extern "win64" fn(
        usize,
        usize,
        *const u16,
        u32,
        usize,
        *mut usize,
        usize,
        usize,
    ) -> i32 = unsafe { std::mem::transmute(table.add(3).read()) };
    let end: unsafe extern "win64" fn(usize, usize, *mut u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(table.add(4).read()) };
    let status = unsafe {
        begin(
            handler,
            stream,
            url,
            flags,
            properties,
            std::ptr::null_mut(),
            Arc::as_ptr(&callback) as usize,
            0,
        )
    };
    if status < 0 {
        return status;
    }
    let answer = callback
        .completed
        .wait_while(callback.answer.lock().unwrap(), |answer| answer.is_none())
        .unwrap()
        .take()
        .unwrap();
    unsafe { end(handler, answer.0, kind, object) }
}

#[test]
fn byte_stream_handler_accepts_an_inline_callback() {
    extern "win64" fn reference(_: usize) -> u32 {
        1
    }
    unsafe extern "win64" fn begin(
        this: usize,
        _: usize,
        _: *const u16,
        _: u32,
        _: usize,
        _: *mut usize,
        callback: *const Callback,
        _: usize,
    ) -> i32 {
        let callback = unsafe { &*callback };
        unsafe { invoke(callback, this) }
    }
    extern "win64" fn end(this: usize, result: usize, kind: *mut u32, object: *mut usize) -> i32 {
        assert_eq!(result, this);
        write_output(kind, 0);
        write_output(object, this)
    }
    let table = [
        0,
        reference as *const () as usize,
        reference as *const () as usize,
        begin as *const () as usize,
        end as *const () as usize,
    ];
    let handler = table.as_ptr();
    let pointer = &handler as *const *const usize as usize;
    let (mut kind, mut object) = (2, 0);
    assert_eq!(
        unsafe { invoke_handler(pointer, 0, std::ptr::null(), 1, 0, &mut kind, &mut object) },
        0
    );
    assert_eq!((kind, object), (0, pointer));
}

#[test]
fn sniffing_wave_restores_the_stream_position() {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("mead-mf-sniff-{}", std::process::id()));
    let mut fixture = std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    fixture.write_all(b"RIFF\x08\0\0\0WAVEfmt ").unwrap();
    drop(fixture);
    let file = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let stream = Unknown(super::open_byte_stream(file).unwrap());
    let local = unsafe { &*(stream.0 as *const super::ByteStream) };
    assert_eq!(super::set_position(local, 7), 0);
    assert_eq!(unsafe { sniff_extension(stream.0) }, Some(".wav"));
    let mut position = 0;
    assert_eq!(super::position(local, &mut position), 0);
    assert_eq!(position, 7);
}
