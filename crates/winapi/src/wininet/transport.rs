//! Synchronous HTTP(S) transport through the host libcurl.

use std::ffi::{CString, c_char, c_int, c_long, c_void};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::Timeouts;

struct Curl {
    init: unsafe extern "C" fn() -> *mut c_void,
    cleanup: unsafe extern "C" fn(*mut c_void),
    set: unsafe extern "C" fn(*mut c_void, c_int, ...) -> c_int,
    info: unsafe extern "C" fn(*mut c_void, c_int, ...) -> c_int,
    perform: unsafe extern "C" fn(*mut c_void) -> c_int,
    append: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    free_list: unsafe extern "C" fn(*mut c_void),
}

fn library() -> Option<&'static Curl> {
    static CURL: OnceLock<Option<Curl>> = OnceLock::new();
    CURL.get_or_init(|| unsafe {
        let handle = libc::dlopen(c"libcurl.so.4".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            return None;
        }
        macro_rules! load {
            ($name:literal) => {{
                let symbol = libc::dlsym(handle, concat!($name, "\0").as_ptr().cast());
                if symbol.is_null() {
                    libc::dlclose(handle);
                    return None;
                }
                std::mem::transmute(symbol)
            }};
        }
        let global_init: unsafe extern "C" fn(c_long) -> c_int = load!("curl_global_init");
        if global_init(3) != 0 {
            libc::dlclose(handle);
            return None;
        }
        Some(Curl {
            init: load!("curl_easy_init"),
            cleanup: load!("curl_easy_cleanup"),
            set: load!("curl_easy_setopt"),
            info: load!("curl_easy_getinfo"),
            perform: load!("curl_easy_perform"),
            append: load!("curl_slist_append"),
            free_list: load!("curl_slist_free_all"),
        })
    })
    .as_ref()
}

struct Transfer<'a> {
    curl: &'a Curl,
    easy: *mut c_void,
    headers: *mut c_void,
}

impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.curl.cleanup)(self.easy);
            (self.curl.free_list)(self.headers);
        }
    }
}

unsafe extern "C" fn receive(
    data: *const u8,
    size: usize,
    count: usize,
    state: *mut Vec<u8>,
) -> usize {
    let Some(length) = size.checked_mul(count) else {
        return 0;
    };
    if length == 0 {
        return 0;
    }
    let output = unsafe { &mut *state };
    if length > 128 * 1024 * 1024 - output.len() || output.try_reserve(length).is_err() {
        return 0;
    }
    output.extend_from_slice(unsafe { std::slice::from_raw_parts(data, length) });
    length
}

pub(super) struct Response {
    pub body: std::io::Cursor<Vec<u8>>,
    pub status: String,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

impl Response {
    fn from_transfer(body: Vec<u8>, raw_headers: &[u8]) -> Self {
        let mut response = Self {
            body: std::io::Cursor::new(body),
            status: String::new(),
            reason: String::new(),
            headers: Vec::new(),
        };
        for line in String::from_utf8_lossy(raw_headers).lines() {
            if line.starts_with("HTTP/") {
                let mut parts = line.splitn(3, ' ');
                parts.next();
                response.status = parts.next().unwrap_or_default().to_owned();
                response.reason = parts.next().unwrap_or_default().trim().to_owned();
                response.headers.clear();
            } else if let Some((name, value)) = line.split_once(':') {
                response
                    .headers
                    .push((name.to_owned(), value.trim().to_owned()));
            }
        }
        response
    }
}

struct Progress {
    curl: &'static Curl,
    easy: *mut c_void,
    timeouts: Timeouts,
    body_length: i64,
    last_counts: (i64, i64),
    last_progress: Option<Instant>,
}

unsafe extern "C" fn check_progress(
    state: *mut Progress,
    _download_total: i64,
    downloaded: i64,
    _upload_total: i64,
    uploaded: i64,
) -> c_int {
    let progress = unsafe { &mut *state };
    if progress.last_progress.is_none() {
        // CURLINFO_PRETRANSFER_TIME becomes nonzero after connecting and handshaking.
        let mut pretransfer = 0.0f64;
        if unsafe { (progress.curl.info)(progress.easy, 0x300006, &mut pretransfer as *mut f64) }
            != 0
            || pretransfer == 0.0
        {
            return 0;
        }
    }
    let counts = (downloaded, uploaded);
    if counts != progress.last_counts || progress.last_progress.is_none() {
        progress.last_counts = counts;
        progress.last_progress = Some(Instant::now());
    }
    let limit = if uploaded < progress.body_length {
        progress.timeouts.send
    } else {
        progress.timeouts.receive
    };
    i32::from(
        limit != 0
            && progress.last_progress.unwrap().elapsed() >= Duration::from_millis(limit.into()),
    )
}

pub(super) fn send(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeouts: Timeouts,
    proxy: Option<&str>,
) -> Result<Response, u32> {
    let curl = library().ok_or(120u32)?;
    let url = CString::new(url).map_err(|_| 12005u32)?;
    let method = CString::new(method).map_err(|_| 87u32)?;
    let proxy = proxy.map(CString::new).transpose().map_err(|_| 87u32)?;
    let easy = unsafe { (curl.init)() };
    if easy.is_null() {
        return Err(8);
    }
    let mut transfer = Transfer {
        curl,
        easy,
        headers: std::ptr::null_mut(),
    };
    for (name, value) in headers {
        let line = if value.is_empty() {
            format!("{name};")
        } else {
            format!("{name}: {value}")
        };
        let line = CString::new(line).map_err(|_| 12153u32)?;
        let head = unsafe { (curl.append)(transfer.headers, line.as_ptr()) };
        if head.is_null() {
            return Err(8);
        }
        transfer.headers = head;
    }
    let mut response = Vec::new();
    let mut response_headers = Vec::new();
    let mut progress = Progress {
        curl,
        easy,
        timeouts,
        body_length: body.len() as i64,
        last_counts: (0, 0),
        last_progress: None,
    };
    // The named cURL option IDs are stable across the libcurl.so.4 ABI.
    unsafe {
        let set = curl.set;
        let mut ok = set(easy, 10002, url.as_ptr()) == 0 // CURLOPT_URL
            && set(easy, 10036, method.as_ptr()) == 0 // CURLOPT_CUSTOMREQUEST
            && set(easy, 99, 1 as c_long) == 0 // CURLOPT_NOSIGNAL
            && set(easy, 156, c_long::from(timeouts.connect)) == 0 // CURLOPT_CONNECTTIMEOUT_MS
            && set(easy, 43, 0 as c_long) == 0 // CURLOPT_NOPROGRESS
            && set(easy, 20219, check_progress as unsafe extern "C" fn(_, _, _, _, _) -> _) == 0
            && set(easy, 10057, &mut progress as *mut Progress) == 0 // CURLOPT_XFERINFODATA
            && set(easy, 10023, transfer.headers) == 0 // CURLOPT_HTTPHEADER
            && set(easy, 20011, receive as unsafe extern "C" fn(_, _, _, _) -> _) == 0
            && set(easy, 10001, &mut response as *mut Vec<u8>) == 0
            && set(easy, 20079, receive as unsafe extern "C" fn(_, _, _, _) -> _) == 0
            && set(easy, 10029, &mut response_headers as *mut Vec<u8>) == 0;
        if let Some(proxy) = &proxy {
            ok = ok && set(easy, 10004, proxy.as_ptr()) == 0 // CURLOPT_PROXY
                && set(easy, 10177, c"".as_ptr()) == 0; // CURLOPT_NOPROXY
        }
        if method.as_bytes() == b"HEAD" {
            ok = ok && set(easy, 44, 1 as c_long) == 0; // CURLOPT_NOBODY
        } else if !body.is_empty() || method.as_bytes() == b"POST" {
            ok = ok
                && set(easy, 60, body.len() as c_long) == 0
                && set(easy, 10015, body.as_ptr()) == 0; // CURLOPT_POSTFIELDS
        }
        if !ok {
            return Err(87);
        }
        match (curl.perform)(easy) {
            0 => Ok(Response::from_transfer(response, &response_headers)),
            3 => Err(12005),
            6 => Err(12007),
            7 => Err(12029),
            28 | 42 => Err(12002),
            35 => Err(12157),
            60 => Err(12175),
            _ => Err(12030),
        }
    }
}
