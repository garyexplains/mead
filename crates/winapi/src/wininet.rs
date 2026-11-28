//! Local parsing of URL components for WinINet callers.

mod transport;

use mead_rt as rt;
use std::ops::Range;

#[repr(C)]
struct Components {
    size: u32,
    scheme: *mut u16,
    scheme_len: u32,
    scheme_id: i32,
    host: *mut u16,
    host_len: u32,
    port: u16,
    user: *mut u16,
    user_len: u32,
    password: *mut u16,
    password_len: u32,
    path: *mut u16,
    path_len: u32,
    extra: *mut u16,
    extra_len: u32,
}

fn find(text: &[u16], chars: &[u8]) -> Option<usize> {
    text.iter()
        .position(|&unit| u8::try_from(unit).is_ok_and(|unit| chars.contains(&unit)))
}

unsafe fn component(
    input: *const u16,
    text: &[u16],
    range: Range<usize>,
    output: &mut *mut u16,
    len: &mut u32,
) -> bool {
    if *len == 0 {
        return true;
    }
    if output.is_null() {
        *output = unsafe { input.add(range.start) }.cast_mut();
    } else {
        if (*len as usize) <= range.len() {
            *len = range.len() as u32 + 1;
            return false;
        }
        unsafe {
            std::ptr::copy(text[range.clone()].as_ptr(), *output, range.len());
            output.add(range.len()).write_unaligned(0);
        }
    }
    *len = range.len() as u32;
    true
}

pub unsafe extern "win64" fn InternetCrackUrlW(
    input: *const u16,
    length: u32,
    flags: u32,
    output: *mut u8,
) -> i32 {
    if input.is_null()
        || output.is_null()
        || flags != 0
        || unsafe { output.cast::<u32>().read_unaligned() } as usize
            != std::mem::size_of::<Components>()
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    let length = if length == 0 {
        (unsafe { crate::kernel32::lstrlenW(input) }) as usize
    } else {
        length as usize
    };
    let text: Vec<_> = (0..length)
        .map(|index| unsafe { input.add(index).read_unaligned() })
        .collect();
    let Some(end_scheme) = find(&text, b":").filter(|&index| index > 0) else {
        rt::set_guest_last_error(12005); // ERROR_INTERNET_INVALID_URL
        return 0;
    };
    let scheme = String::from_utf16_lossy(&text[..end_scheme]).to_ascii_lowercase();
    if !scheme.bytes().enumerate().all(|(index, byte)| {
        byte.is_ascii_alphabetic()
            || index != 0 && (byte.is_ascii_digit() || b"+-.".contains(&byte))
    }) {
        rt::set_guest_last_error(12005);
        return 0;
    }
    let (scheme_id, default_port) = match scheme.as_str() {
        "ftp" => (1, 21),
        "gopher" => (2, 70),
        "http" => (3, 80),
        "https" => (4, 443),
        "file" => (5, 0),
        "news" => (6, 119),
        "mailto" => (7, 0),
        "socks" => (8, 1080),
        "javascript" => (9, 0),
        "vbscript" => (10, 0),
        "res" => (11, 0),
        _ => (-1, 0),
    };
    let mut start = end_scheme + 1;
    let mut host = start..start;
    let mut user = start..start;
    let mut password = start..start;
    let mut port = default_port;
    if text[start..].starts_with(&[47, 47]) {
        start += 2;
        let end = find(&text[start..], b"/?#").map_or(length, |index| start + index);
        let mut host_start = start;
        if let Some(at) = text[start..end].iter().rposition(|&unit| unit == 64) {
            let at = start + at;
            if let Some(split) = find(&text[start..at], b":") {
                user = start..start + split;
                password = start + split + 1..at;
            } else {
                user = start..at;
            }
            host_start = at + 1;
        }
        let after_host = if text.get(host_start) == Some(&91) {
            find(&text[host_start..end], b"]")
                .map(|index| host_start + index + 1)
                .unwrap_or(end)
        } else {
            find(&text[host_start..end], b":").map_or(end, |index| host_start + index)
        };
        host = host_start..after_host;
        if text.get(after_host) == Some(&58) && after_host < end {
            let Ok(value) = String::from_utf16_lossy(&text[after_host + 1..end]).parse() else {
                rt::set_guest_last_error(12005);
                return 0;
            };
            port = value;
        }
        start = end;
    }
    let output = unsafe { &mut *output.cast::<Components>() };
    let extra = find(&text[start..], b"?#").map_or(length, |index| start + index);
    let path_end = if output.extra_len == 0 { length } else { extra };
    output.scheme_id = scheme_id;
    output.port = port;
    let fields = [
        (0..end_scheme, &mut output.scheme, &mut output.scheme_len),
        (host, &mut output.host, &mut output.host_len),
        (user, &mut output.user, &mut output.user_len),
        (password, &mut output.password, &mut output.password_len),
        (start..path_end, &mut output.path, &mut output.path_len),
        (extra..length, &mut output.extra, &mut output.extra_len),
    ];
    for (range, buffer, count) in fields {
        if !unsafe { component(input, &text, range, buffer, count) } {
            rt::set_guest_last_error(122);
            return 0;
        }
    }
    1
}

const CONNECT_TIMEOUT: u32 = 2;
const SEND_TIMEOUT: u32 = 5;
const RECEIVE_TIMEOUT: u32 = 6;

#[derive(Clone, Copy)]
struct Timeouts {
    connect: u32,
    send: u32,
    receive: u32,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: 60_000,
            send: 60_000,
            receive: 60_000,
        }
    }
}

impl Timeouts {
    fn option(&mut self, option: u32) -> Option<&mut u32> {
        match option {
            CONNECT_TIMEOUT => Some(&mut self.connect),
            SEND_TIMEOUT => Some(&mut self.send),
            RECEIVE_TIMEOUT => Some(&mut self.receive),
            _ => None,
        }
    }
}

struct SessionOptions {
    agent: Option<String>,
    proxy: ProxyAccess,
}

enum ProxyAccess {
    Preconfigured,
    Direct,
    Explicit { servers: String, bypass: String },
}

impl ProxyAccess {
    fn for_request(&self, scheme: &str, host: &str) -> Option<&str> {
        match self {
            Self::Preconfigured => None,
            Self::Direct => Some(""),
            Self::Explicit { servers, bypass } => {
                let bypassed = bypass.split([';', ' ']).any(|rule| {
                    !rule.is_empty()
                        && (rule.eq_ignore_ascii_case(host)
                            || rule == "<local>" && !host.contains(['.', ':'])
                            || rule == "*"
                            || rule.strip_prefix('*').is_some_and(|suffix| {
                                host.to_ascii_lowercase()
                                    .ends_with(&suffix.to_ascii_lowercase())
                            }))
                });
                if bypassed {
                    return Some("");
                }
                let mut default = "";
                for entry in servers
                    .split(';')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                {
                    if let Some((protocol, server)) = entry.split_once('=') {
                        if protocol.trim().eq_ignore_ascii_case(scheme) {
                            return Some(server.trim());
                        }
                    } else if default.is_empty() {
                        default = entry;
                    }
                }
                Some(default)
            }
        }
    }
}

enum InternetHandle {
    Session(Timeouts, std::sync::Arc<SessionOptions>),
    HttpConnection {
        parent: usize,
        server: String,
        port: u16,
        timeouts: Timeouts,
        options: std::sync::Arc<SessionOptions>,
    },
    HttpRequest {
        parent: usize,
        url: Vec<u16>,
        headers: Vec<(String, String)>,
        method: String,
        response: Option<transport::Response>,
        proxy: Option<String>,
        timeouts: Timeouts,
    },
}

impl InternetHandle {
    fn timeouts(&mut self) -> &mut Timeouts {
        match self {
            Self::Session(timeouts, _)
            | Self::HttpConnection { timeouts, .. }
            | Self::HttpRequest { timeouts, .. } => timeouts,
        }
    }

    fn parent(&self) -> Option<usize> {
        match self {
            Self::Session(..) => None,
            Self::HttpConnection { parent, .. } | Self::HttpRequest { parent, .. } => Some(*parent),
        }
    }
}

struct HandleTable {
    next: usize,
    live: std::collections::HashMap<usize, InternetHandle>,
}

impl HandleTable {
    fn insert(&mut self, handle: InternetHandle) -> usize {
        let id = self.next;
        self.next += 1;
        self.live.insert(id, handle);
        id
    }

    fn close(&mut self, handle: usize) -> bool {
        if self.live.remove(&handle).is_none() {
            return false;
        }
        let mut pending = vec![handle];
        while let Some(parent) = pending.pop() {
            self.live.retain(|&child, value| {
                if value.parent() == Some(parent) {
                    pending.push(child);
                    false
                } else {
                    true
                }
            });
        }
        true
    }
}

static INTERNET_HANDLES: std::sync::LazyLock<std::sync::Mutex<HandleTable>> =
    std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(HandleTable {
            next: 0x5749_0001,
            live: std::collections::HashMap::new(),
        })
    });

fn internet_failure(error: u32) -> usize {
    rt::set_guest_last_error(error);
    0
}

pub unsafe extern "win64" fn InternetOpenW(
    agent: *const u16,
    access: u32,
    proxy: *const u16,
    bypass: *const u16,
    _flags: u32,
) -> usize {
    let proxy = match access {
        0 | 4 => ProxyAccess::Preconfigured,
        1 => ProxyAccess::Direct,
        3 => {
            let Some(servers) =
                (unsafe { rt::wide_to_string(proxy) }).filter(|value| !value.trim().is_empty())
            else {
                return internet_failure(87);
            };
            ProxyAccess::Explicit {
                servers,
                bypass: unsafe { rt::wide_to_string(bypass) }.unwrap_or_default(),
            }
        }
        _ => return internet_failure(87),
    };
    let agent = unsafe { rt::wide_to_string(agent) }.filter(|agent| !agent.is_empty());
    if agent
        .as_ref()
        .is_some_and(|agent| agent.contains(['\r', '\n']))
    {
        return internet_failure(87);
    }
    INTERNET_HANDLES
        .lock()
        .unwrap()
        .insert(InternetHandle::Session(
            Timeouts::default(),
            std::sync::Arc::new(SessionOptions { agent, proxy }),
        ))
}

pub unsafe extern "win64" fn InternetConnectW(
    session: usize,
    server: *const u16,
    port: u16,
    _user: *const u16,
    _password: *const u16,
    service: u32,
    _flags: u32,
    _context: usize,
) -> usize {
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    let (timeouts, options) = match handles.live.get(&session) {
        None => return internet_failure(6),
        Some(InternetHandle::Session(timeouts, options)) => (*timeouts, options.clone()),
        Some(_) => return internet_failure(12018), // ERROR_INTERNET_INCORRECT_HANDLE_TYPE
    };
    if service != 3 {
        return internet_failure(12006); // ERROR_INTERNET_UNRECOGNIZED_SCHEME
    }
    let Some(server) = (unsafe { rt::wide_to_string(server) }).filter(|server| !server.is_empty())
    else {
        return internet_failure(87);
    };
    handles.insert(InternetHandle::HttpConnection {
        parent: session,
        server,
        port,
        timeouts,
        options,
    })
}

pub unsafe extern "win64" fn HttpOpenRequestW(
    connection: usize,
    verb: *const u16,
    object: *const u16,
    _version: *const u16,
    _referrer: *const u16,
    _accept: *const *const u16,
    flags: u32,
    _context: usize,
) -> usize {
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    match handles.live.get(&connection) {
        None => internet_failure(6),
        Some(InternetHandle::HttpConnection {
            server,
            port,
            timeouts,
            options,
            ..
        }) => {
            let secure = flags & 0x0080_0000 != 0;
            let scheme = if secure { "https" } else { "http" };
            let default_port = if secure { 443 } else { 80 };
            let port = if *port == 0 || *port == default_port {
                String::new()
            } else {
                format!(":{port}")
            };
            let path = unsafe { rt::wide_to_string(object) }.unwrap_or_default();
            let slash = if path.starts_with('/') { "" } else { "/" };
            let url = format!("{scheme}://{server}{port}{slash}{path}")
                .encode_utf16()
                .collect();
            let timeouts = *timeouts;
            let headers = options
                .agent
                .iter()
                .map(|agent| ("User-Agent".into(), agent.clone()))
                .collect();
            let proxy = options.proxy.for_request(scheme, server).map(str::to_owned);
            handles.insert(InternetHandle::HttpRequest {
                parent: connection,
                url,
                headers,
                proxy,
                method: unsafe { rt::wide_to_string(verb) }.unwrap_or_else(|| "GET".into()),
                response: None,
                timeouts,
            })
        }
        Some(_) => internet_failure(12018),
    }
}

pub extern "win64" fn InternetCloseHandle(handle: usize) -> i32 {
    if INTERNET_HANDLES.lock().unwrap().close(handle) {
        1
    } else {
        internet_failure(6);
        0
    }
}

pub unsafe extern "win64" fn InternetSetOptionW(
    handle: usize,
    option: u32,
    data: *const u8,
    size: u32,
) -> i32 {
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    let Some(handle) = handles.live.get_mut(&handle) else {
        internet_failure(6);
        return 0;
    };
    let Some(timeout) = handle.timeouts().option(option) else {
        internet_failure(12009);
        return 0;
    };
    if size != 4 || data.is_null() {
        internet_failure(87);
        return 0;
    }
    *timeout = unsafe { data.cast::<u32>().read_unaligned() };
    1
}

pub unsafe extern "win64" fn InternetQueryOptionW(
    handle: usize,
    option: u32,
    output: *mut u8,
    size: *mut u32,
) -> i32 {
    let fail = |error| {
        internet_failure(error);
        0
    };
    if size.is_null() {
        return fail(87);
    }
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    let Some(handle) = handles.live.get_mut(&handle) else {
        return fail(6);
    };
    let data = match option {
        CONNECT_TIMEOUT | SEND_TIMEOUT | RECEIVE_TIMEOUT => handle
            .timeouts()
            .option(option)
            .unwrap()
            .to_le_bytes()
            .to_vec(),
        9 => {
            let kind: u32 = match handle {
                InternetHandle::Session(..) => 1,
                InternetHandle::HttpConnection { .. } => 4,
                InternetHandle::HttpRequest { .. } => 13,
            };
            kind.to_le_bytes().to_vec()
        }
        34 => {
            let InternetHandle::HttpRequest { url, .. } = handle else {
                return fail(12018);
            };
            url.iter()
                .copied()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect()
        }
        _ => return fail(12009), // ERROR_INTERNET_INVALID_OPTION
    };
    let capacity = unsafe { size.read_unaligned() };
    if output.is_null() || capacity < data.len() as u32 {
        unsafe { size.write_unaligned(data.len() as u32) };
        return fail(122);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len());
        size.write_unaligned(data.len() as u32 - if option == 34 { 2 } else { 0 });
    }
    1
}

fn parse_request_headers(text: &str) -> Option<Vec<(String, String)>> {
    text.split("\r\n")
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
                || value.chars().any(|ch| ch.is_control() && ch != '\t')
            {
                return None;
            }
            Some((name.to_owned(), value.trim_matches([' ', '\t']).to_owned()))
        })
        .collect()
}

pub unsafe extern "win64" fn HttpAddRequestHeadersW(
    request: usize,
    input: *const u16,
    length: u32,
    modifiers: u32,
) -> i32 {
    const ADD_IF_NEW: u32 = 0x1000_0000;
    const ADD: u32 = 0x2000_0000;
    const COMMA: u32 = 0x4000_0000;
    const SEMICOLON: u32 = 0x0100_0000;
    const REPLACE: u32 = 0x8000_0000;
    let fail = |error| {
        internet_failure(error);
        0
    };
    if input.is_null()
        || modifiers & !(ADD_IF_NEW | ADD | COMMA | SEMICOLON | REPLACE) != 0
        || modifiers & (COMMA | SEMICOLON) == (COMMA | SEMICOLON)
    {
        return fail(87);
    }
    let text = if length == u32::MAX {
        unsafe { rt::wide_to_string(input) }
    } else {
        let units = (0..length as usize)
            .map(|i| unsafe { input.add(i).read_unaligned() })
            .collect::<Vec<_>>();
        String::from_utf16(&units).ok()
    };
    let Some(fields) = text.as_deref().and_then(parse_request_headers) else {
        return fail(12153); // ERROR_HTTP_INVALID_HEADER
    };
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    let headers = match handles.live.get_mut(&request) {
        Some(InternetHandle::HttpRequest { headers, .. }) => headers,
        Some(_) => return fail(12018),
        None => return fail(6),
    };
    let mut updated = headers.clone();
    for (name, value) in fields {
        let existing = updated
            .iter()
            .position(|(key, _)| key.eq_ignore_ascii_case(&name));
        if modifiers & ADD_IF_NEW != 0 && existing.is_some() {
            return fail(12155); // ERROR_HTTP_HEADER_ALREADY_EXISTS
        }
        if modifiers & REPLACE != 0 {
            if existing.is_none() && modifiers & ADD == 0 {
                return fail(12150); // ERROR_HTTP_HEADER_NOT_FOUND
            }
            updated.retain(|(key, _)| !key.eq_ignore_ascii_case(&name));
            if value.is_empty() {
                continue;
            }
        } else if let Some(index) = existing.filter(|_| modifiers & (COMMA | SEMICOLON) != 0) {
            let separator = if modifiers & COMMA != 0 { ", " } else { "; " };
            updated[index].1.push_str(separator);
            updated[index].1.push_str(&value);
            continue;
        }
        updated.push((name, value));
    }
    *headers = updated;
    1
}

pub unsafe extern "win64" fn HttpQueryInfoW(
    request: usize,
    level: u32,
    buffer: *mut u8,
    size: *mut u32,
    index: *mut u32,
) -> i32 {
    const REQUEST_HEADERS: u32 = 0x8000_0000;
    const NUMBER: u32 = 0x2000_0000;
    const CUSTOM: u32 = 65535;
    let fail = |error| {
        internet_failure(error);
        0
    };
    if size.is_null() {
        return fail(87);
    }
    let handles = INTERNET_HANDLES.lock().unwrap();
    let (request_headers, response) = match handles.live.get(&request) {
        Some(InternetHandle::HttpRequest {
            headers, response, ..
        }) => (headers, response),
        Some(_) => return fail(12018),
        None => return fail(6),
    };
    let flags = level & 0xffff_0000;
    if flags & !(REQUEST_HEADERS | NUMBER) != 0 {
        return fail(12150);
    }
    let request_query = flags & REQUEST_HEADERS != 0;
    let capacity = unsafe { size.read_unaligned() } as usize;
    let start = if index.is_null() {
        0
    } else {
        unsafe { index.read_unaligned() }
    };
    let query = level & 0xffff;
    let custom;
    let value = match query {
        19 | 20 if !request_query && start == 0 => {
            let Some(response) = response.as_ref() else {
                return fail(12150);
            };
            if query == 19 {
                &response.status
            } else {
                &response.reason
            }
        }
        _ => {
            let name = match query {
                1 => "Content-Type",
                5 => "Content-Length",
                CUSTOM if !buffer.is_null() => {
                    let units = (0..capacity / 2)
                        .map(|offset| unsafe { buffer.cast::<u16>().add(offset).read_unaligned() })
                        .take_while(|&unit| unit != 0)
                        .collect::<Vec<_>>();
                    let Ok(name) = String::from_utf16(&units) else {
                        return fail(87);
                    };
                    custom = name;
                    &custom
                }
                _ => return fail(12150),
            };
            let headers = if request_query {
                request_headers
            } else if let Some(response) = response {
                &response.headers
            } else {
                return fail(12150);
            };
            let Some((_, value)) = headers
                .iter()
                .filter(|(header, _)| header.eq_ignore_ascii_case(name))
                .nth(start as usize)
            else {
                return fail(12150);
            };
            value
        }
    };
    if flags & NUMBER != 0 {
        let Ok(value) = value.parse::<u32>() else {
            return fail(12150);
        };
        unsafe { size.write_unaligned(4) };
        if capacity < 4 || buffer.is_null() {
            return fail(122);
        }
        unsafe {
            buffer.cast::<u32>().write_unaligned(value);
            if !index.is_null() {
                index.write_unaligned(start + 1);
            }
        }
        return 1;
    }
    let value = value.encode_utf16().chain([0]).collect::<Vec<_>>();
    let required = value.len() * 2;
    if capacity < required || buffer.is_null() {
        unsafe { size.write_unaligned(required as u32) };
        return fail(122);
    }
    for (offset, unit) in value.into_iter().enumerate() {
        unsafe { buffer.cast::<u16>().add(offset).write_unaligned(unit) };
    }
    unsafe {
        size.write_unaligned((required - 2) as u32);
        if !index.is_null() {
            index.write_unaligned(start + 1);
        }
    }
    1
}

pub unsafe extern "win64" fn HttpSendRequestW(
    request: usize,
    additional_headers: *const u16,
    header_length: u32,
    data: *const u8,
    data_length: u32,
) -> i32 {
    if data_length != 0 && data.is_null() {
        internet_failure(87);
        return 0;
    }
    if !additional_headers.is_null()
        && unsafe { HttpAddRequestHeadersW(request, additional_headers, header_length, 0) } == 0
    {
        return 0;
    }
    let (url, method, headers, timeouts, proxy) = {
        let mut handles = INTERNET_HANDLES.lock().unwrap();
        match handles.live.get_mut(&request) {
            Some(InternetHandle::HttpRequest {
                url,
                method,
                headers,
                response,
                timeouts,
                proxy,
                ..
            }) => {
                *response = None;
                (
                    String::from_utf16_lossy(url),
                    method.clone(),
                    headers.clone(),
                    *timeouts,
                    proxy.clone(),
                )
            }
            Some(_) => {
                internet_failure(12018);
                return 0;
            }
            None => {
                internet_failure(6);
                return 0;
            }
        }
    };
    let body = if data_length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, data_length as usize) }
    };
    if method.is_empty()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
    {
        internet_failure(87);
        return 0;
    }
    let response = match transport::send(&url, &method, &headers, body, timeouts, proxy.as_deref())
    {
        Ok(response) => response,
        Err(error) => {
            internet_failure(error);
            return 0;
        }
    };
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    let Some(InternetHandle::HttpRequest { response: slot, .. }) = handles.live.get_mut(&request)
    else {
        internet_failure(6);
        return 0;
    };
    *slot = Some(response);
    1
}

pub unsafe extern "win64" fn InternetReadFile(
    request: usize,
    output: *mut u8,
    size: u32,
    read: *mut u32,
) -> i32 {
    use std::io::Read;
    if read.is_null() || (output.is_null() && size != 0) {
        internet_failure(87);
        return 0;
    }
    unsafe { read.write_unaligned(0) };
    let mut handles = INTERNET_HANDLES.lock().unwrap();
    let response = match handles.live.get_mut(&request) {
        Some(InternetHandle::HttpRequest {
            response: Some(response),
            ..
        }) => response,
        Some(InternetHandle::HttpRequest { .. }) => {
            internet_failure(12019);
            return 0;
        }
        Some(_) => {
            internet_failure(12018);
            return 0;
        }
        None => {
            internet_failure(6);
            return 0;
        }
    };
    if size != 0 {
        let data = unsafe { std::slice::from_raw_parts_mut(output, size as usize) };
        let count = response.body.read(data).unwrap();
        unsafe { read.write_unaligned(count as u32) };
    }
    1
}

pub unsafe extern "win64" fn InternetQueryDataAvailable(
    request: usize,
    output: *mut u32,
    flags: u32,
    _context: usize,
) -> i32 {
    if output.is_null() || flags != 0 {
        internet_failure(87);
        return 0;
    }
    let handles = INTERNET_HANDLES.lock().unwrap();
    let response = match handles.live.get(&request) {
        Some(InternetHandle::HttpRequest {
            response: Some(response),
            ..
        }) => response,
        Some(InternetHandle::HttpRequest { .. }) => {
            internet_failure(12019);
            return 0;
        }
        Some(_) => {
            internet_failure(12018);
            return 0;
        }
        None => {
            internet_failure(6);
            return 0;
        }
    };
    unsafe {
        output.write_unaligned(
            (response.body.get_ref().len() as u64 - response.body.position()) as u32,
        )
    };
    1
}
