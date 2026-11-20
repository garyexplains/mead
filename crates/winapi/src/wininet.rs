//! Local parsing of URL components for WinINet callers.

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
