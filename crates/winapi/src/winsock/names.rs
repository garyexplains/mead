//! Address lookup and Win64 `addrinfo` ownership.

use super::{failed, family};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};

unsafe extern "C" {
    #[link_name = "getnameinfo"]
    fn host_getnameinfo(
        address: *const u8, length: u32, host: *mut u8, host_length: u32,
        service: *mut u8, service_length: u32, flags: i32,
    ) -> i32;
}

pub(super) unsafe extern "win64" fn getnameinfo(
    address: *const u8,
    length: i32,
    host: *mut u8,
    host_length: u32,
    service: *mut u8,
    service_length: u32,
    flags: i32,
) -> i32 {
    let code = if flags & !0x1f != 0 {
        10022
    } else if let Some(address) = super::input_address(address, length) {
        // Winsock and glibc assign different bit positions to the first four flags.
        let native_flags = ((flags & 1) << 2) | ((flags & 2) >> 1)
            | ((flags & 4) << 1) | ((flags & 8) >> 2) | (flags & 16);
        let result = unsafe {
            host_getnameinfo(
                address.as_ptr(), length as u32, host, host_length,
                service, service_length, native_flags,
            )
        };
        match result {
            0 => return 0,
            -2 | -5 => 11001,
            -3 => 11002,
            -4 => 11003,
            -6 | -9 => 10047,
            -7 => 10044,
            -8 => 10109,
            -10 => 8,
            -11 => super::error(std::io::Error::last_os_error().raw_os_error().unwrap_or(22)),
            -12 => 10014,
            _ => 10022,
        }
    } else {
        10014
    };
    failed(code);
    code
}

#[test]
fn getnameinfo_formats_numeric_ipv6_host_and_service() {
    let address = sockaddr("[2001:db8::1]:443".parse().unwrap());
    let mut host = [0; 64];
    let mut service = [0; 8];
    assert_eq!(unsafe {
        getnameinfo(address.as_ptr(), 28, host.as_mut_ptr(), 64, service.as_mut_ptr(), 8, 0xa)
    }, 0);
    assert_eq!(unsafe { CStr::from_ptr(host.as_ptr().cast()) }.to_bytes(), b"2001:db8::1");
    assert_eq!(unsafe { CStr::from_ptr(service.as_ptr().cast()) }.to_bytes(), b"443");
}

#[repr(C)]
pub(super) struct AddrInfo {
    flags: i32,
    family: i32,
    kind: i32,
    protocol: i32,
    length: usize,
    canonical: *mut u8,
    address: *mut u8,
    next: *mut AddrInfo,
}

#[repr(C)]
struct Entry {
    info: AddrInfo,
    address: [u8; 28],
}

unsafe fn narrow(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(ptr.cast()) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn sockaddr(address: SocketAddr) -> [u8; 28] {
    let mut bytes = [0; 28];
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    match address {
        SocketAddr::V4(address) => {
            bytes[..2].copy_from_slice(&2u16.to_ne_bytes());
            bytes[4..8].copy_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            bytes[..2].copy_from_slice(&23u16.to_ne_bytes());
            bytes[4..8].copy_from_slice(&address.flowinfo().to_be_bytes());
            bytes[8..24].copy_from_slice(&address.ip().octets());
            bytes[24..28].copy_from_slice(&address.scope_id().to_ne_bytes());
        }
    }
    bytes
}

fn address_number(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
            .ok()
            .filter(|_| !hex.starts_with('+'))
    } else if value.starts_with('0') {
        u32::from_str_radix(value, 8).ok()
    } else if value.bytes().all(|byte| byte.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

fn parse_address(text: &str, family: i32) -> Option<SocketAddr> {
    fn port(text: &str) -> Option<u16> {
        address_number(text)?
            .try_into()
            .ok()
            .filter(|value| *value != 0)
    }

    if family == 2 {
        let (ip, port) = match text.split_once(':') {
            Some((ip, suffix)) => (ip, port(suffix)?),
            None => (text, 0),
        };
        // Winsock accepts the legacy one- to four-component IPv4 notation.
        let mut parts = ip.split('.').peekable();
        let mut prefix = 0u32;
        for remaining_bits in [32, 24, 16, 8] {
            let value = address_number(parts.next()?)?;
            if parts.peek().is_none() {
                if u64::from(value) >= 1u64 << remaining_bits {
                    return None;
                }
                return Some((Ipv4Addr::from(prefix | value), port).into());
            }
            if value > 255 {
                return None;
            }
            prefix |= value << (remaining_bits - 8);
        }
        return None;
    }

    let (ip, port) = match text.strip_prefix('[') {
        Some(bracketed) => {
            let (ip, suffix) = bracketed.split_once(']')?;
            let port = if suffix.is_empty() {
                0
            } else {
                port(suffix.strip_prefix(':')?)?
            };
            (ip, port)
        }
        None => (text, 0),
    };
    let (ip, scope) = match ip.split_once('%') {
        Some((ip, scope)) if scope.bytes().all(|byte| byte.is_ascii_digit()) => {
            (ip, scope.parse().ok()?)
        }
        Some(_) => return None,
        None => (ip, 0),
    };
    Some(SocketAddrV6::new(ip.parse().ok()?, port, 0, scope).into())
}

unsafe fn string_to_address(
    text: Option<&str>,
    family: i32,
    address: *mut u8,
    length: *mut i32,
) -> i32 {
    if address.is_null() || length.is_null() {
        return failed(10014);
    }
    let size = match family {
        2 => 16,
        23 => 28,
        _ => return failed(10022),
    };
    let Some(text) = text else {
        return failed(10022);
    };
    if unsafe { length.read_unaligned() } < size {
        unsafe { length.write_unaligned(size) };
        return failed(10014);
    }
    let Some(parsed) = parse_address(text, family) else {
        return failed(10022);
    };
    let bytes = sockaddr(parsed);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), address, size as usize);
        length.write_unaligned(size);
    }
    0
}

pub(super) unsafe extern "win64" fn WSAStringToAddressA(
    text: *const std::ffi::c_char,
    family: i32,
    _protocol_info: *const u8,
    address: *mut u8,
    length: *mut i32,
) -> i32 {
    let text = (!text.is_null())
        .then(|| unsafe { CStr::from_ptr(text) }.to_str().ok())
        .flatten();
    unsafe { string_to_address(text, family, address, length) }
}

pub(super) unsafe extern "win64" fn WSAStringToAddressW(
    text: *const u16,
    family: i32,
    _protocol_info: *const u8,
    address: *mut u8,
    length: *mut i32,
) -> i32 {
    let text = if text.is_null() {
        None
    } else {
        let count = (0..)
            .take_while(|&index| unsafe { text.add(index).read() } != 0)
            .count();
        String::from_utf16(unsafe { std::slice::from_raw_parts(text, count) }).ok()
    };
    unsafe { string_to_address(text.as_deref(), family, address, length) }
}

#[test]
fn string_to_address_writes_windows_sockaddr_and_reports_required_size() {
    let mut bytes = [0xff; 28];
    let mut length = 8;
    let ipv4 = c"0177.1:443".as_ptr();
    assert_eq!(
        unsafe { WSAStringToAddressA(ipv4, 2, std::ptr::null(), bytes.as_mut_ptr(), &mut length) },
        -1
    );
    assert_eq!(super::WSAGetLastError(), 10014);
    assert_eq!(length, 16);
    assert_eq!(bytes, [0xff; 28]);
    assert_eq!(
        unsafe { WSAStringToAddressA(ipv4, 2, std::ptr::null(), bytes.as_mut_ptr(), &mut length) },
        0
    );
    assert_eq!(
        &bytes[..16],
        &[2, 0, 1, 187, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    let ipv6: Vec<_> = "[fe80::1%7]:80".encode_utf16().chain([0]).collect();
    length = 28;
    assert_eq!(
        unsafe {
            WSAStringToAddressW(
                ipv6.as_ptr(),
                23,
                std::ptr::null(),
                bytes.as_mut_ptr(),
                &mut length,
            )
        },
        0
    );
    assert_eq!(
        bytes,
        [
            23, 0, 0, 80, 0, 0, 0, 0, 254, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0,
            0
        ]
    );
    assert!(parse_address("127.0.0.1:65536", 2).is_none());
    assert!(parse_address("[::1]extra", 23).is_none());
}

pub(super) unsafe extern "win64" fn getaddrinfo(
    node: *const u8,
    service: *const u8,
    hints: *const AddrInfo,
    output: *mut *mut AddrInfo,
) -> i32 {
    if output.is_null() {
        return 10014;
    }
    unsafe { output.write(std::ptr::null_mut()) };
    let (flags, af, kind, protocol) = unsafe { hints.as_ref() }.map_or((0, 0, 0, 0), |hints| {
        (hints.flags, hints.family, hints.kind, hints.protocol)
    });
    if !matches!(af, 0 | 2 | 23) {
        return 10047;
    }
    let Some(port) = (unsafe { narrow(service) }).map_or(Some(0), |value| value.parse().ok())
    else {
        return 10109;
    };
    let addresses: Vec<_> = if let Some(node) = unsafe { narrow(node) } {
        if flags & 4 != 0 {
            let Ok(ip) = node.parse::<IpAddr>() else {
                return 11001;
            };
            vec![SocketAddr::new(ip, port)]
        } else {
            let Ok(found) = (node.as_str(), port).to_socket_addrs() else {
                return 11001;
            };
            found.collect()
        }
    } else {
        let (v4, v6) = if flags & 1 != 0 {
            ("0.0.0.0", "::")
        } else {
            ("127.0.0.1", "::1")
        };
        [v4, v6]
            .into_iter()
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), port))
            .collect()
    };
    let mut head = std::ptr::null_mut();
    for address in addresses.into_iter().rev() {
        let family = if address.is_ipv4() { 2 } else { 23 };
        if af != 0 && family != af {
            continue;
        }
        let mut entry = Box::new(Entry {
            info: AddrInfo {
                flags,
                family,
                kind,
                protocol,
                length: if family == 2 { 16 } else { 28 },
                canonical: std::ptr::null_mut(),
                address: std::ptr::null_mut(),
                next: head,
            },
            address: sockaddr(address),
        });
        entry.info.address = entry.address.as_mut_ptr();
        head = Box::into_raw(entry).cast();
    }
    unsafe { output.write(head) };
    if head.is_null() {
        11001
    } else {
        0
    }
}

pub(super) unsafe extern "win64" fn freeaddrinfo(mut current: *mut AddrInfo) {
    while !current.is_null() {
        let entry = unsafe { Box::from_raw(current.cast::<Entry>()) };
        current = entry.info.next;
    }
}

pub(super) unsafe extern "win64" fn WSAAddressToStringA(
    address: *const u8,
    size: u32,
    _protocol_info: usize,
    buffer: *mut u8,
    length: *mut u32,
) -> i32 {
    let Some(address) = super::input_address(address, size as i32) else {
        return failed(10014);
    };
    let port = u16::from_be_bytes([address[2], address[3]]);
    let ip = if size == 16 {
        IpAddr::from(<[u8; 4]>::try_from(&address[4..8]).unwrap())
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&address[8..24]).unwrap())
    };
    let text = if port == 0 {
        ip.to_string()
    } else {
        SocketAddr::new(ip, port).to_string()
    };
    if length.is_null() {
        return failed(10014);
    }
    let capacity = unsafe { length.read() };
    unsafe { length.write(text.len() as u32 + 1) };
    if buffer.is_null() || capacity <= text.len() as u32 {
        return failed(10014);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), buffer, text.len());
        buffer.add(text.len()).write(0);
    }
    0
}

unsafe extern "C" {
    #[link_name = "inet_ntop"]
    fn host_inet_ntop(af: i32, address: *const u8, buffer: *mut u8, size: u32) -> *const u8;
}

pub(super) unsafe extern "win64" fn inet_ntop(
    af: i32,
    address: *const u8,
    buffer: *mut u8,
    size: usize,
) -> *const u8 {
    unsafe {
        host_inet_ntop(
            family(af),
            address,
            buffer,
            size.min(u32::MAX as usize) as u32,
        )
    }
}
