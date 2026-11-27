//! Address lookup and Win64 `addrinfo` ownership.

use super::{failed, family};
use std::ffi::CStr;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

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
