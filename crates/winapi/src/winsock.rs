//! Linux socket adapters for the Win64 Winsock ABI.

use std::cell::Cell;
use std::ffi::c_void;

thread_local! { static LAST_ERROR: Cell<i32> = const { Cell::new(0) }; }

fn error(errno: i32) -> i32 {
    match errno {
        4 => 10004,
        9 | 88 => 10038,
        13 => 10013,
        14 => 10014,
        22 => 10022,
        24 => 10024,
        11 => 10035,
        115 => 10035,
        114 => 10037,
        90 => 10040,
        92 => 10042,
        93 => 10043,
        94 => 10044,
        95 => 10045,
        97 => 10047,
        98 => 10048,
        99 => 10049,
        100 => 10050,
        101 => 10051,
        102 => 10052,
        103 => 10053,
        104 | 32 => 10054,
        105 => 10055,
        106 => 10056,
        107 => 10057,
        110 => 10060,
        111 => 10061,
        113 => 10065,
        _ => 10022,
    }
}

fn failed(code: i32) -> i32 {
    LAST_ERROR.set(code);
    -1
}

fn result(value: i32) -> i32 {
    if value == -1 {
        failed(error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(22),
        ))
    } else {
        value
    }
}

extern "win64" fn WSAGetLastError() -> i32 {
    LAST_ERROR.get()
}

extern "win64" fn WSASetLastError(code: i32) {
    LAST_ERROR.set(code);
}

unsafe extern "win64" fn WSAStartup(version: u16, data: *mut u8) -> i32 {
    if data.is_null() {
        return 10014;
    }
    if !matches!(version as u8, 1 | 2) {
        return 10092;
    }
    unsafe {
        data.write_bytes(0, 408);
        data.cast::<u16>().write_unaligned(version.min(0x0202));
        data.add(2).cast::<u16>().write_unaligned(0x0202);
    }
    0
}

extern "win64" fn WSACleanup() -> i32 {
    0
}

unsafe extern "C" {
    #[link_name = "socket"]
    fn host_socket(family: i32, kind: i32, protocol: i32) -> i32;
    #[link_name = "close"]
    fn host_close(socket: i32) -> i32;
    #[link_name = "connect"]
    fn host_connect(socket: i32, address: *const u8, len: u32) -> i32;
    #[link_name = "bind"]
    fn host_bind(socket: i32, address: *const u8, len: u32) -> i32;
    #[link_name = "listen"]
    fn host_listen(socket: i32, backlog: i32) -> i32;
    #[link_name = "send"]
    fn host_send(socket: i32, data: *const u8, size: usize, flags: i32) -> isize;
    #[link_name = "recv"]
    fn host_recv(socket: i32, data: *mut u8, size: usize, flags: i32) -> isize;
    #[link_name = "shutdown"]
    fn host_shutdown(socket: i32, how: i32) -> i32;
    #[link_name = "ioctl"]
    fn host_ioctl(socket: i32, request: usize, value: *mut u32) -> i32;
    #[link_name = "setsockopt"]
    fn host_setsockopt(socket: i32, level: i32, opt: i32, value: *const u8, len: u32) -> i32;
    #[link_name = "getsockopt"]
    fn host_getsockopt(socket: i32, level: i32, opt: i32, value: *mut u8, len: *mut u32) -> i32;
    #[link_name = "getpeername"]
    fn host_getpeername(socket: i32, addr: *mut u8, len: *mut u32) -> i32;
    #[link_name = "getsockname"]
    fn host_getsockname(socket: i32, addr: *mut u8, len: *mut u32) -> i32;
    #[link_name = "accept4"]
    fn host_accept(socket: i32, addr: *mut u8, len: *mut u32, flags: i32) -> i32;
    #[link_name = "gethostname"]
    fn host_gethostname(name: *mut u8, len: usize) -> i32;
    #[link_name = "inet_addr"]
    fn host_inet_addr(name: *const u8) -> u32;
    #[link_name = "inet_ntoa"]
    fn host_inet_ntoa(address: u32) -> *const u8;

}

fn family(family: i32) -> i32 {
    if family == 23 {
        10
    } else {
        family
    }
}

extern "win64" fn socket(af: i32, kind: i32, protocol: i32) -> usize {
    if !matches!(af, 2 | 23) || !matches!(kind, 1 | 2) {
        return failed(10047) as isize as usize;
    }
    let fd = result(unsafe { host_socket(family(af), kind | 0x80000, protocol) });
    if fd >= 0 {
        events::track(fd as usize);
    }
    fd as isize as usize
}

extern "win64" fn WSASocketW(
    af: i32, kind: i32, protocol: i32, provider: *const u8, group: u32, flags: u32,
) -> usize {
    const OVERLAPPED: u32 = 1;
    const NO_HANDLE_INHERIT: u32 = 0x80;
    if group != 0 || flags & !(OVERLAPPED | NO_HANDLE_INHERIT) != 0 {
        failed(10022);
        return usize::MAX;
    }
    let (af, kind, protocol) = if provider.is_null() {
        (af, kind, protocol)
    } else if let Some(parameters) = unsafe { catalog::socket_parameters(provider, af, kind, protocol) } {
        parameters
    } else {
        failed(10022);
        return usize::MAX;
    };
    socket(af, kind, protocol)
}

extern "win64" fn WSACreateEvent() -> usize {
    let event = unsafe { crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event == 0 {
        LAST_ERROR.set(mead_rt::guest_last_error() as i32);
    }
    event
}

extern "win64" fn WSAResetEvent(event: usize) -> i32 {
    let result = crate::sync::ResetEvent(event);
    if result == 0 {
        LAST_ERROR.set(mead_rt::guest_last_error() as i32);
    }
    result
}

extern "win64" fn WSACloseEvent(event: usize) -> i32 {
    if !crate::sync::contains_handle(event) {
        LAST_ERROR.set(6);
        return 0;
    }
    let result = crate::storage::CloseHandle(event);
    if result == 0 {
        LAST_ERROR.set(mead_rt::guest_last_error() as i32);
    }
    result
}

extern "win64" fn closesocket(fd: usize) -> i32 {
    if overlapped::close(fd) {
        0
    } else {
        failed(10038)
    }
}

fn input_address(addr: *const u8, len: i32) -> Option<[u8; 28]> {
    if addr.is_null() || !(2..=28).contains(&len) {
        return None;
    }
    let mut host = [0; 28];
    unsafe { std::ptr::copy_nonoverlapping(addr, host.as_mut_ptr(), len as usize) };
    let af = u16::from_ne_bytes([host[0], host[1]]);
    if !matches!((af, len), (2, 16) | (23, 28)) {
        return None;
    }
    host[..2].copy_from_slice(&(family(af.into()) as u16).to_ne_bytes());
    Some(host)
}

extern "win64" fn connect(fd: usize, addr: *const u8, len: i32) -> i32 {
    let Some(addr) = input_address(addr, len) else {
        return failed(10014);
    };
    let code = unsafe { host_connect(fd as i32, addr.as_ptr(), len as u32) };
    if code == 0 {
        connected(fd);
    } else if std::io::Error::last_os_error().raw_os_error() == Some(115) {
        connecting(fd);
        return failed(10035);
    }
    let result = result(code);
    if result < 0 && std::env::var_os("MEAD_TRACE_NETWORK").is_some() {
        let port = u16::from_be_bytes([addr[2], addr[3]]);
        let address = if len == 16 {
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(addr[4], addr[5], addr[6], addr[7]))
        } else {
            let octets: [u8; 16] = addr[8..24].try_into().unwrap();
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
        };
        mead_rt::log(format_args!(
            "Winsock connect({address}, port={port}) failed: {}",
            LAST_ERROR.get()
        ));
    }
    result
}

extern "win64" fn bind(fd: usize, addr: *const u8, len: i32) -> i32 {
    let Some(addr) = input_address(addr, len) else {
        return failed(10014);
    };
    result(unsafe { host_bind(fd as i32, addr.as_ptr(), len as u32) })
}

extern "win64" fn WSAConnect(
    fd: usize,
    address: *const u8,
    length: i32,
    caller_data: *const c_void,
    callee_data: *mut c_void,
    socket_qos: *const c_void,
    group_qos: *const c_void,
) -> i32 {
    if !events::known(fd) {
        return failed(10038);
    }
    if !caller_data.is_null() || !callee_data.is_null()
        || !socket_qos.is_null() || !group_qos.is_null()
    {
        return failed(10045); // No connect data or Winsock QoS provider for Linux TCP/IP.
    }
    connect(fd, address, length)
}

extern "win64" fn listen(fd: usize, backlog: i32) -> i32 {
    let result = result(unsafe { host_listen(fd as i32, backlog) });
    if result == 0 {
        listening(fd);
    }
    result
}

unsafe fn output_address(addr: *mut u8, len: *mut u32) {
    if !addr.is_null()
        && !len.is_null()
        && unsafe { len.read() } >= 2
        && unsafe { addr.cast::<u16>().read_unaligned() } == 10
    {
        unsafe {
            addr.cast::<u16>().write_unaligned(23);
        }
    }
}

unsafe extern "win64" fn accept(fd: usize, addr: *mut u8, len: *mut u32) -> usize {
    rearm(fd, 8);
    let value = result(unsafe { host_accept(fd as i32, addr, len, 0x80000) });
    if value >= 0 {
        unsafe { output_address(addr, len) };
        connected(value as usize);
    }
    value as isize as usize
}

type ConditionProc = unsafe extern "win64" fn(
    *const AcceptBuffer, *const AcceptBuffer, *mut c_void, *mut c_void,
    *const AcceptBuffer, *mut AcceptBuffer, *mut u32, usize,
) -> i32;

#[repr(C)]
struct AcceptBuffer {
    length: u32,
    data: *mut u8,
}

unsafe extern "win64" fn WSAAccept(
    fd: usize,
    address: *mut u8,
    length: *mut u32,
    condition: Option<ConditionProc>,
    context: usize,
) -> usize {
    if !events::known(fd) {
        failed(10038);
        return usize::MAX;
    }
    if !address.is_null() && (length.is_null() || unsafe { length.read_unaligned() } < 2) {
        failed(10014);
        return usize::MAX;
    }
    let Some(condition) = condition else {
        return unsafe { accept(fd, address, length) };
    };
    let mut peer = [0u8; 28];
    let mut peer_length = peer.len() as u32;
    let accepted = unsafe { accept(fd, peer.as_mut_ptr(), &mut peer_length) };
    if accepted == usize::MAX {
        return accepted;
    }
    let mut local = [0u8; 28];
    let mut local_length = local.len() as u32;
    if unsafe { getsockname(accepted, local.as_mut_ptr(), &mut local_length) } != 0 {
        closesocket(accepted);
        return usize::MAX;
    }
    let caller = AcceptBuffer { length: peer_length, data: peer.as_mut_ptr() };
    let callee = AcceptBuffer { length: local_length, data: local.as_mut_ptr() };
    let no_data = AcceptBuffer { length: 0, data: std::ptr::null_mut() };
    let mut reply = AcceptBuffer { length: 0, data: std::ptr::null_mut() };
    let mut group = 0;
    let decision = unsafe {
        condition(&caller, &no_data, std::ptr::null_mut(), std::ptr::null_mut(),
                  &callee, &mut reply, &mut group, context)
    };
    let error = match decision {
        0 if group == 0 && reply.length == 0 => {
            if address.is_null() {
                return accepted;
            }
            if unsafe { length.read_unaligned() } >= peer_length {
                unsafe {
                    std::ptr::copy_nonoverlapping(peer.as_ptr(), address, peer_length as usize);
                    length.write_unaligned(peer_length);
                }
                return accepted;
            }
            10014
        }
        1 => 10061, // CF_REJECT
        0 | 2 => 10045, // Grouping, reply data and deferred acceptance require provider support.
        _ => 10022,
    };
    closesocket(accepted);
    failed(error);
    usize::MAX
}

unsafe extern "win64" fn getpeername(fd: usize, addr: *mut u8, len: *mut u32) -> i32 {
    let value = result(unsafe { host_getpeername(fd as i32, addr, len) });
    if value == 0 {
        unsafe { output_address(addr, len) };
    }
    value
}

unsafe extern "win64" fn getsockname(fd: usize, addr: *mut u8, len: *mut u32) -> i32 {
    let value = result(unsafe { host_getsockname(fd as i32, addr, len) });
    if value == 0 {
        unsafe { output_address(addr, len) };
    }
    value
}

unsafe extern "win64" fn send(fd: usize, data: *const u8, len: i32, flags: i32) -> i32 {
    if len < 0 {
        return failed(10022);
    }
    let value = result(unsafe { host_send(fd as i32, data, len as usize, flags | 0x4000) } as i32);
    if value < 0 && LAST_ERROR.get() == 10035 {
        rearm(fd, 2);
    }
    value
}

unsafe extern "win64" fn recv(fd: usize, data: *mut u8, len: i32, flags: i32) -> i32 {
    if len < 0 {
        return failed(10022);
    }
    let value = result(unsafe { host_recv(fd as i32, data, len as usize, flags) } as i32);
    if std::env::var_os("MEAD_TRACE_INPUT").is_some() {
        mead_rt::log(format_args!(
            "Winsock recv(socket={fd}, bytes={len}) -> {value}"
        ));
    }
    rearm(fd, 1 | 4);
    value
}

extern "win64" fn shutdown(fd: usize, how: i32) -> i32 {
    result(unsafe { host_shutdown(fd as i32, how) })
}

extern "win64" fn ioctlsocket(fd: usize, request: u32, value: *mut u32) -> i32 {
    if !events::known(fd) {
        return failed(10038);
    }
    let request = match request {
        0x8004_667e => 0x5421,
        0x4004_667f => 0x541b,
        _ => return failed(10022),
    };
    result(unsafe { host_ioctl(fd as i32, request, value) })
}

unsafe extern "win64" fn getsockopt(
    fd: usize, level: i32, opt: i32, data: *mut u8, len: *mut u32,
) -> i32 {
    if !events::known(fd) {
        return failed(10038);
    }
    let (level, opt) = match (level, opt) {
        (0xffff, 4) => (1, 2),
        (0xffff, 8) => (1, 9),
        (0xffff, 0x10) => (1, 5),
        (0xffff, 0x20) => (1, 6),
        (0xffff, 0x1001) => (1, 7),
        (0xffff, 0x1002) => (1, 8),
        (0xffff, 0x1007) => (1, 4),
        (0xffff, 0x1008) => (1, 3),
        (6, 1) => (6, 1),
        (41, 27) => (41, 26),
        _ => return failed(10042),
    };
    result(unsafe { host_getsockopt(fd as i32, level, opt, data, len) })
}

pub(crate) fn resolve_ordinal(ordinal: u16) -> Option<usize> {
    let name = match ordinal {
        1 => "accept",
        2 => "bind",
        3 => "closesocket",
        4 => "connect",
        5 => "getpeername",
        6 => "getsockname",
        7 => "getsockopt",
        8 => "htonl",
        9 => "htons",
        10 => "ioctlsocket",
        11 => "inet_addr",
        12 => "inet_ntoa",
        13 => "listen",
        14 => "ntohl",
        15 => "ntohs",
        16 => "recv",
        17 => "recvfrom",
        19 => "send",
        20 => "sendto",
        21 => "setsockopt",
        22 => "shutdown",
        23 => "socket",
        51 => "gethostbyaddr",
        52 => "gethostbyname",
        53 => "getprotobyname",
        54 => "getprotobynumber",
        55 => "getservbyname",
        56 => "getservbyport",
        57 => "gethostname",
        115 => "WSAStartup",
        116 => "WSACleanup",
        111 => "WSAGetLastError",
        112 => "WSASetLastError",
        _ => return None,
    };
    resolve(name)
}

unsafe extern "win64" fn setsockopt(
    fd: usize,
    level: i32,
    opt: i32,
    data: *const u8,
    len: u32,
) -> i32 {
    let (level, opt) = match (level, opt) {
        (0xffff, 4) => (1, 2),
        (0xffff, 8) => (1, 9),
        (0xffff, 0x10) => (1, 5),
        (0xffff, 0x20) => (1, 6),
        (0xffff, 0x1001) => (1, 7),
        (0xffff, 0x1002) => (1, 8),
        (6, 1) => (6, 1),
        (41, 27) => (41, 26),
        _ => return failed(10042),
    };
    result(unsafe { host_setsockopt(fd as i32, level, opt, data, len) })
}

extern "win64" fn htonl(n: u32) -> u32 {
    n.to_be()
}
extern "win64" fn htons(n: u16) -> u16 {
    n.to_be()
}

fn write_byte_order_result<T>(socket: usize, output: *mut T, value: T) -> i32 {
    if output.is_null() {
        return failed(10014); // WSAEFAULT
    }
    if !is_socket(socket) {
        return failed(10038); // WSAENOTSOCK
    }
    unsafe { output.write_unaligned(value) };
    0
}

extern "win64" fn WSAHtonl(socket: usize, value: u32, output: *mut u32) -> i32 {
    write_byte_order_result(socket, output, value.to_be())
}

extern "win64" fn WSAHtons(socket: usize, value: u16, output: *mut u16) -> i32 {
    write_byte_order_result(socket, output, value.to_be())
}

extern "win64" fn WSANtohl(socket: usize, value: u32, output: *mut u32) -> i32 {
    write_byte_order_result(socket, output, u32::from_be(value))
}

extern "win64" fn WSANtohs(socket: usize, value: u16, output: *mut u16) -> i32 {
    write_byte_order_result(socket, output, u16::from_be(value))
}

#[test]
fn winsock_byte_order_converts_both_widths_and_rejects_bad_arguments() {
    // These APIs use the tracked socket identity without performing socket I/O.
    let fd = usize::MAX - 1;
    events::track(fd);
    let mut long = 0;
    let mut short = 0;
    assert_eq!(WSAHtonl(fd, 0x1234_5678, &mut long), 0);
    assert_eq!(long.to_ne_bytes(), [0x12, 0x34, 0x56, 0x78]);
    assert_eq!(WSANtohl(fd, long, &mut long), 0);
    assert_eq!(long, 0x1234_5678);
    assert_eq!(WSAHtons(fd, 0x1234, &mut short), 0);
    assert_eq!(short.to_ne_bytes(), [0x12, 0x34]);
    assert_eq!(WSANtohs(fd, short, &mut short), 0);
    assert_eq!(short, 0x1234);
    assert_eq!(WSANtohs(fd, short, std::ptr::null_mut()), -1);
    assert_eq!(WSAGetLastError(), 10014);
    assert!(events::forget(fd));
    assert_eq!(WSANtohs(fd, short, &mut short), -1);
    assert_eq!(WSAGetLastError(), 10038);
}

unsafe extern "win64" fn gethostname(name: *mut u8, length: i32) -> i32 {
    if length <= 0 {
        return failed(10014);
    }
    result(unsafe { host_gethostname(name, length as usize) })
}

unsafe extern "win64" fn GetHostNameW(name: *mut u16, length: i32) -> i32 {
    if name.is_null() || length <= 0 {
        return failed(10014);
    }
    let mut bytes = [0u8; 256];
    if unsafe { gethostname(bytes.as_mut_ptr(), bytes.len() as i32) } != 0 {
        return -1;
    }
    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
    let hostname = String::from_utf8_lossy(&bytes[..end]);
    if hostname.encode_utf16().count() >= length as usize {
        return failed(10014);
    }
    for (index, unit) in hostname.encode_utf16().chain([0]).enumerate() {
        unsafe { name.add(index).write_unaligned(unit) };
    }
    0
}
unsafe extern "win64" fn inet_addr(name: *const u8) -> u32 {
    unsafe { host_inet_addr(name) }
}
extern "win64" fn inet_ntoa(address: u32) -> *const u8 {
    unsafe { host_inet_ntoa(address) }
}

mod catalog;
use catalog::WSCEnumProtocols;
mod events;
mod legacy_lookup;
use legacy_lookup::{gethostbyaddr, gethostbyname, getprotobyname, getprotobynumber, getservbyname, getservbyport};
mod names;
pub(crate) mod overlapped;
use overlapped::{WSAGetOverlappedResult, WSAIoctl, WSARecv, WSARecvFrom, WSASend, WSASendTo, recvfrom, sendto};

pub(crate) fn is_socket(fd: usize) -> bool {
    events::known(fd)
}

pub(crate) use events::pump;
use events::{
    connected, connecting, listening, rearm, select, WSAAsyncSelect, WSAEnumNetworkEvents,
    WSAEventSelect,
};
use names::{
    freeaddrinfo, getaddrinfo, getnameinfo, inet_ntop, WSAAddressToStringA, WSAStringToAddressA,
    WSAStringToAddressW,
};

pub(crate) unsafe extern "win64" fn __WSAFDIsSet(socket: usize, set: *const u8) -> i32 {
    if set.is_null() {
        return 0;
    }
    let count = unsafe { set.cast::<u32>().read_unaligned() }.min(64);
    for index in 0..count as usize {
        let candidate = unsafe { set.add(8 + index * 8).cast::<usize>().read_unaligned() };
        if socket == candidate {
            return 1;
        }
    }
    0
}

pub(crate) fn resolve(name: &str) -> Option<usize> {
    macro_rules! adapters {
        ($($export:ident),*) => {
            match name {
                $(stringify!($export) => Some($export as *const () as usize),)*
                "ntohs" => Some(htons as *const () as usize),
                "ntohl" => Some(htonl as *const () as usize),
                "WSASocketA" => Some(WSASocketW as *const () as usize),
                _ => None,
            }
        };
    }
    adapters!(
        WSAStartup,
        WSACleanup,
        WSAGetLastError,
        WSCEnumProtocols,
        WSASetLastError,
        WSAHtonl,
        WSAHtons,
        WSANtohl,
        WSANtohs,
        WSASocketW,
        WSASend,
        WSARecv,
        WSARecvFrom,
        WSASendTo,
        WSAIoctl,
        WSAGetOverlappedResult,
        WSACreateEvent,
        WSAResetEvent,
        WSACloseEvent,
        WSAAsyncSelect,
        WSAEventSelect,
        WSAEnumNetworkEvents,
        socket,
        closesocket,
        connect,
        WSAConnect,
        bind,
        listen,
        accept,
        WSAAccept,
        getpeername,
        getsockname,
        send,
        sendto,
        recv,
        recvfrom,
        shutdown,
        ioctlsocket,
        getsockopt,
        setsockopt,
        htonl,
        htons,
        gethostname,
        GetHostNameW,
        gethostbyaddr,
        gethostbyname,
        getprotobyname,
        getprotobynumber,
        getservbyname,
        getservbyport,
        inet_addr,
        inet_ntoa,
        getaddrinfo,
        getnameinfo,
        __WSAFDIsSet,
        select,
        freeaddrinfo,
        inet_ntop,
        WSAAddressToStringA,
        WSAStringToAddressA,
        WSAStringToAddressW
    )
}
