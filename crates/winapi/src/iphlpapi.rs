//! Win64 IP Helper adapter enumeration backed by the Linux network namespace.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, c_char, c_void};
use std::ptr::{null_mut, write_unaligned};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const LINUX_AF_INET6: u16 = 10;
const LINUX_AF_PACKET: u16 = 17;

#[repr(C)]
struct IfAddrs {
    next: *mut IfAddrs,
    name: *const c_char,
    flags: u32,
    address: *const u8,
    netmask: *const u8,
    broadcast: *const u8,
    data: *const c_void,
}

unsafe extern "C" {
    fn getifaddrs(list: *mut *mut IfAddrs) -> i32;
    fn freeifaddrs(list: *mut IfAddrs);
    fn if_nametoindex(name: *const c_char) -> u32;
}

struct Interface {
    flags: u32,
    name: Vec<u8>,
    mac: [u8; 8],
    mac_length: u32,
    addresses: Vec<Address>,
}

struct Address {
    bytes: [u8; 28],
    family: u16,
    prefix: u8,
}

fn interfaces() -> Result<BTreeMap<u32, Interface>, u32> {
    let mut list = null_mut();
    if unsafe { getifaddrs(&mut list) } != 0 {
        return Err(crate::storage::file_error(&std::io::Error::last_os_error()));
    }
    let mut result = BTreeMap::new();
    let mut current = list;
    while let Some(entry) = unsafe { current.as_ref() } {
        current = entry.next;
        if entry.name.is_null() || entry.address.is_null() {
            continue;
        }
        let index = unsafe { if_nametoindex(entry.name) };
        if index == 0 {
            continue;
        }
        let interface = result.entry(index).or_insert_with(|| Interface {
            flags: entry.flags,
            name: unsafe { CStr::from_ptr(entry.name) }
                .to_bytes_with_nul()
                .to_vec(),
            mac: [0; 8],
            mac_length: 0,
            addresses: Vec::new(),
        });
        let family = unsafe { entry.address.cast::<u16>().read_unaligned() };
        if family == LINUX_AF_PACKET {
            let length = usize::from(unsafe { entry.address.add(11).read() }).min(8);
            unsafe {
                std::ptr::copy_nonoverlapping(
                    entry.address.add(12),
                    interface.mac.as_mut_ptr(),
                    length,
                )
            };
            interface.mac_length = length as u32;
            continue;
        }
        let (family, length, address_start, address_end) = match family {
            AF_INET => (AF_INET, 16, 4, 8),
            LINUX_AF_INET6 => (AF_INET6, 28, 8, 24),
            _ => continue,
        };
        let mut bytes = [0; 28];
        unsafe { std::ptr::copy_nonoverlapping(entry.address, bytes.as_mut_ptr(), length) };
        bytes[..2].copy_from_slice(&family.to_le_bytes());
        let prefix = if entry.netmask.is_null() {
            0
        } else {
            let mask = unsafe {
                std::slice::from_raw_parts(
                    entry.netmask.add(address_start),
                    address_end - address_start,
                )
            };
            mask.iter().map(|byte| byte.count_ones()).sum::<u32>() as u8
        };
        interface.addresses.push(Address {
            bytes,
            family,
            prefix,
        });
    }
    if !list.is_null() {
        unsafe { freeifaddrs(list) };
    }
    Ok(result)
}

const DNS_SLOT: usize = 64;

fn resolver_addresses(family: u32) -> Vec<Address> {
    let mut addresses = Vec::new();
    let config = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    for line in config.lines() {
        let mut fields = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(server) = fields.next() else {
            continue;
        };
        let (ip, scope) = server.split_once('%').unwrap_or((server, ""));
        let mut bytes = [0; 28];
        let address_family = match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                bytes[4..8].copy_from_slice(&ip.octets());
                AF_INET
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                bytes[8..24].copy_from_slice(&ip.octets());
                let index = scope.parse::<u32>().unwrap_or_else(|_| {
                    std::ffi::CString::new(scope)
                        .map_or(0, |name| unsafe { if_nametoindex(name.as_ptr()) })
                });
                bytes[24..28].copy_from_slice(&index.to_ne_bytes());
                AF_INET6
            }
            Err(_) => continue,
        };
        if family != 0 && family != u32::from(address_family) {
            continue;
        }
        bytes[..2].copy_from_slice(&address_family.to_ne_bytes());
        bytes[2..4].copy_from_slice(&53u16.to_be_bytes());
        if !addresses
            .iter()
            .any(|address: &Address| address.bytes == bytes)
        {
            addresses.push(Address {
                bytes,
                family: address_family,
                prefix: 0,
            });
        }
    }
    addresses
}

// A Win64 IP_ADAPTER_ADDRESSES_LH followed by inline storage for its names.
const ADAPTER_SIZE: usize = 448;
const NAME_SPACE: usize = 16;
const ADAPTER_SLOT: usize = ADAPTER_SIZE + NAME_SPACE * 3;
// A Win64 IP_ADAPTER_UNICAST_ADDRESS_LH followed by its sockaddr.
const UNICAST_SIZE: usize = 64;
const UNICAST_SLOT: usize = UNICAST_SIZE + 32;

pub unsafe extern "win64" fn GetAdaptersAddresses(
    family: u32,
    flags: u32,
    reserved: usize,
    output: *mut u8,
    size: *mut u32,
) -> u32 {
    if size.is_null() || reserved != 0 || !matches!(family, 0 | 2 | 23) {
        return 87;
    }
    let mut interfaces = match interfaces() {
        Ok(interfaces) => interfaces,
        Err(error) => return error,
    };
    interfaces.retain(|_, interface| {
        interface
            .addresses
            .retain(|address| family == 0 || family == u32::from(address.family));
        !interface.addresses.is_empty() || flags & 0x0100 != 0 // GAA_FLAG_INCLUDE_ALL_INTERFACES
    });
    if interfaces.is_empty() {
        return 232; // ERROR_NO_DATA
    }
    let skip_unicast = flags & 1 != 0;
    let servers = if flags & 8 == 0 {
        resolver_addresses(family)
    } else {
        Vec::new()
    };
    // resolv.conf describes the namespace as a whole. Publish it once.
    let dns_adapter = interfaces
        .iter()
        .find(|(_, interface)| interface.flags & (1 | 8) == 1)
        .or_else(|| {
            interfaces
                .iter()
                .find(|(_, interface)| interface.flags & 1 != 0)
        })
        .map(|(&index, _)| index);
    let dns_size = if dns_adapter.is_some() {
        servers.len() * DNS_SLOT
    } else {
        0
    };
    let count = interfaces.len();
    let address_count = if skip_unicast {
        0
    } else {
        interfaces
            .values()
            .map(|interface| interface.addresses.len())
            .sum()
    };
    let Ok(needed) = u32::try_from(count * ADAPTER_SLOT + address_count * UNICAST_SLOT + dns_size)
    else {
        return 8;
    };
    let capacity = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(needed) };
    if output.is_null() || capacity < needed {
        return 111; // ERROR_BUFFER_OVERFLOW
    }
    unsafe { output.write_bytes(0, needed as usize) };
    let mut address_offset = count * ADAPTER_SLOT;
    let dns_offset = address_offset + address_count * UNICAST_SLOT;
    for (position, (index, interface)) in interfaces.into_iter().enumerate() {
        let adapter = unsafe { output.add(position * ADAPTER_SLOT) };
        let name = unsafe { adapter.add(ADAPTER_SIZE) };
        let wide = unsafe { name.add(NAME_SPACE).cast::<u16>() };
        let narrow_length = interface.name.len().min(NAME_SPACE);
        unsafe {
            std::ptr::copy_nonoverlapping(interface.name.as_ptr(), name, narrow_length);
            name.add(NAME_SPACE - 1).write(0);
            let text = String::from_utf8_lossy(&interface.name);
            for (offset, unit) in text.encode_utf16().take(NAME_SPACE - 1).enumerate() {
                write_unaligned(wide.add(offset), unit);
            }
            put(adapter, 0, ADAPTER_SIZE as u32);
            put(adapter, 4, index);
            put(adapter, 16, name);
            put(adapter, 56, wide.add(NAME_SPACE - 1)); // empty DNS suffix
            put(adapter, 64, wide);
            if flags & 0x0020 == 0 {
                put(adapter, 72, wide);
            }
            put(adapter, 80, interface.mac);
            put(adapter, 88, interface.mac_length);
            put(
                adapter,
                100,
                if interface.flags & 8 != 0 { 24u32 } else { 6 },
            );
            put(
                adapter,
                104,
                if interface.flags & 1 != 0 { 1u32 } else { 2 },
            );
            if position + 1 < count {
                put(adapter, 8, adapter.add(ADAPTER_SLOT));
            }
        }
        if dns_adapter == Some(index) && !servers.is_empty() {
            unsafe {
                let first = output.add(dns_offset);
                put(adapter, 48, first);
                for (position, server) in servers.iter().enumerate() {
                    let node = first.add(position * DNS_SLOT);
                    let socket = node.add(32);
                    put(node, 0, 32u32);
                    if position + 1 < servers.len() {
                        put(node, 8, node.add(DNS_SLOT));
                    }
                    put(node, 16, socket);
                    // 32 bytes of node followed by 28 bytes of sockaddr.
                    put(node, 24, if server.family == AF_INET { 16u32 } else { 28 });
                    put(socket, 0, server.bytes);
                }
            }
        }
        let v4 = interface
            .addresses
            .iter()
            .any(|address| address.family == AF_INET);
        let v6 = interface
            .addresses
            .iter()
            .any(|address| address.family == AF_INET6);
        unsafe {
            put(adapter, 92, (u32::from(v4) << 7) | (u32::from(v6) << 8));
            if v6 {
                put(adapter, 108, index);
            }
        }
        if skip_unicast || interface.addresses.is_empty() {
            continue;
        }
        unsafe { put(adapter, 24, output.add(address_offset)) };
        let count = interface.addresses.len();
        for (position, address) in interface.addresses.into_iter().enumerate() {
            let unicast = unsafe { output.add(address_offset) };
            address_offset += UNICAST_SLOT;
            unsafe {
                let socket = unicast.add(UNICAST_SIZE);
                put(socket, 0, address.bytes);
                put(unicast, 0, UNICAST_SIZE as u32);
                put(unicast, 16, socket);
                put(
                    unicast,
                    24,
                    if address.family == AF_INET { 16u32 } else { 28 },
                );
                put(unicast, 40, 4u32); // IpDadStatePreferred
                put(unicast, 56, address.prefix);
                if position + 1 < count {
                    put(unicast, 8, output.add(address_offset));
                }
            }
        }
    }
    0
}

unsafe fn put<T>(base: *mut u8, offset: usize, value: T) {
    unsafe { write_unaligned(base.add(offset).cast::<T>(), value) }
}

#[cfg(test)]
#[test]
fn adapter_buffer_contains_linked_unicast_addresses() {
    let mut size = 0;
    assert_eq!(
        unsafe { GetAdaptersAddresses(0, 0, 0, null_mut(), &mut size) },
        111
    );
    let mut buffer = vec![0u8; size as usize];
    assert_eq!(
        unsafe { GetAdaptersAddresses(0, 0, 0, buffer.as_mut_ptr(), &mut size) },
        0
    );
    let range = buffer.as_ptr_range();
    let mut adapter = buffer.as_ptr();
    let mut found = false;
    let mut dns_addresses = Vec::new();
    while !adapter.is_null() {
        assert!(range.contains(&adapter));
        let unicast = unsafe { adapter.add(24).cast::<*const u8>().read_unaligned() };
        assert!(range.contains(&unicast));
        let socket = unsafe { unicast.add(16).cast::<*const u8>().read_unaligned() };
        assert!(range.contains(&socket));
        let family = unsafe { socket.cast::<u16>().read_unaligned() };
        found |= matches!(family, AF_INET | AF_INET6);
        let mut dns = unsafe { adapter.add(48).cast::<*const u8>().read_unaligned() };
        while !dns.is_null() {
            assert!(range.contains(&dns));
            let socket = unsafe { dns.add(16).cast::<*const u8>().read_unaligned() };
            assert!(range.contains(&socket));
            dns_addresses.push(unsafe { socket.cast::<[u8; 28]>().read_unaligned() });
            dns = unsafe { dns.add(8).cast::<*const u8>().read_unaligned() };
        }
        adapter = unsafe { adapter.add(8).cast::<*const u8>().read_unaligned() };
    }
    assert!(found);
    let expected: Vec<_> = resolver_addresses(0)
        .into_iter()
        .map(|entry| entry.bytes)
        .collect();
    assert_eq!(dns_addresses, expected);
}

fn address_snapshot() -> Result<Vec<(u32, [u8; 28], u8)>, u32> {
    let mut addresses = Vec::new();
    for (index, interface) in interfaces()? {
        addresses.extend(
            interface
                .addresses
                .into_iter()
                .map(|address| (index, address.bytes, address.prefix)),
        );
    }
    addresses.sort_unstable();
    Ok(addresses)
}

static ADDRESS_WATCHES: LazyLock<Mutex<HashMap<usize, Arc<usize>>>> =
    LazyLock::new(Default::default);

pub unsafe extern "win64" fn NotifyAddrChange(handle: *mut usize, overlapped: *mut usize) -> u32 {
    let baseline = match address_snapshot() {
        Ok(addresses) => addresses,
        Err(error) => return error,
    };
    if overlapped.is_null() {
        loop {
            std::thread::sleep(Duration::from_millis(500));
            match address_snapshot() {
                Ok(current) if current == baseline => {}
                Ok(_) => return 0,
                Err(error) => return error,
            }
        }
    }
    if handle.is_null() {
        return 87;
    }
    let guest_event = unsafe { overlapped.add(3).read_unaligned() } & !1;
    let created = guest_event == 0;
    let mut watches = ADDRESS_WATCHES.lock().unwrap();
    let request = overlapped as usize;
    if watches.contains_key(&request) {
        return 87;
    }
    let guest_event = if created {
        unsafe { crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }
    } else {
        guest_event
    };
    let event = match crate::sync::duplicate_event_for_signal(guest_event) {
        Ok(event) => event,
        Err(error) => {
            if created && guest_event != 0 {
                crate::storage::CloseHandle(guest_event);
            }
            return error;
        }
    };
    let registration = Arc::new(event);
    let worker_registration = registration.clone();
    let worker = std::thread::Builder::new()
        .name("mead-address-watch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let current = address_snapshot();
                let mut watches = ADDRESS_WATCHES.lock().unwrap();
                if !watches
                    .get(&request)
                    .is_some_and(|entry| Arc::ptr_eq(entry, &worker_registration))
                {
                    break;
                }
                if current.as_ref().is_ok_and(|current| *current == baseline) {
                    continue;
                }
                let status = current
                    .err()
                    .map_or(0, |error| 0xc007_0000 | error as usize);
                unsafe { (request as *mut usize).write_unaligned(status) };
                watches.remove(&request);
                crate::sync::SetEvent(event);
                break;
            }
            crate::storage::CloseHandle(event);
        });
    if worker.is_err() {
        crate::storage::CloseHandle(event);
        if created {
            crate::storage::CloseHandle(guest_event);
        }
        return 8;
    }
    unsafe {
        overlapped.write_unaligned(0x103); // STATUS_PENDING
        overlapped.add(1).write_unaligned(0);
        handle.write_unaligned(guest_event);
    }
    watches.insert(request, registration);
    997 // ERROR_IO_PENDING
}

pub unsafe extern "win64" fn CancelIPChangeNotify(overlapped: *mut usize) -> i32 {
    let mut watches = ADDRESS_WATCHES.lock().unwrap();
    let Some(event) = watches.remove(&(overlapped as usize)) else {
        mead_rt::set_guest_last_error(1168);
        return 0;
    };
    unsafe { overlapped.write_unaligned(0xc000_0120) }; // STATUS_CANCELLED
    crate::sync::SetEvent(*event);
    1
}

#[cfg(test)]
#[test]
fn address_notification_can_be_cancelled_while_pending() {
    let event = unsafe { crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    assert_ne!(event, 0);
    let mut handle = 0;
    let mut overlapped = [0, 0, 0, event];
    assert_eq!(
        unsafe { NotifyAddrChange(&mut handle, overlapped.as_mut_ptr()) },
        997
    );
    assert_eq!(overlapped[0], 0x103);
    assert_eq!(crate::sync::WaitForSingleObject(event, 0), 0x102);
    assert_eq!(unsafe { CancelIPChangeNotify(overlapped.as_mut_ptr()) }, 1);
    assert_eq!(crate::sync::WaitForSingleObject(event, 0), 0);
    assert_eq!(overlapped[0], 0xc000_0120);
    assert_eq!(crate::storage::CloseHandle(event), 1);
}
