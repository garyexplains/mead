//! Win64 IP Helper adapter enumeration backed by the Linux network namespace.

use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_void};
use std::ptr::{null_mut, write_unaligned};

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
    let count = interfaces.len();
    let address_count = if skip_unicast {
        0
    } else {
        interfaces
            .values()
            .map(|interface| interface.addresses.len())
            .sum()
    };
    let Ok(needed) = u32::try_from(count * ADAPTER_SLOT + address_count * UNICAST_SLOT) else {
        return 8;
    };
    let capacity = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(needed) };
    if output.is_null() || capacity < needed {
        return 111; // ERROR_BUFFER_OVERFLOW
    }
    unsafe { output.write_bytes(0, needed as usize) };
    let mut address_offset = count * ADAPTER_SLOT;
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
    while !adapter.is_null() {
        assert!(range.contains(&adapter));
        let unicast = unsafe { adapter.add(24).cast::<*const u8>().read_unaligned() };
        assert!(range.contains(&unicast));
        let socket = unsafe { unicast.add(16).cast::<*const u8>().read_unaligned() };
        assert!(range.contains(&socket));
        let family = unsafe { socket.cast::<u16>().read_unaligned() };
        found |= matches!(family, AF_INET | AF_INET6);
        adapter = unsafe { adapter.add(8).cast::<*const u8>().read_unaligned() };
    }
    assert!(found);
}
