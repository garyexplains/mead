//! Winsock catalog records for Mead's built-in TCP and UDP transports.

const PROVIDER: [u8; 16] = *b"mead-winsock-tcp";
const PROTOCOLS: [(i32, i32, i32, &str); 4] = [
    (2, 1, 6, "TCP/IPv4"),
    (2, 2, 17, "UDP/IPv4"),
    (23, 1, 6, "TCP/IPv6"),
    (23, 2, 17, "UDP/IPv6"),
];

#[repr(C)]
struct ProtocolHeader {
    service_flags: [u32; 4],
    provider_flags: u32,
    provider_id: [u8; 16],
    catalog_id: u32,
    chain_length: i32,
    chain_entries: [u32; 7],
    version: i32,
    family: i32,
    max_address: i32,
    min_address: i32,
    socket_type: i32,
    protocol: i32,
    protocol_max_offset: i32,
    network_byte_order: i32,
    security_scheme: i32,
    message_size: u32,
    provider_reserved: u32,
}

#[repr(C)]
pub(super) struct ProtocolInfoW {
    header: ProtocolHeader,
    name: [u16; 256],
}

const _: () = assert!(size_of::<ProtocolInfoW>() == 628);

unsafe fn catalog(
    filter: *const i32,
    output: *mut ProtocolInfoW,
    capacity: *mut u32,
) -> Result<i32, i32> {
    if capacity.is_null() {
        return Err(10014); // WSAEFAULT
    }
    let mut matches = [filter.is_null(); PROTOCOLS.len()];
    if !filter.is_null() {
        let mut terminated = false;
        for index in 0..256 {
            let number = unsafe { filter.add(index).read_unaligned() };
            if number == 0 {
                terminated = true;
                break;
            }
            for (matched, &(_, _, protocol, _)) in matches.iter_mut().zip(&PROTOCOLS) {
                *matched |= protocol == number;
            }
        }
        if !terminated {
            return Err(10022);
        }
    }
    let available = unsafe { capacity.read_unaligned() };
    let count = matches.iter().filter(|&&matched| matched).count();
    let needed = (count * size_of::<ProtocolInfoW>()) as u32;
    unsafe { capacity.write_unaligned(needed) };
    if needed == 0 {
        return Ok(0);
    }
    if available < needed {
        return Err(10055); // WSAENOBUFS
    }
    if output.is_null() {
        return Err(10014);
    }
    let mut index = 0;
    for (id, ((family, socket_type, protocol, name), matched)) in
        PROTOCOLS.into_iter().zip(matches).enumerate()
    {
        if !matched {
            continue;
        }
        let address_length = if family == 2 { 16 } else { 28 };
        let catalog_id = id as u32 + 1;
        let datagram = socket_type == 2;
        let service_flags = if datagram {
            // Connectionless, message-oriented, and IPv4 broadcast.
            0x09 | if family == 2 { 0x200 } else { 0 }
        } else {
            0x26 // Guaranteed delivery and order, graceful close.
        };
        let mut chain_entries = [0; 7];
        chain_entries[0] = catalog_id;
        let mut wide_name = [0; 256];
        for (slot, unit) in wide_name.iter_mut().zip(name.encode_utf16()) {
            *slot = unit;
        }
        let record = ProtocolInfoW {
            header: ProtocolHeader {
                service_flags: [service_flags, 0, 0, 0],
                provider_flags: 8, // PFL_MATCHES_PROTOCOL_ZERO
                provider_id: PROVIDER,
                catalog_id,
                chain_length: 1,
                chain_entries,
                version: 2,
                family,
                max_address: address_length,
                min_address: address_length,
                socket_type,
                protocol,
                protocol_max_offset: 0,
                network_byte_order: 0,
                security_scheme: 0,
                message_size: if !datagram {
                    0
                } else if family == 2 {
                    65_507
                } else {
                    65_527
                },
                provider_reserved: 0,
            },
            name: wide_name,
        };
        unsafe { output.add(index).write_unaligned(record) };
        index += 1;
    }
    Ok(count as i32)
}

pub(super) unsafe extern "win64" fn WSCEnumProtocols(
    filter: *const i32,
    output: *mut ProtocolInfoW,
    capacity: *mut u32,
    error: *mut i32,
) -> i32 {
    if error.is_null() {
        return super::failed(10014);
    }
    match unsafe { catalog(filter, output, capacity) } {
        Ok(count) => count,
        Err(code) => {
            unsafe { error.write_unaligned(code) };
            -1
        }
    }
}

pub(super) unsafe fn socket_parameters(
    info: *const u8,
    family: i32,
    socket_type: i32,
    protocol: i32,
) -> Option<(i32, i32, i32)> {
    let header = unsafe { info.cast::<ProtocolHeader>().read_unaligned() };
    let index = header.catalog_id.checked_sub(1)? as usize;
    let &(default_family, default_type, default_protocol, _) = PROTOCOLS.get(index)?;
    if header.provider_id != PROVIDER || header.chain_length != 1 {
        return None;
    }
    if ![-1, 0, default_family].contains(&family)
        || ![-1, 0, default_type].contains(&socket_type)
        || ![-1, 0, default_protocol].contains(&protocol)
    {
        return None;
    }
    Some((default_family, default_type, default_protocol))
}
