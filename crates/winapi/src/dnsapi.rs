//! DNS message and resolver helpers for Linux guests.

unsafe fn dns_name(name: *const u16, disable_idn: bool) -> Option<String> {
    let mut units = Vec::new();
    for offset in 0..=255 {
        let unit = unsafe { name.add(offset).read_unaligned() };
        if unit == 0 {
            break;
        }
        if offset == 255 {
            return None;
        }
        units.push(unit);
    }
    let Ok(text) = String::from_utf16(&units) else {
        return None;
    };
    if !text.is_ascii() {
        if disable_idn {
            return None;
        }
        let mut output = [0u16; 255];
        let count = unsafe {
            crate::kernel32::IdnToAscii(
                0,
                units.as_ptr(),
                units.len() as i32,
                output.as_mut_ptr(),
                output.len() as i32,
            )
        };
        if count <= 0 {
            return None;
        }
        return String::from_utf16(&output[..count as usize]).ok();
    }
    Some(text)
}

pub unsafe extern "win64" fn DnsWriteQuestionToBuffer_W(
    buffer: *mut u8,
    size: *mut u32,
    name: *const u16,
    record_type: u16,
    transaction_id: u16,
    recurse: i32,
) -> i32 {
    if size.is_null() || name.is_null() {
        return 0;
    }
    let Some(text) = (unsafe { dns_name(name, false) }) else {
        return 0;
    };
    if text.is_empty() {
        return 0;
    }
    let domain = text.strip_suffix('.').unwrap_or(&text);
    let mut packet = [0u8; 12 + 255 + 4];
    packet[..2].copy_from_slice(&transaction_id.to_be_bytes());
    packet[2] = u8::from(recurse != 0);
    packet[5] = 1; // One question.
    let mut end = 12;
    if !domain.is_empty() {
        for label in domain.split('.') {
            if label.is_empty() || label.len() > 63 || end + label.len() + 1 >= 12 + 255 {
                return 0;
            }
            packet[end] = label.len() as u8;
            end += 1;
            packet[end..end + label.len()].copy_from_slice(label.as_bytes());
            end += label.len();
        }
    }
    end += 1; // Root label.
    packet[end..end + 2].copy_from_slice(&record_type.to_be_bytes());
    packet[end + 3] = 1; // Internet class.
    end += 4;
    let capacity = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(end as u32) };
    if buffer.is_null() || capacity < end as u32 {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, end) };
    1
}

#[test]
fn encodes_a_recursive_dns_question_and_reports_required_size() {
    let name: Vec<u16> = "_test.example.".encode_utf16().chain([0]).collect();
    let expected =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05_test\x07example\x00\x00\x21\x00\x01";
    let mut output = [0xab; 64];
    let mut size = 1;
    let call = |output, size| unsafe {
        DnsWriteQuestionToBuffer_W(output, size, name.as_ptr(), 33, 0x1234, 1)
    };
    assert_eq!(call(output.as_mut_ptr(), &mut size), 0);
    assert_eq!(size as usize, expected.len());
    assert_eq!(output, [0xab; 64]);
    assert_eq!(call(output.as_mut_ptr(), &mut size), 1);
    assert_eq!(&output[..size as usize], expected);
}

const BAD_PACKET: u32 = 9502;

#[repr(C)]
struct DnsRecord {
    next: *mut DnsRecord,
    name: *mut u16,
    kind: u16,
    data_len: u16,
    flags: u32,
    ttl: u32,
    reserved: u32,
}

fn read_name(packet: &[u8], cursor: &mut usize, limit: usize) -> Result<Vec<u16>, u32> {
    let mut offset = *cursor;
    let mut boundary = limit;
    let mut name = Vec::new();
    let mut jumped = false;
    let mut expanded_len = 1;
    loop {
        let tag = *packet
            .get(offset)
            .filter(|_| offset < boundary)
            .ok_or(BAD_PACKET)?;
        if tag >= 0xc0 {
            let low = *packet
                .get(offset + 1)
                .filter(|_| offset + 1 < boundary)
                .ok_or(BAD_PACKET)?;
            let target = (usize::from(tag & 0x3f) << 8) | usize::from(low);
            // Compression pointers refer to earlier names. Tightening the boundary also
            // rejects cycles where a label at the target leads back to this pointer.
            if target < 12 || target >= offset {
                return Err(BAD_PACKET);
            }
            if !jumped {
                *cursor = offset + 2;
                jumped = true;
            }
            boundary = offset;
            offset = target;
            continue;
        }
        if tag > 63 {
            return Err(BAD_PACKET);
        }
        offset += 1;
        if tag == 0 {
            if !jumped {
                *cursor = offset;
            }
            if name.is_empty() {
                name.push(u16::from(b'.'));
            }
            name.push(0);
            return Ok(name);
        }
        let end = offset + usize::from(tag);
        expanded_len += usize::from(tag) + 1;
        if end > boundary || expanded_len > 255 {
            return Err(BAD_PACKET);
        }
        if !name.is_empty() {
            name.push(u16::from(b'.'));
        }
        for character in String::from_utf8_lossy(&packet[offset..end]).chars() {
            if matches!(character, '.' | '\\') {
                name.push(u16::from(b'\\'));
            }
            name.extend_from_slice(character.encode_utf16(&mut [0; 2]));
        }
        offset = end;
    }
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

type RecordData = (Vec<u8>, Vec<(usize, Vec<u16>)>);

fn decode_data(packet: &[u8], kind: u16, start: usize, end: usize) -> Result<RecordData, u32> {
    let wire = &packet[start..end];
    let mut names = Vec::new();
    let mut cursor = start;
    let data = match kind {
        1 if wire.len() == 4 => return Ok((wire.to_vec(), names)),
        28 if wire.len() == 16 => return Ok((wire.to_vec(), names)),
        1 | 28 => return Err(BAD_PACKET),
        10 | 41 => {
            let mut data = if kind == 10 {
                (wire.len() as u32).to_ne_bytes().to_vec()
            } else {
                let mut header = vec![0; 4];
                header[..2].copy_from_slice(&(wire.len() as u16).to_ne_bytes());
                header
            };
            data.extend_from_slice(wire);
            return Ok((data, names));
        }
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 => {
            names.push((0, read_name(packet, &mut cursor, end)?));
            vec![0; 12]
        }
        15 | 18 | 21 | 33 => {
            let field_count = if kind == 33 { 3 } else { 1 };
            cursor += field_count * 2;
            if cursor >= end {
                return Err(BAD_PACKET);
            }
            names.push((0, read_name(packet, &mut cursor, end)?));
            let mut data = vec![
                0;
                if kind == 33 {
                    16 + names[0].1.len() * 2
                } else {
                    20
                }
            ];
            for (index, field) in wire.chunks_exact(2).take(field_count).enumerate() {
                let offset = 8 + index * 2;
                data[offset..offset + 2].copy_from_slice(&word(field).to_ne_bytes());
            }
            data
        }
        6 | 14 | 17 => {
            names.push((0, read_name(packet, &mut cursor, end)?));
            names.push((8, read_name(packet, &mut cursor, end)?));
            let mut data = vec![0; if kind == 6 { 40 } else { 16 }];
            if kind == 6 {
                if end - cursor != 20 {
                    return Err(BAD_PACKET);
                }
                for (dest, src) in data[16..36]
                    .chunks_exact_mut(4)
                    .zip(packet[cursor..end].chunks_exact(4))
                {
                    dest.copy_from_slice(
                        &u32::from_be_bytes(src.try_into().unwrap()).to_ne_bytes(),
                    );
                }
                cursor = end;
            }
            data
        }
        13 | 16 | 19 | 20 => {
            while cursor < end {
                let length = usize::from(packet[cursor]);
                cursor += 1;
                if cursor + length > end {
                    return Err(BAD_PACKET);
                }
                let text = String::from_utf8_lossy(&packet[cursor..cursor + length]);
                names.push((
                    8 + names.len() * 8,
                    text.encode_utf16().chain([0]).collect(),
                ));
                cursor += length;
            }
            let mut data = vec![0; 8 + names.len() * 8];
            data[..4].copy_from_slice(&(names.len() as u32).to_ne_bytes());
            data
        }
        _ => return Err(9004),
    };
    if cursor != end {
        return Err(BAD_PACKET);
    }
    Ok((data, names))
}

struct RecordList(*mut DnsRecord);

impl Drop for RecordList {
    fn drop(&mut self) {
        unsafe { DnsFree(self.0.cast(), 1) };
    }
}

fn extract_records(packet: &[u8]) -> Result<*mut DnsRecord, u32> {
    let mut counts = packet[4..12]
        .chunks_exact(2)
        .map(|n| u16::from_ne_bytes([n[0], n[1]]));
    let questions = counts.next().unwrap();
    let answers = counts.next().unwrap();
    if packet[2] & 0x80 != 0 && answers == 0 {
        return Err(BAD_PACKET);
    }
    let mut cursor = 12;
    for _ in 0..questions {
        read_name(packet, &mut cursor, packet.len())?;
        cursor += 4;
        if cursor > packet.len() {
            return Err(BAD_PACKET);
        }
    }
    let mut list = RecordList(std::ptr::null_mut());
    let mut tail = &mut list.0 as *mut *mut DnsRecord;
    for (section, count) in std::iter::once(answers).chain(counts).enumerate() {
        for _ in 0..count {
            let name = read_name(packet, &mut cursor, packet.len())?;
            let header = packet.get(cursor..cursor + 10).ok_or(BAD_PACKET)?;
            let kind = word(header);
            cursor += 10;
            let end = cursor + usize::from(word(&header[8..]));
            if end > packet.len() {
                return Err(BAD_PACKET);
            }
            let start = cursor;
            cursor = end;
            if section == 1 {
                continue; // Authority records are skipped by the Windows API.
            }

            let (data, names) = decode_data(packet, kind, start, end)?;
            let data_len = u16::try_from(data.len()).map_err(|_| BAD_PACKET)?;
            let name_bytes =
                (name.len() + names.iter().map(|(_, name)| name.len()).sum::<usize>()) * 2;
            let header_size = std::mem::size_of::<DnsRecord>();
            // Keep strings in the same allocation as the record, so DnsFree can
            // release the list without interpreting type-specific fields.
            let data_capacity = data.len().max(40).next_multiple_of(2);
            let record = unsafe { libc::calloc(1, header_size + data_capacity + name_bytes) }
                .cast::<DnsRecord>();
            if record.is_null() {
                return Err(8);
            }
            unsafe {
                let data_ptr = record.cast::<u8>().add(header_size);
                let owner = data_ptr.add(data_capacity).cast::<u16>();
                record.write(DnsRecord {
                    next: std::ptr::null_mut(),
                    name: owner,
                    kind,
                    data_len,
                    flags: (section as u32 + 1) | (1 << 3),
                    ttl: u32::from_be_bytes(header[4..8].try_into().unwrap()),
                    reserved: 0,
                });
                std::ptr::copy_nonoverlapping(data.as_ptr(), data_ptr, data.len());
                std::ptr::copy_nonoverlapping(name.as_ptr(), owner, name.len());
                let mut string_ptr = owner.add(name.len());
                for (offset, text) in names {
                    data_ptr.add(offset).cast::<*mut u16>().write(string_ptr);
                    std::ptr::copy_nonoverlapping(text.as_ptr(), string_ptr, text.len());
                    string_ptr = string_ptr.add(text.len());
                }
                tail.write(record);
                tail = &raw mut (*record).next;
            }
        }
    }
    if cursor != packet.len() {
        return Err(BAD_PACKET);
    }
    Ok(std::mem::replace(&mut list.0, std::ptr::null_mut()))
}

pub unsafe extern "win64" fn DnsExtractRecordsFromMessage_W(
    message: *const u8,
    length: u16,
    result: *mut *mut std::ffi::c_void,
) -> u32 {
    if message.is_null() || result.is_null() || length < 13 {
        return 87;
    }
    let packet = unsafe { std::slice::from_raw_parts(message, usize::from(length)) };
    match extract_records(packet) {
        Ok(records) => {
            unsafe { result.write_unaligned(records.cast()) };
            0
        }
        Err(status) => status,
    }
}

pub unsafe extern "win64" fn DnsFree(mut data: *mut std::ffi::c_void, kind: u32) {
    match kind {
        0 => unsafe { libc::free(data) },
        1 => {
            while !data.is_null() {
                let next = unsafe { (*data.cast::<DnsRecord>()).next };
                unsafe { libc::free(data) };
                data = next.cast();
            }
        }
        _ => {}
    }
}

#[test]
fn extracts_compressed_srv_target_and_rejects_pointer_cycle() {
    let mut packet = vec![0; 12];
    packet[2] = 0x80;
    packet[4..6].copy_from_slice(&1u16.to_ne_bytes());
    packet[6..8].copy_from_slice(&1u16.to_ne_bytes());
    packet.extend_from_slice(b"\x07example\x00\x00\x21\x00\x01");
    let answer = packet.len();
    packet.extend_from_slice(
        b"\xc0\x0c\x00\x21\x00\x01\x00\x00\x00\x3c\x00\x08\x00\x05\x00\x0a\x01\xbb\xc0\x0c",
    );
    let mut result = std::ptr::null_mut();
    let length = packet.len() as u16;
    unsafe {
        assert_eq!(
            DnsExtractRecordsFromMessage_W(packet.as_ptr(), length, &mut result),
            0
        );
        let list = RecordList(result.cast());
        let record = &*list.0;
        assert!(record.next.is_null());
        assert_eq!(
            (record.kind, record.flags, record.ttl, record.data_len),
            (33, 9, 60, 32)
        );
        let data = list.0.add(1).cast::<u8>();
        let target = data.cast::<*const u16>().read();
        let fields = std::slice::from_raw_parts(data.add(8).cast::<u16>(), 3);
        assert_eq!(fields, [5, 10, 443]);
        let name: Vec<u16> = "example".encode_utf16().chain([0]).collect();
        assert_eq!(std::slice::from_raw_parts(target, name.len()), name);
        drop(list);

        packet[answer + 1] = answer as u8;
        result = std::ptr::null_mut();
        assert_eq!(
            DnsExtractRecordsFromMessage_W(packet.as_ptr(), length, &mut result),
            BAD_PACKET
        );
        assert!(result.is_null());
    }
}

#[repr(C)]
pub struct DnsQueryRequest {
    version: u32,
    name: *const u16,
    record_type: u16,
    options: u64,
    servers: *const std::ffi::c_void,
    interface_index: u32,
    completion: *const std::ffi::c_void,
    context: *mut std::ffi::c_void,
}

#[repr(C)]
pub struct DnsQueryResult {
    version: u32,
    status: u32,
    options: u64,
    records: *mut DnsRecord,
    reserved: *mut std::ffi::c_void,
}

const QUERY_NO_HOSTS_FILE: u64 = 0x40;
const QUERY_WIRE_ONLY: u64 = 0x100;
const QUERY_NO_MULTICAST: u64 = 0x800;
const QUERY_TREAT_AS_FQDN: u64 = 0x1000;
const QUERY_DISABLE_IDN_ENCODING: u64 = 0x0020_0000;
const QUERY_BYPASS_CACHE: u64 = 0x8;
const QUERY_NO_NETBT: u64 = 0x80;
const WIRE_QUERY_OPTIONS: u64 = QUERY_NO_HOSTS_FILE
    | QUERY_WIRE_ONLY
    | QUERY_NO_MULTICAST
    | QUERY_TREAT_AS_FQDN
    | QUERY_DISABLE_IDN_ENCODING
    | QUERY_BYPASS_CACHE
    | QUERY_NO_NETBT;

unsafe extern "C" {
    fn res_search(
        name: *const libc::c_char,
        class: libc::c_int,
        record_type: libc::c_int,
        answer: *mut u8,
        capacity: libc::c_int,
    ) -> libc::c_int;
    fn __h_errno_location() -> *const libc::c_int;
}

fn resolve_wire(name: &std::ffi::CStr, record_type: u16) -> Result<*mut DnsRecord, u32> {
    let mut response = vec![0; usize::from(u16::MAX)];
    let length = unsafe {
        res_search(
            name.as_ptr(),
            1, // Internet class.
            i32::from(record_type),
            response.as_mut_ptr(),
            response.len() as i32,
        )
    };
    if length < 0 {
        return Err(match unsafe { *__h_errno_location() } {
            1 => 9003, // HOST_NOT_FOUND
            2 => 9002, // TRY_AGAIN
            4 => 9501, // NO_DATA
            _ => BAD_PACKET,
        });
    }
    if length < 12 || length as usize > response.len() {
        return Err(BAD_PACKET);
    }
    // The parser takes Windows DNS_MESSAGE_BUFFER counts in host byte order.
    for count in response[4..12].chunks_exact_mut(2) {
        count.copy_from_slice(&word(count).to_ne_bytes());
    }
    extract_records(&response[..length as usize])
}

unsafe fn query_records(request: &DnsQueryRequest) -> Result<*mut DnsRecord, u32> {
    if request.name.is_null() || request.record_type == 0 {
        return Err(87);
    }
    if !request.servers.is_null()
        || request.interface_index != 0
        || request.options & !WIRE_QUERY_OPTIONS != 0
    {
        return Err(9004);
    }
    let disable_idn = request.options & QUERY_DISABLE_IDN_ENCODING != 0;
    let mut name = unsafe { dns_name(request.name, disable_idn) }.ok_or(87u32)?;
    if name.is_empty() {
        return Err(87);
    }
    if request.options & QUERY_TREAT_AS_FQDN != 0 && !name.ends_with('.') {
        name.push('.');
    }
    let name = std::ffi::CString::new(name).map_err(|_| 87u32)?;
    resolve_wire(&name, request.record_type)
}

pub unsafe extern "win64" fn DnsQueryEx(
    request: *const DnsQueryRequest,
    result: *mut DnsQueryResult,
    _cancel: *mut std::ffi::c_void,
) -> u32 {
    if request.is_null()
        || result.is_null()
        || unsafe { request.cast::<u32>().read_unaligned() } != 1
        || unsafe { result.cast::<u32>().read_unaligned() } != 1
    {
        return 87;
    }
    let request = unsafe { request.read_unaligned() };
    let (status, records) = match unsafe { query_records(&request) } {
        Ok(records) => (0, records),
        Err(status) => (status, std::ptr::null_mut()),
    };
    // Immediate completion returns the result directly, without a callback or
    // a pending operation to cancel.
    unsafe {
        result.write_unaligned(DnsQueryResult {
            version: 1,
            status,
            options: request.options,
            records,
            reserved: std::ptr::null_mut(),
        });
    }
    status
}

#[test]
fn query_ex_validates_versions_and_reports_unsupported_options() {
    let name: Vec<u16> = "example.test".encode_utf16().chain([0]).collect();
    let request = DnsQueryRequest {
        version: 1,
        name: name.as_ptr(),
        record_type: 1,
        options: 0x10, // Cache only, which the wire resolver cannot satisfy.
        servers: std::ptr::null(),
        interface_index: 0,
        completion: std::ptr::null(),
        context: std::ptr::null_mut(),
    };
    let mut result = DnsQueryResult {
        version: 0,
        status: 0,
        options: 0,
        records: std::ptr::null_mut(),
        reserved: std::ptr::null_mut(),
    };
    assert_eq!(
        unsafe { DnsQueryEx(&request, &mut result, std::ptr::null_mut()) },
        87
    );
    result.version = 1;
    assert_eq!(
        unsafe { DnsQueryEx(&request, &mut result, std::ptr::null_mut()) },
        9004
    );
    assert_eq!(result.status, 9004);
    assert_eq!(result.options, request.options);
    assert!(result.records.is_null());
}
