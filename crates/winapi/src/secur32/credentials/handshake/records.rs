//! Win64 Schannel stream buffers backed by OpenSSL TLS records.

use super::{
    BUFFER_TOO_SMALL, Buffer, Buffers, CONTEXT_TAG, CONTEXTS, Context, EMPTY, EXTRA, INCOMPLETE,
    INTERNAL_ERROR, INVALID_HANDLE, INVALID_PARAMETER, INVALID_TOKEN, MISSING, buffers,
    record_length,
};
use crate::secur32::UNSUPPORTED;
use std::ptr::{copy_nonoverlapping, null_mut};

const DATA: u32 = 1;
const TRAILER: u32 = 6;
const HEADER: u32 = 7;
const TLS_HEADER: usize = 5;
const DTLS_HEADER: usize = 13;
const MAX_DATA: usize = 16_384;
const MAX_TRAILER: usize = 256;
const MESSAGE_ALTERED: i32 = 0x8009030fu32 as i32;
const EXPIRED: i32 = 0x00090317;

fn header_size(context: &Context) -> usize {
    if context.datagram {
        DTLS_HEADER
    } else {
        TLS_HEADER
    }
}

fn maximum_message(context: &Context) -> usize {
    if context.datagram {
        unsafe { (context.tls.datagram_data_mtu)(context.ssl) }.min(MAX_DATA)
    } else {
        MAX_DATA
    }
}

unsafe fn use_context(
    handle: *const [usize; 2],
    operation: impl FnOnce(&mut Context) -> i32,
) -> i32 {
    if handle.is_null() {
        return INVALID_HANDLE;
    }
    let handle = unsafe { handle.read_unaligned() };
    let mut contexts = CONTEXTS.lock().unwrap();
    match contexts.get_mut(&handle[0]) {
        Some(context) if handle[1] == CONTEXT_TAG && context.established => operation(context),
        _ => INVALID_HANDLE,
    }
}

pub(crate) unsafe extern "win64" fn QueryContextAttributes(
    handle: *const [usize; 2],
    attribute: u32,
    output: *mut u8,
) -> i32 {
    if output.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe {
        use_context(handle, |context| match attribute {
            4 => {
                // SecPkgContext_StreamSizes: header, trailer, max message, buffers, block size.
                output.cast::<[u32; 5]>().write_unaligned([
                    header_size(context) as u32,
                    MAX_TRAILER as u32,
                    maximum_message(context) as u32,
                    4,
                    1,
                ]);
                0
            }
            35 => application_protocol(context, output),
            0x5a => connection_info(context, output),
            0x53 => peer_certificate(context, output.cast()), // SECPKG_ATTR_REMOTE_CERT_CONTEXT
            _ => UNSUPPORTED,
        })
    }
}

unsafe fn connection_info(context: &Context, output: *mut u8) -> i32 {
    use std::ffi::CStr;
    let tls = context.tls;
    let protocol = match unsafe { (tls.version)(context.ssl) } {
        0x0301 => 0x80,
        0x0302 => 0x200,
        0x0303 => 0x800,
        0x0304 => 0x2000,
        0xfefd => 0x80000,
        _ => return UNSUPPORTED,
    };
    let protocol = if context.server {
        protocol >> 1
    } else {
        protocol
    };
    let cipher = unsafe { (tls.current_cipher)(context.ssl) };
    if cipher.is_null() {
        return INTERNAL_ERROR;
    }
    let cipher_name = unsafe { (tls.cipher_name)(cipher) };
    if cipher_name.is_null() {
        return INTERNAL_ERROR;
    }
    let name = unsafe { CStr::from_ptr(cipher_name) }.to_string_lossy();
    let cipher_bits = unsafe { (tls.cipher_bits)(cipher, null_mut()) }.max(0) as u32;
    let cipher_id = if name.contains("AES128") || name.contains("AES_128") {
        0x660e // CALG_AES_128
    } else if name.contains("AES256") || name.contains("AES_256") {
        0x6610 // CALG_AES_256
    } else if name.contains("3DES") {
        0x6603 // CALG_3DES
    } else {
        0
    };
    // AEAD ciphers have no separate record MAC.
    let (hash, hash_bits) =
        if name.contains("GCM") || name.contains("CCM") || name.contains("CHACHA20") {
            (0, 0)
        } else if name.ends_with("SHA384") {
            (0x800d, 384)
        } else if name.ends_with("SHA256") {
            (0x800c, 256)
        } else if name.ends_with("SHA") {
            (0x8004, 160)
        } else {
            (0, 0)
        };
    let exchange = unsafe { (tls.nid_name)((tls.cipher_key_exchange)(cipher)) };
    let exchange = if exchange.is_null() {
        0
    } else {
        match unsafe { CStr::from_ptr(exchange) }.to_bytes() {
            b"KxECDHE" => 0xae06,
            b"KxDHE" => 0xaa02,
            b"KxRSA" => 0xa400,
            _ => 0,
        }
    };
    unsafe {
        output.cast::<[u32; 7]>().write_unaligned([
            protocol,
            cipher_id,
            cipher_bits,
            hash,
            hash_bits,
            exchange,
            0,
        ]);
    }
    0
}

unsafe fn application_protocol(context: &Context, output: *mut u8) -> i32 {
    let mut protocol = std::ptr::null();
    let mut length = 0;
    unsafe { (context.tls.get_alpn)(context.ssl, &mut protocol, &mut length) };
    if length > 255 || length != 0 && protocol.is_null() {
        return INTERNAL_ERROR;
    }
    // SecPkgContext_ApplicationProtocol is two enums, a byte length, and 255 bytes.
    unsafe {
        output.write_bytes(0, 264);
        if length != 0 {
            output.cast::<u32>().write_unaligned(1); // Success
            output.add(4).cast::<u32>().write_unaligned(2); // ALPN
            output.add(8).write(length as u8);
            copy_nonoverlapping(protocol, output.add(9), length as usize);
        }
    }
    0
}

unsafe fn peer_certificate(context: &Context, output: *mut usize) -> i32 {
    use std::ffi::c_void;
    let tls = context.tls;
    let encode = |certificate: *const c_void| -> Option<Vec<u8>> {
        if certificate.is_null() {
            return None;
        }
        let length = unsafe { (tls.cert_encode)(certificate, null_mut()) };
        if length <= 0 {
            return None;
        }
        let mut encoded = vec![0; length as usize];
        let mut cursor = encoded.as_mut_ptr();
        (unsafe { (tls.cert_encode)(certificate, &mut cursor) } == length).then_some(encoded)
    };
    unsafe { output.write_unaligned(0) };
    let Some(leaf) = encode(unsafe { (tls.peer_certificate)(context.ssl) }) else {
        return INTERNAL_ERROR;
    };
    let chain = unsafe { (tls.peer_chain)(context.ssl) };
    let mut intermediates = Vec::new();
    if !chain.is_null() {
        for index in 0..unsafe { (tls.stack_count)(chain) } {
            let Some(certificate) = encode(unsafe { (tls.stack_value)(chain, index) }) else {
                return INTERNAL_ERROR;
            };
            if certificate != leaf {
                intermediates.push(certificate);
            }
        }
    }
    let certificate = unsafe {
        crate::crypt32::CertCreateCertificateContext(1, leaf.as_ptr(), leaf.len() as u32)
    };
    if certificate == 0 {
        return INTERNAL_ERROR;
    }
    crate::crypt32::associate_peer_intermediates(certificate, intermediates);
    unsafe { output.write_unaligned(certificate) };
    0
}

pub(crate) unsafe extern "win64" fn EncryptMessage(
    handle: *const [usize; 2],
    quality: u32,
    message: *mut Buffers,
    _: u32,
) -> i32 {
    if quality != 0 {
        return UNSUPPORTED;
    }
    let buffers = match unsafe { buffers(message) } {
        Ok(buffers) => buffers,
        Err(status) => return status,
    };
    let find = |kind| {
        buffers
            .iter()
            .position(|buffer| buffer.kind & 0x0fffffff == kind)
    };
    let (Some(header), Some(data), Some(trailer)) = (find(HEADER), find(DATA), find(TRAILER))
    else {
        return INVALID_TOKEN;
    };
    let length = buffers[data].size as usize;
    if length == 0
        || length > MAX_DATA
        || [header, data, trailer]
            .iter()
            .any(|&index| buffers[index].data.is_null())
    {
        return INVALID_TOKEN;
    }
    unsafe {
        use_context(handle, |context| {
            let header_size = header_size(context);
            if (buffers[header].size as usize) < header_size
                || (buffers[trailer].size as usize) < MAX_TRAILER
            {
                return BUFFER_TOO_SMALL;
            }
            if length > maximum_message(context) {
                return BUFFER_TOO_SMALL;
            }
            if context.shutdown != super::Shutdown::Open {
                return EXPIRED;
            }
            let tls = context.tls;
            if (tls.bio_pending)(context.write) != 0 {
                return INTERNAL_ERROR;
            }
            (tls.clear_error)();
            let sent = (tls.ssl_write)(context.ssl, buffers[data].data, length as i32);
            if sent != length as i32 {
                return INTERNAL_ERROR;
            }
            let available = (tls.bio_pending)(context.write);
            if !(header_size + length..=header_size + length + MAX_TRAILER).contains(&available) {
                return INTERNAL_ERROR;
            }
            let mut record = vec![0; available];
            if (tls.bio_read)(context.write, record.as_mut_ptr(), available as i32)
                != available as i32
            {
                return INTERNAL_ERROR;
            }
            let trailer_length = available - header_size - length;
            copy_nonoverlapping(record.as_ptr(), buffers[header].data, header_size);
            copy_nonoverlapping(record.as_ptr().add(header_size), buffers[data].data, length);
            copy_nonoverlapping(
                record.as_ptr().add(header_size + length),
                buffers[trailer].data,
                trailer_length,
            );
            buffers[header].size = header_size as u32;
            buffers[trailer].size = trailer_length as u32;
            0
        })
    }
}

pub(crate) unsafe extern "win64" fn DecryptMessage(
    handle: *const [usize; 2],
    message: *mut Buffers,
    _: u32,
    quality: *mut u32,
) -> i32 {
    let buffers = match unsafe { buffers(message) } {
        Ok(buffers) => buffers,
        Err(status) => return status,
    };
    let Some(data) = buffers
        .iter()
        .position(|buffer| buffer.kind & 0x0fffffff == DATA)
    else {
        return INVALID_TOKEN;
    };
    let empty: Vec<_> = buffers
        .iter()
        .enumerate()
        .filter_map(|(index, buffer)| (buffer.kind & 0x0fffffff == EMPTY).then_some(index))
        .take(3)
        .collect();
    let (pointer, length) = (buffers[data].data, buffers[data].size as usize);
    if empty.len() < 3 || pointer.is_null() {
        return INVALID_TOKEN;
    }
    unsafe {
        use_context(handle, |context| {
            let header_size = header_size(context);
            let bytes = std::slice::from_raw_parts(pointer, length);
            let record = match record_length(bytes, header_size) {
                Ok(record) if record <= header_size + 18_432 => record,
                Ok(_) => return INVALID_TOKEN,
                Err(missing) => {
                    buffers[empty[0]] = Buffer {
                        size: missing as u32,
                        kind: MISSING,
                        data: null_mut(),
                    };
                    return INCOMPLETE;
                }
            };
            let tls = context.tls;
            if (tls.bio_write)(context.read, bytes.as_ptr(), record as i32) != record as i32 {
                return INTERNAL_ERROR;
            }
            let mut plaintext = vec![0u8; MAX_DATA];
            (tls.clear_error)();
            let count = (tls.ssl_read)(context.ssl, plaintext.as_mut_ptr(), MAX_DATA as i32);
            let (status, count) = if count > 0 {
                (0, count as usize)
            } else {
                match (tls.ssl_error)(context.ssl, count) {
                    2 | 3 => (0, 0), // A post-handshake record can carry no application bytes.
                    6 => (EXPIRED, 0),
                    _ => return MESSAGE_ALTERED,
                }
            };
            if count + header_size > record {
                return MESSAGE_ALTERED;
            }
            copy_nonoverlapping(plaintext.as_ptr(), pointer.add(header_size), count);
            buffers[data] = Buffer {
                size: header_size as u32,
                kind: HEADER,
                data: pointer,
            };
            buffers[empty[0]] = Buffer {
                size: count as u32,
                kind: DATA,
                data: pointer.add(header_size),
            };
            buffers[empty[1]] = Buffer {
                size: (record - header_size - count) as u32,
                kind: TRAILER,
                data: pointer.add(header_size + count),
            };
            if length > record {
                buffers[empty[2]] = Buffer {
                    size: (length - record) as u32,
                    kind: EXTRA,
                    data: pointer.add(record),
                };
            }
            if !quality.is_null() {
                quality.write_unaligned(0);
            }
            status
        })
    }
}
