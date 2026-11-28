//! PKCS#7 content queries. Parsing signed data does not verify its trust.

mod pfx;
pub use pfx::PFXImportCertStore;

mod chain;
pub use chain::{CertFreeCertificateChain, CertGetCertificateChain};

mod self_sign;
pub use self_sign::CertCreateSelfSignCertificate;

mod name;
pub use name::{CertStrToNameA, CertStrToNameW};

mod encode;
pub use encode::{CryptEncodeObject, CryptEncodeObjectEx};

mod certificate;
pub(crate) use certificate::{associate_peer_intermediates, tls_identity};
pub use certificate::CryptAcquireCertificatePrivateKey;
pub use certificate::{CertAddStoreToCollection, CertOpenStore, CertAddCertificateContextToStore, CertFindCertificateInStore, CertCreateCertificateContext, CertDuplicateCertificateContext, CertFreeCertificateContext, CertGetCertificateContextProperty, CertSetCertificateContextProperty};

mod string_binary;
pub use string_binary::{CryptStringToBinaryA, CryptStringToBinaryW};

use mead_rt as rt;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, LazyLock, Mutex,
};

use aes::cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use std::io::Read;

struct MemoryProtector {
    cipher: Aes256,
    iv: Block<Aes256>,
}

static MEMORY_PROTECTOR: LazyLock<Option<MemoryProtector>> = LazyLock::new(|| {
    let mut key = aes::cipher::Key::<Aes256>::default();
    let mut iv = Block::<Aes256>::default();
    let mut entropy = std::fs::File::open("/dev/urandom").ok()?;
    entropy.read_exact(&mut key).ok()?;
    entropy.read_exact(&mut iv).ok()?;
    Some(MemoryProtector { cipher: Aes256::new(&key), iv })
});

unsafe fn protect_memory(data: *mut u8, size: u32, flags: u32, encrypt: bool) -> i32 {
    if data.is_null() || size == 0 || size % 16 != 0 || flags > 2 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if flags != 0 {
        // Cross-process and same-logon scopes need a key shared across guests.
        rt::set_guest_last_error(50);
        return 0;
    }
    let Some(protector) = MEMORY_PROTECTOR.as_ref() else {
        rt::set_guest_last_error(31);
        return 0;
    };
    let bytes = unsafe { std::slice::from_raw_parts_mut(data, size as usize) };
    let mut previous = protector.iv;
    for chunk in bytes.chunks_exact_mut(16) {
        let block = Block::<Aes256>::from_mut_slice(chunk);
        if encrypt {
            for (byte, mask) in block.iter_mut().zip(previous) {
                *byte ^= mask;
            }
            protector.cipher.encrypt_block(block);
            previous = *block;
        } else {
            let ciphertext = *block;
            protector.cipher.decrypt_block(block);
            for (byte, mask) in block.iter_mut().zip(previous) {
                *byte ^= mask;
            }
            previous = ciphertext;
        }
    }
    1
}

pub unsafe extern "win64" fn CryptProtectMemory(data: *mut u8, size: u32, flags: u32) -> i32 {
    unsafe { protect_memory(data, size, flags, true) }
}

pub unsafe extern "win64" fn CryptUnprotectMemory(data: *mut u8, size: u32, flags: u32) -> i32 {
    unsafe { protect_memory(data, size, flags, false) }
}

const BAD_CONTENT: u32 = 0x8009_2009;
const X509_PKCS7_ENCODING: u32 = 0x0001_0001;
const QUERY_SIGNED: u32 = 8;
const QUERY_EMBEDDED: u32 = 10;
const FORMAT_BINARY: u32 = 1;

static NEXT: AtomicUsize = AtomicUsize::new(0x1810_0000);
static MESSAGES: LazyLock<Mutex<HashMap<usize, Arc<[u8]>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static STORES: LazyLock<Mutex<HashMap<usize, Arc<[u8]>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[repr(C)]
struct Blob {
    len: u32,
    data: *const u8,
}

// The leading fields of the Win64 CERT_INFO structure.
#[repr(C)]
struct CertInfoPrefix {
    version: u32,
    serial: Blob,
    signature_oid: *const u8,
    signature_parameters: Blob,
    issuer: Blob,
    not_before: u64,
    not_after: u64,
}

unsafe fn cert_blob_bytes<'a>(blob: *const Blob) -> Option<&'a [u8]> {
    let Blob { len, data } = unsafe { blob.read_unaligned() };
    if len == 0 {
        Some(&[])
    } else if data.is_null() {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(data, len as usize) })
    }
}

fn significant_serial(mut bytes: &[u8]) -> &[u8] {
    while let [.., next, last] = bytes {
        let extension = if next & 0x80 == 0 { 0 } else { 0xff };
        if *last != extension {
            break;
        }
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

pub unsafe extern "win64" fn CertCompareCertificate(
    _encoding: u32,
    first: *const u8,
    second: *const u8,
) -> i32 {
    if first.is_null() || second.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let first = first.cast::<CertInfoPrefix>();
    let second = second.cast::<CertInfoPrefix>();
    let issuer_first = unsafe { cert_blob_bytes(&raw const (*first).issuer) };
    let issuer_second = unsafe { cert_blob_bytes(&raw const (*second).issuer) };
    if issuer_first.is_none() || issuer_first != issuer_second {
        return 0;
    }
    let serial_first = unsafe { cert_blob_bytes(&raw const (*first).serial) }.map(significant_serial);
    let serial_second = unsafe { cert_blob_bytes(&raw const (*second).serial) }.map(significant_serial);
    i32::from(serial_first.is_some() && serial_first == serial_second)
}

pub unsafe extern "win64" fn CertVerifyTimeValidity(time: *const u64, certificate: *const u8) -> i32 {
    if certificate.is_null() {
        rt::set_guest_last_error(87);
        return -1;
    }
    let certificate = certificate.cast::<CertInfoPrefix>();
    let time = if time.is_null() {
        crate::kernel32::guest_filetime_now()
    } else {
        unsafe { time.read_unaligned() }
    };
    let before = unsafe { (&raw const (*certificate).not_before).read_unaligned() };
    let after = unsafe { (&raw const (*certificate).not_after).read_unaligned() };
    if time < before {
        -1
    } else {
        i32::from(time > after)
    }
}

fn der_element(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if *data.first()? != tag {
        return None;
    }
    let first = *data.get(1)?;
    let (offset, length) = if first < 128 {
        (2, first as usize)
    } else {
        let octets = (first & 127) as usize;
        if octets == 0 || octets > 4 {
            return None;
        }
        let bytes = data.get(2..2 + octets)?;
        let length = bytes
            .iter()
            .fold(0usize, |value, &byte| value * 256 + usize::from(byte));
        if bytes[0] == 0 || length < 128 {
            return None;
        }
        (2 + octets, length)
    };
    data.get(offset..)?.split_at_checked(length)
}

fn signed_der(data: &[u8]) -> Option<&[u8]> {
    let (content_info, trailing) = der_element(data, 0x30)?;
    let (oid, wrapped) = der_element(content_info, 0x06)?;
    if oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2] {
        return None;
    }
    let (body, rest) = der_element(wrapped, 0xa0)?;
    if !rest.is_empty() {
        return None;
    }
    let (signed, rest) = der_element(body, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (_, signed) = der_element(signed, 0x02)?; // version
    let (_, signed) = der_element(signed, 0x31)?; // digest algorithms
    let (_, mut signed) = der_element(signed, 0x30)?; // encapsulated content
    for tag in [0xa0, 0xa1] {
        // optional certificates and revocation lists
        if signed.first() == Some(&tag) {
            signed = der_element(signed, tag)?.1;
        }
    }
    if !der_element(signed, 0x31)?.1.is_empty() {
        return None;
    }
    Some(&data[..data.len() - trailing.len()])
}

fn embedded(data: &[u8]) -> Option<&[u8]> {
    let image = mead_pe::Image::parse(data).ok()?;
    let cert = image
        .data_directories
        .get(mead_pe::Directory::Certificate)?;
    let index = cert.rva as usize;
    let mut table = data.get(index..index.checked_add(cert.size as usize)?)?;
    while !table.is_empty() {
        let length = u32::from_le_bytes(table.get(..4)?.try_into().ok()?) as usize;
        if length < 8 {
            return None;
        }
        let entry = table.get(..length)?;
        if entry.get(6..8)? == [2, 0] {
            if let Some(der) = signed_der(&entry[8..]) {
                return Some(der);
            }
        }
        table = table.get(length.checked_add(7)? & !7..)?;
    }
    None
}

pub unsafe extern "win64" fn CryptQueryObject(
    object_type: u32,
    object: *const u8,
    content_mask: u32,
    format_mask: u32,
    flags: u32,
    encoding: *mut u32,
    content: *mut u32,
    format: *mut u32,
    store: *mut usize,
    message: *mut usize,
    context: *mut usize,
) -> i32 {
    for out in [store, message, context] {
        if !out.is_null() {
            unsafe { out.write_unaligned(0) };
        }
    }
    if object.is_null() || !matches!(object_type, 1 | 2) || flags != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if format_mask & (1 << FORMAT_BINARY) == 0 {
        rt::set_guest_last_error(BAD_CONTENT);
        return 0;
    }
    let owned;
    let data = if object_type == 1 {
        let path = unsafe { rt::wide_to_string(object.cast()) }.unwrap_or_default();
        let bytes = crate::storage::host_path(&path).and_then(|path| {
            use std::io::Read;
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(128 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            Ok(bytes)
        });
        match bytes {
            Ok(bytes) if bytes.len() <= 128 * 1024 * 1024 => owned = bytes,
            Ok(_) => {
                rt::set_guest_last_error(BAD_CONTENT);
                return 0;
            }
            Err(error) => {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
        }
        owned.as_slice()
    } else {
        let blob = unsafe { object.cast::<Blob>().read_unaligned() };
        if blob.data.is_null() || blob.len > 128 * 1024 * 1024 {
            rt::set_guest_last_error(87);
            return 0;
        }
        unsafe { std::slice::from_raw_parts(blob.data, blob.len as usize) }
    };
    let candidate = if content_mask & (1 << QUERY_EMBEDDED) != 0 && object_type == 1 {
        embedded(data).map(|der| (QUERY_EMBEDDED, der))
    } else {
        None
    }
    .or_else(|| {
        (content_mask & (1 << QUERY_SIGNED) != 0)
            .then(|| signed_der(data))
            .flatten()
            .map(|der| (QUERY_SIGNED, der))
    });
    let Some((kind, der)) = candidate else {
        rt::set_guest_last_error(BAD_CONTENT);
        return 0;
    };
    for (out, value) in [
        (encoding, X509_PKCS7_ENCODING),
        (content, kind),
        (format, FORMAT_BINARY),
    ] {
        if !out.is_null() {
            unsafe { out.write_unaligned(value) };
        }
    }
    if !message.is_null() || !store.is_null() {
        let data = Arc::<[u8]>::from(der);
        for (out, registry) in [(message, &MESSAGES), (store, &STORES)] {
            if !out.is_null() {
                let handle = NEXT.fetch_add(1, Ordering::Relaxed);
                registry.lock().unwrap().insert(handle, data.clone());
                unsafe { out.write_unaligned(handle) };
            }
        }
    }
    1
}

pub extern "win64" fn CryptMsgClose(message: usize) -> i32 {
    i32::from(message == 0 || MESSAGES.lock().unwrap().remove(&message).is_some())
}

pub extern "win64" fn CertCloseStore(store: usize, flags: u32) -> i32 {
    if let Some(result) = certificate::close_memory_store(store, flags) {
        return result;
    }
    i32::from(store == 0 || STORES.lock().unwrap().remove(&store).is_some())
}

pub unsafe extern "win64" fn CryptMsgGetParam(
    message: usize,
    kind: u32,
    index: u32,
    output: *mut u8,
    size: *mut u32,
) -> i32 {
    if size.is_null() || index != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let messages = MESSAGES.lock().unwrap();
    let Some(encoded) = messages.get(&message) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    let msg_type = 2u32.to_le_bytes(); // CMSG_SIGNED
    let value: &[u8] = match kind {
        1 => &msg_type,
        29 => encoded,
        _ => {
            rt::set_guest_last_error(50);
            return 0;
        }
    };
    let capacity = unsafe { size.read_unaligned() } as usize;
    unsafe { size.write_unaligned(value.len() as u32) };
    if output.is_null() {
        return 1;
    }
    if capacity < value.len() {
        rt::set_guest_last_error(234);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_process_memory_protection_round_trips_across_buffers() {
        let original = [b'a'; 32];
        let mut encrypted = original;
        unsafe {
            assert_eq!(CryptProtectMemory(encrypted.as_mut_ptr(), 32, 0), 1);
            assert_ne!(encrypted, original);
            let mut copy = encrypted;
            assert_eq!(CryptUnprotectMemory(copy.as_mut_ptr(), 32, 0), 1);
            assert_eq!(copy, original);
            assert_eq!(CryptProtectMemory(copy.as_mut_ptr(), 31, 0), 0);
            assert_eq!(CryptProtectMemory(copy.as_mut_ptr(), 32, 1), 0);
        }
    }

    #[test]
    fn queries_binary_signed_data_without_claiming_a_trust_result() {
        let der = [
            0x30, 0x18, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2, 0xa0, 0x0b, 0x30, 9, 2,
            1, 1, 0x31, 0, 0x30, 0, 0x31, 0,
        ];
        let blob = Blob {
            len: der.len() as u32,
            data: der.as_ptr(),
        };
        let mut message = 0;
        let mut content = 0;
        unsafe {
            assert_eq!(
                CryptQueryObject(
                    2,
                    (&blob as *const Blob).cast(),
                    1 << QUERY_SIGNED,
                    1 << FORMAT_BINARY,
                    0,
                    std::ptr::null_mut(),
                    &mut content,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut message,
                    std::ptr::null_mut()
                ),
                1
            );
            assert_eq!(content, QUERY_SIGNED);
            let mut size = 0;
            assert_eq!(
                CryptMsgGetParam(message, 29, 0, std::ptr::null_mut(), &mut size),
                1
            );
            assert_eq!(size, blob.len);
        }
        assert_eq!(CryptMsgClose(message), 1);
    }
}
