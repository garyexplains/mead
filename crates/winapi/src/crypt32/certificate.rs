//! Owned Win64 certificate contexts decoded from DER.

use super::{Blob, CertInfoPrefix, der_element};
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::{LazyLock, Mutex};

#[repr(C)]
struct BitBlob {
    data: Blob,
    unused: u32,
}

#[repr(C)]
struct Extension {
    oid: *const u8,
    critical: i32,
    value: Blob,
}

#[repr(C)]
struct CertInfo {
    prefix: CertInfoPrefix,
    subject: Blob,
    key_oid: *const u8,
    key_parameters: Blob,
    key_bits: BitBlob,
    issuer_uid: BitBlob,
    subject_uid: BitBlob,
    extension_count: u32,
    extensions: *const Extension,
}

#[repr(C)]
struct Context {
    encoding: u32,
    encoded: *const u8,
    encoded_len: u32,
    info: *const CertInfo,
    store: usize,
}

struct Certificate {
    context: Context,
    _encoded: Box<[u8]>,
    _serial: Box<[u8]>,
    _oids: Vec<CString>,
    _extensions: Box<[Extension]>,
    _info: Box<CertInfo>,
    references: usize,
    properties: HashMap<u32, Vec<u8>>,
    private_key: Option<crate::ncrypt::CertificateKey>,
    cached_key: Option<CachedKey>,
    peer_intermediates: Vec<Vec<u8>>,
}

// Published pointers refer to immutable storage owned by this certificate.
unsafe impl Send for Certificate {}

struct CachedKey(usize);

impl Drop for CachedKey {
    fn drop(&mut self) {
        crate::ncrypt::NCryptFreeObject(self.0);
    }
}

pub(crate) fn associate_peer_intermediates(context: usize, intermediates: Vec<Vec<u8>>) {
    if let Some(certificate) = CERTIFICATES.lock().unwrap().get_mut(&context) {
        certificate.peer_intermediates = intermediates;
    }
}

pub(crate) fn tls_identity(context: usize) -> Option<(Box<[u8]>, crate::ncrypt::CertificateKey)> {
    let certificates = CERTIFICATES.lock().unwrap();
    let certificate = certificates.get(&context)?;
    Some((
        certificate._encoded.clone(),
        certificate.private_key.clone()?,
    ))
}

pub(super) fn associate_private_key(context: usize, key: crate::ncrypt::CertificateKey) {
    if let Some(certificate) = CERTIFICATES.lock().unwrap().get_mut(&context) {
        certificate.private_key = Some(key);
    }
}

pub unsafe extern "win64" fn CryptAcquireCertificatePrivateKey(
    context: usize,
    flags: u32,
    reserved: *const u8,
    handle: *mut usize,
    key_spec: *mut u32,
    caller_frees: *mut i32,
) -> i32 {
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if handle.is_null() || !reserved.is_null() {
        return fail(87);
    }
    unsafe {
        handle.write_unaligned(0);
        if !key_spec.is_null() {
            key_spec.write_unaligned(0);
        }
        if !caller_frees.is_null() {
            caller_frees.write_unaligned(0);
        }
    }
    let mut certificates = CERTIFICATES.lock().unwrap();
    let Some(certificate) = certificates.get_mut(&context) else {
        return fail(87);
    };
    let Some(key) = certificate.private_key.as_ref() else {
        return fail(0x8009200b);
    };
    if !matches!(flags & 0x70000, 0x10000 | 0x20000 | 0x40000) {
        return fail(0x8009200b);
    }
    let cached = flags & 1 != 0;
    let value = if cached {
        certificate
            .cached_key
            .get_or_insert_with(|| CachedKey(key.open()))
            .0
    } else {
        key.open()
    };
    unsafe {
        handle.write_unaligned(value);
        if !key_spec.is_null() {
            key_spec.write_unaligned(u32::MAX); // CERT_NCRYPT_KEY_SPEC
        }
        if !caller_frees.is_null() {
            caller_frees.write_unaligned(i32::from(!cached));
        }
    }
    1
}

static CERTIFICATES: LazyLock<Mutex<HashMap<usize, Box<Certificate>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn blob(bytes: &[u8]) -> Blob {
    Blob {
        len: bytes.len() as u32,
        data: if bytes.is_empty() {
            std::ptr::null()
        } else {
            bytes.as_ptr()
        },
    }
}

fn take<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (body, remaining) = der_element(input, tag)?;
    *input = remaining;
    Some(body)
}

fn encoded_element<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let original = *input;
    take(input, tag)?;
    Some(&original[..original.len() - input.len()])
}

fn oid(input: &[u8]) -> Option<CString> {
    let mut arcs = Vec::new();
    let mut value = 0u64;
    let mut new = true;
    for &byte in input {
        if new && byte == 0x80 {
            return None;
        }
        value = value.checked_mul(128)?.checked_add(u64::from(byte & 127))?;
        new = byte < 128;
        if new {
            arcs.push(value);
            value = 0;
        }
    }
    let (&first, rest) = arcs.split_first()?;
    if !new {
        return None;
    }
    let head = (first / 40).min(2);
    let mut text = format!("{head}.{}", first - head * 40);
    for arc in rest {
        use std::fmt::Write;
        write!(text, ".{arc}").ok()?;
    }
    CString::new(text).ok()
}

fn algorithm(mut body: &[u8]) -> Option<(CString, Blob)> {
    let id = oid(take(&mut body, 6)?)?;
    if let Some(&tag) = body.first() {
        if !der_element(body, tag)?.1.is_empty() {
            return None;
        }
    }
    Some((id, blob(body)))
}

fn filetime(input: &mut &[u8]) -> Option<u64> {
    fn decimal(bytes: &[u8]) -> Option<u16> {
        bytes.iter().try_fold(0u16, |value, &byte| {
            byte.is_ascii_digit()
                .then(|| value * 10 + u16::from(byte - b'0'))
        })
    }
    let tag = *input.first()?;
    let text = take(input, tag)?;
    let (year, remainder) = match (tag, text.len()) {
        (0x17, 13) => {
            let year = decimal(&text[..2])?;
            (year + if year >= 50 { 1900 } else { 2000 }, &text[2..])
        }
        (0x18, 15) => (decimal(&text[..4])?, &text[4..]),
        _ => return None,
    };
    let [month, day, hour, minute, second]: [u16; 5] = remainder[..10]
        .chunks_exact(2)
        .map(decimal)
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()?;
    if remainder[10] != b'Z' {
        return None;
    }
    let unix = crate::ucrt::linux_time::utc_seconds(year, month, day, hour, minute, second)?;
    u64::try_from(unix.checked_add(11_644_473_600)?)
        .ok()?
        .checked_mul(10_000_000)
}

fn bits(input: &[u8]) -> Option<BitBlob> {
    let (&unused, payload) = input.split_first()?;
    if unused > 7
        || (payload.is_empty() && unused != 0)
        || payload
            .last()
            .is_some_and(|byte| byte & ((1 << unused) - 1) != 0)
    {
        return None;
    }
    Some(BitBlob {
        data: blob(payload),
        unused: u32::from(unused),
    })
}

fn optional_bits(input: &mut &[u8], tag: u8) -> Option<BitBlob> {
    if input.first() == Some(&tag) {
        bits(take(input, tag)?)
    } else {
        Some(BitBlob {
            data: blob(&[]),
            unused: 0,
        })
    }
}

fn parse(encoding: u32, encoded: Box<[u8]>) -> Option<Certificate> {
    let (mut outer, trailing) = der_element(&encoded, 0x30)?;
    if !trailing.is_empty() {
        return None;
    }
    let mut body = take(&mut outer, 0x30)?;
    let _outer_algorithm = algorithm(take(&mut outer, 0x30)?)?;
    bits(take(&mut outer, 3)?)?;
    if !outer.is_empty() {
        return None;
    }

    let version = if body.first() == Some(&0xa0) {
        let mut field = take(&mut body, 0xa0)?;
        let [value @ 0..=2] = take(&mut field, 2)? else {
            return None;
        };
        if !field.is_empty() {
            return None;
        }
        u32::from(*value)
    } else {
        0
    };
    let mut serial = take(&mut body, 2)?.to_vec().into_boxed_slice();
    if serial.is_empty() {
        return None;
    }
    serial.reverse();
    let (signature_oid, signature_parameters) = algorithm(take(&mut body, 0x30)?)?;
    let issuer = blob(encoded_element(&mut body, 0x30)?);
    let mut validity = take(&mut body, 0x30)?;
    let not_before = filetime(&mut validity)?;
    let not_after = filetime(&mut validity)?;
    if !validity.is_empty() {
        return None;
    }
    let subject = blob(encoded_element(&mut body, 0x30)?);
    let mut key = take(&mut body, 0x30)?;
    let (key_oid, key_parameters) = algorithm(take(&mut key, 0x30)?)?;
    let key_bits = bits(take(&mut key, 3)?)?;
    if !key.is_empty() {
        return None;
    }
    let issuer_uid = optional_bits(&mut body, 0x81)?;
    let subject_uid = optional_bits(&mut body, 0x82)?;
    let mut oids = vec![signature_oid, key_oid];
    let mut extensions = Vec::new();
    if !body.is_empty() {
        let mut wrapper = take(&mut body, 0xa3)?;
        let mut list = take(&mut wrapper, 0x30)?;
        if !wrapper.is_empty() || !body.is_empty() {
            return None;
        }
        while !list.is_empty() {
            let mut item = take(&mut list, 0x30)?;
            let id = oid(take(&mut item, 6)?)?;
            let critical = if item.first() == Some(&1) {
                match take(&mut item, 1)? {
                    [0] => 0,
                    [255] => 1,
                    _ => return None,
                }
            } else {
                0
            };
            let value = blob(take(&mut item, 4)?);
            if !item.is_empty() {
                return None;
            }
            extensions.push(Extension {
                oid: id.as_ptr().cast(),
                critical,
                value,
            });
            oids.push(id);
        }
    }
    let extensions = extensions.into_boxed_slice();
    let info = Box::new(CertInfo {
        prefix: CertInfoPrefix {
            version,
            serial: blob(&serial),
            signature_oid: oids[0].as_ptr().cast(),
            signature_parameters,
            issuer,
            not_before,
            not_after,
        },
        subject,
        key_oid: oids[1].as_ptr().cast(),
        key_parameters,
        key_bits,
        issuer_uid,
        subject_uid,
        extension_count: extensions.len() as u32,
        extensions: if extensions.is_empty() {
            std::ptr::null()
        } else {
            extensions.as_ptr()
        },
    });
    Some(Certificate {
        context: Context {
            encoding,
            encoded: encoded.as_ptr(),
            encoded_len: encoded.len() as u32,
            info: &*info,
            store: 0,
        },
        _encoded: encoded,
        _serial: serial,
        _oids: oids,
        _extensions: extensions,
        _info: info,
        references: 1,
        properties: HashMap::new(),
        private_key: None,
        cached_key: None,
        peer_intermediates: Vec::new(),
    })
}

pub unsafe extern "win64" fn CertCreateCertificateContext(
    encoding: u32,
    data: *const u8,
    size: u32,
) -> usize {
    if encoding & 0xffff != 1 || data.is_null() || size == 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let encoded = unsafe { std::slice::from_raw_parts(data, size as usize) }.into();
    let Some(certificate) = parse(encoding, encoded) else {
        mead_rt::set_guest_last_error(0x8009_3103); // CRYPT_E_ASN1_CORRUPT
        return 0;
    };
    let certificate = Box::new(certificate);
    let pointer = (&raw const certificate.context) as usize;
    CERTIFICATES.lock().unwrap().insert(pointer, certificate);
    pointer
}

pub extern "win64" fn CertDuplicateCertificateContext(context: usize) -> usize {
    let mut certificates = CERTIFICATES.lock().unwrap();
    if let Some(certificate) = certificates.get_mut(&context) {
        certificate.references += 1;
        context
    } else {
        0
    }
}

pub extern "win64" fn CertFreeCertificateContext(context: usize) -> i32 {
    let mut certificates = CERTIFICATES.lock().unwrap();
    if let Some(certificate) = certificates.get_mut(&context) {
        certificate.references -= 1;
        if certificate.references == 0 {
            certificates.remove(&context);
        }
    }
    1
}

pub unsafe extern "win64" fn CertGetCertificateContextProperty(
    context: usize,
    property: u32,
    output: *mut u8,
    size: *mut u32,
) -> i32 {
    use sha1::{Digest, Sha1};

    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if size.is_null() || property == 0 {
        return fail(87);
    }
    let mut certificates = CERTIFICATES.lock().unwrap();
    let Some(certificate) = certificates.get_mut(&context) else {
        return fail(87);
    };
    let bytes = if let Some(value) = certificate.properties.get(&property) {
        value
    } else {
        let value = match property {
            3 => Sha1::digest(&certificate._encoded).to_vec(),
            14 => 0u32.to_le_bytes().to_vec(), // No persistent store.
            20 => {
                let extension = certificate._extensions.iter().find(|extension| {
                    unsafe { std::ffi::CStr::from_ptr(extension.oid.cast()) }.to_bytes()
                        == b"2.5.29.14"
                });
                if let Some(extension) = extension {
                    let Some(encoded) = (unsafe { super::cert_blob_bytes(&extension.value) })
                    else {
                        return fail(0x8009_3103);
                    };
                    let Some((identifier, [])) = der_element(encoded, 4) else {
                        return fail(0x8009_3103);
                    };
                    identifier.to_vec()
                } else {
                    let Some(public_key) =
                        (unsafe { super::cert_blob_bytes(&certificate._info.key_bits.data) })
                    else {
                        return fail(0x8009_3103);
                    };
                    Sha1::digest(public_key).to_vec()
                }
            }
            _ => return fail(0x8009_2004), // CRYPT_E_NOT_FOUND
        };
        certificate.properties.entry(property).or_insert(value)
    };
    let length = bytes.len() as u32;
    unsafe {
        if !output.is_null() && size.read_unaligned() < length {
            size.write_unaligned(length);
            return fail(234); // ERROR_MORE_DATA
        }
        if !output.is_null() {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        }
        size.write_unaligned(length);
    }
    1
}

pub unsafe extern "win64" fn CertSetCertificateContextProperty(
    context: usize,
    property: u32,
    flags: u32,
    data: *const u8,
) -> i32 {
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if property == 0 || property == 14 || flags & !0xc000_0001 != 0 {
        return fail(87);
    }
    if !matches!(
        property,
        3 | 4 | 9 | 11 | 13 | 19 | 20 | 27 | 0x8000..=0xffff
    ) {
        return fail(50); // ERROR_NOT_SUPPORTED
    }
    let mut certificates = CERTIFICATES.lock().unwrap();
    let Some(certificate) = certificates.get_mut(&context) else {
        return fail(87);
    };
    if data.is_null() {
        certificate.properties.remove(&property);
        return 1;
    }
    let bytes = if property == 27 {
        unsafe { std::slice::from_raw_parts(data, 8) }
    } else {
        let Some(bytes) = (unsafe { super::cert_blob_bytes(data.cast()) }) else {
            return fail(87);
        };
        bytes
    };
    certificate.properties.insert(property, bytes.to_vec());
    1
}

struct MemoryStore {
    entries: Vec<usize>,
    members: Option<Vec<CollectionMember>>,
    read_only: bool,
    open: bool,
    references: usize,
}

struct CollectionMember {
    handle: usize,
    priority: u32,
    allow_add: bool,
}

static MEMORY_STORES: LazyLock<Mutex<HashMap<usize, MemoryStore>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub unsafe extern "win64" fn CertOpenStore(
    provider: usize,
    _encoding: u32,
    _crypt_provider: usize,
    flags: u32,
    _parameter: *const u8,
) -> usize {
    let provider = if provider > 0xffff {
        let name = unsafe { std::ffi::CStr::from_ptr(provider as *const _) }.to_bytes();
        if name.eq_ignore_ascii_case(b"Memory") {
            2
        } else if name.eq_ignore_ascii_case(b"Collection") {
            11
        } else {
            0
        }
    } else {
        provider
    };
    if !matches!(provider, 2 | 11) {
        mead_rt::set_guest_last_error(50);
        return 0;
    }
    let handle = super::NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    MEMORY_STORES.lock().unwrap().insert(
        handle,
        MemoryStore {
            entries: Vec::new(),
            members: (provider == 11).then(Vec::new),
            read_only: flags & 0x8000 != 0,
            open: true,
            references: 1,
        },
    );
    handle
}

fn release_store(stores: &mut HashMap<usize, MemoryStore>, handle: usize, flags: u32) -> bool {
    let store = stores.get_mut(&handle).unwrap();
    store.references -= 1;
    if store.references != 0 {
        return false;
    }
    let store = stores.remove(&handle).unwrap();
    if let Some(members) = store.members {
        let mut pending = false;
        for member in members {
            pending |= release_store(stores, member.handle, flags & !1);
        }
        return pending;
    }
    let mut certificates = CERTIFICATES.lock().unwrap();
    let mut pending = false;
    for context in store.entries {
        if let Some(certificate) = certificates.get_mut(&context) {
            pending |= certificate.references > 1;
            if certificate.references == 1 || flags & 1 != 0 {
                certificates.remove(&context);
            } else {
                certificate.references -= 1;
            }
        }
    }
    pending
}

pub(super) fn close_memory_store(handle: usize, flags: u32) -> Option<i32> {
    let mut stores = MEMORY_STORES.lock().unwrap();
    let store = stores.get_mut(&handle)?;
    if !store.open {
        mead_rt::set_guest_last_error(6);
        return Some(0);
    }
    store.open = false;
    let pending = release_store(&mut stores, handle, flags);
    if pending && flags & 2 != 0 {
        mead_rt::set_guest_last_error(0x8009_200f);
        Some(0)
    } else {
        Some(1)
    }
}

fn contains_member(stores: &HashMap<usize, MemoryStore>, root: usize, needle: usize) -> bool {
    let mut pending = vec![root];
    let mut visited = std::collections::HashSet::new();
    while let Some(handle) = pending.pop() {
        if handle == needle {
            return true;
        }
        if visited.insert(handle) {
            if let Some(members) = &stores[&handle].members {
                pending.extend(members.iter().map(|member| member.handle));
            }
        }
    }
    false
}

pub extern "win64" fn CertAddStoreToCollection(
    collection: usize,
    sibling: usize,
    flags: u32,
    priority: u32,
) -> i32 {
    if sibling == 0 {
        return 1;
    }
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    let mut stores = MEMORY_STORES.lock().unwrap();
    if flags & !1 != 0
        || !stores
            .get(&collection)
            .is_some_and(|store| store.open && store.members.is_some())
        || !stores.get(&sibling).is_some_and(|store| store.open)
    {
        return fail(87);
    }
    if contains_member(&stores, sibling, collection) {
        return fail(87);
    }
    stores.get_mut(&sibling).unwrap().references += 1;
    let members = stores
        .get_mut(&collection)
        .unwrap()
        .members
        .as_mut()
        .unwrap();
    let index = members.partition_point(|member| member.priority >= priority);
    members.insert(
        index,
        CollectionMember {
            handle: sibling,
            priority,
            allow_add: flags & 1 != 0,
        },
    );
    1
}

fn writable_member(stores: &HashMap<usize, MemoryStore>, handle: usize) -> Option<usize> {
    let store = stores.get(&handle)?;
    if store.read_only {
        return None;
    }
    match &store.members {
        Some(members) => members
            .iter()
            .filter(|member| member.allow_add)
            .find_map(|member| writable_member(stores, member.handle)),
        None => Some(handle),
    }
}

fn collect_entries(stores: &HashMap<usize, MemoryStore>, handle: usize) -> Vec<usize> {
    let mut pending = vec![handle];
    let mut visited = std::collections::HashSet::new();
    let mut entries = Vec::new();
    while let Some(handle) = pending.pop() {
        if !visited.insert(handle) {
            continue;
        }
        let store = &stores[&handle];
        if let Some(members) = &store.members {
            pending.extend(members.iter().rev().map(|member| member.handle));
        } else {
            entries.extend_from_slice(&store.entries);
        }
    }
    entries
}

pub(super) fn encoded_chain_inputs(
    context: usize,
    additional: usize,
) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let stores = MEMORY_STORES.lock().unwrap();
    let certificates = CERTIFICATES.lock().unwrap();
    let leaf = certificates.get(&context)?;
    let mut inputs = leaf.peer_intermediates.clone();
    let mut seen = std::collections::HashSet::new();
    for handle in [leaf.context.store, additional] {
        if handle == 0 || !seen.insert(handle) {
            continue;
        }
        if !stores.contains_key(&handle) {
            if handle == additional {
                return None;
            }
            continue;
        }
        for entry in collect_entries(&stores, handle) {
            if let Some(candidate) = certificates.get(&entry) {
                if candidate._encoded != leaf._encoded
                    && !inputs
                        .iter()
                        .any(|known: &Vec<u8>| known.as_slice() == candidate._encoded.as_ref())
                {
                    inputs.push(candidate._encoded.to_vec());
                }
            }
        }
    }
    Some((leaf._encoded.to_vec(), inputs))
}

pub unsafe extern "win64" fn CertAddCertificateContextToStore(
    handle: usize,
    context: usize,
    disposition: u32,
    output: *mut usize,
) -> i32 {
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if !matches!(disposition, 1..=7) {
        return fail(87);
    }
    let mut stores = MEMORY_STORES.lock().unwrap();
    if !stores.get(&handle).is_some_and(|store| store.open) {
        return fail(6);
    }
    let Some(handle) = writable_member(&stores, handle) else {
        return fail(5);
    };
    let store = stores.get_mut(&handle).unwrap();
    let mut certificates = CERTIFICATES.lock().unwrap();
    let Some(source) = certificates.get(&context) else {
        return fail(87);
    };
    let previous = (disposition != 4)
        .then(|| {
            store.entries.iter().position(|id| {
                let previous = &certificates[id];
                unsafe {
                    super::CertCompareCertificate(
                        1,
                        (&raw const *source._info).cast(),
                        (&raw const *previous._info).cast(),
                    ) != 0
                }
            })
        })
        .flatten();
    if let Some(index) = previous {
        let previous = &certificates[&store.entries[index]];
        match disposition {
            1 => return fail(0x8009_2005), // CRYPT_E_EXISTS
            2 => {
                let properties = source.properties.clone();
                let private_key = source.private_key.clone();
                let existing = store.entries[index];
                let previous = certificates.get_mut(&existing).unwrap();
                previous.properties.extend(properties);
                if previous.private_key.is_none() {
                    previous.private_key = private_key;
                }
                if !output.is_null() {
                    previous.references += 1;
                    unsafe { output.write_unaligned(existing) };
                }
                return 1;
            }
            6 | 7 if source._info.prefix.not_before <= previous._info.prefix.not_before => {
                return fail(0x8009_2005);
            }
            _ => {}
        }
    }
    let Some(mut copy) = parse(source.context.encoding, source._encoded.clone()) else {
        return fail(0x8009_3103);
    };
    if matches!(disposition, 5 | 7) {
        if let Some(index) = previous {
            let previous = &certificates[&store.entries[index]];
            copy.properties = previous.properties.clone();
            copy.private_key = previous.private_key.clone();
        }
    }
    copy.properties.extend(source.properties.clone());
    if source.private_key.is_some() {
        copy.private_key = source.private_key.clone();
    }
    copy.peer_intermediates = source.peer_intermediates.clone();
    copy.context.store = handle;
    if !output.is_null() {
        copy.references += 1;
    }
    let copy = Box::new(copy);
    let entry = (&raw const copy.context) as usize;
    certificates.insert(entry, copy);
    if let Some(index) = previous {
        let removed = std::mem::replace(&mut store.entries[index], entry);
        let old = certificates.get_mut(&removed).unwrap();
        old.references -= 1;
        if old.references == 0 {
            certificates.remove(&removed);
        }
    } else {
        store.entries.push(entry);
    }
    if !output.is_null() {
        unsafe { output.write_unaligned(entry) };
    }
    1
}

pub unsafe extern "win64" fn CertFindCertificateInStore(
    handle: usize,
    _encoding: u32,
    _flags: u32,
    kind: u32,
    criterion: *const u8,
    previous: usize,
) -> usize {
    use sha1::{Digest, Sha1};
    let found = (|| {
        let stores = MEMORY_STORES.lock().unwrap();
        if !stores.get(&handle).is_some_and(|store| store.open) {
            return Err(6u32);
        }
        let entries = collect_entries(&stores, handle);
        let mut certificates = CERTIFICATES.lock().unwrap();
        let start = if previous == 0 {
            0
        } else {
            entries
                .iter()
                .position(|&entry| entry == previous)
                .map(|index| index + 1)
                .ok_or(87u32)?
        };
        let hash = match kind {
            0 | 0x000d_0000 => None,
            0x0001_0000 if !criterion.is_null() => {
                Some(unsafe { super::cert_blob_bytes(criterion.cast()) }.ok_or(87u32)?)
            }
            _ => return Err(87u32),
        };
        let existing = if kind == 0x000d_0000 {
            Some(certificates.get(&(criterion as usize)).ok_or(87u32)?)
        } else {
            None
        };
        let candidate = entries[start..]
            .iter()
            .copied()
            .find(|entry| {
                let certificate = &certificates[entry];
                if let Some(hash) = hash {
                    return certificate.properties.get(&3).map_or_else(
                        || Sha1::digest(&certificate._encoded).as_slice() == hash,
                        |stored| stored.as_slice() == hash,
                    );
                }
                existing.is_none_or(|existing| unsafe {
                    super::CertCompareCertificate(
                        1,
                        (&raw const *certificate._info).cast(),
                        (&raw const *existing._info).cast(),
                    ) != 0
                })
            })
            .ok_or(0x8009_2004u32)?;
        certificates.get_mut(&candidate).unwrap().references += 1;
        Ok(candidate)
    })();
    CertFreeCertificateContext(previous);
    match found {
        Ok(context) => context,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}
