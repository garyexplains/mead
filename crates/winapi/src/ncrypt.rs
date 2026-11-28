//! Guest CNG software key storage provider and RSA key handles.

mod rsa;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

const INVALID_HANDLE: i32 = 0x8009_0026u32 as i32;
const INVALID_PARAMETER: i32 = 0x8009_0027u32 as i32;
const BAD_FLAGS: i32 = 0x8009_0009u32 as i32;
const BAD_DATA: i32 = 0x8009_0005u32 as i32;
const BAD_PROVIDER: i32 = 0x8009_0013u32 as i32;
const NOT_SUPPORTED: i32 = 0x8009_0029u32 as i32;
const BUFFER_TOO_SMALL: i32 = 0x8009_0028u32 as i32;
const SILENT: u32 = 0x40;

enum Object {
    SoftwareProvider,
    Rsa(RsaKey),
}

#[derive(Clone)]
struct RsaKey {
    material: RsaMaterial,
    bits: u32,
    export_policy: u32,
    key_usage: u32,
}

#[derive(Clone)]
enum RsaMaterial {
    Pending,
    Generating,
    Ready {
        public: Box<[u8]>,
        private: Option<Arc<Mutex<rsa::PrivateKey>>>,
    },
}

struct Objects {
    next: usize,
    live: HashMap<usize, Object>,
}

impl Objects {
    fn insert(&mut self, object: Object) -> usize {
        let handle = self.next;
        self.next += 1;
        self.live.insert(handle, object);
        handle
    }
}

static OBJECTS: LazyLock<Mutex<Objects>> = LazyLock::new(|| {
    Mutex::new(Objects {
        next: 0x4e43_0001,
        live: HashMap::new(),
    })
});

pub unsafe extern "win64" fn NCryptOpenStorageProvider(
    output: *mut usize,
    name: *const u16,
    flags: u32,
) -> i32 {
    if output.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if flags != 0 {
        return BAD_FLAGS;
    }
    if !name.is_null()
        && !unsafe { mead_rt::wide_to_string(name) }.is_some_and(|name| {
            name.eq_ignore_ascii_case("Microsoft Software Key Storage Provider")
        })
    {
        return BAD_PROVIDER;
    }
    let handle = OBJECTS.lock().unwrap().insert(Object::SoftwareProvider);
    unsafe { output.write_unaligned(handle) };
    0
}

pub extern "win64" fn NCryptFreeObject(handle: usize) -> i32 {
    if OBJECTS.lock().unwrap().live.remove(&handle).is_some() {
        0
    } else {
        INVALID_HANDLE
    }
}

fn valid_rsa_public_blob(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(..24) else {
        return false;
    };
    if &header[..4] != b"RSA1" {
        return false;
    }
    let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    let bits = word(4);
    let exponent = word(8) as usize;
    let modulus = word(12) as usize;
    if !(512..=16384).contains(&bits)
        || bits.div_ceil(8) as usize != modulus
        || exponent == 0
        || word(16) != 0
        || word(20) != 0
        || exponent.checked_add(modulus) != Some(bytes.len() - 24)
    {
        return false;
    }
    let exponent_bytes = &bytes[24..24 + exponent];
    let modulus_bytes = &bytes[24 + exponent..];
    let actual_bits = modulus * 8 - modulus_bytes[0].leading_zeros() as usize;
    exponent_bytes[0] != 0
        && exponent_bytes[exponent - 1] & 1 != 0
        && (exponent > 1 || exponent_bytes[0] > 1)
        && actual_bits == bits as usize
        && modulus_bytes[modulus - 1] & 1 != 0
}

unsafe fn is_public_blob(kind: *const u16) -> bool {
    unsafe { mead_rt::wide_to_string(kind) }
        .is_some_and(|name| matches!(name.as_str(), "RSAPUBLICBLOB" | "PUBLICBLOB"))
}

pub unsafe extern "win64" fn NCryptCreatePersistedKey(
    provider: usize,
    output: *mut usize,
    algorithm: *const u16,
    name: *const u16,
    legacy_spec: u32,
    flags: u32,
) -> i32 {
    if output.is_null() || algorithm.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if flags & !SILENT != 0 {
        return BAD_FLAGS;
    }
    if !name.is_null()
        || legacy_spec > 2
        || !unsafe { mead_rt::wide_to_string(algorithm) }
            .is_some_and(|name| name.eq_ignore_ascii_case("RSA"))
    {
        return NOT_SUPPORTED;
    }
    let mut objects = OBJECTS.lock().unwrap();
    if !matches!(objects.live.get(&provider), Some(Object::SoftwareProvider)) {
        return INVALID_HANDLE;
    }
    let handle = objects.insert(Object::Rsa(RsaKey {
        material: RsaMaterial::Pending,
        bits: 2048,
        export_policy: 0,
        key_usage: 0x00ff_ffff,
    }));
    unsafe { output.write_unaligned(handle) };
    0
}

pub extern "win64" fn NCryptFinalizeKey(handle: usize, flags: u32) -> i32 {
    if flags & !SILENT != 0 {
        return BAD_FLAGS;
    }
    let bits = {
        let mut objects = OBJECTS.lock().unwrap();
        let Some(Object::Rsa(key)) = objects.live.get_mut(&handle) else {
            return INVALID_HANDLE;
        };
        if !matches!(key.material, RsaMaterial::Pending) {
            return INVALID_HANDLE;
        }
        key.material = RsaMaterial::Generating;
        key.bits
    };
    let generated = rsa::generate(bits);
    let mut objects = OBJECTS.lock().unwrap();
    let Some(Object::Rsa(key)) = objects.live.get_mut(&handle) else {
        return INVALID_HANDLE;
    };
    match generated {
        Ok((private, public)) => {
            key.material = RsaMaterial::Ready {
                public,
                private: Some(Arc::new(Mutex::new(private))),
            };
            0
        }
        Err(status) => {
            key.material = RsaMaterial::Pending;
            status
        }
    }
}

pub unsafe extern "win64" fn NCryptImportKey(
    provider: usize,
    wrapping_key: usize,
    kind: *const u16,
    parameters: *const u8,
    output: *mut usize,
    input: *const u8,
    size: u32,
    flags: u32,
) -> i32 {
    if output.is_null() || kind.is_null() || input.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if flags & !SILENT != 0 {
        return BAD_FLAGS;
    }
    let mut objects = OBJECTS.lock().unwrap();
    if !matches!(objects.live.get(&provider), Some(Object::SoftwareProvider)) {
        return INVALID_HANDLE;
    }
    if wrapping_key != 0 || !parameters.is_null() || !unsafe { is_public_blob(kind) } {
        return NOT_SUPPORTED;
    }
    let bytes = unsafe { std::slice::from_raw_parts(input, size as usize) };
    if !valid_rsa_public_blob(bytes) {
        return BAD_DATA;
    }
    let handle = objects.insert(Object::Rsa(RsaKey {
        bits: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        material: RsaMaterial::Ready {
            public: bytes.into(),
            private: None,
        },
        export_policy: 0,
        key_usage: 0x00ff_ffff,
    }));
    unsafe { output.write_unaligned(handle) };
    0
}

pub unsafe extern "win64" fn NCryptExportKey(
    key: usize,
    wrapping_key: usize,
    kind: *const u16,
    parameters: *const u8,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> i32 {
    if written.is_null() || kind.is_null() {
        return INVALID_PARAMETER;
    }
    if flags & !SILENT != 0 {
        return BAD_FLAGS;
    }
    let objects = OBJECTS.lock().unwrap();
    let Some(Object::Rsa(key)) = objects.live.get(&key) else {
        return INVALID_HANDLE;
    };
    if wrapping_key != 0 || !parameters.is_null() || !unsafe { is_public_blob(kind) } {
        return NOT_SUPPORTED;
    }
    let RsaMaterial::Ready { public: bytes, .. } = &key.material else {
        return 0x8009000bu32 as i32; // NTE_BAD_KEY_STATE
    };
    unsafe { written.write_unaligned(bytes.len() as u32) };
    if output.is_null() {
        return 0;
    }
    if (capacity as usize) < bytes.len() {
        return BUFFER_TOO_SMALL;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    0
}

pub extern "win64" fn NCryptDeleteKey(handle: usize, flags: u32) -> i32 {
    if flags & !SILENT != 0 {
        return BAD_FLAGS;
    }
    let mut objects = OBJECTS.lock().unwrap();
    if !matches!(objects.live.get(&handle), Some(Object::Rsa(_))) {
        return INVALID_HANDLE;
    }
    objects.live.remove(&handle);
    0
}

pub unsafe extern "win64" fn NCryptSetProperty(
    handle: usize,
    name: *const u16,
    input: *const u8,
    size: u32,
    flags: u32,
) -> i32 {
    const PERSIST_FLAGS: u32 = 0xc000_0000;
    if flags & !(SILENT | PERSIST_FLAGS) != 0 {
        return BAD_FLAGS;
    }
    if flags & PERSIST_FLAGS != 0 {
        return NOT_SUPPORTED;
    }
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        return INVALID_PARAMETER;
    };
    let mut objects = OBJECTS.lock().unwrap();
    let Some(object) = objects.live.get_mut(&handle) else {
        return INVALID_HANDLE;
    };
    let Object::Rsa(key) = object else {
        return NOT_SUPPORTED;
    };
    if input.is_null() || size != 4 {
        return INVALID_PARAMETER;
    }
    let value = unsafe { input.cast::<u32>().read_unaligned() };
    if name == "Length" {
        if !matches!(key.material, RsaMaterial::Pending) {
            return 0x8009000bu32 as i32;
        }
        if !(512..=16384).contains(&value) || value % 8 != 0 {
            return INVALID_PARAMETER;
        }
        key.bits = value;
        return 0;
    }
    let (property, allowed) = match name.as_str() {
        "Export Policy" => (&mut key.export_policy, 0x0f),
        "Key Usage" => (&mut key.key_usage, 0x00ff_ffff),
        _ => return NOT_SUPPORTED,
    };
    if value & !allowed != 0 {
        return BAD_FLAGS;
    }
    *property = value;
    0
}

pub unsafe extern "win64" fn NCryptGetProperty(
    handle: usize,
    name: *const u16,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> i32 {
    if flags & !SILENT != 0 {
        return BAD_FLAGS;
    }
    if written.is_null() {
        return INVALID_PARAMETER;
    }
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        return INVALID_PARAMETER;
    };
    let objects = OBJECTS.lock().unwrap();
    let Some(object) = objects.live.get(&handle) else {
        return INVALID_HANDLE;
    };
    let value = match (object, name.as_str()) {
        (Object::Rsa(key), "Export Policy") => key.export_policy.to_le_bytes(),
        (Object::Rsa(key), "Key Usage") => key.key_usage.to_le_bytes(),
        (Object::Rsa(key), "Length") => key.bits.to_le_bytes(),
        _ => return NOT_SUPPORTED,
    };
    unsafe { written.write_unaligned(value.len() as u32) };
    if output.is_null() {
        return 0;
    }
    if (capacity as usize) < value.len() {
        return BUFFER_TOO_SMALL;
    }
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
    0
}

#[derive(Clone)]
pub(crate) struct CertificateKey(RsaKey);

pub(crate) fn certificate_key(handle: usize) -> Result<CertificateKey, i32> {
    let objects = OBJECTS.lock().unwrap();
    match objects.live.get(&handle) {
        Some(Object::Rsa(key))
            if matches!(
                key.material,
                RsaMaterial::Ready {
                    private: Some(_),
                    ..
                }
            ) =>
        {
            Ok(CertificateKey(key.clone()))
        }
        _ => Err(INVALID_HANDLE),
    }
}

impl CertificateKey {
    pub(crate) fn with_native<T>(&self, call: impl FnOnce(*mut std::ffi::c_void) -> T) -> T {
        let RsaMaterial::Ready {
            private: Some(key), ..
        } = &self.0.material
        else {
            unreachable!()
        };
        call(key.lock().unwrap().native())
    }

    pub(crate) fn public(&self) -> &[u8] {
        let RsaMaterial::Ready { public, .. } = &self.0.material else {
            unreachable!()
        };
        public
    }

    pub(crate) fn sign(&self, digest: &std::ffi::CStr, data: &[u8]) -> Result<Vec<u8>, i32> {
        let RsaMaterial::Ready {
            private: Some(key), ..
        } = &self.0.material
        else {
            unreachable!()
        };
        key.lock()
            .unwrap()
            .sign(digest, data, self.0.bits.div_ceil(8) as usize)
    }

    pub(crate) fn open(&self) -> usize {
        OBJECTS.lock().unwrap().insert(Object::Rsa(self.0.clone()))
    }
}

pub(crate) type PfxContents = Vec<(Vec<u8>, Option<CertificateKey>)>;

pub(crate) fn decode_pfx(
    data: &[u8],
    password: &std::ffi::CStr,
    certificates_only: bool,
    exportable: bool,
) -> Result<PfxContents, i32> {
    let archive = rsa::parse(data, password, certificates_only)?;
    let mut certificates = Vec::new();
    if let Some(leaf) = archive.leaf {
        let key = archive.key.map(|(key, public)| {
            CertificateKey(RsaKey {
                bits: u32::from_le_bytes(public[4..8].try_into().unwrap()),
                material: RsaMaterial::Ready {
                    public,
                    private: Some(Arc::new(Mutex::new(key))),
                },
                export_policy: u32::from(exportable),
                key_usage: 0x00ff_ffff,
            })
        });
        certificates.push((leaf, key));
    }
    certificates.extend(
        archive
            .chain
            .into_iter()
            .map(|certificate| (certificate, None)),
    );
    Ok(certificates)
}
