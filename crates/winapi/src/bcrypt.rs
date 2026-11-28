//! Linux CNG random-byte generation, incremental hashes, and key derivation.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{Block, BlockDecrypt, BlockEncrypt},
};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

const INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const BUFFER_TOO_SMALL: i32 = 0xc000_0023u32 as i32;
const NOT_SUPPORTED: i32 = 0xc000_00bbu32 as i32;
const HMAC_FLAG: u32 = 8;
const HASH_REUSABLE: u32 = 0x20;
const OBJECT_LENGTH: u32 = 256;

#[repr(C)]
struct AlgorithmIdentifier {
    name: usize,
    class: u32,
    flags: u32,
}

static ALGORITHM_BUFFERS: LazyLock<Mutex<HashMap<usize, Box<[AlgorithmIdentifier]>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub unsafe extern "win64" fn BCryptEnumAlgorithms(
    operations: u32,
    count: *mut u32,
    output: *mut usize,
    flags: u32,
) -> i32 {
    if count.is_null() || output.is_null() || flags != 0 {
        return INVALID_PARAMETER;
    }
    const ALGORITHMS: &[(&[u16], u32, u32)] = &[
        (&[65, 69, 83, 0], 1, 1),             // AES, cipher
        (&[83, 72, 65, 49, 0], 2, 2),         // SHA1, hash
        (&[83, 72, 65, 50, 53, 54, 0], 2, 2), // SHA256, hash
        (&[82, 78, 71, 0], 6, 0x20),          // RNG
    ];
    let list = ALGORITHMS
        .iter()
        .filter(|(_, _, operation)| operations == 0 || operations & operation != 0)
        .map(|&(name, class, _)| AlgorithmIdentifier {
            name: name.as_ptr() as usize,
            class,
            flags: 0,
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let len = list.len() as u32;
    let pointer = if list.is_empty() {
        0
    } else {
        let pointer = list.as_ptr() as usize;
        ALGORITHM_BUFFERS.lock().unwrap().insert(pointer, list);
        pointer
    };
    unsafe {
        count.write_unaligned(len);
        output.write_unaligned(pointer);
    }
    0
}

pub extern "win64" fn BCryptFreeBuffer(buffer: usize) {
    ALGORITHM_BUFFERS.lock().unwrap().remove(&buffer);
}

/// Mead does not expose a Schannel cipher suite provider.
pub unsafe extern "win64" fn BCryptEnumContextFunctions(
    _table: u32,
    _context: *const u16,
    _interface: u32,
    bytes: *mut u32,
    functions: *mut usize,
) -> i32 {
    if bytes.is_null() || functions.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe {
        bytes.write_unaligned(0);
        functions.write_unaligned(0);
    }
    NOT_SUPPORTED
}

#[derive(Clone, Copy)]
enum Algorithm {
    Sha1,
    Sha256,
}

impl Algorithm {
    fn digest_length(self) -> u32 {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

#[derive(Clone)]
enum Hash {
    Sha1(Sha1),
    HmacSha1(Hmac<Sha1>),
    Sha256(Sha256),
    HmacSha256(Hmac<Sha256>),
}

#[derive(Clone, Copy)]
enum Chaining {
    Cbc,
    Ecb,
}

enum AesKey {
    Bits128(Aes128),
    Bits192(Aes192),
    Bits256(Aes256),
}

impl AesKey {
    fn encrypt(&self, block: &mut Block<Aes128>) {
        match self {
            Self::Bits128(key) => key.encrypt_block(block),
            Self::Bits192(key) => key.encrypt_block(block),
            Self::Bits256(key) => key.encrypt_block(block),
        }
    }

    fn decrypt(&self, block: &mut Block<Aes128>) {
        match self {
            Self::Bits128(key) => key.decrypt_block(block),
            Self::Bits192(key) => key.decrypt_block(block),
            Self::Bits256(key) => key.decrypt_block(block),
        }
    }
}

enum Object {
    Provider {
        algorithm: Algorithm,
        keyed: bool,
    },
    RandomProvider,
    AesProvider(Chaining),
    Key {
        key: Arc<AesKey>,
        chaining: Chaining,
    },
    Hash {
        algorithm: Algorithm,
        state: Option<Hash>,
        initial: Option<Hash>,
    },
}

struct Handles {
    next: usize,
    objects: HashMap<usize, Object>,
}

impl Handles {
    fn insert(&mut self, object: Object) -> usize {
        let handle = self.next;
        self.next += 1;
        self.objects.insert(handle, object);
        handle
    }

    fn remove(&mut self, handle: usize, matches_type: impl FnOnce(&Object) -> bool) -> i32 {
        match self.objects.get(&handle) {
            Some(object) if matches_type(object) => {
                self.objects.remove(&handle);
                0
            }
            _ => INVALID_HANDLE,
        }
    }
}

static HANDLES: LazyLock<Mutex<Handles>> = LazyLock::new(|| {
    Mutex::new(Handles {
        next: 0x1800_0000,
        objects: HashMap::new(),
    })
});

pub unsafe extern "win64" fn BCryptGenRandom(
    provider: usize,
    output: *mut u8,
    length: u32,
    flags: u32,
) -> i32 {
    const SYSTEM_PREFERRED: u32 = 2;
    const RNG_PSEUDO_HANDLE: usize = 0x81;
    if flags & !3 != 0 || (output.is_null() && length != 0) {
        return INVALID_PARAMETER;
    }
    if flags & SYSTEM_PREFERRED != 0 {
        if provider != 0 {
            return INVALID_PARAMETER;
        }
    } else if provider != RNG_PSEUDO_HANDLE
        && !matches!(
            HANDLES.lock().unwrap().objects.get(&provider),
            Some(Object::RandomProvider)
        )
    {
        return INVALID_HANDLE;
    }
    // Modern Windows ignores BCRYPT_RNG_USE_ENTROPY_IN_BUFFER.
    if length == 0 || unsafe { crate::prng::system_random(output, length as usize) } {
        0
    } else {
        0xc000_0001u32 as i32 // STATUS_UNSUCCESSFUL
    }
}

pub unsafe extern "win64" fn BCryptOpenAlgorithmProvider(
    output: *mut usize,
    name: *const u16,
    implementation: *const u16,
    flags: u32,
) -> i32 {
    if output.is_null() || name.is_null() {
        return INVALID_PARAMETER;
    }
    let name = unsafe { mead_rt::wide_to_string(name) }.unwrap_or_default();
    let implementation = unsafe { mead_rt::wide_to_string(implementation) };
    if implementation.is_some_and(|name| name != "Microsoft Primitive Provider") {
        return NOT_SUPPORTED;
    }
    let provider = match name.as_str() {
        "SHA1" | "SHA256" if flags & !HMAC_FLAG == 0 => Object::Provider {
            algorithm: if name == "SHA1" {
                Algorithm::Sha1
            } else {
                Algorithm::Sha256
            },
            keyed: flags == HMAC_FLAG,
        },
        "RNG" if flags == 0 => Object::RandomProvider,
        "AES" if flags == 0 => Object::AesProvider(Chaining::Cbc),
        _ => return NOT_SUPPORTED,
    };
    let handle = HANDLES.lock().unwrap().insert(provider);
    unsafe { output.write_unaligned(handle) };
    0
}

pub unsafe extern "win64" fn BCryptGetProperty(
    handle: usize,
    name: *const u16,
    output: *mut u8,
    length: u32,
    written: *mut u32,
    flags: u32,
) -> i32 {
    if written.is_null() || name.is_null() || flags != 0 {
        return INVALID_PARAMETER;
    }
    let handles = HANDLES.lock().unwrap();
    let Some(object) = handles.objects.get(&handle) else {
        return INVALID_HANDLE;
    };
    let name = unsafe { mead_rt::wide_to_string(name) }.unwrap_or_default();
    if name == "KeyLengths" && matches!(object, Object::AesProvider(_) | Object::Key { .. }) {
        const KEY_LENGTHS: [u32; 3] = [128, 256, 64];
        unsafe { written.write_unaligned(12) };
        if output.is_null() {
            return 0;
        }
        if length < 12 {
            return BUFFER_TOO_SMALL;
        }
        for (index, value) in KEY_LENGTHS.into_iter().enumerate() {
            unsafe { output.cast::<u32>().add(index).write_unaligned(value) };
        }
        return 0;
    }
    let value = match (name.as_str(), object) {
        ("ObjectLength", Object::Provider { .. } | Object::AesProvider(_)) => OBJECT_LENGTH,
        (
            "HashDigestLength",
            Object::Provider { algorithm, .. } | Object::Hash { algorithm, .. },
        ) => algorithm.digest_length(),
        ("HashBlockLength", Object::Provider { .. } | Object::Hash { .. }) => 64,
        ("BlockLength", Object::AesProvider(_) | Object::Key { .. }) => 16,
        ("IsKeyedHash", Object::Provider { keyed, .. }) => u32::from(*keyed),
        _ => return NOT_SUPPORTED,
    };
    unsafe { written.write_unaligned(4) };
    if output.is_null() {
        return 0;
    }
    if length < 4 {
        return BUFFER_TOO_SMALL;
    }
    unsafe { output.cast::<u32>().write_unaligned(value) };
    0
}

pub unsafe extern "win64" fn BCryptCreateHash(
    provider: usize,
    output: *mut usize,
    object: *mut u8,
    object_length: u32,
    key: *const u8,
    key_length: u32,
    flags: u32,
) -> i32 {
    if output.is_null() || (key.is_null() && key_length != 0) || flags & !HASH_REUSABLE != 0 {
        return INVALID_PARAMETER;
    }
    if !object.is_null() && object_length < OBJECT_LENGTH {
        return BUFFER_TOO_SMALL;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(&Object::Provider { algorithm, keyed }) = handles.objects.get(&provider) else {
        return INVALID_HANDLE;
    };
    if !keyed && key_length != 0 {
        return INVALID_PARAMETER;
    }
    let key = if key_length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(key, key_length as usize) }
    };
    let hash = match (algorithm, keyed) {
        (Algorithm::Sha1, false) => Hash::Sha1(Sha1::new()),
        (Algorithm::Sha1, true) => {
            Hash::HmacSha1(Hmac::new_from_slice(key).expect("HMAC accepts arbitrary key lengths"))
        }
        (Algorithm::Sha256, false) => Hash::Sha256(Sha256::new()),
        (Algorithm::Sha256, true) => {
            Hash::HmacSha256(Hmac::new_from_slice(key).expect("HMAC accepts arbitrary key lengths"))
        }
    };
    let handle = handles.insert(Object::Hash {
        algorithm,
        initial: (flags & HASH_REUSABLE != 0).then(|| hash.clone()),
        state: Some(hash),
    });
    unsafe { output.write_unaligned(handle) };
    0
}

pub unsafe extern "win64" fn BCryptHashData(
    handle: usize,
    input: *const u8,
    length: u32,
    flags: u32,
) -> i32 {
    if flags != 0 || (input.is_null() && length != 0) {
        return INVALID_PARAMETER;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(Object::Hash {
        state: Some(hash), ..
    }) = handles.objects.get_mut(&handle)
    else {
        return INVALID_HANDLE;
    };
    if length != 0 {
        let bytes = unsafe { std::slice::from_raw_parts(input, length as usize) };
        match hash {
            Hash::Sha1(hash) => hash.update(bytes),
            Hash::HmacSha1(hash) => hash.update(bytes),
            Hash::Sha256(hash) => hash.update(bytes),
            Hash::HmacSha256(hash) => hash.update(bytes),
        }
    }
    0
}

pub unsafe extern "win64" fn BCryptFinishHash(
    handle: usize,
    output: *mut u8,
    length: u32,
    flags: u32,
) -> i32 {
    if output.is_null() || flags != 0 {
        return INVALID_PARAMETER;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(Object::Hash {
        algorithm,
        state,
        initial,
    }) = handles.objects.get_mut(&handle)
    else {
        return INVALID_HANDLE;
    };
    if length != algorithm.digest_length() {
        return INVALID_PARAMETER;
    }
    let Some(hash) = std::mem::replace(state, initial.clone()) else {
        return INVALID_PARAMETER;
    };
    let output = unsafe { std::slice::from_raw_parts_mut(output, length as usize) };
    match hash {
        Hash::Sha1(hash) => output.copy_from_slice(&hash.finalize()),
        Hash::HmacSha1(hash) => output.copy_from_slice(&hash.finalize().into_bytes()),
        Hash::Sha256(hash) => output.copy_from_slice(&hash.finalize()),
        Hash::HmacSha256(hash) => output.copy_from_slice(&hash.finalize().into_bytes()),
    }
    0
}

fn derive_pbkdf2<M: Mac + Clone>(mac: M, salt: &[u8], iterations: u64, output: &mut [u8]) {
    let block_size = mac.clone().finalize().into_bytes().len();
    for (index, chunk) in output.chunks_mut(block_size).enumerate() {
        let mut first = mac.clone();
        first.update(salt);
        first.update(&(index as u32 + 1).to_be_bytes());
        let mut previous = first.finalize().into_bytes();
        chunk.copy_from_slice(&previous[..chunk.len()]);
        for _ in 1..iterations {
            let mut next = mac.clone();
            next.update(&previous);
            previous = next.finalize().into_bytes();
            for (output, byte) in chunk.iter_mut().zip(previous.iter()) {
                *output ^= byte;
            }
        }
    }
}

pub unsafe extern "win64" fn BCryptDeriveKeyPBKDF2(
    provider: usize,
    password: *const u8,
    password_length: u32,
    salt: *const u8,
    salt_length: u32,
    iterations: u64,
    output: *mut u8,
    output_length: u32,
    flags: u32,
) -> i32 {
    if flags != 0
        || iterations == 0
        || output.is_null()
        || output_length == 0
        || (password.is_null() && password_length != 0)
        || (salt.is_null() && salt_length != 0)
    {
        return INVALID_PARAMETER;
    }
    let algorithm = match provider {
        0xa1 => Algorithm::Sha1,   // BCRYPT_HMAC_SHA1_ALG_HANDLE
        0xb1 => Algorithm::Sha256, // BCRYPT_HMAC_SHA256_ALG_HANDLE
        _ => match HANDLES.lock().unwrap().objects.get(&provider) {
            Some(Object::Provider {
                algorithm,
                keyed: true,
            }) => *algorithm,
            Some(Object::Provider { .. }) => return INVALID_PARAMETER,
            _ => return INVALID_HANDLE,
        },
    };
    let password = if password_length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(password, password_length as usize) }
    };
    let salt = if salt_length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(salt, salt_length as usize) }
    };
    let mut derived = Vec::new();
    if derived.try_reserve_exact(output_length as usize).is_err() {
        return 0xc000_0017u32 as i32; // STATUS_NO_MEMORY
    }
    derived.resize(output_length as usize, 0);
    match algorithm {
        Algorithm::Sha1 => derive_pbkdf2(
            Hmac::<Sha1>::new_from_slice(password).unwrap(),
            salt,
            iterations,
            &mut derived,
        ),
        Algorithm::Sha256 => derive_pbkdf2(
            Hmac::<Sha256>::new_from_slice(password).unwrap(),
            salt,
            iterations,
            &mut derived,
        ),
    }
    unsafe { std::ptr::copy_nonoverlapping(derived.as_ptr(), output, derived.len()) };
    0
}

pub unsafe extern "win64" fn BCryptSetProperty(
    handle: usize,
    name: *const u16,
    data: *const u8,
    length: u32,
    flags: u32,
) -> i32 {
    if name.is_null() || data.is_null() || flags != 0 {
        return INVALID_PARAMETER;
    }
    if unsafe { mead_rt::wide_to_string(name) }.as_deref() != Some("ChainingMode") {
        return NOT_SUPPORTED;
    }
    if length % 2 != 0 {
        return INVALID_PARAMETER;
    }
    let units: Vec<_> = (0..(length as usize / 2))
        .map(|index| unsafe { data.cast::<u16>().add(index).read_unaligned() })
        .take_while(|&unit| unit != 0)
        .take(32)
        .collect();
    let chaining = match String::from_utf16_lossy(&units).as_str() {
        "ChainingModeCBC" => Chaining::Cbc,
        "ChainingModeECB" => Chaining::Ecb,
        _ => return NOT_SUPPORTED,
    };
    match HANDLES.lock().unwrap().objects.get_mut(&handle) {
        Some(
            Object::AesProvider(current)
            | Object::Key {
                chaining: current, ..
            },
        ) => {
            *current = chaining;
            0
        }
        Some(_) => NOT_SUPPORTED,
        None => INVALID_HANDLE,
    }
}

pub unsafe extern "win64" fn BCryptGenerateSymmetricKey(
    provider: usize,
    output: *mut usize,
    object: *mut u8,
    object_length: u32,
    secret: *const u8,
    secret_length: u32,
    flags: u32,
) -> i32 {
    use aes::cipher::KeyInit as _;
    if output.is_null()
        || secret.is_null()
        || (object.is_null() && object_length != 0)
        || flags != 0
    {
        return INVALID_PARAMETER;
    }
    if !object.is_null() && object_length < OBJECT_LENGTH {
        return BUFFER_TOO_SMALL;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(&Object::AesProvider(chaining)) = handles.objects.get(&provider) else {
        return INVALID_HANDLE;
    };
    let secret = unsafe { std::slice::from_raw_parts(secret, secret_length as usize) };
    let key = match secret_length {
        16 => AesKey::Bits128(Aes128::new_from_slice(secret).unwrap()),
        24 => AesKey::Bits192(Aes192::new_from_slice(secret).unwrap()),
        32 => AesKey::Bits256(Aes256::new_from_slice(secret).unwrap()),
        _ => return INVALID_PARAMETER,
    };
    let handle = handles.insert(Object::Key {
        key: Arc::new(key),
        chaining,
    });
    unsafe { output.write_unaligned(handle) };
    0
}

pub unsafe extern "win64" fn BCryptEncrypt(
    handle: usize,
    input: *const u8,
    length: u32,
    padding_info: *const u8,
    iv: *mut u8,
    iv_length: u32,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> i32 {
    if input.is_null() || written.is_null() || !padding_info.is_null() || flags & !1 != 0 {
        return INVALID_PARAMETER;
    }
    let (key, chaining) = {
        let handles = HANDLES.lock().unwrap();
        let Some(Object::Key { key, chaining }) = handles.objects.get(&handle) else {
            return INVALID_HANDLE;
        };
        (Arc::clone(key), *chaining)
    };
    let cbc = matches!(chaining, Chaining::Cbc);
    if (cbc && !iv.is_null() && iv_length != 16)
        || (iv.is_null() && iv_length != 0)
        || (!cbc && !iv.is_null())
    {
        return INVALID_PARAMETER;
    }
    let padding = if flags & 1 != 0 {
        16 - length % 16
    } else if length % 16 != 0 {
        return 0xc000_0206u32 as i32; // STATUS_INVALID_BUFFER_SIZE
    } else {
        0
    };
    let Some(required) = length.checked_add(padding) else {
        return INVALID_PARAMETER;
    };
    unsafe { written.write_unaligned(required) };
    if output.is_null() {
        return 0;
    }
    if capacity < required {
        return BUFFER_TOO_SMALL;
    }
    let mut previous = Block::<Aes128>::default();
    if !iv.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(iv, previous.as_mut_ptr(), 16) };
    }
    for offset in (0..required as usize).step_by(16) {
        let mut block = Block::<Aes128>::default();
        block.fill(padding as u8);
        let bytes = (length as usize).saturating_sub(offset).min(16);
        if bytes != 0 {
            unsafe { std::ptr::copy_nonoverlapping(input.add(offset), block.as_mut_ptr(), bytes) };
        }
        if cbc {
            for (byte, previous) in block.iter_mut().zip(&previous) {
                *byte ^= previous;
            }
        }
        key.encrypt(&mut block);
        unsafe { std::ptr::copy_nonoverlapping(block.as_ptr(), output.add(offset), 16) };
        previous = block;
    }
    if !iv.is_null() && required != 0 {
        unsafe { std::ptr::copy_nonoverlapping(previous.as_ptr(), iv, 16) };
    }
    0
}

pub unsafe extern "win64" fn BCryptDecrypt(
    handle: usize,
    input: *const u8,
    length: u32,
    padding_info: *const u8,
    iv: *mut u8,
    iv_length: u32,
    output: *mut u8,
    capacity: u32,
    written: *mut u32,
    flags: u32,
) -> i32 {
    const BLOCK_SIZE: usize = 16;
    if (input.is_null() && length != 0)
        || written.is_null()
        || !padding_info.is_null()
        || flags & !1 != 0
    {
        return INVALID_PARAMETER;
    }
    let (key, chaining) = {
        let handles = HANDLES.lock().unwrap();
        let Some(Object::Key { key, chaining }) = handles.objects.get(&handle) else {
            return INVALID_HANDLE;
        };
        (Arc::clone(key), *chaining)
    };
    let cbc = matches!(chaining, Chaining::Cbc);
    unsafe { written.write_unaligned(length) };
    if (iv.is_null() && iv_length != 0)
        || (!iv.is_null() && (!cbc || iv_length != BLOCK_SIZE as u32))
    {
        return INVALID_PARAMETER;
    }
    if length % BLOCK_SIZE as u32 != 0 {
        return 0xc000_0206u32 as i32; // STATUS_INVALID_BUFFER_SIZE
    }
    if output.is_null() {
        return 0;
    }

    let length = length as usize;
    let capacity = capacity as usize;
    let padded = flags & 1 != 0;
    let mut previous = Block::<Aes128>::default();
    if !iv.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(iv, previous.as_mut_ptr(), BLOCK_SIZE) };
    }
    let load = |offset| {
        let mut block = Block::<Aes128>::default();
        unsafe { std::ptr::copy_nonoverlapping(input.add(offset), block.as_mut_ptr(), BLOCK_SIZE) };
        block
    };
    let decrypt = |mut block: Block<Aes128>, previous: &Block<Aes128>| {
        key.decrypt(&mut block);
        if cbc {
            for (byte, mask) in block.iter_mut().zip(previous) {
                *byte ^= mask;
            }
        }
        block
    };

    let mut required = length;
    if padded {
        if length == 0 || capacity < length - BLOCK_SIZE {
            return BUFFER_TOO_SMALL;
        }
        let last = length - BLOCK_SIZE;
        let chain = if cbc && last != 0 {
            load(last - BLOCK_SIZE)
        } else {
            previous
        };
        let plain = decrypt(load(last), &chain);
        let padding = usize::from(plain[BLOCK_SIZE - 1]);
        let mut mismatch = 0;
        for (index, &byte) in plain.iter().rev().enumerate() {
            let mask = 0u8.wrapping_sub(u8::from(index < padding));
            mismatch |= mask & (byte ^ padding as u8);
        }
        if !(1..=BLOCK_SIZE).contains(&padding) || mismatch != 0 {
            return 0xc000_0001u32 as i32; // STATUS_UNSUCCESSFUL
        }
        required -= padding;
        unsafe { written.write_unaligned(required as u32) };
    }
    if capacity < required {
        return BUFFER_TOO_SMALL;
    }

    for offset in (0..length).step_by(BLOCK_SIZE) {
        let ciphertext = load(offset);
        let plaintext = decrypt(ciphertext, &previous);
        let count = (required - offset).min(BLOCK_SIZE);
        unsafe { std::ptr::copy_nonoverlapping(plaintext.as_ptr(), output.add(offset), count) };
        previous = ciphertext;
    }
    if !iv.is_null() && length != 0 {
        unsafe { std::ptr::copy_nonoverlapping(previous.as_ptr(), iv, BLOCK_SIZE) };
    }
    0
}

pub extern "win64" fn BCryptDestroyKey(handle: usize) -> i32 {
    HANDLES
        .lock()
        .unwrap()
        .remove(handle, |object| matches!(object, Object::Key { .. }))
}

pub extern "win64" fn BCryptDestroyHash(handle: usize) -> i32 {
    HANDLES
        .lock()
        .unwrap()
        .remove(handle, |object| matches!(object, Object::Hash { .. }))
}

pub extern "win64" fn BCryptCloseAlgorithmProvider(handle: usize, flags: u32) -> i32 {
    if flags != 0 {
        return INVALID_PARAMETER;
    }
    HANDLES.lock().unwrap().remove(handle, |object| {
        matches!(
            object,
            Object::Provider { .. } | Object::RandomProvider | Object::AesProvider(_)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_cbc_decrypts_in_place_and_checks_padding() {
        let provider_name: Vec<_> = "AES".encode_utf16().chain([0]).collect();
        let (mut provider, mut key, mut written) = (0, 0, 0);
        let secret = [0x4a; 16];
        let start_iv = [0x39; 16];
        let mut iv = start_iv;
        let input = b"two-block ciphertext";
        let mut data = [0; 32];
        unsafe {
            assert_eq!(
                BCryptOpenAlgorithmProvider(
                    &mut provider,
                    provider_name.as_ptr(),
                    std::ptr::null(),
                    0
                ),
                0
            );
            assert_eq!(
                BCryptGenerateSymmetricKey(
                    provider,
                    &mut key,
                    std::ptr::null_mut(),
                    0,
                    secret.as_ptr(),
                    16,
                    0
                ),
                0
            );
            assert_eq!(
                BCryptEncrypt(
                    key,
                    input.as_ptr(),
                    input.len() as u32,
                    std::ptr::null(),
                    iv.as_mut_ptr(),
                    16,
                    data.as_mut_ptr(),
                    32,
                    &mut written,
                    1
                ),
                0
            );
            assert_eq!(written, 32);
            let final_block = data[16..].to_vec();
            iv = start_iv;
            data[15] ^= 1; // Change the final plaintext padding byte through CBC.
            assert_eq!(
                BCryptDecrypt(
                    key,
                    data.as_ptr(),
                    32,
                    std::ptr::null(),
                    iv.as_mut_ptr(),
                    16,
                    data.as_mut_ptr(),
                    32,
                    &mut written,
                    1
                ),
                0xc000_0001u32 as i32
            );
            assert_eq!(iv, start_iv);
            data[15] ^= 1;
            assert_eq!(
                BCryptDecrypt(
                    key,
                    data.as_ptr(),
                    32,
                    std::ptr::null(),
                    iv.as_mut_ptr(),
                    16,
                    data.as_mut_ptr(),
                    32,
                    &mut written,
                    1
                ),
                0
            );
            assert_eq!(written as usize, input.len());
            assert_eq!(&data[..input.len()], input);
            assert_eq!(iv.as_slice(), final_block);
        }
        assert_eq!(BCryptDestroyKey(key), 0);
        assert_eq!(BCryptCloseAlgorithmProvider(provider, 0), 0);
    }

    #[test]
    fn reusable_hmac_sha1_resets_after_each_finish() {
        let name: Vec<_> = "SHA1".encode_utf16().chain([0]).collect();
        let mut provider = 0;
        let mut hash = 0;
        unsafe {
            assert_eq!(
                BCryptOpenAlgorithmProvider(
                    &mut provider,
                    name.as_ptr(),
                    std::ptr::null(),
                    HMAC_FLAG
                ),
                0
            );
            assert_eq!(
                BCryptCreateHash(
                    provider,
                    &mut hash,
                    std::ptr::null_mut(),
                    0,
                    b"key".as_ptr(),
                    3,
                    HASH_REUSABLE
                ),
                0
            );
            for message in [b"first".as_slice(), b"second".as_slice()] {
                let mut output = [0; 20];
                assert_eq!(
                    BCryptHashData(hash, message.as_ptr(), message.len() as u32, 0),
                    0
                );
                assert_eq!(BCryptFinishHash(hash, output.as_mut_ptr(), 20, 0), 0);
                let mut reference = Hmac::<Sha1>::new_from_slice(b"key").unwrap();
                reference.update(message);
                assert_eq!(&output[..], reference.finalize().into_bytes().as_slice());
            }
        }
        assert_eq!(BCryptDestroyHash(hash), 0);
        assert_eq!(BCryptCloseAlgorithmProvider(provider, 0), 0);
    }

    #[test]
    fn aes_ecb_accepts_archive_key_setup_and_in_place_encryption() {
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut provider = 0;
        let mut key = 0;
        let mut data = [0u8; 16];
        let mut written = 0;
        let secret = [0u8; 16];
        let mode = wide("ChainingModeECB");
        unsafe {
            assert_eq!(
                BCryptOpenAlgorithmProvider(
                    &mut provider,
                    wide("AES").as_ptr(),
                    std::ptr::null(),
                    0
                ),
                0
            );
            let mut key_lengths = [0u32; 3];
            assert_eq!(
                BCryptGetProperty(
                    provider,
                    wide("KeyLengths").as_ptr(),
                    key_lengths.as_mut_ptr().cast(),
                    12,
                    &mut written,
                    0
                ),
                0
            );
            assert_eq!((written, key_lengths), (12, [128, 256, 64]));
            assert_eq!(
                BCryptSetProperty(
                    provider,
                    wide("ChainingMode").as_ptr(),
                    mode.as_ptr().cast(),
                    (mode.len() * 2) as u32,
                    0
                ),
                0
            );
            assert_eq!(
                BCryptGenerateSymmetricKey(
                    provider,
                    &mut key,
                    std::ptr::null_mut(),
                    0,
                    secret.as_ptr(),
                    16,
                    0
                ),
                0
            );
            assert_eq!(
                BCryptEncrypt(
                    key,
                    data.as_ptr(),
                    16,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    0,
                    data.as_mut_ptr(),
                    16,
                    &mut written,
                    0
                ),
                0
            );
        }
        assert_eq!(written, 16);
        assert_eq!(
            data,
            [
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e
            ]
        );
        assert_eq!(BCryptCloseAlgorithmProvider(key, 0), INVALID_HANDLE);
        assert_eq!(BCryptDestroyKey(key), 0);
        assert_eq!(BCryptCloseAlgorithmProvider(provider, 0), 0);
    }

    #[test]
    fn pbkdf2_matches_sha1_and_sha256_vectors_across_blocks() {
        let cases: &[(usize, &[u8])] = &[
            (
                0xa1,
                &[
                    0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce,
                    0x1d, 0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57, 0xca, 0xe9, 0x31, 0x36, 0x26,
                ],
            ),
            (
                0xb1,
                &[
                    0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28,
                    0xf0, 0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2,
                    0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43, 0x83, 0x06, 0x51, 0xaf, 0xcb, 0x5c, 0x86,
                    0x2f,
                ],
            ),
        ];
        let name: Vec<_> = "SHA1".encode_utf16().chain([0]).collect();
        let mut sha1 = 0;
        assert_eq!(
            unsafe {
                BCryptOpenAlgorithmProvider(&mut sha1, name.as_ptr(), std::ptr::null(), HMAC_FLAG)
            },
            0
        );
        for &(provider, expected) in cases {
            let provider = if provider == 0xa1 { sha1 } else { provider };
            let mut output = vec![0; expected.len()];
            assert_eq!(
                unsafe {
                    BCryptDeriveKeyPBKDF2(
                        provider,
                        b"password".as_ptr(),
                        8,
                        b"salt".as_ptr(),
                        4,
                        2,
                        output.as_mut_ptr(),
                        output.len() as u32,
                        0,
                    )
                },
                0
            );
            assert_eq!(output, expected);
        }
        assert_eq!(BCryptCloseAlgorithmProvider(sha1, 0), 0);
    }

    #[test]
    fn random_provider_supports_system_and_owned_handles() {
        let mut bytes = [0; 32];
        assert_eq!(unsafe { BCryptGenRandom(0, bytes.as_mut_ptr(), 32, 2) }, 0);
        assert_ne!(bytes, [0; 32]);
        let name: Vec<_> = "RNG".encode_utf16().chain([0]).collect();
        let mut provider = 0;
        assert_eq!(
            unsafe {
                BCryptOpenAlgorithmProvider(&mut provider, name.as_ptr(), std::ptr::null(), 0)
            },
            0
        );
        assert_eq!(
            unsafe { BCryptGenRandom(provider, bytes.as_mut_ptr(), 32, 0) },
            0
        );
        assert_eq!(
            unsafe { BCryptGenRandom(provider, bytes.as_mut_ptr(), 32, 2) },
            INVALID_PARAMETER
        );
        assert_eq!(BCryptCloseAlgorithmProvider(provider, 0), 0);
        assert_eq!(
            unsafe { BCryptGenRandom(provider, bytes.as_mut_ptr(), 32, 0) },
            INVALID_HANDLE
        );
        assert_eq!(
            unsafe { BCryptGenRandom(0x81, bytes.as_mut_ptr(), 32, 0) },
            0
        );
    }

    use std::ptr::{null, null_mut};

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        let algorithm = [83, 72, 65, 50, 53, 54, 0];
        let key = [0x0b; 20];
        let mut provider = 0;
        let mut hash = 0;
        let mut output = [0; 32];
        unsafe {
            assert_eq!(
                BCryptOpenAlgorithmProvider(&mut provider, algorithm.as_ptr(), null(), HMAC_FLAG),
                0
            );
            assert_eq!(
                BCryptCreateHash(provider, &mut hash, null_mut(), 0, key.as_ptr(), 20, 0),
                0
            );
            assert_eq!(BCryptHashData(hash, b"Hi ".as_ptr(), 3, 0), 0);
            assert_eq!(BCryptHashData(hash, b"There".as_ptr(), 5, 0), 0);
            assert_eq!(BCryptFinishHash(hash, output.as_mut_ptr(), 32, 0), 0);
            assert_ne!(BCryptFinishHash(hash, output.as_mut_ptr(), 32, 0), 0);
        }
        let digest: String = output.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            digest,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(BCryptDestroyHash(hash), 0);
        assert_eq!(BCryptCloseAlgorithmProvider(provider, 0), 0);
    }
}
