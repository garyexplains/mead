//! Linux CNG SHA-256 providers and incremental hashes.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

const INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const BUFFER_TOO_SMALL: i32 = 0xc000_0023u32 as i32;
const NOT_SUPPORTED: i32 = 0xc000_00bbu32 as i32;
const HMAC_FLAG: u32 = 8;
const HASH_LENGTH: u32 = 32;
const OBJECT_LENGTH: u32 = 256;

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

enum Hash {
    Plain(Sha256),
    Keyed(Hmac<Sha256>),
}

enum Object {
    Provider { keyed: bool },
    Hash(Option<Hash>),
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

    fn remove(&mut self, handle: usize, is_hash: bool) -> i32 {
        match self.objects.get(&handle) {
            Some(object) if matches!(object, Object::Hash(_)) == is_hash => {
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
    if name != "SHA256"
        || flags & !HMAC_FLAG != 0
        || implementation.is_some_and(|name| name != "Microsoft Primitive Provider")
    {
        return NOT_SUPPORTED;
    }
    let handle = HANDLES.lock().unwrap().insert(Object::Provider {
        keyed: flags == HMAC_FLAG,
    });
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
    let value = match name.as_str() {
        "ObjectLength" if matches!(object, Object::Provider { .. }) => OBJECT_LENGTH,
        "HashDigestLength" => HASH_LENGTH,
        "HashBlockLength" => 64,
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
    if output.is_null() || (key.is_null() && key_length != 0) || flags != 0 {
        return INVALID_PARAMETER;
    }
    if !object.is_null() && object_length < OBJECT_LENGTH {
        return BUFFER_TOO_SMALL;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(Object::Provider { keyed }) = handles.objects.get(&provider) else {
        return INVALID_HANDLE;
    };
    let hash = if *keyed {
        let key = if key_length == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(key, key_length as usize) }
        };
        Hash::Keyed(Hmac::new_from_slice(key).expect("HMAC accepts arbitrary key lengths"))
    } else {
        if key_length != 0 {
            return INVALID_PARAMETER;
        }
        Hash::Plain(Sha256::new())
    };
    let handle = handles.insert(Object::Hash(Some(hash)));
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
    let Some(Object::Hash(Some(hash))) = handles.objects.get_mut(&handle) else {
        return INVALID_HANDLE;
    };
    if length != 0 {
        let bytes = unsafe { std::slice::from_raw_parts(input, length as usize) };
        match hash {
            Hash::Plain(hash) => hash.update(bytes),
            Hash::Keyed(hash) => hash.update(bytes),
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
    if output.is_null() || length != HASH_LENGTH || flags != 0 {
        return INVALID_PARAMETER;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(Object::Hash(hash)) = handles.objects.get_mut(&handle) else {
        return INVALID_HANDLE;
    };
    let Some(hash) = hash.take() else {
        return INVALID_PARAMETER;
    };
    let digest = match hash {
        Hash::Plain(hash) => hash.finalize(),
        Hash::Keyed(hash) => hash.finalize().into_bytes(),
    };
    unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), output, digest.len()) };
    0
}

pub extern "win64" fn BCryptDestroyHash(handle: usize) -> i32 {
    HANDLES.lock().unwrap().remove(handle, true)
}

pub extern "win64" fn BCryptCloseAlgorithmProvider(handle: usize, flags: u32) -> i32 {
    if flags != 0 {
        return INVALID_PARAMETER;
    }
    HANDLES.lock().unwrap().remove(handle, false)
}

#[cfg(test)]
mod tests {
    use super::*;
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
