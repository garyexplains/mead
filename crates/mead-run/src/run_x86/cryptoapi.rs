//! CryptoAPI verification contexts and SHA-1 hashes for PE32 callers.

use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

#[derive(Default)]
struct Crypto {
    next: u32,
    providers: HashSet<u32>,
    hashes: HashMap<u32, Hash>,
}

struct Hash {
    provider: u32,
    state: Sha1,
    digest: Option<[u8; 20]>,
}

static CRYPTO: LazyLock<Mutex<Crypto>> = LazyLock::new(|| {
    Mutex::new(Crypto {
        next: 0x5300_0000,
        ..Crypto::default()
    })
});

pub unsafe fn dispatch(name: &str, a: &[u32]) -> Option<(u32, u32)> {
    const BAD_PROVIDER: u32 = 0x8009_0015;
    const BAD_HASH: u32 = 0x8009_0002;
    const BAD_ALGORITHM: u32 = 0x8009_0008;
    const BAD_STATE: u32 = 0x8009_000c;

    let fail = |count, status| {
        mead_rt::set_guest_last_error(status);
        Some((count, 0))
    };
    let mut crypto = CRYPTO.lock().unwrap();
    let count = match name {
        "CryptAcquireContextW" => {
            const VERIFY_CONTEXT: u32 = 0xf000_0000;
            if a[0] == 0 || a[1] != 0 || a[4] & VERIFY_CONTEXT != VERIFY_CONTEXT {
                return fail(5, 87);
            }
            if !matches!(a[3], 1 | 24) {
                return fail(5, BAD_PROVIDER);
            }
            let handle = crypto.next;
            crypto.next += 1;
            crypto.providers.insert(handle);
            unsafe { (a[0] as *mut u32).write_unaligned(handle) };
            5
        }
        "CryptReleaseContext" => {
            if a[1] != 0 {
                return fail(2, 87);
            }
            if !crypto.providers.remove(&a[0]) {
                return fail(2, BAD_PROVIDER);
            }
            crypto.hashes.retain(|_, hash| hash.provider != a[0]);
            2
        }
        "CryptCreateHash" => {
            if !crypto.providers.contains(&a[0]) {
                return fail(5, BAD_PROVIDER);
            }
            if a[1] != 0x8004 {
                return fail(5, BAD_ALGORITHM);
            } // CALG_SHA1
            if a[2] != 0 || a[3] != 0 || a[4] == 0 {
                return fail(5, 87);
            }
            let handle = crypto.next;
            crypto.next += 1;
            crypto.hashes.insert(
                handle,
                Hash {
                    provider: a[0],
                    state: Sha1::new(),
                    digest: None,
                },
            );
            unsafe { (a[4] as *mut u32).write_unaligned(handle) };
            5
        }
        "CryptHashData" => {
            let Some(hash) = crypto.hashes.get_mut(&a[0]) else {
                return fail(4, BAD_HASH);
            };
            if hash.digest.is_some() {
                return fail(4, BAD_STATE);
            }
            if a[3] != 0 || (a[1] == 0 && a[2] != 0) {
                return fail(4, 87);
            }
            if a[2] != 0 {
                hash.state.update(unsafe {
                    std::slice::from_raw_parts(a[1] as *const u8, a[2] as usize)
                });
            }
            4
        }
        "CryptGetHashParam" => {
            let Some(hash) = crypto.hashes.get_mut(&a[0]) else {
                return fail(5, BAD_HASH);
            };
            if a[3] == 0 || a[4] != 0 {
                return fail(5, 87);
            }
            let size_value = 20u32.to_le_bytes();
            let algorithm = 0x8004u32.to_le_bytes();
            let bytes = match a[1] {
                1 => &algorithm[..], // HP_ALGID
                2 => &hash
                    .digest
                    .get_or_insert_with(|| hash.state.clone().finalize().into())[..],
                4 => &size_value[..], // HP_HASHSIZE
                _ => return fail(5, 87),
            };
            let length = a[3] as *mut u32;
            let capacity = unsafe { length.read_unaligned() } as usize;
            unsafe { length.write_unaligned(bytes.len() as u32) };
            if a[2] != 0 {
                if capacity < bytes.len() {
                    return fail(5, 234);
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), a[2] as *mut u8, bytes.len())
                };
            }
            5
        }
        "CryptDestroyHash" => {
            if crypto.hashes.remove(&a[0]).is_none() {
                return fail(1, BAD_HASH);
            }
            1
        }
        _ => return None,
    };
    Some((count, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_payload_through_pe32_cryptoapi() {
        let mut memory = mead_host::linux::ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let base = memory.base() as u32;
        let ptr = memory.as_mut_ptr();
        unsafe {
            assert_eq!(
                dispatch("CryptAcquireContextW", &[base, 0, 0, 1, 0xf000_0000]),
                Some((5, 1))
            );
            let provider = ptr.cast::<u32>().read();
            assert_eq!(
                dispatch("CryptCreateHash", &[provider, 0x8004, 0, 0, base + 4]),
                Some((5, 1))
            );
            let hash = ptr.add(4).cast::<u32>().read();
            std::ptr::copy_nonoverlapping(b"abc".as_ptr(), ptr.add(64), 3);
            assert_eq!(
                dispatch("CryptHashData", &[hash, base + 64, 3, 0]),
                Some((4, 1))
            );
            ptr.add(8).cast::<u32>().write(20);
            assert_eq!(
                dispatch("CryptGetHashParam", &[hash, 2, base + 32, base + 8, 0]),
                Some((5, 1))
            );
            assert_eq!(
                std::slice::from_raw_parts(ptr.add(32), 20),
                &[
                    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78,
                    0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
                ]
            );
            assert_eq!(dispatch("CryptDestroyHash", &[hash]), Some((1, 1)));
            assert_eq!(
                dispatch("CryptReleaseContext", &[provider, 0]),
                Some((2, 1))
            );
        }
    }
}
