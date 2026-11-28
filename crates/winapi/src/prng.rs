//! `ProcessPrng` — host entropy for the guest's random needs.
//!
//! Rust standard library resolves `ProcessPrng` inside the OS-provided
//! `bcryptprimitives.dll` and calls it for `HashMap` seeds and OS random.
//! Linux uses the kernel random source. Other hosts retain the existing seed fallback.

#[cfg(not(target_os = "linux"))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
pub(crate) unsafe fn system_random(mut buffer: *mut u8, mut length: usize) -> bool {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn getrandom(buffer: *mut c_void, length: usize, flags: u32) -> isize;
    }

    if buffer.is_null() {
        return false;
    }
    while length != 0 {
        let count = unsafe { getrandom(buffer.cast(), length, 0) };
        if count <= 0 {
            if count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        buffer = unsafe { buffer.add(count as usize) };
        length -= count as usize;
    }
    true
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SystemFunction036(buffer: *mut u8, length: u32) -> u8 {
    u8::from(unsafe { system_random(buffer, length as usize) })
}

#[cfg(target_os = "linux")]
mod cryptoapi {
    use std::collections::HashSet;
    use std::sync::{LazyLock, Mutex, atomic::{AtomicUsize, Ordering}};

    static CONTEXTS: LazyLock<Mutex<HashSet<usize>>> = LazyLock::new(Default::default);
    static NEXT_CONTEXT: AtomicUsize = AtomicUsize::new(0x6700_0000);

    fn fail(error: u32) -> i32 {
        mead_rt::set_guest_last_error(error);
        0
    }

    pub unsafe extern "win64" fn CryptAcquireContextA(
        output: *mut usize, container: *const u8, provider: *const u8, kind: u32, flags: u32,
    ) -> i32 {
        let container = unsafe { crate::storage::ansi_path(container) };
        let provider = unsafe { crate::storage::ansi_path(provider) };
        unsafe {
            CryptAcquireContextW(
                output,
                container.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()),
                provider.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()),
                kind,
                flags,
            )
        }
    }

    pub unsafe extern "win64" fn CryptAcquireContextW(
        output: *mut usize, container: *const u16, provider: *const u16, kind: u32, flags: u32,
    ) -> i32 {
        const VERIFY_CONTEXT: u32 = 0xf000_0000;
        const SILENT: u32 = 0x40;
        if output.is_null() {
            return fail(87);
        }
        let access = flags & !SILENT;
        if !matches!(access, 0 | VERIFY_CONTEXT) {
            return fail(0x8009_0009); // NTE_BAD_FLAGS
        }
        if unsafe { mead_rt::wide_to_string(container) }.is_some_and(|name| !name.is_empty()) {
            return fail(0x8009_0016); // NTE_BAD_KEYSET
        }
        let providers: &[&str] = match kind {
            1 => &[
                "Microsoft Base Cryptographic Provider v1.0",
                "Microsoft Enhanced Cryptographic Provider v1.0",
                "Microsoft Strong Cryptographic Provider",
            ],
            24 => &["Microsoft Enhanced RSA and AES Cryptographic Provider"],
            0 | 1000.. => return fail(0x8009_0014), // NTE_BAD_PROV_TYPE
            _ => return fail(0x8009_0017), // NTE_PROV_TYPE_NOT_DEF
        };
        if let Some(name) = unsafe { mead_rt::wide_to_string(provider) } {
            if !name.is_empty() && !providers.iter().any(|provider| provider.eq_ignore_ascii_case(&name)) {
                return fail(0x8009_0017);
            }
        }

        let handle = NEXT_CONTEXT.fetch_add(1, Ordering::Relaxed);
        CONTEXTS.lock().unwrap().insert(handle);
        unsafe { output.write_unaligned(handle) };
        1
    }

    pub unsafe extern "win64" fn CryptGenRandom(
        context: usize, length: u32, output: *mut u8,
    ) -> i32 {
        if !CONTEXTS.lock().unwrap().contains(&context) {
            return fail(0x8009_0001); // NTE_BAD_UID
        }
        if length == 0 {
            return 1;
        }
        if output.is_null() {
            return fail(87);
        }
        if unsafe { super::system_random(output, length as usize) } {
            1
        } else {
            fail(0x8009_0020) // NTE_FAIL
        }
    }

    pub extern "win64" fn CryptReleaseContext(context: usize, flags: u32) -> i32 {
        if flags != 0 {
            return fail(0x8009_0009);
        }
        if CONTEXTS.lock().unwrap().remove(&context) {
            1
        } else {
            fail(0x8009_0001)
        }
    }
}

#[cfg(target_os = "linux")]
pub use cryptoapi::{CryptAcquireContextA, CryptAcquireContextW, CryptGenRandom, CryptReleaseContext};

/// `ProcessPrng(buffer, bytes)` — fill with host-produced randomness.
///
/// Return convention: nonzero on success (the guest checks `!= 0`).
#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ProcessPrng(buffer: *mut u8, bytes: usize) -> i32 {
    i32::from(bytes == 0 || unsafe { system_random(buffer, bytes) })
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn ProcessPrng(buffer: *mut u8, bytes: usize) -> i32 {
    if buffer.is_null() {
        return 0;
    }
    let mut state = seed();
    for index in 0..bytes {
        state = next(&mut state);
        buffer.add(index).write(state as u8);
    }
    1
}

/// Seed from wall clock, a counter and address-space layout.
#[cfg(not(target_os = "linux"))]
fn seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0);
    let layout = &nanos as *const u64 as u64;
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    nanos ^ layout.rotate_left(17) ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// One xorshift64* step.
#[cfg(not(target_os = "linux"))]
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn cryptoapi_default_context_generates_entropy_and_can_be_released() {
        let mut context = 0;
        let mut bytes = [0u8; 64];
        unsafe {
            assert_eq!(CryptAcquireContextW(
                &mut context, std::ptr::null(), std::ptr::null(), 1, 0,
            ), 1);
            assert_ne!(context, 0);
            assert_eq!(CryptGenRandom(context, bytes.len() as u32, bytes.as_mut_ptr()), 1);
            assert!(bytes.iter().any(|&byte| byte != 0));
            assert_eq!(CryptReleaseContext(context, 0), 1);
            assert_eq!(CryptGenRandom(context, bytes.len() as u32, bytes.as_mut_ptr()), 0);
            assert_eq!(mead_rt::guest_last_error(), 0x8009_0001);
        }
    }

    #[test]
    fn fills_differently_between_calls() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        unsafe {
            assert_eq!(ProcessPrng(first.as_mut_ptr(), 32), 1);
            assert_eq!(ProcessPrng(second.as_mut_ptr(), 32), 1);
        }
        assert_ne!(first, second);
    }

    #[test]
    fn zero_length_is_success_on_a_real_buffer() {
        let mut storage = [0u8; 4];
        unsafe {
            assert_eq!(ProcessPrng(storage.as_mut_ptr(), 0), 1);
        }
        assert_eq!(storage, [0, 0, 0, 0]);
    }

    #[test]
    fn null_buffer_fails() {
        unsafe {
            assert_eq!(ProcessPrng(std::ptr::null_mut(), 8), 0);
        }
    }
}
