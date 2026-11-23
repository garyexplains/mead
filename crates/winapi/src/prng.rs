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
