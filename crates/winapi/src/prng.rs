//! `ProcessPrng` — host entropy for the guest's random needs.
//!
//! Rust standard library resolves `ProcessPrng` inside the OS-provided
//! `bcryptprimitives.dll` and calls it for `HashMap` seeds and OS random. With
//! no real backend yet, mead mixes host wall time and address-space layout
//! into a fast xorshift stream. This is honest entropy for seeding, not a
//! cryptographic generator; a proper backend can call each host OS's
//! `getrandom`/`BCryptGenRandom` later.

use std::time::{SystemTime, UNIX_EPOCH};

/// `ProcessPrng(buffer, bytes)` — fill with host-produced randomness.
///
/// Return convention: nonzero on success (the guest checks `!= 0`).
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
