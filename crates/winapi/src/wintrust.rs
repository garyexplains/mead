//! Trust-provider status for Linux guests.

pub extern "win64" fn WinVerifyTrust(_window: usize, _action_id: *const u8, _data: *mut u8) -> i32 {
    // TRUST_E_PROVIDER_UNKNOWN. Zero would incorrectly assert verification.
    0x800b_0001u32 as i32
}
