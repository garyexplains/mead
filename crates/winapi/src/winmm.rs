//! WinMM audio device discovery on Linux.

/// Mead currently exposes zero WinMM output devices.
pub extern "win64" fn waveOutGetNumDevs() -> u32 {
    0
}

/// Tell clients that no device is available so they can fall back to silent audio.
pub unsafe extern "win64" fn waveOutOpen(
    handle: *mut usize,
    _device: u32,
    _format: *const u8,
    _callback: usize,
    _instance: usize,
    _flags: u32,
) -> u32 {
    if !handle.is_null() {
        unsafe { handle.write_unaligned(0) };
    }
    6 // MMSYSERR_NODRIVER
}
