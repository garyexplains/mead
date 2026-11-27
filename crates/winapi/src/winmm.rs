//! WinMM audio device discovery on Linux.

pub extern "win64" fn timeGetTime() -> u32 {
    unsafe { crate::host::GetTickCount() }
}

// Linux guest timers already accept millisecond deadlines.
pub extern "win64" fn timeBeginPeriod(period: u32) -> u32 {
    if (1..=65535).contains(&period) { 0 } else { 97 }
}

pub extern "win64" fn timeEndPeriod(period: u32) -> u32 {
    timeBeginPeriod(period)
}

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

#[cfg(target_os = "linux")]
#[path = "winmm/timers.rs"]
mod timers;

#[cfg(target_os = "linux")]
pub use timers::{timeKillEvent, timeSetEvent};

#[cfg(target_os = "linux")]
pub(crate) mod playsound;
#[cfg(target_os = "linux")]
pub use playsound::PlaySoundW;
