//! Bounds-checked little-endian scalar readers.

use crate::error::{Error, Result};

/// Read a little-endian `u16` at `off`, with a diagnostic context on failure.
pub(crate) fn u16_at(data: &[u8], off: usize, context: &'static str) -> Result<u16> {
    let end = off.checked_add(2).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    let src = data.get(off..end).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    Ok(u16::from_le_bytes([src[0], src[1]]))
}

/// Read a little-endian `u32` at `off`, with a diagnostic context on failure.
pub(crate) fn u32_at(data: &[u8], off: usize, context: &'static str) -> Result<u32> {
    let end = off.checked_add(4).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    let src = data.get(off..end).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    Ok(u32::from_le_bytes([src[0], src[1], src[2], src[3]]))
}

/// Read a little-endian `u64` at `off`, with a diagnostic context on failure.
pub(crate) fn u64_at(data: &[u8], off: usize, context: &'static str) -> Result<u64> {
    let end = off.checked_add(8).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    let src = data.get(off..end).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    Ok(u64::from_le_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
    ]))
}

/// Read a NUL-terminated ASCII-ish string at `off`.
///
/// Non-ASCII bytes are replaced with `U+FFFD`; a hard cap of 32 KiB guards
/// against unterminated strings in malformed images.
pub(crate) fn cstr_at(data: &[u8], off: usize, context: &'static str) -> Result<String> {
    let start = data.get(off..).ok_or(Error::OutOfBounds {
        offset: off,
        len: data.len(),
        context,
    })?;
    let mut out = Vec::new();
    for &byte in start.iter().take(32 * 1024) {
        if byte == 0 {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(byte);
    }
    Err(Error::Malformed("unterminated string (missing NUL)"))
}
