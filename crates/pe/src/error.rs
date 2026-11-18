//! Error type for the mead PE parser.

use core::fmt;

/// Parse / query error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Access to `offset` bytes would exceed the `len`-byte buffer.
    OutOfBounds {
        /// Offset that was accessed.
        offset: usize,
        /// Total buffer length.
        len: usize,
        /// What was being read, for diagnostics.
        context: &'static str,
    },
    /// The DOS header magic (`MZ`) did not match.
    BadDosMagic(u16),
    /// The PE signature (`PE\0\0`) did not match.
    BadPeSignature(u32),
    /// The optional-header magic was neither `0x10b` (PE32) nor `0x20b` (PE32+).
    UnsupportedOptionalMagic(u16),
    /// An RVA has no file backing (outside headers, unmapped, or zero-fill).
    UnmappedRva(u32),
    /// A VA lies below the image base (or wraps when rebased).
    UnmappedVa(u64),
    /// The image is structurally inconsistent in a way the parser refuses to guess at.
    Malformed(&'static str),
    /// A parse loop hit its safety guard — the image is either malformed or hostile.
    LoopGuard(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds {
                offset,
                len,
                context,
            } => {
                write!(f, "read of `{context}` at offset {offset} is out of bounds (buffer is {len} bytes)")
            }
            Self::BadDosMagic(m) => write!(f, "bad DOS magic 0x{m:04X} (expected 0x5A4D `MZ`)"),
            Self::BadPeSignature(s) => write!(
                f,
                "bad PE signature 0x{s:08X} (expected 0x00004550 `PE\\0\\0`)"
            ),
            Self::UnsupportedOptionalMagic(m) => write!(
                f,
                "unsupported optional-header magic 0x{m:04X} (expected 0x10B PE32 or 0x20B PE32+)"
            ),
            Self::UnmappedRva(rva) => write!(
                f,
                "RVA 0x{rva:X} has no file backing (zero-fill or unmapped)"
            ),
            Self::UnmappedVa(va) => write!(f, "VA 0x{va:X} is below the image base"),
            Self::Malformed(what) => write!(f, "malformed PE image: {what}"),
            Self::LoopGuard(what) => write!(f, "parse loop guard tripped: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;
