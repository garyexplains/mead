//! DOS header (`IMAGE_DOS_HEADER`).

use crate::error::{Error, Result};
use crate::util::{u16_at, u32_at};

/// `MZ`.
pub const DOS_MAGIC: u16 = 0x5A4D;

/// Byte offset of the `e_lfanew` field within the DOS header.
pub const E_LFANEW_OFFSET: usize = 0x3C;

/// The parts of the DOS header that matter to us; everything else is DOS-era
/// dead weight that PE images never populate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DosHeader {
    /// Always [`DOS_MAGIC`] for a successfully parsed header.
    pub magic: u16,
    /// File offset of the PE signature / COFF header.
    pub pe_header_offset: u32,
}

impl DosHeader {
    /// Parse the DOS header from the head of `data`.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 0x40 {
            return Err(Error::OutOfBounds {
                offset: 0x40,
                len: data.len(),
                context: "DOS header",
            });
        }
        let magic = u16_at(data, 0, "DOS magic")?;
        if magic != DOS_MAGIC {
            return Err(Error::BadDosMagic(magic));
        }
        let pe_header_offset = u32_at(data, E_LFANEW_OFFSET, "e_lfanew")?;
        Ok(Self {
            magic,
            pe_header_offset,
        })
    }
}
