//! Section table (`IMAGE_SECTION_HEADER`).

use crate::error::{Error, Result};
use crate::util::u32_at;

/// One section-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    /// Section name as stored (up to 8 bytes, NUL padding stripped).
    ///
    /// Object files can use `"/nnn"`-style references into a string table;
    /// executables from MSVC never do, so this is stored raw for now.
    pub name: String,
    /// Virtual size (in-memory size; may exceed the raw size for zero-fill).
    pub virtual_size: u32,
    /// First RVA of the section.
    pub virtual_address: u32,
    /// Raw (file) size of the initialized data.
    pub size_of_raw_data: u32,
    /// File offset of the raw data.
    pub pointer_to_raw_data: u32,
    /// `IMAGE_SCN_*` flags.
    pub characteristics: u32,
}

impl SectionHeader {
    /// Byte size of one section-table entry.
    pub const SIZE: usize = 40;

    /// `IMAGE_SCN_CNT_CODE`.
    pub fn is_code(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    /// `IMAGE_SCN_CNT_INITIALIZED_DATA`.
    pub fn is_initialized_data(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }

    /// `IMAGE_SCN_CNT_UNINITIALIZED_DATA` (BSS-style, no file backing).
    pub fn is_uninitialized_data(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }

    /// `IMAGE_SCN_MEM_DISCARDABLE` (headers, `.reloc`, `.pdata` are often discardable).
    pub fn is_discardable(&self) -> bool {
        self.characteristics & 0x0200_0000 != 0
    }

    /// RVA range covered by the section's initialized raw data.
    pub fn raw_rva_range(&self) -> std::ops::Range<u32> {
        self.virtual_address..self.virtual_address + self.size_of_raw_data
    }

    /// Parse one section header at file offset `off`.
    pub fn parse(data: &[u8], off: usize) -> Result<Self> {
        if data.len() < off + 8 {
            return Err(Error::OutOfBounds {
                offset: off,
                len: data.len(),
                context: "section name",
            });
        }
        let raw_name = &data[off..off + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        Ok(Self {
            name,
            virtual_size: u32_at(data, off + 8, "section VirtualSize")?,
            virtual_address: u32_at(data, off + 12, "section VirtualAddress")?,
            size_of_raw_data: u32_at(data, off + 16, "section SizeOfRawData")?,
            pointer_to_raw_data: u32_at(data, off + 20, "section PointerToRawData")?,
            characteristics: u32_at(data, off + 36, "section Characteristics")?,
        })
    }
}
