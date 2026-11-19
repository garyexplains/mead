//! Base-relocation table (`.reloc`).
//!
//! When the loader can't honor `ImageBase` it walks these blocks and patches
//! absolute addresses. On x64, `HIGHLOW` (32-bit absolute) and `DIR64`
//! (64-bit absolute) are the only real workhorses; `ABSOLUTE` entries are padding.

use crate::data_dir::Entry;
use crate::error::Result;
use crate::image::Image;
use crate::util::u16_at;

/// Safety guards for malformed/hostile images.
const MAX_RELOCATION_BLOCKS: usize = 1 << 20;

/// The relocation types that matter on x64 (plus padding and a raw fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationType {
    /// 0: padding, skip.
    Absolute,
    /// 3: `IMAGE_REL_BASED_HIGHLOW` — patch a 32-bit absolute address (PE32).
    HighLow,
    /// 10: `IMAGE_REL_BASED_DIR64` — patch a 64-bit absolute address (PE32+).
    Dir64,
    /// Anything else (HIGH, LOW, HIGHADJUST, ARM/ARM64/RISC-V types…).
    Other(u8),
}

impl RelocationType {
    /// Decode the 4-bit type field of a relocation entry.
    pub fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Absolute,
            3 => Self::HighLow,
            10 => Self::Dir64,
            other => Self::Other(other),
        }
    }
}

/// One relocation, resolved to its target RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationEntry {
    /// RVA of the address to patch (`page_rva + 12-bit offset`).
    pub rva: u32,
    /// How to patch.
    pub typ: RelocationType,
}

/// One `.reloc` block: relocations for one 4 KiB page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationBlock {
    /// RVA of the page the entries apply to.
    pub page_rva: u32,
    /// Entries within the block (padding `Absolute` entries included).
    pub entries: Vec<RelocationEntry>,
}

/// Parse the base-relocation directory of `img`, if present.
pub fn parse(img: &Image<'_>, dir: Entry) -> Result<Vec<RelocationBlock>> {
    let mut out = Vec::new();
    let mut block_off = img.rva_to_offset(dir.rva)?;
    let end = block_off + dir.size as usize;

    for _block in 0..MAX_RELOCATION_BLOCKS {
        if block_off + 8 > end || block_off + 8 > img.data.len() {
            break;
        }
        let page_rva = crate::util::u32_at(img.data, block_off, "reloc block VirtualAddress")?;
        let block_size = crate::util::u32_at(img.data, block_off + 4, "reloc block SizeOfBlock")?;
        if block_size < 8 {
            break; // nothing to do; also our terminator when SizeOfBlock is 0
        }
        let entry_count = (block_size as usize - 8) / 2;

        let mut entries = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let entry_off = block_off + 8 + i * 2;
            if entry_off + 2 > end {
                break;
            }
            let packed = u16_at(img.data, entry_off, "reloc entry")?;
            let typ = RelocationType::from_raw((packed >> 12) as u8);
            let offset = packed & 0x0FFF;
            entries.push(RelocationEntry {
                rva: page_rva + offset as u32,
                typ,
            });
        }

        out.push(RelocationBlock { page_rva, entries });
        block_off += block_size as usize;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::RelocationType;

    #[test]
    fn decodes_windows_base_relocation_numbers() {
        assert_eq!(RelocationType::from_raw(0), RelocationType::Absolute);
        assert_eq!(RelocationType::from_raw(3), RelocationType::HighLow);
        assert_eq!(RelocationType::from_raw(10), RelocationType::Dir64);
        assert_eq!(RelocationType::from_raw(11), RelocationType::Other(11));
    }
}
