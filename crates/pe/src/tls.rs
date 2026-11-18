//! TLS directory (`IMAGE_TLS_DIRECTORY`).
//!
//! Rust/MSVC code registers per-thread callbacks here; the loader must run
//! them on every thread it creates *before* the entry point. `softoxide-calculator.exe`
//! is the one image in our corpus that carries this directory.

use crate::data_dir::Entry;
use crate::error::Result;
use crate::image::Image;
use crate::util::{u32_at, u64_at};

/// Safety guard for malformed/hostile images.
const MAX_TLS_CALLBACKS: usize = 4096;

/// TLS directory, normalized across PE32 / PE32+.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsDirectory {
    /// VA of the initialized TLS template data.
    pub raw_data_start_va: u64,
    /// End VA of the template data.
    pub raw_data_end_va: u64,
    /// VA of the TLS index slot the loader fills in.
    pub index_va: u64,
    /// VA of the NUL-terminated array of callback function VAs.
    pub callbacks_va: u64,
    /// Bytes of zero-fill after the template.
    pub size_of_zero_fill: u32,
    /// Reserved characteristics field.
    pub characteristics: u32,
    /// Callback functions, as RVAs (order is registration order).
    pub callback_rvas: Vec<u32>,
}

impl TlsDirectory {
    /// Parse the TLS directory of `img`, if present.
    pub fn parse(img: &Image<'_>, dir: Entry) -> Result<Self> {
        let off = img.rva_to_offset(dir.rva)?;
        let width = if img.optional.is_pe32plus { 8 } else { 4 };
        let read_ptr = |slot: usize| -> Result<u64> {
            if width == 8 {
                u64_at(img.data, slot, "TLS directory pointer field")
            } else {
                u32_at(img.data, slot, "TLS directory pointer field").map(|v| v as u64)
            }
        };

        let raw_data_start_va = read_ptr(off)?;
        let raw_data_end_va = read_ptr(off + width)?;
        let index_va = read_ptr(off + width * 2)?;
        let callbacks_va = read_ptr(off + width * 3)?;
        let size_of_zero_fill = u32_at(img.data, off + width * 4, "TLS SizeOfZeroFill")?;
        let characteristics = u32_at(img.data, off + width * 4 + 4, "TLS Characteristics")?;

        // The callback array holds VAs; translate each to an RVA.
        let mut callback_rvas = Vec::new();
        if callbacks_va != 0 {
            let list_rva = (callbacks_va - img.optional.image_base) as u32;
            let mut slot_off = img.rva_to_offset(list_rva)?;
            for _callback in 0..MAX_TLS_CALLBACKS {
                let va = read_ptr(slot_off)?;
                if va == 0 {
                    break;
                }
                if va < img.optional.image_base {
                    return Err(crate::error::Error::UnmappedVa(va));
                }
                callback_rvas.push((va - img.optional.image_base) as u32);
                slot_off += width;
            }
        }

        Ok(Self {
            raw_data_start_va,
            raw_data_end_va,
            index_va,
            callbacks_va,
            size_of_zero_fill,
            characteristics,
            callback_rvas,
        })
    }
}
