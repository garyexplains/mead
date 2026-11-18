//! Delay-load import table (`IMAGE_DELAYLOAD_DESCRIPTOR` chain, usually in `.didat`).
//!
//! Delay imports resolve on first use at runtime via `ResolveDelayLoadedAPI`.
//! The loader must pre-resolve them the same way as static imports — the
//! `grAttrs` bit 0 (`dlattrRva`) decides whether descriptor fields are RVAs
//! (modern, PE32+ linkers) or absolute VAs (legacy linkers).

use crate::data_dir::Entry;
use crate::error::Result;
use crate::image::Image;
use crate::imports::Symbol;
use crate::util::{cstr_at, u16_at, u32_at, u64_at};

/// `dlattrRva`: descriptor fields are RVAs rather than VAs.
const GR_ATTRS_RVA_MODE: u32 = 0x1;

/// Safety guards for malformed/hostile images.
const MAX_DELAY_LIBRARIES: usize = 1024;
const MAX_SYMBOLS_PER_LIBRARY: usize = 65536;

/// One delay-loaded library and the symbols it must provide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayImportLibrary {
    /// DLL name exactly as written in the delay directory.
    pub dll_name: String,
    /// Symbols that must resolve at first use.
    pub imports: Vec<Symbol>,
    /// RVA of this delay-imported library's Import Address Table (`pIAT`).
    pub iat_rva: u32,
}

/// Parse the delay-import directory of `img`, if present.
pub fn parse(img: &Image<'_>, dir: Entry) -> Result<Vec<DelayImportLibrary>> {
    let thunk_width = if img.optional.is_pe32plus { 8 } else { 4 };
    let ordinal_flag: u64 = if img.optional.is_pe32plus {
        1 << 63
    } else {
        1 << 31
    };

    let mut out = Vec::new();
    let mut desc_off = img.rva_to_offset(dir.rva)?;

    for _descriptor in 0..MAX_DELAY_LIBRARIES {
        let gr_attrs = u32_at(img.data, desc_off, "ImgDelayDescr grAttrs")?;
        let name_field = u32_at(img.data, desc_off + 4, "ImgDelayDescr szName")?;
        let iat_rva = u32_at(img.data, desc_off + 12, "ImgDelayDescr pIAT")?;
        let int_rva = u32_at(img.data, desc_off + 16, "ImgDelayDescr pINT")?;
        if gr_attrs == 0 && name_field == 0 && iat_rva == 0 && int_rva == 0 {
            break; // all-zero terminator
        }

        let rva_mode = gr_attrs & GR_ATTRS_RVA_MODE != 0;
        let to_rva = |field: u32| -> Result<u32> {
            if rva_mode {
                Ok(field)
            } else {
                // Legacy mode: fields are absolute VAs within the low 4 GiB.
                let va = field as u64;
                if va < img.optional.image_base {
                    return Err(crate::error::Error::UnmappedVa(va));
                }
                Ok((va - img.optional.image_base) as u32)
            }
        };

        let name_off = img.rva_to_offset(to_rva(name_field)?)?;
        let dll_name = cstr_at(img.data, name_off, "delay-import DLL name")?;

        let iat_rva = to_rva(iat_rva)?;
        let table_rva = if int_rva != 0 {
            to_rva(int_rva)?
        } else {
            iat_rva
        };
        let mut thunk_off = img.rva_to_offset(table_rva)?;

        let mut imports = Vec::new();
        for _symbol in 0..MAX_SYMBOLS_PER_LIBRARY {
            let thunk = if thunk_width == 8 {
                u64_at(img.data, thunk_off, "delay-import thunk")?
            } else {
                u32_at(img.data, thunk_off, "delay-import thunk")? as u64
            };
            if thunk == 0 {
                break; // end of thunk array
            }
            if thunk & ordinal_flag != 0 {
                imports.push(Symbol::Ordinal((thunk & 0xFFFF) as u16));
            } else {
                let hint_rva = to_rva((thunk & 0xFFFF_FFFF) as u32)?;
                let hint_name_off = img.rva_to_offset(hint_rva)?;
                let hint = u16_at(img.data, hint_name_off, "delay-import hint")?;
                let name = cstr_at(img.data, hint_name_off + 2, "delay-import symbol name")?;
                imports.push(Symbol::Name { hint, name });
            }
            thunk_off += thunk_width;
        }

        out.push(DelayImportLibrary {
            dll_name,
            imports,
            iat_rva,
        });
        desc_off += 32;
    }

    Ok(out)
}
