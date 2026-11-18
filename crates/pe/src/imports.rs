//! Static import table (`IMAGE_IMPORT_DESCRIPTOR` chain).
//!
//! The import table is the runtime's contract: every `Symbol` here is a
//! function or data export some `dll_name` promises to provide at load time.
//! mead's loader will fill the IAT with pointers into its own winapi layer.

use crate::data_dir::Entry;
use crate::error::{Error, Result};
use crate::image::Image;
use crate::util::{cstr_at, u16_at, u32_at, u64_at};

/// Safety guards for malformed/hostile images.
const MAX_IMPORT_LIBRARIES: usize = 4096;
const MAX_SYMBOLS_PER_LIBRARY: usize = 65536;

/// One imported symbol: either by name (with its hint) or by ordinal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Symbol {
    /// Import by name: the hint is a guess at the export-table index, purely an optimization.
    Name { hint: u16, name: String },
    /// Import by bare ordinal.
    Ordinal(u16),
}

impl Symbol {
    /// The import name, if this is a name import.
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Name { name, .. } => Some(name),
            Self::Ordinal(_) => None,
        }
    }

    /// The ordinal, if this is an ordinal import.
    pub fn ordinal(&self) -> Option<u16> {
        match self {
            Self::Name { .. } => None,
            Self::Ordinal(ord) => Some(*ord),
        }
    }
}

/// One imported library and the symbols it must provide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportLibrary {
    /// DLL name exactly as written in the import directory (case preserved;
    /// an image may import both `kernel32.dll` and `KERNEL32.dll`).
    pub dll_name: String,
    /// Symbols that must resolve.
    pub imports: Vec<Symbol>,
    /// RVA of this library's Import Address Table — the slot array the
    /// loader overwrites with resolved function/data pointers. Element *i*
    /// of that array corresponds to `imports[i]`.
    pub iat_rva: u32,
}

/// Parse the static import directory of `img`, if present.
pub fn parse(img: &Image<'_>, dir: Entry) -> Result<Vec<ImportLibrary>> {
    let thunk_width = if img.optional.is_pe32plus { 8 } else { 4 };
    let ordinal_flag: u64 = if img.optional.is_pe32plus {
        1 << 63
    } else {
        1 << 31
    };

    let mut out = Vec::new();
    let mut desc_off = img.rva_to_offset(dir.rva)?;

    for _descriptor in 0..MAX_IMPORT_LIBRARIES {
        let original_first_thunk = u32_at(
            img.data,
            desc_off,
            "IMAGE_IMPORT_DESCRIPTOR OriginalFirstThunk",
        )?;
        let name_rva = u32_at(img.data, desc_off + 12, "IMAGE_IMPORT_DESCRIPTOR Name")?;
        let first_thunk = u32_at(
            img.data,
            desc_off + 16,
            "IMAGE_IMPORT_DESCRIPTOR FirstThunk",
        )?;
        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break; // terminator
        }

        let name_off = img.rva_to_offset(name_rva)?;
        let dll_name = cstr_at(img.data, name_off, "import DLL name")?;

        // Prefer the Import Lookup Table for names; fall back to the IAT
        // (bound images may ship without an ILT).
        let thunk_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        let mut thunk_off = img.rva_to_offset(thunk_rva)?;

        let mut imports = Vec::new();
        for _symbol in 0..MAX_SYMBOLS_PER_LIBRARY {
            let thunk = if thunk_width == 8 {
                u64_at(img.data, thunk_off, "import thunk")?
            } else {
                u32_at(img.data, thunk_off, "import thunk")? as u64
            };
            if thunk == 0 {
                break; // end of thunk array
            }
            if thunk & ordinal_flag != 0 {
                imports.push(Symbol::Ordinal((thunk & 0xFFFF) as u16));
            } else {
                let hint_name_off = img.rva_to_offset((thunk & 0xFFFF_FFFF) as u32)?;
                let hint = u16_at(img.data, hint_name_off, "import hint")?;
                let name = cstr_at(img.data, hint_name_off + 2, "import symbol name")?;
                imports.push(Symbol::Name { hint, name });
            }
            thunk_off += thunk_width;
        }
        if imports.is_empty() {
            return Err(Error::Malformed("import library with no symbols"));
        }

        out.push(ImportLibrary {
            dll_name,
            imports,
            iat_rva: first_thunk,
        });
        desc_off += 20;
    }

    Ok(out)
}
