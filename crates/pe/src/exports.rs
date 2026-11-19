//! PE export directory (`IMAGE_EXPORT_DIRECTORY`).
//!
//! Parses exported functions and data symbols by name and ordinal, including
//! forwarder strings when an export RVA falls inside the export directory extent.

use std::collections::HashMap;

use crate::data_dir::Entry;
use crate::error::{Error, Result};
use crate::image::Image;
use crate::util::{cstr_at, u16_at, u32_at};

const MAX_EXPORTS: usize = 65_536;

/// Target of an exported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportTarget {
    /// RVA of the exported function or data inside the defining image.
    Rva(u32),
    /// Forwarder string (`"OTHERDLL.SymbolName"` or `"OTHERDLL.#12"`).
    Forwarder(String),
}

/// One exported symbol from a PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSymbol {
    /// Public ordinal (`ordinal_base + eat_index`).
    pub ordinal: u32,
    /// Exported symbol name, if any.
    pub name: Option<String>,
    /// Target RVA or forwarder string.
    pub target: ExportTarget,
}

/// Parsed `IMAGE_EXPORT_DIRECTORY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportDirectory {
    /// DLL name stored in the export directory header.
    pub dll_name: String,
    /// Starting ordinal number (`Base`).
    pub ordinal_base: u32,
    /// Exported symbols in ordinal order.
    pub exports: Vec<ExportSymbol>,
}

impl ExportDirectory {
    /// Parse the export directory of `img`.
    pub fn parse(img: &Image<'_>, dir: Entry) -> Result<Self> {
        let off = img.rva_to_offset(dir.rva)?;
        let name_rva = u32_at(img.data, off + 12, "IMAGE_EXPORT_DIRECTORY Name")?;
        let ordinal_base = u32_at(img.data, off + 16, "IMAGE_EXPORT_DIRECTORY Base")?;
        let num_functions =
            u32_at(img.data, off + 20, "IMAGE_EXPORT_DIRECTORY NumberOfFunctions")? as usize;
        let num_names =
            u32_at(img.data, off + 24, "IMAGE_EXPORT_DIRECTORY NumberOfNames")? as usize;
        let funcs_rva = u32_at(
            img.data,
            off + 28,
            "IMAGE_EXPORT_DIRECTORY AddressOfFunctions",
        )?;
        let names_rva = u32_at(img.data, off + 32, "IMAGE_EXPORT_DIRECTORY AddressOfNames")?;
        let ordinals_rva = u32_at(
            img.data,
            off + 36,
            "IMAGE_EXPORT_DIRECTORY AddressOfNameOrdinals",
        )?;

        if num_functions > MAX_EXPORTS || num_names > MAX_EXPORTS {
            return Err(Error::Malformed("export count exceeds safety limit"));
        }

        let dll_name = if name_rva != 0 {
            let name_off = img.rva_to_offset(name_rva)?;
            cstr_at(img.data, name_off, "export DLL name")?
        } else {
            String::new()
        };

        let mut index_to_name: HashMap<usize, String> = HashMap::new();
        if num_names > 0 && names_rva != 0 && ordinals_rva != 0 {
            let names_off = img.rva_to_offset(names_rva)?;
            let ordinals_off = img.rva_to_offset(ordinals_rva)?;
            for i in 0..num_names {
                let sym_name_rva = u32_at(img.data, names_off + i * 4, "export AddressOfNames")?;
                let eat_index =
                    u16_at(img.data, ordinals_off + i * 2, "export AddressOfNameOrdinals")?
                        as usize;
                let sym_name_off = img.rva_to_offset(sym_name_rva)?;
                let sym_name = cstr_at(img.data, sym_name_off, "export symbol name")?;
                index_to_name.insert(eat_index, sym_name);
            }
        }

        let mut exports = Vec::new();
        if num_functions > 0 && funcs_rva != 0 {
            let funcs_off = img.rva_to_offset(funcs_rva)?;
            let dir_end = dir.rva.saturating_add(dir.size);
            for eat_index in 0..num_functions {
                let target_rva =
                    u32_at(img.data, funcs_off + eat_index * 4, "export AddressOfFunctions")?;
                if target_rva == 0 {
                    continue;
                }
                let target = if dir.size > 0 && target_rva >= dir.rva && target_rva < dir_end {
                    let fwd_off = img.rva_to_offset(target_rva)?;
                    let fwd = cstr_at(img.data, fwd_off, "export forwarder")?;
                    ExportTarget::Forwarder(fwd)
                } else {
                    ExportTarget::Rva(target_rva)
                };
                exports.push(ExportSymbol {
                    ordinal: ordinal_base.wrapping_add(eat_index as u32),
                    name: index_to_name.remove(&eat_index),
                    target,
                });
            }
        }

        Ok(Self {
            dll_name,
            ordinal_base,
            exports,
        })
    }

    /// Look up an exported symbol by exact name.
    pub fn find_by_name(&self, name: &str) -> Option<&ExportSymbol> {
        self.exports
            .iter()
            .find(|sym| sym.name.as_deref() == Some(name))
    }

    /// Look up an exported symbol by ordinal.
    pub fn find_by_ordinal(&self, ordinal: u32) -> Option<&ExportSymbol> {
        self.exports.iter().find(|sym| sym.ordinal == ordinal)
    }
}
