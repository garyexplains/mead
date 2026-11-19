//! The parsed image: headers, sections, directories, imports, relocations, TLS.

use crate::data_dir::{DataDirectories, Directory};
use crate::delay_imports::DelayImportLibrary;
use crate::dos::DosHeader;
use crate::error::{Error, Result};
use crate::exports::ExportDirectory;
use crate::headers::{CoffHeader, OptionalHeader};
use crate::imports::ImportLibrary;
use crate::reloc::RelocationBlock;
use crate::resource::ResourceDirectory;
use crate::section::SectionHeader;
use crate::tls::TlsDirectory;

/// A parsed PE image, borrowing the raw bytes it was parsed from.
///
/// Everything is parsed eagerly at construction; the cost for an 11 MiB
/// image is dominated by the relocation-entry vector, not I/O.
pub struct Image<'a> {
    /// The raw bytes the image was parsed from (the "file view").
    pub(crate) data: &'a [u8],
    /// DOS header.
    pub dos: DosHeader,
    /// COFF header.
    pub coff: CoffHeader,
    /// Optional header (normalized PE32 / PE32+).
    pub optional: OptionalHeader,
    /// Data-directory array.
    pub data_directories: DataDirectories,
    /// Section table.
    pub sections: Vec<SectionHeader>,
    /// Parsed export directory, when present.
    exports: Option<ExportDirectory>,
    /// Parsed static import table (empty when the image imports nothing).
    imports: Vec<ImportLibrary>,
    /// Parsed delay-load import table (empty when absent).
    delay_imports: Vec<DelayImportLibrary>,
    /// Parsed TLS directory, when present.
    tls: Option<TlsDirectory>,
    /// Parsed base-relocation table (empty when absent).
    relocations: Vec<RelocationBlock>,
    /// Parsed resource tree, when the image has a resource directory.
    resources: Option<ResourceDirectory<'a>>,
}

impl<'a> Image<'a> {
    /// Parse an image from raw bytes.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let dos = DosHeader::parse(data)?;
        let pe_off = dos.pe_header_offset as usize;

        // PE signature "PE\0\0" == 0x00004550 little-endian.
        if data.len() < pe_off + 4 {
            return Err(Error::OutOfBounds {
                offset: pe_off + 4,
                len: data.len(),
                context: "PE signature",
            });
        }
        let sig = crate::util::u32_at(data, pe_off, "PE signature")?;
        if sig != 0x0000_4550 {
            return Err(Error::BadPeSignature(sig));
        }

        let coff = CoffHeader::parse(data, pe_off + 4)?;
        let coff_end = pe_off + 4 + CoffHeader::SIZE;
        let optional = OptionalHeader::parse(data, coff_end)?;

        // Size of the fixed portion of the optional header, before the
        // data-directory array: 96 bytes for PE32, 112 for PE32+.
        let fixed_optional = if optional.is_pe32plus { 112 } else { 96 };
        let section_table_off = coff_end + coff.size_of_optional_header as usize;
        let dir_array_off = coff_end + fixed_optional;

        let mut sections = Vec::with_capacity(coff.number_of_sections as usize);
        for i in 0..coff.number_of_sections as usize {
            sections.push(SectionHeader::parse(
                data,
                section_table_off + i * SectionHeader::SIZE,
            )?);
        }

        let data_directories =
            DataDirectories::parse(data, dir_array_off, optional.number_of_rva_and_sizes)?;

        // Provisional image so sub-parsers can translate RVA -> file offset.
        let mut image = Self {
            data,
            dos,
            coff,
            optional,
            data_directories,
            sections,
            exports: None,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            tls: None,
            relocations: Vec::new(),
            resources: None,
        };

        image.exports = match image.data_directories.get(Directory::Export) {
            Some(entry) => Some(ExportDirectory::parse(&image, entry)?),
            None => None,
        };
        image.imports = match image.data_directories.get(Directory::Import) {
            Some(entry) => crate::imports::parse(&image, entry)?,
            None => Vec::new(),
        };
        image.delay_imports = match image.data_directories.get(Directory::DelayImport) {
            Some(entry) => crate::delay_imports::parse(&image, entry)?,
            None => Vec::new(),
        };
        image.tls = match image.data_directories.get(Directory::Tls) {
            Some(entry) => Some(TlsDirectory::parse(&image, entry)?),
            None => None,
        };
        image.relocations = match image.data_directories.get(Directory::BaseRelocation) {
            Some(entry) => crate::reloc::parse(&image, entry)?,
            None => Vec::new(),
        };
        image.resources = match image.data_directories.get(Directory::Resource) {
            Some(entry) => Some(ResourceDirectory::parse(&image, entry)?),
            None => None,
        };

        Ok(image)
    }

    /// The raw bytes backing this image.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Parsed export directory, when the image exports symbols.
    pub fn exports(&self) -> Option<&ExportDirectory> {
        self.exports.as_ref()
    }

    /// Parsed static imports, in directory order.
    pub fn imports(&self) -> &[ImportLibrary] {
        &self.imports
    }

    /// Parsed delay-load imports, in directory order.
    pub fn delay_imports(&self) -> &[DelayImportLibrary] {
        &self.delay_imports
    }

    /// TLS directory, when the image carries one.
    pub fn tls(&self) -> Option<&TlsDirectory> {
        self.tls.as_ref()
    }

    /// Parsed base-relocation blocks, in file order.
    pub fn relocations(&self) -> &[RelocationBlock] {
        &self.relocations
    }

    /// Parsed resource directory tree, when present.
    pub fn resources(&self) -> Option<&ResourceDirectory<'a>> {
        self.resources.as_ref()
    }

    /// Total number of statically imported symbols across all libraries.
    pub fn imported_symbol_count(&self) -> usize {
        self.imports.iter().map(|lib| lib.imports.len()).sum()
    }

    /// Total number of delay-imported symbols across all libraries.
    pub fn delay_imported_symbol_count(&self) -> usize {
        self.delay_imports.iter().map(|lib| lib.imports.len()).sum()
    }

    /// `true` when the CLR data directory is present — i.e. this is a .NET image.
    pub fn is_clr(&self) -> bool {
        self.data_directories
            .get(Directory::Clr)
            .map(|e| e.is_present())
            .unwrap_or(false)
    }

    /// Translate an RVA to a file offset.
    ///
    /// RVAs inside the headers (`RVA < SizeOfHeaders`) map identity because
    /// the loader maps headers contiguously. Otherwise the RVA must fall in a
    /// section's *initialized* raw data; a zero-fill tail (virtual size beyond
    /// raw size) has no file backing and errors.
    pub fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        if rva < self.optional.size_of_headers {
            let off = rva as usize;
            if off < self.data.len() {
                return Ok(off);
            }
            return Err(Error::OutOfBounds {
                offset: off,
                len: self.data.len(),
                context: "header RVA",
            });
        }
        for section in &self.sections {
            let delta = rva.checked_sub(section.virtual_address);
            if let Some(delta) = delta {
                if delta < section.size_of_raw_data {
                    let off = section.pointer_to_raw_data as usize + delta as usize;
                    if off < self.data.len() {
                        return Ok(off);
                    }
                }
            }
        }
        Err(Error::UnmappedRva(rva))
    }

    /// Return a file-backed RVA range as a borrowed byte slice.
    ///
    /// Unlike translating only the first byte, this verifies that the full
    /// range remains within the headers or one section's raw data. That
    /// prevents a malformed directory payload from running off one section
    /// into unrelated file bytes.
    pub fn rva_range_to_slice(&self, rva: u32, size: usize) -> Result<&'a [u8]> {
        let size_u32 = u32::try_from(size).map_err(|_| Error::Malformed("RVA range too large"))?;
        let end_rva = rva
            .checked_add(size_u32)
            .ok_or(Error::Malformed("RVA range overflows"))?;

        let file_offset = if rva < self.optional.size_of_headers {
            if end_rva > self.optional.size_of_headers {
                return Err(Error::UnmappedRva(rva));
            }
            rva as usize
        } else {
            let section = self.sections.iter().find(|section| {
                rva >= section.virtual_address
                    && rva
                        < section
                            .virtual_address
                            .saturating_add(section.size_of_raw_data)
            });
            let Some(section) = section else {
                return Err(Error::UnmappedRva(rva));
            };
            let delta = rva - section.virtual_address;
            let range_end = delta
                .checked_add(size_u32)
                .ok_or(Error::Malformed("section RVA range overflows"))?;
            if range_end > section.size_of_raw_data {
                return Err(Error::UnmappedRva(rva));
            }
            (section.pointer_to_raw_data as usize)
                .checked_add(delta as usize)
                .ok_or(Error::Malformed("section file offset overflows"))?
        };

        let file_end = file_offset
            .checked_add(size)
            .ok_or(Error::Malformed("file range overflows"))?;
        self.data
            .get(file_offset..file_end)
            .ok_or(Error::OutOfBounds {
                offset: file_offset,
                len: self.data.len(),
                context: "RVA-backed byte range",
            })
    }

    /// Translate an absolute VA (as found in pointer fields like TLS callbacks)
    /// to an RVA by subtracting the image base.
    pub fn va_to_rva(&self, va: u64) -> Result<u32> {
        if va < self.optional.image_base {
            return Err(Error::UnmappedVa(va));
        }
        let rva = (va - self.optional.image_base) as u32;
        if rva >= self.optional.size_of_image {
            return Err(Error::UnmappedRva(rva));
        }
        Ok(rva)
    }
}

impl core::fmt::Debug for Image<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Image")
            .field("machine", &self.coff.machine)
            .field("subsystem", &self.optional.subsystem)
            .field(
                "entry_rva",
                &format_args!("0x{:X}", self.optional.entry_rva),
            )
            .field(
                "image_base",
                &format_args!("0x{:X}", self.optional.image_base),
            )
            .field("sections", &self.sections.len())
            .field("import_libraries", &self.imports.len())
            .field("import_symbols", &self.imported_symbol_count())
            .field("delay_import_libraries", &self.delay_imports.len())
            .field("delay_import_symbols", &self.delay_imported_symbol_count())
            .field("relocation_blocks", &self.relocations.len())
            .field("tls", &self.tls.is_some())
            .field("resources", &self.resources.is_some())
            .finish()
    }
}
