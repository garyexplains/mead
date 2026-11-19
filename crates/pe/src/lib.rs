//! mead-pe — pure, dependency-free PE (Portable Executable) parser.
//!
//! This is the loader's front door: before mead can run a Windows image it
//! must fully understand one. The crate parses an in-memory buffer (no I/O,
//! no allocations beyond vectors of parsed structures) into a typed model:
//!
//! * DOS / COFF / optional headers — [`DosHeader`], [`CoffHeader`], [`OptionalHeader`]
//! * Section table — [`SectionHeader`]
//! * Data directories — [`DataDirectories`]
//! * Static imports — [`ImportLibrary`] / [`Symbol`]
//! * Delay-load imports — [`DelayImportLibrary`]
//! * Base relocations — [`RelocationBlock`]
//! * TLS directory — [`TlsDirectory`]
//! * Resources — [`ResourceDirectory`], [`ResourceEntry`], [`ResourceData`]
//!
//! Deliberately **not** implemented yet: export directory, bound imports,
//! debug directory, CLR header. The corpus (`testapps/`) exercises resources
//! through DiskPart's version information.

pub mod data_dir;
pub mod delay_imports;
pub mod dos;
pub mod error;
pub mod exports;
pub mod headers;
pub mod image;
pub mod imports;
pub mod reloc;
pub mod resource;
pub mod section;
pub mod tls;
pub(crate) mod util;

#[cfg(test)]
mod tests;

pub use data_dir::{DataDirectories, Directory, Entry};
pub use delay_imports::DelayImportLibrary;
pub use dos::DosHeader;
pub use error::{Error, Result};
pub use exports::{ExportDirectory, ExportSymbol, ExportTarget};
pub use headers::{CoffHeader, Machine, OptionalHeader, Subsystem};
pub use image::Image;
pub use imports::{ImportLibrary, Symbol};
pub use reloc::{RelocationBlock, RelocationEntry, RelocationType};
pub use resource::{
    ResourceData, ResourceDirectory, ResourceEntry, ResourceName, ResourceTarget, RT_ACCELERATOR,
    RT_DIALOG, RT_MENU, RT_STRING, RT_VERSION,
};
pub use section::SectionHeader;
pub use tls::TlsDirectory;
