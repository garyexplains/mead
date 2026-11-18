//! Data directories (`IMAGE_DATA_DIRECTORY` array in the optional header).

use crate::error::Result;
use crate::util::u32_at;

/// Maximum number of data-directory slots (a conforming image uses all 16).
pub const NUMBER_OF_DIRECTORIES: usize = 16;

/// The 16 well-known data directories, in directory order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Directory {
    /// 0: exports this image provides.
    Export = 0,
    /// 1: DLLs this image imports.
    Import = 1,
    /// 2: win32 resources (icons, strings, version info).
    Resource = 2,
    /// 3: x64 `.pdata` unwind information.
    Exception = 3,
    /// 4: authenticode certificate blob (file offset, not an RVA).
    Certificate = 4,
    /// 5: `.reloc` base-relocation table.
    BaseRelocation = 5,
    /// 6: debug records.
    Debug = 6,
    /// 7: reserved for architecture-specific data.
    Architecture = 7,
    /// 8: reserved (global pointer).
    GlobalPointer = 8,
    /// 9: TLS directory.
    Tls = 9,
    /// 10: load config directory.
    LoadConfig = 10,
    /// 11: bound import table.
    BoundImport = 11,
    /// 12: import address table.
    Iat = 12,
    /// 13: delay-load import table (`.didat`).
    DelayImport = 13,
    /// 14: CLR header — present means the image is .NET.
    Clr = 14,
    /// 15: reserved.
    Reserved = 15,
}

impl Directory {
    /// Human-readable name used by the dump tooling.
    pub fn name(self) -> &'static str {
        match self {
            Self::Export => "Export",
            Self::Import => "Import",
            Self::Resource => "Resource",
            Self::Exception => "Exception",
            Self::Certificate => "Certificate",
            Self::BaseRelocation => "BaseReloc",
            Self::Debug => "Debug",
            Self::Architecture => "Architecture",
            Self::GlobalPointer => "GlobalPtr",
            Self::Tls => "TLS",
            Self::LoadConfig => "LoadConfig",
            Self::BoundImport => "BoundImport",
            Self::Iat => "IAT",
            Self::DelayImport => "DelayImport",
            Self::Clr => "COM",
            Self::Reserved => "Reserved15",
        }
    }
}

/// One directory entry: extent of the directory in RVA space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// RVA of the directory, or `0` when absent.
    pub rva: u32,
    /// Size of the directory in bytes, or `0` when absent.
    pub size: u32,
}

impl Entry {
    /// `true` when the directory is present and non-empty.
    pub fn is_present(self) -> bool {
        self.rva != 0
    }
}

/// The (up to 16) data-directory entries of an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDirectories {
    entries: [Option<Entry>; NUMBER_OF_DIRECTORIES],
}

impl DataDirectories {
    /// Parse `count` entries starting at file offset `off`.
    pub fn parse(data: &[u8], off: usize, count: u32) -> Result<Self> {
        let mut entries: [Option<Entry>; NUMBER_OF_DIRECTORIES] = Default::default();
        let slot_count = NUMBER_OF_DIRECTORIES.min(count as usize);
        for (i, entry) in entries.iter_mut().take(slot_count).enumerate() {
            let slot = off + i * 8;
            let rva = u32_at(data, slot, "DataDirectory VirtualAddress")?;
            let size = u32_at(data, slot + 4, "DataDirectory Size")?;
            if rva != 0 {
                *entry = Some(Entry { rva, size });
            }
        }
        Ok(Self { entries })
    }

    /// Look up one directory by kind. `None` when the directory is absent.
    pub fn get(&self, dir: Directory) -> Option<Entry> {
        self.entries[dir as usize]
    }

    /// Iterate over present directories in order, with their index.
    pub fn present(&self) -> impl Iterator<Item = (Directory, Entry)> + '_ {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.map(|entry| (directory_from_index(i), entry)))
    }
}

fn directory_from_index(index: usize) -> Directory {
    match index {
        0 => Directory::Export,
        1 => Directory::Import,
        2 => Directory::Resource,
        3 => Directory::Exception,
        4 => Directory::Certificate,
        5 => Directory::BaseRelocation,
        6 => Directory::Debug,
        7 => Directory::Architecture,
        8 => Directory::GlobalPointer,
        9 => Directory::Tls,
        10 => Directory::LoadConfig,
        11 => Directory::BoundImport,
        12 => Directory::Iat,
        13 => Directory::DelayImport,
        14 => Directory::Clr,
        _ => Directory::Reserved,
    }
}
