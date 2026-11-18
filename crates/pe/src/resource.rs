//! PE resource directory trees (`IMAGE_RESOURCE_DIRECTORY`).
//!
//! Resource directory offsets are relative to the root resource directory;
//! leaf data records contain RVAs into the image. Names are UTF-16 strings,
//! while integer IDs occupy the low 16 bits of the name field.

use crate::data_dir::Entry;
use crate::error::{Error, Result};
use crate::image::Image;
use crate::util::{u16_at, u32_at};

const DIRECTORY_HEADER_SIZE: usize = 16;
const DIRECTORY_ENTRY_SIZE: usize = 8;
const DATA_ENTRY_SIZE: usize = 16;
const HIGH_BIT: u32 = 0x8000_0000;
const OFFSET_MASK: u32 = 0x7FFF_FFFF;
const MAX_DEPTH: usize = 16;
const MAX_ENTRIES: usize = 65_536;
const MAX_NAME_UNITS: usize = 32 * 1024;

/// Integer resource type ID for menu templates (`RT_MENU`).
pub const RT_MENU: u32 = 4;
/// Integer resource type ID for dialog-box templates (`RT_DIALOG`).
pub const RT_DIALOG: u32 = 5;
/// Integer resource type ID for string-table resources (`RT_STRING`).
pub const RT_STRING: u32 = 6;
/// Integer resource type ID for accelerator tables (`RT_ACCELERATOR`).
pub const RT_ACCELERATOR: u32 = 9;
/// Integer resource type ID for version-information resources (`RT_VERSION`).
pub const RT_VERSION: u32 = 16;

/// A resource directory key: either an integer ID or a UTF-16 name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResourceName {
    /// Integer ID (RT_VERSION is 16, RT_MANIFEST is 24, etc.).
    Id(u32),
    /// Named resource, decoded lossily from UTF-16.
    Name(String),
}

impl ResourceName {
    /// Return the integer ID, or `None` for named resources.
    pub fn id(&self) -> Option<u32> {
        match self {
            Self::Id(id) => Some(*id),
            Self::Name(_) => None,
        }
    }
}

/// One resource directory entry and its nested directory or leaf data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry<'a> {
    /// Integer ID or string name.
    pub name: ResourceName,
    /// The directory or data record referred to by this entry.
    pub target: ResourceTarget<'a>,
}

impl<'a> ResourceEntry<'a> {
    /// Nested directory, when this entry points to a subdirectory.
    pub fn directory(&self) -> Option<&ResourceDirectory<'a>> {
        match &self.target {
            ResourceTarget::Directory(directory) => Some(directory),
            ResourceTarget::Data(_) => None,
        }
    }

    /// Resource payload, when this entry is a leaf.
    pub fn data(&self) -> Option<&ResourceData<'a>> {
        match &self.target {
            ResourceTarget::Directory(_) => None,
            ResourceTarget::Data(data) => Some(data),
        }
    }
}

/// Target of a resource directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceTarget<'a> {
    /// Another resource directory.
    Directory(ResourceDirectory<'a>),
    /// Leaf data record.
    Data(ResourceData<'a>),
}

/// A resource directory node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDirectory<'a> {
    /// Characteristics (reserved, usually zero).
    pub characteristics: u32,
    /// Timestamp (usually zero for resources).
    pub time_date_stamp: u32,
    /// Major directory version.
    pub major_version: u16,
    /// Minor directory version.
    pub minor_version: u16,
    /// Named entries, in original table order.
    pub entries: Vec<ResourceEntry<'a>>,
}

impl<'a> ResourceDirectory<'a> {
    /// Find an entry by integer ID.
    pub fn find_id(&self, id: u32) -> Option<&ResourceEntry<'a>> {
        self.entries
            .iter()
            .find(|entry| entry.name.id() == Some(id))
    }

    /// Find a leaf using a path of integer IDs (for example
    /// `[16, 1, 0x409]` is RT_VERSION / resource 1 / English-US).
    /// If `path` ends at a directory, return its first data leaf.
    pub fn find_data_by_id_path(&self, path: &[u32]) -> Option<&ResourceData<'a>> {
        if path.is_empty() {
            return self.first_data();
        }
        let entry = self.find_id(path[0])?;
        if path.len() == 1 {
            return entry.data().or_else(|| entry.directory()?.first_data());
        }
        entry.directory()?.find_data_by_id_path(&path[1..])
    }

    /// Return the first leaf in depth-first directory order.
    pub fn first_data(&self) -> Option<&ResourceData<'a>> {
        self.entries.iter().find_map(|entry| match &entry.target {
            ResourceTarget::Data(data) => Some(data),
            ResourceTarget::Directory(directory) => directory.first_data(),
        })
    }

    /// Number of leaf resources beneath this node.
    pub fn data_count(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| match &entry.target {
                ResourceTarget::Data(_) => 1,
                ResourceTarget::Directory(directory) => directory.data_count(),
            })
            .sum()
    }
}

/// One resource payload and its code-page metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceData<'a> {
    /// Payload RVA as stored in `IMAGE_RESOURCE_DATA_ENTRY`.
    pub rva: u32,
    /// Payload length in bytes.
    pub size: u32,
    /// Code page associated with the payload (commonly 0 or 1200).
    pub code_page: u32,
    /// Reserved field.
    pub reserved: u32,
    /// File-backed payload bytes, borrowed from the original image.
    pub bytes: &'a [u8],
}

impl<'a> ResourceDirectory<'a> {
    /// Parse the resource data directory of an image.
    pub(crate) fn parse(img: &Image<'a>, entry: Entry) -> Result<Self> {
        let root = img.rva_range_to_slice(entry.rva, entry.size as usize)?;
        let mut parser = Parser {
            image: img,
            root,
            entries_seen: 0,
        };
        parser.parse_directory(0, 0)
    }
}

struct Parser<'image, 'bytes> {
    image: &'image Image<'bytes>,
    /// Bytes covered by the resource data-directory extent.
    root: &'bytes [u8],
    entries_seen: usize,
}

impl<'image, 'bytes> Parser<'image, 'bytes> {
    fn parse_directory(
        &mut self,
        offset: usize,
        depth: usize,
    ) -> Result<ResourceDirectory<'bytes>> {
        if depth > MAX_DEPTH {
            return Err(Error::LoopGuard("resource directory depth"));
        }
        let header = self.root_range(offset, DIRECTORY_HEADER_SIZE, "resource directory header")?;
        let characteristics = u32_at(header, 0, "resource Characteristics")?;
        let time_date_stamp = u32_at(header, 4, "resource TimeDateStamp")?;
        let major_version = u16_at(header, 8, "resource MajorVersion")?;
        let minor_version = u16_at(header, 10, "resource MinorVersion")?;
        let named = u16_at(header, 12, "resource NumberOfNamedEntries")? as usize;
        let ids = u16_at(header, 14, "resource NumberOfIdEntries")? as usize;
        let count = named
            .checked_add(ids)
            .ok_or(Error::Malformed("resource entry count overflow"))?;
        self.entries_seen = self
            .entries_seen
            .checked_add(count)
            .ok_or(Error::Malformed("resource entry count overflow"))?;
        if self.entries_seen > MAX_ENTRIES {
            return Err(Error::LoopGuard("resource entry count"));
        }

        let entries_offset = offset
            .checked_add(DIRECTORY_HEADER_SIZE)
            .ok_or(Error::Malformed("resource directory offset overflow"))?;
        let entries_size = count
            .checked_mul(DIRECTORY_ENTRY_SIZE)
            .ok_or(Error::Malformed("resource entry table size overflow"))?;
        self.root_range(entries_offset, entries_size, "resource entry table")?;

        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let item_offset = entries_offset + index * DIRECTORY_ENTRY_SIZE;
            let name_field = u32_at(self.root, item_offset, "resource entry Name")?;
            let target_field = u32_at(self.root, item_offset + 4, "resource entry OffsetToData")?;
            let name = if name_field & HIGH_BIT != 0 {
                ResourceName::Name(self.parse_name((name_field & OFFSET_MASK) as usize)?)
            } else {
                ResourceName::Id(name_field & 0xFFFF)
            };

            let target = if target_field & HIGH_BIT != 0 {
                ResourceTarget::Directory(
                    self.parse_directory((target_field & OFFSET_MASK) as usize, depth + 1)?,
                )
            } else {
                ResourceTarget::Data(self.parse_data_entry(target_field as usize)?)
            };
            entries.push(ResourceEntry { name, target });
        }

        Ok(ResourceDirectory {
            characteristics,
            time_date_stamp,
            major_version,
            minor_version,
            entries,
        })
    }

    fn parse_name(&self, offset: usize) -> Result<String> {
        let length = u16_at(self.root, offset, "resource name length")? as usize;
        if length > MAX_NAME_UNITS {
            return Err(Error::LoopGuard("resource name length"));
        }
        let units_offset = offset
            .checked_add(2)
            .ok_or(Error::Malformed("resource name offset overflow"))?;
        let byte_len = length
            .checked_mul(2)
            .ok_or(Error::Malformed("resource name size overflow"))?;
        let bytes = self.root_range(units_offset, byte_len, "resource UTF-16 name")?;
        let (pairs, remainder) = bytes.as_chunks::<2>();
        debug_assert!(remainder.is_empty());
        let units = pairs
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>();
        Ok(String::from_utf16_lossy(&units))
    }

    fn parse_data_entry(&self, offset: usize) -> Result<ResourceData<'bytes>> {
        let entry = self.root_range(offset, DATA_ENTRY_SIZE, "resource data entry")?;
        let rva = u32_at(entry, 0, "resource data RVA")?;
        let size = u32_at(entry, 4, "resource data size")?;
        let code_page = u32_at(entry, 8, "resource data code page")?;
        let reserved = u32_at(entry, 12, "resource data reserved")?;
        let bytes = self.image.rva_range_to_slice(rva, size as usize)?;
        Ok(ResourceData {
            rva,
            size,
            code_page,
            reserved,
            bytes,
        })
    }

    fn root_range(
        &self,
        offset: usize,
        size: usize,
        context: &'static str,
    ) -> Result<&'bytes [u8]> {
        let end = offset.checked_add(size).ok_or(Error::OutOfBounds {
            offset,
            len: self.root.len(),
            context,
        })?;
        self.root.get(offset..end).ok_or(Error::OutOfBounds {
            offset,
            len: self.root.len(),
            context,
        })
    }
}
