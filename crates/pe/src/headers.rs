//! COFF file header and optional header (`IMAGE_FILE_HEADER`, `IMAGE_OPTIONAL_HEADER{32,64}`).

use crate::error::{Error, Result};
use crate::util::{u16_at, u32_at, u64_at};

/// Target machine architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// x86 (0x014C).
    X86,
    /// x86-64 (0x8664).
    X64,
    /// ARM (0x01C0).
    Arm,
    /// ARM64 (0xAA64).
    Arm64,
    /// Anything else, kept raw.
    Unknown(u16),
}

impl core::fmt::Display for Machine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::X86 => write!(f, "x86"),
            Self::X64 => write!(f, "x64"),
            Self::Arm => write!(f, "ARM"),
            Self::Arm64 => write!(f, "ARM64"),
            Self::Unknown(raw) => write!(f, "unknown(0x{raw:X})"),
        }
    }
}

impl Machine {
    /// Decode a `Machine` field value.
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            0x014C => Self::X86,
            0x8664 => Self::X64,
            0x01C0 => Self::Arm,
            0xAA64 => Self::Arm64,
            other => Self::Unknown(other),
        }
    }

    /// The raw `Machine` field value.
    pub fn raw(self) -> u16 {
        match self {
            Self::X86 => 0x014C,
            Self::X64 => 0x8664,
            Self::Arm => 0x01C0,
            Self::Arm64 => 0xAA64,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Loader subsystem recorded in the optional header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    /// Device driver / native process (1).
    Native,
    /// GUI application (2).
    WindowsGui,
    /// Console application (3).
    WindowsConsole,
    /// POSIX character-mode application (7).
    PosixCui,
    /// Windows CE GUI (9).
    WindowsCeGui,
    /// EFI application (10).
    EfiApplication,
    /// Anything else, kept raw.
    Unknown(u16),
}

impl core::fmt::Display for Subsystem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Native => write!(f, "NATIVE"),
            Self::WindowsGui => write!(f, "GUI"),
            Self::WindowsConsole => write!(f, "CONSOLE"),
            Self::PosixCui => write!(f, "POSIX_CUI"),
            Self::WindowsCeGui => write!(f, "CE_GUI"),
            Self::EfiApplication => write!(f, "EFI_APP"),
            Self::Unknown(raw) => write!(f, "unknown({raw})"),
        }
    }
}

impl Subsystem {
    /// Decode a `Subsystem` field value.
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            1 => Self::Native,
            2 => Self::WindowsGui,
            3 => Self::WindowsConsole,
            7 => Self::PosixCui,
            9 => Self::WindowsCeGui,
            10 => Self::EfiApplication,
            other => Self::Unknown(other),
        }
    }

    /// The raw `Subsystem` field value.
    pub fn raw(self) -> u16 {
        match self {
            Self::Native => 1,
            Self::WindowsGui => 2,
            Self::WindowsConsole => 3,
            Self::PosixCui => 7,
            Self::WindowsCeGui => 9,
            Self::EfiApplication => 10,
            Self::Unknown(raw) => raw,
        }
    }
}

/// COFF file header, immediately after the `PE\0\0` signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoffHeader {
    /// Target machine.
    pub machine: Machine,
    /// Number of entries in the section table.
    pub number_of_sections: u16,
    /// Link timestamp (unix seconds; 0 when reproducible builds strip it).
    pub time_date_stamp: u32,
    /// Size of the optional header that follows.
    pub size_of_optional_header: u16,
    /// `IMAGE_FILE_*` flags (`0x22` for a typical executable: large-address-aware + executable image).
    pub characteristics: u16,
}

impl CoffHeader {
    /// Byte size of the COFF header.
    pub const SIZE: usize = 20;

    /// Parse the COFF header at `off`, the first byte after the `PE\0\0` signature.
    pub fn parse(data: &[u8], off: usize) -> Result<Self> {
        Ok(Self {
            machine: Machine::from_raw(u16_at(data, off, "COFF Machine")?),
            number_of_sections: u16_at(data, off + 2, "COFF NumberOfSections")?,
            time_date_stamp: u32_at(data, off + 4, "COFF TimeDateStamp")?,
            size_of_optional_header: u16_at(data, off + 16, "COFF SizeOfOptionalHeader")?,
            characteristics: u16_at(data, off + 18, "COFF Characteristics")?,
        })
    }
}

/// Optional header, normalized across PE32 / PE32+.
///
/// Field offsets that differ between the two formats (notably `ImageBase`,
/// which is 32-bit in PE32 and 64-bit in PE32+) are read from the right place
/// and stored in one wide representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalHeader {
    /// `0x10B` for PE32, `0x20B` for PE32+.
    pub magic: u16,
    /// Convenience flag: `magic == 0x20B`.
    pub is_pe32plus: bool,
    /// Entry point RVA.
    pub entry_rva: u32,
    /// Preferred load address. Always stored as 64-bit; PE32 images use the low 32 bits.
    pub image_base: u64,
    /// Section alignment in memory, in bytes.
    pub section_alignment: u32,
    /// File alignment of raw section data, in bytes.
    pub file_alignment: u32,
    /// Total mapped size of the image, in bytes.
    pub size_of_image: u32,
    /// Size of DOS + PE headers + section table, rounded to the file alignment.
    pub size_of_headers: u32,
    /// Loader subsystem.
    pub subsystem: Subsystem,
    /// `IMAGE_DLLCHARACTERISTICS_*` flags.
    pub dll_characteristics: u16,
    /// Number of data-directory slots actually present after the fixed header.
    pub number_of_rva_and_sizes: u32,
}

impl OptionalHeader {
    /// Parse the optional header at `off`.
    pub fn parse(data: &[u8], off: usize) -> Result<Self> {
        let magic = u16_at(data, off, "OptionalHeader Magic")?;
        let is_pe32plus = match magic {
            0x010B => false,
            0x020B => true,
            other => return Err(Error::UnsupportedOptionalMagic(other)),
        };

        // Offsets identical in both formats:
        let entry_rva = u32_at(data, off + 16, "AddressOfEntryPoint")?;
        let section_alignment = u32_at(data, off + 32, "SectionAlignment")?;
        let file_alignment = u32_at(data, off + 36, "FileAlignment")?;
        let size_of_image = u32_at(data, off + 56, "SizeOfImage")?;
        let size_of_headers = u32_at(data, off + 60, "SizeOfHeaders")?;
        let subsystem = u16_at(data, off + 68, "Subsystem")?;
        let dll_characteristics = u16_at(data, off + 70, "DllCharacteristics")?;

        // Format-specific offsets:
        let (image_base, number_of_rva_and_sizes) = if is_pe32plus {
            let base = u64_at(data, off + 24, "ImageBase (PE32+)")?;
            let nrva = u32_at(data, off + 108, "NumberOfRvaAndSizes (PE32+)")?;
            (base, nrva)
        } else {
            let base = u32_at(data, off + 28, "ImageBase (PE32)")?;
            let nrva = u32_at(data, off + 92, "NumberOfRvaAndSizes (PE32)")?;
            (base as u64, nrva)
        };

        Ok(Self {
            magic,
            is_pe32plus,
            entry_rva,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            subsystem: Subsystem::from_raw(subsystem),
            dll_characteristics,
            number_of_rva_and_sizes,
        })
    }
}
