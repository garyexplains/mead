//! PE image loading — milestone 2, slice 1.
//!
//! This is the static half of a loader: produce the bytes a real loader would
//! materialize at a chosen base address. Everything here is pure — no mmap,
//! no threads, no execution — so the semantics are unit-testable on any OS:
//!
//! * headers laid out at offset 0
//! * each section's raw data copied to its virtual address, zero-fill left as zeros
//! * base relocations applied against the actual target base
//!
//! The execution half (guard pages, IAT binding, TLS callbacks, jumping to
//! the entry point) comes next.

use core::fmt;

use mead_pe::{Image, RelocationType};

/// Windows maps PE images at 64 KiB-aligned bases.
pub const BASE_ALIGNMENT: u64 = 0x1_0000;

/// Reasonable upper bound for `SizeOfImage` we attempt to allocate.
const MAX_IMAGE_SIZE: u64 = 2 << 30; // 2 GiB

/// How many sample patches we retain for reporting.
const SAMPLE_LIMIT: usize = 8;

/// Mapping failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    /// Base is zero or not 64 KiB aligned.
    BadBase(u64),
    /// `SizeOfImage` is zero or beyond [`MAX_IMAGE_SIZE`].
    ImageTooLarge(u64),
    /// Section geometry is inconsistent with the headers.
    Malformed(&'static str),
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadBase(base) => write!(
                f,
                "bad image base 0x{base:X} (must be nonzero and 64 KiB aligned)"
            ),
            Self::ImageTooLarge(size) => {
                write!(f, "SizeOfImage 0x{size:X} is implausible (zero or > 2 GiB)")
            }
            Self::Malformed(what) => write!(f, "malformed image: {what}"),
        }
    }
}

impl std::error::Error for MapError {}

/// Result alias for the loader.
pub type Result<T> = core::result::Result<T, MapError>;

/// One applied relocation, kept for human inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Patch {
    /// RVA (== file-byte index in our contiguous model) of the patched field.
    pub rva: u32,
    /// Field value before patching (width depends on `typ`).
    pub before: u64,
    /// Field value after patching.
    pub after: u64,
    /// Relocation type that drove the patch width.
    pub typ: RelocationType,
}

/// A fully mapped image: what would sit at `base` in memory.
#[derive(Debug)]
pub struct MappedImage {
    /// The base address this image was materialized for.
    base: u64,
    /// `SizeOfImage` bytes representing virtual memory starting at `base`.
    bytes: Vec<u8>,
    /// Total relocation entries encountered.
    entries_total: usize,
    /// `ABSOLUTE` padding entries (no-op).
    padding_entries: usize,
    /// Entries with a type this loader doesn't apply yet.
    unsupported_entries: usize,
    /// Relocatable entries whose RVA fell outside the mapped image.
    out_of_range_entries: usize,
    /// Entries eligible for patching.
    would_apply: usize,
    /// Entries actually patched (zero when `new_base == preferred base`).
    patches_applied: usize,
    /// First few patches, for reporting.
    samples: Vec<Patch>,
}

impl MappedImage {
    /// Map `img` at its preferred base. No relocation work happens (delta 0).
    pub fn at_preferred(img: &Image<'_>) -> Result<Self> {
        Self::map(img, img.optional.image_base)
    }

    /// Map `img` at `new_base`, applying base relocations for the move.
    pub fn rebased(img: &Image<'_>, new_base: u64) -> Result<Self> {
        Self::map(img, new_base)
    }

    /// The base this image was mapped at.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Mapped size in bytes (`SizeOfImage`).
    pub fn size(&self) -> usize {
        self.bytes.len()
    }

    /// The mapped bytes. Index `rva` == byte at `base + rva`.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Total relocation entries seen.
    pub fn entries_total(&self) -> usize {
        self.entries_total
    }

    /// `ABSOLUTE` padding entries.
    pub fn padding_entries(&self) -> usize {
        self.padding_entries
    }

    /// Entries we do not apply yet (`IMAGE_REL_BASED_*` beyond HIGHLOW/DIR64).
    pub fn unsupported_entries(&self) -> usize {
        self.unsupported_entries
    }

    /// Relocatable entries pointing outside the image (malformed tell).
    pub fn out_of_range_entries(&self) -> usize {
        self.out_of_range_entries
    }

    /// Entries eligible for patching given the target base.
    pub fn would_apply(&self) -> usize {
        self.would_apply
    }

    /// Entries actually patched.
    pub fn patches_applied(&self) -> usize {
        self.patches_applied
    }

    /// First few applied patches.
    pub fn samples(&self) -> &[Patch] {
        &self.samples
    }

    fn map(img: &Image<'_>, new_base: u64) -> Result<Self> {
        if new_base == 0 || !new_base.is_multiple_of(BASE_ALIGNMENT) {
            return Err(MapError::BadBase(new_base));
        }
        let size_of_image = img.optional.size_of_image as u64;
        if size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
            return Err(MapError::ImageTooLarge(size_of_image));
        }

        // Virtual memory starts all-zero; sections supply their initialized
        // bytes, everything else (zero-fill tails, BSS-style sections) stays 0.
        let size = size_of_image as usize;
        let mut bytes = vec![0u8; size];

        // Headers are mapped contiguously at offset 0.
        let headers_len = (img.optional.size_of_headers as usize)
            .min(img.data().len())
            .min(size);
        bytes[..headers_len].copy_from_slice(&img.data()[..headers_len]);

        // Section raw data to virtual addresses.
        for section in &img.sections {
            if section.size_of_raw_data == 0 {
                continue; // uninitialized/BSS-style section: stays zeroed
            }
            let file_start = section.pointer_to_raw_data as usize;
            let file_end = file_start
                .checked_add(section.size_of_raw_data as usize)
                .map(|end| end.min(img.data().len()))
                .ok_or(MapError::Malformed("section raw range overflows the file"))?;
            if file_start >= file_end {
                continue;
            }
            let dest = section.virtual_address as u64;
            let copy_len = (file_end - file_start) as u64;
            if dest + copy_len > size_of_image {
                return Err(MapError::Malformed("section extends past SizeOfImage"));
            }
            bytes[dest as usize..(dest + copy_len) as usize]
                .copy_from_slice(&img.data()[file_start..file_end]);
        }

        // Base relocations. The move is `delta = new_base - old_base`; the
        // field patch is a 64-bit add truncated to the field width, which is
        // exactly what `wrapping_add` on the field does.
        let delta = (new_base as i64).wrapping_sub(img.optional.image_base as i64) as u64;
        let delta32 = delta as u32;

        let mut this = Self {
            base: new_base,
            bytes,
            entries_total: 0,
            padding_entries: 0,
            unsupported_entries: 0,
            out_of_range_entries: 0,
            would_apply: 0,
            patches_applied: 0,
            samples: Vec::new(),
        };

        for block in img.relocations() {
            for entry in &block.entries {
                this.entries_total += 1;
                let (width, typ) = match entry.typ {
                    RelocationType::Absolute => {
                        this.padding_entries += 1;
                        continue;
                    }
                    RelocationType::HighLow => (4usize, entry.typ),
                    RelocationType::Dir64 => (8usize, entry.typ),
                    RelocationType::Other(_) => {
                        this.unsupported_entries += 1;
                        continue;
                    }
                };
                let rva = entry.rva as u64;
                if rva + width as u64 > size_of_image {
                    this.out_of_range_entries += 1;
                    continue;
                }
                this.would_apply += 1;
                if delta == 0 {
                    continue; // already at the preferred base: values are correct as-is
                }

                let at = entry.rva as usize;
                let (before, after) = match width {
                    4 => {
                        let value = u32::from_le_bytes(this.bytes[at..at + 4].try_into().unwrap());
                        let patched = value.wrapping_add(delta32);
                        this.bytes[at..at + 4].copy_from_slice(&patched.to_le_bytes());
                        (value as u64, patched as u64)
                    }
                    _ => {
                        let value = u64::from_le_bytes(this.bytes[at..at + 8].try_into().unwrap());
                        let patched = value.wrapping_add(delta);
                        this.bytes[at..at + 8].copy_from_slice(&patched.to_le_bytes());
                        (value, patched)
                    }
                };
                this.patches_applied += 1;
                if this.samples.len() < SAMPLE_LIMIT {
                    this.samples.push(Patch {
                        rva: entry.rva,
                        before,
                        after,
                        typ,
                    });
                }
            }
        }

        Ok(this)
    }
}
