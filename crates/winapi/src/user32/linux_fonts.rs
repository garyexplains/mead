//! System fonts installed in the guest's Windows Fonts directory.

use std::path::PathBuf;
use std::sync::OnceLock;

use mead_host::linux_canvas::InstalledFont;

const DIRECTORY: &str = r"C:\Windows\Fonts";

pub(crate) struct Font {
    pub metadata: InstalledFont,
    pub filename: String,
    pub(crate) path: PathBuf,
}

pub(crate) fn fonts() -> &'static [Font] {
    static FONTS: OnceLock<Vec<Font>> = OnceLock::new();
    FONTS.get_or_init(|| {
        let Some(entries) = crate::storage::host_path(DIRECTORY)
            .ok()
            .and_then(|path| std::fs::read_dir(path).ok())
        else {
            return Vec::new();
        };
        let mut fonts: Vec<_> = entries
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                if !is_sfnt(&path) {
                    return None;
                }
                let filename = path.file_name()?.to_str()?.to_owned();
                let metadata = mead_host::linux_canvas::installed_font(&path)?;
                Some(Font {
                    metadata,
                    filename,
                    path,
                })
            })
            .collect();
        fonts.sort_unstable_by(|a, b| a.metadata.full_name.cmp(&b.metadata.full_name));
        fonts
    })
}

pub(crate) fn prepare_default_font() -> std::io::Result<()> {
    use std::fs::{self, OpenOptions};
    use std::io;

    let destination = crate::storage::writable_host_path(DIRECTORY)?;
    if fs::read_dir(&destination).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            is_sfnt(&entry.path())
                && mead_host::linux_canvas::installed_font(&entry.path()).is_some()
        })
    }) {
        return Ok(());
    }
    let configured = crate::storage::config_dir()?
        .join("fonts")
        .join("tahoma.ttf");
    let source = if configured.is_file() {
        configured
    } else {
        mead_host::linux_canvas::sans_serif_font_file()
            .filter(|path| is_sfnt(path))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "no TrueType or OpenType system font",
                )
            })?
    };
    let name = source.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(&destination)?;
    let temporary = destination.join(format!(".mead-font-{}.tmp", std::process::id()));
    let mut input = fs::File::open(&source)?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    let copied = io::copy(&mut input, &mut output);
    drop(output);
    let result = copied.and_then(|_| fs::hard_link(&temporary, destination.join(name)));
    let _ = fs::remove_file(temporary);
    match result {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

fn is_sfnt(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ["ttf", "otf", "ttc"]
                .iter()
                .any(|supported| ext.eq_ignore_ascii_case(supported))
        })
}

pub(super) fn default_family() -> &'static str {
    let fonts = fonts();
    ["Segoe UI", "Tahoma", "DejaVu Sans"]
        .into_iter()
        .find(|name| {
            fonts
                .iter()
                .any(|font| font.metadata.family.eq_ignore_ascii_case(name))
        })
        .or_else(|| fonts.first().map(|font| font.metadata.family.as_str()))
        .unwrap_or("Segoe UI")
}

fn write_name(output: &mut [u8], value: &str) {
    for (unit, slot) in value
        .encode_utf16()
        .zip(output.chunks_exact_mut(2).rev().skip(1).rev())
    {
        slot.copy_from_slice(&unit.to_le_bytes());
    }
}

pub unsafe extern "win64" fn EnumFontFamiliesExW(
    _dc: usize,
    filter: *const u8,
    callback: usize,
    user: usize,
    _flags: u32,
) -> i32 {
    if callback == 0 || filter.is_null() {
        return 0;
    }
    unsafe {
        enumerate_fonts(filter, true, |entry, metric| {
            super::call_guest_win64(callback, entry.as_ptr() as usize, metric.as_ptr() as usize, 4, user) as i32
        })
    }
}

/// Enumerate from a guest LOGFONTW (extended) or a legacy family-name pointer.
/// The pointers in the callback records are valid only during the callback.
///
/// # Safety
///
/// A non-null filter must point to a readable LOGFONTW or NUL-terminated UTF-16
/// family name, according to `extended`.
pub unsafe fn enumerate_fonts(
    filter: *const u8,
    extended: bool,
    visit: impl FnMut(&[u8; 348], &[u8; 100]) -> i32,
) -> i32 {
    unsafe { enumerate_catalog(fonts(), filter, extended, visit) }
}

unsafe fn enumerate_catalog(
    catalog: &[Font],
    filter: *const u8,
    extended: bool,
    mut visit: impl FnMut(&[u8; 348], &[u8; 100]) -> i32,
) -> i32 {
    let (family, requested_charset) = if filter.is_null() {
        if extended {
            return 0;
        }
        (String::new(), 1)
    } else {
        let (name, charset) = if extended {
            unsafe { (filter.add(28), filter.add(23).read()) }
        } else {
            (filter, 1)
        };
        let units: Vec<u16> = (0..if extended { 32 } else { 31 })
            .map(|index| unsafe { name.add(index * 2).cast::<u16>().read_unaligned() })
            .take_while(|&unit| unit != 0)
            .collect();
        if !extended && units.is_empty() {
            return 1;
        }
        (String::from_utf16_lossy(&units), charset)
    };
    if std::env::var_os("MEAD_TRACE_FONTS").is_some() {
        mead_rt::log(format_args!(
            "EnumFontFamiliesExW({family:?}, charset={requested_charset}) found {} font files",
            catalog.len()
        ));
    }
    let mut result = 1;
    let mut seen = std::collections::HashSet::new();
    for font in catalog {
        let data = &font.metadata;
        if !family.is_empty() && !family.eq_ignore_ascii_case(&data.family) {
            continue;
        }
        if family.is_empty() && !seen.insert(data.family.to_ascii_lowercase()) {
            continue;
        }
        let charset = if matches!(requested_charset, 0 | 1) {
            0
        } else {
            continue;
        };
        let weight: i32 = if data.bold { 700 } else { 400 };
        let mut entry = [0u8; 348]; // ENUMLOGFONTEXW
        entry[..28].copy_from_slice(&super::linux_gdi::font_fields(
            [16, 0, 0, 0, weight],
            [u8::from(data.italic), 0, 0, charset, 0, 0, 5, 0],
        ));
        write_name(&mut entry[28..92], &data.family);
        write_name(&mut entry[92..220], &data.full_name);
        write_name(&mut entry[220..284], &data.style);
        write_name(&mut entry[284..], "Western");

        let mut metric = [0u8; 100]; // NEWTEXTMETRICEXW
        for (offset, value) in [
            (0, 16i32),
            (4, 12),
            (8, 4),
            (20, 8),
            (24, 16),
            (28, weight),
            (36, 96),
            (40, 96),
        ] {
            metric[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        metric[52] = u8::from(data.italic);
        metric[55] = 0x06; // TMPF_VECTOR | TMPF_TRUETYPE
        let flags: u32 = if data.italic {
            1
        } else if data.bold {
            32
        } else {
            64
        };
        metric[60..64].copy_from_slice(&flags.to_le_bytes());
        metric[76..80].copy_from_slice(&1u32.to_le_bytes()); // Basic Latin
        result = visit(&entry, &metric);
        if result == 0 {
            break;
        }
    }
    result
}

pub unsafe extern "win64" fn GetFontData(
    dc: usize,
    table: u32,
    offset: u32,
    output: *mut u8,
    length: u32,
) -> u32 {
    let Some(face) = super::linux_gdi::selected_font_name(dc) else {
        return u32::MAX;
    };
    let family = if face.is_empty() {
        default_family()
    } else {
        &face
    };
    let Some(font) = fonts()
        .iter()
        .find(|font| font.metadata.full_name.eq_ignore_ascii_case(family))
        .or_else(|| {
            fonts()
                .iter()
                .find(|font| font.metadata.family.eq_ignore_ascii_case(family))
        })
    else {
        return u32::MAX;
    };
    let Ok(bytes) = std::fs::read(&font.path) else {
        return u32::MAX;
    };
    let Some(data) = sfnt_data(&bytes, table).and_then(|bytes| bytes.get(offset as usize..)) else {
        return u32::MAX;
    };
    if output.is_null() {
        return u32::try_from(data.len()).unwrap_or(u32::MAX);
    }
    let count = data.len().min(length as usize);
    unsafe { output.copy_from_nonoverlapping(data.as_ptr(), count) };
    count as u32
}

pub(crate) fn sfnt_data(bytes: &[u8], table: u32) -> Option<&[u8]> {
    if table == 0 || table.to_le_bytes() == *b"ttcf" {
        return Some(bytes);
    }
    let start = if bytes.starts_with(b"ttcf") {
        u32::from_be_bytes(bytes.get(12..16)?.try_into().ok()?) as usize
    } else {
        0
    };
    let count = u16::from_be_bytes(bytes.get(start + 4..start + 6)?.try_into().ok()?) as usize;
    let records = bytes.get(start + 12..start + 12 + count * 16)?;
    let entry = records
        .chunks_exact(16)
        .find(|entry| entry[..4] == table.to_le_bytes())?;
    let offset = u32::from_be_bytes(entry[8..12].try_into().ok()?) as usize;
    let size = u32::from_be_bytes(entry[12..16].try_into().ok()?) as usize;
    bytes.get(offset..offset.checked_add(size)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_font_enumeration_filters_families_and_obeys_callbacks() {
        let font = |family: &str, bold| Font {
            metadata: InstalledFont {
                family: family.into(),
                full_name: family.into(),
                style: String::new(),
                bold,
                italic: false,
            },
            filename: String::new(),
            path: PathBuf::new(),
        };
        let catalog = [font("Alpha", false), font("Alpha", true), font("Beta", false)];
        let mut calls = 0;
        let result = unsafe {
            enumerate_catalog(&catalog, std::ptr::null(), false, |_, _| {
                calls += 1;
                42
            })
        };
        assert_eq!((result, calls), (42, 2));

        let name: Vec<_> = "aLPHA".encode_utf16().chain([0]).collect();
        calls = 0;
        let result = unsafe {
            enumerate_catalog(&catalog, name.as_ptr().cast(), false, |entry, _| {
                assert_eq!(&entry[28..40], b"A\0l\0p\0h\0a\0\0\0");
                calls += 1;
                i32::from(calls < 2)
            })
        };
        assert_eq!((result, calls), (0, 2));
    }
}
