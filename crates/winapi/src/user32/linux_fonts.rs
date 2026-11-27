//! System fonts installed in the guest's Windows Fonts directory.

use std::path::PathBuf;
use std::sync::OnceLock;

use mead_host::linux_canvas::InstalledFont;

const DIRECTORY: &str = r"C:\Windows\Fonts";

#[derive(Clone)]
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

pub unsafe extern "win64" fn EnumFontFamiliesExA(
    _dc: usize, filter: *const u8, callback: usize, user: usize, _flags: u32,
) -> i32 {
    if callback == 0 || filter.is_null() {
        return 0;
    }
    let filter = unsafe { std::slice::from_raw_parts(filter, 60) };
    let mut wide_filter = [0; 92]; // LOGFONTW
    wide_filter[..28].copy_from_slice(&filter[..28]);
    let name = &filter[28..];
    let end = name.iter().position(|&byte| byte == 0).unwrap_or(name.len());
    write_name(&mut wide_filter[28..], &String::from_utf8_lossy(&name[..end]));
    unsafe {
        enumerate_fonts(wide_filter.as_ptr(), true, |entry, metric| {
            let (entry, metric) = ansi_font_records(entry, metric);
            super::call_guest_win64(callback, entry.as_ptr() as usize, metric.as_ptr() as usize, 4, user) as i32
        })
    }
}

fn ansi_font_records(wide: &[u8; 348], metric: &[u8; 100]) -> ([u8; 188], [u8; 96]) {
    let mut entry = [0; 188]; // ENUMLOGFONTEXA
    entry[..28].copy_from_slice(&wide[..28]);
    for (src, dst, capacity) in [(28, 28, 32), (92, 60, 64), (220, 124, 32), (284, 156, 32)] {
        let units: Vec<_> = wide[src..src + 2 * capacity].chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        let text = String::from_utf16_lossy(&units);
        let end = text.floor_char_boundary((capacity - 1).min(text.len()));
        entry[dst..dst + end].copy_from_slice(&text.as_bytes()[..end]);
    }
    let mut ansi_metric = [0; 96]; // NEWTEXTMETRICEXA
    ansi_metric[..44].copy_from_slice(&metric[..44]);
    for (slot, unit) in ansi_metric[44..48].iter_mut().zip(metric[44..52].chunks_exact(2)) {
        *slot = u8::try_from(u16::from_le_bytes([unit[0], unit[1]])).unwrap_or(b'?');
    }
    ansi_metric[48..53].copy_from_slice(&metric[52..57]);
    ansi_metric[56..].copy_from_slice(&metric[60..]);
    (entry, ansi_metric)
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
    let mut catalog = {
        let resources = FONT_RESOURCES.lock().unwrap();
        resources.iter().rev()
            .filter(|resource| resource.flags & FR_NOT_ENUM == 0)
            .flat_map(|resource| resource.faces.iter())
            .map(|metadata| Font {
                metadata: metadata.clone(),
                filename: String::new(),
                path: PathBuf::new(),
            })
            .collect::<Vec<_>>()
    };
    catalog.extend_from_slice(fonts());
    unsafe { enumerate_catalog(&catalog, filter, extended, visit) }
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
    let Some((face, _, bold, italic)) = super::linux_gdi::selected_outline_font(dc) else {
        return u32::MAX;
    };
    let family = if face.is_empty() {
        default_family()
    } else {
        &face
    };
    let Some((bytes, index, _)) = font_bytes(family, bold, italic) else {
        return u32::MAX;
    };
    let Some(data) = sfnt_face_data(&bytes, index, table).and_then(|bytes| bytes.get(offset as usize..)) else {
        return u32::MAX;
    };
    if output.is_null() {
        return u32::try_from(data.len()).unwrap_or(u32::MAX);
    }
    let count = data.len().min(length as usize);
    unsafe { output.copy_from_nonoverlapping(data.as_ptr(), count) };
    count as u32
}

fn find_font(family: &str) -> Option<&'static Font> {
    fonts()
        .iter()
        .find(|font| font.metadata.full_name.eq_ignore_ascii_case(family))
        .or_else(|| {
            fonts()
                .iter()
                .find(|font| font.metadata.family.eq_ignore_ascii_case(family))
        })
}

pub unsafe extern "win64" fn GetOutlineTextMetricsW(
    dc: usize, capacity: u32, output: *mut u8,
) -> u32 {
    let Some((face, height, bold, italic)) = super::linux_gdi::selected_outline_font(dc) else { return 0 };
    let face = if face.is_empty() { default_family() } else { &face };
    let Some((bytes, index, metadata)) = font_bytes(face, bold, italic) else { return 0 };
    let Some(metrics) = outline_metrics(&bytes, index, &metadata, height) else { return 0 };
    if output.is_null() {
        return metrics.len() as u32;
    }
    let count = metrics.len().min(capacity as usize);
    unsafe { output.copy_from_nonoverlapping(metrics.as_ptr(), count) };
    count as u32
}

fn font_bytes(family: &str, bold: bool, italic: bool) -> Option<(Vec<u8>, usize, InstalledFont)> {
    use std::os::fd::AsRawFd;
    if let Some((file, index, metadata)) = resource_face(family, bold, italic) {
        let bytes = std::fs::read(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        return Some((bytes, index, metadata));
    }
    let font = find_font(family)?;
    Some((std::fs::read(&font.path).ok()?, 0, font.metadata.clone()))
}

fn outline_metrics(bytes: &[u8], index: usize, font: &InstalledFont, height: i32) -> Option<Vec<u8>> {
    let table = |tag: &[u8; 4]| sfnt_face_data(bytes, index, u32::from_le_bytes(*tag));
    let head = table(b"head")?;
    let hhea = table(b"hhea")?;
    let os2 = table(b"OS/2")?;
    let post = table(b"post").unwrap_or_default();
    let field = |table: &[u8], offset: usize| -> [u8; 2] {
        table.get(offset..offset + 2).and_then(|field| field.try_into().ok()).unwrap_or_default()
    };
    let signed = |table, offset| i32::from(i16::from_be_bytes(field(table, offset)));
    let unsigned = |table, offset| i32::from(u16::from_be_bytes(field(table, offset)));
    let em = unsigned(head, 18);
    if em == 0 {
        return None;
    }
    let scale = |value: i32| (f64::from(value) * f64::from(height) / f64::from(em)).round() as i32;
    let mut metrics = vec![0; 232]; // OUTLINETEXTMETRICW on Win64
    if let Some(panose) = os2.get(32..42) {
        metrics[65..75].copy_from_slice(panose);
    }
    let ascent = scale(unsigned(os2, 74));
    let descent = scale(unsigned(os2, 76));
    let style = unsigned(os2, 62);
    for (offset, value) in [
        (4, ascent + descent), (8, ascent), (12, descent),
        (16, (ascent + descent - height).max(0)), (20, scale(signed(hhea, 8))),
        (24, scale(signed(os2, 2))), (28, scale(unsigned(hhea, 10))),
        (32, unsigned(os2, 4)), (40, 96), (44, 96),
        (76, style), (80, unsigned(os2, 8) & 0x30e),
        (84, signed(hhea, 18)), (88, signed(hhea, 20)), (96, em),
        (100, scale(signed(os2, 68))), (104, scale(signed(os2, 70))),
        (108, scale(signed(os2, 72))), (112, scale(signed(os2, 88))),
        (116, scale(signed(os2, 86))), (120, scale(signed(head, 36))),
        (124, scale(signed(head, 42))), (128, scale(signed(head, 40))),
        (132, scale(signed(head, 38))), (136, ascent), (140, -descent),
        (144, scale(signed(hhea, 8))), (148, unsigned(head, 46)),
        (184, scale(signed(os2, 26))), (188, scale(signed(os2, 28))),
        (192, scale(signed(post, 10))), (196, scale(signed(post, 8))),
    ] {
        metrics[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for index in 0..8 {
        let value = scale(signed(os2, 10 + index * 2));
        metrics[152 + index * 4..156 + index * 4].copy_from_slice(&value.to_le_bytes());
    }
    for (dst, src) in [(48, 64), (50, 66), (52, 90), (54, 92)] {
        metrics[dst..dst + 2].copy_from_slice(&u16::from_be_bytes(field(os2, src)).to_le_bytes());
    }
    metrics[56] = u8::from(font.italic);
    metrics[59] = 0x06;
    for (index, name) in [&font.family, &font.full_name, &font.style, &font.full_name].into_iter().enumerate() {
        let offset = (metrics.len() as u64).to_le_bytes();
        metrics[200 + index * 8..208 + index * 8].copy_from_slice(&offset);
        metrics.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }
    let size = metrics.len() as u32;
    metrics[..4].copy_from_slice(&size.to_le_bytes());
    Some(metrics)
}

pub(crate) fn sfnt_data(bytes: &[u8], table: u32) -> Option<&[u8]> {
    sfnt_face_data(bytes, 0, table)
}

fn sfnt_face_data(bytes: &[u8], index: usize, table: u32) -> Option<&[u8]> {
    if table == 0 || table.to_le_bytes() == *b"ttcf" {
        return Some(bytes);
    }
    let start = if bytes.starts_with(b"ttcf") {
        let offset = 12 + index * 4;
        u32::from_be_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as usize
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
    fn outline_metrics_scale_design_units_and_append_relative_names() {
        let mut head = [0; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes());
        let mut os2 = [0; 96];
        os2[68..70].copy_from_slice(&750i16.to_be_bytes());
        os2[70..72].copy_from_slice(&(-250i16).to_be_bytes());
        let mut font_bytes = vec![0; 60];
        font_bytes[4..6].copy_from_slice(&3u16.to_be_bytes());
        for (index, (tag, data)) in [(b"head", &head[..]), (b"hhea", &[0; 36][..]), (b"OS/2", &os2[..])]
            .into_iter().enumerate()
        {
            let base = 12 + index * 16;
            let offset = font_bytes.len() as u32;
            font_bytes[base..base + 4].copy_from_slice(tag);
            font_bytes[base + 8..base + 12].copy_from_slice(&offset.to_be_bytes());
            font_bytes[base + 12..base + 16].copy_from_slice(&(data.len() as u32).to_be_bytes());
            font_bytes.extend_from_slice(data);
        }
        let font = InstalledFont {
            family: "Test".into(), full_name: "Test Regular".into(), style: "Regular".into(),
            bold: false, italic: false,
        };
        let metrics = outline_metrics(&font_bytes, 0, &font, 20).unwrap();
        let integer = |offset| i32::from_le_bytes(metrics[offset..offset + 4].try_into().unwrap());
        assert_eq!(integer(0), metrics.len() as i32);
        assert_eq!(integer(96), 1000);
        assert_eq!(integer(100), 15);
        assert_eq!(integer(104), -5);
        let family = u64::from_le_bytes(metrics[200..208].try_into().unwrap()) as usize;
        assert_eq!(&metrics[family..family + 10], b"T\0e\0s\0t\0\0\0");
    }

    #[test]
    fn ansi_font_records_preserve_names_and_metric_layout() {
        let mut entry = [0; 348];
        write_name(&mut entry[28..92], &format!("{}é", "a".repeat(30)));
        write_name(&mut entry[92..220], "Exemple É");
        let mut metric = [0; 100];
        metric[44..46].copy_from_slice(&u16::from(b'A').to_le_bytes());
        metric[55] = 6;
        metric[60] = 32;
        metric[76] = 1;
        let (entry, metric) = ansi_font_records(&entry, &metric);
        assert_eq!(&entry[28..58], &[b'a'; 30]);
        assert_eq!(entry[58], 0);
        assert_eq!(&entry[60..70], "Exemple É".as_bytes());
        assert_eq!(metric[44], b'A');
        assert_eq!(metric[51], 6);
        assert_eq!(metric[56], 32);
        assert_eq!(metric[72], 1);
    }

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

const FR_PRIVATE: u32 = 0x10;
const FR_NOT_ENUM: u32 = 0x20;

struct FontResource {
    handle: usize,
    source: Option<PathBuf>,
    file: std::sync::Arc<std::fs::File>,
    faces: Vec<InstalledFont>,
    flags: u32,
}

static FONT_RESOURCES: std::sync::Mutex<Vec<FontResource>> = std::sync::Mutex::new(Vec::new());
static NEXT_FONT_RESOURCE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0x100d_0000);

fn register_resource(bytes: &[u8], source: Option<PathBuf>, flags: u32) -> Option<(usize, u32)> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::sync::{Arc, atomic::Ordering};

    if !matches!(bytes.get(..4)?, b"\0\x01\0\0" | b"OTTO" | b"ttcf" | b"true") {
        return None;
    }
    let fd = unsafe { libc::memfd_create(c"mead-font".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    file.write_all(bytes).ok()?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let (first, count) = mead_host::linux_canvas::installed_font_face(&path, 0)?;
    let mut faces = vec![first];
    for index in 1..count {
        faces.push(mead_host::linux_canvas::installed_font_face(&path, index)?.0);
    }
    let handle = NEXT_FONT_RESOURCE.fetch_add(1, Ordering::Relaxed);
    FONT_RESOURCES.lock().unwrap().push(FontResource {
        handle,
        source,
        file: Arc::new(file),
        faces,
        flags,
    });
    Some((handle, count))
}

pub unsafe extern "win64" fn AddFontMemResourceEx(
    bytes: *const u8,
    length: u32,
    reserved: *const std::ffi::c_void,
    count: *mut u32,
) -> usize {
    if bytes.is_null() || length == 0 || !reserved.is_null() || count.is_null() {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, length as usize) };
    let Some((handle, fonts)) = register_resource(bytes, None, FR_PRIVATE | FR_NOT_ENUM) else {
        return 0;
    };
    unsafe { count.write_unaligned(fonts) };
    handle
}

pub extern "win64" fn RemoveFontMemResourceEx(handle: usize) -> i32 {
    let mut resources = FONT_RESOURCES.lock().unwrap();
    let Some(index) = resources
        .iter()
        .position(|font| font.handle == handle && font.source.is_none())
    else {
        return 0;
    };
    resources.remove(index);
    1
}

fn resource_path(
    name: *const u16,
    flags: u32,
    reserved: *const std::ffi::c_void,
) -> Option<PathBuf> {
    if name.is_null() || flags & !(FR_PRIVATE | FR_NOT_ENUM) != 0 || !reserved.is_null() {
        return None;
    }
    crate::storage::host_path(&unsafe { mead_rt::wide_to_string(name) }?).ok()
}

pub unsafe extern "win64" fn AddFontResourceExW(
    name: *const u16,
    flags: u32,
    reserved: *const std::ffi::c_void,
) -> i32 {
    let Some(path) = resource_path(name, flags, reserved) else {
        return 0;
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return 0;
    };
    let path = path.canonicalize().unwrap_or(path);
    register_resource(&bytes, Some(path), flags).map_or(0, |(_, count)| count as i32)
}

pub unsafe extern "win64" fn RemoveFontResourceExW(
    name: *const u16,
    flags: u32,
    reserved: *const std::ffi::c_void,
) -> i32 {
    let Some(path) = resource_path(name, flags, reserved) else {
        return 0;
    };
    let canonical = path.canonicalize().unwrap_or(path.clone());
    let mut resources = FONT_RESOURCES.lock().unwrap();
    let Some(index) = resources.iter().rposition(|font| {
        font.flags == flags
            && font
                .source
                .as_ref()
                .is_some_and(|source| *source == path || *source == canonical)
    }) else {
        return 0;
    };
    resources.remove(index);
    1
}

fn matches_family(face: &InstalledFont, family: &str) -> bool {
    face.family.eq_ignore_ascii_case(family) || face.full_name.eq_ignore_ascii_case(family)
}

fn resource_face(
    family: &str,
    bold: bool,
    italic: bool,
) -> Option<(std::sync::Arc<std::fs::File>, usize, InstalledFont)> {
    let resources = FONT_RESOURCES.lock().unwrap();
    let (resource, index, face) = resources
        .iter()
        .rev()
        .flat_map(|resource| {
            resource
                .faces
                .iter()
                .enumerate()
                .map(move |(index, face)| (resource, index, face))
        })
        .filter(|(_, _, face)| matches_family(face, family))
        .min_by_key(|(_, _, face)| u8::from(face.bold != bold) + u8::from(face.italic != italic))?;
    Some((resource.file.clone(), index, face.clone()))
}

pub(super) fn apply_resource_font(
    canvas: &mead_host::linux_canvas::Canvas<'_>,
    family: &str,
    height: i32,
    bold: bool,
    italic: bool,
) -> bool {
    resource_face(family, bold, italic)
        .is_some_and(|(file, index, _)| canvas.set_font_file(file, index as i32, height))
}

#[test]
fn memory_font_owns_its_bytes_and_is_selectable_until_removed() {
    use mead_host::linux_canvas::{Canvas, installed_font, sans_serif_font_file};

    let path = sans_serif_font_file().expect("a Fontconfig sans-serif font");
    let metadata = installed_font(&path).unwrap();
    let bytes = std::fs::read(path).unwrap();
    let mut count = 0;
    let handle = unsafe {
        AddFontMemResourceEx(
            bytes.as_ptr(),
            bytes.len() as u32,
            std::ptr::null(),
            &mut count,
        )
    };
    drop(bytes);
    assert_ne!(handle, 0);
    assert!(count > 0);
    let mut pixels = [0; 128 * 32];
    let canvas = Canvas::new(&mut pixels, 128, 32).unwrap();
    assert!(apply_resource_font(
        &canvas,
        &metadata.family,
        14,
        metadata.bold,
        metadata.italic
    ));
    let width = canvas.text_width("Mead");
    assert!(width > 0);
    assert_eq!(RemoveFontMemResourceEx(handle), 1);
    assert_eq!(RemoveFontMemResourceEx(handle), 0);
    assert!(!apply_resource_font(
        &canvas,
        &metadata.family,
        14,
        metadata.bold,
        metadata.italic
    ));
    assert_eq!(canvas.text_width("Mead"), width);
}
