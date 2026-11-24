use crate::user32::linux_fonts::sfnt_data;

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn table<'a>(bytes: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
    sfnt_data(bytes, u32::from_le_bytes(*tag))
}

pub(super) fn metadata(bytes: &[u8]) -> Option<mead_host::linux_canvas::InstalledFont> {
    if font_type(bytes) > 2 || metrics(bytes).is_none() {
        return None;
    }
    let names = table(bytes, b"name")?;
    let count = usize::from(u16_at(names, 2)?);
    let start = usize::from(u16_at(names, 4)?);
    let records = names.get(6..6 + 12 * count)?;
    let read_name = |id| {
        records
            .chunks_exact(12)
            .filter_map(|record| {
                if u16_at(record, 6)? != id {
                    return None;
                }
                let platform = u16_at(record, 0)?;
                let language = u16_at(record, 4)?;
                let offset = start + usize::from(u16_at(record, 10)?);
                let size = usize::from(u16_at(record, 8)?);
                let data = names.get(offset..offset + size)?;
                let (rank, value) = match platform {
                    0 | 3 if size % 2 == 0 => {
                        let words = data
                            .chunks_exact(2)
                            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                            .collect::<Vec<_>>();
                        (
                            u8::from(language != 0x0409),
                            String::from_utf16(&words).ok()?,
                        )
                    }
                    1 if data.is_ascii() => (2, String::from_utf8(data.to_vec()).ok()?),
                    _ => return None,
                };
                (!value.is_empty()).then_some((rank, value))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, value)| value)
    };
    let family = read_name(16).or_else(|| read_name(1))?;
    let full_name = read_name(4).unwrap_or_else(|| family.clone());
    let style = read_name(17)
        .or_else(|| read_name(2))
        .unwrap_or_else(|| "Regular".into());
    let flags = table(bytes, b"OS/2")
        .and_then(|os2| u16_at(os2, 62))
        .unwrap_or(0);
    Some(mead_host::linux_canvas::InstalledFont {
        family,
        full_name,
        style,
        bold: flags & 32 != 0,
        italic: flags & 1 != 0,
    })
}

pub(super) fn metrics(bytes: &[u8]) -> Option<[u16; 10]> {
    let head = table(bytes, b"head")?;
    let hhea = table(bytes, b"hhea")?;
    let os2 = table(bytes, b"OS/2").unwrap_or_default();
    let post = table(bytes, b"post").unwrap_or_default();
    let units = u16_at(head, 18)?;
    let ascent = (u16_at(hhea, 4)? as i16).max(0) as u16;
    let descent = (u16_at(hhea, 6)? as i16).unsigned_abs();
    let line_gap = u16_at(hhea, 8)?;
    let version = u16_at(os2, 0).unwrap_or_default();
    let height = |offset, fallback| {
        if version >= 2 {
            u16_at(os2, offset).unwrap_or(fallback)
        } else {
            fallback
        }
    };
    Some([
        units,
        ascent,
        descent,
        line_gap,
        height(88, ascent),
        height(86, units / 2),
        u16_at(post, 8).unwrap_or(0),
        u16_at(post, 10).unwrap_or(0),
        u16_at(os2, 28).unwrap_or(0),
        u16_at(os2, 26).unwrap_or(0),
    ])
}

fn format12(map: &[u8], codepoint: u32) -> Option<u16> {
    let size = u32_at(map, 4)? as usize;
    let count = u32_at(map, 12)? as usize;
    let records = map.get(16..size)?.get(..count.checked_mul(12)?)?;
    let groups = records.as_chunks::<12>().0;
    let index = groups
        .partition_point(|group| u32::from_be_bytes(group[4..8].try_into().unwrap()) < codepoint);
    let group = groups.get(index)?;
    let start = u32_at(group, 0)?;
    let glyph = u32_at(group, 8)?.checked_add(codepoint.checked_sub(start)?)?;
    u16::try_from(glyph).ok()
}

fn format4(map: &[u8], codepoint: u32) -> Option<u16> {
    let codepoint = u16::try_from(codepoint).ok()?;
    let size = usize::from(u16_at(map, 2)?);
    let map = map.get(..size)?;
    let count = usize::from(u16_at(map, 6)?) / 2;
    let start_codes = 16 + count * 2;
    for index in 0..count {
        let slot = index * 2;
        if codepoint > u16_at(map, 14 + slot)? {
            continue;
        }
        let start = u16_at(map, start_codes + slot)?;
        let delta = u16_at(map, start_codes + count * 2 + slot)?;
        let range_slot = start_codes + count * 4 + slot;
        let range = usize::from(u16_at(map, range_slot)?);
        let index = codepoint.checked_sub(start)?;
        return if range == 0 {
            Some(codepoint.wrapping_add(delta))
        } else {
            let glyph = u16_at(map, range_slot + range + usize::from(index) * 2)?;
            Some(if glyph == 0 {
                0
            } else {
                glyph.wrapping_add(delta)
            })
        };
    }
    None
}

pub(super) fn glyph(bytes: &[u8], codepoint: u32) -> u16 {
    let Some(cmap) = table(bytes, b"cmap") else {
        return 0;
    };
    let count = usize::from(u16_at(cmap, 2).unwrap_or(0));
    let Some(records) = cmap.get(4..4 + count * 8) else {
        return 0;
    };
    for format in [12, 4] {
        for entry in records.chunks_exact(8) {
            let platform = u16_at(entry, 0);
            let encoding = u16_at(entry, 2);
            if platform != Some(0) && !(platform == Some(3) && matches!(encoding, Some(1 | 10))) {
                continue;
            }
            let offset = u32_at(entry, 4).unwrap_or(u32::MAX) as usize;
            let Some(map) = cmap.get(offset..) else {
                continue;
            };
            if u16_at(map, 0) != Some(format) {
                continue;
            }
            let glyph = if format == 12 {
                format12(map, codepoint)
            } else {
                format4(map, codepoint)
            };
            if let Some(glyph) = glyph.filter(|&glyph| glyph != 0) {
                return glyph;
            }
        }
    }
    0
}

pub(super) fn font_type(bytes: &[u8]) -> u32 {
    match bytes.get(..4) {
        Some(b"OTTO") => 0,
        Some(b"\x00\x01\x00\x00" | b"true") => 1,
        Some(b"ttcf") => 2,
        _ => 6,
    }
}

pub(super) fn glyph_count(bytes: &[u8]) -> u16 {
    table(bytes, b"maxp")
        .and_then(|maxp| u16_at(maxp, 4))
        .unwrap_or(0)
}

fn advance_and_bearing(header: &[u8], data: &[u8], glyph: usize) -> Option<(u32, i32)> {
    let full = usize::from(u16_at(header, 34)?);
    let last = full.checked_sub(1)?;
    let advance = u32::from(u16_at(data, glyph.min(last) * 4)?);
    let bearing_offset = if glyph < full {
        glyph * 4 + 2
    } else {
        full * 4 + (glyph - full) * 2
    };
    let bearing = i32::from(u16_at(data, bearing_offset)? as i16);
    Some((advance, bearing))
}

pub(super) fn horizontal_advance(bytes: &[u8], glyph: u16) -> Option<u32> {
    if glyph >= glyph_count(bytes) {
        return None;
    }
    advance_and_bearing(table(bytes, b"hhea")?, table(bytes, b"hmtx")?, glyph.into())
        .map(|(advance, _)| advance)
}

pub(super) fn glyph_record(bytes: &[u8], glyph: u16) -> Option<&[u8]> {
    if glyph >= glyph_count(bytes) {
        return None;
    }
    let glyph = usize::from(glyph);
    let head = table(bytes, b"head")?;
    let loca = table(bytes, b"loca")?;
    let glyf = table(bytes, b"glyf")?;
    let offset = |index| match u16_at(head, 50)? {
        0 => Some(usize::from(u16_at(loca, index * 2)?) * 2),
        1 => Some(u32_at(loca, index * 4)? as usize),
        _ => None,
    };
    glyf.get(offset(glyph)?..offset(glyph + 1)?)
}

pub(super) fn design_metrics(bytes: &[u8], glyph: u16) -> Option<[i32; 7]> {
    let record = glyph_record(bytes, glyph)?;
    let glyph = usize::from(glyph);
    let (width, height, ymax) = if record.is_empty() {
        (0, 0, 0)
    } else {
        let read = |index| Some(i32::from(u16_at(record, index)? as i16));
        let ymax = read(8)?;
        (read(6)? - read(2)?, ymax - read(4)?, ymax)
    };
    let (advance, left) =
        advance_and_bearing(table(bytes, b"hhea")?, table(bytes, b"hmtx")?, glyph)?;
    let right = advance as i32 - left - width;
    let (advance_vertical, top) = match (table(bytes, b"vhea"), table(bytes, b"vmtx")) {
        (Some(header), Some(data)) => advance_and_bearing(header, data, glyph)?,
        _ => {
            let [_, ascent, descent, ..] = metrics(bytes)?;
            (
                u32::from(ascent) + u32::from(descent),
                i32::from(ascent) - ymax,
            )
        }
    };
    let bottom = advance_vertical as i32 - top - height;
    Some([
        left,
        advance as i32,
        right,
        top,
        advance_vertical as i32,
        bottom,
        top + ymax,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format12_maps_supplementary_characters_and_rejects_truncated_groups() {
        let mut map = vec![0u8; 28];
        map[..2].copy_from_slice(&12u16.to_be_bytes());
        map[4..8].copy_from_slice(&28u32.to_be_bytes());
        map[12..16].copy_from_slice(&1u32.to_be_bytes());
        map[16..20].copy_from_slice(&0x1f600u32.to_be_bytes());
        map[20..24].copy_from_slice(&0x1f602u32.to_be_bytes());
        map[24..28].copy_from_slice(&32u32.to_be_bytes());
        assert_eq!(format12(&map, 0x1f601), Some(33));
        assert_eq!(format12(&map, 0x1f5ff), None);
        assert_eq!(format12(&map, 0x1f603), None);
        assert_eq!(format12(&map[..27], 0x1f601), None);
    }
}
