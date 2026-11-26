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

pub(super) fn select_face(bytes: std::sync::Arc<[u8]>, index: u32) -> Option<std::sync::Arc<[u8]>> {
    if !bytes.starts_with(b"ttcf") {
        return (index == 0).then_some(bytes);
    }
    let count = u32_at(&bytes, 8)?;
    if index >= count {
        return None;
    }
    let entry = 12usize.checked_add((index as usize).checked_mul(4)?)?;
    let offset = u32_at(&bytes, entry)? as usize;
    let directory = bytes.get(offset..)?;
    if !matches!(directory.get(..4), Some(b"\0\x01\0\0" | b"true" | b"OTTO")) {
        return None;
    }
    let tables = usize::from(u16_at(directory, 4)?);
    for record in directory.get(12..12 + tables * 16)?.chunks_exact(16) {
        let start = u32_at(record, 8)? as usize;
        let size = u32_at(record, 12)? as usize;
        bytes.get(start..start.checked_add(size)?)?;
    }
    if index == 0 {
        return Some(bytes);
    }
    // The SFNT readers and HarfBuzz use collection face zero. Select the
    // requested directory in the private copy, retaining absolute offsets.
    let mut selected = bytes.to_vec();
    selected.copy_within(entry..entry + 4, 12);
    Some(selected.into())
}

fn table<'a>(bytes: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
    sfnt_data(bytes, u32::from_le_bytes(*tag))
}

pub(super) fn gasp_flags(bytes: &[u8], pixels_per_em: f32) -> u16 {
    let Some(data) = table(bytes, b"gasp") else {
        return 0;
    };
    if !matches!(u16_at(data, 0), Some(0 | 1)) {
        return 0;
    }
    let count = usize::from(u16_at(data, 2).unwrap_or(0));
    let Some(ranges) = data.get(4..4 + count * 4) else {
        return 0;
    };
    let mut flags = 0;
    for range in ranges.chunks_exact(4) {
        flags = u16::from_be_bytes([range[2], range[3]]);
        if pixels_per_em <= f32::from(u16::from_be_bytes([range[0], range[1]])) {
            break;
        }
    }
    flags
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

pub(super) fn horizontal_kerning(bytes: &[u8], left: u16, right: u16) -> i32 {
    table(bytes, b"kern")
        .and_then(|data| kerning_value(data, left, right))
        .unwrap_or(0)
}

fn kerning_value(mut data: &[u8], left: u16, right: u16) -> Option<i32> {
    if u16_at(data, 0)? != 0 {
        return None;
    }
    let count = u16_at(data, 2)?;
    data = data.get(4..)?;
    let key = (u32::from(left) << 16) | u32::from(right);
    let mut adjustment = 0;
    for _ in 0..count {
        let length = usize::from(u16_at(data, 2)?);
        if length < 6 {
            return None;
        }
        let subtable = data.get(..length)?;
        data = data.get(length..)?;
        let coverage = u16_at(subtable, 4)?;
        // Format 0, horizontal, with neither minimum nor cross-stream values.
        if u16_at(subtable, 0)? != 0 || coverage & !8 != 1 {
            continue;
        }
        let count = usize::from(u16_at(subtable, 6)?);
        let pairs = subtable.get(14..14 + count * 6)?;
        let (mut first, mut end) = (0, count);
        while first < end {
            let middle = first + (end - first) / 2;
            let offset = middle * 6;
            match u32_at(pairs, offset)?.cmp(&key) {
                std::cmp::Ordering::Less => first = middle + 1,
                std::cmp::Ordering::Greater => end = middle,
                std::cmp::Ordering::Equal => {
                    let value = i32::from(u16_at(pairs, offset + 4)? as i16);
                    adjustment = if coverage & 8 != 0 { value } else { adjustment + value };
                    break;
                }
            }
        }
    }
    Some(adjustment)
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


#[cfg(test)]
mod kerning_tests {
    use super::*;

    #[test]
    fn horizontal_pairs_handle_signed_adjustments_and_truncation() {
        let data: Vec<_> = [
            0u16, 1, // Table version and subtable count.
            0, 26, 1, // Subtable version, length, and horizontal coverage.
            2, 12, 1, 0, // Pair count and search fields.
            1, 2, (-40i16) as u16,
            1, 3, 10,
        ].into_iter().flat_map(u16::to_be_bytes).collect();
        assert_eq!(kerning_value(&data, 1, 2), Some(-40));
        assert_eq!(kerning_value(&data, 1, 3), Some(10));
        assert_eq!(kerning_value(&data, 3, 1), Some(0));
        assert_eq!(kerning_value(&data[..data.len() - 1], 1, 2), None);
    }
}


#[test]
fn selects_nonzero_collection_face_without_modifying_original() {
    let mut bytes = vec![0; 84];
    bytes[..4].copy_from_slice(b"ttcf");
    bytes[4..8].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    bytes[8..12].copy_from_slice(&2u32.to_be_bytes());
    for (index, offset) in [20usize, 48].into_iter().enumerate() {
        let entry = 12 + index * 4;
        bytes[entry..entry + 4].copy_from_slice(&(offset as u32).to_be_bytes());
        bytes[offset..offset + 4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        bytes[offset + 4..offset + 6].copy_from_slice(&1u16.to_be_bytes());
        bytes[offset + 12..offset + 16].copy_from_slice(b"test");
        let data = 76 + index * 4;
        bytes[offset + 20..offset + 24].copy_from_slice(&(data as u32).to_be_bytes());
        bytes[offset + 24..offset + 28].copy_from_slice(&4u32.to_be_bytes());
        bytes[data] = index as u8 + 1;
    }
    let original: std::sync::Arc<[u8]> = bytes.into();
    let selected = select_face(original.clone(), 1).unwrap();
    assert_eq!(table(&original, b"test"), Some(&[1, 0, 0, 0][..]));
    assert_eq!(table(&selected, b"test"), Some(&[2, 0, 0, 0][..]));
    assert!(select_face(original, 2).is_none());
}
