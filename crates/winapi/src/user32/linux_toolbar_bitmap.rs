//! Decode Win32 DIB resources used by toolbar buttons.

use mead_host::linux_canvas::Canvas;

#[derive(Clone)]
pub(super) struct Image {
    pub(super) width: usize,
    pub(super) height: usize,
    pub(super) pixels: Vec<u32>,
}

pub(super) unsafe fn resource(module: usize, name: *const u16) -> Option<Image> {
    let (pointer, size) = unsafe { crate::resources::find_resource_by_name_or_id(module, 2, name) }?;
    decode(unsafe { std::slice::from_raw_parts(pointer, size) })
}

fn decode(bytes: &[u8]) -> Option<Image> {
    let word = |at| Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let dword = |at| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let header = dword(0)? as usize;
    let width = usize::try_from(dword(4)? as i32).ok()?;
    let signed_height = dword(8)? as i32;
    let height = signed_height.unsigned_abs() as usize;
    let depth = usize::from(word(14)?);
    if header < 40
        || width == 0
        || height == 0
        || width > 16384
        || height > 4096
        || word(12)? != 1
        || dword(16)? != 0
        || !matches!(depth, 1 | 4 | 8 | 24 | 32)
    {
        return None;
    }
    let count = width.checked_mul(height)?;
    if count > 4_194_304 {
        return None;
    }
    let colors = match (depth, dword(32)? as usize) {
        (1 | 4 | 8, 0) => 1 << depth,
        (1 | 4 | 8, count) if count <= 1 << depth => count,
        (24 | 32, count) => count,
        _ => return None,
    };
    let offset = header.checked_add(colors.checked_mul(4)?)?;
    let stride = (width * depth).div_ceil(32) * 4;
    let data = bytes.get(offset..offset.checked_add(stride * height)?)?;
    let alpha = depth == 32 && data.chunks_exact(4).any(|pixel| pixel[3] != 0);
    let color = |bgr: &[u8]| u32::from(bgr[2]) << 16 | u32::from(bgr[1]) << 8 | u32::from(bgr[0]);
    let mut pixels = Vec::with_capacity(count);
    for y in 0..height {
        let row_index = if signed_height < 0 { y } else { height - 1 - y };
        let row = &data[row_index * stride..][..stride];
        for x in 0..width {
            let rgb = match depth {
                24 => color(&row[x * 3..]),
                32 => color(&row[x * 4..]),
                _ => {
                    let bit = x * depth;
                    let index =
                        usize::from(row[bit / 8] >> (8 - depth - bit % 8)) & ((1 << depth) - 1);
                    if index >= colors {
                        return None;
                    }
                    color(bytes.get(header + index * 4..header + index * 4 + 4)?)
                }
            };
            let opacity = if alpha { row[x * 4 + 3] } else { 255 };
            pixels.push(u32::from(opacity) << 24 | rgb);
        }
    }
    Some(Image {
        width,
        height,
        pixels,
    })
}

impl Image {
    pub(super) fn from_icon_dib(bytes: &[u8]) -> Option<Self> {
        let read = |offset| {
            Some(u32::from_le_bytes(
                bytes.get(offset..offset + 4)?.try_into().ok()?,
            ))
        };
        let height = read(8)? as i32;
        if height <= 0 || height % 2 != 0 || bytes.len() > 16 * 1024 * 1024 {
            return None;
        }
        let mut dib = bytes.to_vec();
        dib[8..12].copy_from_slice(&(height / 2).to_le_bytes());
        let mut image = decode(&dib)?;
        let depth = u16::from_le_bytes(bytes.get(14..16)?.try_into().ok()?) as usize;
        let colors = read(32)? as usize;
        let colors = if depth <= 8 && colors == 0 {
            1 << depth
        } else {
            colors
        };
        let palette_end = (read(0)? as usize).checked_add(colors.checked_mul(4)?)?;
        let color_stride = (image.width * depth).div_ceil(32) * 4;
        let mask_stride = image.width.div_ceil(32) * 4;
        let mask = bytes.get(palette_end + color_stride * image.height..);
        let uses_alpha = depth == 32
            && bytes
                .get(palette_end..palette_end + color_stride * image.height)?
                .chunks_exact(4)
                .any(|pixel| pixel[3] != 0);
        if !uses_alpha {
            let mask = mask?.get(..mask_stride * image.height)?;
            for y in 0..image.height {
                let row = &mask[(image.height - y - 1) * mask_stride..];
                for x in 0..image.width {
                    if row[x / 8] & (128 >> (x % 8)) != 0 {
                        image.pixels[y * image.width + x] &= 0x00ff_ffff;
                    }
                }
            }
        }
        Some(image)
    }

    pub(super) fn tiles(self, count: usize) -> Option<Vec<Image>> {
        if count == 0 || self.width % count != 0 {
            return None;
        }
        let width = self.width / count;
        Some(
            (0..count)
                .map(|column| {
                    let left = column * width;
                    let pixels = self
                        .pixels
                        .chunks_exact(self.width)
                        .flat_map(|row| row[left..left + width].iter().copied())
                        .collect();
                    Image {
                        width,
                        height: self.height,
                        pixels,
                    }
                })
                .collect(),
        )
    }

    pub(super) fn draw(
        &self,
        canvas: &Canvas<'_>,
        bounds: [i32; 4],
        size: (i32, i32),
        face: u32,
        enabled: bool,
    ) {
        let [left, top, right, bottom] = bounds;
        let (width, height) = (size.0.min(right - left), size.1.min(bottom - top));
        if width <= 0 || height <= 0 {
            return;
        }
        let x = left + (right - left - width) / 2;
        let y = top + (bottom - top - height) / 2;
        for dy in 0..height {
            for dx in 0..width {
                let index = dy as usize * self.height / height as usize * self.width
                    + dx as usize * self.width / width as usize;
                let pixel = self.pixels[index];
                let mut alpha = pixel >> 24;
                if alpha == 0 || pixel & 0xffffff == 0xc0c0c0 {
                    continue;
                }
                if !enabled {
                    alpha /= 2;
                }
                let mut rgb = 0;
                for shift in [0, 8, 16] {
                    let source = pixel >> shift & 255;
                    let background = face >> shift & 255;
                    rgb |= ((source * alpha + background * (255 - alpha) + 127) / 255) << shift;
                }
                canvas.fill([x + dx, y + dy, x + dx + 1, y + dy + 1], rgb);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bottom_up_indexed_toolbar_strip_and_splits_tiles() {
        let mut image = vec![0; 40];
        image[0..4].copy_from_slice(&40u32.to_le_bytes());
        image[4..8].copy_from_slice(&2i32.to_le_bytes());
        image[8..12].copy_from_slice(&2i32.to_le_bytes());
        image[12..14].copy_from_slice(&1u16.to_le_bytes());
        image[14..16].copy_from_slice(&4u16.to_le_bytes());
        image[32..36].copy_from_slice(&2u32.to_le_bytes());
        image.extend_from_slice(&[192, 192, 192, 0, 0, 0, 255, 0]);
        image.extend_from_slice(&[0x01, 0, 0, 0, 0x10, 0, 0, 0]);

        let tiles = decode(&image).unwrap().tiles(2).unwrap();
        assert_eq!(tiles[0].pixels, [0xffff0000, 0xffc0c0c0]);
        assert_eq!(tiles[1].pixels, [0xffc0c0c0, 0xffff0000]);
        assert!(decode(&image[..image.len() - 1]).is_none());
    }
}
