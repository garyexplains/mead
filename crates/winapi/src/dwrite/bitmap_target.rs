use super::{E_INVALIDARG, Object, Payload, Vtable, add_ref, create, guid, query, release};
use crate::user32::{CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject};
use std::{
    ptr,
    sync::{Mutex, MutexGuard},
};

pub(super) const IID: u128 = guid(
    0x5e5a32a3,
    0x8dff,
    0x4773,
    [0x9f, 0xf6, 0x06, 0x96, 0xea, 0xb7, 0x72, 0x67],
);
const E_OUTOFMEMORY: i32 = 0x8007_000eu32 as i32;
const IDENTITY: [f32; 6] = [1., 0., 0., 1., 0., 0.];

pub(super) struct Target {
    dc: usize,
    bitmap: usize,
    size: [i32; 2],
    pixels_per_dip: f32,
    transform: [f32; 6],
}

impl Target {
    fn resize(&mut self, width: u32, height: u32) -> Result<(), i32> {
        let width = i32::try_from(width).map_err(|_| E_INVALIDARG)?;
        let height = i32::try_from(height).map_err(|_| E_INVALIDARG)?;
        if self.bitmap != 0 && self.size == [width, height] {
            return Ok(());
        }
        // Keep a selected bitmap even when the logical drawable is empty.
        let info = [
            40,
            width.max(1),
            -height.max(1),
            (32 << 16) | 1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut bits = ptr::null_mut();
        let bitmap = unsafe { CreateDIBSection(self.dc, info.as_ptr().cast(), 0, &mut bits, 0, 0) };
        if bitmap == 0 {
            return Err(E_OUTOFMEMORY);
        }
        if SelectObject(self.dc, bitmap) == 0 {
            DeleteObject(bitmap);
            return Err(E_INVALIDARG);
        }
        if self.bitmap != 0 {
            DeleteObject(self.bitmap);
        }
        self.bitmap = bitmap;
        self.size = [width, height];
        Ok(())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        DeleteDC(self.dc);
        if self.bitmap != 0 {
            DeleteObject(self.bitmap);
        }
    }
}

pub(super) unsafe extern "win64" fn bitmap_target(
    _this: *mut Object,
    dc: usize,
    width: u32,
    height: u32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let dc = CreateCompatibleDC(dc);
    if dc == 0 {
        return E_INVALIDARG;
    }
    let mut target = Target {
        dc,
        bitmap: 0,
        size: [0; 2],
        pixels_per_dip: 1.,
        transform: IDENTITY,
    };
    if let Err(error) = target.resize(width, height) {
        return error;
    }
    unsafe { create(out, Payload::BitmapTarget(Mutex::new(target))) }
}

unsafe fn target<'a>(this: *mut Object) -> MutexGuard<'a, Target> {
    let Payload::BitmapTarget(target) = (unsafe { &(*this).payload }) else {
        unreachable!()
    };
    target.lock().unwrap()
}

unsafe extern "win64" fn draw(
    this: *mut Object,
    x: f32,
    y: f32,
    measuring: u32,
    run: *const super::raster::GlyphRun,
    params: *mut Object,
    color: u32,
    bounds: *mut [i32; 4],
) -> i32 {
    if !bounds.is_null() {
        unsafe { bounds.write_unaligned([0; 4]) };
    }
    if params.is_null() || unsafe { (*params).vtable } != super::PARAMS_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let Payload::Params(params) = (unsafe { &(*params).payload }) else {
        return E_INVALIDARG;
    };
    let target = unsafe { target(this) };
    let mut analysis = ptr::null_mut();
    let mode = match params.mode {
        0 | 6 => 4,
        mode => mode,
    };
    let result = unsafe {
        super::raster::glyph_analysis(
            this,
            run,
            target.pixels_per_dip,
            &target.transform,
            mode,
            measuring,
            x,
            y,
            &mut analysis,
        )
    };
    if result < 0 {
        return result;
    }
    let result = unsafe { draw_analysis(&target, analysis, mode, params, color, bounds) };
    unsafe { release(analysis) };
    result
}

unsafe fn draw_analysis(
    target: &Target,
    analysis: *mut Object,
    mode: u32,
    params: &super::RenderingParams,
    color: u32,
    bounds: *mut [i32; 4],
) -> i32 {
    let kind = u32::from(mode != 1);
    let mut ink_bounds = [0; 4];
    unsafe { super::raster::alpha_bounds(analysis, kind, &mut ink_bounds) };
    let [left, top, right, bottom] = ink_bounds;
    let rect @ [left, top, right, bottom] = [
        left.max(0),
        top.max(0),
        right.min(target.size[0]),
        bottom.min(target.size[1]),
    ];
    if left >= right || top >= bottom {
        if !bounds.is_null() {
            unsafe { bounds.write_unaligned(ink_bounds) };
        }
        return 0;
    }
    let channels = if kind == 0 { 1 } else { 3 };
    let width = (right - left) as usize;
    let Some(length) = width
        .checked_mul((bottom - top) as usize)
        .and_then(|n| n.checked_mul(channels))
        .and_then(|n| u32::try_from(n).ok())
    else {
        return E_OUTOFMEMORY;
    };
    let mut mask = Vec::new();
    if mask.try_reserve_exact(length as usize).is_err() {
        return E_OUTOFMEMORY;
    }
    mask.resize(length as usize, 0);
    let result =
        unsafe { super::raster::alpha_texture(analysis, kind, &rect, mask.as_mut_ptr(), length) };
    if result < 0 {
        return result;
    }
    let [red, green, blue, _] = color.to_le_bytes();
    let clear_type = if params.geometry == 0 {
        0.
    } else {
        params.cleartype
    };
    let written = crate::user32::linux_gdi::with_native_bitmap(target.bitmap, |pixels, stride| {
        for (row, mask) in mask.chunks_exact(width * channels).enumerate() {
            let start = (top as usize + row) * stride + left as usize;
            for (pixel, mask) in pixels[start..start + width]
                .iter_mut()
                .zip(mask.chunks_exact(channels))
            {
                let mut coverage = [mask[0]; 3];
                if channels == 3 {
                    coverage.copy_from_slice(mask);
                    if params.geometry == 1 {
                        coverage.reverse();
                    }
                }
                let gray = coverage.iter().map(|&v| f32::from(v)).sum::<f32>() / 3.;
                let [b, g, r, alpha] = pixel.get_mut().to_le_bytes();
                let blend = |old: u8, new: u8, coverage: u8| {
                    let a = (gray + (f32::from(coverage) - gray) * clear_type) / 255.;
                    (f32::from(old) + (f32::from(new) - f32::from(old)) * a).round() as u8
                };
                *pixel.get_mut() = u32::from_le_bytes([
                    blend(b, blue, coverage[0]),
                    blend(g, green, coverage[1]),
                    blend(r, red, coverage[2]),
                    alpha,
                ]);
            }
        }
    });
    if !written {
        return E_INVALIDARG;
    }
    if !bounds.is_null() {
        unsafe { bounds.write_unaligned(ink_bounds) };
    }
    0
}

unsafe extern "win64" fn memory_dc(this: *mut Object) -> usize {
    unsafe { target(this) }.dc
}
unsafe extern "win64" fn pixels_per_dip(this: *mut Object) -> f32 {
    unsafe { target(this) }.pixels_per_dip
}
unsafe extern "win64" fn set_pixels_per_dip(this: *mut Object, value: f32) -> i32 {
    if !value.is_finite() || value <= 0. {
        return E_INVALIDARG;
    }
    unsafe { target(this) }.pixels_per_dip = value;
    0
}
unsafe extern "win64" fn get_transform(this: *mut Object, out: *mut [f32; 6]) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(target(this).transform) };
    0
}
unsafe extern "win64" fn set_transform(this: *mut Object, transform: *const [f32; 6]) -> i32 {
    let transform = if transform.is_null() {
        IDENTITY
    } else {
        unsafe { transform.read_unaligned() }
    };
    unsafe { target(this) }.transform = transform;
    0
}
unsafe extern "win64" fn size(this: *mut Object, out: *mut [i32; 2]) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(target(this).size) };
    0
}
unsafe extern "win64" fn resize(this: *mut Object, width: u32, height: u32) -> i32 {
    unsafe { target(this) }
        .resize(width, height)
        .err()
        .unwrap_or(0)
}

vtable!(pub(super) VTABLE, 11; draw, memory_dc, pixels_per_dip, set_pixels_per_dip,
    get_transform, set_transform, size, resize);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draw_glyph_run_blends_into_the_selected_dib() {
        use super::super::{default_params, families, raster::GlyphRun, sfnt};

        let Some((font, bytes, glyph)) = families()
            .iter()
            .flat_map(|family| &family.fonts)
            .find_map(|font| {
                let bytes = font.bytes().ok()?;
                let glyph = sfnt::glyph(&bytes, 'A' as u32);
                (glyph != 0 && sfnt::glyph_record(&bytes, glyph).is_some())
                    .then(|| (font.clone(), bytes, glyph))
            })
        else {
            return;
        };
        unsafe {
            let mut face = ptr::null_mut();
            let mut params = ptr::null_mut();
            let mut object = ptr::null_mut();
            assert_eq!(create(&mut face, Payload::Face(font, bytes, 0, 0)), 0);
            assert_eq!(default_params(ptr::null_mut(), &mut params), 0);
            assert_eq!(bitmap_target(ptr::null_mut(), 0, 32, 32, &mut object), 0);
            let run = GlyphRun {
                face,
                em: 20.,
                count: 1,
                glyphs: &glyph,
                advances: ptr::null(),
                offsets: ptr::null(),
                sideways: 0,
                direction: 0,
            };
            let mut bounds = [0; 4];
            let draw: unsafe extern "win64" fn(
                *mut Object,
                f32,
                f32,
                u32,
                *const GlyphRun,
                *mut Object,
                u32,
                *mut [i32; 4],
            ) -> i32 = std::mem::transmute((*object).vtable.add(3).read());
            assert_eq!(
                draw(object, 4., 24., 0, &run, params, 0x0000ff, &mut bounds),
                0
            );
            assert!(bounds[0] < bounds[2] && bounds[1] < bounds[3]);
            let bitmap = target(object).bitmap;
            assert!(crate::user32::linux_gdi::with_native_bitmap(
                bitmap,
                |pixels, _| {
                    assert!(
                        pixels
                            .iter_mut()
                            .any(|pixel| *pixel.get_mut() & 0xff0000 != 0)
                    );
                    assert!(
                        pixels
                            .iter_mut()
                            .all(|pixel| *pixel.get_mut() & 0xffff == 0)
                    );
                }
            ));
            assert_eq!(release(object), 0);
            assert_eq!(release(params), 0);
            assert_eq!(release(face), 0);
        }
    }

    #[test]
    fn bitmap_target_keeps_dc_across_resize_and_releases_it() {
        unsafe {
            let mut interop = ptr::null_mut();
            assert_eq!(
                super::super::gdi_interop::gdi_interop(ptr::null_mut(), &mut interop),
                0
            );
            let create: unsafe extern "win64" fn(
                *mut Object,
                usize,
                u32,
                u32,
                *mut *mut Object,
            ) -> i32 = std::mem::transmute((*interop).vtable.add(7).read());
            let mut object = ptr::null_mut();
            assert_eq!(create(interop, 0, 8, 12, &mut object), 0);
            assert_eq!(release(interop), 0);
            let dc = memory_dc(object);
            let bitmap = target(object).bitmap;
            let mut extent = [0; 2];
            assert_eq!(size(object, &mut extent), 0);
            assert_eq!(extent, [8, 12]);
            assert_eq!(resize(object, u32::MAX, 12), E_INVALIDARG);
            assert_eq!(target(object).bitmap, bitmap);
            assert_eq!(resize(object, 12, 6), 0);
            assert_eq!(memory_dc(object), dc);
            assert_ne!(target(object).bitmap, bitmap);
            assert_eq!(size(object, &mut extent), 0);
            assert_eq!(extent, [12, 6]);
            assert_eq!(release(object), 0);
            assert_eq!(CreateCompatibleDC(dc), 0);
        }
    }
}
