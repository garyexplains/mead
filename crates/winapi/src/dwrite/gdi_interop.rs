use super::bitmap_target::bitmap_target;
use super::{
    E_INVALIDARG, Font, Object, Payload, create, families, guid, match_key, style, weight,
};
use std::ptr;

pub(super) const IID: u128 = guid(
    0x1edd9491,
    0x9853,
    0x4299,
    [0x89, 0x8f, 0x64, 0x32, 0x98, 0x3b, 0x6f, 0x3a],
);
const DWRITE_E_NOFONT: i32 = 0x8898_5002u32 as i32;

#[repr(C)]
struct LogFont {
    dimensions: [i32; 4],
    weight: i32,
    italic: u8,
    underline: u8,
    strikeout: u8,
    charset: u8,
    output_precision: u8,
    clip_precision: u8,
    quality: u8,
    pitch_and_family: u8,
    face_name: [u16; 32],
}

pub(super) unsafe extern "win64" fn gdi_interop(_this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::GdiInterop) }
}

unsafe extern "win64" fn create_font(
    _this: *mut Object,
    log_font: *const LogFont,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if log_font.is_null() {
        return E_INVALIDARG;
    }
    let log_font = unsafe { log_font.read_unaligned() };
    let length = log_font
        .face_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(32);
    let name = String::from_utf16_lossy(&log_font.face_name[..length]);
    let requested_weight = log_font.weight.clamp(0, 1000) as u32;
    let requested_style = if log_font.italic != 0 { 2 } else { 0 };
    let Some((family, font)) = match_font(&name, requested_weight, requested_style) else {
        return DWRITE_E_NOFONT;
    };
    unsafe {
        create(
            out,
            Payload::Font(families().clone(), family.clone(), font.clone()),
        )
    }
}

fn match_font(
    name: &str,
    weight: u32,
    style: u32,
) -> Option<(
    &'static std::sync::Arc<super::FontFamily>,
    &'static std::sync::Arc<Font>,
)> {
    let name = name.to_lowercase();
    let family = families()
        .iter()
        .find(|family| family.name.to_lowercase() == name)?;
    let font = family
        .fonts
        .iter()
        .min_by_key(|font| match_key(font, weight, style))?;
    Some((family, font))
}

fn describe(font: &Font) -> LogFont {
    let mut log_font = LogFont {
        dimensions: [0; 4],
        weight: weight(font) as i32,
        italic: u8::from(style(font) != 0),
        underline: 0,
        strikeout: 0,
        charset: 1,          // DEFAULT_CHARSET
        output_precision: 8, // OUT_OUTLINE_PRECIS
        clip_precision: 0,
        quality: 0,
        pitch_and_family: 0,
        face_name: [0; 32],
    };
    let mut offset = 0;
    for character in font.metadata().family.chars() {
        let mut buffer = [0; 2];
        let encoded = character.encode_utf16(&mut buffer);
        if offset + encoded.len() >= log_font.face_name.len() {
            break;
        }
        log_font.face_name[offset..offset + encoded.len()].copy_from_slice(encoded);
        offset += encoded.len();
    }
    log_font
}

unsafe extern "win64" fn convert_font(
    _this: *mut Object,
    font: *const Object,
    out: *mut LogFont,
    system: *mut i32,
) -> i32 {
    if out.is_null() || system.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        out.write_unaligned(std::mem::zeroed());
        system.write_unaligned(0);
    }
    if font.is_null() || unsafe { (*font).vtable } != super::FONT_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let Payload::Font(_, _, font) = (unsafe { &(*font).payload }) else {
        return E_INVALIDARG;
    };
    unsafe {
        out.write_unaligned(describe(font));
        system.write_unaligned(i32::from(matches!(**font, Font::Installed(_))));
    }
    0
}

unsafe extern "win64" fn convert_face(
    _this: *mut Object,
    face: *const Object,
    out: *mut LogFont,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(std::mem::zeroed()) };
    if face.is_null() || unsafe { (*face).vtable } != super::FACE_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let Payload::Face(font, ..) = (unsafe { &(*face).payload }) else {
        return E_INVALIDARG;
    };
    unsafe { out.write_unaligned(describe(font)) };
    0
}

unsafe extern "win64" fn face_from_dc(_this: *mut Object, dc: usize, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let Some((name, weight, italic)) = crate::user32::linux_gdi::selected_logical_font(dc) else {
        return E_INVALIDARG;
    };
    let Some((_, font)) = match_font(&name, weight, if italic { 2 } else { 0 }) else {
        return DWRITE_E_NOFONT;
    };
    let Ok(bytes) = font.bytes() else {
        return super::DWRITE_E_FILEFORMAT;
    };
    if super::sfnt::font_type(&bytes) == 6 {
        return super::DWRITE_E_FILEFORMAT;
    }
    unsafe { create(out, Payload::Face(font.clone(), bytes, 0, 0)) }
}

use super::{Vtable, add_ref, query, release};
vtable!(pub(super) VTABLE, 8; create_font, convert_font, convert_face, face_from_dc, bitmap_target);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdi_interop_converts_logical_fonts_through_factory_vtable() {
        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(
                super::super::DWriteCreateFactory(0, &super::super::FACTORY, &mut factory),
                0
            );
            let get: unsafe extern "win64" fn(*mut Object, *mut *mut Object) -> i32 =
                std::mem::transmute((*factory).vtable.add(17).read());
            let mut interop = ptr::null_mut();
            assert_eq!(get(factory, &mut interop), 0);
            let mut interface = ptr::null_mut();
            assert_eq!(query(interop, &IID, &mut interface), 0);
            assert_eq!(interface, interop);
            assert_eq!(release(interface), 1);

            let mut font = interop;
            assert_eq!(create_font(interop, ptr::null(), &mut font), E_INVALIDARG);
            assert!(font.is_null());
            let empty: LogFont = std::mem::zeroed();
            assert_eq!(create_font(interop, &empty, &mut font), DWRITE_E_NOFONT);
            assert!(font.is_null());

            if let Some(sample) = families()
                .iter()
                .flat_map(|f| &f.fonts)
                .find(|font| font.metadata().family.encode_utf16().count() < 32)
            {
                let requested = describe(sample);
                assert_eq!(create_font(interop, &requested, &mut font), 0);
                let mut result: LogFont = std::mem::zeroed();
                let mut system = 0;
                assert_eq!(convert_font(interop, font, &mut result, &mut system), 0);
                assert_eq!(result.face_name, requested.face_name);
                assert_eq!(system, 1);
                assert_eq!(release(font), 0);
            }
            assert_eq!(release(interop), 0);
            release(factory);
        }
    }
}
