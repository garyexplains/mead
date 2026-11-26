//! OpenType shaping through the host HarfBuzz library.
use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::{c_char, c_void},
    ptr,
    sync::OnceLock,
};

type Handle = usize;
type DropHandle = unsafe extern "C" fn(Handle);

struct Api {
    blob: unsafe extern "C" fn(*const u8, u32, u32, *mut c_void, Option<DropHandle>) -> Handle,
    drop_blob: DropHandle,
    face: unsafe extern "C" fn(Handle, u32) -> Handle,
    drop_face: DropHandle,
    font: unsafe extern "C" fn(Handle) -> Handle,
    drop_font: DropHandle,
    ot_functions: unsafe extern "C" fn(Handle),
    buffer: unsafe extern "C" fn() -> Handle,
    drop_buffer: DropHandle,
    text: unsafe extern "C" fn(Handle, *const u16, i32, u32, i32),
    guess: unsafe extern "C" fn(Handle),
    direction: unsafe extern "C" fn(Handle, u32),
    script_from_tag: unsafe extern "C" fn(u32) -> u32,
    set_script: unsafe extern "C" fn(Handle, u32),
    language: unsafe extern "C" fn(*const c_char, i32) -> Handle,
    set_language: unsafe extern "C" fn(Handle, Handle),
    shape: unsafe extern "C" fn(Handle, Handle, *const Feature, u32),
    glyphs: unsafe extern "C" fn(Handle, *mut u32) -> *const GlyphInfo,
    positions: unsafe extern "C" fn(Handle, *mut u32) -> *const Position,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GlyphInfo {
    pub id: u32,
    mask: u32,
    pub cluster: u32,
    private: [u32; 2],
}

#[repr(C)]
struct Position {
    x_advance: i32,
    y_advance: i32,
    x_offset: i32,
    y_offset: i32,
    _private: u32,
}

#[repr(C)]
pub(super) struct Feature {
    pub tag: u32,
    pub value: u32,
    pub start: u32,
    pub end: u32,
}

pub(super) struct Glyph {
    pub id: u32,
    pub cluster: u32,
    pub advance: i32,
    pub offset: [i32; 2],
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let library = HostLibrary::load("libharfbuzz.so.0")?;
        macro_rules! load {
            ($name:literal) => {
                unsafe { std::mem::transmute(library.symbol($name)?) }
            };
        }
        Some(Api {
            blob: load!("hb_blob_create"),
            drop_blob: load!("hb_blob_destroy"),
            face: load!("hb_face_create"),
            drop_face: load!("hb_face_destroy"),
            font: load!("hb_font_create"),
            drop_font: load!("hb_font_destroy"),
            ot_functions: load!("hb_ot_font_set_funcs"),
            buffer: load!("hb_buffer_create"),
            drop_buffer: load!("hb_buffer_destroy"),
            text: load!("hb_buffer_add_utf16"),
            guess: load!("hb_buffer_guess_segment_properties"),
            direction: load!("hb_buffer_set_direction"),
            script_from_tag: load!("hb_script_from_iso15924_tag"),
            set_script: load!("hb_buffer_set_script"),
            language: load!("hb_language_from_string"),
            set_language: load!("hb_buffer_set_language"),
            shape: load!("hb_shape"),
            glyphs: load!("hb_buffer_get_glyph_infos"),
            positions: load!("hb_buffer_get_glyph_positions"),
        })
    })
    .as_ref()
}

struct Owned(Handle, DropHandle);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { (self.1)(self.0) };
    }
}

pub(super) fn shape(
    data: &[u8],
    text: &[u16],
    rtl: bool,
    sideways: bool,
    script: Option<[u8; 4]>,
    locale: Option<&std::ffi::CStr>,
    features: &[Feature],
) -> Option<Vec<Glyph>> {
    let api = api()?;
    let size = u32::try_from(data.len()).ok()?;
    let length = i32::try_from(text.len()).ok()?;
    unsafe {
        let blob = Owned(
            (api.blob)(data.as_ptr(), size, 1, ptr::null_mut(), None),
            api.drop_blob,
        );
        let face = Owned((api.face)(blob.0, 0), api.drop_face);
        let font = Owned((api.font)(face.0), api.drop_font);
        let buffer = Owned((api.buffer)(), api.drop_buffer);
        (api.ot_functions)(font.0);
        (api.text)(buffer.0, text.as_ptr(), length, 0, length);
        (api.direction)(
            buffer.0,
            if sideways {
                6
            } else if rtl {
                5
            } else {
                4
            },
        );
        if let Some(locale) = locale {
            (api.set_language)(buffer.0, (api.language)(locale.as_ptr(), -1));
        }
        if let Some(script) = script {
            (api.set_script)(buffer.0, (api.script_from_tag)(u32::from_be_bytes(script)));
        }
        (api.guess)(buffer.0);
        (api.shape)(
            font.0,
            buffer.0,
            features.as_ptr(),
            u32::try_from(features.len()).ok()?,
        );
        let mut count = 0;
        let glyphs = (api.glyphs)(buffer.0, &mut count);
        if glyphs.is_null() || count == 0 {
            return None;
        }
        let mut position_count = 0;
        let positions = (api.positions)(buffer.0, &mut position_count);
        if positions.is_null() || position_count != count {
            return None;
        }
        let glyphs = std::slice::from_raw_parts(glyphs, count as usize);
        let positions = std::slice::from_raw_parts(positions, count as usize);
        let mut glyphs: Vec<_> = glyphs
            .iter()
            .zip(positions)
            .map(|(glyph, position)| Glyph {
                id: glyph.id,
                cluster: glyph.cluster,
                advance: if sideways {
                    position.y_advance.saturating_neg()
                } else {
                    position.x_advance
                },
                offset: if sideways {
                    super::sfnt::design_metrics(data, glyph.id as u16).map_or([0; 2], |metrics| {
                        // The sideways outline already subtracts the design vertical origin.
                        [
                            position.y_offset.saturating_add(metrics[6]),
                            position.x_offset.saturating_neg(),
                        ]
                    })
                } else {
                    [
                        if rtl {
                            position.x_offset.saturating_neg()
                        } else {
                            position.x_offset
                        },
                        position.y_offset,
                    ]
                },
            })
            .collect();
        if rtl && !sideways {
            // DirectWrite clusters are logical. Reverse the cluster order,
            // preserving HarfBuzz's order of glyphs within each cluster.
            glyphs.reverse();
            for cluster in glyphs.chunk_by_mut(|a, b| a.cluster == b.cluster) {
                cluster.reverse();
            }
        }
        Some(glyphs)
    }
}

#[test]
fn harfbuzz_shapes_ligatures_and_returns_logical_rtl_clusters() {
    if api().is_none() {
        return;
    }
    let text: Vec<u16> = "ffi".encode_utf16().collect();
    let Some((data, glyphs)) = super::families()
        .iter()
        .flat_map(|family| &family.fonts)
        .find_map(|font| {
            let data = font.bytes().ok()?;
            let glyphs = shape(&data, &text, false, false, None, None, &[])?;
            (glyphs.len() < text.len()).then_some((data, glyphs))
        })
    else {
        return;
    };
    let repeated: Vec<u16> = "ffi ffi".encode_utf16().collect();
    let ranges = [Feature {
        tag: u32::from_be_bytes(*b"liga"),
        value: 0,
        start: 0,
        end: 3,
    }];
    let unmodified = shape(&data, &repeated, false, false, None, None, &[]).unwrap();
    let modified = shape(&data, &repeated, false, false, None, None, &ranges).unwrap();
    assert!(modified.len() > unmodified.len());
    assert_eq!(
        modified.iter().filter(|glyph| glyph.cluster >= 4).count(),
        unmodified.iter().filter(|glyph| glyph.cluster >= 4).count(),
    );
    assert_eq!(glyphs[0].cluster, 0);
    let vertical = shape(&data, &text, false, true, None, None, &[]).unwrap();
    assert!(vertical.iter().all(|glyph| glyph.advance > 0));
    assert!(
        vertical
            .windows(2)
            .all(|pair| pair[0].cluster <= pair[1].cluster)
    );
    let rtl: Vec<u16> = "שלום".encode_utf16().collect();
    let glyphs = shape(&data, &rtl, true, false, None, None, &[]).unwrap();
    assert!(
        glyphs
            .windows(2)
            .all(|pair| pair[0].cluster <= pair[1].cluster)
    );
}
