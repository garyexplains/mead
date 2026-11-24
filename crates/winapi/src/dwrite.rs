//! DirectWrite's Win64 COM interfaces over Mead's installed SFNT fonts.
use crate::user32::linux_fonts::{Font, fonts};
use std::{
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
};

mod sfnt;

const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_INSUFFICIENT_BUFFER: i32 = 0x8007_007au32 as i32;

// GUID fields are laid out in Windows byte order.
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> u128 {
    a as u128 | (b as u128) << 32 | (c as u128) << 48 | (u64::from_le_bytes(d) as u128) << 64
}
const UNKNOWN: u128 = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const FACTORY: u128 = guid(
    0xb859ee5a,
    0xd838,
    0x4b5b,
    [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48],
);
const COLLECTION: u128 = guid(
    0xa84cee02,
    0x3eea,
    0x4eee,
    [0xa8, 0x27, 0x87, 0xc1, 0xa0, 0x2a, 0x0f, 0xcc],
);
const FAMILY: u128 = guid(
    0xda20d8ef,
    0x812a,
    0x4c43,
    [0x98, 2, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xdd],
);
const LIST: u128 = guid(
    0x1a0d8438,
    0x1d97,
    0x4ec1,
    [0xae, 0xf9, 0xa2, 0xfb, 0x86, 0xed, 0x6a, 0xcb],
);
const FONT: u128 = guid(
    0xacd16696,
    0x8c14,
    0x4f5d,
    [0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x37],
);
const FACE: u128 = guid(
    0x5f49804d,
    0x7024,
    0x4d43,
    [0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49],
);
const DWRITE_E_FILEFORMAT: i32 = 0x8898_5000u32 as i32;
const STRINGS: u128 = guid(
    0x08256209,
    0x099a,
    0x4b34,
    [0xb8, 0x6d, 0xc2, 0x2b, 0x11, 0x0e, 0x77, 0x71],
);
const PARAMS: u128 = guid(
    0x2f0da53a,
    0x2add,
    0x47cd,
    [0x82, 0xee, 0xd9, 0xec, 0x34, 0x68, 0x8e, 0x75],
);

struct Vtable<const N: usize>([*const (); N]);
// These arrays hold immutable pointers to Win64 ABI functions.
unsafe impl<const N: usize> Sync for Vtable<N> {}
macro_rules! vtable {
    ($name:ident, $count:expr; $($method:ident),* $(,)?) => {
        static $name: Vtable<$count> = Vtable([
            query as *const (), add_ref as *const (), release as *const (),
            $($method as *const (),)*
        ]);
    };
}

struct FontFamily {
    name: &'static str,
    fonts: Vec<&'static Font>,
}

fn families() -> &'static [FontFamily] {
    static CACHE: OnceLock<Vec<FontFamily>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut families: Vec<FontFamily> = Vec::new();
        for font in fonts() {
            let name = font.metadata.family.as_str();
            match families
                .iter_mut()
                .find(|family| family.name.eq_ignore_ascii_case(name))
            {
                Some(family) => family.fonts.push(font),
                None => families.push(FontFamily {
                    name,
                    fonts: vec![font],
                }),
            }
        }
        families
    })
}

#[derive(Clone, Copy)]
struct RenderingParams {
    gamma: f32,
    contrast: f32,
    cleartype: f32,
    geometry: u32,
    mode: u32,
}

enum Payload {
    Factory,
    Collection,
    Family(&'static FontFamily),
    List(&'static FontFamily, Vec<&'static Font>),
    Font(&'static FontFamily, &'static Font),
    Face(&'static FontFamily, &'static Font, Vec<u8>),
    Strings(&'static str),
    Params(RenderingParams),
}

#[repr(C)]
pub(crate) struct Object {
    vtable: *const *const (),
    refs: AtomicU32,
    payload: Payload,
}

impl Payload {
    fn interface(&self) -> (u128, *const *const ()) {
        match self {
            Self::Factory => (FACTORY, FACTORY_VTABLE.0.as_ptr()),
            Self::Collection => (COLLECTION, COLLECTION_VTABLE.0.as_ptr()),
            Self::Family(_) => (FAMILY, FAMILY_VTABLE.0.as_ptr()),
            Self::List(..) => (LIST, LIST_VTABLE.0.as_ptr()),
            Self::Font(..) => (FONT, FONT_VTABLE.0.as_ptr()),
            Self::Face(..) => (FACE, FACE_VTABLE.0.as_ptr()),
            Self::Strings(_) => (STRINGS, STRINGS_VTABLE.0.as_ptr()),
            Self::Params(_) => (PARAMS, PARAMS_VTABLE.0.as_ptr()),
        }
    }
}

unsafe fn create(out: *mut *mut Object, payload: Payload) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let (_, vtable) = payload.interface();
    let object = Box::new(Object {
        vtable,
        refs: AtomicU32::new(1),
        payload,
    });
    unsafe { out.write_unaligned(Box::into_raw(object)) };
    0
}

unsafe extern "win64" fn query(this: *mut Object, iid: *const u128, out: *mut *mut Object) -> i32 {
    if iid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let iid = unsafe { iid.read_unaligned() };
    let (own, _) = unsafe { (*this).payload.interface() };
    if iid != UNKNOWN && iid != own && !(own == FAMILY && iid == LIST) {
        return E_NOINTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write_unaligned(this);
    }
    0
}

unsafe extern "win64" fn add_ref(this: *mut Object) -> u32 {
    unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "win64" fn release(this: *mut Object) -> u32 {
    let remaining = unsafe { (*this).refs.fetch_sub(1, Ordering::Release) - 1 };
    if remaining == 0 {
        std::sync::atomic::fence(Ordering::Acquire);
        unsafe { drop(Box::from_raw(this)) };
    }
    remaining
}

pub(crate) unsafe extern "win64" fn DWriteCreateFactory(
    kind: u32,
    iid: *const u128,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if kind > 1 || iid.is_null() {
        return E_INVALIDARG;
    }
    if !matches!(unsafe { iid.read_unaligned() }, FACTORY | UNKNOWN) {
        return E_NOINTERFACE;
    }
    unsafe { create(out, Payload::Factory) }
}

unsafe extern "win64" fn system_collection(
    _this: *mut Object,
    out: *mut *mut Object,
    _refresh: i32,
) -> i32 {
    unsafe { create(out, Payload::Collection) }
}

unsafe extern "win64" fn family_count(_this: *mut Object) -> u32 {
    families().len() as u32
}

unsafe extern "win64" fn family_at(_this: *mut Object, index: u32, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let Some(family) = families().get(index as usize) else {
        return E_INVALIDARG;
    };
    unsafe { create(out, Payload::Family(family)) }
}

unsafe extern "win64" fn find_family(
    _this: *mut Object,
    name: *const u16,
    index: *mut u32,
    exists: *mut i32,
) -> i32 {
    if index.is_null() || exists.is_null() || name.is_null() {
        return E_INVALIDARG;
    }
    let name = unsafe { mead_rt::wide_to_string(name) }
        .unwrap_or_default()
        .to_lowercase();
    let found = families()
        .iter()
        .position(|family| family.name.to_lowercase() == name);
    unsafe {
        index.write_unaligned(found.map_or(u32::MAX, |value| value as u32));
        exists.write_unaligned(i32::from(found.is_some()));
    }
    0
}

unsafe fn family_fonts<'a>(this: *const Object) -> (&'static FontFamily, &'a [&'static Font]) {
    match unsafe { &(*this).payload } {
        Payload::Family(family) => (family, &family.fonts),
        Payload::List(family, fonts) => (family, fonts),
        _ => unreachable!(),
    }
}

unsafe extern "win64" fn parent_collection(_this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Collection) }
}

unsafe extern "win64" fn font_count(this: *mut Object) -> u32 {
    unsafe { family_fonts(this).1.len() as u32 }
}

unsafe extern "win64" fn font_at(this: *mut Object, index: u32, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let (family, fonts) = unsafe { family_fonts(this) };
    let Some(font) = fonts.get(index as usize) else {
        return E_INVALIDARG;
    };
    unsafe { create(out, Payload::Font(family, font)) }
}

unsafe extern "win64" fn family_names(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Strings(family_fonts(this).0.name)) }
}

fn weight(font: &Font) -> u32 {
    if font.metadata.bold { 700 } else { 400 }
}

fn style(font: &Font) -> u32 {
    if font.metadata.style.to_ascii_lowercase().contains("oblique") {
        1
    } else if font.metadata.italic {
        2
    } else {
        0
    }
}

fn match_key(font: &Font, requested_weight: u32, requested_style: u32) -> (bool, u32) {
    (
        style(font) != requested_style,
        weight(font).abs_diff(requested_weight),
    )
}

unsafe extern "win64" fn first_font(
    this: *mut Object,
    requested_weight: u32,
    _stretch: u32,
    requested_style: u32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let (family, fonts) = unsafe { family_fonts(this) };
    let Some(font) = fonts
        .iter()
        .min_by_key(|font| match_key(font, requested_weight, requested_style))
    else {
        return E_INVALIDARG;
    };
    unsafe { create(out, Payload::Font(family, font)) }
}

unsafe extern "win64" fn matching_fonts(
    this: *mut Object,
    requested_weight: u32,
    _stretch: u32,
    requested_style: u32,
    out: *mut *mut Object,
) -> i32 {
    let (family, fonts) = unsafe { family_fonts(this) };
    let mut fonts = fonts.to_vec();
    fonts.sort_by_key(|font| match_key(font, requested_weight, requested_style));
    unsafe { create(out, Payload::List(family, fonts)) }
}

unsafe fn font_payload(this: *mut Object) -> (&'static FontFamily, &'static Font) {
    let Payload::Font(family, font) = (unsafe { &(*this).payload }) else {
        unreachable!()
    };
    (family, font)
}

unsafe extern "win64" fn font_family(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Family(font_payload(this).0)) }
}
unsafe extern "win64" fn font_weight(this: *mut Object) -> u32 {
    weight(unsafe { font_payload(this).1 })
}
unsafe extern "win64" fn font_stretch(_this: *mut Object) -> u32 {
    5
}
unsafe extern "win64" fn font_style(this: *mut Object) -> u32 {
    style(unsafe { font_payload(this).1 })
}
unsafe extern "win64" fn font_flags(_this: *mut Object) -> u32 {
    0
}
unsafe extern "win64" fn face_names(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Strings(&font_payload(this).1.metadata.style)) }
}
unsafe extern "win64" fn informational(
    this: *mut Object,
    id: u32,
    out: *mut *mut Object,
    exists: *mut i32,
) -> i32 {
    if out.is_null() || exists.is_null() {
        return E_INVALIDARG;
    }
    let font = unsafe { font_payload(this).1 };
    let value = match id {
        11 | 13 | 19 => Some(font.metadata.family.as_str()),
        12 | 14 => Some(font.metadata.style.as_str()),
        16 => Some(font.metadata.full_name.as_str()),
        _ => None,
    };
    unsafe {
        out.write_unaligned(ptr::null_mut());
        exists.write_unaligned(i32::from(value.is_some()));
    }
    value.map_or(0, |value| unsafe { create(out, Payload::Strings(value)) })
}

unsafe extern "win64" fn string_count(_this: *mut Object) -> u32 {
    1
}

unsafe extern "win64" fn find_locale(
    _this: *mut Object,
    name: *const u16,
    index: *mut u32,
    exists: *mut i32,
) -> i32 {
    if index.is_null() || exists.is_null() || name.is_null() {
        return E_INVALIDARG;
    }
    let found = unsafe { mead_rt::wide_to_string(name) }
        .is_some_and(|name| name.eq_ignore_ascii_case("en-us"));
    unsafe {
        index.write_unaligned(if found { 0 } else { u32::MAX });
        exists.write_unaligned(i32::from(found));
    }
    0
}

unsafe fn string_value(this: *mut Object) -> &'static str {
    let Payload::Strings(value) = (unsafe { &(*this).payload }) else {
        unreachable!()
    };
    value
}

unsafe fn string_length(value: &str, index: u32, length: *mut u32) -> i32 {
    if index != 0 || length.is_null() {
        return E_INVALIDARG;
    }
    unsafe { length.write_unaligned(value.encode_utf16().count() as u32) };
    0
}

unsafe fn copy_string(value: &str, index: u32, out: *mut u16, size: u32) -> i32 {
    if index != 0 || out.is_null() {
        return E_INVALIDARG;
    }
    if (size as usize) <= value.encode_utf16().count() {
        return E_INSUFFICIENT_BUFFER;
    }
    for (index, unit) in value.encode_utf16().chain([0]).enumerate() {
        unsafe { out.add(index).write_unaligned(unit) };
    }
    0
}

unsafe extern "win64" fn locale_length(_this: *mut Object, index: u32, length: *mut u32) -> i32 {
    unsafe { string_length("en-us", index, length) }
}
unsafe extern "win64" fn locale(_this: *mut Object, index: u32, out: *mut u16, size: u32) -> i32 {
    unsafe { copy_string("en-us", index, out, size) }
}
unsafe extern "win64" fn value_length(this: *mut Object, index: u32, length: *mut u32) -> i32 {
    unsafe { string_length(string_value(this), index, length) }
}
unsafe extern "win64" fn value(this: *mut Object, index: u32, out: *mut u16, size: u32) -> i32 {
    unsafe { copy_string(string_value(this), index, out, size) }
}

unsafe extern "win64" fn default_params(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { custom_params(this, 2.2, 1.0, 1.0, 1, 0, out) }
}
unsafe extern "win64" fn monitor_params(
    this: *mut Object,
    _monitor: usize,
    out: *mut *mut Object,
) -> i32 {
    unsafe { default_params(this, out) }
}
unsafe extern "win64" fn custom_params(
    _this: *mut Object,
    gamma: f32,
    contrast: f32,
    cleartype: f32,
    geometry: u32,
    mode: u32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if !(1.0..=2.2).contains(&gamma)
        || !contrast.is_finite()
        || contrast < 0.0
        || !(0.0..=1.0).contains(&cleartype)
        || geometry > 2
        || mode > 6
    {
        return E_INVALIDARG;
    }
    unsafe {
        create(
            out,
            Payload::Params(RenderingParams {
                gamma,
                contrast,
                cleartype,
                geometry,
                mode,
            }),
        )
    }
}
macro_rules! param {
    ($field:ident, $kind:ty) => {
        unsafe extern "win64" fn $field(this: *mut Object) -> $kind {
            let Payload::Params(params) = (unsafe { &(*this).payload }) else {
                unreachable!()
            };
            params.$field
        }
    };
}
param!(gamma, f32);
param!(contrast, f32);
param!(cleartype, f32);
param!(geometry, u32);
param!(mode, u32);

macro_rules! unsupported {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> object) => {
        unsafe extern "win64" fn $name(_this: *mut Object, $($arg:$ty,)* out: *mut *mut Object) -> i32 {
            if !out.is_null() { unsafe { out.write_unaligned(ptr::null_mut()) }; }
            E_NOTIMPL
        }
    };
    ($name:ident($($arg:ident: $ty:ty),* $(,)?)) => {
        unsafe extern "win64" fn $name(_this: *mut Object, $($arg:$ty),*) -> i32 { E_NOTIMPL }
    };
}
unsupported!(custom_collection(_loader: usize, _key: usize, _size: u32) -> object);
unsupported!(loader(_loader: usize));
unsupported!(file_reference(_path: usize, _time: usize) -> object);
unsupported!(custom_file(_key: usize, _size: u32, _loader: usize) -> object);
unsupported!(
    create_face(_kind: u32, _count: u32, _files: usize, _index: u32, _simulations: u32) -> object
);
unsupported!(
    text_format(
        _name: usize,
        _collection: usize,
        _weight: u32,
        _style: u32,
        _stretch: u32,
        _size: f32,
        _locale: usize,
    ) -> object
);
unsupported!(new_object() -> object);
unsupported!(
    text_layout(_text: usize, _count: u32, _format: usize, _width: f32, _height: f32) -> object
);
unsupported!(
    gdi_layout(
        _text: usize,
        _count: u32,
        _format: usize,
        _width: f32,
        _height: f32,
        _dpi: f32,
        _transform: usize,
        _natural: i32,
    ) -> object
);
unsupported!(from_object(_source: usize) -> object);
unsupported!(substitution(_method: u32, _locale: usize, _override: i32) -> object);
unsupported!(
    glyph_analysis(
        _run: usize,
        _dpi: f32,
        _transform: usize,
        _render: u32,
        _measure: u32,
        _x: f32,
        _y: f32,
    ) -> object
);
unsafe extern "win64" fn has_character(this: *mut Object, codepoint: u32, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let font = unsafe { font_payload(this).1 };
    let Ok(bytes) = std::fs::read(&font.path) else {
        unsafe { out.write_unaligned(0) };
        return DWRITE_E_FILEFORMAT;
    };
    unsafe { out.write_unaligned(i32::from(sfnt::glyph(&bytes, codepoint) != 0)) };
    0
}

unsafe extern "win64" fn metrics(this: *mut Object, out: *mut [u16; 10]) {
    if !out.is_null() {
        let font = unsafe { font_payload(this).1 };
        let metrics = std::fs::read(&font.path)
            .ok()
            .and_then(|bytes| sfnt::metrics(&bytes));
        unsafe { out.write_unaligned(metrics.unwrap_or_default()) };
    }
}

unsafe extern "win64" fn font_face(this: *mut Object, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let (family, font) = unsafe { font_payload(this) };
    let Ok(bytes) = std::fs::read(&font.path) else {
        return DWRITE_E_FILEFORMAT;
    };
    if sfnt::font_type(&bytes) == 6 {
        return DWRITE_E_FILEFORMAT;
    }
    unsafe { create(out, Payload::Face(family, font, bytes)) }
}

unsafe fn face_bytes<'a>(this: &'a Object) -> &'a [u8] {
    let Payload::Face(.., bytes) = &this.payload else {
        unreachable!()
    };
    bytes
}

unsafe extern "win64" fn get_face_type(this: *mut Object) -> u32 {
    sfnt::font_type(unsafe { face_bytes(&*this) })
}

unsafe extern "win64" fn face_metrics(this: *mut Object, out: *mut [u16; 10]) {
    if !out.is_null() {
        let metrics = sfnt::metrics(unsafe { face_bytes(&*this) }).unwrap_or_default();
        unsafe { out.write_unaligned(metrics) };
    }
}

unsafe extern "win64" fn glyph_count(this: *mut Object) -> u16 {
    sfnt::glyph_count(unsafe { face_bytes(&*this) })
}

unsafe extern "win64" fn glyph_indices(
    this: *mut Object,
    codepoints: *const u32,
    count: u32,
    output: *mut u16,
) -> i32 {
    if count == 0 {
        return 0;
    }
    if codepoints.is_null() || output.is_null() {
        return E_INVALIDARG;
    }
    let bytes = unsafe { face_bytes(&*this) };
    for index in 0..count as usize {
        let cp = unsafe { codepoints.add(index).read_unaligned() };
        unsafe { output.add(index).write_unaligned(sfnt::glyph(bytes, cp)) };
    }
    0
}

unsafe extern "win64" fn try_font_table(
    this: *mut Object,
    tag: u32,
    data: *mut *const u8,
    length: *mut u32,
    context: *mut usize,
    exists: *mut i32,
) -> i32 {
    if data.is_null() || length.is_null() || context.is_null() || exists.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        data.write_unaligned(ptr::null());
        length.write_unaligned(0);
        context.write_unaligned(0);
        exists.write_unaligned(0);
    }
    let bytes = unsafe { face_bytes(&*this) };
    if tag == 0 || tag.to_le_bytes() == *b"ttcf" {
        return 0;
    }
    let Some(table) = crate::user32::linux_fonts::sfnt_data(bytes, tag) else {
        return 0;
    };
    // Retain the face, and therefore the SFNT bytes, until ReleaseFontTable.
    unsafe {
        add_ref(this);
        data.write_unaligned(table.as_ptr());
        length.write_unaligned(table.len() as u32);
        context.write_unaligned(this as usize);
        exists.write_unaligned(1);
    }
    0
}

unsafe extern "win64" fn release_font_table(this: *mut Object, context: usize) {
    if context == this as usize {
        unsafe { release(this) };
    }
}

unsafe extern "win64" fn font_from_face(
    _this: *mut Object,
    face: *mut Object,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if face.is_null() || unsafe { (*face).vtable } != FACE_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let Payload::Face(family, font, _) = (unsafe { &(*face).payload }) else {
        unreachable!()
    };
    unsafe { create(out, Payload::Font(family, font)) }
}

unsupported!(get_files(_count: *mut u32, _files: *mut *mut Object));
unsafe extern "win64" fn design_metrics(
    this: *mut Object,
    glyphs: *const u16,
    count: u32,
    out: *mut [i32; 7],
    _sideways: i32,
) -> i32 {
    if count == 0 {
        return 0;
    }
    if glyphs.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let bytes = unsafe { face_bytes(&*this) };
    if crate::user32::linux_fonts::sfnt_data(bytes, u32::from_le_bytes(*b"glyf")).is_none() {
        return E_NOTIMPL;
    }
    for index in 0..count as usize {
        let glyph = unsafe { glyphs.add(index).read_unaligned() };
        let Some(metrics) = sfnt::design_metrics(bytes, glyph) else {
            return E_INVALIDARG;
        };
        unsafe { out.add(index).write_unaligned(metrics) };
    }
    0
}

unsupported!(
    outline(
        _em: f32,
        _glyphs: *const u16,
        _advances: *const f32,
        _offsets: usize,
        _count: u32,
        _sideways: i32,
        _rtl: i32,
        _sink: usize,
    )
);
unsupported!(recommended_mode(_em: f32, _dpi: f32, _measure: u32, _params: usize, _out: *mut u32));
unsupported!(gdi_metrics(_em: f32, _dpi: f32, _transform: usize, _out: *mut u8));
unsupported!(
    gdi_glyph_metrics(
        _em: f32,
        _dpi: f32,
        _transform: usize,
        _natural: i32,
        _glyphs: *const u16,
        _count: u32,
        _out: *mut u8,
        _sideways: i32,
    )
);

vtable!(FACTORY_VTABLE, 24; system_collection, custom_collection, loader, loader,
    file_reference, custom_file, create_face, default_params, monitor_params, custom_params,
    loader, loader, text_format, new_object, new_object, text_layout, gdi_layout, from_object,
    new_object, substitution, glyph_analysis);
vtable!(COLLECTION_VTABLE, 7; family_count, family_at, find_family, font_from_face);
vtable!(FAMILY_VTABLE, 9; parent_collection, font_count, font_at, family_names, first_font, matching_fonts);
vtable!(LIST_VTABLE, 6; parent_collection, font_count, font_at);
vtable!(FONT_VTABLE, 14; font_family, font_weight, font_stretch, font_style, font_flags,
    face_names, informational, font_flags, metrics, has_character, font_face);
vtable!(FACE_VTABLE, 18; get_face_type, get_files, font_flags, font_flags, font_flags, face_metrics,
    glyph_count, design_metrics, glyph_indices, try_font_table, release_font_table,
    outline, recommended_mode, gdi_metrics, gdi_glyph_metrics);
vtable!(STRINGS_VTABLE, 9; string_count, find_locale, locale_length, locale, value_length, value);
vtable!(PARAMS_VTABLE, 8; gamma, contrast, cleartype, geometry, mode);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_and_localized_strings_follow_the_guest_com_abi() {
        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            let mut collection = ptr::null_mut();
            let get_collection: unsafe extern "win64" fn(
                *mut Object,
                *mut *mut Object,
                i32,
            ) -> i32 = std::mem::transmute((*factory).vtable.add(3).read());
            assert_eq!(get_collection(factory, &mut collection, 0), 0);
            let mut same = ptr::null_mut();
            assert_eq!(query(collection, &UNKNOWN, &mut same), 0);
            assert_eq!(same, collection);
            assert_eq!(release(same), 1);
            assert_eq!(query(collection, &FACTORY, &mut same), E_NOINTERFACE);
            assert!(same.is_null());

            let mut names = ptr::null_mut();
            assert_eq!(create(&mut names, Payload::Strings("Font 🎨")), 0);
            let mut length = 0;
            assert_eq!(value_length(names, 0, &mut length), 0);
            assert_eq!(length, 7);
            let mut units = [0u16; 8];
            assert_eq!(
                value(names, 0, units.as_mut_ptr(), 7),
                E_INSUFFICIENT_BUFFER
            );
            assert_eq!(value(names, 0, units.as_mut_ptr(), 8), 0);
            assert_eq!(String::from_utf16(&units[..7]).unwrap(), "Font 🎨");
            assert_eq!(release(names), 0);
            assert_eq!(release(collection), 0);
            assert_eq!(release(factory), 0);
        }
    }
}
