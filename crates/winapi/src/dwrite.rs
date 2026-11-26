//! DirectWrite's Win64 COM interfaces over Mead's installed SFNT fonts.
use crate::user32::linux_fonts::{Font as InstalledFile, fonts};
use mead_host::linux_canvas::InstalledFont;
use std::sync::Arc;
use std::{
    ptr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
};

mod sfnt;
mod outline;
use outline::outline;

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
const FILE: u128 = guid(0x739d886a, 0xcef5, 0x47dc, [0x87, 0x69, 0x1a, 0x8b, 0x41, 0xbe, 0xbb, 0xb0]);
const LOADER: u128 = guid(0x727cad4e, 0xd6af, 0x4c9e, [0x8a, 8, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49]);
const LOCAL_LOADER: u128 = guid(0xb2d9f3ec, 0xc9fe, 0x4a11, [0xa2, 0xec, 0xd8, 0x62, 8, 0xf7, 0xc0, 0xa2]);
const STREAM: u128 = guid(0x6d4865fe, 0x0ab8, 0x4d91, [0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0]);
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

const TYPOGRAPHY: u128 = guid(
    0x55f1112b,
    0x1dc2,
    0x4b3c,
    [0x95, 0x41, 0xf4, 0x68, 0x94, 0xed, 0x85, 0xb6],
);

const NUMBER_SUBSTITUTION: u128 = guid(
    0x14885cc9,
    0xbab0,
    0x4f90,
    [0xb6, 0xed, 0x5c, 0x36, 0x6a, 0x2c, 0xd0, 0x3d],
);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FontFeature {
    tag: u32,
    parameter: u32,
}

struct Vtable<const N: usize>([*const (); N]);
// These arrays hold immutable pointers to Win64 ABI functions.
unsafe impl<const N: usize> Sync for Vtable<N> {}
macro_rules! vtable {
    ($visibility:vis $name:ident, $count:expr; $($method:ident),* $(,)?) => {
        $visibility static $name: Vtable<$count> = Vtable([
            query as *const (), add_ref as *const (), release as *const (),
            $($method as *const (),)*
        ]);
    };
}

mod format;
mod bitmap_target;
mod gdi_interop;
use gdi_interop::gdi_interop;
mod raster;
mod analyzer;
mod shaping;
use analyzer::text_analyzer;
use raster::glyph_analysis;
mod custom;
use custom::{custom_collection, custom_file, register_collection, register_file, unregister_collection, unregister_file};
use format::{layout::{create_ellipsis, gdi_layout}, text_format, text_layout};

enum Font {
    Installed(&'static InstalledFile),
    Memory(InstalledFont, Arc<[u8]>),
}

impl Font {
    fn metadata(&self) -> &InstalledFont {
        match self {
            Self::Installed(font) => &font.metadata,
            Self::Memory(metadata, _) => metadata,
        }
    }

    fn bytes(&self) -> std::io::Result<Arc<[u8]>> {
        match self {
            Self::Installed(font) => std::fs::read(&font.path).map(Arc::from),
            Self::Memory(_, bytes) => Ok(bytes.clone()),
        }
    }
}

struct FontFamily {
    name: String,
    fonts: Vec<Arc<Font>>,
}

type Families = Arc<[Arc<FontFamily>]>;

fn group_families(fonts: impl IntoIterator<Item = Arc<Font>>) -> Families {
    let mut families: Vec<FontFamily> = Vec::new();
    for font in fonts {
        let name = font.metadata().family.as_str();
        match families.iter_mut().find(|family| family.name.eq_ignore_ascii_case(name)) {
            Some(family) => family.fonts.push(font),
            None => families.push(FontFamily { name: name.to_owned(), fonts: vec![font] }),
        }
    }
    families.into_iter().map(Arc::new).collect()
}

fn families() -> &'static Families {
    static CACHE: OnceLock<Families> = OnceLock::new();
    CACHE.get_or_init(|| group_families(fonts().iter().map(|font| Arc::new(Font::Installed(font)))))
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
    File(Arc<Font>, Vec<u16>),
    Loader,
    MemoryLoader(Arc<Font>),
    Stream(Arc<[u8]>, u64),
    Factory(custom::Loaders),
    GdiInterop,
    BitmapTarget(Mutex<bitmap_target::Target>),
    Format(format::TextFormat),
    Layout(format::layout::Layout),
    GlyphAnalysis(raster::Analysis),
    TextAnalyzer,
    Collection(Families),
    Family(Families, Arc<FontFamily>),
    List(Families, Arc<FontFamily>, Vec<Arc<Font>>),
    Font(Families, Arc<FontFamily>, Arc<Font>),
    Face(Arc<Font>, Arc<[u8]>, u32, u32),
    Strings(String),
    Params(RenderingParams),
    Typography(Mutex<Vec<FontFeature>>),
    Ellipsis(format::layout::Ellipsis),
    NumberSubstitution {
        _method: u32,
        _locale: Option<String>,
        _ignore_user_override: bool,
    },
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
            Self::File(..) => (FILE, FILE_VTABLE.0.as_ptr()),
            Self::MemoryLoader(_) => (LOADER, LOADER_VTABLE.0.as_ptr()),
            Self::Loader => (LOCAL_LOADER, LOADER_VTABLE.0.as_ptr()),
            Self::Stream(..) => (STREAM, STREAM_VTABLE.0.as_ptr()),
            Self::TextAnalyzer => (analyzer::IID, analyzer::VTABLE.0.as_ptr()),
            Self::GlyphAnalysis(_) => (raster::IID, raster::VTABLE.0.as_ptr()),
            Self::Layout(_) => (format::layout::IID, format::layout::VTABLE.0.as_ptr()),
            Self::Format(_) => (format::IID, format::TEXT_FORMAT_VTABLE.0.as_ptr()),
            Self::Factory(_) => (FACTORY, FACTORY_VTABLE.0.as_ptr()),
            Self::BitmapTarget(_) => (bitmap_target::IID, bitmap_target::VTABLE.0.as_ptr()),
            Self::GdiInterop => (gdi_interop::IID, gdi_interop::VTABLE.0.as_ptr()),
            Self::Collection(_) => (COLLECTION, COLLECTION_VTABLE.0.as_ptr()),
            Self::Family(..) => (FAMILY, FAMILY_VTABLE.0.as_ptr()),
            Self::List(..) => (LIST, LIST_VTABLE.0.as_ptr()),
            Self::Font(..) => (FONT, FONT_VTABLE.0.as_ptr()),
            Self::Face(..) => (FACE, FACE_VTABLE.0.as_ptr()),
            Self::Strings(_) => (STRINGS, STRINGS_VTABLE.0.as_ptr()),
            Self::Params(_) => (PARAMS, PARAMS_VTABLE.0.as_ptr()),
            Self::Ellipsis(_) => (format::layout::INLINE_IID, format::layout::INLINE_VTABLE.0.as_ptr()),
            Self::Typography(_) => (TYPOGRAPHY, TYPOGRAPHY_VTABLE.0.as_ptr()),
            Self::NumberSubstitution { .. } => (NUMBER_SUBSTITUTION, NUMBER_SUBSTITUTION_VTABLE.0.as_ptr()),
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
    if iid != UNKNOWN && iid != own && !(own == FAMILY && iid == LIST)
        && !(own == format::layout::IID && iid == format::IID)
        && !(own == LOCAL_LOADER && iid == LOADER)
    {
        if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
            mead_rt::log(format_args!("DirectWrite QueryInterface({own:032x}, {iid:032x}) unavailable"));
        }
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
    let requested = unsafe { iid.read_unaligned() };
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        mead_rt::log(format_args!("DWriteCreateFactory(kind={kind}, iid={requested:032x})"));
    }
    if !matches!(requested, FACTORY | UNKNOWN) {
        return E_NOINTERFACE;
    }
    unsafe { create(out, Payload::Factory(custom::Loaders::default())) }
}

unsafe extern "win64" fn system_collection(
    _this: *mut Object,
    out: *mut *mut Object,
    _refresh: i32,
) -> i32 {
    unsafe { create(out, Payload::Collection(families().clone())) }
}

unsafe fn collection_families<'a>(this: *mut Object) -> &'a Families {
    let Payload::Collection(families) = (unsafe { &(*this).payload }) else { unreachable!() };
    families
}

unsafe extern "win64" fn family_count(this: *mut Object) -> u32 {
    unsafe { collection_families(this) }.len() as u32
}

unsafe extern "win64" fn family_at(this: *mut Object, index: u32, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let families = unsafe { collection_families(this) };
    let Some(family) = families.get(index as usize) else { return E_INVALIDARG };
    unsafe { create(out, Payload::Family(families.clone(), family.clone())) }
}

unsafe extern "win64" fn find_family(
    this: *mut Object, name: *const u16, index: *mut u32, exists: *mut i32,
) -> i32 {
    if index.is_null() || exists.is_null() || name.is_null() {
        return E_INVALIDARG;
    }
    let name = unsafe { mead_rt::wide_to_string(name) }.unwrap_or_default().to_lowercase();
    let families = unsafe { collection_families(this) };
    let found = families.iter().position(|family| family.name.to_lowercase() == name);
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        mead_rt::log(format_args!("DirectWrite FindFamilyName({name:?}) -> {found:?} among {} families", families.len()));
    }
    unsafe {
        index.write_unaligned(found.map_or(u32::MAX, |value| value as u32));
        exists.write_unaligned(i32::from(found.is_some()));
    }
    0
}

unsafe fn family_fonts<'a>(this: *const Object) -> (&'a Families, &'a Arc<FontFamily>, &'a [Arc<Font>]) {
    match unsafe { &(*this).payload } {
        Payload::Family(families, family) => (families, family, &family.fonts),
        Payload::List(families, family, fonts) => (families, family, fonts),
        _ => unreachable!(),
    }
}

unsafe extern "win64" fn parent_collection(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Collection(family_fonts(this).0.clone())) }
}

unsafe extern "win64" fn font_count(this: *mut Object) -> u32 {
    unsafe { family_fonts(this).2.len() as u32 }
}

unsafe extern "win64" fn font_at(this: *mut Object, index: u32, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let (families, family, fonts) = unsafe { family_fonts(this) };
    let Some(font) = fonts.get(index as usize) else {
        return E_INVALIDARG;
    };
    unsafe { create(out, Payload::Font(families.clone(), family.clone(), font.clone())) }
}

unsafe extern "win64" fn family_names(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Strings(family_fonts(this).1.name.clone())) }
}

fn weight(font: &Font) -> u32 {
    if font.metadata().bold { 700 } else { 400 }
}

fn style(font: &Font) -> u32 {
    if font.metadata().style.to_ascii_lowercase().contains("oblique") {
        1
    } else if font.metadata().italic {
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
    let (families, family, fonts) = unsafe { family_fonts(this) };
    let Some(font) = fonts
        .iter()
        .min_by_key(|font| match_key(font, requested_weight, requested_style))
    else {
        return E_INVALIDARG;
    };
    unsafe { create(out, Payload::Font(families.clone(), family.clone(), font.clone())) }
}

unsafe extern "win64" fn matching_fonts(
    this: *mut Object,
    requested_weight: u32,
    _stretch: u32,
    requested_style: u32,
    out: *mut *mut Object,
) -> i32 {
    let (families, family, fonts) = unsafe { family_fonts(this) };
    let mut fonts = fonts.to_vec();
    fonts.sort_by_key(|font| match_key(font, requested_weight, requested_style));
    unsafe { create(out, Payload::List(families.clone(), family.clone(), fonts)) }
}

unsafe fn font_payload<'a>(this: *mut Object) -> &'a Arc<Font> {
    let Payload::Font(_, _, font) = (unsafe { &(*this).payload }) else { unreachable!() };
    font
}

unsafe extern "win64" fn font_family(this: *mut Object, out: *mut *mut Object) -> i32 {
    let Payload::Font(families, family, _) = (unsafe { &(*this).payload }) else { unreachable!() };
    unsafe { create(out, Payload::Family(families.clone(), family.clone())) }
}
unsafe extern "win64" fn font_weight(this: *mut Object) -> u32 {
    weight(unsafe { font_payload(this) })
}
unsafe extern "win64" fn font_stretch(_this: *mut Object) -> u32 {
    5
}
unsafe extern "win64" fn font_style(this: *mut Object) -> u32 {
    style(unsafe { font_payload(this) })
}
unsafe extern "win64" fn font_flags(_this: *mut Object) -> u32 {
    0
}
unsafe extern "win64" fn face_names(this: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::Strings(font_payload(this).metadata().style.clone())) }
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
    let font = unsafe { font_payload(this) };
    let value = match id {
        11 | 13 | 19 => Some(font.metadata().family.as_str()),
        12 | 14 => Some(font.metadata().style.as_str()),
        16 => Some(font.metadata().full_name.as_str()),
        _ => None,
    };
    unsafe {
        out.write_unaligned(ptr::null_mut());
        exists.write_unaligned(i32::from(value.is_some()));
    }
    value.map_or(0, |value| unsafe { create(out, Payload::Strings(value.to_owned())) })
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

unsafe fn string_value<'a>(this: *mut Object) -> &'a str {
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

unsafe extern "win64" fn create_typography(
    _this: *mut Object,
    out: *mut *mut Object,
) -> i32 {
    unsafe { create(out, Payload::Typography(Mutex::new(Vec::new()))) }
}

unsafe extern "win64" fn add_font_feature(this: *mut Object, feature: FontFeature) -> i32 {
    let Payload::Typography(features) = (unsafe { &(*this).payload }) else {
        return E_INVALIDARG;
    };
    let mut features = features.lock().unwrap();
    if features.try_reserve(1).is_err() {
        return 0x8007_000e_u32 as i32; // E_OUTOFMEMORY
    }
    features.push(feature);
    0
}

unsafe extern "win64" fn font_feature_count(this: *mut Object) -> u32 {
    let Payload::Typography(features) = (unsafe { &(*this).payload }) else {
        return 0;
    };
    features.lock().unwrap().len() as u32
}

unsafe extern "win64" fn get_font_feature(
    this: *mut Object,
    index: u32,
    out: *mut FontFeature,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let Payload::Typography(features) = (unsafe { &(*this).payload }) else {
        return E_INVALIDARG;
    };
    let Some(feature) = features.lock().unwrap().get(index as usize).copied() else {
        return E_INVALIDARG;
    };
    unsafe { out.write_unaligned(feature) };
    0
}

unsafe extern "win64" fn substitution(
    _factory: *mut Object,
    method: u32,
    locale: *const u16,
    ignore_user_override: i32,
    out: *mut *mut Object,
) -> i32 {
    const NONE: u32 = 2;
    const TRADITIONAL: u32 = 4;
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let name = unsafe { mead_rt::wide_to_string(locale) };
    let supported = name.as_deref().is_some_and(|name| analyzer::native_digit_zero(name).is_some());
    if method > TRADITIONAL
        || (method != NONE && !supported
            && unsafe { crate::kernel32::linux_nls::IsValidLocaleName(locale) } == 0)
    {
        return E_INVALIDARG;
    }
    unsafe {
        create(out, Payload::NumberSubstitution {
            _method: method,
            _locale: name,
            _ignore_user_override: ignore_user_override != 0,
        })
    }
}

unsafe extern "win64" fn has_character(this: *mut Object, codepoint: u32, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let font = unsafe { font_payload(this) };
    let Ok(bytes) = font.bytes() else {
        unsafe { out.write_unaligned(0) };
        return DWRITE_E_FILEFORMAT;
    };
    unsafe { out.write_unaligned(i32::from(sfnt::glyph(&bytes, codepoint) != 0)) };
    0
}

unsafe extern "win64" fn metrics(this: *mut Object, out: *mut [u16; 10]) {
    if !out.is_null() {
        let font = unsafe { font_payload(this) };
        let metrics = font.bytes()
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
    let font = unsafe { font_payload(this) };
    let Ok(bytes) = font.bytes() else {
        return DWRITE_E_FILEFORMAT;
    };
    if sfnt::font_type(&bytes) == 6 {
        return DWRITE_E_FILEFORMAT;
    }
    unsafe { create(out, Payload::Face(font.clone(), bytes, 0, 0)) }
}

unsafe extern "win64" fn create_face(
    _this: *mut Object,
    kind: u32,
    count: u32,
    files: *const *mut Object,
    index: u32,
    simulations: u32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if count == 0 || files.is_null() || kind > 7 || simulations & !3 != 0 {
        return E_INVALIDARG;
    }
    if count != 1 || simulations & 1 != 0 {
        return E_NOTIMPL;
    }
    let file = unsafe { files.read_unaligned() };
    if file.is_null() || unsafe { (*file).vtable } != FILE_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let Payload::File(font, _) = (unsafe { &(*file).payload }) else { unreachable!() };
    let Ok(bytes) = font.bytes() else {
        return DWRITE_E_FILEFORMAT;
    };
    let actual = sfnt::font_type(&bytes);
    if actual != kind || actual > 2 {
        return DWRITE_E_FILEFORMAT;
    }
    let Some(bytes) = sfnt::select_face(bytes, index) else {
        return E_INVALIDARG;
    };
    unsafe { create(out, Payload::Face(font.clone(), bytes, index, simulations)) }
}

unsafe fn face_bytes<'a>(this: &'a Object) -> &'a [u8] {
    let Payload::Face(_, bytes, ..) = &this.payload else {
        unreachable!()
    };
    bytes
}

unsafe extern "win64" fn get_face_type(this: *mut Object) -> u32 {
    sfnt::font_type(unsafe { face_bytes(&*this) })
}

unsafe extern "win64" fn get_face_index(this: *mut Object) -> u32 {
    let Payload::Face(_, _, index, _) = (unsafe { &(*this).payload }) else { return 0 };
    *index
}

unsafe extern "win64" fn face_simulations(this: *mut Object) -> u32 {
    let Payload::Face(_, _, _, simulations) = (unsafe { &(*this).payload }) else { return 0 };
    *simulations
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
    this: *mut Object,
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
    let Payload::Face(font, ..) = (unsafe { &(*face).payload }) else { unreachable!() };
    let families = unsafe { collection_families(this) };
    let Some(family) = families.iter().find(|family| family.fonts.iter().any(|entry| {
        match (&**entry, &**font) {
            (Font::Installed(a), Font::Installed(b)) => ptr::eq(*a, *b),
            _ => Arc::ptr_eq(entry, font),
        }
    })) else {
        return 0x8898_5002u32 as i32; // DWRITE_E_NOFONT
    };
    unsafe { create(out, Payload::Font(families.clone(), family.clone(), font.clone())) }
}

unsafe extern "win64" fn get_files(this: *mut Object, count: *mut u32, files: *mut *mut Object) -> i32 {
    if count.is_null() {
        return E_INVALIDARG;
    }
    let capacity = unsafe { count.read_unaligned() };
    unsafe { count.write_unaligned(1) };
    if files.is_null() {
        return 0;
    }
    if capacity < 1 {
        return E_INSUFFICIENT_BUFFER;
    }
    let Payload::Face(font, ..) = (unsafe { &(*this).payload }) else { return E_INVALIDARG };
    unsafe { create_file(font.clone(), files) }
}

fn font_path(font: &InstalledFile) -> String {
    format!(r"C:\Windows\Fonts\{}", font.filename)
}

fn find_file(path: &str) -> Option<&'static InstalledFile> {
    fonts().iter().find(|font| font_path(font).eq_ignore_ascii_case(path))
}

unsafe fn create_file(font: Arc<Font>, out: *mut *mut Object) -> i32 {
    let key = match &*font {
        Font::Installed(file) => font_path(file).encode_utf16().chain([0]).collect(),
        Font::Memory(_, _) => vec![0],
    };
    unsafe { create(out, Payload::File(font, key)) }
}

unsafe extern "win64" fn file_reference(
    _this: *mut Object, path: *const u16, _time: *const u64, out: *mut *mut Object,
) -> i32 {
    if out.is_null() { return E_INVALIDARG; }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let Some(font) = (unsafe { mead_rt::wide_to_string(path) }).as_deref().and_then(find_file)
        else { return 0x8007_0002u32 as i32 };
    unsafe { create_file(Arc::new(Font::Installed(font)), out) }
}

unsafe extern "win64" fn reference_key(
    this: *mut Object, key: *mut *const u16, size: *mut u32,
) -> i32 {
    if key.is_null() || size.is_null() { return E_INVALIDARG; }
    let Payload::File(_, units) = (unsafe { &(*this).payload }) else { return E_INVALIDARG };
    unsafe {
        key.write_unaligned(units.as_ptr());
        size.write_unaligned((units.len() * 2) as u32);
    }
    0
}

unsafe extern "win64" fn file_loader(this: *mut Object, out: *mut *mut Object) -> i32 {
    let Payload::File(font, _) = (unsafe { &(*this).payload }) else { unreachable!() };
    let loader = match &**font {
        Font::Installed(_) => Payload::Loader,
        Font::Memory(..) => Payload::MemoryLoader(font.clone()),
    };
    unsafe { create(out, loader) }
}

unsafe extern "win64" fn analyze_file(
    this: *mut Object, supported: *mut i32, file_type: *mut u32, face_type: *mut u32, count: *mut u32,
) -> i32 {
    if supported.is_null() || file_type.is_null() || face_type.is_null() || count.is_null() {
        return E_INVALIDARG;
    }
    let Payload::File(font, _) = (unsafe { &(*this).payload }) else { return E_INVALIDARG };
    let Ok(bytes) = font.bytes() else { return DWRITE_E_FILEFORMAT };
    let kind = sfnt::font_type(&bytes);
    let faces = match kind {
        0 | 1 => 1,
        2 => bytes.get(8..12).map_or(0, |bytes| u32::from_be_bytes(bytes.try_into().unwrap())),
        _ => 0,
    };
    unsafe {
        supported.write_unaligned(i32::from(faces != 0));
        file_type.write_unaligned(if faces == 0 { 0 } else { kind + 1 });
        face_type.write_unaligned(kind);
        count.write_unaligned(faces);
    }
    0
}

unsafe fn key_font(key: *const u8, size: u32) -> Option<&'static InstalledFile> {
    if key.is_null() || !(2..=4096).contains(&size) || size % 2 != 0 { return None; }
    let bytes = unsafe { std::slice::from_raw_parts(key, size as usize) };
    let units: Vec<_> = bytes.chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
    let units = units.strip_suffix(&[0])?;
    find_file(&String::from_utf16(units).ok()?)
}

unsafe extern "win64" fn path_length(
    _this: *mut Object, key: *const u8, size: u32, length: *mut u32,
) -> i32 {
    if length.is_null() || unsafe { key_font(key, size) }.is_none() { return E_INVALIDARG; }
    unsafe { length.write_unaligned(size / 2 - 1) };
    0
}

unsafe extern "win64" fn path_from_key(
    _this: *mut Object, key: *const u8, size: u32, path: *mut u16, length: u32,
) -> i32 {
    if path.is_null() || unsafe { key_font(key, size) }.is_none() { return E_INVALIDARG; }
    if length < size / 2 { return E_INSUFFICIENT_BUFFER; }
    unsafe { ptr::copy(key, path.cast(), size as usize) };
    0
}

fn last_write(font: &InstalledFile) -> u64 {
    std::fs::metadata(&font.path).and_then(|metadata| metadata.modified()).ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |time| 116_444_736_000_000_000 + (time.as_nanos() / 100) as u64)
}

unsafe extern "win64" fn last_write_from_key(
    _this: *mut Object, key: *const u8, size: u32, time: *mut u64,
) -> i32 {
    if time.is_null() { return E_INVALIDARG; }
    let Some(font) = (unsafe { key_font(key, size) }) else { return E_INVALIDARG };
    unsafe { time.write_unaligned(last_write(font)) };
    0
}

unsafe extern "win64" fn create_stream(
    this: *mut Object, key: *const u8, size: u32, out: *mut *mut Object,
) -> i32 {
    if out.is_null() { return E_INVALIDARG; }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if let Payload::MemoryLoader(font) = unsafe { &(*this).payload } {
        if key.is_null() || size != 2 || unsafe { key.cast::<u16>().read_unaligned() } != 0 {
            return E_INVALIDARG;
        }
        let Ok(bytes) = font.bytes() else { return DWRITE_E_FILEFORMAT };
        return unsafe { create(out, Payload::Stream(bytes, 0)) };
    }
    let Some(font) = (unsafe { key_font(key, size) }) else { return E_INVALIDARG };
    let Ok(bytes) = std::fs::read(&font.path) else { return DWRITE_E_FILEFORMAT };
    unsafe { create(out, Payload::Stream(bytes.into(), last_write(font))) }
}

unsafe extern "win64" fn read_fragment(
    this: *mut Object, start: *mut *const u8, offset: u64, size: u64, context: *mut *mut Object,
) -> i32 {
    if start.is_null() || context.is_null() { return E_INVALIDARG; }
    let Payload::Stream(bytes, _) = (unsafe { &(*this).payload }) else { return E_INVALIDARG };
    if offset.checked_add(size).is_none_or(|end| end > bytes.len() as u64) { return E_INVALIDARG; }
    unsafe {
        add_ref(this);
        start.write_unaligned(bytes.as_ptr().add(offset as usize));
        context.write_unaligned(this);
    }
    0
}

unsafe extern "win64" fn release_fragment(this: *mut Object, context: *mut Object) {
    if this == context { unsafe { release(this) }; }
}

unsafe extern "win64" fn stream_size(this: *mut Object, size: *mut u64) -> i32 {
    if size.is_null() { return E_INVALIDARG; }
    let Payload::Stream(bytes, _) = (unsafe { &(*this).payload }) else { return E_INVALIDARG };
    unsafe { size.write_unaligned(bytes.len() as u64) };
    0
}

unsafe extern "win64" fn stream_last_write(this: *mut Object, time: *mut u64) -> i32 {
    if time.is_null() { return E_INVALIDARG; }
    let Payload::Stream(_, last_write) = (unsafe { &(*this).payload }) else { return E_INVALIDARG };
    unsafe { time.write_unaligned(*last_write) };
    0
}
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

unsafe extern "win64" fn recommended_mode(
    this: *mut Object,
    em: f32,
    pixels_per_dip: f32,
    measuring: u32,
    params: *const Object,
    out: *mut u32,
) -> i32 {
    const DEFAULT: u32 = 0;
    const GDI_CLASSIC: u32 = 2;
    const GDI_NATURAL: u32 = 3;
    const NATURAL: u32 = 4;
    const NATURAL_SYMMETRIC: u32 = 5;
    const OUTLINE: u32 = 6;
    const SYMMETRIC_SMOOTHING: u16 = 8;

    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(DEFAULT) };
    if params.is_null() {
        return E_INVALIDARG;
    }
    // Accept any guest IDWriteRenderingParams implementation.
    let table = unsafe { (*params).vtable };
    let get_mode: unsafe extern "win64" fn(*const Object) -> u32 =
        unsafe { std::mem::transmute(table.add(7).read()) };
    let override_mode = unsafe { get_mode(params) };
    let pixels_per_em = em * pixels_per_dip;
    let result = if override_mode != DEFAULT {
        override_mode
    } else if pixels_per_em >= 100.0 {
        OUTLINE
    } else {
        match measuring {
            0 => {
                let bytes = unsafe { face_bytes(&*this) };
                if pixels_per_em > 20.0
                    || sfnt::gasp_flags(bytes, pixels_per_em) & SYMMETRIC_SMOOTHING != 0
                {
                    NATURAL_SYMMETRIC
                } else {
                    NATURAL
                }
            }
            1 => GDI_CLASSIC,
            2 => GDI_NATURAL,
            _ => DEFAULT,
        }
    };
    unsafe { out.write_unaligned(result) };
    0
}

fn pixel_aligned_metric(value: i32, scale: f32) -> i32 {
    let rounded = (value as f32 * scale + 0.5).floor();
    (rounded / scale + 0.5).floor() as i32
}

fn metric_scale(em: f32, pixels_per_dip: f32, units: u16) -> Option<f32> {
    let scale = em * pixels_per_dip / f32::from(units);
    (em > 0.0 && pixels_per_dip > 0.0 && scale.is_finite() && scale > 0.0).then_some(scale)
}

unsafe extern "win64" fn gdi_metrics(
    this: *mut Object, em: f32, pixels_per_dip: f32, transform: *const [f32; 6],
    out: *mut [u16; 10],
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let bytes = unsafe { face_bytes(&*this) };
    let Some(mut metrics) = sfnt::metrics(bytes) else { return DWRITE_E_FILEFORMAT };
    let vertical_scale = if transform.is_null() {
        1.0
    } else {
        let m22 = unsafe { transform.read_unaligned() }[3];
        if m22 == 0.0 { 1.0 } else { m22.abs() }
    };
    let Some(scale) = metric_scale(em, pixels_per_dip * vertical_scale, metrics[0]) else {
        unsafe { out.write_unaligned([0; 10]) };
        return E_INVALIDARG;
    };
    for (index, metric) in metrics.iter_mut().enumerate().skip(1) {
        let value = if matches!(index, 3 | 6 | 8) {
            i32::from(*metric as i16)
        } else {
            i32::from(*metric)
        };
        *metric = pixel_aligned_metric(value, scale) as u16;
    }
    unsafe { out.write_unaligned(metrics) };
    0
}

unsafe extern "win64" fn gdi_glyph_metrics(
    this: *mut Object, em: f32, pixels_per_dip: f32, _transform: *const [f32; 6],
    natural: i32, glyphs: *const u16, count: u32, out: *mut [i32; 7], sideways: i32,
) -> i32 {
    if count == 0 {
        return 0;
    }
    let bytes = unsafe { face_bytes(&*this) };
    let Some([units, ..]) = sfnt::metrics(bytes) else { return DWRITE_E_FILEFORMAT };
    let Some(scale) = metric_scale(em, pixels_per_dip, units) else { return E_INVALIDARG };
    let result = unsafe { design_metrics(this, glyphs, count, out, sideways) };
    if result < 0 {
        return result;
    }
    for index in 0..count as usize {
        let destination = unsafe { out.add(index) };
        let mut glyph = unsafe { destination.read_unaligned() };
        for (index, metric) in glyph.iter_mut().enumerate() {
            if index != 1 || natural == 0 {
                *metric = pixel_aligned_metric(*metric, scale);
            }
        }
        unsafe { destination.write_unaligned(glyph) };
    }
    0
}

vtable!(FACTORY_VTABLE, 24; system_collection, custom_collection, register_collection, unregister_collection,
    file_reference, custom_file, create_face, default_params, monitor_params, custom_params,
    register_file, unregister_file, text_format, create_typography, gdi_interop, text_layout, gdi_layout, create_ellipsis,
    text_analyzer, substitution, glyph_analysis);
vtable!(NUMBER_SUBSTITUTION_VTABLE, 3;);
vtable!(TYPOGRAPHY_VTABLE, 6; add_font_feature, font_feature_count, get_font_feature);
vtable!(FILE_VTABLE, 6; reference_key, file_loader, analyze_file);
vtable!(LOADER_VTABLE, 7; create_stream, path_length, path_from_key, last_write_from_key);
vtable!(STREAM_VTABLE, 7; read_fragment, release_fragment, stream_size, stream_last_write);
vtable!(COLLECTION_VTABLE, 7; family_count, family_at, find_family, font_from_face);
vtable!(FAMILY_VTABLE, 9; parent_collection, font_count, font_at, family_names, first_font, matching_fonts);
vtable!(LIST_VTABLE, 6; parent_collection, font_count, font_at);
vtable!(FONT_VTABLE, 14; font_family, font_weight, font_stretch, font_style, font_flags,
    face_names, informational, font_flags, metrics, has_character, font_face);
vtable!(FACE_VTABLE, 18; get_face_type, get_files, get_face_index, face_simulations, font_flags, face_metrics,
    glyph_count, design_metrics, glyph_indices, try_font_table, release_font_table,
    outline, recommended_mode, gdi_metrics, gdi_glyph_metrics);
vtable!(STRINGS_VTABLE, 9; string_count, find_locale, locale_length, locale, value_length, value);
vtable!(PARAMS_VTABLE, 8; gamma, contrast, cleartype, geometry, mode);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_substitution_factory_validates_and_copies_settings() {
        type CreateSubstitution = unsafe extern "win64" fn(
            *mut Object, u32, *const u16, i32, *mut *mut Object,
        ) -> i32;

        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            let make: CreateSubstitution = std::mem::transmute((*factory).vtable.add(22).read());
            let mut substitution = factory;
            assert_eq!(make(factory, 4, ptr::null(), 0, &mut substitution), E_INVALIDARG);
            assert!(substitution.is_null());
            assert_eq!(make(factory, 5, ptr::null(), 0, &mut substitution), E_INVALIDARG);
            assert_eq!(make(factory, 2, ptr::null(), 0, &mut substitution), 0);
            assert_eq!(release(substitution), 0);
            let mut locale: Vec<_> = "en-US".encode_utf16().chain([0]).collect();
            assert_eq!(make(factory, 3, locale.as_ptr(), 1, &mut substitution), 0);
            locale.fill(0);
            let mut interface = ptr::null_mut();
            assert_eq!(query(substitution, &NUMBER_SUBSTITUTION, &mut interface), 0);
            assert_eq!(interface, substitution);
            assert!(matches!(&(*substitution).payload,
                Payload::NumberSubstitution {
                    _method: 3, _locale: Some(locale), _ignore_user_override: true,
                } if locale == "en-US"));
            assert_eq!(release(interface), 1);
            assert_eq!(release(substitution), 0);
            assert_eq!(release(factory), 0);
        }
    }

    #[test]
    fn recommended_mode_uses_gasp_pixel_size_and_explicit_override() {
        // One SFNT table, with symmetric smoothing enabled from 15 pixels.
        let mut sfnt = vec![0; 40];
        sfnt[4..6].copy_from_slice(&1u16.to_be_bytes());
        sfnt[12..16].copy_from_slice(b"gasp");
        sfnt[20..24].copy_from_slice(&28u32.to_be_bytes());
        sfnt[24..28].copy_from_slice(&12u32.to_be_bytes());
        sfnt[28..].copy_from_slice(&[0, 1, 0, 2, 0, 14, 0, 0, 255, 255, 0, 8]);
        let bytes: Arc<[u8]> = sfnt.into();
        let font = Arc::new(Font::Memory(
            InstalledFont {
                family: "Test".into(),
                full_name: "Test".into(),
                style: "Regular".into(),
                bold: false,
                italic: false,
            },
            bytes.clone(),
        ));
        unsafe {
            let mut face = ptr::null_mut();
            let mut params = ptr::null_mut();
            let mut explicit = ptr::null_mut();
            assert_eq!(create(&mut face, Payload::Face(font, bytes, 0, 0)), 0);
            assert_eq!(default_params(ptr::null_mut(), &mut params), 0);
            assert_eq!(custom_params(ptr::null_mut(), 2.2, 1.0, 1.0, 1, 1, &mut explicit), 0);
            let get_mode: unsafe extern "win64" fn(
                *mut Object, f32, f32, u32, *const Object, *mut u32,
            ) -> i32 = std::mem::transmute((*face).vtable.add(15).read());
            let mut mode = u32::MAX;
            assert_eq!(get_mode(face, 10.0, 1.0, 0, ptr::null(), &mut mode), E_INVALIDARG);
            assert_eq!(mode, 0);
            for (em, density, measuring, settings, expected) in [
                (10.0, 1.0, 0, params, 4),
                (10.0, 1.5, 0, params, 5),
                (10.0, 1.0, 1, params, 2),
                (10.0, 1.0, 2, params, 3),
                (50.0, 2.0, 1, params, 6),
                (50.0, 2.0, 1, explicit, 1),
            ] {
                assert_eq!(get_mode(face, em, density, measuring, settings, &mut mode), 0);
                assert_eq!(mode, expected);
            }
            assert_eq!(release(explicit), 0);
            assert_eq!(release(params), 0);
            assert_eq!(release(face), 0);
        }
    }

    #[test]
    fn typography_factory_preserves_feature_order_and_parameters() {
        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            let create: unsafe extern "win64" fn(*mut Object, *mut *mut Object) -> i32 =
                std::mem::transmute((*factory).vtable.add(16).read());
            let mut typography = ptr::null_mut();
            assert_eq!(create(factory, &mut typography), 0);

            let mut interface = ptr::null_mut();
            assert_eq!(query(typography, &TYPOGRAPHY, &mut interface), 0);
            assert_eq!(interface, typography);
            assert_eq!(release(interface), 1);
            let table = (*typography).vtable;
            let add: unsafe extern "win64" fn(*mut Object, FontFeature) -> i32 =
                std::mem::transmute(table.add(3).read());
            let count: unsafe extern "win64" fn(*mut Object) -> u32 =
                std::mem::transmute(table.add(4).read());
            let get: unsafe extern "win64" fn(*mut Object, u32, *mut FontFeature) -> i32 =
                std::mem::transmute(table.add(5).read());

            assert_eq!(count(typography), 0);
            let features = [1, 0].map(|parameter| FontFeature {
                tag: u32::from_le_bytes(*b"liga"),
                parameter,
            });
            for feature in features {
                assert_eq!(add(typography, feature), 0);
            }
            assert_eq!(count(typography), 2);
            let mut feature = FontFeature { tag: 0, parameter: 0 };
            for (index, expected) in features.into_iter().enumerate() {
                assert_eq!(get(typography, index as u32, &mut feature), 0);
                assert_eq!(feature, expected);
            }
            assert_eq!(get(typography, 2, &mut feature), E_INVALIDARG);
            assert_eq!(release(typography), 0);
            assert_eq!(release(factory), 0);
        }
    }


    #[test]
    fn font_stream_keeps_fragments_alive_until_released() {
        unsafe {
            let mut stream = ptr::null_mut();
            assert_eq!(create(&mut stream, Payload::Stream(Arc::from([1, 2, 3]), 17)), 0);
            let mut start = ptr::null();
            let mut fragment = ptr::null_mut();
            assert!(read_fragment(stream, &mut start, u64::MAX, 2, &mut fragment) < 0);
            assert_eq!(read_fragment(stream, &mut start, 1, 2, &mut fragment), 0);
            assert_eq!(release(stream), 1);
            assert_eq!(std::slice::from_raw_parts(start, 2), &[2, 3]);
            release_fragment(stream, fragment);
        }
    }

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
            assert_eq!(create(&mut names, Payload::Strings("Font 🎨".into())), 0);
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
