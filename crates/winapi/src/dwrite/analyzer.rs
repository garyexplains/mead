use super::{E_INVALIDARG, E_NOTIMPL, Object, Payload, Vtable, add_ref, create, query, release};
use std::ptr;

pub(super) const IID: u128 = 0x5d369c24e6e4b384_43b47f46b7e6163e;
type Interface = *const *const *const ();

pub(super) unsafe extern "win64" fn text_analyzer(_: *mut Object, out: *mut *mut Object) -> i32 {
    unsafe { create(out, Payload::TextAnalyzer) }
}

unsafe fn method(object: Interface, index: usize) -> *const () {
    unsafe { (*object).add(index).read() }
}

unsafe extern "win64" fn analyze_number_substitution(
    _: *mut Object,
    source: Interface,
    mut position: u32,
    length: u32,
    sink: Interface,
) -> i32 {
    let Some(end) = position.checked_add(length) else {
        return E_INVALIDARG;
    };
    if source.is_null() || sink.is_null() {
        return E_INVALIDARG;
    }
    let get: unsafe extern "win64" fn(Interface, u32, *mut u32, *mut Interface) -> i32 =
        unsafe { std::mem::transmute(method(source, 7)) };
    let set: unsafe extern "win64" fn(Interface, u32, u32, Interface) -> i32 =
        unsafe { std::mem::transmute(method(sink, 6)) };
    while position < end {
        let mut span = 0;
        let mut substitution = ptr::null();
        let result = unsafe { get(source, position, &mut span, &mut substitution) };
        if result < 0 {
            return result;
        }
        let count = span.min(end - position);
        let result = if count != 0 {
            unsafe { set(sink, position, count, substitution) }
        } else {
            E_INVALIDARG
        };
        if !substitution.is_null() {
            let release_ref: unsafe extern "win64" fn(Interface) -> u32 =
                unsafe { std::mem::transmute(method(substitution, 2)) };
            unsafe { release_ref(substitution) };
        }
        if result < 0 {
            return result;
        }
        position += count;
    }
    0
}

unsafe fn text_at(source: Interface, mut position: u32, length: u32) -> Result<Vec<u16>, i32> {
    let end = position.checked_add(length).ok_or(E_INVALIDARG)?;
    let get: unsafe extern "win64" fn(Interface, u32, *mut *const u16, *mut u32) -> i32 =
        unsafe { std::mem::transmute(method(source, 3)) };
    let mut text = Vec::new();
    text.try_reserve_exact(length as usize)
        .map_err(|_| 0x8007_000e_u32 as i32)?;
    while position < end {
        let mut fragment = ptr::null();
        let mut span = 0;
        let status = unsafe { get(source, position, &mut fragment, &mut span) };
        if status < 0 {
            return Err(status);
        }
        let count = span.min(end - position);
        if count == 0 || fragment.is_null() {
            return Err(E_INVALIDARG);
        }
        text.extend_from_slice(unsafe { std::slice::from_raw_parts(fragment, count as usize) });
        position += count;
    }
    Ok(text)
}

struct UnicodeApi {
    open: unsafe extern "C" fn(i32, *const std::ffi::c_char, *const u16, i32, *mut i32) -> usize,
    next: unsafe extern "C" fn(usize) -> i32,
    status: unsafe extern "C" fn(usize) -> i32,
    close: unsafe extern "C" fn(usize),
    direction: unsafe extern "C" fn(i32) -> i32,
    bidi_open: unsafe extern "C" fn() -> usize,
    bidi_set_para: unsafe extern "C" fn(usize, *const u16, i32, u8, *mut u8, *mut i32),
    bidi_levels: unsafe extern "C" fn(usize, *mut i32) -> *const u8,
    bidi_close: unsafe extern "C" fn(usize),
    script: unsafe extern "C" fn(i32, *mut i32) -> i32,
    script_name: unsafe extern "C" fn(i32) -> *const std::ffi::c_char,
}

fn unicode_api() -> Option<&'static UnicodeApi> {
    use mead_host::linux_x11::HostLibrary;
    static API: std::sync::OnceLock<Option<UnicodeApi>> = std::sync::OnceLock::new();
    API.get_or_init(|| {
        fn load(library: &HostLibrary, suffix: &str) -> Option<UnicodeApi> {
            macro_rules! symbol {
                ($name:literal) => {
                    unsafe { std::mem::transmute(library.symbol(&format!("{}{}", $name, suffix))?) }
                };
            }
            Some(UnicodeApi {
                open: symbol!("ubrk_open"),
                next: symbol!("ubrk_next"),
                status: symbol!("ubrk_getRuleStatus"),
                close: symbol!("ubrk_close"),
                direction: symbol!("u_charDirection"),
                bidi_open: symbol!("ubidi_open"),
                bidi_set_para: symbol!("ubidi_setPara"),
                bidi_levels: symbol!("ubidi_getLevels"),
                bidi_close: symbol!("ubidi_close"),
                script: symbol!("uscript_getScript"),
                script_name: symbol!("uscript_getShortName"),
            })
        }
        if let Some(library) = HostLibrary::load("libicuuc.so") {
            if let Some(api) = load(&library, "") {
                return Some(api);
            }
        }
        (50..=99).rev().find_map(|major| {
            let library = HostLibrary::load(&format!("libicuuc.so.{major}"))?;
            load(&library, &format!("_{major}"))
        })
    })
    .as_ref()
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct ScriptAnalysis {
    script: u16,
    shapes: u32,
}

const SCRIPT_TAGS: &[(u16, [u8; 4])] = &[
    (1, *b"Zyyy"),
    (2, *b"Zinh"),
    (3, *b"Arab"),
    (4, *b"Armn"),
    (9, *b"Beng"),
    (10, *b"Bopo"),
    (22, *b"Cyrl"),
    (24, *b"Deva"),
    (26, *b"Ethi"),
    (27, *b"Geor"),
    (30, *b"Grek"),
    (31, *b"Gujr"),
    (32, *b"Guru"),
    (33, *b"Hani"),
    (34, *b"Hang"),
    (36, *b"Hebr"),
    (37, *b"Hira"),
    (43, *b"Knda"),
    (44, *b"Kana"),
    (47, *b"Khmr"),
    (48, *b"Laoo"),
    (49, *b"Latn"),
    (56, *b"Mlym"),
    (59, *b"Mong"),
    (60, *b"Mymr"),
    (69, *b"Orya"),
    (78, *b"Sinh"),
    (81, *b"Syrc"),
    (87, *b"Taml"),
    (88, *b"Telu"),
    (89, *b"Thaa"),
    (90, *b"Thai"),
    (91, *b"Tibt"),
];

unsafe fn shaping_script(analysis: *const ScriptAnalysis) -> Option<[u8; 4]> {
    if analysis.is_null() {
        return None;
    }
    let script = unsafe { ptr::addr_of!((*analysis).script).read_unaligned() };
    SCRIPT_TAGS
        .iter()
        .find(|&&(id, _)| id == script)
        .map(|&(_, tag)| tag)
}

fn script_analysis(api: &UnicodeApi, character: char) -> ScriptAnalysis {
    let mut status = 0;
    let script = unsafe { (api.script)(character as i32, &mut status) };
    let name = if status <= 0 {
        unsafe { (api.script_name)(script) }
    } else {
        ptr::null()
    };
    let name = if name.is_null() {
        &[]
    } else {
        unsafe { std::ffi::CStr::from_ptr(name) }.to_bytes()
    };
    let script = SCRIPT_TAGS
        .iter()
        .find(|(_, tag)| tag.as_slice() == name)
        .map_or(0, |(id, _)| *id);
    let nonvisual = character.is_control()
        || matches!(character as u32,
        0xad | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2064
        | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb);
    ScriptAnalysis {
        script,
        shapes: u32::from(nonvisual),
    }
}

fn script_runs(api: &UnicodeApi, text: &[u16]) -> Vec<(ScriptAnalysis, u32)> {
    let mut runs: Vec<(ScriptAnalysis, u32)> = Vec::new();
    for character in char::decode_utf16(text.iter().copied()) {
        let (mut current, length) = match character {
            Ok(character) => (
                script_analysis(api, character),
                character.len_utf16() as u32,
            ),
            Err(_) => (
                ScriptAnalysis {
                    script: 0,
                    shapes: 0,
                },
                1,
            ),
        };
        if let Some((previous, count)) = runs.last_mut() {
            if current.shapes == 0 && previous.shapes == 0 {
                if current.script <= 2 && previous.script > 2 {
                    current.script = previous.script;
                } else if previous.script <= 2 && current.script > 2 {
                    previous.script = current.script;
                }
            }
            if *previous == current {
                *count += length;
                continue;
            }
        }
        runs.push((current, length));
    }
    runs
}

unsafe extern "win64" fn analyze_script(
    _: *mut Object,
    source: Interface,
    mut position: u32,
    length: u32,
    sink: Interface,
) -> i32 {
    if length == 0 {
        return 0;
    }
    if source.is_null() || sink.is_null() {
        return E_INVALIDARG;
    }
    let Some(api) = unicode_api() else {
        return E_NOTIMPL;
    };
    let text = match unsafe { text_at(source, position, length) } {
        Ok(text) => text,
        Err(error) => return error,
    };
    let set: unsafe extern "win64" fn(Interface, u32, u32, *const ScriptAnalysis) -> i32 =
        unsafe { std::mem::transmute(method(sink, 3)) };
    for (analysis, count) in script_runs(api, &text) {
        let status = unsafe { set(sink, position, count, &analysis) };
        if status < 0 {
            return status;
        }
        position += count;
    }
    0
}

fn explicit_bidi_levels(api: &UnicodeApi, text: &[u16], base: u8) -> Vec<u8> {
    const BLOCK_SEPARATOR: i32 = 7;
    let mut characters = Vec::new();
    let mut position = 0;
    for ch in char::decode_utf16(text.iter().copied()) {
        let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
        let count = ch.len_utf16();
        let class = unsafe { (api.direction)(ch as i32) };
        characters.push((position, count, ch as u32, class));
        position += count;
    }

    // Resolve FSI from the first strong character in its own isolate,
    // excluding nested isolates. Unmatched FSI defaults to left-to-right.
    let mut fsi_rtl = vec![None; characters.len()];
    let mut isolates = Vec::new();
    for (index, &(_, _, ch, class)) in characters.iter().enumerate() {
        match ch {
            0x2066..=0x2068 => isolates.push((ch == 0x2068).then_some(index)),
            0x2069 => {
                isolates.pop();
            }
            _ if class == BLOCK_SEPARATOR => isolates.clear(),
            _ if matches!(class, 0 | 1 | 13) => {
                if let Some(Some(start)) = isolates.last() {
                    fsi_rtl[*start].get_or_insert(class != 0);
                }
            }
            _ => {}
        }
    }

    let mut levels = vec![base; text.len()];
    let mut stack = vec![(base, false)];
    let (mut overflow_isolates, mut overflow_embeddings, mut valid_isolates) = (0u32, 0u32, 0u32);
    for (index, (position, count, ch, class)) in characters.into_iter().enumerate() {
        let mut level = stack.last().unwrap().0;
        match ch {
            0x202a | 0x202b | 0x202d | 0x202e | 0x2066..=0x2068 => {
                let isolate = matches!(ch, 0x2066..=0x2068);
                let rtl = matches!(ch, 0x202b | 0x202e | 0x2067)
                    || ch == 0x2068 && fsi_rtl[index].unwrap_or(false);
                let next = if rtl {
                    (level + 1) | 1
                } else {
                    (level + 2) & !1
                };
                if next <= 125 && overflow_isolates == 0 && overflow_embeddings == 0 {
                    stack.push((next, isolate));
                    valid_isolates += u32::from(isolate);
                } else if isolate {
                    overflow_isolates += 1;
                } else if overflow_isolates == 0 {
                    overflow_embeddings += 1;
                }
            }
            0x202c if overflow_isolates == 0 => {
                if overflow_embeddings != 0 {
                    overflow_embeddings -= 1;
                } else if stack.len() > 1 && !stack.last().unwrap().1 {
                    stack.pop();
                }
            }
            0x2069 => {
                if overflow_isolates != 0 {
                    overflow_isolates -= 1;
                } else if valid_isolates != 0 {
                    overflow_embeddings = 0;
                    while !stack.pop().unwrap().1 {}
                    valid_isolates -= 1;
                }
                level = stack.last().unwrap().0;
            }
            _ if class == BLOCK_SEPARATOR => {
                stack.truncate(1);
                (overflow_isolates, overflow_embeddings, valid_isolates) = (0, 0, 0);
                level = base;
            }
            _ => {}
        }
        levels[position..position + count].fill(level);
    }
    levels
}

fn bidi_levels(api: &UnicodeApi, text: &[u16], base: u8) -> Result<Vec<u8>, i32> {
    let length = i32::try_from(text.len()).map_err(|_| E_INVALIDARG)?;
    let handle = unsafe { (api.bidi_open)() };
    if handle == 0 {
        return Err(0x8007_000eu32 as i32);
    }
    let result = (|| {
        let mut error = 0;
        unsafe {
            (api.bidi_set_para)(
                handle,
                text.as_ptr(),
                length,
                base,
                ptr::null_mut(),
                &mut error,
            )
        };
        if error > 0 {
            return Err(0x8000_4005u32 as i32);
        }
        let levels = unsafe { (api.bidi_levels)(handle, &mut error) };
        if levels.is_null() || error > 0 {
            return Err(0x8000_4005u32 as i32);
        }
        Ok(unsafe { std::slice::from_raw_parts(levels, text.len()) }.to_vec())
    })();
    unsafe { (api.bidi_close)(handle) };
    result
}

unsafe extern "win64" fn analyze_bidi(
    _: *mut Object,
    source: Interface,
    mut position: u32,
    length: u32,
    sink: Interface,
) -> i32 {
    if length == 0 {
        return 0;
    }
    if source.is_null() || sink.is_null() || length > i32::MAX as u32 {
        return E_INVALIDARG;
    }
    let Some(api) = unicode_api() else {
        return E_NOTIMPL;
    };
    let paragraph: unsafe extern "win64" fn(Interface) -> u32 =
        unsafe { std::mem::transmute(method(source, 5)) };
    let base = match unsafe { paragraph(source) } {
        level @ 0..=1 => level as u8,
        _ => return E_NOTIMPL,
    };
    let text = match unsafe { text_at(source, position, length) } {
        Ok(text) => text,
        Err(error) => return error,
    };
    let resolved = match bidi_levels(api, &text, base) {
        Ok(levels) => levels,
        Err(error) => return error,
    };
    let levels: Vec<_> = explicit_bidi_levels(api, &text, base)
        .into_iter()
        .zip(resolved)
        .collect();
    let set: unsafe extern "win64" fn(Interface, u32, u32, u8, u8) -> i32 =
        unsafe { std::mem::transmute(method(sink, 5)) };
    for run in levels.chunk_by(|a, b| a == b) {
        let count = run.len() as u32;
        let status = unsafe { set(sink, position, count, run[0].0, run[0].1) };
        if status < 0 {
            return status;
        }
        position += count;
    }
    0
}

fn line_breakpoints(text: &[u16], locale: &std::ffi::CStr) -> Result<Vec<u8>, i32> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let length = i32::try_from(text.len()).map_err(|_| E_INVALIDARG)?;
    let api = unicode_api().ok_or(E_NOTIMPL)?;
    let mut flags = Vec::new();
    flags
        .try_reserve_exact(text.len())
        .map_err(|_| 0x8007_000e_u32 as i32)?;
    // Each byte contains before and after conditions followed by two flags.
    flags.extend(text.iter().map(|&unit| {
        let whitespace = char::from_u32(u32::from(unit)).is_some_and(char::is_whitespace);
        0b1010 | (u8::from(whitespace) << 4) | (u8::from(unit == 0x00ad) << 5)
    }));
    let mut status = 0;
    const UBRK_LINE: i32 = 2;
    let handle = unsafe {
        (api.open)(
            UBRK_LINE,
            locale.as_ptr(),
            text.as_ptr(),
            length,
            &mut status,
        )
    };
    if handle == 0 || status > 0 {
        if handle != 0 {
            unsafe { (api.close)(handle) };
        }
        return Err(0x8000_4005u32 as i32);
    }
    loop {
        let boundary = unsafe { (api.next)(handle) };
        if boundary <= 0 || boundary > length {
            break;
        }
        let index = boundary as usize;
        let condition = if unsafe { (api.status)(handle) } >= 100 {
            3
        } else {
            1
        };
        flags[index - 1] = (flags[index - 1] & !0b1100) | (condition << 2);
        if index < flags.len() {
            flags[index] = (flags[index] & !0b0011) | condition;
        }
    }
    unsafe { (api.close)(handle) };
    Ok(flags)
}

pub(in crate::dwrite) type LocaleSpans =
    std::collections::BTreeMap<std::ffi::CString, Vec<std::ops::Range<usize>>>;

pub(in crate::dwrite) fn localized_breakpoints(
    text: &[u16],
    spans: LocaleSpans,
) -> Result<Vec<u8>, i32> {
    if spans.len() == 1 {
        return line_breakpoints(text, spans.keys().next().unwrap());
    }
    let mut flags = vec![0; text.len()];
    for (locale, ranges) in spans {
        // ICU sees the complete text for each locale. Breaking each span in
        // isolation would introduce false boundaries at its edges.
        let detected = line_breakpoints(text, &locale)?;
        for range in ranges {
            flags[range.clone()].copy_from_slice(&detected[range]);
        }
    }
    // The preceding character's locale determines the shared boundary.
    for index in 1..flags.len() {
        flags[index] = (flags[index] & !3) | ((flags[index - 1] >> 2) & 3);
    }
    Ok(flags)
}

unsafe extern "win64" fn analyze_line_breakpoints(
    _: *mut Object,
    source: Interface,
    position: u32,
    length: u32,
    sink: Interface,
) -> i32 {
    if length == 0 {
        return 0;
    }
    if source.is_null() || sink.is_null() || length > i32::MAX as u32 {
        return E_INVALIDARG;
    }
    let flags = match (|| {
        let text = unsafe { text_at(source, position, length) }?;
        let get_locale: unsafe extern "win64" fn(Interface, u32, *mut u32, *mut *const u16) -> i32 =
            unsafe { std::mem::transmute(method(source, 6)) };
        let mut spans = LocaleSpans::new();
        let mut offset = 0;
        while offset < length {
            let mut span = 0;
            let mut name = ptr::null();
            let status = unsafe { get_locale(source, position + offset, &mut span, &mut name) };
            if status < 0 {
                return Err(status);
            }
            if span == 0 {
                if !name.is_null() {
                    return Err(E_INVALIDARG);
                }
                span = length - offset;
            }
            let end = offset + span.min(length - offset);
            let locale = unsafe { mead_rt::wide_to_string(name) }
                .and_then(|name| std::ffi::CString::new(name).ok())
                .unwrap_or_default();
            spans
                .entry(locale)
                .or_default()
                .push(offset as usize..end as usize);
            offset = end;
        }
        localized_breakpoints(&text, spans)
    })() {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    let set: unsafe extern "win64" fn(Interface, u32, u32, *const u8) -> i32 =
        unsafe { std::mem::transmute(method(sink, 4)) };
    unsafe { set(sink, position, length, flags.as_ptr()) }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TypographyFeatures {
    entries: *const super::FontFeature,
    count: u32,
}

unsafe fn shape_features(
    features: *const *const (),
    lengths: *const u32,
    count: u32,
    text_length: u32,
) -> Result<Vec<super::shaping::Feature>, i32> {
    let mut result = Vec::new();
    if count == 0 {
        return Ok(result);
    }
    if features.is_null() || lengths.is_null() {
        return Err(E_INVALIDARG);
    }
    let mut start = 0u32;
    for range in 0..count as usize {
        let length = unsafe { lengths.add(range).read_unaligned() };
        let end = start
            .checked_add(length)
            .filter(|&end| end <= text_length)
            .ok_or(E_INVALIDARG)?;
        let entry = unsafe { features.add(range).read_unaligned() }.cast::<TypographyFeatures>();
        if !entry.is_null() && start != end {
            let entry = unsafe { entry.read_unaligned() };
            if entry.count != 0 && entry.entries.is_null() {
                return Err(E_INVALIDARG);
            }
            result
                .try_reserve(entry.count as usize)
                .map_err(|_| 0x8007_000eu32 as i32)?;
            for index in 0..entry.count as usize {
                let feature = unsafe { entry.entries.add(index).read_unaligned() };
                result.push(super::shaping::Feature {
                    tag: u32::from_be_bytes(feature.tag.to_le_bytes()),
                    value: feature.parameter,
                    start,
                    end,
                });
            }
        }
        start = end;
    }
    if start != text_length {
        return Err(E_INVALIDARG);
    }
    Ok(result)
}

pub(super) fn native_digit_zero(locale: &str) -> Option<u16> {
    if locale.eq_ignore_ascii_case("ar-SA") {
        Some(0x0660)
    } else if locale.eq_ignore_ascii_case("fa-IR") {
        Some(0x06f0)
    } else {
        None
    }
}

fn substitute_digits(text: &mut [u16], method: u32, locale: Option<&str>, rtl: bool) {
    let Some(zero) = locale.and_then(native_digit_zero) else {
        return;
    };
    if method == 2 {
        return;
    }
    let contextual = matches!(method, 0 | 1);
    let unicode = if contextual { unicode_api() } else { None };
    let mut native_context = rtl;
    let mut index = 0;
    while index < text.len() {
        let unit = text[index];
        if (0x30..=0x39).contains(&unit) {
            if !contextual || native_context {
                text[index] = zero + (unit - 0x30);
            }
            index += 1;
            continue;
        }
        let character = char::decode_utf16(text[index..].iter().copied().take(2))
            .next()
            .unwrap()
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        if let Some(api) = unicode {
            match unsafe { (api.direction)(character as i32) } {
                0 | 1 => native_context = false, // L or R (including LRM/RLM).
                13 => native_context = true,     // AL (including ALM).
                7 => native_context = rtl,       // A paragraph boundary resets the context.
                _ => {}
            }
        } else if contextual && character.is_alphabetic() {
            native_context =
                matches!(character as u32, 0x0600..=0x08ff | 0xfb50..=0xfdff | 0xfe70..=0xfeff);
        }
        index += character.len_utf16();
    }
}

unsafe extern "win64" fn get_glyphs(
    _: *mut Object,
    text: *const u16,
    length: u32,
    face: *mut Object,
    sideways: i32,
    rtl: i32,
    analysis: *const ScriptAnalysis,
    locale: *const u16,
    substitution: Interface,
    features: *const *const (),
    feature_lengths: *const u32,
    feature_ranges: u32,
    capacity: u32,
    clusters: *mut u16,
    text_properties: *mut u16,
    glyphs: *mut u16,
    glyph_properties: *mut u16,
    actual: *mut u32,
) -> i32 {
    if actual.is_null() {
        return E_INVALIDARG;
    }
    unsafe { actual.write_unaligned(0) };
    if length == 0 {
        return 0;
    }
    if text.is_null()
        || face.is_null()
        || clusters.is_null()
        || text_properties.is_null()
        || glyphs.is_null()
        || glyph_properties.is_null()
        || length > u32::from(u16::MAX) + 1
    {
        return E_INVALIDARG;
    }
    if unsafe { (*face).vtable } != super::FACE_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let mut text: Vec<_> = (0..length as usize)
        .map(|index| unsafe { text.add(index).read_unaligned() })
        .collect();
    if !substitution.is_null() {
        let object = substitution.cast::<Object>();
        if unsafe { (*object).vtable } != super::NUMBER_SUBSTITUTION_VTABLE.0.as_ptr() {
            return E_NOTIMPL;
        }
        let Payload::NumberSubstitution {
            _method, _locale, ..
        } = (unsafe { &(*object).payload })
        else {
            return E_INVALIDARG;
        };
        substitute_digits(&mut text, *_method, _locale.as_deref(), rtl != 0);
    }
    let features =
        match unsafe { shape_features(features, feature_lengths, feature_ranges, length) } {
            Ok(features) => features,
            Err(error) => return error,
        };
    let data = unsafe { super::face_bytes(&*face) };
    let locale = unsafe { mead_rt::wide_to_string(locale) }
        .and_then(|name| std::ffi::CString::new(name).ok());
    if let Some(shaped) = super::shaping::shape(
        data,
        &text,
        rtl != 0,
        sideways != 0,
        unsafe { shaping_script(analysis) },
        locale.as_deref(),
        &features,
    ) {
        if shaped.len() > capacity as usize || shaped.len() > usize::from(u16::MAX) + 1 {
            return 0x8007_007au32 as i32;
        }
        let mut groups = shaped
            .chunk_by(|left, right| left.cluster == right.cluster)
            .peekable();
        let mut glyph_index = 0;
        let mut start = 0;
        while let Some(group) = groups.next() {
            let end = groups
                .peek()
                .map_or(text.len(), |next| next[0].cluster as usize);
            if end <= start
                || end > text.len()
                || group.iter().any(|glyph| glyph.id > u32::from(u16::MAX))
            {
                return E_INVALIDARG;
            }
            for index in start..end {
                unsafe {
                    clusters.add(index).write_unaligned(glyph_index as u16);
                    text_properties.add(index).write_unaligned(0);
                }
            }
            let unit = text[start];
            let justification = if unit == 0x20 { 4 } else { 2 };
            for (index, glyph) in group.iter().enumerate() {
                let flags =
                    justification | (u16::from(index == 0) << 4) | (u16::from(unit == 0x200b) << 6);
                unsafe {
                    glyphs
                        .add(glyph_index + index)
                        .write_unaligned(glyph.id as u16);
                    glyph_properties
                        .add(glyph_index + index)
                        .write_unaligned(flags);
                }
            }
            start = end;
            glyph_index += group.len();
        }
        unsafe { actual.write_unaligned(shaped.len() as u32) };
        return 0;
    }

    if !features.is_empty()
        || sideways != 0
        || rtl != 0
        || text
            .iter()
            .any(|&unit| !matches!(unit, 0x20..=0x7e | 0x200b))
    {
        return E_NOTIMPL;
    }
    if capacity < length {
        return 0x8007_007au32 as i32;
    }
    for (index, unit) in text.into_iter().enumerate() {
        let id = super::sfnt::glyph(data, u32::from(unit));
        let justification = if unit == 0x20 { 4 } else { 2 };
        let flags = justification | (1 << 4) | (u16::from(unit == 0x200b) << 6);
        unsafe {
            clusters.add(index).write_unaligned(index as u16);
            text_properties.add(index).write_unaligned(0);
            glyphs.add(index).write_unaligned(id);
            glyph_properties.add(index).write_unaligned(flags);
        }
    }
    unsafe { actual.write_unaligned(length) };
    0
}

unsafe extern "win64" fn glyph_placements(
    _: *mut Object,
    text: *const u16,
    _: *const u16,
    _: *mut u16,
    text_length: u32,
    glyphs: *const u16,
    properties: *const u16,
    count: u32,
    face: *mut Object,
    em_size: f32,
    sideways: i32,
    rtl: i32,
    analysis: *const ScriptAnalysis,
    locale: *const u16,
    features: *const *const (),
    feature_lengths: *const u32,
    feature_ranges: u32,
    advances: *mut f32,
    offsets: *mut [f32; 2],
) -> i32 {
    if count == 0 {
        return 0;
    }
    if glyphs.is_null()
        || properties.is_null()
        || face.is_null()
        || advances.is_null()
        || offsets.is_null()
        || !em_size.is_finite()
        || em_size <= 0.0
    {
        return E_INVALIDARG;
    }
    if unsafe { (*face).vtable } != super::FACE_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let features =
        match unsafe { shape_features(features, feature_lengths, feature_ranges, text_length) } {
            Ok(features) => features,
            Err(error) => return error,
        };
    let data = unsafe { super::face_bytes(&*face) };
    let Some(units) = super::sfnt::metrics(data)
        .map(|metrics| metrics[0])
        .filter(|&units| units != 0)
    else {
        return E_INVALIDARG;
    };
    let scale = em_size / f32::from(units);
    if !text.is_null() && (1..=65536).contains(&text_length) {
        let text = unsafe { std::slice::from_raw_parts(text, text_length as usize) };
        let locale = unsafe { mead_rt::wide_to_string(locale) }
            .and_then(|name| std::ffi::CString::new(name).ok());
        if let Some(shaped) = super::shaping::shape(
            data,
            text,
            rtl != 0,
            sideways != 0,
            unsafe { shaping_script(analysis) },
            locale.as_deref(),
            &features,
        )
        .filter(|shaped| {
            shaped.len() == count as usize
                && shaped.iter().enumerate().all(|(index, glyph)| {
                    glyph.id == u32::from(unsafe { glyphs.add(index).read_unaligned() })
                })
        }) {
            for (index, glyph) in shaped.iter().enumerate() {
                let zero_width = unsafe { properties.add(index).read_unaligned() } & (1 << 6) != 0;
                let width = if zero_width {
                    0.0
                } else {
                    glyph.advance as f32 * scale
                };
                let offset = glyph.offset.map(|value| value as f32 * scale);
                unsafe {
                    advances.add(index).write_unaligned(width);
                    offsets.add(index).write_unaligned(offset);
                }
            }
            return 0;
        }
    }
    if !features.is_empty() {
        return E_NOTIMPL;
    }
    for index in 0..count as usize {
        let glyph = unsafe { glyphs.add(index).read_unaligned() };
        let properties = unsafe { properties.add(index).read_unaligned() };
        let advance = if properties & (1 << 6) != 0 {
            Some(0)
        } else if sideways != 0 {
            super::sfnt::design_metrics(data, glyph).map(|metrics| metrics[4] as u32)
        } else {
            super::sfnt::horizontal_advance(data, glyph)
        };
        let Some(advance) = advance else {
            return E_INVALIDARG;
        };
        unsafe {
            advances.add(index).write_unaligned(advance as f32 * scale);
            offsets.add(index).write_unaligned([0.0; 2]);
        }
    }
    0
}

unsafe extern "win64" fn gdi_glyph_placements(
    this: *mut Object,
    text: *const u16,
    clusters: *const u16,
    text_properties: *mut u16,
    text_length: u32,
    glyphs: *const u16,
    properties: *const u16,
    count: u32,
    face: *mut Object,
    em_size: f32,
    pixels_per_dip: f32,
    transform: *const [f32; 6],
    natural: i32,
    sideways: i32,
    rtl: i32,
    analysis: *const ScriptAnalysis,
    locale: *const u16,
    features: *const *const (),
    feature_lengths: *const u32,
    feature_ranges: u32,
    advances: *mut f32,
    offsets: *mut [f32; 2],
) -> i32 {
    if count == 0 {
        return 0;
    }
    let Some(grid) =
        (unsafe { super::format::layout::PixelGrid::new(pixels_per_dip, transform, natural) })
    else {
        return E_INVALIDARG;
    };
    let status = unsafe {
        glyph_placements(
            this,
            text,
            clusters,
            text_properties,
            text_length,
            glyphs,
            properties,
            count,
            face,
            em_size,
            sideways,
            rtl,
            analysis,
            locale,
            features,
            feature_lengths,
            feature_ranges,
            advances,
            offsets,
        )
    };
    if status >= 0 {
        for index in 0..count as usize {
            let advance = unsafe { advances.add(index) };
            unsafe {
                advance.write_unaligned(grid.glyph_advance(advance.read_unaligned(), sideways != 0))
            };
        }
    }
    status
}

vtable!(pub(super) VTABLE, 10;
    analyze_script, analyze_bidi, analyze_number_substitution, analyze_line_breakpoints,
    get_glyphs, glyph_placements, gdi_glyph_placements);

#[test]
fn analyzer_reports_source_runs_and_clips_to_requested_range() {
    #[repr(C)]
    struct Sink {
        table: *const *const (),
        runs: Vec<(u32, u32)>,
    }

    unsafe extern "win64" fn get(
        _: Interface,
        position: u32,
        count: *mut u32,
        value: *mut Interface,
    ) -> i32 {
        unsafe {
            count.write(if position == 3 { 2 } else { 8 });
            value.write(ptr::null());
        }
        0
    }

    unsafe extern "win64" fn set(sink: *mut Sink, position: u32, count: u32, _: Interface) -> i32 {
        unsafe { (*sink).runs.push((position, count)) };
        0
    }

    let mut source = [ptr::null(); 8];
    source[7] = get as *const ();
    let mut methods = [ptr::null(); 7];
    methods[6] = set as *const ();
    let mut sink = Sink {
        table: methods.as_ptr(),
        runs: Vec::new(),
    };
    unsafe {
        let mut analyzer = ptr::null_mut();
        let factory_create: unsafe extern "win64" fn(*mut Object, *mut *mut Object) -> i32 =
            std::mem::transmute(super::FACTORY_VTABLE.0[21]);
        assert_eq!(factory_create(ptr::null_mut(), &mut analyzer), 0);
        let mut identity = ptr::null_mut();
        assert_eq!(query(analyzer, &IID, &mut identity), 0);
        assert_eq!(identity, analyzer);
        let analyze: unsafe extern "win64" fn(*mut Object, Interface, u32, u32, Interface) -> i32 =
            std::mem::transmute(method(analyzer.cast(), 5));
        assert_eq!(
            analyze(
                analyzer,
                &source.as_ptr(),
                3,
                5,
                (&mut sink as *mut Sink).cast()
            ),
            0
        );
        assert_eq!(sink.runs, [(3, 2), (5, 3)]);
        assert_eq!(release(identity), 1);
        assert_eq!(release(analyzer), 0);
    }
}

#[test]
fn analyzer_line_breaks_use_utf16_positions_and_mark_hard_breaks() {
    if unicode_api().is_none() {
        return;
    }
    let text: Vec<u16> = "A 😀\r\nB\u{00ad}C".encode_utf16().collect();
    let flags = line_breakpoints(&text, c"").unwrap();
    assert_eq!(flags.len(), text.len());
    assert_ne!(flags[1] & 16, 0);
    assert_eq!((flags[2] >> 2) & 3, 2); // No break within the surrogate pair.
    assert_eq!((flags[4] >> 2) & 3, 2); // No break between CR and LF.
    assert_eq!((flags[5] >> 2) & 3, 3);
    assert_eq!(flags[6] & 3, 3);
    assert_ne!(flags[7] & 32, 0);
    assert_eq!((flags[7] >> 2) & 3, 1);
}

#[test]
fn analyzer_glyph_placements_scale_advances_and_preserve_zero_width() {
    let Some((font, data, glyph, advance, units)) = super::families()
        .iter()
        .flat_map(|family| &family.fonts)
        .find_map(|font| {
            let data = font.bytes().ok()?;
            let units = super::sfnt::metrics(&data)?[0];
            let glyph = super::sfnt::glyph(&data, 'A' as u32);
            let advance = super::sfnt::horizontal_advance(&data, glyph)?;
            (units != 0 && glyph != 0).then(|| (font.clone(), data, glyph, advance, units))
        })
    else {
        return;
    };
    let mut face = ptr::null_mut();
    let mut advances = [-1.0; 2];
    let mut offsets = [[-1.0; 2]; 2];
    let glyphs = [glyph; 2];
    let properties = [0, 1 << 6];
    unsafe {
        assert_eq!(create(&mut face, Payload::Face(font, data, 0, 0)), 0);
        let text = [b'A' as u16, 0x200b];
        let mut clusters = [u16::MAX; 2];
        let mut text_props = [u16::MAX; 2];
        let mut glyph_ids = [u16::MAX; 2];
        let mut glyph_flags = [u16::MAX; 2];
        let mut count = 0;
        let mut map = |capacity| {
            get_glyphs(
                ptr::null_mut(),
                text.as_ptr(),
                2,
                face,
                0,
                0,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                capacity,
                clusters.as_mut_ptr(),
                text_props.as_mut_ptr(),
                glyph_ids.as_mut_ptr(),
                glyph_flags.as_mut_ptr(),
                &mut count,
            )
        };
        assert_eq!(map(1), 0x8007_007au32 as i32);
        assert_eq!(map(2), 0);
        assert_eq!(count, 2);
        assert_eq!(clusters, [0, 1]);
        assert_eq!(glyph_ids[0], glyph);
        assert_ne!(glyph_flags[1] & (1 << 6), 0);
        assert_eq!(
            glyph_placements(
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                0,
                glyphs.as_ptr(),
                properties.as_ptr(),
                2,
                face,
                f32::from(units),
                0,
                0,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                advances.as_mut_ptr(),
                offsets.as_mut_ptr(),
            ),
            0,
        );
        assert_eq!(advances, [advance as f32, 0.0]);
        let matrix = [2.0, 0.0, 0.0, 3.0, 10.0, 20.0];
        assert_eq!(
            gdi_glyph_placements(
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                0,
                glyphs.as_ptr(),
                properties.as_ptr(),
                2,
                face,
                13.0,
                1.5,
                &matrix,
                0,
                0,
                0,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                advances.as_mut_ptr(),
                offsets.as_mut_ptr(),
            ),
            0,
        );
        let scaled = advance as f32 * (13.0 / f32::from(units));
        assert!((advances[0] - (scaled * 3.0).round() / 3.0).abs() < 1e-6);
        assert_eq!(advances[1], 0.0);
        assert_eq!(release(face), 0);
    }
    assert_eq!(offsets, [[0.0; 2]; 2]);
}

#[test]
fn analyzer_uses_shaped_kerning_for_matching_glyph_runs() {
    let text: Vec<_> = "AV".encode_utf16().collect();
    let Some((font, data, shaped, units)) =
        super::families()
            .iter()
            .flat_map(|family| &family.fonts)
            .find_map(|font| {
                let data = font.bytes().ok()?;
                let units = super::sfnt::metrics(&data)?[0];
                let shaped = super::shaping::shape(&data, &text, false, false, None, None, &[])?;
                let nominal = super::sfnt::horizontal_advance(&data, shaped.first()?.id as u16)?;
                (units != 0 && shaped.len() == 2 && shaped[0].advance != nominal as i32)
                    .then_some((font.clone(), data, shaped, units))
            })
    else {
        return;
    };
    let glyphs = [shaped[0].id as u16, shaped[1].id as u16];
    let properties = [0u16; 2];
    let mut face = ptr::null_mut();
    let mut advances = [0.0; 2];
    let mut offsets = [[0.0; 2]; 2];
    unsafe {
        assert_eq!(create(&mut face, Payload::Face(font, data, 0, 0)), 0);
        assert_eq!(
            glyph_placements(
                ptr::null_mut(),
                text.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                2,
                glyphs.as_ptr(),
                properties.as_ptr(),
                2,
                face,
                f32::from(units),
                0,
                0,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                advances.as_mut_ptr(),
                offsets.as_mut_ptr(),
            ),
            0,
        );
        assert_eq!(release(face), 0);
    }
    assert_eq!(
        advances,
        [shaped[0].advance as f32, shaped[1].advance as f32]
    );
}

#[test]
fn digit_substitution_keeps_utf16_positions() {
    let mut contextual: Vec<_> = "A1 ب2".encode_utf16().collect();
    substitute_digits(&mut contextual, 1, Some("ar-SA"), false);
    assert_eq!(String::from_utf16(&contextual).unwrap(), "A1 ب٢");
    if unicode_api().is_some() {
        let mut marked: Vec<_> = "\u{061c}1\u{200e}2ب3𐐀4\n5".encode_utf16().collect();
        substitute_digits(&mut marked, 1, Some("ar-SA"), false);
        assert_eq!(
            String::from_utf16(&marked).unwrap(),
            "\u{061c}١\u{200e}2ب٣𐐀4\n5"
        );
    }
    let mut national: Vec<_> = "A09".encode_utf16().collect();
    substitute_digits(&mut national, 3, Some("fa-IR"), false);
    assert_eq!(String::from_utf16(&national).unwrap(), "A۰۹");
    substitute_digits(&mut national, 2, Some("ar-SA"), true);
    assert_eq!(String::from_utf16(&national).unwrap(), "A۰۹");
}

#[test]
fn script_analysis_reports_utf16_runs_and_nonvisual_controls() {
    let Some(api) = unicode_api() else { return };
    let text: Vec<_> = "A!β😀\nب".encode_utf16().collect();
    let result: Vec<_> = script_runs(api, &text)
        .into_iter()
        .map(|(run, len)| (run.script, run.shapes, len))
        .collect();
    assert_eq!(result, [(49, 0, 2), (30, 0, 3), (1, 1, 1), (3, 0, 1)]);
    assert_eq!(
        unsafe {
            shaping_script(&ScriptAnalysis {
                script: 3,
                shapes: 0,
            })
        },
        Some(*b"Arab")
    );
    assert_eq!(
        unsafe {
            shaping_script(&ScriptAnalysis {
                script: 49,
                shapes: 0,
            })
        },
        Some(*b"Latn")
    );
    assert_eq!(
        unsafe {
            shaping_script(&ScriptAnalysis {
                script: 0,
                shapes: 0,
            })
        },
        None
    );
}

#[test]
fn bidi_analysis_resolves_mixed_direction_levels_at_utf16_positions() {
    let Some(api) = unicode_api() else { return };
    let text: Vec<_> = "Aא1".encode_utf16().collect();
    assert_eq!(bidi_levels(api, &text, 0).unwrap(), [0, 1, 2]);
    assert_eq!(bidi_levels(api, &text, 1).unwrap(), [2, 1, 2]);
    let embed: Vec<_> = "a\u{202b}א1\u{202c}b".encode_utf16().collect();
    assert_eq!(explicit_bidi_levels(api, &embed, 0), [0, 0, 1, 1, 1, 0]);
    let resolved = bidi_levels(api, &embed, 0).unwrap();
    assert_eq!(&resolved[2..4], [1, 2]);
    let isolate: Vec<_> = "a\u{2068}א\u{2066}x\u{2069}ב\u{2069}b"
        .encode_utf16()
        .collect();
    assert_eq!(
        explicit_bidi_levels(api, &isolate, 0),
        [0, 0, 1, 1, 2, 1, 1, 0, 0]
    );
}

#[test]
fn japanese_line_break_variants_tailor_small_kana_boundaries() {
    if unicode_api().is_none() {
        return;
    }
    let text: Vec<_> = "あぁ".encode_utf16().collect();
    let strict = line_breakpoints(&text, c"ja@lb=strict").unwrap();
    let loose = line_breakpoints(&text, c"ja@lb=loose").unwrap();
    assert_eq!((strict[0] >> 2) & 3, 2);
    assert_eq!((loose[0] >> 2) & 3, 1);
    let mixed: Vec<_> = "あぁ あぁ".encode_utf16().collect();
    let flags = localized_breakpoints(
        &mixed,
        LocaleSpans::from([
            (c"ja@lb=strict".into(), vec![0..3]),
            (c"ja@lb=loose".into(), vec![3..5]),
        ]),
    )
    .unwrap();
    assert_eq!((flags[0] >> 2) & 3, 2);
    assert_eq!((flags[3] >> 2) & 3, 1);
    assert_eq!(flags[3] & 3, (flags[2] >> 2) & 3);
}
