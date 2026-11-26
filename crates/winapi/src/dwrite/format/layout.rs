//! DirectWrite text layout using the guest font collection and UTF-16 positions.
use super::*;
use std::collections::BTreeMap;

pub(in crate::dwrite) const IID: u128 = guid(
    0x53737037,
    0x6d14,
    0x410b,
    [0x9b, 0xfe, 0x0b, 0x18, 0x2b, 0xb7, 0x09, 0x61],
);

#[repr(C)]
#[derive(Clone, Copy)]
struct Range {
    start: u32,
    length: u32,
}

// Win64 passes the eight-byte DWRITE_TEXT_RANGE as an integer.
impl From<u64> for Range {
    fn from(value: u64) -> Self {
        Self {
            start: value as u32,
            length: (value >> 32) as u32,
        }
    }
}

struct Runs<T>(BTreeMap<u32, T>);

impl<T: Clone> Runs<T> {
    fn new(default: T) -> Self {
        Self(BTreeMap::from([(0, default)]))
    }

    fn get(&self, position: u32) -> (&T, Range) {
        let (&start, value) = self.0.range(..=position).next_back().unwrap();
        let end = self
            .0
            .range((
                std::ops::Bound::Excluded(position),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .map_or(u32::MAX, |(&start, _)| start);
        (
            value,
            Range {
                start,
                length: end - start,
            },
        )
    }

    fn set(&mut self, range: Range, value: T) -> BTreeMap<u32, T> {
        if range.length == 0 || range.start == u32::MAX {
            return BTreeMap::from([(range.start, value)]);
        }
        let end = range.start.saturating_add(range.length);
        let next = self.get(end).0.clone();
        let mut removed = self.0.split_off(&range.start);
        if end != u32::MAX {
            let mut after = removed.split_off(&end);
            after.entry(end).or_insert(next);
            self.0.append(&mut after);
        }
        self.0.insert(range.start, value);
        removed
    }
}

struct State {
    width: f32,
    height: f32,
    family: Runs<String>,
    locale: Runs<String>,
    weight: Runs<u32>,
    style: Runs<u32>,
    stretch: Runs<u32>,
    size: Runs<f32>,
    underline: Runs<i32>,
    strike: Runs<i32>,
    collection: Runs<ComRef>,
    effect: Runs<ComRef>,
    inline: Runs<ComRef>,
    typography: Runs<ComRef>,
}

#[derive(Clone, Copy)]
pub(in crate::dwrite) struct PixelGrid {
    horizontal: f64,
    vertical: f64,
    natural: bool,
}

impl PixelGrid {
    pub(in crate::dwrite) unsafe fn new(
        pixels_per_dip: f32, transform: *const [f32; 6], natural: i32,
    ) -> Option<Self> {
        let matrix = if transform.is_null() {
            [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
        } else {
            unsafe { transform.read_unaligned() }
        };
        if !pixels_per_dip.is_finite() || pixels_per_dip <= 0.0
            || matrix.iter().any(|value| !value.is_finite())
        {
            return None;
        }
        let [m11, m12, m21, m22, _, _] = matrix.map(f64::from);
        let axis_scale = |first: f64, second: f64| {
            let length = first.hypot(second);
            f64::from(pixels_per_dip) * if length > 0.0 { length } else { 1.0 }
        };
        Some(Self {
            horizontal: axis_scale(m11, m12),
            vertical: axis_scale(m21, m22),
            natural: natural != 0,
        })
    }

    pub(in crate::dwrite) fn glyph_advance(self, value: f32, sideways: bool) -> f32 {
        if sideways && !self.natural {
            Self::snap(value, self.vertical)
        } else {
            self.advance(value)
        }
    }

    fn snap(value: f32, scale: f64) -> f32 {
        ((f64::from(value) * scale).round() / scale) as f32
    }

    fn advance(self, value: f32) -> f32 {
        if self.natural { value } else { Self::snap(value, self.horizontal) }
    }

    fn height(self, value: f32) -> f32 {
        Self::snap(value, self.vertical)
    }
}

pub(in crate::dwrite) struct Layout {
    pub(super) format: TextFormat,
    text: Vec<u16>,
    pixel_grid: Option<PixelGrid>,
    state: Mutex<State>,
}

pub(in crate::dwrite) unsafe extern "win64" fn text_layout(
    _factory: *mut Object,
    text: *const u16,
    count: u32,
    format: *mut Object,
    width: f32,
    height: f32,
    out: *mut *mut Object,
) -> i32 {
    unsafe { create_layout(text, count, format, width, height, None, out) }
}

pub(in crate::dwrite) unsafe extern "win64" fn gdi_layout(
    _factory: *mut Object,
    text: *const u16,
    count: u32,
    format: *mut Object,
    width: f32,
    height: f32,
    pixels_per_dip: f32,
    transform: *const [f32; 6],
    natural: i32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let Some(grid) = (unsafe { PixelGrid::new(pixels_per_dip, transform, natural) }) else {
        return E_INVALIDARG;
    };
    unsafe { create_layout(text, count, format, width, height, Some(grid), out) }
}

unsafe fn create_layout(
    text: *const u16,
    count: u32,
    format: *mut Object,
    width: f32,
    height: f32,
    pixel_grid: Option<PixelGrid>,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if (text.is_null() && count != 0) || format.is_null() || !dimension(width) || !dimension(height)
    {
        return E_INVALIDARG;
    }
    let table = unsafe { (*format).vtable };
    if table != TEXT_FORMAT_VTABLE.0.as_ptr() && table != VTABLE.0.as_ptr() {
        return E_NOINTERFACE;
    }
    let source = unsafe { super::format(format) };
    let format = TextFormat {
        family: source.family.clone(),
        locale: source.locale.clone(),
        size: source.size,
        weight: source.weight,
        stretch: source.stretch,
        style: source.style,
        collection: source.collection.clone(),
        options: Mutex::new(source.options.lock().unwrap().clone()),
    };
    let state = State {
        width,
        height,
        family: Runs::new(format.family.clone()),
        locale: Runs::new(format.locale.clone()),
        weight: Runs::new(format.weight),
        stretch: Runs::new(format.stretch),
        style: Runs::new(format.style),
        size: Runs::new(format.size),
        collection: Runs::new(format.collection.clone()),
        underline: Runs::new(0),
        strike: Runs::new(0),
        effect: Runs::new(unsafe { ComRef::retain(0) }),
        inline: Runs::new(unsafe { ComRef::retain(0) }),
        typography: Runs::new(unsafe { ComRef::retain(0) }),
    };
    let text = (0..count as usize)
        .map(|i| unsafe { text.add(i).read_unaligned() })
        .collect();
    unsafe {
        create(
            out,
            Payload::Layout(Layout {
                format,
                text,
                pixel_grid,
                state: Mutex::new(state),
            }),
        )
    }
}

unsafe fn layout<'a>(this: *mut Object) -> &'a Layout {
    let Payload::Layout(layout) = (unsafe { &(*this).payload }) else {
        unreachable!()
    };
    layout
}

fn dimension(value: f32) -> bool {
    value.is_finite() && value >= 0.0
}

macro_rules! extent {
    ($set:ident, $get:ident, $field:ident) => {
        unsafe extern "win64" fn $set(this: *mut Object, value: f32) -> i32 {
            if !dimension(value) {
                return E_INVALIDARG;
            }
            unsafe { layout(this) }.state.lock().unwrap().$field = value;
            0
        }
        unsafe extern "win64" fn $get(this: *mut Object) -> f32 {
            unsafe { layout(this) }.state.lock().unwrap().$field
        }
    };
}
extent!(set_width, width, width);
extent!(set_height, height, height);

unsafe fn write_range(out: *mut Range, range: Range) {
    if !out.is_null() {
        unsafe { out.write_unaligned(range) };
    }
}

macro_rules! scalar {
    ($set:ident, $get:ident, $field:ident, $ty:ty, $validate:expr) => {
        unsafe extern "win64" fn $set(this: *mut Object, value: $ty, range: u64) -> i32 {
            if !($validate)(value) {
                return E_INVALIDARG;
            }
            unsafe { layout(this) }
                .state
                .lock()
                .unwrap()
                .$field
                .set(range.into(), value);
            0
        }
        unsafe extern "win64" fn $get(
            this: *mut Object,
            pos: u32,
            out: *mut $ty,
            range: *mut Range,
        ) -> i32 {
            if out.is_null() {
                return E_INVALIDARG;
            }
            let state = unsafe { layout(this) }.state.lock().unwrap();
            let (value, extent) = state.$field.get(pos);
            unsafe {
                out.write_unaligned(*value);
                write_range(range, extent);
            }
            0
        }
    };
}
scalar!(set_weight, get_weight, weight, u32, |v| (1..=999)
    .contains(&v));
scalar!(set_style, get_style, style, u32, |v| v <= 2);
scalar!(set_stretch, get_stretch, stretch, u32, |v| v <= 9);
scalar!(set_size, get_size, size, f32, |v: f32| v.is_finite()
    && v > 0.0);
scalar!(set_underline, get_underline, underline, i32, |_| true);
scalar!(set_strike, get_strike, strike, i32, |_| true);

macro_rules! string_property {
    ($set:ident, $len:ident, $get:ident, $field:ident) => {
        unsafe extern "win64" fn $set(this: *mut Object, value: *const u16, range: u64) -> i32 {
            let Some(value) = (unsafe { mead_rt::wide_to_string(value) }) else {
                return E_INVALIDARG;
            };
            unsafe { layout(this) }
                .state
                .lock()
                .unwrap()
                .$field
                .set(range.into(), value);
            0
        }
        unsafe extern "win64" fn $len(
            this: *mut Object,
            pos: u32,
            out: *mut u32,
            range: *mut Range,
        ) -> i32 {
            let state = unsafe { layout(this) }.state.lock().unwrap();
            let (value, extent) = state.$field.get(pos);
            unsafe {
                write_range(range, extent);
                string_length(value, 0, out)
            }
        }
        unsafe extern "win64" fn $get(
            this: *mut Object,
            pos: u32,
            out: *mut u16,
            size: u32,
            range: *mut Range,
        ) -> i32 {
            let state = unsafe { layout(this) }.state.lock().unwrap();
            let (value, extent) = state.$field.get(pos);
            unsafe {
                write_range(range, extent);
                copy_string(value, 0, out, size)
            }
        }
    };
}
string_property!(set_family, get_family_length, get_family, family);
string_property!(set_locale, get_locale_length, get_locale, locale);

macro_rules! object_property {
    ($set:ident, $get:ident, $field:ident) => {
        unsafe extern "win64" fn $set(this: *mut Object, value: usize, range: u64) -> i32 {
            let value = unsafe { ComRef::retain(value) };
            let previous = unsafe { layout(this) }
                .state
                .lock()
                .unwrap()
                .$field
                .set(range.into(), value);
            drop(previous);
            0
        }
        unsafe extern "win64" fn $get(
            this: *mut Object,
            pos: u32,
            out: *mut usize,
            range: *mut Range,
        ) -> i32 {
            if out.is_null() {
                return E_INVALIDARG;
            }
            let (object, extent) = {
                let state = unsafe { layout(this) }.state.lock().unwrap();
                let (object, extent) = state.$field.get(pos);
                (object.clone(), extent)
            };
            let address = object.address();
            unsafe {
                write_range(range, extent);
                if address == 0 && stringify!($field) == "collection" {
                    return system_collection(this, out.cast(), 0);
                }
                if address != 0 {
                    ComRef::adjust(address, 1);
                }
                out.write_unaligned(address);
            }
            0
        }
    };
}
object_property!(set_collection, get_collection, collection);
object_property!(set_effect, get_effect, effect);
object_property!(set_inline, get_inline, inline);
object_property!(set_typography, get_typography, typography);

#[repr(C)]
#[derive(Clone, Copy)]
struct ClusterMetrics {
    width: f32,
    length: u16,
    flags: u16,
}

struct Cluster {
    index: u32,
    metrics: ClusterMetrics,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LineMetrics {
    length: u32,
    whitespace: u32,
    newline: u32,
    height: f32,
    baseline: f32,
    trimmed: i32,
}

struct Line {
    clusters: std::ops::Range<usize>,
    width: f32,
    trimmed_width: f32,
    metrics: LineMetrics,
}

#[repr(C)]
struct TextMetrics {
    left: f32,
    top: f32,
    width: f32,
    inclusive_width: f32,
    height: f32,
    layout_width: f32,
    layout_height: f32,
    depth: u32,
    lines: u32,
}

struct Geometry {
    clusters: Vec<Cluster>,
    lines: Vec<Line>,
    bounds: TextMetrics,
    alignment: u32,
    minimum: f32,
}

fn font_for(state: &State, pos: u32) -> Option<Arc<Font>> {
    let address = state.collection.get(pos).0.address();
    let custom = address as *mut Object;
    let choices =
        if !custom.is_null() && unsafe { (*custom).vtable } == COLLECTION_VTABLE.0.as_ptr() {
            unsafe { collection_families(custom) }
        } else {
            families()
        };
    let (name, _) = state.family.get(pos);
    let family = choices
        .iter()
        .find(|family| family.name.eq_ignore_ascii_case(name))
        .or_else(|| choices.first())?;
    family
        .fonts
        .iter()
        .min_by_key(|font| match_key(font, *state.weight.get(pos).0, *state.style.get(pos).0))
        .cloned()
}

fn enables_pair_kerning(typography: &ComRef) -> bool {
    let object = typography.address() as *const Object;
    if object.is_null() || unsafe { (*object).vtable } != TYPOGRAPHY_VTABLE.0.as_ptr() {
        return false;
    }
    let Payload::Typography(features) = (unsafe { &(*object).payload }) else {
        return false;
    };
    features.lock().unwrap().iter().rev().find(|feature| {
        feature.tag == u32::from_le_bytes(*b"kern")
    }).is_some_and(|feature| feature.parameter != 0)
}

fn layout_breakpoints(text: &[u16], locales: &Runs<String>) -> Option<Vec<u8>> {
    use crate::dwrite::analyzer::{LocaleSpans, localized_breakpoints};
    let mut spans = LocaleSpans::new();
    let mut start = 0;
    while start < text.len() {
        let (locale, range) = locales.get(start as u32);
        let end = ((range.start + range.length) as usize).min(text.len());
        let locale = std::ffi::CString::new(locale.as_bytes()).unwrap_or_default();
        spans.entry(locale).or_default().push(start..end);
        start = end;
    }
    localized_breakpoints(text, spans).ok()
}

fn geometry(layout: &Layout) -> Geometry {
    let options = layout.format.options.lock().unwrap().clone();
    let state = layout.state.lock().unwrap();
    let breakpoints = layout_breakpoints(&layout.text, &state.locale);
    let mut clusters = Vec::new();
    let mut offset = 0;
    let mut font_cache = Vec::<(Arc<Font>, Arc<[u8]>)>::new();
    let mut vertical = Vec::new();
    let mut kerning = Vec::new();
    let mut previous = None::<(Arc<[u8]>, u32, f32, u16, f32)>;
    while offset < layout.text.len() {
        let unit = layout.text[offset];
        let pair = layout.text.get(offset + 1).copied();
        let (character, length) = match (unit, pair) {
            (13, Some(10)) => ('\n', 2),
            (0xd800..=0xdbff, Some(low @ 0xdc00..=0xdfff)) => (
                char::from_u32(
                    0x10000 + (u32::from(unit - 0xd800) << 10) + u32::from(low - 0xdc00),
                )
                .unwrap(),
                2,
            ),
            _ => (
                char::from_u32(u32::from(unit)).unwrap_or(char::REPLACEMENT_CHARACTER),
                1,
            ),
        };
        let break_after = breakpoints.as_ref().map(|flags| (flags[offset + usize::from(length) - 1] >> 2) & 3);
        let newline = break_after == Some(3) || matches!(
            character,
            '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        );
        let whitespace = character.is_whitespace() && !newline;
        let soft = character == '\u{ad}';
        let wrappable = newline || break_after.map_or(
            (whitespace && character != '\u{a0}') || soft || character == '-',
            |condition| matches!(condition, 1 | 3),
        );
        let pos = offset as u32;
        let size = *state.size.get(pos).0;
        let font = font_for(&state, pos);
        let mut bytes = None;
        if let Some(font) = font {
            if let Some((_, loaded)) = font_cache.iter().find(|(key, _)| Arc::ptr_eq(key, &font)) {
                bytes = Some(loaded.clone());
            } else if let Ok(loaded) = font.bytes() {
                bytes = Some(loaded.clone());
                font_cache.push((font, loaded));
            }
        }
        let metrics = bytes.as_deref().and_then(sfnt::metrics);
        let scale = metrics
            .filter(|m| m[0] != 0)
            .map_or(0.0, |m| size / f32::from(m[0]));
        let (ascent, descent) = metrics.map_or((0.8 * size, 0.2 * size), |m| {
            (
                f32::from(m[1]) * scale,
                (i32::from(m[2]) + i32::from(m[3] as i16)).max(0) as f32 * scale,
            )
        });
        let (ascent, descent) = layout.pixel_grid.map_or((ascent, descent), |grid| {
            (grid.height(ascent), grid.height(descent))
        });
        let glyph = bytes.as_deref().map(|data| sfnt::glyph(data, character as u32));
        let width = if newline || soft || unit == 0 {
            0.0
        } else if character == '\t' {
            options.tab
        } else {
            bytes.as_deref().zip(glyph)
                .and_then(|(data, glyph)| sfnt::horizontal_advance(data, glyph))
                .map_or(size * 0.5, |advance| advance as f32 * scale)
        };
        let width = layout.pixel_grid.map_or(width, |grid| grid.advance(width));
        let (typography, typography_range) = state.typography.get(pos);
        let current = bytes.zip(glyph).filter(|&(_, glyph)| {
            glyph != 0 && !newline && !soft && !whitespace && character != '-' && unit != 0
        }).map(|(data, glyph)| (data, typography_range.start, size, glyph, width));
        let adjustment = match (&previous, &current) {
            (Some((left_data, left_range, left_size, left, left_width)),
             Some((data, range, size, right, _)))
                if left_range == range && left_size == size && Arc::ptr_eq(left_data, data)
                    && enables_pair_kerning(typography) =>
            {
                let adjustment = sfnt::horizontal_kerning(data, *left, *right) as f32 * scale;
                layout.pixel_grid.map_or(adjustment, |grid| grid.advance(adjustment)).max(-left_width)
            }
            _ => 0.0,
        };
        kerning.push(adjustment);
        previous = current;
        vertical.push((ascent, descent));
        clusters.push(Cluster {
            index: pos,
            metrics: ClusterMetrics {
                width,
                length,
                flags: u16::from(wrappable)
                    | (u16::from(whitespace) << 1)
                    | (u16::from(newline) << 2)
                    | (u16::from(soft) << 3),
            },
        });
        offset += usize::from(length);
    }

    let mut minimum: f32 = 0.0;
    let mut word = 0.0;
    for (cluster, adjustment) in clusters.iter().zip(&kerning) {
        let metric = cluster.metrics;
        if metric.flags & 2 == 0 {
            word += metric.width + adjustment;
        }
        if metric.flags & 1 != 0 {
            minimum = minimum.max(word);
            word = 0.0;
        }
    }
    minimum = minimum.max(word);

    let mut ranges = Vec::new();
    let mut start = 0;
    while start < clusters.len() {
        let mut end = start;
        let mut advance = 0.0;
        let mut break_after = None;
        while end < clusters.len() {
            let cluster = clusters[end].metrics;
            if cluster.flags & 4 != 0 {
                end += 1;
                break;
            }
            let width = cluster.width + if end > start { kerning[end] } else { 0.0 };
            if options.wrapping != 1
                && cluster.flags & 2 == 0
                && advance + width > state.width
                && end > start
            {
                if let Some(previous) = break_after {
                    end = previous;
                    break;
                }
                if options.wrapping != 3 {
                    break;
                }
            }
            advance += width;
            end += 1;
            if cluster.flags & 1 != 0 && options.wrapping != 4 {
                break_after = Some(end);
            }
        }
        for index in start + 1..end {
            clusters[index - 1].metrics.width += kerning[index];
        }
        ranges.push(start..end);
        start = end;
    }
    let make_line = |range: std::ops::Range<usize>| {
        let items = &clusters[range.clone()];
        let mut ascent: f32 = 0.0;
        let mut descent: f32 = 0.0;
        for &(a, d) in &vertical[range.clone()] {
            ascent = ascent.max(a);
            descent = descent.max(d);
        }
        if items.is_empty() {
            (ascent, descent) = vertical
                .last()
                .copied()
                .unwrap_or_else(|| {
                    let (ascent, descent) = (layout.format.size * 0.8, layout.format.size * 0.2);
                    layout.pixel_grid.map_or((ascent, descent), |grid| {
                        (grid.height(ascent), grid.height(descent))
                    })
                });
        }
        let newline = items
            .last()
            .filter(|c| c.metrics.flags & 4 != 0)
            .map_or(0, |c| u32::from(c.metrics.length));
        let length = items.iter().map(|c| u32::from(c.metrics.length)).sum();
        let trailing: Vec<_> = items
            .iter()
            .rev()
            .take_while(|c| c.metrics.flags & 6 != 0)
            .collect();
        let whitespace = trailing.iter().map(|c| u32::from(c.metrics.length)).sum();
        let width: f32 = items.iter().map(|c| c.metrics.width).sum();
        let trimmed_width = width - trailing.iter().map(|c| c.metrics.width).sum::<f32>();
        let (method, spacing, baseline) = options.spacing;
        let (height, baseline) = match method {
            1 => (spacing, baseline),
            2 => ((ascent + descent) * spacing, ascent * baseline),
            _ => (ascent + descent, ascent),
        };
        Line {
            clusters: range,
            width,
            trimmed_width,
            metrics: LineMetrics {
                length,
                whitespace,
                newline,
                height,
                baseline,
                trimmed: 0,
            },
        }
    };

    let mut lines: Vec<_> = ranges.into_iter().map(&make_line).collect();
    if lines.is_empty() || lines.last().is_some_and(|line| line.metrics.newline != 0) {
        lines.push(make_line(start..start));
    }
    let height = lines.iter().map(|line| line.metrics.height).sum();
    let top = match options.paragraph {
        1 => state.height - height,
        2 => (state.height - height) * 0.5,
        _ => 0.0,
    };
    let width = lines
        .iter()
        .map(|line| line.trimmed_width)
        .fold(0.0, f32::max);
    let inclusive_width = lines.iter().map(|line| line.width).fold(0.0, f32::max);
    let alignment = match (options.alignment, options.reading) {
        (0, 1) => 1,
        (1, 1) => 0,
        (value, _) => value,
    };
    let left = aligned_x(alignment, state.width, width);
    Geometry {
        clusters,
        minimum,
        alignment,
        bounds: TextMetrics {
            left,
            top,
            width,
            inclusive_width,
            height,
            layout_width: state.width,
            layout_height: state.height,
            depth: 1,
            lines: lines.len() as u32,
        },
        lines,
    }
}

fn aligned_x(alignment: u32, width: f32, advance: f32) -> f32 {
    match alignment {
        1 => width - advance,
        2 => (width - advance) * 0.5,
        _ => 0.0,
    }
}

unsafe fn copy_metrics<T>(
    items: impl ExactSizeIterator<Item = T>,
    out: *mut T,
    capacity: u32,
    count: *mut u32,
) -> i32 {
    if count.is_null() || (capacity != 0 && out.is_null()) {
        return E_INVALIDARG;
    }
    let actual = items.len() as u32;
    unsafe { count.write_unaligned(actual) };
    for (i, item) in items.take(capacity as usize).enumerate() {
        unsafe { out.add(i).write_unaligned(item) };
    }
    if capacity < actual {
        E_INSUFFICIENT_BUFFER
    } else {
        0
    }
}

unsafe extern "win64" fn line_metrics(
    this: *mut Object,
    out: *mut LineMetrics,
    capacity: u32,
    count: *mut u32,
) -> i32 {
    let geometry = geometry(unsafe { layout(this) });
    unsafe {
        copy_metrics(
            geometry.lines.iter().map(|line| line.metrics),
            out,
            capacity,
            count,
        )
    }
}
unsafe extern "win64" fn text_metrics(this: *mut Object, out: *mut TextMetrics) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(geometry(layout(this)).bounds) };
    0
}
unsafe extern "win64" fn cluster_metrics(
    this: *mut Object,
    out: *mut ClusterMetrics,
    capacity: u32,
    count: *mut u32,
) -> i32 {
    let geometry = geometry(unsafe { layout(this) });
    unsafe {
        copy_metrics(
            geometry.clusters.iter().map(|cluster| cluster.metrics),
            out,
            capacity,
            count,
        )
    }
}
unsafe extern "win64" fn min_width(this: *mut Object, out: *mut f32) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(geometry(layout(this)).minimum) };
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Hit {
    position: u32,
    length: u32,
    left: f32,
    top: f32,
    width: f32,
    height: f32,
    level: u32,
    is_text: i32,
    trimmed: i32,
}

impl Geometry {
    fn hits(&self) -> Vec<Hit> {
        let mut hits = Vec::with_capacity(self.clusters.len() + 1);
        let mut top = self.bounds.top;
        let mut position = 0;
        for line in &self.lines {
            let mut left = aligned_x(self.alignment, self.bounds.layout_width, line.trimmed_width);
            for cluster in &self.clusters[line.clusters.clone()] {
                position = cluster.index + u32::from(cluster.metrics.length);
                hits.push(Hit {
                    position: cluster.index,
                    length: u32::from(cluster.metrics.length),
                    left,
                    top,
                    width: cluster.metrics.width,
                    height: line.metrics.height,
                    level: 0,
                    is_text: 1,
                    trimmed: 0,
                });
                left += cluster.metrics.width;
            }
            if line.clusters.is_empty() {
                hits.push(Hit {
                    position,
                    length: 0,
                    left,
                    top,
                    width: 0.0,
                    height: line.metrics.height,
                    level: 0,
                    is_text: 0,
                    trimmed: 0,
                });
            }
            top += line.metrics.height;
        }
        hits
    }
}

unsafe extern "win64" fn hit_position(
    this: *mut Object,
    position: u32,
    trailing: i32,
    x: *mut f32,
    y: *mut f32,
    out: *mut Hit,
) -> i32 {
    if x.is_null() || y.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let hits = geometry(unsafe { layout(this) }).hits();
    let hit = hits
        .iter()
        .rev()
        .find(|hit| hit.position <= position)
        .unwrap_or(&hits[0]);
    let trailing = trailing != 0 || position >= hit.position.saturating_add(hit.length);
    unsafe {
        x.write_unaligned(hit.left + if trailing { hit.width } else { 0.0 });
        y.write_unaligned(hit.top);
        out.write_unaligned(*hit);
    }
    0
}

unsafe extern "win64" fn hit_point(
    this: *mut Object,
    x: f32,
    y: f32,
    trailing: *mut i32,
    inside: *mut i32,
    out: *mut Hit,
) -> i32 {
    if trailing.is_null() || inside.is_null() || out.is_null() || !x.is_finite() || !y.is_finite() {
        return E_INVALIDARG;
    }
    let hits = geometry(unsafe { layout(this) }).hits();
    let distance =
        |point: f32, start: f32, size: f32| (start - point).max(point - (start + size)).max(0.0);
    let hit = hits
        .iter()
        .min_by(|a, b| {
            distance(y, a.top, a.height)
                .total_cmp(&distance(y, b.top, b.height))
                .then_with(|| distance(x, a.left, a.width).total_cmp(&distance(x, b.left, b.width)))
        })
        .unwrap();
    unsafe {
        trailing.write_unaligned(i32::from(x >= hit.left + hit.width * 0.5));
        inside.write_unaligned(i32::from(
            x >= hit.left && x < hit.left + hit.width && y >= hit.top && y < hit.top + hit.height,
        ));
        out.write_unaligned(*hit);
    }
    0
}

unsafe extern "win64" fn hit_range(
    this: *mut Object,
    position: u32,
    length: u32,
    x: f32,
    y: f32,
    out: *mut Hit,
    capacity: u32,
    count: *mut u32,
) -> i32 {
    let end = position.saturating_add(length);
    let mut ranges: Vec<Hit> = Vec::new();
    if length != 0 {
        for mut hit in geometry(unsafe { layout(this) }).hits() {
            if hit.position >= end || hit.position + hit.length <= position || hit.length == 0 {
                continue;
            }
            if let Some(previous) = ranges
                .last_mut()
                .filter(|previous| previous.top == hit.top + y)
            {
                previous.width += hit.width;
                previous.length += hit.length;
            } else {
                hit.left += x;
                hit.top += y;
                ranges.push(hit);
            }
        }
    }
    unsafe { copy_metrics(ranges.into_iter(), out, capacity, count) }
}

#[repr(C)]
struct Run {
    face: *mut Object,
    size: f32,
    count: u32,
    indices: *const u16,
    advances: *const f32,
    offsets: *const f32,
    sideways: i32,
    bidi: u32,
}

#[repr(C)]
struct Description {
    locale: *const u16,
    text: *const u16,
    length: u32,
    clusters: *const u16,
    position: u32,
}

unsafe extern "win64" fn draw(
    this: *mut Object,
    context: usize,
    renderer: usize,
    x: f32,
    y: f32,
) -> i32 {
    if renderer == 0 || !x.is_finite() || !y.is_finite() {
        return E_INVALIDARG;
    }
    let layout = unsafe { layout(this) };
    let geometry = geometry(layout);
    let table = unsafe { (renderer as *const *const *const ()).read() };
    let draw_run: unsafe extern "win64" fn(
        usize,
        usize,
        f32,
        f32,
        u32,
        *const Run,
        *const Description,
        usize,
    ) -> i32 = unsafe { std::mem::transmute(table.add(6).read()) };
    let measuring_mode = layout.pixel_grid.map_or(0, |grid| if grid.natural { 2 } else { 1 });
    let mut top = y + geometry.bounds.top;
    let mut faces: Vec<(Arc<Font>, ComRef, Arc<[u8]>)> = Vec::new();
    for line in &geometry.lines {
        let mut left = x + aligned_x(
            geometry.alignment,
            geometry.bounds.layout_width,
            line.trimmed_width,
        );
        for cluster in &geometry.clusters[line.clusters.clone()] {
            let position = cluster.index;
            let text = &layout.text
                [position as usize..position as usize + usize::from(cluster.metrics.length)];
            if cluster.metrics.flags & 12 == 0 && !matches!(text[0], 0 | 9) {
                let (font, size, locale, effect) = {
                    let state = layout.state.lock().unwrap();
                    (
                        font_for(&state, position),
                        *state.size.get(position).0,
                        state
                            .locale
                            .get(position)
                            .0
                            .encode_utf16()
                            .chain([0])
                            .collect::<Vec<_>>(),
                        state.effect.get(position).0.clone(),
                    )
                };
                let Some(font) = font else {
                    return 0x8898_5002u32 as i32;
                };
                let index = if let Some(index) = faces
                    .iter()
                    .position(|(candidate, _, _)| Arc::ptr_eq(candidate, &font))
                {
                    index
                } else {
                    let Ok(bytes) = font.bytes() else {
                        return DWRITE_E_FILEFORMAT;
                    };
                    let mut face = ptr::null_mut();
                    let result =
                        unsafe { create(&mut face, Payload::Face(font.clone(), bytes.clone(), 0, 0)) };
                    if result < 0 {
                        return result;
                    }
                    faces.push((font, ComRef(Arc::new(ComPointer(face as usize))), bytes));
                    faces.len() - 1
                };
                let (_, face, bytes) = &faces[index];
                let character = char::decode_utf16(text.iter().copied())
                    .next()
                    .unwrap()
                    .unwrap_or(char::REPLACEMENT_CHARACTER);
                let glyph = sfnt::glyph(bytes, character as u32);
                let run = Run {
                    face: face.address() as *mut Object,
                    size,
                    count: 1,
                    indices: &glyph,
                    advances: &cluster.metrics.width,
                    offsets: ptr::null(),
                    sideways: 0,
                    bidi: 0,
                };
                let cluster_map = [0u16; 2];
                let description = Description {
                    locale: locale.as_ptr(),
                    text: text.as_ptr(),
                    length: text.len() as u32,
                    clusters: cluster_map.as_ptr(),
                    position,
                };
                let result = unsafe {
                    draw_run(
                        renderer,
                        context,
                        left,
                        top + line.metrics.baseline,
                        measuring_mode,
                        &run,
                        &description,
                        effect.address(),
                    )
                };
                if result < 0 {
                    return result;
                }
            }
            left += cluster.metrics.width;
        }
        top += line.metrics.height;
    }
    0
}

unsafe extern "win64" fn overhang(this: *mut Object, out: *mut [f32; 4]) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let bounds = geometry(unsafe { layout(this) }).bounds;
    unsafe {
        out.write_unaligned([
            -bounds.left,
            -bounds.top,
            bounds.left + bounds.inclusive_width - bounds.layout_width,
            bounds.top + bounds.height - bounds.layout_height,
        ])
    };
    0
}

pub(in crate::dwrite) const INLINE_IID: u128 = guid(
    0x8339fde3, 0x106f, 0x47ab, [0x83, 0x73, 0x1c, 0x62, 0x95, 0xeb, 0x10, 0xb3],
);

pub(in crate::dwrite) struct Ellipsis(ComRef);

pub(in crate::dwrite) unsafe extern "win64" fn create_ellipsis(
    factory: *mut Object,
    format: *mut Object,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let mut object = ptr::null_mut();
    let result = unsafe { text_layout(factory, [0x2026].as_ptr(), 1, format, 0.0, 0.0, &mut object) };
    if result < 0 {
        return result;
    }
    let sign = Ellipsis(ComRef(Arc::new(ComPointer(object as usize))));
    {
        let layout = unsafe { layout(object) };
        let mut options = layout.format.options.lock().unwrap();
        // Reading and flow directions must be perpendicular.
        if (options.reading < 2) != (options.flow < 2) {
            return 0x8898_500b_u32 as i32;
        }
        options.wrapping = 1;
        options.paragraph = 0;
        options.alignment = 0;
    }
    let width = geometry(unsafe { layout(object) }).bounds.width;
    unsafe { set_width(object, width) };
    unsafe { create(out, Payload::Ellipsis(sign)) }
}

unsafe fn ellipsis_layout(this: *mut Object) -> *mut Object {
    let Payload::Ellipsis(sign) = (unsafe { &(*this).payload }) else {
        unreachable!();
    };
    sign.0.address() as *mut Object
}

unsafe extern "win64" fn ellipsis_draw(
    this: *mut Object,
    context: usize,
    renderer: usize,
    x: f32,
    y: f32,
    _sideways: i32,
    _rtl: i32,
    _effect: usize,
) -> i32 {
    let object = unsafe { ellipsis_layout(this) };
    let baseline = geometry(unsafe { layout(object) }).lines[0].metrics.baseline;
    unsafe { draw(object, context, renderer, x, y - baseline) }
}

#[repr(C)]
struct InlineMetrics {
    width: f32,
    height: f32,
    baseline: f32,
    supports_sideways: i32,
}

unsafe extern "win64" fn ellipsis_metrics(this: *mut Object, out: *mut InlineMetrics) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let object = unsafe { ellipsis_layout(this) };
    let width = geometry(unsafe { layout(object) }).bounds.width;
    unsafe { out.write_unaligned(InlineMetrics { width, height: 0.0, baseline: 0.0, supports_sideways: 0 }) };
    0
}

unsafe extern "win64" fn ellipsis_overhang(this: *mut Object, out: *mut [f32; 4]) -> i32 {
    unsafe { overhang(ellipsis_layout(this), out) }
}

unsafe extern "win64" fn ellipsis_breaks(_this: *mut Object, before: *mut u32, after: *mut u32) -> i32 {
    if before.is_null() || after.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        before.write_unaligned(0);
        after.write_unaligned(0);
    }
    0
}

vtable!(pub(in crate::dwrite) INLINE_VTABLE, 7;
    ellipsis_draw, ellipsis_metrics, ellipsis_overhang, ellipsis_breaks
);

vtable!(pub(in crate::dwrite) VTABLE, 67;
    set_alignment, set_paragraph, set_wrapping, set_reading, set_flow, set_tab, set_trimming,
    set_spacing, alignment, paragraph, wrapping, reading, flow, tab, trimming, spacing,
    collection, family_length, family, weight, style, stretch, size, locale_length, locale,
    set_width, set_height, set_collection, set_family, set_weight, set_style, set_stretch,
    set_size, set_underline, set_strike, set_effect, set_inline, set_typography, set_locale,
    width, height, get_collection, get_family_length, get_family, get_weight, get_style,
    get_stretch, get_size, get_underline, get_strike, get_effect, get_inline, get_typography,
    get_locale_length, get_locale, draw, line_metrics, text_metrics, overhang, cluster_metrics,
    min_width, hit_point, hit_position, hit_range);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ellipsis_inline_object_draws_at_the_requested_baseline() {
        unsafe extern "win64" fn capture(
            _: usize, context: usize, x: f32, y: f32, _: u32, _: *const Run,
            description: *const Description, _: usize,
        ) -> i32 {
            let value = unsafe { (*description).text.read_unaligned() };
            unsafe { (context as *mut (f32, f32, u16)).write((x, y, value)) };
            0
        }

        let font = Arc::new(Font::Memory(
            InstalledFont {
                family: "Test".into(), full_name: "Test".into(), style: "Regular".into(),
                bold: false, italic: false,
            },
            Arc::new([]),
        ));
        let family = Arc::new(FontFamily { name: "Test".into(), fonts: vec![font] });
        unsafe {
            let mut factory = ptr::null_mut();
            let mut collection = ptr::null_mut();
            let mut format = ptr::null_mut();
            let mut sign = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            assert_eq!(create(&mut collection, Payload::Collection(Arc::new([family]))), 0);
            let name: Vec<_> = "Test".encode_utf16().chain([0]).collect();
            assert_eq!(text_format(factory, name.as_ptr(), collection as usize, 400, 0, 5,
                12.0, [0].as_ptr(), &mut format), 0);
            assert_eq!(set_alignment(format, 2), 0);
            let make: unsafe extern "win64" fn(*mut Object, *mut Object, *mut *mut Object) -> i32 =
                std::mem::transmute((*factory).vtable.add(20).read());
            assert_eq!(make(factory, format, &mut sign), 0);
            assert_eq!(release(format), 0);
            assert_eq!(release(collection), 1);
            assert_eq!(release(factory), 0);
            let mut interface = ptr::null_mut();
            assert_eq!(query(sign, &INLINE_IID, &mut interface), 0);
            assert_eq!(release(interface), 1);
            let mut metrics = std::mem::MaybeUninit::uninit();
            assert_eq!(ellipsis_metrics(sign, metrics.as_mut_ptr()), 0);
            let metrics = metrics.assume_init();
            assert!(metrics.width > 0.0);
            assert_eq!((metrics.height, metrics.baseline, metrics.supports_sideways), (0.0, 0.0, 0));
            let mut before = 1;
            let mut after = 1;
            assert_eq!(ellipsis_breaks(sign, &mut before, &mut after), 0);
            assert_eq!((before, after), (0, 0));
            let mut recorded = (0.0f32, 0.0f32, 0u16);
            let mut table = [ptr::null::<()>(); 7];
            table[6] = capture as *const ();
            let renderer = table.as_ptr();
            assert_eq!(ellipsis_draw(sign, (&mut recorded as *mut _) as usize,
                (&renderer as *const _) as usize, 123.0, 456.0, 0, 0, 0), 0);
            assert_eq!(recorded, (123.0, 456.0, 0x2026));
            assert_eq!(release(sign), 0);
        }
    }

    #[test]
    fn gdi_layout_factory_uses_the_requested_device_grid() {
        type GdiLayout = unsafe extern "win64" fn(
            *mut Object, *const u16, u32, *mut Object, f32, f32, f32,
            *const [f32; 6], i32, *mut *mut Object,
        ) -> i32;

        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            let create_gdi: GdiLayout = std::mem::transmute((*factory).vtable.add(19).read());
            let family: Vec<_> = "Tahoma".encode_utf16().chain([0]).collect();
            let mut format = ptr::null_mut();
            assert_eq!(
                text_format(factory, family.as_ptr(), 0, 400, 0, 5, 13.25, [0].as_ptr(), &mut format),
                0
            );
            let text = [u16::from(b'A')];
            let mut classic = ptr::null_mut();
            let mut natural = ptr::null_mut();
            let mut invalid = factory;
            let transform = [2.0, 0.0, 0.0, 1.0, 4.0, 8.0];
            assert_eq!(
                create_gdi(factory, text.as_ptr(), 1, format, 100.0, 100.0, 0.0,
                    ptr::null(), 0, &mut invalid),
                E_INVALIDARG
            );
            assert!(invalid.is_null());
            assert_eq!(
                create_gdi(factory, text.as_ptr(), 1, format, 100.0, 100.0, 1.25,
                    &transform, 0, &mut classic),
                0
            );
            assert_eq!(
                create_gdi(factory, text.as_ptr(), 1, format, 100.0, 100.0, 1.25,
                    &transform, 1, &mut natural),
                0
            );
            assert_eq!(release(format), 0);
            let classic_width = geometry(layout(classic)).bounds.width;
            let natural_width = geometry(layout(natural)).bounds.width;
            assert!(natural_width > 0.0);
            assert!((classic_width - (natural_width * 2.5).round() / 2.5).abs() < 0.001);
            let baseline = geometry(layout(classic)).lines[0].metrics.baseline * 1.25;
            assert!((baseline - baseline.round()).abs() < 0.001);
            assert_eq!(release(classic), 0);
            assert_eq!(release(natural), 0);
            assert_eq!(release(factory), 0);
        }
    }

    #[test]
    fn layout_uses_unicode_breaks_between_cjk_characters() {
        let text: Vec<u16> = "漢字".encode_utf16().collect();
        let Some(breaks) = layout_breakpoints(&text, &Runs::new("ja-JP".to_owned())) else {
            return;
        };
        assert_eq!((breaks[0] >> 2) & 3, 1);
        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            let family: Vec<_> = "Tahoma".encode_utf16().chain([0]).collect();
            let locale: Vec<_> = "ja-JP".encode_utf16().chain([0]).collect();
            let mut format = ptr::null_mut();
            assert_eq!(text_format(factory, family.as_ptr(), 0, 400, 0, 5, 12.0, locale.as_ptr(), &mut format), 0);
            let mut object = ptr::null_mut();
            assert_eq!(create_layout(text.as_ptr(), 2, format, 100.0, 100.0, None, &mut object), 0);
            assert_ne!(geometry(layout(object)).clusters[0].metrics.flags & 1, 0);
            assert_eq!(release(object), 0);
            assert_eq!(release(format), 0);
            assert_eq!(release(factory), 0);
        }
    }

    #[test]
    fn explicit_kerning_changes_layout_width_within_a_line() {
        let Some((font, adjustment, units)) = families().iter().flat_map(|family| &family.fonts)
            .find_map(|font| {
                let bytes = font.bytes().ok()?;
                let units = sfnt::metrics(&bytes)?[0];
                let left = sfnt::glyph(&bytes, 'A' as u32);
                let right = sfnt::glyph(&bytes, 'V' as u32);
                let adjustment = sfnt::horizontal_kerning(&bytes, left, right);
                (units != 0 && left != 0 && right != 0 && adjustment < 0)
                    .then_some((font.clone(), adjustment, units))
            })
        else {
            return;
        };
        unsafe {
            let mut collection = ptr::null_mut();
            let family = Arc::new(FontFamily {
                name: font.metadata().family.clone(),
                fonts: vec![font.clone()],
            });
            assert_eq!(create(&mut collection, Payload::Collection(Arc::new([family]))), 0);
            let name: Vec<_> = font.metadata().family.encode_utf16().chain([0]).collect();
            let mut format = ptr::null_mut();
            assert_eq!(
                text_format(ptr::null_mut(), name.as_ptr(), collection as usize, 400, 0, 5,
                    20.0, [0].as_ptr(), &mut format),
                0
            );
            let mut object = ptr::null_mut();
            let text = [u16::from(b'A'), u16::from(b'V')];
            assert_eq!(text_layout(ptr::null_mut(), text.as_ptr(), 2, format, 100.0, 100.0, &mut object), 0);
            let layout = layout(object);
            let original = geometry(layout).bounds.width;
            let mut typography = ptr::null_mut();
            assert_eq!(create_typography(ptr::null_mut(), &mut typography), 0);
            assert_eq!(add_font_feature(typography, FontFeature {
                tag: u32::from_le_bytes(*b"kern"), parameter: 1,
            }), 0);
            assert_eq!(set_typography(object, typography as usize, 2u64 << 32), 0);
            let kerned = geometry(layout);
            assert!((kerned.bounds.width - original - adjustment as f32 * 20.0 / f32::from(units)).abs() < 0.001);
            assert_eq!(set_width(object, 0.0), 0);
            assert_eq!(geometry(layout).lines.len(), 2);
            assert!(geometry(layout).clusters[0].metrics.width > kerned.clusters[0].metrics.width);
            release(typography);
            release(object);
            release(format);
            release(collection);
        }
    }

    #[test]
    fn factory_layout_copies_utf16_and_format_and_exposes_line_metrics() {
        unsafe {
            let mut factory = ptr::null_mut();
            assert_eq!(DWriteCreateFactory(0, &FACTORY, &mut factory), 0);
            let mut format = ptr::null_mut();
            let name: Vec<_> = "Tahoma\0".encode_utf16().collect();
            assert_eq!(
                text_format(
                    factory,
                    name.as_ptr(),
                    0,
                    400,
                    0,
                    5,
                    12.0,
                    [0u16].as_ptr(),
                    &mut format
                ),
                0
            );
            let mut text: Vec<_> = "A\0😀\r\nB".encode_utf16().collect();
            let mut layout = ptr::null_mut();
            let create_layout: unsafe extern "win64" fn(
                *mut Object,
                *const u16,
                u32,
                *mut Object,
                f32,
                f32,
                *mut *mut Object,
            ) -> i32 = std::mem::transmute((*factory).vtable.add(18).read());
            assert_eq!(
                create_layout(
                    factory,
                    text.as_ptr(),
                    text.len() as u32,
                    format,
                    300.0,
                    120.0,
                    &mut layout
                ),
                0
            );
            assert_eq!(release(format), 0);
            assert_eq!(release(factory), 0);
            text.fill(0);
            assert_eq!(width(layout), 300.0);
            let mut format = ptr::null_mut();
            assert_eq!(query(layout, &super::super::IID, &mut format), 0);
            assert_eq!(release(format), 1);
            let line_metrics: unsafe extern "win64" fn(
                *mut Object,
                *mut LineMetrics,
                u32,
                *mut u32,
            ) -> i32 = std::mem::transmute((*layout).vtable.add(59).read());
            let mut count = 0;
            assert_eq!(
                line_metrics(layout, ptr::null_mut(), 0, &mut count),
                E_INSUFFICIENT_BUFFER
            );
            assert_eq!(count, 2);
            let mut lines = std::mem::MaybeUninit::<[LineMetrics; 2]>::uninit();
            assert_eq!(
                line_metrics(layout, lines.as_mut_ptr().cast(), 2, &mut count),
                0
            );
            let [first, second] = lines.assume_init();
            assert_eq!((first.length, first.newline, second.length), (6, 2, 1));
            assert_eq!(set_size(layout, 24.0, (2 << 32) | 1), 0);
            let mut size = 0.0;
            assert_eq!(get_size(layout, 2, &mut size, ptr::null_mut()), 0);
            assert_eq!(size, 24.0);
            assert_eq!(get_size(layout, 3, &mut size, ptr::null_mut()), 0);
            assert_eq!(size, 12.0);
            assert_eq!(release(layout), 0);
        }
    }
}
