//! The in-process OLE IFont implementation for Linux guests.

use std::sync::{
    atomic::{AtomicU32, Ordering},
    Mutex, OnceLock,
};

const POINTER: i32 = 0x8000_4003u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const MEMORY: i32 = 0x8007_000eu32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const IFONT: u128 = 0xab0c3000aa00ba8b101aa874bef6e002;
const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;

#[repr(C)]
pub(crate) struct Description {
    size: u32,
    name: *const u16,
    points: i64,
    weight: i16,
    charset: i16,
    italic: i32,
    underline: i32,
    strike: i32,
}

#[derive(Clone, PartialEq)]
struct Properties {
    name: Vec<u16>,
    points: i64,
    weight: i16,
    charset: i16,
    italic: i32,
    underline: i32,
    strike: i32,
    ratio: (i32, i32),
}

struct State {
    properties: Properties,
    current: usize,
    fonts: Vec<(usize, u32)>,
}

#[repr(C)]
struct Font {
    table: &'static [usize; 27],
    references: AtomicU32,
    state: Mutex<State>,
}

fn new(properties: Properties) -> usize {
    static TABLE: OnceLock<[usize; 27]> = OnceLock::new();
    macro_rules! table {
        ($($method:ident),*) => { [$($method as *const () as usize),*] };
    }
    let table = TABLE.get_or_init(|| {
        table![
            query,
            retain,
            release,
            get_name,
            set_name,
            get_size,
            set_size,
            get_bold,
            set_bold,
            get_italic,
            set_italic,
            get_underline,
            set_underline,
            get_strike,
            set_strike,
            get_weight,
            set_weight,
            get_charset,
            set_charset,
            get_font,
            clone_font,
            is_equal,
            set_ratio,
            metrics,
            retain_font,
            release_font,
            set_dc
        ]
    });
    Box::into_raw(Box::new(Font {
        table,
        references: AtomicU32::new(1),
        state: Mutex::new(State {
            properties,
            current: 0,
            fonts: Vec::new(),
        }),
    })) as usize
}

pub(crate) unsafe extern "win64" fn OleCreateFontIndirect(
    description: *const Description,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if output.is_null() || iid.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, IFONT | IUNKNOWN) {
        return NO_INTERFACE;
    }
    let mut properties = Properties {
        name: "System".encode_utf16().collect(),
        points: 80_000,
        weight: 400,
        charset: 0,
        italic: 0,
        underline: 0,
        strike: 0,
        ratio: (96, 2540),
    };
    if !description.is_null() {
        if unsafe { description.cast::<u32>().read_unaligned() }
            < std::mem::size_of::<Description>() as u32
        {
            return INVALID;
        }
        let description = unsafe { description.read_unaligned() };
        if let Some(name) = unsafe { mead_rt::wide_to_string(description.name) } {
            properties.name = name.encode_utf16().collect();
        }
        properties.points = description.points;
        properties.weight = description.weight;
        properties.charset = description.charset;
        properties.italic = i32::from(description.italic != 0);
        properties.underline = i32::from(description.underline != 0);
        properties.strike = i32::from(description.strike != 0);
    }
    unsafe { output.write_unaligned(new(properties)) };
    0
}

unsafe extern "win64" fn query(font: &Font, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, IFONT | IUNKNOWN) {
        return NO_INTERFACE;
    }
    retain(font);
    unsafe { output.write_unaligned(font as *const Font as usize) };
    0
}

extern "win64" fn retain(font: &Font) -> u32 {
    font.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(font: *mut Font) -> u32 {
    let count = unsafe { (*font).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        let font = unsafe { Box::from_raw(font) };
        for (handle, _) in font.state.into_inner().unwrap().fonts {
            crate::user32::DeleteObject(handle);
        }
    }
    count
}

unsafe extern "win64" fn get_name(font: &Font, output: *mut *mut u16) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let state = font.state.lock().unwrap();
    let name = &state.properties.name;
    let value = unsafe { super::automation::SysAllocStringLen(name.as_ptr(), name.len() as u32) };
    unsafe { output.write_unaligned(value) };
    if value.is_null() {
        MEMORY
    } else {
        0
    }
}

unsafe extern "win64" fn set_name(font: &Font, name: *const u16) -> i32 {
    if name.is_null() {
        return INVALID;
    }
    let count = unsafe { super::automation::SysStringLen(name) };
    let mut state = font.state.lock().unwrap();
    state.properties.name = unsafe { std::slice::from_raw_parts(name, count as usize) }.to_vec();
    state.current = 0;
    0
}

macro_rules! property {
    ($get:ident, $set:ident, $field:ident, $kind:ty, $convert:expr) => {
        unsafe extern "win64" fn $get(font: &Font, output: *mut $kind) -> i32 {
            if output.is_null() {
                return POINTER;
            }
            unsafe { output.write_unaligned(font.state.lock().unwrap().properties.$field) };
            0
        }
        extern "win64" fn $set(font: &Font, value: $kind) -> i32 {
            let mut state = font.state.lock().unwrap();
            state.properties.$field = ($convert)(value);
            state.current = 0;
            0
        }
    };
}
property!(get_size, set_size, points, i64, |value| value);
property!(get_italic, set_italic, italic, i32, |value| i32::from(
    value != 0
));
property!(get_underline, set_underline, underline, i32, |value| {
    i32::from(value != 0)
});
property!(get_strike, set_strike, strike, i32, |value| i32::from(
    value != 0
));
property!(get_weight, set_weight, weight, i16, |value| value);
property!(get_charset, set_charset, charset, i16, |value| value);

unsafe extern "win64" fn get_bold(font: &Font, output: *mut i32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe {
        output.write_unaligned(i32::from(
            font.state.lock().unwrap().properties.weight >= 700,
        ))
    };
    0
}

extern "win64" fn set_bold(font: &Font, value: i32) -> i32 {
    set_weight(font, if value == 0 { 400 } else { 700 })
}

unsafe extern "win64" fn get_font(font: &Font, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let mut state = font.state.lock().unwrap();
    if state.current == 0 {
        let properties = &state.properties;
        let (logical, himetric) = properties.ratio;
        let pixels = (properties.points as f64 * 2540.0 * f64::from(logical)
            / (720_000.0 * f64::from(himetric)))
        .round()
        .clamp(1.0, 32767.0) as i32;
        let mut lf = [0u8; 92];
        lf[..4].copy_from_slice(&(-pixels).to_le_bytes());
        lf[16..20].copy_from_slice(&i32::from(properties.weight).to_le_bytes());
        lf[20..24].copy_from_slice(&[
            properties.italic as u8,
            properties.underline as u8,
            properties.strike as u8,
            properties.charset as u8,
        ]);
        for (index, unit) in properties.name.iter().take(31).enumerate() {
            lf[28 + index * 2..30 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let handle = unsafe { crate::user32::CreateFontIndirectW(lf.as_ptr()) };
        if handle == 0 {
            return MEMORY;
        }
        state.current = handle;
        state.fonts.push((handle, 0));
    }
    unsafe { output.write_unaligned(state.current) };
    0
}

unsafe extern "win64" fn clone_font(font: &Font, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(new(font.state.lock().unwrap().properties.clone())) };
    0
}

unsafe extern "win64" fn is_equal(font: &Font, other: *const Font) -> i32 {
    if other.is_null() {
        return POINTER;
    }
    let table = unsafe { other.cast::<*const usize>().read() };
    if table != font.table.as_ptr() {
        return 1;
    }
    let properties = font.state.lock().unwrap().properties.clone();
    let other = unsafe { &*other };
    i32::from(properties != other.state.lock().unwrap().properties)
}

extern "win64" fn set_ratio(font: &Font, logical: i32, himetric: i32) -> i32 {
    if logical <= 0 || himetric <= 0 {
        return INVALID;
    }
    let mut state = font.state.lock().unwrap();
    state.properties.ratio = (logical, himetric);
    state.current = 0;
    0
}

unsafe extern "win64" fn metrics(font: &Font, output: *mut u8) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let mut handle = 0;
    let status = unsafe { get_font(font, &mut handle) };
    if status != 0 {
        return status;
    }
    let dc = crate::user32::CreateCompatibleDC(0);
    if dc == 0 {
        return MEMORY;
    }
    crate::user32::SelectObject(dc, handle);
    let result = unsafe { crate::user32::GetTextMetricsW(dc, output) };
    crate::user32::DeleteDC(dc);
    if result == 0 {
        0x8000_4005u32 as i32
    } else {
        0
    }
}

extern "win64" fn retain_font(font: &Font, handle: usize) -> i32 {
    let mut state = font.state.lock().unwrap();
    let Some((_, references)) = state.fonts.iter_mut().find(|entry| entry.0 == handle) else {
        return INVALID;
    };
    *references = references.saturating_add(1);
    0
}

extern "win64" fn release_font(font: &Font, handle: usize) -> i32 {
    let mut state = font.state.lock().unwrap();
    let Some((_, references)) = state.fonts.iter_mut().find(|entry| entry.0 == handle) else {
        return INVALID;
    };
    if *references == 0 {
        return INVALID;
    }
    *references -= 1;
    0
}

extern "win64" fn set_dc(_: &Font, _: usize) -> i32 {
    0x8000_4001u32 as i32
}

#[test]
fn automation_font_creates_a_gdi_font_and_clones_properties() {
    let mut address = 0;
    assert_eq!(
        unsafe { OleCreateFontIndirect(std::ptr::null(), &IFONT, &mut address) },
        0
    );
    let font = unsafe { &*(address as *const Font) };
    assert_eq!(set_size(font, 120_000), 0);
    assert_eq!(set_bold(font, 1), 0);
    let mut handle = 0;
    assert_eq!(unsafe { get_font(font, &mut handle) }, 0);
    assert_ne!(handle, 0);
    let mut text_metrics = [0; 64];
    assert_eq!(unsafe { metrics(font, text_metrics.as_mut_ptr()) }, 0);
    let mut copy = 0;
    assert_eq!(unsafe { clone_font(font, &mut copy) }, 0);
    assert_eq!(unsafe { is_equal(font, copy as *const Font) }, 0);
    assert_eq!(unsafe { release(copy as *mut Font) }, 0);
    assert_eq!(unsafe { release(address as *mut Font) }, 0);
}
