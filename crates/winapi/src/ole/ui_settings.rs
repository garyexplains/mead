//! WinRT access to the guest desktop's synthesized UI settings.

type Guid = [u8; 16];
type Query = unsafe extern "win64" fn(usize, *const Guid, *mut usize) -> i32;
type Getter<T> = unsafe extern "win64" fn(usize, *mut T) -> i32;
type ColorGetter = unsafe extern "win64" fn(usize, i32, *mut [u8; 4]) -> i32;

const INVALID_ARGUMENT: i32 = 0x8007_0057u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const UNKNOWN: Guid = [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const INSPECTABLE: Guid = [
    0xe0, 0xe2, 0x86, 0xaf, 0x2d, 0xb1, 0x6a, 0x4c, 0x9c, 0x5a, 0xd7, 0xaa, 0x65, 0x10, 0x1e, 0x90,
];
const ACTIVATION_FACTORY: Guid = [0x35, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const AGILE_OBJECT: Guid = [
    0x94, 0x2b, 0xea, 0x94, 0xcc, 0xe9, 0xe0, 0x49, 0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90,
];
const SETTINGS: Guid = [
    0, 0x16, 0x36, 0x85, 0x63, 0x1c, 0x27, 0x46, 0xbc, 0xb1, 0x3a, 0x89, 0xe0, 0xbc, 0x9c, 0x55,
];
const SETTINGS3: Guid = [
    0xe4, 0x1b, 0x02, 0x03, 0x54, 0x52, 0x81, 0x47, 0x81, 0x94, 0x51, 0x68, 0xf7, 0xd0, 0x6d, 0x7b,
];
const CLASS: &str = "Windows.UI.ViewManagement.UISettings";

#[repr(C)]
struct Inspectable {
    query: Query,
    add_ref: extern "win64" fn(usize) -> u32,
    release: extern "win64" fn(usize) -> u32,
    get_iids: unsafe extern "win64" fn(usize, *mut u32, *mut *mut Guid) -> i32,
    get_name: Getter<usize>,
    get_trust_level: Getter<i32>,
}

#[repr(C)]
struct Factory {
    base: Inspectable,
    activate_instance: Getter<usize>,
}

#[repr(C)]
struct Settings {
    base: Inspectable,
    hand_preference: Getter<u32>,
    cursor_size: Getter<[f32; 2]>,
    scroll_bar_size: Getter<[f32; 2]>,
    scroll_bar_arrow_size: Getter<[f32; 2]>,
    scroll_bar_thumb_box_size: Getter<[f32; 2]>,
    message_duration: Getter<u32>,
    animations_enabled: Getter<u8>,
    caret_browsing_enabled: Getter<u8>,
    caret_blink_rate: Getter<u32>,
    caret_width: Getter<u32>,
    double_click_time: Getter<u32>,
    mouse_hover_time: Getter<u32>,
    ui_element_color: ColorGetter,
}

#[repr(C)]
struct Settings3 {
    base: Inspectable,
    get_color: ColorGetter,
    add_color_changed: unsafe extern "win64" fn(usize, usize, *mut i64) -> i32,
    remove_color_changed: extern "win64" fn(usize, i64) -> i32,
}

static FACTORY: &Factory = &Factory {
    base: base(query_factory),
    activate_instance: activate,
};
static UI_SETTINGS: &Settings = &Settings {
    base: base(query_settings),
    hand_preference: number::<1>,
    cursor_size: square::<32>,
    scroll_bar_size: square::<17>,
    scroll_bar_arrow_size: square::<17>,
    scroll_bar_thumb_box_size: square::<17>,
    message_duration: number::<5>,
    animations_enabled: boolean::<true>,
    caret_browsing_enabled: boolean::<false>,
    caret_blink_rate: number::<530>,
    caret_width: number::<1>,
    double_click_time,
    mouse_hover_time: number::<400>,
    ui_element_color: element_color,
};
static UI_SETTINGS3: &Settings3 = &Settings3 {
    base: base(query_settings),
    get_color: color,
    add_color_changed,
    remove_color_changed,
};

const fn base(query: Query) -> Inspectable {
    Inspectable {
        query,
        add_ref: immortal,
        release: immortal,
        get_iids,
        get_name,
        get_trust_level: trust_level,
    }
}

fn factory() -> usize {
    &FACTORY as *const _ as usize
}

fn settings() -> usize {
    &UI_SETTINGS as *const _ as usize
}

fn settings3() -> usize {
    &UI_SETTINGS3 as *const _ as usize
}

pub(super) unsafe fn get_factory(iid: *const u8, output: *mut usize) -> i32 {
    unsafe { query_factory(factory(), iid.cast(), output) }
}

unsafe fn query(iid: *const Guid, output: *mut usize, lookup: impl FnOnce(Guid) -> usize) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return INVALID_ARGUMENT;
    }
    let interface = lookup(unsafe { iid.read_unaligned() });
    unsafe { output.write_unaligned(interface) };
    if interface == 0 { NO_INTERFACE } else { 0 }
}

unsafe extern "win64" fn query_factory(_: usize, iid: *const Guid, output: *mut usize) -> i32 {
    unsafe {
        query(iid, output, |iid| match iid {
            UNKNOWN | INSPECTABLE | AGILE_OBJECT | ACTIVATION_FACTORY => factory(),
            _ => 0,
        })
    }
}

unsafe extern "win64" fn query_settings(_: usize, iid: *const Guid, output: *mut usize) -> i32 {
    unsafe {
        query(iid, output, |iid| match iid {
            UNKNOWN | INSPECTABLE | AGILE_OBJECT | SETTINGS => settings(),
            SETTINGS3 => settings3(),
            _ => 0,
        })
    }
}

extern "win64" fn immortal(_: usize) -> u32 {
    1
}

unsafe extern "win64" fn get_iids(this: usize, count: *mut u32, output: *mut *mut Guid) -> i32 {
    if count.is_null() || output.is_null() {
        return INVALID_ARGUMENT;
    }
    let iids: &[Guid] = if this == factory() {
        &[ACTIVATION_FACTORY]
    } else {
        &[SETTINGS, SETTINGS3]
    };
    let buffer = super::CoTaskMemAlloc(std::mem::size_of_val(iids)) as *mut Guid;
    unsafe {
        buffer.copy_from_nonoverlapping(iids.as_ptr(), iids.len());
        count.write_unaligned(iids.len() as u32);
        output.write_unaligned(buffer);
    }
    0
}

unsafe extern "win64" fn get_name(_: usize, output: *mut usize) -> i32 {
    let name: Vec<_> = CLASS.encode_utf16().collect();
    unsafe { super::WindowsCreateString(name.as_ptr(), name.len() as u32, output) }
}

fn write<T>(output: *mut T, value: T) -> i32 {
    if output.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { output.write_unaligned(value) };
    0
}

unsafe extern "win64" fn trust_level(_: usize, output: *mut i32) -> i32 {
    write(output, 0)
}

pub(super) unsafe extern "win64" fn activate(_: usize, output: *mut usize) -> i32 {
    write(output, settings())
}

unsafe extern "win64" fn number<const VALUE: u32>(_: usize, output: *mut u32) -> i32 {
    write(output, VALUE)
}

unsafe extern "win64" fn square<const VALUE: u32>(_: usize, output: *mut [f32; 2]) -> i32 {
    write(output, [VALUE as f32; 2])
}

unsafe extern "win64" fn boolean<const VALUE: bool>(_: usize, output: *mut u8) -> i32 {
    write(output, u8::from(VALUE))
}

unsafe extern "win64" fn double_click_time(_: usize, output: *mut u32) -> i32 {
    write(output, crate::user32::GetDoubleClickTime())
}

unsafe extern "win64" fn element_color(_: usize, element: i32, output: *mut [u8; 4]) -> i32 {
    let index = match element {
        0..=12 => [2, 1, 15, 18, 9, 17, 13, 14, 26, 3, 19, 5, 8][element as usize],
        1000 => 13,
        _ => return INVALID_ARGUMENT,
    };
    let [red, green, blue, _] = crate::user32::GetSysColor(index).to_le_bytes();
    write(output, [255, red, green, blue])
}

unsafe extern "win64" fn color(_: usize, kind: i32, output: *mut [u8; 4]) -> i32 {
    let color = match kind {
        0 => crate::user32::GetSysColor(5),
        1 => crate::user32::GetSysColor(8),
        2..=9 => {
            let accent = crate::user32::GetSysColor(13);
            let [red, green, blue, _] = accent.to_le_bytes();
            let adjust = |value: u8| match kind {
                2..=4 => (u16::from(value) * (kind as u16 + 1) / 6) as u8,
                6..=8 => value + ((255 - u16::from(value)) * (kind as u16 - 5) / 6) as u8,
                9 => 255 - value,
                _ => value,
            };
            u32::from_le_bytes([adjust(red), adjust(green), adjust(blue), 0])
        }
        _ => return INVALID_ARGUMENT,
    };
    let [red, green, blue, _] = color.to_le_bytes();
    write(output, [255, red, green, blue])
}

unsafe extern "win64" fn add_color_changed(_: usize, handler: usize, token: *mut i64) -> i32 {
    // The synthesized system palette is constant for the lifetime of the process.
    use std::sync::atomic::{AtomicI64, Ordering};
    static NEXT_TOKEN: AtomicI64 = AtomicI64::new(1);
    if handler == 0 {
        return INVALID_ARGUMENT;
    }
    write(token, NEXT_TOKEN.fetch_add(1, Ordering::Relaxed))
}

extern "win64" fn remove_color_changed(_: usize, _: i64) -> i32 {
    0
}

pub(super) fn is_class(name: &[u16]) -> bool {
    name.iter().copied().eq(CLASS.encode_utf16())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activates_settings_from_a_winrt_string_reference() {
        let units: Vec<_> = CLASS.encode_utf16().chain(std::iter::once(0)).collect();
        let mut header = [0usize; 3];
        let mut class = 0;
        let mut factory = 0;
        let mut settings = 0;
        let mut settings3 = 0;
        let mut accent = [0; 4];
        unsafe {
            assert_eq!(
                super::super::WindowsCreateStringReference(
                    units.as_ptr(),
                    (units.len() - 1) as u32,
                    header.as_mut_ptr().cast(),
                    &mut class,
                ),
                0
            );
            assert_eq!(class, header.as_ptr() as usize);
            assert_eq!(
                super::super::RoGetActivationFactory(
                    class,
                    ACTIVATION_FACTORY.as_ptr(),
                    &mut factory,
                ),
                0
            );
            let factory_vtable = *(factory as *const *const Factory);
            assert_eq!(
                ((*factory_vtable).activate_instance)(factory, &mut settings),
                0
            );
            let settings_vtable = *(settings as *const *const Settings);
            assert_eq!(
                ((*settings_vtable).base.query)(settings, &SETTINGS3, &mut settings3),
                0
            );
            let settings3_vtable = *(settings3 as *const *const Settings3);
            assert_eq!(
                ((*settings3_vtable).get_color)(settings3, 5, &mut accent),
                0
            );
            assert_eq!(super::super::WindowsDeleteString(class), 0);
        }
        let [red, green, blue, _] = crate::user32::GetSysColor(13).to_le_bytes();
        assert_eq!(accent, [255, red, green, blue]);
    }
}
