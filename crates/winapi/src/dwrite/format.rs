//! DirectWrite text formatting state shared with text layout.
use super::*;
use std::sync::Mutex;
pub(in crate::dwrite) mod layout;
pub(super) use layout::text_layout;

pub(super) const IID: u128 = guid(
    0x9c906818,
    0x31d7,
    0x4fd3,
    [0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a],
);

#[derive(Clone)]
struct ComRef(Arc<ComPointer>);

struct ComPointer(usize);

impl ComRef {
    fn address(&self) -> usize {
        self.0 .0
    }
}

impl ComRef {
    unsafe fn retain(object: usize) -> Self {
        if object != 0 {
            unsafe { Self::adjust(object, 1) };
        }
        Self(Arc::new(ComPointer(object)))
    }

    unsafe fn adjust(object: usize, slot: usize) {
        let table = unsafe { (object as *const *const *const ()).read() };
        let call: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(table.add(slot).read()) };
        unsafe { call(object) };
    }
}

impl Drop for ComPointer {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { ComRef::adjust(self.0, 2) };
        }
    }
}

#[derive(Clone)]
struct Options {
    alignment: u32,
    paragraph: u32,
    wrapping: u32,
    reading: u32,
    flow: u32,
    tab: f32,
    trimming: [u32; 3],
    sign: ComRef,
    spacing: (u32, f32, f32),
}

pub(super) struct TextFormat {
    family: String,
    locale: String,
    collection: ComRef,
    weight: u32,
    style: u32,
    stretch: u32,
    size: f32,
    options: Mutex<Options>,
}

unsafe fn format<'a>(this: *mut Object) -> &'a TextFormat {
    match unsafe { &(*this).payload } {
        Payload::Format(format) => format,
        Payload::Layout(layout) => &layout.format,
        _ => unreachable!(),
    }
}

pub(super) unsafe extern "win64" fn text_format(
    _this: *mut Object,
    family: *const u16,
    collection: usize,
    weight: u32,
    style: u32,
    stretch: u32,
    size: f32,
    locale: *const u16,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let (Some(family), Some(locale)) = (unsafe {
        (
            mead_rt::wide_to_string(family),
            mead_rt::wide_to_string(locale),
        )
    }) else {
        return E_INVALIDARG;
    };
    if family.is_empty()
        || !(1..=999).contains(&weight)
        || style > 2
        || stretch > 9
        || !size.is_finite()
        || size <= 0.0
    {
        return E_INVALIDARG;
    }
    let options = Options {
        alignment: 0,
        paragraph: 0,
        wrapping: 0,
        reading: 0,
        flow: 0,
        tab: size * 4.0,
        trimming: [0; 3],
        sign: unsafe { ComRef::retain(0) },
        spacing: (0, 0.0, 0.0),
    };
    unsafe {
        create(
            out,
            Payload::Format(TextFormat {
                family,
                locale,
                collection: ComRef::retain(collection),
                weight,
                style,
                stretch,
                size,
                options: Mutex::new(options),
            }),
        )
    }
}

macro_rules! enum_option {
    ($set:ident, $get:ident, $field:ident, $max:expr) => {
        unsafe extern "win64" fn $set(this: *mut Object, value: u32) -> i32 {
            if value > $max {
                return E_INVALIDARG;
            }
            unsafe { format(this) }.options.lock().unwrap().$field = value;
            0
        }
        unsafe extern "win64" fn $get(this: *mut Object) -> u32 {
            unsafe { format(this) }.options.lock().unwrap().$field
        }
    };
}

enum_option!(set_alignment, alignment, alignment, 3);
enum_option!(set_paragraph, paragraph, paragraph, 2);
enum_option!(set_wrapping, wrapping, wrapping, 4);
enum_option!(set_reading, reading, reading, 3);
enum_option!(set_flow, flow, flow, 3);

unsafe extern "win64" fn set_tab(this: *mut Object, value: f32) -> i32 {
    if !value.is_finite() || value <= 0.0 {
        return E_INVALIDARG;
    }
    unsafe { format(this) }.options.lock().unwrap().tab = value;
    0
}

unsafe extern "win64" fn tab(this: *mut Object) -> f32 {
    unsafe { format(this) }.options.lock().unwrap().tab
}

unsafe extern "win64" fn set_trimming(
    this: *mut Object,
    value: *const [u32; 3],
    sign: usize,
) -> i32 {
    if value.is_null() {
        return E_INVALIDARG;
    }
    let value = unsafe { value.read_unaligned() };
    if value[0] > 2 {
        return E_INVALIDARG;
    }
    let sign = unsafe { ComRef::retain(sign) };
    let previous = {
        let mut options = unsafe { format(this) }.options.lock().unwrap();
        options.trimming = value;
        std::mem::replace(&mut options.sign, sign)
    };
    drop(previous);
    0
}

unsafe extern "win64" fn trimming(
    this: *mut Object,
    value: *mut [u32; 3],
    sign: *mut usize,
) -> i32 {
    if value.is_null() || sign.is_null() {
        return E_INVALIDARG;
    }
    let options = unsafe { format(this) }.options.lock().unwrap();
    unsafe {
        value.write_unaligned(options.trimming);
        let address = options.sign.address();
        if address != 0 {
            ComRef::adjust(address, 1);
        }
        sign.write_unaligned(address);
    }
    0
}

unsafe extern "win64" fn set_spacing(
    this: *mut Object,
    method: u32,
    spacing: f32,
    baseline: f32,
) -> i32 {
    if method > 2 || !spacing.is_finite() || spacing < 0.0 || !baseline.is_finite() {
        return E_INVALIDARG;
    }
    unsafe { format(this) }.options.lock().unwrap().spacing = (method, spacing, baseline);
    0
}

unsafe extern "win64" fn spacing(
    this: *mut Object,
    method: *mut u32,
    spacing: *mut f32,
    baseline: *mut f32,
) -> i32 {
    if method.is_null() || spacing.is_null() || baseline.is_null() {
        return E_INVALIDARG;
    }
    let (m, s, b) = unsafe { format(this) }.options.lock().unwrap().spacing;
    unsafe {
        method.write_unaligned(m);
        spacing.write_unaligned(s);
        baseline.write_unaligned(b);
    }
    0
}

unsafe extern "win64" fn collection(this: *mut Object, out: *mut *mut Object) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let existing = unsafe { format(this) }.collection.address();
    if existing == 0 {
        return unsafe { system_collection(this, out, 0) };
    }
    unsafe {
        ComRef::adjust(existing, 1);
        out.write_unaligned(existing as *mut Object);
    }
    0
}

macro_rules! getter {
    ($name:ident, $field:ident, $ty:ty) => {
        unsafe extern "win64" fn $name(this: *mut Object) -> $ty {
            unsafe { format(this) }.$field
        }
    };
}

getter!(weight, weight, u32);
getter!(style, style, u32);
getter!(stretch, stretch, u32);
getter!(size, size, f32);

macro_rules! string_getters {
    ($length:ident, $get:ident, $field:ident) => {
        unsafe extern "win64" fn $length(this: *mut Object) -> u32 {
            unsafe { format(this) }.$field.encode_utf16().count() as u32
        }
        unsafe extern "win64" fn $get(this: *mut Object, out: *mut u16, size: u32) -> i32 {
            unsafe { copy_string(&format(this).$field, 0, out, size) }
        }
    };
}

string_getters!(family_length, family, family);
string_getters!(locale_length, locale, locale);

vtable!(pub(super) TEXT_FORMAT_VTABLE, 28; set_alignment, set_paragraph, set_wrapping, set_reading,
    set_flow, set_tab, set_trimming, set_spacing, alignment, paragraph, wrapping, reading, flow,
    tab, trimming, spacing, collection, family_length, family, weight, style, stretch, size,
    locale_length, locale);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_format_preserves_properties_and_owns_collection() {
        unsafe {
            let mut fonts = ptr::null_mut();
            assert_eq!(system_collection(ptr::null_mut(), &mut fonts, 0), 0);
            let family_name: Vec<u16> = "Tahoma\0".encode_utf16().collect();
            let mut text = ptr::null_mut();
            assert_eq!(
                text_format(
                    ptr::null_mut(),
                    family_name.as_ptr(),
                    fonts as usize,
                    400,
                    0,
                    5,
                    12.5,
                    [0u16].as_ptr(),
                    &mut text
                ),
                0
            );
            assert_eq!(release(fonts), 1);
            assert_eq!(size(text), 12.5);
            assert_eq!(set_alignment(text, 2), 0);
            assert_eq!(alignment(text), 2);
            let mut output = [0u16; 7];
            assert_eq!(family(text, output.as_mut_ptr(), 7), 0);
            assert_eq!(output.as_slice(), family_name.as_slice());
            let mut retained = ptr::null_mut();
            assert_eq!(collection(text, &mut retained), 0);
            assert_eq!(retained, fonts);
            assert_eq!(release(text), 0);
            assert_eq!(release(retained), 0);
        }
    }
}
