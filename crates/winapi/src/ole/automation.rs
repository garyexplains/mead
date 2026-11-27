//! OLE Automation strings and scalar variants.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr;

fn bstr_layout(bytes: u32) -> Layout {
    Layout::from_size_align(bytes as usize + 6, 4).unwrap()
}

pub unsafe extern "win64" fn SysAllocStringByteLen(src: *const u8, bytes: u32) -> *mut u16 {
    let base = unsafe { alloc_zeroed(bstr_layout(bytes)) };
    if base.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        base.cast::<u32>().write(bytes);
        let data = base.add(4);
        if !src.is_null() {
            ptr::copy_nonoverlapping(src, data, bytes as usize);
        }
        data.cast()
    }
}

pub unsafe extern "win64" fn SysAllocStringLen(src: *const u16, units: u32) -> *mut u16 {
    let Some(bytes) = units.checked_mul(2) else {
        return ptr::null_mut();
    };
    unsafe { SysAllocStringByteLen(src.cast(), bytes) }
}

pub unsafe extern "win64" fn SysAllocString(src: *const u16) -> *mut u16 {
    if src.is_null() {
        return ptr::null_mut();
    }
    let units = unsafe { crate::kernel32::lstrlenW(src) };
    unsafe { SysAllocStringLen(src, units as u32) }
}

pub unsafe extern "win64" fn SysStringByteLen(data: *const u16) -> u32 {
    if data.is_null() {
        return 0;
    }
    unsafe { data.cast::<u32>().sub(1).read() }
}

pub unsafe extern "win64" fn SysStringLen(data: *const u16) -> u32 {
    unsafe { SysStringByteLen(data) / 2 }
}

pub unsafe extern "win64" fn SysFreeString(data: *mut u16) {
    if !data.is_null() {
        unsafe {
            let bytes = SysStringByteLen(data);
            dealloc(data.cast::<u8>().sub(4), bstr_layout(bytes));
        }
    }
}

pub unsafe extern "win64" fn SysReAllocString(target: *mut *mut u16, source: *const u16) -> i32 {
    if target.is_null() {
        return 0;
    }
    if source.is_null() {
        let previous = unsafe { target.read_unaligned() };
        unsafe { target.write_unaligned(ptr::null_mut()); SysFreeString(previous); }
        return 1;
    }
    let units = unsafe { crate::kernel32::lstrlenW(source) };
    unsafe { SysReAllocStringLen(target, source, units as u32) }
}

pub unsafe extern "win64" fn SysReAllocStringLen(
    target: *mut *mut u16, source: *const u16, units: u32,
) -> i32 {
    if target.is_null() {
        return 0;
    }
    let replacement = unsafe { SysAllocStringLen(source, units) };
    if replacement.is_null() {
        return 0;
    }
    let previous = unsafe { target.read_unaligned() };
    unsafe {
        target.write_unaligned(replacement);
        SysFreeString(previous);
    }
    1
}

#[test]
fn bstr_reallocation_preserves_aliased_source_and_failure_state() {
    let data = [b'a' as u16, 0, b'b' as u16];
    unsafe {
        let mut string = SysAllocStringLen(data.as_ptr(), 3);
        assert!(!string.is_null());
        assert_eq!(SysReAllocStringLen(&mut string, string, 3), 1);
        assert_eq!(std::slice::from_raw_parts(string, 4), &[97, 0, 98, 0]);
        let previous = string;
        assert_eq!(SysReAllocStringLen(&mut string, ptr::null(), u32::MAX), 0);
        assert_eq!(string, previous);
        assert_eq!(SysReAllocString(&mut string, ptr::null()), 1);
        assert!(string.is_null());
    }
}

#[repr(C)]
pub struct Variant {
    kind: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

fn is_scalar(kind: u16) -> bool {
    matches!(kind, 0..=8 | 10..=11 | 14 | 16..=23) || kind & 0x4000 != 0 // VT_BYREF does not own its data.
}

pub(super) unsafe fn reference_interface(object: usize, slot: usize) {
    if object != 0 {
        let table = unsafe { (object as *const *const usize).read() };
        let method = unsafe { table.add(slot).read() };
        unsafe { crate::user32::call_guest_win64(method, object, 0, 0, 0) };
    }
}

pub unsafe extern "win64" fn VariantClear(variant: *mut Variant) -> i32 {
    if variant.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let kind = unsafe { ptr::addr_of!((*variant).kind).read() };
    #[cfg(target_os = "linux")]
    if kind & 0x6000 == 0x2000 {
        let array = unsafe { ptr::addr_of!((*variant).value[0]).read() };
        let result = unsafe { super::automation_array::SafeArrayDestroy(array as *mut _) };
        if result == 0 {
            unsafe { variant.write_bytes(0, 1) };
        }
        return result;
    }
    if kind == 8 {
        unsafe { SysFreeString(ptr::addr_of!((*variant).value[0]).read() as *mut u16) };
    } else if matches!(kind, 9 | 13) {
        let object = unsafe { ptr::addr_of!((*variant).value[0]).read() };
        unsafe {
            variant.write_bytes(0, 1);
            reference_interface(object, 2);
        }
        return 0;
    } else if !is_scalar(kind) {
        return 0x8002_0008u32 as i32; // DISP_E_BADVARTYPE
    }
    unsafe { variant.write_bytes(0, 1) };
    0
}

pub unsafe extern "win64" fn VariantCopy(dest: *mut Variant, src: *const Variant) -> i32 {
    if dest.is_null() || src.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if std::ptr::eq(dest, src) {
        return 0;
    }
    let kind = unsafe { ptr::addr_of!((*src).kind).read() };
    let is_array = cfg!(target_os = "linux") && kind & 0x6000 == 0x2000;
    let is_interface = matches!(kind, 9 | 13);
    if !is_scalar(kind) && !is_array && !is_interface {
        return 0x8002_0008u32 as i32;
    }
    let result = unsafe { VariantClear(dest) };
    if result != 0 {
        return result;
    }
    #[cfg(target_os = "linux")]
    if is_array {
        let array = unsafe { ptr::addr_of!((*src).value[0]).read() };
        let mut copy = ptr::null_mut();
        let result = unsafe { super::automation_array::SafeArrayCopy(array as *const _, &mut copy) };
        if result == 0 {
            unsafe {
                ptr::addr_of_mut!((*dest).kind).write(kind);
                ptr::addr_of_mut!((*dest).value[0]).write(copy as usize);
            }
        }
        return result;
    }
    if is_interface {
        let object = unsafe { ptr::addr_of!((*src).value[0]).read() };
        unsafe { reference_interface(object, 1) };
    }
    if kind == 8 {
        let string = unsafe { ptr::addr_of!((*src).value[0]).read() } as *const u16;
        if !string.is_null() {
            let copy = unsafe { SysAllocStringByteLen(string.cast(), SysStringByteLen(string)) };
            if copy.is_null() {
                return 0x8007_000Eu32 as i32; // E_OUTOFMEMORY
            }
            unsafe {
                ptr::addr_of_mut!((*dest).kind).write(kind);
                ptr::addr_of_mut!((*dest).value[0]).write(copy as usize);
            }
            return 0;
        }
    }
    unsafe { ptr::copy_nonoverlapping(src, dest, 1) };
    0
}

/// Materialize a borrowed VARIANT value in its guest layout. Pointer payloads
/// still refer to the source and must be copied by the guest's ownership path.
pub unsafe fn indirect_automation_variant(source: *const u8, pointer_bytes: usize) -> Result<[u8; 24], i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if source.is_null() || !matches!(pointer_bytes, 4 | 8) {
        return Err(INVALID);
    }
    let kind_at = |source: *const u8| unsafe { source.cast::<u16>().read_unaligned() };
    let pointer_at = |source: *const u8| unsafe {
        if pointer_bytes == 4 { source.cast::<u32>().read_unaligned() as usize }
        else { source.cast::<usize>().read_unaligned() }
    };
    let mut source = source;
    let mut kind = kind_at(source);
    if kind == 0x400c {
        source = pointer_at(unsafe { source.add(8) }) as *const u8;
        if source.is_null() {
            return Err(INVALID);
        }
        kind = kind_at(source);
        if kind == 0x400c {
            return Err(INVALID);
        }
    }
    let mut result = [0u8; 24];
    if kind & 0x4000 == 0 {
        unsafe { ptr::copy_nonoverlapping(source, result.as_mut_ptr(), 8 + 2 * pointer_bytes) };
        return Ok(result);
    }
    let value = pointer_at(unsafe { source.add(8) }) as *const u8;
    if value.is_null() {
        return Err(INVALID);
    }
    let base = kind & !0x4000;
    let bytes = match base {
        16 | 17 => 1,
        2 | 11 | 18 => 2,
        3 | 4 | 10 | 19 | 22 | 23 => 4,
        5..=7 | 20 | 21 => 8,
        8 | 9 | 13 => pointer_bytes,
        14 => {
            unsafe { ptr::copy_nonoverlapping(value, result.as_mut_ptr(), 16) };
            result[..2].copy_from_slice(&base.to_ne_bytes());
            return Ok(result);
        }
        array if array & 0xf000 == 0x2000 => pointer_bytes,
        _ => return Err(INVALID),
    };
    result[..2].copy_from_slice(&base.to_ne_bytes());
    unsafe { ptr::copy_nonoverlapping(value, result.as_mut_ptr().add(8), bytes) };
    Ok(result)
}

pub unsafe extern "win64" fn VariantCopyInd(dest: *mut Variant, source: *const Variant) -> i32 {
    if dest.is_null() || source.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if unsafe { source.cast::<u16>().read_unaligned() } & 0x4000 == 0 {
        return unsafe { VariantCopy(dest, source) };
    }
    let bytes = match unsafe { indirect_automation_variant(source.cast(), size_of::<usize>()) } {
        Ok(bytes) => bytes,
        Err(error) => return error,
    };
    let source = unsafe { bytes.as_ptr().cast::<Variant>().read_unaligned() };
    let mut copy = Variant { kind: 0, reserved: [0; 3], value: [0; 2] };
    let result = unsafe { VariantCopy(&mut copy, &source) };
    if result != 0 {
        return result;
    }
    let result = unsafe { VariantClear(dest) };
    if result != 0 {
        unsafe { VariantClear(&mut copy) };
        return result;
    }
    unsafe { dest.write_unaligned(copy) };
    0
}

#[test]
fn variant_copy_ind_dereferences_in_place_and_owns_strings() {
    let number = -17i32;
    let mut value = Variant { kind: 0x4003, reserved: [0; 3], value: [&number as *const i32 as usize, 0] };
    unsafe {
        let address = ptr::from_mut(&mut value);
        assert_eq!(VariantCopyInd(address, address.cast_const()), 0);
        assert_eq!(value.kind, 3);
        assert_eq!(value.value[0] as i32, -17);
        let data = [1u16, 0, 2];
        let string = SysAllocStringLen(data.as_ptr(), 3);
        let source = Variant { kind: 0x4008, reserved: [0; 3], value: [&string as *const *mut u16 as usize, 0] };
        assert_eq!(VariantCopyInd(&mut value, &source), 0);
        SysFreeString(string);
        assert_eq!(value.kind, 8);
        assert_eq!(std::slice::from_raw_parts(value.value[0] as *const u16, 3), data);
        assert_eq!(VariantClear(&mut value), 0);
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn LoadRegTypeLib(
    guid: *const u8,
    _major: u16,
    _minor: u16,
    _locale: u32,
    library: *mut usize,
) -> i32 {
    if guid.is_null() || library.is_null() {
        return 0x8007_0057_u32 as i32; // E_INVALIDARG
    }
    unsafe { library.write_unaligned(0) };
    // Mead's automation layer does not currently register any system type libraries.
    0x8002_801d_u32 as i32 // TYPE_E_LIBNOTREGISTERED
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn VariantInit(variant: *mut Variant) {
    if !variant.is_null() {
        unsafe { variant.write_bytes(0, 1) };
    }
}

pub unsafe extern "win64" fn VarBstrCat(
    left: *const u16, right: *const u16, output: *mut *mut u16,
) -> i32 {
    if output.is_null() {
        return 0x8007_0057_u32 as i32;
    }
    let left_bytes = unsafe { SysStringByteLen(left) };
    let right_bytes = unsafe { SysStringByteLen(right) };
    unsafe { output.write_unaligned(ptr::null_mut()) };
    let Some(total) = left_bytes.checked_add(right_bytes) else {
        return 0x8007_000e_u32 as i32;
    };
    let result = unsafe { SysAllocStringByteLen(ptr::null(), total) };
    if result.is_null() {
        return 0x8007_000e_u32 as i32;
    }
    unsafe {
        if left_bytes != 0 {
            ptr::copy_nonoverlapping(left.cast::<u8>(), result.cast::<u8>(), left_bytes as usize);
        }
        if right_bytes != 0 {
            ptr::copy_nonoverlapping(
                right.cast::<u8>(), result.cast::<u8>().add(left_bytes as usize), right_bytes as usize,
            );
        }
        output.write_unaligned(result);
    }
    0
}

#[test]
fn bstr_concatenation_preserves_odd_byte_lengths() {
    let bytes = [b'a', 0, b'b'];
    unsafe {
        let input = SysAllocStringByteLen(bytes.as_ptr(), 3);
        let mut output = ptr::null_mut();
        assert_eq!(VarBstrCat(input, input, &mut output), 0);
        assert_eq!(SysStringByteLen(output), 6);
        assert_eq!(std::slice::from_raw_parts(output.cast::<u8>(), 8), b"a\0ba\0b\0\0");
        SysFreeString(output);
        SysFreeString(input);
        assert_eq!(VarBstrCat(ptr::null(), ptr::null(), &mut output), 0);
        assert!(!output.is_null());
        assert_eq!(SysStringByteLen(output), 0);
        SysFreeString(output);
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn VarBstrCmp(
    left: *const u16,
    right: *const u16,
    _locale: u32,
    flags: u32,
) -> i32 {
    if flags & !1 != 0 {
        return 0x8007_0057_u32 as i32; // E_INVALIDARG
    }
    let ordering = unsafe {
        crate::kernel32::CompareStringOrdinal(
            left,
            SysStringLen(left) as i32,
            right,
            SysStringLen(right) as i32,
            (flags & 1) as i32,
        )
    };
    ordering - 1
}

pub unsafe extern "win64" fn DispGetIDsOfNames(
    info: usize, names: *const *const u16, count: u32, ids: *mut i32,
) -> i32 {
    if info == 0 {
        return 0x8007_0057u32 as i32;
    }
    let table = unsafe { (info as *const *const usize).read_unaligned() };
    let call: unsafe extern "win64" fn(usize, *const *const u16, u32, *mut i32) -> i32 =
        unsafe { std::mem::transmute(table.add(10).read_unaligned()) };
    unsafe { call(info, names, count, ids) }
}

pub unsafe extern "win64" fn DispInvoke(
    instance: usize, info: usize, member: i32, flags: u16, parameters: usize,
    result: usize, exception: usize, argument_error: usize,
) -> i32 {
    if info == 0 {
        return 0x8007_0057u32 as i32;
    }
    let table = unsafe { (info as *const *const usize).read_unaligned() };
    let call: unsafe extern "win64" fn(usize, usize, i32, u16, usize, usize, usize, usize) -> i32 =
        unsafe { std::mem::transmute(table.add(11).read_unaligned()) };
    unsafe { call(info, instance, member, flags, parameters, result, exception, argument_error) }
}

fn write_numeric<T>(output: *mut T, value: T) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { output.write_unaligned(value) };
    0
}

pub extern "win64" fn VarI4FromR8(value: f64, output: *mut i32) -> i32 {
    let rounded = value.round_ties_even();
    if !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded) {
        return 0x8002_000au32 as i32; // DISP_E_OVERFLOW
    }
    write_numeric(output, rounded as i32)
}

pub extern "win64" fn VarI4FromBool(value: i16, output: *mut i32) -> i32 {
    write_numeric(output, i32::from(value))
}

pub extern "win64" fn VarR8FromI4(value: i32, output: *mut f64) -> i32 {
    write_numeric(output, f64::from(value))
}

pub extern "win64" fn VarR8FromBool(value: i16, output: *mut f64) -> i32 {
    write_numeric(output, f64::from(value))
}

pub extern "win64" fn VarBoolFromI4(value: i32, output: *mut i16) -> i32 {
    write_numeric(output, -i16::from(value != 0))
}

pub extern "win64" fn VarBoolFromR8(value: f64, output: *mut i16) -> i32 {
    write_numeric(output, -i16::from(value != 0.0))
}

fn write_currency_result(output: *mut i64, value: i128) -> i32 {
    match i64::try_from(value) {
        Ok(value) => write_numeric(output, value),
        Err(_) => 0x8002_000au32 as i32,
    }
}

pub extern "win64" fn VarCyAdd(left: i64, right: i64, output: *mut i64) -> i32 {
    write_currency_result(output, i128::from(left) + i128::from(right))
}

pub extern "win64" fn VarCySub(left: i64, right: i64, output: *mut i64) -> i32 {
    write_currency_result(output, i128::from(left) - i128::from(right))
}

pub extern "win64" fn VarCyMul(left: i64, right: i64, output: *mut i64) -> i32 {
    let product = i128::from(left) * i128::from(right);
    write_currency_result(output, round_currency(product, 10_000))
}

fn round_currency(value: i128, unit: i128) -> i128 {
    let whole = value / unit;
    let remainder = (value % unit).abs();
    if remainder * 2 > unit || (remainder * 2 == unit && whole % 2 != 0) {
        whole + value.signum()
    } else {
        whole
    }
}

pub extern "win64" fn VarCyMulI4(value: i64, factor: i32, output: *mut i64) -> i32 {
    VarCyMulI8(value, i64::from(factor), output)
}

pub extern "win64" fn VarCyMulI8(value: i64, factor: i64, output: *mut i64) -> i32 {
    write_currency_result(output, i128::from(value) * i128::from(factor))
}

pub extern "win64" fn VarCyFix(value: i64, output: *mut i64) -> i32 {
    write_numeric(output, value / 10_000 * 10_000)
}

pub extern "win64" fn VarCyInt(value: i64, output: *mut i64) -> i32 {
    write_currency_result(output, i128::from(value).div_euclid(10_000) * 10_000)
}

pub extern "win64" fn VarCyRound(value: i64, decimals: i32, output: *mut i64) -> i32 {
    if decimals < 0 {
        return 0x8007_0057u32 as i32;
    }
    let unit = 10i128.pow(4 - decimals.min(4) as u32);
    write_currency_result(output, round_currency(i128::from(value), unit) * unit)
}

pub extern "win64" fn VarCyCmp(left: i64, right: i64) -> i32 {
    match left.cmp(&right) {
        std::cmp::Ordering::Less => 0,
        std::cmp::Ordering::Equal => 1,
        std::cmp::Ordering::Greater => 2,
    }
}

pub extern "win64" fn VarCyCmpR8(left: i64, right: f64) -> i32 {
    let mut converted = 0;
    let status = VarCyFromR8(right, &mut converted);
    if status == 0 { VarCyCmp(left, converted) } else { status }
}

pub extern "win64" fn VarCyNeg(value: i64, output: *mut i64) -> i32 {
    write_currency_result(output, -i128::from(value))
}

pub extern "win64" fn VarCyAbs(value: i64, output: *mut i64) -> i32 {
    write_currency_result(output, i128::from(value).abs())
}

pub extern "win64" fn VarCyFromBool(value: i16, output: *mut i64) -> i32 {
    write_numeric(output, i64::from(value) * 10_000)
}

pub extern "win64" fn VarBoolFromCy(value: i64, output: *mut i16) -> i32 {
    write_numeric(output, -i16::from(value != 0))
}

pub fn currency_text(value: i64) -> String {
    let magnitude = value.unsigned_abs();
    let sign = if value < 0 { "-" } else { "" };
    format!("{sign}{}.{:04}", magnitude / 10_000, magnitude % 10_000)
        .trim_end_matches('0').trim_end_matches('.').to_owned()
}

pub unsafe extern "win64" fn VarBstrFromCy(
    value: i64, _locale: u32, _flags: u32, output: *mut *mut u16,
) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let units: Vec<_> = currency_text(value).encode_utf16().collect();
    let string = unsafe { SysAllocStringLen(units.as_ptr(), units.len() as u32) };
    unsafe { output.write_unaligned(string) };
    if string.is_null() { 0x8007_000eu32 as i32 } else { 0 }
}

pub extern "win64" fn VarI2FromCy(value: i64, output: *mut i16) -> i32 {
    match coerce_numeric_variant(6, value as u64, 2) {
        Ok(bits) => write_numeric(output, bits as i16),
        Err(error) => error,
    }
}

pub extern "win64" fn VarR4FromCy(value: i64, output: *mut f32) -> i32 {
    match coerce_numeric_variant(6, value as u64, 4) {
        Ok(bits) => write_numeric(output, f32::from_bits(bits as u32)),
        Err(error) => error,
    }
}

pub extern "win64" fn VarCyFromI2(value: i16, output: *mut i64) -> i32 {
    match coerce_numeric_variant(2, value as u64, 6) {
        Ok(bits) => write_numeric(output, bits as i64),
        Err(error) => error,
    }
}

pub extern "win64" fn VarCyFromR4(value: f32, output: *mut i64) -> i32 {
    match coerce_numeric_variant(4, u64::from(value.to_bits()), 6) {
        Ok(bits) => write_numeric(output, bits as i64),
        Err(error) => error,
    }
}

macro_rules! integer_currency_conversions {
    ($(($name:ident, $input:ty, $output:ty, $source:literal, $target:literal)),+ $(,)?) => {
        $(
            pub extern "win64" fn $name(value: $input, output: *mut $output) -> i32 {
                match coerce_numeric_variant($source, value as u64, $target) {
                    Ok(bits) => write_numeric(output, bits as $output),
                    Err(error) => error,
                }
            }
        )+
    };
}

integer_currency_conversions! {
    (VarCyFromUI1, u8, i64, 17, 6),
    (VarUI1FromCy, i64, u8, 6, 17),
    (VarCyFromI1, i8, i64, 16, 6),
    (VarI1FromCy, i64, i8, 6, 16),
    (VarCyFromUI2, u16, i64, 18, 6),
    (VarUI2FromCy, i64, u16, 6, 18),
    (VarCyFromUI4, u32, i64, 19, 6),
    (VarUI4FromCy, i64, u32, 6, 19),
    (VarCyFromI8, i64, i64, 20, 6),
    (VarI8FromCy, i64, i64, 6, 20),
    (VarCyFromUI8, u64, i64, 21, 6),
    (VarUI8FromCy, i64, u64, 6, 21),
}

pub extern "win64" fn VarR8FromDate(value: f64, output: *mut f64) -> i32 {
    write_numeric(output, value)
}

pub extern "win64" fn VarDateFromBool(value: i16, output: *mut f64) -> i32 {
    write_numeric(output, f64::from(value))
}

macro_rules! date_conversions {
    ($(($name:ident, $input:ty)),+ $(,)?) => {
        $(
            pub extern "win64" fn $name(value: $input, output: *mut f64) -> i32 {
                VarDateFromR8(value as f64, output)
            }
        )+
    };
}

date_conversions! {
    (VarDateFromUI1, u8),
    (VarDateFromI2, i16),
    (VarDateFromI4, i32),
    (VarDateFromR4, f32),
    (VarDateFromI1, i8),
    (VarDateFromUI2, u16),
    (VarDateFromUI4, u32),
    (VarDateFromI8, i64),
    (VarDateFromUI8, u64),
}

macro_rules! date_to_scalar {
    ($(($name:ident, $output:ty, $target:literal, $decode:expr)),+ $(,)?) => {
        $(
            pub extern "win64" fn $name(value: f64, output: *mut $output) -> i32 {
                match coerce_numeric_variant(7, value.to_bits(), $target) {
                    Ok(bits) => write_numeric(output, ($decode)(bits)),
                    Err(error) => error,
                }
            }
        )+
    };
}

date_to_scalar! {
    (VarI2FromDate, i16, 2, |bits| bits as i16),
    (VarI4FromDate, i32, 3, |bits| bits as i32),
    (VarR4FromDate, f32, 4, |bits| f32::from_bits(bits as u32)),
    (VarUI1FromDate, u8, 17, |bits| bits as u8),
    (VarI1FromDate, i8, 16, |bits| bits as i8),
    (VarUI2FromDate, u16, 18, |bits| bits as u16),
    (VarUI4FromDate, u32, 19, |bits| bits as u32),
    (VarI8FromDate, i64, 20, |bits| bits as i64),
    (VarUI8FromDate, u64, 21, |bits| bits as u64),
}

pub extern "win64" fn VarDateFromR8(value: f64, output: *mut f64) -> i32 {
    if !value.is_finite() || value <= -657_435.0 || value >= 2_958_466.0 {
        return 0x8002_000au32 as i32;
    }
    write_numeric(output, value)
}

pub extern "win64" fn VarCyFromI4(value: i32, output: *mut i64) -> i32 {
    write_numeric(output, i64::from(value) * 10_000)
}

pub extern "win64" fn VarCyFromR8(value: f64, output: *mut i64) -> i32 {
    match coerce_numeric_variant(5, value.to_bits(), 6) {
        Ok(value) => write_numeric(output, value as i64),
        Err(error) => error,
    }
}

pub extern "win64" fn VarI4FromCy(value: i64, output: *mut i32) -> i32 {
    match coerce_numeric_variant(6, value as u64, 3) {
        Ok(value) => write_numeric(output, value as i32),
        Err(error) => error,
    }
}

pub extern "win64" fn VarR8FromCy(value: i64, output: *mut f64) -> i32 {
    write_numeric(output, value as f64 / 10_000.0)
}

pub unsafe extern "win64" fn VarCyFromStr(
    text: *const u16, _locale: u32, _flags: u32, output: *mut i64,
) -> i32 {
    let Some(text) = (unsafe { mead_rt::wide_to_string(text) }) else {
        return 0x8002_0005u32 as i32;
    };
    match parse_currency(text.trim()) {
        Ok(value) => write_numeric(output, value as i64),
        Err(error) => error,
    }
}

/// Convert the inline payload of a scalar VARIANT to another scalar type.
pub fn coerce_numeric_variant(source: u16, data: u64, target: u16) -> Result<u64, i32> {
    const MISMATCH: i32 = 0x8002_0005u32 as i32;
    const OVERFLOW: i32 = 0x8002_000au32 as i32;
    let integer = match source {
        0 => Some(0), // VT_EMPTY
        2 | 11 => Some(i128::from(data as i16)),
        3 | 22 => Some(i128::from(data as i32)),
        16 => Some(i128::from(data as i8)),
        17 => Some(i128::from(data as u8)),
        18 => Some(i128::from(data as u16)),
        19 | 23 => Some(i128::from(data as u32)),
        20 => Some(i128::from(data as i64)),
        21 => Some(i128::from(data)),
        4..=7 => None,
        _ => return Err(MISMATCH),
    };
    let number = || match integer {
        Some(value) => value as f64,
        None if source == 4 => f64::from(f32::from_bits(data as u32)),
        None if source == 6 => (data as i64) as f64 / 10_000.0,
        None => f64::from_bits(data),
    };
    let (bits, signed) = match target {
        16 => (8, true),
        17 => (8, false),
        2 => (16, true),
        18 => (16, false),
        3 | 22 => (32, true),
        19 | 23 => (32, false),
        20 => (64, true),
        21 => (64, false),
        4 => {
            let value = number();
            if value.abs() > f64::from(f32::MAX) {
                return Err(OVERFLOW);
            }
            return Ok(u64::from((value as f32).to_bits()));
        }
        5 => return Ok(number().to_bits()),
        7 => {
            let mut date = 0.0;
            let value = number();
            let status = if source == 6 {
                VarR8FromDate(value, &mut date)
            } else {
                VarDateFromR8(value, &mut date)
            };
            return if status == 0 { Ok(date.to_bits()) } else { Err(status) };
        }
        6 => {
            let scaled = if let Some(value) = integer {
                value * 10_000
            } else {
                let value = (number() * 10_000.0).round_ties_even();
                if !value.is_finite() {
                    return Err(OVERFLOW);
                }
                value as i128
            };
            return i64::try_from(scaled).map(|value| value as u64).map_err(|_| OVERFLOW);
        }
        11 => return Ok(if number() == 0.0 { 0 } else { 0xffff }),
        _ => return Err(MISMATCH),
    };
    let value = if let Some(integer) = integer {
        integer
    } else if source == 6 {
        let scaled = i128::from(data as i64);
        let integer = scaled / 10_000;
        let remainder = (scaled % 10_000).abs();
        if remainder > 5_000 || (remainder == 5_000 && integer % 2 != 0) {
            integer + scaled.signum()
        } else {
            integer
        }
    } else {
        let rounded = number().round_ties_even();
        if !rounded.is_finite() {
            return Err(OVERFLOW);
        }
        rounded as i128
    };
    let mask = (1i128 << bits) - 1;
    // Automation widens TRUE as -1, including when converting to unsigned.
    if source == 11 && !signed {
        return Ok((value & mask) as u64);
    }
    let (minimum, maximum) = if signed {
        let boundary = 1i128 << (bits - 1);
        (-boundary, boundary - 1)
    } else {
        (0, mask)
    };
    if !(minimum..=maximum).contains(&value) {
        return Err(OVERFLOW);
    }
    Ok((value & mask) as u64)
}

fn parse_currency(text: &str) -> Result<u64, i32> {
    const MISMATCH: i32 = 0x8002_0005u32 as i32;
    const OVERFLOW: i32 = 0x8002_000au32 as i32;
    let negative = text.starts_with('-');
    let text = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => {
            let negative = exponent.starts_with('-');
            let digits = exponent.strip_prefix(['-', '+']).unwrap_or(exponent);
            if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
                return Err(MISMATCH);
            }
            let magnitude = digits.bytes().fold(0i64, |value, digit| {
                value.saturating_mul(10).saturating_add(i64::from(digit - b'0'))
            });
            (mantissa, if negative { -magnitude } else { magnitude })
        }
        None => (text, 0),
    };
    let (whole, decimal) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = || whole.bytes().chain(decimal.bytes());
    if (whole.is_empty() && decimal.is_empty()) || !digits().all(|digit| digit.is_ascii_digit()) {
        return Err(MISMATCH);
    }
    let Some(first) = digits().position(|digit| digit != b'0') else {
        return Ok(0);
    };
    let integral_digits = (whole.len() as i64 - first as i64 + 4).saturating_add(exponent);
    if integral_digits < 0 {
        return Ok(0);
    }
    if integral_digits > 19 {
        return Err(OVERFLOW);
    }
    let mut digits = digits().skip(first).map(|digit| digit - b'0');
    let mut scaled = 0i128;
    for _ in 0..integral_digits {
        scaled = scaled * 10 + i128::from(digits.next().unwrap_or(0));
    }
    if let Some(next) = digits.next() {
        if next > 5 || (next == 5 && (scaled % 2 != 0 || digits.any(|digit| digit != 0))) {
            scaled += 1;
        }
    }
    let scaled = if negative { -scaled } else { scaled };
    i64::try_from(scaled).map(|value| value as u64).map_err(|_| OVERFLOW)
}

/// Coerce a materialized VARIANT payload. BSTR lengths have the same layout
/// in both guest ABIs, so a zero-extended PE32 pointer is sufficient here.
pub unsafe fn coerce_variant_to_scalar(source: u16, data: u64, target: u16) -> Result<u64, i32> {
    if source != 8 {
        return coerce_numeric_variant(source, data, target);
    }
    const MISMATCH: i32 = 0x8002_0005u32 as i32;
    let pointer = data as *const u16;
    if pointer.is_null() {
        return Err(MISMATCH);
    }
    let length = unsafe { SysStringLen(pointer) } as usize;
    let text = String::from_utf16(unsafe { std::slice::from_raw_parts(pointer, length) })
        .map_err(|_| MISMATCH)?;
    let text = text.trim();
    if target == 6 {
        return parse_currency(text);
    }
    if target == 11 {
        if text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("#true#") {
            return Ok(0xffff);
        }
        if text.eq_ignore_ascii_case("false") || text.eq_ignore_ascii_case("#false#") {
            return Ok(0);
        }
    }
    if let Ok(value) = text.parse::<i64>() {
        return coerce_numeric_variant(20, value as u64, target);
    }
    if let Ok(value) = text.parse::<u64>() {
        return coerce_numeric_variant(21, value, target);
    }
    let value = text.parse::<f64>().map_err(|_| MISMATCH)?;
    if !value.is_finite() {
        return Err(MISMATCH);
    }
    coerce_numeric_variant(5, value.to_bits(), target)
}

pub fn scalar_variant_text(kind: u16, data: u64, flags: u16) -> Result<String, i32> {
    Ok(match kind {
        0 => String::new(),
        2 => (data as i16).to_string(),
        3 | 22 => (data as i32).to_string(),
        4 => f32::from_bits(data as u32).to_string(),
        5 => f64::from_bits(data).to_string(),
        6 => currency_text(data as i64),
        11 if flags & 0x12 != 0 => if data as i16 == 0 { "False" } else { "True" }.into(),
        11 => (data as i16).to_string(),
        16 => (data as i8).to_string(),
        17 => (data as u8).to_string(),
        18 => (data as u16).to_string(),
        19 | 23 => (data as u32).to_string(),
        20 => (data as i64).to_string(),
        21 => data.to_string(),
        _ => return Err(0x8002_0005u32 as i32),
    })
}

pub unsafe extern "win64" fn VariantChangeType(
    dest: *mut Variant, source: *const Variant, flags: u16, target: u16,
) -> i32 {
    unsafe { VariantChangeTypeEx(dest, source, 0, flags, target) }
}

pub unsafe extern "win64" fn VariantChangeTypeEx(
    dest: *mut Variant, source: *const Variant, _locale: u32, flags: u16, target: u16,
) -> i32 {
    if dest.is_null() || source.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let input = match unsafe { indirect_automation_variant(source.cast(), size_of::<usize>()) } {
        Ok(input) => input,
        Err(error) => return error,
    };
    let kind = u16::from_le_bytes([input[0], input[1]]);
    if kind == target {
        return unsafe { VariantCopyInd(dest, source) };
    }
    let data = u64::from_le_bytes(input[8..16].try_into().unwrap());
    let value = if target == 8 {
        let text = match scalar_variant_text(kind, data, flags) {
            Ok(text) => text,
            Err(error) => return error,
        };
        let units: Vec<_> = text.encode_utf16().collect();
        let string = unsafe { SysAllocStringLen(units.as_ptr(), units.len() as u32) };
        if string.is_null() {
            return 0x8007_000eu32 as i32;
        }
        string as usize
    } else {
        match unsafe { coerce_variant_to_scalar(kind, data, target) } {
            Ok(value) => value as usize,
            Err(error) => return error,
        }
    };
    let status = unsafe { VariantClear(dest) };
    if status == 0 {
        unsafe { dest.write_unaligned(Variant { kind: target, reserved: [0; 3], value: [value, 0] }) };
    } else if target == 8 {
        unsafe { SysFreeString(value as *mut u16) };
    }
    status
}

/// Resolve the physical index of an Automation argument from a logical position
/// or a named DISPID. Positional arguments appear in reverse order.
pub unsafe fn dispatch_parameter_index(
    position: u32, count: u32, names: *const i32, named_count: u32,
) -> Result<u32, i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if named_count > count || (named_count != 0 && names.is_null()) {
        return Err(INVALID);
    }
    if position < count {
        return Ok(count - position - 1);
    }
    for index in 0..named_count {
        if unsafe { names.add(index as usize).read_unaligned() } as u32 == position {
            return Ok(index);
        }
    }
    Err(0x8002_0004u32 as i32) // DISP_E_PARAMNOTFOUND
}

#[repr(C)]
pub struct DispatchParameters {
    values: *const Variant,
    names: *const i32,
    count: u32,
    named_count: u32,
}

pub unsafe extern "win64" fn DispGetParam(
    parameters: *const DispatchParameters, position: u32, target: u16,
    result: *mut Variant, argument_error: *mut u32,
) -> i32 {
    if parameters.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let parameters = unsafe { parameters.read_unaligned() };
    let index = match unsafe {
        dispatch_parameter_index(position, parameters.count, parameters.names, parameters.named_count)
    } {
        Ok(index) => index,
        Err(error) => return error,
    };
    let status = if parameters.values.is_null() {
        0x8007_0057u32 as i32
    } else {
        unsafe { VariantChangeType(result, parameters.values.add(index as usize), 0, target) }
    };
    if status < 0 && !argument_error.is_null() {
        unsafe { argument_error.write_unaligned(index) };
    }
    status
}

#[test]
fn currency_text_preserves_limits_and_rounds_decimal_ties() {
    assert_eq!(parse_currency("922337203685477.5807"), Ok(i64::MAX as u64));
    assert_eq!(parse_currency("-922337203685477.5808"), Ok(i64::MIN as u64));
    assert_eq!(parse_currency("922337203685477.5808"), Err(0x8002_000au32 as i32));
    assert_eq!(parse_currency("2.12345"), Ok(21_234));
    assert_eq!(parse_currency("2.12345001"), Ok(21_235));
    assert_eq!(parse_currency("-2.12355"), Ok((-21_236i64) as u64));
    assert_eq!(parse_currency("."), Err(0x8002_0005u32 as i32));
    assert_eq!(parse_currency("9.223372036854775807e14"), Ok(i64::MAX as u64));
    assert_eq!(parse_currency("-9223372036854775808E-4"), Ok(i64::MIN as u64));
    assert_eq!(parse_currency("5e-5"), Ok(0));
    assert_eq!(parse_currency("15e-5"), Ok(2));
    assert_eq!(parse_currency("1e-999999999999999999999"), Ok(0));
    assert_eq!(parse_currency("1e+999999999999999999999"), Err(0x8002_000au32 as i32));
    assert_eq!(parse_currency("1e+"), Err(0x8002_0005u32 as i32));
}
