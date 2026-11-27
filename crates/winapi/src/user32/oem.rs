//! ANSI and OEM character conversions using the guest's code pages.

use crate::kernel32::{GetACP, GetOEMCP, decode_code_page, encode_code_page};

unsafe fn convert_ansi(input: *const u8, output: *mut u8, count: usize, from: u32, to: u32) -> i32 {
    if input.is_null() || output.is_null() {
        return 0;
    }
    if from == to {
        unsafe { std::ptr::copy(input, output, count) };
    } else {
        let bytes = unsafe { std::slice::from_raw_parts(input, count) };
        let text = decode_code_page(bytes, from).0;
        let encoded = encode_code_page(&text, to, b'?').0;
        unsafe { std::ptr::copy_nonoverlapping(encoded.as_ptr(), output, encoded.len()) };
    }
    1
}

unsafe fn narrow_length(input: *const u8) -> usize {
    unsafe {
        std::ffi::CStr::from_ptr(input.cast())
            .to_bytes_with_nul()
            .len()
    }
}

pub unsafe extern "win64" fn CharToOemBuffA(input: *const u8, output: *mut u8, count: u32) -> i32 {
    unsafe { convert_ansi(input, output, count as usize, GetACP(), GetOEMCP()) }
}

pub unsafe extern "win64" fn OemToCharBuffA(input: *const u8, output: *mut u8, count: u32) -> i32 {
    unsafe { convert_ansi(input, output, count as usize, GetOEMCP(), GetACP()) }
}

pub unsafe extern "win64" fn CharToOemA(input: *const u8, output: *mut u8) -> i32 {
    if input.is_null() || output.is_null() {
        return 0;
    }
    unsafe { convert_ansi(input, output, narrow_length(input), GetACP(), GetOEMCP()) }
}

pub unsafe extern "win64" fn OemToCharA(input: *const u8, output: *mut u8) -> i32 {
    if input.is_null() || output.is_null() {
        return 0;
    }
    unsafe { convert_ansi(input, output, narrow_length(input), GetOEMCP(), GetACP()) }
}

unsafe fn encode_wide(input: *const u16, output: *mut u8, count: usize) -> i32 {
    if input.is_null() || output.is_null() || input.cast::<u8>() == output.cast_const() {
        return 0;
    }
    let units: Vec<_> = (0..count)
        .map(|index| unsafe { input.add(index).read_unaligned() })
        .collect();
    let bytes = encode_code_page(&String::from_utf16_lossy(&units), GetOEMCP(), b'_').0;
    if bytes.len() > count.saturating_mul(2) {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    1
}

unsafe fn decode_wide(input: *const u8, output: *mut u16, count: usize) -> i32 {
    if input.is_null() || output.is_null() || input == output.cast::<u8>().cast_const() {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(input, count) };
    let units: Vec<_> = decode_code_page(bytes, GetOEMCP())
        .0
        .encode_utf16()
        .collect();
    for (index, unit) in units.into_iter().enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    1
}

pub unsafe extern "win64" fn CharToOemBuffW(input: *const u16, output: *mut u8, count: u32) -> i32 {
    unsafe { encode_wide(input, output, count as usize) }
}

pub unsafe extern "win64" fn OemToCharBuffW(input: *const u8, output: *mut u16, count: u32) -> i32 {
    unsafe { decode_wide(input, output, count as usize) }
}

pub unsafe extern "win64" fn CharToOemW(input: *const u16, output: *mut u8) -> i32 {
    if input.is_null() || output.is_null() {
        return 0;
    }
    unsafe { encode_wide(input, output, crate::kernel32::lstrlenW(input) as usize + 1) }
}

pub unsafe extern "win64" fn OemToCharW(input: *const u8, output: *mut u16) -> i32 {
    if input.is_null() || output.is_null() {
        return 0;
    }
    unsafe { decode_wide(input, output, narrow_length(input)) }
}

#[test]
fn oem_conversions_preserve_terminators_and_support_in_place_ansi() {
    let wide = [0x00e9, 0];
    let mut bytes = [0xcc; 4];
    let mut round_trip = [0xffff; 3];
    unsafe {
        assert_eq!(CharToOemW(wide.as_ptr(), bytes.as_mut_ptr()), 1);
        assert_eq!(bytes, [0xc3, 0xa9, 0, 0xcc]);
        assert_eq!(OemToCharW(bytes.as_ptr(), round_trip.as_mut_ptr()), 1);
        assert_eq!(round_trip, [0x00e9, 0, 0xffff]);
        let pointer = bytes.as_mut_ptr();
        assert_eq!(OemToCharBuffA(pointer, pointer, 3), 1);
        assert_eq!(bytes, [0xc3, 0xa9, 0, 0xcc]);
    }
}
