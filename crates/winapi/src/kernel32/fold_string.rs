//! Win32 text folding and normalization.

const COMPATIBILITY: u32 = 0x10;
const COMPOSE: u32 = 0x20;
const DECOMPOSE: u32 = 0x40;
const DIGITS: u32 = 0x80;
const LIGATURES: u32 = 0x2000;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "FoldStringA"]
    fn host_fold_a(flags: u32, src: *const u8, len: i32, dst: *mut u8, capacity: i32) -> i32;
    #[link_name = "FoldStringW"]
    fn host_fold_w(flags: u32, src: *const u16, len: i32, dst: *mut u16, capacity: i32) -> i32;
}

#[cfg(not(windows))]
fn normalize(input: Vec<u16>, flags: u32) -> Result<Vec<u16>, u32> {
    let symbol = match (
        flags & COMPATIBILITY != 0,
        flags & DECOMPOSE != 0,
        flags & COMPOSE != 0,
    ) {
        (true, true, _) => "unorm2_getNFKDInstance",
        (true, false, _) => "unorm2_getNFKCInstance",
        (false, true, _) => "unorm2_getNFDInstance",
        (false, false, true) => "unorm2_getNFCInstance",
        _ => return Ok(input),
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = symbol;
        Err(50)
    }
    #[cfg(target_os = "linux")]
    {
        type Instance = unsafe extern "C" fn(*mut i32) -> usize;
        type Normalize =
            unsafe extern "C" fn(usize, *const u16, i32, *mut u16, i32, *mut i32) -> i32;
        let get: Instance =
            unsafe { std::mem::transmute(super::unicode_character_symbol(symbol).ok_or(50u32)?) };
        let apply: Normalize = unsafe {
            std::mem::transmute(super::unicode_character_symbol("unorm2_normalize").ok_or(50u32)?)
        };
        let length = i32::try_from(input.len()).map_err(|_| 87u32)?;
        let mut status = 0;
        let instance = unsafe { get(&mut status) };
        if status > 0 || instance == 0 {
            return Err(13);
        }
        let required = unsafe {
            apply(
                instance,
                input.as_ptr(),
                length,
                std::ptr::null_mut(),
                0,
                &mut status,
            )
        };
        if status > 0 && status != 15 || required < 0 {
            return Err(13);
        }
        let mut output = vec![0; required as usize];
        status = 0;
        let written = unsafe {
            apply(
                instance,
                input.as_ptr(),
                length,
                output.as_mut_ptr(),
                required,
                &mut status,
            )
        };
        if status > 0 || written < 0 {
            return Err(13);
        }
        output.truncate(written as usize);
        Ok(output)
    }
}

#[cfg(not(windows))]
fn folded(input: &[u16], flags: u32) -> Result<Vec<u16>, u32> {
    if flags == 0
        || flags & !(COMPATIBILITY | COMPOSE | DECOMPOSE | DIGITS | LIGATURES) != 0
        || flags & (COMPOSE | DECOMPOSE) == (COMPOSE | DECOMPOSE)
        || flags & LIGATURES != 0 && flags & (COMPOSE | DECOMPOSE) != 0
    {
        return Err(1004);
    }
    if flags & (DIGITS | LIGATURES) == 0 {
        return normalize(input.to_vec(), flags);
    }
    #[cfg(target_os = "linux")]
    let digit = if flags & DIGITS != 0 {
        type Digit = unsafe extern "C" fn(i32) -> i32;
        Some(unsafe {
            std::mem::transmute::<usize, Digit>(
                super::unicode_character_symbol("u_charDigitValue").ok_or(50u32)?,
            )
        })
    } else {
        None
    };
    let mut output = Vec::with_capacity(input.len());
    for scalar in char::decode_utf16(input.iter().copied()) {
        let ch = match scalar {
            Ok(ch) => ch,
            Err(error) => {
                output.push(error.unpaired_surrogate());
                continue;
            }
        };
        #[cfg(target_os = "linux")]
        if let Some(digit) = digit {
            let value = unsafe { digit(ch as i32) };
            if (0..=9).contains(&value) {
                output.push(u16::from(b'0') + value as u16);
                continue;
            }
        }
        if flags & LIGATURES != 0 {
            let expansion = match ch {
                'Æ' => "AE",
                'æ' => "ae",
                'Œ' => "OE",
                'œ' => "oe",
                'ß' => "ss",
                'ẞ' => "SS",
                'Ĳ' => "IJ",
                'ĳ' => "ij",
                'ﬀ' => "ff",
                'ﬁ' => "fi",
                'ﬂ' => "fl",
                'ﬃ' => "ffi",
                'ﬄ' => "ffl",
                'ﬅ' | 'ﬆ' => "st",
                _ => "",
            };
            if !expansion.is_empty() {
                output.extend(expansion.encode_utf16());
                continue;
            }
        }
        output.extend_from_slice(ch.encode_utf16(&mut [0; 2]));
    }
    normalize(output, flags)
}

#[cfg(not(windows))]
unsafe fn fold<T: Copy>(
    source: *const T,
    source_len: i32,
    destination: *mut T,
    capacity: i32,
    read: impl FnOnce(usize) -> Vec<T>,
    transform: impl FnOnce(&[T]) -> Result<Vec<T>, u32>,
) -> i32 {
    if source.is_null()
        || source_len == 0
        || capacity < 0
        || (capacity != 0 && (destination.is_null() || source == destination.cast_const()))
    {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let source = read(source_len.max(0) as usize);
    match transform(&source) {
        Ok(output) => {
            let Ok(length) = i32::try_from(output.len()) else {
                mead_rt::set_guest_last_error(87);
                return 0;
            };
            if capacity != 0 {
                if capacity < length {
                    mead_rt::set_guest_last_error(122);
                    return 0;
                }
                for (index, unit) in output.into_iter().enumerate() {
                    unsafe { destination.add(index).write_unaligned(unit) };
                }
            }
            length
        }
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn FoldStringW(
    flags: u32,
    src: *const u16,
    len: i32,
    dst: *mut u16,
    capacity: i32,
) -> i32 {
    #[cfg(windows)]
    return unsafe { host_fold_w(flags, src, len, dst, capacity) };
    #[cfg(not(windows))]
    unsafe {
        fold(
            src,
            len,
            dst,
            capacity,
            |count| {
                let count = if len < 0 {
                    super::lstrlenW(src) as usize + 1
                } else {
                    count
                };
                (0..count)
                    .map(|index| src.add(index).read_unaligned())
                    .collect()
            },
            |input| folded(input, flags),
        )
    }
}

pub unsafe extern "win64" fn FoldStringA(
    flags: u32,
    src: *const u8,
    len: i32,
    dst: *mut u8,
    capacity: i32,
) -> i32 {
    #[cfg(windows)]
    return unsafe { host_fold_a(flags, src, len, dst, capacity) };
    #[cfg(not(windows))]
    unsafe {
        fold(
            src,
            len,
            dst,
            capacity,
            |count| {
                if len < 0 {
                    std::ffi::CStr::from_ptr(src.cast())
                        .to_bytes_with_nul()
                        .to_vec()
                } else {
                    std::slice::from_raw_parts(src, count).to_vec()
                }
            },
            |input| {
                let page = super::GetACP();
                let text = super::decode_code_page(input, page).0;
                let units: Vec<_> = text.encode_utf16().collect();
                let mapped = String::from_utf16_lossy(&folded(&units, flags)?);
                Ok(super::encode_code_page(&mapped, page, b'?').0)
            },
        )
    }
}

#[cfg(windows)]
#[link(name = "normaliz")]
unsafe extern "system" {
    #[link_name = "NormalizeString"]
    fn host_normalize(form: u32, src: *const u16, len: i32, dst: *mut u16, capacity: i32) -> i32;
    #[link_name = "IsNormalizedString"]
    fn host_is_normalized(form: u32, src: *const u16, len: i32) -> i32;
}

#[cfg(not(windows))]
unsafe fn normalization_input(
    form: u32,
    src: *const u16,
    len: i32,
) -> Result<(Vec<u16>, u32), (u32, i32)> {
    if src.is_null() || len < -1 {
        return Err((87, 0));
    }
    let flags = match form {
        1 => COMPOSE,
        2 => DECOMPOSE,
        5 => COMPATIBILITY | COMPOSE,
        6 => COMPATIBILITY | DECOMPOSE,
        _ => return Err((87, 0)),
    };
    let count = if len == -1 {
        (unsafe { super::lstrlenW(src) }) as usize + 1
    } else {
        len as usize
    };
    let input: Vec<_> = (0..count)
        .map(|index| unsafe { src.add(index).read_unaligned() })
        .collect();
    let mut index = 0;
    for scalar in char::decode_utf16(input.iter().copied()) {
        match scalar {
            Ok(scalar) => index += scalar.len_utf16() as i32,
            Err(_) => return Err((1113, -index)),
        }
    }
    Ok((input, flags))
}

pub unsafe extern "win64" fn NormalizeString(
    form: u32,
    src: *const u16,
    len: i32,
    dst: *mut u16,
    capacity: i32,
) -> i32 {
    #[cfg(windows)]
    return unsafe { host_normalize(form, src, len, dst, capacity) };
    #[cfg(not(windows))]
    {
        if capacity < 0 || (capacity != 0 && dst.is_null()) {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let (input, flags) = match unsafe { normalization_input(form, src, len) } {
            Ok(input) => input,
            Err((error, result)) => {
                mead_rt::set_guest_last_error(error);
                return result;
            }
        };
        let output = match normalize(input, flags) {
            Ok(output) => output,
            Err(error) => {
                mead_rt::set_guest_last_error(error);
                return 0;
            }
        };
        let Ok(required) = i32::try_from(output.len()) else {
            mead_rt::set_guest_last_error(8);
            return 0;
        };
        if capacity == 0 {
            return required;
        }
        if capacity < required {
            mead_rt::set_guest_last_error(122);
            return -required;
        }
        for (index, unit) in output.into_iter().enumerate() {
            unsafe { dst.add(index).write_unaligned(unit) };
        }
        required
    }
}

pub unsafe extern "win64" fn IsNormalizedString(form: u32, src: *const u16, len: i32) -> i32 {
    #[cfg(windows)]
    return unsafe { host_is_normalized(form, src, len) };
    #[cfg(not(windows))]
    {
        let (input, flags) = match unsafe { normalization_input(form, src, len) } {
            Ok(input) => input,
            Err((error, _)) => {
                mead_rt::set_guest_last_error(error);
                return 0;
            }
        };
        match normalize(input.clone(), flags) {
            Ok(output) => i32::from(output == input),
            Err(error) => {
                mead_rt::set_guest_last_error(error);
                0
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn normalize_string_reports_short_buffers_and_invalid_surrogates() {
    let source = [0x0065, 0x0301, 0];
    let mut output = [0u16; 3];
    unsafe {
        assert_eq!(IsNormalizedString(1, source.as_ptr(), -1), 0);
        assert_eq!(IsNormalizedString(2, source.as_ptr(), -1), 1);
        assert_eq!(
            NormalizeString(1, source.as_ptr(), -1, std::ptr::null_mut(), 0),
            2
        );
        assert_eq!(
            NormalizeString(1, source.as_ptr(), -1, output.as_mut_ptr(), 1),
            -2
        );
        assert_eq!(mead_rt::guest_last_error(), 122);
        assert_eq!(
            NormalizeString(1, source.as_ptr(), -1, output.as_mut_ptr(), 3),
            2
        );
        assert_eq!(&output[..2], &[0x00e9, 0]);
        let invalid = [0x0065, 0xd800, 0];
        assert_eq!(
            NormalizeString(1, invalid.as_ptr(), -1, output.as_mut_ptr(), 3),
            -1
        );
        assert_eq!(mead_rt::guest_last_error(), 1113);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn fold_string_normalizes_and_preserves_the_terminator() {
    let source = [0x00e9, 0];
    let mut output = [0u16; 4];
    unsafe {
        assert_eq!(
            FoldStringW(DECOMPOSE, source.as_ptr(), -1, std::ptr::null_mut(), 0),
            3
        );
        assert_eq!(
            FoldStringW(DECOMPOSE, source.as_ptr(), -1, output.as_mut_ptr(), 2),
            0
        );
        assert_eq!(
            FoldStringW(DECOMPOSE, source.as_ptr(), -1, output.as_mut_ptr(), 4),
            3
        );
        assert_eq!(&output[..3], &[u16::from(b'e'), 0x0301, 0]);
        assert_eq!(
            folded(&[0x0661, 0x00e6], DIGITS | LIGATURES).unwrap(),
            [49, 97, 101]
        );
    }
}
