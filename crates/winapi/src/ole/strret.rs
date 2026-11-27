const FAIL: i32 = 0x8000_4005u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007_000eu32 as i32;

enum Source {
    Wide(usize),
    Ansi(Vec<u8>),
}

unsafe fn source(value: *const u8, pidl: *const u8, pe32: bool) -> Option<Source> {
    if value.is_null() {
        return None;
    }
    let kind = unsafe { value.cast::<u32>().read_unaligned() };
    let data = unsafe { value.add(if pe32 { 4 } else { 8 }) };
    if kind == 0 {
        let pointer = if pe32 {
            unsafe { data.cast::<u32>().read_unaligned() as usize }
        } else {
            unsafe { data.cast::<usize>().read_unaligned() }
        };
        return (pointer != 0).then_some(Source::Wide(pointer));
    }
    let bytes = match kind {
        1 if !pidl.is_null() => {
            let offset = unsafe { data.cast::<u32>().read_unaligned() } as usize;
            let size = unsafe { pidl.cast::<u16>().read_unaligned() } as usize;
            if offset >= size {
                return None;
            }
            unsafe { std::slice::from_raw_parts(pidl.add(offset), size - offset) }
        }
        2 => unsafe { std::slice::from_raw_parts(data, 260) },
        _ => return None,
    };
    let end = bytes.iter().position(|&byte| byte == 0)?;
    Some(Source::Ansi(bytes[..=end].to_vec()))
}

/// Decode a guest STRRET and return its UTF-16 value and any owned WSTR pointer.
///
/// # Safety
///
/// Inputs must point to complete guest structures of the selected ABI.
pub unsafe fn decode(value: *const u8, pidl: *const u8, pe32: bool) -> Option<(Vec<u16>, usize)> {
    match unsafe { source(value, pidl, pe32) }? {
        Source::Wide(pointer) => {
            let units = unsafe { crate::storage::shell_string_units(pointer as *const u8, true) }?;
            Some((units, pointer))
        }
        Source::Ansi(bytes) => {
            let units = unsafe { crate::storage::shell_string_units(bytes.as_ptr(), false) }?;
            Some((units, 0))
        }
    }
}

/// Decode a guest STRRET into the active ANSI code page, preserving existing
/// ANSI bytes and returning any owned WSTR pointer.
///
/// # Safety
///
/// Inputs must point to complete guest structures of the selected ABI.
pub unsafe fn decode_ansi(
    value: *const u8,
    pidl: *const u8,
    pe32: bool,
) -> Option<(Vec<u8>, usize)> {
    use crate::kernel32::WideCharToMultiByte;
    match unsafe { source(value, pidl, pe32) }? {
        Source::Ansi(bytes) => Some((bytes, 0)),
        Source::Wide(pointer) => {
            let wide = pointer as *const u16;
            let count = unsafe {
                WideCharToMultiByte(
                    0,
                    0,
                    wide,
                    -1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                )
            };
            let mut bytes = vec![0; count as usize];
            if count != 0 {
                let written = unsafe {
                    WideCharToMultiByte(
                        0,
                        0,
                        wide,
                        -1,
                        bytes.as_mut_ptr(),
                        count,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                    )
                };
                if written != count {
                    bytes.clear();
                }
            }
            Some((bytes, pointer))
        }
    }
}

/// Write ANSI bytes and a terminator into a guest buffer.
///
/// # Safety
///
/// Output must point to `capacity` writable bytes.
pub unsafe fn write_ansi_buffer(bytes: &[u8], out: *mut u8, capacity: u32, from_wide: bool) -> i32 {
    if capacity == 0 || bytes.is_empty() {
        return FAIL;
    }
    let capacity = capacity as usize;
    if from_wide && bytes.len() > capacity {
        unsafe { out.write(0) };
        return 0x8007_007au32 as i32;
    }
    let count = (bytes.len() - 1).min(capacity - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, count);
        out.add(count).write(0);
    }
    0
}

unsafe fn take_ansi(value: *const u8, pidl: *const u8) -> Option<(Vec<u8>, bool)> {
    let (bytes, owned) = unsafe { decode_ansi(value, pidl, false) }?;
    if owned != 0 {
        super::CoTaskMemFree(owned as *mut u8);
    }
    if bytes.is_empty() {
        None
    } else {
        Some((bytes, owned != 0))
    }
}

pub unsafe extern "win64" fn StrRetToBufA(
    value: *const u8,
    pidl: *const u8,
    out: *mut u8,
    capacity: u32,
) -> i32 {
    if out.is_null() || capacity == 0 {
        return FAIL;
    }
    unsafe { out.write(0) };
    let Some((bytes, from_wide)) = (unsafe { take_ansi(value, pidl) }) else {
        return FAIL;
    };
    unsafe { write_ansi_buffer(&bytes, out, capacity, from_wide) }
}

pub unsafe extern "win64" fn StrRetToStrA(
    value: *const u8,
    pidl: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return FAIL;
    }
    unsafe { out.write_unaligned(0) };
    let Some((bytes, _)) = (unsafe { take_ansi(value, pidl) }) else {
        return FAIL;
    };
    let address = super::CoTaskMemAlloc(bytes.len());
    if address == 0 {
        return OUT_OF_MEMORY;
    }
    unsafe {
        (address as *mut u8).copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        out.write_unaligned(address);
    }
    0
}

/// Copy a decoded STRRET into a caller-supplied wide buffer.
///
/// # Safety
///
/// The output must be writable for `capacity` UTF-16 units.
pub unsafe fn write_buffer(units: &[u16], output: *mut u16, capacity: u32, from_wide: bool) -> i32 {
    let capacity = capacity as usize;
    if units.len() > capacity && from_wide {
        unsafe {
            output.write_unaligned(0);
            output.add(capacity - 1).write_unaligned(0);
        }
        return 0x8007_007au32 as i32;
    }
    let count = (units.len() - 1).min(capacity - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), output, count);
        output.add(count).write_unaligned(0);
    }
    0
}

unsafe fn take(value: *const u8, pidl: *const u8) -> Option<(Vec<u16>, bool)> {
    let (units, owned) = unsafe { decode(value, pidl, false) }?;
    if owned != 0 {
        super::CoTaskMemFree(owned as *mut u8);
    }
    Some((units, owned != 0))
}

pub unsafe extern "win64" fn StrRetToBufW(
    value: *const u8,
    pidl: *const u8,
    out: *mut u16,
    capacity: u32,
) -> i32 {
    if out.is_null() || capacity == 0 {
        return FAIL;
    }
    unsafe { out.write_unaligned(0) };
    let Some((units, from_wide)) = (unsafe { take(value, pidl) }) else {
        return FAIL;
    };
    unsafe { write_buffer(&units, out, capacity, from_wide) }
}

unsafe fn allocate(value: *const u8, pidl: *const u8, out: *mut usize, bstr: bool) -> i32 {
    if out.is_null() {
        return FAIL;
    }
    unsafe { out.write_unaligned(0) };
    let Some((units, _)) = (unsafe { take(value, pidl) }) else {
        return FAIL;
    };
    let address = if bstr {
        unsafe {
            super::automation::SysAllocStringLen(units.as_ptr(), units.len() as u32 - 1) as usize
        }
    } else {
        let address = super::CoTaskMemAlloc(units.len() * 2);
        if address != 0 {
            unsafe { (address as *mut u16).copy_from_nonoverlapping(units.as_ptr(), units.len()) };
        }
        address
    };
    unsafe { out.write_unaligned(address) };
    if address == 0 { OUT_OF_MEMORY } else { 0 }
}

pub unsafe extern "win64" fn StrRetToStrW(
    value: *const u8,
    pidl: *const u8,
    out: *mut usize,
) -> i32 {
    unsafe { allocate(value, pidl, out, false) }
}

pub unsafe extern "win64" fn StrRetToBSTR(
    value: *const u8,
    pidl: *const u8,
    out: *mut usize,
) -> i32 {
    unsafe { allocate(value, pidl, out, true) }
}

#[test]
fn strret_decodes_pidl_offsets_and_consumes_wide_storage() {
    let mut value = [0u64; 34];
    let pidl = [6u8, 0, b'a', b'b', 0, 0, 0, 0];
    let mut buffer = [0; 4];
    unsafe {
        value.as_mut_ptr().cast::<u32>().write(1);
        value[1] = 2;
        assert_eq!(
            StrRetToBufW(value.as_ptr().cast(), pidl.as_ptr(), buffer.as_mut_ptr(), 4),
            0
        );
        assert_eq!(buffer, [97, 98, 0, 0]);

        let source = super::CoTaskMemAlloc(6) as *mut [u16; 3];
        source.write([97, 98, 0]);
        value[0] = 0;
        value[1] = source as u64;
        let mut output = 0;
        assert_eq!(
            StrRetToBSTR(value.as_ptr().cast(), std::ptr::null(), &mut output),
            0
        );
        assert_eq!((output as *const [u16; 3]).read_unaligned(), [97, 98, 0]);
        assert!(mead_rt::arena().tracked_size(source as usize).is_none());
        super::automation::SysFreeString(output as *mut u16);
    }
}

#[test]
fn strret_ansi_preserves_inline_bytes_with_a_short_buffer() {
    let mut value = [0u64; 34];
    let mut out = [0u8; 3];
    unsafe {
        value.as_mut_ptr().cast::<u32>().write(2);
        let bytes = [0xff, 0xfe, b'x', 0];
        value
            .as_mut_ptr()
            .cast::<u8>()
            .add(8)
            .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        assert_eq!(
            StrRetToBufA(value.as_ptr().cast(), std::ptr::null(), out.as_mut_ptr(), 3),
            0
        );
        assert_eq!(out, [0xff, 0xfe, 0]);
    }
}
