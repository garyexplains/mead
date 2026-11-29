//! ntdll file-I/O surface.
//!
//! Native Windows Rust standard library opens the console through
//! `NtCreateNamedPipeFile` / `NtOpenFile` and then uses `NtReadFile` /
//! `NtWriteFile` for I/O. Mead models those handles directly on host file
//! descriptors, so the guest's stdio works unchanged.
//!
//! Argument layouts follow the real x64 NT API: nine arguments
//! `(Handle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length,
//! ByteOffset, Key)` for reads and writes — the first four in registers, the
//! rest homed on the stack by the Win64 caller.

use std::io::{Read, Write};

use mead_rt as rt;

/// NTSTATUS: zero means success.
pub type NtStatus = i32;

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlGetDeviceFamilyInfoEnum(
    version: *mut u64, family: *mut u32, form: *mut u32,
) {
    if !version.is_null() {
        let winver = u64::from(crate::kernel32::GetVersion());
        let packed = ((winver & 0xff) << 48) | (((winver >> 8) & 0xff) << 32)
            | ((winver >> 16) << 16);
        unsafe { version.write_unaligned(packed) };
    }
    if !family.is_null() {
        unsafe { family.write_unaligned(3) }; // DEVICEFAMILYINFOENUM_DESKTOP
    }
    if !form.is_null() {
        unsafe { form.write_unaligned(3) }; // DEVICEFAMILYDEVICEFORM_DESKTOP
    }
}

pub(crate) const GUEST_PRODUCT_TYPE: u8 = 1; // VER_NT_WORKSTATION

pub unsafe extern "win64" fn RtlGetNtProductType(product_type: *mut u32) -> u8 {
    if !product_type.is_null() {
        unsafe { product_type.write_unaligned(u32::from(GUEST_PRODUCT_TYPE)) };
    }
    1
}

pub unsafe extern "win64" fn RtlGetProductInfo(
    major: u32, minor: u32, _sp_major: u32, _sp_minor: u32, product: *mut u32,
) -> u8 {
    if product.is_null() {
        return 0;
    }
    let edition = match (major, minor) {
        (0..=5, _) => 0, // PRODUCT_UNDEFINED
        (6, 0) => 6,     // PRODUCT_BUSINESS
        _ => 0x30,      // PRODUCT_PROFESSIONAL
    };
    unsafe { product.write_unaligned(edition) };
    u8::from(edition != 0)
}

#[test]
fn rtl_product_queries_report_the_workstation_and_compatible_editions() {
    let mut product = u32::MAX;
    unsafe {
        assert_eq!(RtlGetNtProductType(&mut product), 1);
        assert_eq!(product, 1);
        assert_eq!(RtlGetProductInfo(5, 1, 0, 0, &mut product), 0);
        assert_eq!(product, 0);
        assert_eq!(RtlGetProductInfo(6, 0, 0, 0, &mut product), 1);
        assert_eq!(product, 6);
        assert_eq!(RtlGetProductInfo(10, 0, 0, 0, &mut product), 1);
        assert_eq!(product, 0x30);
    }
}

pub unsafe extern "win64" fn RtlGetVersion(info: *mut u8) -> NtStatus {
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let size = unsafe { info.cast::<u32>().read_unaligned() };
    if !matches!(size, 276 | 284) {
        return STATUS_INVALID_PARAMETER;
    }
    let previous = rt::guest_last_error();
    let result = crate::kernel32::GetVersionExW(info);
    rt::set_guest_last_error(previous);
    if result != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// `STATUS_SUCCESS`
pub const STATUS_SUCCESS: NtStatus = 0;
/// `STATUS_UNSUCCESSFUL`
pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001u32 as i32;
/// `STATUS_OBJECT_NAME_NOT_FOUND`
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034u32 as i32;
/// `STATUS_ACCESS_DENIED`
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0005u32 as i32;
/// `STATUS_INVALID_PARAMETER`
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000Du32 as i32;

/// Guest file handle for the host's standard input.
pub const HANDLE_STDIN: usize = 0x1_0001;
/// Guest file handle for the host's standard output.
pub const HANDLE_STDOUT: usize = 0x1_0002;
/// Guest file handle for the host's standard error.
pub const HANDLE_STDERR: usize = 0x1_0003;

/// Map a guest console handle to a host file descriptor.
fn host_fd(handle: usize) -> Option<i32> {
    match handle {
        HANDLE_STDIN => Some(0),
        HANDLE_STDOUT => Some(1),
        HANDLE_STDERR => Some(2),
        _ => None,
    }
}

/// Initialize a borrowed ANSI_STRING descriptor in the caller's ABI layout.
pub unsafe fn init_ansi_string(
    output: *mut u8, source: *const u8, strict: bool, x86: bool,
) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let lengths = if source.is_null() {
        [0, 0]
    } else {
        const LIMIT: usize = u16::MAX as usize - 1;
        let length = match (0..=LIMIT).find(|&index| unsafe { source.add(index).read() } == 0) {
            Some(length) => length,
            None if !strict => LIMIT,
            None => return 0xc000_0106u32 as i32, // STATUS_NAME_TOO_LONG
        };
        [length as u16, (length + 1) as u16]
    };
    unsafe {
        output.cast::<[u16; 2]>().write_unaligned(lengths);
        if x86 {
            output.add(4).cast::<u32>().write_unaligned(source as u32);
        } else {
            output.add(8).cast::<*const u8>().write_unaligned(source);
        }
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitAnsiString(output: *mut u8, source: *const u8) {
    unsafe { init_ansi_string(output, source, false, false) };
}

pub unsafe extern "win64" fn RtlInitAnsiStringEx(output: *mut u8, source: *const u8) -> NtStatus {
    unsafe { init_ansi_string(output, source, true, false) }
}

unsafe fn ansi_buffer(header: *const u8, x86: bool) -> *mut u8 {
    if x86 {
        unsafe { header.add(4).cast::<u32>().read_unaligned() as *mut u8 }
    } else {
        unsafe { header.add(8).cast::<*mut u8>().read_unaligned() }
    }
}

// Both guest code pages are UTF-8. These counts exclude any terminator.
unsafe fn utf16_byte_size(source: *const u8, bytes: usize) -> u32 {
    if bytes == 0 {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(source, bytes) };
    (String::from_utf8_lossy(bytes).encode_utf16().count() as u32).wrapping_mul(2)
}

unsafe fn utf16_characters(
    source: *const u16, units: usize, upper: bool,
) -> impl Iterator<Item = Result<char, std::char::DecodeUtf16Error>> {
    char::decode_utf16((0..units).map(move |index| {
        let unit = unsafe { source.add(index).read_unaligned() };
        if upper { RtlUpcaseUnicodeChar(unit) } else { unit }
    }))
}

unsafe fn utf8_byte_size(source: *const u16, units: usize, upper: bool) -> u32 {
    unsafe { utf16_characters(source, units, upper) }
        .map(|value| value.unwrap_or(char::REPLACEMENT_CHARACTER).len_utf8() as u32)
        .fold(0, u32::wrapping_add)
}

pub unsafe fn equal_oem_names(left: *const u8, right: *const u8, x86: bool) -> bool {
    if left.is_null() || right.is_null() {
        return false;
    }
    let (left, left_len) = unsafe { counted_unicode_string(left, x86) };
    let (right, right_len) = unsafe { counted_unicode_string(right, x86) };
    if (left.is_null() && left_len != 0) || (right.is_null() && right_len != 0) {
        return false;
    }
    let left = unsafe { utf16_characters(left, left_len, true) };
    let right = unsafe { utf16_characters(right, right_len, true) };
    // Equality of decoded characters is equivalent to equality after UTF-8 OEM encoding.
    left.map(|value| value.unwrap_or(char::REPLACEMENT_CHARACTER))
        .eq(right.map(|value| value.unwrap_or(char::REPLACEMENT_CHARACTER)))
}

pub unsafe extern "win64" fn RtlEqualComputerName(left: *const u8, right: *const u8) -> u8 {
    u8::from(unsafe { equal_oem_names(left, right, false) })
}

/// Decode one character from the guest ANSI code page and report bytes consumed.
pub unsafe fn ansi_char_to_unicode(source: *const u8) -> (u16, usize) {
    let first = unsafe { source.read() };
    let width = match first {
        0..=0x7f => return (u16::from(first), 1),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return (0xfffd, 1),
    };
    let mut bytes = [0; 4];
    bytes[0] = first;
    for index in 1..width {
        bytes[index] = unsafe { source.add(index).read() };
        match std::str::from_utf8(&bytes[..=index]) {
            Ok(text) => return (text.chars().next().unwrap() as u16, width),
            Err(error) => {
                if let Some(consumed) = error.error_len() {
                    return (0xfffd, consumed);
                }
            }
        }
    }
    (0xfffd, width)
}

pub unsafe extern "win64" fn RtlAnsiCharToUnicodeChar(cursor: *mut *const u8) -> u16 {
    let source = unsafe { cursor.read_unaligned() };
    let (character, consumed) = unsafe { ansi_char_to_unicode(source) };
    unsafe { cursor.write_unaligned(source.add(consumed)) };
    character
}

pub unsafe extern "win64" fn RtlIsTextUnicode(buffer: *const u8, size: i32, flags: *mut i32) -> u8 {
    unsafe { crate::kernel32::IsTextUnicode(buffer, size, flags) as u8 }
}

pub unsafe fn ansi_string_to_unicode_size(header: *const u8, x86: bool) -> u32 {
    let length = unsafe { header.cast::<u16>().read_unaligned() };
    unsafe { utf16_byte_size(ansi_buffer(header, x86), usize::from(length)) + 2 }
}

pub unsafe fn unicode_string_to_ansi_size(header: *const u8, x86: bool) -> u32 {
    let (source, length) = unsafe { counted_unicode_string(header, x86) };
    unsafe { utf8_byte_size(source, length, false) + 1 }
}

pub unsafe extern "win64" fn RtlAnsiStringToUnicodeSize(header: *const u8) -> u32 {
    unsafe { ansi_string_to_unicode_size(header, false) }
}

pub unsafe extern "win64" fn RtlUnicodeStringToAnsiSize(header: *const u8) -> u32 {
    unsafe { unicode_string_to_ansi_size(header, false) }
}

pub unsafe extern "win64" fn RtlMultiByteToUnicodeSize(
    size: *mut u32, source: *const u8, bytes: u32,
) -> NtStatus {
    if size.is_null() || (source.is_null() && bytes != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { size.write_unaligned(utf16_byte_size(source, bytes as usize)) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlUnicodeToMultiByteSize(
    size: *mut u32, source: *const u16, bytes: u32,
) -> NtStatus {
    if size.is_null() || (source.is_null() && bytes >= 2) {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { size.write_unaligned(utf8_byte_size(source, bytes as usize / 2, false)) };
    STATUS_SUCCESS
}

const STATUS_SOME_NOT_MAPPED: NtStatus = 0x107;
const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xc000_0023u32 as i32;

unsafe fn convert_utf8(
    dst: *mut u16, limit: usize, written: *mut u32, src: *const u8, bytes: u32,
) -> NtStatus {
    let source = if bytes == 0 { &[] } else { unsafe { std::slice::from_raw_parts(src, bytes as usize) } };
    let characters = source.utf8_chunks().flat_map(|chunk| {
        chunk.valid().chars().map(Some)
            .chain((!chunk.invalid().is_empty()).then_some(None))
    });
    let mut used = 0;
    let mut status = STATUS_SUCCESS;
    for value in characters {
        if used == limit {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if value.is_none() {
            status = STATUS_SOME_NOT_MAPPED;
        }
        let mut buffer = [0; 2];
        let units = value.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf16(&mut buffer);
        let available = limit - used;
        for &unit in units.iter().take(available) {
            if !dst.is_null() {
                unsafe { dst.add(used).write_unaligned(unit) };
            }
            used += 1;
        }
        if units.len() > available {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
    }
    if !written.is_null() {
        unsafe { written.write_unaligned((used as u32).wrapping_mul(2)) };
    }
    status
}

unsafe fn convert_utf16(
    dst: *mut u8, limit: usize, written: *mut u32, src: *const u16, bytes: u32, upper: bool,
) -> NtStatus {
    let mut used = 0;
    let mut status = STATUS_SUCCESS;
    for value in unsafe { utf16_characters(src, bytes as usize / 2, upper) } {
        if value.is_err() {
            status = STATUS_SOME_NOT_MAPPED;
        }
        let mut buffer = [0; 4];
        let encoded = value.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut buffer);
        if encoded.len() > limit - used {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if !dst.is_null() {
            unsafe { std::ptr::copy_nonoverlapping(encoded.as_ptr(), dst.add(used), encoded.len()) };
        }
        used += encoded.len();
    }
    if !written.is_null() {
        unsafe { written.write_unaligned(used as u32) };
    }
    status
}

pub unsafe extern "win64" fn RtlMultiByteToUnicodeN(
    dst: *mut u16, capacity: u32, written: *mut u32, src: *const u8, bytes: u32,
) -> NtStatus {
    let capacity = capacity as usize / 2;
    if (dst.is_null() && capacity != 0) || (src.is_null() && bytes != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { convert_utf8(dst, capacity, written, src, bytes) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlUnicodeToMultiByteN(
    dst: *mut u8, capacity: u32, written: *mut u32, src: *const u16, bytes: u32,
) -> NtStatus {
    if (dst.is_null() && capacity != 0) || (src.is_null() && bytes >= 2) {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { convert_utf16(dst, capacity as usize, written, src, bytes, false) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlUTF8ToUnicodeN(
    dst: *mut u16, capacity: u32, written: *mut u32, src: *const u8, bytes: u32,
) -> NtStatus {
    if src.is_null() {
        return 0xc000_00f2u32 as i32; // STATUS_INVALID_PARAMETER_4
    }
    if written.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let limit = if dst.is_null() { usize::MAX } else { capacity as usize / 2 };
    unsafe { convert_utf8(dst, limit, written, src, bytes) }
}

pub unsafe extern "win64" fn RtlUnicodeToUTF8N(
    dst: *mut u8, capacity: u32, written: *mut u32, src: *const u16, bytes: u32,
) -> NtStatus {
    if src.is_null() {
        return 0xc000_00f2u32 as i32; // STATUS_INVALID_PARAMETER_4
    }
    if written.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if !dst.is_null() && bytes & 1 != 0 {
        return 0xc000_00f3u32 as i32; // STATUS_INVALID_PARAMETER_5
    }
    let limit = if dst.is_null() { usize::MAX } else { capacity as usize };
    unsafe { convert_utf16(dst, limit, written, src, bytes, false) }
}

pub unsafe fn ansi_to_unicode_string(
    dst: *mut u8, src: *const u8, x86: bool, allocate: Option<impl FnOnce(usize) -> usize>,
) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let source = unsafe { ansi_buffer(src, x86) };
    let bytes = unsafe { src.cast::<u16>().read_unaligned() };
    let payload = unsafe { utf16_byte_size(source, usize::from(bytes)) };
    let Ok(total) = u16::try_from(payload + 2) else {
        return 0xc000_00f0u32 as i32; // STATUS_INVALID_PARAMETER_2
    };
    unsafe { dst.cast::<u16>().write_unaligned(payload as u16) };
    let buffer = if let Some(allocate) = allocate {
        let address = allocate(usize::from(total));
        unsafe {
            dst.add(2).cast::<u16>().write_unaligned(total);
            if x86 {
                dst.add(4).cast::<u32>().write_unaligned(address as u32);
            } else {
                dst.add(8).cast::<usize>().write_unaligned(address);
            }
        }
        if address == 0 {
            return 0xc000_0017u32 as i32; // STATUS_NO_MEMORY
        }
        address as *mut u16
    } else {
        if total > unsafe { dst.add(2).cast::<u16>().read_unaligned() } {
            return 0x8000_0005u32 as i32; // STATUS_BUFFER_OVERFLOW
        }
        unsafe { ansi_buffer(dst, x86).cast::<u16>() }
    };
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        convert_utf8(buffer, payload as usize / 2, std::ptr::null_mut(), source, u32::from(bytes));
        buffer.add(payload as usize / 2).write_unaligned(0);
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlAnsiStringToUnicodeString(
    dst: *mut u8, src: *const u8, allocate: u8,
) -> NtStatus {
    unsafe {
        ansi_to_unicode_string(dst, src, false, (allocate != 0).then_some(|size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        }))
    }
}

pub unsafe fn unicode_to_ansi_string(
    dst: *mut u8, src: *const u8, upper: bool, terminated: bool, x86: bool,
    allocate: Option<impl FnOnce(usize) -> usize>,
) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (source, units) = unsafe { counted_unicode_string(src, x86) };
    if source.is_null() && units != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let payload = unsafe { utf8_byte_size(source, units, upper) };
    let terminator = u16::from(terminated);
    let total = payload + u32::from(terminator);
    let (buffer, capacity) = if let Some(allocate) = allocate {
        let Ok(capacity) = u16::try_from(total) else {
            return 0xc000_00f0u32 as i32; // STATUS_INVALID_PARAMETER_2
        };
        let address = allocate(usize::from(capacity.max(1)));
        unsafe {
            dst.add(2).cast::<u16>().write_unaligned(capacity);
            if x86 {
                dst.add(4).cast::<u32>().write_unaligned(address as u32);
            } else {
                dst.add(8).cast::<usize>().write_unaligned(address);
            }
        }
        if address == 0 {
            return 0xc000_0017u32 as i32; // STATUS_NO_MEMORY
        }
        (address as *mut u8, capacity)
    } else {
        (unsafe { ansi_buffer(dst, x86) }, unsafe { dst.add(2).cast::<u16>().read_unaligned() })
    };
    if capacity < terminator || (capacity == 0 && payload != 0) {
        return 0x8000_0005u32 as i32; // STATUS_BUFFER_OVERFLOW
    }
    if capacity != 0 && buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut written = 0;
    unsafe {
        convert_utf16(buffer, usize::from(capacity - terminator), &mut written, source, (units * 2) as u32, upper);
        if terminated {
            buffer.add(written as usize).write(0);
        }
        dst.cast::<u16>().write_unaligned(written as u16);
    }
    if u32::from(capacity) < total { 0x8000_0005u32 as i32 } else { STATUS_SUCCESS }
}

pub unsafe extern "win64" fn RtlUnicodeStringToAnsiString(
    dst: *mut u8, src: *const u8, allocate: u8,
) -> NtStatus {
    unsafe {
        unicode_to_ansi_string(dst, src, false, true, false, (allocate != 0).then_some(|size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        }))
    }
}

pub unsafe extern "win64" fn RtlUpcaseUnicodeStringToAnsiString(
    dst: *mut u8, src: *const u8, allocate: u8,
) -> NtStatus {
    unsafe {
        unicode_to_ansi_string(dst, src, true, true, false, (allocate != 0).then_some(|size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        }))
    }
}

pub unsafe extern "win64" fn RtlUnicodeStringToCountedOemString(
    dst: *mut u8, src: *const u8, allocate: u8,
) -> NtStatus {
    unsafe {
        unicode_to_ansi_string(dst, src, false, false, false, (allocate != 0).then_some(|size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        }))
    }
}

pub unsafe extern "win64" fn RtlUpcaseUnicodeStringToCountedOemString(
    dst: *mut u8, src: *const u8, allocate: u8,
) -> NtStatus {
    unsafe {
        unicode_to_ansi_string(dst, src, true, false, false, (allocate != 0).then_some(|size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        }))
    }
}

pub unsafe extern "win64" fn RtlUpcaseUnicodeToMultiByteN(
    dst: *mut u8, capacity: u32, written: *mut u32, src: *const u16, bytes: u32,
) -> NtStatus {
    if (dst.is_null() && capacity != 0) || (src.is_null() && bytes >= 2) {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { convert_utf16(dst, capacity as usize, written, src, bytes, true) }
}

pub unsafe extern "win64" fn RtlFreeAnsiString(string: *mut u8) {
    if string.is_null() {
        return;
    }
    let buffer = unsafe { ansi_buffer(string, false) };
    if !buffer.is_null() {
        crate::kernel32::HeapFree(crate::kernel32::GetProcessHeap(), 0, buffer as usize);
        unsafe { string.write_bytes(0, 16) };
    }
}

pub unsafe fn append_ansi_string(
    dst: *mut u8, src: *const u8, terminated: bool, x86: bool,
) -> NtStatus {
    let count = if terminated {
        if src.is_null() {
            return STATUS_SUCCESS;
        }
        unsafe { std::ffi::CStr::from_ptr(src.cast()) }.count_bytes()
    } else {
        usize::from(unsafe { src.cast::<u16>().read_unaligned() })
    };
    if count == 0 {
        return STATUS_SUCCESS;
    }
    let [length, capacity] = unsafe { dst.cast::<[u16; 2]>().read_unaligned() };
    if length > capacity || count > usize::from(capacity - length) {
        return 0xc000_0023u32 as i32; // STATUS_BUFFER_TOO_SMALL
    }
    let source = if terminated { src } else { unsafe { ansi_buffer(src, x86) } };
    unsafe {
        std::ptr::copy(source, ansi_buffer(dst, x86).add(usize::from(length)), count);
        dst.cast::<u16>().write_unaligned(length + count as u16);
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlAppendAsciizToString(dst: *mut u8, src: *const u8) -> NtStatus {
    unsafe { append_ansi_string(dst, src, true, false) }
}

pub unsafe extern "win64" fn RtlAppendStringToString(dst: *mut u8, src: *const u8) -> NtStatus {
    unsafe { append_ansi_string(dst, src, false, false) }
}

pub unsafe fn copy_ansi_string(dst: *mut u8, src: *const u8, upper: bool, x86: bool) {
    let mut length = 0;
    if !src.is_null() {
        let capacity = unsafe { dst.add(2).cast::<u16>().read_unaligned() };
        length = capacity.min(unsafe { src.cast::<u16>().read_unaligned() });
        if length != 0 {
            let buffer = unsafe { ansi_buffer(dst, x86) };
            unsafe { std::ptr::copy(ansi_buffer(src, x86), buffer, length as usize) };
            if upper {
                unsafe { std::slice::from_raw_parts_mut(buffer, length as usize) }.make_ascii_uppercase();
            }
        }
    }
    unsafe { dst.cast::<u16>().write_unaligned(length) };
}

pub unsafe fn compare_ansi_strings(
    left: *const u8, right: *const u8, ignore_case: bool, prefix: bool, x86: bool,
) -> i32 {
    let left_len = unsafe { left.cast::<u16>().read_unaligned() };
    let right_len = unsafe { right.cast::<u16>().read_unaligned() };
    let length_difference = i32::from(left_len) - i32::from(right_len);
    if prefix && length_difference > 0 {
        return length_difference;
    }
    let left = unsafe { ansi_buffer(left, x86) };
    let right = unsafe { ansi_buffer(right, x86) };
    for index in 0..usize::from(left_len.min(right_len)) {
        let mut a = unsafe { left.add(index).read() };
        let mut b = unsafe { right.add(index).read() };
        if ignore_case {
            a = a.to_ascii_uppercase();
            b = b.to_ascii_uppercase();
        }
        if a != b {
            return i32::from(a as i8) - i32::from(b as i8);
        }
    }
    if prefix { 0 } else { length_difference }
}

pub unsafe extern "win64" fn RtlCopyString(dst: *mut u8, src: *const u8) {
    unsafe { copy_ansi_string(dst, src, false, false) };
}

pub unsafe extern "win64" fn RtlUpperString(dst: *mut u8, src: *const u8) {
    unsafe { copy_ansi_string(dst, src, true, false) };
}

pub extern "win64" fn RtlUpperChar(value: u8) -> u8 {
    value.to_ascii_uppercase()
}

pub unsafe extern "win64" fn RtlCompareString(left: *const u8, right: *const u8, ignore: u8) -> i32 {
    unsafe { compare_ansi_strings(left, right, ignore != 0, false, false) }
}

pub unsafe extern "win64" fn RtlEqualString(left: *const u8, right: *const u8, ignore: u8) -> u8 {
    u8::from(unsafe { RtlCompareString(left, right, ignore) } == 0)
}

pub unsafe extern "win64" fn RtlPrefixString(left: *const u8, right: *const u8, ignore: u8) -> u8 {
    u8::from(unsafe { compare_ansi_strings(left, right, ignore != 0, true, false) } == 0)
}

/// `UNICODE_STRING` on x64: length, maximum length, buffer pointer.
#[repr(C)]
pub struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _padding: u32,
    buffer: *const u16,
}

/// Return the packed byte lengths for a descriptor that borrows its source.
pub unsafe fn unicode_string_lengths(source: *const u16, strict: bool) -> Result<u32, NtStatus> {
    if source.is_null() {
        return Ok(0);
    }
    const LIMIT: usize = 0xfffc / 2;
    let units = (0..=LIMIT).find(|&index| unsafe { source.add(index).read_unaligned() } == 0);
    let length = match units {
        Some(units) => units,
        None if !strict => LIMIT,
        None => return Err(0xc000_0106u32 as i32), // STATUS_NAME_TOO_LONG
    } as u32 * 2;
    Ok(length | ((length + 2) << 16))
}

unsafe fn init_unicode_string(
    output: *mut UnicodeString, source: *const u16, strict: bool,
) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let lengths = match unsafe { unicode_string_lengths(source, strict) } {
        Ok(lengths) => lengths,
        Err(status) => return status,
    };
    unsafe {
        output.write_unaligned(UnicodeString {
            length: lengths as u16,
            maximum_length: (lengths >> 16) as u16,
            _padding: 0,
            buffer: source,
        });
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitUnicodeString(output: *mut UnicodeString, source: *const u16) {
    unsafe { init_unicode_string(output, source, false) };
}

pub unsafe extern "win64" fn RtlInitUnicodeStringEx(
    output: *mut UnicodeString, source: *const u16,
) -> NtStatus {
    unsafe { init_unicode_string(output, source, true) }
}

pub unsafe fn counted_unicode_string(header: *const u8, x86: bool) -> (*const u16, usize) {
    let size = unsafe { header.cast::<u16>().read_unaligned() } as usize / 2;
    let buffer = if x86 {
        (unsafe { header.add(4).cast::<u32>().read_unaligned() }) as usize
    } else {
        unsafe { header.add(8).cast::<usize>().read_unaligned() }
    };
    (buffer as *const u16, size)
}

pub unsafe fn validate_unicode_string(flags: u32, header: *const u8, x86: bool) -> NtStatus {
    if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if header.is_null() {
        return STATUS_SUCCESS;
    }
    let [length, capacity] = unsafe { header.cast::<[u16; 2]>().read_unaligned() };
    let (buffer, _) = unsafe { counted_unicode_string(header, x86) };
    if (length | capacity) & 1 != 0 || length > capacity || (capacity != 0 && buffer.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlValidateUnicodeString(flags: u32, header: *const u8) -> NtStatus {
    unsafe { validate_unicode_string(flags, header, false) }
}

pub unsafe fn guid_from_counted_unicode(
    input: *const u8, output: *mut [u8; 16], x86: bool,
) -> NtStatus {
    if input.is_null() || output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (buffer, length) = unsafe { counted_unicode_string(input, x86) };
    if buffer.is_null() || length != 38 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut terminated = [0u16; 39];
    for (index, unit) in terminated[..38].iter_mut().enumerate() {
        *unit = unsafe { buffer.add(index).read_unaligned() };
    }
    if unsafe { crate::ole::IIDFromString(terminated.as_ptr(), output) } == 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

pub unsafe extern "win64" fn RtlGUIDFromString(input: *const u8, output: *mut [u8; 16]) -> NtStatus {
    unsafe { guid_from_counted_unicode(input, output, false) }
}

pub unsafe extern "win64" fn RtlStringFromGUID(guid: *const u8, output: *mut UnicodeString) -> NtStatus {
    if guid.is_null() || output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut units = [0u16; 39];
    unsafe {
        crate::ole::StringFromGUID2(guid, units.as_mut_ptr(), 39);
        publish_owned_unicode(output, units.as_ptr(), 76, 78)
    }
}

fn format_integer_digits(mut value: u64, base: u32, digits: &mut [u8; 65]) -> Option<&[u8]> {
    let base = match base {
        0 => 10,
        2 | 8 | 10 | 16 => u64::from(base),
        _ => return None,
    };
    let mut start = 64;
    loop {
        start -= 1;
        digits[start] = b"0123456789ABCDEF"[(value % base) as usize];
        value /= base;
        if value == 0 {
            return Some(&digits[start..]);
        }
    }
}

pub unsafe fn integer_to_unicode(value: u64, base: u32, output: *mut u8, x86: bool) -> NtStatus {
    let mut digits = [0; 65];
    let Some(digits) = format_integer_digits(value, base, &mut digits) else {
        return STATUS_INVALID_PARAMETER;
    };
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let length = ((digits.len() - 1) * 2) as u16;
    let capacity = unsafe { output.add(2).cast::<u16>().read_unaligned() };
    let (buffer, _) = unsafe { counted_unicode_string(output, x86) };
    unsafe { output.cast::<u16>().write_unaligned(length) };
    if usize::from(capacity) < usize::from(length) + 2 {
        return 0x8000_0005u32 as i32; // STATUS_BUFFER_OVERFLOW
    }
    if buffer.is_null() {
        return 0xc000_0005u32 as i32;
    }
    for (index, &digit) in digits.iter().enumerate() {
        unsafe { buffer.cast_mut().add(index).write_unaligned(u16::from(digit)) };
    }
    STATUS_SUCCESS
}

unsafe fn integer_to_char(value: u64, base: u32, capacity: u32, output: *mut u8) -> NtStatus {
    let mut digits = [0; 65];
    let Some(digits) = format_integer_digits(value, base, &mut digits) else {
        return STATUS_INVALID_PARAMETER;
    };
    if (capacity as usize) < digits.len() - 1 {
        return 0x8000_0005u32 as i32; // STATUS_BUFFER_OVERFLOW
    }
    if output.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    unsafe { std::ptr::copy_nonoverlapping(digits.as_ptr(), output, digits.len().min(capacity as usize)) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlIntegerToChar(
    value: u32, base: u32, capacity: u32, output: *mut u8,
) -> NtStatus {
    unsafe { integer_to_char(u64::from(value), base, capacity, output) }
}

pub unsafe extern "win64" fn RtlLargeIntegerToChar(
    value: *const u64, base: u32, capacity: u32, output: *mut u8,
) -> NtStatus {
    if value.is_null() {
        return 0xc000_0005u32 as i32;
    }
    unsafe { integer_to_char(value.read_unaligned(), base, capacity, output) }
}

pub(crate) fn parse_integer(units: impl Iterator<Item = u16>, mut base: u32) -> u32 {
    let mut units = units.skip_while(|&unit| unit <= 32).peekable();
    let negative = units.peek() == Some(&u16::from(b'-'));
    if negative || units.peek() == Some(&u16::from(b'+')) {
        units.next();
    }
    if base == 0 {
        base = 10;
        if units.next_if_eq(&u16::from(b'0')).is_some() {
            base = match units.peek().copied() {
                Some(98) => 2,  // b
                Some(111) => 8, // o
                Some(120) => 16, // x
                _ => 10,
            };
            if base != 10 {
                units.next();
            }
        }
    }
    let mut result = 0u32;
    for unit in units {
        let digit = match unit {
            48..=57 => unit - 48,
            65..=70 => unit - 55,
            97..=102 => unit - 87,
            _ => break,
        };
        if u32::from(digit) >= base {
            break;
        }
        result = result.wrapping_mul(base).wrapping_add(u32::from(digit));
    }
    if negative { result.wrapping_neg() } else { result }
}

pub unsafe fn unicode_to_integer(
    input: *const u8, base: u32, output: *mut u32, x86: bool,
) -> NtStatus {
    if !matches!(base, 0 | 2 | 8 | 10 | 16) || input.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if output.is_null() {
        return 0xc000_0005u32 as i32;
    }
    let (buffer, length) = unsafe { counted_unicode_string(input, x86) };
    if buffer.is_null() && length != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let units = (0..length).map(|index| unsafe { buffer.add(index).read_unaligned() });
    unsafe { output.write_unaligned(parse_integer(units, base)) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlCharToInteger(
    input: *const u8, base: u32, output: *mut u32,
) -> NtStatus {
    if !matches!(base, 0 | 2 | 8 | 10 | 16) {
        return STATUS_INVALID_PARAMETER;
    }
    if input.is_null() || output.is_null() {
        return 0xc000_0005u32 as i32;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(input.cast()) }.to_bytes();
    let units = bytes.iter().copied().map(u16::from);
    unsafe { output.write_unaligned(parse_integer(units, base)) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlIntegerToUnicodeString(
    value: u32, base: u32, output: *mut u8,
) -> NtStatus {
    unsafe { integer_to_unicode(u64::from(value), base, output, false) }
}

pub unsafe extern "win64" fn RtlInt64ToUnicodeString(
    value: u64, base: u32, output: *mut u8,
) -> NtStatus {
    unsafe { integer_to_unicode(value, base, output, false) }
}

pub unsafe extern "win64" fn RtlUnicodeStringToInteger(
    input: *const u8, base: u32, output: *mut u32,
) -> NtStatus {
    unsafe { unicode_to_integer(input, base, output, false) }
}

pub unsafe fn copy_counted_unicode(output: *mut u8, source: *const u8, x86: bool) {
    if source.is_null() {
        unsafe { output.cast::<u16>().write_unaligned(0) };
        return;
    }
    let (source, length) = unsafe { counted_unicode_string(source, x86) };
    let (buffer, _) = unsafe { counted_unicode_string(output, x86) };
    let capacity = usize::from(unsafe { output.add(2).cast::<u16>().read_unaligned() }) / 2;
    let copied = capacity.min(length);
    if copied != 0 {
        unsafe { std::ptr::copy(source.cast::<u8>(), buffer.cast_mut().cast::<u8>(), copied * 2) };
    }
    if copied < capacity {
        unsafe { buffer.cast_mut().add(copied).write_unaligned(0) };
    }
    unsafe { output.cast::<u16>().write_unaligned((copied * 2) as u16) };
}

pub unsafe fn append_counted_unicode(
    output: *mut u8, source: *const u16, length: usize, x86: bool,
) -> NtStatus {
    if length == 0 {
        return STATUS_SUCCESS;
    }
    let (buffer, existing) = unsafe { counted_unicode_string(output, x86) };
    let capacity = usize::from(unsafe { output.add(2).cast::<u16>().read_unaligned() }) / 2;
    let Some(end) = existing.checked_add(length).filter(|&end| end <= capacity) else {
        return 0xc000_0023u32 as i32; // STATUS_BUFFER_TOO_SMALL
    };
    unsafe {
        std::ptr::copy(source.cast::<u8>(), buffer.cast_mut().cast::<u8>().add(existing * 2), length * 2);
        output.cast::<u16>().write_unaligned((end * 2) as u16);
        if end < capacity {
            buffer.cast_mut().add(end).write_unaligned(0);
        }
    }
    STATUS_SUCCESS
}

pub unsafe fn append_terminated_unicode(output: *mut u8, source: *const u16, x86: bool) -> NtStatus {
    if source.is_null() {
        return STATUS_SUCCESS;
    }
    let capacity = usize::from(unsafe { output.add(2).cast::<u16>().read_unaligned() }) / 2;
    let existing = usize::from(unsafe { output.cast::<u16>().read_unaligned() }) / 2;
    let Some(remaining) = capacity.checked_sub(existing) else {
        return 0xc000_0023u32 as i32;
    };
    let Some(length) = (0..=remaining).find(|&index| unsafe { source.add(index).read_unaligned() } == 0) else {
        return 0xc000_0023u32 as i32;
    };
    if length == 0 && existing < capacity {
        let (buffer, _) = unsafe { counted_unicode_string(output, x86) };
        unsafe { buffer.cast_mut().add(existing).write_unaligned(0) };
    }
    unsafe { append_counted_unicode(output, source, length, x86) }
}

pub unsafe extern "win64" fn RtlCopyUnicodeString(output: *mut u8, source: *const u8) {
    unsafe { copy_counted_unicode(output, source, false) };
}

pub unsafe extern "win64" fn RtlAppendUnicodeToString(output: *mut u8, source: *const u16) -> NtStatus {
    unsafe { append_terminated_unicode(output, source, false) }
}

pub unsafe extern "win64" fn RtlAppendUnicodeStringToString(
    output: *mut u8, source: *const u8,
) -> NtStatus {
    let (source, length) = unsafe { counted_unicode_string(source, false) };
    unsafe { append_counted_unicode(output, source, length, false) }
}

fn case_unicode_unit(unit: u16, upper: bool) -> u16 {
    let Some(character) = char::from_u32(u32::from(unit)) else { return unit };
    let (first, expands) = if upper {
        let mut mapped = character.to_uppercase();
        (mapped.next().unwrap_or(character), mapped.next().is_some())
    } else {
        let mut mapped = character.to_lowercase();
        (mapped.next().unwrap_or(character), mapped.next().is_some())
    };
    if !expands && first.len_utf16() == 1 { first as u16 } else { unit }
}

pub extern "win64" fn RtlUpcaseUnicodeChar(value: u16) -> u16 {
    case_unicode_unit(value, true)
}

pub extern "win64" fn RtlDowncaseUnicodeChar(value: u16) -> u16 {
    case_unicode_unit(value, false)
}

pub unsafe fn convert_unicode_case(
    destination: *mut u8, source: *const u8, upper: bool, x86: bool,
) -> NtStatus {
    if destination.is_null() || source.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (source, units) = unsafe { counted_unicode_string(source, x86) };
    let (buffer, _) = unsafe { counted_unicode_string(destination, x86) };
    let bytes = units * 2;
    let capacity = usize::from(unsafe { destination.add(2).cast::<u16>().read_unaligned() });
    if bytes > capacity {
        return 0x8000_0005u32 as i32; // STATUS_BUFFER_OVERFLOW
    }
    if units != 0 {
        if buffer.is_null() || source.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        unsafe { std::ptr::copy(source.cast::<u8>(), buffer.cast_mut().cast::<u8>(), bytes) };
        for index in 0..units {
            let unit = unsafe { buffer.cast_mut().add(index) };
            unsafe { unit.write_unaligned(case_unicode_unit(unit.read_unaligned(), upper)) };
        }
    }
    unsafe { destination.cast::<u16>().write_unaligned(bytes as u16) };
    STATUS_SUCCESS
}

unsafe fn convert_owned_unicode_case(
    destination: *mut UnicodeString, source: *const u8, allocate: u8, upper: bool,
) -> NtStatus {
    if destination.is_null() || source.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if allocate == 0 {
        return unsafe { convert_unicode_case(destination.cast(), source, upper, false) };
    }
    let mut owned = std::mem::MaybeUninit::<UnicodeString>::uninit();
    let status = unsafe { RtlDuplicateUnicodeString(0, source, owned.as_mut_ptr()) };
    if status != STATUS_SUCCESS {
        return status;
    }
    let mut owned = unsafe { owned.assume_init() };
    unsafe {
        convert_unicode_case((&mut owned as *mut UnicodeString).cast(), source, upper, false);
        destination.write_unaligned(owned);
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlUpcaseUnicodeString(
    destination: *mut UnicodeString, source: *const u8, allocate: u8,
) -> NtStatus {
    unsafe { convert_owned_unicode_case(destination, source, allocate, true) }
}

pub unsafe extern "win64" fn RtlDowncaseUnicodeString(
    destination: *mut UnicodeString, source: *const u8, allocate: u8,
) -> NtStatus {
    unsafe { convert_owned_unicode_case(destination, source, allocate, false) }
}

pub unsafe fn find_unicode_char(
    flags: u32, input: *const u8, characters: *const u8, output: *mut u16, x86: bool,
) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if flags & !7 != 0 || input.is_null() || characters.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { validate_unicode_string(0, input, x86) } != STATUS_SUCCESS
        || unsafe { validate_unicode_string(0, characters, x86) } != STATUS_SUCCESS
    {
        return STATUS_INVALID_PARAMETER;
    }
    let (input, length) = unsafe { counted_unicode_string(input, x86) };
    let (characters, count) = unsafe { counted_unicode_string(characters, x86) };
    let fold = |unit| if flags & 4 != 0 { RtlDowncaseUnicodeChar(unit) } else { unit };
    let characters: std::collections::HashSet<_> = (0..count)
        .map(|index| fold(unsafe { characters.add(index).read_unaligned() }))
        .collect();
    let backward = flags & 1 != 0;
    let complement = flags & 2 != 0;
    for offset in 0..length {
        let index = if backward { length - 1 - offset } else { offset };
        let unit = fold(unsafe { input.add(index).read_unaligned() });
        if characters.contains(&unit) != complement {
            let position = (index + usize::from(!backward)) * 2;
            unsafe { output.write_unaligned(position as u16) };
            return STATUS_SUCCESS;
        }
    }
    0xc000_0225u32 as i32 // STATUS_NOT_FOUND
}

pub unsafe extern "win64" fn RtlFindCharInUnicodeString(
    flags: u32, input: *const u8, characters: *const u8, output: *mut u16,
) -> NtStatus {
    unsafe { find_unicode_char(flags, input, characters, output, false) }
}

pub unsafe fn hash_unicode_string(
    header: *const u8, insensitive: u8, algorithm: u32, output: *mut u32, x86: bool,
) -> NtStatus {
    if header.is_null() || output.is_null() || algorithm > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    let (buffer, length) = unsafe { counted_unicode_string(header, x86) };
    let mut hash = 0u32;
    for index in 0..length {
        let mut unit = unsafe { buffer.add(index).read_unaligned() };
        if insensitive != 0 {
            unit = RtlUpcaseUnicodeChar(unit);
        }
        hash = hash.wrapping_mul(65_599).wrapping_add(u32::from(unit));
    }
    unsafe { output.write_unaligned(hash) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlHashUnicodeString(
    header: *const u8, insensitive: u8, algorithm: u32, output: *mut u32,
) -> NtStatus {
    unsafe { hash_unicode_string(header, insensitive, algorithm, output, false) }
}

pub unsafe extern "win64" fn RtlCompareUnicodeStrings(
    left: *const u16, left_length: usize, right: *const u16, right_length: usize, insensitive: u8,
) -> i32 {
    for index in 0..left_length.min(right_length) {
        let (mut left_unit, mut right_unit) = unsafe {
            (left.add(index).read_unaligned(), right.add(index).read_unaligned())
        };
        if insensitive != 0 {
            left_unit = RtlUpcaseUnicodeChar(left_unit);
            right_unit = RtlUpcaseUnicodeChar(right_unit);
        }
        let difference = i32::from(left_unit) - i32::from(right_unit);
        if difference != 0 {
            return difference;
        }
    }
    left_length.wrapping_sub(right_length) as i32
}

pub unsafe extern "win64" fn RtlCompareUnicodeString(
    left: *const u8, right: *const u8, insensitive: u8,
) -> i32 {
    unsafe {
        let (left, left_length) = counted_unicode_string(left, false);
        let (right, right_length) = counted_unicode_string(right, false);
        RtlCompareUnicodeStrings(left, left_length, right, right_length, insensitive)
    }
}

pub unsafe extern "win64" fn RtlEqualUnicodeString(
    left: *const u8, right: *const u8, insensitive: u8,
) -> u8 {
    u8::from(unsafe { RtlCompareUnicodeString(left, right, insensitive) } == 0)
}

pub unsafe extern "win64" fn RtlPrefixUnicodeString(
    prefix: *const u8, value: *const u8, insensitive: u8,
) -> u8 {
    unsafe {
        let (prefix, prefix_length) = counted_unicode_string(prefix, false);
        let (value, value_length) = counted_unicode_string(value, false);
        u8::from(prefix_length <= value_length
            && RtlCompareUnicodeStrings(prefix, prefix_length, value, prefix_length, insensitive) == 0)
    }
}

type UnicodeBuffers = std::collections::HashMap<usize, Box<[u16]>>;
static UNICODE_BUFFERS: std::sync::LazyLock<std::sync::Mutex<UnicodeBuffers>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(UnicodeBuffers::new()));

pub unsafe fn duplicate_unicode_layout(
    flags: u32, source: *const u8, x86: bool,
) -> Result<(*const u16, u16, u16), NtStatus> {
    if !matches!(flags, 0 | 1 | 3) || source.is_null()
        || unsafe { validate_unicode_string(0, source, x86) } != STATUS_SUCCESS
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (buffer, units) = unsafe { counted_unicode_string(source, x86) };
    let length = (units * 2) as u16;
    if length == 0 && flags != 3 {
        return Ok((std::ptr::null(), 0, 0));
    }
    let capacity = length.checked_add(if flags & 1 != 0 { 2 } else { 0 })
        .ok_or(0xc000_0106u32 as i32)?;
    Ok((buffer, length, capacity))
}

pub unsafe extern "win64" fn RtlDuplicateUnicodeString(
    flags: u32, source: *const u8, output: *mut UnicodeString,
) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (source, length, capacity) = match unsafe { duplicate_unicode_layout(flags, source, false) } {
        Ok(layout) => layout,
        Err(status) => return status,
    };
    unsafe { publish_owned_unicode(output, source, length, capacity) }
}

pub unsafe extern "win64" fn RtlCreateUnicodeString(output: *mut UnicodeString, source: *const u16) -> u8 {
    if output.is_null() || source.is_null() {
        return 0;
    }
    let Ok(lengths) = (unsafe { unicode_string_lengths(source, true) }) else { return 0 };
    u8::from(unsafe { publish_owned_unicode(output, source, lengths as u16, (lengths >> 16) as u16) }
        == STATUS_SUCCESS)
}

pub unsafe fn erase_unicode_string(header: *mut u8, x86: bool) {
    if header.is_null() {
        return;
    }
    let (buffer, _) = unsafe { counted_unicode_string(header, x86) };
    if !buffer.is_null() {
        let capacity = unsafe { header.add(2).cast::<u16>().read_unaligned() };
        unsafe {
            buffer.cast_mut().cast::<u8>().write_bytes(0, usize::from(capacity));
            header.cast::<u16>().write_unaligned(0);
        }
    }
}

pub unsafe extern "win64" fn RtlEraseUnicodeString(header: *mut u8) {
    unsafe { erase_unicode_string(header, false) };
}

unsafe fn publish_owned_unicode(
    output: *mut UnicodeString, source: *const u16, length: u16, capacity: u16,
) -> NtStatus {
    let buffer = if capacity == 0 {
        std::ptr::null()
    } else {
        let mut units = Vec::new();
        if units.try_reserve_exact(usize::from(capacity / 2)).is_err() {
            return 0xc000_0017u32 as i32; // STATUS_NO_MEMORY
        }
        units.extend((0..usize::from(length / 2)).map(|i| unsafe { source.add(i).read_unaligned() }));
        if capacity > length {
            units.push(0);
        }
        let units = units.into_boxed_slice();
        let pointer = units.as_ptr();
        UNICODE_BUFFERS.lock().unwrap().insert(pointer as usize, units);
        pointer
    };
    unsafe { output.write_unaligned(UnicodeString {
        length, maximum_length: capacity, _padding: 0, buffer,
    }) };
    STATUS_SUCCESS
}

fn allocate_unicode_string(text: &str) -> Option<UnicodeString> {
    let units: Box<[u16]> = text.encode_utf16().chain([0]).collect();
    let maximum_length = u16::try_from(units.len().checked_mul(2)?).ok()?;
    let buffer = units.as_ptr();
    UNICODE_BUFFERS.lock().unwrap().insert(buffer as usize, units);
    Some(UnicodeString {
        length: maximum_length - 2,
        maximum_length,
        _padding: 0,
        buffer,
    })
}

pub(crate) fn free_unicode_buffer(pointer: usize) -> bool {
    UNICODE_BUFFERS.lock().unwrap().remove(&pointer).is_some()
}

/// `OBJECT_ATTRIBUTES` on x64: length, root, name, attributes, security,
/// security quality of service.
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _padding: u32,
    root_directory: usize,
    object_name: *const UnicodeString,
    _attributes: u32,
    _padding2: u32,
    _security: usize,
    _security_qos: usize,
}

/// The guest-visible name from an `OBJECT_ATTRIBUTES`, or `None`.
unsafe fn object_name(attributes: *const u8) -> Option<String> {
    if attributes.is_null() {
        return None;
    }
    let attributes = attributes.cast::<ObjectAttributes>();
    let name = unsafe { (*attributes).object_name };
    if name.is_null() {
        return None;
    }
    let name = unsafe { &*name };
    if name.buffer.is_null() || name.length == 0 {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(name.buffer, (name.length / 2) as usize) };
    let text = String::from_utf16_lossy(units);
    // NT paths arrive with the `\??\` device prefix; strip it for matching.
    Some(
        text.trim_start_matches("\\??\\")
            .trim_start_matches("\\\\?\\")
            .to_string(),
    )
}

#[cfg(target_os = "linux")]
unsafe fn file_object_name(attributes: *const u8, guest_x86: bool) -> Result<(usize, String), NtStatus> {
    if attributes.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let length = unsafe { attributes.cast::<u32>().read_unaligned() };
    let (root, name, buffer_offset) = if guest_x86 && length == 24 {
        unsafe {
            (attributes.add(4).cast::<u32>().read_unaligned() as usize,
             attributes.add(8).cast::<u32>().read_unaligned() as usize, 4)
        }
    } else if !guest_x86 && length == 48 {
        unsafe {
            (attributes.add(8).cast::<usize>().read_unaligned(),
             attributes.add(16).cast::<usize>().read_unaligned(), 8)
        }
    } else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if name == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let name = name as *const u8;
    let length = unsafe { name.cast::<u16>().read_unaligned() };
    let maximum = unsafe { name.add(2).cast::<u16>().read_unaligned() };
    if length % 2 != 0 || length > maximum {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if length == 0 {
        return if root == 0 { Err(STATUS_INVALID_PARAMETER) } else { Ok((root, String::new())) };
    }
    let buffer = unsafe {
        if guest_x86 {
            name.add(buffer_offset).cast::<u32>().read_unaligned() as usize
        } else {
            name.add(buffer_offset).cast::<usize>().read_unaligned()
        }
    } as *const u16;
    if buffer.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let units: Vec<u16> = (0..usize::from(length / 2))
        .map(|index| unsafe { buffer.add(index).read_unaligned() })
        .collect();
    let name = String::from_utf16_lossy(&units);
    Ok((root, name))
}

#[cfg(target_os = "linux")]
pub unsafe fn open_file32(
    attributes: *const u8, access: u32, share: u32, options: u32,
) -> Result<usize, NtStatus> {
    let (root, name) = unsafe { file_object_name(attributes, true) }?;
    crate::storage::nt_open_existing(root, &name, access, share, options)
}

#[cfg(target_os = "linux")]
pub unsafe fn query_file_attributes(
    attributes: *const u8, output: *mut u8, full: bool, guest_x86: bool,
) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (root, name) = match unsafe { file_object_name(attributes, guest_x86) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let path = if root == 0 { name.strip_prefix("\\??\\").unwrap_or(&name) } else { &name };
    let fields = match crate::storage::nt_path_information(root, path) {
        Ok(fields) => fields,
        Err(status) => return status,
    };
    unsafe {
        if full {
            output.cast::<[u64; 7]>().write_unaligned(fields);
        } else {
            let [created, accessed, modified, changed, _, _, attributes] = fields;
            output.cast::<[u64; 5]>().write_unaligned([created, accessed, modified, changed, attributes]);
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryAttributesFile(attributes: *const u8, output: *mut u8) -> NtStatus {
    unsafe { query_file_attributes(attributes, output, false, false) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryFullAttributesFile(attributes: *const u8, output: *mut u8) -> NtStatus {
    unsafe { query_file_attributes(attributes, output, true, false) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nt_path_attribute_queries_report_basic_and_full_metadata() {
    let path: Vec<u16> = "\\??\\/proc/self/exe".encode_utf16().collect();
    let byte_length = (path.len() * 2) as u16;
    let name = UnicodeString {
        length: byte_length,
        maximum_length: byte_length,
        _padding: 0,
        buffer: path.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        _padding: 0,
        root_directory: 0,
        object_name: &name,
        _attributes: 0x40, // OBJ_CASE_INSENSITIVE
        _padding2: 0,
        _security: 0,
        _security_qos: 0,
    };
    let attributes = std::ptr::from_ref(&attributes).cast();
    let mut basic = [0u64; 5];
    let mut full = [0u64; 7];
    assert_eq!(unsafe { NtQueryAttributesFile(attributes, basic.as_mut_ptr().cast()) }, 0);
    assert_eq!(unsafe { NtQueryFullAttributesFile(attributes, full.as_mut_ptr().cast()) }, 0);
    assert_eq!(basic[..4], full[..4]);
    assert_eq!(basic[4], full[6]);
    assert_eq!(full[5], std::fs::metadata("/proc/self/exe").unwrap().len());
}

/// Fill an `IO_STATUS_BLOCK` (Status dword, Information usize at +8).
unsafe fn write_io_status(io_status: *mut u8, status: NtStatus, information: usize) {
    if io_status.is_null() {
        return;
    }
    unsafe {
        io_status.cast::<i32>().write(status);
        io_status.add(8).cast::<usize>().write(information);
    }
}

/// `NtCreateNamedPipeFile` — the guest creates the console pipe this way.
///
/// Real signature (16 args): `(FileHandle, DesiredAccess, ObjectAttributes,
/// IoStatusBlock, ShareAccess, CreateDisposition, CreateOptions,
/// NamedPipeType, ReadMode, CompletionMode, MaximumInstances, InboundQuota,
/// OutboundQuota, DefaultTimeout, EaList, EaListLength)`. Mead recognizes the
/// console names and hands back the matching pseudo handle.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtCreateNamedPipeFile(
    file_handle: *mut usize,
    desired_access: u32,
    object_attributes: *const u8,
    io_status: *mut u8,
    _share_access: u32,
    _create_disposition: u32,
    _create_options: u32,
    _named_pipe_type: u32,
    _read_mode: u32,
    _completion_mode: u32,
    _maximum_instances: u32,
    _inbound_quota: u32,
    _outbound_quota: u32,
    _default_timeout: *mut i64,
    _ea_list: *mut u8,
    _ea_list_length: u32,
) -> NtStatus {
    if file_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let writing = desired_access & 0x4000_0000 != 0; // GENERIC_WRITE
    let handle = if writing { HANDLE_STDOUT } else { HANDLE_STDIN };
    unsafe { file_handle.write(handle) };
    unsafe { write_io_status(io_status, STATUS_SUCCESS, 0) };
    rt::log!(format_args!(
        "ntdll!NtCreateNamedPipeFile(name={:?}, access=0x{desired_access:X}) -> 0x{handle:X}",
        unsafe { object_name(object_attributes) }.unwrap_or_default()
    ));
    STATUS_SUCCESS
}

/// `NtOpenFile` — used for `CONIN$` / `CONOUT$` and ordinary files.
///
/// Real signature (9 args): `(FileHandle, DesiredAccess, ObjectAttributes,
/// IoStatusBlock, ShareAccess, CreateDisposition, CreateOptions, EaBuffer,
/// EaLength)`. The console names map to the standard streams; other names are
/// not backed by storage yet and fail with `STATUS_OBJECT_NAME_NOT_FOUND`,
/// exactly like a missing path on Windows.
pub unsafe extern "win64" fn NtOpenFile(
    file_handle: *mut usize,
    desired_access: u32,
    object_attributes: *const u8,
    io_status: *mut u8,
    _share_access: u32,
    _create_disposition: u32,
    _create_options: u32,
    _ea_buffer: *mut u8,
    _ea_length: u32,
) -> NtStatus {
    if file_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let name = unsafe { object_name(object_attributes) }.unwrap_or_default();
    let handle = match name.to_ascii_uppercase().as_str() {
        "CONIN$" | "\\DEVICE\\CONDRV\\CONIN$" | "CONSOLE" => HANDLE_STDIN,
        "CONOUT$" | "\\DEVICE\\CONDRV\\CONOUT$" | "CONSOLE-OUT" => HANDLE_STDOUT,
        _ => {
            rt::log!(format_args!("ntdll!NtOpenFile({name:?}) -> not found"));
            unsafe { write_io_status(io_status, STATUS_OBJECT_NAME_NOT_FOUND, 0) };
            rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    };
    let _ = desired_access;
    unsafe { file_handle.write(handle) };
    unsafe { write_io_status(io_status, STATUS_SUCCESS, 0) };
    rt::log!(format_args!("ntdll!NtOpenFile({name:?}) -> 0x{handle:X}"));
    STATUS_SUCCESS
}

/// `NtWriteFile` — write guest bytes to the host descriptor.
///
/// Real signature (9 args). Rust's standard library on Windows reaches this
/// for console I/O; a wrong layout here silently turns a real write into a
/// zero-length one (the `ApcContext` landing in the length slot).
pub unsafe extern "win64" fn NtWriteFile(
    file_handle: usize,
    _event: usize,
    _apc_routine: usize,
    _apc_context: usize,
    io_status: *mut u8,
    buffer: *const u8,
    length: u32,
    _byte_offset: *mut i64,
    _key: *mut u32,
) -> NtStatus {
    if buffer.is_null() {
        unsafe { write_io_status(io_status, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer, length as usize) };
    let result = match host_fd(file_handle) {
        Some(2) => std::io::stderr().write_all(bytes),
        Some(_) => std::io::stdout().write_all(bytes),
        None => {
            rt::log!(format_args!(
                "ntdll!NtWriteFile(handle 0x{file_handle:X}) unknown handle"
            ));
            unsafe { write_io_status(io_status, STATUS_UNSUCCESSFUL, 0) };
            return STATUS_UNSUCCESSFUL;
        }
    };
    match result {
        Ok(()) => {
            unsafe { write_io_status(io_status, STATUS_SUCCESS, length as usize) };
            STATUS_SUCCESS
        }
        Err(err) => {
            rt::log!(format_args!(
                "ntdll!NtWriteFile(fd={}) failed: {err}",
                host_fd(file_handle).unwrap_or(-1)
            ));
            unsafe { write_io_status(io_status, STATUS_UNSUCCESSFUL, 0) };
            STATUS_UNSUCCESSFUL
        }
    }
}

/// `NtReadFile` — read guest bytes from the host descriptor.
///
/// Real signature (9 args), mirroring `NtWriteFile`.
pub unsafe extern "win64" fn NtReadFile(
    file_handle: usize,
    _event: usize,
    _apc_routine: usize,
    _apc_context: usize,
    io_status: *mut u8,
    buffer: *mut u8,
    length: u32,
    _byte_offset: *mut i64,
    _key: *mut u32,
) -> NtStatus {
    if buffer.is_null() || host_fd(file_handle) != Some(0) {
        unsafe { write_io_status(io_status, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    let target = unsafe { std::slice::from_raw_parts_mut(buffer, length as usize) };
    match std::io::stdin().read(target) {
        Ok(count) => {
            unsafe { write_io_status(io_status, STATUS_SUCCESS, count) };
            STATUS_SUCCESS
        }
        Err(err) => {
            rt::log!(format_args!("ntdll!NtReadFile failed: {err}"));
            unsafe { write_io_status(io_status, STATUS_UNSUCCESSFUL, 0) };
            STATUS_UNSUCCESSFUL
        }
    }
}

thread_local! {
    static THREAD_ERROR_MODE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[test]
fn thread_error_mode_translates_flags_and_is_thread_local() {
    use crate::kernel32 as k;
    let mut old = u32::MAX;
    assert_eq!(unsafe { k::SetThreadErrorMode(0x8001, &mut old) }, 1);
    assert_eq!(old, 0);
    assert_eq!(RtlGetThreadErrorMode(), 0x50);
    assert_eq!(std::thread::spawn(|| k::GetThreadErrorMode()).join().unwrap(), 0);
    assert_eq!(unsafe { k::SetThreadErrorMode(4, &mut old) }, 0);
    assert_eq!(old, 0);
    assert_eq!(k::GetThreadErrorMode(), 0x8001);
    assert_eq!(unsafe { RtlSetThreadErrorMode(0x20, &mut old) }, STATUS_SUCCESS);
    assert_eq!(old, 0x50);
    assert_eq!(k::GetThreadErrorMode(), 2);
    assert_eq!(unsafe { k::SetThreadErrorMode(0, std::ptr::null_mut()) }, 1);
}

pub extern "win64" fn RtlGetThreadErrorMode() -> u32 {
    THREAD_ERROR_MODE.get()
}

pub unsafe extern "win64" fn RtlSetThreadErrorMode(mode: u32, old: *mut u32) -> NtStatus {
    if mode & !0x70 != 0 {
        return 0xc000_00efu32 as i32; // STATUS_INVALID_PARAMETER_1
    }
    let previous = THREAD_ERROR_MODE.replace(mode);
    if !old.is_null() {
        unsafe { old.write_unaligned(previous) };
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RtlGetCurrentPeb() -> usize {
    mead_host::linux::GuestThreadEnvironment::active_peb_base()
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RtlGetNtGlobalFlags() -> u32 {
    let peb = RtlGetCurrentPeb();
    if peb == 0 {
        return 0;
    }
    unsafe { ((peb + 0xbc) as *const u32).read_unaligned() }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_peb_queries_use_the_active_x64_environment() {
    let environment = mead_host::linux::GuestThreadEnvironment::new(0x140000000);
    assert_eq!(RtlGetCurrentPeb(), 0);
    let _guard = environment.activate().unwrap();
    let peb = RtlGetCurrentPeb();
    assert_ne!(peb, 0);
    assert_eq!(peb, unsafe { ((environment.teb_base() + 0x60) as *const usize).read_unaligned() });
    unsafe { ((peb + 0xbc) as *mut u32).write_unaligned(0x70) };
    assert_eq!(RtlGetNtGlobalFlags(), 0x70);
}

pub extern "win64" fn RtlGetLastNtStatus() -> NtStatus {
    mead_rt::guest_last_status()
}

pub extern "win64" fn RtlGetLastWin32Error() -> u32 {
    mead_rt::guest_last_error()
}

pub extern "win64" fn RtlSetLastWin32Error(error: u32) {
    mead_rt::set_guest_last_error(error);
}

pub extern "win64" fn RtlSetLastWin32ErrorAndNtStatusFromNtStatus(status: NtStatus) {
    mead_rt::set_guest_last_error(RtlNtStatusToDosError(status));
}

/// `RtlNtStatusToDosError` — map an NTSTATUS to a Win32 error code.
pub extern "win64" fn RtlNtStatusToDosError(status: NtStatus) -> u32 {
    mead_rt::set_guest_last_status(status);
    RtlNtStatusToDosErrorNoTeb(status)
}

pub extern "win64" fn RtlNtStatusToDosErrorNoTeb(status: NtStatus) -> u32 {
    let mut status = status as u32;
    if status & 0x2000_0000 != 0 {
        return status; // Customer-defined values are preserved.
    }
    if status >> 28 == 0xd {
        status &= !0x1000_0000;
    }
    if matches!(status >> 16, 0xc001 | 0x8007 | 0xc007) {
        return status & 0xffff; // Embedded Win32 or legacy facility error.
    }
    match status {
        0 => 0,
        0x102 => 1460, // STATUS_TIMEOUT
        0x103 => 997,  // STATUS_PENDING
        0x8000_0005 => 234, // STATUS_BUFFER_OVERFLOW
        0x8000_0006 => 18,  // STATUS_NO_MORE_FILES
        0xc000_0001 => 31,  // STATUS_UNSUCCESSFUL
        0xc000_0003 => 87, // STATUS_INVALID_INFO_CLASS
        0xc000_0004 => 24, // STATUS_INFO_LENGTH_MISMATCH
        0xc000_0008 => 6,   // STATUS_INVALID_HANDLE
        0xc000_000d => 87,  // STATUS_INVALID_PARAMETER
        0xc000_000f => 2, // STATUS_NO_SUCH_FILE
        0xc000_0011 => 38,  // STATUS_END_OF_FILE
        0xc000_0022 => 5,   // STATUS_ACCESS_DENIED
        0xc000_0023 => 122, // STATUS_BUFFER_TOO_SMALL
        0xc000_0058 => 1305, // STATUS_UNKNOWN_REVISION
        0xc000_0059 => 1306, // STATUS_REVISION_MISMATCH
        0xc000_0078 => 1337, // STATUS_INVALID_SID
        0xc000_0099 => 1344, // STATUS_ALLOTTED_SPACE_EXCEEDED
        0xc000_0077 => 1336, // STATUS_INVALID_ACL
        0xc000_0079 => 1338, // STATUS_INVALID_SECURITY_DESCR
        0xc000_00e7 => 1361, // STATUS_BAD_DESCRIPTOR_FORMAT
        0xc000_0034 => 2,   // STATUS_OBJECT_NAME_NOT_FOUND
        0xc000_009a => 1450, // STATUS_INSUFFICIENT_RESOURCES
        0xc000_00b0 => 233, // STATUS_PIPE_DISCONNECTED
        0xc000_00b1 => 232, // STATUS_PIPE_CLOSING
        0xc000_00b2 => 535, // STATUS_PIPE_CONNECTED
        0xc000_00b3 => 536, // STATUS_PIPE_LISTENING
        0xc000_00b4 => 230, // STATUS_INVALID_READ_MODE
        0xc000_00b5 => 121, // STATUS_IO_TIMEOUT
        0xc000_0103 => 267, // STATUS_NOT_A_DIRECTORY
        0xc000_0120 => 995, // STATUS_CANCELLED
        0xc000_014b => 109, // STATUS_PIPE_BROKEN
        0xc000_0185 => 1117, // STATUS_IO_DEVICE_ERROR
        _ => 317, // ERROR_MR_MID_NOT_FOUND
    }
}

#[test]
fn rtl_last_error_and_status_accessors_share_thread_state() {
    let status = 0xc000_014bu32 as i32;
    RtlSetLastWin32ErrorAndNtStatusFromNtStatus(status);
    assert_eq!(RtlGetLastNtStatus(), status);
    assert_eq!(crate::kernel32::GetLastError(), 109);
    crate::kernel32::SetLastError(5);
    assert_eq!(RtlGetLastWin32Error(), 5);
    assert_eq!(RtlNtStatusToDosErrorNoTeb(0), 0);
    assert_eq!(RtlGetLastNtStatus(), status);
    std::thread::spawn(|| assert_eq!(RtlGetLastNtStatus(), 0)).join().unwrap();
    assert_eq!(RtlNtStatusToDosError(0), 0);
    assert_eq!(RtlGetLastNtStatus(), 0);
    assert_eq!(RtlGetLastWin32Error(), 5);
}

#[test]
fn converts_native_and_embedded_pipe_errors() {
    assert_eq!(RtlNtStatusToDosError(0xc000_014bu32 as i32), 109);
    assert_eq!(RtlNtStatusToDosError(0xc007_0006u32 as i32), 6);
    assert_eq!(RtlNtStatusToDosError(0xd000_0120u32 as i32), 995);
    assert_eq!(RtlNtStatusToDosError(0xe000_0001u32 as i32), 0xe000_0001);
}

// --- cmd.exe ntdll surface --------------------------------------------------

pub extern "win64" fn NtClose(handle: usize) -> NtStatus {
    #[cfg(target_os = "linux")]
    if crate::kernel32::strict_handle_check_enabled() {
        let _ = crate::storage::close_guest_handle(handle);
        return STATUS_SUCCESS;
    }
    let _ = crate::storage::CloseHandle(handle);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtOpenProcessToken(
    _process: usize,
    _desired_access: u32,
    token_handle: *mut usize,
) -> NtStatus {
    let previous_error = rt::guest_last_error();
    let result = unsafe { crate::kernel32::OpenProcessToken(_process, _desired_access, token_handle) };
    let status = if result != 0 {
        STATUS_SUCCESS
    } else if rt::guest_last_error() == 6 {
        0xc000_0008_u32 as i32 // STATUS_INVALID_HANDLE
    } else {
        STATUS_INVALID_PARAMETER
    };
    rt::set_guest_last_error(previous_error);
    status
}

#[cfg(target_os = "linux")]
unsafe fn valid_open_object_attributes(attributes: *const u8) -> bool {
    attributes.is_null()
        || !(unsafe { attributes.cast::<u32>().read_unaligned() } < 48
            || unsafe { attributes.add(8).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(16).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(24).cast::<u32>().read_unaligned() } != 0
            || unsafe { attributes.add(32).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(40).cast::<usize>().read_unaligned() } != 0)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenProcess(
    output: *mut usize, access: u32, attributes: *const u8, client_id: *const usize,
) -> NtStatus {
    if output.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if !unsafe { valid_open_object_attributes(attributes) } {
        return STATUS_INVALID_PARAMETER;
    }
    let pid = unsafe { client_id.read_unaligned() };
    let Ok(pid) = u32::try_from(pid) else { return 0xc000_000bu32 as i32 };
    if pid == 0 {
        return 0xc000_000bu32 as i32; // STATUS_INVALID_CID
    }
    match crate::kernel32::open_query_process(pid, access) {
        Ok(handle) => {
            unsafe { output.write_unaligned(handle) };
            STATUS_SUCCESS
        }
        Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        Err(8) => 0xc000_0017u32 as i32, // STATUS_NO_MEMORY
        Err(_) => 0xc000_000bu32 as i32, // STATUS_INVALID_CID
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenThread(
    output: *mut usize, access: u32, attributes: *const u8, client_id: *const usize,
) -> NtStatus {
    if output.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if !unsafe { valid_open_object_attributes(attributes) } {
        return STATUS_INVALID_PARAMETER;
    }
    let pid = unsafe { client_id.read_unaligned() };
    let tid = unsafe { client_id.add(1).read_unaligned() };
    match crate::kernel32::open_child_thread(pid, tid, access) {
        Ok(handle) => {
            unsafe { output.write_unaligned(handle) };
            STATUS_SUCCESS
        }
        Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        Err(_) => 0xc000_000bu32 as i32, // STATUS_INVALID_CID
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtSetInformationThread(
    thread: usize, class: u32, information: *const u8, length: u32,
) -> NtStatus {
    const THREAD_IMPERSONATION_TOKEN: u32 = 5;
    if class != THREAD_IMPERSONATION_TOKEN {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if length as usize != std::mem::size_of::<usize>() {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let thread = if thread == (-2isize) as usize { crate::kernel32::CURRENT_THREAD } else { thread };
    let token = unsafe { information.cast::<usize>().read_unaligned() };
    let previous = rt::guest_last_error();
    let result = unsafe { crate::kernel32::linux_tokens::SetThreadToken(&thread, token) };
    let status = match (result, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        (_, 6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
        (_, 50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
        (_, 109) => 0xc000_014bu32 as i32, // STATUS_PIPE_BROKEN
        (_, 1349) => 0xc000_00a8u32 as i32, // STATUS_BAD_TOKEN_TYPE
        _ => STATUS_INVALID_PARAMETER,
    };
    rt::set_guest_last_error(previous);
    status
}

pub unsafe extern "win64" fn NtOpenThreadToken(
    _thread: usize,
    _desired_access: u32,
    _open_as_self: u32,
    token_handle: *mut usize,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    {
        let previous = rt::guest_last_error();
        let result = unsafe {
            crate::kernel32::linux_tokens::OpenThreadToken(
                _thread, _desired_access, _open_as_self as i32, token_handle,
            )
        };
        let status = match (result, rt::guest_last_error()) {
            (1, _) => STATUS_SUCCESS,
            (_, 5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
            (_, 6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
            (_, 1008) => 0xc000_007cu32 as i32, // STATUS_NO_TOKEN
            (_, 50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
            (_, 8) => 0xc000_0017u32 as i32, // STATUS_NO_MEMORY
            _ => STATUS_INVALID_PARAMETER,
        };
        rt::set_guest_last_error(previous);
        return status;
    }
    #[cfg(not(target_os = "linux"))]
    {
    if !token_handle.is_null() {
        token_handle.write(0);
    }
    0xC000_007Cu32 as i32 // STATUS_NO_TOKEN
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenProcessTokenEx(
    process: usize, access: u32, attributes: u32, token: *mut usize,
) -> NtStatus {
    if token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { token.write_unaligned(0) };
    if attributes != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { NtOpenProcessToken(process, access, token) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenThreadTokenEx(
    thread: usize, access: u32, open_as_self: u32, attributes: u32, token: *mut usize,
) -> NtStatus {
    if token.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { token.write_unaligned(0) };
    if attributes != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { NtOpenThreadToken(thread, access, open_as_self, token) }
}

pub unsafe extern "win64" fn NtQueryInformationToken(
    _token: usize,
    _info_class: u32,
    info: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if matches!(_info_class, 1 | 2 | 3 | 6 | 8 | 9 | 10 | 11 | 21 | 25 | 28 | 40) {
        let previous_error = rt::guest_last_error();
        let result = unsafe { crate::kernel32::GetTokenInformation(_token, _info_class, info, info_len, return_len) };
        let status = match (result, rt::guest_last_error()) {
            (1, _) => STATUS_SUCCESS,
            (_, 122) => 0xc000_0023_u32 as i32, // STATUS_BUFFER_TOO_SMALL
            (_, 5) => 0xc000_0022_u32 as i32, // STATUS_ACCESS_DENIED
            (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
            _ => STATUS_INVALID_PARAMETER,
        };
        rt::set_guest_last_error(previous_error);
        return status;
    }
    if !return_len.is_null() {
        return_len.write(4);
    }
    if info.is_null() || info_len < 4 {
        return 0xC000_0023u32 as i32; // STATUS_BUFFER_TOO_SMALL
    }
    std::ptr::write_bytes(info, 0, info_len as usize);
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
unsafe fn query_process_string_information(
    process: usize, class: u32, info: *mut u8, capacity: u32, returned: *mut u32, guest_x86: bool,
) -> NtStatus {
    let value = match class {
        27 => crate::kernel32::process_image_name(process, 1),
        43 => crate::kernel32::process_image_name(process, 0),
        60 => crate::kernel32::process_command_line(process),
        _ => return 0xc000_0003u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    let path = match value {
        Ok(path) => path,
        Err(6) => return 0xc000_0008u32 as i32,
        Err(50) => return 0xc000_00bbu32 as i32,
        Err(_) => return 0xc000_000fu32 as i32,
    };
    let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let Ok(bytes) = u16::try_from(path.len().saturating_mul(2)) else {
        return 0xc000_0106u32 as i32; // STATUS_NAME_TOO_LONG
    };
    let header = if guest_x86 { 8 } else { 16 };
    let required = header + u32::from(bytes);
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required) };
    }
    if capacity < required {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        info.write_bytes(0, header as usize);
        info.cast::<[u16; 2]>().write_unaligned([bytes - 2, bytes]);
        let text = info.add(header as usize).cast::<u16>();
        if guest_x86 {
            info.add(4).cast::<u32>().write_unaligned(text as u32);
        } else {
            info.add(8).cast::<usize>().write_unaligned(text as usize);
        }
        std::ptr::copy_nonoverlapping(path.as_ptr(), text, path.len());
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn query_process_information_linux(
    process: usize, class: u32, info: *mut u8, capacity: u32, returned: *mut u32, guest_x86: bool,
) -> Option<NtStatus> {
    if class == 0 && !guest_x86 {
        let peb = mead_host::linux::GuestThreadEnvironment::active_peb_base();
        return Some(unsafe { query_basic_process_information(process, info, capacity, returned, false, peb) });
    }
    if matches!(class, 27 | 43 | 60) {
        return Some(unsafe { query_process_string_information(process, class, info, capacity, returned, guest_x86) });
    }
    if class == 23 { // ProcessDeviceMap
        return Some(unsafe { query_process_device_map(process, info, capacity, returned) });
    }
    let required = match class {
        2 => 48, // ProcessIoCounters
        3 => match (guest_x86, capacity) { // ProcessVmCounters
            (true, 44) => 44,
            (true, _) => 48,
            (false, 88) => 88,
            (false, _) => 96,
        },
        4 => 32, // ProcessTimes
        18 => 2, // ProcessPriorityClass
        12 | 20 | 24 => 4, // ProcessDefaultHardErrorMode, ProcessHandleCount, ProcessSessionInformation
        21 => if guest_x86 { 4 } else { 8 }, // ProcessAffinityMask
        _ => return None,
    };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required) };
    }
    if capacity != required {
        return Some(0xc000_0004u32 as i32); // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return Some(0xc000_0005u32 as i32); // STATUS_ACCESS_VIOLATION
    }
    let process = if process == usize::MAX { crate::kernel32::GetCurrentProcess() } else { process };
    let previous_error = rt::guest_last_error();
    let mut data = [0u64; 6];
    let success = unsafe {
        use crate::kernel32 as k;
        match class {
            2 => k::GetProcessIoCounters(process, &mut data),
            3 => k::write_vm_counters(process, info, required, guest_x86),
            4 => {
                let [creation, exit, kernel, user, ..] = &mut data;
                k::GetProcessTimes(process, creation, exit, kernel, user)
            }
            12 => {
                let pid = k::GetProcessId(process);
                if pid == k::GetCurrentProcessId() {
                    data[0] = u64::from(k::GetErrorMode());
                    1
                } else {
                    if pid != 0 {
                        rt::set_guest_last_error(5);
                    }
                    0
                }
            }
            18 => match k::process_priority_class(process) {
                Some((class, _)) => {
                    data[0] = u64::from(class) << 8; // Foreground is false.
                    1
                }
                None => 0,
            },
            20 | 24 => {
                let mut value = 0;
                let result = if class == 20 {
                    k::GetProcessHandleCount(process, &mut value)
                } else {
                    let pid = k::GetProcessId(process);
                    if pid == 0 { 0 } else { k::ProcessIdToSessionId(pid, &mut value) }
                };
                data[0] = u64::from(value);
                result
            }
            21 if guest_x86 => {
                let (mut mask, mut system) = (0, 0);
                let result = k::GetProcessAffinityMask32(process, &mut mask, &mut system);
                data[0] = u64::from(mask);
                result
            }
            21 => {
                let (mut mask, mut system) = (0, 0);
                let result = k::GetProcessAffinityMask(process, &mut mask, &mut system);
                data[0] = mask as u64;
                result
            }
            _ => unreachable!(),
        }
    };
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous_error);
    if success == 0 {
        return Some(match error {
            6 => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
            5 => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
            _ => 0xc000_0001u32 as i32, // STATUS_UNSUCCESSFUL
        });
    }
    if class != 3 {
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().cast::<u8>(), info, required as usize) };
    }
    Some(STATUS_SUCCESS)
}

#[cfg(target_os = "linux")]
unsafe fn query_process_device_map(
    process: usize, info: *mut u8, capacity: u32, returned: *mut u32,
) -> NtStatus {
    // The query arm is a ULONG and 32 drive-type bytes on both guest ABIs.
    const SIZE: u32 = 36;
    if !returned.is_null() {
        unsafe { returned.write_unaligned(SIZE) };
    }
    if capacity < SIZE {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    let previous_error = rt::guest_last_error();
    let pid = crate::kernel32::GetProcessId(process);
    rt::set_guest_last_error(previous_error);
    if pid == 0 {
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    }
    let mask = crate::storage::GetLogicalDrives();
    let types: [u8; 32] = std::array::from_fn(|drive| {
        // Mead drive mappings are exposed as fixed disks.
        if mask & (1 << drive) != 0 { 3 } else { 0 }
    });
    unsafe {
        info.cast::<u32>().write_unaligned(mask);
        info.add(4).cast::<[u8; 32]>().write_unaligned(types);
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn query_basic_process_information(
    process: usize, info: *mut u8, capacity: u32, returned: *mut u32,
    guest_x86: bool, current_peb: usize,
) -> NtStatus {
    let required = if guest_x86 { 24 } else { 48 };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required) };
    }
    if capacity != required {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if info.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    use crate::kernel32 as k;
    let previous = rt::guest_last_error();
    let pid = k::GetProcessId(process);
    if pid == 0 {
        rt::set_guest_last_error(previous);
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    }
    let current = k::GetCurrentProcessId();
    let (peb, exit, parent) = if pid == current {
        (current_peb, 259, unsafe { libc::getppid() } as u32)
    } else if let Some((_, peb, exit)) = k::child_basic_information(process) {
        (peb, exit, current)
    } else {
        let mut exit = 259;
        unsafe { k::GetExitCodeProcess(process, &mut exit) };
        (0, exit, 0)
    };
    let priority = match k::GetPriorityClass(process) {
        0x40 => 4,
        0x4000 => 6,
        0x8000 => 10,
        0x80 => 13,
        0x100 => 24,
        _ => 8,
    };
    let mut affinity = 0;
    if guest_x86 {
        let (mut mask, mut system) = (0, 0);
        unsafe { k::GetProcessAffinityMask32(process, &mut mask, &mut system) };
        affinity = mask as usize;
    } else {
        let mut system = 0;
        unsafe { k::GetProcessAffinityMask(process, &mut affinity, &mut system) };
    }
    rt::set_guest_last_error(previous);
    if guest_x86 {
        let peb = u32::try_from(peb).unwrap_or(0);
        unsafe { info.cast::<[u32; 6]>().write_unaligned([exit, peb, affinity as u32, priority, pid, parent]) };
    } else {
        unsafe { info.cast::<[u64; 6]>().write_unaligned([
            u64::from(exit), peb as u64, affinity as u64, u64::from(priority), u64::from(pid), u64::from(parent),
        ]) };
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQueryInformationProcess(
    _process: usize,
    _info_class: u32,
    info: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if let Some(status) = unsafe {
        query_process_information_linux(_process, _info_class, info, info_len, return_len, false)
    } {
        return status;
    }
    #[cfg(target_os = "linux")]
    if _info_class == 58 { // ProcessHandleTable
        if _process != crate::kernel32::GetCurrentProcess() {
            return if crate::kernel32::GetProcessId(_process) == 0 {
                0xc000_0008u32 as i32 // STATUS_INVALID_HANDLE
            } else {
                0xc000_0022u32 as i32 // STATUS_ACCESS_DENIED
            };
        }
        if info.is_null() && info_len >= 4 {
            return STATUS_INVALID_PARAMETER;
        }
        let handles = crate::kernel32::current_process_handle_table();
        let capacity = info_len as usize / size_of::<u32>();
        let entries = handles.len().min(capacity);
        for (index, &handle) in handles[..entries].iter().enumerate() {
            unsafe { info.cast::<u32>().add(index).write_unaligned(handle) };
        }
        if !return_len.is_null() {
            unsafe { return_len.write_unaligned((entries * size_of::<u32>()) as u32) };
        }
        return STATUS_SUCCESS;
    }
    if !info.is_null() && info_len > 0 {
        std::ptr::write_bytes(info, 0, info_len as usize);
    }
    if !return_len.is_null() {
        return_len.write(info_len);
    }
    STATUS_SUCCESS
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn native_hard_error_mode_round_trips_through_win32() {
    use crate::kernel32 as k;
    let old = k::SetErrorMode(1);
    let result = (|| {
        for x86 in [false, true] {
            let mut output = [u32::MAX; 2];
            let mut returned = 0;
            assert_eq!(unsafe {
                query_process_information_linux(
                    usize::MAX, 12, output.as_mut_ptr().cast(), 4, &mut returned, x86,
                )
            }, Some(STATUS_SUCCESS));
            assert_eq!(returned, 4);
            assert_eq!(output, [1 | (old & 4), u32::MAX]);
        }
        let mode = 0x8000u32;
        unsafe { NtSetInformationProcess(usize::MAX, 12, std::ptr::from_ref(&mode).cast(), 4) }
    })();
    let observed = k::SetErrorMode(old);
    assert_eq!(result, STATUS_SUCCESS);
    assert_eq!(observed, 0x8000 | (old & 4));
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn process_device_map_reports_configured_drive_mask_and_types() {
    let mask = crate::storage::GetLogicalDrives();
    for x86 in [false, true] {
        let mut output = [0xffu8; 40];
        let mut returned = 0;
        let query = |output: &mut [u8], returned: &mut u32| unsafe {
            query_process_information_linux(usize::MAX, 23, output.as_mut_ptr(), output.len() as u32, returned, x86)
        };
        assert_eq!(query(&mut output[..35], &mut returned), Some(0xc000_0004u32 as i32));
        assert_eq!(returned, 36);
        assert_eq!(output, [0xff; 40]);
        assert_eq!(query(&mut output, &mut returned), Some(STATUS_SUCCESS));
        assert_eq!(returned, 36);
        assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), mask);
        for (index, value) in output[4..36].iter().copied().enumerate() {
            assert_eq!(value, if mask & (1 << index) != 0 { 3 } else { 0 });
        }
        assert_eq!(&output[36..], &[0xff; 4]);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn basic_process_information_returns_guest_peb_and_process_identity() {
    let environment = mead_host::linux::GuestThreadEnvironment::new(0);
    let _active = environment.activate().unwrap();
    let mut result = [u64::MAX; 7];
    let mut returned = 0;
    assert_eq!(unsafe {
        NtQueryInformationProcess(usize::MAX, 0, result.as_mut_ptr().cast(), 48, &mut returned)
    }, STATUS_SUCCESS);
    assert_eq!(returned, 48);
    assert_eq!(result[0], 259);
    assert_eq!(result[1], environment.peb_base() as u64);
    assert_ne!(result[2], 0);
    assert_eq!(result[4], u64::from(crate::kernel32::GetCurrentProcessId()));
    assert_eq!(result[6], u64::MAX);
    let mut x86 = [u32::MAX; 7];
    assert_eq!(unsafe {
        query_basic_process_information(usize::MAX, x86.as_mut_ptr().cast(), 24, &mut returned, true, 0x1234_0000)
    }, STATUS_SUCCESS);
    assert_eq!(returned, 24);
    assert_eq!(x86[1], 0x1234_0000);
    assert_eq!(x86[4], result[4] as u32);
    assert_eq!(x86[6], u32::MAX);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn native_process_counters_return_real_data_and_preserve_last_error() {
    let mut data = [u64::MAX; 7];
    let mut returned = 0;
    let query = |process, class, data: &mut [u64; 7], size, returned: &mut u32| unsafe {
        NtQueryInformationProcess(process, class, data.as_mut_ptr().cast(), size, returned)
    };
    assert_eq!(query(usize::MAX, 4, &mut data, 16, &mut returned), 0xc000_0004u32 as i32);
    assert_eq!(returned, 32);
    assert_eq!(data, [u64::MAX; 7]);
    rt::set_guest_last_error(123);
    assert_eq!(query(0, 4, &mut data, 32, &mut returned), 0xc000_0008u32 as i32);
    assert_eq!(rt::guest_last_error(), 123);
    assert_eq!(query(usize::MAX, 4, &mut data, 32, &mut returned), STATUS_SUCCESS);
    assert!(data[0] != 0 && data[0] != u64::MAX);
    assert_eq!(data[1], 0);
    assert_eq!(data[4], u64::MAX);
    assert_eq!(query(usize::MAX, 2, &mut data, 48, &mut returned), STATUS_SUCCESS);
    assert_eq!(returned, 48);
    assert!(data[0] > 0 && data[3] > 0);
    assert_eq!(data[6], u64::MAX);
    for guest_x86 in [false, true] {
        let mut priority = [0xff; 3];
        assert_eq!(unsafe {
            query_process_information_linux(
                usize::MAX, 18, priority.as_mut_ptr(), 2, &mut returned, guest_x86,
            )
        }, Some(STATUS_SUCCESS));
        assert_eq!(returned, 2);
        assert_eq!(priority[0], 0);
        let flags = [0, 0x40, 0x20, 0x80, 0x100, 0x4000, 0x8000];
        assert_eq!(flags[priority[1] as usize], crate::kernel32::GetPriorityClass(usize::MAX));
        assert_eq!(priority[2], 0xff);
        if priority[1] != 4 {
            assert_eq!(unsafe { NtSetInformationProcess(usize::MAX, 18, priority.as_ptr(), 2) }, STATUS_SUCCESS);
        }
        assert_eq!(unsafe { NtSetInformationProcess(0, 18, [0, 2].as_ptr(), 2) } as u32, 0xc000_0008);
        for (class, length) in [(20, 4), (21, if guest_x86 { 4 } else { 8 }), (24, 4)] {
            let mut bytes = [0xff; 16];
            assert_eq!(unsafe {
                query_process_information_linux(
                    usize::MAX, class, bytes.as_mut_ptr(), length, &mut returned, guest_x86,
                )
            }, Some(STATUS_SUCCESS));
            assert_eq!(returned, length);
            assert!(bytes[length as usize..].iter().all(|&byte| byte == 0xff));
            let low = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            if class == 24 {
                assert_eq!(low, 1);
            } else if class == 21 {
                assert_ne!(low, 0);
            }
        }
    }
    assert_eq!(rt::guest_last_error(), 123);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn native_vm_counters_use_both_guest_layouts() {
    for (x86, length, word) in [(false, 88, 8), (false, 96, 8), (true, 44, 4), (true, 48, 4)] {
        let mut bytes = [0xffu8; 104];
        let mut returned = 0;
        assert_eq!(unsafe {
            query_process_information_linux(
                usize::MAX, 3, bytes.as_mut_ptr(), length, &mut returned, x86,
            )
        }, Some(STATUS_SUCCESS));
        assert_eq!(returned, length);
        let value = |index| {
            let mut slot = [0; 8];
            slot[..word].copy_from_slice(&bytes[index * word..(index + 1) * word]);
            u64::from_le_bytes(slot)
        };
        assert!(value(0) >= value(1) && value(1) > 0);
        assert!(value(3) >= value(4) && value(4) > 0);
        if !x86 {
            assert_eq!(&bytes[20..24], &[0; 4]);
        }
        if length as usize == word * 12 {
            assert_eq!(value(9), value(11)); // PagefileUsage and PrivateUsage
        }
        assert!(bytes[length as usize..].iter().all(|&byte| byte == 0xff));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn process_handle_table_lists_live_handles_and_reports_bytes_written() {
    let handle = unsafe { crate::sync::CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    assert_ne!(handle, 0);
    let process = crate::kernel32::GetCurrentProcess();
    let mut count = 0;
    assert_eq!(unsafe { crate::kernel32::GetProcessHandleCount(process, &mut count) }, 1);
    assert_ne!(count, 0);
    let mut handles = vec![0u32; count as usize + 1000];
    let mut returned = 0;
    let query = |handles: &mut [u32], returned: &mut u32| unsafe {
        NtQueryInformationProcess(
            process, 58, handles.as_mut_ptr().cast(), size_of_val(handles) as u32, returned,
        )
    };
    assert_eq!(query(&mut handles, &mut returned), STATUS_SUCCESS);
    assert!(handles[..returned as usize / 4].contains(&(handle as u32)));
    assert_eq!(query(&mut handles[..1], &mut returned), STATUS_SUCCESS);
    assert_eq!(returned, 4);
    assert_eq!(crate::storage::CloseHandle(handle), 1);
    assert_eq!(query(&mut handles, &mut returned), STATUS_SUCCESS);
    assert!(!handles[..returned as usize / 4].contains(&(handle as u32)));
}

pub unsafe extern "win64" fn NtSetInformationProcess(
    _process: usize,
    _info_class: u32,
    _info: *const u8,
    _info_len: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if _info_class == 21 {
        return unsafe { set_process_affinity_information(_process, _info, _info_len, false) };
    }
    #[cfg(target_os = "linux")]
    if _info_class == 12 {
        if _info_len != 4 {
            return STATUS_INVALID_PARAMETER;
        }
        if _info.is_null() {
            return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
        }
        if _process != crate::kernel32::GetCurrentProcess() {
            let previous = rt::guest_last_error();
            let pid = crate::kernel32::GetProcessId(_process);
            rt::set_guest_last_error(previous);
            return if pid == 0 { 0xc000_0008u32 as i32 } else { 0xc000_0022u32 as i32 };
        }
        crate::kernel32::SetErrorMode(unsafe { _info.cast::<u32>().read_unaligned() });
        return STATUS_SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if _info_class == 18 {
        if _info_len != 2 {
            return 0xc000_0004u32 as i32;
        }
        if _info.is_null() {
            return 0xc000_0005u32 as i32;
        }
        let class = match unsafe { _info.add(1).read() } {
            1 => 0x40,
            2 => 0x20,
            3 => 0x80,
            4 => 0x100,
            5 => 0x4000,
            6 => 0x8000,
            _ => return STATUS_INVALID_PARAMETER,
        };
        let previous = rt::guest_last_error();
        let result = crate::kernel32::SetPriorityClass(_process, class);
        let error = rt::guest_last_error();
        rt::set_guest_last_error(previous);
        return if result != 0 { STATUS_SUCCESS } else {
            match error {
                5 => 0xc000_0022u32 as i32,
                6 => 0xc000_0008u32 as i32,
                50 => 0xc000_00bbu32 as i32,
                87 => STATUS_INVALID_PARAMETER,
                _ => STATUS_UNSUCCESSFUL,
            }
        };
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn set_process_affinity_information(
    process: usize, info: *const u8, length: u32, x86: bool,
) -> NtStatus {
    if length != if x86 { 4 } else { 8 } {
        return STATUS_INVALID_PARAMETER;
    }
    if info.is_null() {
        return 0xc000_0005u32 as i32;
    }
    let previous = rt::guest_last_error();
    let result = unsafe {
        if x86 {
            crate::kernel32::SetProcessAffinityMask32(process, info.cast::<u32>().read_unaligned())
        } else {
            crate::kernel32::SetProcessAffinityMask(process, info.cast::<usize>().read_unaligned())
        }
    };
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous);
    if result != 0 {
        return STATUS_SUCCESS;
    }
    match error {
        5 => 0xc000_0022u32 as i32,
        6 => 0xc000_0008u32 as i32,
        87 => STATUS_INVALID_PARAMETER,
        _ => STATUS_UNSUCCESSFUL,
    }
}

pub unsafe extern "win64" fn NtQueryVolumeInformationFile(
    _file: usize,
    io_status: *mut u8,
    fs_info: *mut u8,
    length: u32,
    _fs_info_class: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    {
        let result = (|| {
            let size = match _fs_info_class {
                1 => 24, // FileFsVolumeInformation
                3 => 24, // FileFsSizeInformation
                4 => 8, // FileFsDeviceInformation
                5 => 16, // FileFsAttributeInformation
                7 => 32, // FileFsFullSizeInformation
                _ => return Err(0xc000_0003u32 as i32), // STATUS_INVALID_INFO_CLASS
            };
            if io_status.is_null() || fs_info.is_null() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if length < size {
                return Err(0xc000_0004u32 as i32); // STATUS_INFO_LENGTH_MISMATCH
            }
            if _fs_info_class == 4 {
                let fields = crate::storage::disk_device_information(_file)
                    .map_err(volume_information_error)?;
                unsafe { fs_info.cast::<[u32; 2]>().write_unaligned(fields) };
                return Ok((STATUS_SUCCESS, size as usize));
            }
            if matches!(_fs_info_class, 1 | 5) {
                if crate::storage::disk_handle_access(_file).is_none() {
                    return Err(0xc000_0008u32 as i32); // STATUS_INVALID_HANDLE
                }
                return Ok(unsafe { write_volume_identity(fs_info, length as usize, _fs_info_class == 1) });
            }
            let space = crate::storage::disk_volume_space(_file).map_err(volume_information_error)?;
            let sector = if space.unit % 512 == 0 { 512 } else { space.unit.max(1) };
            unsafe {
                fs_info.cast::<u64>().write_unaligned(space.total);
                fs_info.add(8).cast::<u64>().write_unaligned(space.available);
                if size == 32 {
                    fs_info.add(16).cast::<u64>().write_unaligned(space.free);
                }
                fs_info.add(size as usize - 8).cast::<[u32; 2]>()
                    .write_unaligned([(space.unit / sector) as u32, sector as u32]);
            }
            Ok((STATUS_SUCCESS, size as usize))
        })();
        let (status, transferred) = match result {
            Ok(result) => result,
            Err(status) => (status, 0),
        };
        unsafe { write_io_status(io_status, status, transferred) };
        status
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !fs_info.is_null() && length > 0 {
            unsafe { std::ptr::write_bytes(fs_info, 0, length as usize) };
        }
        unsafe { write_io_status(io_status, STATUS_SUCCESS, 0) };
        STATUS_SUCCESS
    }
}

#[cfg(target_os = "linux")]
fn volume_information_error(error: u32) -> NtStatus {
    match error {
        6 => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
        5 => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        _ => STATUS_UNSUCCESSFUL,
    }
}

#[cfg(target_os = "linux")]
unsafe fn write_volume_identity(output: *mut u8, capacity: usize, volume: bool) -> (NtStatus, usize) {
    use crate::storage;

    let (prefix, name) = if volume {
        let label = storage::VOLUME_LABEL;
        unsafe {
            output.cast::<u64>().write_unaligned(0); // VolumeCreationTime
            output.add(8).cast::<u32>().write_unaligned(storage::VOLUME_SERIAL);
            output.add(12).cast::<u32>().write_unaligned((label.len() * 2) as u32);
            output.add(16).cast::<u16>().write_unaligned(0); // SupportsObjects and padding
        }
        (18, label)
    } else {
        let name = storage::VOLUME_FILESYSTEM;
        unsafe {
            output.cast::<[u32; 3]>().write_unaligned([
                storage::VOLUME_ATTRIBUTES, storage::VOLUME_MAX_COMPONENT, (name.len() * 2) as u32,
            ]);
        }
        (12, name)
    };
    let units = (capacity - prefix) / 2;
    let mut size = prefix;
    for (index, unit) in name.encode_utf16().enumerate() {
        if index == units {
            return (0x8000_0005u32 as i32, size); // STATUS_BUFFER_OVERFLOW
        }
        unsafe { output.add(size).cast::<u16>().write_unaligned(unit) };
        size += 2;
    }
    (STATUS_SUCCESS, size)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtFlushProcessWriteBuffers() -> NtStatus {
    static PRIVATE_REGISTERED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    fn barrier(command: libc::c_int) -> bool {
        unsafe { libc::syscall(libc::SYS_membarrier, command, 0, 0) == 0 }
    }

    let registered = *PRIVATE_REGISTERED.get_or_init(|| {
        barrier(libc::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED)
    });
    if (registered && barrier(libc::MEMBARRIER_CMD_PRIVATE_EXPEDITED))
        || barrier(libc::MEMBARRIER_CMD_GLOBAL)
    {
        0 // STATUS_SUCCESS
    } else {
        0xc000_00bbu32 as i32 // STATUS_NOT_SUPPORTED
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtFlushBuffersFile(file: usize, io_status: *mut u8) -> NtStatus {
    unsafe { NtFlushBuffersFileEx(file, 0, std::ptr::null(), 0, io_status) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtFlushBuffersFileEx(
    file: usize, flags: u32, parameters: *const u8, parameter_size: u32, io_status: *mut u8,
) -> NtStatus {
    if io_status.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let status = if !parameters.is_null() || parameter_size != 0 {
        STATUS_INVALID_PARAMETER
    } else {
        match flags {
            0 | 4 => match crate::storage::flush_disk_buffers(file, flags == 4) {
                Ok(()) => STATUS_SUCCESS,
                Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
                Err(6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
                Err(50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
                Err(87) => STATUS_INVALID_PARAMETER,
                Err(112) => 0xc000_007fu32 as i32, // STATUS_DISK_FULL
                Err(_) => STATUS_UNSUCCESSFUL,
            },
            1 | 2 => 0xc000_00bbu32 as i32, // Linux lacks equivalent file-wide no-sync flushes.
            _ => STATUS_INVALID_PARAMETER,
        }
    };
    unsafe { write_io_status(io_status, status, 0) };
    status
}

pub unsafe extern "win64" fn NtSetInformationFile(
    _file: usize,
    io_status: *mut u8,
    _file_info: *const u8,
    _length: u32,
    _file_info_class: u32,
) -> NtStatus {
    #[cfg(target_os = "linux")]
    if matches!(_file_info_class, 4 | 13 | 14 | 19 | 20 | 71) {
        use crate::storage;
        let minimum = match _file_info_class {
            4 => 40,
            13 => 1,
            71 => 4,
            _ => 8,
        };
        let status = if _file_info.is_null() {
            STATUS_INVALID_PARAMETER
        } else if _length < minimum {
            0xc000_0004u32 as i32 // STATUS_INFO_LENGTH_MISMATCH
        } else if _file_info_class == 14 { // FilePositionInformation
            let offset = unsafe { _file_info.cast::<i64>().read_unaligned() };
            match storage::crt_seek(_file, offset, 0, i64::MAX as u64) {
                Ok(_) => STATUS_SUCCESS,
                Err(error) => match error.kind() {
                    std::io::ErrorKind::NotSeekable => 0xc000_0008u32 as i32,
                    std::io::ErrorKind::InvalidInput => STATUS_INVALID_PARAMETER,
                    _ => STATUS_UNSUCCESSFUL,
                },
            }
        } else {
            let previous_error = rt::guest_last_error();
            let class = match _file_info_class {
                4 => 0, // FileBasicInformation
                13 => 4, // FileDispositionInformation
                19 => 5, // FileAllocationInformation
                71 => 23, // FileCaseSensitiveInformation
                20 => 6, // FileEndOfFileInformation
                _ => unreachable!(),
            };
            let result = unsafe { storage::SetFileInformationByHandle(_file, class, _file_info, _length) };
            let error = rt::guest_last_error();
            rt::set_guest_last_error(previous_error);
            match (result, error) {
                (1, _) => STATUS_SUCCESS,
                (_, 5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
                (_, 6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
                (_, 50) => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
                (_, 87) => STATUS_INVALID_PARAMETER,
                (_, 267) => 0xc000_0103u32 as i32, // STATUS_NOT_A_DIRECTORY
                (_, 112) => 0xc000_007fu32 as i32, // STATUS_DISK_FULL
                _ => STATUS_UNSUCCESSFUL,
            }
        };
        unsafe { write_io_status(io_status, status, 0) };
        return status;
    }
    write_io_status(io_status, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtFsControlFile(
    _file: usize,
    _event: usize,
    _apc_routine: usize,
    _apc_context: usize,
    io_status: *mut u8,
    _fs_control_code: u32,
    _input_buffer: *const u8,
    _input_length: u32,
    _output_buffer: *mut u8,
    _output_length: u32,
) -> NtStatus {
    if crate::storage::supports_file_control(_fs_control_code) {
        if io_status.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        if _apc_routine != 0 {
            let status = 0xc000_00bbu32 as i32; // STATUS_NOT_SUPPORTED
            unsafe { write_io_status(io_status, status, 0) };
            return status;
        }
        let result = unsafe {
            crate::storage::file_control(_file, _fs_control_code, _input_buffer, _input_length,
                _output_buffer, _output_length)
        };
        let (status, bytes) = match result {
            Ok(bytes) => (STATUS_SUCCESS, bytes),
            Err((error, bytes)) => {
                let status = match error {
                    1 => 0xc000_0010u32 as i32, // STATUS_INVALID_DEVICE_REQUEST
                    5 => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
                    6 => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
                    50 => 0xc000_00bbu32 as i32, // STATUS_NOT_SUPPORTED
                    87 => STATUS_INVALID_PARAMETER,
                    122 => 0xc000_0023u32 as i32, // STATUS_BUFFER_TOO_SMALL
                    234 => 0x8000_0005u32 as i32, // STATUS_BUFFER_OVERFLOW
                    _ => STATUS_UNSUCCESSFUL,
                };
                (status, bytes)
            }
        };
        unsafe { write_io_status(io_status, status, bytes as usize) };
        if _event != 0 {
            let previous_error = rt::guest_last_error();
            crate::sync::SetEvent(_event);
            rt::set_guest_last_error(previous_error);
        }
        return status;
    }
    write_io_status(io_status, STATUS_UNSUCCESSFUL, 0);
    STATUS_UNSUCCESSFUL
}

pub unsafe extern "win64" fn NtCancelSynchronousIoFile(
    _thread: usize,
    _io_request: *const u8,
    io_status: *mut u8,
) -> NtStatus {
    write_io_status(io_status, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQueryPerformanceCounter(counter: *mut i64, frequency: *mut i64) -> NtStatus {
    const ACCESS_VIOLATION: NtStatus = 0xc000_0005u32 as i32;
    if counter.is_null() {
        return ACCESS_VIOLATION;
    }
    let mut ticks = 0;
    if unsafe { crate::host::QueryPerformanceCounter(&mut ticks) } == 0 {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe { counter.write_unaligned(ticks) };
    if !frequency.is_null() {
        unsafe { frequency.write_unaligned(crate::host::performance_frequency()) };
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn NtQuerySystemTime(output: *mut u64) -> NtStatus {
    if output.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    unsafe { output.write_unaligned(RtlGetSystemTimePrecise()) };
    STATUS_SUCCESS
}

#[cfg(any(windows, target_os = "linux"))]
pub unsafe extern "win64" fn RtlTimeToTimeFields(time: *const i64, fields: *mut i16) {
    if time.is_null() || fields.is_null() || unsafe { time.read_unaligned() } < 0 {
        return;
    }
    let previous_error = rt::guest_last_error();
    let mut system = [0u16; 8];
    let success = unsafe { crate::kernel32::FileTimeToSystemTime(time.cast(), system.as_mut_ptr()) };
    rt::set_guest_last_error(previous_error);
    if success != 0 && system[0] <= i16::MAX as u16 {
        let [year, month, weekday, day, hour, minute, second, millis] = system;
        unsafe {
            fields.cast::<[u16; 8]>()
                .write_unaligned([year, month, day, hour, minute, second, millis, weekday]);
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub unsafe extern "win64" fn RtlTimeFieldsToTime(fields: *const i16, time: *mut i64) -> u8 {
    if fields.is_null() || time.is_null() {
        return 0;
    }
    let [year, month, day, hour, minute, second, millis, _] =
        unsafe { fields.cast::<[i16; 8]>().read_unaligned() };
    if year < 1601 || [month, day, hour, minute, second, millis].iter().any(|&value| value < 0) {
        return 0;
    }
    let system = [year, month, 0, day, hour, minute, second, millis].map(|value| value as u16);
    let previous_error = rt::guest_last_error();
    let success = unsafe { crate::kernel32::SystemTimeToFileTime(system.as_ptr(), time.cast()) };
    rt::set_guest_last_error(previous_error);
    u8::from(success != 0)
}

pub unsafe extern "win64" fn RtlTimeToElapsedTimeFields(time: *const i64, fields: *mut i16) {
    if time.is_null() || fields.is_null() {
        return;
    }
    let ticks = unsafe { time.read_unaligned() };
    let seconds = ticks / 10_000_000;
    let remainder = seconds % 86_400;
    let elapsed = [
        0, 0, (seconds / 86_400) as i16, (remainder / 3600) as i16,
        (remainder / 60 % 60) as i16, (remainder % 60) as i16,
        (ticks % 10_000_000 / 10_000) as i16,
    ];
    unsafe { fields.cast::<[i16; 7]>().write_unaligned(elapsed) };
}

pub unsafe extern "win64" fn RtlCopyMemory(
    destination: *mut u8, source: *const u8, size: usize,
) {
    if size != 0 {
        unsafe { std::ptr::copy_nonoverlapping(source, destination, size) };
    }
}

pub unsafe extern "win64" fn RtlMoveMemory(
    destination: *mut u8, source: *const u8, size: usize,
) {
    if size != 0 {
        unsafe { std::ptr::copy(source, destination, size) };
    }
}

pub unsafe extern "win64" fn RtlFillMemory(destination: *mut u8, size: usize, value: u8) {
    if size != 0 {
        unsafe { destination.write_bytes(value, size) };
    }
}

pub unsafe extern "win64" fn RtlZeroMemory(destination: *mut u8, size: usize) {
    unsafe { RtlFillMemory(destination, size, 0) };
}

const STATUS_UNKNOWN_REVISION: NtStatus = 0xc000_0058u32 as i32;

pub unsafe fn create_security_descriptor(base: *mut u8, revision: u32, x86: bool) -> NtStatus {
    if revision != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    if base.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        base.write_bytes(0, if x86 { 20 } else { 40 });
        base.write(1);
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlCreateSecurityDescriptor(base: *mut u8, revision: u32) -> NtStatus {
    unsafe { create_security_descriptor(base, revision, false) }
}

pub unsafe fn length_security_descriptor(base: *const u8, x86: bool) -> Option<u32> {
    unsafe { crate::advapi32::security_descriptor::descriptor_length(base, x86) }
}

pub unsafe extern "win64" fn RtlLengthSecurityDescriptor(base: *const u8) -> u32 {
    unsafe { length_security_descriptor(base, false) }.unwrap_or(0)
}

pub unsafe extern "win64" fn RtlValidRelativeSecurityDescriptor(
    base: *const u8, size: u32, required: u32,
) -> u8 {
    u8::from(unsafe { crate::advapi32::security_descriptor::valid_relative_descriptor(base, size, required) })
}

pub unsafe extern "win64" fn RtlValidSecurityDescriptor(base: *const u8) -> u8 {
    u8::from(unsafe { length_security_descriptor(base, false) }.is_some())
}

pub unsafe extern "win64" fn RtlGetControlSecurityDescriptor(
    base: *const u8, control: *mut u16, revision: *mut u32,
) -> NtStatus {
    if base.is_null() || control.is_null() || revision.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let version = unsafe { base.read() };
    unsafe { revision.write_unaligned(u32::from(version)) };
    if version != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    unsafe { control.write_unaligned(base.add(2).cast::<u16>().read_unaligned()) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlSetControlSecurityDescriptor(
    base: *mut u8, mask: u16, bits: u16,
) -> NtStatus {
    const IMMUTABLE: u16 = 0xc03f;
    if base.is_null() || (mask | bits) & IMMUTABLE != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { base.read() } != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = unsafe { base.add(2).cast::<u16>() };
    let previous = unsafe { control.read_unaligned() };
    unsafe { control.write_unaligned((previous & !mask) | (bits & mask)) };
    STATUS_SUCCESS
}

pub unsafe fn get_security_descriptor_component(
    base: *const u8, present: *mut u8, component: *mut u8, defaulted: *mut u8,
    index: usize, x86: bool,
) -> NtStatus {
    if base.is_null() || component.is_null() || defaulted.is_null() || (index >= 2 && present.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { base.read() } != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    let Some((value, is_present, is_defaulted)) =
        (unsafe { crate::advapi32::security_descriptor::descriptor_component(base, index, x86) })
    else {
        return 0xc000_0079u32 as i32; // STATUS_INVALID_SECURITY_DESCR
    };
    unsafe {
        if x86 {
            component.cast::<u32>().write_unaligned(value as u32);
        } else {
            component.cast::<usize>().write_unaligned(value);
        }
        if !present.is_null() {
            present.write(u8::from(is_present));
        }
        defaulted.write(u8::from(is_defaulted));
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlGetOwnerSecurityDescriptor(
    base: *const u8, component: *mut u8, defaulted: *mut u8,
) -> NtStatus {
    unsafe { get_security_descriptor_component(base, std::ptr::null_mut(), component, defaulted, 0, false) }
}

pub unsafe extern "win64" fn RtlGetGroupSecurityDescriptor(
    base: *const u8, component: *mut u8, defaulted: *mut u8,
) -> NtStatus {
    unsafe { get_security_descriptor_component(base, std::ptr::null_mut(), component, defaulted, 1, false) }
}

pub unsafe extern "win64" fn RtlGetSaclSecurityDescriptor(
    base: *const u8, present: *mut u8, component: *mut u8, defaulted: *mut u8,
) -> NtStatus {
    unsafe { get_security_descriptor_component(base, present, component, defaulted, 2, false) }
}

pub unsafe extern "win64" fn RtlGetDaclSecurityDescriptor(
    base: *const u8, present: *mut u8, component: *mut u8, defaulted: *mut u8,
) -> NtStatus {
    unsafe { get_security_descriptor_component(base, present, component, defaulted, 3, false) }
}

pub unsafe fn set_security_descriptor_component(
    base: *mut u8, present: bool, component: usize, defaulted: bool, index: usize, x86: bool,
) -> NtStatus {
    const SELF_RELATIVE: u16 = 0x8000;
    if base.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { base.read() } != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    let control = unsafe { base.add(2).cast::<u16>() };
    let mut flags = unsafe { control.read_unaligned() };
    if flags & SELF_RELATIVE != 0 {
        return 0xc000_0079u32 as i32; // STATUS_INVALID_SECURITY_DESCR
    }
    let (present_flag, defaulted_flag) = match index {
        0 => (0, 0x01),
        1 => (0, 0x02),
        2 => (0x10, 0x20),
        3 => (0x04, 0x08),
        _ => return STATUS_INVALID_PARAMETER,
    };
    if present_flag != 0 && !present {
        unsafe { control.write_unaligned(flags & !present_flag) };
        return STATUS_SUCCESS;
    }
    flags = (flags & !defaulted_flag) | present_flag;
    if defaulted {
        flags |= defaulted_flag;
    }
    unsafe {
        if x86 {
            base.add(4 + index * 4).cast::<u32>().write_unaligned(component as u32);
        } else {
            base.add(8 + index * 8).cast::<usize>().write_unaligned(component);
        }
        control.write_unaligned(flags);
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlSetOwnerSecurityDescriptor(
    base: *mut u8, component: usize, defaulted: u8,
) -> NtStatus {
    unsafe { set_security_descriptor_component(base, true, component, defaulted != 0, 0, false) }
}

pub unsafe extern "win64" fn RtlSetGroupSecurityDescriptor(
    base: *mut u8, component: usize, defaulted: u8,
) -> NtStatus {
    unsafe { set_security_descriptor_component(base, true, component, defaulted != 0, 1, false) }
}

pub unsafe extern "win64" fn RtlSetSaclSecurityDescriptor(
    base: *mut u8, present: u8, component: usize, defaulted: u8,
) -> NtStatus {
    unsafe { set_security_descriptor_component(base, present != 0, component, defaulted != 0, 2, false) }
}

pub unsafe extern "win64" fn RtlSetDaclSecurityDescriptor(
    base: *mut u8, present: u8, component: usize, defaulted: u8,
) -> NtStatus {
    unsafe { set_security_descriptor_component(base, present != 0, component, defaulted != 0, 3, false) }
}

pub unsafe fn copy_security_descriptor32(
    source: *const u8, output: *mut u8, allocate: impl Fn(usize) -> usize, free: impl Fn(usize),
) -> NtStatus {
    unsafe { crate::advapi32::security_descriptor::copy_security_descriptor(source, output, true, allocate, free) }
}

pub unsafe extern "win64" fn RtlCopySecurityDescriptor(source: *const u8, output: *mut u8) -> NtStatus {
    let heap = crate::kernel32::GetProcessHeap();
    unsafe {
        crate::advapi32::security_descriptor::copy_security_descriptor(
            source, output, false,
            |size| crate::kernel32::HeapAlloc(heap, 0, size),
            |address| { crate::kernel32::HeapFree(heap, 0, address); },
        )
    }
}

pub unsafe fn make_self_relative_sd32(
    base: *const u8, output: *mut u8, size: *mut u32, absolute_only: bool,
) -> NtStatus {
    unsafe { crate::advapi32::security_descriptor::make_self_relative(base, output, size, true, absolute_only) }
}

pub unsafe extern "win64" fn RtlMakeSelfRelativeSD(
    base: *const u8, output: *mut u8, size: *mut u32,
) -> NtStatus {
    unsafe { crate::advapi32::security_descriptor::make_self_relative(base, output, size, false, false) }
}

pub unsafe extern "win64" fn RtlAbsoluteToSelfRelativeSD(
    base: *const u8, output: *mut u8, size: *mut u32,
) -> NtStatus {
    unsafe { crate::advapi32::security_descriptor::make_self_relative(base, output, size, false, true) }
}

pub unsafe fn self_relative_to_absolute_sd32(base: *const u8, args: &[u32; 10]) -> NtStatus {
    let outputs = [0, 6, 8, 4, 2].map(|index| (args[index] as *mut u8, args[index + 1] as *mut u32));
    unsafe { crate::advapi32::security_descriptor::self_relative_to_absolute(base, outputs, true) }
}

pub unsafe extern "win64" fn RtlSelfRelativeToAbsoluteSD(
    base: *const u8, absolute: *mut u8, absolute_size: *mut u32,
    dacl: *mut u8, dacl_size: *mut u32, sacl: *mut u8, sacl_size: *mut u32,
    owner: *mut u8, owner_size: *mut u32, group: *mut u8, group_size: *mut u32,
) -> NtStatus {
    let outputs = [
        (absolute, absolute_size), (owner, owner_size), (group, group_size),
        (sacl, sacl_size), (dacl, dacl_size),
    ];
    unsafe { crate::advapi32::security_descriptor::self_relative_to_absolute(base, outputs, false) }
}

pub unsafe extern "win64" fn RtlSetInformationAcl(
    acl: *mut u8, input: *const u32, size: u32, class: u32,
) -> NtStatus {
    if acl.is_null() || input.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let current = unsafe { acl.read() };
    if !(2..=4).contains(&current) {
        return STATUS_INVALID_PARAMETER;
    }
    if class != 1 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if size < 4 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let revision = unsafe { input.read_unaligned() };
    if revision <= u32::from(current) || revision > 4 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { acl.write(revision as u8) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlMapGenericMask(mask: *mut u32, mapping: *const [u32; 4]) {
    let mut access = unsafe { mask.read_unaligned() };
    let mapping = unsafe { mapping.read_unaligned() };
    for (index, rights) in mapping.into_iter().enumerate() {
        if access & (0x8000_0000 >> index) != 0 {
            access |= rights;
        }
    }
    unsafe { mask.write_unaligned(access & 0x0fff_ffff) };
}

pub extern "win64" fn RtlAreAllAccessesGranted(granted: u32, desired: u32) -> u8 {
    u8::from(granted & desired == desired)
}

pub extern "win64" fn RtlAreAnyAccessesGranted(granted: u32, desired: u32) -> u8 {
    u8::from(granted & desired != 0)
}

pub unsafe extern "win64" fn RtlQueryInformationAcl(
    acl: *const u8, output: *mut u8, size: u32, class: u32,
) -> NtStatus {
    match unsafe { crate::advapi32::security_descriptor::query_acl_information(acl, output, size, class) } {
        Ok(()) => STATUS_SUCCESS,
        Err(1336) => 0xc000_0077u32 as i32, // STATUS_INVALID_ACL
        Err(_) => STATUS_INVALID_PARAMETER,
    }
}

pub unsafe extern "win64" fn RtlCreateAcl(acl: *mut u8, size: u32, revision: u32) -> NtStatus {
    if acl.is_null() || size > u16::MAX as u32 || !(2..=4).contains(&revision) {
        return STATUS_INVALID_PARAMETER;
    }
    if size < 8 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let [low, high] = (size as u16).to_le_bytes();
    unsafe { acl.cast::<[u8; 8]>().write_unaligned([revision as u8, 0, low, high, 0, 0, 0, 0]) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlValidAcl(acl: *const u8) -> u8 {
    unsafe { crate::advapi32::security_descriptor::IsValidAcl(acl) as u8 }
}

pub unsafe fn rtl_first_free_ace(acl: *const u8, output: *mut u8, x86: bool) -> u8 {
    if output.is_null() {
        return 0;
    }
    let extent = unsafe { crate::advapi32::security_descriptor::acl_extent(acl, usize::MAX) };
    let first_free = extent.map_or(0, |(_, used, _)| unsafe { acl.add(used) } as usize);
    unsafe {
        if x86 {
            output.cast::<u32>().write_unaligned(first_free as u32);
        } else {
            output.cast::<usize>().write_unaligned(first_free);
        }
    }
    u8::from(extent.is_some())
}

pub unsafe extern "win64" fn RtlFirstFreeAce(acl: *const u8, output: *mut u8) -> u8 {
    unsafe { rtl_first_free_ace(acl, output, false) }
}

unsafe fn add_access_ace(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8, kind: u8,
) -> NtStatus {
    unsafe { add_access_ace_record(acl, revision, flags, mask, sid, kind, None) }
}

unsafe fn add_access_ace_record(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8, kind: u8,
    objects: Option<[*const u8; 2]>,
) -> NtStatus {
    if (objects.is_some() && revision != 4) || !matches!(revision, 2 | 4) {
        return 0xc000_0059u32 as i32; // STATUS_REVISION_MISMATCH
    }
    let allowed_flags = if matches!(kind, 2 | 7) { 0xdf } else { 0x1f };
    if flags & !allowed_flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let length = unsafe { crate::advapi32::security_descriptor::GetLengthSid(sid) } as usize;
    if length == 0 {
        return 0xc000_0078u32 as i32; // STATUS_INVALID_SID
    }
    if unsafe { RtlValidAcl(acl) } == 0 {
        return 0xc000_0077u32 as i32; // STATUS_INVALID_ACL
    }
    // Header, mask, object flags, up to two GUIDs, and the maximum-size SID.
    let mut record = [0u8; 112];
    let mut sid_offset = 8;
    if let Some(objects) = objects {
        let mut object_flags = 0u32;
        sid_offset += 4;
        for (index, object) in objects.into_iter().enumerate() {
            if !object.is_null() {
                object_flags |= 1 << index;
                unsafe { std::ptr::copy_nonoverlapping(object, record.as_mut_ptr().add(sid_offset), 16) };
                sid_offset += 16;
            }
        }
        record[8..12].copy_from_slice(&object_flags.to_le_bytes());
    }
    let size = length + sid_offset;
    record[..4].copy_from_slice(&[kind, flags as u8, size as u8, 0]);
    record[4..8].copy_from_slice(&mask.to_le_bytes());
    unsafe {
        std::ptr::copy_nonoverlapping(sid, record.as_mut_ptr().add(sid_offset), length);
        RtlAddAce(acl, revision, u32::MAX, record.as_ptr(), size as u32)
    }
}

pub unsafe extern "win64" fn RtlAddAccessAllowedObjectAce(
    acl: *mut u8, revision: u32, flags: u32, mask: u32,
    object: *const u8, inherited: *const u8, sid: *const u8,
) -> NtStatus {
    unsafe { add_access_ace_record(acl, revision, flags, mask, sid, 5, Some([object, inherited])) }
}

pub unsafe extern "win64" fn RtlAddAccessDeniedObjectAce(
    acl: *mut u8, revision: u32, flags: u32, mask: u32,
    object: *const u8, inherited: *const u8, sid: *const u8,
) -> NtStatus {
    unsafe { add_access_ace_record(acl, revision, flags, mask, sid, 6, Some([object, inherited])) }
}

pub unsafe extern "win64" fn RtlAddAccessAllowedAce(
    acl: *mut u8, revision: u32, mask: u32, sid: *const u8,
) -> NtStatus {
    unsafe { add_access_ace(acl, revision, 0, mask, sid, 0) }
}

pub unsafe extern "win64" fn RtlAddAccessAllowedAceEx(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8,
) -> NtStatus {
    unsafe { add_access_ace(acl, revision, flags, mask, sid, 0) }
}

pub unsafe extern "win64" fn RtlAddAccessDeniedAce(
    acl: *mut u8, revision: u32, mask: u32, sid: *const u8,
) -> NtStatus {
    unsafe { add_access_ace(acl, revision, 0, mask, sid, 1) }
}

pub unsafe extern "win64" fn RtlAddAccessDeniedAceEx(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8,
) -> NtStatus {
    unsafe { add_access_ace(acl, revision, flags, mask, sid, 1) }
}

pub unsafe extern "win64" fn RtlAddAuditAccessObjectAce(
    acl: *mut u8, revision: u32, flags: u32, mask: u32,
    object: *const u8, inherited: *const u8, sid: *const u8, success: u8, failure: u8,
) -> NtStatus {
    let flags = flags | (u32::from(success != 0) << 6) | (u32::from(failure != 0) << 7);
    unsafe { add_access_ace_record(acl, revision, flags, mask, sid, 7, Some([object, inherited])) }
}

pub unsafe extern "win64" fn RtlAddAuditAccessAceEx(
    acl: *mut u8, revision: u32, flags: u32, mask: u32, sid: *const u8,
    success: u8, failure: u8,
) -> NtStatus {
    let flags = flags | (u32::from(success != 0) << 6) | (u32::from(failure != 0) << 7);
    unsafe { add_access_ace(acl, revision, flags, mask, sid, 2) }
}

pub unsafe extern "win64" fn RtlAddAuditAccessAce(
    acl: *mut u8, revision: u32, mask: u32, sid: *const u8, success: u8, failure: u8,
) -> NtStatus {
    unsafe { RtlAddAuditAccessAceEx(acl, revision, 0, mask, sid, success, failure) }
}

pub unsafe extern "win64" fn RtlAddAce(
    acl: *mut u8, revision: u32, index: u32, list: *const u8, length: u32,
) -> NtStatus {
    use crate::advapi32::security_descriptor::{acl_ace, acl_extent};
    let Some((count, used, capacity)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !(2..=4).contains(&revision) || (length != 0 && list.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let length = length as usize;
    if length > capacity - used {
        return 0xc000_0099u32 as i32; // STATUS_ALLOTTED_SPACE_EXCEEDED
    }
    if length == 0 {
        return STATUS_SUCCESS;
    }
    let mut offset = 0;
    let mut added = 0;
    while offset < length {
        if length - offset < 4 {
            return STATUS_INVALID_PARAMETER;
        }
        let header = unsafe { list.add(offset).cast::<[u8; 4]>().read_unaligned() };
        let bytes = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if bytes < 4 || bytes % 4 != 0 || bytes > length - offset
            || (matches!(header[0], 5..=8 | 11..=12 | 15..=16) && revision < 4)
        {
            return STATUS_INVALID_PARAMETER;
        }
        added += 1;
        offset += bytes;
    }
    let position = if index >= u32::from(count) {
        used
    } else {
        let Ok(ace) = (unsafe { acl_ace(acl, index) }) else { return STATUS_INVALID_PARAMETER };
        unsafe { ace.offset_from(acl) as usize }
    };
    let entries = unsafe { std::slice::from_raw_parts(list, length) }.to_vec();
    unsafe {
        let target = acl.add(position);
        std::ptr::copy(target, target.add(length), used - position);
        std::ptr::copy_nonoverlapping(entries.as_ptr(), target, length);
        acl.add(4).cast::<u16>().write_unaligned(count + added);
        acl.write(acl.read().max(revision as u8));
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlDeleteAce(acl: *mut u8, index: u32) -> NtStatus {
    use crate::advapi32::security_descriptor::{acl_ace, acl_extent};
    let Some((count, used, _)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return 0xc000_0077u32 as i32; // STATUS_INVALID_ACL
    };
    let Ok(ace) = (unsafe { acl_ace(acl, index) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let length = usize::from(unsafe { ace.add(2).cast::<u16>().read_unaligned() });
    let after = unsafe { ace.add(length) };
    let trailing = unsafe { acl.add(used).offset_from(after) } as usize;
    unsafe {
        std::ptr::copy(after, ace.cast_mut(), trailing);
        acl.add(4).cast::<u16>().write_unaligned(count - 1);
    }
    STATUS_SUCCESS
}

pub unsafe fn rtl_get_ace(acl: *const u8, index: u32, output: *mut u8, x86: bool) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let ace = match unsafe { crate::advapi32::security_descriptor::acl_ace(acl, index) } {
        Ok(ace) => ace as usize,
        Err(1336) => return 0xc000_0077u32 as i32, // STATUS_INVALID_ACL
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    unsafe {
        if x86 {
            output.cast::<u32>().write_unaligned(ace as u32);
        } else {
            output.cast::<usize>().write_unaligned(ace);
        }
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlGetAce(acl: *const u8, index: u32, output: *mut u8) -> NtStatus {
    unsafe { rtl_get_ace(acl, index, output, false) }
}

pub unsafe fn convert_sid_to_unicode(
    dst: *mut u8, sid: *const u8, x86: bool, allocate: Option<impl FnOnce(usize) -> usize>,
) -> NtStatus {
    if dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(text) = (unsafe { crate::advapi32::security_descriptor::sid_text(sid) }) else {
        return 0xc000_0078u32 as i32; // STATUS_INVALID_SID
    };
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    let total = (units.len() * 2) as u16;
    unsafe { dst.cast::<u16>().write_unaligned(total - 2) };
    let buffer = if let Some(allocate) = allocate {
        let address = allocate(usize::from(total));
        unsafe {
            dst.add(2).cast::<u16>().write_unaligned(total);
            if x86 {
                dst.add(4).cast::<u32>().write_unaligned(address as u32);
            } else {
                dst.add(8).cast::<usize>().write_unaligned(address);
            }
        }
        if address == 0 {
            return 0xc000_0017u32 as i32; // STATUS_NO_MEMORY
        }
        address as *mut u8
    } else {
        if (unsafe { dst.add(2).cast::<u16>().read_unaligned() }) < total {
            return 0x8000_0005u32 as i32; // STATUS_BUFFER_OVERFLOW
        }
        unsafe { ansi_buffer(dst, x86) }
    };
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr().cast::<u8>(), buffer, usize::from(total)) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlConvertSidToUnicodeString(
    dst: *mut u8, sid: *const u8, allocate: u8,
) -> NtStatus {
    unsafe {
        convert_sid_to_unicode(dst, sid, false, (allocate != 0).then_some(|size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        }))
    }
}

pub unsafe fn allocate_initialized_sid(
    authority: *const u8, count: u8, subauthorities: &[u32; 8], allocate: impl FnOnce(usize) -> usize,
) -> Result<usize, NtStatus> {
    if count > 8 {
        return Err(0xc000_0078u32 as i32); // STATUS_INVALID_SID
    }
    if authority.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let address = allocate(8 + 4 * usize::from(count));
    if address == 0 {
        return Err(0xc000_0017u32 as i32); // STATUS_NO_MEMORY
    }
    let sid = address as *mut u8;
    unsafe {
        sid.cast::<[u8; 2]>().write_unaligned([1, count]);
        std::ptr::copy(authority, sid.add(2), 6);
        std::ptr::copy_nonoverlapping(
            subauthorities.as_ptr().cast::<u8>(), sid.add(8), 4 * usize::from(count),
        );
    }
    Ok(address)
}

pub unsafe extern "win64" fn RtlAllocateAndInitializeSid(
    authority: *const u8, count: u8, first: u32, second: u32, third: u32, fourth: u32,
    fifth: u32, sixth: u32, seventh: u32, eighth: u32, output: *mut usize,
) -> NtStatus {
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let subauthorities = [first, second, third, fourth, fifth, sixth, seventh, eighth];
    match unsafe {
        allocate_initialized_sid(authority, count, &subauthorities, |size| {
            crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, size)
        })
    } {
        Ok(address) => {
            unsafe { output.write_unaligned(address) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

pub extern "win64" fn RtlFreeSid(sid: usize) -> usize {
    if sid != 0 {
        crate::kernel32::HeapFree(crate::kernel32::GetProcessHeap(), 0, sid);
    }
    0
}

pub extern "win64" fn RtlLengthRequiredSid(count: u32) -> u32 {
    count.wrapping_mul(4).wrapping_add(8)
}

pub unsafe extern "win64" fn RtlLengthSid(sid: *const u8) -> u32 {
    unsafe { RtlLengthRequiredSid(u32::from(sid.add(1).read())) }
}

pub unsafe extern "win64" fn RtlValidSid(sid: *const u8) -> u8 {
    unsafe { crate::advapi32::security_descriptor::IsValidSid(sid) as u8 }
}

pub unsafe extern "win64" fn RtlEqualSid(left: *const u8, right: *const u8) -> u8 {
    unsafe { crate::advapi32::security_descriptor::EqualSid(left, right) as u8 }
}

pub unsafe extern "win64" fn RtlEqualPrefixSid(left: *const u8, right: *const u8) -> u8 {
    let length = unsafe { crate::advapi32::security_descriptor::GetLengthSid(left) };
    if length == 0 || length != unsafe { crate::advapi32::security_descriptor::GetLengthSid(right) } {
        return 0;
    }
    let prefix = length.saturating_sub(4).max(8) as usize;
    unsafe { u8::from(std::slice::from_raw_parts(left, prefix) == std::slice::from_raw_parts(right, prefix)) }
}

pub unsafe extern "win64" fn RtlCopySid(size: u32, destination: *mut u8, source: *const u8) -> NtStatus {
    if source.is_null() || destination.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let length = unsafe { RtlLengthSid(source) };
    if size < length {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe { std::ptr::copy(source, destination, length as usize) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeSid(sid: *mut u8, authority: *const u8, count: u8) -> NtStatus {
    if sid.is_null() || count > 15 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        sid.write(1);
        sid.add(1).write(count);
        if !authority.is_null() {
            std::ptr::copy(authority, sid.add(2), 6);
        }
        sid.add(8).write_bytes(0, usize::from(count) * 4);
    }
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlIdentifierAuthoritySid(sid: *mut u8) -> *mut u8 {
    unsafe { sid.add(2) }
}

pub unsafe extern "win64" fn RtlSubAuthorityCountSid(sid: *mut u8) -> *mut u8 {
    unsafe { sid.add(1) }
}

pub unsafe extern "win64" fn RtlSubAuthoritySid(sid: *mut u8, index: u32) -> *mut u32 {
    unsafe { sid.add(8 + index as usize * 4).cast() }
}

pub unsafe extern "win64" fn RtlCopyLuid(destination: *mut u64, source: *const u64) {
    unsafe { destination.write_unaligned(source.read_unaligned()) };
}

pub unsafe extern "win64" fn RtlEqualLuid(left: *const u64, right: *const u64) -> u8 {
    u8::from(unsafe { left.read_unaligned() == right.read_unaligned() })
}

pub unsafe extern "win64" fn RtlCopyLuidAndAttributesArray(
    count: u32, source: *const [u32; 3], destination: *mut [u32; 3],
) {
    if count != 0 {
        // Each entry has two LUID words and one attributes word on both ABIs.
        unsafe { std::ptr::copy(source.cast::<u8>(), destination.cast::<u8>(), count as usize * 12) };
    }
}

pub unsafe extern "win64" fn RtlUniform(seed: *mut u32) -> u32 {
    let previous = unsafe { seed.read_unaligned() };
    let value = ((u64::from(previous) * 0x7fff_ffed + 0x7fff_ffc3) % 0x7fff_ffff) as u32;
    unsafe { seed.write_unaligned(value) };
    value
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut index = 0;
    while index < table.len() {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = (value >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(value & 1));
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};

pub unsafe extern "win64" fn RtlComputeCrc32(initial: u32, data: *const u8, length: u32) -> u32 {
    if length == 0 {
        return initial;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, length as usize) };
    let mut crc = !initial;
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC32_TABLE[usize::from(crc as u8 ^ byte)];
    }
    !crc
}

pub unsafe extern "win64" fn RtlCompareMemory(left: *const u8, right: *const u8, size: usize) -> usize {
    (0..size).find(|&index| unsafe { left.add(index).read() != right.add(index).read() })
        .unwrap_or(size)
}

pub unsafe extern "win64" fn RtlCompareMemoryUlong(source: *const u32, size: usize, value: u32) -> usize {
    let words = size / std::mem::size_of::<u32>();
    let matching = (0..words).find(|&index| unsafe { source.add(index).read_unaligned() != value })
        .unwrap_or(words);
    matching * std::mem::size_of::<u32>()
}

pub unsafe extern "win64" fn RtlFillMemoryUlong(destination: *mut u32, size: usize, value: u32) {
    for index in 0..size / std::mem::size_of::<u32>() {
        unsafe { destination.add(index).write_unaligned(value) };
    }
}

const SECONDS_FROM_1601_TO_1970: i64 = 11_644_473_600;
const SECONDS_FROM_1601_TO_1980: i64 = 11_960_006_400;

unsafe fn time_to_epoch_seconds(time: *const i64, seconds: *mut u32, epoch: i64) -> u8 {
    if time.is_null() || seconds.is_null() {
        return 0;
    }
    let ticks = unsafe { time.read_unaligned() };
    let Ok(value) = u32::try_from(ticks / 10_000_000 - epoch) else {
        return 0;
    };
    unsafe { seconds.write_unaligned(value) };
    1
}

unsafe fn epoch_seconds_to_time(seconds: u32, time: *mut i64, epoch: i64) {
    if !time.is_null() {
        unsafe { time.write_unaligned((i64::from(seconds) + epoch) * 10_000_000) };
    }
}

pub unsafe extern "win64" fn RtlTimeToSecondsSince1970(time: *const i64, seconds: *mut u32) -> u8 {
    unsafe { time_to_epoch_seconds(time, seconds, SECONDS_FROM_1601_TO_1970) }
}

pub unsafe extern "win64" fn RtlSecondsSince1970ToTime(seconds: u32, time: *mut i64) {
    unsafe { epoch_seconds_to_time(seconds, time, SECONDS_FROM_1601_TO_1970) };
}

pub unsafe extern "win64" fn RtlTimeToSecondsSince1980(time: *const i64, seconds: *mut u32) -> u8 {
    unsafe { time_to_epoch_seconds(time, seconds, SECONDS_FROM_1601_TO_1980) }
}

pub unsafe extern "win64" fn RtlSecondsSince1980ToTime(seconds: u32, time: *mut i64) {
    unsafe { epoch_seconds_to_time(seconds, time, SECONDS_FROM_1601_TO_1980) };
}

pub extern "win64" fn RtlGetSystemTimePrecise() -> u64 {
    crate::kernel32::guest_filetime_now()
}

#[cfg(target_os = "linux")]
pub fn object_wait_status(wait: impl FnOnce() -> u32) -> NtStatus {
    let previous_error = rt::guest_last_error();
    let result = wait();
    let status = if result == crate::sync::WAIT_FAILED {
        match rt::guest_last_error() {
            5 => 0xc000_0022, // STATUS_ACCESS_DENIED
            6 => 0xc000_0008, // STATUS_INVALID_HANDLE
            50 => 0xc000_00bb, // STATUS_NOT_SUPPORTED
            87 => 0xc000_000d, // STATUS_INVALID_PARAMETER
            288 => 0xc000_0046, // STATUS_MUTANT_NOT_OWNED
            298 => 0xc000_0047, // STATUS_SEMAPHORE_LIMIT_EXCEEDED
            _ => 0xc000_0001, // STATUS_UNSUCCESSFUL
        }
    } else {
        // WAIT_OBJECT_0, WAIT_ABANDONED_0, WAIT_TIMEOUT and their
        // indexed forms have the same numeric values as NTSTATUS.
        result
    };
    rt::set_guest_last_error(previous_error);
    status as NtStatus
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtWaitForSingleObject(
    handle: usize, alertable: u8, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    object_wait_status(|| crate::sync::WaitForSingleObjectEx(handle, millis, i32::from(alertable != 0)))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtWaitForMultipleObjects(
    count: u32, handles: *const usize, wait_type: u32, alertable: u8, timeout: *const i64,
) -> NtStatus {
    if wait_type > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    let millis = unsafe { wait_timeout_millis(timeout) };
    object_wait_status(|| unsafe {
        crate::sync::WaitForMultipleObjectsEx(
            count, handles, i32::from(wait_type == 0), millis, i32::from(alertable != 0),
        )
    })
}

#[cfg(target_os = "linux")]
unsafe fn update_event(handle: usize, state: bool, previous: *mut i32) -> NtStatus {
    match crate::sync::update_event(handle, state) {
        Ok(was_signaled) => {
            if !previous.is_null() {
                unsafe { previous.write_unaligned(i32::from(was_signaled)) };
            }
            STATUS_SUCCESS
        }
        Err(5) => 0xc000_0022u32 as i32, // STATUS_ACCESS_DENIED
        Err(6) => 0xc000_0008u32 as i32, // STATUS_INVALID_HANDLE
        Err(_) => 0xc000_0001u32 as i32, // STATUS_UNSUCCESSFUL
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryEvent(
    handle: usize, class: u32, output: *mut i32, length: u32, returned: *mut u32,
) -> NtStatus {
    unsafe {
        query_sync_information(class, output, length, returned, || {
            crate::sync::query_event(handle)
                .map(|(manual, signaled)| (i32::from(!manual), i32::from(signaled)))
        })
    }
}

#[cfg(target_os = "linux")]
unsafe fn sync_object_name(attributes: *const u8, x86: bool) -> Result<(Vec<u16>, u32), NtStatus> {
    let invalid = STATUS_INVALID_PARAMETER;
    let (root, name, flags) = if attributes.is_null() {
        (0, 0, 0)
    } else if x86 {
        let fields = attributes.cast::<u32>();
        if unsafe { fields.read_unaligned() } != 24 {
            return Err(invalid);
        }
        unsafe {
            (fields.add(1).read_unaligned() as usize, fields.add(2).read_unaligned() as usize,
             fields.add(3).read_unaligned())
        }
    } else {
        if unsafe { attributes.cast::<u32>().read_unaligned() } != 48 {
            return Err(invalid);
        }
        unsafe {
            (attributes.add(8).cast::<usize>().read_unaligned(),
             attributes.add(16).cast::<usize>().read_unaligned(),
             attributes.add(24).cast::<u32>().read_unaligned())
        }
    };
    if root != 0 {
        return Err(0xc000_0008u32 as i32); // STATUS_INVALID_HANDLE
    }
    let wide = if name == 0 {
        Vec::new()
    } else {
        let name = name as *const u8;
        let length = unsafe { name.cast::<u16>().read_unaligned() };
        let maximum = unsafe { name.add(2).cast::<u16>().read_unaligned() };
        let buffer = unsafe {
            if x86 {
                name.add(4).cast::<u32>().read_unaligned() as usize
            } else {
                name.add(8).cast::<usize>().read_unaligned()
            }
        } as *const u16;
        if length == 0 || length % 2 != 0 || length > maximum || buffer.is_null() {
            return Err(0xc000_0033u32 as i32); // STATUS_OBJECT_NAME_INVALID
        }
        let units: Vec<u16> = (0..usize::from(length / 2))
            .map(|i| unsafe { buffer.add(i).read_unaligned() })
            .collect();
        let prefix: Vec<u16> = "\\BaseNamedObjects\\".encode_utf16().collect();
        let units = units.strip_prefix(prefix.as_slice()).unwrap_or(&units);
        if units.is_empty() || units.contains(&0) {
            return Err(0xc000_0033u32 as i32);
        }
        units.iter().copied().chain([0]).collect()
    };
    Ok((wide, flags))
}

#[cfg(target_os = "linux")]
pub unsafe fn semaphore_handle(
    access: u32, attributes: *const u8, initial: Option<(i32, i32)>, x86: bool,
) -> Result<(usize, NtStatus), NtStatus> {
    unsafe {
        sync_object_handle(attributes, x86, initial.is_some(), |name| match initial {
            Some((count, maximum)) => crate::sync::CreateSemaphoreExW(
                std::ptr::null(), count, maximum, name, 0, access,
            ),
            None => crate::sync::OpenSemaphoreW(access, 0, name),
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn event_handle(
    access: u32, attributes: *const u8, initial: Option<(u32, bool)>, x86: bool,
) -> Result<(usize, NtStatus), NtStatus> {
    if initial.is_some_and(|(event_type, _)| event_type > 1) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        sync_object_handle(attributes, x86, initial.is_some(), |name| match initial {
            Some((event_type, signaled)) => crate::sync::CreateEventExW(
                std::ptr::null(), name, u32::from(event_type == 0) | (u32::from(signaled) << 1), access,
            ),
            None => crate::sync::OpenEventW(access, 0, name),
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn mutant_handle(
    access: u32, attributes: *const u8, initial_owner: Option<bool>, x86: bool,
) -> Result<(usize, NtStatus), NtStatus> {
    unsafe {
        sync_object_handle(attributes, x86, initial_owner.is_some(), |name| match initial_owner {
            Some(owned) => crate::sync::CreateMutexExW(
                std::ptr::null(), name, u32::from(owned), access,
            ),
            None => crate::sync::OpenMutexW(access, 0, name),
        })
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtCreateMutant(
    output: *mut usize, access: u32, attributes: *const u8, initial_owner: u8,
) -> NtStatus {
    unsafe {
        publish_sync_handle(output, || mutant_handle(access, attributes, Some(initial_owner != 0), false))
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenMutant(
    output: *mut usize, access: u32, attributes: *const u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || mutant_handle(access, attributes, None, false)) }
}

#[cfg(target_os = "linux")]
unsafe fn sync_object_handle(
    attributes: *const u8, x86: bool, create: bool, open: impl FnOnce(*const u16) -> usize,
) -> Result<(usize, NtStatus), NtStatus> {
    let (wide, flags) = unsafe { sync_object_name(attributes, x86) }?;
    if !create && wide.is_empty() {
        return Err(0xc000_0033u32 as i32);
    }
    let name = if wide.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    let previous = rt::guest_last_error();
    rt::set_guest_last_error(0);
    let handle = open(name);
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous);
    match (handle, error) {
        (0, 2) => Err(0xc000_0034u32 as i32), // STATUS_OBJECT_NAME_NOT_FOUND
        (0, 5) => Err(0xc000_0022u32 as i32),
        (0, 87) => Err(STATUS_INVALID_PARAMETER),
        (0, _) => Err(0xc000_0001u32 as i32),
        (_, 183) if flags & 0x80 == 0 => {
            crate::storage::CloseHandle(handle);
            Err(0xc000_0035u32 as i32) // STATUS_OBJECT_NAME_COLLISION
        }
        (_, 183) => Ok((handle, 0x4000_0000)), // STATUS_OBJECT_NAME_EXISTS
        _ => Ok((handle, STATUS_SUCCESS)),
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtCreateEvent(
    output: *mut usize, access: u32, attributes: *const u8, event_type: u32, state: u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || event_handle(access, attributes, Some((event_type, state != 0)), false)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenEvent(
    output: *mut usize, access: u32, attributes: *const u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || event_handle(access, attributes, None, false)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtCreateSemaphore(
    output: *mut usize, access: u32, attributes: *const u8, count: i32, maximum: i32,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || semaphore_handle(access, attributes, Some((count, maximum)), false)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtOpenSemaphore(
    output: *mut usize, access: u32, attributes: *const u8,
) -> NtStatus {
    unsafe { publish_sync_handle(output, || semaphore_handle(access, attributes, None, false)) }
}

#[cfg(target_os = "linux")]
unsafe fn publish_sync_handle(
    output: *mut usize, open: impl FnOnce() -> Result<(usize, NtStatus), NtStatus>,
) -> NtStatus {
    if output.is_null() {
        return 0xc000_0005u32 as i32;
    }
    match open() {
        Ok((handle, status)) => {
            unsafe { output.write_unaligned(handle) };
            status
        }
        Err(status) => status,
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySemaphore(
    handle: usize, class: u32, output: *mut i32, length: u32, returned: *mut u32,
) -> NtStatus {
    unsafe {
        query_sync_information(class, output, length, returned, || {
            crate::sync::query_semaphore(handle)
        })
    }
}

#[cfg(target_os = "linux")]
unsafe fn query_sync_information(
    class: u32, output: *mut i32, length: u32, returned: *mut u32,
    query: impl FnOnce() -> Result<(i32, i32), NtStatus>,
) -> NtStatus {
    const BASIC_INFORMATION_SIZE: u32 = 8;
    if class != 0 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if length != BASIC_INFORMATION_SIZE {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if output.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    let (first, second) = match query() {
        Ok(values) => values,
        Err(status) => return status,
    };
    unsafe {
        output.write_unaligned(first);
        output.add(1).write_unaligned(second);
        if !returned.is_null() {
            returned.write_unaligned(BASIC_INFORMATION_SIZE);
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtReleaseMutant(handle: usize, previous: *mut i32) -> NtStatus {
    match crate::sync::release_mutant(handle) {
        Ok(count) => {
            if !previous.is_null() {
                unsafe { previous.write_unaligned(count) };
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtReleaseSemaphore(
    handle: usize, count: i32, previous: *mut i32,
) -> NtStatus {
    object_wait_status(|| {
        if unsafe { crate::sync::ReleaseSemaphore(handle, count, previous) } != 0 {
            0
        } else {
            crate::sync::WAIT_FAILED
        }
    })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtSetEvent(handle: usize, previous: *mut i32) -> NtStatus {
    unsafe { update_event(handle, true, previous) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtSetEventBoostPriority(handle: usize) -> NtStatus {
    // A guest event can wake a waiter through the normal event path. Linux
    // supplies the scheduling policy for the awakened host thread.
    unsafe { NtSetEvent(handle, std::ptr::null_mut()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtResetEvent(handle: usize, previous: *mut i32) -> NtStatus {
    unsafe { update_event(handle, false, previous) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtClearEvent(handle: usize) -> NtStatus {
    unsafe { NtResetEvent(handle, std::ptr::null_mut()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtSignalAndWaitForSingleObject(
    signal: usize, wait: usize, alertable: u8, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    object_wait_status(|| crate::sync::SignalObjectAndWait(signal, wait, millis, i32::from(alertable != 0)))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtYieldExecution() -> NtStatus {
    fn switches() -> Option<(libc::c_long, libc::c_long)> {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        if unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) } != 0 {
            return None;
        }
        let usage = unsafe { usage.assume_init() };
        Some((usage.ru_nvcsw, usage.ru_nivcsw))
    }

    let before = switches();
    if unsafe { libc::sched_yield() } != 0 {
        return 0x4000_0024; // STATUS_NO_YIELD_PERFORMED
    }
    match (before, switches()) {
        (Some(before), Some(after)) if before == after => 0x4000_0024,
        _ => STATUS_SUCCESS,
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtDelayExecution(alertable: u8, timeout: *const i64) -> NtStatus {
    let duration = unsafe { delay_execution_timeout(timeout) };
    if alertable != 0 {
        use crate::kernel32::linux_apc::{dispatch_pending_apcs, take_apc_for};
        if dispatch_pending_apcs(take_apc_for(duration)) {
            return 0xc0; // STATUS_USER_APC
        }
    } else {
        match duration {
            Some(duration) if duration.is_zero() => {
                let status = NtYieldExecution();
                if unsafe { timeout.read_unaligned() } == 0 {
                    return status;
                }
            }
            Some(duration) => std::thread::sleep(duration),
            None => crate::kernel32::linux_apc::sleep_nonalertable(u32::MAX),
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe fn delay_execution_timeout(timeout: *const i64) -> Option<std::time::Duration> {
    if timeout.is_null() {
        return None;
    }
    let interval = unsafe { timeout.read_unaligned() };
    if interval == i64::MAX {
        return None;
    }
    let ticks = remaining_wait_ticks(interval);
    Some(std::time::Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100))
}

#[cfg(target_os = "linux")]
pub unsafe fn wait_timeout_millis(timeout: *const i64) -> u32 {
    if timeout.is_null() {
        return u32::MAX;
    }
    let remaining = remaining_wait_ticks(unsafe { timeout.read_unaligned() });
    remaining.div_ceil(10_000).min(u64::from(u32::MAX - 1)) as u32
}

#[cfg(target_os = "linux")]
fn remaining_wait_ticks(value: i64) -> u64 {
    if value > 0 {
        let mut now = 0;
        unsafe { crate::host::GetSystemTimeAsFileTime(&mut now) };
        (value as u64).saturating_sub(now)
    } else {
        value.unsigned_abs()
    }
}

#[cfg(target_os = "linux")]
pub fn win32_wait_status(wait: impl FnOnce() -> i32) -> NtStatus {
    let last_error = rt::guest_last_error();
    let status = if wait() != 0 {
        STATUS_SUCCESS
    } else if rt::guest_last_error() == 1460 {
        0x102 // STATUS_TIMEOUT
    } else {
        STATUS_INVALID_PARAMETER
    };
    rt::set_guest_last_error(last_error);
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlWaitOnAddress(
    address: *const u8, expected: *const u8, size: usize, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    win32_wait_status(|| unsafe { crate::sync::WaitOnAddress(address, expected, size, millis) })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlSleepConditionVariableCS(
    condition: *mut usize, lock: *mut u8, timeout: *const i64,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    win32_wait_status(|| unsafe { crate::sync::SleepConditionVariableCS(condition, lock, millis) })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlSleepConditionVariableSRW(
    condition: *mut usize, lock: *mut usize, timeout: *const i64, flags: u32,
) -> NtStatus {
    let millis = unsafe { wait_timeout_millis(timeout) };
    win32_wait_status(|| unsafe { crate::sync::SleepConditionVariableSRW(condition, lock, millis, flags) })
}

pub extern "win64" fn RtlDeleteCriticalSection(cs: *mut u8) -> NtStatus {
    crate::kernel32::DeleteCriticalSection(cs);
    STATUS_SUCCESS
}

pub extern "win64" fn RtlEnterCriticalSection(cs: *mut u8) -> NtStatus {
    crate::kernel32::EnterCriticalSection(cs);
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeCriticalSection(cs: *mut u8) -> NtStatus {
    unsafe { crate::kernel32::InitializeCriticalSection(cs) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeCriticalSectionAndSpinCount(cs: *mut u8, spin: u32) -> NtStatus {
    unsafe { crate::kernel32::InitializeCriticalSectionAndSpinCount(cs, spin) };
    STATUS_SUCCESS
}

pub unsafe extern "win64" fn RtlInitializeCriticalSectionEx(cs: *mut u8, spin: u32, flags: u32) -> NtStatus {
    unsafe { crate::kernel32::InitializeCriticalSectionEx(cs, spin, flags) };
    STATUS_SUCCESS
}

pub extern "win64" fn RtlIsCriticalSectionLocked(cs: *mut u8) -> i32 {
    i32::from(crate::kernel32::critical_section_owner(cs).is_some())
}

pub extern "win64" fn RtlIsCriticalSectionLockedByThread(cs: *mut u8) -> i32 {
    i32::from(crate::kernel32::critical_section_owner(cs) == Some(std::thread::current().id()))
}

pub extern "win64" fn RtlLeaveCriticalSection(cs: *mut u8) -> NtStatus {
    crate::kernel32::LeaveCriticalSection(cs);
    STATUS_SUCCESS
}

pub extern "win64" fn RtlTryEnterCriticalSection(cs: *mut u8) -> u8 {
    crate::kernel32::TryEnterCriticalSection(cs) as u8
}

pub extern "win64" fn RtlValidateHeap(heap: usize, flags: u32, pointer: usize) -> u8 {
    crate::kernel32::HeapValidate(heap, flags, pointer) as u8
}

pub extern "win64" fn RtlFreeHeap(_heap: usize, _flags: u32, _base: usize) -> u8 {
    crate::kernel32::HeapFree(_heap, _flags, _base) as u8
}

pub unsafe extern "win64" fn RtlCreateUnicodeStringFromAsciiz(
    dest: *mut UnicodeString,
    src: *const u8,
) -> u8 {
    if dest.is_null() || src.is_null() {
        return 0;
    }
    let text = unsafe { std::ffi::CStr::from_ptr(src.cast()) }.to_string_lossy();
    let Some(string) = allocate_unicode_string(&text) else {
        return 0;
    };
    unsafe { dest.write_unaligned(string) };
    1
}

pub unsafe extern "win64" fn RtlFreeUnicodeString(string: *mut UnicodeString) {
    if string.is_null() {
        return;
    }
    let buffer = unsafe { std::ptr::addr_of!((*string).buffer).read_unaligned() };
    if !buffer.is_null() {
        crate::kernel32::HeapFree(crate::kernel32::GetProcessHeap(), 0, buffer as usize);
    }
    unsafe { string.cast::<u8>().write_bytes(0, std::mem::size_of::<UnicodeString>()) };
}

#[cfg(test)]
#[test]
fn rtl_unicode_strings_release_owned_buffers_and_clear_the_descriptor() {
    unsafe {
        let mut descriptor = std::mem::MaybeUninit::uninit();
        assert_eq!(RtlCreateUnicodeStringFromAsciiz(descriptor.as_mut_ptr(), c"sample".as_ptr().cast()), 1);
        let mut string = descriptor.assume_init();
        assert_eq!((string.length, string.maximum_length), (12, 14));
        let buffer = string.buffer as usize;
        RtlFreeUnicodeString(&mut string);
        assert_eq!((string.length, string.maximum_length), (0, 0));
        assert!(string.buffer.is_null());
        assert!(!free_unicode_buffer(buffer));
        RtlFreeUnicodeString(&mut string);
    }
    assert!(allocate_unicode_string(&"a".repeat(32_767)).is_none());
}

/// Translate the path and return the file-part index in UTF-16 code units.
pub fn dos_path_to_nt_string(path: &str) -> Option<(String, Option<usize>)> {
    let full = crate::kernel32::guest_absolute_path(path)?;
    let nt_text = if full.starts_with(r"\??\") { full } else {
        let stripped = full.strip_prefix(r"\\?\").unwrap_or(&full);
        format!(r"\??\{stripped}")
    };
    let file_part = (!nt_text.ends_with('\\')).then(|| {
        nt_text
            .rfind(['\\', '/'])
            .map(|idx| nt_text[..=idx].encode_utf16().count())
            .unwrap_or(0)
    });
    Some((nt_text, file_part))
}

pub unsafe extern "win64" fn RtlDosPathNameToNtPathName_U(
    dos_name: *const u16,
    nt_name: *mut UnicodeString,
    file_part: *mut *const u16,
    relative_name: *mut u8,
) -> u8 {
    if nt_name.is_null() {
        return 0;
    }
    let Some((nt_text, part_offset)) = unsafe { rt::wide_to_string(dos_name) }
        .as_deref().and_then(dos_path_to_nt_string)
    else {
        return 0;
    };
    let Some(string) = allocate_unicode_string(&nt_text) else {
        return 0;
    };
    let buf = string.buffer;
    unsafe { nt_name.write_unaligned(string) };
    if !file_part.is_null() {
        let part = part_offset.map_or(std::ptr::null(), |start| unsafe { buf.add(start) });
        unsafe { file_part.write_unaligned(part) };
    }
    if !relative_name.is_null() {
        std::ptr::write_bytes(relative_name, 0, 32);
    }
    1
}

pub unsafe extern "win64" fn RtlDosPathNameToRelativeNtPathName_U_WithStatus(
    dos_name: *const u16,
    nt_name: *mut UnicodeString,
    file_part: *mut *const u16,
    relative_name: *mut u8,
) -> NtStatus {
    if RtlDosPathNameToNtPathName_U(dos_name, nt_name, file_part, relative_name) != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

pub extern "win64" fn RtlReleaseRelativeName(_relative_name: *mut u8) {}

pub mod bitmap;

pub extern "win64" fn RtlFindMostSignificantBit(value: u64) -> i8 {
    63 - value.leading_zeros() as i8
}

pub extern "win64" fn RtlFindLeastSignificantBit(ul: u64) -> i8 {
    if ul == 0 {
        -1
    } else {
        ul.trailing_zeros() as i8
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtDeviceIoControlFile(
    handle: usize,
    _event: usize,
    _apc: usize,
    _apc_context: usize,
    io_status: *mut u8,
    code: u32,
    input: *const u8,
    input_length: u32,
    output: *mut u8,
    output_length: u32,
) -> NtStatus {
    let previous_error = rt::guest_last_error();
    let mut transferred = 0;
    let success = unsafe {
        crate::kernel32::DeviceIoControl(
            handle, code, input, input_length, output, output_length,
            &mut transferred, std::ptr::null_mut(),
        )
    };
    let status = match (success, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 5) => STATUS_ACCESS_DENIED,
        (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
        (_, 87) => STATUS_INVALID_PARAMETER,
        _ => 0xc000_0010_u32 as i32, // STATUS_INVALID_DEVICE_REQUEST
    };
    unsafe { write_io_status(io_status, status, transferred as usize) };
    rt::set_guest_last_error(previous_error);
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryInformationFile(
    file: usize,
    io_status: *mut u8,
    information: *mut u8,
    length: u32,
    information_class: u32,
) -> NtStatus {
    if information_class == 34 { // FileNetworkOpenInformation
        const SIZE: usize = size_of::<[u64; 7]>();
        let result = if information.is_null() {
            Err(STATUS_INVALID_PARAMETER)
        } else if (length as usize) < SIZE {
            Err(0xc000_0004u32 as i32) // STATUS_INFO_LENGTH_MISMATCH
        } else {
            crate::storage::nt_file_network_open_information(file)
        };
        let (status, transferred) = match result {
            Ok(fields) => {
                unsafe { information.cast::<[u64; 7]>().write_unaligned(fields) };
                (STATUS_SUCCESS, SIZE)
            }
            Err(status) => (status, 0),
        };
        unsafe { write_io_status(io_status, status, transferred) };
        return status;
    }
    if information_class == 18 { // FileAllInformation
        let (status, transferred) = if information.is_null() {
            (STATUS_INVALID_PARAMETER, 0)
        } else {
            let output = unsafe { std::slice::from_raw_parts_mut(information, length as usize) };
            crate::storage::nt_file_all_information(file, output)
        };
        unsafe { write_io_status(io_status, status, transferred) };
        return status;
    }
    if matches!(information_class, 6 | 8 | 14 | 16) {
        let size = if matches!(information_class, 8 | 16) { 4 } else { 8 };
        let result = if information.is_null() {
            Err(STATUS_INVALID_PARAMETER)
        } else if length < size {
            Err(0xc000_0004u32 as i32) // STATUS_INFO_LENGTH_MISMATCH
        } else {
            crate::storage::nt_file_scalar_information(file, information_class)
        };
        let (status, transferred) = match result {
            Ok(value) => {
                if size == 4 {
                    unsafe { information.cast::<u32>().write_unaligned(value as u32) };
                } else {
                    unsafe { information.cast::<u64>().write_unaligned(value) };
                }
                (STATUS_SUCCESS, size as usize)
            }
            Err(status) => (status, 0),
        };
        unsafe { write_io_status(io_status, status, transferred) };
        return status;
    }
    let (class, size) = match information_class {
        4 => (0, 40), // FileBasicInformation
        5 => (1, 24), // FileStandardInformation
        9 => (2, 0),  // FileNameInformation
        17 => (17, 4), // FileAlignmentInformation
        22 => (7, 0), // FileStreamInformation
        28 => (8, 16), // FileCompressionInformation
        35 => (9, 8), // FileAttributeTagInformation
        59 => (18, 24), // FileIdInformation
        71 => (23, 4), // FileCaseSensitiveInformation
        _ => return 0xc000_0003_u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    let previous_error = rt::guest_last_error();
    let result = unsafe {
        crate::storage::GetFileInformationByHandleEx(file, class, information, length)
    };
    let status = match (result, rt::guest_last_error()) {
        (1, _) => STATUS_SUCCESS,
        (_, 38) if class == 7 => STATUS_SUCCESS, // Valid handle with no data streams.
        (_, 6) => 0xc000_0008_u32 as i32, // STATUS_INVALID_HANDLE
        (_, 122) => 0xc000_0004_u32 as i32, // STATUS_INFO_LENGTH_MISMATCH
        (_, 267) => 0xc000_0103u32 as i32, // STATUS_NOT_A_DIRECTORY
        (_, 234) => 0x8000_0005_u32 as i32, // STATUS_BUFFER_OVERFLOW
        _ => STATUS_INVALID_PARAMETER,
    };
    let transferred = match (result, class) {
        (1, 2) => 4 + unsafe { information.cast::<u32>().read_unaligned() } as usize,
        // Linux exposes one stream record. StreamNameLength follows NextEntryOffset.
        (1, 7) => 24 + unsafe { information.add(4).cast::<u32>().read_unaligned() } as usize,
        (1, _) => size,
        _ => 0,
    };
    unsafe { write_io_status(io_status, status, transferred) };
    rt::set_guest_last_error(previous_error);
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryObject(
    handle: usize, class: u32, output: *mut u8, length: u32, returned: *mut u32,
) -> NtStatus {
    const TYPE_HEADER_SIZE: usize = 104;
    if class == 0 {
        const BASIC_SIZE: u32 = 56;
        if !returned.is_null() {
            unsafe { returned.write_unaligned(BASIC_SIZE) };
        }
        if length < BASIC_SIZE {
            return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
        }
        if output.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(access) = crate::storage::disk_handle_access(handle) else {
            return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
        };
        let previous_error = rt::guest_last_error();
        let mut flags = 0;
        unsafe { crate::storage::GetHandleInformation(handle, &mut flags) };
        rt::set_guest_last_error(previous_error);
        unsafe {
            output.write_bytes(0, BASIC_SIZE as usize);
            output.cast::<u32>().write_unaligned((flags & 1) << 1); // OBJ_INHERIT
            output.add(4).cast::<u32>().write_unaligned(access);
            output.add(8).cast::<u32>().write_unaligned(1);
            output.add(12).cast::<u32>().write_unaligned(1);
        }
        return STATUS_SUCCESS;
    }
    if class != 2 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    let name = if crate::storage::named_pipe::contains(handle) || crate::storage::can_complete_io(handle) {
        "File"
    } else if crate::storage::file_mapping_size(handle).is_some() {
        "Section"
    } else if crate::kernel32::process_token(handle).is_some() {
        "Token"
    } else {
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    };
    let units: Vec<_> = name.encode_utf16().chain([0]).collect();
    let string_bytes = units.len() * 2;
    let required = TYPE_HEADER_SIZE + string_bytes;
    if !returned.is_null() {
        unsafe { returned.write_unaligned(required as u32) };
    }
    if (length as usize) < required {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output.write_bytes(0, required);
        let text = output.add(TYPE_HEADER_SIZE).cast::<u16>();
        output.cast::<u16>().write_unaligned((string_bytes - 2) as u16);
        output.add(2).cast::<u16>().write_unaligned(string_bytes as u16);
        output.add(8).cast::<*mut u16>().write_unaligned(text);
        for (index, unit) in units.into_iter().enumerate() {
            text.add(index).write_unaligned(unit);
        }
    }
    STATUS_SUCCESS
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nt_query_object_reports_file_access() {
    let name = [b'N' as u16, b'U' as u16, b'L' as u16, 0];
    unsafe {
        let file = crate::storage::CreateFileW(name.as_ptr(), 0x8000_0000, 0, std::ptr::null(), 3, 0, 0);
        assert_ne!(file, usize::MAX);
        let mut output = [0u32; 14];
        let mut required = 0;
        assert_eq!(NtQueryObject(file, 0, output.as_mut_ptr().cast(), 55, &mut required),
            0xc000_0004u32 as i32);
        assert_eq!(required, 56);
        assert_eq!(NtQueryObject(file, 0, output.as_mut_ptr().cast(), 56, &mut required), 0);
        assert_eq!(output[1], 0x0012_0089);
        assert_eq!(crate::storage::CloseHandle(file), 1);
        assert_eq!(NtQueryObject(file, 0, output.as_mut_ptr().cast(), 56, &mut required),
            0xc000_0008u32 as i32);
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtMapViewOfSection(
    section: usize, process: usize, base: *mut usize, zero_bits: usize, commit: usize,
    offset: *mut i64, view_size: *mut usize, inherit: u32, allocation: u32, protection: u32,
) -> NtStatus {
    if base.is_null() || view_size.is_null() || !matches!(inherit, 1 | 2) {
        return STATUS_INVALID_PARAMETER;
    }
    if process != crate::kernel32::GetCurrentProcess() {
        return 0xc000_0022u32 as i32; // STATUS_ACCESS_DENIED
    }
    if zero_bits != 0 || commit != 0 || allocation != 0 || unsafe { base.read_unaligned() } != 0 {
        return 0xc000_00bbu32 as i32; // STATUS_NOT_SUPPORTED
    }
    let Some(size) = crate::storage::backed_section_size(section) else {
        return 0xc000_0008u32 as i32; // STATUS_INVALID_HANDLE
    };
    let access = match protection {
        2 => 4, 4 => 2, 8 => 1, 0x20 => 0x24, 0x40 => 0x22, 0x80 => 0x21,
        _ => return 0xc000_0045u32 as i32, // STATUS_INVALID_PAGE_PROTECTION
    };
    let file_offset = if offset.is_null() { 0 } else { unsafe { offset.read_unaligned() } };
    let Ok(file_offset) = usize::try_from(file_offset) else { return STATUS_INVALID_PARAMETER };
    let file_offset = file_offset & !0xffff;
    let available = size.saturating_sub(file_offset);
    let requested = unsafe { view_size.read_unaligned() };
    let length = if requested == 0 { available } else { requested };
    let Some(rounded) = length.checked_next_multiple_of(4096) else {
        return STATUS_INVALID_PARAMETER;
    };
    if length == 0 || length > available {
        return STATUS_INVALID_PARAMETER;
    }
    let previous = rt::guest_last_error();
    let address = crate::storage::MapViewOfFile(
        section, access, (file_offset >> 32) as u32, file_offset as u32, length,
    );
    let error = rt::guest_last_error();
    rt::set_guest_last_error(previous);
    if address == 0 {
        return match error {
            5 => 0xc000_0022u32 as i32,
            6 => 0xc000_0008u32 as i32,
            8 => 0xc000_0017u32 as i32,
            _ => STATUS_INVALID_PARAMETER,
        };
    }
    unsafe {
        base.write_unaligned(address);
        view_size.write_unaligned(rounded);
        if !offset.is_null() {
            offset.write_unaligned(file_offset as i64);
        }
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub extern "win64" fn NtUnmapViewOfSection(process: usize, base: usize) -> NtStatus {
    if process != crate::kernel32::GetCurrentProcess() {
        return 0xc000_0022u32 as i32; // STATUS_ACCESS_DENIED
    }
    if crate::storage::unmap_section_view(base) {
        STATUS_SUCCESS
    } else {
        0xc000_0019u32 as i32 // STATUS_NOT_MAPPED_VIEW
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySection(
    section: usize, class: u32, output: *mut u8, length: usize, returned: *mut usize,
) -> NtStatus {
    const BASIC_SIZE: usize = 24;
    if class != 0 {
        return 0xc000_0003_u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    let Some(size) = crate::storage::file_mapping_size(section) else {
        return 0xc000_0008_u32 as i32; // STATUS_INVALID_HANDLE
    };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(BASIC_SIZE) };
    }
    if length < BASIC_SIZE {
        return 0xc000_0004_u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output.cast::<[u64; 3]>().write_unaligned([0, 0x0800_0000, size as u64]);
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQueryDirectoryFile(
    file: usize,
    event: usize,
    apc: usize,
    _apc_context: usize,
    io_status: *mut u8,
    output: *mut u8,
    length: u32,
    class: u32,
    single: u8,
    filename: *const u8,
    restart: u8,
) -> NtStatus {
    unsafe {
        query_directory_file(file, event, apc, io_status, output, length, class, single, filename, restart, false)
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
unsafe fn query_directory_file(
    file: usize, event: usize, apc: usize, io_status: *mut u8, output: *mut u8,
    length: u32, class: u32, single: u8, filename: *const u8, restart: u8, no_cursor_update: bool,
) -> NtStatus {
    if output.is_null() || apc != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let pattern = if filename.is_null() {
        None
    } else {
        let bytes = unsafe { filename.cast::<u16>().read_unaligned() } as usize;
        let buffer = unsafe { filename.add(8).cast::<*const u16>().read_unaligned() };
        if bytes % 2 != 0 || (bytes != 0 && buffer.is_null()) {
            return STATUS_INVALID_PARAMETER;
        }
        (bytes != 0).then(|| {
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(buffer, bytes / 2) })
        })
    };
    let output = unsafe { std::slice::from_raw_parts_mut(output, length as usize) };
    let result = if no_cursor_update {
        crate::storage::nt_directory::query_without_cursor(file, class, pattern, single != 0, output)
    } else {
        crate::storage::nt_directory::query(file, class, pattern, restart != 0, single != 0, output)
    };
    let (status, bytes) = match result {
        Ok(bytes) => (STATUS_SUCCESS, bytes),
        Err(failure) => failure,
    };
    unsafe { write_io_status(io_status, status, bytes) };
    if event != 0 {
        crate::sync::SetEvent(event);
    }
    status
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn NtQueryDirectoryFileEx(
    file: usize, event: usize, apc: usize, _apc_context: usize, io_status: *mut u8,
    output: *mut u8, length: u32, class: u32, flags: u32, filename: *const u8,
) -> NtStatus {
    const RESTART_SCAN: u32 = 1;
    const RETURN_SINGLE_ENTRY: u32 = 2;
    const NO_CURSOR_UPDATE: u32 = 0x10;
    if flags & !(RESTART_SCAN | RETURN_SINGLE_ENTRY | NO_CURSOR_UPDATE) != 0 {
        let status = 0xc000_00bbu32 as i32; // STATUS_NOT_SUPPORTED
        unsafe { write_io_status(io_status, status, 0) };
        return status;
    }
    unsafe {
        query_directory_file(
            file, event, apc, io_status, output, length, class,
            u8::from(flags & RETURN_SINGLE_ENTRY != 0), filename,
            u8::from(flags & RESTART_SCAN != 0), flags & NO_CURSOR_UPDATE != 0,
        )
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySystemInformation(
    class: u32,
    information: *mut u8,
    length: u32,
    returned: *mut u32,
) -> NtStatus {
    unsafe { query_system_information(class, information, length, returned, false) }
}

#[cfg(target_os = "linux")]
pub unsafe fn query_system_information(
    class: u32, information: *mut u8, length: u32, returned: *mut u32, x86: bool,
) -> NtStatus {
    if class == 73 {
        let records = crate::kernel32::native_processor_records(None, x86).unwrap();
        return unsafe { copy_topology_information(&records, information, length, returned) };
    }
    let size = match class {
        0 if x86 => 44, // SystemBasicInformation with 32-bit pointers
        0 => 64, // SystemBasicInformation
        1 => 12, // SystemProcessorInformation
        28 => 12, // SystemTimeAdjustmentInformation
        _ => return 0xc000_0003_u32 as i32, // STATUS_INVALID_INFO_CLASS
    };
    if !returned.is_null() {
        unsafe { returned.write_unaligned(size) };
    }
    if length < size {
        return 0xc000_0004_u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if class == 28 {
        let output = information.cast::<u32>();
        unsafe {
            crate::kernel32::GetSystemTimeAdjustment(output, output.add(1), output.add(2).cast());
        }
        return STATUS_SUCCESS;
    }
    let mut system = [0u8; 48];
    unsafe { crate::kernel32::GetSystemInfo(system.as_mut_ptr()) };
    let value = |offset| u32::from_le_bytes(system[offset..offset + 4].try_into().unwrap());
    let output = unsafe { std::slice::from_raw_parts_mut(information, size as usize) };
    output.fill(0);
    if class == 0 {
        let page_size = value(4);
        let pages = std::fs::read_to_string("/proc/meminfo").ok()
            .map_or(0, |info| crate::kernel32::linux_memory_bytes(&info, "MemTotal"))
            / u64::from(page_size);
        let pages = pages.min(u64::from(u32::MAX)) as u32;
        output[4..8].copy_from_slice(&crate::kernel32::SYSTEM_TIME_INCREMENT.to_le_bytes());
        output[8..12].copy_from_slice(&page_size.to_le_bytes());
        output[12..16].copy_from_slice(&pages.to_le_bytes());
        output[20..24].copy_from_slice(&pages.saturating_sub(1).to_le_bytes());
        output[24..28].copy_from_slice(&system[40..44]);
        if x86 {
            let count = crate::kernel32::x86_processor_count();
            output[28..32].copy_from_slice(&value(8).to_le_bytes());
            output[32..36].copy_from_slice(&crate::kernel32::X86_MAX_APPLICATION_ADDRESS.to_le_bytes());
            output[36..40].copy_from_slice(&(u32::MAX >> (32 - count)).to_le_bytes());
            output[40] = count as u8;
        } else {
            output[32..56].copy_from_slice(&system[8..32]);
            output[56] = value(32).min(255) as u8;
        }
    } else {
        if !x86 {
            output[..2].copy_from_slice(&system[..2]);
        }
        output[2..6].copy_from_slice(&system[44..48]);
        let count = if x86 { crate::kernel32::x86_processor_count() } else { value(32) };
        output[6..8].copy_from_slice(&(count as u16).to_le_bytes());
    }
    STATUS_SUCCESS
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn time_adjustment_query_agrees_with_win32_and_basic_information() {
    let mut time = [0u32; 3];
    let mut basic = [0u8; 64];
    let mut returned = 0;
    unsafe {
        assert_eq!(NtQuerySystemInformation(28, time.as_mut_ptr().cast(), 12, &mut returned), 0);
        assert_eq!(returned, 12);
        assert_eq!(NtQuerySystemInformation(0, basic.as_mut_ptr(), 64, &mut returned), 0);
        let mut adjustment = 0;
        let mut increment = 0;
        let mut disabled = 0;
        assert_eq!(crate::kernel32::GetSystemTimeAdjustment(&mut adjustment, &mut increment, &mut disabled), 1);
        assert_eq!(time, [adjustment, increment, disabled as u32]);
        assert_eq!(increment, u32::from_le_bytes(basic[4..8].try_into().unwrap()));
        assert_eq!(disabled, 1);
    }
}

#[cfg(target_os = "linux")]
unsafe fn copy_topology_information(
    records: &[u8], information: *mut u8, length: u32, returned: *mut u32,
) -> NtStatus {
    let size = records.len() as u32;
    if !returned.is_null() {
        unsafe { returned.write_unaligned(size) };
    }
    if length < size {
        return 0xc000_0004u32 as i32; // STATUS_INFO_LENGTH_MISMATCH
    }
    if size != 0 {
        if information.is_null() {
            return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
        }
        unsafe { std::ptr::copy_nonoverlapping(records.as_ptr(), information, records.len()) };
    }
    STATUS_SUCCESS
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn NtQuerySystemInformationEx(
    class: u32, query: *const u8, query_length: u32, information: *mut u8, length: u32,
    returned: *mut u32,
) -> NtStatus {
    unsafe { query_system_information_ex(class, query, query_length, information, length, returned, false) }
}

#[cfg(target_os = "linux")]
pub unsafe fn query_system_information_ex(
    class: u32, query: *const u8, query_length: u32, information: *mut u8, length: u32,
    returned: *mut u32, x86: bool,
) -> NtStatus {
    if class != 107 {
        return 0xc000_0003u32 as i32; // STATUS_INVALID_INFO_CLASS
    }
    if query.is_null() || query_length < 4 {
        return STATUS_INVALID_PARAMETER;
    }
    let relationship = unsafe { query.cast::<u32>().read_unaligned() };
    let Some(records) = crate::kernel32::native_processor_records(Some(relationship), x86) else {
        return STATUS_INVALID_PARAMETER;
    };
    unsafe { copy_topology_information(&records, information, length, returned) }
}
