//! DER encoders for the X.509 structures supported by Mead.

use super::{Blob, cert_blob_bytes};

pub(super) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        let length = body.len().to_be_bytes();
        let start = length.iter().position(|&byte| byte != 0).unwrap();
        out.push(0x80 | (length.len() - start) as u8);
        out.extend_from_slice(&length[start..]);
    }
    out.extend_from_slice(body);
    out
}

pub(super) fn oid(text: &[u8]) -> Option<Vec<u8>> {
    fn append_arc(output: &mut Vec<u8>, mut value: u64) {
        let mut bytes = [0u8; 10];
        let mut index = bytes.len() - 1;
        bytes[index] = (value & 127) as u8;
        while value >= 128 {
            value >>= 7;
            index -= 1;
            bytes[index] = 128 | (value & 127) as u8;
        }
        output.extend_from_slice(&bytes[index..]);
    }
    let mut arcs = std::str::from_utf8(text).ok()?.split('.');
    let first: u64 = arcs.next()?.parse().ok()?;
    let second: u64 = arcs.next()?.parse().ok()?;
    if first > 2 || first < 2 && second >= 40 {
        return None;
    }
    let mut body = Vec::new();
    append_arc(&mut body, first.checked_mul(40)?.checked_add(second)?);
    for arc in arcs {
        append_arc(&mut body, arc.parse().ok()?);
    }
    Some(tlv(6, &body))
}

#[repr(C)]
struct BitBlob {
    data: Blob,
    unused: u32,
}

#[repr(C)]
struct KeyInfo {
    algorithm: *const std::ffi::c_char,
    parameters: Blob,
    key: BitBlob,
}

#[repr(C)]
struct Usage {
    count: u32,
    identifiers: *const *const std::ffi::c_char,
}

unsafe fn bit_string(info: *const BitBlob) -> Option<Vec<u8>> {
    let unused = unsafe { (&raw const (*info).unused).read_unaligned() };
    let data = unsafe { cert_blob_bytes(&raw const (*info).data) }?;
    if unused > 7 || (data.is_empty() && unused != 0) {
        return None;
    }
    let mut body = Vec::with_capacity(data.len() + 1);
    body.push(unused as u8);
    body.extend_from_slice(data);
    if !data.is_empty() {
        *body.last_mut()? &= 0xff << unused;
    }
    Some(tlv(3, &body))
}

unsafe fn encode_object(kind: usize, input: *const u8) -> Option<Vec<u8>> {
    match kind {
        8 => {
            let info = input.cast::<KeyInfo>();
            let name = unsafe { (&raw const (*info).algorithm).read_unaligned() };
            if name.is_null() {
                return None;
            }
            let mut algorithm = oid(unsafe { std::ffi::CStr::from_ptr(name) }.to_bytes())?;
            let parameters = unsafe { cert_blob_bytes(&raw const (*info).parameters) }?;
            algorithm.extend_from_slice(parameters);
            let mut sequence = tlv(0x30, &algorithm);
            sequence.extend(unsafe { bit_string(&raw const (*info).key) }?);
            Some(tlv(0x30, &sequence))
        }
        14 => unsafe { bit_string(input.cast()) },
        25 => Some(tlv(4, unsafe { cert_blob_bytes(input.cast()) }?)),
        36 => {
            let info = unsafe { input.cast::<Usage>().read_unaligned() };
            if info.count != 0 && info.identifiers.is_null() {
                return None;
            }
            let mut sequence = Vec::new();
            for index in 0..info.count as usize {
                let name = unsafe { info.identifiers.add(index).read_unaligned() };
                if name.is_null() {
                    return None;
                }
                sequence.extend(oid(unsafe { std::ffi::CStr::from_ptr(name) }.to_bytes())?);
            }
            Some(tlv(0x30, &sequence))
        }
        _ => None,
    }
}

#[repr(C)]
struct EncodeParameters {
    size: u32,
    allocate: Option<unsafe extern "win64" fn(usize) -> *mut u8>,
    _free: Option<unsafe extern "win64" fn(*mut u8)>,
}

pub unsafe extern "win64" fn CryptEncodeObjectEx(
    encoding: u32,
    kind: usize,
    input: *const u8,
    flags: u32,
    parameters: *const u8,
    output: *mut u8,
    size: *mut u32,
) -> i32 {
    const ALLOCATE: u32 = 0x8000;
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if encoding & 0xffff != 1 || size.is_null() || input.is_null() || kind == 0 {
        return fail(87);
    }
    let kind = if kind <= 0xffff {
        kind
    } else {
        match unsafe { std::ffi::CStr::from_ptr(kind as *const _) }.to_bytes() {
            b"2.5.29.15" => 14,
            b"2.5.29.14" => 25,
            b"2.5.29.37" => 36,
            _ => 0,
        }
    };
    if !matches!(kind, 8 | 14 | 25 | 36) {
        return fail(2); // No encoder registered for this structure.
    }
    let Some(encoded) = (unsafe { encode_object(kind, input) }) else {
        return fail(87);
    };
    let Ok(needed) = u32::try_from(encoded.len()) else {
        return fail(8);
    };
    if output.is_null() {
        unsafe { size.write_unaligned(needed) };
        return 1;
    }
    let destination = if flags & ALLOCATE != 0 {
        unsafe { output.cast::<usize>().write_unaligned(0) };
        let allocator = if parameters.is_null() {
            None
        } else {
            let parameters = parameters.cast::<EncodeParameters>();
            if unsafe { (&raw const (*parameters).size).read_unaligned() } as usize
                != std::mem::size_of::<EncodeParameters>()
            {
                return fail(87);
            }
            unsafe { (&raw const (*parameters).allocate).read_unaligned() }
        };
        let allocated = match allocator {
            Some(allocate) => unsafe { allocate(encoded.len()) },
            None => crate::kernel32::LocalAlloc(0, encoded.len()) as *mut u8,
        };
        if allocated.is_null() {
            return fail(8);
        }
        unsafe { output.cast::<*mut u8>().write_unaligned(allocated) };
        allocated
    } else {
        if unsafe { size.read_unaligned() } < needed {
            unsafe { size.write_unaligned(needed) };
            return fail(234);
        }
        output
    };
    unsafe {
        std::ptr::copy_nonoverlapping(encoded.as_ptr(), destination, encoded.len());
        size.write_unaligned(needed);
    }
    1
}

pub unsafe extern "win64" fn CryptEncodeObject(
    encoding: u32,
    kind: usize,
    input: *const u8,
    output: *mut u8,
    size: *mut u32,
) -> i32 {
    unsafe { CryptEncodeObjectEx(encoding, kind, input, 0, std::ptr::null(), output, size) }
}
