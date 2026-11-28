//! X.509 certificate creation for finalized guest CNG RSA keys.

use super::{
    Blob,
    certificate::{CertCreateCertificateContext, associate_private_key},
    der_element,
    encode::{oid, tlv},
};
use std::ffi::{CStr, c_char};

const BAD_DATA: u32 = 0x80090005;
const UNSUPPORTED: u32 = 0x80090029;

#[repr(C)]
struct Algorithm {
    oid: *const c_char,
    parameters: Blob,
}

#[repr(C)]
struct GuestExtension {
    oid: *const c_char,
    critical: i32,
    data: Blob,
}

#[repr(C)]
struct Extensions {
    count: u32,
    entries: *const GuestExtension,
}

fn integer(bytes: &[u8]) -> Vec<u8> {
    let bytes = bytes
        .iter()
        .position(|&value| value != 0)
        .map_or(&[0][..], |offset| &bytes[offset..]);
    if bytes[0] & 0x80 == 0 {
        return tlv(0x02, bytes);
    }
    let mut padded = Vec::with_capacity(bytes.len() + 1);
    padded.push(0);
    padded.extend(bytes);
    tlv(0x02, &padded)
}

fn algorithm(id: &[u8]) -> Option<Vec<u8>> {
    let mut data = oid(id)?;
    data.extend([0x05, 0]);
    Some(tlv(0x30, &data))
}

fn spki(public: &[u8]) -> Option<Vec<u8>> {
    let exponent_len = u32::from_le_bytes(public.get(8..12)?.try_into().ok()?) as usize;
    let (exponent, modulus) = public.get(24..)?.split_at_checked(exponent_len)?;
    let mut public = integer(modulus);
    public.extend(integer(exponent));
    let mut bits = vec![0];
    bits.extend(tlv(0x30, &public));
    let mut key = algorithm(b"1.2.840.113549.1.1.1")?;
    key.extend(tlv(0x03, &bits));
    Some(tlv(0x30, &key))
}

unsafe fn validity(input: *const u16, default: u64) -> Option<u64> {
    if input.is_null() {
        return Some(default);
    }
    let mut time = 0u64;
    (unsafe { crate::kernel32::SystemTimeToFileTime(input, (&mut time as *mut u64).cast()) } != 0)
        .then_some(time)
}

fn encode_time(filetime: u64) -> Option<Vec<u8>> {
    let seconds = i64::try_from(filetime / 10_000_000).ok()? - 11_644_473_600;
    let mut time = std::mem::MaybeUninit::<libc::tm>::uninit();
    if unsafe { libc::gmtime_r(&seconds, time.as_mut_ptr()) }.is_null() {
        return None;
    }
    let time = unsafe { time.assume_init() };
    let year = time.tm_year + 1900;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let (tag, year) = if (1950..=2049).contains(&year) {
        (0x17, format!("{:02}", year % 100))
    } else {
        (0x18, format!("{year:04}"))
    };
    let time = format!(
        "{year}{:02}{:02}{:02}{:02}{:02}Z",
        time.tm_mon + 1,
        time.tm_mday,
        time.tm_hour,
        time.tm_min,
        time.tm_sec
    );
    Some(tlv(tag, time.as_bytes()))
}

unsafe fn encode_extensions(extensions: *const Extensions) -> Option<Vec<u8>> {
    if extensions.is_null() {
        return Some(Vec::new());
    }
    let extensions = unsafe { &*extensions };
    if extensions.count == 0 {
        return Some(Vec::new());
    }
    if extensions.entries.is_null() || extensions.count > 1024 {
        return None;
    }
    let mut encoded = Vec::new();
    for extension in
        unsafe { std::slice::from_raw_parts(extensions.entries, extensions.count as usize) }
    {
        if extension.oid.is_null() || extension.data.data.is_null() {
            return None;
        }
        let mut item = oid(unsafe { CStr::from_ptr(extension.oid) }.to_bytes())?;
        if extension.critical != 0 {
            item.extend([1, 1, 0xff]);
        }
        let value =
            unsafe { std::slice::from_raw_parts(extension.data.data, extension.data.len as usize) };
        item.extend(tlv(4, value));
        encoded.extend(tlv(0x30, &item));
    }
    Some(tlv(0xa3, &tlv(0x30, &encoded)))
}

pub unsafe extern "win64" fn CertCreateSelfSignCertificate(
    key: usize,
    subject: *const u8,
    flags: u32,
    provider: *const u8,
    signature: *const u8,
    start: *const u16,
    end: *const u16,
    extensions: *const u8,
) -> usize {
    let create = || -> Result<usize, u32> {
        if subject.is_null() {
            return Err(87);
        }
        if flags & !2 != 0 || !provider.is_null() {
            return Err(UNSUPPORTED);
        }
        let subject = unsafe { &*subject.cast::<Blob>() };
        if subject.data.is_null() || subject.len == 0 {
            return Err(BAD_DATA);
        }
        let subject = unsafe { std::slice::from_raw_parts(subject.data, subject.len as usize) };
        if !der_element(subject, 0x30).is_some_and(|(_, rest)| rest.is_empty()) {
            return Err(BAD_DATA);
        }
        let (id, digest) = if signature.is_null() {
            (&b"1.2.840.113549.1.1.5"[..], c"SHA1")
        } else {
            let signature = unsafe { &*signature.cast::<Algorithm>() };
            if signature.oid.is_null() {
                return Err(87);
            }
            let id = unsafe { CStr::from_ptr(signature.oid) }.to_bytes();
            let digest = match id {
                b"1.2.840.113549.1.1.5" => c"SHA1",
                b"1.2.840.113549.1.1.11" => c"SHA256",
                b"1.2.840.113549.1.1.12" => c"SHA384",
                b"1.2.840.113549.1.1.13" => c"SHA512",
                _ => return Err(UNSUPPORTED),
            };
            (id, digest)
        };
        let mut now = 0;
        unsafe { crate::kernel32::GetSystemTimeAsFileTime(&mut now) };
        let start = unsafe { validity(start, now) }.ok_or(87u32)?;
        let default_end = start.saturating_add(365 * 86_400 * 10_000_000);
        let end = unsafe { validity(end, default_end) }
            .filter(|&value| value >= start)
            .ok_or(87u32)?;
        let mut validity = encode_time(start).ok_or(87u32)?;
        validity.extend(encode_time(end).ok_or(87u32)?);
        let key = crate::ncrypt::certificate_key(key).map_err(|error| error as u32)?;
        let mut serial = [0; 16];
        if !unsafe { crate::prng::system_random(serial.as_mut_ptr(), serial.len()) } {
            return Err(31);
        }
        let algorithm = algorithm(id).ok_or(BAD_DATA)?;
        let mut tbs = vec![0xa0, 3, 2, 1, 2];
        tbs.extend(integer(&serial));
        tbs.extend(&algorithm);
        tbs.extend(subject);
        tbs.extend(tlv(0x30, &validity));
        tbs.extend(subject);
        tbs.extend(spki(key.public()).ok_or(BAD_DATA)?);
        tbs.extend(unsafe { encode_extensions(extensions.cast()) }.ok_or(BAD_DATA)?);
        let mut certificate = tlv(0x30, &tbs);
        let mut signature = vec![0];
        signature.extend(
            key.sign(digest, &certificate)
                .map_err(|error| error as u32)?,
        );
        certificate.extend(algorithm);
        certificate.extend(tlv(3, &signature));
        let certificate = tlv(0x30, &certificate);
        let context = unsafe {
            CertCreateCertificateContext(1, certificate.as_ptr(), certificate.len() as u32)
        };
        if context != 0 && flags & 2 == 0 {
            associate_private_key(context, key);
        }
        Ok(context)
    };
    match create() {
        Ok(certificate) => certificate,
        Err(status) => {
            mead_rt::set_guest_last_error(status);
            0
        }
    }
}

#[test]
fn certificate_retains_private_key_after_original_handle_closes() {
    use super::certificate::{
        CertFreeCertificateContext, CryptAcquireCertificatePrivateKey,
    };
    use crate::ncrypt::*;
    use std::ptr::{null, null_mut};

    let rsa = [82u16, 83, 65, 0];
    let name = b"\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Mead";
    let subject = Blob {
        len: name.len() as u32,
        data: name.as_ptr(),
    };
    let (mut provider, mut key, mut cached, mut uncached) = (0, 0, 0, 0);
    let (mut spec, mut caller_frees) = (0, 0);
    unsafe {
        assert_eq!(NCryptOpenStorageProvider(&mut provider, null(), 0), 0);
        assert_eq!(
            NCryptCreatePersistedKey(provider, &mut key, rsa.as_ptr(), null(), 0, 0),
            0
        );
        assert_eq!(NCryptFinalizeKey(key, 0), 0);
        let context = CertCreateSelfSignCertificate(
            key,
            (&subject as *const Blob).cast(),
            0,
            null(),
            null(),
            null(),
            null(),
            null(),
        );
        assert_ne!(context, 0);
        assert_eq!(NCryptFreeObject(key), 0);
        assert_eq!(
            CryptAcquireCertificatePrivateKey(
                context,
                0x40000,
                null(),
                &mut uncached,
                &mut spec,
                &mut caller_frees,
            ),
            1
        );
        assert_eq!((spec, caller_frees), (u32::MAX, 1));
        assert_eq!(
            CryptAcquireCertificatePrivateKey(
                context,
                0x40001,
                null(),
                &mut cached,
                null_mut(),
                &mut caller_frees,
            ),
            1
        );
        assert_eq!(caller_frees, 0);
        assert!(certificate_key(cached).is_ok());
        assert_eq!(CertFreeCertificateContext(context), 1);
        assert!(certificate_key(cached).is_err());
        assert!(certificate_key(uncached).is_ok());
        assert_eq!(NCryptFreeObject(uncached), 0);
        assert_eq!(NCryptFreeObject(provider), 0);
    }
}
