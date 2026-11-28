//! Import PKCS#12 certificates into an owned guest memory store.

use super::Blob;
use super::certificate::{
    CertAddCertificateContextToStore, CertCreateCertificateContext, CertFreeCertificateContext,
    CertOpenStore, associate_private_key,
};
use std::ffi::CString;
use std::ptr::null;

pub unsafe extern "win64" fn PFXImportCertStore(
    blob: *const u8,
    password: *const u16,
    flags: u32,
) -> usize {
    const CERTIFICATES_ONLY: u32 = 0x400;
    const ALLOWED: u32 = 0x1 | 0x40 | 0x100 | 0x200 | CERTIFICATES_ONLY | 0x1000 | 0x8000;
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if blob.is_null() || flags & !ALLOWED != 0 {
        return fail(87);
    }
    let blob = unsafe { &*blob.cast::<Blob>() };
    if blob.data.is_null() || blob.len == 0 {
        return fail(87);
    }
    let data = unsafe { std::slice::from_raw_parts(blob.data, blob.len as usize) };
    let password = unsafe { mead_rt::wide_to_string(password) }.unwrap_or_default();
    let Ok(password) = CString::new(password) else {
        return fail(87);
    };
    let certificates = match crate::ncrypt::decode_pfx(
        data,
        &password,
        flags & CERTIFICATES_ONLY != 0,
        flags & 1 != 0,
    ) {
        Ok(certificates) => certificates,
        Err(error) => return fail(error as u32),
    };
    let store = unsafe { CertOpenStore(2, 0, 0, 0, null()) };
    if store == 0 {
        return 0;
    }
    for (der, key) in certificates {
        let certificate =
            unsafe { CertCreateCertificateContext(1, der.as_ptr(), der.len() as u32) };
        if certificate == 0 {
            super::CertCloseStore(store, 0);
            return 0;
        }
        if let Some(key) = key {
            associate_private_key(certificate, key);
        }
        let added = unsafe {
            CertAddCertificateContextToStore(store, certificate, 4, std::ptr::null_mut())
        };
        CertFreeCertificateContext(certificate);
        if added == 0 {
            super::CertCloseStore(store, 0);
            return 0;
        }
    }
    store
}
