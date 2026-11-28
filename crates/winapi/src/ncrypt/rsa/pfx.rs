//! PKCS#12 decoding through the same OpenSSL provider used by CNG keys.

use std::ffi::{CStr, c_void};
use std::ptr::null_mut;

use super::{Crypto, PrivateKey, library};

pub(in crate::ncrypt) struct Archive {
    pub leaf: Option<Vec<u8>>,
    pub chain: Vec<Vec<u8>>,
    pub key: Option<(PrivateKey, Box<[u8]>)>,
}

struct Parsed {
    library: &'static Crypto,
    key: *mut c_void,
    leaf: *mut c_void,
    chain: *mut c_void,
}

impl Drop for Parsed {
    fn drop(&mut self) {
        unsafe {
            (self.library.free)(self.key);
            (self.library.cert_free)(self.leaf);
            if !self.chain.is_null() {
                for index in 0..(self.library.stack_count)(self.chain) {
                    (self.library.cert_free)((self.library.stack_value)(self.chain, index));
                }
                (self.library.stack_free)(self.chain);
            }
        }
    }
}

fn encode(library: &Crypto, cert: *mut c_void) -> Result<Vec<u8>, i32> {
    let length = unsafe { (library.cert_encode)(cert, null_mut()) };
    if length <= 0 {
        return Err(super::super::BAD_DATA);
    }
    let mut der = vec![0; length as usize];
    let mut cursor = der.as_mut_ptr();
    if unsafe { (library.cert_encode)(cert, &mut cursor) } != length {
        return Err(super::super::BAD_DATA);
    }
    Ok(der)
}

pub(in crate::ncrypt) fn parse(
    bytes: &[u8],
    password: &CStr,
    certificates_only: bool,
) -> Result<Archive, i32> {
    let library = library().ok_or(super::super::NOT_SUPPORTED)?;
    let mut cursor = bytes.as_ptr();
    let archive =
        unsafe { (library.pfx_decode)(null_mut(), &mut cursor, bytes.len() as libc::c_long) };
    if archive.is_null() {
        return Err(super::super::BAD_DATA);
    }
    let mut parsed = Parsed {
        library,
        key: null_mut(),
        leaf: null_mut(),
        chain: null_mut(),
    };
    let status = unsafe {
        let status = (library.pfx_parse)(
            archive,
            password.as_ptr(),
            &mut parsed.key,
            &mut parsed.leaf,
            &mut parsed.chain,
        );
        (library.pfx_free)(archive);
        status
    };
    if status != 1 {
        return Err(86); // ERROR_INVALID_PASSWORD
    }
    if cursor != bytes.as_ptr().wrapping_add(bytes.len()) {
        return Err(super::super::BAD_DATA);
    }
    let leaf = if parsed.leaf.is_null() {
        None
    } else {
        Some(encode(library, parsed.leaf)?)
    };
    let mut chain = Vec::new();
    if !parsed.chain.is_null() {
        for index in 0..unsafe { (library.stack_count)(parsed.chain) } {
            chain.push(encode(library, unsafe {
                (library.stack_value)(parsed.chain, index)
            })?);
        }
    }
    let key = if certificates_only || parsed.key.is_null() {
        None
    } else {
        if unsafe { (library.is_a)(parsed.key, c"RSA".as_ptr()) } != 1 {
            return Err(super::super::NOT_SUPPORTED);
        }
        let pointer = std::mem::replace(&mut parsed.key, null_mut());
        let key = PrivateKey { library, pointer };
        let public = key.public_blob()?;
        Some((key, public))
    };
    Ok(Archive { leaf, chain, key })
}
