//! Host-backed RSA key generation for the guest software key provider.

use std::ffi::{c_char, c_int, c_void};
use std::sync::OnceLock;

mod pfx;
pub(super) use pfx::parse;

struct Crypto {
    pfx_decode: unsafe extern "C" fn(*mut *mut c_void, *mut *const u8, libc::c_long) -> *mut c_void,
    pfx_free: unsafe extern "C" fn(*mut c_void),
    pfx_parse: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> c_int,
    cert_encode: unsafe extern "C" fn(*mut c_void, *mut *mut u8) -> c_int,
    cert_free: unsafe extern "C" fn(*mut c_void),
    stack_count: unsafe extern "C" fn(*const c_void) -> c_int,
    stack_value: unsafe extern "C" fn(*const c_void, c_int) -> *mut c_void,
    stack_free: unsafe extern "C" fn(*mut c_void),
    is_a: unsafe extern "C" fn(*const c_void, *const c_char) -> c_int,
    generate: unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, ...) -> *mut c_void,
    free: unsafe extern "C" fn(*mut c_void),
    get_bn: unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_void) -> c_int,
    num_bits: unsafe extern "C" fn(*mut c_void) -> c_int,
    to_bytes: unsafe extern "C" fn(*mut c_void, *mut u8) -> c_int,
    free_bn: unsafe extern "C" fn(*mut c_void),
    digest_by_name: unsafe extern "C" fn(*const c_char) -> *const c_void,
    new_digest_context: unsafe extern "C" fn() -> *mut c_void,
    free_digest_context: unsafe extern "C" fn(*mut c_void),
    sign_init: unsafe extern "C" fn(
        *mut c_void,
        *mut *mut c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
    ) -> c_int,
    sign: unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, *const u8, usize) -> c_int,
}

fn library() -> Option<&'static Crypto> {
    static CRYPTO: OnceLock<Option<Crypto>> = OnceLock::new();
    CRYPTO
        .get_or_init(|| unsafe {
            let library = libc::dlopen(
                c"libcrypto.so.3".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if library.is_null() {
                return None;
            }
            macro_rules! load {
                ($name:literal) => {{
                    let symbol = libc::dlsym(library, concat!($name, "\0").as_ptr().cast());
                    if symbol.is_null() {
                        libc::dlclose(library);
                        return None;
                    }
                    std::mem::transmute(symbol)
                }};
            }
            Some(Crypto {
                pfx_decode: load!("d2i_PKCS12"),
                pfx_free: load!("PKCS12_free"),
                pfx_parse: load!("PKCS12_parse"),
                cert_encode: load!("i2d_X509"),
                cert_free: load!("X509_free"),
                stack_count: load!("OPENSSL_sk_num"),
                stack_value: load!("OPENSSL_sk_value"),
                stack_free: load!("OPENSSL_sk_free"),
                is_a: load!("EVP_PKEY_is_a"),
                generate: load!("EVP_PKEY_Q_keygen"),
                free: load!("EVP_PKEY_free"),
                get_bn: load!("EVP_PKEY_get_bn_param"),
                num_bits: load!("BN_num_bits"),
                to_bytes: load!("BN_bn2bin"),
                free_bn: load!("BN_clear_free"),
                digest_by_name: load!("EVP_get_digestbyname"),
                new_digest_context: load!("EVP_MD_CTX_new"),
                free_digest_context: load!("EVP_MD_CTX_free"),
                sign_init: load!("EVP_DigestSignInit"),
                sign: load!("EVP_DigestSign"),
            })
        })
        .as_ref()
}

pub(super) struct PrivateKey {
    library: &'static Crypto,
    pointer: *mut c_void,
}

// Ownership moves between threads only while protected by the key table.
unsafe impl Send for PrivateKey {}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        unsafe { (self.library.free)(self.pointer) };
    }
}

impl PrivateKey {
    pub(super) fn native(&self) -> *mut c_void {
        self.pointer
    }

    pub(super) fn sign(
        &self,
        digest: &std::ffi::CStr,
        data: &[u8],
        capacity: usize,
    ) -> Result<Vec<u8>, i32> {
        unsafe {
            let digest = (self.library.digest_by_name)(digest.as_ptr());
            if digest.is_null() {
                return Err(super::NOT_SUPPORTED);
            }
            let context = (self.library.new_digest_context)();
            if context.is_null() {
                return Err(0x8009000eu32 as i32);
            }
            let mut result = vec![0; capacity];
            let mut length = capacity;
            let success = (self.library.sign_init)(
                context,
                std::ptr::null_mut(),
                digest,
                std::ptr::null_mut(),
                self.pointer,
            ) == 1
                && (self.library.sign)(
                    context,
                    result.as_mut_ptr(),
                    &mut length,
                    data.as_ptr(),
                    data.len(),
                ) == 1;
            (self.library.free_digest_context)(context);
            if !success || length > capacity {
                return Err(super::BAD_DATA);
            }
            result.truncate(length);
            Ok(result)
        }
    }

    fn component(&self, name: &std::ffi::CStr) -> Option<(u32, Vec<u8>)> {
        unsafe {
            let mut number = std::ptr::null_mut();
            if (self.library.get_bn)(self.pointer, name.as_ptr(), &mut number) != 1 {
                return None;
            }
            let bits = (self.library.num_bits)(number).max(0) as u32;
            let mut bytes = vec![0; bits.div_ceil(8) as usize];
            let written = (self.library.to_bytes)(number, bytes.as_mut_ptr());
            (self.library.free_bn)(number);
            (written > 0 && written as usize == bytes.len()).then_some((bits, bytes))
        }
    }
}

pub(super) fn generate(bits: u32) -> Result<(PrivateKey, Box<[u8]>), i32> {
    let library = library().ok_or(super::NOT_SUPPORTED)?;
    let pointer = unsafe {
        (library.generate)(
            std::ptr::null_mut(),
            std::ptr::null(),
            c"RSA".as_ptr(),
            bits as usize,
        )
    };
    if pointer.is_null() {
        return Err(super::BAD_DATA);
    }
    let key = PrivateKey { library, pointer };
    let public = key.public_blob()?;
    Ok((key, public))
}

impl PrivateKey {
    fn public_blob(&self) -> Result<Box<[u8]>, i32> {
        let (bits, modulus) = self.component(c"n").ok_or(super::BAD_DATA)?;
        let (_, exponent) = self.component(c"e").ok_or(super::BAD_DATA)?;
        let mut blob = Vec::with_capacity(24 + modulus.len() + exponent.len());
        blob.extend(b"RSA1");
        for value in [bits, exponent.len() as u32, modulus.len() as u32, 0, 0] {
            blob.extend(value.to_le_bytes());
        }
        blob.extend(exponent);
        blob.extend(modulus);
        Ok(blob.into_boxed_slice())
    }
}
