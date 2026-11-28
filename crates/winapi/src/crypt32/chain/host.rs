//! Build and verify a certificate chain with the host OpenSSL trust store.

use libc::{c_char, c_int, c_long, c_void};
use std::ptr::null_mut;
use std::sync::OnceLock;

type Ptr = *mut c_void;

struct Api {
    decode: unsafe extern "C" fn(*mut Ptr, *mut *const u8, c_long) -> Ptr,
    encode: unsafe extern "C" fn(Ptr, *mut *mut u8) -> c_int,
    free_cert: unsafe extern "C" fn(Ptr),
    new_store: unsafe extern "C" fn() -> Ptr,
    free_store: unsafe extern "C" fn(Ptr),
    defaults: unsafe extern "C" fn(Ptr) -> c_int,
    new_context: unsafe extern "C" fn() -> Ptr,
    free_context: unsafe extern "C" fn(Ptr),
    init: unsafe extern "C" fn(Ptr, Ptr, Ptr, Ptr) -> c_int,
    set_time: unsafe extern "C" fn(Ptr, libc::c_ulong, libc::time_t),
    purpose: unsafe extern "C" fn(Ptr, c_int) -> c_int,
    verify: unsafe extern "C" fn(Ptr) -> c_int,
    error: unsafe extern "C" fn(Ptr) -> c_int,
    depth: unsafe extern "C" fn(Ptr) -> c_int,
    chain: unsafe extern "C" fn(Ptr) -> Ptr,
    new_stack: unsafe extern "C" fn() -> Ptr,
    free_stack: unsafe extern "C" fn(Ptr),
    push: unsafe extern "C" fn(Ptr, Ptr) -> c_int,
    count: unsafe extern "C" fn(Ptr) -> c_int,
    value: unsafe extern "C" fn(Ptr, c_int) -> Ptr,
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let library = libc::dlopen(
            c"libcrypto.so.3".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_LOCAL,
        );
        if library.is_null() {
            return None;
        }
        macro_rules! load {
            ($name:literal) => {{
                let pointer = libc::dlsym(library, concat!($name, "\0").as_ptr().cast::<c_char>());
                if pointer.is_null() {
                    libc::dlclose(library);
                    return None;
                }
                std::mem::transmute(pointer)
            }};
        }
        Some(Api {
            decode: load!("d2i_X509"),
            encode: load!("i2d_X509"),
            free_cert: load!("X509_free"),
            new_store: load!("X509_STORE_new"),
            free_store: load!("X509_STORE_free"),
            defaults: load!("X509_STORE_set_default_paths"),
            new_context: load!("X509_STORE_CTX_new"),
            free_context: load!("X509_STORE_CTX_free"),
            init: load!("X509_STORE_CTX_init"),
            set_time: load!("X509_STORE_CTX_set_time"),
            purpose: load!("X509_STORE_CTX_set_purpose"),
            verify: load!("X509_verify_cert"),
            error: load!("X509_STORE_CTX_get_error"),
            depth: load!("X509_STORE_CTX_get_error_depth"),
            chain: load!("X509_STORE_CTX_get0_chain"),
            new_stack: load!("OPENSSL_sk_new_null"),
            free_stack: load!("OPENSSL_sk_free"),
            push: load!("OPENSSL_sk_push"),
            count: load!("OPENSSL_sk_num"),
            value: load!("OPENSSL_sk_value"),
        })
    })
    .as_ref()
}

struct Data {
    api: &'static Api,
    store: Ptr,
    context: Ptr,
    untrusted: Ptr,
    certs: Vec<Ptr>,
}

impl Drop for Data {
    fn drop(&mut self) {
        unsafe {
            (self.api.free_context)(self.context);
            (self.api.free_stack)(self.untrusted);
            for &cert in &self.certs {
                (self.api.free_cert)(cert);
            }
            (self.api.free_store)(self.store);
        }
    }
}

pub(super) struct VerifiedChain {
    pub certificates: Vec<Vec<u8>>,
    pub error: i32,
    pub depth: usize,
}

pub(super) fn verify(
    leaf: &[u8],
    intermediates: &[Vec<u8>],
    time: Option<i64>,
    purpose: i32,
) -> Result<VerifiedChain, u32> {
    let api = api().ok_or(50u32)?;
    let mut data = Data {
        api,
        store: unsafe { (api.new_store)() },
        context: unsafe { (api.new_context)() },
        untrusted: unsafe { (api.new_stack)() },
        certs: Vec::new(),
    };
    if data.store.is_null() || data.context.is_null() || data.untrusted.is_null() {
        return Err(8);
    }
    if unsafe { (api.defaults)(data.store) } != 1 {
        return Err(0x80092004);
    }
    for bytes in std::iter::once(leaf).chain(intermediates.iter().map(Vec::as_slice)) {
        let mut cursor = bytes.as_ptr();
        let cert = unsafe { (api.decode)(null_mut(), &mut cursor, bytes.len() as c_long) };
        if cert.is_null() {
            return Err(0x80093103);
        }
        data.certs.push(cert);
        if data.certs.len() > 1 && unsafe { (api.push)(data.untrusted, cert) } <= 0 {
            return Err(8);
        }
    }
    unsafe {
        if (api.init)(data.context, data.store, data.certs[0], data.untrusted) != 1 {
            return Err(8);
        }
        if let Some(time) = time {
            (api.set_time)(data.context, 0, time);
        }
        if purpose != 0 && (api.purpose)(data.context, purpose) != 1 {
            return Err(87);
        }
        let status = (api.verify)(data.context);
        if status < 0 {
            return Err(0x80092004);
        }
        let error = if status == 1 {
            0
        } else {
            (api.error)(data.context)
        };
        let depth = (api.depth)(data.context).max(0) as usize;
        let chain = (api.chain)(data.context);
        let mut certificates = Vec::new();
        for index in 0..if chain.is_null() {
            0
        } else {
            (api.count)(chain)
        } {
            let cert = (api.value)(chain, index);
            let length = (api.encode)(cert, null_mut());
            if length <= 0 {
                return Err(0x80093103);
            }
            let mut der = vec![0; length as usize];
            let mut cursor = der.as_mut_ptr();
            if (api.encode)(cert, &mut cursor) != length {
                return Err(0x80093103);
            }
            certificates.push(der);
        }
        if certificates.is_empty() {
            certificates.push(leaf.to_vec());
        }
        Ok(VerifiedChain {
            certificates,
            error,
            depth,
        })
    }
}
