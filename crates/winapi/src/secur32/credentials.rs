//! Schannel outbound credentials and their host TLS policy.

use std::collections::HashMap;
use std::ffi::{c_int, c_long, c_void};
use std::sync::{
    LazyLock, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};

use super::{INVALID_HANDLE, INVALID_PARAMETER, UNSUPPORTED};

pub(super) mod handshake;

const INTERNAL_ERROR: i32 = 0x80090304u32 as i32;
const TAG: usize = 0x4d45414453434843;

struct Tls {
    datagram_client: unsafe extern "C" fn() -> *const c_void,
    datagram_server: unsafe extern "C" fn() -> *const c_void,
    datagram_data_mtu: unsafe extern "C" fn(*const c_void) -> usize,
    datagram_bio: Option<unsafe extern "C" fn() -> *const c_void>,
    server_method: unsafe extern "C" fn() -> *const c_void,
    use_certificate: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    use_key: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    check_key: unsafe extern "C" fn(*const c_void) -> c_int,
    cert_decode: unsafe extern "C" fn(*mut *mut c_void, *mut *const u8, c_long) -> *mut c_void,
    cert_free: unsafe extern "C" fn(*mut c_void),
    ssl_accept: unsafe extern "C" fn(*mut c_void),
    method: unsafe extern "C" fn() -> *const c_void,
    new: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    free: unsafe extern "C" fn(*mut c_void),
    roots: unsafe extern "C" fn(*mut c_void) -> c_int,
    verify: unsafe extern "C" fn(*mut c_void, c_int, *const c_void),
    control: unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long,
    options: unsafe extern "C" fn(*mut c_void, u64) -> u64,
    ssl_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ssl_free: unsafe extern "C" fn(*mut c_void),
    ssl_connect: unsafe extern "C" fn(*mut c_void),
    ssl_bio: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
    ssl_host: unsafe extern "C" fn(*mut c_void, *const std::ffi::c_char) -> c_int,
    ssl_control: unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long,
    ssl_param: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    param_ip: unsafe extern "C" fn(*mut c_void, *const std::ffi::c_char) -> c_int,
    version: unsafe extern "C" fn(*const c_void) -> c_int,
    current_cipher: unsafe extern "C" fn(*const c_void) -> *const c_void,
    cipher_name: unsafe extern "C" fn(*const c_void) -> *const std::ffi::c_char,
    cipher_bits: unsafe extern "C" fn(*const c_void, *mut c_int) -> c_int,
    cipher_key_exchange: unsafe extern "C" fn(*const c_void) -> c_int,
    nid_name: unsafe extern "C" fn(c_int) -> *const std::ffi::c_char,
    set_alpn: unsafe extern "C" fn(*mut c_void, *const u8, u32) -> c_int,
    get_alpn: unsafe extern "C" fn(*const c_void, *mut *const u8, *mut u32),
    peer_certificate: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    peer_chain: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    cert_encode: unsafe extern "C" fn(*const c_void, *mut *mut u8) -> c_int,
    stack_count: unsafe extern "C" fn(*const c_void) -> c_int,
    stack_value: unsafe extern "C" fn(*const c_void, c_int) -> *mut c_void,
    ssl_shutdown: unsafe extern "C" fn(*mut c_void) -> c_int,
    ssl_read: unsafe extern "C" fn(*mut c_void, *mut u8, c_int) -> c_int,
    ssl_write: unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int,
    ssl_handshake: unsafe extern "C" fn(*mut c_void) -> c_int,
    ssl_error: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    ssl_verify_result: unsafe extern "C" fn(*mut c_void) -> c_long,
    bio_memory: unsafe extern "C" fn() -> *const c_void,
    bio_new: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    bio_free: unsafe extern "C" fn(*mut c_void) -> c_int,
    bio_read: unsafe extern "C" fn(*mut c_void, *mut u8, c_int) -> c_int,
    bio_write: unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int,
    bio_pending: unsafe extern "C" fn(*mut c_void) -> usize,
    clear_error: unsafe extern "C" fn(),
}

fn tls() -> Option<&'static Tls> {
    static TLS: OnceLock<Option<Tls>> = OnceLock::new();
    TLS.get_or_init(|| unsafe {
        let library = libc::dlopen(c"libssl.so.3".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if library.is_null() {
            return None;
        }
        macro_rules! load {
            ($name:literal) => {{
                let pointer = libc::dlsym(library, concat!($name, "\0").as_ptr().cast());
                if pointer.is_null() {
                    libc::dlclose(library);
                    return None;
                }
                std::mem::transmute(pointer)
            }};
        }
        let datagram_bio = libc::dlsym(library, c"BIO_s_dgram_mem".as_ptr());
        let datagram_bio = (!datagram_bio.is_null()).then(|| std::mem::transmute(datagram_bio));
        Some(Tls {
            datagram_client: load!("DTLS_client_method"),
            datagram_server: load!("DTLS_server_method"),
            datagram_bio,
            datagram_data_mtu: load!("DTLS_get_data_mtu"),
            server_method: load!("TLS_server_method"),
            use_certificate: load!("SSL_CTX_use_certificate"),
            use_key: load!("SSL_CTX_use_PrivateKey"),
            check_key: load!("SSL_CTX_check_private_key"),
            cert_decode: load!("d2i_X509"),
            cert_free: load!("X509_free"),
            ssl_accept: load!("SSL_set_accept_state"),
            method: load!("TLS_client_method"),
            new: load!("SSL_CTX_new"),
            free: load!("SSL_CTX_free"),
            roots: load!("SSL_CTX_set_default_verify_paths"),
            verify: load!("SSL_CTX_set_verify"),
            control: load!("SSL_CTX_ctrl"),
            options: load!("SSL_CTX_set_options"),
            ssl_new: load!("SSL_new"),
            ssl_free: load!("SSL_free"),
            ssl_connect: load!("SSL_set_connect_state"),
            ssl_bio: load!("SSL_set_bio"),
            ssl_host: load!("SSL_set1_host"),
            ssl_control: load!("SSL_ctrl"),
            ssl_param: load!("SSL_get0_param"),
            param_ip: load!("X509_VERIFY_PARAM_set1_ip_asc"),
            version: load!("SSL_version"),
            current_cipher: load!("SSL_get_current_cipher"),
            cipher_name: load!("SSL_CIPHER_get_name"),
            cipher_bits: load!("SSL_CIPHER_get_bits"),
            cipher_key_exchange: load!("SSL_CIPHER_get_kx_nid"),
            nid_name: load!("OBJ_nid2sn"),
            set_alpn: load!("SSL_set_alpn_protos"),
            get_alpn: load!("SSL_get0_alpn_selected"),
            peer_certificate: load!("SSL_get0_peer_certificate"),
            peer_chain: load!("SSL_get_peer_cert_chain"),
            cert_encode: load!("i2d_X509"),
            stack_count: load!("OPENSSL_sk_num"),
            stack_value: load!("OPENSSL_sk_value"),
            ssl_shutdown: load!("SSL_shutdown"),
            ssl_read: load!("SSL_read"),
            ssl_write: load!("SSL_write"),
            ssl_handshake: load!("SSL_do_handshake"),
            ssl_error: load!("SSL_get_error"),
            ssl_verify_result: load!("SSL_get_verify_result"),
            bio_memory: load!("BIO_s_mem"),
            bio_new: load!("BIO_new"),
            bio_free: load!("BIO_free"),
            bio_read: load!("BIO_read"),
            bio_write: load!("BIO_write"),
            bio_pending: load!("BIO_ctrl_pending"),
            clear_error: load!("ERR_clear_error"),
        })
    })
    .as_ref()
}

struct Credential {
    tls: &'static Tls,
    context: *mut c_void,
    _flags: u32,
    server: bool,
    datagram: bool,
}

// The handle table serializes access to the hosted SSL_CTX.
unsafe impl Send for Credential {}

impl Drop for Credential {
    fn drop(&mut self) {
        unsafe { (self.tls.free)(self.context) };
    }
}

static CREDENTIALS: LazyLock<Mutex<HashMap<usize, Credential>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicUsize = AtomicUsize::new(1);

fn protocol_range(protocols: u32, server: bool) -> Result<(c_long, c_long, u64), i32> {
    if protocols == 0 {
        return Ok((0, 0, 0));
    }
    // Protocols enabled for client use, from TLS 1.0 through TLS 1.3.
    const CLIENT: [(u32, c_long, u64); 4] = [
        (0x80, 0x0301, 1 << 26),
        (0x200, 0x0302, 1 << 28),
        (0x800, 0x0303, 1 << 27),
        (0x2000, 0x0304, 1 << 29),
    ];
    let protocols = if server { protocols << 1 } else { protocols };
    let mut versions = CLIENT.iter().filter(|(mask, _, _)| protocols & mask != 0);
    let (_, min, _) = versions.next().ok_or(UNSUPPORTED)?;
    let max = versions.last().map_or(*min, |(_, version, _)| *version);
    let disabled = CLIENT
        .iter()
        .filter(|(mask, version, _)| protocols & mask == 0 && (*min..=max).contains(version))
        .fold(0, |flags, (_, _, option)| flags | option);
    Ok((*min, max, disabled))
}

unsafe fn policy(data: usize) -> Result<(u32, u32, usize), i32> {
    if data == 0 {
        return Ok((0, 0, 0));
    }
    let fields = data as *const u8;
    let word = |offset| unsafe { fields.add(offset).cast::<u32>().read_unaligned() };
    let pointer = |offset| unsafe { fields.add(offset).cast::<usize>().read_unaligned() };
    let credentials = |count, offset| -> Result<usize, i32> {
        match count {
            0 => Ok(0),
            1 => {
                let array = pointer(offset) as *const usize;
                if array.is_null() {
                    return Err(INVALID_PARAMETER);
                }
                let certificate = unsafe { array.read_unaligned() };
                if certificate == 0 {
                    return Err(INVALID_PARAMETER);
                }
                Ok(certificate)
            }
            _ => Err(UNSUPPORTED),
        }
    };
    match word(0) {
        4 => {
            if pointer(16) != 0
                || word(24) != 0
                || word(40) != 0
                || word(60) != 0
                || word(64) != 0
                || word(76) != 0
            {
                return Err(UNSUPPORTED);
            }
            Ok((word(56), word(72), credentials(word(4), 8)?))
        }
        5 => {
            if word(4) != 0 || pointer(24) != 0 || word(32) != 0 || word(56) != 0 {
                return Err(UNSUPPORTED);
            }
            Ok((0, word(52), credentials(word(8), 16)?))
        }
        _ => Err(INVALID_PARAMETER),
    }
}

pub(super) unsafe fn acquire(data: usize, server: bool) -> Result<[usize; 2], i32> {
    let (protocols, flags, certificate) = unsafe { policy(data) }?;
    if server && certificate == 0 {
        return Err(0x8009030eu32 as i32); // SEC_E_NO_CREDENTIALS
    }
    let datagram = protocols & 0x000f0000 != 0;
    let (min, max, disabled) = if datagram {
        let allow_dtls12 = if server { 0x40000 } else { 0x80000 };
        if protocols & allow_dtls12 == 0 {
            return Err(UNSUPPORTED);
        }
        (0xfefd, 0xfefd, 0) // DTLS 1.2
    } else {
        protocol_range(protocols, server)?
    };
    let tls = tls().ok_or(UNSUPPORTED)?;
    if datagram && tls.datagram_bio.is_none() {
        return Err(UNSUPPORTED);
    }
    let method = unsafe {
        match (server, datagram) {
            (true, true) => (tls.datagram_server)(),
            (false, true) => (tls.datagram_client)(),
            (true, false) => (tls.server_method)(),
            (false, false) => (tls.method)(),
        }
    };
    let context = unsafe { (tls.new)(method) };
    if context.is_null() {
        return Err(INTERNAL_ERROR);
    }
    let credential = Credential {
        tls,
        context,
        _flags: flags,
        server,
        datagram,
    };
    unsafe {
        if !server {
            if (tls.roots)(context) != 1 {
                return Err(INTERNAL_ERROR);
            }
            (tls.verify)(context, 1, std::ptr::null());
        }
        if certificate != 0 {
            let Some((der, key)) = crate::crypt32::tls_identity(certificate) else {
                return Err(0x8009030eu32 as i32);
            };
            let mut cursor = der.as_ptr();
            let certificate =
                (tls.cert_decode)(std::ptr::null_mut(), &mut cursor, der.len() as c_long);
            if certificate.is_null() {
                return Err(INVALID_PARAMETER);
            }
            let loaded = (tls.use_certificate)(context, certificate);
            (tls.cert_free)(certificate);
            if loaded != 1
                || key.with_native(|key| (tls.use_key)(context, key)) != 1
                || (tls.check_key)(context) != 1
            {
                return Err(INTERNAL_ERROR);
            }
        }
        if min != 0
            && ((tls.control)(context, 123, min, std::ptr::null_mut()) != 1
                || (tls.control)(context, 124, max, std::ptr::null_mut()) != 1)
        {
            return Err(UNSUPPORTED);
        }
        let options = disabled | if datagram { 1 << 12 } else { 0 }; // SSL_OP_NO_QUERY_MTU
        if options != 0 {
            (tls.options)(context, options);
        }
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    CREDENTIALS.lock().unwrap().insert(id, credential);
    Ok([id, TAG])
}

pub(super) fn free(handle: [usize; 2]) -> i32 {
    if handle[1] != TAG || CREDENTIALS.lock().unwrap().remove(&handle[0]).is_none() {
        return INVALID_HANDLE;
    }
    0
}

pub(super) fn host_tls_available() -> bool {
    tls().is_some()
}
