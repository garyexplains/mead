//! Schannel TLS client handshake over memory BIOs.

pub(in crate::secur32) mod records;

use super::{CREDENTIALS, INTERNAL_ERROR, TAG, Tls};
use crate::secur32::{INVALID_HANDLE, INVALID_PARAMETER};
use std::collections::HashMap;
use std::ffi::{CString, c_void};
use std::ptr::null_mut;
use std::sync::{
    LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};

const CONTINUE: i32 = 0x00090312;
const INCOMPLETE: i32 = 0x80090318u32 as i32;
const DTLS_HANDLE_TIMEOUT: i32 = 74;
const BUFFER_TOO_SMALL: i32 = 0x80090321u32 as i32;
const INVALID_TOKEN: i32 = 0x80090308u32 as i32;
const CONTEXT_TAG: usize = 0x4d45414453434858;
const TOKEN: u32 = 2;
const EMPTY: u32 = 0;
const MISSING: u32 = 4;
const EXTRA: u32 = 5;
const ALLOCATE: u32 = 0x100;

#[repr(C)]
pub(crate) struct Buffer {
    size: u32,
    kind: u32,
    data: *mut u8,
}

#[repr(C)]
pub(crate) struct Buffers {
    version: u32,
    count: u32,
    buffers: *mut Buffer,
}

unsafe fn buffers<'a>(descriptor: *mut Buffers) -> Result<&'a mut [Buffer], i32> {
    if descriptor.is_null() {
        return Ok(&mut []);
    }
    let descriptor = unsafe { &*descriptor };
    if descriptor.version != 0 || descriptor.count > 64 || descriptor.buffers.is_null() {
        return Err(INVALID_TOKEN);
    }
    Ok(unsafe { std::slice::from_raw_parts_mut(descriptor.buffers, descriptor.count as usize) })
}

struct Context {
    tls: &'static Tls,
    ssl: *mut c_void,
    read: *mut c_void,
    write: *mut c_void,
    status: i32,
    established: bool,
    shutdown: Shutdown,
    server: bool,
    datagram: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shutdown {
    Open,
    Requested,
    Sent,
}

unsafe impl Send for Context {}

impl Drop for Context {
    fn drop(&mut self) {
        unsafe { (self.tls.ssl_free)(self.ssl) };
    }
}

static CONTEXTS: LazyLock<Mutex<HashMap<usize, Context>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static OUTPUTS: LazyLock<Mutex<HashMap<usize, Box<[u8]>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicUsize = AtomicUsize::new(1);

pub(in crate::secur32) fn free_buffer(pointer: usize) -> bool {
    OUTPUTS.lock().unwrap().remove(&pointer).is_some()
}

impl Context {
    fn create(credential: [usize; 2], target: Option<&str>, server: bool) -> Result<Self, i32> {
        let credentials = CREDENTIALS.lock().unwrap();
        let Some(credential) = credentials
            .get(&credential[0])
            .filter(|entry| credential[1] == TAG && entry.server == server)
        else {
            return Err(INVALID_HANDLE);
        };

        let tls = credential.tls;
        let ssl = unsafe { (tls.ssl_new)(credential.context) };
        if ssl.is_null() {
            return Err(INTERNAL_ERROR);
        }
        let mut context = Self {
            tls,
            ssl,
            read: null_mut(),
            write: null_mut(),
            status: CONTINUE,
            established: false,
            shutdown: Shutdown::Open,
            server,
            datagram: credential.datagram,
        };
        unsafe {
            if !server {
                let target = target
                    .filter(|target| !target.is_empty())
                    .ok_or(INVALID_PARAMETER)?;
                let host = CString::new(target).map_err(|_| INVALID_PARAMETER)?;
                let verified = if target.parse::<std::net::IpAddr>().is_ok() {
                    (tls.param_ip)((tls.ssl_param)(ssl), host.as_ptr()) == 1
                } else {
                    (tls.ssl_host)(ssl, host.as_ptr()) == 1
                        && (tls.ssl_control)(ssl, 55, 0, host.as_ptr().cast_mut().cast()) == 1
                };
                if !verified {
                    return Err(INTERNAL_ERROR);
                }
            }
            let method = if credential.datagram {
                (tls.datagram_bio.ok_or(crate::secur32::UNSUPPORTED)?)()
            } else {
                (tls.bio_memory)()
            };
            let read = (tls.bio_new)(method);
            let write = (tls.bio_new)(method);
            if read.is_null() || write.is_null() {
                (tls.bio_free)(read);
                (tls.bio_free)(write);
                return Err(INTERNAL_ERROR);
            }
            (tls.ssl_bio)(ssl, read, write);
            if server {
                (tls.ssl_accept)(ssl);
            } else {
                (tls.ssl_connect)(ssl);
            }
            context.read = read;
            context.write = write;
            if credential.datagram && (tls.ssl_control)(ssl, 17, 1200, null_mut()) <= 0 {
                return Err(INTERNAL_ERROR);
            }
        }
        Ok(context)
    }

    fn step(&mut self) {
        unsafe {
            (self.tls.clear_error)();
            let status = (self.tls.ssl_handshake)(self.ssl);
            if status == 1 {
                self.established = true;
                self.status = 0;
                return;
            }
            self.status = match (self.tls.ssl_error)(self.ssl, status) {
                2 | 3 => CONTINUE, // SSL_ERROR_WANT_READ / SSL_ERROR_WANT_WRITE
                _ => match (self.tls.ssl_verify_result)(self.ssl) {
                    9 | 10 => 0x80090328u32 as i32,
                    62 | 64 => 0x80090322u32 as i32,
                    18 | 19 | 20 | 21 | 27 => 0x80090325u32 as i32,
                    _ => 0x80090326u32 as i32,
                },
            };
        }
    }

    unsafe fn output(&mut self, target: &mut Buffer, allocated: bool) -> i32 {
        let length = unsafe { (self.tls.bio_pending)(self.write) };
        if length == 0 {
            target.size = 0;
            if allocated {
                target.data = null_mut();
            }
            return self.status;
        }
        if length > i32::MAX as usize {
            return INTERNAL_ERROR;
        }
        if allocated {
            let mut buffer = vec![0u8; length].into_boxed_slice();
            if unsafe { (self.tls.bio_read)(self.write, buffer.as_mut_ptr(), length as i32) }
                != length as i32
            {
                return INTERNAL_ERROR;
            }
            target.size = length as u32;
            target.data = buffer.as_mut_ptr();
            OUTPUTS.lock().unwrap().insert(target.data as usize, buffer);
        } else {
            let capacity = target.size as usize;
            target.size = length as u32;
            if target.data.is_null() || capacity < length {
                return BUFFER_TOO_SMALL;
            }
            if unsafe { (self.tls.bio_read)(self.write, target.data, length as i32) }
                != length as i32
            {
                return INTERNAL_ERROR;
            }
        }
        self.status
    }
}

unsafe fn alpn_offer(input: &[Buffer]) -> Result<Option<&[u8]>, i32> {
    let Some(buffer) = input.iter().find(|buffer| buffer.kind & 0x0fffffff == 18) else {
        return Ok(None);
    };
    if buffer.data.is_null() || buffer.size < 10 {
        return Err(INVALID_TOKEN);
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer.data, buffer.size as usize) };
    let list_size = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    if list_size < 6 || list_size > bytes.len() - 4 {
        return Err(INVALID_TOKEN);
    }
    let list = &bytes[4..4 + list_size];
    let extension = u32::from_le_bytes(list[..4].try_into().unwrap());
    if extension != 2 {
        // SecApplicationProtocolNegotiationExt_ALPN
        return Err(crate::secur32::UNSUPPORTED);
    }
    let length = u16::from_le_bytes(list[4..6].try_into().unwrap()) as usize;
    let Some(protocols) = list.get(6..6 + length) else {
        return Err(INVALID_TOKEN);
    };
    if protocols.is_empty() || list[6 + length..].len() > 3 {
        return Err(INVALID_TOKEN);
    }
    let mut next = protocols;
    while let Some((&length, rest)) = next.split_first() {
        if length == 0 || usize::from(length) > rest.len() {
            return Err(INVALID_TOKEN);
        }
        next = &rest[usize::from(length)..];
    }
    Ok(Some(protocols))
}

fn record_length(input: &[u8], header: usize) -> Result<usize, usize> {
    if input.len() < header {
        return Err(header - input.len());
    }
    let length = usize::from(u16::from_be_bytes([input[header - 2], input[header - 1]])) + header;
    if length > input.len() {
        Err(length - input.len())
    } else {
        Ok(length)
    }
}

pub(crate) unsafe fn initialize(
    credential: *const [usize; 2],
    existing: *const [usize; 2],
    target: Option<&str>,
    server: bool,
    flags: u32,
    input: *mut Buffers,
    output_handle: *mut [usize; 2],
    output: *mut Buffers,
    attributes: *mut u32,
    expiry: *mut u64,
) -> i32 {
    if output_handle.is_null() && existing.is_null() {
        return INVALID_PARAMETER;
    }
    let output = match unsafe { buffers(output) } {
        Ok(buffers) => buffers,
        Err(status) => return status,
    };
    let token = output
        .iter()
        .position(|buffer| buffer.kind & 0x0fffffff == TOKEN);
    let empty = || {
        output
            .iter()
            .position(|buffer| buffer.kind & 0x0fffffff == EMPTY)
    };
    let Some(index) = token.or_else(|| if flags & ALLOCATE != 0 { empty() } else { None }) else {
        return INVALID_TOKEN;
    };
    let output = &mut output[index];
    output.kind = TOKEN;
    let input = match unsafe { buffers(input) } {
        Ok(buffers) => buffers,
        Err(status) => return status,
    };
    let old = if existing.is_null() {
        [0, 0]
    } else {
        unsafe { existing.read_unaligned() }
    };
    let initial = old == [0, 0];
    if initial && output_handle.is_null() {
        return INVALID_PARAMETER;
    }
    let id = if initial {
        if credential.is_null() {
            return INVALID_HANDLE;
        }
        let mut context =
            match Context::create(unsafe { credential.read_unaligned() }, target, server) {
                Ok(context) => context,
                Err(status) => return status,
            };
        match unsafe { alpn_offer(input) } {
            Ok(Some(protocols)) if !server => {
                if unsafe {
                    (context.tls.set_alpn)(context.ssl, protocols.as_ptr(), protocols.len() as u32)
                } != 0
                {
                    return INVALID_TOKEN;
                }
            }
            Ok(None) => {}
            Ok(Some(_)) => return crate::secur32::UNSUPPORTED,
            Err(status) => return status,
        }
        context.step();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        CONTEXTS.lock().unwrap().insert(id, context);
        id
    } else if old[1] == CONTEXT_TAG {
        old[0]
    } else {
        return INVALID_HANDLE;
    };
    let mut contexts = CONTEXTS.lock().unwrap();
    let Some(context) = contexts
        .get_mut(&id)
        .filter(|context| context.server == server)
    else {
        return INVALID_HANDLE;
    };
    unsafe {
        if !output_handle.is_null() {
            output_handle.write_unaligned([id, CONTEXT_TAG]);
        }
        if !attributes.is_null() {
            attributes.write_unaligned(
                flags
                    & (ALLOCATE
                        | if context.datagram {
                            0x400
                        } else if server {
                            0x10000
                        } else {
                            0x8000
                        }
                        | 0x10),
            );
        }
        if !expiry.is_null() {
            expiry.write_unaligned(0);
        }
    }
    if (!initial || server)
        && !context.established
        && context.status >= 0
        && unsafe { (context.tls.bio_pending)(context.write) } == 0
    {
        let token = input
            .iter()
            .find(|buffer| buffer.kind & 0x0fffffff == TOKEN);
        let (pointer, length) = token.map_or((null_mut(), 0), |buffer| {
            (buffer.data, buffer.size as usize)
        });
        if length != 0 && pointer.is_null() {
            return INVALID_TOKEN;
        }
        let bytes = if length == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(pointer, length) }
        };
        let mut consumed = 0;
        let mut needed = 0;
        if context.datagram && bytes.is_empty() {
            // The caller drives retransmission by reentering after its receive timeout.
            unsafe {
                (context.tls.clear_error)();
                if (context.tls.ssl_control)(context.ssl, DTLS_HANDLE_TIMEOUT, 0, null_mut()) < 0 {
                    return INTERNAL_ERROR;
                }
            }
        } else if context.datagram {
            if bytes.len() > 65_507 {
                return INVALID_TOKEN;
            }
            if unsafe { (context.tls.bio_write)(context.read, bytes.as_ptr(), bytes.len() as i32) }
                != bytes.len() as i32
            {
                return INTERNAL_ERROR;
            }
            consumed = bytes.len();
            context.step();
        }
        while !context.datagram && context.status == CONTINUE {
            let record = match record_length(&bytes[consumed..], 5) {
                Ok(record) => record,
                Err(missing) => {
                    needed = missing;
                    break;
                }
            };
            if record > 18_437 {
                return INVALID_TOKEN;
            }
            if unsafe {
                (context.tls.bio_write)(context.read, bytes[consumed..].as_ptr(), record as i32)
            } != record as i32
            {
                return INTERNAL_ERROR;
            }
            consumed += record;
            context.step();
            if consumed == length {
                break;
            }
        }
        if let Some(extra) = input
            .iter_mut()
            .find(|buffer| buffer.kind & 0x0fffffff == EMPTY)
        {
            if consumed != 0 && consumed < length {
                *extra = Buffer {
                    size: (length - consumed) as u32,
                    kind: EXTRA,
                    data: unsafe { pointer.add(consumed) },
                };
            } else if consumed == 0 && needed != 0 {
                *extra = Buffer {
                    size: needed as u32,
                    kind: MISSING,
                    data: null_mut(),
                };
            }
        }
        if consumed == 0 && needed != 0 {
            output.size = 0;
            if flags & ALLOCATE != 0 {
                output.data = null_mut();
            }
            return INCOMPLETE;
        }
    }
    if context.shutdown == Shutdown::Requested {
        unsafe {
            (context.tls.clear_error)();
            let status = (context.tls.ssl_shutdown)(context.ssl);
            if status < 0 && !matches!((context.tls.ssl_error)(context.ssl, status), 2 | 3) {
                return INTERNAL_ERROR;
            }
        }
        context.shutdown = Shutdown::Sent;
    }
    unsafe { context.output(output, flags & ALLOCATE != 0) }
}

pub(crate) unsafe extern "win64" fn SetContextAttributesA(
    handle: *const [usize; 2],
    attribute: u32,
    value: *const u8,
    size: u32,
) -> i32 {
    if handle.is_null() {
        return INVALID_HANDLE;
    }
    let handle = unsafe { handle.read_unaligned() };
    let mut contexts = CONTEXTS.lock().unwrap();
    let Some(context) = contexts
        .get_mut(&handle[0])
        .filter(|_| handle[1] == CONTEXT_TAG)
    else {
        return INVALID_HANDLE;
    };
    if attribute != 34 || !context.datagram {
        // SECPKG_ATTR_DTLS_MTU
        return crate::secur32::UNSUPPORTED;
    }
    if size != 4 || value.is_null() {
        return INVALID_PARAMETER;
    }
    let mtu = unsafe { value.cast::<u32>().read_unaligned() };
    if !(256..=65_507).contains(&mtu) {
        return INVALID_PARAMETER;
    }
    if unsafe { (context.tls.ssl_control)(context.ssl, 17, mtu.into(), null_mut()) } <= 0 {
        return INVALID_PARAMETER;
    }
    0
}

pub(crate) unsafe extern "win64" fn ApplyControlToken(
    handle: *const [usize; 2],
    token: *mut Buffers,
) -> i32 {
    if handle.is_null() {
        return INVALID_HANDLE;
    }
    let handle = unsafe { handle.read_unaligned() };
    let mut contexts = CONTEXTS.lock().unwrap();
    let Some(context) = contexts
        .get_mut(&handle[0])
        .filter(|context| handle[1] == CONTEXT_TAG && context.established)
    else {
        return INVALID_HANDLE;
    };
    let input = match unsafe { buffers(token) } {
        Ok(buffers) => buffers,
        Err(status) => return status,
    };
    let Some(token) = input
        .iter()
        .find(|buffer| buffer.kind & 0x0fffffff == TOKEN)
    else {
        return INVALID_TOKEN;
    };
    if token.size < 4 || token.data.is_null() {
        return INVALID_TOKEN;
    }
    if unsafe { token.data.cast::<u32>().read_unaligned() } != 1 {
        return crate::secur32::UNSUPPORTED;
    }
    if context.shutdown == Shutdown::Open {
        context.shutdown = Shutdown::Requested;
    }
    0
}

pub(crate) unsafe extern "win64" fn DeleteSecurityContext(handle: *mut [usize; 2]) -> i32 {
    if handle.is_null() {
        return INVALID_HANDLE;
    }
    let value = unsafe { handle.read_unaligned() };
    if value[1] != CONTEXT_TAG || CONTEXTS.lock().unwrap().remove(&value[0]).is_none() {
        return INVALID_HANDLE;
    }
    unsafe { handle.write_unaligned([0, 0]) };
    0
}

#[test]
fn emits_client_hello_and_reports_incomplete_record() {
    if !super::host_tls_available() {
        return;
    }
    unsafe {
        let credential = super::acquire(0, false).unwrap();
        let mut handle = [0; 2];
        let mut token = Buffer {
            size: 0,
            kind: EMPTY,
            data: null_mut(),
        };
        let mut outbound = Buffers {
            version: 0,
            count: 1,
            buffers: &mut token,
        };
        assert_eq!(
            initialize(
                &credential,
                std::ptr::null(),
                Some("example.test"),
                false,
                ALLOCATE,
                null_mut(),
                &mut handle,
                &mut outbound,
                null_mut(),
                null_mut(),
            ),
            CONTINUE
        );
        assert_eq!(token.kind, TOKEN);
        let hello = std::slice::from_raw_parts(token.data, token.size as usize);
        assert_eq!(hello[0], 22);
        assert_eq!(hello[5], 1);
        assert!(
            hello
                .windows(b"example.test".len())
                .any(|part| part == b"example.test")
        );
        assert!(free_buffer(token.data as usize));
        assert_eq!(super::free(credential), 0);
        let mut fragment = [22u8, 3, 3];
        let mut input = [
            Buffer {
                size: 3,
                kind: TOKEN,
                data: fragment.as_mut_ptr(),
            },
            Buffer {
                size: 0,
                kind: EMPTY,
                data: null_mut(),
            },
        ];
        let mut inbound = Buffers {
            version: 0,
            count: 2,
            buffers: input.as_mut_ptr(),
        };
        let prior = handle;
        assert_eq!(
            initialize(
                std::ptr::null(),
                &prior,
                None,
                false,
                ALLOCATE,
                &mut inbound,
                &mut handle,
                &mut outbound,
                null_mut(),
                null_mut(),
            ),
            INCOMPLETE
        );
        assert_eq!((input[1].kind, input[1].size), (MISSING, 2));
        assert_eq!(DeleteSecurityContext(&mut handle), 0);
    }
}

#[test]
fn datagram_credentials_emit_dtls_client_hello_and_set_mtu() {
    if super::tls().and_then(|tls| tls.datagram_bio).is_none() {
        return;
    }
    let mut policy = [0u32; 20];
    policy[0] = 4; // SCHANNEL_CRED_VERSION
    policy[14] = 0x80000; // SP_PROT_DTLS1_2_CLIENT
    unsafe {
        let credential = super::acquire(policy.as_ptr() as usize, false).unwrap();
        let mut context = [0; 2];
        let mut token = Buffer {
            size: 0,
            kind: EMPTY,
            data: null_mut(),
        };
        let mut output = Buffers {
            version: 0,
            count: 1,
            buffers: &mut token,
        };
        assert_eq!(
            initialize(
                &credential,
                std::ptr::null(),
                Some("example.test"),
                false,
                ALLOCATE | 0x400,
                null_mut(),
                &mut context,
                &mut output,
                null_mut(),
                null_mut(),
            ),
            CONTINUE
        );
        let hello = std::slice::from_raw_parts(token.data, token.size as usize);
        assert_eq!(hello[0], 22);
        assert_eq!(hello[1], 0xfe);
        assert_eq!(hello[13], 1);
        let mtu = 768u32;
        assert_eq!(
            SetContextAttributesA(&context, 34, (&mtu as *const u32).cast(), 4),
            0
        );
        assert!(free_buffer(token.data as usize));
        assert_eq!(DeleteSecurityContext(&mut context), 0);
        assert_eq!(super::free(credential), 0);
    }
}

#[test]
fn dtls_empty_continuation_retransmits_the_dropped_client_hello() {
    if super::tls().and_then(|tls| tls.datagram_bio).is_none() {
        return;
    }
    let mut policy = [0u32; 20];
    policy[0] = 4;
    policy[14] = 0x80000;
    unsafe {
        let credential = super::acquire(policy.as_ptr() as usize, false).unwrap();
        let mut handle = [0; 2];
        let mut token = Buffer {
            size: 0,
            kind: EMPTY,
            data: null_mut(),
        };
        let mut output = Buffers {
            version: 0,
            count: 1,
            buffers: &mut token,
        };
        assert_eq!(
            initialize(
                &credential,
                std::ptr::null(),
                Some("example.test"),
                false,
                ALLOCATE | 0x400,
                null_mut(),
                &mut handle,
                &mut output,
                null_mut(),
                null_mut(),
            ),
            CONTINUE
        );
        let first_hello = std::slice::from_raw_parts(token.data, token.size as usize).to_vec();
        assert!(free_buffer(token.data as usize));
        let prior = handle;
        const DTLS_GET_TIMEOUT: i32 = 73;
        let mut timeout = libc::timeval { tv_sec: 0, tv_usec: 0 };
        {
            let contexts = CONTEXTS.lock().unwrap();
            let context = &contexts[&handle[0]];
            assert_eq!(
                (context.tls.ssl_control)(
                    context.ssl,
                    DTLS_GET_TIMEOUT,
                    0,
                    std::ptr::from_mut(&mut timeout).cast(),
                ),
                1
            );
        }
        let delay = std::time::Duration::from_secs(timeout.tv_sec.try_into().unwrap())
            + std::time::Duration::from_micros(timeout.tv_usec.try_into().unwrap());
        assert!(delay <= std::time::Duration::from_secs(3));
        std::thread::sleep(delay);
        assert_eq!(
            initialize(
                &credential,
                &prior,
                None,
                false,
                ALLOCATE | 0x400,
                null_mut(),
                &mut handle,
                &mut output,
                null_mut(),
                null_mut(),
            ),
            CONTINUE
        );
        assert!(token.size > 13);
        let resent = std::slice::from_raw_parts(token.data, token.size as usize);
        assert_eq!(resent[13], 1); // ClientHello
        assert_ne!(&resent[5..11], &first_hello[5..11]); // Fresh DTLS record sequence.
        assert_eq!(&resent[13..], &first_hello[13..]);
        assert!(free_buffer(token.data as usize));
        assert_eq!(DeleteSecurityContext(&mut handle), 0);
        assert_eq!(super::free(credential), 0);
    }
}
