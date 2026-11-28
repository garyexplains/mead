//! Win64 certificate chain contexts backed by host verification.

mod host;

use super::certificate::{
    CertCreateCertificateContext, CertDuplicateCertificateContext, CertFreeCertificateContext,
    encoded_chain_inputs,
};
use std::{
    collections::HashMap,
    ffi::{CStr, c_char},
    sync::{LazyLock, Mutex},
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Trust {
    errors: u32,
    info: u32,
}

#[repr(C)]
struct Element {
    size: u32,
    certificate: usize,
    trust: Trust,
    revocation: usize,
    issuance: usize,
    application: usize,
    error_info: usize,
}

impl Drop for Element {
    fn drop(&mut self) {
        CertFreeCertificateContext(self.certificate);
    }
}

#[repr(C)]
struct SimpleChain {
    size: u32,
    trust: Trust,
    count: u32,
    elements: usize,
    trust_list: usize,
    has_freshness: i32,
    freshness: u32,
}

#[repr(C)]
struct ChainContext {
    size: u32,
    trust: Trust,
    count: u32,
    chains: usize,
    lower_count: u32,
    lower: usize,
    has_freshness: i32,
    freshness: u32,
    flags: u32,
    id: [u8; 16],
}

struct Chain {
    context: ChainContext,
    _chain_links: Box<[usize; 1]>,
    _simple: Box<SimpleChain>,
    _element_links: Box<[usize]>,
    _elements: Box<[Element]>,
}

static CHAINS: LazyLock<Mutex<HashMap<usize, Box<Chain>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[repr(C)]
struct Usage {
    mode: u32,
    count: u32,
    identifiers: *const *const c_char,
}

#[repr(C)]
struct Parameters {
    size: u32,
    requested: Usage,
}

unsafe fn requested_purpose(parameters: *const Parameters) -> Result<i32, u32> {
    if parameters.is_null() || unsafe { parameters.cast::<u32>().read_unaligned() } < 24 {
        return Err(87);
    }
    let requested = unsafe { &(*parameters).requested };
    if requested.mode > 1 {
        return Err(87);
    }
    if unsafe { (*parameters).size } >= 40
        && unsafe {
            parameters
                .cast::<u8>()
                .add(28)
                .cast::<u32>()
                .read_unaligned()
        } != 0
    {
        return Err(50);
    }
    match requested.count {
        0 => Ok(0),
        1 if !requested.identifiers.is_null() => {
            let id = unsafe { requested.identifiers.read_unaligned() };
            if id.is_null() {
                return Err(87);
            }
            match unsafe { CStr::from_ptr(id) }.to_bytes() {
                b"1.3.6.1.5.5.7.3.1" => Ok(2), // TLS server
                b"1.3.6.1.5.5.7.3.2" => Ok(1), // TLS client
                _ => Err(50),
            }
        }
        _ => Err(50),
    }
}

fn trust_error(error: i32) -> u32 {
    match error {
        0 => 0,
        9 | 10 | 13 | 14 => 1,
        23 => 4,
        4 | 6 | 7 => 8,
        26 | 32 => 0x10,
        18 | 19 | 27 => 0x20,
        2 | 20 | 21 => 0x10000,
        24 | 25 | 37 | 79 => 0x400,
        34 => 0x08000000,
        _ => 0x04000000,
    }
}

pub unsafe extern "win64" fn CertGetCertificateChain(
    engine: usize,
    context: usize,
    time: *const u64,
    additional_store: usize,
    parameters: *const u8,
    flags: u32,
    reserved: *const u8,
    output: *mut usize,
) -> i32 {
    let fail = |error| {
        mead_rt::set_guest_last_error(error);
        0
    };
    if output.is_null() {
        return fail(87);
    }
    unsafe { output.write_unaligned(0) };
    if engine > 1 || !reserved.is_null() {
        return fail(87);
    }
    let purpose = match unsafe { requested_purpose(parameters.cast()) } {
        Ok(purpose) => purpose,
        Err(error) => return fail(error),
    };
    let Some((leaf, intermediates)) = encoded_chain_inputs(context, additional_store) else {
        return fail(87);
    };
    let time = (!time.is_null())
        .then(|| (unsafe { time.read_unaligned() } / 10_000_000) as i64 - 11_644_473_600);
    let verified = match host::verify(&leaf, &intermediates, time, purpose) {
        Ok(chain) => chain,
        Err(error) => return fail(error),
    };
    let mut elements = Vec::new();
    let failed_at = verified.depth.min(verified.certificates.len() - 1);
    for (index, der) in verified.certificates.iter().enumerate() {
        let certificate = if index == 0 {
            CertDuplicateCertificateContext(context)
        } else {
            unsafe { CertCreateCertificateContext(1, der.as_ptr(), der.len() as u32) }
        };
        if certificate == 0 {
            return fail(0x80093103);
        }
        let mut errors = if index == failed_at {
            trust_error(verified.error)
        } else {
            0
        };
        if flags & 0x20000000 != 0
            || flags & 0x10000000 != 0 && index == 0
            || flags & 0x40000000 != 0 && index + 1 < verified.certificates.len()
        {
            errors |= 0x01000040; // Revocation status unknown and offline.
        }
        elements.push(Element {
            size: size_of::<Element>() as u32,
            certificate,
            trust: Trust { errors, info: 0 },
            revocation: 0,
            issuance: 0,
            application: 0,
            error_info: 0,
        });
    }
    let trust = Trust {
        errors: elements
            .iter()
            .fold(0, |errors, element| errors | element.trust.errors),
        info: 0,
    };
    let elements = elements.into_boxed_slice();
    let element_links: Box<[_]> = elements
        .iter()
        .map(|element| element as *const Element as usize)
        .collect();
    let simple = Box::new(SimpleChain {
        size: size_of::<SimpleChain>() as u32,
        trust,
        count: elements.len() as u32,
        elements: element_links.as_ptr() as usize,
        trust_list: 0,
        has_freshness: 0,
        freshness: 0,
    });
    let chain_links = Box::new([simple.as_ref() as *const SimpleChain as usize]);
    let chain = Box::new(Chain {
        context: ChainContext {
            size: size_of::<ChainContext>() as u32,
            trust,
            count: 1,
            chains: chain_links.as_ptr() as usize,
            lower_count: 0,
            lower: 0,
            has_freshness: 0,
            freshness: 0,
            flags,
            id: [0; 16],
        },
        _chain_links: chain_links,
        _simple: simple,
        _element_links: element_links,
        _elements: elements,
    });
    let pointer = &chain.context as *const ChainContext as usize;
    CHAINS.lock().unwrap().insert(pointer, chain);
    unsafe { output.write_unaligned(pointer) };
    1
}

pub extern "win64" fn CertFreeCertificateChain(chain: usize) {
    let chain = CHAINS.lock().unwrap().remove(&chain);
    drop(chain);
}
