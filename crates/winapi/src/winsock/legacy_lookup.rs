//! Translate Linux network database entries to the 64-bit Winsock layout.
use std::cell::RefCell;
use std::ffi::c_char;
use std::mem::MaybeUninit;
use std::ptr::{null, null_mut};

#[repr(C)]
pub(super) struct HostEntry {
    name: *mut c_char,
    aliases: *mut *mut c_char,
    family: i16,
    length: i16,
    addresses: *mut *mut c_char,
}

#[repr(C)]
pub(super) struct ProtocolEntry {
    name: *mut c_char,
    aliases: *mut *mut c_char,
    protocol: i16,
}

#[repr(C)]
pub(super) struct ServiceEntry {
    name: *mut c_char,
    aliases: *mut *mut c_char,
    protocol: *mut c_char,
    port: i16,
}

struct Lookup<T> {
    // Pointer arrays returned by libc may require word alignment.
    scratch: Vec<usize>,
    entry: MaybeUninit<T>,
}

impl<T> Lookup<T> {
    const fn new() -> Self {
        Self {
            scratch: Vec::new(),
            entry: MaybeUninit::uninit(),
        }
    }

    fn query<H>(
        &mut self,
        mut call: impl FnMut(*mut H, *mut c_char, usize, *mut *mut H) -> i32,
        convert: impl FnOnce(H) -> T,
        missing_error: impl FnOnce() -> i32,
    ) -> *const T {
        if self.scratch.is_empty() {
            self.scratch.resize(512, 0);
        }
        loop {
            let mut source = MaybeUninit::uninit();
            let mut found = null_mut();
            let status = call(
                source.as_mut_ptr(),
                self.scratch.as_mut_ptr().cast(),
                self.scratch.len() * size_of::<usize>(),
                &mut found,
            );
            if status == libc::ERANGE && self.scratch.len() < 131_072 {
                self.scratch.resize(self.scratch.len() * 2, 0);
                continue;
            }
            if status != 0 || found.is_null() {
                let error = match status {
                    libc::ERANGE | libc::ENOMEM => 10055,
                    _ => missing_error(),
                };
                super::failed(error);
                return null();
            }
            return self.entry.write(convert(unsafe { source.assume_init() }));
        }
    }
}

thread_local! {
    static HOST: RefCell<Lookup<HostEntry>> = const { RefCell::new(Lookup::new()) };
    static PROTOCOL: RefCell<Lookup<ProtocolEntry>> = const { RefCell::new(Lookup::new()) };
    static SERVICE: RefCell<Lookup<ServiceEntry>> = const { RefCell::new(Lookup::new()) };
}

unsafe extern "C" {
    fn gethostbyname_r(
        name: *const c_char,
        entry: *mut libc::hostent,
        buffer: *mut c_char,
        size: usize,
        result: *mut *mut libc::hostent,
        error: *mut i32,
    ) -> i32;
    fn gethostbyaddr_r(
        address: *const u8,
        length: libc::socklen_t,
        family: i32,
        entry: *mut libc::hostent,
        buffer: *mut c_char,
        size: usize,
        result: *mut *mut libc::hostent,
        error: *mut i32,
    ) -> i32;
    fn getprotobyname_r(
        name: *const c_char,
        entry: *mut libc::protoent,
        buffer: *mut c_char,
        size: usize,
        result: *mut *mut libc::protoent,
    ) -> i32;
    fn getprotobynumber_r(
        number: i32,
        entry: *mut libc::protoent,
        buffer: *mut c_char,
        size: usize,
        result: *mut *mut libc::protoent,
    ) -> i32;
    fn getservbyname_r(
        name: *const c_char,
        protocol: *const c_char,
        entry: *mut libc::servent,
        buffer: *mut c_char,
        size: usize,
        result: *mut *mut libc::servent,
    ) -> i32;
    fn getservbyport_r(
        port: i32,
        protocol: *const c_char,
        entry: *mut libc::servent,
        buffer: *mut c_char,
        size: usize,
        result: *mut *mut libc::servent,
    ) -> i32;
}

fn host_lookup(
    mut call: impl FnMut(
        *mut libc::hostent,
        *mut c_char,
        usize,
        *mut *mut libc::hostent,
        *mut i32,
    ) -> i32,
) -> *const HostEntry {
    let error = std::cell::Cell::new(0i32);
    HOST.with(|state| {
        state.borrow_mut().query(
            |entry, buffer, size, found| call(entry, buffer, size, found, error.as_ptr()),
            |entry| HostEntry {
                name: entry.h_name,
                aliases: entry.h_aliases,
                family: if entry.h_addrtype == libc::AF_INET6 {
                    23
                } else {
                    entry.h_addrtype as i16
                },
                length: entry.h_length as i16,
                addresses: entry.h_addr_list,
            },
            || match error.get() {
                2 => 11002, // TRY_AGAIN
                3 => 11003, // NO_RECOVERY
                4 => 11004, // NO_DATA
                _ => 11001, // HOST_NOT_FOUND
            },
        )
    })
}

pub(super) unsafe extern "win64" fn gethostbyname(name: *const c_char) -> *const HostEntry {
    if name.is_null() {
        super::failed(10014);
        return null();
    }
    host_lookup(|entry, buffer, size, found, error| unsafe {
        gethostbyname_r(name, entry, buffer, size, found, error)
    })
}

pub(super) unsafe extern "win64" fn gethostbyaddr(
    address: *const u8,
    length: i32,
    family: i32,
) -> *const HostEntry {
    let expected = match family {
        2 => 4,
        23 => 16,
        _ => {
            super::failed(10047);
            return null();
        }
    };
    if address.is_null() || length != expected {
        super::failed(10014);
        return null();
    }
    host_lookup(|entry, buffer, size, found, error| unsafe {
        gethostbyaddr_r(
            address,
            length as u32,
            super::family(family),
            entry,
            buffer,
            size,
            found,
            error,
        )
    })
}

fn protocol_lookup(
    call: impl FnMut(*mut libc::protoent, *mut c_char, usize, *mut *mut libc::protoent) -> i32,
) -> *const ProtocolEntry {
    PROTOCOL.with(|state| {
        state.borrow_mut().query(
            call,
            |entry| ProtocolEntry {
                name: entry.p_name,
                aliases: entry.p_aliases,
                protocol: entry.p_proto as i16,
            },
            || 11004,
        )
    })
}

pub(super) unsafe extern "win64" fn getprotobyname(name: *const c_char) -> *const ProtocolEntry {
    if name.is_null() {
        super::failed(10014);
        return null();
    }
    protocol_lookup(|entry, buffer, size, found| unsafe {
        getprotobyname_r(name, entry, buffer, size, found)
    })
}

pub(super) extern "win64" fn getprotobynumber(number: i32) -> *const ProtocolEntry {
    protocol_lookup(|entry, buffer, size, found| unsafe {
        getprotobynumber_r(number, entry, buffer, size, found)
    })
}

fn service_lookup(
    call: impl FnMut(*mut libc::servent, *mut c_char, usize, *mut *mut libc::servent) -> i32,
) -> *const ServiceEntry {
    SERVICE.with(|state| {
        state.borrow_mut().query(
            call,
            |entry| ServiceEntry {
                name: entry.s_name,
                aliases: entry.s_aliases,
                protocol: entry.s_proto,
                port: entry.s_port as i16,
            },
            || 11004,
        )
    })
}

pub(super) unsafe extern "win64" fn getservbyname(
    name: *const c_char,
    protocol: *const c_char,
) -> *const ServiceEntry {
    if name.is_null() {
        super::failed(10014);
        return null();
    }
    service_lookup(|entry, buffer, size, found| unsafe {
        getservbyname_r(name, protocol, entry, buffer, size, found)
    })
}

pub(super) unsafe extern "win64" fn getservbyport(
    port: i32,
    protocol: *const c_char,
) -> *const ServiceEntry {
    service_lookup(|entry, buffer, size, found| unsafe {
        getservbyport_r(port, protocol, entry, buffer, size, found)
    })
}
