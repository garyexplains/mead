//! DPMS 1.2 notifications on a private XCB connection.

use crate::linux_wake::Wake;
use mead_host::linux_x11::HostLibrary;
use std::ffi::{c_char, c_void};
use std::ptr::null_mut;
use std::sync::OnceLock;

type Connection = *mut c_void;

#[repr(C)]
struct Cookie {
    sequence: u32,
}

#[repr(C)]
struct ProtocolRequest {
    count: usize,
    extension: *mut c_void,
    opcode: u8,
    is_void: u8,
}

macro_rules! api {
    ($($name:ident: $signature:ty),+ $(,)?) => {
        #[allow(non_snake_case)]
        struct Api { $($name: $signature),+ }
        impl Api {
            fn load() -> Option<Self> {
                let xcb = HostLibrary::load("libxcb.so.1")?;
                Some(Self {
                    $($name: unsafe {
                        std::mem::transmute::<usize, $signature>(xcb.symbol(stringify!($name))?)
                    }),+
                })
            }
        }
    }
}

api! {
    xcb_connect: unsafe extern "C" fn(*const c_char, *mut i32) -> Connection,
    xcb_disconnect: unsafe extern "C" fn(Connection),
    xcb_connection_has_error: unsafe extern "C" fn(Connection) -> i32,
    xcb_get_file_descriptor: unsafe extern "C" fn(Connection) -> i32,
    xcb_poll_for_event: unsafe extern "C" fn(Connection) -> *mut u8,
    xcb_query_extension: unsafe extern "C" fn(Connection, u16, *const c_char) -> Cookie,
    xcb_query_extension_reply: unsafe extern "C" fn(Connection, Cookie, *mut *mut c_void) -> *mut u8,
    xcb_request_check: unsafe extern "C" fn(Connection, Cookie) -> *mut c_void,
    xcb_send_request: unsafe extern "C" fn(Connection, i32, *mut libc::iovec, *const ProtocolRequest) -> u32,
    xcb_wait_for_reply: unsafe extern "C" fn(Connection, u32, *mut *mut c_void) -> *mut u8,
}

static API: OnceLock<Option<Api>> = OnceLock::new();

pub(super) struct Monitor {
    api: &'static Api,
    connection: Connection,
    opcode: u8,
}

// The connection is transferred to and used exclusively by its monitor thread.
unsafe impl Send for Monitor {}

impl Drop for Monitor {
    fn drop(&mut self) {
        unsafe { (self.api.xcb_disconnect)(self.connection) };
    }
}

impl Monitor {
    pub(super) fn open() -> Option<Self> {
        let api = API.get_or_init(Api::load).as_ref()?;
        let connection = unsafe { (api.xcb_connect)(std::ptr::null(), null_mut()) };
        Self::attach(api, connection)
    }

    fn attach(api: &'static Api, connection: Connection) -> Option<Self> {
        if connection.is_null() {
            return None;
        }
        let mut monitor = Self {
            api,
            connection,
            opcode: 0,
        };
        unsafe {
            if (api.xcb_connection_has_error)(connection) != 0 {
                return None;
            }
            let cookie = (api.xcb_query_extension)(connection, 4, c"DPMS".as_ptr());
            let reply = (api.xcb_query_extension_reply)(connection, cookie, null_mut());
            if reply.is_null() {
                return None;
            }
            let present = reply.add(8).read() != 0;
            monitor.opcode = reply.add(9).read();
            libc::free(reply.cast());
            if !present {
                return None;
            }

            let mut version = [0u8; 8];
            version[4..6].copy_from_slice(&1u16.to_ne_bytes());
            version[6..8].copy_from_slice(&2u16.to_ne_bytes());
            let cookie = monitor.request(0, &mut version, false)?;
            let reply = (api.xcb_wait_for_reply)(connection, cookie.sequence, null_mut());
            if reply.is_null() {
                return None;
            }
            let major = reply.add(8).cast::<u16>().read_unaligned();
            let minor = reply.add(10).cast::<u16>().read_unaligned();
            libc::free(reply.cast());
            if (major, minor) < (1, 2) {
                return None;
            }
            let mut select = [0u8; 8];
            select[4..8].copy_from_slice(&1u32.to_ne_bytes());
            let cookie = monitor.request(8, &mut select, true)?;
            let error = (api.xcb_request_check)(connection, cookie);
            if !error.is_null() {
                libc::free(error);
                return None;
            }
        }
        Some(monitor)
    }

    fn request(&self, minor: u8, bytes: &mut [u8; 8], is_void: bool) -> Option<Cookie> {
        const XCB_REQUEST_CHECKED: i32 = 1;
        const XCB_REQUEST_RAW: i32 = 2;
        bytes[0] = self.opcode;
        bytes[1] = minor;
        bytes[2..4].copy_from_slice(&2u16.to_ne_bytes()); // Eight bytes in X11 units.
        let request = ProtocolRequest {
            count: 1,
            extension: null_mut(),
            opcode: self.opcode,
            is_void: u8::from(is_void),
        };
        // XCB requires two writable iovecs preceding the request vector.
        let mut vectors = [
            libc::iovec {
                iov_base: null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: bytes.as_mut_ptr().cast(),
                iov_len: bytes.len(),
            },
        ];
        let sequence = unsafe {
            (self.api.xcb_send_request)(
                self.connection,
                XCB_REQUEST_CHECKED | XCB_REQUEST_RAW,
                vectors.as_mut_ptr().add(2),
                &request,
            )
        };
        (sequence != 0).then_some(Cookie { sequence })
    }

    pub(super) fn run(&self, stop: &Wake, mut changed: impl FnMut(bool) -> bool) {
        let fd = unsafe { (self.api.xcb_get_file_descriptor)(self.connection) };
        if fd < 0 {
            return;
        }
        loop {
            let event = unsafe { (self.api.xcb_poll_for_event)(self.connection) };
            if !event.is_null() {
                let bytes = unsafe { std::slice::from_raw_parts(event, 19) };
                let power = decode(bytes, self.opcode);
                unsafe { libc::free(event.cast()) };
                if power.is_some_and(|on| !changed(on)) {
                    return;
                }
                continue;
            }
            if unsafe { (self.api.xcb_connection_has_error)(self.connection) } != 0
                || !matches!(stop.wait(fd, libc::POLLIN), Ok(true))
            {
                return;
            }
        }
    }
}

fn decode(event: &[u8], opcode: u8) -> Option<bool> {
    const GENERIC_EVENT: u8 = 35;
    if event[0] != GENERIC_EVENT || event[1] != opcode || event[8..10] != [0, 0] {
        return None;
    }
    let level = u16::from_ne_bytes([event[16], event[17]]);
    Some(event[18] == 0 || level == 0)
}

#[test]
fn decodes_dpms_info_notifications() {
    let mut event = [0; 32];
    event[0] = 35;
    event[1] = 145;
    event[16..18].copy_from_slice(&3u16.to_ne_bytes());
    event[18] = 1;
    assert_eq!(decode(&event, 145), Some(false));
    assert_eq!(decode(&event, 146), None);
    event[18] = 0;
    assert_eq!(decode(&event, 145), Some(true));
}

#[test]
fn subscribes_to_dpms_over_core_xcb_and_receives_the_event() {
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let api = API.get_or_init(Api::load).as_ref().expect("libxcb");
    let library = HostLibrary::load("libxcb.so.1").unwrap();
    let connect: unsafe extern "C" fn(i32, *mut c_void) -> Connection =
        unsafe { std::mem::transmute(library.symbol("xcb_connect_to_fd").unwrap()) };
    let (client, mut server) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    server
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut setup = [0; 12];
            server.read_exact(&mut setup).unwrap();
            assert_eq!(setup[0], b'l');
            let mut reply = [0u8; 40];
            reply[0] = 1;
            reply[2..4].copy_from_slice(&11u16.to_ne_bytes());
            reply[6..8].copy_from_slice(&8u16.to_ne_bytes());
            reply[26..28].copy_from_slice(&u16::MAX.to_ne_bytes());
            server.write_all(&reply).unwrap();

            let mut query = [0u8; 12];
            server.read_exact(&mut query).unwrap();
            assert_eq!(query[0], 98); // QueryExtension
            assert_eq!(&query[8..], b"DPMS");
            let mut reply = [0u8; 32];
            reply[0] = 1;
            reply[2..4].copy_from_slice(&1u16.to_ne_bytes());
            reply[8] = 1;
            reply[9] = 145;
            server.write_all(&reply).unwrap();

            let mut version = [0u8; 8];
            server.read_exact(&mut version).unwrap();
            assert_eq!(version, [145, 0, 2, 0, 1, 0, 2, 0]);
            reply.fill(0);
            reply[0] = 1;
            reply[2..4].copy_from_slice(&2u16.to_ne_bytes());
            reply[8..10].copy_from_slice(&1u16.to_ne_bytes());
            reply[10..12].copy_from_slice(&2u16.to_ne_bytes());
            server.write_all(&reply).unwrap();

            let mut select = [0u8; 8];
            server.read_exact(&mut select).unwrap();
            assert_eq!(select, [145, 8, 2, 0, 1, 0, 0, 0]);
            let mut sync = [0u8; 4];
            server.read_exact(&mut sync).unwrap();
            assert_eq!(sync[0], 43); // GetInputFocus, the checked request barrier.
            reply.fill(0);
            reply[0] = 1;
            reply[2..4].copy_from_slice(&4u16.to_ne_bytes());
            server.write_all(&reply).unwrap();

            let mut event = [0u8; 32];
            event[0] = 35;
            event[1] = 145;
            event[2..4].copy_from_slice(&4u16.to_ne_bytes());
            event[16..18].copy_from_slice(&3u16.to_ne_bytes());
            event[18] = 1;
            server.write_all(&event).unwrap();
            let _ = server.read(&mut [0]);
        });
        let connection = unsafe { connect(client.into_raw_fd(), null_mut()) };
        let monitor = Monitor::attach(api, connection).expect("DPMS subscription");
        let stop = Wake::new().unwrap();
        let mut power = None;
        monitor.run(&stop, |on| {
            power = Some(on);
            false
        });
        assert_eq!(power, Some(false));
    });
}
