//! Subscribe to the host login session's LockedHint property over the system bus.

use crate::linux_wake::Wake;
use mead_host::linux_x11::HostLibrary;
use std::cell::Cell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::null_mut;
use std::sync::OnceLock;

type Handle = *mut c_void;
type Callback = unsafe extern "C" fn(Handle, Handle, Handle) -> c_int;

macro_rules! bus_api {
    ($($name:ident: $signature:ty),+ $(,)?) => {
        #[allow(non_snake_case)]
        struct Api { $($name: $signature),+ }
        impl Api {
            fn load() -> Option<Self> {
                let library = HostLibrary::load("libsystemd.so.0")?;
                Some(Self {
                    $($name: unsafe {
                        std::mem::transmute::<usize, $signature>(library.symbol(stringify!($name))?)
                    }),+
                })
            }
        }
    }
}

bus_api! {
    sd_bus_open_system: unsafe extern "C" fn(*mut Handle) -> c_int,
    sd_bus_unref: unsafe extern "C" fn(Handle) -> Handle,
    sd_bus_get_fd: unsafe extern "C" fn(Handle) -> c_int,
    sd_bus_get_events: unsafe extern "C" fn(Handle) -> c_int,
    sd_bus_process: unsafe extern "C" fn(Handle, *mut Handle) -> c_int,
    sd_bus_call_method: unsafe extern "C" fn(Handle, *const c_char, *const c_char, *const c_char, *const c_char, Handle, *mut Handle, *const c_char, ...) -> c_int,
    sd_bus_get_property_trivial: unsafe extern "C" fn(Handle, *const c_char, *const c_char, *const c_char, *const c_char, Handle, c_char, Handle) -> c_int,
    sd_bus_match_signal: unsafe extern "C" fn(Handle, *mut Handle, *const c_char, *const c_char, *const c_char, *const c_char, Callback, Handle) -> c_int,
    sd_bus_message_unref: unsafe extern "C" fn(Handle) -> Handle,
    sd_bus_message_read_basic: unsafe extern "C" fn(Handle, c_char, Handle) -> c_int,
    sd_bus_message_enter_container: unsafe extern "C" fn(Handle, c_char, *const c_char) -> c_int,
    sd_bus_message_exit_container: unsafe extern "C" fn(Handle) -> c_int,
    sd_bus_message_skip: unsafe extern "C" fn(Handle, *const c_char) -> c_int,
}

static API: OnceLock<Option<Api>> = OnceLock::new();
const SERVICE: &CStr = c"org.freedesktop.login1";
const SESSION: &CStr = c"org.freedesktop.login1.Session";
const LOCKED_HINT: &CStr = c"LockedHint";

pub(super) struct Session {
    bus: Handle,
    api: &'static Api,
    path: CString,
    signal: Box<Cell<Option<bool>>>,
}

// The monitor takes exclusive ownership of the bus and its callback state.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { (self.api.sd_bus_unref)(self.bus) };
    }
}

impl Session {
    pub(super) fn open() -> Option<Self> {
        let api = API.get_or_init(Api::load).as_ref()?;
        let mut bus = null_mut();
        if unsafe { (api.sd_bus_open_system)(&mut bus) } < 0 {
            return None;
        }
        let mut session = Self {
            bus,
            api,
            path: CString::default(),
            signal: Box::new(Cell::new(None)),
        };
        session.path = session.session_path()?;
        Some(session)
    }

    fn session_path(&self) -> Option<CString> {
        let mut reply = null_mut();
        let result = unsafe {
            (self.api.sd_bus_call_method)(
                self.bus,
                SERVICE.as_ptr(),
                c"/org/freedesktop/login1".as_ptr(),
                c"org.freedesktop.login1.Manager".as_ptr(),
                c"GetSession".as_ptr(),
                null_mut(),
                &mut reply,
                c"s".as_ptr(),
                c"self".as_ptr(),
            )
        };
        if result < 0 {
            return None;
        }
        let path = unsafe { read_string(self.api, reply, b'o') }.map(CStr::to_owned);
        unsafe { (self.api.sd_bus_message_unref)(reply) };
        path
    }

    pub(super) fn locked(&self) -> Option<bool> {
        let mut value = 0i32;
        let result = unsafe {
            (self.api.sd_bus_get_property_trivial)(
                self.bus,
                SERVICE.as_ptr(),
                self.path.as_ptr(),
                SESSION.as_ptr(),
                LOCKED_HINT.as_ptr(),
                null_mut(),
                b'b' as c_char,
                std::ptr::from_mut(&mut value).cast(),
            )
        };
        (result >= 0).then_some(value != 0)
    }

    pub(super) fn subscribe(&mut self) -> bool {
        unsafe {
            (self.api.sd_bus_match_signal)(
                self.bus,
                null_mut(),
                SERVICE.as_ptr(),
                self.path.as_ptr(),
                c"org.freedesktop.DBus.Properties".as_ptr(),
                c"PropertiesChanged".as_ptr(),
                property_changed,
                std::ptr::from_ref(self.signal.as_ref()).cast_mut().cast(),
            ) >= 0
        }
    }

    pub(super) fn next(&mut self, wake: &Wake) -> Option<bool> {
        loop {
            let result = unsafe { (self.api.sd_bus_process)(self.bus, null_mut()) };
            if result < 0 {
                return None;
            }
            if let Some(locked) = self.signal.take() {
                return Some(locked);
            }
            if result > 0 {
                continue;
            }
            let fd = unsafe { (self.api.sd_bus_get_fd)(self.bus) };
            let events = unsafe { (self.api.sd_bus_get_events)(self.bus) };
            if fd < 0 || events < 0 || !wake.wait(fd, events as i16).ok()? {
                return None;
            }
        }
    }
}

// Copy or compare the borrowed string before unref'ing/advancing the message.
unsafe fn read_string<'message>(api: &Api, message: Handle, kind: u8) -> Option<&'message CStr> {
    let mut value = std::ptr::null::<c_char>();
    let result = unsafe {
        (api.sd_bus_message_read_basic)(
            message,
            kind as c_char,
            std::ptr::from_mut(&mut value).cast(),
        )
    };
    if result <= 0 || value.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(value) })
}

unsafe extern "C" fn property_changed(message: Handle, state: Handle, _error: Handle) -> c_int {
    let Some(Some(api)) = API.get() else {
        return 0;
    };
    if unsafe { read_string(api, message, b's') } != Some(SESSION) {
        return 0;
    }
    unsafe {
        if (api.sd_bus_message_enter_container)(message, b'a' as c_char, c"{sv}".as_ptr()) <= 0 {
            return 0;
        }
        while (api.sd_bus_message_enter_container)(message, b'e' as c_char, c"sv".as_ptr()) > 0 {
            if read_string(api, message, b's') == Some(LOCKED_HINT) {
                let mut value = 0i32;
                if (api.sd_bus_message_enter_container)(message, b'v' as c_char, c"b".as_ptr()) > 0
                    && (api.sd_bus_message_read_basic)(
                        message,
                        b'b' as c_char,
                        std::ptr::from_mut(&mut value).cast(),
                    ) > 0
                {
                    (*state.cast::<Cell<Option<bool>>>()).set(Some(value != 0));
                }
                break;
            }
            if (api.sd_bus_message_skip)(message, c"v".as_ptr()) < 0
                || (api.sd_bus_message_exit_container)(message) < 0
            {
                break;
            }
        }
    }
    0
}
