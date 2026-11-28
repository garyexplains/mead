//! PulseAudio recording for Media Foundation capture sources.

use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::{c_char, c_void, CStr, CString},
    ptr,
    sync::OnceLock,
    time::{Duration, Instant},
};

pub(super) const RATE: u32 = 48_000;
pub(super) const CHANNELS: u32 = 2;
pub(super) const FRAMES: u32 = 960;
pub(super) const FRAME_BYTES: u32 = CHANNELS * 2;
pub(super) const PACKET_BYTES: usize = (FRAMES * FRAME_BYTES) as usize;

type Handle = *mut c_void;
const READY: i32 = 4;
const STREAM_READY: i32 = 2;
const PREFIX: &str = "pulse:";

#[repr(C)]
struct Spec {
    format: i32,
    rate: u32,
    channels: u8,
}

#[repr(C)]
struct SourceInfo {
    name: *const c_char,
    index: u32,
    description: *const c_char,
    spec: Spec,
    map_channels: u8,
    map: [i32; 32],
    module: u32,
    volume_channels: u8,
    volume: [u32; 32],
    muted: i32,
    monitor: u32,
}

#[repr(C)]
struct BufferAttr {
    max: u32,
    target: u32,
    prebuffer: u32,
    min_request: u32,
    fragment: u32,
}

type SourceCallback = unsafe extern "C" fn(Handle, *const SourceInfo, i32, Handle);

struct Api {
    new_loop: unsafe extern "C" fn() -> Handle,
    loop_api: unsafe extern "C" fn(Handle) -> Handle,
    poll: unsafe extern "C" fn(Handle, i32, *mut i32) -> i32,
    free_loop: unsafe extern "C" fn(Handle),
    context: unsafe extern "C" fn(Handle, *const c_char) -> Handle,
    connect: unsafe extern "C" fn(Handle, *const c_char, i32, Handle) -> i32,
    state: unsafe extern "C" fn(Handle) -> i32,
    disconnect: unsafe extern "C" fn(Handle),
    unref: unsafe extern "C" fn(Handle),
    sources: unsafe extern "C" fn(Handle, SourceCallback, Handle) -> Handle,
    cancel: unsafe extern "C" fn(Handle),
    unref_operation: unsafe extern "C" fn(Handle),
    new_stream: unsafe extern "C" fn(Handle, *const c_char, *const Spec, Handle) -> Handle,
    record: unsafe extern "C" fn(Handle, *const c_char, *const BufferAttr, u32) -> i32,
    stream_state: unsafe extern "C" fn(Handle) -> i32,
    readable: unsafe extern "C" fn(Handle) -> usize,
    peek: unsafe extern "C" fn(Handle, *mut *const u8, *mut usize) -> i32,
    drop_data: unsafe extern "C" fn(Handle) -> i32,
    disconnect_stream: unsafe extern "C" fn(Handle) -> i32,
    unref_stream: unsafe extern "C" fn(Handle),
}

impl Api {
    fn get() -> Option<&'static Self> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            let library = HostLibrary::load("libpulse.so.0")?;
            macro_rules! load {
                ($symbol:literal) => {
                    unsafe { std::mem::transmute(library.symbol($symbol)?) }
                };
            }
            Some(Api {
                new_loop: load!("pa_mainloop_new"),
                loop_api: load!("pa_mainloop_get_api"),
                poll: load!("pa_mainloop_iterate"),
                free_loop: load!("pa_mainloop_free"),
                context: load!("pa_context_new"),
                connect: load!("pa_context_connect"),
                state: load!("pa_context_get_state"),
                disconnect: load!("pa_context_disconnect"),
                unref: load!("pa_context_unref"),
                sources: load!("pa_context_get_source_info_list"),
                cancel: load!("pa_operation_cancel"),
                unref_operation: load!("pa_operation_unref"),
                new_stream: load!("pa_stream_new"),
                record: load!("pa_stream_connect_record"),
                stream_state: load!("pa_stream_get_state"),
                readable: load!("pa_stream_readable_size"),
                peek: load!("pa_stream_peek"),
                drop_data: load!("pa_stream_drop"),
                disconnect_stream: load!("pa_stream_disconnect"),
                unref_stream: load!("pa_stream_unref"),
            })
        })
        .as_ref()
    }
}

struct Connection {
    api: &'static Api,
    loop_: Handle,
    context: Handle,
}

impl Connection {
    fn open() -> Option<Self> {
        let api = Api::get()?;
        let loop_ = unsafe { (api.new_loop)() };
        if loop_.is_null() {
            return None;
        }
        let context = unsafe { (api.context)((api.loop_api)(loop_), c"Mead".as_ptr()) };
        let connection = Self {
            api,
            loop_,
            context,
        };
        if context.is_null()
            || unsafe { (api.connect)(context, ptr::null(), 1, ptr::null_mut()) } < 0
        {
            return None;
        }
        connection
            .wait(|_| match unsafe { (api.state)(context) } {
                READY => Some(true),
                5 | 6 => Some(false),
                _ => None,
            })
            .then_some(connection)
    }

    fn wait(&self, mut ready: impl FnMut(&Self) -> Option<bool>) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if unsafe { (self.api.poll)(self.loop_, 0, ptr::null_mut()) } < 0 {
                return false;
            }
            if let Some(value) = ready(self) {
                return value;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        unsafe {
            if !self.context.is_null() {
                (self.api.disconnect)(self.context);
                (self.api.unref)(self.context);
            }
            (self.api.free_loop)(self.loop_);
        }
    }
}

#[derive(Default)]
struct Discovery {
    sources: Vec<(String, String)>,
    result: Option<bool>,
}

unsafe extern "C" fn source_info(_: Handle, info: *const SourceInfo, done: i32, data: Handle) {
    let discovery = unsafe { &mut *data.cast::<Discovery>() };
    if done != 0 {
        discovery.result = Some(done > 0);
        return;
    }
    let Some(info) = (unsafe { info.as_ref() }) else {
        return;
    };
    if info.monitor != u32::MAX || info.name.is_null() || discovery.sources.len() >= 256 {
        return;
    }
    let Ok(name) = (unsafe { CStr::from_ptr(info.name) }).to_str() else {
        return;
    };
    let label = if info.description.is_null() {
        name.into()
    } else {
        unsafe { CStr::from_ptr(info.description) }
            .to_string_lossy()
            .into_owned()
    };
    discovery.sources.push((format!("{PREFIX}{name}"), label));
}

pub(super) fn enumerate() -> Vec<(String, String)> {
    let Some(connection) = Connection::open() else {
        return Vec::new();
    };
    let mut discovery = Discovery::default();
    let operation = unsafe {
        (connection.api.sources)(
            connection.context,
            source_info,
            ptr::from_mut(&mut discovery).cast(),
        )
    };
    if operation.is_null() {
        return Vec::new();
    }
    let ready = connection.wait(|_| discovery.result);
    unsafe {
        if discovery.result.is_none() {
            (connection.api.cancel)(operation);
        }
        (connection.api.unref_operation)(operation);
    }
    if ready {
        discovery.sources
    } else {
        Vec::new()
    }
}

pub(super) fn valid_endpoint(name: &str) -> bool {
    name.is_empty()
        || name
            .strip_prefix(PREFIX)
            .is_some_and(|name| !name.is_empty())
}

pub(super) struct Recording {
    connection: Connection,
    stream: Handle,
    pending: Vec<u8>,
    offset: usize,
}

// The capture source serializes access to this non-threaded PulseAudio connection.
unsafe impl Send for Recording {}

impl Recording {
    pub(super) fn open(endpoint: &str) -> Option<Self> {
        let name = if endpoint.is_empty() {
            None
        } else {
            Some(CString::new(endpoint.strip_prefix(PREFIX)?).ok()?)
        };
        let connection = Connection::open()?;
        let spec = Spec {
            format: 3,
            rate: RATE,
            channels: CHANNELS as u8,
        }; // PA_SAMPLE_S16LE
        let stream = unsafe {
            (connection.api.new_stream)(
                connection.context,
                c"Microphone".as_ptr(),
                &spec,
                ptr::null_mut(),
            )
        };
        if stream.is_null() {
            return None;
        }
        let recording = Self {
            connection,
            stream,
            pending: Vec::new(),
            offset: 0,
        };
        let api = recording.connection.api;
        let attr = BufferAttr {
            max: u32::MAX,
            target: u32::MAX,
            prebuffer: u32::MAX,
            min_request: u32::MAX,
            fragment: PACKET_BYTES as u32,
        };
        let name = name.as_ref().map_or(ptr::null(), |name| name.as_ptr());
        if unsafe { (api.record)(stream, name, &attr, 0) } < 0 {
            return None;
        }
        recording
            .connection
            .wait(|_| match unsafe { (api.stream_state)(stream) } {
                STREAM_READY => Some(true),
                3 | 4 => Some(false),
                _ => None,
            })
            .then_some(recording)
    }

    pub(super) fn read(&mut self) -> Option<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut packet = Vec::with_capacity(PACKET_BYTES);
        while packet.len() < PACKET_BYTES {
            let available = &self.pending[self.offset..];
            let count = (PACKET_BYTES - packet.len()).min(available.len());
            packet.extend_from_slice(&available[..count]);
            self.offset += count;
            if packet.len() == PACKET_BYTES {
                return Some(packet);
            }
            let api = self.connection.api;
            let stream = self.stream;
            // Wait without blocking the main loop so disconnection stays bounded.
            loop {
                let bytes = unsafe { (api.readable)(stream) };
                if bytes == usize::MAX || unsafe { (api.stream_state)(stream) } != STREAM_READY {
                    return None;
                }
                if bytes != 0 {
                    break;
                }
                if Instant::now() >= deadline
                    || unsafe { (api.poll)(self.connection.loop_, 0, ptr::null_mut()) } < 0
                {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let (mut data, mut length) = (ptr::null(), 0usize);
            if unsafe { (api.peek)(stream, &mut data, &mut length) } < 0 || length > 1024 * 1024 {
                return None;
            }
            if length == 0 {
                if Instant::now() >= deadline
                    || unsafe { (api.poll)(self.connection.loop_, 0, ptr::null_mut()) } < 0
                {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            self.pending.clear();
            if data.is_null() {
                self.pending.resize(length, 0);
            } else {
                self.pending
                    .extend_from_slice(unsafe { std::slice::from_raw_parts(data, length) });
            }
            self.offset = 0;
            if unsafe { (api.drop_data)(stream) } < 0 {
                return None;
            }
        }
        Some(packet)
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        unsafe {
            (self.connection.api.disconnect_stream)(self.stream);
            (self.connection.api.unref_stream)(self.stream);
        }
    }
}
