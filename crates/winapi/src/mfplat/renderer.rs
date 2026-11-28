//! Media Foundation fixed-stream audio and video renderers.

use super::video_renderer as video;
use super::{
    events::{self, Queue},
    media_type::{self, MediaType, Variant},
    topology_node::write_output,
    Unknown, INVALID, POINTER,
};
use crate::winmm::playsound::{PcmPlayback, SampleSpec};
use std::{
    ptr,
    sync::{Arc, Mutex, OnceLock, Weak},
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const MEDIA_SINK: u128 = 0x2cfaf217b7cb3db1466647c06ef2a660;
const STREAM_SINK: u128 = 0xfb47c23d840c8c8f4a3d8e7c0a97b3cf;
const CLOCK_SINK: u128 = 0x9f65c3095e8a78a14f3d74f7f6696e82;
const EVENT_GENERATOR: u128 = 0x7d1e030cdcea2cb64b89bcd52cd0bd52;
const TYPE_HANDLER: u128 = 0xf5ad6eed16aa23814e1e4b07e93dcf6c;
pub(super) const MAJOR: u128 = 0x8f6af9c9740a11bf4687f8c948eba18e;
pub(super) const SUBTYPE: u128 = 0xe5352cd729cb4bb7471442e8f7e34c9a;
const CHANNELS: u128 = 0x6a699be2a9adde894c5b645e37e48bf5;
const RATE: u128 = 0xba9d8df634c58a9e4c3102905faeeae7;
const BITS: u128 = 0x69f61f2d4fed33aa476440faf2deb57f;
const ALIGN: u128 = 0x1d54512241ff7aab43bd9eeb322de230;
const AVG_BYTES: u128 = 0x31178e4b03ac95ab451ccfef1aab75c8;
const AUDIO: u128 = 0x719b3800aa0000800010000064756161;
const PCM: u128 = 0x719b3800aa0000800010000000000001;
const FLOAT: u128 = 0x719b3800aa0000800010000000000003;
const NO_INTERFACE: i32 = 0x80004002u32 as i32;
const SHUTDOWN: i32 = 0xc00d3e85u32 as i32;
const FIXED: i32 = 0xc00d4a3bu32 as i32;
const NO_CLOCK: i32 = 0xc00d36d7u32 as i32;
const NO_TYPE: i32 = 0xc00d36b6u32 as i32;
pub(super) const BAD_TYPE: i32 = 0xc00d36b4u32 as i32;
const BAD_INDEX: i32 = 0xc00d36b9u32 as i32;
const BAD_STREAM: i32 = 0xc00d36b3u32 as i32;
const NOT_ACCEPTING: i32 = 0xc00d36b5u32 as i32;
const NO_AUDIO_DEVICE: i32 = 0xc00d4e84u32 as i32;
const AUDIO_FAILURE: i32 = 0xc00d4e86u32 as i32;
const NO_CLOCK_SOURCE: i32 = 0xc00d9c41u32 as i32;
const STREAM_ID: u32 = 0;

macro_rules! slots {
    ($($method:ident),+ $(,)?) => { [$($method as *const () as usize),+] };
}

fn checked(status: i32) -> Result<(), i32> {
    if status < 0 {
        Err(status)
    } else {
        Ok(())
    }
}

fn argument<T>(pointer: *const T) -> usize {
    pointer as usize
}

unsafe fn call(object: usize, slot: usize, a: usize, b: usize, c: usize) -> i32 {
    let table = unsafe { *(object as *const *const usize) };
    unsafe { crate::user32::call_guest_win64(table.add(slot).read(), object, a, b, c) as i32 }
}

fn output<T>(pointer: *mut T, value: T) -> i32 {
    if pointer.is_null() {
        POINTER
    } else {
        write_output(pointer, value)
    }
}

pub(super) fn attribute<T: Default>(media: usize, slot: usize, key: &u128) -> Result<T, i32> {
    if media == 0 {
        return Err(POINTER);
    }
    let mut value = T::default();
    checked(unsafe { call(media, slot, argument(key), argument(&mut value), 0) })?;
    Ok(value)
}

pub(super) fn new_media_type() -> Result<Unknown, i32> {
    let mut pointer = 0;
    checked(unsafe { media_type::MFCreateMediaType(&mut pointer) })?;
    Ok(Unknown(pointer))
}

enum Target {
    Audio,
    Window(Arc<video::Display>),
}

#[derive(Clone, Copy)]
enum MediaFormat {
    Audio(Format),
    Video(video::Format),
}

impl Target {
    fn format(&self, media: usize) -> Result<MediaFormat, i32> {
        match self {
            Self::Audio => Format::read(media).map(MediaFormat::Audio),
            Self::Window(_) => video::Format::read(media).map(MediaFormat::Video),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Format {
    channels: u32,
    rate: u32,
    bits: u32,
    subtype: u128,
    pulse: i32,
}

impl Format {
    pub(super) fn read(media: usize) -> Result<Self, i32> {
        if media == 0 {
            return Err(POINTER);
        }
        let guid = |key| attribute::<u128>(media, 10, key);
        let number = |key| attribute::<u32>(media, 7, key);
        let parse = || {
            if guid(&MAJOR)? != AUDIO {
                return Err(BAD_TYPE);
            }
            let subtype = guid(&SUBTYPE)?;
            let channels = number(&CHANNELS)?;
            let rate = number(&RATE)?;
            let bits = number(&BITS)?;
            let pulse = match (subtype, bits) {
                (PCM, 8) => 0,
                (PCM, 16) => 3,
                (PCM, 24) => 9,
                (PCM, 32) => 7,
                (FLOAT, 32) => 5,
                _ => return Err(BAD_TYPE),
            };
            let format = Self {
                channels,
                rate,
                bits,
                subtype,
                pulse,
            };
            if !(1..=8).contains(&channels)
                || !(8_000..=192_000).contains(&rate)
                || number(&ALIGN).is_ok_and(|align| align as usize != format.frame_bytes())
            {
                return Err(BAD_TYPE);
            }
            Ok(format)
        };
        parse().map_err(|_| BAD_TYPE)
    }

    pub(super) fn frame_bytes(&self) -> usize {
        (self.channels * (self.bits / 8)) as usize
    }

    pub(super) fn wave_fields(&self) -> (u16, u16, u32, u16) {
        let tag = if self.subtype == PCM { 1 } else { 3 };
        (tag, self.channels as u16, self.rate, self.bits as u16)
    }

    fn create_media_type(&self) -> Result<Unknown, i32> {
        let owner = new_media_type()?;
        let media = unsafe { &*(owner.0 as *const MediaType) };
        let align = self.frame_bytes() as u32;
        unsafe {
            media_type::set_guid(media, &MAJOR, &AUDIO);
            media_type::set_guid(media, &SUBTYPE, &self.subtype);
            for (key, value) in [
                (CHANNELS, self.channels),
                (RATE, self.rate),
                (BITS, self.bits),
                (ALIGN, align),
                (AVG_BYTES, align * self.rate),
            ] {
                media_type::set_u32_value(media, &key, value);
            }
        }
        Ok(owner)
    }

    fn open(&self) -> Option<PcmPlayback> {
        PcmPlayback::open(
            &SampleSpec {
                format: self.pulse,
                rate: self.rate,
                channels: self.channels as u8,
            },
            self.frame_bytes(),
        )
    }
}

#[repr(C)]
struct Sink {
    table: &'static [usize; 12],
    clock_table: &'static [usize; 8],
    service_table: &'static [usize; 4],
    stream: Arc<Stream>,
    state: Mutex<SinkState>,
    clock_updates: Mutex<()>,
}

#[derive(Default)]
struct SinkState {
    shutdown: bool,
    clock: Option<Arc<Unknown>>,
}

#[repr(C)]
struct Stream {
    table: &'static [usize; 13],
    handler_table: &'static [usize; 9],
    parent: Weak<Sink>,
    target: Target,
    queue: Unknown,
    state: Mutex<StreamState>,
}

#[derive(Default)]
struct StreamState {
    shutdown: bool,
    playing: bool,
    configuration: Option<(MediaFormat, Arc<Unknown>)>,
    playback: Option<PcmPlayback>,
}

fn sink_table() -> &'static [usize; 12] {
    static TABLE: OnceLock<[usize; 12]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            sink_query,
            sink_keep,
            sink_release,
            characteristics,
            add_stream,
            remove_stream,
            stream_count,
            stream_index,
            stream_id,
            set_clock,
            clock,
            shutdown
        )
    })
}

fn stream_table() -> &'static [usize; 13] {
    static TABLE: OnceLock<[usize; 13]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            stream_query,
            stream_keep,
            stream_release,
            get_event,
            begin_event,
            end_event,
            queue_event,
            get_sink,
            identifier,
            get_handler,
            sample,
            marker,
            flush
        )
    })
}

fn clock_table() -> &'static [usize; 8] {
    static TABLE: OnceLock<[usize; 8]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            clock_query,
            clock_keep,
            clock_release,
            start,
            stop,
            pause,
            restart,
            rate
        )
    })
}

fn handler_table() -> &'static [usize; 9] {
    static TABLE: OnceLock<[usize; 9]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            handler_query,
            handler_keep,
            handler_release,
            supported,
            type_count,
            media_type_index,
            set_type,
            current_type,
            major
        )
    })
}

fn clock_interface(sink: &Sink) -> usize {
    argument(&sink.clock_table)
}
fn handler_interface(stream: &Stream) -> usize {
    argument(&stream.handler_table)
}

unsafe fn sink_from_clock(this: usize) -> *const Sink {
    unsafe {
        (this as *const u8)
            .sub(std::mem::offset_of!(Sink, clock_table))
            .cast()
    }
}
unsafe fn stream_from_handler(this: usize) -> *const Stream {
    unsafe {
        (this as *const u8)
            .sub(std::mem::offset_of!(Stream, handler_table))
            .cast()
    }
}

unsafe fn keep<T>(this: *const T) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe fn release<T>(this: *const T) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

macro_rules! references {
    ($add:ident, $drop:ident, $ty:ty) => {
        unsafe extern "win64" fn $add(this: *const $ty) -> u32 {
            unsafe { keep(this) }
        }
        unsafe extern "win64" fn $drop(this: *const $ty) -> u32 {
            unsafe { release(this) }
        }
    };
    ($add:ident, $drop:ident, $tag:ident, $convert:ident) => {
        unsafe extern "win64" fn $add(this: usize) -> u32 {
            unsafe { keep($convert(this)) }
        }
        unsafe extern "win64" fn $drop(this: usize) -> u32 {
            unsafe { release($convert(this)) }
        }
    };
}
references!(sink_keep, sink_release, Sink);
references!(stream_keep, stream_release, Stream);
references!(clock_keep, clock_release, clock, sink_from_clock);
references!(handler_keep, handler_release, handler, stream_from_handler);

pub unsafe extern "win64" fn MFCreateAudioRenderer(_attributes: usize, out: *mut usize) -> i32 {
    create(Target::Audio, out)
}

pub(super) fn create_video(window: usize, out: *mut usize) -> i32 {
    create(Target::Window(video::Display::new(window)), out)
}

pub unsafe extern "win64" fn MFCreateVideoRendererActivate(window: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, media_type::video_renderer_activation(window))
}

fn create(target: Target, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let mut queue = 0;
    let result = unsafe { events::MFCreateEventQueue(&mut queue) };
    if result < 0 {
        return result;
    }
    let sink = Arc::new_cyclic(|parent| Sink {
        table: sink_table(),
        clock_table: clock_table(),
        service_table: service_table(),
        stream: Arc::new(Stream {
            table: stream_table(),
            handler_table: handler_table(),
            parent: parent.clone(),
            target,
            queue: Unknown(queue),
            state: Mutex::new(StreamState::default()),
        }),
        state: Mutex::new(SinkState::default()),
        clock_updates: Mutex::new(()),
    });
    write_output(out, Arc::into_raw(sink) as usize)
}

pub unsafe extern "win64" fn MFCreateAudioRendererActivate(out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, media_type::audio_renderer_activation())
}

fn query_output(iid: *const u128, out: *mut usize) -> Result<u128, i32> {
    if out.is_null() {
        return Err(POINTER);
    }
    write_output(out, 0);
    if iid.is_null() {
        return Err(POINTER);
    }
    Ok(unsafe { iid.read_unaligned() })
}

unsafe extern "win64" fn sink_query(sink: &Sink, iid: *const u128, out: *mut usize) -> i32 {
    let pointer = match query_output(iid, out) {
        Ok(UNKNOWN | MEDIA_SINK) => argument(sink),
        Ok(CLOCK_SINK) => clock_interface(sink),
        Ok(0xf7f68c2a47dd30a9415a4383fa993888)
            if matches!(sink.stream.target, Target::Window(_)) =>
        {
            argument(&sink.service_table)
        }
        Ok(_) => return NO_INTERFACE,
        Err(status) => return status,
    };
    unsafe { keep(sink) };
    write_output(out, pointer)
}

unsafe extern "win64" fn clock_query(this: usize, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { sink_query(&*sink_from_clock(this), iid, out) }
}

fn service_table() -> &'static [usize; 4] {
    static TABLE: OnceLock<[usize; 4]> = OnceLock::new();
    TABLE.get_or_init(|| slots!(service_query, service_keep, service_release, get_service))
}

unsafe fn sink_from_service(this: usize) -> *const Sink {
    unsafe {
        (this as *const u8)
            .sub(std::mem::offset_of!(Sink, service_table))
            .cast()
    }
}
references!(service_keep, service_release, service, sink_from_service);

unsafe extern "win64" fn service_query(this: usize, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { sink_query(&*sink_from_service(this), iid, out) }
}

unsafe extern "win64" fn get_service(
    this: usize,
    service: *const u128,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() || iid.is_null() || service.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let sink = unsafe { &*sink_from_service(this) };
    if !sink.open() {
        return SHUTDOWN;
    }
    if let Target::Window(display) = &sink.stream.target {
        if unsafe { service.read_unaligned() } == video::RENDER_SERVICE {
            return display.interface(iid, out);
        }
    }
    0xc00d36bau32 as i32
}

unsafe extern "win64" fn stream_query(stream: &Stream, iid: *const u128, out: *mut usize) -> i32 {
    let pointer = match query_output(iid, out) {
        Ok(UNKNOWN | STREAM_SINK | EVENT_GENERATOR) => argument(stream),
        Ok(TYPE_HANDLER) => handler_interface(stream),
        Ok(_) => return NO_INTERFACE,
        Err(status) => return status,
    };
    unsafe { keep(stream) };
    write_output(out, pointer)
}

unsafe extern "win64" fn handler_query(this: usize, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { stream_query(&*stream_from_handler(this), iid, out) }
}

impl Sink {
    fn open(&self) -> bool {
        !self.state.lock().unwrap().shutdown
    }
}

extern "win64" fn characteristics(sink: &Sink, out: *mut u32) -> i32 {
    if sink.open() {
        output(out, 1)
    } else {
        SHUTDOWN
    }
}

extern "win64" fn add_stream(sink: &Sink, _: u32, _: usize, out: *mut usize) -> i32 {
    write_output(out, 0);
    if sink.open() {
        FIXED
    } else {
        SHUTDOWN
    }
}

extern "win64" fn remove_stream(sink: &Sink, _: u32) -> i32 {
    if sink.open() {
        FIXED
    } else {
        SHUTDOWN
    }
}

extern "win64" fn stream_count(sink: &Sink, out: *mut u32) -> i32 {
    if sink.open() {
        output(out, 1)
    } else {
        SHUTDOWN
    }
}

extern "win64" fn stream_index(sink: &Sink, index: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    if !sink.open() {
        return SHUTDOWN;
    }
    if index != 0 {
        return INVALID;
    }
    write_output(out, Arc::into_raw(sink.stream.clone()) as usize)
}

extern "win64" fn stream_id(sink: &Sink, id: u32, out: *mut usize) -> i32 {
    if !sink.open() {
        return SHUTDOWN;
    }
    if id != STREAM_ID {
        write_output(out, 0);
        return BAD_STREAM;
    }
    stream_index(sink, 0, out)
}

unsafe extern "win64" fn set_clock(sink: &Sink, clock: usize) -> i32 {
    let _updates = sink.clock_updates.lock().unwrap();
    if !sink.open() {
        return SHUTDOWN;
    }
    let old_pointer = sink
        .state
        .lock()
        .unwrap()
        .clock
        .as_ref()
        .map_or(0, |value| value.0);
    if old_pointer == clock {
        return 0;
    }
    let interface = clock_interface(sink);
    let replacement = if clock != 0 {
        let mut source = 0;
        let status = unsafe { call(clock, 9, argument(&mut source), 0, 0) };
        if status < 0 || source == 0 {
            return NO_CLOCK_SOURCE;
        }
        drop(Unknown(source));
        let new = Arc::new(unsafe { Unknown::retain(clock).unwrap() });
        let status = unsafe { call(clock, 11, interface, 0, 0) };
        if status < 0 {
            return status;
        }
        Some(new)
    } else {
        None
    };
    let old = std::mem::replace(&mut sink.state.lock().unwrap().clock, replacement);
    if let Some(old) = old {
        unsafe { call(old.0, 12, interface, 0, 0) };
    }
    0
}

extern "win64" fn clock(sink: &Sink, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let current = {
        let state = sink.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.clock.clone()
    };
    match current {
        Some(current) => write_output(out, unsafe { current.copy_pointer() }),
        None => NO_CLOCK,
    }
}

extern "win64" fn shutdown(sink: &Sink) -> i32 {
    let _updates = sink.clock_updates.lock().unwrap();
    let clock = {
        let mut state = sink.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.shutdown = true;
        state.clock.take()
    };
    if let Some(clock) = clock {
        unsafe { call(clock.0, 12, clock_interface(sink), 0, 0) };
    }
    sink.stream.close();
    0
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.stream.close();
    }
}

impl Stream {
    fn queue(&self) -> &Queue {
        unsafe { &*(self.queue.0 as *const Queue) }
    }

    fn open(&self) -> bool {
        !self.state.lock().unwrap().shutdown
    }

    fn event(&self, kind: u32, status: i32) -> i32 {
        events::push(self.queue(), events::new_event(kind, 0, status, None))
    }

    fn close(&self) {
        let (configuration, playback) = {
            let mut state = self.state.lock().unwrap();
            state.shutdown = true;
            (state.configuration.take(), state.playback.take())
        };
        drop(playback);
        drop(configuration);
        if let Target::Window(display) = &self.target {
            display.clear();
        }
        events::shutdown(self.queue());
    }

    fn change(&self, event: u32, playing: bool, discard: bool) -> i32 {
        {
            let mut state = self.state.lock().unwrap();
            if state.shutdown {
                return SHUTDOWN;
            }
            if state.configuration.is_none() {
                return NO_TYPE;
            }
            state.playing = playing;
            if discard {
                state.playback.take();
            }
        }
        let result = self.event(event, 0);
        if result >= 0 && playing {
            self.event(305, 0);
        }
        result
    }
}

unsafe extern "win64" fn get_event(stream: &Stream, flags: u32, out: *mut usize) -> i32 {
    unsafe { events::get(stream.queue(), flags, out) }
}
unsafe extern "win64" fn begin_event(stream: &Stream, callback: usize, state: usize) -> i32 {
    unsafe { events::begin(stream.queue(), callback, state) }
}
unsafe extern "win64" fn end_event(stream: &Stream, result: usize, out: *mut usize) -> i32 {
    unsafe { events::end(stream.queue(), result, out) }
}
unsafe extern "win64" fn queue_event(
    stream: &Stream,
    kind: u32,
    extended: *const u128,
    status: i32,
    value: *const Variant,
) -> i32 {
    unsafe { events::queue_variant(stream.queue(), kind, extended, status, value) }
}

extern "win64" fn get_sink(stream: &Stream, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let Some(sink) = stream.parent.upgrade().filter(|sink| sink.open()) else {
        return SHUTDOWN;
    };
    write_output(out, Arc::into_raw(sink) as usize)
}

extern "win64" fn identifier(stream: &Stream, out: *mut u32) -> i32 {
    if stream.open() {
        output(out, STREAM_ID)
    } else {
        SHUTDOWN
    }
}

extern "win64" fn get_handler(stream: &Stream, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    if !stream.open() {
        return SHUTDOWN;
    }
    unsafe { keep(stream) };
    write_output(out, handler_interface(stream))
}

pub(super) fn sample_data(sample: usize) -> Result<Vec<u8>, i32> {
    let mut buffer = 0;
    checked(unsafe { call(sample, 41, argument(&mut buffer), 0, 0) })?;
    if buffer == 0 {
        return Err(POINTER);
    }
    let buffer = Unknown(buffer);
    let (mut data, mut capacity, mut length) = (ptr::null_mut::<u8>(), 0u32, 0u32);
    checked(unsafe {
        call(
            buffer.0,
            3,
            argument(&mut data),
            argument(&mut capacity),
            argument(&mut length),
        )
    })?;
    let bytes = if length == 0 {
        Ok(Vec::new())
    } else if data.is_null() || length > capacity || length > 64 * 1024 * 1024 {
        Err(INVALID)
    } else {
        Ok(unsafe { std::slice::from_raw_parts(data, length as usize) }.to_vec())
    };
    unsafe { call(buffer.0, 4, 0, 0, 0) };
    bytes
}

extern "win64" fn sample(stream: &Stream, sample: usize) -> i32 {
    if sample == 0 {
        return POINTER;
    }
    let bytes = match sample_data(sample) {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let mut timestamp = 0i64;
    if matches!(stream.target, Target::Window(_)) {
        unsafe { call(sample, 35, argument(&mut timestamp), 0, 0) };
    }
    let result = {
        let mut state = stream.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        let Some((format, _)) = state.configuration.as_ref() else {
            return NO_TYPE;
        };
        if !state.playing {
            return NOT_ACCEPTING;
        }
        match (*format, &stream.target) {
            (MediaFormat::Video(format), Target::Window(display)) => {
                match format.frame(&bytes, timestamp) {
                    Ok(frame) => display.present(frame),
                    Err(status) => status,
                }
            }
            (MediaFormat::Audio(format), Target::Audio) => state.play_audio(format, &bytes),
            _ => BAD_TYPE,
        }
    };
    if result < 0 {
        stream.event(1, result); // MEError
    } else {
        stream.event(305, 0);
    }
    result
}

impl StreamState {
    fn play_audio(&mut self, format: Format, bytes: &[u8]) -> i32 {
        if bytes.len() % format.frame_bytes() != 0 {
            return BAD_TYPE;
        }
        if bytes.is_empty() {
            return 0;
        }
        if self.playback.is_none() {
            self.playback = format.open();
        }
        let Some(playback) = &mut self.playback else {
            return NO_AUDIO_DEVICE;
        };
        if playback.write(bytes) {
            0
        } else {
            self.playback.take();
            AUDIO_FAILURE
        }
    }
}

unsafe extern "win64" fn marker(
    stream: &Stream,
    kind: u32,
    _: *const Variant,
    context: *const Variant,
) -> i32 {
    if kind > 3 {
        return INVALID;
    }
    let value = if context.is_null() {
        None
    } else {
        match unsafe { media_type::read_variant(context) } {
            Ok(value) => Some(value),
            Err(status) => return status,
        }
    };
    events::push(stream.queue(), events::new_event(306, 0, 0, value))
}

extern "win64" fn flush(stream: &Stream) -> i32 {
    let mut state = stream.state.lock().unwrap();
    if state.shutdown {
        return SHUTDOWN;
    }
    if state
        .playback
        .as_mut()
        .is_some_and(|playback| !playback.flush())
    {
        state.playback.take();
        return AUDIO_FAILURE;
    }
    0
}

unsafe extern "win64" fn start(this: usize, _: i64, _: i64) -> i32 {
    unsafe { (*sink_from_clock(this)).stream.change(301, true, false) }
}
unsafe extern "win64" fn stop(this: usize, _: i64) -> i32 {
    unsafe { (*sink_from_clock(this)).stream.change(302, false, true) }
}
unsafe extern "win64" fn pause(this: usize, _: i64) -> i32 {
    unsafe { (*sink_from_clock(this)).stream.change(303, false, true) }
}
unsafe extern "win64" fn restart(this: usize, _: i64) -> i32 {
    unsafe { (*sink_from_clock(this)).stream.change(301, true, false) }
}
unsafe extern "win64" fn rate(this: usize, _: i64, value: f32) -> i32 {
    if value != 1.0 {
        return 0xc00d36d0u32 as i32;
    }
    unsafe { (*sink_from_clock(this)).stream.event(304, 0) }
}

unsafe extern "win64" fn supported(this: usize, media: usize, closest: *mut usize) -> i32 {
    write_output(closest, 0);
    let stream = unsafe { &*stream_from_handler(this) };
    if !stream.open() {
        return SHUTDOWN;
    }
    stream.target.format(media).err().unwrap_or(0)
}

unsafe extern "win64" fn type_count(this: usize, out: *mut u32) -> i32 {
    let stream = unsafe { &*stream_from_handler(this) };
    if !stream.open() {
        return SHUTDOWN;
    }
    let count = match stream.target {
        Target::Audio => 2,
        Target::Window(_) => video::TYPES.len() as u32,
    };
    output(out, count)
}

unsafe extern "win64" fn media_type_index(this: usize, index: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let stream = unsafe { &*stream_from_handler(this) };
    if !stream.open() {
        return SHUTDOWN;
    }
    if matches!(stream.target, Target::Window(_)) {
        let Some(&subtype) = video::TYPES.get(index as usize) else {
            return BAD_INDEX;
        };
        return match video::Format::media_type(subtype) {
            Ok(media) => write_output(out, unsafe { media.copy_pointer() }),
            Err(status) => status,
        };
    }
    let (bits, subtype, pulse) = match index {
        0 => (16, PCM, 3),
        1 => (32, FLOAT, 5),
        _ => return BAD_INDEX,
    };
    let format = Format {
        channels: 2,
        rate: 48_000,
        bits,
        subtype,
        pulse,
    };
    match format.create_media_type() {
        Ok(media) => write_output(out, unsafe { media.copy_pointer() }),
        Err(status) => status,
    }
}

unsafe extern "win64" fn set_type(this: usize, media: usize) -> i32 {
    let stream = unsafe { &*stream_from_handler(this) };
    if !stream.open() {
        return SHUTDOWN;
    }
    let format = match stream.target.format(media) {
        Ok(format) => format,
        Err(status) => return status,
    };
    let value = Arc::new(unsafe { Unknown::retain(media).unwrap() });
    let previous = {
        let mut state = stream.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.playback.take();
        if let (Target::Window(display), MediaFormat::Video(format)) = (&stream.target, format) {
            display.set_format(format);
        }
        state.configuration.replace((format, value))
    };
    drop(previous);
    0
}

unsafe extern "win64" fn current_type(this: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let stream = unsafe { &*stream_from_handler(this) };
    let value = {
        let state = stream.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.configuration.as_ref().map(|(_, value)| value.clone())
    };
    match value {
        Some(value) => write_output(out, unsafe { value.copy_pointer() }),
        None => NO_TYPE,
    }
}

unsafe extern "win64" fn major(this: usize, out: *mut u128) -> i32 {
    let stream = unsafe { &*stream_from_handler(this) };
    if !stream.open() {
        return SHUTDOWN;
    }
    output(
        out,
        match stream.target {
            Target::Audio => AUDIO,
            Target::Window(_) => video::VIDEO,
        },
    )
}
