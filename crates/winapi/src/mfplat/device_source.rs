//! Media Foundation capture from Linux V4L2 cameras and PulseAudio microphones.

use super::{
    INVALID, POINTER, Unknown,
    audio_capture::{self, Recording},
    clock::MFGetSystemTime,
    descriptors::{self, Presentation, Stream as Descriptor},
    events::{self, Queue},
    media_type::{self, MediaType, Variant},
    sample,
    topology_node::write_output,
};
use crate::avicap32::{CaptureFormat, MediaCapture};
use std::sync::{Arc, Mutex, OnceLock, Weak};

const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const GENERATOR: u128 = 0x7d1e030cdcea2cb64b89bcd52cd0bd52;
const SOURCE: u128 = 0x668ac792b4a66b9c40c8aec7279a808d;
const STREAM: u128 = 0x5f82ec0611a742aa443f4ec6d182108f;
pub(super) const SOURCE_TYPE: u128 = 0xd3caf7a58fbcefa0478f252ac60ac5fe;
pub(super) const VIDEO_CAPTURE: u128 = 0x0ff9ee13600ae09942d84ae78ac3587a;
pub(super) const AUDIO_CAPTURE: u128 = 0x71b5ecc61abab9b141be7cff14dd9a1c;
pub(super) const AUDIO_ENDPOINT: u128 = 0x5f1c8e7a3a7653a447a7feb930da9258;
pub(super) const AUDIO_LINK: u128 = 0x785a35f900f6a1b54614593098d24b5e;
pub(super) const SYMBOLIC_LINK: u128 = 0x2f6e8c97c4d23dbb4f8a22bf58f0aad8;
pub(super) const FRIENDLY_NAME: u128 = 0x01eca834dbaccebb4fa252f860d0e559;
const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
const SHUTDOWN: i32 = 0xc00d3e85u32 as i32;
const NO_AUDIO_DEVICE: i32 = 0xc00d3e9fu32 as i32;
const AUDIO_LOST: i32 = 0xc00d3ea1u32 as i32;
const NO_ATTRIBUTE: i32 = 0xc00d36e6u32 as i32;
const AUDIO_DURATION: i64 = 10_000_000 * audio_capture::FRAMES as i64 / audio_capture::RATE as i64;
const NO_DEVICE: i32 = 0xc00dabe0u32 as i32;
const DEVICE_INVALIDATED: i32 = 0xc00d3ea2u32 as i32;

enum Capture {
    Video(MediaCapture),
    Audio {
        endpoint: String,
        recording: Mutex<Option<(u64, Recording)>>,
    },
}

impl Capture {
    fn is_audio(&self) -> bool {
        matches!(self, Self::Audio { .. })
    }

    fn read(&self, generation: u64) -> Result<Vec<u8>, i32> {
        match self {
            Self::Video(camera) => camera.read(generation).ok_or(DEVICE_INVALIDATED),
            Self::Audio {
                endpoint,
                recording,
            } => {
                let mut recording = recording.lock().unwrap();
                if recording
                    .as_ref()
                    .is_none_or(|(current, _)| *current != generation)
                {
                    recording.take();
                    *recording = Some((
                        generation,
                        Recording::open(endpoint).ok_or(NO_AUDIO_DEVICE)?,
                    ));
                }
                match recording.as_mut().unwrap().1.read() {
                    Some(packet) => Ok(packet),
                    None => {
                        recording.take();
                        Err(AUDIO_LOST)
                    }
                }
            }
        }
    }

    fn stop(&self, generation: u64) {
        match self {
            Self::Video(camera) => camera.stop(generation),
            Self::Audio { recording, .. } => {
                if let Ok(mut recording) = recording.try_lock() {
                    if recording
                        .as_ref()
                        .is_some_and(|(current, _)| *current == generation)
                    {
                        recording.take();
                    }
                }
            }
        }
    }
}

#[repr(C)]
struct Source {
    table: &'static [usize; 13],
    events: CaptureEvents,
    capture: Mutex<Option<Arc<Capture>>>,
    state: Mutex<State>,
    presentation: Unknown,
    stream: Arc<Stream>,
}

#[repr(C)]
struct Stream {
    table: &'static [usize; 10],
    events: CaptureEvents,
    source: Weak<Source>,
    descriptor: Unknown,
}

struct CaptureEvents(Unknown);

impl CaptureEvents {
    fn new() -> Self {
        let mut pointer = 0;
        unsafe { events::MFCreateEventQueue(&mut pointer) };
        Self(Unknown(pointer))
    }

    fn queue(&self) -> &Queue {
        unsafe { &*(self.0.0 as *const Queue) }
    }

    fn post(&self, kind: u32, status: i32, value: usize) -> i32 {
        unsafe { events::queue_unknown(self.queue(), kind, &0, status, value) }
    }
}

impl Drop for CaptureEvents {
    fn drop(&mut self) {
        events::shutdown(self.queue());
    }
}

#[derive(Default)]
struct State {
    active: bool,
    announced: bool,
    shutdown: bool,
    pending: bool,
    generation: u64,
    origin: i64,
    audio_time: i64,
}

trait HasEvents {
    const IID: u128;
    fn events(&self) -> &CaptureEvents;
}
impl HasEvents for Source {
    const IID: u128 = SOURCE;
    fn events(&self) -> &CaptureEvents {
        &self.events
    }
}
impl HasEvents for Stream {
    const IID: u128 = STREAM;
    fn events(&self) -> &CaptureEvents {
        &self.events
    }
}

fn callbacks<T: HasEvents>() -> [usize; 7] {
    [
        query::<T> as *const () as usize,
        retain::<T> as *const () as usize,
        release::<T> as *const () as usize,
        get_event::<T> as *const () as usize,
        begin_event::<T> as *const () as usize,
        end_event::<T> as *const () as usize,
        queue_event::<T> as *const () as usize,
    ]
}

fn source_table() -> &'static [usize; 13] {
    static TABLE: OnceLock<[usize; 13]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 13];
        table[..7].copy_from_slice(&callbacks::<Source>());
        table[7..].copy_from_slice(&[
            characteristics as *const () as usize,
            presentation as *const () as usize,
            start as *const () as usize,
            stop as *const () as usize,
            pause as *const () as usize,
            shutdown as *const () as usize,
        ]);
        table
    })
}

fn stream_table() -> &'static [usize; 10] {
    static TABLE: OnceLock<[usize; 10]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 10];
        table[..7].copy_from_slice(&callbacks::<Stream>());
        table[7..].copy_from_slice(&[
            parent_source as *const () as usize,
            stream_descriptor as *const () as usize,
            request_sample as *const () as usize,
        ]);
        table
    })
}

unsafe extern "win64" fn query<T: HasEvents>(
    this: *const T,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if iid.is_null() || output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if ![IUNKNOWN, GENERATOR, T::IID].contains(&unsafe { iid.read_unaligned() }) {
        return 0x80004002u32 as i32;
    }
    unsafe { retain(this) };
    write_output(output, this as usize)
}
unsafe extern "win64" fn retain<T>(this: *const T) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}
unsafe extern "win64" fn release<T>(this: *const T) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}
unsafe extern "win64" fn get_event<T: HasEvents>(this: &T, flags: u32, output: *mut usize) -> i32 {
    unsafe { events::get(this.events().queue(), flags, output) }
}
unsafe extern "win64" fn begin_event<T: HasEvents>(this: &T, callback: usize, state: usize) -> i32 {
    unsafe { events::begin(this.events().queue(), callback, state) }
}
unsafe extern "win64" fn end_event<T: HasEvents>(
    this: &T,
    result: usize,
    output: *mut usize,
) -> i32 {
    unsafe { events::end(this.events().queue(), result, output) }
}
unsafe extern "win64" fn queue_event<T: HasEvents>(
    this: &T,
    kind: u32,
    extended: *const u128,
    status: i32,
    value: *const Variant,
) -> i32 {
    unsafe { events::queue_variant(this.events().queue(), kind, extended, status, value) }
}

unsafe fn capture_kind(attributes: usize) -> Result<u128, i32> {
    if attributes == 0 {
        return Err(POINTER);
    }
    let table = unsafe { *(attributes as *const *const usize) };
    let mut kind = 0u128;
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.add(10).read(),
            attributes,
            &SOURCE_TYPE as *const u128 as usize,
            &mut kind as *mut u128 as usize,
            0,
        ) as i32
    };
    if status < 0 { Err(status) } else { Ok(kind) }
}

pub unsafe extern "win64" fn MFEnumDeviceSources(
    attributes: usize,
    output: *mut usize,
    count: *mut u32,
) -> i32 {
    if output.is_null() || count.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    write_output(count, 0);
    let (devices, activation): (_, fn(&str, &str) -> usize) =
        match unsafe { capture_kind(attributes) } {
            Ok(VIDEO_CAPTURE) => (MediaCapture::enumerate(), media_type::camera_activation),
            Ok(AUDIO_CAPTURE) => (
                audio_capture::enumerate(),
                media_type::microphone_activation,
            ),
            Ok(_) => return 0x80004001u32 as i32,
            Err(status) => return status,
        };
    if devices.is_empty() {
        return 0;
    }
    let entries = crate::ole::CoTaskMemAlloc(devices.len() * std::mem::size_of::<usize>());
    if entries == 0 {
        return 0x8007000eu32 as i32;
    }
    for (index, (link, name)) in devices.iter().enumerate() {
        unsafe {
            (entries as *mut usize)
                .add(index)
                .write(activation(link, name))
        };
    }
    write_output(count, devices.len() as u32);
    write_output(output, entries)
}

unsafe fn attribute_string(attributes: usize, key: &u128) -> Result<String, i32> {
    let table = unsafe { *(attributes as *const *const usize) };
    let mut link = std::ptr::null_mut::<u16>();
    let mut length = 0u32;
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.add(13).read(),
            attributes,
            key as *const u128 as usize,
            &mut link as *mut *mut u16 as usize,
            &mut length as *mut u32 as usize,
        ) as i32
    };
    if status < 0 {
        return Err(status);
    }
    let value = unsafe { mead_rt::wide_to_string(link) };
    crate::ole::CoTaskMemFree(link.cast());
    value.ok_or(INVALID)
}

fn descriptors(capture: &CaptureFormat) -> Result<(Unknown, Unknown), i32> {
    let mut media = 0;
    unsafe {
        let code = media_type::MFCreateMediaType(&mut media);
        if code < 0 {
            return Err(code);
        }
        let media = Unknown(media);
        let ty = &*(media.0 as *const MediaType);
        media_type::set_guid(
            ty,
            &0x8f6af9c9740a11bf4687f8c948eba18e,
            &0x719b3800aa0000800010000073646976,
        );
        let subtype = 0x719b3800aa0000800010000000000000u128 | capture.subtype as u128;
        media_type::set_guid(ty, &0xe5352cd729cb4bb7471442e8f7e34c9a, &subtype);
        media_type::set_u64_value(
            ty,
            &0x7da34908037234b84012d6b21652c33d,
            (u64::from(capture.width) << 32) | u64::from(capture.height),
        );
        media_type::set_u32_value(ty, &0x10ccda73a6ebe2bc408b1990dad3ab78, capture.capacity);
        media_type::set_u32_value(ty, &0xc69ad4a91cc0ebb045161e02644b4e48, capture.stride);
        stream_descriptors(&media)
    }
}

fn audio_descriptors() -> Result<(Unknown, Unknown), i32> {
    let mut output = 0;
    let status = unsafe { media_type::MFCreateMediaType(&mut output) };
    if status < 0 {
        return Err(status);
    }
    let media = Unknown(output);
    let ty = unsafe { &*(media.0 as *const MediaType) };
    unsafe {
        media_type::set_guid(
            ty,
            &0x8f6af9c9740a11bf4687f8c948eba18e,
            &0x719b3800aa0000800010000064756161,
        );
        media_type::set_guid(
            ty,
            &0xe5352cd729cb4bb7471442e8f7e34c9a,
            &0x719b3800aa0000800010000000000001,
        );
        for (key, value) in [
            (0x6a699be2a9adde894c5b645e37e48bf5, audio_capture::CHANNELS),
            (0xba9d8df634c58a9e4c3102905faeeae7, audio_capture::RATE),
            (0x69f61f2d4fed33aa476440faf2deb57f, 16),
            (
                0x1d54512241ff7aab43bd9eeb322de230,
                audio_capture::FRAME_BYTES,
            ),
            (
                0x31178e4b03ac95ab451ccfef1aab75c8,
                audio_capture::RATE * audio_capture::FRAME_BYTES,
            ),
        ] {
            media_type::set_u32_value(ty, &key, value);
        }
        stream_descriptors(&media)
    }
}

unsafe fn stream_descriptors(media: &Unknown) -> Result<(Unknown, Unknown), i32> {
    let (mut stream, mut presentation) = (0, 0);
    unsafe {
        let code = descriptors::MFCreateStreamDescriptor(0, 1, &media.0, &mut stream);
        if code < 0 {
            return Err(code);
        }
        let stream = Unknown(stream);
        let mut handler = 0;
        descriptors::get_handler(&*(stream.0 as *const Descriptor), &mut handler);
        let handler = Unknown(handler);
        descriptors::set_current(handler.0, media.0);
        let code = descriptors::MFCreatePresentationDescriptor(1, &stream.0, &mut presentation);
        if code < 0 {
            return Err(code);
        }
        let presentation = Unknown(presentation);
        descriptors::select_stream(&*(presentation.0 as *const Presentation), 0);
        Ok((stream, presentation))
    }
}

pub unsafe extern "win64" fn MFCreateDeviceSource(attributes: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let prepare = || match unsafe { capture_kind(attributes) }? {
        VIDEO_CAPTURE => {
            let link = unsafe { attribute_string(attributes, &SYMBOLIC_LINK) }?;
            let camera = MediaCapture::open(&link).ok_or(NO_DEVICE)?;
            let (descriptor, presentation) = descriptors(&camera.format)?;
            Ok((Capture::Video(camera), descriptor, presentation))
        }
        AUDIO_CAPTURE => {
            let endpoint = match unsafe { attribute_string(attributes, &AUDIO_ENDPOINT) } {
                Err(NO_ATTRIBUTE) => match unsafe { attribute_string(attributes, &AUDIO_LINK) } {
                    Err(NO_ATTRIBUTE) => String::new(),
                    value => value?,
                },
                value => value?,
            };
            if !audio_capture::valid_endpoint(&endpoint) {
                return Err(NO_AUDIO_DEVICE);
            }
            let (descriptor, presentation) = audio_descriptors()?;
            Ok((
                Capture::Audio {
                    endpoint,
                    recording: Mutex::new(None),
                },
                descriptor,
                presentation,
            ))
        }
        _ => Err(0x80004001u32 as i32),
    };
    let (capture, descriptor, presentation) = match prepare() {
        Ok(value) => value,
        Err(status) => return status,
    };
    let source = Arc::new_cyclic(|source| Source {
        table: source_table(),
        capture: Mutex::new(Some(Arc::new(capture))),
        state: Mutex::new(State::default()),
        events: CaptureEvents::new(),
        presentation,
        stream: Arc::new(Stream {
            table: stream_table(),
            events: CaptureEvents::new(),
            source: source.clone(),
            descriptor,
        }),
    });
    write_output(output, Arc::into_raw(source) as usize)
}

extern "win64" fn characteristics(this: &Source, output: *mut u32) -> i32 {
    if this.state.lock().unwrap().shutdown {
        return SHUTDOWN;
    }
    write_output(output, 0x81) // Live and local.
}

unsafe extern "win64" fn presentation(this: &Source, output: *mut usize) -> i32 {
    if this.state.lock().unwrap().shutdown {
        return SHUTDOWN;
    }
    unsafe {
        descriptors::clone_presentation(&*(this.presentation.0 as *const Presentation), output)
    }
}

unsafe extern "win64" fn start(
    this: &Source,
    presentation: usize,
    format: *const u128,
    _: *const Variant,
) -> i32 {
    if presentation == 0 {
        return POINTER;
    }
    if !format.is_null() && unsafe { format.read_unaligned() } != 0 {
        return 0xc00d36c5u32 as i32;
    }
    if unsafe { *(presentation as *const *const usize) }
        != descriptors::presentation_vtable().as_ptr()
    {
        return INVALID;
    }
    let (mut selected, mut descriptor) = (0, 0);
    let status = unsafe {
        descriptors::get_stream(
            &*(presentation as *const Presentation),
            0,
            &mut selected,
            &mut descriptor,
        )
    };
    if status < 0 {
        return status;
    }
    let descriptor = Unknown(descriptor);
    if selected == 0 || descriptor.0 != this.stream.descriptor.0 {
        return INVALID;
    }
    let mut state = this.state.lock().unwrap();
    if state.shutdown {
        return SHUTDOWN;
    }
    state.active = true;
    state.origin = MFGetSystemTime();
    state.audio_time = 0;
    state.generation = state.generation.wrapping_add(1);
    let event = if state.announced { 206 } else { 205 }; // UpdatedStream / NewStream.
    state.announced = true;
    let stream = Arc::as_ptr(&this.stream) as usize;
    this.events.post(event, 0, stream);
    this.stream.events.post(202, 0, 0); // MEStreamStarted
    this.events.post(201, 0, 0) // MESourceStarted
}

extern "win64" fn stop(this: &Source) -> i32 {
    let mut state = this.state.lock().unwrap();
    if state.shutdown {
        return SHUTDOWN;
    }
    let generation = state.generation;
    state.active = false;
    state.generation = state.generation.wrapping_add(1);
    this.stream.events.post(208, 0, 0);
    let result = this.events.post(207, 0, 0);
    drop(state);
    if let Some(capture) = this.capture.lock().unwrap().as_ref() {
        capture.stop(generation);
    }
    result
}

extern "win64" fn pause(this: &Source) -> i32 {
    if this.state.lock().unwrap().shutdown {
        SHUTDOWN
    } else {
        INVALID_REQUEST
    }
}

extern "win64" fn shutdown(this: &Source) -> i32 {
    {
        let mut state = this.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.shutdown = true;
        state.active = false;
    }
    this.capture.lock().unwrap().take();
    events::shutdown(this.stream.events.queue());
    events::shutdown(this.events.queue())
}

extern "win64" fn parent_source(this: &Stream, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let Some(source) = this.source.upgrade() else {
        return SHUTDOWN;
    };
    if source.state.lock().unwrap().shutdown {
        return SHUTDOWN;
    }
    write_output(output, Arc::into_raw(source) as usize)
}

unsafe extern "win64" fn stream_descriptor(this: &Stream, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let Some(source) = this.source.upgrade() else {
        return SHUTDOWN;
    };
    if source.state.lock().unwrap().shutdown {
        return SHUTDOWN;
    }
    write_output(output, unsafe { this.descriptor.copy_pointer() })
}

struct FrameWork {
    source: Arc<Source>,
    token: Option<Unknown>,
    generation: u64,
}

unsafe extern "win64" fn capture_frame(work: usize) -> u32 {
    let work = unsafe { Box::from_raw(work as *mut FrameWork) };
    let capture = work.source.capture.lock().unwrap().clone();
    let frame = capture
        .as_ref()
        .ok_or(SHUTDOWN)
        .and_then(|capture| capture.read(work.generation));
    let mut state = work.source.state.lock().unwrap();
    state.pending = false;
    if !state.active || state.generation != work.generation {
        if let Some(capture) = capture {
            // An in-flight capture read may have completed after Stop or Shutdown.
            capture.stop(work.generation);
        }
        return 0;
    }
    let (time, duration) = if capture.as_ref().is_some_and(|capture| capture.is_audio()) {
        let time = state.audio_time;
        if frame.is_ok() {
            state.audio_time = time.saturating_add(AUDIO_DURATION);
        }
        (time, Some(AUDIO_DURATION))
    } else {
        (MFGetSystemTime().saturating_sub(state.origin), None)
    };
    let sample = frame.and_then(|frame| {
        sample::frame_sample(
            &frame,
            time,
            duration,
            work.token.as_ref().map_or(0, |token| token.0),
        )
    });
    match sample {
        Ok(sample) => {
            let sample = Unknown(sample);
            work.source.stream.events.post(213, 0, sample.0);
        }
        Err(status) => {
            work.source.stream.events.post(1, status, 0);
        }
    }
    0
}

unsafe extern "win64" fn request_sample(this: &Stream, token: usize) -> i32 {
    let Some(source) = this.source.upgrade() else {
        return SHUTDOWN;
    };
    let generation = {
        let mut state = source.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        if !state.active || state.pending {
            return INVALID_REQUEST;
        }
        state.pending = true;
        state.generation
    };
    let work = Box::into_raw(Box::new(FrameWork {
        source,
        token: unsafe { Unknown::retain(token) },
        generation,
    }));
    let thread = unsafe {
        crate::kernel32::CreateThread(
            std::ptr::null(),
            0,
            capture_frame as *const () as usize,
            work as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread == 0 {
        let work = unsafe { Box::from_raw(work) };
        work.source.state.lock().unwrap().pending = false;
        let error = (mead_rt::guest_last_error() & 0xffff).max(1);
        return (0x80070000 | error) as i32;
    }
    crate::storage::CloseHandle(thread);
    0
}

#[test]
fn capture_descriptor_reports_selected_stream_and_requested_frame_size() {
    let format = CaptureFormat {
        width: 640,
        height: 480,
        subtype: u32::from_le_bytes(*b"YUY2"),
        stride: 1280,
        capacity: 614_400,
    };
    let (stream, presentation) = descriptors(&format).unwrap();
    unsafe {
        let mut selected = 0;
        let mut selected_stream = 0;
        assert_eq!(
            descriptors::get_stream(
                &*(presentation.0 as *const Presentation),
                0,
                &mut selected,
                &mut selected_stream
            ),
            0
        );
        assert_eq!((selected, selected_stream), (1, stream.0));
        drop(Unknown(selected_stream));
        let mut handler = 0;
        assert_eq!(
            descriptors::get_handler(&*(stream.0 as *const Descriptor), &mut handler),
            0
        );
        let handler = Unknown(handler);
        let methods = *(handler.0 as *const *const usize);
        let current: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
            std::mem::transmute(methods.add(7).read());
        let mut format = 0;
        assert_eq!(current(handler.0, &mut format), 0);
        let format = Unknown(format);
        let get: unsafe extern "win64" fn(usize, *const u128, *mut u64) -> i32 =
            std::mem::transmute(media_type::vtable()[8]);
        let mut size = 0;
        assert_eq!(
            get(format.0, &0x7da34908037234b84012d6b21652c33d, &mut size),
            0
        );
        assert_eq!(size, (640u64 << 32) | 480);
        let mut invalid = 1;
        assert_eq!(MFCreateDeviceSource(0, &mut invalid), POINTER);
        assert_eq!(invalid, 0);
    }
}

#[test]
fn camera_activation_exposes_device_identity() {
    let activation = Unknown(media_type::camera_activation(
        "/dev/video7",
        "Fixture Camera",
    ));
    unsafe {
        assert_eq!(capture_kind(activation.0), Ok(VIDEO_CAPTURE));
        let table = *(activation.0 as *const *const usize);
        let get: unsafe extern "win64" fn(usize, *const u128, *mut u16, u32, *mut u32) -> i32 =
            std::mem::transmute(table.add(12).read());
        let mut text = [0u16; 32];
        let mut length = 0;
        for (key, expected) in [
            (SYMBOLIC_LINK, "/dev/video7"),
            (FRIENDLY_NAME, "Fixture Camera"),
        ] {
            assert_eq!(
                get(
                    activation.0,
                    &key,
                    text.as_mut_ptr(),
                    text.len() as u32,
                    &mut length
                ),
                0
            );
            assert_eq!(
                String::from_utf16(&text[..length as usize]).unwrap(),
                expected
            );
        }
        let (mut entries, mut count) = (1, 1);
        assert_eq!(MFEnumDeviceSources(0, &mut entries, &mut count), POINTER);
        assert_eq!((entries, count), (0, 0));
    }
}
