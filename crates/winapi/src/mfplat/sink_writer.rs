//! Media Foundation sink writer for samples compatible with an existing sink.

use super::{
    clock::{MFCreatePresentationClock, MFCreateSystemTimeSource},
    media_type::Variant,
    topology_node::write_output,
    wave_writer, Unknown, INVALID, POINTER,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::{
    ptr,
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
};

const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const WRITER: u128 = 0x3dcb487447fbd8a54805fe5e3137f1cd;
const WRITER_EX: u128 = 0x251b141706b71487496a5bc1588d72ab;
const CALLBACK_KEY: u128 = 0x5443da2d1d5e2e8246f47b0b48cb183e;
const CALLBACK_IID: u128 = 0x582c970aed2958a441b933d2666f76de;
const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
const INVALID_STREAM: i32 = 0xc00d36b3u32 as i32;
const INVALID_TYPE: i32 = 0xc00d36b4u32 as i32;
const NO_CLOCK: i32 = 0xc00d36d7u32 as i32;
const NO_ATTRIBUTE: i32 = 0xc00d36e6u32 as i32;
const NOT_INITIALIZED: i32 = 0xc00d36b6u32 as i32;
const NO_TRANSFORM: i32 = 0xc00d36bfu32 as i32;
const NO_INTERFACE: i32 = 0x80004002u32 as i32;
const FINALIZABLE: u128 = 0xd74aaa577f6a419542ce9a50eaecb74a;
const ASYNC_CALLBACK: u128 = 0x7e4315ff7cab6a8d4f2a2354a27003cf;
const UNSUPPORTED: i32 = 0x80004001u32 as i32;
const MARKER_END: u32 = 1;
const MARKER_TICK: u32 = 2;
const ALL_STREAMS: u32 = 0xfffffffe;
const MEDIA_SINK: u32 = u32::MAX;
const RATELESS: u32 = 4;
const MAX_STREAMS: usize = 4096;

#[repr(C)]
struct Writer {
    table: &'static [usize; 15],
    refs: AtomicU32,
    sink: Option<Unknown>,
    callback: Option<Unknown>,
    jobs: Mutex<CallbackJobs>,
    state: Mutex<State>,
}

struct State {
    file: Option<wave_writer::FileWriter>,
    phase: Phase,
    streams: Vec<Stream>,
    next_id: u32,
    clock: Option<Unknown>,
    owns_clock: bool,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Initial,
    Writing,
    Finalizing,
    Finalized,
}

#[derive(Default)]
struct CallbackJobs {
    queue: VecDeque<Job>,
    running: bool,
}

enum Job {
    Marker(u32, usize),
    Finalize,
}

struct Stream {
    interfaces: Option<(Unknown, Unknown)>,
    has_type: bool,
    stats: Statistics,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Statistics {
    size: u32,
    received_time: i64,
    encoded_time: i64,
    processed_time: i64,
    tick_time: i64,
    request_time: i64,
    received: u64,
    encoded: u64,
    processed: u64,
    ticks: u64,
    queued_bytes: u32,
    processed_bytes: u64,
    outstanding_requests: u32,
    average_received: u32,
    average_encoded: u32,
    average_processed: u32,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            size: std::mem::size_of::<Self>() as u32,
            received_time: 0,
            encoded_time: 0,
            processed_time: 0,
            tick_time: 0,
            request_time: 0,
            received: 0,
            encoded: 0,
            processed: 0,
            ticks: 0,
            queued_bytes: 0,
            processed_bytes: 0,
            outstanding_requests: 0,
            average_received: 0,
            average_encoded: 0,
            average_processed: 0,
        }
    }
}

fn table() -> &'static [usize; 15] {
    static TABLE: OnceLock<[usize; 15]> = OnceLock::new();
    macro_rules! slots {
        ($($method:ident),+ $(,)?) => { [$($method as *const () as usize),+] };
    }
    TABLE.get_or_init(|| {
        slots!(
            query,
            retain,
            release,
            add_stream,
            set_input,
            begin,
            write,
            tick,
            mark,
            end_segment,
            flush,
            finalize,
            service,
            statistics,
            transform,
        )
    })
}

pub(super) fn argument<T>(ptr: *const T) -> usize {
    ptr as usize
}

pub(super) unsafe fn call(object: usize, slot: usize, a: usize, b: usize, c: usize) -> i32 {
    let table = unsafe { *(object as *const *const usize) };
    unsafe { crate::user32::call_guest_win64(table.add(slot).read(), object, a, b, c) as i32 }
}

pub(super) fn status(hr: i32) -> Result<(), i32> {
    if hr < 0 {
        Err(hr)
    } else {
        Ok(())
    }
}

fn returned(hr: i32, pointer: usize) -> Result<Unknown, i32> {
    status(hr)?;
    if pointer == 0 {
        Err(POINTER)
    } else {
        Ok(Unknown(pointer))
    }
}

impl Writer {
    // A guest sink can reenter the writer from a synchronous COM call.
    fn state(&self) -> Result<MutexGuard<'_, State>, i32> {
        self.state.try_lock().map_err(|_| INVALID_REQUEST)
    }
}

impl State {
    fn writing(&mut self, index: u32) -> Result<&mut Stream, i32> {
        if self.phase != Phase::Writing {
            return Err(INVALID_REQUEST);
        }
        self.streams.get_mut(index as usize).ok_or(INVALID_STREAM)
    }
}

impl Stream {
    fn new(object: Unknown) -> Result<(Self, u32), i32> {
        let (mut id, mut handler, mut media_type) = (0u32, 0, 0);
        status(unsafe { call(object.0, 8, argument(&mut id), 0, 0) })?;
        let handler = returned(
            unsafe { call(object.0, 9, argument(&mut handler), 0, 0) },
            handler,
        )?;
        let has_type = match returned(
            unsafe { call(handler.0, 7, argument(&mut media_type), 0, 0) },
            media_type,
        ) {
            Ok(_) => true,
            Err(_) => false,
        };
        Ok((
            Self {
                interfaces: Some((object, handler)),
                has_type,
                stats: Statistics::default(),
            },
            id,
        ))
    }
}

unsafe fn writer_callback(attributes: usize) -> Result<Option<Unknown>, i32> {
    if attributes != 0 {
        let mut callback = 0;
        let hr = unsafe {
            call(
                attributes,
                17,
                argument(&CALLBACK_KEY),
                argument(&CALLBACK_IID),
                argument(&mut callback),
            )
        };
        if hr >= 0 && callback != 0 {
            return Ok(Some(Unknown(callback)));
        }
        if hr < 0 && hr != NO_ATTRIBUTE {
            return Err(hr);
        }
    }
    Ok(None)
}

unsafe fn create(sink: usize, attributes: usize) -> Result<Writer, i32> {
    let sink = unsafe { Unknown::retain(sink) }.ok_or(INVALID)?;
    let callback = unsafe { writer_callback(attributes) }?;
    let mut count = 0u32;
    status(unsafe { call(sink.0, 6, argument(&mut count), 0, 0) })?;
    if count as usize > MAX_STREAMS {
        return Err(INVALID);
    }
    let mut streams = Vec::with_capacity(count as usize);
    let mut next_id = 1u32;
    for index in 0..count {
        let mut pointer = 0;
        let sink_stream = returned(
            unsafe { call(sink.0, 7, index as usize, argument(&mut pointer), 0) },
            pointer,
        )?;
        let (stream, id) = Stream::new(sink_stream)?;
        streams.push(stream);
        next_id = next_id.max(id.saturating_add(1));
    }
    Ok(Writer {
        table: table(),
        refs: AtomicU32::new(1),
        sink: Some(sink),
        callback,
        jobs: Mutex::new(CallbackJobs::default()),
        state: Mutex::new(State {
            file: None,
            phase: Phase::Initial,
            streams,
            next_id,
            clock: None,
            owns_clock: false,
        }),
    })
}

pub unsafe extern "win64" fn MFCreateSinkWriterFromMediaSink(
    sink: usize,
    attributes: usize,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    write_output(out, 0);
    match unsafe { create(sink, attributes) } {
        Ok(writer) => write_output(out, Box::into_raw(Box::new(writer)) as usize),
        Err(hr) => hr,
    }
}

pub unsafe extern "win64" fn MFCreateSinkWriterFromURL(
    url: *const u16,
    byte_stream: usize,
    attributes: usize,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    write_output(out, 0);
    let create = || {
        let callback = unsafe { writer_callback(attributes) }?;
        let url = unsafe { mead_rt::wide_to_string(url) };
        let file = wave_writer::FileWriter::new(url, byte_stream, attributes)?;
        Ok(Writer {
            table: table(),
            refs: AtomicU32::new(1),
            sink: None,
            callback,
            jobs: Mutex::new(CallbackJobs::default()),
            state: Mutex::new(State {
                file: Some(file),
                phase: Phase::Initial,
                streams: Vec::new(),
                next_id: 0,
                clock: None,
                owns_clock: false,
            }),
        })
    };
    match create() {
        Ok(writer) => write_output(out, Box::into_raw(Box::new(writer)) as usize),
        Err(hr) => hr,
    }
}

unsafe extern "win64" fn query(writer: &Writer, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        WRITER | WRITER_EX | IUNKNOWN
    ) {
        return NO_INTERFACE;
    }
    retain(writer);
    write_output(out, argument(writer))
}

extern "win64" fn retain(writer: &Writer) -> u32 {
    writer.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(writer: *mut Writer) -> u32 {
    let count = unsafe { (*writer).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(writer) });
    }
    count
}

unsafe extern "win64" fn add_stream(writer: &Writer, media: usize, out: *mut u32) -> i32 {
    if media == 0 {
        return INVALID;
    }
    if out.is_null() {
        return POINTER;
    }
    write_output(out, u32::MAX);
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if state.phase != Phase::Initial || state.streams.len() >= MAX_STREAMS {
        return INVALID_REQUEST;
    }
    let index = state.streams.len();
    if let Some(file) = &mut state.file {
        if let Err(hr) = file.add(index, media) {
            return hr;
        }
        state.streams.push(Stream {
            interfaces: None,
            has_type: false,
            stats: Statistics::default(),
        });
        return write_output(out, index as u32);
    }
    let sink = writer.sink.as_ref().unwrap();
    let id = state.next_id;
    let mut pointer = 0;
    let hr = unsafe { call(sink.0, 4, id as usize, media, argument(&mut pointer)) };
    if hr < 0 {
        return hr;
    }
    let stream = match returned(hr, pointer).and_then(Stream::new) {
        Ok((stream, _)) => stream,
        Err(hr) => {
            unsafe { call(sink.0, 5, id as usize, 0, 0) };
            return hr;
        }
    };
    state.next_id = id.saturating_add(1);
    let index = state.streams.len() as u32;
    state.streams.push(stream);
    write_output(out, index)
}

unsafe extern "win64" fn set_input(writer: &Writer, index: u32, media: usize, _: usize) -> i32 {
    if media == 0 {
        return INVALID;
    }
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if state.phase != Phase::Initial {
        return INVALID_REQUEST;
    }
    if state.file.is_some() {
        if index as usize >= state.streams.len() {
            return INVALID_STREAM;
        }
        if let Err(hr) = state.file.as_mut().unwrap().accept(index as usize, media) {
            return hr;
        }
        state.streams[index as usize].has_type = true;
        return 0;
    }
    let Some(stream) = state.streams.get_mut(index as usize) else {
        return INVALID_STREAM;
    };
    let (_, handler) = stream.interfaces.as_ref().unwrap();
    if stream.has_type {
        let mut current = 0;
        let hr = unsafe { call(handler.0, 7, argument(&mut current), 0, 0) };
        let current = match returned(hr, current) {
            Ok(value) => value,
            Err(hr) => return hr,
        };
        let mut flags = 0u32;
        let hr = unsafe { call(current.0, 35, media, argument(&mut flags), 0) };
        if hr < 0 {
            return hr;
        }
        return if hr == 0 || flags & 7 == 7 {
            0
        } else {
            INVALID_TYPE
        };
    }
    let hr = unsafe { call(handler.0, 6, media, 0, 0) };
    if hr >= 0 {
        stream.has_type = true;
    }
    hr
}

fn make_clock() -> Result<Unknown, i32> {
    let (mut clock, mut source) = (0, 0);
    let clock = returned(unsafe { MFCreatePresentationClock(&mut clock) }, clock)?;
    let source = returned(unsafe { MFCreateSystemTimeSource(&mut source) }, source)?;
    status(unsafe { call(clock.0, 8, source.0, 0, 0) })?;
    Ok(clock)
}

fn prepare(writer: &Writer, state: &mut State) -> Result<(), i32> {
    if state.phase != Phase::Initial || state.streams.is_empty() {
        return Err(INVALID_REQUEST);
    }
    for stream in &mut state.streams {
        if !stream.has_type {
            return Err(NOT_INITIALIZED);
        }
    }
    if let Some(file) = &mut state.file {
        return file.begin();
    }
    let sink = writer.sink.as_ref().unwrap();
    let mut characteristics = 0u32;
    status(unsafe { call(sink.0, 3, argument(&mut characteristics), 0, 0) })?;
    if characteristics & RATELESS != 0 {
        return Ok(());
    }
    let mut pointer = 0;
    let hr = unsafe { call(sink.0, 10, argument(&mut pointer), 0, 0) };
    if hr != NO_CLOCK {
        state.clock = Some(returned(hr, pointer)?);
        return Ok(()); // A caller-provided clock remains under the caller's control.
    }
    let clock = make_clock()?;
    status(unsafe { call(sink.0, 9, clock.0, 0, 0) })?;
    let hr = unsafe { call(clock.0, 13, 0, 0, 0) };
    if hr < 0 {
        unsafe { call(sink.0, 9, 0, 0, 0) };
        return Err(hr);
    }
    state.clock = Some(clock);
    state.owns_clock = true;
    Ok(())
}

extern "win64" fn begin(writer: &Writer) -> i32 {
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if let Err(hr) = prepare(writer, &mut state) {
        return hr;
    }
    state.phase = Phase::Writing;
    0
}

unsafe extern "win64" fn write(writer: &Writer, index: u32, sample: usize) -> i32 {
    if sample == 0 {
        return POINTER;
    }
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if let Err(hr) = state.writing(index) {
        return hr;
    }
    let (mut time, mut length) = (0i64, 0u32);
    unsafe { call(sample, 35, argument(&mut time), 0, 0) };
    let hr = unsafe { call(sample, 45, argument(&mut length), 0, 0) };
    if hr < 0 {
        return hr;
    }
    let index = index as usize;
    state.streams[index].stats.received = state.streams[index].stats.received.saturating_add(1);
    state.streams[index].stats.received_time = time;
    let hr = if let Some(file) = &mut state.file {
        file.sample(index, sample).err().unwrap_or(0)
    } else {
        let (object, _) = state.streams[index].interfaces.as_ref().unwrap();
        unsafe { call(object.0, 10, sample, 0, 0) }
    };
    let stream = &mut state.streams[index];
    if hr >= 0 {
        stream.stats.processed = stream.stats.processed.saturating_add(1);
        stream.stats.processed_time = time;
        stream.stats.processed_bytes = stream
            .stats
            .processed_bytes
            .saturating_add(u64::from(length));
    }
    hr
}

fn marker(
    writer: &Writer,
    index: u32,
    kind: u32,
    value: *const Variant,
    context: *const Variant,
) -> i32 {
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    let stream = match state.writing(index) {
        Ok(stream) => stream,
        Err(hr) => return hr,
    };
    let hr = stream.interfaces.as_ref().map_or(0, |(object, _)| unsafe {
        call(
            object.0,
            11,
            kind as usize,
            argument(value),
            argument(context),
        )
    });
    if hr >= 0 && kind == MARKER_TICK && !value.is_null() {
        stream.stats.tick_time = unsafe { (*value).low } as i64;
        stream.stats.ticks = stream.stats.ticks.saturating_add(1);
    }
    if hr >= 0 && kind == 0 && !context.is_null() && writer.callback.is_some() {
        return queue_callback(
            writer,
            Job::Marker(index, unsafe { (*context).low } as usize),
        );
    }
    hr
}

fn variant(number: u64, kind: u16) -> Variant {
    Variant {
        kind,
        reserved: [0; 3],
        low: number,
        high: 0,
    }
}

extern "win64" fn tick(writer: &Writer, index: u32, time: i64) -> i32 {
    marker(
        writer,
        index,
        MARKER_TICK,
        &variant(time as u64, 20),
        ptr::null(),
    )
}

extern "win64" fn mark(writer: &Writer, index: u32, context: usize) -> i32 {
    marker(writer, index, 0, ptr::null(), &variant(context as u64, 21))
}

extern "win64" fn end_segment(writer: &Writer, index: u32) -> i32 {
    marker(writer, index, MARKER_END, ptr::null(), ptr::null())
}

extern "win64" fn flush(writer: &Writer, index: u32) -> i32 {
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if state.phase != Phase::Writing {
        return INVALID_REQUEST;
    }
    if state.file.is_some() {
        if index != ALL_STREAMS && index as usize >= state.streams.len() {
            return INVALID_STREAM;
        }
        return state.file.as_mut().unwrap().flush().err().unwrap_or(0);
    }
    let streams: &mut [Stream] = if index == ALL_STREAMS {
        &mut state.streams
    } else {
        match state.writing(index) {
            Ok(stream) => std::slice::from_mut(stream),
            Err(hr) => return hr,
        }
    };
    let mut result = 0;
    for stream in streams {
        let (object, _) = stream.interfaces.as_ref().unwrap();
        let hr = unsafe { call(object.0, 12, 0, 0, 0) };
        if result >= 0 && hr < 0 {
            result = hr;
        }
    }
    result
}

fn detach_clock(sink: &Unknown, state: &mut State) -> i32 {
    if !state.owns_clock {
        return 0;
    }
    if let Some(clock) = state.clock.take() {
        let paused = unsafe { call(clock.0, 14, 0, 0, 0) };
        let detached = unsafe { call(sink.0, 9, 0, 0, 0) };
        state.owns_clock = false;
        if paused < 0 {
            return paused;
        }
        return detached;
    }
    0
}

#[repr(C)]
struct Finalizer {
    table: &'static [usize; 5],
    result: Mutex<Option<Unknown>>,
    ready: Condvar,
}

impl Finalizer {
    fn new() -> Arc<Self> {
        static TABLE: OnceLock<[usize; 5]> = OnceLock::new();
        Arc::new(Self {
            table: TABLE.get_or_init(|| {
                [
                    finalizer_query as *const () as usize,
                    finalizer_keep as *const () as usize,
                    finalizer_release as *const () as usize,
                    finalizer_parameters as *const () as usize,
                    finalizer_invoke as *const () as usize,
                ]
            }),
            result: Mutex::new(None),
            ready: Condvar::new(),
        })
    }
}

unsafe extern "win64" fn finalizer_query(
    this: *const Finalizer,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() || iid.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    if !matches!(unsafe { iid.read_unaligned() }, IUNKNOWN | ASYNC_CALLBACK) {
        return NO_INTERFACE;
    }
    unsafe { finalizer_keep(this) };
    write_output(out, this as usize)
}

unsafe extern "win64" fn finalizer_keep(this: *const Finalizer) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn finalizer_release(this: *const Finalizer) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

extern "win64" fn finalizer_parameters(_: &Finalizer, _: *mut u32, _: *mut u32) -> i32 {
    UNSUPPORTED
}

unsafe extern "win64" fn finalizer_invoke(this: &Finalizer, pointer: usize) -> i32 {
    let Some(result) = (unsafe { Unknown::retain(pointer) }) else {
        return POINTER;
    };
    let mut current = this.result.lock().unwrap();
    if current.is_some() {
        return INVALID_REQUEST;
    }
    *current = Some(result);
    this.ready.notify_one();
    0
}

fn finish_sink(sink: &Unknown) -> i32 {
    let mut pointer = 0;
    let hr = unsafe { call(sink.0, 0, argument(&FINALIZABLE), argument(&mut pointer), 0) };
    if hr == NO_INTERFACE {
        return 0;
    }
    let sink = match returned(hr, pointer) {
        Ok(sink) => sink,
        Err(hr) => return hr,
    };
    let callback = Finalizer::new();
    let reference = Unknown(Arc::into_raw(callback.clone()) as usize);
    let hr = unsafe { call(sink.0, 12, reference.0, 0, 0) };
    if hr < 0 {
        return hr;
    }
    let result = callback
        .ready
        .wait_while(callback.result.lock().unwrap(), |result| result.is_none())
        .unwrap()
        .take()
        .unwrap();
    unsafe { call(sink.0, 13, result.0, 0, 0) }
}

extern "win64" fn finalize(writer: &Writer) -> i32 {
    let mut state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if state.phase != Phase::Writing {
        return INVALID_REQUEST;
    }
    if writer.callback.is_some() {
        state.phase = Phase::Finalizing;
        let hr = queue_callback(writer, Job::Finalize);
        if hr < 0 {
            state.phase = Phase::Writing;
        }
        return hr;
    }
    finish(writer, &mut state)
}

fn finish(writer: &Writer, state: &mut State) -> i32 {
    state.phase = Phase::Finalized;
    if let Some(file) = &mut state.file {
        return file.finish().err().unwrap_or(0);
    }
    let sink = writer.sink.as_ref().unwrap();
    let mut result = 0;
    for stream in &state.streams {
        let (object, _) = stream.interfaces.as_ref().unwrap();
        let hr = unsafe { call(object.0, 11, MARKER_END as usize, 0, 0) };
        if result >= 0 && hr < 0 {
            result = hr;
        }
    }
    if result >= 0 {
        result = finish_sink(sink);
    }
    let clock = detach_clock(sink, state);
    if result < 0 {
        result
    } else {
        clock
    }
}

fn queue_callback(writer: &Writer, job: Job) -> i32 {
    let mut jobs = writer.jobs.lock().unwrap();
    jobs.queue.push_back(job);
    if jobs.running {
        return 0;
    }
    jobs.running = true;
    retain(writer);
    let pointer = writer as *const Writer as usize;
    let thread = unsafe {
        crate::kernel32::CreateThread(
            ptr::null(),
            0,
            callback_worker as *const () as usize,
            pointer,
            0,
            ptr::null_mut(),
        )
    };
    if thread == 0 {
        let error = (mead_rt::guest_last_error() & 0xffff).max(1);
        jobs.queue.pop_back();
        jobs.running = false;
        drop(jobs);
        drop(Unknown(pointer));
        return (0x80070000 | error) as i32;
    }
    crate::storage::CloseHandle(thread);
    0
}

unsafe extern "win64" fn callback_worker(pointer: usize) -> u32 {
    let owner = Unknown(pointer);
    let writer = unsafe { &*(owner.0 as *const Writer) };
    let callback = writer.callback.as_ref().unwrap();
    let apartment = crate::ole::CoInitializeEx(ptr::null_mut(), 0);
    loop {
        let job = {
            let mut jobs = writer.jobs.lock().unwrap();
            let Some(job) = jobs.queue.pop_front() else {
                jobs.running = false;
                break;
            };
            job
        };
        let (slot, first, second) = match job {
            Job::Marker(index, context) => (4, index as usize, context),
            Job::Finalize => {
                let mut state = writer.state.lock().unwrap();
                (3, finish(writer, &mut state) as u32 as usize, 0)
            }
        };
        unsafe { call(callback.0, slot, first, second, 0) };
    }
    drop(owner);
    if apartment >= 0 {
        crate::ole::CoUninitialize();
    }
    0
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Some(sink) = &self.sink {
            detach_clock(sink, self.state.get_mut().unwrap());
        }
    }
}

unsafe extern "win64" fn service(
    writer: &Writer,
    index: u32,
    service: *const u128,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    if service.is_null() || iid.is_null() {
        return POINTER;
    }
    let stream;
    let object = if index == MEDIA_SINK {
        let Some(sink) = &writer.sink else {
            return 0xc00d36bau32 as i32;
        };
        sink.0
    } else {
        let state = match writer.state() {
            Ok(state) => state,
            Err(hr) => return hr,
        };
        let Some(entry) = state.streams.get(index as usize) else {
            return INVALID_STREAM;
        };
        let Some((object, _)) = &entry.interfaces else {
            return 0xc00d36bau32 as i32;
        };
        stream = Unknown(unsafe { object.copy_pointer() });
        stream.0
    };
    if unsafe { service.read_unaligned() } == 0 {
        unsafe { call(object, 0, argument(iid), argument(out), 0) }
    } else {
        unsafe { crate::ole::MFGetService(object, service, iid, out) }
    }
}

unsafe extern "win64" fn statistics(writer: &Writer, index: u32, out: *mut Statistics) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    if unsafe { out.cast::<u32>().read_unaligned() } != std::mem::size_of::<Statistics>() as u32 {
        return INVALID;
    }
    let state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if index == MEDIA_SINK {
        let mut total = Statistics::default();
        for stream in &state.streams {
            let stats = stream.stats;
            total.received_time = total.received_time.max(stats.received_time);
            total.processed_time = total.processed_time.max(stats.processed_time);
            total.tick_time = total.tick_time.max(stats.tick_time);
            total.received = total.received.saturating_add(stats.received);
            total.processed = total.processed.saturating_add(stats.processed);
            total.ticks = total.ticks.saturating_add(stats.ticks);
            total.processed_bytes = total.processed_bytes.saturating_add(stats.processed_bytes);
        }
        return write_output(out, total);
    }
    match state.streams.get(index as usize) {
        Some(stream) => write_output(out, stream.stats),
        None => INVALID_STREAM,
    }
}

extern "win64" fn transform(
    writer: &Writer,
    index: u32,
    _: u32,
    _: *mut u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let state = match writer.state() {
        Ok(state) => state,
        Err(hr) => return hr,
    };
    if index as usize >= state.streams.len() {
        INVALID_STREAM
    } else {
        NO_TRANSFORM
    }
}
