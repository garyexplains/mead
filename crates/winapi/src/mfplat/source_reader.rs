//! Media Foundation source reader for synchronous and asynchronous native-format reads.

use super::{INVALID, POINTER, Unknown, media_type::Variant, topology_node::write_output};
use std::collections::VecDeque;
use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicU32, Ordering},
};

const READER: u128 = 0x93796b40cbbd15894e4fc80970ae66f2;
const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const MEDIA_SOURCE: u128 = 0x668ac792b4a66b9c40c8aec7279a808d;
const AUDIO: u128 = 0x719b3800aa0000800010000064756161;
const VIDEO: u128 = 0x719b3800aa0000800010000073646976;
const CALLBACK_IID: u128 = 0x67489469892cc2844d82fa1ddeec8d99;
const ASYNC_CALLBACK: u128 = 0x65c9644464cd07b54c35bb431e3dbeac;
const DISCONNECT: u128 = 0x56fec704302d2ea2456d219e56b67165;
const CHARACTERISTICS: u128 = 0x80a8bcf8115d71994a9bc5d76d23f5c8;
const INVALID_STREAM: i32 = 0xc00d36b3u32 as i32;
const INVALID_TYPE: i32 = 0xc00d36b4u32 as i32;
const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
const UNSUPPORTED: i32 = 0x80004001u32 as i32;
const NO_INTERFACE: i32 = 0x80004002u32 as i32;
const NOT_FOUND: i32 = 0xc00d36e6u32 as i32;
const CURRENT: u32 = u32::MAX;
const ANY: u32 = 0xfffffffe;
const FIRST_AUDIO: u32 = 0xfffffffd;
const FIRST_VIDEO: u32 = 0xfffffffc;
const END_OF_STREAM: u32 = 2;
const TICK: u32 = 0x100;

#[repr(C)]
struct Reader {
    table: &'static Table,
    refs: AtomicU32,
    source: Unknown,
    disconnect: bool,
    callback: Option<Unknown>,
    stream_kinds: Vec<u128>,
    jobs: Mutex<Jobs>,
    state: Mutex<State>,
}

#[derive(Default)]
struct Jobs {
    queue: VecDeque<Job>,
    active: Option<ActiveRead>,
    running: bool,
}

enum Job {
    Read { index: u32, flags: u32 },
    Flush(u32),
}

struct ActiveRead {
    cancelled: Vec<u32>,
}

struct State {
    presentation: Unknown,
    streams: Vec<ReaderStream>,
    started: bool,
}

struct ReaderStream {
    id: u32,
    handler: Unknown,
    descriptor: Unknown,
    stream: Option<Unknown>,
    selected: bool,
    ended: bool,
    major: u128,
}

#[repr(C)]
struct Table {
    query: unsafe extern "win64" fn(&Reader, *const u128, *mut usize) -> i32,
    retain: extern "win64" fn(&Reader) -> u32,
    release: unsafe extern "win64" fn(*mut Reader) -> u32,
    selection: unsafe extern "win64" fn(&Reader, u32, *mut i32) -> i32,
    select: unsafe extern "win64" fn(&Reader, u32, i32) -> i32,
    native: unsafe extern "win64" fn(&Reader, u32, u32, *mut usize) -> i32,
    current: unsafe extern "win64" fn(&Reader, u32, *mut usize) -> i32,
    set_current: unsafe extern "win64" fn(&Reader, u32, *const u32, usize) -> i32,
    seek: unsafe extern "win64" fn(&Reader, *const u128, *const Variant) -> i32,
    read: unsafe extern "win64" fn(
        &Reader,
        u32,
        u32,
        *mut u32,
        *mut u32,
        *mut i64,
        *mut usize,
    ) -> i32,
    flush: extern "win64" fn(&Reader, u32) -> i32,
    service: unsafe extern "win64" fn(&Reader, u32, *const u128, *const u128, *mut usize) -> i32,
    attribute: unsafe extern "win64" fn(&Reader, u32, *const u128, *mut Variant) -> i32,
}

static TABLE: Table = Table {
    query,
    retain,
    release,
    selection,
    select,
    native,
    current,
    set_current,
    seek,
    read,
    flush,
    service,
    attribute,
};

unsafe fn call(object: usize, index: usize, a: usize, b: usize, c: usize) -> i32 {
    let table = unsafe { *(object as *const *const usize) };
    unsafe { crate::user32::call_guest_win64(table.add(index).read(), object, a, b, c) as i32 }
}

fn argument<T>(pointer: *const T) -> usize {
    pointer as usize
}

fn result(status: i32, pointer: usize) -> Result<Unknown, i32> {
    if status < 0 {
        Err(status)
    } else if pointer == 0 {
        Err(POINTER)
    } else {
        Ok(Unknown(pointer))
    }
}

unsafe fn get_interface(object: usize, slot: usize, iid: &u128) -> Result<Unknown, i32> {
    let mut pointer = 0;
    let status = unsafe { call(object, slot, argument(iid), argument(&mut pointer), 0) };
    result(status, pointer)
}

unsafe fn streams(presentation: &Unknown) -> Result<Vec<ReaderStream>, i32> {
    let mut count = 0u32;
    let status = unsafe { call(presentation.0, 33, argument(&mut count), 0, 0) };
    if status < 0 {
        return Err(status);
    }
    if count == 0 || count > 4096 {
        return Err(INVALID_STREAM);
    }
    let mut streams = Vec::with_capacity(count as usize);
    for index in 0..count {
        let (mut descriptor, mut selected) = (0, 0i32);
        let status = unsafe {
            call(
                presentation.0,
                34,
                index as usize,
                argument(&mut selected),
                argument(&mut descriptor),
            )
        };
        let descriptor = result(status, descriptor)?;
        let mut id = 0u32;
        let status = unsafe { call(descriptor.0, 33, argument(&mut id), 0, 0) };
        if status < 0 {
            return Err(status);
        }
        let mut handler = 0;
        let status = unsafe { call(descriptor.0, 34, argument(&mut handler), 0, 0) };
        let handler = result(status, handler)?;
        let mut major = 0u128;
        unsafe { call(handler.0, 8, argument(&mut major), 0, 0) };
        streams.push(ReaderStream {
            id,
            handler,
            descriptor,
            stream: None,
            selected: selected != 0,
            ended: false,
            major,
        });
    }
    Ok(streams)
}

pub unsafe extern "win64" fn MFCreateSourceReaderFromMediaSource(
    source: usize,
    attributes: usize,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if source == 0 {
        return POINTER;
    }
    let create = || -> Result<Reader, i32> {
        let mut disconnect = 0u32;
        let mut callback = None;
        if attributes != 0 {
            let mut pointer = 0;
            let status = unsafe {
                call(
                    attributes,
                    17,
                    argument(&ASYNC_CALLBACK),
                    argument(&CALLBACK_IID),
                    argument(&mut pointer),
                )
            };
            if status >= 0 && pointer != 0 {
                callback = Some(Unknown(pointer));
            } else if status < 0 && status != NOT_FOUND {
                return Err(status);
            }
            unsafe {
                call(
                    attributes,
                    7,
                    argument(&DISCONNECT),
                    argument(&mut disconnect),
                    0,
                )
            };
        }
        let source = unsafe { get_interface(source, 0, &MEDIA_SOURCE) }?;
        let mut presentation = 0;
        let status = unsafe { call(source.0, 8, argument(&mut presentation), 0, 0) };
        let presentation = result(status, presentation)?;
        let streams = unsafe { streams(&presentation) }?;
        Ok(Reader {
            table: &TABLE,
            refs: AtomicU32::new(1),
            source,
            disconnect: disconnect != 0,
            callback,
            stream_kinds: streams.iter().map(|stream| stream.major).collect(),
            jobs: Mutex::new(Jobs::default()),
            state: Mutex::new(State {
                presentation,
                streams,
                started: false,
            }),
        })
    };
    match create() {
        Ok(reader) => write_output(output, Box::into_raw(Box::new(reader)) as usize),
        Err(status) => status,
    }
}

impl Reader {
    fn async_index(&self, index: u32) -> Result<u32, i32> {
        match index {
            ANY => Ok(index),
            FIRST_AUDIO | FIRST_VIDEO => self
                .stream_kinds
                .iter()
                .position(|&kind| kind == if index == FIRST_AUDIO { AUDIO } else { VIDEO })
                .map(|position| position as u32)
                .ok_or(INVALID_STREAM),
            index if (index as usize) < self.stream_kinds.len() => Ok(index),
            _ => Err(INVALID_STREAM),
        }
    }

    fn submit(&self, job: Job) -> i32 {
        let mut jobs = self.jobs.lock().unwrap();
        if jobs.queue.len() >= 128 {
            return 0xc00d36b5u32 as i32; // MF_E_NOTACCEPTING
        }
        if let Job::Flush(index) = job {
            jobs.queue.retain(|job| !matches!(job, Job::Read { index: pending, .. } if index == ANY || index == *pending));
            if let Some(active) = &mut jobs.active {
                if !active.cancelled.contains(&index) {
                    active.cancelled.push(index);
                }
            }
        }
        jobs.queue.push_back(job);
        if jobs.running {
            return 0;
        }
        jobs.running = true;
        let pointer = self as *const Reader as usize;
        retain(self);
        let thread = unsafe {
            crate::kernel32::CreateThread(
                std::ptr::null(),
                0,
                worker as *const () as usize,
                pointer,
                0,
                std::ptr::null_mut(),
            )
        };
        if thread == 0 {
            let error = (mead_rt::guest_last_error() & 0xffff).max(1);
            jobs.running = false;
            jobs.queue.pop_back();
            drop(jobs);
            drop(Unknown(pointer));
            return (0x80070000 | error) as i32;
        }
        crate::storage::CloseHandle(thread);
        0
    }

    fn state(&self) -> Result<MutexGuard<'_, State>, i32> {
        self.state.try_lock().map_err(|_| INVALID_REQUEST)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if !self.disconnect {
            unsafe { call(self.source.0, 12, 0, 0, 0) };
        } else if self.state.get_mut().unwrap().started {
            unsafe { call(self.source.0, 10, 0, 0, 0) };
        }
    }
}

impl State {
    fn index(&self, index: u32) -> Result<usize, i32> {
        match index {
            FIRST_AUDIO | FIRST_VIDEO => self
                .streams
                .iter()
                .position(|stream| stream.major == if index == FIRST_AUDIO { AUDIO } else { VIDEO })
                .ok_or(INVALID_STREAM),
            index if (index as usize) < self.streams.len() => Ok(index as usize),
            _ => Err(INVALID_STREAM),
        }
    }

    fn sample_index(&self, index: u32) -> Result<usize, i32> {
        if index == ANY {
            self.streams
                .iter()
                .position(|stream| stream.selected && !stream.ended)
                .or_else(|| self.streams.iter().position(|stream| stream.selected))
                .ok_or(INVALID_REQUEST)
        } else {
            let index = self.index(index)?;
            self.streams[index]
                .selected
                .then_some(index)
                .ok_or(INVALID_REQUEST)
        }
    }
}

unsafe extern "win64" fn query(reader: &Reader, iid: *const u128, output: *mut usize) -> i32 {
    if iid.is_null() || output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if !matches!(unsafe { iid.read_unaligned() }, READER | IUNKNOWN) {
        return NO_INTERFACE;
    }
    retain(reader);
    write_output(output, reader as *const Reader as usize)
}
extern "win64" fn retain(reader: &Reader) -> u32 {
    reader.refs.fetch_add(1, Ordering::Relaxed) + 1
}
unsafe extern "win64" fn release(reader: *mut Reader) -> u32 {
    let count = unsafe { (*reader).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(reader) });
    }
    count
}

unsafe extern "win64" fn selection(reader: &Reader, index: u32, output: *mut i32) -> i32 {
    let get = || -> Result<i32, i32> {
        let state = reader.state()?;
        Ok(i32::from(state.streams[state.index(index)?].selected))
    };
    match get() {
        Ok(selected) => write_output(output, selected),
        Err(status) => status,
    }
}

unsafe extern "win64" fn select(reader: &Reader, index: u32, selected: i32) -> i32 {
    let select = || -> Result<(), i32> {
        let mut state = reader.state()?;
        let indices = if index == ANY {
            0..state.streams.len()
        } else {
            let index = state.index(index)?;
            index..index + 1
        };
        if state.started
            && indices
                .clone()
                .any(|index| state.streams[index].selected != (selected != 0))
        {
            return Err(INVALID_REQUEST);
        }
        for index in indices {
            let status = unsafe {
                call(
                    state.presentation.0,
                    if selected != 0 { 35 } else { 36 },
                    index,
                    0,
                    0,
                )
            };
            if status < 0 {
                return Err(status);
            }
            state.streams[index].selected = selected != 0;
        }
        Ok(())
    };
    select().err().unwrap_or(0)
}

unsafe fn type_for(handler: usize, index: u32) -> Result<Unknown, i32> {
    let mut object = 0;
    let status = unsafe {
        if index == CURRENT {
            call(handler, 7, argument(&mut object), 0, 0)
        } else {
            call(handler, 5, index as usize, argument(&mut object), 0)
        }
    };
    result(status, object)
}

unsafe extern "win64" fn native(
    reader: &Reader,
    index: u32,
    format: u32,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let get = || -> Result<Unknown, i32> {
        let state = reader.state()?;
        let handler = state.streams[state.index(index)?].handler.0;
        let result = unsafe { type_for(handler, format) };
        if format == CURRENT {
            result.or_else(|_| unsafe { type_for(handler, 0) })
        } else {
            result
        }
    };
    match get() {
        Ok(format) => write_output(output, unsafe { format.copy_pointer() }),
        Err(status) => status,
    }
}

unsafe extern "win64" fn current(reader: &Reader, index: u32, output: *mut usize) -> i32 {
    unsafe { native(reader, index, CURRENT, output) }
}

unsafe extern "win64" fn set_current(
    reader: &Reader,
    index: u32,
    reserved: *const u32,
    media: usize,
) -> i32 {
    if !reserved.is_null() {
        return INVALID;
    }
    if media == 0 {
        return POINTER;
    }
    let set = || -> Result<(), i32> {
        let state = reader.state()?;
        if state.started {
            return Err(INVALID_REQUEST);
        }
        let handler = state.streams[state.index(index)?].handler.0;
        let mut count = 0u32;
        let status = unsafe { call(handler, 4, argument(&mut count), 0, 0) };
        if status < 0 {
            return Err(status);
        }
        for index in 0..count {
            let native = unsafe { type_for(handler, index) }?;
            let mut match_flags = 0u32;
            let status = unsafe { call(native.0, 35, media, argument(&mut match_flags), 0) };
            if status == 0 || (status >= 0 && match_flags & 3 == 3) {
                let status = unsafe { call(handler, 6, native.0, 0, 0) };
                return if status < 0 { Err(status) } else { Ok(()) };
            }
        }
        Err(INVALID_TYPE)
    };
    set().err().unwrap_or(0)
}

unsafe extern "win64" fn seek(_: &Reader, _: *const u128, _: *const Variant) -> i32 {
    UNSUPPORTED
}

fn media_event(generator: usize) -> Result<(u32, i32, Unknown), i32> {
    let mut event = 0;
    let status = unsafe { call(generator, 3, 0, argument(&mut event), 0) };
    let event = result(status, event)?;
    let (mut kind, mut status) = (0u32, 0i32);
    let code = unsafe { call(event.0, 33, argument(&mut kind), 0, 0) };
    if code < 0 {
        return Err(code);
    }
    let code = unsafe { call(event.0, 35, argument(&mut status), 0, 0) };
    if code < 0 {
        return Err(code);
    }
    Ok((kind, status, event))
}

fn event_value(event: &Unknown) -> Result<Variant, i32> {
    let mut value = Variant {
        kind: 0,
        reserved: [0; 3],
        low: 0,
        high: 0,
    };
    let status = unsafe { call(event.0, 36, argument(&mut value), 0, 0) };
    if status < 0 { Err(status) } else { Ok(value) }
}

fn unknown_value(event: &Unknown) -> Result<Unknown, i32> {
    let mut value = event_value(event)?;
    if value.kind == 13 && value.low != 0 {
        Ok(Unknown(value.low as usize))
    } else {
        crate::ole::PropVariantClear((&mut value as *mut Variant).cast());
        Err(INVALID)
    }
}

fn activate_stream(reader: &Reader, state: &mut State, index: usize) -> Result<(), i32> {
    if !state.started {
        let position = Variant {
            kind: 0,
            reserved: [0; 3],
            low: 0,
            high: 0,
        };
        let status = unsafe {
            call(
                reader.source.0,
                9,
                state.presentation.0,
                0,
                argument(&position),
            )
        };
        if status < 0 {
            return Err(status);
        }
        state.started = true;
    }
    while state.streams[index].stream.is_none() {
        let (kind, status, event) = media_event(reader.source.0)?;
        if status < 0 {
            return Err(status);
        }
        match kind {
            205 | 206 => {
                let stream = unknown_value(&event)?;
                let mut descriptor = 0;
                let status = unsafe { call(stream.0, 8, argument(&mut descriptor), 0, 0) };
                let descriptor = result(status, descriptor)?;
                let mut id = 0u32;
                let status = unsafe { call(descriptor.0, 33, argument(&mut id), 0, 0) };
                if status < 0 {
                    return Err(status);
                }
                if let Some(item) = state.streams.iter_mut().find(|item| item.id == id) {
                    item.stream = Some(stream);
                }
            }
            201 => return Err(INVALID_REQUEST),
            _ => {}
        }
    }
    Ok(())
}

fn read_one(
    reader: &Reader,
    index: u32,
    flags: u32,
) -> Result<(u32, u32, i64, Option<Unknown>), i32> {
    let mut state = reader.state()?;
    let index = state.sample_index(index)?;
    if state.streams[index].ended || flags & 1 != 0 {
        return Ok((index as u32, END_OF_STREAM, 0, None));
    }
    activate_stream(reader, &mut state, index)?;
    let stream = state.streams[index].stream.as_ref().unwrap().0;
    let status = unsafe { call(stream, 9, 0, 0, 0) };
    if status < 0 {
        return Err(status);
    }
    loop {
        let (kind, status, event) = media_event(stream)?;
        if status < 0 {
            return Err(status);
        }
        match kind {
            213 => {
                let sample = unknown_value(&event)?;
                let mut timestamp = 0i64;
                let status = unsafe { call(sample.0, 35, argument(&mut timestamp), 0, 0) };
                if status < 0 {
                    timestamp = 0;
                }
                return Ok((index as u32, 0, timestamp, Some(sample)));
            }
            212 => {
                state.streams[index].ended = true;
                return Ok((index as u32, END_OF_STREAM, 0, None));
            }
            214 => {
                let mut value = event_value(&event)?;
                let timestamp = if matches!(value.kind, 20 | 21) {
                    value.low as i64
                } else {
                    0
                };
                crate::ole::PropVariantClear((&mut value as *mut Variant).cast());
                return Ok((index as u32, TICK, timestamp, None));
            }
            _ => {}
        }
    }
}

unsafe extern "win64" fn worker(pointer: usize) -> u32 {
    let owner = Unknown(pointer);
    let reader = unsafe { &*(owner.0 as *const Reader) };
    let callback = reader.callback.as_ref().unwrap();
    let apartment = crate::ole::CoInitializeEx(std::ptr::null_mut(), 0);
    loop {
        let job = {
            let mut jobs = reader.jobs.lock().unwrap();
            let Some(job) = jobs.queue.pop_front() else {
                jobs.running = false;
                break;
            };
            if matches!(job, Job::Read { .. }) {
                jobs.active = Some(ActiveRead {
                    cancelled: Vec::new(),
                });
            }
            job
        };
        match job {
            Job::Flush(index) => {
                unsafe { call(callback.0, 4, index as usize, 0, 0) };
            }
            Job::Read { index, flags } => {
                let (status, actual, flags, timestamp, sample) =
                    match read_one(reader, index, flags) {
                        Ok((actual, flags, timestamp, sample)) => {
                            (0, actual, flags, timestamp, sample)
                        }
                        Err(status) => (status, index, 1, 0, None),
                    };
                let active = reader.jobs.lock().unwrap().active.take().unwrap();
                if active.cancelled.contains(&ANY) || active.cancelled.contains(&actual) {
                    continue;
                }
                let table = unsafe { *(callback.0 as *const *const usize) };
                let invoke: unsafe extern "win64" fn(usize, i32, u32, u32, i64, usize) -> i32 =
                    unsafe { std::mem::transmute(table.add(3).read()) };
                unsafe {
                    invoke(
                        callback.0,
                        status,
                        actual,
                        flags,
                        timestamp,
                        sample.as_ref().map_or(0, |sample| sample.0),
                    );
                }
            }
        }
    }
    drop(owner);
    if apartment >= 0 {
        crate::ole::CoUninitialize();
    }
    0
}

unsafe extern "win64" fn read(
    reader: &Reader,
    index: u32,
    flags: u32,
    actual: *mut u32,
    sample_flags: *mut u32,
    timestamp: *mut i64,
    sample: *mut usize,
) -> i32 {
    if reader.callback.is_some() {
        if flags & !1 != 0
            || !actual.is_null()
            || !sample_flags.is_null()
            || !timestamp.is_null()
            || !sample.is_null()
        {
            return INVALID;
        }
        let index = match reader.async_index(index) {
            Ok(index) => index,
            Err(status) => return status,
        };
        return reader.submit(Job::Read { index, flags });
    }
    if sample_flags.is_null() || sample.is_null() {
        return POINTER;
    }
    write_output(actual, CURRENT);
    write_output(sample_flags, 0);
    write_output(timestamp, 0);
    write_output(sample, 0);
    if flags & !1 != 0 {
        return INVALID;
    }
    match read_one(reader, index, flags) {
        Ok((index, flags, time, value)) => {
            write_output(actual, index);
            write_output(sample_flags, flags);
            write_output(timestamp, time);
            write_output(
                sample,
                value
                    .as_ref()
                    .map_or(0, |value| unsafe { value.copy_pointer() }),
            )
        }
        Err(status) => {
            write_output(sample_flags, 1);
            status
        }
    }
}

extern "win64" fn flush(reader: &Reader, index: u32) -> i32 {
    if reader.callback.is_some() {
        let index = match reader.async_index(index) {
            Ok(index) => index,
            Err(status) => return status,
        };
        return reader.submit(Job::Flush(index));
    }
    match reader.state() {
        Ok(state) if index == ANY || state.index(index).is_ok() => 0,
        Ok(_) => INVALID_STREAM,
        Err(status) => status,
    }
}

unsafe extern "win64" fn service(
    reader: &Reader,
    index: u32,
    service: *const u128,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if service.is_null() || iid.is_null() || output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if unsafe { service.read_unaligned() } != 0 {
        return UNSUPPORTED;
    }
    let state = match reader.state() {
        Ok(state) => state,
        Err(status) => return status,
    };
    let object = if index == CURRENT {
        reader.source.0
    } else {
        let index = match state.index(index) {
            Ok(index) => index,
            Err(status) => return status,
        };
        let Some(stream) = &state.streams[index].stream else {
            return NOT_FOUND;
        };
        stream.0
    };
    unsafe { call(object, 0, argument(iid), argument(output), 0) }
}

unsafe extern "win64" fn attribute(
    reader: &Reader,
    index: u32,
    key: *const u128,
    output: *mut Variant,
) -> i32 {
    if key.is_null() || output.is_null() {
        return POINTER;
    }
    if index == CURRENT && unsafe { key.read_unaligned() } == CHARACTERISTICS {
        let mut flags = 0u32;
        let status = unsafe { call(reader.source.0, 7, argument(&mut flags), 0, 0) };
        if status < 0 {
            return status;
        }
        return write_output(
            output,
            Variant {
                kind: 19,
                reserved: [0; 3],
                low: u64::from(flags),
                high: 0,
            },
        );
    }
    let state = match reader.state() {
        Ok(state) => state,
        Err(status) => return status,
    };
    let descriptor = if index == CURRENT {
        state.presentation.0
    } else {
        let index = match state.index(index) {
            Ok(index) => index,
            Err(status) => return status,
        };
        state.streams[index].descriptor.0
    };
    unsafe { call(descriptor, 3, argument(key), argument(output), 0) }
}
