use std::sync::{Arc, Mutex, OnceLock};

use super::{
    media_type::{self, MediaType},
    MFCreateAlignedMemoryBuffer, INVALID, POINTER,
};

const INDEX: i32 = 0xc00d_36bfu32 as i32;
const SHORT: i32 = 0xc00d_36b1u32 as i32;
const NO_TIME: i32 = 0xc00d_36c8u32 as i32;
const NO_DURATION: i32 = 0xc00d_36c9u32 as i32;
const NO_MEMORY: i32 = 0x8007_000eu32 as i32;

#[repr(C)]
struct Sample {
    attributes: MediaType,
    state: Mutex<State>,
    desired_table: *const usize,
    tracked_table: *const usize,
}

#[derive(Default)]
struct State {
    flags: u32,
    time: Option<i64>,
    duration: Option<i64>,
    desired: Option<(i64, i64)>,
    tracker: Option<(usize, u32)>,
    buffers: Vec<Arc<MediaBuffer>>,
}

// Holds a COM reference independently of the sample state lock, so calls to
// guest buffer methods can reenter the sample.
struct MediaBuffer(usize);

impl MediaBuffer {
    unsafe fn method<T>(&self, slot: usize) -> T {
        let vtable = unsafe { (self.0 as *const *const usize).read() };
        let address = unsafe { vtable.add(slot).read() };
        unsafe { std::mem::transmute_copy(&address) }
    }

    unsafe fn add_ref(&self) {
        let add_ref: unsafe extern "win64" fn(usize) -> u32 = unsafe { self.method(1) };
        unsafe { add_ref(self.0) };
    }

    unsafe fn length(&self) -> Result<u32, i32> {
        let get: unsafe extern "win64" fn(usize, *mut u32) -> i32 = unsafe { self.method(5) };
        let mut length = 0;
        let status = unsafe { get(self.0, &mut length) };
        if status < 0 {
            Err(status)
        } else {
            Ok(length)
        }
    }

    unsafe fn lock(&self) -> Result<BufferLock<'_>, i32> {
        let lock: unsafe extern "win64" fn(usize, *mut *mut u8, *mut u32, *mut u32) -> i32 =
            unsafe { self.method(3) };
        let mut locked = BufferLock {
            buffer: self,
            data: std::ptr::null_mut(),
            capacity: 0,
            length: 0,
            locked: false,
        };
        let status = unsafe {
            lock(
                self.0,
                &mut locked.data,
                &mut locked.capacity,
                &mut locked.length,
            )
        };
        if status < 0 {
            return Err(status);
        }
        locked.locked = true;
        if locked.length > locked.capacity || (locked.capacity != 0 && locked.data.is_null()) {
            return Err(INVALID);
        }
        Ok(locked)
    }
}

impl Drop for MediaBuffer {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 = unsafe { self.method(2) };
        unsafe { release(self.0) };
    }
}

struct BufferLock<'a> {
    buffer: &'a MediaBuffer,
    data: *mut u8,
    capacity: u32,
    length: u32,
    locked: bool,
}
impl Drop for BufferLock<'_> {
    fn drop(&mut self) {
        if self.locked {
            let unlock: unsafe extern "win64" fn(usize) -> i32 = unsafe { self.buffer.method(4) };
            unsafe { unlock(self.buffer.0) };
        }
    }
}

pub(super) fn vtable() -> &'static [usize; 47] {
    static TABLE: OnceLock<[usize; 47]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 47];
        table[..33].copy_from_slice(&media_type::vtable()[..33]);
        table[0] = query as *const () as usize;
        table[2] = release as *const () as usize;
        macro_rules! slots {
            ($($method:ident),+) => { [$($method as *const () as usize),+] }
        }
        table[33..].copy_from_slice(&slots!(
            get_flags,
            set_flags,
            get_time,
            set_time,
            get_duration,
            set_duration,
            buffer_count,
            get_buffer,
            contiguous,
            add_buffer,
            remove_buffer,
            remove_all,
            total_length,
            copy_to
        ));
        table
    })
}

pub(super) fn frame_sample(
    data: &[u8],
    time: i64,
    duration: Option<i64>,
    token: usize,
) -> Result<usize, i32> {
    let mut sample = 0;
    let mut buffer = 0;
    let length = u32::try_from(data.len()).map_err(|_| super::INVALID)?;
    unsafe {
        let result = MFCreateSample(&mut sample);
        if result < 0 {
            return Err(result);
        }
        let owned_sample = super::Unknown(sample);
        let result = super::MFCreateAlignedMemoryBuffer(length, 0, &mut buffer);
        if result < 0 {
            return Err(result);
        }
        let buffer = super::Unknown(buffer);
        let object = &*(buffer.0 as *const super::Buffer);
        std::ptr::copy_nonoverlapping(data.as_ptr(), object.data, data.len());
        super::set_length(object, length);
        let sample = &*(sample as *const Sample);
        set_time(sample, time);
        if let Some(duration) = duration {
            set_duration(sample, duration);
        }
        if token != 0 {
            // MFSampleExtension_Token
            media_type::set_unknown(
                &sample.attributes,
                &0x617ac5b4de0051b54805f3288294da66,
                token,
            );
        }
        let result = add_buffer(sample, buffer.0);
        if result < 0 {
            return Err(result);
        }
        Ok(owned_sample.copy_pointer())
    }
}

pub unsafe extern "win64" fn MFCreateSample(out: *mut usize) -> i32 {
    unsafe { create_sample(out, false) }
}

unsafe fn create_sample(out: *mut usize, video: bool) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let sample = Box::new(Sample {
        attributes: MediaType::new(vtable().as_ptr()),
        state: Mutex::new(State::default()),
        desired_table: if video {
            desired_table().as_ptr()
        } else {
            std::ptr::null()
        },
        tracked_table: if video {
            tracked_table().as_ptr()
        } else {
            std::ptr::null()
        },
    });
    unsafe { out.write_unaligned(Box::into_raw(sample) as usize) };
    0
}

unsafe extern "win64" fn query(sample: &Sample, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let address = match unsafe { iid.read_unaligned() } {
        0x46000000000000c00000000000000000
        | 0xe347c2bfda4a3ca144a7c4472cd2d921
        | 0xe4584f631c5a8cae4d80b93ac40a00f2 => sample as *const Sample as usize,
        DESIRED_SAMPLE if !sample.desired_table.is_null() => {
            (&raw const sample.desired_table) as usize
        }
        TRACKED_SAMPLE if !sample.tracked_table.is_null() => {
            (&raw const sample.tracked_table) as usize
        }
        _ => return 0x8000_4002u32 as i32,
    };
    media_type::add_ref(&sample.attributes);
    unsafe { out.write_unaligned(address) };
    0
}

unsafe extern "win64" fn release(sample: *mut Sample) -> u32 {
    let (count, result) = {
        let mut state = unsafe { (*sample).state.lock().unwrap() };
        let count = unsafe { (*sample).attributes.release_ref() };
        let result = if state
            .tracker
            .is_some_and(|(_, threshold)| threshold == count)
        {
            state.tracker.take().map(|(result, _)| result)
        } else {
            None
        };
        (count, result)
    };
    if let Some(result) = result {
        unsafe {
            super::async_result::queue_callback(result as *mut u8);
            super::Unknown::call_ref_method(result, 2);
        }
    } else if count == 0 {
        drop(unsafe { Box::from_raw(sample) });
    }
    count
}

unsafe fn output<T>(out: *mut T, result: Result<T, i32>) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    match result {
        Ok(value) => {
            unsafe { out.write_unaligned(value) };
            0
        }
        Err(error) => error,
    }
}

unsafe extern "win64" fn get_flags(sample: &Sample, out: *mut u32) -> i32 {
    unsafe { output(out, Ok(sample.state.lock().unwrap().flags)) }
}

extern "win64" fn set_flags(sample: &Sample, value: u32) -> i32 {
    sample.state.lock().unwrap().flags = value;
    0
}

macro_rules! optional {
    ($get:ident, $set:ident, $field:ident, $error:ident) => {
        unsafe extern "win64" fn $get(sample: &Sample, out: *mut i64) -> i32 {
            unsafe { output(out, sample.state.lock().unwrap().$field.ok_or($error)) }
        }
        extern "win64" fn $set(sample: &Sample, value: i64) -> i32 {
            sample.state.lock().unwrap().$field = Some(value);
            0
        }
    };
}
optional!(get_time, set_time, time, NO_TIME);
optional!(get_duration, set_duration, duration, NO_DURATION);

unsafe extern "win64" fn buffer_count(sample: &Sample, out: *mut u32) -> i32 {
    unsafe { output(out, Ok(sample.state.lock().unwrap().buffers.len() as u32)) }
}

unsafe fn return_buffer(buffer: &MediaBuffer, out: *mut usize) -> i32 {
    unsafe {
        buffer.add_ref();
        output(out, Ok(buffer.0))
    }
}

unsafe extern "win64" fn get_buffer(sample: &Sample, index: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let buffer = sample
        .state
        .lock()
        .unwrap()
        .buffers
        .get(index as usize)
        .cloned();
    match buffer {
        Some(buffer) => unsafe { return_buffer(&buffer, out) },
        None => INDEX,
    }
}

unsafe extern "win64" fn add_buffer(sample: &Sample, buffer: usize) -> i32 {
    if buffer == 0 {
        return POINTER;
    }
    let buffer = MediaBuffer(buffer);
    unsafe { buffer.add_ref() };
    sample.state.lock().unwrap().buffers.push(Arc::new(buffer));
    0
}

extern "win64" fn remove_buffer(sample: &Sample, index: u32) -> i32 {
    let mut state = sample.state.lock().unwrap();
    if index as usize >= state.buffers.len() {
        return INDEX;
    }
    let buffer = state.buffers.remove(index as usize);
    drop(state);
    drop(buffer);
    0
}

extern "win64" fn remove_all(sample: &Sample) -> i32 {
    let buffers = std::mem::take(&mut sample.state.lock().unwrap().buffers);
    drop(buffers);
    0
}

unsafe extern "win64" fn total_length(sample: &Sample, out: *mut u32) -> i32 {
    let buffers = sample.state.lock().unwrap().buffers.clone();
    let total = buffers.iter().try_fold(0u32, |total, buffer| {
        total
            .checked_add(unsafe { buffer.length()? })
            .ok_or(INVALID)
    });
    unsafe { output(out, total) }
}

unsafe fn contents(buffers: &[Arc<MediaBuffer>]) -> Result<Vec<u8>, i32> {
    let mut bytes = Vec::new();
    for buffer in buffers {
        let data = unsafe { buffer.lock()? };
        if data.length > 0 {
            bytes
                .try_reserve(data.length as usize)
                .map_err(|_| NO_MEMORY)?;
            bytes.extend_from_slice(unsafe {
                std::slice::from_raw_parts(data.data, data.length as usize)
            });
        }
    }
    Ok(bytes)
}

unsafe fn write_buffer(buffer: &MediaBuffer, data: &[u8]) -> i32 {
    let locked = match unsafe { buffer.lock() } {
        Ok(locked) => locked,
        Err(error) => return error,
    };
    if data.len() > locked.capacity as usize {
        return SHORT;
    }
    if !data.is_empty() {
        unsafe {
            locked
                .data
                .copy_from_nonoverlapping(data.as_ptr(), data.len())
        };
    }
    let set: unsafe extern "win64" fn(usize, u32) -> i32 = unsafe { buffer.method(6) };
    unsafe { set(buffer.0, data.len() as u32) }
}

unsafe extern "win64" fn copy_to(sample: &Sample, buffer: usize) -> i32 {
    if buffer == 0 {
        return POINTER;
    }
    let buffers = sample.state.lock().unwrap().buffers.clone();
    let data = match unsafe { contents(&buffers) } {
        Ok(data) => data,
        Err(error) => return error,
    };
    let buffer = MediaBuffer(buffer);
    unsafe { buffer.add_ref() };
    unsafe { write_buffer(&buffer, &data) }
}

unsafe extern "win64" fn contiguous(sample: &Sample, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let buffers = sample.state.lock().unwrap().buffers.clone();
    match buffers.as_slice() {
        [] => return 0x8000_ffffu32 as i32,
        [buffer] => return unsafe { return_buffer(buffer, out) },
        _ => {}
    }
    let data = match unsafe { contents(&buffers) } {
        Ok(data) => data,
        Err(error) => return error,
    };
    let Ok(size) = u32::try_from(data.len()) else {
        return INVALID;
    };
    let mut handle = 0;
    let status = unsafe { MFCreateAlignedMemoryBuffer(size, 0, &mut handle) };
    if status < 0 {
        return status;
    }
    let buffer = Arc::new(MediaBuffer(handle));
    let status = unsafe { write_buffer(&buffer, &data) };
    if status < 0 {
        return status;
    }
    let mut state = sample.state.lock().unwrap();
    // Respect buffer-list mutations made while guest buffer calls ran.
    let unchanged = state.buffers.len() == buffers.len()
        && state
            .buffers
            .iter()
            .zip(&buffers)
            .all(|(current, old)| Arc::ptr_eq(current, old));
    let replaced = unchanged.then(|| std::mem::replace(&mut state.buffers, vec![buffer.clone()]));
    drop(state);
    drop(replaced);
    unsafe { return_buffer(&buffer, out) }
}

#[test]
fn sample_combines_buffers_and_keeps_timing_independent() {
    unsafe {
        let mut address = 0;
        assert_eq!(MFCreateSample(&mut address), 0);
        let sample = &*(address as *const Sample);
        assert_eq!(get_time(sample, &mut 0), NO_TIME);
        assert_eq!(set_time(sample, 1234), 0);
        for bytes in [b"ab", b"cd"] {
            let mut handle = 0;
            assert_eq!(MFCreateAlignedMemoryBuffer(2, 0, &mut handle), 0);
            let buffer = MediaBuffer(handle);
            assert_eq!(write_buffer(&buffer, bytes), 0);
            assert_eq!(add_buffer(sample, handle), 0);
        }
        let mut buffer = 0;
        assert_eq!(contiguous(sample, &mut buffer), 0);
        let buffer = MediaBuffer(buffer);
        let locked = buffer.lock().unwrap();
        assert_eq!(
            std::slice::from_raw_parts(locked.data, locked.length as usize),
            b"abcd"
        );
        drop(locked);
        let mut count = 0;
        assert_eq!(buffer_count(sample, &mut count), 0);
        assert_eq!(count, 1);
        let mut time = 0;
        assert_eq!(get_time(sample, &mut time), 0);
        assert_eq!(time, 1234);
        assert_eq!(release(address as *mut Sample), 0);
    }
}

const TRACKED_SAMPLE: u128 = 0x175ed5180faea58840f70755245bf8e9;

fn tracked_table() -> &'static [usize; 4] {
    static TABLE: OnceLock<[usize; 4]> = OnceLock::new();
    TABLE.get_or_init(|| {
        [
            tracked_query as *const () as usize,
            tracked_add_ref as *const () as usize,
            tracked_release as *const () as usize,
            tracked_set_allocator as *const () as usize,
        ]
    })
}

unsafe fn tracked_sample(this: *mut u8) -> *mut Sample {
    unsafe { this.sub(std::mem::offset_of!(Sample, tracked_table)).cast() }
}

unsafe extern "win64" fn tracked_query(this: *mut u8, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { query(&*tracked_sample(this), iid, out) }
}

unsafe extern "win64" fn tracked_add_ref(this: *mut u8) -> u32 {
    unsafe { media_type::add_ref(&(*tracked_sample(this)).attributes) }
}

unsafe extern "win64" fn tracked_release(this: *mut u8) -> u32 {
    unsafe { release(tracked_sample(this)) }
}

unsafe extern "win64" fn tracked_set_allocator(
    this: *mut u8,
    callback: usize,
    state: usize,
) -> i32 {
    const NOT_ACCEPTING: i32 = 0xc00d_36b5u32 as i32;
    if callback == 0 {
        return POINTER;
    }
    let sample = unsafe { &*tracked_sample(this) };
    if sample.state.lock().unwrap().tracker.is_some() {
        return NOT_ACCEPTING;
    }
    let mut result = 0;
    let status = unsafe { super::MFCreateAsyncResult(this as usize, callback, state, &mut result) };
    if status < 0 {
        return status;
    }
    let mut sample_state = sample.state.lock().unwrap();
    if sample_state.tracker.is_some() {
        drop(sample_state);
        unsafe { super::Unknown::call_ref_method(result, 2) };
        return NOT_ACCEPTING;
    }
    let same_object = [
        sample as *const Sample as usize,
        this as usize,
        (&raw const sample.desired_table) as usize,
    ]
    .contains(&state);
    sample_state.tracker = Some((result, 1 + u32::from(same_object)));
    0
}

const DESIRED_SAMPLE: u128 = 0x541d0b82d8a3618d4260753e56c294d0;

fn desired_table() -> &'static [usize; 6] {
    static TABLE: OnceLock<[usize; 6]> = OnceLock::new();
    TABLE.get_or_init(|| {
        [
            desired_query as *const () as usize,
            desired_add_ref as *const () as usize,
            desired_release as *const () as usize,
            desired_get as *const () as usize,
            desired_set as *const () as usize,
            desired_clear as *const () as usize,
        ]
    })
}

unsafe fn desired_sample(this: *mut u8) -> *mut Sample {
    unsafe { this.sub(std::mem::offset_of!(Sample, desired_table)).cast() }
}

unsafe extern "win64" fn desired_query(this: *mut u8, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { query(&*desired_sample(this), iid, out) }
}

unsafe extern "win64" fn desired_add_ref(this: *mut u8) -> u32 {
    unsafe { media_type::add_ref(&(*desired_sample(this)).attributes) }
}

unsafe extern "win64" fn desired_release(this: *mut u8) -> u32 {
    unsafe { release(desired_sample(this)) }
}

unsafe extern "win64" fn desired_get(this: *mut u8, time: *mut i64, duration: *mut i64) -> i32 {
    if time.is_null() || duration.is_null() {
        return POINTER;
    }
    let sample = unsafe { &*desired_sample(this) };
    let Some((sample_time, sample_duration)) = sample.state.lock().unwrap().desired else {
        return 0xc00d_36d6u32 as i32; // MF_E_NOT_AVAILABLE
    };
    unsafe {
        time.write_unaligned(sample_time);
        duration.write_unaligned(sample_duration);
    }
    0
}

unsafe extern "win64" fn desired_set(this: *mut u8, time: i64, duration: i64) {
    let sample = unsafe { &*desired_sample(this) };
    sample.state.lock().unwrap().desired = Some((time, duration));
}

unsafe extern "win64" fn desired_clear(this: *mut u8) {
    let sample = unsafe { &*desired_sample(this) };
    {
        let mut state = sample.state.lock().unwrap();
        state.flags = 0;
        state.time = None;
        state.duration = None;
        state.desired = None;
    }
    media_type::delete_all(&sample.attributes);
}

const GET_SERVICE: u128 = 0xf7f68c2a47dd30a9415a4383fa993888;
const BUFFER_SERVICE: u128 = 0x4d1aadf8f83aba9f4ffc9ac6a562248c;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;

#[repr(C)]
struct SurfaceBuffer {
    table: *const usize,
    services: *const usize,
    references: std::sync::atomic::AtomicU32,
    length: std::sync::atomic::AtomicU32,
    surface: super::Unknown,
}

fn surface_tables() -> &'static ([usize; 8], [usize; 4]) {
    static TABLES: OnceLock<([usize; 8], [usize; 4])> = OnceLock::new();
    TABLES.get_or_init(|| {
        (
            [
                surface_query as *const () as usize,
                surface_add_ref as *const () as usize,
                surface_release as *const () as usize,
                surface_lock as *const () as usize,
                surface_unlock as *const () as usize,
                surface_length as *const () as usize,
                surface_set_length as *const () as usize,
                surface_max_length as *const () as usize,
            ],
            [
                service_query as *const () as usize,
                service_add_ref as *const () as usize,
                service_release as *const () as usize,
                service_get as *const () as usize,
            ],
        )
    })
}

pub unsafe extern "win64" fn MFCreateVideoSampleFromSurface(
    surface: usize,
    output: *mut usize,
) -> i32 {
    let status = unsafe { create_sample(output, true) };
    if status < 0 || surface == 0 {
        return status;
    }
    let sample = unsafe { &*(output.read_unaligned() as *const Sample) };
    let surface = unsafe { super::Unknown::retain(surface) }.unwrap();
    let tables = surface_tables();
    let buffer = Box::new(SurfaceBuffer {
        table: tables.0.as_ptr(),
        services: tables.1.as_ptr(),
        references: std::sync::atomic::AtomicU32::new(1),
        length: std::sync::atomic::AtomicU32::new(0),
        surface,
    });
    let buffer = Box::into_raw(buffer);
    let status = unsafe { add_buffer(sample, buffer as usize) };
    unsafe { surface_release(buffer) };
    status
}

unsafe extern "win64" fn surface_query(
    this: &SurfaceBuffer,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if iid.is_null() || output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let address = match unsafe { iid.read_unaligned() } {
        0x46000000000000c00000000000000000 | 0x073545c668898dbc42b88799045fa593 => {
            this as *const SurfaceBuffer as usize
        }
        GET_SERVICE => (&raw const this.services) as usize,
        _ => return 0x8000_4002u32 as i32,
    };
    surface_add_ref(this);
    unsafe { output.write_unaligned(address) };
    0
}

extern "win64" fn surface_add_ref(this: &SurfaceBuffer) -> u32 {
    this.references
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1
}

unsafe extern "win64" fn surface_release(this: *mut SurfaceBuffer) -> u32 {
    let count = unsafe {
        (*this)
            .references
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
    } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    count
}

extern "win64" fn surface_lock(_: usize, _: *mut *mut u8, _: *mut u32, _: *mut u32) -> i32 {
    NOT_IMPLEMENTED
}

extern "win64" fn surface_unlock(_: usize) -> i32 {
    NOT_IMPLEMENTED
}

unsafe extern "win64" fn surface_length(this: &SurfaceBuffer, output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(this.length.load(std::sync::atomic::Ordering::Relaxed)) };
    0
}

extern "win64" fn surface_set_length(this: &SurfaceBuffer, length: u32) -> i32 {
    this.length
        .store(length, std::sync::atomic::Ordering::Relaxed);
    0
}

extern "win64" fn surface_max_length(_: usize, _: *mut u32) -> i32 {
    NOT_IMPLEMENTED
}

unsafe fn service_buffer(this: *mut u8) -> *mut SurfaceBuffer {
    unsafe {
        this.sub(std::mem::offset_of!(SurfaceBuffer, services))
            .cast()
    }
}

unsafe extern "win64" fn service_query(this: *mut u8, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { surface_query(&*service_buffer(this), iid, out) }
}

unsafe extern "win64" fn service_add_ref(this: *mut u8) -> u32 {
    unsafe { surface_add_ref(&*service_buffer(this)) }
}

unsafe extern "win64" fn service_release(this: *mut u8) -> u32 {
    unsafe { surface_release(service_buffer(this)) }
}

unsafe extern "win64" fn service_get(
    this: *mut u8,
    service: *const u128,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if service.is_null() || iid.is_null() || output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if unsafe { service.read_unaligned() } != BUFFER_SERVICE {
        return 0x8000_4002u32 as i32;
    }
    let surface = unsafe { (*service_buffer(this)).surface.0 };
    let table = unsafe { *(surface as *const *const usize) };
    let query: unsafe extern "win64" fn(usize, *const u128, *mut usize) -> i32 =
        unsafe { std::mem::transmute(*table) };
    unsafe { query(surface, iid, output) }
}

#[test]
fn video_sample_retains_surface_and_exposes_buffer_service() {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    #[repr(C)]
    struct Surface {
        table: *const usize,
        references: AtomicU32,
    }
    extern "win64" fn add(surface: &Surface) -> u32 {
        surface.references.fetch_add(1, Relaxed) + 1
    }
    extern "win64" fn drop_ref(surface: &Surface) -> u32 {
        surface.references.fetch_sub(1, Relaxed) - 1
    }
    unsafe extern "win64" fn query_surface(
        surface: &Surface,
        _: *const u128,
        out: *mut usize,
    ) -> i32 {
        add(surface);
        unsafe { out.write_unaligned(surface as *const Surface as usize) };
        0
    }
    let table = [
        query_surface as *const () as usize,
        add as *const () as usize,
        drop_ref as *const () as usize,
    ];
    let surface = Surface {
        table: table.as_ptr(),
        references: AtomicU32::new(1),
    };
    let surface_address = &surface as *const Surface as usize;
    let mut sample = 0;
    unsafe {
        assert_eq!(
            MFCreateVideoSampleFromSurface(surface_address, &mut sample),
            0
        );
        assert_eq!(surface.references.load(Relaxed), 2);
        let mut desired = 0;
        assert_eq!(
            query(&*(sample as *const Sample), &DESIRED_SAMPLE, &mut desired),
            0
        );
        let desired = desired as *mut u8;
        let (mut time, mut duration) = (0, 0);
        assert_eq!(
            desired_get(desired, &mut time, &mut duration),
            0xc00d_36d6u32 as i32
        );
        desired_set(desired, 17, 420);
        assert_eq!(desired_get(desired, &mut time, &mut duration), 0);
        assert_eq!((time, duration), (17, 420));
        desired_clear(desired);
        assert_eq!(
            desired_get(desired, &mut time, &mut duration),
            0xc00d_36d6u32 as i32
        );
        assert_eq!(desired_release(desired), 1);
        let mut buffer = 0;
        assert_eq!(get_buffer(&*(sample as *const Sample), 0, &mut buffer), 0);
        let mut service = 0;
        assert_eq!(
            surface_query(
                &*(buffer as *const SurfaceBuffer),
                &GET_SERVICE,
                &mut service
            ),
            0
        );
        let mut resolved = 0;
        assert_eq!(
            service_get(service as *mut u8, &BUFFER_SERVICE, &0, &mut resolved),
            0
        );
        assert_eq!(resolved, surface_address);
        drop_ref(&surface);
        service_release(service as *mut u8);
        surface_release(buffer as *mut SurfaceBuffer);
        assert_eq!(release(sample as *mut Sample), 0);
    }
    assert_eq!(surface.references.load(Relaxed), 1);
}

#[test]
fn tracked_sample_notifies_allocator_after_external_references_drop() {
    #[repr(C)]
    struct Callback {
        table: *const usize,
        send: std::sync::mpsc::Sender<usize>,
    }
    unsafe extern "win64" fn retain(this: *const Callback) -> u32 {
        unsafe { Arc::increment_strong_count(this) };
        1
    }
    unsafe extern "win64" fn relinquish(this: *const Callback) -> u32 {
        unsafe { Arc::decrement_strong_count(this) };
        1
    }
    unsafe extern "win64" fn invoke(this: &Callback, result: usize) -> i32 {
        let table = unsafe { *(result as *const *const usize) };
        let get_object: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
            unsafe { std::mem::transmute(*table.add(6)) };
        let mut sample = 0;
        if unsafe { get_object(result, &mut sample) } != 0 {
            return INVALID;
        }
        this.send.send(sample).unwrap();
        unsafe { super::Unknown::call_ref_method(sample, 2) };
        0
    }
    static CALLBACK_TABLE: OnceLock<[usize; 5]> = OnceLock::new();
    let table = CALLBACK_TABLE.get_or_init(|| {
        [
            0,
            retain as *const () as usize,
            relinquish as *const () as usize,
            0,
            invoke as *const () as usize,
        ]
    });
    let (send, receive) = std::sync::mpsc::channel();
    let callback = Arc::new(Callback {
        table: table.as_ptr(),
        send,
    });
    unsafe {
        let mut sample = 0;
        let mut tracked = 0;
        assert_eq!(MFCreateVideoSampleFromSurface(0, &mut sample), 0);
        assert_eq!(
            query(&*(sample as *const Sample), &TRACKED_SAMPLE, &mut tracked),
            0
        );
        assert_eq!(
            tracked_set_allocator(tracked as *mut u8, Arc::as_ptr(&callback) as usize, sample),
            0
        );
        assert_eq!(
            tracked_set_allocator(tracked as *mut u8, Arc::as_ptr(&callback) as usize, sample),
            0xc00d_36b5u32 as i32
        );
        assert_eq!(tracked_release(tracked as *mut u8), 3);
        assert!(receive.try_recv().is_err());
        assert_eq!(release(sample as *mut Sample), 2);
        assert_eq!(
            receive
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            tracked
        );
    }
}
