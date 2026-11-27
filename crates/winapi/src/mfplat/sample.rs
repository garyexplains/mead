use std::sync::{Arc, Mutex, OnceLock};

use super::{
    INVALID, MFCreateAlignedMemoryBuffer, POINTER,
    media_type::{self, MediaType},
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
}

#[derive(Default)]
struct State {
    flags: u32,
    time: Option<i64>,
    duration: Option<i64>,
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
        if status < 0 { Err(status) } else { Ok(length) }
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

pub unsafe extern "win64" fn MFCreateSample(out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let sample = Box::new(Sample {
        attributes: MediaType::new(vtable().as_ptr()),
        state: Mutex::new(State::default()),
    });
    unsafe { out.write_unaligned(Box::into_raw(sample) as usize) };
    0
}

unsafe extern "win64" fn query(sample: &Sample, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000
            | 0xe347c2bfda4a3ca144a7c4472cd2d921
            | 0xe4584f631c5a8cae4d80b93ac40a00f2
    ) {
        return 0x8000_4002u32 as i32;
    }
    media_type::add_ref(&sample.attributes);
    unsafe { out.write_unaligned(sample as *const Sample as usize) };
    0
}

unsafe extern "win64" fn release(sample: *mut Sample) -> u32 {
    let count = unsafe { (*sample).attributes.release_ref() };
    if count == 0 {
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
