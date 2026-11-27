//! DirectSound playback buffers backed by the shared PulseAudio stream.

use std::cell::UnsafeCell;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU32, Ordering},
    mpsc,
};

use crate::winmm::playsound::{SampleSpec, stream_pcm};

const INVALID: i32 = 0x8007_0057u32 as i32;
const BAD_FORMAT: i32 = 0x8878_0064u32 as i32;
const NO_DRIVER: i32 = 0x8878_0078u32 as i32;
const NO_AGGREGATION: i32 = 0x8004_0110u32 as i32;
const NOT_IMPL: i32 = 0x8000_4001u32 as i32;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const DSOUND: u128 = 0x60e50baf200021a511ce4981279afa83;
const DSBUFFER: u128 = 0x60e50baf200021a511ce4981279afa85;

#[repr(C)]
struct Device {
    table: *const usize,
    refs: AtomicU32,
    speakers: AtomicU32,
}

#[repr(C)]
struct Buffer {
    table: *const usize,
    refs: AtomicU32,
    shared: Arc<Shared>,
}

#[derive(Clone)]
struct Format {
    bytes: [u8; 18],
    pulse_format: i32,
    rate: u32,
    channels: u8,
    align: usize,
}

impl Format {
    unsafe fn read(source: *const u8) -> Option<Self> {
        if source.is_null() {
            return None;
        }
        let mut bytes = [0; 18];
        unsafe { bytes[..16].copy_from_slice(std::slice::from_raw_parts(source, 16)) };
        let word = |offset| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let tag = word(0);
        let channels = word(2);
        let rate = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let align = usize::from(word(12));
        let bits = word(14);
        let pulse_format = match (tag, bits) {
            (1, 8) => 0,
            (1, 16) => 3,
            (1, 24) => 9,
            (1, 32) => 7,
            (3, 32) => 5,
            _ => return None,
        };
        if !(1..=8).contains(&channels)
            || !(100..=192_000).contains(&rate)
            || align != usize::from(channels) * usize::from(bits / 8)
        {
            return None;
        }
        Some(Self {
            bytes,
            pulse_format,
            rate,
            channels: channels as u8,
            align,
        })
    }
}

struct Shared {
    data: Box<[UnsafeCell<u8>]>,
    state: Mutex<State>,
    flags: u32,
}

// Lock/Unlock grants the guest exclusive access to buffer data. The worker
// snapshots chunks under the state lock and skips reads while they are locked.
unsafe impl Sync for Shared {}

struct State {
    format: Format,
    position: usize,
    locked: Option<[usize; 4]>,
    playback: Option<(Arc<AtomicBool>, bool)>,
}

macro_rules! table {
    ($name:ident, $($method:ident),+) => {
        fn $name() -> *const usize {
            static TABLE: OnceLock<Vec<usize>> = OnceLock::new();
            TABLE.get_or_init(|| vec![$($method as *const () as usize),+]).as_ptr()
        }
    }
}

table!(
    device_table,
    device_query,
    device_ref,
    device_release,
    create_buffer,
    device_caps,
    duplicate,
    cooperative,
    compact,
    get_speakers,
    set_speakers,
    device_initialize
);
table!(
    buffer_table,
    buffer_query,
    buffer_ref,
    buffer_release,
    buffer_caps,
    position,
    get_format,
    get_volume,
    get_pan,
    get_frequency,
    status,
    buffer_initialize,
    lock,
    play,
    seek,
    set_format,
    set_volume,
    set_pan,
    set_frequency,
    stop,
    unlock,
    restore
);

pub unsafe extern "win64" fn DirectSoundCreate(
    guid: *const u128,
    out: *mut usize,
    outer: usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if outer != 0 {
        return NO_AGGREGATION;
    }
    if !guid.is_null()
        && !matches!(
            unsafe { guid.read_unaligned() },
            0 | 0x035c2b8fda4df1aa47ed9c6ddef00000
        )
    {
        return NO_DRIVER;
    }
    let device = Box::new(Device {
        table: device_table(),
        refs: AtomicU32::new(1),
        speakers: AtomicU32::new(4),
    });
    unsafe { out.write_unaligned(Box::into_raw(device) as usize) };
    0
}

macro_rules! com {
    ($query:ident, $add:ident, $release:ident, $ty:ty, $iid:ident, $cleanup:expr) => {
        unsafe extern "win64" fn $query(this: &$ty, iid: *const u128, out: *mut usize) -> i32 {
            if iid.is_null() || out.is_null() {
                return INVALID;
            }
            unsafe { out.write_unaligned(0) };
            if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | $iid) {
                return 0x8000_4002u32 as i32;
            }
            $add(this);
            unsafe { out.write_unaligned(this as *const $ty as usize) };
            0
        }
        extern "win64" fn $add(this: &$ty) -> u32 {
            this.refs.fetch_add(1, Ordering::Relaxed) + 1
        }
        unsafe extern "win64" fn $release(this: *mut $ty) -> u32 {
            let refs = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
            if refs == 0 {
                let owned = unsafe { Box::from_raw(this) };
                ($cleanup)(&owned);
                drop(owned);
            }
            refs
        }
    };
}
com!(
    device_query,
    device_ref,
    device_release,
    Device,
    DSOUND,
    |_: &Device| ()
);
com!(
    buffer_query,
    buffer_ref,
    buffer_release,
    Buffer,
    DSBUFFER,
    |buffer: &Buffer| {
        stop(buffer);
    }
);

unsafe extern "win64" fn create_buffer(
    _device: &Device,
    desc: *const u8,
    out: *mut usize,
    outer: usize,
) -> i32 {
    if desc.is_null() || out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if outer != 0 {
        return NO_AGGREGATION;
    }
    let [size, flags, bytes, _] = unsafe { desc.cast::<[u32; 4]>().read_unaligned() };
    if !matches!(size, 24 | 40) {
        return INVALID;
    }
    let primary = flags & 1 != 0;
    let format_ptr = unsafe { desc.add(16).cast::<*const u8>().read_unaligned() };
    let default = [1u16, 2, 44100, 0, 45328, 2, 4, 16, 0];
    let format = unsafe {
        Format::read(if primary && format_ptr.is_null() {
            default.as_ptr().cast()
        } else {
            format_ptr
        })
    };
    let Some(format) = format else {
        return BAD_FORMAT;
    };
    let bytes = if primary {
        format.align * format.rate as usize / 10
    } else {
        bytes as usize
    };
    if !(format.align..=16 * 1024 * 1024).contains(&bytes) || bytes % format.align != 0 {
        return INVALID;
    }
    let silence = if format.pulse_format == 0 { 128 } else { 0 };
    let shared = Shared {
        data: (0..bytes).map(|_| UnsafeCell::new(silence)).collect(),
        state: Mutex::new(State {
            format,
            position: 0,
            locked: None,
            playback: None,
        }),
        flags,
    };
    let buffer = Box::new(Buffer {
        table: buffer_table(),
        refs: AtomicU32::new(1),
        shared: Arc::new(shared),
    });
    unsafe { out.write_unaligned(Box::into_raw(buffer) as usize) };
    0
}

unsafe extern "win64" fn device_caps(_device: &Device, out: *mut u32) -> i32 {
    if out.is_null() || unsafe { out.read_unaligned() } != 96 {
        return INVALID;
    }
    let mut caps = [0u32; 24];
    caps[..5].copy_from_slice(&[96, 0x0000_0f33, 100, 192000, 1]);
    unsafe { out.cast::<[u32; 24]>().write_unaligned(caps) };
    0
}
extern "win64" fn cooperative(_device: &Device, window: usize, level: u32) -> i32 {
    if window != 0 && (1..=4).contains(&level) {
        0
    } else {
        INVALID
    }
}
extern "win64" fn compact(_device: &Device) -> i32 {
    0
}
extern "win64" fn duplicate(_device: &Device, _buffer: usize, _out: *mut usize) -> i32 {
    NOT_IMPL
}
extern "win64" fn device_initialize(_device: &Device, _guid: *const u128) -> i32 {
    0x8878_0082u32 as i32
}
unsafe extern "win64" fn get_speakers(device: &Device, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(device.speakers.load(Ordering::Relaxed)) };
    0
}
extern "win64" fn set_speakers(device: &Device, config: u32) -> i32 {
    device.speakers.store(config, Ordering::Relaxed);
    0
}

unsafe extern "win64" fn buffer_caps(buffer: &Buffer, out: *mut u32) -> i32 {
    if out.is_null() || unsafe { out.read_unaligned() } != 20 {
        return INVALID;
    }
    unsafe {
        out.cast::<[u32; 5]>().write_unaligned([
            20,
            buffer.shared.flags,
            buffer.shared.data.len() as u32,
            0,
            0,
        ])
    };
    0
}
unsafe extern "win64" fn position(buffer: &Buffer, play: *mut u32, write: *mut u32) -> i32 {
    let state = buffer.shared.state.lock().unwrap();
    let position = state.position as u32;
    if !play.is_null() {
        unsafe { play.write_unaligned(position) };
    }
    if !write.is_null() {
        unsafe { write.write_unaligned(position) };
    }
    0
}
unsafe extern "win64" fn get_format(
    buffer: &Buffer,
    out: *mut u8,
    size: u32,
    written: *mut u32,
) -> i32 {
    let state = buffer.shared.state.lock().unwrap();
    if !out.is_null() {
        let copied = size.min(18);
        unsafe { out.copy_from_nonoverlapping(state.format.bytes.as_ptr(), copied as usize) };
        if !written.is_null() {
            unsafe { written.write_unaligned(copied) };
        }
    } else if !written.is_null() {
        unsafe { written.write_unaligned(18) };
    } else {
        return INVALID;
    }
    0
}
unsafe extern "win64" fn get_frequency(buffer: &Buffer, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(buffer.shared.state.lock().unwrap().format.rate) };
    0
}
unsafe extern "win64" fn status(buffer: &Buffer, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let state = buffer.shared.state.lock().unwrap();
    let value = state
        .playback
        .as_ref()
        .map_or(0, |(_, looping)| 1 | (u32::from(*looping) << 2));
    unsafe { out.write_unaligned(value) };
    0
}
extern "win64" fn buffer_initialize(_buffer: &Buffer, _device: usize, _desc: *const u8) -> i32 {
    0x8878_0082u32 as i32
}
unsafe extern "win64" fn lock(
    buffer: &Buffer,
    offset: u32,
    bytes: u32,
    first: *mut usize,
    first_len: *mut u32,
    second: *mut usize,
    second_len: *mut u32,
    flags: u32,
) -> i32 {
    if first.is_null() || first_len.is_null() || flags & !3 != 0 {
        return INVALID;
    }
    let mut state = buffer.shared.state.lock().unwrap();
    if state.locked.is_some() {
        return 0x8878_0032u32 as i32;
    }
    let length = buffer.shared.data.len();
    let offset = if flags & 1 != 0 {
        state.position
    } else {
        offset as usize
    };
    let bytes = if flags & 2 != 0 {
        length
    } else {
        bytes as usize
    };
    if offset >= length || bytes > length {
        return INVALID;
    }
    let split = bytes.min(length - offset);
    let rest = if second.is_null() || second_len.is_null() {
        0
    } else {
        bytes - split
    };
    let a = buffer.shared.data[offset].get() as usize;
    let b = if rest == 0 {
        0
    } else {
        buffer.shared.data[0].get() as usize
    };
    state.locked = Some([a, split, b, rest]);
    unsafe {
        first.write_unaligned(a);
        first_len.write_unaligned(split as u32);
        if !second.is_null() {
            second.write_unaligned(b);
        }
        if !second_len.is_null() {
            second_len.write_unaligned(rest as u32);
        }
    }
    0
}
extern "win64" fn unlock(buffer: &Buffer, a: usize, al: u32, b: usize, bl: u32) -> i32 {
    let mut state = buffer.shared.state.lock().unwrap();
    if state.locked != Some([a, al as usize, b, bl as usize]) {
        return INVALID;
    }
    state.locked = None;
    0
}
extern "win64" fn seek(buffer: &Buffer, position: u32) -> i32 {
    let mut state = buffer.shared.state.lock().unwrap();
    if position as usize >= buffer.shared.data.len() {
        return INVALID;
    }
    state.position = (position as usize / state.format.align) * state.format.align;
    0
}
extern "win64" fn stop(buffer: &Buffer) -> i32 {
    if let Some((stop, _)) = buffer.shared.state.lock().unwrap().playback.take() {
        stop.store(true, Ordering::Release);
    }
    0
}
extern "win64" fn play(buffer: &Buffer, reserved: u32, _priority: u32, flags: u32) -> i32 {
    if reserved != 0 || flags & !1 != 0 {
        return INVALID;
    }
    let mut state = buffer.shared.state.lock().unwrap();
    if state.playback.is_some() {
        return 0;
    }
    let looping = flags & 1 != 0;
    let format = state.format.clone();
    let control = Arc::new(AtomicBool::new(false));
    state.playback = Some((control.clone(), looping));
    drop(state);
    let shared = buffer.shared.clone();
    let worker_control = control.clone();
    let (ready, started) = mpsc::sync_channel(0);
    let worker = std::thread::Builder::new()
        .name("mead-dsound".into())
        .spawn(move || {
            let spec = SampleSpec {
                rate: format.rate,
                channels: format.channels,
                format: format.pulse_format,
            };
            let mut played = 0;
            stream_pcm(
                &spec,
                format.align,
                ready,
                |chunk| {
                    let mut state = shared.state.lock().unwrap();
                    let size = shared.data.len();
                    let count = if looping {
                        chunk.min(size)
                    } else {
                        (size - played).min(chunk)
                    };
                    if count == 0 {
                        return None;
                    }
                    let data = if state.locked.is_some() {
                        vec![if spec.format == 0 { 128 } else { 0 }; count]
                    } else {
                        (0..count)
                            .map(|index| unsafe {
                                shared.data[(state.position + index) % size].get().read()
                            })
                            .collect()
                    };
                    state.position = (state.position + count) % size;
                    if !looping {
                        played += count;
                    }
                    Some(data)
                },
                || worker_control.load(Ordering::Acquire),
            );
            let mut state = shared.state.lock().unwrap();
            if state
                .playback
                .as_ref()
                .is_some_and(|(current, _)| Arc::ptr_eq(current, &worker_control))
            {
                state.playback = None;
            }
        });
    if worker.is_err() {
        let mut state = buffer.shared.state.lock().unwrap();
        if state
            .playback
            .as_ref()
            .is_some_and(|(current, _)| Arc::ptr_eq(current, &control))
        {
            state.playback = None;
        }
        return NO_DRIVER;
    }
    if started.recv().unwrap_or(false) {
        0
    } else {
        NO_DRIVER
    }
}
extern "win64" fn restore(_buffer: &Buffer) -> i32 {
    0
}
extern "win64" fn get_volume(_buffer: &Buffer, _out: *mut i32) -> i32 {
    NOT_IMPL
}
extern "win64" fn set_volume(_buffer: &Buffer, _value: i32) -> i32 {
    NOT_IMPL
}
extern "win64" fn get_pan(_buffer: &Buffer, _out: *mut i32) -> i32 {
    NOT_IMPL
}
extern "win64" fn set_pan(_buffer: &Buffer, _value: i32) -> i32 {
    NOT_IMPL
}
extern "win64" fn set_frequency(_buffer: &Buffer, _value: u32) -> i32 {
    NOT_IMPL
}
extern "win64" fn set_format(_buffer: &Buffer, _format: *const u8) -> i32 {
    NOT_IMPL
}

#[test]
fn directsound_ring_lock_returns_both_segments_at_wraparound() {
    unsafe {
        let mut device = 0;
        assert_eq!(DirectSoundCreate(std::ptr::null(), &mut device, 0), 0);
        let format = [1u16, 1, 8000, 0, 16000, 0, 2, 16, 0];
        let descriptor = [24usize, 16, format.as_ptr() as usize];
        let mut buffer = 0;
        assert_eq!(
            create_buffer(
                &*(device as *const Device),
                descriptor.as_ptr().cast(),
                &mut buffer,
                0
            ),
            0
        );
        let object = &*(buffer as *const Buffer);
        let (mut a, mut b, mut al, mut bl) = (0, 0, 0, 0);
        assert_eq!(lock(object, 12, 8, &mut a, &mut al, &mut b, &mut bl, 0), 0);
        assert_eq!((al, bl), (4, 4));
        assert_eq!(a - b, 12);
        assert_eq!(unlock(object, a, al, b, bl), 0);
        assert_eq!(
            lock(
                object,
                12,
                8,
                &mut a,
                &mut al,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0
            ),
            0
        );
        assert_eq!(al, 4);
        assert_eq!(unlock(object, a, al, 0, 0), 0);
        assert_eq!(buffer_release(buffer as *mut Buffer), 0);
        assert_eq!(device_release(device as *mut Device), 0);
    }
}
