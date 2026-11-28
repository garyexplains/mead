//! WinMM waveform playback through the host PulseAudio protocol.

use std::ffi::{c_char, c_void};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

const ASYNC: u32 = 0x1;
const NODEFAULT: u32 = 0x2;
const MEMORY: u32 = 0x4;
const LOOP: u32 = 0x8;
const NOSTOP: u32 = 0x10;
const PURGE: u32 = 0x40;
const APPLICATION: u32 = 0x80;
const NOWAIT: u32 = 0x2000;
const ALIAS: u32 = 0x10000;
const ALIAS_ID: u32 = 0x110000;
const FILENAME: u32 = 0x20000;
const RESOURCE: u32 = 0x40004;
const SYSTEM: u32 = 0x200000;

#[repr(C)]
pub(crate) struct SampleSpec {
    pub format: i32,
    pub rate: u32,
    pub channels: u8,
}

struct Wave {
    spec: SampleSpec,
    frame_bytes: usize,
    samples: Vec<u8>,
}

fn wav_length(header: &[u8]) -> Option<usize> {
    if header.get(..4)? != b"RIFF" || header.get(8..12)? != b"WAVE" {
        return None;
    }
    let length = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize + 8;
    (12..=256 * 1024 * 1024).contains(&length).then_some(length)
}

fn parse_wave(bytes: &[u8]) -> Option<Wave> {
    let mut chunks = bytes.get(12..wav_length(bytes)?)?;
    let mut format = None;
    let mut samples = None;
    while !chunks.is_empty() {
        let size = u32::from_le_bytes(chunks.get(4..8)?.try_into().ok()?) as usize;
        let chunk = chunks.get(8..8 + size)?;
        match &chunks[..4] {
            b"fmt " if format.is_none() => format = Some(chunk),
            b"data" if samples.is_none() => samples = Some(chunk),
            _ => {}
        }
        chunks = chunks.get(8 + size + (size & 1)..)?;
    }
    let mut format = format?;
    let mut tag = u16::from_le_bytes(format.get(..2)?.try_into().ok()?);
    let channels = u16::from_le_bytes(format.get(2..4)?.try_into().ok()?);
    let rate = u32::from_le_bytes(format.get(4..8)?.try_into().ok()?);
    let frame_bytes = u16::from_le_bytes(format.get(12..14)?.try_into().ok()?) as usize;
    let bits = u16::from_le_bytes(format.get(14..16)?.try_into().ok()?);
    if tag == 0xfffe {
        if u16::from_le_bytes(format.get(16..18)?.try_into().ok()?) < 22 || channels > 2 {
            return None;
        }
        format = format.get(24..40)?;
        if format[2..] != *b"\0\0\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71" {
            return None;
        }
        tag = u16::from_le_bytes(format[..2].try_into().ok()?);
    }
    // PulseAudio's pa_sample_format_t values for little-endian WAVE samples.
    let format = match (tag, bits) {
        (1, 8) => 0,
        (1, 16) => 3,
        (1, 24) => 9,
        (1, 32) => 7,
        (3, 32) => 5,
        _ => return None,
    };
    if !(1..=32).contains(&channels)
        || !(1..=384_000).contains(&rate)
        || frame_bytes != usize::from(channels) * usize::from(bits / 8)
    {
        return None;
    }
    let samples = samples?;
    if samples.is_empty() || samples.len() % frame_bytes != 0 {
        return None;
    }
    Some(Wave {
        spec: SampleSpec {
            format,
            rate,
            channels: channels as u8,
        },
        frame_bytes,
        samples: samples.to_vec(),
    })
}

#[repr(C)]
struct BufferAttr {
    max_length: u32,
    target_length: u32,
    prebuffer: u32,
    min_request: u32,
    fragment_size: u32,
}

type StreamAction = unsafe extern "C" fn(*mut c_void, *mut i32) -> i32;

struct Pulse {
    open: unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        i32,
        *const c_char,
        *const c_char,
        *const SampleSpec,
        *const c_void,
        *const BufferAttr,
        *mut i32,
    ) -> *mut c_void,
    close: unsafe extern "C" fn(*mut c_void),
    write: unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut i32) -> i32,
    drain: StreamAction,
    flush: StreamAction,
}

impl Pulse {
    fn get() -> Option<&'static Self> {
        static PULSE: OnceLock<Option<Pulse>> = OnceLock::new();
        PULSE
            .get_or_init(|| {
                let library = mead_host::linux_x11::HostLibrary::load("libpulse-simple.so.0")?;
                unsafe {
                    Some(Self {
                        open: std::mem::transmute(library.symbol("pa_simple_new")?),
                        close: std::mem::transmute(library.symbol("pa_simple_free")?),
                        write: std::mem::transmute(library.symbol("pa_simple_write")?),
                        drain: std::mem::transmute(library.symbol("pa_simple_drain")?),
                        flush: std::mem::transmute(library.symbol("pa_simple_flush")?),
                    })
                }
            })
            .as_ref()
    }
}

struct Stream<'a>(&'a Pulse, *mut c_void);
impl Drop for Stream<'_> {
    fn drop(&mut self) {
        unsafe { (self.0.close)(self.1) };
    }
}

static ACTIVE: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

struct Playback(Arc<AtomicBool>);

impl Playback {
    fn reserve(flags: u32) -> Option<Self> {
        let mut active = ACTIVE.lock().unwrap();
        if active.is_some() && flags & (NOSTOP | NOWAIT) != 0 {
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(previous) = active.replace(stop.clone()) {
            previous.store(true, Ordering::Release);
        }
        Some(Self(stop))
    }

    fn stopped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Drop for Playback {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock().unwrap();
        if active
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.0))
        {
            *active = None;
        }
    }
}

fn play(wave: Wave, flags: u32, playback: Playback, ready: Option<mpsc::SyncSender<bool>>) -> bool {
    let Some((stream, chunk)) = open_pcm(&wave.spec, wave.frame_bytes, c"WinMM sound") else {
        return false;
    };
    let Stream(pulse, pointer) = &stream;
    let pointer = *pointer;
    let mut error = 0;
    if playback.stopped() {
        return false;
    }
    if let Some(ready) = ready {
        let _ = ready.send(true);
    }
    loop {
        for bytes in wave.samples.chunks(chunk) {
            if playback.stopped() {
                unsafe { (pulse.flush)(pointer, &mut error) };
                return true;
            }
            if unsafe { (pulse.write)(pointer, bytes.as_ptr(), bytes.len(), &mut error) } < 0 {
                return false;
            }
        }
        if flags & LOOP == 0 {
            return unsafe { (pulse.drain)(pointer, &mut error) } >= 0;
        }
    }
}

fn open_pcm(
    spec: &SampleSpec,
    frame_bytes: usize,
    name: &std::ffi::CStr,
) -> Option<(Stream<'static>, usize)> {
    let pulse = Pulse::get()?;
    let chunk = (spec.rate as usize / 50).max(1) * frame_bytes;
    let attr = BufferAttr {
        max_length: (chunk * 5) as u32,
        target_length: (chunk * 3) as u32,
        prebuffer: u32::MAX,
        min_request: chunk as u32,
        fragment_size: u32::MAX,
    };
    let null = std::ptr::null();
    let mut error = 0;
    let pointer = unsafe {
        (pulse.open)(
            null,
            c"Mead".as_ptr(),
            1,
            null,
            name.as_ptr(),
            spec,
            std::ptr::null(),
            &attr,
            &mut error,
        )
    };
    (!pointer.is_null()).then(|| (Stream(pulse, pointer), chunk))
}

/// A persistent PCM output stream, serialized by its caller.
pub(crate) struct PcmPlayback(Stream<'static>);

// PulseAudio simple streams can move between threads. Access to a stream
// must remain serialized, including when it is closed.
unsafe impl Send for PcmPlayback {}

impl PcmPlayback {
    pub(crate) fn open(spec: &SampleSpec, frame_bytes: usize) -> Option<Self> {
        open_pcm(spec, frame_bytes, c"Media Foundation").map(|(stream, _)| Self(stream))
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> bool {
        let mut error = 0;
        let Stream(pulse, pointer) = self.0;
        unsafe { (pulse.write)(pointer, bytes.as_ptr(), bytes.len(), &mut error) >= 0 }
    }

    pub(crate) fn flush(&mut self) -> bool {
        let mut error = 0;
        let Stream(pulse, pointer) = self.0;
        unsafe { (pulse.flush)(pointer, &mut error) >= 0 }
    }
}

pub(crate) fn stream_pcm(
    spec: &SampleSpec,
    frame_bytes: usize,
    ready: mpsc::SyncSender<bool>,
    mut read: impl FnMut(usize) -> Option<Vec<u8>>,
    stopped: impl Fn() -> bool,
) {
    let Some((stream, chunk)) = open_pcm(spec, frame_bytes, c"DirectSound") else {
        return;
    };
    if ready.send(true).is_err() {
        return;
    }
    let mut error = 0;
    while !stopped() {
        let Some(bytes) = read(chunk) else {
            unsafe { (stream.0.drain)(stream.1, &mut error) };
            return;
        };
        if unsafe { (stream.0.write)(stream.1, bytes.as_ptr(), bytes.len(), &mut error) } < 0 {
            return;
        }
    }
    unsafe { (stream.0.flush)(stream.1, &mut error) };
}

fn file_wave(name: &str) -> Option<Wave> {
    use std::io::Read;
    let path = crate::storage::host_path(name).ok()?;
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0; 12];
    file.read_exact(&mut header).ok()?;
    let length = wav_length(&header)?;
    if file.metadata().ok()?.len() < length as u64 {
        return None;
    }
    let mut bytes = vec![0; length];
    bytes[..12].copy_from_slice(&header);
    file.read_exact(&mut bytes[12..]).ok()?;
    parse_wave(&bytes)
}

fn alias_wave(app: &str, name: &str) -> Option<Wave> {
    let key = format!(r"HKCU\AppEvents\Schemes\Apps\{app}\{name}\.Current");
    let (kind, data) = crate::advapi32::registry_values(&key, &[""])
        .ok()?
        .pop()??;
    if !matches!(kind, 1 | 2) {
        return None;
    }
    let units: Vec<_> = data
        .chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .take_while(|&value| value != 0)
        .collect();
    let path = String::from_utf16(&units).ok()?;
    if kind == 2 {
        file_wave(&crate::kernel32::expand_env_vars(&path))
    } else {
        file_wave(&path)
    }
}

fn alias_id(id: usize) -> Option<&'static str> {
    Some(match u16::try_from(id).ok()?.to_le_bytes() {
        [b'S', b'*'] => "SystemAsterisk",
        [b'S', b'?'] => "SystemQuestion",
        [b'S', b'H'] => "SystemHand",
        [b'S', b'E'] => "SystemExit",
        [b'S', b'S'] => "SystemStart",
        [b'S', b'W'] => "SystemWelcome",
        [b'S', b'!'] => "SystemExclamation",
        [b'S', b'D'] => ".Default",
        _ => return None,
    })
}

unsafe fn load_wave(sound: *const u16, module: usize, flags: u32) -> Option<Wave> {
    if flags & RESOURCE == RESOURCE {
        let kind = [b'W' as u16, b'A' as u16, b'V' as u16, b'E' as u16, 0];
        let (data, size) = unsafe {
            crate::resources::find_resource_with_language(module, kind.as_ptr(), sound, 0)
        }
        .ok()?;
        return parse_wave(unsafe { std::slice::from_raw_parts(data, size) });
    }
    if flags & MEMORY != 0 {
        let data = sound.cast::<u8>();
        let length = wav_length(unsafe { std::slice::from_raw_parts(data, 12) })?;
        return parse_wave(unsafe { std::slice::from_raw_parts(data, length) });
    }
    let name = if flags & ALIAS_ID == ALIAS_ID {
        alias_id(sound as usize)?.to_owned()
    } else {
        unsafe { mead_rt::wide_to_string(sound) }?
    };
    if flags & FILENAME != 0 {
        return file_wave(&name);
    }
    let app = if flags & APPLICATION != 0 {
        let mut units = [0u16; 260];
        let length = unsafe { crate::kernel32::GetModuleFileNameW(0, units.as_mut_ptr(), 260) };
        let path = String::from_utf16_lossy(&units[..length as usize]);
        path.rsplit(['\\', '/'])
            .next()
            .and_then(|file| file.rsplit_once('.').map(|(stem, _)| stem))
            .unwrap_or(".Default")
            .to_owned()
    } else {
        ".Default".to_owned()
    };
    alias_wave(&app, &name).or_else(|| {
        if flags & ALIAS == 0 {
            file_wave(&name)
        } else {
            None
        }
    })
}

pub unsafe extern "win64" fn PlaySoundW(sound: *const u16, module: usize, flags: u32) -> i32 {
    if sound.is_null() || flags & PURGE != 0 {
        if let Some(playback) = ACTIVE.lock().unwrap().take() {
            playback.store(true, Ordering::Release);
        }
        return 1;
    }
    let supported = ASYNC
        | NODEFAULT
        | MEMORY
        | LOOP
        | NOSTOP
        | APPLICATION
        | NOWAIT
        | ALIAS_ID
        | FILENAME
        | RESOURCE
        | SYSTEM;
    if flags & !supported != 0 || flags & LOOP != 0 && flags & ASYNC == 0 {
        return 0;
    }
    let wave = unsafe { load_wave(sound, module, flags) }.or_else(|| {
        if flags & NODEFAULT == 0 {
            alias_wave(".Default", ".Default")
        } else {
            None
        }
    });
    let Some(wave) = wave else { return 0 };
    let Some(playback) = Playback::reserve(flags) else {
        return 0;
    };
    if flags & ASYNC == 0 {
        return i32::from(play(wave, flags, playback, None));
    }
    let (ready, started) = mpsc::sync_channel(0);
    if std::thread::Builder::new()
        .name("mead-play-sound".into())
        .spawn(move || play(wave, flags, playback, Some(ready)))
        .is_err()
    {
        return 0;
    }
    i32::from(started.recv().unwrap_or(false))
}

#[test]
fn wave_parser_accepts_padding_and_rejects_truncated_or_partial_samples() {
    let mut wave = b"RIFF\0\0\0\0WAVEJUNK\x01\0\0\0\xff\0fmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x80\x3e\0\0\x02\0\x10\0data\x02\0\0\0\x11\x22".to_vec();
    let riff_size = wave.len() as u32 - 8;
    wave[4..8].copy_from_slice(&riff_size.to_le_bytes());
    let parsed = parse_wave(&wave).unwrap();
    assert_eq!(
        (parsed.spec.format, parsed.spec.channels, parsed.spec.rate),
        (3, 1, 8000)
    );
    assert_eq!(parsed.samples, [0x11, 0x22]);
    assert!(parse_wave(&wave[..wave.len() - 1]).is_none());
    let data_size = wave.len() - 6;
    wave[data_size] = 1;
    assert!(parse_wave(&wave).is_none());
}

#[test]
fn playback_replacement_and_no_stop_preserve_active_owner() {
    let first = Playback::reserve(0).unwrap();
    assert!(Playback::reserve(NOSTOP).is_none());
    let second = Playback::reserve(0).unwrap();
    assert!(first.stopped());
    drop(first);
    assert!(Playback::reserve(NOWAIT).is_none());
    assert_eq!(unsafe { PlaySoundW(std::ptr::null(), 0, 0) }, 1);
    assert!(second.stopped());
}
