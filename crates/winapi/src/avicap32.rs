//! Video for Windows driver discovery backed by Linux V4L2.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[repr(C)]
struct Capabilities {
    driver: [u8; 16],
    card: [u8; 32],
    bus: [u8; 32],
    version: u32,
    capabilities: u32,
    device_caps: u32,
    reserved: [u32; 3],
}

const VIDEO_CAPTURE: u32 = 1;
const READWRITE: u32 = 0x0100_0000;
const STREAMING: u32 = 0x0400_0000;
const MAX_FRAME_SIZE: usize = 128 * 1024 * 1024;

impl Capabilities {
    fn features(&self) -> u32 {
        if self.capabilities & 0x8000_0000 == 0 {
            self.capabilities
        } else {
            self.device_caps
        }
    }
}

fn video_number(path: &Path) -> Option<u32> {
    path.file_name()?
        .to_str()?
        .strip_prefix("video")?
        .parse()
        .ok()
}

fn capture_devices() -> io::Result<Vec<PathBuf>> {
    let mut paths: Vec<_> = std::fs::read_dir("/dev")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter_map(|path| video_number(&path).map(|number| (number, path)))
        .collect();
    paths.sort_unstable_by_key(|(number, _)| *number);
    Ok(paths.into_iter().map(|(_, path)| path).collect())
}

fn open_capture(path: &Path) -> Option<(File, Capabilities)> {
    const VIDIOC_QUERYCAP: libc::c_ulong = 0x8068_5600;
    const VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let mut caps: Capabilities = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(file.as_raw_fd(), VIDIOC_QUERYCAP, &mut caps) } < 0 {
        return None;
    }
    (caps.features() & (VIDEO_CAPTURE | VIDEO_CAPTURE_MPLANE) != 0).then_some((file, caps))
}

unsafe fn write<T: Copy + Default>(text: &[T], out: *mut T, capacity: i32) {
    if out.is_null() || capacity <= 0 {
        return;
    }
    let count = text.len().min(capacity as usize - 1);
    for (index, &value) in text[..count].iter().enumerate() {
        unsafe { out.add(index).write_unaligned(value) };
    }
    unsafe { out.add(count).write_unaligned(T::default()) };
}

fn capture_device(index: u32) -> Option<(File, Capabilities)> {
    if index > 9 {
        return None;
    }
    capture_devices()
        .ok()?
        .iter()
        .filter_map(|path| open_capture(path))
        .nth(index as usize)
}

fn description(index: u32) -> Option<(String, String)> {
    let (_, caps) = capture_device(index)?;
    Some(format_description(&caps))
}

fn format_description(caps: &Capabilities) -> (String, String) {
    let trimmed = |bytes: &[u8]| {
        let end = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    let driver = trimmed(&caps.driver);
    let card = trimmed(&caps.card);
    let name = if card.is_empty() {
        driver.clone()
    } else {
        card
    };
    let version = caps.version;
    let version = format!(
        "{driver} {}.{}.{}",
        version >> 16,
        (version >> 8) & 255,
        version & 255
    );
    (name, version)
}

pub unsafe extern "win64" fn capGetDriverDescriptionA(
    index: u32,
    name: *mut u8,
    name_length: i32,
    version: *mut u8,
    version_length: i32,
) -> i32 {
    let Some((card, release)) = description(index) else {
        return 0;
    };
    let page = crate::kernel32::GetACP();
    let card = crate::kernel32::encode_code_page(&card, page, b'?').0;
    let release = crate::kernel32::encode_code_page(&release, page, b'?').0;
    unsafe {
        write(&card, name, name_length);
        write(&release, version, version_length);
    }
    1
}

pub unsafe extern "win64" fn capGetDriverDescriptionW(
    index: u32,
    name: *mut u16,
    name_length: i32,
    version: *mut u16,
    version_length: i32,
) -> i32 {
    let Some((card, release)) = description(index) else {
        return 0;
    };
    unsafe {
        write(&card.encode_utf16().collect::<Vec<_>>(), name, name_length);
        write(
            &release.encode_utf16().collect::<Vec<_>>(),
            version,
            version_length,
        );
    }
    1
}

#[repr(C)]
struct VideoFormat {
    kind: u32,
    pixels: [u64; 25],
}

impl VideoFormat {
    fn new() -> Self {
        Self {
            kind: 1,
            pixels: [0; 25],
        }
    }

    fn words(&self) -> &[u32] {
        unsafe { std::slice::from_raw_parts(self.pixels.as_ptr().cast(), 50) }
    }

    fn words_mut(&mut self) -> &mut [u32] {
        unsafe { std::slice::from_raw_parts_mut(self.pixels.as_mut_ptr().cast(), 50) }
    }

    fn ioctl(&mut self, file: &File, command: libc::c_ulong) -> bool {
        unsafe { libc::ioctl(file.as_raw_fd(), command, self) == 0 }
    }
}

const YUYV: u32 = u32::from_le_bytes(*b"YUYV");
const BGR24: u32 = u32::from_le_bytes(*b"BGR3");
const FORMATS: &[(u32, u32, u16)] = &[
    (YUYV, u32::from_le_bytes(*b"YUY2"), 16),
    (
        u32::from_le_bytes(*b"UYVY"),
        u32::from_le_bytes(*b"UYVY"),
        16,
    ),
    (
        u32::from_le_bytes(*b"MJPG"),
        u32::from_le_bytes(*b"MJPG"),
        24,
    ),
    (
        u32::from_le_bytes(*b"NV12"),
        u32::from_le_bytes(*b"NV12"),
        12,
    ),
    (BGR24, 0, 24),
];

fn bitmap_format(format: &VideoFormat) -> Option<[u8; 40]> {
    let words = format.words();
    let &(pixel, compression, bits) = FORMATS.iter().find(|entry| entry.0 == words[2])?;
    let height = i32::try_from(words[1]).ok()?;
    let height = if pixel == BGR24 { -height } else { height };
    let mut header = [0u8; 40];
    header[..4].copy_from_slice(&40u32.to_le_bytes());
    header[4..8].copy_from_slice(&i32::try_from(words[0]).ok()?.to_le_bytes());
    header[8..12].copy_from_slice(&height.to_le_bytes());
    header[12..14].copy_from_slice(&1u16.to_le_bytes());
    header[14..16].copy_from_slice(&bits.to_le_bytes());
    header[16..20].copy_from_slice(&compression.to_le_bytes());
    header[20..24].copy_from_slice(&words[5].to_le_bytes());
    Some(header)
}

fn video_format(header: &[u8; 40]) -> Option<VideoFormat> {
    let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    let width = i32::try_from(word(4)).ok()?;
    let height = (word(8) as i32).unsigned_abs();
    let planes = u16::from_le_bytes(header[12..14].try_into().unwrap());
    let bits = u16::from_le_bytes(header[14..16].try_into().unwrap());
    if word(0) < 40 || planes != 1 || width == 0 || height == 0 {
        return None;
    }
    let &(pixel, _, _) = FORMATS
        .iter()
        .find(|entry| entry.1 == word(16) && entry.2 == bits)?;
    let mut result = VideoFormat::new();
    result.words_mut()[..4].copy_from_slice(&[width as u32, height, pixel, 0]);
    Some(result)
}

fn capture_window_format(window: usize, message: u32, length: usize, buffer: isize) -> isize {
    const GET_FORMAT: libc::c_ulong = 0xc0d0_5604;
    const SET_FORMAT: libc::c_ulong = 0xc0d0_5605;
    const TRY_FORMAT: libc::c_ulong = 0xc0d0_5640;
    let device = WINDOWS
        .lock()
        .unwrap()
        .get(&window)
        .and_then(|state| state.device.clone());
    let Some(device) = device else {
        return 0;
    };
    let file = device.file.lock().unwrap();
    if message == 0x42c {
        let mut format = VideoFormat::new();
        if !format.ioctl(&file, GET_FORMAT) {
            return 0;
        }
        let Some(header) = bitmap_format(&format) else {
            return 0;
        };
        if buffer != 0 {
            if length < header.len() {
                return 0;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(header.as_ptr(), buffer as *mut u8, header.len())
            };
        }
        return header.len() as isize;
    }
    if buffer == 0 || length < 40 {
        return 0;
    }
    let header = unsafe { (buffer as *const [u8; 40]).read_unaligned() };
    let Some(mut format) = video_format(&header) else {
        return 0;
    };
    let original: [u32; 3] = format.words()[..3].try_into().unwrap();
    if !format.ioctl(&file, TRY_FORMAT) || format.words()[..3] != original {
        return 0;
    }
    device.stream.lock().unwrap().take();
    isize::from(format.ioctl(&file, SET_FORMAT) && format.words()[..3] == original)
}

struct ConnectedDevice {
    stream: Mutex<Option<(u64, MmapCapture)>>,
    file: Mutex<File>,
    caps: Capabilities,
    started: Instant,
}

#[repr(C)]
struct VideoHeader {
    data: *mut u8,
    capacity: u32,
    used: u32,
    timestamp: u32,
    user: usize,
    flags: u32,
    reserved: [usize; 4],
}

fn frame_ready(file: &File) -> bool {
    let mut wait = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    (unsafe { libc::poll(&mut wait, 1, 500) }) > 0 && wait.revents & libc::POLLIN != 0
}

const MMAP_MEMORY: u32 = 1;
const REQUEST_BUFFERS: libc::c_ulong = 0xc014_5608;
const QUERY_BUFFER: libc::c_ulong = 0xc058_5609;
const QUEUE_BUFFER: libc::c_ulong = 0xc058_560f;
const DEQUEUE_BUFFER: libc::c_ulong = 0xc058_5611;
const STREAM_ON: libc::c_ulong = 0x4004_5612;
const STREAM_OFF: libc::c_ulong = 0x4004_5613;

#[repr(C)]
struct BufferRequest {
    count: u32,
    kind: u32,
    memory: u32,
    capabilities: u32,
    flags: u8,
    reserved: [u8; 3],
}

#[repr(C)]
struct VideoBuffer {
    index: u32,
    kind: u32,
    bytes_used: u32,
    flags: u32,
    field: u32,
    timestamp: libc::timeval,
    timecode: [u32; 4],
    sequence: u32,
    memory: u32,
    // Single-plane MMAP uses the u32 offset member of this pointer-sized union.
    location: [u32; 2],
    length: u32,
    reserved: u32,
    request_fd: i32,
}

impl VideoBuffer {
    fn new(index: u32) -> Self {
        let mut buffer: Self = unsafe { std::mem::zeroed() };
        buffer.index = index;
        buffer.kind = VIDEO_CAPTURE;
        buffer.memory = MMAP_MEMORY;
        buffer
    }
}

const _: () = assert!(std::mem::size_of::<BufferRequest>() == 20);
const _: () = assert!(std::mem::size_of::<VideoBuffer>() == 88);
const _: () = assert!(std::mem::offset_of!(VideoBuffer, location) == 64);

struct MappedBuffer {
    address: usize,
    length: usize,
}

impl Drop for MappedBuffer {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.address as *mut libc::c_void, self.length) };
    }
}

struct MmapCapture {
    file: File,
    buffers: Vec<MappedBuffer>,
    started: bool,
}

impl MmapCapture {
    fn ioctl<T>(file: &File, command: libc::c_ulong, argument: &mut T) -> bool {
        loop {
            if unsafe { libc::ioctl(file.as_raw_fd(), command, argument as *mut T) } == 0 {
                return true;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return false;
            }
        }
    }

    fn request(count: u32) -> BufferRequest {
        BufferRequest {
            count,
            kind: VIDEO_CAPTURE,
            memory: MMAP_MEMORY,
            capabilities: 0,
            flags: 0,
            reserved: [0; 3],
        }
    }

    fn open(file: File) -> Option<Self> {
        let mut request = Self::request(4);
        if !Self::ioctl(&file, REQUEST_BUFFERS, &mut request) {
            return None;
        }
        let mut capture = Self {
            file,
            buffers: Vec::new(),
            started: false,
        };
        if !(1..=32).contains(&request.count) {
            return None;
        }
        for index in 0..request.count {
            let mut buffer = VideoBuffer::new(index);
            if !Self::ioctl(&capture.file, QUERY_BUFFER, &mut buffer) {
                return None;
            }
            let length = buffer.length as usize;
            if !(1..=MAX_FRAME_SIZE).contains(&length) {
                return None;
            }
            let address = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    capture.file.as_raw_fd(),
                    libc::off_t::from(buffer.location[0]),
                )
            };
            if address == libc::MAP_FAILED {
                return None;
            }
            capture.buffers.push(MappedBuffer {
                address: address as usize,
                length,
            });
            if !Self::ioctl(&capture.file, QUEUE_BUFFER, &mut VideoBuffer::new(index)) {
                return None;
            }
        }
        if !Self::ioctl(&capture.file, STREAM_ON, &mut { VIDEO_CAPTURE }) {
            return None;
        }
        capture.started = true;
        Some(capture)
    }

    fn read(&mut self) -> Option<Vec<u8>> {
        if !self.started || !frame_ready(&self.file) {
            return None;
        }
        let mut buffer = VideoBuffer::new(0);
        if !Self::ioctl(&self.file, DEQUEUE_BUFFER, &mut buffer) {
            return None;
        }
        let data = self.buffers.get(buffer.index as usize).and_then(|mapped| {
            let length = buffer.bytes_used as usize;
            if buffer.flags & 0x40 != 0 || !(1..=mapped.length).contains(&length) {
                return None;
            }
            let mut data = Vec::new();
            data.try_reserve_exact(length).ok()?;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    mapped.address as *const u8,
                    data.as_mut_ptr(),
                    length,
                );
                data.set_len(length);
            }
            Some(data)
        });
        if !Self::ioctl(
            &self.file,
            QUEUE_BUFFER,
            &mut VideoBuffer::new(buffer.index),
        ) {
            return None;
        }
        data
    }
}

impl Drop for MmapCapture {
    fn drop(&mut self) {
        if self.started {
            Self::ioctl(&self.file, STREAM_OFF, &mut { VIDEO_CAPTURE });
        }
        self.buffers.clear();
        Self::ioctl(&self.file, REQUEST_BUFFERS, &mut Self::request(0));
    }
}

fn read_frame(device: &ConnectedDevice, generation: u64) -> Option<Vec<u8>> {
    let features = device.caps.features();
    if features & VIDEO_CAPTURE == 0 {
        return None;
    }
    let mut file = device.file.lock().unwrap();
    if features & READWRITE == 0 {
        if features & STREAMING == 0 {
            return None;
        }
        let mut stream = device.stream.lock().unwrap();
        if stream
            .as_ref()
            .is_none_or(|(current, _)| *current != generation)
        {
            stream.take();
            *stream = Some((generation, MmapCapture::open(file.try_clone().ok()?)?));
        }
        return stream.as_mut()?.1.read();
    }
    let mut format = VideoFormat::new();
    if !format.ioctl(&file, 0xc0d0_5604) {
        return None;
    }
    let capacity = format.words()[5] as usize;
    if capacity == 0 || capacity > MAX_FRAME_SIZE {
        return None;
    }
    if !frame_ready(&file) {
        return None;
    }
    let mut data = Vec::new();
    data.try_reserve_exact(capacity).ok()?;
    data.resize(capacity, 0);
    let count = file.read(&mut data).ok()?;
    if count == 0 {
        return None;
    }
    data.truncate(count);
    Some(data)
}

pub(crate) struct MediaCapture {
    device: ConnectedDevice,
    pub format: CaptureFormat,
}

pub(crate) struct CaptureFormat {
    pub width: u32,
    pub height: u32,
    pub subtype: u32,
    pub stride: u32,
    pub capacity: u32,
}

impl MediaCapture {
    pub(crate) fn open(link: &str) -> Option<Self> {
        let path = Path::new(link);
        if path.parent() != Some(Path::new("/dev")) || video_number(path).is_none() {
            return None;
        }
        let (file, caps) = open_capture(path)?;
        let features = caps.features();
        if features & VIDEO_CAPTURE == 0 || features & (READWRITE | STREAMING) == 0 {
            return None;
        }
        let mut format = VideoFormat::new();
        if !format.ioctl(&file, 0xc0d0_5604) {
            return None;
        }
        let words = format.words();
        let (_, compression, _) = FORMATS.iter().find(|entry| entry.0 == words[2])?;
        if words[0] == 0 || words[1] == 0 || !(1..=128 * 1024 * 1024).contains(&words[5]) {
            return None;
        }
        Some(Self {
            format: CaptureFormat {
                width: words[0],
                height: words[1],
                subtype: if *compression == 0 { 20 } else { *compression },
                stride: words[4],
                capacity: words[5],
            },
            device: ConnectedDevice {
                stream: Mutex::new(None),
                file: Mutex::new(file),
                caps,
                started: Instant::now(),
            },
        })
    }

    pub(crate) fn enumerate() -> Vec<(String, String)> {
        capture_devices()
            .into_iter()
            .flatten()
            .filter_map(|path| {
                let link = path.to_str()?;
                let capture = Self::open(link)?;
                let (name, _) = format_description(&capture.device.caps);
                Some((link.to_owned(), name))
            })
            .collect()
    }

    pub(crate) fn read(&self, generation: u64) -> Option<Vec<u8>> {
        read_frame(&self.device, generation)
    }

    pub(crate) fn stop(&self, generation: u64) {
        if let Ok(mut stream) = self.device.stream.try_lock() {
            if stream
                .as_ref()
                .is_some_and(|(current, _)| *current == generation)
            {
                stream.take();
            }
        }
    }
}

fn grab_frame(window: usize) -> isize {
    let device = WINDOWS
        .lock()
        .unwrap()
        .get(&window)
        .and_then(|state| state.device.clone());
    let Some(device) = device else {
        return 0;
    };
    let Some(mut data) = read_frame(&device, 0) else {
        return 0;
    };
    let callback = {
        let windows = WINDOWS.lock().unwrap();
        let Some(state) = windows.get(&window).filter(|state| {
            state
                .device
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &device))
        }) else {
            return 0;
        };
        state.frame_callback
    };
    if callback != 0 {
        let mut header = VideoHeader {
            data: data.as_mut_ptr(),
            capacity: data.len() as u32,
            used: data.len() as u32,
            timestamp: device.started.elapsed().as_millis() as u32,
            user: 0,
            flags: 1, // VHDR_DONE
            reserved: [0; 4],
        };
        let callback: unsafe extern "win64" fn(usize, *mut VideoHeader) -> isize =
            unsafe { std::mem::transmute(callback) };
        unsafe { callback(window, &mut header) };
    }
    1
}

#[derive(Default)]
struct CaptureWindow {
    user_data: isize,
    device: Option<Arc<ConnectedDevice>>,
    frame_callback: usize,
}

static WINDOWS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, CaptureWindow>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

extern "win64" fn capture_proc(window: usize, message: u32, wp: usize, lp: isize) -> isize {
    const USER: u32 = 0x400;
    match message {
        1 => {
            WINDOWS
                .lock()
                .unwrap()
                .insert(window, CaptureWindow::default());
            0
        }
        0x405 => {
            let mut windows = WINDOWS.lock().unwrap();
            let Some(state) = windows.get_mut(&window) else {
                return 0;
            };
            state.frame_callback = lp as usize;
            1
        }
        0x43c | 0x43d => grab_frame(window),
        0x42c | 0x42d => capture_window_format(window, message, wp, lp),
        0x82 => {
            WINDOWS.lock().unwrap().remove(&window);
            crate::user32::DefWindowProcW(window, message, wp, lp)
        }
        message
            if (USER + 8..=USER + 13).contains(&message) || matches!(message, 0x470 | 0x471) =>
        {
            if message == USER + 10 {
                let Some((file, caps)) = u32::try_from(wp).ok().and_then(capture_device) else {
                    return 0;
                };
                let mut windows = WINDOWS.lock().unwrap();
                let Some(state) = windows.get_mut(&window) else {
                    return 0;
                };
                state.device = Some(Arc::new(ConnectedDevice {
                    stream: Mutex::new(None),
                    file: Mutex::new(file),
                    caps,
                    started: Instant::now(),
                }));
                return 1;
            }
            let mut windows = WINDOWS.lock().unwrap();
            let Some(state) = windows.get_mut(&window) else {
                return 0;
            };
            match message - USER {
                8 => return state.user_data,
                9 => {
                    state.user_data = lp;
                    return 1;
                }
                11 => return isize::from(state.device.take().is_some()),
                _ => {}
            }
            let Some(device) = &state.device else {
                return 0;
            };
            let (name, version) = format_description(&device.caps);
            drop(windows);
            if lp == 0 || wp == 0 {
                return 0;
            }
            let text = if matches!(message - USER, 12 | 112) {
                name
            } else {
                version
            };
            let limit = i32::try_from(wp).unwrap_or(i32::MAX);
            if message - USER >= 100 {
                let units = text.encode_utf16().collect::<Vec<_>>();
                unsafe { write(&units, lp as *mut u16, limit) };
            } else {
                let bytes =
                    crate::kernel32::encode_code_page(&text, crate::kernel32::GetACP(), b'?').0;
                unsafe { write(&bytes, lp as *mut u8, limit) };
            }
            1
        }
        _ => crate::user32::DefWindowProcW(window, message, wp, lp),
    }
}

pub unsafe extern "win64" fn capCreateCaptureWindowW(
    name: *const u16,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: usize,
    id: i32,
) -> usize {
    static CLASS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    let class = CLASS.get_or_init(|| {
        let name = "Mead.VideoCapture"
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>();
        let mut definition = [0usize; 10];
        definition[0] = 80;
        definition[1] = capture_proc as *const () as usize;
        definition[7] = 0;
        definition[8] = name.as_ptr() as usize;
        unsafe { crate::user32::RegisterClassExW(definition.as_ptr().cast()) };
        name
    });
    unsafe {
        crate::user32::CreateWindowExW(
            0,
            class.as_ptr(),
            name,
            style,
            x,
            y,
            width,
            height,
            parent,
            id as usize,
            0,
            0,
        )
    }
}

pub unsafe extern "win64" fn capCreateCaptureWindowA(
    name: *const u8,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: usize,
    id: i32,
) -> usize {
    let name = unsafe { crate::storage::ansi_path(name) };
    unsafe {
        capCreateCaptureWindowW(
            name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()),
            style,
            x,
            y,
            width,
            height,
            parent,
            id,
        )
    }
}
