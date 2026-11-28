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
    const DEVICE_CAPS: u32 = 0x8000_0000;
    const VIDEO_CAPTURE: u32 = 0x0000_0001;
    const VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let mut caps: Capabilities = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(file.as_raw_fd(), VIDIOC_QUERYCAP, &mut caps) } < 0 {
        return None;
    }
    let features = if caps.capabilities & DEVICE_CAPS == 0 {
        caps.capabilities
    } else {
        caps.device_caps
    };
    (features & (VIDEO_CAPTURE | VIDEO_CAPTURE_MPLANE) != 0).then_some((file, caps))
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
    isize::from(format.ioctl(&file, SET_FORMAT) && format.words()[..3] == original)
}

struct ConnectedDevice {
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

fn read_frame(device: &ConnectedDevice) -> Option<Vec<u8>> {
    const READWRITE: u32 = 0x0100_0000;
    let features = if device.caps.capabilities & 0x8000_0000 == 0 {
        device.caps.capabilities
    } else {
        device.caps.device_caps
    };
    if features & READWRITE == 0 {
        return None;
    }
    let mut file = device.file.lock().unwrap();
    let mut format = VideoFormat::new();
    if !format.ioctl(&file, 0xc0d0_5604) {
        return None;
    }
    let capacity = format.words()[5] as usize;
    if capacity == 0 || capacity > 128 * 1024 * 1024 {
        return None;
    }
    let mut wait = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut wait, 1, 500) } <= 0 || wait.revents & libc::POLLIN == 0 {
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
        let features = if caps.capabilities & 0x8000_0000 == 0 {
            caps.capabilities
        } else {
            caps.device_caps
        };
        if features & 0x0100_0001 != 0x0100_0001 {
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

    pub(crate) fn read(&self) -> Option<Vec<u8>> {
        read_frame(&self.device)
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
    let Some(mut data) = read_frame(&device) else {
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
