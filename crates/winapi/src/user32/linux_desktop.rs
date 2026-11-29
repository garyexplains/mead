//! Process-local Win32 window stations and desktops.

use mead_rt as rt;
use std::{
    cell::Cell,
    collections::HashMap,
    ptr,
    sync::{LazyLock, Mutex},
};

const DEFAULT_STATION: usize = 0x2_0090;
const DEFAULT_DESKTOP: usize = 0x2_0091;
const CHILD_STATION: &str = "MEAD_ISOLATED_WINDOW_STATION";
const CHILD_DESKTOP: &str = "MEAD_ISOLATED_DESKTOP";
const WINDOW_OBJECT: u32 = 7;
const DACL_INFORMATION: u32 = 4;
const LABEL_INFORMATION: u32 = 0x10;
const WRITE_OWNER: u32 = 0x0008_0000;

#[derive(Clone, Copy)]
struct MandatoryLabel {
    integrity: u32,
    policy: u32,
}

impl MandatoryLabel {
    fn acl(self) -> [u8; 28] {
        let mut acl = [0u8; 28];
        acl[..12].copy_from_slice(&[2, 0, 28, 0, 1, 0, 0, 0, 0x11, 0, 20, 0]);
        acl[12..16].copy_from_slice(&self.policy.to_le_bytes());
        acl[16..24].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 16]);
        acl[24..28].copy_from_slice(&self.integrity.to_le_bytes());
        acl
    }

    fn allows_full_access(self, integrity: u32) -> bool {
        integrity >= self.integrity || self.policy == 0
    }
}

struct Object {
    name: String,
    station: Option<usize>,
    interactive: bool,
    access: u32,
    dacl: Option<Vec<u8>>,
    label: Option<MandatoryLabel>,
}

struct Objects {
    entries: HashMap<usize, Object>,
    station: usize,
    next: usize,
    threads: HashMap<u32, usize>,
}

static OBJECTS: LazyLock<Mutex<Objects>> = LazyLock::new(|| {
    let isolated = std::env::var(CHILD_STATION)
        .ok()
        .zip(std::env::var(CHILD_DESKTOP).ok());
    let interactive = isolated.is_none();
    let (station, desktop) = isolated.unwrap_or_else(|| ("WinSta0".into(), "Default".into()));
    Mutex::new(Objects {
        entries: [
            (
                DEFAULT_STATION,
                Object {
                    name: station,
                    station: None,
                    interactive,
                    access: u32::MAX,
                    dacl: None,
                    label: None,
                },
            ),
            (
                DEFAULT_DESKTOP,
                Object {
                    name: desktop,
                    station: Some(DEFAULT_STATION),
                    interactive,
                    access: u32::MAX,
                    dacl: None,
                    label: None,
                },
            ),
        ]
        .into(),
        station: DEFAULT_STATION,
        next: 0x6800_0000,
        threads: HashMap::new(),
    })
});

struct ThreadDesktop(Cell<usize>);
impl Drop for ThreadDesktop {
    fn drop(&mut self) {
        if self.0.get() != DEFAULT_DESKTOP {
            OBJECTS
                .lock()
                .unwrap()
                .threads
                .remove(&crate::kernel32::GetCurrentThreadId());
        }
    }
}
thread_local! {
    static DESKTOP: ThreadDesktop = const { ThreadDesktop(Cell::new(DEFAULT_DESKTOP)) };
}

fn fail(error: u32) -> usize {
    rt::set_guest_last_error(error);
    0
}

pub(super) fn current() -> usize {
    DESKTOP.with(|desktop| desktop.0.get())
}

pub(super) fn window_owner_is_on_current_desktop(thread: u32) -> bool {
    let desktop = OBJECTS
        .lock()
        .unwrap()
        .threads
        .get(&thread)
        .copied()
        .unwrap_or(DEFAULT_DESKTOP);
    desktop == current()
}

pub(crate) fn interactive() -> bool {
    OBJECTS
        .lock()
        .unwrap()
        .entries
        .get(&current())
        .is_some_and(|object| object.interactive)
}

pub extern "win64" fn GetProcessWindowStation() -> usize {
    OBJECTS.lock().unwrap().station
}

pub extern "win64" fn GetThreadDesktop(thread: u32) -> usize {
    if thread == crate::kernel32::GetCurrentThreadId() {
        return current();
    }
    OBJECTS
        .lock()
        .unwrap()
        .threads
        .get(&thread)
        .copied()
        .unwrap_or_else(|| fail(87))
}

pub extern "win64" fn SetProcessWindowStation(station: usize) -> i32 {
    use crate::kernel32::linux_jobs::{restricts_ui, UI_DESKTOP};
    if restricts_ui(UI_DESKTOP) {
        return 0;
    }
    // An isolated process may only select stations in its own object table.
    let mut objects = OBJECTS.lock().unwrap();
    if !objects
        .entries
        .get(&station)
        .is_some_and(|object| object.station.is_none())
    {
        return fail(6) as i32;
    }
    objects.station = station;
    1
}

pub extern "win64" fn SetThreadDesktop(desktop: usize) -> i32 {
    use crate::kernel32::linux_jobs::{restricts_ui, UI_DESKTOP};
    if restricts_ui(UI_DESKTOP) {
        return 0;
    }
    if desktop == current() {
        return 1;
    }
    if OBJECTS.lock().unwrap().entries[&DEFAULT_DESKTOP].interactive {
        // Desktop assignment on an interactive host process would expose its
        // display connection to another guest desktop.
        return fail(50) as i32;
    }
    let thread = crate::kernel32::GetCurrentThreadId();
    if super::linux_win_events::thread_has_hooks(thread) || super::WINDOWS
        .lock()
        .unwrap()
        .iter()
        .any(|window| window.owner_thread == thread)
    {
        return fail(170) as i32;
    }
    let mut objects = OBJECTS.lock().unwrap();
    if !objects
        .entries
        .get(&desktop)
        .is_some_and(|object| object.station == Some(objects.station))
    {
        return fail(6) as i32;
    }
    let integrity = crate::kernel32::linux_tokens::effective_integrity();
    if objects.entries[&desktop].label.is_some_and(|label| !label.allows_full_access(integrity)) {
        return fail(5) as i32;
    }
    if desktop == DEFAULT_DESKTOP {
        objects.threads.remove(&thread);
    } else {
        objects.threads.insert(thread, desktop);
    }
    DESKTOP.with(|value| value.0.set(desktop));
    1
}

const STATION_ACCESS: u32 = 0x000f_037f;
const DESKTOP_ACCESS: u32 = 0x000f_01ff;
const READ_CONTROL: u32 = 0x0002_0000;

// The guest has a single local identity. The DACL grants that identity access
// to its own object and grants no access to other principals.
fn descriptor(station: bool) -> [u8; 64] {
    let mut bytes = [0u8; 64];
    bytes[0] = 1;
    bytes[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
    bytes[16..20].copy_from_slice(&20u32.to_le_bytes());
    bytes[20] = 2;
    bytes[22..24].copy_from_slice(&44u16.to_le_bytes());
    bytes[24..26].copy_from_slice(&1u16.to_le_bytes());
    bytes[30..32].copy_from_slice(&36u16.to_le_bytes());
    let access = if station {
        STATION_ACCESS
    } else {
        DESKTOP_ACCESS
    };
    bytes[32..36].copy_from_slice(&access.to_le_bytes());
    bytes[36..].copy_from_slice(&crate::kernel32::GUEST_USER_SID);
    bytes
}

unsafe fn security_dacl(attributes: *const u8, station: bool) -> Result<Option<Vec<u8>>, u32> {
    if attributes.is_null() {
        return Ok(None);
    }
    if unsafe { attributes.cast::<u32>().read_unaligned() } < 24 {
        return Err(87);
    }
    let supplied = unsafe { attributes.add(8).cast::<*const u8>().read_unaligned() };
    if supplied.is_null() {
        return Ok(None);
    }
    unsafe {
        crate::advapi32::security_descriptor::copy_desktop_dacl(
            supplied,
            &descriptor(station)[20..],
        )
    }
    .map(Some)
    .ok_or(50)
}

fn create(name: Option<String>, station: bool, desired: u32, dacl: Option<Vec<u8>>) -> usize {
    use crate::kernel32::linux_jobs::{restricts_ui, UI_DESKTOP};
    if restricts_ui(UI_DESKTOP) {
        return 0;
    }
    let limit = if station {
        STATION_ACCESS
    } else {
        DESKTOP_ACCESS
    };
    let generic = desired & 0xf000_0000;
    let mut access = desired & !0xf200_0000;
    if generic & 0x1000_0000 != 0 || desired & 0x0200_0000 != 0 {
        access |= limit;
    }
    if generic & 0x8000_0000 != 0 {
        access |= READ_CONTROL | if station { 0x0303 } else { 0x0041 };
    }
    if generic & 0x6000_0000 != 0 || access & !limit != 0 {
        return fail(5);
    }
    let mut objects = OBJECTS.lock().unwrap();
    let handle = objects.next;
    let name = name.unwrap_or_else(|| format!("Mead-{handle:x}"));
    if name.is_empty() || name.contains('\\') || name.contains('/') {
        return fail(123);
    }
    let parent = (!station).then_some(objects.station);
    if parent.is_some_and(|parent| objects.entries[&parent].access & 8 == 0) {
        return fail(5);
    }
    if objects
        .entries
        .values()
        .any(|object| object.station == parent && object.name.eq_ignore_ascii_case(&name))
    {
        return fail(183);
    }
    objects.next += 1;
    objects.entries.insert(
        handle,
        Object {
            name,
            station: parent,
            interactive: false,
            access,
            dacl,
            label: None,
        },
    );
    rt::set_guest_last_error(0);
    handle
}

pub unsafe extern "win64" fn CreateWindowStationW(
    name: *const u16,
    flags: u32,
    access: u32,
    attributes: *const u8,
) -> usize {
    if flags != 0 {
        return fail(50);
    }
    let dacl = match unsafe { security_dacl(attributes, true) } {
        Ok(dacl) => dacl,
        Err(error) => return fail(error),
    };
    create(unsafe { rt::wide_to_string(name) }, true, access, dacl)
}

pub unsafe extern "win64" fn CreateDesktopW(
    name: *const u16,
    device: *const u16,
    devmode: usize,
    flags: u32,
    access: u32,
    attributes: *const u8,
) -> usize {
    if !device.is_null() || devmode != 0 || flags != 0 {
        return fail(50);
    }
    let Some(name) = (unsafe { rt::wide_to_string(name) }) else {
        return fail(87);
    };
    if access & (2 | 0x1000_0000 | 0x0200_0000) == 0 {
        return fail(5);
    }

    let dacl = match unsafe { security_dacl(attributes, false) } {
        Ok(dacl) => dacl,
        Err(error) => return fail(error),
    };
    create(Some(name), false, access, dacl)
}

fn close(handle: usize, station: bool) -> i32 {
    let mut objects = OBJECTS.lock().unwrap();
    if !objects
        .entries
        .get(&handle)
        .is_some_and(|object| object.station.is_none() == station)
    {
        return fail(6) as i32;
    }
    if handle == DEFAULT_DESKTOP
        || handle == DEFAULT_STATION
        || handle == objects.station
        || objects.threads.values().any(|value| *value == handle)
        || objects
            .entries
            .values()
            .any(|entry| entry.station == Some(handle))
    {
        return fail(170) as i32;
    }
    objects.entries.remove(&handle);
    1
}

pub extern "win64" fn CloseWindowStation(station: usize) -> i32 {
    close(station, true)
}

pub extern "win64" fn CloseDesktop(desktop: usize) -> i32 {
    close(desktop, false)
}

pub unsafe extern "win64" fn GetUserObjectInformationW(
    handle: usize,
    index: i32,
    output: *mut u8,
    capacity: u32,
    needed: *mut u32,
) -> i32 {
    let objects = OBJECTS.lock().unwrap();
    let Some(object) = objects.entries.get(&handle) else {
        return fail(6) as i32;
    };
    let text = match index {
        1 => "",
        2 => object.name.as_str(),
        3 if object.station.is_none() => "WindowStation",
        3 => "Desktop",
        _ => return fail(87) as i32,
    };
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    let size = if index == 1 {
        12
    } else {
        (units.len() * 2) as u32
    };
    if !needed.is_null() {
        unsafe { needed.write_unaligned(size) };
    }
    if output.is_null() || capacity < size {
        return fail(122) as i32;
    }
    if index == 1 {
        let visible = object.interactive
            && object.station.is_none()
            && (std::env::var_os("DISPLAY").is_some()
                || std::env::var_os("WAYLAND_DISPLAY").is_some());
        unsafe {
            output
                .cast::<[u32; 3]>()
                .write_unaligned([0, 0, u32::from(visible)])
        };
    } else {
        unsafe { ptr::copy_nonoverlapping(units.as_ptr(), output.cast::<u16>(), units.len()) };
    }
    1
}

pub(crate) unsafe fn set_label(handle: usize, sacl: *const u8) -> u32 {
    use crate::advapi32::security_descriptor::{GetAce, GetAclInformation};
    let mut objects = OBJECTS.lock().unwrap();
    let Some(object) = objects.entries.get_mut(&handle) else { return 6 };
    if object.station.is_none() || object.interactive {
        return 50;
    }
    if object.access & WRITE_OWNER == 0 {
        return 5;
    }
    let mut info = [0u32; 3];
    let mut ace = 0;
    if unsafe { GetAclInformation(sacl, info.as_mut_ptr().cast(), 12, 2) } == 0
        || info[0] != 1
        || unsafe { GetAce(sacl, 0, &mut ace) } == 0
    {
        return 1336;
    }
    let ace = ace as *const u8;
    if unsafe { ace.cast::<[u8; 4]>().read_unaligned() } != [0x11, 0, 20, 0]
        || unsafe { ace.add(8).cast::<[u8; 8]>().read_unaligned() } != [1, 1, 0, 0, 0, 0, 0, 16]
    {
        return 1336;
    }
    let policy = unsafe { ace.add(4).cast::<u32>().read_unaligned() };
    let integrity = unsafe { ace.add(16).cast::<u32>().read_unaligned() };
    if policy & !7 != 0 {
        return 1336;
    }
    let caller = crate::kernel32::linux_tokens::effective_integrity();
    if integrity > caller || object.label.is_some_and(|label| label.integrity > caller) {
        return 5;
    }
    object.label = Some(MandatoryLabel { integrity, policy });
    if mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD") {
        rt::log!(format_args!("Desktop {handle:#x} integrity={integrity:#x}, policy={policy:#x}"));
    }
    0
}

pub(crate) unsafe fn get_security(
    handle: usize,
    kind: u32,
    information: u32,
    dacl: *mut usize,
    sacl: *mut usize,
    output: *mut usize,
) -> Option<u32> {
    if kind != WINDOW_OBJECT {
        return None;
    }
    let objects = OBJECTS.lock().unwrap();
    let Some(object) = objects.entries.get(&handle) else {
        return Some(6);
    };
    if information == 0
        || information & !(DACL_INFORMATION | LABEL_INFORMATION) != 0
        || output.is_null()
    {
        return Some(50);
    }
    if object.access & READ_CONTROL == 0 {
        return Some(5);
    }
    if object.label.is_some_and(|label| {
        label.policy & 2 != 0
            && crate::kernel32::linux_tokens::effective_integrity() < label.integrity
    }) {
        return Some(5);
    }
    let default = descriptor(object.station.is_none());
    let mut data = vec![0u8; 20];
    data[0] = 1;
    let mut control = 0x8000u16; // SE_SELF_RELATIVE
    let mut dacl_offset = 0;
    let mut sacl_offset = 0;
    if information & DACL_INFORMATION != 0 {
        control |= 4;
        dacl_offset = data.len();
        data[16..20].copy_from_slice(&(dacl_offset as u32).to_le_bytes());
        data.extend_from_slice(object.dacl.as_deref().unwrap_or(&default[20..]));
    }
    if let Some(label) = object.label.filter(|_| information & LABEL_INFORMATION != 0) {
        control |= 0x10;
        sacl_offset = data.len();
        data[12..16].copy_from_slice(&(sacl_offset as u32).to_le_bytes());
        data.extend_from_slice(&label.acl());
    }
    data[2..4].copy_from_slice(&control.to_le_bytes());
    let address = crate::kernel32::LocalAlloc(0, data.len());
    if address == 0 {
        return Some(8);
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), address as *mut u8, data.len());
        output.write_unaligned(address);
        if !dacl.is_null() && dacl_offset != 0 {
            dacl.write_unaligned(address + dacl_offset);
        }
        if !sacl.is_null() && sacl_offset != 0 {
            sacl.write_unaligned(address + sacl_offset);
        }
    }
    Some(0)
}

/// Resolve the desktop before creating a child. Only the interactive default
/// may use Mead's existing unconfined launcher.
pub(crate) fn child_desktop(name: Option<&str>, integrity: u32) -> Result<Option<(String, String)>, u32> {
    let objects = OBJECTS.lock().unwrap();
    let desktop = match name.filter(|name| !name.is_empty()) {
        None => current(),
        Some(name) => {
            let (station, desktop) = if let Some((station, desktop)) = name.split_once('\\') {
                let station = objects
                    .entries
                    .iter()
                    .find_map(|(&handle, entry)| {
                        (entry.station.is_none() && entry.name.eq_ignore_ascii_case(station))
                            .then_some(handle)
                    })
                    .ok_or(2u32)?;
                (station, desktop)
            } else {
                (objects.station, name)
            };
            objects
                .entries
                .iter()
                .find_map(|(&handle, entry)| {
                    (entry.station == Some(station) && entry.name.eq_ignore_ascii_case(desktop))
                        .then_some(handle)
                })
                .ok_or(2u32)?
        }
    };
    let entry = objects.entries.get(&desktop).ok_or(6u32)?;
    if entry.label.is_some_and(|label| !label.allows_full_access(integrity)) {
        return Err(5);
    }
    if entry.interactive {
        return Ok(None);
    }
    let station = entry
        .station
        .and_then(|station| objects.entries.get(&station))
        .ok_or(6u32)?;
    Ok(Some((station.name.clone(), entry.name.clone())))
}

// Chromium distributions put runtime assets beside the executable or in a
// sibling version directory. Export only known files from recognized bundles.
fn chromium_assets(image: &std::path::Path, renderer: bool) -> Vec<(std::fs::File, std::path::PathBuf)> {
    use std::{
        ffi::CString,
        fs::{File, OpenOptions},
        os::{fd::{AsRawFd, FromRawFd}, unix::fs::OpenOptionsExt},
        path::Path,
    };
    const NONBLOCK: i32 = 0x800;
    const DIRECTORY: i32 = 0x1_0000;
    const NOFOLLOW: i32 = 0x2_0000;
    const CLOEXEC: i32 = 0x8_0000;
    const FILES: &[&str] = &[
        "chrome_100_percent.pak", "chrome_200_percent.pak", "resources.pak",
        "snapshot_blob.bin", "v8_context_snapshot.bin", "d3dcompiler_47.dll",
        "dxcompiler.dll", "dxil.dll", "ffmpeg.dll", "libEGL.dll", "libGLESv2.dll",
        "vk_swiftshader.dll", "vk_swiftshader_icd.json", "vulkan-1.dll",
    ];
    unsafe extern "C" {
        fn openat(directory: i32, name: *const i8, flags: i32, ...) -> i32;
    }
    fn open_relative(directory: &File, name: &str, extra: i32) -> Option<File> {
        let name = CString::new(name).ok()?;
        let fd = unsafe {
            openat(directory.as_raw_fd(), name.as_ptr(), CLOEXEC | NOFOLLOW | NONBLOCK | extra)
        };
        (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
    }
    fn regular_file(directory: &File, name: &str) -> Option<File> {
        let file = open_relative(directory, name, 0)?;
        file.metadata().ok()?.is_file().then_some(file)
    }
    fn bundle(directory: &File, target: &Path, assets: &mut Vec<(File, std::path::PathBuf)>) {
        let Some(icu) = regular_file(directory, "icudtl.dat") else { return };
        assets.push((icu, target.join("icudtl.dat")));
        assets.extend(FILES.iter().filter_map(|&name| {
            Some((regular_file(directory, name)?, target.join(name)))
        }));
    }
    let Some(parent) = image.parent() else { return Vec::new() };
    let Ok(root) = OpenOptions::new().read(true).custom_flags(DIRECTORY | NOFOLLOW).open(parent)
        else { return Vec::new() };
    let target = Path::new("/image");
    let mut assets = Vec::new();
    bundle(&root, target, &mut assets);
    if let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !(8..=64).contains(&name.len()) || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(directory) = open_relative(&root, name, DIRECTORY) {
                bundle(&directory, &target.join(name), &mut assets);
            }
        }
    }
    if renderer && !assets.is_empty() {
        let font_target = Path::new("/tmp/home/.mead/C/Windows/Fonts");
        assets.extend(super::linux_fonts::fonts().iter().filter_map(|font| {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(NOFOLLOW | NONBLOCK)
                .open(&font.path)
                .ok()?;
            file.metadata().ok()?.is_file().then(|| (file, font_target.join(&font.filename)))
        }));
    }
    assets
}

pub fn chromium_has_software_graphics(image: &std::path::Path) -> bool {
    let assets = chromium_assets(image, false);
    let contains = |path: &std::path::Path| assets.iter().any(|(_, target)| target == path);
    assets.iter().any(|(_, target)| {
        target.file_name().is_some_and(|name| name == "vk_swiftshader.dll")
            && target.parent().is_some_and(|directory| {
                ["libEGL.dll", "libGLESv2.dll", "vk_swiftshader_icd.json"]
                    .iter().all(|name| contains(&directory.join(name)))
            })
    })
}

// Isolated graphics processes receive a socket capability from the browser.
// The browser resolves guest window tokens against its own X11 window table
// and returns dimensions without exposing the X11 display or window ID.
static PRESENTATION: std::sync::OnceLock<Mutex<std::os::unix::net::UnixStream>> =
    std::sync::OnceLock::new();

pub(crate) fn receive_presentation_channel(fd: std::os::fd::OwnedFd) -> std::io::Result<()> {
    let channel = std::os::unix::net::UnixStream::from(fd);
    channel.peer_addr()?;
    PRESENTATION.set(Mutex::new(channel))
        .map_err(|_| std::io::ErrorKind::InvalidData.into())
}

pub(crate) fn presentation_extent(hwnd: usize) -> Option<(u32, u32)> {
    use std::io::{Read, Write};
    let mut channel = PRESENTATION.get()?.lock().ok()?;
    channel.write_all(&[1]).ok()?;
    channel.write_all(&hwnd.to_le_bytes()).ok()?;
    let mut bytes = [0; 8];
    channel.read_exact(&mut bytes).ok()?;
    let width = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    let height = u32::from_le_bytes(bytes[4..].try_into().ok()?);
    (width != 0 && height != 0).then_some((width, height))
}

pub(crate) fn has_presentation_channel() -> bool {
    PRESENTATION.get().is_some()
}

pub(crate) fn presentation_pixel_count(width: u32, height: u32) -> Option<usize> {
    if !(1..=4096).contains(&width) || !(1..=4096).contains(&height) {
        return None;
    }
    Some(width as usize * height as usize)
}

pub(crate) fn present_browser_frame(hwnd: usize, width: u32, height: u32, pixels: &[u32]) -> Option<()> {
    use std::io::{Read, Write};
    if presentation_pixel_count(width, height)? != pixels.len() {
        return None;
    }
    let mut channel = PRESENTATION.get()?.lock().ok()?;
    channel.write_all(&[2]).ok()?;
    channel.write_all(&hwnd.to_le_bytes()).ok()?;
    channel.write_all(&width.to_le_bytes()).ok()?;
    channel.write_all(&height.to_le_bytes()).ok()?;
    let mut reply = [0];
    channel.read_exact(&mut reply).ok()?;
    if reply != [1] {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(pixels.as_ptr().cast::<u8>(), pixels.len() * 4) };
    channel.write_all(bytes).ok()?;
    channel.read_exact(&mut reply).ok()?;
    (reply == [1]).then_some(())
}

fn browser_extent(hwnd: usize) -> Option<(u32, u32)> {
    let windows = super::WINDOWS.lock().unwrap();
    let window = windows.iter().find(|window| window.hwnd == hwnd && !window.destroying)?;
    mead_host::linux_x11::window_xid(hwnd)?;
    let [left, top, right, bottom] = super::linux_gdi::client_rect(window);
    let width = right.saturating_sub(left).max(0) as u32;
    let height = bottom.saturating_sub(top).max(0) as u32;
    Some((width, height))
}

fn serve_presentation(mut channel: std::os::unix::net::UnixStream) -> std::io::Result<()> {
    use std::io::{Read, Write};
    loop {
        let mut operation = [0];
        channel.read_exact(&mut operation)?;
        let mut bytes = [0; size_of::<usize>()];
        channel.read_exact(&mut bytes)?;
        let hwnd = usize::from_le_bytes(bytes);
        match operation {
            [1] => {
                let (width, height) = browser_extent(hwnd).unwrap_or_default();
                channel.write_all(&width.to_le_bytes())?;
                channel.write_all(&height.to_le_bytes())?;
            }
            [2] => {
                let mut extent = [0; 8];
                channel.read_exact(&mut extent)?;
                let width = u32::from_le_bytes(extent[..4].try_into().unwrap());
                let height = u32::from_le_bytes(extent[4..].try_into().unwrap());
                let count = presentation_pixel_count(width, height)
                    .filter(|_| browser_extent(hwnd) == Some((width, height)));
                channel.write_all(&[u8::from(count.is_some())])?;
                let Some(count) = count else { continue };
                let mut pixels = vec![0u32; count];
                let bytes = unsafe { std::slice::from_raw_parts_mut(pixels.as_mut_ptr().cast::<u8>(), count * 4) };
                channel.read_exact(bytes)?;
                let shown = browser_extent(hwnd) == Some((width, height))
                    && mead_host::linux_x11::present_guest_rgb(hwnd, width, height, &pixels);
                channel.write_all(&[u8::from(shown)])?;
            }
            _ => return Err(std::io::ErrorKind::InvalidData.into()),
        }
    }
}

pub(crate) fn launch_isolated(
    launcher: &std::path::Path,
    image: &std::path::Path,
    arguments: &[String],
    station: &str,
    desktop: &str,
    suspended: bool,
    restrict_child_processes: bool,
    commit_limit: Option<usize>,
    ui_restrictions: u32,
    token: Option<&crate::kernel32::linux_tokens::Token>,
    environment: Option<&[u16]>,
    objects: Vec<(usize, u32, std::os::fd::OwnedFd)>,
) -> Result<(std::process::Child, Option<crate::kernel32::linux_startup_gate::Gate>, usize), u32> {
    use std::io::{BufRead, BufReader};
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    use std::process::{Command, Stdio};

    let filename = image.file_name().ok_or(123u32)?;
    let guest_image = std::path::Path::new("/image").join(filename);
    let trace_child = mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD");
    let mut command = Command::new("/usr/bin/bwrap");
    command.env_clear().current_dir("/").args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/tmp/home",
        "--dir",
        "/image",
        "--ro-bind-try",
        "/usr/lib",
        "/usr/lib",
        "--ro-bind-try",
        "/usr/lib64",
        "/usr/lib64",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--setenv",
        "HOME",
        "/tmp/home",
        "--setenv",
        "MEAD_CONFIG_DIR",
        "/tmp/home/.mead",
        "--setenv",
        "MEAD_QUIET",
        if trace_child { "0" } else { "1" },
        "--setenv",
        CHILD_STATION,
        station,
        "--setenv",
        CHILD_DESKTOP,
        desktop,
        "--info-fd",
        "1",
    ]);
    // Expose only the host software Vulkan driver to isolated guests. The
    // manifest points into the read-only library mounts and needs no GPU node.
    if let Some(manifest) = [
        "/usr/share/vulkan/icd.d/lvp_icd.json",
        "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json",
        "/etc/vulkan/icd.d/lvp_icd.x86_64.json",
    ].into_iter().find(|path| std::path::Path::new(path).is_file()) {
        command.args([
            "--ro-bind", manifest, "/mead-software-vulkan.json",
            "--setenv", "VK_ICD_FILENAMES", "/mead-software-vulkan.json",
        ]);
    }
    if restrict_child_processes {
        command.args(["--setenv", crate::kernel32::CHILD_PROCESS_RESTRICTED_ENV, "1"]);
    }
    crate::kernel32::inherit_process_affinity(&mut command, true);
    if trace_child {
        command.args(["--setenv", "MEAD_TRACE_ISOLATED_CHILD", "1"]);
    }
    if trace_child && mead_rt::trace_enabled("MEAD_TRACE_VIRTUAL_MEMORY") {
        command.args(["--setenv", "MEAD_TRACE_VIRTUAL_MEMORY", "1"]);
    }
    if ui_restrictions != 0 {
        command.args(["--setenv", crate::kernel32::linux_jobs::UI_RESTRICTIONS_ENV])
            .arg(ui_restrictions.to_string());
    }
    if let Some(limit) = commit_limit {
        command.args(["--setenv", crate::kernel32::COMMIT_LIMIT_ENV])
            .arg(limit.to_string());
    }
    let presentation = if interactive() && arguments.iter().any(|arg| arg == "--type=gpu-process") {
        Some(std::os::unix::net::UnixStream::pair().map_err(|error| crate::storage::file_error(&error))?)
    } else {
        None
    };
    let (mut gate, stdin) = if suspended || commit_limit.is_some() || token.is_some() || environment.is_some() || presentation.is_some() || !objects.is_empty() {
        let (gate, stdin) = crate::kernel32::linux_startup_gate::Gate::new()
            .map_err(|error| crate::storage::file_error(&error))?;
        command.args(["--setenv", crate::kernel32::linux_startup_gate::ENV, "1"]);
        (Some(gate), stdin)
    } else {
        (None, Stdio::null())
    };
    let assets = chromium_assets(image, arguments.iter().any(|arg| arg == "--type=renderer"));
    for (file, destination) in &assets {
        command.arg("--ro-bind-fd").arg(file.as_raw_fd().to_string()).arg(destination);
    }
    let asset_fds: Vec<_> = assets.iter().map(|(file, _)| file.as_raw_fd()).collect();
    command
        .arg("--ro-bind")
        .arg(launcher)
        .arg("/mead")
        .arg("--ro-bind")
        .arg(image)
        .arg(&guest_image)
        .args(["--chdir", "/image", "--", "/mead", "run"])
        .arg(&guest_image)
        .args(arguments)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(if cfg!(debug_assertions) { Stdio::piped() } else { Stdio::inherit() });

    // Keep only the selected read-only asset descriptors across exec.
    // Rust's spawn error channel still works until exec.
    unsafe {
        command.pre_exec(move || {
            unsafe extern "C" {
                fn close_range(first: u32, last: u32, flags: i32) -> i32;
                fn fcntl(fd: i32, command: i32, ...) -> i32;
            }
            if close_range(3, u32::MAX, 4) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for &fd in &asset_fds {
                if fcntl(fd, 2, 0) != 0 { // F_SETFD
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| {
        eprintln!("error: cannot start isolated Mead process: {error}");
        50u32
    })?;
    #[cfg(debug_assertions)]
    let mut diagnostics = BufReader::new(child.stderr.take().unwrap());
    let mut status = BufReader::new(child.stdout.take().unwrap());
    let mut setup_message = String::new();
    let ready = status.read_line(&mut setup_message).is_ok()
        && setup_message.trim_start().starts_with('{');
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        #[cfg(debug_assertions)]
        if setup_message.trim().is_empty() {
            let _ = diagnostics.read_line(&mut setup_message);
        }
        eprintln!("error: cannot set up isolated Mead process: {}", setup_message.trim());
        return Err(50);
    }
    // Drain the setup JSON without waiting for the runner to exit.
    while !setup_message.trim_end().ends_with('}') {
        setup_message.clear();
        if !matches!(status.read_line(&mut setup_message), Ok(n) if n != 0) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(50);
        }
    }
    #[cfg(debug_assertions)]
    {
        let child_id = child.id();
        std::thread::spawn(move || {
            if trace_child {
                for line in diagnostics.lines().map_while(Result::ok) {
                    eprintln!("[isolated {child_id}] {line}");
                }
            } else {
                let _ = std::io::copy(&mut diagnostics, &mut std::io::sink());
            }
        });
    }
    let mut peb = 0;
    if let Some(channel) = &mut gate {
        let prepared = token.map_or(Ok(()), |token| channel.send_primary_token(token))
            .and_then(|()| environment.map_or(Ok(()), |block| channel.send_environment(block)))
            .and_then(|()| {
                if let Some((broker, guest)) = presentation {
                    channel.send_presentation_channel(guest.into())?;
                    std::thread::Builder::new().name("mead-presentation".into()).spawn(move || {
                        let _ = serve_presentation(broker);
                    })?;
                }
                Ok(())
            })
            .and_then(|()| objects.into_iter().try_for_each(|(handle, access, descriptor)| {
                channel.send_object(handle, access, descriptor)
            }))
            .and_then(|()| channel.prepare()).and_then(|address| {
            peb = address;
            if suspended { Ok(()) } else { channel.release() }
        });
        if let Err(error) = prepared {
            let _ = child.kill();
            let _ = child.wait();
            return Err(crate::storage::file_error(&error));
        }
    }
    Ok((child, gate, peb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presentation_channel_rejects_unknown_windows() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let (broker, mut guest) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || serve_presentation(broker));
        guest.write_all(&[1]).unwrap();
        guest.write_all(&usize::MAX.to_le_bytes()).unwrap();
        let mut extent = [0xff; 8];
        guest.read_exact(&mut extent).unwrap();
        assert_eq!(extent, [0; 8]);
        guest.write_all(&[2]).unwrap();
        guest.write_all(&usize::MAX.to_le_bytes()).unwrap();
        guest.write_all(&4096u32.to_le_bytes()).unwrap();
        guest.write_all(&4096u32.to_le_bytes()).unwrap();
        let mut reply = [0xff];
        guest.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0]);
        drop(guest);
        assert_eq!(
            worker.join().unwrap().unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn private_desktop_preserves_a_restricted_code_deny_entry() {
        let mut acl = descriptor(false)[20..].to_vec();
        let deny = [
            1, 0, 20, 0, 0x3e, 1, 0x0d, 0, 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0,
        ];
        acl.splice(8..8, deny);
        let acl_size = acl.len() as u16;
        acl[2..4].copy_from_slice(&acl_size.to_le_bytes());
        acl[4..6].copy_from_slice(&2u16.to_le_bytes());
        let absolute_descriptor = [0x0004_0001usize, 0, 0, 0, acl.as_ptr() as usize];
        let attrs = [24usize, absolute_descriptor.as_ptr() as usize, 0];
        let name: Vec<_> = "MeadRestrictedAclTest".encode_utf16().chain([0]).collect();
        let desktop = unsafe {
            CreateDesktopW(
                name.as_ptr(),
                ptr::null(),
                0,
                0,
                0x1000_0000,
                attrs.as_ptr().cast(),
            )
        };
        assert_ne!(desktop, 0);
        let (mut result, mut security) = (0, 0);
        assert_eq!(
            unsafe {
                get_security(
                    desktop,
                    WINDOW_OBJECT,
                    DACL_INFORMATION,
                    &mut result,
                    ptr::null_mut(),
                    &mut security,
                )
            },
            Some(0)
        );
        assert_eq!(
            unsafe { std::slice::from_raw_parts(result as *const u8, acl.len()) },
            acl
        );
        crate::kernel32::LocalFree(security);
        assert_eq!(CloseDesktop(desktop), 1);
    }

    #[test]
    fn alternate_desktop_resolves_to_isolated_launch_and_queries_its_acl() {
        let name: Vec<_> = "MeadPrivateTest".encode_utf16().chain([0]).collect();
        let desktop =
            unsafe { CreateDesktopW(name.as_ptr(), ptr::null(), 0, 0, 0x1000_0000, ptr::null()) };
        assert_ne!(desktop, 0);
        assert_eq!(
            child_desktop(Some(r"WinSta0\MeadPrivateTest"), 0x2000),
            Ok(Some(("WinSta0".into(), "MeadPrivateTest".into())))
        );
        assert_eq!(child_desktop(Some(r"Missing\MeadPrivateTest"), 0x2000), Err(2));
        let mut buffer = [u32::MAX; 3];
        assert_eq!(
            unsafe {
                GetUserObjectInformationW(
                    desktop,
                    1,
                    buffer.as_mut_ptr().cast(),
                    12,
                    ptr::null_mut(),
                )
            },
            1
        );
        assert_eq!(buffer, [0, 0, 0]);
        let mut security = 0;
        let mut dacl = 0;
        assert_eq!(
            unsafe {
                get_security(
                    desktop,
                    WINDOW_OBJECT,
                    DACL_INFORMATION,
                    &mut dacl,
                    ptr::null_mut(),
                    &mut security,
                )
            },
            Some(0)
        );
        assert_eq!(dacl, security + 20);
        assert_eq!(
            unsafe { (security as *const [u8; 64]).read_unaligned() },
            descriptor(false)
        );
        crate::kernel32::LocalFree(security);
        let label = MandatoryLabel { integrity: 0x1000, policy: 1 };
        assert_eq!(unsafe { set_label(desktop, label.acl().as_ptr()) }, 0);
        let mut sacl = 0;
        assert_eq!(
            unsafe {
                get_security(desktop, WINDOW_OBJECT, LABEL_INFORMATION, ptr::null_mut(), &mut sacl, &mut security)
            },
            Some(0)
        );
        assert_eq!(unsafe { (sacl as *const [u8; 28]).read_unaligned() }, label.acl());
        crate::kernel32::LocalFree(security);
        assert_eq!(child_desktop(Some("MeadPrivateTest"), 0), Err(5));
        assert_eq!(
            child_desktop(Some("MeadPrivateTest"), 0x1000),
            Ok(Some(("WinSta0".into(), "MeadPrivateTest".into())))
        );
        assert_eq!(CloseDesktop(desktop), 1);
        assert_eq!(child_desktop(Some("MeadPrivateTest"), 0x2000), Err(2));
    }
}
