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

struct Object {
    name: String,
    station: Option<usize>,
    interactive: bool,
    access: u32,
    dacl: Option<Vec<u8>>,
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

pub(super) fn interactive() -> bool {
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
    if desktop == current() {
        return 1;
    }
    if OBJECTS.lock().unwrap().entries[&DEFAULT_DESKTOP].interactive {
        // Desktop assignment on an interactive host process would expose its
        // display connection to another guest desktop.
        return fail(50) as i32;
    }
    let thread = crate::kernel32::GetCurrentThreadId();
    if super::WINDOWS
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

pub(crate) unsafe fn get_security(
    handle: usize,
    kind: u32,
    information: u32,
    dacl: *mut usize,
    output: *mut usize,
) -> Option<u32> {
    if kind != WINDOW_OBJECT {
        return None;
    }
    let objects = OBJECTS.lock().unwrap();
    let Some(object) = objects.entries.get(&handle) else {
        return Some(6);
    };
    if information != DACL_INFORMATION || output.is_null() {
        return Some(50);
    }
    if object.access & READ_CONTROL == 0 {
        return Some(5);
    }
    let default = descriptor(object.station.is_none());
    let dacl_bytes = object.dacl.as_deref().unwrap_or(&default[20..]);
    let mut data = Vec::from(&default[..20]);
    data.extend_from_slice(dacl_bytes);
    let address = crate::kernel32::LocalAlloc(0, data.len());
    if address == 0 {
        return Some(8);
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), address as *mut u8, data.len());
        output.write_unaligned(address);
        if !dacl.is_null() {
            dacl.write_unaligned(address + 20);
        }
    }
    Some(0)
}

/// Resolve the desktop before creating a child. Only the interactive default
/// may use Mead's existing unconfined launcher.
pub(crate) fn child_desktop(name: Option<&str>) -> Result<Option<(String, String)>, u32> {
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
    if entry.interactive {
        return Ok(None);
    }
    let station = entry
        .station
        .and_then(|station| objects.entries.get(&station))
        .ok_or(6u32)?;
    Ok(Some((station.name.clone(), entry.name.clone())))
}

pub(crate) fn launch_isolated(
    launcher: &std::path::Path,
    image: &std::path::Path,
    arguments: &[String],
    station: &str,
    desktop: &str,
    suspended: bool,
    restrict_child_processes: bool,
    objects: Vec<(usize, u32, std::os::fd::OwnedFd)>,
) -> Result<(std::process::Child, Option<crate::kernel32::linux_startup_gate::Gate>), u32> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let filename = image.file_name().ok_or(123u32)?;
    let guest_image = std::path::Path::new("/image").join(filename);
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
        "1",
        "--setenv",
        CHILD_STATION,
        station,
        "--setenv",
        CHILD_DESKTOP,
        desktop,
        "--info-fd",
        "2",
    ]);
    if restrict_child_processes {
        command.args(["--setenv", crate::kernel32::CHILD_PROCESS_RESTRICTED_ENV, "1"]);
    }
    let (mut gate, stdin) = if suspended || !objects.is_empty() {
        let (gate, stdin) = crate::kernel32::linux_startup_gate::Gate::new()
            .map_err(|error| crate::storage::file_error(&error))?;
        command.args(["--setenv", crate::kernel32::linux_startup_gate::ENV, "1"]);
        (Some(gate), stdin)
    } else {
        (None, Stdio::null())
    };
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
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    // Mark every remaining descriptor close-on-exec. Rust's spawn error
    // channel still works until exec, and no host descriptor reaches bwrap.
    unsafe {
        command.pre_exec(|| {
            unsafe extern "C" {
                fn close_range(first: u32, last: u32, flags: i32) -> i32;
            }
            if close_range(3, u32::MAX, 4) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| {
        rt::log(format_args!("Cannot start isolated Mead process: {error}"));
        50u32
    })?;
    let mut diagnostics = BufReader::new(child.stderr.take().unwrap());
    let mut first_line = String::new();
    if diagnostics.read_line(&mut first_line).is_err() || !first_line.trim_start().starts_with('{')
    {
        rt::log(format_args!(
            "Cannot set up isolated Mead process: {}",
            first_line.trim()
        ));
        let _ = child.kill();
        let _ = child.wait();
        return Err(50);
    }
    if let Some(channel) = &mut gate {
        let sent = objects.into_iter().try_for_each(|(handle, access, descriptor)| {
            channel.send_object(handle, access, descriptor)
        }).and_then(|()| if suspended { Ok(()) } else { channel.release() });
        if let Err(error) = sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err(crate::storage::file_error(&error));
        }
        if !suspended {
            gate = None;
        }
    }
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut diagnostics, &mut std::io::sink());
    });
    Ok((child, gate))
}

#[cfg(test)]
mod tests {
    use super::*;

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
            child_desktop(Some(r"WinSta0\MeadPrivateTest")),
            Ok(Some(("WinSta0".into(), "MeadPrivateTest".into())))
        );
        assert_eq!(child_desktop(Some(r"Missing\MeadPrivateTest")), Err(2));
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
        assert_eq!(CloseDesktop(desktop), 1);
        assert_eq!(child_desktop(Some("MeadPrivateTest")), Err(2));
    }
}
