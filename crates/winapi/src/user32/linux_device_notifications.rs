use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CStr, c_char};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use mead_host::linux_x11::HostLibrary;

const INTERFACE: u32 = 5;
const ALL_CLASSES: u32 = 4;
const ARRIVAL: usize = 0x8000;
const REMOVED: usize = 0x8004;
const WM_DEVICECHANGE: u32 = 0x0219;
const USB: u128 = 0x0ed51b94fc0001f9011d26530a5dcbf10;
const DISK: u128 = 0x8bfb1ec9a000f29411d0b6bf53f56307;
const HID: u128 = 0x00300000111100cb8811cff16f4d1e55b2;
const AUDIO: u128 = 0x963122c9a000cca311d093ef6994ad04;

type Ptr = usize;
type DeviceString = unsafe extern "C" fn(Ptr) -> *const c_char;

struct Monitor {
    monitor: Ptr,
    close: unsafe extern "C" fn(Ptr) -> Ptr,
    receive: unsafe extern "C" fn(Ptr) -> Ptr,
    release: unsafe extern "C" fn(Ptr) -> Ptr,
    action: DeviceString,
    subsystem: DeviceString,
    kind: DeviceString,
    path: DeviceString,
    fd: i32,
}

impl Monitor {
    fn open() -> Option<Self> {
        let lib = HostLibrary::load("libudev.so.1")?;
        unsafe {
            let new: unsafe extern "C" fn() -> Ptr = std::mem::transmute(lib.symbol("udev_new")?);
            let unref: unsafe extern "C" fn(Ptr) -> Ptr =
                std::mem::transmute(lib.symbol("udev_unref")?);
            let open: unsafe extern "C" fn(Ptr, *const c_char) -> Ptr =
                std::mem::transmute(lib.symbol("udev_monitor_new_from_netlink")?);
            let close: unsafe extern "C" fn(Ptr) -> Ptr =
                std::mem::transmute(lib.symbol("udev_monitor_unref")?);
            let enable: unsafe extern "C" fn(Ptr) -> i32 =
                std::mem::transmute(lib.symbol("udev_monitor_enable_receiving")?);
            let fd: unsafe extern "C" fn(Ptr) -> i32 =
                std::mem::transmute(lib.symbol("udev_monitor_get_fd")?);
            let mut result = Self {
                monitor: 0,
                fd: -1,
                close,
                receive: std::mem::transmute(lib.symbol("udev_monitor_receive_device")?),
                release: std::mem::transmute(lib.symbol("udev_device_unref")?),
                action: std::mem::transmute(lib.symbol("udev_device_get_action")?),
                subsystem: std::mem::transmute(lib.symbol("udev_device_get_subsystem")?),
                kind: std::mem::transmute(lib.symbol("udev_device_get_devtype")?),
                path: std::mem::transmute(lib.symbol("udev_device_get_devpath")?),
            };
            let context = new();
            if context == 0 {
                return None;
            }
            let monitor = open(context, c"udev".as_ptr());
            unref(context);
            if monitor == 0 {
                return None;
            }
            let socket = fd(monitor);
            if socket < 0 || enable(monitor) < 0 {
                close(monitor);
                return None;
            }
            result.monitor = monitor;
            result.fd = socket;
            Some(result)
        }
    }

    fn run(self) {
        let mut descriptor = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let ready = unsafe { libc::poll(&mut descriptor, 1, -1) };
            if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if ready <= 0
                || descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
            {
                return;
            }
            if let Some(event) = self.receive_event() {
                enqueue(event);
            }
        }
    }

    fn receive_event(&self) -> Option<DeviceEvent> {
        let device = unsafe { (self.receive)(self.monitor) };
        if device == 0 {
            return None;
        }
        let event = (|| {
            let get = |getter: DeviceString| {
                let value = unsafe { getter(device) };
                (!value.is_null()).then(|| unsafe { CStr::from_ptr(value) })
            };
            let code = match get(self.action)?.to_bytes() {
                b"add" => ARRIVAL,
                b"remove" => REMOVED,
                _ => return None,
            };
            let class = match get(self.subsystem)?.to_bytes() {
                b"usb" if get(self.kind)?.to_bytes() == b"usb_device" => USB,
                b"block" if get(self.kind)?.to_bytes() == b"disk" => DISK,
                b"hidraw" => HID,
                b"sound" => AUDIO,
                _ => return None,
            };
            let name = get(self.path)?.to_string_lossy().into_owned();
            Some(DeviceEvent { code, class, name })
        })();
        unsafe { (self.release)(device) };
        event
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        if self.monitor != 0 {
            unsafe { (self.close)(self.monitor) };
        }
    }
}

struct DeviceEvent {
    code: usize,
    class: u128,
    name: String,
}

impl DeviceEvent {
    fn broadcast(&self) -> Vec<u8> {
        let name: Vec<_> = format!(
            r"\\?\MEAD#{}",
            self.name.trim_start_matches('/').replace('/', "#")
        )
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
        let size = (28 + name.len()).next_multiple_of(4);
        let mut bytes = vec![0; size];
        bytes[..4].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&INTERFACE.to_le_bytes());
        bytes[12..28].copy_from_slice(&self.class.to_le_bytes());
        bytes[28..28 + name.len()].copy_from_slice(&name);
        bytes
    }
}

struct Registration {
    window: usize,
    thread: u32,
    class: Option<u128>,
    pending: VecDeque<(usize, Vec<u8>)>,
}

static REGISTRATIONS: Mutex<BTreeMap<usize, Registration>> = Mutex::new(BTreeMap::new());
static MONITOR: OnceLock<Option<()>> = OnceLock::new();
static NEXT: AtomicUsize = AtomicUsize::new(0x1061_0000);

fn fail(error: u32) -> usize {
    mead_rt::set_guest_last_error(error);
    0
}

unsafe fn filter(input: *const u8, flags: u32) -> Result<Option<u128>, u32> {
    if input.is_null() || flags & !(1 | ALL_CLASSES) != 0 {
        return Err(87);
    }
    if flags & 1 != 0 {
        return Err(50);
    }
    let size = unsafe { input.cast::<u32>().read_unaligned() };
    if size < 12 {
        return Err(87);
    }
    let kind = unsafe { input.add(4).cast::<u32>().read_unaligned() };
    if kind != INTERFACE {
        return Err(50);
    }
    if flags & ALL_CLASSES != 0 {
        return Ok(None);
    }
    if size < 28 {
        return Err(87);
    }
    Ok(Some(unsafe {
        input.add(12).cast::<u128>().read_unaligned()
    }))
}

pub unsafe extern "win64" fn RegisterDeviceNotificationW(
    window: usize,
    input: *const u8,
    flags: u32,
) -> usize {
    let class = match unsafe { filter(input, flags) } {
        Ok(class) => class,
        Err(error) => return fail(error),
    };
    if MONITOR
        .get_or_init(|| {
            let monitor = Monitor::open()?;
            std::thread::Builder::new()
                .name("mead-device-notifications".into())
                .spawn(move || monitor.run())
                .ok()?;
            Some(())
        })
        .is_none()
    {
        return fail(50);
    }
    let windows = super::WINDOWS.lock().unwrap();
    let Some(entry) = windows
        .iter()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        return fail(1400);
    };
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    REGISTRATIONS.lock().unwrap().insert(
        handle,
        Registration {
            window,
            thread: entry.owner_thread,
            class,
            pending: VecDeque::new(),
        },
    );
    handle
}

pub extern "win64" fn UnregisterDeviceNotification(handle: usize) -> i32 {
    if REGISTRATIONS.lock().unwrap().remove(&handle).is_none() {
        return fail(6) as i32;
    }
    1
}

pub(super) fn forget(window: usize) {
    REGISTRATIONS
        .lock()
        .unwrap()
        .retain(|_, entry| entry.window != window);
}

fn enqueue(event: DeviceEvent) {
    let mut registrations = REGISTRATIONS.lock().unwrap();
    let mut broadcast = None;
    for entry in registrations.values_mut().filter(|entry| {
        entry.pending.len() < 128 && entry.class.is_none_or(|class| class == event.class)
    }) {
        let data = broadcast.get_or_insert_with(|| event.broadcast());
        entry.pending.push_back((event.code, data.clone()));
    }
    drop(registrations);
    if broadcast.is_some() {
        super::linux_message_wait::notify();
    }
}

pub(super) fn pump() {
    if !matches!(MONITOR.get(), Some(Some(()))) {
        return;
    }
    let thread = crate::kernel32::GetCurrentThreadId();
    // Bound dispatch to the queued snapshot. Later arrivals signal the waiter.
    let queued: usize = REGISTRATIONS
        .lock()
        .unwrap()
        .values()
        .filter(|entry| entry.thread == thread)
        .map(|entry| entry.pending.len())
        .sum();
    for _ in 0..queued {
        let pending = REGISTRATIONS
            .lock()
            .unwrap()
            .values_mut()
            .filter(|entry| entry.thread == thread)
            .find_map(|entry| {
                entry
                    .pending
                    .pop_front()
                    .map(|(code, data)| (entry.window, code, data))
            });
        let Some((window, code, data)) = pending else {
            return;
        };
        super::SendMessageW(window, WM_DEVICECHANGE, code, data.as_ptr() as isize);
    }
}

#[test]
fn device_broadcast_contains_class_and_nul_terminated_interface_name() {
    let event = DeviceEvent {
        code: ARRIVAL,
        class: USB,
        name: "/devices/usb1".into(),
    };
    let bytes = event.broadcast();
    assert_eq!(
        u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize,
        bytes.len()
    );
    assert_eq!(unsafe { filter(bytes.as_ptr(), 0) }, Ok(Some(USB)));
    assert_eq!(unsafe { filter(bytes.as_ptr(), ALL_CLASSES) }, Ok(None));
    let name: Vec<_> = bytes[28..]
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    assert_eq!(String::from_utf16(&name).unwrap(), r"\\?\MEAD#devices#usb1");
}
