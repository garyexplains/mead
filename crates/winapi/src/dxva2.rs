//! Direct3D 9 device management and monitor queries for Linux guests.

use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU32, AtomicUsize, Ordering},
    Arc, Condvar, Mutex, OnceLock,
};

const POINTER: i32 = 0x8000_4003u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const HANDLE: i32 = 0x8007_0006u32 as i32;
const NOT_INITIALIZED: i32 = 0x8004_1000u32 as i32;
const NEW_DEVICE: i32 = 0x8004_1001u32 as i32;
const DEVICE_LOCKED: i32 = 0x8004_1002u32 as i32;
const NOT_AVAILABLE: i32 = 0x8004_1003u32 as i32;
const MANAGER: u128 = 0x75aa25d7cdf3c7a14cf406d5a0cade0f;
static TOKEN: AtomicU32 = AtomicU32::new(1);
static HANDLE_ID: AtomicUsize = AtomicUsize::new(1);

struct Device(usize);

impl Device {
    fn add_ref(&self) {
        let table = unsafe { (self.0 as *const *const usize).read() };
        unsafe { crate::user32::call_guest_win64(table.add(1).read(), self.0, 0, 0, 0) };
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let table = unsafe { (self.0 as *const *const usize).read() };
        unsafe { crate::user32::call_guest_win64(table.add(2).read(), self.0, 0, 0, 0) };
    }
}

#[derive(Default)]
struct State {
    device: Option<Arc<Device>>,
    generation: u64,
    handles: HashMap<usize, u64>,
    locked: Option<usize>,
}

impl State {
    fn check(&self, handle: usize) -> Result<(), i32> {
        match self.handles.get(&handle) {
            None => Err(HANDLE),
            Some(&generation) if generation != self.generation => Err(NEW_DEVICE),
            Some(_) => Ok(()),
        }
    }
}

#[repr(C)]
struct Manager {
    table: &'static [usize; 10],
    references: AtomicU32,
    token: u32,
    state: Mutex<State>,
    changed: Condvar,
}

pub unsafe extern "win64" fn DXVA2CreateDirect3DDeviceManager9(
    token: *mut u32,
    output: *mut usize,
) -> i32 {
    if token.is_null() || output.is_null() {
        return POINTER;
    }
    static TABLE: OnceLock<[usize; 10]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        macro_rules! methods {
            ($($name:ident),*) => { [$($name as *const () as usize),*] };
        }
        methods![query, add_ref, release, reset, open, close, test, lock, unlock, service]
    });
    let id = TOKEN.fetch_add(1, Ordering::Relaxed);
    let manager = Box::new(Manager {
        table,
        references: AtomicU32::new(1),
        token: id,
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    });
    unsafe {
        token.write_unaligned(id);
        output.write_unaligned(Box::into_raw(manager) as usize);
    }
    0
}

unsafe extern "win64" fn query(manager: &Manager, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        MANAGER | 0x46000000000000c00000000000000000
    ) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(manager);
    unsafe { out.write_unaligned(manager as *const Manager as usize) };
    0
}

extern "win64" fn add_ref(manager: &Manager) -> u32 {
    manager.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(manager: *mut Manager) -> u32 {
    let count = unsafe { (*manager).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(manager) });
    }
    count
}

extern "win64" fn reset(manager: &Manager, device: usize, token: u32) -> i32 {
    if token != manager.token || device == 0 {
        return INVALID;
    }
    let device = Device(device);
    device.add_ref();
    let old = {
        let mut state = manager.state.lock().unwrap();
        state.generation = state.generation.wrapping_add(1);
        state.locked = None;
        state.device.replace(Arc::new(device))
    };
    manager.changed.notify_all();
    drop(old);
    0
}

unsafe extern "win64" fn open(manager: &Manager, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let mut state = manager.state.lock().unwrap();
    if state.device.is_none() {
        return NOT_INITIALIZED;
    }
    let handle = HANDLE_ID.fetch_add(1, Ordering::Relaxed);
    let generation = state.generation;
    state.handles.insert(handle, generation);
    unsafe { output.write_unaligned(handle) };
    0
}

extern "win64" fn close(manager: &Manager, handle: usize) -> i32 {
    let mut state = manager.state.lock().unwrap();
    if state.handles.remove(&handle).is_none() {
        return HANDLE;
    }
    if state.locked == Some(handle) {
        state.locked = None;
    }
    manager.changed.notify_all();
    0
}

extern "win64" fn test(manager: &Manager, handle: usize) -> i32 {
    manager
        .state
        .lock()
        .unwrap()
        .check(handle)
        .err()
        .unwrap_or(0)
}

unsafe extern "win64" fn lock(
    manager: &Manager,
    handle: usize,
    output: *mut usize,
    block: i32,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let device = {
        let mut state = manager.state.lock().unwrap();
        loop {
            if let Err(error) = state.check(handle) {
                return error;
            }
            match state.locked {
                None => break,
                Some(owner) if block == 0 || owner == handle => return DEVICE_LOCKED,
                Some(_) => state = manager.changed.wait(state).unwrap(),
            }
        }
        let Some(device) = state.device.clone() else {
            return NOT_INITIALIZED;
        };
        state.locked = Some(handle);
        device
    };
    device.add_ref();
    unsafe { output.write_unaligned(device.0) };
    0
}

extern "win64" fn unlock(manager: &Manager, handle: usize, save_state: i32) -> i32 {
    let mut state = manager.state.lock().unwrap();
    if let Err(error) = state.check(handle) {
        return error;
    }
    if state.locked != Some(handle) {
        return INVALID;
    }
    state.locked = None;
    manager.changed.notify_all();
    if save_state != 0 {
        NOT_AVAILABLE
    } else {
        0
    }
}

unsafe extern "win64" fn service(
    manager: &Manager,
    handle: usize,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if output.is_null() || iid.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let status = test(manager, handle);
    if status != 0 {
        status
    } else {
        NOT_AVAILABLE
    }
}

#[test]
fn manager_invalidates_handles_on_reset_and_balances_device_references() {
    #[repr(C)]
    struct FakeDevice {
        table: *const usize,
        references: AtomicU32,
    }
    extern "win64" fn retain(device: &FakeDevice) -> u32 {
        device.references.fetch_add(1, Ordering::Relaxed) + 1
    }
    extern "win64" fn drop_ref(device: &FakeDevice) -> u32 {
        device.references.fetch_sub(1, Ordering::Relaxed) - 1
    }
    let table = [
        0,
        retain as *const () as usize,
        drop_ref as *const () as usize,
    ];
    let device = FakeDevice {
        table: table.as_ptr(),
        references: AtomicU32::new(1),
    };
    let pointer = &device as *const FakeDevice as usize;
    let mut address = 0;
    let mut token = 0;
    assert_eq!(
        unsafe { DXVA2CreateDirect3DDeviceManager9(&mut token, &mut address) },
        0
    );
    let manager = unsafe { &*(address as *const Manager) };
    let mut handle = 0;
    assert_eq!(unsafe { open(manager, &mut handle) }, NOT_INITIALIZED);
    assert_eq!(reset(manager, pointer, token), 0);
    assert_eq!(unsafe { open(manager, &mut handle) }, 0);
    let mut locked = 0;
    assert_eq!(unsafe { lock(manager, handle, &mut locked, 0) }, 0);
    assert_eq!(locked, pointer);
    assert_eq!(drop_ref(&device), 2);
    assert_eq!(unlock(manager, handle, 0), 0);
    assert_eq!(reset(manager, pointer, token), 0);
    assert_eq!(test(manager, handle), NEW_DEVICE);
    assert_eq!(close(manager, handle), 0);
    assert_eq!(unsafe { release(address as *mut Manager) }, 0);
    assert_eq!(device.references.load(Ordering::Relaxed), 1);
}

#[repr(C)]
pub struct PhysicalMonitor {
    handle: usize,
    description: [u16; 128],
}

static PHYSICAL_MONITORS: std::sync::LazyLock<Mutex<std::collections::HashSet<usize>>> =
    std::sync::LazyLock::new(Default::default);
static NEXT_PHYSICAL_MONITOR: AtomicUsize = AtomicUsize::new(0x5400_0000);

fn monitor_error(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

pub unsafe extern "win64" fn GetNumberOfPhysicalMonitorsFromHMONITOR(
    monitor: usize, output: *mut u32,
) -> i32 {
    if output.is_null() {
        return monitor_error(87);
    }
    if monitor != crate::user32::MonitorFromWindow(0, 1) {
        return monitor_error(6);
    }
    unsafe { output.write_unaligned(1) };
    1
}

pub unsafe extern "win64" fn GetPhysicalMonitorsFromHMONITOR(
    monitor: usize, count: u32, output: *mut PhysicalMonitor,
) -> i32 {
    if count != 1 || output.is_null() {
        return monitor_error(87);
    }
    if monitor != crate::user32::MonitorFromWindow(0, 1) {
        return monitor_error(6);
    }
    let handle = NEXT_PHYSICAL_MONITOR.fetch_add(1, Ordering::Relaxed);
    PHYSICAL_MONITORS.lock().unwrap().insert(handle);
    let mut description = [0; 128];
    for (unit, value) in description.iter_mut().zip("Mead display".encode_utf16()) {
        *unit = value;
    }
    unsafe { output.write_unaligned(PhysicalMonitor { handle, description }) };
    1
}

pub extern "win64" fn DestroyPhysicalMonitor(handle: usize) -> i32 {
    if PHYSICAL_MONITORS.lock().unwrap().remove(&handle) {
        1
    } else {
        monitor_error(6)
    }
}

pub unsafe extern "win64" fn DestroyPhysicalMonitors(count: u32, monitors: *const PhysicalMonitor) -> i32 {
    if count == 0 || monitors.is_null() {
        return monitor_error(87);
    }
    let mut handles = PHYSICAL_MONITORS.lock().unwrap();
    if count as usize > handles.len() {
        return monitor_error(6);
    }
    let mut closing = std::collections::HashSet::new();
    for index in 0..count as usize {
        let handle = unsafe { monitors.add(index).cast::<usize>().read_unaligned() };
        if !handles.contains(&handle) || !closing.insert(handle) {
            return monitor_error(6);
        }
    }
    handles.retain(|handle| !closing.contains(handle));
    1
}

// The Windows SDK packs this structure to one-byte alignment.
#[repr(C, packed)]
pub struct TimingReport {
    horizontal_hz: u32,
    vertical_hz: u32,
    status: u8,
}

pub unsafe extern "win64" fn GetTimingReport(handle: usize, output: *mut TimingReport) -> i32 {
    if output.is_null() {
        return monitor_error(87);
    }
    if !PHYSICAL_MONITORS.lock().unwrap().contains(&handle) {
        return monitor_error(6);
    }
    let Some([horizontal, vertical]) = mead_host::linux_x11::display_timing() else {
        return monitor_error(50);
    };
    unsafe { output.write_unaligned(TimingReport { horizontal_hz: horizontal, vertical_hz: vertical, status: 0 }) };
    1
}


#[test]
fn physical_monitor_handles_are_unique_and_destroyed_as_a_batch() {
    let monitor = crate::user32::MonitorFromWindow(0, 1);
    let mut count = 0;
    assert_eq!(std::mem::size_of::<TimingReport>(), 9);
    assert_eq!(std::mem::offset_of!(TimingReport, vertical_hz), 4);
    assert_eq!(std::mem::offset_of!(TimingReport, status), 8);
    let mut pair = [const { PhysicalMonitor { handle: 0, description: [0; 128] } }; 2];
    unsafe {
        assert_eq!(GetNumberOfPhysicalMonitorsFromHMONITOR(monitor, &mut count), 1);
        assert_eq!(count, 1);
        for output in &mut pair {
            assert_eq!(GetPhysicalMonitorsFromHMONITOR(monitor, count, output), 1);
        }
        assert_ne!(pair[0].handle, pair[1].handle);
        assert_eq!(DestroyPhysicalMonitors(2, pair.as_ptr()), 1);
        assert_eq!(DestroyPhysicalMonitor(pair[0].handle), 0);
        let mut report = std::mem::MaybeUninit::uninit();
        assert_eq!(GetTimingReport(pair[1].handle, report.as_mut_ptr()), 0);
    }
    assert_eq!(mead_rt::guest_last_error(), 6);
}
