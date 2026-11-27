//! SetupAPI enumeration for Mead's virtual monitor.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use mead_rt as rt;

pub(crate) const MONITOR_PATH: &str =
    r"\\?\DISPLAY#MEAD000#1#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";
const MONITOR_INTERFACE: u128 = 0xa7eaf47bf53376b0_4a90ee97e6f07b5f;
const MONITOR_CLASS: u128 = 0x1803e12be008c1bf_11cee3254d36e96e;
const DEVICE_INTERFACE: u32 = 0x10;
const ALL_CLASSES: u32 = 4;

#[derive(Default)]
struct Sets {
    next: usize,
    live: HashMap<usize, bool>,
}

static SETS: LazyLock<Mutex<Sets>> = LazyLock::new(|| Mutex::new(Sets::default()));

fn fail(error: u32) -> i32 {
    rt::set_guest_last_error(error);
    0
}

#[repr(C)]
pub struct InterfaceData {
    size: u32,
    class: [u8; 16],
    flags: u32,
    reserved: usize,
}

#[repr(C)]
pub struct DeviceData {
    size: u32,
    class: [u8; 16],
    instance: u32,
    reserved: usize,
}

pub unsafe extern "win64" fn SetupDiGetClassDevsW(
    class: *const u128,
    enumerator: *const u16,
    _parent: usize,
    flags: u32,
) -> usize {
    if flags & !0x1f != 0 || class.is_null() && flags & ALL_CLASSES == 0 {
        fail(87);
        return usize::MAX;
    }
    let expected = if flags & DEVICE_INTERFACE != 0 {
        MONITOR_INTERFACE
    } else {
        MONITOR_CLASS
    };
    let class_matches = flags & ALL_CLASSES != 0 || unsafe { class.read_unaligned() } == expected;
    let enumerator = unsafe { rt::wide_to_string(enumerator) };
    let monitor = class_matches
        && enumerator.as_deref().is_none_or(|name| {
            name.eq_ignore_ascii_case("DISPLAY") || name.eq_ignore_ascii_case(r"DISPLAY\MEAD000\1")
        });
    let mut sets = SETS.lock().unwrap();
    sets.next += 1;
    let handle = 0x1450_0000 + sets.next;
    sets.live.insert(handle, monitor);
    handle
}

fn monitor_for_set(handle: usize) -> Result<bool, u32> {
    SETS.lock().unwrap().live.get(&handle).copied().ok_or(6)
}

pub extern "win64" fn SetupDiDestroyDeviceInfoList(handle: usize) -> i32 {
    if SETS.lock().unwrap().live.remove(&handle).is_some() {
        1
    } else {
        fail(6)
    }
}

unsafe fn write_interface(handle: usize, output: *mut InterfaceData) -> i32 {
    if output.is_null() {
        return fail(87);
    }
    if unsafe { output.cast::<u32>().read_unaligned() } != size_of::<InterfaceData>() as u32 {
        return fail(1784); // ERROR_INVALID_USER_BUFFER
    }
    unsafe {
        output.write_unaligned(InterfaceData {
            size: size_of::<InterfaceData>() as u32,
            class: MONITOR_INTERFACE.to_le_bytes(),
            flags: 1, // SPINT_ACTIVE
            reserved: handle,
        })
    };
    1
}

pub unsafe extern "win64" fn SetupDiOpenDeviceInterfaceW(
    handle: usize,
    path: *const u16,
    flags: u32,
    output: *mut InterfaceData,
) -> i32 {
    match monitor_for_set(handle) {
        Err(error) => return fail(error),
        Ok(false) => return fail(2),
        Ok(true) => {}
    }
    if path.is_null() || flags & !1 != 0 {
        return fail(87);
    }
    if !unsafe { rt::wide_to_string(path) }
        .is_some_and(|path| path.eq_ignore_ascii_case(MONITOR_PATH))
    {
        return fail(2);
    }
    if output.is_null() {
        1
    } else {
        unsafe { write_interface(handle, output) }
    }
}

pub unsafe extern "win64" fn SetupDiEnumDeviceInterfaces(
    handle: usize,
    device: *const DeviceData,
    class: *const u128,
    index: u32,
    output: *mut InterfaceData,
) -> i32 {
    let monitor = match monitor_for_set(handle) {
        Ok(monitor) => monitor,
        Err(error) => return fail(error),
    };
    if class.is_null() {
        return fail(87);
    }
    if !device.is_null()
        && (unsafe { device.cast::<u32>().read_unaligned() } != size_of::<DeviceData>() as u32
            || unsafe { std::ptr::addr_of!((*device).reserved).read_unaligned() } != handle)
    {
        return fail(87);
    }
    if !monitor || index != 0 || unsafe { class.read_unaligned() } != MONITOR_INTERFACE {
        return fail(259); // ERROR_NO_MORE_ITEMS
    }
    unsafe { write_interface(handle, output) }
}

pub unsafe extern "win64" fn SetupDiGetDeviceInterfaceDetailW(
    handle: usize,
    interface: *const InterfaceData,
    detail: *mut u8,
    capacity: u32,
    required: *mut u32,
    device: *mut DeviceData,
) -> i32 {
    match monitor_for_set(handle) {
        Err(error) => return fail(error),
        Ok(false) => return fail(87),
        Ok(true) => {}
    }
    if interface.is_null()
        || unsafe { interface.cast::<u32>().read_unaligned() } != size_of::<InterfaceData>() as u32
        || unsafe { std::ptr::addr_of!((*interface).reserved).read_unaligned() } != handle
    {
        return fail(87);
    }
    if !device.is_null() {
        if unsafe { device.cast::<u32>().read_unaligned() } != size_of::<DeviceData>() as u32 {
            return fail(1784);
        }
        unsafe {
            device.write_unaligned(DeviceData {
                size: size_of::<DeviceData>() as u32,
                class: MONITOR_CLASS.to_le_bytes(),
                instance: 1,
                reserved: handle,
            })
        };
    }
    let path: Vec<_> = MONITOR_PATH.encode_utf16().chain([0]).collect();
    let bytes = 4 + std::mem::size_of_val(path.as_slice()) as u32;
    if !required.is_null() {
        unsafe { required.write_unaligned(bytes) };
    }
    if detail.is_null() || capacity < bytes {
        return fail(122);
    }
    if unsafe { detail.cast::<u32>().read_unaligned() } != 8 {
        return fail(1784);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            path.as_ptr().cast::<u8>(),
            detail.add(4),
            bytes as usize - 4,
        )
    };
    1
}

pub unsafe extern "win64" fn SetupDiOpenDevRegKey(
    handle: usize,
    device: *const DeviceData,
    scope: u32,
    _hardware_profile: u32,
    key_type: u32,
    access: u32,
) -> usize {
    let result = (|| {
        if !monitor_for_set(handle)? || device.is_null() {
            return Err(87);
        }
        if unsafe { device.cast::<u32>().read_unaligned() } != size_of::<DeviceData>() as u32 {
            return Err(1784);
        }
        let device = unsafe { device.read_unaligned() };
        if device.reserved != handle || device.instance != 1 {
            return Err(87);
        }
        if !matches!(scope, 1 | 2) || !matches!(key_type, 1 | 2) {
            return Err(1004); // ERROR_INVALID_FLAGS
        }
        const KEY_DOES_NOT_EXIST: u32 = 0xe000_0204;
        if key_type == 2 {
            return Err(KEY_DOES_NOT_EXIST);
        }
        let path: Vec<_> = r"SYSTEM\CurrentControlSet\Enum\DISPLAY\MEAD000\1\Device Parameters"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut key = 0;
        let status = unsafe {
            crate::advapi32::RegOpenKeyExW(0x8000_0002, path.as_ptr(), 0, access, &mut key)
        };
        match status {
            0 => Ok(key),
            2 => Err(KEY_DOES_NOT_EXIST),
            error => Err(error as u32),
        }
    })();
    match result {
        Ok(key) => key,
        Err(error) => {
            fail(error);
            usize::MAX
        }
    }
}

#[test]
fn display_interface_can_be_opened_and_queried() {
    let mut display = [0u32; 210];
    display[0] = 840;
    let name: Vec<_> = r"\\.\DISPLAY1".encode_utf16().chain([0]).collect();
    unsafe {
        assert_eq!(
            crate::user32::EnumDisplayDevicesW(name.as_ptr(), 0, display.as_mut_ptr().cast(), 1),
            1
        );
        let interface_path = display.as_ptr().add(328 / 4).cast::<u16>();
        let mut target = [0u32; 105];
        target[..5].copy_from_slice(&[2, 420, 1, 0, 1]);
        assert_eq!(
            crate::user32::DisplayConfigGetDeviceInfo(target.as_mut_ptr().cast()),
            0
        );
        let target_path = target.as_ptr().add(164 / 4).cast::<u16>();
        assert_eq!(
            rt::wide_to_string(target_path),
            rt::wide_to_string(interface_path)
        );
        let handle = SetupDiGetClassDevsW(&MONITOR_INTERFACE, std::ptr::null(), 0, 0x12);
        assert_ne!(handle, usize::MAX);
        let mut interface = InterfaceData {
            size: size_of::<InterfaceData>() as u32,
            class: [0; 16],
            flags: 0,
            reserved: 0,
        };
        assert_eq!(
            SetupDiOpenDeviceInterfaceW(handle, interface_path, 1, &mut interface),
            1
        );
        let mut needed = 0;
        assert_eq!(
            SetupDiGetDeviceInterfaceDetailW(
                handle,
                &interface,
                std::ptr::null_mut(),
                0,
                &mut needed,
                std::ptr::null_mut(),
            ),
            0
        );
        assert_eq!(rt::guest_last_error(), 122);
        let mut detail = vec![0u8; needed as usize];
        detail[..4].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            SetupDiGetDeviceInterfaceDetailW(
                handle,
                &interface,
                detail.as_mut_ptr(),
                needed,
                &mut needed,
                std::ptr::null_mut(),
            ),
            1
        );
        assert_eq!(
            rt::wide_to_string(detail.as_ptr().add(4).cast()).as_deref(),
            Some(MONITOR_PATH)
        );
        assert_eq!(SetupDiDestroyDeviceInfoList(handle), 1);
        assert_eq!(
            SetupDiOpenDeviceInterfaceW(handle, interface_path, 1, &mut interface),
            0
        );
        assert_eq!(rt::guest_last_error(), 6);
    }
}
