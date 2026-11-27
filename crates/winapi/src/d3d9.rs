//! Direct3D 9 display adapter discovery.

use std::sync::{
    atomic::{AtomicU32, Ordering},
    OnceLock,
};

const INVALID_CALL: i32 = 0x8876_086cu32 as i32;
const NOT_AVAILABLE: i32 = 0x8876_086au32 as i32;
const IUNKNOWN: u128 = 0x46000000000000c0_0000000000000000;
const DIRECT3D9: u128 = 0x5c27f44701ad8dae_426d64d481bdcbca;
const DIRECT3D9_EX: u128 = 0x1d86f64da493f18f_400c69fc02177241;
const X8R8G8B8: u32 = 22;

#[repr(C)]
struct Direct3D9 {
    vtable: *const usize,
    refs: AtomicU32,
    extended: bool,
    name: &'static str,
    vendor: u32,
    device: u32,
}

#[repr(C)]
struct AdapterIdentifier {
    driver: [u8; 512],
    description: [u8; 512],
    device_name: [u8; 32],
    driver_version: i64,
    vendor: u32,
    device: u32,
    subsystem: u32,
    revision: u32,
    identifier: [u8; 16],
    whql_level: u32,
}

const _: () = assert!(size_of::<AdapterIdentifier>() == 1104);

pub extern "win64" fn Direct3DCreate9(version: u32) -> usize {
    if version & 0x7fff_ffff != 32 {
        return 0;
    }
    create(false)
}

pub unsafe extern "win64" fn Direct3DCreate9Ex(version: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return INVALID_CALL;
    }
    unsafe { output.write_unaligned(0) };
    if version & 0x7fff_ffff != 32 {
        return NOT_AVAILABLE;
    }
    unsafe { output.write_unaligned(create(true)) };
    0
}

fn create(extended: bool) -> usize {
    static VTABLE: OnceLock<[usize; 22]> = OnceLock::new();
    let vtable = VTABLE.get_or_init(|| {
        [
            query as *const () as usize,
            add_ref as *const () as usize,
            release as *const () as usize,
            unavailable as *const () as usize, // RegisterSoftwareDevice
            count as *const () as usize,
            identify as *const () as usize,
            mode_count as *const () as usize,
            enumerate_mode as *const () as usize,
            display_mode as *const () as usize,
            unavailable as *const () as usize, // CheckDeviceType
            unavailable as *const () as usize, // CheckDeviceFormat
            unavailable as *const () as usize, // CheckDeviceMultiSampleType
            unavailable as *const () as usize, // CheckDepthStencilMatch
            unavailable as *const () as usize, // CheckDeviceFormatConversion
            unavailable as *const () as usize, // GetDeviceCaps
            monitor as *const () as usize,
            create_device as *const () as usize,
            mode_count_ex as *const () as usize,
            enumerate_mode_ex as *const () as usize,
            display_mode_ex as *const () as usize,
            create_device_ex as *const () as usize,
            adapter_luid as *const () as usize,
        ]
    });
    let (name, vendor, device) =
        crate::d3d12::display_adapter_identity().unwrap_or(("Mead virtual display", 0, 0));
    Box::into_raw(Box::new(Direct3D9 {
        vtable: vtable.as_ptr(),
        refs: AtomicU32::new(1),
        extended,
        name,
        vendor,
        device,
    })) as usize
}

unsafe extern "win64" fn query(this: &Direct3D9, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return 0x8000_4003u32 as i32;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return 0x8000_4003u32 as i32;
    }
    let iid = unsafe { iid.read_unaligned() };
    if !matches!(iid, IUNKNOWN | DIRECT3D9) && !(this.extended && iid == DIRECT3D9_EX) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(this);
    unsafe { output.write_unaligned(std::ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn add_ref(this: &Direct3D9) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Direct3D9) -> u32 {
    let remaining = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if remaining == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    remaining
}

extern "win64" fn count(_: &Direct3D9) -> u32 {
    1 // Mead exposes one guest display.
}

fn c_string<const SIZE: usize>(value: &str) -> [u8; SIZE] {
    let mut output = [0; SIZE];
    let count = value.len().min(SIZE - 1);
    output[..count].copy_from_slice(&value.as_bytes()[..count]);
    output
}

unsafe extern "win64" fn identify(
    this: &Direct3D9,
    adapter: u32,
    flags: u32,
    output: *mut AdapterIdentifier,
) -> i32 {
    if adapter != 0 || flags & !2 != 0 || output.is_null() {
        return INVALID_CALL;
    }
    let mut identifier = [
        0x6f, 0xdf, 0xe2, 0xb3, 0xf5, 0x7f, 0x46, 0x4d, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    identifier[8..12].copy_from_slice(&this.vendor.to_le_bytes());
    identifier[12..].copy_from_slice(&this.device.to_le_bytes());
    unsafe {
        output.write_unaligned(AdapterIdentifier {
            driver: c_string("Mead"),
            description: c_string(this.name),
            device_name: c_string(r"\\.\DISPLAY1"),
            driver_version: 0,
            vendor: this.vendor,
            device: this.device,
            subsystem: 0,
            revision: 0,
            identifier,
            whql_level: 0,
        })
    };
    0
}

extern "win64" fn mode_count(_: &Direct3D9, adapter: u32, format: u32) -> u32 {
    u32::from(adapter == 0 && format == X8R8G8B8)
}

unsafe extern "win64" fn enumerate_mode(
    this: &Direct3D9,
    adapter: u32,
    format: u32,
    index: u32,
    output: *mut [u32; 4],
) -> i32 {
    if index >= mode_count(this, adapter, format) {
        return INVALID_CALL;
    }
    unsafe { display_mode(this, adapter, output) }
}

unsafe extern "win64" fn display_mode(_: &Direct3D9, adapter: u32, output: *mut [u32; 4]) -> i32 {
    if adapter != 0 || output.is_null() {
        return INVALID_CALL;
    }
    use crate::user32::{GetSystemMetrics, DESKTOP_REFRESH_HZ};
    unsafe {
        output.write_unaligned([
            GetSystemMetrics(0) as u32,
            GetSystemMetrics(1) as u32,
            DESKTOP_REFRESH_HZ,
            X8R8G8B8,
        ])
    };
    0
}

extern "win64" fn monitor(_: &Direct3D9, adapter: u32) -> usize {
    if adapter == 0 {
        crate::user32::MonitorFromPoint(0, 1)
    } else {
        0
    }
}

extern "win64" fn unavailable() -> i32 {
    NOT_AVAILABLE
}

unsafe extern "win64" fn create_device(
    _: &Direct3D9,
    adapter: u32,
    _kind: u32,
    _window: usize,
    _flags: u32,
    parameters: *mut u8,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return INVALID_CALL;
    }
    unsafe { output.write_unaligned(0) };
    if adapter != 0 || parameters.is_null() {
        INVALID_CALL
    } else {
        NOT_AVAILABLE
    }
}

unsafe extern "win64" fn mode_count_ex(
    this: &Direct3D9,
    adapter: u32,
    filter: *const [u32; 3],
) -> u32 {
    if filter.is_null() {
        return 0;
    }
    let [size, format, order] = unsafe { filter.read_unaligned() };
    if size != 12 || order > 1 {
        return 0;
    }
    mode_count(this, adapter, format)
}

unsafe extern "win64" fn enumerate_mode_ex(
    this: &Direct3D9,
    adapter: u32,
    filter: *const [u32; 3],
    mode: u32,
    output: *mut [u32; 6],
) -> i32 {
    if mode >= unsafe { mode_count_ex(this, adapter, filter) } {
        return INVALID_CALL;
    }
    unsafe { display_mode_ex(this, adapter, output, std::ptr::null_mut()) }
}

unsafe extern "win64" fn display_mode_ex(
    this: &Direct3D9,
    adapter: u32,
    output: *mut [u32; 6],
    rotation: *mut u32,
) -> i32 {
    if output.is_null() || unsafe { output.cast::<u32>().read_unaligned() } != 24 {
        return INVALID_CALL;
    }
    let mut mode = [0; 4];
    let status = unsafe { display_mode(this, adapter, &mut mode) };
    if status == 0 {
        let [width, height, rate, format] = mode;
        unsafe {
            output.write_unaligned([24, width, height, rate, format, 1]);
            if !rotation.is_null() {
                rotation.write_unaligned(1);
            }
        }
    }
    status
}

unsafe extern "win64" fn create_device_ex(
    this: &Direct3D9,
    adapter: u32,
    kind: u32,
    window: usize,
    flags: u32,
    parameters: *mut u8,
    _mode: *const [u32; 6],
    output: *mut usize,
) -> i32 {
    unsafe { create_device(this, adapter, kind, window, flags, parameters, output) }
}

unsafe extern "win64" fn adapter_luid(_: &Direct3D9, adapter: u32, output: *mut u64) -> i32 {
    if adapter != 0 || output.is_null() {
        return INVALID_CALL;
    }
    // DXGI represents the first adapter with LUID 1.
    unsafe { output.write_unaligned(1) };
    0
}

#[test]
fn direct3d9ex_queries_the_extended_interface_and_mode() {
    let mut object = 0;
    assert_eq!(unsafe { Direct3DCreate9Ex(32, &mut object) }, 0);
    let raw = object as *mut Direct3D9;
    let reference = unsafe { &*raw };
    let mut queried = 0;
    assert_eq!(unsafe { query(reference, &DIRECT3D9_EX, &mut queried) }, 0);
    assert_eq!(queried, object);
    let mut mode = [24, 0, 0, 0, 0, 0];
    let mut rotation = 0;
    assert_eq!(
        unsafe { display_mode_ex(reference, 0, &mut mode, &mut rotation) },
        0
    );
    assert_eq!(mode[4..], [X8R8G8B8, 1]);
    assert_eq!(rotation, 1);
    assert_eq!(unsafe { release(raw) }, 1);
    assert_eq!(unsafe { release(raw) }, 0);
}

#[test]
fn direct3d9_exposes_the_guest_display_through_com() {
    assert_eq!(Direct3DCreate9(31), 0);
    let object = Direct3DCreate9(32) as *mut Direct3D9;
    assert!(!object.is_null());
    unsafe {
        let object_ref = &*object;
        let adapter_count: extern "win64" fn(&Direct3D9) -> u32 =
            std::mem::transmute(*object_ref.vtable.add(4));
        let adapter_identifier: unsafe extern "win64" fn(
            &Direct3D9,
            u32,
            u32,
            *mut AdapterIdentifier,
        ) -> i32 = std::mem::transmute(*object_ref.vtable.add(5));

        assert_eq!(adapter_count(object_ref), 1);
        let mut storage = std::mem::MaybeUninit::<AdapterIdentifier>::uninit();
        assert_eq!(
            adapter_identifier(object_ref, 1, 0, storage.as_mut_ptr()),
            INVALID_CALL
        );
        assert_eq!(
            adapter_identifier(object_ref, 0, 0, storage.as_mut_ptr()),
            0
        );
        let identity = storage.assume_init();
        assert_eq!(identity.device_name, c_string(r"\\.\DISPLAY1"));
        assert_ne!(identity.description[0], 0);
        let mut mode = [0; 4];
        assert_eq!(enumerate_mode(object_ref, 0, X8R8G8B8, 0, &mut mode), 0);
        assert!(mode[0] > 0 && mode[1] > 0);
        assert_ne!(monitor(object_ref, 0), 0);

        let mut queried = 0;
        assert_eq!(query(object_ref, &DIRECT3D9, &mut queried), 0);
        assert_eq!(queried, object as usize);
        assert_eq!(release(object), 1);
        assert_eq!(release(object), 0);
    }
}
