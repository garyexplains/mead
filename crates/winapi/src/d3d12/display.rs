//! DXGI view of Mead's primary guest monitor.
use super::{DXGI_NOT_FOUND, E_INVALIDARG, E_POINTER, Guid, Object, State, host, object, output, query};
use std::sync::{Arc, Mutex, OnceLock, Weak};

const OUTPUT: Guid = Guid(
    0xae02eedb, 0xc735, 0x4690, [0x8d, 0x52, 0x5a, 0x8d, 0xc2, 0x02, 0x13, 0xaa],
);

const OUTPUT1: Guid = Guid(
    0x00cddea8, 0x939b, 0x4b83, [0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc],
);

pub(super) fn supports(iid: &Guid) -> bool {
    [OUTPUT, OUTPUT1, super::swapchain::DXGI_OBJECT].contains(iid)
}

pub(super) fn vtable() -> &'static [usize] {
    static TABLE: OnceLock<[usize; 23]> = OnceLock::new();
    TABLE.get_or_init(|| super::vtable(slots!(
        3 => object::set, 4 => object::set_interface, 5 => object::get,
        6 => get_parent, 7 => get_desc, 8 => get_display_modes, 9 => closest_mode, 10 => wait_for_vblank,
        11 => take_ownership, 12 => release_ownership,
        19 => get_display_modes1, 20 => closest_mode1,
    )))
}

struct Ownership {
    output: Weak<Object>,
    exclusive: bool,
}

// All IDXGIOutput instances refer to the same guest monitor.
static OWNERS: Mutex<Vec<Ownership>> = Mutex::new(Vec::new());

unsafe extern "win64" fn take_ownership(this: *const Object, device: usize, exclusive: i32) -> i32 {
    const NOT_CURRENTLY_AVAILABLE: i32 = 0x887a_0022u32 as i32;
    if device == 0 {
        return 0x887a_0001u32 as i32;
    }
    let exclusive = exclusive != 0;
    let mut owners = OWNERS.lock().unwrap();
    owners.retain(|owner| owner.output.strong_count() != 0);
    if owners.iter().any(|owner| {
        owner.output.as_ptr() != this && (exclusive || owner.exclusive)
    }) {
        return NOT_CURRENTLY_AVAILABLE;
    }
    if let Some(owner) = owners.iter_mut().find(|owner| owner.output.as_ptr() == this) {
        owner.exclusive = exclusive;
    } else {
        let output = unsafe { super::retain_object(this) };
        owners.push(Ownership { output: Arc::downgrade(&output), exclusive });
    }
    0
}

unsafe extern "win64" fn release_ownership(this: *const Object) {
    OWNERS.lock().unwrap().retain(|owner| {
        owner.output.as_ptr() != this && owner.output.strong_count() != 0
    });
}

pub(super) fn primary_adapter() -> Option<usize> {
    host::adapters().iter().position(|adapter| adapter.kind != 4)
}

pub(super) unsafe extern "win64" fn enumerate(
    this: *const Object,
    ordinal: u32,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let State::Adapter(index, ..) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    // User32 currently exposes one synthetic monitor. Associate it with the
    // first hardware adapter, leaving WARP and secondary adapters headless.
    if ordinal != 0 || primary_adapter() != Some(*index) {
        return DXGI_NOT_FOUND;
    }
    unsafe {
        Arc::increment_strong_count(this);
        out.write_unaligned(Object::new_ptr(State::Output(Arc::from_raw(this))));
    }
    0
}

unsafe extern "win64" fn get_parent(this: *const Object, iid: *const Guid, out: *mut *const Object) -> i32 {
    let State::Output(adapter) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    unsafe { query(Arc::as_ptr(adapter), iid, out) }
}

#[repr(C)]
struct OutputDesc {
    name: [u16; 32],
    desktop: [i32; 4],
    attached: i32,
    rotation: u32,
    monitor: usize,
}

#[repr(C)]
struct MonitorInfo {
    size: u32,
    desktop: [i32; 4],
    work: [i32; 4],
    flags: u32,
    name: [u16; 32],
}

unsafe extern "win64" fn get_desc(_this: *const Object, out: *mut OutputDesc) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let monitor = crate::user32::MonitorFromWindow(0, 1);
    let mut info = MonitorInfo {
        size: std::mem::size_of::<MonitorInfo>() as u32,
        desktop: [0; 4],
        work: [0; 4],
        flags: 0,
        name: [0; 32],
    };
    if unsafe { crate::user32::GetMonitorInfoW(monitor, (&mut info as *mut MonitorInfo).cast()) } == 0 {
        return DXGI_NOT_FOUND;
    }
    unsafe {
        out.write_unaligned(OutputDesc {
            name: info.name,
            desktop: info.desktop,
            attached: 1,
            rotation: 1,
            monitor,
        });
    }
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ModeDesc {
    width: u32,
    height: u32,
    refresh: [u32; 2],
    format: u32,
    scanline: u32,
    scaling: u32,
}

unsafe extern "win64" fn get_display_modes(
    _this: *const Object,
    format: u32,
    flags: u32,
    count: *mut u32,
    modes: *mut ModeDesc,
) -> i32 {
    const MORE_DATA: i32 = 0x887a_0003_u32 as i32;
    if count.is_null() || flags & !3 != 0 {
        return E_INVALIDARG;
    }
    // Mead exposes the current SDR desktop mode in either swap-chain format.
    if !matches!(format, 28 | 87) {
        unsafe { count.write_unaligned(0) };
        return 0;
    }
    let capacity = if modes.is_null() { 0 } else { unsafe { count.read_unaligned() } };
    unsafe { count.write_unaligned(1) };
    if modes.is_null() {
        return 0;
    }
    if capacity == 0 {
        return MORE_DATA;
    }
    let Some(mode) = desktop_mode(format) else {
        unsafe { count.write_unaligned(0) };
        return DXGI_NOT_FOUND;
    };
    unsafe { modes.write_unaligned(mode) };
    0
}

fn desktop_mode(format: u32) -> Option<ModeDesc> {
    const SIZE: u16 = 220;
    let mut settings = [0u8; SIZE as usize];
    unsafe { settings.as_mut_ptr().add(68).cast::<u16>().write_unaligned(SIZE) };
    if unsafe { crate::user32::EnumDisplaySettingsW(std::ptr::null(), u32::MAX, settings.as_mut_ptr()) } == 0 {
        return None;
    }
    let field = |offset| unsafe { settings.as_ptr().add(offset).cast::<u32>().read_unaligned() };
    Some(ModeDesc {
        width: field(172),
        height: field(176),
        refresh: [field(184), 1],
        format,
        scanline: 1, // Progressive.
        scaling: 0,
    })
}

unsafe extern "win64" fn closest_mode(
    _this: *const Object,
    requested: *const ModeDesc,
    out: *mut ModeDesc,
    device: *const Object,
) -> i32 {
    if requested.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let requested = unsafe { requested.read_unaligned() };
    let format = match requested.format {
        0 if device.is_null() => return E_INVALIDARG,
        0 => 87, // Default desktop BGRA8.
        format @ (28 | 87) => format,
        _ => return DXGI_NOT_FOUND,
    };
    let Some(mode) = desktop_mode(format) else {
        return DXGI_NOT_FOUND;
    };
    unsafe { out.write_unaligned(mode) };
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ModeDesc1 {
    base: ModeDesc,
    stereo: i32,
}

unsafe extern "win64" fn get_display_modes1(
    this: *const Object,
    format: u32,
    flags: u32,
    count: *mut u32,
    modes: *mut ModeDesc1,
) -> i32 {
    if flags & !15 != 0 {
        return E_INVALIDARG;
    }
    let mut mode = std::mem::MaybeUninit::uninit();
    let target = if modes.is_null() { std::ptr::null_mut() } else { mode.as_mut_ptr() };
    let result = unsafe { get_display_modes(this, format, flags & 3, count, target) };
    if result == 0 && !modes.is_null() && unsafe { count.read_unaligned() } != 0 {
        unsafe { modes.write_unaligned(ModeDesc1 { base: mode.assume_init(), stereo: 0 }) };
    }
    result
}

unsafe extern "win64" fn closest_mode1(
    this: *const Object,
    requested: *const ModeDesc1,
    out: *mut ModeDesc1,
    device: *const Object,
) -> i32 {
    if requested.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let requested = unsafe { requested.read_unaligned() };
    if requested.stereo != 0 {
        return DXGI_NOT_FOUND;
    }
    let mut mode = std::mem::MaybeUninit::uninit();
    let result = unsafe { closest_mode(this, &requested.base, mode.as_mut_ptr(), device) };
    if result == 0 {
        unsafe { out.write_unaligned(ModeDesc1 { base: mode.assume_init(), stereo: 0 }) };
    }
    result
}

pub(super) fn refresh_clock() -> (u64, u64) {
    let mut ticks = 0;
    unsafe { crate::host::QueryPerformanceCounter(&mut ticks) };
    let period = crate::host::performance_frequency() as u64
        / u64::from(crate::user32::DESKTOP_REFRESH_HZ);
    (ticks.max(0) as u64, period)
}

pub(super) fn wait_until_tick(target: u64) {
    let (now, _) = refresh_clock();
    let delay = target.saturating_sub(now);
    if delay != 0 {
        let frequency = crate::host::performance_frequency() as u128;
        let nanos = (u128::from(delay) * 1_000_000_000).div_ceil(frequency);
        std::thread::sleep(std::time::Duration::from_nanos(nanos as u64));
    }
}

extern "win64" fn wait_for_vblank(_this: *const Object) -> i32 {
    let (now, period) = refresh_clock();
    wait_until_tick((now / period + 1) * period);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_ownership_arbitrates_shared_and_exclusive_claims() {
        unsafe {
            let factory = Arc::from_raw(Object::new_ptr(State::Factory(Default::default())));
            let adapter = Arc::from_raw(Object::new_ptr(State::Adapter(0, factory, Default::default())));
            let first = Object::new_ptr(State::Output(adapter.clone()));
            let second = Object::new_ptr(State::Output(adapter));
            let take: unsafe extern "win64" fn(*const Object, usize, i32) -> i32 =
                std::mem::transmute(vtable()[11]);
            let relinquish: unsafe extern "win64" fn(*const Object) =
                std::mem::transmute(vtable()[12]);
            // The lease is attached to the output, and only checks that a device was supplied.
            let provided = first as usize;
            assert_eq!(take(first, 0, 1), 0x887a_0001u32 as i32);
            assert_eq!(take(first, provided, 0), 0);
            assert_eq!(take(second, provided, 0), 0);
            assert_eq!(take(first, provided, 1), 0x887a_0022u32 as i32);
            relinquish(second);
            assert_eq!(take(first, provided, 1), 0);
            assert_eq!(take(second, provided, 0), 0x887a_0022u32 as i32);
            assert_eq!(super::super::release(first), 0);
            assert_eq!(take(second, provided, 1), 0);
            assert_eq!(super::super::release(second), 0);
        }
    }

    #[test]
    fn output_descriptor_reflects_guest_monitor() {
        unsafe {
            let adapter = Arc::from_raw(Object::new_ptr(State::Factory(Default::default())));
            let output = Object::new_ptr(State::Output(adapter));
            let mut desc = std::mem::MaybeUninit::uninit();
            assert_eq!(get_desc(output, desc.as_mut_ptr()), 0);
            let desc = desc.assume_init();
            assert_eq!(desc.monitor, crate::user32::MonitorFromWindow(0, 1));
            assert!(desc.desktop[2] > desc.desktop[0] && desc.desktop[3] > desc.desktop[1]);
            assert_eq!((desc.attached, desc.rotation), (1, 1));
            let get_modes: unsafe extern "win64" fn(*const Object, u32, u32, *mut u32, *mut ModeDesc) -> i32 =
                std::mem::transmute(vtable()[8]);
            let mut count = 0;
            let mut mode = std::mem::MaybeUninit::uninit();
            assert_eq!(get_modes(output, 28, 0, &mut count, mode.as_mut_ptr()), 0x887a_0003_u32 as i32);
            assert_eq!(count, 1);
            assert_eq!(get_modes(output, 28, 0, &mut count, mode.as_mut_ptr()), 0);
            let mode = mode.assume_init();
            assert_eq!(mode.width as i32, desc.desktop[2] - desc.desktop[0]);
            assert_eq!(mode.height as i32, desc.desktop[3] - desc.desktop[1]);
            assert_eq!(mode.refresh, [60, 1]);
            let closest: unsafe extern "win64" fn(
                *const Object, *const ModeDesc, *mut ModeDesc, *const Object,
            ) -> i32 = std::mem::transmute(vtable()[9]);
            let wanted = ModeDesc { width: 64, height: 64, ..mode };
            let mut result = std::mem::MaybeUninit::uninit();
            assert_eq!(closest(output, &wanted, result.as_mut_ptr(), std::ptr::null()), 0);
            let result = result.assume_init();
            assert_eq!((result.width, result.height, result.format), (mode.width, mode.height, 28));
            let mut output1 = std::ptr::null();
            assert_eq!(query(output, &OUTPUT1, &mut output1), 0);
            let mut stereo_mode = std::mem::MaybeUninit::uninit();
            assert_eq!(get_display_modes1(output1, 87, 4, &mut count, stereo_mode.as_mut_ptr()), 0);
            let mode = stereo_mode.assume_init();
            assert_eq!((mode.base.format, mode.stereo), (87, 0));
            assert_eq!(closest_mode1(output1, &ModeDesc1 { stereo: 1, ..mode },
                stereo_mode.as_mut_ptr(), std::ptr::null()), DXGI_NOT_FOUND);
            assert_eq!(super::super::release(output1), 1);
            let wait: extern "win64" fn(*const Object) -> i32 = std::mem::transmute(vtable()[10]);
            let (before, period) = refresh_clock();
            assert_eq!(wait(output), 0);
            let (after, _) = refresh_clock();
            assert!(after / period > before / period);
            assert_eq!(super::super::release(output), 0);
        }
    }
}
