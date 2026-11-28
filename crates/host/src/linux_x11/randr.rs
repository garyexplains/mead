use super::{HostLibrary, transmute_symbol};
use std::sync::OnceLock;

#[repr(C)]
struct Mode {
    id: usize,
    width: u32,
    height: u32,
    dot_clock: usize,
    h_sync_start: u32,
    h_sync_end: u32,
    h_total: u32,
    h_skew: u32,
    v_sync_start: u32,
    v_sync_end: u32,
    v_total: u32,
    name: *const u8,
    name_length: u32,
    flags: usize,
}

#[repr(C)]
struct Resources {
    timestamp: usize,
    config_timestamp: usize,
    crtc_count: i32,
    crtcs: *const usize,
    output_count: i32,
    outputs: *const usize,
    mode_count: i32,
    modes: *const Mode,
}

// Only the prefix of XRRCrtcInfo is needed to select an active mode.
#[repr(C)]
struct Crtc {
    timestamp: usize,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    mode: usize,
}

struct Randr {
    version: unsafe extern "C" fn(usize, *mut i32, *mut i32) -> i32,
    resources: unsafe extern "C" fn(usize, usize) -> *mut Resources,
    free_resources: unsafe extern "C" fn(*mut Resources),
    crtc: unsafe extern "C" fn(usize, *mut Resources, usize) -> *mut Crtc,
    free_crtc: unsafe extern "C" fn(*mut Crtc),
}

pub(super) fn timing(display: usize, root: usize) -> Option<[u32; 2]> {
    static RANDR: OnceLock<Option<Randr>> = OnceLock::new();
    let lib = RANDR
        .get_or_init(|| {
            let lib = HostLibrary::load("libXrandr.so.2")?;
            Some(Randr {
                version: transmute_symbol(&lib, "XRRQueryVersion")?,
                resources: transmute_symbol(&lib, "XRRGetScreenResourcesCurrent")?,
                free_resources: transmute_symbol(&lib, "XRRFreeScreenResources")?,
                crtc: transmute_symbol(&lib, "XRRGetCrtcInfo")?,
                free_crtc: transmute_symbol(&lib, "XRRFreeCrtcInfo")?,
            })
        })
        .as_ref()?;
    let (mut major, mut minor) = (0, 0);
    if unsafe { (lib.version)(display, &mut major, &mut minor) } == 0 || (major, minor) < (1, 3) {
        return None;
    }
    let raw = unsafe { (lib.resources)(display, root) };
    let resources = unsafe { raw.as_ref()? };
    let selected = current_mode(lib, display, raw, resources);
    unsafe { (lib.free_resources)(raw) };
    selected
}

fn current_mode(
    lib: &Randr,
    display: usize,
    raw: *mut Resources,
    resources: &Resources,
) -> Option<[u32; 2]> {
    if resources.crtc_count <= 0
        || resources.mode_count <= 0
        || resources.crtcs.is_null()
        || resources.modes.is_null()
    {
        return None;
    }
    let crtcs =
        unsafe { std::slice::from_raw_parts(resources.crtcs, resources.crtc_count as usize) };
    let modes =
        unsafe { std::slice::from_raw_parts(resources.modes, resources.mode_count as usize) };
    let mut first = None;
    for &id in crtcs {
        let raw_crtc = unsafe { (lib.crtc)(display, raw, id) };
        let Some(crtc) = (unsafe { raw_crtc.as_ref() }) else {
            continue;
        };
        let mode = crtc.mode;
        let at_origin = crtc.x <= 0
            && crtc.y <= 0
            && i64::from(crtc.x) + i64::from(crtc.width) > 0
            && i64::from(crtc.y) + i64::from(crtc.height) > 0;
        unsafe { (lib.free_crtc)(raw_crtc) };
        if mode == 0 {
            continue;
        }
        let timing = modes
            .iter()
            .find(|item| item.id == mode)
            .and_then(mode_timing);
        if timing.is_some() && at_origin {
            return timing;
        }
        first = first.or(timing);
    }
    first
}

fn mode_timing(mode: &Mode) -> Option<[u32; 2]> {
    let dot_clock = mode.dot_clock as f64;
    if dot_clock == 0.0 || mode.h_total == 0 || mode.v_total == 0 {
        return None;
    }
    let horizontal = dot_clock / f64::from(mode.h_total);
    let mut vertical = horizontal / f64::from(mode.v_total);
    if mode.flags & 0x10 != 0 {
        vertical *= 2.0;
    } // RR_Interlace
    if mode.flags & 0x20 != 0 {
        vertical /= 2.0;
    } // RR_DoubleScan
    Some([horizontal.round() as u32, vertical.round() as u32])
}

#[test]
fn mode_timing_reports_frequencies_in_hertz() {
    let mut mode = Mode {
        id: 1,
        width: 1920,
        height: 1080,
        dot_clock: 148_500_000,
        h_sync_start: 2008,
        h_sync_end: 2052,
        h_total: 2200,
        h_skew: 0,
        v_sync_start: 1084,
        v_sync_end: 1089,
        v_total: 1125,
        name: std::ptr::null(),
        name_length: 0,
        flags: 0,
    };
    assert_eq!(mode_timing(&mode), Some([67_500, 60]));
    mode.flags = 0x10;
    assert_eq!(mode_timing(&mode), Some([67_500, 120]));
    mode.dot_clock = 0;
    assert_eq!(mode_timing(&mode), None);
}
