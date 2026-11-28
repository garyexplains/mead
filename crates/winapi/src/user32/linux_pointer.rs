use std::cell::Cell;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use super::{MESSAGE_QUEUE, QueuedMessage, pack_mouse_lparam, pointer_position};

const MOUSE_ID: u32 = 1;
const MOUSE_TYPE: u32 = 4;
const MOUSE_DEVICE: usize = 0x103f_0001;
static MOUSE_IN_POINTER: AtomicU8 = AtomicU8::new(0);
static FRAME: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Debug)]
pub(super) struct Sample {
    frame: u32,
    flags: u32,
    keys: u32,
    change: u32,
    counter: i64,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct PointerInfo {
    kind: u32,
    id: u32,
    frame: u32,
    flags: u32,
    device: usize,
    target: usize,
    pixel: [i32; 2],
    himetric: [i32; 2],
    pixel_raw: [i32; 2],
    himetric_raw: [i32; 2],
    time: u32,
    history_count: u32,
    input_data: i32,
    key_states: u32,
    performance_count: i64,
    button_change: u32,
}

thread_local! {
    static LAST_POINTER: Cell<Option<PointerInfo>> = const { Cell::new(None) };
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

pub extern "win64" fn EnableMouseInPointer(enable: i32) -> i32 {
    let mode = if enable != 0 { 2 } else { 1 };
    match MOUSE_IN_POINTER.compare_exchange(0, mode, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => 1,
        Err(previous) if previous == mode => 1,
        Err(_) => fail(5),
    }
}

pub extern "win64" fn IsMouseInPointerEnabled() -> i32 {
    i32::from(MOUSE_IN_POINTER.load(Ordering::Relaxed) == 2)
}

fn mouse_sample(message: u32, buttons: usize) -> (u32, Sample) {
    let (event, kind, change) = match message {
        super::WM_LBUTTONDOWN => (0x0246, 0x10000, 1),
        super::WM_LBUTTONUP => (0x0247, 0x40000, 2),
        super::WM_RBUTTONDOWN => (0x0246, 0x10000, 3),
        super::WM_RBUTTONUP => (0x0247, 0x40000, 4),
        super::WM_MBUTTONDOWN => (0x0246, 0x10000, 5),
        super::WM_MBUTTONUP => (0x0247, 0x40000, 6),
        _ => (0x0245, 0x20000, 0),
    };
    let mut flags = kind | 0x2002; // Primary and in range.
    for (mouse, pointer) in [(1, 0x10), (2, 0x20), (16, 0x40)] {
        if buttons & mouse != 0 {
            flags |= pointer | 4; // Button and in-contact state.
        }
    }
    let mut counter = 0;
    unsafe { crate::kernel32::QueryPerformanceCounter(&mut counter) };
    (
        event,
        Sample {
            frame: FRAME.fetch_add(1, Ordering::Relaxed),
            flags,
            keys: (buttons & 12) as u32,
            change,
            counter,
        },
    )
}

pub(super) fn post(target: usize, message: u32, buttons: usize) -> bool {
    if IsMouseInPointerEnabled() == 0 {
        return false;
    }
    let (message, sample) = mouse_sample(message, buttons);
    let point = pointer_position();
    let mut flags = sample.flags & 0x21f6;
    if message == 0x0246 {
        flags |= 4;
    }
    let (time, extra) = super::linux_send_input::queued_metadata();
    MESSAGE_QUEUE.lock().unwrap().push_back(QueuedMessage {
        seen: 0,
        thread: crate::kernel32::GetCurrentThreadId(),
        hwnd: target,
        message,
        wp: ((flags << 16) | MOUSE_ID) as usize,
        lp: pack_mouse_lparam(point[0], point[1]),
        time,
        extra,
        point,
        pointer: Some(sample),
    });
    true
}

pub(super) fn receive(message: QueuedMessage) {
    let Some(sample) = message.pointer else {
        return;
    };
    let himetric = message
        .point
        .map(|value| (i64::from(value) * 2540 / 96) as i32);
    LAST_POINTER.set(Some(PointerInfo {
        kind: MOUSE_TYPE,
        id: MOUSE_ID,
        frame: sample.frame,
        flags: sample.flags,
        device: MOUSE_DEVICE,
        target: message.hwnd,
        pixel: message.point,
        himetric,
        pixel_raw: message.point,
        himetric_raw: himetric,
        time: message.time,
        history_count: 1,
        input_data: 0,
        key_states: sample.keys,
        performance_count: sample.counter,
        button_change: sample.change,
    }));
}

fn current(id: u32) -> Option<PointerInfo> {
    LAST_POINTER.get().filter(|info| info.id == id)
}

pub unsafe extern "win64" fn GetPointerType(id: u32, output: *mut u32) -> i32 {
    if output.is_null() {
        return fail(87);
    }
    let Some(info) = current(id) else {
        return fail(87);
    };
    unsafe { output.write_unaligned(info.kind) };
    1
}

pub unsafe extern "win64" fn GetPointerInfo(id: u32, output: *mut PointerInfo) -> i32 {
    if output.is_null() {
        return fail(87);
    }
    let Some(info) = current(id) else {
        return fail(87);
    };
    unsafe { output.write_unaligned(info) };
    1
}

// X11 currently supplies only mouse samples. Report the Win32 query errors
// for a mouse pointer or a pointer whose frame is unavailable.
fn unavailable_device_sample(id: u32, valid_arguments: bool) -> i32 {
    if !valid_arguments || id == 0 {
        return fail(87); // ERROR_INVALID_PARAMETER
    }
    if current(id).is_some() {
        return fail(1629); // ERROR_DATATYPE_MISMATCH
    }
    fail(232) // ERROR_NO_DATA
}

pub extern "win64" fn GetPointerPenInfo(id: u32, output: *mut u8) -> i32 {
    unavailable_device_sample(id, !output.is_null())
}

pub extern "win64" fn GetPointerPenInfoHistory(
    id: u32,
    entries: *mut u32,
    _output: *mut u8,
) -> i32 {
    unavailable_device_sample(id, !entries.is_null())
}

pub extern "win64" fn GetPointerFrameTouchInfo(
    id: u32,
    pointers: *mut u32,
    _output: *mut u8,
) -> i32 {
    unavailable_device_sample(id, !pointers.is_null())
}

pub extern "win64" fn GetPointerFrameTouchInfoHistory(
    id: u32,
    entries: *mut u32,
    pointers: *mut u32,
    _output: *mut u8,
) -> i32 {
    unavailable_device_sample(id, !entries.is_null() && !pointers.is_null())
}

pub unsafe extern "win64" fn GetPointerDeviceRects(
    device: usize,
    device_rect: *mut [i32; 4],
    display_rect: *mut [i32; 4],
) -> i32 {
    if device_rect.is_null() || display_rect.is_null() {
        return fail(87);
    }
    if device != MOUSE_DEVICE {
        return fail(6);
    }
    let (width, height) = super::guest_screen_size();
    let rectangle = [0, 0, width, height];
    unsafe {
        device_rect.write_unaligned(rectangle);
        display_rect.write_unaligned(rectangle);
    }
    1
}

pub extern "win64" fn SkipPointerFrameMessages(id: u32) -> i32 {
    // The backend emits only one event per mouse frame.
    if current(id).is_some() { 1 } else { fail(87) }
}

#[test]
fn mouse_pointer_queries_report_the_delivered_frame() {
    let (event, sample) = mouse_sample(super::WM_LBUTTONDOWN, 1 | 8);
    assert_eq!(event, 0x0246);
    receive(QueuedMessage {
        seen: 0,
        thread: 0,
        hwnd: 123,
        message: event,
        wp: 1,
        lp: 0,
        time: 42,
        extra: 0,
        point: [96, -96],
        pointer: Some(sample),
    });
    let mut info = std::mem::MaybeUninit::uninit();
    assert_eq!(unsafe { GetPointerInfo(1, info.as_mut_ptr()) }, 1);
    let info = unsafe { info.assume_init() };
    assert_eq!(
        (info.kind, info.target, info.button_change, info.time),
        (4, 123, 1, 42)
    );
    assert_eq!(info.himetric, [2540, -2540]);
    assert_eq!(std::mem::size_of::<PointerInfo>(), 96);
    assert_eq!(SkipPointerFrameMessages(1), 1);
    assert_eq!(SkipPointerFrameMessages(2), 0);
    let mut entries = 0;
    let mut pointers = 0;
    let mut output = 0;
    for query in [
        GetPointerPenInfo(1, &mut output),
        GetPointerPenInfoHistory(1, &mut entries, std::ptr::null_mut()),
        GetPointerFrameTouchInfo(1, &mut pointers, std::ptr::null_mut()),
        GetPointerFrameTouchInfoHistory(1, &mut entries, &mut pointers, std::ptr::null_mut()),
    ] {
        assert_eq!(query, 0);
    }
    assert_eq!(mead_rt::guest_last_error(), 1629);
    assert_eq!(GetPointerPenInfo(2, &mut output), 0);
    assert_eq!(mead_rt::guest_last_error(), 232);
    assert_eq!(GetPointerPenInfo(1, std::ptr::null_mut()), 0);
    assert_eq!(mead_rt::guest_last_error(), 87);
    assert_eq!((entries, pointers, output), (0, 0, 0));
}
