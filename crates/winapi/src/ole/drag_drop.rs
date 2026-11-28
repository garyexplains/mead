//! In-process OLE drag and drop over the guest message queue.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::user32;

const INVALID: i32 = 0x8007_0057u32 as i32;
const FAILURE: i32 = 0x8000_4005u32 as i32;
const DROP: i32 = 0x0004_0100;
const CANCEL: i32 = 0x0004_0101;
const USE_DEFAULT_CURSORS: i32 = 0x0004_0102;

struct Reference(usize);

impl Reference {
    unsafe fn new(pointer: usize) -> Self {
        let object = Self(pointer);
        let add_ref: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(object.method(1)) };
        unsafe { add_ref(pointer) };
        object
    }

    unsafe fn method(&self, slot: usize) -> usize {
        unsafe { (*(self.0 as *const *const usize)).add(slot).read() }
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(self.method(2)) };
        unsafe { release(self.0) };
    }
}

static TARGETS: Mutex<BTreeMap<usize, Arc<Reference>>> = Mutex::new(BTreeMap::new());

pub unsafe extern "win64" fn RegisterDragDrop(window: usize, target: usize) -> i32 {
    if user32::IsWindow(window) == 0 {
        return 0x8004_0102u32 as i32;
    }
    if target == 0 {
        return INVALID;
    }
    // Hold a COM reference before publishing the entry. Release it outside the registry lock.
    let target = Arc::new(unsafe { Reference::new(target) });
    let mut targets = TARGETS.lock().unwrap();
    if targets.contains_key(&window) {
        return 0x8004_0101u32 as i32;
    }
    targets.insert(window, target);
    0
}

pub unsafe extern "win64" fn RevokeDragDrop(window: usize) -> i32 {
    let target = TARGETS.lock().unwrap().remove(&window);
    if target.is_some() {
        0
    } else {
        0x8004_0100u32 as i32
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Input {
    point: u64,
    keys: u32,
    escape: bool,
}

fn input() -> Input {
    let ([x, y], mask) = mead_host::linux_x11::pointer_state().unwrap_or_else(|| {
        let mut point = [0i32; 2];
        unsafe { user32::GetCursorPos(point.as_mut_ptr().cast()) };
        (point, 0)
    });
    let keys = u32::from(mask & 0x100 != 0)
        | (u32::from(mask & 0x400 != 0) << 1)
        | (u32::from(mask & 1 != 0 || user32::GetKeyState(0x10) < 0) << 2)
        | (u32::from(mask & 4 != 0 || user32::GetKeyState(0x11) < 0) << 3)
        | (u32::from(mask & 0x200 != 0) << 4)
        | (u32::from(mask & 8 != 0 || user32::GetKeyState(0x12) < 0) << 5);
    Input {
        point: u64::from(x as u32) | (u64::from(y as u32) << 32),
        keys,
        escape: false,
    }
}

fn find_target(point: u64) -> Option<(usize, Arc<Reference>)> {
    let thread = crate::kernel32::GetCurrentThreadId();
    let mut window = user32::WindowFromPoint(point);
    while window != 0
        && unsafe { user32::GetWindowThreadProcessId(window, std::ptr::null_mut()) } == thread
    {
        if let Some(target) = TARGETS.lock().unwrap().get(&window).cloned() {
            return Some((window, target));
        }
        window = user32::GetAncestor(window, 1); // GA_PARENT excludes popup owners.
    }
    None
}

struct Drag {
    target: Option<(usize, Arc<Reference>)>,
    effect: u32,
}

impl Drag {
    fn leave(&mut self) {
        let Some((_, target)) = self.target.take() else {
            return;
        };
        let callback: unsafe extern "win64" fn(usize) -> i32 =
            unsafe { std::mem::transmute(target.method(5)) };
        unsafe { callback(target.0) };
        self.effect = 0;
    }

    fn update(&mut self, data: usize, input: Input, allowed: u32, changed: bool) {
        let next = find_target(input.point);
        let same = match (&self.target, &next) {
            (Some((window, target)), Some((new_window, new_target))) => {
                window == new_window && Arc::ptr_eq(target, new_target)
            }
            _ => false,
        };
        if !same {
            self.leave();
            self.target = next;
        }
        let Some((_, target)) = &self.target else {
            return;
        };
        if same && !changed {
            return;
        }
        let mut effect = allowed;
        let status = if same {
            let over: unsafe extern "win64" fn(usize, u32, u64, *mut u32) -> i32 =
                unsafe { std::mem::transmute(target.method(4)) };
            unsafe { over(target.0, input.keys, input.point, &mut effect) }
        } else {
            let enter: unsafe extern "win64" fn(usize, usize, u32, u64, *mut u32) -> i32 =
                unsafe { std::mem::transmute(target.method(3)) };
            unsafe { enter(target.0, data, input.keys, input.point, &mut effect) }
        };
        self.effect = if status >= 0 { effect & allowed } else { 0 };
    }

    fn finish(&mut self, data: usize, input: Input, allowed: u32, output: *mut u32) -> i32 {
        if self.effect & 7 == 0 {
            return DROP;
        }
        let Some((_, target)) = self.target.take() else {
            return DROP;
        };
        let callback: unsafe extern "win64" fn(usize, usize, u32, u64, *mut u32) -> i32 =
            unsafe { std::mem::transmute(target.method(6)) };
        let mut effect = allowed;
        let status = unsafe { callback(target.0, data, input.keys, input.point, &mut effect) };
        if status < 0 {
            return status;
        }
        unsafe { output.write_unaligned(effect & allowed) };
        DROP
    }
}

impl Drop for Drag {
    fn drop(&mut self) {
        self.leave();
    }
}

thread_local! {
    static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct ActiveDrag;
impl Drop for ActiveDrag {
    fn drop(&mut self) {
        ACTIVE.set(false);
    }
}

pub unsafe extern "win64" fn DoDragDrop(
    data: usize,
    source: usize,
    allowed: u32,
    output: *mut u32,
) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if data == 0 || source == 0 {
        return INVALID;
    }
    if ACTIVE.replace(true) {
        return FAILURE;
    }
    let _active = ActiveDrag;
    let data = unsafe { Reference::new(data) };
    let source = unsafe { Reference::new(source) };
    let query: unsafe extern "win64" fn(usize, i32, u32) -> i32 =
        unsafe { std::mem::transmute(source.method(3)) };
    let feedback: unsafe extern "win64" fn(usize, u32) -> i32 =
        unsafe { std::mem::transmute(source.method(4)) };
    let cursor = user32::linux_cursor::DragCursor::new();
    let mut drag = Drag {
        target: None,
        effect: 0,
    };
    let mut previous = None;
    let mut escape = false;
    loop {
        let mut state = input();
        state.escape = escape;
        let changed = previous != Some(state);
        if changed {
            let status = unsafe { query(source.0, i32::from(escape), state.keys) };
            match status {
                CANCEL => return CANCEL,
                DROP => {
                    drag.update(data.0, state, allowed, false);
                    return drag.finish(data.0, state, allowed, output);
                }
                0 => {}
                other => return other,
            }
        }
        let effect = drag.effect;
        drag.update(data.0, state, allowed, changed);
        if changed || effect != drag.effect {
            let status = unsafe { feedback(source.0, drag.effect) };
            if status == USE_DEFAULT_CURSORS {
                cursor.update(drag.effect);
            } else if status != 0 {
                return status;
            }
        }
        previous = Some(state);

        let mut buffer = [0u64; 6];
        let message = buffer.as_mut_ptr().cast::<u8>();
        unsafe {
            if user32::PeekMessageW(message, 0, 0, 0, 1) == 0 {
                std::thread::sleep(std::time::Duration::from_millis(8));
                continue;
            }
            let kind = message.add(8).cast::<u32>().read_unaligned();
            let wp = message.add(16).cast::<usize>().read_unaligned();
            match kind {
                0x0012 => {
                    // Preserve WM_QUIT for the outer loop.
                    user32::PostQuitMessage(wp as i32);
                    return CANCEL;
                }
                0x001f => return CANCEL, // WM_CANCELMODE
                0x0100 | 0x0104 => escape |= wp == 0x1b,
                0x0101 | 0x0105 | 0x0200..=0x020e => {}
                _ => {
                    user32::TranslateMessage(message);
                    user32::DispatchMessageW(message);
                }
            }
        }
    }
}

#[test]
fn drag_drop_negotiates_effect_and_preserves_com_references() {
    use std::sync::atomic::{AtomicU32, Ordering};

    #[repr(C)]
    struct Object {
        table: *const usize,
        refs: AtomicU32,
        enters: AtomicU32,
        drops: AtomicU32,
    }
    extern "win64" fn add_ref(this: &Object) -> u32 {
        this.refs.fetch_add(1, Ordering::Relaxed) + 1
    }
    extern "win64" fn release(this: &Object) -> u32 {
        this.refs.fetch_sub(1, Ordering::Relaxed) - 1
    }
    extern "win64" fn query(_: usize, _: i32, _: u32) -> i32 {
        DROP
    }
    extern "win64" fn enter(this: &Object, _: usize, _: u32, _: u64, effect: &mut u32) -> i32 {
        this.enters.fetch_add(1, Ordering::Relaxed);
        *effect = 1;
        0
    }
    extern "win64" fn deliver(this: &Object, _: usize, _: u32, _: u64, effect: &mut u32) -> i32 {
        this.drops.fetch_add(1, Ordering::Relaxed);
        *effect = 1 | 4;
        0
    }
    let reference = [
        0,
        add_ref as *const () as usize,
        release as *const () as usize,
    ];
    let source_methods = [
        reference[0],
        reference[1],
        reference[2],
        query as *const () as usize,
        0,
    ];
    let target_methods = [
        reference[0],
        reference[1],
        reference[2],
        enter as *const () as usize,
        0,
        0,
        deliver as *const () as usize,
    ];
    let make = |table: &[usize]| Object {
        table: table.as_ptr(),
        refs: AtomicU32::new(1),
        enters: AtomicU32::new(0),
        drops: AtomicU32::new(0),
    };
    let (data, source, target) = (
        make(&reference),
        make(&source_methods),
        make(&target_methods),
    );
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let point = input().point;
    let window = unsafe {
        user32::CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0x1000_0000,
            point as i32 - 10,
            (point >> 32) as i32 - 10,
            60,
            40,
            0,
            0,
            0,
            0,
        )
    };
    assert_ne!(window, 0);
    assert_eq!(
        unsafe { RegisterDragDrop(window, &target as *const _ as usize) },
        0
    );
    let mut effect = 0;
    let result = unsafe {
        DoDragDrop(
            &data as *const _ as usize,
            &source as *const _ as usize,
            3,
            &mut effect,
        )
    };
    assert_eq!(unsafe { RevokeDragDrop(window) }, 0);
    assert_eq!(user32::DestroyWindow(window), 1);
    assert_eq!((result, effect), (DROP, 1));
    assert_eq!(target.enters.load(Ordering::Relaxed), 1);
    assert_eq!(target.drops.load(Ordering::Relaxed), 1);
    for object in [&data, &source, &target] {
        assert_eq!(object.refs.load(Ordering::Relaxed), 1);
    }
}
