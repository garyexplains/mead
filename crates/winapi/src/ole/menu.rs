//! In-place OLE menu group dispatch for Linux USER32 menus.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const INVALID: i32 = 0x8007_0057u32 as i32;
const FAILURE: i32 = 0x8000_4005u32 as i32;

#[derive(Clone, Copy)]
struct Descriptor {
    menu: usize,
    widths: [usize; 6],
}

impl Descriptor {
    fn object_group(self, mut index: usize) -> bool {
        for (group, width) in self.widths.into_iter().enumerate() {
            if index < width {
                return group % 2 == 1;
            }
            index -= width;
        }
        false
    }
}

struct Binding {
    descriptor: usize,
    active: usize,
}

#[derive(Default)]
struct State {
    descriptors: BTreeMap<usize, Descriptor>,
    frames: BTreeMap<usize, Binding>,
}

static STATE: Mutex<State> = Mutex::new(State {
    descriptors: BTreeMap::new(),
    frames: BTreeMap::new(),
});
static NEXT: AtomicUsize = AtomicUsize::new(0x1080_0000);

pub unsafe extern "win64" fn OleCreateMenuDescriptor(
    menu: usize,
    widths: *const [i32; 6],
) -> usize {
    if widths.is_null() || menu == 0 {
        return 0;
    }
    let widths = unsafe { widths.read_unaligned() };
    if widths.iter().any(|&width| width < 0) {
        return 0;
    }
    let width = widths.map(|width| width as usize);
    let count = crate::user32::linux_ui::GetMenuItemCount(menu);
    if count < 0 || widths.iter().map(|&width| i64::from(width)).sum::<i64>() != i64::from(count) {
        return 0;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    STATE.lock().unwrap().descriptors.insert(
        handle,
        Descriptor {
            menu,
            widths: width,
        },
    );
    handle
}

pub extern "win64" fn OleDestroyMenuDescriptor(handle: usize) -> i32 {
    let mut state = STATE.lock().unwrap();
    if state
        .frames
        .values()
        .any(|binding| binding.descriptor == handle)
    {
        return FAILURE;
    }
    if state.descriptors.remove(&handle).is_some() {
        0
    } else {
        INVALID
    }
}

pub extern "win64" fn OleSetMenuDescriptor(
    descriptor: usize,
    frame: usize,
    active: usize,
    _frame_interface: usize,
    _active_interface: usize,
) -> i32 {
    if crate::user32::IsWindow(frame) == 0 {
        return INVALID;
    }
    if descriptor == 0 {
        STATE.lock().unwrap().frames.remove(&frame);
        return 0;
    }
    if frame == active || crate::user32::IsWindow(active) == 0 {
        return INVALID;
    }
    let mut state = STATE.lock().unwrap();
    if !state.descriptors.contains_key(&descriptor) {
        return INVALID;
    }
    if state.frames.contains_key(&frame) {
        return FAILURE;
    }
    state.frames.insert(frame, Binding { descriptor, active });
    0
}

pub(crate) fn forget(window: usize) {
    STATE
        .lock()
        .unwrap()
        .frames
        .retain(|&frame, binding| frame != window && binding.active != window);
}

pub(crate) fn object_window(frame: usize, menu: usize, index: Option<usize>) -> Option<usize> {
    let state = STATE.lock().unwrap();
    let binding = state.frames.get(&frame)?;
    let descriptor = state.descriptors.get(&binding.descriptor)?;
    (descriptor.menu == menu && index.is_none_or(|index| descriptor.object_group(index)))
        .then_some(binding.active)
}

#[test]
fn ole_menu_routes_alternating_groups_and_removes_the_binding() {
    use crate::user32::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DestroyMenu, DestroyWindow,
    };

    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let title: Vec<_> = "Menu".encode_utf16().chain([0]).collect();
    let create = || unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            60,
            40,
            0,
            0,
            0,
            0,
        )
    };
    let frame = create();
    let active = create();
    let menu = CreatePopupMenu();
    for command in 1..=4 {
        assert_eq!(unsafe { AppendMenuW(menu, 0, command, title.as_ptr()) }, 1);
    }
    let handle = unsafe { OleCreateMenuDescriptor(menu, &[1, 2, 0, 0, 1, 0]) };
    assert_ne!(handle, 0);
    assert_eq!(OleSetMenuDescriptor(handle, frame, active, 0, 0), 0);
    for (index, expected) in [
        (None, Some(active)),
        (Some(0), None),
        (Some(1), Some(active)),
        (Some(2), Some(active)),
        (Some(3), None),
    ] {
        assert_eq!(object_window(frame, menu, index), expected);
    }
    assert_eq!(OleDestroyMenuDescriptor(handle), FAILURE);
    assert_eq!(OleSetMenuDescriptor(0, frame, 0, 0, 0), 0);
    assert_eq!(object_window(frame, menu, Some(1)), None);
    assert_eq!(OleDestroyMenuDescriptor(handle), 0);
    assert_eq!(DestroyMenu(menu), 1);
    assert_eq!(DestroyWindow(frame), 1);
    assert_eq!(DestroyWindow(active), 1);
}
