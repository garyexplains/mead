use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use mead_host::linux_x11::{HostEvent, HostEventKind, PopupWindow};

use super::{
    draw_popup_rows, layout_popup, Bounds, Canvas, MenuItem, PopupLayout, MENUS, MF_POPUP,
};
use crate::user32::{self, WM_QUIT};

const NONOTIFY: u32 = 0x80;
const RETURNCMD: u32 = 0x100;
const RIGHTBUTTON: u32 = 2;
static TRACKING: Mutex<()> = Mutex::new(());
static ACTIVE_XID: AtomicUsize = AtomicUsize::new(0);
struct PopupEvents {
    xid: usize,
    owner: u32,
    queue: VecDeque<HostEvent>,
}
static EVENTS: Mutex<Option<PopupEvents>> = Mutex::new(None);
#[cfg(test)]
static ROUTE_READY: std::sync::Condvar = std::sync::Condvar::new();

pub(in crate::user32) fn route(event: HostEvent) -> bool {
    if ACTIVE_XID.load(Ordering::Acquire) != event.xid || event.xid == 0 {
        return false;
    }
    let mut events = EVENTS.lock().unwrap();
    let Some(active) = events.as_mut().filter(|active| active.xid == event.xid) else {
        return false;
    };
    if matches!(event.kind, HostEventKind::MouseMove { .. })
        && active
            .queue
            .back()
            .is_some_and(|prior| matches!(prior.kind, HostEventKind::MouseMove { .. }))
    {
        active.queue.pop_back();
    }
    active.queue.push_back(event);
    let owner = active.owner;
    drop(events);
    user32::linux_message_wait::notify_thread(owner);
    true
}

struct EventRoute;
impl EventRoute {
    fn new(window: &PopupWindow) -> Self {
        let mut events = EVENTS.lock().unwrap();
        *events = Some(PopupEvents {
            xid: window.0.xid,
            owner: crate::kernel32::GetCurrentThreadId(),
            queue: VecDeque::new(),
        });
        ACTIVE_XID.store(window.0.xid, Ordering::Release);
        #[cfg(test)]
        ROUTE_READY.notify_all();
        Self
    }

    fn next(&self) -> Option<HostEvent> {
        EVENTS.lock().unwrap().as_mut()?.queue.pop_front()
    }
}

impl Drop for EventRoute {
    fn drop(&mut self) {
        ACTIVE_XID.store(0, Ordering::Release);
        *EVENTS.lock().unwrap() = None;
    }
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

fn overlaps(a: Bounds, b: Bounds) -> bool {
    a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]
}

fn position(
    [x, y]: [i32; 2],
    [width, height]: [i32; 2],
    [screen_w, screen_h]: [i32; 2],
    flags: u32,
    excluded: Option<Bounds>,
) -> [i32; 2] {
    let clamp = |x: i32, y: i32| [x.clamp(0, screen_w - width), y.clamp(0, screen_h - height)];
    let x = x.saturating_sub(match flags & 0x0c {
        4 => width / 2,
        8 => width,
        _ => 0,
    });
    let y = y.saturating_sub(match flags & 0x30 {
        0x10 => height / 2,
        0x20 => height,
        _ => 0,
    });
    let origin = clamp(x, y);
    let Some(exclude) = excluded else {
        return origin;
    };
    let clear = |[x, y]: [i32; 2]| !overlaps([x, y, x + width, y + height], exclude);
    if clear(origin) {
        return origin;
    }
    let [left, top, right, bottom] = exclude;
    let vertical = [clamp(x, bottom), clamp(x, top.saturating_sub(height))];
    let horizontal = [clamp(right, y), clamp(left.saturating_sub(width), y)];
    let (first, second) = if flags & 0x40 == 0 {
        (vertical, horizontal)
    } else {
        (horizontal, vertical)
    };
    first
        .into_iter()
        .chain(second)
        .find(|&point| clear(point))
        .unwrap_or(origin)
}

fn measure(items: &[MenuItem], width: i32, height: i32) -> Option<PopupLayout> {
    let mut scratch = [0];
    let canvas = Canvas::new(&mut scratch, 1, 1)?;
    let mut popup = layout_popup(&canvas, items, [0; 4], width, height, false);
    let top = popup.bounds[1];
    popup.bounds[1] = 0;
    popup.bounds[3] = (popup.bounds[3] - top).min(height);
    for row in &mut popup.rows {
        row[1] -= top;
        row[3] -= top;
    }
    Some(popup)
}

fn paint(window: &PopupWindow, items: &[MenuItem], layout: &PopupLayout, hovered: Option<usize>) {
    let width = layout.bounds[2] as u32;
    let height = layout.bounds[3] as u32;
    let mut pixels = vec![0; width as usize * height as usize];
    if let Some(canvas) = Canvas::new(&mut pixels, width, height) {
        draw_popup_rows(&canvas, items, layout, hovered, None);
    }
    mead_host::linux_x11::present_rgb(window.0, width, height, &pixels);
}

enum Action {
    Dismiss,
    Back,
    Choose { index: usize, screen: [i32; 2] },
}

fn selectable(item: &MenuItem) -> bool {
    item.enabled() && item.is_text()
}

fn track(
    hwnd: usize,
    items: &[MenuItem],
    layout: &PopupLayout,
    origin: [i32; 2],
    flags: u32,
    has_parent: bool,
) -> Option<Action> {
    let waiter = user32::linux_message_wait::Waiter::new()
        .map_err(|_| {
            mead_rt::set_guest_last_error(8);
        })
        .ok()?;
    let window = PopupWindow::open(
        origin[0],
        origin[1],
        layout.bounds[2] as u32,
        layout.bounds[3] as u32,
    )?;
    let route = EventRoute::new(&window);
    let mut hovered = None;
    paint(&window, items, layout, hovered);
    loop {
        waiter.clear();
        user32::drain_host_events();
        while let Some(event) = route.next() {
            let row = layout
                .rows
                .iter()
                .position(|&bounds| super::contains(bounds, event.x, event.y));
            let previous = hovered;
            match event.kind {
                HostEventKind::CloseRequested => return Some(Action::Dismiss),
                HostEventKind::MouseMove { .. } => {
                    hovered = row.filter(|&index| selectable(&items[index]))
                }
                HostEventKind::MouseDown { .. } if row.is_none() => return Some(Action::Dismiss),
                HostEventKind::MouseUp { screen, .. }
                    if event.param == 1 || (event.param == 3 && flags & RIGHTBUTTON != 0) =>
                {
                    if let Some(index) = row.filter(|&index| selectable(&items[index])) {
                        return Some(Action::Choose { index, screen });
                    }
                }
                HostEventKind::KeyDown { .. } => match event.param {
                    0x1b => return Some(Action::Dismiss),
                    0x25 if has_parent => return Some(Action::Back),
                    0x26 | 0x28 => {
                        let up = event.param == 0x26;
                        let len = items.len();
                        hovered = (1..=len)
                            .map(|offset| {
                                let start = hovered.unwrap_or(if up { 0 } else { len - 1 });
                                if up {
                                    (start + len - offset) % len
                                } else {
                                    (start + offset) % len
                                }
                            })
                            .find(|&index| selectable(&items[index]));
                    }
                    0x0d | 0x27 => {
                        if let Some(index) = hovered.filter(|&index| {
                            event.param == 0x0d || items[index].flags & MF_POPUP != 0
                        }) {
                            let [_, row_y, row_right, _] = layout.rows[index];
                            return Some(Action::Choose {
                                index,
                                screen: [origin[0] + row_right, origin[1] + row_y],
                            });
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
            if previous != hovered || matches!(event.kind, HostEventKind::Expose) {
                paint(&window, items, layout, hovered);
            }
        }

        if user32::IsWindow(hwnd) == 0 {
            return Some(Action::Dismiss);
        }
        if let Some(message) = user32::queued_message(0, 0, 0, false) {
            if message.message == WM_QUIT {
                return Some(Action::Dismiss);
            }
            if let Some(message) = user32::queued_message(0, 0, 0, true) {
                if message.message == WM_QUIT {
                    user32::MESSAGE_QUEUE.lock().unwrap().push_front(message);
                    return Some(Action::Dismiss);
                }
                let mut buffer = [0u64; 6];
                let pointer = buffer.as_mut_ptr().cast();
                unsafe {
                    user32::fill_message_buffer(pointer, message);
                    user32::TranslateMessage(pointer);
                    user32::DispatchMessageW(pointer);
                }
                if message.hwnd == hwnd && message.message == 0x001f {
                    return Some(Action::Dismiss); // WM_CANCELMODE
                }
            }
        } else {
            waiter.wait(u64::MAX);
        }
    }
}

pub(in crate::user32) fn run(
    menu: usize,
    flags: u32,
    x: i32,
    y: i32,
    hwnd: usize,
    excluded: Option<Bounds>,
) -> i32 {
    if user32::IsWindow(hwnd) == 0 {
        return fail(1400);
    }
    if !MENUS.lock().unwrap().entries.contains_key(&menu) {
        return fail(1401);
    }
    let Ok(_tracking) = TRACKING.try_lock() else {
        return fail(1446);
    };
    let Some((screen_w, screen_h)) = mead_host::linux_x11::display_size() else {
        return fail(50);
    };
    if flags & NONOTIFY == 0 {
        user32::SendMessageW(hwnd, 0x0211, 1, 0); // WM_ENTERMENULOOP
        user32::SendMessageW(hwnd, 0x0116, menu, 0); // WM_INITMENU
    }
    let mut levels = vec![(menu, [x, y], 0)];
    let result = loop {
        let Some(&(current, anchor, parent_index)) = levels.last() else {
            break Ok(None);
        };
        if flags & NONOTIFY == 0 {
            user32::SendMessageW(hwnd, 0x0117, current, parent_index as isize); // WM_INITMENUPOPUP
        }
        let items = MENUS
            .lock()
            .unwrap()
            .entries
            .get(&current)
            .cloned()
            .unwrap_or_default();
        let action = if items.is_empty() {
            Some(Action::Dismiss)
        } else if let Some(layout) = measure(&items, screen_w, screen_h) {
            let origin = position(
                anchor,
                [layout.bounds[2], layout.bounds[3]],
                [screen_w, screen_h],
                if levels.len() == 1 { flags } else { 0 },
                if levels.len() == 1 { excluded } else { None },
            );
            track(hwnd, &items, &layout, origin, flags, levels.len() > 1)
        } else {
            None
        };
        if flags & NONOTIFY == 0 {
            user32::SendMessageW(hwnd, 0x0125, current, 0); // WM_UNINITMENUPOPUP
        }
        match action {
            None => break Err(50),
            Some(Action::Dismiss) => break Ok(None),
            Some(Action::Back) => {
                levels.pop();
            }
            Some(Action::Choose { index, screen }) => {
                let item = &items[index];
                if item.flags & MF_POPUP == 0 {
                    break Ok(Some(item.id));
                }
                if levels.iter().all(|(menu, ..)| *menu != item.id) {
                    levels.push((item.id, screen, index));
                }
            }
        }
    };
    if flags & NONOTIFY == 0 {
        user32::SendMessageW(hwnd, 0x0212, 1, 0); // WM_EXITMENULOOP
    }
    let command = match result {
        Ok(command) => command,
        Err(error) => return fail(error),
    };
    if flags & RETURNCMD != 0 {
        return command.unwrap_or(0) as i32;
    }
    if flags & NONOTIFY == 0 {
        if let Some(command) = command {
            user32::PostMessageW(hwnd, 0x0111, command as u16 as usize, 0);
        }
    }
    1
}

#[test]
fn popup_placement_respects_alignment_and_exclusion() {
    assert_eq!(
        position([90, 80], [30, 20], [100, 100], 0x28, None),
        [60, 60]
    );
    let excluded = Some([10, 80, 40, 100]);
    assert_eq!(
        position([10, 97], [30, 25], [100, 100], 0, excluded),
        [10, 55]
    );
    assert_eq!(
        position([10, 97], [30, 25], [100, 100], 0x40, excluded),
        [40, 75]
    );
}

#[test]
#[ignore = "requires a dedicated X11 display and input grabs"]
fn popup_returns_the_selected_command_on_x11() {
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let title: Vec<_> = "Open".encode_utf16().chain([0]).collect();
    let owner = unsafe {
        user32::CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            20,
            20,
            150,
            100,
            0,
            0,
            0,
            0,
        )
    };
    assert_ne!(owner, 0);
    let menu = user32::CreatePopupMenu();
    assert_ne!(menu, 0);
    assert_eq!(
        unsafe { user32::AppendMenuW(menu, 0, 77, title.as_ptr()) },
        1
    );
    let input = std::thread::spawn(|| {
        let (events, _) = ROUTE_READY
            .wait_timeout_while(
                EVENTS.lock().unwrap(),
                std::time::Duration::from_secs(3),
                |events| events.is_none(),
            )
            .unwrap();
        let xid = events.as_ref().expect("popup did not open").xid;
        drop(events);
        for param in [0x28, 0x0d] {
            assert!(route(HostEvent {
                kind: HostEventKind::KeyDown {
                    text: None,
                    shift: false,
                    control: false,
                    alt: false
                },
                xid,
                param,
                x: 0,
                y: 0,
                modifiers: 0,
            }));
        }
    });
    let result = unsafe {
        user32::TrackPopupMenuEx(menu, RETURNCMD | NONOTIFY, 30, 30, owner, std::ptr::null())
    };
    input.join().unwrap();
    assert_eq!(result, 77);
    assert_eq!(user32::DestroyMenu(menu), 1);
    assert_eq!(user32::DestroyWindow(owner), 1);
}
