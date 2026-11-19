//! Linux USER32 menu storage and software drawing for basic controls.

use super::{post_queued, Window, BUTTON_CLASS, STATIC_CLASS, WINDOWS};
use mead_host::{linux_canvas::Canvas, linux_x11};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

const WS_VISIBLE: u32 = 0x1000_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const WS_BORDER: u32 = 0x0080_0000;
const MF_POPUP: u32 = 0x0010;
const MF_SEPARATOR: u32 = 0x0800;
const MF_BITMAP_OR_OWNER_DRAW: u32 = 0x0104;
const MENU_HEIGHT: i32 = 25;
const FACE: u32 = 0xf0f0f0;
const TEXT: u32 = 0x202020;

#[derive(Default)]
pub(super) struct WindowUi {
    pub(super) menu: usize,
    pub(super) size: (u32, u32),
    pub(super) dirty: bool,
    painted: bool,
    pressed: Option<usize>,
}

struct MenuItem {
    flags: u32,
    id: usize,
    text: String,
}

struct Menus {
    next: usize,
    entries: HashMap<usize, Vec<MenuItem>>,
}

static MENUS: LazyLock<Mutex<Menus>> = LazyLock::new(|| {
    Mutex::new(Menus {
        next: 0x1007_0010,
        entries: HashMap::new(),
    })
});

pub(super) fn create_menu() -> usize {
    let mut menus = MENUS.lock().unwrap();
    let handle = menus.next;
    menus.next += 1;
    menus.entries.insert(handle, Vec::new());
    handle
}

pub(super) fn destroy_menu(handle: usize) -> i32 {
    let mut menus = MENUS.lock().unwrap();
    let mut pending = vec![handle];
    let mut removed = Vec::new();
    while let Some(handle) = pending.pop() {
        if let Some(items) = menus.entries.remove(&handle) {
            removed.push(handle);
            pending.extend(
                items
                    .iter()
                    .filter(|item| item.flags & MF_POPUP != 0)
                    .map(|item| item.id),
            );
        }
    }
    drop(menus);
    if removed.is_empty() {
        return 0;
    }
    for window in WINDOWS.lock().unwrap().iter_mut() {
        if removed.contains(&window.ui.menu) {
            window.ui.menu = 0;
            window.ui.dirty = true;
        }
    }
    1
}

pub(super) unsafe fn add_menu_item(
    menu: usize,
    position: Option<u32>,
    flags: u32,
    id: usize,
    text: *const u16,
) -> i32 {
    let text = if flags & (MF_SEPARATOR | MF_BITMAP_OR_OWNER_DRAW) == 0 {
        super::rt::wide_to_string(text).unwrap_or_default()
    } else {
        String::new()
    };
    let mut menus = MENUS.lock().unwrap();
    if flags & MF_POPUP != 0 && (id == menu || !menus.entries.contains_key(&id)) {
        return 0;
    }
    let Some(items) = menus.entries.get_mut(&menu) else {
        return 0;
    };
    const MF_BYPOSITION: u32 = 0x0400;
    let index = match position {
        None | Some(u32::MAX) => items.len(),
        Some(pos) if flags & MF_BYPOSITION != 0 => (pos as usize).min(items.len()),
        Some(id) => {
            let Some(index) = items.iter().position(|item| item.id == id as usize) else {
                return 0;
            };
            index
        }
    };
    items.insert(index, MenuItem { flags, id, text });
    1
}

pub(super) fn submenu(menu: usize, index: i32) -> usize {
    MENUS
        .lock()
        .unwrap()
        .entries
        .get(&menu)
        .and_then(|items| items.get(index as usize))
        .filter(|item| item.flags & MF_POPUP != 0)
        .map_or(0, |item| item.id)
}

pub(super) fn set_menu(hwnd: usize, menu: usize) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && window.parent.is_none())
    else {
        return 0;
    };
    if menu != 0 && !MENUS.lock().unwrap().entries.contains_key(&menu) {
        return 0;
    }
    window.ui.menu = menu;
    window.ui.dirty = true;
    1
}

pub(super) fn invalidate(windows: &mut [Window], mut hwnd: usize) -> bool {
    while let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) {
        if let Some(parent) = window.parent {
            hwnd = parent;
        } else {
            window.ui.dirty = true;
            return true;
        }
    }
    false
}

pub(super) fn resize(hwnd: usize, size: (u32, u32)) {
    if let Some(window) = WINDOWS
        .lock()
        .unwrap()
        .iter_mut()
        .find(|window| window.hwnd == hwnd)
    {
        window.ui.size = size;
        window.ui.dirty = true;
    }
}

fn drawable(window: &Window) -> bool {
    window.style & WS_VISIBLE != 0
        && !window.destroying
        && (window.class == STATIC_CLASS && window.style & 0x1f <= 2
            || window.class == BUTTON_CLASS && window.style & 0xf <= 1)
}

fn control_bounds(window: &Window, has_menu: bool) -> [i32; 4] {
    let [left, top, right, bottom] = window.bounds;
    let offset = if has_menu { MENU_HEIGHT } else { 0 };
    [
        left,
        top.saturating_add(offset),
        right,
        bottom.saturating_add(offset),
    ]
}

fn menu_label(text: &str) -> String {
    let mut chars = text.chars();
    let mut label = String::new();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            label.extend(chars.next());
        } else {
            label.push(ch);
        }
    }
    label
}

fn draw_menu(canvas: &Canvas<'_>, items: &[MenuItem], width: i32) {
    canvas.fill([0, 0, width, MENU_HEIGHT], 0xf7f7f7);
    canvas.fill([0, MENU_HEIGHT - 1, width, MENU_HEIGHT], 0xb4b4b4);
    let mut x: i32 = 4;
    for item in items
        .iter()
        .filter(|item| item.flags & (MF_SEPARATOR | MF_BITMAP_OR_OWNER_DRAW) == 0)
    {
        let label = menu_label(&item.text);
        let right = x.saturating_add(canvas.text_width(&label)).min(width);
        canvas.text(
            [x, 0, right, MENU_HEIGHT - 1],
            &label,
            Less,
            if item.flags & 3 == 0 { TEXT } else { 0x777777 },
        );
        x = right + 18;
        if x >= width {
            break;
        }
    }
}

fn draw_control(canvas: &Canvas<'_>, window: &Window, has_menu: bool, pressed: bool) {
    let [l, t, r, b] = control_bounds(window, has_menu);
    if r.saturating_sub(l) < 3 || b.saturating_sub(t) < 3 {
        return;
    }
    let text = String::from_utf16_lossy(&window.text);
    let color = if window.style & WS_DISABLED == 0 {
        TEXT
    } else {
        0x777777
    };
    if window.class == BUTTON_CLASS {
        canvas.fill([l, t, r, b], 0x777777);
        canvas.fill(
            [l + 1, t + 1, r - 1, b - 1],
            if pressed { 0xc8c8c8 } else { 0xffffff },
        );
        canvas.fill(
            [l + 2, t + 2, r - 1, b - 1],
            if pressed { 0xd7d7d7 } else { 0xe7e7e7 },
        );
        canvas.text([l + 2, t + 2, r - 2, b - 2], &text, Equal, color);
    } else {
        if window.style & WS_BORDER != 0 {
            canvas.fill([l, t, r, b], 0xa0a0a0);
            canvas.fill([l + 1, t + 1, r - 1, b - 1], FACE);
        }
        let alignment = match window.style & 0x1f {
            1 => Equal,
            2 => Greater,
            _ => Less,
        };
        let padding = 6.min((r.saturating_sub(l) - 1) / 2);
        canvas.text(
            [l + padding, t + 1, r - padding, b - 1],
            &text,
            alignment,
            color,
        );
    }
}

pub(super) fn present_dirty() {
    let mut windows = WINDOWS.lock().unwrap();
    let menus = MENUS.lock().unwrap();
    for index in 0..windows.len() {
        if !std::mem::take(&mut windows[index].ui.dirty) {
            continue;
        }
        let window = &windows[index];
        if window.destroying || window.parent.is_some() {
            continue;
        }
        let hwnd = window.hwnd;
        let menu = menus.entries.get(&window.ui.menu);
        let controls = windows
            .iter()
            .filter(|child| child.parent == Some(hwnd) && drawable(child));
        let has_ui = menu.is_some() || controls.clone().next().is_some();
        if !has_ui && !window.ui.painted {
            continue;
        }
        let Some(xid) = linux_x11::window_xid(hwnd) else {
            continue;
        };
        let (width, height) = window.ui.size;
        // Keep allocations bounded even if the host supplies an enormous size.
        let area = u64::from(width) * u64::from(height);
        if area == 0 || area > 16_777_216 {
            continue;
        }
        let mut pixels = vec![0; area as usize];
        let Some(canvas) = Canvas::new(&mut pixels, width, height) else {
            continue;
        };
        canvas.fill([0, 0, width as i32, height as i32], FACE);
        for child in controls {
            draw_control(
                &canvas,
                child,
                menu.is_some(),
                window.ui.pressed == Some(child.hwnd),
            );
        }
        if let Some(items) = menu {
            draw_menu(&canvas, items, width as i32);
        }
        drop(canvas);
        linux_x11::present_rgb(linux_x11::HostWindow { xid }, width, height, &pixels);
        windows[index].ui.painted = has_ui;
    }
}

/// Consume button presses and post BN_CLICKED when released over the same control.
pub(super) fn mouse_button(hwnd: usize, x: i32, y: i32, down: bool) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(index) = windows.iter().position(|window| window.hwnd == hwnd) else {
        return false;
    };
    let has_menu = windows[index].ui.menu != 0;
    let hovered = windows
        .iter()
        .rev()
        .find(|child| {
            if child.parent != Some(hwnd) || !drawable(child) {
                return false;
            }
            let [l, t, r, b] = control_bounds(child, has_menu);
            x >= l && x < r && y >= t && y < b
        })
        .filter(|child| child.class == BUTTON_CLASS && child.style & WS_DISABLED == 0)
        .map(|child| (child.hwnd, child.control_id));
    let ui = &mut windows[index].ui;
    let previous = ui.pressed;
    ui.pressed = if down {
        hovered.map(|(child, _)| child)
    } else {
        None
    };
    ui.dirty |= previous != ui.pressed;
    drop(windows);
    if !down {
        if let Some((child, id)) = hovered.filter(|(child, _)| Some(*child) == previous) {
            const WM_COMMAND: u32 = 0x0111;
            post_queued(hwnd, WM_COMMAND, id as u16 as usize, child as isize);
        }
    }
    previous.is_some() || (down && hovered.is_some())
}
