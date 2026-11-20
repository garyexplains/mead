//! Linux USER32 menu storage and software drawing for basic controls.

use super::{linux_edit, linux_gdi, post_queued, Window, BUTTON_CLASS, STATIC_CLASS, WINDOWS};
use mead_host::{linux_canvas::Canvas, linux_x11};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

const WS_VISIBLE: u32 = 0x1000_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const WS_BORDER: u32 = 0x0080_0000;
const MF_DISABLED: u32 = 0x0003;
const MF_CHECKED: u32 = 0x0008;
const MF_BYPOSITION: u32 = 0x0400;
const MF_POPUP: u32 = 0x0010;
const MF_SEPARATOR: u32 = 0x0800;
const MF_BITMAP_OR_OWNER_DRAW: u32 = 0x0104;
const MENU_HEIGHT: i32 = 25;
const MENU_ROW_HEIGHT: i32 = 25;
const MENU_SEPARATOR_HEIGHT: i32 = 9;
const MENU_HIGHLIGHT: u32 = 0xdceafe;
const WM_COMMAND: u32 = 0x0111;
const FACE: u32 = 0xf0f0f0;
const TEXT: u32 = 0x202020;

#[derive(Default)]
pub(super) struct WindowUi {
    pub(super) menu: usize,
    pub(super) font: usize,
    pub(super) size: (u32, u32),
    pub(super) dirty: bool,
    pub(super) check: u32,
    pub(super) tree: super::linux_treeview::Tree,
    combo_items: Vec<(Vec<u16>, isize)>,
    combo_selection: Option<usize>,
    painted: bool,
    pressed: Option<usize>,
    menu_headers: Vec<MenuHeader>,
    open_header: Option<usize>,
    hovered_row: Option<usize>,
    menu_press: Option<MenuPress>,
}

enum MenuPress {
    Popup,
    CommandHeader(usize),
    Consumed,
}

type Bounds = [i32; 4];

struct MenuHeader {
    index: usize,
    bounds: Bounds,
    popup: Option<PopupLayout>,
}

struct PopupLayout {
    bounds: Bounds,
    rows: Vec<Bounds>,
}

struct MenuItem {
    flags: u32,
    popup_id: u32,
    id: usize,
    text: String,
}

impl MenuItem {
    fn is_text(&self) -> bool {
        self.flags & (MF_SEPARATOR | MF_BITMAP_OR_OWNER_DRAW) == 0
    }

    fn enabled(&self) -> bool {
        self.flags & MF_DISABLED == 0
    }

    fn color(&self) -> u32 {
        if self.enabled() {
            TEXT
        } else {
            0x777777
        }
    }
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

/// Decode a standard or extended RT_MENU before publishing menu handles.
pub(super) fn load_menu(resource: &[u8]) -> Option<usize> {
    struct Entry {
        flags: u32,
        id: usize,
        text: String,
        children: Vec<Entry>,
    }

    fn word(data: &mut &[u8]) -> Option<u16> {
        Some(u16::from_le_bytes(data.split_off(..2)?.try_into().ok()?))
    }

    fn dword(data: &mut &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(data.split_off(..4)?.try_into().ok()?))
    }

    fn parse(data: &mut &[u8], depth: usize, extended: bool) -> Option<Vec<Entry>> {
        if depth > 32 {
            return None;
        }
        let mut entries = Vec::new();
        loop {
            let (flags, id, popup, last) = if extended {
                let kind = dword(data)?;
                let state = dword(data)?;
                let id = dword(data)? as usize;
                let options = word(data)?;
                let popup = options & 1 != 0;
                (
                    kind | state | if popup { MF_POPUP } else { 0 },
                    id,
                    popup,
                    options & 0x80 != 0,
                )
            } else {
                let flags = u32::from(word(data)?);
                let popup = flags & MF_POPUP != 0;
                let id = if popup { 0 } else { word(data)? as usize };
                (flags & !0x80, id, popup, flags & 0x80 != 0)
            };
            let mut text = Vec::new();
            loop {
                let unit = word(data)?;
                if unit == 0 {
                    break;
                }
                text.push(unit);
            }
            if extended {
                // Each MENUEX entry starts on a DWORD boundary; popup text is
                // followed by a DWORD context-help ID before the child list.
                if text.len() % 2 == 1 {
                    word(data)?;
                }
                if popup {
                    dword(data)?;
                }
            }
            let mut item_flags = flags;
            if !popup && id == 0 && text.is_empty() {
                item_flags |= MF_SEPARATOR;
            }
            entries.push(Entry {
                flags: item_flags,
                id,
                text: String::from_utf16_lossy(&text),
                children: if popup {
                    parse(data, depth + 1, extended)?
                } else {
                    Vec::new()
                },
            });
            if last {
                return Some(entries);
            }
        }
    }

    fn publish(menus: &mut Menus, entries: Vec<Entry>) -> usize {
        let handle = menus.next;
        menus.next += 1;
        let items = entries
            .into_iter()
            .map(|entry| MenuItem {
                flags: entry.flags,
                popup_id: if entry.flags & MF_POPUP != 0 {
                    entry.id as u32
                } else {
                    0
                },
                id: if entry.flags & MF_POPUP != 0 {
                    publish(menus, entry.children)
                } else {
                    entry.id
                },
                text: entry.text,
            })
            .collect();
        menus.entries.insert(handle, items);
        handle
    }

    let mut data = resource;
    let extended = match word(&mut data)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let offset = word(&mut data)? as usize;
    let entries = parse(&mut data.get(offset..)?, 0, extended)?;
    Some(publish(&mut MENUS.lock().unwrap(), entries))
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
    for window in WINDOWS
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|window| window.ui.menu != 0)
    {
        window.ui.dirty = true;
        window.ui.set_open_header(None);
        window.ui.clear_menu_layout();
        if removed.contains(&window.ui.menu) {
            window.ui.menu = 0;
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
    items.insert(
        index,
        MenuItem {
            flags,
            id,
            text,
            popup_id: 0,
        },
    );
    drop(menus);
    for window in WINDOWS
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|window| window.ui.menu != 0)
    {
        // An insertion can change the item at a previously selected position.
        window.ui.set_open_header(None);
        window.ui.clear_menu_layout();
        window.ui.dirty = true;
    }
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

#[repr(C)]
pub(crate) struct MenuItemInfo {
    size: u32,
    mask: u32,
    kind: u32,
    state: u32,
    id: u32,
    submenu: usize,
    checked: usize,
    unchecked: usize,
    data: usize,
    text: *mut u16,
    text_len: u32,
}

pub(crate) extern "win64" fn GetMenuItemCount(menu: usize) -> i32 {
    MENUS
        .lock()
        .unwrap()
        .entries
        .get(&menu)
        .map_or(-1, |items| items.len() as i32)
}

fn menu_item_index(items: &[MenuItem], value: u32, position: i32) -> Option<usize> {
    if position != 0 {
        (value < items.len() as u32).then_some(value as usize)
    } else {
        items
            .iter()
            .position(|item| item.flags & MF_POPUP == 0 && item.id == value as usize)
    }
}

pub(crate) unsafe extern "win64" fn GetMenuItemInfoW(
    menu: usize,
    value: u32,
    position: i32,
    info: *mut MenuItemInfo,
) -> i32 {
    let Some(info) = (unsafe { info.as_mut() }) else {
        return 0;
    };
    if info.size < std::mem::size_of::<MenuItemInfo>() as u32 {
        return 0;
    }
    let menus = MENUS.lock().unwrap();
    let Some(items) = menus.entries.get(&menu) else {
        return 0;
    };
    let Some(index) = menu_item_index(items, value, position) else {
        return 0;
    };
    let item = &items[index];
    if info.mask & 0x110 != 0 {
        info.kind = item.flags & !0x1b;
    }
    if info.mask & 1 != 0 {
        info.state = item.flags & 0xb;
    }
    if info.mask & 2 != 0 {
        info.id = if item.flags & MF_POPUP != 0 {
            item.popup_id
        } else {
            item.id as u32
        };
    }
    if info.mask & 4 != 0 {
        info.submenu = if item.flags & MF_POPUP != 0 {
            item.id
        } else {
            0
        };
    }
    if info.mask & 8 != 0 {
        info.checked = 0;
        info.unchecked = 0;
    }
    if info.mask & 0x20 != 0 {
        info.data = 0;
    }
    if info.mask & 0x50 != 0 {
        let units: Vec<u16> = item.text.encode_utf16().collect();
        if !info.text.is_null() && info.text_len > 0 {
            let take = units.len().min(info.text_len as usize - 1);
            unsafe {
                std::ptr::copy_nonoverlapping(units.as_ptr(), info.text, take);
                info.text.add(take).write(0);
            }
            info.text_len = take as u32;
        } else {
            info.text_len = units.len() as u32;
        }
    }
    1
}

fn apply_menu_info(item: &mut MenuItem, info: &MenuItemInfo) {
    if info.mask & 0x110 != 0 {
        item.flags = (item.flags & 0x1b) | (info.kind & !0x1b);
    }
    if info.mask & 1 != 0 {
        item.flags = (item.flags & !0xb) | (info.state & 0xb);
    }
    if info.mask & 4 != 0 {
        item.flags = (item.flags & !MF_POPUP) | if info.submenu != 0 { MF_POPUP } else { 0 };
        if info.submenu != 0 {
            item.id = info.submenu;
        }
    }
    if info.mask & 2 != 0 {
        if item.flags & MF_POPUP != 0 {
            item.popup_id = info.id;
        } else {
            item.id = info.id as usize;
        }
    }
    if info.mask & 0x50 != 0 && item.is_text() {
        item.text = unsafe { super::rt::wide_to_string(info.text) }.unwrap_or_default();
    }
}

fn refresh_menus() {
    for window in WINDOWS
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|window| window.ui.menu != 0)
    {
        window.ui.dirty = true;
    }
}

pub(crate) unsafe extern "win64" fn InsertMenuItemW(
    menu: usize,
    value: u32,
    position: i32,
    info: *const MenuItemInfo,
) -> i32 {
    let Some(info) = (unsafe { info.as_ref() }) else {
        return 0;
    };
    if info.size < std::mem::size_of::<MenuItemInfo>() as u32 {
        return 0;
    }
    let mut menus = MENUS.lock().unwrap();
    let Some(items) = menus.entries.get_mut(&menu) else {
        return 0;
    };
    let index = if position != 0 || value == u32::MAX {
        (value as usize).min(items.len())
    } else if let Some(index) = menu_item_index(items, value, 0) {
        index
    } else {
        return 0;
    };
    let mut item = MenuItem {
        flags: 0,
        id: 0,
        text: String::new(),
        popup_id: 0,
    };
    apply_menu_info(&mut item, info);
    items.insert(index, item);
    drop(menus);
    refresh_menus();
    1
}

pub(crate) unsafe extern "win64" fn SetMenuItemInfoW(
    menu: usize,
    value: u32,
    position: i32,
    info: *const MenuItemInfo,
) -> i32 {
    let Some(info) = (unsafe { info.as_ref() }) else {
        return 0;
    };
    if info.size < std::mem::size_of::<MenuItemInfo>() as u32 {
        return 0;
    }
    let mut menus = MENUS.lock().unwrap();
    let Some(items) = menus.entries.get_mut(&menu) else {
        return 0;
    };
    let Some(index) = menu_item_index(items, value, position) else {
        return 0;
    };
    apply_menu_info(&mut items[index], info);
    drop(menus);
    refresh_menus();
    1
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
    window.ui.clear_menu_layout();
    window.ui.set_open_header(None);
    window.ui.dirty = true;
    linux_gdi::invalidate(window, None, true);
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
        if window.ui.size != size {
            window.ui.size = size;
            window.ui.dirty = true;
            linux_gdi::validate(window, None);
            linux_gdi::invalidate(window, None, true);
            post_size(window);
        }
    }
}

pub(super) fn post_size(window: &Window) {
    let [_, _, width, height] = linux_gdi::client_rect(window);
    post_queued(
        window.hwnd,
        0x0005,
        0,
        super::pack_mouse_lparam(width, height),
    );
}

#[derive(Clone, Copy)]
pub(super) struct ScrollBar {
    pub(super) bounds: [i32; 4],
    pub(super) extent: usize,
    pub(super) visible: usize,
    pub(super) vertical: bool,
}

impl ScrollBar {
    fn maximum(self) -> usize {
        self.extent.saturating_sub(self.visible)
    }

    fn length(self) -> i32 {
        let axis = usize::from(self.vertical);
        self.bounds[axis + 2] - self.bounds[axis]
    }

    pub(super) fn draw(self, canvas: &Canvas<'_>, position: usize) {
        canvas.fill(self.bounds, 0xe9e9e9);
        let maximum = self.maximum();
        if maximum == 0 {
            return;
        }
        let length = self.length();
        let thumb = ((length as usize * self.visible) / self.extent) as i32;
        let thumb = thumb.clamp(12.min(length), length);
        let offset = ((length - thumb) as usize * position.min(maximum) / maximum) as i32;
        let [l, t, r, b] = self.bounds;
        let bounds = if self.vertical {
            [l + 2, t + offset, r - 2, t + offset + thumb]
        } else {
            [l + offset, t + 2, l + offset + thumb, b - 2]
        };
        canvas.fill(bounds, 0xa9a9a9);
    }

    pub(super) fn hit(self, x: i32, y: i32) -> Option<usize> {
        let [l, t, r, b] = self.bounds;
        if x < l || x >= r || y < t || y >= b {
            return None;
        }
        let offset = if self.vertical { y - t } else { x - l };
        Some(offset as usize * self.maximum() / (self.length() - 1).max(1) as usize)
    }
}

pub(super) fn window_rect(windows: &[Window], window: &Window) -> [i32; 4] {
    let mut bounds = window.bounds;
    if window.parent.is_none() {
        return [0, 0, window.ui.size.0 as i32, window.ui.size.1 as i32];
    }
    let mut parent = window.parent;
    for _ in 0..windows.len() {
        let Some(next) = parent.and_then(|hwnd| windows.iter().find(|item| item.hwnd == hwnd))
        else {
            break;
        };
        let (x, y) = if next.parent.is_some() {
            (next.bounds[0], next.bounds[1])
        } else {
            (0, next.ui.menu_height())
        };
        bounds = [
            bounds[0].saturating_add(x),
            bounds[1].saturating_add(y),
            bounds[2].saturating_add(x),
            bounds[3].saturating_add(y),
        ];
        parent = next.parent;
    }
    bounds
}

pub(super) fn descendant_bounds(
    windows: &[Window],
    root: usize,
    window: &Window,
) -> Option<[i32; 4]> {
    let mut parent = window.parent;
    for _ in 0..windows.len() {
        let next = windows.iter().find(|item| Some(item.hwnd) == parent)?;
        if next.hwnd == root {
            return drawable(window).then(|| window_rect(windows, window));
        }
        if next.destroying || next.style & WS_VISIBLE == 0 {
            return None;
        }
        parent = next.parent;
    }
    None
}

fn drawable(window: &Window) -> bool {
    window.style & WS_VISIBLE != 0
        && !window.destroying
        && (window.bar.is_some()
            || window.listview.is_some()
            || window.listbox.is_some()
            || window.progress.is_some()
            || window.edit.is_some()
            || window.class == super::linux_treeview::CLASS
            || window.class == super::COMBOBOX_CLASS
            || window.class == STATIC_CLASS && matches!(window.style & 0x1f, 0..=2 | 11 | 12)
            || window.class == BUTTON_CLASS && matches!(window.style & 0xf, 0..=9))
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

fn contains([left, top, right, bottom]: Bounds, x: i32, y: i32) -> bool {
    x >= left && x < right && y >= top && y < bottom
}

fn layout_popup(canvas: &Canvas<'_>, items: &[MenuItem], x: i32, width: i32) -> PopupLayout {
    let text_width = items
        .iter()
        .filter(|item| item.is_text())
        .map(|item| canvas.text_width(&menu_label(&item.text)))
        .max()
        .unwrap_or(0);
    let popup_width = (text_width.saturating_add(46)).max(120).min(width);
    let left = x.min(width - popup_width);
    let right = left + popup_width;
    let mut top = MENU_HEIGHT + 1;
    let rows = items
        .iter()
        .map(|item| {
            let height = if item.flags & MF_SEPARATOR != 0 {
                MENU_SEPARATOR_HEIGHT
            } else {
                MENU_ROW_HEIGHT
            };
            let bounds = [left + 1, top, right - 1, top + height];
            top += height;
            bounds
        })
        .collect();
    PopupLayout {
        bounds: [left, MENU_HEIGHT, right, top + 1],
        rows,
    }
}

fn draw_menu(
    canvas: &Canvas<'_>,
    menus: &Menus,
    items: &[MenuItem],
    width: i32,
    ui: &WindowUi,
) -> Vec<MenuHeader> {
    canvas.fill([0, 0, width, MENU_HEIGHT], 0xf7f7f7);
    canvas.fill([0, MENU_HEIGHT - 1, width, MENU_HEIGHT], 0xb4b4b4);
    let mut x: i32 = 0;
    let mut headers = Vec::new();
    for (index, item) in items.iter().enumerate().filter(|(_, item)| item.is_text()) {
        let label = menu_label(&item.text);
        let right = x
            .saturating_add(canvas.text_width(&label))
            .saturating_add(18)
            .min(width);
        let bounds = [x, 0, right, MENU_HEIGHT - 1];
        if ui.open_header == Some(index) {
            canvas.fill(bounds, MENU_HIGHLIGHT);
        }
        canvas.text(
            [x + 4, 0, right, MENU_HEIGHT - 1],
            &label,
            Less,
            item.color(),
        );
        let popup = menus
            .popup_items(item)
            .map(|items| layout_popup(canvas, items, x, width));
        headers.push(MenuHeader {
            index,
            bounds,
            popup,
        });
        x = right;
        if x >= width {
            break;
        }
    }

    let active = headers
        .iter()
        .find(|header| Some(header.index) == ui.open_header)
        .and_then(|header| {
            Some((
                header.popup.as_ref()?,
                menus.popup_items(&items[header.index])?,
            ))
        });
    if let Some((popup, items)) = active {
        let [left, top, right, bottom] = popup.bounds;
        canvas.fill(popup.bounds, 0x858585);
        canvas.fill([left + 1, top + 1, right - 1, bottom - 1], 0xf7f7f7);
        for (index, (item, &[l, t, r, b])) in items.iter().zip(&popup.rows).enumerate() {
            if item.flags & MF_SEPARATOR != 0 {
                let middle = (t + b) / 2;
                canvas.fill([l + 5, middle, r - 5, middle + 1], 0xc0c0c0);
            } else if item.is_text() {
                if ui.hovered_row == Some(index) && item.enabled() {
                    canvas.fill([l, t, r, b], MENU_HIGHLIGHT);
                }
                if item.flags & MF_CHECKED != 0 {
                    canvas.text([l, t, (l + 22).min(r), b], "✓", Equal, item.color());
                }
                canvas.text(
                    [l + 24, t, r - 5, b],
                    &menu_label(&item.text),
                    Less,
                    item.color(),
                );
            }
        }
    }
    headers
}

impl Menus {
    fn popup_items(&self, item: &MenuItem) -> Option<&[MenuItem]> {
        if item.flags & MF_POPUP == 0 {
            return None;
        }
        self.entries.get(&item.id).map(Vec::as_slice)
    }
}

pub(super) fn combo_message(hwnd: usize, message: u32, wp: usize, lp: isize) -> Option<isize> {
    if !matches!(message, 0x143 | 0x146..=0x14e | 0x150 | 0x151) {
        return None;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let control = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && window.class == super::COMBOBOX_CLASS)?;
    let items = &mut control.ui.combo_items;
    let selection = &mut control.ui.combo_selection;
    let result = match message {
        0x143 if lp != 0 => {
            let text = unsafe { super::rt::wide_to_string(lp as *const u16) }.unwrap_or_default();
            items.push((text.encode_utf16().collect(), 0));
            items.len() as isize - 1
        }
        0x146 => items.len() as isize,
        0x147 => selection.map_or(-1, |index| index as isize),
        0x148 | 0x149 => {
            let Some((text, _)) = items.get(wp) else {
                return Some(-1);
            };
            if message == 0x148 {
                if lp == 0 {
                    return Some(-1);
                }
                unsafe {
                    let dest = lp as *mut u16;
                    std::ptr::copy_nonoverlapping(text.as_ptr(), dest, text.len());
                    dest.add(text.len()).write(0);
                }
            }
            text.len() as isize
        }
        0x14b => {
            items.clear();
            *selection = None;
            control.text.clear();
            linux_edit::reset(control);
            0
        }
        0x14e => {
            *selection = items.get(wp).map(|(text, _)| {
                control.text.clone_from(text);
                wp
            });
            if selection.is_none() {
                control.text.clear();
            }
            linux_edit::reset(control);
            control
                .ui
                .combo_selection
                .map_or(-1, |index| index as isize)
        }
        0x150 => items.get(wp).map_or(-1, |(_, data)| *data),
        0x151 => {
            let Some((_, data)) = items.get_mut(wp) else {
                return Some(-1);
            };
            *data = lp;
            0
        }
        _ => return None,
    };
    invalidate(&mut windows, hwnd);
    Some(result)
}

pub(super) fn clear_combo_selection(control: &mut Window) {
    if control.class == super::COMBOBOX_CLASS {
        control.ui.combo_selection = None;
    }
}

pub(super) fn set_button_check(hwnd: usize, check: u32) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(button) = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && window.class == BUTTON_CLASS)
    else {
        return 0;
    };
    button.ui.check = check.min(2);
    invalidate(&mut windows, hwnd);
    1
}

pub(super) fn button_message(hwnd: usize, message: u32, value: usize) -> Option<isize> {
    if !matches!(message, 0xf0 | 0xf1) {
        return None;
    }
    let current = WINDOWS
        .lock()
        .unwrap()
        .iter()
        .find(|window| window.hwnd == hwnd && window.class == BUTTON_CLASS)?
        .ui
        .check;
    if message == 0xf0 {
        Some(current as isize)
    } else {
        set_button_check(hwnd, value as u32);
        Some(0)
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
    if window.class == super::linux_treeview::CLASS {
        window.ui.tree.draw(canvas, [l, t, r, b]);
        return;
    }
    if window.class == super::COMBOBOX_CLASS {
        canvas.fill([l, t, r, b], 0xa0a0a0);
        canvas.fill([l + 1, t + 1, r - 1, b - 1], 0xffffff);
        canvas.text([l + 5, t, r - 2, b], &text, Less, color);
        return;
    }
    if window.class == BUTTON_CLASS {
        if window.style & 0xf == 7 {
            canvas.fill([l, t + 8, r, t + 9], 0xa0a0a0);
            canvas.fill([l, t + 8, l + 1, b], 0xa0a0a0);
            canvas.fill([r - 1, t + 8, r, b], 0xa0a0a0);
            canvas.fill([l, b - 1, r, b], 0xa0a0a0);
            if !text.is_empty() {
                let title = menu_label(&text);
                let edge = (l + 10 + canvas.text_width(&title)).min(r - 1);
                canvas.fill([l + 5, t, edge, t + 16], FACE);
                canvas.text([l + 7, t, edge, t + 16], &title, Less, color);
            }
            return;
        }
        if matches!(window.style & 0xf, 4 | 9) {
            let glyph = if window.ui.check == 0 { "○" } else { "◉" };
            canvas.text([l, t, l + 16, b], glyph, Equal, color);
            canvas.text([l + 18, t, r, b], &menu_label(&text), Less, color);
            return;
        }
        if matches!(window.style & 0xf, 2 | 3 | 5 | 6) {
            let size = 15.min(b - t - 2).min(r - l - 2);
            let top = t + (b - t - size) / 2;
            canvas.fill([l + 1, top, l + 1 + size, top + size], 0x777777);
            canvas.fill([l + 2, top + 1, l + size, top + size - 1], 0xffffff);
            if window.ui.check != 0 {
                canvas.text(
                    [l + 1, top, l + size + 1, top + size],
                    if window.ui.check == 1 { "✓" } else { "−" },
                    Equal,
                    color,
                );
            }
            canvas.text([l + size + 6, t, r, b], &menu_label(&text), Less, color);
            return;
        }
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
        let root = windows[index].hwnd;
        let nested = windows
            .iter()
            .filter_map(|child| {
                if child.listview.is_some() || child.bar.is_some() {
                    descendant_bounds(&windows, root, child).map(|bounds| (child.hwnd, bounds))
                } else {
                    None
                }
            })
            .collect::<std::collections::HashMap<_, _>>();
        let (before, tail) = windows.split_at_mut(index);
        let (window, after) = tail.split_first_mut().unwrap();
        if window.destroying || window.parent.is_some() {
            continue;
        }
        let hwnd = window.hwnd;
        let menu = menus.entries.get(&window.ui.menu);
        let is_control = |child: &Window| {
            nested.contains_key(&child.hwnd) || child.parent == Some(hwnd) && drawable(child)
        };
        let has_ui = menu.is_some() || before.iter().chain(after.iter()).any(is_control);
        let surface = window
            .paint
            .surface
            .as_ref()
            .filter(|surface| surface.drawn);
        if !has_ui && !window.ui.painted && surface.is_none() {
            continue;
        }
        let Some(xid) = linux_x11::window_xid(hwnd) else {
            continue;
        };
        let (width, height) = window.ui.size;
        let host = linux_x11::HostWindow { xid };
        if !has_ui {
            if let Some(surface) = surface.filter(|surface| surface.size == (width, height)) {
                linux_x11::present_rgb(host, width, height, &surface.pixels);
                window.ui.painted = false;
                window.ui.menu_headers.clear();
                continue;
            }
        }
        let Some(area) = linux_gdi::pixel_count((width, height)) else {
            continue;
        };
        let mut pixels = vec![FACE; area];
        let menu_height = window.ui.menu_height() as usize;
        if let Some(surface) = surface {
            let (source_width, source_height) = surface.size;
            let copy_width = width.min(source_width) as usize;
            let copy_height = (height as usize)
                .saturating_sub(menu_height)
                .min(source_height as usize);
            for row in 0..copy_height {
                let source = row * source_width as usize;
                let dest = (row + menu_height) * width as usize;
                pixels[dest..dest + copy_width]
                    .copy_from_slice(&surface.pixels[source..source + copy_width]);
            }
        }
        let Some(canvas) = Canvas::new(&mut pixels, width, height) else {
            continue;
        };
        for child in before
            .iter_mut()
            .chain(after.iter_mut())
            .filter(|child| is_control(child))
        {
            if let Some(list) = &child.listview {
                if let Some(bounds) = nested.get(&child.hwnd) {
                    list.draw(&canvas, *bounds, linux_edit::focus() == child.hwnd);
                }
            } else if let Some(bar) = &child.bar {
                if let Some(bounds) = nested.get(&child.hwnd) {
                    bar.draw(&canvas, *bounds, child);
                }
            } else if child.edit.is_some() {
                let bounds = control_bounds(child, menu.is_some());
                linux_edit::draw(&canvas, child, bounds);
            } else if child.listbox.is_some() {
                let bounds = control_bounds(child, menu.is_some());
                child.listbox.as_mut().unwrap().draw(
                    &canvas,
                    bounds,
                    child.style,
                    child.ui.font,
                    linux_edit::focus() == child.hwnd,
                );
            } else if let Some(progress) = &child.progress {
                progress.draw(&canvas, control_bounds(child, menu.is_some()), child.style);
            } else {
                canvas.save();
                if child.ui.font != 0 {
                    linux_gdi::apply_font(&canvas, child.ui.font);
                }
                draw_control(
                    &canvas,
                    child,
                    menu.is_some(),
                    window.ui.pressed == Some(child.hwnd),
                );
                canvas.restore();
            }
        }
        let headers = menu.map_or_else(Vec::new, |items| {
            draw_menu(&canvas, &menus, items, width as i32, &window.ui)
        });
        drop(canvas);
        linux_x11::present_rgb(host, width, height, &pixels);
        window.ui.painted = has_ui;
        window.ui.menu_headers = headers;
    }
}

impl WindowUi {
    pub(super) fn menu_height(&self) -> i32 {
        if self.menu == 0 {
            0
        } else {
            MENU_HEIGHT
        }
    }

    fn clear_menu_layout(&mut self) {
        self.menu_headers.clear();
        if self.menu_press.is_some() {
            self.menu_press = Some(MenuPress::Consumed);
        }
    }

    fn set_open_header(&mut self, header: Option<usize>) {
        self.dirty |= self.open_header != header || self.hovered_row.is_some();
        self.open_header = header;
        self.hovered_row = None;
    }

    fn header_at(&self, x: i32, y: i32) -> Option<usize> {
        self.menu_headers
            .iter()
            .find(|header| contains(header.bounds, x, y))
            .map(|header| header.index)
    }

    fn row_at(&self, x: i32, y: i32) -> Option<usize> {
        let header = self
            .menu_headers
            .iter()
            .find(|header| Some(header.index) == self.open_header)?;
        header
            .popup
            .as_ref()?
            .rows
            .iter()
            .position(|&bounds| contains(bounds, x, y))
    }

    fn menu_click(&mut self, hwnd: usize, x: i32, y: i32, down: bool) -> bool {
        let menus = MENUS.lock().unwrap();
        let header = self.header_at(x, y);
        let items = menus.entries.get(&self.menu);
        if down {
            if let Some((index, item)) = header.and_then(|index| Some((index, items?.get(index)?)))
            {
                self.menu_press = Some(MenuPress::Consumed);
                if item.enabled() {
                    if menus.popup_items(item).is_some() && self.open_header != Some(index) {
                        self.set_open_header(Some(index));
                        self.menu_press = Some(MenuPress::Popup);
                    } else {
                        self.set_open_header(None);
                        if item.flags & MF_POPUP == 0 {
                            self.menu_press = Some(MenuPress::CommandHeader(index));
                        }
                    }
                }
                return true;
            }
            if self.open_header.is_some() {
                self.menu_press = Some(if self.row_at(x, y).is_some() {
                    MenuPress::Popup
                } else {
                    self.set_open_header(None);
                    MenuPress::Consumed
                });
                return true;
            }
            return false;
        }

        let Some(press) = self.menu_press.take() else {
            return false;
        };
        let popup_row = self.row_at(x, y);
        let selected = match (press, items) {
            (MenuPress::CommandHeader(index), Some(items)) if header == Some(index) => {
                items.get(index)
            }
            (MenuPress::Popup, Some(items)) => self
                .open_header
                .and_then(|index| menus.popup_items(items.get(index)?))
                .and_then(|items| items.get(popup_row?)),
            _ => None,
        };
        if let Some(item) =
            selected.filter(|item| item.enabled() && item.is_text() && item.flags & MF_POPUP == 0)
        {
            self.set_open_header(None);
            post_queued(hwnd, WM_COMMAND, item.id as u16 as usize, 0);
        } else if header.is_none() && popup_row.is_none() {
            self.set_open_header(None);
        }
        true
    }
}

pub(super) fn menu_motion(hwnd: usize, x: i32, y: i32) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) else {
        return false;
    };
    let ui = &mut window.ui;
    let Some(open) = ui.open_header else {
        return false;
    };
    if let Some(header) = ui.header_at(x, y).filter(|&header| header != open) {
        let menus = MENUS.lock().unwrap();
        if let Some(item) = menus
            .entries
            .get(&ui.menu)
            .and_then(|items| items.get(header))
        {
            if item.enabled() && menus.popup_items(item).is_some() {
                ui.set_open_header(Some(header));
            }
        }
    }
    let hovered = ui.row_at(x, y);
    ui.dirty |= ui.hovered_row != hovered;
    ui.hovered_row = hovered;
    true
}

pub(super) fn dismiss_menu(hwnd: usize) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) else {
        return false;
    };
    let was_open = window.ui.open_header.is_some();
    window.ui.set_open_header(None);
    was_open
}

/// Update the checked or disabled bits and return their previous value.
pub(super) fn set_menu_item_state(menu: usize, item: u32, flags: u32, mask: u32) -> Option<u32> {
    let mut menus = MENUS.lock().unwrap();
    let (menu, index) = if flags & MF_BYPOSITION != 0 {
        (menu, item as usize)
    } else {
        let mut pending = vec![menu];
        let mut seen = std::collections::HashSet::new();
        loop {
            let handle = pending.pop()?;
            if !seen.insert(handle) {
                continue;
            }
            let Some(items) = menus.entries.get(&handle) else {
                continue;
            };
            if let Some(index) = items.iter().position(|entry| {
                entry.flags & (MF_POPUP | MF_SEPARATOR) == 0 && entry.id == item as usize
            }) {
                break (handle, index);
            }
            pending.extend(
                items
                    .iter()
                    .rev()
                    .filter(|entry| entry.flags & MF_POPUP != 0)
                    .map(|entry| entry.id),
            );
        }
    };
    let item = menus.entries.get_mut(&menu)?.get_mut(index)?;
    let previous = item.flags & mask;
    item.flags = (item.flags & !mask) | (flags & mask);
    drop(menus);
    for window in WINDOWS
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|window| window.ui.menu != 0)
    {
        window.ui.dirty = true;
    }
    Some(previous)
}

/// Consume button presses and post BN_CLICKED when released over the same control.
pub(super) fn mouse_button(hwnd: usize, x: i32, y: i32, down: bool) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(index) = windows.iter().position(|window| window.hwnd == hwnd) else {
        return false;
    };
    if windows[index].ui.menu_click(hwnd, x, y, down) {
        return true;
    }
    let has_menu = windows[index].ui.menu != 0;
    let hovered = windows
        .iter()
        .rev()
        .find(|child| {
            if child.parent != Some(hwnd)
                || !drawable(child)
                || child.class == BUTTON_CLASS && child.style & 0xf == 7
            {
                return false;
            }
            let [l, t, r, b] = control_bounds(child, has_menu);
            x >= l && x < r && y >= t && y < b
        })
        .filter(|child| {
            child.class == BUTTON_CLASS && child.style & WS_DISABLED == 0 && child.style & 0xf != 7
        })
        .map(|child| (child.hwnd, child.control_id));
    let ui = &mut windows[index].ui;
    let previous = ui.pressed;
    ui.pressed = if down {
        hovered.map(|(child, _)| child)
    } else {
        None
    };
    ui.dirty |= previous != ui.pressed;
    if !down {
        if let Some((child, _)) = hovered.filter(|(child, _)| Some(*child) == previous) {
            if let Some(index) = windows.iter().position(|window| window.hwnd == child) {
                match windows[index].style & 0xf {
                    3 => windows[index].ui.check = u32::from(windows[index].ui.check == 0),
                    6 => windows[index].ui.check = (windows[index].ui.check + 1) % 3,
                    9 => {
                        let group = 0x0002_0000;
                        let start = (0..=index)
                            .rev()
                            .find(|&i| {
                                windows[i].parent == Some(hwnd) && windows[i].style & group != 0
                            })
                            .unwrap_or(0);
                        let end = (index + 1..windows.len())
                            .find(|&i| {
                                windows[i].parent == Some(hwnd) && windows[i].style & group != 0
                            })
                            .unwrap_or(windows.len());
                        for radio in &mut windows[start..end] {
                            if radio.parent == Some(hwnd)
                                && radio.class == BUTTON_CLASS
                                && radio.style & 0xf == 9
                            {
                                radio.ui.check = u32::from(radio.hwnd == child);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    drop(windows);
    if !down {
        if let Some((child, id)) = hovered.filter(|(child, _)| Some(*child) == previous) {
            post_queued(hwnd, WM_COMMAND, id as u16 as usize, child as isize);
        }
    }
    previous.is_some() || (down && hovered.is_some())
}
