//! Report-style list views with guest-owned item data and display callbacks.

use super::{call_guest_win64, dispatch_to_wndproc, linux_edit, linux_ui, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::cmp::Ordering;
use std::time::{Duration, Instant};

pub(super) const CLASS: u32 = 0x8094;
const HEADER: i32 = 24;
const ROW: i32 = 22;
const FOCUSED: u32 = 1;
const SELECTED: u32 = 2;
const CALLBACK: usize = usize::MAX;

#[repr(C)]
#[derive(Default)]
struct Item {
    mask: u32,
    index: i32,
    subitem: i32,
    state: u32,
    state_mask: u32,
    text: usize,
    capacity: i32,
    image: i32,
    param: isize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Header {
    hwnd: usize,
    id: usize,
    code: i32,
}

#[repr(C)]
struct DisplayInfo {
    header: Header,
    item: Item,
}

#[repr(C)]
struct ItemChange {
    header: Header,
    index: i32,
    subitem: i32,
    new_state: u32,
    old_state: u32,
    changed: u32,
    point: [i32; 2],
    param: isize,
    keys: u32,
}

#[derive(Default)]
struct Row {
    text: Vec<String>,
    callback: bool,
    param: isize,
    state: u32,
}

#[derive(Default)]
pub(super) struct ListView {
    columns: Vec<(String, i32)>,
    rows: Vec<Row>,
    top: usize,
    extended: usize,
    click: Option<(usize, Instant)>,
    needs_text: bool,
}

fn header(hwnd: usize, id: i32, code: i32) -> Header {
    Header {
        hwnd,
        id: id as usize,
        code,
    }
}

fn control(hwnd: usize) -> Option<(usize, i32)> {
    let windows = WINDOWS.lock().unwrap();
    let window = windows
        .iter()
        .find(|window| window.hwnd == hwnd && window.listview.is_some())?;
    Some((window.parent?, window.control_id))
}

fn notify(parent: usize, id: i32, payload: *const u8) {
    dispatch_to_wndproc(parent, 0x004e, id as usize, payload as isize);
}

fn wide(ptr: usize) -> String {
    if ptr <= 0xffff || ptr == CALLBACK {
        return String::new();
    }
    unsafe { mead_rt::wide_to_string(ptr as *const u16) }.unwrap_or_default()
}

fn sort(hwnd: usize, context: usize, comparator: usize) -> isize {
    if comparator == 0 {
        return 0;
    }
    let mut order = {
        let windows = WINDOWS.lock().unwrap();
        let Some(list) = windows
            .iter()
            .find(|window| window.hwnd == hwnd)
            .and_then(|window| window.listview.as_ref())
        else {
            return 0;
        };
        list.rows
            .iter()
            .enumerate()
            .map(|(index, row)| (index, row.param))
            .collect::<Vec<_>>()
    };
    order.sort_by(|(_, left), (_, right)| {
        let result =
            unsafe { call_guest_win64(comparator, *left as usize, *right as usize, context, 0) };
        (result as i32).cmp(&0)
    });
    let mut windows = WINDOWS.lock().unwrap();
    if let Some(list) = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd)
        .and_then(|window| window.listview.as_mut())
    {
        if order.len() == list.rows.len() {
            let mut rows = std::mem::take(&mut list.rows);
            list.rows = order
                .into_iter()
                .map(|(index, _)| std::mem::take(&mut rows[index]))
                .collect();
            list.needs_text = true;
        }
    }
    linux_ui::invalidate(&mut windows, hwnd);
    1
}

pub(super) fn message(hwnd: usize, msg: u32, wp: usize, lp: isize) -> Option<isize> {
    if msg == 0x1030 {
        control(hwnd)?;
        return Some(sort(hwnd, wp, lp as usize));
    }
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows.iter_mut().find(|window| window.hwnd == hwnd)?;
    let list = window.listview.as_mut()?;
    let result = match msg {
        0x000b => {
            list.needs_text |= wp != 0;
            0
        }
        0x1004 => return Some(list.rows.len() as isize),
        0x1009 => {
            list.rows.clear();
            list.top = 0;
            list.click = None;
            1
        }
        0x104d if lp != 0 => {
            let item = unsafe { (lp as *const Item).read_unaligned() };
            let index = (item.index.max(0) as usize).min(list.rows.len());
            list.rows.insert(
                index,
                Row {
                    text: vec![wide(item.text)],
                    callback: item.text == CALLBACK,
                    param: if item.mask & 4 != 0 { item.param } else { 0 },
                    state: if item.mask & 8 != 0 {
                        item.state & item.state_mask
                    } else {
                        0
                    },
                },
            );
            list.needs_text = true;
            index as isize
        }
        0x104b if lp != 0 => {
            let item = unsafe { &mut *(lp as *mut Item) };
            let Some(row) = list.rows.get(item.index as usize) else {
                return Some(0);
            };
            if item.mask & 4 != 0 {
                item.param = row.param;
            }
            if item.mask & 8 != 0 {
                item.state = row.state & item.state_mask;
            }
            1
        }
        0x102b if lp != 0 => {
            let item = unsafe { &*(lp as *const Item) };
            if wp as i32 != -1 && item.state & item.state_mask & FOCUSED != 0 {
                for row in &mut list.rows {
                    row.state &= !FOCUSED;
                }
            }
            for (index, row) in list.rows.iter_mut().enumerate() {
                if wp as i32 == -1 || index == wp {
                    row.state = (row.state & !item.state_mask) | (item.state & item.state_mask);
                }
            }
            1
        }
        0x102c => return Some(list.rows.get(wp).map_or(0, |row| (row.state as isize) & lp)),
        0x100c => {
            return Some(
                list.rows
                    .iter()
                    .enumerate()
                    .skip((wp as i32).saturating_add(1).max(0) as usize)
                    .find(|(_, row)| {
                        let mask = lp as u32 & (FOCUSED | SELECTED);
                        row.state & mask == mask
                    })
                    .map_or(-1, |(index, _)| index as isize),
            )
        }
        0x1032 => {
            return Some(
                list.rows
                    .iter()
                    .filter(|row| row.state & SELECTED != 0)
                    .count() as isize,
            )
        }
        0x102f => 1, // Non-virtual list: item insertion determines the count.
        0x103a => 1, // Column order follows insertion order.
        0x103b if wp <= list.columns.len() && lp != 0 => {
            for index in 0..wp {
                unsafe { (lp as *mut i32).add(index).write(index as i32) };
            }
            1
        }
        0x1008 => {
            if wp >= list.rows.len() {
                return Some(0);
            }
            list.rows.remove(wp);
            list.top = list.top.min(list.rows.len().saturating_sub(1));
            list.needs_text = true;
            1
        }
        0x101c => {
            if wp >= list.columns.len() {
                return Some(0);
            }
            list.columns.remove(wp);
            1
        }
        0x101d => return Some(list.columns.get(wp).map_or(0, |column| column.1 as isize)),
        0x101e => {
            let Some(column) = list.columns.get_mut(wp) else {
                return Some(0);
            };
            column.1 = if lp as i32 <= 0 { 220 } else { lp as i32 };
            1
        }
        0x105f | 0x1060 if lp != 0 => {
            let Some(column) = list.columns.get_mut(wp) else {
                return Some(0);
            };
            let info = lp as *mut u8;
            let mask = unsafe { info.cast::<u32>().read_unaligned() };
            unsafe {
                if msg == 0x105f {
                    if mask & 1 != 0 {
                        info.add(4).cast::<i32>().write_unaligned(0);
                    }
                    if mask & 2 != 0 {
                        info.add(8).cast::<i32>().write_unaligned(column.1);
                    }
                    if mask & 4 != 0 {
                        let dest = info.add(16).cast::<*mut u16>().read_unaligned();
                        let capacity = info.add(24).cast::<i32>().read_unaligned();
                        if !dest.is_null() && capacity > 0 {
                            let mut length = 0;
                            for unit in column.0.encode_utf16().take(capacity as usize - 1) {
                                dest.add(length).write(unit);
                                length += 1;
                            }
                            dest.add(length).write(0);
                        }
                    }
                    if mask & 8 != 0 {
                        info.add(28).cast::<i32>().write_unaligned(wp as i32);
                    }
                    if mask & 0x10 != 0 {
                        info.add(32).cast::<i32>().write_unaligned(-1);
                    }
                    if mask & 0x20 != 0 {
                        info.add(36).cast::<i32>().write_unaligned(wp as i32);
                    }
                } else {
                    if mask & 2 != 0 {
                        column.1 = info.add(8).cast::<i32>().read_unaligned().max(0);
                    }
                    if mask & 4 != 0 {
                        column.0 = wide(info.add(16).cast::<usize>().read_unaligned());
                    }
                }
            }
            1
        }
        0x1061 if lp != 0 => {
            let column = lp as *const u8;
            let width = unsafe { column.add(8).cast::<i32>().read_unaligned() };
            let label = wide(unsafe { column.add(16).cast::<usize>().read_unaligned() });
            let index = wp.min(list.columns.len());
            list.columns
                .insert(index, (label, if width <= 0 { 220 } else { width }));
            list.needs_text = true;
            index as isize
        }
        0x1013 => {
            let rows = ((window.bounds[3] - window.bounds[1] - HEADER) / ROW).max(1) as usize;
            if wp < list.rows.len() {
                if wp < list.top {
                    list.top = wp;
                } else if wp - list.top >= rows {
                    list.top = wp + 1 - rows;
                }
                list.needs_text = true;
            }
            1
        }
        0x1036 => {
            let previous = list.extended;
            let mask = if wp == 0 { usize::MAX } else { wp };
            list.extended = (previous & !mask) | (lp as usize & mask);
            return Some(previous as isize);
        }
        0x1037 => return Some(list.extended as isize),
        0x2005 => return Some(1),
        _ => return None,
    };
    linux_ui::invalidate(&mut windows, hwnd);
    Some(result)
}

pub(super) fn refresh_visible_text() {
    // Guest notifications can re-enter USER32, so never call them with WINDOWS held.
    let pending: Vec<_> = {
        let mut windows = WINDOWS.lock().unwrap();
        windows
            .iter_mut()
            .filter_map(|window| {
                let list = window.listview.as_mut()?;
                if !std::mem::take(&mut list.needs_text) {
                    return None;
                }
                let visible = ((window.bounds[3] - window.bounds[1]) / ROW).max(1) as usize;
                let rows = list
                    .rows
                    .iter()
                    .enumerate()
                    .skip(list.top)
                    .take(visible)
                    .filter(|(_, row)| row.callback)
                    .map(|(index, row)| (index, row.param))
                    .collect::<Vec<_>>();
                Some((
                    window.hwnd,
                    window.parent?,
                    window.control_id,
                    list.columns.len().max(1),
                    rows,
                ))
            })
            .collect()
    };
    for (hwnd, parent, id, columns, rows) in pending {
        for (index, param) in rows {
            let text = (0..columns)
                .map(|subitem| {
                    let mut buffer = [0u16; 1024];
                    let mut display = DisplayInfo {
                        header: header(hwnd, id, -177), // LVN_GETDISPINFOW
                        item: Item {
                            mask: 1,
                            index: index as i32,
                            subitem: subitem as i32,
                            text: buffer.as_mut_ptr() as usize,
                            capacity: buffer.len() as i32,
                            param,
                            ..Item::default()
                        },
                    };
                    notify(parent, id, (&mut display as *mut DisplayInfo).cast());
                    if display.item.text == buffer.as_ptr() as usize {
                        let length = buffer
                            .iter()
                            .position(|&unit| unit == 0)
                            .unwrap_or(buffer.len());
                        String::from_utf16_lossy(&buffer[..length])
                    } else {
                        wide(display.item.text)
                    }
                })
                .collect();
            if std::env::var_os("MEAD_TRACE_WINDOW").is_some() {
                mead_rt::log(format_args!(
                    "listview row {index} param={param} text={text:?}"
                ));
            }
            let mut windows = WINDOWS.lock().unwrap();
            if let Some(row) = windows
                .iter_mut()
                .find(|window| window.hwnd == hwnd)
                .and_then(|window| window.listview.as_mut())
                .and_then(|list| list.rows.get_mut(index))
            {
                if row.param == param {
                    row.text = text;
                }
            }
            linux_ui::invalidate(&mut windows, hwnd);
        }
    }
}

impl ListView {
    pub(super) fn resized(&mut self) {
        self.needs_text = true;
    }

    pub(super) fn draw(&self, canvas: &Canvas<'_>, bounds: [i32; 4], focused: bool) {
        let [left, top, right, bottom] = bounds;
        canvas.fill(bounds, 0xffffff);
        let header_bottom = (top + HEADER).min(bottom);
        canvas.fill([left, top, right, header_bottom], 0xe9e9e9);
        let columns = self
            .columns
            .iter()
            .map(|(text, width)| (text.as_str(), *width))
            .collect::<Vec<_>>();
        for (row_index, row) in self.rows.iter().skip(self.top).enumerate() {
            let y = header_bottom + row_index as i32 * ROW;
            if y >= bottom {
                break;
            }
            let end = (y + ROW).min(bottom);
            let selected = row.state & SELECTED != 0;
            if selected {
                canvas.fill(
                    [left, y, right, end],
                    if focused { 0x2467a6 } else { 0xd8e6f4 },
                );
            }
            let mut x = left;
            for (column, (_, width)) in columns.iter().enumerate() {
                if x >= right {
                    break;
                }
                if let Some(text) = row.text.get(column) {
                    canvas.text(
                        [x + 6, y, (x + width).min(right), end],
                        text,
                        Ordering::Less,
                        if selected && focused {
                            0xffffff
                        } else {
                            0x171717
                        },
                    );
                }
                x += width;
            }
            if columns.is_empty() {
                if let Some(text) = row.text.first() {
                    canvas.text([left + 6, y, right, end], text, Ordering::Less, 0x171717);
                }
            }
        }
        let mut x = left;
        for (name, width) in columns {
            if x >= right {
                break;
            }
            let edge = (x + width).min(right);
            canvas.text(
                [x + 6, top, edge - 2, header_bottom],
                name,
                Ordering::Less,
                0x171717,
            );
            canvas.fill([edge - 1, top, edge, header_bottom], 0xc5c5c5);
            x = edge;
        }
    }
}

pub(super) fn pointer(root: usize, x: i32, y: i32, scroll: Option<bool>) -> bool {
    let action = {
        let mut windows = WINDOWS.lock().unwrap();
        let Some((index, bounds)) = windows
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, window)| {
                window.listview.as_ref()?;
                let [l, t, r, b] = linux_ui::descendant_bounds(&windows, root, window)?;
                (l <= x && x < r && t <= y && y < b).then_some((index, [l, t, r, b]))
            })
        else {
            return false;
        };
        let window = &mut windows[index];
        let hwnd = window.hwnd;
        let list = window.listview.as_mut().unwrap();
        if let Some(up) = scroll {
            list.top = if up {
                list.top.saturating_sub(3)
            } else {
                (list.top + 3).min(list.rows.len().saturating_sub(1))
            };
            list.needs_text = true;
            linux_ui::invalidate(&mut windows, hwnd);
            return true;
        }
        let y = y - bounds[1] - HEADER;
        if y < 0 {
            return true;
        }
        let index = list.top + (y / ROW) as usize;
        if index >= list.rows.len() {
            return true;
        }
        let now = Instant::now();
        let double = list.click.is_some_and(|(row, time)| {
            row == index && now.duration_since(time) <= Duration::from_millis(450)
        });
        list.click = (!double).then_some((index, now));
        let old = list.rows[index].state;
        for row in &mut list.rows {
            row.state &= !(FOCUSED | SELECTED);
        }
        list.rows[index].state |= FOCUSED | SELECTED;
        let payload = ItemChange {
            header: header(hwnd, window.control_id, if double { -114 } else { -101 }),
            index: index as i32,
            subitem: 0,
            new_state: list.rows[index].state,
            old_state: old,
            changed: 8,
            point: [x - bounds[0], y + HEADER],
            param: list.rows[index].param,
            keys: 0,
        };
        let parent = window.parent.unwrap_or(0);
        let id = window.control_id;
        linux_ui::invalidate(&mut windows, hwnd);
        (parent, id, payload)
    };
    linux_edit::set_focus(action.2.header.hwnd);
    notify(action.0, action.1, (&action.2 as *const ItemChange).cast());
    true
}
