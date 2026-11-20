//! Linux tab control items and selection.

use super::{linux_ui, rt, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::cmp::Ordering::Less;

pub(super) const CLASS: u32 = 0x8096;
const HEADER_HEIGHT: i32 = 24;

#[derive(Default)]
pub(super) struct Tabs {
    items: Vec<Item>,
    selected: Option<usize>,
    image_list: usize,
    tooltip: usize,
    item_size: Option<(i32, i32)>,
    horizontal_padding: Option<i32>,
}

#[derive(Default)]
struct Item {
    text: String,
    image: i32,
    param: isize,
    state: u32,
}

#[repr(C)]
struct TcItem {
    mask: u32,
    state: u32,
    state_mask: u32,
    text: *mut u16,
    text_capacity: i32,
    image: i32,
    param: isize,
}

impl Item {
    unsafe fn update(&mut self, info: &TcItem) {
        if info.mask & 1 != 0 {
            self.text = unsafe { rt::wide_to_string(info.text) }.unwrap_or_default();
        }
        if info.mask & 2 != 0 {
            self.image = info.image;
        }
        if info.mask & 8 != 0 {
            self.param = info.param;
        }
        if info.mask & 16 != 0 {
            self.state = (self.state & !info.state_mask) | (info.state & info.state_mask);
        }
    }

    unsafe fn copy_to(&self, info: &mut TcItem) {
        if info.mask & 1 != 0 && info.text_capacity > 0 && !info.text.is_null() {
            let mut count = 0;
            for unit in self
                .text
                .encode_utf16()
                .take(info.text_capacity as usize - 1)
            {
                unsafe { info.text.add(count).write_unaligned(unit) };
                count += 1;
            }
            unsafe { info.text.add(count).write_unaligned(0) };
        }
        if info.mask & 2 != 0 {
            info.image = self.image;
        }
        if info.mask & 8 != 0 {
            info.param = self.param;
        }
        if info.mask & 16 != 0 {
            info.state = self.state & info.state_mask;
        }
    }
}

pub(super) fn message(hwnd: usize, message: u32, wp: usize, lp: isize) -> Option<isize> {
    if !(0x1300..=0x133e).contains(&message) {
        return None;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows.iter_mut().find(|window| window.hwnd == hwnd)?;
    let tabs = window.ui.tabs.as_mut()?;
    let index = wp as u32 as usize;
    let info = lp as *mut TcItem;
    let selection = |selected: Option<usize>| selected.map_or(-1, |value| value as isize);
    let result = match message {
        0x1302 => tabs.image_list as isize,
        0x1303 => std::mem::replace(&mut tabs.image_list, lp as usize) as isize,
        0x1304 => tabs.items.len() as isize,
        0x1308 if index < tabs.items.len() => {
            tabs.items.remove(index);
            tabs.selected = tabs.selected.and_then(|selected| {
                if tabs.items.is_empty() {
                    None
                } else if selected > index {
                    Some(selected - 1)
                } else {
                    Some(selected.min(tabs.items.len() - 1))
                }
            });
            1
        }
        0x1308 => 0,
        0x1309 => {
            tabs.items.clear();
            tabs.selected = None;
            1
        }
        0x130a if lp != 0 && index < tabs.items.len() => {
            let x = tabs.items[..index]
                .iter()
                .fold(0i32, |x, item| x.saturating_add(tabs.width(item)));
            let rect = [
                x,
                0,
                x.saturating_add(tabs.width(&tabs.items[index])),
                tabs.height(),
            ];
            unsafe { (lp as *mut [i32; 4]).write_unaligned(rect) };
            1
        }
        0x130a => 0,
        0x130d if lp != 0 => {
            let info = lp as *mut [i32; 3];
            let [x, y, _] = unsafe { info.read_unaligned() };
            let item = tabs.hit_test(x, y);
            unsafe {
                info.cast::<i32>()
                    .add(2)
                    .write_unaligned(if item.is_some() { 4 } else { 1 })
            };
            selection(item)
        }
        0x130b => selection(tabs.selected),
        0x130c => {
            let previous = selection(tabs.selected);
            if index < tabs.items.len() {
                tabs.selected = Some(index);
                previous
            } else if index == u32::MAX as usize {
                tabs.selected = None;
                previous
            } else {
                -1
            }
        }
        0x1328 if lp != 0 => {
            let rect = lp as *mut [i32; 4];
            let mut bounds = unsafe { rect.read_unaligned() };
            let direction = if wp == 0 { 1 } else { -1 };
            bounds[0] += 2 * direction;
            bounds[1] += tabs.height() * direction;
            bounds[2] -= 2 * direction;
            bounds[3] -= 2 * direction;
            unsafe { rect.write_unaligned(bounds) };
            0
        }
        0x1329 => {
            let previous = tabs.item_size.unwrap_or((0, HEADER_HEIGHT));
            tabs.item_size = Some(((lp & 0xffff) as i32, ((lp >> 16) & 0xffff) as i32));
            (previous.0 | (previous.1 << 16)) as isize
        }
        0x132b => {
            tabs.horizontal_padding = Some((lp & 0xffff) as i32);
            0
        }
        0x132c => 1, // single-row layout
        0x132d => tabs.tooltip as isize,
        0x132e => {
            tabs.tooltip = wp;
            0
        }
        0x133c if !info.is_null() && index < tabs.items.len() => {
            let mut value = unsafe { info.read_unaligned() };
            unsafe { tabs.items[index].copy_to(&mut value) };
            unsafe { info.write_unaligned(value) };
            1
        }
        0x133d if !info.is_null() && index < tabs.items.len() => {
            unsafe { tabs.items[index].update(&info.read_unaligned()) };
            1
        }
        0x133e if !info.is_null() && lp != -1 && index <= i32::MAX as usize => {
            let index = index.min(tabs.items.len());
            let mut item = Item {
                image: -1,
                ..Item::default()
            };
            unsafe { item.update(&info.read_unaligned()) };
            tabs.items.insert(index, item);
            tabs.selected = Some(
                tabs.selected
                    .map_or(0, |selected| selected + usize::from(selected >= index)),
            );
            index as isize
        }
        0x133e => -1,
        0x133c | 0x133d => 0,
        _ => return None,
    };
    if matches!(
        message,
        0x1303 | 0x1308 | 0x1309 | 0x130c | 0x1329 | 0x132b | 0x133d | 0x133e
    ) {
        linux_ui::invalidate(&mut windows, hwnd);
    }
    Some(result)
}

#[repr(C)]
struct Notification {
    hwnd_from: usize,
    id_from: usize,
    code: i32,
}

pub(super) fn pointer(root: usize, x: i32, y: i32, down: bool) -> bool {
    let target = {
        let windows = WINDOWS.lock().unwrap();
        windows.iter().rev().find_map(|window| {
            let tabs = window.ui.tabs.as_ref()?;
            if window.style & 0x0800_0000 != 0 {
                return None;
            }
            let [left, top, right, bottom] = linux_ui::descendant_bounds(&windows, root, window)?;
            if x < left
                || x >= right
                || y < top
                || y >= bottom.min(top.saturating_add(tabs.height()))
            {
                return None;
            }
            let index = tabs.hit_test(x - left, y - top)?;
            Some((
                window.hwnd,
                window.parent?,
                window.control_id as u32 as usize,
                index,
                tabs.selected,
            ))
        })
    };
    let Some((hwnd, parent, id, index, selected)) = target else {
        return false;
    };
    if !down || selected == Some(index) {
        return true;
    }

    let mut notification = Notification {
        hwnd_from: hwnd,
        id_from: id,
        code: -552,
    }; // TCN_SELCHANGING
    if super::SendMessageW(
        parent,
        0x004e,
        id,
        &mut notification as *mut Notification as isize,
    ) != 0
    {
        return true;
    }
    let changed = {
        let mut windows = WINDOWS.lock().unwrap();
        if let Some(tabs) = windows
            .iter_mut()
            .find(|window| window.hwnd == hwnd && !window.destroying)
            .and_then(|window| window.ui.tabs.as_mut())
            .filter(|tabs| index < tabs.items.len() && tabs.selected == selected)
        {
            tabs.selected = Some(index);
            linux_ui::invalidate(&mut windows, hwnd);
            true
        } else {
            false
        }
    };
    if changed {
        notification.code = -551; // TCN_SELCHANGE
        super::SendMessageW(
            parent,
            0x004e,
            id,
            &mut notification as *mut Notification as isize,
        );
    }
    true
}

impl Tabs {
    fn height(&self) -> i32 {
        self.item_size
            .map_or(HEADER_HEIGHT, |(_, height)| height.max(1))
    }

    fn width(&self, item: &Item) -> i32 {
        let natural = (item.text.chars().count() as i32)
            .saturating_mul(8)
            .saturating_add(2 * self.horizontal_padding.unwrap_or(12));
        self.item_size
            .map_or(natural.max(44), |(width, _)| natural.max(width).max(1))
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || !(0..self.height()).contains(&y) {
            return None;
        }
        let mut edge = 0i32;
        self.items.iter().position(|item| {
            edge = edge.saturating_add(self.width(item));
            x < edge
        })
    }

    pub(super) fn draw(&self, canvas: &Canvas<'_>, [left, top, right, bottom]: [i32; 4]) {
        let bottom = bottom.min(top.saturating_add(self.height()));
        canvas.fill([left, top, right, bottom], 0xf0f0f0);
        let mut x = left;
        for (index, item) in self.items.iter().enumerate() {
            let end = x.saturating_add(self.width(item)).min(right);
            if end <= x {
                break;
            }
            canvas.fill([x, top + 2, end, bottom], 0xb0b0b0);
            canvas.fill(
                [x + 1, top + 3, end - 1, bottom],
                if self.selected == Some(index) {
                    0xffffff
                } else {
                    0xe4e4e4
                },
            );
            canvas.text(
                [x + 8, top + 3, end - 4, bottom],
                &item.text,
                Less,
                0x202020,
            );
            x = end;
        }
    }
}
