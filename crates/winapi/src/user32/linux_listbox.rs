//! String-backed single-selection Win32 list boxes.

use super::{linux_edit, linux_gdi, linux_ui, post_queued, Window, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::cmp::Ordering::Less;

const LBS_NOTIFY: u32 = 0x0001;
const LBS_SORT: u32 = 0x0002;
const LBS_NOSEL: u32 = 0x4000;
const WS_VSCROLL: u32 = 0x0020_0000;
const SCROLLBAR_WIDTH: i32 = 13;
const LB_ERR: isize = -1;
const LB_ADDSTRING: u32 = 0x0180;
const LB_INSERTSTRING: u32 = 0x0181;
const LB_DELETESTRING: u32 = 0x0182;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_SETCURSEL: u32 = 0x0186;
const LB_GETCURSEL: u32 = 0x0188;
const LB_GETTEXT: u32 = 0x0189;
const LB_GETTEXTLEN: u32 = 0x018a;
const LB_GETCOUNT: u32 = 0x018b;
const LB_SELECTSTRING: u32 = 0x018c;
const LB_GETTOPINDEX: u32 = 0x018e;
const LB_FINDSTRING: u32 = 0x018f;
const LB_SETTOPINDEX: u32 = 0x0197;
const LB_GETITEMRECT: u32 = 0x0198;
const LB_GETITEMDATA: u32 = 0x0199;
const LB_SETITEMDATA: u32 = 0x019a;
const LB_SETITEMHEIGHT: u32 = 0x01a0;
const LB_ITEMFROMPOINT: u32 = 0x01a9;
const LB_GETITEMHEIGHT: u32 = 0x01a1;
const LB_FINDSTRINGEXACT: u32 = 0x01a2;

pub(super) struct ListBox {
    items: Vec<Vec<u16>>,
    item_data: Vec<isize>,
    item_height: Option<i32>,
    selected: Option<usize>,
    top: usize,
    viewport: [i32; 4],
    height: i32,
    rows: usize,
    reveal: bool,
    scrollbar: Option<linux_ui::ScrollBar>,
}

impl Default for ListBox {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            item_data: Vec::new(),
            item_height: None,
            selected: None,
            top: 0,
            viewport: [0; 4],
            height: 19,
            rows: 1,
            reveal: false,
            scrollbar: None,
        }
    }
}

impl ListBox {
    pub(super) fn new(style: u32) -> Option<Self> {
        // Owner-drawn controls can store arbitrary values in place of strings.
        const UNSUPPORTED: u32 = 0x0008 | 0x0200 | 0x0800 | 0x2000;
        let owner_draw_without_strings = style & 0x0030 != 0 && style & 0x0040 == 0;
        (style & UNSUPPORTED == 0 && !owner_draw_without_strings).then(Self::default)
    }

    fn max_top(&self) -> usize {
        self.items.len().saturating_sub(self.rows)
    }

    fn insert(&mut self, index: usize, text: Vec<u16>) {
        self.items.insert(index, text);
        self.item_data.insert(index, 0);
        if let Some(selected) = &mut self.selected {
            if index <= *selected {
                *selected += 1;
            }
        }
        if index < self.top {
            self.top += 1;
        }
    }

    fn delete(&mut self, index: usize) {
        self.items.remove(index);
        self.item_data.remove(index);
        self.selected = self.selected.and_then(|selected| {
            if selected == index {
                None
            } else {
                Some(selected - usize::from(index < selected))
            }
        });
        self.top = (self.top - usize::from(index < self.top)).min(self.max_top());
    }

    fn select(&mut self, index: usize) -> bool {
        let changed = self.selected != Some(index);
        self.selected = Some(index);
        self.top = self
            .top
            .min(index)
            .max((index + 1).saturating_sub(self.rows));
        self.reveal = true;
        changed
    }

    fn find(&self, start: usize, needle: &[u16], exact: bool) -> Option<usize> {
        let needle = folded(needle);
        let len = self.items.len();
        let start = start.wrapping_add(1) % len.max(1);
        (start..len).chain(0..start).find(|&index| {
            let item = folded(&self.items[index]);
            if exact {
                item == needle
            } else {
                item.starts_with(&needle)
            }
        })
    }

    fn move_selection(&mut self, message: u32, key: usize) -> Option<bool> {
        let last = self.items.len().checked_sub(1)?;
        let selected = self.selected;
        let cursor = selected.unwrap_or(self.top);
        let next = if message == linux_edit::WM_CHAR {
            let unit = key as u16;
            if unit < 32 {
                return None;
            }
            self.find(selected.unwrap_or(usize::MAX), &[unit], false)?
        } else {
            match key {
                0x24 => 0,    // Home
                0x23 => last, // End
                0x25 | 0x26 => cursor.saturating_sub(usize::from(selected.is_some())),
                0x27 | 0x28 => cursor + usize::from(selected.is_some()),
                0x21 => cursor.saturating_sub(self.rows.max(1)), // Page Up
                0x22 => cursor.saturating_add(self.rows.max(1)), // Page Down
                _ => return None,
            }
            .min(last)
        };
        Some(self.select(next))
    }

    pub(super) fn draw(
        &mut self,
        canvas: &Canvas<'_>,
        [l, t, r, b]: [i32; 4],
        style: u32,
        font: usize,
        focused: bool,
    ) {
        if r.saturating_sub(l) < 4 || b.saturating_sub(t) < 4 {
            self.viewport = [0; 4];
            self.scrollbar = None;
            return;
        }
        canvas.fill([l, t, r, b], 0x999999);
        canvas.fill([l + 1, t + 1, r - 1, b - 1], 0xffffff);
        canvas.save();
        if font != 0 {
            linux_gdi::apply_font(canvas, font);
        }
        let height = self
            .item_height
            .unwrap_or_else(|| canvas.line_height().saturating_add(2).max(1));
        self.height = height;
        self.rows = ((b - t - 2) / height).max(1) as usize;
        self.top = self.top.min(self.max_top());
        if self.reveal {
            if let Some(selected) = self.selected {
                self.top = self
                    .top
                    .min(selected)
                    .max((selected + 1).saturating_sub(self.rows));
            }
            self.reveal = false;
        }

        let scroll =
            style & WS_VSCROLL != 0 && self.items.len() > self.rows && r - l > SCROLLBAR_WIDTH + 4;
        let right = if scroll { r - SCROLLBAR_WIDTH } else { r - 1 };
        self.viewport = [l + 1, t + 1, right, b - 1];
        canvas.clip(self.viewport);
        // Paint a trailing partial row, if it exists.
        for (row, item) in self
            .items
            .iter()
            .skip(self.top)
            .take(self.rows + 1)
            .enumerate()
        {
            let y = t + 1 + row as i32 * height;
            let selected = self.selected == Some(self.top + row);
            if selected {
                canvas.fill(
                    [l + 1, y, right, y + height],
                    if focused { 0x2864b4 } else { 0xdbe5ef },
                );
            }
            let color = if focused && selected {
                0xffffff
            } else {
                0x202020
            };
            canvas.text(
                [l + 5, y, right - 3, y + height],
                &String::from_utf16_lossy(item),
                Less,
                color,
            );
        }
        canvas.restore();
        self.scrollbar = scroll.then_some(linux_ui::ScrollBar {
            bounds: [right, t + 1, r - 1, b - 1],
            extent: self.items.len(),
            visible: self.rows,
            vertical: true,
        });
        if let Some(bar) = self.scrollbar {
            bar.draw(canvas, self.top);
        }
    }
}

fn folded(text: &[u16]) -> String {
    String::from_utf16_lossy(text).to_lowercase()
}

unsafe fn string_arg(addr: isize) -> Option<Vec<u16>> {
    if addr == 0 {
        return None;
    }
    let ptr = addr as *const u16;
    let mut text = Vec::new();
    loop {
        let unit = unsafe { ptr.add(text.len()).read_unaligned() };
        if unit == 0 {
            return Some(text);
        }
        text.push(unit);
    }
}

fn notify(window: &Window) {
    if let Some(parent) = window.parent.filter(|_| window.style & LBS_NOTIFY != 0) {
        const LBN_SELCHANGE: usize = 1;
        post_queued(
            parent,
            0x0111,
            (LBN_SELCHANGE << 16) | window.control_id as u16 as usize,
            window.hwnd as isize,
        );
    }
}

pub(super) fn message(hwnd: usize, message: u32, wp: usize, lp: isize) -> Option<isize> {
    if !(LB_ADDSTRING..=LB_ITEMFROMPOINT).contains(&message)
        && !matches!(message, 0x0100 | linux_edit::WM_CHAR)
    {
        return None;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows.iter_mut().find(|window| window.hwnd == hwnd)?;
    let style = window.style;
    let list = window.listbox.as_mut()?;
    let can_select = style & LBS_NOSEL == 0;
    let mut dirty = false;
    let result = match message {
        LB_ADDSTRING | LB_INSERTSTRING => {
            let Some(text) = (unsafe { string_arg(lp) }) else {
                return Some(LB_ERR);
            };
            let index = if message == LB_ADDSTRING && style & LBS_SORT != 0 {
                let key = folded(&text);
                list.items.partition_point(|item| folded(item) <= key)
            } else if message == LB_ADDSTRING || wp as i32 == -1 {
                list.items.len()
            } else {
                if wp > list.items.len() {
                    return Some(LB_ERR);
                }
                wp
            };
            list.insert(index, text);
            dirty = true;
            index as isize
        }
        LB_DELETESTRING => {
            if wp >= list.items.len() {
                return Some(LB_ERR);
            }
            list.delete(wp);
            dirty = true;
            list.items.len() as isize
        }
        LB_RESETCONTENT => {
            list.items.clear();
            list.item_data.clear();
            list.selected = None;
            list.top = 0;
            list.reveal = false;
            dirty = true;
            0
        }
        LB_SETCURSEL => {
            if !can_select {
                return Some(LB_ERR);
            }
            if wp as i32 == -1 {
                list.selected = None;
                list.reveal = false;
                dirty = true;
                LB_ERR
            } else if wp < list.items.len() {
                list.select(wp);
                dirty = true;
                wp as isize
            } else {
                LB_ERR
            }
        }
        LB_GETCURSEL => list.selected.map_or(LB_ERR, |index| index as isize),
        LB_GETTEXT | LB_GETTEXTLEN => {
            let Some(item) = list.items.get(wp) else {
                return Some(LB_ERR);
            };
            if message == LB_GETTEXT {
                if lp == 0 {
                    return Some(LB_ERR);
                }
                let dest = lp as *mut u16;
                for (index, unit) in item.iter().copied().chain([0]).enumerate() {
                    unsafe { dest.add(index).write_unaligned(unit) };
                }
            }
            item.len() as isize
        }
        LB_GETCOUNT => list.items.len() as isize,
        LB_FINDSTRING | LB_FINDSTRINGEXACT | LB_SELECTSTRING => {
            if message == LB_SELECTSTRING && !can_select {
                return Some(LB_ERR);
            }
            if wp as i32 != -1 && wp >= list.items.len() {
                return Some(LB_ERR);
            }
            let Some(text) = (unsafe { string_arg(lp) }) else {
                return Some(LB_ERR);
            };
            let start = if wp as i32 == -1 { usize::MAX } else { wp };
            let Some(index) = list.find(start, &text, message == LB_FINDSTRINGEXACT) else {
                return Some(LB_ERR);
            };
            if message == LB_SELECTSTRING {
                list.select(index);
                dirty = true;
            }
            index as isize
        }
        LB_GETTOPINDEX => list.top as isize,
        LB_SETTOPINDEX => {
            if wp >= list.items.len() {
                return Some(LB_ERR);
            }
            list.top = wp.min(list.max_top());
            list.reveal = false;
            dirty = true;
            0
        }
        LB_GETITEMDATA => list.item_data.get(wp).copied().unwrap_or(LB_ERR),
        LB_SETITEMDATA => {
            let Some(data) = list.item_data.get_mut(wp) else {
                return Some(LB_ERR);
            };
            *data = lp;
            0
        }
        LB_SETITEMHEIGHT if (1..=255).contains(&lp) => {
            list.item_height = Some(lp as i32);
            list.height = lp as i32;
            dirty = true;
            0
        }
        LB_GETITEMRECT => {
            if wp >= list.items.len() || lp == 0 {
                return Some(LB_ERR);
            }
            let top = (wp as i32)
                .saturating_sub(list.top as i32)
                .saturating_mul(list.height);
            let width = window.bounds[2].saturating_sub(window.bounds[0]);
            unsafe {
                (lp as *mut [i32; 4]).write_unaligned([
                    0,
                    top,
                    width,
                    top.saturating_add(list.height),
                ])
            };
            0
        }
        LB_ITEMFROMPOINT => {
            if list.items.is_empty() {
                return Some(0x10000);
            }
            let x = lp as i16 as i32;
            let y = ((lp as u32) >> 16) as i16 as i32;
            let width = window.bounds[2].saturating_sub(window.bounds[0]);
            let height = window.bounds[3].saturating_sub(window.bounds[1]);
            let index =
                (list.top + (y.max(0) / list.height.max(1)) as usize).min(list.items.len() - 1);
            index as isize
                | if x < 0 || x >= width || y < 0 || y >= height {
                    0x10000
                } else {
                    0
                }
        }
        LB_GETITEMHEIGHT => list.height as isize,
        0x0100 | linux_edit::WM_CHAR if can_select => {
            if list.move_selection(message, wp)? {
                notify(window);
            }
            dirty = true;
            0
        }
        _ => return None,
    };
    if dirty {
        linux_ui::invalidate(&mut windows, hwnd);
    }
    Some(result)
}

pub(super) fn pointer(hwnd: usize, x: i32, y: i32, wheel: Option<bool>) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().rev().find(|window| {
        window.parent == Some(hwnd)
            && !window.destroying
            && window.style & 0x1800_0000 == 0x1000_0000
            && window.listbox.as_ref().is_some_and(|list| {
                let [l, t, r, b] = list.viewport;
                (x >= l && x < r && y >= t && y < b)
                    || list.scrollbar.is_some_and(|bar| bar.hit(x, y).is_some())
            })
    }) else {
        return false;
    };
    let target = window.hwnd;
    let list = window.listbox.as_mut().unwrap();
    if let Some(up) = wheel {
        list.top = if up {
            list.top.saturating_sub(3)
        } else {
            (list.top + 3).min(list.max_top())
        };
        list.reveal = false;
    } else if let Some(top) = list.scrollbar.and_then(|bar| bar.hit(x, y)) {
        list.top = top;
        list.reveal = false;
    } else {
        let index = list.top + ((y - list.viewport[1]) / list.height) as usize;
        if index < list.items.len() && window.style & LBS_NOSEL == 0 && list.select(index) {
            notify(window);
        }
    }
    linux_ui::invalidate(&mut windows, target);
    drop(windows);
    if wheel.is_none() {
        linux_edit::set_focus(target);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insertion_and_removal_preserve_the_selected_item_and_keep_viewport_valid() {
        let mut list = ListBox {
            rows: 2,
            ..ListBox::default()
        };
        for item in ["Alpha", "Bravo", "Charlie"] {
            list.insert(list.items.len(), item.encode_utf16().collect());
        }
        list.select(2);
        list.top = 1;
        list.insert(0, "New".encode_utf16().collect());
        assert_eq!(list.selected, Some(3));
        assert_eq!(list.top, 2);
        list.delete(1);
        assert_eq!(list.selected, Some(2));
        assert_eq!(list.top, 1);
        list.delete(2);
        assert_eq!(list.selected, None);
        assert_eq!(list.top, 0);
    }

    #[test]
    fn search_wraps_and_matches_case_insensitively() {
        let mut list = ListBox::default();
        list.insert(0, "Alpha".encode_utf16().collect());
        list.insert(1, "Alpine".encode_utf16().collect());
        let prefix: Vec<_> = "ALP".encode_utf16().collect();
        assert_eq!(list.find(0, &prefix, false), Some(1));
        assert_eq!(list.find(1, &prefix, false), Some(0));
        assert_eq!(list.find(1, &prefix, true), None);
    }
}
