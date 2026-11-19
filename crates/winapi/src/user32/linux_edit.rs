//! Software multiline EDIT control. Text and selection offsets use UTF-16.

use super::{linux_gdi, linux_ui, post_queued, Window, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::{
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(super) const EDIT_CLASS: u32 = 0x8081;
pub(super) const WM_CHAR: u32 = 0x0102;
pub(super) const KEY_SHIFT: usize = 1 << 53;
pub(super) const KEY_CONTROL: usize = 1 << 54;
const CF_UNICODETEXT: u32 = 13;
const ES_AUTOHSCROLL: u32 = 0x0080;
const WS_VSCROLL: u32 = 0x0020_0000;
const SCROLLBAR: i32 = 13;
const WS_HSCROLL: u32 = 0x0010_0000;
const ES_READONLY: u32 = 0x0800;

static FOCUS: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
pub(super) struct Edit {
    anchor: usize,
    caret: usize,
    top: usize,
    left: usize,
    drag: bool,
    undo: Option<(Vec<u16>, usize, usize)>,
    columns: usize,
    rows: usize,
    origin: [i32; 2],
    cell: [i32; 2],
    reveal: bool,
    scrollbars: [Option<ScrollBar>; 2],
}

#[derive(Clone, Copy)]
struct ScrollBar {
    bounds: [i32; 4],
    extent: usize,
    visible: usize,
    vertical: bool,
}

impl ScrollBar {
    fn maximum(self) -> usize {
        self.extent.saturating_sub(self.visible)
    }

    fn length(self) -> i32 {
        let axis = usize::from(self.vertical);
        self.bounds[axis + 2] - self.bounds[axis]
    }

    fn draw(self, canvas: &Canvas<'_>, position: usize) {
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

    fn hit(self, x: i32, y: i32) -> Option<usize> {
        let [l, t, r, b] = self.bounds;
        if x < l || x >= r || y < t || y >= b {
            return None;
        }
        let offset = if self.vertical { y - t } else { x - l };
        Some(offset as usize * self.maximum() / (self.length() - 1).max(1) as usize)
    }
}

fn selection(edit: &Edit) -> Range<usize> {
    edit.anchor.min(edit.caret)..edit.anchor.max(edit.caret)
}

pub(super) fn set_focus(hwnd: usize) -> usize {
    let mut windows = WINDOWS.lock().unwrap();
    if hwnd != 0
        && !windows
            .iter()
            .any(|window| window.hwnd == hwnd && !window.destroying)
    {
        return 0;
    }
    let previous = FOCUS.swap(hwnd, Ordering::Relaxed);
    if previous != hwnd {
        linux_ui::invalidate(&mut windows, previous);
        linux_ui::invalidate(&mut windows, hwnd);
    }
    previous
}

pub(super) fn focus() -> usize {
    FOCUS.load(Ordering::Relaxed)
}

pub(super) fn forget(hwnd: usize) {
    let _ = FOCUS.compare_exchange(hwnd, 0, Ordering::Relaxed, Ordering::Relaxed);
}

pub(super) fn key_target(hwnd: usize) -> usize {
    let focused = focus();
    if WINDOWS.lock().unwrap().iter().any(|window| {
        window.hwnd == focused
            && window.parent == Some(hwnd)
            && window.edit.is_some()
            && window.style & 0x1800_0000 == 0x1000_0000
    }) {
        focused
    } else {
        hwnd
    }
}

fn notify(window: &Window, changed: bool) {
    if let Some(parent) = window.parent {
        let notification = if changed { 0x0300 } else { 0x0400 }; // EN_CHANGE / EN_UPDATE
        post_queued(
            parent,
            0x0111,
            (notification << 16) | window.control_id as u16 as usize,
            window.hwnd as isize,
        );
    }
}

pub(super) fn reset(window: &mut Window) {
    if let Some(edit) = &mut window.edit {
        *edit = Edit {
            reveal: true,
            ..Edit::default()
        };
        notify(window, true);
    }
}

fn line_ranges(text: &[u16]) -> Vec<Range<usize>> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < text.len() {
        if matches!(text[i], 10 | 13) {
            lines.push(start..i);
            if text[i] == 13 && text.get(i + 1) == Some(&10) {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    lines.push(start..text.len());
    lines
}

fn next_offset(text: &[u16], index: usize) -> usize {
    let Some(&unit) = text.get(index) else {
        return text.len();
    };
    if matches!(unit, 0xd800..=0xdbff) && matches!(text.get(index + 1), Some(0xdc00..=0xdfff))
        || unit == 13 && text.get(index + 1) == Some(&10)
    {
        index + 2
    } else {
        index + 1
    }
}

fn previous_offset(text: &[u16], index: usize) -> usize {
    let previous = index.saturating_sub(1);
    if previous > 0 && next_offset(text, previous - 1) > previous {
        previous - 1
    } else {
        previous
    }
}

fn offset_at(text: &[u16], range: &Range<usize>, column: usize) -> usize {
    let mut index = range.start;
    for _ in 0..column {
        if index >= range.end {
            break;
        }
        index = next_offset(text, index);
    }
    index.min(range.end)
}

fn column_at(text: &[u16], start: usize, end: usize) -> usize {
    let mut index = start;
    let mut column = 0;
    while index < end {
        index = next_offset(text, index);
        column += 1;
    }
    column
}

fn display_rows(text: &[u16], style: u32, columns: usize) -> Vec<Range<usize>> {
    let lines = line_ranges(text);
    if style & (ES_AUTOHSCROLL | WS_HSCROLL) != 0 {
        return lines;
    }
    let mut rows = Vec::new();
    for line in lines {
        let mut start = line.start;
        loop {
            let mut end = start;
            let mut word_break = None;
            for _ in 0..columns.max(1) {
                if end == line.end {
                    break;
                }
                let next = next_offset(text, end);
                if matches!(text[end], 9 | 32) {
                    word_break = Some(next);
                }
                end = next;
            }
            if end < line.end {
                end = word_break.unwrap_or(end);
            }
            rows.push(start..end);
            if end == line.end {
                break;
            }
            start = end;
        }
    }
    rows
}

fn row_index(rows: &[Range<usize>], offset: usize) -> usize {
    rows.partition_point(|row| row.start <= offset)
        .saturating_sub(1)
}

pub(super) fn draw(canvas: &Canvas<'_>, window: &mut Window, bounds: [i32; 4]) {
    let [l, t, r, b] = bounds;
    if r.saturating_sub(l) < 8 || b.saturating_sub(t) < 8 {
        return;
    }
    let Some(edit) = &mut window.edit else { return };
    canvas.fill(bounds, 0x999999);
    canvas.fill([l + 1, t + 1, r - 1, b - 1], 0xffffff);
    let vertical = window.style & WS_VSCROLL != 0 && r - l >= 30;
    let horizontal = window.style & WS_HSCROLL != 0 && b - t >= 30;
    let right = if vertical { r - SCROLLBAR } else { r };
    let bottom = if horizontal { b - SCROLLBAR } else { b };
    canvas.save();
    canvas.clip([l + 2, t + 2, right - 2, bottom - 2]);
    canvas.set_font("monospace", 16, false, false);
    if window.ui.font != 0 {
        linux_gdi::apply_font(canvas, window.ui.font);
    }
    let char_width = canvas.text_width("M").max(1);
    let line_height = canvas.line_height().max(1);
    let left = l + 5;
    let top = t + 4;
    let cols = ((right - 4 - left) / char_width).max(1) as usize;
    let visible = ((bottom - 3 - top) / line_height).max(1) as usize;
    let rows = display_rows(&window.text, window.style, cols);
    let caret_row = row_index(&rows, edit.caret);
    let caret_col = column_at(
        &window.text,
        rows[caret_row].start,
        edit.caret.min(rows[caret_row].end),
    );
    let wrapping = window.style & (ES_AUTOHSCROLL | WS_HSCROLL) == 0;
    if wrapping {
        edit.left = 0;
    }
    edit.top = edit.top.min(rows.len().saturating_sub(visible));
    if edit.reveal || edit.columns != cols || edit.rows != visible {
        edit.top = edit
            .top
            .min(caret_row)
            .max((caret_row + 1).saturating_sub(visible));
        edit.left = if wrapping {
            0
        } else {
            edit.left
                .min(caret_col)
                .max((caret_col + 1).saturating_sub(cols))
        };
    }
    edit.columns = cols;
    edit.rows = visible;
    edit.origin = [left, top];
    edit.cell = [char_width, line_height];
    edit.reveal = false;
    let focused = focus() == window.hwnd;
    let selected = selection(edit);
    for (index, row) in rows.iter().enumerate().skip(edit.top).take(visible) {
        let y = top + ((index - edit.top) as i32) * line_height;
        let mut position = offset_at(&window.text, row, edit.left);
        for column in 0..cols {
            if position >= row.end {
                break;
            }
            let end = next_offset(&window.text, position).min(row.end);
            let x = left + column as i32 * char_width;
            let highlight = focused && selected.contains(&position);
            if highlight {
                canvas.fill([x, y, x + char_width, y + line_height], 0x2864b4);
            }
            if window.text[position] != 9 {
                let glyph = String::from_utf16_lossy(&window.text[position..end]);
                canvas.text_at(x, y, &glyph, if highlight { 0xffffff } else { 0x202020 });
            }
            position = end;
        }
        if focused && index == caret_row && (edit.left..=edit.left + cols).contains(&caret_col) {
            let x = left + (caret_col - edit.left) as i32 * char_width;
            canvas.fill([x, y, x + 1, y + line_height], 0x202020);
        }
    }
    canvas.restore();
    edit.scrollbars = [
        vertical.then_some(ScrollBar {
            bounds: [right, t + 1, r - 1, bottom - 1],
            extent: rows.len(),
            visible,
            vertical: true,
        }),
        horizontal.then(|| ScrollBar {
            bounds: [l + 1, bottom, right - 1, b - 1],
            extent: rows
                .iter()
                .map(|row| column_at(&window.text, row.start, row.end) + 1)
                .max()
                .unwrap_or(1),
            visible: cols,
            vertical: false,
        }),
    ];
    if let Some(bar) = edit.scrollbars[0] {
        bar.draw(canvas, edit.top);
    }
    if let Some(bar) = edit.scrollbars[1] {
        bar.draw(canvas, edit.left);
    }
}

#[derive(Clone, Copy)]
pub(super) enum PointerAction {
    Move,
    Release,
    Press { extend_selection: bool },
    Scroll { up: bool },
}

pub(super) fn mouse(hwnd: usize, x: i32, y: i32, action: PointerAction) -> bool {
    let mut windows = WINDOWS.lock().unwrap();
    let offset = windows
        .iter()
        .find(|window| window.hwnd == hwnd)
        .map_or(0, |window| window.ui.menu_height());
    let window = windows.iter_mut().rev().find(|window| {
        if window.parent != Some(hwnd) || window.style & 0x1800_0000 != 0x1000_0000 {
            return false;
        }
        let Some(edit) = &window.edit else {
            return false;
        };
        let [l, t, r, b] = window.bounds;
        match action {
            PointerAction::Move | PointerAction::Release => edit.drag,
            _ => x >= l && x < r && y >= t.saturating_add(offset) && y < b.saturating_add(offset),
        }
    });
    let Some(window) = window else { return false };
    let edit = window.edit.as_mut().unwrap();
    if edit.columns == 0 {
        return false;
    }
    let rows = display_rows(&window.text, window.style, edit.columns);
    let press = matches!(action, PointerAction::Press { .. });
    let scroll_hit = press
        .then(|| {
            edit.scrollbars
                .iter()
                .flatten()
                .find_map(|bar| bar.hit(x, y).map(|position| (bar.vertical, position)))
        })
        .flatten();
    if let Some((vertical, position)) = scroll_hit {
        if vertical {
            edit.top = position;
        } else {
            edit.left = position;
        }
        edit.reveal = false;
    } else if let PointerAction::Scroll { up } = action {
        edit.top = if up {
            edit.top.saturating_sub(3)
        } else {
            (edit.top + 3).min(rows.len().saturating_sub(edit.rows))
        };
    } else {
        let row = edit.top + (y.saturating_sub(edit.origin[1]).max(0) / edit.cell[1]) as usize;
        let column = edit.left
            + (x.saturating_sub(edit.origin[0])
                .saturating_add(edit.cell[0] / 2)
                .max(0)
                / edit.cell[0]) as usize;
        edit.caret = offset_at(&window.text, &rows[row.min(rows.len() - 1)], column);
        match action {
            PointerAction::Press { extend_selection } => {
                edit.drag = true;
                if !extend_selection {
                    edit.anchor = edit.caret;
                }
            }
            PointerAction::Release => edit.drag = false,
            _ => {}
        }
        edit.reveal = true;
        notify(window, false);
    }
    let target = window.hwnd;
    linux_ui::invalidate(&mut windows, target);
    drop(windows);
    if press {
        set_focus(target);
    }
    true
}

fn replace(text: &mut Vec<u16>, edit: &mut Edit, range: Range<usize>, replacement: &[u16]) -> bool {
    if range.is_empty() && replacement.is_empty() {
        return false;
    }
    edit.undo = Some((text.clone(), edit.anchor, edit.caret));
    edit.caret = range.start + replacement.len();
    edit.anchor = edit.caret;
    text.splice(range, replacement.iter().copied());
    true
}

fn copy(text: &[u16]) {
    if text.is_empty() {
        return;
    }
    let bytes = text
        .iter()
        .copied()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    super::CLIPBOARD_STORE
        .lock()
        .unwrap()
        .insert(CF_UNICODETEXT, bytes);
}

fn paste() -> Vec<u16> {
    super::CLIPBOARD_STORE
        .lock()
        .unwrap()
        .get(&CF_UNICODETEXT)
        .map(|bytes| {
            bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .take_while(|&unit| unit != 0)
                .collect()
        })
        .unwrap_or_default()
}

// Returns whether text changed. Read-only edits can still copy and select.
fn edit_command(text: &mut Vec<u16>, edit: &mut Edit, style: u32, message: u32) -> bool {
    let selected = selection(edit);
    if matches!(message, 0x0300 | 0x0301) {
        copy(&text[selected.clone()]);
    }
    if style & ES_READONLY != 0 {
        return false;
    }
    match message {
        0x0300 | 0x0303 => replace(text, edit, selected, &[]), // WM_CUT, WM_CLEAR
        0x0302 => {
            let data = paste();
            !data.is_empty() && replace(text, edit, selected, &data)
        }
        0x00c7 | 0x0304 => {
            if let Some((old, anchor, caret)) = edit.undo.take() {
                edit.undo = Some((std::mem::replace(text, old), edit.anchor, edit.caret));
                edit.anchor = anchor;
                edit.caret = caret;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn keydown(
    text: &mut Vec<u16>,
    edit: &mut Edit,
    style: u32,
    key: usize,
    data: usize,
) -> Option<bool> {
    let control = data & KEY_CONTROL != 0;
    let shift = data & KEY_SHIFT != 0;
    let selected = selection(edit);
    if control {
        match key {
            0x41 => {
                edit.anchor = 0;
                edit.caret = text.len();
                return Some(false);
            }
            0x58 => return Some(edit_command(text, edit, style, 0x0300)),
            0x43 => return Some(edit_command(text, edit, style, 0x0301)),
            0x56 => return Some(edit_command(text, edit, style, 0x0302)),
            0x5a => return Some(edit_command(text, edit, style, 0x00c7)),
            _ => {}
        }
    }
    if matches!(key, 0x08 | 0x2e) {
        if style & ES_READONLY != 0 {
            return Some(false);
        }
        let range = if !selected.is_empty() {
            selected
        } else if key == 0x08 {
            previous_offset(text, edit.caret)..edit.caret
        } else {
            edit.caret..next_offset(text, edit.caret)
        };
        return Some(replace(text, edit, range, &[]));
    }
    let new = match key {
        0x25 if !shift && !selected.is_empty() => selected.start,
        0x27 if !shift && !selected.is_empty() => selected.end,
        0x25 => previous_offset(text, edit.caret),
        0x27 => next_offset(text, edit.caret),
        0x24 if control => 0,
        0x23 if control => text.len(),
        0x23..=0x24 | 0x26 | 0x28 | 0x21..=0x22 => {
            let rows = display_rows(text, style, edit.columns.max(1));
            let index = row_index(&rows, edit.caret);
            let row = &rows[index];
            let column = column_at(text, row.start, edit.caret.min(row.end));
            let target = match key {
                0x24 => return Some(move_caret(edit, row.start, shift)),
                0x23 => return Some(move_caret(edit, row.end, shift)),
                0x26 => index.saturating_sub(1),
                0x28 => index + 1,
                0x21 => index.saturating_sub(edit.rows.max(1)),
                _ => index + edit.rows.max(1),
            };
            offset_at(text, &rows[target.min(rows.len() - 1)], column)
        }
        _ => return None,
    };
    Some(move_caret(edit, new, shift))
}

fn move_caret(edit: &mut Edit, position: usize, shift: bool) -> bool {
    edit.caret = position;
    if !shift {
        edit.anchor = position;
    }
    false
}

pub(super) fn message(hwnd: usize, message: u32, wp: usize, lp: isize) -> Option<isize> {
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows.iter_mut().find(|window| window.hwnd == hwnd)?;
    if message == 0x30
        && window.parent.is_some()
        && (window.edit.is_some()
            || window.class == super::STATIC_CLASS
            || window.class == super::BUTTON_CLASS)
    {
        window.ui.font = wp;
        if lp != 0 {
            linux_ui::invalidate(&mut windows, hwnd);
        }
        return Some(0);
    }
    let style = window.style;
    let edit = window.edit.as_mut()?;
    let text = &mut window.text;
    let changed = match message {
        0x00b0 => {
            // EM_GETSEL
            let range = selection(edit);
            unsafe {
                if wp != 0 {
                    (wp as *mut u32).write_unaligned(range.start as u32);
                }
                if lp != 0 {
                    (lp as *mut u32).write_unaligned(range.end as u32);
                }
            }
            return Some(if range.end > u16::MAX as usize {
                -1
            } else {
                ((range.end << 16) | range.start) as isize
            });
        }
        0x00b1 => {
            // EM_SETSEL
            edit.anchor = if wp as i32 == -1 {
                edit.caret
            } else {
                wp.min(text.len())
            };
            edit.caret = if wp as i32 == -1 {
                edit.caret
            } else if lp as i32 == -1 {
                text.len()
            } else {
                (lp as usize).min(text.len())
            };
            false
        }
        0x00bb | 0x00c9 => {
            // EM_LINEINDEX / EM_LINEFROMCHAR
            let rows = display_rows(text, style, edit.columns.max(1));
            let index = if wp as i32 == -1 {
                row_index(&rows, edit.caret)
            } else {
                wp
            };
            return Some(if message == 0x00bb {
                rows.get(index).map_or(-1, |row| row.start as isize)
            } else {
                row_index(&rows, if wp as i32 == -1 { edit.caret } else { wp }) as isize
            });
        }
        0x0100 => keydown(text, edit, style, wp, lp as usize)?,
        WM_CHAR => {
            let unit = wp as u16;
            if style & ES_READONLY != 0 || unit < 32 && !matches!(unit, 9 | 13) {
                return Some(0);
            }
            let units = [unit];
            let data: &[u16] = if unit == 13 { &[13, 10] } else { &units };
            replace(text, edit, selection(edit), data)
        }
        0x00c7 | 0x0300..=0x0304 => edit_command(text, edit, style, message),
        _ => return None,
    };
    edit.reveal = true;
    notify(window, changed);
    linux_ui::invalidate(&mut windows, hwnd);
    Some(if matches!(message, 0x00c7 | 0x0304) {
        isize::from(changed)
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_preserves_utf16_offsets_and_breaks_at_spaces() {
        let text: Vec<_> = "ab cd\r\n😀x".encode_utf16().collect();
        assert_eq!(display_rows(&text, 0, 4), [0..3, 3..5, 7..10]);
        assert_eq!(display_rows(&text, WS_HSCROLL, 4), [0..5, 7..10]);
        assert_eq!(next_offset(&text, 5), 7);
        assert_eq!(previous_offset(&text, 9), 7);
    }
}
