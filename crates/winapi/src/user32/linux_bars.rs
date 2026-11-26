//! Toolbar, path display, and status bar controls.

use super::linux_toolbar_bitmap::{self, Image};
use super::{linux_ui, post_queued, Window, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::cmp::Ordering::{Equal, Less};

pub(super) const STATUS: u32 = 0x8090;
pub(super) const TOOLBAR: u32 = 0x8097;
pub(super) const COMBO: u32 = 0x8098;
pub(super) const REBAR: u32 = 0x8099;

#[derive(Default)]
pub(super) struct Bar {
    buttons: Vec<Button>,
    images: Vec<Image>,
    bitmap_size: Option<(i32, i32)>,
    button_size: Option<(i32, i32)>,
    extended_style: isize,
    parts: Vec<i32>,
    labels: Vec<String>,
    path: String,
    bands: Vec<(usize, i32)>,
    needs_labels: bool,
}

struct Button {
    command: i32,
    text: String,
    state: u8,
    style: u8,
    image: i32,
}

impl Button {
    fn separator(&self) -> bool {
        self.style & 1 != 0
    }

    fn enabled(&self) -> bool {
        self.state & 4 != 0
    }
}

pub(super) fn height(class: u32) -> Option<i32> {
    match class {
        STATUS => Some(23),
        TOOLBAR => Some(32),
        COMBO => Some(24),
        REBAR => Some(30),
        _ => None,
    }
}

fn wide(pointer: usize) -> String {
    if pointer <= 0xffff || pointer == usize::MAX {
        String::new()
    } else {
        unsafe { mead_rt::wide_to_string(pointer as *const u16) }.unwrap_or_default()
    }
}

fn insert_buttons(bar: &mut Bar, count: usize, pointer: isize) {
    if pointer == 0 || count > 1024 {
        return;
    }
    bar.needs_labels = true;
    for index in 0..count {
        let button = unsafe { (pointer as *const u8).add(index * 32) };
        unsafe {
            bar.buttons.push(Button {
                image: button.cast::<i32>().read_unaligned(),
                command: button.add(4).cast::<i32>().read_unaligned(),
                state: button.add(8).read(),
                style: button.add(9).read(),
                text: wide(button.add(24).cast::<usize>().read_unaligned()),
            });
        }
    }
}

fn dimensions(value: isize) -> (i32, i32) {
    ((value & 0xffff) as i32, ((value >> 16) & 0xffff) as i32)
}

fn add_bitmap(bar: &mut Bar, count: usize, pointer: isize) -> isize {
    if pointer == 0 || !(1..=1024).contains(&count) {
        return -1;
    }
    let args = unsafe { (pointer as *const [usize; 2]).read_unaligned() };
    let image = if args[0] == 0 {
        super::linux_gdi::bitmap_image(args[1])
    } else if args[1] <= 0xffff {
        unsafe { linux_toolbar_bitmap::resource(args[0], args[1] as *const u16) }
    } else {
        None
    };
    let Some(images) = image.and_then(|image| image.tiles(count)) else {
        return -1;
    };
    let index = bar.images.len();
    bar.images.extend(images);
    index as isize
}

pub(super) fn message(hwnd: usize, msg: u32, wp: usize, lp: isize) -> Option<isize> {
    let mut windows = WINDOWS.lock().unwrap();
    let index = windows.iter().position(|window| window.hwnd == hwnd)?;
    let parent = windows[index].parent;
    let parent_size = parent
        .and_then(|hwnd| windows.iter().find(|window| window.hwnd == hwnd))
        .map(super::linux_gdi::client_rect);
    let window = &mut windows[index];
    let bar = window.bar.as_mut()?;
    let result = match (window.class, msg) {
        (TOOLBAR, 0x414 | 0x444) => {
            insert_buttons(bar, wp, lp);
            1
        }
        (TOOLBAR, 0x413) => add_bitmap(bar, wp, lp),
        (TOOLBAR, 0x41e) => 1,
        (TOOLBAR, 0x41f) => {
            bar.button_size = Some(dimensions(lp));
            1
        }
        (TOOLBAR, 0x420) => {
            let (width, height) = dimensions(lp);
            bar.bitmap_size = Some((
                if width == 0 { 16 } else { width },
                if height == 0 { 16 } else { height },
            ));
            1
        }
        (TOOLBAR, 0x43a) => {
            let (width, height) = button_size(bar);
            (width | height << 16) as isize
        }
        (TOOLBAR, 0x454) => std::mem::replace(&mut bar.extended_style, lp),
        (TOOLBAR, 0x455) => bar.extended_style,
        (TOOLBAR, 0x456) => 7 | 6 << 16,
        (TOOLBAR, 0x435) => 0,
        (TOOLBAR, 0x41d | 0x433) if lp != 0 => {
            let index = if msg == 0x433 {
                bar.buttons
                    .iter()
                    .position(|button| button.command == wp as i32)
            } else {
                Some(wp)
            };
            if let Some((_, left, right, _)) =
                button_positions(bar).find(|&(i, ..)| Some(i) == index)
            {
                let (_, height) = button_size(bar);
                unsafe { (lp as *mut [i32; 4]).write_unaligned([left, 0, right, height]) };
                1
            } else {
                0
            }
        }
        (TOOLBAR, 0x421) => {
            if let Some([_, _, width, _]) = parent_size {
                window.bounds[2] = window.bounds[0].saturating_add(width);
            }
            0
        }
        (TOOLBAR, 0x418) => bar.buttons.len() as isize,
        (TOOLBAR, 0x401..=0x405) => {
            if let Some(button) = bar
                .buttons
                .iter_mut()
                .find(|button| button.command == wp as i32)
            {
                let bit = [4, 1, 2, 8, 16][(msg - 0x401) as usize];
                button.state = if lp & 0xffff != 0 {
                    button.state | bit
                } else {
                    button.state & !bit
                };
                1
            } else {
                0
            }
        }
        (TOOLBAR, 0x453) if lp != 0 => {
            unsafe {
                let width = button_positions(bar)
                    .last()
                    .map_or(0, |(_, _, right, _)| right);
                (lp as *mut [i32; 2]).write_unaligned([width, button_size(bar).1]);
            }
            1
        }
        (REBAR, 0x40a) if lp != 0 => {
            let band = lp as *const u8;
            let child = unsafe { band.add(40).cast::<usize>().read_unaligned() };
            let width = unsafe { band.add(48).cast::<i32>().read_unaligned() }.max(0);
            let index = wp.min(bar.bands.len());
            bar.bands.insert(index, (child, width));
            1
        }
        (STATUS, 0x404) if lp != 0 && wp <= 256 => {
            bar.parts = unsafe { std::slice::from_raw_parts(lp as *const i32, wp) }.to_vec();
            bar.labels.resize(wp, String::new());
            1
        }
        (STATUS, 0x40b) => {
            if let Some(label) = bar.labels.get_mut(wp & 0xff) {
                *label = wide(lp as usize);
            }
            1
        }
        (COMBO, 0x40b | 0x40c) if lp != 0 => {
            let item = lp as *const u8;
            let mask = unsafe { item.cast::<u32>().read_unaligned() };
            if mask & 1 != 0 {
                bar.path = wide(unsafe { item.add(16).cast::<usize>().read_unaligned() });
            }
            if msg == 0x40c {
                1
            } else {
                0
            }
        }
        (COMBO, 0x2005 | 0x402 | 0x407 | 0x40e | 0x14e) => 1,
        _ => return None,
    };
    linux_ui::invalidate(&mut windows, hwnd);
    Some(result)
}

/// Use guest tooltip text for toolbar buttons whose image cannot be displayed.
pub(super) fn refresh_labels() {
    #[repr(C)]
    struct Tooltip {
        hwnd: usize,
        id: usize,
        code: i32,
        text: *const u16,
        buffer: [u16; 80],
        instance: usize,
        flags: u32,
        param: isize,
    }

    let pending: Vec<_> = {
        let mut windows = WINDOWS.lock().unwrap();
        windows
            .iter_mut()
            .filter_map(|window| {
                let bar = window.bar.as_mut()?;
                let parent = window.parent?;
                (window.class == TOOLBAR && std::mem::take(&mut bar.needs_labels)).then(|| {
                    let commands = bar
                        .buttons
                        .iter()
                        .filter(|button| {
                            !button.separator() && button.text.is_empty() && !has_image(bar, button)
                        })
                        .map(|button| button.command)
                        .collect::<Vec<_>>();
                    (window.hwnd, parent, commands)
                })
            })
            .collect()
    };
    for (hwnd, parent, commands) in pending {
        for command in commands {
            let mut info = Tooltip {
                hwnd,
                id: command as usize,
                code: -530, // TTN_GETDISPINFOW
                text: std::ptr::null(),
                buffer: [0; 80],
                instance: 0,
                flags: 0,
                param: 0,
            };
            info.text = info.buffer.as_ptr();
            super::dispatch_to_wndproc(
                parent,
                0x004e,
                command as usize,
                &mut info as *mut Tooltip as isize,
            );
            let label = if info.text == info.buffer.as_ptr() {
                let len = info
                    .buffer
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(info.buffer.len());
                String::from_utf16_lossy(&info.buffer[..len])
            } else {
                wide(info.text as usize)
            };
            if label.is_empty() {
                continue;
            }
            let mut windows = WINDOWS.lock().unwrap();
            if let Some(button) = windows
                .iter_mut()
                .find(|window| window.hwnd == hwnd)
                .and_then(|window| window.bar.as_mut())
                .and_then(|bar| {
                    bar.buttons
                        .iter_mut()
                        .find(|button| button.command == command)
                })
            {
                button.text = label;
                linux_ui::invalidate(&mut windows, hwnd);
            }
        }
    }
}

pub(super) fn layout_bands(windows: &mut [Window], hwnd: usize) {
    let Some(rebar) = windows
        .iter()
        .find(|window| window.hwnd == hwnd && window.class == REBAR)
    else {
        return;
    };
    let Some(bar) = &rebar.bar else {
        return;
    };
    let bands = bar.bands.clone();
    let width = rebar.bounds[2].saturating_sub(rebar.bounds[0]);
    let mut x = 0i32;
    for (index, (child, minimum)) in bands.iter().copied().enumerate() {
        let natural = if index + 1 == bands.len() {
            width.saturating_sub(x)
        } else {
            minimum.max(32)
        };
        if let Some(window) = windows.iter_mut().find(|window| window.hwnd == child) {
            let height = height(window.class).unwrap_or(24).min(30);
            // Rebar items participate in the band's layout even when originally created by the panel.
            window.parent = Some(hwnd);
            window.bounds = [x, 0, x.saturating_add(natural), height];
        }
        x = x.saturating_add(natural);
    }
}

impl Bar {
    pub(super) fn draw(&self, canvas: &Canvas<'_>, bounds: [i32; 4], window: &Window) {
        let [left, top, right, bottom] = bounds;
        if right <= left || bottom <= top {
            return;
        }
        match window.class {
            TOOLBAR => {
                canvas.fill(bounds, 0xefefef);
                let (_, height) = button_size(self);
                let top = top + ((bottom - top - height) / 2).max(0);
                let bottom = (top + height).min(bottom);
                for (_, start, end, button) in button_positions(self) {
                    let x = left + start;
                    if x >= right {
                        break;
                    }
                    let end = (left + end).min(right);
                    if button.separator() {
                        let line = x + (end - x) / 2;
                        canvas.fill([line, top + 4, line + 1, bottom - 4], 0xbcbcbc);
                        continue;
                    }
                    let image = usize::try_from(button.image)
                        .ok()
                        .and_then(|index| self.images.get(index));
                    let face = if button.state & 3 != 0 {
                        0xd4e3f5
                    } else if image.is_some() {
                        0xefefef
                    } else {
                        0xf8f8f8
                    };
                    if image.is_none() || button.state & 3 != 0 {
                        canvas.fill([x + 1, top + 1, end - 1, bottom - 1], 0xc3c3c3);
                        canvas.fill([x + 2, top + 2, end - 2, bottom - 2], face);
                    }
                    if let Some(image) = image {
                        image.draw(
                            canvas,
                            [x, top, end, bottom],
                            self.bitmap_size.unwrap_or((16, 16)),
                            face,
                            button.enabled(),
                        );
                    } else {
                        let label = if button.text.is_empty()
                            && button.command != 0
                            && self.buttons.len() == 1
                        {
                            "↑"
                        } else {
                            &button.text
                        };
                        canvas.text(
                            [x + 3, top, end - 3, bottom],
                            label,
                            Equal,
                            if button.enabled() { 0x111111 } else { 0x767676 },
                        );
                    }
                }
            }
            STATUS => {
                canvas.fill(bounds, 0xececec);
                let mut x = left;
                for (&edge, label) in self.parts.iter().zip(&self.labels) {
                    let end = if edge < 0 {
                        right
                    } else {
                        (left + edge).min(right)
                    };
                    if end <= x {
                        continue;
                    }
                    canvas.text([x + 5, top, end - 3, bottom], label, Less, 0x111111);
                    canvas.fill([end - 1, top + 2, end, bottom - 2], 0xbababa);
                    x = end;
                }
            }
            COMBO => {
                canvas.fill(bounds, 0xa0a0a0);
                canvas.fill([left + 1, top + 1, right - 1, bottom - 1], 0xffffff);
                let title = String::from_utf16_lossy(&window.text);
                let text = if title.is_empty() { &self.path } else { &title };
                canvas.text([left + 6, top, right - 2, bottom], text, Less, 0x151515);
            }
            _ => {}
        }
    }
}

fn has_image(bar: &Bar, button: &Button) -> bool {
    usize::try_from(button.image).is_ok_and(|index| index < bar.images.len())
}

fn button_size(bar: &Bar) -> (i32, i32) {
    let (image_width, image_height) = bar.bitmap_size.unwrap_or((16, 16));
    let (width, height) = bar.button_size.unwrap_or((0, 0));
    if !bar.images.is_empty() {
        (width.max(image_width + 7), height.max(image_height + 6))
    } else {
        let default = if bar.buttons.len() == 1 && bar.buttons[0].text.is_empty() {
            32
        } else {
            84
        };
        (
            if width == 0 { default } else { width },
            if height == 0 { 30 } else { height },
        )
    }
}

fn button_positions(bar: &Bar) -> impl Iterator<Item = (usize, i32, i32, &Button)> {
    let mut left = 0i32;
    let (width, _) = button_size(bar);
    bar.buttons
        .iter()
        .enumerate()
        .filter(|(_, button)| button.state & 8 == 0)
        .map(move |(index, button)| {
            let start = left;
            let extent = if button.separator() {
                if button.image > 0 {
                    button.image
                } else {
                    8
                }
            } else {
                width
            };
            left = left.saturating_add(extent);
            (index, start, left, button)
        })
}

thread_local! {
    static TOOLBAR_PRESS: std::cell::Cell<Option<(usize, usize, i32)>> =
        const { std::cell::Cell::new(None) };
}

pub(super) fn pointer(root: usize, x: i32, y: i32, down: bool) -> bool {
    let pressed = TOOLBAR_PRESS.take();
    if !down && pressed.is_none() {
        return false;
    }
    let windows = WINDOWS.lock().unwrap();
    for window in windows
        .iter()
        .rev()
        .filter(|window| window.class == TOOLBAR)
    {
        let Some([left, top, right, bottom]) = linux_ui::descendant_bounds(&windows, root, window)
        else {
            continue;
        };
        if x < left || x >= right || y < top || y >= bottom {
            continue;
        }
        let Some(bar) = &window.bar else { continue };
        let (_, height) = button_size(bar);
        let top = top + ((bottom - top - height) / 2).max(0);
        if y < top || y >= top + height {
            continue;
        }
        if let Some((_, _, _, button)) =
            button_positions(bar).find(|&(_, start, end, _)| (start..end).contains(&(x - left)))
        {
            let target = (root, window.hwnd, button.command);
            if down {
                TOOLBAR_PRESS.set(Some(target));
            } else if pressed == Some(target) && button.enabled() && !button.separator() {
                let parent = window.parent.unwrap_or(root);
                let recipient = windows
                    .iter()
                    .find(|candidate| candidate.hwnd == parent && candidate.class == REBAR)
                    .and_then(|bar| bar.parent)
                    .unwrap_or(parent);
                post_queued(recipient, 0x0111, button.command as usize, 0);
            }
            return true;
        }
    }
    pressed.is_some()
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateToolbarEx(
    parent: usize,
    style: u32,
    id: u32,
    _bitmap_count: i32,
    instance: usize,
    _bitmap: usize,
    buttons: *const u8,
    count: i32,
    _dx: i32,
    _dy: i32,
    _image_dx: i32,
    _image_dy: i32,
    _structure_size: u32,
) -> usize {
    let class: Vec<u16> = "ToolbarWindow32".encode_utf16().chain([0]).collect();
    let hwnd = unsafe {
        super::CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            style,
            0,
            0,
            0,
            0,
            parent,
            id as usize,
            instance,
            0,
        )
    };
    if hwnd != 0 && count > 0 {
        let _ = message(hwnd, 0x444, count as usize, buttons as isize);
    }
    hwnd
}
