//! Native-style tree items and selection notifications for the X11 backend.

use super::{dispatch_to_wndproc, linux_ui, WINDOWS};
use mead_host::linux_canvas::Canvas;
use std::cmp::Ordering::Less;

pub(super) const CLASS: u32 = 0x8095;
const HEIGHT: i32 = 19;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Item {
    mask: u32,
    handle: usize,
    state: u32,
    state_mask: u32,
    text: usize,
    capacity: i32,
    image: i32,
    selected_image: i32,
    children: i32,
    param: isize,
}

struct Node {
    parent: usize,
    text: String,
    param: isize,
    wide: bool,
    expanded: bool,
}

#[derive(Default)]
pub(super) struct Tree {
    nodes: Vec<Node>,
    current: usize,
    top: usize,
}

impl Tree {
    fn rows(&self) -> Vec<(usize, usize)> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| {
                let mut parent = node.parent;
                let mut depth = 0;
                while parent != 0 {
                    let node = self.nodes.get(parent - 1)?;
                    if !node.expanded {
                        return None;
                    }
                    parent = node.parent;
                    depth += 1;
                }
                Some((i + 1, depth))
            })
            .collect()
    }

    pub(super) fn draw(&self, canvas: &Canvas<'_>, bounds: [i32; 4]) {
        let [l, t, r, b] = bounds;
        canvas.fill(bounds, 0xa0a0a0);
        canvas.fill([l + 1, t + 1, r - 1, b - 1], 0xffffff);
        for (i, (id, depth)) in self.rows().into_iter().skip(self.top).enumerate() {
            let y = t + 2 + i as i32 * HEIGHT;
            if y + HEIGHT > b {
                break;
            }
            let x = l + 6 + depth as i32 * 14;
            let node = &self.nodes[id - 1];
            if self.nodes.iter().any(|node| node.parent == id) {
                canvas.text(
                    [x, y, x + 14, y + HEIGHT],
                    if node.expanded { "−" } else { "+" },
                    Less,
                    0x303030,
                );
            }
            let active = self.current == id;
            if active {
                canvas.fill([x + 15, y, r - 2, y + HEIGHT], 0x2467a6);
            }
            canvas.text(
                [x + 18, y, r - 3, y + HEIGHT],
                &node.text,
                Less,
                if active { 0xffffff } else { 0x171717 },
            );
        }
    }
}

#[repr(C)]
struct Selection {
    hwnd: usize,
    id: usize,
    code: i32,
    action: u32,
    old: Item,
    new: Item,
    point: [i32; 2],
}

fn select(hwnd: usize, id: usize, action: u32) -> isize {
    let (parent, notice) = {
        let mut windows = WINDOWS.lock().unwrap();
        let Some(window) = windows
            .iter_mut()
            .find(|window| window.hwnd == hwnd && window.class == CLASS)
        else {
            return 0;
        };
        let tree = &mut window.ui.tree;
        if id > tree.nodes.len() {
            return 0;
        }
        let old = std::mem::replace(&mut tree.current, id);
        if old == id {
            return 1;
        }
        let item = |handle: usize| Item {
            mask: 0xc,
            handle,
            state: if handle == id { 2 } else { 0 },
            param: handle
                .checked_sub(1)
                .and_then(|i| tree.nodes.get(i))
                .map_or(0, |node| node.param),
            ..Item::default()
        };
        let wide = id
            .checked_sub(1)
            .and_then(|i| tree.nodes.get(i))
            .is_some_and(|node| node.wide);
        let notice = Selection {
            hwnd,
            id: window.control_id as usize,
            code: if wide { -451 } else { -402 },
            action,
            old: item(old),
            new: item(id),
            point: [0, 0],
        };
        let parent = window.parent.unwrap_or(0);
        linux_ui::invalidate(&mut windows, hwnd);
        (parent, notice)
    };
    dispatch_to_wndproc(
        parent,
        0x004e,
        notice.id,
        &notice as *const Selection as isize,
    );
    1
}

pub(super) fn message(hwnd: usize, msg: u32, wp: usize, lp: isize) -> Option<isize> {
    if !matches!(
        msg,
        0x1100 | 0x1132 | 0x1102 | 0x1105 | 0x110a | 0x110b | 0x110c | 0x113e
    ) {
        return None;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let window = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd && window.class == CLASS)?;
    let tree = &mut window.ui.tree;
    let result = match msg {
        0x110b if wp == 9 => {
            drop(windows);
            return Some(select(hwnd, lp as usize, 0));
        }
        0x1100 | 0x1132 if lp != 0 => {
            let raw = lp as *const usize;
            let parent = unsafe { raw.read_unaligned() };
            let parent = if parent <= tree.nodes.len() {
                parent
            } else {
                0
            };
            let item = unsafe { raw.add(2).cast::<Item>().read_unaligned() };
            let wide = msg == 0x1132;
            let text = if item.mask & 1 == 0 {
                String::new()
            } else if wide {
                unsafe { mead_rt::wide_to_string(item.text as *const u16) }.unwrap_or_default()
            } else {
                unsafe { crate::kernel32::ms_string(item.text as *const u8) }
            };
            tree.nodes.push(Node {
                parent,
                text,
                param: if item.mask & 4 != 0 { item.param } else { 0 },
                wide,
                expanded: item.mask & 8 != 0 && item.state & 0x20 != 0,
            });
            tree.nodes.len() as isize
        }
        0x1102 => {
            let Some(node) = tree.nodes.get_mut((lp as usize).wrapping_sub(1)) else {
                return Some(0);
            };
            node.expanded = match wp & 3 {
                1 => false,
                2 => true,
                3 => !node.expanded,
                _ => node.expanded,
            };
            1
        }
        0x1105 => tree.nodes.len() as isize,
        0x110a => match wp {
            0 => tree
                .nodes
                .iter()
                .position(|node| node.parent == 0)
                .map_or(0, |index| index as isize + 1),
            9 => tree.current as isize,
            3 => tree
                .nodes
                .get((lp as usize).wrapping_sub(1))
                .map_or(0, |node| node.parent as isize),
            4 => tree
                .nodes
                .iter()
                .position(|node| node.parent == lp as usize)
                .map_or(0, |index| index as isize + 1),
            _ => 0,
        },
        0x110c | 0x113e if lp != 0 => {
            let item = unsafe { &mut *(lp as *mut Item) };
            let Some(node) = tree.nodes.get(item.handle.wrapping_sub(1)) else {
                return Some(0);
            };
            if item.mask & 4 != 0 {
                item.param = node.param;
            }
            if item.mask & 8 != 0 {
                item.state = (if node.expanded { 0x20 } else { 0 }
                    | if item.handle == tree.current { 2 } else { 0 })
                    & item.state_mask;
            }
            1
        }
        _ => 0,
    };
    linux_ui::invalidate(&mut windows, hwnd);
    Some(result)
}

pub(super) fn pointer(root: usize, x: i32, y: i32, scroll: Option<bool>) -> bool {
    let (hwnd, selected) = {
        let mut windows = WINDOWS.lock().unwrap();
        let Some(window) = windows.iter_mut().find(|window| {
            window.parent == Some(root)
                && window.class == CLASS
                && window.style & 0x1800_0000 == 0x1000_0000
                && x >= window.bounds[0]
                && x < window.bounds[2]
                && y >= window.bounds[1]
                && y < window.bounds[3]
        }) else {
            return false;
        };
        let tree = &mut window.ui.tree;
        let hwnd = window.hwnd;
        let rows = tree.rows();
        if let Some(up) = scroll {
            tree.top = if up {
                tree.top.saturating_sub(3)
            } else {
                (tree.top + 3).min(rows.len().saturating_sub(1))
            };
            linux_ui::invalidate(&mut windows, hwnd);
            return true;
        }
        let Some(&(id, depth)) =
            rows.get(tree.top + ((y - window.bounds[1]).saturating_sub(2) / HEIGHT) as usize)
        else {
            return true;
        };
        if x < window.bounds[0] + 21 + depth as i32 * 14
            && tree.nodes.iter().any(|node| node.parent == id)
        {
            tree.nodes[id - 1].expanded ^= true;
            linux_ui::invalidate(&mut windows, hwnd);
            return true;
        }
        (hwnd, id)
    };
    select(hwnd, selected, 1);
    true
}
