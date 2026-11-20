//! Per-thread caret state and painting for guest window procedures.

use super::{linux_ui, WINDOWS};
use std::{cell::Cell, time::Instant};

#[derive(Clone, Copy)]
struct Caret {
    window: usize,
    size: (i32, i32),
    position: (i32, i32),
    shown: i32,
    since: Instant,
    lit: bool,
}

thread_local! {
    static CARET: Cell<Option<Caret>> = const { Cell::new(None) };
}

pub extern "win64" fn GetCaretBlinkTime() -> u32 {
    530
}

fn invalidate(window: usize) {
    linux_ui::invalidate(&mut WINDOWS.lock().unwrap(), window);
}

pub extern "win64" fn CreateCaret(window: usize, bitmap: usize, width: i32, height: i32) -> i32 {
    if super::IsWindow(window) == 0 || bitmap > 1 || width < 0 || height < 0 {
        return 0;
    }
    DestroyCaret();
    CARET.set(Some(Caret {
        window,
        size: (width.max(1), height.max(1)),
        position: (0, 0),
        shown: 0,
        since: Instant::now(),
        lit: false,
    }));
    1
}

pub extern "win64" fn DestroyCaret() -> i32 {
    if let Some(caret) = CARET.take() {
        invalidate(caret.window);
        1
    } else {
        0
    }
}

fn update(window: usize, apply: impl FnOnce(&mut Caret)) -> i32 {
    let Some(mut caret) = CARET
        .get()
        .filter(|caret| window == 0 || caret.window == window)
    else {
        return 0;
    };
    apply(&mut caret);
    caret.since = Instant::now();
    caret.lit = caret.shown > 0;
    CARET.set(Some(caret));
    invalidate(caret.window);
    1
}

pub extern "win64" fn ShowCaret(window: usize) -> i32 {
    update(window, |caret| caret.shown = caret.shown.saturating_add(1))
}

pub extern "win64" fn HideCaret(window: usize) -> i32 {
    update(window, |caret| caret.shown = caret.shown.saturating_sub(1))
}

pub extern "win64" fn SetCaretPos(x: i32, y: i32) -> i32 {
    update(0, |caret| caret.position = (x, y))
}

pub(super) fn forget(window: usize) {
    if CARET.get().is_some_and(|caret| caret.window == window) {
        CARET.set(None);
    }
}

pub(super) fn tick() {
    let Some(mut caret) = CARET.get() else {
        return;
    };
    let lit = caret.shown > 0
        && (caret.since.elapsed().as_millis() / u128::from(GetCaretBlinkTime())).is_multiple_of(2);
    if lit != caret.lit {
        caret.lit = lit;
        CARET.set(Some(caret));
        invalidate(caret.window);
    }
}

pub(super) fn bounds(windows: &[super::Window], root: usize) -> Option<[i32; 4]> {
    let caret = CARET
        .get()
        .filter(|caret| caret.lit && super::linux_edit::focus() == caret.window)?;
    let window = windows
        .iter()
        .find(|window| window.hwnd == caret.window && !window.destroying)?;
    let [left, top, right, bottom] = if root == caret.window {
        super::linux_gdi::client_rect(window)
    } else {
        linux_ui::descendant_bounds(windows, root, window)?
    };
    let x = left.saturating_add(caret.position.0);
    let y = top.saturating_add(caret.position.1);
    Some([
        x.max(left),
        y.max(top),
        x.saturating_add(caret.size.0).min(right),
        y.saturating_add(caret.size.1).min(bottom),
    ])
}
