//! Scroll bar range, page, and position state.

use super::{linux_ui, WINDOWS};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ScrollInfo {
    size: u32,
    mask: u32,
    min: i32,
    max: i32,
    page: u32,
    position: i32,
    track: i32,
}

pub unsafe extern "win64" fn SetScrollInfo(
    window: usize,
    bar: i32,
    info: *const u8,
    redraw: i32,
) -> i32 {
    if info.is_null() || !(0..=2).contains(&bar) {
        return 0;
    }
    let info = unsafe { info.cast::<ScrollInfo>().read_unaligned() };
    if info.size != 28 {
        return 0;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows
        .iter_mut()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        return 0;
    };
    let state = entry.ui.scroll.entry(bar).or_default();
    if info.mask & 1 != 0 {
        state.min = info.min;
        state.max = info.max.max(info.min);
    }
    if info.mask & 2 != 0 {
        state.page = info.page;
    }
    let range = i64::from(state.max) - i64::from(state.min);
    state.page = u64::from(state.page).min(range as u64 + 1) as u32;
    if info.mask & 4 != 0 {
        state.position = info.position;
    }
    let high = i64::from(state.max) - i64::from(state.page.saturating_sub(1));
    state.position = state.position.clamp(state.min, high as i32);
    state.track = state.position;
    let position = state.position;
    if redraw != 0 {
        linux_ui::invalidate(&mut windows, window);
    }
    position
}

pub unsafe extern "win64" fn GetScrollInfo(window: usize, bar: i32, output: *mut u8) -> i32 {
    if output.is_null() || !(0..=2).contains(&bar) {
        return 0;
    }
    let mut info = unsafe { output.cast::<ScrollInfo>().read_unaligned() };
    if info.size != 28 {
        return 0;
    }
    let windows = WINDOWS.lock().unwrap();
    let Some(state) = windows
        .iter()
        .find(|entry| entry.hwnd == window)
        .and_then(|entry| entry.ui.scroll.get(&bar))
    else {
        return 0;
    };
    if info.mask & 1 != 0 {
        info.min = state.min;
        info.max = state.max;
    }
    if info.mask & 2 != 0 {
        info.page = state.page;
    }
    if info.mask & 4 != 0 {
        info.position = state.position;
    }
    if info.mask & 16 != 0 {
        info.track = state.track;
    }
    unsafe { output.cast::<ScrollInfo>().write_unaligned(info) };
    1
}
