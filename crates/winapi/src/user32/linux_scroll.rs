//! Scroll bar range, page, and position state.

use super::{WINDOWS, linux_ui};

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
    update_scroll(window, bar, info, redraw).map_or(0, |(_, position)| position)
}

fn update_scroll(window: usize, bar: i32, info: ScrollInfo, redraw: i32) -> Option<(i32, i32)> {
    if !(0..=2).contains(&bar) {
        return None;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows
        .iter_mut()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        return None;
    };
    let state = entry
        .ui
        .scroll
        .entry(bar)
        .or_insert_with(|| default_scroll(bar));
    let previous = state.position;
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
    Some((previous, position))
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

fn flat_property_index(property: u32) -> Option<usize> {
    (property.is_power_of_two() && property <= 0x800).then(|| property.trailing_zeros() as usize)
}

pub extern "win64" fn InitializeFlatSB(window: usize) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows
        .iter_mut()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        return 0;
    };
    let style = entry.style as i32;
    entry.ui.flat_scroll.get_or_insert_with(|| {
        let mut values = [0; 12];
        for (slot, metric) in values.iter_mut().zip([20, 21, 3, 2, 10, 9]) {
            *slot = super::GetSystemMetrics(metric);
        }
        let color = super::GetSysColor(0) as i32;
        values[6] = color;
        values[7] = color;
        values[10] = style;
        values
    });
    1
}

pub extern "win64" fn UninitializeFlatSB(window: usize) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let removed = windows
        .iter_mut()
        .find(|entry| entry.hwnd == window && !entry.destroying)
        .and_then(|entry| entry.ui.flat_scroll.take())
        .is_some();
    if removed {
        linux_ui::invalidate(&mut windows, window);
    }
    i32::from(!removed)
}

pub unsafe extern "win64" fn FlatSB_GetScrollProp(
    window: usize,
    property: u32,
    out: *mut i32,
) -> i32 {
    let Some(index) = flat_property_index(property) else {
        return 0;
    };
    if out.is_null() {
        return 0;
    }
    let windows = WINDOWS.lock().unwrap();
    let Some(values) = windows
        .iter()
        .find(|entry| entry.hwnd == window && !entry.destroying)
        .and_then(|entry| entry.ui.flat_scroll.as_ref())
    else {
        return 0;
    };
    unsafe { out.write_unaligned(values[index]) };
    1
}

pub extern "win64" fn FlatSB_SetScrollProp(
    window: usize,
    property: u32,
    value: i32,
    redraw: i32,
) -> i32 {
    let Some(index) = flat_property_index(property) else {
        return 0;
    };
    let mut windows = WINDOWS.lock().unwrap();
    let Some(values) = windows
        .iter_mut()
        .find(|entry| entry.hwnd == window && !entry.destroying)
        .and_then(|entry| entry.ui.flat_scroll.as_mut())
    else {
        return 0;
    };
    values[index] = value;
    if redraw != 0 {
        linux_ui::invalidate(&mut windows, window);
    }
    1
}

pub extern "win64" fn GetScrollPos(window: usize, bar: i32) -> i32 {
    if !(0..=2).contains(&bar) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows
        .iter()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        mead_rt::set_guest_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
        return 0;
    };
    entry.ui.scroll.get(&bar).map_or(0, |state| state.position)
}

pub(super) fn set_scroll_position(window: usize, bar: i32, position: i32, redraw: i32) -> i32 {
    let info = ScrollInfo {
        mask: 4,
        position,
        ..ScrollInfo::default()
    };
    update_scroll(window, bar, info, redraw).map_or(0, |(previous, _)| previous)
}

fn default_scroll(bar: i32) -> ScrollInfo {
    ScrollInfo {
        max: if bar == 2 { 0 } else { 100 },
        ..ScrollInfo::default()
    }
}

pub unsafe extern "win64" fn GetScrollRange(
    window: usize,
    bar: i32,
    min: *mut i32,
    max: *mut i32,
) -> i32 {
    if min.is_null() || max.is_null() || !(0..=2).contains(&bar) {
        return 0;
    }
    let windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows
        .iter()
        .find(|entry| entry.hwnd == window && !entry.destroying)
    else {
        return 0;
    };
    let state = entry
        .ui
        .scroll
        .get(&bar)
        .copied()
        .unwrap_or_else(|| default_scroll(bar));
    unsafe {
        min.write_unaligned(state.min);
        max.write_unaligned(state.max);
    }
    1
}

pub extern "win64" fn SetScrollRange(
    window: usize,
    bar: i32,
    min: i32,
    max: i32,
    redraw: i32,
) -> i32 {
    if max < min || i64::from(max) - i64::from(min) > i64::from(i32::MAX) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let info = ScrollInfo {
        mask: 1,
        min,
        max,
        ..ScrollInfo::default()
    };
    i32::from(update_scroll(window, bar, info, redraw).is_some())
}

#[test]
fn flat_scrollbar_lifecycle_preserves_standard_scroll_range() {
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let hwnd = unsafe {
        super::CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            50,
            50,
            0,
            0,
            0,
            0,
        )
    };
    assert_ne!(hwnd, 0);
    let mut value = -1;
    assert_eq!(GetScrollPos(hwnd, 1), 0);
    assert_eq!(UninitializeFlatSB(hwnd), 1);
    assert_eq!(InitializeFlatSB(hwnd), 1);
    assert_eq!(FlatSB_SetScrollProp(hwnd, 8, 24, 0), 1);
    assert_eq!(InitializeFlatSB(hwnd), 1);
    assert_eq!(unsafe { FlatSB_GetScrollProp(hwnd, 8, &mut value) }, 1);
    assert_eq!(value, 24);
    let info = ScrollInfo {
        size: 28,
        mask: 5,
        max: 100,
        position: 10,
        ..ScrollInfo::default()
    };
    assert_eq!(
        unsafe { SetScrollInfo(hwnd, 1, std::ptr::from_ref(&info).cast(), 0) },
        10
    );
    assert_eq!(super::SetScrollPos(hwnd, 1, 30, 0), 10);
    assert_eq!(UninitializeFlatSB(hwnd), 0);
    assert_eq!(GetScrollPos(hwnd, 1), 30);
    assert_eq!(SetScrollRange(hwnd, 1, -10, 20, 0), 1);
    assert_eq!(GetScrollPos(hwnd, 1), 20);
    assert_eq!(SetScrollRange(hwnd, 1, i32::MIN, i32::MAX, 0), 0);
    let (mut min, mut max) = (0, 0);
    assert_eq!(unsafe { GetScrollRange(hwnd, 1, &mut min, &mut max) }, 1);
    assert_eq!((min, max), (-10, 20));
    assert_eq!(unsafe { FlatSB_GetScrollProp(hwnd, 8, &mut value) }, 0);
    assert_eq!(super::DestroyWindow(hwnd), 1);
    assert_eq!(GetScrollPos(hwnd, 1), 0);
    assert_eq!(mead_rt::guest_last_error(), 1400);
}
