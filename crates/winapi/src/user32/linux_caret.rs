//! Per-thread caret state and painting for guest window procedures.

use super::{linux_ui, WINDOWS};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{cell::RefCell, rc::Rc, time::Instant};

use super::linux_toolbar_bitmap::Image;

#[derive(Clone)]
struct Caret {
    window: usize,
    size: (i32, i32),
    position: (i32, i32),
    shown: i32,
    since: Instant,
    lit: bool,
    bitmap: Option<Rc<Image>>,
    gray: bool,
}

thread_local! {
    static CARET: RefCell<Option<Caret>> = const { RefCell::new(None) };
}

fn current() -> Option<Caret> {
    CARET.with(|state| state.borrow().clone())
}

pub(super) fn thread_info() -> (usize, [i32; 4], bool) {
    current().map_or((0, [0; 4], false), |caret| {
        let (x, y) = caret.position;
        (caret.window, [x, y, x.saturating_add(caret.size.0), y.saturating_add(caret.size.1)], caret.lit)
    })
}

static BLINK_TIME: AtomicU32 = AtomicU32::new(530);

pub extern "win64" fn GetCaretBlinkTime() -> u32 {
    BLINK_TIME.load(Ordering::Relaxed)
}

pub extern "win64" fn SetCaretBlinkTime(milliseconds: u32) -> i32 {
    BLINK_TIME.store(milliseconds, Ordering::Relaxed);
    tick();
    super::linux_message_wait::notify();
    1
}

fn invalidate(window: usize) {
    linux_ui::invalidate(&mut WINDOWS.lock().unwrap(), window);
}

pub extern "win64" fn CreateCaret(window: usize, bitmap: usize, width: i32, height: i32) -> i32 {
    if super::IsWindow(window) == 0 || (bitmap <= 1 && (width < 0 || height < 0)) {
        return 0;
    }
    let gray = bitmap == 1;
    let image = if bitmap > 1 {
        let Some(image) = super::linux_gdi::bitmap_image(bitmap) else { return 0 };
        Some(Rc::new(image))
    } else {
        None
    };
    let size = image.as_ref().map_or((width.max(1), height.max(1)), |image| {
        (image.width as i32, image.height as i32)
    });
    DestroyCaret();
    CARET.replace(Some(Caret {
        window,
        size,
        position: (0, 0),
        shown: 0,
        since: Instant::now(),
        lit: false,
        bitmap: image,
        gray,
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
    let Some(mut caret) = current()
        .filter(|caret| window == 0 || caret.window == window)
    else {
        return 0;
    };
    apply(&mut caret);
    caret.since = Instant::now();
    caret.lit = caret.shown > 0;
    let window = caret.window;
    CARET.replace(Some(caret));
    invalidate(window);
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

pub unsafe extern "win64" fn GetCaretPos(point: *mut [i32; 2]) -> i32 {
    if point.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let Some(caret) = current() else {
        mead_rt::set_guest_last_error(5);
        return 0;
    };
    unsafe { point.write_unaligned([caret.position.0, caret.position.1]) };
    1
}

#[cfg(test)]
#[test]
fn caret_position_is_available_while_hidden() {
    CARET.replace(Some(Caret {
        window: 0,
        size: (1, 1),
        position: (-3, 42),
        bitmap: None,
        gray: false,
        shown: 0,
        since: Instant::now(),
        lit: false,
    }));
    let mut point = [0; 2];
    let result = unsafe { GetCaretPos(&mut point) };
    CARET.replace(None);
    assert_eq!(result, 1);
    assert_eq!(point, [-3, 42]);
    assert_eq!(unsafe { GetCaretPos(&mut point) }, 0);
    assert_eq!(point, [-3, 42]);
}

pub(super) fn forget(window: usize) {
    if current().is_some_and(|caret| caret.window == window) {
        CARET.replace(None);
    }
}

pub(super) fn next_blink_delay_ms() -> Option<u64> {
    let interval = GetCaretBlinkTime();
    if matches!(interval, 0 | u32::MAX) {
        return None;
    }
    CARET.with(|state| {
        let state = state.borrow();
        let caret = state.as_ref().filter(|caret| caret.shown > 0)?;
        let interval = u128::from(interval) * 1_000_000;
        let elapsed = caret.since.elapsed().as_nanos();
        let lit = (elapsed / interval).is_multiple_of(2);
        Some(if lit != caret.lit {
            0
        } else {
            ((interval - elapsed % interval).div_ceil(1_000_000)) as u64
        })
    })
}

pub(super) fn tick() {
    let Some(mut caret) = current() else {
        return;
    };
    let interval = GetCaretBlinkTime();
    let lit = caret.shown > 0 && (matches!(interval, 0 | u32::MAX)
        || (caret.since.elapsed().as_millis() / u128::from(interval)).is_multiple_of(2));
    if lit != caret.lit {
        caret.lit = lit;
        let window = caret.window;
        CARET.replace(Some(caret));
        invalidate(window);
    }
}

pub(super) struct CaretOverlay {
    bounds: [i32; 4],
    origin: [i32; 2],
    bitmap: Option<Rc<Image>>,
    gray: bool,
}

impl CaretOverlay {
    pub(super) fn draw(self, pixels: &mut [u32], width: u32, height: u32) {
        let [left, top, right, bottom] = self.bounds;
        for y in top.max(0)..bottom.min(height as i32) {
            for x in left.max(0)..right.min(width as i32) {
                let column = x.abs_diff(self.origin[0]) as usize;
                let row = y.abs_diff(self.origin[1]) as usize;
                let mask = match &self.bitmap {
                    Some(image) => image.pixels[row * image.width + column] & 0x00ff_ffff,
                    None if self.gray && (column ^ row) & 1 != 0 => 0,
                    None => 0x00ff_ffff,
                };
                pixels[y as usize * width as usize + x as usize] ^= mask;
            }
        }
    }
}

#[cfg(test)]
#[test]
fn bitmap_caret_xors_only_visible_pixels_with_the_corresponding_mask() {
    let bitmap = Rc::new(Image {
        width: 3,
        height: 1,
        pixels: vec![0x00ff_ffff, 0x0000_ff00, 0],
    });
    let caret = CaretOverlay {
        bounds: [0, 0, 2, 1],
        origin: [-1, 0],
        bitmap: Some(bitmap),
        gray: false,
    };
    let mut pixels = [0xff11_2233; 3];
    caret.draw(&mut pixels, 3, 1);
    assert_eq!(pixels, [0xff11_dd33, 0xff11_2233, 0xff11_2233]);
}

pub(super) fn overlay(windows: &[super::Window], root: usize) -> Option<CaretOverlay> {
    let caret = current()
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
    Some(CaretOverlay {
        bounds: [
            x.max(left),
            y.max(top),
            x.saturating_add(caret.size.0).min(right),
            y.saturating_add(caret.size.1).min(bottom),
        ],
        origin: [x, y],
        bitmap: caret.bitmap,
        gray: caret.gray,
    })
}
