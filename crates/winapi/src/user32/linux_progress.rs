//! Software progress control for the standard COMCTL32 progress messages.

use super::{linux_ui, WINDOWS};
use mead_host::linux_canvas::Canvas;

const WM_USER: u32 = 0x0400;
const PBM_SETRANGE: u32 = WM_USER + 1;
const PBM_SETPOS: u32 = WM_USER + 2;
const PBM_DELTAPOS: u32 = WM_USER + 3;
const PBM_SETSTEP: u32 = WM_USER + 4;
const PBM_STEPIT: u32 = WM_USER + 5;
const PBM_SETRANGE32: u32 = WM_USER + 6;
const PBM_GETRANGE: u32 = WM_USER + 7;
const PBM_GETPOS: u32 = WM_USER + 8;
const PBS_VERTICAL: u32 = 4;

pub(super) struct Progress {
    low: i32,
    high: i32,
    position: i32,
    step: i32,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            low: 0,
            high: 100,
            position: 0,
            step: 10,
        }
    }
}

impl Progress {
    fn set_range(&mut self, low: i32, high: i32) -> u32 {
        let previous = u32::from(self.low as u16) | (u32::from(self.high as u16) << 16);
        if low <= high {
            self.low = low;
            self.high = high;
            self.set_position(self.position);
        }
        previous
    }

    fn set_position(&mut self, position: i32) -> i32 {
        std::mem::replace(&mut self.position, position.clamp(self.low, self.high))
    }

    fn fill_length(&self, length: i32) -> i32 {
        let range = i64::from(self.high) - i64::from(self.low);
        if range == 0 {
            return 0;
        }
        let position = i64::from(self.position) - i64::from(self.low);
        (i64::from(length) * position / range) as i32
    }

    pub(super) fn draw(&self, canvas: &Canvas<'_>, [l, t, r, b]: [i32; 4], style: u32) {
        if r.saturating_sub(l) < 3 || b.saturating_sub(t) < 3 {
            return;
        }
        canvas.fill([l, t, r, b], 0x858585);
        let [l, t, r, b] = [l + 1, t + 1, r - 1, b - 1];
        canvas.fill([l, t, r, b], 0xe8e8e8);
        let vertical = style & PBS_VERTICAL != 0;
        let filled = self.fill_length(if vertical { b - t } else { r - l });
        let bounds = if vertical {
            [l, b - filled, r, b]
        } else {
            [l, t, l + filled, b]
        };
        canvas.fill(bounds, 0x198744);
    }
}

pub(super) fn message(hwnd: usize, message: u32, wp: usize, lp: isize) -> Option<isize> {
    if !(PBM_SETRANGE..=PBM_GETPOS).contains(&message) {
        return None;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let progress = windows
        .iter_mut()
        .find(|window| window.hwnd == hwnd)?
        .progress
        .as_mut()?;
    let previous = (progress.low, progress.high, progress.position);
    let result = match message {
        PBM_SETRANGE => progress.set_range(lp as u16 as i32, (lp >> 16) as u16 as i32) as isize,
        PBM_SETRANGE32 => progress.set_range(wp as i32, lp as i32) as isize,
        PBM_SETPOS => progress.set_position(wp as i32) as isize,
        PBM_DELTAPOS => progress.set_position(progress.position.saturating_add(wp as i32)) as isize,
        PBM_SETSTEP => std::mem::replace(&mut progress.step, wp as i32) as isize,
        PBM_STEPIT => {
            let previous = progress.position;
            let next = i64::from(progress.position) + i64::from(progress.step);
            let range = i64::from(progress.high) - i64::from(progress.low);
            let next = if range > 0 && next > i64::from(progress.high) {
                i64::from(progress.low) + (next - i64::from(progress.low)) % range
            } else {
                next.clamp(i64::from(progress.low), i64::from(progress.high))
            };
            progress.position = next as i32;
            previous as isize
        }
        PBM_GETRANGE => {
            if lp != 0 {
                // PBRANGE stores two consecutive signed 32-bit values.
                unsafe { (lp as *mut [i32; 2]).write_unaligned([progress.low, progress.high]) };
            }
            if wp != 0 {
                progress.low as isize
            } else {
                progress.high as isize
            }
        }
        PBM_GETPOS => progress.position as isize,
        _ => return None,
    };
    if previous != (progress.low, progress.high, progress.position) {
        linux_ui::invalidate(&mut windows, hwnd);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::Progress;

    #[test]
    fn fill_tracks_a_signed_range_and_clamps_position() {
        let mut progress = Progress::default();
        assert_eq!(progress.set_range(-50, 50), 100 << 16);
        assert_eq!(progress.fill_length(200), 100);
        assert_eq!(progress.set_position(500), 0);
        assert_eq!(progress.fill_length(200), 200);
        assert_eq!(progress.set_position(-500), 50);
        assert_eq!(progress.fill_length(200), 0);
        progress.set_range(i32::MIN, i32::MAX);
        progress.set_position(0);
        assert_eq!(progress.fill_length(200), 100);
    }
}
