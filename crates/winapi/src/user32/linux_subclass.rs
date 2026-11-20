//! Win32 common-control subclass chains for guest windows.

use super::{dispatch_window_message, WINDOWS};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Copy)]
struct Subclass {
    callback: usize,
    id: usize,
    data: usize,
}

static CHAINS: LazyLock<Mutex<HashMap<usize, Vec<Subclass>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
thread_local! {
    static ACTIVE: RefCell<Vec<(usize, Vec<Subclass>, usize)>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn set(hwnd: usize, callback: usize, id: usize, data: usize) -> i32 {
    if callback == 0
        || !WINDOWS
            .lock()
            .unwrap()
            .iter()
            .any(|window| window.hwnd == hwnd && !window.destroying)
    {
        return 0;
    }
    let mut chains = CHAINS.lock().unwrap();
    let chain = chains.entry(hwnd).or_default();
    if let Some(existing) = chain
        .iter_mut()
        .find(|entry| entry.callback == callback && entry.id == id)
    {
        existing.data = data;
    } else {
        chain.push(Subclass { callback, id, data });
    }
    1
}

pub(crate) unsafe extern "win64" fn GetWindowSubclass(
    hwnd: usize,
    callback: usize,
    id: usize,
    output: *mut usize,
) -> i32 {
    let chains = CHAINS.lock().unwrap();
    let Some(entry) = chains.get(&hwnd).and_then(|chain| {
        chain
            .iter()
            .find(|entry| entry.callback == callback && entry.id == id)
    }) else {
        return 0;
    };
    if !output.is_null() {
        unsafe { output.write_unaligned(entry.data) };
    }
    1
}

pub(crate) extern "win64" fn RemoveWindowSubclass(hwnd: usize, callback: usize, id: usize) -> i32 {
    let mut chains = CHAINS.lock().unwrap();
    let Some(chain) = chains.get_mut(&hwnd) else {
        return 0;
    };
    let original = chain.len();
    chain.retain(|entry| entry.callback != callback || entry.id != id);
    let removed = chain.len() != original;
    if chain.is_empty() {
        chains.remove(&hwnd);
    }
    i32::from(removed)
}

pub(super) fn dispatch(hwnd: usize, msg: u32, wp: usize, lp: isize) -> isize {
    let chain = CHAINS.lock().unwrap().get(&hwnd).cloned();
    let Some(chain) = chain else {
        return dispatch_window_message(hwnd, msg, wp, lp);
    };
    let next = chain.len();
    ACTIVE.with_borrow_mut(|active| active.push((hwnd, chain, next)));
    let result = next_proc(hwnd, msg, wp, lp);
    ACTIVE.with_borrow_mut(|active| active.pop());
    if msg == super::WM_NCDESTROY {
        CHAINS.lock().unwrap().remove(&hwnd);
    }
    result
}

pub(super) fn next_proc(hwnd: usize, msg: u32, wp: usize, lp: isize) -> isize {
    let next = ACTIVE.with_borrow_mut(|active| {
        let (window, chain, next) = active.last_mut()?;
        if *window != hwnd || *next == 0 {
            return None;
        }
        *next -= 1;
        Some((chain[*next], *next))
    });
    let Some((entry, position)) = next else {
        return dispatch_window_message(hwnd, msg, wp, lp);
    };
    let live = CHAINS.lock().unwrap().get(&hwnd).is_some_and(|chain| {
        chain
            .iter()
            .any(|item| item.callback == entry.callback && item.id == entry.id)
    });
    let result = if live {
        let callback: unsafe extern "win64" fn(usize, u32, usize, isize, usize, usize) -> isize =
            unsafe { std::mem::transmute(entry.callback) };
        unsafe { callback(hwnd, msg, wp, lp, entry.id, entry.data) }
    } else {
        next_proc(hwnd, msg, wp, lp)
    };
    ACTIVE.with_borrow_mut(|active| active.last_mut().unwrap().2 = position + 1);
    result
}
