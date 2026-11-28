//! In-process window-procedure and message-filter hooks.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{WINDOWS, call_guest_win64, rt};

#[derive(Clone, Copy)]
struct Hook {
    kind: i32,
    handle: usize,
    callback: usize,
}

struct Invocation {
    hooks: Rc<[Hook]>,
    next: usize,
}

thread_local! {
    static HOOKS: RefCell<Vec<Hook>> = const { RefCell::new(Vec::new()) };
    static INVOCATIONS: RefCell<Vec<Invocation>> = const { RefCell::new(Vec::new()) };
}

static NEXT_HANDLE: AtomicUsize = AtomicUsize::new(0x1700_0000);

pub extern "win64" fn SetWindowsHookExW(
    kind: i32,
    callback: usize,
    _module: usize,
    thread: u32,
) -> usize {
    if !matches!(kind, 4 | -1) || thread != crate::kernel32::GetCurrentThreadId() {
        rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
        return 0;
    }
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    HOOKS.with_borrow_mut(|hooks| {
        hooks.push(Hook {
            kind,
            handle,
            callback,
        })
    });
    handle
}

pub extern "win64" fn UnhookWindowsHookEx(handle: usize) -> i32 {
    HOOKS.with_borrow_mut(|hooks| {
        if let Some(index) = hooks.iter().position(|hook| hook.handle == handle) {
            hooks.remove(index);
            1
        } else {
            rt::set_guest_last_error(1404); // ERROR_INVALID_HOOK_HANDLE
            0
        }
    })
}

pub extern "win64" fn CallNextHookEx(_handle: usize, code: i32, wp: usize, lp: usize) -> isize {
    let next = INVOCATIONS.with_borrow(|stack| {
        let invocation = stack.last()?;
        let index = invocation.next.checked_sub(1)?;
        Some((invocation.hooks.clone(), index))
    });
    if let Some((hooks, index)) = next {
        invoke(hooks, index, code, wp, lp)
    } else {
        0
    }
}

fn invoke(hooks: Rc<[Hook]>, index: usize, code: i32, wp: usize, lp: usize) -> isize {
    let hook = hooks[index];
    INVOCATIONS.with_borrow_mut(|stack| stack.push(Invocation { hooks, next: index }));
    let result = unsafe { call_guest_win64(hook.callback, code as usize, wp, lp, 0) };
    INVOCATIONS.with_borrow_mut(|stack| stack.pop());
    result as isize
}

pub extern "win64" fn CallMsgFilter(message: *mut u8, code: i32) -> i32 {
    if message.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let hooks = hooks_of_kind(-1); // WH_MSGFILTER
    if hooks.is_empty() {
        return 0;
    }
    let index = hooks.len() - 1;
    i32::from(invoke(hooks, index, code, 0, message as usize) != 0)
}

fn hooks_of_kind(kind: i32) -> Rc<[Hook]> {
    HOOKS.with_borrow(|hooks| {
        hooks
            .iter()
            .copied()
            .filter(|hook| hook.kind == kind)
            .collect()
    })
}

pub(super) fn call_window_proc(window: usize, message: u32, wp: usize, lp: isize) {
    if !HOOKS.with_borrow(|hooks| hooks.iter().any(|hook| hook.kind == 4))
        || !WINDOWS
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.hwnd == window)
    {
        return;
    }
    #[repr(C)]
    struct CallWindowProcMessage {
        lp: isize,
        wp: usize,
        message: u32,
        window: usize,
    }
    let data = CallWindowProcMessage {
        lp,
        wp,
        message,
        window,
    };
    let hooks = hooks_of_kind(4);
    let index = hooks.len() - 1;
    invoke(
        hooks,
        index,
        0,
        1,
        &data as *const CallWindowProcMessage as usize,
    );
}
