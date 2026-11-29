//! Create dialogs from bounded RT_DIALOG resources.

use super::{CreateWindowExW, DestroyWindow, GUEST_WINDOW_PROCS, WS_CHILD, dispatch_to_wndproc};

struct Reader<'a>(&'a [u8], usize);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.1.checked_add(N)?;
        let value = self.0.get(self.1..end)?.try_into().ok()?;
        self.1 = end;
        Some(value)
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take()?))
    }

    fn dword(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take()?))
    }

    fn value(&mut self) -> Option<Value> {
        let first = self.word()?;
        if first == 0xffff {
            return Some(Value::Ordinal(self.word()?));
        }
        let mut text = Vec::new();
        let mut unit = first;
        while unit != 0 {
            text.push(unit);
            unit = self.word()?;
        }
        text.push(0);
        Some(Value::Text(text))
    }

    fn bounds(&mut self) -> Option<[i32; 4]> {
        let mut bounds = [0; 4];
        for value in &mut bounds {
            *value = i32::from(self.word()? as i16) * 2;
        }
        Some(bounds)
    }
}

enum Value {
    Text(Vec<u16>),
    Ordinal(u16),
}

impl Value {
    fn text(self) -> Option<Vec<u16>> {
        match self {
            Value::Text(text) => Some(text),
            Value::Ordinal(_) => None,
        }
    }

    fn class(self) -> Option<Vec<u16>> {
        match self {
            Value::Ordinal(ordinal) => {
                let class = match ordinal {
                    0x80 => "BUTTON",
                    0x81 => "EDIT",
                    0x82 => "STATIC",
                    0x83 => "LISTBOX",
                    0x84 => "SCROLLBAR",
                    0x85 => "COMBOBOX",
                    _ => return None,
                };
                Some(class.encode_utf16().chain([0]).collect())
            }
            Value::Text(text) => Some(text),
        }
    }
}

struct Control {
    style: u32,
    ex_style: u32,
    bounds: [i32; 4],
    id: usize,
    class: Vec<u16>,
    title: Vec<u16>,
}

struct Dialog {
    style: u32,
    ex_style: u32,
    bounds: [i32; 4],
    class: Vec<u16>,
    title: Vec<u16>,
    controls: Vec<Control>,
}

fn parse(template: &[u8]) -> Option<Dialog> {
    let mut reader = Reader(template, 0);
    let extended = template.starts_with(&[1, 0, 0xff, 0xff]);
    let (style, ex_style) = if extended {
        reader.1 = 8; // version, signature and help ID
        let ex_style = reader.dword()?;
        (reader.dword()?, ex_style)
    } else {
        (reader.dword()?, reader.dword()?)
    };
    let count = reader.word()?;
    let bounds = reader.bounds()?;
    reader.value()?; // menu
    let class = reader.value()?.class()?;
    let class = if class == [0] {
        "#32770".encode_utf16().chain([0]).collect()
    } else {
        class
    };
    let title = reader.value()?.text()?;
    if style & 0x40 != 0 {
        // DS_SETFONT
        reader.word()?; // point size
        if extended {
            reader.dword()?; // weight, italic and charset
        }
        reader.value()?; // font face
    }
    let mut controls = Vec::new();
    for _ in 0..count {
        reader.1 = (reader.1 + 3) & !3;
        let (style, ex_style) = if extended {
            reader.dword()?; // help ID
            let ex_style = reader.dword()?;
            (reader.dword()?, ex_style)
        } else {
            (reader.dword()?, reader.dword()?)
        };
        let bounds = reader.bounds()?;
        let id = if extended {
            reader.dword()? as usize
        } else {
            reader.word()? as usize
        };
        let class = reader.value()?.class()?;
        let title = reader.value()?.text().unwrap_or_else(|| vec![0]);
        let extra = usize::from(reader.word()?);
        let skip = if extended {
            extra
        } else {
            extra.saturating_sub(2)
        };
        reader.1 = reader.1.checked_add(skip)?;
        if reader.1 > template.len() {
            return None;
        }
        controls.push(Control {
            style,
            ex_style,
            bounds,
            id,
            class,
            title,
        });
    }
    Some(Dialog {
        style,
        ex_style,
        bounds,
        class,
        title,
        controls,
    })
}

#[derive(Clone, Copy)]
struct Modal {
    hwnd: usize,
    result: Option<isize>,
}

static MODALS: std::sync::Mutex<Vec<Modal>> = std::sync::Mutex::new(Vec::new());

pub(super) fn active() -> Option<usize> {
    MODALS.lock().unwrap().last().map(|modal| modal.hwnd)
}

pub(super) fn end(hwnd: usize, result: isize) -> bool {
    let mut modals = MODALS.lock().unwrap();
    let Some(modal) = modals.iter_mut().find(|modal| modal.hwnd == hwnd) else {
        return false;
    };
    modal.result = Some(result);
    super::linux_message_wait::notify();
    true
}

pub(crate) unsafe fn show_modal(
    template: &[u8],
    instance: usize,
    parent: usize,
    procedure: usize,
    parameter: isize,
) -> isize {
    let Ok(waiter) = super::linux_message_wait::Waiter::new() else {
        mead_rt::set_guest_last_error(8);
        return -1;
    };
    let focus = super::linux_edit::focus();
    let hwnd = unsafe { create(template, instance, parent, procedure, parameter, true) };
    if hwnd == 0 {
        return -1;
    }
    let result = loop {
        waiter.clear();
        let result = MODALS
            .lock()
            .unwrap()
            .iter()
            .find(|modal| modal.hwnd == hwnd)
            .and_then(|modal| modal.result);
        if let Some(result) = result {
            break result;
        }
        if super::IsWindow(hwnd) == 0 {
            break 2;
        }
        let mut msg = [0usize; 6];
        let msg = msg.as_mut_ptr().cast::<u8>();
        if unsafe { super::PeekMessageW(msg, 0, 0, 0, 1) } != 0 {
            if unsafe { msg.add(8).cast::<u32>().read() } == super::WM_QUIT {
                super::PostQuitMessage(unsafe { msg.add(16).cast::<i32>().read() });
                break 2;
            }
            unsafe {
                super::TranslateMessage(msg);
                super::DispatchMessageW(msg);
            }
        } else {
            waiter.wait(u64::MAX);
        }
    };
    MODALS.lock().unwrap().retain(|modal| modal.hwnd != hwnd);
    DestroyWindow(hwnd);
    super::SetFocus(focus);
    result
}

static CUSTOM_DIALOG_PROCS: std::sync::Mutex<Vec<(usize, usize)>> =
    std::sync::Mutex::new(Vec::new());

pub(super) fn forget(hwnd: usize) {
    CUSTOM_DIALOG_PROCS
        .lock()
        .unwrap()
        .retain(|(window, _)| *window != hwnd);
}

pub extern "win64" fn DefDlgProcA(hwnd: usize, msg: u32, wp: usize, lp: isize) -> isize {
    let procedure = CUSTOM_DIALOG_PROCS
        .lock()
        .unwrap()
        .iter()
        .find(|(window, _)| *window == hwnd)
        .map(|(_, procedure)| *procedure);
    if let Some(procedure) = procedure {
        let handled =
            unsafe { super::call_guest_win64(procedure, hwnd, msg as usize, wp, lp as usize) };
        if handled != 0 {
            return handled as isize;
        }
    }
    super::DefWindowProcW(hwnd, msg, wp, lp)
}

pub(super) unsafe fn create(
    template: &[u8],
    instance: usize,
    parent: usize,
    procedure: usize,
    parameter: isize,
    modal: bool,
) -> usize {
    let Some(dialog) = parse(template) else {
        return 0;
    };
    unsafe { create_parsed(dialog, instance, parent, procedure, parameter, modal) }
}

pub(super) unsafe fn create_hidden(template: &[u8], instance: usize, parent: usize) -> usize {
    let Some(mut dialog) = parse(template) else {
        return 0;
    };
    dialog.style &= !0x1000_0000; // Wait to show until WM_INITDIALOG.
    unsafe { create_parsed(dialog, instance, parent, 0, 0, false) }
}

pub(super) fn attach_procedure(hwnd: usize, procedure: usize) {
    if super::wndproc_for(hwnd).is_some() {
        CUSTOM_DIALOG_PROCS.lock().unwrap().push((hwnd, procedure));
    } else {
        GUEST_WINDOW_PROCS.lock().unwrap().push((hwnd, procedure));
    }
}

unsafe fn create_parsed(
    dialog: Dialog,
    instance: usize,
    parent: usize,
    procedure: usize,
    parameter: isize,
    modal: bool,
) -> usize {
    let [x, y, width, height] = dialog.bounds;
    let hwnd = unsafe {
        CreateWindowExW(
            dialog.ex_style,
            dialog.class.as_ptr(),
            dialog.title.as_ptr(),
            dialog.style,
            x,
            y,
            width,
            height,
            parent,
            0,
            instance,
            0,
        )
    };
    if hwnd == 0 {
        return 0;
    }
    let mut first_tab = 0;
    for control in dialog.controls {
        let [x, y, width, height] = control.bounds;
        let child = unsafe {
            CreateWindowExW(
                control.ex_style,
                control.class.as_ptr(),
                control.title.as_ptr(),
                control.style | WS_CHILD,
                x,
                y,
                width,
                height,
                hwnd,
                control.id,
                instance,
                0,
            )
        };
        if child == 0 {
            DestroyWindow(hwnd);
            return 0;
        }
        if first_tab == 0 && control.style & 0x10000 != 0 {
            first_tab = child;
        }
    }
    if modal {
        MODALS.lock().unwrap().push(Modal { hwnd, result: None });
    }
    if procedure != 0 {
        attach_procedure(hwnd, procedure);
        let focus = dispatch_to_wndproc(hwnd, 0x0110, first_tab, parameter); // WM_INITDIALOG
        if focus != 0 && first_tab != 0 {
            super::SetFocus(first_tab);
        }
    }
    if modal
        && MODALS
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.hwnd == hwnd && entry.result.is_none())
    {
        super::ShowWindow(hwnd, 1);
    }
    hwnd
}
