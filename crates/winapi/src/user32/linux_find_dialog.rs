//! Modeless common find and replace dialogs.

use super::*;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::LazyLock;

const DOWN: u32 = 1;
const WHOLE_WORD: u32 = 2;
const MATCH_CASE: u32 = 4;
const FIND_NEXT: u32 = 8;
const REPLACE: u32 = 16;
const REPLACE_ALL: u32 = 32;
const TERMINATE: u32 = 64;
const SHOW_HELP: u32 = 0x80;
const ENABLE_HOOK: u32 = 0x100;
const ENABLE_TEMPLATE: u32 = 0x0200;
const ENABLE_TEMPLATE_HANDLE: u32 = 0x2000;
const RETURN_FLAGS: u32 = 0x7f;
const FIND_ENTRY: i32 = 0x480;
const REPLACE_ENTRY: i32 = 0x481;
const WORD_BUTTON: i32 = 0x410;
const CASE_BUTTON: i32 = 0x411;
const DOWN_BUTTON: i32 = 0x421;
const UP_BUTTON: i32 = 0x420;
const REPLACE_BUTTON: i32 = 0x400;
const ALL_BUTTON: i32 = 0x401;
const HELP_BUTTON: i32 = 0x40e;

thread_local! {
    static ERROR: Cell<u32> = const { Cell::new(0) };
}

pub(super) fn last_error() -> u32 {
    ERROR.get()
}

pub(super) fn clear_error() {
    ERROR.set(0);
}

#[derive(Clone, Copy)]
struct Dialog {
    request: usize,
    owner: usize,
    instance: usize,
    template: usize,
    flags_offset: usize,
    flags: u32,
    find: (usize, i32),
    replacement: (usize, i32),
    hook: usize,
    replace: bool,
    ansi: bool,
}

static DIALOGS: LazyLock<Mutex<HashMap<usize, Dialog>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

impl Dialog {
    unsafe fn from_request(
        request: *mut u8,
        replace: bool,
        x86: bool,
        ansi: bool,
    ) -> Result<Self, u32> {
        if request.is_null() {
            return Err(2); // CDERR_INITIALIZATION
        }
        let read = |offset| unsafe { request.add(offset).cast::<u32>().read_unaligned() };
        let pointer = |offset| {
            if x86 {
                read(offset) as usize
            } else {
                unsafe { request.add(offset).cast::<usize>().read_unaligned() }
            }
        };
        if read(0) != if x86 { 40 } else { 80 } {
            return Err(1); // CDERR_STRUCTSIZE
        }
        let flags_offset = if x86 { 12 } else { 24 };
        let flags = read(flags_offset);
        let owner = pointer(if x86 { 4 } else { 8 });
        if IsWindow(owner) == 0 {
            return Err(0xffff); // CDERR_DIALOGFAILURE
        }
        let find = pointer(if x86 { 16 } else { 32 });
        let replacement = pointer(if x86 { 20 } else { 40 });
        let lengths = read(if x86 { 24 } else { 48 });
        if find == 0 || lengths as u16 == 0 || (replace && (replacement == 0 || lengths >> 16 == 0))
        {
            return Err(0x4001); // FRERR_BUFFERLENGTHZERO
        }
        let hook = if flags & ENABLE_HOOK != 0 {
            let address = pointer(if x86 { 32 } else { 64 });
            if address == 0 {
                return Err(11); // CDERR_NOHOOK
            }
            address
        } else {
            0
        };
        Ok(Self {
            request: request as usize,
            owner,
            instance: pointer(if x86 { 8 } else { 16 }),
            template: pointer(if x86 { 36 } else { 72 }),
            flags_offset,
            flags,
            find: (find, i32::from(lengths as u16)),
            replacement: (replacement, (lengths >> 16) as i32),
            hook,
            replace,
            ansi,
        })
    }

    unsafe fn create_template(
        self,
        lock: impl FnOnce(usize) -> Option<Vec<u8>>,
    ) -> Result<usize, u32> {
        let (data, module) = if self.flags & ENABLE_TEMPLATE_HANDLE != 0 {
            if self.instance == 0 {
                return Err(4); // CDERR_NOHINSTANCE
            }
            (lock(self.instance).ok_or(8u32)?, 0) // CDERR_LOCKRESFAILURE
        } else {
            if self.template == 0 {
                return Err(3); // CDERR_NOTEMPLATE
            }
            let find = |name| unsafe {
                crate::resources::find_resource_by_name_or_id(
                    self.instance,
                    mead_pe::RT_DIALOG,
                    name,
                )
            };
            let (address, size) = if self.ansi {
                unsafe {
                    crate::resources::with_ansi_resource_name(self.template as *const u8, find)
                }
            } else {
                find(self.template as *const u16)
            }
            .ok_or(6u32)?; // CDERR_FINDRESFAILURE
            (
                unsafe { std::slice::from_raw_parts(address, size) }.to_vec(),
                self.instance,
            )
        };
        let hwnd =
            unsafe { super::linux_dialog_template::create_hidden(&data, module, self.owner) };
        if hwnd == 0 { Err(0xffff) } else { Ok(hwnd) }
    }

    fn initialize(self, hwnd: usize) {
        unsafe {
            SetDlgItemTextW(
                hwnd,
                FIND_ENTRY,
                initial_text(self.find, self.ansi).as_ptr(),
            );
            if self.replace {
                SetDlgItemTextW(
                    hwnd,
                    REPLACE_ENTRY,
                    initial_text(self.replacement, self.ansi).as_ptr(),
                );
            }
        }
        let direction = if self.flags & DOWN == 0 {
            UP_BUTTON
        } else {
            DOWN_BUTTON
        };
        CheckDlgButton(hwnd, direction, 1);
        CheckDlgButton(
            hwnd,
            if direction == UP_BUTTON {
                DOWN_BUTTON
            } else {
                UP_BUTTON
            },
            0,
        );
        for (id, bit, hide, disable) in [
            (UP_BUTTON, 0, 0x4000, 0x400),
            (DOWN_BUTTON, 0, 0x4000, 0x400),
            (WORD_BUTTON, WHOLE_WORD, 0x10000, 0x1000),
            (CASE_BUTTON, MATCH_CASE, 0x8000, 0x800),
        ] {
            let control = GetDlgItem(hwnd, id);
            if control != 0 {
                if bit != 0 {
                    CheckDlgButton(hwnd, id, u32::from(self.flags & bit != 0));
                }
                if self.flags & hide != 0 {
                    ShowWindow(control, 0);
                }
                if self.flags & disable != 0 {
                    EnableWindow(control, 0);
                }
            }
        }
        let help = GetDlgItem(hwnd, HELP_BUTTON);
        if help != 0 {
            ShowWindow(help, i32::from(self.flags & SHOW_HELP != 0));
        }
    }

    fn current_flags(self, hwnd: usize) -> u32 {
        let checked = |id, bit| {
            if GetDlgItem(hwnd, id) == 0 {
                self.flags & bit
            } else if IsDlgButtonChecked(hwnd, id) != 0 {
                bit
            } else {
                0
            }
        };
        (if self.replace {
            DOWN
        } else {
            checked(DOWN_BUTTON, DOWN)
        }) | checked(WORD_BUTTON, WHOLE_WORD)
            | checked(CASE_BUTTON, MATCH_CASE)
    }

    fn copy_text(self, hwnd: usize, entry: i32, (address, capacity): (usize, i32)) -> u32 {
        unsafe {
            if self.ansi {
                super::linux_ansi::GetDlgItemTextA(hwnd, entry, address as *mut u8, capacity)
            } else {
                GetDlgItemTextW(hwnd, entry, address as *mut u16, capacity)
            }
        }
    }

    fn report(self, hwnd: usize, action: u32) {
        if matches!(action, FIND_NEXT | REPLACE | REPLACE_ALL)
            && self.copy_text(hwnd, FIND_ENTRY, self.find) == 0
        {
            return;
        }
        if matches!(action, REPLACE | REPLACE_ALL) {
            self.copy_text(hwnd, REPLACE_ENTRY, self.replacement);
        }
        let flags = (self.request + self.flags_offset) as *mut u32;
        unsafe {
            flags.write_unaligned(
                (flags.read_unaligned() & !RETURN_FLAGS) | self.current_flags(hwnd) | action,
            );
        }
        let message = registered_message(if action == 0 {
            "commdlg_help"
        } else {
            "commdlg_FindReplace"
        });
        SendMessageW(
            self.owner,
            message,
            if action == 0 { hwnd } else { 0 },
            self.request as isize,
        );
    }
}

pub(super) fn forget(hwnd: usize) {
    DIALOGS.lock().unwrap().remove(&hwnd);
}

pub(super) fn destroy_owned(owner: usize) {
    let dialogs: Vec<_> = DIALOGS
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(&hwnd, dialog)| (dialog.owner == owner).then_some(hwnd))
        .collect();
    for hwnd in dialogs {
        DestroyWindow(hwnd);
    }
}

extern "win64" fn procedure(hwnd: usize, message: u32, wp: usize, lp: isize) -> isize {
    let dialog = DIALOGS.lock().unwrap().get(&hwnd).copied();
    let Some(dialog) = dialog else {
        return DefWindowProcW(hwnd, message, wp, lp);
    };
    if dialog.hook != 0 {
        let result =
            unsafe { call_guest_win64(dialog.hook, hwnd, message as usize, wp, lp as usize) };
        if result != 0 && message != WM_DESTROY && message != WM_NCDESTROY {
            return result as isize;
        }
        if !DIALOGS.lock().unwrap().contains_key(&hwnd) {
            return 0;
        }
    }
    match message {
        WM_DESTROY => {
            DIALOGS.lock().unwrap().remove(&hwnd);
            dialog.report(hwnd, TERMINATE);
        }
        0x0111 if wp >> 16 == 0 => match wp as i32 {
            1 => dialog.report(hwnd, FIND_NEXT),
            2 => {
                DestroyWindow(hwnd);
            }
            REPLACE_BUTTON if dialog.replace => dialog.report(hwnd, REPLACE),
            ALL_BUTTON if dialog.replace => dialog.report(hwnd, REPLACE_ALL),
            HELP_BUTTON if dialog.flags & SHOW_HELP != 0 => dialog.report(hwnd, 0),
            _ => {}
        },
        _ => return DefWindowProcW(hwnd, message, wp, lp),
    }
    0
}

fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn initial_text(buffer: (usize, i32), ansi: bool) -> Vec<u16> {
    if ansi {
        let bytes: Vec<_> = (0..buffer.1)
            .map(|index| unsafe { (buffer.0 as *const u8).add(index as usize).read() })
            .take_while(|&byte| byte != 0)
            .collect();
        return utf16(&String::from_utf8_lossy(&bytes));
    }
    let mut result = Vec::new();
    for index in 0..buffer.1 {
        let unit = unsafe {
            (buffer.0 as *const u16)
                .add(index as usize)
                .read_unaligned()
        };
        if unit == 0 {
            break;
        }
        result.push(unit);
    }
    result.push(0);
    result
}

fn control(
    hwnd: usize,
    class: &str,
    title: &[u16],
    id: i32,
    style: u32,
    bounds: [i32; 4],
) -> usize {
    let [x, y, w, h] = bounds;
    unsafe {
        CreateWindowExW(
            0,
            utf16(class).as_ptr(),
            title.as_ptr(),
            WS_CHILD | 0x1000_0000 | style,
            x,
            y,
            w,
            h,
            hwnd,
            id as usize,
            0,
            0,
        )
    }
}

pub(super) fn native_template(handle: usize) -> Option<Vec<u8>> {
    let size = crate::kernel32::GlobalSize(handle);
    if size == 0 {
        return None;
    }
    let address = crate::kernel32::GlobalLock(handle);
    if address == 0 {
        return None;
    }
    let data = unsafe { std::slice::from_raw_parts(address as *const u8, size) }.to_vec();
    crate::kernel32::GlobalUnlock(handle);
    Some(data)
}

pub(super) unsafe fn open(
    request: *mut u8,
    replace: bool,
    x86: bool,
    ansi: bool,
    lock: impl FnOnce(usize) -> Option<Vec<u8>>,
) -> usize {
    clear_error();
    let dialog = match unsafe { Dialog::from_request(request, replace, x86, ansi) } {
        Ok(dialog) => dialog,
        Err(error) => {
            ERROR.set(error);
            return 0;
        }
    };
    let hwnd = if dialog.flags & (ENABLE_TEMPLATE | ENABLE_TEMPLATE_HANDLE) != 0 {
        match unsafe { dialog.create_template(lock) } {
            Ok(hwnd) => hwnd,
            Err(error) => {
                ERROR.set(error);
                return 0;
            }
        }
    } else {
        create_default(dialog)
    };
    if hwnd == 0 {
        ERROR.set(0xffff);
        return 0;
    }
    dialog.initialize(hwnd);
    let find = GetDlgItem(hwnd, FIND_ENTRY);
    super::linux_dialog_template::attach_procedure(hwnd, procedure as *const () as usize);
    DIALOGS.lock().unwrap().insert(hwnd, dialog);
    if find != 0 {
        SetFocus(find);
    }
    let show = SendMessageW(hwnd, 0x0110, find, request as isize); // WM_INITDIALOG
    if IsWindow(hwnd) != 0 {
        if dialog.hook == 0 || show != 0 {
            ShowWindow(hwnd, 1);
        }
        hwnd
    } else {
        0
    }
}

fn create_default(dialog: Dialog) -> usize {
    let replace = dialog.replace;
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            utf16("#32770").as_ptr(),
            utf16(if replace { "Replace" } else { "Find" }).as_ptr(),
            0x80c8_0000,
            80,
            80,
            420,
            174,
            dialog.owner,
            0,
            0,
            0,
        )
    };
    if hwnd == 0 {
        return 0;
    }
    let label = |text, x, y| control(hwnd, "STATIC", &utf16(text), 0, 0, [x, y, 100, 22]);
    let button = |text, id, style, bounds| control(hwnd, "BUTTON", &utf16(text), id, style, bounds);
    let edit = |id, y| control(hwnd, "EDIT", &[0], id, 0x0081_0080, [112, y, 178, 25]);
    let find = edit(FIND_ENTRY, 12);
    label("Find what:", 12, 14);
    if replace {
        label("Replace with:", 12, 49);
        edit(REPLACE_ENTRY, 47);
        button("Replace", REPLACE_BUTTON, 0x10000, [301, 46, 107, 28]);
        button("Replace All", ALL_BUTTON, 0x10000, [301, 80, 107, 28]);
    } else if dialog.flags & 0x4000 == 0 {
        button("Up", UP_BUTTON, 0x30009, [12, 57, 95, 25]);
        button("Down", DOWN_BUTTON, 0x10009, [112, 57, 110, 25]);
    }
    for (text, id, hide, y) in [
        ("Match whole word", WORD_BUTTON, 0x10000, 86),
        ("Match case", CASE_BUTTON, 0x8000, 116),
    ] {
        if dialog.flags & hide == 0 {
            button(text, id, 0x30003, [12, y, 260, 24]);
        }
    }
    button("Find Next", 1, 0x30001, [301, 12, 107, 28]);
    button(
        "Cancel",
        2,
        0x10000,
        [301, if replace { 114 } else { 46 }, 107, 28],
    );
    if dialog.flags & SHOW_HELP != 0 {
        button(
            "Help",
            HELP_BUTTON,
            0x10000,
            [301, if replace { 146 } else { 80 }, 107, 25],
        );
    }
    if find == 0 {
        DestroyWindow(hwnd);
        0
    } else {
        hwnd
    }
}

pub(super) fn key(hwnd: usize, key: usize) -> bool {
    if !matches!(key, 0x09 | 0x0d | 0x1b) || !DIALOGS.lock().unwrap().contains_key(&hwnd) {
        return false;
    }
    if key == 0x09 {
        let controls: Vec<_> = WINDOWS
            .lock()
            .unwrap()
            .iter()
            .filter(|window| {
                window.parent == Some(hwnd)
                    && !window.destroying
                    && window.style & 0x1801_0000 == 0x1001_0000
            })
            .map(|window| window.hwnd)
            .collect();
        if !controls.is_empty() {
            let focused = GetFocus();
            let shift = GetKeyState(0x10) < 0;
            let index = controls
                .iter()
                .position(|&control| control == focused)
                .map_or(if shift { controls.len() - 1 } else { 0 }, |index| {
                    let step = if shift { controls.len() - 1 } else { 1 };
                    (index + step) % controls.len()
                });
            SetFocus(controls[index]);
        }
    } else {
        SendMessageW(hwnd, 0x0111, if key == 0x0d { 1 } else { 2 }, 0);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        static REQUEST: Cell<usize> = const { Cell::new(0) };
        static ACTIONS: std::cell::RefCell<Vec<u32>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    extern "win64" fn owner_proc(_: usize, message: u32, _: usize, lp: isize) -> isize {
        if message == registered_message("commdlg_FindReplace") {
            assert_eq!(lp as usize, REQUEST.get());
            let flags = unsafe { (lp as *const u8).add(24).cast::<u32>().read_unaligned() };
            ACTIONS.with_borrow_mut(|actions| actions.push(flags));
        }
        0
    }

    #[test]
    fn find_uses_custom_dialog_resource_and_global_template() {
        use mead_pe::{
            ResourceData, ResourceDirectory, ResourceEntry, ResourceName, ResourceTarget,
        };

        let owner = unsafe {
            CreateWindowExW(
                0,
                utf16("STATIC").as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                16,
                16,
                0,
                0,
                0,
                0,
            )
        };
        assert_ne!(owner, 0);
        let mut template = 0x90c8_0000u32.to_le_bytes().to_vec();
        for word in [0u16, 0, 1, 0, 0, 100, 45, 0, 0]
            .into_iter()
            .chain(utf16("Custom Find"))
        {
            template.extend(word.to_le_bytes());
        }
        while template.len() % 4 != 0 {
            template.push(0);
        }
        template.extend(0x5081_0000u32.to_le_bytes());
        for word in [
            0u16,
            0,
            5,
            10,
            80,
            12,
            FIND_ENTRY as u16,
            0xffff,
            0x81,
            0,
            0,
        ] {
            template.extend(word.to_le_bytes());
        }

        let directory = |entries| ResourceDirectory {
            characteristics: 0,
            time_date_stamp: 0,
            major_version: 0,
            minor_version: 0,
            entries,
        };
        let languages = directory(vec![ResourceEntry {
            name: ResourceName::Id(0x409),
            target: ResourceTarget::Data(ResourceData {
                rva: 0,
                size: template.len() as u32,
                code_page: 0,
                reserved: 0,
                bytes: &template,
            }),
        }]);
        let root = directory(vec![ResourceEntry {
            name: ResourceName::Id(mead_pe::RT_DIALOG),
            target: ResourceTarget::Directory(directory(vec![
                ResourceEntry {
                    name: ResourceName::Id(5),
                    target: ResourceTarget::Directory(languages.clone()),
                },
                ResourceEntry {
                    name: ResourceName::Name("FindForm".into()),
                    target: ResourceTarget::Directory(languages),
                },
            ])),
        }]);
        let module = template.as_ptr() as usize;
        crate::resources::install_module_resources(module, Some(&root));
        let global = crate::kernel32::GlobalAlloc(0, template.len());
        assert_ne!(global, 0);
        unsafe {
            std::ptr::copy_nonoverlapping(template.as_ptr(), global as *mut u8, template.len())
        };

        let mut find = [b'A' as u16, 0, 0, 0];
        let mut request = [0usize; 10];
        request[0] = 80;
        request[1] = owner;
        request[4] = find.as_mut_ptr() as usize;
        request[6] = find.len();
        for (instance, flags, name) in [
            (module, ENABLE_TEMPLATE, 5),
            (module, ENABLE_TEMPLATE, c"FindForm".as_ptr() as usize),
            (global, ENABLE_TEMPLATE_HANDLE, 0),
        ] {
            request[2] = instance;
            request[3] = (flags | DOWN) as usize;
            request[9] = name;
            let hwnd = unsafe {
                if name > 0xffff {
                    FindTextA(request.as_mut_ptr().cast())
                } else {
                    FindTextW(request.as_mut_ptr().cast())
                }
            };
            assert_ne!(hwnd, 0, "CommDlgExtendedError={}", CommDlgExtendedError());
            let mut title = [0; 20];
            let count = unsafe { GetWindowTextW(hwnd, title.as_mut_ptr(), 20) };
            assert_eq!(
                String::from_utf16_lossy(&title[..count as usize]),
                "Custom Find"
            );
            assert_ne!(GetDlgItem(hwnd, FIND_ENTRY), 0);
            assert_eq!(GetDlgItem(hwnd, 1), 0); // The resource supplies the controls.
            assert_eq!(DestroyWindow(hwnd), 1);
        }
        request[2] = global.wrapping_add(1);
        assert_eq!(unsafe { FindTextW(request.as_mut_ptr().cast()) }, 0);
        assert_eq!(CommDlgExtendedError(), 8);
        crate::kernel32::GlobalFree(global);
        crate::resources::remove_module_resources(module);
        assert_eq!(DestroyWindow(owner), 1);
    }

    #[test]
    fn ansi_replace_dialog_preserves_byte_capacity_and_original_packet() {
        let owner = unsafe {
            CreateWindowExW(
                0,
                utf16("STATIC").as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                16,
                16,
                0,
                0,
                0,
                0,
            )
        };
        assert_ne!(owner, 0);
        GUEST_WINDOW_PROCS
            .lock()
            .unwrap()
            .push((owner, owner_proc as *const () as usize));
        let mut find = *b"caf\xc3\xa9\0";
        let mut replacement = [0, 0xcc, 0xcc, 0xcc, 0xee];
        let mut request = [0usize; 10];
        request[0] = 80;
        request[1] = owner;
        request[4] = find.as_mut_ptr() as usize;
        request[5] = replacement.as_mut_ptr() as usize;
        request[6] = find.len() | (4 << 16);
        REQUEST.set(request.as_ptr() as usize);
        let hwnd = unsafe { ReplaceTextA(request.as_mut_ptr().cast()) };
        assert_ne!(hwnd, 0);
        let mut initial = [0u16; 8];
        let count = unsafe { GetDlgItemTextW(hwnd, FIND_ENTRY, initial.as_mut_ptr(), 8) };
        assert_eq!(String::from_utf16_lossy(&initial[..count as usize]), "café");
        unsafe { SetDlgItemTextW(hwnd, REPLACE_ENTRY, utf16("茶道").as_ptr()) };
        SendMessageW(hwnd, 0x0111, REPLACE_BUTTON as usize, 0);
        assert_eq!(&replacement[..4], b"\xe8\x8c\xb6\0");
        assert_eq!(replacement[4], 0xee);
        assert_eq!(DestroyWindow(owner), 1);
        assert_eq!(
            ACTIONS.with_borrow_mut(std::mem::take),
            [DOWN | REPLACE, DOWN | TERMINATE]
        );
    }

    #[test]
    fn replace_dialog_reports_unicode_buffers_and_close_to_owner() {
        let owner = unsafe {
            CreateWindowExW(
                0,
                utf16("STATIC").as_ptr(),
                utf16("Owner").as_ptr(),
                0,
                0,
                0,
                16,
                16,
                0,
                0,
                0,
                0,
            )
        };
        assert_ne!(owner, 0);
        GUEST_WINDOW_PROCS
            .lock()
            .unwrap()
            .push((owner, owner_proc as *const () as usize));
        let mut find = [0u16; 8];
        let mut replacement = [0u16; 8];
        let mut request = [0usize; 10];
        request[0] = 80;
        request[1] = owner;
        request[3] = MATCH_CASE as usize;
        request[4] = find.as_mut_ptr() as usize;
        request[5] = replacement.as_mut_ptr() as usize;
        request[6] = find.len() | (replacement.len() << 16);
        REQUEST.set(request.as_ptr() as usize);
        let hwnd = unsafe { ReplaceTextW(request.as_mut_ptr().cast()) };
        assert_ne!(hwnd, 0);
        assert_eq!(CommDlgExtendedError(), 0);
        unsafe {
            SetDlgItemTextW(hwnd, FIND_ENTRY, utf16("café").as_ptr());
            SetDlgItemTextW(hwnd, REPLACE_ENTRY, utf16("茶").as_ptr());
        }
        SendMessageW(hwnd, 0x0111, ALL_BUTTON as usize, 0);
        assert_eq!(&find[..5], &utf16("café"));
        assert_eq!(&replacement[..2], &utf16("茶"));
        assert!(key(hwnd, 0x1b));
        assert_eq!(IsWindow(hwnd), 0);
        assert_eq!(
            ACTIONS.with_borrow_mut(std::mem::take),
            [
                DOWN | MATCH_CASE | REPLACE_ALL,
                DOWN | MATCH_CASE | TERMINATE,
            ]
        );
        assert_eq!(DestroyWindow(owner), 1);
    }
}
