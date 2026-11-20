//! Filesystem-backed common item dialogs on Linux.

use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    LazyLock,
};

const CUSTOMIZE_IID: &str = "1AD2FDE63F1675499C8CA69F1BA37034";
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const CANCELLED: i32 = 0x8007_04c7u32 as i32;
const OPEN_CLASS: &str = "9C5A1CDC8AE8DE4DA5A160F82A20AEF7";
const SAVE_CLASS: &str = "F3E2B4C021BA73478DBA335EC946EB8B";
const DIALOG_IID: &str = "3651F8427EDB9C4385F1E4075D135FC8";
const OPEN_IID: &str = "88727CD5ADD46847BE029D969532D960";
const SAVE_IID: &str = "23CDBC84DE5FDB4CAEA4AF64B83D78AB";
const SHELL_IID: &str = "1E6D824318E7EE42BC55A1E261C37BFE";
const ARRAY_IID: &str = "6DA73EB6851F6F45A19C48159EFA858B";
const UNKNOWN_IID: &str = "0000000000000000C000000000000046";

#[repr(C)]
struct Object {
    table: *const usize,
    references: AtomicU32,
    kind: Kind,
}

enum Kind {
    Dialog(Dialog),
    Customize(usize),
    Item(String),
    Array(String),
}

#[derive(Default)]
struct Dialog {
    save: bool,
    options: u32,
    file_type: u32,
    filters: Vec<(String, String)>,
    title: String,
    name: String,
    extension: String,
    folder: Option<String>,
    result: Option<String>,
    listeners: Vec<(u32, usize)>,
    next_cookie: u32,
}

fn object(kind: Kind) -> usize {
    let table = match &kind {
        Kind::Dialog(dialog) if dialog.save => SAVE_TABLE.as_ptr(),
        Kind::Dialog(_) => OPEN_TABLE.as_ptr(),
        Kind::Customize(_) => CUSTOMIZE_TABLE.as_ptr(),
        Kind::Item(_) => ITEM_TABLE.as_ptr(),
        Kind::Array(_) => ARRAY_TABLE.as_ptr(),
    };
    Box::into_raw(Box::new(Object {
        table,
        references: AtomicU32::new(1),
        kind,
    })) as usize
}

pub(super) unsafe fn create(
    class: &str,
    iid: *const u8,
    outer: *const u8,
    out: *mut usize,
) -> Option<i32> {
    let save = match class {
        OPEN_CLASS => false,
        SAVE_CLASS => true,
        _ => return None,
    };
    if out.is_null() {
        return Some(INVALID);
    }
    unsafe { out.write_unaligned(0) };
    if !outer.is_null() {
        return Some(0x8004_0110u32 as i32);
    }
    let dialog = object(Kind::Dialog(Dialog {
        save,
        options: if save { 0x802 } else { 0x1800 },
        file_type: 1,
        ..Dialog::default()
    }));
    let status = unsafe { query(dialog, iid, out) };
    unsafe { release(dialog) };
    Some(status)
}

unsafe fn publish(kind: Kind, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(object(kind)) };
    0
}

pub(crate) unsafe fn item_from_path(path: *const u16, iid: *const u8, out: *mut usize) -> i32 {
    if out.is_null() || path.is_null() {
        return INVALID;
    }
    let path = unsafe { mead_rt::wide_to_string(path) }.unwrap_or_default();
    let item = object(Kind::Item(path));
    let status = unsafe { query(item, iid, out) };
    unsafe { release(item) };
    status
}

unsafe extern "win64" fn query(this: usize, iid_ptr: *const u8, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let iid = unsafe { super::format_guid_raw(iid_ptr) };
    let object = unsafe { &*(this as *const Object) };
    if let Kind::Customize(owner) = object.kind {
        if iid != CUSTOMIZE_IID {
            return unsafe { query(owner, iid_ptr, out) };
        }
    }
    if matches!(object.kind, Kind::Dialog(_)) && iid == CUSTOMIZE_IID {
        unsafe { add_ref(this) };
        return unsafe { publish(Kind::Customize(this), out) };
    }
    let supported = iid == UNKNOWN_IID
        || match &object.kind {
            Kind::Dialog(dialog) => {
                iid == DIALOG_IID || iid == if dialog.save { SAVE_IID } else { OPEN_IID }
            }
            Kind::Item(_) => iid == SHELL_IID,
            Kind::Array(_) => iid == ARRAY_IID,
            Kind::Customize(_) => iid == CUSTOMIZE_IID,
        };
    mead_rt::log(format_args!(
        "File dialog QueryInterface({iid}) -> {supported}"
    ));
    unsafe { out.write_unaligned(if supported { this } else { 0 }) };
    if supported {
        unsafe { add_ref(this) };
        0
    } else {
        NO_INTERFACE
    }
}

unsafe extern "win64" fn add_ref(this: usize) -> u32 {
    unsafe { &*(this as *const Object) }
        .references
        .fetch_add(1, Ordering::Relaxed)
        + 1
}

unsafe extern "win64" fn release(this: usize) -> u32 {
    let count = unsafe { &*(this as *const Object) }
        .references
        .fetch_sub(1, Ordering::AcqRel)
        - 1;
    if count == 0 {
        let object = unsafe { Box::from_raw(this as *mut Object) };
        match &object.kind {
            Kind::Customize(owner) => {
                unsafe { release(*owner) };
            }
            Kind::Dialog(dialog) => {
                for &(_, listener) in &dialog.listeners {
                    unsafe { event_method(listener, 2, 0) };
                }
            }
            _ => {}
        }
    }
    count
}

extern "win64" fn unsupported(_this: usize) -> i32 {
    NOT_IMPLEMENTED
}

unsafe fn dialog<'a>(this: usize) -> &'a mut Dialog {
    let Kind::Dialog(dialog) = (unsafe { &mut (*(this as *mut Object)).kind }) else {
        unreachable!()
    };
    dialog
}

unsafe fn event_method(listener: usize, slot: usize, dialog: usize) -> usize {
    let table = unsafe { (listener as *const *const usize).read() };
    let function = unsafe { table.add(slot).read() };
    unsafe { crate::user32::call_guest_win64(function, listener, dialog, 0, 0) }
}

unsafe extern "win64" fn advise(this: usize, listener: usize, cookie: *mut u32) -> i32 {
    if listener == 0 || cookie.is_null() {
        return INVALID;
    }
    unsafe { event_method(listener, 1, 0) };
    let dialog = unsafe { dialog(this) };
    dialog.next_cookie = dialog.next_cookie.wrapping_add(1);
    dialog.listeners.push((dialog.next_cookie, listener));
    unsafe { cookie.write_unaligned(dialog.next_cookie) };
    0
}

unsafe extern "win64" fn unadvise(this: usize, cookie: u32) -> i32 {
    let listeners = &mut unsafe { dialog(this) }.listeners;
    let Some(index) = listeners.iter().position(|entry| entry.0 == cookie) else {
        return INVALID;
    };
    let (_, listener) = listeners.remove(index);
    unsafe { event_method(listener, 2, 0) };
    0
}

unsafe extern "win64" fn show(this: usize, _parent: usize) -> i32 {
    let dialog = unsafe { dialog(this) };
    dialog.result = None;
    mead_rt::log(format_args!("File dialog Show(save={})", dialog.save));
    let selected = if let Some(path) = std::env::var_os("MEAD_FILE_DIALOG_PATH") {
        let path = PathBuf::from(path);
        if path.is_absolute() {
            Some(path)
        } else {
            crate::storage::host_path(&path.to_string_lossy()).ok()
        }
    } else {
        let initial = dialog
            .folder
            .as_deref()
            .and_then(|path| crate::storage::host_path(path).ok())
            .or_else(|| crate::storage::host_path("C:\\").ok());
        let initial = if let Some(dir) = initial {
            if dialog.name.is_empty() {
                format!("{}/", dir.display())
            } else {
                dir.join(&dialog.name).to_string_lossy().into_owned()
            }
        } else {
            dialog.name.clone()
        };
        let title = if dialog.title.is_empty() {
            if dialog.save {
                "Save As"
            } else {
                "Open"
            }
        } else {
            &dialog.title
        };
        mead_host::linux_dialogs::choose_file(dialog.save, title, &initial, &dialog.filters)
    };
    let Some(mut selected) = selected else {
        return CANCELLED;
    };
    if dialog.save && selected.extension().is_none() && !dialog.extension.is_empty() {
        selected.set_extension(&dialog.extension);
    }
    if (dialog.options & 0x20 != 0 && !selected.is_dir())
        || (!dialog.save && dialog.options & 0x20 == 0 && !selected.is_file())
    {
        return CANCELLED;
    }
    if dialog.save
        && dialog.options & 2 != 0
        && selected.exists()
        && mead_host::linux_dialogs::message(
            "Save As",
            &format!("Replace {}?", selected.display()),
            0x34,
        ) != Some(6)
    {
        return CANCELLED;
    }
    dialog.result = crate::user32::dialog_guest_path(&selected, dialog.save);
    if dialog.result.is_none() {
        return CANCELLED;
    }
    let listeners = dialog.listeners.clone();
    for (_, listener) in listeners {
        let status = unsafe { event_method(listener, 3, this) } as i32;
        if status != 0 {
            unsafe { self::dialog(this) }.result = None;
            return if status < 0 { status } else { CANCELLED };
        }
    }
    0
}

#[repr(C)]
struct Filter {
    label: *const u16,
    patterns: *const u16,
}

unsafe extern "win64" fn types(this: usize, count: u32, filters: *const Filter) -> i32 {
    if count > 1024 || (count != 0 && filters.is_null()) {
        return INVALID;
    }
    let dialog = unsafe { dialog(this) };
    dialog.filters = (0..count as usize)
        .filter_map(|index| {
            let filter = unsafe { &*filters.add(index) };
            let label = unsafe { mead_rt::wide_to_string(filter.label) }?;
            let pattern = unsafe { mead_rt::wide_to_string(filter.patterns) }?;
            let patterns = pattern
                .split(';')
                .map(|p| if p == "*.*" { "*" } else { p })
                .collect::<Vec<_>>()
                .join(" ");
            Some((label, patterns))
        })
        .collect();
    0
}

macro_rules! integer_property {
    ($set:ident, $get:ident, $field:ident) => {
        unsafe extern "win64" fn $set(this: usize, value: u32) -> i32 {
            unsafe { dialog(this) }.$field = value;
            0
        }
        unsafe extern "win64" fn $get(this: usize, out: *mut u32) -> i32 {
            if out.is_null() {
                return INVALID;
            }
            unsafe { out.write_unaligned(dialog(this).$field) };
            0
        }
    };
}

integer_property!(set_options, get_options, options);
integer_property!(set_type, get_type, file_type);

macro_rules! text_property {
    ($set:ident, $field:ident) => {
        unsafe extern "win64" fn $set(this: usize, value: *const u16) -> i32 {
            let Some(value) = (unsafe { mead_rt::wide_to_string(value) }) else {
                return INVALID;
            };
            unsafe { dialog(this) }.$field = value;
            0
        }
    };
}

text_property!(set_name, name);
text_property!(set_title, title);
text_property!(set_extension, extension);

unsafe extern "win64" fn set_folder(this: usize, item: *const Object) -> i32 {
    let Some(item) = (unsafe { item.as_ref() }) else {
        return INVALID;
    };
    if item.table != ITEM_TABLE.as_ptr() {
        return INVALID;
    }
    let Kind::Item(path) = &item.kind else {
        return INVALID;
    };
    unsafe { dialog(this) }.folder = Some(path.clone());
    0
}

unsafe fn write_text(text: &str, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    let address = super::CoTaskMemAlloc(units.len() * 2);
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
        out.write_unaligned(address);
    }
    0
}

unsafe extern "win64" fn get_name(this: usize, out: *mut usize) -> i32 {
    unsafe { write_text(&dialog(this).name, out) }
}

unsafe extern "win64" fn display_name(this: usize, form: u32, out: *mut usize) -> i32 {
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let text = match form {
        0 => path.rsplit(['\\', '/']).next().unwrap_or(path),
        0x8005_8000 | 0x8002_8000 => path,
        _ => return NOT_IMPLEMENTED,
    };
    unsafe { write_text(text, out) }
}

unsafe extern "win64" fn get_result(this: usize, out: *mut usize) -> i32 {
    let Some(path) = (unsafe { dialog(this) }).result.clone() else {
        return INVALID;
    };
    unsafe { publish(Kind::Item(path), out) }
}

unsafe extern "win64" fn get_results(this: usize, out: *mut usize) -> i32 {
    let Some(path) = (unsafe { dialog(this) }).result.clone() else {
        return INVALID;
    };
    unsafe { publish(Kind::Array(path), out) }
}

unsafe extern "win64" fn count(_this: usize, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(1) };
    0
}

unsafe extern "win64" fn at(this: usize, index: u32, out: *mut usize) -> i32 {
    let Kind::Array(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    if index != 0 {
        return INVALID;
    }
    unsafe { publish(Kind::Item(path.clone()), out) }
}

unsafe extern "win64" fn get_folder(this: usize, out: *mut usize) -> i32 {
    let path = unsafe { dialog(this) }
        .folder
        .clone()
        .unwrap_or_else(|| "C:\\".into());
    unsafe { publish(Kind::Item(path), out) }
}

fn dialog_table<const N: usize>() -> [usize; N] {
    let mut table = [unsupported as *const () as usize; N];
    for (index, method) in [
        (0, query as *const ()),
        (1, add_ref as *const ()),
        (2, release as *const ()),
        (3, show as *const ()),
        (4, types as *const ()),
        (5, set_type as *const ()),
        (7, advise as *const ()),
        (8, unadvise as *const ()),
        (14, get_result as *const ()),
        (6, get_type as *const ()),
        (9, set_options as *const ()),
        (10, get_options as *const ()),
        (11, set_folder as *const ()),
        (12, set_folder as *const ()),
        (13, get_folder as *const ()),
        (15, set_name as *const ()),
        (16, get_name as *const ()),
        (17, set_title as *const ()),
        (20, get_result as *const ()),
        (22, set_extension as *const ()),
    ] {
        table[index] = method as usize;
    }
    table
}

static OPEN_TABLE: LazyLock<[usize; 29]> = LazyLock::new(|| {
    let mut table = dialog_table();
    table[27] = get_results as *const () as usize;
    table
});
static SAVE_TABLE: LazyLock<[usize; 32]> = LazyLock::new(dialog_table);
static ITEM_TABLE: LazyLock<[usize; 8]> = LazyLock::new(|| {
    [
        query as *const (),
        add_ref as *const (),
        release as *const (),
        unsupported as *const (),
        unsupported as *const (),
        display_name as *const (),
        unsupported as *const (),
        unsupported as *const (),
    ]
    .map(|method| method as usize)
});
static ARRAY_TABLE: LazyLock<[usize; 10]> = LazyLock::new(|| {
    [
        query as *const (),
        add_ref as *const (),
        release as *const (),
        unsupported as *const (),
        unsupported as *const (),
        unsupported as *const (),
        unsupported as *const (),
        count as *const (),
        at as *const (),
        unsupported as *const (),
    ]
    .map(|method| method as usize)
});

static CUSTOMIZE_TABLE: LazyLock<[usize; 30]> = LazyLock::new(|| {
    let mut table = [unsupported as *const () as usize; 30];
    table[..3].copy_from_slice(&[
        query as *const () as usize,
        add_ref as *const () as usize,
        release as *const () as usize,
    ]);
    table
});
