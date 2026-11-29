//! Filesystem-backed common item dialogs on Linux.

mod customize;

use mead_host::linux_dialogs::DialogCancellation;
use std::path::PathBuf;
use std::sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicI64, AtomicU32, Ordering},
};

const CUSTOMIZE_IID: &str = "1AD2FDE63F1675499C8CA69F1BA37034";
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const CANCELLED: i32 = 0x8007_04c7u32 as i32;
const PROPERTY_STORE_HANDLER: u128 = 0x86f5521091abc8a4439c15230384e1a4;
const FOS_OVERWRITEPROMPT: u32 = 2;
const FOS_PICKFOLDERS: u32 = 0x20;
const FOS_ALLOWMULTISELECT: u32 = 0x200;
const FOS_DONTADDTORECENT: u32 = 0x0200_0000;
const DIALOG_FOLDERS: &str = r"HKCU\Software\Mead\FileDialogFolders";
const FAIL: i32 = 0x8000_4005u32 as i32;
const OPEN_CLASS: &str = "9C5A1CDC8AE8DE4DA5A160F82A20AEF7";
const SAVE_CLASS: &str = "F3E2B4C021BA73478DBA335EC946EB8B";
const MODAL_IID: &str = "5716DBB4D7705E488E3E6FCB5A5C1802";
const DIALOG2_IID: &str = "C74F7461B5859147A9B0272276309B13";
const DIALOG_IID: &str = "3651F8427EDB9C4385F1E4075D135FC8";
const OPEN_IID: &str = "88727CD5ADD46847BE029D969532D960";
const SAVE_IID: &str = "23CDBC84DE5FDB4CAEA4AF64B83D78AB";
const SHELL_ITEM2_IID: &str = "D3B09F7E9F910743AB2E9B1860310C93";
const SHELL_IID: &str = "1E6D824318E7EE42BC55A1E261C37BFE";
const ARRAY_IID: &str = "6DA73EB6851F6F45A19C48159EFA858B";
const ENUM_IID: &str = "3390627063E3284AA5670DB78006E6D7";
const UNKNOWN_IID: &str = "0000000000000000C000000000000046";
const DIALOG_IDLE: i64 = i64::MIN;
const DIALOG_SHOWING: i64 = i64::MIN + 1;

#[repr(C)]
struct Object {
    table: *const usize,
    references: AtomicU32,
    show_status: AtomicI64,
    cancellation: Mutex<Option<Arc<DialogCancellation>>>,
    kind: Kind,
    customize: DialogInterface,
    extended: DialogInterface,
}

#[repr(C)]
struct DialogInterface {
    table: *const usize,
}

enum Kind {
    Dialog(Dialog),
    Item(String),
    Array(ShellItems),
    Enumerator(ShellItems, Mutex<usize>),
}

#[derive(Clone)]
enum ShellItems {
    Paths(Arc<[String]>),
    Single(Arc<super::bind_context::GuestObject>),
}

impl ShellItems {
    fn len(&self) -> usize {
        match self {
            Self::Paths(paths) => paths.len(),
            Self::Single(_) => 1,
        }
    }

    unsafe fn get(&self, index: usize) -> Option<usize> {
        match self {
            Self::Paths(paths) => paths.get(index).map(|path| object(Kind::Item(path.clone()))),
            Self::Single(item) if index == 0 => {
                unsafe { item.call(1, 0) };
                Some(item.0)
            }
            Self::Single(_) => None,
        }
    }
}

#[derive(Default)]
struct Dialog {
    save: bool,
    options: u32,
    file_type: u32,
    filters: Vec<(String, String)>,
    title: String,
    accept_label: String,
    file_name_label: Option<String>,
    cancel_label: String,
    controls: customize::Controls,
    name: String,
    extension: String,
    default_properties: Option<Arc<super::bind_context::GuestObject>>,
    collected_properties: Option<Option<Arc<super::bind_context::GuestObject>>>,
    folder: Option<String>,
    default_folder: Option<String>,
    navigation_root: Option<PathBuf>,
    places: Vec<(PathBuf, bool)>,
    client_guid: Option<u128>,
    result: Option<Arc<[String]>>,
    listeners: Vec<(u32, usize)>,
    next_cookie: u32,
}

impl Dialog {
    fn in_navigation_root(&self, path: &std::path::Path, allow_new_file: bool) -> bool {
        let Some(root) = &self.navigation_root else {
            return true;
        };
        let resolved = match path.canonicalize() {
            Ok(path) => Ok(path),
            Err(error) if allow_new_file && error.kind() == std::io::ErrorKind::NotFound
                && matches!(path.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound) =>
            {
                let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                    return false;
                };
                parent.canonicalize().map(|parent| parent.join(name))
            }
            Err(error) => Err(error),
        };
        resolved.is_ok_and(|path| path.starts_with(root))
    }

    fn picker_filters(&self) -> Vec<(String, String)> {
        let mut filters = self.filters.clone();
        if let Some(index) = self.file_type.checked_sub(1).map(|index| index as usize)
            .filter(|&index| index < filters.len())
        {
            // Zenity selects the first filter. Keep the other entries in order.
            filters[..=index].rotate_right(1);
        }
        filters
    }

    fn settings_name(&self) -> Option<String> {
        let application = mead_rt::guest_args().into_iter().next()?;
        if application.is_empty() {
            return None;
        }
        let kind = if self.save { "save" } else { "open" };
        Some(match self.client_guid {
            Some(guid) => format!("{kind}:{guid:032x}:{application}"),
            None => format!("{kind}:default:{application}"),
        })
    }

    fn initial_folder(&self) -> Option<String> {
        if let Some(path) = &self.folder {
            return Some(path.clone());
        }
        let remembered = self.settings_name().and_then(|name| {
            crate::advapi32::installer_registry_string(DIALOG_FOLDERS, &name).ok().flatten()
        }).filter(|path| crate::storage::host_path(path).is_ok_and(|path| path.is_dir()));
        remembered.or_else(|| self.default_folder.clone())
    }

    fn remember_folder(&self, folder: String) {
        if self.options & FOS_DONTADDTORECENT != 0 {
            return;
        }
        if let Some(name) = self.settings_name() {
            let _ = crate::advapi32::installer_registry_write_strings(vec![
                (DIALOG_FOLDERS.to_owned(), name, folder),
            ]);
        }
    }
}

fn object(kind: Kind) -> usize {
    let table = match &kind {
        Kind::Dialog(dialog) if dialog.save => SAVE_TABLE.as_ptr(),
        Kind::Dialog(_) => OPEN_TABLE.as_ptr(),
        Kind::Item(_) => ITEM_TABLE.as_ptr(),
        Kind::Array(_) => ARRAY_TABLE.as_ptr(),
        Kind::Enumerator(..) => ENUM_TABLE.as_ptr(),
    };
    Box::into_raw(Box::new(Object {
        table,
        references: AtomicU32::new(1),
        show_status: AtomicI64::new(DIALOG_IDLE),
        cancellation: Mutex::new(None),
        kind,
        customize: DialogInterface { table: customize::TABLE.as_ptr() },
        extended: DialogInterface { table: EXTENDED_TABLE.as_ptr() },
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
    Some(unsafe { create_dialog(save, outer, iid, out) })
}

static OPEN_FACTORY: super::property_store::Factory = super::property_store::Factory::new(
    |outer, iid, out| unsafe { create_dialog(false, outer, iid, out) },
);
static SAVE_FACTORY: super::property_store::Factory = super::property_store::Factory::new(
    |outer, iid, out| unsafe { create_dialog(true, outer, iid, out) },
);

pub(super) unsafe fn class_factory(class: &str, iid: *const u8, out: *mut usize) -> Option<i32> {
    let factory = match class {
        OPEN_CLASS => &OPEN_FACTORY,
        SAVE_CLASS => &SAVE_FACTORY,
        _ => return None,
    };
    Some(unsafe { factory.query(iid, out) })
}

unsafe fn create_dialog(save: bool, outer: *const u8, iid: *const u8, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if !outer.is_null() {
        return 0x8004_0110u32 as i32;
    }
    let dialog = object(Kind::Dialog(Dialog {
        save,
        options: if save { 0x802 } else { 0x1800 },
        ..Dialog::default()
    }));
    let status = unsafe { query(dialog, iid, out) };
    unsafe { release(dialog) };
    status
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
    unsafe { query_item(path, iid, out) }
}

unsafe fn query_item(path: String, iid: *const u8, out: *mut usize) -> i32 {
    let item = object(Kind::Item(path));
    let status = unsafe { query(item, iid, out) };
    unsafe { release(item) };
    status
}

pub unsafe extern "win64" fn SHCreateItemFromIDList(
    item: *const u16,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Some(path) = (unsafe { crate::shell32::item_id::item_path(item) }) else {
        return INVALID;
    };
    if iid.is_null() {
        return INVALID;
    }
    unsafe { query_item(path, iid, out) }
}

pub unsafe extern "win64" fn SHCreateItemWithParent(
    parent: *const u16, folder: usize, child: *const u16, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if child.is_null() || iid.is_null() {
        return INVALID;
    }
    let mut owned = 0;
    let parent = if parent.is_null() && folder != 0 {
        let status = unsafe { SHGetIDListFromObject(folder, &mut owned) };
        if status < 0 {
            return status;
        }
        owned as *const u16
    } else {
        parent
    };
    let path = unsafe { crate::shell32::child_item_path(parent, child) };
    super::CoTaskMemFree(owned as *mut u8);
    match path {
        Some(path) => unsafe { query_item(path, iid, out) },
        None => INVALID,
    }
}

pub unsafe extern "win64" fn SHCreateShellItem(
    parent: *const u16, folder: usize, child: *const u16, out: *mut usize,
) -> i32 {
    let iid = 0xfe7bc361e2a155bc42eee71843826d1eu128.to_le_bytes();
    unsafe { SHCreateItemWithParent(parent, folder, child, iid.as_ptr(), out) }
}

pub unsafe extern "win64" fn SHGetItemFromObject(
    object: usize, iid: *const u8, out: *mut usize,
) -> i32 {
    use super::bind_context::GuestObject;
    use super::property_store::invoke;
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if object == 0 {
        return NO_INTERFACE;
    }
    if iid.is_null() {
        return INVALID;
    }
    let shell_item = 0xfe7bc361e2a155bc42eee71843826d1eu128.to_le_bytes();
    let mut item = 0;
    let status = unsafe {
        invoke(object, 0, [shell_item.as_ptr() as usize, std::ptr::from_mut(&mut item) as usize, 0])
    };
    if status >= 0 && item != 0 {
        let item = GuestObject(item);
        return unsafe { invoke(item.0, 0, [iid as usize, out as usize, 0]) };
    }
    let mut pidl = 0;
    let status = unsafe { SHGetIDListFromObject(object, &mut pidl) };
    if status < 0 {
        return status;
    }
    let result = unsafe { SHCreateItemFromIDList(pidl as *const u16, iid, out) };
    super::CoTaskMemFree(pidl as *mut u8);
    result
}

pub unsafe extern "win64" fn SHGetIDListFromObject(object: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if object == 0 {
        return NO_INTERFACE;
    }
    let table = unsafe { (object as *const *const usize).read() };
    let query = unsafe { table.read() };
    const SHELL_ITEM: u128 = 0xfe7bc361e2a155bc42eee71843826d1e;
    const PERSIST_FOLDER: u128 = 0x4fea97976000be9511d1175c1ac3d9f0;
    const FOLDER_VIEW: u128 = 0xceb4fa725d327e914519ccc9cde725b0;
    for iid in [
        0xd537684fc0000d8e11d329bd1079acfc_u128, // IPersistIDList
        PERSIST_FOLDER,
        super::drop_data::DATA_OBJECT,
        FOLDER_VIEW,
        SHELL_ITEM,
    ] {
        let mut target = 0usize;
        let status = unsafe { crate::user32::call_guest_win64(
            query, object, iid.to_le_bytes().as_ptr() as usize, &mut target as *mut usize as usize, 0,
        ) } as i32;
        if status < 0 || target == 0 {
            continue;
        }
        let target = super::bind_context::GuestObject(target);
        if iid == super::drop_data::DATA_OBJECT {
            if let Some(bytes) = unsafe { super::drop_data::data_object_pidl(target.0) } {
                let item = super::CoTaskMemAlloc(bytes.len()) as *mut u8;
                if item.is_null() {
                    return 0x8007_000e_u32 as i32;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), item, bytes.len());
                    out.write_unaligned(item as usize);
                }
                return 0;
            }
            let Some(path) = (unsafe { super::drop_data::first_file_path(target.0, true, true) }) else {
                continue;
            };
            let item = crate::shell32::item_id::path_item(&path);
            if item.is_null() {
                return 0x8007_000e_u32 as i32;
            }
            unsafe { out.write_unaligned(item as usize) };
            return 0;
        }
        let target = if iid == FOLDER_VIEW {
            let table = unsafe { (target.0 as *const *const usize).read() };
            let mut folder = 0usize;
            let status = unsafe { crate::user32::call_guest_win64(
                table.add(5).read(), target.0, PERSIST_FOLDER.to_le_bytes().as_ptr() as usize,
                &mut folder as *mut usize as usize, 0,
            ) } as i32;
            if status < 0 || folder == 0 {
                continue;
            }
            super::bind_context::GuestObject(folder)
        } else {
            target
        };
        let mut result = 0usize;
        let status = if iid == SHELL_ITEM {
            let table = unsafe { (target.0 as *const *const usize).read() };
            (unsafe { crate::user32::call_guest_win64(
                table.add(5).read(), target.0, 0x8005_8000, &mut result as *mut usize as usize, 0,
            ) }) as i32
        } else {
            (unsafe { target.call(5, &mut result as *mut usize as usize) }) as i32
        };
        if status < 0 || result == 0 {
            continue;
        }
        if iid == SHELL_ITEM {
            let path = unsafe { mead_rt::wide_to_string(result as *const u16) };
            super::CoTaskMemFree(result as *mut u8);
            let Some(path) = path.filter(|path| !path.is_empty()) else { return INVALID };
            result = crate::shell32::item_id::path_item(&path) as usize;
            if result == 0 {
                return 0x8007_000e_u32 as i32;
            }
        }
        unsafe { out.write_unaligned(result) };
        return status;
    }
    NO_INTERFACE
}

pub unsafe extern "win64" fn SHGetItemFromDataObject(
    data: usize, flags: u32, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if data == 0 || iid.is_null() || flags & !0xf != 0 {
        return INVALID;
    }
    const NO_HDROP: u32 = 2;
    const ONLY_IF_ONE: u32 = 8;
    let Some(path) = (unsafe {
        super::drop_data::first_file_path(data, flags & ONLY_IF_ONE != 0, flags & NO_HDROP == 0)
    }) else {
        return FAIL;
    };
    let path = if flags & 1 != 0 {
        crate::shell32::link_file::shortcut_target(&path).unwrap_or(path)
    } else {
        path
    };
    unsafe { query_item(path, iid, out) }
}

pub unsafe extern "win64" fn SHCreateItemInKnownFolder(
    id: *const u8, flags: u32, name: *const u16, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if id.is_null() || iid.is_null() {
        return INVALID;
    }
    let folder = unsafe { id.cast::<[u8; 16]>().read_unaligned() };
    let path = match crate::shell32::known_folder_path(folder, flags, 0) {
        Ok(path) => path,
        Err(status) => return status as i32,
    };
    if name.is_null() {
        return unsafe { query_item(path.to_owned(), iid, out) };
    }
    let parent = super::bind_context::GuestObject(object(Kind::Item(path.to_owned())));
    unsafe { SHCreateItemFromRelativeName(parent.0, name, 0, iid, out) }
}

pub unsafe extern "win64" fn SHCreateItemFromRelativeName(
    parent: usize, name: *const u16, context: usize, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if parent == 0 || name.is_null() || iid.is_null() {
        return INVALID;
    }
    let handler = SHELL_FOLDER_HANDLER.to_le_bytes();
    let folder_iid = 0x46000000000000c000000000000214e6_u128.to_le_bytes();
    let mut folder = 0;
    let status = unsafe { bind_child_item(parent, context, handler.as_ptr(), folder_iid.as_ptr(), &mut folder) };
    if status < 0 {
        return status;
    }
    if folder == 0 {
        return NO_INTERFACE;
    }
    let folder = super::bind_context::GuestObject(folder);
    let table = unsafe { (folder.0 as *const *const usize).read() };
    type Parse = unsafe extern "win64" fn(
        usize, usize, usize, *const u16, *mut u32, *mut usize, *mut u32,
    ) -> i32;
    let parse: Parse = unsafe { std::mem::transmute(table.add(3).read()) };
    let mut item = 0;
    let status = unsafe {
        parse(folder.0, 0, context, name, std::ptr::null_mut(), &mut item, std::ptr::null_mut())
    };
    if status < 0 {
        return status;
    }
    let result = unsafe { SHCreateItemFromIDList(item as *const u16, iid, out) };
    super::CoTaskMemFree(item as *mut u8);
    result
}

pub unsafe extern "win64" fn SHCreateShellItemArray(
    parent: *const u16, folder: usize, count: u32, children: *const *const u16, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return 0x8000_4003u32 as i32;
    }
    unsafe { out.write_unaligned(0) };
    if parent.is_null() && folder == 0 {
        return 0x8000_4003u32 as i32;
    }
    if count == 0 || children.is_null() {
        return INVALID;
    }
    let mut owned = 0;
    let parent = if parent.is_null() {
        let status = unsafe { SHGetIDListFromObject(folder, &mut owned) };
        if status < 0 {
            return status;
        }
        owned as *const u16
    } else {
        parent
    };
    let result = unsafe { array_from_children(parent, count, children, out) };
    super::CoTaskMemFree(owned as *mut u8);
    result
}

pub unsafe extern "win64" fn SHCreateShellItemArrayFromIDLists(
    count: u32, items: *const *const u16, out: *mut usize,
) -> i32 {
    unsafe { array_from_children(std::ptr::null(), count, items, out) }
}

unsafe fn array_from_children(
    parent: *const u16, count: u32, items: *const *const u16, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if count == 0 || items.is_null() {
        return INVALID;
    }
    let mut paths = Vec::new();
    if paths.try_reserve_exact(count as usize).is_err() {
        return 0x8007_000e_u32 as i32;
    }
    for index in 0..count as usize {
        let item = unsafe { items.add(index).read_unaligned() };
        let Some(path) = (unsafe { crate::shell32::child_item_path(parent, item) }) else {
            return INVALID;
        };
        paths.push(path);
    }
    unsafe { publish(Kind::Array(ShellItems::Paths(paths.into())), out) }
}

pub unsafe extern "win64" fn SHCreateShellItemArrayFromDataObject(
    data: usize, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if data == 0 || iid.is_null() {
        return INVALID;
    }
    if !matches!(unsafe { super::format_guid_raw(iid) }.as_str(), ARRAY_IID | UNKNOWN_IID) {
        return NO_INTERFACE;
    }
    let Some(paths) = (unsafe { super::drop_data::file_paths(data, false, true, usize::MAX) }) else {
        return FAIL;
    };
    unsafe { publish(Kind::Array(ShellItems::Paths(paths.into())), out) }
}

pub unsafe extern "win64" fn SHCreateShellItemArrayFromShellItem(
    item: usize, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if item == 0 || iid.is_null() {
        return INVALID;
    }
    if !matches!(unsafe { super::format_guid_raw(iid) }.as_str(), ARRAY_IID | UNKNOWN_IID) {
        return NO_INTERFACE;
    }
    let item = Arc::new(unsafe { super::bind_context::GuestObject::retain(item) });
    unsafe { publish(Kind::Array(ShellItems::Single(item)), out) }
}

unsafe extern "win64" fn query(this: usize, iid_ptr: *const u8, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let iid = unsafe { super::format_guid_raw(iid_ptr) };
    let object = unsafe { &*(this as *const Object) };
    if matches!(object.kind, Kind::Dialog(_)) {
        let interface = match iid.as_str() {
            CUSTOMIZE_IID => Some(&object.customize),
            DIALOG2_IID => Some(&object.extended),
            _ => None,
        };
        if let Some(interface) = interface {
            unsafe {
                add_ref(this);
                out.write_unaligned(std::ptr::from_ref(interface) as usize);
            }
            return 0;
        }
    }
    let supported = iid == UNKNOWN_IID
        || match &object.kind {
            Kind::Dialog(dialog) => {
                iid == MODAL_IID || iid == DIALOG_IID || iid == if dialog.save { SAVE_IID } else { OPEN_IID }
            }
            Kind::Item(_) => matches!(iid.as_str(), SHELL_IID | SHELL_ITEM2_IID),
            Kind::Array(_) => iid == ARRAY_IID,
            Kind::Enumerator(..) => iid == ENUM_IID,
        };
    mead_rt::log!(format_args!(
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
        if let Kind::Dialog(dialog) = &object.kind {
            for &(_, listener) in &dialog.listeners {
                unsafe { event_method(listener, 2, 0) };
            }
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
    unsafe { show_with(this, |closed| show_dialog(this, closed)) }
}

unsafe fn show_with(this: usize, run: impl FnOnce(&Arc<DialogCancellation>) -> i32) -> i32 {
    let object = this as *const Object;
    let status = unsafe { &(*object).show_status };
    let cancellation = unsafe { &(*object).cancellation };
    let mut active = cancellation.lock().unwrap();
    if status.load(Ordering::Acquire) != DIALOG_IDLE {
        return FAIL;
    }
    let Ok(closed) = DialogCancellation::new().map(Arc::new) else {
        return FAIL;
    };
    *active = Some(closed.clone());
    status.store(DIALOG_SHOWING, Ordering::Release);
    unsafe { add_ref(this) };
    drop(active);

    let result = run(&closed);
    let mut active = cancellation.lock().unwrap();
    let code = status.load(Ordering::Acquire);
    let result = if code == DIALOG_SHOWING {
        result
    } else {
        unsafe { dialog(this) }.result = None;
        code as i32
    };
    *active = None;
    status.store(DIALOG_IDLE, Ordering::Release);
    drop(active);
    unsafe { release(this) };
    result
}

unsafe extern "win64" fn close(this: usize, result: i32) -> i32 {
    let object = this as *const Object;
    let status = unsafe { &(*object).show_status };
    let active = unsafe { &(*object).cancellation }.lock().unwrap();
    if status.load(Ordering::Acquire) != DIALOG_SHOWING {
        return FAIL;
    }
    status.store(i64::from(result), Ordering::Release);
    if let Some(closed) = active.as_ref() {
        closed.cancel();
    }
    0
}

unsafe fn show_dialog(this: usize, closed: &Arc<DialogCancellation>) -> i32 {
    let dialog = unsafe { dialog(this) };
    dialog.result = None;
    let pick_folders = dialog.options & FOS_PICKFOLDERS != 0;
    let multiple = !dialog.save && dialog.options & FOS_ALLOWMULTISELECT != 0;
    mead_rt::log!(format_args!("File dialog Show(save={})", dialog.save));
    let selected = if let Some(path) = std::env::var_os("MEAD_FILE_DIALOG_PATH") {
        let path = PathBuf::from(path);
        if path.is_absolute() {
            Some(vec![path])
        } else {
            crate::storage::host_path(&path.to_string_lossy()).ok().map(|path| vec![path])
        }
    } else {
        let initial = dialog
            .initial_folder()
            .and_then(|path| crate::storage::host_path(&path).ok())
            .filter(|path| !pick_folders || path.is_dir())
            .filter(|path| dialog.in_navigation_root(path, false))
            .or_else(|| dialog.navigation_root.clone())
            .or_else(|| crate::storage::host_path("C:\\").ok());
        let title = if !dialog.title.is_empty() {
            &dialog.title
        } else if pick_folders {
            "Open Folder"
        } else if dialog.save {
            "Save As"
        } else {
            "Open"
        };
        let initial = if let Some(dir) = initial {
            if pick_folders || dialog.name.is_empty() {
                dir.join("").to_string_lossy().into_owned()
            } else {
                dir.join(&dialog.name).to_string_lossy().into_owned()
            }
        } else {
            dialog.name.clone()
        };
        let filters = if pick_folders { Vec::new() } else { dialog.picker_filters() };
        let places: Vec<_> = dialog.places.iter()
            .filter(|(path, _)| dialog.in_navigation_root(path, false))
            .cloned().collect();
        mead_host::linux_dialogs::choose_paths(
            dialog.save && !pick_folders, pick_folders, multiple, title, &initial,
            &filters, &dialog.accept_label, &dialog.cancel_label, dialog.file_name_label.as_deref(),
            &places, Some(closed),
        )
    };
    if closed.is_cancelled() {
        return CANCELLED;
    }
    let Some(selected) = selected else {
        return CANCELLED;
    };
    let Some(results) = selected_paths(dialog, selected, pick_folders, Some(closed)) else {
        return CANCELLED;
    };
    if closed.is_cancelled() {
        return CANCELLED;
    }
    dialog.result = Some(results.clone());
    let listeners = dialog.listeners.clone();
    for (_, listener) in listeners {
        let status = unsafe { event_method(listener, 3, this) } as i32;
        if closed.is_cancelled() {
            return CANCELLED;
        }
        if status != 0 {
            unsafe { self::dialog(this) }.result = None;
            return if status < 0 { status } else { CANCELLED };
        }
    }
    let (options, save) = {
        let dialog = unsafe { self::dialog(this) };
        (dialog.options, dialog.save)
    };
    if !pick_folders && options & FOS_DONTADDTORECENT == 0 {
        for path in results.iter() {
            crate::shell32::recent::record_selected(path, save);
        }
    }
    if let Ok(path) = crate::storage::host_path(&results[0]) {
        let folder = if pick_folders { Some(path.as_path()) } else { path.parent() };
        if let Some(folder) = folder.and_then(|path| crate::user32::dialog_guest_path(path, false)) {
            unsafe { self::dialog(this) }.remember_folder(folder);
        }
    }
    0
}

fn selected_paths(
    dialog: &Dialog,
    selected: Vec<PathBuf>,
    pick_folders: bool,
    closed: Option<&Arc<DialogCancellation>>,
) -> Option<Arc<[String]>> {
    if selected.is_empty() {
        return None;
    }
    let mut results = Vec::with_capacity(selected.len());
    for mut path in selected {
        if dialog.save && path.extension().is_none() && !dialog.extension.is_empty() {
            path.set_extension(&dialog.extension);
        }
        if !dialog.in_navigation_root(&path, dialog.save && !pick_folders) {
            return None;
        }
        if (pick_folders && !path.is_dir()) || (!dialog.save && !pick_folders && !path.is_file()) {
            return None;
        }
        if dialog.save && dialog.options & FOS_OVERWRITEPROMPT != 0 && path.exists()
            && mead_host::linux_dialogs::message_with_close(
                "Save As", &format!("Replace {}?", path.display()), 0x34, closed,
            ) != Some(6)
        {
            return None;
        }
        results.push(crate::user32::dialog_guest_path(&path, dialog.save)?);
    }
    Some(results.into())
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
    let filters: Option<Vec<_>> = (0..count as usize)
        .map(|index| {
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
    let Some(filters) = filters else {
        return INVALID;
    };
    let dialog = unsafe { dialog(this) };
    dialog.file_type = if filters.is_empty() { 0 } else { 1 };
    dialog.filters = filters;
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

unsafe extern "win64" fn set_type(this: usize, index: u32) -> i32 {
    let dialog = unsafe { dialog(this) };
    if dialog.filters.is_empty() {
        return FAIL;
    }
    dialog.file_type = index.clamp(1, dialog.filters.len() as u32);
    0
}

unsafe extern "win64" fn get_type(this: usize, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(dialog(this).file_type) };
    0
}

extern "win64" fn set_filter(_: usize, _: usize) -> i32 {
    // IShellItemFilter was removed from the common dialog in Windows 7.
    NOT_IMPLEMENTED
}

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
text_property!(set_ok_label, accept_label);
text_property!(set_cancel_label, cancel_label);
text_property!(set_extension, extension);

unsafe extern "win64" fn set_file_name_label(this: usize, value: *const u16) -> i32 {
    unsafe { dialog(this) }.file_name_label = unsafe { mead_rt::wide_to_string(value) };
    0
}

unsafe fn item_folder(item: *const Object) -> Option<String> {
    let item = unsafe { item.as_ref() }?;
    if item.table != ITEM_TABLE.as_ptr() {
        return None;
    }
    match &item.kind {
        Kind::Item(path) => Some(path.clone()),
        _ => None,
    }
}

unsafe extern "win64" fn set_default_folder(this: usize, item: *const Object) -> i32 {
    if item.is_null() {
        unsafe { dialog(this) }.default_folder = None;
        return 0;
    }
    let Some(path) = (unsafe { item_folder(item) }) else {
        return INVALID;
    };
    unsafe { dialog(this) }.default_folder = Some(path);
    0
}

unsafe extern "win64" fn set_folder(this: usize, item: *const Object) -> i32 {
    let Some(path) = (unsafe { item_folder(item) }) else {
        return INVALID;
    };
    unsafe { dialog(this) }.folder = Some(path);
    0
}

unsafe fn shell_item_path(item: usize) -> Result<String, i32> {
    if item == 0 {
        return Err(INVALID);
    }
    const SIGDN_FILESYSPATH: usize = 0x8005_8000;
    let table = unsafe { (item as *const *const usize).read() };
    let get_display_name = unsafe { table.add(5).read() };
    let mut text = 0usize;
    let status = unsafe {
        crate::user32::call_guest_win64(
            get_display_name, item, SIGDN_FILESYSPATH, std::ptr::from_mut(&mut text) as usize, 0,
        )
    } as i32;
    if status < 0 {
        return Err(status);
    }
    let path = unsafe { mead_rt::wide_to_string(text as *const u16) };
    super::CoTaskMemFree(text as *mut u8);
    path.ok_or(INVALID)
}

unsafe extern "win64" fn add_place(this: usize, item: usize, placement: u32) -> i32 {
    if placement > 1 {
        return INVALID;
    }
    let path = match unsafe { shell_item_path(item) }.and_then(|path| {
        crate::storage::host_path(&path).map_err(|error| (0x8007_0000 | crate::storage::file_error(&error)) as i32)
    }) {
        Ok(path) if path.is_dir() => path,
        Ok(_) => return INVALID,
        Err(status) => return status,
    };
    let places = &mut unsafe { dialog(this) }.places;
    places.retain(|(existing, _)| existing != &path);
    places.push((path, placement == 1)); // FDAP_TOP
    0
}

unsafe extern "win64" fn set_save_as_item(this: usize, item: usize) -> i32 {
    let path = match unsafe { shell_item_path(item) } {
        Ok(path) => path,
        Err(status) => return status,
    };
    let host = match crate::storage::host_path(&path) {
        Ok(host) => host,
        Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    };
    let Some(name) = host.file_name().and_then(|name| name.to_str()) else { return INVALID };
    let Some(folder) = host.parent().and_then(|parent| crate::user32::dialog_guest_path(parent, false))
    else {
        return INVALID;
    };
    let state = unsafe { dialog(this) };
    state.folder = Some(folder);
    state.name = name.to_owned();
    0
}

unsafe fn write_text(text: &str, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    let address = super::CoTaskMemAlloc(units.len() * 2);
    if address == 0 {
        unsafe { out.write_unaligned(0) };
        return 0x8007_000eu32 as i32; // E_OUTOFMEMORY
    }
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
        out.write_unaligned(address);
    }
    0
}

unsafe extern "win64" fn get_name(this: usize, out: *mut usize) -> i32 {
    unsafe { write_text(&dialog(this).name, out) }
}

const DATA_OBJECT_HANDLER: u128 = 0xc4e84f0c39d5e683455ced24b8c0bd9f;
const SHELL_FOLDER_HANDLER: u128 = 0xd537684fc0003a8e11d3f5593981e224;

unsafe extern "win64" fn item_bind(
    this: usize,
    context: usize,
    handler: *const u8,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if handler.is_null() || iid.is_null() {
        return INVALID;
    }
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    const ENUM_ITEMS_HANDLER: u128 = 0x398086845ed15aaa4924285094f60519;
    const SHELL_UI_OBJECT_HANDLER: u128 = 0xd537684fc0003a8e11d3f5593981e225;
    const STREAM_HANDLER: u128 = 0x83cbc416ca9217a4499a7c101cebb3ab;
    match unsafe { handler.cast::<u128>().read_unaligned() } {
        SHELL_FOLDER_HANDLER => return unsafe {
            crate::shell32::folder::bind_filesystem_folder(path, iid, out)
        },
        SHELL_UI_OBJECT_HANDLER
            if unsafe { iid.cast::<u128>().read_unaligned() } == super::drop_data::DATA_OBJECT =>
        {
            return unsafe { super::drop_data::create(std::slice::from_ref(path), iid, out) };
        }
        DATA_OBJECT_HANDLER => return unsafe { super::drop_data::create(std::slice::from_ref(path), iid, out) },
        PROPERTY_STORE_HANDLER => return unsafe { super::property_store::open(path, iid, out) },
        STREAM_HANDLER => return unsafe { super::file_stream::open(path, context, iid, out) },
        ENUM_ITEMS_HANDLER => {}
        _ => return NO_INTERFACE,
    }
    if !matches!(unsafe { super::format_guid_raw(iid) }.as_str(), ENUM_IID | UNKNOWN_IID) {
        return NO_INTERFACE;
    }
    let entries = match crate::storage::host_path(path).and_then(std::fs::read_dir) {
        Ok(entries) => entries,
        Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    };
    let separator = if path.starts_with('/') { '/' } else { '\\' };
    let parent = path.trim_end_matches(['/', '\\']);
    let mut children = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return (0x8007_0000 | crate::storage::file_error(&error)) as i32,
        };
        let filename = entry.file_name();
        if let Some(name) = filename.to_str().filter(|name| !name.contains('\\')) {
            children.push(format!("{parent}{separator}{name}"));
        }
    }
    children.sort_unstable();
    unsafe { publish(Kind::Enumerator(ShellItems::Paths(children.into()), Mutex::new(0)), out) }
}

unsafe extern "win64" fn item_parent(this: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let path = path.replace('/', "\\");
    let Some((parent, _)) = path.trim_end_matches('\\').rsplit_once('\\') else {
        return INVALID;
    };
    let parent = if parent.ends_with(':') || parent.is_empty() {
        format!("{parent}\\")
    } else {
        parent.to_owned()
    };
    unsafe { publish(Kind::Item(parent), out) }
}

unsafe extern "win64" fn item_attributes(this: usize, mask: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let attributes = match path_attributes(path, mask) {
        Ok(attributes) => attributes,
        Err(status) => return status,
    };
    unsafe { out.write_unaligned(attributes) };
    i32::from(attributes != mask)
}

fn path_attributes(path: &str, mask: u32) -> Result<u32, i32> {
    let metadata = crate::shell32::folder::host_metadata(path)
        .map_err(|error| (0x8007_0000 | crate::storage::file_error(&error)) as i32)?;
    Ok(crate::shell32::folder::item_attributes(path, &metadata) & mask)
}

unsafe extern "win64" fn item_compare(
    this: usize,
    other: usize,
    hint: u32,
    order: *mut i32,
) -> i32 {
    if other == 0 || order.is_null() {
        return INVALID;
    }
    unsafe { order.write_unaligned(0) };
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    type GetDisplayName = unsafe extern "win64" fn(usize, u32, *mut usize) -> i32;
    let table = unsafe { (other as *const *const usize).read() };
    let get_name: GetDisplayName = unsafe { std::mem::transmute(table.add(5).read()) };
    let compare_name = |form| {
        let mut name = 0;
        let status = unsafe { get_name(other, form, &mut name) };
        if status < 0 {
            return Err(status);
        }
        let text = unsafe { mead_rt::wide_to_string(name as *const u16) };
        super::CoTaskMemFree(name as *mut u8);
        let text = text.ok_or(INVALID)?;
        Ok(path.to_lowercase().cmp(&text.to_lowercase()) as i32)
    };
    let comparison = compare_name(0x8004_c000).and_then(|result| {
        if result != 0 && hint & 0x2000_0000 != 0 {
            compare_name(0x8005_8000)
        } else {
            Ok(result)
        }
    });
    match comparison {
        Ok(result) => {
            unsafe { order.write_unaligned(result) };
            i32::from(result != 0)
        }
        Err(status) => status,
    }
}

unsafe extern "win64" fn display_name(this: usize, form: u32, out: *mut usize) -> i32 {
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    unsafe { filesystem_display_name(path, form, out) }
}

pub(crate) unsafe fn filesystem_display_name(path: &str, form: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    match filesystem_display_name_text(path, form) {
        Ok(text) => unsafe { write_text(&text, out) },
        Err(status) => status,
    }
}

pub fn filesystem_display_name_text(path: &str, form: u32) -> Result<std::borrow::Cow<'_, str>, i32> {
    use std::borrow::Cow;
    let trimmed = path.trim_end_matches(['\\', '/']);
    let name = trimmed.rsplit(['\\', '/']).next().filter(|name| !name.is_empty()).unwrap_or(path);
    match form {
        // Normal display and parent-relative forms use the final component.
        0 | 0x8001_8001 | 0x8003_1001 | 0x8007_c001 | 0x8008_0001 | 0x8009_4001 => Ok(Cow::Borrowed(name)),
        0x8005_8000 | 0x8002_8000 | 0x8004_c000 => Ok(Cow::Borrowed(path)),
        0x8006_8000 => Ok(Cow::Owned(crate::storage::url_from_path(path).0)),
        _ => Err(NOT_IMPLEMENTED),
    }
}

unsafe extern "win64" fn get_result(this: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if unsafe { (*(this as *const Object)).show_status.load(Ordering::Acquire) } > DIALOG_SHOWING {
        return FAIL;
    }
    match unsafe { dialog(this) }.result.as_deref() {
        Some([path]) => unsafe { publish(Kind::Item(path.clone()), out) },
        _ => FAIL,
    }
}

unsafe extern "win64" fn get_current_selection(this: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if unsafe { (*(this as *const Object)).show_status.load(Ordering::Acquire) } > DIALOG_SHOWING {
        return FAIL;
    }
    match unsafe { dialog(this) }.result.as_deref().and_then(|paths| paths.first()) {
        Some(path) => unsafe { publish(Kind::Item(path.clone()), out) },
        None => FAIL,
    }
}

unsafe extern "win64" fn set_properties(this: usize, store: usize) -> i32 {
    if store == 0 {
        return INVALID;
    }
    let store = Arc::new(unsafe { super::bind_context::GuestObject::retain(store) });
    let previous = unsafe { dialog(this) }.default_properties.replace(store);
    drop(previous);
    0
}

unsafe extern "win64" fn set_collected_properties(this: usize, list: usize, _: i32) -> i32 {
    let list = (list != 0).then(|| Arc::new(unsafe { super::bind_context::GuestObject::retain(list) }));
    let previous = unsafe { dialog(this) }.collected_properties.replace(list);
    drop(previous);
    0
}

unsafe extern "win64" fn get_properties(this: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let dialog = unsafe { dialog(this) };
    let Some(list) = dialog.collected_properties.clone() else {
        return FAIL;
    };
    let source = dialog.default_properties.clone();
    unsafe {
        super::property_store::snapshot_for_dialog(
            list.as_deref().map_or(0, |list| list.0),
            source.as_deref().map_or(0, |store| store.0),
            out,
        )
    }
}

unsafe fn query_shell_item2(item: usize) -> Result<super::bind_context::GuestObject, i32> {
    let iid = 0x930c3160189b2eab4307919f7e9fb0d3u128.to_le_bytes();
    let mut item2 = 0;
    let status = unsafe {
        super::property_store::invoke(
            item, 0, [iid.as_ptr() as usize, std::ptr::from_mut(&mut item2) as usize, 0],
        )
    };
    if status < 0 {
        return Err(status);
    }
    if item2 == 0 {
        return Err(NO_INTERFACE);
    }
    Ok(super::bind_context::GuestObject(item2))
}

unsafe extern "win64" fn apply_properties(
    _: usize, item: usize, source: usize, _: usize, sink: usize,
) -> i32 {
    use super::{bind_context::GuestObject, property_store};
    use property_store::invoke;

    if item == 0 || source == 0 {
        return INVALID;
    }
    if sink != 0 {
        let status = unsafe { invoke(sink, 3, [0; 3]) }; // StartOperations
        if status < 0 {
            return status;
        }
    }
    let status = (|| {
        if let Some(path) = unsafe { item_folder(item as *const Object) } {
            return unsafe { property_store::apply_to_path(source, &path) };
        }
        let item2 = match unsafe { query_shell_item2(item) } {
            Ok(item) => item,
            Err(status) => return status,
        };
        let iid = property_store::PROPERTY_STORE.to_le_bytes();
        let mut destination = 0;
        let status = unsafe {
            invoke(item2.0, 8, [2, iid.as_ptr() as usize, std::ptr::from_mut(&mut destination) as usize])
        }; // GetPropertyStore(GPS_READWRITE)
        if status < 0 {
            return status;
        }
        if destination == 0 {
            return NO_INTERFACE;
        }
        let destination = GuestObject(destination);
        unsafe { property_store::apply_to_store(source, destination.0) }
    })();
    if sink != 0 {
        unsafe { invoke(sink, 4, [status as u32 as usize, 0, 0]) }; // FinishOperations
    }
    status
}

unsafe extern "win64" fn get_results(this: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if unsafe { (*(this as *const Object)).show_status.load(Ordering::Acquire) } > DIALOG_SHOWING {
        return FAIL;
    }
    let Some(paths) = (unsafe { dialog(this) }).result.clone() else {
        return FAIL;
    };
    unsafe { publish(Kind::Array(ShellItems::Paths(paths)), out) }
}

unsafe extern "win64" fn count(this: usize, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let Kind::Array(paths) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    unsafe { out.write_unaligned(paths.len() as u32) };
    0
}

unsafe extern "win64" fn at(this: usize, index: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Kind::Array(paths) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let Some(item) = (unsafe { paths.get(index as usize) }) else {
        return INVALID;
    };
    unsafe { out.write_unaligned(item) };
    0
}

unsafe fn bind_child_item(
    item: usize, context: usize, handler: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    let table = unsafe { (item as *const *const usize).read() };
    type Bind = unsafe extern "win64" fn(usize, usize, *const u8, *const u8, *mut usize) -> i32;
    let bind: Bind = unsafe { std::mem::transmute(table.add(3).read()) };
    unsafe { bind(item, context, handler, iid, out) }
}

unsafe extern "win64" fn array_bind(
    this: usize, context: usize, handler: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if handler.is_null() || iid.is_null() {
        return INVALID;
    }
    if unsafe { handler.cast::<u128>().read_unaligned() } != DATA_OBJECT_HANDLER {
        return NO_INTERFACE;
    }
    match unsafe { &(*(this as *const Object)).kind } {
        Kind::Array(ShellItems::Paths(paths)) if !paths.is_empty() => {
            unsafe { super::drop_data::create(paths, iid, out) }
        }
        Kind::Array(ShellItems::Single(item)) => {
            unsafe { bind_child_item(item.0, context, handler, iid, out) }
        }
        _ => NO_INTERFACE,
    }
}

unsafe extern "win64" fn array_property_store(this: usize, flags: u32, iid: *const u8, out: *mut usize) -> i32 {
    if let Err(status) = unsafe { super::property_store::validate_request(flags, iid, out) } {
        return status;
    }
    let Kind::Array(items) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    match items {
        ShellItems::Paths(paths) => unsafe { super::property_store::open_array(paths, flags, iid, out) },
        ShellItems::Single(item) => {
            let handler = PROPERTY_STORE_HANDLER.to_le_bytes();
            unsafe { bind_child_item(item.0, 0, handler.as_ptr(), iid, out) }
        }
    }
}

unsafe extern "win64" fn array_property_descriptions(
    this: usize, key: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if key.is_null() || iid.is_null() {
        return INVALID;
    }
    let paths = match unsafe { &(*(this as *const Object)).kind } {
        Kind::Array(ShellItems::Paths(paths)) => paths,
        Kind::Array(ShellItems::Single(item)) => {
            let item2 = match unsafe { query_shell_item2(item.0) } {
                Ok(item) => item,
                Err(status) => return status,
            };
            return unsafe {
                super::property_store::invoke(item2.0, 11, [key as usize, iid as usize, out as usize])
            };
        }
        _ => return NO_INTERFACE,
    };
    unsafe { filesystem_property_descriptions(paths, key, iid, out) }
}

pub unsafe fn filesystem_property_descriptions(
    paths: &[String], key: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if key.is_null() || iid.is_null() {
        return INVALID;
    }
    const PROPERTY_LIST_FORMAT: u128 = 0x1b214ce2c7ae258248fea406c9944a21;
    const NONPERSONAL_FORMAT: u128 = 0x8c66a98a30d23fb2493f082e49d1091f;
    const NOT_FOUND: i32 = 0x8007_0490u32 as i32;
    const FILESYSTEM_DETAILS: &str = concat!(
        "prop:System.FileName;System.FileExtension;System.ItemPathDisplay;System.Size;",
        "System.FileAttributes;System.DateModified;System.DateCreated;System.DateAccessed"
    );
    const SUMMARY: &str = "prop:System.FileName;System.Size;System.DateModified";
    if paths.is_empty() {
        return NOT_FOUND;
    }
    let format = unsafe { key.cast::<u128>().read_unaligned() };
    let id = unsafe { key.add(16).cast::<u32>().read_unaligned() };
    // These are the defaults for Mead's filesystem items. Each list only
    // references properties exposed by the filesystem property store.
    let (value, default) = match (format, id) {
        (PROPERTY_LIST_FORMAT, 2) => ("FullDetails", FILESYSTEM_DETAILS),
        (PROPERTY_LIST_FORMAT, 3) => ("TileInfo", SUMMARY),
        (PROPERTY_LIST_FORMAT, 4) => ("InfoTip", SUMMARY),
        (PROPERTY_LIST_FORMAT, 5) => ("QuickTip", "prop:System.FileName"),
        (PROPERTY_LIST_FORMAT, 6) => ("PreviewTitle", "prop:System.FileName"),
        (PROPERTY_LIST_FORMAT, 8) => ("PreviewDetails", SUMMARY),
        (PROPERTY_LIST_FORMAT, 9) => ("ExtendedTileInfo", SUMMARY),
        (PROPERTY_LIST_FORMAT, 10) => ("FileOperationPrompt", SUMMARY),
        (PROPERTY_LIST_FORMAT, 11) => ("ConflictPrompt", SUMMARY),
        (PROPERTY_LIST_FORMAT, 13) => ("ContentViewModeForBrowse", SUMMARY),
        (PROPERTY_LIST_FORMAT, 14) => ("ContentViewModeForSearch", SUMMARY),
        (NONPERSONAL_FORMAT, 100) => ("NonPersonal", FILESYSTEM_DETAILS),
        _ => return NOT_FOUND,
    };
    let mut lists = std::collections::HashMap::new();
    let mut intersection: Option<Vec<String>> = None;
    for path in paths.iter() {
        let filename = path.rsplit(['\\', '/']).next().unwrap_or_default();
        let extension = std::path::Path::new(filename).extension()
            .and_then(|extension| extension.to_str())
            .filter(|extension| !extension.is_empty())
            .map(|extension| format!(".{}", extension.to_ascii_lowercase()));
        let list = lists.entry(extension).or_insert_with_key(|extension| {
            let registry = crate::shell32::association_registry_string;
            let registered = extension.as_deref().and_then(|extension| {
                registry(extension, "").filter(|class| !class.is_empty())
                    .and_then(|class| registry(&class, value))
                    .or_else(|| registry(extension, value))
                    .or_else(|| registry(&format!(r"SystemFileAssociations\{extension}"), value))
            });
            registered.filter(|text| text.get(..5).is_some_and(|prefix| prefix.eq_ignore_ascii_case("prop:")))
                .unwrap_or_else(|| default.to_owned())
        });
        let names = list[5..].split(';').map(str::trim).filter(|name| !name.is_empty());
        if let Some(common) = intersection.as_mut() {
            common.retain(|name| names.clone().any(|candidate| {
                name.trim_start_matches('*').eq_ignore_ascii_case(candidate.trim_start_matches('*'))
            }));
        } else {
            intersection = Some(names.map(str::to_owned).collect());
        }
    }
    let text = format!("prop:{}", intersection.unwrap_or_default().join(";"));
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    unsafe { super::property_store::PSGetPropertyDescriptionListFromString(wide.as_ptr(), iid, out) }
}

unsafe extern "win64" fn array_attributes(this: usize, flags: u32, mask: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let Kind::Array(paths) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let paths = match paths {
        ShellItems::Paths(paths) => paths,
        ShellItems::Single(item) => {
            let table = unsafe { (item.0 as *const *const usize).read() };
            let method = unsafe { table.add(6).read() };
            return unsafe { crate::user32::call_guest_win64(method, item.0, mask as usize, out as usize, 0) } as i32;
        }
    };
    match filesystem_array_attributes(paths, flags, mask) {
        Ok(attributes) => {
            unsafe { out.write_unaligned(attributes) };
            i32::from(attributes != mask)
        }
        Err(status) => status,
    }
}

pub fn filesystem_array_attributes(paths: &[String], flags: u32, mask: u32) -> Result<u32, i32> {
    const AND: u32 = 1;
    const OR: u32 = 2;
    const ALL_ITEMS: u32 = 0x4000;
    let mode = flags & 3;
    if paths.len() > 1 && !matches!(mode, AND | OR) {
        return Err(INVALID);
    }
    let mut attributes = 0;
    for (index, path) in paths.iter().enumerate() {
        let current = match path_attributes(path, mask) {
            Ok(current) => current,
            Err(status) => return Err(status),
        };
        attributes = match (index, mode) {
            (0, _) => current,
            (_, AND) => attributes & current,
            (_, OR) => attributes | current,
            _ => unreachable!(),
        };
        if flags & ALL_ITEMS == 0
            && ((mode == AND && attributes == 0) || (mode == OR && attributes == mask))
        {
            break;
        }
    }
    Ok(attributes)
}

unsafe extern "win64" fn enum_items(this: usize, out: *mut usize) -> i32 {
    let Kind::Array(paths) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    unsafe { publish(Kind::Enumerator(paths.clone(), Mutex::new(0)), out) }
}

unsafe extern "win64" fn enum_next(
    this: usize,
    requested: u32,
    out: *mut usize,
    fetched: *mut u32,
) -> i32 {
    if out.is_null() || (fetched.is_null() && requested != 1) {
        return INVALID;
    }
    let Kind::Enumerator(paths, cursor) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let paths = paths.clone();
    let (start, count) = {
        let mut cursor = cursor.lock().unwrap();
        let start = *cursor;
        let count = (requested as usize).min(paths.len() - start);
        *cursor += count;
        (start, count)
    };
    for index in 0..count {
        let item = unsafe { paths.get(start + index) }.unwrap();
        unsafe { out.add(index).write_unaligned(item) };
    }
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(count as u32) };
    }
    i32::from(count == 0)
}

unsafe extern "win64" fn enum_skip(this: usize, requested: u32) -> i32 {
    let Kind::Enumerator(paths, cursor) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let mut cursor = cursor.lock().unwrap();
    let count = (requested as usize).min(paths.len() - *cursor);
    *cursor += count;
    i32::from(count != requested as usize)
}

unsafe extern "win64" fn enum_reset(this: usize) -> i32 {
    let Kind::Enumerator(_, cursor) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    *cursor.lock().unwrap() = 0;
    0
}

unsafe extern "win64" fn enum_clone(this: usize, out: *mut usize) -> i32 {
    let Kind::Enumerator(paths, cursor) = (unsafe { &(*(this as *const Object)).kind }) else {
        return INVALID;
    };
    let position = *cursor.lock().unwrap();
    unsafe { publish(Kind::Enumerator(paths.clone(), Mutex::new(position)), out) }
}

unsafe extern "win64" fn get_folder(this: usize, out: *mut usize) -> i32 {
    let path = unsafe { dialog(this) }
        .initial_folder()
        .unwrap_or_else(|| "C:\\".into());
    unsafe { publish(Kind::Item(path), out) }
}

unsafe extern "win64" fn set_client_guid(this: usize, guid: *const u128) -> i32 {
    if guid.is_null() {
        return INVALID;
    }
    unsafe { dialog(this) }.client_guid = Some(unsafe { guid.read_unaligned() });
    0
}

unsafe extern "win64" fn clear_client_data(this: usize) -> i32 {
    let Some(name) = (unsafe { dialog(this) }).settings_name() else {
        return 0;
    };
    match crate::advapi32::remove_registry_value(DIALOG_FOLDERS, &name) {
        Ok(()) => 0,
        Err(error) => (0x8007_0000 | error as u32) as i32,
    }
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
        (14, get_current_selection as *const ()),
        (6, get_type as *const ()),
        (9, set_options as *const ()),
        (10, get_options as *const ()),
        (11, set_default_folder as *const ()),
        (12, set_folder as *const ()),
        (13, get_folder as *const ()),
        (15, set_name as *const ()),
        (16, get_name as *const ()),
        (17, set_title as *const ()),
        (18, set_ok_label as *const ()),
        (19, set_file_name_label as *const ()),
        (20, get_result as *const ()),
        (21, add_place as *const ()),
        (22, set_extension as *const ()),
        (23, close as *const ()),
        (24, set_client_guid as *const ()),
        (25, clear_client_data as *const ()),
        (26, set_filter as *const ()),
    ] {
        table[index] = method as usize;
    }
    table
}

static OPEN_TABLE: LazyLock<[usize; 29]> = LazyLock::new(|| {
    let mut table = dialog_table();
    table[27] = get_results as *const () as usize;
    // Zenity exposes the selection when it returns, including during OnFileOk.
    table[28] = get_results as *const () as usize;
    table
});
static SAVE_TABLE: LazyLock<[usize; 32]> = LazyLock::new(|| {
    let mut table = dialog_table();
    table[27] = set_save_as_item as *const () as usize;
    table[28] = set_properties as *const () as usize;
    table[29] = set_collected_properties as *const () as usize;
    table[30] = get_properties as *const () as usize;
    table[31] = apply_properties as *const () as usize;
    table
});
unsafe fn item_path<'a>(this: usize) -> &'a String {
    let Kind::Item(path) = (unsafe { &(*(this as *const Object)).kind }) else {
        unreachable!();
    };
    path
}

unsafe extern "win64" fn item_store(this: usize, flags: u32, iid: *const u8, out: *mut usize) -> i32 {
    unsafe { super::property_store::open_array(std::slice::from_ref(item_path(this)), flags, iid, out) }
}

unsafe extern "win64" fn item_store_with_factory(
    this: usize, flags: u32, _: usize, iid: *const u8, out: *mut usize,
) -> i32 {
    unsafe { item_store(this, flags, iid, out) }
}

unsafe extern "win64" fn item_store_for_keys(
    this: usize, keys: *const u8, count: u32, flags: u32, iid: *const u8, out: *mut usize,
) -> i32 {
    unsafe { super::property_store::open_for_keys(item_path(this), keys, count, flags, iid, out) }
}

unsafe extern "win64" fn item_descriptions(
    this: usize, key: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if key.is_null() || iid.is_null() {
        return INVALID;
    }
    unsafe { filesystem_property_descriptions(std::slice::from_ref(item_path(this)), key, iid, out) }
}

unsafe extern "win64" fn item_update(this: usize, _: usize) -> i32 {
    // Properties are read fresh on each request.
    match crate::storage::host_path(unsafe { item_path(this) }).and_then(std::fs::metadata) {
        Ok(_) => 0,
        Err(error) => (0x8007_0000 | crate::storage::file_error(&error)) as i32,
    }
}

unsafe extern "win64" fn item_property(this: usize, key: *const u8, out: *mut u8) -> i32 {
    unsafe { super::property_store::read_item_property(item_path(this), key, out) }
}

macro_rules! typed_item_property {
    ($method:ident, $ty:ty, $conversion:path $(, $extra:expr)*) => {
        unsafe extern "win64" fn $method(this: usize, key: *const u8, out: *mut $ty) -> i32 {
            if out.is_null() {
                return INVALID;
            }
            unsafe { out.write_unaligned(<$ty>::default()) };
            let mut value = [0u8; 24];
            let status = unsafe { item_property(this, key, value.as_mut_ptr()) };
            if status < 0 {
                return status;
            }
            let status = unsafe { $conversion(value.as_ptr() $(, $extra)*, out) };
            super::PropVariantClear(value.as_mut_ptr());
            status
        }
    };
}

unsafe fn item_variant_to_clsid(value: *const u8, out: *mut u128) -> i32 {
    if unsafe { value.cast::<u16>().read_unaligned() } != 72 { // VT_CLSID
        return 0x8002_0005u32 as i32;
    }
    let guid = unsafe { value.add(8).cast::<*const u128>().read_unaligned() };
    if guid.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(guid.read_unaligned()) };
    0
}

typed_item_property!(item_clsid, u128, item_variant_to_clsid);
typed_item_property!(item_file_time, u64, super::PropVariantToFileTime, 0);
typed_item_property!(item_int32, i32, super::PropVariantToInt32);
typed_item_property!(item_string, usize, super::PropVariantToStringAlloc);
typed_item_property!(item_uint32, u32, super::PropVariantToUInt32);
typed_item_property!(item_uint64, u64, super::PropVariantToUInt64);
typed_item_property!(item_bool, i32, super::PropVariantToBoolean);

static ITEM_TABLE: LazyLock<[usize; 21]> = LazyLock::new(|| {
    [
        query as *const (),
        add_ref as *const (),
        release as *const (),
        item_bind as *const (),
        item_parent as *const (),
        display_name as *const (),
        item_attributes as *const (),
        item_compare as *const (),
        item_store as *const (),
        item_store_with_factory as *const (),
        item_store_for_keys as *const (),
        item_descriptions as *const (),
        item_update as *const (),
        item_property as *const (),
        item_clsid as *const (),
        item_file_time as *const (),
        item_int32 as *const (),
        item_string as *const (),
        item_uint32 as *const (),
        item_uint64 as *const (),
        item_bool as *const (),
    ]
    .map(|method| method as usize)
});
static ARRAY_TABLE: LazyLock<[usize; 10]> = LazyLock::new(|| {
    [
        query as *const (),
        add_ref as *const (),
        release as *const (),
        array_bind as *const (),
        array_property_store as *const (),
        array_property_descriptions as *const (),
        array_attributes as *const (),
        count as *const (),
        at as *const (),
        enum_items as *const (),
    ]
    .map(|method| method as usize)
});

static ENUM_TABLE: LazyLock<[usize; 7]> = LazyLock::new(|| {
    [
        query as *const (),
        add_ref as *const (),
        release as *const (),
        enum_next as *const (),
        enum_skip as *const (),
        enum_reset as *const (),
        enum_clone as *const (),
    ]
    .map(|method| method as usize)
});

fn customize_owner(this: usize) -> usize {
    this - std::mem::offset_of!(Object, customize)
}

unsafe extern "win64" fn customize_query(this: usize, iid: *const u8, out: *mut usize) -> i32 {
    unsafe { query(customize_owner(this), iid, out) }
}

unsafe extern "win64" fn customize_add_ref(this: usize) -> u32 {
    unsafe { add_ref(customize_owner(this)) }
}

unsafe extern "win64" fn customize_release(this: usize) -> u32 {
    unsafe { release(customize_owner(this)) }
}

macro_rules! extended_vtable {
    ($($method:ident ($($arg:ident: $ty:ty),*) -> $result:ty),+ $(,)?) => {
        static EXTENDED_TABLE: LazyLock<[usize; 29]> = LazyLock::new(|| {
            $(
                mod $method {
                    use super::*;
                    #[allow(unused_unsafe)]
                    pub unsafe extern "win64" fn invoke(this: usize $(, $arg: $ty)*) -> $result {
                        let owner = this - std::mem::offset_of!(Object, extended);
                        unsafe { super::$method(owner $(, $arg)*) }
                    }
                }
            )+
            [$($method::invoke as *const () as usize),+]
        });
    };
}

unsafe extern "win64" fn navigation_root(this: usize, item: usize) -> i32 {
    let root = if item == 0 {
        None
    } else {
        let path = match unsafe { shell_item_path(item) } {
            Ok(path) => path,
            Err(status) => return status,
        };
        match crate::storage::host_path(&path).and_then(|path| path.canonicalize()) {
            Ok(path) if path.is_dir() => Some(path),
            _ => return INVALID,
        }
    };
    unsafe { dialog(this) }.navigation_root = root;
    0
}

extended_vtable!(
    query(iid_ptr: *const u8, out: *mut usize) -> i32,
    add_ref() -> u32,
    release() -> u32,
    show(_parent: usize) -> i32,
    types(count: u32, filters: *const Filter) -> i32,
    set_type(index: u32) -> i32,
    get_type(out: *mut u32) -> i32,
    advise(listener: usize, cookie: *mut u32) -> i32,
    unadvise(cookie: u32) -> i32,
    set_options(value: u32) -> i32,
    get_options(out: *mut u32) -> i32,
    set_default_folder(item: *const Object) -> i32,
    set_folder(item: *const Object) -> i32,
    get_folder(out: *mut usize) -> i32,
    get_current_selection(out: *mut usize) -> i32,
    set_name(value: *const u16) -> i32,
    get_name(out: *mut usize) -> i32,
    set_title(value: *const u16) -> i32,
    set_ok_label(value: *const u16) -> i32,
    set_file_name_label(value: *const u16) -> i32,
    get_result(out: *mut usize) -> i32,
    add_place(item: usize, placement: u32) -> i32,
    set_extension(value: *const u16) -> i32,
    close(result: i32) -> i32,
    set_client_guid(guid: *const u128) -> i32,
    clear_client_data() -> i32,
    set_filter(item: usize) -> i32,
    set_cancel_label(value: *const u16) -> i32,
    navigation_root(item: usize) -> i32,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_selection_can_traverse_a_relative_shortcut() {
        let directory = std::env::temp_dir().join(format!("mead-selection-link-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let shortcut = directory.join("shortcut.lnk");
        let target = directory.join("target.txt");
        std::fs::write(&target, b"target").unwrap();
        let mut bytes = vec![0; 76];
        bytes[..4].copy_from_slice(&76u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&0x46000000000000c00000000000021401u128.to_le_bytes());
        bytes[20..24].copy_from_slice(&0x88u32.to_le_bytes());
        let units: Vec<_> = "target.txt".encode_utf16().collect();
        bytes.extend((units.len() as u16).to_le_bytes());
        bytes.extend(units.into_iter().flat_map(u16::to_le_bytes));
        bytes.extend([0; 4]);
        std::fs::write(&shortcut, bytes).unwrap();

        unsafe {
            let mut data = 0;
            assert_eq!(super::super::drop_data::create(
                &[shortcut.to_str().unwrap().to_owned()],
                super::super::drop_data::DATA_OBJECT.to_le_bytes().as_ptr(), &mut data,
            ), 0);
            let data = super::super::bind_context::GuestObject(data);
            let iid = 0xfe7bc361e2a155bc42eee71843826d1eu128.to_le_bytes();
            for (flags, expected) in [(0, &shortcut), (1, &target)] {
                let mut item = 0;
                assert_eq!(SHGetItemFromDataObject(data.0, flags, iid.as_ptr(), &mut item), 0);
                let Kind::Item(path) = &(*(item as *const Object)).kind else {
                    panic!("expected a filesystem shell item");
                };
                assert_eq!(path, expected.to_str().unwrap());
                assert_eq!(release(item), 0);
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn shell_item_with_parent_resolves_relative_child_pidl() {
        let pidl = |path: &str| {
            crate::shell32::filesystem_item_units(&path.encode_utf16().collect::<Vec<_>>()).unwrap()
        };
        let parent = pidl(r"C:\Files");
        let child = pidl("example.txt");
        let mut output = 0;
        unsafe {
            assert_eq!(SHCreateShellItem(parent.as_ptr(), 0, child.as_ptr(), &mut output), 0);
            let Kind::Item(path) = &(*(output as *const Object)).kind else {
                panic!("expected a filesystem shell item");
            };
            assert_eq!(path, r"C:\Files\example.txt");
            assert_eq!(release(output), 0);
            let children = [child.as_ptr()];
            assert_eq!(SHCreateShellItemArray(parent.as_ptr(), 0, 1, children.as_ptr(), &mut output), 0);
            let array = output;
            assert_eq!(at(array, 0, &mut output), 0);
            let Kind::Item(path) = &(*(output as *const Object)).kind else {
                panic!("expected a filesystem shell item");
            };
            assert_eq!(path, r"C:\Files\example.txt");
            assert_eq!(release(output), 0);
            assert_eq!(release(array), 0);

        }
    }

    #[test]
    fn shell_item_from_object_preserves_identity_and_wraps_data_objects() {
        let path = String::from(r"C:\Files\example.txt");
        let item = object(Kind::Item(path.clone()));
        let iid = 0x930c3160189b2eab4307919f7e9fb0d3u128.to_le_bytes();
        let mut output = 0;
        unsafe {
            assert_eq!(SHGetItemFromObject(item, iid.as_ptr(), &mut output), 0);
            assert_eq!(output, item);
            assert_eq!(release(output), 1);
            assert_eq!(release(item), 0);
            let mut data = 0;
            assert_eq!(super::super::drop_data::create(
                std::slice::from_ref(&path), super::super::drop_data::DATA_OBJECT.to_le_bytes().as_ptr(), &mut data,
            ), 0);
            let data = super::super::bind_context::GuestObject(data);
            assert_eq!(SHGetItemFromObject(data.0, iid.as_ptr(), &mut output), 0);
            let Kind::Item(actual) = &(*(output as *const Object)).kind else {
                panic!("expected a filesystem shell item");
            };
            assert_eq!(actual, &path);
            assert_eq!(release(output), 0);
        }
    }

    #[test]
    fn filesystem_shell_item2_reads_properties_through_the_guest_vtable() {
        let path = std::env::current_exe().unwrap();
        let expected_size = std::fs::metadata(&path).unwrap().len();
        let wide: Vec<_> = path.to_str().unwrap().encode_utf16().chain([0]).collect();
        let item_iid = 0x930c3160189b2eab4307919f7e9fb0d3u128.to_le_bytes();
        let store_iid = super::super::property_store::PROPERTY_STORE.to_le_bytes();
        let size_name: Vec<_> = "System.Size".encode_utf16().chain([0]).collect();
        let mut key = [0u8; 20];
        let mut item = 0;
        unsafe {
            assert_eq!(item_from_path(wide.as_ptr(), item_iid.as_ptr(), &mut item), 0);
            let table = *(item as *const *const usize);
            assert_eq!(super::super::property_store::PSGetPropertyKeyFromName(
                size_name.as_ptr(), key.as_mut_ptr(),
            ), 0);
            let get_size: unsafe extern "win64" fn(usize, *const u8, *mut u64) -> i32 =
                std::mem::transmute(*table.add(19));
            let mut size = 0;
            assert_eq!(get_size(item, key.as_ptr(), &mut size), 0);
            assert_eq!(size, expected_size);

            let open: unsafe extern "win64" fn(usize, *const u8, u32, u32, *const u8, *mut usize) -> i32 =
                std::mem::transmute(*table.add(10));
            let mut store = 0;
            assert_eq!(open(item, key.as_ptr(), 1, 0, store_iid.as_ptr(), &mut store), 0);
            let store = super::super::bind_context::GuestObject(store);
            let mut count = 0u32;
            assert_eq!(super::super::property_store::invoke(
                store.0, 3, [std::ptr::from_mut(&mut count) as usize, 0, 0],
            ), 0);
            assert_eq!(count, 1);
            assert_eq!(release(item), 0);
        }
    }

    #[test]
    fn filesystem_array_intersects_registered_property_lists() {
        const CHILD: &str = "MEAD_TEST_PROPERTY_LIST_ASSOCIATIONS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("mead-test-property-lists-{}", std::process::id()));
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "ole::file_dialog::tests::filesystem_array_intersects_registered_property_lists"])
                .env(CHILD, "1")
                .env("MEAD_CONFIG_DIR", &dir)
                .status().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(status.success());
            return;
        }

        crate::advapi32::installer_registry_write_strings(vec![
            (r"HKCU\Software\Classes\.mead-a".into(), "".into(), "Mead.A".into()),
            (r"HKCU\Software\Classes\Mead.A".into(), "TileInfo".into(),
                "prop:System.Size;System.FileName".into()),
            (r"HKLM\Software\Classes\SystemFileAssociations\.mead-b".into(), "TileInfo".into(),
                "Prop:*system.size;System.DateModified".into()),
        ]).unwrap();
        let array = object(Kind::Array(ShellItems::Paths(Arc::from([
            r"C:\file.MEAD-A".into(), r"C:\other.mead-b".into(),
        ]))));
        let mut key = [0; 20];
        key[..16].copy_from_slice(&0x1b214ce2c7ae258248fea406c9944a21u128.to_le_bytes());
        key[16..].copy_from_slice(&3u32.to_le_bytes());
        let iid = 0x0e44d36719017f814b26c39b1f9fc1d0u128.to_le_bytes();
        let mut out = 0;
        unsafe {
            assert_eq!(array_property_descriptions(array, key.as_ptr(), iid.as_ptr(), &mut out), 0);
            let list = super::super::bind_context::GuestObject(out);
            let mut count = 0u32;
            assert_eq!(super::super::property_store::invoke(
                list.0, 3, [std::ptr::from_mut(&mut count) as usize, 0, 0],
            ), 0);
            assert_eq!(count, 1);
            assert_eq!(release(array), 0);
        }
    }

    #[test]
    fn filesystem_array_exposes_standard_property_lists() {
        let array = object(Kind::Array(ShellItems::Paths(Arc::from([r"C:\example.mead-test-unregistered-extension".into()]))));
        let iid = 0x0e44d36719017f814b26c39b1f9fc1d0u128.to_le_bytes();
        for (format, id, count) in [
            (0x1b214ce2c7ae258248fea406c9944a21u128, 3u32, 3),
            (0x1b214ce2c7ae258248fea406c9944a21, 11, 3),
            (0x8c66a98a30d23fb2493f082e49d1091f, 100, 8),
        ] {
            let mut key = [0; 20];
            key[..16].copy_from_slice(&format.to_le_bytes());
            key[16..].copy_from_slice(&id.to_le_bytes());
            let mut out = 0;
            unsafe {
                assert_eq!(array_property_descriptions(array, key.as_ptr(), iid.as_ptr(), &mut out), 0);
                let list = super::super::bind_context::GuestObject(out);
                let mut actual = 0u32;
                assert_eq!(super::super::property_store::invoke(
                    list.0, 3, [std::ptr::from_mut(&mut actual) as usize, 0, 0],
                ), 0);
                assert_eq!(actual, count);
            }
        }
        assert_eq!(unsafe { release(array) }, 0);
    }

    #[test]
    fn single_item_array_queries_the_items_property_description_list() {
        unsafe extern "win64" fn query_item(
            this: usize, iid: *const u128, out: *mut usize,
        ) -> i32 {
            assert_eq!(unsafe { iid.read_unaligned() }, 0x930c3160189b2eab4307919f7e9fb0d3);
            unsafe { out.write(this) };
            0
        }

        extern "win64" fn reference(_: usize) -> u32 { 1 }

        unsafe extern "win64" fn descriptions(
            _: usize, key: *const u8, iid: *const u8, out: *mut usize,
        ) -> i32 {
            assert_eq!(unsafe { key.read() }, 0x12);
            assert_eq!(unsafe { iid.read() }, 0x34);
            unsafe { out.write(0x1234) };
            0
        }

        let mut table = [std::ptr::null(); 12];
        table[0] = query_item as *const ();
        table[1] = reference as *const ();
        table[2] = reference as *const ();
        table[11] = descriptions as *const ();
        let vtable = table.as_ptr();
        let guest = Arc::new(super::super::bind_context::GuestObject(&vtable as *const _ as usize));
        let array = object(Kind::Array(ShellItems::Single(guest)));
        let mut out = 0;
        unsafe {
            assert_eq!(array_property_descriptions(array, [0x12; 20].as_ptr(),
                [0x34; 16].as_ptr(), &mut out), 0);
            assert_eq!(out, 0x1234);
            assert_eq!(release(array), 0);
        }
    }

    #[test]
    fn file_dialog_class_factories_create_the_requested_dialogs() {
        let factory_iid = 0x46000000000000c0_0000000000000001u128.to_le_bytes();
        for (class, iid, expected) in [
            ("{DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}", "{D57C7288-D4AD-4768-BE02-9D969532D960}", 0x1800),
            ("{C0B4E2F3-BA21-4773-8DBA-335EC946EB8B}", "{84BCCD23-5FDE-4CDB-AEA4-AF64B83D78AB}", 0x802),
        ] {
            let class = super::super::parse_com_guid(class).unwrap();
            let iid = super::super::parse_com_guid(iid).unwrap();
            unsafe {
                let mut factory = 0;
                assert_eq!(super::super::CoGetClassObject(class.as_ptr(), 1, std::ptr::null(),
                    factory_iid.as_ptr(), &mut factory), 0);
                let methods = *(factory as *const *const usize);
                let create: unsafe extern "win64" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
                    std::mem::transmute(*methods.add(3));
                let release_factory: unsafe extern "win64" fn(usize) -> u32 =
                    std::mem::transmute(*methods.add(2));
                let mut picker = 0;
                assert_eq!(create(factory, std::ptr::null(), iid.as_ptr(), &mut picker), 0);
                let mut options = 0;
                let picker_methods = *(picker as *const *const usize);
                let get_options: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
                    std::mem::transmute(*picker_methods.add(10));
                assert_eq!(get_options(picker, &mut options), 0);
                assert_eq!(options, expected);
                release(picker);
                release_factory(factory);
            }
        }
    }

    #[test]
    fn extended_dialog_sets_cancel_label_through_its_vtable() {
        let iid = 0x139b30762227b0a9479185b561744fc7u128.to_le_bytes();
        let label: Vec<u16> = "Done".encode_utf16().chain([0]).collect();
        for save in [false, true] {
            let picker = object(Kind::Dialog(Dialog { save, options: 0x800, ..Dialog::default() }));
            let mut extended = 0;
            unsafe {
                assert_eq!(query(picker, iid.as_ptr(), &mut extended), 0);
                let table = *(extended as *const *const usize);
                let get_options: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
                    std::mem::transmute(*table.add(10));
                let set_label: unsafe extern "win64" fn(usize, *const u16) -> i32 =
                    std::mem::transmute(*table.add(27));
                let release_interface: unsafe extern "win64" fn(usize) -> u32 =
                    std::mem::transmute(*table.add(2));
                let mut options = 0;
                assert_eq!(get_options(extended, &mut options), 0);
                assert_eq!(options, 0x800);
                assert_eq!(set_label(extended, std::ptr::null()), INVALID);
                assert_eq!(set_label(extended, label.as_ptr()), 0);
                assert_eq!(dialog(picker).cancel_label, "Done");
                assert_eq!(release(picker), 1);
                assert_eq!(release_interface(extended), 0);
            }
        }
    }

    #[test]
    fn extended_dialog_limits_selection_to_its_navigation_root() {
        let directory = std::env::temp_dir().join(format!("mead-picker-root-{}", std::process::id()));
        let root = directory.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = directory.join("outside.txt");
        std::fs::write(&outside, "").unwrap();
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let iid = 0x139b30762227b0a9479185b561744fc7u128.to_le_bytes();
        let picker = object(Kind::Dialog(Dialog { save: true, ..Dialog::default() }));
        let folder = object(Kind::Item(root.to_str().unwrap().to_owned()));
        unsafe {
            let mut extended = 0;
            assert_eq!(query(picker, iid.as_ptr(), &mut extended), 0);
            let table = *(extended as *const *const usize);
            let set_root: unsafe extern "win64" fn(usize, usize) -> i32 =
                std::mem::transmute(*table.add(28));
            assert_eq!(set_root(extended, folder), 0);
            assert_eq!(release(folder), 0);
            let state = dialog(picker);
            assert!(state.in_navigation_root(&root.join("new.txt"), true));
            assert!(selected_paths(state, vec![outside.clone()], false, None).is_none());
            assert!(selected_paths(state, vec![link], false, None).is_none());
            assert_eq!(set_root(extended, 0), 0);
            assert!(dialog(picker).in_navigation_root(&outside, false));
            assert_eq!(release(picker), 1);
            assert_eq!(release(picker), 0);
        }

        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn customization_shares_dialog_identity_and_lifetime() {
        let customize_iid = 0x3470a31b9fa68c9c4975163fe6fdd21au128.to_le_bytes();
        let unknown_iid = 0x46000000000000c00000000000000000u128.to_le_bytes();
        let modal_iid = 0x02185c5acb6f3e8e485e70d7b4db1657u128.to_le_bytes();
        for save in [false, true] {
            let picker = object(Kind::Dialog(Dialog { save, ..Dialog::default() }));
            unsafe {
                let mut custom = 0;
                assert_eq!(query(picker, customize_iid.as_ptr(), &mut custom), 0);
                assert_ne!(custom, picker);
                let table = *(custom as *const *const usize);
                let query_interface: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
                    std::mem::transmute(*table);
                let release_interface: unsafe extern "win64" fn(usize) -> u32 =
                    std::mem::transmute(*table.add(2));

                assert_eq!(release(picker), 1);
                for (iid, expected) in [(customize_iid, custom), (unknown_iid, picker), (modal_iid, picker)] {
                    let mut result = 0;
                    assert_eq!(query_interface(custom, iid.as_ptr(), &mut result), 0);
                    assert_eq!(result, expected);
                    assert_eq!(release_interface(custom), 1);
                }
                assert_eq!(release_interface(custom), 0);
            }
        }
    }

    #[test]
    fn folder_view_exposes_current_folder_id_list() {
        #[repr(C)]
        struct Mock {
            table: *const usize,
            value: usize,
        }
        unsafe extern "win64" fn query_view(this: usize, iid: *const u128, out: *mut usize) -> i32 {
            if unsafe { iid.read_unaligned() } != 0xceb4fa725d327e914519ccc9cde725b0 {
                return NO_INTERFACE;
            }
            unsafe { out.write(this) };
            0
        }
        unsafe extern "win64" fn get_folder(this: &Mock, iid: *const u128, out: *mut usize) -> i32 {
            assert_eq!(unsafe { iid.read_unaligned() }, 0x4fea97976000be9511d1175c1ac3d9f0);
            unsafe { out.write(this.value) };
            0
        }
        unsafe extern "win64" fn current_folder(this: &Mock, out: *mut usize) -> i32 {
            unsafe { out.write(this.value) };
            0
        }
        extern "win64" fn release_mock(_: usize) -> u32 { 1 }

        let view_table = [query_view as *const (), std::ptr::null(), release_mock as *const (),
            std::ptr::null(), std::ptr::null(), get_folder as *const ()];
        let folder_table = [std::ptr::null(), std::ptr::null(), release_mock as *const (),
            std::ptr::null(), std::ptr::null(), current_folder as *const ()];
        let path = r"C:\Current";
        let item = crate::shell32::item_id::path_item(path);
        let folder = Mock { table: folder_table.as_ptr().cast(), value: item as usize };
        let view = Mock { table: view_table.as_ptr().cast(), value: &folder as *const Mock as usize };
        let mut out = 0;
        assert_eq!(unsafe { SHGetIDListFromObject(&view as *const Mock as usize, &mut out) }, 0);
        assert_eq!(out, item as usize);
        assert_eq!(unsafe { crate::shell32::item_id::item_path(out as *const u16) }.as_deref(), Some(path));
        super::super::CoTaskMemFree(item.cast());
    }

    #[test]
    fn shell_item_url_and_shlwapi_share_windows_path_conversion() {
        let path = r"C:\Program Files\Mead%\a#b.txt";
        let expected = "file:///C:/Program%20Files/Mead%25/a%23b.txt";
        let mut address = 0;
        assert_eq!(unsafe { filesystem_display_name(path, 0x8006_8000, &mut address) }, 0);
        assert_eq!(unsafe { mead_rt::wide_to_string(address as *const u16) }.as_deref(), Some(expected));
        crate::ole::CoTaskMemFree(address as *mut u8);
        let mut output = [0u8; 128];
        let mut short = 1;
        assert_eq!(unsafe {
            crate::storage::UrlCreateFromPathA(c"C:\\Program Files\\Mead%\\a#b.txt".as_ptr().cast(), output.as_mut_ptr(), &mut short, 0)
        }, 0x8000_4003u32 as i32);
        assert_eq!(short as usize, expected.len() + 1);
        assert_eq!(unsafe {
            crate::storage::UrlCreateFromPathA(c"C:\\Program Files\\Mead%\\a#b.txt".as_ptr().cast(), output.as_mut_ptr(), &mut short, 0)
        }, 0);
        assert_eq!(&output[..short as usize], expected.as_bytes());
        assert_eq!(output[short as usize], 0);
        assert_eq!(crate::storage::url_from_path(r"\\server\share\a").0, "file://server/share/a");
        assert_eq!(crate::storage::url_from_path("https://host/path").1, 1);
    }

    #[test]
    fn dialog_uses_the_requested_one_based_filter_as_picker_default() {
        let picker = object(Kind::Dialog(Dialog::default()));
        unsafe {
            let mut index = 99;
            assert_eq!(get_type(picker, &mut index), 0);
            assert_eq!(index, 0);
            assert_eq!(set_type(picker, 1), FAIL);
            let name: Vec<u16> = "Text\0".encode_utf16().collect();
            let text: Vec<u16> = "*.txt\0".encode_utf16().collect();
            let all: Vec<u16> = "*.*\0".encode_utf16().collect();
            let filters = [
                Filter { label: name.as_ptr(), patterns: text.as_ptr() },
                Filter { label: name.as_ptr(), patterns: all.as_ptr() },
            ];
            assert_eq!(types(picker, 2, filters.as_ptr()), 0);
            assert_eq!(set_type(picker, 2), 0);
            assert_eq!(get_type(picker, &mut index), 0);
            assert_eq!(index, 2);
            assert_eq!(dialog(picker).picker_filters()[0].1, "*");
            assert_eq!(dialog(picker).filters[0].1, "*.txt");
            assert_eq!(release(picker), 0);
        }
    }

    #[test]
    fn file_dialog_close_returns_requested_status_and_discards_selection() {
        let picker = object(Kind::Dialog(Dialog::default()));
        unsafe {
            let table = (*(picker as *const Object)).table;
            let close: unsafe extern "win64" fn(usize, i32) -> i32 =
                std::mem::transmute(*table.add(23));
            assert_eq!(close(picker, 0), FAIL);
            for code in [0, CANCELLED] {
                let result = show_with(picker, |closed| {
                    assert!(!closed.is_cancelled());
                    dialog(picker).result = Some(Arc::from([r"C:\selected.txt".into()]));
                    assert_eq!(close(picker, code), 0);
                    assert!(closed.is_cancelled());
                    let mut selection = usize::MAX;
                    assert_eq!(get_results(picker, &mut selection), FAIL);
                    assert_eq!(selection, 0);
                    INVALID
                });
                assert_eq!(result, code);
                let mut selection = usize::MAX;
                assert_eq!(get_results(picker, &mut selection), FAIL);
                assert_eq!(selection, 0);
            }
            assert_eq!(release(picker), 0);
        }
    }

    #[test]
    fn shell_folder_binds_to_a_filesystem_item_enumerator() {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let folder = object(Kind::Item(directory.to_string_lossy().into_owned()));
        let handler = 0x398086845ed15aaa4924285094f60519_u128.to_le_bytes();
        let iid = 0xd7e60680b70d67a54a28e36370629033_u128.to_le_bytes();
        unsafe {
            let table = (*(folder as *const Object)).table;
            let bind: unsafe extern "win64" fn(usize, usize, *const u8, *const u8, *mut usize) -> i32 =
                std::mem::transmute(*table.add(3));
            let mut enumerator = usize::MAX;
            assert_eq!(bind(folder, 0, iid.as_ptr(), iid.as_ptr(), &mut enumerator), NO_INTERFACE);
            assert_eq!(enumerator, 0);
            assert_eq!(bind(folder, 0, handler.as_ptr(), iid.as_ptr(), &mut enumerator), 0);
            let shell_handler = 0xd537684fc0003a8e11d3f5593981e224_u128.to_le_bytes();
            let shell_folder_iid = 0x46000000000000c000000000000214e6_u128.to_le_bytes();
            let mut shell_folder = 0;
            assert_eq!(bind(folder, 0, shell_handler.as_ptr(), shell_folder_iid.as_ptr(), &mut shell_folder), 0);
            assert_ne!(shell_folder, 0);
            drop(super::super::bind_context::GuestObject(shell_folder));
            let child_name: Vec<_> = "Cargo.toml".encode_utf16().chain([0]).collect();
            let mut child = 0;
            assert_eq!(SHCreateItemFromRelativeName(
                folder, child_name.as_ptr(), 0, shell_folder_iid.as_ptr(), &mut child,
            ), NO_INTERFACE);
            assert_eq!(child, 0);
            let shell_item_iid = 0xfe7bc361e2a155bc42eee71843826d1e_u128.to_le_bytes();
            assert_eq!(SHCreateItemFromRelativeName(
                folder, child_name.as_ptr(), 0, shell_item_iid.as_ptr(), &mut child,
            ), 0);
            let Kind::Item(path) = &(*(child as *const Object)).kind else { unreachable!() };
            assert_eq!(crate::storage::host_path(path).unwrap(), directory.join("Cargo.toml"));
            let mut pidl = 0;
            assert_eq!(SHGetIDListFromObject(child, &mut pidl), 0);
            assert_eq!(crate::shell32::item_id::item_path(pidl as *const u16).as_deref(), Some(path.as_str()));
            super::super::CoTaskMemFree(pidl as *mut u8);
            assert_eq!(release(child), 0);
            assert_eq!(release(folder), 0);
            let expected = directory.join("Cargo.toml");
            let mut found = false;
            let mut item = 0;
            while enum_next(enumerator, 1, &mut item, std::ptr::null_mut()) == 0 {
                let Kind::Item(path) = &(*(item as *const Object)).kind else { unreachable!() };
                found |= crate::storage::host_path(path).unwrap() == expected;
                assert_eq!(release(item), 0);
            }
            assert!(found);
            assert_eq!(release(enumerator), 0);
        }
    }

    #[test]
    fn client_guid_persists_and_clears_dialog_folder() {
        const PHASE: &str = "MEAD_DIALOG_SETTINGS_TEST_PHASE";
        if let Ok(phase) = std::env::var(PHASE) {
            mead_rt::set_guest_args(vec![r"C:\app.exe".into()]);
            let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let picker = object(Kind::Dialog(Dialog {
                default_folder: Some(r"C:\fallback".into()),
                ..Dialog::default()
            }));
            unsafe {
                let table = (*(picker as *const Object)).table;
                let set: unsafe extern "win64" fn(usize, *const u128) -> i32 =
                    std::mem::transmute(*table.add(24));
                let clear: unsafe extern "win64" fn(usize) -> i32 =
                    std::mem::transmute(*table.add(25));
                assert_eq!(set(picker, &123), 0);
                if phase == "write" {
                    dialog(picker).remember_folder(directory.to_string_lossy().into_owned());
                } else {
                    assert_eq!(dialog(picker).initial_folder().as_deref(), directory.to_str());
                    assert_eq!(set(picker, &456), 0);
                    assert_eq!(dialog(picker).initial_folder().as_deref(), Some(r"C:\fallback"));
                    assert_eq!(set(picker, &123), 0);
                    dialog(picker).folder = Some(r"C:\explicit".into());
                    assert_eq!(dialog(picker).initial_folder().as_deref(), Some(r"C:\explicit"));
                    dialog(picker).folder = None;
                    assert_eq!(clear(picker), 0);
                    assert_eq!(clear(picker), 0);
                    assert_eq!(dialog(picker).initial_folder().as_deref(), Some(r"C:\fallback"));
                }
                assert_eq!(release(picker), 0);
            }
            return;
        }
        let directory = std::env::temp_dir().join(format!(
            "mead-file-dialog-settings-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        ));
        for phase in ["write", "read"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "ole::file_dialog::tests::client_guid_persists_and_clears_dialog_folder"])
                .env(PHASE, phase)
                .env("MEAD_CONFIG_DIR", &directory)
                .output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dialog_vtable_preserves_explicit_folder_and_accept_label() {
        unsafe {
            let picker = object(Kind::Dialog(Dialog::default()));
            let default = object(Kind::Item(r"C:\default".into()));
            let explicit = object(Kind::Item(r"C:\explicit".into()));
            let table = (*(picker as *const Object)).table;
            let set_default: unsafe extern "win64" fn(usize, *const Object) -> i32 =
                std::mem::transmute(*table.add(11));
            let set_folder: unsafe extern "win64" fn(usize, *const Object) -> i32 =
                std::mem::transmute(*table.add(12));
            let set_ok_label: unsafe extern "win64" fn(usize, *const u16) -> i32 =
                std::mem::transmute(*table.add(18));
            assert_eq!(set_default(picker, default as *const Object), 0);
            assert_eq!(dialog(picker).initial_folder().as_deref(), Some(r"C:\default"));
            assert_eq!(set_folder(picker, explicit as *const Object), 0);
            assert_eq!(set_default(picker, std::ptr::null()), 0);
            assert_eq!(dialog(picker).initial_folder().as_deref(), Some(r"C:\explicit"));
            let label: Vec<u16> = "Select Folder".encode_utf16().chain([0]).collect();
            assert_eq!(set_ok_label(picker, label.as_ptr()), 0);
            assert_eq!(dialog(picker).accept_label, "Select Folder");
            assert_eq!(release(default), 0);
            assert_eq!(release(explicit), 0);
            assert_eq!(release(picker), 0);
        }
    }

    #[test]
    fn file_name_label_uses_open_and_save_vtable_slot() {
        let label: Vec<u16> = "Archive path".encode_utf16().chain([0]).collect();
        unsafe {
            for save in [false, true] {
                let picker = object(Kind::Dialog(Dialog { save, ..Dialog::default() }));
                let table = (*(picker as *const Object)).table;
                let set: unsafe extern "win64" fn(usize, *const u16) -> i32 =
                    std::mem::transmute(*table.add(19));
                assert_eq!(set(picker, label.as_ptr()), 0);
                assert_eq!(dialog(picker).file_name_label.as_deref(), Some("Archive path"));
                assert_eq!(set(picker, [0u16].as_ptr()), 0);
                assert_eq!(dialog(picker).file_name_label.as_deref(), Some(""));
                assert_eq!(set(picker, std::ptr::null()), 0);
                assert_eq!(dialog(picker).file_name_label, None);
                assert_eq!(release(picker), 0);
            }
        }
    }

    #[test]
    fn save_dialog_initializes_name_and_folder_from_shell_item() {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let item = object(Kind::Item(directory.join("Cargo.toml").to_string_lossy().into_owned()));
        let picker = object(Kind::Dialog(Dialog { save: true, ..Dialog::default() }));
        unsafe {
            let table = (*(picker as *const Object)).table;
            let set_item: unsafe extern "win64" fn(usize, usize) -> i32 =
                std::mem::transmute(*table.add(27));
            assert_eq!(set_item(picker, item), 0);
            assert_eq!(release(item), 0);
            assert_eq!(set_item(picker, 0), INVALID);
            let mut name = 0;
            assert_eq!(get_name(picker, &mut name), 0);
            assert_eq!(mead_rt::wide_to_string(name as *const u16).as_deref(), Some("Cargo.toml"));
            super::super::CoTaskMemFree(name as *mut u8);
            let mut folder = 0;
            assert_eq!(get_folder(picker, &mut folder), 0);
            let Kind::Item(path) = &(*(folder as *const Object)).kind else { unreachable!() };
            assert_eq!(crate::storage::host_path(path).unwrap(), directory);
            assert_eq!(release(folder), 0);
            assert_eq!(release(picker), 0);
        }
    }

    #[test]
    fn open_dialog_exposes_multiple_selections_as_a_shell_item_array() {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let paths = [source.join("Cargo.toml"), source.join("src/lib.rs")];
        let picker = object(Kind::Dialog(Dialog { options: FOS_ALLOWMULTISELECT, ..Dialog::default() }));
        unsafe {
            type Get = unsafe extern "win64" fn(usize, *mut usize) -> i32;
            let table = (*(picker as *const Object)).table;
            let selected: Get = std::mem::transmute(*table.add(28));
            let results: Get = std::mem::transmute(*table.add(27));
            let mut array = usize::MAX;
            assert_eq!(selected(picker, &mut array), FAIL);
            assert_eq!(array, 0);
            let state = dialog(picker);
            state.result = selected_paths(state, paths.to_vec(), false, None);
            assert_eq!(get_result(picker, &mut array), FAIL);
            for get in [selected, results] {
                assert_eq!(get(picker, &mut array), 0);
                let mut length = 0;
                assert_eq!(count(array, &mut length), 0);
                assert_eq!(length, 2);
                for (index, expected) in paths.iter().enumerate() {
                    let mut item = 0;
                    assert_eq!(at(array, index as u32, &mut item), 0);
                    let Kind::Item(path) = &(*(item as *const Object)).kind else { unreachable!() };
                    assert_eq!(crate::storage::host_path(path).unwrap(), *expected);
                    assert_eq!(release(item), 0);
                }
                assert_eq!(release(array), 0);
            }
            assert_eq!(release(picker), 0);
        }
    }

    #[test]
    fn single_item_array_preserves_shell_item_identity_and_lifetime() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let item = object(Kind::Item(path.to_string_lossy().into_owned()));
        let iid = 0x8b85fa9e15489ca1456f1f85b63ea76du128.to_le_bytes();
        unsafe {
            let mut array = 0;
            assert_eq!(SHCreateShellItemArrayFromShellItem(item, iid.as_ptr(), &mut array), 0);
            assert_eq!(release(item), 1);
            let mut length = 0;
            assert_eq!(count(array, &mut length), 0);
            assert_eq!(length, 1);
            let mut retrieved = 0;
            assert_eq!(at(array, 0, &mut retrieved), 0);
            assert_eq!(retrieved, item);
            assert_eq!(release(retrieved), 1);
            let mut data = 0;
            let handler = DATA_OBJECT_HANDLER.to_le_bytes();
            let data_iid = super::super::drop_data::DATA_OBJECT.to_le_bytes();
            assert_eq!(array_bind(array, 0, handler.as_ptr(), data_iid.as_ptr(), &mut data), 0);
            assert_ne!(data, 0);
            let mut pidl = 0;
            assert_eq!(SHGetIDListFromObject(data, &mut pidl), 0);
            assert_eq!(crate::shell32::item_id::item_path(pidl as *const u16).as_deref(), path.to_str());
            super::super::CoTaskMemFree(pidl as *mut u8);
            drop(super::super::bind_context::GuestObject(data));
            let ui_handler = 0xd537684fc0003a8e11d3f5593981e225_u128.to_le_bytes();
            assert_eq!(item_bind(item, 0, ui_handler.as_ptr(), data_iid.as_ptr(), &mut data), 0);
            assert_ne!(data, 0);
            drop(super::super::bind_context::GuestObject(data));
            assert_eq!(item_bind(item, 0, ui_handler.as_ptr(), iid.as_ptr(), &mut data), NO_INTERFACE);
            assert_eq!(data, 0);
            let mut flags = 0;
            assert_eq!(array_attributes(array, 1, 0x2000_0000, &mut flags), 0);
            assert_eq!(flags, 0x2000_0000);
            let mut enumerator = 0;
            assert_eq!(enum_items(array, &mut enumerator), 0);
            assert_eq!(release(array), 0);
            assert_eq!(enum_next(enumerator, 1, &mut retrieved, std::ptr::null_mut()), 0);
            assert_eq!(retrieved, item);
            assert_eq!(release(enumerator), 0);
            assert_eq!(release(retrieved), 0);
        }
    }

    #[test]
    fn shell_array_property_store_sums_sizes_and_marks_different_names() {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let files = [source.join("Cargo.toml"), source.join("src/lib.rs")];
        let paths: Vec<_> = files.iter().map(|path| path.to_string_lossy().into_owned()).collect();
        let array = object(Kind::Array(ShellItems::Paths(paths.into())));
        let iid = 0x99cfbd1dbacd028d44468cf2886d8eebu128.to_le_bytes();
        let mut store = 0;
        unsafe {
            let table = (*(array as *const Object)).table;
            let get_store: unsafe extern "win64" fn(usize, u32, *const u8, *mut usize) -> i32 =
                std::mem::transmute(*table.add(4));
            assert_eq!(get_store(array, 0, iid.as_ptr(), &mut store), 0);
            assert_eq!(release(array), 0);
            let table = *(store as *const *const usize);
            let get: unsafe extern "win64" fn(usize, *const u8, *mut u8) -> i32 =
                std::mem::transmute(*table.add(5));
            let mut key = [0; 20];
            key[..16].copy_from_slice(&0xaceb9e8c6002f1a5101a47efb725f130u128.to_le_bytes());
            key[16] = 12;
            let mut value = [0; 24];
            assert_eq!(get(store, key.as_ptr(), value.as_mut_ptr()), 0);
            assert_eq!(u16::from_le_bytes(value[..2].try_into().unwrap()), 21);
            let size = files.iter().map(|file| file.metadata().unwrap().len()).sum::<u64>();
            assert_eq!(u64::from_le_bytes(value[8..16].try_into().unwrap()), size);

            key[..16].copy_from_slice(&0xb98e24d9c75987bd4806f75a41cf5ae0u128.to_le_bytes());
            key[16] = 100;
            assert_eq!(get(store, key.as_ptr(), value.as_mut_ptr()), 0);
            assert_eq!(u16::from_le_bytes(value[..2].try_into().unwrap()), 0x101f);
            assert_eq!(u32::from_le_bytes(value[8..12].try_into().unwrap()), 2);
            let entries = u64::from_le_bytes(value[16..24].try_into().unwrap()) as *const *const u16;
            assert_eq!(mead_rt::wide_to_string(*entries).as_deref(), Some("Multiple"));
            assert_eq!(mead_rt::wide_to_string(*entries.add(1)).as_deref(), Some("Values"));
            assert_eq!(super::super::PropVariantClear(value.as_mut_ptr()), 0);
            assert_eq!(value, [0; 24]);
            let release_store: unsafe extern "win64" fn(usize) -> u32 = std::mem::transmute(*table.add(2));
            assert_eq!(release_store(store), 0);
        }
    }

    #[test]
    fn shell_array_returns_full_details_description_list() {
        let array = object(Kind::Array(ShellItems::Paths(Arc::from([
            r"C:\first.txt".into(),
            r"C:\second.txt".into(),
        ]))));
        let mut key = [0u8; 20];
        key[..16].copy_from_slice(&0x1b214ce2c7ae258248fea406c9944a21u128.to_le_bytes());
        key[16..].copy_from_slice(&2u32.to_le_bytes());
        let iid = 0x0e44d36719017f814b26c39b1f9fc1d0u128.to_le_bytes();
        let mut list = 0;
        unsafe {
            let descriptions: unsafe extern "win64" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
                std::mem::transmute(ARRAY_TABLE[5]);
            assert_eq!(descriptions(array, key.as_ptr(), iid.as_ptr(), &mut list), 0);
            let table = (list as *const *const usize).read();
            let count: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
                std::mem::transmute(table.add(3).read());
            let release_list: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(table.add(2).read());
            let mut total = 0;
            assert_eq!(count(list, &mut total), 0);
            assert_eq!(total, 8);
            assert_eq!(release_list(list), 0);
            key[16..].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(descriptions(array, key.as_ptr(), iid.as_ptr(), &mut list), 0x8007_0490u32 as i32);
            assert_eq!(list, 0);
            assert_eq!(release(array), 0);
        }
    }

    #[test]
    fn shell_array_aggregates_requested_attributes() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let array = object(Kind::Array(ShellItems::Paths(Arc::new([
            directory.to_string_lossy().into_owned(),
            directory.join("Cargo.toml").to_string_lossy().into_owned(),
        ]))));
        const FOLDER: u32 = 0x2000_0000;
        let mut result = 0;
        unsafe {
            let attributes: unsafe extern "win64" fn(usize, u32, u32, *mut u32) -> i32 =
                std::mem::transmute((*(array as *const Object)).table.add(6).read());
            assert_eq!(attributes(array, 1, FOLDER, &mut result), 1);
            assert_eq!(result, 0);
            assert_eq!(attributes(array, 2 | 0x4000, FOLDER, &mut result), 0);
            assert_eq!(result, FOLDER);
            assert_eq!(release(array), 0);
        }
    }

    #[test]
    fn shell_array_enumerator_owns_snapshot_and_clones_position() {
        let array = object(Kind::Array(ShellItems::Paths(Arc::new(["first".into(), "second".into()]))));
        let mut enumerator = 0;
        let mut duplicate = 0;
        let mut items = [0; 3];
        let mut fetched = 0;
        unsafe {
            let enumerate: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
                std::mem::transmute((*(array as *const Object)).table.add(9).read());
            assert_eq!(enumerate(array, &mut enumerator), 0);
            assert_eq!(release(array), 0);

            let iid = 0xd7e60680b70d67a54a28e36370629033_u128.to_le_bytes();
            let mut interface = 0;
            assert_eq!(query(enumerator, iid.as_ptr(), &mut interface), 0);
            assert_eq!(interface, enumerator);
            assert_eq!(release(interface), 1);

            assert_eq!(enum_next(enumerator, 1, items.as_mut_ptr(), &mut fetched), 0);
            assert_eq!(fetched, 1);
            assert_eq!(enum_clone(enumerator, &mut duplicate), 0);
            assert_eq!(enum_skip(enumerator, 2), 1);
            assert_eq!(enum_next(enumerator, 1, items.as_mut_ptr(), &mut fetched), 1);
            assert_eq!(fetched, 0);
            assert_eq!(enum_next(duplicate, 2, items.as_mut_ptr().add(1), &mut fetched), 0);
            assert_eq!(fetched, 1);
            assert_eq!(items[2], 0);
            for (item, expected) in items[..2].iter().copied().zip(["first", "second"]) {
                assert!(matches!(&(*(item as *const Object)).kind, Kind::Item(path) if path == expected));
                assert_eq!(release(item), 0);
            }
            assert_eq!(enum_reset(enumerator), 0);
            assert_eq!(enum_next(enumerator, 3, items.as_mut_ptr(), &mut fetched), 0);
            assert_eq!(fetched, 2);
            release(items[0]);
            release(items[1]);
            assert_eq!(release(duplicate), 0);
            assert_eq!(release(enumerator), 0);
        }
    }

    #[test]
    fn shell_item_parent_attributes_and_comparison() {
        let file = std::path::absolute(file!()).unwrap();
        let file = if file.is_file() {
            file
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/ole/file_dialog.rs")
        };
        let item = object(Kind::Item(file.to_string_lossy().into_owned()));
        let same = object(Kind::Item(file.to_string_lossy().to_uppercase()));
        let mut parent = 0;
        let mut attributes = 0;
        let mut order = 0;
        unsafe {
            assert_eq!(item_parent(item, &mut parent), 0);
            let Kind::Item(path) = &(*(parent as *const Object)).kind else {
                panic!("expected a shell item");
            };
            assert_eq!(path.replace('\\', "/"), file.parent().unwrap().to_string_lossy());
            assert_eq!(item_attributes(item, 0x4040_0000, &mut attributes), 0);
            assert_eq!(attributes, 0x4040_0000);
            assert_eq!(item_attributes(item, 0x6000_0000, &mut attributes), 1);
            assert_eq!(attributes, 0x4000_0000);
            assert_eq!(item_compare(item, same, 0, &mut order), 0);
            assert_eq!(order, 0);
            assert_eq!(item_compare(item, parent, 0, &mut order), 1);
            assert_ne!(order, 0);
            release(parent);
            release(same);
            release(item);
        }
    }
}
