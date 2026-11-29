use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use mead_host::linux_x11::{self, HostEvent, HostEventKind, HostWindow};

const NIF_MESSAGE: u32 = 1;
const NIF_ICON: u32 = 2;
const NIF_TIP: u32 = 4;
const NIF_STATE: u32 = 8;
const NIF_INFO: u32 = 0x10;
const NIF_GUID: u32 = 0x20;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Window(usize, u32),
    Guid([u8; 16]),
}

struct Icon {
    window: HostWindow,
    owner: usize,
    id: u32,
    message: u32,
    version: u32,
    hidden: bool,
    image: Option<(usize, usize, Vec<u32>)>,
    size: (u32, u32),
}

static HAS_ICONS: AtomicBool = AtomicBool::new(false);
static ICONS: Mutex<BTreeMap<Key, Icon>> = Mutex::new(BTreeMap::new());

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

unsafe fn field<T: Copy>(data: *const u8, offset: usize) -> T {
    unsafe { data.add(offset).cast::<T>().read_unaligned() }
}

fn paint(icon: &Icon) {
    let Some((source_w, source_h, image)) = &icon.image else {
        return;
    };
    let (width, height) = icon.size;
    if width == 0 || height == 0 || width > 256 || height > 256 {
        return;
    }
    let mut pixels = Vec::with_capacity(width as usize * height as usize);
    for y in 0..height as usize {
        for x in 0..width as usize {
            let pixel =
                image[(y * source_h / height as usize) * source_w + x * source_w / width as usize];
            pixels.push(if pixel >> 24 == 0 { 0xf0f0f0 } else { pixel });
        }
    }
    linux_x11::present_rgb(icon.window, width, height, &pixels);
}

pub(crate) unsafe extern "win64" fn Shell_NotifyIconW(operation: u32, data: *const u8) -> i32 {
    if data.is_null() {
        return fail(87);
    }
    let size: u32 = unsafe { field(data, 0) };
    if size < 168 {
        return fail(87);
    }
    let owner = unsafe { field(data, 8) };
    let id = unsafe { field(data, 16) };
    let flags: u32 = unsafe { field(data, 20) };
    let key = if flags & NIF_GUID != 0 {
        if size < 968 {
            return fail(87);
        }
        Key::Guid(unsafe { field(data, 952) })
    } else {
        Key::Window(owner, id)
    };
    if operation == 0 && crate::user32::IsWindow(owner) == 0 {
        return fail(1400);
    }
    if operation <= 1 && flags & NIF_INFO != 0 {
        return fail(50); // Balloon notifications require a separate backend.
    }
    let image = if operation <= 1 && flags & NIF_ICON != 0 {
        let handle = unsafe { field(data, 32) };
        if handle == 0 {
            Some(None)
        } else {
            let Some(image) = crate::user32::linux_imagelist::icon_pixels(handle) else {
                return fail(6);
            };
            Some(Some(image))
        }
    } else {
        None
    };
    let mut icons = ICONS.lock().unwrap();
    if operation == 2 {
        let Some(icon) = icons.remove(&key) else {
            return fail(1168);
        };
        linux_x11::destroy_window(icon.window);
        HAS_ICONS.store(!icons.is_empty(), Ordering::Release);
        return 1;
    }
    if operation == 4 {
        if size < 820 {
            return fail(87);
        }
        let version: u32 = unsafe { field(data, 816) };
        if !matches!(version, 0 | 3 | 4) {
            return fail(87);
        }
        let Some(icon) = icons.get_mut(&key) else {
            return fail(1168);
        };
        icon.version = version;
        return 1;
    }
    if operation > 1 || flags & NIF_STATE != 0 && size < 304 {
        return fail(if operation == 3 { 50 } else { 87 });
    }
    if operation == 0 {
        if icons.contains_key(&key) {
            return fail(183);
        }
        let Some(window) = linux_x11::create_tray_icon() else {
            return fail(50);
        };
        icons.insert(
            key,
            Icon {
                window,
                owner,
                id,
                message: 0,
                version: 0,
                hidden: false,
                image: None,
                size: (24, 24),
            },
        );
    }
    HAS_ICONS.store(!icons.is_empty(), Ordering::Release);
    let Some(icon) = icons.get_mut(&key) else {
        return fail(1168);
    };
    if flags & NIF_MESSAGE != 0 {
        icon.message = unsafe { field(data, 24) };
    }
    if let Some(image) = image {
        icon.image = image;
    }
    if flags & NIF_TIP != 0 {
        let units = if size < 296 { 64 } else { 128 };
        let tip: Vec<u16> = (0..units)
            .map(|index| unsafe { field(data, 40 + 2 * index) })
            .take_while(|unit| *unit != 0)
            .collect();
        linux_x11::set_title(icon.window, &String::from_utf16_lossy(&tip));
    }
    if flags & NIF_STATE != 0 && unsafe { field::<u32>(data, 300) } & 1 != 0 {
        icon.hidden = unsafe { field::<u32>(data, 296) } & 1 != 0;
        linux_x11::set_tray_icon_visible(icon.window, !icon.hidden);
    }
    paint(icon);
    1
}

pub(crate) unsafe extern "win64" fn Shell_NotifyIconGetRect(
    data: *const u8,
    rect: *mut [i32; 4],
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const NOT_FOUND: i32 = 0x8007_0490u32 as i32;
    if rect.is_null() {
        return INVALID;
    }
    unsafe { rect.write_unaligned([0; 4]) };
    if data.is_null() || unsafe { field::<u32>(data, 0) } != 40 {
        return INVALID;
    }
    let guid: [u8; 16] = unsafe { field(data, 20) };
    let key = if guid == [0; 16] {
        Key::Window(unsafe { field(data, 8) }, unsafe { field(data, 16) })
    } else {
        Key::Guid(guid)
    };
    let icons = ICONS.lock().unwrap();
    let Some(icon) = icons.get(&key).filter(|icon| !icon.hidden) else {
        return NOT_FOUND;
    };
    let Some(bounds) = linux_x11::tray_icon_geometry(icon.window) else {
        return NOT_FOUND;
    };
    unsafe { rect.write_unaligned(bounds) };
    0
}

pub(crate) fn forget(owner: usize) {
    let mut icons = ICONS.lock().unwrap();
    icons.retain(|_, icon| {
        if icon.owner != owner {
            return true;
        }
        linux_x11::destroy_window(icon.window);
        false
    });
    HAS_ICONS.store(!icons.is_empty(), Ordering::Release);
}

fn notification(icon: &Icon, message: u32, [x, y]: [i32; 2]) -> (usize, isize) {
    if icon.version == 4 {
        let point = u32::from(x as u16) | (u32::from(y as u16) << 16);
        (
            point as usize,
            (message | ((icon.id & 0xffff) << 16)) as isize,
        )
    } else {
        (icon.id as usize, message as isize)
    }
}

pub(crate) fn route(event: HostEvent) -> bool {
    if !HAS_ICONS.load(Ordering::Acquire) {
        return false;
    }
    let mut icons = ICONS.lock().unwrap();
    let Some((&key, icon)) = icons
        .iter_mut()
        .find(|(_, icon)| icon.window.xid == event.xid)
    else {
        return false;
    };
    if event.kind == HostEventKind::Destroyed {
        icons.remove(&key);
        HAS_ICONS.store(!icons.is_empty(), Ordering::Release);
        return true;
    }
    let (message, point) = match event.kind {
        HostEventKind::Resize { width, height } => {
            icon.size = (width, height);
            paint(icon);
            return true;
        }
        HostEventKind::Expose => {
            paint(icon);
            return true;
        }
        HostEventKind::MouseMove { screen, .. } => (0x0200, screen),
        HostEventKind::MouseDown { screen, .. } => match event.param {
            1 => (0x0201, screen),
            2 => (0x0207, screen),
            3 => (0x0204, screen),
            _ => return true,
        },
        HostEventKind::MouseUp { screen, .. } => match (event.param, icon.version) {
            (1, 4) => (0x0400, screen), // NIN_SELECT
            (1, _) => (0x0202, screen),
            (2, _) => (0x0208, screen),
            (3, 4) => (0x007b, screen), // WM_CONTEXTMENU
            (3, _) => (0x0205, screen),
            _ => return true,
        },
        HostEventKind::KeyDown { .. }
            if matches!(event.param, 0x0d | 0x20) && icon.version == 4 =>
        {
            let [x, y, _, _] = linux_x11::tray_icon_geometry(icon.window).unwrap_or([0; 4]);
            (0x0401, [x, y]) // NIN_KEYSELECT
        }
        _ => return true,
    };
    let (owner, callback) = (icon.owner, icon.message);
    let (wp, lp) = notification(icon, message, point);
    drop(icons);
    if callback != 0 {
        crate::user32::PostMessageW(owner, callback, wp, lp);
    }
    true
}

#[test]
fn tray_callbacks_preserve_legacy_and_version_four_layouts() {
    let mut icon = Icon {
        window: HostWindow { xid: 0 },
        owner: 0,
        id: 23,
        message: 0,
        version: 0,
        image: None,
        hidden: false,
        size: (24, 24),
    };
    assert_eq!(notification(&icon, 0x205, [-3, 42]), (23, 0x205));
    icon.version = 4;
    assert_eq!(
        notification(&icon, 0x7b, [-3, 42]),
        (0x002a_fffd, 0x0017_007b)
    );
}
