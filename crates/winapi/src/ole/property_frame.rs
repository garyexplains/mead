//! Modal host for COM property pages.

use crate::user32;
use std::{cell::Cell, ptr, sync::Arc};

const PAGE_IID: u128 = 0x071d3400aa009cb6101abab4b196b28d;
const SITE_IID: u128 = 0x071d3400aa009cb6101abab4b196b28c;
const UNKNOWN_IID: u128 = 0x46000000000000c00000000000000000;
const POINTER: i32 = 0x80004003u32 as i32;
const INVALID: i32 = 0x80070057u32 as i32;
const FAIL: i32 = 0x80004005u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x80004001u32 as i32;
const USER_DATA: i32 = -21;
const PREVIOUS: u16 = 100;
const NEXT: u16 = 101;
const PAGE_TITLE: u16 = 102;

#[repr(C)]
struct Site {
    table: &'static SiteTable,
    locale: u32,
}

#[repr(C)]
struct SiteTable {
    query: unsafe extern "win64" fn(*const Site, *const u128, *mut usize) -> i32,
    add_ref: unsafe extern "win64" fn(*const Site) -> u32,
    release: unsafe extern "win64" fn(*const Site) -> u32,
    status: extern "win64" fn(&Site, u32) -> i32,
    locale: unsafe extern "win64" fn(&Site, *mut u32) -> i32,
    container: unsafe extern "win64" fn(&Site, *mut usize) -> i32,
    translate: extern "win64" fn(&Site, usize) -> i32,
}

static SITE: SiteTable = SiteTable {
    query: site_query,
    add_ref: site_add_ref,
    release: site_release,
    status: site_status,
    locale: site_locale,
    container: site_container,
    translate: site_translate,
};

unsafe extern "win64" fn site_query(site: *const Site, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN_IID | SITE_IID) {
        return 0x80004002u32 as i32;
    }
    unsafe {
        site_add_ref(site);
        out.write(site as usize);
    }
    0
}

unsafe extern "win64" fn site_add_ref(site: *const Site) -> u32 {
    unsafe { Arc::increment_strong_count(site) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(site) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn site_release(site: *const Site) -> u32 {
    let owner = unsafe { Arc::from_raw(site) };
    Arc::strong_count(&owner).saturating_sub(1) as u32
}

extern "win64" fn site_status(_: &Site, _: u32) -> i32 {
    0
}

unsafe extern "win64" fn site_locale(site: &Site, out: *mut u32) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write(site.locale) };
    0
}

unsafe extern "win64" fn site_container(_: &Site, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write(0) };
    NOT_IMPLEMENTED
}

extern "win64" fn site_translate(_: &Site, _: usize) -> i32 {
    1 // S_FALSE, the site did not handle the keystroke.
}

#[repr(C)]
struct PageInfo {
    size: u32,
    title: *mut u16,
    bounds: [i32; 2],
    description: *mut u16,
    help: *mut u16,
    help_context: u32,
}

struct Page {
    object: usize,
    sited: bool,
    bound: bool,
    activated: Cell<bool>,
    title: Vec<u16>,
    bounds: [i32; 2],
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn checked(status: i32) -> Result<(), i32> {
    if status < 0 { Err(status) } else { Ok(()) }
}

impl Page {
    unsafe fn create(
        clsid: *const u8,
        site: &Arc<Site>,
        count: u32,
        objects: *const usize,
    ) -> Result<Self, i32> {
        let mut object = 0usize;
        checked(unsafe {
            super::CoCreateInstance(
                clsid,
                ptr::null(),
                1,
                (&PAGE_IID as *const u128).cast(),
                (&mut object as *mut usize).cast(),
            )
        })?;
        if object == 0 {
            return Err(FAIL);
        }
        let mut page = Self {
            object,
            sited: false,
            bound: false,
            activated: Cell::new(false),
            title: Vec::new(),
            bounds: [0; 2],
        };
        checked(page.call(3, Arc::as_ptr(site) as usize, 0, 0))?;
        page.sited = true;
        checked(page.call(7, count as usize, objects as usize, 0))?;
        page.bound = true;
        let mut info = PageInfo {
            size: size_of::<PageInfo>() as u32,
            title: ptr::null_mut(),
            bounds: [0; 2],
            description: ptr::null_mut(),
            help: ptr::null_mut(),
            help_context: 0,
        };
        let status = page.call(6, (&mut info as *mut PageInfo) as usize, 0, 0);
        if status >= 0 {
            let title = unsafe { mead_rt::wide_to_string(info.title) }.unwrap_or_default();
            page.title = wide(&title);
            page.bounds = info.bounds;
        }
        for text in [info.title, info.description, info.help] {
            super::CoTaskMemFree(text.cast());
        }
        checked(status)?;
        Ok(page)
    }

    fn call(&self, index: usize, a: usize, b: usize, c: usize) -> i32 {
        unsafe {
            let table = *(self.object as *const *const usize);
            user32::call_guest_win64(table.add(index).read(), self.object, a, b, c) as i32
        }
    }

    fn deactivate(&self) {
        if self.activated.replace(false) {
            self.call(8, 0, 0, 0);
            self.call(5, 0, 0, 0);
        }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        if self.bound {
            self.call(7, 0, 0, 0);
        }
        if self.sited {
            self.call(3, 0, 0, 0);
        }
        self.call(2, 0, 0, 0);
    }
}

struct Frame {
    pages: Vec<Page>,
    active: Cell<Option<usize>>,
    bounds: [i32; 4],
    result: Cell<i32>,
    switching: Cell<bool>,
}

impl Frame {
    fn show_page(&self, hwnd: usize, index: usize) -> Result<(), i32> {
        if self.switching.replace(true) {
            return Ok(());
        }
        let result = self.switch_page(hwnd, index);
        self.switching.set(false);
        result
    }

    fn switch_page(&self, hwnd: usize, index: usize) -> Result<(), i32> {
        if let Some(previous) = self.active.take() {
            checked(self.pages[previous].call(8, 0, 0, 0))?;
        }
        let page = &self.pages[index];
        if !page.activated.get() {
            checked(page.call(4, hwnd, self.bounds.as_ptr() as usize, 1))?;
            page.activated.set(true);
        }
        self.active.set(Some(index));
        checked(page.call(8, 5, 0, 0))?;
        unsafe {
            user32::SetWindowTextW(
                user32::GetDlgItem(hwnd, PAGE_TITLE.into()),
                page.title.as_ptr(),
            );
        }
        user32::EnableWindow(
            user32::GetDlgItem(hwnd, PREVIOUS.into()),
            (index > 0).into(),
        );
        user32::EnableWindow(
            user32::GetDlgItem(hwnd, NEXT.into()),
            (index + 1 < self.pages.len()).into(),
        );
        Ok(())
    }

    fn apply(&self, hwnd: usize) -> Result<(), usize> {
        for (index, page) in self.pages.iter().enumerate() {
            if page.call(10, 0, 0, 0) == 0 && page.call(11, 0, 0, 0) < 0 {
                if self.active.get() != Some(index) {
                    let _ = self.show_page(hwnd, index);
                }
                return Err(index);
            }
        }
        Ok(())
    }
}

unsafe extern "win64" fn dialog(hwnd: usize, message: u32, wp: usize, lp: isize) -> isize {
    if message == 0x0110 {
        // WM_INITDIALOG
        user32::SetWindowLongPtrW(hwnd, USER_DATA, lp);
    }
    let context = user32::GetWindowLongPtrW(hwnd, USER_DATA) as *const Frame;
    let Some(frame) = (unsafe { context.as_ref() }) else {
        return 0;
    };
    let result = match message {
        0x0110 => frame.show_page(hwnd, 0),
        0x0111 if wp >> 16 == 0 && !frame.switching.get() => match wp as u16 {
            1 => {
                if frame.apply(hwnd).is_ok() {
                    user32::EndDialog(hwnd, 1);
                }
                return 1;
            }
            2 => {
                user32::EndDialog(hwnd, 2);
                return 1;
            }
            PREVIOUS => frame
                .active
                .get()
                .filter(|&index| index > 0)
                .map_or(Ok(()), |index| frame.show_page(hwnd, index - 1)),
            NEXT => frame
                .active
                .get()
                .filter(|&index| index + 1 < frame.pages.len())
                .map_or(Ok(()), |index| frame.show_page(hwnd, index + 1)),
            _ => return 0,
        },
        0x0010 => {
            // WM_CLOSE
            user32::EndDialog(hwnd, 2);
            return 1;
        }
        0x0002 => {
            // WM_DESTROY
            user32::SetWindowLongPtrW(hwnd, USER_DATA, 0);
            for page in &frame.pages {
                page.deactivate();
            }
            return 0;
        }
        _ => return 0,
    };
    if let Err(status) = result {
        frame.result.set(status);
        user32::EndDialog(hwnd, 2);
    }
    1
}

fn template(x: u32, y: u32, width: u16, height: u16, caption: &str) -> Vec<u8> {
    fn words(bytes: &mut Vec<u8>, values: impl IntoIterator<Item = u16>) {
        for value in values {
            bytes.extend(value.to_le_bytes());
        }
    }
    let mut bytes = Vec::new();
    bytes.extend(0x80c8_0000u32.to_le_bytes()); // Popup, caption, system menu.
    bytes.extend(0u32.to_le_bytes());
    words(
        &mut bytes,
        [
            5,
            ((x as i32) / 2) as u16,
            ((y as i32) / 2) as u16,
            width,
            height,
            0,
            0,
        ],
    );
    words(&mut bytes, wide(caption));
    for (id, class, bounds, title) in [
        (PAGE_TITLE, 0x82, [5, 4, width - 10, 12], ""),
        (PREVIOUS, 0x80, [5, height - 17, 40, 12], "Previous"),
        (NEXT, 0x80, [48, height - 17, 40, 12], "Next"),
        (1, 0x80, [width - 89, height - 17, 40, 12], "OK"),
        (2, 0x80, [width - 45, height - 17, 40, 12], "Cancel"),
    ] {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        let style = if class == 0x80 {
            0x1001_0000u32
        } else {
            0x1000_0000
        };
        bytes.extend(style.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        words(&mut bytes, bounds);
        words(&mut bytes, [id, 0xffff, class]);
        words(&mut bytes, wide(title));
        words(&mut bytes, [0]);
    }
    bytes
}

pub unsafe extern "win64" fn OleCreatePropertyFrame(
    owner: usize,
    x: u32,
    y: u32,
    caption: *const u16,
    object_count: u32,
    objects: *const usize,
    page_count: u32,
    classes: *const u8,
    locale: u32,
    reserved: u32,
    reserved_pointer: usize,
) -> i32 {
    if classes.is_null() || (object_count != 0 && objects.is_null()) {
        return POINTER;
    }
    if page_count == 0 || page_count > 1024 || reserved != 0 || reserved_pointer != 0 {
        return INVALID;
    }
    let site = Arc::new(Site {
        table: &SITE,
        locale,
    });
    let mut pages = Vec::new();
    for index in 0..page_count as usize {
        match unsafe { Page::create(classes.add(index * 16), &site, object_count, objects) } {
            Ok(page) => pages.push(page),
            Err(status) => return status,
        }
    }
    let width = pages
        .iter()
        .map(|page| page.bounds[0])
        .max()
        .unwrap()
        .clamp(360, 30000);
    let height = pages
        .iter()
        .map(|page| page.bounds[1])
        .max()
        .unwrap()
        .clamp(160, 30000);
    let frame = Frame {
        pages,
        active: Cell::new(None),
        bounds: [10, 34, width + 10, height + 34],
        result: Cell::new(0),
        switching: Cell::new(false),
    };
    let caption = unsafe { mead_rt::wide_to_string(caption) }.unwrap_or_else(|| "Properties".into());
    let template = template(
        x,
        y,
        ((width + 21) / 2) as u16,
        ((height + 81) / 2) as u16,
        &caption,
    );
    let result = unsafe {
        user32::linux_dialog_template::show_modal(
            &template,
            0,
            owner,
            dialog as *const () as usize,
            (&frame as *const Frame) as isize,
        )
    };
    for page in &frame.pages {
        page.deactivate();
    }
    if result < 0 { FAIL } else { frame.result.get() }
}
