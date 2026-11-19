//! shell32 stubs. `calc.exe` only asks the shell to open `ms-calculator:`;
//! that Windows app is not part of the EXE. Mead deliberately does not
//! delegate this to the host shell.
#![allow(non_snake_case)]

use mead_rt as rt;

/// `ShellExecuteW` — report that no mead shell handler is registered.
pub unsafe extern "win64" fn ShellExecuteW(
    _hwnd: usize,
    verb: *const u16,
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    show: i32,
) -> usize {
    let verb = rt::wide_to_string(verb).unwrap_or_default();
    let file = rt::wide_to_string(file).unwrap_or_default();
    let params = rt::wide_to_string(params).unwrap_or_default();
    let dir = rt::wide_to_string(dir).unwrap_or_default();
    rt::log(format_args!(
        "SHELL32!ShellExecuteW(verb={verb:?}, file={file:?}, params={params:?}, dir={dir:?}, show={show}) -> no mead shell handler"
    ));
    rt::set_guest_last_error(1155); // ERROR_NO_ASSOCIATION
    31 // SE_ERR_NOASSOC
}

/// DragAcceptFiles: "no files dropped, ever" — guest keeps running.
pub extern "win64" fn DragAcceptFiles(_hwnd: usize) {}

pub unsafe extern "win64" fn SHGetKnownFolderPath(
    _rfid: *const u8,
    _flags: u32,
    _token: usize,
    ppsz_path: *mut *mut u16,
) -> i32 {
    if ppsz_path.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let dir = std::env::temp_dir().to_string_lossy().into_owned();
    let mut units: Vec<u16> = dir.encode_utf16().collect();
    units.push(0);
    let ptr = rt::arena().alloc_tracked(units.len() * 2, 16) as *mut u16;
    std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
    ppsz_path.write(ptr);
    0 // S_OK
}

pub unsafe extern "win64" fn SHCreateItemFromParsingName(
    _path: *const u16,
    _pbc: usize,
    _riid: *const u8,
    ppv: *mut usize,
) -> i32 {
    if !ppv.is_null() {
        ppv.write(0);
    }
    0x8000_4002u32 as i32 // E_NOINTERFACE
}

pub extern "win64" fn ShellAboutW(
    _hwnd: usize,
    _app: *const u16,
    _other_stuff: *const u16,
    _icon: usize,
) -> i32 {
    1
}

pub extern "win64" fn DragQueryFileW(
    _hdrop: usize,
    _ifile: u32,
    _file: *mut u16,
    _cch: u32,
) -> u32 {
    0
}

pub extern "win64" fn DragFinish(_hdrop: usize) {}

pub extern "win64" fn SHAddToRecentDocs(_flags: u32, _pv: *const u8) {}

pub extern "win64" fn ShellExecuteExW(_info: *mut u8) -> i32 {
    0
}

pub unsafe extern "win64" fn BrandingFormatString(format: *const u16) -> *mut u16 {
    let text = rt::wide_to_string(format).unwrap_or_else(|| String::from("Microsoft Windows"));
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    let ptr = rt::arena().alloc_tracked(units.len() * 2, 8) as *mut u16;
    std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
    ptr
}

// --- ext-ms-win-cmd-util-l1-1-0.dll & Wldp.dll delay-load surface -----------

pub extern "win64" fn DoSHChangeNotify(
    _event_id: i32,
    _flags: u32,
    _item1: *const u8,
    _item2: *const u8,
) {
}

pub extern "win64" fn ShellExecuteWorker(
    _hwnd: usize,
    _verb: *const u16,
    _file: *const u16,
    _params: *const u16,
    _dir: *const u16,
    _show: i32,
) -> i32 {
    1
}

pub extern "win64" fn GetVDMCurrentDirectoriesStub(_cch: u32, _buf: *mut u8) -> u32 {
    0
}

pub extern "win64" fn MessageBeepStub(_kind: u32) -> i32 {
    1
}

pub extern "win64" fn WNetCancelConnection2WStub(
    _name: *const u16,
    _flags: u32,
    _force: i32,
) -> u32 {
    0
}

pub extern "win64" fn WNetAddConnection2WStub(
    _nr: *const u8,
    _pass: *const u16,
    _user: *const u16,
    _flags: u32,
) -> u32 {
    0
}

pub extern "win64" fn WNetGetConnectionWStub(
    _local: *const u16,
    _remote: *mut u16,
    _len: *mut u32,
) -> u32 {
    1200 // ERROR_BAD_DEVICE
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn LookupAccountSidWStub(
    _system: *const u16,
    _sid: *const u8,
    _name: *mut u16,
    _cch_name: *mut u32,
    _domain: *mut u16,
    _cch_domain: *mut u32,
    _use: *mut u32,
) -> i32 {
    0
}

pub extern "win64" fn FindFirstStreamWStub(
    _file: *const u16,
    _level: u32,
    _data: *mut u8,
    _flags: u32,
) -> usize {
    usize::MAX // INVALID_HANDLE_VALUE
}

pub extern "win64" fn FindNextStreamWStub(_handle: usize, _data: *mut u8) -> i32 {
    0
}

pub extern "win64" fn SaferWorker(_a: usize, _b: usize, _c: usize, _d: usize) -> i32 {
    0
}

pub extern "win64" fn CmdBatNotificationStub(_starting: u32) -> i32 {
    0
}

pub unsafe extern "win64" fn QueryFullProcessImageNameWStub(
    _process: usize,
    _flags: u32,
    exe_name: *mut u16,
    size: *mut u32,
) -> i32 {
    if size.is_null() {
        return 0;
    }
    let cap = size.read();
    let written = crate::kernel32::GetModuleFileNameW(0, exe_name, cap);
    size.write(written);
    1
}

pub extern "win64" fn WldpStub(_a: usize, _b: usize, _c: usize, _d: usize) -> i32 {
    0 // S_OK
}
