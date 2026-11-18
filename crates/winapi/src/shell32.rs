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
