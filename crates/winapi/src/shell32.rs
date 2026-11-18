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
