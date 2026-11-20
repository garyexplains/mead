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

pub unsafe extern "win64" fn SHGetFolderPathW(
    _window: usize,
    folder: i32,
    token: usize,
    kind: u32,
    output: *mut u16,
) -> i32 {
    const E_INVALIDARG: i32 = 0x8007_0057_u32 as i32;
    if output.is_null() {
        return E_INVALIDARG;
    }
    unsafe { output.write_unaligned(0) };
    if token != 0 || kind > 1 {
        return E_INVALIDARG;
    }
    let path = match folder & 0xff {
        0x02 => r"C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        0x0b => r"C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu",
        0x16 => r"C:\ProgramData\Microsoft\Windows\Start Menu",
        0x17 => r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs",
        0x23 => r"C:\ProgramData",
        0x26 => crate::storage::PROGRAM_FILES,
        0x2a => r"C:\Program Files (x86)",
        _ => return E_INVALIDARG,
    };
    const CSIDL_FLAG_CREATE: i32 = 0x8000;
    if folder & CSIDL_FLAG_CREATE != 0 {
        if let Err(error) = crate::storage::writable_host_path(path).and_then(std::fs::create_dir_all) {
            return (0x8007_0000 | crate::storage::file_error(&error)) as i32;
        }
    }
    for (index, unit) in path.encode_utf16().chain([0]).enumerate() {
        unsafe { output.add(index).write_unaligned(unit) };
    }
    0
}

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

/// Split a Windows command line and return one LocalFree-compatible allocation.
pub unsafe extern "win64" fn CommandLineToArgvW(
    command_line: *const u16,
    argument_count: *mut i32,
) -> *mut *mut u16 {
    if command_line.is_null() || argument_count.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return std::ptr::null_mut();
    }
    unsafe { argument_count.write(0) };
    let len = unsafe { crate::kernel32::lstrlenW(command_line) } as usize;
    let args = if len == 0 {
        let path = rt::guest_args()
            .first()
            .cloned()
            .unwrap_or_else(|| "guest.exe".into());
        vec![path.replace('/', "\\").encode_utf16().collect()]
    } else {
        split_command_line(unsafe { std::slice::from_raw_parts(command_line, len) })
    };
    let pointer_bytes = (args.len() + 1) * std::mem::size_of::<*mut u16>();
    let string_bytes = args.iter().map(|arg| (arg.len() + 1) * 2).sum::<usize>();
    let argv = crate::kernel32::LocalAlloc(0, pointer_bytes + string_bytes) as *mut *mut u16;
    if argv.is_null() {
        rt::set_guest_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
        return argv;
    }
    let mut text = unsafe { argv.cast::<u8>().add(pointer_bytes).cast::<u16>() };
    for (index, arg) in args.iter().enumerate() {
        unsafe {
            argv.add(index).write(text);
            std::ptr::copy_nonoverlapping(arg.as_ptr(), text, arg.len());
            text.add(arg.len()).write(0);
            text = text.add(arg.len() + 1);
        }
    }
    unsafe {
        argv.add(args.len()).write(std::ptr::null_mut());
        argument_count.write(args.len() as i32);
    }
    argv
}

fn split_command_line(mut line: &[u16]) -> Vec<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let separator = |unit| matches!(unit, 0x09 | 0x20);

    // The executable name has its own rules. Backslashes remain literal and
    // an initial quote ends the name at the next quote.
    let first = if line.first() == Some(&QUOTE) {
        line = &line[1..];
        let end = line
            .iter()
            .position(|&unit| unit == QUOTE)
            .unwrap_or(line.len());
        let executable = &line[..end];
        line = &line[(end + 1).min(line.len())..];
        executable
    } else {
        let end = line
            .iter()
            .position(|&unit| separator(unit))
            .unwrap_or(line.len());
        let executable = &line[..end];
        line = &line[end..];
        executable
    };
    let mut args = vec![first.to_vec()];
    let mut input = line.iter().copied().peekable();
    loop {
        while input.next_if(|&unit| separator(unit)).is_some() {}
        if input.peek().is_none() {
            break;
        }
        let mut arg = Vec::new();
        let mut quotes = 0;
        while let Some(unit) = input.next_if(|&unit| quotes != 0 || !separator(unit)) {
            let mut slashes = usize::from(unit == BACKSLASH);
            if slashes != 0 {
                while input.next_if_eq(&BACKSLASH).is_some() {
                    slashes += 1;
                }
                if input.next_if_eq(&QUOTE).is_none() {
                    arg.extend(std::iter::repeat_n(BACKSLASH, slashes));
                    continue;
                }
                arg.extend(std::iter::repeat_n(BACKSLASH, slashes / 2));
            } else if unit != QUOTE {
                arg.push(unit);
                continue;
            }

            if slashes % 2 == 0 {
                quotes += 1;
            } else {
                arg.push(QUOTE);
            }
            // Shell32 emits a literal quote for each group of three quotes
            // and uses a remaining single quote as the quoted-mode flag.
            while input.next_if_eq(&QUOTE).is_some() {
                quotes += 1;
                if quotes == 3 {
                    arg.push(QUOTE);
                    quotes = 0;
                }
            }
            if quotes == 2 {
                quotes = 0;
            }
        }
        args.push(arg);
    }
    args
}

#[cfg(test)]
mod command_line_tests {
    use super::*;

    fn parse(line: &str) -> Vec<String> {
        split_command_line(&line.encode_utf16().collect::<Vec<_>>())
            .iter()
            .map(|arg| String::from_utf16(arg).unwrap())
            .collect()
    }

    #[test]
    fn handles_executable_name_spaces_empty_arguments_and_quotes() {
        assert_eq!(
            parse(r#""C:\Program Files\guest.exe" --version "" "a b" c\"d"#),
            [
                r"C:\Program Files\guest.exe",
                "--version",
                "",
                "a b",
                "c\"d"
            ]
        );
        assert_eq!(parse(" \t--version"), ["", "--version"]);
        assert_eq!(
            parse(r#"guest.exe """quoted""" "left""right""#),
            ["guest.exe", "\"quoted\"", "left\"right"]
        );
        assert_eq!(parse(r#"guest.exe "a b\\""#), ["guest.exe", "a b\\"]);
    }

    #[test]
    fn argv_and_strings_share_a_null_terminated_allocation() {
        let line: Vec<_> = "guest.exe \"日本語\"".encode_utf16().chain([0]).collect();
        let mut count = 0;
        unsafe {
            let argv = CommandLineToArgvW(line.as_ptr(), &mut count);
            assert!(!argv.is_null());
            assert_eq!(count, 2);
            assert_eq!(argv.read(), argv.add(3).cast::<u16>());
            assert_eq!(
                rt::wide_to_string(argv.add(1).read()).as_deref(),
                Some("日本語")
            );
            assert!(argv.add(2).read().is_null());
            assert_eq!(crate::kernel32::LocalFree(argv as usize), 0);
        }
    }
}
