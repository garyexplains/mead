//! shell32 stubs. `calc.exe` only asks the shell to open `ms-calculator:`;
//! that Windows app is not part of the EXE. Mead deliberately does not
//! delegate this to the host shell.
#![allow(non_snake_case)]

use mead_rt as rt;

#[cfg(target_os = "linux")]
pub(crate) mod item_id;
#[cfg(target_os = "linux")]
pub(crate) mod folder;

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

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SHGetFolderPathA(
    window: usize, folder: i32, token: usize, kind: u32, output: *mut u8,
) -> i32 {
    let mut wide = [0u16; 260];
    if !output.is_null() {
        unsafe { output.write(0) };
    }
    let status = unsafe { SHGetFolderPathW(window, folder, token, kind, wide.as_mut_ptr()) };
    if status >= 0 && !output.is_null() {
        let length = wide.iter().position(|&unit| unit == 0).unwrap_or(wide.len());
        let path = String::from_utf16_lossy(&wide[..length]);
        if path.len() >= wide.len() {
            return 0x8007_007a_u32 as i32; // HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
        }
        unsafe {
            std::ptr::copy_nonoverlapping(path.as_ptr(), output, path.len());
            output.add(path.len()).write(0);
        }
    }
    status
}

/// Convert a COLORREF to the Win32 HLS scale of 0 through 240.
pub unsafe extern "win64" fn ColorRGBToHLS(
    color: u32, hue: *mut u16, lightness: *mut u16, saturation: *mut u16,
) {
    let [r, g, b, _] = color.to_le_bytes().map(i32::from);
    let high = r.max(g).max(b);
    let low = r.min(g).min(b);
    let sum = high + low;
    let light = (sum * 240 + 255) / 510;
    let delta = high - low;
    let (angle, sat) = if delta == 0 {
        (160, 0)
    } else {
        let span = if light <= 120 { sum } else { 510 - sum };
        let distance = |channel| ((high - channel) * 40 + delta / 2) / delta;
        let angle = if high == r {
            distance(b) - distance(g)
        } else if high == g {
            80 + distance(r) - distance(b)
        } else {
            160 + distance(g) - distance(r)
        };
        let angle = match angle {
            ..0 => angle + 240,
            241.. => angle - 240,
            _ => angle,
        };
        (angle, (delta * 240 + span / 2) / span)
    };
    for (output, value) in [(hue, angle), (lightness, light), (saturation, sat)] {
        if !output.is_null() {
            unsafe { output.write_unaligned(value as u16) };
        }
    }
}

pub extern "win64" fn ColorHLSToRGB(hue: u16, lightness: u16, saturation: u16) -> u32 {
    let [hue, light, sat] = [hue, lightness, saturation].map(i64::from);
    if sat == 0 {
        let gray = (light * 255 / 240) as u8;
        return u32::from_le_bytes([gray, gray, gray, 0]);
    }
    let high = if light > 120 {
        sat + light - (sat * light + 120) / 240
    } else {
        ((sat + 240) * light + 120) / 240
    } as u16;
    let low = (2 * light - i64::from(high)) as u16;
    let (low, high) = (i64::from(low), i64::from(high));
    let channel = |offset| {
        let hue = hue + offset;
        let hue = if hue > 240 { hue - 240 } else if hue < 0 { hue + 240 } else { hue };
        let value = match hue {
            161.. => low,
            121..=160 => low + ((160 - hue) * (high - low) + 20) / 40,
            41..=120 => high,
            _ => low + (hue * (high - low) + 20) / 40,
        } as u16;
        ((u32::from(value) * 255 + 120) / 240) as u8
    };
    u32::from_le_bytes([channel(80), channel(0), channel(-80), 0])
}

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
        0x10 => r"C:\Users\Default\Desktop",
        0x16 => r"C:\ProgramData\Microsoft\Windows\Start Menu",
        0x17 => r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs",
        0x19 => r"C:\Users\Public\Desktop",
        0x1a => r"C:\Users\Default\AppData\Roaming",
        0x1c => r"C:\Users\Default\AppData\Local",
        0x28 => r"C:\Users\Default",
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

#[cfg(target_os = "linux")]
pub fn known_folder_path(id: [u8; 16], flags: u32, token: usize) -> Result<&'static str, u32> {
    if token != 0 && token != usize::MAX {
        return Err(0x8007_0057);
    }
    let id = u128::from_be_bytes([
        id[3], id[2], id[1], id[0], id[5], id[4], id[7], id[6],
        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15],
    ]);
    let path = match id {
        0x5cd7aee2_2219_4a67_b85d_6c9ce15660cb => r"C:\Users\Default\AppData\Local\Programs",
        0xbcbd3057_ca5c_4622_b42d_bc56db0ae516 => r"C:\Users\Default\AppData\Local\Programs\Common",
        0xf1b32785_6fba_4fcf_9d55_7b8e7f157091 => r"C:\Users\Default\AppData\Local",
        0x3eb685db_65f9_4cf6_a03a_e3ef65729f3d => r"C:\Users\Default\AppData\Roaming",
        0xb4bfcc3a_db2c_424c_b029_7fe99a87c641 => r"C:\Users\Default\Desktop",
        0x5e6c858f_0e22_4760_9afe_ea3317b67173 => r"C:\Users\Default",
        0xa77f5d77_2e2b_44c3_a6a2_aba601054a51 => r"C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        0x625b53c3_ab48_4ec1_ba1f_a1ef4146fc19 => r"C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu",
        0x0139d44e_6afe_49f2_8690_3dafcae6ffb8 => r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs",
        0xa4115719_d62e_491d_aa7c_e74b8be3b067 => r"C:\ProgramData\Microsoft\Windows\Start Menu",
        0x62ab5d82_fdc1_4dc3_a9dd_070d1d495d97 => r"C:\ProgramData",
        _ => return Err(0x8007_0057),
    };
    const CREATE: u32 = 0x8000;
    if flags & CREATE != 0 {
        crate::storage::writable_host_path(path)
            .and_then(std::fs::create_dir_all)
            .map_err(|error| 0x8007_0000 | crate::storage::file_error(&error))?;
    }
    Ok(path)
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
    #[cfg(target_os = "linux")]
    return unsafe { crate::ole::file_dialog::item_from_path(_path, _riid, ppv) };
    #[cfg(not(target_os = "linux"))]
    {
        if !ppv.is_null() {
            ppv.write(0);
        }
        0x8000_4002u32 as i32 // E_NOINTERFACE
    }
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
    let args = command_line_arguments(unsafe { std::slice::from_raw_parts(command_line, len) });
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

pub fn command_line_arguments(line: &[u16]) -> Vec<Vec<u16>> {
    if line.is_empty() {
        let path = rt::guest_args()
            .first()
            .cloned()
            .unwrap_or_else(|| "guest.exe".into());
        vec![path.replace('/', "\\").encode_utf16().collect()]
    } else {
        split_command_line(line)
    }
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

#[cfg(test)]
mod color_tests {
    use super::*;

    #[test]
    fn hls_uses_win32_channel_order_and_integer_rounding() {
        for (rgb, expected) in [
            (0x0000ff, (0, 120, 240)),
            (0x00ff00, (80, 120, 240)),
            (0xff0000, (160, 120, 240)),
            (0xff00ff, (200, 120, 240)),
            (0x808080, (160, 120, 0)),
        ] {
            let mut hue = 0;
            let mut lightness = 0;
            let mut saturation = 0;
            unsafe { ColorRGBToHLS(rgb, &mut hue, &mut lightness, &mut saturation) };
            assert_eq!((hue, lightness, saturation), expected);
            if saturation != 0 {
                assert_eq!(ColorHLSToRGB(hue, lightness, saturation), rgb);
            }
        }
        assert_eq!(ColorHLSToRGB(160, 120, 0), 0x7f7f7f);
        assert_eq!(ColorHLSToRGB(0, 60, 120), 0x202060);
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn AssocQueryStringW(
    flags: u32, kind: u32, association: *const u16, extra: *const u16,
    output: *mut u16, count: *mut u32,
) -> i32 {
    if association.is_null() || count.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let association = unsafe { rt::wide_to_string(association) }.unwrap_or_default();
    let verb = unsafe { rt::wide_to_string(extra) }.filter(|verb| !verb.is_empty()).unwrap_or_else(|| "open".into());
    let registry = |suffix: &str, value| {
        for root in [r"HKCU\Software\Classes", r"HKLM\Software\Classes"] {
            if let Some(result) = crate::advapi32::installer_registry_string(&format!("{root}\\{suffix}"), value).ok().flatten() {
                return Some(result);
            }
        }
        None
    };
    let class = if association.starts_with('.') { registry(&association, "") } else { Some(association.clone()) };
    let command = || {
        let class = class.as_deref()?;
        registry(&format!(r"{class}\shell\{verb}\command"), "")
    };
    let result = match kind {
        1 => command(),
        2 => command().and_then(|command| {
            let command = command.trim_start();
            if let Some(quoted) = command.strip_prefix('"') {
                quoted.split_once('"').map(|(file, _)| file.to_owned())
            } else {
                command.split_whitespace().next().map(str::to_owned)
            }
        }),
        3 => class.as_deref().and_then(|class| registry(class, "")),
        14 => registry(&association, "Content Type"),
        15 => class.as_deref().and_then(|class| registry(&format!(r"{class}\DefaultIcon"), "")),
        20 => class,
        _ => None,
    };
    let Some(result) = result else { return 0x8007_0483u32 as i32; }; // ERROR_NO_ASSOCIATION
    let units: Vec<_> = result.encode_utf16().chain([0]).collect();
    let capacity = unsafe { count.read_unaligned() } as usize;
    unsafe { count.write_unaligned(units.len() as u32) };
    if output.is_null() { return 1; }
    if capacity >= units.len() {
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
        return 0;
    }
    if capacity != 0 {
        let take = if flags & 0x20 == 0 { capacity - 1 } else { 0 };
        unsafe {
            std::ptr::copy_nonoverlapping(units.as_ptr(), output, take);
            output.add(take).write_unaligned(0);
        }
    }
    0x8000_4003u32 as i32
}
#[cfg(target_os = "linux")]
static EXPLICIT_APP_ID: std::sync::Mutex<Option<Vec<u16>>> = std::sync::Mutex::new(None);

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetCurrentProcessExplicitAppUserModelID(id: *const u16) -> i32 {
    let Some(id) = (unsafe { mead_rt::wide_to_string(id) }) else { return 0x80070057u32 as i32 };
    let units: Vec<_> = id.encode_utf16().collect();
    if units.is_empty() || units.len() > 128 {
        return 0x80070057u32 as i32;
    }
    *EXPLICIT_APP_ID.lock().unwrap() = Some(units);
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetCurrentProcessExplicitAppUserModelID(output: *mut *mut u16) -> i32 {
    if output.is_null() {
        return 0x80070057u32 as i32;
    }
    unsafe { output.write_unaligned(std::ptr::null_mut()) };
    let id = EXPLICIT_APP_ID.lock().unwrap();
    let Some(id) = id.as_ref() else { return 0x80070490u32 as i32 };
    let buffer = crate::ole::CoTaskMemAlloc((id.len() + 1) * 2) as *mut u16;
    if buffer.is_null() {
        return 0x8007000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(id.as_ptr(), buffer, id.len());
        buffer.add(id.len()).write(0);
        output.write_unaligned(buffer);
    }
    0
}
