//! Guest Shell32 and shell utility APIs.
#![allow(non_snake_case)]

use mead_rt as rt;

#[cfg(target_os = "linux")]
pub(crate) mod icons;
#[cfg(target_os = "linux")]
pub(crate) mod tray;
#[cfg(target_os = "linux")]
pub(crate) mod file_operation;
#[cfg(target_os = "linux")]
pub(crate) mod file_properties;

#[cfg(target_os = "linux")]
#[repr(C)]
pub(crate) struct BrowseInfo {
    owner: usize,
    root: *const u16,
    display_name: *mut u16,
    title: *const u16,
    flags: u32,
    callback: usize,
    callback_data: isize,
    image: i32,
}

#[cfg(target_os = "linux")]
pub(crate) unsafe extern "win64" fn SHBrowseForFolderW(info: *mut BrowseInfo) -> *mut u16 {
    use std::ptr::null_mut;
    if info.is_null() {
        rt::set_guest_last_error(87);
        return null_mut();
    }
    let request = unsafe { info.read_unaligned() };
    if request.callback != 0 || request.flags & !(0x01 | 0x10 | 0x40) != 0 {
        rt::set_guest_last_error(50);
        return null_mut();
    }
    let root = if request.root.is_null() {
        None
    } else {
        let root = unsafe { item_id::item_path(request.root) }
            .and_then(|path| crate::storage::host_path(&path).ok())
            .and_then(|path| path.canonicalize().ok())
            .filter(|path| path.is_dir());
        let Some(root) = root else {
            rt::set_guest_last_error(87);
            return null_mut();
        };
        Some(root)
    };
    let initial = root.clone().or_else(|| crate::storage::host_path("C:\\").ok());
    let title = unsafe { rt::wide_to_string(request.title) }
        .filter(|title| !title.is_empty())
        .unwrap_or_else(|| "Select Folder".into());
    let initial = initial.as_deref().and_then(std::path::Path::to_str).unwrap_or("");
    let Some(path) = mead_host::linux_dialogs::choose_paths(
        false, true, false, &title, initial, &[], "", "", None, &[], None,
    ).and_then(|paths| paths.into_iter().next())
     .and_then(|path| path.canonicalize().ok())
     .filter(|path| path.is_dir() && root.as_ref().is_none_or(|root| path.starts_with(root)))
    else {
        return null_mut();
    };
    let Some(guest_path) = crate::user32::dialog_guest_path(&path, false) else {
        return null_mut();
    };
    let item = item_id::path_item(&guest_path);
    if item.is_null() {
        return null_mut();
    }
    unsafe {
        std::ptr::addr_of_mut!((*info).image).write_unaligned(0);
        if !request.display_name.is_null() {
            let name = guest_path.trim_end_matches('\\').rsplit('\\').next().unwrap_or("");
            let units = name.encode_utf16().take(259).chain([0]);
            for (index, unit) in units.enumerate() {
                request.display_name.add(index).write_unaligned(unit);
            }
        }
    }
    item
}

const RECENT_FOLDER: &str = r"C:\Users\Default\AppData\Roaming\Microsoft\Windows\Recent";

#[cfg(target_os = "linux")]
const SHELL_SETTINGS: &[(u32, u32, &str, u32, u32)] = &[
    // Request flag, bitfield position, Explorer value, default, enabled value.
    (0x0001, 0, "Hidden", 2, 1),
    (0x0002, 1, "HideFileExt", 1, 0),
    (0x8000, 2, "NoConfirmRecycle", 0, 1),
    (0x0020, 3, "ShowSuperHidden", 0, 1),
    (0x0008, 4, "ShowCompColor", 1, 1),
    (0x0080, 5, "DoubleClickInWebView", 0, 1),
    (0x0200, 6, "DesktopHTML", 0, 1),
    (0x0400, 7, "Win95Classic", 0, 1),
    (0x0800, 8, "DontPrettyPath", 0, 1),
    (0x0100, 9, "ShowAttribCol", 0, 1),
    (0x1000, 10, "MapNetDrvBtn", 0, 1),
    (0x2000, 11, "ShowInfoTip", 1, 1),
    (0x4000, 12, "HideIcons", 0, 1),
];

#[cfg(target_os = "linux")]
fn update_shell_settings(
    mut output: u32, mask: u32, mut value_for: impl FnMut(usize) -> Option<u32>,
) -> u32 {
    for (index, &(flag, shift, _, default, enabled)) in SHELL_SETTINGS.iter().enumerate() {
        if mask & flag != 0 {
            let on = value_for(index).unwrap_or(default) == enabled;
            output = (output & !(1 << shift)) | (u32::from(on) << shift);
        }
    }
    output
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SHGetSettings(output: *mut u32, mask: u32) {
    if output.is_null() || mask == 0 {
        return;
    }
    let names: Vec<_> = SHELL_SETTINGS.iter().map(|entry| entry.2).collect();
    let values = crate::advapi32::registry_values(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", &names,
    ).unwrap_or_default();
    let settings = update_shell_settings(unsafe { output.read_unaligned() }, mask, |index| {
        let (kind, bytes) = values.get(index)?.as_ref()?;
        if *kind != 4 {
            return None;
        }
        Some(u32::from_le_bytes(bytes.as_slice().try_into().ok()?))
    });
    unsafe { output.write_unaligned(settings) };
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shell_settings_apply_requested_bits_without_touching_the_rest() {
    let mask = 0x0001 | 0x0002 | 0x0020 | 0x2000;
    let bits = update_shell_settings(u32::MAX, mask, |index| match index {
        0 => Some(2),
        1 => Some(0),
        _ => None,
    });
    assert_eq!(bits, u32::MAX & !0x0009);
}

#[cfg(target_os = "linux")]
pub(crate) mod recent;

#[cfg(target_os = "linux")]
pub(crate) mod item_id;
#[cfg(target_os = "linux")]
pub mod link_file;
#[cfg(target_os = "linux")]
pub use crate::ole::file_dialog::filesystem_display_name_text;
#[cfg(target_os = "linux")]
pub use item_id::{child_item_path, join_item_path, append_id_bytes, folder_location_units, filesystem_pidl_from_path, ILFindLastID, ILGetNext, ILRemoveLastID, ILFindChild, ILGetSize, ILIsEqual, ILIsParent, serialized_pidl_size, valid_serialized_pidl, filesystem_item_units, item_path, SHGetPathFromIDListA, SHGetPathFromIDListEx};
#[cfg(target_os = "linux")]
pub(crate) mod folder;
#[cfg(target_os = "linux")]
pub use folder::{enumeration_paths, filesystem_parent_path, rename_folder_child};

/// Launch a guest executable or an HTTP(S) URL.
unsafe fn shell_execute(
    mask: u32,
    verb: *const u16,
    file: *const u16,
    parameters: *const u16,
    directory: *const u16,
) -> (usize, usize) {
    let verb = unsafe { rt::wide_to_string(verb) }.unwrap_or_default();
    let file_name = unsafe { rt::wide_to_string(file) }.unwrap_or_default();
    let open = verb.is_empty() || verb.eq_ignore_ascii_case("open");
    if (open || verb.eq_ignore_ascii_case("runas"))
        && file_name.to_ascii_lowercase().ends_with(".exe")
        && !file_name.contains('"')
    {
        let arguments = unsafe { rt::wide_to_string(parameters) }.unwrap_or_default();
        let mut command: Vec<u16> = format!("\"{file_name}\" {arguments}")
            .encode_utf16().chain([0]).collect();
        let mut process = [0usize; 3];
        // The child uses the guest runtime under Mead's existing host identity.
        let result = unsafe {
            crate::kernel32::CreateProcessW(
                file, command.as_mut_ptr(), std::ptr::null(), std::ptr::null(),
                0, 0, std::ptr::null(), directory, std::ptr::null(),
                process.as_mut_ptr().cast(),
            )
        };
        if result == 0 {
            let code = match rt::guest_last_error() {
                2 => 2, 3 => 3, 8 | 14 => 8, 26 => 26, 32 => 26, 1157 => 32,
                _ => 5,
            };
            return (code, 0);
        }
        crate::storage::CloseHandle(process[1]);
        if mask & 0x40 != 0 { // SEE_MASK_NOCLOSEPROCESS
            return (33, process[0]);
        }
        crate::storage::CloseHandle(process[0]);
        return (33, 0);
    }

    #[cfg(target_os = "linux")]
    if open && file_name.split_once("://").is_some_and(|(scheme, rest)| {
        (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            && !rest.is_empty() && !file_name.chars().any(char::is_control)
    }) {
        if std::env::var_os(crate::kernel32::CHILD_PROCESS_RESTRICTED_ENV).as_deref()
            == Some(std::ffi::OsStr::new("1"))
        {
            rt::set_guest_last_error(367); // ERROR_CHILD_PROCESS_BLOCKED
            return (5, 0); // SE_ERR_ACCESSDENIED
        }
        if let Ok(mut launcher) = std::process::Command::new("xdg-open").arg(&file_name).spawn() {
            std::thread::spawn(move || { let _ = launcher.wait(); });
            return (33, 0);
        }
    }
    rt::set_guest_last_error(1155); // ERROR_NO_ASSOCIATION
    (31, 0)
}

pub unsafe extern "win64" fn ShellExecuteW(
    _hwnd: usize,
    verb: *const u16,
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    _show: i32,
) -> usize {
    unsafe { shell_execute(0, verb, file, params, dir) }.0
}

/// Register or unregister the window as a recipient of WM_DROPFILES.
pub extern "win64" fn DragAcceptFiles(hwnd: usize, accept: i32) {
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_ACCEPTFILES: isize = 0x10;
    if crate::user32::IsWindow(hwnd) == 0 {
        return;
    }
    let style = crate::user32::GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    let next = (style & !WS_EX_ACCEPTFILES) | if accept != 0 { WS_EX_ACCEPTFILES } else { 0 };
    crate::user32::SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next);
}

pub unsafe extern "win64" fn SHGetFolderPathA(
    window: usize, folder: i32, token: usize, kind: u32, output: *mut u8,
) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut wide = [0u16; 260];
    unsafe { output.write(0) };
    let status = unsafe { SHGetFolderPathW(window, folder, token, kind, wide.as_mut_ptr()) };
    if status >= 0 {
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
        0x08 => RECENT_FOLDER,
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

pub unsafe extern "win64" fn SHGetFolderPathAndSubDirW(
    window: usize, folder: i32, token: usize, kind: u32, subdir: *const u16, output: *mut u16,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const CREATE: i32 = 0x8000;
    const DONT_VERIFY: i32 = 0x4000;
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    let subdir = unsafe { rt::wide_to_string(subdir) }.unwrap_or_default();
    if subdir.is_empty() {
        return unsafe { SHGetFolderPathW(window, folder, token, kind, output) };
    }
    if subdir.starts_with(['\\', '/']) || subdir.contains(':') {
        return INVALID;
    }
    let mut base = [0u16; 260];
    let status = unsafe { SHGetFolderPathW(window, folder & !CREATE, token, kind, base.as_mut_ptr()) };
    if status < 0 {
        return status;
    }
    let mut path = unsafe { rt::wide_to_string(base.as_ptr()) }.unwrap_or_default();
    for component in subdir.split(['\\', '/']) {
        match component {
            ".." => return INVALID,
            "" | "." => {}
            _ => {
                path.push('\\');
                path.push_str(component);
            }
        }
    }
    let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
    if units.len() > base.len() {
        return 0x8007_00ceu32 as i32; // ERROR_FILENAME_EXCED_RANGE
    }
    if folder & DONT_VERIFY == 0 {
        let result = if folder & CREATE != 0 {
            crate::storage::writable_host_path(&path).and_then(std::fs::create_dir_all)
        } else {
            crate::storage::host_path(&path).and_then(|path| {
                if std::fs::metadata(path)?.is_dir() { Ok(()) }
                else { Err(std::io::Error::from(std::io::ErrorKind::NotADirectory)) }
            })
        };
        if let Err(error) = result {
            let code = if error.kind() == std::io::ErrorKind::NotFound { 3 }
                else { crate::storage::file_error(&error) };
            return (0x8007_0000 | code) as i32;
        }
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    0
}

pub unsafe extern "win64" fn SHGetFolderPathAndSubDirA(
    window: usize, folder: i32, token: usize, kind: u32, subdir: *const u8, output: *mut u8,
) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { output.write(0) };
    if subdir.is_null() {
        return unsafe { SHGetFolderPathA(window, folder, token, kind, output) };
    }
    let mut wide_subdir = [0u16; 260];
    if unsafe { crate::kernel32::MultiByteToWideChar(0, 0, subdir, -1, wide_subdir.as_mut_ptr(), 260) } == 0 {
        return (0x8007_0000 | rt::guest_last_error()) as i32;
    }
    let mut wide = [0u16; 260];
    let status = unsafe { SHGetFolderPathAndSubDirW(window, folder, token, kind, wide_subdir.as_ptr(), wide.as_mut_ptr()) };
    if status < 0 {
        return status;
    }
    if unsafe {
        crate::kernel32::WideCharToMultiByte(0, 0, wide.as_ptr(), -1, output, 260, std::ptr::null(), std::ptr::null_mut())
    } == 0 {
        unsafe { output.write(0) };
        return (0x8007_0000 | rt::guest_last_error()) as i32;
    }
    status
}

#[test]
fn folder_path_and_subdirectory_validates_relative_paths() {
    let subdir: Vec<u16> = "Mead/Data".encode_utf16().chain([0]).collect();
    let mut wide = [0u16; 260];
    let mut ansi = [0u8; 260];
    unsafe {
        assert_eq!(SHGetFolderPathAndSubDirW(0, 0x401c, 0, 0, subdir.as_ptr(), wide.as_mut_ptr()), 0);
        assert_eq!(SHGetFolderPathAndSubDirA(0, 0x401c, 0, 0, b"Mead/Data\0".as_ptr(), ansi.as_mut_ptr()), 0);
        let path = rt::wide_to_string(wide.as_ptr()).unwrap();
        assert!(path.ends_with(r"Local\Mead\Data"));
        assert_eq!(std::ffi::CStr::from_ptr(ansi.as_ptr().cast()).to_str().unwrap(), path);
        assert_eq!(SHGetFolderPathAndSubDirA(0, 0x401c, 0, 0, b"../Data\0".as_ptr(), ansi.as_mut_ptr()), 0x8007_0057u32 as i32);
        assert_eq!(ansi[0], 0);
    }
}

pub unsafe extern "win64" fn SHGetSpecialFolderPathW(
    window: usize, output: *mut u16, folder: i32, create: i32,
) -> i32 {
    let folder = folder | if create != 0 { 0x8000 } else { 0 };
    i32::from(unsafe { SHGetFolderPathW(window, folder, 0, 0, output) } >= 0)
}

pub unsafe extern "win64" fn SHGetSpecialFolderPathA(
    window: usize, output: *mut u8, folder: i32, create: i32,
) -> i32 {
    let folder = folder | if create != 0 { 0x8000 } else { 0 };
    i32::from(unsafe { SHGetFolderPathA(window, folder, 0, 0, output) } >= 0)
}

#[test]
fn recent_special_folder_accepts_ansi_and_unicode_paths() {
    let mut wide = [0u16; 260];
    let mut ansi = [0u8; 260];
    unsafe {
        assert_eq!(SHGetSpecialFolderPathW(0, wide.as_mut_ptr(), 8, 0), 1);
        assert_eq!(SHGetSpecialFolderPathA(0, ansi.as_mut_ptr(), 8, 0), 1);
        assert_eq!(mead_rt::wide_to_string(wide.as_ptr()).as_deref(), Some(RECENT_FOLDER));
        assert_eq!(std::ffi::CStr::from_ptr(ansi.as_ptr().cast()).to_str().unwrap(), RECENT_FOLDER);
        assert_eq!(SHGetSpecialFolderPathW(0, wide.as_mut_ptr(), 0, 0), 0);
        assert_eq!(SHGetSpecialFolderPathA(0, std::ptr::null_mut(), 8, 0), 0);
    }
}

pub fn known_folder_path(id: [u8; 16], flags: u32, token: usize) -> Result<&'static str, u32> {
    if token != 0 && token != usize::MAX {
        return Err(0x8007_0057);
    }
    let id = u128::from_be_bytes([
        id[3], id[2], id[1], id[0], id[5], id[4], id[7], id[6],
        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15],
    ]);
    let path = match id {
        0xae50c081_ebd2_438a_8655_8a092e34987a => RECENT_FOLDER,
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
    rfid: *const u8,
    flags: u32,
    token: usize,
    ppsz_path: *mut *mut u16,
) -> i32 {
    if ppsz_path.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    unsafe { ppsz_path.write_unaligned(std::ptr::null_mut()) };
    if rfid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let id = unsafe { rfid.cast::<[u8; 16]>().read_unaligned() };
    let path = match known_folder_path(id, flags, token) {
        Ok(path) => path,
        Err(error) => return error as i32,
    };
    let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let ptr = crate::ole::CoTaskMemAlloc(units.len() * 2) as *mut u16;
    if ptr.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
        ppsz_path.write_unaligned(ptr);
    }
    0 // S_OK
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SHGetKnownFolderIDList(
    rfid: *const u8, flags: u32, token: usize, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_unaligned(0) };
    if rfid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let id = unsafe { rfid.cast::<[u8; 16]>().read_unaligned() };
    let path = match known_folder_path(id, flags, token) {
        Ok(path) => path,
        Err(error) => return error as i32,
    };
    let item = item_id::path_item(path);
    if item.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe { out.write_unaligned(item as usize) };
    0
}

#[cfg(test)]
#[test]
fn known_folder_export_returns_guest_path_and_rejects_unknown_ids() {
    let local_app_data = 0x9170157f8e7b559d4fcf6fbaf1b32785_u128.to_le_bytes();
    let mut output = std::ptr::null_mut();
    unsafe {
        assert_eq!(SHGetKnownFolderPath(local_app_data.as_ptr(), 0, 0, &mut output), 0);
        assert_eq!(
            rt::wide_to_string(output).as_deref(),
            Some(r"C:\Users\Default\AppData\Local"),
        );
        crate::ole::CoTaskMemFree(output.cast());
        assert_eq!(SHGetKnownFolderPath([0u8; 16].as_ptr(), 0, 0, &mut output) as u32, 0x8007_0057);
        assert!(output.is_null());
        #[cfg(target_os = "linux")]
        {
            let mut item = 0;
            assert_eq!(SHGetKnownFolderIDList(local_app_data.as_ptr(), 0, 0, &mut item), 0);
            assert_eq!(item_id::item_path(item as *const u16).as_deref(), Some(r"C:\Users\Default\AppData\Local"));
            crate::ole::CoTaskMemFree(item as *mut u8);
            let iid = 0xfe7bc361e2a155bc42eee71843826d1e_u128.to_le_bytes();
            let mut shell_item = 0;
            assert_eq!(crate::ole::file_dialog::SHCreateItemInKnownFolder(
                local_app_data.as_ptr(), 0, std::ptr::null(), iid.as_ptr(), &mut shell_item,
            ), 0);
            let mut pidl = 0;
            assert_eq!(crate::ole::file_dialog::SHGetIDListFromObject(shell_item, &mut pidl), 0);
            assert_eq!(item_id::item_path(pidl as *const u16).as_deref(), Some(r"C:\Users\Default\AppData\Local"));
            crate::ole::CoTaskMemFree(pidl as *mut u8);
            let table = (shell_item as *const *const usize).read();
            let release: unsafe extern "win64" fn(usize) -> u32 = std::mem::transmute(table.add(2).read());
            assert_eq!(release(shell_item), 0);
        }
    }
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

pub unsafe extern "win64" fn ShellAboutW(
    hwnd: usize,
    app: *const u16,
    other_stuff: *const u16,
    icon: usize,
) -> i32 {
    if app.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        unsafe extern "system" {
            #[link_name = "ShellAboutW"]
            fn host_shell_about(hwnd: usize, app: *const u16, other: *const u16, icon: usize) -> i32;
        }
        let result = unsafe { host_shell_about(hwnd, app, other_stuff, icon) };
        crate::kernel32::refresh_guest_static_tls_after_host_call();
        result
    }
    #[cfg(not(windows))]
    {
        let _ = icon;
        let app = unsafe { rt::wide_to_string(app) }.unwrap_or_default();
        let other = unsafe { rt::wide_to_string(other_stuff) }.unwrap_or_default();
        let (caption, name) = app.split_once('#').unwrap_or((&app, &app));
        let title = format!("About {caption}");
        let body = if other.is_empty() { name.to_owned() } else { format!("{name}\n\n{other}") };
        let title: Vec<_> = title.encode_utf16().chain([0]).collect();
        let body: Vec<_> = body.encode_utf16().chain([0]).collect();
        i32::from(unsafe { crate::user32::MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), 0x40) } != 0)
    }
}

pub unsafe extern "win64" fn DragQueryFileW(
    hdrop: usize,
    index: u32,
    file: *mut u16,
    capacity: u32,
) -> u32 {
    let size = crate::kernel32::GlobalSize(hdrop);
    if hdrop == 0 || size == 0 {
        return 0;
    }
    let block = unsafe { std::slice::from_raw_parts(hdrop as *const u8, size) };
    unsafe { query_drop_file_w(block, index, file, capacity) }
}

pub unsafe extern "win64" fn DragQueryFileA(
    hdrop: usize,
    index: u32,
    file: *mut u8,
    capacity: u32,
) -> u32 {
    let size = crate::kernel32::GlobalSize(hdrop);
    if hdrop == 0 || size == 0 {
        return 0;
    }
    let block = unsafe { std::slice::from_raw_parts(hdrop as *const u8, size) };
    unsafe { query_drop_file_a(block, index, file, capacity) }
}

/// Read a DROPFILES block using the allocation bounds supplied by the guest heap.
///
/// A non-null output with nonzero capacity must be writable for that many UTF-16
/// units and must not overlap the block.
pub unsafe fn query_drop_file_w(
    block: &[u8],
    index: u32,
    file: *mut u16,
    capacity: u32,
) -> u32 {
    match drop_file(block, index) {
        DropFile::Count(count) => count,
        DropFile::Missing => 0,
        DropFile::Wide(bytes) => unsafe {
            copy_drop_filename(wide_drop_units(bytes), bytes.len() / 2, file, capacity)
        },
        DropFile::Ansi(bytes) => {
            let name = String::from_utf8_lossy(bytes);
            let units = name.encode_utf16();
            unsafe { copy_drop_filename(units.clone(), units.count(), file, capacity) }
        }
    }
}

/// Query a filename in Mead's guest ANSI code page, UTF-8.
///
/// A non-null output with nonzero capacity must be writable for that many bytes
/// and must not overlap the block.
pub unsafe fn query_drop_file_a(
    block: &[u8],
    index: u32,
    file: *mut u8,
    capacity: u32,
) -> u32 {
    let name = match drop_file(block, index) {
        DropFile::Count(count) => return count,
        DropFile::Missing => return 0,
        DropFile::Wide(bytes) => std::char::decode_utf16(wide_drop_units(bytes))
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
            .into(),
        DropFile::Ansi(bytes) => String::from_utf8_lossy(bytes),
    };
    unsafe { copy_drop_filename(name.bytes(), name.len(), file, capacity) }
}

enum DropFile<'a> {
    Count(u32),
    Missing,
    Wide(&'a [u8]),
    Ansi(&'a [u8]),
}

fn wide_drop_units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
}

fn scan_drop_files<'a>(block: &'a [u8], mut visit: impl FnMut(DropFile<'a>) -> bool) -> Option<u32> {
    let Some(header) = block.first_chunk::<20>() else {
        return None;
    };
    let offset = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let wide = u32::from_le_bytes(header[16..].try_into().unwrap()) != 0;
    if offset < header.len() || offset >= block.len() {
        return None;
    }
    let width = if wide { 2 } else { 1 };
    let mut files = block[offset..].chunks_exact(width);
    let mut start = offset;
    let mut count = 0;
    while let Some(length) = files.by_ref().position(|unit| unit.iter().all(|&byte| byte == 0)) {
        if length == 0 {
            return Some(count);
        }
        let end = start + length * width;
        let bytes = &block[start..end];
        if !visit(if wide { DropFile::Wide(bytes) } else { DropFile::Ansi(bytes) }) {
            return None;
        }
        count += 1;
        start = end + width;
    }
    None
}


fn drop_file(block: &[u8], index: u32) -> DropFile<'_> {
    let mut result = DropFile::Missing;
    let mut position = 0;
    let count = scan_drop_files(block, |entry| {
        if position == index {
            result = entry;
            return false;
        }
        position += 1;
        true
    });
    if index == u32::MAX { count.map_or(DropFile::Missing, DropFile::Count) } else { result }
}

#[cfg(target_os = "linux")]
pub fn drop_file_paths(block: &[u8], only_one: bool, limit: usize) -> Option<Vec<String>> {
    let mut paths = Vec::new();
    let count = scan_drop_files(block, |entry| {
        if paths.len() < limit {
            paths.push(match entry {
                DropFile::Wide(bytes) => std::char::decode_utf16(wide_drop_units(bytes))
                    .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)).collect(),
                DropFile::Ansi(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                _ => unreachable!(),
            });
        }
        true
    })?;
    (count != 0 && (!only_one || count == 1)).then_some(paths)
}

unsafe fn copy_drop_filename<T: Default>(
    units: impl Iterator<Item = T>,
    length: usize,
    file: *mut T,
    capacity: u32,
) -> u32 {
    if file.is_null() || capacity == 0 {
        return length as u32;
    }
    let copied = length.min(capacity as usize - 1);
    for (index, unit) in units.take(copied).enumerate() {
        unsafe { file.add(index).write_unaligned(unit) };
    }
    unsafe { file.add(copied).write_unaligned(T::default()) };
    copied as u32
}

pub extern "win64" fn DragFinish(hdrop: usize) {
    crate::kernel32::GlobalFree(hdrop);
}

pub unsafe extern "win64" fn DragQueryPoint(hdrop: usize, point: *mut i32) -> i32 {
    let size = crate::kernel32::GlobalSize(hdrop);
    if hdrop == 0 || size < 20 {
        return 0;
    }
    let header = unsafe { &*(hdrop as *const [u8; 20]) };
    unsafe { query_drop_point(header, point) }
}

/// Read the mouse coordinates and client-area flag from a DROPFILES header.
///
/// A non-null point must be writable for two i32 values and must not overlap
/// the header.
pub unsafe fn query_drop_point(header: &[u8; 20], point: *mut i32) -> i32 {
    if point.is_null() {
        return 0;
    }
    let x = i32::from_le_bytes(header[4..8].try_into().unwrap());
    let y = i32::from_le_bytes(header[8..12].try_into().unwrap());
    let nonclient = header[12..16] != [0; 4];
    unsafe {
        point.write_unaligned(x);
        point.add(1).write_unaligned(y);
    }
    i32::from(!nonclient)
}

#[cfg(test)]
#[test]
fn drop_point_preserves_coordinates_for_nonclient_drops() {
    let mut header = [0; 20];
    header[4..8].copy_from_slice(&(-42_i32).to_le_bytes());
    header[8..12].copy_from_slice(&135_i32.to_le_bytes());
    let mut point = [0; 2];
    unsafe {
        assert_eq!(query_drop_point(&header, point.as_mut_ptr()), 1);
        assert_eq!(point, [-42, 135]);
        header[12] = 1;
        point.fill(0);
        assert_eq!(query_drop_point(&header, point.as_mut_ptr()), 0);
        assert_eq!(point, [-42, 135]);
    }
}

#[cfg(test)]
#[test]
fn drop_file_query_handles_both_encodings_and_truncation() {
    for wide in [false, true] {
        let mut block = vec![0; 24];
        block[0] = 24;
        block[16] = u8::from(wide);
        let paths = "first\0sécond\0\0";
        if wide {
            block.extend(paths.encode_utf16().flat_map(u16::to_le_bytes));
        } else {
            block.extend_from_slice(paths.as_bytes());
        }
        let mut output = [u16::MAX; 4];
        unsafe {
            assert_eq!(query_drop_file_w(&block, u32::MAX, output.as_mut_ptr(), 4), 2);
            assert_eq!(output, [u16::MAX; 4]);
            assert_eq!(query_drop_file_w(&block, 1, std::ptr::null_mut(), 0), 6);
            assert_eq!(query_drop_file_w(&block, 1, output.as_mut_ptr(), 4), 3);
            assert_eq!(output, ['s' as u16, 'é' as u16, 'c' as u16, 0]);
            assert_eq!(query_drop_file_w(&block, 2, output.as_mut_ptr(), 4), 0);
            let mut ansi = [0xff; 5];
            assert_eq!(query_drop_file_a(&block, u32::MAX, ansi.as_mut_ptr(), 5), 2);
            assert_eq!(ansi, [0xff; 5]);
            assert_eq!(query_drop_file_a(&block, 1, std::ptr::null_mut(), 0), 7);
            assert_eq!(query_drop_file_a(&block, 1, ansi.as_mut_ptr(), 5), 4);
            assert_eq!(&ansi, "séc\0".as_bytes());
            block.pop();
            assert_eq!(query_drop_file_w(&block, u32::MAX, std::ptr::null_mut(), 0), 0);
        }
    }
}

pub unsafe extern "win64" fn SHAddToRecentDocs(flags: u32, value: *const u8) {
    #[cfg(target_os = "linux")]
    unsafe { recent::add(flags, value) };
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        unsafe extern "system" {
            #[link_name = "SHAddToRecentDocs"]
            fn native_add_to_recent_docs(flags: u32, value: *const u8);
        }
        unsafe { native_add_to_recent_docs(flags, value) };
    }
}

pub unsafe extern "win64" fn ShellExecuteExW(info: *mut u8) -> i32 {
    if info.is_null() || unsafe { info.cast::<u32>().read_unaligned() } < 112 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let mask = unsafe { info.add(4).cast::<u32>().read_unaligned() };
    let string = |offset| unsafe { info.add(offset).cast::<*const u16>().read_unaligned() };
    let (instance, process) = unsafe {
        shell_execute(mask, string(16), string(24), string(32), string(40))
    };
    unsafe {
        info.add(56).cast::<usize>().write_unaligned(instance);
        info.add(104).cast::<usize>().write_unaligned(process);
    }
    i32::from(instance > 32)
}

#[cfg(test)]
#[test]
fn shell_execute_ex_reports_no_association_and_validates_layout() {
    let file: Vec<_> = "ms-calculator:".encode_utf16().chain([0]).collect();
    let mut info = [0u64; 14];
    info[0] = 111;
    assert_eq!(unsafe { ShellExecuteExW(info.as_mut_ptr().cast()) }, 0);
    assert_eq!(rt::guest_last_error(), 87);
    info[0] = 112 | (0x40u64 << 32);
    info[3] = file.as_ptr() as u64;
    info[13] = u64::MAX;
    assert_eq!(unsafe { ShellExecuteExW(info.as_mut_ptr().cast()) }, 0);
    assert_eq!(rt::guest_last_error(), 1155);
    assert_eq!(info[7], 31);
    assert_eq!(info[13], 0);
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

#[cfg(any(target_os = "linux", windows))]
pub mod change_notify;

pub unsafe extern "win64" fn DoSHChangeNotify(event: i32, flags: u32, first: *const u8, second: *const u8) {
    #[cfg(any(target_os = "linux", windows))]
    unsafe { change_notify::SHChangeNotify(event, flags, first, second) };
}

/// Launch through the shell and return either the process handle or a shell error code.
pub unsafe extern "win64" fn ShellExecuteWorker(
    _flags: u32,
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    _show: i32,
    process_out: *mut usize,
    error_out: *mut u32,
) -> i32 {
    if process_out.is_null() || error_out.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let (instance, process) = unsafe { shell_execute(0x40, std::ptr::null(), file, params, dir) };
    if instance > 32 {
        unsafe { process_out.write_unaligned(process) };
        1
    } else {
        let error = match instance {
            0 => 8, // Out of memory.
            32 => 2, // The command processor reports a missing file.
            code => code as u32,
        };
        unsafe { error_out.write_unaligned(error) };
        0
    }
}

#[cfg(test)]
#[test]
fn shell_execute_worker_reports_launch_failure() {
    let file: Vec<u16> = "mead-unsupported-scheme:".encode_utf16().chain([0]).collect();
    let null = std::ptr::null();
    let mut process = usize::MAX;
    let mut error = 0;
    assert_eq!(unsafe {
        ShellExecuteWorker(0, file.as_ptr(), null, null, 1, &mut process, &mut error)
    }, 0);
    assert_eq!(process, usize::MAX);
    assert_eq!(error, 31);
    assert_eq!(rt::guest_last_error(), 1155);
}

pub extern "win64" fn GetVDMCurrentDirectoriesStub(_cch: u32, _buf: *mut u8) -> u32 {
    0
}

pub extern "win64" fn MessageBeepStub(kind: u32) -> i32 {
    crate::user32::MessageBeep(kind)
}

#[cfg(windows)]
macro_rules! native_network_exports {
    ($($name:ident($($argument:ident: $ty:ty),+);)+) => {
        $(
            pub unsafe extern "win64" fn $name($($argument: $ty),+) -> u32 {
                #[link(name = "mpr")]
                unsafe extern "system" {
                    #[link_name = stringify!($name)]
                    fn native($($argument: $ty),+) -> u32;
                }
                unsafe { native($($argument),+) }
            }
        )+
    };
}

#[cfg(windows)]
native_network_exports! {
    WNetCancelConnection2W(name: *const u16, flags: u32, force: i32);
    WNetCancelConnection2A(name: *const u8, flags: u32, force: i32);
    WNetAddConnection2W(resource: *const u8, password: *const u16, username: *const u16, flags: u32);
    WNetAddConnection2A(resource: *const u8, password: *const u8, username: *const u8, flags: u32);
    WNetAddConnectionW(remote: *const u16, password: *const u16, local: *const u16);
    WNetAddConnectionA(remote: *const u8, password: *const u8, local: *const u8);
    WNetCancelConnectionW(name: *const u16, force: i32);
    WNetCancelConnectionA(name: *const u8, force: i32);
    WNetGetConnectionW(local: *const u16, remote: *mut u16, length: *mut u32);
    WNetGetConnectionA(local: *const u8, remote: *mut u8, length: *mut u32);
    WNetGetUserA(name: *const u8, output: *mut u8, length: *mut u32);
    WNetGetUserW(name: *const u16, output: *mut u16, length: *mut u32);
    WNetGetProviderNameA(network: u32, output: *mut u8, length: *mut u32);
    WNetGetProviderNameW(network: u32, output: *mut u16, length: *mut u32);
    WNetGetNetworkInformationA(provider: *const u8, output: *mut u8);
    WNetGetNetworkInformationW(provider: *const u16, output: *mut u8);
    WNetGetUniversalNameW(path: *const u16, level: u32, output: *mut u8, size: *mut u32);
    WNetGetUniversalNameA(path: *const u8, level: u32, output: *mut u8, size: *mut u32);
}

#[cfg(target_os = "linux")]
fn network_drive_letter(name: &str) -> Option<u8> {
    let [letter, b':'] = name.as_bytes() else { return None };
    letter.is_ascii_alphabetic().then(|| letter.to_ascii_uppercase())
}

#[cfg(target_os = "linux")]
fn network_status(result: Result<(), u32>) -> u32 {
    match result {
        Ok(()) => 0,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            error
        }
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetCancelConnection2W(name: *const u16, flags: u32, _: i32) -> u32 {
    network_status((|| {
        if flags & !1 != 0 {
            return Err(50); // ERROR_NOT_SUPPORTED
        }
        let name = unsafe { mead_rt::wide_to_string(name) }.ok_or(487u32)?;
        let drive = network_drive_letter(&name).ok_or(2250u32)?;
        crate::storage::drives::disconnect_smb(drive, flags & 1 != 0)
    })())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetCancelConnection2A(name: *const u8, flags: u32, force: i32) -> u32 {
    let name = unsafe { crate::storage::ansi_path(name) };
    unsafe { WNetCancelConnection2W(name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr()), flags, force) }
}

#[cfg(target_os = "linux")]
const SMB_PROVIDER_NAME: &str = "Microsoft Windows Network";

#[cfg(target_os = "linux")]
pub unsafe fn add_mounted_network_drive(
    resource_type: u32, local: *const u16, remote: *const u16, provider: *const u16,
    password: *const u16, username: *const u16, flags: u32,
) -> u32 {
    network_status((|| {
        if !matches!(flags, 0 | 1 | 4) || !password.is_null() || !username.is_null() {
            return Err(50); // Use the host mount's credentials.
        }
        if unsafe { mead_rt::wide_to_string(provider) }
            .is_some_and(|name| !name.eq_ignore_ascii_case(SMB_PROVIDER_NAME))
        {
            return Err(1204); // ERROR_BAD_PROVIDER
        }
        if resource_type > 1 {
            return Err(66); // ERROR_BAD_DEV_TYPE
        }
        let name = unsafe { mead_rt::wide_to_string(local) }.ok_or(1200u32)?;
        let drive = network_drive_letter(&name).ok_or(1200u32)?;
        let remote = unsafe { mead_rt::wide_to_string(remote) }.ok_or(67u32)?;
        crate::storage::drives::connect_smb(drive, &remote, flags & 1 != 0)
    })())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetAddConnection2W(
    resource: *const u8, password: *const u16, username: *const u16, flags: u32,
) -> u32 {
    if resource.is_null() {
        return network_status(Err(487));
    }
    unsafe {
        let field = |offset| resource.add(offset).cast::<*const u16>().read_unaligned();
        add_mounted_network_drive(
            resource.add(4).cast::<u32>().read_unaligned(),
            field(16), field(24), field(40), password, username, flags,
        )
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn add_mounted_network_drive_a(
    resource_type: u32, local: *const u8, remote: *const u8, provider: *const u8,
    password: *const u8, username: *const u8, flags: u32,
) -> u32 {
    if !password.is_null() || !username.is_null() {
        return network_status(Err(50));
    }
    let local = unsafe { crate::storage::ansi_path(local) };
    let remote = unsafe { crate::storage::ansi_path(remote) };
    let provider = unsafe { crate::storage::ansi_path(provider) };
    let wide_ptr = |name: &Option<Vec<u16>>| name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr());
    unsafe {
        add_mounted_network_drive(
            resource_type, wide_ptr(&local), wide_ptr(&remote), wide_ptr(&provider),
            std::ptr::null(), std::ptr::null(), flags,
        )
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetAddConnection2A(
    resource: *const u8, password: *const u8, username: *const u8, flags: u32,
) -> u32 {
    if resource.is_null() {
        return network_status(Err(487));
    }
    unsafe {
        let field = |offset| resource.add(offset).cast::<*const u8>().read_unaligned();
        add_mounted_network_drive_a(
            resource.add(4).cast::<u32>().read_unaligned(),
            field(16), field(24), field(40), password, username, flags,
        )
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetAddConnectionW(
    remote: *const u16, password: *const u16, local: *const u16,
) -> u32 {
    unsafe { add_mounted_network_drive(1, local, remote, std::ptr::null(), password, std::ptr::null(), 1) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetAddConnectionA(
    remote: *const u8, password: *const u8, local: *const u8,
) -> u32 {
    unsafe { add_mounted_network_drive_a(1, local, remote, std::ptr::null(), password, std::ptr::null(), 1) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetCancelConnectionW(name: *const u16, force: i32) -> u32 {
    unsafe { WNetCancelConnection2W(name, 0, force) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetCancelConnectionA(name: *const u8, force: i32) -> u32 {
    unsafe { WNetCancelConnection2A(name, 0, force) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetConnectionW(
    local: *const u16,
    remote: *mut u16,
    length: *mut u32,
) -> u32 {
    let local = unsafe { mead_rt::wide_to_string(local) };
    unsafe { get_network_connection(local.as_deref(), remote, length, |name| name.encode_utf16().chain([0]).collect()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetConnectionA(
    local: *const u8, remote: *mut u8, length: *mut u32,
) -> u32 {
    let local = (!local.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(local.cast()) }.to_string_lossy());
    unsafe { get_network_connection(local.as_deref(), remote, length, |name| name.bytes().chain([0]).collect()) }
}

#[cfg(target_os = "linux")]
unsafe fn get_network_connection<T: Copy>(
    local: Option<&str>, remote: *mut T, length: *mut u32, encode: impl FnOnce(&str) -> Vec<T>,
) -> u32 {
    network_status((|| {
        let local = local.ok_or(487u32)?;
        if length.is_null() {
            return Err(487);
        }
        let capacity = unsafe { length.read_unaligned() };
        if remote.is_null() && capacity != 0 {
            return Err(487);
        }
        let letter = network_drive_letter(local).ok_or(1200u32)?;
        let name = crate::storage::drives::network_connection(letter)?;
        unsafe { write_network_string(encode(&name), remote, length, capacity) }
    })())
}

#[cfg(target_os = "linux")]
unsafe fn write_network_string<T: Copy>(
    name: Vec<T>, output: *mut T, length: *mut u32, capacity: u32,
) -> Result<(), u32> {
    if capacity < name.len() as u32 {
        unsafe { length.write_unaligned(name.len() as u32) };
        return Err(234); // ERROR_MORE_DATA
    }
    for (index, value) in name.into_iter().enumerate() {
        unsafe { output.add(index).write_unaligned(value) };
    }
    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn get_network_user<T: Copy>(
    name: Option<&str>, output: *mut T, length: *mut u32, encode: impl FnOnce(&str) -> Vec<T>,
) -> u32 {
    network_status((|| {
        if length.is_null() {
            return Err(487);
        }
        let capacity = unsafe { length.read_unaligned() };
        if output.is_null() && capacity != 0 {
            return Err(487);
        }
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            let drive = network_drive_letter(name).ok_or(2250u32)?;
            return match crate::storage::drives::network_connection(drive) {
                Ok(_) => Err(50), // SMB authentication belongs to the host mount.
                Err(1200 | 1201) => Err(2250),
                Err(status) => Err(status),
            };
        }
        let user = encode(crate::kernel32::GUEST_PROFILE_USER);
        unsafe { write_network_string(user, output, length, capacity) }
    })())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetUserA(name: *const u8, output: *mut u8, length: *mut u32) -> u32 {
    let name = (!name.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_string_lossy());
    unsafe { get_network_user(name.as_deref(), output, length, |user| user.bytes().chain([0]).collect()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetUserW(name: *const u16, output: *mut u16, length: *mut u32) -> u32 {
    let name = unsafe { mead_rt::wide_to_string(name) };
    unsafe { get_network_user(name.as_deref(), output, length, |user| user.encode_utf16().chain([0]).collect()) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn network_user_sizes_buffers_and_uses_the_guest_profile() {
    unsafe {
        let mut length = 0;
        assert_eq!(WNetGetUserW(std::ptr::null(), std::ptr::null_mut(), &mut length), 234);
        let mut name = vec![0xffff; length as usize];
        assert_eq!(WNetGetUserW([0].as_ptr(), name.as_mut_ptr(), &mut length), 0);
        assert_eq!(String::from_utf16(&name[..name.len() - 1]).unwrap(), "Default");
        assert_eq!(name.last(), Some(&0));

        let mut ansi = [0xff; 8];
        assert_eq!(WNetGetUserA(std::ptr::null(), ansi.as_mut_ptr(), &mut length), 0);
        assert_eq!(&ansi, b"Default\0");
        assert_eq!(WNetGetUserA(c"invalid".as_ptr().cast(), ansi.as_mut_ptr(), &mut length), 2250);
    }
}

#[cfg(target_os = "linux")]
unsafe fn get_network_provider<T: Copy>(
    network: u32, output: *mut T, length: *mut u32, encode: impl FnOnce(&str) -> Vec<T>,
) -> u32 {
    network_status((|| {
        if output.is_null() || length.is_null() {
            return Err(487); // ERROR_INVALID_ADDRESS
        }
        if network >> 16 != 2 { // WNNC_NET_LANMAN
            return Err(1222); // ERROR_NO_NETWORK
        }
        let capacity = unsafe { length.read_unaligned() };
        unsafe { write_network_string(encode(SMB_PROVIDER_NAME), output, length, capacity) }
    })())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetProviderNameA(network: u32, output: *mut u8, length: *mut u32) -> u32 {
    unsafe { get_network_provider(network, output, length, |name| name.bytes().chain([0]).collect()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetProviderNameW(network: u32, output: *mut u16, length: *mut u32) -> u32 {
    unsafe { get_network_provider(network, output, length, |name| name.encode_utf16().chain([0]).collect()) }
}

#[cfg(target_os = "linux")]
pub unsafe fn network_provider_information(
    provider: *const u8, output: *mut u8, wide: bool, pointer_size: usize,
) -> u32 {
    network_status((|| {
        if provider.is_null() || output.is_null() {
            return Err(487);
        }
        let name = if wide {
            unsafe { mead_rt::wide_to_string(provider.cast()) }.ok_or(1204u32)?
        } else {
            unsafe { std::ffi::CStr::from_ptr(provider.cast()) }.to_string_lossy().into_owned()
        };
        if !name.eq_ignore_ascii_case(SMB_PROVIDER_NAME) {
            return Err(1204); // ERROR_BAD_PROVIDER
        }
        let size = if pointer_size == 4 { 32 } else { 40 };
        if unsafe { output.cast::<u32>().read_unaligned() } < size {
            return Err(87); // WN_BAD_VALUE
        }
        let network_offset = 16 + pointer_size;
        unsafe {
            output.write_bytes(0, size as usize);
            output.cast::<u32>().write_unaligned(size);
            output.add(4).cast::<u32>().write_unaligned(0x0001_0000); // Mead provider version
            output.add(network_offset).cast::<u16>().write_unaligned(2); // LAN Manager
            output.add(network_offset + 8).cast::<u32>().write_unaligned(0x03ff_ffff & !(1 << 2));
        }
        Ok(())
    })())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetNetworkInformationA(provider: *const u8, output: *mut u8) -> u32 {
    unsafe { network_provider_information(provider, output, false, 8) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetNetworkInformationW(provider: *const u16, output: *mut u8) -> u32 {
    unsafe { network_provider_information(provider.cast(), output, true, 8) }
}

#[cfg(target_os = "linux")]
pub unsafe fn network_universal_name(
    path: *const u8, level: u32, output: *mut u8, size: *mut u32, wide: bool, pointer_size: usize,
) -> u32 {
    network_status((|| {
        if path.is_null() || size.is_null() {
            return Err(487);
        }
        let count = match level {
            1 => 1,
            2 => 3,
            _ => return Err(124), // ERROR_INVALID_LEVEL
        };
        let path = if wide {
            unsafe { mead_rt::wide_to_string(path.cast()) }.ok_or(1200u32)?
        } else {
            unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_string_lossy().into_owned()
        };
        let drive = path.get(..2).and_then(network_drive_letter).ok_or(1200u32)?;
        let connection = crate::storage::drives::network_connection(drive)?;
        let absolute = crate::storage::drives::absolute(&path).ok_or(1200u32)?
            .map_err(|_| 1200u32)?;
        let remaining = absolute.get(2..).ok_or(1200u32)?;
        let universal = format!("{connection}{remaining}");
        unsafe { write_network_names(&[&universal, &connection, remaining][..count], output, size, wide, pointer_size) }
    })())
}

#[cfg(target_os = "linux")]
unsafe fn write_network_names(
    names: &[&str], output: *mut u8, size: *mut u32, wide: bool, pointer_size: usize,
) -> Result<(), u32> {
    let strings: Vec<Vec<u8>> = names.iter().map(|name| {
        if wide {
            name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
        } else {
            name.bytes().chain([0]).collect()
        }
    }).collect();
    let header = names.len() * pointer_size;
    let required = header + strings.iter().map(Vec::len).sum::<usize>();
    if (unsafe { size.read_unaligned() } as usize) < required {
        unsafe { size.write_unaligned(required as u32) };
        return Err(234);
    }
    if output.is_null() {
        return Err(487);
    }
    let mut offset = header;
    for (index, string) in strings.iter().enumerate() {
        let address = output.wrapping_add(offset) as usize;
        let pointer = unsafe { output.add(index * pointer_size) };
        if pointer_size == 4 {
            unsafe { pointer.cast::<u32>().write_unaligned(address as u32) };
        } else {
            unsafe { pointer.cast::<usize>().write_unaligned(address) };
        }
        unsafe { std::ptr::copy_nonoverlapping(string.as_ptr(), output.add(offset), string.len()) };
        offset += string.len();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetUniversalNameW(
    path: *const u16, level: u32, output: *mut u8, size: *mut u32,
) -> u32 {
    unsafe { network_universal_name(path.cast(), level, output, size, true, 8) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WNetGetUniversalNameA(
    path: *const u8, level: u32, output: *mut u8, size: *mut u32,
) -> u32 {
    unsafe { network_universal_name(path, level, output, size, false, 8) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn ansi_network_drive_exports_validate_guest_arguments() {
    unsafe {
        let mut length = 0;
        assert_eq!(WNetGetConnectionA(c"not a drive".as_ptr().cast(), std::ptr::null_mut(), &mut length), 1200);
        assert_eq!(WNetCancelConnection2A(c"not a drive".as_ptr().cast(), 0, 0), 2250);
        assert_eq!(WNetAddConnection2A(std::ptr::null(), std::ptr::null(), std::ptr::null(), 0), 487);
        assert_eq!(mead_rt::guest_last_error(), 487);
        assert_eq!(WNetAddConnectionA(std::ptr::null(), std::ptr::null(), c"not a drive".as_ptr().cast()), 1200);
        assert_eq!(WNetCancelConnectionA(c"not a drive".as_ptr().cast(), 0), 2250);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn smb_provider_name_reports_character_capacity_and_copies_terminator() {
    let mut output = [0xffffu16; 32];
    let mut length = 1;
    unsafe {
        assert_eq!(WNetGetProviderNameW(0x20000, output.as_mut_ptr(), &mut length), 234);
        assert_eq!(length as usize, SMB_PROVIDER_NAME.len() + 1);
        assert_eq!(output[0], 0xffff);
        assert_eq!(WNetGetProviderNameW(0x20000, output.as_mut_ptr(), &mut length), 0);
        assert_eq!(mead_rt::wide_to_string(output.as_ptr()).as_deref(), Some(SMB_PROVIDER_NAME));
        assert_eq!(WNetGetProviderNameW(0x30000, output.as_mut_ptr(), &mut length), 1222);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn smb_provider_information_uses_the_guest_structure_size() {
    let mut output = [0xffu8; 48];
    let provider = c"Microsoft Windows Network".as_ptr().cast();
    unsafe {
        let base = output.as_mut_ptr();
        base.cast::<u32>().write_unaligned(31);
        assert_eq!(network_provider_information(provider, base, false, 4), 87);
        base.cast::<u32>().write_unaligned(48);
        assert_eq!(network_provider_information(provider, base, false, 4), 0);
        assert_eq!(base.cast::<u32>().read_unaligned(), 32);
        assert_eq!(base.add(20).cast::<u16>().read_unaligned(), 2);
        assert_eq!(output[32], 0xff);
        base.cast::<u32>().write_unaligned(40);
        assert_eq!(WNetGetNetworkInformationA(provider, base), 0);
        assert_eq!(base.add(24).cast::<u16>().read_unaligned(), 2);
        assert_eq!(base.add(32).cast::<u32>().read_unaligned(), 0x03ff_fffb);
        assert_eq!(output[40], 0xff);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn universal_name_packs_guest_pointers_and_counts_bytes() {
    let mut buffer = [0u8; 128];
    let base = buffer.as_mut_ptr();
    let mut size = 0;
    let names = [r"\\s\share\é", r"\\s\share", r"\é"];
    unsafe {
        assert_eq!(write_network_names(&names, base, &mut size, true, 8), Err(234));
        assert_eq!(size as usize, 24 + names.iter().map(|name| (name.encode_utf16().count() + 1) * 2).sum::<usize>());
        assert_eq!(write_network_names(&names, base, &mut size, true, 8), Ok(()));
        let mut offset = 24;
        for (index, name) in names.into_iter().enumerate() {
            assert_eq!(base.add(index * 8).cast::<usize>().read_unaligned(), base.add(offset) as usize);
            for unit in name.encode_utf16().chain([0]) {
                assert_eq!(base.add(offset).cast::<u16>().read_unaligned(), unit);
                offset += 2;
            }
        }
        assert_eq!(write_network_names(&names[..1], base, &mut size, false, 4), Ok(()));
        assert_eq!(base.cast::<u32>().read_unaligned(), base.add(4) as usize as u32);
        assert_eq!(&buffer[4..4 + names[0].len()], names[0].as_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(not(any(target_os = "linux", windows)))]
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

#[cfg(not(any(target_os = "linux", windows)))]
pub extern "win64" fn FindFirstStreamWStub(
    _file: *const u16,
    _level: u32,
    _data: *mut u8,
    _flags: u32,
) -> usize {
    usize::MAX // INVALID_HANDLE_VALUE
}

#[cfg(not(any(target_os = "linux", windows)))]
pub extern "win64" fn FindNextStreamWStub(_handle: usize, _data: *mut u8) -> i32 {
    0
}

pub extern "win64" fn SaferWorker(_a: usize, _b: usize, _c: usize, _d: usize) -> i32 {
    0
}

pub extern "win64" fn CmdBatNotificationStub(_starting: u32) -> i32 {
    0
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
pub(crate) fn association_registry_string(suffix: &str, value: &str) -> Option<String> {
    [r"HKCU\Software\Classes", r"HKCR", r"HKLM\Software\Classes"]
        .into_iter()
        .find_map(|root| {
            crate::advapi32::installer_registry_string(&format!("{root}\\{suffix}"), value)
                .ok().flatten()
        })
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
    let registry = association_registry_string;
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
