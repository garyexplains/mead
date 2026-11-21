//! Linux PE32 execution with explicit Windows x86 ABI adapters.
use mead_host::linux::{
    x86::{Gates, Registers},
    ExecutableMapping,
};
use mead_loader::MappedImage;
use mead_pe::{Image, Symbol};
use mead_winapi::{kernel32 as k, storage as f};
use std::{collections::HashMap, ffi::CStr, io, ptr};

struct Import<'a> {
    dll: &'a str,
    name: &'a str,
}

const MODULES: &[&str] = &[
    "kernel32.dll",
    "advapi32.dll",
    "shell32.dll",
    "shfolder.dll",
    "comctl32.dll",
    "user32.dll",
    "gdi32.dll",
    "ole32.dll",
];
const MODULE_TOKEN: u32 = 0x2000;
const DYNAMIC: &[(&str, &str)] = &[
    ("shell32.dll", "SHGetFolderPathW"),
    ("shfolder.dll", "SHGetFolderPathW"),
    ("kernel32.dll", "IsWow64Process"),
    ("kernel32.dll", "GetUserDefaultUILanguage"),
];

fn module_token(name: &str) -> u32 {
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or_default();
    MODULES
        .iter()
        .position(|dll| file == *dll || dll.strip_suffix(".dll") == Some(file))
        .map_or(0, |i| MODULE_TOKEN + i as u32)
}

const STACK_SIZE: usize = 2 * 1024 * 1024;

pub fn run(image: &Image<'_>, guest_path: String, args: &[String]) -> i32 {
    match execute(image, guest_path, args) {
        Ok(code) => code as i32,
        Err(error) => {
            eprintln!("error: x86 guest: {error}");
            3
        }
    }
}

fn execute(image: &Image<'_>, guest_path: String, args: &[String]) -> io::Result<u32> {
    if image.tls().is_some() || !image.delay_imports().is_empty() {
        return Err(io::Error::other(
            "x86 static TLS and delay imports are unsupported",
        ));
    }
    std::fs::create_dir_all(f::installer_destination(r"C:\Windows\Temp")?)?;
    let mut memory = ExecutableMapping::allocate_x86(
        image.optional.size_of_image as usize,
        u32::try_from(image.optional.image_base).map_err(io::Error::other)?,
    )?;
    let base = memory.base() as u32;
    if u64::from(base) != image.optional.image_base && image.relocations().is_empty() {
        return Err(io::Error::other(
            "preferred address unavailable and image has no relocations",
        ));
    }
    let mapped = MappedImage::rebased(image, u64::from(base)).map_err(io::Error::other)?;
    let imports = image.imports();
    let mut table = Vec::new();
    let gates = Gates::new(image.imported_symbol_count() + DYNAMIC.len())?;
    unsafe {
        ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), memory.as_mut_ptr(), mapped.size())
    };
    for library in imports {
        for (position, symbol) in library.imports.iter().enumerate() {
            let name = match symbol {
                Symbol::Name { name, .. } => name.as_str(),
                Symbol::Ordinal(17) if library.dll_name.eq_ignore_ascii_case("comctl32.dll") => {
                    "InitCommonControls"
                }
                Symbol::Ordinal(_) => "#ordinal",
            };
            let offset = library.iat_rva as usize + position * 4;
            if offset.checked_add(4).is_none_or(|end| end > mapped.size()) {
                return Err(io::Error::other("import address is outside the PE32 image"));
            }
            unsafe {
                memory
                    .as_mut_ptr()
                    .add(offset)
                    .cast::<u32>()
                    .write_unaligned(gates.import(table.len()))
            };
            table.push(Import {
                dll: &library.dll_name,
                name,
            });
        }
    }
    let dynamic_offset = table.len();
    table.extend(DYNAMIC.iter().map(|&(dll, name)| Import { dll, name }));
    let stack = ExecutableMapping::allocate_x86(STACK_SIZE, 0)?;
    let start = stack.base() as u32;
    let end = start + STACK_SIZE as u32;
    let entry = image.optional.entry_rva;
    if entry == 0 || entry as usize >= mapped.size() {
        return Err(io::Error::other("entry point is outside the PE32 image"));
    }
    mead_rt::set_guest_args(
        std::iter::once(guest_path)
            .chain(args.iter().cloned())
            .collect(),
    );
    mead_rt::set_guest_image_base(base.into());
    mead_rt::set_guest_image_size(mapped.size() as u64);
    mead_host::linux::install_crash_reporter();
    mead_host::linux::set_crash_guest_image(base.into(), mapped.size() as u64);
    let command_line = low_command_line()?;
    let mut registers = Registers::default();
    registers.ip = base + entry;
    registers.sp = end - 128;
    unsafe { (registers.sp as *mut u32).write(gates.exit()) };
    mead_rt::log(format_args!(
        "entering PE32 guest at 0x{:08X} with x86 ABI",
        registers.ip
    ));

    let mut allocations = HashMap::new();
    let trace = std::env::var_os("MEAD_TRACE_X86").is_some();
    while let Some(id) = unsafe { gates.resume(&mut registers) } {
        let import = table
            .get(id)
            .ok_or_else(|| io::Error::other("invalid import gate"))?;
        if trace {
            mead_rt::log(format_args!("x86 {}!{}", import.dll, import.name));
        }
        let unsupported = || {
            io::Error::other(format!(
                "unimplemented x86 import {}!{}",
                import.dll, import.name
            ))
        };
        let words = stack_words(registers.sp, start, end)?;
        if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "ExitProcess" {
            return Ok(words[1]);
        }
        let (count, value) =
            if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "GetProcAddress" {
                let target = if words[2] > 0xffff {
                    let name =
                        unsafe { CStr::from_ptr(words[2] as *const std::ffi::c_char) }.to_bytes();
                    let module = words[1]
                        .checked_sub(MODULE_TOKEN)
                        .and_then(|index| MODULES.get(index as usize));
                    let index = DYNAMIC
                        .iter()
                        .position(|(dll, symbol)| module == Some(dll) && symbol.as_bytes() == name);
                    index.map_or(0, |index| gates.import(dynamic_offset + index))
                } else {
                    0
                };
                if target == 0 {
                    mead_rt::set_guest_last_error(127);
                }
                (2, target)
            } else {
                unsafe {
                    dispatch(
                        import,
                        &words[1..],
                        base,
                        command_line.base() as u32,
                        &mut allocations,
                    )
                }
                .ok_or_else(unsupported)?
            };
        registers.ip = words[0];
        registers.sp += (count + 1) * 4;
        registers.ax = value;
    }
    Ok(registers.ax)
}

fn stack_words(sp: u32, start: u32, end: u32) -> io::Result<[u32; 17]> {
    if sp < start || sp.checked_add(68).is_none_or(|limit| limit > end) {
        return Err(io::Error::other("invalid x86 import stack"));
    }
    Ok(unsafe { (sp as *const [u32; 17]).read_unaligned() })
}

fn low_command_line() -> io::Result<ExecutableMapping> {
    let line = unsafe {
        let source = k::GetCommandLineW();
        let mut n = 0;
        while source.add(n).read() != 0 {
            n += 1;
        }
        std::slice::from_raw_parts(source, n + 1)
    };
    let mut mapping = ExecutableMapping::allocate_x86(std::mem::size_of_val(line), 0)?;
    unsafe { ptr::copy_nonoverlapping(line.as_ptr(), mapping.as_mut_ptr().cast(), line.len()) };
    Ok(mapping)
}

unsafe fn dispatch(
    import: &Import<'_>,
    a: &[u32],
    image: u32,
    command_line: u32,
    allocations: &mut HashMap<u32, ExecutableMapping>,
) -> Option<(u32, u32)> {
    let dll = import.dll;
    macro_rules! call {
        ($count:literal, $func:path $(, $idx:literal)*) => {
            {
                #[allow(unused_unsafe)]
                let result = unsafe { $func($(a[$idx] as usize as _),*) };
                ($count, result as usize as u32)
            }
        };
    }
    if dll.eq_ignore_ascii_case("kernel32.dll") {
        return Some(match import.name {
            "SetErrorMode" => call!(1, k::SetErrorMode, 0),
            "GetVersionExW" => call!(1, k::GetVersionExW, 0),
            "GetTickCount" => call!(0, k::GetTickCount),
            "GetLastError" => call!(0, k::GetLastError),
            "GetCurrentProcess" => (0, u32::MAX),
            "GetCommandLineW" => (0, command_line),
            "GetModuleHandleW" | "GetModuleHandleA" if a[0] == 0 => (1, image),
            "GetModuleFileNameW" if matches!(a[0], 0) || a[0] == image => (3, unsafe {
                k::GetModuleFileNameW(0, a[1] as *mut u16, a[2])
            }),
            "GetModuleHandleW" | "LoadLibraryExW" | "LoadLibraryW" => {
                let name =
                    unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
                let count = if import.name == "LoadLibraryExW" {
                    3
                } else {
                    1
                };
                (count, module_token(&name))
            }
            "GetModuleHandleA" => {
                let name = unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) };
                (1, module_token(&name.to_string_lossy()))
            }
            "FreeLibrary"
                if a[0]
                    .checked_sub(MODULE_TOKEN)
                    .is_some_and(|i| (i as usize) < MODULES.len()) =>
            {
                (1, 1)
            }
            "GetUserDefaultUILanguage" => call!(0, k::GetUserDefaultUILanguage),
            "IsWow64Process" if a[0] == u32::MAX && a[1] != 0 => {
                unsafe { (a[1] as *mut u32).write_unaligned(1) };
                (2, 1)
            }
            "GetWindowsDirectoryW" => call!(2, k::GetWindowsDirectoryW, 0, 1),
            "GetSystemDirectoryW" => call!(2, f::GetSystemDirectoryW, 0, 1),
            "GetTempFileNameW" => (4, unsafe {
                temp_file_name(
                    a[0] as *const u16,
                    a[1] as *const u16,
                    a[2],
                    a[3] as *mut u16,
                )
            }),
            "GetTempPathW" => call!(2, k::GetTempPathW, 0, 1),
            "GetFileAttributesW" => call!(1, f::GetFileAttributesW, 0),
            "CreateDirectoryW" => call!(2, k::CreateDirectoryW, 0, 1),
            "CopyFileW" => call!(3, f::CopyFileW, 0, 1, 2),
            "DeleteFileW" => call!(1, f::DeleteFileW, 0),
            "SetCurrentDirectoryW" => call!(1, f::SetCurrentDirectoryW, 0),
            "CloseHandle" => call!(1, f::CloseHandle, 0),
            "lstrcpynW" => call!(3, k::lstrcpynW, 0, 1, 2),
            "lstrcatW" => call!(2, k::lstrcatW, 0, 1),
            "CompareFileTime" => call!(2, k::CompareFileTime, 0, 1),
            "MulDiv" => call!(3, k::MulDiv, 0, 1, 2),
            "ExpandEnvironmentStringsW" => call!(3, k::ExpandEnvironmentStringsW, 0, 1, 2),
            "MoveFileExW" => call!(3, f::MoveFileExW, 0, 1, 2),
            "MoveFileW" => (
                2,
                unsafe { f::MoveFileExW(a[0] as *const u16, a[1] as *const u16, 0) } as u32,
            ),
            "SetFileTime" => call!(4, f::SetFileTime, 0, 1, 2, 3),
            "MultiByteToWideChar" => call!(6, k::MultiByteToWideChar, 0, 1, 2, 3, 4, 5),
            "WideCharToMultiByte" => call!(8, k::WideCharToMultiByte, 0, 1, 2, 3, 4, 5, 6, 7),
            "lstrlenW" => call!(1, k::lstrlenW, 0),
            "lstrlenA" => (
                1,
                if a[0] == 0 {
                    0
                } else {
                    unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) }
                        .to_bytes()
                        .len() as u32
                },
            ),
            "SetFileAttributesW" => call!(2, f::SetFileAttributesW, 0, 1),
            "RemoveDirectoryW" => call!(1, f::RemoveDirectoryW, 0),
            "SetEnvironmentVariableW" => call!(2, f::SetEnvironmentVariableW, 0, 1),
            "CreateFileW" if a[3] == 0 => call!(7, f::CreateFileW, 0, 1, 2, 3, 4, 5, 6),
            "ReadFile" if a[4] == 0 => call!(5, f::ReadFile, 0, 1, 2, 3, 4),
            "WriteFile" if a[4] == 0 => call!(5, f::WriteFile, 0, 1, 2, 3, 4),
            "GlobalAlloc" => {
                let handle = ExecutableMapping::allocate_x86(a[1] as usize, 0)
                    .ok()
                    .map_or(0, |memory| {
                        let handle = memory.base() as u32;
                        allocations.insert(handle, memory);
                        handle
                    });
                (2, handle)
            }
            "GlobalLock" => (
                1,
                if allocations.contains_key(&a[0]) {
                    a[0]
                } else {
                    0
                },
            ),
            "GlobalUnlock" => (1, 0),
            "GlobalFree" => (
                1,
                if a[0] == 0 || allocations.remove(&a[0]).is_some() {
                    0
                } else {
                    a[0]
                },
            ),
            "Sleep" => {
                mead_winapi::synonyms::Sleep(a[0]);
                (1, 0)
            }
            "GetFullPathNameW" => {
                let mut part = ptr::null_mut();
                let result = unsafe {
                    k::GetFullPathNameW(a[0] as *const u16, a[1], a[2] as *mut u16, &mut part)
                };
                if a[3] != 0 && result != 0 && result < a[1] {
                    unsafe { (a[3] as *mut u32).write_unaligned(part as usize as u32) };
                }
                (4, result)
            }
            "GetFileSize" => call!(2, f::GetFileSize, 0, 1),
            "SetFilePointer" => call!(4, f::SetFilePointer, 0, 1, 2, 3),
            "GetDiskFreeSpaceW" => call!(5, f::GetDiskFreeSpaceW, 0, 1, 2, 3, 4),
            "FindFirstFileW" => call!(2, f::FindFirstFileW, 0, 1),
            "FindNextFileW" => call!(2, f::FindNextFileW, 0, 1),
            "FindClose" => call!(1, f::FindClose, 0),
            "lstrcmpW" => call!(2, k::lstrcmpW, 0, 1),
            "lstrcmpiW" => call!(2, k::lstrcmpiW, 0, 1),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("advapi32.dll") {
        use mead_winapi::advapi32 as reg;
        return Some(match import.name {
            "RegOpenKeyExW" if a[4] != 0 => {
                let mut key = 0;
                let result = unsafe {
                    reg::RegOpenKeyExW(a[0] as usize, a[1] as *const u16, a[2], a[3], &mut key)
                };
                if result == 0 {
                    unsafe { (a[4] as *mut u32).write_unaligned(key as u32) };
                }
                (5, result as u32)
            }
            "RegCreateKeyExW" if a[6] == 0 && a[7] != 0 => {
                let mut key = 0;
                let result = unsafe {
                    reg::RegCreateKeyExW(
                        a[0] as usize,
                        a[1] as *const u16,
                        a[2],
                        a[3] as *const u16,
                        a[4],
                        a[5],
                        ptr::null(),
                        &mut key,
                        a[8] as *mut u32,
                    )
                };
                if result == 0 {
                    unsafe { (a[7] as *mut u32).write_unaligned(key as u32) };
                }
                (9, result as u32)
            }
            "RegQueryValueExW" => call!(6, reg::RegQueryValueExW, 0, 1, 2, 3, 4, 5),
            "RegSetValueExW" => call!(6, reg::RegSetValueExW, 0, 1, 2, 3, 4, 5),
            "RegDeleteValueW" => call!(2, reg::RegDeleteValueW, 0, 1),
            "RegDeleteKeyW" => (
                2,
                reg::RegDeleteKeyExW(a[0] as usize, a[1] as *const u16, 0, 0) as u32,
            ),
            "RegCloseKey" => call!(1, reg::RegCloseKey, 0),
            _ => return None,
        });
    }
    if (dll.eq_ignore_ascii_case("shell32.dll") || dll.eq_ignore_ascii_case("shfolder.dll"))
        && import.name == "SHGetFolderPathW"
    {
        return Some(call!(
            5,
            mead_winapi::shell32::SHGetFolderPathW,
            0,
            1,
            2,
            3,
            4
        ));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetFileInfoW" && a[4] == 0 {
        let exists = unsafe { f::GetFileAttributesW(a[0] as *const u16) } != u32::MAX;
        return Some((5, u32::from(exists)));
    }
    if dll.eq_ignore_ascii_case("ole32.dll") {
        return Some(match import.name {
            "CoCreateInstance" if a[4] != 0 => {
                // x86 COM classes require x86 vtables and cannot publish
                // pointers to Mead's Win64 COM objects.
                unsafe { (a[4] as *mut u32).write_unaligned(0) };
                (5, 0x8004_0154) // REGDB_E_CLASSNOTREG
            }
            "OleInitialize" => call!(1, mead_winapi::ole::OleInitialize, 0),
            "OleUninitialize" => {
                mead_winapi::ole::OleUninitialize();
                (0, 0)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("user32.dll") {
        return Some(match import.name {
            "CharPrevW" => (2, if a[1] > a[0] { a[1] - 2 } else { a[0] }),
            "CharNextA" => (
                1,
                a[0] + u32::from(a[0] != 0 && unsafe { (a[0] as *const u8).read() } != 0),
            ),
            "CharNextW" => call!(1, mead_winapi::user32::CharNextW, 0),
            "wsprintfW" => {
                // The x86 caller cleans up cdecl arguments. Widen the words
                // for the Win64 va_list consumed by Mead's formatter.
                let mut arguments = [0u64; 64];
                for (slot, word) in arguments.iter_mut().zip(&a[2..]) {
                    *slot = u64::from(*word);
                }
                (0, unsafe {
                    mead_winapi::user32::wvsprintfW(
                        a[0] as *mut u16,
                        a[1] as *const u16,
                        arguments.as_ptr() as usize,
                    )
                } as u32)
            }
            "LoadImageW" => call!(6, mead_winapi::user32::LoadImageW, 0, 1, 2, 3, 4, 5),
            "LoadCursorW" => call!(2, mead_winapi::user32::LoadCursorW, 0, 1),
            "SetCursor" => call!(1, mead_winapi::user32::SetCursor, 0),
            "GetSysColor" => call!(1, mead_winapi::user32::GetSysColor, 0),
            "GetDlgItem" => call!(2, mead_winapi::user32::GetDlgItem, 0, 1),
            "SetForegroundWindow" => call!(1, mead_winapi::user32::SetForegroundWindow, 0),
            "SetWindowTextW" => call!(2, mead_winapi::user32::SetWindowTextW, 0, 1),
            "IsWindow" => call!(1, mead_winapi::user32::IsWindow, 0),
            "ShowWindow" => call!(2, mead_winapi::user32::ShowWindow, 0, 1),
            "SendMessageTimeoutW" if a[0] == 0xffff => {
                let result = mead_winapi::user32::broadcast_message(
                    a[1],
                    a[2] as usize,
                    a[3] as i32 as isize,
                );
                if a[6] != 0 {
                    unsafe { (a[6] as *mut u32).write_unaligned(result as u32) };
                }
                (7, 1)
            }
            "GetSystemMetrics" => call!(1, mead_winapi::user32::GetSystemMetrics, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("comctl32.dll") && import.name == "InitCommonControls" {
        mead_winapi::user32::InitCommonControls();
        return Some((0, 0));
    }
    None
}

// A nonzero unique value formats a name. With zero, reserve the name
// atomically through the same guest path and file APIs used by the installer.
unsafe fn temp_file_name(path: *const u16, prefix: *const u16, unique: u32, out: *mut u16) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let Some(directory) = (unsafe { mead_rt::wide_to_string(path) }) else {
        return 0;
    };
    if out.is_null() || directory.is_empty() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let prefix: String = unsafe { mead_rt::wide_to_string(prefix) }
        .unwrap_or_default()
        .chars()
        .take(3)
        .collect();
    if prefix.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let directory = directory.trim_end_matches(['\\', '/']);
    for _ in 0..65535 {
        let id = if unique == 0 {
            (NEXT.fetch_add(1, Ordering::Relaxed).wrapping_sub(1)) % 65535 + 1
        } else {
            unique & 0xffff
        };
        let name: Vec<u16> = format!(r"{directory}\{prefix}{id:X}.tmp")
            .encode_utf16()
            .chain([0])
            .collect();
        if name.len() > 260 {
            mead_rt::set_guest_last_error(206);
            return 0;
        }
        if unique == 0 {
            let handle =
                unsafe { f::CreateFileW(name.as_ptr(), 0x40000000, 0, ptr::null(), 1, 0x80, 0) };
            if handle == usize::MAX {
                if k::GetLastError() == 80 || k::GetLastError() == 183 {
                    continue;
                }
                return 0;
            }
            f::CloseHandle(handle);
        }
        unsafe { ptr::copy_nonoverlapping(name.as_ptr(), out, name.len()) };
        return id;
    }
    mead_rt::set_guest_last_error(80);
    0
}
