//! Win64 CRT process launch adapters.

use std::ffi::CStr;
use std::ptr::null;

core::arch::global_asm!(
    ".global mead_crt_spawnl",
    "mead_crt_spawnl:",
    // Make the register arguments contiguous with the variadic stack arguments.
    "mov [rsp + 24], r8",
    "mov [rsp + 32], r9",
    "lea r8, [rsp + 24]",
    "sub rsp, 40",
    "call {spawn}",
    "add rsp, 40",
    "ret",
    ".global mead_crt_execl",
    "mead_crt_execl:",
    "mov [rsp + 16], rdx",
    "mov [rsp + 24], r8",
    "mov [rsp + 32], r9",
    "lea rdx, [rsp + 16]",
    "jmp {exec}",
    spawn = sym spawnv,
    exec = sym execv,
);

unsafe extern "win64" {
    pub(crate) fn mead_crt_spawnl(mode: i32, path: *const u8, first: *const u8) -> isize;
    pub(crate) fn mead_crt_execl(path: *const u8, first: *const u8) -> isize;
}

fn fail(errno: i32) -> isize {
    unsafe { (crate::msvcrt::_errno() as *mut i32).write(errno) };
    -1
}

fn launch_error() -> isize {
    fail(match mead_rt::guest_last_error() {
        2 | 3 | 126 => 2,
        5 | 32 | 367 => 13,
        8 | 14 => 12,
        193 | 216 => 8,
        _ => 22,
    })
}

pub(crate) unsafe extern "win64" fn spawnv(
    mode: i32,
    path: *const u8,
    arguments: *const *const u8,
) -> isize {
    unsafe { spawn_from_list(mode, path, arguments, false) }
}

pub(crate) unsafe extern "win64" fn execv(path: *const u8, arguments: *const *const u8) -> isize {
    unsafe { spawn_from_list(2, path, arguments, false) }
}

pub(crate) unsafe extern "win64" fn execvp(path: *const u8, arguments: *const *const u8) -> isize {
    unsafe { spawn_from_list(2, path, arguments, true) }
}

unsafe fn spawn_from_list(
    mode: i32,
    path: *const u8,
    arguments: *const *const u8,
    search_path: bool,
) -> isize {
    if !(0..=4).contains(&mode)
        || path.is_null()
        || arguments.is_null()
        || unsafe { path.read() } == 0
    {
        return fail(22);
    }
    let path = unsafe { CStr::from_ptr(path.cast()) }.to_string_lossy();
    let mut args = Vec::new();
    for index in 0..32768 {
        let arg = unsafe { arguments.add(index).read_unaligned() };
        if arg.is_null() {
            if args.first().is_none_or(String::is_empty) {
                return fail(22);
            }
            return spawn(mode, &path, &args, search_path);
        }
        args.push(
            unsafe { CStr::from_ptr(arg.cast()) }
                .to_string_lossy()
                .into_owned(),
        );
    }
    fail(7)
}

fn executable_path(name: &str, search_path: bool) -> Result<String, i32> {
    let (name, suffixes): (_, &[_]) = if let Some(exact) = name.strip_suffix('.') {
        (exact, &[""])
    } else if name
        .rsplit(['\\', '/', ':'])
        .next()
        .is_some_and(|leaf| leaf.contains('.'))
    {
        (name, &[""])
    } else {
        (name, &["", ".com", ".exe", ".bat", ".cmd"])
    };
    let path = if search_path && !name.contains(['\\', '/', ':']) {
        crate::storage::lookup_guest_env("PATH").unwrap_or_default()
    } else {
        String::new()
    };
    for directory in std::iter::once("").chain(path.split(';').filter(|value| !value.is_empty())) {
        let directory = directory.trim_matches('"');
        let prefix = if directory.is_empty() || directory.ends_with(['\\', '/']) {
            directory.to_owned()
        } else {
            format!("{directory}\\")
        };
        for suffix in suffixes {
            let candidate = format!("{prefix}{name}{suffix}");
            let Ok(host) = crate::storage::host_path(&candidate) else {
                continue;
            };
            match std::fs::metadata(&host) {
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(13);
                }
                Err(_) => return Err(8),
            }
            match std::fs::read(host) {
                Ok(bytes) => {
                    let image = mead_pe::Image::parse(&bytes).map_err(|_| 8)?;
                    if !matches!(
                        image.coff.machine,
                        mead_pe::Machine::X64 | mead_pe::Machine::X86
                    ) {
                        return Err(8);
                    }
                    return Ok(candidate);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(13);
                }
                Err(error) if error.kind() == std::io::ErrorKind::IsADirectory => {}
                Err(_) => return Err(8),
            }
        }
    }
    Err(2)
}

fn spawn(mode: i32, path: &str, args: &[String], search_path: bool) -> isize {
    let path = match executable_path(path, search_path) {
        Ok(path) => path,
        Err(error) => return fail(error),
    };
    let application: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut command: Vec<_> = crate::kernel32::quote_command_line_arguments(args)
        .encode_utf16()
        .chain([0])
        .collect();
    if command.len() > 32767 {
        return fail(7);
    }
    let mut startup = [0usize; 13];
    startup[0] = std::mem::size_of_val(&startup);
    let mut process = [0usize; 3];
    let created = unsafe {
        crate::kernel32::CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            if mode == 4 { 8 } else { 0 }, // DETACHED_PROCESS
            null(),
            null(),
            startup.as_ptr().cast(),
            process.as_mut_ptr().cast(),
        )
    };
    if created == 0 {
        return launch_error();
    }
    crate::storage::CloseHandle(process[1]);
    match mode {
        2 => {
            crate::storage::CloseHandle(process[0]);
            crate::msvcrt::_exit(0);
            unreachable!();
        }
        4 => {
            crate::storage::CloseHandle(process[0]);
            return 0;
        }
        1 | 3 => return process[0] as isize,
        _ => {}
    }
    let mut code = 0u32;
    let result = if crate::sync::WaitForSingleObject(process[0], u32::MAX) == 0
        && unsafe { crate::kernel32::GetExitCodeProcess(process[0], &mut code) } != 0
    {
        code as i32 as isize
    } else {
        launch_error()
    };
    crate::storage::CloseHandle(process[0]);
    result
}

#[test]
fn spawnl_rejects_an_empty_argument_list_before_launch() {
    let code = unsafe { mead_crt_spawnl(0, c"guest.exe".as_ptr().cast(), null()) };
    assert_eq!(code, -1);
    assert_eq!(
        unsafe { (crate::msvcrt::_errno() as *const i32).read() },
        22
    );
}
