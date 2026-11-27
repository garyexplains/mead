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
    spawn = sym spawn_from_list,
);

unsafe extern "win64" {
    pub(crate) fn mead_crt_spawnl(mode: i32, path: *const u8, first: *const u8) -> isize;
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

unsafe extern "win64" fn spawn_from_list(
    mode: i32,
    path: *const u8,
    arguments: *const *const u8,
) -> isize {
    if !matches!(mode, 0 | 1 | 3) || path.is_null() || unsafe { path.read() } == 0 {
        return fail(22);
    }
    let path = unsafe { CStr::from_ptr(path.cast()) }.to_string_lossy();
    let mut args = Vec::new();
    for index in 0..32768 {
        let arg = unsafe { arguments.add(index).read_unaligned() };
        if arg.is_null() {
            return spawn(mode, &path, &args);
        }
        args.push(
            unsafe { CStr::from_ptr(arg.cast()) }
                .to_string_lossy()
                .into_owned(),
        );
    }
    fail(7)
}

fn spawn(mode: i32, path: &str, args: &[String]) -> isize {
    if args.is_empty() {
        return fail(22);
    }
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
            0,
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
    if mode != 0 {
        return process[0] as isize;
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
