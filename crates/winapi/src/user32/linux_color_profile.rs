//! Default color profile for Mead's synthesized display.

use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use mead_rt as rt;

const PROFILE: &str = r"C:\Windows\System32\spool\drivers\color\sRGB Color Space Profile.icm";

fn ensure_profile() -> std::io::Result<()> {
    let destination = crate::storage::host_path(PROFILE)?;
    if destination.is_file() {
        return Ok(());
    }
    let data = [
        "/usr/share/color/icc/colord/sRGB.icc",
        "/usr/share/color/icc/ghostscript/esrgb.icc",
    ]
    .into_iter()
    .find_map(|path| fs::read(path).ok())
    .ok_or(std::io::ErrorKind::NotFound)?;

    let destination = crate::storage::writable_host_path(PROFILE)?;
    let directory = destination.parent().ok_or(std::io::ErrorKind::NotFound)?;
    fs::create_dir_all(directory)?;

    // Publish the complete profile without replacing an existing installation.
    static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
    let (temporary, mut file) = loop {
        let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!(".mead-icc-{}-{sequence}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => break (path, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = file.write_all(&data).and_then(|()| {
        drop(file);
        match fs::hard_link(&temporary, &destination) {
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists && destination.is_file() =>
            {
                Ok(())
            }
            result => result,
        }
    });
    let _ = fs::remove_file(temporary);
    result
}

fn profile_for_dc(dc: usize, size: *mut u32) -> bool {
    let error = if !matches!(super::linux_gdi::GetObjectType(dc), 3 | 10) {
        6
    } else if size.is_null() {
        87
    } else if let Err(error) = ensure_profile() {
        crate::storage::file_error(&error)
    } else {
        return true;
    };
    rt::set_guest_last_error(error);
    false
}

unsafe fn copy_profile<T: Copy>(size: *mut u32, output: *mut T, profile: &[T]) -> i32 {
    let required = profile.len() as u32;
    let capacity = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(required) };
    if output.is_null() || capacity < required {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            profile.as_ptr().cast::<u8>(),
            output.cast::<u8>(),
            std::mem::size_of_val(profile),
        )
    };
    1
}

pub unsafe extern "win64" fn GetICMProfileA(dc: usize, size: *mut u32, output: *mut u8) -> i32 {
    if !profile_for_dc(dc, size) {
        return 0;
    }
    let profile: Vec<_> = PROFILE.bytes().chain([0]).collect();
    unsafe { copy_profile(size, output, &profile) }
}

pub unsafe extern "win64" fn GetICMProfileW(dc: usize, size: *mut u32, output: *mut u16) -> i32 {
    if !profile_for_dc(dc, size) {
        return 0;
    }
    let profile: Vec<_> = PROFILE.encode_utf16().chain([0]).collect();
    unsafe { copy_profile(size, output, &profile) }
}
