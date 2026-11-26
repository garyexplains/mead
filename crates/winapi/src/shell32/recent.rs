//! Per-user recent-document shortcuts on Linux.

use std::{
    fs::{self, OpenOptions},
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

const LINK_CLASS: u128 = 0x46000000000000c00000000000021401;
const LINK_FLAGS: u32 = 0x88; // IsUnicode | HasRelativePath

fn link_bytes(target: &str) -> Option<Vec<u8>> {
    let units: Vec<u16> = target.encode_utf16().collect();
    let length = u16::try_from(units.len()).ok()?;
    let mut bytes = vec![0; 76];
    bytes[..4].copy_from_slice(&76u32.to_le_bytes());
    bytes[4..20].copy_from_slice(&LINK_CLASS.to_le_bytes());
    bytes[20..24].copy_from_slice(&LINK_FLAGS.to_le_bytes());
    bytes[60..64].copy_from_slice(&1u32.to_le_bytes()); // SW_SHOWNORMAL
    bytes.extend(length.to_le_bytes());
    for unit in units {
        bytes.extend(unit.to_le_bytes());
    }
    bytes.extend([0; 4]); // TerminalBlock
    Some(bytes)
}

fn record(directory: &Path, target: &str, name: &str) -> io::Result<()> {
    static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
    let Some(bytes) = link_bytes(target) else {
        return Ok(());
    };
    fs::create_dir_all(directory)?;
    let mut hash = DefaultHasher::new();
    target.to_lowercase().hash(&mut hash);
    let name: String = name.chars().take(48).collect();
    let destination = directory.join(format!("{name} ({:016x}).lnk", hash.finish()));
    let temporary = directory.join(format!(
        ".mead-recent-{}-{}.tmp",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed),
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = file.write_all(&bytes);
    drop(file);
    if let Err(error) = result.and_then(|()| fs::rename(&temporary, destination)) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

fn clear(directory: &Path) {
    if let Ok(entries) = fs::read_dir(directory) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
            {
                let _ = fs::remove_file(path);
            }
        }
    }
}

unsafe fn target_path(flags: u32, value: *const u8) -> Option<String> {
    match flags {
        1 => unsafe { super::item_path(value.cast()) },
        2 => Some(
            unsafe { std::ffi::CStr::from_ptr(value.cast()) }
                .to_string_lossy()
                .into_owned(),
        ),
        3 => unsafe { mead_rt::wide_to_string(value.cast()) },
        5 => {
            let pidl = unsafe { value.cast::<*const u16>().read_unaligned() };
            unsafe { super::item_path(pidl) }
        }
        _ => None,
    }
}

pub(super) unsafe fn add(flags: u32, value: *const u8) {
    if value.is_null() {
        if let Ok(directory) = crate::storage::writable_host_path(super::RECENT_FOLDER) {
            clear(&directory);
        }
        return;
    }
    let Some(path) = (unsafe { target_path(flags, value) }) else {
        return;
    };
    record_selected(&path, false);
}

pub(crate) fn record_selected(path: &str, save: bool) {
    let Ok(directory) = crate::storage::writable_host_path(super::RECENT_FOLDER) else {
        return;
    };
    let Ok(host) = crate::storage::host_path(path) else {
        return;
    };
    let valid_target =
        host.is_file() || (save && !host.exists() && host.parent().is_some_and(Path::is_dir));
    if !valid_target
        || host
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return;
    }
    let Some(name) = host.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    let target = crate::storage::dos_path(&host)
        .unwrap_or_else(|| path.to_owned())
        .replace('/', "\\");
    let _ = record(&directory, &target, name);
}

#[test]
fn recent_shortcut_contains_unicode_target() {
    let bytes = link_bytes(r"C:\Docs\résumé.txt").unwrap();
    assert_eq!(&bytes[..4], &76u32.to_le_bytes());
    assert_eq!(&bytes[4..20], &LINK_CLASS.to_le_bytes());
    assert_eq!(&bytes[20..24], &LINK_FLAGS.to_le_bytes());
    let count = u16::from_le_bytes(bytes[76..78].try_into().unwrap()) as usize;
    let target: Vec<_> = bytes[78..]
        .chunks_exact(2)
        .take(count)
        .map(|chunk| u16::from_le_bytes(chunk.try_into().unwrap()))
        .collect();
    assert_eq!(String::from_utf16(&target).unwrap(), r"C:\Docs\résumé.txt");
    assert_eq!(&bytes[78 + count * 2..], &[0; 4]);
}

#[test]
fn recent_shortcuts_deduplicate_and_clear_only_links() {
    let directory = std::env::temp_dir().join(format!("mead-recent-test-{}", std::process::id()));
    let target = r"C:\Docs\report.txt";
    record(&directory, target, "report.txt").unwrap();
    record(&directory, target, "report.txt").unwrap();
    let links: Vec<_> = fs::read_dir(&directory).unwrap().collect();
    assert_eq!(links.len(), 1);
    assert_eq!(
        fs::read(links.into_iter().next().unwrap().unwrap().path()).unwrap(),
        link_bytes(target).unwrap()
    );
    let unrelated = directory.join("notes.txt");
    fs::write(&unrelated, b"unrelated").unwrap();
    clear(&directory);
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated");
    fs::remove_file(unrelated).unwrap();
    fs::remove_dir(directory).unwrap();
}
