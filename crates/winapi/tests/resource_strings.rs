//! DiskPart stores localized strings in a satellite MUI PE, not in its main
//! executable. This test uses the Windows system satellite when available and
//! skips on hosts without that optional corpus file.

use std::path::PathBuf;

use mead_pe::{Image, RT_STRING};

fn find_diskpart_mui() -> Option<PathBuf> {
    let locale = std::env::var_os("MEAD_UI_LANGUAGE").unwrap_or_else(|| "en-US".into());
    let file = "diskpart.exe.mui";
    let mut candidates = Vec::new();
    if let Some(directory) = std::env::var_os("MEAD_MUI_DIR") {
        let directory = PathBuf::from(directory);
        candidates.push(directory.join(&locale).join(file));
        candidates.push(directory.join(file));
    }
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        candidates.push(
            PathBuf::from(system_root)
                .join("System32")
                .join(&locale)
                .join(file),
        );
    }
    candidates.into_iter().find(|path| path.is_file())
}

#[test]
fn diskpart_loadstring_uses_the_mui_satellite() {
    let Some(path) = find_diskpart_mui() else {
        eprintln!("skipping: DiskPart MUI satellite not present on this host");
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let mui = Image::parse(&bytes).expect("MUI satellite is a resource-only PE");
    let root = mui.resources().expect("MUI resource tree");
    assert!(root.find_id(RT_STRING).is_some(), "MUI RT_STRING type");

    mead_winapi::resources::install_string_resources(Some(root));
    let mut buffer = [0u16; 1024];
    let chars = unsafe {
        mead_winapi::kernel32::LoadStringW(0, 0x108, buffer.as_mut_ptr(), buffer.len() as i32)
    };
    assert!(
        chars > 0,
        "DiskPart string resource 0x108 must not be empty"
    );
    assert_eq!(
        buffer[chars as usize], 0,
        "LoadStringW NUL terminates output"
    );
    assert!(!String::from_utf16_lossy(&buffer[..chars as usize])
        .trim()
        .is_empty());
}
