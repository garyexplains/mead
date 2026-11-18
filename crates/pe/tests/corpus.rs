//! Corpus tests: assert the facts measured during analysis of the five
//! `testapps/` executables. Each test skips (with a note) when the corpus
//! file is absent, so the crate still tests on machines without it.

use std::path::PathBuf;

use mead_pe::{Image, Subsystem, Symbol};

fn corpus_path(name: &str) -> PathBuf {
    // crates/pe/tests -> crates/pe -> crates -> workspace root
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testapps");
    root.join(name)
}

fn load(name: &str) -> Vec<u8> {
    let path = corpus_path(name);
    if !path.exists() {
        eprintln!("corpus file {} not present; skipping", path.display());
        return Vec::new();
    }
    std::fs::read(&path).expect("read corpus file")
}

fn total(libs: &[impl CountImports]) -> usize {
    libs.iter().map(|l| l.count_imports()).sum()
}

trait CountImports {
    fn count_imports(&self) -> usize;
}

impl CountImports for mead_pe::ImportLibrary {
    fn count_imports(&self) -> usize {
        self.imports.len()
    }
}

impl CountImports for mead_pe::DelayImportLibrary {
    fn count_imports(&self) -> usize {
        self.imports.len()
    }
}

fn find<'a, T, F: Fn(&'a T) -> bool>(items: &'a [T], pred: F) -> Option<&'a T> {
    items.iter().find(|item| pred(item))
}

fn require_corpus(bytes: &[u8]) -> Option<Image<'_>> {
    if bytes.is_empty() {
        return None;
    }
    Some(Image::parse(bytes).expect("corpus image parses"))
}

/// `cargo test` needs the repo root to exist even for skipped runs; this
/// isn't a real check — it just keeps `cargo test` honest about tooling.
#[test]
fn calc_is_the_minimal_launcher_stub() {
    let bytes = load("calc.exe");
    let Some(img) = require_corpus(&bytes) else {
        return;
    };
    assert_eq!(img.coff.machine, mead_pe::Machine::X64);
    assert_eq!(img.optional.subsystem, Subsystem::WindowsGui);
    assert_eq!(img.optional.entry_rva, 0x1740);
    assert_eq!(img.optional.image_base, 0x1_4000_0000);
    assert_eq!(img.sections.len(), 7);
    assert_eq!(img.imports().len(), 7);
    assert_eq!(total(img.imports()), 34);
    assert!(img.delay_imports().is_empty());
    assert!(img.tls().is_none());

    let shell32 = find(img.imports(), |l| l.dll_name == "SHELL32.dll").unwrap();
    assert_eq!(shell32.imports.len(), 1);
    assert_eq!(shell32.imports[0].name(), Some("ShellExecuteW"));
    let msvcrt = find(img.imports(), |l| l.dll_name == "msvcrt.dll").unwrap();
    assert_eq!(msvcrt.imports.len(), 15);
}

#[test]
fn diskpart_is_console_cpp() {
    let bytes = load("diskpart.exe");
    let Some(img) = require_corpus(&bytes) else {
        return;
    };
    assert_eq!(img.optional.subsystem, Subsystem::WindowsConsole);
    assert_eq!(img.optional.entry_rva, 0x1E30);
    assert_eq!(img.sections.len(), 7);
    assert_eq!(img.imports().len(), 12);
    assert_eq!(total(img.imports()), 119);
    assert!(img.delay_imports().is_empty());

    let msvcrt = find(img.imports(), |l| l.dll_name == "msvcrt.dll").unwrap();
    assert_eq!(msvcrt.imports.len(), 63);
    let rpcrt4 = find(img.imports(), |l| l.dll_name == "RPCRT4.dll").unwrap();
    assert_eq!(rpcrt4.imports.len(), 4);

    // DiskPart calls version.dll during startup and expects its own RT_VERSION
    // payload to be present. The version shim needs the actual leaf bytes.
    let resources = img.resources().expect("diskpart has a resource tree");
    let version = resources
        .find_data_by_id_path(&[mead_pe::RT_VERSION])
        .expect("RT_VERSION leaf");
    assert!(version.bytes.len() >= 6 + 52);
    let root_length = u16::from_le_bytes([version.bytes[0], version.bytes[1]]) as usize;
    assert!(root_length <= version.bytes.len());
    assert_eq!(
        u32::from_le_bytes(version.bytes[40..44].try_into().unwrap()),
        0xFEEF_04BD
    );
    assert_eq!(
        u32::from_le_bytes(version.bytes[48..52].try_into().unwrap()),
        (10 << 16)
    );
    assert_eq!(
        u32::from_le_bytes(version.bytes[52..56].try_into().unwrap()),
        (26100 << 16) | 1150
    );
}

#[test]
fn cmd_is_console_with_delay_imports() {
    let bytes = load("cmd.exe");
    let Some(img) = require_corpus(&bytes) else {
        return;
    };
    assert_eq!(img.optional.subsystem, Subsystem::WindowsConsole);
    assert_eq!(img.optional.entry_rva, 0x27B90);
    assert_eq!(img.sections.len(), 8);
    assert_eq!(img.imports().len(), 43);
    assert_eq!(total(img.imports()), 286);

    // Delay imports: 5 libraries, 19 symbols.
    assert_eq!(img.delay_imports().len(), 5);
    assert_eq!(total(img.delay_imports()), 19);
    let cmd_util = find(img.delay_imports(), |l| {
        l.dll_name == "ext-ms-win-cmd-util-l1-1-0.dll"
    })
    .unwrap();
    assert_eq!(cmd_util.imports.len(), 13);
    // Wldp.dll delay-imports exclusively by ordinal.
    let wldp = find(img.delay_imports(), |l| l.dll_name == "Wldp.dll").unwrap();
    assert_eq!(wldp.imports.len(), 2);
    assert!(wldp.imports.iter().all(|s| matches!(s, Symbol::Ordinal(_))));

    // NT natives are statically imported.
    let ntdll = find(img.imports(), |l| l.dll_name == "ntdll.dll").unwrap();
    assert_eq!(ntdll.imports.len(), 22);
}

#[test]
fn notepad_is_gui_with_apisets_and_ordinals() {
    let bytes = load("notepad.exe");
    let Some(img) = require_corpus(&bytes) else {
        return;
    };
    assert_eq!(img.optional.subsystem, Subsystem::WindowsGui);
    assert_eq!(img.optional.entry_rva, 0x19C0);
    assert_eq!(img.sections.len(), 8);
    assert!(img.sections.iter().any(|s| s.name == "fothk"));

    assert_eq!(img.imports().len(), 50);
    assert_eq!(total(img.imports()), 315);
    let user32 = find(img.imports(), |l| l.dll_name == "USER32.dll").unwrap();
    assert_eq!(user32.imports.len(), 87);
    let gdi32 = find(img.imports(), |l| l.dll_name == "GDI32.dll").unwrap();
    assert_eq!(gdi32.imports.len(), 25);

    // comctl32 is imported (partly) by ordinal: 345, 381, 410, 413.
    let comctl32 = find(img.imports(), |l| l.dll_name == "COMCTL32.dll").unwrap();
    assert_eq!(comctl32.imports.len(), 11);
    assert!(comctl32.imports.contains(&Symbol::Ordinal(345)));

    // A pure-ordinal apiset import too.
    let shcore_path = find(img.imports(), |l| {
        l.dll_name == "api-ms-win-shcore-path-l1-1-0.dll"
    })
    .unwrap();
    assert!(shcore_path
        .imports
        .iter()
        .all(|s| matches!(s, Symbol::Ordinal(_))));

    // Delay imports: 6 libraries, 25 symbols, COMDLG32 the biggest.
    assert_eq!(img.delay_imports().len(), 6);
    assert_eq!(total(img.delay_imports()), 25);
    let comdlg32 = find(img.delay_imports(), |l| l.dll_name == "COMDLG32.dll").unwrap();
    assert_eq!(comdlg32.imports.len(), 9);
    assert!(comdlg32
        .imports
        .iter()
        .any(|s| s.name() == Some("GetOpenFileNameW")));
}

#[test]
fn softoxide_calculator_is_rust_egui() {
    let bytes = load("softoxide-calculator.exe");
    let Some(img) = require_corpus(&bytes) else {
        return;
    };
    assert_eq!(img.optional.subsystem, Subsystem::WindowsGui);
    assert_eq!(img.optional.entry_rva, 0x6950D4);
    assert_eq!(img.sections.len(), 6);

    assert_eq!(img.imports().len(), 23);
    assert_eq!(total(img.imports()), 313);
    assert!(img.delay_imports().is_empty());

    // The only TLS directory in the corpus. This build registers no callbacks
    // (the list at callbacks_va is empty) — the directory exists purely for
    // the template/index fields Rust std uses.
    let tls = img.tls().expect("softoxide has a TLS directory");
    assert_eq!(tls.callbacks_va, 0x1_406D_1B00);
    assert!(tls.callback_rvas.is_empty());

    // Rust std's dual kernel32 imports (lowercase + uppercase spelling).
    let user32 = find(img.imports(), |l| l.dll_name == "USER32.dll").unwrap();
    assert_eq!(user32.imports.len(), 89);
    let math = find(img.imports(), |l| {
        l.dll_name == "api-ms-win-crt-math-l1-1-0.dll"
    })
    .unwrap();
    assert_eq!(math.imports.len(), 53);
    let vcruntime = find(img.imports(), |l| l.dll_name == "VCRUNTIME140.dll").unwrap();
    assert_eq!(vcruntime.imports.len(), 9);
}
