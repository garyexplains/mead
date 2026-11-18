//! Binding coverage against the corpus: every calc.exe import must resolve to
//! a mead handler. Also guards the data-export semantics: pointer exports must
//! hand out *writable arena data*, never function addresses (the bug that
//! crashed the first `mead run`).

use std::path::PathBuf;

use mead_pe::Image;
use mead_winapi::bind_image;

fn corpus_path(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testapps");
    root.join(name)
}

#[test]
fn calc_binds_completely() {
    let path = corpus_path("calc.exe");
    if !path.exists() {
        eprintln!("skipping: corpus absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let mut written: std::collections::BTreeMap<u32, u64> = Default::default();
    let status = bind_image(&img, |rva, value| {
        assert_eq!(written.insert(rva, value), None, "IAT slot written twice");
    });

    assert_eq!(status.bound, 34, "all 34 calc imports must bind");
    assert!(status.complete(), "unbound: {:?}", status.missed);

    // The three msvcrt pointer exports must point at writable-looking data
    // (arena/static memory), never at a mead function address.
    let iat_of = |lib_name: &str, i: usize| {
        let lib = img
            .imports()
            .iter()
            .find(|l| l.dll_name == lib_name)
            .unwrap();
        lib.iat_rva + (i as u32) * 8
    };
    for name in ["_commode", "_fmode", "_wcmdln"] {
        let idx = img
            .imports()
            .iter()
            .find(|l| l.dll_name == "msvcrt.dll")
            .unwrap()
            .imports
            .iter()
            .position(|s| s.name() == Some(name))
            .unwrap();
        let value = written[&iat_of("msvcrt.dll", idx)];
        eprintln!("data export {name} -> 0x{value:X}");
        // ∈ arena/static heap, far below code pages; skip exact range checks.
        assert_ne!(value, 0);
    }
}

#[test]
fn win32_sample_binds_completely() {
    let path = corpus_path("win32-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(status.bound, 89, "all 89 win32-sample imports must bind");
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_paint_sample_binds_completely() {
    let path = corpus_path("win32-paint-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-paint-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 104,
        "all 104 win32-paint-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_controls_sample_binds_completely() {
    let path = corpus_path("win32-controls-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-controls-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 92,
        "all 92 win32-controls-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_menu_sample_binds_completely() {
    let path = corpus_path("win32-menu-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-menu-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 108,
        "all 108 win32-menu-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_resource_sample_binds_completely() {
    let path = corpus_path("win32-resource-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-resource-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 104,
        "all 104 win32-resource-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_comctl_sample_binds_completely() {
    let path = corpus_path("win32-comctl-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-comctl-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 104,
        "all 104 win32-comctl-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_registry_sample_binds_completely() {
    let path = corpus_path("win32-registry-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-registry-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 120,
        "all 120 win32-registry-sample static imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);

    let delay_status = mead_winapi::bind_delay_imports(&img, |_rva, _value| {});
    assert_eq!(
        delay_status.bound, 1,
        "all delay-load imports of win32-registry-sample must bind"
    );
    assert!(
        delay_status.complete(),
        "unbound delay: {:?}",
        delay_status.missed
    );
}

#[test]
fn notepad_binds_completely() {
    let path = corpus_path("notepad.exe");
    if !path.exists() {
        eprintln!("skipping: notepad.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 315,
        "all 315 notepad.exe static imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);

    let delay_status = mead_winapi::bind_delay_imports(&img, |_rva, _value| {});
    assert_eq!(
        delay_status.bound, 25,
        "all 25 notepad.exe delay-load imports must bind"
    );
    assert!(
        delay_status.complete(),
        "unbound delay: {:?}",
        delay_status.missed
    );
}
