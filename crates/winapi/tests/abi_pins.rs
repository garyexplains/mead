//! Corpus-level pins that keep the runtime honest as imports grow.

use std::fs;

/// Guest-facing stub modules (host-only FFI lives in `host.rs` and is
/// deliberately excluded).
const GUEST_STUB_MODULES: [&str; 15] = [
    "advapi32.rs",
    "kernel32.rs",
    "math.rs",
    "msvcrt.rs",
    "ntdll.rs",
    "ole.rs",
    "prng.rs",
    "rpcrt.rs",
    "shell32.rs",
    "storage.rs",
    "sync.rs",
    "synonyms.rs",
    "ucrt.rs",
    "user32.rs",
    "version.rs",
];

/// Every guest-visible stub uses the Win64 calling convention.
///
/// `extern "system"` compiles to SysV on non-Windows hosts, where `RSI`/`RDI`
/// are caller-saved. The Win64 ABI treats them as callee-saved; a stray
/// `extern "system"` stub silently corrupts the guest's frame mid-call
/// (observed as a fault writing to address 1 after a failed
/// `GetFileInformationByHandle`).
#[test]
fn guest_stubs_use_the_win64_abi() {
    let source_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    for module in GUEST_STUB_MODULES {
        let path = format!("{source_dir}/{module}");
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("stub module {module} is unreadable: {err}"));
        let mut line_number = 0usize;
        for line in source.lines() {
            line_number += 1;
            if line.contains("extern \"system\" fn") || line.contains("extern \"C\" fn") {
                panic!(
                    "{module}:{line_number}: guest stub must use `extern \"win64\"`, found {:?}",
                    line.trim()
                );
            }
        }
    }
}
