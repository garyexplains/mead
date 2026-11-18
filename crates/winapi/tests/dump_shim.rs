//! Dump a generated Win64→SysV shim to a file for disassembly.
#![cfg(target_os = "linux")]

use std::io::Write;

#[test]
fn dump_shim_to_file() {
    let pool = mead_winapi::host_executable_pool(128);
    // Forwarding target: an obviously wrong address (0x11…22) so the offsets
    // in the disassembly are unambiguous.
    unsafe { mead_winapi::shims::write(pool.as_mut_ptr(), 0x1122_3344_5566_7788) };
    let mut file = std::fs::File::create("/tmp/shim.bin").expect("create shim.bin");
    file.write_all(pool).expect("write shim bytes");
}
