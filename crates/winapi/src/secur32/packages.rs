//! ANSI and wide SSPI package discovery.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use super::{INVALID_PARAMETER, PACKAGE_NOT_FOUND, credentials};

const NAMES: [&str; 2] = ["Microsoft Unified Security Protocol Provider", "Schannel"];

pub(super) fn is_schannel(name: &str) -> bool {
    NAMES.iter().any(|known| name.eq_ignore_ascii_case(known))
}

#[repr(C)]
struct PackageInfo {
    capabilities: u32,
    version: u16,
    rpc_id: u16,
    max_token: u32,
    name: usize,
    comment: usize,
}

#[repr(C)]
struct PackageAllocation {
    entries: [PackageInfo; 2],
    strings: [[u8; 128]; 4],
}

static ALLOCATIONS: LazyLock<Mutex<HashMap<usize, Box<PackageAllocation>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn free(pointer: usize) -> bool {
    ALLOCATIONS.lock().unwrap().remove(&pointer).is_some()
}

fn allocate(packages: &[&str], wide: bool) -> usize {
    let mut allocation = Box::new(PackageAllocation {
        entries: core::array::from_fn(|_| PackageInfo {
            capabilities: 0x4b3, // Integrity, privacy, connection, multi-call, extended errors, stream.
            version: 1,
            rpc_id: 14,
            max_token: 16_384,
            name: 0,
            comment: 0,
        }),
        strings: [[0; 128]; 4],
    });
    for (index, &name) in packages.iter().enumerate() {
        let comment = if name == "Schannel" {
            "Schannel Security Package"
        } else {
            name
        };
        for (slot, text) in [name, comment].into_iter().enumerate() {
            let bytes = &mut allocation.strings[index * 2 + slot];
            if wide {
                for (position, unit) in text.encode_utf16().enumerate() {
                    bytes[position * 2..position * 2 + 2].copy_from_slice(&unit.to_le_bytes());
                }
            } else {
                bytes[..text.len()].copy_from_slice(text.as_bytes());
            }
        }
        allocation.entries[index].name = allocation.strings[index * 2].as_ptr() as usize;
        allocation.entries[index].comment = allocation.strings[index * 2 + 1].as_ptr() as usize;
    }
    let pointer = allocation.entries.as_ptr() as usize;
    ALLOCATIONS.lock().unwrap().insert(pointer, allocation);
    pointer
}

pub(super) unsafe fn enumerate(count: *mut u32, output: *mut usize, wide: bool) -> i32 {
    if count.is_null() || output.is_null() {
        return INVALID_PARAMETER;
    }
    let packages = if credentials::host_tls_available() {
        &NAMES[..]
    } else {
        &[]
    };
    unsafe {
        count.write_unaligned(packages.len() as u32);
        output.write_unaligned(if packages.is_empty() {
            0
        } else {
            allocate(packages, wide)
        });
    }
    0
}

pub(super) unsafe fn query(name: Option<&str>, output: *mut usize, wide: bool) -> i32 {
    if output.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    let Some(name) = name else {
        return INVALID_PARAMETER;
    };
    let Some(package) = NAMES.iter().find(|known| name.eq_ignore_ascii_case(known)) else {
        return PACKAGE_NOT_FOUND;
    };
    if !credentials::host_tls_available() {
        return PACKAGE_NOT_FOUND;
    }
    unsafe { output.write_unaligned(allocate(&[*package], wide)) };
    0
}

#[test]
fn package_names_use_the_requested_encoding() {
    unsafe {
        let wide = allocate(&NAMES, true);
        let entries = std::slice::from_raw_parts(wide as *const PackageInfo, 2);
        assert_eq!(
            mead_rt::wide_to_string(entries[1].name as *const u16).as_deref(),
            Some("Schannel")
        );
        assert!(free(wide));
        let ansi = allocate(&NAMES[1..], false);
        let entry = &*(ansi as *const PackageInfo);
        assert_eq!(
            std::ffi::CStr::from_ptr(entry.name as *const _),
            c"Schannel"
        );
        assert!(free(ansi));
    }
}
