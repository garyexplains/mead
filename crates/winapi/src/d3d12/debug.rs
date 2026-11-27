//! Translation of the Direct3D 12 debug-layer opt-in to Vulkan validation.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const DEBUG: u128 = 0xe045824427f089b9474b6846344488b7;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const POINTER: i32 = 0x8000_4003u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
static ENABLED: AtomicBool = AtomicBool::new(false);

pub(super) fn requested() -> bool {
    ENABLED.load(Ordering::Acquire)
}

#[repr(C)]
struct Debug {
    table: &'static Vtable,
    references: AtomicU32,
}

#[repr(C)]
struct Vtable {
    query: unsafe extern "win64" fn(&Debug, *const u128, *mut usize) -> i32,
    retain: extern "win64" fn(&Debug) -> u32,
    release: unsafe extern "win64" fn(*mut Debug) -> u32,
    enable: extern "win64" fn(&Debug),
}

static VTABLE: Vtable = Vtable {
    query,
    retain,
    release,
    enable,
};

pub(crate) unsafe extern "win64" fn D3D12GetDebugInterface(
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if unsafe { iid.read_unaligned() } != DEBUG {
        return NO_INTERFACE;
    }
    if !super::host::validation_available() {
        return 0x887a_002du32 as i32; // DXGI_ERROR_SDK_COMPONENT_MISSING
    }
    let object = Box::new(Debug {
        table: &VTABLE,
        references: AtomicU32::new(1),
    });
    unsafe { output.write_unaligned(Box::into_raw(object) as usize) };
    0
}

unsafe extern "win64" fn query(this: &Debug, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, DEBUG | UNKNOWN) {
        return NO_INTERFACE;
    }
    retain(this);
    unsafe { output.write_unaligned(this as *const Debug as usize) };
    0
}

extern "win64" fn retain(this: &Debug) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Debug) -> u32 {
    let count = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    count
}

extern "win64" fn enable(_: &Debug) {
    ENABLED.store(true, Ordering::Release);
}
