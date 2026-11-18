//! advapi32 stubs — ETW no-ops (moved out of lib.rs) plus the two registry
//! functions diskpart needs: open returns a synthetic key handle; close is a
//! no-op. Registry reads land with the registry milestone.

/// Synthetic registry key base: upper bits mimic real HKEY handle space.
const REG_KEY_HANDLE: usize = 0x8000_0000_0000_0001;

pub unsafe extern "win64" fn EventRegister(
    _guid: *const u8,
    _callback: usize,
    _context: usize,
    reg_handle: *mut usize,
) -> i32 {
    if !reg_handle.is_null() {
        unsafe { *reg_handle = 0 };
    }
    0 // ERROR_SUCCESS
}

/// ETW metadata tuning: accept and ignore.
pub extern "win64" fn EventSetInformation(
    _handle: usize,
    _class: i32,
    _ptr: *const u8,
    _size: u32,
) -> i32 {
    0
}

/// ETW emit: events go nowhere (until the tracing milestone).
pub extern "win64" fn EventWriteTransfer(
    _handle: usize,
    _descriptor: *const u8,
    _activity: *const u8,
    _filter: *const u8,
    _data_count: u32,
    _data: *const usize,
) -> i32 {
    0
}

pub unsafe extern "win64" fn RegOpenKeyW(
    _parent: usize,
    _subkey: *const u16,
    result: *mut usize,
) -> i32 {
    if !result.is_null() {
        *result = REG_KEY_HANDLE;
    }
    mead_rt::set_guest_last_error(0);
    0 // ERROR_SUCCESS — synthetic handle; queries will fail gracefully later
}

pub extern "win64" fn RegCloseKey(_handle: usize) -> i32 {
    0 // ERROR_SUCCESS
}
