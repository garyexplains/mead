//! RPCRT4 stubs — the four UUID-string APIs diskpart uses.

use super::ole;
use mead_rt as rt;

/// `RPC_S_OK`.
const RPC_S_OK: i32 = 0;
/// `RPC_S_INVALID_STRING_UUID`.
const RPC_S_INVALID_STRING_UUID: i32 = 0x6C9;

pub unsafe extern "win64" fn UuidCreate(guid: *mut u8) -> i32 {
    if guid.is_null() {
        return RPC_S_OK;
    }
    ole::fill_pseudo_guid(unsafe { std::slice::from_raw_parts_mut(guid, 16) });
    RPC_S_OK
}

pub unsafe extern "win64" fn UuidFromStringW(text: *const u16, guid: *mut u8) -> i32 {
    if guid.is_null() {
        return RPC_S_INVALID_STRING_UUID;
    }
    if text.is_null() {
        // NULL means "nil GUID".
        std::ptr::write_bytes(guid, 0, 16);
        return RPC_S_OK;
    }
    let wide = rt::wide_to_string(text).unwrap_or_default();
    let units: Vec<u16> = wide.encode_utf16().collect();
    match ole::parse_guid_from_wide(&units) {
        Some(guid_bytes) => {
            std::ptr::copy_nonoverlapping(guid_bytes.as_ptr(), guid, 16);
            RPC_S_OK
        }
        None => RPC_S_INVALID_STRING_UUID,
    }
}

pub unsafe extern "win64" fn UuidToStringW(guid: *const u8, text_out: *mut usize) -> i32 {
    if text_out.is_null() {
        return RPC_S_INVALID_STRING_UUID;
    }
    let bytes: Vec<u8> = if guid.is_null() {
        vec![0u8; 16]
    } else {
        std::slice::from_raw_parts(guid, 16).to_vec()
    };
    let text = format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]
    );
    let arena = rt::arena();
    let wide: Vec<u16> = text.encode_utf16().collect();
    let slot = arena.alloc_utf16(&wide) as usize;
    (*text_out) = slot; // RPC_CSTR (wchar*) return
    RPC_S_OK
}

pub extern "win64" fn RpcStringFreeW(_text: *mut u16) -> i32 {
    // Everything comes from the leak-pool arena; no cleanup needed.
    RPC_S_OK
}
