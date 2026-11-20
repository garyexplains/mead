//! Private data and debug names shared by D3D12 COM objects.
use super::{Guid, Object, DXGI_NOT_FOUND, E_INVALIDARG, E_POINTER};

const MORE_DATA: i32 = 0x887a0003u32 as i32;
const DEBUG_NAME: Guid = Guid(
    0x4cca5fd8,
    0x921f,
    0x42c8,
    [0x85, 0x66, 0x70, 0xca, 0xf2, 0xa9, 0xb7, 0x41],
);

pub(super) unsafe extern "win64" fn get(
    this: *const Object,
    key: *const Guid,
    size: *mut u32,
    data: *mut u8,
) -> i32 {
    let Some(key) = (unsafe { key.as_ref() }) else {
        return E_INVALIDARG;
    };
    if size.is_null() {
        return E_POINTER;
    }
    let storage = unsafe { &*this }.private_data.lock().unwrap();
    let Some(bytes) = storage.get(key) else {
        unsafe { size.write(0) };
        return DXGI_NOT_FOUND;
    };
    let capacity = if data.is_null() {
        0
    } else {
        (unsafe { size.read() }) as usize
    };
    unsafe { size.write(bytes.len() as u32) };
    if data.is_null() {
        return 0;
    }
    if capacity < bytes.len() {
        return MORE_DATA;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len()) };
    0
}

pub(super) unsafe extern "win64" fn set(
    this: *const Object,
    key: *const Guid,
    size: u32,
    data: *const u8,
) -> i32 {
    let Some(key) = (unsafe { key.as_ref() }) else {
        return E_INVALIDARG;
    };
    let mut storage = unsafe { &*this }.private_data.lock().unwrap();
    if data.is_null() {
        storage.remove(key);
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
    let mut owned = Vec::new();
    if owned.try_reserve_exact(bytes.len()).is_err() {
        return 0x8007000eu32 as i32;
    }
    owned.extend_from_slice(bytes);
    storage.insert(*key, owned);
    0
}

pub(super) unsafe extern "win64" fn set_name(this: *const Object, name: *const u16) -> i32 {
    let text = unsafe { mead_rt::wide_to_string(name) };
    if let Some(text) = text {
        super::trace(format_args!("D3D12 SetName({text:?})"));
        let bytes: Vec<_> = text
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        unsafe { set(this, &DEBUG_NAME, bytes.len() as u32, bytes.as_ptr()) }
    } else {
        unsafe { set(this, &DEBUG_NAME, 0, std::ptr::null()) }
    }
}
