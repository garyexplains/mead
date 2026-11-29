//! Private data and debug names shared by D3D12 COM objects.
use super::{Guid, Object, DXGI_NOT_FOUND, E_INVALIDARG};

const MORE_DATA: i32 = 0x887a0003u32 as i32;
const DEBUG_NAME: Guid = Guid(
    0x4cca5fd8,
    0x921f,
    0x42c8,
    [0x85, 0x66, 0x70, 0xca, 0xf2, 0xa9, 0xb7, 0x41],
);

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

enum Entry {
    Bytes(Vec<u8>),
    Interface(usize),
}

unsafe fn change_ref(interface: usize, slot: usize) {
    type Method = unsafe extern "win64" fn(usize) -> u32;
    let table = unsafe { (interface as *const *const usize).read() };
    let call: Method = unsafe { std::mem::transmute(table.add(slot).read()) };
    unsafe { call(interface) };
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Self::Interface(interface) = self {
            if *interface != 0 {
                unsafe { change_ref(*interface, 2) };
            }
        }
    }
}

#[derive(Default)]
pub(super) struct PrivateData(Mutex<HashMap<Guid, Arc<Entry>>>);

impl PrivateData {
    pub(super) unsafe fn get(&self, key: *const Guid, size: *mut u32, data: *mut u8) -> i32 {
        let Some(key) = (unsafe { key.as_ref() }) else {
            return E_INVALIDARG;
        };
        if size.is_null() {
            return E_INVALIDARG;
        }
        // Keep the entry alive while calling guest AddRef outside the lock.
        let entry = self.0.lock().unwrap().get(key).cloned();
        let Some(entry) = entry else {
            unsafe { size.write(0) };
            return DXGI_NOT_FOUND;
        };
        let length = match &*entry {
            Entry::Bytes(bytes) => bytes.len(),
            Entry::Interface(_) => std::mem::size_of::<usize>(),
        };
        let capacity = if data.is_null() {
            0
        } else {
            unsafe { size.read() as usize }
        };
        unsafe { size.write(length as u32) };
        if data.is_null() {
            return 0;
        }
        if capacity < length {
            return MORE_DATA;
        }
        match &*entry {
            Entry::Bytes(bytes) => unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, length)
            },
            Entry::Interface(interface) => unsafe {
                if *interface != 0 {
                    change_ref(*interface, 1);
                }
                data.cast::<usize>().write_unaligned(*interface);
            },
        }
        0
    }

    fn replace(&self, key: Guid, entry: Option<Entry>) -> i32 {
        let removing = entry.is_none();
        let old = {
            let mut storage = self.0.lock().unwrap();
            match entry {
                Some(entry) => storage.insert(key, Arc::new(entry)),
                None => storage.remove(&key),
            }
        };
        let status = i32::from(removing && old.is_none());
        drop(old);
        status
    }

    pub(super) unsafe fn set(&self, key: *const Guid, size: u32, data: *const u8) -> i32 {
        let Some(key) = (unsafe { key.as_ref() }) else {
            return E_INVALIDARG;
        };
        let entry = if data.is_null() {
            None
        } else {
            let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
            let mut owned = Vec::new();
            if owned.try_reserve_exact(bytes.len()).is_err() {
                return 0x8007000eu32 as i32;
            }
            owned.extend_from_slice(bytes);
            Some(Entry::Bytes(owned))
        };
        self.replace(*key, entry)
    }

    pub(super) unsafe fn set_interface(&self, key: *const Guid, interface: usize) -> i32 {
        let Some(key) = (unsafe { key.as_ref() }) else {
            return E_INVALIDARG;
        };
        if interface != 0 {
            unsafe { change_ref(interface, 1) };
        }
        self.replace(*key, Some(Entry::Interface(interface)))
    }
}

pub(super) unsafe extern "win64" fn get(
    this: *const Object,
    key: *const Guid,
    size: *mut u32,
    data: *mut u8,
) -> i32 {
    unsafe { (*this).private_data.get(key, size, data) }
}

pub(super) unsafe extern "win64" fn set(
    this: *const Object,
    key: *const Guid,
    size: u32,
    data: *const u8,
) -> i32 {
    unsafe { (*this).private_data.set(key, size, data) }
}

pub(super) unsafe extern "win64" fn set_interface(
    this: *const Object,
    key: *const Guid,
    interface: usize,
) -> i32 {
    unsafe { (*this).private_data.set_interface(key, interface) }
}

pub(super) unsafe extern "win64" fn set_name(this: *const Object, name: *const u16) -> i32 {
    let text = unsafe { mead_rt::wide_to_string(name) };
    if let Some(text) = text {
        super::trace!(format_args!("D3D12 SetName({text:?})"));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d3d12::{State, UNKNOWN};
    use std::ptr;

    #[test]
    fn dxgi_private_data_owns_and_returns_interface_references() {
        unsafe {
            let owner = Arc::from_raw(Object::new_ptr(State::Factory(Default::default())));
            let target = Arc::from_raw(Object::new_ptr(State::Factory(Default::default())));
            let this = Arc::as_ptr(&owner);
            let table = this.cast::<*const usize>().read();
            type SetInterface = unsafe extern "win64" fn(*const Object, *const Guid, usize) -> i32;
            type Get =
                unsafe extern "win64" fn(*const Object, *const Guid, *mut u32, *mut u8) -> i32;
            let set_interface: SetInterface = std::mem::transmute(table.add(4).read());
            let get: Get = std::mem::transmute(table.add(5).read());
            assert_eq!(
                set_interface(this, &UNKNOWN, Arc::as_ptr(&target) as usize),
                0
            );
            assert_eq!(Arc::strong_count(&target), 2);
            let mut output = 0usize;
            let mut size = 0;
            assert_eq!(
                get(this, &UNKNOWN, &mut size, ptr::from_mut(&mut output).cast()),
                MORE_DATA
            );
            assert_eq!(size as usize, std::mem::size_of::<usize>());
            assert_eq!(Arc::strong_count(&target), 2);
            assert_eq!(
                get(this, &UNKNOWN, &mut size, ptr::from_mut(&mut output).cast()),
                0
            );
            assert_eq!(output, Arc::as_ptr(&target) as usize);
            assert_eq!(Arc::strong_count(&target), 3);
            drop(Arc::from_raw(output as *const Object));
            assert_eq!(set_interface(this, &UNKNOWN, 0), 0);
            assert_eq!(Arc::strong_count(&target), 1);
            assert_eq!(
                get(this, &UNKNOWN, &mut size, ptr::from_mut(&mut output).cast()),
                0
            );
            assert_eq!(output, 0);
            assert_eq!(set(this, &UNKNOWN, 0, ptr::null()), 0);
            assert_eq!(set(this, &UNKNOWN, 0, ptr::null()), 1);
            assert_eq!(
                get(this, &UNKNOWN, &mut size, ptr::null_mut()),
                DXGI_NOT_FOUND
            );
            assert_eq!(size, 0);
            assert_eq!(
                set_interface(this, &UNKNOWN, Arc::as_ptr(&target) as usize),
                0
            );
            drop(owner);
            assert_eq!(Arc::strong_count(&target), 1);
        }
    }
}
