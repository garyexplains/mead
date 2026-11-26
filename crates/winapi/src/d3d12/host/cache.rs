//! Vulkan pipeline cache used when compiling one D3D12 pipeline state.
use super::{Device, Handle, backend};
use std::{ffi::c_void, ptr};

const FAIL: i32 = 0x8000_4005u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const MAX_CACHE: usize = 64 * 1024 * 1024;

#[repr(C)]
pub(super) struct CreateInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    size: usize,
    data: *const u8,
}

pub(in crate::d3d12) struct Cache<'a> {
    device: &'a Device,
    pub handle: Handle,
}

impl<'a> Cache<'a> {
    pub unsafe fn new(device: &'a Device, data: *const u8, size: usize) -> Result<Self, i32> {
        if size != 0 {
            if data.is_null() || !(32..=MAX_CACHE).contains(&size) {
                return Err(INVALID);
            }
            let header = unsafe { std::slice::from_raw_parts(data, 32) };
            if header[..8] != device.cache_header[..8] {
                return Err(INVALID);
            }
            if header[8..16] != device.cache_header[8..16] {
                return Err(0x887e_0001u32 as i32);
            }
            if header[16..] != device.cache_header[16..] {
                return Err(0x887e_0002u32 as i32);
            }
        }
        let info = CreateInfo {
            kind: 17,
            next: ptr::null(),
            flags: 0,
            size,
            data,
        };
        let vk = &backend().ok_or(FAIL)?.vk;
        let mut handle = 0;
        let result = unsafe { (vk.create_cache)(device.handle, &info, ptr::null(), &mut handle) };
        if !device.observe_queue_result(if result == 0 { Ok(()) } else { Err(result) }) {
            return Err(if device.is_lost() {
                Device::REMOVED
            } else {
                FAIL
            });
        }
        Ok(Self { device, handle })
    }

    pub fn bytes(&self) -> Option<Vec<u8>> {
        let vk = &backend()?.vk;
        let mut size = 0;
        if unsafe { (vk.cache_data)(self.device.handle, self.handle, &mut size, ptr::null_mut()) }
            != 0
            || !(32..=MAX_CACHE).contains(&size)
        {
            return None;
        }
        let mut bytes = vec![0; size];
        if unsafe {
            (vk.cache_data)(
                self.device.handle,
                self.handle,
                &mut size,
                bytes.as_mut_ptr(),
            )
        } != 0
        {
            return None;
        }
        bytes.truncate(size);
        Some(bytes)
    }
}

impl Drop for Cache<'_> {
    fn drop(&mut self) {
        let vk = &backend().unwrap().vk;
        unsafe { (vk.destroy_cache)(self.device.handle, self.handle, ptr::null()) };
    }
}

#[test]
fn vulkan_pipeline_cache_validates_identity_and_round_trips() {
    let device = super::adapters().iter().find_map(Device::new);
    let Some(device) = device else {
        assert!(std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none());
        return;
    };
    let cache = unsafe { Cache::new(&device, ptr::null(), 0) }.unwrap();
    let mut data = cache.bytes().unwrap();
    assert_eq!(data[..32], device.cache_header);
    assert!(unsafe { Cache::new(&device, data.as_ptr(), data.len()) }.is_ok());
    data[16] ^= 1;
    assert_eq!(
        unsafe { Cache::new(&device, data.as_ptr(), data.len()) }.err(),
        Some(0x887e_0002u32 as i32)
    );
    data[8] ^= 1;
    assert_eq!(
        unsafe { Cache::new(&device, data.as_ptr(), data.len()) }.err(),
        Some(0x887e_0001u32 as i32)
    );
}
