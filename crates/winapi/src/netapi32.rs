//! Network management buffer allocation for guest callers.

pub unsafe extern "win64" fn NetApiBufferAllocate(size: u32, output: *mut usize) -> u32 {
    if output.is_null() {
        return 87;
    }
    let address = crate::kernel32::GlobalAlloc(0, size.max(1) as usize);
    unsafe { output.write_unaligned(address) };
    if address == 0 {
        8
    } else {
        0
    }
}

pub extern "win64" fn NetApiBufferFree(buffer: usize) -> u32 {
    if buffer == 0 {
        return 0;
    }
    if crate::kernel32::heap_block_size(buffer).is_none() {
        return 87;
    }
    crate::kernel32::GlobalFree(buffer);
    0
}

pub unsafe extern "win64" fn NetApiBufferSize(buffer: usize, output: *mut u32) -> u32 {
    if output.is_null() {
        return 87;
    }
    let Some(size) =
        crate::kernel32::heap_block_size(buffer).and_then(|size| u32::try_from(size).ok())
    else {
        return 87;
    };
    unsafe { output.write_unaligned(size) };
    0
}

#[test]
fn netapi_buffers_report_size_and_reject_double_free() {
    let mut buffer = 0;
    let mut size = 0;
    assert_eq!(unsafe { NetApiBufferAllocate(47, &mut buffer) }, 0);
    assert_ne!(buffer, 0);
    assert_eq!(unsafe { NetApiBufferSize(buffer, &mut size) }, 0);
    assert_eq!(size, 47);
    assert_eq!(NetApiBufferFree(buffer), 0);
    assert_eq!(NetApiBufferFree(buffer), 87);
    assert_eq!(NetApiBufferFree(0), 0);
}
