//! IMFAsyncResult with the public Win64 MFASYNCRESULT prefix.

use super::{POINTER, Unknown};
use std::cell::UnsafeCell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering};

#[repr(C)]
struct AsyncResult {
    vtable: &'static Vtable,
    overlapped: UnsafeCell<[usize; 4]>,
    callback: usize,
    status: AtomicI32,
    bytes_transferred: UnsafeCell<u32>,
    event: UnsafeCell<usize>,
    references: AtomicU32,
    object: Option<Unknown>,
    state: Option<Unknown>,
    _callback_reference: Option<Unknown>,
    read_completion: AtomicU8,
    resolution: Mutex<Option<Resolution>>,
    event_queue: AtomicUsize,
}

#[repr(C)]
struct Vtable {
    query: unsafe extern "win64" fn(&AsyncResult, *const u128, *mut usize) -> i32,
    add_ref: extern "win64" fn(&AsyncResult) -> u32,
    release: unsafe extern "win64" fn(*mut AsyncResult) -> u32,
    get_state: unsafe extern "win64" fn(&AsyncResult, *mut usize) -> i32,
    get_status: extern "win64" fn(&AsyncResult) -> i32,
    set_status: extern "win64" fn(&AsyncResult, i32) -> i32,
    get_object: unsafe extern "win64" fn(&AsyncResult, *mut usize) -> i32,
    get_state_no_add_ref: extern "win64" fn(&AsyncResult) -> usize,
}

static VTABLE: Vtable = Vtable {
    query,
    add_ref,
    release,
    get_state,
    get_status,
    set_status,
    get_object,
    get_state_no_add_ref,
};

pub unsafe extern "win64" fn MFCreateAsyncResult(
    object: usize,
    callback: usize,
    state: usize,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let result = Box::new(AsyncResult {
        vtable: &VTABLE,
        overlapped: UnsafeCell::new([0; 4]),
        callback,
        status: AtomicI32::new(0),
        bytes_transferred: UnsafeCell::new(0),
        event: UnsafeCell::new(0),
        references: AtomicU32::new(1),
        object: unsafe { Unknown::retain(object) },
        state: unsafe { Unknown::retain(state) },
        _callback_reference: unsafe { Unknown::retain(callback) },
        read_completion: AtomicU8::new(0),
        resolution: Mutex::new(None),
        event_queue: AtomicUsize::new(0),
    });
    unsafe { output.write_unaligned(Box::into_raw(result) as usize) };
    0
}

unsafe extern "win64" fn query(this: &AsyncResult, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000 | 0xc65ca594599019864d510740ac6b7889
    ) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(this);
    unsafe { out.write_unaligned(this as *const AsyncResult as usize) };
    0
}

extern "win64" fn add_ref(this: &AsyncResult) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut AsyncResult) -> u32 {
    let references = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if references == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    references
}

unsafe fn copy_reference(reference: Option<&Unknown>, out: *mut usize) -> i32 {
    let Some(reference) = reference.filter(|_| !out.is_null()) else {
        return POINTER;
    };
    unsafe { out.write_unaligned(reference.copy_pointer()) };
    0
}

unsafe extern "win64" fn get_state(this: &AsyncResult, out: *mut usize) -> i32 {
    unsafe { copy_reference(this.state.as_ref(), out) }
}

unsafe extern "win64" fn get_object(this: &AsyncResult, out: *mut usize) -> i32 {
    unsafe { copy_reference(this.object.as_ref(), out) }
}

extern "win64" fn get_status(this: &AsyncResult) -> i32 {
    this.status.load(Ordering::Relaxed)
}

extern "win64" fn set_status(this: &AsyncResult, status: i32) -> i32 {
    this.status.store(status, Ordering::Relaxed);
    0
}

extern "win64" fn get_state_no_add_ref(this: &AsyncResult) -> usize {
    this.state.as_ref().map_or(0, |reference| reference.0)
}

pub unsafe extern "win64" fn MFInvokeCallback(result: *mut u8) -> i32 {
    const SHUTDOWN: i32 = 0xc00d_3e85u32 as i32;
    if result.is_null() {
        return POINTER;
    }
    // This API requires the concrete object returned by MFCreateAsyncResult.
    let table = unsafe { result.cast::<*const Vtable>().read_unaligned() };
    if !std::ptr::eq(table, &VTABLE) {
        return super::INVALID;
    }
    let result = result.cast::<AsyncResult>();
    if unsafe { (*result).callback } == 0 {
        return super::INVALID;
    }
    if super::STARTUPS.load(Ordering::Acquire) == 0 {
        return SHUTDOWN;
    }
    unsafe { queue_callback(result.cast()) }
}

pub(super) unsafe fn queue_callback(result: *mut u8) -> i32 {
    let result = result.cast::<AsyncResult>();
    add_ref(unsafe { &*result });
    // Use Mead's worker entry so the callback runs with a guest TEB and DLL TLS.
    let worker = unsafe {
        crate::kernel32::CreateThread(
            std::ptr::null(),
            0,
            invoke_worker as *const () as usize,
            result as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if worker == 0 {
        let error = (mead_rt::guest_last_error() & 0xffff).max(1);
        unsafe { release(result) };
        return (0x8007_0000 | error) as i32;
    }
    crate::storage::CloseHandle(worker);
    0
}

pub(super) unsafe fn complete_read(result: usize, status: i32, bytes: u32) {
    let result = unsafe { &*(result as *const AsyncResult) };
    unsafe { result.bytes_transferred.get().write(bytes) };
    result.status.store(status, Ordering::Relaxed);
    result.read_completion.store(1, Ordering::Release);
}

pub(super) unsafe fn finish_read(result: usize, stream: usize) -> Result<u32, i32> {
    const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
    if result == 0 {
        return Err(POINTER);
    }
    let table = unsafe { (result as *const *const Vtable).read_unaligned() };
    if !std::ptr::eq(table, &VTABLE) {
        return Err(super::INVALID);
    }
    let result = unsafe { &*(result as *const AsyncResult) };
    if result.object.as_ref().map(|object| object.0) != Some(stream) {
        return Err(super::INVALID);
    }
    if result
        .read_completion
        .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(INVALID_REQUEST);
    }
    let status = result.status.load(Ordering::Relaxed);
    if status < 0 {
        return Err(status);
    }
    Ok(unsafe { result.bytes_transferred.get().read() })
}

enum Resolution {
    Pending {
        from_url: bool,
        cancelled: bool,
    },
    Complete {
        from_url: bool,
        result: Result<(u32, Unknown), i32>,
    },
}

unsafe fn resolver_result(result: usize, resolver: usize) -> Result<&'static AsyncResult, i32> {
    if result == 0 {
        return Err(POINTER);
    }
    let table = unsafe { (result as *const *const Vtable).read_unaligned() };
    if !std::ptr::eq(table, &VTABLE) {
        return Err(super::INVALID);
    }
    let result = unsafe { &*(result as *const AsyncResult) };
    if result.object.as_ref().map(|object| object.0) != Some(resolver) {
        return Err(super::INVALID);
    }
    Ok(result)
}

pub(super) unsafe fn mark_resolution(result: usize, from_url: bool) {
    let result = unsafe { &*(result as *const AsyncResult) };
    *result.resolution.lock().unwrap() = Some(Resolution::Pending {
        from_url,
        cancelled: false,
    });
}

pub(super) unsafe fn complete_resolution(result: usize, response: Result<(u32, Unknown), i32>) {
    let result = unsafe { &*(result as *const AsyncResult) };
    let mut state = result.resolution.lock().unwrap();
    let Some(Resolution::Pending {
        from_url,
        cancelled,
    }) = *state
    else {
        return;
    };
    let discarded;
    let response = if cancelled {
        discarded = response;
        Err(0xc00d36edu32 as i32) // MF_E_OPERATION_CANCELLED
    } else {
        discarded = Err(0);
        response
    };
    result.status.store(
        response.as_ref().err().copied().unwrap_or(0),
        Ordering::Relaxed,
    );
    *state = Some(Resolution::Complete {
        from_url,
        result: response,
    });
    drop(state);
    drop(discarded);
}

pub(super) unsafe fn cancel_resolution(result: usize, resolver: usize) -> Result<(), i32> {
    let result = unsafe { resolver_result(result, resolver) }?;
    let mut state = result.resolution.lock().unwrap();
    if let Some(Resolution::Pending { cancelled, .. }) = state.as_mut() {
        *cancelled = true;
        Ok(())
    } else {
        Err(0xc00d36b2u32 as i32)
    }
}

pub(super) unsafe fn finish_resolution(
    result: usize,
    resolver: usize,
    url: bool,
) -> Result<(u32, Unknown), i32> {
    let result = unsafe { resolver_result(result, resolver) }?;
    let mut state = result.resolution.lock().unwrap();
    if !matches!(state.as_ref(), Some(Resolution::Complete { from_url, .. }) if *from_url == url) {
        return Err(0xc00d36b2u32 as i32);
    }
    let Some(Resolution::Complete { result, .. }) = state.take() else {
        unreachable!()
    };
    result
}

pub(super) unsafe fn mark_event(result: usize, queue: usize) {
    let result = unsafe { &*(result as *const AsyncResult) };
    result.event_queue.store(queue, Ordering::Release);
}

pub(super) unsafe fn end_event(result: usize, queue: usize, output: *mut usize) -> i32 {
    if result == 0 || output.is_null() {
        return POINTER;
    }
    let table = unsafe { (result as *const *const Vtable).read_unaligned() };
    if !std::ptr::eq(table, &VTABLE) {
        return super::INVALID;
    }
    let result = unsafe { &*(result as *const AsyncResult) };
    if result
        .event_queue
        .compare_exchange(queue, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return super::INVALID;
    }
    unsafe { get_object(result, output) }
}

pub(super) unsafe extern "win64" fn invoke_worker(result: usize) -> u32 {
    let result = result as *mut AsyncResult;
    let callback = unsafe { (*result).callback };
    let table = unsafe { *(callback as *const *const usize) };
    let invoke: unsafe extern "win64" fn(usize, *mut AsyncResult) -> i32 =
        unsafe { std::mem::transmute(*table.add(4)) };
    let apartment = crate::ole::CoInitializeEx(std::ptr::null_mut(), 0);
    unsafe {
        invoke(callback, result);
        release(result);
    }
    if apartment >= 0 {
        crate::ole::CoUninitialize();
    }
    0
}
