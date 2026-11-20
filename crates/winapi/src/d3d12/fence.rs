//! Fence completion for the synchronous Vulkan submission path.
use super::{
    descriptors, output, query, Guid, Object, State, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
};
use std::{
    collections::BTreeMap,
    ptr,
    sync::{Arc, Mutex},
};

const FENCE: Guid = Guid(
    0x0a753dcf,
    0xc4d8,
    0x4b91,
    [0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76],
);
const FENCE1: Guid = Guid(
    0x433685fe,
    0xe22b,
    0x4ca0,
    [0xa8, 0xdb, 0xb5, 0xb4, 0xf4, 0xdd, 0x0e, 0x4a],
);

pub(super) fn supports(iid: &Guid) -> bool {
    [
        FENCE,
        FENCE1,
        descriptors::OBJECT,
        descriptors::CHILD,
        descriptors::PAGEABLE,
    ]
    .contains(iid)
}

struct Progress {
    completed: u64,
    events: BTreeMap<u64, Vec<usize>>,
}

pub(super) struct Fence {
    flags: u32,
    device: Arc<Object>,
    progress: Mutex<Progress>,
}

fn get(object: &Object) -> &Fence {
    let State::Fence(fence) = &object.state else {
        unreachable!()
    };
    fence
}

pub(super) unsafe extern "win64" fn create(
    device: *const Object,
    initial: u64,
    flags: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    super::trace(format_args!(
        "D3D12 CreateFence(initial={initial}, flags={flags:#x})"
    ));
    if flags & !1 != 0 {
        return E_NOTIMPL;
    }
    if iid.is_null() {
        return E_INVALIDARG;
    }
    let iid = unsafe { &*iid };
    if *iid != super::UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    let device = unsafe {
        Arc::increment_strong_count(device);
        Arc::from_raw(device)
    };
    let fence = Fence {
        flags,
        device,
        progress: Mutex::new(Progress {
            completed: initial,
            events: BTreeMap::new(),
        }),
    };
    unsafe { out.write(Object::new_ptr(State::Fence(fence))) };
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    unsafe { query(Arc::as_ptr(&get(&*this).device), iid, out) }
}

pub(super) unsafe extern "win64" fn completed(this: *const Object) -> u64 {
    get(unsafe { &*this }).progress.lock().unwrap().completed
}

pub(super) unsafe extern "win64" fn creation_flags(this: *const Object) -> u32 {
    get(unsafe { &*this }).flags
}

fn subscribe(fence: &Fence, threshold: u64, event: usize) -> i32 {
    let mut progress = fence.progress.lock().unwrap();
    if progress.completed >= threshold {
        return if crate::sync::SetEvent(event) != 0 {
            0
        } else {
            E_INVALIDARG
        };
    }
    progress.events.entry(threshold).or_default().push(event);
    0
}

pub(super) unsafe extern "win64" fn on_completion(
    this: *const Object,
    threshold: u64,
    event: usize,
) -> i32 {
    let fence = get(unsafe { &*this });
    if event != 0 {
        return subscribe(fence, threshold, event);
    }
    let event = unsafe { crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null()) };
    let result = subscribe(fence, threshold, event);
    let wait = if result == 0 {
        crate::sync::WaitForSingleObject(event, u32::MAX)
    } else {
        u32::MAX
    };
    crate::storage::CloseHandle(event);
    if wait == 0 {
        0
    } else {
        E_INVALIDARG
    }
}

fn advance(fence: &Fence, value: u64) {
    let mut progress = fence.progress.lock().unwrap();
    progress.completed = value;
    while progress
        .events
        .first_key_value()
        .is_some_and(|(&threshold, _)| threshold <= value)
    {
        let (_, events) = progress.events.pop_first().unwrap();
        for event in events {
            crate::sync::SetEvent(event);
        }
    }
}

pub(super) unsafe extern "win64" fn signal(this: *const Object, value: u64) -> i32 {
    advance(get(unsafe { &*this }), value);
    0
}

unsafe fn device_fence<'a>(
    queue: *const Object,
    fence: *const Object,
) -> Option<(&'a super::Device, &'a Fence)> {
    if fence.is_null()
        || unsafe { fence.cast::<usize>().read() } != super::fence_vtable().as_ptr() as usize
    {
        return None;
    }
    let State::Queue(parent, _) = (unsafe { &(*queue).state }) else {
        return None;
    };
    let fence = get(unsafe { &*fence });
    let State::Device(device) = &parent.state else {
        return None;
    };
    Arc::ptr_eq(parent, &fence.device).then_some((device, fence))
}

pub(super) unsafe extern "win64" fn queue_signal(
    queue: *const Object,
    fence: *const Object,
    value: u64,
) -> i32 {
    let Some((device, fence)) = (unsafe { device_fence(queue, fence) }) else {
        return E_INVALIDARG;
    };
    let _queue = device.queue_lock.lock().unwrap();
    // Queue submission returns only after Vulkan work has completed.
    advance(fence, value);
    0
}

pub(super) unsafe extern "win64" fn queue_wait(
    queue: *const Object,
    fence: *const Object,
    value: u64,
) -> i32 {
    let Some((_, fence)) = (unsafe { device_fence(queue, fence) }) else {
        return E_INVALIDARG;
    };
    if fence.progress.lock().unwrap().completed >= value {
        0
    } else {
        E_NOTIMPL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synchronous_queue_signal_completes_fence_and_event() {
        unsafe {
            let mut device = ptr::null();
            let result = super::super::D3D12CreateDevice(
                ptr::null(),
                0xb000,
                &super::super::DEVICE,
                &mut device,
            );
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let mut fence = ptr::null();
            let desc = super::super::QueueDesc {
                kind: 0,
                priority: 0,
                flags: 0,
                node_mask: 0,
            };
            let mut queue = ptr::null();
            assert_eq!(
                super::super::create_queue(device, &desc, &super::super::QUEUE, &mut queue),
                0
            );
            assert_eq!(create(device, 1, 1, &FENCE1, &mut fence), 0);
            assert_eq!(creation_flags(fence), 1);
            let event = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
            assert_eq!(completed(fence), 1);
            assert_eq!(on_completion(fence, 3, event), 0);
            assert_eq!(queue_signal(queue, fence, 2), 0);
            assert_eq!(crate::sync::WaitForSingleObject(event, 0), 258);
            assert_eq!(queue_signal(queue, fence, 3), 0);
            assert_eq!(crate::sync::WaitForSingleObject(event, 0), 0);
            assert_eq!(completed(fence), 3);
            assert_eq!(queue_wait(queue, fence, 3), 0);
            assert_eq!(on_completion(fence, 3, 0), 0);
            crate::storage::CloseHandle(event);
            for object in [fence, queue, device] {
                assert_eq!(super::super::release(object), 0);
            }
        }
    }
}
