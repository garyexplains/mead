//! Fence completion for the synchronous Vulkan submission path.
use super::{
    descriptors, output, query, Guid, Object, State, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
};
use std::{
    collections::BTreeMap,
    ptr,
    sync::{Arc, Condvar, Mutex, mpsc},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

type Work = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub(super) struct QueueWork {
    sender: Mutex<Option<mpsc::Sender<Work>>>,
    lifetime: Arc<QueueLifetime>,
    pending: Arc<AtomicUsize>,
}

#[derive(Default)]
struct QueueLifetime {
    stopped: AtomicBool,
    active_fence: Mutex<Option<Arc<FenceProgress>>>,
}

impl Drop for QueueWork {
    fn drop(&mut self) {
        let active = {
            let mut active = self.lifetime.active_fence.lock().unwrap();
            self.lifetime.stopped.store(true, Ordering::Release);
            active.take()
        };
        if let Some(fence) = active {
            let _state = fence.state.lock().unwrap();
            fence.changed.notify_all();
        }
    }
}

struct PendingWork(Arc<AtomicUsize>);

impl Drop for PendingWork {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl QueueWork {
    pub(super) fn is_idle(&self) -> bool {
        let Ok(_sender) = self.sender.try_lock() else { return false };
        self.pending.load(Ordering::Acquire) == 0
    }

    fn send(&self, sender: &mpsc::Sender<Work>, work: impl FnOnce() + Send + 'static) -> bool {
        self.pending.fetch_add(1, Ordering::Relaxed);
        let pending = PendingWork(Arc::clone(&self.pending));
        sender.send(Box::new(move || {
            work();
            drop(pending);
        })).is_ok()
    }

    pub(super) fn finish(&self) -> bool {
        let (done, completion) = mpsc::channel();
        {
            let sender = self.sender.lock().unwrap();
            let Some(sender) = sender.as_ref() else { return true };
            if sender.send(Box::new(move || { let _ = done.send(()); })).is_err() {
                return false;
            }
        }
        completion.recv().is_ok()
    }

    pub(super) fn run(&self, work: impl FnOnce() -> i32 + Send + 'static) -> i32 {
        let sender = self.sender.lock().unwrap();
        if let Some(sender) = &*sender {
            return if self.send(sender, move || { work(); }) { 0 } else { 0x8000_4005u32 as i32 };
        }
        work()
    }

    fn enqueue_wait(&self, fence: Arc<Object>, threshold: u64) -> i32 {
        let mut sender = self.sender.lock().unwrap();
        if sender.is_none() && get(&fence).progress.state.lock().unwrap().completed >= threshold {
            return 0;
        }
        if sender.is_none() {
            let (tx, rx) = mpsc::channel::<Work>();
            let queue = Arc::clone(&self.lifetime);
            if std::thread::Builder::new().name("mead-d3d12-queue".into())
                .spawn(move || {
                    for work in rx {
                        if queue.stopped.load(Ordering::Acquire) {
                            break;
                        }
                        work();
                    }
                }).is_err()
            {
                return 0x8007_000eu32 as i32; // E_OUTOFMEMORY
            }
            *sender = Some(tx);
        }
        let lifetime = Arc::clone(&self.lifetime);
        if self.send(sender.as_ref().unwrap(), move || {
            let progress = &get(&fence).progress;
            {
                let mut active = lifetime.active_fence.lock().unwrap();
                if lifetime.stopped.load(Ordering::Acquire) {
                    return;
                }
                *active = Some(Arc::clone(progress));
            }
            progress.wait(threshold, &lifetime);
            lifetime.active_fence.lock().unwrap().take();
        }) { 0 } else { 0x8000_4005u32 as i32 }
    }
}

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
    events: BTreeMap<u64, Vec<CompletionEvent>>,
}

pub(super) struct FenceProgress {
    state: Mutex<Progress>,
    changed: Condvar,
}

impl FenceProgress {
    fn wait(&self, threshold: u64, queue: &QueueLifetime) {
        drop(self.changed.wait_while(self.state.lock().unwrap(), |state| {
            state.completed < threshold && !queue.stopped.load(Ordering::Acquire)
        }).unwrap());
    }
}

struct CompletionEvent(usize);

impl Drop for CompletionEvent {
    fn drop(&mut self) {
        crate::sync::close_sync_handle(self.0);
    }
}

pub(super) struct Fence {
    flags: u32,
    device: Arc<Object>,
    progress: Arc<FenceProgress>,
}

const SHARED_HANDLE_BASE: usize = 0x6c00_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

enum SharedObject {
    Fence { adapter: usize, progress: Arc<FenceProgress> },
    Allocation(Arc<Object>),
}

struct SharedEntry {
    object: SharedObject,
    name: Option<String>,
}

static SHARED_HANDLES: Mutex<BTreeMap<usize, Arc<SharedEntry>>> = Mutex::new(BTreeMap::new());
static NEXT_SHARED_HANDLE: AtomicUsize = AtomicUsize::new(SHARED_HANDLE_BASE);

pub(crate) fn is_shared_handle(handle: usize) -> bool {
    (SHARED_HANDLE_BASE..SHARED_HANDLE_BASE + 0x0100_0000).contains(&handle)
}

pub(crate) fn contains_shared_handle(handle: usize) -> bool {
    is_shared_handle(handle) && SHARED_HANDLES.lock().unwrap().contains_key(&handle)
}

fn insert_shared(handles: &mut BTreeMap<usize, Arc<SharedEntry>>, shared: Arc<SharedEntry>) -> Result<usize, u32> {
    let handle = NEXT_SHARED_HANDLE.fetch_add(1, Ordering::Relaxed);
    if !is_shared_handle(handle) {
        return Err(8);
    }
    handles.insert(handle, shared);
    Ok(handle)
}

pub(crate) fn close_shared_handle(handle: usize) -> Option<i32> {
    if !is_shared_handle(handle) {
        return None;
    }
    let entry = SHARED_HANDLES.lock().unwrap().remove(&handle);
    let closed = entry.is_some();
    if !closed {
        mead_rt::set_guest_last_error(6);
    }
    Some(i32::from(closed))
}

pub(crate) fn duplicate_shared_handle(handle: usize, access: u32, same_access: bool) -> Result<usize, u32> {
    let mut handles = SHARED_HANDLES.lock().unwrap();
    let shared = handles.get(&handle).cloned().ok_or(6u32)?;
    if !same_access && access != GENERIC_ALL {
        return Err(5);
    }
    insert_shared(&mut handles, shared)
}

fn hresult(error: u32) -> i32 {
    (0x8007_0000 | error) as i32
}

fn local_shared_name(name: &str) -> Result<&str, i32> {
    if name.encode_utf16().count() > 260 {
        return Err(E_INVALIDARG);
    }
    if name.starts_with(r"Global\") {
        return Err(E_NOTIMPL);
    }
    let local = name.strip_prefix(r"Local\").unwrap_or(name);
    if local.is_empty() || local.contains('\\') {
        return Err(E_INVALIDARG);
    }
    Ok(local)
}

pub(super) unsafe extern "win64" fn create_shared_handle(
    this: *const Object, object: *const Object, attributes: *const u8,
    access: u32, name: *const u16, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    if object.is_null() || access != GENERIC_ALL {
        return E_INVALIDARG;
    }
    if !attributes.is_null() {
        // SECURITY_ATTRIBUTES has the length at offset 0, a pointer at 8,
        // and a BOOL at 16 in the Win64 ABI.
        if unsafe { attributes.cast::<u32>().read_unaligned() } != 24 {
            return E_INVALIDARG;
        }
        let descriptor = unsafe { attributes.add(8).cast::<usize>().read_unaligned() };
        let inherit = unsafe { attributes.add(16).cast::<i32>().read_unaligned() };
        if descriptor != 0 || inherit != 0 {
            return E_NOTIMPL;
        }
    }
    let State::Device(device) = (unsafe { &(*this).state }) else { unreachable!() };
    let removed = device.native.removed_reason();
    if removed != 0 {
        return removed;
    }
    let table = unsafe { object.cast::<usize>().read() };
    let backing = if table == super::fence_vtable().as_ptr() as usize {
        let fence = get(unsafe { &*object });
        if fence.flags & 1 == 0 || !ptr::eq(Arc::as_ptr(&fence.device), this) {
            return E_INVALIDARG;
        }
        SharedObject::Fence { adapter: device.index, progress: Arc::clone(&fence.progress) }
    } else if table == super::resource_vtable().as_ptr() as usize
        || table == super::resource_heap_vtable().as_ptr() as usize
    {
        let allowed = match unsafe { &(*object).state } {
            State::Resource(resource) => resource.shareable() && ptr::eq(Arc::as_ptr(&resource.device), this),
            State::ResourceHeap(heap) => heap.shareable() && ptr::eq(Arc::as_ptr(&heap.device), this),
            _ => false,
        };
        if !allowed {
            return E_INVALIDARG;
        }
        SharedObject::Allocation(unsafe { super::retain_object(object) })
    } else {
        return E_INVALIDARG;
    };
    let name = match unsafe { mead_rt::wide_to_string(name) }.as_deref().map(local_shared_name).transpose() {
        Ok(name) => name.map(str::to_owned),
        Err(error) => return error,
    };
    let mut handles = SHARED_HANDLES.lock().unwrap();
    if name.as_ref().is_some_and(|name| handles.values().any(|entry| entry.name.as_ref() == Some(name))) {
        return hresult(183);
    }
    let shared = Arc::new(SharedEntry { object: backing, name });
    match insert_shared(&mut handles, shared) {
        Ok(handle) => {
            unsafe { out.write_unaligned(handle) };
            0
        }
        Err(error) => hresult(error),
    }
}

pub(super) unsafe extern "win64" fn open_shared_handle(
    this: *const Object, handle: usize, iid: *const Guid, out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let Some(iid) = (unsafe { iid.as_ref() }) else { return E_INVALIDARG };
    let Some(shared) = SHARED_HANDLES.lock().unwrap().get(&handle).cloned() else {
        return hresult(6);
    };
    let State::Device(device) = (unsafe { &(*this).state }) else { unreachable!() };
    let removed = device.native.removed_reason();
    if removed != 0 {
        return removed;
    }
    let progress = match &shared.object {
        SharedObject::Allocation(object) => {
            let owner = match &object.state {
                State::Resource(resource) => &resource.device,
                State::ResourceHeap(heap) => &heap.device,
                _ => unreachable!(),
            };
            return if ptr::eq(Arc::as_ptr(owner), this) {
                unsafe { query(Arc::as_ptr(object), iid, out) }
            } else {
                E_NOTIMPL
            };
        }
        SharedObject::Fence { adapter, progress } => {
            if *adapter != device.index {
                return E_INVALIDARG;
            }
            if *iid != super::UNKNOWN && !supports(iid) {
                return E_NOINTERFACE;
            }
            Arc::clone(progress)
        }
    };
    device.native.register_fence(&progress);
    let fence = Fence {
        flags: 1, device: unsafe { super::retain_object(this) }, progress,
    };
    unsafe { out.write_unaligned(Object::new_ptr(State::Fence(fence))) };
    0
}

pub(super) unsafe extern "win64" fn shared_resource_adapter_luid(
    _factory: *const Object, handle: usize, out: *mut u64,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let handles = SHARED_HANDLES.lock().unwrap();
    let Some(SharedObject::Allocation(object)) = handles.get(&handle).map(|entry| &entry.object) else {
        return 0x887a_0001u32 as i32;
    };
    let State::Resource(resource) = &object.state else {
        return 0x887a_0001u32 as i32;
    };
    unsafe { super::get_luid(Arc::as_ptr(&resource.device), out) };
    0
}

pub(super) unsafe extern "win64" fn open_shared_handle_by_name(
    _: *const Object, name: *const u16, access: u32, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else { return E_INVALIDARG };
    if access != GENERIC_ALL {
        return E_INVALIDARG;
    }
    let name = match local_shared_name(&name) {
        Ok(name) => name,
        Err(error) => return error,
    };
    let mut handles = SHARED_HANDLES.lock().unwrap();
    let Some(shared) = handles.values().find(|entry| entry.name.as_deref() == Some(name)).cloned() else {
        return hresult(2);
    };
    match insert_shared(&mut handles, shared) {
        Ok(handle) => {
            unsafe { out.write_unaligned(handle) };
            0
        }
        Err(error) => hresult(error),
    }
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
    super::trace!(format_args!(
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
    let progress = Arc::new(FenceProgress {
        state: Mutex::new(Progress { completed: initial, events: BTreeMap::new() }),
        changed: Condvar::new(),
    });
    let State::Device(parent) = &device.state else { unreachable!() };
    let reason = parent.native.removed_reason();
    if reason != 0 {
        return reason;
    }
    parent.native.register_fence(&progress);
    let fence = Fence {
        flags,
        device,
        progress,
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
    let fence = get(unsafe { &*this });
    if fence_removal_reason(fence) != 0 {
        return u64::MAX;
    }
    fence.progress.state.lock().unwrap().completed
}

pub(super) unsafe extern "win64" fn creation_flags(this: *const Object) -> u32 {
    get(unsafe { &*this }).flags
}

fn subscribe(fence: &Fence, threshold: u64, event: usize) -> i32 {
    let event = match crate::sync::duplicate_event_for_signal(event) {
        Ok(handle) => CompletionEvent(handle),
        Err(5) => return 0x8007_0005u32 as i32, // E_ACCESSDENIED
        Err(_) => return E_INVALIDARG,
    };
    let mut progress = fence.progress.state.lock().unwrap();
    if progress.completed >= threshold {
        return if crate::sync::SetEvent(event.0) != 0 {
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

fn fence_removal_reason(fence: &Fence) -> i32 {
    let State::Device(device) = &fence.device.state else { unreachable!() };
    device.native.removed_reason()
}

pub(super) fn complete_removed(progress: &FenceProgress) {
    let mut state = progress.state.lock().unwrap();
    state.completed = u64::MAX;
    signal_events(&mut state);
    progress.changed.notify_all();
}

fn advance(fence: &Fence, value: u64) -> i32 {
    let mut progress = fence.progress.state.lock().unwrap();
    let reason = fence_removal_reason(fence);
    if reason != 0 {
        return reason;
    }
    progress.completed = value;
    signal_events(&mut progress);
    fence.progress.changed.notify_all();
    0
}

fn signal_events(progress: &mut Progress) {
    while progress
        .events
        .first_key_value()
        .is_some_and(|(&threshold, _)| threshold <= progress.completed)
    {
        let (_, events) = progress.events.pop_first().unwrap();
        for event in events {
            crate::sync::SetEvent(event.0);
        }
    }
}

pub(super) unsafe extern "win64" fn signal(this: *const Object, value: u64) -> i32 {
    advance(get(unsafe { &*this }), value)
}

unsafe fn device_fence<'a>(
    queue: *const Object,
    fence: *const Object,
) -> Option<(&'a super::Device, &'a QueueWork)> {
    if fence.is_null()
        || unsafe { fence.cast::<usize>().read() } != super::fence_vtable().as_ptr() as usize
    {
        return None;
    }
    let State::Queue(parent, _, work) = (unsafe { &(*queue).state }) else {
        return None;
    };
    let fence = get(unsafe { &*fence });
    let State::Device(device) = &parent.state else {
        return None;
    };
    Arc::ptr_eq(parent, &fence.device).then_some((device, work))
}

pub(super) unsafe extern "win64" fn queue_signal(
    queue: *const Object,
    fence: *const Object,
    value: u64,
) -> i32 {
    let Some((device, work)) = (unsafe { device_fence(queue, fence) }) else {
        return E_INVALIDARG;
    };
    let reason = device.native.removed_reason();
    if reason != 0 {
        return reason;
    }
    let fence = unsafe { super::command::retain(fence) };
    work.run(move || advance(get(&fence), value))
}

pub(super) unsafe extern "win64" fn queue_wait(
    queue: *const Object,
    fence: *const Object,
    value: u64,
) -> i32 {
    let Some((device, work)) = (unsafe { device_fence(queue, fence) }) else {
        return E_INVALIDARG;
    };
    let reason = device.native.removed_reason();
    if reason != 0 {
        return reason;
    }
    work.enqueue_wait(unsafe { super::command::retain(fence) }, value)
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
            let table = super::super::device_vtable();
            let make: unsafe extern "win64" fn(
                *const Object, *const Object, *const u8, u32, *const u16, *mut usize,
            ) -> i32 = std::mem::transmute(table[31]);
            let open: unsafe extern "win64" fn(
                *const Object, usize, *const Guid, *mut *const Object,
            ) -> i32 = std::mem::transmute(table[32]);
            let by_name: unsafe extern "win64" fn(
                *const Object, *const u16, u32, *mut usize,
            ) -> i32 = std::mem::transmute(table[33]);
            let name = "MeadFenceRoundTrip\0".encode_utf16().collect::<Vec<_>>();
            let local_name = "Local\\MeadFenceRoundTrip\0".encode_utf16().collect::<Vec<_>>();
            let (mut handle, mut named, mut duplicate) = (0, 0, 0);
            let attributes = [24u64, 0, 0];
            assert_eq!(make(device, fence, attributes.as_ptr().cast(), GENERIC_ALL, local_name.as_ptr(), &mut handle), 0);
            assert_eq!(make(device, fence, ptr::null(), GENERIC_ALL, name.as_ptr(), &mut named), hresult(183));
            assert_eq!(by_name(device, name.as_ptr(), GENERIC_ALL, &mut named), 0);
            let process = crate::kernel32::GetCurrentProcess();
            assert_eq!(crate::kernel32::DuplicateHandle(process, named, process, &mut duplicate, 0, 0, 2), 1);
            assert_eq!(crate::storage::CloseHandle(handle), 1);
            assert_eq!(crate::storage::CloseHandle(named), 1);
            let mut alias = ptr::null();
            assert_eq!(open(device, duplicate, &FENCE1, &mut alias), 0);
            assert_eq!(crate::storage::CloseHandle(duplicate), 1);
            assert_eq!(by_name(device, name.as_ptr(), GENERIC_ALL, &mut named), hresult(2));
            assert_eq!(completed(alias), 3);
            assert_eq!(signal(alias, 4), 0);
            assert_eq!(completed(fence), 4);
            assert_eq!(signal(alias, 3), 0);
            assert_eq!(super::super::release(alias), 0);
            assert_eq!(completed(fence), 3);
            assert_eq!(queue_wait(queue, fence, 3), 0);
            assert_eq!(on_completion(fence, 3, 0), 0);
            assert_eq!(on_completion(fence, 4, usize::MAX), E_INVALIDARG);
            let original = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
            let alias = crate::sync::duplicate_event_for_signal(original).unwrap();
            assert_eq!(on_completion(fence, 4, original), 0);
            assert_eq!(crate::storage::CloseHandle(original), 1);
            assert_eq!(queue_signal(queue, fence, 4), 0);
            assert_eq!(crate::sync::WaitForSingleObject(alias, 0), 0);
            assert_eq!(crate::storage::CloseHandle(alias), 1);
            let mut dependency = ptr::null();
            assert_eq!(create(device, 0, 0, &FENCE, &mut dependency), 0);
            let State::Queue(_, _, work) = &(*queue).state else { unreachable!() };
            assert!(work.is_idle());
            assert_eq!(queue_wait(queue, dependency, 1), 0);
            assert!(!work.is_idle());
            assert_eq!(on_completion(fence, 5, event), 0);
            assert_eq!(queue_signal(queue, fence, 5), 0);
            assert_eq!(completed(fence), 4);
            assert_eq!(crate::sync::WaitForSingleObject(event, 0), 258);
            assert_eq!(signal(dependency, 1), 0);
            assert_eq!(crate::sync::WaitForSingleObject(event, 3000), 0);
            assert_eq!(completed(fence), 5);
            assert!(work.finish());
            assert!(work.is_idle());
            assert_eq!(super::super::release(dependency), 0);
            let removal_event = crate::sync::CreateEventW(ptr::null(), 0, 0, ptr::null());
            assert_eq!(on_completion(fence, 10, event), 0);
            assert_eq!(on_completion(fence, u64::MAX, removal_event), 0);
            let State::Device(state) = &(*device).state else { unreachable!() };
            state.native.observe_hresult(super::super::host::Device::REMOVED);
            assert_eq!(completed(fence), u64::MAX);
            assert_eq!(crate::sync::WaitForSingleObject(event, 0), 0);
            assert_eq!(crate::sync::WaitForSingleObject(removal_event, 0), 0);
            assert_eq!(on_completion(fence, u64::MAX, 0), 0);
            assert_eq!(queue_signal(queue, fence, 4), super::super::host::Device::REMOVED);
            assert_eq!(queue_wait(queue, fence, 4), super::super::host::Device::REMOVED);
            assert_eq!(signal(fence, 4), super::super::host::Device::REMOVED);
            assert_eq!(completed(fence), u64::MAX);
            crate::storage::CloseHandle(removal_event);
            crate::storage::CloseHandle(event);
            for object in [fence, queue, device] {
                assert_eq!(super::super::release(object), 0);
            }
        }
    }
}
