use super::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, Guid, Object, State, descriptors, host, query,
};
use std::{ptr, sync::Arc};

const HEAP: Guid = Guid(
    0x0d9658ae,
    0xed45,
    0x469e,
    [0xa6, 0x1d, 0x97, 0x0e, 0xc5, 0x83, 0xca, 0xb4],
);

#[repr(C)]
pub(super) struct Desc {
    kind: u32,
    count: u32,
    node: u32,
}

pub(super) struct Heap {
    pub pool: host::command::QueryPool,
    pub device: Arc<Object>,
    pub count: u32,
    kind: u32,
    pub completed: std::sync::Mutex<std::collections::HashSet<u32>>,
}

impl Heap {
    pub(super) fn accepts(&self, list_kind: u32, query_kind: u32) -> bool {
        match self.kind {
            1 => list_kind != 3 && query_kind == 2,
            2 => matches!(list_kind, 0 | 2) && query_kind == 3,
            7 => matches!(list_kind, 0 | 2) && query_kind == 10,
            5 => list_kind == 3 && query_kind == 2,
            _ => false,
        }
    }

    pub(super) fn stride(&self) -> u64 {
        if self.kind == 7 { 112 } else { self.pool.stride() }
    }
}

pub(super) fn supports(iid: &Guid) -> bool {
    [
        HEAP,
        descriptors::PAGEABLE,
        descriptors::CHILD,
        descriptors::OBJECT,
    ]
    .contains(iid)
}

pub(super) unsafe extern "win64" fn create(
    this: *const Object,
    desc: *const Desc,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(ptr::null()) };
    }
    let (Some(desc), Some(iid)) = (unsafe { desc.as_ref() }, unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if *iid != super::UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    if desc.count == 0 || desc.node > 1 {
        return E_INVALIDARG;
    }
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    let supported = match desc.kind {
        1 | 5 => device.native.timestamp_frequency.is_some(),
        2 | 7 => device.native.pipeline_statistics,
        _ => false,
    };
    if !supported {
        return E_NOTIMPL;
    }
    let Some(pool) = host::command::QueryPool::new(&device.native, desc.count, matches!(desc.kind, 2 | 7)) else {
        return 0x8007_000eu32 as i32;
    };
    if out.is_null() {
        return 1;
    }
    unsafe {
        out.write_unaligned(Object::new_ptr(State::QueryHeap(Heap {
            pool,
            device: super::retain_object(this),
            count: desc.count,
            kind: desc.kind,
            completed: Default::default(),
        })));
    }
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::QueryHeap(heap) = (unsafe { &(*this).state }) else {
        unreachable!()
    };
    unsafe { query(Arc::as_ptr(&heap.device), iid, out) }
}

pub(super) unsafe fn from_ptr<'a>(ptr: *const Object, device: &Arc<Object>) -> Option<&'a Heap> {
    if ptr.is_null()
        || unsafe { ptr.cast::<usize>().read() } != super::query_heap_vtable().as_ptr() as usize
    {
        return None;
    }
    match unsafe { &(*ptr).state } {
        State::QueryHeap(heap) if Arc::ptr_eq(&heap.device, device) => Some(heap),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d3d12::{D3D12CreateDevice, DEVICE, UNKNOWN, command, resource};

    #[test]
    fn timestamp_queries_resolve_to_a_readback_buffer() {
        check_timestamp_queries(0, 1);
    }

    #[test]
    fn copy_list_resolves_timestamps_only_on_copy_queue() {
        check_timestamp_queries(3, 5);
    }

    fn check_timestamp_queries(list_kind: u32, heap_kind: u32) {
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let native = Arc::from_raw(device);
            let State::Device(state) = &native.state else {
                unreachable!()
            };
            if state.native.timestamp_frequency.is_none() {
                return;
            }
            let create_heap: unsafe extern "win64" fn(
                *const Object,
                *const Desc,
                *const Guid,
                *mut *const Object,
            ) -> i32 = std::mem::transmute(super::super::device_vtable()[39]);
            let mut heap = ptr::null();
            assert_eq!(
                create_heap(
                    device,
                    &Desc {
                        kind: heap_kind,
                        count: 2,
                        node: 0
                    },
                    &HEAP,
                    &mut heap
                ),
                0
            );
            let desc = resource::Desc {
                dimension: 1,
                alignment: 0,
                width: 24,
                height: 1,
                depth: 1,
                mip_levels: 1,
                format: 0,
                samples: 1,
                sample_quality: 0,
                layout: 1,
                flags: 0,
            };
            let properties = resource::HeapProperties {
                kind: 3,
                cpu_page: 0,
                memory_pool: 0,
                creation_node: 1,
                visible_nodes: 1,
            };
            let mut buffer = ptr::null();
            assert_eq!(
                resource::committed(
                    device,
                    &properties,
                    0,
                    &desc,
                    0x400,
                    ptr::null(),
                    &UNKNOWN,
                    &mut buffer
                ),
                0
            );
            let mut allocator = ptr::null();
            assert_eq!(
                command::create_allocator(device, list_kind, &UNKNOWN, &mut allocator),
                0
            );
            let mut list = ptr::null();
            assert_eq!(
                command::create_list(device, 0, list_kind, allocator, 0, &UNKNOWN, &mut list),
                0
            );
            let table = super::super::command_list_vtable();
            let end: unsafe extern "win64" fn(*const Object, *const Object, u32, u32) =
                std::mem::transmute(table[53]);
            let resolve: unsafe extern "win64" fn(
                *const Object,
                *const Object,
                u32,
                u32,
                u32,
                *const Object,
                u64,
            ) = std::mem::transmute(table[54]);
            let mut resolver = ptr::null();
            assert_eq!(
                command::create_list(device, 0, list_kind, allocator, 0, &UNKNOWN, &mut resolver),
                0
            );
            end(list, heap, 2, 0);
            end(list, heap, 2, 1);
            resolve(resolver, heap, 2, 0, 2, buffer, 8);
            let heap = Arc::from_raw(heap);
            assert_eq!(command::close(list), 0);
            assert_eq!(command::close(resolver), 0);
            assert!(!command::submit(&native, &*resolver));
            let make_queue = |kind| {
                let mut queue = ptr::null();
                let desc = super::super::QueueDesc {
                    kind,
                    priority: 0,
                    flags: 0,
                    node_mask: 0,
                };
                assert_eq!(
                    super::super::create_queue(device, &desc, &super::super::QUEUE, &mut queue),
                    0
                );
                queue
            };
            if list_kind == 3 {
                let direct = make_queue(0);
                command::execute(direct, 1, &list);
                let State::QueryHeap(heap) = &heap.state else {
                    unreachable!()
                };
                assert!(heap.completed.lock().unwrap().is_empty());
                super::super::release(direct);
            }
            let queue = make_queue(list_kind);
            let mut dependency = ptr::null();
            assert_eq!(super::super::fence::create(device, 0, 0, &UNKNOWN, &mut dependency), 0);
            assert_eq!(super::super::fence::queue_wait(queue, dependency, 1), 0);
            command::execute(queue, 2, [list, resolver].as_ptr());
            assert_eq!(command::reset(list, allocator, 0), 0);
            assert_eq!(super::super::fence::signal(dependency, 1), 0);
            let State::Queue(_, _, work) = &(*queue).state else { unreachable!() };
            assert!(work.finish());
            super::super::release(dependency);
            super::super::release(queue);
            let mut mapped = ptr::null_mut();
            assert_eq!(resource::map(buffer, 0, ptr::null(), &mut mapped), 0);
            let first = mapped.cast::<u64>().add(1).read();
            let second = mapped.cast::<u64>().add(2).read();
            assert_ne!(first, 0);
            assert!(second >= first);
            resource::unmap(buffer, 0, ptr::null());
            for object in [resolver, list, allocator, buffer] {
                super::super::release(object);
            }
        }
    }
}
