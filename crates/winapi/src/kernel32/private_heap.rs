//! Isolated Win32 private heaps and ownership of their allocations.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

#[derive(Default)]
struct Registry {
    next: usize,
    heaps: HashMap<usize, Heap>,
}

struct Heap {
    limit: usize,
    used: usize,
    blocks: HashMap<usize, Block>,
}

struct Block {
    size: usize,
    capacity: usize,
}

static HEAPS: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

fn error<T: Default>(code: u32) -> T {
    mead_rt::set_guest_last_error(code);
    T::default()
}

pub extern "win64" fn HeapCreate(options: u32, initial: usize, limit: usize) -> usize {
    if options & !(0x1 | 0x4 | 0x40000) != 0 || (limit != 0 && initial > limit) {
        return error(87);
    }
    let mut registry = HEAPS.lock().unwrap();
    let Some(handle) = super::private_heap_handle(registry.next) else {
        return error(8);
    };
    registry.next += 1;
    registry.heaps.insert(
        handle,
        Heap {
            limit,
            used: 0,
            blocks: HashMap::new(),
        },
    );
    handle
}

pub extern "win64" fn HeapDestroy(handle: usize) -> i32 {
    let Some(heap) = HEAPS.lock().unwrap().heaps.remove(&handle) else {
        return error(6);
    };
    for (address, block) in heap.blocks {
        release(handle, address, block.capacity);
    }
    1
}

pub(super) fn alloc(handle: usize, size: usize) -> usize {
    let mut registry = HEAPS.lock().unwrap();
    let Some(heap) = registry.heaps.get_mut(&handle) else {
        return error(6);
    };
    let capacity = size.max(1);
    if heap.limit != 0 && capacity > heap.limit - heap.used {
        return error(8);
    }
    let pointer = resize(handle, 0, 0, capacity);
    if pointer != 0 {
        heap.used += capacity;
        heap.blocks.insert(pointer, Block { size, capacity });
    }
    pointer
}

pub(super) fn realloc(handle: usize, flags: u32, pointer: usize, size: usize) -> usize {
    let mut registry = HEAPS.lock().unwrap();
    let Some(heap) = registry.heaps.get_mut(&handle) else {
        return error(6);
    };
    let Some(block) = heap.blocks.get_mut(&pointer) else {
        return error(87);
    };
    let used_without_block = heap.used - block.size.max(1);
    if heap.limit != 0 && size.max(1) > heap.limit - used_without_block {
        return error(8);
    }
    if size <= block.capacity {
        if flags & 8 != 0 && size > block.size {
            unsafe {
                (pointer as *mut u8)
                    .add(block.size)
                    .write_bytes(0, size - block.size)
            };
        }
        block.size = size;
        heap.used = used_without_block + size.max(1);
        return pointer;
    }
    if flags & 0x10 != 0 {
        return error(8);
    }
    let address = resize(handle, pointer, block.capacity, size);
    if address != 0 {
        if flags & 8 != 0 {
            unsafe {
                (address as *mut u8)
                    .add(block.size)
                    .write_bytes(0, size - block.size)
            };
        }
        heap.blocks.remove(&pointer);
        heap.blocks.insert(
            address,
            Block {
                size,
                capacity: size,
            },
        );
        heap.used = used_without_block + size;
    }
    address
}

pub(super) fn free(handle: usize, pointer: usize) -> i32 {
    let mut registry = HEAPS.lock().unwrap();
    let Some(heap) = registry.heaps.get_mut(&handle) else {
        return error(6);
    };
    let Some(block) = heap.blocks.remove(&pointer) else {
        return error(87);
    };
    heap.used -= block.size.max(1);
    release(handle, pointer, block.capacity);
    1
}

pub(super) fn size(handle: usize, pointer: usize) -> usize {
    let registry = HEAPS.lock().unwrap();
    let Some(heap) = registry.heaps.get(&handle) else {
        mead_rt::set_guest_last_error(6);
        return usize::MAX;
    };
    heap.blocks.get(&pointer).map_or_else(
        || {
            mead_rt::set_guest_last_error(87);
            usize::MAX
        },
        |block| block.size,
    )
}

pub(super) fn validate(handle: usize, pointer: usize) -> bool {
    HEAPS
        .lock()
        .unwrap()
        .heaps
        .get(&handle)
        .is_some_and(|heap| pointer == 0 || heap.blocks.contains_key(&pointer))
}

pub unsafe extern "win64" fn GetProcessHeaps(capacity: u32, output: *mut usize) -> u32 {
    if capacity != 0 && output.is_null() {
        return error(87);
    }
    let registry = HEAPS.lock().unwrap();
    let handles = std::iter::once(super::PROCESS_HEAP).chain(registry.heaps.keys().copied());
    for (index, handle) in handles.take(capacity as usize).enumerate() {
        unsafe { output.add(index).write_unaligned(handle) };
    }
    registry.heaps.len() as u32 + 1
}

fn resize(owner: usize, pointer: usize, old_capacity: usize, capacity: usize) -> usize {
    #[cfg(target_os = "linux")]
    {
        let _ = old_capacity;
        super::linux_virtual_memory::heap_resize_owned(owner, pointer, capacity)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::alloc::{Layout, alloc_zeroed, realloc};
        let _ = owner;
        let Ok(layout) = Layout::from_size_align(capacity, 16) else {
            return error(8);
        };
        let address = unsafe {
            if pointer == 0 {
                alloc_zeroed(layout)
            } else {
                realloc(
                    pointer as *mut u8,
                    Layout::from_size_align(old_capacity, 16).unwrap(),
                    capacity,
                )
            }
        };
        if address.is_null() {
            error(8)
        } else {
            address as usize
        }
    }
}

fn release(owner: usize, pointer: usize, capacity: usize) {
    #[cfg(target_os = "linux")]
    {
        let _ = capacity;
        super::linux_virtual_memory::heap_free_owned(owner, pointer);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = owner;
        let layout = std::alloc::Layout::from_size_align(capacity, 16).unwrap();
        unsafe { std::alloc::dealloc(pointer as *mut u8, layout) };
    }
}

#[test]
fn private_heap_enforces_ownership_and_preserves_blocks_on_failed_resize() {
    use super::{HeapAlloc, HeapFree, HeapReAlloc, HeapSize, HeapValidate, PROCESS_HEAP};
    let heap = HeapCreate(0, 0, 32);
    let other = HeapCreate(0, 0, 0);
    assert_ne!(heap, 0);
    assert_ne!(heap, other);
    let mut first = 0;
    assert!(unsafe { GetProcessHeaps(1, &mut first) } >= 3);
    assert_eq!(first, PROCESS_HEAP);
    assert_eq!(HeapValidate(heap, 0, 0), 1);
    let block = HeapAlloc(heap, 8, 8);
    assert_ne!(block, 0);
    assert_eq!(HeapValidate(other, 0, block), 0);
    assert_eq!(HeapValidate(heap, 0, block), 1);
    unsafe { (block as *mut u64).write(0x12) };
    assert_eq!(HeapFree(other, 0, block), 0);
    assert_eq!(HeapSize(other, 0, block), usize::MAX);
    assert_eq!(HeapReAlloc(heap, 0, block, 33), 0);
    assert_eq!(HeapReAlloc(heap, 0x10, block, 16), 0);
    assert_eq!(HeapSize(heap, 0, block), 8);
    let grown = HeapReAlloc(heap, 8, block, 32);
    assert_ne!(grown, 0);
    assert_eq!(
        unsafe { (grown as *const [u64; 4]).read() },
        [0x12, 0, 0, 0]
    );
    assert_eq!(HeapAlloc(heap, 0, 1), 0);
    assert_eq!(HeapDestroy(PROCESS_HEAP), 0);
    assert_eq!(HeapDestroy(heap), 1);
    assert_eq!(HeapValidate(heap, 0, 0), 0);
    assert_eq!(HeapSize(heap, 0, grown), usize::MAX);
    assert_eq!(HeapDestroy(other), 1);
    let process_block = HeapAlloc(PROCESS_HEAP, 0, 8);
    assert_ne!(process_block, 0);
    assert_eq!(HeapValidate(PROCESS_HEAP, 0, process_block), 1);
    assert_eq!(HeapFree(PROCESS_HEAP, 0, process_block), 1);
    assert_eq!(HeapValidate(PROCESS_HEAP, 0, process_block), 0);
}
