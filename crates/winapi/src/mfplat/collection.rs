//! IMFCollection and its owned IUnknown references.

use super::{INVALID, POINTER, Unknown};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const OUT_OF_MEMORY: i32 = 0x8007_000eu32 as i32;

#[repr(C)]
struct Collection {
    table: &'static Vtable,
    references: AtomicU32,
    entries: Mutex<Vec<Option<Arc<Unknown>>>>,
}

#[repr(C)]
struct Vtable {
    query: unsafe extern "win64" fn(&Collection, *const u128, *mut usize) -> i32,
    add_ref: extern "win64" fn(&Collection) -> u32,
    release: unsafe extern "win64" fn(*mut Collection) -> u32,
    count: unsafe extern "win64" fn(&Collection, *mut u32) -> i32,
    get: unsafe extern "win64" fn(&Collection, u32, *mut usize) -> i32,
    add: unsafe extern "win64" fn(&Collection, usize) -> i32,
    remove: unsafe extern "win64" fn(&Collection, u32, *mut usize) -> i32,
    insert: unsafe extern "win64" fn(&Collection, u32, usize) -> i32,
    clear: extern "win64" fn(&Collection) -> i32,
}

static VTABLE: Vtable = Vtable {
    query,
    add_ref,
    release,
    count,
    get,
    add,
    remove,
    insert,
    clear,
};

pub unsafe extern "win64" fn MFCreateCollection(output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(collection_from_entries(Vec::new())) };
    0
}

pub(super) fn collection_from_entries(entries: Vec<Option<Arc<Unknown>>>) -> usize {
    let collection = Box::new(Collection {
        table: &VTABLE,
        references: AtomicU32::new(1),
        entries: Mutex::new(entries),
    });
    Box::into_raw(collection) as usize
}

unsafe extern "win64" fn query(this: &Collection, iid: *const u128, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000 | 0xbeae668a21fa039b46a3869a5bc8a76b
    ) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(this);
    unsafe { out.write_unaligned(this as *const Collection as usize) };
    0
}

extern "win64" fn add_ref(this: &Collection) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Collection) -> u32 {
    let references = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if references == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    references
}

unsafe extern "win64" fn count(this: &Collection, out: *mut u32) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(this.entries.lock().unwrap().len() as u32) };
    0
}

unsafe extern "win64" fn get(this: &Collection, index: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let entry = this.entries.lock().unwrap().get(index as usize).cloned();
    let Some(entry) = entry else {
        return INVALID;
    };
    if let Some(entry) = entry {
        unsafe { out.write_unaligned(entry.copy_pointer()) };
        0
    } else {
        unsafe { out.write_unaligned(0) };
        0x8000_ffffu32 as i32 // E_UNEXPECTED
    }
}

fn store(this: &Collection, index: Option<u32>, entry: Option<Arc<Unknown>>) -> i32 {
    let mut entries = this.entries.lock().unwrap();
    let index = index.map_or(entries.len(), |value| value as usize);
    let needed = entries.len().max(index) + 1;
    let additional = needed - entries.len();
    if needed > u32::MAX as usize || entries.try_reserve(additional).is_err() {
        return OUT_OF_MEMORY;
    }
    if index > entries.len() {
        entries.resize_with(index, || None);
    }
    entries.insert(index, entry);
    0
}

unsafe extern "win64" fn add(this: &Collection, pointer: usize) -> i32 {
    store(
        this,
        None,
        unsafe { Unknown::retain(pointer) }.map(Arc::new),
    )
}

unsafe extern "win64" fn insert(this: &Collection, index: u32, pointer: usize) -> i32 {
    store(
        this,
        Some(index),
        unsafe { Unknown::retain(pointer) }.map(Arc::new),
    )
}

unsafe extern "win64" fn remove(this: &Collection, index: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let entry = {
        let mut entries = this.entries.lock().unwrap();
        if index as usize >= entries.len() {
            return INVALID;
        }
        entries.remove(index as usize)
    };
    let pointer = match entry {
        Some(entry) => unsafe { entry.copy_pointer() },
        None => 0,
    };
    unsafe { out.write_unaligned(pointer) };
    0
}

extern "win64" fn clear(this: &Collection) -> i32 {
    let entries = std::mem::take(&mut *this.entries.lock().unwrap());
    drop(entries);
    0
}
