use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::kernel32::{resolve_guest_dll_export_by_name, FreeLibrary, LoadLibraryW};

static AUTOMATIC: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
static EXPLICIT: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
static SWEEP: Mutex<()> = Mutex::new(());

pub(super) fn register_automatic(module: usize) {
    *AUTOMATIC.lock().unwrap().entry(module).or_default() += 1;
}

pub unsafe extern "win64" fn CoLoadLibrary(name: *const u16, auto_free: i32) -> usize {
    let module = unsafe { LoadLibraryW(name) };
    if module != 0 {
        let libraries = if auto_free != 0 {
            &AUTOMATIC
        } else {
            &EXPLICIT
        };
        *libraries.lock().unwrap().entry(module).or_default() += 1;
    }
    module
}

pub extern "win64" fn CoFreeLibrary(module: usize) {
    {
        let mut libraries = EXPLICIT.lock().unwrap();
        let Some(count) = libraries.get_mut(&module) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            libraries.remove(&module);
        }
    }
    FreeLibrary(module);
}

fn free_unused(
    automatic: &Mutex<BTreeMap<usize, usize>>,
    can_unload: impl Fn(usize) -> bool,
    free: impl Fn(usize),
) {
    // Keep the loader references alive through the callbacks and leave new
    // CoLoadLibrary references registered while this batch is being examined.
    let batch = std::mem::take(&mut *automatic.lock().unwrap());
    for (module, count) in batch {
        if can_unload(module) {
            for _ in 0..count {
                free(module);
            }
        } else {
            *automatic.lock().unwrap().entry(module).or_default() += count;
        }
    }
}

pub extern "win64" fn CoFreeUnusedLibraries() {
    // A guest DLL can call back into COM from DllCanUnloadNow or DllMain.
    let Ok(_sweep) = SWEEP.try_lock() else {
        return;
    };
    free_unused(
        &AUTOMATIC,
        |module| {
            let Some(address) = resolve_guest_dll_export_by_name(module, "DllCanUnloadNow") else {
                return false;
            };
            let can_unload: unsafe extern "win64" fn() -> i32 =
                unsafe { std::mem::transmute(address) };
            unsafe { can_unload() == 0 }
        },
        |module| {
            FreeLibrary(module);
        },
    );
}

#[test]
fn unloading_com_libraries_preserves_busy_and_reentrant_loads() {
    let automatic = Mutex::new(BTreeMap::from([(1, 2), (2, 1)]));
    let freed = std::cell::RefCell::new(Vec::new());
    free_unused(
        &automatic,
        |module| {
            if module == 1 {
                automatic.lock().unwrap().insert(1, 1);
            }
            module == 1
        },
        |module| freed.borrow_mut().push(module),
    );
    assert_eq!(*freed.borrow(), [1, 1]);
    assert_eq!(*automatic.lock().unwrap(), BTreeMap::from([(1, 1), (2, 1)]));
}
