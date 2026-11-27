//! PE32 IComThreadingInfo objects and call gates.
use super::{Runtime, low_allocate, error_info, k};
use mead_winapi::ole;
use std::sync::atomic::{AtomicU32, Ordering};

pub(super) const ARGS: [u32; 7] = [3, 1, 1, 2, 2, 2, 2];
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const THREADING_INFO: u128 = 0x46000000000000c000000000000001ce;
const POINTER: u32 = 0x8000_4003;
const NO_INTERFACE: u32 = 0x8000_4002;
const OUT_OF_MEMORY: u32 = 0x8007_000e;

pub(super) fn gate_offset(runtime: &Runtime) -> usize {
    error_info::gate_offset(runtime) + error_info::ARGS.len()
}

fn references(object: u32) -> &'static AtomicU32 {
    // All callers hold a guest reference or the thread cache lock.
    unsafe { &*((object + 4) as *const AtomicU32) }
}

fn release(runtime: &Runtime, object: u32) -> u32 {
    let remaining = references(object).fetch_sub(1, Ordering::AcqRel) - 1;
    if remaining == 0 {
        runtime.allocations.lock().unwrap().remove(&object);
    }
    remaining
}

pub(super) fn clear(runtime: &Runtime) {
    let object = runtime.threading_contexts.lock().unwrap().remove(&k::GetCurrentThreadId());
    if let Some(object) = object {
        release(runtime, object);
    }
}

pub(super) unsafe fn get(runtime: &Runtime, iid: u32, output: u32) -> u32 {
    if output == 0 {
        return POINTER;
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    if iid == 0 {
        return POINTER;
    }
    let mut token = 0;
    let status = unsafe { ole::CoGetContextToken(&mut token) };
    if status < 0 {
        return status as u32;
    }
    if !matches!(unsafe { (iid as *const u128).read_unaligned() }, UNKNOWN | THREADING_INFO) {
        return NO_INTERFACE;
    }
    let mut contexts = runtime.threading_contexts.lock().unwrap();
    let context = contexts.entry(k::GetCurrentThreadId()).or_insert_with(|| {
        let object = low_allocate(&runtime.allocations, (2 + ARGS.len()) * 4);
        if object != 0 {
            let table = object + 8;
            unsafe { (object as *mut [u32; 2]).write([table, 1]) };
            for slot in 0..ARGS.len() {
                unsafe {
                    (table as *mut u32).add(slot).write(runtime.gates.import(gate_offset(runtime) + slot));
                }
            }
        }
        object
    });
    if *context == 0 {
        contexts.remove(&k::GetCurrentThreadId());
        return OUT_OF_MEMORY;
    }
    references(*context).fetch_add(1, Ordering::Relaxed);
    unsafe { output.write_unaligned(*context) };
    0
}

pub(super) unsafe fn call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let object = args[0];
    match slot {
        0 => {
            if args[2] == 0 {
                return POINTER;
            }
            let output = args[2] as *mut u32;
            unsafe { output.write_unaligned(0) };
            if args[1] == 0 {
                return POINTER;
            }
            if !matches!(unsafe { (args[1] as *const u128).read_unaligned() }, UNKNOWN | THREADING_INFO) {
                return NO_INTERFACE;
            }
            references(object).fetch_add(1, Ordering::Relaxed);
            unsafe { output.write_unaligned(object) };
            0
        }
        1 => references(object).fetch_add(1, Ordering::Relaxed) + 1,
        2 => release(runtime, object),
        3 => unsafe { ole::CoGetApartmentType(args[1] as *mut i32, &mut 0) as u32 },
        4 => {
            if args[1] == 0 {
                return POINTER;
            }
            let mut apartment = 0;
            let status = unsafe { ole::CoGetApartmentType(&mut apartment, &mut 0) };
            if status >= 0 {
                unsafe { (args[1] as *mut i32).write_unaligned(i32::from(matches!(apartment, 0 | 3))) };
            }
            status as u32
        }
        5 => unsafe { ole::CoGetCurrentLogicalThreadId(args[1] as *mut u8) as u32 },
        6 => unsafe { ole::set_current_logical_thread_id(args[1] as *const [u8; 16]) as u32 },
        _ => unreachable!(),
    }
}

#[cfg(test)]
pub(super) fn verify_vtable(runtime: &std::sync::Arc<Runtime>) {
    let memory = low_allocate(&runtime.allocations, 40);
    assert_ne!(memory, 0);
    assert_eq!(ole::CoInitializeEx(std::ptr::null_mut(), 2), 0);
    unsafe {
        (memory as *mut u128).write_unaligned(THREADING_INFO);
        assert_eq!(get(runtime, memory, memory + 16), 0);
        let object = ((memory + 16) as *const u32).read();
        let table = (object as *const u32).read() as *const u32;
        assert_eq!(runtime.call_guest(table.add(4).read(), &[object, memory + 20]).unwrap(), 0);
        assert_eq!(((memory + 20) as *const u32).read(), 1);
        assert_eq!(runtime.call_guest(table.add(6).read(), &[object, memory]).unwrap(), 0);
        assert_eq!(ole::CoGetCurrentLogicalThreadId((memory + 24) as *mut u8), 0);
        assert_eq!(((memory + 24) as *const u128).read_unaligned(), THREADING_INFO);
        assert_eq!(runtime.call_guest(table.add(2).read(), &[object]).unwrap(), 1);
    }
    clear(runtime);
    ole::CoUninitialize();
}
