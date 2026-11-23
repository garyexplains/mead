//! Win64 runtime-function metadata registered by guest JITs.

use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    LazyLock, Mutex,
};

struct Table {
    entries: usize,
    count: u32,
    capacity: u32,
    base: u64,
    end: u64,
}

static TABLES: LazyLock<Mutex<HashMap<usize, Table>>> = LazyLock::new(Default::default);
static NEXT: AtomicUsize = AtomicUsize::new(0x6700_0000);

pub unsafe extern "win64" fn RtlAddGrowableFunctionTable(
    handle: *mut usize,
    entries: usize,
    count: u32,
    capacity: u32,
    base: u64,
    end: u64,
) -> i32 {
    if handle.is_null() || entries == 0 || count > capacity || base >= end {
        return super::ntdll::STATUS_INVALID_PARAMETER;
    }
    let key = NEXT.fetch_add(1, Ordering::Relaxed);
    TABLES.lock().unwrap().insert(
        key,
        Table {
            entries,
            count,
            capacity,
            base,
            end,
        },
    );
    unsafe { handle.write_unaligned(key) };
    super::ntdll::STATUS_SUCCESS
}

pub extern "win64" fn RtlGrowFunctionTable(handle: usize, count: u32) {
    if let Some(table) = TABLES.lock().unwrap().get_mut(&handle) {
        if (table.count..=table.capacity).contains(&count) {
            table.count = count;
        }
    }
}

pub extern "win64" fn RtlDeleteGrowableFunctionTable(handle: usize) {
    TABLES.lock().unwrap().remove(&handle);
}

pub fn lookup(pc: u64) -> Option<(usize, u64)> {
    let tables = TABLES.lock().unwrap();
    for table in tables
        .values()
        .filter(|table| (table.base..table.end).contains(&pc))
    {
        let relative = pc - table.base;
        let mut low = 0;
        let mut high = table.count as usize;
        while low < high {
            let mid = low + (high - low) / 2;
            let entry = table.entries + mid * 12;
            let [start, end] = unsafe { (entry as *const [u32; 2]).read_unaligned() };
            if relative < u64::from(start) {
                high = mid;
            } else if relative >= u64::from(end) {
                low = mid + 1;
            } else {
                return Some((entry, table.base));
            }
        }
    }
    None
}
