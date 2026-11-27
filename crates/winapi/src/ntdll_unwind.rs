//! Win64 runtime-function metadata registered by guest JITs.

use std::collections::HashMap;
use std::sync::{
    LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};

struct Table {
    entries: usize,
    count: u32,
    capacity: u32,
    base: u64,
    end: u64,
}

static TABLES: LazyLock<Mutex<HashMap<usize, Table>>> = LazyLock::new(Default::default);
struct FixedTable {
    base: u64,
    range: std::ops::Range<u64>,
    count: usize,
}

static FIXED_TABLES: LazyLock<Mutex<HashMap<usize, FixedTable>>> = LazyLock::new(Default::default);

pub unsafe extern "win64" fn RtlAddFunctionTable(entries: usize, count: u32, base: u64) -> u8 {
    let count = count as usize;
    if entries == 0 || entries & 3 != 0 || count == 0 || entries.checked_add(count * 12).is_none() {
        return 0;
    }
    let mut first = u32::MAX;
    let mut last = 0;
    for index in 0..count {
        let [start, end] = unsafe { ((entries + index * 12) as *const [u32; 2]).read_unaligned() };
        if start >= end {
            return 0;
        }
        first = first.min(start);
        last = last.max(end);
    }
    let Some(end) = base.checked_add(u64::from(last)) else {
        return 0;
    };
    let mut tables = FIXED_TABLES.lock().unwrap();
    match tables.entry(entries) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(FixedTable {
                base,
                range: base + u64::from(first)..end,
                count,
            });
            1
        }
        std::collections::hash_map::Entry::Occupied(_) => 0,
    }
}

type FunctionCallback = unsafe extern "win64" fn(u64, usize) -> usize;

#[derive(Clone, Copy)]
struct CallbackTable {
    base: u64,
    end: u64,
    callback: FunctionCallback,
    context: usize,
}

static CALLBACK_TABLES: Mutex<Vec<(usize, CallbackTable)>> = Mutex::new(Vec::new());

pub extern "win64" fn RtlInstallFunctionTableCallback(
    identifier: usize,
    base: u64,
    length: u32,
    callback: Option<FunctionCallback>,
    context: usize,
    _debugger_dll: *const u16,
) -> u8 {
    let Some(callback) = callback else { return 0 };
    let Some(end) = base.checked_add(u64::from(length)) else {
        return 0;
    };
    if identifier & 3 != 3 || length == 0 {
        return 0;
    }
    let mut callbacks = CALLBACK_TABLES.lock().unwrap();
    if callbacks
        .iter()
        .any(|(registered, _)| *registered == identifier)
    {
        return 0;
    }
    callbacks.push((
        identifier,
        CallbackTable {
            base,
            end,
            callback,
            context,
        },
    ));
    1
}

pub extern "win64" fn RtlDeleteFunctionTable(entries: usize) -> u8 {
    if entries & 3 == 3 {
        let mut callbacks = CALLBACK_TABLES.lock().unwrap();
        let Some(index) = callbacks
            .iter()
            .position(|(identifier, _)| *identifier == entries)
        else {
            return 0;
        };
        callbacks.remove(index);
        return 1;
    }
    u8::from(FIXED_TABLES.lock().unwrap().remove(&entries).is_some())
}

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
    {
        let tables = FIXED_TABLES.lock().unwrap();
        for (&entries, table) in tables.iter().filter(|(_, table)| table.range.contains(&pc)) {
            let relative = pc - table.base;
            // Fixed tables may contain entries in any order.
            for index in 0..table.count {
                let entry = entries + index * 12;
                let [start, end] = unsafe { (entry as *const [u32; 2]).read_unaligned() };
                if (u64::from(start)..u64::from(end)).contains(&relative) {
                    return Some((entry, table.base));
                }
            }
        }
    }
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
    drop(tables);
    // Guest callbacks can register or delete tables. Release all registry
    // locks before entering guest code.
    let table = CALLBACK_TABLES
        .lock()
        .unwrap()
        .iter()
        .find_map(|(_, table)| (table.base..table.end).contains(&pc).then_some(*table))?;
    let entry = unsafe { (table.callback)(pc, table.context) };
    (entry != 0).then_some((entry, table.base))
}

#[test]
fn callback_runtime_function_tables_lookup_and_delete_without_holding_the_registry() {
    const BASE: u64 = 0x6000_0045_0000;
    const ID: usize = BASE as usize | 3;
    let functions = [0x10u32, 0x20, 0x40];
    let entry = functions.as_ptr() as usize;
    extern "win64" fn callback(pc: u64, context: usize) -> usize {
        if pc == BASE + 0x18 { context } else { 0 }
    }
    extern "win64" fn deleting_callback(_: u64, _: usize) -> usize {
        RtlDeleteFunctionTable(ID);
        0
    }
    let install = |id, callback: Option<FunctionCallback>| {
        RtlInstallFunctionTableCallback(id, BASE, 0x20, callback, entry, std::ptr::null())
    };
    assert_eq!(install(BASE as usize, Some(callback)), 0);
    assert_eq!(install(ID, Some(callback)), 1);
    assert_eq!(install(ID, Some(callback)), 0);
    assert_eq!(lookup(BASE + 0x18), Some((entry, BASE)));
    assert_eq!(lookup(BASE + 0x20), None);
    assert_eq!(RtlDeleteFunctionTable(ID), 1);
    assert_eq!(lookup(BASE + 0x18), None);
    assert_eq!(install(ID, Some(deleting_callback)), 1);
    assert_eq!(lookup(BASE + 0x18), None);
    assert_eq!(RtlDeleteFunctionTable(ID), 0);
}

#[test]
fn fixed_runtime_function_tables_support_unsorted_entries_and_deletion() {
    let functions = [[0x30u32, 0x40, 0x60], [0x10, 0x20, 0x50]];
    let entries = functions.as_ptr() as usize;
    let base = 0x6000_0123_0000;
    assert_eq!(unsafe { RtlAddFunctionTable(entries, 2, base) }, 1);
    let mut discovered = 0;
    let find = |offset, image: &mut u64| {
        crate::kernel32::RtlLookupFunctionEntry(base + offset, image, std::ptr::null_mut())
    };
    assert_eq!(find(0x10, &mut discovered), entries as u64 + 12);
    assert_eq!(discovered, base);
    assert_eq!(find(0x20, &mut discovered), 0);
    assert_eq!(find(0x30, &mut discovered), entries as u64);
    assert_eq!(RtlDeleteFunctionTable(entries), 1);
    assert_eq!(find(0x30, &mut discovered), 0);
    assert_eq!(RtlDeleteFunctionTable(entries), 0);
}
