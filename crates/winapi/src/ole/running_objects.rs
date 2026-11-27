use super::bind_context::GuestObject;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const ROT: u128 = 0x46000000000000c00000000000000010;
const ENUM_MONIKER: u128 = 0x46000000000000c00000000000000102;
const POINTER: i32 = 0x8000_4003u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const UNAVAILABLE: i32 = 0x8004_01e3u32 as i32;

struct Entry {
    moniker: Arc<GuestObject>,
    object: Arc<GuestObject>,
    changed: u64,
}

thread_local! {
    // Until COM proxies exist, only the registering guest thread can invoke
    // these interfaces directly.
    static ENTRIES: RefCell<BTreeMap<u32, Entry>> = const { RefCell::new(BTreeMap::new()) };
    static ACTIVE_OBJECTS: RefCell<BTreeMap<u32, (u128, Arc<GuestObject>)>> =
        const { RefCell::new(BTreeMap::new()) };
}
static COOKIE: AtomicU32 = AtomicU32::new(1);

pub(super) fn clear() {
    let entries = ENTRIES.with(|entries| std::mem::take(&mut *entries.borrow_mut()));
    let active = ACTIVE_OBJECTS.with(|entries| std::mem::take(&mut *entries.borrow_mut()));
    drop(entries);
    drop(active);
}

pub unsafe extern "win64" fn RegisterActiveObject(
    object: usize,
    class: *const u128,
    flags: u32,
    cookie: *mut u32,
) -> i32 {
    if object == 0 || class.is_null() || cookie.is_null() || flags > 1 {
        return INVALID;
    }
    unsafe { cookie.write_unaligned(0) };
    if !super::COM_STATE.with(|state| state.get().0 != 0) {
        return 0x8004_01f0u32 as i32;
    }
    if flags == 1 {
        return 0x8000_4001u32 as i32; // Weak registrations require COM weak references.
    }
    let class = unsafe { class.read_unaligned() };
    let object = match unsafe { super::query_guest_interface(object, UNKNOWN) } {
        Ok(object) => Arc::new(object),
        Err(error) => return error,
    };
    let id = COOKIE.fetch_add(1, Ordering::Relaxed);
    ACTIVE_OBJECTS.with(|entries| entries.borrow_mut().insert(id, (class, object)));
    unsafe { cookie.write_unaligned(id) };
    0
}

pub extern "win64" fn RevokeActiveObject(cookie: u32, reserved: usize) -> i32 {
    if reserved != 0 {
        return INVALID;
    }
    let removed = ACTIVE_OBJECTS.with(|entries| entries.borrow_mut().remove(&cookie));
    if removed.is_some() { 0 } else { UNAVAILABLE }
}

pub unsafe extern "win64" fn GetActiveObject(
    class: *const u128,
    reserved: usize,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if class.is_null() || reserved != 0 {
        return INVALID;
    }
    if !super::COM_STATE.with(|state| state.get().0 != 0) {
        return 0x8004_01f0u32 as i32;
    }
    let class = unsafe { class.read_unaligned() };
    let active = ACTIVE_OBJECTS.with(|entries| {
        entries.borrow().values().find(|(registered, _)| *registered == class)
            .map(|(_, object)| Arc::clone(object))
    });
    let Some(active) = active else { return UNAVAILABLE };
    unsafe {
        active.call(1, 0);
        output.write_unaligned(active.0);
    }
    0
}

#[repr(C)]
struct TableObject {
    table: &'static Table<10>,
}

static RUNNING_OBJECT_TABLE: TableObject = TableObject { table: &ROT_TABLE };

pub unsafe extern "win64" fn GetRunningObjectTable(reserved: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if reserved != 0 {
        return 0x8000_ffffu32 as i32; // E_UNEXPECTED
    }
    if !super::COM_STATE.with(|state| state.get().0 != 0) {
        return 0x8004_01f0u32 as i32; // CO_E_NOTINITIALIZED
    }
    unsafe { out.write_unaligned(&RUNNING_OBJECT_TABLE as *const _ as usize) };
    0
}

unsafe fn query_interface(iid: *const u128, out: *mut usize, interface: u128) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    let iid = unsafe { iid.read_unaligned() };
    if iid == UNKNOWN || iid == interface {
        0
    } else {
        0x8000_4002u32 as i32
    }
}

unsafe extern "win64" fn query(this: usize, iid: *const u128, out: *mut usize) -> i32 {
    let status = unsafe { query_interface(iid, out, ROT) };
    if status == 0 {
        unsafe { out.write_unaligned(this) };
    }
    status
}

// The singleton is valid for the lifetime of the process.
extern "win64" fn add_ref(_: usize) -> u32 {
    2
}
extern "win64" fn release(_: usize) -> u32 {
    1
}

fn find(moniker: usize) -> Option<u32> {
    let snapshot: Vec<_> = ENTRIES.with(|entries| {
        entries
            .borrow()
            .iter()
            .map(|(&cookie, entry)| (cookie, entry.moniker.clone()))
            .collect()
    });
    snapshot.into_iter().find_map(|(cookie, registered)| {
        let equal = registered.0 == moniker || unsafe { registered.call(13, moniker) as i32 == 0 };
        (equal && ENTRIES.with(|entries| entries.borrow().contains_key(&cookie))).then_some(cookie)
    })
}

unsafe extern "win64" fn register(
    _: usize,
    flags: u32,
    object: usize,
    moniker: usize,
    out: *mut u32,
) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if object == 0 || moniker == 0 || flags & !3 != 0 {
        return INVALID;
    }
    if flags != 1 {
        return 0x8000_4001u32 as i32; // Weak and unrestricted registrations require COM marshaling.
    }
    let duplicate = find(moniker).is_some();
    let mut changed = 0;
    unsafe { crate::host::GetSystemTimeAsFileTime(&mut changed) };
    let entry = Entry {
        object: Arc::new(unsafe { GuestObject::retain(object) }),
        moniker: Arc::new(unsafe { GuestObject::retain(moniker) }),
        changed,
    };
    let cookie = ENTRIES.with(|entries| {
        let mut entries = entries.borrow_mut();
        let cookie = loop {
            let candidate = COOKIE.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 && !entries.contains_key(&candidate) {
                break candidate;
            }
        };
        entries.insert(cookie, entry);
        cookie
    });
    unsafe { out.write_unaligned(cookie) };
    if duplicate { 0x0004_01e7 } else { 0 } // MK_S_MONIKERALREADYREGISTERED
}

extern "win64" fn revoke(_: usize, cookie: u32) -> i32 {
    let entry = ENTRIES.with(|entries| entries.borrow_mut().remove(&cookie));
    if entry.is_some() { 0 } else { INVALID }
}

extern "win64" fn is_running(_: usize, moniker: usize) -> i32 {
    if moniker == 0 {
        INVALID
    } else {
        i32::from(find(moniker).is_none())
    }
}

unsafe extern "win64" fn get_object(_: usize, moniker: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if moniker == 0 {
        return INVALID;
    }
    let object = find(moniker).and_then(|cookie| {
        ENTRIES.with(|entries| {
            entries
                .borrow()
                .get(&cookie)
                .map(|entry| entry.object.clone())
        })
    });
    let Some(object) = object else {
        return UNAVAILABLE;
    };
    unsafe {
        object.call(1, 0);
        out.write_unaligned(object.0);
    }
    0
}

unsafe extern "win64" fn note_change(_: usize, cookie: u32, time: *const u64) -> i32 {
    if time.is_null() {
        return POINTER;
    }
    ENTRIES.with(|entries| {
        let mut entries = entries.borrow_mut();
        let Some(entry) = entries.get_mut(&cookie) else {
            return INVALID;
        };
        entry.changed = unsafe { time.read_unaligned() };
        0
    })
}

unsafe extern "win64" fn last_change(_: usize, moniker: usize, out: *mut u64) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    if moniker == 0 {
        return INVALID;
    }
    let changed = find(moniker).and_then(|cookie| {
        ENTRIES.with(|entries| entries.borrow().get(&cookie).map(|entry| entry.changed))
    });
    let Some(changed) = changed else {
        return UNAVAILABLE;
    };
    unsafe { out.write_unaligned(changed) };
    0
}

#[repr(C)]
struct Enumerator {
    table: &'static Table<7>,
    references: AtomicU32,
    monikers: Arc<[Arc<GuestObject>]>,
    cursor: Mutex<usize>,
}

impl Enumerator {
    fn create(monikers: Arc<[Arc<GuestObject>]>, cursor: usize) -> usize {
        Box::into_raw(Box::new(Self {
            table: &ENUM_TABLE,
            references: AtomicU32::new(1),
            monikers,
            cursor: Mutex::new(cursor),
        })) as usize
    }

    fn advance(&self, count: u32) -> std::ops::Range<usize> {
        let mut cursor = self.cursor.lock().unwrap();
        let start = *cursor;
        *cursor = start
            .saturating_add(count as usize)
            .min(self.monikers.len());
        start..*cursor
    }
}

unsafe extern "win64" fn enum_running(_: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let monikers = ENTRIES.with(|entries| {
        entries
            .borrow()
            .values()
            .map(|entry| entry.moniker.clone())
            .collect()
    });
    unsafe { out.write_unaligned(Enumerator::create(monikers, 0)) };
    0
}

unsafe extern "win64" fn enum_query(this: &Enumerator, iid: *const u128, out: *mut usize) -> i32 {
    let status = unsafe { query_interface(iid, out, ENUM_MONIKER) };
    if status == 0 {
        enum_add_ref(this);
        unsafe { out.write_unaligned(this as *const _ as usize) };
    }
    status
}

extern "win64" fn enum_add_ref(this: &Enumerator) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn enum_release(this: *mut Enumerator) -> u32 {
    let count = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    count
}

unsafe extern "win64" fn next(
    this: &Enumerator,
    count: u32,
    out: *mut usize,
    fetched: *mut u32,
) -> i32 {
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(0) };
    }
    if out.is_null() || (count > 1 && fetched.is_null()) {
        return POINTER;
    }
    let range = this.advance(count);
    let actual = range.len() as u32;
    for (index, moniker) in this.monikers[range].iter().enumerate() {
        unsafe {
            moniker.call(1, 0);
            out.add(index).write_unaligned(moniker.0);
        }
    }
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(actual) };
    }
    i32::from(actual != count)
}

extern "win64" fn skip(this: &Enumerator, count: u32) -> i32 {
    i32::from(this.advance(count).len() != count as usize)
}

extern "win64" fn reset(this: &Enumerator) -> i32 {
    *this.cursor.lock().unwrap() = 0;
    0
}

unsafe extern "win64" fn clone_enum(this: &Enumerator, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let cursor = *this.cursor.lock().unwrap();
    unsafe { out.write_unaligned(Enumerator::create(this.monikers.clone(), cursor)) };
    0
}

#[repr(transparent)]
struct Table<const N: usize>([*const (); N]);
unsafe impl<const N: usize> Sync for Table<N> {}
static ROT_TABLE: Table<10> = Table([
    query as _,
    add_ref as _,
    release as _,
    register as _,
    revoke as _,
    is_running as _,
    get_object as _,
    note_change as _,
    last_change as _,
    enum_running as _,
]);
static ENUM_TABLE: Table<7> = Table([
    enum_query as _,
    enum_add_ref as _,
    enum_release as _,
    next as _,
    skip as _,
    reset as _,
    clone_enum as _,
]);

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct Mock {
        table: &'static Table<14>,
        references: AtomicU32,
        key: u32,
    }

    extern "win64" fn retain(this: &Mock) -> u32 {
        this.references.fetch_add(1, Ordering::Relaxed) + 1
    }

    extern "win64" fn drop_ref(this: &Mock) -> u32 {
        this.references.fetch_sub(1, Ordering::Relaxed) - 1
    }

    unsafe extern "win64" fn query_mock(this: &Mock, iid: *const u128, output: *mut usize) -> i32 {
        if unsafe { iid.read_unaligned() } != UNKNOWN {
            return 0x8000_4002u32 as i32;
        }
        retain(this);
        unsafe { output.write_unaligned(this as *const Mock as usize) };
        0
    }

    extern "win64" fn equal(this: &Mock, other: &Mock) -> i32 {
        i32::from(this.key != other.key)
    }

    static MOCK_TABLE: Table<14> = {
        let mut slots = [std::ptr::null(); 14];
        slots[0] = query_mock as _;
        slots[1] = retain as _;
        slots[2] = drop_ref as _;
        slots[13] = equal as _;
        Table(slots)
    };

    #[test]
    fn active_object_lookup_retains_and_revokes_the_registration() {
        assert_eq!(super::super::CoInitializeEx(std::ptr::null_mut(), 2), 0);
        let object = Mock {
            table: &MOCK_TABLE,
            references: AtomicU32::new(1),
            key: 0,
        };
        let pointer = &object as *const Mock as usize;
        let mut cookie = 0;
        let mut output = 0;
        assert_eq!(unsafe { RegisterActiveObject(pointer, &42, 0, &mut cookie) }, 0);
        assert_eq!(unsafe { GetActiveObject(&42, 0, &mut output) }, 0);
        assert_eq!(output, pointer);
        assert_eq!(drop_ref(&object), 2);
        assert_eq!(RevokeActiveObject(cookie, 0), 0);
        assert_eq!(unsafe { GetActiveObject(&42, 0, &mut output) }, UNAVAILABLE);
        assert_eq!(object.references.load(Ordering::Relaxed), 1);
        super::super::CoUninitialize();
    }

    #[test]
    fn running_object_table_retains_objects_and_enumerates_monikers() {
        let object = Mock {
            table: &MOCK_TABLE,
            references: AtomicU32::new(1),
            key: 0,
        };
        let name = Mock {
            table: &MOCK_TABLE,
            references: AtomicU32::new(1),
            key: 5,
        };
        let equal_name = Mock {
            table: &MOCK_TABLE,
            references: AtomicU32::new(1),
            key: 5,
        };
        let object_ptr = &object as *const _ as usize;
        let name_ptr = &name as *const _ as usize;
        let search = &equal_name as *const _ as usize;

        let mut table = 0;
        let mut cookie = 0;
        let mut got = 0;
        let mut time = 0;
        let mut enumerator = 0;
        let mut clone = 0;
        unsafe {
            assert_eq!(GetRunningObjectTable(0, &mut table), 0x8004_01f0u32 as i32);
            assert_eq!(super::super::CoInitializeEx(std::ptr::null_mut(), 2), 0);
            assert_eq!(GetRunningObjectTable(0, &mut table), 0);
            let slots = (*(table as *const TableObject)).table;
            let register: unsafe extern "win64" fn(usize, u32, usize, usize, *mut u32) -> i32 =
                std::mem::transmute(slots.0[3]);
            assert_eq!(register(table, 1, object_ptr, name_ptr, &mut cookie), 0);
            assert_ne!(cookie, 0);
            assert_eq!(object.references.load(Ordering::Relaxed), 2);
            assert_eq!(is_running(table, search), 0);
            assert_eq!(get_object(table, search, &mut got), 0);
            assert_eq!(got, object_ptr);
            assert_eq!(drop_ref(&object), 2);
            assert_eq!(note_change(table, cookie, &123), 0);
            assert_eq!(last_change(table, search, &mut time), 0);
            assert_eq!(time, 123);
            assert_eq!(enum_running(table, &mut enumerator), 0);
            let cursor = &*(enumerator as *const Enumerator);
            assert_eq!(clone_enum(cursor, &mut clone), 0);
            assert_eq!(revoke(table, cookie), 0);
            assert_eq!(is_running(table, search), 1);
            assert_eq!(object.references.load(Ordering::Relaxed), 1);
            assert_eq!(next(cursor, 1, &mut got, std::ptr::null_mut()), 0);
            assert_eq!(got, name_ptr);
            assert_eq!(drop_ref(&name), 2);
            assert_eq!(next(cursor, 1, &mut got, std::ptr::null_mut()), 1);
            assert_eq!(skip(&*(clone as *const Enumerator), 1), 0);
            assert_eq!(enum_release(clone as *mut Enumerator), 0);
            assert_eq!(enum_release(enumerator as *mut Enumerator), 0);
            assert_eq!(name.references.load(Ordering::Relaxed), 1);
        }
        super::super::CoUninitialize();
    }
}
