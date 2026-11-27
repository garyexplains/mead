use std::{cell::Cell, sync::{Arc, LazyLock}};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const THREADING_INFO: u128 = 0x46000000000000c000000000000001ce;
const POINTER: i32 = 0x8000_4003u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;

#[repr(C)]
struct Context {
    table: &'static [usize; 7],
}

thread_local! {
    static LOGICAL_ID: Cell<Option<[u8; 16]>> = const { Cell::new(None) };
    static CONTEXT: Arc<Context> = Arc::new(Context { table: &TABLE });
}

pub unsafe extern "win64" fn CoGetCurrentLogicalThreadId(output: *mut u8) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    let id = LOGICAL_ID.with(|slot| slot.get().unwrap_or_else(|| {
        let mut id = [0; 16];
        unsafe { super::CoCreateGuid(id.as_mut_ptr()) };
        slot.set(Some(id));
        id
    }));
    unsafe { output.cast::<[u8; 16]>().write_unaligned(id) };
    0
}

pub unsafe extern "win64" fn CoGetObjectContext(iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    let mut token = 0;
    let status = unsafe { super::CoGetContextToken(&mut token) };
    if status < 0 {
        return status;
    }
    CONTEXT.with(|context| unsafe { query(Arc::as_ptr(context), iid, output) })
}

unsafe extern "win64" fn query(this: *const Context, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | THREADING_INFO) {
        return NO_INTERFACE;
    }
    unsafe {
        Arc::increment_strong_count(this);
        output.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn add_ref(this: *const Context) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let handle = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&handle) as u32
}

unsafe extern "win64" fn release(this: *const Context) -> u32 {
    let handle = unsafe { Arc::from_raw(this) };
    Arc::strong_count(&handle).saturating_sub(1) as u32
}

unsafe extern "win64" fn apartment_type(_: *const Context, output: *mut i32) -> i32 {
    unsafe { super::CoGetApartmentType(output, &mut 0) }
}

unsafe extern "win64" fn thread_type(this: *const Context, output: *mut i32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let mut apartment = 0;
    let status = unsafe { apartment_type(this, &mut apartment) };
    if status >= 0 {
        unsafe { output.write_unaligned(i32::from(matches!(apartment, 0 | 3))) };
    }
    status
}

unsafe extern "win64" fn get_logical_id(_: *const Context, output: *mut u8) -> i32 {
    unsafe { CoGetCurrentLogicalThreadId(output) }
}

unsafe extern "win64" fn set_logical_id(_: *const Context, id: *const [u8; 16]) -> i32 {
    unsafe { set_current_logical_thread_id(id) }
}

pub unsafe fn set_current_logical_thread_id(id: *const [u8; 16]) -> i32 {
    if id.is_null() {
        return POINTER;
    }
    LOGICAL_ID.with(|slot| slot.set(Some(unsafe { id.read_unaligned() })));
    0
}

static TABLE: LazyLock<[usize; 7]> = LazyLock::new(|| [
    query as *const () as usize,
    add_ref as *const () as usize,
    release as *const () as usize,
    apartment_type as *const () as usize,
    thread_type as *const () as usize,
    get_logical_id as *const () as usize,
    set_logical_id as *const () as usize,
]);

#[test]
fn threading_info_shares_logical_id_with_the_export() {
    assert_eq!(super::CoInitializeEx(std::ptr::null_mut(), 2), 0);
    unsafe {
        let mut context = 0;
        assert_eq!(CoGetObjectContext(&THREADING_INFO, &mut context), 0);
        let context = context as *const Context;
        let mut kind = -1;
        assert_eq!(thread_type(context, &mut kind), 0);
        assert_eq!(kind, 1);
        let id = [42; 16];
        assert_eq!(set_logical_id(context, &id), 0);
        let mut read = [0; 16];
        assert_eq!(CoGetCurrentLogicalThreadId(read.as_mut_ptr()), 0);
        assert_eq!(read, id);
        let mut second = 0;
        assert_eq!(CoGetObjectContext(&UNKNOWN, &mut second), 0);
        assert_eq!(second, context as usize);
        release(context);
        release(context);
    }
    super::CoUninitialize();
}
