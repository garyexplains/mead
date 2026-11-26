use std::{
    collections::HashMap,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const BIND_CONTEXT: u128 = 0x46000000000000c0000000000000000e;
const POINTER: i32 = 0x8000_4003u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const FAIL: i32 = 0x8000_4005u32 as i32;
const NOT_BOUND: i32 = 0x8004_01e9u32 as i32;

pub(super) struct GuestObject(pub(super) usize);

impl GuestObject {
    pub(super) unsafe fn retain(object: usize) -> Self {
        unsafe { Self::reference(object, 1) };
        Self(object)
    }

    pub(super) unsafe fn reference(object: usize, slot: usize) {
        unsafe { Self::invoke(object, slot, 0) };
    }

    pub(super) unsafe fn call(&self, slot: usize, argument: usize) -> usize {
        unsafe { Self::invoke(self.0, slot, argument) }
    }

    unsafe fn invoke(object: usize, slot: usize, argument: usize) -> usize {
        let table = unsafe { (object as *const *const usize).read() };
        let method = unsafe { table.add(slot).read() };
        unsafe { crate::user32::call_guest_win64(method, object, argument, 0, 0) }
    }
}

impl Drop for GuestObject {
    fn drop(&mut self) {
        unsafe { Self::reference(self.0, 2) };
    }
}

#[repr(C)]
struct Context {
    table: usize,
    references: AtomicU32,
    options: Mutex<[u32; 12]>,
    bound: Mutex<Vec<GuestObject>>,
    parameters: Mutex<HashMap<Option<String>, Arc<GuestObject>>>,
}

pub unsafe extern "win64" fn CreateBindCtx(reserved: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if reserved != 0 {
        return INVALID;
    }
    let mut options = [0; 12]; // BIND_OPTS3, including x64 pointer alignment.
    options[0] = 48;
    options[2] = 2; // STGM_READWRITE
    options[5] = 0x15; // CLSCTX_SERVER
    options[6] = crate::kernel32::GetThreadLocale();
    let context = Box::new(Context {
        table: TABLE.0.as_ptr() as usize,
        references: AtomicU32::new(1),
        options: Mutex::new(options),
        bound: Mutex::default(),
        parameters: Mutex::default(),
    });
    unsafe { out.write_unaligned(Box::into_raw(context) as usize) };
    0
}

unsafe extern "win64" fn query(this: &Context, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | BIND_CONTEXT) {
        return NO_INTERFACE;
    }
    add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn add_ref(this: &Context) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Context) -> u32 {
    let references = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if references == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    references
}

unsafe extern "win64" fn register_bound(this: &Context, object: usize) -> i32 {
    if object != 0 {
        let object = unsafe { GuestObject::retain(object) };
        this.bound.lock().unwrap().push(object);
    }
    0
}

extern "win64" fn revoke_bound(this: &Context, object: usize) -> i32 {
    if object == 0 {
        return INVALID;
    }
    let removed = {
        let mut bound = this.bound.lock().unwrap();
        let Some(index) = bound.iter().position(|entry| entry.0 == object) else {
            return NOT_BOUND;
        };
        bound.remove(index)
    };
    drop(removed);
    0
}

extern "win64" fn release_bound(this: &Context) -> i32 {
    let objects = std::mem::take(&mut *this.bound.lock().unwrap());
    drop(objects);
    0
}

unsafe extern "win64" fn set_options(this: &Context, input: *const u32) -> i32 {
    if input.is_null() {
        return POINTER;
    }
    let size = unsafe { input.read_unaligned() } as usize;
    if !(16..=48).contains(&size) {
        return INVALID;
    }
    let mut options = this.options.lock().unwrap();
    unsafe { ptr::copy_nonoverlapping(input.cast::<u8>(), options.as_mut_ptr().cast(), size) };
    0
}

unsafe extern "win64" fn get_options(this: &Context, out: *mut u32) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let size = unsafe { out.read_unaligned() }.min(48);
    if size < 16 {
        return INVALID;
    }
    let options = this.options.lock().unwrap();
    unsafe {
        ptr::copy_nonoverlapping(options.as_ptr().cast::<u8>(), out.cast(), size as usize);
        out.write_unaligned(size);
    }
    0
}

unsafe extern "win64" fn running_object_table(_: &Context, out: *mut usize) -> i32 {
    unsafe { super::GetRunningObjectTable(0, out) }
}

unsafe extern "win64" fn enum_object_param(_: &Context, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    // The system bind context documents E_NOTIMPL for EnumObjectParam.
    NOT_IMPLEMENTED
}

unsafe extern "win64" fn register_param(this: &Context, name: *const u16, object: usize) -> i32 {
    if object == 0 {
        return INVALID;
    }
    let name = unsafe { mead_rt::wide_to_string(name) };
    let object = Arc::new(unsafe { GuestObject::retain(object) });
    let previous = this.parameters.lock().unwrap().insert(name, object);
    drop(previous);
    0
}

unsafe extern "win64" fn get_param(this: &Context, name: *const u16, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let name = unsafe { mead_rt::wide_to_string(name) };
    let object = this.parameters.lock().unwrap().get(&name).cloned();
    let Some(object) = object else {
        return FAIL;
    };
    unsafe {
        GuestObject::reference(object.0, 1);
        out.write_unaligned(object.0);
    }
    0
}

unsafe extern "win64" fn revoke_param(this: &Context, name: *const u16) -> i32 {
    let name = unsafe { mead_rt::wide_to_string(name) };
    let previous = this.parameters.lock().unwrap().remove(&name);
    if previous.is_some() { 0 } else { FAIL }
}

struct Table([*const (); 13]);
unsafe impl Sync for Table {}
static TABLE: Table = Table([
    query as *const (),
    add_ref as *const (),
    release as *const (),
    register_bound as *const (),
    revoke_bound as *const (),
    release_bound as *const (),
    set_options as *const (),
    get_options as *const (),
    running_object_table as *const (),
    register_param as *const (),
    get_param as *const (),
    enum_object_param as *const (),
    revoke_param as *const (),
]);
