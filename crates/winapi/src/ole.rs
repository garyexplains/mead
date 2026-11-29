//! COM initialization, GUID helpers, and supported object factories.

use mead_rt as rt;
#[cfg(target_os = "linux")]
pub mod site;
#[cfg(target_os = "linux")]
pub(crate) mod libraries;
#[cfg(target_os = "linux")]
pub(crate) mod compound;
#[cfg(target_os = "linux")]
pub(crate) mod embedded_file;
#[cfg(target_os = "linux")]
pub(crate) mod property_frame;
#[cfg(target_os = "linux")]
pub(crate) mod type_library;
#[cfg(target_os = "linux")]
pub(crate) mod menu;
pub mod strret;
#[cfg(target_os = "linux")]
pub mod automation_date;
pub(crate) mod automation;
pub use automation::{coerce_variant_to_scalar, dispatch_parameter_index, indirect_automation_variant, scalar_variant_text};
#[cfg(target_os = "linux")]
pub use automation::{VarCyMulI4, VarCyMulI8, VarCyFix, VarCyInt, VarCyRound, VarCyCmp, VarCyCmpR8};
pub use automation::{VarCyAdd, VarCyMul, VarCySub, VarCyAbs, VarCyNeg};
pub use automation::{VarI2FromCy, VarR4FromCy, VarCyFromI2, VarCyFromR4};
pub use automation::{
    VarCyFromUI1,
    VarUI1FromCy,
    VarCyFromI1,
    VarI1FromCy,
    VarCyFromUI2,
    VarUI2FromCy,
    VarCyFromUI4,
    VarUI4FromCy,
    VarCyFromI8,
    VarI8FromCy,
    VarCyFromUI8,
    VarUI8FromCy,
};
pub use automation::{
    VarDateFromUI1,
    VarDateFromI2,
    VarDateFromI4,
    VarDateFromR4,
    VarDateFromI1,
    VarDateFromUI2,
    VarDateFromUI4,
    VarDateFromI8,
    VarDateFromUI8,
};
pub use automation::{
    VarI2FromDate,
    VarI4FromDate,
    VarR4FromDate,
    VarUI1FromDate,
    VarI1FromDate,
    VarUI2FromDate,
    VarUI4FromDate,
    VarI8FromDate,
    VarUI8FromDate,
};
pub use automation::{VarDateFromBool, VarDateFromR8, VarR8FromDate};
pub use automation::{currency_text, VarBoolFromCy, VarCyFromBool};
pub use automation::{VarI4FromCy, VarR8FromCy, VarCyFromI4, VarCyFromR8, VarCyFromStr};
pub use automation::{VarBoolFromI4, VarBoolFromR8, VarBstrCmp, VarI4FromBool, VarI4FromR8, VarR8FromBool, VarR8FromI4};
#[cfg(target_os = "linux")]
pub(crate) mod automation_array;
#[cfg(target_os = "linux")]
pub(crate) mod file_dialog;
#[cfg(target_os = "linux")]
pub(crate) mod drop_data;
#[cfg(target_os = "linux")]
pub use drop_data::{ReleaseStgMedium, shell_id_list_format, shell_id_list_paths, shell_id_list_pidl, shell_selection_formats};
#[cfg(target_os = "linux")]
pub(crate) mod file_stream;
#[cfg(target_os = "linux")]
pub use file_stream::{CoGetInterfaceAndReleaseStream, CoMarshalInterThreadInterfaceInStream};
#[cfg(target_os = "linux")]
pub use file_stream::{MemoryStream as RegistryStreamMemory, open_registry_stream_memory, open_shell_stream_file, shell_stream_copy_result};
#[cfg(target_os = "linux")]
pub(crate) mod property_store;
#[cfg(target_os = "linux")]
pub use property_store::{
    open_array as filesystem_array_property_store,
    dll_get_class_object as propsys_class_object, dll_can_unload_now as propsys_can_unload_now,
    canonical_property_name, PSGetNameFromPropertyKey, PSGetPropertyKeyFromName,
    PSPropertyKeyFromString, PSStringFromPropertyKey, PropVariantCopy, PSCreateMemoryPropertyStore,
    PSRefreshPropertySchema, PSRegisterPropertySchema, PSUnregisterPropertySchema,
    property_display_into, property_display_text, PSEnumeratePropertyDescriptions, PSGetPropertySystem, PSFormatForDisplay, PSFormatForDisplayAlloc, PSCoerceToCanonicalValue, PSGetPropertyDescription, PSGetPropertyDescriptionByName, PSGetPropertyDescriptionListFromString,
};

#[cfg(target_os = "linux")]
pub use file_dialog::{filesystem_array_attributes, filesystem_property_descriptions};

#[cfg(target_os = "linux")]
pub(crate) fn resolve_propsys_export(dll: &str, name: &str) -> Option<usize> {
    if !dll.eq_ignore_ascii_case("propsys.dll") && !dll.eq_ignore_ascii_case("propsys") {
        return None;
    }
    match name {
        "DllGetClassObject" => Some(property_store::dll_get_class_object as *const () as usize),
        "DllCanUnloadNow" => Some(property_store::dll_can_unload_now as *const () as usize),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
mod bind_context;
#[cfg(target_os = "linux")]
pub use bind_context::CreateBindCtx;
#[cfg(target_os = "linux")]
mod running_objects;
#[cfg(target_os = "linux")]
pub(crate) mod font;
#[cfg(target_os = "linux")]
pub use running_objects::{GetActiveObject, GetRunningObjectTable, RegisterActiveObject, RevokeActiveObject};

mod error_info;
pub use error_info::{
    GetErrorInfo, GetRestrictedErrorInfo, SetErrorInfo, SetRestrictedErrorInfo,
    RoCaptureErrorContext, RoClearError, RoFailFastWithErrorContext, RoGetErrorReportingFlags, RoGetMatchingRestrictedErrorInfo,
    RoOriginateError, RoOriginateErrorW, RoReportUnhandledError, RoSetErrorReportingFlags, RoTransformError, RoTransformErrorW, clear_thread_error_info, originate_error_message, terminate_winrt_error,
};

mod wait;
pub use wait::CoWaitForMultipleHandles;

#[derive(Default)]
struct Apartments {
    main_sta: u32,
    mta_threads: usize,
    mta_cookies: std::collections::BTreeSet<u32>,
    next_mta_cookie: u32,
    mta_token: u32,
    shutdown: std::collections::BTreeMap<usize, (u32, ApartmentShutdownCallback)>,
    next_shutdown_cookie: usize,
}

static APARTMENTS: std::sync::Mutex<Apartments> =
    std::sync::Mutex::new(Apartments {
        main_sta: 0,
        mta_threads: 0,
        mta_cookies: std::collections::BTreeSet::new(),
        next_mta_cookie: 1,
        mta_token: 0,
        shutdown: std::collections::BTreeMap::new(),
        next_shutdown_cookie: 1,
    });

impl Apartments {
    fn mta_active(&self) -> bool {
        self.mta_threads != 0 || !self.mta_cookies.is_empty()
    }

    fn take_inactive_mta_token(&mut self) -> u32 {
        if self.mta_active() {
            0
        } else {
            std::mem::take(&mut self.mta_token)
        }
    }

    fn take_shutdown_callbacks(&mut self, token: u32) -> Vec<ApartmentShutdownCallback> {
        if token == 0 {
            return Vec::new();
        }
        self.shutdown
            .extract_if(.., |_, (apartment, _)| *apartment == token)
            .map(|(_, (_, callback))| callback)
            .collect()
    }
}

struct ApartmentShutdownCallback(usize);

impl ApartmentShutdownCallback {
    unsafe fn add_ref(pointer: usize) -> Self {
        let table = unsafe { *(pointer as *const *const usize) };
        let add_ref: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(*table.add(1)) };
        unsafe { add_ref(pointer) };
        Self(pointer)
    }

    fn notify(&self, token: u32) {
        unsafe {
            let table = *(self.0 as *const *const usize);
            let callback: unsafe extern "win64" fn(usize, u64) =
                std::mem::transmute(*table.add(3));
            callback(self.0, u64::from(token));
        }
    }
}

impl Drop for ApartmentShutdownCallback {
    fn drop(&mut self) {
        unsafe {
            let table = *(self.0 as *const *const usize);
            let release: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(*table.add(2));
            release(self.0);
        }
    }
}

fn notify_apartment_shutdown(
    mut apartments: std::sync::MutexGuard<'_, Apartments>,
    token: u32,
) {
    let callbacks = apartments.take_shutdown_callbacks(token);
    drop(apartments);
    for callback in callbacks.into_iter().rev() {
        callback.notify(token);
    }
}

struct ApartmentRegistration {
    id: u32,
    sta: bool,
    token: u32,
}

impl Drop for ApartmentRegistration {
    fn drop(&mut self) {
        let mut apartments = APARTMENTS.lock().unwrap();
        let token = if self.sta {
            if apartments.main_sta == self.id {
                apartments.main_sta = 0;
            }
            self.token
        } else {
            apartments.mta_threads -= 1;
            apartments.take_inactive_mta_token()
        };
        notify_apartment_shutdown(apartments, token);
    }
}

fn allocate_com_thread_id() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT_ID: AtomicU32 = AtomicU32::new(0x4000_0000);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

thread_local! {
    static COM_THREAD_ID: u32 = allocate_com_thread_id();
    static APARTMENT: std::cell::RefCell<Option<ApartmentRegistration>> = const { std::cell::RefCell::new(None) };
    static COM_STATE: std::cell::Cell<(u32, bool)> = const { std::cell::Cell::new((0, false)) };
}

static SERVER_PROCESS_REFERENCES: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

pub extern "win64" fn CoAddRefServerProcess() -> u32 {
    use std::sync::atomic::Ordering;
    SERVER_PROCESS_REFERENCES
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_add(1))
        .map_or(u32::MAX, |old| old + 1)
}

pub extern "win64" fn CoReleaseServerProcess() -> u32 {
    use std::sync::atomic::Ordering;
    SERVER_PROCESS_REFERENCES
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_sub(1))
        .map_or(0, |old| old - 1)
}

pub extern "win64" fn CoGetCurrentProcess() -> u32 {
    COM_THREAD_ID.with(|id| *id)
}

pub unsafe fn increment_mta_usage(output: *mut u8, x86: bool) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let mut apartments = APARTMENTS.lock().unwrap();
    let cookie = apartments.next_mta_cookie;
    let Some(next) = cookie.checked_add(1) else {
        return 0x8007_000eu32 as i32; // E_OUTOFMEMORY
    };
    apartments.next_mta_cookie = next;
    apartments.mta_cookies.insert(cookie);
    unsafe {
        if x86 {
            output.cast::<u32>().write_unaligned(cookie);
        } else {
            output.cast::<usize>().write_unaligned(cookie as usize);
        }
    }
    0
}

pub unsafe extern "win64" fn CoIncrementMTAUsage(output: *mut u8) -> i32 {
    unsafe { increment_mta_usage(output, false) }
}

pub extern "win64" fn CoDecrementMTAUsage(cookie: usize) -> i32 {
    let mut apartments = APARTMENTS.lock().unwrap();
    if u32::try_from(cookie).is_ok_and(|cookie| apartments.mta_cookies.remove(&cookie)) {
        let token = apartments.take_inactive_mta_token();
        notify_apartment_shutdown(apartments, token);
        0
    } else {
        0x8007_0057u32 as i32 // E_INVALIDARG
    }
}

fn allocate_context_token() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub unsafe fn get_context_token(output: *mut u8, x86: bool) -> i32 {
    if output.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    let sta_token = APARTMENT.try_with(|registration| {
        registration.borrow().as_ref().filter(|registration| registration.sta)
            .map(|registration| registration.token)
    }).ok().flatten();
    let token = if let Some(token) = sta_token {
        token
    } else {
        let mut apartments = APARTMENTS.lock().unwrap();
        if !apartments.mta_active() {
            return 0x8004_01f0u32 as i32; // CO_E_NOTINITIALIZED
        }
        if apartments.mta_token == 0 {
            apartments.mta_token = allocate_context_token();
        }
        apartments.mta_token
    };
    unsafe {
        if x86 {
            output.cast::<u32>().write_unaligned(token);
        } else {
            output.cast::<usize>().write_unaligned(token as usize);
        }
    }
    0
}

pub unsafe extern "win64" fn CoGetContextToken(output: *mut usize) -> i32 {
    unsafe { get_context_token(output.cast(), false) }
}

pub unsafe extern "win64" fn CoGetApartmentType(apartment: *mut i32, qualifier: *mut i32) -> i32 {
    if apartment.is_null() || qualifier.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let (count, sta) = COM_STATE.with(std::cell::Cell::get);
    let active = APARTMENTS.lock().unwrap();
    let (kind, qualifier_value, status) = if count == 0 {
        if !active.mta_active() {
            (-1, 0, 0x8004_01f0u32 as i32) // CO_E_NOTINITIALIZED
        } else {
            (1, 1, 0) // APTTYPE_MTA, APTTYPEQUALIFIER_IMPLICIT_MTA
        }
    } else if sta {
        (if active.main_sta == CoGetCurrentProcess() { 3 } else { 0 }, 0, 0)
    } else {
        (1, 0, 0)
    };
    unsafe {
        apartment.write_unaligned(kind);
        qualifier.write_unaligned(qualifier_value);
    }
    status
}

mod threading_info;
pub use threading_info::{CoGetCurrentLogicalThreadId, CoGetObjectContext, set_current_logical_thread_id};

pub extern "win64" fn CoInitialize(reserved: *mut u8) -> i32 {
    CoInitializeEx(reserved, 2)
}

pub extern "win64" fn CoInitializeEx(reserved: *mut u8, co_init: u32) -> i32 {
    if !reserved.is_null() || co_init & !0x0e != 0 {
        return 0x8007_0057u32 as i32;
    }
    let sta = co_init & 2 != 0;
    COM_STATE.with(|state| {
        let (count, previous_sta) = state.get();
        if count != 0 && previous_sta != sta {
            return 0x8001_0106u32 as i32; // RPC_E_CHANGED_MODE
        }
        if count == 0 {
            let id = CoGetCurrentProcess();
            let mut apartments = APARTMENTS.lock().unwrap();
            if sta {
                if apartments.main_sta == 0 {
                    apartments.main_sta = id;
                }
            } else {
                apartments.mta_threads += 1;
            }
            let token = if sta { allocate_context_token() } else { 0 };
            APARTMENT.with(|registration| {
                *registration.borrow_mut() = Some(ApartmentRegistration { id, sta, token });
            });
        }
        state.set((count.saturating_add(1), sta));
        i32::from(count != 0)
    })
}

pub extern "win64" fn CoUninitialize() {
    COM_STATE.with(|state| {
        let (count, sta) = state.get();
        state.set((count.saturating_sub(1), sta));
        if count == 1 {
            APARTMENT.with(|registration| registration.borrow_mut().take());
        }
        #[cfg(target_os = "linux")]
        if count == 1 {
            release_ole_clipboard_owner();
            running_objects::clear();
        }
    });
}

/// Establish the process-wide defaults for Mead's in-process COM runtime.
pub extern "win64" fn CoInitializeSecurity(
    descriptor: *const u8,
    service_count: i32,
    services: *mut u8,
    reserved1: *const u8,
    authentication_level: u32,
    impersonation_level: u32,
    authentication_list: *const u8,
    capabilities: u32,
    reserved3: *const u8,
) -> i32 {
    use std::sync::OnceLock;

    const INVALID: i32 = 0x8007_0057u32 as i32;
    const TOO_LATE: i32 = 0x8001_0119u32 as i32;
    const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
    static SECURITY_DEFAULTS: OnceLock<(u32, u32)> = OnceLock::new();

    if SECURITY_DEFAULTS.get().is_some() {
        return TOO_LATE;
    }
    if !reserved1.is_null() || !reserved3.is_null() || service_count < -1
        || (service_count > 0 && services.is_null())
        || authentication_level > 6 || impersonation_level > 4
        || capabilities & 0xc == 0xc
    {
        return INVALID;
    }
    // Authentication providers, access policies and DCOM capabilities require
    // a marshaling security layer. Keep those requests explicit failures.
    if !descriptor.is_null() || service_count > 0 || !authentication_list.is_null()
        || capabilities != 0
    {
        return NOT_IMPLEMENTED;
    }
    match SECURITY_DEFAULTS.set((authentication_level, impersonation_level)) {
        Ok(()) => 0,
        Err(_) => TOO_LATE,
    }
}

#[cfg(test)]
#[test]
fn com_security_initializes_once_after_validating_arguments() {
    use std::ptr::{null, null_mut};

    let call = |reserved, capabilities| {
        CoInitializeSecurity(null(), -1, null_mut(), reserved, 0, 3, null(), capabilities, null())
    };
    assert_eq!(call(std::ptr::dangling(), 0), 0x8007_0057u32 as i32);
    assert_eq!(call(null(), 8), 0x8000_4001u32 as i32);
    assert_eq!(call(null(), 0), 0);
    assert_eq!(std::thread::spawn(move || call(null(), 0)).join().unwrap(), 0x8001_0119u32 as i32);
}

const VDS_UNKNOWN_IID: u128 = 0x46000000000000c00000000000000000;
const VDS_LOADER_IID: u128 = 0x2927ee71b6e971ab4a9790d4e0393303;
const VDS_SERVICE_IID: u128 = 0x1e77cc3328e2f9a640d89ba90818a8ef;

#[repr(C)]
struct VdsObject {
    vtable: usize,
    iid: u128,
    refs: std::sync::atomic::AtomicU32,
    subscriptions: std::sync::Mutex<VdsSubscriptions>,
}

#[derive(Default)]
struct VdsSubscriptions {
    next_cookie: u32,
    sinks: std::collections::HashMap<u32, VdsSink>,
}

struct VdsSink(usize);

impl VdsSink {
    unsafe fn reference(&self, slot: usize) {
        let table = unsafe { (self.0 as *const *const usize).read() };
        let callback = unsafe { table.add(slot).read() };
        unsafe { crate::user32::call_guest_win64(callback, self.0, 0, 0, 0) };
    }
}

impl Drop for VdsSink {
    fn drop(&mut self) {
        unsafe { self.reference(2) };
    }
}

impl VdsObject {
    fn allocate(vtable: usize, iid: u128) -> usize {
        Box::into_raw(Box::new(Self {
            vtable,
            iid,
            refs: std::sync::atomic::AtomicU32::new(1),
            subscriptions: std::sync::Mutex::default(),
        })) as usize
    }
}

unsafe extern "win64" fn com_query_interface(
    this: &VdsObject,
    iid: *const u8,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return VDS_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return VDS_POINTER;
    }
    let iid = unsafe { iid.cast::<u128>().read_unaligned() };
    if iid != this.iid && iid != VDS_UNKNOWN_IID {
        return 0x8000_4002u32 as i32;
    }
    com_add_ref(this);
    unsafe { out.write_unaligned(this as *const VdsObject as usize) };
    0
}

extern "win64" fn com_add_ref(this: &VdsObject) -> u32 {
    this.refs.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

unsafe extern "win64" fn com_release(this: *mut VdsObject) -> u32 {
    let remaining = unsafe { (*this).refs.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) } - 1;
    if remaining == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    remaining
}

#[repr(C)]
struct VdsEnumerator {
    vtable: &'static VdsEnumeratorVtable,
    refs: std::sync::atomic::AtomicU32,
}

#[repr(C)]
struct VdsEnumeratorVtable {
    query: unsafe extern "win64" fn(&VdsEnumerator, *const u8, *mut usize) -> i32,
    add_ref: extern "win64" fn(&VdsEnumerator) -> u32,
    release: unsafe extern "win64" fn(*mut VdsEnumerator) -> u32,
    next: unsafe extern "win64" fn(&VdsEnumerator, u32, *mut usize, *mut u32) -> i32,
    skip: extern "win64" fn(&VdsEnumerator, u32) -> i32,
    reset: extern "win64" fn(&VdsEnumerator) -> i32,
    clone: unsafe extern "win64" fn(&VdsEnumerator, *mut usize) -> i32,
}

const VDS_POINTER: i32 = 0x8000_4003u32 as i32;

unsafe extern "win64" fn vds_enum_query(
    this: &VdsEnumerator, iid: *const u8, output: *mut usize,
) -> i32 {
    if output.is_null() { return VDS_POINTER; }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() { return VDS_POINTER; }
    const ENUM_IID: u128 = 0x4e8e78890850b8b540308d94118610b7;
    const UNKNOWN_IID: u128 = 0x46000000000000c00000000000000000;
    if !matches!(unsafe { iid.cast::<u128>().read_unaligned() }, ENUM_IID | UNKNOWN_IID) {
        return 0x8000_4002u32 as i32;
    }
    vds_enum_add_ref(this);
    unsafe { output.write_unaligned(this as *const VdsEnumerator as usize) };
    0
}

extern "win64" fn vds_enum_add_ref(this: &VdsEnumerator) -> u32 {
    this.refs.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

unsafe extern "win64" fn vds_enum_release(this: *mut VdsEnumerator) -> u32 {
    let remaining = unsafe { (*this).refs.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) } - 1;
    if remaining == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    remaining
}

unsafe extern "win64" fn vds_enum_next(
    _: &VdsEnumerator, count: u32, objects: *mut usize, fetched: *mut u32,
) -> i32 {
    if !fetched.is_null() {
        unsafe { fetched.write_unaligned(0) };
    }
    if count == 0 {
        return 0;
    }
    if objects.is_null() || (count != 1 && fetched.is_null()) {
        return VDS_POINTER;
    }
    1 // S_FALSE: this backend has no VDS disk objects.
}

extern "win64" fn vds_enum_skip(_: &VdsEnumerator, count: u32) -> i32 {
    i32::from(count != 0)
}

extern "win64" fn vds_enum_reset(_: &VdsEnumerator) -> i32 {
    0
}

unsafe extern "win64" fn vds_enum_clone(_: &VdsEnumerator, output: *mut usize) -> i32 {
    if output.is_null() { return VDS_POINTER; }
    unsafe { output.write_unaligned(vds_empty_enum_object()) };
    0
}

fn vds_empty_enum_object() -> usize {
    static TABLE: VdsEnumeratorVtable = VdsEnumeratorVtable {
        query: vds_enum_query,
        add_ref: vds_enum_add_ref,
        release: vds_enum_release,
        next: vds_enum_next,
        skip: vds_enum_skip,
        reset: vds_enum_reset,
        clone: vds_enum_clone,
    };
    Box::into_raw(Box::new(VdsEnumerator {
        vtable: &TABLE,
        refs: std::sync::atomic::AtomicU32::new(1),
    })) as usize
}

#[cfg(test)]
#[test]
fn vds_empty_enumerator_clones_with_independent_com_lifetime() {
    let original = vds_empty_enum_object() as *mut VdsEnumerator;
    unsafe {
        let table = (*original).vtable;
        let mut cloned = 0;
        assert_eq!((table.clone)(&*original, &mut cloned), 0);
        assert_ne!(cloned, original as usize);
        let iid = 0x4e8e78890850b8b540308d94118610b7_u128.to_le_bytes();
        let mut interface = 0;
        assert_eq!((table.query)(&*original, iid.as_ptr(), &mut interface), 0);
        assert_eq!(interface, original as usize);
        assert_eq!((table.release)(original), 1);
        assert_eq!((table.release)(original), 0);
        let cloned = cloned as *mut VdsEnumerator;
        let mut fetched = 99;
        let mut result = usize::MAX;
        assert_eq!((table.next)(&*cloned, 1, &mut result, &mut fetched), 1);
        assert_eq!(fetched, 0);
        assert_eq!(result, usize::MAX);
        assert_eq!((table.skip)(&*cloned, 0), 0);
        assert_eq!((table.skip)(&*cloned, 1), 1);
        assert_eq!((table.release)(cloned), 0);
    }
}

extern "win64" fn vds_service_ok(_this: usize) -> i32 {
    0 // S_OK
}

const VDS_AUTO_MOUNT_OFF: u32 = 0x20;
static VDS_SERVICE_FLAGS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[repr(C)]
struct VdsServiceProperties {
    version: usize,
    flags: u32,
    reserved: u32,
}

unsafe extern "win64" fn vds_service_get_properties(
    _this: usize, props: *mut VdsServiceProperties,
) -> i32 {
    if props.is_null() {
        return VDS_POINTER;
    }
    let version = crate::kernel32::GetVersion();
    let version = format!("{}.{}.{}.1", version & 0xff, (version >> 8) & 0xff, version >> 16);
    let units: Vec<_> = version.encode_utf16().chain([0]).collect();
    let address = CoTaskMemAlloc(units.len() * size_of::<u16>());
    if address == 0 {
        return 0x8007_000eu32 as i32; // E_OUTOFMEMORY
    }
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
        props.write_unaligned(VdsServiceProperties {
            version: address,
            flags: VDS_SERVICE_FLAGS.load(std::sync::atomic::Ordering::Relaxed),
            reserved: 0,
        });
    }
    0
}

unsafe extern "win64" fn vds_service_query_providers(
    _this: usize,
    masks: u32,
    pp_enum: *mut usize,
) -> i32 {
    rt::log!(format_args!(
        "IVdsService::QueryProviders(masks=0x{masks:X}) -> empty enumerator"
    ));
    unsafe { vds_service_query_disks(_this, pp_enum) }
}

unsafe extern "win64" fn vds_service_query_disks(_this: usize, pp_enum: *mut usize) -> i32 {
    if pp_enum.is_null() {
        return VDS_POINTER;
    }
    unsafe { pp_enum.write_unaligned(vds_empty_enum_object()) };
    0
}

unsafe extern "win64" fn vds_service_get_object(
    _this: usize,
    _obj_id: *const u8,
    _obj_type: u32,
    pp_unk: *mut usize,
) -> i32 {
    if !pp_unk.is_null() {
        pp_unk.write(0);
    }
    0x8004_2405u32 as i32 // VDS_E_OBJECT_NOT_FOUND
}

unsafe extern "win64" fn vds_service_query_drive_letters(
    _this: usize,
    first: u16,
    count: u32,
    arr: *mut u8,
) -> i32 {
    const INVALID: i32 = 0x8007_0057_u32 as i32;
    let Ok(first) = u8::try_from(first) else {
        return INVALID;
    };
    let first = first.to_ascii_uppercase();
    if !first.is_ascii_uppercase() || count > u32::from(b'Z' - first + 1)
        || (count != 0 && arr.is_null())
    {
        return INVALID;
    }
    let used = crate::storage::GetLogicalDrives();
    for index in 0..count {
        let letter = first + index as u8;
        // WCHAR, alignment padding, GUID, ULONG flags, BOOL used.
        let entry = unsafe { arr.add(index as usize * 28) };
        unsafe {
            entry.write_bytes(0, 28);
            entry.cast::<u16>().write_unaligned(u16::from(letter));
            entry.add(24).cast::<u32>().write_unaligned((used >> (letter - b'A')) & 1);
        }
    }
    0 // S_OK
}

#[cfg(test)]
#[test]
fn vds_drive_letters_report_mount_mask_with_windows_record_stride() {
    let mut records = [0xffu8; 56];
    let mask = crate::storage::GetLogicalDrives();
    assert_eq!(unsafe { vds_service_query_drive_letters(0, b'c' as u16, 2, records.as_mut_ptr()) }, 0);
    for (index, entry) in records.chunks_exact(28).enumerate() {
        let letter = b'C' + index as u8;
        assert_eq!(u16::from_le_bytes(entry[..2].try_into().unwrap()), u16::from(letter));
        assert_eq!(&entry[2..24], &[0; 22]);
        assert_eq!(u32::from_le_bytes(entry[24..28].try_into().unwrap()), (mask >> (letter - b'A')) & 1);
    }
    assert_eq!(unsafe { vds_service_query_drive_letters(0, b'Z' as u16, 2, records.as_mut_ptr()) } as u32, 0x8007_0057);
}

unsafe extern "win64" fn vds_service_query_fs_types(
    _this: usize,
    props: *mut usize,
    count: *mut i32,
) -> i32 {
    if !props.is_null() {
        unsafe { props.write_unaligned(0) };
    }
    if !count.is_null() {
        unsafe { count.write_unaligned(0) };
    }
    if props.is_null() || count.is_null() {
        return VDS_POINTER;
    }
    // Configured guest drives are directory mappings. VDS has no volumes
    // that it can format.
    0
}

unsafe extern "win64" fn vds_service_advise(
    this: &VdsObject,
    sink: usize,
    cookie: *mut u32,
) -> i32 {
    if cookie.is_null() {
        return VDS_POINTER;
    }
    unsafe { cookie.write_unaligned(0) };
    if sink == 0 {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let sink = VdsSink(sink);
    unsafe { sink.reference(1) };
    let mut subscriptions = this.subscriptions.lock().unwrap();
    let id = loop {
        subscriptions.next_cookie = subscriptions.next_cookie.wrapping_add(1).max(1);
        let id = subscriptions.next_cookie;
        if !subscriptions.sinks.contains_key(&id) {
            break id;
        }
    };
    subscriptions.sinks.insert(id, sink);
    unsafe { cookie.write_unaligned(id) };
    0
}

extern "win64" fn vds_service_unadvise(this: &VdsObject, cookie: u32) -> i32 {
    // Drop the reference outside the registry lock. Release calls guest code.
    let sink = this.subscriptions.lock().unwrap().sinks.remove(&cookie);
    if sink.is_none() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    drop(sink);
    0
}

#[test]
fn vds_notification_cookies_own_independent_sink_references() {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

    #[repr(C)]
    struct Sink {
        table: *const usize,
        refs: AtomicU32,
    }
    unsafe extern "win64" fn add(this: &Sink, _: usize, _: usize, _: usize) -> usize {
        this.refs.fetch_add(1, Relaxed) as usize + 1
    }
    unsafe extern "win64" fn release(this: &Sink, _: usize, _: usize, _: usize) -> usize {
        this.refs.fetch_sub(1, Relaxed) as usize - 1
    }

    let table = [0, add as *const () as usize, release as *const () as usize];
    let sink = Sink { table: table.as_ptr(), refs: AtomicU32::new(1) };
    let pointer = &sink as *const Sink as usize;
    let service = vds_service_object() as *mut VdsObject;
    let object = unsafe { &*service };
    let (mut first, mut second) = (0, 0);
    assert_eq!(unsafe { vds_service_advise(object, pointer, &mut first) }, 0);
    assert_eq!(unsafe { vds_service_advise(object, pointer, &mut second) }, 0);
    assert_ne!(first, second);
    assert_eq!(sink.refs.load(Relaxed), 3);
    assert_eq!(vds_service_unadvise(object, first), 0);
    assert_eq!(vds_service_unadvise(object, first) as u32, 0x8007_0057);
    assert_eq!(sink.refs.load(Relaxed), 2);
    assert_eq!(unsafe { com_release(service) }, 0);
    assert_eq!(sink.refs.load(Relaxed), 1);
}

extern "win64" fn vds_service_set_flags(_: usize, flags: u32) -> i32 {
    if flags & !VDS_AUTO_MOUNT_OFF != 0 {
        return 0x8007_0057u32 as i32;
    }
    VDS_SERVICE_FLAGS.fetch_or(flags, std::sync::atomic::Ordering::Relaxed);
    0
}

extern "win64" fn vds_service_clear_flags(_: usize, flags: u32) -> i32 {
    if flags & !VDS_AUTO_MOUNT_OFF != 0 {
        return 0x8007_0057u32 as i32;
    }
    VDS_SERVICE_FLAGS.fetch_and(!flags, std::sync::atomic::Ordering::Relaxed);
    0
}

#[test]
fn vds_service_properties_report_automount_policy_and_owned_version() {
    use std::ptr::null_mut;
    let mut props = VdsServiceProperties { version: 0, flags: u32::MAX, reserved: u32::MAX };
    assert_eq!(vds_service_set_flags(0, VDS_AUTO_MOUNT_OFF), 0);
    assert_eq!(vds_service_set_flags(0, 1) as u32, 0x8007_0057);
    assert_eq!(unsafe { vds_service_get_properties(0, &mut props) }, 0);
    assert_eq!(props.flags, VDS_AUTO_MOUNT_OFF);
    assert_eq!(props.reserved, 0);
    assert!(unsafe { rt::wide_to_string(props.version as *const u16) }.unwrap().starts_with("10.0."));
    CoTaskMemFree(props.version as *mut u8);
    assert_eq!(vds_service_clear_flags(0, VDS_AUTO_MOUNT_OFF), 0);
    assert_eq!(unsafe { vds_service_get_properties(0, &mut props) }, 0);
    assert_eq!(props.flags, 0);
    CoTaskMemFree(props.version as *mut u8);
    assert_eq!(unsafe { vds_service_get_properties(0, null_mut()) }, VDS_POINTER);

    let (mut types, mut count) = (usize::MAX, -1);
    assert_eq!(unsafe { vds_service_query_fs_types(0, &mut types, null_mut()) }, VDS_POINTER);
    assert_eq!(types, 0);
    assert_eq!(unsafe { vds_service_query_fs_types(0, &mut types, &mut count) }, 0);
    assert_eq!((types, count), (0, 0));
}

fn vds_service_object() -> usize {
    static SERVICE_TABLE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let table = *SERVICE_TABLE.get_or_init(|| {
        let vtbl = rt::arena().alloc_usize_array(32);
        unsafe {
            vtbl.add(0).write(com_query_interface as *const () as usize);
            vtbl.add(1).write(com_add_ref as *const () as usize);
            vtbl.add(2).write(com_release as *const () as usize);
            vtbl.add(3).write(vds_service_ok as *const () as usize); // IsServiceReady
            vtbl.add(4).write(vds_service_ok as *const () as usize); // WaitForServiceReady
            vtbl.add(5)
                .write(vds_service_get_properties as *const () as usize); // GetProperties
            vtbl.add(6)
                .write(vds_service_query_providers as *const () as usize); // QueryProviders
            vtbl.add(7)
                .write(vds_service_query_disks as *const () as usize); // QueryMaskedDisks
            vtbl.add(8)
                .write(vds_service_query_disks as *const () as usize); // QueryUnallocatedDisks
            vtbl.add(9)
                .write(vds_service_get_object as *const () as usize); // GetObject
            vtbl.add(10)
                .write(vds_service_query_drive_letters as *const () as usize); // QueryDriveLetters
            vtbl.add(11)
                .write(vds_service_query_fs_types as *const () as usize); // QueryFileSystemTypes
            vtbl.add(12).write(vds_service_ok as *const () as usize); // Reenumerate
            vtbl.add(13).write(vds_service_ok as *const () as usize); // Refresh
            vtbl.add(14).write(vds_service_ok as *const () as usize); // CleanupObsoleteMountPoints
            vtbl.add(15).write(vds_service_advise as *const () as usize); // Advise
            vtbl.add(16).write(vds_service_unadvise as *const () as usize); // Unadvise
            vtbl.add(17).write(vds_service_ok as *const () as usize); // Reboot
            vtbl.add(18).write(vds_service_set_flags as *const () as usize); // SetFlags
            vtbl.add(19).write(vds_service_clear_flags as *const () as usize); // ClearFlags
            for slot in 20..32 {
                vtbl.add(slot).write(vds_service_ok as *const () as usize);
            }
        }
        vtbl as usize
    });
    VdsObject::allocate(table, VDS_SERVICE_IID)
}

unsafe extern "win64" fn vds_loader_load_service(
    _this: usize,
    machine_name: *const u16,
    pp_service: *mut usize,
) -> i32 {
    rt::log!(format_args!(
        "IVdsServiceLoader::LoadService(machine={:?}) -> S_OK (diskless IVdsService)",
        unsafe { rt::wide_to_string(machine_name) }.unwrap_or_default()
    ));
    if pp_service.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    unsafe { pp_service.write_unaligned(vds_service_object()) };
    0 // S_OK
}

#[test]
fn vds_loader_and_service_have_independent_com_lifetimes() {
    use std::ptr::null;

    let class = 0xdeecf05209c8eeae4728d5659c38ed61u128.to_le_bytes();
    let loader_iid = VDS_LOADER_IID.to_le_bytes();
    let service_iid = VDS_SERVICE_IID.to_le_bytes();
    let unknown_iid = VDS_UNKNOWN_IID.to_le_bytes();
    let mut loader = usize::MAX;
    let activate = |iid: &[u8; 16], out: &mut usize| unsafe {
        CoCreateInstance(class.as_ptr(), null(), 1, iid.as_ptr(), (out as *mut usize).cast())
    };
    assert_eq!(activate(&service_iid, &mut loader), 0x8000_4002u32 as i32);
    assert_eq!(loader, 0);
    assert_eq!(activate(&loader_iid, &mut loader), 0);
    unsafe {
        let mut service = 0;
        assert_eq!(vds_loader_load_service(loader, null(), &mut service), 0);
        let object = &*(service as *const VdsObject);
        let mut interface = usize::MAX;
        assert_eq!(com_query_interface(object, loader_iid.as_ptr(), &mut interface), 0x8000_4002u32 as i32);
        assert_eq!(interface, 0);
        assert_eq!(com_query_interface(object, unknown_iid.as_ptr(), &mut interface), 0);
        assert_eq!(interface, service);
        assert_eq!(com_release(loader as *mut VdsObject), 0);
        assert_eq!(com_release(interface as *mut VdsObject), 1);
        assert_eq!(com_release(service as *mut VdsObject), 0);
    }
}

fn vds_loader_object() -> usize {
    static LOADER_TABLE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let table = *LOADER_TABLE.get_or_init(|| {
        let vtbl = rt::arena().alloc_usize_array(8);
        unsafe {
            vtbl.add(0).write(com_query_interface as *const () as usize);
            vtbl.add(1).write(com_add_ref as *const () as usize);
            vtbl.add(2).write(com_release as *const () as usize);
            vtbl.add(3)
                .write(vds_loader_load_service as *const () as usize);
            for slot in 4..8 {
                vtbl.add(slot).write(vds_service_ok as *const () as usize);
            }
        }
        vtbl as usize
    });
    VdsObject::allocate(table, VDS_LOADER_IID)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CoGetClassObject(
    class: *const u8, context: u32, _server: *const u8, iid: *const u8, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    unsafe { out.write_unaligned(0) };
    if class.is_null() || iid.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    if context & 1 != 0 {
        let original = unsafe { class.cast::<[u8; 16]>().read_unaligned() };
        let class = activation_treat_as(original, context).unwrap_or(original);
        match u128::from_le_bytes(class) {
            property_store::MEMORY_STORE_CLASS => return unsafe { property_store::memory_store_factory(iid, out) },
            property_store::PROPERTY_SYSTEM_CLASS => return unsafe { property_store::property_system_factory(iid, out) },
            _ => {}
        }
        let name = unsafe { format_guid_raw(class.as_ptr()) };
        if let Some(status) = unsafe { file_dialog::class_factory(&name, iid, out) } {
            return status;
        }
    }
    0x8004_0154u32 as i32 // REGDB_E_CLASSNOTREG
}

/// `CoCreateInstance` — return our diskless `IVdsServiceLoader` COM object
/// for `CLSID_VdsLoader` (`61ED389C-65D5-2847-AEEE-C80952F0ECDE` in raw bytes),
/// or `E_NOINTERFACE` for unimplemented COM classes.
pub unsafe extern "win64" fn CoCreateInstance(
    _clsid: *const u8,
    _outer: *const u8,
    _context: u32,
    _iid: *const u8,
    out: *mut u8,
) -> i32 {
    #[cfg(target_os = "linux")]
    let redirected = if _clsid.is_null() {
        None
    } else {
        activation_treat_as(unsafe { _clsid.cast::<[u8; 16]>().read_unaligned() }, _context)
    };
    #[cfg(target_os = "linux")]
    let _clsid = redirected.as_ref().map_or(_clsid, |guid| guid.as_ptr());

    #[cfg(target_os = "linux")]
    if !_clsid.is_null() && unsafe { _clsid.cast::<u128>().read_unaligned() } == property_store::MEMORY_STORE_CLASS {
        if _context & 1 == 0 {
            if !out.is_null() {
                unsafe { out.cast::<usize>().write_unaligned(0) };
            }
            return 0x8004_0154u32 as i32;
        }
        return unsafe { property_store::create_memory_store_instance(_outer, _iid, out.cast()) };
    }
    #[cfg(target_os = "linux")]
    if !_clsid.is_null() && unsafe { _clsid.cast::<u128>().read_unaligned() } == property_store::PROPERTY_SYSTEM_CLASS {
        if !out.is_null() {
            unsafe { out.cast::<usize>().write_unaligned(0) };
        }
        if _context & 1 == 0 {
            return 0x8004_0154u32 as i32; // REGDB_E_CLASSNOTREG
        }
        return unsafe { property_store::create_property_system_instance(_outer, _iid, out.cast()) };
    }
    let clsid = unsafe { format_guid_raw(_clsid) };
    #[cfg(target_os = "linux")]
    if let Some(status) = unsafe { file_dialog::create(&clsid, _iid, _outer, out.cast()) } {
        return status;
    }
    let iid = unsafe { format_guid_raw(_iid) };
    // CLSID_VdsLoader {9C38ED61-D565-4728-AEEE-C80952F0ECDE} in little-endian memory order:
    if clsid == "61ED389C65D52847AEEEC80952F0ECDE" {
        if out.is_null() {
            return VDS_POINTER;
        }
        unsafe { out.cast::<usize>().write_unaligned(0) };
        if !_outer.is_null() {
            return 0x8004_0110u32 as i32; // CLASS_E_NOAGGREGATION
        }
        if _iid.is_null() {
            return VDS_POINTER;
        }
        if !matches!(
            unsafe { _iid.cast::<u128>().read_unaligned() },
            VDS_LOADER_IID | VDS_UNKNOWN_IID
        ) {
            return 0x8000_4002u32 as i32;
        }
        unsafe { out.cast::<usize>().write_unaligned(vds_loader_object()) };
        return 0;
    }
    rt::log!(format_args!(
        "CoCreateInstance(CLSID={clsid}, context=0x{_context:X}, IID={iid}) -> E_NOINTERFACE"
    ));
    rt::set_guest_last_error(0x80004002);
    0x80004002u32 as i32 // E_NOINTERFACE
}

unsafe fn format_guid_raw(guid: *const u8) -> String {
    if guid.is_null() {
        return "<null>".to_string();
    }
    let bytes = std::slice::from_raw_parts(guid, 16);
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CLSIDFromProgID(prog_id: *const u16, clsid: *mut [u8; 16]) -> i32 {
    const INVALID_CLASS_STRING: i32 = 0x8004_01f3u32 as i32;
    let Some(prog_id) = (unsafe { rt::wide_to_string(prog_id) }) else {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    };
    if clsid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if prog_id.is_empty() || prog_id.contains(['\\', '/']) {
        return INVALID_CLASS_STRING;
    }
    for hive in [r"HKCU\Software\Classes", "HKCR", r"HKLM\Software\Classes"] {
        let key = format!(r"{hive}\{prog_id}\CLSID");
        if let Ok(Some(value)) = crate::advapi32::installer_registry_string(&key, "") {
            if let Some(guid) = parse_com_guid(&value) {
                unsafe { clsid.write_unaligned(guid) };
                return 0;
            }
        }
    }
    let builtin = match prog_id.to_ascii_lowercase().as_str() {
        "msxml2.domdocument.6.0" => Some(0xe551329640005fa6_11d4f19288d96a05u128),
        "msxml2.domdocument.3.0" => Some(0x21e21ff80000b989_11d3c551f5078f32u128),
        "msxml2.domdocument" => Some(0xb40b994fc0002eb3_11d39c73f6d90f11u128),
        "microsoft.xmldom" | "microsoft.xmldom.1.0" => Some(0x603e984fc0000eb2_11d27b362933bf90u128),
        _ => None,
    };
    if let Some(id) = builtin {
        unsafe { clsid.write_unaligned(id.to_le_bytes()) };
        return 0;
    }
    rt::log!(format_args!("CLSIDFromProgID({prog_id:?}) -> CO_E_CLASSSTRING"));
    INVALID_CLASS_STRING
}

#[cfg(target_os = "linux")]
fn clsid_registry_name(clsid: &[u8; 16]) -> String {
    let mut text = [0u16; 39];
    unsafe { StringFromGUID2(clsid.as_ptr(), text.as_mut_ptr(), 39) };
    String::from_utf16_lossy(&text[..38])
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CoGetTreatAsClass(original: *const [u8; 16], output: *mut [u8; 16]) -> i32 {
    if original.is_null() || output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let original = unsafe { original.read_unaligned() };
    unsafe { output.write_unaligned(original) };
    let guid = clsid_registry_name(&original);
    for hive in [r"HKCU\Software\Classes", "HKCR", r"HKLM\Software\Classes"] {
        let key = format!(r"{hive}\CLSID\{guid}\TreatAs");
        if let Ok(Some(value)) = crate::advapi32::installer_registry_string(&key, "") {
            return match parse_com_guid(&value) {
                Some(target) => {
                    unsafe { output.write_unaligned(target) };
                    0
                }
                None => 0x8004_01f3u32 as i32, // CO_E_CLASSSTRING
            };
        }
    }
    1 // S_FALSE
}

#[cfg(target_os = "linux")]
pub fn activation_treat_as(original: [u8; 16], context: u32) -> Option<[u8; 16]> {
    const CLSCTX_APPCONTAINER: u32 = 0x0040_0000;
    if context & CLSCTX_APPCONTAINER != 0 {
        return None;
    }
    let mut target = original;
    let status = unsafe { CoGetTreatAsClass(&original, &mut target) };
    (status == 0 && target != original).then_some(target)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CoTreatAsClass(original: *const [u8; 16], target: *const [u8; 16]) -> i32 {
    if original.is_null() || target.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let original = unsafe { original.read_unaligned() };
    let target = unsafe { target.read_unaligned() };
    let target_name = (target != [0; 16]).then(|| clsid_registry_name(&target));
    crate::advapi32::set_com_treat_as(
        &clsid_registry_name(&original),
        target_name.as_deref(),
        target == original && target_name.is_some(),
    )
}

#[cfg(target_os = "linux")]
pub fn prog_id_from_clsid(clsid: &[u8; 16]) -> Result<String, u32> {
    let guid = clsid_registry_name(clsid);
    for hive in [r"HKCU\Software\Classes", "HKCR", r"HKLM\Software\Classes"] {
        let key = format!(r"{hive}\CLSID\{guid}\ProgID");
        match crate::advapi32::installer_registry_string(&key, "") {
            Ok(Some(value)) if !value.is_empty() => return Ok(value),
            Ok(_) => {}
            Err(_) => return Err(0x8004_0150), // REGDB_E_READREGDB
        }
    }
    match u128::from_le_bytes(*clsid) {
        0xe551329640005fa6_11d4f19288d96a05 => Ok("Msxml2.DOMDocument.6.0".into()),
        0x21e21ff80000b989_11d3c551f5078f32 => Ok("Msxml2.DOMDocument.3.0".into()),
        0xb40b994fc0002eb3_11d39c73f6d90f11 => Ok("Msxml2.DOMDocument".into()),
        0x603e984fc0000eb2_11d27b362933bf90 => Ok("Microsoft.XMLDOM.1.0".into()),
        _ => Err(0x8004_0154), // REGDB_E_CLASSNOTREG
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ProgIDFromCLSID(clsid: *const [u8; 16], output: *mut *mut u16) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { output.write_unaligned(std::ptr::null_mut()) };
    if clsid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let value = match prog_id_from_clsid(&unsafe { clsid.read_unaligned() }) {
        Ok(value) => value,
        Err(status) => return status as i32,
    };
    let value: Vec<_> = value.encode_utf16().chain([0]).collect();
    let buffer = CoTaskMemAlloc(value.len() * 2) as *mut u16;
    if buffer.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len());
        output.write_unaligned(buffer);
    }
    0
}

pub(crate) fn parse_com_guid(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}'
        || ![9, 14, 19, 24].into_iter().all(|i| bytes[i] == b'-')
    {
        return None;
    }
    let mut guid = parse_guid_from_wide(&text.encode_utf16().collect::<Vec<_>>())?;
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    Some(guid)
}

pub unsafe extern "win64" fn IIDFromString(text: *const u16, guid: *mut [u8; 16]) -> i32 {
    if guid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let value = unsafe { rt::wide_to_string(text) };
    if value.as_ref().is_some_and(|value| value.encode_utf16().count() != 38) {
        return 0x8007_0057u32 as i32;
    }
    let Some(parsed) = value.as_deref().map_or(Some([0; 16]), parse_com_guid) else {
        return 0x8004_01f4u32 as i32; // CO_E_IIDSTRING
    };
    unsafe { guid.write_unaligned(parsed) };
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CLSIDFromString(text: *const u16, guid: *mut [u8; 16]) -> i32 {
    if text.is_null() {
        return unsafe { IIDFromString(text, guid) };
    }
    if unsafe { text.read_unaligned() } == b'{' as u16 {
        let status = unsafe { IIDFromString(text, guid) };
        return if status == 0 || guid.is_null() { status } else { 0x8004_01f3u32 as i32 };
    }
    unsafe { CLSIDFromProgID(text, guid) }
}

pub unsafe extern "win64" fn CoFileTimeNow(output: *mut u64) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { crate::kernel32::GetSystemTimeAsFileTime(output) };
    0
}

/// Generate a GUID in-process (random-ish, uniqueness over perfection).
pub unsafe extern "win64" fn CoCreateGuid(guid: *mut u8) -> i32 {
    if guid.is_null() {
        return 0x80070057u32 as i32; // E_POINTER
    }
    fill_pseudo_guid(unsafe { std::slice::from_raw_parts_mut(guid, 16) });
    0 // S_OK
}

/// `StringFromGUID2`: wide form `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` into
/// a guest buffer of `count` wchars. Returns chars written (with NUL).
pub unsafe extern "win64" fn StringFromGUID2(guid: *const u8, buffer: *mut u16, count: i32) -> i32 {
    if guid.is_null() || buffer.is_null() || count < 39 {
        return 0;
    }
    let g = unsafe { std::slice::from_raw_parts(guid, 16) };
    let text = format!(
        "{{{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    );
    for (index, unit) in text.encode_utf16().chain([0]).enumerate() {
        unsafe { buffer.add(index).write_unaligned(unit) };
    }
    39
}

pub unsafe extern "win64" fn StringFromCLSID(guid: *const u8, output: *mut *mut u16) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { output.write_unaligned(std::ptr::null_mut()) };
    if guid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let buffer = CoTaskMemAlloc(39 * 2) as *mut u16;
    if buffer.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        StringFromGUID2(guid, buffer, 39);
        output.write_unaligned(buffer);
    }
    0
}

pub extern "win64" fn CoTaskMemFree(pointer: *mut u8) {
    rt::arena().free_tracked(pointer as usize);
}

pub extern "win64" fn CoTaskMemRealloc(pointer: usize, bytes: usize) -> usize {
    if pointer == 0 {
        return CoTaskMemAlloc(bytes);
    }
    if bytes == 0 {
        CoTaskMemFree(pointer as *mut u8);
        return 0;
    }
    if rt::arena().tracked_size(pointer).is_none() {
        return 0;
    }
    crate::kernel32::HeapReAlloc(crate::kernel32::GetProcessHeap(), 0, pointer, bytes)
}

mod pseudo_guid {
    use std::sync::atomic::AtomicU64;

    /// xorshift64* counter seeded with time+pid: GUID uniqueness for the
    /// lifetime of one mead process (no security claims).
    pub static STATE: AtomicU64 = AtomicU64::new(0);

    pub fn next() -> u64 {
        use std::sync::atomic::Ordering;
        let mut x = STATE.load(Ordering::SeqCst);
        if x == 0 {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x5DEECE66D)
                ^ (std::process::id() as u64) << 32
                ^ 0x9E3779B97F4A7C15;
            x = seed | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        STATE.store(x, Ordering::SeqCst);
        x
    }
}

/// Fill a 16-byte GUID with pseudo-random bits (version 4 style nibbles).
pub fn fill_pseudo_guid(out: &mut [u8]) {
    let mut i = 0;
    while i < out.len() {
        let batch = pseudo_guid::next();
        let bytes = batch.to_le_bytes();
        let take = (out.len() - i).min(8);
        out[i..i + take].copy_from_slice(&bytes[..take]);
        i += take;
    }
    // Version/variant bits for visual plausibility.
    out[7] = (out[7] & 0x0F) | 0x40;
    out[8] = (out[8] & 0x3F) | 0x80;
}

/// Parse a wide GUID string of canonical form (braces optional).
pub fn parse_guid_from_wide(wide16: &[u16]) -> Option<[u8; 16]> {
    let text = String::from_utf16_lossy(wide16);
    let trimmed = text.trim_matches(|c| c == '{' || c == '}');
    let mut hex: Vec<u8> = Vec::with_capacity(32);
    for chunk in trimmed.split('-') {
        if chunk.len() % 2 != 0 {
            return None;
        }
        for pair in chunk.as_bytes().chunks(2) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair.get(1).map(|b| *b as char).unwrap_or('0')).to_digit(16)?;
            hex.push((hi * 16 + lo) as u8);
        }
    }
    if hex.len() != 16 {
        return None;
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&hex);
    Some(guid)
}

pub extern "win64" fn CoTaskMemAlloc(bytes: usize) -> usize {
    if bytes == 0 {
        return 0;
    }
    mead_rt::arena().alloc_tracked(bytes, 16) as usize
}

pub unsafe extern "win64" fn CoCreateFreeThreadedMarshaler(
    _unk_outer: usize,
    ppunk_marshal: *mut usize,
) -> i32 {
    if !ppunk_marshal.is_null() {
        ppunk_marshal.write(0);
    }
    0 // S_OK
}

#[cfg(target_os = "linux")]
fn propvariant_interface_kind(kind: u16) -> bool {
    matches!(kind, 9 | 13 | 66..=69) // IDispatch, IUnknown, IStream, IStorage
}

/// Element width for a PROPVARIANT counted payload with no embedded pointers.
pub fn propvariant_inline_sequence_width(kind: u16) -> Option<usize> {
    Some(match kind {
        65 | 70 | 0x1010 | 0x1011 => 1, // BLOB, BLOB_OBJECT, I1, UI1
        0x1002 | 0x100b | 0x1012 => 2, // I2, BOOL, UI2
        0x1003 | 0x1004 | 0x100a | 0x1013 => 4, // I4, R4, ERROR, UI4
        0x1005..=0x1007 | 0x1014 | 0x1015 | 0x1040 => 8, // R8, CY, DATE, I8, UI8, FILETIME
        0x1048 => 16, // CLSID
        _ => return None,
    })
}

mod clipboard_variant;
pub use clipboard_variant::{ClipboardValue, clear_clipboard_variant, is_clipboard_variant};

pub fn propvariant_string_vector(kind: u16) -> bool {
    matches!(kind, 0x1008 | 0x101e | 0x101f)
}

fn free_property_string(kind: u16, pointer: usize) {
    if kind == 8 {
        unsafe { automation::SysFreeString(pointer as *mut u16) };
    } else {
        CoTaskMemFree(pointer as *mut u8);
    }
}

pub extern "win64" fn PropVariantClear(pvar: *mut u8) -> i32 {
    if pvar.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let kind = unsafe { pvar.cast::<u16>().read_unaligned() };
    #[cfg(target_os = "linux")]
    if kind & 0x6000 == 0x2000 {
        let array = unsafe { pvar.add(8).cast::<*mut automation_array::SafeArray>().read_unaligned() };
        let status = unsafe { automation_array::SafeArrayDestroy(array) };
        if status == 0 {
            unsafe { pvar.write_bytes(0, 24) };
        }
        return status;
    }
    #[cfg(target_os = "linux")]
    if propvariant_interface_kind(kind) {
        let object = unsafe { pvar.add(8).cast::<usize>().read_unaligned() };
        unsafe { pvar.write_bytes(0, 24) };
        if object != 0 {
            unsafe { bind_context::GuestObject::reference(object, 2) };
        }
        return 0;
    }
    if kind == 0x100c { // VT_VECTOR | VT_VARIANT
        let count = unsafe { pvar.add(8).cast::<u32>().read_unaligned() } as usize;
        let entries = unsafe { pvar.add(16).cast::<*mut u8>().read_unaligned() };
        if !entries.is_null() {
            for index in 0..count {
                let status = PropVariantClear(unsafe { entries.add(index * 24) });
                if status != 0 {
                    return status;
                }
            }
            CoTaskMemFree(entries);
        }
        unsafe { pvar.write_bytes(0, 24) };
        return 0;
    }
    if is_clipboard_variant(kind) {
        unsafe { clear_clipboard_variant(pvar, false, |pointer| CoTaskMemFree(pointer as *mut u8)) };
        return 0;
    }
    if kind == 8 { // VT_BSTR
        let text = unsafe { pvar.add(8).cast::<*mut u16>().read_unaligned() };
        unsafe { automation::SysFreeString(text) };
    }
    if matches!(kind, 30 | 31 | 72) { // VT_LPSTR, VT_LPWSTR or VT_CLSID
        CoTaskMemFree(unsafe { pvar.add(8).cast::<*mut u8>().read_unaligned() });
    }
    let strings = propvariant_string_vector(kind);
    let counted = strings || propvariant_inline_sequence_width(kind).is_some();
    if counted {
        let entries = unsafe { pvar.add(16).cast::<*mut usize>().read_unaligned() };
        if !entries.is_null() && strings {
            let count = unsafe { pvar.add(8).cast::<u32>().read_unaligned() };
            for index in 0..count as usize {
                free_property_string(kind & 0xfff, unsafe { entries.add(index).read_unaligned() });
            }
        }
        CoTaskMemFree(entries.cast());
    }
    if counted || matches!(kind, 0..=8 | 10 | 11 | 14 | 16..=23 | 30 | 31 | 64 | 72) {
        unsafe { pvar.write_bytes(0, 24) };
    }
    0
}

/// Clear each property value without freeing the caller's array.
pub unsafe extern "win64" fn FreePropVariantArray(count: u32, variants: *mut u8) -> i32 {
    if variants.is_null() {
        return 0;
    }
    let mut result = 0;
    for index in 0..count as usize {
        let entry = unsafe { variants.add(index * 24) };
        let status = PropVariantClear(entry);
        if status != 0 {
            if result == 0 {
                result = status;
            }
        } else if unsafe { entry.cast::<u16>().read_unaligned() } != 0 {
            // The single-value shim leaves unsupported entries intact.
            result = 0x8003_0057u32 as i32; // STG_E_INVALIDPARAMETER
        }
    }
    result
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HStringHeader {
    flags: u32,
    length: u32,
    reserved: [u32; 2],
    data: *const u16,
}

#[repr(C)]
struct OwnedHString {
    header: HStringHeader,
    _data: Box<[u16]>,
    refs: std::sync::atomic::AtomicU32,
}

const HSTRING_REFERENCE: u32 = 1;

pub unsafe extern "win64" fn WindowsCreateString(
    source_string: *const u16,
    length: u32,
    string: *mut usize,
) -> i32 {
    if string.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { string.write_unaligned(0) };
    if length == 0 {
        return 0;
    }
    if source_string.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    let units = unsafe { std::slice::from_raw_parts(source_string, length as usize) };
    let data: Box<[u16]> = units.iter().copied().chain(std::iter::once(0)).collect();
    unsafe { string.write_unaligned(owned_hstring(data, length)) };
    0
}

fn owned_hstring(mut data: Box<[u16]>, length: u32) -> usize {
    Box::into_raw(Box::new(OwnedHString {
        header: HStringHeader { flags: 0, length, reserved: [0; 2], data: data.as_mut_ptr() },
        _data: data,
        refs: 1.into(),
    })) as usize
}

pub unsafe extern "win64" fn WindowsCreateStringReference(
    source_string: *const u16,
    length: u32,
    header: *mut u8,
    string: *mut usize,
) -> i32 {
    if string.is_null() || header.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { string.write_unaligned(0) };
    if length == 0 {
        return 0;
    }
    if source_string.is_null() {
        return 0x8000_4003u32 as i32;
    }
    if unsafe { source_string.add(length as usize).read_unaligned() } != 0 {
        return 0x8007_0057u32 as i32;
    }
    unsafe {
        header.cast::<HStringHeader>().write_unaligned(HStringHeader {
            flags: HSTRING_REFERENCE,
            length,
            reserved: [0; 2],
            data: source_string,
        });
        string.write_unaligned(header as usize);
    }
    0
}

pub unsafe extern "win64" fn WindowsDeleteString(string: usize) -> i32 {
    if string != 0 {
        let header = unsafe { (string as *const HStringHeader).read_unaligned() };
        if header.flags & HSTRING_REFERENCE == 0 {
            let owned = string as *mut OwnedHString;
            if unsafe { (*owned).refs.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) } == 1 {
                drop(unsafe { Box::from_raw(owned) });
            }
        }
    }
    0
}

static HSTRING_BUFFERS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, usize>>,
> = std::sync::LazyLock::new(Default::default);

pub unsafe extern "win64" fn WindowsPreallocateStringBuffer(
    length: u32, data: *mut *mut u16, buffer: *mut usize,
) -> i32 {
    if data.is_null() || buffer.is_null() {
        return 0x8000_4003u32 as i32;
    }
    if length == 0 {
        let empty = unsafe { WindowsGetStringRawBuffer(0, std::ptr::null_mut()) };
        unsafe {
            data.write_unaligned(empty.cast_mut());
            buffer.write_unaligned(0);
        }
        return 0;
    }
    let mut units = Vec::new();
    if units.try_reserve_exact(length as usize + 1).is_err() {
        return 0x8007_000eu32 as i32;
    }
    units.resize(length as usize + 1, 0);
    let owned = owned_hstring(units.into_boxed_slice(), length);
    let address = unsafe { (*(owned as *const HStringHeader)).data.cast_mut() };
    HSTRING_BUFFERS.lock().unwrap().insert(address as usize, owned);
    unsafe {
        data.write_unaligned(address);
        buffer.write_unaligned(address as usize);
    }
    0
}

pub unsafe extern "win64" fn WindowsPromoteStringBuffer(buffer: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return 0x8000_4003u32 as i32;
    }
    if buffer == 0 {
        unsafe { output.write_unaligned(0) };
        return 0;
    }
    let mut buffers = HSTRING_BUFFERS.lock().unwrap();
    let Some(&string) = buffers.get(&buffer) else { return 0x8007_0057u32 as i32 };
    let length = unsafe { (*(string as *const HStringHeader)).length };
    if unsafe { (buffer as *const u16).add(length as usize).read() } != 0 {
        return 0x8007_0057u32 as i32;
    }
    buffers.remove(&buffer);
    unsafe { output.write_unaligned(string) };
    0
}

pub unsafe extern "win64" fn WindowsDeleteStringBuffer(buffer: usize) -> i32 {
    if buffer == 0 {
        return 0;
    }
    let Some(string) = HSTRING_BUFFERS.lock().unwrap().remove(&buffer) else {
        return 0x8007_0057u32 as i32;
    };
    unsafe { WindowsDeleteString(string) }
}

#[test]
fn hstring_buffer_transfers_backing_storage_on_promotion() {
    let mut data = std::ptr::null_mut();
    let mut buffer = 0;
    let mut string = 0;
    unsafe {
        assert_eq!(WindowsPreallocateStringBuffer(2, &mut data, &mut buffer), 0);
        (data as *mut [u16; 3]).write([65, 0, 66]);
        assert_eq!(WindowsPromoteStringBuffer(buffer, &mut string), 0x8007_0057u32 as i32);
        data.add(2).write(0);
        assert_eq!(WindowsPromoteStringBuffer(buffer, &mut string), 0);
        assert_eq!(WindowsGetStringRawBuffer(string, std::ptr::null_mut()), data);
        assert_eq!(WindowsGetStringLen(string), 2);
        assert_eq!(WindowsDeleteStringBuffer(buffer), 0x8007_0057u32 as i32);
        assert_eq!(WindowsDeleteString(string), 0);
    }
}

pub unsafe extern "win64" fn WindowsDuplicateString(string: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if string != 0 {
        let header = unsafe { (string as *const HStringHeader).read_unaligned() };
        if header.flags & HSTRING_REFERENCE != 0 {
            return unsafe { WindowsCreateString(header.data, header.length, output) };
        }
        let owned = string as *const OwnedHString;
        unsafe { (*owned).refs.fetch_add(1, std::sync::atomic::Ordering::Relaxed) };
    }
    unsafe { output.write_unaligned(string) };
    0
}

pub unsafe extern "win64" fn WindowsCompareStringOrdinal(left: usize, right: usize, result: *mut i32) -> i32 {
    if result.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let (mut left_len, mut right_len) = (0, 0);
    let left = unsafe { WindowsGetStringRawBuffer(left, &mut left_len) };
    let right = unsafe { WindowsGetStringRawBuffer(right, &mut right_len) };
    let order = unsafe { compare_hstring_units(left, left_len, right, right_len) };
    unsafe { result.write_unaligned(order) };
    0
}

/// Read the target ABI's HSTRING header through the debugger's callback.
pub fn inspect_hstring(
    handle: u64,
    machine: u16,
    mut read: impl FnMut(u64, &mut [u8]) -> i32,
) -> Result<(u32, u64), i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    let header_size = match machine {
        0x8664 => 24,
        0x014c | 0x01c0 | 0x01c4 if handle <= u32::MAX as u64 => 20,
        _ => return Err(INVALID),
    };
    if handle == 0 {
        return Ok((0, 0));
    }
    let mut header = [0u8; 24];
    let status = read(handle, &mut header[..header_size]);
    if status != 0 {
        return Err(status);
    }
    let length = u32::from_le_bytes(header[4..8].try_into().unwrap());
    let data = u64::from_le_bytes(header[16..24].try_into().unwrap());
    if data == 0 || data % 2 != 0 {
        return Err(INVALID);
    }
    Ok((length, data))
}

#[cfg(test)]
#[test]
fn inspect_hstring_reads_headers_in_the_target_pointer_width() {
    for (machine, target, buffer, width) in [
        (0x014c, 0x1000u64, 0x2000u64, 20),
        (0x8664, 0x1_0000_1000, 0x2_0000_2000, 24),
    ] {
        assert_eq!(inspect_hstring(target, machine, |address, header| {
            assert_eq!(address, target);
            assert_eq!(header.len(), width);
            header[4..8].copy_from_slice(&3u32.to_le_bytes());
            header[16..].copy_from_slice(&buffer.to_le_bytes()[..width - 16]);
            0
        }), Ok((3, buffer)));
    }
    let read_failure = 0x8007_012bu32 as i32;
    assert_eq!(inspect_hstring(0x1000, 0x014c, |_, _| read_failure), Err(read_failure));
}

pub unsafe extern "win64" fn WindowsInspectString2(
    handle: u64, machine: u16, callback: usize, context: usize,
    length: *mut u32, address: *mut u64,
) -> i32 {
    if length.is_null() || address.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe {
        length.write_unaligned(0);
        address.write_unaligned(0);
    }
    if callback == 0 {
        return 0x8007_0057u32 as i32;
    }
    match inspect_hstring(handle, machine, |target, bytes| unsafe {
        crate::user32::call_guest_win64(
            callback, context, target as usize, bytes.len(), bytes.as_mut_ptr() as usize,
        ) as i32
    }) {
        Ok((count, buffer)) => {
            unsafe {
                length.write_unaligned(count);
                address.write_unaligned(buffer);
            }
            0
        }
        Err(status) => status,
    }
}

pub unsafe extern "win64" fn WindowsInspectString(
    handle: usize, machine: u16, callback: usize, context: usize,
    length: *mut u32, address: *mut usize,
) -> i32 {
    unsafe { WindowsInspectString2(handle as u64, machine, callback, context, length, address.cast()) }
}

pub unsafe fn compare_hstring_units(left: *const u16, left_len: u32, right: *const u16, right_len: u32) -> i32 {
    let order = (0..left_len.min(right_len) as usize)
        .map(|index| unsafe { left.add(index).read_unaligned().cmp(&right.add(index).read_unaligned()) })
        .find(|&order| order != std::cmp::Ordering::Equal)
        .unwrap_or_else(|| left_len.cmp(&right_len));
    order as i32
}

pub unsafe extern "win64" fn WindowsConcatString(left: usize, right: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if left == 0 || right == 0 {
        return unsafe { WindowsDuplicateString(left | right, output) };
    }
    let (mut left_len, mut right_len) = (0, 0);
    let left = unsafe { WindowsGetStringRawBuffer(left, &mut left_len) };
    let right = unsafe { WindowsGetStringRawBuffer(right, &mut right_len) };
    let Some(length) = left_len.checked_add(right_len) else { return 0x8007_0057u32 as i32 };
    let mut text = Vec::new();
    if text.try_reserve_exact(length as usize + 1).is_err() {
        return 0x8007_000eu32 as i32;
    }
    for (data, count) in [(left, left_len), (right, right_len)] {
        text.extend((0..count as usize).map(|index| unsafe { data.add(index).read_unaligned() }));
    }
    text.push(0);
    unsafe { output.write_unaligned(owned_hstring(text.into_boxed_slice(), length)) };
    0
}

pub fn hstring_substring_length(total: u32, start: u32, count: Option<u32>) -> Result<u32, i32> {
    let bounds = 0x8000_000bu32 as i32;
    let remaining = total.checked_sub(start).ok_or(bounds)?;
    let count = count.unwrap_or(remaining);
    start.checked_add(count).ok_or(0x8007_0057u32 as i32)?;
    if count > remaining {
        return Err(bounds);
    }
    Ok(count)
}

unsafe fn substring_hstring(string: usize, start: u32, count: Option<u32>, output: *mut usize) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut length = 0;
    let data = unsafe { WindowsGetStringRawBuffer(string, &mut length) };
    match hstring_substring_length(length, start, count) {
        Ok(count) => unsafe { WindowsCreateString(data.add(start as usize), count, output) },
        Err(status) => status,
    }
}

pub unsafe extern "win64" fn WindowsSubstring(string: usize, start: u32, output: *mut usize) -> i32 {
    unsafe { substring_hstring(string, start, None, output) }
}

pub unsafe extern "win64" fn WindowsSubstringWithSpecifiedLength(
    string: usize, start: u32, count: u32, output: *mut usize,
) -> i32 {
    unsafe { substring_hstring(string, start, Some(count), output) }
}

pub unsafe fn hstring_trim_range(
    source: *const u16, length: u32, set: *const u16, set_len: u32, from_end: bool,
) -> (u32, u32) {
    let is_trimmed = |index: &u32| {
        let unit = unsafe { source.add(*index as usize).read_unaligned() };
        (0..set_len as usize).any(|index| unsafe { set.add(index).read_unaligned() } == unit)
    };
    if from_end {
        let removed = (0..length).rev().take_while(is_trimmed).count() as u32;
        (0, length - removed)
    } else {
        let removed = (0..length).take_while(is_trimmed).count() as u32;
        (removed, length - removed)
    }
}

unsafe fn trim_hstring(string: usize, trim: usize, output: *mut usize, from_end: bool) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let (mut length, mut trim_len) = (0, 0);
    let set = unsafe { WindowsGetStringRawBuffer(trim, &mut trim_len) };
    if trim_len == 0 {
        return 0x8007_0057u32 as i32;
    }
    let source = unsafe { WindowsGetStringRawBuffer(string, &mut length) };
    let (start, count) = unsafe { hstring_trim_range(source, length, set, trim_len, from_end) };
    if count == length {
        unsafe { WindowsDuplicateString(string, output) }
    } else {
        unsafe { WindowsCreateString(source.add(start as usize), count, output) }
    }
}

pub unsafe extern "win64" fn WindowsTrimStringStart(string: usize, trim: usize, output: *mut usize) -> i32 {
    unsafe { trim_hstring(string, trim, output, false) }
}

pub unsafe extern "win64" fn WindowsTrimStringEnd(string: usize, trim: usize, output: *mut usize) -> i32 {
    unsafe { trim_hstring(string, trim, output, true) }
}

pub unsafe fn replace_hstring_units(
    source: (*const u16, u32), needle: (*const u16, u32), replacement: (*const u16, u32),
) -> Result<Option<Vec<u16>>, i32> {
    const INVALID_ARG: i32 = 0x8007_0057u32 as i32;
    const OUT_OF_MEMORY: i32 = 0x8007_000eu32 as i32;
    if needle.1 == 0 {
        return Err(INVALID_ARG);
    }

    let read = |buffer: *const u16, offset: u32| unsafe { buffer.add(offset as usize).read_unaligned() };
    let mut result = Vec::new();
    let mut copied = 0;
    let mut replaced = false;
    let mut index = 0;
    while needle.1 <= source.1 - index {
        if (0..needle.1).all(|offset| read(source.0, index + offset) == read(needle.0, offset)) {
            let extra = (index - copied).checked_add(replacement.1).ok_or(INVALID_ARG)?;
            if result.len() + extra as usize > u32::MAX as usize {
                return Err(INVALID_ARG);
            }
            result.try_reserve(extra as usize).map_err(|_| OUT_OF_MEMORY)?;
            result.extend((copied..index).map(|offset| read(source.0, offset)));
            result.extend((0..replacement.1).map(|offset| read(replacement.0, offset)));
            index += needle.1;
            copied = index;
            replaced = true;
        } else {
            index += 1;
        }
    }
    if !replaced {
        return Ok(None);
    }
    let trailing = (source.1 - copied) as usize;
    if result.len() + trailing > u32::MAX as usize {
        return Err(INVALID_ARG);
    }
    result.try_reserve(trailing + 1).map_err(|_| OUT_OF_MEMORY)?;
    result.extend((copied..source.1).map(|offset| read(source.0, offset)));
    Ok(Some(result))
}

pub unsafe extern "win64" fn WindowsReplaceString(
    string: usize, needle: usize, replacement: usize, output: *mut usize,
) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let parts = |string| {
        let mut length = 0;
        let data = unsafe { WindowsGetStringRawBuffer(string, &mut length) };
        (data, length)
    };
    match unsafe { replace_hstring_units(parts(string), parts(needle), parts(replacement)) } {
        Ok(None) => unsafe { WindowsDuplicateString(string, output) },
        Ok(Some(text)) if text.is_empty() => {
            unsafe { output.write_unaligned(0) };
            0
        }
        Ok(Some(mut text)) => {
            let length = text.len() as u32;
            text.push(0);
            unsafe { output.write_unaligned(owned_hstring(text.into_boxed_slice(), length)) };
            0
        }
        Err(status) => status,
    }
}

pub unsafe extern "win64" fn WindowsIsStringEmpty(string: usize) -> i32 {
    i32::from(unsafe { WindowsGetStringLen(string) } == 0)
}

pub unsafe extern "win64" fn WindowsGetStringRawBuffer(
    string: usize,
    length: *mut u32,
) -> *const u16 {
    static EMPTY: [u16; 1] = [0];
    let (data, size) = if string == 0 {
        (EMPTY.as_ptr(), 0)
    } else {
        let header = unsafe { (string as *const HStringHeader).read_unaligned() };
        (header.data, header.length)
    };
    if !length.is_null() {
        unsafe { length.write_unaligned(size) };
    }
    data
}

pub unsafe extern "win64" fn WindowsGetStringLen(string: usize) -> u32 {
    let mut length = 0;
    unsafe { WindowsGetStringRawBuffer(string, &mut length) };
    length
}

pub unsafe extern "win64" fn WindowsStringHasEmbeddedNull(string: usize, output: *mut i32) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut length = 0;
    let data = unsafe { WindowsGetStringRawBuffer(string, &mut length) };
    let embedded = (0..length as usize)
        .any(|index| unsafe { data.add(index).read_unaligned() } == 0);
    unsafe { output.write_unaligned(i32::from(embedded)) };
    0
}

#[cfg(target_os = "linux")]
mod ui_settings;

struct ActivationFactories {
    next_cookie: usize,
    classes: std::collections::BTreeMap<Vec<u16>, (usize, usize)>,
}

static ACTIVATION_FACTORIES: std::sync::Mutex<ActivationFactories> =
    std::sync::Mutex::new(ActivationFactories {
        next_cookie: 1,
        classes: std::collections::BTreeMap::new(),
    });

unsafe fn activation_class_name(handle: usize) -> &'static [u16] {
    let mut length = 0;
    let data = unsafe { WindowsGetStringRawBuffer(handle, &mut length) };
    unsafe { std::slice::from_raw_parts(data, length as usize) }
}

pub unsafe extern "win64" fn RoRegisterActivationFactories(
    classes: *const usize,
    callbacks: *const usize,
    count: u32,
    cookie: *mut usize,
) -> i32 {
    if cookie.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    unsafe { cookie.write_unaligned(0) };
    if classes.is_null() || callbacks.is_null() || count == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut apartment = 0;
    let status = unsafe { RoGetApartmentIdentifier(&mut apartment) };
    if status != 0 {
        return status;
    }
    let mut batch = std::collections::BTreeMap::new();
    for index in 0..count as usize {
        let class = unsafe { activation_class_name(classes.add(index).read_unaligned()) };
        let callback = unsafe { callbacks.add(index).read_unaligned() };
        if class.is_empty() || class.contains(&0) || callback == 0 {
            return 0x8007_0057u32 as i32;
        }
        if batch.insert(class.to_vec(), callback).is_some() {
            return 0x8004_01f1u32 as i32; // CO_E_ALREADYINITIALIZED
        }
    }
    let mut registration = ACTIVATION_FACTORIES.lock().unwrap();
    if batch
        .keys()
        .any(|class| registration.classes.contains_key(class))
    {
        return 0x8004_01f1u32 as i32;
    }
    let key = registration.next_cookie;
    let Some(next) = key.checked_add(1) else {
        return 0x8007_000eu32 as i32;
    };
    registration.next_cookie = next;
    registration.classes.extend(
        batch
            .into_iter()
            .map(|(class, callback)| (class, (key, callback))),
    );
    unsafe { cookie.write_unaligned(key) };
    0
}

pub extern "win64" fn RoRevokeActivationFactories(cookie: usize) {
    ACTIVATION_FACTORIES
        .lock()
        .unwrap()
        .classes
        .retain(|_, (key, _)| *key != cookie);
}

unsafe fn registered_activation_factory(class_id: usize) -> Option<Result<usize, i32>> {
    let class = unsafe { activation_class_name(class_id) };
    let address = ACTIVATION_FACTORIES
        .lock()
        .unwrap()
        .classes
        .get(class)
        .map(|&(_, address)| address)?;
    let callback: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
        unsafe { std::mem::transmute(address) };
    let mut factory = 0;
    let status = unsafe { callback(class_id, &mut factory) };
    Some(if status < 0 {
        Err(status)
    } else if factory == 0 {
        Err(0x8000_4005u32 as i32) // E_FAIL
    } else {
        Ok(factory)
    })
}

unsafe fn release_activation_factory(factory: usize, table: *const usize) {
    let release: unsafe extern "win64" fn(usize) -> u32 =
        unsafe { std::mem::transmute(*table.add(2)) };
    unsafe { release(factory) };
}

pub unsafe extern "win64" fn RoGetActivationFactory(
    class_id: usize,
    iid: *const u8,
    factory: *mut usize,
) -> i32 {
    if factory.is_null() || iid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { factory.write_unaligned(0) };
    if let Some(registered) = unsafe { registered_activation_factory(class_id) } {
        let factory_object = match registered {
            Ok(value) => value,
            Err(status) => return status,
        };
        let table = unsafe { *(factory_object as *const *const usize) };
        let query: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
            unsafe { std::mem::transmute(*table) };
        let status = unsafe { query(factory_object, iid, factory) };
        unsafe { release_activation_factory(factory_object, table) };
        return status;
    }
    #[cfg(target_os = "linux")]
    {
        let mut length = 0;
        let data = unsafe { WindowsGetStringRawBuffer(class_id, &mut length) };
        let name = unsafe { std::slice::from_raw_parts(data, length as usize) };
        if ui_settings::is_class(name) {
            return unsafe { ui_settings::get_factory(iid, factory) };
        }
    }
    0x8004_0154u32 as i32 // REGDB_E_CLASSNOTREG (triggers classic Win32 fallback in Notepad)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RoActivateInstance(class_id: usize, instance: *mut usize) -> i32 {
    if instance.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { instance.write_unaligned(0) };
    if let Some(registered) = unsafe { registered_activation_factory(class_id) } {
        let factory = match registered {
            Ok(value) => value,
            Err(status) => return status,
        };
        let table = unsafe { *(factory as *const *const usize) };
        let activate: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
            unsafe { std::mem::transmute(*table.add(6)) };
        let status = unsafe { activate(factory, instance) };
        unsafe { release_activation_factory(factory, table) };
        return status;
    }
    let mut length = 0;
    let data = unsafe { WindowsGetStringRawBuffer(class_id, &mut length) };
    let name = unsafe { std::slice::from_raw_parts(data, length as usize) };
    if ui_settings::is_class(name) {
        return unsafe { ui_settings::activate(0, instance) };
    }
    0x8004_0154u32 as i32 // REGDB_E_CLASSNOTREG
}

pub unsafe extern "win64" fn RoGetApartmentIdentifier(output: *mut u64) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    // Mead allocates one token per STA and one shared token for the MTA.
    let mut token = 0;
    let status = unsafe { CoGetContextToken(&mut token) };
    if status == 0 {
        unsafe { output.write_unaligned(token as u64) };
    }
    status
}

pub unsafe extern "win64" fn RoRegisterForApartmentShutdown(
    callback: usize,
    identifier: *mut u64,
    cookie: *mut usize,
) -> i32 {
    if callback == 0 || identifier.is_null() || cookie.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let callback = unsafe { ApartmentShutdownCallback::add_ref(callback) };
    let mut token = 0;
    let status = unsafe { RoGetApartmentIdentifier(&mut token) };
    if status != 0 {
        return status;
    }
    let mut apartments = APARTMENTS.lock().unwrap();
    let is_current_sta = APARTMENT.try_with(|registration| {
        registration.borrow().as_ref().is_some_and(|registration| {
            registration.sta && u64::from(registration.token) == token
        })
    }).unwrap_or(false);
    if !is_current_sta && (!apartments.mta_active() || u64::from(apartments.mta_token) != token) {
        drop(apartments);
        return 0x8004_01f0u32 as i32;
    }
    let key = apartments.next_shutdown_cookie;
    let Some(next) = key.checked_add(1) else {
        drop(apartments);
        return 0x8007_000eu32 as i32;
    };
    apartments.next_shutdown_cookie = next;
    apartments.shutdown.insert(key, (token as u32, callback));
    unsafe {
        identifier.write_unaligned(token);
        cookie.write_unaligned(key);
    }
    0
}

pub extern "win64" fn RoUnregisterForApartmentShutdown(cookie: usize) -> i32 {
    let removed = APARTMENTS.lock().unwrap().shutdown.remove(&cookie);
    if removed.is_some() {
        0
    } else {
        0x8007_0057u32 as i32
    }
}

pub extern "win64" fn RoInitialize(init_type: u32) -> i32 {
    let model = match init_type {
        0 => 2, // RO_INIT_SINGLETHREADED
        1 => 0, // RO_INIT_MULTITHREADED
        _ => return 0x8007_0057u32 as i32,
    };
    CoInitializeEx(std::ptr::null_mut(), model)
}

pub extern "win64" fn RoUninitialize() {
    CoUninitialize();
}

pub extern "win64" fn DelayLoadFailureHook(_dll_name: *const u8, _proc_name: *const u8) -> usize {
    0
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn PSGetPropertyDescriptionListFromString(
    _prop_list: *const u16,
    _riid: *const u8,
    ppv: *mut usize,
) -> i32 {
    if !ppv.is_null() {
        ppv.write(0);
    }
    0x8000_4002u32 as i32
}

/// Decode the supported scalar and string-vector PROPVARIANT types.
pub unsafe fn propvariant_text(variant: *const u8, x86: bool) -> Result<Vec<u16>, i32> {
    if variant.is_null() {
        return Err(0x8007_0057u32 as i32);
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let data = unsafe { variant.add(8) };
    let pointer = |input: *const u8| {
        if x86 { unsafe { input.cast::<u32>().read_unaligned() as usize } }
        else { unsafe { input.cast::<usize>().read_unaligned() } }
    };
    let wide = |address: usize, bstr: bool| -> Vec<u16> {
        let text = address as *const u16;
        if text.is_null() {
            return Vec::new();
        }
        let mut result = Vec::new();
        if bstr {
            let count = unsafe { automation::SysStringLen(text) } as usize;
            result.extend((0..count).map(|index| unsafe { text.add(index).read_unaligned() }));
        } else {
            loop {
                let unit = unsafe { text.add(result.len()).read_unaligned() };
                if unit == 0 { break; }
                result.push(unit);
            }
        }
        result
    };
    let numeric = match kind {
        0 | 1 => return Ok(Vec::new()), // VT_EMPTY, VT_NULL
        8 | 31 => return Ok(wide(pointer(data), kind == 8)),
        0x1008 | 0x101f => {
            let count = unsafe { data.cast::<u32>().read_unaligned() } as usize;
            let width = if x86 { 4 } else { 8 };
            let entries = pointer(unsafe { data.add(width) }) as *const u8;
            if count != 0 && entries.is_null() {
                return Err(0x8007_0057u32 as i32);
            }
            let mut result = Vec::new();
            for index in 0..count {
                if index != 0 { result.extend([59, 32]); }
                result.extend(wide(pointer(unsafe { entries.add(index * width) }), kind == 0x1008));
            }
            return Ok(result);
        }
        72 => { // VT_CLSID
            let address = pointer(data) as *const u8;
            let mut text = [0; 39];
            return if unsafe { StringFromGUID2(address, text.as_mut_ptr(), 39) } != 0 {
                Ok(text[..38].to_vec())
            } else { Ok(Vec::new()) };
        }
        16 => unsafe { data.cast::<i8>().read().to_string() },
        17 => unsafe { data.read().to_string() },
        2 => unsafe { data.cast::<i16>().read_unaligned().to_string() },
        18 => unsafe { data.cast::<u16>().read_unaligned().to_string() },
        3 | 22 => unsafe { data.cast::<i32>().read_unaligned().to_string() },
        19 | 23 => unsafe { data.cast::<u32>().read_unaligned().to_string() },
        20 => unsafe { data.cast::<i64>().read_unaligned().to_string() },
        21 => unsafe { data.cast::<u64>().read_unaligned().to_string() },
        _ => return Err(0x8002_0005u32 as i32), // DISP_E_TYPEMISMATCH
    };
    Ok(numeric.encode_utf16().collect())
}

unsafe fn propvariant_scalar_string(variant: *const u8, kind: u16, x86: bool) -> String {
    if kind != 30 {
        let units = unsafe { propvariant_text(variant, x86) }.unwrap();
        return String::from_utf16_lossy(&units);
    }
    let data = unsafe { variant.add(8) };
    let address = if x86 {
        unsafe { data.cast::<u32>().read_unaligned() as usize }
    } else {
        unsafe { data.cast::<usize>().read_unaligned() }
    };
    if address == 0 {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(address as *const std::ffi::c_char) }
        .to_string_lossy().into_owned()
}

pub unsafe fn propvariant_to_boolean(variant: *const u8, out: *mut i32, x86: bool) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_unaligned(0) };
    if variant.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let data = unsafe { variant.add(8) };
    let boolean = match kind {
        4 => unsafe { data.cast::<f32>().read_unaligned() != 0.0 },
        5 => unsafe { data.cast::<f64>().read_unaligned() != 0.0 },
        11 => unsafe { data.cast::<i16>().read_unaligned() == -1 },
        8 | 30 | 31 => {
            let text = unsafe { propvariant_scalar_string(variant, kind, x86) };
            let text = text.trim();
            if text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("#TRUE#") {
                true
            } else if text.eq_ignore_ascii_case("false") || text.eq_ignore_ascii_case("#FALSE#") {
                false
            } else if let Ok(number) = text.parse::<i128>() {
                number != 0
            } else {
                return 0x8002_0005u32 as i32;
            }
        }
        _ => {
            let mut number = 0i128;
            let status = unsafe { propvariant_to_integer(variant, &mut number, x86) };
            if status < 0 {
                return status;
            }
            number != 0
        }
    };
    unsafe { out.write_unaligned(i32::from(boolean)) };
    0
}

pub unsafe fn propvariant_boolean_with_default(variant: *const u8, default: i32, x86: bool) -> i32 {
    let mut result = 0;
    if !variant.is_null() && unsafe { variant.cast::<u16>().read_unaligned() } != 0
        && unsafe { propvariant_to_boolean(variant, &mut result, x86) } == 0
    {
        result
    } else {
        default
    }
}

pub unsafe extern "win64" fn PropVariantToBoolean(variant: *const u8, out: *mut i32) -> i32 {
    unsafe { propvariant_to_boolean(variant, out, false) }
}

pub unsafe extern "win64" fn PropVariantToBooleanWithDefault(variant: *const u8, default: i32) -> i32 {
    unsafe { propvariant_boolean_with_default(variant, default, false) }
}

pub unsafe fn propvariant_to_double(variant: *const u8, out: *mut f64, x86: bool) -> i32 {
    if variant.is_null() || out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let data = unsafe { variant.add(8) };
    let result = match kind {
        4 => Ok(f64::from(unsafe { data.cast::<f32>().read_unaligned() })),
        5 => Ok(unsafe { data.cast::<f64>().read_unaligned() }),
        8 | 30 | 31 => unsafe { propvariant_scalar_string(variant, kind, x86) }
            .trim().parse::<f64>().map_err(|_| 0x8002_0005u32 as i32)
            .and_then(|number| number.is_finite().then_some(number).ok_or(0x8007_0216u32 as i32)),
        _ => {
            let mut number = 0i128;
            let status = unsafe { propvariant_to_integer(variant, &mut number, x86) };
            if status < 0 { Err(status) } else { Ok(number as f64) }
        }
    };
    match result {
        Ok(number) => {
            unsafe { out.write_unaligned(number) };
            0
        }
        Err(status) => {
            unsafe { out.write_unaligned(0.0) };
            status
        }
    }
}

pub unsafe fn propvariant_double_with_default(variant: *const u8, default: f64, x86: bool) -> f64 {
    let mut result = 0.0;
    if !variant.is_null() && unsafe { variant.cast::<u16>().read_unaligned() } != 0
        && unsafe { propvariant_to_double(variant, &mut result, x86) } == 0
    {
        result
    } else {
        default
    }
}

pub unsafe extern "win64" fn PropVariantToDouble(variant: *const u8, out: *mut f64) -> i32 {
    unsafe { propvariant_to_double(variant, out, false) }
}

pub unsafe extern "win64" fn PropVariantToDoubleWithDefault(variant: *const u8, default: f64) -> f64 {
    unsafe { propvariant_double_with_default(variant, default, false) }
}

pub unsafe fn propvariant_to_integer<T: TryFrom<i128> + Default>(
    variant: *const u8, out: *mut T, x86: bool,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const MISMATCH: i32 = 0x8002_0005u32 as i32;
    const OVERFLOW: i32 = 0x8007_0216u32 as i32;
    if variant.is_null() || out.is_null() {
        return INVALID;
    }
    let data = unsafe { variant.add(8) };
    macro_rules! read {
        ($type:ty) => { unsafe { data.cast::<$type>().read_unaligned() } };
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let number = match kind {
        0 => 0,
        2 | 11 => i128::from(read!(i16)),
        3 | 22 => i128::from(read!(i32)),
        16 => i128::from(read!(i8)),
        17 => i128::from(read!(u8)),
        18 => i128::from(read!(u16)),
        19 | 23 => i128::from(read!(u32)),
        20 => i128::from(read!(i64)),
        21 => i128::from(read!(u64)),
        4 | 5 => {
            let float = if kind == 4 { f64::from(read!(f32)) } else { read!(f64) };
            if !float.is_finite() || float < i64::MIN as f64 || float >= 18_446_744_073_709_551_616.0 {
                unsafe { out.write_unaligned(T::default()) };
                return OVERFLOW;
            }
            float.trunc() as i128
        }
        8 | 30 | 31 => {
            let text = unsafe { propvariant_scalar_string(variant, kind, x86) };
            match text.trim().parse::<i128>() {
                Ok(number) => number,
                Err(error) => {
                    unsafe { out.write_unaligned(T::default()) };
                    return match error.kind() {
                        std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => OVERFLOW,
                        _ => MISMATCH,
                    };
                }
            }
        }
        _ => {
            unsafe { out.write_unaligned(T::default()) };
            return MISMATCH;
        }
    };
    match T::try_from(number) {
        Ok(value) => {
            unsafe { out.write_unaligned(value) };
            0
        }
        Err(_) => {
            unsafe { out.write_unaligned(T::default()) };
            OVERFLOW
        }
    }
}

macro_rules! propvariant_integer_exports {
    ($($name:ident: $type:ty),+ $(,)?) => {
        $(
            pub unsafe extern "win64" fn $name(variant: *const u8, out: *mut $type) -> i32 {
                unsafe { propvariant_to_integer(variant, out, false) }
            }
        )+
    };
}

propvariant_integer_exports!(
    PropVariantToInt16: i16, PropVariantToInt32: i32, PropVariantToInt64: i64,
    PropVariantToUInt16: u16, PropVariantToUInt32: u32, PropVariantToUInt64: u64,
);

pub unsafe fn propvariant_integer_with_default<T: TryFrom<i128> + Default>(
    variant: *const u8, default: T, x86: bool,
) -> T {
    if variant.is_null() || unsafe { variant.cast::<u16>().read_unaligned() } == 0 {
        return default;
    }
    let mut result = T::default();
    if unsafe { propvariant_to_integer(variant, &mut result, x86) } == 0 {
        result
    } else {
        default
    }
}

macro_rules! propvariant_default_exports {
    ($($name:ident: $type:ty),+ $(,)?) => {
        $(
            pub unsafe extern "win64" fn $name(variant: *const u8, default: $type) -> $type {
                unsafe { propvariant_integer_with_default(variant, default, false) }
            }
        )+
    };
}

propvariant_default_exports!(
    PropVariantToInt16WithDefault: i16,
    PropVariantToInt32WithDefault: i32,
    PropVariantToInt64WithDefault: i64,
    PropVariantToUInt16WithDefault: u16,
    PropVariantToUInt32WithDefault: u32,
    PropVariantToUInt64WithDefault: u64,
);

const FILETIME_TICKS_PER_DAY: u64 = 864_000_000_000;
const AUTOMATION_EPOCH_DAYS: i64 = 109_205;

pub unsafe fn init_filetime_variant(
    source: *const u64, out: *mut u8, x86: bool, property: bool,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if out.is_null() {
        return INVALID;
    }
    let ticks = (!source.is_null()).then(|| unsafe { source.read_unaligned() });
    unsafe { out.write_bytes(0, if x86 { 16 } else { 24 }) };
    let Some(ticks) = ticks else { return INVALID };
    let (kind, data) = if property {
        (64, ticks)
    } else {
        let days = ticks / FILETIME_TICKS_PER_DAY;
        if days > 3_067_670 { // The last day representable as an Automation date.
            return INVALID;
        }
        let days = days as i64 - AUTOMATION_EPOCH_DAYS;
        // SystemTimeToVariantTime omits subsecond precision.
        let seconds = ticks % FILETIME_TICKS_PER_DAY / 10_000_000;
        let fraction = seconds as f64 / 86_400.0;
        let date = days as f64 + if days < 0 { -fraction } else { fraction };
        (7, date.to_bits())
    };
    unsafe {
        out.cast::<u16>().write_unaligned(kind);
        out.add(8).cast::<u64>().write_unaligned(data);
    }
    0
}

pub unsafe extern "win64" fn InitPropVariantFromFileTime(source: *const u64, out: *mut u8) -> i32 {
    unsafe { init_filetime_variant(source, out, false, true) }
}

pub unsafe extern "win64" fn InitVariantFromFileTime(source: *const u64, out: *mut u8) -> i32 {
    unsafe { init_filetime_variant(source, out, false, false) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn PropVariantToFileTime(
    variant: *const u8, flags: u32, out: *mut u64,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const TYPE_MISMATCH: i32 = 0x8002_0005u32 as i32;
    const OVERFLOW: i32 = 0x8002_000au32 as i32;
    if variant.is_null() || out.is_null() || flags > 1 {
        return INVALID;
    }
    let data = unsafe { variant.add(8) };
    let ticks = match unsafe { variant.cast::<u16>().read_unaligned() } {
        64 => unsafe { data.cast::<u64>().read_unaligned() },
        7 => {
            let date = unsafe { data.cast::<f64>().read_unaligned() };
            if !(-109_206.0 < date && date < 2_958_466.0) {
                return OVERFLOW;
            }
            let days = AUTOMATION_EPOCH_DAYS + date.trunc() as i64;
            // The magnitude of the fractional part is the time of day, even before the epoch.
            let time = (date.fract().abs() * FILETIME_TICKS_PER_DAY as f64).round() as u64;
            days as u64 * FILETIME_TICKS_PER_DAY + time
        }
        0 => return INVALID,
        _ => return TYPE_MISMATCH,
    };
    let mut local = 0;
    let result = if flags == 1 {
        if unsafe { crate::kernel32::FileTimeToLocalFileTime(&ticks, &mut local) } == 0 {
            return INVALID;
        }
        local
    } else {
        ticks
    };
    unsafe { out.write_unaligned(result) };
    0
}

/// None denotes a null BSTR, which needs a guest-addressable empty string.
pub unsafe fn variant_borrowed_string(
    mut variant: *const u8,
    fallback: usize,
    x86: bool,
    property_variant: bool,
) -> Option<usize> {
    let pointer = |address: *const u8| unsafe {
        if x86 { address.cast::<u32>().read_unaligned() as usize }
        else { address.cast::<usize>().read_unaligned() }
    };
    if variant.is_null() {
        return Some(fallback);
    }
    let kind = |value: *const u8| unsafe { value.cast::<u16>().read_unaligned() };
    if !property_variant && kind(variant) == 0x400c { // VT_BYREF | VT_VARIANT
        variant = pointer(unsafe { variant.add(8) }) as *const u8;
        if variant.is_null() {
            return Some(fallback);
        }
    }
    let address = match kind(variant) {
        8 => pointer(unsafe { variant.add(8) }),
        31 if property_variant => {
            let string = pointer(unsafe { variant.add(8) });
            return Some(if string == 0 { fallback } else { string });
        }
        0x4008 if !property_variant => {
            let reference = pointer(unsafe { variant.add(8) }) as *const u8;
            if reference.is_null() { 0 } else { pointer(reference) }
        }
        _ => return Some(fallback),
    };
    (address != 0).then_some(address)
}

static EMPTY_VARIANT_STRING: [u16; 1] = [0];

pub unsafe extern "win64" fn PropVariantToStringWithDefault(
    variant: *const u8, fallback: *const u16,
) -> *const u16 {
    unsafe { variant_borrowed_string(variant, fallback as usize, false, true) }
        .map_or(EMPTY_VARIANT_STRING.as_ptr(), |value| value as *const u16)
}

pub unsafe extern "win64" fn VariantToStringWithDefault(
    variant: *const u8, fallback: *const u16,
) -> *const u16 {
    unsafe { variant_borrowed_string(variant, fallback as usize, false, false) }
        .map_or(EMPTY_VARIANT_STRING.as_ptr(), |value| value as *const u16)
}

pub unsafe fn variant_to_guid(
    variant: *const u8, out: *mut [u8; 16], x86: bool, property_variant: bool,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const MISMATCH: i32 = 0x8002_0005u32 as i32;
    if variant.is_null() || out.is_null() {
        return INVALID;
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let guid = match kind {
        0x2011 | 0x1011 if kind == 0x2011 || property_variant => {
            let (source, bytes) = match unsafe { byte_variant_data(variant, x86) } {
                Ok(data) => data,
                Err(status) => return status,
            };
            if bytes != 16 || source.is_null() {
                return INVALID;
            }
            unsafe { source.cast::<[u8; 16]>().read_unaligned() }
        }
        72 if property_variant => {
            let data = unsafe { variant.add(8) };
            let pointer = if x86 {
                unsafe { data.cast::<u32>().read_unaligned() as usize }
            } else {
                unsafe { data.cast::<usize>().read_unaligned() }
            };
            if pointer == 0 {
                return INVALID;
            }
            unsafe { (pointer as *const [u8; 16]).read_unaligned() }
        }
        8 | 31 if kind == 8 || property_variant => {
            let text = unsafe { propvariant_scalar_string(variant, kind, x86) };
            let Some(guid) = parse_com_guid(&text) else {
                unsafe { out.write_unaligned([0; 16]) };
                return if property_variant { INVALID } else { 0x8000_4005u32 as i32 };
            };
            guid
        }
        _ => return MISMATCH,
    };
    unsafe { out.write_unaligned(guid) };
    0
}

pub unsafe extern "win64" fn PropVariantToGUID(variant: *const u8, out: *mut [u8; 16]) -> i32 {
    unsafe { variant_to_guid(variant, out, false, true) }
}

pub unsafe extern "win64" fn VariantToGUID(variant: *const u8, out: *mut [u8; 16]) -> i32 {
    unsafe { variant_to_guid(variant, out, false, false) }
}

pub unsafe extern "win64" fn InitPropVariantFromCLSID(guid: *const [u8; 16], out: *mut u8) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_bytes(0, 24) };
    if guid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let copy = CoTaskMemAlloc(16) as *mut [u8; 16];
    if copy.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        copy.write_unaligned(guid.read_unaligned());
        out.add(8).cast::<usize>().write_unaligned(copy as usize);
        out.cast::<u16>().write_unaligned(72);
    }
    0
}

unsafe fn init_guid_string(guid: *const u8, out: *mut u8, property_variant: bool) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_bytes(0, 24) };
    if guid.is_null() {
        return 0x8000_4005u32 as i32;
    }
    let (text, kind) = if property_variant {
        (CoTaskMemAlloc(78) as *mut u16, 31)
    } else {
        (unsafe { automation::SysAllocStringLen(std::ptr::null(), 38) }, 8)
    };
    if text.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        StringFromGUID2(guid, text, 39);
        out.add(8).cast::<usize>().write_unaligned(text as usize);
        out.cast::<u16>().write_unaligned(kind);
    }
    0
}

pub unsafe extern "win64" fn InitPropVariantFromGUIDAsString(guid: *const u8, out: *mut u8) -> i32 {
    unsafe { init_guid_string(guid, out, true) }
}

pub unsafe extern "win64" fn InitVariantFromGUIDAsString(guid: *const u8, out: *mut u8) -> i32 {
    unsafe { init_guid_string(guid, out, false) }
}

unsafe fn init_plain_property_vector(
    source: *const u8, count: u32, out: *mut u8, kind: u16, size: usize,
) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_bytes(0, 24) };
    let Some(bytes) = (count as usize).checked_mul(size) else {
        return 0x8007_000eu32 as i32;
    };
    if bytes != 0 && source.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if bytes != 0 {
        let copy = CoTaskMemAlloc(bytes) as *mut u8;
        if copy.is_null() {
            return 0x8007_000eu32 as i32;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(source, copy, bytes);
            out.add(16).cast::<usize>().write_unaligned(copy as usize);
        }
    }
    unsafe {
        out.add(8).cast::<u32>().write_unaligned(count);
        out.cast::<u16>().write_unaligned(kind);
    }
    0
}

pub unsafe extern "win64" fn InitPropVariantFromBuffer(source: *const u8, bytes: u32, out: *mut u8) -> i32 {
    unsafe { init_plain_property_vector(source, bytes, out, 0x1011, 1) }
}

pub unsafe extern "win64" fn InitPropVariantFromFileTimeVector(
    source: *const u64, count: u32, out: *mut u8,
) -> i32 {
    unsafe { init_plain_property_vector(source.cast(), count, out, 0x1040, 8) }
}

pub unsafe extern "win64" fn InitPropVariantFromGUIDAsBuffer(guid: *const u8, out: *mut u8) -> i32 {
    unsafe { InitPropVariantFromBuffer(guid, 16, out) }
}

unsafe fn byte_variant_data(variant: *const u8, x86: bool) -> Result<(*const u8, usize), i32> {
    unsafe { variant_sequence_data(variant, x86, 17, 1) }
}

unsafe fn variant_layout_pointer(field: *const u8, x86: bool) -> *const u8 {
    if x86 {
        unsafe { field.cast::<u32>().read_unaligned() as usize as *const u8 }
    } else {
        unsafe { field.cast::<*const u8>().read_unaligned() }
    }
}

unsafe fn safearray_element_count(array: *const u8, x86: bool) -> Option<usize> {
    if array.is_null() {
        return None;
    }
    let dimensions = unsafe { array.cast::<u16>().read_unaligned() };
    if dimensions == 0 {
        return None;
    }
    let bound_offset = if x86 { 16 } else { 24 };
    (0..usize::from(dimensions)).try_fold(1usize, |count, dimension| {
        let bound = unsafe { array.add(bound_offset + dimension * 8).cast::<u32>().read_unaligned() };
        count.checked_mul(bound as usize)
    })
}

pub unsafe fn variant_element_count(variant: *const u8, x86: bool, property: bool) -> u32 {
    if variant.is_null() {
        return 0;
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let data = unsafe { variant.add(8) };
    if kind & 0x2000 != 0 {
        let mut array = unsafe { variant_layout_pointer(data, x86) };
        if kind & 0x4000 != 0 && !array.is_null() {
            array = unsafe { variant_layout_pointer(array, x86) };
        }
        return unsafe { safearray_element_count(array, x86) }
            .and_then(|count| u32::try_from(count).ok()).unwrap_or(0);
    }
    if property && kind & 0x1000 != 0 {
        return unsafe { data.cast::<u32>().read_unaligned() };
    }
    u32::from(!property || !matches!(kind, 0 | 1))
}

pub unsafe extern "win64" fn PropVariantGetElementCount(variant: *const u8) -> u32 {
    unsafe { variant_element_count(variant, false, true) }
}

pub unsafe extern "win64" fn VariantGetElementCount(variant: *const u8) -> u32 {
    unsafe { variant_element_count(variant, false, false) }
}

unsafe fn variant_sequence_data(
    variant: *const u8, x86: bool, base_type: u16, size: u32,
) -> Result<(*const u8, usize), i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let data = match kind {
        kind if kind == (0x1000 | base_type) => {
            let data = unsafe { variant.add(if x86 { 12 } else { 16 }) };
            let count = unsafe { variant.add(8).cast::<u32>().read_unaligned() };
            (unsafe { variant_layout_pointer(data, x86) }, count as usize)
        }
        kind if kind == (0x2000 | base_type) => {
            let array = unsafe { variant_layout_pointer(variant.add(8), x86) };
            if array.is_null() {
                return Err(INVALID);
            }
            let element_size = unsafe { array.add(4).cast::<u32>().read_unaligned() };
            if element_size != size {
                return Err(INVALID);
            }
            let count = unsafe { safearray_element_count(array, x86) }.ok_or(INVALID)?;
            let data_offset = if x86 { 12 } else { 16 };
            (unsafe { variant_layout_pointer(array.add(data_offset), x86) }, count)
        }
        _ => return Err(INVALID),
    };
    Ok(data)
}

pub unsafe fn propvariant_get_filetime_elem(
    variant: *const u8, index: u32, out: *mut u64, x86: bool,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if variant.is_null() || out.is_null() {
        return INVALID;
    }
    let (source, count) = if unsafe { variant.cast::<u16>().read_unaligned() } == 64 {
        (unsafe { variant.add(8) }, 1)
    } else {
        match unsafe { variant_sequence_data(variant, x86, 64, 8) } {
            Ok(sequence) => sequence,
            Err(status) => return status,
        }
    };
    if source.is_null() || index as usize >= count {
        return INVALID;
    }
    unsafe { out.write_unaligned(source.cast::<u64>().add(index as usize).read_unaligned()) };
    0
}

pub unsafe extern "win64" fn PropVariantGetFileTimeElem(
    variant: *const u8, index: u32, out: *mut u64,
) -> i32 {
    unsafe { propvariant_get_filetime_elem(variant, index, out, false) }
}

unsafe fn filetime_vector(variant: *const u8, x86: bool) -> Result<(*const u64, u32), i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if variant.is_null() || unsafe { variant.cast::<u16>().read_unaligned() } != 0x1040 {
        return Err(INVALID);
    }
    let (data, count) = unsafe { variant_sequence_data(variant, x86, 64, 8) }?;
    if count != 0 && data.is_null() {
        return Err(INVALID);
    }
    Ok((data.cast(), count as u32))
}

pub unsafe fn propvariant_to_filetime_vector(
    variant: *const u8, out: *mut u64, capacity: u32, count: *mut u32, x86: bool,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const BUFFER_TOO_SMALL: i32 = 0x8002_8016u32 as i32;
    if count.is_null() {
        return INVALID;
    }
    unsafe { count.write_unaligned(0) };
    let (source, length) = match unsafe { filetime_vector(variant, x86) } {
        Ok(vector) => vector,
        Err(status) => return status,
    };
    if length > capacity {
        return BUFFER_TOO_SMALL;
    }
    if length != 0 {
        if out.is_null() {
            return INVALID;
        }
        unsafe { std::ptr::copy(source.cast::<u8>(), out.cast::<u8>(), length as usize * 8) };
    }
    unsafe { count.write_unaligned(length) };
    0
}

pub unsafe extern "win64" fn PropVariantToFileTimeVector(
    variant: *const u8, out: *mut u64, capacity: u32, count: *mut u32,
) -> i32 {
    unsafe { propvariant_to_filetime_vector(variant, out, capacity, count, false) }
}

pub unsafe fn propvariant_to_filetime_vector_alloc(
    variant: *const u8, out: *mut u8, count: *mut u32, x86: bool,
    allocate: impl FnOnce(usize) -> usize,
) -> i32 {
    if out.is_null() || count.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe {
        out.write_bytes(0, if x86 { 4 } else { 8 });
        count.write_unaligned(0);
    }
    let (source, length) = match unsafe { filetime_vector(variant, x86) } {
        Ok(vector) => vector,
        Err(status) => return status,
    };
    if length == 0 {
        return 0;
    }
    let bytes = length as usize * 8;
    let address = allocate(bytes);
    if address == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(source.cast::<u8>(), address as *mut u8, bytes);
        if x86 {
            out.cast::<u32>().write_unaligned(address as u32);
        } else {
            out.cast::<usize>().write_unaligned(address);
        }
        count.write_unaligned(length);
    }
    0
}

pub unsafe extern "win64" fn PropVariantToFileTimeVectorAlloc(
    variant: *const u8, out: *mut usize, count: *mut u32,
) -> i32 {
    unsafe { propvariant_to_filetime_vector_alloc(variant, out.cast(), count, false, |bytes| CoTaskMemAlloc(bytes)) }
}

pub unsafe fn propvariant_to_buffer(variant: *const u8, out: *mut u8, bytes: u32, x86: bool) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const FAIL: i32 = 0x8000_4005u32 as i32;
    if variant.is_null() || (bytes != 0 && out.is_null()) {
        return INVALID;
    }
    let (source, available) = match unsafe { byte_variant_data(variant, x86) } {
        Ok(data) => data,
        Err(status) => return status,
    };
    if bytes as usize > available {
        return FAIL;
    }
    if bytes != 0 {
        if source.is_null() {
            return INVALID;
        }
        unsafe { std::ptr::copy(source, out, bytes as usize) };
    }
    0
}

pub unsafe extern "win64" fn PropVariantToBuffer(variant: *const u8, out: *mut u8, bytes: u32) -> i32 {
    unsafe { propvariant_to_buffer(variant, out, bytes, false) }
}

pub unsafe fn variant_to_buffer(variant: *const u8, out: *mut u8, bytes: u32, x86: bool) -> i32 {
    if variant.is_null() || unsafe { variant.cast::<u16>().read_unaligned() } != 0x2011 {
        return 0x8007_0057u32 as i32;
    }
    unsafe { propvariant_to_buffer(variant, out, bytes, x86) }
}

pub unsafe extern "win64" fn VariantToBuffer(variant: *const u8, out: *mut u8, bytes: u32) -> i32 {
    unsafe { variant_to_buffer(variant, out, bytes, false) }
}

pub unsafe extern "win64" fn PropVariantToStringAlloc(variant: *const u8, out: *mut usize) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_unaligned(0) };
    let units = match unsafe { propvariant_text(variant, false) } {
        Ok(units) => units,
        Err(status) => return status,
    };
    let address = CoTaskMemAlloc((units.len() + 1) * 2);
    if address == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
        (address as *mut u16).add(units.len()).write(0);
        out.write_unaligned(address);
    }
    0
}

pub unsafe fn propvariant_to_string(variant: *const u8, out: *mut u16, capacity: u32, x86: bool) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if capacity != 0 {
        unsafe { out.write_unaligned(0) };
    }
    let units = match unsafe { propvariant_text(variant, x86) } {
        Ok(units) => units,
        Err(status) => return status,
    };
    if units.len() >= capacity as usize {
        return 0x8007_007au32 as i32;
    }
    for (index, unit) in units.into_iter().chain([0]).enumerate() {
        unsafe { out.add(index).write_unaligned(unit) };
    }
    0
}

pub unsafe extern "win64" fn PropVariantToString(variant: *const u8, out: *mut u16, capacity: u32) -> i32 {
    unsafe { propvariant_to_string(variant, out, capacity, false) }
}

pub unsafe extern "win64" fn InitPropVariantFromStringVector(
    strings: *const *const u16, count: u32, out: *mut u8,
) -> i32 {
    if out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { out.write_bytes(0, 24) };
    let (result, count) = match unsafe { copy_variant_strings(strings, count, false) } {
        Ok(values) => values,
        Err(status) => return status,
    };
    let result = if count == 0 { CoTaskMemAlloc(1) } else { result };
    if result == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        out.cast::<u16>().write_unaligned(0x101f);
        out.add(8).cast::<u32>().write_unaligned(count);
        out.add(16).cast::<usize>().write_unaligned(result);
    }
    0
}

pub unsafe extern "win64" fn PropVariantToStringVectorAlloc(
    variant: *const u8, out: *mut usize, count_out: *mut u32,
) -> i32 {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if !count_out.is_null() {
        unsafe { count_out.write_unaligned(0) };
    }
    if variant.is_null() || out.is_null() || count_out.is_null() {
        return INVALID;
    }
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let result = match kind {
        0x101f | 0x1008 => { // VT_VECTOR | VT_LPWSTR or VT_BSTR
            let count = unsafe { variant.add(8).cast::<u32>().read_unaligned() };
            let values = unsafe { variant.add(16).cast::<*const *const u16>().read_unaligned() };
            unsafe { copy_variant_strings(values, count, kind == 0x1008) }
        }
        #[cfg(target_os = "linux")]
        0x2008 => { // VT_ARRAY | VT_BSTR
            let array = unsafe { variant.add(8).cast::<*mut automation_array::SafeArray>().read_unaligned() };
            unsafe { copy_variant_string_array(array) }
        }
        _ => Err(INVALID),
    };
    match result {
        Ok((strings, count)) => {
            unsafe {
                out.write_unaligned(strings);
                count_out.write_unaligned(count);
            }
            0
        }
        Err(status) => status,
    }
}

unsafe fn copy_variant_strings(values: *const *const u16, count: u32, bstr: bool) -> Result<(usize, u32), i32> {
    const INVALID: i32 = 0x8007_0057u32 as i32;
    const OOM: i32 = 0x8007_000eu32 as i32;
    if count == 0 {
        return Ok((0, 0));
    }
    if values.is_null() {
        return Err(INVALID);
    }
    let size = (count as usize).checked_mul(std::mem::size_of::<usize>()).ok_or(OOM)?;
    let result = CoTaskMemAlloc(size) as *mut usize;
    if result.is_null() {
        return Err(OOM);
    }
    for index in 0..count as usize {
        let source = unsafe { values.add(index).read_unaligned() };
        let units = if source.is_null() {
            0
        } else if bstr {
            (unsafe { automation::SysStringLen(source) }) as usize
        } else {
            let mut len = 0;
            while unsafe { source.add(len).read_unaligned() } != 0 {
                len += 1;
            }
            len
        };
        let destination = units.checked_add(1).and_then(|length| length.checked_mul(2))
            .map_or(0, |bytes| CoTaskMemAlloc(bytes)) as *mut u16;
        if destination.is_null() {
            for allocated in 0..index {
                CoTaskMemFree(unsafe { result.add(allocated).read() } as *mut u8);
            }
            CoTaskMemFree(result.cast());
            return Err(OOM);
        }
        unsafe {
            if units != 0 {
                std::ptr::copy_nonoverlapping(source.cast::<u8>(), destination.cast::<u8>(), units * 2);
            }
            destination.add(units).write(0);
            result.add(index).write(destination as usize);
        }
    }
    Ok((result as usize, count))
}

#[cfg(target_os = "linux")]
unsafe fn copy_variant_string_array(array: *mut automation_array::SafeArray) -> Result<(usize, u32), i32> {
    use automation_array::{SafeArrayAccessData, SafeArrayGetDim, SafeArrayGetLBound, SafeArrayGetUBound, SafeArrayUnaccessData};
    if unsafe { SafeArrayGetDim(array) } != 1 {
        return Err(0x8007_0057u32 as i32);
    }
    let mut lower = 0;
    let mut upper = 0;
    for status in unsafe { [SafeArrayGetLBound(array, 1, &mut lower), SafeArrayGetUBound(array, 1, &mut upper)] } {
        if status < 0 {
            return Err(status);
        }
    }
    let count = u32::try_from((i64::from(upper) - i64::from(lower) + 1).max(0))
        .map_err(|_| 0x8007_0057u32 as i32)?;
    let mut values = std::ptr::null_mut();
    let status = unsafe { SafeArrayAccessData(array, &mut values) };
    if status < 0 {
        return Err(status);
    }
    let result = unsafe { copy_variant_strings(values.cast(), count, true) };
    unsafe { SafeArrayUnaccessData(array) };
    result
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn propvariant_string_vectors_are_independent_copies() {
    use automation_array::{SafeArrayCreateVector, SafeArrayDestroy, SafeArrayPutElement};
    let mut variant = [0u8; 24];
    unsafe {
        let input = [65u16, 0, 66];
        let bstr = automation::SysAllocStringLen(input.as_ptr(), input.len() as u32);
        assert!(!bstr.is_null());
        let values = [bstr, std::ptr::null_mut()];
        let array = SafeArrayCreateVector(8, -3, 2);
        assert!(!array.is_null());
        assert_eq!(SafeArrayPutElement(array, &-3, bstr.cast()), 0);
        let mut strings = 0;
        let mut count = 0;
        for kind in [0x1008u16, 0x2008] {
            variant[..2].copy_from_slice(&kind.to_le_bytes());
            if kind == 0x1008 {
                variant[8..12].copy_from_slice(&2u32.to_le_bytes());
                variant[16..24].copy_from_slice(&(values.as_ptr() as usize).to_le_bytes());
            } else {
                variant[8..16].copy_from_slice(&(array as usize).to_le_bytes());
            }
            assert_eq!(PropVariantToStringVectorAlloc(variant.as_ptr(), &mut strings, &mut count), 0);
            assert_eq!(count, 2);
            let [first, second] = (strings as *const [*mut u16; 2]).read();
            assert_ne!(first, bstr);
            assert_eq!(std::slice::from_raw_parts(first, 4), &[65, 0, 66, 0]);
            assert_eq!(second.read(), 0);
            CoTaskMemFree(first.cast());
            CoTaskMemFree(second.cast());
            CoTaskMemFree(strings as *mut u8);
        }
        assert_eq!(SafeArrayDestroy(array), 0);
        automation::SysFreeString(bstr);
        let text = [67u16, 0];
        let input = [text.as_ptr()];
        assert_eq!(InitPropVariantFromStringVector(input.as_ptr(), 1, variant.as_mut_ptr()), 0);
        let vector = u64::from_le_bytes(variant[16..24].try_into().unwrap()) as *const usize;
        let copy = vector.read() as *const u16;
        assert_ne!(copy, text.as_ptr());
        assert_eq!(std::slice::from_raw_parts(copy, 2), text);
        let mut formatted = [0xaaaau16; 3];
        assert_eq!(PropVariantToString(variant.as_ptr(), formatted.as_mut_ptr(), 1), 0x8007_007au32 as i32);
        assert_eq!(formatted, [0, 0xaaaa, 0xaaaa]);
        assert_eq!(PropVariantToString(variant.as_ptr(), formatted.as_mut_ptr(), 2), 0);
        assert_eq!(formatted, [67, 0, 0xaaaa]);
        assert_eq!(PropVariantClear(variant.as_mut_ptr()), 0);
        assert_eq!(variant, [0; 24]);
        variant.fill(0);
        assert_eq!(PropVariantToStringVectorAlloc(variant.as_ptr(), &mut strings, &mut count), 0x8007_0057u32 as i32);
        assert_eq!((strings, count), (0, 0));
    }
}

#[cfg(not(target_os = "linux"))]
pub extern "win64" fn OpenPrinterW(
    _printer_name: *mut u16,
    _ph_printer: *mut usize,
    _default: *const u8,
) -> i32 {
    0
}

pub extern "win64" fn GetPrinterDriverW(
    _hprinter: usize,
    _env: *mut u16,
    _level: u32,
    _driver_info: *mut u8,
    _cb_buf: u32,
    _pcb_needed: *mut u32,
) -> i32 {
    0
}

#[cfg(not(target_os = "linux"))]
pub extern "win64" fn ClosePrinter(_hprinter: usize) -> i32 {
    1
}

pub unsafe extern "win64" fn FindMimeFromData(
    _pbc: usize,
    _url: *const u16,
    _buffer: *const u8,
    _size: u32,
    _mime_proposed: *const u16,
    _mime_flags: u32,
    ppwz_mime_out: *mut *mut u16,
    _reserved: u32,
) -> i32 {
    if !ppwz_mime_out.is_null() {
        ppwz_mime_out.write(std::ptr::null_mut());
    }
    0x8000_4005u32 as i32
}


#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CoLockObjectExternal(
    object: usize,
    lock: i32,
    _last_unlock_releases: i32,
) -> i32 {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    type ExternalLocks = HashMap<(usize, usize), Vec<bind_context::GuestObject>>;
    static LOCKS: LazyLock<Mutex<ExternalLocks>> = LazyLock::new(|| Mutex::new(HashMap::new()));

    let mut context = 0;
    let status = unsafe { CoGetContextToken(&mut context) };
    if status < 0 {
        return status;
    }
    if object == 0 {
        return 0x8007_0057u32 as i32;
    }
    const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
    let identity = match unsafe { site::query(object, IUNKNOWN) } {
        Ok(identity) => identity,
        Err(error) => return error,
    };
    let key = (context, identity.0);
    if lock != 0 {
        LOCKS.lock().unwrap().entry(key).or_default().push(identity);
    } else {
        let previous = {
            let mut locks = LOCKS.lock().unwrap();
            let previous = locks.get_mut(&key).and_then(Vec::pop);
            if locks.get(&key).is_some_and(Vec::is_empty) {
                locks.remove(&key);
            }
            previous
        };
        // Release may reenter COM. Keep it outside the registry lock.
        drop(previous);
    }
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn OleGetClipboard(output: *mut usize) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { output.write_unaligned(0) };
    let mut context = 0;
    let status = unsafe { CoGetContextToken(&mut context) };
    if status < 0 {
        return status;
    }
    let Some(formats) = crate::user32::clipboard_snapshot() else {
        return 0x8007_0005u32 as i32; // E_ACCESSDENIED
    };
    unsafe { output.write_unaligned(drop_data::create_data_object(formats)) };
    0
}

#[cfg(target_os = "linux")]
thread_local! {
    // Keep the reference in its publishing apartment. Explicit COM teardown
    // releases it before the host thread destroys its local runtime state.
    static OLE_CLIPBOARD_OWNER: std::cell::Cell<Option<(u64, usize)>> = const {
        std::cell::Cell::new(None)
    };
}

#[cfg(target_os = "linux")]
fn release_ole_clipboard_owner() {
    if let Some((_, identity)) = OLE_CLIPBOARD_OWNER.with(std::cell::Cell::take) {
        drop(bind_context::GuestObject(identity));
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn OleSetClipboard(object: usize) -> i32 {
    let mut context = 0;
    let status = unsafe { CoGetContextToken(&mut context) };
    if status < 0 {
        return status;
    }
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_WRITE_CLIPBOARD) {
        return 0x8007_0005u32 as i32;
    }
    let formats = if object == 0 {
        Default::default()
    } else {
        match unsafe { drop_data::snapshot_global_formats(object) } {
            Ok(formats) => formats,
            Err(error) => return error,
        }
    };
    const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
    let identity = if object == 0 {
        None
    } else {
        match unsafe { query_guest_interface(object, IUNKNOWN) } {
            Ok(identity) => Some(identity),
            Err(error) => return error,
        }
    };
    let generation = crate::user32::replace_clipboard(formats);
    let owner = identity.map(|identity| {
        let identity = std::mem::ManuallyDrop::new(identity);
        (generation, identity.0)
    });
    let previous = OLE_CLIPBOARD_OWNER.with(|slot| slot.replace(owner));
    if let Some((_, identity)) = previous {
        drop(bind_context::GuestObject(identity));
    }
    0
}

#[cfg(target_os = "linux")]
pub extern "win64" fn OleFlushClipboard() -> i32 {
    let mut context = 0;
    // OleSetClipboard already renders the supported formats into owned storage.
    let status = unsafe { CoGetContextToken(&mut context) };
    if status >= 0 {
        release_ole_clipboard_owner();
    }
    status
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn OleIsCurrentClipboard(object: usize) -> i32 {
    let mut context = 0;
    let status = unsafe { CoGetContextToken(&mut context) };
    if status < 0 {
        return status;
    }
    let Some((generation, owner)) = OLE_CLIPBOARD_OWNER.with(std::cell::Cell::get) else {
        return 1; // S_FALSE
    };
    if crate::user32::clipboard_generation() != generation {
        release_ole_clipboard_owner();
        return 1;
    }
    if object == 0 {
        return 1;
    }
    const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
    let Ok(identity) = (unsafe { query_guest_interface(object, IUNKNOWN) }) else {
        return 1;
    };
    i32::from(identity.0 != owner || crate::user32::clipboard_generation() != generation)
}

#[cfg(target_os = "linux")]
unsafe fn query_guest_interface(object: usize, iid: u128) -> Result<bind_context::GuestObject, i32> {
    let table = unsafe { (object as *const *const usize).read() };
    let mut interface = 0usize;
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.read(), object, &iid as *const u128 as usize,
            &mut interface as *mut usize as usize, 0,
        )
    } as i32;
    if status < 0 {
        return Err(status);
    }
    if interface == 0 {
        return Err(0x8000_4003u32 as i32);
    }
    Ok(bind_context::GuestObject(interface))
}

#[cfg(target_os = "linux")]
unsafe fn with_runnable_object(
    object: usize,
    operation: impl FnOnce(&bind_context::GuestObject) -> i32,
) -> i32 {
    if object == 0 {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    const IID: u128 = 0x46000000000000c00000000000000126;
    match unsafe { query_guest_interface(object, IID) } {
        Ok(runnable) => operation(&runnable),
        Err(_) => 0, // Objects without IRunnableObject require no activation.
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn MFGetService(
    object: usize,
    service: *const u128,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    const POINTER: i32 = 0x8000_4003u32 as i32;
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if object == 0 || service.is_null() || iid.is_null() {
        return POINTER;
    }
    const IMF_GET_SERVICE: u128 = 0xf7f68c2a47dd30a9415a4383fa993888;
    let provider = match unsafe { query_guest_interface(object, IMF_GET_SERVICE) } {
        Ok(provider) => provider,
        Err(error) => return error,
    };
    let vtable = unsafe { (provider.0 as *const *const usize).read() };
    unsafe {
        crate::user32::call_guest_win64(
            vtable.add(3).read(),
            provider.0,
            service as usize,
            iid as usize,
            output as usize,
        ) as i32
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CoDisconnectObject(object: usize, reserved: u32) -> i32 {
    if object == 0 {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    const IMARSHAL: u128 = 0x46000000000000c00000000000000003;
    if let Ok(marshal) = unsafe { query_guest_interface(object, IMARSHAL) } {
        return unsafe { marshal.call(8, reserved as usize) as i32 };
    }
    if COM_STATE.with(|state| state.get().0 == 0) {
        return 0x8004_01f0u32 as i32; // CO_E_NOTINITIALIZED
    }
    // Standard cross-apartment proxies are not created by this backend.
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn OleRun(object: usize) -> i32 {
    unsafe { with_runnable_object(object, |runnable| runnable.call(4, 0) as i32) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn OleLockRunning(object: usize, lock: i32, last_unlock_closes: i32) -> i32 {
    unsafe {
        with_runnable_object(object, |runnable| {
            let table = (runnable.0 as *const *const usize).read();
            crate::user32::call_guest_win64(
                table.add(6).read(), runnable.0, lock as usize, last_unlock_closes as usize, 0,
            ) as i32
        })
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn OleInitialize(reserved: *mut u8) -> i32 {
    CoInitializeEx(reserved, 2)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn ole_runnable_calls_and_releases_the_queried_interface() {
    #[repr(C)]
    struct Runnable {
        table: *const usize,
        references_released: u32,
    }
    unsafe extern "win64" fn query(
        object: usize, iid: *const u128, output: *mut usize,
    ) -> i32 {
        if !matches!(unsafe { iid.read_unaligned() },
            0x46000000000000c00000000000000126 | 0x46000000000000c00000000000000003
                | 0xf7f68c2a47dd30a9415a4383fa993888) {
            return 0x8000_4002u32 as i32;
        }
        unsafe { output.write(object) };
        0
    }
    unsafe extern "win64" fn release(object: *mut Runnable) -> u32 {
        unsafe { (*object).references_released += 1 };
        1
    }
    extern "win64" fn run(_: usize, bind_context: usize) -> i32 {
        if bind_context == 0 { 42 } else { -1 }
    }
    extern "win64" fn lock(_: usize, lock: i32, close: i32) -> i32 {
        if lock == 1 && close == 0 { 43 } else { -1 }
    }
    extern "win64" fn disconnect(_: usize, reserved: u32) -> i32 {
        if reserved == 0 { 44 } else { -1 }
    }
    unsafe extern "win64" fn service(
        _: usize, service: *const u128, iid: *const u128, output: *mut usize,
    ) -> i32 {
        if unsafe { service.read_unaligned() == 25 && iid.read_unaligned() == 32 } {
            unsafe { output.write_unaligned(1234) };
            return 0;
        }
        -1
    }
    let mut table = [0; 9];
    table[0] = query as *const () as usize;
    table[2] = release as *const () as usize;
    table[3] = service as *const () as usize;
    table[4] = run as *const () as usize;
    table[6] = lock as *const () as usize;
    table[8] = disconnect as *const () as usize;
    let mut object = Runnable { table: table.as_ptr(), references_released: 0 };
    let pointer = &mut object as *mut Runnable as usize;
    assert_eq!(unsafe { OleRun(pointer) }, 42);
    assert_eq!(unsafe { OleLockRunning(pointer, 1, 0) }, 43);
    assert_eq!(unsafe { CoDisconnectObject(pointer, 0) }, 44);
    let mut output = 0;
    assert_eq!(unsafe { MFGetService(pointer, &25, &32, &mut output) }, 0);
    assert_eq!(output, 1234);
    assert_eq!(object.references_released, 4);
}

#[cfg(target_os = "linux")]
pub extern "win64" fn OleUninitialize() {
    CoUninitialize();
}

#[cfg(target_os = "linux")]
pub(crate) mod drag_drop;
#[cfg(target_os = "linux")]
pub use drag_drop::{DoDragDrop, RegisterDragDrop, RevokeDragDrop};

#[cfg(target_os = "linux")]
pub(crate) mod picture;
