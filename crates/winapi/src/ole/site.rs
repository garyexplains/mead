use super::bind_context::GuestObject;

pub const OBJECT_WITH_SITE: u128 = 0x52733d00aa0029a211cf2ba9fc4801a3;
pub const SECURITY_MANAGER: u128 = 0x0ba94b00aa00828c11cebaf979eac9ee;
pub const SERVICE_PROVIDER: u128 = 0xfa096000aa00348011ce74366d5140c1;
pub const PERSIST_INTERFACES: [u128; 2] = [
    0x46000000000000c0000000000000010c,
    0x46000000000000c000000000000214ea,
];
pub const WINDOW_INTERFACES: [u128; 3] = [
    0x46000000000000c00000000000000114, // IOleWindow
    0x46000000000000c000000000000214e3, // IShellView
    0x0ba94b00aa00828c11cebaf979eac9ed, // IInternetSecurityMgrSite
];
const FAIL: i32 = 0x8000_4005u32 as i32;
const INVALID: i32 = 0x8007_0057u32 as i32;

unsafe fn invoke(object: usize, slot: usize, args: [usize; 3]) -> i32 {
    let table = unsafe { (object as *const *const usize).read_unaligned() };
    let method = unsafe { table.add(slot).read_unaligned() };
    unsafe { crate::user32::call_guest_win64(method, object, args[0], args[1], args[2]) as i32 }
}

pub(super) unsafe fn query(object: usize, iid: u128) -> Result<GuestObject, i32> {
    let mut output = 0;
    let status = unsafe {
        invoke(
            object,
            0,
            [
                &iid as *const u128 as usize,
                &mut output as *mut usize as usize,
                0,
            ],
        )
    };
    if status < 0 {
        Err(status)
    } else if output == 0 {
        Err(FAIL)
    } else {
        Ok(GuestObject(output))
    }
}

pub unsafe extern "win64" fn IUnknown_GetSite(object: usize, iid: usize, output: usize) -> i32 {
    if object == 0 || iid == 0 || output == 0 {
        return INVALID;
    }
    match unsafe { query(object, OBJECT_WITH_SITE) } {
        Ok(site) => unsafe { invoke(site.0, 4, [iid, output, 0]) },
        Err(error) => error,
    }
}

pub unsafe extern "win64" fn IUnknown_SetSite(object: usize, site: usize) -> i32 {
    if object == 0 {
        return FAIL;
    }
    let target =
        unsafe { query(object, OBJECT_WITH_SITE).or_else(|_| query(object, SECURITY_MANAGER)) };
    match target {
        Ok(target) => unsafe { invoke(target.0, 3, [site, 0, 0]) },
        Err(error) => error,
    }
}

pub unsafe extern "win64" fn IUnknown_QueryService(
    object: usize,
    service: usize,
    iid: usize,
    output: usize,
) -> i32 {
    if output == 0 {
        return FAIL;
    }
    unsafe { (output as *mut usize).write_unaligned(0) };
    if object == 0 {
        return FAIL;
    }
    match unsafe { query(object, SERVICE_PROVIDER) } {
        Ok(provider) => unsafe { invoke(provider.0, 3, [service, iid, output]) },
        Err(error) => error,
    }
}

pub unsafe extern "win64" fn IUnknown_AtomicRelease(destination: *mut usize) {
    unsafe { IUnknown_Set(destination, 0) };
}

pub unsafe extern "win64" fn IUnknown_Set(destination: *mut usize, source: usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    if destination.is_null() {
        return;
    }
    if source != 0 {
        unsafe { GuestObject::reference(source, 1) };
    }
    let old = unsafe { AtomicUsize::from_ptr(destination) }.swap(source, Ordering::AcqRel);
    if old != 0 {
        unsafe { GuestObject::reference(old, 2) };
    }
}

#[repr(C)]
struct ThreadReference {
    table: &'static [usize; 3],
    count: *mut u32,
}

unsafe extern "win64" fn thread_ref_query(
    this: *mut ThreadReference,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return 0x8000_4003u32 as i32;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return 0x8000_4003u32 as i32;
    }
    if unsafe { iid.read_unaligned() } != 0x46000000000000c00000000000000000 {
        return 0x8000_4002u32 as i32;
    }
    unsafe {
        thread_ref_add(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn thread_ref_add(this: *mut ThreadReference) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    unsafe { AtomicU32::from_ptr((*this).count) }
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1)
}

static THREAD_REF_CHANGED: (std::sync::Mutex<()>, std::sync::Condvar) =
    (std::sync::Mutex::new(()), std::sync::Condvar::new());

pub fn notify_thread_ref_zero() {
    let _guard = THREAD_REF_CHANGED.0.lock().unwrap();
    THREAD_REF_CHANGED.1.notify_all();
}

pub fn wait_for_thread_refs(counter: &std::sync::atomic::AtomicU32) {
    use std::sync::atomic::Ordering;
    let (lock, changed) = &THREAD_REF_CHANGED;
    drop(
        changed
            .wait_while(lock.lock().unwrap(), |_| {
                counter.load(Ordering::Acquire) != 0
            })
            .unwrap(),
    );
}

unsafe extern "win64" fn thread_ref_release(this: *mut ThreadReference) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    let remaining = unsafe { AtomicU32::from_ptr((*this).count) }
        .fetch_sub(1, Ordering::AcqRel)
        .wrapping_sub(1);
    if remaining == 0 {
        drop(unsafe { Box::from_raw(this) });
        notify_thread_ref_zero();
    }
    remaining
}

pub unsafe extern "win64" fn SHCreateThreadRef(count: *mut u32, out: *mut usize) -> i32 {
    use std::sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering},
    };
    static TABLE: LazyLock<[usize; 3]> = LazyLock::new(|| {
        [
            thread_ref_query as *const () as usize,
            thread_ref_add as *const () as usize,
            thread_ref_release as *const () as usize,
        ]
    });
    if count.is_null() || out.is_null() {
        return INVALID;
    }
    let object = Box::new(ThreadReference {
        table: &TABLE,
        count,
    });
    unsafe {
        AtomicU32::from_ptr(count).store(1, Ordering::Release);
        out.write_unaligned(Box::into_raw(object) as usize);
    }
    0
}

#[test]
fn thread_ref_factory_tracks_the_callers_counter() {
    let mut count = 0;
    let mut object = 0;
    unsafe {
        assert_eq!(SHCreateThreadRef(&mut count, &mut object), 0);
        assert_eq!(count, 1);
        assert_eq!(SHSetThreadRef(object), 0);
        let mut acquired = 0;
        assert_eq!(SHGetThreadRef(&mut acquired), 0);
        assert_eq!((acquired, count), (object, 2));
        SHSetThreadRef(0);
        IUnknown_AtomicRelease(&mut acquired);
        assert_eq!(count, 1);
        IUnknown_AtomicRelease(&mut object);
    }
    assert_eq!(count, 0);
}

static PROCESS_REFERENCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    static THREAD_REFERENCE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub extern "win64" fn SetProcessReference(object: usize) {
    PROCESS_REFERENCE.store(object, std::sync::atomic::Ordering::Release);
}

pub extern "win64" fn SHSetThreadRef(object: usize) -> i32 {
    THREAD_REFERENCE.set(object);
    0
}

unsafe fn return_reference(output: *mut usize, object: usize, missing: i32) -> i32 {
    if output.is_null() {
        return 0x8000_4003u32 as i32;
    }
    unsafe { output.write_unaligned(object) };
    if object == 0 {
        return missing;
    }
    unsafe { GuestObject::reference(object, 1) };
    0
}

pub unsafe extern "win64" fn GetProcessReference(output: *mut usize) -> i32 {
    let object = PROCESS_REFERENCE.load(std::sync::atomic::Ordering::Acquire);
    unsafe { return_reference(output, object, FAIL) }
}

pub unsafe extern "win64" fn SHGetThreadRef(output: *mut usize) -> i32 {
    unsafe { return_reference(output, THREAD_REFERENCE.get(), 0x8000_4002u32 as i32) }
}

/// Find the interface offset in a guest QITAB.
///
/// # Safety
///
/// The table and its IID pointers must be valid up to the terminator or match.
pub unsafe fn search_interface_table(table: *const u8, iid: u128, pe32: bool) -> Option<i32> {
    const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
    let pointer_size = if pe32 { 4 } else { 8 };
    let mut entry = table;
    loop {
        let id = if pe32 {
            unsafe { entry.cast::<u32>().read_unaligned() as usize }
        } else {
            unsafe { entry.cast::<usize>().read_unaligned() }
        };
        if id == 0 {
            return None;
        }
        if iid == UNKNOWN || unsafe { (id as *const u128).read_unaligned() } == iid {
            return Some(unsafe { entry.add(pointer_size).cast::<i32>().read_unaligned() });
        }
        entry = unsafe { entry.add(pointer_size * 2) };
    }
}

pub unsafe extern "win64" fn QISearch(
    base: usize,
    table: *const u8,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    const POINTER: i32 = 0x8000_4003u32 as i32;
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if base == 0 || table.is_null() || iid.is_null() {
        return POINTER;
    }
    let Some(offset) = (unsafe { search_interface_table(table, iid.read_unaligned(), false) })
    else {
        return 0x8000_4002u32 as i32;
    };
    let interface = base.wrapping_add_signed(offset as isize);
    unsafe {
        GuestObject::reference(interface, 1);
        output.write_unaligned(interface);
    }
    0
}

#[test]
fn qi_search_uses_first_interface_for_iunknown() {
    extern "win64" fn retain(_: usize) -> u32 {
        2
    }
    let vtable = [0, retain as *const () as usize];
    let object = [0, vtable.as_ptr() as usize, vtable.as_ptr() as usize];
    let first = 11u128;
    let second = 22u128;
    let table = [
        &first as *const u128 as usize,
        8,
        &second as *const u128 as usize,
        16,
        0,
        0,
    ];
    let base = object.as_ptr() as usize;
    let mut result = 0;
    let mut query = |iid: u128| unsafe {
        let status = QISearch(base, table.as_ptr().cast(), &iid, &mut result);
        (status as u32, result)
    };
    assert_eq!(query(0x46000000000000c00000000000000000), (0, base + 8));
    assert_eq!(query(second), (0, base + 16));
    assert_eq!(query(33), (0x8000_4002, 0));
}

pub unsafe extern "win64" fn IUnknown_GetClassID(object: usize, output: *mut u128) -> i32 {
    if output.is_null() {
        return 0x8000_4003u32 as i32;
    }
    if object == 0 {
        unsafe { output.write_unaligned(0) };
        return FAIL;
    }
    let result = unsafe {
        query(object, PERSIST_INTERFACES[0]).or_else(|_| query(object, PERSIST_INTERFACES[1]))
    };
    match result {
        Ok(persist) => unsafe { invoke(persist.0, 3, [output as usize, 0, 0]) },
        Err(error) => error,
    }
}

pub unsafe extern "win64" fn IUnknown_GetWindow(object: usize, output: usize) -> i32 {
    if object == 0 {
        return FAIL;
    }
    let mut status = FAIL;
    for iid in WINDOW_INTERFACES {
        match unsafe { query(object, iid) } {
            Ok(window) => return unsafe { invoke(window.0, 3, [output, 0, 0]) },
            Err(error) => status = error,
        }
    }
    status
}

#[test]
fn get_window_falls_back_to_shell_view_and_releases_the_interface() {
    #[repr(C)]
    struct Mock {
        table: *const usize,
        queries: Vec<u128>,
        released: bool,
    }

    unsafe extern "win64" fn query_mock(
        this: &mut Mock,
        iid: *const u128,
        output: *mut usize,
    ) -> i32 {
        let iid = unsafe { iid.read_unaligned() };
        this.queries.push(iid);
        if iid != WINDOW_INTERFACES[1] {
            return 0x8000_4002u32 as i32;
        }
        unsafe { output.write(this as *mut Mock as usize) };
        0
    }
    extern "win64" fn release_mock(this: &mut Mock) -> usize {
        this.released = true;
        1
    }
    unsafe extern "win64" fn get_window(_: &Mock, output: *mut usize) -> i32 {
        unsafe { output.write(42) };
        0
    }
    let table = [
        query_mock as *const () as usize,
        0,
        release_mock as *const () as usize,
        get_window as *const () as usize,
    ];
    let mut object = Mock {
        table: table.as_ptr(),
        queries: Vec::new(),
        released: false,
    };
    let mut output = 0usize;
    let status = unsafe {
        IUnknown_GetWindow(
            &mut object as *mut Mock as usize,
            &mut output as *mut usize as usize,
        )
    };
    assert_eq!((status, output), (0, 42));
    assert_eq!(object.queries, WINDOW_INTERFACES[..2]);
    assert!(object.released);
}

#[test]
fn site_helpers_query_and_release_the_temporary_interface() {
    #[repr(C)]
    struct Mock {
        table: *const usize,
        references: usize,
        site: usize,
    }
    unsafe extern "win64" fn query_mock(this: &mut Mock, iid: *const u128, out: *mut usize) -> i32 {
        assert_eq!(unsafe { iid.read_unaligned() }, OBJECT_WITH_SITE);
        this.references += 1;
        unsafe { out.write(this as *mut Mock as usize) };
        0
    }
    extern "win64" fn release_mock(this: &mut Mock) -> usize {
        this.references -= 1;
        this.references
    }
    extern "win64" fn set_mock(this: &mut Mock, site: usize) -> i32 {
        this.site = site;
        0
    }
    unsafe extern "win64" fn get_mock(this: &Mock, _: usize, out: *mut usize) -> i32 {
        unsafe { out.write(this.site) };
        0
    }
    let table = [
        query_mock as *const () as usize,
        0,
        release_mock as *const () as usize,
        set_mock as *const () as usize,
        get_mock as *const () as usize,
    ];
    let mut object = Mock {
        table: table.as_ptr(),
        references: 1,
        site: 0,
    };
    let address = &mut object as *mut Mock as usize;
    let iid = OBJECT_WITH_SITE;
    let mut site = 0usize;
    unsafe {
        assert_eq!(IUnknown_SetSite(address, 42), 0);
        assert_eq!(
            IUnknown_GetSite(
                address,
                &iid as *const u128 as usize,
                &mut site as *mut usize as usize
            ),
            0
        );
    }
    assert_eq!(site, 42);
    assert_eq!(object.references, 1);
}

#[test]
fn unknown_pointer_helpers_balance_self_assignment_and_repeated_release() {
    #[repr(C)]
    struct Mock {
        table: *const usize,
        references: u32,
    }
    extern "win64" fn retain(this: &mut Mock) -> u32 {
        this.references += 1;
        this.references
    }
    extern "win64" fn release(this: &mut Mock) -> u32 {
        this.references -= 1;
        this.references
    }
    let table = [
        0,
        retain as *const () as usize,
        release as *const () as usize,
    ];
    let mut object = Mock {
        table: table.as_ptr(),
        references: 1,
    };
    let address = &mut object as *mut Mock as usize;
    let mut stored = address;
    unsafe {
        SetProcessReference(address);
        assert_eq!(object.references, 1);
        let mut borrowed = 0;
        assert_eq!(GetProcessReference(&mut borrowed), 0);
        assert_eq!((borrowed, object.references), (address, 2));
        SetProcessReference(0);
        IUnknown_AtomicRelease(&mut borrowed);
        assert_eq!(GetProcessReference(&mut borrowed), FAIL);
        assert_eq!(SHSetThreadRef(address), 0);
        assert_eq!(SHGetThreadRef(&mut borrowed), 0);
        assert_eq!((borrowed, object.references), (address, 2));
        assert_eq!(SHSetThreadRef(0), 0);
        IUnknown_AtomicRelease(&mut borrowed);
        IUnknown_Set(&mut stored, address);
        assert_eq!((stored, object.references), (address, 1));
        IUnknown_AtomicRelease(&mut stored);
        IUnknown_AtomicRelease(&mut stored);
    }
    assert_eq!((stored, object.references), (0, 0));
}

thread_local! {
    static INHERITED_THREAD_REFERENCE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct ShellThreadModule(usize);

impl Drop for ShellThreadModule {
    fn drop(&mut self) {
        crate::kernel32::FreeLibrary(self.0);
    }
}

struct ShellThread {
    procedure: usize,
    parameter: usize,
    flags: u32,
    callback: usize,
    ready: std::sync::mpsc::Sender<()>,
    thread_reference: Option<GuestObject>,
    _process_reference: Option<GuestObject>,
    module: Option<ShellThreadModule>,
}

unsafe fn call_thread_procedure(procedure: usize, parameter: usize) -> u32 {
    let procedure: unsafe extern "win64" fn(usize) -> u32 =
        unsafe { std::mem::transmute(procedure) };
    unsafe { procedure(parameter) }
}

unsafe extern "win64" fn run_shell_thread(context: usize) -> u32 {
    let mut context = unsafe { Box::from_raw(context as *mut ShellThread) };
    if let Some(reference) = context.thread_reference.take() {
        INHERITED_THREAD_REFERENCE.set(reference.0);
        std::mem::forget(reference);
    }
    let initialized = if context.flags & 0x800 != 0 {
        super::OleInitialize(std::ptr::null_mut()) >= 0
    } else if context.flags & 0x1008 != 0 {
        let mode = if context.flags & 8 != 0 { 2 } else { 0 };
        super::CoInitializeEx(std::ptr::null_mut(), mode) >= 0
    } else {
        false
    };
    let mut counter = std::sync::atomic::AtomicU32::new(0);
    let mut own_reference = 0;
    if context.flags & 0x20 != 0 {
        unsafe { SHCreateThreadRef(counter.get_mut(), &mut own_reference) };
        SHSetThreadRef(own_reference);
    }
    if context.callback != 0 {
        unsafe { call_thread_procedure(context.callback, context.parameter) };
    }
    let _ = context.ready.send(());
    let result = unsafe { call_thread_procedure(context.procedure, context.parameter) };
    if own_reference != 0 {
        SHSetThreadRef(0);
        drop(GuestObject(own_reference));
        wait_for_thread_refs(&counter);
    }
    SHReleaseThreadRef();
    let flags = context.flags;
    let module = context.module.take();
    drop(context);
    if initialized {
        if flags & 0x800 != 0 {
            super::OleUninitialize();
        } else {
            super::CoUninitialize();
        }
    }
    drop(module);
    result
}

pub extern "win64" fn SHReleaseThreadRef() -> i32 {
    let reference = INHERITED_THREAD_REFERENCE.replace(0);
    if reference != 0 {
        drop(GuestObject(reference));
    }
    0
}

pub unsafe extern "win64" fn SHCreateThread(
    procedure: usize,
    parameter: usize,
    flags: u32,
    callback: usize,
) -> i32 {
    unsafe { SHCreateThreadWithHandle(procedure, parameter, flags, callback, std::ptr::null_mut()) }
}

pub unsafe extern "win64" fn SHCreateThreadWithHandle(
    procedure: usize,
    parameter: usize,
    flags: u32,
    callback: usize,
    output: *mut usize,
) -> i32 {
    if !output.is_null() {
        unsafe { output.write_unaligned(0) };
    }
    if procedure == 0 || (flags & 1 != 0 && callback != 0) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    const SUPPORTED: u32 = 0x3a3f;
    if flags & !SUPPORTED != 0 {
        mead_rt::set_guest_last_error(50);
        return 0;
    }
    let module = if flags & 0x2000 != 0 {
        None
    } else if crate::kernel32::find_guest_dll_by_address(procedure).is_some() {
        let mut handle = 0;
        if unsafe { crate::kernel32::GetModuleHandleExW(4, procedure as *const u16, &mut handle) }
            == 0
        {
            return 0;
        }
        Some(ShellThreadModule(handle))
    } else if flags & 0x10 != 0 {
        mead_rt::set_guest_last_error(126);
        return 0;
    } else {
        None
    };
    let mut thread_reference = 0;
    let mut process_reference = 0;
    if flags & 2 != 0 {
        unsafe { SHGetThreadRef(&mut thread_reference) };
    }
    if flags & 4 != 0 {
        unsafe { GetProcessReference(&mut process_reference) };
    }
    let (ready, wait) = std::sync::mpsc::channel();
    let context = Box::new(ShellThread {
        procedure,
        parameter,
        flags,
        callback,
        ready,
        thread_reference: (thread_reference != 0).then(|| GuestObject(thread_reference)),
        _process_reference: (process_reference != 0).then(|| GuestObject(process_reference)),
        module,
    });
    let context = Box::into_raw(context);
    let handle = unsafe {
        crate::kernel32::CreateThread(
            std::ptr::null(),
            0,
            run_shell_thread as *const () as usize,
            context as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == 0 {
        let failed = unsafe { Box::from_raw(context) };
        if flags & 1 != 0 {
            unsafe { call_thread_procedure(procedure, parameter) };
            drop(failed);
            return 1;
        }
        return 0;
    }
    if wait.recv().is_err() {
        crate::storage::CloseHandle(handle);
        mead_rt::set_guest_last_error(31);
        return 0;
    }
    if output.is_null() {
        crate::storage::CloseHandle(handle);
    } else {
        unsafe { output.write_unaligned(handle) };
    }
    1
}

#[test]
fn shell_thread_runs_callback_before_procedure_with_com_initialized() {
    use std::sync::atomic::{AtomicU32, Ordering};
    unsafe extern "win64" fn callback(parameter: usize) -> u32 {
        let mut apartment = -1;
        let mut qualifier = -1;
        assert_eq!(
            unsafe { super::CoGetApartmentType(&mut apartment, &mut qualifier) },
            0
        );
        assert_eq!(apartment, 1);
        unsafe { &*(parameter as *const AtomicU32) }.store(1, Ordering::Release);
        0
    }
    unsafe extern "win64" fn procedure(parameter: usize) -> u32 {
        assert_eq!(
            unsafe { &*(parameter as *const AtomicU32) }.load(Ordering::Acquire),
            1
        );
        42
    }
    let value = AtomicU32::new(0);
    let mut handle = 0;
    assert_eq!(
        unsafe {
            SHCreateThreadWithHandle(
                procedure as *const () as usize,
                &value as *const AtomicU32 as usize,
                0x1000,
                callback as *const () as usize,
                &mut handle,
            )
        },
        1
    );
    assert_eq!(value.load(Ordering::Acquire), 1);
    assert_eq!(crate::sync::WaitForSingleObject(handle, 5000), 0);
    let mut status = 0;
    assert_eq!(
        unsafe { crate::kernel32::GetExitCodeThread(handle, &mut status) },
        1
    );
    assert_eq!(status, 42);
    crate::storage::CloseHandle(handle);
}

#[test]
fn reference_counted_shell_thread_waits_for_the_last_external_reference() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    unsafe extern "win64" fn acquire(parameter: usize) -> u32 {
        let mut reference = 0;
        assert_eq!(unsafe { SHGetThreadRef(&mut reference) }, 0);
        unsafe { &*(parameter as *const AtomicUsize) }.store(reference, Ordering::Release);
        0
    }
    extern "win64" fn procedure(_: usize) -> u32 {
        42
    }

    let reference = AtomicUsize::new(0);
    let mut handle = 0;
    assert_eq!(
        unsafe {
            SHCreateThreadWithHandle(
                procedure as *const () as usize,
                &reference as *const AtomicUsize as usize,
                0x20,
                acquire as *const () as usize,
                &mut handle,
            )
        },
        1
    );
    assert_eq!(crate::sync::WaitForSingleObject(handle, 10), 258);
    let mut object = reference.load(Ordering::Acquire);
    assert_ne!(object, 0);
    unsafe { IUnknown_AtomicRelease(&mut object) };
    assert_eq!(crate::sync::WaitForSingleObject(handle, 5000), 0);
    crate::storage::CloseHandle(handle);
}

#[test]
fn class_id_uses_persist_folder_and_preserves_method_status() {
    #[repr(C)]
    struct Mock {
        table: *const usize,
        released: bool,
    }
    unsafe extern "win64" fn query(this: &mut Mock, iid: *const u128, out: *mut usize) -> i32 {
        if unsafe { iid.read_unaligned() } != PERSIST_INTERFACES[1] {
            return 0x8000_4002u32 as i32;
        }
        unsafe { out.write(this as *mut Mock as usize) };
        0
    }
    extern "win64" fn release(this: &mut Mock) -> u32 {
        this.released = true;
        1
    }
    unsafe extern "win64" fn get_class(_: &Mock, out: *mut u128) -> i32 {
        unsafe { out.write_unaligned(42) };
        FAIL
    }
    let table = [
        query as *const () as usize,
        0,
        release as *const () as usize,
        get_class as *const () as usize,
    ];
    let mut object = Mock {
        table: table.as_ptr(),
        released: false,
    };
    let mut output = 0;
    assert_eq!(
        unsafe { IUnknown_GetClassID(&mut object as *mut Mock as usize, &mut output) },
        FAIL
    );
    assert_eq!(output, 42);
    assert!(object.released);
}
