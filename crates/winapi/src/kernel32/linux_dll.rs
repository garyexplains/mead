//! Mapping and initialization of app-local PE DLLs on Linux.

use super::{find_loaded_guest_dll, resolve_guest_dll_path, GuestDllModule, GUEST_DLL_MODULES};
use crate::{bind_delay_imports, bind_image, trap, BindStatus};
use mead_host::linux::{ExecutableMapping, GuestThreadEnvironment};
use mead_loader::MappedImage;
use mead_pe::{Image, Machine};
use mead_rt as rt;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;
static LOADER: Mutex<()> = Mutex::new(());
static NEXT_TLS_INDEX: AtomicUsize = AtomicUsize::new(1); // Slot zero belongs to the executable.

thread_local! {
    static DEPENDENCY_DIRECTORY: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    static HAS_LOADER: Cell<bool> = const { Cell::new(false) };
    static PENDING: RefCell<Option<PendingModules>> = const { RefCell::new(None) };
}

#[derive(Default)]
struct PendingModules {
    modules: Vec<usize>,
    error: Option<String>,
}

pub(super) struct LinuxDll {
    _image: ExecutableMapping,
    trap_pool: Option<ExecutableMapping>,
    tls: Option<StaticTls>,
    attached: bool,
    pinned: bool,
}

#[derive(Clone)]
pub struct StaticTls {
    index: usize,
    template: Vec<u8>,
    zero_fill: usize,
    callbacks: Vec<u32>,
}

impl StaticTls {
    /// Prepare the TLS template and write its assigned slot index into the mapped image.
    ///
    /// The caller owns a writable mapping of `mapped.size()` bytes at `base`.
    pub unsafe fn prepare(
        image: &Image<'_>,
        mapped: &MappedImage,
        base: usize,
        index: usize,
    ) -> Result<Option<Self>, String> {
        let Some(tls) = image.tls() else {
            return Ok(None);
        };
        let rva = |va| {
            image
                .va_to_rva(va)
                .map(|offset| offset as usize)
                .map_err(|err| err.to_string())
        };
        let template = match (tls.raw_data_start_va, tls.raw_data_end_va) {
            (0, 0) => Vec::new(),
            (start, end) => {
                let start = rva(start)?;
                // The end VA is exclusive and can sit at the image boundary.
                let end = end
                    .checked_sub(image.optional.image_base)
                    .and_then(|offset| usize::try_from(offset).ok())
                    .ok_or("invalid TLS template end VA")?;
                mapped
                    .bytes()
                    .get(start..end)
                    .ok_or("invalid TLS template RVA range")?
                    .to_vec()
            }
        };
        let index_rva = rva(tls.index_va)?;
        if index_rva
            .checked_add(4)
            .is_none_or(|end| end > mapped.size())
        {
            return Err("TLS index lies outside SizeOfImage".into());
        }
        if index >= GuestThreadEnvironment::STATIC_TLS_SLOTS {
            return Err("no available static TLS slot".into());
        }
        if tls
            .callback_rvas
            .iter()
            .any(|&rva| rva as usize >= mapped.size())
        {
            return Err("TLS callback lies outside SizeOfImage".into());
        }
        unsafe { ((base + index_rva) as *mut u32).write_unaligned(index as u32) };
        Ok(Some(Self {
            index,
            template,
            zero_fill: tls.size_of_zero_fill as usize,
            callbacks: tls.callback_rvas.clone(),
        }))
    }

    pub fn template(&self) -> (&[u8], usize) {
        (&self.template, self.zero_fill)
    }

    pub fn callbacks(&self) -> &[u32] {
        &self.callbacks
    }

    pub fn install(&self, environment: &GuestThreadEnvironment) -> std::io::Result<()> {
        environment.install_tls_block(self.index, &self.template, self.zero_fill)?;
        Ok(())
    }

    pub unsafe fn run_callbacks(&self, module: usize, reason: u32, reserved: usize) {
        for &rva in &self.callbacks {
            let callback: unsafe extern "win64" fn(usize, u32, usize) =
                unsafe { std::mem::transmute(module + rva as usize) };
            unsafe { callback(module, reason, reserved) };
        }
    }
}

fn with_loader<T>(run: impl FnOnce() -> T) -> T {
    if HAS_LOADER.get() {
        return run();
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            mead_host::linux::set_guest_loader_lock_owned(false);
            HAS_LOADER.set(false);
        }
    }
    let _guard = LOADER.lock().unwrap();
    HAS_LOADER.set(true);
    mead_host::linux::set_guest_loader_lock_owned(true);
    let _reset = Reset;
    run()
}

/// Bind the complete dependency graph before running any DLL initializers.
/// Reentrant loads from DllMain get their own batch under the same loader lock.
pub fn with_dll_initialization<T>(bind: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    with_loader(|| {
        if PENDING.with(|pending| pending.borrow().is_some()) {
            return bind();
        }
        PENDING.with(|pending| *pending.borrow_mut() = Some(PendingModules::default()));
        let result = bind();
        let PendingModules { modules, error } =
            PENDING.with(|pending| pending.borrow_mut().take().unwrap());
        let result = result.and_then(|value| {
            if let Some(error) = error {
                return Err(error);
            }
            // All TLS slots must be available before any initializer can call
            // into another image in the batch, including circular dependencies.
            for &module in &modules {
                install_active_tls(module)?;
            }
            // A DLL enters the queue after its imports have been bound.
            for &module in &modules {
                attach(module)?;
            }
            Ok(value)
        });
        if result.is_err() {
            for module in modules.into_iter().rev() {
                unload(module, true);
            }
        }
        result
    })
}

pub(super) fn dependency_candidate(file: &std::path::Path) -> Option<PathBuf> {
    DEPENDENCY_DIRECTORY.with(|directory| Some(directory.borrow().as_ref()?.join(file)))
}

fn with_dependency_directory<T>(directory: Option<PathBuf>, bind: impl FnOnce() -> T) -> T {
    let Some(directory) = directory else { return bind() };
    struct Restore(Option<PathBuf>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEPENDENCY_DIRECTORY.with(|slot| slot.replace(self.0.take()));
        }
    }
    let _restore = Restore(DEPENDENCY_DIRECTORY.with(|slot| slot.replace(Some(directory))));
    bind()
}

pub(super) fn load(name: &str, imported: bool, flags: u32) -> Option<usize> {
    if !GuestThreadEnvironment::is_active() {
        // Import inspection in host tools must not execute guest code.
        return None;
    }
    match with_dll_initialization(|| Ok(map(name, imported, flags))) {
        Ok(module) => module,
        Err(err) => {
            rt::log!(format_args!("Cannot initialize guest DLL {name}: {err}"));
            None
        }
    }
}

// Some bundles rename a versioned DLL on disk while retaining its original
// export name. Limit this fallback to the established dependency directory.
fn renamed_dependency(name: &str) -> Option<PathBuf> {
    if name.contains(['/', '\\', ':']) {
        return None;
    }
    let stem = super::normalize_dll_stem(name);
    let (library, version) = stem.rsplit_once('-')?;
    if library.is_empty()
        || !version.split(['_', '.']).all(|part| {
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    let candidate = format!("{library}.dll");
    let directory = dependency_candidate(std::path::Path::new(""))?;
    let path = directory.read_dir().ok()?.flatten().find_map(|entry| {
        let file = entry.file_name();
        (file.to_str()?.eq_ignore_ascii_case(&candidate) && entry.path().is_file())
            .then(|| entry.path())
    })?;
    if !crate::storage::drives::external_dll_allowed(&path) {
        return None;
    }
    {
        let modules = GUEST_DLL_MODULES.lock().unwrap();
        if let Some(module) = modules.values().find(|module| module.path == path) {
            return module.exports.as_ref()
                .is_some_and(|exports| super::normalize_dll_stem(&exports.dll_name) == stem)
                .then_some(path);
        }
    }
    let bytes = std::fs::read(&path).ok()?;
    let image = Image::parse(&bytes).ok()?;
    let exports = image.exports()?;
    if image.coff.machine != Machine::X64
        || !image.optional.is_pe32plus
        || super::normalize_dll_stem(&exports.dll_name) != stem
    {
        return None;
    }
    Some(path)
}

fn map(name: &str, imported: bool, flags: u32) -> Option<usize> {
    let name = name.trim();
    if (name.contains(['/', '\\']) || name.as_bytes().get(1) == Some(&b':'))
        && crate::storage::host_path(name).is_ok_and(|path| !crate::storage::drives::external_dll_allowed(&path))
    {
        return None;
    }
    if let Some(base) = find_loaded_guest_dll(name) {
        let mut modules = GUEST_DLL_MODULES.lock().unwrap();
        let module = modules.get_mut(&base)?;
        if imported {
            module.linux.pinned = true;
        } else {
            module.ref_count += 1;
        }
        return Some(base);
    }

    let path = resolve_guest_dll_path(name, flags)
        .or_else(|| imported.then(|| renamed_dependency(name)).flatten())?;
    {
        let mut modules = GUEST_DLL_MODULES.lock().unwrap();
        if let Some(module) = modules.values_mut().find(|module| module.path == path) {
            if imported {
                module.linux.pinned = true;
            } else {
                module.ref_count += 1;
            }
            return Some(module.base);
        }
    }
    if super::BINARY_SIGNATURE.load(Ordering::Acquire) & 1 != 0 {
        rt::log!(format_args!("Binary signature policy blocked DLL {}", path.display()));
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let image = Image::parse(&bytes).ok()?;
    if image.coff.machine != Machine::X64 || !image.optional.is_pe32plus {
        return None;
    }
    let size = image.optional.size_of_image as usize;
    let mut mapping = ExecutableMapping::allocate(size, image.optional.image_base).ok()?;
    let base = mapping.base() as usize;
    let mapped = if mapping.base() == image.optional.image_base {
        MappedImage::at_preferred(&image)
    } else {
        MappedImage::rebased(&image, mapping.base())
    }
    .ok()?;
    unsafe {
        std::ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), mapping.as_mut_ptr(), mapped.size())
    };
    let entry_rva = image.optional.entry_rva;
    if entry_rva as usize >= size {
        return None;
    }
    let tls = if image.tls().is_some() {
        let index = NEXT_TLS_INDEX.fetch_add(1, Ordering::Relaxed);
        match unsafe { StaticTls::prepare(&image, &mapped, base, index) } {
            Ok(tls) => tls,
            Err(err) => {
                rt::log!(format_args!(
                    "Cannot prepare TLS for {}: {err}",
                    path.display()
                ));
                return None;
            }
        }
    } else {
        None
    };

    // Publish exports while binding so circular imports can refer to this image.
    let label = path.file_name()?.to_string_lossy().into_owned();
    GUEST_DLL_MODULES.lock().unwrap().insert(
        base,
        GuestDllModule {
            name: label,
            path: path.clone(),
            base,
            size,
            timestamp: image.coff.time_date_stamp,
            entry_rva,
            exports: image.exports().cloned(),
            ref_count: usize::from(!imported),
            has_static_tls: tls.is_some(),
            linux: LinuxDll {
                _image: mapping,
                trap_pool: None,
                tls,
                attached: false,
                pinned: imported,
            },
        },
    );
    crate::resources::install_module_resources(base, image.resources());

    let write = |rva: u32, value: u64| {
        if (rva as usize).checked_add(8).is_some_and(|end| end <= size) {
            unsafe { ((base + rva as usize) as *mut u64).write_unaligned(value) };
        }
    };
    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x8;
    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x100;
    let directory = if flags & (LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR) != 0 {
        path.parent().map(std::path::Path::to_path_buf)
    } else {
        None
    };
    let (status, delay) = with_dependency_directory(directory, || {
        (bind_image(&image, write), bind_delay_imports(&image, write))
    });
    // Record the image before allocating its traps so a failure rolls back the
    // whole batch, including any circular imports already bound to this image.
    PENDING.with(|pending| pending.borrow_mut().as_mut().unwrap().modules.push(base));
    let trap_pool = match install_import_traps(size, &[&status, &delay], write) {
        Ok(pool) => pool,
        Err(err) => {
            PENDING.with(|pending| {
                pending
                    .borrow_mut()
                    .as_mut()
                    .unwrap()
                    .error
                    .get_or_insert_with(|| {
                        format!("Cannot prepare imports for {}: {err}", path.display())
                    });
            });
            return None;
        }
    };
    GUEST_DLL_MODULES
        .lock()
        .unwrap()
        .get_mut(&base)?
        .linux
        .trap_pool = trap_pool;
    rt::log!(format_args!(
        "mapped guest DLL {} at 0x{base:X} (size 0x{size:X}, bound {} static + {} delay imports, {} missed)",
        path.display(), status.bound, delay.bound, status.missed.len() + delay.missed.len()
    ));
    if mead_rt::trace_enabled("MEAD_TRACE_IMPORTS") {
        for (kind, bindings) in [("static", &status), ("delay", &delay)] {
            for (dll, symbol) in &bindings.missed {
                rt::log!(format_args!(
                    "unresolved {kind} import in {}: {dll}!{symbol}", path.display()
                ));
            }
        }
    }
    Some(base)
}

pub fn install_import_traps(
    size: usize,
    statuses: &[&BindStatus],
    mut write: impl FnMut(u32, u64),
) -> Result<Option<ExecutableMapping>, String> {
    const STUB_SIZE: usize = 32;
    let count: usize = statuses.iter().map(|status| status.missed.len()).sum();
    if count == 0 {
        return Ok(None);
    }
    let length = count
        .checked_mul(STUB_SIZE)
        .ok_or("import-trap pool size overflow")?;
    let mut pool = ExecutableMapping::allocate(length, 0).map_err(|err| err.to_string())?;
    let sites = statuses
        .iter()
        .flat_map(|status| status.missed.iter().zip(&status.missed_slots));
    for (index, ((dll, symbol), &rva)) in sites.enumerate() {
        if (rva as usize).checked_add(8).is_none_or(|end| end > size) {
            return Err(format!("import slot outside image for {dll}!{symbol}"));
        }
        let id = trap::register(dll, symbol);
        let offset = index * STUB_SIZE;
        unsafe { trap::write_stub(pool.as_mut_ptr().add(offset), id, trap::handler_address()) };
        write(rva, pool.base() + offset as u64);
    }
    Ok(Some(pool))
}

fn install_active_tls(base: usize) -> Result<(), String> {
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    let module = modules
        .get(&base)
        .ok_or("DLL disappeared during initialization")?;
    if let Some(tls) = &module.linux.tls {
        GuestThreadEnvironment::install_active_tls(tls.index, &tls.template, tls.zero_fill)
            .map_err(|err| format!("{} TLS setup failed: {err}", module.name))?;
    }
    Ok(())
}

fn attach(base: usize) -> Result<(), String> {
    let (name, entry, tls, pinned) = {
        let modules = GUEST_DLL_MODULES.lock().unwrap();
        let module = modules
            .get(&base)
            .ok_or("DLL disappeared during initialization")?;
        (
            module.name.clone(),
            module.entry_rva,
            module.linux.tls.clone(),
            module.linux.pinned,
        )
    };
    rt::log!(format_args!("attaching guest DLL {name} at 0x{base:X}"));
    if let Some(tls) = &tls {
        unsafe { tls.run_callbacks(base, DLL_PROCESS_ATTACH, usize::from(pinned)) };
    }
    let ok = call_entry(base, entry, DLL_PROCESS_ATTACH, usize::from(pinned));
    rt::log!(format_args!(
        "guest DLL {name} DllMain(DLL_PROCESS_ATTACH) -> {ok}"
    ));
    if ok == 0 {
        call_entry(base, entry, DLL_PROCESS_DETACH, 0);
        if let Some(tls) = tls {
            unsafe { tls.run_callbacks(base, DLL_PROCESS_DETACH, 0) };
        }
        return Err(format!("{name} rejected DLL_PROCESS_ATTACH"));
    }
    GUEST_DLL_MODULES
        .lock()
        .unwrap()
        .get_mut(&base)
        .ok_or("DLL disappeared during initialization")?
        .linux
        .attached = true;
    Ok(())
}

fn call_entry(base: usize, entry: u32, reason: u32, reserved: usize) -> i32 {
    if entry == 0 {
        return 1;
    }
    let entry: unsafe extern "win64" fn(usize, u32, usize) -> i32 =
        unsafe { std::mem::transmute(base + entry as usize) };
    unsafe { entry(base, reason, reserved) }
}

fn unload(base: usize, rollback: bool) {
    let (entry, tls, attached) = {
        let mut modules = GUEST_DLL_MODULES.lock().unwrap();
        let Some(module) = modules.get_mut(&base) else {
            return;
        };
        if !rollback {
            if module.ref_count == 0 {
                return;
            }
            module.ref_count -= 1;
            if module.ref_count != 0 || module.linux.pinned || !module.linux.attached {
                return;
            }
        }
        (
            module.entry_rva,
            module.linux.tls.clone(),
            std::mem::take(&mut module.linux.attached),
        )
    };
    if attached && GuestThreadEnvironment::is_active() {
        if let Some(tls) = &tls {
            if let Err(err) =
                GuestThreadEnvironment::install_active_tls(tls.index, &tls.template, tls.zero_fill)
            {
                rt::log!(format_args!(
                    "Cannot set up TLS for guest DLL detach at 0x{base:X}: {err}"
                ));
                return;
            }
        }
        call_entry(base, entry, DLL_PROCESS_DETACH, 0);
        if let Some(tls) = &tls {
            unsafe { tls.run_callbacks(base, DLL_PROCESS_DETACH, 0) };
        }
    }
    if let Some(tls) = tls {
        GuestThreadEnvironment::clear_active_tls(tls.index);
    }
    GUEST_DLL_MODULES.lock().unwrap().remove(&base);
    crate::resources::remove_module_resources(base);
}

pub(super) fn free(base: usize) {
    with_loader(|| unload(base, false));
}

pub(super) fn retain(base: usize, flags: u32) -> bool {
    with_loader(|| {
        let mut modules = GUEST_DLL_MODULES.lock().unwrap();
        let Some(module) = modules.get_mut(&base) else { return false };
        if flags & 2 == 0 { // GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
            module.ref_count = module.ref_count.saturating_add(1);
        }
        if flags & 1 != 0 { // GET_MODULE_HANDLE_EX_FLAG_PIN
            module.linux.pinned = true;
        }
        true
    })
}

pub(super) fn install_worker_tls(environment: &GuestThreadEnvironment) -> std::io::Result<()> {
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    for tls in modules
        .values()
        .filter(|module| module.linux.attached)
        .filter_map(|module| module.linux.tls.as_ref())
    {
        tls.install(environment)?;
    }
    Ok(())
}

#[test]
fn dependency_directory_is_inherited_only_during_binding() {
    let dll = std::path::Path::new("codec.dll");
    assert!(dependency_candidate(dll).is_none());
    with_dependency_directory(Some(PathBuf::from("/plugins")), || {
        assert_eq!(dependency_candidate(dll), Some(PathBuf::from("/plugins/codec.dll")));
        with_dependency_directory(None, || {
            assert_eq!(dependency_candidate(dll), Some(PathBuf::from("/plugins/codec.dll")));
        });
        with_dependency_directory(Some(PathBuf::from("/override")), || {
            assert_eq!(dependency_candidate(dll), Some(PathBuf::from("/override/codec.dll")));
        });
        assert_eq!(dependency_candidate(dll), Some(PathBuf::from("/plugins/codec.dll")));
    });
    assert!(dependency_candidate(dll).is_none());
}
