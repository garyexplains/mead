//! `mead run <image> [guest args…]` — phase-1 native execution on Windows x64.
//!
//! Flow: map via mead-loader (relocating if the preferred base is taken),
//! commit RWX pages with VirtualAlloc, copy the mapped bytes in, bind the
//! whole import table to mead-winapi handlers, then call the PE entry point
//! as a plain function. Everything the guest can "see" of Windows is what we
//! implemented; there is no DLL loading and no loader lock.
//!
//! The guest runs on the host thread's real TEB. For PE static TLS, the runner
//! gives the guest a private slot in `TEB.ThreadLocalStoragePointer`; Win32's
//! dynamic `TlsAlloc` slots are a different array and cannot satisfy compiler
//! generated PE TLS accesses.
//!
//! Crash forensics: use the Windows Kit's cdb (`sxd av; g; .ecxr; k`); the
//! Windows Error Reporting entry names the faulting module+offset and, since
//! the guest image is not in the loader module list, module `unknown` with an
//! offset that starts with the guest base means "guest crashed at RVA ...".

use std::ffi::c_void;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use mead_loader::MappedImage;
use mead_pe::Image;
use mead_rt as rt;

const VIRTUAL_MEM_RESERVE_COMMIT: u32 = 0x3000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(
        base: *mut c_void,
        size: usize,
        allocation_type: u32,
        protection: u32,
    ) -> *mut c_void;
    fn VirtualFree(base: *mut c_void, size: usize, free_type: u32) -> i32;
    fn RtlAddFunctionTable(table: *mut u8, entry_count: u32, base_address: u64) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn K32EnumProcessModules(
        process: *mut c_void,
        modules: *mut *mut c_void,
        bytes: u32,
        needed: *mut u32,
    ) -> i32;
    fn K32GetModuleInformation(
        process: *mut c_void,
        module: *mut c_void,
        info: *mut HostModuleInfo,
        size: u32,
    ) -> i32;
}

#[repr(C)]
struct HostModuleInfo {
    base: *mut c_void,
    image_size: u32,
    entry_point: *mut c_void,
}

pub fn run(image_path: &Path, guest_args: &[String]) -> i32 {
    let bytes = match std::fs::read(image_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: {}: {err}", image_path.display());
            return 1;
        }
    };
    let img = match Image::parse(&bytes) {
        Ok(img) => img,
        Err(err) => {
            eprintln!("error: {}: {err}", image_path.display());
            return 1;
        }
    };

    // version.dll's APIs query the guest's own RT_VERSION leaf. Install it
    // before guest entry; the version shim copies it into caller buffers.
    let version_resource = img
        .resources()
        .and_then(|resources| resources.find_data_by_id_path(&[mead_pe::RT_VERSION]))
        .map(|resource| resource.bytes);
    mead_winapi::version::set_version_resource(version_resource);
    install_guest_string_resources(image_path, &img);

    rt::log(format_args!(
        "guest {} ({} bytes, SizeOfImage 0x{:X}, entry RVA 0x{:X})",
        image_path.display(),
        bytes.len(),
        img.optional.size_of_image,
        img.optional.entry_rva
    ));

    // 1) Try the preferred base; if taken, let the OS pick and rebase.
    let (region_ptr, actual_base, mapped) =
        match allocate_at(img.optional.image_base, img.optional.size_of_image as usize) {
            Some(ptr) => {
                let mapped = MappedImage::at_preferred(&img).expect("mapping at preferred base");
                (ptr, img.optional.image_base, mapped)
            }
            None => {
                let fallback = allocate_at(0, img.optional.size_of_image as usize);
                let Some(ptr) = fallback else {
                    rt::log(format_args!(
                        "VirtualAlloc failed on both preferred and OS-chosen base"
                    ));
                    return 3;
                };
                let actual = ptr as u64;
                let mapped = match MappedImage::rebased(&img, actual) {
                    Ok(m) => m,
                    Err(err) => {
                        rt::log(format_args!("rebase to 0x{actual:X} failed: {err}"));
                        return 3;
                    }
                };
                rt::log(format_args!("preferred base busy; rebased to 0x{actual:X}"));
                (ptr, actual, mapped)
            }
        };

    // 2) Copy the mapped image into the committed region.
    unsafe {
        std::ptr::copy_nonoverlapping(
            mapped.bytes().as_ptr(),
            region_ptr as *mut u8,
            mapped.size(),
        );
    }
    rt::set_guest_image_base(actual_base);
    rt::set_guest_image_size(img.optional.size_of_image as u64);
    rt::set_guest_args(
        std::iter::once(image_path.display().to_string())
            .chain(guest_args.iter().cloned())
            .collect(),
    );

    // 3) Bind imports: write each handler address into the IAT in place.
    let status = mead_winapi::bind_image(&img, |rva, value| unsafe {
        (((region_ptr as usize) + rva as usize) as *mut u64).write(value);
    });
    let delay_status = mead_winapi::bind_delay_imports(&img, |rva, value| unsafe {
        (((region_ptr as usize) + rva as usize) as *mut u64).write(value);
    });
    if delay_status.bound > 0 {
        rt::log(format_args!(
            "pre-bound {} delay-load imports ({} missed)",
            delay_status.bound,
            delay_status.missed.len()
        ));
    }
    let bound = status.bound;

    // Unimplemented imports get diagnostic trap stubs in an RWX pool (same
    // design as the Linux runner): the guest runs, the call logs and returns
    // zero, and the guest's own fallbacks decide what happens next.
    let trap_count = status.missed.len();
    let mut trap_pool = if trap_count == 0 {
        None
    } else {
        let size = trap_count.checked_mul(32).expect("trap pool size");
        match allocate_pool(size) {
            Some(pool) => Some(pool),
            None => {
                rt::log(format_args!(
                    "cannot allocate import-trap pool ({size} bytes)"
                ));
                return 3;
            }
        }
    };

    let mut trap_index = 0usize;
    for library in img.imports() {
        for (index, symbol) in library.imports.iter().enumerate() {
            let import_name = match symbol {
                mead_pe::Symbol::Name { name, .. } => Some(name.as_str()),
                mead_pe::Symbol::Ordinal(_) => None,
            };
            let implemented = import_name
                .and_then(mead_winapi::resolve_function)
                .or_else(|| {
                    import_name.and_then(|name| mead_winapi::resolve_data(&library.dll_name, name))
                })
                .or_else(|| {
                    symbol
                        .ordinal()
                        .and_then(|ord| mead_winapi::resolve_ordinal(&library.dll_name, ord))
                })
                .is_some();
            if implemented {
                continue;
            }

            let display_name = import_name
                .map(str::to_string)
                .or_else(|| {
                    symbol
                        .ordinal()
                        .map(|ordinal| format!("ordinal #{ordinal}"))
                })
                .unwrap_or_else(|| "<unknown>".to_string());
            let id = mead_winapi::trap::register(&library.dll_name, &display_name);
            let stub_offset = trap_index * 32;
            let pool_base = *trap_pool.as_mut().expect("nonempty trap set has a pool") as usize;
            unsafe {
                mead_winapi::trap::write_stub(
                    (pool_base + stub_offset) as *mut u8,
                    id,
                    mead_winapi::trap::handler_address(),
                );
                let iat_rva = library.iat_rva + index as u32 * 8;
                (((region_ptr as usize) + iat_rva as usize) as *mut u64)
                    .write((pool_base + stub_offset) as u64);
            }
            trap_index += 1;
        }
    }
    if trap_count > 0 {
        rt::log(format_args!(
            "UNBOUND imports ({}): {}",
            trap_count,
            status
                .missed
                .iter()
                .map(|(dll, sym)| format!("{dll}!{sym}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    rt::log(format_args!(
        "bound {bound} implemented imports; installed {trap_count} diagnostic traps ({} total) into IAT at 0x{actual_base:X}",
        img.imported_symbol_count()
    ));

    // Unwind support: register the guest's .pdata with the OS unwinder, so
    // guest frames unwind like host frames. There is deliberately no custom
    // VEH here — cdb / Windows Error Reporting serve as the crash
    // diagnostics (a hand-rolled VEH was measured to be the *cause* of
    // recursion, not the cure).
    unsafe {
        if let Some(entry) = img.data_directories.get(mead_pe::Directory::Exception) {
            // .pdata is an array of RUNTIME_FUNCTION (12 bytes each on x64).
            let count = entry.size / 12;
            let table = ((region_ptr as usize) + entry.rva as usize) as *mut u8;
            let ok = RtlAddFunctionTable(table, count, actual_base);
            rt::log(format_args!(
                "registered .pdata with unwinder: {count} entries (RtlAddFunctionTable={ok})"
            ));
        }
    }

    let guest_tls = match prepare_windows_tls(&img, &mapped, actual_base) {
        Ok(tls) => tls,
        Err(error) => {
            rt::log(format_args!("TLS setup failed: {error}"));
            return 3;
        }
    };

    // Enter the guest. Two modes:
    //   MEAD_MAIN_THREAD=1 → the main host thread (matches the Linux runner;
    //     needed for debugging — some hangs only reproduce on spawned threads)
    //   default → a spawned thread with a big stack, joined for the result.
    let entry_va = actual_base + img.optional.entry_rva as u64;
    rt::log(format_args!(
        "entering entry point at 0x{entry_va:X} (native x86-64)"
    ));

    // Optional cdb breakpoints for guest forensics. Start the process under
    // cdb when this is set; otherwise INT3 is an unhandled breakpoint.
    // Example: MEAD_BREAK_GUEST_RVAS=8039f.
    if let Ok(spec) = std::env::var("MEAD_BREAK_GUEST_RVAS") {
        for item in spec
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            let digits = item.trim_start_matches("0x").trim_start_matches("0X");
            match u64::from_str_radix(digits, 16) {
                Ok(rva) if rva < img.optional.size_of_image as u64 => unsafe {
                    (region_ptr as *mut u8)
                        .add(rva as usize)
                        .write_volatile(0xCC);
                    rt::log(format_args!("armed cdb int3 at guest rva 0x{rva:X}"));
                },
                Ok(rva) => rt::log(format_args!(
                    "ignored cdb breakpoint rva 0x{rva:X} outside image"
                )),
                Err(_) => rt::log(format_args!("invalid MEAD_BREAK_GUEST_RVAS item {item:?}")),
            }
        }
    }

    if std::env::var_os("MEAD_MAIN_THREAD").is_some() {
        let code = run_guest_thread(entry_va, actual_base, guest_tls);
        rt::log(format_args!("entry returned 0x{code:X}"));
        return rt::guest_exit_code();
    }

    let entry_code = {
        let (tx, rx) = std::sync::mpsc::channel::<u32>();
        std::thread::Builder::new()
            .name("mead-guest".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let code = run_guest_thread(entry_va, actual_base, guest_tls);
                let _ = tx.send(code);
            })
            .expect("spawn guest thread");
        rx.recv().expect("guest thread finished")
    };

    rt::log(format_args!(
        "entry returned 0x{entry_code:X}; recorded exit code {}",
        rt::guest_exit_code()
    ));
    unsafe {
        VirtualFree(region_ptr, 0, 0x8000); // MEM_RELEASE
    }
    if rt::guest_exit_code() == 0 {
        rt::set_guest_exit_code(entry_code as i64);
    }
    rt::guest_exit_code()
}

fn allocate_at(base: u64, size: usize) -> Option<*mut c_void> {
    let ptr = unsafe {
        VirtualAlloc(
            base as *mut c_void,
            size,
            VIRTUAL_MEM_RESERVE_COMMIT,
            PAGE_EXECUTE_READWRITE,
        )
    };
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

/// Return the highest static TLS index used by any loaded host module and the
/// size of the portion of the current thread's vector that must be preserved.
fn host_static_tls_layout() -> Result<(Option<u32>, usize), String> {
    let process = unsafe { GetCurrentProcess() };
    let mut needed = 0u32;
    if unsafe { K32EnumProcessModules(process, std::ptr::null_mut(), 0, &mut needed) } == 0 {
        return Err("K32EnumProcessModules(size query) failed".to_string());
    }

    let pointer_size = std::mem::size_of::<usize>();
    let mut modules = vec![std::ptr::null_mut(); needed as usize / pointer_size + 8];
    let module_count = loop {
        let buffer_bytes = modules
            .len()
            .checked_mul(pointer_size)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or_else(|| "host module list is too large".to_string())?;
        let mut actual_bytes = 0u32;
        if unsafe {
            K32EnumProcessModules(
                process,
                modules.as_mut_ptr(),
                buffer_bytes,
                &mut actual_bytes,
            )
        } == 0
        {
            return Err("K32EnumProcessModules failed".to_string());
        }
        if actual_bytes <= buffer_bytes {
            break actual_bytes as usize / pointer_size;
        }
        let count = actual_bytes as usize / pointer_size + 8;
        if count > 65_536 {
            return Err("host module list exceeds the safety limit".to_string());
        }
        modules.resize(count, std::ptr::null_mut());
    };

    let mut highest_index = None::<u32>;
    for &module in &modules[..module_count] {
        if module.is_null() {
            continue;
        }
        let mut info = HostModuleInfo {
            base: std::ptr::null_mut(),
            image_size: 0,
            entry_point: std::ptr::null_mut(),
        };
        if unsafe {
            K32GetModuleInformation(
                process,
                module,
                &mut info,
                std::mem::size_of::<HostModuleInfo>() as u32,
            )
        } == 0
            || info.base.is_null()
            || info.image_size < 0x100
        {
            continue;
        }

        // Parse only the mapped PE headers needed to find the TLS directory.
        let base = info.base.cast::<u8>();
        let image_size = info.image_size as usize;
        let e_lfanew = unsafe { base.add(0x3C).cast::<i32>().read_unaligned() };
        if e_lfanew < 0 {
            continue;
        }
        let nt_offset = e_lfanew as usize;
        let Some(optional_offset) = nt_offset.checked_add(24) else {
            continue;
        };
        if optional_offset
            .checked_add(0xC0)
            .is_none_or(|end| end > image_size)
        {
            continue;
        }
        if unsafe { base.add(nt_offset).cast::<u32>().read_unaligned() } != 0x0000_4550 {
            continue;
        }
        let file_header = unsafe { base.add(nt_offset + 4) };
        let optional_size = unsafe { file_header.add(16).cast::<u16>().read_unaligned() } as usize;
        if optional_size < 0xC0 || optional_offset + optional_size > image_size {
            continue;
        }
        let optional = unsafe { base.add(optional_offset) };
        if unsafe { optional.cast::<u16>().read_unaligned() } != 0x20B {
            continue;
        }
        let directory_count = unsafe { optional.add(0x6C).cast::<u32>().read_unaligned() };
        if directory_count <= 9 {
            continue;
        }
        let tls_entry = unsafe { optional.add(0x70 + 9 * 8) };
        let tls_rva = unsafe { tls_entry.cast::<u32>().read_unaligned() } as usize;
        if tls_rva == 0 || tls_rva.checked_add(40).is_none_or(|end| end > image_size) {
            continue;
        }
        let tls = unsafe { base.add(tls_rva) };
        let index_address = unsafe { tls.add(16).cast::<u64>().read_unaligned() } as usize;
        let module_start = info.base as usize;
        let Some(module_end) = module_start.checked_add(image_size) else {
            continue;
        };
        if index_address < module_start
            || index_address
                .checked_add(4)
                .is_none_or(|end| end > module_end)
        {
            continue;
        }
        let index = unsafe { (index_address as *const u32).read_unaligned() };
        highest_index = Some(highest_index.map_or(index, |highest| highest.max(index)));
    }

    let slot_count = highest_index.map(|index| index as usize + 1).unwrap_or(0);
    Ok((highest_index, slot_count))
}

/// Callback used by mead-winapi after a host DLL load. The loader may have
/// added TLS-bearing modules after the initial guest setup, so the current
/// thread's host TLS vector must be re-enumerated before we choose a new slot.
unsafe extern "win64" fn guest_tls_layout_callback(
    highest_index: *mut u32,
    slot_count: *mut usize,
) -> i32 {
    if highest_index.is_null() || slot_count.is_null() {
        return 0;
    }
    match host_static_tls_layout() {
        Ok((highest, slots)) => {
            unsafe {
                highest_index.write(highest.unwrap_or(u32::MAX));
                slot_count.write(slots);
            }
            1
        }
        Err(error) => {
            rt::log(format_args!("host TLS enumeration failed: {error}"));
            0
        }
    }
}

/// Address of TEB.ThreadLocalStoragePointer on the current x64 Windows thread.
unsafe fn current_teb_tls_vector() -> *mut *mut usize {
    let teb: *mut u8;
    unsafe {
        std::arch::asm!(
            "mov {}, gs:[0x30]",
            out(reg) teb,
            options(nostack, preserves_flags, readonly)
        );
        teb.add(0x58).cast::<*mut usize>()
    }
}

/// Guest's statically-declared PE TLS, prepared before starting its thread.
struct GuestTls {
    index: u32,
    index_address: usize,
    host_tls_slots: usize,
    template: Vec<u8>,
    zero_fill: usize,
    callback_vas: Vec<usize>,
}

/// Select a static TLS slot beyond the host modules, populate the image's TLS
/// index, and copy the template metadata for the guest thread.
fn prepare_windows_tls(
    image: &Image<'_>,
    mapped: &MappedImage,
    image_base: u64,
) -> Result<Option<GuestTls>, String> {
    let Some(tls) = image.tls() else {
        return Ok(None);
    };

    let template = if tls.raw_data_start_va == 0 || tls.raw_data_end_va == 0 {
        Vec::new()
    } else {
        let start = image
            .va_to_rva(tls.raw_data_start_va)
            .map_err(|error| error.to_string())? as usize;
        let end = image
            .va_to_rva(tls.raw_data_end_va)
            .map_err(|error| error.to_string())? as usize;
        if end < start || end > mapped.size() {
            return Err("invalid TLS template RVA range".to_string());
        }
        mapped.bytes()[start..end].to_vec()
    };
    let index_rva = image
        .va_to_rva(tls.index_va)
        .map_err(|error| error.to_string())? as usize;
    if index_rva
        .checked_add(4)
        .is_none_or(|end| end > mapped.size())
    {
        return Err("TLS index lies outside SizeOfImage".to_string());
    }
    let (highest_host_index, host_tls_slots) = host_static_tls_layout()?;
    let index = highest_host_index
        .unwrap_or(0)
        .checked_add(mead_winapi::kernel32::GUEST_STATIC_TLS_INDEX_GAP)
        .ok_or_else(|| "guest TLS index overflow".to_string())?;
    if index > 65_535 {
        return Err(format!(
            "guest static TLS index {index} exceeds the safety limit"
        ));
    }
    let index_address = image_base as usize + index_rva;
    unsafe { (index_address as *mut u32).write(index) };

    let callback_vas = tls
        .callback_rvas
        .iter()
        .map(|rva| image_base as usize + *rva as usize)
        .collect();
    rt::log(format_args!(
        "prepared guest static TLS: slot {index} (host vector has {host_tls_slots} entries), template {} bytes + {} zero-fill, {} callbacks",
        template.len(),
        tls.size_of_zero_fill,
        tls.callback_rvas.len()
    ));
    Ok(Some(GuestTls {
        index,
        index_address,
        host_tls_slots,
        template,
        zero_fill: tls.size_of_zero_fill as usize,
        callback_vas,
    }))
}

/// Install the guest TLS block and callbacks on this host thread, then invoke
/// the entry point. The block remains live for the entire guest lifetime.
fn run_guest_thread(entry_va: u64, image_base: u64, tls: Option<GuestTls>) -> u32 {
    if let Some(tls) = tls.as_ref() {
        let size = tls.template.len().saturating_add(tls.zero_fill);
        let mut block = vec![0u8; size].into_boxed_slice();
        block[..tls.template.len()].copy_from_slice(&tls.template);
        let block = Box::leak(block).as_mut_ptr();

        let teb_tls_vector = unsafe { current_teb_tls_vector() };
        let host_vector = unsafe { teb_tls_vector.read() };
        if tls.host_tls_slots != 0 && host_vector.is_null() {
            rt::log(format_args!("host TEB has no static TLS vector"));
            return 3;
        }
        let vector_len = tls.index as usize + 1;
        let mut vector = vec![0usize; vector_len].into_boxed_slice();
        if tls.host_tls_slots != 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(host_vector, vector.as_mut_ptr(), tls.host_tls_slots);
            }
        }
        vector[tls.index as usize] = block as usize;
        // The OS may replace this array while loading a TLS-bearing DLL. Leak
        // ours deliberately: the guest thread must never observe a dangling
        // static TLS vector, and its host TLS entries are preserved verbatim.
        let vector = Box::leak(vector);
        unsafe { teb_tls_vector.write(vector.as_mut_ptr()) };
        unsafe {
            mead_winapi::kernel32::register_guest_static_tls(
                tls.index,
                tls.index_address as *mut u32,
                block,
                vector.as_mut_ptr(),
                guest_tls_layout_callback,
            );
        }
        rt::log(format_args!(
            "installed guest static TLS block at TEB vector slot {}",
            tls.index
        ));

        for &callback_va in &tls.callback_vas {
            let callback: extern "system" fn(*mut c_void, u32, *mut c_void) =
                unsafe { std::mem::transmute(callback_va) };
            callback(image_base as *mut c_void, 1, std::ptr::null_mut()); // DLL_PROCESS_ATTACH
        }
    }

    let entry: extern "system" fn() -> u32 = unsafe { std::mem::transmute(entry_va as usize) };
    let code = entry();

    if let Some(tls) = tls {
        for &callback_va in tls.callback_vas.iter().rev() {
            let callback: extern "system" fn(*mut c_void, u32, *mut c_void) =
                unsafe { std::mem::transmute(callback_va) };
            callback(image_base as *mut c_void, 0, std::ptr::null_mut()); // DLL_PROCESS_DETACH
        }
        // The static block/vector remain valid until host thread teardown.
        mead_winapi::kernel32::clear_guest_static_tls();
    }
    code
}

/// Allocate an RWX pool for import-trap stubs (the OS-chosen base is fine).
fn allocate_pool(size: usize) -> Option<*mut c_void> {
    allocate_at(0, (size + 0xFFF) & !0xFFF)
}

/// Install embedded RT_STRING entries, then look for a Windows MUI satellite
/// if the executable has no embedded string table. Common locations are an
/// app-local language directory and, on Windows, System32\<locale>.
fn install_guest_string_resources(image_path: &Path, image: &Image<'_>) {
    mead_winapi::resources::install_string_resources(image.resources());

    let Some(file_name) = image_path.file_name() else {
        return;
    };
    let mut mui_name = OsString::from(file_name);
    mui_name.push(".mui");
    let locale = std::env::var_os("MEAD_UI_LANGUAGE").unwrap_or_else(|| OsString::from("en-US"));
    let mut candidates = Vec::<PathBuf>::new();

    if let Some(mui_dir) = std::env::var_os("MEAD_MUI_DIR") {
        let root = PathBuf::from(mui_dir);
        candidates.push(root.join(&locale).join(&mui_name));
        candidates.push(root.join(&mui_name));
    }
    if let Some(parent) = image_path.parent() {
        candidates.push(parent.join(&locale).join(&mui_name));
        candidates.push(parent.join(&mui_name));
    }

    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        let system32 = PathBuf::from(system_root).join("System32");
        candidates.push(system32.join(&locale).join(&mui_name));
        candidates.push(system32.join(&mui_name));
    }

    let mut tried = std::collections::HashSet::new();
    for candidate in candidates {
        if !tried.insert(candidate.clone()) || !candidate.is_file() {
            continue;
        }
        let Ok(mui_bytes) = std::fs::read(&candidate) else {
            continue;
        };
        let Ok(mui_image) = Image::parse(&mui_bytes) else {
            continue;
        };
        let count = mead_winapi::resources::merge_string_resources(mui_image.resources());
        if count > 0 {
            rt::log(format_args!(
                "loaded {count} RT_STRING entries from MUI satellite {}",
                candidate.display()
            ));
            return;
        }
    }
    rt::log(format_args!(
        "no embedded or discoverable MUI RT_STRING resources for {} (set MEAD_MUI_DIR / MEAD_UI_LANGUAGE)",
        image_path.display()
    ));
}
