//! Native x86-64 PE execution on a Linux host.
//!
//! The guest still uses the Windows x64 ABI. Imports are Rust `extern
//! "win64"` stubs, while this module supplies executable memory and a minimal
//! GS-based TEB/PEB. No Windows DLLs or shell services are loaded.

use std::path::Path;

use mead_loader::MappedImage;
use mead_pe::{Image, TlsDirectory};
use mead_rt as rt;

use mead_host::linux::{ExecutableMapping, GuestThreadEnvironment};

pub fn run(image_path: &Path, guest_args: &[String]) -> i32 {
    let bytes = match std::fs::read(image_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: {}: {err}", image_path.display());
            return 1;
        }
    };
    let image = match Image::parse(&bytes) {
        Ok(image) => image,
        Err(err) => {
            eprintln!("error: {}: {err}", image_path.display());
            return 1;
        }
    };

    mead_winapi::version::set_version_resource(
        image
            .resources()
            .and_then(|resources| resources.find_data_by_id_path(&[mead_pe::RT_VERSION]))
            .map(|resource| resource.bytes),
    );
    install_guest_string_resources(image_path, &image);

    rt::log(format_args!(
        "Linux x86-64 host: guest {} ({} bytes, image size 0x{:X}, entry RVA 0x{:X})",
        image_path.display(),
        bytes.len(),
        image.optional.size_of_image,
        image.optional.entry_rva
    ));

    let mut mapping = match ExecutableMapping::allocate(
        image.optional.size_of_image as usize,
        image.optional.image_base,
    ) {
        Ok(mapping) => mapping,
        Err(err) => {
            eprintln!("error: cannot reserve guest image memory: {err}");
            return 3;
        }
    };
    let actual_base = mapping.base();
    let mapped = if actual_base == image.optional.image_base {
        MappedImage::at_preferred(&image)
    } else {
        MappedImage::rebased(&image, actual_base)
    };
    let mapped = match mapped {
        Ok(mapped) => mapped,
        Err(err) => {
            eprintln!("error: cannot map guest at 0x{actual_base:X}: {err}");
            return 3;
        }
    };
    unsafe {
        std::ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), mapping.as_mut_ptr(), mapped.size());
    }
    rt::set_guest_image_base(actual_base);
    rt::set_guest_image_size(image.optional.size_of_image as u64);
    mead_host::linux::install_crash_reporter();
    mead_host::linux::set_crash_guest_image(actual_base, image.optional.size_of_image as u64);
    // Optional watchpoints for on-host debugging: MEAD_WATCH_RVAS="0x1,0x2,..."
    if let Ok(list) = std::env::var("MEAD_WATCH_RVAS") {
        let rvas: Vec<u64> = list
            .split(',')
            .filter_map(|item| {
                let item = item.trim();
                if item.is_empty() {
                    None
                } else {
                    u64::from_str_radix(item.trim_start_matches("0x"), 16).ok()
                }
            })
            .collect();
        if !rvas.is_empty() {
            unsafe { mead_host::linux::arm_guest_watchpoints(actual_base, &rvas) };
        }
    }
    rt::set_guest_args(
        std::iter::once(image_path.display().to_string())
            .chain(guest_args.iter().cloned())
            .collect(),
    );

    let status = mead_winapi::bind_image(&image, |rva, value| unsafe {
        ((mapping.as_mut_ptr().add(rva as usize)) as *mut u64).write(value);
    });
    let trap_count = status.missed.len();
    let mut trap_pool = if trap_count == 0 {
        None
    } else {
        let size = trap_count
            .checked_mul(32)
            .ok_or_else(|| "import-trap pool size overflow".to_string());
        match size
            .and_then(|size| ExecutableMapping::allocate(size, 0).map_err(|err| err.to_string()))
        {
            Ok(pool) => Some(pool),
            Err(err) => {
                eprintln!("error: cannot allocate import traps: {err}");
                return 3;
            }
        }
    };

    let mut trap_index = 0usize;
    for library in image.imports() {
        for (index, symbol) in library.imports.iter().enumerate() {
            if mead_winapi::is_import_resolved(&library.dll_name, symbol) {
                continue;
            }

            let import_name = match symbol {
                mead_pe::Symbol::Name { name, .. } => Some(name.as_str()),
                mead_pe::Symbol::Ordinal(_) => None,
            };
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
            let pool = trap_pool.as_mut().expect("nonempty trap set has a pool");
            unsafe {
                mead_winapi::trap::write_stub(
                    pool.as_mut_ptr().add(stub_offset),
                    id,
                    mead_winapi::trap::handler_address(),
                );
                let iat_rva = library.iat_rva + index as u32 * 8;
                ((mapping.as_mut_ptr().add(iat_rva as usize)) as *mut u64)
                    .write(pool.base() as usize as u64 + stub_offset as u64);
            }
            trap_index += 1;
        }
    }
    rt::log(format_args!(
        "bound {} implemented imports; installed {trap_count} diagnostic traps ({} total) at image 0x{actual_base:X}",
        status.bound,
        image.imported_symbol_count()
    ));

    let tls = match prepare_tls(&image, &mapped, actual_base) {
        Ok(tls) => tls,
        Err(err) => {
            eprintln!("error: TLS setup failed: {err}");
            return 3;
        }
    };

    if let Some((index, template, zero_fill)) = &tls {
        mead_winapi::kernel32::register_linux_tls_template(*index, template.clone(), *zero_fill);
    }

    let entry_va = actual_base + image.optional.entry_rva as u64;
    let tls_callbacks = tls_callbacks(&image);
    rt::log(format_args!(
        "entering guest entry at 0x{entry_va:X} with Win64 ABI and mead TEB"
    ));

    let exit_code = {
        let (send, receive) = std::sync::mpsc::channel();
        let base = actual_base;
        let entry = entry_va as usize;
        std::thread::Builder::new()
            .name("mead-linux-guest".to_string())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let mut teb = GuestThreadEnvironment::new(base);
                if let Some((index, template, zero_fill)) = tls {
                    if let Err(err) = teb.install_tls_block(index, &template, zero_fill) {
                        rt::log(format_args!("TLS block allocation failed: {err}"));
                        let _ = send.send(3u32);
                        return;
                    }
                }
                let _gs = match teb.activate() {
                    Ok(guard) => guard,
                    Err(err) => {
                        rt::log(format_args!("arch_prctl(ARCH_SET_GS) failed: {err}"));
                        let _ = send.send(3u32);
                        return;
                    }
                };

                // x64 PE TLS callbacks run before the executable entry point.
                for callback_rva in &tls_callbacks {
                    let callback: extern "win64" fn(u64, u32, usize) =
                        unsafe { std::mem::transmute((base + *callback_rva as u64) as usize) };
                    callback(base, 1, 0); // DLL_PROCESS_ATTACH
                }

                let entry_fn: extern "win64" fn() -> u32 = unsafe { std::mem::transmute(entry) };
                let code = entry_fn();
                let _ = send.send(code);
            })
            .expect("spawn Linux guest thread");
        receive.recv().unwrap_or(3)
    };

    if rt::guest_exit_code() == 0 {
        rt::set_guest_exit_code(exit_code as i64);
    }
    rt::log(format_args!(
        "guest entry returned 0x{exit_code:X}; exit code {}",
        rt::guest_exit_code()
    ));
    rt::guest_exit_code()
}

/// Prepare the static TLS template for the guest thread. The returned tuple
/// owns the template bytes until the TLS block is allocated in that thread.
fn prepare_tls(
    image: &Image<'_>,
    mapped: &MappedImage,
    actual_base: u64,
) -> Result<Option<(usize, Vec<u8>, usize)>, String> {
    let Some(tls) = image.tls() else {
        return Ok(None);
    };

    let template = if tls.raw_data_start_va == 0 || tls.raw_data_end_va == 0 {
        Vec::new()
    } else {
        let start = image
            .va_to_rva(tls.raw_data_start_va)
            .map_err(|err| err.to_string())? as usize;
        let end = image
            .va_to_rva(tls.raw_data_end_va)
            .map_err(|err| err.to_string())? as usize;
        if end < start || end > mapped.size() {
            return Err("invalid TLS template RVA range".into());
        }
        mapped.bytes()[start..end].to_vec()
    };

    let index_rva = image
        .va_to_rva(tls.index_va)
        .map_err(|err| err.to_string())? as usize;
    if index_rva + 4 > mapped.size() {
        return Err("TLS index lies outside SizeOfImage".into());
    }
    unsafe {
        ((actual_base as usize + index_rva) as *mut u32).write(0);
    }
    Ok(Some((0, template, tls.size_of_zero_fill as usize)))
}

fn tls_callbacks(image: &Image<'_>) -> Vec<u32> {
    image
        .tls()
        .map(|tls: &TlsDirectory| tls.callback_rvas.clone())
        .unwrap_or_default()
}

fn install_guest_string_resources(image_path: &Path, image: &Image<'_>) {
    mead_winapi::resources::install_string_resources(image.resources());
    let Some(file_name) = image_path.file_name() else {
        return;
    };
    let mut mui_name = std::ffi::OsString::from(file_name);
    mui_name.push(".mui");
    let locale = std::env::var_os("MEAD_UI_LANGUAGE").unwrap_or_else(|| "en-US".into());
    let mut candidates = Vec::<std::path::PathBuf>::new();
    if let Some(mui_dir) = std::env::var_os("MEAD_MUI_DIR") {
        let root = std::path::PathBuf::from(mui_dir);
        candidates.push(root.join(&locale).join(&mui_name));
        candidates.push(root.join(&mui_name));
    }
    if let Some(parent) = image_path.parent() {
        candidates.push(parent.join(&locale).join(&mui_name));
        candidates.push(parent.join(&mui_name));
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
        "no embedded or discoverable MUI resources for {} (searched app-local paths; set MEAD_MUI_DIR / MEAD_UI_LANGUAGE)",
        image_path.display()
    ));
}
