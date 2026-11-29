//! Native x86-64 PE execution on a Linux host.
//!
//! The guest still uses the Windows x64 ABI. Imports are Rust `extern
//! "win64"` stubs, while this module supplies executable memory and a minimal
//! GS-based TEB/PEB for the executable and its app-local DLLs.

use std::path::Path;

use mead_loader::MappedImage;
use mead_pe::Image;
use mead_rt as rt;
use mead_winapi::kernel32::{
    install_import_traps, notify_linux_exe_tls, register_linux_tls_template, with_dll_initialization, StaticTls,
};

use mead_host::linux::{ExecutableMapping, GuestThreadEnvironment};

pub fn run(image_path: &Path, guest_args: &[String]) -> i32 {
    let pending = match mead_winapi::kernel32::linux_startup_gate::prepare() {
        Ok(pending) => pending,
        Err(error) => {
            eprintln!("error: isolated child bootstrap failed: {error}");
            return 1;
        }
    };

    let (host_image_path, guest_image_path) = match mead_winapi::storage::initialize_drives(image_path) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("error: cannot initialize Mead drives: {error}");
            return 1;
        }
    };

    mead_winapi::storage::restore_inherited_files();
    let image_path = host_image_path.as_path();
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

    if matches!(image.coff.machine, mead_pe::Machine::X86) && !image.optional.is_pe32plus {
        if mead_winapi::kernel32::has_commit_limit() {
            eprintln!("error: process memory limits require the x64 virtual memory backend");
            return 3;
        }
        install_guest_string_resources(image_path, &image);
        if let Some(pending) = pending {
            if let Err(error) = pending.wait(0) {
                eprintln!("error: isolated child did not resume: {error}");
                return 1;
            }
        }
        return crate::run_x86::run(&image, guest_image_path, guest_args);
    }
    if !matches!(image.coff.machine, mead_pe::Machine::X64) || !image.optional.is_pe32plus {
        eprintln!("error: unsupported Windows executable architecture");
        return 3;
    }

    if image_path.file_name().and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("xnviewmp.exe"))
        && image_path.with_file_name("Qt6Gui.dll").is_file()
    {
        mead_winapi::storage::prepare_xnview_environment();
    }

    mead_winapi::version::set_version_image(image_path);
    mead_winapi::version::set_version_resource(
        image
            .resources()
            .and_then(|resources| resources.find_data_by_id_path(&[mead_pe::RT_VERSION]))
            .map(|resource| resource.bytes),
    );
    install_guest_string_resources(image_path, &image);

    rt::log!(format_args!(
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
    mead_winapi::ucrt::linux_time::initialize_clock();
    rt::set_guest_image_base(actual_base);
    rt::set_guest_image_size(image.optional.size_of_image as u64);
    mead_winapi::kernel32::set_main_image_timestamp(image.coff.time_date_stamp);
    if let Some(exports) = image.exports() {
        mead_winapi::kernel32::register_main_exports(image_path, exports);
    }
    mead_host::linux::install_crash_reporter();
    mead_host::linux::install_breakpoint_reporter();
    mead_host::linux::set_crash_guest_image(actual_base, image.optional.size_of_image as u64);
    // Optional watchpoints for on-host debugging: MEAD_WATCH_RVAS="0x1,0x2,..."
    #[cfg(debug_assertions)]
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
    let mut arguments: Vec<_> = std::iter::once(guest_image_path)
        .chain(guest_args.iter().cloned()).collect();
    if !guest_args.iter().any(|arg| {
        matches!(arg.split('=').next(), Some("--type" | "--use-gl" | "--use-angle" | "--disable-gpu"
            | "--disable-software-rasterizer"))
    }) && mead_winapi::user32::chromium_has_software_graphics(image_path)
    {
        rt::log!(format_args!("Using bundled SwiftShader for Chromium graphics on Linux"));
        let delimiter = arguments.iter().position(|arg| arg == "--").unwrap_or(arguments.len());
        arguments.splice(delimiter..delimiter, ["--use-gl=angle".into(), "--use-angle=swiftshader".into()]);
    }
    rt::set_guest_args(arguments);

    let tls = match unsafe { StaticTls::prepare(&image, &mapped, actual_base as usize, 0) } {
        Ok(tls) => tls,
        Err(err) => {
            eprintln!("error: TLS setup failed: {err}");
            return 3;
        }
    };
    if let Some(tls) = &tls {
        register_linux_tls_template(tls.clone());
    }

    let entry_va = actual_base + image.optional.entry_rva as u64;
    let size = mapped.size();
    let exit_code = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("mead-linux-guest".to_string())
            .stack_size(64 * 1024 * 1024)
            .spawn_scoped(scope, move || {
                let teb = GuestThreadEnvironment::new(actual_base);
                if let Some(tls) = &tls {
                    if let Err(err) = tls.install(&teb) {
                        eprintln!("error: TLS block allocation failed: {err}");
                        return 3;
                    }
                }
                let _gs = match teb.activate() {
                    Ok(guard) => guard,
                    Err(err) => {
                        eprintln!("error: arch_prctl(ARCH_SET_GS) failed: {err}");
                        return 3;
                    }
                };

                if let Some(pending) = pending {
                    let startup_image = unsafe { std::slice::from_raw_parts_mut(actual_base as *mut u8, size) };
                    let result = unsafe {
                        pending.wait_with_image(teb.peb_base(), startup_image, &image.sections)
                    };
                    if let Err(error) = result {
                        eprintln!("error: isolated child did not resume: {error}");
                        return 1;
                    }
                }

                let _trap_pool = match with_dll_initialization(|| {
                    let write = |rva: u32, value: u64| {
                        if (rva as usize).checked_add(8).is_some_and(|end| end <= size) {
                            unsafe { ((actual_base as usize + rva as usize) as *mut u64).write_unaligned(value) };
                        }
                    };
                    let status = mead_winapi::bind_image(&image, write);
                    let delay = mead_winapi::bind_delay_imports(&image, write);
                    if mead_rt::trace_enabled("MEAD_TRACE_IMPORTS") {
                        for (kind, bindings) in [("static", &status), ("delay", &delay)] {
                            for (dll, symbol) in &bindings.missed {
                                rt::log!(format_args!(
                                    "unresolved {kind} import in {}: {dll}!{symbol}",
                                    image_path.display()
                                ));
                            }
                        }
                    }
                    let pool = install_import_traps(size, &[&status, &delay], write)?;
                    rt::log!(format_args!(
                        "bound {} implemented imports; installed {} diagnostic traps ({} total) at image 0x{actual_base:X}",
                        status.bound + delay.bound, status.missed.len() + delay.missed.len(),
                        image.imported_symbol_count() + image.delay_imported_symbol_count()
                    ));
                    Ok(pool)
                }) {
                    Ok(pool) => pool,
                    Err(err) => {
                        eprintln!("error: Guest import initialization failed: {err}");
                        return 3;
                    }
                };

                if let Err(error) = unsafe {
                    mead_winapi::kernel32::protect_main_image(
                        actual_base as usize, size, image.optional.size_of_headers as usize, &image.sections,
                    )
                } {
                    eprintln!("error: could not apply main image section protections: {error}");
                    return 3;
                }

                rt::log!(format_args!(
                    "entering guest entry at 0x{entry_va:X} with Win64 ABI and mead TEB"
                ));
                notify_linux_exe_tls(1);
                let entry: extern "win64" fn() -> u32 = unsafe { std::mem::transmute(entry_va as usize) };
                let code = entry();
                notify_linux_exe_tls(0);
                mead_winapi::ole::clear_thread_error_info();
                code
            })
            .expect("spawn Linux guest thread")
            .join()
            .unwrap_or(3)
    });

    if rt::guest_exit_code() == 0 {
        rt::set_guest_exit_code(exit_code as i64);
    }
    rt::log!(format_args!(
        "guest entry returned 0x{exit_code:X}; exit code {}",
        rt::guest_exit_code()
    ));
    rt::guest_exit_code()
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
            rt::log!(format_args!(
                "loaded {count} RT_STRING entries from MUI satellite {}",
                candidate.display()
            ));
            return;
        }
    }
    rt::log!(format_args!(
        "no embedded or discoverable MUI resources for {} (searched app-local paths; set MEAD_MUI_DIR / MEAD_UI_LANGUAGE)",
        image_path.display()
    ));
}
