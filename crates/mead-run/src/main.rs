//! mead — runtime CLI.
//!
//! Subcommands today:
//!
//! ```text
//! mead dump <exe>            full report (headers, imports, relocations)
//! mead verify <exe>          loader dry-run: map + relocations
//! mead summary <exe>...      one line per image
//! mead run <exe> [args...]   execute the image (Windows x64 host, phase 1)
//! ```

#[cfg(target_os = "linux")]
mod run_linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod run_x86;
#[cfg(target_os = "linux")]
mod install_msi;
#[cfg(target_os = "linux")]
mod install_runtime_msi;
#[cfg(target_os = "linux")]
mod msi_database;
#[cfg(windows)]
mod run_windows;

use std::path::{Path, PathBuf};

fn main() {
    // Full backtraces with addresses — guest frames get annotated as RVAs at
    // the trap sites.
    std::env::set_var("RUST_BACKTRACE", "full");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("dump") if args.len() == 2 => cmd_dump(Path::new(&args[1])),
        Some("verify") if args.len() == 2 => cmd_verify(Path::new(&args[1])),
        Some("summary") if args.len() >= 2 => {
            cmd_summary(&args[1..].iter().map(PathBuf::from).collect::<Vec<_>>())
        }
        #[cfg(target_os = "linux")]
        Some("msi-inspect") if (2..=3).contains(&args.len()) => {
            match msi_database::inspect(Path::new(&args[1]), args.get(2).map(String::as_str)) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!("error: {}: {error}", args[1]);
                    1
                }
            }
        }
        Some("run") if args.len() >= 2 => cmd_run(Path::new(&args[1]), &args[2..]),
        _ => {
            eprintln!("usage:");
            eprintln!("  mead dump <image>          full PE report");
            eprintln!("  mead verify <image>        loader dry-run: map + relocations");
            eprintln!("  mead summary <image>...    one line per image");
            eprintln!("  mead run <image> [args..]  execute the image (native x64 host)");
            #[cfg(target_os = "linux")]
            eprintln!("  mead run <package.msi> /qn  silent PuTTY 0.85 x64 installation");
            #[cfg(target_os = "linux")]
            eprintln!("  mead msi-inspect <package.msi> [table]  list MSI tables or print a table");
            2
        }
    };
    std::process::exit(code);
}

fn cmd_run(path: &Path, args: &[String]) -> i32 {
    #[cfg(windows)]
    {
        run_windows::run(path, args)
    }
    #[cfg(target_os = "linux")]
    {
        if path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("msi")) {
            return match install_msi::run(path, args) {
                Ok(()) => 0,
                Err(error) => { eprintln!("error: {}: {error}", path.display()); 1 }
            };
        }
        mead_winapi::kernel32::initialize_inherited_console_control();
        run_linux::run(path, args)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (path, args);
        eprintln!("error: native guest execution is not implemented on this host yet");
        3
    }
}

fn read_image(path: &Path) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            eprintln!("error: {}: {err}", path.display());
            None
        }
    }
}

fn parse_or_complain<'a>(path: &Path, bytes: &'a [u8]) -> Option<Image<'a>> {
    match Image::parse(bytes) {
        Ok(image) => Some(image),
        Err(err) => {
            eprintln!("error: {}: {err}", path.display());
            None
        }
    }
}

use mead_pe::Image;

use mead_loader::MappedImage;

fn cmd_dump(path: &Path) -> i32 {
    let Some(bytes) = read_image(path) else {
        return 1;
    };
    let Some(image) = parse_or_complain(path, &bytes) else {
        return 1;
    };

    let file_len = bytes.len();
    println!("########## {}  ({} bytes)", path.display(), file_len);
    println!(
        "    Machine={}  {}  Subsystem={}  EntryPoint=RVA 0x{:X}  ImageBase=0x{:X}  Characteristics=0x{:X}",
        image.coff.machine,
        if image.optional.is_pe32plus { "PE32+" } else { "PE32" },
        image.optional.subsystem,
        image.optional.entry_rva,
        image.optional.image_base,
        image.coff.characteristics,
    );

    let sections: Vec<String> = image
        .sections
        .iter()
        .map(|s| {
            format!(
                "{}(VA 0x{:X},raw 0x{:X})",
                s.name, s.virtual_address, s.size_of_raw_data
            )
        })
        .collect();
    println!("    Sections: {}", sections.join(" "));

    let dirs: Vec<String> = image
        .data_directories
        .present()
        .map(|(dir, entry)| format!("{}(0x{:X},{})", dir.name(), entry.rva, entry.size))
        .collect();
    println!(
        "    DataDirs: {}",
        if dirs.is_empty() {
            "-".to_string()
        } else {
            dirs.join(" ")
        }
    );

    if image.is_clr() {
        println!("    *** .NET (CLI) image ***");
    }

    if let Some(exports) = image.exports() {
        println!(
            "    Exports ({}, ordinal_base={}): {} symbols",
            exports.dll_name,
            exports.ordinal_base,
            exports.exports.len()
        );
    }

    println!(
        "    Import summary: {} DLLs, {} functions",
        image.imports().len(),
        image.imported_symbol_count()
    );
    for lib in image.imports() {
        println!("      === {} ({}) ===", lib.dll_name, lib.imports.len());
        let names: Vec<String> = lib.imports.iter().map(symbol_to_string).collect();
        println!("        {}", names.join(", "));
    }

    if !image.delay_imports().is_empty() {
        println!(
            "    Delay imports: {} DLLs, {} functions",
            image.delay_imports().len(),
            image.delay_imported_symbol_count()
        );
        for lib in image.delay_imports() {
            let names: Vec<String> = lib.imports.iter().map(symbol_to_string).collect();
            println!(
                "      DELAY-IMPORT {} ({}): {}",
                lib.dll_name,
                lib.imports.len(),
                names.join(", ")
            );
        }
    }

    if let Some(tls) = image.tls() {
        println!(
            "    TLS directory: callbacks_va=0x{:X} callbacks={} (rvas: {})",
            tls.callbacks_va,
            tls.callback_rvas.len(),
            tls.callback_rvas
                .iter()
                .map(|rva| format!("0x{rva:X}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let relocs: usize = image.relocations().iter().map(|b| b.entries.len()).sum();
    let mut type_counts: std::collections::BTreeMap<String, usize> = Default::default();
    for block in image.relocations() {
        for entry in &block.entries {
            let name = match entry.typ {
                mead_pe::RelocationType::Absolute => "ABSOLUTE".to_string(),
                mead_pe::RelocationType::HighLow => "HIGHLOW".to_string(),
                mead_pe::RelocationType::Dir64 => "DIR64".to_string(),
                mead_pe::RelocationType::Other(raw) => format!("type{raw}"),
            };
            *type_counts.entry(name).or_default() += 1;
        }
    }
    let histogram: Vec<String> = type_counts
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    println!(
        "    Relocations: {} blocks, {} entries ({})",
        image.relocations().len(),
        relocs,
        histogram.join(", ")
    );

    0
}

fn cmd_verify(path: &Path) -> i32 {
    const REBASE_CANDIDATE: u64 = 0x0000_7FF0_0000_0000;

    let Some(bytes) = read_image(path) else {
        return 1;
    };
    let Some(image) = parse_or_complain(path, &bytes) else {
        return 1;
    };

    println!("verify: {}", path.display());
    println!(
        "  SizeOfImage=0x{:X}  preferred base=0x{:X}  entry point VA=0x{:X}",
        image.optional.size_of_image,
        image.optional.image_base,
        image.optional.image_base + image.optional.entry_rva as u64
    );
    println!(
        "  import slots awaiting resolution: {} across {} DLLs (IAT binding is the next milestone)",
        image.imported_symbol_count(),
        image.imports().len()
    );

    let preferred = match MappedImage::at_preferred(&image) {
        Ok(mapped) => mapped,
        Err(err) => {
            eprintln!("error: {}: {err}", path.display());
            return 1;
        }
    };
    println!(
        "  map @ preferred base: {} -> {} bytes in memory ({} sections; zero-fill included)",
        bytes.len(),
        preferred.size(),
        image.sections.len()
    );

    let mut type_counts: std::collections::BTreeMap<String, usize> = Default::default();
    for block in image.relocations() {
        for entry in &block.entries {
            let name = match entry.typ {
                mead_pe::RelocationType::Absolute => "ABSOLUTE".to_string(),
                mead_pe::RelocationType::HighLow => "HIGHLOW".to_string(),
                mead_pe::RelocationType::Dir64 => "DIR64".to_string(),
                mead_pe::RelocationType::Other(raw) => format!("type{raw}"),
            };
            *type_counts.entry(name).or_default() += 1;
        }
    }
    let histogram: Vec<String> = type_counts
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    println!(
        "  relocations: {} entries ({})",
        preferred.entries_total(),
        histogram.join(", ")
    );

    let candidate = MappedImage::rebased(&image, REBASE_CANDIDATE);
    match candidate {
        Ok(rebased) => {
            println!(
                "  rebase simulation -> 0x{REBASE_CANDIDATE:X}: patched {}/{} eligible entries (padding {} skipped)",
                rebased.patches_applied(),
                rebased.would_apply(),
                rebased.padding_entries()
            );
            if image.optional.image_base == REBASE_CANDIDATE {
                println!("    (candidate equals preferred base; delta 0, nothing to patch)");
            }
            for patch in rebased.samples().iter().take(3) {
                let (before, after) = if patch.typ == mead_pe::RelocationType::Dir64 {
                    (
                        format!("{:016X}", patch.before),
                        format!("{:016X}", patch.after),
                    )
                } else {
                    (
                        format!("{:08X}", patch.before),
                        format!("{:08X}", patch.after),
                    )
                };
                println!(
                    "    sample: RVA 0x{:X}  {} -> {} ({})",
                    patch.rva,
                    before,
                    after,
                    if patch.typ == mead_pe::RelocationType::Dir64 {
                        "DIR64"
                    } else {
                        "HIGHLOW"
                    }
                );
            }
        }
        Err(err) => {
            println!("  rebase simulation -> 0x{REBASE_CANDIDATE:X}: FAILED ({err})");
        }
    }
    0
}

fn cmd_summary(paths: &[PathBuf]) -> i32 {
    let mut failures = 0;
    for path in paths {
        let Some(bytes) = read_image(path) else {
            failures += 1;
            continue;
        };
        let Some(image) = parse_or_complain(path, &bytes) else {
            failures += 1;
            continue;
        };
        let sym_count = format!(
            "{}/{}",
            image.imports().len(),
            image.imported_symbol_count()
        );
        let delay_count = format!(
            "delay {}/{}",
            image.delay_imports().len(),
            image.delay_imported_symbol_count()
        );
        println!(
            "{:44} {:>3}  {:>9}  {:>8}  {}",
            path.display(),
            image.coff.machine,
            image.optional.subsystem,
            sym_count,
            delay_count,
        );
    }
    if failures > 0 {
        1
    } else {
        0
    }
}

fn symbol_to_string(sym: &mead_pe::Symbol) -> String {
    match sym {
        mead_pe::Symbol::Name { name, .. } => name.clone(),
        mead_pe::Symbol::Ordinal(ord) => format!("<ord {ord}>"),
    }
}
