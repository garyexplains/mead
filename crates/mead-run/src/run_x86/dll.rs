//! Loading external PE32 DLLs into the low guest address space.

use super::{ExecutableMapping, Import, Runtime};
use mead_loader::MappedImage;
use mead_pe::{ExportDirectory, ExportTarget, Image, Machine};
use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const EXTRA_GATES: usize = 16_384;
static LOAD_LOCK: Mutex<()> = Mutex::new(());
thread_local! { static LOADING: Cell<bool> = const { Cell::new(false) }; }

fn serialized<T>(f: impl FnOnce() -> T) -> T {
    LOADING.with(|loading| {
        if loading.get() {
            return f();
        }
        let _lock = LOAD_LOCK.lock().unwrap();
        struct Reset<'a>(&'a Cell<bool>);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        loading.set(true);
        let _reset = Reset(loading);
        f()
    })
}

#[derive(Default)]
pub struct Modules {
    entries: HashMap<u32, Module>,
    pub imports: Vec<Import>,
    runtime_imports: HashMap<String, u32>,
}

struct Module {
    _mapping: ExecutableMapping,
    path: PathBuf,
    exports: Option<ExportDirectory>,
    entry: u32,
    refs: usize,
    attached: bool,
}

fn basename(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

fn path(name: &str) -> Option<PathBuf> {
    let args = mead_rt::guest_args();
    let bare = !name.contains(['/', '\\', ':']);
    let file = if basename(name).contains('.') {
        name.to_owned()
    } else {
        format!("{name}.dll")
    };
    let mut candidates = Vec::new();
    if bare {
        if let Some((directory, _)) = args.first().and_then(|arg| arg.rsplit_once(['/', '\\'])) {
            candidates.push(format!("{directory}\\{file}"));
        }
    }
    candidates.push(file.clone());
    if bare {
        if cxx_runtime(&file) {
            candidates.push(format!(r"C:\Windows\SysWOW64\{file}"));
        }
        candidates.push(format!(r"C:\Windows\System32\{file}"));
    }
    candidates
        .into_iter()
        .filter_map(|path| mead_winapi::storage::host_path(&path).ok())
        .find(|path| path.is_file() && mead_winapi::storage::guest_dll_allowed(path))
}

pub(super) fn cxx_runtime(name: &str) -> bool {
    ["vcruntime140.dll", "msvcp140.dll"].iter().any(|dll| name.eq_ignore_ascii_case(dll))
}

pub(super) fn runtime_import(runtime: &Arc<Runtime>, import: &Import) -> Option<u32> {
    serialized(|| {
        let key = import.dll.to_ascii_lowercase();
        let pinned = runtime.dlls.lock().unwrap().runtime_imports.get(&key).copied();
        let base = match pinned {
            Some(base) => base,
            None => {
                let base = load(runtime, &import.dll)?;
                runtime.dlls.lock().unwrap().runtime_imports.insert(key, base);
                base
            }
        };
        export(runtime, base, Some(import.name.as_bytes()), 0)
    })
}

pub fn path_from_address(runtime: &Runtime, address: u32) -> Option<String> {
    let modules = runtime.dlls.lock().unwrap();
    let module = modules.entries.values().find(|module| {
        let start = module._mapping.base() as u32;
        address >= start && ((address - start) as usize) < module._mapping.size()
    })?;
    mead_winapi::storage::guest_file_path(&module.path).or_else(|| Some(module.path.to_string_lossy().into_owned()))
}

pub fn find(runtime: &Runtime, name: &str) -> Option<u32> {
    let resolved = (!name.is_empty() && name.contains(['/', '\\', ':'])).then(|| path(name));
    let dlls = runtime.dlls.lock().unwrap();
    dlls.entries
        .iter()
        .find(|(_, module)| match &resolved {
            Some(Some(path)) => module.path == *path,
            Some(None) => false,
            None => module
                .path
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|file| {
                    file.eq_ignore_ascii_case(name)
                        || file
                            .strip_suffix(".dll")
                            .is_some_and(|short| short.eq_ignore_ascii_case(name))
                }),
        })
        .map(|(&base, _)| base)
}

pub fn by_address(runtime: &Runtime, address: u32) -> Option<u32> {
    runtime
        .dlls
        .lock()
        .unwrap()
        .entries
        .iter()
        .find(|(&base, module)| {
            address
                .checked_sub(base)
                .is_some_and(|offset| (offset as usize) < module._mapping.size())
        })
        .map(|(&base, _)| base)
}

pub fn retain_by_address(runtime: &Runtime, address: u32) -> Option<u32> {
    let mut modules = runtime.dlls.lock().unwrap();
    let (&base, module) = modules.entries.iter_mut().find(|(base, module)| {
        module.attached && address.checked_sub(**base)
            .is_some_and(|offset| (offset as usize) < module._mapping.size())
    })?;
    module.refs += 1;
    Some(base)
}

pub fn filename(runtime: &Runtime, base: u32) -> Option<String> {
    let path = runtime
        .dlls
        .lock()
        .unwrap()
        .entries
        .get(&base)?
        .path
        .clone();
    mead_winapi::storage::guest_file_path(&path)
}

pub fn export(runtime: &Runtime, base: u32, name: Option<&[u8]>, ordinal: u32) -> Option<u32> {
    let modules = runtime.dlls.lock().unwrap();
    let module = modules.entries.get(&base)?;
    let entry = module.exports.as_ref()?.exports.iter().find(|symbol| {
        name.map_or(symbol.ordinal == ordinal, |name| {
            symbol
                .name
                .as_ref()
                .is_some_and(|symbol| symbol.as_bytes() == name)
        })
    })?;
    match entry.target {
        ExportTarget::Rva(rva) if (rva as usize) < module._mapping.size() => base.checked_add(rva),
        _ => None,
    }
}

fn map(runtime: &Arc<Runtime>, path: &Path) -> io::Result<u32> {
    let bytes = std::fs::read(path)?;
    let image = Image::parse(&bytes).map_err(io::Error::other)?;
    if image.coff.machine != Machine::X86
        || image.optional.is_pe32plus
        || image.coff.characteristics & 0x2000 == 0
        || image.tls().is_some()
    {
        return Err(io::Error::other("expected an x86 DLL without static TLS"));
    }
    let size = image.optional.size_of_image as usize;
    let mut mapping = ExecutableMapping::allocate_x86(size, image.optional.image_base as u32)?;
    let base = mapping.base() as u32;
    if u64::from(base) != image.optional.image_base && image.relocations().is_empty() {
        return Err(io::Error::other(
            "DLL preferred address unavailable and it has no relocations",
        ));
    }
    let mapped = MappedImage::rebased(&image, u64::from(base)).map_err(io::Error::other)?;
    unsafe {
        std::ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), mapping.as_mut_ptr(), mapped.size())
    };
    let mut imports = Vec::new();
    for (dll, iat, symbols) in image
        .imports()
        .iter()
        .map(|lib| (&lib.dll_name, lib.iat_rva, &lib.imports))
        .chain(
            image
                .delay_imports()
                .iter()
                .map(|lib| (&lib.dll_name, lib.iat_rva, &lib.imports)),
        )
    {
        for (slot, symbol) in symbols.iter().enumerate() {
            let offset = iat as usize + slot * 4;
            if offset.checked_add(4).is_none_or(|end| end > mapped.size()) {
                return Err(io::Error::other("DLL import address outside image"));
            }
            let name = super::import_name(dll, symbol);
            imports.push((
                offset,
                Import {
                    dll: dll.clone(),
                    name,
                },
            ));
        }
    }
    let entry = image.optional.entry_rva;
    if entry as usize >= size {
        return Err(io::Error::other("DLL entry point outside image"));
    }
    {
        let mut dlls = runtime.dlls.lock().unwrap();
        if dlls.imports.len() + imports.len() > EXTRA_GATES {
            return Err(io::Error::other("x86 DLL import gate limit reached"));
        }
        for (offset, import) in imports {
            let gate = super::import_address(
                &runtime.gates,
                runtime.table.len() + dlls.imports.len(),
                &import.dll,
                &import.name,
            );
            unsafe {
                mapping
                    .as_mut_ptr()
                    .add(offset)
                    .cast::<u32>()
                    .write_unaligned(gate)
            };
            dlls.imports.push(import);
        }
        dlls.entries.insert(
            base,
            Module {
                _mapping: mapping,
                path: path.to_owned(),
                exports: image.exports().cloned(),
                entry,
                refs: 1,
                attached: false,
            },
        );
    }
    mead_winapi::resources::install_module_resources(base as usize, image.resources());
    let result = if entry == 0 {
        Ok(1)
    } else {
        runtime.call_guest(base + entry, &[base, 1, 0])
    };
    match result {
        Ok(0) => {
            runtime.dlls.lock().unwrap().entries.remove(&base);
            mead_winapi::resources::remove_module_resources(base as usize);
            Err(io::Error::other("guest DLL rejected process attach"))
        }
        Err(error) => {
            runtime.dlls.lock().unwrap().entries.remove(&base);
            mead_winapi::resources::remove_module_resources(base as usize);
            Err(error)
        }
        Ok(_) => {
            runtime
                .dlls
                .lock()
                .unwrap()
                .entries
                .get_mut(&base)
                .unwrap()
                .attached = true;
            mead_rt::log!(format_args!(
                "mapped x86 guest DLL {} at {base:#x}",
                path.display()
            ));
            Ok(base)
        }
    }
}

pub fn load(runtime: &Arc<Runtime>, name: &str) -> Option<u32> {
    serialized(|| {
        if let Some(base) = find(runtime, name) {
            runtime.dlls.lock().unwrap().entries.get_mut(&base)?.refs += 1;
            return Some(base);
        }
        let path = path(name)?;
        match map(runtime, &path) {
            Ok(base) => Some(base),
            Err(error) => {
                mead_rt::log!(format_args!(
                    "cannot initialize x86 guest DLL {}: {error}",
                    path.display()
                ));
                if error.to_string().contains("unimplemented x86 import") {
                    runtime.report_error(error);
                }
                None
            }
        }
    })
}

pub fn free(runtime: &Arc<Runtime>, base: u32) -> Option<u32> {
    serialized(|| {
        let entry = {
            let mut dlls = runtime.dlls.lock().unwrap();
            let pinned = dlls.runtime_imports.values().any(|&module| module == base);
            let module = dlls.entries.get_mut(&base)?;
            if !module.attached {
                return Some(1);
            }
            if module.refs > 1 {
                module.refs -= 1;
                return Some(1);
            }
            if pinned {
                return Some(1);
            }
            module.attached = false;
            module.entry
        };
        if entry != 0 {
            if let Err(error) = runtime.call_guest(base + entry, &[base, 0, 0]) {
                runtime.report_error(error);
            }
        }
        runtime.dlls.lock().unwrap().entries.remove(&base);
        mead_winapi::resources::remove_module_resources(base as usize);
        Some(1)
    })
}
