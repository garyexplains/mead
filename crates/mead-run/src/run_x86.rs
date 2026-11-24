//! Linux PE32 execution with explicit Windows x86 ABI adapters.
mod atoms;
mod cabinet;
mod cryptoapi;
mod crt;
mod dll;
mod gdiplus;
mod msi;
mod msxml;
mod profile;
mod rtf;
mod security;
mod shell_link;
use mead_host::linux::{
    x86::{Gates, Registers, TebSegment},
    ExecutableMapping,
};
use mead_loader::MappedImage;
use mead_pe::{Image, Symbol};
use mead_winapi::{kernel32 as k, storage as f};
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::CStr,
    io, ptr,
    sync::{Arc, Condvar, Mutex},
};

#[derive(Clone)]
struct Import {
    dll: String,
    name: String,
}

const MODULES: &[&str] = &[
    "kernel32.dll",
    "advapi32.dll",
    "shell32.dll",
    "shfolder.dll",
    "comctl32.dll",
    "user32.dll",
    "gdi32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "ntdll.dll",
    "msi.dll",
    "crypt32.dll",
    "cabinet.dll",
    "rpcrt4.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
];
const MODULE_TOKEN: u32 = 0x2000;
const DYNAMIC: &[(&str, &str)] = &[
    ("kernel32.dll", "ExpandEnvironmentStringsW"),
    ("kernel32.dll", "GetTickCount"),
    ("kernel32.dll", "MultiByteToWideChar"),
    ("kernel32.dll", "WideCharToMultiByte"),
    ("shell32.dll", "SHGetFolderPathW"),
    ("shell32.dll", "SHGetKnownFolderPath"),
    ("shfolder.dll", "SHGetFolderPathW"),
    ("kernel32.dll", "IsWow64Process"),
    ("kernel32.dll", "IsWow64Process2"),
    ("kernel32.dll", "GetSystemWow64DirectoryW"),
    ("kernel32.dll", "GetSystemWow64DirectoryA"),
    ("advapi32.dll", "RegDeleteKeyExA"),
    ("kernel32.dll", "Wow64DisableWow64FsRedirection"),
    ("kernel32.dll", "Wow64EnableWow64FsRedirection"),
    ("kernel32.dll", "Wow64RevertWow64FsRedirection"),
    ("kernel32.dll", "GetUserDefaultUILanguage"),
    ("kernel32.dll", "GetThreadUILanguage"),
    ("kernel32.dll", "GetThreadPreferredUILanguages"),
    ("kernel32.dll", "SetThreadPreferredUILanguages"),
    ("kernel32.dll", "GetNativeSystemInfo"),
    ("kernel32.dll", "CompareStringOrdinal"),
    ("kernel32.dll", "VerSetConditionMask"),
    ("user32.dll", "DefWindowProcW"),
    ("msi.dll", "MsiSourceListAddSourceExW"),
    ("msi.dll", "MsiQueryProductStateA"),
    ("msi.dll", "MsiQueryProductStateW"),
    ("crypt32.dll", "CryptProtectMemory"),
    ("crypt32.dll", "CryptUnprotectMemory"),
    ("ole32.dll", "CoCreateGuid"),
    ("ole32.dll", "StringFromGUID2"),
    ("ole32.dll", "StringFromCLSID"),
    ("ole32.dll", "StringFromIID"),
    ("ole32.dll", "CLSIDFromString"),
    ("ole32.dll", "IIDFromString"),
    ("ole32.dll", "CLSIDFromProgID"),
    ("ole32.dll", "CoTaskMemAlloc"),
    ("ole32.dll", "CoTaskMemRealloc"),
    ("ole32.dll", "CoTaskMemFree"),
    ("gdiplus.dll", "NotificationHook"),
    ("gdiplus.dll", "NotificationUnhook"),
    ("ntdll.dll", "RtlGetVersion"),
    ("rpcrt4.dll", "UuidCreate"),
];

fn import_name(dll_name: &str, symbol: &Symbol) -> String {
    match symbol {
                Symbol::Name { name, .. } => name.clone(),
                Symbol::Ordinal(17) if dll_name.eq_ignore_ascii_case("comctl32.dll") => {
                    "InitCommonControls".into()
                }
                Symbol::Ordinal(2) if dll_name.eq_ignore_ascii_case("oleaut32.dll") => "SysAllocString".into(),
                Symbol::Ordinal(6) if dll_name.eq_ignore_ascii_case("oleaut32.dll") => "SysFreeString".into(),
                Symbol::Ordinal(8) if dll_name.eq_ignore_ascii_case("oleaut32.dll") => "VariantInit".into(),
                Symbol::Ordinal(9) if dll_name.eq_ignore_ascii_case("oleaut32.dll") => "VariantClear".into(),
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("cabinet.dll") => {
                    cabinet::EXPORTS.iter().find(|(id, _)| *id == u32::from(*ordinal))
                        .map_or_else(|| format!("#{ordinal}"), |(_, name)| (*name).into())
                }
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("msi.dll") => {
                    msi::ordinal(*ordinal).map_or_else(|| format!("#{ordinal}"), str::to_owned)
                }
                Symbol::Ordinal(ordinal) => format!("#{ordinal}"),
            }
}

fn module_token(name: &str) -> u32 {
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or_default();
    let file = if file.starts_with("api-ms-win-crt-") { "ucrtbase.dll" } else { file };
    MODULES
        .iter()
        .position(|dll| file == *dll || dll.strip_suffix(".dll") == Some(file))
        .map_or(0, |i| MODULE_TOKEN + i as u32)
}

const STACK_SIZE: usize = 2 * 1024 * 1024;

pub fn run(image: &Image<'_>, guest_path: String, args: &[String]) -> i32 {
    match execute(image, guest_path, args) {
        Ok(code) => code as i32,
        Err(error) => {
            eprintln!("error: x86 guest: {error}");
            3
        }
    }
}

fn execute(image: &Image<'_>, guest_path: String, args: &[String]) -> io::Result<u32> {
    std::fs::create_dir_all(f::installer_destination(r"C:\Windows\Temp")?)?;
    let mut memory = ExecutableMapping::allocate_x86(
        image.optional.size_of_image as usize,
        u32::try_from(image.optional.image_base).map_err(io::Error::other)?,
    )?;
    let base = memory.base() as u32;
    if u64::from(base) != image.optional.image_base && image.relocations().is_empty() {
        return Err(io::Error::other(
            "preferred address unavailable and image has no relocations",
        ));
    }
    let mapped = MappedImage::rebased(image, u64::from(base)).map_err(io::Error::other)?;
    let mut table = Vec::new();
    let gates = Gates::new(
        image.imported_symbol_count()
            + image.delay_imported_symbol_count()
            + DYNAMIC.len()
            + crt::EXPORTS.len()
            + cabinet::EXPORTS.len()
            + dll::EXTRA_GATES
            + shell_link::METHODS.len()
            + msxml::args().count(),
    )?;
    unsafe {
        ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), memory.as_mut_ptr(), mapped.size())
    };
    let imports = image
        .imports()
        .iter()
        .map(|lib| (&lib.dll_name, lib.iat_rva, &lib.imports))
        .chain(
            image
                .delay_imports()
                .iter()
                .map(|lib| (&lib.dll_name, lib.iat_rva, &lib.imports)),
        );
    for (dll_name, iat_rva, symbols) in imports {
        for (position, symbol) in symbols.iter().enumerate() {
            let name = import_name(dll_name, symbol);
            let offset = iat_rva as usize + position * 4;
            if offset.checked_add(4).is_none_or(|end| end > mapped.size()) {
                return Err(io::Error::other("import address is outside the PE32 image"));
            }
            unsafe {
                memory
                    .as_mut_ptr()
                    .add(offset)
                    .cast::<u32>()
                    .write_unaligned(gates.import(table.len()))
            };
            table.push(Import {
                dll: dll_name.clone(),
                name,
            });
        }
    }
    let tls = unsafe { k::StaticTls::prepare(image, &mapped, base as usize, 0) }
        .map_err(io::Error::other)?;
    let dynamic_offset = table.len();
    table.extend(DYNAMIC.iter().map(|&(dll, name)| Import {
        dll: dll.into(),
        name: name.into(),
    }));
    table.extend(crt::EXPORTS.iter().map(|&name| Import {
        dll: "ucrtbase.dll".into(),
        name: name.into(),
    }));
    let cabinet_offset = table.len();
    table.extend(cabinet::EXPORTS.iter().map(|&(_, name)| Import {
        dll: "cabinet.dll".into(),
        name: name.into(),
    }));
    let com_offset = table.len();
    table.extend(shell_link::METHODS.iter().map(|&(name, _)| Import {
        dll: "ShellLink".into(),
        name: name.into(),
    }));
    let xml_offset = table.len();
    let xml_args: Vec<_> = msxml::args().collect();
    table.extend(xml_args.iter().enumerate().map(|(slot, _)| Import {
        dll: "MSXML".into(),
        name: format!("vtable slot {slot}"),
    }));
    let stack = ExecutableMapping::allocate_x86(STACK_SIZE, 0)?;
    let start = stack.base() as u32;
    let end = start + STACK_SIZE as u32;
    let entry = image.optional.entry_rva;
    if entry == 0 || entry as usize >= mapped.size() {
        return Err(io::Error::other("entry point is outside the PE32 image"));
    }
    mead_rt::set_guest_args(
        std::iter::once(guest_path)
            .chain(args.iter().cloned())
            .collect(),
    );
    mead_rt::set_guest_image_base(base.into());
    mead_rt::set_guest_image_size(mapped.size() as u64);
    mead_host::linux::install_crash_reporter();
    mead_host::linux::set_crash_guest_image(base.into(), mapped.size() as u64);
    let (command_line, command_line_addresses) = low_command_line()?;
    let mut registers = Registers::default();
    registers.ip = base + entry;
    registers.sp = end - 128;
    unsafe { (registers.sp as *mut u32).write(gates.exit()) };
    mead_rt::log(format_args!(
        "entering PE32 guest at 0x{:08X} with x86 ABI",
        registers.ip
    ));

    let runtime = Arc::new(Runtime {
        _image: Mutex::new(memory),
        _command_line: Mutex::new(command_line),
        gates,
        tls,
        table,
        base,
        command_line: command_line_addresses,
        main_thread: k::GetCurrentThreadId(),
        dynamic_offset,
        com_offset,
        cabinet_offset,
        cabinets: Default::default(),
        dlls: Default::default(),
        xml_offset,
        xml_args,
        xml_objects: Default::default(),
        shell_links: Default::default(),
        allocations: Default::default(),
        crt: Default::default(),
        suspended: Default::default(),
        folders: Default::default(),
        error: Default::default(),
        trace: std::env::var_os("MEAD_TRACE_X86").is_some(),
    });
    unsafe {
        mead_winapi::user32::with_x86_window_callback(
            (&runtime as *const Arc<Runtime>) as usize,
            window_callback,
            || runtime.run_thread(&mut registers, start, end, 1, 0),
        )
    }
}

struct Runtime {
    _image: Mutex<ExecutableMapping>,
    _command_line: Mutex<ExecutableMapping>,
    gates: Gates,
    tls: Option<k::StaticTls>,
    table: Vec<Import>,
    base: u32,
    command_line: [u32; 2],
    main_thread: u32,
    dynamic_offset: usize,
    com_offset: usize,
    cabinet_offset: usize,
    cabinets: Mutex<HashMap<u32, cabinet::Fdi>>,
    dlls: Mutex<dll::Modules>,
    xml_offset: usize,
    xml_args: Vec<u32>,
    xml_objects: Mutex<HashMap<u32, msxml::Object>>,
    shell_links: Mutex<shell_link::Links>,
    allocations: Mutex<Allocations>,
    crt: Mutex<crt::State>,
    suspended: Mutex<HashMap<u32, Arc<ThreadStart>>>,
    folders: Mutex<HashMap<u32, (ExecutableMapping, Vec<u16>)>>,
    error: Mutex<Option<io::Error>>,
    trace: bool,
}

unsafe fn window_callback(context: usize, address: u32, arguments: [usize; 4]) -> usize {
    let runtime = unsafe { &*(context as *const Arc<Runtime>) };
    let result = (|| {
        let mut stack = ExecutableMapping::allocate_x86(128 * 1024, 0)?;
        let start = stack.base() as u32;
        let end = start + stack.size() as u32;
        let mut registers = Registers::default();
        registers.ip = address;
        registers.sp = end - 128;
        let mut parameter = arguments[3] as u32;
        let scratch = stack.as_mut_ptr();
        let mut copy_back = 0;
        if arguments[3] > u32::MAX as usize {
            let source = arguments[3] as *const u8;
            match arguments[1] {
                0x4e => parameter = unsafe { notify32(arguments[3], scratch.cast()) },
                0x01 | 0x81 => {
                    let pointer = |offset| unsafe {
                        source.add(offset).cast::<usize>().read_unaligned() as u32
                    };
                    let word =
                        |offset| unsafe { source.add(offset).cast::<u32>().read_unaligned() };
                    let fields = [
                        pointer(0),
                        pointer(8),
                        pointer(16),
                        pointer(24),
                        word(32),
                        word(36),
                        word(40),
                        word(44),
                        word(48),
                        pointer(56),
                        pointer(64),
                        word(72),
                    ];
                    unsafe { scratch.cast::<[u32; 12]>().write_unaligned(fields) };
                    parameter = start;
                }
                0x83 if arguments[2] == 0 => {
                    copy_back = 16;
                    unsafe { ptr::copy_nonoverlapping(source, scratch, copy_back) };
                    parameter = start;
                }
                _ => {}
            }
        }
        let words = [
            runtime.gates.exit(),
            arguments[0] as u32,
            arguments[1] as u32,
            arguments[2] as u32,
            parameter,
        ];
        unsafe { (registers.sp as *mut [u32; 5]).write(words) };
        let result = runtime.drive(&mut registers, start, end);
        if copy_back != 0 {
            unsafe { ptr::copy_nonoverlapping(scratch, arguments[3] as *mut u8, copy_back) };
        }
        result
    })();
    match result {
        Ok(value) => value as i32 as isize as usize,
        Err(error) => {
            runtime.report_error(error);
            0
        }
    }
}

#[derive(Default)]
struct ThreadStart {
    runnable: Mutex<bool>,
    changed: Condvar,
}

struct Worker {
    runtime: Arc<Runtime>,
    address: u32,
    parameter: u32,
    stack_size: usize,
    start: Option<Arc<ThreadStart>>,
}

unsafe extern "win64" fn worker_start(argument: usize) -> u32 {
    let Worker {
        runtime,
        address,
        parameter,
        stack_size,
        start,
    } = *unsafe { Box::from_raw(argument as *mut Worker) };
    if let Some(start) = start {
        let ready = start.runnable.lock().unwrap();
        drop(start.changed.wait_while(ready, |ready| !*ready).unwrap());
    }
    let result = (|| {
        let stack = ExecutableMapping::allocate_x86(stack_size, 0)?;
        let start = stack.base() as u32;
        let end = start + stack.size() as u32;
        let mut registers = Registers::default();
        registers.ip = address;
        registers.sp = end - 128;
        unsafe {
            (registers.sp as *mut [u32; 2]).write([runtime.gates.exit(), parameter]);
            mead_winapi::user32::with_x86_window_callback(
                (&runtime as *const Arc<Runtime>) as usize,
                window_callback,
                || runtime.run_thread(&mut registers, start, end, 2, 3),
            )
        }
    })();
    match result {
        Ok(code) => code,
        Err(error) => {
            runtime.report_error(error);
            3
        }
    }
}

thread_local! {
    static TEB32_SELECTOR: Cell<u32> = const { Cell::new(0) };
}

impl Runtime {
    fn run_crt_initializers(self: &Arc<Self>, first: u32, last: u32, stop_on_error: bool) -> io::Result<u32> {
        if first == 0 || last <= first {
            return Ok(0);
        }
        if (last - first) % 4 != 0 {
            return Err(io::Error::other("invalid x86 CRT initializer table bounds"));
        }
        for slot in (first..last).step_by(4) {
            let initializer = unsafe { (slot as *const u32).read_unaligned() };
            if initializer != 0 {
                let result = self.call_guest(initializer, &[])?;
                if stop_on_error && result != 0 {
                    return Ok(result);
                }
            }
        }
        Ok(0)
    }

    fn call_guest(self: &Arc<Self>, address: u32, args: &[u32]) -> io::Result<u32> {
        let mut stack = ExecutableMapping::allocate_x86(128 * 1024, 0)?;
        let start = stack.base() as u32;
        let end = start + stack.size() as u32;
        let mut registers = Registers::default();
        registers.ip = address;
        registers.sp = end - 128;
        unsafe {
            let words = stack.as_mut_ptr().add(stack.size() - 128).cast::<u32>();
            words.write(self.gates.exit());
            ptr::copy_nonoverlapping(args.as_ptr(), words.add(1), args.len());
        }
        self.drive(&mut registers, start, end)
    }

    fn run_thread(
        self: &Arc<Self>,
        registers: &mut Registers,
        start: u32,
        end: u32,
        attach: u32,
        detach: u32,
    ) -> io::Result<u32> {
        let (template, zero_fill) = self.tls.as_ref().map_or((&[][..], 0), k::StaticTls::template);
        let tls_offset = 0x2000usize;
        let size = tls_offset
            .checked_add(template.len())
            .and_then(|n| n.checked_add(zero_fill.max(1)))
            .ok_or_else(|| io::Error::other("x86 TLS block size overflow"))?;
        let mut environment = ExecutableMapping::allocate_x86(size, 0)?;
        let teb = environment.base() as u32;
        let vector = teb + 0x1000;
        let peb = teb + 0x1100;
        let process_parameters = teb + 0x1500;
        let block = teb + tls_offset as u32;
        let command_line = self.command_line[0];
        let command_line_bytes = unsafe { k::lstrlenW(command_line as *const u16) } * 2;
        unsafe {
            for (offset, value) in [
                (0, u32::MAX),
                (4, end),
                (8, start),
                (0x18, teb),
                (0x20, std::process::id()),
                (0x24, k::GetCurrentThreadId()),
                (0x2c, vector),
                (0x30, peb),
                (0x1000, block),
                (0x1108, self.base),
                (0x1110, process_parameters),
                // RTL_USER_PROCESS_PARAMETERS uses absolute pointers when normalized.
                (0x1500, 0x48),
                (0x1504, 0x48),
                (0x1508, 1),
                (0x1540, command_line_bytes as u32 | (((command_line_bytes + 2) as u32) << 16)),
                (0x1544, command_line),
            ] {
                (teb as *mut u32).add(offset / 4).write(value);
            }
            ptr::copy_nonoverlapping(
                template.as_ptr(),
                environment.as_mut_ptr().add(tls_offset),
                template.len(),
            );
        }
        struct RestoreTeb(u32);
        impl Drop for RestoreTeb {
            fn drop(&mut self) {
                TEB32_SELECTOR.set(self.0);
            }
        }
        let segment = TebSegment::new(teb)?;
        let _restore = RestoreTeb(TEB32_SELECTOR.replace(segment.selector()));
        if let Some(tls) = &self.tls {
            self.run_tls_callbacks(tls, start, end, attach)?;
        }
        let result = self.drive(registers, start, end)?;
        if let Some(tls) = &self.tls {
            self.run_tls_callbacks(tls, start, end, detach)?;
        }
        Ok(result)
    }

    fn run_tls_callbacks(
        self: &Arc<Self>,
        tls: &k::StaticTls,
        start: u32,
        end: u32,
        reason: u32,
    ) -> io::Result<()> {
        for &rva in tls.callbacks() {
            let mut callback = Registers::default();
            callback.ip = self.base + rva;
            // Leave the thread entry frame (including its arguments) intact.
            callback.sp = end - 256;
            unsafe {
                (callback.sp as *mut [u32; 4]).write([self.gates.exit(), self.base, reason, 0]);
            }
            self.drive(&mut callback, start, end)?;
        }
        Ok(())
    }

    unsafe fn browse_folder(&self, pointer: u32) -> u32 {
        if pointer == 0 {
            return 0;
        }
        let info = unsafe { (pointer as *const [u32; 8]).read_unaligned() };
        let title = unsafe { mead_rt::wide_to_string(info[3] as *const u16) }
            .unwrap_or_else(|| "Choose installation folder".into());
        let result = (|| {
            let root = f::installer_destination(r"C:\").ok()?.canonicalize().ok()?;
            let selected = mead_host::linux_dialogs::choose_folder(&title, &root)?
                .canonicalize()
                .ok()?;
            let relative = selected.strip_prefix(&root).ok()?;
            let guest = format!(r"C:\{}", relative.to_str()?.replace('/', "\\"));
            let units: Vec<_> = guest.encode_utf16().chain([0]).collect();
            if units.len() > 260 {
                return None;
            }
            let token = ExecutableMapping::allocate_x86(1, 0).ok()?;
            let handle = token.base() as u32;
            if info[2] != 0 {
                let name = selected
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("C:");
                let display: Vec<_> = name.encode_utf16().take(259).chain([0]).collect();
                unsafe {
                    ptr::copy_nonoverlapping(display.as_ptr(), info[2] as *mut u16, display.len())
                };
            }
            self.folders.lock().unwrap().insert(handle, (token, units));
            Some(handle)
        })();
        result.unwrap_or(0)
    }

    fn report_error(&self, error: io::Error) {
        let mut current = self.error.lock().unwrap();
        if current.is_none() {
            eprintln!("error: x86 callback or worker: {error}");
            *current = Some(error);
            drop(current);
            mead_winapi::user32::abort_current_modal();
            mead_winapi::user32::PostThreadMessageW(self.main_thread, 0, 0, 0);
        }
    }

    unsafe fn create_thread(self: &Arc<Self>, arguments: &[u32]) -> u32 {
        if arguments[0] != 0 || arguments[2] == 0 || arguments[4] & !0x10004 != 0 {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let start = (arguments[4] & 4 != 0).then(|| Arc::new(ThreadStart::default()));
        let data = Box::into_raw(Box::new(Worker {
            runtime: Arc::clone(self),
            address: arguments[2],
            parameter: arguments[3],
            stack_size: (arguments[1] as usize).max(STACK_SIZE),
            start: start.clone(),
        }));
        let handle = unsafe {
            k::CreateThread(
                ptr::null(),
                0,
                worker_start as *const () as usize,
                data as usize,
                0,
                arguments[5] as *mut u32,
            )
        };
        if handle == 0 {
            drop(unsafe { Box::from_raw(data) });
        } else if let Some(start) = start {
            self.suspended.lock().unwrap().insert(handle as u32, start);
        }
        handle as u32
    }

    unsafe fn stream_edit(
        self: &Arc<Self>,
        window: u32,
        format: u32,
        stream: u32,
    ) -> io::Result<u32> {
        if stream == 0 {
            return Ok(0);
        }
        let [cookie, _, procedure] = unsafe { (stream as *const [u32; 3]).read_unaligned() };
        if procedure == 0 || !matches!(format & 0xf, 1..=3) {
            return Ok(0);
        }
        let mut buffer = ExecutableMapping::allocate_x86(8192, 0)?;
        let address = buffer.as_mut_ptr();
        let count = unsafe { address.add(4096).cast::<u32>() };
        let mut bytes = Vec::new();
        loop {
            unsafe { count.write(0) };
            let code = unsafe {
                window_callback(
                    self as *const Arc<Self> as usize,
                    procedure,
                    [cookie as usize, address as usize, 4096, count as usize],
                )
            } as u32;
            if let Some(error) = self.error.lock().unwrap().take() {
                return Err(error);
            }
            let length = unsafe { count.read() } as usize;
            if code != 0 || length > 4096 || bytes.len() + length > 16 * 1024 * 1024 {
                unsafe {
                    (stream as *mut u32)
                        .add(1)
                        .write_unaligned(if code == 0 { 87 } else { code })
                };
                return Ok(0);
            }
            if length == 0 {
                break;
            }
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(address, length) });
        }
        let mut text: Vec<u16> = if matches!(format & 0xf, 2 | 3) {
            rtf::plain_text(&bytes)
        } else if format & 0x10 != 0 {
            bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect()
        } else {
            String::from_utf8_lossy(&bytes).encode_utf16().collect()
        };
        let count = text.len() as u32;
        text.push(0);
        unsafe {
            (stream as *mut u32).add(1).write_unaligned(0);
            mead_winapi::user32::SetWindowTextW(window as usize, text.as_ptr());
        }
        Ok(count)
    }

    fn drive(self: &Arc<Self>, registers: &mut Registers, start: u32, end: u32) -> io::Result<u32> {
        registers.fs_selector = TEB32_SELECTOR.get();
        loop {
            let id = {
                let _fpu = crt::apply_fpu(self);
                unsafe { self.gates.resume(registers) }?
            };
            let Some(id) = id else { break };
            let dynamic_import;
            let import = if let Some(import) = self.table.get(id) {
                import
            } else {
                dynamic_import = self.dlls.lock().unwrap().imports.get(id - self.table.len()).cloned()
                    .ok_or_else(|| io::Error::other("invalid import gate"))?;
                &dynamic_import
            };
            if self.trace {
                mead_rt::log(format_args!("x86 {}!{}", import.dll, import.name));
            }
            let unsupported = || {
                io::Error::other(format!(
                    "unimplemented x86 import {}!{}",
                    import.dll, import.name
                ))
            };
            let words = stack_words(registers.sp, start, end)?;
            if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "ExitProcess" | "ExitThread")
            {
                return Ok(words[1]);
            }
            if self.trace && import.name == "RaiseException" {
                let data = if words[3] <= 15 && words[4] != 0 {
                    unsafe { std::slice::from_raw_parts(words[4] as *const u32, words[3] as usize) }
                } else {
                    &[]
                };
                mead_rt::log(format_args!(
                    "x86 exception {:#x}, flags {:#x}, return {:#x}, parameters {data:x?}",
                    words[1], words[2], words[0]
                ));
                if words[1] == 0x0eed_fade && data.len() >= 2 {
                    let allocations = self.allocations.lock().unwrap();
                    let object = data[1];
                    if allocations.range_for(object, 8) {
                        let text = unsafe { ((object + 4) as *const u32).read_unaligned() };
                        if text >= 4 && allocations.range_for(text - 4, 4) {
                            let size = unsafe { ((text - 4) as *const u32).read_unaligned() };
                            if size <= 4096 && allocations.range_for(text, size * 2) {
                                let text = unsafe {
                                    std::slice::from_raw_parts(text as *const u16, size as usize)
                                };
                                mead_rt::log(format_args!(
                                    "Delphi exception message: {}",
                                    String::from_utf16_lossy(text)
                                ));
                            }
                        }
                    }
                }
            }
            let (count, value) = if (self.xml_offset..self.table.len()).contains(&id) {
                let slot = id - self.xml_offset;
                (self.xml_args[slot], msxml::call(self, slot, &words[1..]))
            } else if (self.com_offset..self.xml_offset).contains(&id) {
                let (method, count) = shell_link::METHODS[id - self.com_offset];
                (count, unsafe {
                    shell_link::call(self, method, &words[1..])
                })
            } else if crt::is_crt(&import.dll) {
                if let Some(code) = crt::exit_status(self, &import.name, words[1])? {
                    return Ok(code);
                }
                // PE32 CRT exports use cdecl. The caller removes the arguments.
                (0, crt::dispatch(self, &import.name, &words[1..])?.ok_or_else(unsupported)?)
            } else if import.dll.eq_ignore_ascii_case("cabinet.dll") {
                // FDI exports are cdecl. The guest caller removes their arguments.
                (0, cabinet::dispatch(self, &import.name, &words[1..]).ok_or_else(unsupported)?)
            } else if import.dll.eq_ignore_ascii_case("ole32.dll")
                && import.name == "CoCreateInstance"
            {
                (5, msxml::create(self, &words[1..])
                    .unwrap_or_else(|| unsafe { shell_link::create(self, &words[1..]) }))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetProcAddress"
            {
                let module = words[1].checked_sub(MODULE_TOKEN)
                    .and_then(|index| MODULES.get(index as usize));
                let target = if module.is_none() {
                    let name = (words[2] > 0xffff).then(|| unsafe {
                        CStr::from_ptr(words[2] as *const std::ffi::c_char).to_bytes()
                    });
                    dll::export(self, words[1], name, words[2]).unwrap_or(0)
                } else if module.is_some_and(|module| crt::is_crt(module)) && words[2] > 0xffff {
                    let name = unsafe { CStr::from_ptr(words[2] as *const i8) }.to_bytes();
                    crt::EXPORTS.iter().position(|symbol| symbol.as_bytes() == name)
                        .map_or(0, |index| self.gates.import(self.dynamic_offset + DYNAMIC.len() + index))
                } else if module == Some(&"cabinet.dll") {
                    let name = (words[2] > 0xffff).then(|| unsafe {
                        CStr::from_ptr(words[2] as *const std::ffi::c_char).to_bytes()
                    });
                    cabinet::EXPORTS.iter().position(|&(ordinal, export)| {
                        name.map_or(words[2] == ordinal, |name| name == export.as_bytes())
                    }).map_or(0, |slot| self.gates.import(self.cabinet_offset + slot))
                } else if words[2] > 0xffff {
                    let name =
                        unsafe { CStr::from_ptr(words[2] as *const std::ffi::c_char) }.to_bytes();
                    let module = words[1]
                        .checked_sub(MODULE_TOKEN)
                        .and_then(|index| MODULES.get(index as usize));
                    let index = DYNAMIC
                        .iter()
                        .position(|(dll, symbol)| module == Some(dll) && symbol.as_bytes() == name);
                    if self.trace {
                        mead_rt::log(format_args!(
                            "x86 lookup {module:?}!{}: {}",
                            String::from_utf8_lossy(name),
                            index.is_some()
                        ));
                    }
                    index.map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else {
                    0
                };
                if target == 0 {
                    mead_rt::set_guest_last_error(127);
                }
                (2, target)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "LoadLibraryW" | "LoadLibraryA" | "LoadLibraryExW" | "LoadLibraryExA"
                    | "GetModuleHandleW" | "GetModuleHandleA")
            {
                let ansi = import.name.ends_with('A');
                let name = if words[1] == 0 {
                    None
                } else if ansi {
                    Some(unsafe { CStr::from_ptr(words[1] as *const i8) }.to_string_lossy().into_owned())
                } else {
                    unsafe { mead_rt::wide_to_string(words[1] as *const u16) }
                };
                let lookup = import.name.starts_with("GetModuleHandle");
                let count = if import.name.starts_with("LoadLibraryEx") { 3 } else { 1 };
                let value = match name {
                    Some(name) => {
                        let builtin = module_token(&name);
                        if crt::is_crt(&name) {
                            let external = if lookup { dll::find(self, &name) } else { dll::load(self, &name) };
                            external.unwrap_or(builtin)
                        } else if builtin != 0 { builtin }
                        else if lookup { dll::find(self, &name).unwrap_or(0) }
                        else { dll::load(self, &name).unwrap_or(0) }
                    }
                    None if lookup => self.base,
                    None => 0,
                };
                if self.trace {
                    mead_rt::log(format_args!("x86 {} -> {value:#x}", import.name));
                }
                if value == 0 { mead_rt::set_guest_last_error(126); }
                (count, value)
            } else if import.dll.eq_ignore_ascii_case("gdiplus.dll") && import.name == "GdiplusStartup" {
                let gate = |name| {
                    let index = DYNAMIC.iter().position(|entry| *entry == ("gdiplus.dll", name)).unwrap();
                    self.gates.import(self.dynamic_offset + index)
                };
                (3, gdiplus::startup(&words[1..], gate("NotificationHook"), gate("NotificationUnhook")))
            } else if import.dll.eq_ignore_ascii_case("user32.dll")
                && import.name == "GetClassInfoW" && words[1] == 0 && words[2] > 0xffff && words[3] != 0
                && builtin_class32(words[2])
            {
                let index = DYNAMIC.iter().position(|entry| *entry == ("user32.dll", "DefWindowProcW")).unwrap();
                let proc = self.gates.import(self.dynamic_offset + index);
                let info = [8u32, proc, 0, 0, 0, 0, 0x1006_0000, 0, 0, words[2]];
                unsafe { (words[3] as *mut [u32; 10]).write_unaligned(info) };
                (3, 1)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "DisableThreadLibraryCalls"
            {
                // The PE32 loader only delivers process attach and detach.
                let valid = dll::by_address(self, words[1]) == Some(words[1]);
                if !valid { mead_rt::set_guest_last_error(6); }
                (1, u32::from(valid))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "FreeLibrary" && dll::filename(self, words[1]).is_some()
            {
                (1, dll::free(self, words[1]).unwrap_or(0))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetModuleHandleExW" && words[1] != 0 && words[3] != 0
                && words[2] & 4 != 0 && dll::by_address(self, words[2]).is_some()
            {
                let module = dll::by_address(self, words[2]).unwrap_or(0);
                unsafe { (words[3] as *mut u32).write_unaligned(module) };
                (3, u32::from(module != 0))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetModuleFileNameW" && words[1] != 0
                && dll::filename(self, words[1]).is_some()
            {
                let name = dll::filename(self, words[1]).unwrap_or_default();
                let units: Vec<_> = name.encode_utf16().collect();
                let capacity = words[3] as usize;
                if words[2] == 0 || capacity == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    let length = units.len().min(capacity - 1);
                    unsafe { mead_winapi::kernel32::write_wide_zero_terminated(words[2] as *mut u16, &units[..length]); }
                    if length != units.len() {
                        mead_rt::set_guest_last_error(122);
                        (3, words[3])
                    } else {
                        (3, length as u32)
                    }
                }
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "CreateThread"
            {
                (6, unsafe { self.create_thread(&words[1..]) })
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "ResumeThread"
            {
                let previous = if let Some(start) = self.suspended.lock().unwrap().remove(&words[1])
                {
                    *start.runnable.lock().unwrap() = true;
                    start.changed.notify_one();
                    1
                } else if unsafe { k::GetExitCodeThread(words[1] as usize, &mut 0) } != 0 {
                    0
                } else {
                    u32::MAX
                };
                (1, previous)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "VerSetConditionMask"
            {
                // stdcall passes the mask in two stack words and returns it in EDX:EAX.
                let mask = u64::from(words[1]) | (u64::from(words[2]) << 32);
                let result = k::VerSetConditionMask(mask, words[3], words[4] as u8);
                registers.dx = (result >> 32) as u32;
                (4, result as u32)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "EnumCalendarInfoW"
            {
                let value = match words[4] & 0xffff {
                    1 => Some("1"),
                    2 => Some("Gregorian Calendar"),
                    3 => Some("A.D."),
                    4 => Some("1"),
                    5 => Some("M/d/yyyy"),
                    6 => Some("dddd, MMMM d, yyyy"),
                    _ => None,
                };
                let success = if let Some(value) =
                    value.filter(|_| words[1] != 0 && matches!(words[3], 1 | u32::MAX))
                {
                    let text: Vec<_> = value.encode_utf16().chain([0]).collect();
                    let mut stack = ExecutableMapping::allocate_x86(128 * 1024, 0)?;
                    let start = stack.base() as u32;
                    let end = start + stack.size() as u32;
                    let text_ptr = end - 64;
                    let mut callback = Registers::default();
                    callback.ip = words[1];
                    callback.sp = end - 128;
                    unsafe {
                        ptr::copy_nonoverlapping(
                            text.as_ptr(),
                            stack.as_mut_ptr().add(stack.size() - 64).cast(),
                            text.len(),
                        );
                        (callback.sp as *mut [u32; 2]).write([self.gates.exit(), text_ptr]);
                    }
                    self.drive(&mut callback, start, end)? != 0
                } else {
                    mead_rt::set_guest_last_error(87);
                    false
                };
                (4, success.into())
            } else if import.dll.eq_ignore_ascii_case("gdi32.dll")
                && matches!(import.name.as_str(), "EnumFontsW" | "EnumFontFamiliesExW")
            {
                let extended = import.name == "EnumFontFamiliesExW";
                let requested = if extended && words[2] != 0 {
                    unsafe { mead_rt::wide_to_string((words[2] + 28) as *const u16) }
                        .unwrap_or_default()
                } else {
                    unsafe { mead_rt::wide_to_string(words[2] as *const u16) }.unwrap_or_default()
                };
                let mut scratch = ExecutableMapping::allocate_x86(4096, 0)?;
                let base = scratch.base() as usize;
                let mut result = 0;
                let families = [
                    "Segoe UI",
                    "Tahoma",
                    "Arial",
                    "Times New Roman",
                    "Courier New",
                    "MS Sans Serif",
                ];
                for family in families.into_iter().filter(|family| {
                    words[3] != 0
                        && (requested.is_empty() || requested.eq_ignore_ascii_case(family))
                }) {
                    let fields = scratch.as_mut_ptr();
                    unsafe {
                        fields.cast::<i32>().write_unaligned(16);
                        fields.add(16).cast::<i32>().write_unaligned(400);
                        fields.add(23).write(1);
                        for (index, unit) in family.encode_utf16().chain([0]).enumerate() {
                            fields
                                .add(28 + 2 * index)
                                .cast::<u16>()
                                .write_unaligned(unit);
                        }
                        mead_winapi::user32::GetTextMetricsW(words[1] as usize, fields.add(512));
                    }
                    result = unsafe {
                        window_callback(
                            (self as *const Arc<Runtime>) as usize,
                            words[3],
                            [base, base + 512, 4, words[4] as usize],
                        )
                    } as u32;
                    if result == 0 {
                        break;
                    }
                }
                (if extended { 5 } else { 4 }, result)
            } else if import.dll.eq_ignore_ascii_case("user32.dll")
                && import.name == "EnumDisplayMonitors"
            {
                let mut scratch = ExecutableMapping::allocate_x86(4096, 0)?;
                let mut rect = [
                    0,
                    0,
                    mead_winapi::user32::GetSystemMetrics(78),
                    mead_winapi::user32::GetSystemMetrics(79),
                ];
                if words[2] != 0 {
                    let clip = unsafe { (words[2] as *const [i32; 4]).read_unaligned() };
                    rect = [
                        rect[0].max(clip[0]),
                        rect[1].max(clip[1]),
                        rect[2].min(clip[2]),
                        rect[3].min(clip[3]),
                    ];
                }
                let mut result = 1;
                if words[3] == 0 {
                    result = 0;
                } else if rect[0] < rect[2] && rect[1] < rect[3] {
                    unsafe { scratch.as_mut_ptr().cast::<[i32; 4]>().write(rect) };
                    let monitor = mead_winapi::user32::MonitorFromWindow(0, 1);
                    result = unsafe {
                        window_callback(
                            (self as *const Arc<Runtime>) as usize,
                            words[3],
                            [
                                monitor,
                                words[1] as usize,
                                scratch.base() as usize,
                                words[4] as usize,
                            ],
                        )
                    } as u32;
                }
                (4, result)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && import.name == "SHBrowseForFolderW"
            {
                (1, unsafe { self.browse_folder(words[1]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && import.name == "SHGetPathFromIDListW"
            {
                let folders = self.folders.lock().unwrap();
                let result = if let Some((_, path)) =
                    folders.get(&words[1]).filter(|_| words[2] != 0)
                {
                    unsafe {
                        ptr::copy_nonoverlapping(path.as_ptr(), words[2] as *mut u16, path.len())
                    };
                    1
                } else {
                    0
                };
                (2, result)
            } else if import.dll.eq_ignore_ascii_case("ole32.dll") && import.name == "CoTaskMemFree"
            {
                self.folders.lock().unwrap().remove(&words[1]);
                self.allocations.lock().unwrap().remove(&words[1]);
                (1, 0)
            } else if import.dll.eq_ignore_ascii_case("user32.dll")
                && matches!(
                    import.name.as_str(),
                    "DialogBoxParamW"
                        | "CreateDialogParamW"
                        | "SendMessageW"
                        | "DestroyWindow"
                        | "CallWindowProcW"
                        | "SetWindowLongW"
                )
            {
                use mead_winapi::user32 as u;
                let [first, second, third, fourth, fifth] =
                    [words[1], words[2], words[3], words[4], words[5]];
                match import.name.as_str() {
                    "SendMessageW" if second == 0x449 => {
                        (4, unsafe { self.stream_edit(first, third, fourth) }?)
                    }
                    "SendMessageW"
                        if matches!(second, 0x1100 | 0x1132 | 0x110c | 0x113e) && fourth != 0 =>
                    {
                        (4, unsafe {
                            send_tree_message(first, second, third, fourth)
                        })
                    }
                    "SendMessageW"
                        if matches!(
                            second,
                            0x105f | 0x1060 | 0x1061 | 0x104b | 0x104d | 0x1074 | 0x102b
                        ) && fourth != 0 =>
                    {
                        (4, unsafe {
                            send_list_message(first, second, third, fourth)
                        })
                    }
                    "SendMessageW" => (
                        4,
                        u::SendMessageW(
                            first as usize,
                            second,
                            third as usize,
                            fourth as i32 as isize,
                        ) as u32,
                    ),
                    "DestroyWindow" => (1, u::DestroyWindow(first as usize) as u32),
                    "SetWindowLongW" => {
                        let previous = u::SetWindowLongPtrW(
                            first as usize,
                            second as i32,
                            third as i32 as isize,
                        );
                        let address =
                            if second as i32 == -4 && previous as usize > u32::MAX as usize {
                                self.gates.import(
                                    self.dynamic_offset
                                        + DYNAMIC
                                            .iter()
                                            .position(|(_, name)| *name == "DefWindowProcW")
                                            .unwrap(),
                                )
                            } else {
                                previous as u32
                            };
                        (3, address)
                    }
                    "CallWindowProcW" => (
                        5,
                        u::CallWindowProcW(
                            first as usize,
                            second as usize,
                            third,
                            fourth as usize,
                            fifth as i32 as isize,
                        ) as u32,
                    ),
                    "DialogBoxParamW" => (5, unsafe {
                        u::DialogBoxParamW(
                            first as usize,
                            second as *const u16,
                            third as usize,
                            fourth as usize,
                            fifth as i32 as isize,
                        )
                    } as u32),
                    _ => (5, unsafe {
                        u::CreateDialogParamW(
                            first as usize,
                            second as *const u16,
                            third as usize,
                            fourth as usize,
                            fifth as i32 as isize,
                        )
                    } as u32),
                }
            } else {
                unsafe {
                    dispatch(
                        import,
                        &words[1..],
                        self.base,
                        self.command_line,
                        &self.allocations,
                    )
                }
                .ok_or_else(unsupported)?
            };
            if let Some(error) = self.error.lock().unwrap().take() {
                return Err(error);
            }
            registers.ip = words[0];
            registers.sp += (count + 1) * 4;
            registers.ax = value;
        }
        Ok(registers.ax)
    }
}

fn stack_words(sp: u32, start: u32, end: u32) -> io::Result<[u32; 17]> {
    if sp < start || sp.checked_add(68).is_none_or(|limit| limit > end) {
        return Err(io::Error::other("invalid x86 import stack"));
    }
    Ok(unsafe { (sp as *const [u32; 17]).read_unaligned() })
}

fn low_command_line() -> io::Result<(ExecutableMapping, [u32; 2])> {
    let line = unsafe {
        let source = k::GetCommandLineW();
        let mut n = 0;
        while source.add(n).read() != 0 {
            n += 1;
        }
        std::slice::from_raw_parts(source, n + 1)
    };
    let ansi = unsafe { CStr::from_ptr(k::GetCommandLineA().cast()) }.to_bytes_with_nul();
    let wide_bytes = std::mem::size_of_val(line);
    if wide_bytes > u16::MAX as usize {
        return Err(io::Error::other("x86 guest command line exceeds UNICODE_STRING capacity"));
    }
    let mut mapping = ExecutableMapping::allocate_x86(wide_bytes + ansi.len(), 0)?;
    unsafe {
        ptr::copy_nonoverlapping(line.as_ptr(), mapping.as_mut_ptr().cast(), line.len());
        ptr::copy_nonoverlapping(ansi.as_ptr(), mapping.as_mut_ptr().add(wide_bytes), ansi.len());
    }
    let base = mapping.base() as u32;
    Ok((mapping, [base, base + wide_bytes as u32]))
}

#[derive(Default)]
struct Allocations(HashMap<u32, Allocation>);

struct Allocation {
    mapping: ExecutableMapping,
    requested: usize,
}

impl Allocations {
    fn range_for(&self, address: u32, size: u32) -> bool {
        self.0.iter().any(|(&base, allocation)| {
            address
                .checked_sub(base)
                .and_then(|offset| offset.checked_add(size))
                .is_some_and(|end| end as usize <= allocation.mapping.size())
        })
    }

    fn insert(&mut self, address: u32, mapping: ExecutableMapping, requested: usize) {
        self.0.insert(address, Allocation { mapping, requested });
    }

    fn remove(&mut self, address: &u32) -> Option<Allocation> {
        self.0.remove(address)
    }

    fn get(&self, address: &u32) -> Option<&Allocation> {
        self.0.get(address)
    }

    fn contains_key(&self, address: &u32) -> bool {
        self.0.contains_key(address)
    }
}

fn low_allocate(allocations: &Mutex<Allocations>, size: usize) -> u32 {
    ExecutableMapping::allocate_x86(size, 0)
        .ok()
        .map_or(0, |mapping| {
            let address = mapping.base() as u32;
            allocations.lock().unwrap().insert(address, mapping, size);
            address
        })
}

unsafe fn format_message_w(allocations: &Mutex<Allocations>, a: &[u32]) -> u32 {
    let [flags, source, message_id, _, output, count, arguments] =
        <[u32; 7]>::try_from(&a[..7]).unwrap();
    if output == 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let allocate = flags & k::FORMAT_MESSAGE_ALLOCATE_BUFFER != 0;
    if allocate {
        unsafe { (output as *mut u32).write_unaligned(0) };
    }
    let render_flags = if arguments == 0 {
        flags | k::FORMAT_MESSAGE_IGNORE_INSERTS
    } else {
        flags
    };
    let units = unsafe {
        k::format_message_wide(render_flags, source as *const u8, message_id, |index| {
            let arguments = arguments as *const u32;
            let array = if flags & k::FORMAT_MESSAGE_ARGUMENT_ARRAY != 0 {
                arguments
            } else {
                arguments.read_unaligned() as *const u32
            };
            (!array.is_null()).then(|| array.add(index).read_unaligned() as usize)
        })
    };
    let needed = units.len() + 1;
    let buffer = if allocate {
        let Some(bytes) = needed.max(count as usize).checked_mul(2) else {
            mead_rt::set_guest_last_error(8);
            return 0;
        };
        let buffer = low_allocate(allocations, bytes);
        if buffer == 0 {
            mead_rt::set_guest_last_error(8);
            return 0;
        }
        unsafe { (output as *mut u32).write_unaligned(buffer) };
        buffer
    } else if (count as usize) < needed {
        mead_rt::set_guest_last_error(122);
        return 0;
    } else {
        output
    };
    unsafe { k::write_wide_zero_terminated(buffer as *mut u16, &units).unwrap_or(0) }
}

unsafe fn command_line_to_argv(allocations: &Mutex<Allocations>, line: u32, count: u32) -> u32 {
    if line == 0 || count == 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let line = line as *const u16;
    let len = unsafe { k::lstrlenW(line) } as usize;
    let args = mead_winapi::shell32::command_line_arguments(unsafe {
        std::slice::from_raw_parts(line, len)
    });
    let pointer_bytes = (args.len() + 1) * 4;
    let string_bytes = args.iter().map(|arg| (arg.len() + 1) * 2).sum::<usize>();
    let base = low_allocate(allocations, pointer_bytes + string_bytes);
    unsafe { (count as *mut u32).write_unaligned(0) };
    if base == 0 {
        mead_rt::set_guest_last_error(8);
        return 0;
    }
    let argv = base as *mut u32;
    let mut text = (base as usize + pointer_bytes) as *mut u16;
    for (index, arg) in args.iter().enumerate() {
        unsafe {
            argv.add(index).write(text as u32);
            ptr::copy_nonoverlapping(arg.as_ptr(), text, arg.len());
            text.add(arg.len()).write(0);
            text = text.add(arg.len() + 1);
        }
    }
    unsafe {
        argv.add(args.len()).write(0);
        (count as *mut u32).write_unaligned(args.len() as u32);
    }
    base
}

unsafe fn allocate_bstr(allocations: &Mutex<Allocations>, source: u32, units: u32) -> u32 {
    let Some(bytes) = units.checked_mul(2).filter(|n| *n <= u32::MAX - 6) else {
        return 0;
    };
    let base = low_allocate(allocations, bytes as usize + 6);
    if base == 0 {
        return 0;
    }
    let address = base + 4;
    unsafe {
        (base as *mut u32).write_unaligned(bytes);
        if source != 0 {
            ptr::copy_nonoverlapping(source as *const u16, address as *mut u16, units as usize);
        }
    }
    address
}

fn low_reallocate(allocations: &Mutex<Allocations>, base: u32, size: usize, flags: u32) -> u32 {
    const ZERO_MEMORY: u32 = 8;
    const IN_PLACE_ONLY: u32 = 0x10;

    let mut allocations = allocations.lock().unwrap();
    let Some(old) = allocations.0.get_mut(&base) else {
        return 0;
    };
    if size <= old.mapping.size() {
        if flags & ZERO_MEMORY != 0 && size > old.requested {
            unsafe { old.mapping.as_mut_ptr().add(old.requested).write_bytes(0, size - old.requested) };
        }
        old.requested = size;
        return base;
    }
    if flags & IN_PLACE_ONLY != 0 {
        return 0;
    }
    let Ok(mut mapping) = ExecutableMapping::allocate_x86(size, 0) else {
        return 0;
    };
    unsafe { ptr::copy_nonoverlapping(old.mapping.as_mut_ptr(), mapping.as_mut_ptr(), old.requested) };
    let address = mapping.base() as u32;
    allocations.remove(&base);
    allocations.insert(address, mapping, size);
    address
}

fn free_bstr(allocations: &Mutex<Allocations>, address: u32) {
    if let Some(base) = address.checked_sub(4) {
        allocations.lock().unwrap().remove(&base);
    }
}

unsafe fn shell_execute32(address: u32) -> u32 {
    const SHELL_EXECUTE_INFO_SIZE: u32 = 60;
    if address == 0 || unsafe { (address as *const u32).read_unaligned() } < SHELL_EXECUTE_INFO_SIZE
    {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let info = address as *mut u32;
    let [_, mask, _, verb, file, parameters, directory, _, _, _, _, _, _, _, _] =
        unsafe { info.cast::<[u32; 15]>().read_unaligned() };
    let verb = unsafe { mead_rt::wide_to_string(verb as *const u16) }.unwrap_or_default();
    let file = unsafe { mead_rt::wide_to_string(file as *const u16) }.unwrap_or_default();
    let open = verb.is_empty() || verb.eq_ignore_ascii_case("open");
    let launch = open || verb.eq_ignore_ascii_case("runas");
    if launch && file.to_ascii_lowercase().ends_with(".exe") && !file.contains('"') {
        const NO_CLOSE_PROCESS: u32 = 0x40;
        let args = unsafe { mead_rt::wide_to_string(parameters as *const u16) }.unwrap_or_default();
        let mut command: Vec<u16> = format!("\"{file}\" {args}").encode_utf16().chain([0]).collect();
        let app: Vec<u16> = file.encode_utf16().chain([0]).collect();
        let mut process = [0u64; 3];
        // Elevation here is restricted to the virtual guest. The recursive
        // Mead process runs as the same Linux user.
        let result = unsafe { k::CreateProcessW(
            app.as_ptr(), command.as_mut_ptr(), ptr::null(), ptr::null(), 0, 0, ptr::null(),
            directory as *const u16, ptr::null(), process.as_mut_ptr().cast(),
        ) };
        unsafe { info.add(14).write_unaligned(0) };
        if result == 0 {
            unsafe { info.add(8).write_unaligned(2) };
            return 0;
        }
        f::CloseHandle(process[1] as usize);
        if mask & NO_CLOSE_PROCESS != 0 {
            unsafe { info.add(14).write_unaligned(process[0] as u32) };
        } else {
            f::CloseHandle(process[0] as usize);
        }
        unsafe { info.add(8).write_unaligned(33) };
        return 1;
    }
    let web_url = file.split_once("://").is_some_and(|(scheme, rest)| {
        (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            && !rest.is_empty()
            && !file.chars().any(char::is_control)
    });
    unsafe { info.add(14).write_unaligned(0) };
    if !open || !web_url {
        unsafe { info.add(8).write_unaligned(31) }; // SE_ERR_NOASSOC
        mead_rt::set_guest_last_error(1155);
        return 0;
    }
    match std::process::Command::new("xdg-open").arg(file).spawn() {
        Ok(mut launcher) => {
            // A browser already running may receive the URL, so there is no
            // Windows process handle for the requester to wait on.
            std::thread::spawn(move || {
                let _ = launcher.wait();
            });
            unsafe { info.add(8).write_unaligned(33) };
            1
        }
        Err(_) => {
            unsafe { info.add(8).write_unaligned(31) };
            mead_rt::set_guest_last_error(1155);
            0
        }
    }
}

fn widen_message(message: [u32; 8]) -> [u64; 6] {
    [
                    u64::from(message[0]),
                    u64::from(message[1]),
                    u64::from(message[2]),
                    message[3] as i32 as i64 as u64,
                    u64::from(message[4]) | (u64::from(message[5]) << 32),
                    u64::from(message[6]) | (u64::from(message[7]) << 32),
                ]
}

fn builtin_class32(name: u32) -> bool {
    let Some(name) = (unsafe { mead_rt::wide_to_string(name as *const u16) }) else {
        return false;
    };
    ["Button", "Static", "Edit", "ListBox", "ComboBox", "ScrollBar"]
        .iter().any(|class| name.eq_ignore_ascii_case(class))
}

fn x86_handle(handle: u32) -> usize {
    (handle as i32 as isize) as usize
}

unsafe fn dispatch(
    import: &Import,
    a: &[u32],
    image: u32,
    command_line: [u32; 2],
    allocations: &Mutex<Allocations>,
) -> Option<(u32, u32)> {
    let dll = &import.dll;
    macro_rules! call {
        ($count:literal, $func:path $(, $idx:literal)*) => {
            {
                #[allow(unused_unsafe)]
                let result = unsafe { $func($(a[$idx] as usize as _),*) };
                ($count, result as usize as u32)
            }
        };
    }
    if dll.eq_ignore_ascii_case("kernel32.dll") {
        return Some(match import.name.as_str() {
            "InitializeCriticalSection" | "InitializeCriticalSectionAndSpinCount" => {
                let has_spin = import.name == "InitializeCriticalSectionAndSpinCount";
                if a[0] != 0 {
                    unsafe {
                        (a[0] as *mut u32).cast::<[u32; 6]>().write_unaligned([
                            0,
                            u32::MAX,
                            0,
                            0,
                            0,
                            if has_spin { a[1] } else { 0 },
                        ])
                    };
                }
                if has_spin { (2, 1) } else { (1, 0) }
            }
            "EnterCriticalSection" | "LeaveCriticalSection" | "DeleteCriticalSection" => {
                let cs = a[0] as *mut u8;
                match import.name.as_str() {
                    "EnterCriticalSection" => k::EnterCriticalSection(cs),
                    "LeaveCriticalSection" => k::LeaveCriticalSection(cs),
                    _ => k::DeleteCriticalSection(cs),
                }
                (1, 0)
            }
            "GetStartupInfoW" => {
                let mut info = [0u32; 17];
                info[0] = 68;
                info[15] = unsafe { k::GetStdHandle(-11) } as u32;
                info[14] = unsafe { k::GetStdHandle(-10) } as u32;
                info[16] = unsafe { k::GetStdHandle(-12) } as u32;
                unsafe { (a[0] as *mut [u32; 17]).write_unaligned(info) };
                (1, 0)
            }
            "GetThreadPreferredUILanguages" => {
                let language = if a[0] & 4 != 0 { "0409" } else { "en-US" };
                let value: Vec<_> = language.encode_utf16().chain([0, 0]).collect();
                if a[3] == 0 {
                    mead_rt::set_guest_last_error(87);
                    return Some((4, 0));
                }
                let capacity = unsafe { (a[3] as *const u32).read_unaligned() } as usize;
                unsafe {
                    (a[3] as *mut u32).write_unaligned(value.len() as u32);
                    if a[1] != 0 {
                        (a[1] as *mut u32).write_unaligned(1);
                    }
                }
                if a[2] != 0 {
                    if capacity < value.len() {
                        mead_rt::set_guest_last_error(122);
                        return Some((4, 0));
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(value.as_ptr(), a[2] as *mut u16, value.len())
                    };
                }
                (4, 1)
            }
            "SetThreadPreferredUILanguages" => {
                let language =
                    unsafe { mead_rt::wide_to_string(a[1] as *const u16) }.unwrap_or_default();
                let supported = matches!(language.as_str(), "" | "en-US" | "0409");
                if !supported {
                    mead_rt::set_guest_last_error(87);
                } else if a[2] != 0 {
                    unsafe { (a[2] as *mut u32).write_unaligned(u32::from(!language.is_empty())) };
                }
                (3, supported.into())
            }
            "GetSystemInfo" | "GetNativeSystemInfo" => {
                let cpus =
                    std::thread::available_parallelism().map_or(1, |n| n.get().min(32)) as u32;
                let native = import.name == "GetNativeSystemInfo";
                let info = [
                    if native { 9 } else { 0 },
                    4096,
                    65536,
                    0x7ffeffff,
                    u32::MAX >> (32 - cpus),
                    cpus,
                    if native { 8664 } else { 586 },
                    65536,
                    6,
                ];
                unsafe { (a[0] as *mut [u32; 9]).write_unaligned(info) };
                (1, 0)
            }
            "VirtualAlloc" => {
                let mut allocations = allocations.lock().unwrap();
                if a[0] != 0 && a[2] == 0x1000 {
                    let found = allocations.range_for(a[0], a[1]);
                    if found {
                        return Some((4, a[0]));
                    }
                }
                let address = ExecutableMapping::allocate_x86(a[1] as usize, a[0])
                    .ok()
                    .filter(|mapping| a[0] == 0 || mapping.base() as u32 == a[0])
                    .map_or(0, |mapping| {
                        let address = mapping.base() as u32;
                        allocations.insert(address, mapping, a[1] as usize);
                        address
                    });
                (4, address)
            }
            "VirtualFree" => {
                let mut allocations = allocations.lock().unwrap();
                let result = match a[2] {
                    0x8000 if a[1] == 0 => allocations.remove(&a[0]).is_some(),
                    0x4000 => allocations.range_for(a[0], a[1]),
                    _ => false,
                };
                (3, result.into())
            }
            "VirtualQuery" | "VirtualQueryEx" => {
                let extra = usize::from(import.name == "VirtualQueryEx");
                let address = a[extra] & !0xfff;
                let output = a[extra + 1];
                let required = 28;
                if output == 0 || a[extra + 2] < required {
                    mead_rt::set_guest_last_error(87);
                    return Some((3 + extra as u32, 0));
                }
                let allocations = allocations.lock().unwrap();
                let image_end = image + mead_rt::guest_image_size() as u32;
                let region = allocations
                    .0
                    .iter()
                    .find_map(|(&base, allocation)| {
                        let end = base + allocation.mapping.size() as u32;
                        (address >= base && address < end).then_some((base, end, 0x20000))
                    })
                    .or_else(|| {
                        (address >= image && address < image_end)
                            .then_some((image, image_end, 0x1000000))
                    });
                let info = if let Some((base, end, kind)) = region {
                    [address, base, 4, end - address, 0x1000, 4, kind]
                } else {
                    let next = allocations
                        .0
                        .keys()
                        .copied()
                        .chain([image, 0x80000000])
                        .filter(|&base| base > address)
                        .min()
                        .unwrap_or(0);
                    if next == 0 {
                        mead_rt::set_guest_last_error(87);
                        return Some((3 + extra as u32, 0));
                    }
                    [address, 0, 0, next - address, 0x10000, 0, 0]
                };
                unsafe { (output as *mut [u32; 7]).write_unaligned(info) };
                (3 + extra as u32, required)
            }
            "VirtualProtect" => call!(4, k::VirtualProtect, 0, 1, 2, 3),
            "GetProcessHeap" | "HeapCreate" => (
                if import.name == "HeapCreate" { 3 } else { 0 },
                k::GetProcessHeap() as u32,
            ),
            "HeapDestroy" => (1, 1),
            "HeapAlloc" | "LocalAlloc" | "GlobalAlloc" => {
                let count = if import.name == "HeapAlloc" { 3 } else { 2 };
                (
                    count,
                    low_allocate(allocations, a[count as usize - 1] as usize),
                )
            }
            "HeapSize" => (
                3,
                allocations.lock().unwrap().get(&a[2])
                    .map_or(u32::MAX, |allocation| allocation.requested as u32),
            ),
            "HeapReAlloc" => (4, low_reallocate(allocations, a[2], a[3] as usize, a[1])),
            "HeapFree" => (
                3,
                allocations.lock().unwrap().remove(&a[2]).is_some().into(),
            ),
            "LocalFree" => (
                1,
                if a[0] == 0 || allocations.lock().unwrap().remove(&a[0]).is_some() {
                    0
                } else {
                    a[0]
                },
            ),
            "GetCPInfoExW" if a[1] == 0 && a[2] != 0 => {
                let out = a[2] as *mut u8;
                let page = if a[0] == 0 { k::GetACP() } else { a[0] };
                let name: Vec<_> = format!("Code page {page}").encode_utf16().collect();
                unsafe {
                    out.write_bytes(0, 544);
                    k::GetCPInfo(page, out);
                    out.add(18).cast::<u16>().write_unaligned(b'?' as u16);
                    out.add(20).cast::<u32>().write_unaligned(page);
                    ptr::copy_nonoverlapping(name.as_ptr(), out.add(24).cast(), name.len());
                }
                (3, 1)
            }
            "GetCPInfo" => call!(2, k::GetCPInfo, 0, 1),
            "FormatMessageW" => (7, unsafe { format_message_w(allocations, a) }),
            "SwitchToThread" => call!(0, k::SwitchToThread),
            "UnhandledExceptionFilter" => call!(1, k::UnhandledExceptionFilter, 0),
            "GetUserDefaultLangID" | "GetSystemDefaultUILanguage" | "GetThreadUILanguage" => {
                call!(0, k::GetUserDefaultUILanguage)
            }
            "GetDateFormatW" => call!(6, k::GetDateFormatW, 0, 1, 2, 3, 4, 5),
            "CompareStringOrdinal" => call!(5, k::CompareStringOrdinal, 0, 1, 2, 3, 4),
            "CompareStringA" => {
                let wide = |address: u32, length: i32| -> Option<Vec<u16>> {
                    if address == 0 || length < -1 { return None; }
                    let pointer = address as *const u8;
                    let bytes = unsafe {
                        if length == -1 { CStr::from_ptr(pointer.cast()).to_bytes() }
                        else { std::slice::from_raw_parts(pointer, length as usize) }
                    };
                    Some(String::from_utf8_lossy(bytes).encode_utf16().collect())
                };
                let (Some(first), Some(second)) = (wide(a[2], a[3] as i32), wide(a[4], a[5] as i32)) else {
                    mead_rt::set_guest_last_error(87);
                    return Some((6, 0));
                };
                (6, unsafe {
                    k::CompareStringOrdinal(first.as_ptr(), first.len() as i32,
                        second.as_ptr(), second.len() as i32, (a[1] & 1) as i32) as u32
                })
            }
            "CompareStringW" => (6, unsafe {
                k::CompareStringOrdinal(
                    a[2] as *const u16,
                    a[3] as i32,
                    a[4] as *const u16,
                    a[5] as i32,
                    (a[1] & 1) as i32,
                )
            } as u32),
            "TlsAlloc" => call!(0, k::TlsAlloc),
            "TlsFree" => call!(1, k::TlsFree, 0),
            "IsValidCodePage" => call!(1, k::IsValidCodePage, 0),
            "GetOEMCP" => call!(0, k::GetOEMCP),
            "EncodePointer" => call!(1, k::EncodePointer, 0),
            "DecodePointer" => call!(1, k::DecodePointer, 0),
            "HeapSetInformation" => call!(4, k::HeapSetInformation, 0, 1, 2, 3),
            "InterlockedFlushSList" if a[0] != 0 && a[0] % 8 == 0 => {
                use std::sync::atomic::{AtomicU64, Ordering};
                let header = unsafe { &*(a[0] as *const AtomicU64) };
                let previous = header.try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                    let sequence = ((value >> 48) as u16).wrapping_add(1);
                    Some(u64::from(sequence) << 48)
                }).unwrap();
                (1, previous as u32)
            }
            "InitializeSListHead" => {
                unsafe { (a[0] as *mut u64).write_unaligned(0) };
                (1, 0)
            }
            "TlsGetValue" => call!(1, k::TlsGetValue, 0),
            "TlsSetValue" => call!(2, k::TlsSetValue, 0, 1),
            "GetFileSizeEx" => call!(2, f::GetFileSizeEx, 0, 1),
            "FindResourceW" => {
                let resource = unsafe {
                    k::FindResourceW(a[0] as usize, a[1] as *const u16, a[2] as *const u16)
                };
                let size = k::SizeofResource(a[0] as usize, resource);
                let address = if resource == 0 {
                    0
                } else {
                    low_allocate(allocations, size as usize)
                };
                if address != 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            resource as *const u8,
                            address as *mut u8,
                            size as usize,
                        )
                    };
                }
                (3, address)
            }
            "SizeofResource" => (
                2,
                allocations
                    .lock()
                    .unwrap()
                    .get(&a[1])
                    .map_or(0, |m| m.requested as u32),
            ),
            "LoadResource" => (2, a[1]),
            "LockResource" => (1, a[0]),
            "GetCurrentProcessId" => call!(0, k::GetCurrentProcessId),
            "GetThreadPriority" => call!(1, k::GetThreadPriority, 0),
            "SetThreadPriority" => call!(2, k::SetThreadPriority, 0, 1),
            "FileTimeToLocalFileTime" => call!(2, k::FileTimeToLocalFileTime, 0, 1),
            "LocalFileTimeToFileTime" => call!(2, k::LocalFileTimeToFileTime, 0, 1),
            "FileTimeToSystemTime" => call!(2, k::FileTimeToSystemTime, 0, 1),
            "IsDebuggerPresent" => call!(0, k::IsDebuggerPresent),
            "GetLogicalDrives" => call!(0, f::GetLogicalDrives),
            "GetCurrentDirectoryW" => call!(2, f::GetCurrentDirectoryW, 0, 1),
            "FlushFileBuffers" => call!(1, f::FlushFileBuffers, 0),
            "ReleaseMutex" => call!(1, mead_winapi::sync::ReleaseMutex, 0),
            "GetTimeZoneInformation" if a[0] != 0 => {
                let info = a[0] as *mut u8;
                unsafe { info.write_bytes(0, 172) };
                (1, 0) // TIME_ZONE_ID_UNKNOWN, fixed UTC with no transitions.
            }
            "GetSystemTimeAsFileTime" => {
                unsafe { k::GetSystemTimeAsFileTime(a[0] as *mut u64) };
                (1, 0)
            }
            "OpenMutexW" => call!(3, mead_winapi::sync::OpenMutexW, 0, 1, 2),
            "CreateMutexW" => (
                3,
                unsafe { mead_winapi::sync::CreateMutexW(ptr::null(), a[1] as i32, a[2] as *const u16) }
                    as u32,
            ),
            "FreeResource" => (1, 0),
            "GlobalAddAtomW" | "GlobalFindAtomW" => (1, unsafe {
                atoms::add_or_find(a[0], import.name == "GlobalAddAtomW")
            }),
            "GlobalDeleteAtom" => (1, atoms::delete(a[0] & 0xffff)),
            "GetEnvironmentVariableW" => call!(3, k::GetEnvironmentVariableW, 0, 1, 2),
            "GetComputerNameW" => call!(2, k::GetComputerNameW, 0, 1),
            "GetACP" => call!(0, k::GetACP),
            "GetVersion" => call!(0, k::GetVersion),
            "SetLastError" => call!(1, k::SetLastError, 0),
            "QueryPerformanceFrequency" => call!(1, k::QueryPerformanceFrequency, 0),
            "IsProcessorFeaturePresent" => call!(1, k::IsProcessorFeaturePresent, 0),
            "QueryPerformanceCounter" => call!(1, k::QueryPerformanceCounter, 0),
            "GetCurrentThread" => call!(0, k::GetCurrentThread),
            "GetCurrentThreadId" => call!(0, k::GetCurrentThreadId),
            "GetFileType" => call!(1, k::GetFileType, 0),
            "GetConsoleMode" => call!(2, k::GetConsoleMode, 0, 1),
            "GetConsoleOutputCP" => call!(0, k::GetConsoleOutputCP),
            "SetStdHandle" => call!(2, k::SetStdHandle, 0, 1),
            "GetStringTypeW" => call!(4, k::GetStringTypeW, 0, 1, 2, 3),
            "GetSystemDefaultLangID" => call!(0, k::GetUserDefaultLangID),
            "SetUnhandledExceptionFilter" => call!(1, k::SetUnhandledExceptionFilter, 0),
            "GetEnvironmentStringsW" => {
                let wide = f::guest_environment_block();
                let base = low_allocate(allocations, wide.len() * 2);
                if base != 0 {
                    unsafe { ptr::copy_nonoverlapping(wide.as_ptr(), base as *mut u16, wide.len()) };
                }
                (0, base)
            }
            "FreeEnvironmentStringsW" => (
                1,
                allocations.lock().unwrap().remove(&a[0]).is_some().into(),
            ),
            "GetStdHandle" => call!(1, k::GetStdHandle, 0),
            "GetExitCodeThread" => call!(2, k::GetExitCodeThread, 0, 1),
            "GetThreadLocale" => call!(0, k::GetThreadLocale),
            "SetThreadLocale" => call!(1, k::SetThreadLocale, 0),
            "IsValidLocale" => call!(2, k::IsValidLocale, 0, 1),
            "GetLocaleInfoW" => call!(4, k::GetLocaleInfoW, 0, 1, 2, 3),
            "LCMapStringW" => call!(6, k::LCMapStringW, 0, 1, 2, 3, 4, 5),
            "GetDriveTypeW" => call!(1, f::GetDriveTypeW, 0),
            "GetVolumeInformationW" => call!(8, f::GetVolumeInformationW, 0, 1, 2, 3, 4, 5, 6, 7),
            "SetEndOfFile" => call!(1, f::SetEndOfFile, 0),
            "CreateEventW" => call!(4, mead_winapi::sync::CreateEventW, 0, 1, 2, 3),
            "SetEvent" => call!(1, mead_winapi::sync::SetEvent, 0),
            "ResetEvent" => call!(1, mead_winapi::sync::ResetEvent, 0),
            "WaitForMultipleObjects" => {
                if a[0] == 0 || a[0] > 64 || a[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    return Some((4, u32::MAX));
                }
                let handles: Vec<_> = (0..a[0])
                    .map(|i| unsafe { x86_handle((a[1] as *const u32).add(i as usize).read_unaligned()) })
                    .collect();
                (4, unsafe { mead_winapi::sync::WaitForMultipleObjects(
                    a[0], handles.as_ptr(), a[2] as i32, a[3],
                ) })
            }
            "WaitForSingleObject" => call!(2, mead_winapi::sync::WaitForSingleObject, 0, 1),
            "VerifyVersionInfoW" => (4, unsafe {
                k::VerifyVersionInfoW(
                    a[0] as *const u8,
                    a[1],
                    u64::from(a[2]) | (u64::from(a[3]) << 32),
                )
            } as u32),
            "DuplicateHandle" => {
                let mut handle = 0usize;
                let ok = unsafe {
                    k::DuplicateHandle(x86_handle(a[0]), x86_handle(a[1]), x86_handle(a[2]),
                        if a[3] == 0 { ptr::null_mut() } else { &mut handle },
                        a[4], a[5] as i32, a[6])
                };
                if ok != 0 && a[3] != 0 {
                    unsafe { (a[3] as *mut u32).write_unaligned(handle as u32) };
                }
                (7, ok as u32)
            }
            "SetThreadExecutionState" => {
                const CONTINUOUS: u32 = 0x8000_0000;
                const VALID_FLAGS: u32 = CONTINUOUS | 0x43;
                thread_local! {
                    static EXECUTION_STATE: Cell<u32> = const { Cell::new(CONTINUOUS) };
                }
                if a[0] == 0 || a[0] & !VALID_FLAGS != 0 {
                    mead_rt::set_guest_last_error(87);
                    (1, 0)
                } else {
                    let previous = EXECUTION_STATE.with(|state| {
                        if a[0] & CONTINUOUS != 0 { state.replace(a[0]) } else { state.get() }
                    });
                    (1, previous)
                }
            }
            "OpenProcess" => call!(3, k::OpenProcess, 0, 1, 2),
            "GetProcessId" => (1, k::GetProcessId(x86_handle(a[0]))),
            "ProcessIdToSessionId" => call!(2, k::ProcessIdToSessionId, 0, 1),
            "TerminateProcess" if a[0] == u32::MAX => call!(2, k::TerminateProcess, 0, 1),
            "TerminateProcess" => {
                mead_rt::set_guest_last_error(6);
                (2, 0)
            }
            "GetExitCodeProcess" => call!(2, k::GetExitCodeProcess, 0, 1),
            "CreateProcessW" => {
                let mut startup = [0u64; 13];
                let startup_ptr = if a[8] == 0 {
                    ptr::null()
                } else {
                    let guest = a[8] as *const u32;
                    if unsafe { guest.read_unaligned() } < 68 {
                        mead_rt::set_guest_last_error(87);
                        return Some((10, 0));
                    }
                    startup[0] = 104;
                    startup[2] = unsafe { guest.add(2).read_unaligned() } as u64;
                    startup.as_ptr().cast()
                };
                let mut info = [0u64; 3];
                let result = unsafe {
                    k::CreateProcessW(
                        a[0] as *const u16,
                        a[1] as *mut u16,
                        ptr::null(),
                        ptr::null(),
                        a[4] as i32,
                        a[5],
                        a[6] as *const u8,
                        a[7] as *const u16,
                        startup_ptr,
                        info.as_mut_ptr().cast(),
                    )
                };
                if result != 0 && a[9] != 0 {
                    let fields = [
                        info[0] as u32,
                        info[1] as u32,
                        info[2] as u32,
                        (info[2] >> 32) as u32,
                    ];
                    unsafe { (a[9] as *mut [u32; 4]).write_unaligned(fields) };
                }
                (10, result as u32)
            }
            "GetSystemWindowsDirectoryW" => call!(2, k::GetWindowsDirectoryW, 0, 1),
            "SetFilePointerEx" => (5, unsafe {
                f::SetFilePointerEx(
                    a[0] as usize,
                    (u64::from(a[1]) | (u64::from(a[2]) << 32)) as i64,
                    a[3] as *mut i64,
                    a[4],
                )
            } as u32),
            "GetSystemTime" => {
                unsafe { k::GetSystemTime(a[0] as *mut u16) };
                (1, 0)
            }
            "GetSystemTimePreciseAsFileTime" => {
                unsafe { k::GetSystemTimePreciseAsFileTime(a[0] as *mut u64) };
                (1, 0)
            }
            "DosDateTimeToFileTime" => call!(3, k::DosDateTimeToFileTime, 0, 1, 2),
            "FileTimeToDosDateTime" => call!(3, k::FileTimeToDosDateTime, 0, 1, 2),
            "SystemTimeToFileTime" => call!(2, k::SystemTimeToFileTime, 0, 1),
            "SystemTimeToTzSpecificLocalTime" => call!(3, k::SystemTimeToTzSpecificLocalTime, 0, 1, 2),
            "GetVolumePathNameW" => call!(3, f::GetVolumePathNameW, 0, 1, 2),
            "WriteConsoleW" => call!(5, k::WriteConsoleW, 0, 1, 2, 3, 4),
            "GetLocalTime" => {
                unsafe { k::GetLocalTime(a[0] as *mut u16) };
                (1, 0)
            }
            "SetErrorMode" => call!(1, k::SetErrorMode, 0),
            "GetVersionExW" => call!(1, k::GetVersionExW, 0),
            "GetTickCount" => call!(0, k::GetTickCount),
            "GetLastError" => call!(0, k::GetLastError),
            "GetCurrentProcess" => (0, u32::MAX),
            "GetCommandLineW" => (0, command_line[0]),
            "GetCommandLineA" => (0, command_line[1]),
            "GetModuleHandleExW" => {
                const FROM_ADDRESS: u32 = 4;
                if a[2] == 0 || a[0] & !7 != 0 || a[0] & 3 == 3 {
                    mead_rt::set_guest_last_error(87);
                    return Some((3, 0));
                }
                let module = if a[0] & FROM_ADDRESS != 0 {
                    match a[1].checked_sub(image) {
                        Some(offset) if u64::from(offset) < mead_rt::guest_image_size() => image,
                        _ => 0,
                    }
                } else if a[1] == 0 {
                    image
                } else {
                    let name = unsafe { mead_rt::wide_to_string(a[1] as *const u16) }
                        .unwrap_or_default();
                    let main = mead_rt::guest_args().first().cloned().unwrap_or_default();
                    let filename = main.rsplit(['/', '\\']).next().unwrap_or_default();
                    if name.eq_ignore_ascii_case(&main) || name.eq_ignore_ascii_case(filename) {
                        image
                    } else {
                        module_token(&name)
                    }
                };
                unsafe { (a[2] as *mut u32).write_unaligned(module) };
                if module == 0 {
                    mead_rt::set_guest_last_error(126);
                }
                (3, u32::from(module != 0))
            }
            "GetModuleFileNameW" if matches!(a[0], 0) || a[0] == image => (3, unsafe {
                k::GetModuleFileNameW(0, a[1] as *mut u16, a[2])
            }),
            "FreeLibrary"
                if a[0]
                    .checked_sub(MODULE_TOKEN)
                    .is_some_and(|i| (i as usize) < MODULES.len()) =>
            {
                (1, 1)
            }
            "FreeLibrary" => {
                mead_rt::set_guest_last_error(126);
                (1, 0)
            }
            "GetUserDefaultUILanguage" => call!(0, k::GetUserDefaultUILanguage),
            "IsWow64Process2" => {
                let pid = k::GetProcessId(a[0] as i32 as isize as usize);
                if pid == 0 {
                    (3, 0)
                } else if a[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    unsafe {
                        (a[1] as *mut u16).write_unaligned(0x014c); // IMAGE_FILE_MACHINE_I386
                        if a[2] != 0 {
                            (a[2] as *mut u16).write_unaligned(0x8664); // IMAGE_FILE_MACHINE_AMD64
                        }
                    }
                    (3, 1)
                }
            }
            "GetSystemWow64DirectoryA" => {
                let path = b"C:\\Windows\\SysWOW64\0";
                if a[1] < path.len() as u32 {
                    (2, path.len() as u32)
                } else if a[0] != 0 {
                    unsafe { ptr::copy_nonoverlapping(path.as_ptr(), a[0] as *mut u8, path.len()) };
                    (2, path.len() as u32 - 1)
                } else {
                    (2, 0)
                }
            }
            "GetSystemWow64DirectoryW" => {
                let path: Vec<_> = r"C:\Windows\SysWOW64".encode_utf16().chain([0]).collect();
                let size = path.len() as u32;
                if a[1] < size {
                    (2, size)
                } else if a[0] != 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(path.as_ptr(), a[0] as *mut u16, path.len())
                    };
                    (2, size - 1)
                } else {
                    (2, 0)
                }
            }
            "Wow64DisableWow64FsRedirection" if a[0] != 0 => {
                // Mead has no host filesystem redirection to undo.
                unsafe { (a[0] as *mut u32).write_unaligned(0) };
                (1, 1)
            }
            "Wow64RevertWow64FsRedirection" if a[0] == 0 => (1, 1),
            "Wow64EnableWow64FsRedirection" => (1, 1),
            "IsWow64Process" if a[0] == u32::MAX && a[1] != 0 => {
                unsafe { (a[1] as *mut u32).write_unaligned(1) };
                (2, 1)
            }
            "GetWindowsDirectoryW" => call!(2, k::GetWindowsDirectoryW, 0, 1),
            "GetSystemDirectoryW" => call!(2, f::GetSystemDirectoryW, 0, 1),
            "GetTempFileNameW" => (4, unsafe {
                temp_file_name(
                    a[0] as *const u16,
                    a[1] as *const u16,
                    a[2],
                    a[3] as *mut u16,
                )
            }),
            "WritePrivateProfileStringW" => (4, unsafe { profile::write(a) }),
            "GetPrivateProfileStringW" => (6, unsafe { profile::get(a) }),
            "GetTempPathW" => call!(2, k::GetTempPathW, 0, 1),
            "GetFileAttributesW" => call!(1, f::GetFileAttributesW, 0),
            "CreateDirectoryW" => call!(2, k::CreateDirectoryW, 0, 1),
            "CopyFileW" => call!(3, f::CopyFileW, 0, 1, 2),
            "DeleteFileW" => call!(1, f::DeleteFileW, 0),
            "SetCurrentDirectoryW" => call!(1, f::SetCurrentDirectoryW, 0),
            "CloseHandle" if a[0] == security::PROCESS_TOKEN => (1, 1),
            "CloseHandle" => call!(1, f::CloseHandle, 0),
            "lstrcpyW" => call!(2, k::lstrcpyW, 0, 1),
            "lstrcpynW" => call!(3, k::lstrcpynW, 0, 1, 2),
            "lstrcatW" => call!(2, k::lstrcatW, 0, 1),
            "CompareFileTime" => call!(2, k::CompareFileTime, 0, 1),
            "MulDiv" => call!(3, k::MulDiv, 0, 1, 2),
            "ExpandEnvironmentStringsW" => call!(3, k::ExpandEnvironmentStringsW, 0, 1, 2),
            "MoveFileExW" => call!(3, f::MoveFileExW, 0, 1, 2),
            "MoveFileW" => (
                2,
                unsafe { f::MoveFileExW(a[0] as *const u16, a[1] as *const u16, 0) } as u32,
            ),
            "SetFileTime" => call!(4, f::SetFileTime, 0, 1, 2, 3),
            "MultiByteToWideChar" => call!(6, k::MultiByteToWideChar, 0, 1, 2, 3, 4, 5),
            "WideCharToMultiByte" => call!(8, k::WideCharToMultiByte, 0, 1, 2, 3, 4, 5, 6, 7),
            "lstrlenW" => call!(1, k::lstrlenW, 0),
            "lstrlenA" => (
                1,
                if a[0] == 0 {
                    0
                } else {
                    unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) }
                        .to_bytes()
                        .len() as u32
                },
            ),
            "SetFileAttributesW" => call!(2, f::SetFileAttributesW, 0, 1),
            "RemoveDirectoryW" => call!(1, f::RemoveDirectoryW, 0),
            "SetEnvironmentVariableW" => call!(2, f::SetEnvironmentVariableW, 0, 1),
            "CreatePipe" => {
                if a[0] == 0 || a[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    return Some((4, 0));
                }
                let inherit = a[2] != 0
                    && unsafe { (a[2] as *const u32).add(2).read_unaligned() } != 0;
                match f::anonymous_pipe::create(inherit) {
                    Ok((reader, writer)) => {
                        unsafe {
                            (a[0] as *mut u32).write_unaligned(reader as u32);
                            (a[1] as *mut u32).write_unaligned(writer as u32);
                        }
                        (4, 1)
                    }
                    Err(error) => {
                        mead_rt::set_guest_last_error(error);
                        (4, 0)
                    }
                }
            }
            "SetHandleInformation" => (3, f::SetHandleInformation(a[0] as usize, a[1], a[2]) as u32),
            "CreateNamedPipeW" => {
                let path = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
                (8, f::named_pipe::create(&path, a[1], a[2], a[3]) as u32)
            }
            "ConnectNamedPipe" => (2, f::named_pipe::connect(a[0] as usize, a[1] as usize) as u32),
            "SetNamedPipeHandleState" if a[1] != 0 && a[2] == 0 && a[3] == 0 => {
                let mode = unsafe { (a[1] as *const u32).read_unaligned() };
                (4, f::named_pipe::set_mode(a[0] as usize, mode) as u32)
            }
            "CreateFileA" | "CreateFileW" => {
                let inherit = if a[3] == 0 {
                    false
                } else {
                    let attributes = unsafe { (a[3] as *const [u32; 3]).read_unaligned() };
                    if attributes[0] != 12 {
                        mead_rt::set_guest_last_error(87);
                        return Some((7, u32::MAX));
                    }
                    attributes[2] != 0
                };
                let handle = unsafe {
                    if import.name == "CreateFileW" {
                        f::CreateFileW(a[0] as *const u16, a[1], a[2], ptr::null(), a[4], a[5], x86_handle(a[6]))
                    } else {
                        f::CreateFileA(a[0] as *const u8, a[1], a[2], ptr::null(), a[4], a[5], x86_handle(a[6]))
                    }
                };
                if inherit && handle != usize::MAX {
                    f::mark_inherited_file(handle);
                }
                (7, handle as u32)
            }
            "ReadFile" if a[4] == 0 => call!(5, f::ReadFile, 0, 1, 2, 3, 4),
            "WriteFile" if a[4] == 0 => call!(5, f::WriteFile, 0, 1, 2, 3, 4),
            "GlobalSize" => (
                1, allocations.lock().unwrap().get(&a[0]).map_or(0, |allocation| allocation.requested as u32),
            ),
            "GlobalLock" => (
                1,
                if allocations.lock().unwrap().contains_key(&a[0]) {
                    a[0]
                } else {
                    0
                },
            ),
            "GlobalUnlock" => (1, 0),
            "GlobalFree" => (
                1,
                if a[0] == 0 || allocations.lock().unwrap().remove(&a[0]).is_some() {
                    0
                } else {
                    a[0]
                },
            ),
            "Sleep" => {
                mead_winapi::synonyms::Sleep(a[0]);
                (1, 0)
            }
            "GetFullPathNameW" => {
                let mut part = ptr::null_mut();
                let result = unsafe {
                    k::GetFullPathNameW(a[0] as *const u16, a[1], a[2] as *mut u16, &mut part)
                };
                if a[3] != 0 && result != 0 && result < a[1] {
                    unsafe { (a[3] as *mut u32).write_unaligned(part as usize as u32) };
                }
                (4, result)
            }
            "GetFileSize" => call!(2, f::GetFileSize, 0, 1),
            "SetFilePointer" => call!(4, f::SetFilePointer, 0, 1, 2, 3),
            "GetDiskFreeSpaceW" => call!(5, f::GetDiskFreeSpaceW, 0, 1, 2, 3, 4),
            "FindFirstFileW" => call!(2, f::FindFirstFileW, 0, 1),
            "FindNextFileW" => call!(2, f::FindNextFileW, 0, 1),
            "FindClose" => call!(1, f::FindClose, 0),
            "lstrcmpW" => call!(2, k::lstrcmpW, 0, 1),
            "lstrcmpiW" => call!(2, k::lstrcmpiW, 0, 1),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("gdiplus.dll") {
        return unsafe { gdiplus::dispatch(&import.name, a, allocations) };
    }
    if dll.eq_ignore_ascii_case("ntdll.dll") && import.name == "RtlGetVersion" {
        return Some(call!(1, mead_winapi::ntdll::RtlGetVersion, 0));
    }
    if dll.eq_ignore_ascii_case("rpcrt4.dll") && import.name == "UuidCreate" {
        return Some(call!(1, mead_winapi::rpcrt::UuidCreate, 0));
    }
    if dll.eq_ignore_ascii_case("crypt32.dll") {
        use mead_winapi::crypt32;
        return Some(match import.name.as_str() {
            "CryptProtectMemory" => call!(3, crypt32::CryptProtectMemory, 0, 1, 2),
            "CryptUnprotectMemory" => call!(3, crypt32::CryptUnprotectMemory, 0, 1, 2),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("advapi32.dll") {
        if let Some(result) = unsafe { cryptoapi::dispatch(&import.name, a) } {
            return Some(result);
        }
        if let Some(result) = unsafe { security::dispatch(&import.name, a, allocations) } {
            return Some(result);
        }

        use mead_winapi::advapi32 as reg;
        return Some(match import.name.as_str() {
            "RegOpenKeyExW" if a[4] != 0 => {
                let mut key = 0;
                let result = unsafe {
                    reg::open_existing_key(a[0] as usize, a[1] as *const u16, &mut key)
                };
                if result == 0 {
                    unsafe { (a[4] as *mut u32).write_unaligned(key as u32) };
                }
                (5, result as u32)
            }
            "RegCreateKeyExW" if a[6] == 0 && a[7] != 0 => {
                let mut key = 0;
                let result = unsafe {
                    reg::RegCreateKeyExW(
                        a[0] as usize,
                        a[1] as *const u16,
                        a[2],
                        a[3] as *const u16,
                        a[4],
                        a[5],
                        ptr::null(),
                        &mut key,
                        a[8] as *mut u32,
                    )
                };
                if result == 0 {
                    unsafe { (a[7] as *mut u32).write_unaligned(key as u32) };
                }
                (9, result as u32)
            }
            "RegEnumKeyExW" => call!(8, reg::RegEnumKeyExW, 0, 1, 2, 3, 4, 5, 6, 7),
            "RegEnumValueW" => call!(8, reg::RegEnumValueW, 0, 1, 2, 3, 4, 5, 6, 7),
            "RegQueryInfoKeyW" => call!(12, reg::RegQueryInfoKeyW, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
            "RegQueryValueExW" => call!(6, reg::RegQueryValueExW, 0, 1, 2, 3, 4, 5),
            "RegSetValueExW" => call!(6, reg::RegSetValueExW, 0, 1, 2, 3, 4, 5),
            "RegDeleteValueW" => call!(2, reg::RegDeleteValueW, 0, 1),
            "RegDeleteKeyExW" => call!(4, reg::RegDeleteKeyExW, 0, 1, 2, 3),
            "RegDeleteKeyExA" if a[1] != 0 => {
                let bytes = unsafe { CStr::from_ptr(a[1] as *const std::ffi::c_char) };
                let name: Vec<_> = bytes.to_string_lossy().encode_utf16().chain([0]).collect();
                (
                    4,
                    reg::RegDeleteKeyExW(a[0] as usize, name.as_ptr(), a[2], a[3]) as u32,
                )
            }
            "RegDeleteKeyW" => (
                2,
                reg::RegDeleteKeyExW(a[0] as usize, a[1] as *const u16, 0, 0) as u32,
            ),
            "RegCloseKey" => call!(1, reg::RegCloseKey, 0),
            _ => return None,
        });
    }
    if (dll.eq_ignore_ascii_case("shell32.dll") || dll.eq_ignore_ascii_case("shfolder.dll"))
        && import.name == "SHGetFolderPathW"
    {
        return Some(call!(
            5,
            mead_winapi::shell32::SHGetFolderPathW,
            0,
            1,
            2,
            3,
            4
        ));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetKnownFolderPath" {
        if a[3] == 0 {
            return Some((4, 0x8007_0057));
        }
        let output = a[3] as *mut u32;
        unsafe { output.write_unaligned(0) };
        if a[0] == 0 {
            return Some((4, 0x8007_0057));
        }
        let id = unsafe { (a[0] as *const [u8; 16]).read_unaligned() };
        let token = a[2] as i32 as isize as usize;
        let path = match mead_winapi::shell32::known_folder_path(id, a[1], token) {
            Ok(path) => path,
            Err(code) => return Some((4, code)),
        };
        let units: Vec<_> = path.encode_utf16().chain([0]).collect();
        let address = low_allocate(allocations, units.len() * 2);
        if address == 0 {
            return Some((4, 0x8007_000e));
        }
        unsafe {
            ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
            output.write_unaligned(address);
        }
        return Some((4, 0));
    }
    if dll.eq_ignore_ascii_case("shlwapi.dll") && import.name == "SHAutoComplete" {
        // Accept shell completion setup for an edit window. The Linux
        // control currently keeps its ordinary text entry behavior.
        let mut class = [0u16; 16];
        let length = unsafe {
            mead_winapi::user32::GetClassNameW(a[0] as usize, class.as_mut_ptr(), class.len() as i32)
        };
        let valid = length > 0 && String::from_utf16_lossy(&class[..length as usize])
            .eq_ignore_ascii_case("Edit");
        return Some((2, if valid { 0 } else { 0x8007_0057 }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "CommandLineToArgvW" {
        return Some((2, unsafe { command_line_to_argv(allocations, a[0], a[1]) }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "ShellExecuteExW" {
        return Some((1, unsafe { shell_execute32(a[0]) }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHChangeNotify" {
        // Registry and filesystem reads are live. There is no shell cache to invalidate.
        return Some((4, 0));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetFileInfoW" && a[4] == 0 {
        let exists = unsafe { f::GetFileAttributesW(a[0] as *const u16) } != u32::MAX;
        return Some((5, u32::from(exists)));
    }
    if dll.eq_ignore_ascii_case("imm32.dll") {
        // Linux text input has no Win32 input-context handle to associate.
        return Some(match import.name.as_str() {
            "ImmAssociateContextEx" => (
                3,
                u32::from(a[1] == 0 && mead_winapi::user32::IsWindow(a[0] as usize) != 0),
            ),
            "ImmGetContext" | "ImmIsIME" | "ImmGetOpenStatus" => (1, 0),
            "ImmSetOpenStatus" | "ImmReleaseContext" => (2, 0),
            "ImmSetConversionStatus" | "ImmGetConversionStatus" => (3, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("uxtheme.dll") {
        return Some(match import.name.as_str() {
            "BufferedPaintInit" | "BufferedPaintUnInit" => (0, 0x8000_4001),
            "BufferedPaintRenderAnimation" => (2, 0),
            "BufferedPaintStopAllAnimations" => (1, 0x8000_4001),
            "OpenThemeDataForDpi" => (3, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("dwmapi.dll") {
        return Some(match import.name.as_str() {
            "DwmIsCompositionEnabled" if a[0] != 0 => {
                unsafe { (a[0] as *mut u32).write_unaligned(0) };
                (1, 0)
            }
            "DwmSetWindowAttribute" | "DwmGetWindowAttribute" => (4, 0x8026_3001),
            "DwmExtendFrameIntoClientArea" => (2, 0x8026_3001),
            "DwmDefWindowProc" => (5, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("msi.dll") {
        if let Some(result) = msi::record(&import.name, a) { return Some(result); }
        let code = match import.name.as_str() {
            "MsiQueryProductStateA" if a[0] != 0 => {
                unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) }
                    .to_string_lossy()
                    .into_owned()
            }
            "MsiQueryProductStateW" if a[0] != 0 => {
                unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default()
            }
            "MsiQueryProductStateA" | "MsiQueryProductStateW" => return Some((1, (-2i32) as u32)),
            _ => return None,
        };
        let valid = code.len() == 38
            && code.is_ascii()
            && code.starts_with('{')
            && code.ends_with('}')
            && code[1..37].split('-').map(str::len).eq([8, 4, 4, 4, 12])
            && code[1..37]
                .bytes()
                .all(|b| b == b'-' || b.is_ascii_hexdigit());
        if !valid {
            return Some((1, (-2i32) as u32)); // INSTALLSTATE_INVALIDARG
        }
        let registered = ["HKLM", "HKCU"].into_iter().any(|hive| {
            let key = format!(r"{hive}\Software\Microsoft\Windows\CurrentVersion\Uninstall\{code}");
            mead_winapi::advapi32::installer_registry_string(&key, "DisplayName")
                .ok()
                .flatten()
                .is_some()
        });
        return Some((1, if registered { 5 } else { (-1i32) as u32 }));
    }
    if dll.eq_ignore_ascii_case("version.dll") {
        use mead_winapi::version;
        return Some(match import.name.as_str() {
            "GetFileVersionInfoSizeW" | "GetFileVersionInfoW" => {
                let query = import.name == "GetFileVersionInfoSizeW";
                let count = if query { 2 } else { 4 };
                if query && a[1] != 0 {
                    unsafe { (a[1] as *mut u32).write_unaligned(0) };
                }
                let value = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }
                    .and_then(|path| f::host_path(&path).ok())
                    .and_then(|path| std::fs::read(path).ok())
                    .and_then(|bytes| {
                        let image = Image::parse(&bytes).ok()?;
                        let resource = image.resources()?.find_data_by_id_path(&[mead_pe::RT_VERSION])?;
                        Some(resource.bytes.to_vec())
                    });
                let Some(value) = value else {
                    mead_rt::set_guest_last_error(1812);
                    return Some((count, 0));
                };
                if query {
                    (2, value.len() as u32)
                } else if a[3] != 0 && (a[2] as usize) >= value.len() {
                    unsafe { ptr::copy_nonoverlapping(value.as_ptr(), a[3] as *mut u8, value.len()) };
                    (4, 1)
                } else {
                    mead_rt::set_guest_last_error(122);
                    (4, 0)
                }
            }
            "VerQueryValueW" if a[2] != 0 => {
                let mut value = ptr::null_mut();
                let result = unsafe {
                    version::VerQueryValueW(
                        a[0] as *const u8,
                        a[1] as *const u16,
                        &mut value,
                        a[3] as *mut u32,
                    )
                };
                unsafe { (a[2] as *mut u32).write_unaligned(value as usize as u32) };
                (4, result as u32)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("wtsapi32.dll") {
        let count = match import.name.as_str() {
            "WTSRegisterSessionNotification" => 2,
            "WTSUnRegisterSessionNotification" => 1,
            _ => return None,
        };
        mead_rt::set_guest_last_error(50); // No Windows session manager.
        return Some((count, 0));
    }
    if dll.eq_ignore_ascii_case("oleaut32.dll") {
        return Some(match import.name.as_str() {
            "SysAllocString" => (1, if a[0] == 0 { 0 } else {
                unsafe { allocate_bstr(allocations, a[0], k::lstrlenW(a[0] as *const u16) as u32) }
            }),
            "SysAllocStringLen" => (2, unsafe { allocate_bstr(allocations, a[0], a[1]) }),
            "SysFreeString" => {
                free_bstr(allocations, a[0]);
                (1, 0)
            }
            "SysReAllocStringLen" if a[0] != 0 => {
                let target = a[0] as *mut u32;
                let previous = unsafe { target.read_unaligned() };
                let value = unsafe { allocate_bstr(allocations, a[1], a[2]) };
                if value != 0 {
                    free_bstr(allocations, previous);
                    unsafe { target.write_unaligned(value) };
                }
                (3, u32::from(value != 0))
            }
            "VariantInit" if a[0] != 0 => {
                unsafe { (a[0] as *mut u16).write_unaligned(0) };
                (1, 0)
            }
            "VariantClear" if a[0] != 0 => {
                let address = a[0] as *mut u8;
                let kind = unsafe { address.cast::<u16>().read_unaligned() };
                if kind == 8 {
                    free_bstr(allocations, unsafe {
                        address.add(8).cast::<u32>().read_unaligned()
                    });
                } else if kind & 0x4000 == 0 && (kind & 0x2000 != 0 || matches!(kind, 9 | 13 | 36))
                {
                    return Some((1, 0x8002_0008)); // DISP_E_BADVARTYPE
                }
                unsafe { address.cast::<u16>().write_unaligned(0) };
                (1, 0)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("ole32.dll") {
        return Some(match import.name.as_str() {
            "StringFromGUID2" => call!(3, mead_winapi::ole::StringFromGUID2, 0, 1, 2),
            "CLSIDFromString" => call!(2, mead_winapi::ole::CLSIDFromString, 0, 1),
            "IIDFromString" => call!(2, mead_winapi::ole::IIDFromString, 0, 1),
            "CoCreateGuid" => call!(1, mead_winapi::ole::CoCreateGuid, 0),
            "StringFromCLSID" | "StringFromIID" => {
                if a[1] == 0 { return Some((2, 0x8007_0057)); }
                unsafe { (a[1] as *mut u32).write_unaligned(0) };
                if a[0] == 0 { return Some((2, 0x8007_0057)); }
                let buffer = low_allocate(allocations, 39 * 2);
                if buffer == 0 { return Some((2, 0x8007_000e)); }
                unsafe {
                    mead_winapi::ole::StringFromGUID2(a[0] as *const u8, buffer as *mut u16, 39);
                    (a[1] as *mut u32).write_unaligned(buffer);
                }
                (2, 0)
            }
            "CLSIDFromProgID" => call!(2, mead_winapi::ole::CLSIDFromProgID, 0, 1),
            "CoInitialize" => call!(1, mead_winapi::ole::CoInitialize, 0),
            "CoInitializeEx" => call!(2, mead_winapi::ole::CoInitializeEx, 0, 1),
            "CoUninitialize" => {
                mead_winapi::ole::CoUninitialize();
                (0, 0)
            }
            "CoTaskMemRealloc" => (2, match (a[0], a[1]) {
                (0, size) => low_allocate(allocations, size as usize),
                (address, 0) => {
                    allocations.lock().unwrap().remove(&address);
                    0
                }
                (address, size) => low_reallocate(allocations, address, size as usize, 0),
            }),
            "CoTaskMemAlloc" => (1, low_allocate(allocations, a[0] as usize)),
            "IsEqualGUID" if a[0] != 0 && a[1] != 0 => (2, unsafe {
                u32::from(
                    (a[0] as *const [u8; 16]).read_unaligned()
                        == (a[1] as *const [u8; 16]).read_unaligned(),
                )
            }),
            "OleInitialize" => call!(1, mead_winapi::ole::OleInitialize, 0),
            "OleUninitialize" => {
                mead_winapi::ole::OleUninitialize();
                (0, 0)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("user32.dll") {
        return Some(match import.name.as_str() {
            "GetProcessWindowStation" => call!(0, mead_winapi::user32::GetProcessWindowStation),
            "GetThreadDesktop" => call!(1, mead_winapi::user32::GetThreadDesktop, 0),
            "SetThreadDesktop" => call!(1, mead_winapi::user32::SetThreadDesktop, 0),
            "SetProcessWindowStation" => call!(1, mead_winapi::user32::SetProcessWindowStation, 0),
            "CloseDesktop" => call!(1, mead_winapi::user32::CloseDesktop, 0),
            "CloseWindowStation" => call!(1, mead_winapi::user32::CloseWindowStation, 0),
            "GetUserObjectInformationW" => call!(5, mead_winapi::user32::GetUserObjectInformationW, 0, 1, 2, 3, 4),
            "CreateWindowStationW" if a[3] == 0 => call!(4, mead_winapi::user32::CreateWindowStationW, 0, 1, 2, 3),
            "CreateDesktopW" if a[5] == 0 => call!(6, mead_winapi::user32::CreateDesktopW, 0, 1, 2, 3, 4, 5),
            "CreateWindowStationW" | "CreateDesktopW" => {
                mead_rt::set_guest_last_error(50);
                (if import.name == "CreateDesktopW" { 6 } else { 4 }, 0)
            }

            "IsDialogMessageW" => {
                if a[1] == 0 { return Some((2, 0)); }
                let message = unsafe { (a[1] as *const [u32; 8]).read_unaligned() };
                let mut wide = widen_message(message);
                (2, unsafe { mead_winapi::user32::IsDialogMessageW(a[0] as usize, wide.as_mut_ptr().cast()) as u32 })
            }
            "PostThreadMessageW" => (
                4, mead_winapi::user32::PostThreadMessageW(a[0], a[1], a[2] as usize, a[3] as i32 as isize) as u32,
            ),
            "LoadCursorA" => call!(2, mead_winapi::user32::LoadCursorA, 0, 1),
            "PostQuitMessage" => {
                mead_winapi::user32::PostQuitMessage(a[0] as i32);
                (1, 0)
            }
            "MonitorFromPoint" => (
                3, mead_winapi::user32::MonitorFromPoint(
                    u64::from(a[0]) | (u64::from(a[1]) << 32), a[2]
                ) as u32,
            ),
            "GetUpdateRect" => call!(3, mead_winapi::user32::GetUpdateRect, 0, 1, 2),
            "GetDpiForWindow" => call!(1, mead_winapi::user32::GetDpiForWindow, 0),
            "GetSystemMetricsForDpi" => call!(2, mead_winapi::user32::GetSystemMetricsForDpi, 0, 1),
            "AdjustWindowRectExForDpi" => call!(
                5,
                mead_winapi::user32::AdjustWindowRectExForDpi,
                0,
                1,
                2,
                3,
                4
            ),
            "GetWindowDpiAwarenessContext" => {
                call!(1, mead_winapi::user32::GetWindowDpiAwarenessContext, 0)
            }
            "AreDpiAwarenessContextsEqual" => {
                call!(2, mead_winapi::user32::AreDpiAwarenessContextsEqual, 0, 1)
            }
            "SystemParametersInfoForDpi" => call!(
                5,
                mead_winapi::user32::SystemParametersInfoForDpi,
                0,
                1,
                2,
                3,
                4
            ),
            "SetThreadDpiAwarenessContext" => (
                1,
                mead_winapi::user32::SetThreadDpiAwarenessContext(a[0] as i32 as isize) as u32,
            ),
            "IsWindowUnicode" => (1, mead_winapi::user32::IsWindow(a[0] as usize) as u32),
            "GetMenuItemID" => call!(2, mead_winapi::user32::GetMenuItemID, 0, 1),
            "GetMenuState" => call!(3, mead_winapi::user32::GetMenuState, 0, 1, 2),
            "RemoveMenu" => call!(3, mead_winapi::user32::RemoveMenu, 0, 1, 2),
            "DeleteMenu" => call!(3, mead_winapi::user32::DeleteMenu, 0, 1, 2),
            "SendNotifyMessageW" => (
                4,
                mead_winapi::user32::PostMessageW(
                    a[0] as usize,
                    a[1],
                    a[2] as usize,
                    a[3] as i32 as isize,
                ) as u32,
            ),
            "BeginPaint" if a[1] != 0 => {
                let mut wide = [0u8; 72];
                let hdc =
                    unsafe { mead_winapi::user32::BeginPaint(a[0] as usize, wide.as_mut_ptr()) };
                if hdc != 0 {
                    unsafe {
                        (a[1] as *mut u32).write_unaligned(hdc as u32);
                        ptr::copy_nonoverlapping(wide.as_ptr().add(8), (a[1] + 4) as *mut u8, 60);
                    }
                }
                (2, hdc as u32)
            }
            "EndPaint" if a[1] != 0 => {
                let hdc = unsafe { (a[1] as *const u32).read_unaligned() } as usize;
                (2, unsafe {
                    mead_winapi::user32::EndPaint(a[0] as usize, (&hdc as *const usize).cast())
                } as u32)
            }
            "DrawTextExW" => call!(6, mead_winapi::user32::DrawTextExW, 0, 1, 2, 3, 4, 5),
            "MessageBoxW" => call!(4, mead_winapi::user32::MessageBoxW, 0, 1, 2, 3),
            "MessageBoxA" => {
                let wide = |address: u32| -> Vec<u16> {
                    let string = if address == 0 {
                        String::new()
                    } else {
                        unsafe { CStr::from_ptr(address as *const std::ffi::c_char) }
                            .to_string_lossy()
                            .into_owned()
                    };
                    string.encode_utf16().chain([0]).collect()
                };
                let text = wide(a[1]);
                let caption = wide(a[2]);
                (4, unsafe {
                    mead_winapi::user32::MessageBoxW(
                        a[0] as usize,
                        text.as_ptr(),
                        caption.as_ptr(),
                        a[3],
                    )
                } as u32)
            }
            "CharLowerBuffW" | "CharUpperBuffW" => {
                let upper = import.name == "CharUpperBuffW";
                for index in 0..a[1] as usize {
                    let unit = unsafe { (a[0] as *mut u16).add(index) };
                    if let Some(character) = char::from_u32(unsafe { unit.read() } as u32) {
                        let converted = if upper {
                            character.to_uppercase().next()
                        } else {
                            character.to_lowercase().next()
                        };
                        if let Some(converted) = converted.filter(|c| c.len_utf16() == 1) {
                            unsafe { unit.write(converted as u16) };
                        }
                    }
                }
                (2, a[1])
            }
            "PeekMessageW" | "PeekMessageA" | "GetMessageW" => {
                let mut wide = [0u64; 6];
                let blocking = import.name == "GetMessageW";
                let result = unsafe {
                    if blocking {
                        mead_winapi::user32::GetMessageW(
                            wide.as_mut_ptr().cast(),
                            a[1] as usize,
                            a[2],
                            a[3],
                        )
                    } else {
                        mead_winapi::user32::PeekMessageW(
                            wide.as_mut_ptr().cast(),
                            a[1] as usize,
                            a[2],
                            a[3],
                            a[4],
                        )
                    }
                };
                if result > 0 || (blocking && result == 0) {
                    let message = [
                        wide[0] as u32,
                        wide[1] as u32,
                        wide[2] as u32,
                        wide[3] as u32,
                        wide[4] as u32,
                        (wide[4] >> 32) as u32,
                        wide[5] as u32,
                        (wide[5] >> 32) as u32,
                    ];
                    unsafe { (a[0] as *mut [u32; 8]).write_unaligned(message) };
                }
                (if blocking { 4 } else { 5 }, result as u32)
            }
            "TranslateMessage" | "DispatchMessageW" | "DispatchMessageA" => {
                let message = unsafe { (a[0] as *const [u32; 8]).read_unaligned() };
                let wide = widen_message(message);
                (1, unsafe {
                    if import.name == "TranslateMessage" {
                        mead_winapi::user32::TranslateMessage(wide.as_ptr().cast()) as u32
                    } else {
                        mead_winapi::user32::DispatchMessageW(wide.as_ptr().cast()) as u32
                    }
                })
            }
            "CreateWindowExW" => call!(
                12,
                mead_winapi::user32::CreateWindowExW,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11
            ),
            "CharLowerW" => {
                let lower = |unit| {
                    char::from_u32(u32::from(unit))
                        .and_then(|c| c.to_lowercase().next())
                        .filter(|c| c.len_utf16() == 1)
                        .map_or(unit, |c| c as u16)
                };
                if a[0] <= 0xffff {
                    (1, lower(a[0] as u16) as u32)
                } else {
                    let mut cursor = a[0] as *mut u16;
                    unsafe {
                        while cursor.read_unaligned() != 0 {
                            cursor.write_unaligned(lower(cursor.read_unaligned()));
                            cursor = cursor.add(1);
                        }
                    }
                    (1, a[0])
                }
            }
            "CharUpperW" => call!(1, mead_winapi::user32::CharUpperW, 0),
            "MsgWaitForMultipleObjects" if a[0] <= 64 => {
                let handles: Vec<_> = (0..a[0])
                    .map(|i| unsafe {
                        (a[1] as *const u32).add(i as usize).read_unaligned() as usize
                    })
                    .collect();
                (5, unsafe {
                    mead_winapi::user32::MsgWaitForMultipleObjects(
                        a[0],
                        handles.as_ptr(),
                        a[2] as i32,
                        a[3],
                        a[4],
                    )
                })
            }
            "LoadStringW" if a[3] != 0 => call!(4, k::LoadStringW, 0, 1, 2, 3),
            "CharPrevW" => (2, if a[1] > a[0] { a[1] - 2 } else { a[0] }),
            "CharNextA" => (
                1,
                a[0] + u32::from(a[0] != 0 && unsafe { (a[0] as *const u8).read() } != 0),
            ),
            "CharNextW" => call!(1, mead_winapi::user32::CharNextW, 0),
            "wsprintfW" => {
                // The x86 caller cleans up cdecl arguments. Widen the words
                // for the Win64 va_list consumed by Mead's formatter.
                let mut arguments = [0u64; 64];
                for (slot, word) in arguments.iter_mut().zip(&a[2..]) {
                    *slot = u64::from(*word);
                }
                (0, unsafe {
                    mead_winapi::user32::wvsprintfW(
                        a[0] as *mut u16,
                        a[1] as *const u16,
                        arguments.as_ptr() as usize,
                    )
                } as u32)
            }
            "LoadImageW" => call!(6, mead_winapi::user32::LoadImageW, 0, 1, 2, 3, 4, 5),
            "LoadCursorW" => call!(2, mead_winapi::user32::LoadCursorW, 0, 1),
            "SetCursor" => call!(1, mead_winapi::user32::SetCursor, 0),
            "GetSysColor" => call!(1, mead_winapi::user32::GetSysColor, 0),
            "GetNextDlgTabItem" => call!(3, mead_winapi::user32::GetNextDlgTabItem, 0, 1, 2),
            "GetDlgItem" => call!(2, mead_winapi::user32::GetDlgItem, 0, 1),
            "SetForegroundWindow" => call!(1, mead_winapi::user32::SetForegroundWindow, 0),
            "SetWindowTextW" => call!(2, mead_winapi::user32::SetWindowTextW, 0, 1),
            "IsWindow" => call!(1, mead_winapi::user32::IsWindow, 0),
            "ShowWindow" => call!(2, mead_winapi::user32::ShowWindow, 0, 1),
            "SendMessageTimeoutW" if a[0] == 0xffff => {
                let result = mead_winapi::user32::broadcast_message(
                    a[1],
                    a[2] as usize,
                    a[3] as i32 as isize,
                );
                if a[6] != 0 {
                    unsafe { (a[6] as *mut u32).write_unaligned(result as u32) };
                }
                (7, 1)
            }
            "GetClassInfoW" => {
                let mut info = [0u64; 10];
                let found = unsafe {
                    mead_winapi::user32::GetClassInfoExW(
                        a[0] as usize,
                        a[1] as *const u16,
                        info.as_mut_ptr().cast(),
                    )
                };
                if found != 0 && a[2] != 0 {
                    let fields = [
                        (info[0] >> 32) as u32,
                        info[1] as u32,
                        info[2] as u32,
                        (info[2] >> 32) as u32,
                        info[3] as u32,
                        info[4] as u32,
                        info[5] as u32,
                        info[6] as u32,
                        info[7] as u32,
                        a[1],
                    ];
                    unsafe { (a[2] as *mut [u32; 10]).write_unaligned(fields) };
                }
                (3, found as u32)
            }
            "RegisterClassW" if a[0] != 0 => {
                let fields = unsafe { (a[0] as *const [u32; 10]).read_unaligned() };
                let info = [
                    u64::from(fields[0]) << 32 | 80,
                    fields[1].into(),
                    u64::from(fields[2]) | u64::from(fields[3]) << 32,
                    fields[4].into(),
                    fields[5].into(),
                    fields[6].into(),
                    fields[7].into(),
                    fields[8].into(),
                    fields[9].into(),
                    0,
                ];
                (
                    1,
                    unsafe { mead_winapi::user32::RegisterClassExW(info.as_ptr().cast()) } as u32,
                )
            }
            "EndDialog" => call!(2, mead_winapi::user32::EndDialog, 0, 1),
            "SetDlgItemTextW" => call!(3, mead_winapi::user32::SetDlgItemTextW, 0, 1, 2),
            "GetDlgItemTextW" => call!(4, mead_winapi::user32::GetDlgItemTextW, 0, 1, 2, 3),
            "GetWindowRect" => call!(2, mead_winapi::user32::GetWindowRect, 0, 1),
            "GetClientRect" => call!(2, mead_winapi::user32::GetClientRect, 0, 1),
            "SetWindowPos" => call!(7, mead_winapi::user32::SetWindowPos, 0, 1, 2, 3, 4, 5, 6),
            "IsWindowVisible" => call!(1, mead_winapi::user32::IsWindowVisible, 0),
            "IsWindowEnabled" => call!(1, mead_winapi::user32::IsWindowEnabled, 0),
            "EnableWindow" => call!(2, mead_winapi::user32::EnableWindow, 0, 1),
            "GetDC" => call!(1, mead_winapi::user32::GetDC, 0),
            "ReleaseDC" => call!(2, mead_winapi::user32::ReleaseDC, 0, 1),
            "ScreenToClient" => call!(2, mead_winapi::user32::ScreenToClient, 0, 1),
            "InvalidateRect" => call!(3, mead_winapi::user32::InvalidateRect, 0, 1, 2),
            "CheckDlgButton" => call!(3, mead_winapi::user32::CheckDlgButton, 0, 1, 2),
            "DefWindowProcW" => call!(4, mead_winapi::user32::DefWindowProcW, 0, 1, 2, 3),
            "GetWindowLongW" => call!(2, mead_winapi::user32::GetWindowLongPtrW, 0, 1),
            "GetMenu" => call!(1, mead_winapi::user32::GetMenu, 0),
            "GetSystemMenu" => call!(2, mead_winapi::user32::GetSystemMenu, 0, 1),
            "EnableMenuItem" => call!(3, mead_winapi::user32::EnableMenuItem, 0, 1, 2),
            "CreatePopupMenu" => call!(0, mead_winapi::user32::CreatePopupMenu),
            "AppendMenuW" => call!(4, mead_winapi::user32::AppendMenuW, 0, 1, 2, 3),
            "GetClassLongW" => call!(2, mead_winapi::user32::GetClassLongW, 0, 1),
            "SetClassLongW" => call!(3, mead_winapi::user32::SetClassLongW, 0, 1, 2),
            "SystemParametersInfoW" => {
                call!(4, mead_winapi::user32::SystemParametersInfoW, 0, 1, 2, 3)
            }
            "FillRect" => call!(3, mead_winapi::user32::FillRect, 0, 1, 2),
            "DrawTextW" => call!(5, mead_winapi::user32::DrawTextW, 0, 1, 2, 3, 4),
            "SetTimer" if a[3] == 0 => call!(4, mead_winapi::user32::SetTimer, 0, 1, 2, 3),
            "FindWindowExW" => call!(4, mead_winapi::user32::FindWindowExW, 0, 1, 2, 3),
            "MessageBoxIndirectW" if a[0] != 0 => {
                let fields = unsafe { (a[0] as *const [u32; 10]).read_unaligned() };
                if fields[0] != 40 || fields[3] <= 0xffff || fields[4] <= 0xffff || fields[8] != 0 {
                    (1, 0)
                } else {
                    (1, unsafe {
                        mead_winapi::user32::MessageBoxW(
                            fields[1] as usize,
                            fields[3] as *const u16,
                            fields[4] as *const u16,
                            fields[5],
                        )
                    } as u32)
                }
            }
            "GetSystemMetrics" => call!(1, mead_winapi::user32::GetSystemMetrics, 0),
            "RegisterWindowMessageW" => call!(1, mead_winapi::user32::RegisterWindowMessageW, 0),
            "KillTimer" => call!(2, mead_winapi::user32::KillTimer, 0, 1),
            "SetPropW" => call!(3, mead_winapi::user32::SetPropW, 0, 1, 2),
            "GetPropW" => call!(2, mead_winapi::user32::GetPropW, 0, 1),
            "RemovePropW" => call!(2, mead_winapi::user32::RemovePropW, 0, 1),
            "PostMessageW" => call!(4, mead_winapi::user32::PostMessageW, 0, 1, 2, 3),
            "SetParent" => call!(2, mead_winapi::user32::SetParent, 0, 1),
            "GetKeyboardLayout" => call!(1, mead_winapi::user32::GetKeyboardLayout, 0),
            "SetActiveWindow" => call!(1, mead_winapi::user32::SetActiveWindow, 0),
            "GetActiveWindow" => call!(0, mead_winapi::user32::GetActiveWindow),
            "IsChild" => call!(2, mead_winapi::user32::IsChild, 0, 1),
            "GetClassNameW" => call!(3, mead_winapi::user32::GetClassNameW, 0, 1, 2),
            "GetWindowTextW" => call!(3, mead_winapi::user32::GetWindowTextW, 0, 1, 2),
            "SetFocus" => call!(1, mead_winapi::user32::SetFocus, 0),
            "GetFocus" => call!(0, mead_winapi::user32::GetFocus),
            "MoveWindow" => call!(6, mead_winapi::user32::MoveWindow, 0, 1, 2, 3, 4, 5),
            "ClientToScreen" => call!(2, mead_winapi::user32::ClientToScreen, 0, 1),
            "GetCursorPos" => call!(1, mead_winapi::user32::GetCursorPos, 0),
            "SetCursorPos" => call!(2, mead_winapi::user32::SetCursorPos, 0, 1),
            "SetCapture" => call!(1, mead_winapi::user32::SetCapture, 0),
            "ReleaseCapture" => call!(0, mead_winapi::user32::ReleaseCapture),
            "FrameRect" => call!(3, mead_winapi::user32::FrameRect, 0, 1, 2),
            "SetRect" => call!(5, mead_winapi::user32::SetRect, 0, 1, 2, 3, 4),
            "ValidateRect" => call!(2, mead_winapi::user32::ValidateRect, 0, 1),
            "UpdateWindow" => call!(1, mead_winapi::user32::UpdateWindow, 0),
            "RegisterClipboardFormatW" => {
                call!(1, mead_winapi::user32::RegisterClipboardFormatW, 0)
            }
            "CreateMenu" => call!(0, mead_winapi::user32::CreateMenu),
            "DestroyMenu" => call!(1, mead_winapi::user32::DestroyMenu, 0),
            "SetMenu" => call!(2, mead_winapi::user32::SetMenu, 0, 1),
            "CheckMenuItem" => call!(3, mead_winapi::user32::CheckMenuItem, 0, 1, 2),
            "GetSubMenu" => call!(2, mead_winapi::user32::GetSubMenu, 0, 1),
            "IsIconic" => call!(1, mead_winapi::user32::IsIconic, 0),
            "GetSysColorBrush" => call!(1, mead_winapi::user32::GetSysColorBrush, 0),
            "AdjustWindowRectEx" => call!(4, mead_winapi::user32::AdjustWindowRectEx, 0, 1, 2, 3),
            "GetForegroundWindow" => call!(0, mead_winapi::user32::GetForegroundWindow),
            "GetKeyState" => call!(1, mead_winapi::user32::GetKeyState, 0),
            "MessageBeep" => call!(1, mead_winapi::user32::MessageBeep, 0),
            "DrawMenuBar" => call!(1, mead_winapi::user32::DrawMenuBar, 0),
            "SetScrollInfo" => call!(4, mead_winapi::user32::SetScrollInfo, 0, 1, 2, 3),
            "GetScrollInfo" => call!(3, mead_winapi::user32::GetScrollInfo, 0, 1, 2),
            "GetWindow" => call!(2, mead_winapi::user32::GetWindow, 0, 1),
            "GetLastActivePopup" => call!(1, mead_winapi::user32::GetLastActivePopup, 0),
            "GetTopWindow" => call!(1, mead_winapi::user32::GetTopWindow, 0),
            "GetParent" => call!(1, mead_winapi::user32::GetParent, 0),
            "EnumThreadWindows" => call!(3, mead_winapi::user32::EnumThreadWindows, 0, 1, 2),
            "EnumWindows" => (2, unsafe {
                mead_winapi::user32::EnumChildWindows(0, a[0] as usize, a[1] as i32 as isize)
            } as u32),
            "GetWindowThreadProcessId" => {
                call!(2, mead_winapi::user32::GetWindowThreadProcessId, 0, 1)
            }
            "EnumChildWindows" => call!(3, mead_winapi::user32::EnumChildWindows, 0, 1, 2),
            "DrawIcon" => (
                4,
                mead_winapi::user32::DrawIconEx(
                    a[0] as usize,
                    a[1] as i32,
                    a[2] as i32,
                    a[3] as usize,
                    0,
                    0,
                    0,
                    0,
                    3,
                ) as u32,
            ),
            "DrawIconEx" => call!(
                9,
                mead_winapi::user32::DrawIconEx,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8
            ),
            "WaitMessage" => (
                0,
                u32::from(
                    unsafe {
                        mead_winapi::user32::MsgWaitForMultipleObjects(
                            0,
                            ptr::null(),
                            0,
                            u32::MAX,
                            0x04ff,
                        )
                    } == 0,
                ),
            ),
            "GetMessageExtraInfo" => (0, 0), // Mead input carries no device-specific extra data.
            "MapWindowPoints" => call!(4, mead_winapi::user32::MapWindowPoints, 0, 1, 2, 3),
            "ScrollWindowEx" => call!(
                8,
                mead_winapi::user32::ScrollWindowEx,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7
            ),
            "ScrollWindow" => (
                5,
                u32::from(
                    unsafe {
                        mead_winapi::user32::ScrollWindowEx(
                            a[0] as usize,
                            a[1] as i32,
                            a[2] as i32,
                            a[3] as *const [i32; 4],
                            a[4] as *const [i32; 4],
                            0,
                            ptr::null_mut(),
                            2,
                        )
                    } != 0,
                ),
            ),
            "WindowFromPoint" => call!(2, mead_winapi::user32::WindowFromPoint, 0, 1),
            "GetCapture" => call!(0, mead_winapi::user32::GetCapture),
            "IsZoomed" => (
                1,
                u32::from(
                    mead_winapi::user32::GetWindowLongPtrW(a[0] as usize, -16) & 0x0100_0000 != 0,
                ),
            ),
            "GetWindowTextLengthW" => call!(1, mead_winapi::user32::GetWindowTextLengthW, 0),
            "SetRectEmpty" => {
                (
                    1,
                    unsafe { mead_winapi::user32::SetRect(a[0] as *mut i32, 0, 0, 0, 0) } as u32,
                )
            }
            "OffsetRect" | "InflateRect" if a[0] != 0 => {
                let rect = a[0] as *mut [i32; 4];
                let [left, top, right, bottom] = unsafe { rect.read_unaligned() };
                let (x, y) = (a[1] as i32, a[2] as i32);
                let updated = if import.name == "OffsetRect" {
                    [
                        left.wrapping_add(x),
                        top.wrapping_add(y),
                        right.wrapping_add(x),
                        bottom.wrapping_add(y),
                    ]
                } else {
                    [
                        left.wrapping_sub(x),
                        top.wrapping_sub(y),
                        right.wrapping_add(x),
                        bottom.wrapping_add(y),
                    ]
                };
                unsafe { rect.write_unaligned(updated) };
                (3, 1)
            }
            "DestroyCursor" => {
                // Stock cursors in the software renderer are shared by the process.
                mead_rt::set_guest_last_error(1402);
                (1, 0)
            }
            "GetIconInfo" => call!(2, mead_winapi::user32::GetIconInfo32, 0, 1),
            "LoadIconW" => call!(2, mead_winapi::user32::LoadIconW, 0, 1),
            "DestroyIcon" => call!(1, mead_winapi::user32::DestroyIcon, 0),
            "LoadBitmapW" => call!(2, mead_winapi::user32::LoadBitmapW, 0, 1),
            "MonitorFromWindow" => call!(2, mead_winapi::user32::MonitorFromWindow, 0, 1),
            "GetMonitorInfoW" => call!(2, mead_winapi::user32::GetMonitorInfoW, 0, 1),
            "RedrawWindow" => call!(4, mead_winapi::user32::RedrawWindow, 0, 1, 2, 3),
            "GetDlgCtrlID" => call!(1, mead_winapi::user32::GetDlgCtrlID, 0),
            "DrawFocusRect" => call!(2, mead_winapi::user32::DrawFocusRect, 0, 1),
            "MapVirtualKeyW" => call!(2, mead_winapi::user32::MapVirtualKeyW, 0, 1),
            "UnregisterClassW" => call!(2, mead_winapi::user32::UnregisterClassW, 0, 1),
            "SetScrollPos" => call!(4, mead_winapi::user32::SetScrollPos, 0, 1, 2, 3),
            "GetKeyboardState" => call!(1, mead_winapi::user32::GetKeyboardState, 0),
            "GetWindowPlacement" => call!(2, mead_winapi::user32::GetWindowPlacement, 0, 1),
            "SetWindowPlacement" => call!(2, mead_winapi::user32::SetWindowPlacement, 0, 1),
            "InsertMenuW" => call!(5, mead_winapi::user32::InsertMenuW, 0, 1, 2, 3, 4),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("msimg32.dll") && import.name == "AlphaBlend" {
        return Some(call!(
            11,
            mead_winapi::user32::GdiAlphaBlend,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10
        ));
    }
    if dll.eq_ignore_ascii_case("gdi32.dll") {
        return Some(match import.name.as_str() {
            "GetDeviceCaps" => call!(2, mead_winapi::user32::GetDeviceCaps, 0, 1),
            "DeleteObject" => call!(1, mead_winapi::user32::DeleteObject, 0),
            "SelectObject" => call!(2, mead_winapi::user32::SelectObject, 0, 1),
            "SetBkMode" => call!(2, mead_winapi::user32::SetBkMode, 0, 1),
            "SetTextColor" => call!(2, mead_winapi::user32::SetTextColor, 0, 1),
            "SetBkColor" => call!(2, mead_winapi::user32::SetBkColor, 0, 1),
            "CreateFontIndirectW" => call!(1, mead_winapi::user32::CreateFontIndirectW, 0),
            "GetObjectW" => call!(3, mead_winapi::user32::GetObjectW32, 0, 1, 2),
            "CreateDIBSection" => {
                call!(6, mead_winapi::user32::CreateDIBSection32, 0, 1, 2, 3, 4, 5)
            }
            "GetDIBColorTable" => call!(4, mead_winapi::user32::GetDIBColorTable, 0, 1, 2, 3),
            "SetDIBColorTable" => call!(4, mead_winapi::user32::SetDIBColorTable, 0, 1, 2, 3),
            "CreateBitmap" => call!(5, mead_winapi::user32::CreateBitmap, 0, 1, 2, 3, 4),
            "CreateBrushIndirect" if a[0] != 0 => {
                let [style, color, _hatch] = unsafe { (a[0] as *const [u32; 3]).read_unaligned() };
                let brush = match style {
                    0 => mead_winapi::user32::CreateSolidBrush(color),
                    1 => mead_winapi::user32::GetStockObject(5),
                    _ => 0,
                };
                (1, brush as u32)
            }
            "CreatePenIndirect" if a[0] != 0 => {
                let [style, width, _, color] =
                    unsafe { (a[0] as *const [u32; 4]).read_unaligned() };
                (
                    1,
                    mead_winapi::user32::CreatePen(style as i32, width as i32, color) as u32,
                )
            }
            "GdiFlush" => (0, 1), // GDI operations in Mead run synchronously.
            "UnrealizeObject" => call!(1, mead_winapi::user32::UnrealizeObject, 0),
            "SetROP2" => call!(2, mead_winapi::user32::SetROP2, 0, 1),
            "GetWindowOrgEx" | "GetViewportOrgEx" | "GetBrushOrgEx" => {
                let kind = match import.name.as_str() {
                    "GetWindowOrgEx" => 0,
                    "GetViewportOrgEx" => 1,
                    _ => 2,
                };
                (2, unsafe {
                    mead_winapi::user32::dc_origin(a[0] as usize, kind, None, a[1] as *mut [i32; 2])
                } as u32)
            }
            "SetWindowOrgEx" | "SetViewportOrgEx" | "SetBrushOrgEx" => {
                let kind = match import.name.as_str() {
                    "SetWindowOrgEx" => 0,
                    "SetViewportOrgEx" => 1,
                    _ => 2,
                };
                (4, unsafe {
                    mead_winapi::user32::dc_origin(
                        a[0] as usize,
                        kind,
                        Some([a[1] as i32, a[2] as i32]),
                        a[3] as *mut [i32; 2],
                    )
                } as u32)
            }
            "GetCurrentPositionEx" => call!(2, mead_winapi::user32::GetCurrentPositionEx, 0, 1),
            "SaveDC" => call!(1, mead_winapi::user32::SaveDC, 0),
            "RestoreDC" => call!(2, mead_winapi::user32::RestoreDC, 0, 1),
            "ExcludeClipRect" => call!(5, mead_winapi::user32::ExcludeClipRect, 0, 1, 2, 3, 4),
            "RectVisible" => call!(2, mead_winapi::user32::RectVisible, 0, 1),
            "GetClipBox" => call!(2, mead_winapi::user32::GetClipBox, 0, 1),
            "IntersectClipRect" => call!(5, mead_winapi::user32::IntersectClipRect, 0, 1, 2, 3, 4),
            "GetStretchBltMode" => call!(1, mead_winapi::user32::GetStretchBltMode, 0),
            "SetStretchBltMode" => call!(2, mead_winapi::user32::SetStretchBltMode, 0, 1),
            "PatBlt" => call!(6, mead_winapi::user32::PatBlt, 0, 1, 2, 3, 4, 5),
            "StretchBlt" => call!(
                11,
                mead_winapi::user32::StretchBlt,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10
            ),
            "CreatePalette" => call!(1, mead_winapi::user32::CreatePalette, 0),
            "SelectPalette" => call!(3, mead_winapi::user32::SelectPalette, 0, 1, 2),
            "RealizePalette" => call!(1, mead_winapi::user32::RealizePalette, 0),
            "GetPaletteEntries" => call!(4, mead_winapi::user32::GetPaletteEntries, 0, 1, 2, 3),
            "GetStockObject" => call!(1, mead_winapi::user32::GetStockObject, 0),
            "CreateSolidBrush" => call!(1, mead_winapi::user32::CreateSolidBrush, 0),
            "CreateCompatibleBitmap" => {
                call!(3, mead_winapi::user32::CreateCompatibleBitmap, 0, 1, 2)
            }
            "CreateCompatibleDC" => call!(1, mead_winapi::user32::CreateCompatibleDC, 0),
            "DeleteDC" => call!(1, mead_winapi::user32::DeleteDC, 0),
            "GetTextMetricsW" => call!(2, mead_winapi::user32::GetTextMetricsW, 0, 1),
            "GetTextExtentPointW" | "GetTextExtentPoint32W" => {
                call!(4, mead_winapi::user32::GetTextExtentPoint32W, 0, 1, 2, 3)
            }
            "Rectangle" => call!(5, mead_winapi::user32::Rectangle, 0, 1, 2, 3, 4),
            "CreateRectRgn" => call!(4, mead_winapi::user32::CreateRectRgn, 0, 1, 2, 3),
            "MoveToEx" => call!(4, mead_winapi::user32::MoveToEx, 0, 1, 2, 3),
            "LineTo" => call!(3, mead_winapi::user32::LineTo, 0, 1, 2),
            "BitBlt" => call!(9, mead_winapi::user32::BitBlt, 0, 1, 2, 3, 4, 5, 6, 7, 8),
            "GetDIBits" => call!(7, mead_winapi::user32::GetDIBits, 0, 1, 2, 3, 4, 5, 6),
            "ExtTextOutW" => call!(8, mead_winapi::user32::ExtTextOutW, 0, 1, 2, 3, 4, 5, 6, 7),
            _ => return None,
        });
    }
    if (dll.eq_ignore_ascii_case("comctl32.dll") && import.name == "_TrackMouseEvent")
        || (dll.eq_ignore_ascii_case("user32.dll") && import.name == "TrackMouseEvent")
    {
        if a[0] == 0 {
            return Some((1, 0));
        }
        let [size, flags, window, hover] = unsafe { (a[0] as *const [u32; 4]).read_unaligned() };
        if size != 16 {
            return Some((1, 0));
        }
        let mut wide = [
            24 | (u64::from(flags) << 32),
            u64::from(window),
            u64::from(hover),
        ];
        let result = unsafe { mead_winapi::user32::TrackMouseEvent(wide.as_mut_ptr().cast()) };
        if result != 0 && flags & 0x4000_0000 != 0 {
            unsafe {
                (a[0] as *mut [u32; 4]).write_unaligned([
                    16,
                    (wide[0] >> 32) as u32,
                    wide[1] as u32,
                    wide[2] as u32,
                ])
            };
        }
        return Some((1, result as u32));
    }
    if dll.eq_ignore_ascii_case("comctl32.dll") {
        use mead_winapi::user32::linux_imagelist as list;
        return Some(match import.name.as_str() {
            "InitCommonControlsEx" => call!(1, mead_winapi::user32::InitCommonControlsEx, 0),
            "InitCommonControls" => {
                mead_winapi::user32::InitCommonControls();
                (0, 0)
            }
            "InitializeFlatSB" => (1, 0),
            "UninitializeFlatSB" => (1, 0x8000_4001),
            "FlatSB_SetScrollInfo" => call!(4, mead_winapi::user32::SetScrollInfo, 0, 1, 2, 3),
            "FlatSB_GetScrollInfo" => call!(3, mead_winapi::user32::GetScrollInfo, 0, 1, 2),
            "FlatSB_SetScrollPos" => call!(4, mead_winapi::user32::SetScrollPos, 0, 1, 2, 3),
            "FlatSB_GetScrollPos" => {
                let mut info = [28u32, 4, 0, 0, 0, 0, 0];
                unsafe {
                    mead_winapi::user32::GetScrollInfo(
                        a[0] as usize,
                        a[1] as i32,
                        info.as_mut_ptr().cast(),
                    )
                };
                (2, info[5])
            }
            "FlatSB_SetScrollProp" => (4, 0),
            "FlatSB_GetScrollProp" => (3, 0),
            "ImageList_SetBkColor" => call!(2, list::ImageList_SetBkColor, 0, 1),
            "ImageList_Create" => call!(5, list::ImageList_Create, 0, 1, 2, 3, 4),
            "ImageList_AddMasked" => call!(3, list::ImageList_AddMasked, 0, 1, 2),
            "ImageList_Destroy" => call!(1, list::ImageList_Destroy, 0),
            "ImageList_GetIconSize" => call!(
                3,
                mead_winapi::user32::linux_imagelist::ImageList_GetIconSize,
                0,
                1,
                2
            ),
            "ImageList_SetIconSize" => call!(
                3,
                mead_winapi::user32::linux_imagelist::ImageList_SetIconSize,
                0,
                1,
                2
            ),
            "ImageList_Draw" => call!(
                6,
                mead_winapi::user32::linux_imagelist::ImageList_Draw,
                0,
                1,
                2,
                3,
                4,
                5
            ),
            "ImageList_Remove" => call!(
                2,
                mead_winapi::user32::linux_imagelist::ImageList_Remove,
                0,
                1
            ),
            _ => return None,
        });
    }
    None
}

// A nonzero unique value formats a name. With zero, reserve the name
// atomically through the same guest path and file APIs used by the installer.
unsafe fn temp_file_name(path: *const u16, prefix: *const u16, unique: u32, out: *mut u16) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let Some(directory) = (unsafe { mead_rt::wide_to_string(path) }) else {
        return 0;
    };
    if out.is_null() || directory.is_empty() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let prefix: String = unsafe { mead_rt::wide_to_string(prefix) }
        .unwrap_or_default()
        .chars()
        .take(3)
        .collect();
    if prefix.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let directory = directory.trim_end_matches(['\\', '/']);
    for _ in 0..65535 {
        let id = if unique == 0 {
            (NEXT.fetch_add(1, Ordering::Relaxed).wrapping_sub(1)) % 65535 + 1
        } else {
            unique & 0xffff
        };
        let name: Vec<u16> = format!(r"{directory}\{prefix}{id:X}.tmp")
            .encode_utf16()
            .chain([0])
            .collect();
        if name.len() > 260 {
            mead_rt::set_guest_last_error(206);
            return 0;
        }
        if unique == 0 {
            let handle =
                unsafe { f::CreateFileW(name.as_ptr(), 0x40000000, 0, ptr::null(), 1, 0x80, 0) };
            if handle == usize::MAX {
                if k::GetLastError() == 80 || k::GetLastError() == 183 {
                    continue;
                }
                return 0;
            }
            f::CloseHandle(handle);
        }
        unsafe { ptr::copy_nonoverlapping(name.as_ptr(), out, name.len()) };
        return id;
    }
    mead_rt::set_guest_last_error(80);
    0
}

unsafe fn send_tree_message(window: u32, message: u32, wp: u32, lp: u32) -> u32 {
    let insert = matches!(message, 0x1100 | 0x1132);
    let raw = lp as *mut u32;
    let item = unsafe { raw.add(if insert { 2 } else { 0 }) };
    let fields = unsafe { item.cast::<[u32; 10]>().read_unaligned() };
    let mut native = [0u64; 9];
    if insert {
        native[0] = unsafe { raw.read_unaligned() } as i32 as i64 as u64;
        native[1] = unsafe { raw.add(1).read_unaligned() } as i32 as i64 as u64;
    }
    let start = usize::from(insert) * 2;
    native[start..start + 7].copy_from_slice(&[
        fields[0].into(),
        fields[1].into(),
        u64::from(fields[2]) | u64::from(fields[3]) << 32,
        fields[4].into(),
        u64::from(fields[5]) | u64::from(fields[6]) << 32,
        u64::from(fields[7]) | u64::from(fields[8]) << 32,
        fields[9] as i32 as i64 as u64,
    ]);
    let result = mead_winapi::user32::SendMessageW(
        window as usize,
        message,
        wp as usize,
        native.as_mut_ptr() as isize,
    ) as u32;
    if !insert && result != 0 {
        unsafe {
            item.add(2).write_unaligned(native[2] as u32);
            item.add(9).write_unaligned(native[6] as u32);
        }
    }
    result
}

// Host item notifications carry 64-bit handles and lParam, even though
// each handle we expose to this guest fits in a 32-bit word.
unsafe fn notify32(source: usize, target: *mut u32) -> u32 {
    let header = unsafe { (source as *const [u64; 3]).read_unaligned() };
    let code = header[2] as u32;
    let mut words = [0; 26];
    words[..3].copy_from_slice(&[header[0] as u32, header[1] as u32, code]);
    if matches!(code as i32, -451 | -402) {
        words[3] = (header[2] >> 32) as u32;
        for (index, start) in [(0, 4), (1, 14)] {
            let item = unsafe { ((source + 24 + index * 56) as *const [u64; 7]).read_unaligned() };
            words[start..start + 10].copy_from_slice(&[
                item[0] as u32,
                item[1] as u32,
                item[2] as u32,
                (item[2] >> 32) as u32,
                item[3] as u32,
                item[4] as u32,
                (item[4] >> 32) as u32,
                item[5] as u32,
                (item[5] >> 32) as u32,
                item[6] as u32,
            ]);
        }
        words[24] = unsafe { ((source + 136) as *const u32).read_unaligned() };
        words[25] = unsafe { ((source + 140) as *const u32).read_unaligned() };
    }
    unsafe { target.cast::<[u32; 26]>().write(words) };
    target as u32
}

unsafe fn send_list_message(window: u32, message: u32, wp: u32, lp: u32) -> u32 {
    let raw = lp as *mut u32;
    let mut native = [0u64; 8];
    let column = matches!(message, 0x105f | 0x1060 | 0x1061);
    if column {
        let fields = unsafe { raw.cast::<[u32; 8]>().read_unaligned() };
        native[..5].copy_from_slice(&[
            u64::from(fields[0]) | u64::from(fields[1]) << 32,
            fields[2].into(),
            fields[3].into(),
            u64::from(fields[4]) | u64::from(fields[5]) << 32,
            u64::from(fields[6]) | u64::from(fields[7]) << 32,
        ]);
    } else {
        let fields = unsafe { raw.cast::<[u32; 9]>().read_unaligned() };
        native[..6].copy_from_slice(&[
            u64::from(fields[0]) | u64::from(fields[1]) << 32,
            u64::from(fields[2]) | u64::from(fields[3]) << 32,
            fields[4].into(),
            fields[5] as i32 as i64 as u64,
            u64::from(fields[6]) | u64::from(fields[7]) << 32,
            fields[8] as i32 as i64 as u64,
        ]);
    }
    let result = mead_winapi::user32::SendMessageW(
        window as usize,
        message,
        wp as usize,
        native.as_mut_ptr() as isize,
    ) as u32;
    if result != 0 && message == 0x104b {
        unsafe {
            raw.add(3).write_unaligned((native[1] >> 32) as u32);
            raw.add(8).write_unaligned(native[5] as u32);
        }
    }
    if result != 0 && message == 0x105f {
        unsafe {
            raw.add(1).write_unaligned((native[0] >> 32) as u32);
            raw.add(2).write_unaligned(native[1] as u32);
            raw.add(5).write_unaligned((native[3] >> 32) as u32);
        }
    }
    result
}
