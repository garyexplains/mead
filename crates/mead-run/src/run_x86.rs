//! Linux PE32 execution with explicit Windows x86 ABI adapters.
mod profile;
use mead_host::linux::{
    x86::{Gates, Registers},
    ExecutableMapping,
};
use mead_loader::MappedImage;
use mead_pe::{Image, Symbol};
use mead_winapi::{kernel32 as k, storage as f};
use std::{
    collections::HashMap,
    ffi::CStr,
    io, ptr,
    sync::{Arc, Mutex},
};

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
];
const MODULE_TOKEN: u32 = 0x2000;
const DYNAMIC: &[(&str, &str)] = &[
    ("shell32.dll", "SHGetFolderPathW"),
    ("shfolder.dll", "SHGetFolderPathW"),
    ("kernel32.dll", "IsWow64Process"),
    ("kernel32.dll", "GetUserDefaultUILanguage"),
    ("user32.dll", "DefWindowProcW"),
];

fn module_token(name: &str) -> u32 {
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or_default();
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
    if image.tls().is_some() || !image.delay_imports().is_empty() {
        return Err(io::Error::other(
            "x86 static TLS and delay imports are unsupported",
        ));
    }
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
    let imports = image.imports();
    let mut table = Vec::new();
    let gates = Gates::new(image.imported_symbol_count() + DYNAMIC.len())?;
    unsafe {
        ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), memory.as_mut_ptr(), mapped.size())
    };
    for library in imports {
        for (position, symbol) in library.imports.iter().enumerate() {
            let name = match symbol {
                Symbol::Name { name, .. } => name.as_str(),
                Symbol::Ordinal(17) if library.dll_name.eq_ignore_ascii_case("comctl32.dll") => {
                    "InitCommonControls"
                }
                Symbol::Ordinal(_) => "#ordinal",
            };
            let offset = library.iat_rva as usize + position * 4;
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
                dll: library.dll_name.clone(),
                name: name.into(),
            });
        }
    }
    let dynamic_offset = table.len();
    table.extend(DYNAMIC.iter().map(|&(dll, name)| Import {
        dll: dll.into(),
        name: name.into(),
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
    let command_line = low_command_line()?;
    let mut registers = Registers::default();
    registers.ip = base + entry;
    registers.sp = end - 128;
    unsafe { (registers.sp as *mut u32).write(gates.exit()) };
    mead_rt::log(format_args!(
        "entering PE32 guest at 0x{:08X} with x86 ABI",
        registers.ip
    ));

    let command_line_address = command_line.base() as u32;
    let runtime = Arc::new(Runtime {
        _image: Mutex::new(memory),
        _command_line: Mutex::new(command_line),
        gates,
        table,
        base,
        command_line: command_line_address,
        dynamic_offset,
        allocations: Default::default(),
        folders: Default::default(),
        error: Default::default(),
        trace: std::env::var_os("MEAD_TRACE_X86").is_some(),
    });
    unsafe {
        mead_winapi::user32::with_x86_window_callback(
            (&runtime as *const Arc<Runtime>) as usize,
            window_callback,
            || runtime.drive(&mut registers, start, end),
        )
    }
}

struct Runtime {
    _image: Mutex<ExecutableMapping>,
    _command_line: Mutex<ExecutableMapping>,
    gates: Gates,
    table: Vec<Import>,
    base: u32,
    command_line: u32,
    dynamic_offset: usize,
    allocations: Mutex<HashMap<u32, ExecutableMapping>>,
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
        if arguments[1] == 0x4e && arguments[3] > u32::MAX as usize {
            parameter = unsafe { notify32(arguments[3], stack.as_mut_ptr().cast()) };
        }
        let words = [
            runtime.gates.exit(),
            arguments[0] as u32,
            arguments[1] as u32,
            arguments[2] as u32,
            parameter,
        ];
        unsafe { (registers.sp as *mut [u32; 5]).write(words) };
        runtime.drive(&mut registers, start, end)
    })();
    match result {
        Ok(value) => value as i32 as isize as usize,
        Err(error) => {
            runtime.report_error(error);
            0
        }
    }
}

struct Worker {
    runtime: Arc<Runtime>,
    address: u32,
    parameter: u32,
    stack_size: usize,
}

unsafe extern "win64" fn worker_start(argument: usize) -> u32 {
    let Worker {
        runtime,
        address,
        parameter,
        stack_size,
    } = *unsafe { Box::from_raw(argument as *mut Worker) };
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
                || runtime.drive(&mut registers, start, end),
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

impl Runtime {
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
        }
    }

    unsafe fn create_thread(self: &Arc<Self>, arguments: &[u32]) -> u32 {
        if arguments[0] != 0 || arguments[2] == 0 || arguments[4] != 0 {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let data = Box::into_raw(Box::new(Worker {
            runtime: Arc::clone(self),
            address: arguments[2],
            parameter: arguments[3],
            stack_size: (arguments[1] as usize).max(STACK_SIZE),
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
        if procedure == 0 || format & 0xf != 1 {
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
        let mut text: Vec<u16> = if format & 0x10 != 0 {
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
        while let Some(id) = unsafe { self.gates.resume(registers) } {
            let import = self
                .table
                .get(id)
                .ok_or_else(|| io::Error::other("invalid import gate"))?;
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
            if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "ExitProcess" {
                return Ok(words[1]);
            }
            let (count, value) = if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetProcAddress"
            {
                let target = if words[2] > 0xffff {
                    let name =
                        unsafe { CStr::from_ptr(words[2] as *const std::ffi::c_char) }.to_bytes();
                    let module = words[1]
                        .checked_sub(MODULE_TOKEN)
                        .and_then(|index| MODULES.get(index as usize));
                    let index = DYNAMIC
                        .iter()
                        .position(|(dll, symbol)| module == Some(dll) && symbol.as_bytes() == name);
                    index.map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else {
                    0
                };
                if target == 0 {
                    mead_rt::set_guest_last_error(127);
                }
                (2, target)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "CreateThread"
            {
                (6, unsafe { self.create_thread(&words[1..]) })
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

fn low_command_line() -> io::Result<ExecutableMapping> {
    let line = unsafe {
        let source = k::GetCommandLineW();
        let mut n = 0;
        while source.add(n).read() != 0 {
            n += 1;
        }
        std::slice::from_raw_parts(source, n + 1)
    };
    let mut mapping = ExecutableMapping::allocate_x86(std::mem::size_of_val(line), 0)?;
    unsafe { ptr::copy_nonoverlapping(line.as_ptr(), mapping.as_mut_ptr().cast(), line.len()) };
    Ok(mapping)
}

unsafe fn dispatch(
    import: &Import,
    a: &[u32],
    image: u32,
    command_line: u32,
    allocations: &Mutex<HashMap<u32, ExecutableMapping>>,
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
            "SetErrorMode" => call!(1, k::SetErrorMode, 0),
            "GetVersionExW" => call!(1, k::GetVersionExW, 0),
            "GetTickCount" => call!(0, k::GetTickCount),
            "GetLastError" => call!(0, k::GetLastError),
            "GetCurrentProcess" => (0, u32::MAX),
            "GetCommandLineW" => (0, command_line),
            "GetModuleHandleW" | "GetModuleHandleA" if a[0] == 0 => (1, image),
            "GetModuleFileNameW" if matches!(a[0], 0) || a[0] == image => (3, unsafe {
                k::GetModuleFileNameW(0, a[1] as *mut u16, a[2])
            }),
            "GetModuleHandleW" | "LoadLibraryExW" | "LoadLibraryW" => {
                let name =
                    unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
                let count = if import.name == "LoadLibraryExW" {
                    3
                } else {
                    1
                };
                (count, module_token(&name))
            }
            "GetModuleHandleA" => {
                let name = unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) };
                (1, module_token(&name.to_string_lossy()))
            }
            "FreeLibrary"
                if a[0]
                    .checked_sub(MODULE_TOKEN)
                    .is_some_and(|i| (i as usize) < MODULES.len()) =>
            {
                (1, 1)
            }
            "GetUserDefaultUILanguage" => call!(0, k::GetUserDefaultUILanguage),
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
            "CloseHandle" => call!(1, f::CloseHandle, 0),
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
            "CreateFileW" if a[3] == 0 => call!(7, f::CreateFileW, 0, 1, 2, 3, 4, 5, 6),
            "ReadFile" if a[4] == 0 => call!(5, f::ReadFile, 0, 1, 2, 3, 4),
            "WriteFile" if a[4] == 0 => call!(5, f::WriteFile, 0, 1, 2, 3, 4),
            "GlobalAlloc" => {
                let handle = ExecutableMapping::allocate_x86(a[1] as usize, 0)
                    .ok()
                    .map_or(0, |memory| {
                        let handle = memory.base() as u32;
                        allocations.lock().unwrap().insert(handle, memory);
                        handle
                    });
                (2, handle)
            }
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
    if dll.eq_ignore_ascii_case("advapi32.dll") {
        use mead_winapi::advapi32 as reg;
        return Some(match import.name.as_str() {
            "RegOpenKeyExW" if a[4] != 0 => {
                let mut key = 0;
                let result = unsafe {
                    reg::RegOpenKeyExW(a[0] as usize, a[1] as *const u16, a[2], a[3], &mut key)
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
            "RegQueryValueExW" => call!(6, reg::RegQueryValueExW, 0, 1, 2, 3, 4, 5),
            "RegSetValueExW" => call!(6, reg::RegSetValueExW, 0, 1, 2, 3, 4, 5),
            "RegDeleteValueW" => call!(2, reg::RegDeleteValueW, 0, 1),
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
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetFileInfoW" && a[4] == 0 {
        let exists = unsafe { f::GetFileAttributesW(a[0] as *const u16) } != u32::MAX;
        return Some((5, u32::from(exists)));
    }
    if dll.eq_ignore_ascii_case("ole32.dll") {
        return Some(match import.name.as_str() {
            "CoCreateInstance" if a[4] != 0 => {
                // x86 COM classes require x86 vtables and cannot publish
                // pointers to Mead's Win64 COM objects.
                unsafe { (a[4] as *mut u32).write_unaligned(0) };
                (5, 0x8004_0154) // REGDB_E_CLASSNOTREG
            }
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
            _ => return None,
        });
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
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("comctl32.dll") {
        use mead_winapi::user32::linux_imagelist as list;
        return Some(match import.name.as_str() {
            "InitCommonControls" => {
                mead_winapi::user32::InitCommonControls();
                (0, 0)
            }
            "ImageList_Create" => call!(5, list::ImageList_Create, 0, 1, 2, 3, 4),
            "ImageList_AddMasked" => call!(3, list::ImageList_AddMasked, 0, 1, 2),
            "ImageList_Destroy" => call!(1, list::ImageList_Destroy, 0),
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
