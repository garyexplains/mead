//! PE32 CRT adapters. Guest data cells, pointer arrays and callbacks use
//! 32-bit addresses even though this code runs in the Linux x64 host.
use super::*;

const EINVAL: u32 = 22;
const ENOMEM: u32 = 12;
const ARGC: u32 = 0;
const ARGV: u32 = 4;
const WARGV: u32 = 8;
const ENVIRON: u32 = 12;
const WENVIRON: u32 = 16;
const FMODE: u32 = 20;
const COMMODE: u32 = 24;

#[derive(Default)]
pub(super) struct State {
    globals: u32,
    invalid_parameter_handler: u32,
    expand_arguments: bool,
    initial_env: [u32; 2],
    app_type: u32,
    new_mode: u32,
    new_handler: u32,
    math_handler: u32,
    tls_exit: u32,
    terminate_handler: u32,
    callbacks: Vec<u32>,
    threads: HashMap<u32, ThreadState>,
}

struct ThreadState {
    errno: u32,
    invalid_parameter_handler: u32,
    exception_slots: u32,
    locale: u32,
    control: Option<u32>,
}

impl Default for ThreadState {
    fn default() -> Self {
        // Windows masks floating-point exceptions and uses round-to-nearest.
        Self {
            errno: 0,
            invalid_parameter_handler: 0,
            exception_slots: 0,
            locale: 2,
            control: None,
        }
    }
}

pub(super) fn is_crt(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(name.as_str(), "ucrtbase.dll" | "msvcrt.dll") || name.starts_with("api-ms-win-crt-")
}

pub(super) fn handles_export(dll: &str, name: &[u8]) -> bool {
    is_crt(dll)
        || (dll.eq_ignore_ascii_case("vcruntime140.dll")
            && matches!(name, b"memcmp" | b"memcpy" | b"memmove" | b"memset"
                | b"__current_exception" | b"__current_exception_context"
                | b"__std_exception_copy" | b"__std_exception_destroy" | b"__std_terminate" | b"_purecall"))
}

pub(super) const EXPORTS: &[&str] = &[
    "_invalid_parameter",
    "_get_invalid_parameter_handler",
    "_set_invalid_parameter_handler",
    "_get_thread_local_invalid_parameter_handler",
    "_set_thread_local_invalid_parameter_handler",
    "_invalid_parameter_noinfo",
    "_invalid_parameter_noinfo_noreturn",
    "_invoke_watson",
    "_getch",
    "_lock",
    "_unlock",
    "_lock_locales",
    "_unlock_locales",
    "___lc_codepage_func",
    "__current_exception",
    "__current_exception_context",
    "__std_exception_copy",
    "__std_exception_destroy",
    "_o___std_exception_copy",
    "_o___std_exception_destroy",
    "_initterm_e",
    "_initterm",
    "_set_app_type",
    "_query_app_type",
    "_configure_narrow_argv",
    "_configure_wide_argv",
    "_initialize_narrow_environment",
    "_initialize_wide_environment",
    "_get_initial_narrow_environment",
    "_get_initial_wide_environment",
    "__p___argc",
    "__p___argv",
    "__p___wargv",
    "__p__environ",
    "__p__wenviron",
    "__getmainargs",
    "__wgetmainargs",
    "_get_narrow_winmain_command_line",
    "_get_wide_winmain_command_line",
    "_initialize_onexit_table",
    "_register_onexit_function",
    "_execute_onexit_table",
    "_crt_atexit",
    "atexit",
    "_register_thread_local_exe_atexit_callback",
    "_cexit",
    "_c_exit",
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "terminate",
    "set_terminate",
    "_seh_filter_exe",
    "_seh_filter_dll",
    "__std_terminate",
    "_purecall",
    "_malloc_base",
    "_calloc_base",
    "_free_base",
    "strcpy_s",
    "atol",
    "__stdio_common_vsprintf_s",
    "__stdio_common_vsnprintf_s",
    "__stdio_common_vswprintf",
    "_controlfp_s",
    "_controlfp",
    "__setusermatherr",
    "_set_fmode",
    "_get_fmode",
    "__p__fmode",
    "__p__commode",
    "_set_new_mode",
    "_query_new_mode",
    "_set_new_handler",
    "_query_new_handler",
    "_callnewh",
    "_configthreadlocale",
    "_get_osfhandle",
    "_open",
    "_wopen",
    "_open_osfhandle",
    "_setmode",
    "_dup",
    "_dup2",
    "_read",
    "_write",
    "_close",
    "_tell",
    "_eof",
    "_commit",
    "_lseek",
    "_telli64",
    "_lseeki64",
    "_filelength",
    "_chsize",
    "_chsize_s",
    "_filelengthi64",
    "_pipe",
    "_errno",
    "_get_errno",
    "_set_errno",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "_msize",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "strlen",
    "wcslen",
    "strcmp",
    "strncmp",
    "_stricmp",
    "wcscmp",
    "_wcsicmp",
];

pub(super) struct GuestFpu {
    x87: u16,
    sse: u32,
}

impl Drop for GuestFpu {
    fn drop(&mut self) {
        unsafe {
            std::arch::asm!("fldcw [{x87}]", "ldmxcsr [{sse}]",
                x87 = in(reg) &self.x87, sse = in(reg) &self.sse, options(nostack, preserves_flags));
        }
    }
}

pub(super) fn apply_fpu(runtime: &Runtime) -> Option<GuestFpu> {
    let value = runtime
        .crt
        .lock()
        .unwrap()
        .threads
        .get(&k::GetCurrentThreadId())?
        .control?;
    let mut host = GuestFpu { x87: 0, sse: 0 };
    unsafe {
        std::arch::asm!("fnstcw [{x87}]", "stmxcsr [{sse}]",
            x87 = in(reg) &mut host.x87, sse = in(reg) &mut host.sse, options(nostack, preserves_flags));
    }
    let exceptions = ((value >> 4) & 1)
        | ((value >> 17) & 2)
        | (value & 8) >> 1
        | (value & 4) << 1
        | (value & 2) << 3
        | (value & 1) << 5;
    let rounding = (value >> 8) & 3;
    let precision = match (value >> 16) & 3 {
        1 => 2,
        2 => 0,
        _ => 3,
    };
    let x87 = (host.x87 & !0x1f3f)
        | (exceptions | (rounding << 10) | (precision << 8) | ((value >> 6) & 0x1000)) as u16;
    let denormal = match (value >> 24) & 3 {
        1 => 0x8040,
        2 => 0x40,
        3 => 0x8000,
        _ => 0,
    };
    let sse = (host.sse & 0x3f) | denormal | (rounding << 13) | (exceptions << 7);
    unsafe {
        std::arch::asm!("fldcw [{x87}]", "ldmxcsr [{sse}]",
            x87 = in(reg) &x87, sse = in(reg) &sse, options(nostack, preserves_flags));
    }
    Some(host)
}

fn get(address: u32) -> u32 {
    unsafe { (address as *const u32).read_unaligned() }
}

fn set(address: u32, value: u32) {
    unsafe { (address as *mut u32).write_unaligned(value) }
}

fn vector(runtime: &Runtime, strings: impl Iterator<Item = String>, wide: bool) -> io::Result<u32> {
    let encoded: Vec<Vec<u8>> = strings
        .map(|string| {
            if wide {
                string
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect()
            } else {
                string.into_bytes().into_iter().chain([0]).collect()
            }
        })
        .collect();
    let header = (encoded.len() + 1) * 4;
    let size = header + encoded.iter().map(Vec::len).sum::<usize>();
    let address = low_allocate(&runtime.allocations, size);
    if address == 0 {
        return Err(io::Error::from_raw_os_error(12));
    }
    let mut item = address + header as u32;
    for (index, bytes) in encoded.iter().enumerate() {
        set(address + index as u32 * 4, item);
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), item as *mut u8, bytes.len()) };
        item += bytes.len() as u32;
    }
    set(address + encoded.len() as u32 * 4, 0);
    Ok(address)
}

impl State {
    fn globals(&mut self, runtime: &Runtime) -> io::Result<u32> {
        if self.globals == 0 {
            let address = low_allocate(&runtime.allocations, 28);
            if address == 0 {
                return Err(io::Error::from_raw_os_error(12));
            }
            set(address + ARGC, mead_rt::guest_args().len() as u32);
            set(address + FMODE, 0x4000);
            self.globals = address;
        }
        Ok(self.globals)
    }

    fn argv(&mut self, runtime: &Runtime, wide: bool) -> io::Result<u32> {
        let cell = self.globals(runtime)? + if wide { WARGV } else { ARGV };
        if get(cell) == 0 {
            set(
                cell,
                vector(runtime, mead_winapi::ucrt::configured_arguments(self.expand_arguments).into_iter(), wide)?,
            );
        }
        Ok(cell)
    }

    fn configure_argv(&mut self, runtime: &Runtime, expand: bool) -> io::Result<()> {
        if self.expand_arguments != expand {
            let globals = self.globals(runtime)?;
            let args = mead_winapi::ucrt::configured_arguments(expand);
            let narrow = vector(runtime, args.iter().cloned(), false)?;
            let wide = vector(runtime, args.iter().cloned(), true)?;
            set(globals + ARGV, narrow);
            set(globals + WARGV, wide);
            set(globals + ARGC, args.len() as u32);
            self.expand_arguments = expand;
        }
        Ok(())
    }

    fn environment(&mut self, runtime: &Runtime, wide: bool) -> io::Result<u32> {
        let cell = self.globals(runtime)? + if wide { WENVIRON } else { ENVIRON };
        if self.initial_env[usize::from(wide)] == 0 {
            let block = f::guest_environment_block();
            let items = block
                .split(|&unit| unit == 0)
                .take_while(|entry| !entry.is_empty())
                .map(String::from_utf16_lossy);
            let address = vector(runtime, items, wide)?;
            self.initial_env[usize::from(wide)] = address;
            set(cell, address);
        }
        Ok(cell)
    }

    fn thread(&mut self) -> &mut ThreadState {
        self.threads.entry(k::GetCurrentThreadId()).or_default()
    }

    fn exception_slot(&mut self, runtime: &Runtime, context: bool) -> u32 {
        let thread = self.thread();
        if thread.exception_slots == 0 {
            thread.exception_slots = low_allocate(&runtime.allocations, 8);
        }
        if thread.exception_slots == 0 {
            0
        } else {
            thread.exception_slots + u32::from(context) * 4
        }
    }

    fn errno(&mut self, runtime: &Runtime) -> u32 {
        let thread = self.thread();
        if thread.errno == 0 {
            thread.errno = low_allocate(&runtime.allocations, 4);
        }
        thread.errno
    }
}

fn register(runtime: &Runtime, table: u32, callback: u32) -> u32 {
    if table == 0 {
        return u32::MAX;
    }
    let _lock = runtime.crt.lock().unwrap();
    let (mut first, mut last, mut end) = (get(table), get(table + 4), get(table + 8));
    if first > last || last > end || (end - first) % 4 != 0 || (last - first) % 4 != 0 {
        return u32::MAX;
    }
    if last == end {
        let used = (last - first) as usize;
        let Some(size) = used.max(16).checked_mul(2) else {
            return u32::MAX;
        };
        let address = low_allocate(&runtime.allocations, size);
        if address == 0 {
            return u32::MAX;
        }
        if used != 0 {
            unsafe { ptr::copy_nonoverlapping(first as *const u8, address as *mut u8, used) };
            runtime.allocations.lock().unwrap().remove(&first);
        }
        first = address;
        last = first + used as u32;
        end = first + size as u32;
        set(table, first);
        set(table + 8, end);
    }
    set(last, callback);
    set(table + 4, last + 4);
    0
}

fn execute_table(runtime: &Arc<Runtime>, table: u32) -> io::Result<u32> {
    if table == 0 {
        return Ok(u32::MAX);
    }
    let (first, last) = {
        let _lock = runtime.crt.lock().unwrap();
        let first = get(table);
        let last = get(table + 4);
        if first > last || (last - first) % 4 != 0 {
            return Ok(u32::MAX);
        }
        for offset in [0, 4, 8] {
            set(table + offset, 0);
        }
        (first, last)
    };
    let allocation = runtime.allocations.lock().unwrap().remove(&first);
    for slot in (first..last).step_by(4).rev() {
        let callback = get(slot);
        if callback != 0 {
            runtime.call_guest(callback, &[])?;
        }
    }
    drop(allocation);
    Ok(0)
}

pub(super) fn cleanup(runtime: &Arc<Runtime>) -> io::Result<()> {
    let tls = std::mem::take(&mut runtime.crt.lock().unwrap().tls_exit);
    if tls != 0 {
        runtime.call_guest(tls, &[0, 0, 0])?;
    }
    loop {
        let callback = runtime.crt.lock().unwrap().callbacks.pop();
        let Some(callback) = callback else { break };
        runtime.call_guest(callback, &[])?;
    }
    Ok(())
}

fn reallocate(runtime: &Runtime, address: u32, size: usize) -> u32 {
    if address == 0 {
        return low_allocate(&runtime.allocations, size.max(1));
    }
    if size == 0 {
        runtime.allocations.lock().unwrap().remove(&address);
        return 0;
    }
    let mut allocations = runtime.allocations.lock().unwrap();
    let Some(old) = allocations.get(&address) else {
        return 0;
    };
    let Ok(mapping) = ExecutableMapping::allocate_x86(size, 0) else {
        return 0;
    };
    let replacement = mapping.base() as u32;
    unsafe {
        ptr::copy_nonoverlapping(
            address as *const u8,
            replacement as *mut u8,
            size.min(old.requested),
        )
    };
    allocations.remove(&address);
    allocations.insert(replacement, mapping, size);
    replacement
}

unsafe fn compare<T: Copy + Ord>(
    first: *const T,
    second: *const T,
    length: usize,
    zero: T,
    fold: impl Fn(T) -> T,
) -> u32 {
    for index in 0..length {
        let a = unsafe { first.add(index).read_unaligned() };
        let b = unsafe { second.add(index).read_unaligned() };
        let order = fold(a).cmp(&fold(b));
        if order != std::cmp::Ordering::Equal {
            return (order as i32) as u32;
        }
        if a == zero {
            break;
        }
    }
    0
}

fn copy_descriptor_errno(runtime: &Runtime) {
    let address = runtime.crt.lock().unwrap().errno(runtime);
    if address != 0 {
        let errno = unsafe { (mead_winapi::msvcrt::_errno() as *const u32).read() };
        set(address, errno);
    }
}

pub(super) fn dispatch_descriptor64(runtime: &Runtime, name: &str, args: &[u32]) -> u64 {
    let fd = args[0] as i32;
    let result = match name {
        "_telli64" => mead_winapi::ucrt::tell_fd64(fd),
        "_filelengthi64" => mead_winapi::ucrt::length_fd64(fd),
        "_lseeki64" => {
            let offset = (u64::from(args[1]) | (u64::from(args[2]) << 32)) as i64;
            mead_winapi::ucrt::seek_fd64(fd, offset, args[3])
        }
        _ => unreachable!(),
    };
    if result == -1 {
        copy_descriptor_errno(runtime);
    }
    result as u64
}

fn invalid_parameter(runtime: &Arc<Runtime>, args: &[u32]) -> io::Result<()> {
    let handler = {
        let mut crt = runtime.crt.lock().unwrap();
        let local = crt.thread().invalid_parameter_handler;
        if local == 0 { crt.invalid_parameter_handler } else { local }
    };
    if handler != 0 {
        runtime.call_guest(handler, args)?;
    }
    Ok(())
}

pub(super) fn dispatch(runtime: &Arc<Runtime>, name: &str, a: &[u32]) -> io::Result<Option<u32>> {
    let value = match name {
        "__std_exception_copy" | "_o___std_exception_copy" => {
            let (source, dest) = (a[0], a[1]);
            if source != 0 && dest != 0 && source != dest {
                let mut message = get(source);
                let owned = message != 0 && unsafe { *((source + 4) as *const u8) != 0 };
                if owned {
                    let bytes = unsafe { CStr::from_ptr(message as *const i8) }.to_bytes_with_nul();
                    message = low_allocate(&runtime.allocations, bytes.len());
                    if message != 0 {
                        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), message as *mut u8, bytes.len()) };
                    }
                }
                set(dest, message);
                unsafe { *((dest + 4) as *mut u8) = u8::from(owned) };
            }
            0
        }
        "__std_exception_destroy" | "_o___std_exception_destroy" => {
            if a[0] != 0 {
                let message = get(a[0]);
                if message != 0 && unsafe { *((a[0] + 4) as *const u8) != 0 } {
                    runtime.allocations.lock().unwrap().remove(&message);
                }
                set(a[0], 0);
                unsafe { *((a[0] + 4) as *mut u8) = 0 };
            }
            0
        }
        "__current_exception" | "__current_exception_context" => runtime
            .crt
            .lock()
            .unwrap()
            .exception_slot(runtime, name == "__current_exception_context"),
        "_get_invalid_parameter_handler" => runtime.crt.lock().unwrap().invalid_parameter_handler,
        "_set_invalid_parameter_handler" => {
            std::mem::replace(&mut runtime.crt.lock().unwrap().invalid_parameter_handler, a[0])
        }
        "_get_thread_local_invalid_parameter_handler" => {
            runtime.crt.lock().unwrap().thread().invalid_parameter_handler
        }
        "_set_thread_local_invalid_parameter_handler" => {
            std::mem::replace(&mut runtime.crt.lock().unwrap().thread().invalid_parameter_handler, a[0])
        }
        "_invalid_parameter" | "_invalid_parameter_noinfo" => {
            invalid_parameter(runtime, if name == "_invalid_parameter" { &a[..5] } else { &[0; 5] })?;
            0
        }
        "_lock" => {
            mead_winapi::msvcrt::_lock(a[0] as i32);
            0
        }
        "_unlock" => {
            mead_winapi::msvcrt::_unlock(a[0] as i32);
            0
        }
        "_lock_locales" => {
            mead_winapi::ucrt::lock_locales();
            0
        }
        "_unlock_locales" => {
            mead_winapi::ucrt::unlock_locales();
            0
        }
        "___lc_codepage_func" => mead_winapi::ucrt::lc_codepage_func(),
        "_getch" => mead_winapi::ucrt::getch() as u32,
        "_initterm_e" | "_initterm" => {
            runtime.run_crt_initializers(a[0], a[1], name == "_initterm_e")?
        }
        "_initialize_onexit_table" if a[0] != 0 => {
            let _lock = runtime.crt.lock().unwrap();
            if get(a[0]) == get(a[0] + 8) {
                for offset in [0, 4, 8] {
                    set(a[0] + offset, 0);
                }
            }
            0
        }
        "_initialize_onexit_table" => u32::MAX,
        "_register_onexit_function" => register(runtime, a[0], a[1]),
        "_execute_onexit_table" => execute_table(runtime, a[0])?,
        "atexit" | "_crt_atexit" if a[0] != 0 => {
            runtime.crt.lock().unwrap().callbacks.push(a[0]);
            0
        }
        "atexit" | "_crt_atexit" => u32::MAX,
        "_cexit" => {
            cleanup(runtime)?;
            0
        }
        "_c_exit" | "_seh_filter_exe" | "_seh_filter_dll" => 0,
        "_register_thread_local_exe_atexit_callback" => {
            runtime.crt.lock().unwrap().tls_exit = a[0];
            0
        }
        "__setusermatherr" => {
            runtime.crt.lock().unwrap().math_handler = a[0];
            0
        }
        "set_terminate" => {
            std::mem::replace(&mut runtime.crt.lock().unwrap().terminate_handler, a[0])
        }
        "_query_app_type" => runtime.crt.lock().unwrap().app_type,
        "_set_app_type" => {
            runtime.crt.lock().unwrap().app_type = a[0];
            0
        }
        "_configure_narrow_argv" | "_configure_wide_argv" => {
            if a[0] > 2 {
                EINVAL
            } else {
                if a[0] != 0 {
                    runtime.crt.lock().unwrap().configure_argv(runtime, a[0] == 2)?;
                }
                0
            }
        }
        "_initialize_narrow_environment" | "_initialize_wide_environment" => {
            runtime
                .crt
                .lock()
                .unwrap()
                .environment(runtime, name == "_initialize_wide_environment")?;
            0
        }
        "_get_initial_narrow_environment" | "_get_initial_wide_environment" => {
            let wide = name == "_get_initial_wide_environment";
            let mut crt = runtime.crt.lock().unwrap();
            crt.environment(runtime, wide)?;
            crt.initial_env[usize::from(wide)]
        }
        "__p___argc" => runtime.crt.lock().unwrap().globals(runtime)? + ARGC,
        "__p___argv" | "__p___wargv" => runtime
            .crt
            .lock()
            .unwrap()
            .argv(runtime, name == "__p___wargv")?,
        "__p__environ" | "__p__wenviron" => runtime
            .crt
            .lock()
            .unwrap()
            .environment(runtime, name == "__p__wenviron")?,
        "__getmainargs" | "__wgetmainargs" if a[..3].iter().all(|&pointer| pointer != 0) => {
            let wide = name == "__wgetmainargs";
            let mut crt = runtime.crt.lock().unwrap();
            crt.configure_argv(runtime, a[3] != 0)?;
            set(a[0], get(crt.globals(runtime)? + ARGC));
            set(a[1], get(crt.argv(runtime, wide)?));
            set(a[2], get(crt.environment(runtime, wide)?));
            if a[4] != 0 && get(a[4]) <= 1 {
                crt.new_mode = get(a[4]);
            }
            0
        }
        "__getmainargs" | "__wgetmainargs" => EINVAL,
        "_get_narrow_winmain_command_line" | "_get_wide_winmain_command_line" => command_tail(
            runtime.command_line,
            name == "_get_wide_winmain_command_line",
        ),
        "__p__fmode" | "__p__commode" => {
            runtime.crt.lock().unwrap().globals(runtime)?
                + if name == "__p__fmode" { FMODE } else { COMMODE }
        }
        "_set_fmode" if matches!(a[0], 0x4000 | 0x8000 | 0x10000) => {
            set(runtime.crt.lock().unwrap().globals(runtime)? + FMODE, a[0]);
            0
        }
        "_get_fmode" if a[0] != 0 => {
            set(
                a[0],
                get(runtime.crt.lock().unwrap().globals(runtime)? + FMODE),
            );
            0
        }
        "_set_fmode" | "_get_fmode" => {
            invalid_parameter(runtime, &[0; 5])?;
            let errno = runtime.crt.lock().unwrap().errno(runtime);
            if errno != 0 {
                set(errno, EINVAL);
            }
            EINVAL
        }
        "_set_new_mode" if a[0] <= 1 => {
            std::mem::replace(&mut runtime.crt.lock().unwrap().new_mode, a[0])
        }
        "_set_new_mode" => u32::MAX,
        "_query_new_mode" => runtime.crt.lock().unwrap().new_mode,
        "_set_new_handler" => std::mem::replace(&mut runtime.crt.lock().unwrap().new_handler, a[0]),
        "_query_new_handler" => runtime.crt.lock().unwrap().new_handler,
        "_callnewh" => {
            let handler = runtime.crt.lock().unwrap().new_handler;
            if handler == 0 { 0 } else { runtime.call_guest(handler, &[a[0]])? }
        }

        "_configthreadlocale" => {
            let mut crt = runtime.crt.lock().unwrap();
            match a[0] {
                0 => crt.thread().locale,
                1 | 2 => std::mem::replace(&mut crt.thread().locale, a[0]),
                _ => {
                    let errno = crt.errno(runtime);
                    if errno != 0 {
                        set(errno, EINVAL);
                    }
                    u32::MAX
                }
            }
        }
        "_controlfp" | "_controlfp_s" => {
            let secure = name == "_controlfp_s";
            let mut crt = runtime.crt.lock().unwrap();
            let (value, mask) = (a[usize::from(secure)], a[1 + usize::from(secure)]);
            let mask = mask & 0x0307_031f;
            let previous = crt.thread().control.unwrap_or(0x0009_001f);
            let current = (previous & !mask) | (value & mask);
            crt.thread().control = Some(current);
            if secure {
                if a[0] != 0 {
                    set(a[0], current);
                }
                0
            } else {
                current
            }
        }
        "_chsize_s" => {
            let size = (u64::from(a[1]) | (u64::from(a[2]) << 32)) as i64;
            let result = mead_winapi::ucrt::resize_fd64(a[0] as i32, size) as u32;
            if result != 0 {
                copy_descriptor_errno(runtime);
            }
            result
        }
        "_open" | "_wopen" => {
            let flags = a[1] as i32;
            let permissions = if flags & 0x100 != 0 { a[2] as i32 } else { 0 };
            unsafe {
                if name == "_open" {
                    mead_winapi::ucrt::open_fd(a[0] as *const u8, flags, permissions) as u32
                } else {
                    mead_winapi::ucrt::open_wide_fd(a[0] as *const u16, flags, permissions) as u32
                }
            }
        }
        "_read" => unsafe { mead_winapi::ucrt::read_fd(a[0] as i32, a[1] as *mut u8, a[2]) as u32 },
        "_write" => unsafe { mead_winapi::ucrt::write_fd(a[0] as i32, a[1] as *const u8, a[2]) as u32 },
        "_get_osfhandle" | "_open_osfhandle" | "_setmode" | "_dup" | "_dup2"
        | "_close" | "_tell" | "_eof" | "_commit" | "_lseek" | "_filelength" | "_chsize" | "_pipe" => {
            use mead_winapi::ucrt;
            let result = match name {
                "_get_osfhandle" => ucrt::get_osfhandle(a[0] as i32) as u32,
                "_open_osfhandle" => ucrt::open_osfhandle(a[0] as usize, a[1] as i32) as u32,
                "_setmode" => ucrt::setmode(a[0] as i32, a[1] as i32) as u32,
                "_dup" => ucrt::dup(a[0] as i32) as u32,
                "_dup2" => ucrt::dup2(a[0] as i32, a[1] as i32) as u32,
                "_close" => ucrt::close_fd(a[0] as i32) as u32,
                "_tell" => ucrt::tell_fd(a[0] as i32) as u32,
                "_commit" => ucrt::commit_fd(a[0] as i32) as u32,
                "_eof" => ucrt::eof_fd(a[0] as i32) as u32,
                "_filelength" => ucrt::length_fd(a[0] as i32) as u32,
                "_chsize" => ucrt::resize_fd(a[0] as i32, a[1] as i32) as u32,
                "_lseek" => ucrt::seek_fd(a[0] as i32, a[1] as i32, a[2]) as u32,
                "_pipe" => unsafe { ucrt::pipe_fds(a[0] as *mut i32, a[1], a[2] as i32) as u32 },
                _ => unreachable!(),
            };
            if result == u32::MAX {
                copy_descriptor_errno(runtime);
            }
            result
        }
        "_errno" => runtime.crt.lock().unwrap().errno(runtime),
        "_get_errno" | "_set_errno" => {
            let address = runtime.crt.lock().unwrap().errno(runtime);
            if address == 0 {
                ENOMEM
            } else if name == "_set_errno" {
                set(address, a[0]);
                0
            } else if a[0] == 0 {
                EINVAL
            } else {
                set(a[0], get(address));
                0
            }
        }
        "malloc" | "_malloc_base" => loop {
            let block = low_allocate(&runtime.allocations, (a[0] as usize).max(1));
            if block != 0 {
                break block;
            }
            let handler = {
                let crt = runtime.crt.lock().unwrap();
                if crt.new_mode == 0 { 0 } else { crt.new_handler }
            };
            if handler == 0 || runtime.call_guest(handler, &[a[0]])? == 0 {
                let errno = runtime.crt.lock().unwrap().errno(runtime);
                if errno != 0 {
                    set(errno, ENOMEM);
                }
                break 0;
            }
        },
        "calloc" | "_calloc_base" => a[0].checked_mul(a[1]).map_or(0, |size| {
            low_allocate(&runtime.allocations, (size as usize).max(1))
        }),
        "realloc" => reallocate(runtime, a[0], a[1] as usize),
        "free" | "_free_base" => {
            runtime.allocations.lock().unwrap().remove(&a[0]);
            0
        }
        "_msize" => runtime
            .allocations
            .lock()
            .unwrap()
            .get(&a[0])
            .map_or(u32::MAX, |block| block.requested as u32),
        "atol" => {
            if a[0] == 0 {
                0
            } else {
                let input = unsafe { CStr::from_ptr(a[0] as *const i8) }.to_bytes();
                let input = input.trim_ascii_start();
                let (negative, digits) = match input.first() {
                    Some(b'-') => (true, &input[1..]),
                    Some(b'+') => (false, &input[1..]),
                    _ => (false, input),
                };
                let magnitude = digits.iter().take_while(|byte| byte.is_ascii_digit())
                    .fold(0i64, |n, digit| n.saturating_mul(10).saturating_add(i64::from(*digit - b'0')));
                let number = if negative { -magnitude } else { magnitude };
                number.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as u32
            }
        }
        "strcpy_s" => {
            let result = unsafe { mead_winapi::msvcrt::strcpy_s(a[0] as *mut u8, a[1] as usize, a[2] as *const u8) };
            if result != 0 {
                let errno = runtime.crt.lock().unwrap().errno(runtime);
                if errno != 0 { set(errno, result as u32); }
                invalid_parameter(runtime, &[0; 5])?;
            }
            result as u32
        }
        "__stdio_common_vsprintf_s" | "__stdio_common_vsnprintf_s" | "__stdio_common_vswprintf" => unsafe {
            common_printf(name, a)
        },
        "memmove" | "memcpy" | "memset" => {
            if a[2] != 0 {
                unsafe {
                    if name == "memset" {
                        ptr::write_bytes(a[0] as *mut u8, a[1] as u8, a[2] as usize);
                    } else {
                        ptr::copy(a[1] as *const u8, a[0] as *mut u8, a[2] as usize);
                    }
                }
            }
            a[0]
        }
        "memcmp" => {
            if a[2] == 0 {
                0
            } else {
                unsafe {
                    let first = std::slice::from_raw_parts(a[0] as *const u8, a[2] as usize);
                    let second = std::slice::from_raw_parts(a[1] as *const u8, a[2] as usize);
                    (first.cmp(second) as i32) as u32
                }
            }
        }
        "strlen" => unsafe { CStr::from_ptr(a[0] as *const i8).to_bytes().len() as u32 },
        "wcslen" => unsafe { k::lstrlenW(a[0] as *const u16) as u32 },
        "strcmp" | "strncmp" | "_stricmp" => unsafe {
            compare(
                a[0] as *const u8,
                a[1] as *const u8,
                if name == "strncmp" {
                    a[2] as usize
                } else {
                    usize::MAX
                },
                0,
                |byte| {
                    if name == "_stricmp" {
                        byte.to_ascii_lowercase()
                    } else {
                        byte
                    }
                },
            )
        },
        "wcscmp" | "_wcsicmp" => unsafe {
            compare(
                a[0] as *const u16,
                a[1] as *const u16,
                usize::MAX,
                0,
                |word| {
                    if name == "_wcsicmp" && word <= 0x7f {
                        (word as u8).to_ascii_lowercase() as u16
                    } else {
                        word
                    }
                },
            )
        },
        _ => return Ok(None),
    };
    Ok(Some(value))
}

fn command_tail(addresses: [u32; 2], wide: bool) -> u32 {
    let stride = if wide { 2 } else { 1 };
    let mut address = addresses[usize::from(!wide)];
    let unit = |address: u32| unsafe {
        if wide {
            (address as *const u16).read_unaligned()
        } else {
            u16::from((address as *const u8).read())
        }
    };
    let mut quoted = false;
    while unit(address) != 0 && (quoted || unit(address) > 32) {
        if unit(address) == u16::from(b'"') {
            quoted = !quoted;
        }
        address += stride;
    }
    while (1..=32).contains(&unit(address)) {
        address += stride;
    }
    address
}

unsafe fn common_printf(name: &str, a: &[u32]) -> u32 {
    let wide = name == "__stdio_common_vswprintf";
    let counted = name == "__stdio_common_vsnprintf_s";
    let format_index = if counted { 5 } else { 4 };
    let output = a[2] as *mut u8;
    let capacity = a[3] as usize;
    let format = a[format_index];
    if format == 0 || (output.is_null() && !(wide && capacity == 0)) {
        return u32::MAX;
    }
    let format = if wide {
        unsafe { mead_rt::wide_to_string(format as *const u16) }.unwrap_or_default()
    } else {
        unsafe { CStr::from_ptr(format as *const i8) }.to_bytes().iter().copied().map(char::from).collect()
    };
    let Some(text) = (unsafe { mead_winapi::msvcrt::format_printf32(&format, a[format_index + 2], wide) }) else {
        return u32::MAX;
    };
    if wide {
        let units: Vec<_> = text.encode_utf16().collect();
        if output.is_null() { return units.len() as u32; }
        if units.len() >= capacity {
            if capacity != 0 { unsafe { output.cast::<u16>().write_unaligned(0) }; }
            return u32::MAX;
        }
        unsafe { mead_winapi::kernel32::write_wide_zero_terminated(output.cast(), &units) }.unwrap_or(0)
    } else {
        let bytes: Vec<_> = text.chars().map(|ch| u8::try_from(ch as u32).unwrap_or(b'?')).collect();
        let count = if counted { a[4] as usize } else { usize::MAX };
        let length = bytes.len().min(count).min(capacity.saturating_sub(1));
        if capacity != 0 {
            let copy = if bytes.len() < capacity || counted && (count < capacity || a[4] == u32::MAX) {
                length
            } else {
                0
            };
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), output, copy);
                output.add(copy).write(0);
            }
        }
        if bytes.len() >= capacity || length < bytes.len() { u32::MAX } else { length as u32 }
    }
}

pub(super) fn exit_status(
    runtime: &Arc<Runtime>,
    name: &str,
    argument: u32,
) -> io::Result<Option<u32>> {
    Ok(match name {
        "exit" => {
            cleanup(runtime)?;
            Some(argument)
        }
        "_exit" | "_Exit" => Some(argument),
        "_invalid_parameter_noinfo_noreturn" => {
            invalid_parameter(runtime, &[0; 5])?;
            Some(mead_winapi::ucrt::STATUS_INVALID_CRUNTIME_PARAMETER)
        }
        "_invoke_watson" => Some(mead_winapi::ucrt::STATUS_INVALID_CRUNTIME_PARAMETER),
        "abort" | "_purecall" => Some(3),
        "terminate" | "__std_terminate" => {
            let handler = runtime.crt.lock().unwrap().terminate_handler;
            if handler != 0 {
                runtime.call_guest(handler, &[])?;
            }
            Some(3)
        }
        _ => None,
    })
}
