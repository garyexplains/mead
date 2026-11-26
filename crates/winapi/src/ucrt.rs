//! Small UCRT startup surface used by native MSVC/clang-cl PE images.
//!
//! The Rust Windows target also uses a handful of UCRT entry points. This
//! module supplies guest argv/environment state and initializer-table walking;
//! it does not pretend to implement the complete UCRT.

use core::ffi::c_char;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use mead_rt as rt;

struct StartupState {
    argc: usize,
    argv_slot: usize,
    env: usize,
}

static STARTUP: OnceLock<StartupState> = OnceLock::new();

fn startup() -> &'static StartupState {
    STARTUP.get_or_init(|| {
        let arena = rt::arena();
        let args = rt::guest_args();
        let strings = args
            .iter()
            .map(|arg| alloc_c_string(arg.as_bytes()))
            .collect::<Vec<_>>();
        let argv = arena.alloc_usize_array(strings.len() + 1);
        unsafe {
            for (index, ptr) in strings.iter().enumerate() {
                argv.add(index).write(*ptr);
            }
            argv.add(strings.len()).write(0);
        }
        let argv_slot = arena.alloc_usize(argv as usize) as usize;
        let env = arena.alloc_usize_array(1) as usize; // one null pointer
        StartupState {
            argc: arena.alloc_i32(args.len() as i32) as usize,
            argv_slot,
            env,
        }
    })
}

fn alloc_c_string(bytes: &[u8]) -> usize {
    let ptr = rt::arena().alloc_bytes_aligned(bytes.len() + 1, 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        ptr.add(bytes.len()).write(0);
    }
    ptr as usize
}
pub extern "win64" fn p_argc() -> *mut i32 {
    startup().argc as *mut i32
}

/// Return the address of the guest `__argv` pointer global.
pub extern "win64" fn p_argv() -> *mut *mut *mut c_char {
    startup().argv_slot as *mut *mut *mut c_char
}

pub unsafe extern "win64" fn getenv(name: *const c_char) -> *mut c_char {
    if name.is_null() {
        return std::ptr::null_mut();
    }
    let name = unsafe { std::ffi::CStr::from_ptr(name) }.to_string_lossy();
    let Some(value) = crate::storage::lookup_guest_env(&name) else {
        return std::ptr::null_mut();
    };
    let pointer = rt::arena().alloc_tracked(value.len() + 1, 1);
    unsafe {
        std::ptr::copy_nonoverlapping(value.as_ptr(), pointer, value.len());
        pointer.add(value.len()).write(0);
    }
    pointer.cast()
}

pub unsafe extern "win64" fn getenv_s(
    required: *mut usize,
    output: *mut c_char,
    capacity: usize,
    name: *const c_char,
) -> i32 {
    if required.is_null() || name.is_null() || (output.is_null() != (capacity == 0)) {
        return 22; // EINVAL
    }
    let name = unsafe { std::ffi::CStr::from_ptr(name) }.to_string_lossy();
    let value = crate::storage::lookup_guest_env(&name);
    let size = value.as_ref().map_or(0, |value| value.len() + 1);
    unsafe { required.write_unaligned(size) };
    if capacity == 0 {
        return 0;
    }
    unsafe { output.write(0) };
    if let Some(value) = value {
        if size > capacity {
            return 34; // ERANGE
        }
        unsafe {
            std::ptr::copy_nonoverlapping(value.as_ptr(), output.cast(), value.len());
            output.add(value.len()).write(0);
        }
    }
    0
}

pub unsafe extern "win64" fn wgetenv(name: *const u16) -> *mut u16 {
    let Some(value) = (unsafe { rt::wide_to_string(name) })
        .and_then(|name| crate::storage::lookup_guest_env(&name))
    else {
        return std::ptr::null_mut();
    };
    let units: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let pointer = rt::arena().alloc_tracked(units.len() * 2, 2).cast::<u16>();
    unsafe { pointer.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    pointer
}

pub unsafe extern "win64" fn wgetenv_s(
    required: *mut usize,
    output: *mut u16,
    capacity: usize,
    name: *const u16,
) -> i32 {
    if required.is_null() || name.is_null() || (output.is_null() != (capacity == 0)) {
        return 22; // EINVAL
    }
    let value = unsafe { rt::wide_to_string(name) }
        .and_then(|name| crate::storage::lookup_guest_env(&name));
    let size = value.as_ref().map_or(0, |value| value.encode_utf16().count() + 1);
    unsafe { required.write_unaligned(size) };
    if capacity == 0 {
        return 0;
    }
    unsafe { output.write(0) };
    if let Some(value) = value {
        if size > capacity {
            return 34; // ERANGE
        }
        for (index, unit) in value.encode_utf16().chain(std::iter::once(0)).enumerate() {
            unsafe { output.add(index).write(unit) };
        }
    }
    0
}

pub extern "win64" fn get_narrow_winmain_command_line() -> *const c_char {
    static TAIL: OnceLock<usize> = OnceLock::new();
    let address = TAIL.get_or_init(|| {
        let args = rt::guest_args();
        let tail = crate::kernel32::quote_command_line_arguments(args.get(1..).unwrap_or_default());
        alloc_c_string(tail.as_bytes())
    });
    *address as *const c_char
}

/// Return the initial empty environment array (`envp[0] == NULL`).
pub extern "win64" fn get_initial_narrow_environment() -> *mut *mut c_char {
    startup().env as *mut *mut c_char
}

/// Initialize the narrow environment. It is already materialized by
/// `get_initial_narrow_environment`; return zero (`errno_t` success).
pub extern "win64" fn initialize_narrow_environment() -> i32 {
    let _ = startup();
    0
}

/// Select CRT argv parsing mode. Mead currently uses the already-parsed host
/// command line and always reports success.
pub extern "win64" fn configure_narrow_argv(_mode: i32) -> i32 {
    0
}

pub extern "win64" fn configure_wide_argv(_mode: i32) -> i32 {
    0
}

pub extern "win64" fn initialize_wide_environment() -> i32 {
    0
}

pub extern "win64" fn get_wide_winmain_command_line() -> *const u16 {
    static TAIL: OnceLock<usize> = OnceLock::new();
    let addr = *TAIL.get_or_init(|| {
        let args = rt::guest_args();
        let tail = crate::kernel32::quote_command_line_arguments(args.get(1..).unwrap_or_default());
        let mut units: Vec<u16> = tail.encode_utf16().collect();
        units.push(0);
        let ptr = rt::arena().alloc_bytes_aligned(units.len() * 2, 2) as *mut u16;
        unsafe {
            std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
        }
        ptr as usize
    });
    addr as *const u16
}

pub extern "win64" fn invalid_parameter_noinfo() {}

pub extern "win64" fn current_exception() -> usize {
    static SLOT: OnceLock<usize> = OnceLock::new();
    *SLOT.get_or_init(|| rt::arena().alloc_usize(0) as usize)
}

pub extern "win64" fn current_exception_context() -> usize {
    static SLOT: OnceLock<usize> = OnceLock::new();
    *SLOT.get_or_init(|| rt::arena().alloc_usize(0) as usize)
}

pub extern "win64" fn std_exception_copy(_src: *const u8, _dst: *mut u8) {}

pub extern "win64" fn std_exception_destroy(_ptr: *mut u8) {}

pub unsafe extern "win64" fn stdio_common_vswprintf(
    _options: u64,
    dst: *mut u16,
    count: usize,
    fmt: *const u16,
    _locale: usize,
    va: usize,
) -> i32 {
    crate::msvcrt::_vsnwprintf(dst, count, fmt, va)
}

pub unsafe extern "win64" fn beginthreadex(
    security: usize,
    stack_size: usize,
    start_address: usize,
    arglist: usize,
    initflag: u32,
    thrdaddr: *mut u32,
) -> usize {
    crate::kernel32::CreateThread(
        security as *const u8,
        stack_size,
        start_address,
        arglist,
        initflag,
        thrdaddr,
    )
}

pub extern "win64" fn endthreadex(retval: u32) {
    crate::kernel32::ExitThread(retval);
}

pub unsafe extern "win64" fn stdio_common_vswprintf_s(
    _options: u64,
    dst: *mut u16,
    count: usize,
    fmt: *const u16,
    _locale: usize,
    va: usize,
) -> i32 {
    crate::msvcrt::_vsnwprintf(dst, count, fmt, va)
}

/// Format a Win64 va_list into a narrow buffer.
pub unsafe extern "win64" fn stdio_common_vsprintf(
    options: u64,
    dst: *mut u8,
    count: usize,
    fmt: *const u8,
    _locale: usize,
    va: usize,
) -> i32 {
    if fmt.is_null() || (dst.is_null() && count != 0) {
        return -1;
    }
    let Some(text) = (unsafe { crate::msvcrt::format_narrow_printf(fmt, va) }) else {
        return -1;
    };
    let Ok(length) = i32::try_from(text.len()) else { return -1 };
    if count == 0 {
        return if dst.is_null() || options & 2 != 0 { length } else { -1 };
    }
    let legacy = options & 1 != 0 && options & 2 == 0;
    let copied = text.len().min(if legacy { count } else { count - 1 });
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), dst, copied);
        if copied < count {
            dst.add(copied).write(0);
        }
    }
    if options & 2 != 0 || text.len() < count || (legacy && text.len() == count) {
        length
    } else {
        -1
    }
}

pub unsafe extern "win64" fn stdio_common_vsprintf_s(
    options: u64, dst: *mut u8, count: usize, fmt: *const u8, locale: usize, va: usize,
) -> i32 {
    if dst.is_null() || count == 0 {
        return -1;
    }
    let result = unsafe { stdio_common_vsprintf(options & !3, dst, count, fmt, locale, va) };
    if result < 0 {
        if std::env::var_os("MEAD_TRACE_EXCEPTIONS").is_some() && !fmt.is_null() {
            let format = unsafe { std::ffi::CStr::from_ptr(fmt.cast()) };
            rt::log(format_args!("secure printf failed for {format:?}, buffer length {count}"));
        }
        unsafe { dst.write(0) };
    }
    result
}

pub unsafe extern "win64" fn stdio_common_vsnprintf_s(
    options: u64,
    dst: *mut u8,
    capacity: usize,
    max_count: usize,
    fmt: *const u8,
    locale: usize,
    va: usize,
) -> i32 {
    if dst.is_null() || capacity == 0 {
        return -1;
    }
    unsafe { dst.write(0) };
    if max_count == usize::MAX || max_count < capacity {
        let count = capacity.min(max_count.saturating_add(1));
        unsafe { stdio_common_vsprintf(options & !3, dst, count, fmt, locale, va) }
    } else {
        unsafe { stdio_common_vsprintf_s(options, dst, capacity, fmt, locale, va) }
    }
}

pub unsafe extern "win64" fn stdio_common_vfprintf(
    _options: u64,
    _stream: usize,
    fmt: *const u8,
    _locale: usize,
    va: usize,
) -> i32 {
    let Some(text) = (unsafe { crate::msvcrt::format_narrow_printf(fmt, va) }) else {
        return -1;
    };
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::msvcrt::linux_stdio::write_text(_stream, &text) {
        return result;
    }
    mead_console::write_text_stdout(&String::from_utf8_lossy(&text));
    text.len() as i32
}

pub unsafe extern "win64" fn stdio_common_vsscanf(
    options: u64, src: *const u8, count: usize, fmt: *const u8, _locale: usize, va: usize,
) -> i32 {
    if src.is_null() || fmt.is_null() || va == 0 {
        return -1;
    }
    let bytes = if count == usize::MAX {
        unsafe { std::ffi::CStr::from_ptr(src.cast()) }.to_bytes()
    } else {
        let len = unsafe { crate::msvcrt::strnlen(src, count) };
        unsafe { std::slice::from_raw_parts(src, len) }
    };
    let text = String::from_utf8_lossy(bytes);
    let fmt = unsafe { std::ffi::CStr::from_ptr(fmt.cast()) }.to_string_lossy();
    let slots = (0..64).map(|i| unsafe { (va as *const usize).add(i).read_unaligned() });
    unsafe { crate::msvcrt::convert_scan(&text, &fmt, slots, false, options & 1 != 0) }
}

pub unsafe extern "win64" fn stdio_common_vswscanf(
    _options: u64,
    src: *const u16,
    _src_count: usize,
    fmt: *const u16,
    _locale: usize,
    va: usize,
) -> i32 {
    if va == 0 {
        return 0;
    }
    let slots = va as *const usize;
    crate::msvcrt::swscanf(
        src,
        fmt,
        slots.read(),
        slots.add(1).read(),
        slots.add(2).read(),
        slots.add(3).read(),
    )
}

#[cfg(target_os = "linux")]
pub mod linux_time;

pub extern "win64" fn acrt_iob_func(index: u32) -> usize {
    crate::msvcrt::std_files()[index.min(2) as usize]
}

mod descriptors;
#[cfg(target_os = "linux")]
pub(crate) use descriptors::{clear_descriptor_eof, descriptor_uses_utf8};
pub use descriptors::{close_fd, commit_fd, dup, dup2, eof_fd, get_osfhandle, length_fd, length_fd64, open_osfhandle, open_fd, open_wide_fd, pipe_fds, read_fd, write_fd, resize_fd, resize_fd64, seek_fd, seek_fd64, setmode, tell_fd, tell_fd64};

pub extern "win64" fn wpopen(_command: *const u16, _mode: *const u16) -> usize {
    0
}

pub extern "win64" fn pclose(_stream: usize) -> i32 {
    0
}

pub extern "win64" fn getch() -> i32 {
    -1
}

pub extern "win64" fn local_unwind(_frame: usize, _target: usize) {}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global mead_intrinsic_setjmp",
    "mead_intrinsic_setjmp:",
    "mov [rcx + 0x00], rdx",
    "mov [rcx + 0x08], rbx",
    "lea rax, [rsp + 8]",
    "mov [rcx + 0x10], rax",
    "mov [rcx + 0x18], rbp",
    "mov [rcx + 0x20], rsi",
    "mov [rcx + 0x28], rdi",
    "mov [rcx + 0x30], r12",
    "mov [rcx + 0x38], r13",
    "mov [rcx + 0x40], r14",
    "mov [rcx + 0x48], r15",
    "mov rax, [rsp]",
    "mov [rcx + 0x50], rax",
    "movdqu [rcx + 0x60], xmm6",
    "movdqu [rcx + 0x70], xmm7",
    "movdqu [rcx + 0x80], xmm8",
    "movdqu [rcx + 0x90], xmm9",
    "movdqu [rcx + 0xA0], xmm10",
    "movdqu [rcx + 0xB0], xmm11",
    "movdqu [rcx + 0xC0], xmm12",
    "movdqu [rcx + 0xD0], xmm13",
    "movdqu [rcx + 0xE0], xmm14",
    "movdqu [rcx + 0xF0], xmm15",
    "xor eax, eax",
    "ret",
    ".global mead_longjmp",
    "mead_longjmp:",
    "mov eax, edx",
    "test eax, eax",
    "jnz 2f",
    "mov eax, 1",
    "2:",
    "mov rbx, [rcx + 0x08]",
    "mov rbp, [rcx + 0x18]",
    "mov rsi, [rcx + 0x20]",
    "mov rdi, [rcx + 0x28]",
    "mov r12, [rcx + 0x30]",
    "mov r13, [rcx + 0x38]",
    "mov r14, [rcx + 0x40]",
    "mov r15, [rcx + 0x48]",
    "movdqu xmm6, [rcx + 0x60]",
    "movdqu xmm7, [rcx + 0x70]",
    "movdqu xmm8, [rcx + 0x80]",
    "movdqu xmm9, [rcx + 0x90]",
    "movdqu xmm10, [rcx + 0xA0]",
    "movdqu xmm11, [rcx + 0xB0]",
    "movdqu xmm12, [rcx + 0xC0]",
    "movdqu xmm13, [rcx + 0xD0]",
    "movdqu xmm14, [rcx + 0xE0]",
    "movdqu xmm15, [rcx + 0xF0]",
    "mov rdx, [rcx + 0x50]",
    "mov rsp, [rcx + 0x10]",
    "jmp rdx",
);

#[cfg(target_arch = "x86_64")]
extern "win64" {
    pub fn mead_intrinsic_setjmp(buf: *mut u8, frame: usize) -> i32;
    pub fn mead_longjmp(buf: *const u8, value: i32) -> !;
}

pub use mead_intrinsic_setjmp as intrinsic_setjmp;
pub use mead_longjmp as longjmp;

/// Walk a CRT initializer table, stopping on the first nonzero initializer
/// result. Entries use the guest's Win64 ABI.
pub unsafe extern "win64" fn initterm_e(first: *mut usize, last: *mut usize) -> i32 {
    if first.is_null() || last.is_null() {
        return 0;
    }
    let mut cursor = first;
    while cursor < last {
        let entry = cursor.read();
        if entry != 0 {
            let initializer: extern "win64" fn() -> i32 = std::mem::transmute(entry);
            let result = initializer();
            if result != 0 {
                return result;
            }
        }
        cursor = cursor.add(1);
    }
    0
}

static ONEXIT_LOCK: Mutex<()> = Mutex::new(());

fn valid_onexit_table(first: usize, last: usize, end: usize) -> bool {
    (first != 0 || end == 0)
        && first <= last
        && last <= end
        && [first, last, end].iter().all(|p| p % size_of::<usize>() == 0)
}

/// Initialize an on-exit table (three pointer-sized fields in the UCRT ABI).
pub unsafe extern "win64" fn initialize_onexit_table(table: *mut [usize; 3]) -> i32 {
    if table.is_null() {
        return -1;
    }
    let _lock = ONEXIT_LOCK.lock().unwrap();
    let [first, _, end] = unsafe { table.read_unaligned() };
    if first == end {
        unsafe { table.write_unaligned([0; 3]) };
    }
    0
}

pub unsafe extern "win64" fn register_onexit_function(
    table: *mut [usize; 3],
    callback: usize,
) -> i32 {
    if table.is_null() {
        return -1;
    }
    let _lock = ONEXIT_LOCK.lock().unwrap();
    let [mut first, mut last, mut end] = unsafe { table.read_unaligned() };
    let stride = size_of::<usize>();
    if !valid_onexit_table(first, last, end) {
        return -1;
    }
    if last == end {
        let used = last - first;
        let Some(bytes) = used.checked_mul(2).map(|size| size.max(32 * stride)) else {
            return -1;
        };
        let address = crate::msvcrt::realloc(first, bytes);
        if address == 0 {
            return -1;
        }
        first = address;
        last = address + used;
        end = address + bytes;
    }
    unsafe {
        (last as *mut usize).write(callback);
        table.write_unaligned([first, last + stride, end]);
    }
    0
}

pub unsafe extern "win64" fn execute_onexit_table(table: *mut [usize; 3]) -> i32 {
    if table.is_null() {
        return -1;
    }
    let (first, last) = {
        let _lock = ONEXIT_LOCK.lock().unwrap();
        let [first, last, end] = unsafe { table.read_unaligned() };
        if !valid_onexit_table(first, last, end) {
            return -1;
        }
        unsafe { table.write_unaligned([0; 3]) };
        (first, last)
    };
    for slot in (first..last).step_by(size_of::<usize>()).rev() {
        let entry = unsafe { (slot as *const usize).read() };
        if entry != 0 {
            let callback: unsafe extern "win64" fn() = unsafe { std::mem::transmute(entry) };
            unsafe { callback() };
        }
    }
    if first != 0 {
        crate::msvcrt::free(first as *mut u8);
    }
    0
}

pub extern "win64" fn std_type_info_destroy_list(_root: *mut usize) {}

static TLS_EXIT_CALLBACK: AtomicUsize = AtomicUsize::new(0);

pub extern "win64" fn register_thread_local_exe_atexit_callback(callback: usize) {
    TLS_EXIT_CALLBACK.store(callback, Ordering::Release);
}

pub(crate) fn run_thread_local_exe_atexit_callback() {
    let entry = TLS_EXIT_CALLBACK.swap(0, Ordering::AcqRel);
    if entry != 0 {
        let callback: unsafe extern "win64" fn(usize, u32, usize) =
            unsafe { std::mem::transmute(entry) };
        unsafe { callback(0, 0, 0) }; // DLL_PROCESS_DETACH
    }
}

static NEW_MODE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static APP_TYPE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

pub extern "win64" fn set_new_mode(mode: i32) -> i32 {
    if !matches!(mode, 0 | 1) {
        set_crt_errno(22);
        return -1;
    }
    NEW_MODE.swap(mode, Ordering::Relaxed)
}

pub extern "win64" fn query_new_mode() -> i32 {
    NEW_MODE.load(Ordering::Relaxed)
}

pub extern "win64" fn set_app_type(mode: i32) {
    APP_TYPE.store(mode, Ordering::Relaxed);
}

pub extern "win64" fn query_app_type() -> i32 {
    APP_TYPE.load(Ordering::Relaxed)
}

fn set_crt_errno(error: i32) {
    unsafe { (crate::msvcrt::_errno() as *mut i32).write(error) };
}

pub extern "win64" fn set_fmode(mode: i32) -> i32 {
    if !matches!(mode, 0x4000 | 0x8000 | 0x10000) {
        invalid_parameter_noinfo();
        set_crt_errno(22);
        return 22;
    }
    unsafe { std::sync::atomic::AtomicI32::from_ptr(p_fmode()) }
        .store(mode, Ordering::Relaxed);
    0
}

pub unsafe extern "win64" fn get_fmode(out: *mut i32) -> i32 {
    if out.is_null() {
        invalid_parameter_noinfo();
        set_crt_errno(22);
        return 22;
    }
    let mode = unsafe { std::sync::atomic::AtomicI32::from_ptr(p_fmode()) }.load(Ordering::Relaxed);
    unsafe { out.write_unaligned(mode) };
    0
}

/// UCRT's `__p__commode`: pointer to writable CRT state.
pub extern "win64" fn p_commode() -> *mut i32 {
    static VALUE: OnceLock<usize> = OnceLock::new();
    *VALUE.get_or_init(|| rt::arena().alloc_i32(0) as usize) as *mut i32
}

/// UCRT's `__p__fmode`: pointer to writable CRT state.
pub extern "win64" fn p_fmode() -> *mut i32 {
    crate::msvcrt::_fmode() as *mut i32
}

#[test]
fn crt_mode_accessors_consistently_report_and_validate_state() {
    let mut original = 0;
    assert_eq!(unsafe { get_fmode(&mut original) }, 0);
    assert_eq!(set_fmode(0x8000), 0);
    assert_eq!(unsafe { p_fmode().read() }, 0x8000);
    assert_eq!(set_fmode(17), 22);
    assert_eq!(unsafe { (crate::msvcrt::_errno() as *const i32).read() }, 22);
    let mut output = 0;
    assert_eq!(unsafe { get_fmode(&mut output) }, 0);
    assert_eq!(output, 0x8000);
    assert_eq!(set_fmode(original), 0);

    use crate::msvcrt::{_query_new_handler, _set_new_handler, malloc};
    extern "win64" fn stop(size: usize) -> i32 {
        assert_eq!(size, usize::MAX);
        0
    }
    let previous = set_new_mode(1);
    let old_handler = _set_new_handler(stop as *const () as usize);
    assert_eq!(_query_new_handler(), stop as *const () as usize);
    assert!(unsafe { malloc(usize::MAX) }.is_null());
    assert_eq!(unsafe { (crate::msvcrt::_errno() as *const i32).read() }, 12);
    _set_new_handler(old_handler);
    assert_eq!(query_new_mode(), 1);
    assert_eq!(set_new_mode(2), -1);
    assert_eq!(set_new_mode(previous), 1);
}

/// Thread-local locale selection is process-local in the current runtime.
pub extern "win64" fn config_thread_locale(mode: i32) -> i32 {
    mode
}

/// `_seh_filter_exe`: do not claim exceptions the runtime cannot translate.
pub extern "win64" fn seh_filter_exe(_code: u32, _exception_info: *mut u8) -> i32 {
    0 // EXCEPTION_CONTINUE_SEARCH
}

/// Minimal stable C error text. The returned string is arena-owned.
pub extern "win64" fn strerror(error: i32) -> *mut c_char {
    let message = match error {
        0 => "No error",
        2 => "No such file or directory",
        5 => "Access denied",
        12 => "Not enough memory",
        22 => "Invalid argument",
        _ => return alloc_c_string(format!("Unknown error {error}").as_bytes()) as *mut c_char,
    };
    alloc_c_string(message.as_bytes()) as *mut c_char
}

const CTYPE_BIAS: usize = 128;

// The C locale classifies ASCII only. Leave room for EOF and signed-char
// indices before the pointer that the Win32 CRT uses as byte zero.
static CTYPE_C_LOCALE: [u16; CTYPE_BIAS + 256] = {
    let mut table = [0; CTYPE_BIAS + 256];
    let mut byte = 0u8;
    while byte < 128 {
        let bits = match byte {
            b'A'..=b'F' => 0x0181, // _UPPER | alpha bit | _HEX
            b'G'..=b'Z' => 0x0101,
            b'a'..=b'f' => 0x0182,
            b'g'..=b'z' => 0x0102,
            b'0'..=b'9' => 0x0084, // _DIGIT | _HEX
            b'\t'..=b'\r' => 0x0028, // _SPACE | _CONTROL
            b' ' => 0x0048, // _SPACE | _BLANK
            0..=31 | 127 => 0x0020, // _CONTROL
            _ => 0x0010, // _PUNCT
        };
        table[CTYPE_BIAS + byte as usize] = bits;
        byte += 1;
    }
    table
};

/// Return the biased 16-bit character classification table for the C locale.
pub extern "win64" fn pctype_func() -> *const u16 {
    CTYPE_C_LOCALE[CTYPE_BIAS..].as_ptr()
}

/// The C locale uses null names for LC_ALL through LC_TIME and CP_ACP.
pub extern "win64" fn lc_locale_name_func() -> *const *const u16 {
    static C_LOCALE_NAMES: [usize; 6] = [0; 6];
    C_LOCALE_NAMES.as_ptr().cast()
}

pub extern "win64" fn lc_codepage_func() -> u32 {
    0 // CP_ACP
}

/// Locale data in Mead is immutable, so no lock is needed to read it.
pub extern "win64" fn lock_locales() {}
pub extern "win64" fn unlock_locales() {}

#[cfg(test)]
mod locale_tests {
    use super::*;

    #[test]
    fn c_locale_exports_return_guest_readable_tables() {
        unsafe {
            let table = pctype_func();
            assert_eq!(table.offset(-1).read(), 0); // EOF
            assert_eq!(table.add(b'A' as usize).read(), 0x0181);
            assert_eq!(table.add(b'z' as usize).read(), 0x0102);
            assert_eq!(table.add(b'9' as usize).read(), 0x0084);
            assert_eq!(table.add(b' ' as usize).read(), 0x0048);
            assert_eq!(table.add(b'\t' as usize).read(), 0x0028);
            assert_eq!(table.add(b'!' as usize).read(), 0x0010);
            assert_eq!(table.add(255).read(), 0);
            assert!(std::slice::from_raw_parts(lc_locale_name_func(), 6)
                .iter()
                .all(|name| name.is_null()));
        }
        assert_eq!(lc_codepage_func(), 0);
    }
}

#[cfg(test)]
mod narrow_format_tests {
    use super::*;

    #[test]
    fn narrow_scan_parses_gl_version_with_trailing_driver_text() {
        let (mut major, mut minor) = (0_i32, 0_i32);
        let args = [&mut major as *mut i32 as usize, &mut minor as *mut i32 as usize];
        assert_eq!(unsafe {
            stdio_common_vsscanf(1, c"4.5 Mesa".as_ptr().cast(), usize::MAX,
                c"%d.%d".as_ptr().cast(), 0, args.as_ptr() as usize)
        }, 2);
        assert_eq!((major, minor), (4, 5));
    }

    #[test]
    fn standard_snprintf_reports_the_untruncated_size() {
        let mut buffer = [0xff; 5];
        let args = [c"video".as_ptr() as usize];
        let count = unsafe {
            stdio_common_vsprintf(2, buffer.as_mut_ptr(), buffer.len(),
                c"%s".as_ptr().cast(), 0, args.as_ptr() as usize)
        };
        assert_eq!(count, 5);
        assert_eq!(&buffer, b"vide\0");
    }
}

#[cfg(test)]
mod onexit_tests {
    use super::*;

    #[test]
    fn onexit_table_grows_and_executes_callbacks_once_in_reverse_order() {
        static CALLS: Mutex<Vec<i32>> = Mutex::new(Vec::new());
        extern "win64" fn first() {
            CALLS.lock().unwrap().push(1);
        }
        extern "win64" fn last() {
            CALLS.lock().unwrap().push(2);
        }

        let mut table = [0; 3];
        unsafe {
            assert_eq!(initialize_onexit_table(&mut table), 0);
            assert_eq!(register_onexit_function(&mut table, first as *const () as usize), 0);
            for _ in 0..32 {
                assert_eq!(register_onexit_function(&mut table, 0), 0);
            }
            assert_eq!(register_onexit_function(&mut table, last as *const () as usize), 0);
            let registered = table;
            assert_eq!(initialize_onexit_table(&mut table), 0);
            assert_eq!(table, registered);
            assert_eq!(execute_onexit_table(&mut table), 0);
            assert_eq!(table, [0; 3]);
            assert_eq!(execute_onexit_table(&mut table), 0);
        }
        assert_eq!(*CALLS.lock().unwrap(), [2, 1]);
    }
}
