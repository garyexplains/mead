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
    wargv_slot: usize,
}

static STARTUP: OnceLock<StartupState> = OnceLock::new();
static ARGV_CONFIGURATION: Mutex<Option<bool>> = Mutex::new(None);

fn startup() -> &'static StartupState {
    STARTUP.get_or_init(|| {
        let arena = rt::arena();
        let args = rt::guest_args();
        StartupState {
            argc: arena.alloc_i32(args.len() as i32) as usize,
            argv_slot: arena.alloc_usize(argument_vector(&args, false)) as usize,
            wargv_slot: arena.alloc_usize(argument_vector(&args, true)) as usize,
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

fn alloc_wide_string(units: &[u16]) -> usize {
    let ptr = rt::arena().alloc_bytes_aligned((units.len() + 1) * 2, 2).cast::<u16>();
    unsafe {
        ptr.copy_from_nonoverlapping(units.as_ptr(), units.len());
        ptr.add(units.len()).write(0);
    }
    ptr as usize
}

fn pointer_vector(strings: &[usize]) -> usize {
    let array = rt::arena().alloc_usize_array(strings.len() + 1);
    unsafe {
        array.copy_from_nonoverlapping(strings.as_ptr(), strings.len());
        array.add(strings.len()).write(0);
    }
    array as usize
}

fn argument_vector(args: &[String], wide: bool) -> usize {
    let strings: Vec<_> = args.iter().map(|arg| {
        if wide {
            alloc_wide_string(&arg.encode_utf16().collect::<Vec<_>>())
        } else {
            alloc_c_string(arg.as_bytes())
        }
    }).collect();
    pointer_vector(&strings)
}

/// Host launch arguments, optionally expanded using the guest filesystem.
pub fn configured_arguments(expand: bool) -> Vec<String> {
    let args = rt::guest_args();
    if !expand {
        return args;
    }
    let mut expanded = Vec::with_capacity(args.len());
    for (index, arg) in args.into_iter().enumerate() {
        let matches = if index == 0 { Vec::new() } else { crate::storage::expand_argument_pattern(&arg) };
        if matches.is_empty() {
            expanded.push(arg);
        } else {
            expanded.extend(matches);
        }
    }
    expanded
}

pub extern "win64" fn p_argc() -> *mut i32 {
    startup().argc as *mut i32
}

/// Return the address of the guest `__argv` pointer global.
pub extern "win64" fn p_argv() -> *mut *mut *mut c_char {
    startup().argv_slot as *mut *mut *mut c_char
}

pub extern "win64" fn p_wargv() -> *mut *mut *mut u16 {
    startup().wargv_slot as *mut *mut *mut u16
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

pub unsafe extern "win64" fn putenv_s(name: *const u8, value: *const u8) -> i32 {
    if name.is_null() || value.is_null() {
        invalid_parameter_noinfo();
        set_crt_errno(22);
        return 22;
    }
    let key = unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes();
    if key.is_empty() || key.contains(&b'=') {
        invalid_parameter_noinfo();
        set_crt_errno(22);
        return 22;
    }
    let value = if unsafe { value.read() } == 0 { std::ptr::null() } else { value };
    if unsafe { crate::storage::SetEnvironmentVariableA(name, value) } != 0 {
        0
    } else {
        set_crt_errno(22);
        22
    }
}

#[test]
fn putenv_s_replaces_and_removes_guest_environment_values() {
    let name = c"MEAD_TEST_CRT_PUTENV";
    unsafe {
        assert_eq!(putenv_s(name.as_ptr().cast(), c"first".as_ptr().cast()), 0);
        assert_eq!(std::ffi::CStr::from_ptr(getenv(name.as_ptr())), c"first");
        assert_eq!(putenv_s(c"mead_test_crt_putenv".as_ptr().cast(), c"second".as_ptr().cast()), 0);
        assert_eq!(std::ffi::CStr::from_ptr(getenv(name.as_ptr())), c"second");
        assert_eq!(putenv_s(name.as_ptr().cast(), c"".as_ptr().cast()), 0);
        assert!(getenv(name.as_ptr()).is_null());
    }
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

fn environment_vector(block: &[u16], wide: bool) -> usize {
    let strings = block.split(|&unit| unit == 0)
        .take_while(|entry| !entry.is_empty())
        .map(|entry| {
            if wide {
                alloc_wide_string(entry)
            } else {
                alloc_c_string(String::from_utf16_lossy(entry).as_bytes())
            }
        })
        .collect::<Vec<_>>();
    pointer_vector(&strings)
}

pub(crate) fn current_narrow_environment() -> usize {
    environment_vector(&crate::storage::guest_environment_block(), false)
}

fn initial_environment(wide: bool) -> usize {
    static NARROW: OnceLock<usize> = OnceLock::new();
    static WIDE: OnceLock<usize> = OnceLock::new();
    let slot = if wide { &WIDE } else { &NARROW };
    *slot.get_or_init(|| environment_vector(&crate::storage::guest_environment_block(), wide))
}

pub extern "win64" fn get_initial_narrow_environment() -> *mut *mut c_char {
    initial_environment(false) as *mut *mut c_char
}

pub extern "win64" fn get_initial_wide_environment() -> *mut *mut u16 {
    initial_environment(true) as *mut *mut u16
}

pub extern "win64" fn initialize_narrow_environment() -> i32 {
    let _ = get_initial_narrow_environment();
    0
}

#[test]
fn startup_environment_vector_preserves_unicode_and_terminators() {
    let block: Vec<_> = "A=é\0=C:=C:\\work\0\0".encode_utf16().collect();
    let narrow = environment_vector(&block, false) as *const *const c_char;
    let wide = environment_vector(&block, true) as *const *const u16;
    unsafe {
        for (index, value) in ["A=é", "=C:=C:\\work"].into_iter().enumerate() {
            assert_eq!(std::ffi::CStr::from_ptr(narrow.add(index).read()).to_bytes(), value.as_bytes());
            assert_eq!(rt::wide_to_string(wide.add(index).read()).as_deref(), Some(value));
        }
        assert!(narrow.add(2).read().is_null());
        assert!(wide.add(2).read().is_null());
    }
}

fn configure_argv(mode: i32) -> i32 {
    match mode {
        0 => return 0,
        1 | 2 => {}
        _ => return 22,
    }
    let mut configured = ARGV_CONFIGURATION.lock().unwrap();
    let expand = mode == 2;
    if *configured != Some(expand) {
        let state = startup();
        if expand || configured.is_some() {
            let args = configured_arguments(expand);
            unsafe {
                (state.argv_slot as *mut usize).write(argument_vector(&args, false));
                (state.wargv_slot as *mut usize).write(argument_vector(&args, true));
                (state.argc as *mut i32).write(args.len() as i32);
            }
        }
        *configured = Some(expand);
    }
    0
}

pub extern "win64" fn configure_narrow_argv(mode: i32) -> i32 {
    configure_argv(mode)
}

pub extern "win64" fn configure_wide_argv(mode: i32) -> i32 {
    configure_argv(mode)
}

pub extern "win64" fn initialize_wide_environment() -> i32 {
    let _ = get_initial_wide_environment();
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

static INVALID_PARAMETER_HANDLER: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static THREAD_INVALID_PARAMETER_HANDLER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub extern "win64" fn get_invalid_parameter_handler() -> usize {
    INVALID_PARAMETER_HANDLER.load(Ordering::Relaxed)
}

pub extern "win64" fn set_invalid_parameter_handler(handler: usize) -> usize {
    INVALID_PARAMETER_HANDLER.swap(handler, Ordering::Relaxed)
}

pub extern "win64" fn get_thread_local_invalid_parameter_handler() -> usize {
    THREAD_INVALID_PARAMETER_HANDLER.with(std::cell::Cell::get)
}

pub extern "win64" fn set_thread_local_invalid_parameter_handler(handler: usize) -> usize {
    THREAD_INVALID_PARAMETER_HANDLER.with(|slot| slot.replace(handler))
}

pub extern "win64" fn invalid_parameter(
    expression: *const u16, function: *const u16, file: *const u16, line: u32, reserved: usize,
) {
    let local = get_thread_local_invalid_parameter_handler();
    let handler = if local == 0 { get_invalid_parameter_handler() } else { local };
    if handler != 0 {
        let callback: unsafe extern "win64" fn(*const u16, *const u16, *const u16, u32, usize) =
            unsafe { std::mem::transmute(handler) };
        unsafe { callback(expression, function, file, line, reserved) };
    }
}

pub extern "win64" fn invalid_parameter_noinfo() {
    invalid_parameter(std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, 0);
}

pub const STATUS_INVALID_CRUNTIME_PARAMETER: u32 = 0xc000_0417;

pub extern "win64" fn invalid_parameter_noinfo_noreturn() -> ! {
    invalid_parameter_noinfo();
    terminate_invalid_parameter()
}

pub extern "win64" fn invoke_watson(
    _expression: *const u16, _function: *const u16, _file: *const u16, _line: u32, _reserved: usize,
) -> ! {
    terminate_invalid_parameter()
}

fn terminate_invalid_parameter() -> ! {
    rt::set_guest_exit_code(i64::from(STATUS_INVALID_CRUNTIME_PARAMETER));
    std::process::exit(STATUS_INVALID_CRUNTIME_PARAMETER as i32)
}

#[test]
fn invalid_parameter_noreturn_calls_handler_before_termination() {
    const CHILD: &str = "MEAD_TEST_INVALID_PARAMETER_NORETURN";
    if std::env::var_os(CHILD).is_some() {
        extern "win64" fn handler(_: *const u16, _: *const u16, _: *const u16, _: u32, _: usize) {
            eprintln!("invalid parameter callback");
        }
        set_thread_local_invalid_parameter_handler(handler as *const () as usize);
        invalid_parameter_noinfo_noreturn();
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "ucrt::invalid_parameter_noreturn_calls_handler_before_termination", "--nocapture"])
        .env(CHILD, "1")
        .output().unwrap();
    let expected = STATUS_INVALID_CRUNTIME_PARAMETER as i32;
    let expected = if cfg!(unix) { expected & 0xff } else { expected };
    assert_eq!(output.status.code(), Some(expected));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid parameter callback"));
}

#[test]
fn invalid_parameter_callback_receives_guest_diagnostics() {
    thread_local! {
        static SEEN: std::cell::Cell<Option<(u32, usize)>> = const { std::cell::Cell::new(None) };
    }
    extern "win64" fn handler(_: *const u16, _: *const u16, _: *const u16, line: u32, reserved: usize) {
        SEEN.with(|seen| seen.set(Some((line, reserved))));
    }
    let address = handler as *const () as usize;
    assert_eq!(set_thread_local_invalid_parameter_handler(address), 0);
    assert_eq!(get_thread_local_invalid_parameter_handler(), address);
    invalid_parameter(std::ptr::null(), std::ptr::null(), std::ptr::null(), 8, 42);
    assert_eq!(SEEN.with(std::cell::Cell::get), Some((8, 42)));
    invalid_parameter_noinfo();
    assert_eq!(SEEN.with(std::cell::Cell::get), Some((0, 0)));
    assert_eq!(set_thread_local_invalid_parameter_handler(0), address);
}

thread_local! {
    static CURRENT_EXCEPTION: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CURRENT_EXCEPTION_CONTEXT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub extern "win64" fn current_exception() -> usize {
    CURRENT_EXCEPTION.with(|slot| slot.as_ptr() as usize)
}

pub extern "win64" fn current_exception_context() -> usize {
    CURRENT_EXCEPTION_CONTEXT.with(|slot| slot.as_ptr() as usize)
}

#[test]
fn current_exception_slots_are_independent_per_thread() {
    let record = current_exception() as *mut usize;
    let context = current_exception_context() as *mut usize;
    assert_ne!(record, context);
    unsafe {
        record.write(123);
        context.write(456);
    }
    std::thread::spawn(|| unsafe {
        assert_eq!((current_exception() as *const usize).read(), 0);
        assert_eq!((current_exception_context() as *const usize).read(), 0);
        (current_exception() as *mut usize).write(789);
    }).join().unwrap();
    assert_eq!(current_exception(), record as usize);
    assert_eq!(current_exception_context(), context as usize);
    unsafe {
        assert_eq!(record.replace(0), 123);
        assert_eq!(context.replace(0), 456);
    }
}

#[repr(C)]
pub struct ExceptionData {
    message: *mut c_char,
    owned: u8,
}

pub unsafe extern "win64" fn std_exception_copy(src: *const ExceptionData, dst: *mut ExceptionData) {
    if src.is_null() || dst.is_null() || std::ptr::eq(src, dst) {
        return;
    }
    let ExceptionData { mut message, owned } = unsafe { src.read_unaligned() };
    let copy = owned != 0 && !message.is_null();
    if copy {
        let bytes = unsafe { std::ffi::CStr::from_ptr(message) }.to_bytes_with_nul();
        message = crate::msvcrt::malloc(bytes.len()).cast();
        if !message.is_null() {
            unsafe { message.cast::<u8>().copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        }
    }
    unsafe { dst.write_unaligned(ExceptionData { message, owned: u8::from(copy) }) };
}

pub unsafe extern "win64" fn std_exception_destroy(data: *mut ExceptionData) {
    if data.is_null() {
        return;
    }
    let ExceptionData { message, owned } = unsafe { data.read_unaligned() };
    if owned != 0 && !message.is_null() {
        crate::msvcrt::free(message.cast());
    }
    unsafe { data.write_unaligned(ExceptionData { message: std::ptr::null_mut(), owned: 0 }) };
}

#[test]
fn exception_copy_preserves_borrowed_and_duplicates_owned_messages() {
    let mut source = ExceptionData { message: c"failure".as_ptr().cast_mut(), owned: 0 };
    let mut dest = std::mem::MaybeUninit::<ExceptionData>::uninit();
    unsafe {
        std_exception_copy(&source, dest.as_mut_ptr());
        assert_eq!((*dest.as_ptr()).message, source.message);
        assert_eq!((*dest.as_ptr()).owned, 0);
        source.owned = 1;
        std_exception_copy(&source, dest.as_mut_ptr());
        assert_ne!((*dest.as_ptr()).message, source.message);
        assert_eq!(std::ffi::CStr::from_ptr((*dest.as_ptr()).message), c"failure");
        assert_eq!((*dest.as_ptr()).owned, 1);
        std_exception_destroy(dest.as_mut_ptr());
        assert!((*dest.as_ptr()).message.is_null());
        assert_eq!((*dest.as_ptr()).owned, 0);
    }
}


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

pub unsafe extern "win64" fn stdio_common_vsnwprintf_s(
    _options: u64, dst: *mut u16, capacity: usize, max_count: usize,
    fmt: *const u16, _locale: usize, va: usize,
) -> i32 {
    if dst.is_null() && capacity == 0 && max_count == 0 && !fmt.is_null() {
        return 0;
    }
    if dst.is_null() || capacity == 0 {
        set_crt_errno(22);
        invalid_parameter_noinfo();
        return -1;
    }
    unsafe { dst.write_unaligned(0) };
    let Some(format) = (unsafe { rt::wide_to_string(fmt) }) else {
        set_crt_errno(22);
        invalid_parameter_noinfo();
        return -1;
    };
    let Some(text) = (unsafe { crate::msvcrt::format_printf(&format, va, true) }) else {
        return -1;
    };
    let units: Vec<_> = text.encode_utf16().collect();
    let limit = (capacity - 1).min(max_count);
    if units.len() > limit && max_count != usize::MAX && max_count >= capacity {
        set_crt_errno(34);
        invalid_parameter_noinfo();
        return -1;
    }
    let written = units.len().min(limit);
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), dst, written);
        dst.add(written).write_unaligned(0);
    }
    if written == units.len() { i32::try_from(written).unwrap_or(-1) } else { -1 }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn stdio_common_vfwprintf(
    _options: u64, stream: usize, fmt: *const u16, _locale: usize, va: usize,
) -> i32 {
    let Some(format) = (unsafe { rt::wide_to_string(fmt) }) else {
        set_crt_errno(22);
        return -1;
    };
    let Some(text) = (unsafe { crate::msvcrt::format_printf(&format, va, true) }) else {
        return -1;
    };
    let units: Vec<_> = text.encode_utf16().collect();
    if crate::msvcrt::linux_stdio::write_wide_text(stream, &units) == 0 {
        i32::try_from(units.len()).unwrap_or(-1)
    } else {
        -1
    }
}

#[test]
fn secure_wide_printf_distinguishes_truncation_from_capacity_failure() {
    let format: Vec<_> = "abc%d".encode_utf16().chain([0]).collect();
    let args = [7usize];
    let mut buffer = [0xffffu16; 5];
    let va = args.as_ptr() as usize;
    unsafe {
        assert_eq!(stdio_common_vsnwprintf_s(0, buffer.as_mut_ptr(), 5, 4, format.as_ptr(), 0, va), 4);
        assert_eq!(buffer, [97, 98, 99, 55, 0]);
        assert_eq!(stdio_common_vsnwprintf_s(0, buffer.as_mut_ptr(), 4, usize::MAX, format.as_ptr(), 0, va), -1);
        assert_eq!(&buffer[..4], &[97, 98, 99, 0]);
        assert_eq!(stdio_common_vsnwprintf_s(0, buffer.as_mut_ptr(), 4, 4, format.as_ptr(), 0, va), -1);
        assert_eq!(buffer[0], 0);
    }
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
pub(crate) use descriptors::legacy_io_table;
#[cfg(target_os = "linux")]
pub(crate) mod linux_spawn;
#[cfg(target_os = "linux")]
pub(crate) use descriptors::{clear_descriptor_eof, close_stream_descriptor, descriptor_uses_utf8};
pub use descriptors::{sopen, sopen_s, umask, umask_s, wsopen, wsopen_s};
pub use descriptors::{close_fd, commit_fd, dup, dup2, eof_fd, get_osfhandle, length_fd, length_fd64, open_osfhandle, open_fd, open_wide_fd, pipe_fds, read_fd, write_fd, resize_fd, resize_fd64, seek_fd, seek_fd64, setmode, tell_fd, tell_fd64};

pub extern "win64" fn wpopen(_command: *const u16, _mode: *const u16) -> usize {
    0
}

pub extern "win64" fn pclose(_stream: usize) -> i32 {
    0
}

pub extern "win64" fn getch() -> i32 {
    #[cfg(target_os = "linux")]
    {
        use std::{collections::VecDeque, io::Read, sync::Mutex};
        use crate::kernel32::ConsoleTerminalMode;

        static PENDING: Mutex<VecDeque<u8>> = Mutex::new(VecDeque::new());

        let mut stdin = std::io::stdin().lock();
        let mut pending = PENDING.lock().unwrap();
        if let Some(byte) = pending.pop_front() {
            return i32::from(byte);
        }
        let Ok(_raw) = ConsoleTerminalMode::apply(libc::STDIN_FILENO, 0) else {
            return -1;
        };
        let mut byte = [0];
        if stdin.read_exact(&mut byte).is_err() {
            return -1;
        }
        match byte[0] {
            b'\n' => 13,
            127 => 8,
            27 => {
                if let Ok(_timeout) = ConsoleTerminalMode::with_timeout(libc::STDIN_FILENO, 0, 1) {
                    if stdin.read_exact(&mut byte).is_ok() {
                        pending.push_back(byte[0]);
                        if matches!(byte[0], b'[' | b'O') {
                            while pending.len() < 16 && stdin.read_exact(&mut byte).is_ok() {
                                pending.push_back(byte[0]);
                                if (0x40..=0x7e).contains(&byte[0]) {
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some((prefix, scan)) = console_key(pending.make_contiguous()) {
                    pending.clear();
                    pending.push_back(scan);
                    i32::from(prefix)
                } else {
                    27
                }
            }
            byte => i32::from(byte),
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "msvcrt")]
        unsafe extern "C" {
            #[link_name = "_getch"]
            fn native_getch() -> i32;
        }
        unsafe { native_getch() }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        -1
    }
}

#[cfg(target_os = "linux")]
fn console_key(sequence: &[u8]) -> Option<(u8, u8)> {
    Some(match sequence {
        b"[A" | b"OA" => (224, 72),
        b"[B" | b"OB" => (224, 80),
        b"[C" | b"OC" => (224, 77),
        b"[D" | b"OD" => (224, 75),
        b"[H" | b"OH" | b"[1~" | b"[7~" => (224, 71),
        b"[F" | b"OF" | b"[4~" | b"[8~" => (224, 79),
        b"[2~" => (224, 82),
        b"[3~" => (224, 83),
        b"[5~" => (224, 73),
        b"[6~" => (224, 81),
        b"OP" | b"[11~" => (0, 59),
        b"OQ" | b"[12~" => (0, 60),
        b"OR" | b"[13~" => (0, 61),
        b"OS" | b"[14~" => (0, 62),
        b"[15~" => (0, 63),
        b"[17~" => (0, 64),
        b"[18~" => (0, 65),
        b"[19~" => (0, 66),
        b"[20~" => (0, 67),
        b"[21~" => (0, 68),
        b"[23~" => (0, 133),
        b"[24~" => (0, 134),
        _ => return None,
    })
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn console_key_decodes_navigation_and_function_scan_codes() {
    assert_eq!(console_key(b"[A"), Some((224, 72)));
    assert_eq!(console_key(b"OD"), Some((224, 75)));
    assert_eq!(console_key(b"[24~"), Some((0, 134)));
    assert_eq!(console_key(b""), None);
    assert_eq!(console_key(b"[1;2A"), None);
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

pub(crate) fn set_crt_errno(error: i32) {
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

/// The CRT filters leave exception dispatch to the guest unwind machinery.
pub extern "win64" fn seh_filter_exe(_code: u32, _exception_info: *mut u8) -> i32 {
    0 // EXCEPTION_CONTINUE_SEARCH
}

fn crt_error_text(error: i32) -> std::borrow::Cow<'static, str> {
    let message = match error {
        0 => "No error",
        2 => "No such file or directory",
        5 => "Access denied",
        12 => "Not enough memory",
        13 => "Permission denied",
        22 => "Invalid argument",
        34 => "Result too large",
        42 => "Illegal byte sequence",
        _ => return format!("Unknown error {error}").into(),
    };
    message.into()
}

/// Minimal stable C error text. The returned string is arena-owned.
pub extern "win64" fn strerror(error: i32) -> *mut c_char {
    alloc_c_string(crt_error_text(error).as_bytes()) as *mut c_char
}

pub unsafe extern "win64" fn perror(prefix: *const c_char) {
    use std::io::Write;

    let errno = unsafe { (crate::msvcrt::_errno() as *const i32).read() };
    let message = crt_error_text(errno);
    let mut stderr = std::io::stderr().lock();
    if !prefix.is_null() {
        let prefix = unsafe { std::ffi::CStr::from_ptr(prefix) }.to_bytes();
        if !prefix.is_empty() {
            let _ = stderr.write_all(prefix);
            let _ = stderr.write_all(b": ");
        }
    }
    let _ = writeln!(stderr, "{message}");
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

pub extern "win64" fn lc_collate_cp_func() -> i32 {
    0 // The runtime supports the C locale, with no collating code page.
}

pub extern "win64" fn lock_locales() {
    crate::msvcrt::_lock(crate::msvcrt::LOCALE_LOCK);
}

pub extern "win64" fn unlock_locales() {
    crate::msvcrt::_unlock(crate::msvcrt::LOCALE_LOCK);
}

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
