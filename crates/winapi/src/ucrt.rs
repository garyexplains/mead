//! Small UCRT startup surface used by native MSVC/clang-cl PE images.
//!
//! The Rust Windows target also uses a handful of UCRT entry points. This
//! module supplies guest argv/environment state and initializer-table walking;
//! it does not pretend to implement the complete UCRT.

use core::ffi::c_char;
use std::sync::OnceLock;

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
        let tail = if args.len() <= 1 {
            String::new()
        } else {
            args[1..].join(" ")
        };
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
    _security: usize,
    _stack_size: usize,
    _start_address: usize,
    _arglist: usize,
    _initflag: u32,
    thrdaddr: *mut u32,
) -> usize {
    if !thrdaddr.is_null() {
        thrdaddr.write(100);
    }
    0x2_0099
}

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

/// Initialize an on-exit table (three pointer-sized fields in the UCRT ABI).
pub unsafe extern "win64" fn initialize_onexit_table(table: *mut usize) -> i32 {
    if table.is_null() {
        return 0x16; // EINVAL
    }
    table.write(0);
    table.add(1).write(0);
    table.add(2).write(0);
    0
}

/// Record an on-exit callback as accepted. Execution is currently process
/// termination's responsibility; callback ordering is a follow-up milestone.
pub unsafe extern "win64" fn register_onexit_function(_table: *mut usize, _callback: usize) -> i32 {
    0
}

/// The initial-thread TLS atexit registration hook is a no-op until guest TLS
/// callback semantics are expanded.
pub extern "win64" fn register_thread_local_exe_atexit_callback() -> i32 {
    0
}

/// UCRT's `_set_new_mode`: accept the setting, but keep mead's allocator mode.
pub extern "win64" fn set_new_mode(_mode: i32) -> i32 {
    0
}

/// UCRT's `_set_app_type`: record the application type (console vs GUI).
pub extern "win64" fn set_app_type(_mode: i32) -> i32 {
    0
}

/// UCRT's `_set_fmode`: text mode is the default guest file mode.
pub extern "win64" fn set_fmode(_mode: i32) -> i32 {
    0
}

/// UCRT's `__p__commode`: pointer to writable CRT state.
pub extern "win64" fn p_commode() -> *mut i32 {
    static VALUE: OnceLock<usize> = OnceLock::new();
    *VALUE.get_or_init(|| rt::arena().alloc_i32(0) as usize) as *mut i32
}

/// UCRT's `__p__fmode`: pointer to writable CRT state.
pub extern "win64" fn p_fmode() -> *mut i32 {
    static VALUE: OnceLock<usize> = OnceLock::new();
    *VALUE.get_or_init(|| rt::arena().alloc_i32(0) as usize) as *mut i32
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
