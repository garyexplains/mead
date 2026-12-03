//! Old-style `msvcrt.dll` stubs â€” the CRT startup contract of `calc.exe`.
#![allow(non_snake_case)]
//!
//! The guest's CRT does four things before `main`: type itself to the host
//! (`__set_app_type`), wire math error handling (`__setusermatherr`), run
//! initializer tables (`_initterm`), and ask for a parsed command line
//! (`__wgetmainargs`). We answer all four from mead state.

use mead_rt as rt;
use std::sync::Mutex;
use std::sync::OnceLock;

/// `_commode` â€” CRT global: commit mode for stdio (0 = no commit).
///
/// **Why the arena and not a `static`**: the guest receives the raw address
/// and writes through it. A Rust `static` (even an AtomicU32 one) may be
/// placed in a read-only section by the linker, since LLVM only sees the
/// crate's own atomic ops â€” the guest's pointer-store would fault. Arena
/// allocations are process-lifetime stable AND writable.
static COMMODE: OnceLock<usize> = OnceLock::new();
static FMODE: OnceLock<usize> = OnceLock::new();

/// `_commode` pointer export: guests read (and write) this *int*.
pub fn _commode() -> usize {
    *COMMODE.get_or_init(|| rt::arena().alloc_i32(0) as usize)
}

/// `_fmode` pointer export: guests read (and write) this *int*.
pub fn _fmode() -> usize {
    *FMODE.get_or_init(|| rt::arena().alloc_i32(0x4000) as usize)
}

/// `_wcmdln` pointer export: address of a `wchar_t*` holding the command line.
pub fn _wcmdln_ptr(_dll: &str) -> usize {
    let args = rt::guest_args();
    let cmdline = args.first().cloned().unwrap_or_default();
    let wide: Vec<u16> = cmdline.encode_utf16().collect();
    let line_ptr = rt::arena().alloc_utf16(&wide) as usize;
    rt::arena().alloc_usize(line_ptr) as usize
}

/// The writable MSVCRT narrow command-line pointer global.
pub fn _acmdln_ptr() -> usize {
    static SLOT: OnceLock<usize> = OnceLock::new();
    *SLOT.get_or_init(|| rt::arena().alloc_usize(crate::kernel32::GetCommandLineA() as usize) as usize)
}

static LEGACY_ENVIRONMENT: OnceLock<usize> = OnceLock::new();
static LEGACY_ENVIRONMENT_UPDATE: Mutex<()> = Mutex::new(());

pub(crate) fn initial_environment_slot() -> usize {
    static SLOT: OnceLock<usize> = OnceLock::new();
    *SLOT.get_or_init(|| rt::arena().alloc_usize(crate::ucrt::get_initial_narrow_environment() as usize) as usize)
}

pub(crate) fn environment_slot() -> usize {
    let _update = LEGACY_ENVIRONMENT_UPDATE.lock().unwrap();
    *LEGACY_ENVIRONMENT.get_or_init(|| {
        rt::arena().alloc_usize(crate::ucrt::current_narrow_environment()) as usize
    })
}

pub unsafe extern "win64" fn putenv(assignment: *const u8) -> i32 {
    use crate::ucrt::set_crt_errno;

    if assignment.is_null() {
        set_crt_errno(22);
        return -1;
    }
    let assignment = unsafe { std::ffi::CStr::from_ptr(assignment.cast()) }.to_bytes();
    let Some(separator) = assignment.iter().position(|&byte| byte == b'=').filter(|&index| index != 0) else {
        set_crt_errno(22);
        return -1;
    };
    let name = std::ffi::CString::new(&assignment[..separator]).unwrap();
    let value = std::ffi::CString::new(&assignment[separator + 1..]).unwrap();
    let _update = LEGACY_ENVIRONMENT_UPDATE.lock().unwrap();
    if unsafe { crate::ucrt::putenv_s(name.as_ptr().cast(), value.as_ptr().cast()) } != 0 {
        return -1;
    }
    if let Some(&slot) = LEGACY_ENVIRONMENT.get() {
        let current = crate::ucrt::current_narrow_environment();
        unsafe { (slot as *mut usize).write(current) };
    }
    0
}

pub extern "win64" fn getpid() -> i32 {
    crate::kernel32::GetCurrentProcessId() as i32
}

pub unsafe extern "win64" fn __getmainargs(
    argc: *mut i32,
    argv: *mut *mut *mut std::ffi::c_char,
    env: *mut *mut *mut std::ffi::c_char,
    expand_wildcards: i32,
    startup_info: *mut i32,
) -> i32 {
    if argc.is_null() || argv.is_null() || env.is_null() {
        return 22;
    }
    crate::ucrt::configure_narrow_argv(if expand_wildcards == 0 { 1 } else { 2 });
    unsafe {
        argc.write(crate::ucrt::p_argc().read());
        argv.write(crate::ucrt::p_argv().read());
        env.write(crate::ucrt::get_initial_narrow_environment());
    }
    if !startup_info.is_null() {
        crate::ucrt::set_new_mode(unsafe { startup_info.read_unaligned() });
    }
    0
}

pub unsafe extern "win64" fn __wgetmainargs(
    argc: *mut i32,
    argv: *mut *mut *mut u16,
    env: *mut *mut *mut u16,
    expand_wildcards: i32,
    startup_info: *mut i32,
) -> i32 {
    if argc.is_null() || argv.is_null() || env.is_null() {
        return 22;
    }
    crate::ucrt::configure_wide_argv(if expand_wildcards == 0 { 1 } else { 2 });
    unsafe {
        argc.write(crate::ucrt::p_argc().read());
        argv.write(crate::ucrt::p_wargv().read());
        env.write(crate::ucrt::get_initial_wide_environment());
    }
    if !startup_info.is_null() {
        crate::ucrt::set_new_mode(unsafe { startup_info.read_unaligned() });
    }
    0
}

pub extern "win64" fn terminate_() {
    rt::log!(format_args!("?terminate@@YAXXZ -> abort run"));
    rt::set_guest_exit_code(3);
    std::process::exit(3);
}

/// Exception-handler dispatch: "search continued" on crash paths.
pub extern "win64" fn __C_specific_handler(_a: usize, _b: usize) -> usize {
    1 // EXCEPTION_CONTINUE_SEARCH
}

pub extern "win64" fn __set_app_type(app_type: i32) {
    crate::ucrt::set_app_type(app_type);
    let kind = match app_type {
        1 => "console",
        2 => "GUI",
        _ => "unknown",
    };
    rt::log!(format_args!("msvcrt!__set_app_type(app={kind})"));
}

pub extern "win64" fn __setusermatherr(_handler: usize) {
    rt::log!(format_args!("__setusermatherr(handler=0x{_handler:X})"));
}

pub extern "win64" fn _amsg_exit(code: i32) {
    rt::log!(format_args!(
        "msvcrt!_amsg_exit(code={code}) -> fatal startup failure"
    ));
    rt::set_guest_exit_code(3);
    std::process::exit(3);
}

/// Run normal CRT cleanup and return to the caller.
pub extern "win64" fn _cexit() {
    crate::ucrt::run_thread_local_exe_atexit_callback();
    let callbacks = std::mem::take(&mut *ONEXIT.lock().unwrap());
    for entry in callbacks.into_iter().rev() {
        let callback: unsafe extern "win64" fn() = unsafe { std::mem::transmute(entry) };
        unsafe { callback() };
    }
    fflush(0);
}

/// Return without running normal CRT cleanup.
pub extern "win64" fn _c_exit() {}

pub extern "win64" fn _exit(exit_code: i32) {
    rt::log!(format_args!("msvcrt!_exit(code={exit_code})"));
    rt::set_guest_exit_code(exit_code as i64);
    std::process::exit(exit_code);
}

/// Walk a CRT initializer table, invoking every non-null entry.
pub extern "win64" fn _initterm(start: *mut usize, end: *mut usize) {
    if start.is_null() || end.is_null() {
        return;
    }
    let mut count = 0usize;
    let mut cursor = start;
    unsafe {
        while cursor < end {
            let entry = cursor.read();
            if entry != 0 {
                std::mem::transmute::<usize, extern "win64" fn()>(entry)();
                count += 1;
            }
            cursor = cursor.add(1);
        }
    }
    if count > 0 {
        rt::log!(format_args!("msvcrt!_initterm ran {count} initializers"));
    }
}

pub extern "win64" fn _XcptFilter(_xcode: u64, _info: *mut u8) -> i64 {
    1 // EXCEPTION_CONTINUE_SEARCH
}

#[inline(never)]
pub unsafe extern "win64" fn exit(exit_code: i32) {
    _cexit();
    #[cfg(debug_assertions)]
    if rt::trace_output_enabled() {
        trap_backtrace("msvcrt!exit");
    }
    rt::log!(format_args!("msvcrt!exit(code={exit_code})"));
    rt::set_guest_exit_code(exit_code as i64);
    std::process::exit(exit_code);
}

/// Print a full frame chain at a guest trap. The std backtrace covers host
/// frames; a raw upward stack scan finds the guest return addresses (the
/// manually mapped image is invisible to the module list, so symbolication
/// can't see it — but its addresses are right there on the stack).
#[cfg(debug_assertions)]
pub(crate) fn trap_backtrace(trap: &'static str) {
    let base = rt::guest_image_base();
    let size = rt::guest_image_size();

    // Raw stack scan: values in the guest range are guest return addresses.
    let rsp: usize;
    unsafe {
        std::arch::asm!("mov {}, rsp", out(reg) rsp);
    }
    let mut guest_hits: Vec<(usize, u64)> = Vec::new();
    unsafe {
        for i in 0..1024usize {
            let addr = rsp + i * 8;
            let value = *(addr as *const usize) as u64;
            if base != 0 && value >= base && value < base + size {
                guest_hits.push((addr, value));
                if guest_hits.len() >= 12 {
                    break;
                }
            }
        }
    }

    let bt = std::backtrace::Backtrace::force_capture();
    rt::log!(format_args!(
        "--- backtrace at {trap} (guest base 0x{base:X}, size 0x{size:X}) ---"
    ));
    for (addr, value) in &guest_hits {
        rt::log!(format_args!(
            "  guest-ret [stack 0x{addr:X}] -> guest rva 0x{:X}",
            value - base
        ));
    }
    // Host frame chain, one line each (skip the capture machinery).
    let text = bt.to_string();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("mead::") || trimmed.starts_with("std::sys::backtrace::__rust_begin")
        {
            rt::log!(format_args!("  host: {trimmed}"));
        }
    }
}

pub unsafe extern "win64" fn memset(dst: *mut u8, value: i32, count: usize) -> *mut u8 {
    if !dst.is_null() && count > 0 {
        unsafe {
            std::ptr::write_bytes(dst, value as u8, count);
        }
    }
    dst
}

// --- memcpy family (VCRUNTIME/UCRT/common) ----------------------------

pub unsafe extern "win64" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if !dst.is_null() && !src.is_null() && n > 0 {
        std::ptr::copy(src, dst, n);
    }
    dst
}

pub unsafe extern "win64" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if !dst.is_null() && !src.is_null() && n > 0 {
        std::ptr::copy(src, dst, n);
    }
    dst
}

pub unsafe extern "win64" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    for i in 0..n {
        let (x, y) = (a.add(i).read(), b.add(i).read());
        if x != y {
            return x as i32 - y as i32;
        }
    }
    0
}

// ======================================================================
// diskpart CRT surface: heap, errno, locale, FILE machinery, wchar
// helpers, C++ runtime symbols.
// ======================================================================

pub unsafe extern "win64" fn malloc(size: usize) -> *mut u8 {
    loop {
        let pointer = allocate_malloc(size);
        if !pointer.is_null() {
            return pointer;
        }
        if crate::ucrt::query_new_mode() == 0 || _callnewh(size) == 0 {
            unsafe { (_errno() as *mut i32).write(12) }; // ENOMEM
            return std::ptr::null_mut();
        }
    }
}

fn allocate_malloc(size: usize) -> *mut u8 {
    #[cfg(target_os = "linux")]
    if crate::kernel32::has_commit_limit() {
        return crate::kernel32::HeapAlloc(crate::kernel32::PROCESS_HEAP, 0, size.max(1)) as *mut u8;
    }
    // Cap runaway allocations before requesting host memory.
    const MAX_ALLOC: usize = 256 * 1024 * 1024;
    if size == 0 {
        return rt::arena().alloc_tracked(16, 16);
    }
    if size > MAX_ALLOC {
        rt::log!(format_args!("malloc({size:#X}) refuses oversized request"));
        return std::ptr::null_mut();
    }
    rt::arena().alloc_tracked(size, 16)
}

pub extern "win64" fn free(_ptr: *mut u8) {
    crate::kernel32::HeapFree(crate::kernel32::PROCESS_HEAP, 0, _ptr as usize);
}

#[derive(Clone, Copy)]
struct AlignedAllocation {
    base: usize,
    size: usize,
    alignment: usize,
    offset: usize,
}

static ALIGNED_ALLOCATIONS: std::sync::LazyLock<Mutex<std::collections::HashMap<usize, AlignedAllocation>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

pub unsafe extern "win64" fn _aligned_malloc(size: usize, alignment: usize) -> *mut u8 {
    unsafe { _aligned_offset_malloc(size, alignment, 0) }
}

pub unsafe extern "win64" fn _aligned_offset_malloc(size: usize, alignment: usize, offset: usize) -> *mut u8 {
    if !alignment.is_power_of_two() || (offset != 0 && offset >= size) {
        unsafe { (_errno() as *mut i32).write(22) };
        return std::ptr::null_mut();
    }
    let alignment = alignment.max(std::mem::size_of::<usize>());
    let Some(capacity) = size.max(1).checked_add(alignment - 1) else {
        unsafe { (_errno() as *mut i32).write(12) };
        return std::ptr::null_mut();
    };
    let base = unsafe { malloc(capacity) };
    if base.is_null() {
        return base;
    }
    let adjustment = base.addr().wrapping_add(offset).wrapping_neg() & (alignment - 1);
    let aligned = unsafe { base.add(adjustment) };
    ALIGNED_ALLOCATIONS.lock().unwrap().insert(aligned.addr(), AlignedAllocation {
        base: base.addr(), size, alignment, offset,
    });
    aligned
}

pub unsafe extern "win64" fn _aligned_realloc(address: *mut u8, size: usize, alignment: usize) -> *mut u8 {
    unsafe { _aligned_offset_realloc(address, size, alignment, 0) }
}

pub unsafe extern "win64" fn _aligned_offset_realloc(
    address: *mut u8, size: usize, alignment: usize, offset: usize,
) -> *mut u8 {
    if address.is_null() {
        return unsafe { _aligned_offset_malloc(size, alignment, offset) };
    }
    let old = ALIGNED_ALLOCATIONS.lock().unwrap().get(&address.addr()).copied();
    let Some(old) = old else {
        unsafe { (_errno() as *mut i32).write(22) };
        return std::ptr::null_mut();
    };
    if size == 0 {
        _aligned_free(address);
        return std::ptr::null_mut();
    }
    if !alignment.is_power_of_two() || old.alignment != alignment.max(std::mem::size_of::<usize>())
        || old.offset != offset
    {
        unsafe { (_errno() as *mut i32).write(22) };
        return std::ptr::null_mut();
    }
    let replacement = unsafe { _aligned_offset_malloc(size, alignment, offset) };
    if !replacement.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(address, replacement, old.size.min(size)) };
        _aligned_free(address);
    }
    replacement
}

pub extern "win64" fn _aligned_free(address: *mut u8) {
    if address.is_null() {
        return;
    }
    let allocation = ALIGNED_ALLOCATIONS.lock().unwrap().remove(&address.addr());
    if let Some(allocation) = allocation {
        free(allocation.base as *mut u8);
    }
}

#[test]
fn aligned_realloc_preserves_the_prefix_and_the_old_block_on_failure() {
    unsafe {
        let pointer = _aligned_offset_malloc(12, 64, 3);
        assert!(!pointer.is_null());
        assert_eq!((pointer.addr() + 3) % 64, 0);
        std::ptr::copy_nonoverlapping(b"mead".as_ptr(), pointer, 4);
        assert!(_aligned_offset_realloc(pointer, usize::MAX, 64, 3).is_null());
        assert_eq!(std::slice::from_raw_parts(pointer, 4), b"mead");
        assert!(_aligned_offset_realloc(pointer, 24, 128, 3).is_null());
        let resized = _aligned_offset_realloc(pointer, 24, 64, 3);
        assert!(!resized.is_null());
        assert_eq!((resized.addr() + 3) % 64, 0);
        assert_eq!(std::slice::from_raw_parts(resized, 4), b"mead");
        assert!(_aligned_offset_realloc(resized, 0, 64, 3).is_null());
        assert!(!ALIGNED_ALLOCATIONS.lock().unwrap().contains_key(&resized.addr()));
        let plain = _aligned_realloc(std::ptr::null_mut(), 7, 32);
        assert!(!plain.is_null());
        assert_eq!(plain.addr() % 32, 0);
        _aligned_free(plain);
    }
}

pub extern "win64" fn _msize(pointer: usize) -> usize {
    if let Some(size) = crate::kernel32::heap_block_size(pointer) {
        return size;
    }
    unsafe { (_errno() as *mut i32).write(22) }; // EINVAL
    usize::MAX
}

/// `operator delete` — same leak-pool story.
pub extern "win64" fn operator_delete(pointer: *mut u8) { free(pointer); }

pub extern "win64" fn _errno() -> usize {
    thread_local! {
        static ERRNO: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    }
    ERRNO.with(|value| value.as_ptr() as usize)
}

pub extern "win64" fn __doserrno() -> *mut u32 {
    thread_local! {
        static DOS_ERRNO: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    DOS_ERRNO.with(std::cell::Cell::as_ptr)
}

/// Parse a Windows long, which is 32 bits even in a 64-bit process.
pub unsafe extern "win64" fn strtol(input: *const u8, end: *mut *const u8, base: i32) -> i32 {
    let (value, negative) = unsafe { parse_long(input, end, base, 1 << 31) };
    let limit = i32::MAX as u128 + u128::from(negative);
    if value > limit {
        unsafe { (_errno() as *mut i32).write(34) }; // ERANGE
        return if negative { i32::MIN } else { i32::MAX };
    }
    if negative { (value as i32).wrapping_neg() } else { value as i32 }
}

pub unsafe extern "win64" fn strtoul(input: *const u8, end: *mut *const u8, base: i32) -> u32 {
    let (value, negative) = unsafe { parse_long(input, end, base, u128::from(u32::MAX)) };
    if value > u128::from(u32::MAX) {
        unsafe { (_errno() as *mut i32).write(34) }; // ERANGE
        return u32::MAX;
    }
    if negative { (value as u32).wrapping_neg() } else { value as u32 }
}

pub unsafe extern "win64" fn strtoll(input: *const u8, end: *mut *const u8, base: i32) -> i64 {
    let (value, negative) = unsafe { parse_long(input, end, base, 1 << 63) };
    if value > i64::MAX as u128 + u128::from(negative) {
        unsafe { (_errno() as *mut i32).write(34) };
        return if negative { i64::MIN } else { i64::MAX };
    }
    if negative { (value as i64).wrapping_neg() } else { value as i64 }
}

pub unsafe extern "win64" fn strtoull(input: *const u8, end: *mut *const u8, base: i32) -> u64 {
    let (value, negative) = unsafe { parse_long(input, end, base, u128::from(u64::MAX)) };
    if value > u128::from(u64::MAX) {
        unsafe { (_errno() as *mut i32).write(34) };
        return u64::MAX;
    }
    if negative { (value as u64).wrapping_neg() } else { value as u64 }
}

unsafe fn parse_long(input: *const u8, end: *mut *const u8, base: i32, limit: u128) -> (u128, bool) {
    if !end.is_null() {
        unsafe { end.write_unaligned(input) };
    }
    if input.is_null() || (base != 0 && !(2..=36).contains(&base)) {
        unsafe { (_errno() as *mut i32).write(22) }; // EINVAL
        return (0, false);
    }

    let mut cursor = input;
    while matches!(unsafe { cursor.read() }, b' ' | b'\t'..=b'\r') {
        cursor = unsafe { cursor.add(1) };
    }
    let sign = unsafe { cursor.read() };
    let negative = sign == b'-';
    if matches!(sign, b'+' | b'-') {
        cursor = unsafe { cursor.add(1) };
    }

    let mut radix = base as u32;
    if unsafe { cursor.read() } == b'0' {
        if matches!(radix, 0 | 16)
            && matches!(unsafe { cursor.add(1).read() }, b'x' | b'X')
            && unsafe { cursor.add(2).read() }.is_ascii_hexdigit()
        {
            cursor = unsafe { cursor.add(2) };
            radix = 16;
        } else if radix == 0 {
            radix = 8;
        }
    }
    if radix == 0 {
        radix = 10;
    }

    let digits = cursor;
    let mut value = 0_u128;
    while let Some(digit) = char::from(unsafe { cursor.read() }).to_digit(radix) {
        value = (value * u128::from(radix) + u128::from(digit)).min(limit + 1);
        cursor = unsafe { cursor.add(1) };
    }
    if cursor == digits {
        return (0, false);
    }
    if !end.is_null() {
        unsafe { end.write_unaligned(cursor) };
    }
    (value, negative)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn strtof(input: *const u8, end: *mut *const u8) -> f32 {
    unsafe extern "C" {
        #[link_name = "strtof"]
        fn host_strtof(input: *const u8, end: *mut *const u8) -> f32;
    }
    unsafe { parse_host_float(input, end, host_strtof) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn strtod(input: *const u8, end: *mut *const u8) -> f64 {
    unsafe extern "C" {
        #[link_name = "strtod"]
        fn host_strtod(input: *const u8, end: *mut *const u8) -> f64;
    }
    unsafe { parse_host_float(input, end, host_strtod) }
}

#[cfg(target_os = "linux")]
unsafe fn parse_host_float<T: Default>(
    input: *const u8,
    end: *mut *const u8,
    parse: unsafe extern "C" fn(*const u8, *mut *const u8) -> T,
) -> T {
    unsafe extern "C" {
        fn __errno_location() -> *mut i32;
    }
    if input.is_null() {
        unsafe { (_errno() as *mut i32).write(22) };
        return T::default();
    }
    let errno = unsafe { __errno_location() };
    let old = unsafe { errno.replace(0) };
    let result = unsafe { parse(input, end) };
    let error = unsafe { errno.replace(old) };
    if error != 0 {
        unsafe { (_errno() as *mut i32).write(error) };
    }
    result
}

const SIGABRT: i32 = 22;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

static SIGNAL_HANDLERS: Mutex<[usize; 23]> = Mutex::new([SIG_DFL; 23]);

thread_local! {
    static EXCEPTION_HANDLERS: std::cell::Cell<[usize; 3]> =
        const { std::cell::Cell::new([SIG_DFL; 3]) };
}

fn update_signal(signal: i32, replacement: impl FnOnce(usize) -> usize) -> Option<usize> {
    let local_index = match signal {
        4 => 0,  // SIGILL
        8 => 1,  // SIGFPE
        11 => 2, // SIGSEGV
        2 | 15 | 21 | SIGABRT => {
            let mut handlers = SIGNAL_HANDLERS.lock().unwrap();
            let previous = handlers[signal as usize];
            handlers[signal as usize] = replacement(previous);
            return Some(previous);
        }
        _ => return None,
    };
    Some(EXCEPTION_HANDLERS.with(|handlers| {
        let mut slots = handlers.get();
        let previous = slots[local_index];
        slots[local_index] = replacement(previous);
        handlers.set(slots);
        previous
    }))
}

pub extern "win64" fn signal(number: i32, handler: usize) -> usize {
    if matches!(handler, SIG_DFL | SIG_IGN | 5..) && handler != usize::MAX {
        if let Some(previous) = update_signal(number, |_| handler) {
            return previous;
        }
    }
    unsafe { (_errno() as *mut i32).write(22) };
    usize::MAX
}

fn take_signal(number: i32) -> Option<usize> {
    update_signal(number, |handler| if handler == SIG_IGN { SIG_IGN } else { SIG_DFL })
}

fn call_signal_handler(number: i32, handler: usize) {
    if handler > SIG_IGN {
        if number == 8 {
            let callback: unsafe extern "win64" fn(i32, i32) =
                unsafe { std::mem::transmute(handler) };
            unsafe { callback(number, 0x8c) }; // _FPE_EXPLICITGEN
        } else {
            let callback: unsafe extern "win64" fn(i32) =
                unsafe { std::mem::transmute(handler) };
            unsafe { callback(number) };
        }
    }
}

pub extern "win64" fn raise(number: i32) -> i32 {
    let Some(handler) = take_signal(number) else {
        unsafe { (_errno() as *mut i32).write(22) };
        return -1;
    };
    if handler == SIG_DFL {
        std::process::exit(3);
    }
    call_signal_handler(number, handler);
    0
}

#[test]
fn explicit_crt_signals_reset_handlers_and_preserve_ignore() {
    use std::sync::atomic::{AtomicI32, Ordering};
    static OBSERVED: AtomicI32 = AtomicI32::new(0);
    extern "win64" fn handler(number: i32, reason: i32) {
        OBSERVED.store(number * 256 + reason, Ordering::Relaxed);
    }
    assert_eq!(signal(8, handler as *const () as usize), SIG_DFL);
    assert_eq!(raise(8), 0);
    assert_eq!(OBSERVED.load(Ordering::Relaxed), 8 * 256 + 0x8c);
    assert_eq!(signal(8, SIG_IGN), SIG_DFL);
    assert_eq!(raise(8), 0);
    assert_eq!(signal(8, SIG_DFL), SIG_IGN);
    assert_eq!(signal(100, SIG_IGN), usize::MAX);
    assert_eq!(raise(100), -1);
}

/// The UCRT default abort path terminates the process with exit status 3.
pub extern "win64" fn abort() -> ! {
    if let Some(handler) = take_signal(SIGABRT) {
        call_signal_handler(SIGABRT, handler);
    }
    rt::log!(format_args!("msvcrt!abort -> exit(3)"));
    std::process::exit(3)
}

pub unsafe extern "win64" fn _wassert(expression: *const u16, file: *const u16, line: u32) -> ! {
    use std::io::Write;

    let expression = unsafe { rt::wide_to_string(expression) }.unwrap_or_else(|| "(null)".into());
    let file = unsafe { rt::wide_to_string(file) }.unwrap_or_else(|| "(null)".into());
    let _ = writeln!(
        std::io::stderr(),
        "Assertion failed: {expression}, file {file}, line {line}\n"
    );
    abort()
}

#[test]
fn wide_assertion_reports_diagnostics_and_exits() {
    const CHILD: &str = "MEAD_TEST_WIDE_ASSERT";
    if std::env::var_os(CHILD).is_some() {
        let expression: Vec<u16> = "é == 0".encode_utf16().chain([0]).collect();
        let file: Vec<u16> = "sample.c".encode_utf16().chain([0]).collect();
        unsafe { _wassert(expression.as_ptr(), file.as_ptr(), 17) };
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "msvcrt::wide_assertion_reports_diagnostics_and_exits"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Assertion failed: é == 0, file sample.c, line 17"));
}

pub unsafe extern "win64" fn setlocale(category: i32, locale: *const u8) -> *const u8 {
    if !(0..=5).contains(&category) {
        return std::ptr::null();
    }
    if !locale.is_null()
        && !matches!(unsafe { std::ffi::CStr::from_ptr(locale.cast()) }.to_bytes(), b"" | b"C" | b"POSIX")
    {
        return std::ptr::null();
    }
    c"C".as_ptr().cast()
}

pub unsafe extern "win64" fn wsetlocale(category: i32, locale: *const u16) -> *const u16 {
    let locale = unsafe { rt::wide_to_string(locale) };
    let locale = match locale.as_deref() {
        None => std::ptr::null(),
        Some("") => c"".as_ptr(),
        Some("C") => c"C".as_ptr(),
        Some("POSIX") => c"POSIX".as_ptr(),
        _ => return std::ptr::null(),
    };
    static C: [u16; 2] = [b'C' as u16, 0];
    if unsafe { setlocale(category, locale.cast()) }.is_null() {
        std::ptr::null()
    } else {
        C.as_ptr()
    }
}

#[repr(C)]
struct LocaleConvention {
    narrow: [&'static u8; 10],
    monetary_flags: [u8; 8],
    wide: [&'static u16; 8],
}

const fn c_locale_convention(unavailable: u8) -> LocaleConvention {
    let mut narrow = [&b"\0"[0]; 10];
    narrow[0] = &b".\0"[0];
    let mut wide = [&[0u16][0]; 8];
    wide[0] = &[46u16, 0][0];
    LocaleConvention { narrow, monetary_flags: [unavailable; 8], wide }
}

static UNSIGNED_LCONV: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub extern "win64" fn localeconv() -> *const u8 {
    static SIGNED: LocaleConvention = c_locale_convention(127);
    static UNSIGNED: LocaleConvention = c_locale_convention(255);
    let locale = if UNSIGNED_LCONV.load(std::sync::atomic::Ordering::Relaxed) {
        &UNSIGNED
    } else {
        &SIGNED
    };
    std::ptr::from_ref(locale).cast()
}

pub extern "win64" fn initialize_lconv_for_unsigned_char() -> i32 {
    UNSIGNED_LCONV.store(true, std::sync::atomic::Ordering::Relaxed);
    0
}

pub extern "win64" fn mb_cur_max() -> i32 {
    // setlocale currently accepts only the single-byte C locale.
    1
}

#[test]
fn c_locale_convention_has_windows_layout_and_stable_strings() {
    let convention = unsafe { &*localeconv().cast::<LocaleConvention>() };
    assert_eq!(std::mem::offset_of!(LocaleConvention, monetary_flags), 80);
    assert_eq!(std::mem::offset_of!(LocaleConvention, wide), 88);
    assert_eq!(*convention.narrow[0], b'.');
    assert_eq!(*convention.narrow[1], 0);
    assert_eq!(*convention.wide[0], 46);
    assert_eq!(mb_cur_max(), 1);
    assert_eq!(initialize_lconv_for_unsigned_char(), 0);
    assert_eq!(unsafe { (*localeconv().cast::<LocaleConvention>()).monetary_flags }, [255; 8]);
}

pub extern "win64" fn setvbuf(_file: usize, _buffer: *mut u8, _mode: i32, _size: usize) -> i32 {
    0
}

pub(crate) const LOCALE_LOCK: i32 = 19;

// Critical-section ownership is keyed by address. These distinct static
// bytes supply stable keys without allocating guest-visible structures.
static CRT_LOCK_KEYS: [u8; 48] = [0; 48];

fn crt_lock_key(index: i32) -> Option<*mut u8> {
    CRT_LOCK_KEYS.get(index as usize).map(|key| std::ptr::from_ref(key).cast_mut())
}

pub extern "win64" fn _lock(index: i32) {
    if let Some(key) = crt_lock_key(index) {
        crate::kernel32::EnterCriticalSection(key);
    }
}

pub extern "win64" fn _unlock(index: i32) {
    if let Some(key) = crt_lock_key(index) {
        crate::kernel32::LeaveCriticalSection(key);
    }
}

#[test]
fn crt_numbered_locks_are_recursive_and_independent() {
    const INDEX: i32 = 47;
    _lock(INDEX);
    _lock(INDEX);
    _unlock(INDEX);
    std::thread::spawn(|| {
        let key = crt_lock_key(INDEX).unwrap();
        let other = crt_lock_key(INDEX - 1).unwrap();
        assert_eq!(crate::kernel32::TryEnterCriticalSection(key), 0);
        assert_eq!(crate::kernel32::TryEnterCriticalSection(other), 1);
        crate::kernel32::LeaveCriticalSection(other);
    }).join().unwrap();
    _unlock(INDEX);
    std::thread::spawn(|| {
        let key = crt_lock_key(INDEX).unwrap();
        assert_eq!(crate::kernel32::TryEnterCriticalSection(key), 1);
        crate::kernel32::LeaveCriticalSection(key);
    }).join().unwrap();
}

static ONEXIT: Mutex<Vec<usize>> = Mutex::new(Vec::new());

pub extern "win64" fn _onexit(function: usize) -> usize {
    if function != 0 {
        ONEXIT.lock().unwrap().push(function);
    }
    function
}

pub extern "win64" fn atexit(function: usize) -> i32 {
    if function == 0 {
        return -1;
    }
    _onexit(function);
    0
}

pub unsafe extern "win64" fn __dllonexit(
    function: usize,
    begin: *mut usize,
    end: *mut usize,
) -> usize {
    if begin.is_null() || end.is_null() {
        return 0;
    }
    let _lock = ONEXIT.lock().unwrap();
    let first = unsafe { begin.read_unaligned() };
    let last = unsafe { end.read_unaligned() };
    let stride = size_of::<usize>();
    if first == 0 || last < first || first % stride != 0 || last % stride != 0 {
        return 0;
    }
    let used = last - first;
    let Some(bytes) = used.checked_add(stride) else { return 0 };
    let address = realloc(first, bytes);
    if address == 0 {
        return 0;
    }
    unsafe {
        ((address + used) as *mut usize).write(function);
        begin.write_unaligned(address);
        end.write_unaligned(address + bytes);
    }
    function
}

// --- scalar conversions --------------------------------------------

pub unsafe extern "win64" fn _wtoi(text: *const u16) -> i32 {
    parse_i64_wide(text).map(|v| v as i32).unwrap_or(0)
}

pub unsafe extern "win64" fn _wtol(text: *const u16) -> i32 {
    parse_i64_wide(text).map(|v| v as i32).unwrap_or(0)
}

pub unsafe extern "win64" fn _wtoi64(text: *const u16) -> i64 {
    parse_i64_wide(text).unwrap_or(0)
}

/// `_wcstoui64`: parse unsigned, report end mid-string.
pub unsafe extern "win64" fn _wcstoui64(text: *const u16, end: *mut *mut u16, _base: i32) -> u64 {
    let (value, consumed) = parse_u64_wide_scanning(text);
    if !end.is_null() {
        *end = text.add(consumed) as *mut u16;
    }
    value
}

pub unsafe extern "win64" fn wcstol(text: *const u16, end: *mut *mut u16, _base: i32) -> i32 {
    let (value, consumed) = parse_u64_wide_scanning(text);
    if !end.is_null() {
        *end = text.add(consumed) as *mut u16;
    }
    (value as i64) as i32
}

pub unsafe extern "win64" fn wcstoul(text: *const u16, end: *mut *mut u16, _base: i32) -> u32 {
    let (value, consumed) = parse_u64_wide_scanning(text);
    if !end.is_null() {
        *end = text.add(consumed) as *mut u16;
    }
    value as u32
}

/// Signed decimal parse (`_wtoi` family).
unsafe fn parse_i64_wide(text: *const u16) -> Option<i64> {
    if text.is_null() {
        return None;
    }
    let mut units: Vec<u16> = Vec::new();
    let mut i = 0;
    loop {
        let unit = text.add(i).read();
        if unit == 0 || units.len() >= 256 {
            break;
        }
        units.push(unit);
        i += 1;
    }
    let text = String::from_utf16_lossy(&units);
    let trimmed = text.trim_start_matches(char::is_whitespace);
    let trimmed = trimmed
        .strip_prefix('+')
        .or(trimmed.strip_prefix('-'))
        .unwrap_or(trimmed);
    trimmed.parse::<i64>().ok()
}

/// Unsigned parse with sign/whitespace skip; returns `(value, chars_consumed)`.
unsafe fn parse_u64_wide_scanning(text: *const u16) -> (u64, usize) {
    if text.is_null() {
        return (0, 0);
    }
    let mut i = 0usize;
    // Skip leading whitespace.
    while i < 256 {
        let unit = text.add(i).read();
        if unit == 0 || !matches!(unit, 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20) {
            break;
        }
        i += 1;
    }
    let mut negative = false;
    if i < 256 {
        let unit = text.add(i).read();
        if unit == b'+' as u16 {
            i += 1;
        } else if unit == b'-' as u16 {
            negative = true;
            i += 1;
        }
    }
    let mut digits: u64 = 0;
    let mut consumed = i;
    while consumed < 256 {
        let unit = text.add(consumed).read();
        if !(0x30..=0x39).contains(&unit) {
            break;
        }
        digits = digits.wrapping_mul(10).wrapping_add((unit - 0x30) as u64);
        consumed += 1;
    }
    (
        if negative {
            digits.wrapping_neg()
        } else {
            digits
        },
        consumed,
    )
}

pub unsafe extern "win64" fn _ltow(value: u32, dst: *mut u16, radix: i32) -> *mut u16 {
    write_radix(value as u64, radix, dst)
}

pub unsafe extern "win64" fn _ultow(value: u32, dst: *mut u16, radix: i32) -> *mut u16 {
    write_radix(value as u64, radix, dst)
}

pub unsafe extern "win64" fn _ui64tow(value: u64, dst: *mut u16, radix: i32) -> *mut u16 {
    write_radix(value, radix, dst)
}

unsafe fn write_radix(value: u64, radix: i32, dst: *mut u16) -> *mut u16 {
    if dst.is_null() {
        return dst;
    }
    let text = match radix {
        8 => format!("{value:o}"),
        16 => format!("{value:X}"),
        _ => format!("{value}"),
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    for (i, w) in units.iter().enumerate() {
        dst.add(i).write(*w);
    }
    dst.add(units.len()).write(0);
    dst
}

// --- wchar helpers ---------------------------------------------------

/// A NUL-terminated wide string as lossy text (length-capped for hostile ptrs).
unsafe fn wide_text(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut out = String::new();
    for i in 0..(1 << 20) {
        let unit = ptr.add(i).read();
        if unit == 0 {
            break;
        }
        out.push(char::from_u32(unit as u32).unwrap_or('\u{FFFD}'));
    }
    out
}

/// Read `n` code units (or until NUL) from a pointer.
unsafe fn wide_units(ptr: *const u16, max: usize) -> Vec<u16> {
    let mut out = Vec::new();
    for i in 0..max {
        let unit = ptr.add(i).read();
        if unit == 0 {
            break;
        }
        out.push(unit);
    }
    out
}

pub unsafe extern "win64" fn _wcsicmp(a: *const u16, b: *const u16) -> i32 {
    let (a, b) = (wide_text(a), wide_text(b));
    match a.to_lowercase().cmp(&b.to_lowercase()) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

pub unsafe extern "win64" fn _wcsnicmp(a: *const u16, b: *const u16, n: usize) -> i32 {
    let units_a: String = wide_text(a)
        .chars()
        .take(n)
        .collect::<String>()
        .to_lowercase();
    let units_b: String = wide_text(b)
        .chars()
        .take(n)
        .collect::<String>()
        .to_lowercase();
    match units_a.cmp(&units_b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

pub unsafe extern "win64" fn _wcsupr(text: *mut u16) -> *mut u16 {
    if text.is_null() {
        return text;
    }
    let original = wide_text(text);
    let units: Vec<u16> = original.to_uppercase().encode_utf16().collect();
    for (i, w) in units.iter().enumerate() {
        text.add(i).write(*w);
    }
    text.add(units.len()).write(0);
    text
}

pub unsafe extern "win64" fn wcschr(text: *const u16, unit: i32) -> *mut u16 {
    if text.is_null() {
        return std::ptr::null_mut();
    }
    let units = wide_units(text, 1 << 20);
    let needle = unit as u16;
    for (idx, &u) in units.iter().enumerate() {
        if u == needle {
            return text.add(idx) as *mut u16;
        }
    }
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn wcsrchr(text: *const u16, unit: i32) -> *mut u16 {
    let units = wide_units(text, 1 << 20);
    for start in (0..units.len()).rev() {
        if units[start] == unit as u16 {
            return text.add(start) as *mut u16;
        }
    }
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn strstr(text: *const u8, needle: *const u8) -> *const u8 {
    let needle = unsafe { std::ffi::CStr::from_ptr(needle.cast()) }.to_bytes();
    if needle.is_empty() {
        return text;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_bytes();
    bytes.windows(needle.len()).position(|window| window == needle)
        .map_or(std::ptr::null(), |offset| unsafe { text.add(offset) })
}

pub unsafe extern "win64" fn wcsstr(text: *const u16, needle: *const u16) -> *mut u16 {
    if needle.is_null() {
        return std::ptr::null_mut();
    }
    let needle_text = wide_text(needle);
    if needle_text.is_empty() {
        return text as *mut u16;
    }
    let haystack = wide_text(text);
    match haystack.find(&needle_text) {
        Some(char_idx) => {
            // map char index to a unit index by re-encoding the prefix
            let prefix_units: Vec<u16> = haystack[..char_idx].encode_utf16().collect();
            text.add(prefix_units.len()) as *mut u16
        }
        None => std::ptr::null_mut(),
    }
}

pub unsafe extern "win64" fn wcspbrk(text: *const u16, chars: *const u16) -> *mut u16 {
    let set = wide_text(chars);
    for (idx, unit) in wide_units(text, 1 << 20).iter().enumerate() {
        match char::from_u32(*unit as u32) {
            Some(ch) if set.contains(ch) => return text.add(idx) as *mut u16,
            _ => {}
        }
    }
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn wcsspn(text: *const u16, chars: *const u16) -> usize {
    let set: std::collections::HashSet<char> = wide_text(chars).chars().collect();
    wide_units(text, 1 << 20)
        .iter()
        .take_while(|&&unit| set.contains(&char::from_u32(unit as u32).unwrap_or('\u{FFFD}')))
        .count()
}

// --- ctype ------------------------------------------------------------

pub extern "win64" fn iswalnum(value: i32) -> i32 {
    i32::from(iswalpha(value) != 0 || iswdigit(value) != 0)
}

pub extern "win64" fn iswctype(unit: u16, mask: u16) -> i32 {
    if unit == u16::MAX {
        return 0; // WEOF
    }
    let mut flags = 0;
    unsafe { crate::kernel32::GetStringTypeW(1, &unit, 1, &mut flags) };
    i32::from(flags & mask)
}

pub extern "win64" fn iswalpha(c: i32) -> i32 {
    (c >= 0 && char::is_alphabetic(char::from_u32(c as u32).unwrap_or('\u{FFFD}'))) as i32
}

pub extern "win64" fn iswdigit(c: i32) -> i32 {
    (c >= 0 && char::from_u32(c as u32).is_some_and(|ch| ch.is_ascii_digit())) as i32
}

pub unsafe extern "win64" fn wcscmp(mut a: *const u16, mut b: *const u16) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    loop {
        let ca = a.read();
        let cb = b.read();
        if ca != cb || ca == 0 {
            return (ca as i32) - (cb as i32);
        }
        a = a.add(1);
        b = b.add(1);
    }
}

pub unsafe extern "win64" fn wcsnlen(s: *const u16, max_len: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < max_len && s.add(len).read() != 0 {
        len += 1;
    }
    len
}

pub unsafe extern "win64" fn wcsncmp(mut a: *const u16, mut b: *const u16, mut n: usize) -> i32 {
    if a.is_null() || b.is_null() || n == 0 {
        return 0;
    }
    while n > 0 {
        let ca = a.read();
        let cb = b.read();
        if ca != cb || ca == 0 {
            return (ca as i32) - (cb as i32);
        }
        a = a.add(1);
        b = b.add(1);
        n -= 1;
    }
    0
}

pub unsafe extern "win64" fn _wcslwr(str_in: *mut u16) -> *mut u16 {
    if str_in.is_null() {
        return std::ptr::null_mut();
    }
    let mut p = str_in;
    loop {
        let u = p.read();
        if u == 0 {
            break;
        }
        if let Some(ch) = char::from_u32(u as u32) {
            p.write(ch.to_lowercase().next().unwrap_or(ch) as u16);
        }
        p = p.add(1);
    }
    str_in
}

pub extern "win64" fn towlower(c: i32) -> i32 {
    let ch = char::from_u32(c as u32).unwrap_or('\u{FFFD}');
    ch.to_lowercase().next().unwrap_or(ch) as i32
}

pub extern "win64" fn iswspace(c: i32) -> i32 {
    (c >= 0 && char::from_u32(c as u32).is_some_and(|ch| ch.is_whitespace())) as i32
}

pub extern "win64" fn iswxdigit(c: i32) -> i32 {
    (c >= 0 && char::from_u32(c as u32).is_some_and(|ch| ch.is_ascii_hexdigit())) as i32
}

pub extern "win64" fn calloc(num: usize, size: usize) -> usize {
    let Some(total) = num.checked_mul(size) else {
        return 0;
    };
    #[cfg(target_os = "linux")]
    if crate::kernel32::has_commit_limit() {
        return crate::kernel32::HeapAlloc(crate::kernel32::PROCESS_HEAP, 0, total);
    }
    if total == 0 {
        return 0;
    }
    let ptr = rt::arena().alloc_tracked(total, 16);
    unsafe {
        std::ptr::write_bytes(ptr, 0, total);
    }
    ptr as usize
}

pub extern "win64" fn realloc(ptr: usize, size: usize) -> usize {
    crate::kernel32::HeapReAlloc(crate::kernel32::PROCESS_HEAP, 0, ptr, size)
}

pub extern "win64" fn feof(_file: usize) -> i32 {
    #[cfg(target_os = "linux")]
    return linux_stdio::eof(_file).unwrap_or(0);
    #[cfg(not(target_os = "linux"))]
    1
}

pub extern "win64" fn ferror(_file: usize) -> i32 {
    #[cfg(target_os = "linux")]
    return linux_stdio::error(_file).unwrap_or(0);
    #[cfg(not(target_os = "linux"))]
    0
}

pub extern "win64" fn fflush(_file: usize) -> i32 {
    #[cfg(target_os = "linux")]
    return linux_stdio::flush(_file).unwrap_or(0);
    #[cfg(not(target_os = "linux"))]
    0
}

pub extern "win64" fn fgets(_buf: *mut u8, _max_count: i32, _file: usize) -> *mut u8 {
    #[cfg(target_os = "linux")]
    return linux_stdio::gets(_buf, _max_count, _file);
    #[cfg(not(target_os = "linux"))]
    std::ptr::null_mut()
}

pub unsafe extern "win64" fn _time32(dest: *mut u32) -> u32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1_795_000_000);
    if !dest.is_null() {
        dest.write(secs);
    }
    secs
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn rand_s(output: *mut u32) -> i32 {
    if !output.is_null() {
        unsafe { output.write_unaligned(0) };
        if unsafe { crate::prng::system_random(output.cast(), size_of::<u32>()) } {
            return 0;
        }
    }
    unsafe { (_errno() as *mut i32).write(22) };
    22
}

static RAND_SEED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

pub extern "win64" fn srand(seed: u32) {
    RAND_SEED.store(seed.max(1), std::sync::atomic::Ordering::SeqCst);
}

pub extern "win64" fn rand() -> i32 {
    let prev = RAND_SEED.load(std::sync::atomic::Ordering::SeqCst);
    let next = prev.wrapping_mul(214_013).wrapping_add(2_531_011);
    RAND_SEED.store(next, std::sync::atomic::Ordering::SeqCst);
    ((next >> 16) & 0x7FFF) as i32
}

pub unsafe extern "win64" fn _ultoa(val: u32, dst: *mut u8, radix: i32) -> *mut u8 {
    let _ = _ultoa_s(val, dst, 64, radix);
    dst
}

pub unsafe extern "win64" fn _ultoa_s(val: u32, dst: *mut u8, size: usize, radix: i32) -> i32 {
    if dst.is_null() || size == 0 {
        return 22; // EINVAL
    }
    let s = match radix {
        16 => format!("{val:x}"),
        8 => format!("{val:o}"),
        2 => format!("{val:b}"),
        _ => format!("{val}"),
    };
    let bytes = s.as_bytes();
    let take = bytes.len().min(size - 1);
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, take);
    dst.add(take).write(0);
    0
}

pub unsafe extern "win64" fn qsort(base: *mut u8, num: usize, width: usize, compare: usize) {
    if base.is_null() || num <= 1 || width == 0 || compare == 0 {
        return;
    }
    let cmp: unsafe extern "win64" fn(*const u8, *const u8) -> i32 = std::mem::transmute(compare);
    let mut temp = vec![0u8; width];
    for i in 1..num {
        let mut j = i;
        while j > 0 {
            let prev = base.add((j - 1) * width);
            let curr = base.add(j * width);
            if cmp(prev, curr) <= 0 {
                break;
            }
            std::ptr::copy_nonoverlapping(prev, temp.as_mut_ptr(), width);
            std::ptr::copy_nonoverlapping(curr, prev, width);
            std::ptr::copy_nonoverlapping(temp.as_ptr(), curr, width);
            j -= 1;
        }
    }
}

pub extern "win64" fn towupper(c: i32) -> i32 {
    let ch = char::from_u32(c as u32).unwrap_or('\u{FFFD}');
    ch.to_uppercase().next().unwrap_or(ch) as i32
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_stdio;

// --- FILE machinery ------------------------------------------------------

// Convention: FILE ids are arena-record addresses: the three standards live
// at a stable trio; nothing else opens successfully until the storage
// milestone. `fgetwc` drives the shared input queue fed by host stdin.

/// Guest-readable legacy FILE objects for stdin, stdout, and stderr.
pub fn std_files() -> [usize; 3] {
    static FILES: std::sync::OnceLock<[usize; 3]> = std::sync::OnceLock::new();
    *FILES.get_or_init(|| {
        const STRIDE: usize = 48; // x64 legacy MSVCRT _iobuf
        let base = rt::arena().alloc_usize_array(3 * STRIDE / size_of::<usize>()) as usize;
        std::array::from_fn(|index| {
            let address = base + index * STRIDE;
            unsafe {
                (address as *mut u8).write_bytes(0, STRIDE);
                ((address + 28) as *mut i32).write(index as i32); // _file
            }
            address
        })
    })
}

pub extern "win64" fn _isatty(fd: i32) -> i32 {
    use std::io::IsTerminal;

    i32::from(match fd {
        0 => std::io::stdin().is_terminal(),
        1 => std::io::stdout().is_terminal(),
        2 => std::io::stderr().is_terminal(),
        _ => false,
    })
}

pub extern "win64" fn __iob_func() -> usize {
    std_files()[0]
}

pub unsafe extern "win64" fn _wfopen(path: *const u16, _mode: *const u16) -> usize {
    let path_text = rt::wide_to_string(path).unwrap_or_default();
    let lower = path_text.to_ascii_lowercase();
    if lower.ends_with("conin$") {
        rt::log!(format_args!("_wfopen({path_text:?}) -> console input"));
        return std_files()[0];
    }
    if lower.ends_with("conout$") {
        rt::log!(format_args!("_wfopen({path_text:?}) -> console output"));
        return std_files()[1];
    }
    #[cfg(target_os = "linux")]
    return linux_stdio::open(&path_text, &rt::wide_to_string(_mode).unwrap_or_default());
    #[cfg(not(target_os = "linux"))]
    0
}

pub extern "win64" fn fclose(_file: usize) -> i32 {
    #[cfg(target_os = "linux")]
    return linux_stdio::close(_file).unwrap_or(0);
    #[cfg(not(target_os = "linux"))]
    0
}

const WEOF: i32 = -1;

/// Feeding the guest console input via host stdin lazily, one line at a time.
static INPUT_QUEUE: Mutex<std::collections::VecDeque<i32>> =
    Mutex::new(std::collections::VecDeque::new());

#[cfg(target_os = "linux")]
pub(super) fn push_console_wide_char(unit: u16) {
    INPUT_QUEUE.lock().unwrap().push_front(i32::from(unit));
}

pub unsafe extern "win64" fn getwc(stream: usize) -> u16 {
    unsafe { fgetwc(stream) as u16 }
}

pub unsafe extern "win64" fn fgetwc(_file: usize) -> i32 {
    #[cfg(target_os = "linux")]
    if let Some(unit) = linux_stdio::get_unicode_char(_file)
        .or_else(|| linux_stdio::get_disk_wide_char(_file))
    {
        return unit;
    }
    #[cfg(target_os = "linux")]
    if !linux_stdio::is_console_stream(_file, 0) {
        linux_stdio::set_errno(22);
        return WEOF;
    }
    let mut queue = INPUT_QUEUE.lock().unwrap();
    if queue.is_empty() {
        rt::log!(format_args!("msvcrt!fgetwc waiting for host input"));
        match mead_console::read_line_stdin() {
            Some(units) => {
                rt::log!(format_args!(
                    "msvcrt!fgetwc received {:?}",
                    String::from_utf16_lossy(&units)
                ));
                for unit in units {
                    queue.push_back(unit as i32);
                }
                queue.push_back(b'\n' as i32);
            }
            None => return WEOF,
        }
    }
    let value = queue.pop_front().unwrap_or(WEOF);
    if value == WEOF || value == b'\n' as i32 {
        rt::log!(format_args!("msvcrt!fgetwc -> {value}"));
    }
    value
}

// narrow/wide scan formatting: `swscanf` with up to four conversion slots ---
// the x64 ABI covers exactly four args beyond (src, fmt) in registers, which
// covers the practical patterns.

pub unsafe extern "win64" fn swscanf(
    src: *const u16,
    fmt: *const u16,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) -> i32 {
    let text = wide_text(src);
    let fmt_text = wide_text(fmt);
    rt::log!(format_args!("swscanf(src={text:?}, fmt={fmt_text:?})"));
    convert_scan(&text, &fmt_text, [a, b, c, d].into_iter(), true, false)
}

/// Tiny scanf: `%s` `%d` `%x` `%c`, literal chars; returns matches. The x64
/// register ABI carries four conversion slots beyond `(src, fmt)`, which
/// covers the practical patterns (Space + digits, `list disk`, …).
pub(crate) unsafe fn convert_scan(
    text: &str, fmt: &str, mut args: impl Iterator<Item = usize>, wide: bool, secure: bool,
) -> i32 {
    let mut matched = 0;
    let mut pos = 0usize; // byte cursor into `text` (always at a char boundary)
    let bytes = text.as_bytes();
    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
    };

    let mut fmt_chars = fmt.chars().peekable();
    while let Some(c) = fmt_chars.next() {
        if c != '%' {
            if c == ' ' {
                skip_ws(&mut pos);
            } else if c.is_ascii() {
                if pos < bytes.len() && bytes[pos] == c as u8 {
                    pos += 1;
                } else {
                    break;
                }
            } else {
                break; // multi-byte literals unsupported in phase 1
            }
            continue;
        }

        // Parse the spec after '%': 'l'/'h'/'w' modifiers, then the letter.
        let mut saw_l = false;
        let spec;
        loop {
            match fmt_chars.peek().copied() {
                Some('l') => {
                    saw_l = true;
                    fmt_chars.next();
                }
                Some('h') | Some('w') => {
                    fmt_chars.next();
                }
                Some(m @ ('s' | 'S' | 'd' | 'i' | 'u' | 'x' | 'X' | 'c' | 'C')) => {
                    spec = m;
                    fmt_chars.next();
                    break;
                }
                _ => {
                    spec = ' ';
                    break;
                }
            }
        }
        if spec == ' ' {
            break; // '%' with no usable spec
        }

        if secure && matches!(spec, 's' | 'S' | 'c' | 'C') {
            break;
        }
        let Some(slot) = args.next().filter(|&slot| slot != 0) else { break };
        skip_ws(&mut pos);
        match spec {
            's' | 'S' => {
                let start = pos;
                while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if start == pos {
                    break;
                }
                if saw_l || spec == 'S' {
                    write_token_as_wide(slot, &text[start..pos]);
                } else {
                    // Narrow string store (raw bytes + NUL).
                    for (i, byte) in text[start..pos].bytes().enumerate() {
                        (slot as *mut u8).add(i).write(byte);
                    }
                    (slot as *mut u8).add(pos - start).write(0);
                }
                matched += 1;
            }
            'd' | 'i' | 'u' => {
                let start = pos;
                if pos < bytes.len() && (bytes[pos] == b'-' || bytes[pos] == b'+') {
                    pos += 1;
                }
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                let Ok(value) = text[start..pos].parse::<i64>() else {
                    break;
                };
                (slot as *mut i32).write(value as i32);
                matched += 1;
            }
            'x' | 'X' => {
                if pos + 1 < bytes.len()
                    && bytes[pos] == b'0'
                    && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X')
                {
                    pos += 2;
                }
                let start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_hexdigit() {
                    pos += 1;
                }
                if start == pos {
                    break;
                }
                let token = &text[start..pos];
                (slot as *mut u32).write(u64::from_str_radix(token, 16).unwrap_or(0) as u32);
                matched += 1;
            }
            'c' | 'C' => {
                if pos >= text.len() {
                    break;
                }
                let ch = text[pos..].chars().next().unwrap_or('\u{FFFD}');
                if wide || saw_l || spec == 'C' {
                    (slot as *mut u16).write(ch as u16);
                } else {
                    (slot as *mut u8).write(bytes[pos]);
                }
                pos += ch.len_utf8();
                matched += 1;
            }
            _ => break,
        }
    }
    matched
}

/// Write a token as NUL-terminated wide text into the guest slot.
unsafe fn write_token_as_wide(slot: usize, token: &str) {
    let units: Vec<u16> = token.encode_utf16().collect();
    for (i, w) in units.iter().enumerate() {
        (slot as *mut u16).add(i).write(*w);
    }
    (slot as *mut u16).add(units.len()).write(0);
}

// --- C++ runtime symbols ---------------------------------------------

const CXX_WHAT_FALLBACK: &str = "mead: msvcrt exception stub";

pub unsafe extern "win64" fn exception_ctor_str(this: *mut u8, what: *const u8) -> *mut u8 {
    let text = if what.is_null() {
        CXX_WHAT_FALLBACK.to_string()
    } else {
        let mut bytes = Vec::new();
        for i in 0..1024 {
            let byte = what.add(i).read();
            if byte == 0 {
                break;
            }
            bytes.push(byte);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    exception_set_what(this, &text)
}

pub unsafe extern "win64" fn exception_ctor_str_int(
    this: *mut u8,
    what: *const u8,
    _no_ref: i32,
) -> *mut u8 {
    exception_ctor_str(this, what)
}

pub unsafe extern "win64" fn exception_ctor_copy(this: *mut u8, source: *const u8) -> *mut u8 {
    if this.is_null() || source.is_null() {
        return this;
    }
    // Copy the what-pointer slot (this+8).
    let what = ((source as *mut usize).add(1)).read();
    (this as *mut usize).add(1).write(what);
    this
}

pub extern "win64" fn exception_dtor(_this: *mut u8) {}

/// `?what@exception@@UEBAPEBDXZ` — the stored string pointer at this+8.
pub unsafe extern "win64" fn exception_what(this: *const u8) -> *const u8 {
    if this.is_null() {
        return std::ptr::null();
    }
    let slot = (this as *mut usize).add(1).read();
    if slot == 0 {
        std::ptr::null()
    } else {
        slot as *const u8
    }
}

pub extern "win64" fn type_info_dtor(_this: *mut u8) {}
pub extern "win64" fn operator_delete_sym(_ptr: *mut u8) {}
pub extern "win64" fn _purecall() -> i32 {
    rt::log!(format_args!("_purecall -> guest bug"));
    rt::set_guest_exit_code(3);
    std::process::exit(3);
}

static NEW_HANDLER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub extern "win64" fn _set_new_handler(handler: usize) -> usize {
    NEW_HANDLER.swap(handler, std::sync::atomic::Ordering::AcqRel)
}

pub extern "win64" fn _query_new_handler() -> usize {
    NEW_HANDLER.load(std::sync::atomic::Ordering::Acquire)
}

pub extern "win64" fn _callnewh(size: usize) -> i32 {
    let handler = _query_new_handler();
    if handler == 0 {
        return 0;
    }
    let handler: unsafe extern "win64" fn(usize) -> i32 = unsafe { std::mem::transmute(handler) };
    unsafe { handler(size) }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_eh;

#[cfg(target_os = "linux")]
pub(crate) use linux_eh::{__CxxFrameHandler3, __CxxFrameHandler4};

/// Frame handlers: "not our frame" so foreign frames keep unwinding.
#[cfg(not(target_os = "linux"))]
pub extern "win64" fn __CxxFrameHandler3(_a: usize, _b: usize, _c: usize, _d: usize) -> usize {
    0
}

#[cfg(not(target_os = "linux"))]
pub extern "win64" fn __CxxFrameHandler4(_a: usize, _b: usize, _c: usize, _d: usize) -> usize {
    0
}

pub extern "win64" fn _CxxThrowException(_object: *mut u8, _info: *const u8) -> ! {
    eprintln!("error: unhandled or unsupported guest C++ exception");
    rt::set_guest_exit_code(3);
    std::process::exit(3);
}

pub unsafe extern "win64" fn _vsnwprintf(
    dst: *mut u16,
    count: usize,
    fmt: *const u16,
    va: usize,
) -> i32 {
    let format_text = if fmt.is_null() {
        String::new()
    } else {
        wide_text(fmt)
    };
    rt::log!(format_args!(
        "msvcrt!_vsnwprintf(count={count}, fmt={format_text:?}, va=0x{va:X})"
    ));
    if dst.is_null() || fmt.is_null() {
        return -1;
    }
    // On Win64, `va_list` is a pointer into the caller's 8-byte argument
    // slots. The guest calls this via a varargs wrapper which passes the
    // address of the homed R9 slot; it is NOT the SysV gp_offset/fp_offset
    // structure. Read exactly as many slots as the format consumes.
    let Some(text) = (unsafe { format_printf(&format_text, va, true) }) else {
        return -1;
    };
    rt::log!(format_args!(
        "msvcrt!_vsnwprintf rendered {} chars: {:?}", text.encode_utf16().count(),
        text.chars().take(160).collect::<String>()
    ));
    let units: Vec<u16> = text.encode_utf16().collect();
    let take = units.len().min(count);
    for (i, w) in units.iter().take(take).enumerate() {
        dst.add(i).write(*w);
    }
    if count > 0 && take < count {
        dst.add(take).write(0);
    }
    if units.len() > count && count > 0 {
        -1
    } else {
        take as i32
    }
}

unsafe fn narrow_text(ptr: *const u8, max: usize, wide: bool) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut bytes = Vec::new();
    for i in 0..max.min(1024) {
        let byte = unsafe { ptr.add(i).read() };
        if byte == 0 {
            break;
        }
        bytes.push(byte);
    }
    if wide {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        bytes.into_iter().map(char::from).collect()
    }
}

/// Return guest narrow bytes without converting a DOS/OEM character to UTF-8.
#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn vfprintf(stream: usize, format: *const u8, arguments: usize) -> i32 {
    let Some(bytes) = (unsafe { format_narrow_printf(format, arguments) }) else {
        return -1;
    };
    linux_stdio::write_text(stream, &bytes).unwrap_or(-1)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "win64" fn vprintf(format: *const u8, arguments: usize) -> i32 {
    unsafe { vfprintf(std_files()[1], format, arguments) }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "win64" fn vsprintf(output: *mut u8, format: *const u8, arguments: usize) -> i32 {
    unsafe { crate::ucrt::stdio_common_vsprintf(0, output, usize::MAX, format, 0, arguments) }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "win64" fn vfwprintf(stream: usize, format: *const u16, arguments: usize) -> i32 {
    unsafe { crate::ucrt::stdio_common_vfwprintf(0, stream, format, 0, arguments) }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global mead_msvcrt_fprintf",
    "mead_msvcrt_fprintf:",
    "mov [rsp + 24], r8",
    "mov [rsp + 32], r9",
    "lea r8, [rsp + 24]",
    "jmp {vfprintf}",
    ".global mead_msvcrt_printf",
    "mead_msvcrt_printf:",
    "mov [rsp + 16], rdx",
    "mov [rsp + 24], r8",
    "mov [rsp + 32], r9",
    "lea rdx, [rsp + 16]",
    "jmp {vprintf}",
    ".global mead_msvcrt_sprintf",
    "mead_msvcrt_sprintf:",
    "mov [rsp + 24], r8",
    "mov [rsp + 32], r9",
    "lea r8, [rsp + 24]",
    "jmp {vsprintf}",
    ".global mead_msvcrt_fwprintf",
    "mead_msvcrt_fwprintf:",
    "mov [rsp + 24], r8",
    "mov [rsp + 32], r9",
    "lea r8, [rsp + 24]",
    "jmp {vfwprintf}",
    ".global mead_msvcrt_snwprintf",
    "mead_msvcrt_snwprintf:",
    "mov [rsp + 32], r9",
    "lea r9, [rsp + 32]",
    "jmp {vsnwprintf}",
    vfprintf = sym vfprintf,
    vprintf = sym vprintf,
    vsprintf = sym vsprintf,
    vfwprintf = sym vfwprintf,
    vsnwprintf = sym _vsnwprintf,
);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "win64" {
    pub fn mead_msvcrt_fprintf(stream: usize, format: *const u8) -> i32;
    pub fn mead_msvcrt_printf(format: *const u8) -> i32;
    pub fn mead_msvcrt_sprintf(output: *mut u8, format: *const u8) -> i32;
    pub fn mead_msvcrt_fwprintf(stream: usize, format: *const u16) -> i32;
    pub fn mead_msvcrt_snwprintf(output: *mut u16, count: usize, format: *const u16) -> i32;
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[test]
fn legacy_fprintf_reads_register_and_stack_arguments() {
    let path = std::env::temp_dir().join(format!("mead-legacy-fprintf-{}", std::process::id()));
    let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let stream = unsafe { linux_stdio::fopen(name.as_ptr().cast(), c"wb".as_ptr().cast()) };
    assert_ne!(stream, 0);
    type Call = unsafe extern "win64" fn(usize, *const u8, i32, *const u8, i32) -> i32;
    let call: Call = unsafe { std::mem::transmute(mead_msvcrt_fprintf as *const ()) };
    let result = unsafe {
        call(stream, c"%d:%s:%x".as_ptr().cast(), 42, c"text".as_ptr().cast(), 255)
    };
    assert_eq!(fclose(stream), 0);
    let written = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(written, b"42:text:ff");
    assert_eq!(result, 10);
}

pub(crate) unsafe fn format_narrow_printf(fmt: *const u8, va: usize) -> Option<Vec<u8>> {
    if fmt.is_null() {
        return None;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(fmt.cast()) }.to_bytes();
    let format: String = bytes.iter().copied().map(char::from).collect();
    let text = unsafe { format_printf(&format, va, false) }?;
    Some(text.chars().map(|ch| u8::try_from(ch as u32).unwrap_or(b'?')).collect())
}

pub(crate) unsafe fn format_printf(fmt: &str, va: usize, wide: bool) -> Option<String> {
    unsafe { format_printf_with(fmt, wide, false, |index, _| {
        (va != 0).then(|| (va as *const u64).add(index).read_unaligned())
    }) }
}

#[cfg(target_os = "linux")]
pub unsafe fn format_printf32(fmt: &str, va: u32, wide: bool) -> Option<String> {
    let mut slot = va as usize as *const u32;
    unsafe { format_printf_with(fmt, wide, true, |_, double| {
        if slot.is_null() {
            return None;
        }
        let value = if double { slot.cast::<u64>().read_unaligned() } else { u64::from(slot.read_unaligned()) };
        slot = slot.add(if double { 2 } else { 1 });
        Some(value)
    }) }
}

unsafe fn format_printf_with(
    fmt: &str, wide: bool, x86: bool, mut read: impl FnMut(usize, bool) -> Option<u64>,
) -> Option<String> {
    const MAX_FIELD: usize = 4096;

    let mut out = String::new();
    let mut index = 0;
    let mut next = |double| {
        if index == 64 {
            return None;
        }
        let value = read(index, double);
        index += 1;
        value
    };
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }

        let mut left_align = false;
        let mut zero_pad = false;
        let mut alternate = false;
        let mut sign = None;
        while let Some(&flag @ ('-' | '0' | '#' | '+' | ' ')) = chars.peek() {
            chars.next();
            left_align |= flag == '-';
            zero_pad |= flag == '0';
            alternate |= flag == '#';
            if flag == '+' || flag == ' ' && sign.is_none() {
                sign = Some(flag);
            }
        }
        let width = if chars.peek() == Some(&'*') {
            chars.next();
            let width = next(false)? as i32;
            left_align |= width < 0;
            width.unsigned_abs() as usize
        } else {
            printf_field(&mut chars)?
        };
        let precision = if chars.peek() == Some(&'.') {
            chars.next();
            if chars.peek() == Some(&'*') {
                chars.next();
                usize::try_from(next(false)? as i32).ok()
            } else {
                Some(printf_field(&mut chars)?)
            }
        } else {
            None
        };
        if width > MAX_FIELD || precision.is_some_and(|value| value > MAX_FIELD) {
            return None;
        }

        let modifier =
            chars.next_if(|ch| matches!(ch, 'h' | 'l' | 'w' | 'j' | 'z' | 't' | 'L' | 'I'));
        let long_long = match modifier {
            Some('l') => chars.next_if_eq(&'l').is_some(),
            Some('h') => {
                chars.next_if_eq(&'h');
                false
            }
            Some('I') if chars.next_if_eq(&'3').is_some() => {
                chars.next_if_eq(&'2')?;
                false
            }
            Some('I') => {
                if chars.next_if_eq(&'6').is_some() {
                    chars.next_if_eq(&'4')?;
                    true
                } else {
                    !x86
                }
            }
            Some('j') => true,
            Some('z' | 't') => !x86,
            _ => false,
        };
        let spec = chars.next()?;
        let floating = matches!(spec, 'f' | 'F' | 'e' | 'E' | 'g' | 'G');
        let slot = next(floating || long_long && matches!(spec, 'd' | 'i' | 'u' | 'x' | 'X' | 'o'))?;
        let mut formatted = match spec {
            's' | 'S' => {
                let string_wide = match modifier {
                    Some('h') => false,
                    Some('l' | 'w') => true,
                    _ => wide == (spec == 's'),
                };
                if string_wide {
                    let ptr = slot as *const u16;
                    match precision {
                        Some(limit) if !ptr.is_null() => {
                            String::from_utf16_lossy(&wide_units(ptr, limit))
                        }
                        _ => wide_text(ptr),
                    }
                } else {
                    narrow_text(slot as *const u8, precision.unwrap_or(1024), wide)
                }
            }
            'd' | 'i' => {
                let value = if long_long {
                    slot as i64
                } else {
                    i64::from(slot as i32)
                };
                value.to_string()
            }
            'u' | 'x' | 'X' | 'o' => {
                let value = if long_long {
                    slot as u64
                } else {
                    u64::from(slot as u32)
                };
                match spec {
                    'x' if alternate && value != 0 => format!("0x{value:x}"),
                    'X' if alternate && value != 0 => format!("0X{value:X}"),
                    'o' if alternate && value != 0 => format!("0{value:o}"),
                    'x' => format!("{value:x}"),
                    'X' => format!("{value:X}"),
                    'o' => format!("{value:o}"),
                    _ => value.to_string(),
                }
            }
            'p' => format!("{slot:X}"),
            'c' | 'C' => {
                let char_wide = match modifier {
                    Some('h') => false,
                    Some('l' | 'w') => true,
                    _ => wide == (spec == 'c'),
                };
                let unit = if char_wide { (slot & 0xffff) as u32 } else { (slot & 0xff) as u32 };
                char::from_u32(unit).map(|ch| ch.to_string()).unwrap_or_default()
            }
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' => {
                printf_float(f64::from_bits(slot as u64), spec, precision.unwrap_or(6), alternate)
            }
            _ => return None,
        };
        if let Some(sign) = sign.filter(|_| {
            matches!(spec, 'd' | 'i' | 'f' | 'F' | 'e' | 'E' | 'g' | 'G')
                && !formatted.starts_with('-')
        }) {
            formatted.insert(0, sign);
        }
        let length = if wide { formatted.encode_utf16().count() } else { formatted.chars().count() };
        let padding = width.saturating_sub(length);
        if left_align {
            out.push_str(&formatted);
            out.extend(std::iter::repeat_n(' ', padding));
        } else if zero_pad {
            let prefix = if formatted.starts_with(['-', '+', ' ']) {
                1
            } else if alternate && matches!(spec, 'x' | 'X') && formatted.len() >= 2
                && formatted.as_bytes()[1].eq_ignore_ascii_case(&b'x')
            {
                2
            } else {
                0
            };
            out.push_str(&formatted[..prefix]);
            out.extend(std::iter::repeat_n('0', padding));
            out.push_str(&formatted[prefix..]);
        } else {
            out.extend(std::iter::repeat_n(' ', padding));
            out.push_str(&formatted);
        }
    }
    Some(out)
}

fn printf_field(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<usize> {
    let mut field = 0usize;
    while let Some(digit) = chars.next_if(|ch| ch.is_ascii_digit()) {
        field = field
            .checked_mul(10)?
            .checked_add(digit as usize - '0' as usize)?;
    }
    Some(field)
}

fn printf_float(value: f64, spec: char, precision: usize, alternate: bool) -> String {
    let mut text = if !value.is_finite() {
        value.to_string().to_ascii_lowercase()
    } else if spec.eq_ignore_ascii_case(&'f') {
        format!("{value:.precision$}")
    } else {
        let general = spec.eq_ignore_ascii_case(&'g');
        let decimals = if general {
            precision.saturating_sub(1)
        } else {
            precision
        };
        let scientific = format!("{value:.decimals$e}");
        let (mantissa, exponent) = scientific.split_once('e').unwrap();
        let exponent: i32 = exponent.parse().unwrap();
        if general && exponent >= -4 && exponent <= decimals as i32 {
            let decimals = (decimals as i32 - exponent) as usize;
            let fixed = format!("{value:.decimals$}");
            if alternate {
                fixed
            } else {
                trim_float_zeros(&fixed).to_owned()
            }
        } else {
            let mantissa = if general && !alternate {
                trim_float_zeros(mantissa)
            } else {
                mantissa
            };
            format!("{mantissa}e{exponent:+03}")
        }
    };
    if alternate && value.is_finite() && !text.contains('.') {
        let decimal = text.find('e').unwrap_or(text.len());
        text.insert(decimal, '.');
    }
    if spec.is_ascii_uppercase() {
        text.make_ascii_uppercase();
    }
    text
}

fn trim_float_zeros(text: &str) -> &str {
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        text
    }
}

/// The common `exception_set_what` build for the C++ constructors.
unsafe fn exception_set_what(this: *mut u8, text: &str) -> *mut u8 {
    if this.is_null() {
        return this;
    }
    let slot = rt::arena().alloc_usize(0);
    let bytes = text.as_bytes();
    let data = rt::arena().alloc_bytes_aligned(bytes.len() + 1, 1);
    for (i, b) in bytes.iter().enumerate() {
        data.add(i).write(*b);
    }
    data.add(bytes.len()).write(0);
    slot.write(data as usize);
    (this as *mut usize).add(1).write(slot as usize);
    this
}

#[cfg(test)]
mod formatting_tests {
    use super::_vsnwprintf;

    #[test]
    fn vsnwprintf_walks_win64_homed_argument_slots() {
        let format: Vec<u16> = "%d.%d.%d.%d".encode_utf16().chain([0]).collect();
        let args = [10usize, 0, 26100, 1150];
        let mut output = [0u16; 64];
        let written = unsafe {
            _vsnwprintf(
                output.as_mut_ptr(),
                output.len(),
                format.as_ptr(),
                args.as_ptr() as usize,
            )
        };
        assert_eq!(written, 15);
        assert_eq!(
            String::from_utf16_lossy(&output[..written as usize]),
            "10.0.26100.1150"
        );
    }

    #[test]
    fn vsnwprintf_formats_wide_string_arguments() {
        let format: Vec<u16> = "On computer: %s\r\n".encode_utf16().chain([0]).collect();
        let computer: Vec<u16> = "MEAD".encode_utf16().chain([0]).collect();
        let args = [computer.as_ptr() as usize];
        let mut output = [0u16; 64];
        let written = unsafe {
            _vsnwprintf(
                output.as_mut_ptr(),
                output.len(),
                format.as_ptr(),
                args.as_ptr() as usize,
            )
        };
        assert_eq!(
            String::from_utf16_lossy(&output[..written as usize]),
            "On computer: MEAD\r\n"
        );
    }

    #[test]
    fn vsnwprintf_formats_hs_as_a_narrow_string() {
        let format: Vec<u16> = "%hs".encode_utf16().chain([0]).collect();
        let value = b"WilError\0";
        let args = [value.as_ptr() as usize];
        let mut output = [0u16; 32];
        let written = unsafe {
            _vsnwprintf(
                output.as_mut_ptr(),
                output.len(),
                format.as_ptr(),
                args.as_ptr() as usize,
            )
        };
        assert_eq!(
            String::from_utf16_lossy(&output[..written as usize]),
            "WilError"
        );
    }
}

pub extern "win64" fn iscntrl(value: i32) -> i32 {
    i32::from(matches!(value, 0..=31 | 127))
}

pub extern "win64" fn isspace(value: i32) -> i32 {
    i32::from(matches!(value, 9..=13 | 32))
}

pub extern "win64" fn isalnum(value: i32) -> i32 {
    i32::from(u8::try_from(value).is_ok_and(|value| value.is_ascii_alphanumeric()))
}

pub extern "win64" fn islower(value: i32) -> i32 {
    i32::from(matches!(value, 97..=122))
}

pub extern "win64" fn isupper(value: i32) -> i32 {
    i32::from(matches!(value, 65..=90))
}

pub extern "win64" fn isalpha(value: i32) -> i32 {
    i32::from(u8::try_from(value).is_ok_and(|value| value.is_ascii_alphabetic()))
}

pub extern "win64" fn isdigit(value: i32) -> i32 {
    i32::from(matches!(value, 48..=57))
}

pub extern "win64" fn isprint(value: i32) -> i32 {
    i32::from(matches!(value, 32..=126))
}

pub extern "win64" fn isgraph(value: i32) -> i32 {
    i32::from(u8::try_from(value).is_ok_and(|byte| byte.is_ascii_graphic()))
}

pub unsafe extern "win64" fn atoi(text: *const u8) -> i32 {
    unsafe { strtol(text, std::ptr::null_mut(), 10) }
}

pub unsafe extern "win64" fn _atoi64(text: *const u8) -> i64 {
    unsafe { strtoll(text, std::ptr::null_mut(), 10) }
}

pub unsafe extern "win64" fn strnlen(text: *const u8, max: usize) -> usize {
    (0..max).find(|&i| unsafe { text.add(i).read() == 0 }).unwrap_or(max)
}

pub unsafe extern "win64" fn strncat(dest: *mut u8, src: *const u8, max: usize) -> *mut u8 {
    let tail = unsafe { dest.add(strlen(dest)) };
    let count = unsafe { strnlen(src, max) };
    unsafe {
        if count != 0 {
            std::ptr::copy_nonoverlapping(src, tail, count);
        }
        tail.add(count).write(0);
    }
    dest
}

pub extern "win64" fn isxdigit(value: i32) -> i32 {
    i32::from(u8::try_from(value).is_ok_and(|value| value.is_ascii_hexdigit()))
}

pub unsafe extern "win64" fn _strnicmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    unsafe { compare_narrow(a, b, count, true) }
}

pub unsafe extern "win64" fn _strupr(text: *mut u8) -> *mut u8 {
    let len = unsafe { strlen(text) };
    unsafe { std::slice::from_raw_parts_mut(text, len) }.make_ascii_uppercase();
    text
}

pub unsafe extern "win64" fn _strlwr(text: *mut u8) -> *mut u8 {
    let len = unsafe { strlen(text) };
    unsafe { std::slice::from_raw_parts_mut(text, len) }.make_ascii_lowercase();
    text
}

pub unsafe extern "win64" fn strncpy(dest: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    if count != 0 {
        let len = unsafe { strnlen(src, count) };
        unsafe {
            std::ptr::copy_nonoverlapping(src, dest, len);
            dest.add(len).write_bytes(0, count - len);
        }
    }
    dest
}

pub extern "win64" fn ispunct(value: i32) -> i32 {
    i32::from(u8::try_from(value).is_ok_and(|value| value.is_ascii_punctuation()))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn atof(input: *const u8) -> f64 {
    unsafe { strtod(input, std::ptr::null_mut()) }
}

pub extern "win64" fn labs(value: i32) -> i32 {
    value.wrapping_abs()
}

pub unsafe extern "win64" fn strspn(text: *const u8, accept: *const u8) -> usize {
    let mut count = 0;
    loop {
        let byte = unsafe { text.add(count).read() };
        if byte == 0 || unsafe { strchr(accept, byte.into()) }.is_null() {
            return count;
        }
        count += 1;
    }
}

thread_local! {
    static STRTOK_NEXT: std::cell::Cell<*mut u8> = const { std::cell::Cell::new(std::ptr::null_mut()) };
}

pub unsafe extern "win64" fn strtok(text: *mut u8, delimiters: *const u8) -> *mut u8 {
    STRTOK_NEXT.with(|next| {
        let text = if text.is_null() { next.get() } else { text };
        if text.is_null() || delimiters.is_null() {
            return std::ptr::null_mut();
        }
        let token = unsafe { text.add(strspn(text, delimiters)) };
        if unsafe { token.read() } == 0 {
            next.set(std::ptr::null_mut());
            return std::ptr::null_mut();
        }
        let end = unsafe { token.add(strcspn(token, delimiters)) };
        if unsafe { end.read() } == 0 {
            next.set(std::ptr::null_mut());
        } else {
            unsafe { end.write(0) };
            next.set(unsafe { end.add(1) });
        }
        token
    })
}

unsafe fn duplicate_string<T>(source: *const T, count: usize) -> *mut T {
    let output = unsafe { malloc(count * size_of::<T>()) }.cast::<T>();
    if !output.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(source, output, count) };
    }
    output
}

pub unsafe extern "win64" fn _strdup(source: *const u8) -> *mut u8 {
    if source.is_null() { return std::ptr::null_mut(); }
    unsafe { duplicate_string(source, strlen(source) + 1) }
}

pub unsafe extern "win64" fn _wcsdup(source: *const u16) -> *mut u16 {
    if source.is_null() { return std::ptr::null_mut(); }
    unsafe { duplicate_string(source, wcslen(source) + 1) }
}

pub unsafe extern "win64" fn strcspn(text: *const u8, reject: *const u8) -> usize {
    let reject = unsafe { std::ffi::CStr::from_ptr(reject.cast()) }.to_bytes();
    let mut length = 0;
    loop {
        let byte = unsafe { text.add(length).read() };
        if byte == 0 || reject.contains(&byte) {
            return length;
        }
        length += 1;
    }
}

pub unsafe extern "win64" fn strpbrk(text: *const u8, accept: *const u8) -> *const u8 {
    let index = unsafe { strcspn(text, accept) };
    let found = unsafe { text.add(index) };
    if unsafe { found.read() } == 0 { std::ptr::null() } else { found }
}

pub extern "win64" fn abs(value: i32) -> i32 {
    value.wrapping_abs()
}

pub extern "win64" fn llabs(value: i64) -> i64 {
    value.wrapping_abs()
}

pub extern "win64" fn _byteswap_ulong(value: u32) -> u32 {
    value.swap_bytes()
}

pub extern "win64" fn _byteswap_uint64(value: u64) -> u64 {
    value.swap_bytes()
}

pub unsafe extern "win64" fn memchr(data: *const u8, value: i32, count: usize) -> *const u8 {
    for index in 0..count {
        let pointer = unsafe { data.add(index) };
        if unsafe { pointer.read() } == value as u8 {
            return pointer;
        }
    }
    std::ptr::null()
}

pub unsafe extern "win64" fn strchr(mut text: *const u8, value: i32) -> *const u8 {
    loop {
        let byte = unsafe { text.read() };
        if byte == value as u8 {
            return text;
        }
        if byte == 0 {
            return std::ptr::null();
        }
        text = unsafe { text.add(1) };
    }
}

pub unsafe extern "win64" fn strrchr(mut text: *const u8, value: i32) -> *const u8 {
    let mut last = std::ptr::null();
    loop {
        let byte = unsafe { text.read() };
        if byte == value as u8 {
            last = text;
        }
        if byte == 0 {
            return last;
        }
        text = unsafe { text.add(1) };
    }
}

pub unsafe extern "win64" fn strlen(mut text: *const u8) -> usize {
    let start = text;
    while unsafe { text.read() } != 0 {
        text = unsafe { text.add(1) };
    }
    unsafe { text.offset_from(start) as usize }
}

pub unsafe extern "win64" fn strcpy_s(dest: *mut u8, capacity: usize, src: *const u8) -> i32 {
    if dest.is_null() || capacity == 0 {
        unsafe { (_errno() as *mut i32).write(22) };
        return 22;
    }
    let error = if src.is_null() {
        22
    } else {
        for index in 0..capacity {
            let byte = unsafe { src.add(index).read() };
            unsafe { dest.add(index).write(byte) };
            if byte == 0 {
                return 0;
            }
        }
        34
    };
    unsafe {
        dest.write(0);
        (_errno() as *mut i32).write(error);
    }
    error
}

pub unsafe extern "win64" fn strcpy(dest: *mut u8, src: *const u8) -> *mut u8 {
    let len = unsafe { strlen(src) };
    unsafe { std::ptr::copy_nonoverlapping(src, dest, len + 1) };
    dest
}

pub unsafe extern "win64" fn strcat(dest: *mut u8, src: *const u8) -> *mut u8 {
    let len = unsafe { strlen(dest) };
    unsafe { strcpy(dest.add(len), src) };
    dest
}

pub unsafe extern "win64" fn wcslen(mut text: *const u16) -> usize {
    let start = text;
    while unsafe { text.read_unaligned() } != 0 {
        text = unsafe { text.add(1) };
    }
    unsafe { text.offset_from(start) as usize }
}

pub unsafe extern "win64" fn wcscpy(dest: *mut u16, source: *const u16) -> *mut u16 {
    let length = unsafe { wcslen(source) } + 1;
    unsafe { dest.cast::<u8>().copy_from_nonoverlapping(source.cast(), length * 2) };
    dest
}

pub extern "win64" fn _dclass(value: f64) -> i16 {
    float_class(value.classify())
}

pub extern "win64" fn _fdclass(value: f32) -> i16 {
    float_class(value.classify())
}

fn float_class(category: std::num::FpCategory) -> i16 {
    use std::num::FpCategory;
    match category {
        FpCategory::Nan => 2,
        FpCategory::Infinite => 1,
        FpCategory::Zero => 0,
        FpCategory::Normal => -1,
        FpCategory::Subnormal => -2,
    }
}

pub unsafe extern "win64" fn wcsncpy(
    dest: *mut u16,
    source: *const u16,
    count: usize,
) -> *mut u16 {
    let copied = unsafe { wcsnlen(source, count) };
    if copied != 0 {
        unsafe { dest.cast::<u8>().copy_from_nonoverlapping(source.cast(), copied * 2) };
    }
    if copied < count {
        unsafe { dest.add(copied).cast::<u8>().write_bytes(0, (count - copied) * 2) };
    }
    dest
}

unsafe fn compare_narrow(a: *const u8, b: *const u8, count: usize, fold_case: bool) -> i32 {
    for index in 0..count {
        let (mut left, mut right) = unsafe { (a.add(index).read(), b.add(index).read()) };
        if fold_case {
            left = left.to_ascii_lowercase();
            right = right.to_ascii_lowercase();
        }
        if left != right || left == 0 {
            return i32::from(left) - i32::from(right);
        }
    }
    0
}

pub unsafe extern "win64" fn strcmp(a: *const u8, b: *const u8) -> i32 {
    unsafe { compare_narrow(a, b, usize::MAX, false) }
}

pub unsafe extern "win64" fn strncmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    unsafe { compare_narrow(a, b, count, false) }
}

pub unsafe extern "win64" fn _stricmp(a: *const u8, b: *const u8) -> i32 {
    unsafe { compare_narrow(a, b, usize::MAX, true) }
}

pub extern "win64" fn tolower(value: i32) -> i32 {
    if (b'A' as i32..=b'Z' as i32).contains(&value) { value + 32 } else { value }
}

pub extern "win64" fn toupper(value: i32) -> i32 {
    if (b'a' as i32..=b'z' as i32).contains(&value) { value - 32 } else { value }
}

#[cfg(test)]
mod startup_string_tests {
    use super::*;

    #[test]
    fn onexit_process_cleanup_runs_tls_then_callbacks_and_keeps_dll_table_separate() {
        static CALLS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

        extern "win64" fn tls(_: usize, reason: u32, _: usize) {
            CALLS.lock().unwrap().push(reason);
        }
        extern "win64" fn first() {
            CALLS.lock().unwrap().push(1);
        }
        extern "win64" fn last() {
            CALLS.lock().unwrap().push(2);
        }
        extern "win64" fn dll() {
            CALLS.lock().unwrap().push(3);
        }

        crate::ucrt::register_thread_local_exe_atexit_callback(tls as *const () as usize);
        assert_eq!(atexit(first as *const () as usize), 0);
        assert_eq!(atexit(last as *const () as usize), 0);
        assert_eq!(atexit(0), -1);

        let mut start = unsafe { malloc(size_of::<usize>()) } as usize;
        assert_ne!(start, 0);
        let mut end = start;
        let dll_callback = dll as *const () as usize;
        assert_eq!(unsafe { __dllonexit(dll_callback, &mut start, &mut end) }, dll_callback);
        assert_eq!(end - start, size_of::<usize>());
        assert_eq!(unsafe { (start as *const usize).read() }, dll_callback);
        free(start as *mut u8);

        _c_exit();
        assert!(CALLS.lock().unwrap().is_empty());
        _cexit();
        _cexit();
        assert_eq!(*CALLS.lock().unwrap(), [0, 2, 1]);
    }

    #[test]
    fn realloc_preserves_malloc_prefix() {
        let original = unsafe { malloc(8) };
        assert!(!original.is_null());
        unsafe { original.copy_from_nonoverlapping(b"OPENGL32".as_ptr(), 8) };
        let expanded = realloc(original as usize, 32) as *const u8;
        assert!(!expanded.is_null());
        assert_eq!(unsafe { std::slice::from_raw_parts(expanded, 8) }, b"OPENGL32");
    }

    #[test]
    fn narrow_printf_preserves_oem_bytes() {
        let format = b"[%3c] %.2s\0";
        let src = [0xcd_u8, 0xbb];
        let slots = [0xc9, src.as_ptr() as usize];
        let text = unsafe { format_narrow_printf(format.as_ptr(), slots.as_ptr() as usize) };
        assert_eq!(text.as_deref(), Some(&b"[  \xc9] \xcd\xbb"[..]));
    }

    #[test]
    fn c_locale_query_uses_the_guest_calling_convention() {
        let call: unsafe extern "win64" fn(i32, *const u8) -> *const u8 = setlocale;
        let locale = unsafe { call(0, std::ptr::null()) };
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(locale.cast()) }, c"C");
    }

    #[test]
    fn printf_formats_signed_alternate_general_float() {
        let args = [3, 1.5_f64.to_bits() as usize];
        assert_eq!(
            unsafe { format_printf("%+#08.*g", args.as_ptr() as usize, false) }.as_deref(),
            Some("+0001.50")
        );
    }

    #[test]
    fn narrow_format_reads_narrow_arguments() {
        let args = [c"dosbox-staging".as_ptr() as usize, c"0.83.1".as_ptr() as usize];
        assert_eq!(
            unsafe { format_printf("%s, version %s", args.as_ptr() as usize, false) }.as_deref(),
            Some("dosbox-staging, version 0.83.1")
        );
    }

    #[test]
    fn display_format_keeps_win64_slots_aligned_across_floats() {
        let slots = [
            c"VGA".as_ptr() as usize,
            70.087_123_f64.to_bits() as usize,
            1083,
            812,
            1.35_f64.to_bits() as usize,
            20,
            27,
        ];
        let format = "DISPLAY: %s at %2.5g Hz, scaled to %dx%d pixels with 1:%1.6g (%d:%d)";
        assert_eq!(
            unsafe { format_printf(format, slots.as_ptr() as usize, false) }.as_deref(),
            Some("DISPLAY: VGA at 70.087 Hz, scaled to 1083x812 pixels with 1:1.35 (20:27)")
        );
        assert_eq!(printf_float(0.000012345, 'G', 3, false), "1.23E-05");
        assert_eq!(printf_float(9.999, 'g', 3, false), "10");
    }

    #[test]
    fn crt_errno_is_independent_per_thread() {
        let parent = _errno() as *mut i32;
        unsafe { parent.write(22) };
        std::thread::spawn(|| {
            let child = _errno() as *mut i32;
            assert_eq!(unsafe { child.read() }, 0);
            unsafe { child.write(2) };
        }).join().unwrap();
        assert_eq!(unsafe { parent.read() }, 22);
        unsafe { parent.write(0) };
    }

    #[test]
    fn strings_distinguish_options_and_count_utf16_units() {
        unsafe {
            assert_eq!(_stricmp(c"--VERSION".as_ptr().cast(), c"--version".as_ptr().cast()), 0);
            assert_ne!(_stricmp(c"--help".as_ptr().cast(), c"--version".as_ptr().cast()), 0);
            assert_eq!(strncmp(c"prefix1".as_ptr().cast(), c"prefix2".as_ptr().cast(), 6), 0);
            assert_eq!(strlen(c"hello".as_ptr().cast()), 5);
            let utf16: Vec<_> = "a😀".encode_utf16().chain([0]).collect();
            assert_eq!(wcslen(utf16.as_ptr()), 3);
        }
        assert_eq!(tolower(i32::from(b'X')), i32::from(b'x'));
        assert_eq!(toupper(i32::from(b'x')), i32::from(b'X'));
        assert_eq!(tolower(-1), -1);
    }
}

#[cfg(test)]
mod strtol_tests {
    use super::*;

    #[test]
    fn uses_win32_long_range_and_reports_where_parsing_stopped() {
        let cases: &[(&[u8], i32, i32, usize, i32)] = &[
            (b"\x0b -0x10!\0", 0, -16, 7, 0),
            (b"0778\0", 0, 63, 3, 0),
            (b"0x?\0", 16, 0, 1, 0),
            (b"  +?\0", 10, 0, 0, 0),
            (b"-2147483648!\0", 10, i32::MIN, 11, 0),
            (b"2147483648!\0", 10, i32::MAX, 10, 34),
            (b"-9999999999999999999999x\0", 10, i32::MIN, 23, 34),
            (b"42\0", 1, 0, 0, 22),
        ];
        for &(input, base, expected, consumed, errno) in cases {
            let mut end = std::ptr::null();
            unsafe {
                (_errno() as *mut i32).write(0);
                assert_eq!(strtol(input.as_ptr(), &mut end, base), expected);
                assert_eq!(end, input.as_ptr().add(consumed));
                assert_eq!((_errno() as *const i32).read(), errno);
            }
        }
    }
}

#[test]
fn xnview_crt_wide_copy_pads_and_float_classification_matches_ucrt() {
    let mut wide = [u16::MAX; 5];
    let text = [65, 66, 0];
    assert_eq!(unsafe { wcsncpy(wide.as_mut_ptr(), text.as_ptr(), 4) }, wide.as_mut_ptr());
    assert_eq!(wide, [65, 66, 0, 0, u16::MAX]);
    assert_eq!(unsafe { wcsncpy(wide.as_mut_ptr(), text.as_ptr(), 1) }, wide.as_mut_ptr());
    assert_eq!(wide[1], 66);
    assert_eq!([_dclass(1.0), _dclass(-0.0), _dclass(f64::from_bits(1)), _dclass(f64::INFINITY), _dclass(f64::NAN)],
        [-1, 0, -2, 1, 2]);
}

#[test]
fn crt_integer_conversion_preserves_boundaries_and_end_pointer() {
    let text = c"18446744073709551615!";
    let mut end = std::ptr::null();
    unsafe {
        assert_eq!(strtoull(text.as_ptr().cast(), &mut end, 10), u64::MAX);
        assert_eq!(end.read(), b'!');
        assert_eq!(strtoll(c"-9223372036854775808".as_ptr().cast(), &mut end, 10), i64::MIN);
        assert_eq!(end.read(), 0);
        assert_eq!(strtoll(c"9223372036854775808".as_ptr().cast(), &mut end, 10), i64::MAX);
        assert_eq!((_errno() as *const i32).read(), 34);
    }
}

pub extern "win64" fn btowc(byte: i32) -> u16 {
    if byte == -1 { u16::MAX } else { u16::from(byte as u8) }
}

pub unsafe extern "win64" fn mbstowcs(dest: *mut u16, source: *const u8, count: usize) -> usize {
    if source.is_null() {
        unsafe { (_errno() as *mut i32).write(22) };
        return usize::MAX;
    }
    if dest.is_null() {
        return unsafe { strlen(source) };
    }
    for index in 0..count {
        let byte = unsafe { source.add(index).read() };
        unsafe { dest.add(index).write_unaligned(u16::from(byte)) };
        if byte == 0 {
            return index;
        }
    }
    count
}

pub unsafe extern "win64" fn mbtowc(output: *mut u16, text: *const u8, count: usize) -> i32 {
    if text.is_null() || count == 0 {
        return 0;
    }
    let byte = unsafe { text.read() };
    if !output.is_null() {
        unsafe { output.write_unaligned(u16::from(byte)) };
    }
    i32::from(byte != 0)
}

pub unsafe extern "win64" fn mblen(text: *const u8, count: usize) -> i32 {
    unsafe { mbtowc(std::ptr::null_mut(), text, count) }
}

pub unsafe extern "win64" fn strxfrm(output: *mut u8, text: *const u8, count: usize) -> usize {
    if text.is_null() || (output.is_null() && count != 0) {
        crate::ucrt::set_crt_errno(22);
        return i32::MAX as usize;
    }
    if count != 0 {
        unsafe { strncpy(output, text, count) };
    }
    unsafe { strlen(text) }
}

pub unsafe extern "win64" fn wcsxfrm(output: *mut u16, text: *const u16, count: usize) -> usize {
    if text.is_null() || (output.is_null() && count != 0) {
        crate::ucrt::set_crt_errno(22);
        return i32::MAX as usize;
    }
    if count != 0 {
        unsafe { wcsncpy(output, text, count) };
    }
    unsafe { wcslen(text) }
}

#[test]
fn legacy_c_locale_conversions_and_sort_keys() {
    let narrow = [b'a', 0xe9, 0];
    let wide = [u16::from(b'a'), 0xe9, 0];
    let mut output = [0u16; 4];
    let mut bytes = [0xccu8; 4];
    unsafe {
        assert_eq!(mblen(narrow.as_ptr(), 0), 0);
        assert_eq!(mblen(narrow.as_ptr(), 1), 1);
        assert_eq!(mbtowc(output.as_mut_ptr(), narrow.as_ptr().add(1), 1), 1);
        assert_eq!(output[0], 0xe9);
        assert_eq!(mbtowc(output.as_mut_ptr(), narrow.as_ptr().add(2), 1), 0);
        assert_eq!(output[0], 0);
        assert_eq!(strxfrm(std::ptr::null_mut(), narrow.as_ptr(), 0), 2);
        assert_eq!(strxfrm(bytes.as_mut_ptr(), narrow.as_ptr(), 1), 2);
        assert_eq!(bytes, [b'a', 0xcc, 0xcc, 0xcc]);
        assert_eq!(wcsxfrm(output.as_mut_ptr(), wide.as_ptr(), 4), 2);
        assert_eq!(output, [u16::from(b'a'), 0xe9, 0, 0]);
    }
}

pub unsafe extern "win64" fn wcstombs(dest: *mut u8, source: *const u16, count: usize) -> usize {
    if source.is_null() {
        unsafe { (_errno() as *mut i32).write(22) };
        return usize::MAX;
    }
    if dest.is_null() {
        return unsafe { wcslen(source) };
    }
    for index in 0..count {
        let unit = unsafe { source.add(index).read_unaligned() };
        let Ok(byte) = u8::try_from(unit) else {
            unsafe { (_errno() as *mut i32).write(42) }; // EILSEQ
            return usize::MAX;
        };
        unsafe { dest.add(index).write(byte) };
        if byte == 0 {
            return index;
        }
    }
    count
}

pub unsafe extern "win64" fn wcrtomb(output: *mut u8, unit: u16, state: *mut i32) -> usize {
    if !state.is_null() {
        unsafe { state.write_unaligned(0) };
    }
    if output.is_null() {
        return 1;
    }
    let Ok(byte) = u8::try_from(unit) else {
        unsafe { (_errno() as *mut i32).write(42) }; // EILSEQ
        return usize::MAX;
    };
    unsafe { output.write(byte) };
    1
}

pub unsafe extern "win64" fn wctomb(output: *mut u8, unit: u16) -> i32 {
    if output.is_null() {
        return 0;
    }
    unsafe { wcrtomb(output, unit, std::ptr::null_mut()) as i32 }
}

pub unsafe extern "win64" fn wcstombs_s(
    converted: *mut usize, output: *mut u8, capacity: usize, source: *const u16, count: usize,
) -> i32 {
    if !converted.is_null() {
        unsafe { converted.write_unaligned(0) };
    }
    let fail = |error| {
        unsafe {
            if !output.is_null() && capacity != 0 {
                output.write(0);
            }
            (_errno() as *mut i32).write(error);
        }
        error
    };
    if source.is_null() || output.is_null() != (capacity == 0) {
        return fail(22);
    }
    let query = output.is_null();
    let truncate = count == usize::MAX;
    let limit = if query { usize::MAX } else { count.min(capacity - 1) };
    let mut length = 0;
    while length < limit {
        let unit = unsafe { source.add(length).read_unaligned() };
        if unit == 0 {
            break;
        }
        let Ok(byte) = u8::try_from(unit) else { return fail(42) };
        if !query {
            unsafe { output.add(length).write(byte) };
        }
        length += 1;
    }
    let mut status = 0;
    if !query {
        if length == capacity - 1 && length < count
            && unsafe { source.add(length).read_unaligned() } != 0
        {
            if !truncate {
                return fail(34);
            }
            status = 80; // STRUNCATE
        }
        unsafe { output.add(length).write(0) };
    }
    if !converted.is_null() {
        unsafe { converted.write_unaligned(length + 1) };
    }
    status
}

#[test]
fn secure_crt_wide_conversion_reports_counts_and_truncation() {
    let source = [b'a' as u16, 0xe9, b'z' as u16, 0];
    let mut output = [0xcc; 4];
    let mut converted = 0;
    unsafe {
        assert_eq!(wcstombs_s(&mut converted, std::ptr::null_mut(), 0, source.as_ptr(), 0), 0);
        assert_eq!(converted, 4);
        assert_eq!(wcstombs_s(&mut converted, output.as_mut_ptr(), 3, source.as_ptr(), usize::MAX), 80);
        assert_eq!((converted, output), (3, [b'a', 0xe9, 0, 0xcc]));
        assert_eq!(wcstombs_s(&mut converted, output.as_mut_ptr(), 3, source.as_ptr(), 3), 34);
        assert_eq!((converted, output[0]), (0, 0));
        assert_eq!(wcrtomb(output.as_mut_ptr(), 0xe9, std::ptr::null_mut()), 1);
        assert_eq!(output[0], 0xe9);
        assert_eq!(wcrtomb(output.as_mut_ptr(), 0x100, std::ptr::null_mut()), usize::MAX);
        assert_eq!((_errno() as *const i32).read(), 42);
    }
}

#[test]
fn wcstombs_respects_the_c_locale_and_destination_limit() {
    let source = [0x00e9, 0];
    let mut output = [0xff; 2];
    unsafe {
        assert_eq!(wcstombs(std::ptr::null_mut(), source.as_ptr(), 0), 1);
        assert_eq!(wcstombs(output.as_mut_ptr(), source.as_ptr(), 1), 1);
        assert_eq!(output, [0xe9, 0xff]);
        assert_eq!(wcstombs(output.as_mut_ptr(), source.as_ptr(), 2), 1);
        assert_eq!(output, [0xe9, 0]);
        assert_eq!(wcstombs(output.as_mut_ptr(), [0x0100, 0].as_ptr(), 2), usize::MAX);
        assert_eq!((_errno() as *const i32).read(), 42);
    }
}

pub unsafe extern "win64" fn _itoa(value: i32, output: *mut u8, radix: i32) -> *mut u8 {
    if output.is_null() || !(2..=36).contains(&radix) {
        unsafe { (_errno() as *mut i32).write(22) };
        return std::ptr::null_mut();
    }
    let negative = value < 0 && radix == 10;
    let mut magnitude = if negative { value.unsigned_abs() } else { value as u32 };
    let radix = radix as u32;
    let mut buffer = [0u8; 33];
    let mut start = buffer.len();
    loop {
        start -= 1;
        buffer[start] = b"0123456789abcdefghijklmnopqrstuvwxyz"[(magnitude % radix) as usize];
        magnitude /= radix;
        if magnitude == 0 {
            break;
        }
    }
    if negative {
        start -= 1;
        buffer[start] = b'-';
    }
    unsafe {
        std::ptr::copy_nonoverlapping(buffer[start..].as_ptr(), output, buffer.len() - start);
        output.add(buffer.len() - start).write(0);
    }
    output
}

unsafe fn copy_string_bounded<Unit: Copy + Default + Eq>(
    dest: *mut Unit,
    capacity: usize,
    source: *const Unit,
    count: usize,
    truncate: bool,
) -> i32 {
    let empty = Unit::default();
    if count == 0 && dest.is_null() && capacity == 0 {
        return 0;
    }
    if dest.is_null() || capacity == 0 {
        unsafe { (_errno() as *mut i32).write(22) };
        return 22;
    }
    if count == 0 {
        unsafe { dest.write_unaligned(empty) };
        return 0;
    }
    let error = if source.is_null() {
        22
    } else {
        for index in 0..capacity {
            let unit = if index == count { empty } else { unsafe { source.add(index).read_unaligned() } };
            if unit == empty {
                unsafe { dest.add(index).write_unaligned(empty) };
                return 0;
            }
            if index == capacity - 1 && truncate {
                unsafe { dest.add(index).write_unaligned(empty) };
                return 80; // STRUNCATE
            }
            unsafe { dest.add(index).write_unaligned(unit) };
        }
        34
    };
    unsafe {
        dest.write_unaligned(empty);
        (_errno() as *mut i32).write(error);
    }
    error
}

pub unsafe extern "win64" fn strncpy_s(
    dest: *mut u8, capacity: usize, source: *const u8, count: usize,
) -> i32 {
    unsafe { copy_string_bounded(dest, capacity, source, count, count == usize::MAX) }
}

pub unsafe extern "win64" fn wcsncpy_s(
    dest: *mut u16, capacity: usize, source: *const u16, count: usize,
) -> i32 {
    unsafe { copy_string_bounded(dest, capacity, source, count, count == usize::MAX) }
}

pub unsafe extern "win64" fn wcscpy_s(dest: *mut u16, capacity: usize, source: *const u16) -> i32 {
    unsafe { copy_string_bounded(dest, capacity, source, usize::MAX, false) }
}

pub unsafe extern "win64" fn wcscat(dest: *mut u16, source: *const u16) -> *mut u16 {
    let end = unsafe { dest.add(wcslen(dest)) };
    unsafe { wcscpy(end, source) };
    dest
}

pub unsafe extern "win64" fn wcscat_s(dest: *mut u16, capacity: usize, source: *const u16) -> i32 {
    if dest.is_null() || capacity == 0 {
        unsafe { (_errno() as *mut i32).write(22) };
        return 22;
    }
    for index in 0..capacity {
        let end = unsafe { dest.add(index) };
        if unsafe { end.read_unaligned() } == 0 {
            let error = unsafe { wcscpy_s(end, capacity - index, source) };
            if error != 0 {
                unsafe { dest.write_unaligned(0) };
            }
            return error;
        }
    }
    unsafe {
        dest.write_unaligned(0);
        (_errno() as *mut i32).write(22);
    }
    22
}

#[cfg(test)]
#[test]
fn ffmpeg_crt_string_operations_use_guest_widths_and_bounds() {
    let input = b"alpha,beta\0";
    let accept = b",;\0";
    assert_eq!(unsafe { strpbrk(input.as_ptr(), accept.as_ptr()) }, unsafe { input.as_ptr().add(5) });
    assert!(unsafe { strpbrk(input.as_ptr(), b";\0".as_ptr()) }.is_null());

    let mut text = [65u16, 0, 0, 0];
    let source = [66u16, 67, 0];
    assert_eq!(unsafe { wcscat_s(text.as_mut_ptr(), text.len(), source.as_ptr()) }, 0);
    assert_eq!(text, [65, 66, 67, 0]);
    assert_eq!(unsafe { wcscat_s(text.as_mut_ptr(), text.len(), source.as_ptr()) }, 34);
    assert_eq!(text[0], 0);
    assert_eq!(_byteswap_ulong(0x0102_0304), 0x0403_0201);
}

pub unsafe extern "win64" fn _swab(source: *const u8, dest: *mut u8, length: i32) {
    for offset in (0..(length.max(0) as usize & !1)).step_by(2) {
        unsafe {
            let first = source.add(offset).read();
            let second = source.add(offset + 1).read();
            dest.add(offset).write(second);
            dest.add(offset + 1).write(first);
        }
    }
}

pub unsafe extern "win64" fn bsearch(
    key: *const u8, base: *const u8, count: usize, width: usize, comparator: usize,
) -> *const u8 {
    if count == 0 {
        return std::ptr::null();
    }
    if key.is_null() || base.is_null() || width == 0 || comparator == 0
        || count.checked_mul(width).is_none_or(|size| size > isize::MAX as usize)
    {
        unsafe { (_errno() as *mut i32).write(22) };
        return std::ptr::null();
    }
    let compare: unsafe extern "win64" fn(*const u8, *const u8) -> i32 =
        unsafe { std::mem::transmute(comparator) };
    let (mut first, mut end) = (0, count);
    while first < end {
        let middle = first + (end - first) / 2;
        let item = unsafe { base.add(middle * width) };
        match unsafe { compare(key, item) } {
            0 => return item,
            result if result < 0 => end = middle,
            _ => first = middle + 1,
        }
    }
    std::ptr::null()
}

#[test]
fn bounded_crt_copy_distinguishes_truncation_and_range_errors() {
    let source = c"abcd".as_ptr().cast();
    let mut dest = [0u8; 3];
    assert_eq!(unsafe { strncpy_s(dest.as_mut_ptr(), dest.len(), source, usize::MAX) }, 80);
    assert_eq!(&dest, b"ab\0");
    assert_eq!(unsafe { strncpy_s(dest.as_mut_ptr(), dest.len(), source, 3) }, 34);
    assert_eq!(dest[0], 0);
    assert_eq!(unsafe { strncpy_s(dest.as_mut_ptr(), dest.len(), source, 2) }, 0);
    assert_eq!(&dest, b"ab\0");
}
