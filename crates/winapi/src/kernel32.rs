//! kernel32 stubs implemented for `calc.exe`'s surface.
#![allow(non_snake_case)]
//!
//! Rationale notes, quickly:
//! * `GetCurrentProcess` â€” real pseudo-handle `(HANDLE)-1`.

use crate::host;
use mead_rt as rt;

pub(crate) mod atoms;

/// Reserve a separate range from current host static TLS indices for the
/// manually-mapped guest's PE TLS block.
pub const GUEST_STATIC_TLS_INDEX_GAP: u32 = 1024;

#[cfg(windows)]
pub type GuestTlsLayoutCallback = unsafe extern "win64" fn(*mut u32, *mut usize) -> i32;

#[cfg(windows)]
#[derive(Clone, Copy)]
struct GuestStaticTlsContext {
    index: u32,
    index_address: usize,
    block: usize,
    vector: usize,
    layout: GuestTlsLayoutCallback,
}

#[cfg(windows)]
thread_local! {
    static GUEST_STATIC_TLS: std::cell::RefCell<Option<GuestStaticTlsContext>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(windows)]
unsafe fn current_teb_tls_vector() -> *mut *mut usize {
    let teb: *mut u8;
    unsafe {
        std::arch::asm!(
            "mov {}, gs:[0x30]",
            out(reg) teb,
            options(nostack, preserves_flags, readonly)
        );
        teb.add(0x58).cast::<*mut usize>()
    }
}

#[cfg(windows)]
static PROCESS_GUEST_STATIC_TLS: std::sync::Mutex<Option<GuestStaticTlsContext>> =
    std::sync::Mutex::new(None);

/// Register this thread's manually-mapped PE TLS block so it can be restored
/// after the host loader grows/replaces the static TLS vector.
#[cfg(windows)]
pub unsafe fn register_guest_static_tls(
    index: u32,
    index_address: *mut u32,
    block: *mut u8,
    vector: *mut usize,
    layout: GuestTlsLayoutCallback,
) {
    let ctx = GuestStaticTlsContext {
        index,
        index_address: index_address as usize,
        block: block as usize,
        vector: vector as usize,
        layout,
    };
    *PROCESS_GUEST_STATIC_TLS.lock().unwrap() = Some(ctx);
    GUEST_STATIC_TLS.with(|context| {
        *context.borrow_mut() = Some(ctx);
    });
}

#[cfg(windows)]
fn install_guest_static_tls_on_worker_thread() {
    let Some(mut ctx) = *PROCESS_GUEST_STATIC_TLS.lock().unwrap() else {
        return;
    };
    ctx.vector = 0;
    GUEST_STATIC_TLS.with(|context| {
        *context.borrow_mut() = Some(ctx);
    });
    refresh_guest_static_tls();
}

/// Forget the current thread's guest TLS context after guest entry returns.
#[cfg(windows)]
pub fn clear_guest_static_tls() {
    *PROCESS_GUEST_STATIC_TLS.lock().unwrap() = None;
    GUEST_STATIC_TLS.with(|context| *context.borrow_mut() = None);
}

/// The native loader may replace `TEB.ThreadLocalStoragePointer` while loading
/// D3D12 or its driver. Rebuild a vector containing the new host entries and
/// move the guest block/index to a fresh, nonconflicting static slot.
#[cfg(windows)]
fn refresh_guest_static_tls() {
    let Some(context) = GUEST_STATIC_TLS.with(|context| *context.borrow()) else {
        return;
    };

    let tls_vector_field = unsafe { current_teb_tls_vector() };
    let current_vector = unsafe { tls_vector_field.read() };
    if current_vector as usize == context.vector
        && !current_vector.is_null()
        && unsafe { current_vector.add(context.index as usize).read() } == context.block
    {
        return;
    }

    let mut highest_host_index = u32::MAX;
    let mut host_tls_slots = 0usize;
    if unsafe { (context.layout)(&mut highest_host_index, &mut host_tls_slots) } == 0 {
        rt::log!(format_args!(
            "could not refresh guest TLS after host DLL load"
        ));
        return;
    }
    let host_last = if highest_host_index == u32::MAX {
        0
    } else {
        highest_host_index
    };
    let Some(index) = host_last.checked_add(GUEST_STATIC_TLS_INDEX_GAP) else {
        rt::log!(format_args!("guest TLS index overflow after host DLL load"));
        return;
    };
    if index > 65_535 {
        rt::log!(format_args!("guest TLS index {index} exceeds safety limit"));
        return;
    }

    let host_vector = current_vector;
    if host_tls_slots != 0 && host_vector.is_null() {
        rt::log!(format_args!("host loader left a null static TLS vector"));
        return;
    }
    let mut vector = vec![0usize; index as usize + 1].into_boxed_slice();
    if host_tls_slots != 0 {
        unsafe {
            std::ptr::copy_nonoverlapping(host_vector, vector.as_mut_ptr(), host_tls_slots);
        }
    }
    vector[index as usize] = context.block;
    let vector = Box::leak(vector);
    unsafe {
        tls_vector_field.write(vector.as_mut_ptr());
        (context.index_address as *mut u32).write(index);
    }
    GUEST_STATIC_TLS.with(|state| {
        *state.borrow_mut() = Some(GuestStaticTlsContext {
            index,
            index_address: context.index_address,
            block: context.block,
            vector: vector.as_mut_ptr() as usize,
            layout: context.layout,
        });
    });
    rt::log!(format_args!(
        "refreshed guest static TLS after host DLL load: slot {index}, preserved {host_tls_slots} host slots"
    ));
}

/// Recheck the current thread after host API calls that can trigger lazy DLL
/// loads, such as USER32 window creation and DWM initialization.
#[cfg(windows)]
pub fn refresh_guest_static_tls_after_host_call() {
    refresh_guest_static_tls();
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "LoadLibraryA"]
    fn host_load_library_a(name: *const u8) -> usize;
    #[link_name = "LoadLibraryW"]
    fn host_load_library_w(name: *const u16) -> usize;
    #[link_name = "LoadLibraryExA"]
    fn host_load_library_ex_a(name: *const u8, file: usize, flags: u32) -> usize;
    #[link_name = "LoadLibraryExW"]
    fn host_load_library_ex_w(name: *const u16, file: usize, flags: u32) -> usize;
    #[link_name = "GetProcAddress"]
    fn host_get_proc_address(module: usize, name: *const u8) -> usize;
    #[link_name = "FreeLibrary"]
    fn host_free_library(module: usize) -> i32;
    #[link_name = "GetModuleHandleA"]
    fn host_get_module_handle_a(name: *const u8) -> usize;
    #[link_name = "GetModuleHandleW"]
    fn host_get_module_handle_w(name: *const u16) -> usize;
    #[link_name = "LocalAlloc"]
    fn host_local_alloc(flags: u32, bytes: usize) -> usize;
    #[link_name = "LocalReAlloc"]
    fn host_local_realloc(mem: usize, bytes: usize, flags: u32) -> usize;
    #[link_name = "LocalLock"]
    fn host_local_lock(mem: usize) -> usize;
    #[link_name = "LocalUnlock"]
    fn host_local_unlock(mem: usize) -> i32;
    #[link_name = "LocalSize"]
    fn host_local_size(mem: usize) -> usize;
    #[link_name = "LocalFree"]
    fn host_local_free(mem: usize) -> usize;
    #[link_name = "VirtualAlloc"]
    fn host_virtual_alloc(base: usize, size: usize, alloc_type: u32, protect: u32) -> usize;
    #[link_name = "RtlAddFunctionTable"]
    fn host_rtl_add_function_table(table: *mut u8, entry_count: u32, base_address: u64) -> i32;
}

#[cfg(windows)]
static HOST_BACKEND_MODULES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<usize>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

#[cfg(windows)]
static HOST_CREATE_DXGI_FACTORY1: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static HOST_CREATE_DXGI_FACTORY2: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static HOST_D3D12_CREATE_DEVICE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static HOST_DCOMP_CREATE_DEVICE2: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static HOST_D3D12_CREATE_COMMITTED_RESOURCE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static HOST_D3D12_CREATE_PLACED_RESOURCE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static HOST_D3D12_CHECK_FEATURE_SUPPORT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(windows)]
static D3D12_TRACE_RESOURCE_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// `(HANDLE)-1` â€” the real pseudo-handle for "this process".
pub extern "win64" fn GetCurrentProcess() -> usize {
    usize::MAX
}

#[cfg(target_os = "linux")]
fn current_wow64_target(process: usize) -> bool {
    if process == GetCurrentProcess() {
        return true;
    }
    if GetProcessId(process) != 0 {
        rt::set_guest_last_error(50);
    }
    false
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn IsWow64Process(process: usize, wow64: *mut i32) -> i32 {
    if wow64.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if !current_wow64_target(process) {
        return 0;
    }
    unsafe { wow64.write_unaligned(0) }; // Native Win64 guest.
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn IsWow64Process2(
    process: usize,
    process_machine: *mut u16,
    native_machine: *mut u16,
) -> i32 {
    if process_machine.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if !current_wow64_target(process) {
        return 0;
    }
    unsafe {
        process_machine.write_unaligned(0); // IMAGE_FILE_MACHINE_UNKNOWN for a native guest.
        if !native_machine.is_null() {
            native_machine.write_unaligned(0x8664); // IMAGE_FILE_MACHINE_AMD64
        }
    }
    1
}

pub extern "win64" fn GetCurrentProcessId() -> u32 {
    unsafe { host::GetCurrentProcessId() }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn FlushProcessWriteBuffers() {
    if crate::ntdll::NtFlushProcessWriteBuffers() != 0 {
        static REPORT: std::sync::Once = std::sync::Once::new();
        REPORT.call_once(|| rt::log!(format_args!("FlushProcessWriteBuffers: host memory barrier unavailable")));
    }
}

pub extern "win64" fn GetCurrentThreadId() -> u32 {
    unsafe { host::GetCurrentThreadId() }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct ProcessTimes {
    user: u64,
    kernel: u64,
    start: u64,
    exit: u64,
}

#[cfg(target_os = "linux")]
fn read_process_times(pid: u32) -> Option<ProcessTimes> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_task_times(&stat)
}

#[cfg(target_os = "linux")]
fn read_thread_times(tid: u32) -> Option<ProcessTimes> {
    let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat"))
        .or_else(|_| std::fs::read_to_string(format!("/proc/{tid}/task/{tid}/stat")))
        .ok()?;
    parse_task_times(&stat)
}

#[cfg(target_os = "linux")]
fn parse_task_times(stat: &str) -> Option<ProcessTimes> {
    // A command name can contain spaces and parentheses.
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace().skip(11);
    Some(ProcessTimes {
        user: fields.next()?.parse().ok()?,
        kernel: fields.next()?.parse().ok()?,
        start: fields.nth(6)?.parse().ok()?,
        exit: 0,
    })
}

#[cfg(target_os = "linux")]
fn process_times(process: usize) -> Option<ProcessTimes> {
    let pid = GetProcessId(process);
    if pid == 0 {
        return None;
    }
    let tracked = CHILD_EXIT_CODES.lock().unwrap().get(&process).cloned();
    if let Some(tracked) = tracked {
        let mut cache = tracked.times.lock().unwrap();
        if cache.is_none_or(|times| times.exit == 0) {
            if let Some(times) = read_process_times(pid) {
                *cache = Some(times);
            }
        }
        if cache.is_some() {
            return *cache;
        }
    } else if let Some(times) = read_process_times(pid) {
        return Some(times);
    }
    rt::set_guest_last_error(5);
    None
}

#[cfg(target_os = "linux")]
fn process_tick_rate() -> u64 {
    static RATE: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        unsafe extern "C" { fn sysconf(name: i32) -> isize; }
        let ticks = unsafe { sysconf(2) }; // _SC_CLK_TCK on Linux
        u64::try_from(ticks).ok().filter(|&value| value != 0).unwrap_or(100)
    });
    *RATE
}

#[cfg(target_os = "linux")]
fn cpu_ticks_to_filetime(ticks: u64) -> u64 {
    (u128::from(ticks) * 10_000_000 / u128::from(process_tick_rate()))
        .try_into().unwrap_or(u64::MAX)
}

#[cfg(target_os = "linux")]
fn system_cpu_ticks(stat: &str) -> Option<[u64; 3]> {
    let mut fields = stat.lines().next()?.split_ascii_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let mut ticks = [0u64; 7];
    for (index, count) in ticks.iter_mut().enumerate() {
        match fields.next() {
            Some(value) => *count = value.parse().ok()?,
            None if index >= 4 => break,
            None => return None,
        }
    }
    let [user, nice, system, idle, io_wait, irq, softirq] = ticks;
    let idle = idle.checked_add(io_wait)?;
    let kernel = idle.checked_add(system)?.checked_add(irq)?.checked_add(softirq)?;
    Some([idle, kernel, user.checked_add(nice)?])
}

pub unsafe extern "win64" fn GetSystemTimes(idle: *mut u64, kernel: *mut u64, user: *mut u64) -> i32 {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetSystemTimes"]
            fn host_get_system_times(idle: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
        }
        let status = unsafe { host_get_system_times(idle, kernel, user) };
        if status == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32);
        }
        status
    }
    #[cfg(target_os = "linux")]
    {
        let Some(ticks) = std::fs::read_to_string("/proc/stat").ok().as_deref().and_then(system_cpu_ticks) else {
            rt::set_guest_last_error(5);
            return 0;
        };
        for (out, ticks) in [idle, kernel, user].into_iter().zip(ticks) {
            if !out.is_null() {
                unsafe { out.write_unaligned(cpu_ticks_to_filetime(ticks)) };
            }
        }
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (idle, kernel, user);
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn system_times_include_idle_in_kernel_and_accept_optional_outputs() {
    assert_eq!(system_cpu_ticks("cpu 10 2 3 4 5 6 7 8 9 10\ncpu0 0 0 0 0"), Some([9, 25, 12]));
    assert_eq!(system_cpu_ticks("cpu 10 2 3 4"), Some([4, 7, 12]));
    assert_eq!(system_cpu_ticks("cpu0 10 2 3 4"), None);
    let (mut idle, mut kernel) = (0, 0);
    assert_eq!(unsafe { GetSystemTimes(&mut idle, &mut kernel, std::ptr::null_mut()) }, 1);
    assert!(kernel >= idle && idle > 0);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProcessTimes(
    process: usize, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64,
) -> i32 {
    if [creation, exit, kernel, user].iter().any(|pointer| pointer.is_null()) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(times) = process_times(process) else { return 0 };
    unsafe { write_task_times(times, creation, exit, kernel, user) }
}

#[cfg(target_os = "linux")]
unsafe fn write_task_times(
    times: ProcessTimes, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64,
) -> i32 {
    const UNITS_PER_SECOND: u64 = 10_000_000;
    const WINDOWS_EPOCH_OFFSET: u64 = 11_644_473_600;
    static BOOT_TIME: std::sync::LazyLock<Option<u64>> = std::sync::LazyLock::new(|| {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        stat.lines().find_map(|line| line.strip_prefix("btime ")?.parse::<u64>().ok())
    });
    let Some(boot) = *BOOT_TIME else {
        rt::set_guest_last_error(5);
        return 0;
    };
    unsafe {
        creation.write_unaligned((boot + WINDOWS_EPOCH_OFFSET) * UNITS_PER_SECOND + cpu_ticks_to_filetime(times.start));
        exit.write_unaligned(times.exit);
        kernel.write_unaligned(cpu_ticks_to_filetime(times.kernel));
        user.write_unaligned(cpu_ticks_to_filetime(times.user));
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetThreadTimes(
    thread: usize, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64,
) -> i32 {
    if [creation, exit, kernel, user].iter().any(|pointer| pointer.is_null()) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(times) = thread_times(thread) else { return 0 };
    unsafe { write_task_times(times, creation, exit, kernel, user) }
}

#[cfg(target_os = "linux")]
fn thread_times(thread: usize) -> Option<ProcessTimes> {
    let times = if thread == CURRENT_THREAD {
        read_thread_times(GetCurrentThreadId())
    } else if let Some(record) = child_thread_handle(thread) {
        if record.access & THREAD_QUERY_ACCESS == 0 {
            rt::set_guest_last_error(5);
            return None;
        }
        let mut times = record.thread.times.lock().unwrap();
        if times.is_none_or(|times| times.exit == 0) {
            if let Some(sample) = read_thread_times(record.thread.id) {
                *times = Some(sample);
            }
        }
        *times
    } else {
        rt::set_guest_last_error(6);
        return None;
    };
    if times.is_none() {
        rt::set_guest_last_error(5);
    }
    times
}

#[cfg(target_os = "linux")]
fn completed_thread_times(tid: u32) -> Option<ProcessTimes> {
    let mut times = read_thread_times(tid)?;
    unsafe { host::GetSystemTimeAsFileTime(&mut times.exit) };
    Some(times)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn current_process_times_use_windows_filetime() {
    let (mut creation, mut exit, mut kernel, mut user, mut now) = (0, 0, 0, 0, 0);
    unsafe {
        assert_eq!(GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user), 1);
        host::GetSystemTimeAsFileTime(&mut now);
    }
    assert_eq!(exit, 0);
    assert!(creation <= now && now - creation < 3_600 * 10_000_000);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn QueryProcessCycleTime(process: usize, output: *mut u64) -> i32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(times) = process_times(process) else { return 0 };
    unsafe { output.write_unaligned(task_cycle_estimate(times)) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn QueryThreadCycleTime(thread: usize, output: *mut u64) -> i32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(times) = thread_times(thread) else { return 0 };
    unsafe { output.write_unaligned(task_cycle_estimate(times)) };
    1
}

#[cfg(target_os = "linux")]
fn task_cycle_estimate(times: ProcessTimes) -> u64 {
    use std::sync::LazyLock;

    let cpu_ticks = times.user.saturating_add(times.kernel);
    static CLOCK_RATES: LazyLock<(u64, u64)> = LazyLock::new(|| {
        let tick_rate = process_tick_rate();
        let cycle_rate = {
            use std::arch::x86_64::__cpuid;
            if __cpuid(0).eax >= 0x15 {
                let ratio = __cpuid(0x15);
                if ratio.eax != 0 && ratio.ebx != 0 && ratio.ecx != 0 {
                    return (tick_rate, u64::from(ratio.ecx) * u64::from(ratio.ebx) / u64::from(ratio.eax));
                }
            }
            1_000_000_000
        };
        (tick_rate, cycle_rate)
    });
    let (tick_rate, cycle_rate) = *CLOCK_RATES;
    // Linux exposes accumulated CPU time, so estimate cycles using the
    // invariant TSC rate when the processor supplies it.
    let cycles = u128::from(cpu_ticks) * u128::from(cycle_rate) / u128::from(tick_rate);
    cycles.min(u128::from(u64::MAX)) as u64
}

static GUEST_WALL_CLOCK_OFFSET: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);

fn host_filetime_now() -> u64 {
    let mut ticks = 0;
    unsafe { host::GetSystemTimeAsFileTime(&mut ticks) };
    ticks
}

pub(crate) fn guest_filetime_now() -> u64 {
    let offset = GUEST_WALL_CLOCK_OFFSET.load(std::sync::atomic::Ordering::Relaxed);
    host_filetime_now().saturating_add_signed(offset)
}

pub unsafe extern "win64" fn GetSystemTimeAsFileTime(out: *mut u64) {
    if !out.is_null() {
        unsafe { out.write_unaligned(guest_filetime_now()) };
    }
    rt::log!(format_args!("GetSystemTimeAsFileTime"));
}

#[cfg(target_os = "linux")]
pub(crate) const SYSTEM_TIME_INCREMENT: u32 = 156_250;

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetSystemTimeAdjustment(
    adjustment: *mut u32, increment: *mut u32, disabled: *mut i32,
) -> i32 {
    if adjustment.is_null() || increment.is_null() || disabled.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    // Guest wall time follows Linux rather than a guest-controlled clock slew.
    unsafe {
        adjustment.write_unaligned(SYSTEM_TIME_INCREMENT);
        increment.write_unaligned(SYSTEM_TIME_INCREMENT);
        disabled.write_unaligned(1);
    }
    1
}

pub extern "win64" fn GetTickCount() -> u32 {
    rt::log!(format_args!("GetTickCount"));
    unsafe { host::GetTickCount() }
}

pub extern "win64" fn GetTickCount64() -> u64 {
    unsafe { host::GetTickCount64() }
}

#[test]
fn tick_count_widths_use_the_same_millisecond_clock() {
    let before = GetTickCount64();
    let narrow = GetTickCount();
    let after = GetTickCount64();
    assert!(after >= before);
    assert!(u64::from(narrow.wrapping_sub(before as u32)) <= after - before);
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "QueryInterruptTime"]
    fn host_query_interrupt_time(output: *mut u64);
    #[link_name = "QueryInterruptTimePrecise"]
    fn host_query_interrupt_time_precise(output: *mut u64);
    #[link_name = "QueryUnbiasedInterruptTime"]
    fn host_query_unbiased_interrupt_time(output: *mut u64) -> i32;
    #[link_name = "QueryUnbiasedInterruptTimePrecise"]
    fn host_query_unbiased_interrupt_time_precise(output: *mut u64);
}

#[cfg(target_os = "linux")]
unsafe fn write_interrupt_time(output: *mut u64, clock: libc::clockid_t) -> bool {
    if output.is_null() {
        return false;
    }
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    if unsafe { libc::clock_gettime(clock, time.as_mut_ptr()) } != 0 {
        return false;
    }
    let time = unsafe { time.assume_init() };
    unsafe { output.write_unaligned(time.tv_sec as u64 * 10_000_000 + time.tv_nsec as u64 / 100) };
    true
}

pub unsafe extern "win64" fn QueryInterruptTime(output: *mut u64) {
    #[cfg(windows)]
    unsafe { host_query_interrupt_time(output) };
    #[cfg(target_os = "linux")]
    unsafe { write_interrupt_time(output, libc::CLOCK_BOOTTIME); }
}

pub unsafe extern "win64" fn QueryInterruptTimePrecise(output: *mut u64) {
    #[cfg(windows)]
    unsafe { host_query_interrupt_time_precise(output) };
    #[cfg(target_os = "linux")]
    unsafe { QueryInterruptTime(output) };
}

pub unsafe extern "win64" fn QueryUnbiasedInterruptTime(output: *mut u64) -> i32 {
    #[cfg(windows)]
    return host_bool_result(unsafe { host_query_unbiased_interrupt_time(output) });
    #[cfg(target_os = "linux")]
    {
        if unsafe { write_interrupt_time(output, libc::CLOCK_MONOTONIC) } {
            return 1;
        }
        rt::set_guest_last_error(if output.is_null() { 87 } else { 31 });
        0
    }
}

pub unsafe extern "win64" fn QueryUnbiasedInterruptTimePrecise(output: *mut u64) {
    #[cfg(windows)]
    unsafe { host_query_unbiased_interrupt_time_precise(output) };
    #[cfg(target_os = "linux")]
    unsafe { write_interrupt_time(output, libc::CLOCK_MONOTONIC); }
}

pub unsafe extern "win64" fn QueryPerformanceCounter(out: *mut i64) -> i32 {
    unsafe { host::QueryPerformanceCounter(out) }
}

/// Capture the caller's registers in a 16-byte-aligned AMD64 CONTEXT record.
#[unsafe(naked)]
pub unsafe extern "win64" fn RtlCaptureContext(_context: *mut u8) {
    // Enter directly so the recorded registers precede any compiler prologue.
    std::arch::naked_asm!(
        "mov [rcx + 0x78], rax",
        "mov [rcx + 0x80], rcx",
        "mov [rcx + 0x88], rdx",
        "mov [rcx + 0x90], rbx",
        "lea rax, [rsp + 8]",
        "mov [rcx + 0x98], rax",
        "mov [rcx + 0xa0], rbp",
        "mov [rcx + 0xa8], rsi",
        "mov [rcx + 0xb0], rdi",
        "mov [rcx + 0xb8], r8",
        "mov [rcx + 0xc0], r9",
        "mov [rcx + 0xc8], r10",
        "mov [rcx + 0xd0], r11",
        "mov [rcx + 0xd8], r12",
        "mov [rcx + 0xe0], r13",
        "mov [rcx + 0xe8], r14",
        "mov [rcx + 0xf0], r15",
        "mov rax, [rsp]",
        "mov [rcx + 0xf8], rax",
        "pushfq",
        "pop rax",
        "mov [rcx + 0x44], eax",
        "mov word ptr [rcx + 0x38], cs",
        "mov word ptr [rcx + 0x3a], ds",
        "mov word ptr [rcx + 0x3c], es",
        "mov word ptr [rcx + 0x3e], fs",
        "mov word ptr [rcx + 0x40], gs",
        "mov word ptr [rcx + 0x42], ss",
        "stmxcsr [rcx + 0x34]",
        "fxsave [rcx + 0x100]",
        // CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT.
        "mov dword ptr [rcx + 0x30], 0x0010000f",
        "ret",
    );
}

#[cfg(test)]
#[test]
fn capture_context_reports_caller_registers() {
    #[repr(align(16))]
    struct Context([u8; 0x4d0]);

    let mut context = Context([0; 0x4d0]);
    let address = context.0.as_mut_ptr();
    let rip: usize;
    let rsp: usize;
    unsafe {
        std::arch::asm!(
            "sub rsp, 32",
            "call {capture}",
            "2:",
            "lea rdx, [rip + 2b]",
            "mov r8, rsp",
            "add rsp, 32",
            capture = sym RtlCaptureContext,
            in("rcx") address,
            inlateout("rdx") 0x1234_5678_9abc_def0u64 => rip,
            lateout("r8") rsp,
            clobber_abi("win64"),
        );
    }

    let word = |offset| u32::from_le_bytes(context.0[offset..offset + 4].try_into().unwrap());
    let quad = |offset| u64::from_le_bytes(context.0[offset..offset + 8].try_into().unwrap());
    assert_eq!(word(0x30), 0x0010_000f);
    assert_eq!(word(0x34), word(0x118));
    assert_ne!(word(0x44) & 2, 0);
    assert_eq!(quad(0x80), address as u64);
    assert_eq!(quad(0x88), 0x1234_5678_9abc_def0);
    assert_eq!(quad(0x98), rsp as u64);
    assert_eq!(quad(0xf8), rip as u64);
}

#[cfg(target_os = "linux")]
#[unsafe(naked)]
pub unsafe extern "win64" fn RtlCaptureStackBackTrace(
    _skip: u32, _count: u32, _output: *mut usize, _hash: *mut u32,
) -> u16 {
    std::arch::naked_asm!(
        "sub rsp, 0x528",
        "mov [rsp + 0x500], rcx",
        "mov [rsp + 0x508], rdx",
        "mov [rsp + 0x510], r8",
        "mov [rsp + 0x518], r9",
        "lea rcx, [rsp + 0x30]",
        "call {capture}",
        "lea rax, [rsp + 0x530]",
        "mov [rsp + 0xc8], rax",
        "mov rax, [rsp + 0x528]",
        "mov [rsp + 0x128], rax",
        "lea rax, [rsp + 0x30]",
        "mov [rsp + 0x20], rax",
        "mov rcx, [rsp + 0x500]",
        "mov rdx, [rsp + 0x508]",
        "mov r8, [rsp + 0x510]",
        "mov r9, [rsp + 0x518]",
        "call {walk}",
        "add rsp, 0x528",
        "ret",
        capture = sym RtlCaptureContext,
        walk = sym crate::msvcrt::linux_eh::capture_stack_backtrace,
    );
}

#[cfg(windows)]
pub unsafe extern "win64" fn RtlCaptureStackBackTrace(
    skip: u32, count: u32, output: *mut usize, hash: *mut u32,
) -> u16 {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        #[link_name = "RtlCaptureStackBackTrace"]
        fn native_capture(skip: u32, count: u32, output: *mut usize, hash: *mut u32) -> u16;
    }
    // Skip this forwarding frame on the native stack.
    let captured = unsafe { native_capture(skip.saturating_add(1), count, output, hash) };
    refresh_guest_static_tls_after_host_call();
    captured
}

#[cfg(target_os = "linux")]
#[unsafe(naked)]
pub unsafe extern "win64" fn RtlWalkFrameChain(
    _output: *mut usize, _count: u32, _flags: u32,
) -> u32 {
    std::arch::naked_asm!(
        "mov rax, rcx",
        "mov ecx, r8d",
        "shr ecx, 8",
        "sub edx, ecx",
        "jbe 2f",
        "mov r8, rax",
        "xor r9d, r9d",
        "jmp {capture}",
        "2:",
        "xor eax, eax",
        "ret",
        capture = sym RtlCaptureStackBackTrace,
    );
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    #[link_name = "RtlWalkFrameChain"]
    fn native_walk_frame_chain(output: *mut usize, count: u32, flags: u32) -> u32;
}

#[cfg(windows)]
#[unsafe(naked)]
pub unsafe extern "win64" fn RtlWalkFrameChain(_output: *mut usize, _count: u32, _flags: u32) -> u32 {
    std::arch::naked_asm!("jmp {native}", native = sym native_walk_frame_chain);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_walk_frame_chain_counts_skipped_frames_toward_the_limit() {
    let mut output = [0usize; 2];
    unsafe {
        assert_eq!(RtlWalkFrameChain(output.as_mut_ptr(), 1, 1 << 8), 0);
        assert_eq!(output, [0; 2]);
        assert_eq!(RtlWalkFrameChain(output.as_mut_ptr(), 1, 0), 1);
    }
    assert_ne!(output[0], 0);
    assert_eq!(output[1], 0);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn capture_stack_backtrace_records_the_guest_call_site_and_hash() {
    let mut output = [0usize; 2];
    let mut hash = 0u32;
    let count: u16;
    let site: usize;
    unsafe {
        std::arch::asm!(
            "sub rsp, 32",
            "xor ecx, ecx",
            "mov edx, 1",
            "call {capture}",
            "2:",
            "lea r10, [rip + 2b]",
            "add rsp, 32",
            capture = sym RtlCaptureStackBackTrace,
            in("r8") output.as_mut_ptr(),
            in("r9") &mut hash,
            lateout("ax") count,
            lateout("r10") site,
            clobber_abi("win64"),
        );
    }
    assert_eq!(count, 1);
    assert_eq!(output, [site, 0]);
    assert_eq!(hash, site as u32);
}

/// Look up static image or dynamically registered unwind metadata.
pub extern "win64" fn RtlLookupFunctionEntry(
    _control_pc: u64,
    _image_base_out: *mut u64,
    _history: *mut u8,
) -> u64 {
    #[cfg(windows)]
    {
        #[link(name = "ntdll")]
        unsafe extern "system" {
            #[link_name = "RtlLookupFunctionEntry"]
            fn native_lookup(pc: u64, image_base: *mut u64, history: *mut u8) -> u64;
        }
        let entry = unsafe { native_lookup(_control_pc, _image_base_out, _history) };
        refresh_guest_static_tls_after_host_call();
        return entry;
    }
    #[cfg(target_os = "linux")]
    if let Some((entry, base)) = crate::msvcrt::linux_eh::lookup_image_function(_control_pc as usize)
        .or_else(|| crate::ntdll_unwind::lookup(_control_pc))
    {
        if !_image_base_out.is_null() {
            unsafe { _image_base_out.write_unaligned(base) };
        }
        return entry as u64;
    }
    #[cfg(not(windows))]
    0
}

/// Unwind one Win64 function using its registered runtime metadata.
pub extern "win64" fn RtlVirtualUnwind(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: usize,
    context: *mut u8,
    handler_data_out: *mut usize,
    establisher_frame_out: *mut u64,
    context_pointers: usize,
) -> u64 {
    #[cfg(windows)]
    {
        #[link(name = "ntdll")]
        unsafe extern "system" {
            #[link_name = "RtlVirtualUnwind"]
            fn native_unwind(kind: u32, base: u64, pc: u64, entry: usize, context: *mut u8,
                data: *mut usize, frame: *mut u64, pointers: usize) -> u64;
        }
        let result = unsafe { native_unwind(handler_type, image_base, control_pc, function_entry,
            context, handler_data_out, establisher_frame_out, context_pointers) };
        refresh_guest_static_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    {
        let Some((handler, data, frame)) = (unsafe {
            crate::msvcrt::linux_eh::virtual_unwind(handler_type, image_base as usize,
                control_pc as usize, function_entry, context, context_pointers as *mut usize)
        }) else { return 0 };
        unsafe {
            if !handler_data_out.is_null() {
                handler_data_out.write_unaligned(data);
            }
            if !establisher_frame_out.is_null() {
                establisher_frame_out.write_unaligned(frame as u64);
            }
        }
        handler as u64
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    0
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_virtual_unwind_restores_win64_caller_registers_and_locations() {
    let mut mapping = mead_host::linux::ExecutableMapping::allocate(4096, 0).unwrap();
    let base = mapping.base();
    // Version 1, 5-byte prolog: push rbx; sub rsp, 32.
    let codes = [1u8, 5, 2, 0, 5, 0x32, 1, 0x30];
    unsafe { std::ptr::copy_nonoverlapping(codes.as_ptr(), mapping.as_mut_ptr().add(128), codes.len()) };
    let function = [16u32, 64, 128];
    let stack = [0usize, 0, 0, 0, 0x1234, 0x5678];
    let mut context = [0usize; 0x4d0 / 8];
    let mut pointers = [0usize; 32];
    let mut frame = 0;
    let mut data = usize::MAX;
    context[0x98 / 8] = stack.as_ptr() as usize;
    assert_eq!(RtlVirtualUnwind(0, base, base + 24, function.as_ptr() as usize,
        context.as_mut_ptr().cast(), &mut data, &mut frame, pointers.as_mut_ptr() as usize), 0);
    assert_eq!(data, 0);
    assert_eq!(frame, stack.as_ptr() as u64);
    assert_eq!(context[0x90 / 8], 0x1234);
    assert_eq!(context[0xf8 / 8], 0x5678);
    assert_eq!(context[0x98 / 8], unsafe { stack.as_ptr().add(6) } as usize);
    assert_eq!(pointers[19], &stack[4] as *const usize as usize);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_virtual_unwind_applies_chained_records_before_returning() {
    let mut mapping = mead_host::linux::ExecutableMapping::allocate(4096, 0).unwrap();
    let base = mapping.base();
    unsafe {
        let ptr = mapping.as_mut_ptr();
        ptr.add(128).cast::<[u8; 8]>().write([0x21, 1, 1, 0, 1, 0x32, 0, 0]);
        ptr.add(136).cast::<[u32; 3]>().write([16, 32, 160]);
        ptr.add(160).cast::<[u8; 8]>().write([0x11, 1, 1, 0, 1, 0x30, 0, 0]);
        ptr.add(168).cast::<u32>().write(80);
    }
    let function = [32u32, 64, 128];
    let stack = [0usize, 0, 0, 0, 0x1234, 0x5678];
    let mut context = [0usize; 0x4d0 / 8];
    let mut frame = 0;
    let mut data = 0;
    context[0x98 / 8] = stack.as_ptr() as usize;
    assert_eq!(RtlVirtualUnwind(2, base, base + 40, function.as_ptr() as usize,
        context.as_mut_ptr().cast(), &mut data, &mut frame, 0), base + 80);
    assert_eq!(data as u64, base + 172);
    assert_eq!(frame, stack.as_ptr() as u64);
    assert_eq!(context[0x90 / 8], 0x1234);
    assert_eq!(context[0xf8 / 8], 0x5678);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_virtual_unwind_continues_a_partially_executed_epilogue() {
    let mut mapping = mead_host::linux::ExecutableMapping::allocate(4096, 0).unwrap();
    let base = mapping.base();
    let prolog = [0x11u8, 5, 2, 0, 5, 0x32, 1, 0x30];
    let epilogue = [0x48u8, 0x83, 0xc4, 0x20, 0x5b, 0xc3];
    unsafe {
        let ptr = mapping.as_mut_ptr();
        std::ptr::copy_nonoverlapping(prolog.as_ptr(), ptr.add(128), prolog.len());
        std::ptr::copy_nonoverlapping(epilogue.as_ptr(), ptr.add(58), epilogue.len());
        ptr.add(136).cast::<u32>().write(80);
    }
    let function = [16u32, 64, 128];
    let stack = [0usize, 0, 0, 0, 0x1234, 0x5678];
    for (pc, sp) in [(58, 0), (62, 4), (63, 5)] {
        let mut context = [0usize; 0x4d0 / 8];
        let mut pointers = [0usize; 32];
        let mut frame = 0;
        let mut data = usize::MAX;
        context[0x90 / 8] = if sp == 5 { 0x1234 } else { 0 };
        context[0x98 / 8] = &stack[sp] as *const usize as usize;
        assert_eq!(RtlVirtualUnwind(2, base, base + pc, function.as_ptr() as usize,
            context.as_mut_ptr().cast(), &mut data, &mut frame, pointers.as_mut_ptr() as usize), 0);
        assert_eq!(data, 0);
        assert_eq!(context[0x90 / 8], 0x1234);
        assert_eq!(context[0xf8 / 8], 0x5678);
        assert_eq!(context[0x98 / 8], unsafe { stack.as_ptr().add(6) } as usize);
        assert_eq!(pointers[19], if sp == 5 { 0 } else { &stack[4] as *const usize as usize });
    }
}

static UNHANDLED_EXCEPTION_FILTER: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub extern "win64" fn SetUnhandledExceptionFilter(filter: usize) -> usize {
    UNHANDLED_EXCEPTION_FILTER.swap(filter, std::sync::atomic::Ordering::AcqRel)
}

/// Apply the guest filter using the caller's ABI.
pub fn dispatch_unhandled_exception<E>(
    invoke: impl FnOnce(usize) -> Result<i32, E>,
) -> Result<i32, E> {
    let filter = UNHANDLED_EXCEPTION_FILTER.load(std::sync::atomic::Ordering::Acquire);
    if filter != 0 {
        match invoke(filter)? {
            result @ (-1 | 1) => return Ok(result),
            _ => {}
        }
    }
    Ok(1) // EXCEPTION_EXECUTE_HANDLER
}

pub unsafe extern "win64" fn UnhandledExceptionFilter(info: *mut u8) -> i32 {
    dispatch_unhandled_exception(|address| {
        let callback: unsafe extern "win64" fn(*mut u8) -> i32 =
            unsafe { std::mem::transmute(address) };
        Ok::<_, std::convert::Infallible>(unsafe { callback(info) })
    })
    .unwrap()
}

#[cfg(test)]
#[test]
fn unhandled_exception_filter_replaces_clears_and_calls_guest_handler() {
    extern "win64" fn filter(info: *mut u8) -> i32 {
        if info.is_null() { 0 } else { -1 }
    }
    let address = filter as *const () as usize;
    let previous = SetUnhandledExceptionFilter(address);
    let mut info = 0;
    assert_eq!(unsafe { UnhandledExceptionFilter(&mut info) }, -1);
    assert_eq!(unsafe { UnhandledExceptionFilter(std::ptr::null_mut()) }, 1);
    assert_eq!(SetUnhandledExceptionFilter(0), address);
    assert_eq!(unsafe { UnhandledExceptionFilter(&mut info) }, 1);
    assert_eq!(SetUnhandledExceptionFilter(previous), 0);
}

pub extern "win64" fn TerminateProcess(_handle: usize, exit_code: u32) -> i32 {
    #[cfg(target_os = "linux")]
    if _handle != GetCurrentProcess() {
        let process = CHILD_EXIT_CODES.lock().unwrap().get(&_handle).cloned();
        let Some(process) = process else {
            rt::set_guest_last_error(6);
            return 0;
        };
        if is_query_process_handle(_handle) {
            rt::set_guest_last_error(5);
            return 0;
        }
        if process.pid != GetCurrentProcessId() {
            let Some(child) = process.child else {
                rt::set_guest_last_error(5);
                return 0;
            };
            let mut child = child.lock().unwrap();
            match child.has_exited() {
                Ok(false) => {}
                Ok(true) => {
                    rt::set_guest_last_error(5);
                    return 0;
                }
                Err(error) => {
                    rt::set_guest_last_error(crate::storage::file_error(&error));
                    return 0;
                }
            }
            if let Err(error) = child.process.kill() {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
            rt::log!(format_args!("TerminateProcess(pid={}, code={exit_code:#x})", process.pid));
            child.termination_code = Some(exit_code);
            return 1;
        }
    }
    rt::log!(format_args!("TerminateProcess(code={exit_code})"));
    rt::set_guest_exit_code(exit_code as i64);
    #[cfg(target_os = "linux")]
    notify_linux_exe_tls(0);
    std::process::exit(exit_code as i32);
}
// --- diskpart surface ---------------------------------------------------

fn standard_handle(which: i32) -> Option<&'static std::sync::atomic::AtomicUsize> {
    use std::sync::atomic::AtomicUsize;
    static INPUT: AtomicUsize = AtomicUsize::new(mead_console::HSTD_INPUT);
    static OUTPUT: AtomicUsize = AtomicUsize::new(mead_console::HSTD_OUTPUT);
    static ERROR: AtomicUsize = AtomicUsize::new(mead_console::HSTD_ERROR);
    match which {
        -10 => Some(&INPUT),
        -11 => Some(&OUTPUT),
        -12 => Some(&ERROR),
        _ => None,
    }
}

pub unsafe extern "win64" fn GetStdHandle(which: i32) -> usize {
    standard_handle(which).map_or_else(
        || {
            rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
            usize::MAX
        },
        |handle| handle.load(std::sync::atomic::Ordering::Relaxed),
    )
}

pub unsafe extern "win64" fn DeviceIoControl(
    _handle: usize,
    code: u32,
    _in_buf: *const u8,
    _in_size: u32,
    _out_buf: *mut u8,
    _out_size: u32,
    _returned: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    if crate::storage::supports_file_control(code) {
        if !_overlapped.is_null() {
            rt::set_guest_last_error(50);
            return 0;
        }
        let result = unsafe { crate::storage::file_control(_handle, code, _in_buf, _in_size, _out_buf, _out_size) };
        let (success, bytes) = match result {
            Ok(bytes) => (1, bytes),
            Err((code, bytes)) => {
                rt::set_guest_last_error(code);
                (0, bytes)
            }
        };
        if !_returned.is_null() {
            unsafe { _returned.write_unaligned(bytes) };
        }
        return success;
    }
    rt::set_guest_last_error(1); // ERROR_INVALID_FUNCTION
    rt::log!(format_args!(
        "DeviceIoControl(code=0x{code:X}) -> not implemented (diskless runtime)"
    ));
    0
}

pub extern "win64" fn ExitProcess(exit_code: u32) -> i32 {
    #[cfg(debug_assertions)]
    if rt::trace_output_enabled() {
        crate::msvcrt::trap_backtrace("kernel32!ExitProcess");
    }
    rt::log!(format_args!("ExitProcess(code={exit_code})"));
    rt::set_guest_exit_code(exit_code as i64);
    std::process::exit(exit_code as i32);
}

pub unsafe extern "win64" fn ExpandEnvironmentStringsA(
    source: *const u8, dest: *mut u8, count: u32,
) -> u32 {
    if source.is_null() || (dest.is_null() && count != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(source.cast()) }.to_bytes();
    let text = decode_code_page(bytes, GetACP()).0;
    let (bytes, _) = encode_code_page(&expand_env_vars(&text), GetACP(), b'?');
    let needed = bytes.len() as u32 + 1;
    if count >= needed {
        unsafe {
            dest.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
            dest.add(bytes.len()).write(0);
        }
    }
    needed
}

pub unsafe extern "win64" fn ExpandEnvironmentStringsW(
    source: *const u16,
    dest: *mut u16,
    count: u32,
) -> u32 {
    let text = rt::wide_to_string(source).unwrap_or_default();
    let expanded = expand_env_vars(&text);
    let units: Vec<u16> = expanded.encode_utf16().collect();
    let result = (units.len() + 1) as u32;
    if !dest.is_null() && count >= result {
        let slice = std::slice::from_raw_parts_mut(dest, result as usize);
        slice[..units.len()].copy_from_slice(&units);
        slice[units.len()] = 0;
    }
    result
}

pub(crate) fn expand_env_vars(mut text: &str) -> String {
    let mut out = String::new();
    while let Some(open) = text.find('%') {
        let Some(close) = text[open + 1..].find('%').map(|index| open + 1 + index) else {
            break;
        };
        out.push_str(&text[..open]);
        let name = &text[open + 1..close];
        if let Some(value) = crate::storage::lookup_guest_env(name) {
            out.push_str(&value);
        } else {
            out.push_str(&text[open..=close]);
        }
        text = &text[close + 1..];
    }
    out.push_str(text);
    out
}

pub const FORMAT_MESSAGE_ALLOCATE_BUFFER: u32 = 0x0100;
pub const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x0200;
const FORMAT_MESSAGE_FROM_STRING: u32 = 0x0400;
pub const FORMAT_MESSAGE_ARGUMENT_ARRAY: u32 = 0x2000;

/// Render a message while leaving argument width and allocation to the caller.
pub unsafe fn format_message_wide(
    flags: u32,
    source: *const u8,
    message_id: u32,
    mut argument: impl FnMut(usize) -> Option<usize>,
) -> Vec<u16> {
    unsafe { render_format_message(flags, source, message_id, false, &mut argument) }
        .encode_utf16().collect()
}

pub unsafe fn format_message_ansi(
    flags: u32, source: *const u8, message_id: u32, mut argument: impl FnMut(usize) -> Option<usize>,
) -> Vec<u8> {
    unsafe { render_format_message(flags, source, message_id, true, &mut argument) }.into_bytes()
}

unsafe fn render_format_message(
    flags: u32, source: *const u8, message_id: u32, ansi: bool,
    argument: &mut impl FnMut(usize) -> Option<usize>,
) -> String {
    let pattern = if (flags & FORMAT_MESSAGE_FROM_STRING != 0) && !source.is_null() {
        if ansi {
            unsafe { ms_string(source) }
        } else {
            unsafe { rt::wide_to_string(source.cast()) }.unwrap_or_default()
        }
    } else if let Some(msg) = crate::resources::lookup_message_table(message_id) {
        msg
    } else {
        format!("Mead runtime: error {message_id}")
    };

    let text = if flags & FORMAT_MESSAGE_IGNORE_INSERTS != 0 {
        pattern
    } else {
        let mut rendered = String::new();
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' {
                match chars.peek().copied() {
                    Some('%') => {
                        chars.next();
                        rendered.push('%');
                        continue;
                    }
                    Some('0') => {
                        chars.next();
                        break;
                    }
                    Some('n') => {
                        chars.next();
                        rendered.push_str("\r\n");
                        continue;
                    }
                    Some('r') => {
                        chars.next();
                        rendered.push('\r');
                        continue;
                    }
                    Some('t') => {
                        chars.next();
                        rendered.push('\t');
                        continue;
                    }
                    Some(digit @ '1'..='9') => {
                        chars.next();
                        let mut number = digit.to_digit(10).unwrap() as usize;
                        if let Some(second) = chars.peek().and_then(|next| next.to_digit(10)) {
                            chars.next();
                            number = number * 10 + second as usize;
                        }
                        let mut format = String::new();
                        if chars.peek() == Some(&'!') {
                            chars.next();
                            for ch in chars.by_ref() {
                                if ch == '!' { break; }
                                format.push(ch);
                            }
                        }
                        if let Some(value) = argument(number - 1) {
                            rendered.push_str(&unsafe { format_message_insert(value, &format, ansi) });
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            rendered.push(c);
        }
        rendered
    };
    text
}

unsafe fn format_message_insert(value: usize, format: &str, ansi: bool) -> String {
    let conversion = format.chars().last().unwrap_or('s');
    let modifiers = if format.is_empty() { "" } else { &format[..format.len() - conversion.len_utf8()] };
    let flags = modifiers.trim_end_matches(['h', 'l', 'w']);
    let (width, precision) = flags.split_once('.').map_or((flags, None), |(width, precision)| {
        (width, precision.parse::<usize>().ok())
    });
    let left = width.starts_with('-');
    let zero = width.starts_with('0') && !left;
    let width = width.trim_start_matches(['-', '+', '#', ' ']).parse::<usize>().unwrap_or(0).min(4096);
    let mut text = match conversion {
        'd' | 'i' => (value as i32).to_string(),
        'u' => (value as u32).to_string(),
        'x' => format!("{:x}", value as u32),
        'X' => format!("{:X}", value as u32),
        'o' => format!("{:o}", value as u32),
        'p' => format!("{value:X}"),
        'c' | 'C' => char::from_u32(value as u16 as u32).unwrap_or(char::REPLACEMENT_CHARACTER).to_string(),
        's' | 'S' if value > 0x1_0000 => {
            if modifiers.ends_with('h') || (!modifiers.ends_with(['l', 'w']) && (ansi == (conversion == 's'))) {
                unsafe { std::ffi::CStr::from_ptr(value as *const i8) }.to_string_lossy().into_owned()
            } else {
                unsafe { rt::wide_to_string(value as *const u16) }.unwrap_or_default()
            }
        }
        _ => String::new(),
    };
    if matches!(conversion, 's' | 'S') {
        if let Some(precision) = precision {
            text = text.chars().take(precision).collect();
        }
    }
    if left {
        format!("{text:<width$}")
    } else if zero && matches!(conversion, 'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'p') {
        if let Some(digits) = text.strip_prefix('-') {
            format!("-{digits:0>width$}", width = width.saturating_sub(1))
        } else {
            format!("{text:0>width$}")
        }
    } else {
        format!("{text:>width$}")
    }
}

pub unsafe extern "win64" fn FormatMessageW(
    flags: u32,
    source: *const u8,
    message_id: u32,
    _lang: u32,
    buffer: *mut u16,
    count: u32,
    args: usize,
) -> u32 {
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let arg_array = unsafe { format_argument_array(flags, args) };
    let flags_for_render = if args == 0 { flags | FORMAT_MESSAGE_IGNORE_INSERTS } else { flags };
    let units = unsafe { format_message_wide(flags_for_render, source, message_id, |index| {
        (!arg_array.is_null()).then(|| arg_array.add(index).read_unaligned())
    }) };
    let needed = units.len() + 1;
    if flags & FORMAT_MESSAGE_ALLOCATE_BUFFER != 0 {
        let size = needed.max(count as usize) * 2;
        let alloc = LocalAlloc(0x40, size) as *mut u16;
        if alloc.is_null() {
            rt::set_guest_last_error(8);
            return 0;
        }
        unsafe {
            write_wide_zero_terminated(alloc, &units);
            (buffer as *mut usize).write_unaligned(alloc as usize);
        }
        return units.len() as u32;
    }
    if (count as usize) < needed {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { write_wide_zero_terminated(buffer, &units).unwrap_or(0) }
}

unsafe fn format_argument_array(flags: u32, args: usize) -> *const usize {
    if args == 0 || flags & FORMAT_MESSAGE_IGNORE_INSERTS != 0 {
        std::ptr::null()
    } else if flags & FORMAT_MESSAGE_ARGUMENT_ARRAY != 0 {
        args as *const usize
    } else {
        let candidate = unsafe { (args as *const usize).read_unaligned() };
        if candidate > 0x1_0000 { candidate as *const usize } else { args as *const usize }
    }
}

pub unsafe extern "win64" fn FormatMessageA(
    flags: u32, source: *const u8, message_id: u32, _lang: u32,
    buffer: *mut u8, count: u32, args: usize,
) -> u32 {
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let arg_array = unsafe { format_argument_array(flags, args) };
    let render_flags = if args == 0 { flags | FORMAT_MESSAGE_IGNORE_INSERTS } else { flags };
    let text = unsafe {
        render_format_message(render_flags, source, message_id, true, &mut |index| {
            (!arg_array.is_null()).then(|| arg_array.add(index).read_unaligned())
        })
    };
    let needed = text.len() + 1;
    let output = if flags & FORMAT_MESSAGE_ALLOCATE_BUFFER != 0 {
        let address = LocalAlloc(0x40, needed.max(count as usize)) as *mut u8;
        if address.is_null() {
            rt::set_guest_last_error(8);
            return 0;
        }
        unsafe { buffer.cast::<usize>().write_unaligned(address as usize) };
        address
    } else {
        if (count as usize) < needed {
            rt::set_guest_last_error(122);
            return 0;
        }
        buffer
    };
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), output, text.len());
        output.add(text.len()).write(0);
    }
    text.len() as u32
}

/// Write a wide zero-terminated copy into `buffer`, returning chars written.
pub unsafe fn write_wide_zero_terminated(buffer: *mut u16, units: &[u16]) -> Option<u32> {
    if buffer.is_null() {
        return None;
    }
    for (i, v) in units.iter().enumerate() {
        buffer.add(i).write(*v);
    }
    buffer.add(units.len()).write(0);
    Some(units.len() as u32)
}

pub(crate) const COMPUTER_NAME: &str = "MEAD";

unsafe fn write_computer_name<T: Copy>(buffer: *mut T, size: *mut u32, name: &[T], nul: T) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let length = name.len() as u32;
    if buffer.is_null() || unsafe { size.read_unaligned() } <= length {
        unsafe { size.write_unaligned(length + 1) };
        rt::set_guest_last_error(111); // ERROR_BUFFER_OVERFLOW
        return 0;
    }
    for (index, unit) in name.iter().copied().chain([nul]).enumerate() {
        unsafe { buffer.add(index).write_unaligned(unit) };
    }
    unsafe { size.write_unaligned(length) };
    1
}

pub unsafe extern "win64" fn GetComputerNameA(buffer: *mut u8, size: *mut u32) -> i32 {
    unsafe { write_computer_name(buffer, size, COMPUTER_NAME.as_bytes(), 0) }
}

pub unsafe extern "win64" fn GetComputerNameW(buffer: *mut u16, size: *mut u32) -> i32 {
    let units: Vec<u16> = COMPUTER_NAME.encode_utf16().collect();
    unsafe { write_computer_name(buffer, size, &units, 0) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetComputerNameExW(
    format: u32, buffer: *mut u16, size: *mut u32,
) -> i32 {
    if size.is_null() || format > 7 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let name = if format % 4 == 2 { "" } else { "MEAD" };
    let length = name.len() as u32;
    let capacity = unsafe { size.read_unaligned() };
    if buffer.is_null() || capacity <= length {
        unsafe { size.write_unaligned(length + 1) };
        rt::set_guest_last_error(234);
        return 0;
    }
    for (index, unit) in name.encode_utf16().chain([0]).enumerate() {
        unsafe { buffer.add(index).write_unaligned(unit) };
    }
    unsafe { size.write_unaligned(length) };
    1
}

static CONSOLE_OUTPUT_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(3);
static CONSOLE_ERROR_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(3);

pub(crate) fn write_guest_console(stderr: bool, bytes: &[u8]) -> std::io::Result<usize> {
    use std::io::IsTerminal;
    let terminal = if stderr { std::io::stderr().is_terminal() } else { std::io::stdout().is_terminal() };
    let page = GetConsoleOutputCP();
    if terminal && page != 65001 {
        let text = decode_console_text(bytes, page);
        write_guest_console_utf8(stderr, text.as_bytes())?;
        return Ok(bytes.len());
    }
    write_guest_console_utf8(stderr, bytes)
}

fn write_guest_console_utf8(stderr: bool, bytes: &[u8]) -> std::io::Result<usize> {
    let slot = if stderr { &CONSOLE_ERROR_MODE } else { &CONSOLE_OUTPUT_MODE };
    mead_console::write_console_bytes_with_mode(
        stderr, bytes, slot.load(std::sync::atomic::Ordering::Relaxed),
    )
}

static CONSOLE_INPUT_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(7);
static CONSOLE_WIDE_INPUT: std::sync::Mutex<std::collections::VecDeque<u16>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

#[cfg(target_os = "linux")]
static CONSOLE_BYTE_INPUT: std::sync::Mutex<std::collections::VecDeque<u8>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

#[cfg(target_os = "linux")]
pub(crate) struct ConsoleTerminalMode {
    fd: i32,
    previous: libc::termios,
}

#[cfg(target_os = "linux")]
impl ConsoleTerminalMode {
    pub(crate) fn apply(fd: i32, mode: u32) -> std::io::Result<Self> {
        Self::with_timeout(fd, mode, 0)
    }

    pub(crate) fn with_timeout(fd: i32, mode: u32, timeout: u8) -> std::io::Result<Self> {
        Self::with_read_limits(fd, mode, u8::from(timeout == 0), timeout)
    }

    fn with_read_limits(fd: i32, mode: u32, minimum: u8, timeout: u8) -> std::io::Result<Self> {
        let mut previous = std::mem::MaybeUninit::uninit();
        if unsafe { libc::tcgetattr(fd, previous.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let previous = unsafe { previous.assume_init() };
        let mut configured = previous;
        configured.c_lflag &= !(libc::ISIG | libc::ICANON | libc::ECHO | libc::ECHONL);
        for (flag, termios) in [(1, libc::ISIG), (2, libc::ICANON), (4, libc::ECHO)] {
            if mode & flag != 0 {
                configured.c_lflag |= termios;
            }
        }
        if mode & 2 == 0 {
            configured.c_cc[libc::VMIN] = minimum;
            configured.c_cc[libc::VTIME] = timeout;
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &configured) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd, previous })
    }
}

#[cfg(target_os = "linux")]
impl Drop for ConsoleTerminalMode {
    fn drop(&mut self) {
        while unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.previous) } < 0 {
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }
}

fn with_console_input<T>(
    read: impl FnOnce(&mut std::io::StdinLock<'_>, bool) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut stdin = std::io::stdin().lock();
    #[cfg(target_os = "linux")]
    if crate::storage::is_terminal(0) {
        let mode = CONSOLE_INPUT_MODE.load(std::sync::atomic::Ordering::Relaxed);
        let _terminal = ConsoleTerminalMode::apply(libc::STDIN_FILENO, mode)?;
        return read(&mut stdin, mode & 2 != 0);
    }
    read(&mut stdin, true)
}

pub(crate) fn read_guest_console(target: &mut [u8]) -> std::io::Result<usize> {
    read_console_bytes(target, false)
}

fn read_console_bytes(target: &mut [u8], normalize_line: bool) -> std::io::Result<usize> {
    use std::io::Read;
    if target.is_empty() {
        return Ok(0);
    }
    with_console_input(|stdin, line_mode| {
        #[cfg(target_os = "linux")]
        if crate::storage::is_terminal(0) {
            let mut bytes = CONSOLE_BYTE_INPUT.lock().unwrap();
            let page = GetConsoleCP();
            if bytes.is_empty() {
                let mut text = CONSOLE_WIDE_INPUT.lock().unwrap();
                let complete = console_input::take_text(&mut text, line_mode);
                if !text.is_empty() || (line_mode && normalize_line) || page != 65001 {
                    if !complete && (line_mode || text.is_empty()) {
                        text.extend(read_console_text(stdin, line_mode)?);
                    }
                    let units = text.make_contiguous();
                    let decoded = String::from_utf16_lossy(units);
                    bytes.extend(encode_console_text(&decoded, page));
                    text.clear();
                }
            }
            if !bytes.is_empty() || (line_mode && normalize_line) || page != 65001 {
                let count = bytes.len().min(target.len());
                for (destination, byte) in target.iter_mut().zip(bytes.drain(..count)) {
                    *destination = byte;
                }
                return Ok(count);
            }
        }
        let _ = (line_mode, normalize_line);
        stdin.read(target)
    })
}

fn console_mode_slot(handle: usize) -> Option<(bool, &'static std::sync::atomic::AtomicU32)> {

    #[cfg(target_os = "linux")]
    let index = crate::storage::stdio_index(handle).filter(|&fd| crate::storage::is_terminal(fd))?;
    #[cfg(not(target_os = "linux"))]
    let index = match handle {
        mead_console::HSTD_INPUT => 0,
        mead_console::HSTD_OUTPUT => 1,
        mead_console::HSTD_ERROR => 2,
        _ => return None,
    };
    match index {
        0 => Some((true, &CONSOLE_INPUT_MODE)),
        1 => Some((false, &CONSOLE_OUTPUT_MODE)),
        2 => Some((false, &CONSOLE_ERROR_MODE)),
        _ => None,
    }
}

pub unsafe extern "win64" fn GetConsoleMode(handle: usize, mode: *mut u32) -> i32 {
    let Some((_, slot)) = console_mode_slot(handle) else {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    };
    if mode.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    unsafe { mode.write_unaligned(slot.load(std::sync::atomic::Ordering::Relaxed)) };
    1
}

pub extern "win64" fn GetFileType(handle: usize) -> u32 {
    crate::storage::GetFileType(handle)
}

static CONSOLE_INPUT_CP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(65001);
static CONSOLE_OUTPUT_CP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(65001);

pub extern "win64" fn GetConsoleCP() -> u32 {
    CONSOLE_INPUT_CP.load(std::sync::atomic::Ordering::Relaxed)
}

pub extern "win64" fn GetConsoleOutputCP() -> u32 {
    CONSOLE_OUTPUT_CP.load(std::sync::atomic::Ordering::Relaxed)
}

fn set_console_code_page(slot: &std::sync::atomic::AtomicU32, page: u32) -> i32 {
    if IsValidCodePage(page) == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    slot.store(page, std::sync::atomic::Ordering::Relaxed);
    1
}

pub extern "win64" fn SetConsoleCP(page: u32) -> i32 {
    set_console_code_page(&CONSOLE_INPUT_CP, page)
}

pub extern "win64" fn SetConsoleOutputCP(page: u32) -> i32 {
    set_console_code_page(&CONSOLE_OUTPUT_CP, page)
}

mod console_oem;

pub(crate) fn decode_code_page(bytes: &[u8], page: u32) -> (std::borrow::Cow<'_, str>, bool) {
    if let Some(table) = console_oem::table(page) {
        let text = bytes.iter().map(|&byte| {
            if byte < 128 { char::from(byte) }
            else { char::from_u32(table[usize::from(byte - 128)].into()).unwrap() }
        }).collect::<String>();
        return (text.into(), false);
    }
    code_page_encoding(page).unwrap().decode_without_bom_handling(bytes)
}

fn decode_console_text(bytes: &[u8], page: u32) -> std::borrow::Cow<'_, str> {
    decode_code_page(bytes, page).0
}

#[cfg(target_os = "linux")]
fn encode_console_text(text: &str, page: u32) -> Vec<u8> {
    encode_code_page(text, page, b'?').0
}

pub(crate) fn encode_code_page(text: &str, page: u32, replacement: u8) -> (Vec<u8>, bool) {
    if let Some(table) = console_oem::table(page) {
        let mut replaced = false;
        let bytes = text.chars().map(|character| {
            if character.is_ascii() {
                character as u8
            } else if let Some(index) = table.iter().position(|&unit| u32::from(unit) == character as u32) {
                index as u8 + 128
            } else {
                replaced = true;
                replacement
            }
        }).collect();
        return (bytes, replaced);
    }
    let encoding = code_page_encoding(page).unwrap();
    let (bytes, _, failed) = encoding.encode(text);
    if !failed {
        return (bytes.into_owned(), false);
    }
    let mut bytes = Vec::new();
    for character in text.chars() {
        let mut utf8 = [0; 4];
        let (encoded, _, failed) = encoding.encode(character.encode_utf8(&mut utf8));
        if failed {
            bytes.push(replacement);
        } else {
            bytes.extend_from_slice(&encoded);
        }
    }
    (bytes, true)
}

/// Guest handle for the mead process heap.
pub const PROCESS_HEAP: usize = 0x2_0001;
/// Guest pseudo handle for the current thread.
pub const CURRENT_THREAD: usize = 0x2_0002;

/// `GetProcessHeap` — the guest's process heap handle.
pub extern "win64" fn GetProcessHeap() -> usize {
    PROCESS_HEAP
}

/// `LoadLibraryW`/`LoadLibraryA` — tokens only for DLLs mead translates.
///
/// A NULL return means "module absent", exactly like a missing file: guests
/// treat optional DLLs as absent and keep their internal fallbacks (winit,
/// wgpu and DiskPart's COM loader all do). Handing out tokens for
/// unimplemented DLLs steers guests into code paths that expect exports that
/// do not exist, so only translated modules get tokens.
/// Linux accepts the same translated module set as Windows: the CRT's
/// delay-load machinery (`LoadLibraryExW("kernel32")` and
/// `api-ms-win-core-*`) must behave identically on both hosts. The Vulkan
/// translation layer keeps its own loader path.
#[cfg(target_os = "linux")]
fn mead_module(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    let file = lowered.rsplit(['\\', '/']).next().unwrap_or(&lowered);
    let stem = file.strip_suffix(".dll").unwrap_or(file);
    #[cfg(target_os = "linux")]
    if matches!(stem, "dbghelp" | "bcrypt" | "xmllite" | "dxva2") {
        return true;
    }
    matches!(
        stem,
        "kernel32"
            | "user32"
            | "ntdll"
            | "pathcch"
            | "shcore"
            | "shlwapi"
            | "ole32"
            | "combase"
            | "oleaut32"
            | "propsys"
            | "uxtheme"
            | "dwmapi"
            | "gdi32"
            | "imm32"
            | "shell32"
            | "advapi32"
            | "authz"
            | "uiautomationcore"
            | "secur32"
            | "sspicli"
            | "comctl32"
            | "comdlg32"
            | "version"
            | "rpcrt4"
            | "msvcrt"
            | "ucrtbase"
            | "ws2_32"
            | "wsock32"
            | "bcryptprimitives"
            | "winhttp"
            | "powrprof"
            | "psapi"
            | "ext-ms-win-cmd-util-l1-1-0"
            | "cmdext"
            | "ext-ms-win-ntuser-sysparams-ext-l1-1-1"
    ) || stem.starts_with("api-ms-win-core-")
        || stem.starts_with("api-ms-win-crt-")
        || file == "vulkan-1.dll"
        || matches!(stem, "d3d11" | "d3d12" | "dcomp" | "dxgi" | "d3dcompiler_47" | "dwrite")
        || (stem == "opengl32" && crate::opengl::available())
}

#[cfg(windows)]
fn mead_module(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    let file = lowered.rsplit(['\\', '/']).next().unwrap_or(&lowered);
    let stem = file.strip_suffix(".dll").unwrap_or(file);
    matches!(
        stem,
        "kernel32"
            | "user32"
            | "ntdll"
            | "pathcch"
            | "shcore"
            | "ole32"
            | "oleaut32"
            | "uxtheme"
            | "dwmapi"
            | "gdi32"
            | "imm32"
            | "shell32"
            | "advapi32"
            | "comctl32"
            | "comdlg32"
            | "version"
            | "rpcrt4"
            | "msvcrt"
            | "ucrtbase"
            | "ext-ms-win-cmd-util-l1-1-0"
            | "cmdext"
            | "ext-ms-win-ntuser-sysparams-ext-l1-1-1"
    ) || stem.starts_with("api-ms-win-core-")
        || stem.starts_with("api-ms-win-crt-")
}

#[cfg(not(any(target_os = "linux", windows)))]
fn mead_module(_name: &str) -> bool {
    false
}

/// Backend modules may use the host's native graphics implementation. The
/// Windows runner forwards D3D12/DXGI to the host; the Linux runner translates
/// the Vulkan API set to the host loader instead.
#[cfg(windows)]
fn host_backend_module(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    let file = lowered.rsplit(['\\', '/']).next().unwrap_or(&lowered);
    matches!(
        file,
        "d3d12.dll" | "dxgi.dll" | "d3dcompiler_47.dll" | "dxcompiler.dll" | "dcomp.dll"
    )
}

#[cfg(target_os = "linux")]
mod linux_dll;
#[cfg(target_os = "linux")]
pub use linux_dll::{StaticTls, install_import_traps, with_dll_initialization};

struct GuestDllModule {
    name: String,
    path: std::path::PathBuf,
    base: usize,
    size: usize,
    #[cfg(target_os = "linux")]
    timestamp: u32,
    entry_rva: u32,
    exports: Option<mead_pe::ExportDirectory>,
    ref_count: usize,
    has_static_tls: bool,
    #[cfg(target_os = "linux")]
    linux: linux_dll::LinuxDll,
}

static GUEST_DLL_MODULES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, GuestDllModule>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn normalize_dll_stem(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
    file.strip_suffix(".dll").unwrap_or(file).to_string()
}

#[cfg(target_os = "linux")]
mod linux_ntdll_image;

#[cfg(target_os = "linux")]
fn builtin_guest_module(name: &str) -> Option<usize> {
    (normalize_dll_stem(name) == "ntdll").then(linux_ntdll_image::base).flatten()
}

#[cfg(target_os = "linux")]
pub(crate) fn builtin_ntdll_export(name: &str) -> Option<usize> {
    linux_ntdll_image::export(linux_ntdll_image::base()?, name)
}

pub fn find_loaded_guest_dll(name: &str) -> Option<usize> {
    #[cfg(target_os = "linux")]
    if let Some(module) = builtin_guest_module(name) {
        return Some(module);
    }
    let target_stem = normalize_dll_stem(name);
    if target_stem.is_empty() {
        return None;
    }
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    modules.values().find_map(|m| {
        (normalize_dll_stem(&m.name) == target_stem).then_some(m.base)
    })
}

pub fn find_guest_dll_by_address(address: usize) -> Option<usize> {
    #[cfg(target_os = "linux")]
    if let Some(module) = linux_ntdll_image::containing(address) {
        return Some(module);
    }
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    modules.values().find_map(|m| {
        (address >= m.base && address < m.base.saturating_add(m.size)).then_some(m.base)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn guest_dll_range(address: usize) -> Option<(usize, usize)> {
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    modules.values().find_map(|module| {
        (module.base..module.base.saturating_add(module.size))
            .contains(&address).then_some((module.base, module.size))
    })
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn K32EnumProcessModules(
    process: usize, output: *mut usize, capacity: u32, needed: *mut u32,
) -> i32 {
    if needed.is_null() || (output.is_null() && capacity != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let pid = GetProcessId(process);
    if pid == 0 {
        return 0;
    }
    if pid != GetCurrentProcessId() || is_query_process_handle(process) {
        rt::set_guest_last_error(5);
        return 0;
    }
    let mut modules: Vec<_> = GUEST_DLL_MODULES.lock().unwrap().keys().copied().collect();
    modules.sort_unstable();
    let main = rt::guest_image_base() as usize;
    let loaded = (main != 0).then_some(main).into_iter().chain(modules.iter().copied());
    let width = std::mem::size_of::<usize>();
    let total = (modules.len() + usize::from(main != 0)) * width;
    unsafe { needed.write_unaligned(total as u32) };
    for (index, handle) in loaded.take(capacity as usize / width).enumerate() {
        unsafe { output.add(index).write_unaligned(handle) };
    }
    1
}

#[cfg(target_os = "linux")]
pub(crate) fn dump_guest_modules() -> Vec<crate::dbghelp::Module> {
    let mut modules: Vec<_> = GUEST_DLL_MODULES.lock().unwrap().values().map(|module| {
        crate::dbghelp::Module {
            base: module.base as u64,
            size: module.size as u32,
            timestamp: module.timestamp,
            name: crate::storage::dos_path(&module.path).unwrap_or_else(|| module.name.clone()),
        }
    }).collect();
    modules.sort_unstable_by_key(|module| module.base);
    let base = rt::guest_image_base();
    if base != 0 {
        modules.insert(0, crate::dbghelp::Module {
            base,
            size: rt::guest_image_size() as u32,
            timestamp: MAIN_IMAGE_TIMESTAMP.load(std::sync::atomic::Ordering::Relaxed),
            name: guest_module_filename(0),
        });
    }
    modules
}

#[cfg(target_os = "linux")]
static MAIN_IMAGE_TIMESTAMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "linux")]
pub fn set_main_image_timestamp(timestamp: u32) {
    MAIN_IMAGE_TIMESTAMP.store(timestamp, std::sync::atomic::Ordering::Relaxed);
}

pub fn get_guest_dll_path(module: usize) -> Option<String> {
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    modules
        .get(&module)
        .map(|m| m.path.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
static DEFAULT_DLL_DIRS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "linux")]
static USER_DLL_DIRS: std::sync::Mutex<std::collections::BTreeMap<usize, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(target_os = "linux")]
static DLL_DIRECTORY: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetDllDirectoryA(directory: *const u8) -> i32 {
    let wide = unsafe { crate::storage::ansi_path(directory) };
    unsafe { SetDllDirectoryW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr())) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetDllDirectoryW(directory: *const u16) -> i32 {
    let path = unsafe { rt::wide_to_string(directory) };
    if path.as_ref().is_some_and(|path| path.encode_utf16().count() > 32766) {
        rt::set_guest_last_error(206);
        return 0;
    }
    *DLL_DIRECTORY.lock().unwrap() = path;
    1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn dll_directory_respects_explicit_search_flags() {
    let directory = std::env::temp_dir().join(format!("mead-dll-directory-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let name = "mead-dll-directory-fixture.dll";
    let file = directory.join(name);
    std::fs::write(&file, []).unwrap();
    let ansi = std::ffi::CString::new(directory.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { SetDllDirectoryA(ansi.as_ptr().cast()) }, 1);
    let legacy = resolve_guest_dll_path(name, 0);
    let user = resolve_guest_dll_path(name, LOAD_LIBRARY_SEARCH_USER_DIRS);
    let system = resolve_guest_dll_path(name, LOAD_LIBRARY_SEARCH_SYSTEM32);
    assert_eq!(unsafe { SetDllDirectoryW([0].as_ptr()) }, 1);
    let empty = resolve_guest_dll_path(name, 0);
    assert_eq!(unsafe { SetDllDirectoryW(std::ptr::null()) }, 1);
    std::fs::remove_dir_all(directory).unwrap();
    assert_eq!(legacy.as_ref(), Some(&file));
    assert_eq!(user.as_ref(), Some(&file));
    assert_eq!(system, None);
    assert_eq!(empty, None);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn AddDllDirectory(directory: *const u16) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT_COOKIE: AtomicUsize = AtomicUsize::new(1);

    let path = unsafe { rt::wide_to_string(directory) }.unwrap_or_default();
    let bytes = path.as_bytes();
    if !matches!(bytes.get(1..3), Some([b':', b'\\' | b'/'])) && !path.starts_with(r"\\") {
        rt::set_guest_last_error(87);
        return 0;
    }
    let directory = crate::storage::host_path(&path).and_then(|path| {
        if path.metadata()?.is_dir() {
            Ok(path)
        } else {
            Err(std::io::ErrorKind::NotADirectory.into())
        }
    });
    if let Err(error) = directory {
        rt::set_guest_last_error(crate::storage::file_error(&error));
        return 0;
    }
    let cookie = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed);
    USER_DLL_DIRS.lock().unwrap().insert(cookie, path);
    cookie
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RemoveDllDirectory(cookie: usize) -> i32 {
    if USER_DLL_DIRS.lock().unwrap().remove(&cookie).is_some() {
        return 1;
    }
    rt::set_guest_last_error(87);
    0
}

#[cfg(target_os = "linux")]
const LOAD_LIBRARY_SEARCH_USER_DIRS: u32 = 0x0400;
#[cfg(target_os = "linux")]
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0800;
#[cfg(target_os = "linux")]
const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x1000;
const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0200;

#[cfg(target_os = "linux")]
pub extern "win64" fn SetDefaultDllDirectories(flags: u32) -> i32 {
    const DEFAULTS: u32 = LOAD_LIBRARY_SEARCH_APPLICATION_DIR
        | LOAD_LIBRARY_SEARCH_USER_DIRS
        | LOAD_LIBRARY_SEARCH_SYSTEM32;
    if flags == 0 || flags & !(DEFAULTS | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let search = if flags & LOAD_LIBRARY_SEARCH_DEFAULT_DIRS != 0 {
        flags | DEFAULTS
    } else {
        flags
    };
    DEFAULT_DLL_DIRS.store(search, std::sync::atomic::Ordering::Relaxed);
    1
}

fn resolve_guest_dll_path(name: &str, _flags: u32) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    let clean = name.trim().replace('\\', "/");
    #[cfg(not(target_os = "linux"))]
    let clean = name.trim().replace('/', "\\");
    if clean.is_empty() {
        return None;
    }
    let with_ext = if clean.to_ascii_lowercase().ends_with(".dll") {
        clean.clone()
    } else {
        format!("{clean}.dll")
    };
    let file_only = std::path::Path::new(&with_ext)
        .file_name()
        .map(std::path::PathBuf::from)?;

    let qualified = clean.contains('/') || clean.contains('\\') || clean.as_bytes().get(1) == Some(&b':');
    #[cfg(target_os = "linux")]
    let search = {
        let explicit = _flags & 0x1f00;
        if explicit == 0 {
            DEFAULT_DLL_DIRS.load(std::sync::atomic::Ordering::Relaxed)
        } else if explicit & LOAD_LIBRARY_SEARCH_DEFAULT_DIRS != 0 {
            explicit | LOAD_LIBRARY_SEARCH_APPLICATION_DIR
                | LOAD_LIBRARY_SEARCH_USER_DIRS | LOAD_LIBRARY_SEARCH_SYSTEM32
        } else {
            explicit
        }
    };
    #[cfg(target_os = "linux")]
    let dll_directory = DLL_DIRECTORY.lock().unwrap().clone();
    #[cfg(target_os = "linux")]
    let search_current_directory = search == 0 && dll_directory.is_none();
    #[cfg(not(target_os = "linux"))]
    let search = 0;
    #[cfg(not(target_os = "linux"))]
    let search_current_directory = true;
    let mut candidates: Vec<_> = if qualified || search_current_directory {
        [clean.as_str(), with_ext.as_str()].into_iter()
            .filter_map(|name| crate::storage::host_path(name).ok()).collect()
    } else {
        Vec::new()
    };
    #[cfg(target_os = "linux")]
    if !qualified && (_flags & 0x1f00 == 0 || _flags & 0x0100 != 0) {
        if let Some(path) = linux_dll::dependency_candidate(&file_only) {
            candidates.insert(0, path);
        }
    }
    if !qualified && (search == 0 || search & LOAD_LIBRARY_SEARCH_APPLICATION_DIR != 0) {
        if let Some(first) = rt::guest_args().first() {
            if let Some((parent, _)) = first.rsplit_once(['/', '\\']) {
                let candidate = format!("{parent}/{}", file_only.to_string_lossy());
                if let Ok(path) = crate::storage::host_path(&candidate) {
                    candidates.push(path);
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if !qualified && (search == 0 || search & LOAD_LIBRARY_SEARCH_USER_DIRS != 0) {
        if let Some(directory) = dll_directory.filter(|directory| !directory.is_empty()) {
            let name = format!("{directory}\\{}", file_only.display());
            if let Ok(path) = crate::storage::host_path(&name) {
                candidates.push(path);
            }
        }
    }
    #[cfg(target_os = "linux")]
    if !qualified && search & LOAD_LIBRARY_SEARCH_USER_DIRS != 0 {
        candidates.extend(USER_DLL_DIRS.lock().unwrap().values().filter_map(|directory| {
            crate::storage::host_path(&format!("{directory}\\{}", file_only.display())).ok()
        }));
    }
    #[cfg(target_os = "linux")]
    if !qualified && (search == 0 || search & LOAD_LIBRARY_SEARCH_SYSTEM32 != 0) {
        if let Ok(path) = crate::storage::host_path(&format!(r"C:\Windows\System32\{}", file_only.display())) {
            candidates.push(path);
        }
        if let Ok(path) = crate::storage::host_path(&format!(
            r"{}\{}", crate::storage::VC_REDIST_X64_DIRECTORY, file_only.display()
        )) {
            candidates.push(path);
        }
    }
    #[cfg(not(target_os = "linux"))]
    candidates.push(std::path::PathBuf::from("testapps").join(&file_only));

    #[cfg(target_os = "linux")]
    if crate::storage::drives::mask().is_some() {
        return candidates.into_iter().find(|path| {
            path.is_file() && crate::storage::drives::external_dll_allowed(path)
        });
    }
    #[cfg(target_os = "linux")]
    {
        for candidate in candidates {
            if candidate.is_file() {
                return Some(candidate);
            }
            let Some(name) = candidate.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let directory = candidate.parent().filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            if let Ok(entries) = directory.read_dir() {
                if let Some(entry) = entries.flatten().find(|entry| {
                    entry.file_name().to_str().is_some_and(|file| file.eq_ignore_ascii_case(name))
                        && entry.path().is_file()
                }) {
                    return Some(entry.path());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    candidates.into_iter().find(|p| p.is_file())
}

pub(crate) fn load_guest_dll_for_import(name: &str) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        linux_dll::load(name, true, 0)
    }
    #[cfg(not(target_os = "linux"))]
    load_or_find_guest_dll(name)
}

#[cfg(target_os = "linux")]
pub fn load_or_find_guest_dll(name: &str) -> Option<usize> {
    linux_dll::load(name, false, 0)
}

#[cfg(not(target_os = "linux"))]
pub fn load_or_find_guest_dll(name: &str) -> Option<usize> {
    if let Some(existing_base) = find_loaded_guest_dll(name) {
        if let Some(m) = GUEST_DLL_MODULES.lock().unwrap().get_mut(&existing_base) {
            m.ref_count += 1;
        }
        return Some(existing_base);
    }

    let path = resolve_guest_dll_path(name, 0)?;
    let bytes = std::fs::read(&path).ok()?;
    let img = mead_pe::Image::parse(&bytes).ok()?;
    let size = img.optional.size_of_image as usize;
    if size == 0 {
        return None;
    }

    #[cfg(windows)]
    let actual_base = {
        let ptr = unsafe { host_virtual_alloc(0, size, 0x3000, 0x40) };
        if ptr == 0 {
            return None;
        }
        ptr
    };
    #[cfg(not(windows))]
    let actual_base = rt::arena().alloc_tracked(size, 0x1_0000) as usize;

    let mapped = mead_loader::MappedImage::rebased(&img, actual_base as u64).ok()?;
    unsafe {
        std::ptr::copy_nonoverlapping(
            mapped.bytes().as_ptr(),
            actual_base as *mut u8,
            mapped.size(),
        );
    }

    // Store module metadata before binding/DllMain so recursive lookups succeed.
    let exports = img.exports().cloned();
    let entry_rva = img.optional.entry_rva;
    let file_label = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string());
    GUEST_DLL_MODULES.lock().unwrap().insert(
        actual_base,
        GuestDllModule {
            name: file_label.clone(),
            path: path.clone(),
            base: actual_base,
            size,
            entry_rva,
            exports,
            ref_count: 1,
            has_static_tls: img.tls().is_some(),
        },
    );

    crate::resources::install_module_resources(actual_base, img.resources());
    let status = crate::bind_image(&img, |rva, value| unsafe {
        ((actual_base + rva as usize) as *mut u64).write(value);
    });
    let delay_status = crate::bind_delay_imports(&img, |rva, value| unsafe {
        ((actual_base + rva as usize) as *mut u64).write(value);
    });

    #[cfg(windows)]
    unsafe {
        if let Some(entry) = img.data_directories.get(mead_pe::Directory::Exception) {
            let count = entry.size / 12;
            let table = (actual_base + entry.rva as usize) as *mut u8;
            let _ = host_rtl_add_function_table(table, count, actual_base as u64);
        }
    }

    if mead_rt::trace_enabled("MEAD_TRACE_IMPORTS") {
        for (kind, bindings) in [("static", &status), ("delay", &delay_status)] {
            for (dll, symbol) in &bindings.missed {
                rt::log!(format_args!(
                    "unresolved {kind} import in {}: {dll}!{symbol}",
                    path.display()
                ));
            }
        }
    }
    rt::log!(format_args!(
        "mapped guest DLL {} at 0x{actual_base:X} (size 0x{size:X}, bound {} static + {} delay imports, {} missed)",
        path.display(),
        status.bound,
        delay_status.bound,
        status.missed.len() + delay_status.missed.len()
    ));

    if entry_rva != 0 {
        let dll_main: unsafe extern "win64" fn(usize, u32, usize) -> i32 =
            unsafe { std::mem::transmute(actual_base + entry_rva as usize) };
        let ok = unsafe { dll_main(actual_base, 1 /* DLL_PROCESS_ATTACH */, 0) };
        rt::log!(format_args!(
            "guest DLL {file_label} DllMain(DLL_PROCESS_ATTACH) -> {ok}"
        ));
        if ok == 0 {
            GUEST_DLL_MODULES.lock().unwrap().remove(&actual_base);
            crate::resources::remove_module_resources(actual_base);
            return None;
        }
    }

    Some(actual_base)
}

fn resolve_export_target(base: usize, target: &mead_pe::ExportTarget) -> Option<usize> {
    match target {
        mead_pe::ExportTarget::Rva(rva) => Some(base + (*rva as usize)),
        mead_pe::ExportTarget::Forwarder(fwd) => {
            let (dll_part, sym_part) = fwd.split_once('.')?;
            if let Some(addr) = crate::resolve_function(sym_part) {
                return Some(addr);
            }
            let target_mod = load_guest_dll_for_import(dll_part)?;
            if let Some(ord_str) = sym_part.strip_prefix('#') {
                let ord = ord_str.parse::<u32>().ok()?;
                resolve_guest_dll_export_by_ordinal(target_mod, ord)
            } else {
                resolve_guest_dll_export_by_name(target_mod, sym_part)
            }
        }
    }
}

#[cfg(target_os = "linux")]
static MAIN_EXPORTS: std::sync::OnceLock<(String, mead_pe::ExportDirectory)> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
pub fn register_main_exports(path: &std::path::Path, exports: &mead_pe::ExportDirectory) {
    let file = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let _ = MAIN_EXPORTS.set((file, exports.clone()));
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_main_export_for_import(module: &str, symbol: &str) -> Option<usize> {
    let (file, exports) = MAIN_EXPORTS.get()?;
    let requested = module.rsplit(['\\', '/']).next()?;
    let matches_node = requested.eq_ignore_ascii_case("node.exe")
        && exports.dll_name.eq_ignore_ascii_case("electron.exe")
        && exports.find_by_name("napi_create_function").is_some();
    if matches_node || requested.eq_ignore_ascii_case(file) || requested.eq_ignore_ascii_case(&exports.dll_name) {
        resolve_guest_dll_export_by_name(rt::guest_image_base() as usize, symbol)
    } else {
        None
    }
}

pub fn resolve_guest_dll_export_by_name(module: usize, name: &str) -> Option<usize> {
    #[cfg(target_os = "linux")]
    if module == rt::guest_image_base() as usize {
        let (_, exports) = MAIN_EXPORTS.get()?;
        return resolve_export_target(module, &exports.find_by_name(name)?.target);
    }
    let target = {
        let modules = GUEST_DLL_MODULES.lock().unwrap();
        let m = modules.get(&module)?;
        let exports = m.exports.as_ref()?;
        exports.find_by_name(name)?.target.clone()
    };
    resolve_export_target(module, &target)
}

pub fn resolve_guest_dll_export_by_ordinal(module: usize, ordinal: u32) -> Option<usize> {
    let target = {
        let modules = GUEST_DLL_MODULES.lock().unwrap();
        let m = modules.get(&module)?;
        let exports = m.exports.as_ref()?;
        exports.find_by_ordinal(ordinal)?.target.clone()
    };
    resolve_export_target(module, &target)
}

pub extern "win64" fn DisableThreadLibraryCalls(module: usize) -> i32 {
    let modules = GUEST_DLL_MODULES.lock().unwrap();
    // Mead currently delivers process notifications for guest DLLs.
    // A DLL with static TLS still cannot opt out of thread notifications.
    if modules.get(&module).is_some_and(|dll| !dll.has_static_tls) {
        return 1;
    }
    rt::set_guest_last_error(126); // ERROR_MOD_NOT_FOUND
    0
}

pub unsafe extern "win64" fn LoadLibraryA(name: *const u8) -> usize {
    let text = ms_string(name);
    #[cfg(target_os = "linux")]
    if let Some(module) = builtin_guest_module(&text) {
        return module;
    }
    #[cfg(windows)]
    if host_backend_module(&text) {
        let module = unsafe { host_load_library_a(name) };
        if module != 0 {
            HOST_BACKEND_MODULES.lock().unwrap().insert(module);
            refresh_guest_static_tls();
        }
        rt::log!(format_args!(
            "LoadLibraryA({text:?}) -> host module 0x{module:X}"
        ));
        return module;
    }
    if !mead_module(&text) {
        if let Some(guest_dll) = load_or_find_guest_dll(&text) {
            rt::set_guest_last_error(0);
            rt::log!(format_args!(
                "LoadLibraryA({text:?}) -> guest DLL 0x{guest_dll:X}"
            ));
            return guest_dll;
        }
        rt::set_guest_last_error(126); // ERROR_MOD_NOT_FOUND
        rt::log!(format_args!("LoadLibraryA({text:?}) -> 0 (not translated)"));
        return 0;
    }
    let token = next_module_token();
    remember_module(token, &text);
    rt::log!(format_args!("LoadLibraryA({text:?}) -> token 0x{token:X}"));
    token
}

/// `LoadLibraryW` — the wide-character form of `LoadLibraryA`.
pub unsafe extern "win64" fn LoadLibraryW(name: *const u16) -> usize {
    let text = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
    #[cfg(target_os = "linux")]
    if let Some(module) = builtin_guest_module(&text) {
        return module;
    }
    #[cfg(windows)]
    if host_backend_module(&text) {
        let module = unsafe { host_load_library_w(name) };
        if module != 0 {
            HOST_BACKEND_MODULES.lock().unwrap().insert(module);
            refresh_guest_static_tls();
        }
        rt::log!(format_args!(
            "LoadLibraryW({text:?}) -> host module 0x{module:X}"
        ));
        return module;
    }
    if !mead_module(&text) {
        if let Some(guest_dll) = load_or_find_guest_dll(&text) {
            rt::set_guest_last_error(0);
            rt::log!(format_args!(
                "LoadLibraryW({text:?}) -> guest DLL 0x{guest_dll:X}"
            ));
            return guest_dll;
        }
        rt::set_guest_last_error(126); // ERROR_MOD_NOT_FOUND
        rt::log!(format_args!("LoadLibraryW({text:?}) -> 0 (not translated)"));
        return 0;
    }
    let token = next_module_token();
    remember_module(token, &text);
    rt::log!(format_args!("LoadLibraryW({text:?}) -> token 0x{token:X}"));
    token
}

/// `LoadLibraryExW` — same token semantics.
pub unsafe extern "win64" fn LoadLibraryExW(name: *const u16, _file: usize, _flags: u32) -> usize {
    let text = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
    #[cfg(target_os = "linux")]
    if let Some(module) = builtin_guest_module(&text) {
        return module;
    }
    #[cfg(windows)]
    if host_backend_module(&text) {
        let module = unsafe { host_load_library_ex_w(name, _file, _flags) };
        if module != 0 {
            HOST_BACKEND_MODULES.lock().unwrap().insert(module);
            refresh_guest_static_tls();
        }
        rt::log!(format_args!(
            "LoadLibraryExW({text:?}) -> host module 0x{module:X}"
        ));
        return module;
    }
    if !mead_module(&text) {
        #[cfg(target_os = "linux")]
        let module = linux_dll::load(&text, false, _flags);
        #[cfg(not(target_os = "linux"))]
        let module = load_or_find_guest_dll(&text);
        if let Some(guest_dll) = module {
            rt::set_guest_last_error(0);
            rt::log!(format_args!(
                "LoadLibraryExW({text:?}, flags={_flags:#x}) -> guest DLL 0x{guest_dll:X}"
            ));
            return guest_dll;
        }
        rt::set_guest_last_error(126); // ERROR_MOD_NOT_FOUND
        rt::log!(format_args!(
            "LoadLibraryExW({text:?}) -> 0 (not translated)"
        ));
        return 0;
    }
    let token = next_module_token();
    remember_module(token, &text);
    rt::log!(format_args!(
        "LoadLibraryExW({text:?}) -> token 0x{token:X}"
    ));
    token
}

/// `LoadLibraryExA` — same token semantics.
pub unsafe extern "win64" fn LoadLibraryExA(name: *const u8, _file: usize, _flags: u32) -> usize {
    let text = ms_string(name);
    #[cfg(target_os = "linux")]
    if let Some(module) = builtin_guest_module(&text) {
        return module;
    }
    #[cfg(windows)]
    if host_backend_module(&text) {
        let module = unsafe { host_load_library_ex_a(name, _file, _flags) };
        if module != 0 {
            HOST_BACKEND_MODULES.lock().unwrap().insert(module);
            refresh_guest_static_tls();
        }
        rt::log!(format_args!(
            "LoadLibraryExA({text:?}) -> host module 0x{module:X}"
        ));
        return module;
    }
    if !mead_module(&text) {
        #[cfg(target_os = "linux")]
        let module = linux_dll::load(&text, false, _flags);
        #[cfg(not(target_os = "linux"))]
        let module = load_or_find_guest_dll(&text);
        if let Some(guest_dll) = module {
            rt::set_guest_last_error(0);
            rt::log!(format_args!(
                "LoadLibraryExA({text:?}, flags={_flags:#x}) -> guest DLL 0x{guest_dll:X}"
            ));
            return guest_dll;
        }
        rt::set_guest_last_error(126); // ERROR_MOD_NOT_FOUND
        rt::log!(format_args!(
            "LoadLibraryExA({text:?}) -> 0 (not translated)"
        ));
        return 0;
    }
    let token = next_module_token();
    remember_module(token, &text);
    rt::log!(format_args!(
        "LoadLibraryExA({text:?}) -> token 0x{token:X}"
    ));
    token
}

/// `FreeLibrary` — release a loaded guest DLL or host backend module.
pub extern "win64" fn FreeLibrary(_module: usize) -> i32 {
    #[cfg(windows)]
    if HOST_BACKEND_MODULES.lock().unwrap().remove(&_module) {
        let result = unsafe { host_free_library(_module) };
        refresh_guest_static_tls();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        linux_dll::free(_module);
        1
    }
    #[cfg(not(target_os = "linux"))]
    {
        let detach_entry = {
            let mut modules = GUEST_DLL_MODULES.lock().unwrap();
            if let Some(m) = modules.get_mut(&_module) {
                if m.ref_count > 1 {
                    m.ref_count -= 1;
                    None
                } else {
                    let entry_rva = m.entry_rva;
                    modules.remove(&_module);
                    crate::resources::remove_module_resources(_module);
                    (entry_rva != 0).then_some(_module + entry_rva as usize)
                }
            } else {
                None
            }
        };
        if let Some(entry_va) = detach_entry {
            let dll_main: unsafe extern "win64" fn(usize, u32, usize) -> i32 =
                unsafe { std::mem::transmute(entry_va) };
            unsafe {
                let _ = dll_main(_module, 0 /* DLL_PROCESS_DETACH */, 0);
            }
        }
        1
    }
}

/// Sequential module token source.
fn next_module_token() -> usize {
    use std::sync::atomic::Ordering;
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0x2_1000);
    NEXT.fetch_add(1, Ordering::SeqCst)
}

/// Module token → the DLL name the guest asked to load.
static MODULE_NAMES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, String>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Record the DLL name a module token stands for.
fn remember_module(token: usize, name: &str) {
    MODULE_NAMES
        .lock()
        .unwrap()
        .insert(token, name.to_ascii_lowercase());
}

#[cfg(target_os = "linux")]
pub(crate) fn translated_module_handle(name: &str) -> Option<usize> {
    let name = normalize_dll_stem(name);
    MODULE_NAMES.lock().unwrap().iter().find_map(|(&handle, existing)| {
        (normalize_dll_stem(existing) == name).then_some(handle)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn register_translated_import(name: &str) {
    if !mead_module(name) {
        return;
    }
    let stem = normalize_dll_stem(name);
    let mut modules = MODULE_NAMES.lock().unwrap();
    if !modules.values().any(|existing| normalize_dll_stem(existing) == stem) {
        modules.insert(next_module_token(), name.to_ascii_lowercase());
    }
}

/// The DLL name behind a module token, if it was loaded by name.
#[cfg(target_os = "linux")]
fn module_dll_name(token: usize) -> Option<String> {
    MODULE_NAMES.lock().unwrap().get(&token).cloned()
}

/// Read a NUL-terminated narrow string from guest memory.
///
/// # Safety
/// `bytes` must point at valid guest memory up to a NUL.
pub(crate) unsafe fn ms_string(bytes: *const u8) -> String {
    if bytes.is_null() {
        return String::new();
    }
    let mut out = Vec::new();
    for index in 0..256 {
        let byte = bytes.add(index).read();
        if byte == 0 {
            break;
        }
        out.push(byte);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `GlobalAlloc` — the dumb allocator: fixed arena-backed blocks.
pub extern "win64" fn GlobalAlloc(_flags: u32, bytes: usize) -> usize {
    HeapAlloc(PROCESS_HEAP, 0, bytes)
}

/// Resize a guest global-memory block while respecting fixed-address requests.
pub extern "win64" fn GlobalReAlloc(pointer: usize, bytes: usize, flags: u32) -> usize {
    const MOVEABLE: u32 = 2;
    const ZERO_INIT: u32 = 0x40;
    let Some(old) = heap_block_size(pointer) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if flags & !(MOVEABLE | ZERO_INIT) != 0 || bytes == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if old == bytes || rt::arena().shrink_tracked(pointer, bytes) {
        return pointer;
    }
    if flags & MOVEABLE == 0 || bytes > isize::MAX as usize - 16 {
        rt::set_guest_last_error(8);
        return 0;
    }
    let resized = HeapReAlloc(PROCESS_HEAP, 0, pointer, bytes);
    if resized == 0 {
        rt::set_guest_last_error(8);
    }
    resized
}

#[cfg(test)]
#[test]
fn global_realloc_preserves_fixed_addresses_and_zeroes_relocated_growth() {
    let block = GlobalAlloc(0, 4);
    assert_ne!(block, 0);
    assert_eq!(GlobalHandle(block), block);
    assert_eq!(GlobalUnlock(block), 1);
    assert_eq!(GlobalFlags(block), 0);
    unsafe { (block as *mut u32).write_unaligned(0x4433_2211) };
    assert_eq!(GlobalReAlloc(block, 2, 0), block);
    assert_eq!(GlobalSize(block), 2);
    assert_eq!(GlobalReAlloc(block, 8, 0), 0);
    assert_eq!(GlobalSize(block), 2);
    let larger = GlobalReAlloc(block, 8, 0x42);
    assert_ne!(larger, 0);
    assert_eq!(GlobalSize(block), 0);
    assert_eq!(GlobalSize(larger), 8);
    assert_eq!(
        unsafe { (larger as *const [u8; 8]).read_unaligned() },
        [0x11, 0x22, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(GlobalFree(larger), 0);
    assert_eq!(GlobalUnlock(larger), 0);
    assert_eq!(rt::guest_last_error(), 6);
    assert_eq!(GlobalFlags(larger), 0x8000);
    assert_eq!(GlobalHandle(larger), 0);
}

/// Return the handle corresponding to a fixed global-memory pointer.
pub extern "win64" fn GlobalHandle(pointer: usize) -> usize {
    if heap_block_size(pointer).is_none() {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    pointer
}

/// Fixed global-memory blocks have no lock count or movable allocation flags.
pub extern "win64" fn GlobalFlags(handle: usize) -> u32 {
    if GlobalHandle(handle) == 0 {
        return 0x8000; // GMEM_INVALID_HANDLE
    }
    0
}

/// `GlobalLock` — the block address itself (no locking state).
pub extern "win64" fn GlobalLock(pointer: usize) -> usize {
    pointer
}

/// Fixed global-memory blocks remain unlocked, and unlocking them succeeds.
pub extern "win64" fn GlobalUnlock(pointer: usize) -> i32 {
    unlock_fixed_global_memory(heap_block_size(pointer).is_some())
}

pub fn unlock_fixed_global_memory(valid: bool) -> i32 {
    if !valid {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
    }
    i32::from(valid)
}

/// `GlobalSize` — the size recorded at allocation time.
pub extern "win64" fn GlobalSize(pointer: usize) -> usize {
    heap_block_size(pointer).unwrap_or(0)
}

pub extern "win64" fn GlobalFree(pointer: usize) -> usize {
    HeapFree(PROCESS_HEAP, 0, pointer);
    0
}

/// Copy up to count - 1 UTF-16 units and terminate a nonempty destination.
pub unsafe extern "win64" fn lstrcpynW(dst: *mut u16, src: *const u16, count: i32) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return std::ptr::null_mut();
    }
    if count > 0 {
        let mut i = 0;
        while i < count as usize - 1 {
            let unit = unsafe { src.add(i).read_unaligned() };
            if unit == 0 {
                break;
            }
            unsafe { dst.add(i).write_unaligned(unit) };
            i += 1;
        }
        unsafe { dst.add(i).write_unaligned(0) };
    }
    dst
}

pub unsafe extern "win64" fn lstrcpynA(dst: *mut u8, src: *const u8, count: i32) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return std::ptr::null_mut();
    }
    if count > 0 {
        let mut length = 0;
        while length < count as usize - 1 && unsafe { src.add(length).read() } != 0 {
            length += 1;
        }
        unsafe {
            std::ptr::copy(src, dst, length);
            dst.add(length).write(0);
        }
    }
    dst
}

/// `lstrlenW` — count UTF-16 units.
pub unsafe extern "win64" fn lstrlenA(text: *const u8) -> i32 {
    if text.is_null() { return 0; }
    unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_bytes().len() as i32
}

pub extern "win64" fn GetCurrentPackageFullName(_length: *mut u32, _name: *mut u16) -> i32 {
    15700 // APPMODEL_ERROR_NO_PACKAGE
}

pub unsafe extern "win64" fn lstrlenW(string: *const u16) -> i32 {
    if string.is_null() {
        return 0;
    }
    let mut length = 0usize;
    while string.add(length).read() != 0 {
        length += 1;
    }
    length as i32
}

/// `lstrcpyW` — copy UTF-16.
pub unsafe extern "win64" fn lstrcpyW(out: *mut u16, input: *const u16) -> *mut u16 {
    let mut length = 0usize;
    while input.add(length).read() != 0 {
        out.add(length).write(input.add(length).read());
        length += 1;
    }
    out.add(length).write(0);
    out
}

pub unsafe extern "win64" fn lstrcatW(out: *mut u16, input: *const u16) -> *mut u16 {
    if out.is_null() || input.is_null() {
        return std::ptr::null_mut();
    }
    let len = unsafe { lstrlenW(out) };
    unsafe { lstrcpyW(out.add(len as usize), input) };
    out
}

/// `QueryPerformanceFrequency` — the monotonic tick rate.
pub unsafe extern "win64" fn QueryPerformanceFrequency(frequency: *mut i64) -> i32 {
    if frequency.is_null() {
        return 0;
    }
    // crate::host exposes the same constant used by QueryPerformanceCounter.
    frequency.write_unaligned(crate::host::performance_frequency());
    1
}

/// `GetProcAddress` — resolve a named export the way Windows would.
///
/// Mead binds imports by name, so the same resolver backs this: a name mead
/// implements returns its handler address; anything else returns **NULL**,
/// exactly like a missing export on Windows. Guests rely on the NULL path to
/// install their own fallbacks (e.g. `GetTempPath2W` falls back to an internal
/// `GetTempPathW` when the host lacks it), so a nonzero stub here would
/// silently hijack those fallbacks with a function that returns zero.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub unsafe extern "win64" fn GetProcAddress(module: usize, procedure: *const u8) -> usize {
    let raw = procedure as usize;
    if raw < 0x1_0000 {
        let ordinal = (raw & 0xFFFF) as u32;
        #[cfg(target_os = "linux")]
        if let Some(address) = linux_ntdll_image::export_ordinal(module, ordinal) {
            return address;
        }
        if let Some(addr) = resolve_guest_dll_export_by_ordinal(module, ordinal) {
            rt::log!(format_args!(
                "GetProcAddress(guest DLL 0x{module:X}, ordinal {ordinal}) -> 0x{addr:X}"
            ));
            return addr;
        }
        #[cfg(target_os = "linux")]
        if let Some(address) = module_dll_name(module)
            .and_then(|dll| crate::resolve_ordinal(&normalize_dll_stem(&dll), ordinal as u16))
        {
            return address;
        }
        rt::log!(format_args!("GetProcAddress(ordinal {ordinal}) -> 0"));
        return 0;
    }
    let mut bytes = Vec::new();
    for index in 0..256usize {
        let byte = procedure.add(index).read();
        if byte == 0 {
            break;
        }
        bytes.push(byte);
    }
    let name = String::from_utf8_lossy(&bytes).into_owned();

    #[cfg(target_os = "linux")]
    if let Some(address) = linux_ntdll_image::export(module, &name) {
        return address;
    }

    if let Some(addr) = resolve_guest_dll_export_by_name(module, &name) {
        rt::log!(format_args!(
            "GetProcAddress(guest DLL 0x{module:X}, {name}) -> 0x{addr:X}"
        ));
        return addr;
    }

    #[cfg(windows)]
    if HOST_BACKEND_MODULES.lock().unwrap().contains(&module) {
        let native_address = unsafe { host_get_proc_address(module, procedure) };
        let address = match name.as_str() {
            "CreateDXGIFactory1" if native_address != 0 => {
                HOST_CREATE_DXGI_FACTORY1
                    .store(native_address, std::sync::atomic::Ordering::SeqCst);
                D3DCreateDXGIFactory1 as *const () as usize
            }
            "CreateDXGIFactory2" if native_address != 0 => {
                HOST_CREATE_DXGI_FACTORY2
                    .store(native_address, std::sync::atomic::Ordering::SeqCst);
                D3DCreateDXGIFactory2 as *const () as usize
            }
            "D3D12CreateDevice" if native_address != 0 => {
                HOST_D3D12_CREATE_DEVICE.store(native_address, std::sync::atomic::Ordering::SeqCst);
                D3D12CreateDevice as *const () as usize
            }
            "DCompositionCreateDevice2" if native_address != 0 => {
                HOST_DCOMP_CREATE_DEVICE2
                    .store(native_address, std::sync::atomic::Ordering::SeqCst);
                DCompositionCreateDevice2 as *const () as usize
            }
            _ => native_address,
        };
        rt::log!(format_args!(
            "GetProcAddress(host module 0x{module:X}, {name}) -> 0x{address:X}"
        ));
        return address;
    }

    // Module-specific translation layers (vulkan-1.dll) go through their own
    // resolver: their exports do not exist in the classic Win32 surface.
    #[cfg(target_os = "linux")]
    match module_dll_name(module) {
        Some(dll) if matches!(normalize_dll_stem(&dll).as_str(), "ws2_32" | "wsock32") => {
            return crate::winsock::resolve(&name).unwrap_or(0);
        }
        Some(dll) if normalize_dll_stem(&dll) == "opengl32" => {
            return crate::opengl::resolve(&name).unwrap_or(0);
        }
        Some(dll) if normalize_dll_stem(&dll) == "vulkan-1" => {
            if let Some(address) = crate::vulkan::resolve_export(&name) {
                rt::log!(format_args!("GetProcAddress(vulkan!{name}) -> translated"));
                return address;
            }
            rt::log!(format_args!(
                "GetProcAddress(vulkan!{name}) -> 0 (guest fallback expected)"
            ));
            return 0;
        }
        Some(dll) => {
            if let Some(address) = crate::ole::resolve_propsys_export(&dll, &name) {
                return address;
            }
        }
        _ => {}
    }

    match crate::resolve_function(&name) {
        Some(address) => {
            rt::log!(format_args!(
                "GetProcAddress({name}) -> mead handler 0x{address:X}"
            ));
            address
        }
        None => {
            rt::log!(format_args!(
                "GetProcAddress({name}) -> 0 (guest fallback expected)"
            ));
            0
        }
    }
}

/// `GetEnvironmentVariableW` — read a variable from the mead environment.
/// Host DXGI factory wrapper. Loading the factory can load TLS-bearing host
/// modules, so restore the guest's static TLS vector before returning to it.
#[cfg(windows)]
pub unsafe extern "win64" fn D3DCreateDXGIFactory1(
    iid: *const u8,
    factory: *mut *mut std::ffi::c_void,
) -> i32 {
    let address = HOST_CREATE_DXGI_FACTORY1.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32; // E_FAIL
    }
    let create: unsafe extern "win64" fn(*const u8, *mut *mut std::ffi::c_void) -> i32 =
        unsafe { std::mem::transmute(address) };
    let status = unsafe { create(iid, factory) };
    refresh_guest_static_tls();
    status
}

/// Host DXGI factory wrapper; see [`D3DCreateDXGIFactory1`].
#[cfg(windows)]
pub unsafe extern "win64" fn D3DCreateDXGIFactory2(
    flags: u32,
    iid: *const u8,
    factory: *mut *mut std::ffi::c_void,
) -> i32 {
    let address = HOST_CREATE_DXGI_FACTORY2.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32; // E_FAIL
    }
    let create: unsafe extern "win64" fn(u32, *const u8, *mut *mut std::ffi::c_void) -> i32 =
        unsafe { std::mem::transmute(address) };
    let status = unsafe { create(flags, iid, factory) };
    refresh_guest_static_tls();
    status
}

/// DirectComposition device creation can lazy-load DWM/graphics modules. Keep
/// the guest's static TLS vector valid after the native call returns.
#[cfg(windows)]
pub unsafe extern "win64" fn DCompositionCreateDevice2(
    rendering_device: *mut std::ffi::c_void,
    iid: *const u8,
    composition_device: *mut *mut std::ffi::c_void,
) -> i32 {
    let address = HOST_DCOMP_CREATE_DEVICE2.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32; // E_FAIL
    }
    let create: unsafe extern "win64" fn(
        *mut std::ffi::c_void,
        *const u8,
        *mut *mut std::ffi::c_void,
    ) -> i32 = unsafe { std::mem::transmute(address) };
    let status = unsafe { create(rendering_device, iid, composition_device) };
    refresh_guest_static_tls();
    rt::log!(format_args!(
        "DCompositionCreateDevice2 -> 0x{:08X}",
        status as u32
    ));
    status
}

#[cfg(windows)]
unsafe fn log_d3d12_resource_result(
    operation: &str,
    result: i32,
    heap_properties: *const u8,
    descriptor: *const u8,
) {
    let sequence = D3D12_TRACE_RESOURCE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if sequence >= 64 && result >= 0 {
        return;
    }
    let (dimension, width, height, depth, mips, format, samples) = if descriptor.is_null() {
        (u32::MAX, 0, 0, 0, 0, 0, 0)
    } else {
        unsafe {
            (
                descriptor.cast::<u32>().read_unaligned(),
                descriptor.add(16).cast::<u64>().read_unaligned(),
                descriptor.add(24).cast::<u32>().read_unaligned(),
                descriptor.add(28).cast::<u16>().read_unaligned(),
                descriptor.add(30).cast::<u16>().read_unaligned(),
                descriptor.add(32).cast::<i32>().read_unaligned(),
                descriptor.add(36).cast::<u32>().read_unaligned(),
            )
        }
    };
    let heap_type = if heap_properties.is_null() {
        u32::MAX
    } else {
        unsafe { heap_properties.cast::<u32>().read_unaligned() }
    };
    rt::log!(format_args!(
        "D3D12 {operation} #{sequence}: HRESULT=0x{:08X}, heap={heap_type}, dimension={dimension}, {width}x{height}x{depth}, mips={mips}, format={format}, samples={samples}",
        result as u32
    ));
}

#[cfg(windows)]
unsafe extern "win64" fn trace_check_feature_support(
    this: *mut std::ffi::c_void,
    feature: u32,
    data: *mut std::ffi::c_void,
    data_size: u32,
) -> i32 {
    let address = HOST_D3D12_CHECK_FEATURE_SUPPORT.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32;
    }
    let check: unsafe extern "win64" fn(
        *mut std::ffi::c_void,
        u32,
        *mut std::ffi::c_void,
        u32,
    ) -> i32 = unsafe { std::mem::transmute(address) };
    let result = unsafe { check(this, feature, data, data_size) };
    if feature == 3 && !data.is_null() && data_size >= 12 {
        let values = data.cast::<u32>();
        let format = unsafe { values.read_unaligned() };
        let support1 = unsafe { values.add(1).read_unaligned() };
        let support2 = unsafe { values.add(2).read_unaligned() };
        rt::log!(format_args!(
            "D3D12 CheckFeatureSupport(FORMAT_SUPPORT, format={format}) -> 0x{:08X}, support1=0x{support1:X}, support2=0x{support2:X}",
            result as u32
        ));
    }
    result
}

#[cfg(windows)]
unsafe extern "win64" fn trace_create_committed_resource(
    this: *mut std::ffi::c_void,
    heap_properties: *const u8,
    heap_flags: u32,
    descriptor: *const u8,
    initial_state: u32,
    clear_value: *const u8,
    iid: *const u8,
    resource: *mut *mut std::ffi::c_void,
) -> i32 {
    let address = HOST_D3D12_CREATE_COMMITTED_RESOURCE.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32;
    }
    let create: unsafe extern "win64" fn(
        *mut std::ffi::c_void,
        *const u8,
        u32,
        *const u8,
        u32,
        *const u8,
        *const u8,
        *mut *mut std::ffi::c_void,
    ) -> i32 = unsafe { std::mem::transmute(address) };
    let result = unsafe {
        create(
            this,
            heap_properties,
            heap_flags,
            descriptor,
            initial_state,
            clear_value,
            iid,
            resource,
        )
    };
    unsafe {
        log_d3d12_resource_result(
            "CreateCommittedResource",
            result,
            heap_properties,
            descriptor,
        )
    };
    result
}

#[cfg(windows)]
unsafe extern "win64" fn trace_create_placed_resource(
    this: *mut std::ffi::c_void,
    heap: *mut std::ffi::c_void,
    heap_offset: u64,
    descriptor: *const u8,
    initial_state: u32,
    clear_value: *const u8,
    iid: *const u8,
    resource: *mut *mut std::ffi::c_void,
) -> i32 {
    let address = HOST_D3D12_CREATE_PLACED_RESOURCE.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32;
    }
    let create: unsafe extern "win64" fn(
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        u64,
        *const u8,
        u32,
        *const u8,
        *const u8,
        *mut *mut std::ffi::c_void,
    ) -> i32 = unsafe { std::mem::transmute(address) };
    let result = unsafe {
        create(
            this,
            heap,
            heap_offset,
            descriptor,
            initial_state,
            clear_value,
            iid,
            resource,
        )
    };
    unsafe {
        log_d3d12_resource_result("CreatePlacedResource", result, std::ptr::null(), descriptor)
    };
    result
}

#[cfg(windows)]
unsafe fn trace_d3d12_device_vtable(device: *mut std::ffi::c_void) {
    if device.is_null() {
        return;
    }
    const ID3D12DEVICE_VTABLE_LEN: usize = 44;
    const CHECK_FEATURE_SUPPORT_SLOT: usize = 13;
    const CREATE_COMMITTED_RESOURCE_SLOT: usize = 27;
    const CREATE_PLACED_RESOURCE_SLOT: usize = 29;
    let vtable_field = device.cast::<*mut usize>();
    let original = unsafe { vtable_field.read() };
    if original.is_null() {
        return;
    }
    let committed_wrapper = trace_create_committed_resource as *const () as usize;
    let placed_wrapper = trace_create_placed_resource as *const () as usize;
    let feature_wrapper = trace_check_feature_support as *const () as usize;
    if unsafe { original.add(CREATE_COMMITTED_RESOURCE_SLOT).read() } == committed_wrapper
        && unsafe { original.add(CREATE_PLACED_RESOURCE_SLOT).read() } == placed_wrapper
        && unsafe { original.add(CHECK_FEATURE_SUPPORT_SLOT).read() } == feature_wrapper
    {
        return;
    }
    let mut table =
        unsafe { std::slice::from_raw_parts(original, ID3D12DEVICE_VTABLE_LEN).to_vec() }
            .into_boxed_slice();
    HOST_D3D12_CREATE_COMMITTED_RESOURCE.store(
        table[CREATE_COMMITTED_RESOURCE_SLOT],
        std::sync::atomic::Ordering::SeqCst,
    );
    HOST_D3D12_CREATE_PLACED_RESOURCE.store(
        table[CREATE_PLACED_RESOURCE_SLOT],
        std::sync::atomic::Ordering::SeqCst,
    );
    HOST_D3D12_CHECK_FEATURE_SUPPORT.store(
        table[CHECK_FEATURE_SUPPORT_SLOT],
        std::sync::atomic::Ordering::SeqCst,
    );
    table[CHECK_FEATURE_SUPPORT_SLOT] = feature_wrapper;
    table[CREATE_COMMITTED_RESOURCE_SLOT] = committed_wrapper;
    table[CREATE_PLACED_RESOURCE_SLOT] = placed_wrapper;
    let table = Box::leak(table);
    unsafe { vtable_field.write(table.as_mut_ptr()) };
    rt::log!(format_args!(
        "enabled D3D12 resource-call tracing on device 0x{:X}",
        device as usize
    ));
}

/// Host D3D12 device wrapper. Device creation loads the graphics driver (and
/// often additional TLS-bearing DLLs) from inside D3D12, outside our
/// LoadLibrary stubs; refresh the guest vector on the way back to guest code.
#[cfg(windows)]
pub unsafe extern "win64" fn D3D12CreateDevice(
    adapter: *mut std::ffi::c_void,
    minimum_feature_level: u32,
    iid: *const u8,
    device: *mut *mut std::ffi::c_void,
) -> i32 {
    let address = HOST_D3D12_CREATE_DEVICE.load(std::sync::atomic::Ordering::SeqCst);
    if address == 0 {
        return 0x8000_4005u32 as i32; // E_FAIL
    }
    let create: unsafe extern "win64" fn(
        *mut std::ffi::c_void,
        u32,
        *const u8,
        *mut *mut std::ffi::c_void,
    ) -> i32 = unsafe { std::mem::transmute(address) };
    let status = unsafe { create(adapter, minimum_feature_level, iid, device) };
    refresh_guest_static_tls();
    if status >= 0
        && !device.is_null()
        && unsafe { !(*device).is_null() }
        && mead_rt::trace_enabled("MEAD_D3D12_TRACE")
    {
        unsafe { trace_d3d12_device_vtable(*device) };
    }
    rt::log!(format_args!(
        "D3D12CreateDevice(feature_level=0x{minimum_feature_level:X}, device=0x{:X}) -> 0x{:08X}",
        if device.is_null() {
            0
        } else {
            unsafe { *device as usize }
        },
        status as u32,
    ));
    status
}

pub unsafe extern "win64" fn GetEnvironmentVariableA(
    name: *const u8,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    if name.is_null() || (buffer.is_null() && size != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_bytes();
    let name = decode_code_page(name, GetACP()).0;
    let Some(value) = crate::storage::lookup_guest_env(&name) else {
        rt::set_guest_last_error(203);
        return 0;
    };
    let (bytes, _) = encode_code_page(&value, GetACP(), b'?');
    let needed = bytes.len() as u32 + 1;
    if size < needed {
        return needed;
    }
    unsafe {
        buffer.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        buffer.add(bytes.len()).write(0);
    }
    rt::set_guest_last_error(0);
    needed - 1
}

pub unsafe extern "win64" fn GetEnvironmentVariableW(
    name: *const u16,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    let name = rt::wide_to_string(name).unwrap_or_default();
    let Some(value) = crate::storage::lookup_guest_env(&name) else {
        rt::set_guest_last_error(203); // ERROR_ENVVAR_NOT_FOUND
        return 0;
    };
    let units: Vec<u16> = value.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    if buffer.is_null() || size < needed {
        rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    rt::set_guest_last_error(0);
    units.len() as u32
}

/// `GetTempPathW` — a stable temporary directory for the guest.
const GUEST_TEMP_PATH: &str = "C:\\Windows\\Temp\\";

pub unsafe extern "win64" fn GetTempPathA(size: u32, buffer: *mut u8) -> u32 {
    let bytes = GUEST_TEMP_PATH.as_bytes();
    if buffer.is_null() || (size as usize) <= bytes.len() {
        rt::set_guest_last_error(122);
        return bytes.len() as u32 + 1;
    }
    unsafe {
        buffer.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        buffer.add(bytes.len()).write(0);
    }
    rt::set_guest_last_error(0);
    bytes.len() as u32
}

pub unsafe extern "win64" fn GetTempPathW(size: u32, buffer: *mut u16) -> u32 {
    let units: Vec<u16> = GUEST_TEMP_PATH.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    rt::log!(format_args!(
        "GetTempPathW(size={size}, buffer=0x{:X}, needed={needed})",
        buffer as usize
    ));
    if buffer.is_null() || size < needed {
        rt::set_guest_last_error(122);
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    rt::set_guest_last_error(0);
    rt::log!(format_args!(
        "GetTempPathW wrote {} path units",
        units.len()
    ));
    units.len() as u32 // Win32 success length excludes the terminating NUL
}

/// `GetTempPath2W(buffer_length, buffer)` — Windows 11 temp path API.
///
/// This has the same two-argument ABI as `GetTempPathW`. winit/Rust std may
/// resolve it dynamically and call it directly, so an extra flags argument
/// here corrupts the size with whatever happened to be in `r8`.
pub unsafe extern "win64" fn GetTempPath2W(buffer_length: u32, buffer: *mut u16) -> u32 {
    rt::log!(format_args!(
        "GetTempPath2W(buffer_length={buffer_length}, buffer=0x{:X})",
        buffer as usize
    ));
    let result = GetTempPathW(buffer_length, buffer);
    rt::log!(format_args!("GetTempPath2W -> {result}"));
    result
}

mod thread_description;
pub use thread_description::{GetThreadDescription, SetThreadDescription};

/// Resolve a guest DOS path into an absolute `C:\...` path without requiring
/// the leaf (which may be a wildcard like `*` or a not-yet-created file) to exist.
pub fn resolve_dos_full_path(raw: &str) -> String {
    let normalized = raw.replace('/', "\\");
    if let Ok(canon) = std::fs::canonicalize(&normalized) {
        let s = canon.to_string_lossy().into_owned();
        return s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
    }
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| String::from(r"C:\"));
    let combined = if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        if normalized.len() == 2 || normalized.as_bytes().get(2) != Some(&b'\\') {
            let drive_key = format!("={}", &normalized[..2]);
            let base = crate::storage::lookup_guest_env(&drive_key).unwrap_or_else(|| cwd.clone());
            let rest = &normalized[2..];
            if rest.is_empty() {
                base
            } else {
                format!("{}\\{rest}", base.trim_end_matches('\\'))
            }
        } else {
            normalized.clone()
        }
    } else if let Some(stripped) = normalized.strip_prefix('\\') {
        let drive = cwd.get(0..2).unwrap_or("C:");
        format!("{drive}\\{stripped}")
    } else if normalized.is_empty() || normalized == "." {
        cwd
    } else {
        format!("{}\\{normalized}", cwd.trim_end_matches('\\'))
    };

    let (prefix, rest) = if combined.len() >= 2 && combined.as_bytes()[1] == b':' {
        (combined[..2].to_string(), &combined[2..])
    } else {
        (String::from("C:"), combined.as_str())
    };
    let trailing_slash = combined.ends_with('\\') && combined.len() > 3;
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        format!("{prefix}\\")
    } else if trailing_slash {
        format!("{prefix}\\{}\\", parts.join("\\"))
    } else {
        format!("{prefix}\\{}", parts.join("\\"))
    }
}

pub(crate) fn guest_absolute_path(raw: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Some(result) = crate::storage::drives::absolute(raw) {
        return match result {
            Ok(path) => Some(path),
            Err(error) => {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                None
            }
        };
    }
    Some(resolve_dos_full_path(raw))
}

/// `GetFullPathNameW` — resolve `path` against the current directory and fill `*part`.
pub unsafe extern "win64" fn GetFullPathNameW(
    path: *const u16,
    size: u32,
    buffer: *mut u16,
    part: *mut *mut u16,
) -> u32 {
    let raw = rt::wide_to_string(path).unwrap_or_default();
    let Some(full) = guest_absolute_path(&raw) else {
        return 0;
    };
    let units: Vec<u16> = full.encode_utf16().collect();
    let needed = units.len() as u32 + 1;
    if buffer.is_null() || size < needed {
        rt::set_guest_last_error(122);
        return needed;
    }
    for (index, unit) in units.iter().enumerate() {
        buffer.add(index).write(*unit);
    }
    buffer.add(units.len()).write(0);
    if !part.is_null() {
        if full.ends_with('\\') {
            part.write(std::ptr::null_mut());
        } else {
            let file_start = full
                .rfind('\\')
                .map(|idx| full[..=idx].encode_utf16().count())
                .unwrap_or(0);
            part.write(buffer.add(file_start));
        }
    }
    rt::set_guest_last_error(0);
    units.len() as u32
}

pub unsafe extern "win64" fn CreateDirectoryA(path: *const u8, security: *const u8) -> i32 {
    let wide = unsafe { crate::storage::ansi_path(path) };
    CreateDirectoryW(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), security)
}

pub unsafe extern "win64" fn GetFullPathNameA(
    path: *const u8, size: u32, output: *mut u8, part: *mut *mut u8,
) -> u32 {
    if path.is_null() {
        rt::set_guest_last_error(123);
        return 0;
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(path.cast()) }.to_string_lossy();
    let Some(full) = guest_absolute_path(&raw) else { return 0 };
    let bytes = full.as_bytes();
    if output.is_null() || (size as usize) <= bytes.len() {
        return bytes.len() as u32 + 1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        output.add(bytes.len()).write(0);
        if !part.is_null() {
            part.write(if full.ends_with('\\') { std::ptr::null_mut() } else {
                output.add(full.rfind('\\').map_or(0, |index| index + 1))
            });
        }
    }
    bytes.len() as u32
}

/// `CreateDirectoryW` — create one directory.
pub extern "win64" fn CreateDirectoryW(path: *const u16, _security: *const u8) -> i32 {
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    match crate::storage::writable_host_path(&path).and_then(std::fs::create_dir) {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(match error.kind() {
                std::io::ErrorKind::AlreadyExists => 183,
                std::io::ErrorKind::NotFound => 3,
                std::io::ErrorKind::PermissionDenied => 5,
                _ => 87,
            });
            0
        }
    }
}

pub fn private_heap_handle(index: usize) -> Option<usize> {
    const FIRST: usize = 0x0e00_0000;
    const END: usize = 0x1000_0000;
    FIRST.checked_add(index).filter(|&handle| handle < END)
}

mod private_heap;
pub use private_heap::{GetProcessHeaps, HeapCreate, HeapDestroy};

/// `HeapAlloc(heap, flags, bytes)` — arena-backed allocation.
pub extern "win64" fn HeapAlloc(heap: usize, _flags: u32, bytes: usize) -> usize {
    if heap != PROCESS_HEAP {
        return private_heap::alloc(heap, bytes);
    }
    if bytes == 0 {
        return 0;
    }
    #[cfg(target_os = "linux")]
    if has_commit_limit() {
        return linux_virtual_memory::heap_resize(0, bytes);
    }
    mead_rt::arena().alloc_tracked(bytes, 16) as usize
}

/// `HeapReAlloc` — allocate a new block and copy the old contents.
///
/// Only the bytes the old block actually held are copied: the arena records
/// allocation sizes, so a growing realloc never reads past the old block.
pub extern "win64" fn HeapReAlloc(heap: usize, flags: u32, pointer: usize, bytes: usize) -> usize {
    if heap != PROCESS_HEAP {
        return private_heap::realloc(heap, flags, pointer, bytes);
    }
    #[cfg(target_os = "linux")]
    if has_commit_limit() && (pointer == 0 || linux_virtual_memory::heap_size(pointer).is_some()) {
        return if bytes == 0 { 0 } else { linux_virtual_memory::heap_resize(pointer, bytes) };
    }
    let new_block = HeapAlloc(heap, 0, bytes);
    if new_block != 0 && pointer != 0 {
        let arena = mead_rt::arena();
        let old_size = arena.tracked_size(pointer).unwrap_or(0);
        let copy = old_size.min(bytes);
        if copy > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(pointer as *const u8, new_block as *mut u8, copy);
            }
        }
        arena.free_tracked(pointer);
    }
    new_block
}

/// Release an owned heap allocation or accept a pointer from the legacy arena.
pub extern "win64" fn HeapFree(heap: usize, _flags: u32, _pointer: usize) -> i32 {
    if heap != PROCESS_HEAP {
        return private_heap::free(heap, _pointer);
    }
    if crate::ntdll::free_unicode_buffer(_pointer) {
        return 1;
    }
    #[cfg(target_os = "linux")]
    if has_commit_limit() && linux_virtual_memory::heap_free(_pointer) {
        return 1;
    }
    rt::arena().free_tracked(_pointer);
    1
}

/// `HeapSize` — the byte size recorded when `HeapAlloc` / `HeapReAlloc` allocated `pointer`.
pub extern "win64" fn HeapSize(heap: usize, _flags: u32, pointer: usize) -> usize {
    if heap != PROCESS_HEAP {
        return private_heap::size(heap, pointer);
    }
    heap_block_size(pointer).unwrap_or(0)
}

pub extern "win64" fn HeapValidate(heap: usize, _flags: u32, pointer: usize) -> i32 {
    let valid = if heap == PROCESS_HEAP {
        pointer == 0 || heap_block_size(pointer).is_some()
    } else {
        private_heap::validate(heap, pointer)
    };
    i32::from(valid)
}

pub extern "win64" fn HeapCompact(heap: usize, _flags: u32) -> usize {
    // Mead's heaps allocate individual blocks and keep no committed free blocks.
    rt::set_guest_last_error(if HeapValidate(heap, 0, 0) != 0 { 0 } else { 6 });
    0
}

pub(crate) fn heap_block_size(pointer: usize) -> Option<usize> {
    #[cfg(target_os = "linux")]
    if has_commit_limit() {
        if let Some(size) = linux_virtual_memory::heap_size(pointer) {
            return Some(size);
        }
    }
    mead_rt::arena().tracked_size(pointer)
}

/// `GetCurrentThread` — a stable pseudo handle for the current thread.
pub extern "win64" fn GetCurrentThread() -> usize {
    CURRENT_THREAD
}

/// `GetModuleHandleA` — the guest image base for NULL, plus the host handle
/// for a loaded graphics-backend DLL on Windows.
pub unsafe extern "win64" fn GetModuleHandleA(module_name: *const u8) -> usize {
    if module_name.is_null() {
        return mead_rt::guest_image_base() as usize;
    }
    let name = unsafe { ms_string(module_name) };
    if let Some(guest_dll) = find_loaded_guest_dll(&name) {
        return guest_dll;
    }
    #[cfg(windows)]
    {
        if host_backend_module(&name) {
            return unsafe { host_get_module_handle_a(module_name) };
        }
    }
    0
}

/// `GetModuleHandleExW` — resolve a module handle into `module`.
///
/// Flag semantics the guest relies on:
/// - `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` (0x4): `name` is an *address*
///   inside a module; mead answers with the guest image base when the address
///   lands inside the guest image.
/// - otherwise: `name` is a wide module name; only the executable image is
///   known, so an exact main-image name succeeds and anything else fails.
pub unsafe extern "win64" fn GetModuleHandleExW(
    flags: u32,
    name: *const u16,
    module: *mut usize,
) -> i32 {
    if module.is_null() || flags & !7 != 0 || flags & 3 == 3 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let return_dll = |base| {
        #[cfg(target_os = "linux")]
        if !linux_dll::retain(base, flags) {
            rt::set_guest_last_error(126);
            return 0;
        }
        unsafe { module.write_unaligned(base) };
        rt::set_guest_last_error(0);
        1
    };
    if flags & 0x4 != 0 {
        // FROM_ADDRESS: `name` is a pointer, not a module name.
        let address = name as usize;
        let base = mead_rt::guest_image_base() as usize;
        let size = mead_rt::guest_image_size() as usize;
        if base != 0 && address >= base && address < base + size {
            module.write(base);
            rt::set_guest_last_error(0);
            return 1;
        }
        if let Some(dll_base) = find_guest_dll_by_address(address) {
            return return_dll(dll_base);
        }
        rt::set_guest_last_error(127); // ERROR_PROC_NOT_FOUND
        return 0;
    }
    if name.is_null() {
        module.write(mead_rt::guest_image_base() as usize);
        rt::set_guest_last_error(0);
        return 1;
    }
    let named = rt::wide_to_string(name).unwrap_or_default();
    if let Some(dll_base) = find_loaded_guest_dll(&named) {
        return return_dll(dll_base);
    }
    #[cfg(windows)]
    if host_backend_module(&named) {
        let host_module = unsafe { host_get_module_handle_w(name) };
        if host_module != 0 {
            module.write(host_module);
            rt::set_guest_last_error(0);
            return 1;
        }
    }
    if named.eq_ignore_ascii_case("mead") || named.to_ascii_lowercase().ends_with(".exe") {
        module.write(mead_rt::guest_image_base() as usize);
        rt::set_guest_last_error(0);
        return 1;
    }
    rt::set_guest_last_error(126); // ERROR_MOD_NOT_FOUND
    0
}

pub unsafe extern "win64" fn GetModuleHandleExA(
    flags: u32,
    name: *const u8,
    module: *mut usize,
) -> i32 {
    if flags & 0x4 != 0 || name.is_null() {
        return unsafe { GetModuleHandleExW(flags, name.cast(), module) };
    }
    let name: Vec<u16> = unsafe { ms_string(name) }.encode_utf16().chain([0]).collect();
    unsafe { GetModuleHandleExW(flags, name.as_ptr(), module) }
}

mod local_storage;

static FLS_VALUES: local_storage::Slots<true> = local_storage::Slots::new();

pub extern "win64" fn FlsAlloc(_callback: usize) -> u32 {
    FLS_VALUES.allocate()
}

pub extern "win64" fn FlsFree(index: u32) -> i32 {
    FLS_VALUES.free(index)
}

pub extern "win64" fn FlsSetValue(index: u32, value: usize) -> i32 {
    FLS_VALUES.set(index, value)
}

pub extern "win64" fn FlsGetValue(index: u32) -> usize {
    FLS_VALUES.get(index, true)
}

pub extern "win64" fn FlsGetValue2(index: u32) -> usize {
    FLS_VALUES.get(index, false)
}

type VectoredHandlers = std::sync::Mutex<Vec<(usize, usize)>>;
static VECTORED_EXCEPTION_HANDLERS: VectoredHandlers = std::sync::Mutex::new(Vec::new());
static VECTORED_CONTINUE_HANDLERS: VectoredHandlers = std::sync::Mutex::new(Vec::new());
static NEXT_VECTORED_HANDLER: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(1);

fn add_vectored_handler(list: &VectoredHandlers, first: u32, handler: usize) -> usize {
    if handler == 0 {
        return 0;
    }
    let handle = NEXT_VECTORED_HANDLER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut handlers = list.lock().unwrap();
    if first != 0 {
        handlers.insert(0, (handle, handler));
    } else {
        handlers.push((handle, handler));
    }
    handle
}

fn remove_vectored_handler(list: &VectoredHandlers, handle: usize) -> i32 {
    let mut handlers = list.lock().unwrap();
    let Some(index) = handlers.iter().position(|&(registered, _)| registered == handle) else {
        return 0;
    };
    handlers.remove(index);
    1
}

pub extern "win64" fn AddVectoredExceptionHandler(first: u32, handler: usize) -> usize {
    add_vectored_handler(&VECTORED_EXCEPTION_HANDLERS, first, handler)
}

pub extern "win64" fn RemoveVectoredExceptionHandler(handle: usize) -> i32 {
    remove_vectored_handler(&VECTORED_EXCEPTION_HANDLERS, handle)
}

pub extern "win64" fn AddVectoredContinueHandler(first: u32, handler: usize) -> usize {
    add_vectored_handler(&VECTORED_CONTINUE_HANDLERS, first, handler)
}

pub extern "win64" fn RemoveVectoredContinueHandler(handle: usize) -> i32 {
    remove_vectored_handler(&VECTORED_CONTINUE_HANDLERS, handle)
}

pub fn vectored_exception_handlers() -> Vec<usize> {
    VECTORED_EXCEPTION_HANDLERS.lock().unwrap().iter().map(|&(_, handler)| handler).collect()
}

pub fn vectored_continue_handlers() -> Vec<usize> {
    VECTORED_CONTINUE_HANDLERS.lock().unwrap().iter().map(|&(_, handler)| handler).collect()
}

pub unsafe extern "win64" fn SetThreadStackGuarantee(size: *mut u32) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "SetThreadStackGuarantee"]
            fn host_set_thread_stack_guarantee(size: *mut u32) -> i32;
        }
        let result = unsafe { host_set_thread_stack_guarantee(size) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        if unsafe { size.read_unaligned() } == 0 {
            return 1; // The guest has no stack-overflow reserve.
        }
        rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
        0
    }
}

/// Initialize the Win64 16-byte singly linked list header.
pub unsafe extern "win64" fn InitializeSListHead(list_head: *mut u8) {
    if list_head.is_null() {
        return;
    }
    list_head.cast::<usize>().write(0);
    list_head.add(8).cast::<usize>().write(1);
}

#[cfg(target_arch = "x86_64")]
unsafe fn compare_slist(head: *mut u8, mut expected: [u64; 2], desired: [u64; 2]) -> [u64; 2] {
    unsafe {
        std::arch::asm!(
            "xchg rbx, rsi",
            "lock cmpxchg16b [rdi]",
            "xchg rbx, rsi",
            in("rdi") head,
            inout("rsi") desired[0] => _,
            in("rcx") desired[1],
            inout("rax") expected[0],
            inout("rdx") expected[1],
            options(nostack),
        );
    }
    expected
}

#[cfg(target_arch = "x86_64")]
fn lock_slist(head: *mut u8) -> std::sync::MutexGuard<'static, ()> {
    // A pop must read the first entry before publishing the updated head.
    // Serialize updates on the same list so a competing pop or flush cannot
    // hand that entry back to a caller while the read is in progress.
    static LOCKS: [std::sync::Mutex<()>; 64] = [const { std::sync::Mutex::new(()) }; 64];
    LOCKS[(head as usize >> 4) % LOCKS.len()].lock().unwrap()
}

#[cfg(target_arch = "x86_64")]
unsafe fn update_slist(head: *mut u8, entry: Option<*mut usize>) -> usize {
    if head.is_null() || head as usize & 15 != 0
        || entry.is_some_and(|entry| entry.is_null() || entry as usize & 15 != 0)
    {
        return 0;
    }
    let _guard = lock_slist(head);
    const POINTER_MASK: u64 = !15;
    let mut old = unsafe { compare_slist(head, [0; 2], [0; 2]) };
    loop {
        let first = (old[1] & POINTER_MASK) as usize;
        if entry.is_none() && first == 0 {
            return 0;
        }
        let sequence = old[0].wrapping_add(1 << 16) & !0xffff;
        let (depth, next) = if let Some(entry) = entry {
            unsafe { entry.write(first) };
            (u64::from((old[0] as u16).wrapping_add(1)), entry as u64)
        } else {
            (0, 0)
        };
        let previous = unsafe { compare_slist(head, old, [sequence | depth, next | 1]) };
        if previous == old {
            return first;
        }
        old = previous;
    }
}

#[cfg(target_arch = "x86_64")]
pub unsafe extern "win64" fn InterlockedPushEntrySList(head: *mut u8, entry: *mut usize) -> usize {
    unsafe { update_slist(head, Some(entry)) }
}

#[cfg(target_arch = "x86_64")]
pub unsafe extern "win64" fn InterlockedFlushSList(head: *mut u8) -> usize {
    unsafe { update_slist(head, None) }
}

#[cfg(target_arch = "x86_64")]
pub unsafe extern "win64" fn InterlockedPopEntrySList(head: *mut u8) -> usize {
    if head.is_null() || head as usize & 15 != 0 {
        return 0;
    }
    let _guard = lock_slist(head);
    let mut old = unsafe { compare_slist(head, [0; 2], [0; 2]) };
    loop {
        let first = (old[1] & !15) as usize;
        if first == 0 {
            return 0;
        }
        let next = unsafe { (first as *const usize).read() };
        let sequence = old[0].wrapping_add(1 << 16) & !0xffff;
        let depth = u64::from((old[0] as u16).wrapping_sub(1));
        let previous = unsafe { compare_slist(head, old, [sequence | depth, next as u64 | 1]) };
        if previous == old {
            return first;
        }
        old = previous;
    }
}

#[cfg(target_arch = "x86_64")]
pub unsafe extern "win64" fn QueryDepthSList(head: *mut u8) -> u16 {
    if head.is_null() || head as usize & 15 != 0 {
        return 0;
    }
    unsafe { compare_slist(head, [0; 2], [0; 2])[0] as u16 }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn interlocked_slist_push_and_flush_preserve_links() {
    #[repr(align(16))]
    struct Aligned([usize; 2]);
    let mut head = Aligned([0; 2]);
    let mut first = Aligned([0; 2]);
    let mut second = Aligned([0; 2]);
    let head = head.0.as_mut_ptr().cast();
    unsafe {
        InitializeSListHead(head);
        assert_eq!(InterlockedPushEntrySList(head, first.0.as_mut_ptr()), 0);
        assert_eq!(InterlockedPushEntrySList(head, second.0.as_mut_ptr()), first.0.as_ptr() as usize);
        assert_eq!(QueryDepthSList(head), 2);
        assert_eq!(InterlockedPopEntrySList(head), second.0.as_ptr() as usize);
        assert_eq!(QueryDepthSList(head), 1);
        assert_eq!(InterlockedFlushSList(head), first.0.as_ptr() as usize);
        assert_eq!(second.0[0], first.0.as_ptr() as usize);
        assert_eq!(QueryDepthSList(head), 0);
        assert_eq!(InterlockedPopEntrySList(head), 0);
        assert_eq!(InterlockedFlushSList(head), 0);
    }
}

pub extern "win64" fn GetLastError() -> u32 {
    rt::guest_last_error()
}

pub extern "win64" fn SetLastError(code: u32) -> i32 {
    rt::set_guest_last_error(code);
    0
}

fn guest_module_filename(module: usize) -> String {
    if module != 0 {
        if let Some(path) = get_guest_dll_path(module) {
            #[cfg(target_os = "linux")]
            if let Some(dos) = crate::storage::dos_path(std::path::Path::new(&path)) {
                return dos;
            }
            #[cfg(not(target_os = "linux"))]
            return path;
        }
    }
    rt::guest_args().first().cloned().unwrap_or_default()
}

pub unsafe extern "win64" fn GetModuleFileNameW(
    module: usize,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    let path = guest_module_filename(module);
    let units: Vec<u16> = path.encode_utf16().collect();
    let result = units.len().min((size as usize).max(1) - 1) as u32;
    let _ = write_wide_zero_terminated(buffer, &units[..result as usize]);
    result
}

#[cfg(target_os = "linux")]
fn linux_version_info(info: *mut u8, basic: u32) -> i32 {
    if info.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let size = unsafe { info.cast::<u32>().read_unaligned() };
    if size != basic && size != basic + 8 {
        rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    let version = GetVersion();
    unsafe {
        info.add(4).write_bytes(0, size as usize - 4);
        for (index, value) in [version & 0xff, (version >> 8) & 0xff, version >> 16, 2].into_iter().enumerate() {
            info.add(4 + index * 4).cast::<u32>().write_unaligned(value);
        }
        if size != basic {
            info.add(basic as usize + 6).write(crate::ntdll::GUEST_PRODUCT_TYPE);
        }
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetVersionExA(info: *mut u8) -> i32 {
    linux_version_info(info, 148)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetVersionExW(info: *mut u8) -> i32 {
    linux_version_info(info, 276)
}

#[cfg(not(target_os = "linux"))]
pub extern "win64" fn GetVersionExW(info: *mut u8) -> i32 {
    // OSVERSIONINFOEXW on x64: size field then version fields.
    unsafe {
        let base = info as *mut u32;
        *base.wrapping_add(1) = 10; // dwMajorVersion
        *base.wrapping_add(2) = 0; // dwMinorVersion
        *base.wrapping_add(3) = 26100; // dwBuildNumber
                                       // szCSDVersion (128 UTF-16 units) stays zeroed.
    }
    1
}

pub unsafe extern "win64" fn VerifyVersionInfoW(info: *const u8, types: u32, mask: u64) -> i32 {
    if info.is_null() || unsafe { info.cast::<u32>().read_unaligned() } != 284
        || types == 0 || types & !0xff != 0 || mask == 0
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    let dword = |offset| unsafe { info.add(offset).cast::<u32>().read_unaligned() };
    let word = |offset| unsafe { info.add(offset).cast::<u16>().read_unaligned() as u32 };
    let version = GetVersion();
    let actual = [(version >> 8) & 255, version & 255, version >> 16, 2, 0, 0, 0, 1];
    let expected = [
        dword(8), dword(4), dword(12), dword(16), word(278), word(276),
        word(280), unsafe { info.add(282).read() } as u32,
    ];
    let condition = |field: usize| (mask >> (field * 3)) & 7;
    let compare = |field: usize, op| match op {
        1 => actual[field] == expected[field],
        2 => actual[field] > expected[field],
        3 => actual[field] >= expected[field],
        4 => actual[field] < expected[field],
        5 => actual[field] <= expected[field],
        6 if field == 6 => actual[field] & expected[field] == expected[field],
        7 if field == 6 => expected[field] == 0 || actual[field] & expected[field] != 0,
        _ => false,
    };
    let selected = |field| types & (1u32 << field) != 0;
    let independent = [2, 3, 6, 7].into_iter()
        .all(|field| !selected(field) || compare(field, condition(field)));
    let mut hierarchy = true;
    let mut previous = 0;
    for field in [1, 0, 5, 4].into_iter().filter(|&field| selected(field)) {
        let requested = condition(field);
        let allowed = match previous {
            2 | 3 => (1..=3).contains(&requested),
            4 | 5 => matches!(requested, 1 | 4 | 5),
            _ => (1..=5).contains(&requested),
        };
        if allowed && matches!(previous, 0 | 1) {
            previous = requested;
        }
        let op = if allowed { requested } else { previous };
        hierarchy = compare(field, op);
        if actual[field] != expected[field] || !(1..=5).contains(&op) {
            break;
        }
    }
    if independent && hierarchy {
        1
    } else {
        rt::set_guest_last_error(1150);
        0
    }
}

pub extern "win64" fn VerSetConditionMask(mask: u64, type_mask: u32, condition: u8) -> u64 {
    // Each version field occupies three bits. If several fields are set,
    // Windows applies the condition to the highest-priority field.
    let fields = type_mask & 0xff;
    if fields == 0 {
        return mask;
    }
    let field = fields.ilog2();
    mask | (u64::from(condition & 7) << (field * 3))
}

pub unsafe extern "win64" fn GetWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32 {
    crate::storage::GetWindowsDirectoryW(buffer, size)
}

pub unsafe extern "win64" fn HeapQueryInformation(
    heap: usize, class: u32, data: *mut u8, size: usize, required: *mut usize,
) -> i32 {
    let result = unsafe { query_heap_information(HeapValidate(heap, 0, 0) != 0, class, data, size) };
    if !required.is_null() && class == 0 && matches!(result, Ok(()) | Err(122)) {
        unsafe { required.write_unaligned(4) };
    }
    heap_information_result(result)
}

pub unsafe fn query_heap_information(
    valid_heap: bool, class: u32, data: *mut u8, size: usize,
) -> Result<(), u32> {
    if !valid_heap {
        return Err(6);
    }
    if class != 0 {
        return Err(87);
    }
    if size < size_of::<u32>() {
        return Err(122);
    }
    if data.is_null() {
        return Err(87);
    }
    // HeapCompatibilityInformation: a standard heap without a Windows LFH.
    unsafe { data.cast::<u32>().write_unaligned(0) };
    Ok(())
}

pub unsafe extern "win64" fn HeapSetInformation(
    heap: usize, class: u32, data: *const u8, size: usize,
) -> i32 {
    let result = unsafe { set_heap_information(heap == 0, HeapValidate(heap, 0, 0) != 0, class, data, size) };
    heap_information_result(result)
}

pub unsafe fn set_heap_information(
    process_wide: bool, valid_heap: bool, class: u32, data: *const u8, size: usize,
) -> Result<(), u32> {
    if !valid_heap && !(process_wide && matches!(class, 1 | 3)) {
        return Err(6);
    }
    match class {
        0 if size == 4 && !data.is_null() => {
            match unsafe { data.cast::<u32>().read_unaligned() } {
                2 => Err(50), // The Windows low-fragmentation heap is unavailable.
                _ => Err(87),
            }
        }
        // Preserve the startup opt-in. Mead's heap bookkeeping is outside
        // guest allocation blocks and its backing allocator owns integrity checks.
        1 if size == 0 && data.is_null() => Ok(()),
        // There are no Windows LFH caches to trim.
        3 if size == 8 && !data.is_null()
            && unsafe { data.cast::<[u32; 2]>().read_unaligned() } == [1, 0] => Ok(()),
        _ => Err(87),
    }
}

pub fn heap_information_result(result: Result<(), u32>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[test]
fn heap_information_reports_standard_mode_and_required_size() {
    let mut needed = usize::MAX;
    let mut mode = u32::MAX;
    assert_eq!(unsafe { HeapQueryInformation(PROCESS_HEAP, 0, std::ptr::null_mut(), 0, &mut needed) }, 0);
    assert_eq!(rt::guest_last_error(), 122);
    assert_eq!(needed, 4);
    assert_eq!(unsafe { HeapQueryInformation(PROCESS_HEAP, 0, (&mut mode as *mut u32).cast(), 4, &mut needed) }, 1);
    assert_eq!(mode, 0);
    assert_eq!(unsafe { HeapSetInformation(0, 1, std::ptr::null(), 0) }, 1);
    let version = [1u32, 0];
    assert_eq!(unsafe { HeapSetInformation(0, 3, version.as_ptr().cast(), 8) }, 1);
    assert_eq!(unsafe { HeapSetInformation(usize::MAX, 3, version.as_ptr().cast(), 8) }, 0);
    assert_eq!(rt::guest_last_error(), 6);
    assert_eq!(unsafe { HeapSetInformation(PROCESS_HEAP, 0, [2u32].as_ptr().cast(), 4) }, 0);
    assert_eq!(rt::guest_last_error(), 50);
}

pub extern "win64" fn LocalAlloc(_flags: u32, bytes: usize) -> usize {
    #[cfg(windows)]
    {
        unsafe { host_local_alloc(_flags, bytes) }
    }
    #[cfg(not(windows))]
    {
        HeapAlloc(PROCESS_HEAP, 0, bytes)
    }
}

pub extern "win64" fn LocalFree(_mem: usize) -> usize {
    #[cfg(windows)]
    {
        if mead_rt::arena().tracked_size(_mem).is_some() {
            return 0;
        }
        unsafe { host_local_free(_mem) }
    }
    #[cfg(not(windows))]
    {
        HeapFree(PROCESS_HEAP, 0, _mem);
        0
    }
}

mod console_control;
mod console_input;
pub use console_input::{GetNumberOfConsoleInputEvents, PeekConsoleInputA, PeekConsoleInputW, ReadConsoleInputA, ReadConsoleInputW, WriteConsoleInputA, WriteConsoleInputW};
pub use console_control::{GenerateConsoleCtrlEvent, SetConsoleCtrlHandler};
#[cfg(target_os = "linux")]
pub use console_control::{initialize_inherited_console_control, register_console_control_callback};

thread_local! {
    static THREAD_UI_LANGUAGES: std::cell::RefCell<Vec<u16>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn with_thread_ui_languages<T>(callback: impl FnOnce(&[u16]) -> T) -> T {
    THREAD_UI_LANGUAGES.with(|languages| callback(&languages.borrow()))
}

pub extern "win64" fn GetThreadUILanguage() -> u16 {
    with_thread_ui_languages(|languages| languages.first().copied()).unwrap_or_else(|| GetUserDefaultUILanguage())
}

pub extern "win64" fn SetThreadUILanguage(lang: u16) -> u16 {
    if lang == 0 {
        return GetThreadUILanguage();
    }
    let lang = ConvertDefaultLocale(u32::from(lang)) as u16;
    if lang != GetUserDefaultUILanguage() && (lang & 0xfc00 == 0 || !crate::resources::has_ui_language(lang)) {
        rt::set_guest_last_error(87);
        return 0;
    }
    THREAD_UI_LANGUAGES.with(|current| {
        let mut current = current.borrow_mut();
        current.clear();
        current.push(lang);
    });
    lang
}

pub unsafe extern "win64" fn WriteConsoleA(
    handle: usize,
    buffer: *const u8,
    chars: u32,
    written: *mut u32,
    reserved: *mut u8,
) -> i32 {
    if !written.is_null() {
        unsafe { written.write_unaligned(0) };
    }
    #[cfg(target_os = "linux")]
    let output = crate::storage::stdio_index(handle);
    #[cfg(not(target_os = "linux"))]
    let output = match handle {
        mead_console::HSTD_OUTPUT => Some(1),
        mead_console::HSTD_ERROR => Some(2),
        _ => None,
    };
    let Some(output @ (1 | 2)) = output else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if !reserved.is_null() || (buffer.is_null() && chars != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    if chars == 0 {
        return 1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer, chars as usize) };
    let text = decode_console_text(bytes, GetConsoleOutputCP());
    if let Err(error) = write_guest_console_utf8(output == 2, text.as_bytes()) {
        rt::set_guest_last_error(crate::storage::file_error(&error));
        return 0;
    }
    if !written.is_null() {
        unsafe { written.write_unaligned(chars) };
    }
    1
}

#[test]
fn ansi_console_output_uses_output_page_and_reports_source_bytes() {
    const CHILD: &str = "MEAD_TEST_ANSI_CONSOLE_OUTPUT";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "kernel32::ansi_console_output_uses_output_page_and_reports_source_bytes"])
            .env(CHILD, "1")
            .output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        assert!(output.stdout.windows(2).any(|bytes| bytes == "é".as_bytes()));
        return;
    }
    assert_eq!(SetConsoleOutputCP(1252), 1);
    let mut written = 0;
    let bytes = [0xe9];
    assert_eq!(unsafe { WriteConsoleA(
        mead_console::HSTD_OUTPUT, bytes.as_ptr(), 1, &mut written, std::ptr::null_mut(),
    ) }, 1);
    assert_eq!(written, 1);
}

pub unsafe extern "win64" fn WriteConsoleW(
    handle: usize,
    buffer: *const u16,
    chars: u32,
    written: *mut u32,
    _reserved: *mut u8,
) -> i32 {
    if buffer.is_null() {
        return 0;
    }
    #[cfg(debug_assertions)]
    if chars == 0 && rt::trace_output_enabled() {
        rt::log!(format_args!(
            "WriteConsoleW received zero chars (handle=0x{handle:X}, buffer=0x{:X}, written=0x{:X})",
            buffer as usize,
            written as usize,
        ));
        crate::msvcrt::trap_backtrace("kernel32!WriteConsoleW(chars=0)");
    }
    let slice = std::slice::from_raw_parts(buffer, chars as usize);
    #[cfg(target_os = "linux")]
    let stdout = crate::storage::stdio_index(handle) == Some(1);
    #[cfg(not(target_os = "linux"))]
    let stdout = mead_console::is_std_output(handle);
    let text = mead_console::utf16_to_string(slice);
    if write_guest_console_utf8(!stdout, text.as_bytes()).is_err() {
        if !written.is_null() {
            unsafe { written.write_unaligned(0) };
        }
        rt::set_guest_last_error(5); // ERROR_ACCESS_DENIED
        return 0;
    }
    if chars <= 160 {
        rt::log!(format_args!(
            "WriteConsoleW(h=0x{handle:X}, chars={chars}) text={text:?}"
        ));
    } else {
        rt::log!(format_args!("WriteConsoleW(h=0x{handle:X}, chars={chars})"));
    }
    if !written.is_null() {
        *written = chars;
    }
    1
}

pub unsafe extern "win64" fn WideCharToMultiByte(
    code_page: u32,
    _flags: u32,
    wide: *const u16,
    wide_chars: i32,
    out: *mut u8,
    out_bytes: i32,
    default_char: *const u8,
    used: *mut i32,
) -> i32 {
    if wide.is_null() || wide_chars < -1 || wide_chars == 0 || out_bytes < 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let page = resolve_code_page(code_page);
    if IsValidCodePage(page) == 0
        || (code_page == 65001 && (!default_char.is_null() || !used.is_null()))
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    let includes_nul = wide_chars == -1;
    let units = if includes_nul { unsafe { lstrlenW(wide) } } else { wide_chars };
    let source = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(wide, units as usize) });
    // Legacy callers using CP_ACP or CP_THREAD_ACP can request substitution
    // bookkeeping. Mead's UTF-8 ANSI encoding needs no default byte.
    let replacement = if page == 65001 || default_char.is_null() {
        b'?'
    } else {
        unsafe { default_char.read() }
    };
    let (mut bytes, errors) = encode_code_page(&source, page, replacement);
    if !used.is_null() {
        unsafe { used.write_unaligned(i32::from(errors)) };
    }
    if includes_nul {
        bytes.push(0);
    }
    let Ok(needed) = i32::try_from(bytes.len()) else { return 0 };
    if out_bytes == 0 {
        return needed;
    }
    if out.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if out_bytes < needed {
        rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    needed
}

#[test]
fn ansi_code_page_conversion_accepts_legacy_default_character_reporting() {
    let source = [b'C' as u16, 0x00e9, 0];
    let mut output = [0u8; 4];
    unsafe {
        for page in [0, 3] {
            let mut used = -1;
            assert_eq!(WideCharToMultiByte(
                page, 0x400, source.as_ptr(), 3, output.as_mut_ptr(), 4, &b'!', &mut used,
            ), 4);
            assert_eq!(&output, b"C\xc3\xa9\0");
            assert_eq!(used, 0);
        }
        let mut used = -1;
        assert_eq!(WideCharToMultiByte(
            65001, 0, source.as_ptr(), 3, output.as_mut_ptr(), 4, std::ptr::null(), &mut used,
        ), 0);
        assert_eq!(rt::guest_last_error(), 87);
    }
}

/// Convert a guest narrow string to UTF-16 using its Windows code page.
pub unsafe extern "win64" fn MultiByteToWideChar(
    code_page: u32,
    flags: u32,
    input: *const u8,
    input_bytes: i32,
    output: *mut u16,
    output_chars: i32,
) -> i32 {
    if input.is_null() || input_bytes < -1 || input_bytes == 0 || output_chars < 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }

    let page = resolve_code_page(code_page);
    if IsValidCodePage(page) == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let (bytes, includes_nul) = if input_bytes == -1 {
        let mut bytes = Vec::new();
        for index in 0..(1 << 20) {
            let byte = input.add(index).read();
            bytes.push(byte);
            if byte == 0 {
                break;
            }
        }
        (bytes, true)
    } else {
        (
            std::slice::from_raw_parts(input, input_bytes as usize).to_vec(),
            false,
        )
    };

    let (text, errors) = decode_code_page(&bytes, page);
    if errors && flags & 8 != 0 {
        rt::set_guest_last_error(1113); // ERROR_NO_UNICODE_TRANSLATION
        return 0;
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    if includes_nul {
        if wide.last() == Some(&0) {
            // from_utf8_lossy preserves NUL, so its UTF-16 conversion includes it.
        } else {
            wide.push(0);
        }
    }
    let required = wide.len();
    if output_chars == 0 {
        return required.min(i32::MAX as usize) as i32;
    }
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if (output_chars as usize) < required {
        rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    std::ptr::copy_nonoverlapping(wide.as_ptr(), output, required);
    rt::set_guest_last_error(0);
    required.min(i32::MAX as usize) as i32
}

pub unsafe extern "win64" fn LoadStringW(
    instance: usize,
    id: u32,
    buffer: *mut u16,
    max: i32,
) -> i32 {
    crate::resources::load_string(instance, id, buffer, max)
}

pub unsafe extern "win64" fn LoadStringA(instance: usize, id: u32, buffer: *mut u8, max: i32) -> i32 {
    unsafe { crate::resources::load_string_ansi(instance, id, buffer, max) }
}

/// `FindResourceW` — look up a resource leaf in the guest's `.rsrc` directory by `(type, id_or_name)`.
pub unsafe extern "win64" fn FindResourceW(
    module: usize,
    name: *const u16,
    kind: *const u16,
) -> usize {
    unsafe { FindResourceExW(module, kind, name, 0) }
}

pub unsafe extern "win64" fn FindResourceA(module: usize, name: *const u8, kind: *const u8) -> usize {
    unsafe { FindResourceExA(module, kind, name, 0) }
}

pub unsafe extern "win64" fn FindResourceExA(
    module: usize, kind: *const u8, name: *const u8, language: u16,
) -> usize {
    use crate::resources::with_ansi_resource_name;
    unsafe {
        with_ansi_resource_name(kind, |kind| {
            with_ansi_resource_name(name, |name| FindResourceExW(module, kind, name, language))
        })
    }
}

/// `LoadResource` — return the arena-backed resource block pointer from `FindResourceW`.
pub extern "win64" fn LoadResource(_module: usize, res_info: usize) -> usize {
    res_info
}

/// Legacy Win16 compatibility call. Loaded resources use the module lifetime.
pub extern "win64" fn FreeResource(_resource: usize) -> i32 {
    0
}

/// `LockResource` — return the direct pointer to the resource bytes in memory.
pub extern "win64" fn LockResource(res_data: usize) -> usize {
    res_data
}

/// `SizeofResource` — return the byte length of a resource block returned by `FindResourceW`.
pub extern "win64" fn SizeofResource(_module: usize, res_info: usize) -> u32 {
    mead_rt::arena().tracked_size(res_info).unwrap_or(0) as u32
}

/// `FindResourceExW(hModule, lpType, lpName, wLanguage)` — note `(lpType, lpName)` order.
pub unsafe extern "win64" fn FindResourceExW(
    module: usize,
    kind: *const u16,
    name: *const u16,
    language: u16,
) -> usize {
    match unsafe { crate::resources::find_resource_with_language(module, kind, name, language) } {
        Ok((ptr, _)) => {
            rt::set_guest_last_error(0);
            ptr as usize
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn GetModuleFileNameA(module: usize, buffer: *mut u8, size: u32) -> u32 {
    let path = guest_module_filename(module);
    let bytes = path.as_bytes();
    let result = bytes.len().min((size as usize).max(1) - 1);
    if !buffer.is_null() && size > 0 {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, result);
        buffer.add(result).write(0);
    }
    result as u32
}

pub unsafe extern "win64" fn K32GetModuleFileNameExW(
    _process: usize,
    module: usize,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    GetModuleFileNameW(module, buffer, size)
}

pub extern "win64" fn LocalLock(mem: usize) -> usize {
    #[cfg(windows)]
    {
        if mead_rt::arena().tracked_size(mem).is_some() {
            return mem;
        }
        unsafe { host_local_lock(mem) }
    }
    #[cfg(not(windows))]
    mem
}

pub extern "win64" fn LocalUnlock(_mem: usize) -> i32 {
    #[cfg(windows)]
    {
        if mead_rt::arena().tracked_size(_mem).is_some() {
            return 0;
        }
        unsafe { host_local_unlock(_mem) }
    }
    #[cfg(not(windows))]
    0
}

pub extern "win64" fn LocalSize(mem: usize) -> usize {
    if let Some(size) = mead_rt::arena().tracked_size(mem) {
        return size;
    }
    #[cfg(windows)]
    {
        unsafe { host_local_size(mem) }
    }
    #[cfg(not(windows))]
    0
}

pub extern "win64" fn LocalReAlloc(mem: usize, bytes: usize, _flags: u32) -> usize {
    #[cfg(windows)]
    {
        if mead_rt::arena().tracked_size(mem).is_none() {
            return unsafe { host_local_realloc(mem, bytes, _flags) };
        }
    }
    HeapReAlloc(PROCESS_HEAP, 0, mem, bytes)
}

pub extern "win64" fn MulDiv(number: i32, numerator: i32, denominator: i32) -> i32 {
    if denominator == 0 {
        -1
    } else {
        ((number as i64 * numerator as i64) / denominator as i64) as i32
    }
}

pub unsafe extern "win64" fn CompareStringOrdinal(
    str1: *const u16,
    len1: i32,
    str2: *const u16,
    len2: i32,
    ignore_case: i32,
) -> i32 {
    let read_slice = |p: *const u16, len: i32| -> Vec<u16> {
        if p.is_null() {
            return Vec::new();
        }
        if len < 0 {
            let mut n = 0usize;
            while unsafe { p.add(n).read_unaligned() } != 0 {
                n += 1;
            }
            unsafe { std::slice::from_raw_parts(p, n).to_vec() }
        } else {
            unsafe { std::slice::from_raw_parts(p, len as usize).to_vec() }
        }
    };
    let mut a = read_slice(str1, len1);
    let mut b = read_slice(str2, len2);
    if ignore_case != 0 {
        for u in &mut a {
            if let Some(c) = char::from_u32(*u as u32) {
                *u = c.to_ascii_lowercase() as u16;
            }
        }
        for u in &mut b {
            if let Some(c) = char::from_u32(*u as u32) {
                *u = c.to_ascii_lowercase() as u16;
            }
        }
    }
    match a.cmp(&b) {
        std::cmp::Ordering::Less => 1,    // CSTR_LESS_THAN
        std::cmp::Ordering::Equal => 2,   // CSTR_EQUAL
        std::cmp::Ordering::Greater => 3, // CSTR_GREATER_THAN
    }
}

pub unsafe extern "win64" fn lstrcmpiW(a: *const u16, b: *const u16) -> i32 {
    CompareStringOrdinal(a, -1, b, -1, 1) - 2
}

pub(crate) fn ordinal_uppercase_unit(word: u16) -> u16 {
    let Some(character) = char::from_u32(u32::from(word)) else { return word };
    let mut uppercase = character.to_uppercase();
    match (uppercase.next(), uppercase.next()) {
        (Some(character), None) => u16::try_from(u32::from(character)).unwrap_or(word),
        _ => word,
    }
}

pub unsafe extern "win64" fn FindStringOrdinal(
    flags: u32, source: *const u16, source_len: i32, value: *const u16, value_len: i32,
    ignore_case: i32,
) -> i32 {
    const STARTSWITH: u32 = 0x0010_0000;
    const ENDSWITH: u32 = 0x0020_0000;
    const FROMSTART: u32 = 0x0040_0000;
    const FROMEND: u32 = 0x0080_0000;
    if source.is_null() || value.is_null() || source_len < -1 || value_len < -1 {
        rt::set_guest_last_error(87);
        return -1;
    }
    if !matches!(flags, STARTSWITH | ENDSWITH | FROMSTART | FROMEND) {
        rt::set_guest_last_error(1004); // ERROR_INVALID_FLAGS
        return -1;
    }
    let length = |pointer, count| if count == -1 { unsafe { lstrlenW(pointer) } } else { count };
    let source_len = length(source, source_len);
    let value_len = length(value, value_len);
    rt::set_guest_last_error(0);
    if source_len < value_len {
        return -1;
    }
    let fold = |word| if ignore_case == 0 { word } else { ordinal_uppercase_unit(word) };
    let needle: Vec<_> = (0..value_len as usize)
        .map(|index| fold(unsafe { value.add(index).read_unaligned() }))
        .collect();
    let matches_at = |offset: i32| {
        needle.iter().enumerate().all(|(index, &expected)| {
            let word = unsafe { source.add(offset as usize + index).read_unaligned() };
            fold(word) == expected
        })
    };
    let last = source_len - value_len;
    match flags {
        STARTSWITH => matches_at(0).then_some(0),
        ENDSWITH => matches_at(last).then_some(last),
        FROMSTART => (0..=last).find(|&offset| matches_at(offset)),
        FROMEND => (0..=last).rev().find(|&offset| matches_at(offset)),
        _ => unreachable!(),
    }.unwrap_or(-1)
}

#[cfg(test)]
#[test]
fn find_string_ordinal_returns_utf16_offsets_and_preserves_embedded_nuls() {
    let source: Vec<_> = "😀É\0é".encode_utf16().collect();
    let value = [0xe9, 0];
    let search = |flags, ignore_case| unsafe {
        FindStringOrdinal(flags, source.as_ptr(), 5, value.as_ptr(), -1, ignore_case)
    };
    assert_eq!(search(0x0040_0000, 1), 2);
    assert_eq!(search(0x0080_0000, 1), 4);
    assert_eq!(search(0x0040_0000, 0), 4);
    assert_eq!(search(0x0010_0000, 1), -1);
    assert_eq!(rt::guest_last_error(), 0);
    assert_eq!(search(0, 0), -1);
    assert_eq!(rt::guest_last_error(), 1004);
}

mod fold_string;
mod idn;
pub use idn::{IdnToAscii, IdnToNameprepUnicode, IdnToUnicode};
pub use fold_string::{FoldStringA, FoldStringW, IsNormalizedString, NormalizeString};

pub unsafe extern "win64" fn OutputDebugStringA(msg: *const u8) {
    rt::log!(format_args!("OutputDebugStringA({:?})", unsafe { ms_string(msg) }));
}

pub unsafe extern "win64" fn OutputDebugStringW(msg: *const u16) {
    rt::log!(format_args!("OutputDebugStringW({:?})", unsafe { rt::wide_to_string(msg) }.unwrap_or_default()));
}

#[unsafe(naked)]
pub extern "win64" fn DebugBreak() {
    std::arch::naked_asm!("int3", "ret");
}

pub extern "win64" fn GetUserDefaultUILanguage() -> u16 {
    0x0409 // en-US
}

#[cfg(target_os = "linux")]
static PROCESS_UI_LANGUAGES: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
pub(crate) fn process_ui_languages() -> Vec<u16> {
    PROCESS_UI_LANGUAGES.lock().unwrap().clone()
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetThreadPreferredUILanguages(
    flags: u32,
    count: *mut u32,
    output: *mut u16,
    size: *mut u32,
) -> i32 {
    const LANGUAGE_ID: u32 = 4;
    const LANGUAGE_NAME: u32 = 8;
    const MERGE_FALLBACKS: u32 = 0x30;
    const THREAD_LANGUAGES: u32 = 0x40;
    if size.is_null()
        || flags & !(LANGUAGE_ID | LANGUAGE_NAME | MERGE_FALLBACKS | THREAD_LANGUAGES) != 0
        || flags & (LANGUAGE_ID | LANGUAGE_NAME) == (LANGUAGE_ID | LANGUAGE_NAME)
        || flags & THREAD_LANGUAGES != 0 && flags & MERGE_FALLBACKS != 0
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    let mut languages = with_thread_ui_languages(<[u16]>::to_vec);
    if flags & THREAD_LANGUAGES == 0 {
        for language in process_ui_languages().into_iter().chain([GetUserDefaultUILanguage()]) {
            if !languages.contains(&language) {
                languages.push(language);
            }
        }
    }
    unsafe { write_preferred_ui_languages(&languages, flags, count, output, size) }
}

#[cfg(target_os = "linux")]
unsafe fn write_preferred_ui_languages(
    languages: &[u16], flags: u32, count: *mut u32, output: *mut u16, size: *mut u32,
) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    const LANGUAGE_ID: u32 = 4;
    let default = GetUserDefaultUILanguage();
    let mut units = Vec::new();
    for &language in languages {
        if flags & LANGUAGE_ID != 0 {
            units.extend(format!("{language:04x}").encode_utf16());
        } else if language == default {
            units.extend("en-US".encode_utf16());
        } else {
            rt::set_guest_last_error(50); // No locale-name mapping for this resource language.
            return 0;
        }
        units.push(0);
    }
    if units.is_empty() {
        units.push(0);
    }
    units.push(0);
    let capacity = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(units.len() as u32) };
    if !count.is_null() {
        unsafe { count.write_unaligned(0) };
    }
    if output.is_null() && capacity != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if !output.is_null() {
        if (capacity as usize) < units.len() {
            rt::set_guest_last_error(122);
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len()) };
    }
    if !count.is_null() {
        unsafe { count.write_unaligned(languages.len() as u32) };
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProcessPreferredUILanguages(
    flags: u32, count: *mut u32, output: *mut u16, size: *mut u32,
) -> i32 {
    if !matches!(flags, 0 | 4 | 8) {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { write_preferred_ui_languages(&process_ui_languages(), flags, count, output, size) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetUserPreferredUILanguages(
    flags: u32, count: *mut u32, output: *mut u16, size: *mut u32,
) -> i32 {
    if !matches!(flags, 0 | 4 | 8) {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { write_preferred_ui_languages(&[GetUserDefaultUILanguage()], flags, count, output, size) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetSystemPreferredUILanguages(
    flags: u32, count: *mut u32, output: *mut u16, size: *mut u32,
) -> i32 {
    const MACHINE_SETTINGS: u32 = 0x400;
    if !matches!(flags & !MACHINE_SETTINGS, 0 | 4 | 8) {
        rt::set_guest_last_error(87);
        return 0;
    }
    if flags & MACHINE_SETTINGS != 0 {
        return unsafe { write_preferred_ui_languages(&[], flags, count, output, size) };
    }
    unsafe { GetUserPreferredUILanguages(flags, count, output, size) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetProcessPreferredUILanguages(
    flags: u32, input: *const u16, count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { count.write_unaligned(0) };
    }
    if !matches!(flags, 0 | 4 | 8) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(languages) = (unsafe { read_thread_ui_languages(input, flags == 4) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    if !count.is_null() {
        unsafe { count.write_unaligned(languages.len() as u32) };
    }
    *PROCESS_UI_LANGUAGES.lock().unwrap() = languages;
    1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn process_preferred_ui_languages_use_multistrings() {
    let input: Vec<_> = "0409\0\0".encode_utf16().collect();
    let mut count = 0;
    let mut capacity = 0;
    let mut output = [0u16; 8];
    unsafe {
        assert_eq!(SetProcessPreferredUILanguages(4, input.as_ptr(), &mut count), 1);
        assert_eq!(count, 1);
        assert_eq!(GetProcessPreferredUILanguages(4, &mut count, std::ptr::null_mut(), &mut capacity), 1);
        assert_eq!((count, capacity), (1, 6));
        assert_eq!(GetProcessPreferredUILanguages(4, &mut count, output.as_mut_ptr(), &mut capacity), 1);
        assert_eq!(&output[..6], input);
        assert_eq!(SetProcessPreferredUILanguages(4, std::ptr::null(), &mut count), 1);
        capacity = 0;
        assert_eq!(GetProcessPreferredUILanguages(4, &mut count, std::ptr::null_mut(), &mut capacity), 1);
        assert_eq!((count, capacity), (0, 2));
        assert_eq!(GetSystemPreferredUILanguages(0x404, &mut count, std::ptr::null_mut(), &mut capacity), 0);
        capacity = 0;
        assert_eq!(GetSystemPreferredUILanguages(0x404, &mut count, std::ptr::null_mut(), &mut capacity), 1);
        assert_eq!((count, capacity), (0, 2));
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetThreadPreferredUILanguages(
    flags: u32, input: *const u16, count: *mut u32,
) -> i32 {
    const LANGUAGE_ID: u32 = 4;
    const LANGUAGE_NAME: u32 = 8;
    if !count.is_null() {
        unsafe { count.write_unaligned(0) };
    }
    if !matches!(flags, 0 | LANGUAGE_ID | LANGUAGE_NAME) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(languages) = (unsafe { read_thread_ui_languages(input, flags == LANGUAGE_ID) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    if !count.is_null() {
        unsafe { count.write_unaligned(languages.len() as u32) };
    }
    THREAD_UI_LANGUAGES.with(|current| current.replace(languages));
    1
}

#[cfg(target_os = "linux")]
unsafe fn read_thread_ui_languages(input: *const u16, by_id: bool) -> Option<Vec<u16>> {
    let mut languages = Vec::new();
    if input.is_null() {
        return Some(languages);
    }
    let mut entry = Vec::new();
    for offset in 0..4096 {
        let unit = unsafe { input.add(offset).read_unaligned() };
        if unit != 0 {
            entry.push(unit);
            continue;
        }
        if entry.is_empty() {
            return Some(languages);
        }
        let name = String::from_utf16(&entry).ok()?;
        let language = if by_id && name.len() == 4 && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            u16::from_str_radix(&name, 16).ok()?
        } else if !by_id && name.eq_ignore_ascii_case("en-US") {
            GetUserDefaultUILanguage()
        } else {
            return None;
        };
        if language != GetUserDefaultUILanguage() && !crate::resources::has_ui_language(language) {
            return None;
        }
        if !languages.contains(&language) {
            languages.push(language);
        }
        entry.clear();
    }
    None
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsValidLocale(locale: u32, flags: u32) -> i32 {
    i32::from(supported_locale(ConvertDefaultLocale(locale)) && flags & !3 == 0)
}

pub unsafe extern "win64" fn GetLocaleInfoW(
    locale: u32, kind: u32, buffer: *mut u16, count: i32,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let Some(name) = linux_nls::locale_name_for_lcid(locale) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        unsafe { linux_nls::GetLocaleInfoEx(name.as_ptr(), kind, buffer, count) }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetLocaleInfoW"]
            fn native_locale_info(locale: u32, kind: u32, buffer: *mut u16, count: i32) -> i32;
        }
        host_bool_result(unsafe { native_locale_info(locale, kind, buffer, count) })
    }
}

pub unsafe extern "win64" fn GetLocaleInfoA(
    locale: u32, kind: u32, buffer: *mut u8, count: i32,
) -> i32 {
    #[cfg(target_os = "linux")]
    unsafe {
        linux_nls::locale_info_ansi(locale, kind, buffer, count)
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetLocaleInfoA"]
            fn native_locale_info(locale: u32, kind: u32, buffer: *mut u8, count: i32) -> i32;
        }
        host_bool_result(unsafe { native_locale_info(locale, kind, buffer, count) })
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn locale_info_encodes_strings_and_counts_numeric_units() {
    let mut wide = [0u16; 9];
    let mut ansi = [0u8; 9];
    let short_date = 0x001f;
    assert_eq!(unsafe { GetLocaleInfoW(0x400, short_date, wide.as_mut_ptr(), 9) }, 9);
    assert_eq!(unsafe { GetLocaleInfoA(0x409, short_date, ansi.as_mut_ptr(), 9) }, 9);
    assert_eq!(&ansi, b"M/d/yyyy\0");
    assert_eq!(String::from_utf16_lossy(&wide[..8]), "M/d/yyyy");
    let numeric_lcid = 0x2000_0001;
    assert_eq!(unsafe { GetLocaleInfoW(0x7f, numeric_lcid, wide.as_mut_ptr(), 2) }, 2);
    assert_eq!(wide[..2], [0x7f, 0]);
    assert_eq!(unsafe { GetLocaleInfoA(0x409, numeric_lcid, ansi.as_mut_ptr(), 3) }, 0);
    assert_eq!(rt::guest_last_error(), 122);
    assert_eq!(unsafe { GetLocaleInfoA(0x409, numeric_lcid, ansi.as_mut_ptr(), 4) }, 4);
    assert_eq!(&ansi[..4], &0x409u32.to_le_bytes());
}

pub unsafe extern "win64" fn FindNLSString(
    locale: u32,
    flags: u32,
    source: *const u16,
    source_len: i32,
    value: *const u16,
    value_len: i32,
    found: *mut i32,
) -> i32 {
    const DIRECTION: u32 = 0x00f0_0000;
    const IGNORE_CASE: u32 = 1;
    if !supported_locale(ConvertDefaultLocale(locale))
        || source.is_null() || value.is_null()
        || source_len == 0 || source_len < -1 || value_len == 0 || value_len < -1
    {
        rt::set_guest_last_error(87);
        return -1;
    }
    if flags & !(DIRECTION | IGNORE_CASE) != 0 || (flags & DIRECTION).count_ones() != 1 {
        rt::set_guest_last_error(1004);
        return -1;
    }
    let length = if value_len == -1 { unsafe { lstrlenW(value) } } else { value_len };
    if length == 0 {
        rt::set_guest_last_error(0);
        return -1;
    }
    let index = unsafe {
        FindStringOrdinal(flags & DIRECTION, source, source_len, value, length, (flags & IGNORE_CASE) as i32)
    };
    if index >= 0 && !found.is_null() {
        unsafe { found.write_unaligned(length) };
    }
    index
}

#[cfg(test)]
#[test]
fn find_nls_string_reports_the_match_span_and_leaves_it_on_miss() {
    let source: Vec<_> = "a É é\0".encode_utf16().collect();
    let value = [0xe9, 0];
    let mut found = 77;
    let mut search = |flags| unsafe {
        FindNLSString(0x0400, flags, source.as_ptr(), -1, value.as_ptr(), -1, &mut found)
    };
    assert_eq!(search(0x0040_0001), 2);
    assert_eq!(search(0x0080_0000), 4);
    assert_eq!(search(0x0010_0000), -1);
    assert_eq!(found, 1);
    assert_eq!(rt::guest_last_error(), 0);
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "SystemTimeToFileTime"]
    fn host_system_time_to_file_time(time: *const u16, file_time: *mut u32) -> i32;
    #[link_name = "FileTimeToSystemTime"]
    fn host_file_time_to_system_time(file_time: *const u32, time: *mut u16) -> i32;
    #[link_name = "FileTimeToLocalFileTime"]
    fn host_file_time_to_local_file_time(input: *const u64, output: *mut u64) -> i32;
    #[link_name = "LocalFileTimeToFileTime"]
    fn host_local_file_time_to_file_time(input: *const u64, output: *mut u64) -> i32;
    #[link_name = "SystemTimeToTzSpecificLocalTimeEx"]
    fn host_system_time_to_local_time_ex(zone: *const u8, input: *const u16, output: *mut u16) -> i32;
    #[link_name = "TzSpecificLocalTimeToSystemTimeEx"]
    fn host_local_time_to_system_time_ex(zone: *const u8, input: *const u16, output: *mut u16) -> i32;
    #[link_name = "TzSpecificLocalTimeToSystemTime"]
    fn host_local_time_to_system_time(zone: *const u8, input: *const u16, output: *mut u16) -> i32;
    #[link_name = "EnumDynamicTimeZoneInformation"]
    fn host_enum_dynamic_time_zone(index: u32, output: *mut u8) -> u32;
    #[link_name = "GetDynamicTimeZoneInformationEffectiveYears"]
    fn host_get_dynamic_time_zone_effective_years(zone: *const u8, first: *mut u32, last: *mut u32) -> u32;
    #[link_name = "GetDynamicTimeZoneInformation"]
    fn host_get_dynamic_time_zone_information(output: *mut u8) -> u32;
    #[link_name = "GetTimeZoneInformationForYear"]
    fn host_get_time_zone_information_for_year(year: u16, zone: *const u8, output: *mut u8) -> i32;
    #[link_name = "GetTimeZoneInformation"]
    fn host_get_time_zone_information(output: *mut u8) -> u32;
    #[link_name = "SystemTimeToTzSpecificLocalTime"]
    fn host_system_time_to_local_time(zone: *const u8, input: *const u16, output: *mut u16) -> i32;
    #[link_name = "DosDateTimeToFileTime"]
    fn host_dos_date_time_to_file_time(date: u16, time: u16, output: *mut u64) -> i32;
    #[link_name = "FileTimeToDosDateTime"]
    fn host_file_time_to_dos_date_time(input: *const u64, date: *mut u16, time: *mut u16) -> i32;
}

pub unsafe extern "win64" fn GetLocalTime(output: *mut u16) {
    if output.is_null() {
        return;
    }
    let utc = guest_filetime_now();
    let mut local = 0;
    if unsafe { FileTimeToLocalFileTime(&utc, &mut local) } != 0 {
        unsafe { FileTimeToSystemTime((&local as *const u64).cast(), output) };
    }
}

pub unsafe extern "win64" fn GetDateFormatW(
    locale: u32,
    flags: u32,
    date: *const u16,
    format: *const u16,
    buffer: *mut u16,
    cch: i32,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let Some(name) = linux_nls::locale_name_for_lcid(locale) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        unsafe { linux_nls::GetDateFormatEx(name.as_ptr(), flags, date, format, buffer, cch, std::ptr::null()) }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetDateFormatW"]
            fn native_date_format(
                locale: u32, flags: u32, date: *const u16, format: *const u16,
                buffer: *mut u16, cch: i32,
            ) -> i32;
        }
        let mut local = [0; 8];
        let date = if date.is_null() {
            unsafe { GetLocalTime(local.as_mut_ptr()) };
            local.as_ptr()
        } else {
            date
        };
        host_bool_result(unsafe { native_date_format(locale, flags, date, format, buffer, cch) })
    }
}

pub unsafe extern "win64" fn GetTimeFormatW(
    locale: u32,
    flags: u32,
    time: *const u16,
    format: *const u16,
    buffer: *mut u16,
    cch: i32,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let Some(name) = linux_nls::locale_name_for_lcid(locale) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        unsafe { linux_nls::GetTimeFormatEx(name.as_ptr(), flags, time, format, buffer, cch) }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetTimeFormatW"]
            fn native_time_format(
                locale: u32, flags: u32, time: *const u16, format: *const u16,
                buffer: *mut u16, cch: i32,
            ) -> i32;
        }
        let mut local = [0; 8];
        let time = if time.is_null() {
            unsafe { GetLocalTime(local.as_mut_ptr()) };
            local.as_ptr()
        } else {
            time
        };
        host_bool_result(unsafe { native_time_format(locale, flags, time, format, buffer, cch) })
    }
}

type FormatDateTimeWide = unsafe extern "win64" fn(
    u32, u32, *const u16, *const u16, *mut u16, i32,
) -> i32;

unsafe fn format_date_time_ansi(
    format_wide: FormatDateTimeWide, locale: u32, flags: u32,
    time: *const u16, format: *const u8, output: *mut u8, capacity: i32,
) -> i32 {
    if capacity < 0 || (capacity > 0 && output.is_null()) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let mut local = [0u16; 8];
    let time = if time.is_null() {
        unsafe { GetLocalTime(local.as_mut_ptr()) };
        local.as_ptr()
    } else {
        time
    };
    let page = GetACP();
    let wide_pattern = if format.is_null() {
        None
    } else {
        let raw = unsafe { std::ffi::CStr::from_ptr(format.cast()).to_bytes() };
        Some(decode_code_page(raw, page).0.encode_utf16().chain([0]).collect::<Vec<_>>())
    };
    let pattern = wide_pattern.as_ref().map_or_else(std::ptr::null, |value| value.as_ptr());
    let required = unsafe { format_wide(locale, flags, time, pattern, std::ptr::null_mut(), 0) };
    if required <= 0 {
        return 0;
    }
    let mut units = vec![0u16; required as usize];
    let written = unsafe { format_wide(locale, flags, time, pattern, units.as_mut_ptr(), required) };
    if written <= 0 {
        return 0;
    }
    let (bytes, _) = encode_code_page(&String::from_utf16_lossy(&units[..written as usize]), page, b'?');
    let Ok(required) = i32::try_from(bytes.len()) else {
        rt::set_guest_last_error(8);
        return 0;
    };
    if capacity == 0 {
        return required;
    }
    if capacity < required {
        rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    required
}

pub unsafe extern "win64" fn GetDateFormatA(
    locale: u32, flags: u32, date: *const u16, format: *const u8, buffer: *mut u8, count: i32,
) -> i32 {
    unsafe { format_date_time_ansi(GetDateFormatW, locale, flags, date, format, buffer, count) }
}

pub unsafe extern "win64" fn GetTimeFormatA(
    locale: u32, flags: u32, time: *const u16, format: *const u8, buffer: *mut u8, count: i32,
) -> i32 {
    unsafe { format_date_time_ansi(GetTimeFormatW, locale, flags, time, format, buffer, count) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn ansi_date_and_time_formats_measure_encoded_output() {
    let time = [2026u16, 5, 0, 4, 17, 6, 7, 0];
    let mut buffer = [0u8; 16];
    let pattern = "'é' yyyy\0";
    unsafe {
        assert_eq!(GetDateFormatA(0x409, 0, time.as_ptr(), pattern.as_ptr(), std::ptr::null_mut(), 0), 8);
        assert_eq!(GetDateFormatA(0x409, 0, time.as_ptr(), pattern.as_ptr(), buffer.as_mut_ptr(), 7), 0);
        assert_eq!(GetDateFormatA(0x409, 0, time.as_ptr(), pattern.as_ptr(), buffer.as_mut_ptr(), 16), 8);
        assert_eq!(&buffer[..8], "é 2026\0".as_bytes());
        assert_eq!(GetTimeFormatA(0x409, 0, time.as_ptr(), c"HH:mm".as_ptr().cast(), buffer.as_mut_ptr(), 16), 6);
        assert_eq!(&buffer[..6], b"17:06\0");
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn legacy_date_and_time_format_apis_share_nls_formatting() {
    use std::ptr::{null, null_mut};
    let date = [2024, 2, 0, 29, 13, 5, 9, 0];
    let format = |pattern: &str| pattern.encode_utf16().chain([0]).collect::<Vec<_>>();
    let pattern = format("dddd, MMMM d, yyyy");
    let count = unsafe { GetDateFormatW(0x400, 0, date.as_ptr(), pattern.as_ptr(), null_mut(), 0) };
    let mut value = vec![0; count as usize];
    assert_eq!(unsafe { GetDateFormatW(0x400, 0, date.as_ptr(), pattern.as_ptr(), value.as_mut_ptr(), count) }, count);
    assert_eq!(String::from_utf16_lossy(&value[..value.len() - 1]), "Thursday, February 29, 2024");
    assert_eq!(unsafe { GetDateFormatW(0x400, 0, date.as_ptr(), pattern.as_ptr(), value.as_mut_ptr(), count - 1) }, 0);
    assert_eq!(rt::guest_last_error(), 122);
    let pattern = format("HH:mm:ss");
    assert_eq!(unsafe { GetTimeFormatW(0x409, 0, date.as_ptr(), pattern.as_ptr(), value.as_mut_ptr(), count) }, 9);
    assert_eq!(String::from_utf16_lossy(&value[..8]), "13:05:09");
    assert_eq!(unsafe { GetTimeFormatW(0xffff, 0, date.as_ptr(), null(), null_mut(), 0) }, 0);
    assert_eq!(rt::guest_last_error(), 87);
}

pub unsafe extern "win64" fn GetProcessMitigationPolicy(
    _process: usize,
    _policy: u32,
    buffer: *mut u8,
    length: usize,
) -> i32 {
    #[cfg(target_os = "linux")]
    if matches!(_policy, STRICT_HANDLE_CHECK_POLICY | BINARY_SIGNATURE_POLICY) {
        let pid = GetProcessId(_process);
        if pid == 0 {
            return 0;
        }
        if pid != GetCurrentProcessId() {
            rt::set_guest_last_error(50);
            return 0;
        }
        if buffer.is_null() || length != size_of::<u32>() {
            rt::set_guest_last_error(87);
            return 0;
        }
        let state = if _policy == STRICT_HANDLE_CHECK_POLICY { &STRICT_HANDLE_CHECK } else { &BINARY_SIGNATURE };
        unsafe { buffer.cast::<u32>().write_unaligned(state.load(std::sync::atomic::Ordering::Acquire)) };
        return 1;
    }
    if !buffer.is_null() && length > 0 {
        std::ptr::write_bytes(buffer, 0, length);
    }
    1
}

#[cfg(target_os = "linux")]
const STRICT_HANDLE_CHECK_POLICY: u32 = 3;
#[cfg(target_os = "linux")]
static STRICT_HANDLE_CHECK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
#[cfg(target_os = "linux")]
const BINARY_SIGNATURE_POLICY: u32 = 8;
#[cfg(target_os = "linux")]
static BINARY_SIGNATURE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "linux")]
fn update_strict_handle_check(previous: u32, flags: u32) -> Option<u32> {
    const RAISE_INVALID_HANDLE: u32 = 1;
    const PERMANENT: u32 = 2;
    let enabled = if flags & PERMANENT != 0 { flags | RAISE_INVALID_HANDLE } else { flags };
    (flags & !3 == 0 && (previous & PERMANENT == 0 || enabled == previous)).then_some(enabled)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn permanent_strict_handle_checks_cannot_be_disabled() {
    assert_eq!(update_strict_handle_check(0, 1), Some(1));
    assert_eq!(update_strict_handle_check(1, 0), Some(0));
    assert_eq!(update_strict_handle_check(0, 3), Some(3));
    assert_eq!(update_strict_handle_check(3, 3), Some(3));
    assert_eq!(update_strict_handle_check(3, 0), None);
    assert_eq!(update_strict_handle_check(0, 4), None);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetProcessMitigationPolicy(
    policy: u32, buffer: *const u8, length: usize,
) -> i32 {
    if !matches!(policy, STRICT_HANDLE_CHECK_POLICY | BINARY_SIGNATURE_POLICY) {
        rt::set_guest_last_error(50);
        rt::log!(format_args!("SetProcessMitigationPolicy: unsupported policy {policy}"));
        return 0;
    }
    if buffer.is_null() || length != size_of::<u32>() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let flags = unsafe { buffer.cast::<u32>().read_unaligned() };
    use std::sync::atomic::Ordering;
    if policy == BINARY_SIGNATURE_POLICY {
        // Mead lacks a Microsoft trust verifier. The signed-only policy admits
        // Mead-built modules and rejects additional filesystem DLL mappings.
        if flags & !1 != 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        BINARY_SIGNATURE.fetch_or(flags, Ordering::AcqRel);
        return 1;
    }
    if STRICT_HANDLE_CHECK.try_update(Ordering::AcqRel, Ordering::Acquire, |previous| {
        update_strict_handle_check(previous, flags)
    }).is_err() {
        rt::set_guest_last_error(if flags & !3 != 0 { 87 } else { 5 });
        return 0;
    }
    1
}

#[cfg(target_os = "linux")]
pub(crate) fn strict_handle_check_enabled() -> bool {
    STRICT_HANDLE_CHECK.load(std::sync::atomic::Ordering::Acquire) & 1 != 0
}

#[cfg(target_os = "linux")]
static PROCESS_TOKEN_HANDLES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, ProcessTokenHandle>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "linux")]
pub(crate) mod linux_tokens;
#[cfg(target_os = "linux")]
pub use linux_tokens::AdjustTokenPrivileges;

#[cfg(target_os = "linux")]
pub(crate) mod linux_jobs;

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct ProcessTokenHandle {
    pub access: u32,
    pub current_process: bool,
    state: std::sync::Arc<std::sync::Mutex<linux_tokens::Token>>,
}

#[cfg(target_os = "linux")]
pub(crate) const GUEST_USER_SID: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0xe8, 3, 0, 0,
];

pub(crate) const MEDIUM_INTEGRITY_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0];

#[cfg(target_os = "linux")]
pub(crate) fn process_token(handle: usize) -> Option<ProcessTokenHandle> {
    PROCESS_TOKEN_HANDLES.lock().unwrap().get(&handle).cloned()
}

#[cfg(target_os = "linux")]
fn store_process_token(token: ProcessTokenHandle) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0x6400_0000);
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    if handle >= 0x6500_0000 {
        return 0;
    }
    PROCESS_TOKEN_HANDLES.lock().unwrap().insert(handle, token);
    handle
}

#[cfg(target_os = "linux")]
pub(crate) fn close_process_token(handle: usize) -> Option<i32> {
    if !(0x6400_0000..0x6500_0000).contains(&handle) {
        return None;
    }
    let closed = PROCESS_TOKEN_HANDLES.lock().unwrap().remove(&handle).is_some();
    if !closed {
        rt::set_guest_last_error(6);
    }
    Some(i32::from(closed))
}

pub unsafe extern "win64" fn OpenProcessToken(
    _process: usize,
    _desired_access: u32,
    token_handle: *mut usize,
) -> i32 {
    if token_handle.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(target_os = "linux")]
    let handle = {
        let pid = GetProcessId(_process);
        if pid == 0 {
            return 0;
        }
        // Map generic rights to the standard rights carried by token handles.
        let mut access = _desired_access;
        const GENERIC_ACCESS: u32 = 0xf000_0000;
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        if access & (GENERIC_ACCESS | MAXIMUM_ALLOWED) != 0 {
            access |= 0x0002_0000; // READ_CONTROL
        }
        if access & (0x1000_0000 | MAXIMUM_ALLOWED) != 0 {
            access |= 0x0008_0000; // WRITE_OWNER
        }
        if access & (0x1000_0000 | MAXIMUM_ALLOWED) != 0 {
            access |= 0x000f_01ff; // TOKEN_ALL_ACCESS
        }
        if access & 0x8000_0000 != 0 {
            access |= 8; // TOKEN_QUERY
        }
        store_process_token(ProcessTokenHandle {
            access,
            current_process: pid == GetCurrentProcessId(),
            state: if pid == GetCurrentProcessId() {
                linux_tokens::primary()
            } else {
                Default::default()
            },
        })
    };
    #[cfg(not(target_os = "linux"))]
    let handle = 0x2_0088;
    if handle == 0 {
        rt::set_guest_last_error(8);
        return 0;
    }
    unsafe { token_handle.write_unaligned(handle) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetUserProfileDirectoryW(
    token: usize, output: *mut u16, size: *mut u32,
) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(token) = process_token(token) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if token.access & 8 == 0 { // TOKEN_QUERY
        rt::set_guest_last_error(5);
        return 0;
    }
    unsafe { copy_profile_string(r"C:\Users\Default", output, size) }
}

#[cfg(target_os = "linux")]
pub(crate) const GUEST_PROFILE_USER: &str = "Default";

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetUserNameW(output: *mut u16, size: *mut u32) -> i32 {
    if size.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { copy_profile_string(GUEST_PROFILE_USER, output, size) }
}

#[cfg(target_os = "linux")]
unsafe fn copy_profile_string(value: &str, output: *mut u16, size: *mut u32) -> i32 {
    let needed = value.encode_utf16().count() as u32 + 1;
    let supplied = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(needed) };
    if output.is_null() || supplied < needed {
        rt::set_guest_last_error(122);
        return 0;
    }
    for (offset, unit) in value.encode_utf16().chain([0]).enumerate() {
        unsafe { output.add(offset).write_unaligned(unit) };
    }
    1
}

pub unsafe extern "win64" fn GetTokenInformation(
    _token: usize,
    class: u32,
    info: *mut u8,
    len: u32,
    return_len: *mut u32,
) -> i32 {
    #[cfg(target_os = "linux")]
    if let Some(result) = unsafe { linux_tokens::query_handle(_token, class, info, len, return_len) } {
        return result;
    }
    let label: Option<(&[u8], u32)> = match class {
        #[cfg(target_os = "linux")]
        1 => Some((&GUEST_USER_SID, 0)), // TokenUser
        25 => Some((&MEDIUM_INTEGRITY_SID, 0x20)), // TokenIntegrityLevel
        _ => None,
    };
    if let Some((label, attributes)) = label {
        let size = 16 + label.len(); // Win64 SID_AND_ATTRIBUTES, then SID.
        if !return_len.is_null() {
            unsafe { return_len.write_unaligned(size as u32) };
        }
        if info.is_null() || (len as usize) < size {
            rt::set_guest_last_error(122);
            return 0;
        }
        let sid = unsafe { info.add(16) };
        unsafe {
            info.write_bytes(0, size);
            info.cast::<usize>().write_unaligned(sid as usize);
            info.add(8).cast::<u32>().write_unaligned(attributes);
            std::ptr::copy_nonoverlapping(label.as_ptr(), sid, label.len());
        }
        return 1;
    }
    rt::log!(format_args!("GetTokenInformation: unimplemented class {class}"));
    if !return_len.is_null() {
        return_len.write(4);
    }
    if info.is_null() || len < 4 {
        rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    std::ptr::write_bytes(info, 0, len as usize);
    1
}

#[cfg(target_os = "linux")]
pub mod toolhelp;
mod threadpool_timer;
#[cfg(target_os = "linux")]
pub(crate) mod threadpool_callback;
#[cfg(target_os = "linux")]
pub(crate) mod threadpool_work;
#[cfg(target_os = "linux")]
pub(crate) mod threadpool_wait;
pub use threadpool_timer::{
    CloseThreadpoolTimer, CreateThreadpoolTimer, IsThreadpoolTimerSet, SetThreadpoolTimer,
    SetThreadpoolTimerEx, WaitForThreadpoolTimerCallbacks, create_threadpool_timer,
};

#[derive(Clone)]
struct GuestProcess {
    pid: u32,
    image_name: Option<std::sync::Arc<str>>,
    #[cfg(target_os = "linux")]
    command_line: Option<std::sync::Arc<str>>,
    exit_code: std::sync::Arc<std::sync::atomic::AtomicU32>,
    #[cfg(target_os = "linux")]
    child: Option<std::sync::Arc<std::sync::Mutex<ChildProcess>>>,
    #[cfg(target_os = "linux")]
    peb: usize,
    #[cfg(target_os = "linux")]
    times: std::sync::Arc<std::sync::Mutex<Option<ProcessTimes>>>,
    #[cfg(target_os = "linux")]
    primary_thread: Option<std::sync::Arc<ChildThread>>,
    #[cfg(target_os = "linux")]
    _parent_watch: Option<std::sync::Arc<std::os::unix::net::UnixStream>>,
}

#[cfg(target_os = "linux")]
fn observe_child_exit(pid: u32, nonblocking: bool) -> std::io::Result<bool> {
    let flags = libc::WEXITED | libc::WNOWAIT | if nonblocking { libc::WNOHANG } else { 0 };
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::waitid(libc::P_PID, pid, &mut info, flags) } == 0 {
            return Ok(unsafe { info.si_pid() } != 0);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(target_os = "linux")]
struct ChildProcess {
    process: std::process::Child,
    termination_code: Option<u32>,
}

#[cfg(target_os = "linux")]
impl ChildProcess {
    fn has_exited(&self) -> std::io::Result<bool> {
        match observe_child_exit(self.process.id(), true) {
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => Ok(true),
            result => result,
        }
    }
}

impl GuestProcess {
    fn new(pid: u32, code: u32) -> Self {
        Self {
            pid,
            image_name: None,
            #[cfg(target_os = "linux")]
            command_line: None,
            exit_code: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(code)),
            #[cfg(target_os = "linux")]
            child: None,
            #[cfg(target_os = "linux")]
            peb: 0,
            #[cfg(target_os = "linux")]
            times: std::sync::Arc::new(std::sync::Mutex::new(read_process_times(pid))),
            #[cfg(target_os = "linux")]
            primary_thread: None,
            #[cfg(target_os = "linux")]
            _parent_watch: None,
        }
    }
}

static CHILD_EXIT_CODES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, GuestProcess>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "linux")]
const QUERY_PROCESS_HANDLE_BASE: usize = 0x6900_0000;

#[cfg(target_os = "linux")]
fn is_query_process_handle(handle: usize) -> bool {
    (QUERY_PROCESS_HANDLE_BASE..0x6a00_0000).contains(&handle)
}

#[cfg(target_os = "linux")]
pub(crate) fn close_query_process_handle(handle: usize) -> Option<i32> {
    if !is_query_process_handle(handle) {
        return None;
    }
    let closed = CHILD_EXIT_CODES.lock().unwrap().remove(&handle).is_some();
    if !closed {
        rt::set_guest_last_error(6);
    }
    Some(i32::from(closed))
}

#[cfg(target_os = "linux")]
fn duplicate_query_process(source: usize) -> Option<usize> {
    let mut processes = CHILD_EXIT_CODES.lock().unwrap();
    let process = if source == GetCurrentProcess() {
        GuestProcess::new(GetCurrentProcessId(), 259)
    } else {
        processes.get(&source)?.clone()
    };
    insert_query_process(&mut processes, process)
}

#[cfg(target_os = "linux")]
fn insert_query_process(
    processes: &mut std::collections::HashMap<usize, GuestProcess>, process: GuestProcess,
) -> Option<usize> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(QUERY_PROCESS_HANDLE_BASE);
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    if !is_query_process_handle(handle) {
        return None;
    }
    processes.insert(handle, process);
    Some(handle)
}

#[cfg(target_os = "linux")]
pub(crate) fn open_query_process(pid: u32, access: u32) -> Result<usize, u32> {
    const QUERY_RIGHTS: u32 = 0x0400 | 0x1000;
    if access == 0 || access & !QUERY_RIGHTS != 0 {
        return Err(5);
    }
    let mut processes = CHILD_EXIT_CODES.lock().unwrap();
    let target = if pid == GetCurrentProcessId() {
        GuestProcess::new(pid, 259)
    } else {
        processes.values().find(|process| process.pid == pid).cloned().ok_or(87u32)?
    };
    insert_query_process(&mut processes, target).ok_or(8)
}

#[cfg(target_os = "linux")]
const GUEST_PARENT_ENV: &str = "MEAD_GUEST_PARENT_PID";

fn split_windows_cmdline(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in cmdline.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateProcessA(
    app_name: *const u8,
    command_line: *mut u8,
    process_attributes: *const u8,
    thread_attributes: *const u8,
    inherit_handles: i32,
    flags: u32,
    environment: *const u8,
    current_directory: *const u8,
    startup_info: *const u8,
    process_information: *mut u8,
) -> i32 {
    if startup_info.is_null() || process_information.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let extended = flags & 0x0008_0000 != 0;
    let size = if extended { 112 } else { 104 };
    let supplied = unsafe { startup_info.cast::<u32>().read_unaligned() } as usize;
    if supplied < size {
        rt::set_guest_last_error(87);
        return 0;
    }

    let widen = |pointer: *const u8| {
        (!pointer.is_null()).then(|| {
            let bytes = unsafe { std::ffi::CStr::from_ptr(pointer.cast()) }.to_bytes();
            decode_code_page(bytes, GetACP()).0.encode_utf16().chain([0]).collect::<Vec<_>>()
        })
    };
    let application = widen(app_name);
    let mut command = widen(command_line);
    let directory = widen(current_directory);
    let mut startup = [0u8; 112];
    startup[..size].copy_from_slice(unsafe { std::slice::from_raw_parts(startup_info, size) });
    startup[..4].copy_from_slice(&(size as u32).to_le_bytes());
    let string_offsets = [8, 16, 24];
    let wide_strings = string_offsets.map(|offset| {
        widen(unsafe { startup_info.add(offset).cast::<*const u8>().read_unaligned() })
    });
    for (offset, value) in string_offsets.into_iter().zip(&wide_strings) {
        let pointer = value.as_ref().map_or(std::ptr::null(), |value| value.as_ptr());
        unsafe { startup.as_mut_ptr().add(offset).cast::<*const u16>().write_unaligned(pointer) };
    }

    unsafe {
        CreateProcessW(
            application.as_ref().map_or(std::ptr::null(), |value| value.as_ptr()),
            command.as_mut().map_or(std::ptr::null_mut(), |value| value.as_mut_ptr()),
            process_attributes,
            thread_attributes,
            inherit_handles,
            flags,
            environment,
            directory.as_ref().map_or(std::ptr::null(), |value| value.as_ptr()),
            startup.as_ptr(),
            process_information,
        )
    }
}

#[cfg(test)]
#[test]
fn ansi_process_startup_rejects_short_extended_structure() {
    let mut startup = [0u8; 104];
    startup[..4].copy_from_slice(&104u32.to_le_bytes());
    let mut process = [0u8; 24];
    assert_eq!(unsafe {
        CreateProcessA(
            std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(),
            0, 0x0008_0000, std::ptr::null(), std::ptr::null(), startup.as_ptr(),
            process.as_mut_ptr(),
        )
    }, 0);
    assert_eq!(GetLastError(), 87);
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateProcessW(
    app_name: *const u16,
    cmd_line: *mut u16,
    _proc_attrs: *const u8,
    _thread_attrs: *const u8,
    _inherit_handles: i32,
    _creation_flags: u32,
    _environment: *const u8,
    current_dir: *const u16,
    _startup_info: *const u8,
    proc_info: *mut u8,
) -> i32 {
    unsafe { create_process(
        app_name, cmd_line, _proc_attrs, _thread_attrs, _inherit_handles, _creation_flags,
        _environment, current_dir, _startup_info, proc_info,
        #[cfg(target_os = "linux")]
        None,
    ) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_process(
    app_name: *const u16,
    cmd_line: *mut u16,
    _proc_attrs: *const u8,
    _thread_attrs: *const u8,
    _inherit_handles: i32,
    _creation_flags: u32,
    _environment: *const u8,
    current_dir: *const u16,
    _startup_info: *const u8,
    proc_info: *mut u8,
    #[cfg(target_os = "linux")]
    token: Option<linux_tokens::Token>,
) -> i32 {
    #[cfg(target_os = "linux")]
    if std::env::var_os(CHILD_PROCESS_RESTRICTED_ENV).as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        rt::set_guest_last_error(367); // ERROR_CHILD_PROCESS_BLOCKED
        return 0;
    }
    let app = rt::wide_to_string(app_name).unwrap_or_default();
    let line = rt::wide_to_string(cmd_line).unwrap_or_default();
    let tokens = split_windows_cmdline(&line);
    let target_exe = if !app.is_empty() {
        app
    } else if let Some(first) = tokens.first() {
        first.clone()
    } else {
        rt::set_guest_last_error(2);
        return 0;
    };
    let child_args: &[String] = if tokens.len() > 1 { &tokens[1..] } else { &[] };

    let Ok(mead_exe) = std::env::current_exe() else {
        rt::set_guest_last_error(2);
        return 0;
    };

    rt::log!(format_args!(
        "CreateProcessW(target={target_exe:?}, args={child_args:?}) -> spawning recursive mead"
    ));

    let target = match crate::storage::host_path(&target_exe) {
        Ok(path) => path,
        Err(error) => {
            rt::log!(format_args!("CreateProcessW: cannot resolve executable {target_exe:?}: {error}"));
            rt::set_guest_last_error(crate::storage::file_error(&error));
            return 0;
        }
    };
    #[cfg(target_os = "linux")]
    match std::fs::metadata(&target) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            rt::set_guest_last_error(5);
            return 0;
        }
        Err(error) => {
            rt::log!(format_args!("CreateProcessW: cannot inspect executable {target_exe:?}: {error}"));
            rt::set_guest_last_error(crate::storage::file_error(&error));
            return 0;
        }
    }
    #[cfg(target_os = "linux")]
    let isolated = {
        let desktop_name = if _startup_info.is_null() {
            None
        } else {
            let size = unsafe { _startup_info.cast::<u32>().read_unaligned() };
            if size < 104 {
                rt::log!(format_args!("CreateProcessW: unsupported STARTUPINFO size {size}"));
                rt::set_guest_last_error(87);
                return 0;
            }
            let name = unsafe { _startup_info.add(16).cast::<*const u16>().read_unaligned() };
            unsafe { rt::wide_to_string(name) }
        };
        let integrity = token.as_ref().map_or_else(
            || linux_tokens::primary().lock().unwrap().integrity(),
            linux_tokens::Token::integrity,
        );
        match crate::user32::linux_desktop::child_desktop(desktop_name.as_deref(), integrity) {
            Ok(desktop) => desktop.or_else(|| token.as_ref().map(|_| {
                ("MeadRestricted".into(), "Default".into())
            })),
            Err(error) => {
                rt::log!(format_args!("CreateProcessW: desktop {desktop_name:?} unavailable (error {error})"));
                rt::set_guest_last_error(error);
                return 0;
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let isolated: Option<(String, String)> = None;

    #[cfg(target_os = "linux")]
    let mut startup_gate = None;
    #[cfg(target_os = "linux")]
    let mut child_peb = 0;
    let child = if let Some((station, desktop)) = isolated {
        #[cfg(target_os = "linux")]
        {
            if !current_dir.is_null()
                || (token.is_some() && (!_proc_attrs.is_null() || !_thread_attrs.is_null()))
            {
                rt::log!(format_args!(
                    "CreateProcessW: isolated launch does not support working directory={} or restricted security attributes={}",
                    !current_dir.is_null(),
                    token.is_some() && (!_proc_attrs.is_null() || !_thread_attrs.is_null()),
                ));
                rt::set_guest_last_error(50);
                return 0;
            }
            let environment = if _environment.is_null() {
                None
            } else {
                match unsafe {
                    crate::storage::read_process_environment(_environment, _creation_flags & 0x400 != 0)
                } {
                    Ok(block) => Some(block),
                    Err(error) => {
                        rt::set_guest_last_error(error);
                        return 0;
                    }
                }
            };
            let attributes = if _creation_flags & 0x0008_0000 != 0 {
                match unsafe { process_startup_attributes(_startup_info) } {
                    Ok(Some(attributes)) if attributes.isolation_supported() => attributes,
                    Ok(None) => ProcessAttributes::default(),
                    Ok(Some(_)) => {
                        rt::log!(format_args!("CreateProcessW: unsupported isolated startup attributes"));
                        rt::set_guest_last_error(50);
                        return 0;
                    }
                    Err(error) => {
                        rt::log!(format_args!("CreateProcessW: invalid startup attribute list (error {error})"));
                        rt::set_guest_last_error(error);
                        return 0;
                    }
                }
            } else {
                ProcessAttributes::default()
            };
            let objects = match (attributes.handles, _inherit_handles != 0) {
                (None, false) => Vec::new(),
                (Some(handles), true) => {
                    match crate::storage::inherited_files::export_isolated(&handles) {
                        Ok(objects) => objects,
                        Err(error) => {
                            rt::log!(format_args!("CreateProcessW: could not export isolated handles: {error}"));
                            rt::set_guest_last_error(crate::storage::file_error(&error));
                            return 0;
                        }
                    }
                }
                _ => {
                    rt::log!(format_args!("CreateProcessW: isolated handle inheritance requires a matching explicit handle list"));
                    rt::set_guest_last_error(50);
                    return 0;
                }
            };
            let job_handles = attributes.jobs.unwrap_or_default();
            let restrict_children = token.is_some() || attributes.child_process_policy == Some(1);
            match linux_jobs::launch(&job_handles, restrict_children, |commit_limit, ui_restrictions| {
                crate::user32::linux_desktop::launch_isolated(
                    &mead_exe, &target, child_args, &station, &desktop, _creation_flags & 4 != 0,
                    restrict_children, commit_limit, ui_restrictions, token.as_ref(), environment.as_deref(), objects,
                ).map(|(child, gate, peb)| (child, (gate, peb)))
            }) {
                Ok((child, (gate, peb))) => {
                    startup_gate = gate;
                    child_peb = peb;
                    child
                }
                Err(error) => {
                    rt::log!(format_args!("CreateProcessW: isolated launch failed (error {error})"));
                    rt::set_guest_last_error(error);
                    return 0;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (station, desktop);
            unreachable!()
        }
    } else {
        let mut command = std::process::Command::new(mead_exe);
        command.arg("run").arg(&target).args(child_args);
        #[cfg(target_os = "linux")]
        {
            crate::linux_named_objects::inherit(&mut command);
            crate::storage::drives::inherit(&mut command);
            affinity::inherit_process_affinity(&mut command, false);
            command.env(GUEST_PARENT_ENV, GetCurrentProcessId().to_string());
            console_control::inherit(&mut command, _creation_flags);
            command.env_remove(linux_startup_gate::ENV);
            let handle_list = if _creation_flags & 0x0008_0000 != 0 {
                match unsafe { process_startup_attributes(_startup_info) } {
                    Ok(Some(attributes)) if attributes.jobs.is_some() => {
                        rt::log!(format_args!("CreateProcessW: job list supplied for a non-isolated child"));
                        rt::set_guest_last_error(50);
                        return 0;
                    }
                    Ok(attributes) => attributes.and_then(|attributes| {
                        if attributes.child_process_policy == Some(1) {
                            command.env(CHILD_PROCESS_RESTRICTED_ENV, "1");
                        }
                        attributes.handles
                    }),
                    Err(error) => {
                        rt::log!(format_args!("CreateProcessW: invalid startup attribute list (error {error})"));
                        rt::set_guest_last_error(error);
                        return 0;
                    }
                }
            } else {
                None
            };
            if let Err(error) = crate::storage::inherited_files::pass(
                &mut command, _inherit_handles != 0, handle_list.as_deref(),
            ) {
                rt::log!(format_args!("CreateProcessW: could not inherit child handles: {error}"));
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
            if _creation_flags & 4 != 0 || handle_list.as_ref().is_some_and(|list| !list.is_empty()) {
                match linux_startup_gate::Gate::for_command(&mut command) {
                    Ok(gate) => startup_gate = Some(gate),
                    Err(error) => {
                        rt::set_guest_last_error(crate::storage::file_error(&error));
                        return 0;
                    }
                }
            }
        }
        let directory = rt::wide_to_string(current_dir).filter(|path| !path.is_empty())
            .or_else(crate::storage::current_guest_directory);
        if let Some(directory) = directory {
            match crate::storage::host_path(&directory) {
                Ok(dir) => { command.current_dir(dir); }
                Err(error) => {
                    rt::log!(format_args!("CreateProcessW: cannot resolve child directory {directory:?}: {error}"));
                    rt::set_guest_last_error(crate::storage::file_error(&error));
                    return 0;
                }
            }
        }

        #[cfg(target_os = "linux")]
        if _creation_flags & 8 != 0 {
            command.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }

        #[cfg(target_os = "linux")]
        let trace_child = mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD");
        #[cfg(target_os = "linux")]
        if trace_child {
            command.stderr(std::process::Stdio::piped());
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                rt::log!(format_args!("CreateProcessW: child launch failed: {error}"));
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
        };
        // Close the parent's copy of the child endpoint before waiting for readiness.
        drop(command);
        #[cfg(all(target_os = "linux", debug_assertions))]
        if let Some(stderr) = child.stderr.take() {
            use std::io::{BufRead, BufReader};
            let pid = child.id();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    eprintln!("[child {pid}] {line}");
                }
            });
        }
        #[cfg(target_os = "linux")]
        if let Some(gate) = startup_gate.as_mut() {
            let prepared = gate.prepare().and_then(|peb| {
                child_peb = peb;
                if _creation_flags & 4 != 0 { Ok(()) } else { gate.release() }
            });
            if let Err(error) = prepared {
                let _ = child.kill();
                let _ = child.wait();
                rt::log!(format_args!("CreateProcessW: recursive child bootstrap failed: {error}"));
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
        }
        #[cfg(target_os = "linux")]
        let child = std::sync::Arc::new(std::sync::Mutex::new(ChildProcess {
            process: child, termination_code: None,
        }));
        child
    };
    #[cfg(target_os = "linux")]
    let child_pid = child.lock().unwrap().process.id();
    #[cfg(not(target_os = "linux"))]
    let child_pid = child.id();
    #[cfg(target_os = "linux")]
    let (h_process, h_thread) = {
        rt::log!(format_args!(
            "CreateProcessW: started pid={child_pid}, flags={_creation_flags:#x}, gated={}",
            startup_gate.is_some()
        ));
        let process = crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        let thread = crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        let mut status = GuestProcess::new(child_pid, 259); // STILL_ACTIVE
        status.image_name = Some(std::sync::Arc::from(
            crate::storage::dos_path(&target).unwrap_or_else(|| target_exe.clone()),
        ));
        status.command_line = Some(std::sync::Arc::from(if line.is_empty() {
            quote_command_line_arguments(&[target_exe.clone()])
        } else {
            line
        }));
        status.child = Some(child.clone());
        status.peb = child_peb;
        let child_thread = std::sync::Arc::new(ChildThread {
            process_id: child_pid,
            times: std::sync::Mutex::new(read_thread_times(child_pid)),
            description: None,
            id: child_pid,
            exit_code: status.exit_code.clone(),
            finished: std::sync::atomic::AtomicBool::new(false),
            startup_gate: std::sync::Mutex::new(startup_gate),
            local_start: None,
            apc: None,
        });
        let times = status.times.clone();
        status.primary_thread = Some(child_thread.clone());
        CHILD_EXIT_CODES.lock().unwrap().insert(process, status);
        CHILD_THREADS.lock().unwrap().insert(thread, ChildThreadHandle { thread: child_thread.clone(), access: THREAD_ALL_ACCESS });
        let signal = crate::sync::duplicate_sync_handle(process).unwrap();
        let thread_signal = crate::sync::duplicate_sync_handle(thread).unwrap();
        std::thread::spawn(move || {
            // Leave the process waitable while taking its final accounting.
            // The blocking wait does not hold the lock used by TerminateProcess.
            let code = if observe_child_exit(child_pid, false).is_ok() {
                if let Some(sample) = read_process_times(child_pid) {
                    *times.lock().unwrap() = Some(sample);
                }
                if let Some(sample) = read_thread_times(child_pid) {
                    *child_thread.times.lock().unwrap() = Some(sample);
                }
                let mut child = child.lock().unwrap();
                match child.process.wait() {
                    Ok(result) => child.termination_code.unwrap_or_else(|| result.code().unwrap_or(1) as u32),
                    Err(_) => 1,
                }
            } else {
                1
            };
            child_thread.startup_gate.lock().unwrap().take();
            rt::log!(format_args!("CreateProcessW: pid={child_pid} exited with code {code:#x}"));
            if let Some(sample) = times.lock().unwrap().as_mut() {
                unsafe { host::GetSystemTimeAsFileTime(&mut sample.exit) };
            }
            if let Some(sample) = child_thread.times.lock().unwrap().as_mut() {
                unsafe { host::GetSystemTimeAsFileTime(&mut sample.exit) };
            }
            child_thread.finished.store(true, std::sync::atomic::Ordering::Release);
            child_thread.exit_code.store(code, std::sync::atomic::Ordering::Release);
            linux_jobs::child_exited(&child);
            crate::sync::SetEvent(thread_signal);
            crate::storage::CloseHandle(thread_signal);
            crate::sync::SetEvent(signal);
            crate::storage::CloseHandle(signal);
        });
        (process, thread)
    };
    #[cfg(not(target_os = "linux"))]
    let (h_process, h_thread) = {
        let exit_code = { let mut child = child; child.wait() }.ok().and_then(|s| s.code()).unwrap_or(1) as u32;
        let process = crate::sync::CreateEventW(std::ptr::null(), 1, 1, std::ptr::null());
        let mut status = GuestProcess::new(child_pid, exit_code);
        let path = std::path::absolute(&target).unwrap_or(target);
        status.image_name = Some(std::sync::Arc::from(path.to_string_lossy().into_owned()));
        CHILD_EXIT_CODES.lock().unwrap().insert(process, status);
        (process, CURRENT_THREAD)
    };

    if !proc_info.is_null() {
        // PROCESS_INFORMATION on x64 (24 bytes): hProcess, hThread, dwProcessId, dwThreadId
        proc_info.cast::<usize>().write_unaligned(h_process);
        proc_info
            .add(8)
            .cast::<usize>()
            .write_unaligned(h_thread);
        proc_info.add(16).cast::<u32>().write_unaligned(child_pid);
        proc_info.add(20).cast::<u32>().write_unaligned(child_pid);
    }
    rt::set_guest_last_error(0);
    1
}

pub unsafe extern "win64" fn IsTextUnicode(buffer: *const u8, size: i32, result: *mut i32) -> i32 {
    let requested = if result.is_null() { -1 } else { unsafe { result.read_unaligned() } };
    let mut detected = 0;
    if !buffer.is_null() && size >= 2 {
        let count = (size as usize / 2).min(256);
        let bytes = unsafe { std::slice::from_raw_parts(buffer, count * 2) };
        let words = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        let first = words.clone().next().unwrap();
        let mut ascii = true;
        let mut reverse_ascii = true;
        let mut variation = [0u32; 2];
        let mut previous = [0u8; 2];
        for (index, word) in words.enumerate() {
            if word == 0 && index * 2 + 2 == size as usize {
                break;
            }
            let [low, high] = word.to_le_bytes();
            ascii &= high == 0 && low.is_ascii();
            reverse_ascii &= low == 0 && high.is_ascii();
            variation[0] += u32::from(low.abs_diff(previous[0]));
            variation[1] += u32::from(high.abs_diff(previous[1]));
            previous = [low, high];
            if matches!(word, 9 | 10 | 13 | 32 | 0x3000) { detected |= 0x0004; }
            if matches!(word.swap_bytes(), 9 | 10 | 13 | 32 | 0x3000) { detected |= 0x0040; }
            if matches!(word, 0 | 0x0a0d | 0xffff) || (index != 0 && word == 0xfffe) {
                detected |= 0x0100;
            }
            if low == 0 || high == 0 { detected |= 0x1000; }
        }
        if variation[0] != 0 && ascii { detected |= 0x0001; }
        if variation[1] != 0 && reverse_ascii { detected |= 0x0010; }
        // Compare variation in the two byte lanes. Require a clear difference
        // before reporting statistical evidence for either byte order.
        if variation[0] > variation[1] * 3 { detected |= 0x0002; }
        if variation[1] > variation[0] * 3 { detected |= 0x0020; }
        if first == 0xfeff { detected |= 0x0008; }
        if first == 0xfffe { detected |= 0x0080; }
        if size % 2 != 0 { detected |= 0x0200; }
    }
    detected &= requested;
    if !result.is_null() {
        unsafe { result.write_unaligned(detected) };
    }
    i32::from(detected & 0x0ff0 == 0 && detected & 0xf00f != 0)
}

#[cfg(test)]
#[test]
fn is_text_unicode_reports_requested_byte_order_and_length_tests() {
    let little = [0xff, 0xfe, b'A', 0, 0, 0];
    let big = [0xfe, 0xff, 0, b'A', 0, 0];
    let mut flags = 0x0288;
    assert_eq!(unsafe { IsTextUnicode(little.as_ptr(), 6, &mut flags) }, 1);
    assert_eq!(flags, 0x0008);
    flags = 0x0288;
    assert_eq!(unsafe { IsTextUnicode(big.as_ptr(), 6, &mut flags) }, 0);
    assert_eq!(flags, 0x0080);
    flags = 0x0288;
    assert_eq!(unsafe { IsTextUnicode(little.as_ptr(), 5, &mut flags) }, 0);
    assert_eq!(flags, 0x0208);
    assert_eq!(unsafe { IsTextUnicode(b"abcd".as_ptr(), 4, std::ptr::null_mut()) }, 0);
    assert_eq!(unsafe { IsTextUnicode(little.as_ptr(), 6, std::ptr::null_mut()) }, 1);
}

// --- cmd.exe kernel32 / console / process / memory / environment surface ----

#[cfg(target_os = "linux")]
pub mod linux_startup_gate;

#[cfg(target_os = "linux")]
mod linux_virtual_memory;

#[cfg(target_os = "linux")]
pub use linux_virtual_memory::{has_commit_limit, protect_main_image};

#[cfg(target_os = "linux")]
pub(crate) use linux_virtual_memory::COMMIT_LIMIT_ENV;

pub extern "win64" fn VirtualAlloc(
    address: usize,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> usize {
    #[cfg(target_os = "linux")]
    return linux_virtual_memory::allocate(address, size, alloc_type, protect);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (address, alloc_type, protect);
        if size == 0 {
            return 0;
        }
        let ptr = rt::arena().alloc_tracked(size.max(4096), 4096);
        unsafe { std::ptr::write_bytes(ptr, 0, size.max(4096)) };
        ptr as usize
    }
}

pub extern "win64" fn VirtualFree(address: usize, size: usize, free_type: u32) -> i32 {
    #[cfg(target_os = "linux")]
    return linux_virtual_memory::free(address, size, free_type);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (address, size, free_type);
        1
    }
}

#[cfg(target_os = "linux")]
fn with_child_startup<T>(
    process: usize, action: impl FnOnce(&mut linux_startup_gate::Gate) -> Result<T, u32>,
) -> Result<T, u32> {
    with_child_transfer(process, |gate| {
        if !gate.is_suspended() {
            return Err(50);
        }
        action(gate)
    })
}

#[cfg(target_os = "linux")]
fn with_child_transfer<T>(
    process: usize, action: impl FnOnce(&mut linux_startup_gate::Gate) -> Result<T, u32>,
) -> Result<T, u32> {
    if is_query_process_handle(process) {
        return Err(if GetProcessId(process) == 0 { 6 } else { 5 });
    }
    let target = CHILD_EXIT_CODES.lock().unwrap().get(&process).cloned().ok_or(6u32)?;
    if target.peb == 0 {
        return Err(50);
    }
    let thread = target.primary_thread.ok_or(50u32)?;
    let mut gate = thread.startup_gate.lock().unwrap();
    action(gate.as_mut().ok_or(50u32)?)
}

#[cfg(target_os = "linux")]
fn memory_result<T: Default>(result: Result<T, u32>) -> T {
    result.unwrap_or_else(|error| {
        rt::set_guest_last_error(error);
        T::default()
    })
}

#[cfg(target_os = "linux")]
pub extern "win64" fn VirtualAllocEx(
    process: usize, address: usize, size: usize, kind: u32, flags: u32,
) -> usize {
    if process == GetCurrentProcess() {
        return VirtualAlloc(address, size, kind, flags);
    }
    memory_result(with_child_startup(process, |gate| gate.allocate_memory(address, size, kind, flags)))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn VirtualFreeEx(process: usize, address: usize, size: usize, kind: u32) -> i32 {
    if process == GetCurrentProcess() {
        return VirtualFree(address, size, kind);
    }
    memory_result(with_child_startup(process, |gate| gate.free_memory(address, size, kind).map(|()| 1)))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn VirtualProtectEx(
    process: usize, address: usize, size: usize, flags: u32, old: *mut u32,
) -> i32 {
    if old.is_null() || size == 0 {
        return memory_result(Err(87));
    }
    if process == GetCurrentProcess() {
        return linux_virtual_memory::protect(address, size, flags, old)
            .unwrap_or_else(|| memory_result(Err(487)));
    }
    memory_result(with_child_startup(process, |gate| {
        let previous = gate.protect_memory(address, size, flags)?;
        unsafe { old.write_unaligned(previous) };
        Ok(1)
    }))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn WriteProcessMemory(
    process: usize, address: usize, buffer: *const u8, size: usize, written: *mut usize,
) -> i32 {
    if !written.is_null() {
        unsafe { written.write_unaligned(0) };
    }
    if buffer.is_null() || address == 0 || size > linux_startup_gate::MAX_TRANSFER {
        return memory_result(Err(87));
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer, size) };
    memory_result(with_child_startup(process, |gate| {
        gate.write_memory(address, bytes)?;
        if !written.is_null() {
            unsafe { written.write_unaligned(size) };
        }
        Ok(1)
    }))
}

pub unsafe extern "win64" fn ReadProcessMemory(
    _process: usize,
    base_address: *const u8,
    buffer: *mut u8,
    size: usize,
    number_of_bytes_read: *mut usize,
) -> i32 {
    #[cfg(target_os = "linux")]
    if _process != GetCurrentProcess() {
        if !number_of_bytes_read.is_null() {
            unsafe { number_of_bytes_read.write_unaligned(0) };
        }
        if buffer.is_null() || base_address.is_null() || size > linux_startup_gate::MAX_TRANSFER {
            return memory_result(Err(87));
        }
        let bytes = unsafe { std::slice::from_raw_parts_mut(buffer, size) };
        let result = with_child_startup(_process, |gate| {
            gate.read_memory(base_address as usize, bytes)?;
            if !number_of_bytes_read.is_null() {
                unsafe { number_of_bytes_read.write_unaligned(size) };
            }
            Ok(1)
        });
        if mead_rt::trace_enabled("MEAD_TRACE_VIRTUAL_MEMORY") {
            rt::log!(format_args!(
                "ReadProcessMemory(process={_process:#x}, address={base_address:p}, size={size:#x}) -> {result:?}"
            ));
        }
        return memory_result(result);
    }
    if base_address.is_null() || buffer.is_null() {
        return 0;
    }
    std::ptr::copy_nonoverlapping(base_address, buffer, size);
    if !number_of_bytes_read.is_null() {
        number_of_bytes_read.write(size);
    }
    1
}

struct ThreadStatus {
    description: thread_description::Description,
    exit_code: u32,
}

static THREAD_EXIT_CODES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, ThreadStatus>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(target_os = "linux")]
type ThreadStart = std::sync::Arc<(std::sync::Mutex<ThreadStartState>, std::sync::Condvar)>;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThreadStartState {
    Suspended(u32),
    Running,
    Terminated(u32),
}

#[cfg(target_os = "linux")]
pub mod linux_apc;

#[cfg(target_os = "linux")]
struct ChildThread {
    process_id: u32,
    times: std::sync::Mutex<Option<ProcessTimes>>,
    description: Option<thread_description::Description>,
    id: u32,
    exit_code: std::sync::Arc<std::sync::atomic::AtomicU32>,
    finished: std::sync::atomic::AtomicBool,
    startup_gate: std::sync::Mutex<Option<linux_startup_gate::Gate>>,
    local_start: Option<ThreadStart>,
    apc: Option<std::sync::Arc<linux_apc::Queue>>,
}

#[cfg(target_os = "linux")]
const THREAD_ALL_ACCESS: u32 = 0x001f_ffff;
#[cfg(target_os = "linux")]
const THREAD_QUERY_ACCESS: u32 = 0x0040 | 0x0800;

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ChildThreadHandle {
    thread: std::sync::Arc<ChildThread>,
    access: u32,
}

#[cfg(target_os = "linux")]
static CHILD_THREADS: std::sync::Mutex<
    std::collections::BTreeMap<usize, ChildThreadHandle>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(target_os = "linux")]
fn child_thread_handle(handle: usize) -> Option<ChildThreadHandle> {
    CHILD_THREADS.lock().unwrap().get(&handle).cloned()
}

#[cfg(target_os = "linux")]
pub(crate) fn child_thread_can_wait(handle: usize) -> bool {
    child_thread_handle(handle).is_none_or(|handle| handle.access & 0x0010_0000 != 0)
}

#[cfg(target_os = "linux")]
fn thread_identity(handle: usize) -> Option<(u32, u32)> {
    if handle == CURRENT_THREAD {
        return Some((GetCurrentProcessId(), GetCurrentThreadId()));
    }
    if let Some(record) = child_thread_handle(handle) {
        if record.access & THREAD_QUERY_ACCESS != 0 {
            return Some((record.thread.process_id, record.thread.id));
        }
        rt::set_guest_last_error(5);
        return None;
    }
    rt::set_guest_last_error(6);
    None
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RtlIsCurrentThread(handle: usize) -> u8 {
    let is_current = handle == CURRENT_THREAD || handle == usize::MAX - 1
        || child_thread_handle(handle).is_some_and(|record| {
            record.thread.process_id == GetCurrentProcessId() && record.thread.id == GetCurrentThreadId()
        });
    u8::from(is_current)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetThreadId(handle: usize) -> u32 {
    thread_identity(handle).map_or(0, |(_, tid)| tid)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetProcessIdOfThread(handle: usize) -> u32 {
    thread_identity(handle).map_or(0, |(pid, _)| pid)
}

#[cfg(target_os = "linux")]
pub(crate) fn open_child_thread(pid: usize, tid: usize, access: u32) -> Result<usize, u32> {
    if access & !THREAD_ALL_ACCESS != 0 {
        return Err(5);
    }
    if tid == GetCurrentThreadId() as usize && (pid == 0 || pid == GetCurrentProcessId() as usize) {
        return duplicate_current_thread(access);
    }
    let mut threads = CHILD_THREADS.lock().unwrap();
    let mut candidates = threads.iter().filter(|(_, record)| {
        tid == record.thread.id as usize && (pid == 0 || pid == record.thread.process_id as usize)
    }).peekable();
    if candidates.peek().is_none() {
        return Err(87);
    }
    let (&source, record) = candidates.find(|(_, record)| access & !record.access == 0).ok_or(5u32)?;
    let thread = record.thread.clone();
    let handle = crate::sync::duplicate_sync_handle(source).ok_or(6u32)?;
    threads.insert(handle, ChildThreadHandle { thread, access });
    Ok(handle)
}

#[cfg(target_os = "linux")]
struct CurrentThreadObject {
    signal: usize,
    exit_status: std::cell::Cell<u32>,
    abrupt: std::cell::Cell<bool>,
    state: std::sync::Arc<ChildThread>,
}

#[cfg(target_os = "linux")]
impl Drop for CurrentThreadObject {
    fn drop(&mut self) {
        if let Some(queue) = &self.state.apc {
            queue.close();
        }
        if let Some(times) = completed_thread_times(self.state.id) {
            *self.state.times.lock().unwrap() = Some(times);
        }
        self.state.exit_code.store(self.exit_status.get(), std::sync::atomic::Ordering::Release);
        self.state.finished.store(true, std::sync::atomic::Ordering::Release);
        crate::sync::SetEvent(self.signal);
        crate::storage::CloseHandle(self.signal);
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    static CURRENT_THREAD_OBJECT: std::cell::RefCell<Option<CurrentThreadObject>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "linux")]
fn duplicate_current_thread(access: u32) -> Result<usize, u32> {
    if access & !THREAD_ALL_ACCESS != 0 {
        return Err(5);
    }
    CURRENT_THREAD_OBJECT.with(|slot| {
        let mut slot = slot.borrow_mut();
        let object = slot.get_or_insert_with(|| CurrentThreadObject {
            signal: unsafe { crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) },
            exit_status: std::cell::Cell::new(0),
            abrupt: std::cell::Cell::new(false),
            state: std::sync::Arc::new(ChildThread {
                process_id: GetCurrentProcessId(),
                times: std::sync::Mutex::new(read_thread_times(GetCurrentThreadId())),
                description: Some(thread_description::current()),
                id: GetCurrentThreadId(),
                exit_code: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(259)),
                finished: std::sync::atomic::AtomicBool::new(false),
                startup_gate: std::sync::Mutex::new(None),
                local_start: None,
                apc: Some(linux_apc::current_queue()),
            }),
        });
        let handle = crate::sync::duplicate_sync_handle(object.signal).ok_or(8u32)?;
        CHILD_THREADS.lock().unwrap().insert(handle, ChildThreadHandle { thread: object.state.clone(), access });
        Ok(handle)
    })
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn duplicated_current_thread_is_a_real_waitable_handle() {
    let (send, recv) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let process = GetCurrentProcess();
        let mut duplicate = 0;
        assert_eq!(unsafe {
            DuplicateHandle(process, GetCurrentThread(), process, &mut duplicate, 0x0010_004a, 0, 0)
        }, 1);
        send.send((duplicate, GetCurrentThreadId())).unwrap();
        released.recv().unwrap();
    });
    let (handle, tid) = recv.recv().unwrap();
    assert_ne!(handle, CURRENT_THREAD);
    assert_eq!(GetThreadId(handle), tid);
    let pid = GetCurrentProcessId();
    assert_eq!(GetProcessIdOfThread(handle), pid);
    assert_eq!(GetProcessIdOfThread(GetCurrentThread()), pid);
    assert_eq!(GetProcessIdOfThread(0), 0);
    assert_eq!(rt::guest_last_error(), 6);
    let opened = OpenThread(0x0010_0040, 0, tid);
    assert_ne!(opened, 0);
    assert_ne!(opened, handle);
    assert_eq!(GetThreadId(opened), tid);
    assert_eq!(OpenThread(0x0010_0040, 0, 0), 0);
    assert_eq!(rt::guest_last_error(), 87);
    let current = OpenThread(0x0800, 0, GetCurrentThreadId());
    assert_ne!(current, 0);
    rt::set_guest_last_error(123);
    assert_eq!(RtlIsCurrentProcess(GetCurrentProcess()), 1);
    assert_eq!(RtlIsCurrentProcess(current), 0);
    assert_eq!(RtlIsCurrentThread(current), 1);
    assert_eq!(RtlIsCurrentThread(usize::MAX - 1), 1);
    assert_eq!(RtlIsCurrentThread(handle), 0);
    assert_eq!(rt::guest_last_error(), 123);
    assert_eq!(GetThreadId(current), GetCurrentThreadId());
    assert_eq!(crate::storage::CloseHandle(current), 1);
    let wait_only = open_child_thread(pid as usize, tid as usize, 0x0010_0000).unwrap();
    assert_eq!(GetProcessIdOfThread(wait_only), 0);
    assert_eq!(rt::guest_last_error(), 5);
    assert_eq!(crate::storage::CloseHandle(wait_only), 1);
    let query = |handle| {
        let (mut created, mut exited, mut kernel, mut user) = (0, 0, 0, 0);
        assert_eq!(unsafe { GetThreadTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }, 1);
        (created, exited, kernel, user)
    };
    let (creation, exit, _, _) = query(handle);
    assert_ne!(creation, 0);
    assert_eq!(exit, 0);
    assert_ne!(query(GetCurrentThread()).0, 0);
    assert_eq!(crate::sync::WaitForSingleObject(handle, 0), 0x102);
    release.send(()).unwrap();
    worker.join().unwrap();
    assert_eq!(crate::sync::WaitForSingleObject(handle, 0), 0);
    assert_eq!(crate::sync::WaitForSingleObject(opened, 0), 0);
    assert_eq!(crate::storage::CloseHandle(opened), 1);
    let (created, exited, _, _) = query(handle);
    let mut cycles = u64::MAX;
    assert_eq!(unsafe { QueryThreadCycleTime(handle, &mut cycles) }, 1);
    let final_cycles = cycles;
    assert_ne!(final_cycles, u64::MAX);
    assert_eq!(unsafe { QueryThreadCycleTime(handle, &mut cycles) }, 1);
    assert_eq!(cycles, final_cycles);
    assert_eq!(unsafe { QueryThreadCycleTime(0, &mut cycles) }, 0);
    assert_eq!(rt::guest_last_error(), 6);
    assert_eq!(creation, created);
    assert!(exited >= created);
    assert_eq!(crate::storage::CloseHandle(handle), 1);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn open_thread_reopens_suspended_worker_after_original_handle_closes() {
    extern "win64" fn worker(parameter: usize) -> u32 {
        parameter as u32
    }
    let mut tid = 0;
    let original = unsafe {
        CreateThread(std::ptr::null(), 0, worker as *const () as usize, 42, 4, &mut tid)
    };
    assert_ne!(original, 0);
    assert_ne!(tid, 0);
    assert_eq!(crate::storage::CloseHandle(original), 1);
    let reopened = OpenThread(0x0010_0042, 0, tid);
    assert_ne!(reopened, 0);
    assert_eq!(GetThreadId(reopened), tid);
    assert_eq!(SuspendThread(reopened), 1);
    assert_eq!(ResumeThread(reopened), 2);
    assert_eq!(crate::sync::WaitForSingleObject(reopened, 0), 258);
    assert_eq!(ResumeThread(reopened), 1);
    assert_eq!(crate::sync::WaitForSingleObject(reopened, 5000), 0);
    let mut exit_code = 0;
    assert_eq!(unsafe { GetExitCodeThread(reopened, &mut exit_code) }, 1);
    assert_eq!(exit_code, 42);
    assert_eq!(crate::storage::CloseHandle(reopened), 1);
}

#[cfg(target_os = "linux")]
static LINUX_TLS_TEMPLATE: std::sync::OnceLock<StaticTls> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
pub fn register_linux_tls_template(tls: StaticTls) {
    let _ = LINUX_TLS_TEMPLATE.set(tls);
}

#[cfg(target_os = "linux")]
pub fn notify_linux_exe_tls(reason: u32) {
    thread_local! {
        static ATTACHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    let Some(tls) = LINUX_TLS_TEMPLATE.get() else {
        return;
    };
    let attaching = matches!(reason, 1 | 2);
    if ATTACHED.replace(attaching) != attaching {
        unsafe { tls.run_callbacks(rt::guest_image_base() as usize, reason, 0) };
    }
}

#[cfg(not(windows))]
pub(crate) fn forget_thread_handle(handle: usize) {
    THREAD_EXIT_CODES.lock().unwrap().remove(&handle);
    #[cfg(target_os = "linux")]
    CHILD_THREADS.lock().unwrap().remove(&handle);
}

/// `CreateThread` — spawn a real host thread that executes the guest's
/// `LPTHREAD_START_ROUTINE` (`extern "win64" fn(usize) -> u32`), records its
/// exit code for `GetExitCodeThread`, and signals the returned thread handle
/// when the thread procedure returns so `WaitForSingleObject` /
/// `WaitForMultipleObjects` unblock naturally.
pub unsafe extern "win64" fn CreateThread(
    _thread_attrs: *const u8,
    stack_size: usize,
    start_address: usize,
    parameter: usize,
    creation_flags: u32,
    thread_id_out: *mut u32,
) -> usize {
    if start_address == 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let h_thread = crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
    if h_thread == 0 {
        return 0;
    }
    let description = thread_description::Description::default();
    #[cfg(not(target_os = "linux"))]
    THREAD_EXIT_CODES.lock().unwrap().insert(h_thread, ThreadStatus {
        description: description.clone(),
        exit_code: 259,
    });

    #[cfg(target_os = "linux")]
    let start_gate = if creation_flags & 4 != 0 { // CREATE_SUSPENDED
        Some(ThreadStart::new((
            std::sync::Mutex::new(ThreadStartState::Suspended(1)), std::sync::Condvar::new(),
        )))
    } else {
        None
    };

    let (tid_tx, tid_rx) = std::sync::mpsc::channel::<Result<u32, u32>>();
    let builder = std::thread::Builder::new()
        .name("mead-guest-worker".into())
        .stack_size(stack_size.max(4 * 1024 * 1024));

    let spawn_res = builder.spawn(move || {
        thread_description::install(description);
        #[cfg(windows)]
        install_guest_static_tls_on_worker_thread();

        #[cfg(target_os = "linux")]
        let teb = mead_host::linux::GuestThreadEnvironment::new(rt::guest_image_base());
        #[cfg(target_os = "linux")]
        let _gs = {
            let setup = LINUX_TLS_TEMPLATE.get().map_or(Ok(()), |tls| tls.install(&teb))
                .and_then(|()| linux_dll::install_worker_tls(&teb));
            if let Err(err) = setup {
                rt::log!(format_args!("Worker TLS setup failed: {err}"));
                let _ = tid_tx.send(Err(8));
                return;
            }
            match teb.activate() {
                Ok(guard) => guard,
                Err(err) => {
                    rt::log!(format_args!("Worker TEB setup failed: {err}"));
                    let _ = tid_tx.send(Err(8));
                    return;
                }
            }
        };

        let tid = GetCurrentThreadId();
        #[cfg(target_os = "linux")]
        {
            let Some(signal) = crate::sync::duplicate_sync_handle(h_thread) else {
                let _ = tid_tx.send(Err(8));
                return;
            };
            let state = std::sync::Arc::new(ChildThread {
                process_id: GetCurrentProcessId(),
                times: std::sync::Mutex::new(read_thread_times(tid)),
                description: Some(thread_description::current()),
                id: tid,
                exit_code: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(259)),
                finished: std::sync::atomic::AtomicBool::new(false),
                startup_gate: std::sync::Mutex::new(None),
                local_start: start_gate.clone(),
                apc: Some(linux_apc::current_queue()),
            });
            {
                let mut handles = CHILD_THREADS.lock().unwrap();
                for handle in [h_thread, signal] {
                    handles.insert(handle, ChildThreadHandle {
                        thread: state.clone(),
                        access: THREAD_ALL_ACCESS,
                    });
                }
            }
            CURRENT_THREAD_OBJECT.with(|slot| {
                *slot.borrow_mut() = Some(CurrentThreadObject {
                    signal,
                    exit_status: std::cell::Cell::new(0),
                    abrupt: std::cell::Cell::new(false),
                    state,
                });
            });
        }
        let _ = tid_tx.send(Ok(tid));

        #[cfg(target_os = "linux")]
        if let Some(gate) = start_gate {
            let (ready, changed) = &*gate;
            let state = *changed.wait_while(ready.lock().unwrap(), |ready| {
                matches!(*ready, ThreadStartState::Suspended(_))
            }).unwrap();
            if let ThreadStartState::Terminated(code) = state {
                CURRENT_THREAD_OBJECT.with(|slot| {
                    if let Some(object) = slot.borrow().as_ref() {
                        object.exit_status.set(code);
                    }
                });
                return;
            }
        }

        #[cfg(target_os = "linux")]
        let code = {
            notify_linux_exe_tls(2);
            let code = unsafe { mead_host::linux::call_guest_worker(start_address, parameter) };
            let abrupt = CURRENT_THREAD_OBJECT.with(|slot| {
                slot.borrow().as_ref().is_some_and(|object| object.abrupt.get())
            });
            if !abrupt {
                notify_linux_exe_tls(3);
            }
            code
        };
        #[cfg(not(target_os = "linux"))]
        let code = {
            let start_fn: unsafe extern "win64" fn(usize) -> u32 =
                unsafe { std::mem::transmute(start_address) };
            unsafe { start_fn(parameter) }
        };

        crate::ole::clear_thread_error_info();
        #[cfg(target_os = "linux")]
        CURRENT_THREAD_OBJECT.with(|slot| {
            if let Some(object) = slot.borrow().as_ref() {
                object.exit_status.set(code);
            }
        });
        #[cfg(not(target_os = "linux"))]
        if let Some(status) = THREAD_EXIT_CODES.lock().unwrap().get_mut(&h_thread) {
            status.exit_code = code;
            crate::sync::SetEvent(h_thread);
        }
    });

    let started = if spawn_res.is_ok() { tid_rx.recv().unwrap_or(Err(8)) } else { Err(8) };
    let tid = match started {
        Ok(tid) => tid,
        Err(error) => {
            crate::storage::CloseHandle(h_thread);
            rt::set_guest_last_error(error);
            return 0;
        }
    };
    if !thread_id_out.is_null() {
        thread_id_out.write(tid);
    }
    #[cfg(all(target_os = "linux", debug_assertions))]
    crate::hang_trace::event(format_args!(
        "CreateThread handle={h_thread:#x} worker_tid={tid} start={start_address:#x} flags={creation_flags:#x}"
    ));
    rt::log!(format_args!(
        "CreateThread(start=0x{start_address:X}, param=0x{parameter:X}, flags=0x{creation_flags:X}) -> handle=0x{h_thread:X}, tid={tid}"
    ));
    rt::set_guest_last_error(0);
    h_thread
}

/// Start a worker through the extended thread API in the current guest process.
#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateRemoteThreadEx(
    process: usize,
    security: *const u8,
    stack_size: usize,
    start: usize,
    parameter: usize,
    flags: u32,
    attributes: *const u8,
    thread_id: *mut u32,
) -> usize {
    if process != GetCurrentProcess() {
        let error = if GetProcessId(process) == 0 { 6 } else { 5 };
        rt::set_guest_last_error(error);
        return 0;
    }
    if flags & !(0x0001_0000 | 4) != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if !attributes.is_null() {
        let lists = PROCESS_HANDLE_LISTS.lock().unwrap();
        let Some(list) = lists.get(&(attributes as usize)) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        if list.handles.is_some() || list.jobs.is_some() || list.child_process_policy.is_some()
            || list.component_filter.is_some() || list.other
        {
            rt::set_guest_last_error(50);
            return 0;
        }
    }
    unsafe { CreateThread(security, stack_size, start, parameter, flags, thread_id) }
}

pub unsafe extern "win64" fn QueueUserWorkItem(callback: usize, parameter: usize, _flags: u32) -> i32 {
    let thread = unsafe { CreateThread(std::ptr::null(), 0, callback, parameter, 0, std::ptr::null_mut()) };
    if thread == 0 {
        return 0;
    }
    crate::storage::CloseHandle(thread);
    1
}

pub unsafe extern "win64" fn GetExitCodeThread(thread: usize, exit_code: *mut u32) -> i32 {
    if exit_code.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(target_os = "linux")]
    if let Some(handle) = child_thread_handle(thread) {
        if handle.access & THREAD_QUERY_ACCESS == 0 {
            rt::set_guest_last_error(5);
            return 0;
        }
        exit_code.write(handle.thread.exit_code.load(std::sync::atomic::Ordering::Acquire));
        return 1;
    }
    let code = THREAD_EXIT_CODES
        .lock()
        .unwrap()
        .get(&thread)
        .map(|status| status.exit_code)
        .unwrap_or(0);
    exit_code.write(code);
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn TerminateThread(thread: usize, exit_code: u32) -> i32 {
    let handle = child_thread_handle(thread);
    if handle.as_ref().is_some_and(|handle| handle.access & 1 == 0) {
        rt::set_guest_last_error(5); // ERROR_ACCESS_DENIED
        return 0;
    }
    let current = handle.as_ref().is_some_and(|handle| {
        handle.thread.process_id == GetCurrentProcessId() && handle.thread.id == GetCurrentThreadId()
    });
    if thread == GetCurrentThread() || current {
        drop(handle);
        CURRENT_THREAD_OBJECT.with(|slot| {
            if let Some(object) = slot.borrow().as_ref() {
                object.abrupt.set(true);
            }
        });
        // This jumps to the worker entry boundary when called inside one.
        mead_host::linux::exit_guest_worker(exit_code);
        CURRENT_THREAD_OBJECT.with(|slot| {
            if let Some(object) = slot.borrow().as_ref() {
                object.abrupt.set(false);
            }
        });
        rt::set_guest_last_error(50); // No managed worker boundary.
        return 0;
    }
    let Some(handle) = handle else {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    };
    if handle.thread.finished.load(std::sync::atomic::Ordering::Acquire) {
        rt::set_guest_last_error(5);
        return 0;
    }
    if let Some((state, changed)) = handle.thread.local_start.as_deref() {
        let mut state = state.lock().unwrap();
        if matches!(*state, ThreadStartState::Suspended(_)) {
            *state = ThreadStartState::Terminated(exit_code);
            changed.notify_one();
            return 1;
        }
    }
    // Do not interrupt a different running host thread inside Rust or a host library.
    rt::set_guest_last_error(50);
    0
}

pub extern "win64" fn ExitThread(_exit_code: u32) {
    #[cfg(target_os = "linux")]
    mead_host::linux::exit_guest_worker(_exit_code);
}

#[cfg(target_os = "linux")]
pub extern "win64" fn FreeLibraryAndExitThread(module: usize, exit_code: u32) {
    FreeLibrary(module);
    ExitThread(exit_code);
}

pub extern "win64" fn SwitchToThread() -> i32 {
    #[cfg(target_os = "linux")]
    return i32::from(crate::ntdll::NtYieldExecution() == 0);
    #[cfg(not(target_os = "linux"))]
    {
        std::thread::yield_now();
        1
    }
}

#[cfg(target_os = "linux")]
mod thread_priority;

#[cfg(target_os = "linux")]
pub(crate) fn process_priority_class(process: usize) -> Option<(u8, u32)> {
    let pid = GetProcessId(process);
    if pid == 0 {
        return None;
    }
    let nice = match thread_priority::host_nice(pid) {
        Ok(nice) => nice,
        Err(error) => {
            rt::set_guest_last_error(error);
            return None;
        }
    };
    let policy = unsafe { libc::sched_getscheduler(pid as libc::pid_t) };
    Some(match (policy, nice) {
        (libc::SCHED_FIFO | libc::SCHED_RR, _) => (4, 0x100), // REALTIME_PRIORITY_CLASS
        (libc::SCHED_IDLE, _) | (_, 15..) => (1, 0x40), // IDLE_PRIORITY_CLASS
        (_, ..=-8) => (3, 0x80), // HIGH_PRIORITY_CLASS
        (_, -7..=-3) => (6, 0x8000), // ABOVE_NORMAL_PRIORITY_CLASS
        (_, 3..=14) => (5, 0x4000), // BELOW_NORMAL_PRIORITY_CLASS
        _ => (2, 0x20), // NORMAL_PRIORITY_CLASS
    })
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetPriorityClass(process: usize) -> u32 {
    process_priority_class(process).map_or(0, |(_, class)| class)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetPriorityClass(process: usize, class: u32) -> i32 {
    let nice = match class {
        0x40 => 19,
        0x4000 => 5,
        0x20 => 0,
        0x8000 => -5,
        0x80 => -10,
        0x100 | 0x10_0000 | 0x20_0000 => {
            rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
            return 0;
        }
        _ => {
            rt::set_guest_last_error(87);
            return 0;
        }
    };
    if process != GetCurrentProcess() {
        if GetProcessId(process) != 0 {
            rt::set_guest_last_error(5); // No verified PROCESS_SET_INFORMATION access.
        }
        return 0;
    }
    let Some((_, current)) = process_priority_class(process) else { return 0 };
    if current == class {
        return 1;
    }
    let pid = GetCurrentProcessId();
    let policy = unsafe { libc::sched_getscheduler(pid as libc::pid_t) };
    if !matches!(policy, libc::SCHED_OTHER | libc::SCHED_BATCH) {
        rt::set_guest_last_error(50);
        return 0;
    }
    match thread_priority::set_host_nice(pid, nice) {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub extern "win64" fn SetThreadPriority(thread: usize, priority: i32) -> i32 {
    #[cfg(target_os = "linux")]
    { thread_priority::set(thread, priority) }
    #[cfg(not(target_os = "linux"))]
    { let _ = (thread, priority); 1 }
}

pub extern "win64" fn GetThreadPriority(thread: usize) -> i32 {
    #[cfg(target_os = "linux")]
    { thread_priority::get(thread) }
    #[cfg(not(target_os = "linux"))]
    { let _ = thread; 0 }
}

pub extern "win64" fn OpenThread(access: u32, inherit: i32, tid: u32) -> usize {
    #[cfg(target_os = "linux")]
    {
        if inherit != 0 {
            rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
            return 0;
        }
        match open_child_thread(0, tid as usize, access) {
            Ok(handle) => handle,
            Err(error) => {
                rt::set_guest_last_error(error);
                0
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "OpenThread"]
            fn host_open_thread(access: u32, inherit: i32, tid: u32) -> usize;
        }
        let handle = unsafe { host_open_thread(access, inherit, tid) };
        if handle == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32);
        }
        handle
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (access, inherit, tid);
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(target_os = "linux")]
fn increment_suspend_count(count: &mut u32) -> u32 {
    const MAXIMUM_SUSPEND_COUNT: u32 = 127;
    if *count == MAXIMUM_SUSPEND_COUNT {
        rt::set_guest_last_error(156); // ERROR_SIGNAL_REFUSED
        return u32::MAX;
    }
    let previous = *count;
    *count += 1;
    previous
}

#[cfg(target_os = "linux")]
mod linux_thread_context;

#[cfg(target_os = "linux")]
unsafe fn thread_context(thread: usize, context: *mut u8, write: bool) -> i32 {
    let access = if write { 0x0010 } else { 0x0008 };
    let result = match child_thread_handle(thread) {
        Some(handle) if handle.access & access != 0 => {
            unsafe { linux_thread_context::context(&handle.thread, context, write) }
        }
        Some(_) => Err(5),
        None if thread == CURRENT_THREAD => Err(50),
        None => Err(6),
    };
    match result {
        Ok(()) => 1,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetThreadContext(thread: usize, context: *mut u8) -> i32 {
    unsafe { thread_context(thread, context, false) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetThreadContext(thread: usize, context: *const u8) -> i32 {
    unsafe { thread_context(thread, context.cast_mut(), true) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SuspendThread(thread: usize) -> u32 {
    let Some(child) = child_thread_handle(thread) else {
        rt::set_guest_last_error(if thread == CURRENT_THREAD { 50 } else { 6 });
        return u32::MAX;
    };
    if child.access & 2 == 0 || child.thread.finished.load(std::sync::atomic::Ordering::Acquire) {
        rt::set_guest_last_error(5);
        return u32::MAX;
    }
    if let Some((state, _)) = child.thread.local_start.as_deref() {
        if let ThreadStartState::Suspended(count) = &mut *state.lock().unwrap() {
            return increment_suspend_count(count);
        }
    } else if let Some(gate) = child.thread.startup_gate.lock().unwrap().as_mut().filter(|gate| gate.is_suspended()) {
        return increment_suspend_count(gate.suspend_count_mut());
    }
    match linux_thread_context::suspend(&child.thread) {
        Ok(previous) => previous,
        Err(error) => {
            rt::set_guest_last_error(error);
            u32::MAX
        }
    }
}

pub extern "win64" fn ResumeThread(thread: usize) -> u32 {
    #[cfg(target_os = "linux")]
    {
        #[cfg(debug_assertions)]
        let _trace = crate::hang_trace::Span::begin(
            "ResumeThread",
            format_args!("handle={thread:#x}"),
        );
        if let Some(child) = child_thread_handle(thread) {
            if child.access & 2 == 0 {
                rt::set_guest_last_error(5);
                return u32::MAX;
            }
            if let Some((ready, changed)) = child.thread.local_start.as_deref() {
                let mut ready = ready.lock().unwrap();
                let ThreadStartState::Suspended(count) = *ready else {
                    drop(ready);
                    return linux_thread_context::resume(child.thread.id);
                };
                if count > 1 {
                    *ready = ThreadStartState::Suspended(count - 1);
                } else {
                    *ready = ThreadStartState::Running;
                    changed.notify_one();
                }
                return count;
            }
            let mut gate = child.thread.startup_gate.lock().unwrap();
            let Some(gate) = gate.as_mut().filter(|gate| gate.is_suspended()) else {
                return if child.thread.process_id == GetCurrentProcessId() {
                    linux_thread_context::resume(child.thread.id)
                } else {
                    0
                };
            };
            let count = gate.suspend_count_mut();
            if *count > 1 {
                *count -= 1;
                return *count + 1;
            }
            if let Err(error) = gate.release() {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return u32::MAX;
            }
            return 1;
        }
        rt::set_guest_last_error(6);
        u32::MAX
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = thread;
        0
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn OpenProcess(_access: u32, inherit: i32, pid: u32) -> usize {
    if pid == 0 || inherit != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let existing = {
        let statuses = CHILD_EXIT_CODES.lock().unwrap();
        statuses.iter().find(|(handle, process)| !is_query_process_handle(**handle) && process.pid == pid)
            .map(|(&handle, process)| (handle, process.clone()))
    };
    if let Some((handle, process)) = existing {
        if let Some(duplicate) = crate::sync::duplicate_sync_handle(handle) {
            CHILD_EXIT_CODES.lock().unwrap().insert(duplicate, process);
            return duplicate;
        }
    }
    // Limit guest process handles to this process and recursive Mead parents.
    let actual_parent = std::fs::read_to_string("/proc/self/status").ok().and_then(|status| {
        status.lines().find_map(|line| line.strip_prefix("PPid:")?.trim().parse::<u32>().ok())
    });
    let configured_parent = std::env::var(GUEST_PARENT_ENV).ok().and_then(|pid| pid.parse::<u32>().ok());
    if pid != GetCurrentProcessId() && (actual_parent != Some(pid) || configured_parent != Some(pid)) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let parent_watch = if pid == GetCurrentProcessId() {
        None
    } else {
        match parent_exit_descriptors(pid) {
            Ok(watch) => Some(watch),
            Err(error) => {
                rt::set_guest_last_error(if error.raw_os_error() == Some(libc::ENOSYS) { 50 } else {
                    crate::storage::file_error(&error)
                });
                return 0;
            }
        }
    };
    let handle = crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
    let mut status = GuestProcess::new(pid, 259);
    if let Some((pidfd, cancel, owner)) = parent_watch {
        status._parent_watch = Some(std::sync::Arc::new(owner));
        let signal = crate::sync::duplicate_sync_handle(handle).unwrap();
        let code = status.exit_code.clone();
        std::thread::spawn(move || {
            if wait_for_parent_exit(&pidfd, &cancel) {
                code.store(0, std::sync::atomic::Ordering::Release);
                crate::sync::SetEvent(signal);
            }
            crate::storage::CloseHandle(signal);
        });
    }
    CHILD_EXIT_CODES.lock().unwrap().insert(handle, status);
    handle
}

#[cfg(target_os = "linux")]
fn parent_exit_descriptors(pid: u32) -> std::io::Result<(
    std::os::fd::OwnedFd, std::os::unix::net::UnixStream, std::os::unix::net::UnixStream,
)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    if unsafe { libc::getppid() } as u32 != pid {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    }
    let (cancel, owner) = std::os::unix::net::UnixStream::pair()?;
    Ok((fd, cancel, owner))
}

#[cfg(target_os = "linux")]
fn wait_for_parent_exit(
    pidfd: &std::os::fd::OwnedFd, cancel: &std::os::unix::net::UnixStream,
) -> bool {
    use std::os::fd::AsRawFd;
    let mut descriptors = [
        libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: cancel.as_raw_fd(), events: libc::POLLIN, revents: 0 },
    ];
    loop {
        if unsafe { libc::poll(descriptors.as_mut_ptr(), 2, -1) } > 0 {
            return descriptors[0].revents & libc::POLLIN != 0;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn current_process_handle_table() -> Vec<u32> {
    let mut handles = Vec::new();
    crate::storage::append_handles(&mut handles);
    crate::sync::append_handles(&mut handles);
    crate::sync::io_completion::append_handles(&mut handles);
    crate::advapi32::append_handles(&mut handles);
    linux_jobs::append_handles(&mut handles);
    handles.extend(PROCESS_TOKEN_HANDLES.lock().unwrap().keys().copied());
    handles.sort_unstable();
    handles.dedup();
    handles.into_iter().filter_map(|handle| u32::try_from(handle).ok()).collect()
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProcessHandleCount(process: usize, count: *mut u32) -> i32 {
    if count.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if process != GetCurrentProcess() {
        let error = if GetProcessId(process) == 0 { 6 } else { 5 };
        rt::set_guest_last_error(error);
        return 0;
    }
    unsafe { count.write_unaligned(current_process_handle_table().len() as u32) };
    1
}

#[cfg(target_os = "linux")]
pub(crate) fn child_basic_information(process: usize) -> Option<(u32, usize, u32)> {
    let children = CHILD_EXIT_CODES.lock().unwrap();
    let guest = children.get(&process).filter(|guest| guest.peb != 0)?;
    Some((guest.pid, guest.peb, guest.exit_code.load(std::sync::atomic::Ordering::Acquire)))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RtlIsCurrentProcess(handle: usize) -> u8 {
    let is_current = handle == GetCurrentProcess()
        || CHILD_EXIT_CODES.lock().unwrap().get(&handle)
            .is_some_and(|process| process.pid == GetCurrentProcessId());
    u8::from(is_current)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetProcessId(process: usize) -> u32 {
    if process == GetCurrentProcess() {
        return GetCurrentProcessId();
    }
    if let Some(status) = CHILD_EXIT_CODES.lock().unwrap().get(&process) {
        return status.pid;
    }
    rt::set_guest_last_error(6);
    0
}

pub(crate) fn process_image_name(handle: usize, flags: u32) -> Result<String, u32> {
    if flags > 1 {
        return Err(87);
    }
    let path = if handle == GetCurrentProcess() || handle == usize::MAX {
        guest_module_filename(0)
    } else {
        let processes = CHILD_EXIT_CODES.lock().unwrap();
        let process = processes.get(&handle).ok_or(6u32)?;
        if process.pid == GetCurrentProcessId() {
            guest_module_filename(0)
        } else {
            process.image_name.as_deref().ok_or(50u32)?.to_owned()
        }
    };
    if path.is_empty() {
        return Err(2);
    }
    if flags == 0 {
        return Ok(path);
    }
    if path.as_bytes().get(1..3) == Some(b":\\") {
        return Ok(format!(r"\??\{path}"));
    }
    Err(50)
}

#[cfg(target_os = "linux")]
pub(crate) fn process_command_line(handle: usize) -> Result<String, u32> {
    if handle == GetCurrentProcess() || handle == usize::MAX {
        return Ok(build_command_line_string());
    }
    let processes = CHILD_EXIT_CODES.lock().unwrap();
    let process = processes.get(&handle).ok_or(6u32)?;
    if process.pid == GetCurrentProcessId() {
        return Ok(build_command_line_string());
    }
    process.command_line.as_deref().map(str::to_owned).ok_or(50)
}

macro_rules! query_process_image {
    ($name:ident, $unit:ty, $encode:expr) => {
        pub unsafe extern "win64" fn $name(
            process: usize, flags: u32, output: *mut $unit, size: *mut u32,
        ) -> i32 {
            if size.is_null() || output.is_null() {
                rt::set_guest_last_error(87);
                return 0;
            }
            let path = match process_image_name(process, flags) {
                Ok(path) => path,
                Err(error) => {
                    rt::set_guest_last_error(error);
                    return 0;
                }
            };
            let units: Vec<$unit> = ($encode)(path);
            if units.len() >= unsafe { size.read_unaligned() } as usize {
                rt::set_guest_last_error(122);
                return 0;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(units.as_ptr(), output, units.len());
                output.add(units.len()).write_unaligned(0);
                size.write_unaligned(units.len() as u32);
            }
            1
        }
    };
}

query_process_image!(QueryFullProcessImageNameW, u16, |path: String| path.encode_utf16().collect());
#[cfg(target_os = "linux")]
query_process_image!(QueryFullProcessImageNameA, u8, String::into_bytes);

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProcessImageFileNameW(process: usize, out: *mut u16, mut size: u32) -> u32 {
    if unsafe { QueryFullProcessImageNameW(process, 1, out, &mut size) } == 0 { 0 } else { size }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProcessImageFileNameA(process: usize, out: *mut u8, mut size: u32) -> u32 {
    if unsafe { QueryFullProcessImageNameA(process, 1, out, &mut size) } == 0 { 0 } else { size }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn query_process_image_uses_the_guest_executable_and_preserves_short_buffers() {
    let handle = unsafe { crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    let mut process = GuestProcess::new(u32::MAX, 0);
    process.image_name = Some(std::sync::Arc::from(r"D:\Guest App.exe"));
    let line = r#""D:\Guest App.exe" "two words""#;
    process.command_line = Some(std::sync::Arc::from(line));
    CHILD_EXIT_CODES.lock().unwrap().insert(handle, process);
    let mut output = [u16::MAX; 32];
    let mut size = 4;
    assert_eq!(unsafe { QueryFullProcessImageNameW(handle, 0, output.as_mut_ptr(), &mut size) }, 0);
    assert_eq!(rt::guest_last_error(), 122);
    assert_eq!(size, 4);
    assert_eq!(output, [u16::MAX; 32]);
    size = 32;
    assert_eq!(unsafe { QueryFullProcessImageNameW(handle, 1, output.as_mut_ptr(), &mut size) }, 1);
    assert_eq!(String::from_utf16(&output[..size as usize]).unwrap(), r"\??\D:\Guest App.exe");
    assert_eq!(output[size as usize], 0);
    assert_eq!(unsafe { GetProcessImageFileNameW(handle, output.as_mut_ptr(), 32) }, size);
    let mut returned = 0;
    assert_eq!(unsafe {
        crate::ntdll::NtQueryInformationProcess(handle, 43, std::ptr::null_mut(), 0, &mut returned)
    }, 0xc000_0004u32 as i32);
    let mut native = vec![0u8; returned as usize];
    assert_eq!(unsafe {
        crate::ntdll::NtQueryInformationProcess(handle, 43, native.as_mut_ptr(), returned, &mut returned)
    }, 0);
    let pointer = usize::from_le_bytes(native[8..16].try_into().unwrap());
    assert_eq!(pointer, native.as_ptr() as usize + 16);
    let expected: Vec<u8> = r"D:\Guest App.exe".encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    assert_eq!(&native[16..], expected.as_slice());
    assert_eq!(unsafe {
        crate::ntdll::NtQueryInformationProcess(handle, 60, std::ptr::null_mut(), 0, &mut returned)
    }, 0xc000_0004u32 as i32);
    let mut command = vec![0; returned as usize];
    assert_eq!(unsafe {
        crate::ntdll::NtQueryInformationProcess(handle, 60, command.as_mut_ptr(), returned, &mut returned)
    }, 0);
    let expected: Vec<u8> = line.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    assert_eq!(&command[16..], expected.as_slice());
    assert_eq!(crate::storage::CloseHandle(handle), 1);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32 {
    if session.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if pid != GetCurrentProcessId()
        && !CHILD_EXIT_CODES.lock().unwrap().values().any(|process| process.pid == pid)
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    // The current guest and its child processes share Mead's interactive session.
    unsafe { session.write_unaligned(crate::wtsapi32::INTERACTIVE_SESSION) };
    1
}

#[cfg(target_os = "linux")]
pub(crate) fn forget_child_process_handle(handle: usize) {
    CHILD_EXIT_CODES.lock().unwrap().remove(&handle);
}

pub unsafe extern "win64" fn GetExitCodeProcess(process: usize, exit_code: *mut u32) -> i32 {
    #[cfg(target_os = "linux")]
    if is_query_process_handle(process) {
        if exit_code.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        let processes = CHILD_EXIT_CODES.lock().unwrap();
        let Some(status) = processes.get(&process) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        unsafe { exit_code.write_unaligned(status.exit_code.load(std::sync::atomic::Ordering::Acquire)) };
        return 1;
    }
    if !exit_code.is_null() {
        let code = CHILD_EXIT_CODES
            .lock()
            .unwrap()
            .get(&process)
            .map(|status| status.exit_code.load(std::sync::atomic::Ordering::Acquire))
            .unwrap_or(0);
        exit_code.write(code);
    }
    1
}

#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
struct ProcessAttributes {
    handles: Option<Vec<usize>>,
    jobs: Option<Vec<usize>>,
    child_process_policy: Option<u32>,
    component_filter: Option<u32>,
    other: bool,
}

#[cfg(target_os = "linux")]
pub(crate) const CHILD_PROCESS_RESTRICTED_ENV: &str = "MEAD_CHILD_PROCESS_RESTRICTED";

#[cfg(target_os = "linux")]
impl ProcessAttributes {
    fn isolation_supported(&self) -> bool {
        !self.other && self.component_filter.unwrap_or(0) == 0
    }
}

#[cfg(target_os = "linux")]
static PROCESS_HANDLE_LISTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, ProcessAttributes>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "linux")]
unsafe fn process_startup_attributes(startup: *const u8) -> Result<Option<ProcessAttributes>, u32> {
    if startup.is_null() || unsafe { startup.cast::<u32>().read_unaligned() } < 112 {
        return Err(87);
    }
    let list = unsafe { startup.add(104).cast::<usize>().read_unaligned() };
    if list == 0 {
        return Ok(None);
    }
    PROCESS_HANDLE_LISTS.lock().unwrap().get(&list).cloned().map(Some).ok_or(87)
}

pub unsafe extern "win64" fn InitializeProcThreadAttributeList(
    _list: *mut u8,
    _count: u32,
    _flags: u32,
    size: *mut usize,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        if size.is_null() || _count == 0 || _flags != 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let required = 32 + 24 * _count as usize;
        let capacity = if _list.is_null() { 0 } else { unsafe { size.read_unaligned() } };
        unsafe { size.write_unaligned(required) };
        if capacity < required {
            rt::set_guest_last_error(122);
            return 0;
        }
        PROCESS_HANDLE_LISTS.lock().unwrap().insert(_list as usize, ProcessAttributes::default());
        return 1;
    }
    #[cfg(not(target_os = "linux"))]
    if !size.is_null() {
        size.write(64);
    }
    #[cfg(not(target_os = "linux"))]
    return 1;
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn UpdateProcThreadAttribute(
    _list: *mut u8,
    _flags: u32,
    _attribute: usize,
    _value: *const u8,
    _size: usize,
    _prev_value: *mut u8,
    _return_size: *mut usize,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        const HANDLE_LIST: usize = 0x0002_0002;
        const JOB_LIST: usize = 0x0002_000d;
        const CHILD_PROCESS_POLICY: usize = 0x0002_000e;
        const COMPONENT_FILTER: usize = 0x0002_001a;

        if _flags != 0 || !_prev_value.is_null() || !_return_size.is_null() || _value.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        let mut attributes = PROCESS_HANDLE_LISTS.lock().unwrap();
        let Some(list) = attributes.get_mut(&(_list as usize)) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        match _attribute {
            HANDLE_LIST | JOB_LIST => {
                let width = std::mem::size_of::<usize>();
                if _size == 0 || _size % width != 0 || _size / width > 65_536 {
                    rt::set_guest_last_error(87);
                    return 0;
                }
                let destination = if _attribute == HANDLE_LIST { &mut list.handles } else { &mut list.jobs };
                if destination.is_some() {
                    rt::set_guest_last_error(183);
                    return 0;
                }
                *destination = Some((0.._size / width).map(|index| {
                    unsafe { _value.cast::<usize>().add(index).read_unaligned() }
                }).collect());
            }
            CHILD_PROCESS_POLICY | COMPONENT_FILTER => {
                if _size != std::mem::size_of::<u32>() {
                    rt::set_guest_last_error(87);
                    return 0;
                }
                let value = unsafe { _value.cast::<u32>().read_unaligned() };
                if _attribute == COMPONENT_FILTER && value != 0 {
                    // Mead has no Windows component filter to install. Report
                    // that at attribute registration, before starting a child.
                    rt::set_guest_last_error(50);
                    return 0;
                }
                if _attribute == CHILD_PROCESS_POLICY && value > 1 {
                    rt::set_guest_last_error(50);
                    return 0;
                }
                let destination = if _attribute == CHILD_PROCESS_POLICY {
                    &mut list.child_process_policy
                } else {
                    &mut list.component_filter
                };
                if destination.is_some() {
                    rt::set_guest_last_error(183);
                    return 0;
                }
                *destination = Some(value);
            }
            _ => list.other = true,
        }
    }
    1
}

pub extern "win64" fn DeleteProcThreadAttributeList(_list: *mut u8) {
    #[cfg(target_os = "linux")]
    PROCESS_HANDLE_LISTS.lock().unwrap().remove(&(_list as usize));
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateProcessAsUserW(
    _token: usize,
    app_name: *const u16,
    cmd_line: *mut u16,
    proc_attrs: *const u8,
    thread_attrs: *const u8,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *const u8,
    current_dir: *const u16,
    startup_info: *const u8,
    proc_info: *mut u8,
) -> i32 {
    #[cfg(target_os = "linux")]
    let token = if _token == 0 {
        None
    } else {
        let Some(token) = process_token(_token) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        match linux_tokens::launch_token(&token) {
            Ok(token) => token,
            Err(error) => {
                rt::set_guest_last_error(error);
                return 0;
            }
        }
    };
    if app_name.is_null() && cmd_line.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { create_process(
        app_name, cmd_line, proc_attrs, thread_attrs, inherit_handles, creation_flags,
        environment, current_dir, startup_info, proc_info,
        #[cfg(target_os = "linux")]
        token,
    ) }
}

pub unsafe extern "win64" fn DuplicateHandle(
    _source_process: usize,
    source_handle: usize,
    _target_process: usize,
    target_handle: *mut usize,
    _desired_access: u32,
    _inherit_handle: i32,
    _options: u32,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        const CLOSE_SOURCE: u32 = 1;
        const SAME_ACCESS: u32 = 2;
        if crate::d3d12::is_shared_handle(source_handle) {
            if _source_process != GetCurrentProcess() || _target_process != GetCurrentProcess()
                || _inherit_handle != 0 || _options & !(CLOSE_SOURCE | SAME_ACCESS) != 0
            {
                rt::set_guest_last_error(50);
                return 0;
            }
            if target_handle.is_null() && _options & CLOSE_SOURCE != 0 {
                return crate::storage::CloseHandle(source_handle);
            }
            let result = if target_handle.is_null() {
                Err(87)
            } else {
                crate::d3d12::duplicate_shared_handle(source_handle, _desired_access, _options & SAME_ACCESS != 0)
            };
            if _options & CLOSE_SOURCE != 0 {
                crate::storage::CloseHandle(source_handle);
            }
            return memory_result(result.map(|handle| {
                unsafe { target_handle.write_unaligned(handle) };
                1
            }));
        }
        if source_handle == CURRENT_THREAD || source_handle == usize::MAX - 1 {
            if _source_process == GetCurrentProcess() && _target_process == GetCurrentProcess()
                && _options & !(CLOSE_SOURCE | SAME_ACCESS) == 0 && _inherit_handle == 0
            {
                if target_handle.is_null() {
                    rt::set_guest_last_error(87);
                    return 0;
                }
                let access = if _options & SAME_ACCESS != 0 { THREAD_ALL_ACCESS } else { _desired_access };
                return memory_result(duplicate_current_thread(access).map(|handle| {
                    unsafe { target_handle.write_unaligned(handle) };
                    1
                }));
            }
        }
        if source_handle == GetCurrentProcess()
            && _source_process == GetCurrentProcess()
            && _target_process == GetCurrentProcess()
            && _options == SAME_ACCESS
            && _inherit_handle == 0
            && !target_handle.is_null()
        {
            let handle = unsafe { OpenProcess(0x001f_ffff, 0, GetCurrentProcessId()) };
            if handle == 0 {
                return 0;
            }
            unsafe { target_handle.write_unaligned(handle) };
            return 1;
        }
        if _source_process != GetCurrentProcess()
            && _target_process == GetCurrentProcess()
            && _inherit_handle == 0
            && _options & SAME_ACCESS != 0
            && _options & !(CLOSE_SOURCE | SAME_ACCESS) == 0
            && ((0x6500_0000..0x6600_0000).contains(&source_handle)
                || (0x6100_0000..0x6200_0000).contains(&source_handle))
        {
            if target_handle.is_null() {
                rt::set_guest_last_error(87);
                return 0;
            }
            unsafe { target_handle.write_unaligned(0) };
            let result = with_child_transfer(_source_process, |gate| {
                gate.export_object(source_handle, _options & CLOSE_SOURCE != 0)
            });
            if mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD") {
                rt::log!(format_args!(
                    "DuplicateHandle from isolated child: source={source_handle:#x}, result={result:?}"
                ));
            }
            return memory_result(result.map(|handle| {
                unsafe { target_handle.write_unaligned(handle) };
                1
            }));
        }
        if _source_process == GetCurrentProcess() && _target_process != GetCurrentProcess()
            && _inherit_handle == 0 && _options & !(CLOSE_SOURCE | SAME_ACCESS) == 0
        {
            if target_handle.is_null() {
                rt::set_guest_last_error(87);
                return 0;
            }
            unsafe { target_handle.write_unaligned(0) };
            let same = _options & SAME_ACCESS != 0;
            let result = with_child_transfer(_target_process, |gate| {
                let (fd, access) = if (0x6500_0000..0x6600_0000).contains(&source_handle) {
                    crate::storage::export_section_with_access(source_handle, (!same).then_some(_desired_access))
                        .map_err(|error| crate::storage::file_error(&error))?
                } else if crate::storage::named_pipe::contains(source_handle) {
                    if !same { return Err(50); }
                    let fd = crate::storage::named_pipe::export_connected(source_handle)
                        .map_err(|error| crate::storage::file_error(&error))?;
                    (fd, linux_startup_gate::PIPE_TAG)
                } else if let Some((fd, mode)) = same.then(|| crate::storage::export_disk_file(source_handle).ok()).flatten() {
                    (fd, linux_startup_gate::disk_file_tag(mode))
                } else {
                    if child_thread_handle(source_handle).is_some()
                        || CHILD_EXIT_CODES.lock().unwrap().contains_key(&source_handle)
                    {
                        return Err(50);
                    }
                    match crate::sync::export_event(source_handle, _desired_access, same) {
                        Ok((fd, access)) => (fd, access | linux_startup_gate::EVENT_TAG),
                        Err(50) => {
                            let (fd, access) = crate::sync::export_mutex(source_handle, _desired_access, same)?;
                            (fd, access | linux_startup_gate::MUTEX_TAG)
                        }
                        Err(error) => return Err(error),
                    }
                };
                let handle = gate.duplicate_object(access, fd)?;
                if (access == linux_startup_gate::PIPE_TAG || linux_startup_gate::is_disk_file_tag(access))
                    && mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD")
                {
                    rt::log!(format_args!(
                        "DuplicateHandle into isolated child: source={source_handle:#x}, target={handle:#x}, kind={access:#x}"
                    ));
                }
                Ok(handle)
            });
            if _options & CLOSE_SOURCE != 0 {
                crate::storage::CloseHandle(source_handle);
            }
            if let Err(error) = result {
                rt::log!(format_args!(
                    "DuplicateHandle into isolated child: source={source_handle:#x}, access={_desired_access:#x}, error={error}"
                ));
            }
            return memory_result(result.map(|handle| {
                unsafe { target_handle.write_unaligned(handle) };
                1
            }));
        }
        if _source_process == GetCurrentProcess()
            && _target_process == GetCurrentProcess()
            && (0x6400_0000..0x6500_0000).contains(&source_handle)
            && _options & !(CLOSE_SOURCE | SAME_ACCESS) == 0
        {
            let same_access = _options & SAME_ACCESS != 0 || _desired_access == 0x0200_0000;
            let result = match process_token(source_handle) {
                None => Err(6),
                Some(_) if _inherit_handle != 0 => Err(50),
                Some(token) if !same_access && _desired_access & !token.access != 0 => Err(5),
                Some(mut token) if !target_handle.is_null() => {
                    if !same_access {
                        token.access = _desired_access;
                    }
                    let handle = store_process_token(token);
                    if handle == 0 { Err(8) } else { Ok(handle) }
                }
                Some(_) if _options & CLOSE_SOURCE != 0 => return crate::storage::CloseHandle(source_handle),
                Some(_) => Err(87),
            };
            if _options & CLOSE_SOURCE != 0 {
                close_process_token(source_handle);
            }
            return match result {
                Ok(handle) => {
                    unsafe { target_handle.write_unaligned(handle) };
                    1
                }
                Err(error) => {
                    rt::set_guest_last_error(error);
                    0
                }
            };
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        if _source_process == GetCurrentProcess()
            && _target_process == GetCurrentProcess()
            && _inherit_handle == 0
            && _options & !(CLOSE_SOURCE | SAME_ACCESS) == 0
            && ((_options & SAME_ACCESS == 0 && _desired_access == PROCESS_QUERY_LIMITED_INFORMATION)
                || (_options & SAME_ACCESS != 0 && is_query_process_handle(source_handle)))
            && (source_handle == GetCurrentProcess()
                || CHILD_EXIT_CODES.lock().unwrap().contains_key(&source_handle)
                || is_query_process_handle(source_handle))
        {
            if target_handle.is_null() {
                rt::set_guest_last_error(87);
                return 0;
            }
            let duplicate = duplicate_query_process(source_handle);
            if _options & CLOSE_SOURCE != 0 && source_handle != GetCurrentProcess() {
                crate::storage::CloseHandle(source_handle);
            }
            if let Some(handle) = duplicate {
                unsafe { target_handle.write_unaligned(handle) };
                return 1;
            }
            rt::set_guest_last_error(6);
            return 0;
        }
        if _source_process == GetCurrentProcess()
            && _target_process == GetCurrentProcess()
            && _options & !(CLOSE_SOURCE | SAME_ACCESS) == 0
            && !target_handle.is_null()
        {
            if let Some(result) = crate::storage::duplicate_file_mapping(
                source_handle, _desired_access, _options & SAME_ACCESS != 0, _inherit_handle != 0,
            ) {
                if _options & CLOSE_SOURCE != 0 {
                    crate::storage::CloseHandle(source_handle);
                }
                return match result {
                    Ok(handle) => {
                        unsafe { target_handle.write_unaligned(handle) };
                        1
                    }
                    Err(error) => {
                        rt::set_guest_last_error(error);
                        0
                    }
                };
            }
        }
        if _source_process != GetCurrentProcess() || _target_process != GetCurrentProcess()
            || _options & !(CLOSE_SOURCE | SAME_ACCESS) != 0
            || (_options & SAME_ACCESS == 0 && _desired_access != 0)
        {
            if mead_rt::trace_enabled("MEAD_TRACE_ISOLATED_CHILD") {
                rt::log!(format_args!(
                    "Unsupported DuplicateHandle: process={_source_process:#x}, source={source_handle:#x}, target_process={_target_process:#x}, options={_options:#x}, access={_desired_access:#x}"
                ));
            }
            rt::set_guest_last_error(50);
            return 0;
        }
        if target_handle.is_null() && _options & CLOSE_SOURCE == 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        if target_handle.is_null() {
            return crate::storage::CloseHandle(source_handle);
        }
        let child_thread = child_thread_handle(source_handle);
        let child_process = CHILD_EXIT_CODES.lock().unwrap().get(&source_handle).cloned();
        let duplicate = if child_thread.is_some() || child_process.is_some() {
            if _inherit_handle != 0 || _options & SAME_ACCESS == 0 {
                Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
            } else if let Some(handle) = crate::sync::duplicate_sync_handle(source_handle) {
                if let Some(thread) = child_thread {
                    CHILD_THREADS.lock().unwrap().insert(handle, thread);
                }
                if let Some(process) = child_process {
                    CHILD_EXIT_CODES.lock().unwrap().insert(handle, process);
                }
                Ok(handle)
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        } else if THREAD_EXIT_CODES.lock().unwrap().contains_key(&source_handle) {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        } else if _inherit_handle != 0 {
            let result = crate::storage::duplicate_file_handle(source_handle);
            if let Ok(handle) = result {
                crate::storage::inherited_files::mark(handle);
            }
            result
        } else if let Some(handle) = crate::sync::duplicate_sync_handle(source_handle) {
            Ok(handle)
        } else {
            crate::storage::duplicate_file_handle(source_handle)
        };
        if _options & CLOSE_SOURCE != 0 {
            crate::storage::CloseHandle(source_handle);
        }
        return match duplicate {
            Ok(handle) => {
                unsafe { target_handle.write(handle) };
                1
            }
            Err(error) => {
                rt::set_guest_last_error(match error.kind() {
                    std::io::ErrorKind::NotFound => 6,
                    std::io::ErrorKind::Unsupported => 50,
                    _ => crate::storage::file_error(&error),
                });
                0
            }
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !target_handle.is_null() {
            target_handle.write(source_handle);
        }
        1
    }
}

static PROCESS_ERROR_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub extern "win64" fn SetErrorMode(mode: u32) -> u32 {
    use std::sync::atomic::Ordering::Relaxed;
    PROCESS_ERROR_MODE.try_update(Relaxed, Relaxed, |previous| {
        // SEM_NOALIGNMENTFAULTEXCEPT remains set once enabled.
        Some((mode & 0x8007) | (previous & 4))
    }).unwrap()
}

pub extern "win64" fn GetErrorMode() -> u32 {
    PROCESS_ERROR_MODE.load(std::sync::atomic::Ordering::Relaxed)
}

fn thread_mode_to_win32(mode: u32) -> u32 {
    ((mode & 0x30) >> 4) | ((mode & 0x40) << 9)
}

pub extern "win64" fn GetThreadErrorMode() -> u32 {
    thread_mode_to_win32(crate::ntdll::RtlGetThreadErrorMode())
}

pub unsafe extern "win64" fn SetThreadErrorMode(mode: u32, old: *mut u32) -> i32 {
    if mode & !0x8003 != 0 {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let native = ((mode & 3) << 4) | ((mode & 0x8000) >> 9);
    let mut previous = 0;
    unsafe { crate::ntdll::RtlSetThreadErrorMode(native, &mut previous) };
    if !old.is_null() {
        unsafe { old.write_unaligned(thread_mode_to_win32(previous)) };
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetPackageFamilyName(process: usize, length: *mut u32, _name: *mut u16) -> i32 {
    if length.is_null() {
        return 87;
    }
    if GetProcessId(process) == 0 {
        return 6;
    }
    15700 // APPMODEL_ERROR_NO_PACKAGE
}

const DEFAULT_LCID: u32 = 0x0409;
const INVARIANT_LCID: u32 = 0x007f;

thread_local! {
    static THREAD_LOCALE: std::cell::Cell<u32> = const { std::cell::Cell::new(DEFAULT_LCID) };
}

fn supported_locale(locale: u32) -> bool {
    matches!(locale, DEFAULT_LCID | INVARIANT_LCID)
}

pub extern "win64" fn ConvertDefaultLocale(locale: u32) -> u32 {
    match locale {
        // Neutral, user/system default, and custom default aliases share
        // Mead's default locale.
        0x0000 | 0x0400 | 0x0800 | 0x0c00 | 0x1000 | 0x1400 => GetUserDefaultLCID(),
        _ => locale,
    }
}

pub extern "win64" fn GetThreadLocale() -> u32 {
    THREAD_LOCALE.with(std::cell::Cell::get)
}

pub extern "win64" fn SetThreadLocale(locale: u32) -> i32 {
    let locale = ConvertDefaultLocale(locale);
    if !supported_locale(locale) {
        rt::set_guest_last_error(87);
        return 0;
    }
    THREAD_LOCALE.with(|current| current.set(locale));
    1
}

pub extern "win64" fn GetUserDefaultLCID() -> u32 {
    DEFAULT_LCID
}

#[cfg(test)]
#[test]
fn thread_locale_tracks_overrides_without_changing_other_threads() {
    std::thread::spawn(|| {
        assert_eq!(GetThreadLocale(), GetUserDefaultLCID());
        assert_ne!(SetThreadLocale(INVARIANT_LCID), 0);
        assert_eq!(GetThreadLocale(), INVARIANT_LCID);
        assert_eq!(SetThreadLocale(u32::MAX), 0);
        assert_eq!(rt::guest_last_error(), 87);
        assert_eq!(GetThreadLocale(), INVARIANT_LCID);
        assert_eq!(std::thread::spawn(|| GetThreadLocale()).join().unwrap(), DEFAULT_LCID);
        assert_ne!(SetThreadLocale(0x0800), 0);
        assert_eq!(GetThreadLocale(), DEFAULT_LCID);
    }).join().unwrap();
}

pub extern "win64" fn GetUserDefaultLangID() -> u16 {
    GetUserDefaultLCID() as u16
}

pub extern "win64" fn GetVersion() -> u32 {
    // Major=10 (low byte), Minor=0, Build=26100 (high word)
    (26100u32 << 16) | 10u32
}

pub unsafe extern "win64" fn GetSystemTime(output: *mut u16) {
    if !output.is_null() {
        let ticks = guest_filetime_now();
        unsafe { FileTimeToSystemTime((&ticks as *const u64).cast(), output) };
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn set_guest_wall_clock(ticks: u64) -> i32 {
    let Ok(offset) = i64::try_from(i128::from(ticks) - i128::from(host_filetime_now())) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    // Host time and monotonic timers keep their original clocks.
    GUEST_WALL_CLOCK_OFFSET.store(offset, std::sync::atomic::Ordering::Relaxed);
    1
}

#[cfg(any(windows, target_os = "linux"))]
pub unsafe extern "win64" fn SetSystemTime(time: *const u16) -> i32 {
    let mut utc = 0u64;
    if unsafe { SystemTimeToFileTime(time, (&mut utc as *mut u64).cast()) } == 0 {
        return 0;
    }
    set_guest_wall_clock(utc)
}

pub unsafe extern "win64" fn SetLocalTime(time: *const u16) -> i32 {
    let mut local = 0u64;
    if unsafe { SystemTimeToFileTime(time, (&mut local as *mut u64).cast()) } == 0 {
        return 0;
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        let mut utc = 0;
        if unsafe { LocalFileTimeToFileTime(&local, &mut utc) } == 0 {
            return 0;
        }
        set_guest_wall_clock(utc)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn set_local_time_changes_guest_clock_without_changing_host_time() {
    const CHILD: &str = "MEAD_TEST_SET_LOCAL_TIME_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "kernel32::set_local_time_changes_guest_clock_without_changing_host_time"])
            .env(CHILD, "1")
            .env("TZ", "UTC")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let host_before = host_filetime_now();
    let started = std::time::Instant::now();
    let requested = [2001, 2, 0, 3, 4, 5, 0, 0];
    assert_eq!(unsafe { SetLocalTime(requested.as_ptr()) }, 1);
    let mut current = [0; 8];
    unsafe { GetLocalTime(current.as_mut_ptr()) };
    assert_eq!(&current[..2], &requested[..2]);
    assert_eq!(&current[3..6], &requested[3..6]);
    let mut utc = [0; 8];
    unsafe { GetSystemTime(utc.as_mut_ptr()) };
    assert_eq!(&utc[..6], &current[..6]);
    let requested_utc = [2012, 7, 0, 4, 12, 34, 0, 250];
    assert_eq!(unsafe { SetSystemTime(requested_utc.as_ptr()) }, 1);
    unsafe { GetSystemTime(utc.as_mut_ptr()) };
    assert_eq!(&utc[..2], &requested_utc[..2]);
    assert_eq!(&utc[3..6], &requested_utc[3..6]);
    assert_eq!(unsafe { SetSystemTime(std::ptr::null()) }, 0);
    assert_eq!(rt::guest_last_error(), 87);
    assert_eq!(unsafe { SetLocalTime(std::ptr::null()) }, 0);
    assert_eq!(rt::guest_last_error(), 87);
    assert!(host_filetime_now().abs_diff(host_before) <= 10_000_000 + (started.elapsed().as_nanos() / 100) as u64);
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn SystemTimeToFileTime(st: *const u16, ft: *mut u32) -> i32 {
    if st.is_null() || ft.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    return host_bool_result(unsafe { host_system_time_to_file_time(st, ft) });
    #[cfg(not(windows))]
    {
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod file_time;
#[cfg(target_os = "linux")]
pub use file_time::{EnumDynamicTimeZoneInformation, GetDynamicTimeZoneInformationEffectiveYears, GetDynamicTimeZoneInformation, GetTimeZoneInformationForYear, GetTimeZoneInformation, DosDateTimeToFileTime, FileTimeToDosDateTime, LocalFileTimeToFileTime, SystemTimeToTzSpecificLocalTime, TzSpecificLocalTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx, TzSpecificLocalTimeToSystemTimeEx};

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn FileTimeToSystemTime(ft: *const u32, st: *mut u16) -> i32 {
    if st.is_null() || ft.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    return host_bool_result(unsafe { host_file_time_to_system_time(ft, st) });
    #[cfg(not(windows))]
    {
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(windows)]
fn host_bool_result(result: i32) -> i32 {
    if result == 0 {
        rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(87) as u32);
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn FileTimeToLocalFileTime(input: *const u64, output: *mut u64) -> i32 {
    if input.is_null() || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    return host_bool_result(unsafe { host_file_time_to_local_file_time(input, output) });
    #[cfg(not(windows))]
    {
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(windows)]
pub unsafe extern "win64" fn LocalFileTimeToFileTime(input: *const u64, output: *mut u64) -> i32 {
    if input.is_null() || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_local_file_time_to_file_time(input, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn EnumDynamicTimeZoneInformation(index: u32, output: *mut u8) -> u32 {
    if output.is_null() {
        return 87;
    }
    unsafe { host_enum_dynamic_time_zone(index, output) }
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetDynamicTimeZoneInformationEffectiveYears(
    zone: *const u8, first: *mut u32, last: *mut u32,
) -> u32 {
    if zone.is_null() || first.is_null() || last.is_null() {
        return 87;
    }
    unsafe { host_get_dynamic_time_zone_effective_years(zone, first, last) }
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetDynamicTimeZoneInformation(output: *mut u8) -> u32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return u32::MAX;
    }
    let result = unsafe { host_get_dynamic_time_zone_information(output) };
    if result == u32::MAX {
        rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
    }
    result
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetTimeZoneInformationForYear(
    year: u16, zone: *const u8, output: *mut u8,
) -> i32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_time_zone_information_for_year(year, zone, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetTimeZoneInformation(output: *mut u8) -> u32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return u32::MAX;
    }
    let result = unsafe { host_get_time_zone_information(output) };
    if result == u32::MAX {
        rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
    }
    result
}

#[cfg(windows)]
pub unsafe extern "win64" fn SystemTimeToTzSpecificLocalTime(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    if input.is_null() || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_system_time_to_local_time(zone, input, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn SystemTimeToTzSpecificLocalTimeEx(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    host_bool_result(unsafe { host_system_time_to_local_time_ex(zone, input, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn TzSpecificLocalTimeToSystemTimeEx(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    host_bool_result(unsafe { host_local_time_to_system_time_ex(zone, input, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn TzSpecificLocalTimeToSystemTime(
    zone: *const u8, input: *const u16, output: *mut u16,
) -> i32 {
    if input.is_null() || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_local_time_to_system_time(zone, input, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn DosDateTimeToFileTime(date: u16, time: u16, output: *mut u64) -> i32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_dos_date_time_to_file_time(date, time, output) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn FileTimeToDosDateTime(
    input: *const u64, date: *mut u16, time: *mut u16,
) -> i32 {
    if input.is_null() || date.is_null() || time.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_file_time_to_dos_date_time(input, date, time) })
}

#[cfg(target_os = "linux")]
pub use file_time::{FileTimeToLocalFileTime, FileTimeToSystemTime, SystemTimeToFileTime};

pub unsafe extern "win64" fn CompareFileTime(ft1: *const u64, ft2: *const u64) -> i32 {
    if ft1.is_null() || ft2.is_null() {
        return 0;
    }
    match ft1.read_unaligned().cmp(&ft2.read_unaligned()) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "GetNumaHighestNodeNumber"]
    fn host_get_numa_highest_node(highest_node: *mut u32) -> i32;
    #[link_name = "GetNumaNodeProcessorMaskEx"]
    fn host_get_numa_node_mask(node: u16, processor_mask: *mut u8) -> i32;
    #[link_name = "GetNumaNodeProcessorMask"]
    fn host_get_numa_node_processor_mask(node: u8, mask: *mut u64) -> i32;
    #[link_name = "GetNumaProcessorNode"]
    fn host_get_numa_processor_node(processor: u8, node: *mut u8) -> i32;
    #[link_name = "GetNumaProcessorNodeEx"]
    fn host_get_numa_processor_node_ex(processor: *const u8, node: *mut u16) -> i32;
    #[link_name = "GetNumaAvailableMemoryNode"]
    fn host_get_numa_available_memory(node: u8, available: *mut u64) -> i32;
    #[link_name = "GetNumaAvailableMemoryNodeEx"]
    fn host_get_numa_available_memory_ex(node: u16, available: *mut u64) -> i32;
    #[link_name = "GetActiveProcessorCount"]
    fn host_get_active_processor_count(group: u16) -> u32;
    #[link_name = "GetMaximumProcessorCount"]
    fn host_get_maximum_processor_count(group: u16) -> u32;
    #[link_name = "GetActiveProcessorGroupCount"]
    fn host_get_active_processor_group_count() -> u16;
    #[link_name = "GetMaximumProcessorGroupCount"]
    fn host_get_maximum_processor_group_count() -> u16;
    #[link_name = "GetCurrentProcessorNumber"]
    fn host_get_current_processor_number() -> u32;
    #[link_name = "GetCurrentProcessorNumberEx"]
    fn host_get_current_processor_number_ex(output: *mut u8);
    #[link_name = "GetLogicalProcessorInformation"]
    fn host_get_logical_processor_information(output: *mut u8, length: *mut u32) -> i32;
    #[link_name = "GetLogicalProcessorInformationEx"]
    fn host_get_logical_processor_information_ex(
        relationship: u32, output: *mut u8, length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetLogicalProcessorInformation(
    output: *mut u8, length: *mut u32,
) -> i32 {
    if length.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_logical_processor_information(output, length) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetLogicalProcessorInformationEx(
    relationship: u32, output: *mut u8, length: *mut u32,
) -> i32 {
    if length.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe {
        host_get_logical_processor_information_ex(relationship, output, length)
    })
}

#[cfg(windows)]
pub extern "win64" fn GetActiveProcessorCount(group: u16) -> u32 {
    let count = unsafe { host_get_active_processor_count(group) };
    if count == 0 { host_bool_result(0); }
    count
}

#[cfg(windows)]
pub extern "win64" fn GetMaximumProcessorCount(group: u16) -> u32 {
    let count = unsafe { host_get_maximum_processor_count(group) };
    if count == 0 { host_bool_result(0); }
    count
}

#[cfg(windows)]
pub extern "win64" fn GetActiveProcessorGroupCount() -> u16 {
    unsafe { host_get_active_processor_group_count() }
}

#[cfg(windows)]
pub extern "win64" fn GetMaximumProcessorGroupCount() -> u16 {
    unsafe { host_get_maximum_processor_group_count() }
}

#[cfg(windows)]
pub extern "win64" fn GetCurrentProcessorNumber() -> u32 {
    unsafe { host_get_current_processor_number() }
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetCurrentProcessorNumberEx(output: *mut u8) {
    if !output.is_null() {
        unsafe { host_get_current_processor_number_ex(output) };
    }
}

pub unsafe extern "win64" fn GetNumaHighestNodeNumber(highest_node: *mut u32) -> i32 {
    if highest_node.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_get_numa_highest_node(highest_node) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        // The guest topology exposed by Mead has one NUMA node.
        unsafe { highest_node.write_unaligned(0) };
        1
    }
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn GetNumaNodeProcessorMaskEx(
    node: u16, processor_mask: *mut u8,
) -> i32 {
    if processor_mask.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_get_numa_node_mask(node, processor_mask) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
    #[cfg(not(windows))]
    {
        let _ = node;
        rt::set_guest_last_error(120);
        0
    }
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetNumaNodeProcessorMask(node: u8, mask: *mut u64) -> i32 {
    if mask.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_numa_node_processor_mask(node, mask) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetNumaProcessorNode(processor: u8, node: *mut u8) -> i32 {
    if node.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_numa_processor_node(processor, node) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetNumaProcessorNodeEx(processor: *const u8, node: *mut u16) -> i32 {
    if processor.is_null() || node.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_numa_processor_node_ex(processor, node) })
}

#[cfg(target_os = "linux")]
mod affinity;
#[cfg(target_os = "linux")]
pub(crate) use affinity::{inherit_process_affinity, native_processor_records};
#[cfg(target_os = "linux")]
pub use affinity::{
    GetActiveProcessorCount, GetActiveProcessorCount32, GetActiveProcessorGroupCount,
    GetCurrentProcessorNumber, GetCurrentProcessorNumber32, GetCurrentProcessorNumberEx,
    GetCurrentProcessorNumberEx32, GetNumaNodeProcessorMask, GetNumaNodeProcessorMask32,
    GetNumaNodeProcessorMaskEx, GetNumaNodeProcessorMaskEx32, GetNumaProcessorNode,
    GetNumaProcessorNode32, GetNumaProcessorNodeEx, GetNumaProcessorNodeEx32,
    GetProcessAffinityMask, GetProcessAffinityMask32,
    GetProcessGroupAffinity, GetLogicalProcessorInformation, GetLogicalProcessorInformation32,
    GetLogicalProcessorInformationEx, GetLogicalProcessorInformationEx32,
    SetProcessAffinityMask, SetProcessAffinityMask32,
    GetThreadGroupAffinity, GetThreadGroupAffinity32,
    SetThreadAffinityMask, SetThreadAffinityMask32,
    SetThreadGroupAffinity, SetThreadGroupAffinity32,
};

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "GetThreadGroupAffinity"]
    fn host_get_thread_group_affinity(thread: usize, affinity: *mut u8) -> i32;
    #[link_name = "GetProcessAffinityMask"]
    fn host_get_process_affinity_mask(process: usize, mask: *mut usize, system: *mut usize) -> i32;
    #[link_name = "GetProcessGroupAffinity"]
    fn host_get_process_group_affinity(process: usize, count: *mut u16, groups: *mut u16) -> i32;
    #[link_name = "SetThreadAffinityMask"]
    fn host_set_thread_affinity_mask(thread: usize, mask: usize) -> usize;
    #[link_name = "SetThreadGroupAffinity"]
    fn host_set_thread_group_affinity(thread: usize, group: *const u8, previous: *mut u8) -> i32;
    #[link_name = "SetProcessAffinityMask"]
    fn host_set_process_affinity_mask(process: usize, mask: usize) -> i32;
}

#[cfg(windows)]
fn native_affinity_thread(thread: usize) -> usize {
    if thread == CURRENT_THREAD { (-2isize) as usize } else { thread }
}

#[cfg(windows)]
pub extern "win64" fn SetThreadAffinityMask(thread: usize, mask: usize) -> usize {
    let previous = unsafe { host_set_thread_affinity_mask(native_affinity_thread(thread), mask) };
    if previous == 0 {
        host_bool_result(0);
    }
    previous
}

#[cfg(windows)]
pub unsafe extern "win64" fn SetThreadGroupAffinity(
    thread: usize, group: *const u8, previous: *mut u8,
) -> i32 {
    if group.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe {
        host_set_thread_group_affinity(native_affinity_thread(thread), group, previous)
    })
}

#[cfg(windows)]
pub extern "win64" fn SetProcessAffinityMask(process: usize, mask: usize) -> i32 {
    host_bool_result(unsafe { host_set_process_affinity_mask(process, mask) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetProcessAffinityMask(
    process: usize, mask: *mut usize, system: *mut usize,
) -> i32 {
    if mask.is_null() || system.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_process_affinity_mask(process, mask, system) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetProcessGroupAffinity(
    process: usize, count: *mut u16, groups: *mut u16,
) -> i32 {
    if count.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_process_group_affinity(process, count, groups) })
}

#[cfg(not(target_os = "linux"))]
pub unsafe extern "win64" fn GetThreadGroupAffinity(
    thread: usize, group_affinity: *mut u8,
) -> i32 {
    if group_affinity.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        host_bool_result(unsafe {
            host_get_thread_group_affinity(native_affinity_thread(thread), group_affinity)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = thread;
        rt::set_guest_last_error(120);
        0
    }
}

pub unsafe extern "win64" fn lstrcmpW(a: *const u16, b: *const u16) -> i32 {
    CompareStringOrdinal(a, -1, b, -1, 0) - 2
}

pub unsafe extern "win64" fn ApiSetQueryApiSetPresence(
    _namespace: *const u8,
    present: *mut u8,
) -> i32 {
    if !present.is_null() {
        present.write(0);
    }
    0 // STATUS_SUCCESS
}

pub extern "win64" fn SetConsoleMode(handle: usize, mode: u32) -> i32 {
    let Some((input, slot)) = console_mode_slot(handle) else {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    };
    if !valid_console_mode(input, mode) {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }

    use std::sync::atomic::Ordering::Relaxed;
    // The extended input bits change only when ENABLE_EXTENDED_FLAGS is set.
    const EXTENDED_INPUT: u32 = 0x20 | 0x40 | 0x80;
    const ENABLE_EXTENDED_FLAGS: u32 = 0x80;
    if input && mode & ENABLE_EXTENDED_FLAGS == 0 {
        let _ = slot.try_update(Relaxed, Relaxed, |old| {
            Some((mode & !EXTENDED_INPUT) | (old & EXTENDED_INPUT))
        });
    } else {
        slot.store(mode, Relaxed);
    }
    1
}

fn valid_console_mode(input: bool, mode: u32) -> bool {
    const ENABLE_LINE_INPUT: u32 = 2;
    const ENABLE_ECHO_INPUT: u32 = 4;
    if input {
        mode & !0x03ff == 0
            && (mode & ENABLE_ECHO_INPUT == 0 || mode & ENABLE_LINE_INPUT != 0)
    } else {
        mode & !0x001f == 0
    }
}

#[test]
fn console_mode_checks_flags_and_rejects_invalid_handles() {
    assert!(valid_console_mode(true, 7));
    assert!(!valid_console_mode(true, 4));
    assert!(valid_console_mode(true, 0x200));
    assert!(!valid_console_mode(false, 0x200));
    assert!(valid_console_mode(false, 0x1f));

    assert_eq!(SetConsoleMode(0, 3), 0);
    assert_eq!(rt::guest_last_error(), 6);
    let mut mode = u32::MAX;
    assert_eq!(unsafe { GetConsoleMode(0, &mut mode) }, 0);
    assert_eq!(rt::guest_last_error(), 6);
    assert_eq!(mode, u32::MAX);

    let input = mead_console::HSTD_INPUT;
    if console_mode_slot(input).is_some() {
        let mut original = 0;
        assert_eq!(unsafe { GetConsoleMode(input, &mut original) }, 1);
        assert_eq!(SetConsoleMode(input, 0xc7), 1);
        assert_eq!(SetConsoleMode(input, 1), 1);
        assert_eq!(unsafe { GetConsoleMode(input, &mut mode) }, 1);
        assert_eq!(mode, 0xc1);
        assert_eq!(SetConsoleMode(input, 4), 0);
        assert_eq!(rt::guest_last_error(), 87);
        assert_eq!(unsafe { GetConsoleMode(input, &mut mode) }, 1);
        assert_eq!(mode, 0xc1);
        console_mode_slot(input).unwrap().1.store(original, std::sync::atomic::Ordering::Relaxed);
    }
}

fn read_console_text(input: &mut impl std::io::BufRead, line_mode: bool) -> std::io::Result<Vec<u16>> {
    let mut bytes = Vec::new();
    if line_mode {
        input.read_until(b'\n', &mut bytes)?;
        if bytes.ends_with(b"\n") && !bytes.ends_with(b"\r\n") {
            bytes.pop();
            bytes.extend_from_slice(b"\r\n");
        }
    } else if let Some(&first) = input.fill_buf()?.first() {
        bytes.push(first);
        input.consume(1);
        let width = match first {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        for _ in 1..width {
            let Some(&next @ 0x80..=0xbf) = input.fill_buf()?.first() else { break };
            bytes.push(next);
            input.consume(1);
        }
    }
    Ok(String::from_utf8_lossy(&bytes).encode_utf16().collect())
}

fn console_text_input_handle(handle: usize) -> bool {
    #[cfg(target_os = "linux")]
    return crate::storage::stdio_index(handle) == Some(0);
    #[cfg(not(target_os = "linux"))]
    return mead_console::is_std_input(handle);
}

pub unsafe extern "win64" fn ReadConsoleA(
    handle: usize,
    buffer: *mut u8,
    chars_to_read: u32,
    chars_read: *mut u32,
    input_control: *const u8,
) -> i32 {
    if !chars_read.is_null() {
        unsafe { chars_read.write_unaligned(0) };
    }
    if !console_text_input_handle(handle) {
        rt::set_guest_last_error(6);
        return 0;
    }
    if !input_control.is_null() || (buffer.is_null() && chars_to_read != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    if chars_to_read == 0 {
        return 1;
    }
    let target = unsafe { std::slice::from_raw_parts_mut(buffer, chars_to_read as usize) };
    match read_console_bytes(target, true) {
        Ok(count) => {
            if !chars_read.is_null() {
                unsafe { chars_read.write_unaligned(count as u32) };
            }
            1
        }
        Err(error) => {
            rt::set_guest_last_error(crate::storage::file_error(&error));
            0
        }
    }
}

pub unsafe extern "win64" fn ReadConsoleW(
    handle: usize,
    buffer: *mut u16,
    chars_to_read: u32,
    chars_read: *mut u32,
    _input_control: *const u8,
) -> i32 {
    if !chars_read.is_null() {
        unsafe { chars_read.write_unaligned(0) };
    }
    if !console_text_input_handle(handle) {
        rt::set_guest_last_error(6);
        return 0;
    }
    if chars_to_read == 0 {
        return 1;
    }
    if buffer.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let result = with_console_input(|stdin, line_mode| {
        let mut pending = CONSOLE_WIDE_INPUT.lock().unwrap();
        if pending.is_empty() {
            #[cfg(target_os = "linux")]
            let queued = crate::storage::is_terminal(0) && console_input::take_text(&mut pending, line_mode);
            #[cfg(not(target_os = "linux"))]
            let queued = false;
            if !queued {
                pending.extend(read_console_text(stdin, line_mode)?);
            }
        }
        let count = pending.len().min(chars_to_read as usize);
        for (index, unit) in pending.drain(..count).enumerate() {
            unsafe { buffer.add(index).write_unaligned(unit) };
        }
        Ok(count as u32)
    });
    match result {
        Ok(count) => {
            if !chars_read.is_null() {
                unsafe { chars_read.write_unaligned(count) };
            }
            1
        }
        Err(_) => {
            rt::set_guest_last_error(31);
            0
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn console_terminal_mode_restores_host_flags() {
    use std::os::fd::FromRawFd;

    let (mut master, mut slave) = (-1, -1);
    assert_eq!(unsafe {
        libc::openpty(
            &mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(),
        )
    }, 0);
    let _master = unsafe { std::os::fd::OwnedFd::from_raw_fd(master) };
    let _slave = unsafe { std::os::fd::OwnedFd::from_raw_fd(slave) };
    let flags = || {
        let mut state = std::mem::MaybeUninit::<libc::termios>::uninit();
        assert_eq!(unsafe { libc::tcgetattr(slave, state.as_mut_ptr()) }, 0);
        unsafe { state.assume_init() }.c_lflag
    };
    let original = flags();
    let mask = libc::ISIG | libc::ICANON | libc::ECHO;
    {
        let _mode = ConsoleTerminalMode::apply(slave, 0).unwrap();
        assert_eq!(flags() & mask, 0);
    }
    assert_eq!(flags(), original);
}

#[test]
fn console_text_keeps_line_endings_and_decodes_raw_keys() {
    let mut lines = &b"x\ny\r\nz"[..];
    for expected in ["x\r\n", "y\r\n", "z", ""] {
        assert_eq!(read_console_text(&mut lines, true).unwrap(), expected.encode_utf16().collect::<Vec<_>>());
    }
    let mut raw = "😀x".as_bytes();
    assert_eq!(read_console_text(&mut raw, false).unwrap(), [0xd83d, 0xde00]);
    assert_eq!(read_console_text(&mut raw, false).unwrap(), [b'x' as u16]);
}

#[cfg(target_os = "linux")]
static CONSOLE_CURSOR: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "linux")]
fn console_output_fd(handle: usize) -> Option<u32> {
    crate::storage::stdio_index(handle).filter(|&fd| fd != 0 && crate::storage::is_terminal(fd))
}

#[cfg(target_os = "linux")]
fn console_dimensions(fd: u32) -> (u16, u16) {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    if unsafe { libc::ioctl(fd as i32, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
        let size = unsafe { size.assume_init() };
        if size.ws_col != 0 && size.ws_row != 0 {
            return (size.ws_col.min(i16::MAX as u16), size.ws_row.min(i16::MAX as u16));
        }
    }
    (80, 25)
}

#[cfg(windows)]
fn native_console_output(handle: usize) -> Option<*mut core::ffi::c_void> {
    let which = match handle {
        mead_console::HSTD_OUTPUT => host::STD_OUTPUT,
        mead_console::HSTD_ERROR => host::STD_ERROR,
        _ => return None,
    };
    Some(unsafe { host::GetStdHandle(which) })
}

pub unsafe extern "win64" fn GetConsoleScreenBufferInfo(handle: usize, info: *mut u16) -> i32 {
    if info.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(fd) = console_output_fd(handle) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        let (width, height) = console_dimensions(fd);
        let cursor = CONSOLE_CURSOR.load(std::sync::atomic::Ordering::Relaxed);
        let x = (cursor as u16).min(width - 1);
        let y = ((cursor >> 16) as u16).min(height - 1);
        let data = [width, height, x, y, mead_console::text_attributes(),
            0, 0, width - 1, height - 1, width, height];
        unsafe { info.cast::<[u16; 11]>().write_unaligned(data) };
        1
    }
    #[cfg(windows)]
    {
        let Some(handle) = native_console_output(handle) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetConsoleScreenBufferInfo"]
            fn native_info(handle: *mut core::ffi::c_void, info: *mut u16) -> i32;
        }
        let result = unsafe { native_info(handle, info) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetConsoleCursorInfo(handle: usize, info: *mut [u32; 2]) -> i32 {
    if info.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if !crate::storage::stdio_index(handle).is_some_and(|fd| fd != 0 && crate::storage::is_terminal(fd)) {
        rt::set_guest_last_error(6);
        return 0;
    }
    unsafe { info.write_unaligned([25, 1]) };
    1
}

pub extern "win64" fn SetConsoleTextAttribute(handle: usize, attributes: u16) -> i32 {
    #[cfg(target_os = "linux")]
    let valid = crate::storage::stdio_index(handle)
        .is_some_and(|fd| fd != 0 && crate::storage::is_terminal(fd));
    #[cfg(not(target_os = "linux"))]
    let valid = matches!(handle, mead_console::HSTD_OUTPUT | mead_console::HSTD_ERROR);
    if !valid {
        rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    mead_console::set_text_attributes(attributes);
    1
}

#[cfg(target_os = "linux")]
fn console_cursor_coordinates(coord: u32, width: u16, height: u16) -> Option<(u16, u16)> {
    let x = coord as u16;
    let y = (coord >> 16) as u16;
    (x < width && y < height).then_some((x, y))
}

pub extern "win64" fn SetConsoleCursorPosition(handle: usize, coord: u32) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let Some(fd) = console_output_fd(handle) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        let (width, height) = console_dimensions(fd);
        let Some((x, y)) = console_cursor_coordinates(coord, width, height) else {
            rt::set_guest_last_error(87);
            return 0;
        };
        let sequence = format!("\x1b[{};{}H", y + 1, x + 1);
        if mead_console::write_console_bytes(fd == 2, sequence.as_bytes()).is_err() {
            rt::set_guest_last_error(31);
            return 0;
        }
        CONSOLE_CURSOR.store(coord, std::sync::atomic::Ordering::Relaxed);
        1
    }
    #[cfg(windows)]
    {
        let Some(handle) = native_console_output(handle) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "SetConsoleCursorPosition"]
            fn native_set_cursor(handle: *mut core::ffi::c_void, coord: u32) -> i32;
        }
        let result = unsafe { native_set_cursor(handle, coord) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn console_cursor_rejects_invalid_handle_and_outside_coordinates() {
    assert_eq!(SetConsoleCursorPosition(mead_console::HSTD_INPUT, 0), 0);
    assert_eq!(rt::guest_last_error(), 6);
    assert_eq!(console_cursor_coordinates(79 | (24 << 16), 80, 25), Some((79, 24)));
    assert_eq!(console_cursor_coordinates(80, 80, 25), None);
    assert_eq!(console_cursor_coordinates(25 << 16, 80, 25), None);
    assert_eq!(console_cursor_coordinates(0xffff, 80, 25), None);
}

#[cfg(target_os = "linux")]
fn terminal_scroll(
    width: u16,
    height: u16,
    source: [i16; 4],
    clip: Option<[i16; 4]>,
    destination: u32,
    fill: u16,
) -> Result<String, u32> {
    use std::fmt::Write;

    let [left, top, right, bottom] = source.map(i32::from);
    if left > right || top > bottom || clip.is_some_and(|[l, t, r, b]| l > r || t > b) {
        return Err(87);
    }
    let x = i32::from(destination as i16);
    let y = i32::from((destination >> 16) as i16);
    if x == left && y == top {
        return Ok(String::new());
    }

    // A terminal exposes row scrolling, but has no operation for copying
    // arbitrary cells. Only use scrolling margins when every row they affect
    // belongs to the clipped source/destination.
    let width = i32::from(width);
    let height = i32::from(height);
    let shift = y - top;
    let rows = bottom - top + 1;
    let first = top.min(y).max(0);
    let last = bottom.max(bottom + shift).min(height - 1);
    if left != 0 || right != width - 1 || x != 0 || top < 0 || bottom >= height
        || shift.abs() > rows
        || clip.is_some_and(|[l, t, r, b]| {
            l > 0 || i32::from(t) > first || i32::from(r) < width - 1 || i32::from(b) < last
        })
        || !(fill == 0 || (32..=126).contains(&fill))
    {
        return Err(50);
    }

    let direction = if shift < 0 { 'S' } else { 'T' };
    let count = shift.abs();
    let mut sequence = String::from("\x1b7");
    if count < last - first + 1 {
        write!(sequence, "\x1b[{};{}r\x1b[{count}{direction}", first + 1, last + 1).unwrap();
        sequence.push_str("\x1b[r");
    }
    let blank_start = if shift < 0 { last + 1 - count } else { first };
    let fill = char::from_u32(u32::from(fill.max(32))).unwrap();
    let line: String = std::iter::repeat_n(fill, width as usize).collect();
    for row in blank_start..blank_start + count {
        write!(sequence, "\x1b[{};1H{line}", row + 1).unwrap();
    }
    sequence.push_str("\x1b8");
    Ok(sequence)
}

pub unsafe extern "win64" fn ScrollConsoleScreenBufferW(
    handle: usize,
    scroll_rect: *const [i16; 4],
    clip_rect: *const [i16; 4],
    dest_origin: u32,
    fill: *const [u16; 2],
) -> i32 {
    if scroll_rect.is_null() || fill.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(fd) = console_output_fd(handle) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        let (width, height) = console_dimensions(fd);
        let source = unsafe { scroll_rect.read_unaligned() };
        let clip = (!clip_rect.is_null()).then(|| unsafe { clip_rect.read_unaligned() });
        let [character, attributes] = unsafe { fill.read_unaligned() };
        let sequence = match terminal_scroll(width, height, source, clip, dest_origin, character) {
            Ok(sequence) => sequence,
            Err(error) => {
                rt::set_guest_last_error(error);
                return 0;
            }
        };
        if mead_console::write_console_operations(fd == 2, sequence.as_bytes(), attributes).is_err() {
            rt::set_guest_last_error(31);
            return 0;
        }
        1
    }
    #[cfg(windows)]
    {
        let Some(handle) = native_console_output(handle) else {
            rt::set_guest_last_error(6);
            return 0;
        };
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "ScrollConsoleScreenBufferW"]
            fn native_scroll(
                handle: *mut core::ffi::c_void,
                source: *const [i16; 4],
                clip: *const [i16; 4],
                origin: u32,
                fill: *const [u16; 2],
            ) -> i32;
        }
        let result = unsafe { native_scroll(handle, scroll_rect, clip_rect, dest_origin, fill) };
        if result == 0 {
            rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        }
        result
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn console_scroll_preserves_rows_outside_terminal_operation() {
    assert_eq!(
        terminal_scroll(4, 6, [0, 2, 3, 4], None, 1 << 16, u16::from(b'.')).unwrap(),
        "\x1b7\x1b[2;5r\x1b[1S\x1b[r\x1b[5;1H....\x1b8",
    );
    assert_eq!(
        terminal_scroll(4, 6, [0, 0, 3, 5], None, 0xffff_0000, 0).unwrap(),
        "\x1b7\x1b[1;6r\x1b[1S\x1b[r\x1b[6;1H    \x1b8",
    );
    assert_eq!(
        terminal_scroll(4, 6, [0, 1, 3, 2], None, 2 << 16, u16::from(b'.')).unwrap(),
        "\x1b7\x1b[2;4r\x1b[1T\x1b[r\x1b[2;1H....\x1b8",
    );
    assert_eq!(
        terminal_scroll(4, 6, [0, 2, 3, 4], Some([0, 2, 3, 4]), 1 << 16, 0),
        Err(50),
    );
}

pub unsafe extern "win64" fn FillConsoleOutputCharacterW(
    _handle: usize,
    _character: u16,
    length: u32,
    _write_coord: u32,
    written: *mut u32,
) -> i32 {
    if !written.is_null() {
        written.write(length);
    }
    1
}

pub unsafe extern "win64" fn FillConsoleOutputAttribute(
    _handle: usize,
    _attribute: u16,
    length: u32,
    _write_coord: u32,
    written: *mut u32,
) -> i32 {
    if !written.is_null() {
        written.write(length);
    }
    1
}

pub extern "win64" fn FlushConsoleInputBuffer(handle: usize) -> i32 {
    #[cfg(target_os = "linux")]
    {
        use std::io::BufRead;

        if crate::storage::stdio_index(handle) != Some(0) || !crate::storage::is_terminal(0) {
            rt::set_guest_last_error(6); // ERROR_INVALID_HANDLE
            return 0;
        }
        let mut input = std::io::stdin().lock();
        loop {
            if unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) } == 0 {
                // StdinLock uses a BufReader whose consume method clamps to
                // the buffered byte count without reading from the terminal.
                input.consume(isize::MAX as usize);
                CONSOLE_WIDE_INPUT.lock().unwrap().clear();
                CONSOLE_BYTE_INPUT.lock().unwrap().clear();
                console_input::flush();
                return 1;
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EBADF | libc::ENOTTY) => rt::set_guest_last_error(6),
                _ => rt::set_guest_last_error(31), // ERROR_GEN_FAILURE
            }
            return 0;
        }
    }
    #[cfg(windows)]
    {
        if !mead_console::is_std_input(handle) {
            rt::set_guest_last_error(6);
            return 0;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "FlushConsoleInputBuffer"]
            fn host_flush_console_input_buffer(handle: *mut core::ffi::c_void) -> i32;
        }
        use std::io::BufRead;
        let mut input = std::io::stdin().lock();
        if unsafe { host_flush_console_input_buffer(host::GetStdHandle(host::STD_INPUT)) } != 0 {
            input.consume(isize::MAX as usize);
            CONSOLE_WIDE_INPUT.lock().unwrap().clear();
            return 1;
        }
        rt::set_guest_last_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(31) as u32);
        0
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = handle;
        rt::set_guest_last_error(120); // ERROR_CALL_NOT_IMPLEMENTED
        0
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn flush_console_input_rejects_non_input_handles() {
    assert_eq!(FlushConsoleInputBuffer(mead_console::HSTD_OUTPUT), 0);
    assert_eq!(rt::guest_last_error(), 6);
    assert_eq!(FlushConsoleInputBuffer(usize::MAX), 0);
    assert_eq!(rt::guest_last_error(), 6);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn flush_console_input_discards_terminal_and_prefetched_bytes() {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;

    const CHILD: &str = "MEAD_TEST_FLUSH_CONSOLE_INPUT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let mut byte = [0];
        std::io::stdin().read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'a']);
        assert_eq!(FlushConsoleInputBuffer(mead_console::HSTD_INPUT), 1);
        let fd = libc::STDIN_FILENO;
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) }, 0);
        let result = std::io::stdin().read(&mut byte);
        assert!(matches!(&result, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "unexpected input after flush: {result:?}, {byte:?}");
        return;
    }

    let (mut master, mut slave) = (-1, -1);
    let result = unsafe {
        libc::openpty(
            &mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(),
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    let mut master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    master.write_all(b"abc\ndef\n").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "kernel32::flush_console_input_discards_terminal_and_prefetched_bytes"])
        .env(CHILD, "1")
        .stdin(slave)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
}

static CONSOLE_TITLE: std::sync::LazyLock<std::sync::RwLock<Vec<u16>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new("Command Prompt".encode_utf16().collect()));

pub unsafe extern "win64" fn SetConsoleTitleW(title: *const u16) -> i32 {
    if title.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(len) = (0..32768).find(|&index| unsafe { title.add(index).read_unaligned() == 0 }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let units = (0..len).map(|index| unsafe { title.add(index).read_unaligned() }).collect();
    *CONSOLE_TITLE.write().unwrap() = units;
    1
}

pub unsafe extern "win64" fn GetConsoleTitleW(title: *mut u16, size: u32) -> u32 {
    if size == 0 {
        return 0;
    }
    if title.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let units = CONSOLE_TITLE.read().unwrap();
    let take = units.len().min(size as usize - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr().cast::<u8>(), title.cast(), take * 2);
        title.add(take).write_unaligned(0);
    }
    units.len() as u32
}

#[cfg(test)]
#[test]
fn console_title_round_trips_and_reports_full_length_on_truncation() {
    let mut original = [0; 64];
    let original_len = unsafe { GetConsoleTitleW(original.as_mut_ptr(), original.len() as u32) };
    assert!(original_len < original.len() as u32);
    let title: Vec<_> = "Mead 🪟".encode_utf16().chain([0]).collect();
    assert_eq!(unsafe { SetConsoleTitleW(title.as_ptr()) }, 1);
    let mut full = vec![0xffff; title.len()];
    let mut short = [0xffff; 3];
    let full_len = unsafe { GetConsoleTitleW(full.as_mut_ptr(), full.len() as u32) };
    let short_len = unsafe { GetConsoleTitleW(short.as_mut_ptr(), short.len() as u32) };
    assert_eq!(unsafe { SetConsoleTitleW(original.as_ptr()) }, 1);
    assert_eq!(full_len as usize, title.len() - 1);
    assert_eq!(short_len, full_len);
    assert_eq!(full, title);
    assert_eq!(short, [b'M' as u16, b'e' as u16, 0]);
}

pub extern "win64" fn GetConsoleWindow() -> usize {
    0
}

#[cfg(target_os = "linux")]
static CONSOLE_ATTACHED: std::sync::Mutex<bool> = std::sync::Mutex::new(true);

#[cfg(target_os = "linux")]
const CONSOLE_STD_HANDLES: [(i32, usize); 3] = [
    (-10, mead_console::HSTD_INPUT),
    (-11, mead_console::HSTD_OUTPUT),
    (-12, mead_console::HSTD_ERROR),
];

#[cfg(target_os = "linux")]
fn attach_guest_console() -> i32 {
    use std::sync::atomic::Ordering;
    let mut attached = CONSOLE_ATTACHED.lock().unwrap();
    if *attached {
        rt::set_guest_last_error(5);
        return 0;
    }
    for (which, handle) in CONSOLE_STD_HANDLES {
        standard_handle(which).unwrap().store(handle, Ordering::Relaxed);
    }
    *attached = true;
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn AllocConsole() -> i32 {
    attach_guest_console()
}

#[cfg(target_os = "linux")]
pub extern "win64" fn AttachConsole(process_id: u32) -> i32 {
    if process_id != u32::MAX && process_id != unsafe { libc::getppid() } as u32 {
        rt::set_guest_last_error(87);
        return 0;
    }
    attach_guest_console()
}

#[cfg(target_os = "linux")]
pub extern "win64" fn FreeConsole() -> i32 {
    use std::sync::atomic::Ordering;
    let mut attached = CONSOLE_ATTACHED.lock().unwrap();
    if *attached {
        for (which, handle) in CONSOLE_STD_HANDLES {
            let _ = standard_handle(which).unwrap().compare_exchange(
                handle, 0, Ordering::Relaxed, Ordering::Relaxed,
            );
        }
        *attached = false;
    }
    1
}

pub unsafe extern "win64" fn NeedCurrentDirectoryForExePathW(exe_name: *const u16) -> i32 {
    let Some(name) = (unsafe { rt::wide_to_string(exe_name) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    i32::from(
        name.contains('\\')
            || crate::storage::lookup_guest_env("NoDefaultCurrentDirectoryInExePath").is_none(),
    )
}

pub extern "win64" fn SetStdHandle(which: i32, handle: usize) -> i32 {
    let Some(slot) = standard_handle(which) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    slot.store(handle, std::sync::atomic::Ordering::Relaxed);
    1
}

#[cfg(test)]
#[test]
fn standard_handle_replacement_round_trips() {
    let original = unsafe { GetStdHandle(-12) };
    assert_eq!(SetStdHandle(-12, 0), 1);
    let cleared = unsafe { GetStdHandle(-12) };
    assert_eq!(SetStdHandle(-12, original), 1);
    assert_eq!(cleared, 0);
    assert_eq!(SetStdHandle(-13, original), 0);
    assert_eq!(unsafe { GetStdHandle(-13) }, usize::MAX);
}

static TLS_VALUES: local_storage::Slots<false> = local_storage::Slots::new();

pub extern "win64" fn TlsAlloc() -> u32 {
    TLS_VALUES.allocate()
}

pub extern "win64" fn TlsFree(index: u32) -> i32 {
    TLS_VALUES.free(index)
}

pub extern "win64" fn TlsSetValue(index: u32, value: usize) -> i32 {
    TLS_VALUES.set(index, value)
}

pub extern "win64" fn TlsGetValue(index: u32) -> usize {
    TLS_VALUES.get(index, true)
}

/// Critical section helpers used by MSVC CRT startup and locks.
pub unsafe extern "win64" fn InitializeCriticalSection(cs: *mut u8) {
    unsafe { InitializeCriticalSectionAndSpinCount(cs, 0) };
}

pub unsafe extern "win64" fn InitializeCriticalSectionAndSpinCount(
    cs: *mut u8,
    spin_count: u32,
) -> i32 {
    if !cs.is_null() {
        unsafe {
            cs.write_bytes(0, 40);
            cs.add(8).cast::<i32>().write_unaligned(-1);
            set_critical_section_spin_count(cs, spin_count, false);
        }
    }
    1
}

pub unsafe extern "win64" fn InitializeCriticalSectionEx(
    cs: *mut u8,
    spin_count: u32,
    _flags: u32,
) -> i32 {
    unsafe { InitializeCriticalSectionAndSpinCount(cs, spin_count) }
}

static CRITICAL_SECTION_SPINS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, u32>>,
> = std::sync::LazyLock::new(Default::default);

pub unsafe fn set_critical_section_spin_count(cs: *mut u8, count: u32, pe32: bool) -> u32 {
    if cs.is_null() {
        return 0;
    }
    static MULTIPROCESSOR: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::thread::available_parallelism().is_ok_and(|count| count.get() > 1)
    });
    let count = if *MULTIPROCESSOR { count } else { 0 };
    let mut spins = CRITICAL_SECTION_SPINS.lock().unwrap();
    let previous = if count == 0 {
        spins.remove(&(cs as usize))
    } else {
        spins.insert(cs as usize, count)
    };
    unsafe {
        if pe32 {
            cs.add(20).cast::<u32>().write_unaligned(count);
        } else {
            cs.add(32).cast::<usize>().write_unaligned(count as usize);
        }
    }
    previous.unwrap_or(0)
}

pub unsafe extern "win64" fn SetCriticalSectionSpinCount(cs: *mut u8, count: u32) -> u32 {
    unsafe { set_critical_section_spin_count(cs, count, false) }
}

type CriticalSectionOwners = std::collections::HashMap<usize, (std::thread::ThreadId, usize)>;

#[derive(Default)]
struct CriticalSections {
    owners: CriticalSectionOwners,
    waiters: std::collections::HashMap<usize, std::sync::Weak<std::sync::Condvar>>,
}

impl CriticalSections {
    fn release(&mut self, key: usize, all: bool) {
        if self.owners.remove(&key).is_some() {
            if let Some(wake) = self.waiters.get(&key).and_then(std::sync::Weak::upgrade) {
                if all {
                    wake.notify_all();
                } else {
                    wake.notify_one();
                }
            }
        }
    }
}

static CRITICAL_SECTIONS: std::sync::LazyLock<std::sync::Mutex<CriticalSections>> =
    std::sync::LazyLock::new(Default::default);

pub(crate) fn critical_section_owner(cs: *mut u8) -> Option<std::thread::ThreadId> {
    CRITICAL_SECTIONS
        .lock()
        .unwrap()
        .owners
        .get(&(cs as usize))
        .map(|&(owner, _)| owner)
}

fn acquire_critical_section(
    owners: &mut CriticalSectionOwners, key: usize, thread: std::thread::ThreadId,
) -> bool {
    use std::collections::hash_map::Entry;
    match owners.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert((thread, 1));
            true
        }
        Entry::Occupied(mut entry) if entry.get().0 == thread => {
            entry.get_mut().1 += 1;
            true
        }
        Entry::Occupied(_) => false,
    }
}

pub extern "win64" fn EnterCriticalSection(cs: *mut u8) {
    let thread = std::thread::current().id();
    let mut state = CRITICAL_SECTIONS.lock().unwrap();
    let key = cs as usize;
    if acquire_critical_section(&mut state.owners, key, thread) {
        return;
    }
    #[cfg(all(target_os = "linux", debug_assertions))]
    let _span = crate::hang_trace::Span::begin(
        "EnterCriticalSection",
        format_args!("address={cs:p} owner={:?}", state.owners.get(&key).map(|entry| entry.0)),
    );
    // Keep the guest spin count for API compatibility. A contended section
    // sleeps on its own condition variable until its owner leaves.
    let slot = state.waiters.entry(key).or_default();
    let changed = slot.upgrade().unwrap_or_else(|| {
        let changed = std::sync::Arc::new(std::sync::Condvar::new());
        *slot = std::sync::Arc::downgrade(&changed);
        changed
    });
    loop {
        state = changed.wait(state).unwrap();
        if acquire_critical_section(&mut state.owners, key, thread) {
            if std::sync::Arc::strong_count(&changed) == 1 {
                state.waiters.remove(&key);
            }
            return;
        }
    }
}

pub extern "win64" fn TryEnterCriticalSection(cs: *mut u8) -> i32 {
    let thread = std::thread::current().id();
    i32::from(acquire_critical_section(
        &mut CRITICAL_SECTIONS.lock().unwrap().owners, cs as usize, thread,
    ))
}

pub extern "win64" fn LeaveCriticalSection(cs: *mut u8) {
    let key = cs as usize;
    let mut state = CRITICAL_SECTIONS.lock().unwrap();
    if let Some((owner, depth)) = state.owners.get_mut(&key) {
        if *owner == std::thread::current().id() {
            *depth -= 1;
            if *depth == 0 {
                state.release(key, false);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn release_critical_section_for_wait(cs: *mut u8) -> bool {
    let mut state = CRITICAL_SECTIONS.lock().unwrap();
    let key = cs as usize;
    if state.owners.get(&key) != Some(&(std::thread::current().id(), 1)) {
        return false;
    }
    state.release(key, false);
    true
}

pub extern "win64" fn DeleteCriticalSection(cs: *mut u8) {
    CRITICAL_SECTION_SPINS.lock().unwrap().remove(&(cs as usize));
    CRITICAL_SECTIONS.lock().unwrap().release(cs as usize, true);
}

#[cfg(test)]
#[test]
fn try_enter_critical_section_shares_recursion_and_ownership_with_enter() {
    let mut storage = [0u64; 5];
    let key = storage.as_mut_ptr() as usize;
    let cs = key as *mut u8;
    unsafe { InitializeCriticalSection(cs) };
    assert_eq!(unsafe { SetCriticalSectionSpinCount(cs, 128) }, 0);
    let stored = storage[4] as u32;
    assert!(stored == 0 || stored == 128);
    assert_eq!(unsafe { SetCriticalSectionSpinCount(cs, 64) }, stored);
    EnterCriticalSection(cs);
    assert_eq!(TryEnterCriticalSection(cs), 1);
    let try_other_thread = || std::thread::spawn(move || {
        let cs = key as *mut u8;
        let entered = TryEnterCriticalSection(cs);
        if entered != 0 {
            LeaveCriticalSection(cs);
        }
        entered
    }).join().unwrap();
    assert_eq!(try_other_thread(), 0);
    LeaveCriticalSection(cs);
    assert_eq!(try_other_thread(), 0);
    LeaveCriticalSection(cs);
    assert_eq!(try_other_thread(), 1);
    DeleteCriticalSection(cs);
}

#[test]
fn critical_section_with_spin_hint_wakes_on_final_release() {
    use std::sync::mpsc;
    use std::time::Duration;

    let mut storage = [0u64; 5];
    let cs = storage.as_mut_ptr().cast::<u8>();
    let key = cs as usize;
    unsafe { InitializeCriticalSectionAndSpinCount(cs, 1_000_000) };
    EnterCriticalSection(cs);
    EnterCriticalSection(cs);
    let (started, starting) = mpsc::channel();
    let (acquired, result) = mpsc::channel();
    let other = std::thread::spawn(move || {
        started.send(()).unwrap();
        EnterCriticalSection(key as *mut u8);
        LeaveCriticalSection(key as *mut u8);
        acquired.send(()).unwrap();
    });
    starting.recv().unwrap();
    LeaveCriticalSection(cs);
    let after_first_release = result.recv_timeout(Duration::from_millis(30));
    LeaveCriticalSection(cs);
    assert_eq!(after_first_release, Err(mpsc::RecvTimeoutError::Timeout));
    assert_eq!(result.recv_timeout(Duration::from_secs(2)), Ok(()));
    other.join().unwrap();
    assert!(!CRITICAL_SECTIONS.lock().unwrap().waiters.contains_key(&key));
    DeleteCriticalSection(cs);
}

/// Pointer encoding helpers used by the MSVC CRT (`EncodePointer` / `DecodePointer`).
pub extern "win64" fn EncodePointer(ptr: usize) -> usize {
    ptr
}

pub extern "win64" fn DecodePointer(ptr: usize) -> usize {
    ptr
}

/// Report the available processor instructions and guest platform features.
pub extern "win64" fn IsProcessorFeaturePresent(feature: u32) -> i32 {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "IsProcessorFeaturePresent"]
            fn native_feature(feature: u32) -> i32;
        }
        unsafe { native_feature(feature) }
    }
    #[cfg(not(windows))]
    {
        use std::arch::x86_64::{__cpuid, __cpuid_count};
        let max = __cpuid(0).eax;
        let basic = __cpuid(1);
        let extended = (__cpuid(0x8000_0000).eax >= 0x8000_0001)
            .then(|| __cpuid(0x8000_0001));
        let features = (max >= 7).then(|| __cpuid_count(7, 0));
        let ready = match feature {
            2 => basic.edx & (1 << 8) != 0,   // CMPXCHG8B
            3 => basic.edx & (1 << 23) != 0,  // MMX
            6 => is_x86_feature_detected!("sse"),
            7 => extended.is_some_and(|r| r.edx & (1 << 31) != 0),
            8 => basic.edx & (1 << 4) != 0,   // RDTSC
            9 => basic.edx & (1 << 6) != 0,   // PAE
            10 | 11 => is_x86_feature_detected!("sse2"),
            12 => extended.is_some_and(|r| r.edx & (1 << 20) != 0),
            13 => is_x86_feature_detected!("sse3"),
            14 => basic.ecx & (1 << 13) != 0, // CMPXCHG16B
            17 => basic.ecx & (3 << 26) == (3 << 26), // XSAVE enabled by the OS
            23 => true, // Guest fast-fail terminates the process.
            28 => is_x86_feature_detected!("rdrand"),
            32 => extended.is_some_and(|r| r.edx & (1 << 27) != 0), // RDTSCP
            33 => features.is_some_and(|r| r.ecx & (1 << 22) != 0), // RDPID
            35 => extended.is_some_and(|r| r.ecx & (1 << 29) != 0), // MONITORX
            36 => is_x86_feature_detected!("ssse3"),
            37 => is_x86_feature_detected!("sse4.1"),
            38 => is_x86_feature_detected!("sse4.2"),
            39 => is_x86_feature_detected!("avx"),
            40 => is_x86_feature_detected!("avx2"),
            41 => is_x86_feature_detected!("avx512f"),
            42 => features.is_some_and(|r| r.ebx & (1 << 9) != 0), // ERMS
            60 => is_x86_feature_detected!("bmi2"),
            61 => features.is_some_and(|r| r.ecx & (1 << 28) != 0), // MOVDIR64B
            _ => false,
        };
        i32::from(ready)
    }
}

pub extern "win64" fn RtlIsProcessorFeaturePresent(feature: u32) -> u8 {
    u8::from(IsProcessorFeaturePresent(feature) != 0)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn processor_feature_queries_reflect_the_available_x86_instruction_sets() {
    assert_eq!(RtlIsProcessorFeaturePresent(18), 0); // ARM VFP
    assert_eq!(RtlIsProcessorFeaturePresent(u32::MAX), 0);
    assert_eq!(RtlIsProcessorFeaturePresent(10), 1); // x86-64 baseline SSE2
    assert_eq!(RtlIsProcessorFeaturePresent(39), u8::from(is_x86_feature_detected!("avx")));
    assert_eq!(RtlIsProcessorFeaturePresent(40), u8::from(is_x86_feature_detected!("avx2")));
}

/// `IsDebuggerPresent` — guest runs without a guest-attached debugger.
pub extern "win64" fn IsDebuggerPresent() -> i32 {
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CheckRemoteDebuggerPresent(
    process: usize,
    debugger_present: *mut i32,
) -> i32 {
    if debugger_present.is_null() {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    if GetProcessId(process) == 0 {
        return 0;
    }
    // Mead guest processes have no Win32 debug port.
    unsafe { debugger_present.write_unaligned(0) };
    1
}

fn build_command_line_string() -> String {
    let args = rt::guest_args();
    let Some((executable, parameters)) = args.split_first() else {
        return String::from("guest.exe");
    };
    let executable = executable.replace('/', "\\");
    let mut line = if executable.contains([' ', '\t']) {
        format!("\"{executable}\"")
    } else {
        executable
    };
    if !parameters.is_empty() {
        line.push(' ');
        line.push_str(&quote_command_line_arguments(parameters));
    }
    line
}

pub(crate) fn quote_command_line_arguments(parameters: &[String]) -> String {
    let mut line = String::new();
    for (index, arg) in parameters.iter().enumerate() {
        if index != 0 {
            line.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            line.push_str(arg);
            continue;
        }
        line.push('"');
        let mut slashes = 0;
        for character in arg.chars() {
            if character == '\\' {
                slashes += 1;
                continue;
            }
            let count = if character == '"' { 2 * slashes + 1 } else { slashes };
            line.extend(std::iter::repeat_n('\\', count));
            line.push(character);
            slashes = 0;
        }
        line.extend(std::iter::repeat_n('\\', 2 * slashes));
        line.push('"');
    }
    line
}

/// `GetCommandLineW` — arena-backed UTF-16 command line.
pub extern "win64" fn GetCommandLineW() -> *const u16 {
    static CMDLINE_W: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let addr = *CMDLINE_W.get_or_init(|| {
        let mut units: Vec<u16> = build_command_line_string().encode_utf16().collect();
        units.push(0);
        let ptr = mead_rt::arena().alloc_bytes_aligned(units.len() * 2, 2) as *mut u16;
        unsafe {
            std::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
        }
        ptr as usize
    });
    addr as *const u16
}

/// `GetCommandLineA` — arena-backed narrow command line.
pub extern "win64" fn GetCommandLineA() -> *const u8 {
    static CMDLINE_A: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let addr = *CMDLINE_A.get_or_init(|| {
        let mut bytes = build_command_line_string().into_bytes();
        bytes.push(0);
        let ptr = mead_rt::arena().alloc_bytes_aligned(bytes.len(), 1);
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        }
        ptr as usize
    });
    addr as *const u8
}

/// Code page & locale queries used by `libcmt` startup.
pub extern "win64" fn GetACP() -> u32 {
    65001 // CP_UTF8
}

// Both guest code pages currently use UTF-8. Track the selected mode
// separately because callers can query it even when the encodings coincide.
static FILE_APIS_ANSI: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

pub extern "win64" fn SetFileApisToOEM() {
    FILE_APIS_ANSI.store(false, std::sync::atomic::Ordering::Relaxed);
}

pub extern "win64" fn SetFileApisToANSI() {
    FILE_APIS_ANSI.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub extern "win64" fn GetOEMCP() -> u32 {
    65001 // CP_UTF8
}

fn resolve_code_page(page: u32) -> u32 {
    match page {
        0 | 3 => GetACP(),
        1 => GetOEMCP(),
        2 => 10000,
        _ => page,
    }
}

const CODE_PAGE_ENCODINGS: &[(u32, &encoding_rs::Encoding)] = {
    use encoding_rs::*;
    &[
        (874, WINDOWS_874),
        (932, SHIFT_JIS),
        (936, GBK),
        (949, EUC_KR),
        (950, BIG5),
        (1250, WINDOWS_1250),
        (1251, WINDOWS_1251),
        (1252, WINDOWS_1252),
        (1253, WINDOWS_1253),
        (1254, WINDOWS_1254),
        (1255, WINDOWS_1255),
        (1256, WINDOWS_1256),
        (1257, WINDOWS_1257),
        (1258, WINDOWS_1258),
        (10000, MACINTOSH),
        (54936, GB18030),
        (65001, UTF_8),
    ]
};

fn code_page_encoding(page: u32) -> Option<&'static encoding_rs::Encoding> {
    CODE_PAGE_ENCODINGS.binary_search_by_key(&page, |&(id, _)| id).ok()
        .map(|index| CODE_PAGE_ENCODINGS[index].1)
}

pub fn enum_code_page_ids(flags: u32) -> Option<impl Iterator<Item = u32>> {
    // Every encoding Mead supports is available to the current guest.
    if !matches!(flags, 1 | 2) {
        rt::set_guest_last_error(1004); // ERROR_INVALID_FLAGS
        return None;
    }
    Some(console_oem::PAGES.into_iter().chain(CODE_PAGE_ENCODINGS.iter().map(|&(id, _)| id)))
}

pub unsafe extern "win64" fn EnumSystemCodePagesA(callback: usize, flags: u32) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(pages) = enum_code_page_ids(flags) else { return 0; };
    let callback: unsafe extern "win64" fn(*mut u8) -> i32 = unsafe { std::mem::transmute(callback) };
    for page in pages {
        let mut text = page.to_string().into_bytes();
        text.push(0);
        if unsafe { callback(text.as_mut_ptr()) } == 0 {
            break;
        }
    }
    1
}

pub unsafe extern "win64" fn EnumSystemCodePagesW(callback: usize, flags: u32) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(pages) = enum_code_page_ids(flags) else { return 0; };
    let callback: unsafe extern "win64" fn(*mut u16) -> i32 = unsafe { std::mem::transmute(callback) };
    for page in pages {
        let mut text: Vec<_> = page.to_string().encode_utf16().chain([0]).collect();
        if unsafe { callback(text.as_mut_ptr()) } == 0 {
            break;
        }
    }
    1
}

pub extern "win64" fn IsValidCodePage(page: u32) -> i32 {
    i32::from(code_page_encoding(page).is_some() || console_oem::table(page).is_some())
}

fn code_page_width(page: u32) -> (u32, &'static [u8]) {
    match page {
        932 => (2, &[0x81, 0x9f, 0xe0, 0xfc]),
        936 | 949 | 950 => (2, &[0x81, 0xfe]),
        54936 | 65001 => (4, &[]),
        _ => (1, &[]),
    }
}

pub extern "win64" fn IsDBCSLeadByteEx(page: u32, byte: u8) -> i32 {
    let page = resolve_code_page(page);
    i32::from(code_page_width(page).1.chunks_exact(2)
        .any(|range| (range[0]..=range[1]).contains(&byte)))
}

pub extern "win64" fn IsDBCSLeadByte(byte: u8) -> i32 {
    IsDBCSLeadByteEx(GetACP(), byte)
}

/// Fill the 20-byte, ABI-aligned CPINFO structure.
pub unsafe extern "win64" fn GetCPInfo(page: u32, info: *mut u8) -> i32 {
    let page = resolve_code_page(page);
    if info.is_null() || IsValidCodePage(page) == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let (max_char_size, lead_bytes) = code_page_width(page);
    unsafe {
        info.write_bytes(0, 20);
        info.cast::<u32>().write_unaligned(max_char_size);
        info.add(4).write(b'?');
        std::ptr::copy_nonoverlapping(lead_bytes.as_ptr(), info.add(6), lead_bytes.len());
    }
    1
}

fn code_page_name(page: u32) -> &'static str {
    match page {
        437 => "IBM437",
        850 => "IBM850",
        852 => "IBM852",
        866 => "IBM866",
        _ => code_page_encoding(page).unwrap().name(),
    }
}

unsafe fn code_page_info_ex_prefix(page: u32, flags: u32, info: *mut u8) -> Option<u32> {
    if flags != 0 || info.is_null() {
        rt::set_guest_last_error(87);
        return None;
    }
    let page = resolve_code_page(page);
    if unsafe { GetCPInfo(page, info) } == 0 {
        return None;
    }
    unsafe {
        info.add(18).cast::<u16>().write_unaligned(b'?' as u16);
        info.add(20).cast::<u32>().write_unaligned(page);
    }
    Some(page)
}

pub unsafe extern "win64" fn GetCPInfoExW(page: u32, flags: u32, info: *mut u8) -> i32 {
    let Some(page) = (unsafe { code_page_info_ex_prefix(page, flags, info) }) else {
        return 0;
    };
    let target = unsafe { info.add(24).cast::<u16>() };
    unsafe { target.cast::<u8>().write_bytes(0, 520) };
    for (index, unit) in code_page_name(page).encode_utf16().take(259).enumerate() {
        unsafe { target.add(index).write_unaligned(unit) };
    }
    1
}

pub unsafe extern "win64" fn GetCPInfoExA(page: u32, flags: u32, info: *mut u8) -> i32 {
    let Some(page) = (unsafe { code_page_info_ex_prefix(page, flags, info) }) else {
        return 0;
    };
    let name = code_page_name(page).as_bytes();
    let target = unsafe { info.add(24) };
    unsafe {
        target.write_bytes(0, 260);
        std::ptr::copy_nonoverlapping(name.as_ptr(), target, name.len().min(259));
    }
    1
}

#[test]
fn code_page_enumeration_stops_on_callback_request() {
    thread_local! {
        static SEEN: std::cell::RefCell<Vec<u32>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    extern "win64" fn stop_after_one(name: *mut u16) -> i32 {
        let page = unsafe { mead_rt::wide_to_string(name) }.unwrap().parse().unwrap();
        SEEN.with(|seen| seen.borrow_mut().push(page));
        0
    }
    assert_eq!(unsafe { EnumSystemCodePagesW(stop_after_one as *const () as usize, 2) }, 1);
    SEEN.with(|seen| assert_eq!(&*seen.borrow(), &[437]));
    let pages: Vec<_> = enum_code_page_ids(1).unwrap().collect();
    assert!(pages.contains(&65001));
    assert!(pages.iter().all(|&page| IsValidCodePage(page) == 1));
    assert!(enum_code_page_ids(3).is_none());
}

#[test]
fn oem_code_pages_support_standard_conversion_and_default_bytes() {
    use std::ptr::{null, null_mut};
    let input = [0x82, 0];
    let mut wide = [0u16; 2];
    let mut narrow = [0u8; 3];
    let mut used = 0;
    let mut info = [0u8; 544];
    unsafe {
        assert_eq!(IsValidCodePage(437), 1);
        assert_eq!(GetCPInfoExW(437, 0, info.as_mut_ptr()), 1);
        assert_eq!(u32::from_le_bytes(info[..4].try_into().unwrap()), 1);
        assert_eq!(MultiByteToWideChar(437, 8, input.as_ptr(), -1, wide.as_mut_ptr(), 2), 2);
        assert_eq!(wide, [0x00e9, 0]);
        assert_eq!(WideCharToMultiByte(437, 0, wide.as_ptr(), -1, null_mut(), 0, null(), null_mut()), 2);
        let source = [0x00e9, 0x2603, 0];
        assert_eq!(WideCharToMultiByte(437, 0, source.as_ptr(), -1, narrow.as_mut_ptr(), 3, &b'!', &mut used), 3);
        assert_eq!(narrow, [0x82, b'!', 0]);
        assert_eq!(used, 1);
    }
}

#[test]
fn code_page_queries_and_conversions_use_consistent_encodings() {
    use std::ptr::{null, null_mut};
    let mut info = [0u8; 544];
    let mut ansi = [0xccu8; 285];
    assert_eq!(unsafe { GetCPInfoExA(437, 0, ansi.as_mut_ptr()) }, 1);
    assert_eq!(&ansi[24..31], b"IBM437\0");
    assert_eq!(ansi[284], 0xcc);
    assert_eq!(IsDBCSLeadByteEx(932, 0x81), 1);
    assert_eq!(IsDBCSLeadByteEx(932, 0xa0), 0);
    assert_eq!(IsDBCSLeadByteEx(437, 0x81), 0);
    assert_eq!(IsDBCSLeadByte(0x81), 0);
    assert_eq!(IsValidCodePage(0), 0);
    assert_eq!(IsValidCodePage(1252), 1);
    assert_eq!(IsValidCodePage(u32::MAX), 0);
    assert_eq!(unsafe { GetCPInfoExW(0, 0, info.as_mut_ptr()) }, 1);
    assert_eq!(&info[..4], &4u32.to_le_bytes());
    assert_eq!(&info[20..24], &65001u32.to_le_bytes());
    assert_eq!(unsafe { GetCPInfo(932, info.as_mut_ptr()) }, 1);
    assert_eq!(&info[6..12], &[0x81, 0x9f, 0xe0, 0xfc, 0, 0]);
    let mut wide = [0u16; 1];
    assert_eq!(unsafe { MultiByteToWideChar(1252, 0, [0x80].as_ptr(), 1, wide.as_mut_ptr(), 1) }, 1);
    assert_eq!(wide, [0x20ac]);
    let mut byte = 0;
    assert_eq!(unsafe { WideCharToMultiByte(1252, 0, wide.as_ptr(), 1, &mut byte, 1, null(), null_mut()) }, 1);
    assert_eq!(byte, 0x80);
    assert_eq!(unsafe { WideCharToMultiByte(65001, 0, wide.as_ptr(), 1, null_mut(), 0, null(), null_mut()) }, 3);
}

/// `LCMapStringW` — map wide string case or copy into `dest`.
pub unsafe extern "win64" fn LCMapStringW(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    src_len: i32,
    dest: *mut u16,
    dest_len: i32,
) -> i32 {
    if src.is_null() {
        return 0;
    }
    let slice = if src_len < 0 {
        let mut len = 0usize;
        while src.add(len).read() != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(src, len + 1)
    } else {
        std::slice::from_raw_parts(src, src_len as usize)
    };
    const LCMAP_LOWERCASE: u32 = 0x0000_0100;
    const LCMAP_UPPERCASE: u32 = 0x0000_0200;
    let mapped: Vec<u16> = slice
        .iter()
        .map(|&u| {
            if let Some(ch) = char::from_u32(u as u32) {
                if flags & LCMAP_LOWERCASE != 0 {
                    ch.to_ascii_lowercase() as u16
                } else if flags & LCMAP_UPPERCASE != 0 {
                    ch.to_ascii_uppercase() as u16
                } else {
                    u
                }
            } else {
                u
            }
        })
        .collect();
    if dest_len == 0 {
        return mapped.len() as i32;
    }
    if dest.is_null() || (dest_len as usize) < mapped.len() {
        rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    std::ptr::copy_nonoverlapping(mapped.as_ptr(), dest, mapped.len());
    mapped.len() as i32
}

#[cfg(target_os = "linux")]
fn unicode_character_symbol(name: &str) -> Option<usize> {
    use mead_host::linux_x11::HostLibrary;
    static ICU: std::sync::OnceLock<Option<(HostLibrary, u32)>> = std::sync::OnceLock::new();
    let (library, version) = ICU.get_or_init(|| {
        (50..=99).rev().find_map(|version| {
            HostLibrary::load(&format!("libicuuc.so.{version}")).map(|library| (library, version))
        })
    }).as_ref()?;
    library.symbol(&format!("{name}_{version}")).or_else(|| library.symbol(name))
}

#[cfg(target_os = "linux")]
fn bidi_character_type(unit: u16) -> u16 {
    type Direction = unsafe extern "C" fn(i32) -> i32;
    static DIRECTION: std::sync::OnceLock<Option<Direction>> = std::sync::OnceLock::new();
    let direction = DIRECTION.get_or_init(|| {
        unicode_character_symbol("u_charDirection")
            .map(|address| unsafe { std::mem::transmute::<usize, Direction>(address) })
    });
    let direction = direction.map_or(-1, |direction| unsafe { direction(i32::from(unit)) });
    match direction {
        0 => 1,
        1 | 13 => 2,
        2..=10 => direction as u16 + 1,
        _ => 0,
    }
}

#[cfg(target_os = "linux")]
fn extended_character_type(unit: u16) -> u16 {
    if (0xd800..=0xdbff).contains(&unit) {
        return 0x0800;
    }
    if (0xdc00..=0xdfff).contains(&unit) {
        return 0x1000;
    }
    type Category = unsafe extern "C" fn(i32) -> i8;
    type Property = unsafe extern "C" fn(i32, i32) -> i32;
    type BinaryProperty = unsafe extern "C" fn(i32, i32) -> i8;
    static ICU: std::sync::OnceLock<Option<(Category, Property, BinaryProperty)>> = std::sync::OnceLock::new();
    let ch = i32::from(unit);
    let mut flags = if char::from_u32(u32::from(unit)).is_some_and(char::is_alphabetic) {
        0x8000
    } else {
        0
    };
    if let Some((category, property, binary)) = ICU.get_or_init(|| {
        Some(unsafe {
            (
                std::mem::transmute::<usize, Category>(unicode_character_symbol("u_charType")?),
                std::mem::transmute::<usize, Property>(unicode_character_symbol("u_getIntPropertyValue")?),
                std::mem::transmute::<usize, BinaryProperty>(unicode_character_symbol("u_hasBinaryProperty")?),
            )
        })
    }) {
        let category = unsafe { category(ch) };
        if matches!(category, 6 | 7) {
            flags |= 0x0001; // Nonspacing or enclosing mark.
        }
        if unsafe { binary(ch, 7) } != 0 { // UCHAR_DIACRITIC
            flags |= 0x0002;
        }
        if category == 6 && unsafe { binary(ch, 0) } != 0 { // UCHAR_ALPHABETIC on a nonspacing mark.
            flags |= 0x0004;
        }
        if matches!(category, 24..=27) {
            flags |= 0x0008;
        }
        flags |= match unsafe { property(ch, 0x1004) } { // East Asian width.
            2 => 0x0040,
            3 | 5 => 0x0080,
            _ => 0,
        };
        if unsafe { binary(ch, 17) } != 0 { // UCHAR_IDEOGRAPHIC
            flags |= 0x0100;
        }
    }
    flags | match unit {
        0x30a1..=0x30fa | 0x30fd..=0x30ff | 0x31f0..=0x31ff | 0xff66..=0xff9d => 0x0010,
        0x3041..=0x3096 | 0x309d..=0x309f => 0x0020,
        0x0640 => 0x0200,
        0x0027 | 0x002d | 0x00ad | 0x2010 | 0x2011 | 0x2019 => 0x0400,
        _ => 0,
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "GetStringTypeW"]
    fn host_character_type(kind: u32, src: *const u16, count: i32, out: *mut u16) -> i32;
}

pub unsafe extern "win64" fn GetStringTypeA(
    _locale: u32,
    info_type: u32,
    src: *const u8,
    src_len: i32,
    char_type: *mut u16,
) -> i32 {
    if src.is_null() || char_type.is_null() || src_len < -1 || src_len == 0 || !matches!(info_type, 1 | 2 | 4) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let bytes = if src_len == -1 {
        unsafe { std::ffi::CStr::from_ptr(src.cast()).to_bytes_with_nul() }
    } else {
        unsafe { std::slice::from_raw_parts(src, src_len as usize) }
    };
    let text = decode_code_page(bytes, GetACP()).0;
    let wide: Vec<_> = text.encode_utf16().collect();
    let Ok(count) = i32::try_from(wide.len()) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    unsafe { GetStringTypeW(info_type, wide.as_ptr(), count, char_type) }
}

#[cfg(target_os = "linux")]
#[test]
fn extended_character_classification_covers_marks_scripts_and_surrogates() {
    let units = [0x0301, 0x3042, 0xff76, 0x4e00, 0x0640, 0xd83d, 0xde00];
    let mut output = [0; 7];
    assert_eq!(unsafe { GetStringTypeW(4, units.as_ptr(), 7, output.as_mut_ptr()) }, 1);
    for (flags, expected) in output.into_iter().zip([3, 0x20, 0x50, 0x100, 0x200, 0x800, 0x1000]) {
        assert_eq!(flags & expected, expected);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unicode_direction_classifies_latin_hebrew_arabic_and_numbers() {
    let units: Vec<_> = "Aאا1١ ".encode_utf16().collect();
    let mut output = [0; 6];
    assert_eq!(unsafe { GetStringTypeW(2, units.as_ptr(), 6, output.as_mut_ptr()) }, 1);
    assert_eq!(output, [1, 2, 2, 3, 6, 10]);
}

#[test]
fn ansi_character_classification_counts_decoded_units() {
    let mut types = [0xffff; 4];
    let text = "é2\0";
    assert_eq!(unsafe { GetStringTypeA(0x0409, 1, text.as_ptr(), -1, types.as_mut_ptr()) }, 1);
    assert_eq!(types[0] & 0x0102, 0x0102);
    assert_eq!(types[1] & 0x0004, 0x0004);
    assert_eq!(types[2] & 0x0020, 0x0020);
    assert_eq!(types[3], 0xffff);
}

/// `GetStringTypeW` — classify wide characters (`CT_CTYPE1` flags).
pub unsafe extern "win64" fn GetStringTypeW(
    info_type: u32,
    src: *const u16,
    src_len: i32,
    char_type: *mut u16,
) -> i32 {
    if src.is_null() || char_type.is_null() || src_len < -1 || src_len == 0
        || !matches!(info_type, 1 | 2 | 4)
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    if info_type != 1 {
        return unsafe { host_character_type(info_type, src, src_len, char_type) };
    }
    let slice = if src_len < 0 {
        let mut len = 0usize;
        while src.add(len).read() != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(src, len + 1)
    } else {
        std::slice::from_raw_parts(src, src_len as usize)
    };
    for (i, &u) in slice.iter().enumerate() {
        if info_type != 1 {
            #[cfg(target_os = "linux")]
            let flags = if info_type == 2 { bidi_character_type(u) } else { extended_character_type(u) };
            #[cfg(not(target_os = "linux"))]
            let flags = 0;
            unsafe { char_type.add(i).write_unaligned(flags) };
            continue;
        }
        let mut flags = 0u16;
        if let Some(ch) = char::from_u32(u as u32) {
            if ch.is_alphabetic() {
                flags |= 0x0100; // C1_ALPHA
            }
            if ch.is_uppercase() {
                flags |= 0x0001;
            }
            if ch.is_lowercase() {
                flags |= 0x0002;
            }
            if ch.is_ascii_digit() {
                flags |= 0x0004; // C1_DIGIT
            }
            if ch.is_whitespace() {
                flags |= 0x0008; // C1_SPACE
            }
            if ch == '\t' || (ch.is_whitespace() && !matches!(ch, '\r' | '\n' | '\u{000b}' | '\u{000c}' | '\u{0085}' | '\u{2028}' | '\u{2029}')) {
                flags |= 0x0040; // C1_BLANK
            }
            if !ch.is_control() {
                flags |= 0x0200; // C1_DEFINED for ordinary characters
            }
            if ch.is_ascii_punctuation() {
                flags |= 0x0010; // C1_PUNCT
            }
            if ch.is_ascii_control() {
                flags |= 0x0020; // C1_CNTRL
            }
            if ch.is_ascii_hexdigit() {
                flags |= 0x0080; // C1_XDIGIT
            }
        }
        char_type.add(i).write_unaligned(flags);
    }
    1
}

/// `VirtualProtect` — guest pages are mapped writable in phase 1; report `PAGE_READWRITE`.
pub unsafe extern "win64" fn VirtualProtect(
    _address: usize,
    _size: usize,
    _new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let result = linux_virtual_memory::protect(_address, _size, _new_protect, old_protect)
            .or_else(|| linux_virtual_memory::protect_image(_address, _size, _new_protect, old_protect));
        if mead_rt::trace_enabled("MEAD_TRACE_VIRTUAL_MEMORY") {
            rt::log!(format_args!(
                "VirtualProtect(address={_address:#x}, size={_size:#x}, protection={_new_protect:#x}) -> {result:?}"
            ));
        }
        if let Some(result) = result {
            return result;
        }
    }
    if !old_protect.is_null() {
        old_protect.write(0x04); // PAGE_READWRITE
    }
    1
}

#[cfg(target_os = "linux")]
fn readable_regions(maps: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    maps.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        if !fields.next()?.starts_with('r') {
            return None;
        }
        Some((
            usize::from_str_radix(start, 16).ok()?,
            usize::from_str_radix(end, 16).ok()?,
        ))
    })
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsBadReadPtr(address: usize, size: usize) -> i32 {
    if size == 0 {
        return 0;
    }
    let Some(end) = address.checked_add(size) else {
        return 1;
    };
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return 1;
    };
    let mut cursor = address;
    for (start, stop) in readable_regions(&maps) {
        if stop <= cursor {
            continue;
        }
        if start > cursor {
            break;
        }
        if stop >= end {
            return 0;
        }
        cursor = stop;
    }
    1
}

#[cfg(target_os = "linux")]
fn is_bad_string_ptr(address: usize, limit: usize, unit_size: usize) -> i32 {
    use std::os::unix::fs::FileExt;

    if limit == 0 {
        return 0;
    }
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return 1;
    };
    // Read through the kernel so a concurrent unmap cannot fault the runner.
    // Consult the map permissions because /proc/self/mem bypasses protections.
    let Ok(memory) = std::fs::File::open("/proc/self/mem") else {
        return 1;
    };
    let mut chunk = [0u8; 4096];
    let mut cursor = address;
    let mut remaining = limit;
    let mut first_byte = None;
    for (start, stop) in readable_regions(&maps) {
        if stop <= cursor {
            continue;
        }
        if start > cursor {
            break;
        }
        while cursor < stop {
            let bytes_left = remaining.saturating_mul(unit_size) - usize::from(first_byte.is_some());
            let count = bytes_left.min(stop - cursor).min(chunk.len());
            let Ok(bytes) = memory.read_at(&mut chunk[..count], cursor as u64) else {
                return 1;
            };
            if bytes == 0 {
                return 1;
            }
            for &byte in &chunk[..bytes] {
                let zero = if unit_size == 1 {
                    byte == 0
                } else if let Some(first) = first_byte.take() {
                    first == 0 && byte == 0
                } else {
                    first_byte = Some(byte);
                    continue;
                };
                remaining -= 1;
                if zero || remaining == 0 {
                    return 0;
                }
            }
            cursor += bytes;
        }
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsBadStringPtrA(address: usize, limit: usize) -> i32 {
    is_bad_string_ptr(address, limit, 1)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsBadStringPtrW(address: usize, limit: usize) -> i32 {
    is_bad_string_ptr(address, limit, 2)
}

/// `VirtualQuery` — fill a 48-byte x64 `MEMORY_BASIC_INFORMATION` structure.
pub unsafe extern "win64" fn VirtualQuery(address: usize, buffer: *mut u8, length: usize) -> usize {
    const MBI_SIZE: usize = 48;
    if buffer.is_null() || length < MBI_SIZE {
        return 0;
    }
    std::ptr::write_bytes(buffer, 0, MBI_SIZE);
    #[cfg(target_os = "linux")]
    let image = linux_virtual_memory::query_image(address);
    #[cfg(target_os = "linux")]
    if let Some((page, base, initial, size, flags)) = image.or_else(|| linux_virtual_memory::query(address)).or_else(|| {
        let (limit, end) = mead_host::linux::GuestThreadEnvironment::stack_mapping(address)?;
        let page = address & !0xfff;
        Some((page, limit, 4, end - page, 4))
    }) {
        buffer.cast::<usize>().write_unaligned(page);
        buffer.add(0x08).cast::<usize>().write_unaligned(base);
        buffer.add(0x10).cast::<u32>().write_unaligned(initial);
        buffer.add(0x18).cast::<usize>().write_unaligned(size);
        buffer.add(0x20).cast::<u32>().write_unaligned(if flags == 0 { 0x2000 } else { 0x1000 });
        buffer.add(0x24).cast::<u32>().write_unaligned(flags);
        buffer.add(0x28).cast::<u32>().write_unaligned(if image.is_some() { 0x100_0000 } else { 0x20000 }); // MEM_IMAGE or MEM_PRIVATE
        return MBI_SIZE;
    }
    #[cfg(target_os = "linux")]
    if let Some((base, size, protection)) = crate::storage::query_file_view(address) {
        let page = base.max(address & !0xfff);
        buffer.cast::<usize>().write_unaligned(page);
        buffer.add(8).cast::<usize>().write_unaligned(base);
        buffer.add(16).cast::<u32>().write_unaligned(protection);
        buffer.add(24).cast::<usize>().write_unaligned(size - (page - base));
        buffer.add(32).cast::<u32>().write_unaligned(0x1000); // MEM_COMMIT
        buffer.add(36).cast::<u32>().write_unaligned(protection);
        buffer.add(40).cast::<u32>().write_unaligned(0x40000); // MEM_MAPPED
        return MBI_SIZE;
    }
    let page_base = address & !0xFFFusize;
    #[cfg(target_os = "linux")]
    if mead_rt::trace_enabled("MEAD_TRACE_VIRTUAL_MEMORY") {
        rt::log!(format_args!("VirtualQuery({address:#x}): using fallback image page"));
    }
    let alloc_base = (mead_rt::guest_image_base() as usize).max(page_base);
    buffer.cast::<usize>().write_unaligned(page_base); // BaseAddress
    buffer.add(0x08).cast::<usize>().write_unaligned(alloc_base); // AllocationBase
    buffer.add(0x10).cast::<u32>().write_unaligned(0x04); // AllocationProtect = PAGE_READWRITE
    buffer.add(0x18).cast::<usize>().write_unaligned(0x1000); // RegionSize
    buffer.add(0x20).cast::<u32>().write_unaligned(0x1000); // State = MEM_COMMIT
    buffer.add(0x24).cast::<u32>().write_unaligned(0x04); // Protect = PAGE_READWRITE
    buffer.add(0x28).cast::<u32>().write_unaligned(0x100_0000); // Type = MEM_IMAGE
    MBI_SIZE
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn VirtualQueryEx(
    process: usize,
    address: usize,
    buffer: *mut u8,
    length: usize,
) -> usize {
    let pid = GetProcessId(process);
    if pid == 0 {
        return 0;
    }
    if pid != GetCurrentProcessId() {
        rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
        return 0;
    }
    if buffer.is_null() || length < 48 || address > 0x0000_7fff_fffe_ffff {
        rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    unsafe { VirtualQuery(address, buffer, length) }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn virtual_query_reports_live_guest_stack_as_private_memory() {
    let teb = mead_host::linux::GuestThreadEnvironment::new(0x140000000);
    let _guest = teb.activate().unwrap();
    let mut info = [0usize; 6];
    let address = info.as_ptr() as usize;
    assert_eq!(unsafe { VirtualQuery(address, info.as_mut_ptr().cast(), 48) }, 48);
    assert_eq!(info[0], address & !0xfff);
    assert!(info[1] < info[0]);
    assert!(info[3] > 0x1000);
    assert_eq!(info[5] as u32, 0x20000);
    let mut queried = [0usize; 6];
    assert_eq!(
        unsafe { VirtualQueryEx(GetCurrentProcess(), address, queried.as_mut_ptr().cast(), 48) },
        48
    );
    assert_eq!(queried, info);
    assert_eq!(unsafe { VirtualQueryEx(0, address, queried.as_mut_ptr().cast(), 48) }, 0);
    assert_eq!(rt::guest_last_error(), 6);
}

/// `GetSystemInfo` — fill a 48-byte x64 `SYSTEM_INFO` structure.
pub unsafe extern "win64" fn GetSystemInfo(info: *mut u8) {
    if info.is_null() {
        return;
    }
    std::ptr::write_bytes(info, 0, 48);
    info.cast::<u16>().write_unaligned(9); // PROCESSOR_ARCHITECTURE_AMD64
    info.add(0x04).cast::<u32>().write_unaligned(4096); // dwPageSize
    info.add(0x08).cast::<usize>().write_unaligned(0x1_0000); // lpMinimumApplicationAddress
    info.add(0x10)
        .cast::<usize>()
        .write_unaligned(0x0000_7FFF_FFFE_FFFF); // lpMaximumApplicationAddress
    #[cfg(target_os = "linux")]
    let processors = affinity::processor_count(power_status::WIN64_PROCESSOR_COUNT);
    #[cfg(not(target_os = "linux"))]
    let processors = 4u32;
    info.add(0x18).cast::<usize>().write_unaligned((1usize << processors) - 1);
    info.add(0x20).cast::<u32>().write_unaligned(processors);
    info.add(0x24).cast::<u32>().write_unaligned(8664); // dwProcessorType
    info.add(0x28).cast::<u32>().write_unaligned(65536); // dwAllocationGranularity
}

/// `RtlPcToFileHeader` — return the mapped image base when `pc` falls inside the guest image.
pub unsafe extern "win64" fn RtlPcToFileHeader(pc: usize, base_of_image: *mut usize) -> usize {
    let base = mead_rt::guest_image_base() as usize;
    let size = mead_rt::guest_image_size() as usize;
    let resolved = if base != 0 && pc >= base && pc < base + size {
        base
    } else if let Some(dll_base) = find_guest_dll_by_address(pc) {
        dll_base
    } else {
        0
    };
    if !base_of_image.is_null() {
        base_of_image.write(resolved);
    }
    resolved
}

#[cfg(target_os = "linux")]
#[unsafe(naked)]
pub unsafe extern "win64" fn RtlUnwindEx(
    _target_frame: usize, _target_ip: usize, _exception_record: usize, _return_value: usize,
    _context_record: usize, _history_table: usize,
) {
    std::arch::naked_asm!(
        "sub rsp, 0x58",
        "mov [rsp + 0x30], rcx",
        "mov [rsp + 0x38], rdx",
        "mov [rsp + 0x40], r8",
        "mov [rsp + 0x48], r9",
        "mov rcx, [rsp + 0x80]",
        "test rcx, rcx",
        "jz 2f",
        "test rcx, 15",
        "jnz 2f",
        "call {capture}",
        "mov rcx, [rsp + 0x80]",
        "lea rax, [rsp + 0x60]",
        "mov [rcx + 0x98], rax",
        "mov rax, [rsp + 0x58]",
        "mov [rcx + 0xf8], rax",
        "2:",
        "mov [rsp + 0x20], rcx",
        "mov rax, [rsp + 0x88]",
        "mov [rsp + 0x28], rax",
        "mov rcx, [rsp + 0x30]",
        "mov rdx, [rsp + 0x38]",
        "mov r8, [rsp + 0x40]",
        "mov r9, [rsp + 0x48]",
        "call {unwind}",
        "ud2",
        capture = sym RtlCaptureContext,
        unwind = sym unwind_ex_linux,
    );
}

/// Unwind with an internal context record.
#[cfg(target_os = "linux")]
#[unsafe(naked)]
pub unsafe extern "win64" fn RtlUnwind(
    _target_frame: usize, _target_ip: usize, _exception_record: usize, _return_value: usize,
) {
    std::arch::naked_asm!(
        // Shadow space and dispatcher arguments precede the aligned CONTEXT.
        "sub rsp, 0x528",
        "mov [rsp + 0x500], rcx",
        "mov [rsp + 0x508], rdx",
        "mov [rsp + 0x510], r8",
        "mov [rsp + 0x518], r9",
        "lea rcx, [rsp + 0x30]",
        "call {capture}",
        "lea rax, [rsp + 0x530]",
        "mov [rsp + 0xc8], rax",
        "mov rax, [rsp + 0x528]",
        "mov [rsp + 0x128], rax",
        "lea rax, [rsp + 0x30]",
        "mov [rsp + 0x20], rax",
        "mov qword ptr [rsp + 0x28], 0",
        "mov rcx, [rsp + 0x500]",
        "mov rdx, [rsp + 0x508]",
        "mov r8, [rsp + 0x510]",
        "mov r9, [rsp + 0x518]",
        "call {unwind}",
        "ud2",
        capture = sym RtlCaptureContext,
        unwind = sym unwind_ex_linux,
    );
}

#[cfg(windows)]
pub unsafe extern "win64" fn RtlUnwind(
    target_frame: usize, target_ip: usize, exception_record: usize, return_value: usize,
) {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        #[link_name = "RtlUnwind"]
        fn native_unwind(frame: usize, ip: usize, record: usize, value: usize);
    }
    unsafe { native_unwind(target_frame, target_ip, exception_record, return_value) };
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct UnwindDispatcherContext {
    control_pc: usize,
    image_base: usize,
    function_entry: usize,
    frame: usize,
    target_ip: usize,
    context: *mut u8,
    handler: usize,
    handler_data: usize,
    history: *mut u8,
    scope_index: u32,
}

#[cfg(target_os = "linux")]
unsafe extern "win64" fn unwind_ex_linux(
    target_frame: usize, target_ip: usize, record: *mut RaisedException64, return_value: usize,
    context: *mut u8, history: *mut u8,
) -> ! {
    const INVALID_TARGET: u32 = 0xc000_0029;
    const INVALID_DISPOSITION: u32 = 0xc000_0026;
    const UNWINDING: u32 = 2;
    const TARGET_UNWIND: u32 = 0x20;
    const STATUS_UNWIND: u32 = 0xc000_0027;
    #[repr(align(16))]
    struct Context([u8; 0x4d0]);
    fn fail(code: u32) -> ! {
        unsafe { RaiseException(code, 1, 0, 0) };
        std::process::abort()
    }
    if context.is_null() || context as usize & 15 != 0 || target_frame == 0 || target_ip == 0 {
        fail(INVALID_TARGET);
    }
    let rsp = |context: *const u8| unsafe { context.add(0x98).cast::<usize>().read_unaligned() };
    let rip = |context: *const u8| unsafe { context.add(0xf8).cast::<usize>().read_unaligned() };
    let Some(stack) = crate::msvcrt::linux_eh::stack_mapping(rsp(context)) else {
        fail(INVALID_TARGET);
    };
    if !stack.contains(&target_frame) || target_frame < rsp(context) {
        fail(INVALID_TARGET);
    }
    let mut local = RaisedException64 {
        code: STATUS_UNWIND, flags: 0, nested: 0, address: rip(context),
        count: 0, alignment: 0, information: [0; 15],
    };
    let record = if record.is_null() { &mut local } else { unsafe { &mut *record } };
    record.flags |= UNWINDING;
    let mut caller = Context([0; 0x4d0]);
    for _ in 0..1024 {
        let sp = rsp(context);
        let pc = rip(context);
        if pc == 0 { break }
        if pc == std::ptr::addr_of!(mead_consolidation_return) as usize {
            if sp < stack.start || sp.checked_add(56).is_none_or(|end| end > stack.end) {
                break;
            }
            let saved = unsafe { ((sp + 48) as *const *const u8).read_unaligned() };
            if saved.is_null() || rsp(saved) <= sp {
                break;
            }
            unsafe { std::ptr::copy(saved, context, caller.0.len()) };
            continue;
        }
        let mut base = 0;
        let entry = RtlLookupFunctionEntry(pc as u64, &mut base, history) as usize;
        let next = caller.0.as_mut_ptr();
        unsafe { std::ptr::copy_nonoverlapping(context, next, caller.0.len()) };
        let (handler, data, frame) = if entry == 0 {
            if sp.checked_add(8).is_none_or(|end| end > stack.end) || sp < stack.start { break }
            unsafe {
                let return_pc = (sp as *const usize).read_unaligned();
                next.add(0xf8).cast::<usize>().write_unaligned(return_pc);
                next.add(0x98).cast::<usize>().write_unaligned(sp + 8);
            }
            (0, 0, sp)
        } else {
            let Some(result) = (unsafe { crate::msvcrt::linux_eh::virtual_unwind(
                2, base as usize, pc, entry, next, std::ptr::null_mut(),
            ) }) else { break };
            result
        };
        let mut dispatcher = UnwindDispatcherContext {
            control_pc: pc, image_base: base as usize, function_entry: entry, frame, target_ip,
            context, handler, handler_data: data, history, scope_index: 0,
        };
        let mut collisions = 0;
        loop {
            let frame = dispatcher.frame;
            if frame > target_frame || !stack.contains(&frame) || !stack.contains(&rsp(context))
                || rsp(next) <= rsp(context) || rsp(next) > stack.end
            {
                fail(INVALID_TARGET);
            }
            record.flags &= !TARGET_UNWIND;
            if frame == target_frame {
                record.flags |= TARGET_UNWIND;
            }
            if dispatcher.handler == 0 {
                break;
            }
            let handler: unsafe extern "win64" fn(*mut RaisedException64, usize, *mut u8, *mut UnwindDispatcherContext) -> i32 =
                unsafe { std::mem::transmute(dispatcher.handler) };
            match unsafe { handler(record, frame, context, &mut dispatcher) } {
                1 => {
                    record.flags &= !0x40; // EXCEPTION_COLLIDED_UNWIND
                    break;
                }
                3 if collisions < 64 && !dispatcher.context.is_null() => {
                    collisions += 1;
                    unsafe { std::ptr::copy(dispatcher.context, context, caller.0.len()) };
                    dispatcher.context = context;
                    unsafe { std::ptr::copy_nonoverlapping(context, next, caller.0.len()) };
                    if unsafe { crate::msvcrt::linux_eh::virtual_unwind(
                        0, dispatcher.image_base, dispatcher.control_pc, dispatcher.function_entry,
                        next, std::ptr::null_mut(),
                    ) }.is_none() {
                        fail(INVALID_TARGET);
                    }
                    record.flags |= 0x40; // EXCEPTION_COLLIDED_UNWIND
                }
                _ => fail(INVALID_DISPOSITION),
            }
        }
        let frame = dispatcher.frame;
        if frame == target_frame {
            unsafe {
                context.add(0x78).cast::<usize>().write_unaligned(return_value);
                if record.code != 0x8000_0029 {
                    context.add(0xf8).cast::<usize>().write_unaligned(target_ip);
                }
                RtlRestoreContext(context, (record as *mut RaisedException64).cast())
            }
        }
        unsafe { std::ptr::copy_nonoverlapping(next, context, caller.0.len()) };
    }
    fail(INVALID_TARGET);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_unwind_entry_points_transfer_to_the_target_and_set_rax() {
    #[repr(align(16))]
    struct Context([u8; 0x4d0]);
    let mut context = Context([0; 0x4d0]);
    for unwind in [RtlUnwind as *const (), RtlUnwindEx as *const ()] {
        let result: usize;
        unsafe {
            std::arch::asm!(
                "sub rsp, 48",
                "mov [rsp + 32], rcx",
                "mov qword ptr [rsp + 40], 0",
                "mov rcx, rsp",
                "lea rdx, [rip + 2f]",
                "xor r8d, r8d",
                "mov r9d, 24680",
                "call r10",
                "ud2",
                "2:",
                "add rsp, 48",
                in("r10") unwind,
                in("rcx") context.0.as_mut_ptr(),
                lateout("rax") result,
                clobber_abi("win64"),
            );
        }
        assert_eq!(result, 24680);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_unwind_ex_retries_a_collided_termination_handler_before_resuming() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static OBSERVED_FLAGS: AtomicU32 = AtomicU32::new(0);
    unsafe extern "win64" fn handler(
        record: *mut RaisedException64, _: usize, _: *mut u8, dispatcher: *mut UnwindDispatcherContext,
    ) -> i32 {
        if unsafe { (*dispatcher).control_pc - (*dispatcher).image_base } == 35 {
            let flags = unsafe { (*record).flags };
            OBSERVED_FLAGS.fetch_or(flags, Ordering::Relaxed);
            if flags & 0x40 == 0 {
                return 3; // ExceptionCollidedUnwind
            }
        }
        1
    }

    let mut mapping = mead_host::linux::ExecutableMapping::allocate(4096, 0).unwrap();
    let base = mapping.base();
    let mut code = vec![
        0x48, 0x83, 0xec, 0x38,             // sub rsp, 56
        0x4c, 0x89, 0x44, 0x24, 0x20,       // mov [rsp + 32], r8
        0x45, 0x31, 0xc0,                   // xor r8d, r8d
        0x4c, 0x89, 0x44, 0x24, 0x28,       // mov [rsp + 40], r8
        0x41, 0xb9, 0x68, 0x24, 0, 0,       // mov r9d, 0x2468
        0x48, 0xb8,                         // mov rax, RtlUnwindEx
    ];
    code.extend_from_slice(&(RtlUnwindEx as *const () as usize).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0, 0x0f, 0x0b]); // call rax; ud2
    let mut thunk = vec![0x48, 0xb8];
    thunk.extend_from_slice(&(handler as *const () as usize).to_le_bytes());
    thunk.extend_from_slice(&[0xff, 0xe0]); // jmp rax
    let function = [0u32, code.len() as u32, 128];
    unsafe {
        let ptr = mapping.as_mut_ptr();
        std::ptr::copy_nonoverlapping(code.as_ptr(), ptr, code.len());
        std::ptr::copy_nonoverlapping(thunk.as_ptr(), ptr.add(64), thunk.len());
        ptr.add(128).cast::<[u8; 8]>().write([0x11, 4, 1, 0, 4, 0x62, 0, 0]);
        ptr.add(136).cast::<u32>().write(64);
        assert_eq!(crate::ntdll_unwind::RtlAddFunctionTable(function.as_ptr() as usize, 1, base), 1);
    }

    #[repr(align(16))]
    struct Context([u8; 0x4d0]);
    let mut context = Context([0; 0x4d0]);
    let result: usize;
    unsafe {
        std::arch::asm!(
            "sub rsp, 32",
            "mov rcx, rsp",
            "lea rdx, [rip + 2f]",
            "call rax",
            "ud2",
            "2:",
            "add rsp, 32",
            in("r8") context.0.as_mut_ptr(),
            inlateout("rax") base as usize => result,
            clobber_abi("win64"),
        );
    }
    assert_eq!(crate::ntdll_unwind::RtlDeleteFunctionTable(function.as_ptr() as usize), 1);
    assert_eq!(result, 0x2468);
    assert_eq!(OBSERVED_FLAGS.load(Ordering::Relaxed), 0x42);
}

/// Unwind through the native exception dispatcher on Windows.
#[cfg(not(target_os = "linux"))]
pub extern "win64" fn RtlUnwindEx(
    _target_frame: usize,
    _target_ip: usize,
    _exception_record: usize,
    _return_value: usize,
    _context_record: usize,
    _history_table: usize,
) {
    #[cfg(windows)]
    {
        #[link(name = "ntdll")]
        unsafe extern "system" {
            #[link_name = "RtlUnwindEx"]
            fn native_unwind(frame: usize, ip: usize, record: usize, value: usize,
                context: usize, history: usize);
        }
        unsafe { native_unwind(_target_frame, _target_ip, _exception_record, _return_value,
            _context_record, _history_table) };
        refresh_guest_static_tls_after_host_call();
    }
    #[cfg(not(windows))]
    rt::log!(format_args!("RtlUnwindEx called"));
}

/// Terminate without calling guest exception handlers or running guest cleanup.
pub unsafe extern "win64" fn RaiseFailFastException(
    record: *const u8, context: *const u8, flags: u32,
) -> ! {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "RaiseFailFastException"]
            fn native_fail_fast(record: *const u8, context: *const u8, flags: u32) -> !;
        }
        unsafe { native_fail_fast(record, context, flags) }
    }
    #[cfg(not(windows))]
    {
        let _ = (context, flags);
        let status = if record.is_null() {
            0xc000_0602
        } else {
            unsafe { record.cast::<u32>().read_unaligned() }
        };
        rt::log!(format_args!("RaiseFailFastException(status={status:#010x})"));
        rt::set_guest_exit_code(i64::from(status));
        std::process::exit(status as i32);
    }
}

/// Raise a software exception with the original Win64 caller context.
#[unsafe(naked)]
pub unsafe extern "win64" fn RaiseException(_code: u32, _flags: u32, _count: u32, _arguments: usize) {
    std::arch::naked_asm!(
        "lea rsp, [rsp - 0x528]",
        "mov [rsp + 0x4f0], rcx",
        "lea rcx, [rsp + 0x20]",
        "call {capture}",
        "mov rcx, [rsp + 0x4f0]",
        "mov [rsp + 0xa0], rcx", // CONTEXT.Rcx
        "mov rax, [rsp + 0x528]",
        "mov [rsp + 0x118], rax", // CONTEXT.Rip
        "lea rax, [rsp + 0x530]",
        "mov [rsp + 0xb8], rax", // CONTEXT.Rsp
        "lea rcx, [rsp + 0x20]",
        "call {dispatch}",
        "test eax, eax",
        "jz 2f",
        "lea rcx, [rsp + 0x20]",
        "jmp {restore}",
        "2:",
        "add rsp, 0x528",
        "ret",
        capture = sym RtlCaptureContext,
        dispatch = sym dispatch_raised_exception64,
        restore = sym restore_context64,
    );
}

#[unsafe(naked)]
unsafe extern "win64" fn restore_context64(_context: *const u8) -> ! {
    std::arch::naked_asm!(
        "mov r11, rcx",
        "test dword ptr [r11 + 0x30], 8",
        "jz 2f",
        "fxrstor [r11 + 0x100]",
        "2:",
        "mov eax, [r11 + 0x44]",
        // Restore arithmetic flags and DF, while the native transition
        // keeps trap and privileged flags clear.
        "and eax, 0xcd5",
        "or eax, 0x202",
        "push rax",
        "popfq",
        "mov rsp, [r11 + 0x98]",
        "push qword ptr [r11 + 0xf8]",
        "mov rax, [r11 + 0x78]",
        "mov rcx, [r11 + 0x80]",
        "mov rdx, [r11 + 0x88]",
        "mov rbx, [r11 + 0x90]",
        "mov rbp, [r11 + 0xa0]",
        "mov rsi, [r11 + 0xa8]",
        "mov rdi, [r11 + 0xb0]",
        "mov r8, [r11 + 0xb8]",
        "mov r9, [r11 + 0xc0]",
        "mov r10, [r11 + 0xc8]",
        "mov r12, [r11 + 0xd8]",
        "mov r13, [r11 + 0xe0]",
        "mov r14, [r11 + 0xe8]",
        "mov r15, [r11 + 0xf0]",
        "mov r11, [r11 + 0xd0]",
        "ret",
    );
}

#[cfg(target_os = "linux")]
unsafe extern "win64" {
    static mead_consolidation_return: u8;
}

// The saved CONTEXT is a synthetic caller for unwinds started inside the callback.
#[cfg(target_os = "linux")]
#[unsafe(naked)]
unsafe extern "win64" fn call_consolidation(
    _context: *mut u8, _callback: usize, _record: *const u8,
) -> usize {
    std::arch::naked_asm!(
        "sub rsp, 56",
        // Keep the saved CONTEXT beyond the shadow space and two stack arguments.
        "mov [rsp + 48], rcx",
        "mov rcx, r8",
        "call rdx",
        ".globl mead_consolidation_return",
        ".hidden mead_consolidation_return",
        "mead_consolidation_return:",
        "add rsp, 56",
        "ret",
    );
}

/// Restore a captured x64 context, optionally applying CRT long-jump state.
pub unsafe extern "win64" fn RtlRestoreContext(context: *mut u8, record: *const u8) -> ! {
    if !record.is_null() {
        let record_address = record.cast::<RaisedException64>();
        let record = unsafe { record_address.read_unaligned() };
        if record.count != 0 && record.information[0] != 0 {
            match record.code {
                0x8000_0026 => unsafe { apply_jump_buffer64(context, record.information[0] as *const u8) },
                0x8000_0029 => {
                    #[cfg(target_os = "linux")]
                    unsafe {
                        let ip = call_consolidation(context, record.information[0], record_address.cast());
                        context.add(0xf8).cast::<usize>().write_unaligned(ip);
                    }
                    #[cfg(windows)]
                    {
                        #[link(name = "ntdll")]
                        unsafe extern "system" {
                            #[link_name = "RtlRestoreContext"]
                            fn native_restore(context: *mut u8, record: *const RaisedException64) -> !;
                        }
                        unsafe { native_restore(context, record_address) };
                    }
                    #[cfg(not(any(target_os = "linux", windows)))]
                    std::process::abort();
                }
                _ => {}
            }
        }
    }
    unsafe { restore_context64(context) }
}

pub unsafe extern "win64" fn NtContinue(context: *const u8, test_alert: u8) -> i32 {
    if context.is_null() {
        return 0xc000_0005u32 as i32; // STATUS_ACCESS_VIOLATION
    }
    if (context as usize) & 15 != 0 {
        return 0x8000_0002u32 as i32; // STATUS_DATATYPE_MISALIGNMENT
    }
    let flags = unsafe { context.add(0x30).cast::<u32>().read_unaligned() };
    const CONTEXT_CONTROL_INTEGER: u32 = 0x0010_0003;
    if flags & CONTEXT_CONTROL_INTEGER != CONTEXT_CONTROL_INTEGER
        || unsafe { context.add(0x98).cast::<u64>().read_unaligned() } == 0
        || unsafe { context.add(0xf8).cast::<u64>().read_unaligned() } == 0
    {
        return crate::ntdll::STATUS_INVALID_PARAMETER;
    }
    #[cfg(target_os = "linux")]
    if test_alert != 0 {
        linux_apc::NtTestAlert();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = test_alert;
    unsafe { restore_context64(context) }
}

unsafe fn apply_jump_buffer64(context: *mut u8, buffer: *const u8) {
    use std::ptr;
    const NONVOLATILE: [(usize, usize); 10] = [
        (0x90, 0x08), // RBX
        (0x98, 0x10), // RSP
        (0xa0, 0x18), // RBP
        (0xa8, 0x20), // RSI
        (0xb0, 0x28), // RDI
        (0xd8, 0x30), // R12
        (0xe0, 0x38), // R13
        (0xe8, 0x40), // R14
        (0xf0, 0x48), // R15
        (0xf8, 0x50), // RIP
    ];
    unsafe {
        for (destination, source) in NONVOLATILE {
            let value = buffer.add(source).cast::<u64>().read_unaligned();
            context.add(destination).cast::<u64>().write_unaligned(value);
        }
        let mxcsr = buffer.add(0x58).cast::<u32>().read_unaligned();
        let control = buffer.add(0x5c).cast::<u16>().read_unaligned();
        context.add(0x34).cast::<u32>().write_unaligned(mxcsr);
        context.add(0x118).cast::<u32>().write_unaligned(mxcsr);
        context.add(0x100).cast::<u16>().write_unaligned(control);
        ptr::copy_nonoverlapping(buffer.add(0x60), context.add(0x200), 10 * 16);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rtl_restore_context_uses_the_consolidation_callback_continuation() {
    unsafe extern "win64" fn callback(record: *const RaisedException64) -> usize {
        unsafe { (*record).information[1] }
    }

    #[unsafe(naked)]
    unsafe extern "win64" fn nested_callback(_record: *const RaisedException64) -> usize {
        std::arch::naked_asm!(
            "mov rdx, [rcx + 40]",
            "mov rax, [rcx + 56]",
            "mov [rsp + 40], rax",
            "mov qword ptr [rsp + 48], 0",
            "mov rcx, [rcx + 48]",
            "xor r8d, r8d",
            "mov r9d, 23456",
            "jmp {unwind}",
            unwind = sym RtlUnwindEx,
        );
    }

    #[repr(align(16))]
    struct Context([u8; 0x4d0]);
    let mut context = Context([0; 0x4d0]);
    let mut nested_context = Context([0; 0x4d0]);
    for (handler, expected) in [
        (callback as *const () as usize, 12345),
        (nested_callback as *const () as usize, 23456),
    ] {
        let mut record = RaisedException64 {
            code: 0x8000_0029, flags: 0, nested: 0, address: 0, count: 4, alignment: 0,
            information: [0; 15],
        };
        record.information[0] = handler;
        record.information[3] = nested_context.0.as_mut_ptr() as usize;
        let result: usize;
        unsafe {
            std::arch::asm!(
                "sub rsp, 48",
                "mov [rsp + 32], rcx",
                "mov [rsp + 40], rdx",
                "call {capture}",
                "mov rcx, [rsp + 32]",
                "mov rdx, [rsp + 40]",
                "lea rax, [rip + 2f]",
                "mov [rdx + 40], rax",
                "mov [rdx + 48], rsp",
                "mov qword ptr [rcx + 0x78], 12345",
                "call {restore}",
                "ud2",
                "2:",
                "add rsp, 48",
                capture = sym RtlCaptureContext,
                restore = sym RtlRestoreContext,
                in("rcx") context.0.as_mut_ptr(),
                in("rdx") &mut record,
                lateout("rax") result,
                clobber_abi("win64"),
            );
        }
        assert_eq!(result, expected);
    }
}

#[test]
fn rtl_restore_context_resumes_at_saved_instruction_and_stack() {
    #[repr(align(16))]
    struct Context([u8; 0x4d0]);
    let mut context = Context([0; 0x4d0]);
    let result: usize;
    unsafe {
        std::arch::asm!(
            "sub rsp, 48",
            "mov [rsp + 32], rcx",
            "call {capture}",
            "mov rcx, [rsp + 32]",
            "lea rax, [rip + 2f]",
            "mov [rcx + 0xf8], rax",
            "mov qword ptr [rcx + 0x78], 12345",
            "xor edx, edx",
            "call {restore}",
            "ud2",
            "2:",
            "add rsp, 48",
            capture = sym RtlCaptureContext,
            restore = sym RtlRestoreContext,
            in("rcx") context.0.as_mut_ptr(),
            lateout("rax") result,
            clobber_abi("win64"),
        );
    }
    assert_eq!(result, 12345);
}

#[test]
fn nt_continue_resumes_a_captured_win64_context() {
    #[repr(align(16))]
    struct Context([u8; 0x4d0]);
    let mut context = Context([0; 0x4d0]);
    let result: usize;
    unsafe {
        assert_eq!(NtContinue(std::ptr::null(), 0), 0xc000_0005u32 as i32);
        assert_eq!(NtContinue(context.0.as_ptr(), 0), crate::ntdll::STATUS_INVALID_PARAMETER);
        std::arch::asm!(
            "sub rsp, 48",
            "mov [rsp + 32], rcx",
            "call {capture}",
            "mov rcx, [rsp + 32]",
            "lea rax, [rip + 2f]",
            "mov [rcx + 0xf8], rax",
            "mov qword ptr [rcx + 0x78], 4321",
            "xor edx, edx",
            "call {resume}",
            "ud2",
            "2:",
            "add rsp, 48",
            capture = sym RtlCaptureContext,
            resume = sym NtContinue,
            in("rcx") context.0.as_mut_ptr(),
            lateout("rax") result,
            clobber_abi("win64"),
        );
    }
    assert_eq!(result, 4321);
}

#[repr(C)]
struct RaisedException64 {
    code: u32,
    flags: u32,
    nested: usize,
    address: usize,
    count: u32,
    alignment: u32,
    information: [usize; 15],
}

#[repr(C)]
struct RaisedExceptionPointers64 {
    record: *mut RaisedException64,
    context: *mut u8,
}

unsafe extern "win64" fn dispatch_raised_exception64(context: *mut u8) -> i32 {
    let get = |offset: usize| unsafe { context.add(offset).cast::<usize>().read_unaligned() };
    let code = get(0x80) as u32 & !0x1000_0000;
    let flags = get(0x88) as u32 & 1;
    let argument_pointer = get(0xc0) as *const usize;
    let count = if argument_pointer.is_null() { 0 } else { (get(0xb8) as u32).min(15) };
    let mut record = RaisedException64 {
        code, flags, nested: 0, address: get(0xf8), count, alignment: 0, information: [0; 15],
    };
    let handlers = vectored_exception_handlers();
    if !handlers.is_empty() {
        for index in 0..count as usize {
            record.information[index] = unsafe { argument_pointer.add(index).read_unaligned() };
        }
        // Initialize fields outside the subset saved by RtlCaptureContext.
        unsafe {
            context.write_bytes(0, 0x30);
            context.add(0x48).write_bytes(0, 0x30);
            context.add(0x300).write_bytes(0, 0x1d0);
        }
        let mut pointers = RaisedExceptionPointers64 { record: &mut record, context };
        for handler in handlers {
            let handler: unsafe extern "win64" fn(*mut RaisedExceptionPointers64) -> i32 =
                unsafe { std::mem::transmute(handler) };
            if unsafe { handler(&mut pointers) } == -1 {
                if flags == 0 {
                    for continuation in vectored_continue_handlers() {
                        let continuation: unsafe extern "win64" fn(*mut RaisedExceptionPointers64) -> i32 =
                            unsafe { std::mem::transmute(continuation) };
                        if unsafe { continuation(&mut pointers) } == -1 {
                            break;
                        }
                    }
                    return 1;
                }
                break;
            }
        }
    }
    rt::log!(format_args!("RaiseException(code=0x{code:08X}, flags=0x{flags:X})"));
    0
}

#[test]
fn win64_raised_exception_dispatch_restores_handler_register_changes() {
    const CODE: u32 = 0xe145_6789;
    unsafe extern "win64" fn handler(pointers: *mut RaisedExceptionPointers64) -> i32 {
        let pointers = unsafe { &*pointers };
        let record = unsafe { &*pointers.record };
        if record.code != CODE || record.count != 1 || record.information[0] != 73 || record.address == 0 {
            return 0;
        }
        unsafe { pointers.context.add(0x78).cast::<u64>().write_unaligned(0x1234_abcd) };
        -1
    }
    unsafe extern "win64" fn continuation(pointers: *mut RaisedExceptionPointers64) -> i32 {
        let context = unsafe { (*pointers).context.add(0x78).cast::<u64>() };
        let previous = unsafe { context.read_unaligned() };
        if previous == 0x1234_abcd {
            unsafe { context.write_unaligned(0x1234_abce) };
        }
        0
    }
    let registration = AddVectoredExceptionHandler(1, handler as *const () as usize);
    let continued = AddVectoredContinueHandler(0, continuation as *const () as usize);
    assert_eq!(RemoveVectoredExceptionHandler(continued), 0);
    let arguments = [73usize];
    let result: usize;
    unsafe {
        std::arch::asm!(
            "sub rsp, 32",
            "call {raise}",
            "add rsp, 32",
            raise = sym RaiseException,
            in("rcx") CODE,
            in("rdx") 0usize,
            in("r8") 1usize,
            in("r9") arguments.as_ptr(),
            lateout("rax") result,
            clobber_abi("win64"),
        );
    }
    assert_eq!(RemoveVectoredExceptionHandler(registration), 1);
    assert_eq!(RemoveVectoredContinueHandler(continued), 1);
    assert_eq!(result, 0x1234_abce);
}

/// `ResolveDelayLoadedAPI` — resolve a delay-loaded import descriptor entry on first call.
pub unsafe extern "win64" fn ResolveDelayLoadedAPI(
    parent_module_base: usize,
    delay_descriptor: *const u8,
    _failure_dll_hook: usize,
    _failure_system_hook: usize,
    thunk_address: *mut usize,
    _flags: u32,
) -> usize {
    if parent_module_base == 0 || delay_descriptor.is_null() || thunk_address.is_null() {
        return 0;
    }
    let iat_rva = unsafe { delay_descriptor.add(12).cast::<u32>().read_unaligned() } as usize;
    let int_rva = unsafe { delay_descriptor.add(16).cast::<u32>().read_unaligned() } as usize;
    let iat_base = parent_module_base + iat_rva;
    let thunk_addr = thunk_address as usize;
    if thunk_addr < iat_base {
        return 0;
    }
    let index = (thunk_addr - iat_base) / 8;
    let int_entry =
        unsafe { ((parent_module_base + int_rva + index * 8) as *const u64).read_unaligned() };
    if int_entry == 0 || (int_entry & (1u64 << 63)) != 0 {
        return 0;
    }
    let name_ptr = (parent_module_base + (int_entry as u32 as usize) + 2) as *const u8;
    let symbol = unsafe { ms_string(name_ptr) };
    let resolved = crate::resolve_function(&symbol).unwrap_or(0);
    if resolved != 0 {
        unsafe { thunk_address.write(resolved) };
    }
    rt::log!(format_args!(
        "ResolveDelayLoadedAPI({symbol:?}) -> 0x{resolved:X}"
    ));
    resolved
}


#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetNativeSystemInfo(info: *mut u8) {
    unsafe { GetSystemInfo(info) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn AreFileApisANSI() -> i32 {
    i32::from(FILE_APIS_ANSI.load(std::sync::atomic::Ordering::Relaxed))
}

#[cfg(test)]
#[test]
fn file_api_encoding_mode_is_shared_between_guest_threads() {
    assert_eq!(AreFileApisANSI(), 1);
    std::thread::spawn(|| SetFileApisToOEM()).join().unwrap();
    let oem_mode = AreFileApisANSI();
    SetFileApisToANSI();
    assert_eq!(oem_mode, 0);
    assert_eq!(AreFileApisANSI(), 1);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetSystemTimePreciseAsFileTime(output: *mut u64) {
    if !output.is_null() {
        unsafe { output.write_unaligned(guest_filetime_now()) };
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RtlGetNtVersionNumbers(major: *mut u32, minor: *mut u32, build: *mut u32) {
    let version = GetVersion();
    for (output, value) in [(major, version & 255), (minor, version >> 8 & 255), (build, 0xf000_0000 | version >> 16)] {
        if !output.is_null() { unsafe { output.write_unaligned(value) }; }
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetProductInfo(major: u32, minor: u32, sp_major: u32, sp_minor: u32, product: *mut u32) -> i32 {
    i32::from(unsafe { crate::ntdll::RtlGetProductInfo(major, minor, sp_major, sp_minor, product) })
}

mod power_status;
pub use power_status::GetSystemPowerStatus;
#[cfg(target_os = "linux")]
pub use power_status::{CallNtPowerInformation, CallNtPowerInformation32, GetPwrCapabilities, IsPwrHibernateAllowed, IsPwrShutdownAllowed, IsPwrSuspendAllowed, PowerDeterminePlatformRole, PowerDeterminePlatformRoleEx, SetThreadExecutionState, x86_processor_count};

#[cfg(target_os = "linux")]
pub(crate) mod linux_nls;
#[cfg(target_os = "linux")]
pub use linux_nls::{enum_geo_id, enum_geo_name, EnumSystemGeoID, EnumSystemGeoNames, GetUserGeoID, GetUserDefaultGeoName, GetGeoInfoA, GetGeoInfoW, GetGeoInfoEx, GetCurrencyFormatA, GetCurrencyFormatW, GetCurrencyFormatEx, GetNumberFormatA, GetNumberFormatW, GetNumberFormatEx, number_format, GetDateFormatEx, GetTimeFormatEx, enum_date_time_pattern, enum_date_time_pattern_by_name, EnumDateFormatsA, EnumDateFormatsW, EnumDateFormatsExA, EnumDateFormatsExW, EnumDateFormatsExEx, EnumTimeFormatsA, EnumTimeFormatsW, EnumTimeFormatsEx, enum_calendar_value, enum_calendar_value_by_name, EnumCalendarInfoExA, EnumCalendarInfoExW, EnumCalendarInfoExEx, GetCalendarInfoA, GetCalendarInfoW, GetCalendarInfoEx, EnumCalendarInfoA, EnumCalendarInfoW, enum_ui_language_name, EnumUILanguagesA, EnumUILanguagesW, enum_system_lcid_names, enum_system_locale_name, EnumSystemLocalesA, EnumSystemLocalesW, GetStringTypeExW, GetSystemDefaultLocaleName, ResolveLocaleName, GetUserDefaultLocaleName, IsValidLocaleName, LCIDToLocaleName, LocaleNameToLCID, GetLocaleInfoEx};

static RESTART_SETTINGS: std::sync::Mutex<Option<(Vec<u16>, u32)>> = std::sync::Mutex::new(None);

pub unsafe extern "win64" fn RegisterApplicationRestart(command: *const u16, flags: u32) -> i32 {
    let command: Vec<_> = unsafe { rt::wide_to_string(command) }.unwrap_or_default().encode_utf16().chain([0]).collect();
    if command.len() > 1024 || flags & !15 != 0 { return 0x8007_0057u32 as i32; }
    *RESTART_SETTINGS.lock().unwrap() = Some((command, flags));
    0
}

pub extern "win64" fn UnregisterApplicationRestart() -> i32 {
    RESTART_SETTINGS.lock().unwrap().take();
    0
}

pub unsafe extern "win64" fn GetApplicationRestartSettings(
    process: usize, command: *mut u16, length: *mut u32, flags: *mut u32,
) -> i32 {
    if process != GetCurrentProcess() { return 0x8007_0006u32 as i32; }
    if length.is_null() { return 0x8007_0057u32 as i32; }
    let state = RESTART_SETTINGS.lock().unwrap();
    let Some((stored, options)) = state.as_ref() else { return 0x8007_0490u32 as i32; };
    let capacity = unsafe { length.read_unaligned() };
    unsafe { length.write_unaligned(stored.len() as u32) };
    if !flags.is_null() { unsafe { flags.write_unaligned(*options) }; }
    if command.is_null() { return 0; }
    if (capacity as usize) < stored.len() { return 0x8007_007au32 as i32; }
    unsafe { std::ptr::copy_nonoverlapping(stored.as_ptr(), command, stored.len()) };
    0
}

#[cfg(test)]
#[test]
fn application_restart_registration_round_trips_and_unregisters() {
    let command: Vec<_> = "--restore".encode_utf16().chain([0]).collect();
    let mut output = [0xffff; 16];
    let mut length = 1;
    let mut flags = 0;
    let process = GetCurrentProcess();
    unsafe {
        assert_eq!(RegisterApplicationRestart(command.as_ptr(), 3), 0);
        assert_eq!(RegisterApplicationRestart(command.as_ptr(), 16) as u32, 0x8007_0057);
        assert_eq!(GetApplicationRestartSettings(process, output.as_mut_ptr(), &mut length, &mut flags) as u32, 0x8007_007a);
        assert_eq!(length as usize, command.len());
        assert_eq!(output[0], 0xffff);
        assert_eq!(GetApplicationRestartSettings(process, output.as_mut_ptr(), &mut length, &mut flags), 0);
        assert_eq!(&output[..length as usize], command.as_slice());
        assert_eq!(flags, 3);
        assert_eq!(UnregisterApplicationRestart(), 0);
        assert_eq!(GetApplicationRestartSettings(process, output.as_mut_ptr(), &mut length, &mut flags) as u32, 0x8007_0490);
    }
}

#[cfg(target_os = "linux")]
mod process_memory;
#[cfg(target_os = "linux")]
pub use process_memory::{GetPerformanceInfo, GetPerformanceInfo32, GetProcessIoCounters, GetProcessMemoryInfo, GetProcessMemoryInfo32};
#[cfg(target_os = "linux")]
pub(crate) use process_memory::write_vm_counters;

#[cfg(target_os = "linux")]
pub(crate) fn linux_memory_bytes(info: &str, field: &str) -> u64 {
    info.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name != field {
                return None;
            }
            value.split_whitespace().next()?.parse::<u64>().ok()
        })
        .unwrap_or(0)
        .saturating_mul(1024)
}

#[cfg(target_os = "linux")]
fn linux_physical_memory(info: &str) -> Option<(u64, u64)> {
    let total = linux_memory_bytes(info, "MemTotal");
    if total == 0 {
        return None;
    }
    let available = linux_memory_bytes(info, "MemAvailable").min(total);
    Some((total, available))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetNumaAvailableMemoryNodeEx(node: u16, available: *mut u64) -> i32 {
    if node != 0 || available.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let memory = std::fs::read_to_string("/proc/meminfo").ok();
    let Some((_, bytes)) = memory.as_deref().and_then(linux_physical_memory) else {
        rt::set_guest_last_error(31);
        return 0;
    };
    unsafe { available.write_unaligned(bytes) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetNumaAvailableMemoryNode(node: u8, available: *mut u64) -> i32 {
    unsafe { GetNumaAvailableMemoryNodeEx(u16::from(node), available) }
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetNumaAvailableMemoryNode(node: u8, available: *mut u64) -> i32 {
    if available.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_numa_available_memory(node, available) })
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetNumaAvailableMemoryNodeEx(node: u16, available: *mut u64) -> i32 {
    if available.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    host_bool_result(unsafe { host_get_numa_available_memory_ex(node, available) })
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn numa_available_memory_reads_the_virtual_node() {
    assert_eq!(linux_physical_memory("MemTotal: 10 kB\nMemAvailable: 12 kB"), Some((10240, 10240)));
    assert_eq!(linux_physical_memory("MemAvailable: 10 kB"), None);
    let mut bytes = u64::MAX;
    assert_eq!(unsafe { GetNumaAvailableMemoryNodeEx(1, &mut bytes) }, 0);
    assert_eq!(rt::guest_last_error(), 87);
    assert_eq!(bytes, u64::MAX);
    assert_eq!(unsafe { GetNumaAvailableMemoryNode(0, &mut bytes) }, 1);
    assert_ne!(bytes, u64::MAX);
}

#[cfg(target_os = "linux")]
pub const X86_MAX_APPLICATION_ADDRESS: u32 = 0x7ffe_ffff;

#[cfg(target_os = "linux")]
const MIN_APPLICATION_ADDRESS: u64 = 0x1_0000;

#[cfg(target_os = "linux")]
fn available_address_space(maps: &str, start: u64, end: u64) -> u64 {
    let mut occupied_until = start;
    let mut available = 0;
    for (low, high) in maps.lines().filter_map(|line| {
        let (low, high) = line.split_ascii_whitespace().next()?.split_once('-')?;
        Some((u64::from_str_radix(low, 16).ok()?, u64::from_str_radix(high, 16).ok()?))
    }) {
        // Linux lists VMAs in address order, including inaccessible reservations.
        let high = high.min(end);
        if high <= occupied_until || high <= low {
            continue;
        }
        available += low.saturating_sub(occupied_until);
        occupied_until = high;
    }
    available + end.saturating_sub(occupied_until)
}

#[cfg(target_os = "linux")]
fn memory_status(virtual_size: u64) -> Option<(u32, [u64; 7])> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let (total, available) = linux_physical_memory(&info)?;
    let swap = linux_memory_bytes(&info, "SwapTotal");
    let swap_free = linux_memory_bytes(&info, "SwapFree").min(swap);
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    let virtual_available = available_address_space(
        &maps, MIN_APPLICATION_ADDRESS, MIN_APPLICATION_ADDRESS + virtual_size,
    );
    let fields = [
        total, available, total.saturating_add(swap), available.saturating_add(swap_free),
        virtual_size, virtual_available, 0,
    ];
    let load = ((total - available).saturating_mul(100) / total) as u32;
    Some((load, fields))
}

#[cfg(target_os = "linux")]
fn x64_virtual_extent() -> u64 {
    let mut system = [0u8; 48];
    unsafe { GetSystemInfo(system.as_mut_ptr()) };
    let lowest = u64::from_le_bytes(system[8..16].try_into().unwrap());
    let highest = u64::from_le_bytes(system[16..24].try_into().unwrap());
    highest - lowest + 1
}

#[cfg(target_os = "linux")]
const X86_VIRTUAL_EXTENT: u64 = X86_MAX_APPLICATION_ADDRESS as u64 - MIN_APPLICATION_ADDRESS + 1;

#[cfg(target_os = "linux")]
unsafe fn memory_status_ex(output: *mut u8, virtual_size: u64) -> i32 {
    if output.is_null() || unsafe { output.cast::<u32>().read_unaligned() } != 64 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some((load, fields)) = memory_status(virtual_size) else {
        rt::set_guest_last_error(31);
        return 0;
    };
    unsafe {
        output.add(4).cast::<u32>().write_unaligned(load);
        output.add(8).cast::<[u64; 7]>().write_unaligned(fields);
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GlobalMemoryStatusEx(output: *mut u8) -> i32 {
    unsafe { memory_status_ex(output, x64_virtual_extent()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GlobalMemoryStatusEx32(output: *mut u8) -> i32 {
    unsafe { memory_status_ex(output, X86_VIRTUAL_EXTENT) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GlobalMemoryStatus(output: *mut u8) {
    if !output.is_null() {
        let (load, fields) = memory_status(x64_virtual_extent()).unwrap_or_default();
        unsafe {
            output.cast::<[u32; 2]>().write_unaligned([56, load]);
            output.add(8).cast::<[u64; 6]>().write_unaligned(fields[..6].try_into().unwrap());
        }
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GlobalMemoryStatus32(output: *mut u8) {
    if !output.is_null() {
        let (load, fields) = memory_status(X86_VIRTUAL_EXTENT).unwrap_or_default();
        let [total, available, page, page_available, virtual_size, virtual_available, _] =
            fields.map(|bytes| u32::try_from(bytes).unwrap_or(u32::MAX));
        let total = if (0x8000_0000..u32::MAX).contains(&total) { 0x8000_0000 } else { total };
        unsafe {
            output.cast::<[u32; 8]>().write_unaligned([
                32, load, total, available, page, page_available, virtual_size, virtual_available,
            ]);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn memory_status_uses_the_guest_architecture_layout_and_virtual_extent() {
    let maps = "0000-1800 ---p 0 00:00 0\n2000-3000 rw-p 0 00:00 0\n5000-9000 ---p 0 00:00 0\na000-b000 rw-p 0 00:00 0";
    assert_eq!(available_address_space(maps, 0x1000, 0x6000), 0x2800);
    assert_eq!(available_address_space("", 0x1000, 0x6000), 0x5000);
    let mut extended = [0u64; 9];
    extended[0] = 64;
    extended[8] = u64::MAX;
    assert_eq!(unsafe { GlobalMemoryStatusEx32(extended.as_mut_ptr().cast()) }, 1);
    assert_eq!(extended[5], X86_VIRTUAL_EXTENT);
    assert!(extended[6] <= extended[5]);
    assert_eq!(extended[8], u64::MAX);

    let mut legacy = [u32::MAX; 9];
    unsafe { GlobalMemoryStatus32(legacy.as_mut_ptr().cast()) };
    assert_eq!(legacy[0], 32);
    assert_eq!(legacy[6], X86_VIRTUAL_EXTENT as u32);
    assert_eq!(legacy[8], u32::MAX);

    extended[0] = 64;
    assert_eq!(unsafe { GlobalMemoryStatusEx(extended.as_mut_ptr().cast()) }, 1);
    assert!(extended[5] > X86_VIRTUAL_EXTENT);
    assert!(extended[6] < extended[5]);
    assert!(extended[1] >= extended[2]);
}

#[cfg(all(test, target_os = "linux"))]
mod process_query_handle_tests {
    use super::*;

    #[test]
    fn child_exit_observation_leaves_accounting_and_exit_status_waitable() {
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "exit 42"]).spawn().unwrap();
        let pid = child.id();
        assert!(observe_child_exit(pid, false).unwrap());
        assert!(observe_child_exit(pid, true).unwrap());
        assert!(read_process_times(pid).is_some());
        assert_eq!(child.wait().unwrap().code(), Some(42));
    }

    #[test]
    fn terminate_process_signals_only_the_requested_child() {
        let process = std::process::Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let mut entry = GuestProcess::new(process.id(), 259);
        let child = std::sync::Arc::new(std::sync::Mutex::new(ChildProcess {
            process, termination_code: None,
        }));
        entry.child = Some(child.clone());
        let handle = unsafe { crate::sync::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        CHILD_EXIT_CODES.lock().unwrap().insert(handle, entry);
        assert_eq!(TerminateProcess(handle, 42), 1);
        let mut child = child.lock().unwrap();
        assert_eq!(child.termination_code, Some(42));
        assert!(!child.process.wait().unwrap().success());
        assert_eq!(crate::storage::CloseHandle(handle), 1);
    }

    #[test]
    fn duplicates_current_process_with_query_only_access() {
        let current = GetCurrentProcess();
        let mut query = 0;
        assert_eq!(unsafe { DuplicateHandle(current, current, current, &mut query, 0x1000, 0, 0) }, 1);
        assert_ne!(query, current);
        assert_eq!(GetProcessId(query), GetCurrentProcessId());
        assert_eq!(TerminateProcess(query, 1), 0);
        assert_eq!(rt::guest_last_error(), 5);

        let mut duplicate = 0;
        assert_eq!(unsafe { DuplicateHandle(current, query, current, &mut duplicate, 0, 0, 3) }, 1);
        assert_eq!(GetProcessId(query), 0);
        assert_eq!(GetProcessId(duplicate), GetCurrentProcessId());
        assert_eq!(crate::storage::CloseHandle(duplicate), 1);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn terminate_thread_signals_suspended_and_self_terminated_workers() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static RAN: AtomicBool = AtomicBool::new(false);
    extern "win64" fn suspended_entry(_: usize) -> u32 {
        RAN.store(true, Ordering::Relaxed);
        0
    }

    extern "win64" fn self_terminating_entry(_: usize) -> u32 {
        TerminateThread(GetCurrentThread(), 83);
        0
    }

    for (entry, flags, expected) in [
        (suspended_entry as extern "win64" fn(usize) -> u32, 4, 42),
        (self_terminating_entry as extern "win64" fn(usize) -> u32, 0, 83),
    ] {
        let mut tid = 0;
        let handle = unsafe {
            CreateThread(std::ptr::null(), 0, entry as *const () as usize, 0, flags, &mut tid)
        };
        assert_ne!(handle, 0);
        if flags != 0 {
            let query = unsafe { OpenThread(0x40, 0, tid) };
            assert_ne!(query, 0);
            assert_eq!(TerminateThread(query, expected), 0);
            assert_eq!(rt::guest_last_error(), 5);
            assert_eq!(crate::storage::CloseHandle(query), 1);
            assert_eq!(TerminateThread(handle, expected), 1);
        }
        assert_eq!(crate::sync::WaitForSingleObject(handle, 5000), 0);
        let mut code = 0;
        assert_eq!(unsafe { GetExitCodeThread(handle, &mut code) }, 1);
        assert_eq!(code, expected);
        assert_eq!(crate::storage::CloseHandle(handle), 1);
    }
    assert!(!RAN.load(Ordering::Relaxed));
}


#[cfg(all(test, target_os = "linux"))]
#[test]
fn extended_thread_creation_uses_the_current_guest_worker() {
    extern "win64" fn entry(parameter: usize) -> u32 { parameter as u32 }
    let mut tid = 0;
    let handle = unsafe {
        CreateRemoteThreadEx(GetCurrentProcess(), std::ptr::null(), 0,
            entry as *const () as usize, 32, 4, std::ptr::null(), &mut tid)
    };
    assert_ne!(handle, 0);
    assert_ne!(tid, 0);
    assert_eq!(crate::sync::WaitForSingleObject(handle, 0), 258);
    assert_eq!(ResumeThread(handle), 1);
    assert_eq!(crate::sync::WaitForSingleObject(handle, 5000), 0);
    let mut status = 0;
    assert_eq!(unsafe { GetExitCodeThread(handle, &mut status) }, 1);
    assert_eq!(status, 32);
    assert_eq!(crate::storage::CloseHandle(handle), 1);
}
