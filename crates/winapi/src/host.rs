//! Host primitives used by Win32 stubs. Guest entry points use the Win64
//! ABI; these helpers use the host ABI and host operating system.

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    pub fn QueryPerformanceCounter(out: *mut i64) -> i32;
    pub fn GetTickCount() -> u32;
    pub fn GetTickCount64() -> u64;
    pub fn GetSystemTimeAsFileTime(out: *mut u64);
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetCurrentThreadId() -> u32;
    pub fn GetStdHandle(which: i32) -> *mut core::ffi::c_void;
    pub fn Sleep(ms: u32);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::OnceLock;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn start() -> Instant {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).to_owned()
    }

    pub unsafe fn QueryPerformanceCounter(out: *mut i64) -> i32 {
        if out.is_null() {
            return 0;
        }
        out.write_unaligned(start().elapsed().as_nanos() as i64);
        1
    }

    /// The tick rate behind `QueryPerformanceCounter`: nanoseconds.
    pub fn performance_frequency() -> i64 {
        1_000_000_000
    }
    pub unsafe fn GetTickCount() -> u32 {
        (unsafe { GetTickCount64() }) as u32
    }

    pub unsafe fn GetTickCount64() -> u64 {
        let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, time.as_mut_ptr()) } != 0 {
            return start().elapsed().as_millis() as u64;
        }
        let time = unsafe { time.assume_init() };
        time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
    }

    pub unsafe fn GetSystemTimeAsFileTime(out: *mut u64) {
        if out.is_null() {
            return;
        }
        const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ticks = (elapsed.as_secs() + WINDOWS_TO_UNIX_EPOCH_SECS) * 10_000_000
            + u64::from(elapsed.subsec_nanos() / 100);
        out.write_unaligned(ticks);
    }

    pub unsafe fn GetCurrentProcessId() -> u32 {
        std::process::id()
    }

    pub unsafe fn GetCurrentThreadId() -> u32 {
        mead_host::linux::current_thread_id()
    }

    pub unsafe fn GetStdHandle(which: i32) -> *mut core::ffi::c_void {
        let handle = match which {
            -10 => mead_console::HSTD_INPUT,
            -11 => mead_console::HSTD_OUTPUT,
            -12 => mead_console::HSTD_ERROR,
            _ => 0,
        };
        handle as *mut core::ffi::c_void
    }

    pub unsafe fn Sleep(ms: u32) {
        std::thread::sleep(std::time::Duration::from_millis(ms.into()));
    }
}

#[cfg(target_os = "linux")]
pub use linux::{
    GetCurrentProcessId, GetCurrentThreadId, GetStdHandle, GetSystemTimeAsFileTime, GetTickCount, GetTickCount64,
    QueryPerformanceCounter, Sleep,
};

/// The tick rate behind the guest's `QueryPerformanceCounter`.
#[cfg(target_os = "linux")]
pub fn performance_frequency() -> i64 {
    linux::performance_frequency()
}

/// The tick rate behind the guest's `QueryPerformanceCounter` on Windows.
#[cfg(windows)]
pub fn performance_frequency() -> i64 {
    let mut value: i64 = 0;
    // SAFETY: a well-formed out pointer; the FFI only writes it.
    unsafe { QueryPerformanceFrequency(&mut value) };
    value
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryPerformanceFrequency(out: *mut i64) -> i32;
}

/// `STD_INPUT_HANDLE`
pub const STD_INPUT: i32 = -10;
/// `STD_OUTPUT_HANDLE`
pub const STD_OUTPUT: i32 = -11;
/// `STD_ERROR_HANDLE`
pub const STD_ERROR: i32 = -12;
