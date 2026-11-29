//! Runtime core, milestone 2.
//!
//! For now this holds the process-wide state a guest of *this* mead process
//! needs: an arena with permanently stable addresses (guest pointers must not
//! move after export), the recorded guest exit code, the guest image base,
//! and the call log. Deliberately tiny — threading, handles, and the TEB/PEB
//! emulation grow into their own modules later.

use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::Mutex;

/// Exit code recorded by guest `exit`-family traps when the guest does not
/// return from its entry point. Defaults to 0.
static GUEST_EXIT_CODE: AtomicI32 = AtomicI32::new(0);

/// The guest image base in host memory, stored as an atomic pair
/// (the runner sets it before entry; `GetModuleHandleW(NULL)` returns it).
static IMAGE_BASE_LOW: AtomicI32 = AtomicI32::new(0);
static IMAGE_BASE_HIGH: AtomicI32 = AtomicI32::new(0);

/// Record the guest exit code (clamped to i32).
pub fn set_guest_exit_code(code: i64) {
    GUEST_EXIT_CODE.store(code as i32, Ordering::SeqCst);
}

/// The exit code recorded so far (0 unless the guest called `exit`).
pub fn guest_exit_code() -> i32 {
    GUEST_EXIT_CODE.load(Ordering::SeqCst)
}

/// Record the guest image base.
pub fn set_guest_image_base(base: u64) {
    IMAGE_BASE_LOW.store((base & 0xFFFF_FFFF) as i32, Ordering::SeqCst);
    IMAGE_BASE_HIGH.store(((base >> 32) & 0xFFFF_FFFF) as i32, Ordering::SeqCst);
}

/// The guest image base.
pub fn guest_image_base() -> u64 {
    ((IMAGE_BASE_HIGH.load(Ordering::SeqCst) as u64) << 32)
        | (IMAGE_BASE_LOW.load(Ordering::SeqCst) as u32 as u64)
}

/// The guest image size in bytes (`SizeOfImage`), for range checks.
static GUEST_IMAGE_SIZE: AtomicU32 = AtomicU32::new(0);

/// Record the guest image size.
pub fn set_guest_image_size(size: u64) {
    GUEST_IMAGE_SIZE.store(size.min(0xFFFF_FFFF) as u32, Ordering::SeqCst);
}

/// The guest image size in bytes (0 = unset).
pub fn guest_image_size() -> u64 {
    GUEST_IMAGE_SIZE.load(Ordering::SeqCst) as u64
}

#[derive(Clone, Copy)]
struct ErrorSlots {
    win32: *mut u32,
    nt: *mut i32,
}

thread_local! {
    static GUEST_LAST_ERROR: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static GUEST_LAST_STATUS: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    static GUEST_ERROR_SLOTS: std::cell::Cell<Option<ErrorSlots>> = const { std::cell::Cell::new(None) };
}

/// Restores the previous guest thread's error slots when dropped.
pub struct GuestErrorSlotsGuard(Option<ErrorSlots>);

impl Drop for GuestErrorSlotsGuard {
    fn drop(&mut self) {
        GUEST_ERROR_SLOTS.set(self.0);
    }
}

/// Use the active guest TEB as the source of truth for thread error state.
///
/// # Safety
///
/// Both slots must remain readable and writable on this thread until the
/// guard is dropped. Nested registrations must be dropped in reverse order.
pub unsafe fn attach_guest_error_slots(win32: *mut u32, nt: *mut i32) -> GuestErrorSlotsGuard {
    GuestErrorSlotsGuard(GUEST_ERROR_SLOTS.replace(Some(ErrorSlots { win32, nt })))
}

pub fn set_guest_last_error(code: u32) {
    if let Some(slots) = GUEST_ERROR_SLOTS.get() {
        unsafe { slots.win32.write_unaligned(code) };
    } else {
        GUEST_LAST_ERROR.set(code);
    }
}

pub fn guest_last_error() -> u32 {
    GUEST_ERROR_SLOTS.get().map_or_else(|| GUEST_LAST_ERROR.get(), |slots| unsafe {
        slots.win32.read_unaligned()
    })
}

pub fn set_guest_last_status(status: i32) {
    if let Some(slots) = GUEST_ERROR_SLOTS.get() {
        unsafe { slots.nt.write_unaligned(status) };
    } else {
        GUEST_LAST_STATUS.set(status);
    }
}

pub fn guest_last_status() -> i32 {
    GUEST_ERROR_SLOTS.get().map_or_else(|| GUEST_LAST_STATUS.get(), |slots| unsafe {
        slots.nt.read_unaligned()
    })
}

#[test]
fn guest_error_apis_read_and_write_active_teb_slots() {
    set_guest_last_error(5);
    set_guest_last_status(-1);
    let mut error = 2;
    let mut status = 0;
    {
        let error_slot = &raw mut error;
        let status_slot = &raw mut status;
        let _guard = unsafe { attach_guest_error_slots(error_slot, status_slot) };
        assert_eq!(guest_last_error(), 2);
        set_guest_last_status(-2);
        assert_eq!(unsafe { status_slot.read() }, -2);
        unsafe { error_slot.write(6) };
        assert_eq!(guest_last_error(), 6);
    }
    assert_eq!(guest_last_error(), 5);
    assert_eq!(guest_last_status(), -1);
}

#[test]
fn guest_last_error_is_independent_on_each_thread() {
    set_guest_last_error(535);
    std::thread::spawn(|| {
        assert_eq!(guest_last_error(), 0);
        set_guest_last_error(2);
        assert_eq!(guest_last_error(), 2);
    }).join().unwrap();
    assert_eq!(guest_last_error(), 535);
}

/// Trace controls are folded away in release builds.
#[inline(always)]
pub fn trace_enabled(variable: &str) -> bool {
    cfg!(debug_assertions) && std::env::var_os(variable).is_some()
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn trace_output_enabled() -> bool {
    static QUIET: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::env::var_os("MEAD_QUIET").is_some_and(|value| value == "1")
    });
    !*QUIET
}

/// Emit a diagnostic only in debug builds. Formatting and argument
/// evaluation are skipped in release builds and when MEAD_QUIET=1.
#[macro_export]
macro_rules! log {
    ($args:expr $(,)?) => {{
        #[cfg(debug_assertions)]
        if $crate::trace_output_enabled() {
            eprintln!("[guest] {}", $args);
        }
        // Type-check the same arguments without evaluating them so callers
        // can share variables between trace output and the surrounding code.
        #[cfg(not(debug_assertions))]
        if false {
            let _ = $args;
        }
    }};
}

/// Guest command line (`argv`) as provided by the runner, in program order.
static GUEST_ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Set the guest command line before entering the entry point.
pub fn set_guest_args(args: Vec<String>) {
    *GUEST_ARGS.lock().unwrap() = args;
}

/// Clone of the guest command line.
pub fn guest_args() -> Vec<String> {
    GUEST_ARGS.lock().unwrap().clone()
}

/// Decode a NUL-terminated native UTF-16 string from guest memory.
///
/// # Safety
/// `ptr` must either be null or point to valid UTF-16 memory that
/// terminates with a NUL; reads are capped to keep a wild pointer from
/// crashing the host.
pub unsafe fn wide_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..4096 {
        let unit = core::ptr::read(ptr.add(i));
        if unit == 0 {
            return Some(String::from_utf16_lossy(&out));
        }
        out.push(unit);
    }
    Some(String::from_utf16_lossy(&out))
}

struct TrackedAllocation {
    layout: std::alloc::Layout,
    size: usize,
}

/// Arena for guest-visible allocations that must be stable for the life of
/// the process (CRT globals, `argv` arrays, string storage), and separately
/// tracks reclaimable allocations returned by guest allocators.
pub struct Arena {
    /// Layouts and logical sizes of tracked allocations, keyed by address.
    sizes: std::sync::LazyLock<Mutex<std::collections::HashMap<usize, TrackedAllocation>>>,
}

impl Default for Arena {
    fn default() -> Self {
        Arena {
            sizes: std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new())),
        }
    }
}

static ARENA: Arena = Arena {
    sizes: std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new())),
};

/// The process-wide arena.
pub fn arena() -> &'static Arena {
    &ARENA
}

impl Arena {
    /// Allocate `sync` elements of `u16` and copy `data` in, NUL-terminated.
    /// The returned base is 2-byte aligned and never moves.
    pub fn alloc_utf16(&self, data: &[u16]) -> *mut u16 {
        let mut wide = Vec::with_capacity(data.len() + 1);
        wide.extend_from_slice(data);
        wide.push(0);
        Box::leak(wide.into_boxed_slice()).as_mut_ptr()
    }

    /// Allocate one zeroed `i32` with a stable address (for CRT globals like
    /// `_commode` / `_fmode`).
    pub fn alloc_i32(&self, value: i32) -> *mut i32 {
        Box::leak(Box::new(value))
    }

    /// Allocate a stable, zeroed pointer-size slot (for `_wcmdln`-style
    /// pointer globals and arrays).
    pub fn alloc_usize(&self, value: usize) -> *mut usize {
        Box::leak(Box::new(value))
    }

    /// Allocate `n` zeroed pointer slots with stable addresses.
    pub fn alloc_usize_array(&self, n: usize) -> *mut usize {
        if n == 0 {
            // A dangling-but-aligned allocation for the degenerate case.
            return Box::leak(Box::new(0usize)) as *mut usize;
        }
        Box::leak(vec![0usize; n].into_boxed_slice()).as_mut_ptr()
    }

    /// Allocate stable, process-lifetime bytes with the given alignment.
    pub fn alloc_bytes_aligned(&self, n: usize, align: usize) -> *mut u8 {
        let align = align.max(1);
        let total = n.saturating_add(align.saturating_sub(1));
        let block: *mut u8 = Box::leak(vec![0u8; total].into_boxed_slice()).as_mut_ptr();
        let base = block as usize;
        let aligned = (base + align - 1) & !(align - 1);
        aligned as *mut u8
    }

    /// Allocate `n` bytes with `align` alignment and remember the size, so
    /// reallocation-style APIs can copy exactly the right number of bytes.
    pub fn alloc_tracked(&self, n: usize, align: usize) -> *mut u8 {
        let layout = std::alloc::Layout::from_size_align(n.max(1), align).expect("valid allocation layout");
        let pointer = unsafe { std::alloc::alloc_zeroed(layout) };
        if pointer.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        self.sizes.lock().unwrap().insert(pointer as usize, TrackedAllocation { layout, size: n });
        pointer
    }

    /// Size previously recorded for a tracked allocation.
    pub fn tracked_size(&self, pointer: usize) -> Option<usize> {
        self.sizes.lock().unwrap().get(&pointer).map(|allocation| allocation.size)
    }

    /// Shorten a tracked block without moving its address.
    pub fn shrink_tracked(&self, pointer: usize, length: usize) -> bool {
        let mut sizes = self.sizes.lock().unwrap();
        let Some(size) = sizes.get_mut(&pointer) else {
            return false;
        };
        if length > size.size {
            return false;
        }
        size.size = length;
        true
    }

    /// Release a tracked allocation. Untracked process-lifetime pointers are ignored.
    pub fn free_tracked(&self, pointer: usize) {
        let allocation = self.sizes.lock().unwrap().remove(&pointer);
        if let Some(allocation) = allocation {
            unsafe { std::alloc::dealloc(pointer as *mut u8, allocation.layout) };
        }
    }
}

/// Pseudo-handle constant used by stubs that must return "no handle yet".
pub const NULL_HANDLE: usize = 0;

#[cfg(all(test, not(debug_assertions)))]
#[test]
fn release_logging_does_not_evaluate_arguments() {
    let evaluated = std::cell::Cell::new(false);
    crate::log!(format_args!("{}", {
        evaluated.set(true);
        "diagnostic"
    }));
    assert!(!evaluated.get());
}
