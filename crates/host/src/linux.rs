//! Linux x86-64 host primitives for the native PE execution path.

pub mod x86;

use std::cell::{Cell, RefCell, UnsafeCell};
use std::ffi::c_void;
use std::io;
use std::ptr::NonNull;
use std::rc::Rc;

const BASE_ALIGNMENT: usize = 0x1_0000;
const PAGE_SIZE: usize = 0x1000;
const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FIXED_NOREPLACE: i32 = 0x100000;
const ARCH_SET_GS: usize = 0x1001;
const ARCH_GET_GS: usize = 0x1004;
const SYS_ARCH_PRCTL: isize = 158; // x86-64 Linux syscall number

unsafe extern "C" {
    fn mmap(
        address: *mut c_void,
        length: usize,
        protection: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> i32;
    fn syscall(number: isize, ...) -> isize;
}

/// A page-aligned executable mapping owned by mead.
pub struct ExecutableMapping {
    base: NonNull<u8>,
    size: usize,
}

// The mapping is process-wide and ownership of its munmap can move between threads.
unsafe impl Send for ExecutableMapping {}

impl ExecutableMapping {
    /// Allocate `size` bytes, preferring `preferred` without replacing an
    /// existing mapping. If it is unavailable, allocate at a 64 KiB-aligned
    /// address selected by Linux.
    pub fn allocate(size: usize, preferred: u64) -> io::Result<Self> {
        if size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero-sized image",
            ));
        }
        let mapped_size = align_up(size, PAGE_SIZE)?;
        if preferred != 0 && preferred.is_multiple_of(BASE_ALIGNMENT as u64) {
            let ptr = unsafe {
                mmap(
                    preferred as *mut c_void,
                    mapped_size,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if !is_map_failed(ptr) {
                return Ok(Self {
                    base: NonNull::new(ptr.cast()).expect("mmap returned non-null"),
                    size: mapped_size,
                });
            }
        }

        // Overallocate, then trim both sides to guarantee Windows' 64 KiB
        // image-base alignment while keeping the entire returned span mapped.
        let reserve_size = mapped_size
            .checked_add(BASE_ALIGNMENT)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "image mapping overflow"))?;
        let raw = unsafe {
            mmap(
                std::ptr::null_mut(),
                reserve_size,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if is_map_failed(raw) {
            return Err(io::Error::last_os_error());
        }
        let raw_addr = raw as usize;
        let aligned_addr = align_up(raw_addr, BASE_ALIGNMENT)?;
        let prefix = aligned_addr - raw_addr;
        let suffix = reserve_size - prefix - mapped_size;
        unsafe {
            if prefix != 0 && munmap(raw, prefix) != 0 {
                let error = io::Error::last_os_error();
                munmap(raw, reserve_size);
                return Err(error);
            }
            if suffix != 0 && munmap((aligned_addr + mapped_size) as *mut c_void, suffix) != 0 {
                let error = io::Error::last_os_error();
                munmap(aligned_addr as *mut c_void, mapped_size + suffix);
                return Err(error);
            }
        }
        Ok(Self {
            base: NonNull::new(aligned_addr as *mut u8).expect("aligned mmap base is non-null"),
            size: mapped_size,
        })
    }

    /// Actual guest image base.
    pub fn base(&self) -> u64 {
        self.base.as_ptr() as u64
    }

    /// Mapped capacity in bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Mutable image memory for the loader to populate.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.base.as_ptr()
    }
}

impl Drop for ExecutableMapping {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.base.as_ptr().cast(), self.size);
        }
    }
}

/// Minimal x64 TEB/PEB backing for guest code that reads GS-relative fields.
/// It is deliberately a layout scaffold, not a full Windows process model.
pub struct GuestThreadEnvironment(Rc<GuestThreadState>);

#[repr(C)]
struct GuestLoaderLock {
    debug_info: usize,
    lock_count: std::sync::atomic::AtomicI32,
    recursion_count: std::sync::atomic::AtomicI32,
    owner: std::sync::atomic::AtomicUsize,
    semaphore: usize,
    spin_count: usize,
}

static GUEST_LOADER_LOCK: GuestLoaderLock = GuestLoaderLock {
    debug_info: 0,
    lock_count: std::sync::atomic::AtomicI32::new(-1),
    recursion_count: std::sync::atomic::AtomicI32::new(0),
    owner: std::sync::atomic::AtomicUsize::new(0),
    semaphore: 0,
    spin_count: 0,
};

/// Publish loader ownership in the guest's RTL_CRITICAL_SECTION layout.
pub fn set_guest_loader_lock_owned(owned: bool) {
    use std::sync::atomic::Ordering::Release;
    let count = i32::from(owned);
    GUEST_LOADER_LOCK.lock_count.store(count - 1, Release);
    GUEST_LOADER_LOCK.recursion_count.store(count, Release);
    GUEST_LOADER_LOCK.owner.store(if owned { current_thread_id() as usize } else { 0 }, Release);
}

struct GuestThreadState {
    teb: Box<UnsafeCell<[u8; 0x2000]>>,
    peb: Box<UnsafeCell<[u8; PAGE_SIZE]>>,
    stack_bounds: Option<(usize, usize)>,
    _process_parameters: Box<[u8]>,
    tls_slots: Box<[Cell<usize>]>,
    tls_blocks: RefCell<Vec<Option<Box<[u8]>>>>,
}

thread_local! {
    static ACTIVE_GUEST: RefCell<Option<Rc<GuestThreadState>>> = const { RefCell::new(None) };
}

impl GuestThreadEnvironment {
    pub const STATIC_TLS_SLOTS: usize = 64;

    pub fn is_active() -> bool {
        ACTIVE_GUEST.with(|active| active.borrow().is_some())
    }

    pub fn active_peb_base() -> usize {
        ACTIVE_GUEST.with(|active| {
            active.borrow().as_ref().map_or(0, |guest| guest.peb.get() as usize)
        })
    }

    pub fn install_active_tls(index: usize, template: &[u8], zero_fill: usize) -> io::Result<()> {
        ACTIVE_GUEST.with(|active| {
            let active = active.borrow();
            let active = active.as_ref().ok_or_else(|| io::Error::other("no active guest TEB"))?;
            active.install_tls_block(index, template, zero_fill)?;
            Ok(())
        })
    }

    pub fn clear_active_tls(index: usize) {
        ACTIVE_GUEST.with(|active| {
            if let Some(active) = active.borrow().as_ref() {
                if let Some(slot) = active.tls_slots.get(index) {
                    slot.set(0);
                    active.tls_blocks.borrow_mut()[index] = None;
                }
            }
        });
    }

    fn current_stack_bounds() -> Option<(usize, usize)> {
        let marker = 0u8;
        let address = std::ptr::addr_of!(marker) as usize;
        let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
        maps.lines().find_map(|line| {
            let (start, end) = line.split_ascii_whitespace().next()?.split_once('-')?;
            let start = usize::from_str_radix(start, 16).ok()?;
            let end = usize::from_str_radix(end, 16).ok()?;
            (start <= address && address < end).then_some((start, end))
        })
    }

    /// Build TEB/PEB pages for this guest image and host thread.
    pub fn new(image_base: u64) -> Self {
        let teb_storage = Box::new(UnsafeCell::new([0u8; 0x2000]));
        let teb = unsafe { &mut *teb_storage.get() };
        let mut peb = Box::new(UnsafeCell::new([0u8; PAGE_SIZE]));
        let mut process_parameters = vec![0u8; 0x440].into_boxed_slice();
        let tls_slots = vec![Cell::new(0); Self::STATIC_TLS_SLOTS].into_boxed_slice();
        let teb_ptr = teb.as_mut_ptr() as usize;
        let peb_ptr = peb.get() as usize;
        let tls_ptr = tls_slots.as_ptr() as usize;

        // x64 TEB layout (the offsets the guest actually reads):
        //   +0x00 ExceptionList, +0x08 StackBase, +0x10 StackLimit,
        //   +0x28 StackCookie, +0x30 Self (GS:[0x30]), +0x58 TlsSlots,
        //   +0x60 ProcessEnvironmentBlock, +0x68 LastErrorValue.
        // Getting these wrong makes the guest read a heap pointer as the PEB and
        // follow a garbage function pointer.
        let stack_bounds = Self::current_stack_bounds();
        if let Some((limit, base)) = stack_bounds {
            write_usize(teb, 0x08, base);
            write_usize(teb, 0x10, limit);
        }
        write_usize(teb, 0x28, 0); // security cookie: guest CRT fills it
        write_usize(teb, 0x30, teb_ptr);
        write_usize(teb, 0x40, std::process::id() as usize);
        write_usize(teb, 0x48, current_thread_id() as usize);
        write_usize(teb, 0x58, tls_ptr);
        write_usize(teb, 0x60, peb_ptr);

        // PEB: +0x10 ImageBaseAddress, +0x18 Ldr, +0x20 ProcessParameters.
        write_usize(peb.get_mut(), 0x10, image_base as usize);
        // The CRT reads ProcessParameters.Flags during normal shutdown.
        let length = (process_parameters.len() as u32).to_le_bytes();
        process_parameters[0..4].copy_from_slice(&length); // MaximumLength
        process_parameters[4..8].copy_from_slice(&length); // Length
        process_parameters[8..12].copy_from_slice(&1u32.to_le_bytes()); // Flags: normalized pointers
        write_usize(peb.get_mut(), 0x20, process_parameters.as_ptr() as usize);
        write_usize(peb.get_mut(), 0x110, std::ptr::addr_of!(GUEST_LOADER_LOCK) as usize);

        Self(Rc::new(GuestThreadState {
            teb: teb_storage,
            peb,
            stack_bounds,
            _process_parameters: process_parameters,
            tls_slots,
            tls_blocks: RefCell::new(vec![None; Self::STATIC_TLS_SLOTS]),
        }))
    }

    /// TEB base to install as GS base for the guest thread.
    pub fn teb_base(&self) -> usize {
        self.0.teb.get() as usize
    }

    /// Populate one static TLS slot and return its guest-visible data block.
    pub fn install_tls_block(
        &self,
        index: usize,
        template: &[u8],
        zero_fill: usize,
    ) -> io::Result<*mut u8> {
        self.0.install_tls_block(index, template, zero_fill)
    }

    /// Set the TEB's TLS index for a guest thread.
    pub fn tls_slot(&self, index: usize) -> Option<usize> {
        self.0.tls_slots.get(index).map(Cell::get)
    }

    /// Keep the PEB allocation live for the TEB's stored pointer.
    pub fn peb_base(&self) -> usize {
        self.0.peb.get() as usize
    }

    /// The committed stack mapping for the active guest thread.
    pub fn stack_mapping(address: usize) -> Option<(usize, usize)> {
        let (limit, base) = ACTIVE_GUEST.with(|slot| slot.borrow().as_ref()?.stack_bounds)?;
        if (limit..base).contains(&address) {
            return Some((limit, base));
        }
        // Linux can extend the main thread's mapping on demand.
        let marker = 0u8;
        let current_page = (std::ptr::addr_of!(marker) as usize) & !(PAGE_SIZE - 1);
        if !(current_page..limit).contains(&address) {
            return None;
        }
        let (current_limit, current_base) = Self::current_stack_bounds()?;
        (current_base == base && (current_limit..base).contains(&address))
            .then_some((current_limit, base))
    }

    /// Install this thread's TEB as GS base and return a guard that restores
    /// the previous GS value on drop.
    pub fn activate(&self) -> io::Result<GsBaseGuard> {
        if Self::is_active() {
            return Err(io::Error::other("a guest TEB is already active on this thread"));
        }
        let mut previous = 0usize;
        let get_status =
            unsafe { syscall(SYS_ARCH_PRCTL, ARCH_GET_GS, &mut previous as *mut usize) };
        if get_status != 0 {
            return Err(io::Error::last_os_error());
        }
        let set_status = unsafe { syscall(SYS_ARCH_PRCTL, ARCH_SET_GS, self.teb_base()) };
        if set_status != 0 {
            return Err(io::Error::last_os_error());
        }
        let previous_guest = ACTIVE_GUEST.with(|active| active.replace(Some(self.0.clone())));
        let teb = self.teb_base() as *mut u8;
        let errors = unsafe {
            mead_rt::attach_guest_error_slots(teb.add(0x68).cast(), teb.add(0x1250).cast())
        };
        Ok(GsBaseGuard { previous, previous_guest, errors: Some(errors) })
    }
}

impl GuestThreadState {
    fn install_tls_block(&self, index: usize, template: &[u8], zero_fill: usize) -> io::Result<*mut u8> {
        if index >= self.tls_slots.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS index out of range",
            ));
        }
        if self.tls_slots[index].get() != 0 {
            return Ok(self.tls_slots[index].get() as *mut u8);
        }
        let total = template
            .len()
            .checked_add(zero_fill)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TLS block overflow"))?;
        let mut block = vec![0u8; total].into_boxed_slice();
        block[..template.len()].copy_from_slice(template);
        // Boxed storage stays fixed until this guest thread's environment drops.
        let ptr = block.as_mut_ptr();
        self.tls_blocks.borrow_mut()[index] = Some(block);
        self.tls_slots[index].set(ptr as usize);
        Ok(ptr)
    }

}

/// Restores the host thread's original GS base.
pub struct GsBaseGuard {
    previous: usize,
    previous_guest: Option<Rc<GuestThreadState>>,
    errors: Option<mead_rt::GuestErrorSlotsGuard>,
}

/// Guest image extent used to annotate crash addresses.
static mut CRASH_GUEST_BASE: u64 = 0;
static mut CRASH_GUEST_SIZE: u64 = 0;

/// Record the guest image extent for crash annotation.
pub fn set_crash_guest_image(base: u64, size: u64) {
    unsafe {
        CRASH_GUEST_BASE = base;
        CRASH_GUEST_SIZE = size;
    }
}

const LIBC_SIGSEGV: i32 = 11;
const LIBC_SIGBUS: i32 = 7;
const LIBC_SIGILL: i32 = 4;
const LIBC_SIGTRAP: i32 = 5;
const LIBC_SA_SIGINFO: i32 = 4;
const LIBC_SA_NODEFER: i32 = 0x4000_0000;

#[repr(C)]
struct StackT {
    ss_sp: u64,
    ss_flags: u32,
    _pad: u32,
    ss_size: u64,
}

#[repr(C)]
struct MContext {
    /// `gregs` holds r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip, eflags.
    gregs: [u64; 23],
    _fpregs: [u64; 32],
    _reserved: [u64; 8],
}

#[repr(C)]
struct UContext {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: StackT,
    uc_mcontext: MContext,
}

const REG_RSP: usize = 15;
const REG_RIP: usize = 16;

#[repr(C)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: [u64; 16],
    sa_flags: i32,
    sa_restorer: usize,
}

// x86 compatibility mode uses FS for the guest TEB. Restore the saved
// Linux FS base before entering the Rust crash reporter on a fatal signal.
std::arch::global_asm!(
    ".text",
    "mead_crash_entry:",
    "cmp word ptr [rdx + {cs}], 0x23",
    "jne mead_crash_handler",
    "mov rax, [rdx + {r15}]",
    "mov rax, [rax]",
    "test rax, rax",
    "jz mead_crash_handler",
    "push rdi",
    "push rsi",
    "mov rsi, rax",
    "xor eax, eax",
    "mov fs, ax",
    "mov edi, 0x1002",
    "mov eax, 158",
    "syscall",
    "pop rsi",
    "pop rdi",
    "jmp mead_crash_handler",
    cs = const 40 + 18 * 8,
    r15 = const 40 + 7 * 8,
);

unsafe extern "C" {
    fn mead_crash_entry(signal: i32, info: *mut u8, context: *mut u8);
}

/// Install a SIGSEGV/SIGBUS handler that reports the faulting address.
///
/// The guest shares the host address space, so the handler maps a faulting
/// instruction pointer back into the guest image. It only uses async-signal-safe
/// primitives (a fixed buffer plus `write`).
pub fn install_crash_reporter() {
    unsafe {
        let mut action: SigAction = std::mem::zeroed();
        action.sa_sigaction = mead_crash_entry as *const () as usize;
        action.sa_flags = LIBC_SA_SIGINFO | LIBC_SA_NODEFER;
        sigaction(LIBC_SIGSEGV, &action, std::ptr::null_mut());
        sigaction(LIBC_SIGBUS, &action, std::ptr::null_mut());
        sigaction(LIBC_SIGILL, &action, std::ptr::null_mut());
    }
}

/// Report unhandled Win64 guest breakpoints through the normal crash reporter.
pub fn install_breakpoint_reporter() {
    unsafe {
        let mut action: SigAction = std::mem::zeroed();
        action.sa_sigaction = mead_crash_entry as *const () as usize;
        action.sa_flags = LIBC_SA_SIGINFO | LIBC_SA_NODEFER;
        sigaction(LIBC_SIGTRAP, &action, std::ptr::null_mut());
    }
}

const WIN64_SERVICE_BASE: u32 = 0x4d45_0000;
static WIN64_SERVICES: [std::sync::atomic::AtomicUsize; 64] =
    [const { std::sync::atomic::AtomicUsize::new(0) }; 64];

/// Register a Win64 service handler used by the guest software interrupt.
pub fn register_win64_service(index: usize, handler: usize) -> Option<u32> {
    WIN64_SERVICES.get(index)?.store(handler, std::sync::atomic::Ordering::Release);
    Some(WIN64_SERVICE_BASE + index as u32)
}

unsafe fn redirect_win64_service(signal: i32, info: *mut u8, context: *mut u8) -> bool {
    // An int instruction targeting an unavailable IDT vector raises #GP.
    // Linux reports a synchronous SIGSEGV. Ordinary memory faults
    // and signals sent by another process must take the usual crash path.
    if signal != LIBC_SIGSEGV || info.is_null() || context.is_null()
        || unsafe { info.add(8).cast::<i32>().read_unaligned() } <= 0
    {
        return false;
    }
    let registers = unsafe { &mut (*context.cast::<UContext>()).uc_mcontext.gregs };
    const REG_RAX: usize = 13;
    const REG_CSGSFS: usize = 18;
    const REG_ERROR: usize = 19;
    const REG_TRAP: usize = 20;
    const GENERAL_PROTECTION: u64 = 13;
    const INT2E_IDT_ERROR: u64 = (0x2e << 3) | 2;
    if registers[REG_CSGSFS] as u16 != 0x33
        || registers[REG_TRAP] != GENERAL_PROTECTION
        || registers[REG_ERROR] != INT2E_IDT_ERROR
    {
        return false;
    }
    let service = registers[REG_RAX] as u32;
    let Some(index) = service.checked_sub(WIN64_SERVICE_BASE) else { return false };
    let Some(handler) = WIN64_SERVICES.get(index as usize) else { return false };
    let handler = handler.load(std::sync::atomic::Ordering::Acquire);
    let instruction = registers[REG_RIP] as *const [u8; 2];
    if handler == 0 || unsafe { instruction.read() } != [0xcd, 0x2e] {
        return false;
    }
    // The interrupt entry has left the Win64 arguments and return address
    // intact. Resume directly at the Rust handler using the original stack.
    registers[REG_RIP] = handler as u64;
    true
}

/// Signal handler: print the faulting RIP and the guest RVA, then die.
#[unsafe(no_mangle)]
extern "C" fn mead_crash_handler(signal: i32, info: *mut u8, context: *mut u8) {
    unsafe {
        if redirect_win64_service(signal, info, context) {
            return;
        }
        let (rip, rsp) = if context.is_null() {
            (0, 0)
        } else {
            let context = context.cast::<UContext>();
            (
                (*context).uc_mcontext.gregs[REG_RIP],
                (*context).uc_mcontext.gregs[REG_RSP],
            )
        };
        let (base, size) = (CRASH_GUEST_BASE, CRASH_GUEST_SIZE);
        let mut buffer = [0u8; 1024];
        let mut cursor = 0usize;
        let mut push = |text: &str| {
            for byte in text.bytes() {
                if cursor < buffer.len() - 1 {
                    buffer[cursor] = byte;
                    cursor += 1;
                }
            }
        };
        let guest_note = |address: u64| -> String {
            if base != 0 && address >= base && address < base + size {
                format!(" (guest rva 0x{:X})", address - base)
            } else {
                String::new()
            }
        };
        push(&format!(
            "[mead] fatal signal {signal} at RIP=0x{rip:X}{}\n",
            guest_note(rip)
        ));
        if !info.is_null() && matches!(signal, LIBC_SIGSEGV | LIBC_SIGBUS) {
            let address = info.add(16).cast::<usize>().read_unaligned();
            push(&format!("  fault address = 0x{address:X}\n"));
        }
        // Register dump: the first registers usually explain the fault.
        if !context.is_null() {
            let context = context.cast::<UContext>();
            const NAMES: [&str; 16] = [
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rdi", "rsi", "rbp", "rbx",
                "rdx", "rax", "rcx", "rsp",
            ];
            for (index, name) in NAMES.iter().enumerate() {
                let value = (*context).uc_mcontext.gregs[index];
                push(&format!("  {name} = 0x{value:X}{}\n", guest_note(value)));
            }
        }
        drop(push);
        libc_write(2, buffer.as_ptr(), cursor);
        cursor = 0;
        let mut push = |text: &str| {
            for byte in text.bytes() {
                if cursor < buffer.len() - 1 {
                    buffer[cursor] = byte;
                    cursor += 1;
                }
            }
        };
        // Walk the stack for guest return addresses to reconstruct the call
        // chain that led here.
        let compat_mode = !context.is_null()
            && (*context.cast::<UContext>()).uc_mcontext.gregs[18] as u16 == 0x23;
        if compat_mode && rsp != 0 {
            let count = (0x1000 - (rsp as usize & 0xfff)) / 4;
            for index in 0..count.min(32) {
                let value = ((rsp as *const u32).add(index)).read_unaligned() as u64;
                if value >= base && value < base + size {
                    push(&format!("  guest stack [{index}] = rva 0x{:X}\n", value - base));
                }
            }
        }
        let stack_end = if compat_mode { None } else {
            ACTIVE_GUEST.try_with(|active| active.try_borrow().ok()?.as_ref()?.stack_bounds)
                .ok().flatten()
                .filter(|&(start, end)| (start..end).contains(&(rsp as usize)))
                .map(|(_, end)| end)
        };
        if let Some(end) = stack_end.filter(|_| size > 0) {
            let mut printed = 0usize;
            let count = (end - rsp as usize) / size_of::<u64>();
            for index in 0..count.min(0x800) {
                if printed >= 10 {
                    break;
                }
                let value = ((rsp as *const u64).add(index)).read();
                if base != 0 && value >= base && value < base + size {
                    push(&format!(
                        "  guest frame [{index}] = rva 0x{:X}\n",
                        value - base
                    ));
                    printed += 1;
                }
            }
        }
        libc_write(2, buffer.as_ptr(), cursor);
        libc_exit(128 + signal);
    }
}

unsafe extern "C" {
    fn write(fd: i32, buffer: *const c_void, count: usize) -> isize;
    fn _exit(code: i32) -> !;
    fn sigaction(signal: i32, action: *const SigAction, old: *mut SigAction) -> i32;
}

unsafe fn libc_write(fd: i32, buffer: *const u8, count: usize) {
    let _ = write(fd, buffer.cast(), count);
}

unsafe fn libc_exit(code: i32) -> ! {
    _exit(code)
}

/// Guest watchpoints: int3 breakpoints that log registers on every hit.
///
/// The tracer is process-global because it is touched from a signal handler.
/// Only a single guest thread is supported, matching current mead semantics.
#[cfg(debug_assertions)]
mod tracer {
    use super::{libc_exit, libc_write, SigAction, UContext};

    const MAX_WATCH: usize = 16;
    /// Sentinel meaning "no watchpoint in this slot".
    const NO_RVA: u64 = u64::MAX;
    /// x86 EFLAGS single-step bit.
    const EFLAGS_TF: u64 = 0x100;

    static BASE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static WATCH_RVA: [std::sync::atomic::AtomicU64; MAX_WATCH] = {
        #[allow(clippy::declare_interior_mutable_const)]
        const NONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(NO_RVA);
        [NONE; MAX_WATCH]
    };
    static WATCH_ORIG: [std::sync::atomic::AtomicU8; MAX_WATCH] = {
        #[allow(clippy::declare_interior_mutable_const)]
        const ZERO: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
        [ZERO; MAX_WATCH]
    };
    /// Index of the watchpoint un-patched for the current single step.
    static PENDING: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

    // glibc gregset indices.
    const REG_R8: usize = 0;
    const REG_R9: usize = 1;
    const REG_RDI: usize = 8;
    const REG_RSI: usize = 9;
    const REG_RBP: usize = 10;
    const REG_RBX: usize = 11;
    const REG_RDX: usize = 12;
    const REG_RAX: usize = 13;
    const REG_RCX: usize = 14;
    const REG_EFL: usize = 17;

    /// Arm `rvas` (guest RVAs) as watchpoints and install the SIGTRAP handler.
    ///
    /// # Safety
    /// The image bytes at `base + rva` must be writable and must not run while
    /// the patches are being installed.
    pub unsafe fn arm(image_base: u64, rvas: &[u64]) {
        BASE.store(image_base, std::sync::atomic::Ordering::SeqCst);
        for (slot, &rva) in rvas.iter().enumerate().take(MAX_WATCH) {
            let address = (image_base + rva) as *mut u8;
            WATCH_ORIG[slot].store(address.read(), std::sync::atomic::Ordering::SeqCst);
            WATCH_RVA[slot].store(rva, std::sync::atomic::Ordering::SeqCst);
            address.write_volatile(0xCC);
        }
        let mut action: SigAction = std::mem::zeroed();
        action.sa_sigaction = trap_handler as *const () as usize;
        action.sa_flags = super::LIBC_SA_SIGINFO | super::LIBC_SA_NODEFER;
        super::sigaction(super::LIBC_SIGTRAP, &action, std::ptr::null_mut());
    }

    fn self_address(rva: u64) -> *mut u8 {
        let base = BASE.load(std::sync::atomic::Ordering::SeqCst);
        (base + rva) as *mut u8
    }

    /// Introspect a value that looks like a guest address: dump its first
    /// words so payload/location structs can be read at panic time.
    fn describe(
        guest_note: &dyn Fn(u64) -> String,
        value: u64,
        label: &str,
        push: &mut dyn FnMut(&str),
    ) {
        let base = BASE.load(std::sync::atomic::Ordering::SeqCst);
        if base == 0 || value < base {
            return;
        }
        let pointer = value as *const u64;
        let line = format!(
            "  {label} -> 0x{value:X}{} [0]={:#X} [1]={:#X} [2]={:#X} [3]={:#X}\n",
            guest_note(value),
            unsafe { pointer.read() },
            unsafe { pointer.add(1).read() },
            unsafe { pointer.add(2).read() },
            unsafe { pointer.add(3).read() },
        );
        push(&line);
    }

    /// SIGTRAP handler: log the hit, then either re-arm after a single step or
    /// un-patch, set TF, and re-execute the instruction below the int3.
    extern "C" fn trap_handler(_signal: i32, _info: *mut u8, context: *mut u8) {
        unsafe {
            let context = context.cast::<UContext>();
            let gregs = &mut (*context).uc_mcontext.gregs;
            let pending = PENDING.load(std::sync::atomic::Ordering::SeqCst);
            if pending >= 0 {
                // Single step finished: re-arm and resume normal execution.
                let slot = pending as usize;
                self_address(WATCH_RVA[slot].load(std::sync::atomic::Ordering::SeqCst))
                    .write_volatile(0xCC);
                PENDING.store(-1, std::sync::atomic::Ordering::SeqCst);
                gregs[REG_EFL] &= !EFLAGS_TF;
                return;
            }

            let rip = gregs[super::REG_RIP];
            let hit_address = rip - 1; // int3 leaves RIP after the breakpoint
            let base = BASE.load(std::sync::atomic::Ordering::SeqCst);
            let mut slot = None;
            for (candidate, watch) in WATCH_RVA.iter().enumerate() {
                let rva = watch.load(std::sync::atomic::Ordering::SeqCst);
                if rva != NO_RVA && base + rva == hit_address {
                    slot = Some(candidate);
                    break;
                }
            }
            let Some(slot) = slot else {
                // Not ours: print and die so the condition is visible.
                libc_write(2, b"unknown SIGTRAP\n".as_ptr(), 15);
                libc_exit(133);
            };

            let rva = WATCH_RVA[slot].load(std::sync::atomic::Ordering::SeqCst);
            let mut buffer = [0u8; 512];
            let mut cursor = 0usize;
            let mut push = |text: &str| {
                for byte in text.bytes() {
                    if cursor < buffer.len() - 1 {
                        buffer[cursor] = byte;
                        cursor += 1;
                    }
                }
            };
            let return_address = (gregs[super::REG_RSP] as *const u64).read_unaligned();
            push(&format!(
                "[watch] rva=0x{rva:X} rcx=0x{:X} rdx=0x{:X} r8=0x{:X} r9=0x{:X} rdi=0x{:X} rsi=0x{:X} rbx=0x{:X} rbp=0x{:X} rax=0x{:X} [rsp]=0x{:X}\n",
                gregs[REG_RCX],
                gregs[REG_RDX],
                gregs[REG_R8],
                gregs[REG_R9],
                gregs[REG_RDI],
                gregs[REG_RSI],
                gregs[REG_RBX],
                gregs[REG_RBP],
                gregs[REG_RAX],
                return_address,
            ));
            {
                let base = BASE.load(std::sync::atomic::Ordering::SeqCst);
                let size = super::CRASH_GUEST_SIZE;
                let guest_note = |address: u64| -> String {
                    if base != 0 && address >= base && address < base + size {
                        format!(" (guest rva 0x{:X})", address - base)
                    } else {
                        String::new()
                    }
                };
                describe(&guest_note, gregs[REG_RCX], "rcx", &mut push);
                describe(&guest_note, gregs[REG_RDX], "rdx", &mut push);
            }
            libc_write(2, buffer.as_ptr(), cursor);

            // Un-patch and single-step over the original instruction.
            let address = self_address(rva);
            address.write_volatile(WATCH_ORIG[slot].load(std::sync::atomic::Ordering::SeqCst));
            gregs[super::REG_RIP] = hit_address;
            gregs[REG_EFL] |= EFLAGS_TF;
            PENDING.store(slot as i64, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Arm guest watchpoints (see `tracer`).
///
/// # Safety
/// The image bytes must be writable and not executing during arming.
#[cfg(debug_assertions)]
pub unsafe fn arm_guest_watchpoints(image_base: u64, rvas: &[u64]) {
    unsafe { tracer::arm(image_base, rvas) }
}

impl Drop for GsBaseGuard {
    fn drop(&mut self) {
        drop(self.errors.take());
        ACTIVE_GUEST.with(|active| active.replace(self.previous_guest.take()));
        unsafe {
            let _ = syscall(SYS_ARCH_PRCTL, ARCH_SET_GS, self.previous);
        }
    }
}

/// Linux host thread ID (`gettid`, x86-64 syscall 186).
pub fn current_thread_id() -> u32 {
    unsafe { syscall(186) as u32 }
}

fn write_usize(buffer: &mut [u8], offset: usize, value: usize) {
    let bytes = value.to_ne_bytes();
    buffer[offset..offset + bytes.len()].copy_from_slice(&bytes);
}

fn align_up(value: usize, alignment: usize) -> io::Result<usize> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "alignment overflow"))
}

fn is_map_failed(ptr: *mut c_void) -> bool {
    ptr as isize == -1
}

// A Win32 thread may exit from inside its entry point, without returning
// through the guest CRT. Keep the SysV worker's continuation outside that call.
thread_local! {
    static WORKER_STACK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

std::arch::global_asm!(
    ".text",
    ".globl mead_call_worker",
    ".hidden mead_call_worker",
    ".type mead_call_worker,@function",
    "mead_call_worker:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdx], rsp",
    "mov rcx, rsi",
    "sub rsp, 40", // Win64 home space and call alignment.
    "call rdi",
    "add rsp, 40",
    "jmp .Lmead_worker_return",
    ".size mead_call_worker, .-mead_call_worker",
    ".globl mead_exit_worker",
    ".hidden mead_exit_worker",
    ".type mead_exit_worker,@function",
    "mead_exit_worker:",
    "mov rsp, rdi",
    "mov eax, esi",
    ".Lmead_worker_return:",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".size mead_exit_worker, .-mead_exit_worker",
);

unsafe extern "C" {
    fn mead_call_worker(start: usize, parameter: usize, stack: *mut usize) -> u32;
    fn mead_exit_worker(stack: usize, code: u32) -> !;
}

/// Call a Win64 thread entry point, returning its explicit exit code or result.
///
/// The guest may terminate without unwinding. Callers must keep host cleanup
/// outside the guest call.
pub unsafe fn call_guest_worker(start: usize, parameter: usize) -> u32 {
    WORKER_STACK.with(|stack| {
        let code = unsafe { mead_call_worker(start, parameter, stack.as_ptr()) };
        stack.set(0);
        code
    })
}

/// Exit the current managed worker. Returns false outside a worker entry.
pub fn exit_guest_worker(code: u32) -> bool {
    let stack = WORKER_STACK.with(|stack| stack.get());
    if stack == 0 {
        return false;
    }
    unsafe { mead_exit_worker(stack, code) }
}

#[cfg(test)]
mod guest_thread_tests {
    use super::GuestThreadEnvironment;

    #[test]
    fn teb_stack_bounds_include_the_running_thread_stack() {
        let marker = 0u8;
        let address = std::ptr::addr_of!(marker) as usize;
        let environment = GuestThreadEnvironment::new(0x140000000);
        let teb = environment.teb_base() as *const usize;
        let (base, limit) = unsafe { (teb.add(1).read(), teb.add(2).read()) };
        assert!(limit <= address && address < base);
    }

    #[test]
    fn active_teb_error_slots_share_state_with_the_runtime() {
        let environment = GuestThreadEnvironment::new(0);
        let teb = environment.teb_base() as *mut u8;
        let _guard = environment.activate().unwrap();
        mead_rt::set_guest_last_error(123);
        assert_eq!(unsafe { teb.add(0x68).cast::<u32>().read_unaligned() }, 123);
        unsafe { teb.add(0x1250).cast::<i32>().write_unaligned(-7) };
        assert_eq!(mead_rt::guest_last_status(), -7);
    }

    #[test]
    fn active_teb_exposes_independent_static_tls_slots() {
        let environment = GuestThreadEnvironment::new(0x140000000);
        assert!(GuestThreadEnvironment::install_active_tls(1, &[7], 0).is_err());
        let exe_tls = environment.install_tls_block(0, &[42], 1).unwrap();
        {
            let _guard = environment.activate().unwrap();
            GuestThreadEnvironment::install_active_tls(1, &[7], 3).unwrap();
            let vector: *const usize;
            unsafe {
                std::arch::asm!("mov {}, gs:[0x58]", out(reg) vector,
                    options(nostack, readonly, preserves_flags));
                assert_eq!(vector.read(), exe_tls as usize);
                let dll_tls = vector.add(1).read() as *mut u8;
                assert_eq!(std::slice::from_raw_parts(dll_tls, 4), &[7, 0, 0, 0]);
                dll_tls.write(8);
                GuestThreadEnvironment::install_active_tls(1, &[7], 3).unwrap();
                assert_eq!(dll_tls.read(), 8);
            }
            GuestThreadEnvironment::clear_active_tls(1);
            assert_eq!(environment.tls_slot(1), Some(0));
        }
        assert!(!GuestThreadEnvironment::is_active());
    }
}
