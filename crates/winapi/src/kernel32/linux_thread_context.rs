//! Win64 context access for local threads parked in guest code.

use super::{ChildThread, GUEST_DLL_MODULES};
use libc::{c_int, c_void, ucontext_t};
use std::{
    ptr,
    sync::{
        atomic::{
            AtomicPtr, AtomicU32,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
        Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

const FREE: u32 = 0;
const REQUESTED: u32 = 1;
const CAPTURING: u32 = 2;
const PARKED: u32 = 3;
const RESUME: u32 = 4;
const AMD64: u32 = 0x0010_0000;
const CONTROL: u32 = 1;
const INTEGER: u32 = 2;

struct Slot {
    tid: AtomicU32,
    state: AtomicU32,
    count: AtomicU32,
    frame: AtomicPtr<ucontext_t>,
}

static SLOTS: [Slot; 64] = [const {
    Slot {
        tid: AtomicU32::new(0),
        state: AtomicU32::new(FREE),
        count: AtomicU32::new(0),
        frame: AtomicPtr::new(ptr::null_mut()),
    }
}; 64];

// Only requesters take this lock, and the signal handler never calls into Mead.
static REQUESTS: Mutex<()> = Mutex::new(());

fn wake(state: &AtomicU32) {
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            state.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            1,
        )
    };
}

fn wait(state: &AtomicU32, value: u32, timeout: *const libc::timespec) {
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            state.as_ptr(),
            libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
            value,
            timeout,
        )
    };
}

unsafe extern "C" fn park(_: c_int, info: *mut libc::siginfo_t, frame: *mut c_void) {
    if info.is_null()
        || unsafe { (*info).si_code } != libc::SI_TKILL
        || unsafe { (*info).si_pid() } != unsafe { libc::getpid() }
    {
        return;
    }
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    let Some(slot) = SLOTS.iter().find(|slot| slot.tid.load(Acquire) == tid) else {
        return;
    };
    if slot
        .state
        .compare_exchange(REQUESTED, CAPTURING, AcqRel, Acquire)
        .is_err()
    {
        return;
    }
    let errno = unsafe { libc::__errno_location() };
    let saved_errno = unsafe { errno.read() };
    slot.frame.store(frame.cast(), Relaxed);
    slot.state.store(PARKED, Release);
    wake(&slot.state);
    while slot.state.load(Acquire) == PARKED {
        wait(&slot.state, PARKED, ptr::null());
    }
    slot.frame.store(ptr::null_mut(), Relaxed);
    slot.state.store(FREE, Release);
    wake(&slot.state);
    unsafe { errno.write(saved_errno) };
}

fn signal() -> Result<c_int, u32> {
    static SIGNAL: OnceLock<Result<c_int, u32>> = OnceLock::new();
    *SIGNAL.get_or_init(|| unsafe {
        let signal = libc::SIGRTMIN() + 5;
        if signal > libc::SIGRTMAX() {
            return Err(50);
        }
        let mut previous: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal, ptr::null(), &mut previous) != 0
            || previous.sa_sigaction != libc::SIG_DFL
        {
            return Err(50);
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        action.sa_sigaction = park as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(signal, &action, ptr::null_mut()) != 0 {
            return Err(50);
        }
        Ok(signal)
    })
}

fn release(slot: &Slot) {
    slot.state.store(RESUME, Release);
    wake(&slot.state);
    loop {
        let state = slot.state.load(Acquire);
        if state == FREE {
            break;
        }
        wait(&slot.state, state, ptr::null());
    }
    slot.count.store(0, Relaxed);
    slot.tid.store(0, Release);
}

pub(super) fn suspend(thread: &ChildThread) -> Result<u32, u32> {
    let pid = unsafe { libc::getpid() };
    if thread.process_id != super::GetCurrentProcessId() || thread.id == super::GetCurrentThreadId()
    {
        return Err(50);
    }
    // Take the snapshot while the target can still finish host calls.
    let mut images: Vec<_> = GUEST_DLL_MODULES
        .lock()
        .unwrap()
        .values()
        .map(|module| (module.base, module.size))
        .collect();
    images.push((
        mead_rt::guest_image_base() as usize,
        mead_rt::guest_image_size() as usize,
    ));
    let signal = signal()?;
    let _requests = REQUESTS.lock().unwrap();
    if thread.finished.load(Acquire) {
        return Err(5);
    }
    if let Some(slot) = find(thread.id) {
        let previous = slot.count.load(Relaxed);
        if previous >= 127 {
            return Err(156);
        }
        slot.count.store(previous + 1, Relaxed);
        return Ok(previous);
    }
    let slot = SLOTS
        .iter()
        .find(|slot| slot.tid.load(Relaxed) == 0)
        .ok_or(8u32)?;
    slot.state.store(REQUESTED, Relaxed);
    slot.tid.store(thread.id, Release);
    if unsafe { libc::syscall(libc::SYS_tgkill, pid, thread.id, signal) } != 0 {
        slot.state.store(FREE, Relaxed);
        slot.tid.store(0, Release);
        return Err(6);
    }
    let deadline = Instant::now() + Duration::from_millis(100);
    loop {
        let state = slot.state.load(Acquire);
        if state == PARKED {
            break;
        }
        if state == CAPTURING {
            wait(&slot.state, state, ptr::null());
            continue;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if slot.state.compare_exchange(REQUESTED, FREE, AcqRel, Acquire).is_ok() {
                slot.tid.store(0, Release);
                return Err(50);
            }
            continue;
        }
        let timeout = libc::timespec {
            tv_sec: remaining.as_secs() as libc::time_t,
            tv_nsec: remaining.subsec_nanos().into(),
        };
        wait(&slot.state, state, &timeout);
    }
    let frame = unsafe { &*slot.frame.load(Relaxed) };
    let ip = frame.uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
    if !images
        .iter()
        .any(|&(base, size)| ip.wrapping_sub(base) < size)
    {
        // Resuming host code immediately avoids retaining host locks across API calls.
        release(slot);
        return Err(50);
    }
    slot.count.store(1, Relaxed);
    Ok(0)
}

fn find(tid: u32) -> Option<&'static Slot> {
    SLOTS
        .iter()
        .find(|slot| slot.tid.load(Relaxed) == tid && slot.count.load(Relaxed) != 0)
}

pub(super) fn resume(tid: u32) -> u32 {
    let _requests = REQUESTS.lock().unwrap();
    let Some(slot) = find(tid) else {
        return 0;
    };
    let previous = slot.count.load(Relaxed);
    if previous == 1 {
        release(slot);
    } else {
        slot.count.store(previous - 1, Relaxed);
    }
    previous
}

fn flags(context: *const u8) -> Result<u32, u32> {
    if context.is_null() || context.addr() % 16 != 0 {
        return Err(87);
    }
    let flags = unsafe { context.add(0x30).cast::<u32>().read() };
    if flags & AMD64 == 0 || flags & !(AMD64 | CONTROL | INTEGER) != 0 {
        return Err(50);
    }
    Ok(flags)
}

const INTEGER_REGISTERS: [c_int; 16] = [
    libc::REG_RAX,
    libc::REG_RCX,
    libc::REG_RDX,
    libc::REG_RBX,
    libc::REG_RSP,
    libc::REG_RBP,
    libc::REG_RSI,
    libc::REG_RDI,
    libc::REG_R8,
    libc::REG_R9,
    libc::REG_R10,
    libc::REG_R11,
    libc::REG_R12,
    libc::REG_R13,
    libc::REG_R14,
    libc::REG_R15,
];

unsafe fn capture(frame: &ucontext_t, context: *mut u8, flags: u32) {
    let registers = &frame.uc_mcontext.gregs;
    if flags & INTEGER != 0 {
        for (index, &register) in INTEGER_REGISTERS
            .iter()
            .enumerate()
            .filter(|&(index, _)| index != 4)
        {
            unsafe {
                context
                    .add(0x78 + index * 8)
                    .cast::<u64>()
                    .write(registers[register as usize] as u64)
            };
        }
    }
    if flags & CONTROL != 0 {
        let selectors = registers[libc::REG_CSGSFS as usize] as u64;
        unsafe {
            context.add(0x38).cast::<u16>().write(selectors as u16);
            context
                .add(0x42)
                .cast::<u16>()
                .write((selectors >> 48) as u16);
            context
                .add(0x44)
                .cast::<u32>()
                .write(registers[libc::REG_EFL as usize] as u32);
            context
                .add(0x98)
                .cast::<u64>()
                .write(registers[libc::REG_RSP as usize] as u64);
            context
                .add(0xf8)
                .cast::<u64>()
                .write(registers[libc::REG_RIP as usize] as u64);
        }
    }
}

unsafe fn restore(frame: &mut ucontext_t, context: *const u8, flags: u32) {
    let registers = &mut frame.uc_mcontext.gregs;
    if flags & INTEGER != 0 {
        for (index, &register) in INTEGER_REGISTERS
            .iter()
            .enumerate()
            .filter(|&(index, _)| index != 4)
        {
            registers[register as usize] =
                unsafe { context.add(0x78 + index * 8).cast::<u64>().read() } as i64;
        }
    }
    if flags & CONTROL != 0 {
        // Preserve segment selectors and privileged or reserved EFLAGS bits.
        const USER_FLAGS: i64 = 0x0005_0dd5;
        let flags = unsafe { context.add(0x44).cast::<u32>().read() } as i64;
        registers[libc::REG_EFL as usize] =
            (registers[libc::REG_EFL as usize] & !USER_FLAGS) | (flags & USER_FLAGS);
        registers[libc::REG_RSP as usize] =
            unsafe { context.add(0x98).cast::<u64>().read() } as i64;
        registers[libc::REG_RIP as usize] =
            unsafe { context.add(0xf8).cast::<u64>().read() } as i64;
    }
}

pub(super) unsafe fn context(
    thread: &ChildThread,
    buffer: *mut u8,
    write: bool,
) -> Result<(), u32> {
    let flags = flags(buffer)?;
    let _requests = REQUESTS.lock().unwrap();
    if thread.process_id != super::GetCurrentProcessId() || thread.finished.load(Acquire) {
        return Err(50);
    }
    let slot = find(thread.id).ok_or(50u32)?;
    let frame = slot.frame.load(Relaxed);
    unsafe {
        if write {
            restore(&mut *frame, buffer, flags);
        } else {
            capture(&*frame, buffer, flags);
        }
    }
    Ok(())
}
