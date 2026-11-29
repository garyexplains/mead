#![cfg(debug_assertions)]
//! Observe a generated shim's entry state with the int3 tracer.
#![cfg(target_os = "linux")]

use mead_host::linux::arm_guest_watchpoints;
use mead_winapi::shims;

unsafe extern "C" fn probe_all(
    rdi: usize,
    rsi: usize,
    rdx: usize,
    rcx: usize,
    r8: usize,
    r9: usize,
    stack0: usize,
    stack1: usize,
    stack2: usize,
) -> usize {
    eprintln!(
        "[probe] rdi={rdi} rsi={rsi} rdx={rdx} rcx={rcx} r8={r8} r9={r9} stack0={stack0} stack1={stack1} stack2={stack2}"
    );
    0
}

#[test]
fn shim_entry_state() {
    unsafe {
        let pool = mead_winapi::host_executable_pool(128);
        shims::write(pool.as_mut_ptr(), probe_all as *const () as usize);

        // Arm an int3 at the shim's first instruction: the handler dumps GPRs.
        arm_guest_watchpoints(pool.as_ptr() as u64, &[0]);

        // Manually constructed Win64 call: args 1-4 in regs, args 5-9 above
        // the shadow space.
        let result: usize;
        std::arch::asm!(
            "sub rsp, 0x50",
            "mov r10, 5", "mov [rsp+0x20], r10",
            "mov r10, 6", "mov [rsp+0x28], r10",
            "mov r10, 7", "mov [rsp+0x30], r10",
            "mov r10, 8", "mov [rsp+0x38], r10",
            "mov r10, 9", "mov [rsp+0x40], r10",
            "mov rcx, 1", "mov rdx, 2", "mov r8, 3", "mov r9, 4",
            "call {shim}",
            "add rsp, 0x50",
            shim = in(reg) pool.as_mut_ptr() as usize,
            lateout("rax") result,
            lateout("r10") _,
        );
        let _ = result;
    }
}
