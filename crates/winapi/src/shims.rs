//! Win64→SysV trampolines for forwarding guest calls to host functions.
//!
//! A guest (Win64 ABI) calls the shim; the shim shuffles arguments into the
//! SysV order and calls the host function, returning its `rax` result.
//!
//! Register slots differ: Win64 passes args 1-4 in `rcx, rdx, r8, r9`; SysV
//! passes args 1-6 in `rdi, rsi, rdx, rcx, r8, r9`. So the shim moves
//! args 1-4 into `rdi, rsi, rdx, rcx`, then loads args 5-6 from the caller's
//! stack into `r8, r9`, and copies args 7-12 downward onto the stack.
//!
//! Argument classes: Vulkan entry points pass integers, handles and pointers
//! only — those land in the same registers on both ABIs, so a uniform shim is
//! correct. Functions with floating-point arguments (notably some GL entry
//! points) need per-signature shims and are *not* handled here; the resolver
//! must not route them through this generator.
//!
//! Stack layout at shim entry (Win64, `rsp = E`, `E % 16 == 8`):
//! ```text
//! [E + 0x00] return address
//! [E + 0x08] arg1 home (shadow space)
//! [E + 0x10] arg2 home
//! [E + 0x18] arg3 home
//! [E + 0x20] arg4 home
//! [E + 0x28] arg5, arg6, ... (caller's stack arguments)
//! ```
//! SysV requires, at the `call` instruction: `rsp % 16 == 0`, and arg7+
//! contiguous at `[rsp]` upward (they become `[rsp+8]`, `[rsp+16]`, … after
//! the call pushes the return address).

/// Bytes needed for one shim.
pub const SHIM_SIZE: usize = 128;

/// Number of stack arguments copied downward (args 7-12).
const STACK_ARGS: usize = 6;

/// Encode one Win64→SysV shim at `destination`, forwarding to `host`.
///
/// # Safety
/// `destination` must point to at least `SHIM_SIZE` writable bytes that will
/// be executable before the guest reaches this code. The host address must
/// belong to a function whose arguments are all integer/pointer class.
pub unsafe fn write(destination: *mut u8, host: usize) {
    let mut code = [0u8; SHIM_SIZE];
    let mut cursor = 0usize;
    let mut emit = |bytes: &[u8]| {
        let end = cursor + bytes.len();
        code[cursor..end].copy_from_slice(bytes);
        cursor = end;
    };

    // mov rdi, rcx   (SysV arg1 = Win64 arg1)
    emit(&[0x48, 0x89, 0xCF]);
    // mov rsi, rdx   (arg2)
    emit(&[0x48, 0x89, 0xD6]);
    // mov rdx, r8    (arg3)
    emit(&[0x4C, 0x89, 0xC2]);
    // mov rcx, r9    (arg4)
    emit(&[0x4C, 0x89, 0xC9]);
    // sub rsp, 0x38  (six stack-arg homes; 0x38 % 16 == 8 keeps the call aligned)
    emit(&[0x48, 0x81, 0xEC, 0x38, 0x00, 0x00, 0x00]);

    // Win64 args now sit at [rsp + 0x28 + 0x38 + 8*i] for arg (5 + i):
    //   arg5 = [rsp+0x60], arg6 = [rsp+0x68], arg7 = [rsp+0x70], ...
    // mov r8, qword [rsp+0x60]   (SysV arg5)
    emit(&[0x4C, 0x8B, 0x44, 0x24, 0x60]);
    // mov r9, qword [rsp+0x68]   (SysV arg6)
    emit(&[0x4C, 0x8B, 0x4C, 0x24, 0x68]);

    for index in 0..STACK_ARGS {
        // Stack args live at [E + 0x28 + 8*i] with arg5 at i=0; the copies
        // take args 7-12, i.e. i = index + 2. Relative to rsp after the
        // 0x38 sub: source = 0x28 + 0x38 + 8*(index + 2) = 0x70 + 8*index.
        let source = 0x28 + 0x38 + 8 * (index + 2);
        let target = 8 * index;
        // mov rax, qword [rsp + source]
        if source < 0x80 {
            emit(&[0x48, 0x8B, 0x44, 0x24, source as u8]);
        } else {
            emit(&[0x48, 0x8B, 0x84, 0x24]);
            emit(&(source as u32).to_le_bytes());
        }
        // mov [rsp + target], rax
        if target < 0x80 {
            emit(&[0x48, 0x89, 0x44, 0x24, target as u8]);
        } else {
            emit(&[0x48, 0x89, 0x84, 0x24]);
            emit(&(target as u32).to_le_bytes());
        }
    }

    // mov rax, host ; call rax
    emit(&[0x48, 0xB8]);
    emit(&host.to_le_bytes());
    emit(&[0xFF, 0xD0]);
    // add rsp, 0x38
    emit(&[0x48, 0x81, 0xC4, 0x38, 0x00, 0x00, 0x00]);
    // ret
    emit(&[0xC3]);

    std::ptr::copy_nonoverlapping(code.as_ptr(), destination, cursor);
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    /// Host function with two args — verifies the register shuffle.
    unsafe extern "C" fn host_two(a0: usize, a1: usize) -> usize {
        let mut bad = 0usize;
        if a0 != 3 {
            bad |= 1
        }
        if a1 != 4 {
            bad |= 2
        }
        bad
    }

    /// Host function with nine args — exercises register + stack shuffling.
    unsafe extern "C" fn host_nine(
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
        a6: usize,
        a7: usize,
        a8: usize,
    ) -> usize {
        // Incoming stack: [rbp+8]=retaddr, [rbp+0x10]=arg7, [rbp+0x18]=arg8,
        // [rbp+0x20]=arg8+1 ... (SysV stack args).
        let rbp_value: usize;
        std::arch::asm!("mov {}, rbp", out(reg) rbp_value);
        for index in 1..6usize {
            let value = unsafe { *((rbp_value as *const usize).add(index)) };
            eprintln!(
                "[host_nine stack] rbp+0x{offset:X} = 0x{value:X}",
                offset = index * 8
            );
        }
        eprintln!("[host_nine] got a0={a0} a1={a1} a2={a2} a3={a3} a4={a4} a5={a5} a6={a6} a7={a7} a8={a8}");
        let mut bad = 0usize;
        if a0 != 1 {
            bad |= 1
        }
        if a1 != 2 {
            bad |= 2
        }
        if a2 != 3 {
            bad |= 4
        }
        if a3 != 4 {
            bad |= 8
        }
        if a4 != 5 {
            bad |= 16
        }
        if a5 != 6 {
            bad |= 32
        }
        if a6 != 7 {
            bad |= 64
        }
        if a7 != 8 {
            bad |= 128
        }
        if a8 != 9 {
            bad |= 256
        }
        bad
    }

    /// Call `shim` with a **manually constructed** Win64 frame:
    /// args 1-4 pinned to rcx/rdx/r8/r9, shadow space reserved, args 5+
    /// placed immediately above the shadow (arg5 at [rsp+0x20] at the call).
    /// All other inputs are pinned to specific registers or left to the
    /// allocator *after* pinning, so no explicit mov can clobber an input.
    #[allow(clippy::too_many_arguments)]
    unsafe fn call_win64(
        shim: usize,
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
        a6: usize,
        a7: usize,
        a8: usize,
    ) -> usize {
        let result: usize;
        unsafe {
            std::arch::asm!(
                // Frame: shadow space [rsp+0x00..0x20) + stack args above.
                // 0x50 = 10 qwords, 80 % 16 == 0 keeps the call aligned.
                "sub rsp, 0x50",
                // arg5..arg9 immediately above the shadow space; rax is the
                // placement scratch (clobbered by the call anyway).
                "mov rax, {0}", "mov [rsp+0x20], rax",
                "mov rax, {1}", "mov [rsp+0x28], rax",
                "mov rax, {2}", "mov [rsp+0x30], rax",
                "mov rax, {3}", "mov [rsp+0x38], rax",
                "mov rax, {4}", "mov [rsp+0x40], rax",
                // Register arguments are pinned, not mov'ed; the shim pointer
                // lives in r11 so the template calls it directly.
                "call r11",
                "add rsp, 0x50",
                in(reg) a4,
                in(reg) a5,
                in(reg) a6,
                in(reg) a7,
                in(reg) a8,
                in("rcx") a0,
                in("rdx") a1,
                in("r8") a2,
                in("r9") a3,
                in("r11") shim,
                lateout("rax") result,
                lateout("r10") _,
            );
        }
        result
    }

    #[test]
    fn dumps_shim_bytes() {
        let pool = crate::host_executable_pool(SHIM_SIZE * 2);
        unsafe { write(pool.as_mut_ptr(), 0x1234_5678_9ABC_DEF0usize) };
        for chunk in 0..9usize {
            let start = chunk * 16;
            let hex: Vec<String> = pool[start..start + 16]
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect();
            eprintln!("shim[0x{start:02X}] = {}", hex.join(" "));
        }
    }

    /// Point the shim at a probe that shows every arriving value.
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
        let rbp_value: usize;
        std::arch::asm!("mov {}, rbp", out(reg) rbp_value);
        let rsp_value: usize;
        std::arch::asm!("mov {}, rsp", out(reg) rsp_value);
        eprintln!(
            "[probe] rbp={rbp_value:#X} rsp={rsp_value:#X} diff={:#X}",
            rbp_value - rsp_value
        );
        for index in 0..8usize {
            let value = unsafe { *((rbp_value as *const usize).add(index)) };
            eprintln!(
                "[probe stack] rbp+0x{offset:X} = 0x{value:X}",
                offset = index * 8
            );
        }
        eprintln!(
            "[probe] rdi={rdi} rsi={rsi} rdx={rdx} rcx={rcx} r8={r8} r9={r9} stack0={stack0} stack1={stack1} stack2={stack2}"
        );
        0
    }

    #[test]
    fn probe_forwarding() {
        let pool = crate::host_executable_pool(SHIM_SIZE * 2);
        unsafe { write(pool.as_mut_ptr(), probe_all as *const () as usize) };
        let fingerprint =
            unsafe { call_win64(pool.as_mut_ptr() as usize, 1, 2, 3, 4, 5, 6, 7, 8, 9) };
        let _ = fingerprint;
    }

    #[test]
    fn shuffles_register_arguments() {
        let pool = crate::host_executable_pool(SHIM_SIZE);
        unsafe { write(pool.as_mut_ptr(), host_two as *const () as usize) };
        // Two-arg call: shadow + nothing above.
        let result: usize;
        unsafe {
            std::arch::asm!(
                "sub rsp, 0x20",
                "mov rcx, 3", "mov rdx, 4",
                "call {shim}",
                "add rsp, 0x20",
                shim = in(reg) pool.as_mut_ptr() as usize,
                lateout("rax") result,
            );
        }
        assert_eq!(result, 0);
    }

    #[test]
    fn shuffles_stack_arguments() {
        let pool = crate::host_executable_pool(SHIM_SIZE * 2);
        unsafe { write(pool.as_mut_ptr(), host_nine as *const () as usize) };
        let fingerprint =
            unsafe { call_win64(pool.as_mut_ptr() as usize, 1, 2, 3, 4, 5, 6, 7, 8, 9) };
        assert_eq!(
            fingerprint, 0,
            "fingerprint bits mark which args arrived wrong"
        );
    }
}
