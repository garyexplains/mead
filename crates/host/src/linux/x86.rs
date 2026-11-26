//! Native transitions between Linux long mode and Windows x86 guest code.
use super::*;

const SYS_MODIFY_LDT: isize = 154;
const MODIFY_LDT_WRITE: u32 = 0x11;
const ARCH_GET_FS: usize = 0x1003;

const EXIT: u32 = u32::MAX;
const GATE_SIZE: usize = 16;

#[repr(C)]
#[derive(Default)]
pub struct Registers {
    pub ip: u32,
    pub sp: u32,
    pub ax: u32,
    pub dx: u32,
    bx: u32,
    bp: u32,
    si: u32,
    di: u32,
    pub fs_selector: u32,
    float_pending: u32,
    float_result: f64,
    cx: u32,
    flags: u32,
}

impl Registers {
    pub fn frame_pointer(&self) -> u32 {
        self.bp
    }

    /// General-purpose state available at a PE32 import gate.
    pub fn exception_context(&self, ip: u32, sp: u32) -> [u32; 179] {
        let mut context = [0; 179];
        context[0] = 0x0001_0003; // CONTEXT_i386 | CONTROL | INTEGER
        context[36] = self.fs_selector;
        context[39..=45].copy_from_slice(&[self.di, self.si, self.bx, self.dx, self.cx, self.ax, self.bp]);
        context[46..=50].copy_from_slice(&[ip, 0x23, self.flags, sp, 0x2b]);
        context
    }

    pub fn restore_exception_context(&mut self, context: &[u32; 179]) {
        [self.di, self.si, self.bx, self.dx, self.cx, self.ax, self.bp] =
            context[39..=45].try_into().unwrap();
        self.ip = context[46];
        self.sp = context[49];
        self.flags = context[48];
    }

    pub fn set_float_result(&mut self, value: f64) {
        self.float_result = value;
        self.float_pending = 1;
    }
}

std::arch::global_asm!(
    ".text",
    ".global mead_x86_resume",
    "mead_x86_resume:",
    "push rbx",
    "push rbp",
    "push r14",
    "push r15",
    // r15 points at the saved host FS in both the return gate and the crash
    // shim. Guest compatibility-mode code cannot address r14 or r15.
    "push rsi",
    "mov r14, rdi",
    "mov r15, rsp",
    "test rsi, rsi",
    "jz 2f",
    "mov fs, word ptr [r14 + 32]",
    "2:",
    "cmp dword ptr [r14 + 36], 0",
    "je 3f",
    "fld qword ptr [r14 + 40]",
    "mov dword ptr [r14 + 36], 0",
    "3:",
    "mov ax, 0x2b",
    "mov ds, ax",
    "mov es, ax",
    // Restore arithmetic flags and DF in the guest. Clear host-sensitive
    // control flags such as TF and NT before the far return.
    "mov ecx, [r14 + 52]",
    "and ecx, 0xcd5",
    "or ecx, 0x202",
    "push rcx",
    "popfq",
    "mov esp, [r14 + 4]",
    "push 0x23",
    "mov eax, [r14]",
    "push rax",
    "mov eax, [r14 + 8]",
    "mov edx, [r14 + 12]",
    "mov ebx, [r14 + 16]",
    "mov ebp, [r14 + 20]",
    "mov esi, [r14 + 24]",
    "mov edi, [r14 + 28]",
    "mov ecx, [r14 + 48]",
    "retfq",
    ".global mead_x86_gate",
    ".global mead_x86_gate_end",
    "mead_x86_gate:",
    "lea r9d, [rsp + 4]",
    "mov [r14 + 4], r9d",
    "mov r9d, [rsp]",
    "mov [r14 + 48], r9d",
    "mov [r14 + 8], eax",
    "mov [r14 + 12], edx",
    "mov [r14 + 16], ebx",
    "mov [r14 + 20], ebp",
    "mov [r14 + 24], esi",
    "mov [r14 + 28], edi",
    "mov rsp, r15",
    "pushfq",
    "pop r9",
    "mov [r14 + 52], r9d",
    "cld",
    "mov r8d, ecx",
    "mov rsi, [rsp]",
    "test rsi, rsi",
    "jz 4f",
    "xor eax, eax",
    "mov fs, ax",
    "mov edi, 0x1002",
    "mov eax, 158",
    "syscall",
    "test eax, eax",
    "jz 4f",
    "ud2",
    "4:",
    "mov eax, r8d",
    "add rsp, 8",
    "pop r15",
    "pop r14",
    "pop rbp",
    "pop rbx",
    "ret",
    "mead_x86_gate_end:",
);

// Position-independent PE32 stdcall entry point. Running this in compatibility
// mode preserves ECX, EFLAGS, and the guest segment selectors at the call site.
std::arch::global_asm!(
    ".text",
    ".code32",
    "mead_x86_capture_context:",
    "push eax",
    "mov eax, [esp + 8]",
    "mov [eax + 0x9c], edi",
    "mov [eax + 0xa0], esi",
    "mov [eax + 0xa4], ebx",
    "mov [eax + 0xa8], edx",
    "mov [eax + 0xac], ecx",
    "mov edx, [esp]",
    "mov [eax + 0xb0], edx",
    "mov [eax + 0xb4], ebp",
    "mov edx, [esp + 4]",
    "mov [eax + 0xb8], edx",
    "pushfd",
    "pop edx",
    "mov [eax + 0xc0], edx",
    "lea edx, [esp + 12]",
    "mov [eax + 0xc4], edx",
    "xor edx, edx",
    "mov dx, gs",
    "mov [eax + 0x8c], edx",
    "mov dx, fs",
    "mov [eax + 0x90], edx",
    "mov dx, es",
    "mov [eax + 0x94], edx",
    "mov dx, ds",
    "mov [eax + 0x98], edx",
    "mov dx, cs",
    "mov [eax + 0xbc], edx",
    "mov dx, ss",
    "mov [eax + 0xc8], edx",
    // CONTEXT_i386 | CONTROL | INTEGER | SEGMENTS.
    "mov dword ptr [eax], 0x00010007",
    "push dword ptr [eax + 0xc0]",
    "popfd",
    "mov edx, [eax + 0xa8]",
    "pop eax",
    "ret 4",
    "mead_x86_capture_context_end:",
    ".code64",
);

unsafe extern "C" {
    fn mead_x86_resume(registers: *mut Registers, host_fs: usize) -> u32;
    static mead_x86_gate: u8;
    static mead_x86_gate_end: u8;
    static mead_x86_capture_context: u8;
    static mead_x86_capture_context_end: u8;
}

impl ExecutableMapping {
    /// Reserve a bounded, low address range without replacing any host mapping.
    pub fn allocate_x86(size: usize, preferred: u32) -> io::Result<Self> {
        let size = align_up(size.max(1), PAGE_SIZE)?;
        let candidates = std::iter::once(preferred as usize).chain(
            (0x1000_0000..0x7000_0000).step_by(BASE_ALIGNMENT.max(size.next_power_of_two())),
        );
        for base in candidates {
            if base < BASE_ALIGNMENT
                || !base.is_multiple_of(BASE_ALIGNMENT)
                || base.checked_add(size).is_none_or(|end| end > 0x8000_0000)
            {
                continue;
            }
            let memory = unsafe {
                mmap(
                    base as *mut c_void,
                    size,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if memory as usize == base {
                return Ok(Self {
                    base: NonNull::new(memory.cast()).unwrap(),
                    size,
                });
            }
            if !is_map_failed(memory) {
                unsafe { munmap(memory, size) };
            }
        }
        Err(io::Error::other("cannot reserve low x86 guest memory"))
    }
}

/// A compatibility-mode data segment for a guest thread's 32-bit TEB.
pub struct TebSegment(u32);

static TEB_SEGMENTS: std::sync::Mutex<[bool; 8192]> = std::sync::Mutex::new([false; 8192]);

impl TebSegment {
    pub fn new(base: u32) -> io::Result<Self> {
        #[repr(C)]
        struct UserDesc {
            entry: u32,
            base: u32,
            limit: u32,
            flags: u32,
        }
        let mut entries = TEB_SEGMENTS.lock().unwrap();
        let index = entries
            .iter()
            .position(|&used| !used)
            .ok_or_else(|| io::Error::other("no x86 TEB segments available"))?;
        let descriptor = UserDesc {
            entry: index as u32,
            base,
            limit: 0xfffff,
            flags: 0x51, // 32-bit writable data, page limit, usable.
        };
        let status = unsafe {
            syscall(
                SYS_MODIFY_LDT,
                MODIFY_LDT_WRITE,
                &descriptor,
                std::mem::size_of::<UserDesc>(),
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        entries[index] = true;
        Ok(Self(index as u32))
    }

    pub fn selector(&self) -> u32 {
        (self.0 << 3) | 7 // LDT selector with user privilege level.
    }
}

impl Drop for TebSegment {
    fn drop(&mut self) {
        // Every transition restores the host FS before dropping the segment.
        TEB_SEGMENTS.lock().unwrap()[self.0 as usize] = false;
    }
}

pub struct Gates {
    mapping: ExecutableMapping,
    base: u32,
    count: usize,
    capture_context: u32,
    debug_break: u32,
}

// Gate bytes are immutable after construction. Each caller supplies its own registers.
unsafe impl Sync for Gates {}

impl Gates {
    pub fn new(count: usize) -> io::Result<Self> {
        let start = std::ptr::addr_of!(mead_x86_gate);
        let end = std::ptr::addr_of!(mead_x86_gate_end);
        let length = end as usize - start as usize;
        let capture = std::ptr::addr_of!(mead_x86_capture_context);
        let capture_end = std::ptr::addr_of!(mead_x86_capture_context_end);
        let capture_length = capture_end as usize - capture as usize;
        let breakpoint = [0xccu8, 0xc3]; // int3; ret
        let size = (count + 1)
            .checked_mul(GATE_SIZE)
            .and_then(|n| n.checked_add(length))
            .and_then(|n| n.checked_add(capture_length + breakpoint.len()))
            .ok_or_else(|| io::Error::other("too many x86 import gates"))?;
        let mut mapping = ExecutableMapping::allocate_x86(size, 0)?;
        let target = mapping.base() as u32;
        let base = target + length as u32;
        unsafe { std::ptr::copy_nonoverlapping(start, mapping.as_mut_ptr(), length) };
        for index in 0..=count {
            let id = if index == count { EXIT } else { index as u32 };
            // push ecx; mov ecx, id; push 0x33; push target; retf
            let mut gate = [0xcc; GATE_SIZE];
            gate[..2].copy_from_slice(&[0x51, 0xb9]);
            gate[2..6].copy_from_slice(&id.to_le_bytes());
            gate[6..9].copy_from_slice(&[0x6a, 0x33, 0x68]);
            gate[9..13].copy_from_slice(&target.to_le_bytes());
            gate[13] = 0xcb;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    gate.as_ptr(),
                    (base as *mut u8).add(index * GATE_SIZE),
                    GATE_SIZE,
                )
            };
        }
        let break_offset = size - breakpoint.len();
        let capture_offset = break_offset - capture_length;
        unsafe {
            std::ptr::copy_nonoverlapping(
                capture, mapping.as_mut_ptr().add(capture_offset), capture_length,
            );
            std::ptr::copy_nonoverlapping(
                breakpoint.as_ptr(), mapping.as_mut_ptr().add(break_offset), breakpoint.len(),
            );
        }
        Ok(Self {
            mapping,
            base,
            count,
            capture_context: target + capture_offset as u32,
            debug_break: target + break_offset as u32,
        })
    }

    pub fn import(&self, index: usize) -> u32 {
        assert!(index < self.count);
        self.base + (index * GATE_SIZE) as u32
    }

    pub fn capture_context(&self) -> u32 {
        self.capture_context
    }

    pub fn debug_break(&self) -> u32 {
        self.debug_break
    }

    pub fn exit(&self) -> u32 {
        self.base + (self.count * GATE_SIZE) as u32
    }

    /// The instruction and stack pointers must address valid mapped guest data.
    /// Returns the import index, or None when the guest returns from its entry point.
    pub unsafe fn resume(&self, registers: &mut Registers) -> io::Result<Option<usize>> {
        let _keep_mapped = &self.mapping;
        let mut host_fs = 0usize;
        if registers.fs_selector != 0
            && unsafe { syscall(SYS_ARCH_PRCTL, ARCH_GET_FS, &mut host_fs) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let id = unsafe { mead_x86_resume(registers, host_fs) };
        Ok((id != EXIT).then_some(id as usize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_gate_switches_between_guest_teb_and_host_tls() {
        thread_local! {
            static HOST_VALUE: Cell<u32> = const { Cell::new(17) };
        }
        let gates = Gates::new(0).unwrap();
        let mut memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let base = memory.base() as u32;
        let segment = TebSegment::new(base).unwrap();
        // mov eax, fs:[0x2c]; mov eax, [eax]; mov eax, [eax]; ret
        let code = [0x64, 0xa1, 0x2c, 0, 0, 0, 0x8b, 0, 0x8b, 0, 0xc3];
        HOST_VALUE.set(23);
        unsafe {
            let words = memory.as_mut_ptr().cast::<u32>();
            words.add(0x2c / 4).write(base + 0x100);
            words.add(0x100 / 4).write(base + 0x200);
            words.add(0x200 / 4).write(42);
            std::ptr::copy_nonoverlapping(
                code.as_ptr(),
                memory.as_mut_ptr().add(0x300),
                code.len(),
            );
            let mut registers = Registers {
                ip: base + 0x300,
                sp: base + 0xff0,
                fs_selector: segment.selector(),
                ..Default::default()
            };
            (registers.sp as *mut u32).write(gates.exit());
            assert_eq!(gates.resume(&mut registers).unwrap(), None);
            assert_eq!(registers.ax, 42);
        }
        assert_eq!(HOST_VALUE.get(), 23);
    }

    #[test]
    fn x86_capture_context_preserves_guest_registers_and_flags() {
        let gates = Gates::new(0).unwrap();
        let mut memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let base = memory.base() as u32;
        let context = base + 0x100;
        let stack = base + 0xff0;
        let segment = TebSegment::new(base).unwrap();
        let mut code = vec![0x68]; // push context
        code.extend_from_slice(&context.to_le_bytes());
        code.extend_from_slice(&[
            0xb8, 0x11, 0x22, 0x33, 0x44, // mov eax, 0x44332211
            0xb9, 0x55, 0x66, 0x77, 0x88, // mov ecx, 0x88776655
            0xf9, // stc
            0xe8, // call rel32
        ]);
        let return_address = base + code.len() as u32 + 4;
        code.extend_from_slice(&gates.capture_context().wrapping_sub(return_address).to_le_bytes());
        code.extend_from_slice(&[0x83, 0xd0, 0x00, 0xc3]); // adc eax, 0; ret
        let mut registers = Registers {
            ip: base,
            sp: stack,
            dx: 0xaabb_ccdd,
            fs_selector: segment.selector(),
            ..Default::default()
        };
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), memory.as_mut_ptr(), code.len());
            (stack as *mut u32).write(gates.exit());
            assert_eq!(gates.resume(&mut registers).unwrap(), None);
            let field = |offset| ((context + offset) as *const u32).read();
            assert_eq!(field(0), 0x0001_0007);
            assert_eq!(field(0x90), segment.selector());
            assert_eq!(field(0xa8), 0xaabb_ccdd);
            assert_eq!(field(0xac), 0x8877_6655);
            assert_eq!(field(0xb0), 0x4433_2211);
            assert_eq!(field(0xb8), return_address);
            assert_eq!(field(0xc0) & 1, 1);
            assert_eq!(field(0xc4), stack);
        }
        assert_eq!(registers.ax, 0x4433_2212);
        assert_eq!(registers.dx, 0xaabb_ccdd);
    }

    #[test]
    fn x86_code_calls_a_host_gate_and_resumes() {
        let gates = Gates::new(1).unwrap();
        let mut memory = ExecutableMapping::allocate_x86(65536, 0).unwrap();
        let base = memory.base() as u32;
        let slot = base + 256;
        let mut code = vec![0xff, 0x15]; // call dword ptr [slot]
        code.extend_from_slice(&slot.to_le_bytes());
        code.extend_from_slice(&[0x83, 0xc0, 0x01, 0xc3]); // add eax, 1; ret
        unsafe {
            (slot as *mut u32).write(gates.import(0));
            std::ptr::copy_nonoverlapping(code.as_ptr(), memory.as_mut_ptr(), code.len());
            let mut registers = Registers {
                ip: base,
                sp: base + 65520,
                ..Default::default()
            };
            (registers.sp as *mut u32).write(gates.exit());
            assert_eq!(gates.resume(&mut registers).unwrap(), Some(0));
            registers.ip = (registers.sp as *const u32).read();
            registers.sp += 4;
            registers.ax = 41;
            assert_eq!(gates.resume(&mut registers).unwrap(), None);
            assert_eq!(registers.ax, 42);
        }
    }
}

#[cfg(test)]
#[test]
fn import_gate_captures_and_restores_ecx_and_arithmetic_flags() {
    let gates = Gates::new(1).unwrap();
    let mut memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
    let base = memory.base() as u32;
    let entry = [0xb9, 0x44, 0x33, 0x22, 0x11, 0xf9, 0xff, 0xe0]; // mov ecx, imm; stc; jmp eax
    let resume = [0x89, 0xc8, 0x83, 0xd0, 0x00, 0xc3]; // mov eax, ecx; adc eax, 0; ret
    unsafe {
        std::ptr::copy_nonoverlapping(entry.as_ptr(), memory.as_mut_ptr(), entry.len());
        std::ptr::copy_nonoverlapping(resume.as_ptr(), memory.as_mut_ptr().add(32), resume.len());
        let mut registers = Registers {
            ip: base, sp: base + 0xff0, ax: gates.import(0), ..Registers::default()
        };
        (registers.sp as *mut u32).write(gates.exit());
        assert_eq!(gates.resume(&mut registers).unwrap(), Some(0));
        let mut context = registers.exception_context(base + 32, registers.sp);
        assert_eq!(context[43], 0x1122_3344);
        assert_eq!(context[48] & 1, 1);
        context[43] = 99;
        context[48] &= !1;
        registers.restore_exception_context(&context);
        assert_eq!(gates.resume(&mut registers).unwrap(), None);
        assert_eq!(registers.ax, 99);
    }
}
