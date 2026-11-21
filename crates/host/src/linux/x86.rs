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
    "mov ax, 0x2b",
    "mov ds, ax",
    "mov es, ax",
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
    "retfq",
    ".global mead_x86_gate",
    ".global mead_x86_gate_end",
    "mead_x86_gate:",
    "mov [r14 + 4], esp",
    "mov [r14 + 8], eax",
    "mov [r14 + 12], edx",
    "mov [r14 + 16], ebx",
    "mov [r14 + 20], ebp",
    "mov [r14 + 24], esi",
    "mov [r14 + 28], edi",
    "cld",
    "mov rsp, r15",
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

unsafe extern "C" {
    fn mead_x86_resume(registers: *mut Registers, host_fs: usize) -> u32;
    static mead_x86_gate: u8;
    static mead_x86_gate_end: u8;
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
}

// Gate bytes are immutable after construction. Each caller supplies its own registers.
unsafe impl Sync for Gates {}

impl Gates {
    pub fn new(count: usize) -> io::Result<Self> {
        let start = std::ptr::addr_of!(mead_x86_gate);
        let end = std::ptr::addr_of!(mead_x86_gate_end);
        let length = end as usize - start as usize;
        let size = (count + 1)
            .checked_mul(GATE_SIZE)
            .and_then(|n| n.checked_add(length))
            .ok_or_else(|| io::Error::other("too many x86 import gates"))?;
        let mut mapping = ExecutableMapping::allocate_x86(size, 0)?;
        let target = mapping.base() as u32;
        let base = target + length as u32;
        unsafe { std::ptr::copy_nonoverlapping(start, mapping.as_mut_ptr(), length) };
        for index in 0..=count {
            let id = if index == count { EXIT } else { index as u32 };
            // mov ecx, id; push 0x33; push target; retf
            let mut gate = [0xcc; GATE_SIZE];
            gate[0] = 0xb9;
            gate[1..5].copy_from_slice(&id.to_le_bytes());
            gate[5..8].copy_from_slice(&[0x6a, 0x33, 0x68]);
            gate[8..12].copy_from_slice(&target.to_le_bytes());
            gate[12] = 0xcb;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    gate.as_ptr(),
                    (base as *mut u8).add(index * GATE_SIZE),
                    GATE_SIZE,
                )
            };
        }
        Ok(Self {
            mapping,
            base,
            count,
        })
    }

    pub fn import(&self, index: usize) -> u32 {
        assert!(index < self.count);
        self.base + (index * GATE_SIZE) as u32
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
