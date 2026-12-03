//! Dispatch synchronous C++ exceptions through Win64 EH3 and FH4 metadata.
//!
//! Handles version-1 x64 unwind records. FH4 also supports a named reference
//! to the exact thrown type. Unsupported handlers and unwind records stop the search.

use std::arch::naked_asm;
use std::ops::Range;

// The guest IAT and the unwinder must see the same two distinct addresses.
// Define the entry points outside Rust codegen so identical-function merging
// cannot alias the handlers or give different codegen units different copies.
std::arch::global_asm!(
    ".text",
    ".globl mead_cxx_frame_handler3",
    ".hidden mead_cxx_frame_handler3",
    ".type mead_cxx_frame_handler3,@function",
    "mead_cxx_frame_handler3:",
    "xor eax, eax",
    "ret",
    ".size mead_cxx_frame_handler3, . - mead_cxx_frame_handler3",
    ".globl mead_cxx_frame_handler4",
    ".hidden mead_cxx_frame_handler4",
    ".type mead_cxx_frame_handler4,@function",
    "mead_cxx_frame_handler4:",
    "nop",
    "xor eax, eax",
    "ret",
    ".size mead_cxx_frame_handler4, . - mead_cxx_frame_handler4",
);

unsafe extern "win64" {
    #[link_name = "mead_cxx_frame_handler3"]
    pub(crate) fn __CxxFrameHandler3(a: usize, b: usize, c: usize, d: usize) -> usize;
    #[link_name = "mead_cxx_frame_handler4"]
    pub(crate) fn __CxxFrameHandler4(a: usize, b: usize, c: usize, d: usize) -> usize;
}

#[derive(Clone)]
#[repr(C, align(16))]
struct Context {
    regs: [usize; 16],
    xmm: [[u8; 16]; 10],
}

const RSP: usize = 4;

#[unsafe(naked)]
pub unsafe extern "win64" fn throw(_object: *mut u8, _info: *const u8) -> ! {
    naked_asm!(
        "sub rsp, 0x148",
        "mov [rsp+0x38], rbx",
        "lea rax, [rsp+0x148]",
        "mov [rsp+0x40], rax",
        "mov [rsp+0x48], rbp",
        "mov [rsp+0x50], rsi",
        "mov [rsp+0x58], rdi",
        "mov [rsp+0x80], r12",
        "mov [rsp+0x88], r13",
        "mov [rsp+0x90], r14",
        "mov [rsp+0x98], r15",
        "movaps [rsp+0xa0], xmm6",
        "movaps [rsp+0xb0], xmm7",
        "movaps [rsp+0xc0], xmm8",
        "movaps [rsp+0xd0], xmm9",
        "movaps [rsp+0xe0], xmm10",
        "movaps [rsp+0xf0], xmm11",
        "movaps [rsp+0x100], xmm12",
        "movaps [rsp+0x110], xmm13",
        "movaps [rsp+0x120], xmm14",
        "movaps [rsp+0x130], xmm15",
        "mov qword ptr [rsp+0x20], 0",
        "mov qword ptr [rsp+0x28], 0",
        "mov qword ptr [rsp+0x30], 0",
        "mov qword ptr [rsp+0x60], 0",
        "mov qword ptr [rsp+0x68], 0",
        "mov qword ptr [rsp+0x70], 0",
        "mov qword ptr [rsp+0x78], 0",
        "lea r8, [rsp+0x20]",
        "call {dispatch}",
        "ud2",
        dispatch = sym dispatch,
    );
}

#[unsafe(naked)]
unsafe extern "win64" fn resume(_context: &Context, _pc: usize) -> ! {
    naked_asm!(
        "movaps xmm6, [rcx+0x80]",
        "movaps xmm7, [rcx+0x90]",
        "movaps xmm8, [rcx+0xa0]",
        "movaps xmm9, [rcx+0xb0]",
        "movaps xmm10, [rcx+0xc0]",
        "movaps xmm11, [rcx+0xd0]",
        "movaps xmm12, [rcx+0xe0]",
        "movaps xmm13, [rcx+0xf0]",
        "movaps xmm14, [rcx+0x100]",
        "movaps xmm15, [rcx+0x110]",
        "mov rbx, [rcx+0x18]",
        "mov rbp, [rcx+0x28]",
        "mov rsi, [rcx+0x30]",
        "mov rdi, [rcx+0x38]",
        "mov r12, [rcx+0x60]",
        "mov r13, [rcx+0x68]",
        "mov r14, [rcx+0x70]",
        "mov r15, [rcx+0x78]",
        "mov rsp, [rcx+0x20]",
        "jmp rdx",
    );
}

struct Image {
    base: usize,
    size: usize,
}

impl Image {
    fn of(address: usize) -> Option<Self> {
        let rt_base = mead_rt::guest_image_base() as usize;
        let rt_size = mead_rt::guest_image_size() as usize;
        if (rt_base..rt_base.checked_add(rt_size)?).contains(&address) {
            return Some(Self {
                base: rt_base,
                size: rt_size,
            });
        }
        let (base, size) = crate::kernel32::guest_dll_range(address)?;
        Some(Self { base, size })
    }

    fn read<T: Copy>(&self, rva: usize) -> Option<T> {
        (rva.checked_add(size_of::<T>())? <= self.size)
            .then(|| unsafe { ((self.base + rva) as *const T).read_unaligned() })
    }

    fn name(&self, rva: usize) -> Option<Vec<u8>> {
        let mut name = Vec::new();
        for i in 0..256 {
            let byte = self.read::<u8>(rva + 16 + i)?;
            if byte == 0 {
                return Some(name);
            }
            name.push(byte);
        }
        None
    }

    fn function_entry(&self, pc: usize) -> Option<Option<usize>> {
        let pe = self.read::<u32>(0x3c)? as usize;
        let optional = pe + 24;
        if self.read::<u32>(pe)? != 0x4550 || self.read::<u16>(optional)? != 0x20b
            || self.read::<u16>(pe + 20)? < 144 || self.read::<u32>(optional + 108)? <= 3
        {
            return None;
        }
        let directory = optional + 112 + 3 * 8;
        let table = self.read::<u32>(directory)? as usize;
        let size = self.read::<u32>(directory + 4)? as usize;
        if table == 0 || size % 12 != 0 || table.checked_add(size)? > self.size {
            return Some(None);
        }
        let count = size / 12;
        let pc = pc.checked_sub(self.base)?;
        let (mut lo, mut hi) = (0, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let entry = table + mid * 12;
            let f = self.read::<[u32; 3]>(entry)?;
            if pc < f[0] as usize {
                hi = mid;
            } else if pc >= f[1] as usize {
                lo = mid + 1;
            } else {
                return Some(Some(entry));
            }
        }
        Some(None)
    }
}

pub(crate) fn lookup_image_function(pc: usize) -> Option<(usize, u64)> {
    let image = Image::of(pc)?;
    let offset = image.function_entry(pc)??;
    Some((image.base + offset, image.base as u64))
}

fn stack_read<T: Copy>(stack: &Range<usize>, address: usize) -> Option<T> {
    (address >= stack.start && address.checked_add(size_of::<T>())? <= stack.end)
        .then(|| unsafe { (address as *const T).read_unaligned() })
}

fn unwind_record(
    image: &Image,
    stack: &Range<usize>,
    context: &mut Context,
    prolog_offset: usize,
    rva: usize,
    pointers: &mut [usize; 32],
) -> Option<(usize, u8, usize)> {
    let [flags, prolog_size, slots, frame] = image.read::<[u8; 4]>(rva)?;
    if flags & 7 != 1 || (flags & 0x20 != 0 && flags & 0x18 != 0) {
        return None;
    }
    let frame_register = (frame & 15) as usize;
    let frame_offset = usize::from(frame >> 4) * 16;
    let frame_value = context.regs[frame_register];
    let mut establisher = context.regs[RSP];
    if frame_register != 0 && (prolog_offset >= usize::from(prolog_size) || flags & 0x20 != 0) {
        establisher = frame_value.checked_sub(frame_offset)?;
    }
    let mut cursor = rva + 4;
    let end = cursor + usize::from(slots) * 2;
    while cursor < end {
        let [offset, op] = image.read::<[u8; 2]>(cursor)?;
        cursor += 2;
        let reg = (op >> 4) as usize;
        let kind = op & 15;
        let extra = match kind {
            1 if reg == 0 => 2,
            1 | 5 | 9 => 4,
            4 | 8 => 2,
            _ => 0,
        };
        let value = match extra {
            2 => image.read::<u16>(cursor)? as usize,
            4 => image.read::<u32>(cursor)? as usize,
            _ => 0,
        };
        cursor += extra;
        if prolog_offset < offset as usize {
            continue;
        }
        let rsp = context.regs[RSP];
        match kind {
            0 => {
                context.regs[reg] = stack_read(stack, rsp)?;
                pointers[16 + reg] = rsp;
                context.regs[RSP] = rsp.checked_add(8)?;
            }
            1 => context.regs[RSP] = rsp.checked_add(if reg == 0 { value * 8 } else { value })?,
            2 => context.regs[RSP] = rsp.checked_add(reg * 8 + 8)?,
            3 if frame_register != 0 => {
                establisher = frame_value.checked_sub(frame_offset)?;
                context.regs[RSP] = establisher;
            }
            4 | 5 => {
                let address = rsp.checked_add(if kind == 4 { value * 8 } else { value })?;
                context.regs[reg] = stack_read(stack, address)?;
                pointers[16 + reg] = address;
            }
            8 | 9 if reg >= 6 => {
                let address = rsp.checked_add(if kind == 8 { value * 16 } else { value })?;
                context.xmm[reg - 6] = stack_read(stack, address)?;
                pointers[reg] = address;
            }
            _ => return None,
        }
    }
    if cursor != end {
        return None;
    }
    Some((establisher, flags >> 3, (end + 3) & !3))
}

fn unwind_codes(
    image: &Image,
    stack: &Range<usize>,
    context: &mut Context,
    pc: usize,
    function: [u32; 3],
    pointers: &mut [usize; 32],
) -> Option<(usize, u8, usize)> {
    let offset = pc.checked_sub(image.base)?.checked_sub(function[0] as usize)?;
    let (frame, mut flags, mut data) =
        unwind_record(image, stack, context, offset, function[2] as usize, pointers)?;
    // The chained records describe earlier prolog operations that are already
    // active at the control point. Limit traversal of corrupt cyclic records.
    for _ in 0..32 {
        if flags & 4 == 0 {
            return Some((frame, flags, data));
        }
        let parent = image.read::<[u32; 3]>(data)?;
        (_, flags, data) = unwind_record(image, stack, context, usize::MAX, parent[2] as usize, pointers)?;
    }
    None
}

#[derive(Clone, Copy)]
enum Handler {
    Eh3(usize),
    Eh4(usize),
}

fn imported_handler(image: &Image, entry: usize) -> Option<usize> {
    if image.read::<u16>(entry)? != 0x25ff {
        return None;
    }
    let target = (entry + 6).checked_add_signed(image.read::<i32>(entry + 2)? as isize)?;
    image.read::<usize>(target)
}

fn unwind(
    image: &Image, stack: &Range<usize>, context: &mut Context, pc: usize, function: [u32; 3],
) -> Option<(usize, Option<Handler>)> {
    let (establisher, flags, offset) = unwind_codes(image, stack, context, pc, function, &mut [0; 32])?;
    if flags & 3 == 0 {
        return Some((establisher, None));
    }
    let entry = image.read::<u32>(offset)? as usize;
    let info = image.read::<u32>(offset + 4)? as usize;
    let eh3 = super::__CxxFrameHandler3 as *const () as usize;
    let eh4 = super::__CxxFrameHandler4 as *const () as usize;
    let handler = match imported_handler(image, entry) {
        Some(address) if address == eh3 => Handler::Eh3(info),
        Some(address) if address == eh4 => Handler::Eh4(info),
        _ => {
            // MSVC's GS wrapper checks the saved cookie and forwards all four
            // handler arguments to the imported FH4 implementation.
            const FORWARD: [u8; 13] = [
                0x4c, 0x8b, 0xcf, 0x4d, 0x8b, 0xc6, 0x48, 0x8b, 0xd6, 0x48, 0x8b, 0xcd, 0xe8,
            ];
            if image.read::<[u8; 3]>(entry)? != [0x48, 0x8b, 0xc4] {
                return None;
            }
            let forwards = (entry..entry + 96).any(|pc| {
                image.read::<[u8; 13]>(pc) == Some(FORWARD)
                    && image.read::<i32>(pc + 13)
                        .and_then(|offset| (pc + 17).checked_add_signed(offset as isize))
                        .and_then(|target| imported_handler(image, target)) == Some(eh4)
            });
            if !forwards {
                return None;
            }
            Handler::Eh4(info)
        }
    };
    Some((establisher, Some(handler)))
}

fn unwind_epilogue(
    image: &Image, stack: &Range<usize>, context: &mut Context, mut pc: usize,
    function: [u32; 3], pointers: &mut [usize; 32],
) -> Option<usize> {
    let start = function[0] as usize;
    let end = function[1] as usize;
    let mut registers = context.regs;
    let mut recovered = [0; 16];
    let modrm = image.read::<u8>(pc + 2).unwrap_or(0);
    match image.read::<[u8; 2]>(pc).unwrap_or([0; 2]) {
        [0x48, opcode @ (0x81 | 0x83)] if modrm == 0xc4 => {
            let (length, displacement) = if opcode == 0x81 {
                (7, image.read::<i32>(pc + 3)? as isize)
            } else {
                (4, image.read::<i8>(pc + 3)? as isize)
            };
            registers[RSP] = registers[RSP].checked_add_signed(displacement)?;
            pc += length;
        }
        [prefix @ (0x48 | 0x49), 0x8d] if modrm & 0x38 == 0x20 && modrm & 7 != 4 => {
            let (length, displacement) = match modrm >> 6 {
                1 => (4, image.read::<i8>(pc + 3)? as isize),
                2 => (7, image.read::<i32>(pc + 3)? as isize),
                _ => return None,
            };
            let base = usize::from(modrm & 7) + usize::from(prefix & 1) * 8;
            registers[RSP] = registers[base].checked_add_signed(displacement)?;
            pc += length;
        }
        _ => {}
    }

    while pc < end {
        let first = image.read::<u8>(pc)?;
        let rex = if first & 0xf0 == 0x40 { first } else { 0 };
        if rex != 0 {
            pc += 1;
        }
        let opcode = image.read::<u8>(pc)?;
        if (0x58..=0x5f).contains(&opcode) {
            let reg = usize::from(opcode - 0x58) + usize::from(rex & 1) * 8;
            if reg == RSP {
                return None;
            }
            let rsp = registers[RSP];
            registers[reg] = stack_read(stack, rsp)?;
            recovered[reg] = rsp;
            registers[RSP] = rsp.checked_add(8)?;
            pc += 1;
            continue;
        }
        let (length, extra) = match opcode {
            0xc3 => (1, 0),
            0xc2 => (3, usize::from(image.read::<u16>(pc + 1)?)),
            0xf3 if image.read::<u8>(pc + 1)? == 0xc3 => (2, 0),
            0xe9 | 0xeb => {
                let (length, displacement) = if opcode == 0xe9 {
                    (5, image.read::<i32>(pc + 1)? as isize)
                } else {
                    (2, image.read::<i8>(pc + 1)? as isize)
                };
                let target = (pc + length) as isize + displacement;
                if (start as isize..end as isize).contains(&target) {
                    return None;
                }
                (length, 0)
            }
            0xff => match (rex, image.read::<u8>(pc + 1)?) {
                (0 | 0x48, 0x25) => (6, 0),
                (0x48 | 0x49, operand) if operand & 0xf8 == 0xe0 => (2, 0),
                _ => return None,
            },
            _ => return None,
        };
        if pc + length > end {
            return None;
        }
        let rsp = registers[RSP];
        let return_pc = stack_read(stack, rsp)?;
        registers[RSP] = rsp.checked_add(8 + extra)?;
        context.regs = registers;
        pointers[16..].copy_from_slice(&recovered);
        return Some(return_pc);
    }
    None
}

/// Unwind a version-1 AMD64 runtime function into a Win64 CONTEXT.
pub(crate) unsafe fn virtual_unwind(
    handler_type: u32, image_base: usize, pc: usize, entry: usize, raw: *mut u8, context_pointers: *mut usize,
) -> Option<(usize, usize, usize)> {
    if entry == 0 || raw.is_null() || image_base == 0 {
        return None;
    }
    let function = unsafe { (entry as *const [u32; 3]).read_unaligned() };
    let relative = pc.checked_sub(image_base)?;
    if !(function[0] as usize..function[1] as usize).contains(&relative) {
        return None;
    }
    let metadata = image_base.checked_add(function[2] as usize)?;
    let image = if let Some(image) = Image::of(pc).filter(|image| image.base == image_base) {
        image
    } else {
        let mapping = memory_mapping(metadata, "r")?;
        if image_base < mapping.start {
            return None;
        }
        Image { base: image_base, size: mapping.end - image_base }
    };
    let registers = unsafe { raw.add(0x78).cast::<[usize; 16]>() };
    let xmm = unsafe { raw.add(0x200).cast::<[[u8; 16]; 10]>() };
    let mut context = Context {
        regs: unsafe { registers.read_unaligned() },
        xmm: unsafe { xmm.read_unaligned() },
    };
    let stack = stack_mapping(context.regs[RSP])?;
    let mut pointers = [0; 32];
    let prolog_size = usize::from(image.read::<u8>(function[2] as usize + 1)?);
    let in_body = relative - function[0] as usize >= prolog_size;
    let frame = context.regs[RSP];
    let epilogue = in_body.then(|| {
        unwind_epilogue(&image, &stack, &mut context, relative, function, &mut pointers)
    }).flatten();
    let (frame, handler, handler_data, return_pc) = if let Some(return_pc) = epilogue {
        (frame, 0, 0, return_pc)
    } else {
        let (frame, flags, data) = unwind_codes(&image, &stack, &mut context, pc, function, &mut pointers)?;
        let rsp = context.regs[RSP];
        let return_pc = stack_read::<usize>(&stack, rsp)?;
        context.regs[RSP] = rsp.checked_add(8)?;
        let (handler, handler_data) = if in_body && u32::from(flags) & handler_type != 0 {
            let handler = image.read::<u32>(data)? as usize;
            (image_base.checked_add(handler)?, image_base.checked_add(data + 4)?)
        } else {
            (0, 0)
        };
        (frame, handler, handler_data, return_pc)
    };
    unsafe {
        registers.write_unaligned(context.regs);
        xmm.write_unaligned(context.xmm);
        raw.add(0xf8).cast::<usize>().write_unaligned(return_pc);
        if !context_pointers.is_null() {
            for (index, address) in pointers.into_iter().enumerate().filter(|(_, address)| *address != 0) {
                context_pointers.add(index).write_unaligned(address);
            }
        }
    }
    Some((handler, handler_data, frame))
}

pub(crate) unsafe extern "win64" fn capture_stack_backtrace(
    skip: u32, count: u32, output: *mut usize, hash: *mut u32, context: *mut u8,
) -> u32 {
    if !hash.is_null() {
        unsafe { hash.write_unaligned(0) };
    }
    if count == 0 || output.is_null() {
        return 0;
    }
    let mut captured = 0;
    let mut sum = 0u32;
    let sp = unsafe { context.add(0x98).cast::<usize>() };
    let ip = unsafe { context.add(0xf8).cast::<usize>() };
    let Some(stack) = stack_mapping(unsafe { sp.read_unaligned() }) else { return 0 };
    let count = count.min(u16::MAX.into());
    for index in 0..skip.saturating_add(count) {
        let (pc, rsp) = unsafe { (ip.read_unaligned(), sp.read_unaligned()) };
        if pc == 0 || !stack.contains(&rsp) {
            break;
        }
        let mut base = 0;
        let entry = crate::kernel32::RtlLookupFunctionEntry(pc as u64, &mut base, std::ptr::null_mut());
        let is_image = Image::of(pc).is_some();
        if index != 0 && entry == 0 && !is_image {
            break;
        }
        if index >= skip {
            unsafe { output.add(captured as usize).write_unaligned(pc) };
            sum = sum.wrapping_add(pc as u32);
            captured += 1;
            if captured == count {
                break;
            }
        }
        if entry != 0 {
            if unsafe { virtual_unwind(0, base as usize, pc, entry as usize, context, std::ptr::null_mut()) }.is_none()
                || unsafe { sp.read_unaligned() } <= rsp
            {
                break;
            }
        } else {
            let Some(return_pc) = stack_read::<usize>(&stack, rsp) else { break };
            unsafe {
                ip.write_unaligned(return_pc);
                sp.write_unaligned(rsp + 8);
            }
        }
    }
    if !hash.is_null() {
        unsafe { hash.write_unaligned(sum) };
    }
    captured
}

fn find_catch(
    image: &Image,
    info: usize,
    pc: usize,
    types: &[Vec<u8>],
) -> Option<(Option<usize>, Vec<usize>)> {
    let data = image.read::<[u32; 10]>(info)?;
    if data[0] & 0x1fff_ffff != 0x1993_0522 || data[1] > 8192 || data[3] > 8192 || data[5] > 8192 {
        return None;
    }
    let mut state = -1i32;
    let rva = (pc - image.base) as u32;
    for i in 0..data[5] as usize {
        let [ip, value] = image.read::<[u32; 2]>(data[6] as usize + i * 8)?;
        if ip > rva {
            break;
        }
        state = value as i32;
    }
    let mut catch = None;
    let mut target = -1;
    for i in 0..data[3] as usize {
        let [low, high, _, count, handlers] = image.read::<[u32; 5]>(data[4] as usize + i * 20)?;
        if !(low as i32..=high as i32).contains(&state) || count > 256 {
            continue;
        }
        for j in 0..count as usize {
            let [flags, ty, object_offset, address, _] =
                image.read::<[u32; 5]>(handlers as usize + j * 20)?;
            if ty != 0 && !types.contains(&image.name(ty as usize)?) {
                continue;
            }
            // Typed catches with a named object require constructing that object.
            if object_offset != 0
                || flags & !8 != 0
                || address == 0
                || address as usize >= image.size
            {
                return None;
            }
            catch = Some(image.base + address as usize);
            target = low as i32 - 1;
            break;
        }
        if catch.is_some() {
            break;
        }
    }
    let mut cleanup = Vec::new();
    while state > target {
        if state < 0 || state as u32 >= data[1] {
            return None;
        }
        let [next, action] = image.read::<[u32; 2]>(data[2] as usize + state as usize * 8)?;
        if next as i32 >= state || action as usize >= image.size {
            return None;
        }
        if action != 0 {
            cleanup.push(image.base + action as usize);
        }
        state = next as i32;
    }
    Some((catch, cleanup))
}

struct EhReader<'a> {
    image: &'a Image,
    offset: usize,
}

impl EhReader<'_> {
    fn read<T: Copy>(&mut self) -> Option<T> {
        let value = self.image.read(self.offset)?;
        self.offset += size_of::<T>();
        Some(value)
    }

    fn uint(&mut self) -> Option<u32> {
        let first = self.image.read::<u8>(self.offset)?;
        let prefix = first.trailing_ones();
        if prefix == 4 {
            self.offset += 1;
            return self.read();
        }
        if prefix > 4 {
            return None;
        }
        let mut value = 0u32;
        for index in 0..=prefix {
            value |= u32::from(self.read::<u8>()?) << (8 * index);
        }
        Some(value >> (prefix + 1))
    }
}

#[derive(Clone, Copy)]
struct Cleanup {
    address: usize,
    argument: usize,
    frame: usize,
}

struct Catch {
    address: usize,
    reference: Option<usize>,
    continuations: Vec<usize>,
}

fn find_catch4(
    image: &Image, info: usize, function: u32, pc: usize, types: &[Vec<u8>],
    frame: usize, stack: &Range<usize>,
) -> Option<(Option<Catch>, Vec<Cleanup>)> {
    let reader = |offset| EhReader { image, offset };
    let mut info = reader(info);
    let flags: u8 = info.read()?;
    if flags & 0x81 != 0 {
        return None;
    }
    if flags & 4 != 0 {
        info.uint()?;
    }
    let unwind = if flags & 8 != 0 { info.read::<u32>()? } else { 0 };
    let tries = if flags & 16 != 0 { info.read::<u32>()? } else { 0 };
    let mut ip_map = info.read::<u32>()?;
    if flags & 2 != 0 {
        let mut separated = reader(ip_map as usize);
        let count = separated.uint()?;
        if count > 8192 { return None; }
        ip_map = 0;
        for _ in 0..count {
            let start = separated.read::<u32>()?;
            let map = separated.read::<u32>()?;
            if start == function {
                ip_map = map;
                break;
            }
        }
    }
    let mut state = -1;
    if ip_map != 0 {
        let mut map = reader(ip_map as usize);
        let count = map.uint()?;
        if count > 8192 { return None; }
        let mut ip = function;
        for _ in 0..count {
            ip = ip.checked_add(map.uint()?)?;
            let entry = i32::try_from(map.uint()?).ok()? - 1;
            if image.base + ip as usize > pc { break; }
            state = entry;
        }
    }

    let mut selected = None;
    let mut target = -1;
    if tries != 0 {
        let mut map = reader(tries as usize);
        let count = map.uint()?;
        if count > 8192 { return None; }
        'tries: for _ in 0..count {
            let low = i32::try_from(map.uint()?).ok()?;
            let high = i32::try_from(map.uint()?).ok()?;
            map.uint()?;
            let handlers = map.read::<u32>()?;
            if !(low..=high).contains(&state) || handlers == 0 { continue; }
            let mut handlers = reader(handlers as usize);
            let count = handlers.uint()?;
            if count > 256 { return None; }
            for _ in 0..count {
                let header = handlers.read::<u8>()?;
                if header & 0xc0 != 0 || header & 0x30 == 0x30 { return None; }
                let flags = if header & 1 != 0 { handlers.uint()? } else { 0 };
                let ty = if header & 2 != 0 { handlers.read::<u32>()? } else { 0 };
                let offset = if header & 4 != 0 { handlers.uint()? } else { 0 };
                let address = handlers.read::<u32>()? as usize;
                let mut continuations = Vec::new();
                for _ in 0..((header >> 4) & 3) {
                    let rva = if header & 8 != 0 { handlers.read::<u32>()? }
                        else { function.checked_add(handlers.uint()?)? };
                    if rva == 0 || rva as usize >= image.size { return None; }
                    continuations.push(image.base + rva as usize);
                }
                let type_index = if ty != 0 {
                    let name = image.name(ty as usize)?;
                    let Some(index) = types.iter().position(|entry| *entry == name) else { continue };
                    Some(index)
                } else {
                    None
                };
                if address == 0 || address >= image.size || flags & !0x0f != 0 {
                    return None;
                }
                let reference = if offset != 0 {
                    // The first catchable type is the thrown object's own type.
                    if flags & 8 == 0 || type_index != Some(0) { return None; }
                    let slot = frame.checked_add(offset as usize)?;
                    stack_read::<usize>(stack, slot)?;
                    Some(slot)
                } else {
                    None
                };
                selected = Some(Catch { address: image.base + address, reference, continuations });
                target = low - 1;
                break 'tries;
            }
        }
    }

    let mut cleanup = Vec::new();
    if state > target {
        if unwind == 0 { return None; }
        let mut map = reader(unwind as usize);
        let count = map.uint()?;
        if count > 8192 || state >= count as i32 { return None; }
        let mut entries = Vec::new();
        for _ in 0..=state {
            let start = map.offset;
            let operation = map.uint()?;
            let kind = operation & 3;
            let previous = start.checked_sub((operation >> 2) as usize)?;
            let address = if kind != 0 { map.read::<u32>()? as usize } else { 0 };
            let object = if matches!(kind, 1 | 2) { map.uint()? as usize } else { 0 };
            entries.push((start, previous, kind, address, object));
        }
        let first = entries.first()?.0;
        while state > target {
            let (start, previous, kind, address, object) = entries[state as usize];
            if address != 0 {
                if address >= image.size { return None; }
                let slot = frame.checked_add(object)?;
                let argument = match kind {
                    1 => { stack_read::<u8>(stack, slot)?; slot }
                    2 => stack_read::<usize>(stack, slot)?,
                    _ => frame,
                };
                cleanup.push(Cleanup { address: image.base + address, argument, frame });
            }
            if previous >= start { return None; }
            state = if previous < first { -1 } else {
                entries.binary_search_by_key(&previous, |entry| entry.0).ok()? as i32
            };
        }
    }
    Some((selected, cleanup))
}

pub(crate) fn stack_mapping(pointer: usize) -> Option<Range<usize>> {
    memory_mapping(pointer, "rw")
}

fn memory_mapping(pointer: usize, required_permissions: &str) -> Option<Range<usize>> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines().find_map(|line| {
        let (range, permissions) = line.split_once(' ')?;
        if !permissions.starts_with(required_permissions) {
            return None;
        }
        let (start, end) = range.split_once('-')?;
        let range = usize::from_str_radix(start, 16).ok()?..usize::from_str_radix(end, 16).ok()?;
        range.contains(&pointer).then_some(range)
    })
}

type Funclet = unsafe extern "win64" fn(usize, usize) -> usize;

fn try_dispatch(object: *mut u8, info: *const u8, mut context: Context) -> Option<()> {
    if object.is_null() || info.is_null() {
        return None;
    }
    let image = Image::of(info as usize)?;
    let [attrs, destructor, _, array] = image.read::<[u32; 4]>(info as usize - image.base)?;
    if attrs != 0 || destructor as usize >= image.size {
        return None;
    }
    let count = image.read::<u32>(array as usize)?;
    if count == 0 || count > 64 {
        return None;
    }
    let mut types = Vec::new();
    for i in 0..count as usize {
        let entry = image.read::<u32>(array as usize + 4 + i * 4)?;
        let ty = image.read::<u32>(entry as usize + 4)?;
        types.push(image.name(ty as usize)?);
    }

    let stack = stack_mapping(context.regs[RSP])?;
    let mut pc: usize = stack_read(&stack, context.regs[RSP])?;
    context.regs[RSP] += 8;
    let trace = mead_rt::trace_enabled("MEAD_TRACE_EXCEPTIONS");
    if trace {
        let names: Vec<_> = types.iter().map(|name| String::from_utf8_lossy(name)).collect();
        mead_rt::log!(format_args!("C++ exception {names:?} (throw info at RVA {:#x})", info as usize - image.base));
    }
    let mut cleanups = Vec::new();
    for _ in 0..128 {
        let lookup_pc = pc.checked_sub(1)?;
        let frame_image = Image::of(lookup_pc)?;
        if trace {
            mead_rt::log!(format_args!("C++ exception frame {:#x}+{:#x}", frame_image.base, pc - frame_image.base));
        }
        let mut caller = context.clone();
        if let Some(entry) = frame_image.function_entry(lookup_pc)? {
            let function = frame_image.read::<[u32; 3]>(entry)?;
            let (frame, handler) = unwind(&frame_image, &stack, &mut caller, lookup_pc, function)?;
            if let Some(handler) = handler {
                let (catch, actions) = match handler {
                    Handler::Eh3(info) => {
                        let (catch, actions) = find_catch(&frame_image, info, lookup_pc, &types)?;
                        let catch = catch.map(|address| Catch {
                            address, reference: None, continuations: Vec::new(),
                        });
                        let actions = actions.into_iter().map(|address| Cleanup {
                            address, argument: 0, frame,
                        }).collect();
                        (catch, actions)
                    }
                    Handler::Eh4(info) => find_catch4(
                        &frame_image, info, function[0], lookup_pc, &types, frame, &stack,
                    )?,
                };
                cleanups.extend(actions);
                if let Some(catch) = catch {
                    if trace {
                        mead_rt::log!(format_args!("C++ exception matched catch at RVA {:#x}", catch.address - frame_image.base));
                    }
                    if let Some(slot) = catch.reference {
                        unsafe { (slot as *mut usize).write_unaligned(object as usize) };
                    }
                    drop(types);
                    for cleanup in cleanups {
                        let action: Funclet = unsafe { std::mem::transmute(cleanup.address) };
                        unsafe { action(cleanup.argument, cleanup.frame) };
                    }
                    let catch_func: Funclet = unsafe { std::mem::transmute(catch.address) };
                    let result = unsafe { catch_func(0, frame) };
                    let continuation = match catch.continuations.as_slice() {
                        [] => result,
                        [address] => *address,
                        addresses => *addresses.get(result)?,
                    };
                    if !(frame_image.base + function[0] as usize
                        ..frame_image.base + function[1] as usize)
                        .contains(&continuation)
                    {
                        return None;
                    }
                    drop(catch);
                    if destructor != 0 {
                        let destroy: unsafe extern "win64" fn(*mut u8) =
                            unsafe { std::mem::transmute(image.base + destructor as usize) };
                        unsafe { destroy(object) };
                    }
                    unsafe { resume(&context, continuation) };
                }
            }
        }
        let rsp = caller.regs[RSP];
        pc = stack_read(&stack, rsp)?;
        caller.regs[RSP] = rsp.checked_add(8)?;
        if caller.regs[RSP] <= context.regs[RSP] {
            return None;
        }
        context = caller;
    }
    None
}

extern "win64" fn dispatch(object: *mut u8, info: *const u8, context: &Context) -> ! {
    let _ = try_dispatch(object, info, context.clone());
    super::_CxxThrowException(object, info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_cpp_frame_handlers_keep_distinct_addresses() {
        let eh3 = crate::resolve_function("__CxxFrameHandler3").unwrap();
        let eh4 = crate::resolve_function("__CxxFrameHandler4").unwrap();
        assert_ne!(eh3, eh4);
        assert_eq!(eh3, __CxxFrameHandler3 as *const () as usize);
        assert_eq!(eh4, __CxxFrameHandler4 as *const () as usize);
        assert_eq!(unsafe { __CxxFrameHandler3(0, 0, 0, 0) }, 0);
        assert_eq!(unsafe { __CxxFrameHandler4(0, 0, 0, 0) }, 0);
    }

    #[test]
    fn frame_pointer_is_used_only_after_the_prologue_sets_it() {
        let mut bytes = [0u8; 64];
        // push rbp; sub rsp, 32; lea rbp, [rsp + 16]
        bytes[..10].copy_from_slice(&[1, 10, 3, 0x15, 10, 3, 5, 0x32, 1, 0x50]);
        let image = Image { base: bytes.as_ptr() as usize, size: bytes.len() };
        let stack = [0usize, 0, 0, 0, 0x1234, 0x5678];
        let sp = stack.as_ptr() as usize;
        let range = sp..sp + size_of_val(&stack);
        for (offset, frame_pointer) in [(5, 0), (10, sp + 16)] {
            let mut context = Context { regs: [0; 16], xmm: [[0; 16]; 10] };
            context.regs[RSP] = sp;
            context.regs[5] = frame_pointer;
            let mut pointers = [0; 32];
            let (frame, _, _) = unwind_record(&image, &range, &mut context, offset, 0, &mut pointers).unwrap();
            assert_eq!(frame, sp);
            assert_eq!(context.regs[RSP], sp + 40);
            assert_eq!(context.regs[5], 0x1234);
        }
    }

    #[test]
    fn finds_static_pe_runtime_function_boundaries() {
        let mut bytes = [0u8; 1024];
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(&0x4550u32.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[0x104..0x108].copy_from_slice(&16u32.to_le_bytes());
        bytes[0x120..0x124].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[0x124..0x128].copy_from_slice(&24u32.to_le_bytes());
        for (slot, value) in bytes[0x200..].chunks_exact_mut(4).zip([0x300u32, 0x310, 0x280, 0x320, 0x330, 0x290]) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        let image = Image { base: bytes.as_ptr() as usize, size: bytes.len() };
        assert_eq!(image.function_entry(image.base + 0x300), Some(Some(0x200)));
        assert_eq!(image.function_entry(image.base + 0x310), Some(None));
        assert_eq!(image.function_entry(image.base + 0x32f), Some(Some(0x20c)));
        assert_eq!(image.function_entry(image.base + 0x330), Some(None));
    }

    #[test]
    fn eh3_finds_a_typed_catch_and_the_cleanup_to_its_try_state() {
        let mut bytes = [0_u8; 512];
        fn write(bytes: &mut [u8], at: usize, words: &[u32]) {
            for (slot, value) in bytes[at..].chunks_exact_mut(4).zip(words) {
                slot.copy_from_slice(&value.to_le_bytes());
            }
        }
        let ty = b".?AVinvalid_argument@std@@";
        bytes[336..336 + ty.len()].copy_from_slice(ty);
        write(
            &mut bytes,
            32,
            &[0x1993_0522, 3, 96, 1, 144, 2, 192, 0, 0, 1],
        );
        write(&mut bytes, 96, &[u32::MAX, 0, 0, 400, 1, 408]);
        write(&mut bytes, 144, &[2, 2, 3, 1, 224]);
        write(&mut bytes, 192, &[16, 1, 20, 2]);
        write(&mut bytes, 224, &[8, 320, 0, 416, 0]);
        let image = Image {
            base: bytes.as_ptr() as usize,
            size: bytes.len(),
        };
        assert_eq!(
            find_catch(&image, 32, image.base + 21, &[ty.to_vec()]),
            Some((Some(image.base + 416), vec![image.base + 408])),
        );
        assert_eq!(
            find_catch(&image, 32, image.base + 19, &[ty.to_vec()]),
            Some((None, vec![image.base + 400])),
        );
        assert_eq!(
            find_catch(&image, 32, image.base + 21, &[b"another type".to_vec()]),
            Some((None, vec![image.base + 408, image.base + 400])),
        );
    }
}

#[test]
fn fh4_metadata_binds_a_const_reference_and_resolves_continuation() {
    let mut bytes = [0u8; 256];
    let mut put = |offset: usize, value: &[u8]| {
        bytes[offset..offset + value.len()].copy_from_slice(value);
    };
    // Function info, unwind table, try table, and IP-to-state table.
    put(0x20, &[0x38, 0x40, 0, 0, 0, 0x50, 0, 0, 0, 0x60, 0, 0, 0]);
    put(0x40, &[2, 8]); // one state, no cleanup, previous is outside the map
    put(0x50, &[2, 0, 0, 2, 0x70, 0, 0, 0]);
    put(0x60, &[2, 0, 2]); // state 0 starting at the function entry
    // One catch with flags 9 (const reference), object slot +8, and continuation +4.
    put(0x70, &[2, 0x17, 18, 0x90, 0, 0, 0, 16, 0x80, 0, 0, 0, 8]);
    put(0xa0, b".?AVExample@@\0");
    let image = Image { base: bytes.as_ptr() as usize, size: bytes.len() };
    let frame = [0usize; 2];
    let start = frame.as_ptr() as usize;
    let stack = start..start + size_of::<[usize; 2]>();
    let (catch, cleanups) = find_catch4(
        &image, 0x20, 0x10, image.base + 0x12, &[b".?AVExample@@".to_vec()], start, &stack,
    ).unwrap();
    let catch = catch.unwrap();
    assert_eq!(catch.reference, Some(start + size_of::<usize>()));
    assert_eq!(catch.address, image.base + 0x80);
    assert_eq!(catch.continuations, [image.base + 0x14]);
    assert!(cleanups.is_empty());
}
