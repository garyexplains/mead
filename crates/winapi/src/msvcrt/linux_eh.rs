//! Dispatch synchronous C++ exceptions through Win64 EH3 metadata.
//!
//! Handles version-1 x64 unwind records and catches without a named exception
//! object. Unsupported handlers and unwind records stop the search.

use std::arch::naked_asm;
use std::ops::Range;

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

    fn function(&self, pc: usize) -> Option<Option<[u32; 3]>> {
        let pe = self.read::<u32>(0x3c)? as usize;
        let directory = pe + 24 + 112 + 3 * 8;
        let table = self.read::<u32>(directory)? as usize;
        let count = self.read::<u32>(directory + 4)? as usize / 12;
        let pc = pc - self.base;
        let (mut lo, mut hi) = (0, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let f = self.read::<[u32; 3]>(table + mid * 12)?;
            if pc < f[0] as usize {
                hi = mid;
            } else if pc >= f[1] as usize {
                lo = mid + 1;
            } else {
                return Some(Some(f));
            }
        }
        Some(None)
    }
}

fn stack_read<T: Copy>(stack: &Range<usize>, address: usize) -> Option<T> {
    (address >= stack.start && address.checked_add(size_of::<T>())? <= stack.end)
        .then(|| unsafe { (address as *const T).read_unaligned() })
}

fn unwind(
    image: &Image,
    stack: &Range<usize>,
    context: &mut Context,
    pc: usize,
    function: [u32; 3],
) -> Option<(usize, Option<usize>)> {
    let rva = function[2] as usize;
    let [flags, _, slots, frame] = image.read::<[u8; 4]>(rva)?;
    if flags & 7 != 1 || flags & 0x20 != 0 {
        return None;
    }
    let frame_register = (frame & 15) as usize;
    let frame_offset = usize::from(frame >> 4) * 16;
    let establisher = if frame_register == 0 {
        context.regs[RSP]
    } else {
        context.regs[frame_register].checked_sub(frame_offset)?
    };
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
        if pc - image.base - (function[0] as usize) < offset as usize {
            continue;
        }
        let rsp = context.regs[RSP];
        match kind {
            0 => {
                context.regs[reg] = stack_read(stack, rsp)?;
                context.regs[RSP] = rsp.checked_add(8)?;
            }
            1 => context.regs[RSP] = rsp.checked_add(if reg == 0 { value * 8 } else { value })?,
            2 => context.regs[RSP] = rsp.checked_add(reg * 8 + 8)?,
            3 => context.regs[RSP] = establisher,
            4 | 5 => {
                context.regs[reg] = stack_read(
                    stack,
                    rsp.checked_add(if kind == 4 { value * 8 } else { value })?,
                )?
            }
            8 | 9 if reg >= 6 => {
                context.xmm[reg - 6] = stack_read(
                    stack,
                    rsp.checked_add(if kind == 8 { value * 16 } else { value })?,
                )?;
            }
            _ => return None,
        }
    }
    if cursor != end {
        return None;
    }
    let handler = if flags & 0x18 != 0 {
        let offset = (end + 3) & !3;
        let entry = image.read::<u32>(offset)? as usize;
        if image.read::<u16>(entry) == Some(0x25ff) {
            let target = (entry + 6).checked_add_signed(image.read::<i32>(entry + 2)? as isize)?;
            if image.read::<usize>(target) == Some(super::__CxxFrameHandler3 as *const () as usize)
            {
                Some(image.read::<u32>(offset + 4)? as usize)
            } else {
                return None;
            }
        } else {
            return None;
        }
    } else {
        None
    };
    Some((establisher, handler))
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

fn stack_mapping(pointer: usize) -> Option<Range<usize>> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines().find_map(|line| {
        let (range, permissions) = line.split_once(' ')?;
        if !permissions.starts_with("rw") {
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
    let trace = std::env::var_os("MEAD_TRACE_EXCEPTIONS").is_some();
    if trace {
        let names: Vec<_> = types.iter().map(|name| String::from_utf8_lossy(name)).collect();
        mead_rt::log(format_args!("C++ exception {names:?} (throw info at RVA {:#x})", info as usize - image.base));
    }
    let mut cleanups = Vec::new();
    for _ in 0..128 {
        let lookup_pc = pc.checked_sub(1)?;
        let frame_image = Image::of(lookup_pc)?;
        if trace {
            mead_rt::log(format_args!("C++ exception frame {:#x}+{:#x}", frame_image.base, pc - frame_image.base));
        }
        let mut caller = context.clone();
        if let Some(function) = frame_image.function(lookup_pc)? {
            let (frame, handler) = unwind(&frame_image, &stack, &mut caller, lookup_pc, function)?;
            if let Some(info) = handler {
                let (catch, actions) = find_catch(&frame_image, info, lookup_pc, &types)?;
                cleanups.extend(actions.into_iter().map(|action| (action, frame)));
                if let Some(catch) = catch {
                    // Resuming bypasses the Rust frames on this stack.
                    drop(types);
                    for (action, frame) in cleanups {
                        let cleanup: Funclet = unsafe { std::mem::transmute(action) };
                        unsafe { cleanup(0, frame) };
                    }
                    let catch_func: Funclet = unsafe { std::mem::transmute(catch) };
                    let continuation = unsafe { catch_func(0, frame) };
                    if !(frame_image.base + function[0] as usize
                        ..frame_image.base + function[1] as usize)
                        .contains(&continuation)
                    {
                        return None;
                    }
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
