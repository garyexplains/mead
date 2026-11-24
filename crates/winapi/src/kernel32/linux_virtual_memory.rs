//! Linux backing for Win32 private virtual memory.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ops::Range;
use std::sync::Mutex;

const PAGE: usize = 4096;
const GRANULARITY: usize = 65536;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RESET: u32 = 0x80000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MAP_PRIVATE_ANONYMOUS: i32 = 0x22;
const MAP_FIXED_NOREPLACE: i32 = 0x100000;
const MADV_DONTNEED: i32 = 4;
const MADV_FREE: i32 = 8;

unsafe extern "C" {
    fn mmap(
        address: *mut c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> i32;
    fn mprotect(address: *mut c_void, length: usize, prot: i32) -> i32;
    fn madvise(address: *mut c_void, length: usize, advice: i32) -> i32;
}

struct Allocation {
    allocation_protection: u32,
    // Zero represents a reserved page. PAGE_NOACCESS is a committed page.
    pages: Vec<u32>,
}

static ALLOCATIONS: Mutex<BTreeMap<usize, Allocation>> = Mutex::new(BTreeMap::new());

fn error<T: Default>(code: u32) -> T {
    mead_rt::set_guest_last_error(code);
    T::default()
}

fn protection(flags: u32) -> Option<i32> {
    Some(match flags {
        0x01 => 0,        // PAGE_NOACCESS
        0x02 => 1,        // PAGE_READONLY
        0x04 | 0x08 => 3, // PAGE_READWRITE / PAGE_WRITECOPY
        0x10 => 4,        // PAGE_EXECUTE
        0x20 => 5,        // PAGE_EXECUTE_READ
        0x40 | 0x80 => 7, // PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_WRITECOPY
        _ => return None,
    })
}

fn page_span(address: usize, size: usize, alignment: usize) -> Option<Range<usize>> {
    if size == 0 {
        return None;
    }
    let start = address & !(alignment - 1);
    let end = address.checked_add(size)?.checked_next_multiple_of(PAGE)?;
    Some(start..end)
}

fn pages(base: usize, allocation: &Allocation, span: &Range<usize>) -> Option<Range<usize>> {
    let start = span.start.checked_sub(base)? / PAGE;
    let end = span.end.checked_sub(base)? / PAGE;
    (end <= allocation.pages.len()).then_some(start..end)
}

pub(super) fn allocate(address: usize, size: usize, kind: u32, flags: u32) -> usize {
    let result = allocate_impl(address, size, kind, flags);
    if std::env::var_os("MEAD_TRACE_VIRTUAL_MEMORY").is_some() {
        mead_rt::log(format_args!(
            "VirtualAlloc(address={address:#x}, size={size:#x}, type={kind:#x}, protect={flags:#x}) -> {result:#x}"
        ));
    }
    result
}

fn allocate_impl(address: usize, size: usize, kind: u32, flags: u32) -> usize {
    let Some(prot) = protection(flags) else {
        return error(87);
    };
    if kind == MEM_RESET {
        let Some(span) = page_span(address, size, PAGE) else {
            return error(87);
        };
        let allocations = ALLOCATIONS.lock().unwrap();
        let Some((&base, allocation)) = allocations.range(..=span.start).next_back() else {
            return error(487);
        };
        if pages(base, allocation, &span).is_none()
            || unsafe { madvise(span.start as *mut c_void, span.len(), MADV_FREE) } != 0
        {
            return error(487);
        }
        return span.start;
    }
    if kind == 0 || kind & !(MEM_COMMIT | MEM_RESERVE) != 0 {
        return error(87);
    }
    let reserve = address == 0 || kind & MEM_RESERVE != 0;
    let Some(span) = page_span(address, size, if reserve { GRANULARITY } else { PAGE }) else {
        return error(87);
    };
    let mut allocations = ALLOCATIONS.lock().unwrap();
    if !reserve {
        let Some((&base, allocation)) = allocations.range_mut(..=span.start).next_back() else {
            return error(487);
        };
        let Some(indices) = pages(base, allocation, &span) else {
            return error(487);
        };
        // Recommitting updates protection and preserves the existing contents.
        if unsafe { mprotect(span.start as *mut c_void, span.len(), prot) } != 0 {
            return error(8);
        }
        allocation.pages[indices].fill(flags);
        return span.start;
    }

    let committed = kind & MEM_COMMIT != 0;
    let actual_prot = if committed { prot } else { 0 };
    let length = span.len();
    let (mapping_length, mapping_flags) = if address == 0 {
        let Some(length) = length.checked_add(GRANULARITY) else {
            return error(8);
        };
        (length, MAP_PRIVATE_ANONYMOUS)
    } else {
        (length, MAP_PRIVATE_ANONYMOUS | MAP_FIXED_NOREPLACE)
    };
    let mapping = unsafe {
        mmap(
            span.start as *mut c_void,
            mapping_length,
            actual_prot,
            mapping_flags,
            -1,
            0,
        )
    } as usize;
    if mapping == usize::MAX {
        return error(if address == 0 { 8 } else { 487 });
    }
    if address != 0 && mapping != span.start {
        unsafe { munmap(mapping as *mut c_void, mapping_length) };
        return error(487);
    }
    let base = mapping.next_multiple_of(GRANULARITY);
    let prefix = base - mapping;
    let suffix = mapping_length - prefix - length;
    unsafe {
        if prefix != 0 {
            munmap(mapping as *mut c_void, prefix);
        }
        if suffix != 0 {
            munmap((base + length) as *mut c_void, suffix);
        }
    }
    allocations.insert(
        base,
        Allocation {
            allocation_protection: flags,
            pages: vec![if committed { flags } else { 0 }; length / PAGE],
        },
    );
    base
}

pub(super) fn free(address: usize, size: usize, kind: u32) -> i32 {
    let mut allocations = ALLOCATIONS.lock().unwrap();
    if kind == MEM_RELEASE && size == 0 {
        let Some(allocation) = allocations.get(&address) else {
            return error(487);
        };
        if unsafe { munmap(address as *mut c_void, allocation.pages.len() * PAGE) } != 0 {
            return error(487);
        }
        allocations.remove(&address);
        return 1;
    }
    if kind != MEM_DECOMMIT {
        return error(87);
    }
    let Some((&base, allocation)) = allocations.range_mut(..=address).next_back() else {
        return error(487);
    };
    let span = if size == 0 && address == base {
        base..base + allocation.pages.len() * PAGE
    } else {
        let Some(span) = page_span(address, size, PAGE) else {
            return error(87);
        };
        span
    };
    let Some(indices) = pages(base, allocation, &span) else {
        return error(487);
    };
    let pointer = span.start as *mut c_void;
    if unsafe { madvise(pointer, span.len(), MADV_DONTNEED) } != 0
        || unsafe { mprotect(pointer, span.len(), 0) } != 0
    {
        return error(487);
    }
    allocation.pages[indices].fill(0);
    1
}

pub(super) fn protect(address: usize, size: usize, flags: u32, old: *mut u32) -> Option<i32> {
    let mut allocations = ALLOCATIONS.lock().unwrap();
    let (&base, allocation) = allocations.range_mut(..=address).next_back()?;
    let index = (address - base) / PAGE;
    let previous = *allocation.pages.get(index)?;
    let Some(span) = page_span(address, size, PAGE) else {
        return Some(error(87));
    };
    let Some(indices) = pages(base, allocation, &span) else {
        return Some(error(487));
    };
    let Some(prot) = protection(flags).filter(|_| !old.is_null()) else {
        return Some(error(87));
    };
    if allocation.pages[indices.clone()].contains(&0)
        || unsafe { mprotect(span.start as *mut c_void, span.len(), prot) } != 0
    {
        return Some(error(487));
    }
    allocation.pages[indices].fill(flags);
    unsafe { old.write_unaligned(previous) };
    Some(1)
}

pub(super) fn query(address: usize) -> Option<(usize, usize, u32, usize, u32)> {
    let allocations = ALLOCATIONS.lock().unwrap();
    let (&base, allocation) = allocations.range(..=address).next_back()?;
    let index = (address - base) / PAGE;
    let flags = *allocation.pages.get(index)?;
    let length = allocation.pages[index..]
        .iter()
        .take_while(|&&page| page == flags)
        .count()
        * PAGE;
    Some((
        base + index * PAGE,
        base,
        allocation.allocation_protection,
        length,
        flags,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_pages_can_be_committed_protected_and_released() {
        let base = allocate(0, PAGE * 2, MEM_RESERVE, 4);
        assert_ne!(base, 0);
        assert_eq!(query(base), Some((base, base, 4, PAGE * 2, 0)));
        assert_eq!(allocate(base, PAGE, MEM_COMMIT, 4), base);
        // mov eax, 42; ret
        let code = [0xb8u8, 42, 0, 0, 0, 0xc3];
        unsafe { (base as *mut u8).copy_from_nonoverlapping(code.as_ptr(), code.len()) };
        let mut old = 0;
        assert_eq!(protect(base, 1, 0x20, &mut old), Some(1));
        assert_eq!(old, 4);
        let function: extern "win64" fn() -> u32 = unsafe { std::mem::transmute(base) };
        assert_eq!(function(), 42);
        assert_eq!(query(base), Some((base, base, 4, PAGE, 0x20)));
        assert_eq!(allocate(base, PAGE, MEM_COMMIT, 4), base);
        assert_eq!(query(base), Some((base, base, 4, PAGE, 4)));
        assert_eq!(unsafe { (base as *mut u8).replace(1) }, code[0]);
        assert_eq!(allocate(base, PAGE, MEM_RESET, 4), base);
        assert_eq!(query(base), Some((base, base, 4, PAGE, 4)));
        assert_eq!(free(base, PAGE, MEM_DECOMMIT), 1);
        assert_eq!(allocate(base, PAGE, MEM_COMMIT, 4), base);
        assert_eq!(unsafe { (base as *const u8).read() }, 0);
        assert_eq!(free(base, 0, MEM_RELEASE), 1);
        assert_eq!(query(base), None);
    }
}
