//! Linux backing for Win32 private virtual memory.

use std::alloc::{self, Layout};
use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::ops::Range;
use std::sync::{LazyLock, Mutex};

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

struct VirtualMemory {
    allocations: BTreeMap<usize, Allocation>,
    heap: HashMap<(usize, usize), Layout>,
    committed: usize,
    commit_limit: usize,
}

impl VirtualMemory {
    fn new(commit_limit: usize) -> Self {
        Self {
            allocations: BTreeMap::new(),
            heap: HashMap::new(),
            committed: 0,
            commit_limit,
        }
    }

    fn can_commit(&self, bytes: usize) -> bool {
        bytes <= self.commit_limit - self.committed
    }
}

pub(crate) const COMMIT_LIMIT_ENV: &str = "MEAD_ISOLATED_COMMIT_LIMIT";
static COMMIT_LIMIT: LazyLock<Option<usize>> = LazyLock::new(|| {
    std::env::var(COMMIT_LIMIT_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
});

pub fn has_commit_limit() -> bool {
    COMMIT_LIMIT.is_some()
}

static MEMORY: LazyLock<Mutex<VirtualMemory>> =
    LazyLock::new(|| Mutex::new(VirtualMemory::new(COMMIT_LIMIT.unwrap_or(usize::MAX))));

pub(super) fn heap_resize(pointer: usize, size: usize) -> usize {
    heap_resize_owned(super::PROCESS_HEAP, pointer, size)
}

pub(super) fn heap_resize_owned(owner: usize, pointer: usize, size: usize) -> usize {
    let Ok(layout) = Layout::from_size_align(size, 16) else {
        return error(8);
    };
    let mut memory = MEMORY.lock().unwrap();
    let old = if pointer == 0 {
        None
    } else {
        let Some(&old) = memory.heap.get(&(owner, pointer)) else {
            return error(87);
        };
        Some(old)
    };
    let old_size = old.map_or(0, |old| old.size());
    if !memory.can_commit(size.saturating_sub(old_size)) {
        return error(1455);
    }
    let block = unsafe {
        match old {
            Some(old) => alloc::realloc(pointer as *mut u8, old, size),
            None => alloc::alloc_zeroed(layout),
        }
    };
    if block.is_null() {
        return error(8);
    }
    if old.is_some() {
        memory.heap.remove(&(owner, pointer));
        if size > old_size {
            unsafe { block.add(old_size).write_bytes(0, size - old_size) };
        }
    }
    memory.heap.insert((owner, block as usize), layout);
    memory.committed = memory.committed - old_size + size;
    block as usize
}

pub(super) fn heap_free(pointer: usize) -> bool {
    heap_free_owned(super::PROCESS_HEAP, pointer)
}

pub(super) fn heap_free_owned(owner: usize, pointer: usize) -> bool {
    let mut memory = MEMORY.lock().unwrap();
    let Some(layout) = memory.heap.remove(&(owner, pointer)) else {
        return false;
    };
    unsafe { alloc::dealloc(pointer as *mut u8, layout) };
    memory.committed -= layout.size();
    true
}

pub(super) fn heap_size(pointer: usize) -> Option<usize> {
    MEMORY.lock().unwrap().heap.get(&(super::PROCESS_HEAP, pointer)).map(Layout::size)
}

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

static MAIN_IMAGE: Mutex<Option<(usize, Allocation)>> = Mutex::new(None);

/// Apply PE page protections after startup transfers and import binding.
/// The caller owns the writable executable mapping for the process lifetime.
pub unsafe fn protect_main_image(
    base: usize, size: usize, headers: usize, sections: &[mead_pe::SectionHeader],
) -> std::io::Result<()> {
    use std::io::ErrorKind::InvalidInput;
    let page_count = size.checked_next_multiple_of(PAGE).ok_or(InvalidInput)? / PAGE;
    let mut permissions = vec![0u8; page_count];
    let header_pages = headers.checked_next_multiple_of(PAGE).ok_or(InvalidInput)? / PAGE;
    permissions.get_mut(..header_pages).ok_or(InvalidInput)?.fill(1);
    for section in sections {
        let start = section.virtual_address as usize;
        let length = section.virtual_size.max(section.size_of_raw_data) as usize;
        if length == 0 {
            continue;
        }
        let span = page_span(start, length, PAGE).ok_or(InvalidInput)?;
        let region = permissions.get_mut(span.start / PAGE..span.end / PAGE).ok_or(InvalidInput)?;
        let characteristics = section.characteristics;
        let flags = u8::from(characteristics & 0x4000_0000 != 0)
            | (u8::from(characteristics & 0x8000_0000 != 0) << 1)
            | (u8::from(characteristics & 0x2000_0000 != 0) << 2);
        for page in region {
            *page |= flags;
        }
    }
    let pages: Vec<_> = permissions.into_iter().map(|flags| {
        [1, 2, 4, 4, 0x10, 0x20, 0x40, 0x40][flags as usize]
    }).collect();
    let mut index = 0;
    while index < pages.len() {
        let flags = pages[index];
        let count = pages[index..].iter().take_while(|&&page| page == flags).count();
        let address = base + index * PAGE;
        if unsafe { mprotect(address as *mut c_void, count * PAGE, protection(flags).unwrap()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        index += count;
    }
    *MAIN_IMAGE.lock().unwrap() = Some((base, Allocation { allocation_protection: 0x80, pages }));
    Ok(())
}

pub(super) fn protect_image(address: usize, size: usize, flags: u32, old: *mut u32) -> Option<i32> {
    let mut image = MAIN_IMAGE.lock().unwrap();
    let (base, allocation) = image.as_mut()?;
    protect_allocation(*base, allocation, address, size, flags, old)
}

pub(super) fn query_image(address: usize) -> Option<(usize, usize, u32, usize, u32)> {
    let image = MAIN_IMAGE.lock().unwrap();
    let (base, allocation) = image.as_ref()?;
    query_allocation(*base, allocation, address)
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
    let result = allocate_impl(&mut MEMORY.lock().unwrap(), address, size, kind, flags);
    if std::env::var_os("MEAD_TRACE_VIRTUAL_MEMORY").is_some() {
        mead_rt::log(format_args!(
            "VirtualAlloc(address={address:#x}, size={size:#x}, type={kind:#x}, protect={flags:#x}) -> {result:#x}"
        ));
    }
    result
}

fn allocate_impl(
    memory: &mut VirtualMemory,
    address: usize,
    size: usize,
    kind: u32,
    flags: u32,
) -> usize {
    let Some(prot) = protection(flags) else {
        return error(87);
    };
    if kind == MEM_RESET {
        let Some(span) = page_span(address, size, PAGE) else {
            return error(87);
        };
        let Some((&base, allocation)) = memory.allocations.range(..=span.start).next_back() else {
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
    if !reserve {
        let remaining = memory.commit_limit - memory.committed;
        let Some((&base, allocation)) = memory.allocations.range_mut(..=span.start).next_back()
        else {
            return error(487);
        };
        let Some(indices) = pages(base, allocation, &span) else {
            return error(487);
        };
        let charge = allocation.pages[indices.clone()]
            .iter()
            .filter(|&&page| page == 0)
            .count()
            * PAGE;
        if charge > remaining {
            return error(1455); // ERROR_COMMITMENT_LIMIT
        }
        // Recommitting updates protection and preserves the existing contents.
        if unsafe { mprotect(span.start as *mut c_void, span.len(), prot) } != 0 {
            return error(8);
        }
        allocation.pages[indices].fill(flags);
        memory.committed += charge;
        return span.start;
    }

    let committed = kind & MEM_COMMIT != 0;
    let actual_prot = if committed { prot } else { 0 };
    let length = span.len();
    let charge = if committed { length } else { 0 };
    if !memory.can_commit(charge) {
        return error(1455);
    }
    let mut page_flags = Vec::new();
    if page_flags.try_reserve_exact(length / PAGE).is_err() {
        return error(8);
    }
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
    page_flags.resize(length / PAGE, if committed { flags } else { 0 });
    memory.allocations.insert(
        base,
        Allocation {
            allocation_protection: flags,
            pages: page_flags,
        },
    );
    memory.committed += charge;
    base
}

pub(super) fn free(address: usize, size: usize, kind: u32) -> i32 {
    free_impl(&mut MEMORY.lock().unwrap(), address, size, kind)
}

fn free_impl(memory: &mut VirtualMemory, address: usize, size: usize, kind: u32) -> i32 {
    if kind == MEM_RELEASE && size == 0 {
        let Some(allocation) = memory.allocations.get(&address) else {
            return error(487);
        };
        if unsafe { munmap(address as *mut c_void, allocation.pages.len() * PAGE) } != 0 {
            return error(487);
        }
        memory.committed -= allocation.pages.iter().filter(|&&page| page != 0).count() * PAGE;
        memory.allocations.remove(&address);
        return 1;
    }
    if kind != MEM_DECOMMIT {
        return error(87);
    }
    let Some((&base, allocation)) = memory.allocations.range_mut(..=address).next_back() else {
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
    memory.committed -= allocation.pages[indices.clone()]
        .iter()
        .filter(|&&page| page != 0)
        .count()
        * PAGE;
    allocation.pages[indices].fill(0);
    1
}

pub(super) fn protect(address: usize, size: usize, flags: u32, old: *mut u32) -> Option<i32> {
    let mut memory = MEMORY.lock().unwrap();
    let (&base, allocation) = memory.allocations.range_mut(..=address).next_back()?;
    protect_allocation(base, allocation, address, size, flags, old)
}

fn protect_allocation(
    base: usize, allocation: &mut Allocation, address: usize, size: usize, flags: u32, old: *mut u32,
) -> Option<i32> {
    let index = address.checked_sub(base)? / PAGE;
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

// Used by the startup channel while the child is suspended. Hold the
// allocation lock for validation and copying so the range cannot change.
pub(super) fn transfer(address: usize, bytes: &mut [u8], write: bool) -> bool {
    let Some(span) = page_span(address, bytes.len(), PAGE) else { return false };
    let memory = MEMORY.lock().unwrap();
    let Some((&base, allocation)) = memory.allocations.range(..=span.start).next_back()
        else { return false };
    let Some(indices) = pages(base, allocation, &span) else { return false };
    let required = if write { 2 } else { 1 };
    if !allocation.pages[indices].iter().all(|&flags| {
        protection(flags).is_some_and(|prot| prot & required != 0)
    }) {
        return false;
    }
    unsafe {
        if write {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
        } else {
            std::ptr::copy_nonoverlapping(address as *const u8, bytes.as_mut_ptr(), bytes.len());
        }
    }
    true
}

pub(super) fn query(address: usize) -> Option<(usize, usize, u32, usize, u32)> {
    let memory = MEMORY.lock().unwrap();
    let (&base, allocation) = memory.allocations.range(..=address).next_back()?;
    query_allocation(base, allocation, address)
}

fn query_allocation(
    base: usize, allocation: &Allocation, address: usize,
) -> Option<(usize, usize, u32, usize, u32)> {
    let index = address.checked_sub(base)? / PAGE;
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
    fn image_sections_publish_and_change_their_page_protections() {
        let mapping = mead_host::linux::ExecutableMapping::allocate(PAGE * 3, 0).unwrap();
        let base = mapping.base() as usize;
        let section = |page: u32, characteristics| mead_pe::SectionHeader {
            name: String::new(),
            virtual_size: 128,
            virtual_address: page * PAGE as u32,
            size_of_raw_data: 128,
            pointer_to_raw_data: 0,
            characteristics,
        };
        unsafe {
            protect_main_image(base, PAGE * 3, 128, &[section(1, 0x6000_0000), section(2, 0x4000_0000)])
                .unwrap();
        }
        assert_eq!(query_image(base + PAGE), Some((base + PAGE, base, 0x80, PAGE, 0x20)));
        assert_eq!(query_image(base + PAGE * 2).unwrap().4, 2);
        let mut old = 0;
        assert_eq!(protect_image(base + PAGE * 2, 1, 4, &mut old), Some(1));
        assert_eq!(old, 2);
        assert_eq!(query_image(base + PAGE * 2).unwrap().4, 4);
        *MAIN_IMAGE.lock().unwrap() = None;
    }

    #[test]
    fn commitment_limit_counts_new_pages_and_returns_credit() {
        let mut memory = VirtualMemory::new(PAGE);
        let base = allocate_impl(&mut memory, 0, PAGE * 3, MEM_RESERVE, 4);
        assert_ne!(base, 0);
        assert_eq!(memory.committed, 0);
        assert_eq!(allocate_impl(&mut memory, base, PAGE, MEM_COMMIT, 1), base);
        assert_eq!(memory.committed, PAGE);
        assert_eq!(allocate_impl(&mut memory, base, PAGE, MEM_COMMIT, 4), base);
        assert_eq!(allocate_impl(&mut memory, base, PAGE * 2, MEM_COMMIT, 4), 0);
        assert_eq!(mead_rt::guest_last_error(), 1455);
        assert_eq!(memory.committed, PAGE);
        assert_eq!(free_impl(&mut memory, base, PAGE, MEM_DECOMMIT), 1);
        assert_eq!(free_impl(&mut memory, base, PAGE, MEM_DECOMMIT), 1);
        assert_eq!(memory.committed, 0);
        assert_eq!(
            allocate_impl(&mut memory, base + PAGE, PAGE, MEM_COMMIT, 4),
            base + PAGE
        );
        assert_eq!(free_impl(&mut memory, base, 0, MEM_RELEASE), 1);
        assert_eq!(memory.committed, 0);
        let mapped = allocate_impl(&mut memory, 0, PAGE, MEM_RESERVE | MEM_COMMIT, 4);
        assert_ne!(mapped, 0);
        assert_eq!(memory.committed, PAGE);
        assert_eq!(free_impl(&mut memory, mapped, 0, MEM_RELEASE), 1);
    }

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
