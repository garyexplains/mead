//! VT_CF and VT_VECTOR | VT_CF ownership and ABI layouts.

const CLIPBOARD: u16 = 71;
const VECTOR: u16 = 0x1047;
const INVALID: i32 = 0x8007_0057u32 as i32;
const MEMORY: i32 = 0x8007_000eu32 as i32;
const FORMAT_BYTES: u32 = 4;

#[derive(PartialEq)]
pub struct ClipboardValue {
    vector: bool,
    entries: Vec<ClipboardEntry>,
}

#[derive(PartialEq)]
struct ClipboardEntry {
    format: u32,
    bytes: Vec<u8>,
}

pub fn is_clipboard_variant(kind: u16) -> bool {
    matches!(kind, CLIPBOARD | VECTOR)
}

fn stride(x86: bool) -> usize {
    if x86 { 12 } else { 16 }
}

unsafe fn layout(variant: *const u8, x86: bool) -> (*const u8, usize, bool) {
    let vector = unsafe { variant.cast::<u16>().read_unaligned() } == VECTOR;
    let data = unsafe { variant.add(8) };
    let pointer = if vector {
        unsafe { data.add(if x86 { 4 } else { 8 }) }
    } else {
        data
    };
    let records = unsafe { super::variant_layout_pointer(pointer, x86) };
    let count = if vector {
        unsafe { data.cast::<u32>().read_unaligned() as usize }
    } else {
        usize::from(!records.is_null())
    };
    (records, count, vector)
}

impl ClipboardValue {
    pub unsafe fn read(variant: *const u8, x86: bool) -> Result<Self, i32> {
        let (records, count, vector) = unsafe { layout(variant, x86) };
        if count != 0 && records.is_null() {
            return Err(INVALID);
        }
        if x86 && (records as u64 + count as u64 * 12) > (1u64 << 32) {
            return Err(INVALID);
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).map_err(|_| MEMORY)?;
        for index in 0..count {
            let record = unsafe { records.add(index * stride(x86)) };
            let [size, format] = unsafe { record.cast::<[u32; 2]>().read_unaligned() };
            let size = size.checked_sub(FORMAT_BYTES).ok_or(INVALID)? as usize;
            let address = unsafe { super::variant_layout_pointer(record.add(8), x86) };
            if size != 0 && address.is_null() {
                return Err(INVALID);
            }
            let mut bytes = Vec::new();
            if size != 0 {
                bytes.try_reserve_exact(size).map_err(|_| MEMORY)?;
                bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(address, size) });
            }
            entries.push(ClipboardEntry { format, bytes });
        }
        Ok(Self { entries, vector })
    }

    pub unsafe fn write(
        &self,
        variant: *mut u8,
        x86: bool,
        mut allocate: impl FnMut(usize) -> usize,
        mut free: impl FnMut(usize),
    ) -> i32 {
        let width = stride(x86);
        let Some(size) = self.entries.len().checked_mul(width) else {
            return MEMORY;
        };
        if x86 && size > u32::MAX as usize {
            return MEMORY;
        }
        let records = if size == 0 { 0 } else { allocate(size) };
        if size != 0 && records == 0 {
            return MEMORY;
        }
        let mut initialized = 0;
        for (index, entry) in self.entries.iter().enumerate() {
            let bytes = &entry.bytes;
            let buffer = if bytes.is_empty() {
                0
            } else {
                allocate(bytes.len())
            };
            if !bytes.is_empty() && buffer == 0 {
                unsafe { free_records(records as *const u8, initialized, x86, &mut free) };
                return MEMORY;
            }
            unsafe {
                if !bytes.is_empty() {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, bytes.len());
                }
                let record = (records as *mut u8).add(index * width);
                record
                    .cast::<[u32; 2]>()
                    .write_unaligned([bytes.len() as u32 + FORMAT_BYTES, entry.format]);
                write_pointer(record.add(8), x86, buffer);
            }
            initialized += 1;
        }
        unsafe {
            variant.write_bytes(0, if x86 { 16 } else { 24 });
            variant
                .cast::<u16>()
                .write_unaligned(if self.vector { VECTOR } else { CLIPBOARD });
            let pointer_offset = if self.vector {
                variant
                    .add(8)
                    .cast::<u32>()
                    .write_unaligned(self.entries.len() as u32);
                if x86 { 12 } else { 16 }
            } else {
                8
            };
            write_pointer(variant.add(pointer_offset), x86, records);
        }
        0
    }
}

unsafe fn write_pointer(field: *mut u8, x86: bool, pointer: usize) {
    if x86 {
        unsafe { field.cast::<u32>().write_unaligned(pointer as u32) };
    } else {
        unsafe { field.cast::<usize>().write_unaligned(pointer) };
    }
}

unsafe fn free_records(records: *const u8, count: usize, x86: bool, mut free: impl FnMut(usize)) {
    if records.is_null() {
        return;
    }
    for index in 0..count {
        let pointer =
            unsafe { super::variant_layout_pointer(records.add(index * stride(x86) + 8), x86) };
        if !pointer.is_null() && pointer != records {
            free(pointer as usize);
        }
    }
    free(records as usize);
}

pub unsafe fn clear_clipboard_variant(variant: *mut u8, x86: bool, free: impl FnMut(usize)) {
    let (records, count, _) = unsafe { layout(variant, x86) };
    unsafe {
        free_records(records, count, x86, free);
        variant.write_bytes(0, if x86 { 16 } else { 24 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_propvariant_copies_records_and_payloads_independently() {
        let bytes = b"A\0B";
        let records = [[7u64 | (13u64 << 32), bytes.as_ptr() as u64], [4, 0]];
        for (kind, source) in [
            (
                CLIPBOARD,
                [u64::from(CLIPBOARD), records.as_ptr() as u64, 0],
            ),
            (VECTOR, [u64::from(VECTOR), 2, records.as_ptr() as u64]),
        ] {
            let mut copy = [0u64; 3];
            unsafe {
                assert_eq!(
                    super::super::PropVariantCopy(copy.as_mut_ptr().cast(), source.as_ptr().cast()),
                    0
                );
                assert_eq!(copy[0], u64::from(kind));
                let (copy_records, count, _) = layout(copy.as_ptr().cast(), false);
                assert_ne!(copy_records, records.as_ptr().cast());
                assert_eq!(count, if kind == VECTOR { 2 } else { 1 });
                let payload = copy_records.add(8).cast::<*const u8>().read_unaligned();
                assert_ne!(payload, bytes.as_ptr());
                assert_eq!(std::slice::from_raw_parts(payload, 3), bytes);
                assert_eq!(super::super::PropVariantClear(copy.as_mut_ptr().cast()), 0);
                assert_eq!(copy, [0; 3]);
                assert_eq!(mead_rt::arena().tracked_size(payload as usize), None);
                assert_eq!(mead_rt::arena().tracked_size(copy_records as usize), None);
            }
        }
        let invalid = [3u64, 0];
        let source = [u64::from(CLIPBOARD), invalid.as_ptr() as u64, 0];
        let mut copy = [0u64; 3];
        assert_eq!(
            unsafe {
                super::super::PropVariantCopy(copy.as_mut_ptr().cast(), source.as_ptr().cast())
            },
            INVALID
        );
    }
}
