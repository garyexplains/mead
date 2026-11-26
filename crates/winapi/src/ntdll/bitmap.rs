//! NTDLL bitmaps use a caller-owned array of little-endian 32-bit words.

#[repr(C)]
pub struct Bitmap {
    pub size: u32,
    pub buffer: *mut u32,
}

impl Bitmap {
    fn masks(&self, start: u32, length: u32) -> Option<impl Iterator<Item = (usize, u32)>> {
        let end = start.checked_add(length)?;
        if end > self.size {
            return None;
        }
        let limit = if length == 0 {
            start / 32
        } else {
            end.div_ceil(32)
        };
        Some((start / 32..limit).map(move |word| {
            let base = word * 32;
            let low = start.saturating_sub(base);
            let high = (end - base).min(32);
            let mask = (u32::MAX << low) & (u32::MAX >> (32 - high));
            (word as usize, mask)
        }))
    }

    unsafe fn change(&self, start: u32, length: u32, set: bool) {
        let Some(masks) = self.masks(start, length) else {
            return;
        };
        for (index, mask) in masks {
            let word = unsafe { self.buffer.add(index) };
            let previous = unsafe { word.read_unaligned() };
            unsafe {
                word.write_unaligned(if set {
                    previous | mask
                } else {
                    previous & !mask
                })
            };
        }
    }

    unsafe fn test(&self, start: u32, length: u32, set: bool) -> u8 {
        if length == 0 {
            return 0;
        }
        u8::from(self.masks(start, length).is_some_and(|mut masks| {
            masks.all(|(index, mask)| {
                let word = unsafe { self.buffer.add(index).read_unaligned() };
                word & mask == if set { mask } else { 0 }
            })
        }))
    }
}

pub unsafe extern "win64" fn RtlInitializeBitMap(header: *mut Bitmap, buffer: *mut u32, size: u32) {
    unsafe { header.write_unaligned(Bitmap { size, buffer }) };
}

pub unsafe extern "win64" fn RtlSetBits(header: *const Bitmap, start: u32, length: u32) {
    unsafe { header.read_unaligned().change(start, length, true) };
}

pub unsafe extern "win64" fn RtlClearBits(header: *const Bitmap, start: u32, length: u32) {
    unsafe { header.read_unaligned().change(start, length, false) };
}

pub unsafe extern "win64" fn RtlAreBitsSet(header: *const Bitmap, start: u32, length: u32) -> u8 {
    unsafe { header.read_unaligned().test(start, length, true) }
}

pub unsafe extern "win64" fn RtlAreBitsClear(header: *const Bitmap, start: u32, length: u32) -> u8 {
    unsafe { header.read_unaligned().test(start, length, false) }
}

pub unsafe extern "win64" fn RtlSetAllBits(header: *const Bitmap) {
    let bitmap = unsafe { header.read_unaligned() };
    for index in 0..bitmap.size.div_ceil(32) as usize {
        unsafe { bitmap.buffer.add(index).write_unaligned(u32::MAX) };
    }
}

pub unsafe extern "win64" fn RtlClearAllBits(header: *const Bitmap) {
    let bitmap = unsafe { header.read_unaligned() };
    for index in 0..bitmap.size.div_ceil(32) as usize {
        unsafe { bitmap.buffer.add(index).write_unaligned(0) };
    }
}

pub unsafe extern "win64" fn RtlNumberOfSetBits(header: *const Bitmap) -> u32 {
    let bitmap = unsafe { header.read_unaligned() };
    bitmap
        .masks(0, bitmap.size)
        .unwrap()
        .map(|(index, mask)| {
            (unsafe { bitmap.buffer.add(index).read_unaligned() } & mask).count_ones()
        })
        .sum()
}

pub unsafe extern "win64" fn RtlNumberOfClearBits(header: *const Bitmap) -> u32 {
    unsafe { header.read_unaligned().size - RtlNumberOfSetBits(header) }
}

impl Bitmap {
    unsafe fn find_run(&self, length: u32, hint: u32, set: bool) -> u32 {
        if length == 0 || length > self.size {
            return u32::MAX;
        }
        let hint = if hint > self.size - length { 0 } else { hint };
        if let Some(position) = unsafe { self.scan_run(hint, self.size, length, set) } {
            return position;
        }
        if hint == 0 {
            return u32::MAX;
        }
        // A run that starts before the hint can extend past it.
        unsafe { self.scan_run(0, hint + length - 1, length, set) }.unwrap_or(u32::MAX)
    }

    unsafe fn scan_run(&self, start: u32, end: u32, length: u32, set: bool) -> Option<u32> {
        let mut matched = 0;
        for index in start / 32..end.div_ceil(32) {
            let word = unsafe { self.buffer.add(index as usize).read_unaligned() };
            let base = index * 32;
            let first = start.saturating_sub(base);
            let last = (end - base).min(32);
            for offset in first..last {
                if (word & (1 << offset) != 0) == set {
                    matched += 1;
                    if matched == length {
                        return Some(base + offset + 1 - length);
                    }
                } else {
                    matched = 0;
                }
            }
        }
        None
    }
}

unsafe fn find_bits(header: *const Bitmap, length: u32, hint: u32, set: bool, change: bool) -> u32 {
    if header.is_null() {
        return u32::MAX;
    }
    let bitmap = unsafe { header.read_unaligned() };
    let position = unsafe { bitmap.find_run(length, hint, set) };
    if change && position != u32::MAX {
        unsafe { bitmap.change(position, length, !set) };
    }
    position
}

pub unsafe extern "win64" fn RtlFindClearBits(
    header: *const Bitmap,
    length: u32,
    hint: u32,
) -> u32 {
    unsafe { find_bits(header, length, hint, false, false) }
}

pub unsafe extern "win64" fn RtlFindSetBits(header: *const Bitmap, length: u32, hint: u32) -> u32 {
    unsafe { find_bits(header, length, hint, true, false) }
}

pub unsafe extern "win64" fn RtlFindClearBitsAndSet(
    header: *const Bitmap,
    length: u32,
    hint: u32,
) -> u32 {
    unsafe { find_bits(header, length, hint, false, true) }
}

pub unsafe extern "win64" fn RtlFindSetBitsAndClear(
    header: *const Bitmap,
    length: u32,
    hint: u32,
) -> u32 {
    unsafe { find_bits(header, length, hint, true, true) }
}

impl Bitmap {
    unsafe fn next_run(&self, start: u32, set: bool) -> Option<(u32, u32)> {
        if start >= self.size {
            return None;
        }
        let first = unsafe { self.scan_run(start, self.size, 1, set) }?;
        let end = unsafe { self.scan_run(first, self.size, 1, !set) }.unwrap_or(self.size);
        Some((first, end - first))
    }

    unsafe fn longest_run(&self, set: bool) -> Option<(u32, u32)> {
        let mut best = None;
        let mut start = 0;
        while let Some(run @ (position, length)) = unsafe { self.next_run(start, set) } {
            if best.is_none_or(|(_, best_length)| length > best_length) {
                best = Some(run);
            }
            start = position + length;
        }
        best
    }
}

unsafe fn next_forward_run(header: *const Bitmap, start: u32, output: *mut u32, set: bool) -> u32 {
    if header.is_null() || output.is_null() {
        return 0;
    }
    let bitmap = unsafe { header.read_unaligned() };
    if start >= bitmap.size {
        return 0;
    }
    let (position, length) = unsafe { bitmap.next_run(start, set) }.unwrap_or((u32::MAX, 0));
    unsafe { output.write_unaligned(position) };
    length
}

unsafe fn longest_run(header: *const Bitmap, output: *mut u32, set: bool) -> u32 {
    if header.is_null() {
        return 0;
    }
    let bitmap = unsafe { header.read_unaligned() };
    let Some((position, length)) = (unsafe { bitmap.longest_run(set) }) else {
        return 0;
    };
    if !output.is_null() {
        unsafe { output.write_unaligned(position) };
    }
    length
}

pub unsafe extern "win64" fn RtlFindNextForwardRunClear(
    header: *const Bitmap,
    start: u32,
    output: *mut u32,
) -> u32 {
    unsafe { next_forward_run(header, start, output, false) }
}

pub unsafe extern "win64" fn RtlFindNextForwardRunSet(
    header: *const Bitmap,
    start: u32,
    output: *mut u32,
) -> u32 {
    unsafe { next_forward_run(header, start, output, true) }
}

pub unsafe extern "win64" fn RtlFindLongestRunClear(
    header: *const Bitmap,
    output: *mut u32,
) -> u32 {
    unsafe { longest_run(header, output, false) }
}

pub unsafe extern "win64" fn RtlFindLongestRunSet(header: *const Bitmap, output: *mut u32) -> u32 {
    unsafe { longest_run(header, output, true) }
}

unsafe fn backward_run(header: *const Bitmap, start: u32, output: *mut u32, set: bool) -> u32 {
    if header.is_null() || output.is_null() {
        return 0;
    }
    let bitmap = unsafe { header.read_unaligned() };
    let Some(last) = bitmap.size.checked_sub(1) else {
        return 0;
    };
    let start = start.min(last);
    let mut length = 0;
    let mut position = 0;
    for index in (0..=start / 32).rev() {
        let word = unsafe { bitmap.buffer.add(index as usize).read_unaligned() };
        let base = index * 32;
        for offset in (0..=(start - base).min(31)).rev() {
            if (word & (1 << offset) != 0) == set {
                length += 1;
                position = base + offset;
            } else if length != 0 {
                unsafe { output.write_unaligned(position) };
                return length;
            }
        }
    }
    if length != 0 {
        unsafe { output.write_unaligned(position) };
    }
    length
}

pub unsafe extern "win64" fn RtlFindLastBackwardRunClear(
    header: *const Bitmap,
    start: u32,
    output: *mut u32,
) -> u32 {
    unsafe { backward_run(header, start, output, false) }
}

pub unsafe extern "win64" fn RtlFindLastBackwardRunSet(
    header: *const Bitmap,
    start: u32,
    output: *mut u32,
) -> u32 {
    unsafe { backward_run(header, start, output, true) }
}

unsafe fn find_runs(
    header: *const Bitmap,
    output: *mut [u32; 2],
    capacity: u32,
    longest: u8,
    set: bool,
) -> u32 {
    if header.is_null() || output.is_null() || capacity == 0 {
        return 0;
    }
    let bitmap = unsafe { header.read_unaligned() };
    let mut start = 0;
    let mut count = 0;
    let mut runs = std::collections::BinaryHeap::new();
    while let Some((position, length)) = unsafe { bitmap.next_run(start, set) } {
        if longest == 0 {
            unsafe {
                output
                    .add(count as usize)
                    .write_unaligned([position, length])
            };
            count += 1;
            if count == capacity {
                break;
            }
        } else {
            // Keep the shortest retained run at the top and favor earlier ties.
            let run = (std::cmp::Reverse(length), position);
            if runs.len() < capacity as usize {
                runs.push(run);
            } else if let Some(mut shortest) = runs.peek_mut().filter(|shortest| run < **shortest) {
                *shortest = run;
            }
        }
        start = position + length;
    }
    if longest != 0 {
        count = runs.len() as u32;
        for index in (0..count).rev() {
            let (std::cmp::Reverse(length), position) = runs.pop().unwrap();
            unsafe {
                output
                    .add(index as usize)
                    .write_unaligned([position, length])
            };
        }
    }
    count
}

pub unsafe extern "win64" fn RtlFindClearRuns(
    header: *const Bitmap,
    output: *mut [u32; 2],
    capacity: u32,
    longest: u8,
) -> u32 {
    unsafe { find_runs(header, output, capacity, longest, false) }
}

pub unsafe extern "win64" fn RtlFindSetRuns(
    header: *const Bitmap,
    output: *mut [u32; 2],
    capacity: u32,
    longest: u8,
) -> u32 {
    unsafe { find_runs(header, output, capacity, longest, true) }
}
