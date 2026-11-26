use super::linux_memory_bytes;

struct Counters {
    faults: u32,
    values: [u64; 9],
    virtual_size: [u64; 2],
}

fn counters(status: &str, stat: &str) -> Option<Counters> {
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace();
    let minor = fields.nth(7)?.parse::<u64>().ok()?;
    let major = fields.nth(1)?.parse::<u64>().ok()?;
    let working = linux_memory_bytes(status, "VmRSS");
    let peak = working.max(linux_memory_bytes(status, "VmHWM"));
    // Linux exposes private anonymous resident and swapped pages, but no
    // equivalent of the Windows private commit accounting or its peak.
    let private =
        linux_memory_bytes(status, "RssAnon").saturating_add(linux_memory_bytes(status, "VmSwap"));
    Some(Counters {
        faults: minor.saturating_add(major).min(u64::from(u32::MAX)) as u32,
        values: [peak, working, 0, 0, 0, 0, private, 0, private],
        virtual_size: [
            linux_memory_bytes(status, "VmPeak").max(linux_memory_bytes(status, "VmSize")),
            linux_memory_bytes(status, "VmSize"),
        ],
    })
}

fn process_id(process: usize) -> u32 {
    let handle = if process == usize::MAX {
        super::GetCurrentProcess()
    } else {
        process
    };
    super::GetProcessId(handle)
}

fn query(process: usize) -> Option<Counters> {
    let pid = process_id(process);
    if pid == 0 {
        return None;
    }
    let result = (|| {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        counters(&status, &stat)
    })();
    if result.is_none() {
        mead_rt::set_guest_last_error(5);
    }
    result
}

macro_rules! memory_info {
    ($name:ident, $word:ty) => {
        pub unsafe extern "win64" fn $name(process: usize, out: *mut u8, length: u32) -> i32 {
            const WORD: usize = std::mem::size_of::<$word>();
            const BASE: usize = 8 + 8 * WORD;
            const EXTENDED: usize = 8 + 9 * WORD;
            if out.is_null() || (length as usize) < BASE {
                mead_rt::set_guest_last_error(87);
                return 0;
            }
            let Some(data) = query(process) else { return 0 };
            let length = if length as usize >= EXTENDED {
                EXTENDED
            } else {
                BASE
            };
            unsafe {
                out.cast::<[u32; 2]>()
                    .write_unaligned([length as u32, data.faults]);
                let words = out.add(8).cast::<$word>();
                for (index, value) in data.values[..(length - 8) / WORD].iter().enumerate() {
                    words
                        .add(index)
                        .write_unaligned(<$word>::try_from(*value).unwrap_or(<$word>::MAX));
                }
            }
            1
        }
    };
}

memory_info!(GetProcessMemoryInfo, u64);
memory_info!(GetProcessMemoryInfo32, u32);

pub(crate) unsafe fn write_vm_counters(process: usize, out: *mut u8, length: u32, x86: bool) -> i32 {
    let Some(data) = query(process) else { return 0 };
    let words = data.virtual_size.into_iter().chain(data.values);
    if x86 {
        unsafe { out.add(8).cast::<u32>().write_unaligned(data.faults) };
        for (index, value) in words.take(if length == 44 { 10 } else { 11 }).enumerate() {
            let offset = 4 * (index + usize::from(index >= 2));
            unsafe { out.add(offset).cast::<u32>().write_unaligned(u32::try_from(value).unwrap_or(u32::MAX)) };
        }
    } else {
        // The 64-bit layout pads PageFaultCount to the next pointer boundary.
        unsafe { out.add(16).cast::<u64>().write_unaligned(u64::from(data.faults)) };
        for (index, value) in words.take(if length == 88 { 10 } else { 11 }).enumerate() {
            let offset = 8 * (index + usize::from(index >= 2));
            unsafe { out.add(offset).cast::<u64>().write_unaligned(value) };
        }
    }
    1
}

fn io_counters(info: &str) -> Option<[u64; 6]> {
    let mut fields = [None; 4];
    for (name, value) in info.lines().filter_map(|line| line.split_once(':')) {
        let index = match name {
            "syscr" => 0,
            "syscw" => 1,
            "rchar" => 2,
            "wchar" => 3,
            _ => continue,
        };
        fields[index] = value.trim().parse().ok();
    }
    let [reads, writes, read_bytes, written_bytes] = fields;
    Some([reads?, writes?, 0, read_bytes?, written_bytes?, 0])
}

pub unsafe extern "win64" fn GetProcessIoCounters(process: usize, out: *mut [u64; 6]) -> i32 {
    if out.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let pid = process_id(process);
    if pid == 0 {
        return 0;
    }
    let info = std::fs::read_to_string(format!("/proc/{pid}/io")).ok();
    let Some(counters) = info.as_deref().and_then(io_counters) else {
        mead_rt::set_guest_last_error(5);
        return 0;
    };
    unsafe { out.write_unaligned(counters) };
    1
}

const PAGE_SIZE: u64 = 4096;

fn performance_pages(info: &str, peak: &std::sync::atomic::AtomicU64) -> Option<[u64; 10]> {
    use std::sync::atomic::Ordering::Relaxed;
    let (physical, available) = super::linux_physical_memory(info)?;
    let committed = linux_memory_bytes(info, "Committed_AS") / PAGE_SIZE;
    let peak = peak.fetch_max(committed, Relaxed).max(committed);
    let reclaimable = linux_memory_bytes(info, "SReclaimable") / PAGE_SIZE;
    let unreclaimable = linux_memory_bytes(info, "SUnreclaim") / PAGE_SIZE;
    Some([
        committed,
        linux_memory_bytes(info, "CommitLimit") / PAGE_SIZE,
        peak,
        physical / PAGE_SIZE,
        available / PAGE_SIZE,
        linux_memory_bytes(info, "Cached").saturating_add(linux_memory_bytes(info, "Buffers"))
            / PAGE_SIZE,
        reclaimable.saturating_add(unreclaimable),
        reclaimable,
        unreclaimable,
        PAGE_SIZE,
    ])
}

fn task_counts() -> std::io::Result<(u32, u32)> {
    let mut processes = 0u32;
    let mut threads = 0u32;
    for entry in std::fs::read_dir("/proc")?.flatten() {
        if entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        if let Ok(status) = std::fs::read_to_string(entry.path().join("status")) {
            let count = status
                .lines()
                .find_map(|line| line.strip_prefix("Threads:")?.trim().parse::<u32>().ok())
                .unwrap_or(1);
            processes = processes.saturating_add(1);
            threads = threads.saturating_add(count);
        }
    }
    Ok((processes, threads))
}

fn performance_snapshot() -> Option<([u64; 10], [u32; 3])> {
    static PEAK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let pages = performance_pages(&info, &PEAK)?;
    let (processes, threads) = task_counts().ok()?;
    let handles = std::fs::read_to_string("/proc/sys/fs/file-nr")
        .ok()
        .and_then(|info| info.split_ascii_whitespace().next()?.parse::<u64>().ok())
        .unwrap_or(0)
        .min(u64::from(u32::MAX)) as u32;
    Some((pages, [handles, processes, threads]))
}

macro_rules! performance_info {
    ($name:ident, $word:ty) => {
        pub unsafe extern "win64" fn $name(out: *mut u8, length: u32) -> i32 {
            const WORD: usize = std::mem::size_of::<$word>();
            const SIZE: usize = (11 * WORD + 12).next_multiple_of(WORD);
            if out.is_null() || (length as usize) < SIZE {
                mead_rt::set_guest_last_error(87);
                return 0;
            }
            let Some((pages, counts)) = performance_snapshot() else {
                mead_rt::set_guest_last_error(31);
                return 0;
            };
            unsafe {
                out.write_bytes(0, SIZE);
                out.cast::<u32>().write_unaligned(SIZE as u32);
                let words = out.add(WORD).cast::<$word>();
                for (index, value) in pages.into_iter().enumerate() {
                    words
                        .add(index)
                        .write_unaligned(<$word>::try_from(value).unwrap_or(<$word>::MAX));
                }
                out.add(11 * WORD)
                    .cast::<[u32; 3]>()
                    .write_unaligned(counts);
            }
            1
        }
    };
}

performance_info!(GetPerformanceInfo, u64);
performance_info!(GetPerformanceInfo32, u32);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_io_counters_report_logical_io_and_validate_handles() {
        assert_eq!(
            io_counters("rchar: 8\nwchar: 4\nsyscr: 3\nsyscw: 2\nread_bytes: 0"),
            Some([3, 2, 0, 8, 4, 0])
        );
        assert_eq!(io_counters("syscr: 3"), None);
        let mut counts = [u64::MAX; 6];
        assert_eq!(unsafe { GetProcessIoCounters(0, &mut counts) }, 0);
        assert_eq!(mead_rt::guest_last_error(), 6);
        assert_eq!(counts, [u64::MAX; 6]);
        assert_eq!(unsafe { GetProcessIoCounters(usize::MAX, &mut counts) }, 1);
        assert!(counts[0] > 0 && counts[3] > 0);
    }

    #[test]
    fn performance_info_reports_page_units_and_guest_layouts() {
        let peak = std::sync::atomic::AtomicU64::new(12);
        let info = "MemTotal: 64 kB\nMemAvailable: 32 kB\nCommitted_AS: 40 kB\nCommitLimit: 80 kB\nCached: 8 kB\nBuffers: 4 kB\nSReclaimable: 4 kB\nSUnreclaim: 8 kB";
        assert_eq!(
            performance_pages(info, &peak),
            Some([10, 20, 12, 16, 8, 3, 3, 1, 2, 4096])
        );

        let mut x64 = [u64::MAX; 14];
        assert_eq!(
            unsafe { GetPerformanceInfo(x64.as_mut_ptr().cast(), 104) },
            1
        );
        assert_eq!(x64[0], 104);
        assert_eq!(x64[10], 4096);
        assert!(x64[13] == u64::MAX);
        let mut x86 = [u32::MAX; 15];
        assert_eq!(
            unsafe { GetPerformanceInfo32(x86.as_mut_ptr().cast(), 56) },
            1
        );
        assert_eq!(x86[0], 56);
        assert_eq!(x86[10], 4096);
        assert!(x86[12] > 0 && x86[13] >= x86[12]);
        assert_eq!(x86[14], u32::MAX);
    }

    #[test]
    fn process_memory_info_uses_the_guest_counter_layout() {
        let parsed = counters(
            "VmRSS: 80 kB\nVmHWM: 90 kB\nRssAnon: 40 kB\nVmSwap: 5 kB",
            "42 (has spaces and )) R 0 0 0 0 0 0 9 20 3 40",
        )
        .unwrap();
        assert_eq!(parsed.faults, 12);
        assert_eq!(parsed.values, [92160, 81920, 0, 0, 0, 0, 46080, 0, 46080]);

        let mut x64 = [u64::MAX; 11];
        assert_eq!(
            unsafe {
                GetProcessMemoryInfo(
                    super::super::GetCurrentProcess(),
                    x64.as_mut_ptr().cast(),
                    80,
                )
            },
            1
        );
        assert_eq!(x64[0] as u32, 80);
        assert!(x64[1] >= x64[2] && x64[2] > 0);
        assert_eq!(x64[10], u64::MAX);

        let mut x86 = [u32::MAX; 11];
        assert_eq!(
            unsafe { GetProcessMemoryInfo32(usize::MAX, x86.as_mut_ptr().cast(), 40) },
            1
        );
        assert_eq!(x86[0], 40);
        assert_eq!(x86[10], u32::MAX);
        assert_eq!(
            unsafe { GetProcessMemoryInfo32(0, x86.as_mut_ptr().cast(), 40) },
            0
        );
        assert_eq!(mead_rt::guest_last_error(), 6);
    }
}
