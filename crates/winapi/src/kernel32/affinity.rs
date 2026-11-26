use std::{io, sync::{LazyLock, Mutex}};
use std::collections::BTreeMap;

unsafe extern "C" {
    fn sched_getcpu() -> i32;
    fn sched_getaffinity(pid: i32, size: usize, mask: *mut usize) -> i32;
    fn sched_setaffinity(pid: i32, size: usize, mask: *const usize) -> i32;
}

fn host_mask(tid: u32) -> io::Result<Vec<usize>> {
    for words in [16, 64, 256, 1024] {
        let mut mask = vec![0usize; words];
        if unsafe {
            sched_getaffinity(
                tid as i32,
                std::mem::size_of_val(&mask[..]),
                mask.as_mut_ptr(),
            )
        } == 0
        {
            return Ok(mask);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(22) {
            return Err(error);
        }
    }
    Err(io::Error::from_raw_os_error(22))
}

// Guest processor indices stay stable when a thread narrows its own mask.
const GUEST_CPU_MAP_ENV: &str = "MEAD_GUEST_CPU_MAP";

fn inherited_cpu_map(host: &[usize]) -> Option<Vec<usize>> {
    let raw = std::env::var(GUEST_CPU_MAP_ENV).ok()?;
    let cpus: Vec<usize> = raw.split(',').map(str::parse).collect::<Result<_, _>>().ok()?;
    if cpus.len() > 32 || cpus.windows(2).any(|pair| pair[0] >= pair[1])
        || cpus.last().is_none_or(|&cpu| cpu >= host.len() * usize::BITS as usize)
        || !cpus.iter().any(|&cpu| is_set(host, cpu))
    {
        return None;
    }
    Some(cpus)
}

static HOST_CPUS: LazyLock<Vec<usize>> = LazyLock::new(|| {
    let mask = host_mask(super::GetCurrentProcessId()).unwrap_or_default();
    if let Some(cpus) = inherited_cpu_map(&mask) {
        return cpus;
    }
    (0..mask.len() * usize::BITS as usize)
        .filter(|&cpu| is_set(&mask, cpu))
        .take(32)
        .collect()
});

pub(super) fn processor_count(limit: u32) -> u32 {
    limit.min(HOST_CPUS.len().max(1) as u32)
}

fn win64_count() -> u32 {
    processor_count(super::power_status::WIN64_PROCESSOR_COUNT)
}

fn current_processor(count: u32) -> u32 {
    let host = unsafe { sched_getcpu() };
    if host < 0 {
        return 0;
    }
    let host = host as usize;
    let index = HOST_CPUS
        .iter()
        .position(|&cpu| cpu == host)
        .unwrap_or(host);
    (index % count as usize) as u32
}

pub extern "win64" fn GetCurrentProcessorNumber() -> u32 {
    current_processor(win64_count())
}

pub extern "win64" fn GetCurrentProcessorNumber32() -> u32 {
    current_processor(super::power_status::x86_processor_count())
}

unsafe fn write_processor(out: *mut u8, count: u32) {
    if !out.is_null() {
        // PROCESSOR_NUMBER has the same four-byte layout on x86 and x64.
        let number = current_processor(count) as u8;
        unsafe { out.cast::<[u8; 4]>().write_unaligned([0, 0, number, 0]) };
    }
}

pub unsafe extern "win64" fn GetCurrentProcessorNumberEx(out: *mut u8) {
    unsafe { write_processor(out, win64_count()) };
}

pub unsafe extern "win64" fn GetCurrentProcessorNumberEx32(out: *mut u8) {
    unsafe { write_processor(out, super::power_status::x86_processor_count()) };
}

fn group_processor_count(group: u16, count: u32) -> u32 {
    if matches!(group, 0 | u16::MAX) {
        count
    } else {
        mead_rt::set_guest_last_error(87);
        0
    }
}

pub extern "win64" fn GetActiveProcessorCount(group: u16) -> u32 {
    group_processor_count(group, win64_count())
}

pub extern "win64" fn GetActiveProcessorCount32(group: u16) -> u32 {
    group_processor_count(group, super::power_status::x86_processor_count())
}

pub extern "win64" fn GetActiveProcessorGroupCount() -> u16 {
    1
}

pub unsafe extern "win64" fn GetProcessGroupAffinity(
    process: usize, count: *mut u16, groups: *mut u16,
) -> i32 {
    if count.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    if super::GetProcessId(process) == 0 {
        return 0;
    }
    let capacity = unsafe { count.read_unaligned() };
    if capacity == 0 {
        unsafe { count.write_unaligned(1) };
        mead_rt::set_guest_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    if groups.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    unsafe {
        groups.write_unaligned(0);
        count.write_unaligned(1);
    }
    1
}

struct CpuTopology {
    package: i32,
    core: i32,
    die: Option<i32>,
    cluster: Option<i32>,
    caches: Vec<(String, [u8; 16])>,
}

static CPU_TOPOLOGY: LazyLock<Vec<CpuTopology>> = LazyLock::new(|| {
    HOST_CPUS.iter().map(|&cpu| {
        let root = std::path::PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}"));
        let read_number = |name| std::fs::read_to_string(root.join(name))
            .ok().and_then(|text| text.trim().parse::<i32>().ok());
        let caches = std::fs::read_dir(root.join("cache")).ok().into_iter().flatten()
            .flatten().filter_map(|entry| read_cache(&entry.path())).collect();
        CpuTopology {
            package: read_number("topology/physical_package_id").unwrap_or(0),
            core: read_number("topology/core_id").unwrap_or(cpu as i32),
            die: read_number("topology/die_id").filter(|id| *id >= 0),
            cluster: read_number("topology/cluster_id").filter(|id| *id >= 0),
            caches,
        }
    }).collect()
});

fn read_cache(path: &std::path::Path) -> Option<(String, [u8; 16])> {
    let read = |name| std::fs::read_to_string(path.join(name)).ok().map(|text| text.trim().to_owned());
    let level = read("level")?.parse::<u8>().ok()?;
    let shared = read("shared_cpu_list")?;
    let kind = match read("type")?.as_str() {
        "Unified" => 0u32,
        "Instruction" => 1,
        "Data" => 2,
        "Trace" => 3,
        _ => return None,
    };
    let size = read("size")?;
    let (quantity, multiplier) = if let Some(number) = size.strip_suffix('K') {
        (number, 1024)
    } else if let Some(number) = size.strip_suffix('M') {
        (number, 1024 * 1024)
    } else {
        (size.as_str(), 1)
    };
    let bytes = quantity.parse::<u32>().ok()?.checked_mul(multiplier)?;
    let line = read("coherency_line_size")?.parse::<u16>().ok()?;
    let ways = read("ways_of_associativity")?.parse::<u32>().ok()?;
    let mut data = [0; 16];
    data[0] = level;
    data[1] = ways.clamp(1, 255) as u8;
    data[2..4].copy_from_slice(&line.to_le_bytes());
    data[4..8].copy_from_slice(&bytes.to_le_bytes());
    data[8..12].copy_from_slice(&kind.to_le_bytes());
    Some((shared, data))
}

fn logical_processors(count: u32) -> Vec<(u32, u32, [u8; 16])> {
    let mut packages = BTreeMap::<i32, u32>::new();
    let mut cores = BTreeMap::<(i32, Option<i32>, i32), u32>::new();
    let mut caches = BTreeMap::<(&str, [u8; 16]), u32>::new();
    for (index, cpu) in CPU_TOPOLOGY.iter().take(count as usize).enumerate() {
        let mask = 1u32 << index;
        *packages.entry(cpu.package).or_default() |= mask;
        *cores.entry((cpu.package, cpu.die, cpu.core)).or_default() |= mask;
        for (shared, descriptor) in &cpu.caches {
            *caches.entry((shared.as_str(), *descriptor)).or_default() |= mask;
        }
    }
    if cores.is_empty() {
        cores.insert((0, None, 0), 1);
        packages.insert(0, 1);
    }
    let all = packages.values().fold(0, |mask, package| mask | package);
    let mut records = vec![(all, 1, [0; 16])]; // Mead exposes one NUMA node.
    records.extend(cores.into_values().map(|mask| {
        let mut data = [0; 16];
        data[0] = u8::from(mask.count_ones() > 1); // LTP_PC_SMT
        (mask, 0, data)
    }));
    records.extend(caches.into_iter().map(|((_, data), mask)| (mask, 2, data)));
    records.extend(packages.into_values().map(|mask| (mask, 3, [0; 16])));
    records
}

fn legacy_processor_records(count: u32, word: usize) -> Vec<u8> {
    let records = logical_processors(count);
    let stride = 2 * word + 16;
    let mut bytes = vec![0; records.len() * stride];
    for ((mask, relationship, data), row) in records.into_iter().zip(bytes.chunks_exact_mut(stride)) {
        row[..4].copy_from_slice(&mask.to_le_bytes());
        row[word..word + 4].copy_from_slice(&relationship.to_le_bytes());
        row[2 * word..].copy_from_slice(&data);
    }
    bytes
}

unsafe fn processor_information(output: *mut u8, length: *mut u32, count: u32, word: usize) -> i32 {
    if length.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let records = legacy_processor_records(count, word);
    let capacity = unsafe { length.read_unaligned() } as usize;
    unsafe { length.write_unaligned(records.len() as u32) };
    if output.is_null() || capacity < records.len() {
        mead_rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(records.as_ptr(), output, records.len()) };
    1
}

pub(crate) fn native_processor_records(relationship: Option<u32>, x86: bool) -> Option<Vec<u8>> {
    let (count, word) = if x86 {
        (super::power_status::x86_processor_count(), 4)
    } else {
        (win64_count(), 8)
    };
    match relationship {
        None => Some(legacy_processor_records(count, word)),
        Some(kind @ (0..=7 | RELATION_ALL)) => Some(extended_processor_records(kind, count, word)),
        _ => None,
    }
}

pub unsafe extern "win64" fn GetLogicalProcessorInformation(output: *mut u8, length: *mut u32) -> i32 {
    unsafe { processor_information(output, length, win64_count(), 8) }
}

pub unsafe extern "win64" fn GetLogicalProcessorInformation32(output: *mut u8, length: *mut u32) -> i32 {
    unsafe { processor_information(output, length, super::power_status::x86_processor_count(), 4) }
}

const RELATION_ALL: u32 = 0xffff;

fn append_extended_record(bytes: &mut Vec<u8>, relationship: u32, payload_size: usize) -> &mut [u8] {
    let size = 8 + payload_size;
    bytes.extend_from_slice(&relationship.to_le_bytes());
    bytes.extend_from_slice(&(size as u32).to_le_bytes());
    let start = bytes.len();
    bytes.resize(start + payload_size, 0);
    &mut bytes[start..]
}

fn extended_processor_records(relationship: u32, count: u32, word: usize) -> Vec<u8> {
    let includes = |kind| relationship == RELATION_ALL || relationship == kind;
    let mut bytes = Vec::new();
    let mut processors = logical_processors(count);
    if includes(5) || includes(7) {
        let mut dies = BTreeMap::new();
        let mut modules = BTreeMap::new();
        for (index, cpu) in CPU_TOPOLOGY.iter().take(count as usize).enumerate() {
            if let Some(die) = cpu.die {
                *dies.entry((cpu.package, die)).or_insert(0) |= 1u32 << index;
            }
            if let Some(cluster) = cpu.cluster {
                *modules.entry((cpu.package, cpu.die, cluster)).or_insert(0) |= 1u32 << index;
            }
        }
        processors.extend(dies.into_values().map(|mask| (mask, 5, [0; 16])));
        processors.extend(modules.into_values().map(|mask| (mask, 7, [0; 16])));
    }
    for (mask, kind, data) in processors {
        // RelationNumaNodeEx requests the full group affinity for a NUMA node.
        // Each Mead guest has one group, so both queries share the same mask.
        if !includes(kind) && !(kind == 1 && relationship == 6) {
            continue;
        }
        let affinity_offset = if kind == 2 { 32 } else { 24 };
        let payload = append_extended_record(&mut bytes, kind, affinity_offset + word + 8);
        match kind {
            0 => payload[0] = data[0],
            2 => payload[..12].copy_from_slice(&data[..12]),
            _ => {}
        }
        payload[affinity_offset - 2] = 1; // GroupCount
        payload[affinity_offset..affinity_offset + 4].copy_from_slice(&mask.to_le_bytes());
    }
    if includes(4) {
        let payload = append_extended_record(&mut bytes, 4, 24 + 40 + word);
        payload[0] = 1; // MaximumGroupCount
        payload[2] = 1; // ActiveGroupCount
        payload[24] = count as u8; // MaximumProcessorCount
        payload[25] = count as u8; // ActiveProcessorCount
        payload[64..68].copy_from_slice(&(visible_system_mask(count) as u32).to_le_bytes());
    }
    bytes
}

unsafe fn processor_information_ex(
    relationship: u32, output: *mut u8, length: *mut u32, count: u32, word: usize,
) -> i32 {
    if length.is_null() || !matches!(relationship, 0..=7 | RELATION_ALL) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let records = extended_processor_records(relationship, count, word);
    let capacity = unsafe { length.read_unaligned() } as usize;
    unsafe { length.write_unaligned(records.len() as u32) };
    if records.is_empty() {
        return 1;
    }
    if output.is_null() || capacity < records.len() {
        mead_rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(records.as_ptr(), output, records.len()) };
    1
}

pub unsafe extern "win64" fn GetLogicalProcessorInformationEx(
    relationship: u32, output: *mut u8, length: *mut u32,
) -> i32 {
    unsafe { processor_information_ex(relationship, output, length, win64_count(), 8) }
}

pub unsafe extern "win64" fn GetLogicalProcessorInformationEx32(
    relationship: u32, output: *mut u8, length: *mut u32,
) -> i32 {
    let count = super::power_status::x86_processor_count();
    unsafe { processor_information_ex(relationship, output, length, count, 4) }
}

fn is_set(mask: &[usize], cpu: usize) -> bool {
    let word = usize::BITS as usize;
    mask.get(cpu / word)
        .is_some_and(|bits| bits & (1 << (cpu % word)) != 0)
}

fn guest_mask(host: &[usize], count: u32) -> usize {
    HOST_CPUS
        .iter()
        .take(count as usize)
        .enumerate()
        .fold(0, |mask, (guest, &cpu)| {
            mask | (usize::from(is_set(host, cpu)) << guest)
        })
}

fn host_error(error: io::Error) -> u32 {
    match error.raw_os_error() {
        Some(1 | 13) => 5,
        Some(3) => 6,
        Some(22) => 87,
        _ => 1,
    }
}

fn process_masks(handle: usize, count: u32) -> Result<(usize, usize), u32> {
    const CURRENT_PROCESS_PSEUDO: usize = usize::MAX;
    let handle = if handle == CURRENT_PROCESS_PSEUDO {
        super::GetCurrentProcess()
    } else {
        handle
    };
    let pid = super::GetProcessId(handle);
    if pid == 0 {
        return Err(mead_rt::guest_last_error());
    }
    if pid == super::GetCurrentProcessId() {
        if let Some(mask) = *PROCESS_AFFINITY.lock().unwrap() {
            let system = visible_system_mask(count);
            return Ok((mask & system, system));
        }
    }
    let host = host_mask(pid).map_err(host_error)?;
    Ok((guest_mask(&host, count), visible_system_mask(count)))
}

fn visible_system_mask(count: u32) -> usize {
    (1usize << count.min(HOST_CPUS.len() as u32)) - 1
}

// Serialize changes to the process ceiling with changes to individual threads.
static PROCESS_AFFINITY: LazyLock<Mutex<Option<usize>>> = LazyLock::new(|| {
    let inherited = host_mask(super::GetCurrentProcessId()).ok().and_then(|host| {
        inherited_cpu_map(&host).map(|_| guest_mask(&host, HOST_CPUS.len() as u32))
    });
    Mutex::new(inherited)
});

pub(crate) fn inherit_process_affinity(command: &mut std::process::Command, isolated: bool) {
    use std::os::unix::process::CommandExt;

    if HOST_CPUS.is_empty() {
        return;
    }
    let map = HOST_CPUS.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
    if isolated {
        command.args(["--setenv", GUEST_CPU_MAP_ENV, &map]);
    } else {
        command.env(GUEST_CPU_MAP_ENV, map);
    }
    let ceiling = PROCESS_AFFINITY.lock().unwrap();
    let Ok(mut host) = host_mask(super::GetCurrentProcessId()) else { return };
    if let Some(mask) = *ceiling {
        host = requested_host_mask(mask, HOST_CPUS.len() as u32, host.len());
    }
    unsafe {
        command.pre_exec(move || {
            if sched_setaffinity(0, std::mem::size_of_val(host.as_slice()), host.as_ptr()) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
}

fn set_process_affinity(handle: usize, mask: usize, count: u32) -> Result<(), u32> {
    if handle != super::GetCurrentProcess() {
        return Err(if super::GetProcessId(handle) == 0 { 6 } else { 5 });
    }
    if mask == 0 || mask & !visible_system_mask(count) != 0 {
        return Err(87);
    }
    let mut ceiling = PROCESS_AFFINITY.lock().unwrap();
    let mut changed = Vec::new();
    let result = (|| {
        for entry in std::fs::read_dir("/proc/self/task").map_err(host_error)? {
            let entry = entry.map_err(host_error)?;
            let Some(tid) = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else {
                continue;
            };
            let previous = match host_mask(tid).map_err(host_error) {
                Ok(previous) => previous,
                Err(6) => continue, // The thread exited since enumeration.
                Err(error) => return Err(error),
            };
            match set_host_affinity(tid, &requested_host_mask(mask, count, previous.len())) {
                Ok(()) => changed.push((tid, previous)),
                Err(6) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    })();
    if result.is_ok() {
        *ceiling = Some(mask);
    } else {
        for (tid, previous) in changed.into_iter().rev() {
            let _ = set_host_affinity(tid, &previous);
        }
    }
    result
}

fn set_process(handle: usize, mask: usize, count: u32) -> i32 {
    match set_process_affinity(handle, mask, count) {
        Ok(()) => 1,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}

pub extern "win64" fn SetProcessAffinityMask(handle: usize, mask: usize) -> i32 {
    set_process(handle, mask, win64_count())
}

pub extern "win64" fn SetProcessAffinityMask32(handle: usize, mask: u32) -> i32 {
    set_process(handle, mask as usize, super::power_status::x86_processor_count())
}

macro_rules! process_affinity_export {
    ($name:ident, $mask:ty, $count:expr) => {
        pub unsafe extern "win64" fn $name(
            handle: usize,
            process: *mut $mask,
            system: *mut $mask,
        ) -> i32 {
            if process.is_null() || system.is_null() {
                mead_rt::set_guest_last_error(87);
                return 0;
            }
            match process_masks(handle, $count) {
                Ok((process_mask, system_mask)) => {
                    unsafe {
                        process.write_unaligned(process_mask as $mask);
                        system.write_unaligned(system_mask as $mask);
                    }
                    1
                }
                Err(error) => {
                    mead_rt::set_guest_last_error(error);
                    0
                }
            }
        }
    };
}

process_affinity_export!(GetProcessAffinityMask, usize, win64_count());
process_affinity_export!(
    GetProcessAffinityMask32,
    u32,
    super::power_status::x86_processor_count()
);

fn numa_node(group: u16, processor: u8, count: u32) -> Option<u16> {
    (group == 0 && u32::from(processor) < count).then_some(0)
}

fn numa_result(valid: bool) -> i32 {
    if !valid {
        mead_rt::set_guest_last_error(87);
    }
    i32::from(valid)
}

macro_rules! numa_exports {
    ($node:ident, $node_ex:ident, $mask:ident, $mask_ex:ident, $word:ty, $count:expr) => {
        pub unsafe extern "win64" fn $node(processor: u8, out: *mut u8) -> i32 {
            if out.is_null() {
                return numa_result(false);
            }
            let node = numa_node(0, processor, $count);
            unsafe { out.write_unaligned(node.map_or(u8::MAX, |value| value as u8)) };
            numa_result(node.is_some())
        }

        pub unsafe extern "win64" fn $node_ex(processor: *const u8, out: *mut u16) -> i32 {
            if processor.is_null() || out.is_null() {
                return numa_result(false);
            }
            let [g0, g1, number, _] = unsafe { processor.cast::<[u8; 4]>().read_unaligned() };
            let node = numa_node(u16::from_le_bytes([g0, g1]), number, $count);
            unsafe { out.write_unaligned(node.unwrap_or(u16::MAX)) };
            numa_result(node.is_some())
        }

        pub unsafe extern "win64" fn $mask(node: u8, out: *mut u64) -> i32 {
            if out.is_null() {
                return numa_result(false);
            }
            let mask = if node == 0 {
                visible_system_mask($count) as u64
            } else {
                0
            };
            unsafe { out.write_unaligned(mask) };
            numa_result(node == 0)
        }

        pub unsafe extern "win64" fn $mask_ex(node: u16, out: *mut u8) -> i32 {
            if node != 0 || out.is_null() {
                return numa_result(false);
            }
            let mask = visible_system_mask($count) as $word;
            unsafe {
                out.cast::<GroupAffinity<$word>>()
                    .write_unaligned(GroupAffinity::new(mask));
            }
            1
        }
    };
}

numa_exports!(
    GetNumaProcessorNode,
    GetNumaProcessorNodeEx,
    GetNumaNodeProcessorMask,
    GetNumaNodeProcessorMaskEx,
    usize,
    win64_count()
);
numa_exports!(
    GetNumaProcessorNode32,
    GetNumaProcessorNodeEx32,
    GetNumaNodeProcessorMask32,
    GetNumaNodeProcessorMaskEx32,
    u32,
    super::power_status::x86_processor_count()
);

fn change_affinity(tid: u32, mask: usize, count: u32) -> Result<usize, u32> {
    let ceiling = PROCESS_AFFINITY.lock().unwrap();
    if mask == 0 || mask & !visible_system_mask(count) != 0
        || ceiling.is_some_and(|allowed| mask & !allowed != 0)
    {
        return Err(87);
    }
    let previous = host_mask(tid).map_err(host_error)?;
    let visible = guest_mask(&previous, count);
    if visible == 0 {
        return Err(87);
    }
    set_host_affinity(tid, &requested_host_mask(mask, count, previous.len()))?;
    Ok(visible)
}

fn requested_host_mask(mask: usize, count: u32, words: usize) -> Vec<usize> {
    let mut requested = vec![0usize; words];
    for (guest, &cpu) in HOST_CPUS.iter().take(count as usize).enumerate() {
        if mask & (1 << guest) != 0 {
            let word = usize::BITS as usize;
            requested[cpu / word] |= 1 << (cpu % word);
        }
    }
    requested
}

fn set_host_affinity(tid: u32, requested: &[usize]) -> Result<(), u32> {
    if unsafe {
        sched_setaffinity(
            tid as i32,
            std::mem::size_of_val(requested),
            requested.as_ptr(),
        )
    } != 0
    {
        return Err(host_error(io::Error::last_os_error()));
    }
    Ok(())
}

fn set(handle: usize, mask: usize, count: u32) -> usize {
    let result = super::thread_priority::thread_id(handle, super::THREAD_QUERY_ACCESS)
        .and_then(|_| super::thread_priority::thread_id(handle, 0x20 | 0x400))
        .and_then(|tid| change_affinity(tid, mask, count));
    match result {
        Ok(previous) => previous,
        Err(err) => {
            mead_rt::set_guest_last_error(err);
            0
        }
    }
}

pub extern "win64" fn SetThreadAffinityMask(handle: usize, mask: usize) -> usize {
    set(
        handle,
        mask,
        processor_count(super::power_status::WIN64_PROCESSOR_COUNT),
    )
}

pub extern "win64" fn SetThreadAffinityMask32(handle: usize, mask: u32) -> u32 {
    set(
        handle,
        mask as usize,
        super::power_status::x86_processor_count(),
    ) as u32
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GroupAffinity<Mask> {
    mask: Mask,
    group: u16,
    reserved: [u16; 3],
}

impl<Mask> GroupAffinity<Mask> {
    fn new(mask: Mask) -> Self {
        Self {
            mask,
            group: 0,
            reserved: [0; 3],
        }
    }
}

fn get_mask(handle: usize, count: u32) -> Result<usize, u32> {
    let tid = super::thread_priority::thread_id(handle, super::THREAD_QUERY_ACCESS)?;
    let host = host_mask(tid).map_err(host_error)?;
    let mask = guest_mask(&host, count);
    if mask == 0 { Err(87) } else { Ok(mask) }
}

fn set_group_mask(
    handle: usize,
    mask: usize,
    group: u16,
    reserved: [u16; 3],
    count: u32,
) -> Result<usize, u32> {
    if group != 0 || reserved != [0; 3] {
        return Err(87);
    }
    let tid = super::thread_priority::thread_id(handle, 0x20)?;
    change_affinity(tid, mask, count)
}

macro_rules! group_exports {
    ($get:ident, $set:ident, $mask:ty, $count:expr) => {
        pub unsafe extern "win64" fn $get(handle: usize, out: *mut u8) -> i32 {
            let result = if out.is_null() {
                Err(87)
            } else {
                get_mask(handle, $count)
            };
            match result {
                Ok(mask) => {
                    unsafe {
                        out.cast::<GroupAffinity<$mask>>()
                            .write_unaligned(GroupAffinity::new(mask as $mask))
                    };
                    1
                }
                Err(error) => {
                    mead_rt::set_guest_last_error(error);
                    0
                }
            }
        }

        pub unsafe extern "win64" fn $set(
            handle: usize,
            input: *const u8,
            previous: *mut u8,
        ) -> i32 {
            if input.is_null() {
                mead_rt::set_guest_last_error(87);
                return 0;
            }
            let affinity = unsafe { input.cast::<GroupAffinity<$mask>>().read_unaligned() };
            match set_group_mask(
                handle,
                affinity.mask as usize,
                affinity.group,
                affinity.reserved,
                $count,
            ) {
                Ok(mask) => {
                    if !previous.is_null() {
                        unsafe {
                            previous
                                .cast::<GroupAffinity<$mask>>()
                                .write_unaligned(GroupAffinity::new(mask as $mask))
                        };
                    }
                    1
                }
                Err(error) => {
                    mead_rt::set_guest_last_error(error);
                    0
                }
            }
        }
    };
}

group_exports!(
    GetThreadGroupAffinity,
    SetThreadGroupAffinity,
    usize,
    processor_count(super::power_status::WIN64_PROCESSOR_COUNT)
);
group_exports!(
    GetThreadGroupAffinity32,
    SetThreadGroupAffinity32,
    u32,
    super::power_status::x86_processor_count()
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_affinity_updates_existing_threads() {
        const CHILD: &str = "MEAD_TEST_AFFINITY_CHILD";
        const TEST: &str = "kernel32::affinity::tests::process_affinity_updates_existing_threads";
        if let Ok(expectation) = std::env::var(CHILD) {
            if let Some((mask, system)) = expectation.split_once(':') {
                let expected = (mask.parse::<usize>().unwrap(), system.parse::<usize>().unwrap());
                let process = super::super::GetCurrentProcess();
                assert_eq!(process_masks(process, win64_count()), Ok(expected));
                return;
            }
        }
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env(CHILD, "1").output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
            return;
        }
        let (ready, tid) = std::sync::mpsc::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            ready.send(super::super::GetCurrentThreadId()).unwrap();
            let _ = wait.recv();
        });
        let tid = tid.recv().unwrap();
        let process = super::super::GetCurrentProcess();
        assert_eq!(SetProcessAffinityMask(process, 0), 0);
        let system = visible_system_mask(win64_count());
        let mask = if system & 2 != 0 { 2u32 } else { 1 };
        assert_eq!(unsafe {
            crate::ntdll::set_process_affinity_information(process, std::ptr::from_ref(&mask).cast(), 4, true)
        }, 0);
        assert_eq!(guest_mask(&host_mask(tid).unwrap(), win64_count()), mask as usize);
        assert_eq!(process_masks(process, win64_count()), Ok((mask as usize, system)));
        if system & 2 != 0 {
            assert_eq!(change_affinity(tid, 1, win64_count()), Err(87));
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", TEST]).env(CHILD, format!("{mask}:{system}"));
        inherit_process_affinity(&mut command, false);
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
        finish.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn native_topology_queries_match_win32_records() {
        use crate::ntdll::{query_system_information, query_system_information_ex};
        let relation = RELATION_ALL.to_le_bytes();
        for x86 in [false, true] {
            for kind in [None, Some(RELATION_ALL)] {
                let run = |buffer: *mut u8, size: u32, returned: *mut u32| unsafe {
                    if kind.is_some() {
                        query_system_information_ex(107, relation.as_ptr(), 4, buffer, size, returned, x86)
                    } else {
                        query_system_information(73, buffer, size, returned, x86)
                    }
                };
                let mut returned = 0;
                assert_eq!(run(std::ptr::null_mut(), 0, &mut returned), 0xc000_0004u32 as i32);
                let mut expected = vec![0; returned as usize];
                let mut win32_length = returned;
                let win32_result = unsafe {
                    match (kind, x86) {
                        (None, false) => GetLogicalProcessorInformation(expected.as_mut_ptr(), &mut win32_length),
                        (None, true) => GetLogicalProcessorInformation32(expected.as_mut_ptr(), &mut win32_length),
                        (Some(kind), false) => GetLogicalProcessorInformationEx(kind, expected.as_mut_ptr(), &mut win32_length),
                        (Some(kind), true) => GetLogicalProcessorInformationEx32(kind, expected.as_mut_ptr(), &mut win32_length),
                    }
                };
                assert_eq!((win32_result, win32_length), (1, returned));
                assert_eq!(run(std::ptr::null_mut(), returned, &mut returned), 0xc000_0005u32 as i32);
                let mut bytes = vec![0xa5; returned as usize + 1];
                assert_eq!(run(bytes.as_mut_ptr(), returned, std::ptr::null_mut()), 0);
                assert_eq!(bytes.pop(), Some(0xa5));
                assert_eq!(bytes, expected);
            }
        }
    }

    #[test]
    fn extended_processor_information_filters_and_sizes_guest_records() {
        type Query = unsafe extern "win64" fn(u32, *mut u8, *mut u32) -> i32;
        let queries: [(Query, usize, u32); 2] = [
            (GetLogicalProcessorInformationEx, 8, win64_count()),
            (GetLogicalProcessorInformationEx32, 4, super::super::power_status::x86_processor_count()),
        ];
        for (query, word, processors) in queries {
            let read_u32 = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let mut masks = [0; 8];
            let mut length = 0;
            assert_eq!(unsafe { query(8, std::ptr::null_mut(), &mut length) }, 0);
            assert_eq!(mead_rt::guest_last_error(), 87);
            assert_eq!(unsafe { query(RELATION_ALL, std::ptr::null_mut(), &mut length) }, 0);
            assert_eq!(mead_rt::guest_last_error(), 122);
            let required = length as usize;
            let mut bytes = vec![0xa5; required + 1];
            length -= 1;
            assert_eq!(unsafe { query(RELATION_ALL, bytes.as_mut_ptr(), &mut length) }, 0);
            assert_eq!(length as usize, required);
            assert!(bytes.iter().all(|byte| *byte == 0xa5));
            assert_eq!(unsafe { query(RELATION_ALL, bytes.as_mut_ptr(), &mut length) }, 1);
            assert_eq!(bytes[required], 0xa5);

            let mut remaining = &bytes[..required];
            while !remaining.is_empty() {
                let kind = read_u32(remaining) as usize;
                let size = read_u32(&remaining[4..]) as usize;
                let mask_offset = match kind {
                    2 => 40,
                    4 => 72,
                    _ => 32,
                };
                assert_eq!(size, mask_offset + word + if kind == 4 { 0 } else { 8 });
                masks[kind] |= read_u32(&remaining[mask_offset..]);
                remaining = &remaining[size..];
            }
            let expected = visible_system_mask(processors) as u32;
            assert_eq!([masks[0], masks[1], masks[3], masks[4]], [expected; 4]);
            assert!(masks.iter().all(|mask| mask & !expected == 0));

            assert_eq!(unsafe { query(4, bytes.as_mut_ptr(), &mut length) }, 1);
            assert_eq!(length as usize, 72 + word);
            assert_eq!(read_u32(&bytes), 4);
            assert_eq!(bytes[8..12], [1, 0, 1, 0]);
            assert_eq!(bytes[32..34], [processors as u8; 2]);
            assert_eq!(unsafe { query(6, bytes.as_mut_ptr(), &mut length) }, 1);
            assert_eq!(length as usize, 40 + word);
            assert_eq!(read_u32(&bytes), 1);
            assert_eq!(bytes[30..32], [1, 0]);
            assert_eq!(read_u32(&bytes[32..]), expected);
        }
    }

    #[test]
    fn logical_processor_information_uses_guest_record_layouts() {
        type Query = unsafe extern "win64" fn(*mut u8, *mut u32) -> i32;
        let queries: [(Query, usize, u32); 2] = [
            (GetLogicalProcessorInformation, 8, win64_count()),
            (GetLogicalProcessorInformation32, 4, super::super::power_status::x86_processor_count()),
        ];
        for (query, word, processors) in queries {
            let mut length = 0;
            assert_eq!(unsafe { query(std::ptr::null_mut(), &mut length) }, 0);
            assert_eq!(mead_rt::guest_last_error(), 122);
            let required = length as usize;
            let stride = 2 * word + 16;
            assert!(required >= 3 * stride && required % stride == 0);
            let mut bytes = vec![0xa5; required + 1];
            length -= 1;
            assert_eq!(unsafe { query(bytes.as_mut_ptr(), &mut length) }, 0);
            assert_eq!(length as usize, required);
            assert!(bytes.iter().all(|byte| *byte == 0xa5));
            assert_eq!(unsafe { query(bytes.as_mut_ptr(), &mut length) }, 1);
            assert_eq!(bytes[required], 0xa5);

            let mut masks = [0u32; 4];
            for record in bytes[..required].chunks_exact(stride) {
                let mask = u32::from_le_bytes(record[..4].try_into().unwrap());
                let relationship = u32::from_le_bytes(record[word..word + 4].try_into().unwrap());
                masks[relationship as usize] |= mask;
                if word == 8 {
                    assert_eq!(record[4..8], [0; 4]);
                    assert_eq!(record[12..16], [0; 4]);
                }
            }
            let expected = visible_system_mask(processors) as u32;
            assert_eq!([masks[0], masks[1], masks[3]], [expected; 3]);
            assert_eq!(masks[2] & !expected, 0);
        }
    }

    #[test]
    fn process_and_numa_masks_use_the_exposed_cpu_numbering() {
        let process = super::super::GetCurrentProcess();
        let mut count = 0;
        let mut groups = [u16::MAX; 2];
        assert_eq!(unsafe { GetProcessGroupAffinity(process, &mut count, groups.as_mut_ptr()) }, 0);
        assert_eq!(mead_rt::guest_last_error(), 122);
        assert_eq!(count, 1);
        assert_eq!(groups, [u16::MAX; 2]);
        assert_eq!(unsafe { GetProcessGroupAffinity(process, &mut count, groups.as_mut_ptr()) }, 1);
        assert_eq!(count, GetActiveProcessorGroupCount());
        assert_eq!(groups, [0, u16::MAX]);
        assert_eq!(unsafe { GetProcessGroupAffinity(0, &mut count, groups.as_mut_ptr()) }, 0);
        assert_eq!(mead_rt::guest_last_error(), 6);
        let mut available = usize::MAX;
        let mut system = usize::MAX;
        assert_eq!(
            unsafe { GetProcessAffinityMask(process, &mut available, &mut system) },
            1
        );
        assert_ne!(available, 0);
        assert_eq!(available & !system, 0);
        assert_eq!(system.count_ones(), win64_count());
        let mut node = [usize::MAX; 2];
        assert_eq!(
            unsafe { GetNumaNodeProcessorMaskEx(0, node.as_mut_ptr().cast()) },
            1
        );
        assert_eq!(node, [system, 0]);
        assert_eq!(
            unsafe { GetNumaNodeProcessorMaskEx(1, node.as_mut_ptr().cast()) },
            0
        );
        assert_eq!(
            unsafe { GetProcessAffinityMask(0, &mut available, &mut system) },
            0
        );
        assert_eq!(mead_rt::guest_last_error(), 6);
        let mut output = [u32::MAX; 3];
        let system = unsafe { output.as_mut_ptr().add(1) };
        assert_eq!(
            unsafe { GetProcessAffinityMask32(process, output.as_mut_ptr(), system) },
            1
        );
        assert_eq!(output[0] & !output[1], 0);
        assert_eq!(output[2], u32::MAX);
        let mut node = u16::MAX;
        assert_eq!(
            unsafe { GetNumaProcessorNodeEx([0, 0, 0, 0].as_ptr(), &mut node) },
            1
        );
        assert_eq!(node, 0);
        assert_eq!(
            unsafe { GetNumaProcessorNodeEx([1, 0, 0, 0].as_ptr(), &mut node) },
            0
        );
        assert_eq!(node, u16::MAX);
        let mut group = [u32::MAX; 4];
        assert_eq!(
            unsafe { GetNumaNodeProcessorMaskEx32(0, group.as_mut_ptr().cast()) },
            1
        );
        assert_eq!(group, [output[1], 0, 0, u32::MAX]);
    }

    #[test]
    fn thread_affinity_pins_worker_to_guest_processor_zero() {
        std::thread::spawn(|| {
            let thread = super::super::GetCurrentThread();
            let mut affinity = [usize::MAX; 2];
            assert_eq!(
                unsafe { GetThreadGroupAffinity(thread, affinity.as_mut_ptr().cast()) },
                1
            );
            assert_eq!(SetThreadAffinityMask(thread, 0), 0);
            assert_eq!(mead_rt::guest_last_error(), 87);
            assert_eq!(SetThreadAffinityMask(thread, 1), affinity[0]);
            let host = host_mask(super::super::GetCurrentThreadId()).unwrap();
            assert!(is_set(&host, HOST_CPUS[0]));
            assert_eq!(GetCurrentProcessorNumber(), 0);
            assert_eq!(GetCurrentProcessorNumber32(), 0);
            let mut number = [u8::MAX; 5];
            unsafe { GetCurrentProcessorNumberEx(number.as_mut_ptr()) };
            assert_eq!(number, [0, 0, 0, 0, u8::MAX]);
            assert_eq!(GetActiveProcessorCount(0), win64_count());
            assert_eq!(GetActiveProcessorCount(u16::MAX), win64_count());
            assert_eq!(GetActiveProcessorCount(1), 0);
            assert_eq!(mead_rt::guest_last_error(), 87);
            assert_eq!(host.iter().map(|word| word.count_ones()).sum::<u32>(), 1);
            assert_eq!(
                unsafe { GetThreadGroupAffinity(thread, affinity.as_mut_ptr().cast()) },
                1
            );
            assert_eq!(affinity, [1, 0]);
            let handle = super::super::OpenThread(0x20, 0, super::super::GetCurrentThreadId());
            assert_ne!(handle, 0);
            let invalid = GroupAffinity {
                mask: 1u32,
                group: 1,
                reserved: [0; 3],
            };
            let mut previous = [u32::MAX; 4];
            assert_eq!(
                unsafe {
                    SetThreadGroupAffinity32(
                        handle,
                        std::ptr::from_ref(&invalid).cast(),
                        previous.as_mut_ptr().cast(),
                    )
                },
                0
            );
            assert_eq!(previous, [u32::MAX; 4]);
            let single = GroupAffinity::new(1u32);
            assert_eq!(
                unsafe {
                    SetThreadGroupAffinity32(
                        handle,
                        std::ptr::from_ref(&single).cast(),
                        previous.as_mut_ptr().cast(),
                    )
                },
                1
            );
            assert_eq!(previous, [1, 0, 0, u32::MAX]);
            assert_eq!(
                unsafe { GetThreadGroupAffinity32(thread, previous.as_mut_ptr().cast()) },
                1
            );
            assert_eq!(previous, [1, 0, 0, u32::MAX]);
            assert_eq!(crate::storage::CloseHandle(handle), 1);
        })
        .join()
        .unwrap();
    }
}
