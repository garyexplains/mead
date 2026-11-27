use super::{ExecutableMapping, Runtime, low_allocate, low_reallocate};

pub(super) const ARGS: [u32; 9] = [3, 1, 1, 2, 3, 2, 2, 2, 1];
const INVALID: u32 = 0x8007_0057;

pub(super) fn offset(runtime: &Runtime) -> usize {
    super::site::thread_ref_offset(runtime) + super::site::THREAD_REF_ARGS.len()
}

pub(super) unsafe fn get(runtime: &Runtime, context: u32, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    if context != 1 {
        return INVALID;
    }
    let mut allocations = runtime.allocations.lock().unwrap();
    if allocations.task_allocator.is_none() {
        let Ok(mut mapping) = ExecutableMapping::allocate_x86((1 + ARGS.len()) * 4, 0) else {
            return 0x8007_000e;
        };
        let base = mapping.base() as u32;
        let object = mapping.as_mut_ptr().cast::<u32>();
        unsafe { object.write(base + 4) };
        for slot in 0..ARGS.len() {
            unsafe {
                object
                    .add(slot + 1)
                    .write(runtime.gates.import(offset(runtime) + slot))
            };
        }
        allocations.task_allocator = Some(mapping);
    }
    unsafe { output.write_unaligned(allocations.task_allocator.as_ref().unwrap().base() as u32) };
    0
}

pub(super) fn realloc(
    allocations: &std::sync::Mutex<super::Allocations>,
    address: u32,
    size: u32,
) -> u32 {
    match (address, size) {
        (0, size) => low_allocate(allocations, (size as usize).max(1)),
        (address, 0) => {
            allocations.lock().unwrap().remove(&address);
            0
        }
        (address, size) => low_reallocate(allocations, address, size as usize, 0),
    }
}

pub(super) unsafe fn call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let allocations = &runtime.allocations;
    match slot {
        0 => {
            let [object, iid, output] = args[..3].try_into().unwrap();
            if output == 0 {
                return INVALID;
            }
            let output = output as *mut u32;
            unsafe { output.write_unaligned(0) };
            if iid == 0 {
                return INVALID;
            }
            let iid = unsafe { (iid as *const u128).read_unaligned() };
            const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
            const IMALLOC: u128 = IUNKNOWN | 2;
            if !matches!(iid, IUNKNOWN | IMALLOC) {
                return 0x8000_4002;
            }
            unsafe { output.write_unaligned(object) };
            0
        }
        1 | 2 => 1,
        3 => low_allocate(allocations, (args[1] as usize).max(1)),
        4 => realloc(allocations, args[1], args[2]),
        5 => {
            allocations.lock().unwrap().remove(&args[1]);
            0
        }
        6 => allocations
            .lock()
            .unwrap()
            .blocks
            .get(&args[1])
            .map_or(u32::MAX, |block| block.requested as u32),
        7 if args[1] == 0 => 0,
        7 if allocations.lock().unwrap().contains_key(&args[1]) => 1,
        7 => u32::MAX,
        8 => 0, // Free already returns unused mappings to the host.
        _ => unreachable!(),
    }
}
