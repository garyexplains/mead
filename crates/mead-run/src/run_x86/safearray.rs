//! Owned SAFEARRAYs in the PE32 layout.
use super::{Allocations, ExecutableMapping};
use std::{ptr, sync::Mutex};

const INVALID: u32 = 0x8007_0057;
const OOM: u32 = 0x8007_000e;
const LOCKED: u32 = 0x8002_000d;
const FEATURES: u16 = 0x2080;

#[repr(C)]
#[derive(Clone, Copy)]
struct Array {
    dimensions: u16,
    features: u16,
    element_size: u32,
    locks: u32,
    data: u32,
    count: u32,
    lower: i32,
}

fn element_size(kind: u32) -> Option<u32> {
    Some(match kind {
        16 | 17 => 1,
        2 | 11 | 18 => 2,
        3 | 4 | 8 | 10 | 19 | 22 | 23 => 4,
        5..=7 | 20 | 21 => 8,
        14 => 16,
        _ => return None,
    })
}

fn features(kind: u32) -> u16 {
    if kind == 0 { 0x2000 } else { FEATURES | if kind == 8 { 0x100 } else { 0 } }
}

unsafe fn clone_bstr(allocations: &mut Allocations, source: u32) -> Result<u32, u32> {
    if source == 0 {
        return Ok(0);
    }
    let prefix = source.checked_sub(4).ok_or(INVALID)?;
    let bytes = unsafe { (prefix as *const u32).read_unaligned() };
    let total = bytes.checked_add(6).ok_or(OOM)? as usize;
    let mapping = ExecutableMapping::allocate_x86(total, 0).map_err(|_| OOM)?;
    let base = mapping.base() as u32;
    unsafe { ptr::copy_nonoverlapping(prefix as *const u8, base as *mut u8, total - 2) };
    allocations.insert(base, mapping, total);
    Ok(base + 4)
}

fn free_bstr(allocations: &mut Allocations, value: u32) {
    if let Some(base) = value.checked_sub(4) {
        allocations.remove(&base);
    }
}

unsafe fn free_elements(allocations: &mut Allocations, data: u32, count: u32) {
    for index in 0..count as usize {
        let value = unsafe { (data as *const u32).add(index).read_unaligned() };
        free_bstr(allocations, value);
    }
}

const HEADER: u32 = 4 + size_of::<Array>() as u32;

#[repr(C)]
#[derive(Clone, Copy)]
struct Bound {
    count: u32,
    lower: i32,
}

fn header_size(dimensions: u16) -> Option<u32> {
    Some(HEADER + u32::from(dimensions.checked_sub(1)?) * 8)
}

unsafe fn bounds_at<'a>(address: u32, dimensions: u16) -> &'a [Bound] {
    let bounds = (address + 16) as *const Bound;
    unsafe { std::slice::from_raw_parts(bounds, usize::from(dimensions)) }
}

fn total_elements(bounds: &[Bound]) -> Option<u32> {
    bounds
        .iter()
        .try_fold(1u32, |total, bound| total.checked_mul(bound.count))
}

pub(super) fn create(allocations: &Mutex<Allocations>, kind: u32, lower: i32, count: u32) -> u32 {
    create_owned(
        &mut allocations.lock().unwrap(),
        kind,
        &[Bound { count, lower }],
        true,
    )
}

pub(super) unsafe fn vector_from_bstr(allocations: &Mutex<Allocations>, source: u32, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    let count = if source == 0 { 0 } else { unsafe { ((source - 4) as *const u32).read_unaligned() } };
    let array = create_owned(
        &mut allocations.lock().unwrap(), 17, &[Bound { count, lower: 0 }], false,
    );
    if array == 0 {
        return OOM;
    }
    unsafe {
        if count != 0 {
            let data = (array as *const Array).read_unaligned().data;
            ptr::copy_nonoverlapping(source as *const u8, data as *mut u8, count as usize);
        }
        output.write_unaligned(array);
    }
    0
}

pub(super) unsafe fn bstr_from_vector(allocations: &Mutex<Allocations>, array: u32, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    if array == 0 {
        return INVALID;
    }
    let array = unsafe { (array as *const Array).read_unaligned() };
    if array.dimensions != 1 || array.element_size != 1 || (array.count != 0 && array.data == 0) {
        return INVALID;
    }
    let result = unsafe { super::allocate_bstr_bytes(allocations, array.data, array.count) };
    if result == 0 {
        return OOM;
    }
    unsafe { output.write_unaligned(result) };
    0
}

pub(super) unsafe fn init_variant_from_buffer(
    allocations: &Mutex<Allocations>,
    source: u32,
    bytes: u32,
    out: u32,
) -> u32 {
    if out == 0 {
        return INVALID;
    }
    unsafe { (out as *mut u8).write_bytes(0, 16) };
    if bytes != 0 && source == 0 {
        return INVALID;
    }
    let data = if bytes == 0 { &[][..] } else {
        unsafe { std::slice::from_raw_parts(source as *const u8, bytes as usize) }
    };
    unsafe { init_byte_variant(allocations, data, out) }
}

pub(super) unsafe fn init_byte_variant(
    allocations: &Mutex<Allocations>, bytes: &[u8], out: u32,
) -> u32 {
    if out == 0 {
        return INVALID;
    }
    let out = out as *mut u8;
    unsafe { out.write_bytes(0, 16) };
    let Ok(count) = u32::try_from(bytes.len()) else { return OOM };
    let array = create(allocations, 17, 0, count);
    if array == 0 {
        return OOM;
    }
    unsafe {
        if !bytes.is_empty() {
            ptr::copy_nonoverlapping(bytes.as_ptr(), (*(array as *const Array)).data as *mut u8, bytes.len());
        }
        out.add(8).cast::<u32>().write_unaligned(array);
        out.cast::<u16>().write_unaligned(0x2011);
    }
    0
}

fn create_owned(allocations: &mut Allocations, kind: u32, bounds: &[Bound], fixed: bool) -> u32 {
    let Some(size) = element_size(kind) else {
        return 0;
    };
    create_owned_with_size(allocations, kind, size, bounds, fixed)
}

fn create_owned_with_size(allocations: &mut Allocations, kind: u32, size: u32, bounds: &[Bound], fixed: bool) -> u32 {
    let Ok(dimensions) = u16::try_from(bounds.len()) else {
        return 0;
    };
    let Some(header) = header_size(dimensions) else {
        return 0;
    };
    if bounds.iter().any(|bound| {
        bound.count != 0
            && i32::try_from(i64::from(bound.lower) + i64::from(bound.count) - 1).is_err()
    }) {
        return 0;
    }
    let Some(bytes) = total_elements(bounds)
        .and_then(|count| count.checked_mul(size))
        .and_then(|bytes| bytes.checked_add(header))
    else {
        return 0;
    };
    let Ok(mapping) = ExecutableMapping::allocate_x86(bytes as usize, 0) else {
        return 0;
    };
    let base = mapping.base() as u32;
    allocations.insert(base, mapping, bytes as usize);
    unsafe {
        (base as *mut u32).write(kind);
        ((base + 4) as *mut Array).write(Array {
            dimensions,
            features: features(kind) | if fixed { 0x10 } else { 0 },
            element_size: size,
            locks: 0,
            data: base + header,
            count: bounds[0].count,
            lower: bounds[0].lower,
        });
        ptr::copy_nonoverlapping(
            bounds.as_ptr(),
            (base as usize + 20) as *mut Bound,
            bounds.len(),
        );
    }
    base + 4
}

unsafe fn owned(allocations: &Allocations, address: u32) -> Option<(u32, Array, u32, u32)> {
    let base = address.checked_sub(4)?;
    let owner = allocations.get(&base)?;
    if owner.requested < HEADER as usize {
        return None;
    }
    let kind = unsafe { (base as *const u32).read() };
    let array = unsafe { (address as *const Array).read() };
    let size = if kind == 0 { array.element_size } else { element_size(kind)? };
    let header = header_size(array.dimensions)?;
    if header as usize > owner.requested {
        return None;
    }
    let count = total_elements(unsafe { bounds_at(address, array.dimensions) })?;
    let bytes = count.checked_mul(size)?;
    let data_valid = match owner.safearray_data {
        Some(data) => array.data == data
            && allocations.get(&data).is_some_and(|storage| storage.requested == bytes.max(1) as usize),
        None => array.data == 0 || (array.data == base.checked_add(header)?
            && bytes.checked_add(header)? as usize == owner.requested),
    };
    (array.features & !0x10 == features(kind) && array.element_size == size && data_valid)
        .then_some((base, array, kind, count))
}

pub(super) unsafe fn destroy(allocations: &Mutex<Allocations>, address: u32) -> u32 {
    if address == 0 {
        return 0;
    }
    let mut allocations = allocations.lock().unwrap();
    let Some((base, array, kind, count)) = (unsafe { owned(&allocations, address) }) else {
        return INVALID;
    };
    if array.locks != 0 {
        return LOCKED;
    }
    unsafe { release_data(&mut allocations, base, address, array, kind, count) };
    allocations.remove(&base);
    0
}

unsafe fn release_data(allocations: &mut Allocations, base: u32, address: u32, array: Array, kind: u32, count: u32) {
    if array.data != 0 && kind == 8 {
        unsafe { free_elements(allocations, array.data, count) };
    }
    if let Some(data) = allocations.blocks.get_mut(&base).unwrap().safearray_data.take() {
        allocations.remove(&data);
    }
    unsafe { (*(address as *mut Array)).data = 0 };
}

unsafe fn destroy_data(allocations: &Mutex<Allocations>, address: u32) -> u32 {
    let mut allocations = allocations.lock().unwrap();
    let Some((base, array, kind, count)) = (unsafe { owned(&allocations, address) }) else {
        return INVALID;
    };
    if array.locks != 0 {
        return LOCKED;
    }
    unsafe { release_data(&mut allocations, base, address, array, kind, count) };
    0
}

unsafe fn allocate_data(allocations: &Mutex<Allocations>, address: u32) -> u32 {
    let mut allocations = allocations.lock().unwrap();
    let Some((base, array, _, count)) = (unsafe { owned(&allocations, address) }) else {
        return INVALID;
    };
    if array.locks != 0 {
        return LOCKED;
    }
    if array.data != 0 || array.element_size == 0 {
        return INVALID;
    }
    let Some(bytes) = count.checked_mul(array.element_size) else { return OOM };
    let size = bytes.max(1) as usize;
    let Ok(mapping) = ExecutableMapping::allocate_x86(size, 0) else { return OOM };
    let data = mapping.base() as u32;
    allocations.insert(data, mapping, size);
    allocations.blocks.get_mut(&base).unwrap().safearray_data = Some(data);
    unsafe { (*(address as *mut Array)).data = data };
    0
}

unsafe fn allocate_descriptor(allocations: &Mutex<Allocations>, kind: Option<u32>, dimensions: u32, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { (output as *mut u32).write_unaligned(0) };
    let (Ok(dimensions), Some(size)) = (u16::try_from(dimensions), kind.map_or(Some(0), element_size)) else {
        return INVALID;
    };
    let kind = kind.unwrap_or(0);
    let Some(header) = header_size(dimensions) else { return INVALID };
    let Ok(mapping) = ExecutableMapping::allocate_x86(header as usize, 0) else { return OOM };
    let base = mapping.base() as u32;
    allocations.lock().unwrap().insert(base, mapping, header as usize);
    unsafe {
        (base as *mut u32).write(kind);
        ((base + 4) as *mut Array).write(Array {
            dimensions, features: features(kind), element_size: size, locks: 0, data: 0, count: 0, lower: 0,
        });
        (output as *mut u32).write_unaligned(base + 4);
    }
    0
}

pub(super) unsafe fn redim(allocations: &Mutex<Allocations>, address: u32, bound: u32) -> u32 {
    if bound == 0 {
        return INVALID;
    }
    let mut allocations = allocations.lock().unwrap();
    let Some((base, array, kind, old_count)) = (unsafe { owned(&allocations, address) }) else {
        return INVALID;
    };
    if array.data == 0 {
        return INVALID;
    }
    if array.locks != 0 || array.features & 0x10 != 0 {
        return LOCKED;
    }
    let bound = unsafe { (bound as *const Bound).read_unaligned() };
    if bound.count != 0 && i32::try_from(i64::from(bound.lower) + i64::from(bound.count) - 1).is_err() {
        return INVALID;
    }
    let descriptor = address as *mut Array;
    if bound.count == array.count {
        unsafe { (*descriptor).lower = bound.lower };
        return 0;
    }
    let bounds = unsafe { bounds_at(address, array.dimensions) };
    let Some(count) = total_elements(&bounds[1..]).and_then(|stride| stride.checked_mul(bound.count))
    else {
        return OOM;
    };
    let Some(bytes) = count.checked_mul(array.element_size) else { return OOM; };
    let size = bytes.max(1) as usize;
    let Ok(mapping) = ExecutableMapping::allocate_x86(size, 0) else { return OOM; };
    let data = mapping.base() as u32;
    let retained = old_count.min(count);
    let retained_bytes = retained * array.element_size;
    unsafe {
        ptr::copy_nonoverlapping(array.data as *const u8, data as *mut u8, retained_bytes as usize);
        if kind == 8 && retained < old_count {
            free_elements(&mut allocations, array.data + retained_bytes, old_count - retained);
        }
        (*descriptor).data = data;
        (*descriptor).count = bound.count;
        (*descriptor).lower = bound.lower;
    }
    let previous = allocations.blocks.get_mut(&base).unwrap().safearray_data.replace(data);
    allocations.insert(data, mapping, size);
    if let Some(previous) = previous {
        allocations.remove(&previous);
    }
    0
}

pub(super) unsafe fn copy(allocations: &Mutex<Allocations>, address: u32) -> Result<u32, u32> {
    if address == 0 {
        return Ok(0);
    }
    let mut owner = allocations.lock().unwrap();
    let (_, array, kind, count) = unsafe { owned(&owner, address) }.ok_or(INVALID)?;
    if array.data == 0 { return Err(INVALID); }
    let bounds = unsafe { bounds_at(address, array.dimensions) };
    let result = create_owned_with_size(&mut owner, kind, array.element_size, bounds, array.features & 0x10 != 0);
    if result == 0 {
        return Err(OOM);
    }
    let result_data = unsafe { (*(result as *const Array)).data };
    if kind == 8 {
        for index in 0..count as usize {
            let value = unsafe { (array.data as *const u32).add(index).read_unaligned() };
            match unsafe { clone_bstr(&mut owner, value) } {
                Ok(value) => unsafe { (result_data as *mut u32).add(index).write_unaligned(value) },
                Err(error) => {
                    unsafe { free_elements(&mut owner, result_data, index as u32) };
                    owner.remove(&(result - 4));
                    return Err(error);
                }
            }
        }
        return Ok(result);
    }
    unsafe {
        ptr::copy_nonoverlapping(
            array.data as *const u8,
            result_data as *mut u8,
            count as usize * array.element_size as usize,
        );
    }
    Ok(result)
}

pub(super) unsafe fn copy_data(allocations: &Mutex<Allocations>, source: u32, target: u32) -> u32 {
    let (source_data, target_data, bytes, kind) = {
        let owner = allocations.lock().unwrap();
        let Some((_, from, from_kind, count)) = (unsafe { owned(&owner, source) }) else { return INVALID; };
        let Some((_, to, to_kind, _)) = (unsafe { owned(&owner, target) }) else { return INVALID; };
        if from_kind != to_kind || from.dimensions != to.dimensions || from.element_size != to.element_size
            || unsafe { bounds_at(source, from.dimensions) }.iter()
                .zip(unsafe { bounds_at(target, to.dimensions) }).any(|(a, b)| a.count != b.count)
        {
            return INVALID;
        }
        (from.data, to.data, count as usize * from.element_size as usize, from_kind)
    };
    if source == target || bytes == 0 {
        return 0;
    }
    if source_data == 0 || target_data == 0 {
        return INVALID;
    }
    if kind != 8 {
        unsafe { ptr::copy(source_data as *const u8, target_data as *mut u8, bytes) };
        return 0;
    }
    let temporary = match unsafe { copy(allocations, source) } {
        Ok(array) => array,
        Err(error) => return error,
    };
    let temporary_data = unsafe { (temporary as *const Array).read_unaligned().data };
    unsafe { ptr::swap_nonoverlapping(temporary_data as *mut u8, target_data as *mut u8, bytes) };
    unsafe { destroy(allocations, temporary) }
}

pub(super) unsafe fn dispatch(
    name: &str,
    args: &[u32],
    allocations: &Mutex<Allocations>,
) -> Option<(u32, u32)> {
    let address = args[0];
    match name {
        "SafeArrayCreateVector" | "SafeArrayCreateVectorEx" => {
            let argc = if name.ends_with("Ex") { 4 } else { 3 };
            return Some((argc, create(allocations, address, args[1] as i32, args[2])));
        }
        "SafeArrayCreate" | "SafeArrayCreateEx" => {
            let array = if (1..=u32::from(u16::MAX)).contains(&args[1]) && args[2] != 0 {
                let bounds = args[2] as *const Bound;
                let reversed: Vec<_> = (0..args[1] as usize)
                    .rev()
                    .map(|index| unsafe { bounds.add(index).read_unaligned() })
                    .collect();
                create_owned(&mut allocations.lock().unwrap(), address, &reversed, false)
            } else {
                0
            };
            return Some((if name.ends_with("Ex") { 4 } else { 3 }, array));
        }
        "SafeArrayAllocDescriptor" => return Some((2, unsafe { allocate_descriptor(allocations, None, args[0], args[1]) })),
        "SafeArrayAllocDescriptorEx" => return Some((3, unsafe { allocate_descriptor(allocations, Some(args[0] & 0xffff), args[1], args[2]) })),
        "SafeArrayAllocData" => return Some((1, unsafe { allocate_data(allocations, address) })),
        "SafeArrayDestroyData" => return Some((1, unsafe { destroy_data(allocations, address) })),
        "SafeArrayDestroyDescriptor" => return Some((1, unsafe { destroy(allocations, address) })),
        "SafeArrayDestroy" => return Some((1, unsafe { destroy(allocations, address) })),
        "SafeArrayCopy" => {
            if args[1] == 0 {
                return Some((2, INVALID));
            }
            let out = args[1] as *mut u32;
            unsafe { out.write_unaligned(0) };
            return Some((
                2,
                match unsafe { copy(allocations, address) } {
                    Ok(array) => {
                        unsafe { out.write_unaligned(array) };
                        0
                    }
                    Err(error) => error,
                },
            ));
        }
        _ => {}
    }
    let count = match name {
        "SafeArrayGetDim"
        | "SafeArrayGetElemsize"
        | "SafeArrayLock"
        | "SafeArrayUnlock"
        | "SafeArrayUnaccessData" => 1,
        "SafeArrayAccessData" | "SafeArrayGetVartype" => 2,
        "SafeArrayGetLBound"
        | "SafeArrayGetUBound"
        | "SafeArrayGetElement"
        | "SafeArrayPtrOfIndex"
        | "SafeArrayPutElement" => 3,
        _ => return None,
    };
    let mut allocations = allocations.lock().unwrap();
    let Some((_, mut array, kind, _)) = (unsafe { owned(&allocations, address) }) else {
        return Some((
            count,
            if matches!(name, "SafeArrayGetDim" | "SafeArrayGetElemsize") {
                0
            } else {
                INVALID
            },
        ));
    };
    let result = match name {
        "SafeArrayGetDim" => u32::from(array.dimensions),
        "SafeArrayGetElemsize" => array.element_size,
        "SafeArrayGetVartype" if kind != 0 && args[1] != 0 => {
            unsafe { (args[1] as *mut u16).write_unaligned(kind as u16) };
            0
        }
        "SafeArrayGetLBound" | "SafeArrayGetUBound" if args[2] != 0 => {
            if !(1..=u32::from(array.dimensions)).contains(&args[1]) {
                return Some((count, 0x8002_000b));
            }
            let bounds = unsafe { bounds_at(address, array.dimensions) };
            let bound = bounds[bounds.len() - args[1] as usize];
            let bound = if name == "SafeArrayGetLBound" {
                bound.lower
            } else {
                let Ok(upper) = i32::try_from(i64::from(bound.lower) + i64::from(bound.count) - 1)
                else {
                    return Some((count, 0x8002_000b));
                };
                upper
            };
            unsafe { (args[2] as *mut i32).write_unaligned(bound) };
            0
        }
        "SafeArrayLock" | "SafeArrayAccessData" if count == 1 || args[1] != 0 => {
            if array.locks >= u32::from(u16::MAX) {
                return Some((count, 0x8000_ffff));
            }
            array.locks += 1;
            unsafe { (address as *mut Array).write(array) };
            if count == 2 {
                unsafe { (args[1] as *mut u32).write_unaligned(array.data) };
            }
            0
        }
        "SafeArrayUnlock" | "SafeArrayUnaccessData" => {
            if array.locks == 0 {
                return Some((count, 0x8000_ffff));
            }
            array.locks -= 1;
            unsafe { (address as *mut Array).write(array) };
            0
        }
        "SafeArrayGetElement" | "SafeArrayPutElement" | "SafeArrayPtrOfIndex"
            if array.data != 0 && args[1] != 0 && (args[2] != 0 || kind == 8 && name == "SafeArrayPutElement") =>
        {
            let mut offset = 0u32;
            let mut stride = 1u32;
            for (axis, bound) in unsafe { bounds_at(address, array.dimensions) }
                .iter()
                .rev()
                .enumerate()
            {
                let index = unsafe { (args[1] as *const i32).add(axis).read_unaligned() };
                let coordinate = i64::from(index) - i64::from(bound.lower);
                if !(0..i64::from(bound.count)).contains(&coordinate) {
                    return Some((count, 0x8002_000b));
                }
                let Some(next) = (coordinate as u32)
                    .checked_mul(stride)
                    .and_then(|value| offset.checked_add(value))
                else {
                    return Some((count, INVALID));
                };
                offset = next;
                let Some(next_stride) = stride.checked_mul(bound.count) else {
                    return Some((count, INVALID));
                };
                stride = next_stride;
            }
            let element = (array.data + offset * array.element_size) as *mut u8;
            if name == "SafeArrayPtrOfIndex" {
                unsafe { (args[2] as *mut u32).write_unaligned(element as u32) };
                return Some((count, 0));
            }
            if kind == 8 {
                let previous = unsafe { element.cast::<u32>().read_unaligned() };
                let get = name == "SafeArrayGetElement";
                let value = match unsafe {
                    clone_bstr(&mut allocations, if get { previous } else { args[2] })
                } {
                    Ok(value) => value,
                    Err(error) => return Some((count, error)),
                };
                if get {
                    unsafe { (args[2] as *mut u32).write_unaligned(value) };
                } else {
                    unsafe { element.cast::<u32>().write_unaligned(value) };
                    free_bstr(&mut allocations, previous);
                }
                return Some((count, 0));
            }
            unsafe {
                if name == "SafeArrayGetElement" {
                    ptr::copy(element, args[2] as *mut u8, array.element_size as usize);
                } else {
                    ptr::copy(args[2] as *const u8, element, array.element_size as usize);
                }
            }
            0
        }
        _ => INVALID,
    };
    Some((count, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run_x86::{allocate_bstr, low_allocate};

    #[test]
    fn x86_safearray_redim_retains_descriptor_and_reclaims_replaced_buffers() {
        let allocations = Mutex::new(Allocations::default());
        let bound = low_allocate(&allocations, 8);
        let address = create_owned(&mut allocations.lock().unwrap(), 19, &[Bound { count: 2, lower: 1 }], false);
        assert_ne!(address, 0);
        let descriptor = address as *const Array;
        unsafe {
            ((*descriptor).data as *mut u32).write(42);
            (bound as *mut Bound).write(Bound { count: 4, lower: 5 });
            assert_eq!(redim(&allocations, address, bound), 0);
            let data = (*descriptor).data;
            assert_eq!(((*descriptor).count, (*descriptor).lower), (4, 5));
            assert_eq!(std::slice::from_raw_parts(data as *const u32, 4), &[42, 0, 0, 0]);
            (bound as *mut Bound).write(Bound { count: 1, lower: 5 });
            assert_eq!(redim(&allocations, address, bound), 0);
            assert!(!allocations.lock().unwrap().contains_key(&data));
            let data = (*descriptor).data;
            assert_eq!((data as *const u32).read(), 42);
            assert_eq!(destroy(&allocations, address), 0);
            assert!(!allocations.lock().unwrap().contains_key(&data));
        }
    }

    #[test]
    fn x86_safearray_untyped_descriptor_copy_keeps_element_size_and_contents() {
        let allocations = Mutex::new(Allocations::default());
        let output = low_allocate(&allocations, 4);
        assert_ne!(output, 0);
        unsafe {
            assert_eq!(dispatch("SafeArrayAllocDescriptor", &[1, output], &allocations), Some((2, 0)));
            let source = (output as *const u32).read();
            assert_ne!(source, 0);
            let array = source as *mut Array;
            (*array).element_size = 3;
            (*array).count = 2;
            (*array).lower = -1;
            assert_eq!(dispatch("SafeArrayAllocData", &[source], &allocations), Some((1, 0)));
            ((*array).data as *mut [u8; 6]).write([1, 2, 3, 4, 5, 6]);
            let copy = copy(&allocations, source).unwrap();
            assert_ne!((copy as *const Array).read().data, (*array).data);
            assert_eq!(destroy(&allocations, source), 0);
            let copy_desc = (copy as *const Array).read();
            assert_eq!((copy_desc.element_size, copy_desc.count, copy_desc.lower), (3, 2, -1));
            assert_eq!((copy_desc.data as *const [u8; 6]).read(), [1, 2, 3, 4, 5, 6]);
            assert_eq!(destroy(&allocations, copy), 0);
        }
    }

    #[test]
    fn x86_safearray_multidimensional_copy_preserves_bounds_and_elements() {
        let allocations = Mutex::new(Allocations::default());
        let scratch = low_allocate(&allocations, 32);
        assert_ne!(scratch, 0);
        unsafe {
            (scratch as *mut [u32; 4]).write_unaligned([2, (-3i32) as u32, 3, 7]);
            let (_, array) = dispatch("SafeArrayCreate", &[19, 2, scratch], &allocations).unwrap();
            assert_ne!(array, 0);
            assert_eq!(
                dispatch("SafeArrayGetDim", &[array], &allocations),
                Some((1, 2))
            );
            assert_eq!(
                dispatch(
                    "SafeArrayGetUBound",
                    &[array, 2, scratch + 16],
                    &allocations
                ),
                Some((3, 0))
            );
            assert_eq!(((scratch + 16) as *const i32).read_unaligned(), 9);
            ((scratch + 16) as *mut [i32; 2]).write_unaligned([-2, 9]);
            ((scratch + 24) as *mut u32).write_unaligned(42);
            let args = [array, scratch + 16, scratch + 24];
            assert_eq!(
                dispatch("SafeArrayPutElement", &args, &allocations),
                Some((3, 0))
            );
            let duplicate = copy(&allocations, array).unwrap();
            assert_eq!(destroy(&allocations, array), 0);
            assert_eq!(
                dispatch(
                    "SafeArrayGetElement",
                    &[duplicate, scratch + 16, scratch + 28],
                    &allocations
                ),
                Some((3, 0))
            );
            assert_eq!(((scratch + 28) as *const u32).read_unaligned(), 42);
            ((scratch + 20) as *mut i32).write_unaligned(10);
            assert_eq!(
                dispatch(
                    "SafeArrayGetElement",
                    &[duplicate, scratch + 16, scratch + 28],
                    &allocations
                ),
                Some((3, 0x8002_000b))
            );
            assert_eq!(destroy(&allocations, duplicate), 0);
        }
    }

    #[test]
    fn x86_safearray_bstr_put_copy_get_and_clear_have_independent_ownership() {
        let allocations = Mutex::new(Allocations::default());
        let scratch = low_allocate(&allocations, 16);
        assert_ne!(scratch, 0);
        let array = create(&allocations, 8, 0, 1);
        assert_ne!(array, 0);
        unsafe {
            // Preserve an embedded NUL, which distinguishes a BSTR from LPCWSTR.
            ((scratch + 8) as *mut [u16; 3]).write_unaligned([65, 0, 66]);
            let original = allocate_bstr(&allocations, scratch + 8, 3);
            assert_ne!(original, 0);
            assert_eq!(
                dispatch(
                    "SafeArrayPutElement",
                    &[array, scratch, original],
                    &allocations
                ),
                Some((3, 0))
            );
            free_bstr(&mut allocations.lock().unwrap(), original);
            let duplicate = copy(&allocations, array).unwrap();
            assert_eq!(destroy(&allocations, array), 0);
            assert_eq!(
                dispatch(
                    "SafeArrayGetElement",
                    &[duplicate, scratch, scratch + 4],
                    &allocations
                ),
                Some((3, 0))
            );
            let result = ((scratch + 4) as *const u32).read_unaligned();
            assert_ne!(result, 0);
            assert_eq!(((result - 4) as *const u32).read_unaligned(), 6);
            assert_eq!((result as *const [u16; 3]).read_unaligned(), [65, 0, 66]);
            assert_eq!(destroy(&allocations, duplicate), 0);
            assert_eq!((result as *const [u16; 3]).read_unaligned(), [65, 0, 66]);
            free_bstr(&mut allocations.lock().unwrap(), result);
        }
        assert_eq!(allocations.lock().unwrap().blocks.len(), 1);
    }
}
