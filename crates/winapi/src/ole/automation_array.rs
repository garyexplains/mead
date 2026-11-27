use super::automation::{
    SysAllocStringByteLen, SysFreeString, SysStringByteLen, Variant, VariantClear, VariantCopy,
    VariantInit, reference_interface,
};
use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    ptr,
};

const INVALID: i32 = 0x8007_0057_u32 as i32;
const OOM: i32 = 0x8007_000e_u32 as i32;
const BAD_INDEX: i32 = 0x8002_000b_u32 as i32;
const LOCKED: i32 = 0x8002_000d_u32 as i32;
const INTERFACE_FEATURES: u16 = 0x600; // FADF_UNKNOWN | FADF_DISPATCH

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SafeArray {
    dimensions: u16,
    features: u16,
    element_size: u32,
    locks: u32,
    data: *mut u8,
    count: u32,
    lower: i32,
}

#[repr(C)]
struct Vector {
    metadata: [u8; 16],
    array: SafeArray,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Bound {
    count: u32,
    lower: i32,
}

fn descriptor_layout(dimensions: usize) -> Option<Layout> {
    let (layout, _) = Layout::new::<Vector>()
        .extend(Layout::array::<Bound>(dimensions.checked_sub(1)?).ok()?).ok()?;
    Some(layout.pad_to_align())
}

fn owned_features(features: u16) -> bool {
    features & 0x2000 != 0
}

fn element_layout(count: usize, size: u32) -> Option<Layout> {
    Layout::from_size_align(count.checked_mul(size as usize)?.max(1), 8).ok()
}

pub extern "win64" fn SafeArrayCreateVector(kind: u16, lower: i32, count: u32) -> *mut SafeArray {
    create_array(kind, &[Bound { count, lower }], true)
}

pub unsafe extern "win64" fn VectorFromBstr(source: *const u16, output: *mut *mut SafeArray) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(ptr::null_mut()) };
    let count = unsafe { SysStringByteLen(source) };
    let array = create_array(17, &[Bound { count, lower: 0 }], false);
    if array.is_null() {
        return OOM;
    }
    unsafe {
        if count != 0 {
            ptr::copy_nonoverlapping(source.cast::<u8>(), (*array).data, count as usize);
        }
        output.write_unaligned(array);
    }
    0
}

pub unsafe extern "win64" fn BstrFromVector(array: *const SafeArray, output: *mut *mut u16) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(ptr::null_mut()) };
    let Some(array) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    if array.dimensions != 1 || array.element_size != 1 || (array.count != 0 && array.data.is_null()) {
        return INVALID;
    }
    let result = unsafe { SysAllocStringByteLen(array.data, array.count) };
    if result.is_null() {
        return OOM;
    }
    unsafe { output.write_unaligned(result) };
    0
}

#[test]
fn automation_byte_vectors_round_trip_binary_bstrs() {
    let source = b"a\0b";
    unsafe {
        let string = SysAllocStringByteLen(source.as_ptr(), 3);
        let mut array = ptr::null_mut();
        let mut result = ptr::null_mut();
        assert_eq!(VectorFromBstr(string, &mut array), 0);
        SysFreeString(string);
        assert_eq!(BstrFromVector(array, &mut result), 0);
        assert_eq!(SafeArrayDestroy(array), 0);
        assert_eq!(SysStringByteLen(result), 3);
        assert_eq!(std::slice::from_raw_parts(result.cast::<u8>(), 3), source);
        SysFreeString(result);
        assert_eq!(VectorFromBstr(ptr::null(), &mut array), 0);
        assert_eq!(BstrFromVector(array, &mut result), 0);
        assert!(!result.is_null());
        assert_eq!(SysStringByteLen(result), 0);
        SysFreeString(result);
        assert_eq!(SafeArrayDestroy(array), 0);
    }
}

pub unsafe extern "win64" fn InitVariantFromBuffer(
    source: *const u8,
    bytes: u32,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_bytes(0, size_of::<Variant>()) };
    if bytes != 0 && source.is_null() {
        return INVALID;
    }
    let array = SafeArrayCreateVector(17, 0, bytes);
    if array.is_null() {
        return OOM;
    }
    unsafe {
        if bytes != 0 {
            ptr::copy_nonoverlapping(source, (*array).data, bytes as usize);
        }
        out.add(8).cast::<usize>().write_unaligned(array as usize);
        out.cast::<u16>().write_unaligned(0x2011);
    }
    0
}

pub unsafe extern "win64" fn SafeArrayCreate(
    kind: u16,
    dimensions: u32,
    bounds: *const [u32; 2],
) -> *mut SafeArray {
    if !(1..=u32::from(u16::MAX)).contains(&dimensions) || bounds.is_null() {
        return ptr::null_mut();
    }
    let bounds: Vec<_> = (0..dimensions as usize)
        .rev()
        .map(|index| {
            let [count, lower] = unsafe { bounds.add(index).read_unaligned() };
            Bound {
                count,
                lower: lower as i32,
            }
        })
        .collect();
    create_array(kind, &bounds, false)
}

pub unsafe extern "win64" fn SafeArrayCreateEx(
    kind: u16, dimensions: u32, bounds: *const [u32; 2], extra: usize,
) -> *mut SafeArray {
    let array = unsafe { SafeArrayCreate(kind, dimensions, bounds) };
    if !array.is_null() && extra != 0 && matches!(kind, 9 | 13) {
        unsafe { SafeArraySetIID(array, extra as *const [u8; 16]) };
    }
    array
}

pub unsafe extern "win64" fn SafeArrayCreateVectorEx(
    kind: u16, lower: i32, count: u32, extra: usize,
) -> *mut SafeArray {
    let array = SafeArrayCreateVector(kind, lower, count);
    if !array.is_null() && extra != 0 && matches!(kind, 9 | 13) {
        unsafe { SafeArraySetIID(array, extra as *const [u8; 16]) };
    }
    array
}

fn create_array(kind: u16, bounds: &[Bound], fixed: bool) -> *mut SafeArray {
    if bounds.iter().any(|bound| {
        i32::try_from(i64::from(bound.lower) + i64::from(bound.count) - 1).is_err()
    }) {
        return ptr::null_mut();
    }
    let array = allocate_descriptor(Some(kind), bounds.len());
    if array.is_null() {
        return array;
    }
    unsafe {
        if fixed {
            (*array).features |= 0x10;
        }
        ptr::copy_nonoverlapping(bounds.as_ptr(), ptr::addr_of_mut!((*array).count).cast(), bounds.len());
        if SafeArrayAllocData(array) != 0 {
            SafeArrayDestroyDescriptor(array);
            return ptr::null_mut();
        }
    }
    array
}

fn allocate_descriptor(kind: Option<u16>, dimensions: usize) -> *mut SafeArray {
    if kind.is_some_and(|kind| !matches!(kind, 2..=14 | 16..=23)) {
        return ptr::null_mut();
    }
    let kind = kind.unwrap_or(0);
    let (size, features) = match kind {
        0 => (0, 0),
        16 | 17 => (1, 0),
        2 | 11 | 18 => (2, 0),
        3 | 4 | 10 | 19 | 22 | 23 => (4, 0),
        5..=7 | 20 | 21 => (8, 0),
        8 => (8, 0x100),
        9 => (8, 0x400),  // FADF_DISPATCH
        13 => (8, 0x200), // FADF_UNKNOWN
        12 => (24, 0x800),
        14 => (16, 0),
        _ => return ptr::null_mut(),
    };
    let Some(layout) = descriptor_layout(dimensions) else {
        return ptr::null_mut();
    };
    let allocation = unsafe { alloc_zeroed(layout) };
    if allocation.is_null() {
        return ptr::null_mut();
    }
    let vector = allocation.cast::<Vector>();
    unsafe {
        let mut metadata = [0; 16];
        let type_flag = match kind {
            0 => 0,
            9 | 13 => {
                let iid = if kind == 9 {
                    0x46000000000000c0_0000000000020400u128
                } else {
                    0x46000000000000c0_0000000000000000u128
                };
                metadata = iid.to_le_bytes();
                0x40 // FADF_HAVEIID
            }
            _ => {
                metadata[12..].copy_from_slice(&u32::from(kind).to_le_bytes());
                0x80 // FADF_HAVEVARTYPE
            }
        };
        vector.write(Vector {
            metadata,
            array: SafeArray {
                dimensions: dimensions as u16,
                features: features | 0x2000 | type_flag,
                element_size: size,
                locks: 0,
                data: ptr::null_mut(),
                count: 0,
                lower: 0,
            },
        });
        ptr::addr_of_mut!((*vector).array)
    }
}

unsafe fn alloc_descriptor_export(kind: Option<u16>, dimensions: u32, out: *mut *mut SafeArray) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if !(1..=u32::from(u16::MAX)).contains(&dimensions)
        || kind.is_some_and(|kind| !matches!(kind, 2..=14 | 16..=23))
    {
        return INVALID;
    }
    let array = allocate_descriptor(kind, dimensions as usize);
    if array.is_null() {
        return OOM;
    }
    unsafe { out.write_unaligned(array) };
    0
}

pub unsafe extern "win64" fn SafeArrayAllocDescriptor(dimensions: u32, out: *mut *mut SafeArray) -> i32 {
    unsafe { alloc_descriptor_export(None, dimensions, out) }
}

pub unsafe extern "win64" fn SafeArrayAllocDescriptorEx(kind: u16, dimensions: u32, out: *mut *mut SafeArray) -> i32 {
    unsafe { alloc_descriptor_export(Some(kind), dimensions, out) }
}

pub unsafe extern "win64" fn SafeArrayDestroyDescriptor(array: *mut SafeArray) -> i32 {
    let Some(&descriptor) = (unsafe { array.as_ref() }) else {
        return 0;
    };
    if descriptor.locks != 0 {
        return LOCKED;
    }
    if !owned_features(descriptor.features) {
        return INVALID;
    }
    let Some(layout) = descriptor_layout(descriptor.dimensions as usize) else {
        return INVALID;
    };
    if !descriptor.data.is_null() {
        let status = unsafe { SafeArrayDestroyData(array) };
        if status != 0 {
            return status;
        }
    }
    unsafe { dealloc(array.cast::<u8>().sub(16), layout) };
    0
}

unsafe fn array_bounds<'a>(array: *const SafeArray, dimensions: u16) -> &'a [Bound] {
    unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*array).count).cast(),
            usize::from(dimensions),
        )
    }
}

fn element_count(bounds: &[Bound]) -> Option<usize> {
    bounds.iter().try_fold(1usize, |total, bound| {
        total.checked_mul(bound.count as usize)
    })
}

pub unsafe extern "win64" fn SafeArrayDestroy(array: *mut SafeArray) -> i32 {
    unsafe { SafeArrayDestroyDescriptor(array) }
}

pub unsafe extern "win64" fn SafeArrayDestroyData(array: *mut SafeArray) -> i32 {
    let Some(&descriptor) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    if descriptor.locks != 0 {
        return LOCKED;
    }
    if descriptor.dimensions == 0 || !owned_features(descriptor.features) {
        return INVALID;
    }
    if descriptor.data.is_null() {
        return 0;
    }
    let bounds = unsafe { array_bounds(array, descriptor.dimensions) };
    let Some(count) = element_count(bounds) else {
        return INVALID;
    };
    let Some(elements) = element_layout(count, descriptor.element_size) else {
        return INVALID;
    };
    unsafe { (*array).locks = 1 };
    let status = unsafe { release_elements(&descriptor, 0, count) };
    unsafe { (*array).locks = 0 };
    if status == 0 {
        unsafe {
            dealloc(descriptor.data, elements);
            (*array).data = ptr::null_mut();
        }
    }
    status
}

pub unsafe extern "win64" fn SafeArrayAllocData(array: *mut SafeArray) -> i32 {
    let Some(&descriptor) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    if descriptor.locks != 0 {
        return LOCKED;
    }
    if descriptor.dimensions == 0 || !owned_features(descriptor.features) || descriptor.element_size == 0 || !descriptor.data.is_null() {
        return INVALID;
    }
    let bounds = unsafe { array_bounds(array, descriptor.dimensions) };
    let Some(layout) = element_count(bounds).and_then(|count| element_layout(count, descriptor.element_size)) else {
        return OOM;
    };
    let data = unsafe { alloc_zeroed(layout) };
    if data.is_null() {
        return OOM;
    }
    unsafe { (*array).data = data };
    0
}

unsafe fn release_elements(descriptor: &SafeArray, start: usize, end: usize) -> i32 {
    if descriptor.features & (0x900 | INTERFACE_FEATURES) == 0 {
        return 0;
    }
    for index in start..end {
        let data = unsafe { descriptor.data.add(index * descriptor.element_size as usize) };
        if descriptor.features & 0x100 != 0 {
            let previous = unsafe { data.cast::<*mut u16>().replace(ptr::null_mut()) };
            unsafe { SysFreeString(previous) };
        } else if descriptor.features & INTERFACE_FEATURES != 0 {
            let previous = unsafe { data.cast::<usize>().replace(0) };
            unsafe { reference_interface(previous, 2) };
        } else {
            let result = unsafe { VariantClear(data.cast()) };
            if result != 0 {
                return result;
            }
        }
    }
    0
}

pub unsafe extern "win64" fn SafeArrayRedim(array: *mut SafeArray, bound: *const u8) -> i32 {
    let Some(&descriptor) = (unsafe { array.as_ref() }) else { return INVALID; };
    if bound.is_null() || descriptor.data.is_null() || descriptor.dimensions == 0 || !owned_features(descriptor.features) {
        return INVALID;
    }
    if descriptor.locks != 0 || descriptor.features & 0x10 != 0 {
        return LOCKED;
    }
    let new_bound = unsafe { bound.cast::<Bound>().read_unaligned() };
    if new_bound.count != 0
        && i32::try_from(i64::from(new_bound.lower) + i64::from(new_bound.count) - 1).is_err()
    {
        return INVALID;
    }
    if new_bound.count == descriptor.count {
        unsafe { (*array).lower = new_bound.lower };
        return 0;
    }
    let bounds = unsafe { array_bounds(array, descriptor.dimensions) };
    let Some(stride) = element_count(&bounds[1..]) else { return INVALID; };
    let Some(old_count) = stride.checked_mul(descriptor.count as usize) else { return INVALID; };
    let Some(new_count) = stride.checked_mul(new_bound.count as usize) else { return OOM; };
    let Some(old_layout) = element_layout(old_count, descriptor.element_size) else { return INVALID; };
    let Some(new_layout) = element_layout(new_count, descriptor.element_size) else { return OOM; };
    let data = unsafe { alloc_zeroed(new_layout) };
    if data.is_null() {
        return OOM;
    }
    let retained = old_count.min(new_count);
    unsafe { (*array).locks = 1 };
    let status = unsafe { release_elements(&descriptor, retained, old_count) };
    unsafe { (*array).locks = 0 };
    if status != 0 {
        unsafe { dealloc(data, new_layout) };
        return status;
    }
    unsafe {
        ptr::copy_nonoverlapping(descriptor.data, data, retained * descriptor.element_size as usize);
        (*array).data = data;
        (*array).count = new_bound.count;
        (*array).lower = new_bound.lower;
        dealloc(descriptor.data, old_layout);
    }
    0
}

pub unsafe extern "win64" fn SafeArrayCopy(
    source: *const SafeArray,
    out: *mut *mut SafeArray,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let Some(&descriptor) = (unsafe { source.as_ref() }) else {
        return 0;
    };
    if descriptor.dimensions == 0 || !owned_features(descriptor.features) {
        return INVALID;
    }
    let bounds = unsafe { array_bounds(source, descriptor.dimensions) };
    let copy = if descriptor.features & 0xc0 == 0 {
        if descriptor.features & (0x900 | INTERFACE_FEATURES) != 0 {
            return INVALID;
        }
        let copy = allocate_descriptor(None, bounds.len());
        if !copy.is_null() {
            unsafe {
                (*copy).features = descriptor.features;
                (*copy).element_size = descriptor.element_size;
                ptr::copy_nonoverlapping(bounds.as_ptr(), ptr::addr_of_mut!((*copy).count).cast(), bounds.len());
                let status = SafeArrayAllocData(copy);
                if status != 0 {
                    SafeArrayDestroyDescriptor(copy);
                    return status;
                }
            }
        }
        copy
    } else {
        let mut kind = 0;
        let status = unsafe { SafeArrayGetVartype(source, &mut kind) };
        if status != 0 {
            return status;
        }
        create_array(kind, bounds, descriptor.features & 0x10 != 0)
    };
    if copy.is_null() {
        return OOM;
    }
    let status = unsafe { SafeArrayCopyData(source, copy) };
    if status != 0 {
        unsafe { SafeArrayDestroy(copy) };
        return status;
    }
    unsafe { out.write_unaligned(copy) };
    0
}

pub unsafe extern "win64" fn SafeArrayCopyData(source: *const SafeArray, target: *mut SafeArray) -> i32 {
    let (Some(&source_desc), Some(&target_desc)) =
        (unsafe { source.as_ref() }, unsafe { target.as_ref() })
    else {
        return INVALID;
    };
    if source_desc.dimensions == 0 || source_desc.dimensions != target_desc.dimensions
        || source_desc.element_size != target_desc.element_size
    {
        return INVALID;
    }
    let mut kind = 0;
    let mut target_kind = 0;
    let typed = source_desc.features & 0xc0 != 0 || target_desc.features & 0xc0 != 0;
    if typed && (unsafe { SafeArrayGetVartype(source, &mut kind) } != 0
        || unsafe { SafeArrayGetVartype(target, &mut target_kind) } != 0
        || kind != target_kind)
    {
        return INVALID;
    }
    if !typed && (source_desc.features | target_desc.features) & (0x900 | INTERFACE_FEATURES) != 0 {
        return INVALID;
    }
    let bounds = unsafe { array_bounds(source, source_desc.dimensions) };
    let target_bounds = unsafe { array_bounds(target, target_desc.dimensions) };
    if bounds.iter().zip(target_bounds).any(|(left, right)| left.count != right.count) {
        return INVALID;
    }
    let Some(count) = element_count(bounds) else { return INVALID; };
    let copy_iid = || {
        if source_desc.features & target_desc.features & 0x40 != 0 {
            let mut iid = [0; 16];
            unsafe {
                SafeArrayGetIID(source, &mut iid);
                SafeArraySetIID(target, &iid);
            }
        }
    };
    if std::ptr::eq(source, target) || count == 0 {
        copy_iid();
        return 0;
    }
    if count.checked_mul(source_desc.element_size as usize).is_none()
        || source_desc.data.is_null() || target_desc.data.is_null()
    {
        return INVALID;
    }
    let mut elements = ptr::null_mut();
    let status = unsafe { SafeArrayAccessData(source.cast_mut(), &mut elements) };
    if status != 0 {
        return status;
    }
    let status = unsafe { SafeArrayLock(target) };
    if status != 0 {
        unsafe { SafeArrayUnaccessData(source.cast_mut()) };
        return status;
    }
    let mut result = 0;
    for index in 0..count {
        let offset = index * source_desc.element_size as usize;
        let data = unsafe { elements.add(offset) };
        let value = if matches!(kind, 8 | 9 | 13) {
            unsafe { data.cast::<*const u8>().read_unaligned() }
        } else {
            data
        };
        result = unsafe { put_element(target, &target_desc, target_desc.data.add(offset), value) };
        if result != 0 {
            break;
        }
    }
    unsafe {
        SafeArrayUnlock(target);
        SafeArrayUnaccessData(source.cast_mut());
    }
    if result == 0 {
        copy_iid();
    }
    result
}

pub unsafe extern "win64" fn SafeArrayGetDim(array: *const SafeArray) -> u32 {
    unsafe { array.as_ref() }.map_or(0, |array| u32::from(array.dimensions))
}

unsafe fn bound(array: *const SafeArray, dimension: u32, out: *mut i32, upper: bool) -> i32 {
    let Some(array) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    if out.is_null() {
        return INVALID;
    }
    if dimension == 0 || dimension > u32::from(array.dimensions) {
        return BAD_INDEX;
    }
    let bounds = ptr::addr_of!(array.count).cast::<[u32; 2]>();
    let [count, lower] = unsafe {
        bounds
            .add((u32::from(array.dimensions) - dimension) as usize)
            .read()
    };
    let lower = lower as i32;
    let value = if upper {
        let Ok(end) = i32::try_from(i64::from(lower) + i64::from(count) - 1) else {
            return BAD_INDEX;
        };
        end
    } else {
        lower
    };
    unsafe { out.write_unaligned(value) };
    0
}

pub unsafe extern "win64" fn SafeArrayGetLBound(
    array: *const SafeArray,
    dimension: u32,
    out: *mut i32,
) -> i32 {
    unsafe { bound(array, dimension, out, false) }
}

pub unsafe extern "win64" fn SafeArrayGetUBound(
    array: *const SafeArray,
    dimension: u32,
    out: *mut i32,
) -> i32 {
    unsafe { bound(array, dimension, out, true) }
}

pub unsafe extern "win64" fn SafeArrayGetVartype(array: *const SafeArray, out: *mut u16) -> i32 {
    if array.is_null() || out.is_null() {
        return INVALID;
    }
    let features = unsafe { (*array).features };
    let kind = if features & 0x40 != 0 {
        if features & 0x400 != 0 { 9 } else { 13 }
    } else if features & 0x80 != 0 {
        unsafe { array.cast::<u32>().sub(1).read_unaligned() as u16 }
    } else {
        return INVALID;
    };
    unsafe { out.write_unaligned(kind) };
    0
}

pub unsafe extern "win64" fn SafeArrayGetIID(array: *const SafeArray, out: *mut [u8; 16]) -> i32 {
    if array.is_null() || out.is_null() || unsafe { (*array).features } & 0x40 == 0 {
        return INVALID;
    }
    unsafe { out.write_unaligned(array.cast::<[u8; 16]>().sub(1).read_unaligned()) };
    0
}

pub unsafe extern "win64" fn SafeArraySetIID(array: *mut SafeArray, iid: *const [u8; 16]) -> i32 {
    if array.is_null() || iid.is_null() || unsafe { (*array).features } & 0x40 == 0 {
        return INVALID;
    }
    unsafe { array.cast::<[u8; 16]>().sub(1).write_unaligned(iid.read_unaligned()) };
    0
}

pub unsafe extern "win64" fn SafeArrayAccessData(array: *mut SafeArray, out: *mut *mut u8) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let status = unsafe { SafeArrayLock(array) };
    if status == 0 {
        unsafe { out.write_unaligned((*array).data) };
    }
    status
}

pub unsafe extern "win64" fn SafeArrayLock(array: *mut SafeArray) -> i32 {
    let Some(array) = (unsafe { array.as_mut() }) else {
        return INVALID;
    };
    if array.locks >= u16::MAX.into() {
        return 0x8000_ffff_u32 as i32;
    }
    array.locks += 1;
    0
}

pub unsafe extern "win64" fn SafeArrayUnaccessData(array: *mut SafeArray) -> i32 {
    unsafe { SafeArrayUnlock(array) }
}

pub unsafe extern "win64" fn SafeArrayUnlock(array: *mut SafeArray) -> i32 {
    let Some(array) = (unsafe { array.as_mut() }) else {
        return INVALID;
    };
    if array.locks == 0 {
        return 0x8000_ffff_u32 as i32;
    }
    array.locks -= 1;
    0
}

pub unsafe extern "win64" fn SafeArrayGetElemsize(array: *const SafeArray) -> u32 {
    unsafe { array.as_ref() }.map_or(0, |array| array.element_size)
}

unsafe fn element_at(array: *const SafeArray, index: *const i32) -> Result<*mut u8, i32> {
    let descriptor = unsafe { &*array };
    if descriptor.dimensions == 0 || index.is_null() || descriptor.data.is_null() {
        return Err(INVALID);
    }
    let bounds = unsafe { array_bounds(array, descriptor.dimensions) };
    let mut cell = 0usize;
    let mut stride = 1usize;
    for (axis, bound) in bounds.iter().rev().enumerate() {
        let coordinate = unsafe { index.add(axis).read_unaligned() };
        let offset = i64::from(coordinate) - i64::from(bound.lower);
        if !(0..i64::from(bound.count)).contains(&offset) {
            return Err(BAD_INDEX);
        }
        let contribution = stride.checked_mul(offset as usize).ok_or(INVALID)?;
        cell = cell.checked_add(contribution).ok_or(INVALID)?;
        stride = stride.checked_mul(bound.count as usize).ok_or(INVALID)?;
    }
    let bytes = cell
        .checked_mul(descriptor.element_size as usize)
        .ok_or(INVALID)?;
    Ok(unsafe { descriptor.data.add(bytes) })
}

pub unsafe extern "win64" fn SafeArrayPtrOfIndex(
    array: *const SafeArray,
    index: *const i32,
    out: *mut *mut u8,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(array) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    match unsafe { element_at(array, index) } {
        Ok(element) => {
            unsafe { out.write_unaligned(element) };
            0
        }
        Err(status) => status,
    }
}

pub unsafe extern "win64" fn SafeArrayGetElement(
    array: *mut SafeArray,
    index: *const i32,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(descriptor) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    let element = match unsafe { element_at(array, index) } {
        Ok(element) => element,
        Err(status) => return status,
    };
    let features = descriptor.features;
    let size = descriptor.element_size as usize;
    let mut data = ptr::null_mut();
    let status = unsafe { SafeArrayAccessData(array, &mut data) };
    if status != 0 {
        return status;
    }
    let result = if features & 0x100 != 0 {
        let text = unsafe { element.cast::<*const u16>().read() };
        let copy = if text.is_null() {
            ptr::null_mut()
        } else {
            unsafe { SysAllocStringByteLen(text.cast(), SysStringByteLen(text)) }
        };
        unsafe { out.cast::<*mut u16>().write_unaligned(copy) };
        if !text.is_null() && copy.is_null() {
            OOM
        } else {
            0
        }
    } else if features & INTERFACE_FEATURES != 0 {
        let object = unsafe { element.cast::<usize>().read() };
        unsafe {
            reference_interface(object, 1);
            out.cast::<usize>().write_unaligned(object);
        }
        0
    } else if features & 0x40 != 0 {
        INVALID
    } else if features & 0x800 != 0 {
        if out == element {
            0
        } else {
            unsafe {
                VariantInit(out.cast::<Variant>());
                VariantCopy(out.cast::<Variant>(), element.cast::<Variant>())
            }
        }
    } else {
        unsafe { ptr::copy(element, out, size) };
        0
    };
    unsafe { SafeArrayUnaccessData(array) };
    result
}

pub unsafe extern "win64" fn SafeArrayPutElement(
    array: *mut SafeArray,
    index: *const i32,
    value: *const u8,
) -> i32 {
    let Some(&descriptor) = (unsafe { array.as_ref() }) else {
        return INVALID;
    };
    let element = match unsafe { element_at(array, index) } {
        Ok(element) => element,
        Err(status) => return status,
    };
    unsafe { put_element(array, &descriptor, element, value) }
}

unsafe fn put_element(
    array: *mut SafeArray,
    descriptor: &SafeArray,
    element: *mut u8,
    value: *const u8,
) -> i32 {
    if descriptor.features & 0x100 != 0 {
        let copy = if value.is_null() {
            ptr::null_mut()
        } else {
            let copy = unsafe { SysAllocStringByteLen(value, SysStringByteLen(value.cast())) };
            if copy.is_null() {
                return OOM;
            }
            copy
        };
        let previous = unsafe { element.cast::<*mut u16>().replace(copy) };
        unsafe { SysFreeString(previous) };
    } else if descriptor.features & INTERFACE_FEATURES != 0 {
        let mut data = ptr::null_mut();
        let status = unsafe { SafeArrayAccessData(array, &mut data) };
        if status != 0 {
            return status;
        }
        unsafe {
            reference_interface(value as usize, 1);
            let previous = element.cast::<usize>().replace(value as usize);
            reference_interface(previous, 2);
            SafeArrayUnaccessData(array);
        }
    } else if value.is_null() || descriptor.features & 0x40 != 0 {
        return INVALID;
    } else if descriptor.features & 0x800 != 0 {
        return unsafe { VariantCopy(element.cast::<Variant>(), value.cast()) };
    } else {
        unsafe { ptr::copy(value, element, descriptor.element_size as usize) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safearray_redimension_keeps_prefix_and_initializes_growth() {
        unsafe {
            let original = [2u32, 1];
            let array = SafeArrayCreate(19, 1, &original as *const _);
            assert!(!array.is_null());
            assert_eq!(SafeArrayPutElement(array, &1, ptr::from_ref(&42u32).cast()), 0);
            let larger = [4u32, 7];
            assert_eq!(SafeArrayRedim(array, ptr::from_ref(&larger).cast()), 0);
            let mut value = 0u32;
            assert_eq!(SafeArrayGetElement(array, &7, ptr::from_mut(&mut value).cast()), 0);
            assert_eq!(value, 42);
            assert_eq!(SafeArrayGetElement(array, &10, ptr::from_mut(&mut value).cast()), 0);
            assert_eq!(value, 0);
            let smaller = [1u32, 7];
            assert_eq!(SafeArrayRedim(array, ptr::from_ref(&smaller).cast()), 0);
            assert_eq!(SafeArrayDestroy(array), 0);
        }
    }

    #[test]
    fn safearray_copy_data_replaces_owned_elements_and_preserves_target_bounds() {
        unsafe {
            let source = SafeArrayCreateVector(8, 1, 1);
            let target = SafeArrayCreateVector(8, 9, 1);
            let input = SysAllocStringByteLen(b"abc".as_ptr(), 3);
            let previous = SysAllocStringByteLen(b"old".as_ptr(), 3);
            assert_eq!(SafeArrayPutElement(source, &1, input.cast()), 0);
            assert_eq!(SafeArrayPutElement(target, &9, previous.cast()), 0);
            SysFreeString(input);
            SysFreeString(previous);
            assert_eq!(SafeArrayCopyData(source, target), 0);
            assert_eq!(SafeArrayDestroy(source), 0);
            let mut copy: *mut u16 = ptr::null_mut();
            assert_eq!(SafeArrayGetElement(target, &9, ptr::from_mut(&mut copy).cast()), 0);
            assert_eq!(SysStringByteLen(copy), 3);
            assert_eq!(std::slice::from_raw_parts(copy.cast::<u8>(), 3), b"abc");
            SysFreeString(copy);
            assert_eq!(SafeArrayDestroy(target), 0);
        }
    }

    #[test]
    fn variant_buffer_initializer_copies_bytes_and_supports_guid_extraction() {
        let mut value = [0u64; 3];
        let mut input = [0x6b; 16];
        let mut output = [0; 16];
        unsafe {
            assert_eq!(
                InitVariantFromBuffer(input.as_ptr(), 16, value.as_mut_ptr().cast()),
                0
            );
            input.fill(0);
            assert_eq!(
                crate::ole::VariantToBuffer(value.as_ptr().cast(), output.as_mut_ptr(), 17),
                0x8000_4005u32 as i32
            );
            assert_eq!(output, [0; 16]);
            assert_eq!(
                crate::ole::VariantToBuffer(value.as_ptr().cast(), output.as_mut_ptr(), 8),
                0
            );
            assert_eq!(&output[..8], &[0x6b; 8]);
            assert_eq!(&output[8..], &[0; 8]);
            assert_eq!(
                crate::ole::VariantToGUID(value.as_ptr().cast(), &mut output),
                0
            );
            assert_eq!(output, [0x6b; 16]);
            assert_eq!(VariantClear(value.as_mut_ptr().cast()), 0);
            assert_eq!(value, [0; 3]);
        }
    }

    #[test]
    fn multidimensional_array_indexes_and_copies_with_nonzero_bounds() {
        let bounds = [[2, (-3i32) as u32], [3, 7]];
        unsafe {
            let array = SafeArrayCreate(19, 2, bounds.as_ptr());
            assert!(!array.is_null());
            assert_eq!(SafeArrayGetDim(array), 2);
            let variant = [0x2013u64, array as u64, 0];
            assert_eq!(crate::ole::VariantGetElementCount(variant.as_ptr().cast()), 6);
            assert_eq!(crate::ole::PropVariantGetElementCount(variant.as_ptr().cast()), 6);
            assert_eq!(crate::ole::PropVariantGetElementCount([0u64; 3].as_ptr().cast()), 0);
            let mut bound = 0;
            assert_eq!(SafeArrayGetLBound(array, 1, &mut bound), 0);
            assert_eq!(bound, -3);
            assert_eq!(SafeArrayGetUBound(array, 2, &mut bound), 0);
            assert_eq!(bound, 9);
            let coordinates = [-2, 9];
            assert_eq!(
                SafeArrayPutElement(array, coordinates.as_ptr(), ptr::from_ref(&42u32).cast()),
                0
            );
            let mut copy = ptr::null_mut();
            assert_eq!(SafeArrayCopy(array, &mut copy), 0);
            assert_eq!(SafeArrayDestroy(array), 0);
            let mut output = 0u32;
            assert_eq!(
                SafeArrayGetElement(
                    copy,
                    coordinates.as_ptr(),
                    ptr::from_mut(&mut output).cast()
                ),
                0
            );
            assert_eq!(output, 42);
            assert_eq!(
                SafeArrayGetElement(copy, [-2, 10].as_ptr(), ptr::from_mut(&mut output).cast()),
                BAD_INDEX
            );
            assert_eq!(SafeArrayDestroy(copy), 0);
        }
    }

    #[test]
    fn interface_elements_balance_references_across_arrays_and_reads() {
        #[repr(C)]
        struct Object {
            table: *const usize,
            references: std::cell::Cell<u32>,
        }
        unsafe extern "win64" fn add_ref(this: &Object) -> u32 {
            let count = this.references.get() + 1;
            this.references.set(count);
            count
        }
        unsafe extern "win64" fn release(this: &Object) -> u32 {
            let count = this.references.get() - 1;
            this.references.set(count);
            count
        }
        let table = [
            0,
            add_ref as *const () as usize,
            release as *const () as usize,
        ];
        let object = Object {
            table: table.as_ptr(),
            references: std::cell::Cell::new(1),
        };
        let pointer = ptr::from_ref(&object).cast();
        for kind in [9, 13] {
            let array = SafeArrayCreateVector(kind, 0, 1);
            assert!(!array.is_null());
            unsafe {
                assert_eq!(SafeArrayPutElement(array, &0, pointer), 0);
                assert_eq!(object.references.get(), 2);
                let mut copy = ptr::null_mut();
                assert_eq!(SafeArrayCopy(array, &mut copy), 0);
                assert_eq!(object.references.get(), 3);
                assert_eq!(SafeArrayPutElement(array, &0, ptr::null()), 0);
                assert_eq!(object.references.get(), 2);
                assert_eq!(SafeArrayDestroy(array), 0);
                let mut returned = 0usize;
                assert_eq!(
                    SafeArrayGetElement(copy, &0, ptr::from_mut(&mut returned).cast()),
                    0
                );
                assert_eq!(returned, pointer as usize);
                assert_eq!(object.references.get(), 3);
                assert_eq!(SafeArrayDestroy(copy), 0);
                assert_eq!(object.references.get(), 2);
                reference_interface(returned, 2);
                assert_eq!(object.references.get(), 1);
            }
        }
    }

    #[test]
    fn get_element_duplicates_bstr_and_keeps_bounds_errors() {
        let array = SafeArrayCreateVector(8, -1, 1);
        assert!(!array.is_null());
        let original =
            unsafe { super::super::automation::SysAllocStringLen([65u16, 0, 66].as_ptr(), 3) };
        assert!(!original.is_null());
        let mut result: *mut u16 = ptr::null_mut();
        unsafe {
            assert_eq!(SafeArrayPutElement(array, &-1, original.cast()), 0);
            SysFreeString(original);
            assert_eq!(
                SafeArrayGetElement(array, &0, ptr::from_mut(&mut result).cast()),
                BAD_INDEX
            );
            assert!(result.is_null());
            assert_eq!(
                SafeArrayGetElement(array, &-1, ptr::from_mut(&mut result).cast()),
                0
            );
            assert!(!result.is_null());
            assert_eq!(SafeArrayDestroy(array), 0);
            assert_eq!(SysStringByteLen(result), 6);
            assert_eq!(std::slice::from_raw_parts(result, 3), [65, 0, 66]);
            SysFreeString(result);
        }
    }

    #[test]
    fn vector_tracks_element_type_bounds_and_locks() {
        let array = SafeArrayCreateVector(19, -2, 3);
        assert!(!array.is_null());
        let mut kind = 0;
        let mut upper = -1;
        let mut data = ptr::null_mut();
        unsafe {
            assert_eq!(SafeArrayGetVartype(array, &mut kind), 0);
            assert_eq!(kind, 19);
            assert_eq!(SafeArrayGetElemsize(array), 4);
            assert_eq!(SafeArrayGetUBound(array, 1, &mut upper), 0);
            assert_eq!(upper, 0);
            assert_eq!(
                SafeArrayPutElement(array, &-1, (&42u32 as *const u32).cast()),
                0
            );
            assert_eq!(SafeArrayAccessData(array, &mut data), 0);
            assert_eq!(SafeArrayLock(array), 0);
            let mut element = ptr::null_mut();
            assert_eq!(SafeArrayPtrOfIndex(array, &-1, &mut element), 0);
            assert_eq!(element, data.add(4));
            assert_eq!(SafeArrayPtrOfIndex(array, &1, &mut element), BAD_INDEX);
            assert_eq!(element, data.add(4));
            assert_eq!(data.cast::<u32>().add(1).read(), 42);
            assert_eq!(SafeArrayDestroy(array), LOCKED);
            assert_eq!(SafeArrayUnaccessData(array), 0);
            assert_eq!(SafeArrayDestroy(array), LOCKED);
            assert_eq!(SafeArrayUnlock(array), 0);
            assert_eq!(SafeArrayDestroy(array), 0);
        }
    }
}

#[test]
fn interface_array_iid_survives_copy_and_remains_separate_from_vartype() {
    let custom = [0x5a; 16];
    unsafe {
        let vector = SafeArrayCreateVectorEx(13, 0, 0, custom.as_ptr() as usize);
        assert!(!vector.is_null());
        let mut iid = [0; 16];
        let mut kind = 0;
        assert_eq!(SafeArrayGetIID(vector, &mut iid), 0);
        assert_eq!(iid, custom);
        assert_eq!(SafeArrayGetVartype(vector, &mut kind), 0);
        assert_eq!(kind, 13);
        let mut copy = ptr::null_mut();
        assert_eq!(SafeArrayCopy(vector, &mut copy), 0);
        assert_eq!(SafeArraySetIID(vector, &[0x76; 16]), 0);
        assert_eq!(SafeArrayGetIID(copy, &mut iid), 0);
        assert_eq!(iid, custom);
        assert_eq!(SafeArrayDestroy(copy), 0);
        assert_eq!(SafeArrayDestroy(vector), 0);
        let scalar = SafeArrayCreateVector(3, 0, 1);
        assert_eq!(SafeArrayGetIID(scalar, &mut iid), INVALID);
        assert_eq!(SafeArraySetIID(scalar, &custom), INVALID);
        assert_eq!(SafeArrayDestroy(scalar), 0);
    }
}

#[test]
fn safearray_data_can_be_destroyed_and_reallocated_without_losing_bounds() {
    unsafe {
        let array = SafeArrayCreateVector(8, -2, 1);
        assert!(!array.is_null());
        let input = super::automation::SysAllocStringLen([65u16].as_ptr(), 1);
        assert_eq!(SafeArrayPutElement(array, &-2, input.cast()), 0);
        SysFreeString(input);
        assert_eq!(SafeArrayLock(array), 0);
        assert_eq!(SafeArrayDestroyData(array), LOCKED);
        assert_eq!(SafeArrayUnlock(array), 0);
        assert_eq!(SafeArrayDestroyData(array), 0);
        assert!((*array).data.is_null());
        assert_eq!(SafeArrayDestroyData(array), 0);
        assert_eq!(SafeArrayAllocData(array), 0);
        let mut lower = 0;
        assert_eq!(SafeArrayGetLBound(array, 1, &mut lower), 0);
        assert_eq!(lower, -2);
        assert_eq!((*array).data.cast::<usize>().read(), 0);
        assert_eq!(SafeArrayDestroyData(array), 0);
        assert_eq!(SafeArrayDestroy(array), 0);
    }
}

#[test]
fn standalone_descriptors_support_typed_and_caller_sized_storage() {
    unsafe {
        let mut array = ptr::null_mut();
        assert_eq!(SafeArrayAllocDescriptorEx(3, 2, &mut array), 0);
        assert!((*array).data.is_null());
        assert_eq!((*array).element_size, 4);
        let bounds = ptr::addr_of_mut!((*array).count).cast::<Bound>();
        bounds.write(Bound { count: 2, lower: -1 });
        bounds.add(1).write(Bound { count: 3, lower: 4 });
        assert_eq!(SafeArrayAllocData(array), 0);
        let input = 123i32;
        let indices = [4, -1];
        assert_eq!(SafeArrayPutElement(array, indices.as_ptr(), (&input as *const i32).cast()), 0);
        let mut output = 0i32;
        assert_eq!(SafeArrayGetElement(array, indices.as_ptr(), (&mut output as *mut i32).cast()), 0);
        assert_eq!(output, input);
        assert_eq!(SafeArrayDestroyData(array), 0);
        assert_eq!(SafeArrayDestroyDescriptor(array), 0);

        assert_eq!(SafeArrayAllocDescriptor(1, &mut array), 0);
        assert_eq!(SafeArrayAllocData(array), INVALID);
        (*array).element_size = 1;
        (*array).count = 3;
        assert_eq!(SafeArrayAllocData(array), 0);
        assert_eq!(std::slice::from_raw_parts((*array).data, 3), [0; 3]);
        (*array).data.add(1).write(42);
        let mut copy = ptr::null_mut();
        assert_eq!(SafeArrayCopy(array, &mut copy), 0);
        assert_ne!((*array).data, (*copy).data);
        assert_eq!(SafeArrayDestroy(array), 0);
        array = copy;
        assert_eq!(std::slice::from_raw_parts((*array).data, 3), [0, 42, 0]);
        assert_eq!(SafeArrayDestroy(array), 0);
    }
}
