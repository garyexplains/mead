use super::automation::{
    SysAllocStringByteLen, SysFreeString, SysStringByteLen, Variant, VariantClear, VariantCopy,
};
use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    ptr,
};

const INVALID: i32 = 0x8007_0057_u32 as i32;
const OOM: i32 = 0x8007_000e_u32 as i32;
const BAD_INDEX: i32 = 0x8002_000b_u32 as i32;
const LOCKED: i32 = 0x8002_000d_u32 as i32;

#[repr(C)]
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
    reserved: u32,
    vartype: u32,
    array: SafeArray,
}

fn vector_layout(bytes: usize) -> Option<(Layout, usize)> {
    let (layout, offset) = Layout::new::<Vector>()
        .extend(Layout::from_size_align(bytes, 8).ok()?)
        .ok()?;
    Some((layout.pad_to_align(), offset))
}

pub extern "win64" fn SafeArrayCreateVector(kind: u16, lower: i32, count: u32) -> *mut SafeArray {
    let (size, features) = match kind {
        16 | 17 => (1, 0),
        2 | 11 | 18 => (2, 0),
        3 | 4 | 10 | 19 | 22 | 23 => (4, 0),
        5..=7 | 20 | 21 => (8, 0),
        8 => (8, 0x100),
        12 => (24, 0x800),
        14 => (16, 0),
        _ => return ptr::null_mut(),
    };
    if i32::try_from(i64::from(lower) + i64::from(count) - 1).is_err() {
        return ptr::null_mut();
    }
    let Some((layout, offset)) = vector_layout(size * count as usize) else {
        return ptr::null_mut();
    };
    let allocation = unsafe { alloc_zeroed(layout) };
    if allocation.is_null() {
        return ptr::null_mut();
    }
    let vector = allocation.cast::<Vector>();
    unsafe {
        vector.write(Vector {
            reserved: 0,
            vartype: u32::from(kind),
            array: SafeArray {
                dimensions: 1,
                features: features | 0x2090, // HAVEVARTYPE, FIXEDSIZE, CREATEVECTOR
                element_size: size as u32,
                locks: 0,
                data: allocation.add(offset),
                count,
                lower,
            },
        });
        ptr::addr_of_mut!((*vector).array)
    }
}

pub unsafe extern "win64" fn SafeArrayDestroy(array: *mut SafeArray) -> i32 {
    let Some(array) = (unsafe { array.as_mut() }) else {
        return 0;
    };
    if array.locks != 0 {
        return LOCKED;
    }
    if array.dimensions != 1 || array.features & 0x2090 != 0x2090 {
        return INVALID;
    }
    for index in 0..array.count as usize {
        let data = unsafe { array.data.add(index * array.element_size as usize) };
        if array.features & 0x100 != 0 {
            unsafe { SysFreeString(data.cast::<*mut u16>().read()) };
        } else if array.features & 0x800 != 0 {
            let result = unsafe { VariantClear(data.cast()) };
            if result != 0 {
                return result;
            }
        }
    }
    let Some((layout, _)) = vector_layout(array.element_size as usize * array.count as usize)
    else {
        return INVALID;
    };
    unsafe { dealloc(ptr::from_mut(array).cast::<u8>().sub(8), layout) };
    0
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
    if array.is_null() || out.is_null() || unsafe { (*array).features } & 0x80 == 0 {
        return INVALID;
    }
    unsafe { out.write_unaligned(array.cast::<u32>().sub(1).read() as u16) };
    0
}

pub unsafe extern "win64" fn SafeArrayAccessData(array: *mut SafeArray, out: *mut *mut u8) -> i32 {
    let Some(array) = (unsafe { array.as_mut() }) else {
        return INVALID;
    };
    if out.is_null() || array.locks >= u16::MAX.into() {
        return INVALID;
    }
    array.locks += 1;
    unsafe { out.write_unaligned(array.data) };
    0
}

pub unsafe extern "win64" fn SafeArrayUnaccessData(array: *mut SafeArray) -> i32 {
    let Some(array) = (unsafe { array.as_mut() }) else {
        return INVALID;
    };
    if array.locks == 0 {
        return 0x8000_ffff_u32 as i32;
    }
    array.locks -= 1;
    0
}

pub unsafe extern "win64" fn SafeArrayPutElement(
    array: *mut SafeArray,
    index: *const i32,
    value: *const u8,
) -> i32 {
    let Some(array) = (unsafe { array.as_mut() }) else {
        return INVALID;
    };
    if array.dimensions != 1 || index.is_null() || array.data.is_null() {
        return INVALID;
    }
    let offset = i64::from(unsafe { index.read_unaligned() }) - i64::from(array.lower);
    if !(0..i64::from(array.count)).contains(&offset) {
        return BAD_INDEX;
    }
    let element = unsafe {
        array
            .data
            .add(offset as usize * array.element_size as usize)
    };
    if array.features & 0x100 != 0 {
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
    } else if value.is_null() || array.features & 0x640 != 0 {
        return INVALID;
    } else if array.features & 0x800 != 0 {
        return unsafe { VariantCopy(element.cast::<Variant>(), value.cast()) };
    } else {
        unsafe { ptr::copy(value, element, array.element_size as usize) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!(SafeArrayGetUBound(array, 1, &mut upper), 0);
            assert_eq!(upper, 0);
            assert_eq!(
                SafeArrayPutElement(array, &-1, (&42u32 as *const u32).cast()),
                0
            );
            assert_eq!(SafeArrayAccessData(array, &mut data), 0);
            assert_eq!(data.cast::<u32>().add(1).read(), 42);
            assert_eq!(SafeArrayDestroy(array), LOCKED);
            assert_eq!(SafeArrayUnaccessData(array), 0);
            assert_eq!(SafeArrayDestroy(array), 0);
        }
    }
}
