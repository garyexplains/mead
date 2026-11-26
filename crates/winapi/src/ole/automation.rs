//! OLE Automation strings and scalar variants.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr;

fn bstr_layout(bytes: u32) -> Layout {
    Layout::from_size_align(bytes as usize + 6, 4).unwrap()
}

pub unsafe extern "win64" fn SysAllocStringByteLen(src: *const u8, bytes: u32) -> *mut u16 {
    let base = unsafe { alloc_zeroed(bstr_layout(bytes)) };
    if base.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        base.cast::<u32>().write(bytes);
        let data = base.add(4);
        if !src.is_null() {
            ptr::copy_nonoverlapping(src, data, bytes as usize);
        }
        data.cast()
    }
}

pub unsafe extern "win64" fn SysAllocStringLen(src: *const u16, units: u32) -> *mut u16 {
    let Some(bytes) = units.checked_mul(2) else {
        return ptr::null_mut();
    };
    unsafe { SysAllocStringByteLen(src.cast(), bytes) }
}

pub unsafe extern "win64" fn SysAllocString(src: *const u16) -> *mut u16 {
    if src.is_null() {
        return ptr::null_mut();
    }
    let units = unsafe { crate::kernel32::lstrlenW(src) };
    unsafe { SysAllocStringLen(src, units as u32) }
}

pub unsafe extern "win64" fn SysStringByteLen(data: *const u16) -> u32 {
    if data.is_null() {
        return 0;
    }
    unsafe { data.cast::<u32>().sub(1).read() }
}

pub unsafe extern "win64" fn SysStringLen(data: *const u16) -> u32 {
    unsafe { SysStringByteLen(data) / 2 }
}

pub unsafe extern "win64" fn SysFreeString(data: *mut u16) {
    if !data.is_null() {
        unsafe {
            let bytes = SysStringByteLen(data);
            dealloc(data.cast::<u8>().sub(4), bstr_layout(bytes));
        }
    }
}

#[repr(C)]
pub struct Variant {
    kind: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

fn is_scalar(kind: u16) -> bool {
    matches!(kind, 0..=8 | 10..=11 | 14 | 16..=23) || kind & 0x4000 != 0 // VT_BYREF does not own its data.
}

pub(super) unsafe fn reference_interface(object: usize, slot: usize) {
    if object != 0 {
        let table = unsafe { (object as *const *const usize).read() };
        let method = unsafe { table.add(slot).read() };
        unsafe { crate::user32::call_guest_win64(method, object, 0, 0, 0) };
    }
}

pub unsafe extern "win64" fn VariantClear(variant: *mut Variant) -> i32 {
    if variant.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let kind = unsafe { ptr::addr_of!((*variant).kind).read() };
    #[cfg(target_os = "linux")]
    if kind & 0x6000 == 0x2000 {
        let array = unsafe { ptr::addr_of!((*variant).value[0]).read() };
        let result = unsafe { super::automation_array::SafeArrayDestroy(array as *mut _) };
        if result == 0 {
            unsafe { variant.write_bytes(0, 1) };
        }
        return result;
    }
    if kind == 8 {
        unsafe { SysFreeString(ptr::addr_of!((*variant).value[0]).read() as *mut u16) };
    } else if matches!(kind, 9 | 13) {
        let object = unsafe { ptr::addr_of!((*variant).value[0]).read() };
        unsafe {
            variant.write_bytes(0, 1);
            reference_interface(object, 2);
        }
        return 0;
    } else if !is_scalar(kind) {
        return 0x8002_0008u32 as i32; // DISP_E_BADVARTYPE
    }
    unsafe { variant.write_bytes(0, 1) };
    0
}

pub unsafe extern "win64" fn VariantCopy(dest: *mut Variant, src: *const Variant) -> i32 {
    if dest.is_null() || src.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if std::ptr::eq(dest, src) {
        return 0;
    }
    let kind = unsafe { ptr::addr_of!((*src).kind).read() };
    let is_array = cfg!(target_os = "linux") && kind & 0x6000 == 0x2000;
    let is_interface = matches!(kind, 9 | 13);
    if !is_scalar(kind) && !is_array && !is_interface {
        return 0x8002_0008u32 as i32;
    }
    let result = unsafe { VariantClear(dest) };
    if result != 0 {
        return result;
    }
    #[cfg(target_os = "linux")]
    if is_array {
        let array = unsafe { ptr::addr_of!((*src).value[0]).read() };
        let mut copy = ptr::null_mut();
        let result = unsafe { super::automation_array::SafeArrayCopy(array as *const _, &mut copy) };
        if result == 0 {
            unsafe {
                ptr::addr_of_mut!((*dest).kind).write(kind);
                ptr::addr_of_mut!((*dest).value[0]).write(copy as usize);
            }
        }
        return result;
    }
    if is_interface {
        let object = unsafe { ptr::addr_of!((*src).value[0]).read() };
        unsafe { reference_interface(object, 1) };
    }
    if kind == 8 {
        let string = unsafe { ptr::addr_of!((*src).value[0]).read() } as *const u16;
        if !string.is_null() {
            let copy = unsafe { SysAllocStringByteLen(string.cast(), SysStringByteLen(string)) };
            if copy.is_null() {
                return 0x8007_000Eu32 as i32; // E_OUTOFMEMORY
            }
            unsafe {
                ptr::addr_of_mut!((*dest).kind).write(kind);
                ptr::addr_of_mut!((*dest).value[0]).write(copy as usize);
            }
            return 0;
        }
    }
    unsafe { ptr::copy_nonoverlapping(src, dest, 1) };
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn LoadRegTypeLib(
    guid: *const u8,
    _major: u16,
    _minor: u16,
    _locale: u32,
    library: *mut usize,
) -> i32 {
    if guid.is_null() || library.is_null() {
        return 0x8007_0057_u32 as i32; // E_INVALIDARG
    }
    unsafe { library.write_unaligned(0) };
    // Mead's automation layer does not currently register any system type libraries.
    0x8002_801d_u32 as i32 // TYPE_E_LIBNOTREGISTERED
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn VariantInit(variant: *mut Variant) {
    if !variant.is_null() {
        unsafe { variant.write_bytes(0, 1) };
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn VarBstrCmp(
    left: *const u16,
    right: *const u16,
    _locale: u32,
    flags: u32,
) -> i32 {
    if flags & !1 != 0 {
        return 0x8007_0057_u32 as i32; // E_INVALIDARG
    }
    let ordering = unsafe {
        crate::kernel32::CompareStringOrdinal(
            left,
            SysStringLen(left) as i32,
            right,
            SysStringLen(right) as i32,
            (flags & 1) as i32,
        )
    };
    ordering - 1
}
