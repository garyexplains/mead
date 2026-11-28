//! WinRT device identity and native DXGI interop.

use super::{Guid, d3d11::DXGI_DEVICE};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU32, Ordering},
};

const POINTER: i32 = 0x8000_4003u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const CLOSED: i32 = 0x8000_0013u32 as i32;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const INSPECTABLE: u128 = 0x901e1065aad75a9c4c6ab12daf86e2e0;
const DIRECT3D_DEVICE: u128 = 0x70c69b3dae9e3e9d46508d5fa37624ab;
const DXGI_ACCESS: u128 = 0xc1d357f49586d1b84ee33df2a9b3d012;
const CLOSABLE: u128 = 0x9ea94eae5bd7bb8340267fa430d5a829;
const DXGI_DEVICE3: Guid = Guid(
    0x6007896c,
    0x3244,
    0x4afd,
    [0xbf, 0x18, 0xa6, 0xd3, 0xbe, 0xda, 0x50, 0x23],
);

struct Table<const N: usize>([*const (); N]);
// Immutable tables of Win64 function pointers.
unsafe impl<const N: usize> Sync for Table<N> {}

static DEVICE: Table<7> = Table([
    query as _,
    add_ref as _,
    release as _,
    get_iids as _,
    class_name as _,
    trust_level as _,
    trim as _,
]);
static ACCESS: Table<4> = Table([query as _, add_ref as _, release as _, get_interface as _]);
static CLOSE: Table<7> = Table([
    query as _,
    add_ref as _,
    release as _,
    get_iids as _,
    class_name as _,
    trust_level as _,
    close as _,
]);

#[repr(C)]
struct Interface {
    table: *const *const (),
    owner: *mut Wrapper,
}

struct Wrapper {
    device: Interface,
    access: Interface,
    close: Interface,
    references: AtomicU32,
    native: Mutex<Option<Arc<NativeDevice>>>,
}

struct NativeDevice(usize);

unsafe fn method(object: usize, slot: usize) -> usize {
    unsafe { (*(object as *const *const usize)).add(slot).read() }
}

unsafe fn native_query(object: usize, iid: *const u128, output: *mut usize) -> i32 {
    let call: unsafe extern "win64" fn(usize, *const u128, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(object, 0)) };
    unsafe { call(object, iid, output) }
}

impl Drop for NativeDevice {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(method(self.0, 2)) };
        unsafe { release(self.0) };
    }
}

pub unsafe extern "win64" fn CreateDirect3D11DeviceFromDXGIDevice(
    dxgi: usize,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if dxgi == 0 {
        return POINTER;
    }
    let mut native = 0;
    let status = unsafe { native_query(dxgi, (&DXGI_DEVICE as *const Guid).cast(), &mut native) };
    if status < 0 || native == 0 {
        return if status < 0 { status } else { NO_INTERFACE };
    }
    let mut object = Box::new(Wrapper {
        device: Interface {
            table: DEVICE.0.as_ptr(),
            owner: std::ptr::null_mut(),
        },
        access: Interface {
            table: ACCESS.0.as_ptr(),
            owner: std::ptr::null_mut(),
        },
        close: Interface {
            table: CLOSE.0.as_ptr(),
            owner: std::ptr::null_mut(),
        },
        references: AtomicU32::new(1),
        native: Mutex::new(Some(Arc::new(NativeDevice(native)))),
    });
    let owner = &mut *object as *mut Wrapper;
    object.device.owner = owner;
    object.access.owner = owner;
    object.close.owner = owner;
    let object = Box::into_raw(object);
    unsafe { output.write_unaligned((&raw mut (*object).device) as usize) };
    0
}

unsafe extern "win64" fn query(this: &Interface, iid: *const u128, output: *mut usize) -> i32 {
    if iid.is_null() || output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let owner = unsafe { &*this.owner };
    let result = match unsafe { iid.read_unaligned() } {
        UNKNOWN | INSPECTABLE | DIRECT3D_DEVICE => &owner.device,
        DXGI_ACCESS => &owner.access,
        CLOSABLE => &owner.close,
        _ => return NO_INTERFACE,
    };
    add_ref(this);
    unsafe { output.write_unaligned(result as *const Interface as usize) };
    0
}

extern "win64" fn add_ref(this: &Interface) -> u32 {
    unsafe { (*this.owner).references.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "win64" fn release(this: *const Interface) -> u32 {
    let owner = unsafe { (*this).owner };
    let count = unsafe { (*owner).references.fetch_sub(1, Ordering::AcqRel) - 1 };
    if count == 0 {
        drop(unsafe { Box::from_raw(owner) });
    }
    count
}

unsafe extern "win64" fn get_iids(_: &Interface, count: *mut u32, output: *mut *mut u128) -> i32 {
    if count.is_null() || output.is_null() {
        return POINTER;
    }
    unsafe {
        count.write_unaligned(0);
        output.write_unaligned(std::ptr::null_mut());
    }
    let iids = [DIRECT3D_DEVICE, CLOSABLE];
    let destination = crate::ole::CoTaskMemAlloc(std::mem::size_of_val(&iids)) as *mut u128;
    if destination.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        destination.cast::<[u128; 2]>().write_unaligned(iids);
        count.write_unaligned(iids.len() as u32);
        output.write_unaligned(destination);
    }
    0
}

unsafe extern "win64" fn class_name(_: &Interface, output: *mut usize) -> i32 {
    let name: Vec<_> = "Windows.Graphics.DirectX.Direct3D11.Direct3DDevice"
        .encode_utf16()
        .collect();
    unsafe { crate::ole::WindowsCreateString(name.as_ptr(), name.len() as u32, output) }
}

unsafe extern "win64" fn trust_level(_: &Interface, output: *mut i32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) }; // BaseTrust
    0
}

unsafe extern "win64" fn close(this: &Interface) -> i32 {
    let native = unsafe { (*this.owner).native.lock().unwrap().take() };
    drop(native);
    0
}

unsafe extern "win64" fn get_interface(
    this: &Interface,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if iid.is_null() || output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let native = unsafe { (*this.owner).native.lock().unwrap().clone() };
    let Some(native) = native else { return CLOSED };
    unsafe { native_query(native.0, iid, output) }
}

unsafe extern "win64" fn trim(this: &Interface) -> i32 {
    let mut trim_device = 0;
    let status = unsafe {
        get_interface(
            this,
            (&DXGI_DEVICE3 as *const Guid).cast(),
            &mut trim_device,
        )
    };
    if status == NO_INTERFACE {
        return 0; // There is no native Trim operation on this device.
    }
    if status < 0 || trim_device == 0 {
        return if status < 0 { status } else { NO_INTERFACE };
    }
    let target = NativeDevice(trim_device);
    let call: unsafe extern "win64" fn(usize) =
        unsafe { std::mem::transmute(method(target.0, 17)) };
    unsafe { call(target.0) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct FakeDxgi {
        table: *const *const (),
        references: AtomicU32,
    }

    unsafe extern "win64" fn fake_query(
        this: &FakeDxgi,
        iid: *const Guid,
        output: *mut usize,
    ) -> i32 {
        if unsafe { iid.read_unaligned() } != DXGI_DEVICE {
            return NO_INTERFACE;
        }
        this.references.fetch_add(1, Ordering::Relaxed);
        unsafe { output.write_unaligned(this as *const FakeDxgi as usize) };
        0
    }

    extern "win64" fn fake_release(this: &FakeDxgi) -> u32 {
        this.references.fetch_sub(1, Ordering::Relaxed) - 1
    }

    #[test]
    fn winrt_d3d11_wrapper_preserves_dxgi_identity_and_closes_once() {
        let table = [
            fake_query as *const (),
            std::ptr::null(),
            fake_release as *const (),
        ];
        let native = FakeDxgi {
            table: table.as_ptr(),
            references: AtomicU32::new(1),
        };
        let raw = &native as *const FakeDxgi as usize;
        let mut device = 0;
        let mut access = 0;
        let mut closable = 0;
        let mut dxgi = 0;
        let mut identity = 0;
        unsafe {
            assert_eq!(CreateDirect3D11DeviceFromDXGIDevice(raw, &mut device), 0);
            assert_eq!(native.references.load(Ordering::Relaxed), 2);
            assert_eq!(
                query(&*(device as *const Interface), &DXGI_ACCESS, &mut access),
                0
            );
            assert_eq!(
                query(&*(access as *const Interface), &UNKNOWN, &mut identity),
                0
            );
            assert_eq!(identity, device);
            assert_eq!(release(identity as *const Interface), 2);
            assert_eq!(
                get_interface(
                    &*(access as *const Interface),
                    (&DXGI_DEVICE as *const Guid).cast(),
                    &mut dxgi
                ),
                0
            );
            assert_eq!(dxgi, raw);
            drop(NativeDevice(dxgi));
            assert_eq!(
                query(&*(device as *const Interface), &CLOSABLE, &mut closable),
                0
            );
            assert_eq!(close(&*(closable as *const Interface)), 0);
            assert_eq!(close(&*(closable as *const Interface)), 0);
            assert_eq!(native.references.load(Ordering::Relaxed), 1);
            assert_eq!(trim(&*(device as *const Interface)), CLOSED);
            assert_eq!(release(closable as *const Interface), 2);
            assert_eq!(release(access as *const Interface), 1);
            assert_eq!(release(device as *const Interface), 0);
        }
    }
}
