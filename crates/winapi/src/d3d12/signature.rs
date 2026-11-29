//! D3D12 indirect command signatures used by wgpu during device creation.
use super::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, Guid, Object, State, descriptors, output, query,
};
use std::sync::Arc;

const SIGNATURE: Guid = Guid(
    0xc36a797c,
    0xec80,
    0x4f0a,
    [0x89, 0x85, 0xa7, 0xb2, 0x47, 0x50, 0x82, 0xd1],
);

#[repr(C)]
pub(super) struct Desc {
    stride: u32,
    count: u32,
    arguments: *const Argument,
    node: u32,
}

#[repr(C)]
struct Argument {
    kind: u32,
    parameters: std::mem::MaybeUninit<[u32; 3]>,
}

pub(super) struct Signature {
    device: Arc<Object>,
    kind: u32,
    stride: u32,
    constants: Option<(Arc<Object>, [u32; 3])>,
}

pub(super) fn supports(iid: &Guid) -> bool {
    [
        SIGNATURE,
        descriptors::OBJECT,
        descriptors::CHILD,
        descriptors::PAGEABLE,
    ]
    .contains(iid)
}

pub(super) unsafe extern "win64" fn create(
    this: *const Object,
    desc: *const Desc,
    root: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write(std::ptr::null()) };
    }
    let (Some(desc), Some(iid)) = (unsafe { desc.as_ref() }, unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if *iid != super::UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    if desc.count == 0 || desc.arguments.is_null() || desc.node > 1 {
        return E_INVALIDARG;
    }
    let constants = match desc.count {
        1 if root.is_null() => None,
        2 if !root.is_null() && unsafe { (*desc.arguments).kind } == 5 => {
            if unsafe { (*root).vtable } != super::root_signature_vtable().as_ptr() as usize {
                return E_INVALIDARG;
            }
            let State::RootSignature(layout) = (unsafe { &(*root).state }) else {
                unreachable!();
            };
            let parameters = unsafe { (*desc.arguments).parameters.assume_init() };
            let [index, offset, count] = parameters;
            if !std::ptr::eq(Arc::as_ptr(&layout.device), this)
                || count == 0
                || layout
                    .tables
                    .get(index as usize)
                    .and_then(|table| table.constants)
                    .is_none_or(|[_, _, words]| {
                        offset.checked_add(count).is_none_or(|end| end > words)
                    })
            {
                return E_INVALIDARG;
            }
            Some((
                unsafe {
                    Arc::increment_strong_count(root);
                    Arc::from_raw(root)
                },
                parameters,
            ))
        }
        _ => return E_NOTIMPL,
    };
    let kind = unsafe { (*desc.arguments.add((desc.count - 1) as usize)).kind };
    let required = match kind {
        0 => 16,      // DRAW
        1 => 20,      // DRAW_INDEXED
        2 | 10 => 12, // DISPATCH or DISPATCH_MESH
        _ => return E_INVALIDARG,
    };
    super::trace!(format_args!(
        "D3D12 CreateCommandSignature(kind={kind}, stride={})",
        desc.stride
    ));
    let required = required + constants.as_ref().map_or(0, |(_, args)| args[2] * 4);
    if desc.stride < required || desc.stride % 4 != 0 {
        return E_INVALIDARG;
    }
    if out.is_null() {
        return 1;
    }
    let device = unsafe {
        Arc::increment_strong_count(this);
        Arc::from_raw(this)
    };
    let signature = Signature {
        device,
        kind,
        stride: desc.stride,
        constants,
    };
    unsafe { out.write(Object::new_ptr(State::CommandSignature(signature))) };
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::CommandSignature(signature) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    unsafe { query(Arc::as_ptr(&signature.device), iid, out) }
}

pub(super) unsafe fn trace_execution(signature: *const Object) {
    if signature.is_null()
        || unsafe { signature.cast::<usize>().read() }
            != super::command_signature_vtable().as_ptr() as usize
    {
        return;
    }
    if let State::CommandSignature(signature) = unsafe { &(*signature).state } {
        super::trace!(format_args!(
            "D3D12 ExecuteIndirect unsupported (kind={}, stride={}, constants={:?})",
            signature.kind,
            signature.stride,
            signature.constants.as_ref().map(|(_, args)| args)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_the_indirect_signatures_wgpu_uses_at_startup() {
        unsafe {
            let mut device = std::ptr::null();
            let result = super::super::D3D12CreateDevice(
                std::ptr::null(),
                0xb000,
                &super::super::DEVICE,
                &mut device,
            );
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let vtable = (*device).vtable as *const usize;
            type Create = unsafe extern "win64" fn(
                *const Object,
                *const Desc,
                *const Object,
                *const Guid,
                *mut *const Object,
            ) -> i32;
            let create: Create = std::mem::transmute(vtable.add(41).read());
            for (kind, stride) in [(0, 16), (1, 20), (2, 12), (10, 12)] {
                let argument = Argument {
                    kind,
                    parameters: std::mem::MaybeUninit::uninit(),
                };
                let mut desc = Desc {
                    stride,
                    count: 1,
                    arguments: &argument,
                    node: 0,
                };
                let mut signature = std::ptr::null();
                assert_eq!(
                    create(device, &desc, std::ptr::null(), &SIGNATURE, &mut signature),
                    0
                );
                assert!(!signature.is_null());
                let mut parent = std::ptr::null();
                assert_eq!(get_device(signature, &super::super::DEVICE, &mut parent), 0);
                assert_eq!(parent, device);
                assert_eq!(super::super::release(parent), 2);
                assert_eq!(super::super::release(signature), 0);
                desc.stride -= 4;
                assert_eq!(
                    create(device, &desc, std::ptr::null(), &SIGNATURE, &mut signature),
                    E_INVALIDARG
                );
                assert!(signature.is_null());
            }
            assert_eq!(super::super::release(device), 0);
        }
    }
}
