//! DXGI surfaces backed by single-subresource D3D11 textures.

use super::*;

pub(super) const SURFACE: Guid = Guid(
    0xcafcb56c,
    0x6ac3,
    0x4889,
    [0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec],
);
pub(super) const SUBOBJECT: Guid = Guid(
    0x3d3e0379,
    0xf9de,
    0x4d58,
    [0xbb, 0x6c, 0x18, 0xd6, 0x29, 0x92, 0xf1, 0xa6],
);

pub(super) const DXGI_RESOURCE: Guid = Guid(
    0x035f3ab4,
    0x482e,
    0x4e50,
    [0xb4, 0x1f, 0x8a, 0x7f, 0x8b, 0xd8, 0x96, 0x0b],
);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Desc {
    width: u32,
    height: u32,
    format: u32,
    samples: u32,
    quality: u32,
}

#[repr(C)]
struct MappedRect {
    pitch: i32,
    bits: *mut u8,
}

type Surface = *const usize;

pub(super) unsafe fn from_interface<const RESOURCE: bool>(this: *const Surface) -> *mut Texture2d {
    let offset = if RESOURCE {
        std::mem::offset_of!(Texture2d, dxgi_resource)
    } else {
        std::mem::offset_of!(Texture2d, surface)
    };
    unsafe { this.cast::<u8>().sub(offset).cast_mut().cast() }
}

pub(super) unsafe extern "win64" fn create(
    this: *const Interface,
    desc: *const Desc,
    count: u32,
    usage: u32,
    shared: *const usize,
    out: *mut usize,
) -> i32 {
    if out.is_null() || count == 0 || desc.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_bytes(0, count as usize) };
    if !shared.is_null() || usage & !(0x430 | 0xf) != 0 {
        return DXGI_UNSUPPORTED;
    }
    let desc = unsafe { desc.read_unaligned() };
    let bind = ((usage & 0x10) >> 1) | (usage & 0x20) | ((usage & 0x400) >> 3);
    let (mode, cpu_access) = match usage & 0xf {
        0 => (USAGE_DEFAULT, 0),
        1 if bind == 8 => (USAGE_DYNAMIC, CPU_WRITE),
        2 | 3 if bind == 0 => (USAGE_STAGING, CPU_READ | CPU_WRITE),
        _ => return E_INVALIDARG,
    };
    let texture_desc = Texture2dDesc {
        width: desc.width,
        height: desc.height,
        mips: 1,
        array_size: 1,
        format: desc.format,
        samples: desc.samples,
        quality: desc.quality,
        usage: mode,
        bind,
        cpu_access,
        misc: 0,
    };
    for index in 0..count as usize {
        let mut texture = 0;
        let status = unsafe { create_texture2d(this, &texture_desc, ptr::null(), &mut texture) };
        if status != 0 {
            for slot in 0..index {
                let surface = unsafe { out.add(slot).replace(0) };
                unsafe { release_surface::<false>(surface as *const Surface) };
            }
            return status;
        }
        unsafe {
            out.add(index)
                .write(ptr::addr_of!((*(texture as *const Texture2d)).surface) as usize)
        };
    }
    0
}

unsafe extern "win64" fn query_surface<const RESOURCE: bool>(
    this: *const Surface,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    unsafe { texture_query(&*from_interface::<RESOURCE>(this), iid, out) }
}

unsafe extern "win64" fn add_ref_surface<const RESOURCE: bool>(this: *const Surface) -> u32 {
    unsafe { texture_add_ref(&*from_interface::<RESOURCE>(this)) }
}

unsafe extern "win64" fn release_surface<const RESOURCE: bool>(this: *const Surface) -> u32 {
    unsafe { texture_release(from_interface::<RESOURCE>(this)) }
}

private_data_methods!(
    get_data,
    set_data,
    set_interface,
    Surface,
    this,
    (*from_interface::<false>(this)).private_data
);

unsafe extern "win64" fn device<const RESOURCE: bool>(
    this: *const Surface,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    unsafe { query(&(*(*from_interface::<RESOURCE>(this)).owner).dxgi, iid, out) }
}

unsafe extern "win64" fn description(this: *const Surface, out: *mut Desc) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let desc = unsafe { &(*from_interface::<false>(this)).desc };
    unsafe {
        out.write_unaligned(Desc {
            width: desc.width,
            height: desc.height,
            format: desc.format,
            samples: desc.samples,
            quality: desc.quality,
        });
    }
    0
}

unsafe extern "win64" fn map_surface(
    this: *const Surface,
    out: *mut MappedRect,
    flags: u32,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        out.write_unaligned(MappedRect {
            pitch: 0,
            bits: ptr::null_mut(),
        })
    };
    let kind = match flags {
        1..=3 => flags,
        6 => 4,
        _ => return E_INVALIDARG,
    };
    let texture = unsafe { &*from_interface::<false>(this) };
    let reason = unsafe { get_device_removed_reason(&(*texture.owner).device) };
    if reason != 0 {
        return reason;
    }
    match map_texture(texture, 0, kind, 0) {
        Ok(mapped) => {
            unsafe {
                out.write_unaligned(MappedRect {
                    pitch: mapped.row_pitch as i32,
                    bits: mapped.data.cast(),
                })
            };
            0
        }
        Err(error) => error,
    }
}

unsafe extern "win64" fn unmap_surface(this: *const Surface) -> i32 {
    let texture = unsafe { &*from_interface::<false>(this) };
    let device = unsafe { &*texture.owner };
    let _queue = device.staging_access.lock().unwrap();
    let Some(mapping) = texture.mappings.lock().unwrap().remove(&0) else {
        return 0x887a_0001u32 as i32; // DXGI_ERROR_INVALID_CALL
    };
    if device.native.is_lost() {
        return host::Device::REMOVED;
    }
    if mapping.write {
        return transfer_texture_mapping(texture, &mapping, true)
            .err()
            .unwrap_or(0);
    }
    0
}

pub(super) static TABLE: LazyLock<[usize; 11]> = LazyLock::new(|| {
    table(&[
        (0, query_surface::<false> as _),
        (1, add_ref_surface::<false> as _),
        (2, release_surface::<false> as _),
        (3, set_data as _),
        (4, set_interface as _),
        (5, get_data as _),
        (6, device::<false> as _),
        (7, device::<false> as _),
        (8, description as _),
        (9, map_surface as _),
        (10, unmap_surface as _),
    ])
});

private_data_methods!(
    resource_get_data,
    resource_set_data,
    resource_set_interface,
    Surface,
    this,
    (*from_interface::<true>(this)).private_data
);

unsafe extern "win64" fn shared_handle(_: *const Surface, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    0x887a_0001u32 as i32 // DXGI_ERROR_INVALID_CALL for a nonshared texture.
}

fn bind_usage(bind: u32) -> u32 {
    ((bind & 8) << 1) | (bind & 0x20) | ((bind & 0x80) << 3)
}

unsafe extern "win64" fn usage(this: *const Surface, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let bind = unsafe { (*from_interface::<true>(this)).desc.bind };
    let value = bind_usage(bind);
    unsafe { out.write_unaligned(value) };
    0
}

unsafe extern "win64" fn set_eviction_priority(this: *const Surface, priority: u32) -> i32 {
    texture_set_priority(unsafe { &*from_interface::<true>(this) }, priority);
    0
}

unsafe extern "win64" fn eviction_priority(this: *const Surface, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let priority = texture_priority(unsafe { &*from_interface::<true>(this) });
    unsafe { out.write_unaligned(priority) };
    0
}

pub(super) static RESOURCE_TABLE: LazyLock<[usize; 12]> = LazyLock::new(|| {
    table(&[
        (0, query_surface::<true> as _),
        (1, add_ref_surface::<true> as _),
        (2, release_surface::<true> as _),
        (3, resource_set_data as _),
        (4, resource_set_interface as _),
        (5, resource_get_data as _),
        (6, device::<true> as _),
        (7, device::<true> as _),
        (8, shared_handle as _),
        (9, usage as _),
        (10, set_eviction_priority as _),
        (11, eviction_priority as _),
    ])
});

pub(super) unsafe fn from_buffer_resource(this: *const Surface) -> *const Buffer {
    unsafe {
        this.cast::<u8>()
            .sub(std::mem::offset_of!(Buffer, dxgi_resource))
            .cast()
    }
}

unsafe extern "win64" fn query_buffer(
    this: *const Surface,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    unsafe { buffer_query(from_buffer_resource(this), iid, out) }
}

unsafe extern "win64" fn add_ref_buffer(this: *const Surface) -> u32 {
    unsafe { buffer_add_ref(from_buffer_resource(this)) }
}

unsafe extern "win64" fn release_buffer(this: *const Surface) -> u32 {
    unsafe { buffer_release(from_buffer_resource(this).cast_mut()) }
}

private_data_methods!(
    buffer_resource_get,
    buffer_resource_set,
    buffer_resource_set_interface,
    Surface,
    this,
    (*from_buffer_resource(this)).private_data
);

unsafe extern "win64" fn buffer_device(
    this: *const Surface,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    unsafe { query(&(*(*from_buffer_resource(this)).owner).dxgi, iid, out) }
}

unsafe extern "win64" fn buffer_usage(this: *const Surface, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(bind_usage((*from_buffer_resource(this)).desc.bind)) };
    0
}

unsafe extern "win64" fn set_buffer_priority(this: *const Surface, priority: u32) -> i32 {
    unsafe { super::set_eviction_priority(from_buffer_resource(this), priority) };
    0
}

unsafe extern "win64" fn buffer_priority(this: *const Surface, out: *mut u32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(get_eviction_priority(from_buffer_resource(this))) };
    0
}

pub(super) static BUFFER_RESOURCE_TABLE: LazyLock<[usize; 12]> = LazyLock::new(|| {
    table(&[
        (0, query_buffer as _),
        (1, add_ref_buffer as _),
        (2, release_buffer as _),
        (3, buffer_resource_set as _),
        (4, buffer_resource_set_interface as _),
        (5, buffer_resource_get as _),
        (6, buffer_device as _),
        (7, buffer_device as _),
        (8, shared_handle as _),
        (9, buffer_usage as _),
        (10, set_buffer_priority as _),
        (11, buffer_priority as _),
    ])
});

#[test]
fn d3d11_dxgi_surface_maps_pixels_and_shares_texture_identity() {
    unsafe {
        let mut device_address = 0;
        let status = D3D11CreateDevice(
            ptr::null(),
            5,
            0,
            0,
            ptr::null(),
            0,
            7,
            &mut device_address,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
            return;
        }
        assert_eq!(status, 0);
        let device = device_address as *const Interface;
        let mut dxgi = 0;
        assert_eq!(query(device, &DXGI_DEVICE, &mut dxgi), 0);
        let create: unsafe extern "win64" fn(
            *const Interface,
            *const Desc,
            u32,
            u32,
            *const usize,
            *mut usize,
        ) -> i32 = std::mem::transmute(DXGI_TABLE[8]);
        let desc = Desc {
            width: 2,
            height: 3,
            format: 28,
            samples: 1,
            quality: 0,
        };
        let mut addresses = [0; 2];
        assert_eq!(
            create(
                dxgi as *const Interface,
                &desc,
                2,
                2,
                ptr::null(),
                addresses.as_mut_ptr()
            ),
            0
        );
        assert_ne!(addresses[0], addresses[1]);
        let surface = addresses[0] as *const Surface;
        let mut texture = 0;
        assert_eq!(
            query_surface::<false>(surface, &TEXTURE_2D, &mut texture),
            0
        );
        let mut identity = 0;
        assert_eq!(query_surface::<false>(surface, &UNKNOWN, &mut identity), 0);
        let mut resource = 0;
        assert_eq!(
            query_surface::<false>(surface, &DXGI_RESOURCE, &mut resource),
            0
        );
        let resource_interface = resource as *const Surface;
        let mut value = u32::MAX;
        assert_eq!(usage(resource_interface, &mut value), 0);
        assert_eq!(value, 0); // No bind flags on a staging texture.
        assert_eq!(set_eviction_priority(resource_interface, 0xa000_0000), 0);
        assert_eq!(
            texture_priority(&*(texture as *const Texture2d)),
            0xa000_0000
        );
        let mut handle = usize::MAX;
        assert_ne!(shared_handle(resource_interface, &mut handle), 0);
        assert_eq!(handle, 0);
        let mut residency = [0; 2];
        let dxgi_device = dxgi as *const Interface;
        assert_eq!(
            query_resource_residency(
                dxgi_device,
                [texture, resource].as_ptr(),
                residency.as_mut_ptr(),
                2
            ),
            0,
        );
        assert_eq!(residency[0], residency[1]);
        assert!(matches!(residency[0], 1 | 2));
        let before = residency;
        assert_eq!(
            query_resource_residency(
                dxgi_device,
                [texture, 0].as_ptr(),
                residency.as_mut_ptr(),
                2
            ),
            E_INVALIDARG,
        );
        assert_eq!(residency, before);
        assert_eq!(release_surface::<true>(resource_interface), 3);
        assert_eq!(identity, texture);
        assert_eq!(texture_release(identity as *mut Texture2d), 2);
        assert_eq!(texture_release(texture as *mut Texture2d), 1);
        let mut mapped = MappedRect {
            pitch: 0,
            bits: ptr::null_mut(),
        };
        assert_eq!(map_surface(surface, &mut mapped, 2), 0);
        assert_eq!(mapped.pitch, 8);
        mapped.bits.write(0x37);
        assert_eq!(unmap_surface(surface), 0);
        assert_eq!(map_surface(surface, &mut mapped, 1), 0);
        assert_eq!(mapped.bits.read(), 0x37);
        assert_eq!(unmap_surface(surface), 0);
        let mut buffer = 0;
        let buffer_desc = BufferDesc {
            bytes: 16,
            usage: 0,
            bind: 1,
            cpu: 0,
            misc: 0,
            stride: 0,
        };
        assert_eq!(
            create_buffer(device, &buffer_desc, ptr::null(), &mut buffer),
            0
        );
        let mut buffer_resource = 0;
        assert_eq!(
            buffer_query(
                buffer as *const Buffer,
                &DXGI_RESOURCE,
                &mut buffer_resource
            ),
            0
        );
        let buffer_interface = buffer_resource as *const Surface;
        assert_eq!(buffer_usage(buffer_interface, &mut value), 0);
        assert_eq!(value, 0); // Vertex binding has no DXGI usage flag.
        assert_eq!(set_buffer_priority(buffer_interface, 0xa000_0000), 0);
        assert_eq!(get_eviction_priority(buffer as *const Buffer), 0xa000_0000);
        assert_eq!(query_buffer(buffer_interface, &UNKNOWN, &mut identity), 0);
        assert_eq!(identity, buffer);
        assert_eq!(
            query_resource_residency(
                dxgi_device,
                [buffer_resource].as_ptr(),
                residency.as_mut_ptr(),
                1
            ),
            0,
        );
        assert_eq!(buffer_release(buffer as *mut Buffer), 2);
        assert_eq!(buffer_release(buffer as *mut Buffer), 1);
        assert_eq!(release_buffer(buffer_interface), 0);
        for address in addresses {
            assert_eq!(release_surface::<false>(address as *const Surface), 0);
        }
        assert_eq!(release(dxgi as *const Interface), 1);
        assert_eq!(release(device), 0);
    }
}
