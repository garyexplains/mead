//! Vulkan two-dimensional textures and image views.
use super::{
    Device, Handle,
    buffer::{HeapMemory, Requirements},
};
use crate::d3d12::resource::Desc;
use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::c_void,
    ptr,
    sync::{Arc, OnceLock},
};

type Destroy = unsafe extern "C" fn(Handle, Handle, *const c_void);
struct Api {
    format_properties: unsafe extern "C" fn(Handle, u32, *mut [u32; 3]),
    properties: unsafe extern "C" fn(Handle, u32, u32, u32, u32, u32, *mut FormatProperties) -> i32,
    create: unsafe extern "C" fn(Handle, *const ImageInfo, *const c_void, *mut Handle) -> i32,
    destroy: Destroy,
    requirements: unsafe extern "C" fn(Handle, Handle, *mut Requirements),
    bind: unsafe extern "C" fn(Handle, Handle, Handle, u64) -> i32,
    create_view: unsafe extern "C" fn(Handle, *const ViewInfo, *const c_void, *mut Handle) -> i32,
    destroy_view: Destroy,
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let library = HostLibrary::load("libvulkan.so.1")?;
        macro_rules! load {
            ($name:literal) => {
                unsafe { std::mem::transmute(library.symbol($name)?) }
            };
        }
        Some(Api {
            format_properties: load!("vkGetPhysicalDeviceFormatProperties"),
            properties: load!("vkGetPhysicalDeviceImageFormatProperties"),
            create: load!("vkCreateImage"),
            destroy: load!("vkDestroyImage"),
            requirements: load!("vkGetImageMemoryRequirements"),
            bind: load!("vkBindImageMemory"),
            create_view: load!("vkCreateImageView"),
            destroy_view: load!("vkDestroyImageView"),
        })
    })
    .as_ref()
}

#[repr(C)]
#[derive(Default)]
struct FormatProperties {
    extent: [u32; 3],
    mips: u32,
    layers: u32,
    samples: u32,
    size: u64,
}

#[repr(C)]
struct ImageInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    image_type: u32,
    format: u32,
    extent: [u32; 3],
    mips: u32,
    layers: u32,
    samples: u32,
    tiling: u32,
    usage: u32,
    sharing: u32,
    family_count: u32,
    families: *const u32,
    initial_layout: u32,
}

#[repr(C)]
struct ViewInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    image: Handle,
    view_type: u32,
    format: u32,
    components: [u32; 4],
    range: [u32; 5],
}

pub(in crate::d3d12) struct Image {
    api: &'static Api,
    device: Handle,
    pub handle: Handle,
    memory: Option<Arc<HeapMemory>>,
    format: u32,
}

pub(in crate::d3d12) fn vk_format(dxgi: u32) -> Option<u32> {
    Some(match dxgi {
        10 => 97,  // R16G16B16A16_FLOAT
        28 => 37,  // R8G8B8A8_UNORM
        29 => 43,  // R8G8B8A8_UNORM_SRGB
        41 => 100, // R32_FLOAT
        49 => 16,  // R8G8_UNORM
        61 => 9,   // R8_UNORM
        87 => 44,  // B8G8R8A8_UNORM
        91 => 50,  // B8G8R8A8_UNORM_SRGB
        _ => return None,
    })
}

pub(in crate::d3d12) fn format_support(physical: Handle, dxgi: u32) -> (u32, u32) {
    let Some((api, format)) = api().zip(vk_format(dxgi)) else {
        return (0, 0);
    };
    let mut native = [0; 3];
    unsafe { (api.format_properties)(physical, format, &mut native) };
    let optimal = native[1];
    let mut support = 0;
    let mut extra = 0;
    if optimal & 1 != 0 {
        support |= 0x20 | 0x100 | 0x1000; // TEXTURE2D, SHADER_LOAD, MIP
    }
    if optimal & 0x1000 != 0 {
        support |= 0x200; // SHADER_SAMPLE (linear filtering)
    }
    if optimal & 0x80 != 0 {
        support |= 0x20 | 0x4000; // TEXTURE2D, RENDER_TARGET
    }
    if optimal & 0x100 != 0 {
        support |= 0x8000; // BLENDABLE
    }
    if optimal & 2 != 0 {
        support |= 0x20 | 0x02000000; // TEXTURE2D, TYPED_UNORDERED_ACCESS_VIEW
        extra |= 0xc0; // UAV_TYPED_LOAD | UAV_TYPED_STORE
    }
    if matches!(dxgi, 28 | 87) && support & 0x4000 != 0 {
        support |= 0x80000; // DISPLAY
    }
    (support, extra)
}

pub(in crate::d3d12) fn pixel_size(dxgi: u32) -> Option<u32> {
    Some(match dxgi {
        10 => 8,
        28 | 29 | 41 | 87 | 91 => 4,
        49 => 2,
        61 => 1,
        _ => return None,
    })
}

impl Image {
    fn unbound(
        device: &Device,
        physical: Handle,
        desc: &Desc,
        alias: bool,
    ) -> Option<(Self, Requirements)> {
        let api = api()?;
        let extent = [u32::try_from(desc.width).ok()?, desc.height, 1];
        let format = vk_format(desc.format)?;
        // Copy-src/dst, sampled, optional storage and render target.
        let usage = 0x3
            | if desc.flags & 8 == 0 { 0x4 } else { 0 }
            | if desc.flags & 4 != 0 { 0x8 } else { 0 }
            | if desc.flags & 1 != 0 { 0x10 } else { 0 };
        let flags = if alias { 0x400 } else { 0 }; // VK_IMAGE_CREATE_ALIAS_BIT
        let mut props = FormatProperties::default();
        if unsafe { (api.properties)(physical, format, 1, 0, usage, flags, &mut props) } != 0
            || extent
                .into_iter()
                .zip(props.extent)
                .any(|(size, max)| size > max)
            || u32::from(desc.mip_levels) > props.mips
            || props.samples & 1 == 0
        {
            return None;
        }
        let info = ImageInfo {
            kind: 14,
            next: ptr::null(),
            flags,
            image_type: 1,
            format,
            extent,
            mips: u32::from(desc.mip_levels),
            layers: 1,
            samples: 1,
            tiling: 0,
            usage,
            sharing: 0,
            family_count: 0,
            families: ptr::null(),
            initial_layout: 0,
        };
        let mut image = Self {
            api,
            device: device.handle,
            handle: 0,
            memory: None,
            format,
        };
        if unsafe { (api.create)(device.handle, &info, ptr::null(), &mut image.handle) } != 0 {
            return None;
        }
        let mut requirements = Requirements::default();
        unsafe { (api.requirements)(device.handle, image.handle, &mut requirements) };
        Some((image, requirements))
    }

    pub(in crate::d3d12) fn allocation_requirements(
        device: &Device,
        physical: Handle,
        desc: &Desc,
    ) -> Option<(u64, u64)> {
        let (_, requirements) = Self::unbound(device, physical, desc, true)?;
        Some((requirements.size, requirements.alignment))
    }

    fn bind(
        mut self,
        requirements: Requirements,
        memory: Arc<HeapMemory>,
        offset: u64,
    ) -> Option<Self> {
        let handle = memory.binding(&requirements, offset)?;
        if unsafe { (self.api.bind)(self.device, self.handle, handle, offset) } != 0 {
            return None;
        }
        self.memory = Some(memory);
        Some(self)
    }

    pub(in crate::d3d12) fn new(device: &Device, physical: Handle, desc: &Desc) -> Option<Self> {
        let (image, requirements) = Self::unbound(device, physical, desc, false)?;
        let memory = HeapMemory::new(device, physical, &requirements, 1).ok()?;
        image.bind(requirements, memory, 0)
    }

    pub(in crate::d3d12) fn placed(
        device: &Device,
        physical: Handle,
        desc: &Desc,
        memory: Arc<HeapMemory>,
        offset: u64,
    ) -> Option<Self> {
        let (image, requirements) = Self::unbound(device, physical, desc, true)?;
        image.bind(requirements, memory, offset)
    }

    pub(in crate::d3d12) fn view(
        &self,
        first_mip: u32,
        mips: u32,
        components: [u32; 4],
    ) -> Option<ImageView> {
        let info = ViewInfo {
            kind: 15,
            next: ptr::null(),
            flags: 0,
            image: self.handle,
            view_type: 1,
            format: self.format,
            components,
            range: [1, first_mip, mips, 0, 1],
        };
        let mut handle = 0;
        if unsafe { (self.api.create_view)(self.device, &info, ptr::null(), &mut handle) } != 0 {
            return None;
        }
        Some(ImageView {
            api: self.api,
            device: self.device,
            handle,
        })
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        unsafe {
            if self.handle != 0 {
                (self.api.destroy)(self.device, self.handle, ptr::null());
            }
        }
    }
}

pub(in crate::d3d12) struct ImageView {
    api: &'static Api,
    device: Handle,
    pub handle: Handle,
}

impl Drop for ImageView {
    fn drop(&mut self) {
        unsafe { (self.api.destroy_view)(self.device, self.handle, ptr::null()) };
    }
}
