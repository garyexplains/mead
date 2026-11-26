//! Vulkan compute pipelines and command recording.
use super::{Device, Handle};
use mead_host::linux_x11::HostLibrary;
use std::{ffi::c_void, ptr, sync::OnceLock};

type Destroy = unsafe extern "C" fn(Handle, Handle, *const c_void);
struct Api {
    shader: unsafe extern "C" fn(Handle, *const ModuleInfo, *const c_void, *mut Handle) -> i32,
    destroy_shader: Destroy,
    create: unsafe extern "C" fn(
        Handle,
        Handle,
        u32,
        *const ComputeInfo,
        *const c_void,
        *mut Handle,
    ) -> i32,
    destroy: Destroy,
    bind: unsafe extern "C" fn(Handle, u32, Handle),
    dispatch: unsafe extern "C" fn(Handle, u32, u32, u32),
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
            shader: load!("vkCreateShaderModule"),
            destroy_shader: load!("vkDestroyShaderModule"),
            create: load!("vkCreateComputePipelines"),
            destroy: load!("vkDestroyPipeline"),
            bind: load!("vkCmdBindPipeline"),
            dispatch: load!("vkCmdDispatch"),
        })
    })
    .as_ref()
}

#[repr(C)]
struct ModuleInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    size: usize,
    code: *const u32,
}

#[repr(C)]
struct Stage {
    kind: u32,
    next: *const c_void,
    flags: u32,
    stage: u32,
    module: Handle,
    name: *const u8,
    specialization: *const c_void,
}

#[repr(C)]
struct ComputeInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    stage: Stage,
    layout: Handle,
    base: Handle,
    base_index: i32,
}

pub(in crate::d3d12) struct Pipeline {
    api: &'static Api,
    device: Handle,
    handle: Handle,
}

impl Pipeline {
    pub(in crate::d3d12) fn new(device: &Device, layout: Handle, words: &[u32], cache: Handle) -> Option<Self> {
        let api = api()?;
        let mut module = 0;
        let info = ModuleInfo {
            kind: 16,
            next: ptr::null(),
            flags: 0,
            size: std::mem::size_of_val(words),
            code: words.as_ptr(),
        };
        if unsafe { (api.shader)(device.handle, &info, ptr::null(), &mut module) } != 0 {
            return None;
        }
        let info = ComputeInfo {
            kind: 29,
            next: ptr::null(),
            flags: 0,
            layout,
            base: 0,
            base_index: -1,
            stage: Stage {
                kind: 18,
                next: ptr::null(),
                flags: 0,
                stage: 0x20,
                module,
                name: c"main".as_ptr().cast(),
                specialization: ptr::null(),
            },
        };
        let mut handle = 0;
        let result = unsafe { (api.create)(device.handle, cache, 1, &info, ptr::null(), &mut handle) };
        unsafe { (api.destroy_shader)(device.handle, module, ptr::null()) };
        (result == 0).then_some(Self {
            api,
            device: device.handle,
            handle,
        })
    }

    pub(in crate::d3d12) fn bind(&self, command: Handle) {
        unsafe { (self.api.bind)(command, 1, self.handle) };
    }

    pub(in crate::d3d12) fn dispatch(&self, command: Handle, dimensions: [u32; 3]) {
        let [x, y, z] = dimensions;
        unsafe { (self.api.dispatch)(command, x, y, z) };
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe { (self.api.destroy)(self.device, self.handle, ptr::null()) };
        }
    }
}
