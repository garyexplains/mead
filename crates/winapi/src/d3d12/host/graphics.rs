//! Vulkan graphics pipelines for D3D12 render targets and indexed drawing.
use super::{Device, Handle, image::ImageView};
use mead_host::linux_x11::HostLibrary;
use std::{ffi::c_void, ptr, sync::OnceLock};

type Create<T> = unsafe extern "C" fn(Handle, *const T, *const c_void, *mut Handle) -> i32;
type Destroy = unsafe extern "C" fn(Handle, Handle, *const c_void);

struct Api {
    shader: Create<Shader>,
    destroy_shader: Destroy,
    render_pass: Create<RenderPass>,
    destroy_render_pass: Destroy,
    framebuffer: Create<FramebufferInfo>,
    destroy_framebuffer: Destroy,
    pipeline: unsafe extern "C" fn(
        Handle,
        Handle,
        u32,
        *const PipelineInfo,
        *const c_void,
        *mut Handle,
    ) -> i32,
    destroy_pipeline: Destroy,
    begin: unsafe extern "C" fn(Handle, *const Begin, u32),
    end: unsafe extern "C" fn(Handle),
    bind: unsafe extern "C" fn(Handle, u32, Handle),
    viewport: unsafe extern "C" fn(Handle, u32, u32, *const [f32; 6]),
    scissor: unsafe extern "C" fn(Handle, u32, u32, *const Rect),
    blend_constants: unsafe extern "C" fn(Handle, *const [f32; 4]),
    vertices: unsafe extern "C" fn(Handle, u32, u32, *const Handle, *const u64),
    indices: unsafe extern "C" fn(Handle, Handle, u64, u32),
    draw: unsafe extern "C" fn(Handle, u32, u32, u32, u32),
    draw_indexed: unsafe extern "C" fn(Handle, u32, u32, u32, i32, u32),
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
            render_pass: load!("vkCreateRenderPass"),
            destroy_render_pass: load!("vkDestroyRenderPass"),
            framebuffer: load!("vkCreateFramebuffer"),
            destroy_framebuffer: load!("vkDestroyFramebuffer"),
            pipeline: load!("vkCreateGraphicsPipelines"),
            destroy_pipeline: load!("vkDestroyPipeline"),
            begin: load!("vkCmdBeginRenderPass"),
            end: load!("vkCmdEndRenderPass"),
            bind: load!("vkCmdBindPipeline"),
            viewport: load!("vkCmdSetViewport"),
            scissor: load!("vkCmdSetScissor"),
            blend_constants: load!("vkCmdSetBlendConstants"),
            vertices: load!("vkCmdBindVertexBuffers"),
            indices: load!("vkCmdBindIndexBuffer"),
            draw: load!("vkCmdDraw"),
            draw_indexed: load!("vkCmdDrawIndexed"),
        })
    })
    .as_ref()
}

#[repr(C)]
struct Shader {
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
struct Subpass {
    flags: u32,
    bind_point: u32,
    input_count: u32,
    inputs: *const c_void,
    color_count: u32,
    colors: *const [u32; 2],
    resolves: *const c_void,
    depth: *const c_void,
    preserve_count: u32,
    preserves: *const c_void,
}

#[repr(C)]
struct RenderPass {
    kind: u32,
    next: *const c_void,
    flags: u32,
    attachment_count: u32,
    attachments: *const [u32; 9],
    subpass_count: u32,
    subpasses: *const Subpass,
    dependency_count: u32,
    dependencies: *const [u32; 7],
}

#[repr(C)]
struct FramebufferInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    pass: Handle,
    count: u32,
    attachments: *const Handle,
    width: u32,
    height: u32,
    layers: u32,
}

#[repr(C)]
pub(in crate::d3d12) struct Rect {
    pub offset: [i32; 2],
    pub extent: [u32; 2],
}

#[repr(C)]
struct Begin {
    kind: u32,
    next: *const c_void,
    pass: Handle,
    framebuffer: Handle,
    area: Rect,
    clear_count: u32,
    clears: *const c_void,
}

#[repr(C)]
struct ArrayState {
    kind: u32,
    next: *const c_void,
    flags: u32,
    count: u32,
    values: *const c_void,
}

#[repr(C)]
struct VertexInput {
    bindings: ArrayState,
    count: u32,
    attributes: *const [u32; 4],
}

#[repr(C)]
struct Assembly {
    kind: u32,
    next: *const c_void,
    flags: u32,
    topology: u32,
    restart: u32,
}

#[repr(C)]
struct Rasterizer {
    kind: u32,
    next: *const c_void,
    flags: u32,
    clamp: u32,
    discard: u32,
    polygon: u32,
    cull: u32,
    front: u32,
    bias: u32,
    bias_constant: f32,
    bias_clamp: f32,
    bias_slope: f32,
    width: f32,
}

#[repr(C)]
struct Multisample {
    kind: u32,
    next: *const c_void,
    flags: u32,
    samples: u32,
    shading: u32,
    min_shading: f32,
    sample_mask: *const u32,
    alpha_to_coverage: u32,
    alpha_to_one: u32,
}

#[repr(C)]
struct ViewState {
    kind: u32,
    next: *const c_void,
    flags: u32,
    viewport_count: u32,
    viewports: *const c_void,
    scissor_count: u32,
    scissors: *const c_void,
}

#[repr(C)]
struct Blend {
    kind: u32,
    next: *const c_void,
    flags: u32,
    logic_enable: u32,
    logic_op: u32,
    count: u32,
    attachments: *const [u32; 8],
    constants: [f32; 4],
}

#[repr(C)]
struct PipelineInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    count: u32,
    stages: *const Stage,
    vertices: *const VertexInput,
    assembly: *const Assembly,
    tessellation: *const c_void,
    viewport: *const ViewState,
    rasterizer: *const Rasterizer,
    multisample: *const Multisample,
    depth: *const c_void,
    blend: *const Blend,
    dynamic: *const ArrayState,
    layout: Handle,
    pass: Handle,
    subpass: u32,
    base: Handle,
    base_index: i32,
}

pub(in crate::d3d12) struct Config<'a> {
    pub layout: Handle,
    pub format: u32,
    pub samples: u32,
    pub vertex: &'a [u32],
    pub fragment: &'a [u32],
    pub attributes: &'a [[u32; 4]],
    pub stride: u32,
    pub blend: [u32; 8],
    pub topology: u32,
    pub primitive_restart: bool,
    pub cull: u32,
    pub front: u32,
    pub sample_mask: u32,
}

pub(in crate::d3d12) struct Pipeline {
    api: &'static Api,
    device: Handle,
    handle: Handle,
    pass: Handle,
}

impl Pipeline {
    pub fn new(device: &Device, config: &Config<'_>, cache: Handle) -> Option<Self> {
        let api = api()?;
        let device = device.handle;
        let mut pipeline = Self {
            api,
            device,
            handle: 0,
            pass: 0,
        };
        let subpass = Subpass {
            flags: 0,
            bind_point: 0,
            input_count: 0,
            inputs: ptr::null(),
            color_count: 1,
            colors: &[0, 2],
            resolves: ptr::null(),
            depth: ptr::null(),
            preserve_count: 0,
            preserves: ptr::null(),
        };
        let dependencies = [
            [u32::MAX, 0, 0x10000, 0x400, 0x18000, 0x180, 0],
            [0, u32::MAX, 0x400, 0x10000, 0x100, 0x18000, 0],
        ];
        let pass = RenderPass {
            kind: 38,
            next: ptr::null(),
            flags: 0,
            attachment_count: 1,
            attachments: &[0, config.format, config.samples, 0, 0, 2, 1, 1, 1],
            subpass_count: 1,
            subpasses: &subpass,
            dependency_count: dependencies.len() as u32,
            dependencies: dependencies.as_ptr(),
        };
        if unsafe { (api.render_pass)(device, &pass, ptr::null(), &mut pipeline.pass) } != 0 {
            return None;
        }

        let mut stages = Vec::new();
        for (stage, code) in [(1, config.vertex), (0x10, config.fragment)] {
            let shader = Shader {
                kind: 16,
                next: ptr::null(),
                flags: 0,
                size: std::mem::size_of_val(code),
                code: code.as_ptr(),
            };
            let mut module = 0;
            if unsafe { (api.shader)(device, &shader, ptr::null(), &mut module) } != 0 {
                for stage in &stages {
                    let stage: &Stage = stage;
                    unsafe { (api.destroy_shader)(device, stage.module, ptr::null()) };
                }
                return None;
            }
            stages.push(Stage {
                kind: 18,
                next: ptr::null(),
                flags: 0,
                stage,
                module,
                name: c"main".as_ptr().cast(),
                specialization: ptr::null(),
            });
        }
        let binding = [0, config.stride, 0u32];
        let vertices = VertexInput {
            bindings: ArrayState {
                kind: 19,
                next: ptr::null(),
                flags: 0,
                count: 1,
                values: binding.as_ptr().cast(),
            },
            count: config.attributes.len() as u32,
            attributes: config.attributes.as_ptr(),
        };
        let assembly = Assembly {
            kind: 20,
            next: ptr::null(),
            flags: 0,
            topology: config.topology,
            restart: u32::from(config.primitive_restart),
        };
        let viewport = ViewState {
            kind: 22,
            next: ptr::null(),
            flags: 0,
            viewport_count: 1,
            viewports: ptr::null(),
            scissor_count: 1,
            scissors: ptr::null(),
        };
        let rasterizer = Rasterizer {
            kind: 23,
            next: ptr::null(),
            flags: 0,
            clamp: 0,
            discard: 0,
            polygon: 0,
            cull: config.cull,
            front: config.front,
            bias: 0,
            bias_constant: 0.0,
            bias_clamp: 0.0,
            bias_slope: 0.0,
            width: 1.0,
        };
        let multisample = Multisample {
            kind: 24,
            next: ptr::null(),
            flags: 0,
            samples: config.samples,
            shading: 0,
            min_shading: 0.0,
            sample_mask: &config.sample_mask,
            alpha_to_coverage: 0,
            alpha_to_one: 0,
        };
        let blend = Blend {
            kind: 26,
            next: ptr::null(),
            flags: 0,
            logic_enable: 0,
            logic_op: 0,
            count: 1,
            attachments: &config.blend,
            constants: [0.0; 4],
        };
        let dynamic_states = [0u32, 1, 4];
        let dynamic = ArrayState {
            kind: 27,
            next: ptr::null(),
            flags: 0,
            count: dynamic_states.len() as u32,
            values: dynamic_states.as_ptr().cast(),
        };
        let info = PipelineInfo {
            kind: 28,
            next: ptr::null(),
            flags: 0,
            count: stages.len() as u32,
            stages: stages.as_ptr(),
            vertices: &vertices,
            assembly: &assembly,
            tessellation: ptr::null(),
            viewport: &viewport,
            rasterizer: &rasterizer,
            multisample: &multisample,
            depth: ptr::null(),
            blend: &blend,
            dynamic: &dynamic,
            layout: config.layout,
            pass: pipeline.pass,
            subpass: 0,
            base: 0,
            base_index: -1,
        };
        let result =
            unsafe { (api.pipeline)(device, cache, 1, &info, ptr::null(), &mut pipeline.handle) };
        for stage in &stages {
            unsafe { (api.destroy_shader)(device, stage.module, ptr::null()) };
        }
        (result == 0).then_some(pipeline)
    }

    pub fn framebuffer(&self, view: ImageView, size: [u32; 2], layers: u32) -> Option<Framebuffer> {
        Framebuffer::new(self.api, self.device, self.pass, view, size, layers)
    }

    pub fn draw(&self, commands: Handle, target: &Framebuffer, draw: &Draw) {
        let [x, y, width, height, min_depth, max_depth] = draw.viewport;
        let viewport = [x, y + height, width, -height, min_depth, max_depth];
        let begin = Begin {
            kind: 43,
            next: ptr::null(),
            pass: self.pass,
            framebuffer: target.handle,
            area: Rect {
                offset: [0; 2],
                extent: target.size,
            },
            clear_count: 0,
            clears: ptr::null(),
        };
        unsafe {
            (self.api.begin)(commands, &begin, 0);
            (self.api.bind)(commands, 0, self.handle);
            (self.api.viewport)(commands, 0, 1, &viewport);
            (self.api.scissor)(commands, 0, 1, &draw.scissor);
            (self.api.blend_constants)(commands, &draw.blend_constants);
            (self.api.vertices)(commands, 0, 1, &draw.vertices.0, &draw.vertices.1);
            if let Some((buffer, offset, index_type, base)) = draw.indices {
                (self.api.indices)(commands, buffer, offset, index_type);
                (self.api.draw_indexed)(
                    commands, draw.count, draw.instances, draw.first, base, draw.first_instance,
                );
            } else {
                (self.api.draw)(commands, draw.count, draw.instances, draw.first, draw.first_instance);
            }
            (self.api.end)(commands);
        }
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        unsafe {
            if self.handle != 0 {
                (self.api.destroy_pipeline)(self.device, self.handle, ptr::null());
            }
            if self.pass != 0 {
                (self.api.destroy_render_pass)(self.device, self.pass, ptr::null());
            }
        }
    }
}

pub(in crate::d3d12) struct Draw {
    pub viewport: [f32; 6],
    pub scissor: Rect,
    pub blend_constants: [f32; 4],
    pub vertices: (Handle, u64),
    pub indices: Option<(Handle, u64, u32, i32)>,
    pub count: u32,
    pub instances: u32,
    pub first: u32,
    pub first_instance: u32,
}

pub(in crate::d3d12) struct Framebuffer {
    api: &'static Api,
    device: Handle,
    handle: Handle,
    size: [u32; 2],
    _view: ImageView,
}

impl Framebuffer {
    fn new(api: &'static Api, device: Handle, pass: Handle, view: ImageView, size: [u32; 2], layers: u32) -> Option<Self> {
        let info = FramebufferInfo {
            kind: 37,
            next: ptr::null(),
            flags: 0,
            pass,
            count: 1,
            attachments: &view.handle,
            width: size[0],
            height: size[1],
            layers,
        };
        let mut handle = 0;
        if unsafe { (api.framebuffer)(device, &info, ptr::null(), &mut handle) } != 0 {
            return None;
        }
        Some(Framebuffer {
            api,
            device,
            handle,
            size,
            _view: view,
        })
    }

}

pub(in crate::d3d12) struct ClearPass {
    api: &'static Api,
    device: Handle,
    pass: Handle,
    frame: Option<Framebuffer>,
}

impl ClearPass {
    pub fn new(device: &Device, format: u32, view: ImageView, size: [u32; 2], layers: u32, samples: u32) -> Option<Self> {
        let api = api()?;
        let device = device.handle;
        let subpass = Subpass {
            flags: 0, bind_point: 0, input_count: 0, inputs: ptr::null(),
            color_count: 1, colors: &[0, 2], resolves: ptr::null(), depth: ptr::null(),
            preserve_count: 0, preserves: ptr::null(),
        };
        let dependencies = [
            [u32::MAX, 0, 0x10000, 0x400, 0x18000, 0x180, 0],
            [0, u32::MAX, 0x400, 0x10000, 0x100, 0x18000, 0],
        ];
        let info = RenderPass {
            kind: 38, next: ptr::null(), flags: 0, attachment_count: 1,
            attachments: &[0, format, samples, 1, 0, 2, 1, 1, 1], // CLEAR, STORE, GENERAL -> GENERAL
            subpass_count: 1, subpasses: &subpass,
            dependency_count: dependencies.len() as u32, dependencies: dependencies.as_ptr(),
        };
        let mut pass = 0;
        if unsafe { (api.render_pass)(device, &info, ptr::null(), &mut pass) } != 0 {
            return None;
        }
        let mut clear = Self { api, device, pass, frame: None };
        clear.frame = Some(Framebuffer::new(api, device, pass, view, size, layers)?);
        Some(clear)
    }

    pub fn clear(&self, commands: Handle, area: Rect, color: &[f32; 4]) {
        let begin = Begin {
            kind: 43, next: ptr::null(), pass: self.pass,
            framebuffer: self.frame.as_ref().unwrap().handle, area,
            clear_count: 1, clears: color.as_ptr().cast(),
        };
        unsafe {
            (self.api.begin)(commands, &begin, 0);
            (self.api.end)(commands);
        }
    }
}

impl Drop for ClearPass {
    fn drop(&mut self) {
        drop(self.frame.take());
        unsafe { (self.api.destroy_render_pass)(self.device, self.pass, ptr::null()) };
    }
}

impl Drop for Framebuffer {
    fn drop(&mut self) {
        unsafe { (self.api.destroy_framebuffer)(self.device, self.handle, ptr::null()) };
    }
}
