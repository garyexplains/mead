//! D3D12 graphics pipeline state backed by Vulkan.
use super::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, Guid, Object, State, UNKNOWN, host, output, pipeline,
    query, ui_shader,
};
use std::{
    ffi::{CStr, c_char, c_void},
    ptr,
    sync::Arc,
};

#[repr(C)]
struct Bytecode {
    data: *const u8,
    size: usize,
}

impl Bytecode {
    fn is(&self, shader: &[u8]) -> bool {
        !self.data.is_null()
            && self.size == shader.len()
            && unsafe { std::slice::from_raw_parts(self.data, self.size) } == shader
    }
}

#[repr(C)]
struct Stream {
    entries: *const c_void,
    count: u32,
    strides: *const u32,
    stride_count: u32,
    raster_stream: u32,
}

#[repr(C)]
struct BlendTarget {
    enabled: u32,
    logic_enabled: u32,
    color_src: u32,
    color_dst: u32,
    color_op: u32,
    alpha_src: u32,
    alpha_dst: u32,
    alpha_op: u32,
    logic: u32,
    mask: u8,
}

#[repr(C)]
struct Blend {
    alpha_to_coverage: u32,
    independent: u32,
    targets: [BlendTarget; 8],
}

#[repr(C)]
struct Rasterizer {
    fill: u32,
    cull: u32,
    front_counterclockwise: u32,
    depth_bias: i32,
    depth_bias_clamp: f32,
    slope_depth_bias: f32,
    depth_clip: u32,
    multisample: u32,
    antialias_lines: u32,
    forced_samples: u32,
    conservative: u32,
}

#[repr(C)]
struct Element {
    semantic: *const c_char,
    index: u32,
    format: u32,
    slot: u32,
    offset: u32,
    class: u32,
    step: u32,
}

#[repr(C)]
struct Input {
    elements: *const Element,
    count: u32,
}

#[repr(C)]
pub(super) struct Desc {
    root: *const Object,
    vertex: Bytecode,
    fragment: Bytecode,
    domain: Bytecode,
    hull: Bytecode,
    geometry: Bytecode,
    stream: Stream,
    blend: Blend,
    sample_mask: u32,
    rasterizer: Rasterizer,
    depth_stencil: [u32; 13],
    input: Input,
    restart: u32,
    topology: u32,
    target_count: u32,
    targets: [u32; 8],
    depth_format: u32,
    sample_count: u32,
    sample_quality: u32,
    node: u32,
    cache: Bytecode,
    flags: u32,
}

pub(super) struct Pipeline {
    pub cache: Option<Vec<u8>>,
    pub triangles: host::graphics::Pipeline,
    pub strip: host::graphics::Pipeline,
    pub strip_cut: u32,
    pub root: Arc<Object>,
    pub format: u32,
    pub samples: u32,
    pub stride: u32,
    pub tables: [usize; 3],
}

fn blend_factor(value: u32) -> Option<u32> {
    Some(match value {
        1 => 0,
        2 => 1,
        3 => 2,
        4 => 3,
        5 => 6,
        6 => 7,
        7 => 8,
        8 => 9,
        9 => 4,
        10 => 5,
        11 => 14,
        14 => 10, // CONSTANT_COLOR
        15 => 11, // ONE_MINUS_CONSTANT_COLOR
        _ => return None,
    })
}

fn blend_op(value: u32) -> Option<u32> {
    (1..=5).contains(&value).then(|| value - 1)
}

fn blend(target: &BlendTarget) -> Option<[u32; 8]> {
    if target.logic_enabled != 0 || target.mask & !0xf != 0 {
        return None;
    }
    if target.enabled == 0 {
        return Some([0, 1, 0, 0, 1, 0, 0, u32::from(target.mask)]);
    }
    Some([
        1,
        blend_factor(target.color_src)?,
        blend_factor(target.color_dst)?,
        blend_op(target.color_op)?,
        blend_factor(target.alpha_src)?,
        blend_factor(target.alpha_dst)?,
        blend_op(target.alpha_op)?,
        u32::from(target.mask),
    ])
}

pub(super) unsafe extern "win64" fn create(
    this: *const Object,
    desc: *const Desc,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    let (Some(desc), Some(iid)) = (unsafe { desc.as_ref() }, unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if *iid != UNKNOWN && !pipeline::supports(iid) {
        return E_NOINTERFACE;
    }
    super::trace!(format_args!(
        "D3D12 CreateGraphicsPipelineState(elements={}, targets={}, format={}, topology={}, samples={})",
        desc.input.count, desc.target_count, desc.targets[0], desc.topology, desc.sample_count,
    ));
    if desc.root.is_null()
        || unsafe { (*desc.root).vtable } != super::root_signature_vtable().as_ptr() as usize
        || desc.node > 1
    {
        return E_INVALIDARG;
    }
    if !desc.vertex.is(ui_shader::VERTEX)
        || !desc.fragment.is(ui_shader::FRAGMENT)
        || desc.domain.size != 0
        || desc.hull.size != 0
        || desc.geometry.size != 0
        || desc.stream.count != 0
        || desc.stream.stride_count != 0
        || desc.blend.alpha_to_coverage != 0
        || desc.rasterizer.fill != 3
        || desc.rasterizer.depth_bias != 0
        || desc.rasterizer.depth_bias_clamp != 0.0
        || desc.rasterizer.slope_depth_bias != 0.0
        || desc.rasterizer.forced_samples != 0
        || desc.rasterizer.conservative != 0
        || desc.rasterizer.antialias_lines != 0
        || desc.depth_stencil[0] != 0
        || desc.depth_stencil[3] != 0
        || desc.depth_format != 0
        || desc.target_count != 1
        || desc.topology != 3
        || desc.restart > 2
        || !matches!(desc.sample_count, 1 | 2 | 4 | 8 | 16 | 32)
        || desc.sample_quality != 0
        || desc.flags != 0
    {
        return E_NOTIMPL;
    }
    if desc.input.count != 3 || desc.input.elements.is_null() {
        return E_INVALIDARG;
    }
    let State::RootSignature(root) = (unsafe { &(*desc.root).state }) else {
        unreachable!();
    };
    if !ptr::eq(Arc::as_ptr(&root.device), this) || !root.native.indexed() {
        return E_INVALIDARG;
    }
    let (Some((locals_table, locals)), Some((texture_table, texture)), Some((_, sampler_indices))) = (
        root.descriptor_binding(2, 0, 0, 0x11),
        root.descriptor_binding(0, 0, 0, 0x10),
        root.descriptor_binding(0, 0, 1, 0x10),
    ) else {
        return E_INVALIDARG;
    };
    let Some((sampler_table, (sampler_set, sampler_binding))) =
        root.tables.iter().enumerate().find_map(|(index, table)| {
            if super::root::allowed_stages(root.flags, table.visibility) & 0x10 == 0 {
                return None;
            }
            let binding = table.ranges.iter().position(|range| {
                range.kind == 3 && range.space == 0 && range.register == 0 && range.count == 2048
            })?;
            Some((index, (root.native.set_number(index)?, binding as u32)))
        })
    else {
        return E_INVALIDARG;
    };
    let mut attributes = [[0; 4]; 3];
    let mut stride = 0;
    let mut locations = 0u8;
    for element in unsafe { std::slice::from_raw_parts(desc.input.elements, 3) } {
        if element.semantic.is_null()
            || element.slot != 0
            || element.class != 0
            || element.step != 0
        {
            return E_INVALIDARG;
        }
        let semantic = unsafe { CStr::from_ptr(element.semantic) };
        let location = match (semantic.to_bytes(), element.index) {
            (b"LOC", index @ 0..=2) => index as usize,
            (b"LOC0", 0) => 0,
            (b"LOC1", 0) => 1,
            (b"LOC2", 0) => 2,
            _ => return E_NOTIMPL,
        };
        if locations & (1 << location) != 0 {
            return E_INVALIDARG;
        }
        locations |= 1 << location;
        let (format, size) = match (location, element.format) {
            (0 | 1, 16) => (103, 8), // R32G32_FLOAT
            (2, 42) => (98, 4),      // R32_UINT
            _ => return E_NOTIMPL,
        };
        let offset = if element.offset == u32::MAX {
            stride
        } else {
            element.offset
        };
        let Some(end) = offset.checked_add(size).filter(|&end| end <= 2048) else {
            return E_INVALIDARG;
        };
        stride = stride.max(end);
        attributes[location] = [location as u32, 0, format, offset];
    }
    let Some(color) = blend(&desc.blend.targets[0]) else {
        return E_NOTIMPL;
    };
    let Some(format) = host::image::vk_format(desc.targets[0]) else {
        return E_NOTIMPL;
    };
    let cull = match desc.rasterizer.cull {
        1 => 0,
        2 => 1,
        3 => 2,
        _ => return E_INVALIDARG,
    };
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let config = host::graphics::Config {
        layout: root.native.handle(),
        format,
        samples: desc.sample_count,
        vertex: &ui_shader::vertex(locals),
        fragment: &ui_shader::fragment([
            locals,
            texture,
            sampler_indices,
            (sampler_set, sampler_binding),
        ]),
        attributes: &attributes,
        stride,
        blend: color,
        topology: 3,
        primitive_restart: false,
        cull,
        front: u32::from(desc.rasterizer.front_counterclockwise == 0),
        sample_mask: desc.sample_mask,
    };
    let cache = match unsafe { host::cache::Cache::new(&device.native, desc.cache.data, desc.cache.size) } {
        Ok(cache) => cache,
        Err(error) => return error,
    };
    let Some(native) = host::graphics::Pipeline::new(&device.native, &config, cache.handle) else {
        super::trace!(format_args!(
            "D3D12 Vulkan graphics pipeline creation failed"
        ));
        return E_NOTIMPL;
    };
    let strip_config = host::graphics::Config {
        topology: 4, // VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP
        primitive_restart: desc.restart != 0,
        ..config
    };
    let Some(strip) = host::graphics::Pipeline::new(&device.native, &strip_config, cache.handle) else {
        return E_NOTIMPL;
    };
    let root = unsafe {
        Arc::increment_strong_count(desc.root);
        Arc::from_raw(desc.root)
    };
    unsafe {
        out.write(Object::new_ptr(State::GraphicsPipeline(Pipeline {
            cache: cache.bytes(),
            triangles: native,
            strip,
            strip_cut: desc.restart,
            root,
            format: desc.targets[0],
            samples: desc.sample_count,
            stride,
            tables: [locals_table, texture_table, sampler_table],
        })));
    }
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::GraphicsPipeline(pipeline) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let State::RootSignature(root) = &pipeline.root.state else {
        unreachable!();
    };
    unsafe { query(Arc::as_ptr(&root.device), iid, out) }
}

const _: () = assert!(size_of::<Desc>() == 656);

#[test]
fn graphics_pipeline_cache_round_trips_through_com() {
    use super::{DEVICE, D3D12CreateDevice, root};

    unsafe {
        let required = std::env::var_os("MEAD_TEST_REQUIRE_INDEXING").is_some();
        let mut device = ptr::null();
        let status = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
        if status != 0 && !required {
            return;
        }
        assert_eq!(status, 0);
        let State::Device(state) = &(*device).state else {
            unreachable!();
        };
        if !state.native.indexing.is_some_and(|limits| limits.supports_wgpu_tier2()) {
            super::release(device);
            assert!(!required, "Tier 2 Vulkan descriptor features unavailable");
            return;
        }
        let table = |kind, register, count| root::Table {
            visibility: 0,
            ranges: vec![root::Range { kind, register, space: 0, count, heap_offset: 0, append_offset: false, flags: 0 }],
            constants: None,
            descriptor: None,
        };
        let serialized = root::serialize(&[
            table(2, 0, 1), table(0, 0, 1), table(0, 1, 1), table(3, 0, 2048),
        ], 0);
        let mut signature = ptr::null();
        assert_eq!(root::create(device, 0, serialized.as_ptr(), serialized.len(), &UNKNOWN, &mut signature), 0);

        let elements = [16, 16, 42].map(|format| Element {
            semantic: c"LOC".as_ptr(),
            index: 0,
            format,
            slot: 0,
            offset: u32::MAX,
            class: 0,
            step: 0,
        });
        let mut elements = elements;
        for (index, element) in elements.iter_mut().enumerate() {
            element.index = index as u32;
        }
        let mut desc: Desc = std::mem::zeroed();
        desc.root = signature;
        desc.vertex = Bytecode { data: ui_shader::VERTEX.as_ptr(), size: ui_shader::VERTEX.len() };
        desc.fragment = Bytecode { data: ui_shader::FRAGMENT.as_ptr(), size: ui_shader::FRAGMENT.len() };
        desc.rasterizer.fill = 3;
        desc.rasterizer.cull = 1;
        desc.blend.targets[0].mask = 15;
        desc.input = Input { elements: elements.as_ptr(), count: 3 };
        desc.sample_mask = u32::MAX;
        desc.topology = 3;
        desc.target_count = 1;
        desc.targets[0] = 28;
        desc.sample_count = 1;

        let create_graphics: unsafe extern "win64" fn(
            *const Object, *const Desc, *const Guid, *mut *const Object,
        ) -> i32 = std::mem::transmute(((*device).vtable as *const usize).add(10).read());
        let mut pipeline = ptr::null();
        assert_eq!(create_graphics(device, &desc, &UNKNOWN, &mut pipeline), 0);
        let get_cache: unsafe extern "win64" fn(*const Object, *mut *mut crate::d3dcompiler::Blob) -> i32 =
            std::mem::transmute(((*pipeline).vtable as *const usize).add(8).read());
        let mut blob = ptr::null_mut();
        assert_eq!(get_cache(pipeline, &mut blob), 0);
        assert_eq!(super::release(pipeline), 0);
        desc.cache = Bytecode { data: crate::d3dcompiler::buffer(blob), size: crate::d3dcompiler::size(blob) };
        assert!(desc.cache.size >= 32);
        assert_eq!(create_graphics(device, &desc, &UNKNOWN, &mut pipeline), 0);
        assert_eq!(super::release(pipeline), 0);
        crate::d3dcompiler::release(blob);
        assert_eq!(super::release(signature), 0);
        assert_eq!(super::release(device), 0);
    }
}
