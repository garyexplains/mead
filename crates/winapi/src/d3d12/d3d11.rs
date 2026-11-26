//! D3D11 device and immediate context backed by Mead's Vulkan device and buffers.
use super::{
    host, object::PrivateData, Guid, Object, State, DXGI_UNSUPPORTED, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER,
    UNKNOWN,
};
use std::{
    collections::HashMap,
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
        Arc, LazyLock, Mutex, Weak,
    },
};

const DEVICE: Guid = Guid(
    0xdb6f6ddb,
    0xac77,
    0x4e88,
    [0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40],
);
const QUERY: Guid = Guid(
    0xd6c00747, 0x87b7, 0x425e, [0xb8, 0x4d, 0x44, 0xd1, 0x08, 0x56, 0x0a, 0xfd],
);
const PREDICATE: Guid = Guid(
    0x9eb576dd, 0x9f77, 0x4d86, [0x81, 0xaa, 0x8b, 0xab, 0x5f, 0xe4, 0x90, 0xe2],
);
const ASYNCHRONOUS: Guid = Guid(
    0x4b35d0cd, 0x1e15, 0x4258, [0x9c, 0x98, 0x1b, 0x13, 0x33, 0xf6, 0xdd, 0x3b],
);
const CONTEXT: Guid = Guid(
    0xc0bfa96c,
    0xe089,
    0x44fb,
    [0x8e, 0xaf, 0x26, 0xf8, 0x79, 0x61, 0x90, 0xda],
);
const BUFFER: Guid = Guid(
    0x48570b85,
    0xd1ee,
    0x4fcd,
    [0xa2, 0x50, 0xeb, 0x35, 0x07, 0x22, 0xb0, 0x37],
);
const CHILD: Guid = Guid(
    0x1841e5c8,
    0x16b0,
    0x489b,
    [0xbc, 0xc8, 0x44, 0xcf, 0xb0, 0xd5, 0xde, 0xae],
);
const BLEND: Guid = Guid(
    0x75b68faa, 0x347d, 0x4159, [0x8f, 0x45, 0xa0, 0x64, 0x0f, 0x01, 0xcd, 0x9a],
);
const DEPTH_STENCIL: Guid = Guid(
    0x03823efb, 0x8d8f, 0x4e1c, [0x9a, 0xa2, 0xf6, 0x4b, 0xb2, 0xcb, 0xfd, 0xf1],
);
const SAMPLER: Guid = Guid(
    0xda6fea51, 0x564c, 0x4487, [0x98, 0x10, 0xf0, 0xd0, 0xf9, 0xb4, 0xe3, 0xa5],
);
const RASTERIZER: Guid = Guid(
    0x9bb4ab81, 0xab1a, 0x4d8f, [0xb5, 0x06, 0xfc, 0x04, 0x20, 0x0b, 0x6e, 0xe7],
);
const RESOURCE: Guid = Guid(
    0xdc8e63f3,
    0xd12b,
    0x4952,
    [0xb4, 0x7b, 0x5e, 0x45, 0x02, 0x6a, 0x86, 0x2d],
);
pub(crate) const DXGI_DEVICE: Guid = Guid(
    0x54ec77fa,
    0x1377,
    0x44e6,
    [0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c],
);

const DXGI_DEVICE1: Guid = Guid(
    0x77db970f, 0x6276, 0x48ba, [0xba, 0x28, 0x07, 0x01, 0x43, 0xb4, 0x39, 0x2c],
);
const DEFAULT_FRAME_LATENCY: u32 = 3;

#[repr(C)]
struct Interface {
    table: *const usize,
    owner: *mut Device,
}

const MAX_RASTER_RECTS: usize = 16;
const VERTEX_SLOTS: usize = 32;
const SAMPLER_SLOTS: usize = 16;
const CONSTANT_SLOTS: usize = 14;
const CONSTANT_BUFFER: u32 = 4;
const STREAM_OUTPUT: u32 = 0x10;
const STREAM_OUTPUT_SLOTS: usize = 4;
type Viewport = [f32; 6];
type Rect = [i32; 4];

#[derive(Default)]
struct ContextState {
    topology: u32,
    input_layout: Option<Arc<InputLayout>>,
    rasterizer: Option<Arc<RasterizerState>>,
    depth_stencil: Option<Arc<DepthStencilState>>,
    stencil_reference: u32,
    blend: BlendBinding,
    samplers: [[Option<Arc<SamplerState>>; SAMPLER_SLOTS]; 6],
    shader_resources: [Vec<Option<Arc<TextureView>>>; 6],
    render_targets: [Option<Arc<TextureView>>; 8],
    compute_uavs: [Option<Arc<TextureView>>; 8],
    output_uavs: [Option<Arc<TextureView>>; 8],
    viewports: Vec<Viewport>,
    scissors: Vec<Rect>,
    index: Option<IndexBinding>,
    vertices: [VertexBinding; VERTEX_SLOTS],
    stream_outputs: [Option<StreamOutputBinding>; STREAM_OUTPUT_SLOTS],
    constants: [[Option<Arc<Buffer>>; CONSTANT_SLOTS]; 6],
    predicate: Option<Arc<DeviceQuery>>,
    predicate_value: u32,
}

struct BlendBinding {
    state: Option<Arc<BlendState>>,
    factor: [f32; 4],
    sample_mask: u32,
}

impl Default for BlendBinding {
    fn default() -> Self {
        Self { state: None, factor: [1.0; 4], sample_mask: u32::MAX }
    }
}

#[derive(Default)]
struct VertexBinding {
    buffer: Option<Arc<Buffer>>,
    stride: u32,
    offset: u32,
}

struct StreamOutputBinding {
    buffer: Arc<Buffer>,
    // UINT_MAX requests append to the previous write position.
    _offset: u32,
}

struct IndexBinding {
    buffer: Arc<Buffer>,
    format: u32,
    offset: u32,
}

struct Device {
    device: Interface,
    context: Interface,
    dxgi: Interface,
    refs: AtomicU32,
    adapter: usize,
    adapter_object: std::sync::Arc<Object>,
    native: host::Device,
    level: u32,
    flags: u32,
    exception_mode: AtomicU32,
    gpu_thread_priority: AtomicI32,
    maximum_frame_latency: AtomicU32,
    private_data: PrivateData,
    context_data: PrivateData,
    staging_access: Mutex<()>,
    pipeline: Mutex<ContextState>,
    rasterizers: StateCache<10>,
    depth_stencils: StateCache<13>,
    blends: StateCache<BLEND_DESC_WORDS>,
    samplers: StateCache<13>,
}

impl Drop for Device {
    fn drop(&mut self) {
        // Destroy internally held buffers before destroying the Vulkan device.
        *self.pipeline.get_mut().unwrap() = ContextState::default();
    }
}

const USAGE_DEFAULT: u32 = 0;
const USAGE_IMMUTABLE: u32 = 1;
const USAGE_DYNAMIC: u32 = 2;
const CPU_WRITE: u32 = 0x10000;
const CPU_READ: u32 = 0x20000;
const USAGE_STAGING: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct BufferDesc {
    bytes: u32,
    usage: u32,
    bind: u32,
    cpu: u32,
    misc: u32,
    stride: u32,
}

#[repr(C)]
struct Buffer {
    table: *const usize,
    dxgi_resource: *const usize,
    refs: Mutex<u32>,
    owner: *mut Device,
    desc: BufferDesc,
    native: Option<host::buffer::Buffer>,
    mapped: AtomicBool,
    eviction_priority: AtomicU32,
    private_data: PrivateData,
}

const TEXTURE_2D: Guid = Guid(
    0x6f15aaf2, 0xd208, 0x4e89, [0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c],
);
const GENERATE_MIPS: u32 = 1;
const RESOURCE_CLAMP: u32 = 0x80;
const TEXTURE_CUBE: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Texture2dDesc {
    width: u32,
    height: u32,
    mips: u32,
    array_size: u32,
    format: u32,
    samples: u32,
    quality: u32,
    usage: u32,
    bind: u32,
    cpu_access: u32,
    misc: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TextureData {
    pixels: *const u8,
    row_pitch: u32,
    _slice_pitch: u32,
}

struct TextureUpload {
    data: TextureData,
    region: host::command::ImageCopy,
    row_bytes: usize,
}

unsafe fn texture_uploads(
    desc: &Texture2dDesc, initial: *const TextureData, pixel_size: u32,
) -> Option<(Vec<TextureUpload>, u64)> {
    let mut uploads = Vec::new();
    let mut size = 0u64;
    if initial.is_null() {
        return Some((uploads, size));
    }
    for subresource in 0..desc.mips.checked_mul(desc.array_size)? {
        let data = unsafe { initial.add(subresource as usize).read_unaligned() };
        let mip = subresource % desc.mips;
        let layer = subresource / desc.mips;
        let width = (desc.width >> mip).max(1);
        let height = (desc.height >> mip).max(1);
        uploads.push(texture_upload(data, pixel_size, [mip, layer], [0; 3], [width, height, 1], &mut size)?);
    }
    Some((uploads, size))
}

fn texture_upload(
    data: TextureData, pixel_size: u32, [level, layer]: [u32; 2], origin: [i32; 3],
    extent: [u32; 3], size: &mut u64,
) -> Option<TextureUpload> {
    let [width, height, _] = extent;
    let row_bytes = width.checked_mul(pixel_size)?;
    if data.pixels.is_null() || data.row_pitch < row_bytes {
        return None;
    }
    let source_size = u64::from(height - 1) * u64::from(data.row_pitch) + u64::from(row_bytes);
    if source_size > isize::MAX as u64 {
        return None;
    }
    let offset = size.checked_next_multiple_of(u64::from(pixel_size.max(4)))?;
    *size = offset.checked_add(u64::from(row_bytes) * u64::from(height))?;
    if *size > isize::MAX as u64 {
        return None;
    }
    Some(TextureUpload {
        data,
        region: host::command::ImageCopy {
            offset, row_length: 0, image_height: 0,
            subresource: [1, level, layer, 1], origin, extent,
        },
        row_bytes: row_bytes as usize,
    })
}

unsafe fn upload_texture(
    device: &Device, image: &host::image::Image, initialize: Option<[u32; 2]>,
    uploads: &[TextureUpload], size: u64,
) -> Result<(), i32> {
    const FAIL: i32 = 0x8000_4005u32 as i32;
    let adapter = &host::adapters()[device.adapter];
    let staging = if size == 0 {
        None
    } else {
        Some(host::buffer::Buffer::new(&device.native, adapter.physical, size, 3)?)
    };
    if let Some(staging) = &staging {
        let mapping = staging.mapping().ok_or(FAIL)?.cast::<u8>();
        for upload in uploads {
            let destination = unsafe { mapping.add(upload.region.offset as usize) };
            for row in 0..upload.region.extent[1] as usize {
                unsafe {
                    ptr::copy_nonoverlapping(
                        upload.data.pixels.add(row * upload.data.row_pitch as usize),
                        destination.add(row * upload.row_bytes),
                        upload.row_bytes,
                    );
                }
            }
        }
    }
    let _queue = device.staging_access.lock().unwrap();
    let recording = host::command::Recording::new(&device.native, adapter.family).ok_or(FAIL)?;
    if let Some([mips, layers]) = initialize {
        recording.initialize_image_layers(image.handle, mips, layers);
    } else {
        recording.resource_barrier();
    }
    if let Some(staging) = &staging {
        for upload in uploads {
            recording.copy_image(staging.handle, image.handle, true, &upload.region);
        }
    }
    if !recording.close() || !recording.submit(&device.native) {
        return Err(if device.native.is_lost() { host::Device::REMOVED } else { FAIL });
    }
    Ok(())
}

#[repr(C)]
struct Texture2d {
    table: *const usize,
    surface: *const usize,
    dxgi_resource: *const usize,
    refs: Mutex<u32>,
    owner: *mut Device,
    desc: Texture2dDesc,
    image: host::image::Image,
    mappings: Mutex<HashMap<u32, TextureMapping>>,
    eviction_priority: AtomicU32,
    minimum_lod: AtomicU32,
    private_data: PrivateData,
}

impl Texture2d {
    fn minimum_lod(&self) -> f32 {
        f32::from_bits(self.minimum_lod.load(Ordering::Relaxed))
    }

    fn first_accessible_mip(&self) -> u32 {
        // Fractional LODs still reference the lower mip for linear filtering.
        self.minimum_lod() as u32
    }
}

unsafe extern "win64" fn create_texture2d(
    this: *const Interface, desc: *const Texture2dDesc, initial: *const TextureData, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let mut desc = unsafe { desc.read_unaligned() };
    if desc.width == 0 || desc.height == 0 || !(1..=2048).contains(&desc.array_size) || desc.samples == 0
        || desc.usage > 3 || desc.usage == USAGE_IMMUTABLE && initial.is_null()
    {
        return E_INVALIDARG;
    }
    let maximum_mips = u32::BITS - desc.width.max(desc.height).leading_zeros();
    if desc.mips > maximum_mips {
        return E_INVALIDARG;
    }
    if desc.mips == 0 {
        desc.mips = maximum_mips;
    }
    const SHADER_RESOURCE: u32 = 0x8;
    const RENDER_TARGET: u32 = 0x20;
    const UNORDERED_ACCESS: u32 = 0x80;
    if !matches!(desc.samples, 1 | 2 | 4 | 8 | 16 | 32) || desc.quality != 0
        || desc.misc & !(GENERATE_MIPS | TEXTURE_CUBE | RESOURCE_CLAMP) != 0
        || desc.bind & !(SHADER_RESOURCE | RENDER_TARGET | UNORDERED_ACCESS) != 0
    {
        return E_NOTIMPL;
    }
    let cube = desc.misc & TEXTURE_CUBE != 0;
    if cube && (desc.width != desc.height || !desc.array_size.is_multiple_of(6)
        || desc.samples != 1 || desc.usage == USAGE_STAGING)
    {
        return E_INVALIDARG;
    }
    if desc.samples > 1 && (desc.mips != 1 || desc.usage != USAGE_DEFAULT
        || desc.bind & (RENDER_TARGET | UNORDERED_ACCESS) != RENDER_TARGET
        || desc.misc != 0 || !initial.is_null())
    {
        return E_INVALIDARG;
    }
    match desc.usage {
        USAGE_DEFAULT | USAGE_IMMUTABLE if desc.cpu_access == 0 => {}
        USAGE_DYNAMIC if desc.cpu_access == CPU_WRITE && desc.bind == SHADER_RESOURCE
            && desc.mips == 1 && desc.array_size == 1 && desc.misc == 0 => {}
        USAGE_STAGING if desc.bind == 0 && desc.cpu_access != 0
            && desc.cpu_access & !(CPU_READ | CPU_WRITE) == 0 => {}
        _ => return E_NOTIMPL,
    }
    if desc.usage == USAGE_IMMUTABLE && desc.bind & (RENDER_TARGET | UNORDERED_ACCESS) != 0 {
        return E_INVALIDARG;
    }
    let Some(pixel_size) = host::image::pixel_size(desc.format) else {
        return DXGI_UNSUPPORTED;
    };
    let Some((uploads, size)) = (unsafe { texture_uploads(&desc, initial, pixel_size) }) else {
        return E_INVALIDARG;
    };
    let owner = unsafe { (*this).owner };
    let device = unsafe { &*owner };
    if device.native.is_lost() {
        return host::Device::REMOVED;
    }
    let physical = host::adapters()[device.adapter].physical;
    if desc.misc & GENERATE_MIPS != 0 {
        if desc.usage != USAGE_DEFAULT || desc.bind & (SHADER_RESOURCE | RENDER_TARGET)
            != SHADER_RESOURCE | RENDER_TARGET
        {
            return E_INVALIDARG;
        }
        if !host::image::supports_mip_blits(physical, desc.format) {
            return DXGI_UNSUPPORTED;
        }
    }
    let native_desc = super::resource::Desc {
        dimension: 3,
        alignment: 0,
        width: u64::from(desc.width),
        height: desc.height,
        depth: 1,
        mip_levels: desc.mips as u16,
        format: desc.format,
        samples: desc.samples,
        sample_quality: 0,
        layout: 0,
        flags: u32::from(desc.bind & RENDER_TARGET != 0)
            | (u32::from(desc.bind & UNORDERED_ACCESS != 0) << 2)
            | (u32::from(desc.bind & SHADER_RESOURCE == 0) << 3),
    };
    let create = if cube { host::image::Image::new_cube } else { host::image::Image::new_array };
    let Some(image) = create(&device.native, physical, &native_desc, desc.array_size) else {
        return DXGI_UNSUPPORTED;
    };
    if out.is_null() {
        return 1;
    }
    if let Err(error) = unsafe { upload_texture(device, &image, Some([desc.mips, desc.array_size]), &uploads, size) } {
        return error;
    }
    let texture = Arc::new(Texture2d {
        table: TEXTURE_2D_TABLE.as_ptr(),
        surface: surface::TABLE.as_ptr(),
        dxgi_resource: surface::RESOURCE_TABLE.as_ptr(),
        refs: Mutex::new(1),
        owner,
        desc,
        image,
        mappings: Mutex::new(HashMap::new()),
        eviction_priority: AtomicU32::new(0x7800_0000),
        minimum_lod: AtomicU32::new(0),
        private_data: PrivateData::default(),
    });
    unsafe {
        add_ref(this);
        out.write_unaligned(Arc::into_raw(texture) as usize);
    }
    0
}

unsafe extern "win64" fn texture_query(this: &Texture2d, iid: *const Guid, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let address = match unsafe { iid.as_ref() } {
        Some(&UNKNOWN | &RESOURCE | &CHILD | &TEXTURE_2D) => ptr::from_ref(this) as usize,
        Some(&surface::SURFACE)
            if this.desc.mips == 1 && this.desc.array_size == 1 =>
        {
            ptr::addr_of!(this.surface) as usize
        }
        Some(&surface::DXGI_RESOURCE | &surface::SUBOBJECT | &super::swapchain::DXGI_OBJECT) => {
            ptr::addr_of!(this.dxgi_resource) as usize
        }
        _ => return E_NOINTERFACE,
    };
    texture_add_ref(this);
    unsafe { out.write_unaligned(address) };
    0
}

extern "win64" fn texture_add_ref(this: &Texture2d) -> u32 {
    let mut refs = this.refs.lock().unwrap();
    if *refs == 0 {
        unsafe {
            Arc::increment_strong_count(ptr::from_ref(this));
            add_ref(&(*this.owner).device);
        }
    }
    *refs += 1;
    *refs
}

unsafe extern "win64" fn texture_release(this: *mut Texture2d) -> u32 {
    let texture = unsafe { &*this };
    let owner = texture.owner;
    let count = {
        let mut refs = texture.refs.lock().unwrap();
        *refs -= 1;
        *refs
    };
    if count == 0 {
        unsafe {
            Arc::decrement_strong_count(this);
            release(&(*owner).device);
        }
    }
    count
}

unsafe extern "win64" fn texture_device(this: &Texture2d, out: *mut usize) {
    unsafe { get_device(ptr::addr_of!((*this.owner).device), out) };
}

unsafe extern "win64" fn texture_type(_: &Texture2d, out: *mut u32) {
    if !out.is_null() {
        unsafe { out.write_unaligned(3) }; // D3D11_RESOURCE_DIMENSION_TEXTURE2D
    }
}

extern "win64" fn texture_set_priority(this: &Texture2d, priority: u32) {
    this.eviction_priority.store(priority, Ordering::Relaxed);
}

extern "win64" fn texture_priority(this: &Texture2d) -> u32 {
    this.eviction_priority.load(Ordering::Relaxed)
}

unsafe extern "win64" fn texture_desc(this: &Texture2d, out: *mut Texture2dDesc) {
    if !out.is_null() {
        unsafe { out.write_unaligned(this.desc) };
    }
}

const VIEW: Guid = Guid(
    0x839d1216, 0xbb2e, 0x412b, [0xb7, 0xf4, 0xa9, 0xdb, 0xeb, 0xe0, 0x8e, 0xd1],
);
const RENDER_TARGET_VIEW: Guid = Guid(
    0xdfdba067, 0x0b8d, 0x4865, [0x87, 0x5b, 0xd7, 0xb4, 0x51, 0x6c, 0xc1, 0x64],
);
const UNORDERED_ACCESS_VIEW: Guid = Guid(
    0x28acf509, 0x7f5c, 0x48f6, [0x86, 0x11, 0xf3, 0x16, 0x01, 0x0a, 0x63, 0x80],
);

#[repr(C)]
struct TextureView {
    table: *const usize,
    refs: Mutex<u32>,
    _native: host::image::ImageView,
    texture: Arc<Texture2d>,
    desc: [u32; 6],
    layers: [u32; 2],
    private_data: PrivateData,
}

unsafe extern "win64" fn create_render_target_view(
    this: *const Interface, resource: *const Texture2d, desc: *const u32, out: *mut usize,
) -> i32 {
    unsafe { create_single_mip_view(this, resource, desc, out, 0x20, &RTV_TABLE) }
}

unsafe extern "win64" fn create_unordered_access_view(
    this: *const Interface, resource: *const Texture2d, desc: *const u32, out: *mut usize,
) -> i32 {
    unsafe { create_single_mip_view(this, resource, desc, out, 0x80, &UAV_TABLE) }
}

unsafe fn create_single_mip_view(
    this: *const Interface, resource: *const Texture2d, desc: *const u32, out: *mut usize,
    bind: u32, vtable: &'static [usize; 9],
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    let Some(texture) = (unsafe { matching_texture(this, resource) }) else {
        return E_INVALIDARG;
    };
    if texture.desc.bind & bind == 0 {
        return E_INVALIDARG;
    }
    let [format, dimension] = if desc.is_null() {
        [texture.desc.format, default_view_dimension(texture)]
    } else { unsafe { desc.cast::<[u32; 2]>().read_unaligned() } };
    let format = if format == 0 { texture.desc.format } else { format };
    let mip = if desc.is_null() || texture.desc.samples > 1 { 0 }
        else { unsafe { desc.add(2).read_unaligned() } };
    if format != texture.desc.format || mip >= texture.desc.mips {
        return E_INVALIDARG;
    }
    let Some(layers) = (unsafe { view_layers(texture, dimension, desc, 3) }) else {
        return E_INVALIDARG;
    };
    let [first, count] = if matches!(dimension, 5 | 7) { layers } else { [0; 2] };
    unsafe { publish_texture_view(texture, [format, dimension, mip, first, count, 0], 1, layers, vtable, out) }
}

fn default_view_dimension(texture: &Texture2d) -> u32 {
    4 + u32::from(texture.desc.array_size > 1) + 2 * u32::from(texture.desc.samples > 1)
}

unsafe fn view_layers(texture: &Texture2d, dimension: u32, desc: *const u32, layer_word: usize) -> Option<[u32; 2]> {
    match dimension {
        4 if texture.desc.samples == 1 && texture.desc.array_size == 1 => Some([0, 1]),
        6 if texture.desc.samples > 1 && texture.desc.array_size == 1 => Some([0, 1]),
        5 | 7 if (dimension == 7) == (texture.desc.samples > 1) => {
            let [first, count] = if desc.is_null() {
                [0, texture.desc.array_size]
            } else {
                let offset = if dimension == 7 { 2 } else { layer_word };
                unsafe { desc.add(offset).cast::<[u32; 2]>().read_unaligned() }
            };
            (count != 0 && first.checked_add(count)? <= texture.desc.array_size).then_some([first, count])
        }
        _ => None,
    }
}

const SHADER_RESOURCE_VIEW: Guid = Guid(
    0xb0e06fe0, 0x8192, 0x4e1a, [0xb1, 0xca, 0x36, 0xd7, 0x41, 0x47, 0x10, 0xb2],
);

unsafe extern "win64" fn create_shader_resource_view(
    this: *const Interface, resource: *const Texture2d, desc: *const u32, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    let Some(texture) = (unsafe { matching_texture(this, resource) }) else {
        return E_INVALIDARG;
    };
    if texture.desc.bind & 8 == 0 {
        return E_INVALIDARG;
    }
    let [format, dimension] = if desc.is_null() {
        let dimension = if texture.desc.misc & TEXTURE_CUBE != 0 {
            if texture.desc.array_size == 6 { 9 } else { 10 }
        } else {
            default_view_dimension(texture)
        };
        [texture.desc.format, dimension]
    } else { unsafe { desc.cast::<[u32; 2]>().read_unaligned() } };
    let [first_mip, mips] = if desc.is_null() || texture.desc.samples > 1 {
        [0, texture.desc.mips]
    } else { unsafe { desc.add(2).cast::<[u32; 2]>().read_unaligned() } };
    let format = if format == 0 { texture.desc.format } else { format };
    if format != texture.desc.format || first_mip >= texture.desc.mips {
        return E_INVALIDARG;
    }
    let remaining = texture.desc.mips - first_mip;
    let mips = if mips == u32::MAX { remaining } else { mips };
    if mips == 0 || mips > remaining {
        return E_INVALIDARG;
    }
    let Some(layers) = (unsafe {
        if matches!(dimension, 9 | 10) { cube_view_layers(texture, dimension, desc) }
        else { view_layers(texture, dimension, desc, 4) }
    }) else {
        return E_INVALIDARG;
    };
    let [first, count] = match dimension {
        5 | 7 => layers,
        10 => [layers[0], layers[1] / 6],
        _ => [0; 2],
    };
    unsafe {
        publish_texture_view(texture, [format, dimension, first_mip, mips, first, count], mips, layers, &SRV_TABLE, out)
    }
}

unsafe fn cube_view_layers(texture: &Texture2d, dimension: u32, desc: *const u32) -> Option<[u32; 2]> {
    if texture.desc.misc & TEXTURE_CUBE == 0 {
        return None;
    }
    if dimension == 9 {
        return Some([0, 6]);
    }
    if !unsafe { (*texture.owner).native.cube_arrays } {
        return None;
    }
    let [first, cubes] = if desc.is_null() {
        [0, texture.desc.array_size / 6]
    } else {
        unsafe { desc.add(4).cast::<[u32; 2]>().read_unaligned() }
    };
    let count = cubes.checked_mul(6)?;
    (count != 0 && first.checked_add(count)? <= texture.desc.array_size).then_some([first, count])
}

unsafe fn publish_texture_view(
    texture: &Texture2d, desc: [u32; 6], mips: u32, layers: [u32; 2], vtable: &'static [usize; 9], out: *mut usize,
) -> i32 {
    if unsafe { (*texture.owner).native.is_lost() } {
        return host::Device::REMOVED;
    }
    if out.is_null() {
        return 1;
    }
    let native = match desc[1] {
        9 | 10 => texture.image.view_cube(desc[2], mips, layers, desc[1] == 10),
        dimension => texture.image.view_layers(desc[2], mips, [0; 4], layers, matches!(dimension, 5 | 7)),
    };
    let Some(native) = native else {
        return DXGI_UNSUPPORTED;
    };
    texture_add_ref(texture);
    let texture_ptr = ptr::from_ref(texture);
    unsafe { Arc::increment_strong_count(texture_ptr) };
    let view = Arc::new(TextureView {
        table: vtable.as_ptr(),
        refs: Mutex::new(1),
        _native: native,
        texture: unsafe { Arc::from_raw(texture_ptr) },
        desc,
        layers,
        private_data: PrivateData::default(),
    });
    unsafe { out.write_unaligned(Arc::into_raw(view) as usize) };
    0
}

unsafe extern "win64" fn image_view_query(this: &TextureView, iid: *const Guid, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let concrete = if this.table == RTV_TABLE.as_ptr() {
        RENDER_TARGET_VIEW
    } else if this.table == UAV_TABLE.as_ptr() {
        UNORDERED_ACCESS_VIEW
    } else {
        SHADER_RESOURCE_VIEW
    };
    let iid = unsafe { iid.as_ref() };
    if !matches!(iid, Some(&UNKNOWN | &CHILD | &VIEW)) && iid != Some(&concrete) {
        return E_NOINTERFACE;
    }
    image_view_add_ref(this);
    unsafe { out.write_unaligned(ptr::from_ref(this) as usize) };
    0
}

extern "win64" fn image_view_add_ref(this: &TextureView) -> u32 {
    let mut refs = this.refs.lock().unwrap();
    if *refs == 0 {
        unsafe { Arc::increment_strong_count(ptr::from_ref(this)) };
        texture_add_ref(&this.texture);
    }
    *refs += 1;
    *refs
}

unsafe extern "win64" fn image_view_release(this: *mut TextureView) -> u32 {
    let view = unsafe { &*this };
    let texture = Arc::as_ptr(&view.texture).cast_mut();
    let count = {
        let mut refs = view.refs.lock().unwrap();
        *refs -= 1;
        *refs
    };
    // Context bindings keep native allocations alive without holding guest
    // references back to the device that owns the context.
    if count == 0 {
        unsafe {
            Arc::decrement_strong_count(this);
            texture_release(texture);
        }
    }
    count
}

unsafe extern "win64" fn image_view_device(this: &TextureView, out: *mut usize) {
    unsafe { texture_device(&this.texture, out) };
}

unsafe extern "win64" fn image_view_resource(this: &TextureView, out: *mut usize) {
    if !out.is_null() {
        texture_add_ref(&this.texture);
        unsafe { out.write_unaligned(Arc::as_ptr(&this.texture) as usize) };
    }
}

unsafe extern "win64" fn single_mip_view_desc(this: &TextureView, out: *mut [u32; 5]) {
    if !out.is_null() {
        let [format, dimension, mip, first, count, _] = this.desc;
        let fields = if dimension == 7 { [format, dimension, first, count, 0] }
            else { [format, dimension, mip, first, count] };
        unsafe { out.write_unaligned(fields) };
    }
}

unsafe extern "win64" fn srv_desc(this: &TextureView, out: *mut [u32; 6]) {
    if !out.is_null() {
        let [format, dimension, _, _, first, count] = this.desc;
        let fields = match dimension {
            6 => [format, dimension, 0, 0, 0, 0],
            7 => [format, dimension, first, count, 0, 0],
            _ => this.desc,
        };
        unsafe { out.write_unaligned(fields) };
    }
}

unsafe extern "win64" fn clear_render_target_view(
    this: *const Interface, view: *const TextureView, rgba: *const [f32; 4],
) {
    unsafe { clear_texture_view(this, view, rgba, &RTV_TABLE) };
}

unsafe extern "win64" fn clear_unordered_access_view_float(
    this: *const Interface, view: *const TextureView, rgba: *const [f32; 4],
) {
    unsafe { clear_texture_view(this, view, rgba, &UAV_TABLE) };
}

unsafe extern "win64" fn clear_unordered_access_view_uint(
    this: *const Interface, view: *const TextureView, values: *const [u32; 4],
) {
    if values.is_null() {
        return;
    }
    let Some((view, texture)) = (unsafe { matching_texture_view(this, view, &UAV_TABLE) }) else {
        return;
    };
    let mip = view.desc[2];
    if mip < texture.first_accessible_mip() {
        return;
    }
    let Some((pixel, bytes)) = host::image::uint_clear_pixel(view.desc[0], unsafe { values.read_unaligned() }) else {
        return;
    };
    let width = (texture.desc.width >> mip).max(1);
    let height = (texture.desc.height >> mip).max(1);
    let row = pixel[..bytes].repeat(width as usize);
    let data = TextureData { pixels: row.as_ptr(), row_pitch: row.len() as u32, _slice_pitch: 0 };
    let mut size = 0;
    let [first, count] = view.layers;
    let mut uploads = Vec::with_capacity(count as usize);
    for layer in first..first + count {
        let Some(mut upload) = texture_upload(data, bytes as u32, [mip, layer], [0; 3], [width, height, 1], &mut size)
        else {
            return;
        };
        // Reuse the packed row for every row and slice.
        upload.data.row_pitch = 0;
        uploads.push(upload);
    }
    let device = unsafe { &*texture.owner };
    if !device.native.is_lost() {
        let _ = unsafe { upload_texture(device, &texture.image, None, &uploads, size) };
    }
}

unsafe fn matching_texture_view<'a>(
    this: *const Interface, view: *const TextureView, table: &[usize; 9],
) -> Option<(&'a TextureView, &'a Texture2d)> {
    if view.is_null() || unsafe { view.cast::<usize>().read() } != table.as_ptr() as usize {
        return None;
    }
    let view = unsafe { &*view };
    let texture = view.texture.as_ref();
    (texture.owner == unsafe { (*this).owner }).then_some((view, texture))
}

const SHADER_RESOURCE_SLOTS: u32 = 128;

fn shader_resource_overlaps_target(resource: &TextureView, target: &TextureView) -> bool {
    Arc::ptr_eq(&resource.texture, &target.texture)
        && (resource.desc[2]..resource.desc[2] + resource.desc[3]).contains(&target.desc[2])
        && view_layers_overlap(resource, target)
}

fn view_layers_overlap(left: &TextureView, right: &TextureView) -> bool {
    left.layers[0] < right.layers[0] + right.layers[1]
        && right.layers[0] < left.layers[0] + left.layers[1]
}

fn writable_views_overlap(left: &TextureView, right: &TextureView) -> bool {
    Arc::ptr_eq(&left.texture, &right.texture) && left.desc[2] == right.desc[2]
        && view_layers_overlap(left, right)
}

unsafe fn retain_texture_view(view: *const TextureView) -> Arc<TextureView> {
    unsafe {
        Arc::increment_strong_count(view);
        Arc::from_raw(view)
    }
}

unsafe extern "win64" fn set_shader_resources<const STAGE: usize>(
    this: *const Interface, start: u32, count: u32, input: *const *const TextureView,
) {
    let Some(end) = start.checked_add(count).filter(|&end| end <= SHADER_RESOURCE_SLOTS) else {
        return;
    };
    if count == 0 {
        return;
    }
    let mut pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let ContextState { shader_resources, render_targets, compute_uavs, output_uavs, .. } = &mut *pipeline;
    let slots = &mut shader_resources[STAGE];
    slots.resize_with(slots.len().max(end as usize), || None);
    let mut released = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        let view = if input.is_null() { ptr::null() } else { unsafe { input.add(index).read_unaligned() } };
        let binding = unsafe { matching_texture_view(this, view, &SRV_TABLE) }
            .filter(|(view, _)| !render_targets.iter().chain(compute_uavs.iter()).chain(output_uavs.iter()).flatten().any(|target| {
                shader_resource_overlaps_target(view, target)
            }))
            .map(|_| unsafe { retain_texture_view(view) });
        released.push(std::mem::replace(&mut slots[start as usize + index], binding));
    }
    drop(pipeline);
    drop(released);
}

unsafe extern "win64" fn get_shader_resources<const STAGE: usize>(
    this: *const Interface, start: u32, count: u32, output: *mut *const TextureView,
) {
    let Some(end) = start.checked_add(count).filter(|&end| end <= SHADER_RESOURCE_SLOTS) else {
        return;
    };
    if output.is_null() {
        return;
    }
    let pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let slots = &pipeline.shader_resources[STAGE];
    for index in start..end {
        let view = slots.get(index as usize).and_then(Option::as_ref).map_or(ptr::null(), |view| {
            image_view_add_ref(view);
            Arc::as_ptr(view)
        });
        unsafe { output.add((index - start) as usize).write_unaligned(view) };
    }
}

type OutputBindings = [Option<Arc<TextureView>>; 8];

unsafe fn collect_render_targets(
    this: *const Interface, count: u32, targets: *const *const TextureView, depth: usize,
) -> Option<OutputBindings> {
    if count > 8 || depth != 0 || (targets.is_null() && count != 0) {
        return None;
    }
    let mut bindings: [Option<Arc<TextureView>>; 8] = Default::default();
    let mut extent = None;
    for index in 0..count as usize {
        let address = unsafe { targets.add(index).read_unaligned() };
        if address.is_null() {
            continue;
        }
        let Some((target, texture)) = (unsafe { matching_texture_view(this, address, &RTV_TABLE) }) else {
            return None;
        };
        let mip = target.desc[2];
        let dimensions = [(texture.desc.width >> mip).max(1), (texture.desc.height >> mip).max(1), target.layers[1]];
        if extent.is_some_and(|extent| dimensions != extent)
            || bindings.iter().flatten().any(|prior| writable_views_overlap(prior, target))
        {
            return None;
        }
        extent = Some(dimensions);
        bindings[index] = Some(unsafe { retain_texture_view(address) });
    }
    Some(bindings)
}

unsafe extern "win64" fn set_render_targets(
    this: *const Interface, count: u32, targets: *const *const TextureView, depth: usize,
) {
    if count <= 8 {
        unsafe { set_output_views(this, count, targets, depth, 0, u32::MAX, ptr::null(), ptr::null()) };
    }
}

unsafe extern "win64" fn set_output_views(
    this: *const Interface,
    target_count: u32,
    targets: *const *const TextureView,
    depth: usize,
    uav_start: u32,
    uav_count: u32,
    uavs: *const *const TextureView,
    _: *const u32,
) {
    let render_targets = if target_count == u32::MAX {
        None
    } else {
        let Some(targets) = (unsafe { collect_render_targets(this, target_count, targets, depth) }) else {
            return;
        };
        Some(targets)
    };
    let output_uavs = if uav_count == u32::MAX {
        None
    } else {
        let Some(end) = uav_start.checked_add(uav_count).filter(|&end| end <= 8) else { return };
        if (render_targets.is_some() && uav_start < target_count) || (uavs.is_null() && uav_count != 0) {
            return;
        }
        let mut bindings: OutputBindings = Default::default();
        for slot in uav_start..end {
            let address = unsafe { uavs.add((slot - uav_start) as usize).read_unaligned() };
            if address.is_null() {
                continue;
            }
            let Some((view, _)) = (unsafe { matching_texture_view(this, address, &UAV_TABLE) }) else {
                return;
            };
            if bindings.iter().chain(render_targets.iter().flatten()).flatten()
                .any(|prior| writable_views_overlap(prior, view))
            {
                return;
            }
            bindings[slot as usize] = Some(unsafe { retain_texture_view(address) });
        }
        Some(bindings)
    };
    if render_targets.is_none() && output_uavs.is_none() {
        return;
    }
    let new_outputs = || render_targets.iter().chain(output_uavs.iter()).flatten().flatten();
    let mut pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let mut retired = Vec::new();
    for slot in pipeline.shader_resources.iter_mut().flat_map(|stage| stage.iter_mut()) {
        if slot.as_ref().is_some_and(|resource| new_outputs().any(|output| shader_resource_overlaps_target(resource, output))) {
            retired.push(slot.take());
        }
    }
    for slot in &mut pipeline.compute_uavs {
        if slot.as_ref().is_some_and(|uav| new_outputs().any(|output| writable_views_overlap(uav, output))) {
            retired.push(slot.take());
        }
    }
    if let (None, Some(uavs)) = (&render_targets, &output_uavs) {
        for (index, slot) in pipeline.render_targets.iter_mut().enumerate() {
            if index as u32 >= uav_start || slot.as_ref().is_some_and(|target| {
                uavs.iter().flatten().any(|uav| writable_views_overlap(target, uav))
            }) {
                retired.push(slot.take());
            }
        }
    }
    if let (Some(targets), None) = (&render_targets, &output_uavs) {
        for (index, slot) in pipeline.output_uavs.iter_mut().enumerate() {
            if (index as u32) < target_count || slot.as_ref().is_some_and(|uav| {
                targets.iter().flatten().any(|target| writable_views_overlap(target, uav))
            }) {
                retired.push(slot.take());
            }
        }
    }
    if let Some(targets) = render_targets {
        retired.extend(std::mem::replace(&mut pipeline.render_targets, targets));
    }
    if let Some(uavs) = output_uavs {
        retired.extend(std::mem::replace(&mut pipeline.output_uavs, uavs));
    }
    drop(pipeline);
    drop(retired);
}

unsafe fn write_output_views(views: &[Option<Arc<TextureView>>], output: *mut *const TextureView) {
    if output.is_null() {
        return;
    }
    for (index, binding) in views.iter().enumerate() {
        let view = binding.as_ref().map_or(ptr::null(), |view| {
            image_view_add_ref(view);
            Arc::as_ptr(view)
        });
        unsafe { output.add(index).write_unaligned(view) };
    }
}

unsafe extern "win64" fn get_render_targets(
    this: *const Interface, count: u32, targets: *mut *const TextureView, depth: *mut usize,
) {
    unsafe { get_output_views(this, count, targets, depth, 0, 0, ptr::null_mut()) };
}

unsafe extern "win64" fn get_output_views(
    this: *const Interface, count: u32, targets: *mut *const TextureView, depth: *mut usize,
    uav_start: u32, uav_count: u32, uavs: *mut *const TextureView,
) {
    let Some(end) = uav_start.checked_add(uav_count).filter(|&end| end <= 8) else { return };
    if count > 8 {
        return;
    }
    if !depth.is_null() {
        unsafe { depth.write_unaligned(0) };
    }
    let pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    unsafe {
        write_output_views(&pipeline.render_targets[..count as usize], targets);
        write_output_views(&pipeline.output_uavs[uav_start as usize..end as usize], uavs);
    }
}

unsafe extern "win64" fn set_compute_uavs(
    this: *const Interface, start: u32, count: u32, input: *const *const TextureView, _: *const u32,
) {
    let Some(end) = start.checked_add(count).filter(|&end| end <= 8) else {
        return;
    };
    let mut bindings: [Option<Arc<TextureView>>; 8] = Default::default();
    for index in start..end {
        let view = if input.is_null() { ptr::null() } else {
            unsafe { input.add((index - start) as usize).read_unaligned() }
        };
        if let Some((view_ref, _)) = unsafe { matching_texture_view(this, view, &UAV_TABLE) } {
            if bindings.iter().flatten().any(|prior| writable_views_overlap(prior, view_ref)) {
                return;
            }
            bindings[index as usize] = Some(unsafe { retain_texture_view(view) });
        }
    }
    let mut pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let mut retired = Vec::new();
    for slot in pipeline.shader_resources.iter_mut().flat_map(|stage| stage.iter_mut()) {
        if slot.as_ref().is_some_and(|resource| bindings.iter().flatten().any(|output| {
            shader_resource_overlaps_target(resource, output)
        })) {
            retired.push(slot.take());
        }
    }
    for slot in &mut pipeline.render_targets {
        if slot.as_ref().is_some_and(|target| bindings.iter().flatten().any(|output| writable_views_overlap(target, output))) {
            retired.push(slot.take());
        }
    }
    for slot in &mut pipeline.output_uavs {
        if slot.as_ref().is_some_and(|target| bindings.iter().flatten().any(|output| writable_views_overlap(target, output))) {
            retired.push(slot.take());
        }
    }
    for (index, slot) in pipeline.compute_uavs.iter_mut().enumerate() {
        if (start as usize..end as usize).contains(&index) {
            retired.push(std::mem::replace(slot, bindings[index].clone()));
        } else if slot.as_ref().is_some_and(|prior| bindings.iter().flatten().any(|output| writable_views_overlap(prior, output))) {
            retired.push(slot.take());
        }
    }
    drop(pipeline);
    drop(retired);
}

unsafe extern "win64" fn get_compute_uavs(
    this: *const Interface, start: u32, count: u32, output: *mut *const TextureView,
) {
    let Some(end) = start.checked_add(count).filter(|&end| end <= 8) else {
        return;
    };
    if output.is_null() {
        return;
    }
    let pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    for (index, binding) in pipeline.compute_uavs[start as usize..end as usize].iter().enumerate() {
        let view = binding.as_ref().map_or(ptr::null(), |view| {
            image_view_add_ref(view);
            Arc::as_ptr(view)
        });
        unsafe { output.add(index).write_unaligned(view) };
    }
}

unsafe extern "win64" fn set_resource_min_lod(this: *const Interface, resource: *const Texture2d, lod: f32) {
    let Some(texture) = (unsafe { matching_texture(this, resource) }) else { return };
    if texture.desc.misc & RESOURCE_CLAMP != 0 && lod.is_finite() {
        let lod = lod.clamp(0., texture.desc.mips as f32);
        texture.minimum_lod.store(lod.to_bits(), Ordering::Relaxed);
    }
}

unsafe extern "win64" fn get_resource_min_lod(this: *const Interface, resource: *const Texture2d) -> f32 {
    unsafe { matching_texture(this, resource) }.map_or(0., Texture2d::minimum_lod)
}

unsafe extern "win64" fn generate_mips(this: *const Interface, view: *const TextureView) {
    let Some((view, texture)) = (unsafe { matching_texture_view(this, view, &SRV_TABLE) }) else {
        return;
    };
    let first = view.desc[2];
    let count = view.desc[3];
    let start = first.max(texture.first_accessible_mip());
    if texture.desc.misc & GENERATE_MIPS == 0 || start + 1 >= first + count {
        return;
    }
    record_texture_copy(texture, |recording| {
        for level in start + 1..first + count {
            recording.blit_mip(texture.image.handle, level, texture.desc.width, texture.desc.height, view.layers);
        }
    });
}

unsafe fn clear_texture_view(
    this: *const Interface, view: *const TextureView, rgba: *const [f32; 4], table: &[usize; 9],
) {
    if rgba.is_null() {
        return;
    }
    let Some((view, texture)) = (unsafe { matching_texture_view(this, view, table) }) else {
        return;
    };
    if view.desc[2] < texture.first_accessible_mip() {
        return;
    }
    let color = unsafe { rgba.read_unaligned() };
    record_texture_copy(texture, |recording| recording.clear_color_layers(texture.image.handle, view.desc[2], &color, view.layers));
}

const QUERY_EVENT: u32 = 0;
const QUERY_OCCLUSION: u32 = 1;
const QUERY_TIMESTAMP: u32 = 2;
const QUERY_TIMESTAMP_DISJOINT: u32 = 3;
const QUERY_PIPELINE_STATISTICS: u32 = 4;
const QUERY_OCCLUSION_PREDICATE: u32 = 5;
const QUERY_SO_STATISTICS: u32 = 6;

fn is_predicate(kind: u32) -> bool {
    matches!(kind, QUERY_OCCLUSION_PREDICATE | 7 | 9 | 11 | 13 | 15)
}

enum QueryState {
    Idle,
    Begun,
    Submitted(Result<QuerySubmission, i32>),
}

enum QuerySubmission {
    Value(host::command::Completion, u64),
    Timestamp(host::command::TimestampSubmission),
    Disjoint(host::command::Completion, u64),
}

#[repr(C)]
struct DeviceQuery {
    table: *const usize,
    refs: Mutex<u32>,
    owner: *mut Device,
    kind: u32,
    flags: u32,
    state: Mutex<QueryState>,
    private_data: PrivateData,
}

unsafe extern "win64" fn create_query(this: *const Interface, desc: *const [u32; 2], out: *mut usize) -> i32 {
    unsafe { create_query_object(this, desc, out, false) }
}

unsafe extern "win64" fn create_predicate(this: *const Interface, desc: *const [u32; 2], out: *mut usize) -> i32 {
    unsafe { create_query_object(this, desc, out, true) }
}

unsafe fn create_query_object(this: *const Interface, desc: *const [u32; 2], out: *mut usize, predicate: bool) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let [kind, flags] = unsafe { desc.read_unaligned() };
    if kind > 15 || (predicate && !is_predicate(kind)) {
        return E_INVALIDARG;
    }
    if flags != 0 && (kind != QUERY_OCCLUSION_PREDICATE || flags != 1) {
        return E_INVALIDARG;
    }
    let owner = unsafe { (*this).owner };
    if matches!(kind, QUERY_TIMESTAMP | QUERY_TIMESTAMP_DISJOINT)
        && unsafe { (*owner).native.timestamp_frequency.is_none() }
    {
        return DXGI_UNSUPPORTED;
    }
    if out.is_null() {
        return 1;
    }
    let query = Arc::new(DeviceQuery {
        table: QUERY_TABLE.as_ptr(),
        refs: Mutex::new(1),
        owner,
        kind,
        flags,
        state: Mutex::new(QueryState::Idle),
        private_data: PrivateData::default(),
    });
    unsafe {
        add_ref(this);
        out.write_unaligned(Arc::into_raw(query) as usize);
    }
    0
}

unsafe extern "win64" fn query_interface(
    this: *const DeviceQuery, iid: *const Guid, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let iid = unsafe { iid.as_ref() };
    if !matches!(iid, Some(&UNKNOWN | &CHILD | &QUERY | &ASYNCHRONOUS))
        && !(iid == Some(&PREDICATE) && is_predicate(unsafe { (*this).kind }))
    {
        return E_NOINTERFACE;
    }
    unsafe {
        query_add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn query_add_ref(query: *const DeviceQuery) -> u32 {
    let object = unsafe { &*query };
    let mut refs = object.refs.lock().unwrap();
    if *refs == 0 {
        // An immediate-context binding keeps the allocation alive.
        unsafe {
            Arc::increment_strong_count(query);
            add_ref(&(*object.owner).device);
        }
    }
    *refs += 1;
    *refs
}

unsafe extern "win64" fn query_release(query: *mut DeviceQuery) -> u32 {
    let object = unsafe { &*query };
    let owner = object.owner;
    let refs = {
        let mut refs = object.refs.lock().unwrap();
        *refs -= 1;
        *refs
    };
    if refs == 0 {
        unsafe {
            Arc::decrement_strong_count(query);
            release(&(*owner).device);
        }
    }
    refs
}

unsafe extern "win64" fn query_device(query: *const DeviceQuery, out: *mut usize) {
    unsafe { get_device(ptr::addr_of!((*(*query).owner).device), out) }
}

impl DeviceQuery {
    fn data_size(&self) -> u32 {
        match self.kind {
            QUERY_EVENT => 4,
            QUERY_TIMESTAMP | QUERY_OCCLUSION => 8,
            QUERY_TIMESTAMP_DISJOINT | QUERY_SO_STATISTICS | 8 | 10 | 12 | 14 => 16,
            QUERY_PIPELINE_STATISTICS => 88,
            kind if is_predicate(kind) => 4,
            _ => unreachable!(),
        }
    }
}

unsafe extern "win64" fn query_data_size(query: *const DeviceQuery) -> u32 {
    unsafe { (*query).data_size() }
}

unsafe extern "win64" fn query_desc(query: *const DeviceQuery, out: *mut [u32; 2]) {
    if !out.is_null() {
        unsafe { out.write_unaligned([(*query).kind, (*query).flags]) };
    }
}

unsafe fn matches_query(owner: *mut Device, query: *const DeviceQuery) -> bool {
    !query.is_null() && unsafe { (*query).table == QUERY_TABLE.as_ptr() && (*query).owner == owner }
}

unsafe extern "win64" fn begin_query(this: *const Interface, query: *const DeviceQuery) {
    if unsafe { matches_query((*this).owner, query) && !matches!((*query).kind, QUERY_EVENT | QUERY_TIMESTAMP) } {
        let pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
        if !pipeline.predicate.as_ref().is_some_and(|bound| Arc::as_ptr(bound) == query) {
            *unsafe { &*query }.state.lock().unwrap() = QueryState::Begun;
        }
    }
}

unsafe extern "win64" fn end_query(this: *const Interface, query: *const DeviceQuery) {
    let owner = unsafe { (*this).owner };
    if !unsafe { matches_query(owner, query) } {
        return;
    }
    let device = unsafe { &*owner };
    let pipeline = device.pipeline.lock().unwrap();
    if pipeline.predicate.as_ref().is_some_and(|bound| Arc::as_ptr(bound) == query) {
        return;
    }
    let query = unsafe { &*query };
    let mut state = query.state.lock().unwrap();
    drop(pipeline);
    if !matches!(query.kind, QUERY_EVENT | QUERY_TIMESTAMP) && !matches!(*state, QueryState::Begun) {
        return;
    }
    let _access = device.staging_access.lock().unwrap();
    let submit = || host::command::Completion::submit(&device.native);
    let result = match query.kind {
        QUERY_EVENT => submit().map(|fence| QuerySubmission::Value(fence, 1)),
        QUERY_TIMESTAMP => host::command::TimestampSubmission::submit(
            &device.native, host::adapters()[device.adapter].family,
        ).map(QuerySubmission::Timestamp),
        QUERY_TIMESTAMP_DISJOINT => submit().map(|fence| {
            QuerySubmission::Disjoint(fence, device.native.timestamp_frequency.unwrap())
        }),
        // The D3D11 context currently submits transfers and no draw calls.
        // Transfers produce no graphics pipeline or stream-output activity.
        _ => submit().map(|fence| QuerySubmission::Value(fence, 0)),
    };
    if let Err(error) = result.as_ref() {
        device.native.observe_queue_result(Err(*error));
    }
    *state = QueryState::Submitted(result);
}

unsafe extern "win64" fn set_predication(this: *const Interface, query: *const DeviceQuery, value: u32) {
    let owner = unsafe { (*this).owner };
    let mut pipeline = unsafe { &*owner }.pipeline.lock().unwrap();
    let binding = if query.is_null() {
        None
    } else {
        if !unsafe { matches_query(owner, query) && is_predicate((*query).kind) }
            || !matches!(*unsafe { &*query }.state.lock().unwrap(), QueryState::Submitted(Ok(_)))
        {
            return;
        }
        unsafe { Arc::increment_strong_count(query) };
        Some(unsafe { Arc::from_raw(query) })
    };
    pipeline.predicate = binding;
    pipeline.predicate_value = value;
}

unsafe extern "win64" fn get_predication(
    this: *const Interface, query: *mut *const DeviceQuery, value: *mut u32,
) {
    let pipeline = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    if !query.is_null() {
        let bound = pipeline.predicate.as_ref().map_or(ptr::null(), Arc::as_ptr);
        unsafe {
            if !bound.is_null() {
                query_add_ref(bound);
            }
            query.write_unaligned(bound);
        }
    }
    if !value.is_null() {
        unsafe { value.write_unaligned(pipeline.predicate_value) };
    }
}

unsafe extern "win64" fn get_query_data(
    this: *const Interface, query: *const DeviceQuery, out: *mut u8, size: u32, flags: u32,
) -> i32 {
    let owner = unsafe { (*this).owner };
    if !unsafe { matches_query(owner, query) } || flags & !1 != 0 {
        return E_INVALIDARG;
    }
    let query = unsafe { &*query };
    if query.flags != 0 {
        return 0x887a_0001u32 as i32;
    }
    if size != 0 && (size != query.data_size() || out.is_null()) {
        return E_INVALIDARG;
    }
    let native = unsafe { &(*owner).native };
    let state = query.state.lock().unwrap();
    let result = match &*state {
        QueryState::Idle | QueryState::Begun => return 0x887a_0001u32 as i32, // DXGI_ERROR_INVALID_CALL
        QueryState::Submitted(Err(error)) => Err(*error),
        QueryState::Submitted(Ok(QuerySubmission::Value(fence, value))) => {
            fence.ready().map(|ready| ready.then_some(*value))
        }
        QueryState::Submitted(Ok(QuerySubmission::Timestamp(timestamp))) => timestamp.read(),
        QueryState::Submitted(Ok(QuerySubmission::Disjoint(fence, frequency))) => {
            fence.ready().map(|ready| ready.then_some(*frequency))
        }
    };
    match result {
        Ok(Some(value)) => {
            unsafe {
                match size {
                    4 => out.cast::<u32>().write_unaligned(value as u32),
                    8 => out.cast::<u64>().write_unaligned(value),
                    16 => {
                        out.cast::<u64>().write_unaligned(value);
                        // Second stream-output counter, or BOOL Disjoint plus padding.
                        out.add(8).cast::<u64>().write_unaligned(0);
                    }
                    88 => out.write_bytes(0, 88),
                    _ => {}
                }
            }
            0
        }
        Ok(None) => 1, // S_FALSE
        Err(error) => {
            native.observe_queue_result(Err(error));
            if native.is_lost() {
                host::Device::REMOVED
            } else {
                0x8000_4005u32 as i32 // E_FAIL
            }
        }
    }
}

type RasterizerDesc = [u32; 10];
type RasterizerState = StateObject<10>;
const BLEND_TARGETS: usize = 8;
const BLEND_TARGET_WORDS: usize = 8;
const BLEND_DESC_WORDS: usize = 2 + BLEND_TARGETS * BLEND_TARGET_WORDS;
type BlendState = StateObject<BLEND_DESC_WORDS>;
type DepthStencilState = StateObject<13>;
type SamplerDesc = [u32; 13];
type SamplerState = StateObject<13>;
type StateCache<const N: usize> = Mutex<HashMap<[u32; N], Weak<StateObject<N>>>>;

#[repr(C)]
struct StateObject<const N: usize> {
    table: *const usize,
    refs: Mutex<u32>,
    owner: *mut Device,
    desc: [u32; N],
    iid: Guid,
    private_data: PrivateData,
}

const INPUT_LAYOUT: Guid = Guid(
    0xe4819ddc, 0x4cf0, 0x4025, [0xbd, 0x26, 0x5d, 0xe8, 0x2a, 0x3e, 0x07, 0xb7],
);
const INPUT_WORDS: usize = 1 + 32 * 6;
type InputLayout = StateObject<INPUT_WORDS>;

#[repr(C)]
#[derive(Clone, Copy)]
struct InputElement {
    semantic: *const std::ffi::c_char,
    index: u32,
    format: u32,
    slot: u32,
    offset: u32,
    class: u32,
    step: u32,
}

fn input_signature(bytes: &[u8]) -> Option<Vec<(&[u8], u32, u32)>> {
    fn word(bytes: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(offset..)?.get(..4)?.try_into().ok()?))
    }
    if bytes.get(..4)? != b"DXBC" || word(bytes, 24)? as usize != bytes.len() {
        return None;
    }
    let chunks = bytes.get(32..)?.get(..(word(bytes, 28)? as usize).checked_mul(4)?)?;
    for entry in chunks.chunks_exact(4) {
        let chunk = bytes.get(word(entry, 0)? as usize..)?;
        let extended = match chunk.get(..4)? {
            b"ISGN" => false,
            b"ISG1" => true,
            _ => continue,
        };
        let data = chunk.get(8..)?.get(..word(chunk, 4)? as usize)?;
        let count = word(data, 0)? as usize;
        let start = word(data, 4)? as usize;
        let stride = if extended { 32 } else { 24 };
        if count > 32 || start < 8 {
            return None;
        }
        let records = data.get(start..)?.get(..count.checked_mul(stride)?)?;
        return records.chunks_exact(stride).map(|record| {
            let base = if extended { 4 } else { 0 };
            let name = data.get(word(record, base)? as usize..)?;
            let end = name.iter().position(|&byte| byte == 0)?;
            Some((&name[..end], word(record, base + 4)?, word(record, base + 16)?))
        }).collect();
    }
    None
}

fn vertex_format_size(format: u32) -> Option<u32> {
    Some(match format {
        2..=4 => 16,
        6..=8 => 12,
        10..=14 | 16..=18 => 8,
        24..=26 | 28 | 30..=32 | 34..=38 | 41..=43 => 4,
        49..=52 | 54 | 56..=59 => 2,
        61..=64 => 1,
        _ => return None,
    })
}

unsafe extern "win64" fn create_input_layout(
    this: *const Interface, elements: *const InputElement, count: u32,
    bytecode: *const u8, length: usize, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if count > 32 || (count != 0 && elements.is_null()) || bytecode.is_null()
        || length > isize::MAX as usize
    {
        return E_INVALIDARG;
    }
    let Some(signature) = input_signature(unsafe { std::slice::from_raw_parts(bytecode, length) }) else {
        return E_INVALIDARG;
    };
    let mut desc = [0; INPUT_WORDS];
    desc[0] = count;
    let mut semantics: Vec<(&[u8], u32)> = Vec::with_capacity(count as usize);
    let mut slots = [None; VERTEX_SLOTS];
    for index in 0..count as usize {
        let element = unsafe { elements.add(index).read_unaligned() };
        let Some(slot) = slots.get_mut(element.slot as usize) else { return E_INVALIDARG };
        let Some(size) = vertex_format_size(element.format) else { return E_INVALIDARG };
        if element.semantic.is_null() || element.class > 1 || (element.class == 0 && element.step != 0) {
            return E_INVALIDARG;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(element.semantic) }.to_bytes();
        if name.is_empty() || semantics.iter().any(|&(other, index)| {
            index == element.index && name.eq_ignore_ascii_case(other)
        }) {
            return E_INVALIDARG;
        }
        semantics.push((name, element.index));
        let (end, class, step) = slot.unwrap_or((0u32, element.class, element.step));
        if (class, step) != (element.class, element.step) {
            return E_INVALIDARG;
        }
        let alignment = size.min(4);
        let offset = if element.offset == u32::MAX { end.next_multiple_of(alignment) } else { element.offset };
        let Some(end) = offset.checked_add(size).filter(|&end| end <= 2048) else { return E_INVALIDARG };
        *slot = Some((end, class, step));
        let register = signature.iter().find_map(|&(semantic, index, register)| {
            (index == element.index && name.eq_ignore_ascii_case(semantic)).then_some(register)
        }).unwrap_or(u32::MAX);
        let start = 1 + index * 6;
        desc[start..start + 6].copy_from_slice(&[register, element.slot, element.format, offset, class, step]);
    }
    if signature.iter().any(|&(name, index, _)| {
        !name.eq_ignore_ascii_case(b"SV_VertexID") && !name.eq_ignore_ascii_case(b"SV_InstanceID")
            && !semantics.iter().any(|&(other, slot)| slot == index && name.eq_ignore_ascii_case(other))
    }) {
        return E_INVALIDARG;
    }
    if out.is_null() {
        return 1;
    }
    let owner = unsafe { (*this).owner };
    let layout = Arc::new(InputLayout {
        table: INPUT_LAYOUT_TABLE.as_ptr(), refs: Mutex::new(1), owner, desc,
        iid: INPUT_LAYOUT, private_data: PrivateData::default(),
    });
    unsafe {
        add_ref(&(*owner).device);
        out.write_unaligned(Arc::into_raw(layout) as usize);
    }
    0
}

unsafe extern "win64" fn set_input_layout(this: *const Interface, layout: *const InputLayout) {
    let owner = unsafe { (*this).owner };
    let binding = if layout.is_null() {
        None
    } else {
        if unsafe { (*layout).table != INPUT_LAYOUT_TABLE.as_ptr() || (*layout).owner != owner } {
            return;
        }
        unsafe {
            Arc::increment_strong_count(layout);
            Some(Arc::from_raw(layout))
        }
    };
    let old = std::mem::replace(&mut unsafe { &*owner }.pipeline.lock().unwrap().input_layout, binding);
    drop(old);
}

unsafe extern "win64" fn get_input_layout(this: *const Interface, out: *mut *const InputLayout) {
    if out.is_null() {
        return;
    }
    let context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let layout = context.input_layout.as_ref().map_or(ptr::null(), Arc::as_ptr);
    if !layout.is_null() {
        unsafe { state_add_ref(layout) };
    }
    unsafe { out.write_unaligned(layout) };
}

unsafe extern "win64" fn create_rasterizer(
    this: *const Interface, desc: *const RasterizerDesc, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let mut desc = unsafe { desc.read_unaligned() };
    if !matches!(desc[0], 2 | 3) || !matches!(desc[1], 1..=3) {
        return E_INVALIDARG;
    }
    if out.is_null() {
        return 1; // S_FALSE for validation only.
    }
    for index in [2, 6, 7, 8, 9] {
        desc[index] = u32::from(desc[index] != 0);
    }
    let owner = unsafe { (*this).owner };
    let device = unsafe { &*owner };
    unsafe { cache_state(owner, &device.rasterizers, desc, &RASTERIZER_TABLE, RASTERIZER, out) }
}

unsafe extern "win64" fn create_blend(
    this: *const Interface, input: *const u32, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if input.is_null() {
        return E_INVALIDARG;
    }
    let mut desc = [0; BLEND_DESC_WORDS];
    desc[0] = u32::from(unsafe { input.read_unaligned() } != 0);
    desc[1] = u32::from(unsafe { input.add(1).read_unaligned() } != 0);
    let independent = desc[1] != 0;
    for (index, target) in desc[2..].chunks_exact_mut(BLEND_TARGET_WORDS).enumerate() {
        let source_index = if independent { index } else { 0 };
        let source = unsafe { input.add(2 + source_index * BLEND_TARGET_WORDS) };
        target[0] = u32::from(unsafe { source.read_unaligned() } != 0);
        // The write mask is a BYTE followed by three padding bytes.
        target[7] = u32::from(unsafe { source.add(7).cast::<u8>().read() });
        if target[7] & !0xf != 0 {
            return E_INVALIDARG;
        }
        if target[0] == 0 {
            target[1..7].copy_from_slice(&[2, 1, 1, 2, 1, 1]);
            continue;
        }
        for (offset, value) in target.iter_mut().enumerate().take(7).skip(1) {
            *value = unsafe { source.add(offset).read_unaligned() };
        }
        if ![target[1], target[2]].into_iter().all(|value| matches!(value, 1..=11 | 14..=19))
            || ![target[4], target[5]].into_iter().all(|value| matches!(value, 1..=2 | 5..=8 | 11 | 14..=15 | 18..=19))
            || ![target[3], target[6]].into_iter().all(|value| (1..=5).contains(&value))
        {
            return E_INVALIDARG;
        }
    }
    if out.is_null() {
        return 1;
    }
    let owner = unsafe { (*this).owner };
    let cache = unsafe { &(*owner).blends };
    unsafe { cache_state(owner, cache, desc, &BLEND_TABLE, BLEND, out) }
}

unsafe extern "win64" fn set_blend(
    this: *const Interface, state: *const BlendState, factor: *const [f32; 4], sample_mask: u32,
) {
    let owner = unsafe { (*this).owner };
    let state = if state.is_null() {
        None
    } else {
        if unsafe { (*state).table != BLEND_TABLE.as_ptr() || (*state).owner != owner } {
            return;
        }
        unsafe {
            Arc::increment_strong_count(state);
            Some(Arc::from_raw(state))
        }
    };
    let factor = if factor.is_null() { [1.0; 4] } else { unsafe { factor.read_unaligned() } };
    let previous = std::mem::replace(
        &mut unsafe { &*owner }.pipeline.lock().unwrap().blend,
        BlendBinding { state, factor, sample_mask },
    );
    drop(previous);
}

unsafe extern "win64" fn get_blend(
    this: *const Interface, out: *mut *const BlendState, factor: *mut [f32; 4], sample_mask: *mut u32,
) {
    let context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let blend = &context.blend;
    if !factor.is_null() {
        unsafe { factor.write_unaligned(blend.factor) };
    }
    if !sample_mask.is_null() {
        unsafe { sample_mask.write_unaligned(blend.sample_mask) };
    }
    if !out.is_null() {
        let state = blend.state.as_ref().map_or(ptr::null(), Arc::as_ptr);
        if !state.is_null() {
            unsafe { state_add_ref(state) };
        }
        unsafe { out.write_unaligned(state) };
    }
}

unsafe extern "win64" fn create_depth_stencil(
    this: *const Interface, input: *const u32, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if input.is_null() {
        return E_INVALIDARG;
    }
    let mut desc = [0u32; 13];
    desc[0] = u32::from(unsafe { input.read_unaligned() } != 0);
    desc[3] = u32::from(unsafe { input.add(3).read_unaligned() } != 0);
    if desc[0] != 0 {
        desc[1] = unsafe { input.add(1).read_unaligned() };
        desc[2] = unsafe { input.add(2).read_unaligned() };
        if desc[1] > 1 || !(1..=8).contains(&desc[2]) {
            return E_INVALIDARG;
        }
    } else {
        desc[1..3].copy_from_slice(&[1, 2]); // Write all, compare less.
    }
    if desc[3] != 0 {
        // The two BYTE masks are followed by two padding bytes.
        desc[4] = u32::from(unsafe { input.add(4).cast::<u16>().read_unaligned() });
        for (index, entry) in desc.iter_mut().enumerate().skip(5) {
            *entry = unsafe { input.add(index).read_unaligned() };
            if !(1..=8).contains(entry) {
                return E_INVALIDARG;
            }
        }
    } else {
        desc[4..].copy_from_slice(&[0xffff, 1, 1, 1, 8, 1, 1, 1, 8]);
    }
    if out.is_null() {
        return 1;
    }
    let owner = unsafe { (*this).owner };
    let cache = unsafe { &(*owner).depth_stencils };
    unsafe { cache_state(owner, cache, desc, &DEPTH_STENCIL_TABLE, DEPTH_STENCIL, out) }
}

unsafe extern "win64" fn set_depth_stencil(
    this: *const Interface, state: *const DepthStencilState, stencil_reference: u32,
) {
    let owner = unsafe { (*this).owner };
    let state = if state.is_null() {
        None
    } else {
        if unsafe { (*state).table != DEPTH_STENCIL_TABLE.as_ptr() || (*state).owner != owner } {
            return;
        }
        unsafe {
            Arc::increment_strong_count(state);
            Some(Arc::from_raw(state))
        }
    };
    let mut context = unsafe { &*owner }.pipeline.lock().unwrap();
    context.stencil_reference = stencil_reference;
    let previous = std::mem::replace(&mut context.depth_stencil, state);
    drop(context);
    drop(previous);
}

unsafe extern "win64" fn get_depth_stencil(
    this: *const Interface, state: *mut *const DepthStencilState, stencil_reference: *mut u32,
) {
    let context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    if !stencil_reference.is_null() {
        unsafe { stencil_reference.write_unaligned(context.stencil_reference) };
    }
    if !state.is_null() {
        let bound = context.depth_stencil.as_ref().map_or(ptr::null(), Arc::as_ptr);
        if !bound.is_null() {
            unsafe { state_add_ref(bound) };
        }
        unsafe { state.write_unaligned(bound) };
    }
}

unsafe extern "win64" fn create_sampler(
    this: *const Interface, desc: *const SamplerDesc, out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let desc = unsafe { desc.read_unaligned() };
    let filter = desc[0];
    // Three point/linear filter bits, an anisotropic bit and two reduction bits.
    let valid_filter = filter & !0x1d5 == 0 && (filter & 0x40 == 0 || filter & 0x15 == 0x15);
    let anisotropic = filter & 0x40 != 0;
    let comparison = filter & 0x180 == 0x80;
    let bias = f32::from_bits(desc[4]);
    let min_lod = f32::from_bits(desc[11]);
    let max_lod = f32::from_bits(desc[12]);
    if !valid_filter
        || !desc[1..4].iter().all(|mode| (1..=5).contains(mode))
        || !(-16.0..=15.99).contains(&bias)
        || (anisotropic && !(1..=16).contains(&desc[5]))
        || (comparison && !(1..=8).contains(&desc[6]))
        || min_lod.is_nan() || max_lod.is_nan() || min_lod > max_lod
    {
        return E_INVALIDARG;
    }
    if out.is_null() {
        return 1;
    }
    let owner = unsafe { (*this).owner };
    let cache = unsafe { &(*owner).samplers };
    unsafe { cache_state(owner, cache, desc, &SAMPLER_TABLE, SAMPLER, out) }
}

unsafe fn cache_state<const N: usize>(
    owner: *mut Device, cache: &StateCache<N>, desc: [u32; N], table: &[usize; 8],
    iid: Guid, out: *mut usize,
) -> i32 {
    let mut cache = cache.lock().unwrap();
    if let Some(state) = cache.get(&desc).and_then(Weak::upgrade) {
        let state = Arc::as_ptr(&state);
        unsafe {
            state_add_ref(state);
            out.write_unaligned(state as usize);
        }
        return 0;
    }
    cache.retain(|_, state| state.strong_count() != 0);
    if cache.len() >= 4096 {
        return 0x887c_0001u32 as i32; // D3D11_ERROR_TOO_MANY_UNIQUE_STATE_OBJECTS
    }
    let state = Arc::new(StateObject {
        table: table.as_ptr(), refs: Mutex::new(1), owner, desc, iid,
        private_data: PrivateData::default(),
    });
    cache.insert(desc, Arc::downgrade(&state));
    unsafe {
        add_ref(&(*owner).device);
        out.write_unaligned(Arc::into_raw(state) as usize);
    }
    0
}

unsafe extern "win64" fn state_query<const N: usize>(
    this: *const StateObject<N>, iid: *const Guid, out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    let supported = unsafe { iid.as_ref() }.is_some_and(|iid| *iid == UNKNOWN || *iid == CHILD || *iid == unsafe { (*this).iid });
    if !supported {
        return E_NOINTERFACE;
    }
    unsafe {
        state_add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn state_add_ref<const N: usize>(this: *const StateObject<N>) -> u32 {
    let state = unsafe { &*this };
    let mut refs = state.refs.lock().unwrap();
    if *refs == 0 {
        // A context binding can retain the state after the last guest release.
        unsafe {
            Arc::increment_strong_count(this);
            add_ref(&(*state.owner).device);
        }
    }
    *refs += 1;
    *refs
}

unsafe extern "win64" fn state_release<const N: usize>(this: *const StateObject<N>) -> u32 {
    let state = unsafe { &*this };
    let owner = state.owner;
    let count = {
        let mut refs = state.refs.lock().unwrap();
        *refs -= 1;
        *refs
    };
    if count == 0 {
        unsafe {
            Arc::decrement_strong_count(this);
            release(&(*owner).device);
        }
    }
    count
}

unsafe extern "win64" fn state_get_device<const N: usize>(this: *const StateObject<N>, out: *mut usize) {
    unsafe { get_device(ptr::addr_of!((*(*this).owner).device), out) }
}

unsafe extern "win64" fn state_desc<const N: usize>(this: *const StateObject<N>, out: *mut [u32; N]) {
    if !out.is_null() {
        unsafe { out.write_unaligned((*this).desc) };
    }
}

unsafe extern "win64" fn set_rasterizer(this: *const Interface, state: *const RasterizerState) {
    let owner = unsafe { (*this).owner };
    let state = if state.is_null() {
        None
    } else {
        if unsafe { (*state).table != RASTERIZER_TABLE.as_ptr() || (*state).owner != owner } {
            return;
        }
        unsafe {
            Arc::increment_strong_count(state);
            Some(Arc::from_raw(state))
        }
    };
    let old = std::mem::replace(&mut unsafe { &*owner }.pipeline.lock().unwrap().rasterizer, state);
    drop(old);
}

unsafe extern "win64" fn get_rasterizer(this: *const Interface, out: *mut *const RasterizerState) {
    if out.is_null() {
        return;
    }
    let context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let state = context.rasterizer.as_ref().map_or(ptr::null(), Arc::as_ptr);
    if !state.is_null() {
        unsafe { state_add_ref(state) };
    }
    unsafe { out.write_unaligned(state) };
}

unsafe extern "win64" fn set_samplers<const STAGE: usize>(
    this: *const Interface, start: u32, count: u32, input: *const *const SamplerState,
) {
    let start = start as usize;
    let count = count as usize;
    if start >= SAMPLER_SLOTS || count > SAMPLER_SLOTS - start {
        return;
    }
    let owner = unsafe { (*this).owner };
    let mut states = Vec::with_capacity(count);
    for index in 0..count {
        let sampler = if input.is_null() { ptr::null() } else { unsafe { input.add(index).read_unaligned() } };
        if sampler.is_null() {
            states.push(None);
        } else {
            if unsafe { (*sampler).table != SAMPLER_TABLE.as_ptr() || (*sampler).owner != owner } {
                return;
            }
            unsafe {
                Arc::increment_strong_count(sampler);
                states.push(Some(Arc::from_raw(sampler)));
            }
        }
    }
    let mut context = unsafe { &*owner }.pipeline.lock().unwrap();
    context.samplers[STAGE][start..start + count].swap_with_slice(&mut states);
    drop(context);
    drop(states);
}

unsafe extern "win64" fn get_samplers<const STAGE: usize>(
    this: *const Interface, start: u32, count: u32, out: *mut *const SamplerState,
) {
    let start = start as usize;
    let count = count as usize;
    if out.is_null() || start >= SAMPLER_SLOTS || count > SAMPLER_SLOTS - start {
        return;
    }
    let context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    for (index, binding) in context.samplers[STAGE][start..start + count].iter().enumerate() {
        let sampler = binding.as_ref().map_or(ptr::null(), Arc::as_ptr);
        if !sampler.is_null() {
            unsafe { state_add_ref(sampler) };
        }
        unsafe { out.add(index).write_unaligned(sampler) };
    }
}

unsafe extern "win64" fn unsupported(_this: usize) -> i32 {
    E_NOTIMPL
}

unsafe extern "win64" fn add_ref(this: *const Interface) -> u32 {
    unsafe { (*(*this).owner).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}
unsafe extern "win64" fn release(this: *const Interface) -> u32 {
    let owner = unsafe { (*this).owner };
    let count = unsafe { (*owner).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if count == 0 {
        unsafe { drop(Box::from_raw(owner)) }
    }
    count
}
unsafe extern "win64" fn query(this: *const Interface, iid: *const Guid, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(0) };
    let Some(iid) = (unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    let owner = unsafe { &*(*this).owner };
    let is_context = ptr::eq(this, &owner.context);
    let result = match *iid {
        UNKNOWN if is_context => &owner.context,
        CONTEXT | CHILD if is_context => &owner.context,
        UNKNOWN | DEVICE if !is_context => &owner.device,
        DXGI_DEVICE | DXGI_DEVICE1 | super::swapchain::DXGI_OBJECT if !is_context => &owner.dxgi,
        _ => return E_NOINTERFACE,
    };
    unsafe {
        add_ref(result);
        out.write(ptr::from_ref(result) as usize);
    }
    0
}

pub(crate) unsafe extern "win64" fn D3D11CreateDevice(
    adapter: *const Object,
    driver: u32,
    software: usize,
    flags: u32,
    levels: *const u32,
    level_count: u32,
    sdk: u32,
    device: *mut usize,
    selected: *mut u32,
    context: *mut usize,
) -> i32 {
    for output in [device, context] {
        if !output.is_null() {
            unsafe { output.write(0) };
        }
    }
    if sdk != 7 || software != 0 || levels.is_null() != (level_count == 0) || level_count > 32 {
        return E_INVALIDARG;
    }
    if flags & 2 != 0 {
        return 0x887a_002d_u32 as i32;
    } // Debug layer unavailable.
    let index = if adapter.is_null() {
        let software = match driver {
            1 => false,
            5 => true,
            0 => return E_INVALIDARG,
            _ => return DXGI_UNSUPPORTED,
        };
        host::adapters()
            .iter()
            .position(|adapter| (adapter.kind == 4) == software)
    } else {
        if driver != 0
            || unsafe { adapter.cast::<usize>().read() }
                != super::adapter_vtable().as_ptr() as usize
        {
            return E_INVALIDARG;
        }
        match unsafe { &(*adapter).state } {
            State::Adapter(index, ..) => Some(*index),
            _ => return E_INVALIDARG,
        }
    };
    let Some(index) = index else {
        return DXGI_UNSUPPORTED;
    };
    let requested = if levels.is_null() {
        &[0xb000][..]
    } else {
        unsafe { std::slice::from_raw_parts(levels, level_count as usize) }
    };
    let Some(level) = requested
        .iter()
        .copied()
        .find(|level| matches!(level, 0xb000 | 0xa100 | 0xa000 | 0x9300 | 0x9200 | 0x9100))
    else {
        return DXGI_UNSUPPORTED;
    };
    let Some(native) = host::Device::new(&host::adapters()[index]) else {
        return DXGI_UNSUPPORTED;
    };
    if !selected.is_null() {
        unsafe { selected.write(level) };
    }
    if device.is_null() && context.is_null() {
        return 1;
    }
    let adapter_object = if adapter.is_null() {
        let factory = unsafe {
            std::sync::Arc::from_raw(Object::new_ptr(State::Factory(Default::default())))
        };
        unsafe { std::sync::Arc::from_raw(Object::new_ptr(State::Adapter(index, factory, Default::default()))) }
    } else {
        unsafe { super::retain_object(adapter) }
    };
    let mut object = Box::new(Device {
        device: Interface {
            table: DEVICE_TABLE.as_ptr(),
            owner: ptr::null_mut(),
        },
        context: Interface {
            table: CONTEXT_TABLE.as_ptr(),
            owner: ptr::null_mut(),
        },
        dxgi: Interface {
            table: DXGI_TABLE.as_ptr(),
            owner: ptr::null_mut(),
        },
        refs: AtomicU32::new(u32::from(!device.is_null()) + u32::from(!context.is_null())),
        adapter: index,
        adapter_object,
        native,
        level,
        flags,
        exception_mode: AtomicU32::new(0),
        gpu_thread_priority: AtomicI32::new(0),
        maximum_frame_latency: AtomicU32::new(DEFAULT_FRAME_LATENCY),
        private_data: Default::default(),
        context_data: Default::default(),
        staging_access: Mutex::new(()),
        pipeline: Mutex::default(),
        rasterizers: Mutex::default(),
        depth_stencils: Mutex::default(),
        blends: Mutex::default(),
        samplers: Mutex::default(),
    });
    let owner = ptr::from_mut(&mut *object);
    object.device.owner = owner;
    object.context.owner = owner;
    object.dxgi.owner = owner;
    let owner = Box::into_raw(object);
    unsafe {
        if !device.is_null() {
            device.write(ptr::addr_of!((*owner).device) as usize);
        }
        if !context.is_null() {
            context.write(ptr::addr_of!((*owner).context) as usize);
        }
    }
    0
}

fn index_alignment(format: u32) -> Option<u32> {
    match format {
        57 => Some(2), // DXGI_FORMAT_R16_UINT
        42 => Some(4), // DXGI_FORMAT_R32_UINT
        _ => None,
    }
}

fn known_format(format: u32) -> bool {
    matches!(format, 0..=115 | 130..=132 | 189..=191)
}

unsafe extern "win64" fn check_format_support(
    this: *const Interface,
    format: u32,
    out: *mut u32,
) -> i32 {
    if out.is_null() || !known_format(format) {
        return E_INVALIDARG;
    }
    const IA_INDEX_BUFFER: u32 = 4;
    let mut support = if index_alignment(format).is_some() { IA_INDEX_BUFFER } else { 0 };
    let physical = host::adapters()[unsafe { (*(*this).owner).adapter }].physical;
    let (image_support, _) = host::image::format_support(physical, format);
    // Report the available texture types, mip levels, and view creation paths.
    support |= image_support & (0x20 | 0x1000 | 0x4000 | 0x0200_0000);
    if image_support & 0x4000 != 0 && host::image::supports_mip_blits(physical, format) {
        support |= 0x2000; // D3D11_FORMAT_SUPPORT_MIP_AUTOGEN
    }
    unsafe { out.write_unaligned(support) };
    0
}

unsafe extern "win64" fn check_multisample_quality_levels(
    this: *const Interface,
    format: u32,
    sample_count: u32,
    out: *mut u32,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(0) };
    if !known_format(format) || !(1..=32).contains(&sample_count) {
        return E_INVALIDARG;
    }
    let device = unsafe { &*(*this).owner };
    let physical = host::adapters()[device.adapter].physical;
    let supported = if sample_count == 1 {
        host::image::pixel_size(format).is_some()
    } else {
        host::image::color_sample_count_supported(physical, format, sample_count)
    };
    unsafe { out.write_unaligned(u32::from(supported)) };
    0
}

unsafe extern "win64" fn check_feature_support(
    this: *const Interface,
    feature: u32,
    output: *mut u8,
    size: u32,
) -> i32 {
    if output.is_null() {
        return E_INVALIDARG;
    }
    match (feature, size) {
        // Mead creates transfer buffers concurrently, but has no deferred command lists.
        (0, 8) => unsafe { output.cast::<[u32; 2]>().write_unaligned([1, 0]) },
        // Optional shader capabilities are unavailable in this D3D11 backend.
        (1 | 4, 4) => unsafe { output.cast::<u32>().write_unaligned(0) },
        (2, 8) => {
            let words = output.cast::<u32>();
            let format = unsafe { words.read_unaligned() };
            return unsafe { check_format_support(this, format, words.add(1)) };
        }
        (3, 8) => {
            let words = output.cast::<u32>();
            if !known_format(unsafe { words.read_unaligned() }) {
                return E_INVALIDARG;
            }
            unsafe { words.add(1).write_unaligned(0) };
        }
        // D3D11_OPTIONS, SHADER_MIN_PRECISION_SUPPORT, D3D11_OPTIONS1,
        // and D3D9_OPTIONS1 describe optional rendering and resource features.
        (5, 56) | (8, 8) | (10 | 13, 16) => unsafe {
            output.write_bytes(0, size as usize);
        },
        // D3D9 texture/shadow/instancing, profiling markers, shader viewport
        // selection, shared NV12 textures, shader caches, and sharing tiers.
        (7 | 9 | 11 | 12 | 15 | 17 | 18 | 19, 4) => unsafe {
            output.cast::<u32>().write_unaligned(0);
        },
        _ => return E_INVALIDARG,
    }
    0
}

unsafe extern "win64" fn check_counter_info(_this: *const Interface, output: *mut [u32; 3]) {
    if !output.is_null() {
        // This device exposes no hardware performance counters.
        unsafe { output.write_unaligned([0; 3]) };
    }
}

unsafe extern "win64" fn create_counter(
    _this: *const Interface,
    _desc: *const [u32; 2],
    out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    // Every counter ID is out of range for a device that exposes none.
    E_INVALIDARG
}

unsafe extern "win64" fn check_counter(
    _this: *const Interface,
    _desc: *const [u32; 2],
    _counter_type: *mut u32,
    _active_counters: *mut u32,
    _name: *mut u8,
    _name_length: *mut u32,
    _units: *mut u8,
    _units_length: *mut u32,
    _description: *mut u8,
    _description_length: *mut u32,
) -> i32 {
    E_INVALIDARG
}

unsafe extern "win64" fn feature_level(this: *const Interface) -> u32 {
    unsafe { (*(*this).owner).level }
}
unsafe extern "win64" fn flags(this: *const Interface) -> u32 {
    unsafe { (*(*this).owner).flags }
}
unsafe extern "win64" fn set_exception_mode(this: *const Interface, flags: u32) -> i32 {
    const DRIVER_INTERNAL_ERROR: u32 = 1;
    if flags & !DRIVER_INTERNAL_ERROR != 0 {
        return E_INVALIDARG;
    }
    unsafe { (*(*this).owner).exception_mode.store(flags, Ordering::Relaxed) };
    0
}

unsafe extern "win64" fn get_exception_mode(this: *const Interface) -> u32 {
    unsafe { (*(*this).owner).exception_mode.load(Ordering::Relaxed) }
}

unsafe extern "win64" fn set_gpu_thread_priority(this: *const Interface, priority: i32) -> i32 {
    const ABSOLUTE_PRIORITY: i32 = 1 << 30;
    if (ABSOLUTE_PRIORITY..=ABSOLUTE_PRIORITY + 31).contains(&priority) {
        return DXGI_UNSUPPORTED;
    }
    if !(-7..=7).contains(&priority) {
        return E_INVALIDARG;
    }
    unsafe { (*(*this).owner).gpu_thread_priority.store(priority, Ordering::Relaxed) };
    0
}

unsafe extern "win64" fn get_gpu_thread_priority(this: *const Interface, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let priority = unsafe { (*(*this).owner).gpu_thread_priority.load(Ordering::Relaxed) };
    unsafe { out.write_unaligned(priority) };
    0
}

unsafe extern "win64" fn set_maximum_frame_latency(this: *const Interface, latency: u32) -> i32 {
    if latency > 16 {
        return 0x887a_0001u32 as i32; // DXGI_ERROR_INVALID_CALL
    }
    let owner = unsafe { &*(*this).owner };
    let removed = owner.native.removed_reason();
    if removed != 0 {
        return removed;
    }
    let latency = if latency == 0 { DEFAULT_FRAME_LATENCY } else { latency };
    owner.maximum_frame_latency.store(latency, Ordering::Relaxed);
    0
}

unsafe extern "win64" fn get_maximum_frame_latency(this: *const Interface, out: *mut u32) -> i32 {
    if out.is_null() {
        return 0x887a_0001u32 as i32; // DXGI_ERROR_INVALID_CALL
    }
    let owner = unsafe { &*(*this).owner };
    let removed = owner.native.removed_reason();
    if removed != 0 {
        return removed;
    }
    unsafe { out.write_unaligned(owner.maximum_frame_latency.load(Ordering::Relaxed)) };
    0
}

extern "win64" fn context_type(_: *const Interface) -> u32 {
    0 // D3D11_DEVICE_CONTEXT_IMMEDIATE
}

extern "win64" fn context_flags(_: *const Interface) -> u32 {
    0
}

extern "win64" fn finish_command_list(
    _: *const Interface,
    _: i32,
    _: *mut usize,
) -> i32 {
    // Only deferred contexts record command lists.
    0x887a_0001u32 as i32 // DXGI_ERROR_INVALID_CALL
}

unsafe extern "win64" fn get_device_removed_reason(this: *const Interface) -> i32 {
    unsafe { (*(*this).owner).native.removed_reason() }
}

pub(super) unsafe fn dxgi_device_removed(address: usize) -> bool {
    if address == 0 {
        return false;
    }
    let interface = address as *const Interface;
    let table = unsafe { (address as *const *const usize).read() };
    table == DXGI_TABLE.as_ptr() && unsafe { get_device_removed_reason(interface) != 0 }
}

#[cfg(test)]
pub(super) unsafe fn simulate_removal(address: usize) {
    let interface = address as *const Interface;
    unsafe { (*(*interface).owner).native.observe_hresult(host::Device::REMOVED) };
}
unsafe extern "win64" fn set_constant_buffers<const STAGE: usize>(
    this: *const Interface,
    start: u32,
    count: u32,
    buffers: *const *const Buffer,
) {
    let start = start as usize;
    let count = count as usize;
    if start >= CONSTANT_SLOTS || count > CONSTANT_SLOTS - start {
        return;
    }
    let mut replacements = Vec::with_capacity(count);
    for index in 0..count {
        let buffer = if buffers.is_null() {
            ptr::null()
        } else {
            unsafe { buffers.add(index).read_unaligned() }
        };
        if buffer.is_null() {
            replacements.push(None);
            continue;
        }
        let Some(resource) = (unsafe { matching_buffer(this, buffer) }) else {
            return;
        };
        if resource.desc.bind != CONSTANT_BUFFER {
            return;
        }
        unsafe {
            Arc::increment_strong_count(buffer);
            replacements.push(Some(Arc::from_raw(buffer)));
        }
    }
    {
        let mut state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
        state.constants[STAGE][start..start + count].swap_with_slice(&mut replacements);
    }
    drop(replacements);
}

unsafe extern "win64" fn get_constant_buffers<const STAGE: usize>(
    this: *const Interface,
    start: u32,
    count: u32,
    buffers: *mut *const Buffer,
) {
    let start = start as usize;
    let count = count as usize;
    if buffers.is_null() || start >= CONSTANT_SLOTS || count > CONSTANT_SLOTS - start {
        return;
    }
    let state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    for (index, binding) in state.constants[STAGE][start..start + count].iter().enumerate() {
        let buffer = binding.as_ref().map_or(ptr::null(), Arc::as_ptr);
        if !buffer.is_null() {
            unsafe { buffer_add_ref(buffer) };
        }
        unsafe { buffers.add(index).write_unaligned(buffer) };
    }
}

unsafe extern "win64" fn set_vertex_buffers(
    this: *const Interface,
    start: u32,
    count: u32,
    buffers: *const *const Buffer,
    strides: *const u32,
    offsets: *const u32,
) {
    let start = start as usize;
    let count = count as usize;
    if start >= VERTEX_SLOTS || count > VERTEX_SLOTS - start {
        return;
    }
    let mut replacements = Vec::with_capacity(count);
    for index in 0..count {
        let buffer = if buffers.is_null() { ptr::null() } else {
            unsafe { buffers.add(index).read_unaligned() }
        };
        let buffer = if buffer.is_null() {
            None
        } else {
            let Some(validated) = (unsafe { matching_buffer(this, buffer) }) else {
                return;
            };
            if validated.desc.bind & 1 == 0 {
                return;
            }
            unsafe {
                Arc::increment_strong_count(buffer);
                Some(Arc::from_raw(buffer))
            }
        };
        let stride = if strides.is_null() { 0 } else { unsafe { strides.add(index).read_unaligned() } };
        let offset = if offsets.is_null() { 0 } else { unsafe { offsets.add(index).read_unaligned() } };
        replacements.push(VertexBinding { buffer, stride, offset });
    }
    {
        let mut state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
        let mut rejected = Vec::new();
        for binding in &mut replacements {
            if binding.buffer.as_ref().is_some_and(|buffer| {
                state.stream_outputs.iter().flatten().any(|output| Arc::ptr_eq(&output.buffer, buffer))
            }) {
                rejected.push(binding.buffer.take());
            }
        }
        state.vertices[start..start + count].swap_with_slice(&mut replacements);
        drop(state);
        drop(rejected);
    }
    // The replaced bindings can release guest private-data objects.
    drop(replacements);
}

unsafe extern "win64" fn get_vertex_buffers(
    this: *const Interface,
    start: u32,
    count: u32,
    buffers: *mut *const Buffer,
    strides: *mut u32,
    offsets: *mut u32,
) {
    let start = start as usize;
    let count = count as usize;
    if start >= VERTEX_SLOTS || count > VERTEX_SLOTS - start {
        return;
    }
    let state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    for (index, binding) in state.vertices[start..start + count].iter().enumerate() {
        if !buffers.is_null() {
            let buffer = binding.buffer.as_ref().map_or(ptr::null(), Arc::as_ptr);
            if !buffer.is_null() {
                unsafe { buffer_add_ref(buffer) };
            }
            unsafe { buffers.add(index).write_unaligned(buffer) };
        }
        if !strides.is_null() {
            unsafe { strides.add(index).write_unaligned(binding.stride) };
        }
        if !offsets.is_null() {
            unsafe { offsets.add(index).write_unaligned(binding.offset) };
        }
    }
}

unsafe extern "win64" fn set_index_buffer(
    this: *const Interface,
    buffer: *const Buffer,
    format: u32,
    offset: u32,
) {
    let binding = if buffer.is_null() {
        None
    } else {
        let Some(validated) = (unsafe { matching_buffer(this, buffer) }) else {
            return;
        };
        let Some(alignment) = index_alignment(format) else {
            return;
        };
        if validated.desc.bind & 2 == 0 || offset % alignment != 0 {
            return;
        }
        unsafe { Arc::increment_strong_count(buffer) };
        Some(IndexBinding { buffer: unsafe { Arc::from_raw(buffer) }, format, offset })
    };
    let mut state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let conflicts = binding.as_ref().is_some_and(|index| {
        state.stream_outputs.iter().flatten().any(|output| Arc::ptr_eq(&output.buffer, &index.buffer))
    });
    let old = if conflicts { state.index.take() } else { std::mem::replace(&mut state.index, binding) };
    drop(state);
    drop(old);
}

unsafe extern "win64" fn set_stream_outputs(
    this: *const Interface, count: u32, buffers: *const *const Buffer, offsets: *const u32,
) {
    if count as usize > STREAM_OUTPUT_SLOTS {
        return;
    }
    let mut outputs: [Option<StreamOutputBinding>; STREAM_OUTPUT_SLOTS] = Default::default();
    for (slot, output) in outputs.iter_mut().enumerate().take(count as usize) {
        let buffer = if buffers.is_null() { ptr::null() } else { unsafe { buffers.add(slot).read_unaligned() } };
        let Some(resource) = (unsafe { matching_buffer(this, buffer) }) else { continue };
        let offset = if offsets.is_null() { 0 } else { unsafe { offsets.add(slot).read_unaligned() } };
        if resource.desc.bind & STREAM_OUTPUT == 0
            || (offset != u32::MAX && (offset % 4 != 0 || offset >= resource.desc.bytes))
        {
            continue;
        }
        unsafe {
            Arc::increment_strong_count(buffer);
            *output = Some(StreamOutputBinding { buffer: Arc::from_raw(buffer), _offset: offset });
        }
    }
    let mut context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let mut unbound = Vec::new();
    for slot in 0..outputs.len() {
        let Some(output) = &outputs[slot] else { continue };
        let resource = Arc::as_ptr(&output.buffer);
        if outputs[..slot].iter().flatten().any(|other| Arc::as_ptr(&other.buffer) == resource) {
            unbound.push(outputs[slot].take().unwrap().buffer);
            continue;
        }
        for binding in &mut context.vertices {
            if binding.buffer.as_ref().is_some_and(|buffer| Arc::as_ptr(buffer) == resource) {
                unbound.push(binding.buffer.take().unwrap());
            }
        }
        if context.index.as_ref().is_some_and(|binding| Arc::as_ptr(&binding.buffer) == resource) {
            unbound.push(context.index.take().unwrap().buffer);
        }
    }
    let previous = std::mem::replace(&mut context.stream_outputs, outputs);
    drop(context);
    drop(previous);
    drop(unbound);
}

unsafe extern "win64" fn get_stream_outputs(
    this: *const Interface, count: u32, out: *mut *const Buffer,
) {
    if out.is_null() || count as usize > STREAM_OUTPUT_SLOTS {
        return;
    }
    let context = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    for (slot, binding) in context.stream_outputs.iter().enumerate().take(count as usize) {
        let buffer = binding.as_ref().map_or(ptr::null(), |entry| Arc::as_ptr(&entry.buffer));
        if !buffer.is_null() {
            unsafe { buffer_add_ref(buffer) };
        }
        unsafe { out.add(slot).write_unaligned(buffer) };
    }
}

unsafe extern "win64" fn get_index_buffer(
    this: *const Interface,
    buffer: *mut *const Buffer,
    format: *mut u32,
    offset: *mut u32,
) {
    let state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    let (ptr, kind, start) = state.index.as_ref().map_or((ptr::null(), 0, 0), |binding| {
        (Arc::as_ptr(&binding.buffer), binding.format, binding.offset)
    });
    if !buffer.is_null() {
        if !ptr.is_null() {
            unsafe { buffer_add_ref(ptr) };
        }
        unsafe { buffer.write_unaligned(ptr) };
    }
    if !format.is_null() {
        unsafe { format.write_unaligned(kind) };
    }
    if !offset.is_null() {
        unsafe { offset.write_unaligned(start) };
    }
}

unsafe extern "win64" fn set_topology(this: *const Interface, topology: u32) {
    if matches!(topology, 0..=5 | 10..=13 | 33..=64) {
        unsafe { &*(*this).owner }.pipeline.lock().unwrap().topology = topology;
    }
}

unsafe extern "win64" fn get_topology(this: *const Interface, out: *mut u32) {
    if !out.is_null() {
        let topology = unsafe { &*(*this).owner }.pipeline.lock().unwrap().topology;
        unsafe { out.write_unaligned(topology) };
    }
}

unsafe fn read_raster_array<T: Copy>(count: u32, input: *const T) -> Option<Vec<T>> {
    if count as usize > MAX_RASTER_RECTS || (count != 0 && input.is_null()) {
        return None;
    }
    Some((0..count as usize).map(|index| unsafe { input.add(index).read_unaligned() }).collect())
}

unsafe fn write_raster_array<T: Copy + Default>(values: &[T], count: *mut u32, out: *mut T) {
    if count.is_null() {
        return;
    }
    if out.is_null() {
        unsafe { count.write_unaligned(values.len() as u32) };
        return;
    }
    let capacity = (unsafe { count.read_unaligned() } as usize).min(MAX_RASTER_RECTS);
    for index in 0..capacity {
        unsafe { out.add(index).write_unaligned(values.get(index).copied().unwrap_or_default()) };
    }
    unsafe { count.write_unaligned(capacity.min(values.len()) as u32) };
}

unsafe extern "win64" fn set_viewports(this: *const Interface, count: u32, input: *const Viewport) {
    let Some(viewports) = (unsafe { read_raster_array(count, input) }) else {
        return;
    };
    if viewports.iter().any(|&[x, y, width, height, near, far]| {
        ![x, y, width, height, near, far].iter().all(|value| value.is_finite())
            || width < 0.0 || height < 0.0 || near < 0.0 || far > 1.0 || near > far
    }) {
        return;
    }
    unsafe { &*(*this).owner }.pipeline.lock().unwrap().viewports = viewports;
}

unsafe extern "win64" fn get_viewports(this: *const Interface, count: *mut u32, out: *mut Viewport) {
    let state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    unsafe { write_raster_array(&state.viewports, count, out) };
}

unsafe extern "win64" fn set_scissors(this: *const Interface, count: u32, input: *const Rect) {
    let Some(scissors) = (unsafe { read_raster_array(count, input) }) else {
        return;
    };
    if scissors.iter().any(|&[left, top, right, bottom]| left > right || top > bottom) {
        return;
    }
    unsafe { &*(*this).owner }.pipeline.lock().unwrap().scissors = scissors;
}

unsafe extern "win64" fn get_scissors(this: *const Interface, count: *mut u32, out: *mut Rect) {
    let state = unsafe { &*(*this).owner }.pipeline.lock().unwrap();
    unsafe { write_raster_array(&state.scissors, count, out) };
}

unsafe extern "win64" fn clear_state(this: *const Interface) {
    let old = std::mem::take(&mut *unsafe { &*(*this).owner }.pipeline.lock().unwrap());
    drop(old);
}

unsafe extern "win64" fn flush(_this: *const Interface) {}
unsafe extern "win64" fn immediate(this: *const Interface, out: *mut usize) {
    if !out.is_null() {
        unsafe {
            add_ref(this);
            out.write(ptr::addr_of!((*(*this).owner).context) as usize);
        }
    }
}
unsafe extern "win64" fn get_device(this: *const Interface, out: *mut usize) {
    if !out.is_null() {
        unsafe {
            add_ref(this);
            out.write(ptr::addr_of!((*(*this).owner).device) as usize);
        }
    }
}
unsafe extern "win64" fn get_adapter(this: *const Interface, out: *mut *const Object) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let adapter = unsafe { &(*(*this).owner).adapter_object };
    unsafe { out.write(std::sync::Arc::into_raw(adapter.clone())) };
    0
}

unsafe extern "win64" fn adapter_parent(
    this: *const Interface,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    let adapter = unsafe { &(*(*this).owner).adapter_object };
    unsafe { super::query(std::sync::Arc::as_ptr(adapter), iid, out.cast()) }
}

unsafe extern "win64" fn create_buffer(
    this: *const Interface,
    desc: *const BufferDesc,
    initial: *const *const u8,
    out: *mut usize,
) -> i32 {
    if !out.is_null() {
        unsafe { out.write(0) };
    }
    let Some(&desc) = (unsafe { desc.as_ref() }) else {
        return E_INVALIDARG;
    };
    if desc.bytes == 0 {
        return E_INVALIDARG;
    }
    // Stream-output buffers share the same backing allocation as vertex buffers.
    if desc.bind & CONSTANT_BUFFER != 0
        && (desc.bind != CONSTANT_BUFFER || desc.bytes % 16 != 0 || desc.bytes > 65536)
    {
        return E_INVALIDARG;
    }
    if desc.usage == USAGE_IMMUTABLE && (desc.cpu != 0 || desc.bind == 0) {
        return E_INVALIDARG;
    }
    let supported_usage = match desc.usage {
        USAGE_DEFAULT => desc.cpu == 0 && desc.bind & !(7 | STREAM_OUTPUT) == 0,
        USAGE_IMMUTABLE => desc.bind & !7 == 0,
        USAGE_DYNAMIC => desc.cpu == CPU_WRITE && desc.bind != 0 && desc.bind & !7 == 0,
        USAGE_STAGING => desc.bind == 0 && desc.cpu != 0 && desc.cpu & !0x30000 == 0,
        _ => false,
    };
    if !supported_usage || desc.misc != 0 || desc.stride != 0 {
        return E_NOTIMPL;
    }
    let source = if initial.is_null() {
        if desc.usage == USAGE_IMMUTABLE {
            return E_INVALIDARG;
        }
        None
    } else {
        let source = unsafe { initial.read_unaligned() };
        if source.is_null() {
            return E_INVALIDARG;
        }
        Some(source)
    };
    let owner = unsafe { (*this).owner };
    let state = unsafe { &*owner };
    let adapter = &host::adapters()[state.adapter];
    let heap = if matches!(desc.usage, USAGE_DEFAULT | USAGE_IMMUTABLE) { 1 } else { 3 };
    let native = match host::buffer::Buffer::new(&state.native, adapter.physical, u64::from(desc.bytes), heap) {
        Ok(native) => native,
        Err(error) => return error,
    };
    if let Some(source) = source {
        let _access = state.staging_access.lock().unwrap();
        if let Err(error) = unsafe { upload_buffer(state, &native, 0, source, desc.bytes) } {
            return error;
        }
    }
    if out.is_null() {
        return 1;
    }
    unsafe {
        add_ref(this);
        out.write(Arc::into_raw(Arc::new(Buffer {
            table: BUFFER_TABLE.as_ptr(),
            dxgi_resource: surface::BUFFER_RESOURCE_TABLE.as_ptr(),
            refs: Mutex::new(1),
            owner,
            desc,
            native: Some(native),
            mapped: AtomicBool::new(false),
            eviction_priority: AtomicU32::new(0x7800_0000), // DXGI_RESOURCE_PRIORITY_NORMAL
            private_data: Default::default(),
        })) as usize);
    }
    0
}

unsafe extern "win64" fn buffer_add_ref(this: *const Buffer) -> u32 {
    let buffer = unsafe { &*this };
    let mut refs = buffer.refs.lock().unwrap();
    if *refs == 0 {
        // The binding kept the buffer alive. A new guest reference also
        // restores its hold on the device.
        unsafe {
            Arc::increment_strong_count(this);
            add_ref(&(*buffer.owner).device);
        }
    }
    *refs += 1;
    *refs
}

unsafe extern "win64" fn buffer_release(this: *mut Buffer) -> u32 {
    let buffer = unsafe { &*this };
    let owner = buffer.owner;
    let count = {
        let mut refs = buffer.refs.lock().unwrap();
        *refs -= 1;
        *refs
    };
    if count == 0 {
        unsafe {
            Arc::decrement_strong_count(this);
            release(&(*owner).device);
        }
    }
    count
}
unsafe extern "win64" fn buffer_query(
    this: *const Buffer,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(0) };
    let address = match unsafe { iid.as_ref() } {
        Some(&UNKNOWN | &BUFFER | &RESOURCE | &CHILD) => this as usize,
        Some(&surface::DXGI_RESOURCE | &surface::SUBOBJECT | &super::swapchain::DXGI_OBJECT) => {
            unsafe { ptr::addr_of!((*this).dxgi_resource) as usize }
        }
        _ => return E_NOINTERFACE,
    };
    unsafe {
        buffer_add_ref(this);
        out.write_unaligned(address);
    }
    0
}
unsafe extern "win64" fn buffer_get_device(this: *const Buffer, out: *mut usize) {
    unsafe { get_device(ptr::addr_of!((*(*this).owner).device), out) }
}
unsafe extern "win64" fn set_eviction_priority(this: *const Buffer, priority: u32) {
    unsafe { (*this).eviction_priority.store(priority, Ordering::Relaxed) };
}

unsafe extern "win64" fn get_eviction_priority(this: *const Buffer) -> u32 {
    unsafe { (*this).eviction_priority.load(Ordering::Relaxed) }
}

unsafe extern "win64" fn buffer_get_type(_this: *const Buffer, out: *mut u32) {
    if !out.is_null() {
        unsafe { out.write(1) };
    }
}
unsafe extern "win64" fn buffer_desc(this: *const Buffer, out: *mut BufferDesc) {
    if !out.is_null() {
        unsafe { out.write((*this).desc) };
    }
}

#[repr(C)]
struct Mapped {
    data: *mut std::ffi::c_void,
    row_pitch: u32,
    depth_pitch: u32,
}

struct TextureMapping {
    staging: host::buffer::Buffer,
    region: host::command::ImageCopy,
    write: bool,
}

fn transfer_texture_mapping(
    texture: &Texture2d, mapping: &TextureMapping, upload: bool,
) -> Result<(), i32> {
    const FAIL: i32 = 0x8000_4005u32 as i32;
    let device = unsafe { &*texture.owner };
    let adapter = &host::adapters()[device.adapter];
    let recording = host::command::Recording::new(&device.native, adapter.family).ok_or(FAIL)?;
    recording.resource_barrier();
    recording.copy_image(mapping.staging.handle, texture.image.handle, upload, &mapping.region);
    if !recording.close() || !recording.submit(&device.native) {
        return Err(if device.native.is_lost() { host::Device::REMOVED } else { FAIL });
    }
    Ok(())
}

fn map_texture(texture: &Texture2d, level: u32, kind: u32, flags: u32) -> Result<Mapped, i32> {
    let access = match (texture.desc.usage, kind) {
        (USAGE_STAGING, 1) => CPU_READ,
        (USAGE_STAGING, 2) | (USAGE_DYNAMIC, 4) => CPU_WRITE,
        (USAGE_STAGING, 3) => CPU_READ | CPU_WRITE,
        _ => return Err(E_INVALIDARG),
    };
    let discard = kind == 4;
    if level >= texture.desc.mips * texture.desc.array_size || (discard && flags != 0)
        || texture.desc.cpu_access & access != access || flags & !0x10_0000 != 0
    {
        return Err(E_INVALIDARG);
    }
    let device = unsafe { &*texture.owner };
    let _queue = if flags == 0 {
        device.staging_access.lock().unwrap()
    } else {
        device.staging_access.try_lock().map_err(|_| 0x887a_000au32 as i32)?
    };
    let mut mappings = texture.mappings.lock().unwrap();
    if mappings.contains_key(&level) {
        return Err(E_INVALIDARG);
    }
    let mip = level % texture.desc.mips;
    if mip < texture.first_accessible_mip() {
        return Err(E_INVALIDARG);
    }
    let layer = level / texture.desc.mips;
    let width = (texture.desc.width >> mip).max(1);
    let height = (texture.desc.height >> mip).max(1);
    let pixel_size = host::image::pixel_size(texture.desc.format).ok_or(DXGI_UNSUPPORTED)?;
    let row_pitch = width.checked_mul(pixel_size).ok_or(E_INVALIDARG)?;
    let depth_pitch = row_pitch.checked_mul(height).ok_or(E_INVALIDARG)?;
    let adapter = &host::adapters()[device.adapter];
    let mapping = TextureMapping {
        staging: host::buffer::Buffer::new(&device.native, adapter.physical, u64::from(depth_pitch), 3)?,
        region: host::command::ImageCopy {
            offset: 0, row_length: 0, image_height: 0, subresource: [1, mip, layer, 1],
            origin: [0; 3], extent: [width, height, 1],
        },
        write: access & CPU_WRITE != 0,
    };
    let data = mapping.staging.mapping().ok_or(DXGI_UNSUPPORTED)?;
    if !discard {
        // Preserve bytes the caller leaves untouched, including for D3D11_MAP_WRITE.
        transfer_texture_mapping(texture, &mapping, false)?;
    }
    mappings.insert(level, mapping);
    Ok(Mapped { data, row_pitch, depth_pitch })
}

unsafe fn matching_buffer<'a>(
    this: *const Interface,
    resource: *const Buffer,
) -> Option<&'a Buffer> {
    if resource.is_null()
        || unsafe { resource.cast::<usize>().read() } != BUFFER_TABLE.as_ptr() as usize
    {
        return None;
    }
    let buffer = unsafe { &*resource };
    (buffer.owner == unsafe { (*this).owner }).then_some(buffer)
}

unsafe extern "win64" fn query_resource_residency(
    this: *const Interface,
    resources: *const usize,
    output: *mut u32,
    count: u32,
) -> i32 {
    if count == 0 {
        return 0;
    }
    if resources.is_null() || output.is_null() {
        return E_POINTER;
    }

    // Validate the entire array before changing the output. Bound Vulkan
    // allocations give us a memory class, but no portable eviction query.
    let mut residency = Vec::new();
    if residency.try_reserve_exact(count as usize).is_err() {
        return 0x8007_000e_u32 as i32;
    }
    for index in 0..count as usize {
        let resource = unsafe { resources.add(index).read_unaligned() };
        if resource == 0 {
            return E_INVALIDARG;
        }
        let vtable = unsafe { (resource as *const usize).read_unaligned() };
        let local = if vtable == surface::TABLE.as_ptr() as usize {
            let texture = unsafe { surface::from_interface::<false>(resource as *const *const usize) };
            unsafe { matching_texture(this, texture) }.and_then(|texture| texture.image.device_local_memory())
        } else if vtable == surface::RESOURCE_TABLE.as_ptr() as usize {
            let texture = unsafe { surface::from_interface::<true>(resource as *const *const usize) };
            unsafe { matching_texture(this, texture) }.and_then(|texture| texture.image.device_local_memory())
        } else if vtable == TEXTURE_2D_TABLE.as_ptr() as usize {
            unsafe { matching_texture(this, resource as *const Texture2d) }
                .and_then(|texture| texture.image.device_local_memory())
        } else {
            let buffer = if vtable == surface::BUFFER_RESOURCE_TABLE.as_ptr() as usize {
                unsafe { surface::from_buffer_resource(resource as *const *const usize) }
            } else {
                resource as *const Buffer
            };
            unsafe { matching_buffer(this, buffer) }
                .and_then(|buffer| buffer.native.as_ref())
                .and_then(host::buffer::Buffer::device_local_memory)
        };
        let Some(local) = local else {
            return E_INVALIDARG;
        };
        residency.push(if local { 1 } else { 2 });
    }
    for (index, status) in residency.into_iter().enumerate() {
        unsafe { output.add(index).write_unaligned(status) };
    }
    0
}

unsafe extern "win64" fn map(
    this: *const Interface,
    resource: *const std::ffi::c_void,
    subresource: u32,
    kind: u32,
    flags: u32,
    out: *mut Mapped,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe {
        out.write(Mapped {
            data: ptr::null_mut(),
            row_pitch: 0,
            depth_pitch: 0,
        })
    };
    let reason = unsafe { get_device_removed_reason(this) };
    if reason != 0 {
        return reason;
    }
    if let Some(texture) = unsafe { matching_texture(this, resource.cast()) } {
        return match map_texture(texture, subresource, kind, flags) {
            Ok(mapped) => {
                unsafe { out.write_unaligned(mapped) };
                0
            }
            Err(error) => error,
        };
    }
    let Some(buffer) = (unsafe { matching_buffer(this, resource.cast()) }) else {
        return E_INVALIDARG;
    };
    let access = match (buffer.desc.usage, kind) {
        (USAGE_STAGING, 1) => CPU_READ,
        (USAGE_STAGING, 2) | (USAGE_DYNAMIC, 4) => CPU_WRITE,
        (USAGE_STAGING, 3) => CPU_READ | CPU_WRITE,
        (USAGE_DYNAMIC, 5) if buffer.desc.bind & 3 != 0 => CPU_WRITE,
        _ => return E_INVALIDARG,
    };
    if subresource != 0
        || flags & !0x100000 != 0
        || (flags != 0 && matches!(kind, 4 | 5))
        || buffer.desc.cpu & access != access
    {
        return E_INVALIDARG;
    }
    // The implemented buffer operations complete synchronously. No pending
    // submissions can observe the old contents of a discarded allocation.
    let Some(data) = buffer.native.as_ref().and_then(|native| native.mapping()) else {
        return DXGI_UNSUPPORTED;
    };
    let _access = unsafe { &*buffer.owner }.staging_access.lock().unwrap();
    if buffer.mapped.swap(true, Ordering::Relaxed) {
        return E_INVALIDARG;
    }
    unsafe {
        out.write(Mapped {
            data,
            row_pitch: buffer.desc.bytes,
            depth_pitch: buffer.desc.bytes,
        })
    };
    0
}
unsafe extern "win64" fn unmap(this: *const Interface, resource: *const std::ffi::c_void, subresource: u32) {
    if let Some(texture) = unsafe { matching_texture(this, resource.cast()) } {
        let device = unsafe { &*texture.owner };
        let _queue = device.staging_access.lock().unwrap();
        let mapping = texture.mappings.lock().unwrap().remove(&subresource);
        if let Some(mapping) = mapping.filter(|mapping| mapping.write && !device.native.is_lost()) {
            let _ = transfer_texture_mapping(texture, &mapping, true);
        }
        return;
    }
    if subresource == 0 {
        if let Some(buffer) = unsafe { matching_buffer(this, resource.cast()) } {
            let _access = unsafe { &*buffer.owner }.staging_access.lock().unwrap();
            buffer.mapped.store(false, Ordering::Relaxed);
        }
    }
}

#[repr(C)]
struct BufferBox {
    left: u32,
    top: u32,
    front: u32,
    right: u32,
    bottom: u32,
    back: u32,
}

fn transfer_buffer(
    device: &Device,
    source: &host::buffer::Buffer,
    start: u32,
    destination: &host::buffer::Buffer,
    offset: u32,
    bytes: u32,
) -> Result<(), i32> {
    let native = &device.native;
    if native.is_lost() {
        return Err(host::Device::REMOVED);
    }
    let unsuccessful = || {
        let status = native.removed_reason();
        if status == 0 { 0x8000_4005u32 as i32 } else { status }
    };
    let recording = host::command::Recording::new(native, host::adapters()[device.adapter].family)
        .ok_or_else(unsuccessful)?;
    recording.copy_buffer(
        source.handle, u64::from(start), destination.handle, u64::from(offset), u64::from(bytes),
    );
    if !recording.close() || !recording.submit(native) {
        return Err(unsuccessful());
    }
    Ok(())
}

unsafe fn upload_buffer(
    device: &Device, destination: &host::buffer::Buffer, offset: u32, source: *const u8, bytes: u32,
) -> Result<(), i32> {
    if let Some(data) = destination.mapping() {
        unsafe { ptr::copy(source, data.cast::<u8>().add(offset as usize), bytes as usize) };
        return Ok(());
    }
    let adapter = &host::adapters()[device.adapter];
    let upload = host::buffer::Buffer::new(&device.native, adapter.physical, u64::from(bytes), 3)?;
    let data = upload.mapping().ok_or(DXGI_UNSUPPORTED)?;
    unsafe { ptr::copy_nonoverlapping(source, data.cast::<u8>(), bytes as usize) };
    transfer_buffer(device, &upload, 0, destination, offset, bytes)
}

fn copy_buffer_range(dst: &Buffer, offset: u32, src: &Buffer, start: u32, end: u32) {
    if ptr::eq(src, dst)
        || dst.desc.usage == USAGE_IMMUTABLE
        || start >= end
        || end > src.desc.bytes
        || offset.checked_add(end - start).is_none_or(|limit| limit > dst.desc.bytes)
    {
        return;
    }
    let device = unsafe { &*src.owner };
    let _access = device.staging_access.lock().unwrap();
    if src.mapped.load(Ordering::Relaxed) || dst.mapped.load(Ordering::Relaxed) {
        return;
    }
    let (Some(src), Some(dst)) = (src.native.as_ref(), dst.native.as_ref()) else {
        return;
    };
    if let (Some(source), Some(destination)) = (src.mapping(), dst.mapping()) {
        unsafe {
            ptr::copy_nonoverlapping(
                source.cast::<u8>().add(start as usize),
                destination.cast::<u8>().add(offset as usize),
                (end - start) as usize,
            );
        }
    } else {
        let _ = transfer_buffer(device, src, start, dst, offset, end - start);
    }
}

unsafe extern "win64" fn copy_resource(
    this: *const Interface,
    destination: *const std::ffi::c_void,
    source: *const std::ffi::c_void,
) {
    if let (Some(dst), Some(src)) = (
        unsafe { matching_texture(this, destination.cast()) },
        unsafe { matching_texture(this, source.cast()) },
    ) {
        if !ptr::eq(src, dst)
            && texture_copy_compatible(dst, src)
            && (dst.desc.width, dst.desc.height, dst.desc.mips, dst.desc.array_size)
                == (src.desc.width, src.desc.height, src.desc.mips, src.desc.array_size)
        {
            record_texture_copy(src, |recording| {
                if !src.mappings.lock().unwrap().is_empty() || !dst.mappings.lock().unwrap().is_empty() {
                    return;
                }
                let first = src.first_accessible_mip().max(dst.first_accessible_mip());
                if first == 0 {
                    recording.copy_texture_layers(
                        src.image.handle, dst.image.handle, src.desc.width, src.desc.height,
                        src.desc.mips as u16, src.desc.array_size,
                    );
                } else if first < src.desc.mips {
                    let regions: Vec<_> = (first..src.desc.mips).map(|mip| {
                        let subresource = [1, mip, 0, src.desc.array_size];
                        host::command::TextureCopy {
                            source_subresource: subresource, source_offset: [0; 3],
                            dest_subresource: subresource, dest_offset: [0; 3],
                            extent: [(src.desc.width >> mip).max(1), (src.desc.height >> mip).max(1), 1],
                        }
                    }).collect();
                    recording.copy_texture_regions(src.image.handle, dst.image.handle, &regions);
                }
            });
        }
        return;
    }
    let (Some(dst), Some(src)) = (
        unsafe { matching_buffer(this, destination.cast()) },
        unsafe { matching_buffer(this, source.cast()) },
    ) else {
        return;
    };
    if dst.desc.bytes == src.desc.bytes {
        copy_buffer_range(dst, 0, src, 0, src.desc.bytes);
    }
}

unsafe fn matching_texture<'a>(this: *const Interface, texture: *const Texture2d) -> Option<&'a Texture2d> {
    if texture.is_null() || unsafe { texture.cast::<usize>().read() } != TEXTURE_2D_TABLE.as_ptr() as usize {
        return None;
    }
    let texture = unsafe { &*texture };
    (texture.owner == unsafe { (*this).owner }).then_some(texture)
}

fn texture_copy_compatible(dst: &Texture2d, src: &Texture2d) -> bool {
    dst.desc.usage != USAGE_IMMUTABLE
        && dst.desc.format == src.desc.format
        && dst.desc.samples == src.desc.samples
        && dst.desc.quality == src.desc.quality
}

unsafe extern "win64" fn resolve_subresource(
    this: *const Interface, destination: *const Texture2d, dst_index: u32,
    source: *const Texture2d, src_index: u32, format: u32,
) {
    let (Some(dst), Some(src)) = (
        unsafe { matching_texture(this, destination) },
        unsafe { matching_texture(this, source) },
    ) else { return };
    if src.desc.samples <= 1 || dst.desc.samples != 1 || dst.desc.usage != USAGE_DEFAULT
        || src.desc.format != format || dst.desc.format != format
        || src_index >= src.desc.mips * src.desc.array_size
        || dst_index >= dst.desc.mips * dst.desc.array_size
    {
        return;
    }
    let [src_mip, dst_mip] = [src_index % src.desc.mips, dst_index % dst.desc.mips];
    if src_mip < src.first_accessible_mip() || dst_mip < dst.first_accessible_mip() {
        return;
    }
    let extent = |d: &Texture2dDesc, mip: u32| [(d.width >> mip).max(1), (d.height >> mip).max(1), 1];
    let size = extent(&src.desc, src_mip);
    if size != extent(&dst.desc, dst_mip) {
        return;
    }
    record_texture_copy(src, |recording| {
        recording.resolve_image(src.image.handle, dst.image.handle, &host::command::TextureCopy {
            source_subresource: [1, src_mip, src_index / src.desc.mips, 1], source_offset: [0; 3],
            dest_subresource: [1, dst_mip, dst_index / dst.desc.mips, 1], dest_offset: [0; 3],
            extent: size,
        });
    });
}

fn record_texture_copy(texture: &Texture2d, record: impl FnOnce(&host::command::Recording)) {
    let device = unsafe { &*texture.owner };
    let _queue = device.staging_access.lock().unwrap();
    if device.native.is_lost() {
        return;
    }
    let adapter = &host::adapters()[device.adapter];
    if let Some(recording) = host::command::Recording::new(&device.native, adapter.family) {
        recording.resource_barrier();
        record(&recording);
        if recording.close() {
            recording.submit(&device.native);
        }
    }
}

unsafe fn copy_texture_region(
    dst: &Texture2d, dst_level: u32, [x, y, z]: [u32; 3],
    src: &Texture2d, src_level: u32, region: *const BufferBox,
) {
    if !texture_copy_compatible(dst, src) || dst_level >= dst.desc.mips * dst.desc.array_size || src_level >= src.desc.mips * src.desc.array_size
        || z != 0 || (ptr::eq(dst, src) && dst_level == src_level)
        || src.desc.samples > 1 && (!region.is_null() || x != 0 || y != 0
            || src.desc.width != dst.desc.width || src.desc.height != dst.desc.height)
    {
        return;
    }
    let src_mip = src_level % src.desc.mips;
    let dst_mip = dst_level % dst.desc.mips;
    if src_mip < src.first_accessible_mip() || dst_mip < dst.first_accessible_mip() {
        return;
    }
    let width = (src.desc.width >> src_mip).max(1);
    let height = (src.desc.height >> src_mip).max(1);
    let Some(bounds) = (unsafe { texture_bounds(region, width, height) }) else {
        return;
    };
    let extent = [bounds.right - bounds.left, bounds.bottom - bounds.top, 1];
    if x.checked_add(extent[0]).is_none_or(|end| end > (dst.desc.width >> dst_mip).max(1))
        || y.checked_add(extent[1]).is_none_or(|end| end > (dst.desc.height >> dst_mip).max(1))
    {
        return;
    }
    let copy = host::command::TextureCopy {
        source_subresource: [1, src_mip, src_level / src.desc.mips, 1],
        source_offset: [bounds.left as i32, bounds.top as i32, 0],
        dest_subresource: [1, dst_mip, dst_level / dst.desc.mips, 1],
        dest_offset: [x as i32, y as i32, 0],
        extent,
    };
    record_texture_copy(src, |recording| {
        let source_mapped = src.mappings.lock().unwrap().contains_key(&src_level);
        if source_mapped || dst.mappings.lock().unwrap().contains_key(&dst_level) {
            return;
        }
        recording.copy_texture_regions(src.image.handle, dst.image.handle, &[copy]);
    });
}

unsafe extern "win64" fn copy_subresource_region(
    this: *const Interface,
    destination: *const std::ffi::c_void,
    dst_subresource: u32,
    dst_x: u32,
    dst_y: u32,
    dst_z: u32,
    source: *const std::ffi::c_void,
    src_subresource: u32,
    region: *const BufferBox,
) {
    if let (Some(dst), Some(src)) = (
        unsafe { matching_texture(this, destination.cast()) },
        unsafe { matching_texture(this, source.cast()) },
    ) {
        unsafe { copy_texture_region(dst, dst_subresource, [dst_x, dst_y, dst_z], src, src_subresource, region) };
        return;
    }
    if dst_subresource != 0 || src_subresource != 0 || dst_y != 0 || dst_z != 0 {
        return;
    }
    let (Some(dst), Some(src)) = (
        unsafe { matching_buffer(this, destination.cast()) },
        unsafe { matching_buffer(this, source.cast()) },
    ) else {
        return;
    };
    if let Some((start, end)) = unsafe { buffer_bounds(region, src.desc.bytes) } {
        copy_buffer_range(dst, dst_x, src, start, end);
    }
}

unsafe fn buffer_bounds(region: *const BufferBox, size: u32) -> Option<(u32, u32)> {
    match unsafe { region.as_ref() } {
        None => Some((0, size)),
        Some(region) if region.top == 0 && region.front == 0
            && region.bottom == 1 && region.back == 1
            && region.left < region.right && region.right <= size =>
        {
            Some((region.left, region.right))
        }
        Some(_) => None,
    }
}

unsafe fn texture_bounds(region: *const BufferBox, width: u32, height: u32) -> Option<BufferBox> {
    let bounds = if region.is_null() {
        BufferBox { left: 0, top: 0, front: 0, right: width, bottom: height, back: 1 }
    } else {
        unsafe { region.read_unaligned() }
    };
    if bounds.front != 0 || bounds.back != 1 || bounds.left >= bounds.right
        || bounds.top >= bounds.bottom || bounds.right > width || bounds.bottom > height
    {
        return None;
    }
    Some(bounds)
}

unsafe fn update_texture(
    texture: &Texture2d, level: u32, region: *const BufferBox, pixels: *const u8, row_pitch: u32,
) {
    if texture.desc.usage != USAGE_DEFAULT || texture.desc.samples != 1
        || level >= texture.desc.mips * texture.desc.array_size
    {
        return;
    }
    let mip = level % texture.desc.mips;
    if mip < texture.first_accessible_mip() {
        return;
    }
    let width = (texture.desc.width >> mip).max(1);
    let height = (texture.desc.height >> mip).max(1);
    let Some(bounds) = (unsafe { texture_bounds(region, width, height) }) else { return };
    let Some(pixel_size) = host::image::pixel_size(texture.desc.format) else { return };
    let data = TextureData { pixels, row_pitch, _slice_pitch: 0 };
    let mut size = 0;
    let Some(upload) = texture_upload(
        data, pixel_size, [mip, level / texture.desc.mips], [bounds.left as i32, bounds.top as i32, 0],
        [bounds.right - bounds.left, bounds.bottom - bounds.top, 1], &mut size,
    ) else {
        return;
    };
    let device = unsafe { &*texture.owner };
    if !device.native.is_lost() {
        let _ = unsafe { upload_texture(device, &texture.image, None, &[upload], size) };
    }
}

unsafe extern "win64" fn update_subresource(
    this: *const Interface,
    destination: *const std::ffi::c_void,
    subresource: u32,
    region: *const BufferBox,
    source: *const u8,
    row_pitch: u32,
    _depth_pitch: u32,
) {
    if let Some(texture) = unsafe { matching_texture(this, destination.cast()) } {
        unsafe { update_texture(texture, subresource, region, source, row_pitch) };
        return;
    }
    if subresource != 0 || source.is_null() {
        return;
    }
    let Some(buffer) = (unsafe { matching_buffer(this, destination.cast()) }) else {
        return;
    };
    if buffer.desc.usage != USAGE_DEFAULT || (buffer.desc.bind == CONSTANT_BUFFER && !region.is_null()) {
        return;
    }
    let Some((start, end)) = (unsafe { buffer_bounds(region, buffer.desc.bytes) }) else {
        return;
    };
    let device = unsafe { &*buffer.owner };
    let _access = device.staging_access.lock().unwrap();
    if buffer.mapped.load(Ordering::Relaxed) {
        return;
    }
    if let Some(native) = buffer.native.as_ref() {
        let _ = unsafe { upload_buffer(device, native, start, source, end - start) };
    }
}

macro_rules! private_data_methods {
    ($get:ident, $set:ident, $set_interface:ident, $ty:ty, $this:ident, $store:expr) => {
        unsafe extern "win64" fn $get(
            $this: *const $ty, key: *const Guid, size: *mut u32, data: *mut u8,
        ) -> i32 {
            unsafe { $store.get(key, size, data) }
        }

        unsafe extern "win64" fn $set(
            $this: *const $ty, key: *const Guid, size: u32, data: *const u8,
        ) -> i32 {
            unsafe { $store.set(key, size, data) }
        }

        unsafe extern "win64" fn $set_interface(
            $this: *const $ty, key: *const Guid, interface: usize,
        ) -> i32 {
            unsafe { $store.set_interface(key, interface) }
        }
    };
}

private_data_methods!(
    device_get_data, device_set_data, device_set_interface, Interface, this,
    (*(*this).owner).private_data
);
private_data_methods!(
    context_get_data, context_set_data, context_set_interface, Interface, this,
    (*(*this).owner).context_data
);
private_data_methods!(
    buffer_get_data, buffer_set_data, buffer_set_interface, Buffer, this,
    (*this).private_data
);

unsafe extern "win64" fn state_get_data<const N: usize>(
    this: *const StateObject<N>, key: *const Guid, size: *mut u32, data: *mut u8,
) -> i32 {
    unsafe { (*this).private_data.get(key, size, data) }
}

unsafe extern "win64" fn state_set_data<const N: usize>(
    this: *const StateObject<N>, key: *const Guid, size: u32, data: *const u8,
) -> i32 {
    unsafe { (*this).private_data.set(key, size, data) }
}

unsafe extern "win64" fn state_set_interface<const N: usize>(
    this: *const StateObject<N>, key: *const Guid, interface: usize,
) -> i32 {
    unsafe { (*this).private_data.set_interface(key, interface) }
}

private_data_methods!(
    query_get_private, query_set_private, query_set_interface, DeviceQuery, this,
    (*this).private_data
);

static QUERY_TABLE: LazyLock<[usize; 9]> = LazyLock::new(|| table(&[
    (0, query_interface as _),
    (1, query_add_ref as _),
    (2, query_release as _),
    (3, query_device as _),
    (4, query_get_private as _),
    (5, query_set_private as _),
    (6, query_set_interface as _),
    (7, query_data_size as _),
    (8, query_desc as _),
]));

fn state_table<const N: usize>() -> [usize; 8] {
    table(&[
        (0, state_query::<N> as _),
        (1, state_add_ref::<N> as _),
        (2, state_release::<N> as _),
        (3, state_get_device::<N> as _),
        (4, state_get_data::<N> as _),
        (5, state_set_data::<N> as _),
        (6, state_set_interface::<N> as _),
        (7, state_desc::<N> as _),
    ])
}

static RASTERIZER_TABLE: LazyLock<[usize; 8]> = LazyLock::new(state_table::<10>);
static BLEND_TABLE: LazyLock<[usize; 8]> = LazyLock::new(state_table::<BLEND_DESC_WORDS>);
static DEPTH_STENCIL_TABLE: LazyLock<[usize; 8]> = LazyLock::new(state_table::<13>);
static SAMPLER_TABLE: LazyLock<[usize; 8]> = LazyLock::new(state_table::<13>);
static INPUT_LAYOUT_TABLE: LazyLock<[usize; 7]> =
    LazyLock::new(|| state_table::<INPUT_WORDS>()[..7].try_into().unwrap());

fn table<const N: usize>(slots: &[(usize, *const ())]) -> [usize; N] {
    let mut table = [unsupported as *const () as usize; N];
    for &(slot, address) in slots {
        table[slot] = address as usize;
    }
    table
}

static DEVICE_TABLE: LazyLock<[usize; 43]> = LazyLock::new(|| {
    table(&[
        (0, query as _),
        (1, add_ref as _),
        (2, release as _),
        (3, create_buffer as _),
        (5, create_texture2d as _),
        (7, create_shader_resource_view as _),
        (8, create_unordered_access_view as _),
        (9, create_render_target_view as _),
        (11, create_input_layout as _),
        (20, create_blend as _),
        (21, create_depth_stencil as _),
        (22, create_rasterizer as _),
        (23, create_sampler as _),
        (24, create_query as _),
        (25, create_predicate as _),
        (26, create_counter as _),
        (29, check_format_support as _),
        (30, check_multisample_quality_levels as _),
        (31, check_counter_info as _),
        (32, check_counter as _),
        (33, check_feature_support as _),
        (34, device_get_data as _),
        (35, device_set_data as _),
        (36, device_set_interface as _),
        (37, feature_level as _),
        (38, flags as _),
        (39, get_device_removed_reason as _),
        (40, immediate as _),
        (41, set_exception_mode as _),
        (42, get_exception_mode as _),
    ])
});
static CONTEXT_TABLE: LazyLock<[usize; 115]> = LazyLock::new(|| {
    table(&[
        (0, query as _),
        (1, add_ref as _),
        (2, release as _),
        (3, get_device as _),
        (4, context_get_data as _),
        (5, context_set_data as _),
        (6, context_set_interface as _),
        (7, set_constant_buffers::<0> as _),
        (8, set_shader_resources::<1> as _),
        (10, set_samplers::<1> as _),
        (14, map as _),
        (15, unmap as _),
        (16, set_constant_buffers::<1> as _),
        (17, set_input_layout as _),
        (18, set_vertex_buffers as _),
        (19, set_index_buffer as _),
        (22, set_constant_buffers::<2> as _),
        (24, set_topology as _),
        (25, set_shader_resources::<0> as _),
        (26, set_samplers::<0> as _),
        (27, begin_query as _),
        (28, end_query as _),
        (29, get_query_data as _),
        (30, set_predication as _),
        (31, set_shader_resources::<2> as _),
        (32, set_samplers::<2> as _),
        (33, set_render_targets as _),
        (34, set_output_views as _),
        (35, set_blend as _),
        (36, set_depth_stencil as _),
        (37, set_stream_outputs as _),
        (43, set_rasterizer as _),
        (44, set_viewports as _),
        (45, set_scissors as _),
        (46, copy_subresource_region as _),
        (47, copy_resource as _),
        (48, update_subresource as _),
        (50, clear_render_target_view as _),
        (51, clear_unordered_access_view_uint as _),
        (52, clear_unordered_access_view_float as _),
        (54, generate_mips as _),
        (55, set_resource_min_lod as _),
        (56, get_resource_min_lod as _),
        (57, resolve_subresource as _),
        (59, set_shader_resources::<3> as _),
        (61, set_samplers::<3> as _),
        (62, set_constant_buffers::<3> as _),
        (63, set_shader_resources::<4> as _),
        (65, set_samplers::<4> as _),
        (66, set_constant_buffers::<4> as _),
        (67, set_shader_resources::<5> as _),
        (68, set_compute_uavs as _),
        (70, set_samplers::<5> as _),
        (71, set_constant_buffers::<5> as _),
        (72, get_constant_buffers::<0> as _),
        (73, get_shader_resources::<1> as _),
        (75, get_samplers::<1> as _),
        (77, get_constant_buffers::<1> as _),
        (78, get_input_layout as _),
        (79, get_vertex_buffers as _),
        (80, get_index_buffer as _),
        (81, get_constant_buffers::<2> as _),
        (83, get_topology as _),
        (84, get_shader_resources::<0> as _),
        (85, get_samplers::<0> as _),
        (86, get_predication as _),
        (87, get_shader_resources::<2> as _),
        (88, get_samplers::<2> as _),
        (89, get_render_targets as _),
        (90, get_output_views as _),
        (91, get_blend as _),
        (92, get_depth_stencil as _),
        (93, get_stream_outputs as _),
        (94, get_rasterizer as _),
        (95, get_viewports as _),
        (96, get_scissors as _),
        (97, get_shader_resources::<3> as _),
        (99, get_samplers::<3> as _),
        (100, get_constant_buffers::<3> as _),
        (101, get_shader_resources::<4> as _),
        (103, get_samplers::<4> as _),
        (104, get_constant_buffers::<4> as _),
        (105, get_shader_resources::<5> as _),
        (106, get_compute_uavs as _),
        (108, get_samplers::<5> as _),
        (109, get_constant_buffers::<5> as _),
        (110, clear_state as _),
        (111, flush as _),
        (112, context_type as _),
        (113, context_flags as _),
        (114, finish_command_list as _),
    ])
});
#[path = "d3d11_surface.rs"]
mod surface;

static DXGI_TABLE: LazyLock<[usize; 14]> = LazyLock::new(|| {
    table(&[
        (0, query as _),
        (1, add_ref as _),
        (2, release as _),
        (3, device_set_data as _),
        (4, device_set_interface as _),
        (5, device_get_data as _),
        (6, adapter_parent as _),
        (7, get_adapter as _),
        (8, surface::create as _),
        (9, query_resource_residency as _),
        (10, set_gpu_thread_priority as _),
        (11, get_gpu_thread_priority as _),
        (12, set_maximum_frame_latency as _),
        (13, get_maximum_frame_latency as _),
    ])
});
private_data_methods!(
    texture_get_data, texture_set_data, texture_set_interface, Texture2d, this,
    (*this).private_data
);

private_data_methods!(image_view_get_data, image_view_set_data, image_view_set_interface, TextureView, this, (*this).private_data);

fn texture_view_table(get_desc: *const ()) -> [usize; 9] {
    table(&[
        (0, image_view_query as _),
        (1, image_view_add_ref as _),
        (2, image_view_release as _),
        (3, image_view_device as _),
        (4, image_view_get_data as _),
        (5, image_view_set_data as _),
        (6, image_view_set_interface as _),
        (7, image_view_resource as _),
        (8, get_desc),
    ])
}

static RTV_TABLE: LazyLock<[usize; 9]> = LazyLock::new(|| texture_view_table(single_mip_view_desc as _));
static UAV_TABLE: LazyLock<[usize; 9]> = LazyLock::new(|| texture_view_table(single_mip_view_desc as _));
static SRV_TABLE: LazyLock<[usize; 9]> = LazyLock::new(|| texture_view_table(srv_desc as _));

static TEXTURE_2D_TABLE: LazyLock<[usize; 11]> = LazyLock::new(|| table(&[
    (0, texture_query as _),
    (1, texture_add_ref as _),
    (2, texture_release as _),
    (3, texture_device as _),
    (4, texture_get_data as _),
    (5, texture_set_data as _),
    (6, texture_set_interface as _),
    (7, texture_type as _),
    (8, texture_set_priority as _),
    (9, texture_priority as _),
    (10, texture_desc as _),
]));

static BUFFER_TABLE: LazyLock<[usize; 11]> = LazyLock::new(|| {
    table(&[
        (0, buffer_query as _),
        (1, buffer_add_ref as _),
        (2, buffer_release as _),
        (3, buffer_get_device as _),
        (4, buffer_get_data as _),
        (5, buffer_set_data as _),
        (6, buffer_set_interface as _),
        (7, buffer_get_type as _),
        (8, set_eviction_priority as _),
        (9, get_eviction_priority as _),
        (10, buffer_desc as _),
    ])
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediate_context_cannot_finish_a_command_list() {
        type Finish = extern "win64" fn(*const Interface, i32, *mut usize) -> i32;
        let finish: Finish = unsafe { std::mem::transmute(CONTEXT_TABLE[114]) };
        let mut command_list = 123;
        assert_eq!(finish(ptr::null(), 0, &mut command_list), 0x887a_0001u32 as i32);
        assert_eq!(command_list, 123);
    }

    #[test]
    fn d3d11_optional_feature_queries_report_exact_structure_sizes() {
        type Check = unsafe extern "win64" fn(*const Interface, u32, *mut u8, u32) -> i32;
        let check: Check = unsafe { std::mem::transmute(DEVICE_TABLE[33]) };
        for (feature, size) in [
            (5, 56), (7, 4), (8, 8), (9, 4), (10, 16), (11, 4), (12, 4),
            (13, 16), (15, 4), (17, 4), (18, 4), (19, 4),
        ] {
            let mut output = [0xff; 57];
            assert_eq!(unsafe { check(ptr::null(), feature, output.as_mut_ptr(), size + 1) }, E_INVALIDARG);
            assert_eq!(output, [0xff; 57]);
            assert_eq!(unsafe { check(ptr::null(), feature, output.as_mut_ptr(), size) }, 0);
            assert!(output[..size as usize].iter().all(|&byte| byte == 0));
            assert_eq!(output[size as usize], 0xff);
        }
    }

    #[test]
    fn d3d11_device_reports_no_performance_counters() {
        type Create = unsafe extern "win64" fn(*const Interface, *const [u32; 2], *mut usize) -> i32;
        type Info = unsafe extern "win64" fn(*const Interface, *mut [u32; 3]);
        type Check = unsafe extern "win64" fn(
            *const Interface, *const [u32; 2], *mut u32, *mut u32, *mut u8,
            *mut u32, *mut u8, *mut u32, *mut u8, *mut u32,
        ) -> i32;
        unsafe {
            let create: Create = std::mem::transmute(DEVICE_TABLE[26]);
            let info: Info = std::mem::transmute(DEVICE_TABLE[31]);
            let check: Check = std::mem::transmute(DEVICE_TABLE[32]);
            let mut caps = [u32::MAX; 3];
            info(ptr::null(), &mut caps);
            assert_eq!(caps, [0; 3]);

            let desc = [0x4000_0000, 0];
            let mut counter = usize::MAX;
            assert_eq!(create(ptr::null(), &desc, &mut counter), E_INVALIDARG);
            assert_eq!(counter, 0);
            assert_eq!(create(ptr::null(), &desc, ptr::null_mut()), E_INVALIDARG);
            let (mut counter_type, mut active) = (u32::MAX, u32::MAX);
            assert_eq!(
                check(
                    ptr::null(), &desc, &mut counter_type, &mut active, ptr::null_mut(),
                    ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(),
                ),
                E_INVALIDARG
            );
        }
    }

    unsafe fn check_dxgi_device_latency(device: *const Interface) {
        let mut interface = 0;
        unsafe {
            assert_eq!(query(device, &DXGI_DEVICE1, &mut interface), 0);
            let interface = interface as *const Interface;
            let table = (*interface).table;
            let set: unsafe extern "win64" fn(*const Interface, u32) -> i32 =
                std::mem::transmute(*table.add(12));
            let get: unsafe extern "win64" fn(*const Interface, *mut u32) -> i32 =
                std::mem::transmute(*table.add(13));
            let mut latency = 0;
            assert_eq!(get(interface, &mut latency), 0);
            assert_eq!(latency, 3);
            assert_eq!(set(interface, 16), 0);
            assert_eq!(set(interface, 17), 0x887a_0001u32 as i32);
            assert_eq!(get(interface, &mut latency), 0);
            assert_eq!(latency, 16);
            assert_eq!(set(interface, 0), 0);
            assert_eq!(get(interface, &mut latency), 0);
            assert_eq!(latency, 3);
            release(interface);
        }
    }

    unsafe fn check_stream_outputs(device: *const Interface, context: *const Interface) {
        type Set = unsafe extern "win64" fn(*const Interface, u32, *const *const Buffer, *const u32);
        type Get = unsafe extern "win64" fn(*const Interface, u32, *mut *const Buffer);
        let desc = BufferDesc { bytes: 64, usage: USAGE_DEFAULT, bind: STREAM_OUTPUT | 1, cpu: 0, misc: 0, stride: 0 };
        let mut object = 0;
        let mut returned = [ptr::null(); STREAM_OUTPUT_SLOTS];
        unsafe {
            let set: Set = std::mem::transmute(CONTEXT_TABLE[37]);
            let get: Get = std::mem::transmute(CONTEXT_TABLE[93]);
            assert_eq!(create_buffer(device, &desc, ptr::null(), &mut object), 0);
            let buffer = object as *const Buffer;
            set_vertex_buffers(context, 0, 1, &buffer, &16, &0);
            set(context, 2, [buffer, buffer].as_ptr(), [u32::MAX, 0].as_ptr());
            get_vertex_buffers(context, 0, 1, returned.as_mut_ptr(), ptr::null_mut(), ptr::null_mut());
            assert!(returned[0].is_null());
            set_vertex_buffers(context, 0, 1, &buffer, &16, &0);
            get_vertex_buffers(context, 0, 1, returned.as_mut_ptr(), ptr::null_mut(), ptr::null_mut());
            assert!(returned[0].is_null());
            assert_eq!(buffer_release(buffer.cast_mut()), 0);
            get(context, STREAM_OUTPUT_SLOTS as u32, returned.as_mut_ptr());
            assert_eq!(returned, [buffer, ptr::null(), ptr::null(), ptr::null()]);
            let state = (*(*context).owner).pipeline.lock().unwrap();
            assert_eq!(state.stream_outputs[0].as_ref().unwrap()._offset, u32::MAX);
            drop(state);
            set(context, 0, ptr::null(), ptr::null());
            assert_eq!(buffer_release(returned[0].cast_mut()), 0);
            get(context, STREAM_OUTPUT_SLOTS as u32, returned.as_mut_ptr());
            assert_eq!(returned, [ptr::null(); STREAM_OUTPUT_SLOTS]);
        }
    }

    unsafe fn check_event_query(device: *const Interface, context: *const Interface) {
        type Create = unsafe extern "win64" fn(*const Interface, *const [u32; 2], *mut usize) -> i32;
        type End = unsafe extern "win64" fn(*const Interface, *const DeviceQuery);
        type Get = unsafe extern "win64" fn(*const Interface, *const DeviceQuery, *mut u32, u32, u32) -> i32;
        unsafe {
            let create: Create = std::mem::transmute(DEVICE_TABLE[24]);
            let end: End = std::mem::transmute(CONTEXT_TABLE[28]);
            let get: Get = std::mem::transmute(CONTEXT_TABLE[29]);
            let mut object = 0;
            assert_eq!(create(device, &[QUERY_EVENT, 1], &mut object), E_INVALIDARG);
            assert_eq!(create(device, &[QUERY_EVENT, 0], ptr::null_mut()), 1);
            assert_eq!(create(device, &[QUERY_EVENT, 0], &mut object), 0);
            let query = object as *mut DeviceQuery;
            assert_eq!(query_data_size(query), 4);
            let mut value = u32::MAX;
            assert_eq!(get(context, query, &mut value, 4, 0), 0x887a_0001u32 as i32);
            assert_eq!(value, u32::MAX);
            for _ in 0..2 {
                end(context, query);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let status = get(context, query, ptr::null_mut(), 0, 1);
                    if status == 0 {
                        break;
                    }
                    assert_eq!(status, 1);
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                assert_eq!(get(context, query, &mut value, 4, 0), 0);
                assert_eq!(value, 1);
            }
            assert_eq!(query_release(query), 0);

            let create_predicate: Create = std::mem::transmute(DEVICE_TABLE[25]);
            assert_eq!(create_predicate(device, &[QUERY_EVENT, 0], &mut object), E_INVALIDARG);
            assert_eq!(create_predicate(device, &[QUERY_OCCLUSION_PREDICATE, 0], &mut object), 0);
            let predicate = object as *mut DeviceQuery;
            let mut queried = 0;
            assert_eq!(query_interface(predicate, &PREDICATE, &mut queried), 0);
            assert_eq!(queried, object);
            assert_eq!(query_release(predicate), 1);
            begin_query(context, predicate);
            end(context, predicate);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            value = u32::MAX;
            loop {
                let status = get(context, predicate, &mut value, 4, 1);
                if status == 0 {
                    break;
                }
                assert_eq!(status, 1);
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
            assert_eq!(value, 0);
            let set: unsafe extern "win64" fn(*const Interface, *const DeviceQuery, u32) =
                std::mem::transmute(CONTEXT_TABLE[30]);
            let get_binding: unsafe extern "win64" fn(*const Interface, *mut *const DeviceQuery, *mut u32) =
                std::mem::transmute(CONTEXT_TABLE[86]);
            set(context, predicate, 1);
            assert_eq!(query_release(predicate), 0);
            let mut bound = ptr::null();
            get_binding(context, &mut bound, &mut value);
            assert_eq!(bound, predicate.cast_const());
            assert_eq!(value, 1);
            clear_state(context);
            assert_eq!(query_release(bound.cast_mut()), 0);
            get_binding(context, &mut bound, &mut value);
            assert!(bound.is_null());
            assert_eq!(value, 0);

            for (kind, count) in [(QUERY_PIPELINE_STATISTICS, 11), (QUERY_SO_STATISTICS, 2), (14, 2)] {
                assert_eq!(create(device, &[kind, 0], &mut object), 0);
                let query = object as *mut DeviceQuery;
                let size = count as u32 * 8;
                assert_eq!(query_data_size(query), size);
                begin_query(context, query);
                end(context, query);
                let mut counters = [u64::MAX; 11];
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let status = get_query_data(context, query, counters.as_mut_ptr().cast(), size, 1);
                    if status == 0 {
                        break;
                    }
                    assert_eq!(status, 1);
                    assert_eq!(counters, [u64::MAX; 11]);
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                assert!(counters[..count].iter().all(|&counter| counter == 0));
                assert!(counters[count..].iter().all(|&counter| counter == u64::MAX));
                assert_eq!(query_release(query), 0);
            }

            let native = &(*(*device).owner).native;
            assert!(
                native.timestamp_frequency.is_some() || std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none(),
                "Vulkan software adapter lacks timestamp support"
            );
            if let Some(frequency) = native.timestamp_frequency {
                let mut timestamps = [0u64; 2];
                let mut disjoint = 0;
                assert_eq!(create(device, &[QUERY_TIMESTAMP_DISJOINT, 0], &mut disjoint), 0);
                let disjoint = disjoint as *mut DeviceQuery;
                begin_query(context, disjoint);
                for value in &mut timestamps {
                    assert_eq!(create(device, &[QUERY_TIMESTAMP, 0], &mut object), 0);
                    let query = object as *mut DeviceQuery;
                    assert_eq!(query_data_size(query), 8);
                    end(context, query);
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    loop {
                        let status = get_query_data(context, query, std::ptr::from_mut(value).cast(), 8, 1);
                        if status == 0 { break; }
                        assert_eq!(status, 1);
                        assert!(std::time::Instant::now() < deadline);
                        std::thread::yield_now();
                    }
                    assert_eq!(query_release(query), 0);
                }
                assert!(timestamps[1] >= timestamps[0]);
                end(context, disjoint);
                let mut result = [u64::MAX; 2];
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let status = get_query_data(context, disjoint, result.as_mut_ptr().cast(), 16, 1);
                    if status == 0 { break; }
                    assert_eq!(status, 1);
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                assert_eq!(result, [frequency, 0]);
                assert_eq!(query_release(disjoint), 0);
            }
        }
    }

    unsafe fn check_blend_binding(device: *const Interface, context: *const Interface) {
        type Create = unsafe extern "win64" fn(*const Interface, *const u32, *mut usize) -> i32;
        type Set = unsafe extern "win64" fn(*const Interface, *const BlendState, *const [f32; 4], u32);
        type Get = unsafe extern "win64" fn(*const Interface, *mut *const BlendState, *mut [f32; 4], *mut u32);
        let mut desc = [0; BLEND_DESC_WORDS];
        desc[2..10].copy_from_slice(&[1, 5, 6, 1, 2, 1, 1, 0xa5a5_a50f]);
        let mut first = 0;
        let mut duplicate = 0;
        let mut bound = ptr::null();
        let factors = [0.25, 0.5, 0.75, 1.0];
        let mut got_factors = [0.0; 4];
        let mut mask = 0;
        unsafe {
            let create: Create = std::mem::transmute(DEVICE_TABLE[20]);
            let set: Set = std::mem::transmute(CONTEXT_TABLE[35]);
            let get: Get = std::mem::transmute(CONTEXT_TABLE[91]);
            assert_eq!(create(device, desc.as_ptr(), &mut first), 0);
            desc[9] = 15;
            desc[10] = 1; // Ignored without independent blending.
            assert_eq!(create(device, desc.as_ptr(), &mut duplicate), 0);
            assert_eq!(first, duplicate);
            let state = first as *const BlendState;
            let mut returned = [0; BLEND_DESC_WORDS];
            state_desc(state, &mut returned);
            assert!(returned[2..].chunks_exact(8).all(|target| target == &desc[2..10]));
            assert_eq!(state_release(state), 1);
            set(context, state, &factors, 0x55);
            assert_eq!(state_release(state), 0);
            get(context, &mut bound, &mut got_factors, &mut mask);
            assert_eq!((bound, got_factors, mask), (state, factors, 0x55));
            assert_eq!(state_release(bound), 0);
            set(context, ptr::null(), ptr::null(), 0);
            get(context, &mut bound, &mut got_factors, &mut mask);
            assert_eq!((bound, got_factors, mask), (ptr::null(), [1.0; 4], 0));
            clear_state(context);
            get(context, &mut bound, &mut got_factors, &mut mask);
            assert_eq!((bound, got_factors, mask), (ptr::null(), [1.0; 4], u32::MAX));
        }
    }

    unsafe fn check_depth_stencil_binding(device: *const Interface, context: *const Interface) {
        type Create = unsafe extern "win64" fn(*const Interface, *const u32, *mut usize) -> i32;
        type Set = unsafe extern "win64" fn(*const Interface, *const DepthStencilState, u32);
        type Get = unsafe extern "win64" fn(*const Interface, *mut *const DepthStencilState, *mut u32);
        let mut desc = [1, 1, 2, 1, 0xdead_307f, 1, 2, 3, 8, 4, 5, 6, 7];
        let mut first = 0;
        let mut duplicate = 0;
        let mut bound = ptr::null();
        let mut reference = 0;
        unsafe {
            let create: Create = std::mem::transmute(DEVICE_TABLE[21]);
            let set: Set = std::mem::transmute(CONTEXT_TABLE[36]);
            let get: Get = std::mem::transmute(CONTEXT_TABLE[92]);
            assert_eq!(create(device, desc.as_ptr(), ptr::null_mut()), 1);
            assert_eq!(create(device, desc.as_ptr(), &mut first), 0);
            desc[4] &= 0xffff;
            assert_eq!(create(device, desc.as_ptr(), &mut duplicate), 0);
            assert_eq!(first, duplicate);
            let state = first as *const DepthStencilState;
            let mut returned = [0; 13];
            state_desc(state, &mut returned);
            assert_eq!(returned, desc);
            assert_eq!(state_release(state), 1);
            set(context, state, 37);
            assert_eq!(state_release(state), 0);
            get(context, ptr::null_mut(), &mut reference);
            assert_eq!(reference, 37);
            get(context, &mut bound, ptr::null_mut());
            assert_eq!(bound, state);
            assert_eq!(state_release(bound), 0);

            set(context, ptr::null(), 13);
            get(context, &mut bound, &mut reference);
            assert!(bound.is_null());
            assert_eq!(reference, 13);
            clear_state(context);
            get(context, &mut bound, &mut reference);
            assert!(bound.is_null());
            assert_eq!(reference, 0);
        }
    }

    unsafe fn check_sampler_bindings(device: *const Interface, context: *const Interface) {
        type Create = unsafe extern "win64" fn(*const Interface, *const SamplerDesc, *mut usize) -> i32;
        type Set = unsafe extern "win64" fn(*const Interface, u32, u32, *const *const SamplerState);
        type Get = unsafe extern "win64" fn(*const Interface, u32, u32, *mut *const SamplerState);
        let desc = [0x15, 3, 3, 3, 0, 1, 1, 0, 0, 0, 0, 0, f32::MAX.to_bits()];
        let mut first = 0;
        let mut duplicate = 0;
        let stages = [(26, 85), (10, 75), (32, 88), (61, 99), (65, 103), (70, 108)];
        unsafe {
            let create: Create = std::mem::transmute(DEVICE_TABLE[23]);
            assert_eq!(create(device, &desc, &mut first), 0);
            assert_eq!(create(device, &desc, &mut duplicate), 0);
            assert_eq!(first, duplicate);
            let sampler = first as *const SamplerState;
            let mut returned_desc = [0; 13];
            state_desc(sampler, &mut returned_desc);
            assert_eq!(returned_desc, desc);
            assert_eq!(state_release(sampler), 1);
            for (index, (set_slot, _)) in stages.into_iter().enumerate() {
                let set: Set = std::mem::transmute(CONTEXT_TABLE[set_slot]);
                set(context, index as u32, 1, &sampler);
            }
            assert_eq!(state_release(sampler), 0);
            for (index, (_, get_slot)) in stages.into_iter().enumerate() {
                let get: Get = std::mem::transmute(CONTEXT_TABLE[get_slot]);
                let mut returned = [ptr::null(); 2];
                get(context, index as u32, 2, returned.as_mut_ptr());
                assert_eq!(returned, [sampler, ptr::null()]);
                assert_eq!(state_release(returned[0]), 0);
            }
            clear_state(context);
            let get: Get = std::mem::transmute(CONTEXT_TABLE[85]);
            let mut returned = sampler;
            get(context, 0, 1, &mut returned);
            assert!(returned.is_null());
        }
    }

    unsafe fn check_rasterizer_binding(device: *const Interface, context: *const Interface) {
        type Create = unsafe extern "win64" fn(*const Interface, *const RasterizerDesc, *mut usize) -> i32;
        type Set = unsafe extern "win64" fn(*const Interface, *const RasterizerState);
        type Get = unsafe extern "win64" fn(*const Interface, *mut *const RasterizerState);
        let desc = [3, 3, 0, 0, 0, 0, 1, 1, 0, 0];
        let mut first = 0;
        let mut duplicate = 0;
        let mut obtained = ptr::null();
        unsafe {
            let create: Create = std::mem::transmute(DEVICE_TABLE[22]);
            let set: Set = std::mem::transmute(CONTEXT_TABLE[43]);
            let get: Get = std::mem::transmute(CONTEXT_TABLE[94]);
            assert_eq!(create(device, &desc, ptr::null_mut()), 1);
            assert_eq!(create(device, &desc, &mut first), 0);
            assert_eq!(create(device, &desc, &mut duplicate), 0);
            assert_eq!(first, duplicate);
            let state = first as *const RasterizerState;
            let mut returned_desc = [0; 10];
            state_desc(state, &mut returned_desc);
            assert_eq!(returned_desc, desc);
            set(context, state);
            assert_eq!(state_release(state), 1);
            assert_eq!(state_release(state), 0);
            get(context, &mut obtained);
            assert_eq!(obtained, state);
            clear_state(context);
            assert_eq!(state_release(obtained), 0);
            get(context, &mut obtained);
            assert!(obtained.is_null());
        }
    }

    unsafe fn check_input_layout_binding(device: *const Interface, context: *const Interface) {
        let mut signature: Vec<u8> = [
            2u32, 8, 56, 0, 0, 3, 0, 3, 65, 0, 0, 3, 1, 15,
        ].into_iter().flat_map(u32::to_le_bytes).collect();
        signature.extend_from_slice(b"POSITION\0COLOR\0");
        let shader = crate::d3dcompiler::dxbc::container([(b"ISGN", signature)]);
        let elements = [
            InputElement { semantic: c"position".as_ptr(), index: 0, format: 16, slot: 0, offset: 0, class: 0, step: 0 },
            InputElement { semantic: c"COLOR".as_ptr(), index: 0, format: 28, slot: 0, offset: u32::MAX, class: 0, step: 0 },
        ];
        unsafe {
            let create: unsafe extern "win64" fn(*const Interface, *const InputElement, u32, *const u8, usize, *mut usize) -> i32 =
                std::mem::transmute(DEVICE_TABLE[11]);
            let set: unsafe extern "win64" fn(*const Interface, *const InputLayout) =
                std::mem::transmute(CONTEXT_TABLE[17]);
            let get: unsafe extern "win64" fn(*const Interface, *mut *const InputLayout) =
                std::mem::transmute(CONTEXT_TABLE[78]);
            let mut address = 0;
            assert_eq!(create(device, elements.as_ptr(), 1, shader.as_ptr(), shader.len(), &mut address), E_INVALIDARG);
            assert_eq!(address, 0);
            assert_eq!(create(device, elements.as_ptr(), 2, shader.as_ptr(), shader.len(), ptr::null_mut()), 1);
            assert_eq!(create(device, elements.as_ptr(), 2, shader.as_ptr(), shader.len(), &mut address), 0);
            let layout = address as *const InputLayout;
            assert_eq!(&(*layout).desc, &{
                let mut expected = [0; INPUT_WORDS];
                expected[..13].copy_from_slice(&[2, 0, 0, 16, 0, 0, 0, 1, 0, 28, 8, 0, 0]);
                expected
            });
            set(context, layout);
            assert_eq!(state_release(layout), 0);
            let mut result = ptr::null();
            get(context, &mut result);
            assert_eq!(result, layout);
            assert_eq!(state_release(result), 0);
            clear_state(context);
            get(context, &mut result);
            assert!(result.is_null());
        }
    }

    unsafe fn check_context_state(context: *const Interface) {
        let set_topology: unsafe extern "win64" fn(*const Interface, u32) =
            unsafe { std::mem::transmute(CONTEXT_TABLE[24]) };
        let get_topology: unsafe extern "win64" fn(*const Interface, *mut u32) =
            unsafe { std::mem::transmute(CONTEXT_TABLE[83]) };
        let clear: unsafe extern "win64" fn(*const Interface) =
            unsafe { std::mem::transmute(CONTEXT_TABLE[110]) };
        let first = [0.0, 0.0, 640.0, 480.0, 0.0, 1.0];
        let second = [0.0, 480.0, 640.0, 480.0, 0.0, 1.0];
        let mut topology = 0;
        let mut count = 0;
        let mut viewports = [[-1.0; 6]; 3];
        let mut scissors = [[-1; 4]; 2];
        unsafe {
            set_topology(context, 4);
            set_viewports(context, 2, [first, second].as_ptr());
            set_scissors(context, 1, [[0, 0, 640, 480]].as_ptr());
            get_topology(context, &mut topology);
            assert_eq!(topology, 4);
            get_viewports(context, &mut count, ptr::null_mut());
            assert_eq!(count, 2);
            count = 1;
            get_viewports(context, &mut count, viewports.as_mut_ptr());
            assert_eq!(count, 1);
            assert_eq!(viewports, [first, [-1.0; 6], [-1.0; 6]]);
            count = 3;
            get_viewports(context, &mut count, viewports.as_mut_ptr());
            assert_eq!(count, 2);
            assert_eq!(viewports, [first, second, [0.0; 6]]);
            get_scissors(context, &mut count, scissors.as_mut_ptr());
            assert_eq!(count, 1);
            assert_eq!(scissors, [[0, 0, 640, 480], [0; 4]]);
            clear(context);
            get_topology(context, &mut topology);
            assert_eq!(topology, 0);
            get_viewports(context, &mut count, ptr::null_mut());
            assert_eq!(count, 0);
            get_scissors(context, &mut count, ptr::null_mut());
            assert_eq!(count, 0);
        }
    }

    unsafe fn check_constant_bindings(device: *const Interface, context: *const Interface) {
        type Set = unsafe extern "win64" fn(*const Interface, u32, u32, *const *const Buffer);
        type Get = unsafe extern "win64" fn(*const Interface, u32, u32, *mut *const Buffer);
        let desc = BufferDesc {
            bytes: 16,
            usage: USAGE_DEFAULT,
            bind: CONSTANT_BUFFER,
            cpu: 0,
            misc: 0,
            stride: 0,
        };
        let mut resource = 0;
        unsafe {
            assert_eq!(create_buffer(device, &desc, ptr::null(), &mut resource), 0);
            let resource = resource as *const Buffer;
            let slots = [(7, 72), (16, 77), (22, 81), (62, 100), (66, 104), (71, 109)];
            for (set_slot, get_slot) in slots {
                let set: Set = std::mem::transmute(CONTEXT_TABLE[set_slot]);
                let get: Get = std::mem::transmute(CONTEXT_TABLE[get_slot]);
                let mut returned = resource;
                get(context, 13, 1, &mut returned);
                assert!(returned.is_null());
                set(context, 13, 1, &resource);
            }
            assert_eq!(buffer_release(resource.cast_mut()), 0);
            for (_, get_slot) in slots {
                let get: Get = std::mem::transmute(CONTEXT_TABLE[get_slot]);
                let mut returned = ptr::null();
                get(context, 13, 1, &mut returned);
                assert_eq!(returned, resource);
                assert_eq!(buffer_release(returned.cast_mut()), 0);
            }
            clear_state(context);
            for (_, get_slot) in slots {
                let get: Get = std::mem::transmute(CONTEXT_TABLE[get_slot]);
                let mut returned = resource;
                get(context, 13, 1, &mut returned);
                assert!(returned.is_null());
            }
        }
    }

    #[test]
    fn d3d11_vulkan_device_staging_buffer_maps_and_keeps_device_alive() {
        let Some(index) = host::adapters()
            .iter()
            .position(|adapter| adapter.kind == 4)
        else {
            assert!(
                std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none(),
                "Vulkan software adapter unavailable"
            );
            return;
        };
        unsafe {
            let mut device = 0;
            let mut context = 0;
            let mut level = 0;
            let levels = [0xb100, 0xb000];
            let name: Vec<u16> = "d3d11.dll".encode_utf16().chain([0]).collect();
            let module = crate::kernel32::LoadLibraryW(name.as_ptr());
            assert_ne!(module, 0);
            let address =
                crate::kernel32::GetProcAddress(module, c"D3D11CreateDevice".as_ptr().cast());
            assert_eq!(address, D3D11CreateDevice as *const () as usize);
            let create: unsafe extern "win64" fn(
                *const Object,
                u32,
                usize,
                u32,
                *const u32,
                u32,
                u32,
                *mut usize,
                *mut u32,
                *mut usize,
            ) -> i32 = std::mem::transmute(address);
            assert_eq!(
                create(
                    ptr::null(),
                    5,
                    0,
                    0x20,
                    levels.as_ptr(),
                    2,
                    7,
                    &mut device,
                    &mut level,
                    &mut context
                ),
                0
            );
            assert_eq!(level, 0xb000);
            let device = device as *const Interface;
            let context = context as *const Interface;
            check_context_state(context);
            check_rasterizer_binding(device, context);
            check_sampler_bindings(device, context);
            check_depth_stencil_binding(device, context);
            check_input_layout_binding(device, context);
            check_blend_binding(device, context);
            check_event_query(device, context);
            let create_texture: unsafe extern "win64" fn(
                *const Interface, *const Texture2dDesc, *const TextureData, *mut usize,
            ) -> i32 = std::mem::transmute(DEVICE_TABLE[5]);
            let texture_desc_in = Texture2dDesc {
                width: 16, height: 8, mips: 0, array_size: 1, format: 28,
                samples: 1, quality: 0, usage: 0, bind: 0x28, cpu_access: 0, misc: 0,
            };
            let set_lod: unsafe extern "win64" fn(*const Interface, *const Texture2d, f32) =
                std::mem::transmute(CONTEXT_TABLE[55]);
            let get_lod: unsafe extern "win64" fn(*const Interface, *const Texture2d) -> f32 =
                std::mem::transmute(CONTEXT_TABLE[56]);
            let mut clamped = 0;
            let clamped_desc = Texture2dDesc { misc: RESOURCE_CLAMP, ..texture_desc_in };
            assert_eq!(create_texture(device, &clamped_desc, ptr::null(), &mut clamped), 0);
            let clamped = clamped as *mut Texture2d;
            assert_eq!(get_lod(context, clamped), 0.);
            set_lod(context, clamped, 2.5);
            assert_eq!(get_lod(context, clamped), 2.5);
            assert_eq!((*clamped).first_accessible_mip(), 2);
            set_lod(context, clamped, 99.);
            assert_eq!(get_lod(context, clamped), 5.);
            set_lod(context, clamped, -1.);
            assert_eq!(get_lod(context, clamped), 0.);
            assert_eq!(texture_release(clamped), 0);
            let mut texture = 0;
            assert_eq!(create_texture(device, &texture_desc_in, ptr::null(), &mut texture), 0);
            let texture = texture as *mut Texture2d;
            set_lod(context, texture, 2.);
            assert_eq!(get_lod(context, texture), 0.);
            let mut description = std::mem::MaybeUninit::uninit();
            texture_desc(&*texture, description.as_mut_ptr());
            assert_eq!(description.assume_init(), Texture2dDesc { mips: 5, ..texture_desc_in });
            let mut identity = 0;
            assert_eq!(texture_query(&*texture, &RESOURCE, &mut identity), 0);
            assert_eq!(identity, texture as usize);
            assert_eq!(texture_release(texture), 1);
            let create_srv: unsafe extern "win64" fn(
                *const Interface, *const Texture2d, *const u32, *mut usize,
            ) -> i32 = std::mem::transmute(DEVICE_TABLE[7]);
            let mut view = 0;
            assert_eq!(create_srv(device, texture, [28, 4, 3, 3].as_ptr(), &mut view), E_INVALIDARG);
            assert_eq!(view, 0);
            assert_eq!(create_srv(device, texture, [28, 4, 3, u32::MAX].as_ptr(), &mut view), 0);
            let view = view as *mut TextureView;
            assert_eq!(texture_release(texture), 1);
            let mut view_desc = [0; 6];
            srv_desc(&*view, &mut view_desc);
            assert_eq!(view_desc, [28, 4, 3, 2, 0, 0]);
            assert_eq!(image_view_query(&*view, &RENDER_TARGET_VIEW, &mut identity), E_NOINTERFACE);
            assert_eq!(image_view_query(&*view, &SHADER_RESOURCE_VIEW, &mut identity), 0);
            assert_eq!(identity, view as usize);
            assert_eq!(image_view_release(view), 1);
            let set_resources: unsafe extern "win64" fn(*const Interface, u32, u32, *const *const TextureView) =
                std::mem::transmute(CONTEXT_TABLE[8]);
            let get_resources: unsafe extern "win64" fn(*const Interface, u32, u32, *mut *const TextureView) =
                std::mem::transmute(CONTEXT_TABLE[73]);
            set_resources(context, 127, 1, &view.cast_const());
            assert_eq!(image_view_release(view), 0);
            let mut bound = ptr::null();
            get_resources(context, 127, 1, &mut bound);
            assert_eq!(bound, view.cast_const());
            let mut resource = 0;
            image_view_resource(&*bound, &mut resource);
            assert_eq!(resource, texture as usize);
            assert_eq!(texture_release(texture), 1);
            assert_eq!(image_view_release(bound.cast_mut()), 0);
            clear_state(context);
            get_resources(context, 127, 1, &mut bound);
            assert!(bound.is_null());
            let source = [0x1122_3344u32, 0x5566_7788, 0xdead_beef, 0x99aa_bbcc, 0xddee_ff00];
            let mip = 0x0102_0304u32;
            let initial = [
                TextureData { pixels: source.as_ptr().cast(), row_pitch: 12, _slice_pitch: 0 },
                TextureData { pixels: ptr::from_ref(&mip).cast(), row_pitch: 4, _slice_pitch: 0 },
            ];
            let desc = Texture2dDesc {
                width: 2, height: 2, mips: 2, usage: USAGE_IMMUTABLE, bind: 8, ..texture_desc_in
            };
            let mut uploaded = 0;
            assert_eq!(create_texture(device, &desc, initial.as_ptr(), &mut uploaded), 0);
            let uploaded = uploaded as *mut Texture2d;
            let mut copied = 0;
            let writable = Texture2dDesc { usage: USAGE_DEFAULT, bind: 0xa8, misc: GENERATE_MIPS, ..desc };
            assert_eq!(create_texture(device, &writable, ptr::null(), &mut copied), 0);
            let copied = copied as *mut Texture2d;
            let copy: unsafe extern "win64" fn(
                *const Interface, *const std::ffi::c_void, *const std::ffi::c_void,
            ) = std::mem::transmute(CONTEXT_TABLE[47]);
            copy(context, copied.cast(), uploaded.cast());
            let copy_region: unsafe extern "win64" fn(
                *const Interface, *const std::ffi::c_void, u32, u32, u32, u32,
                *const std::ffi::c_void, u32, *const BufferBox,
            ) = std::mem::transmute(CONTEXT_TABLE[46]);
            let region = BufferBox { left: 0, top: 1, front: 0, right: 1, bottom: 2, back: 1 };
            copy_region(context, copied.cast(), 0, 0, 0, 0, uploaded.cast(), 0, &region);
            let update: unsafe extern "win64" fn(
                *const Interface, *const std::ffi::c_void, u32, *const BufferBox, *const u8, u32, u32,
            ) = std::mem::transmute(CONTEXT_TABLE[48]);
            let updated = [0xaabb_ccdd_u32, 0x1122_3344, 0x1010_1010];
            let update_box = BufferBox { left: 1, top: 0, front: 0, right: 2, bottom: 2, back: 1 };
            update(context, copied.cast(), 0, &update_box, updated.as_ptr().cast(), 8, 0);
            // A pitch shorter than one pixel leaves the boxed update intact.
            update(context, copied.cast(), 0, &update_box, source.as_ptr().cast(), 3, 0);
            {
                let state = &*(*device).owner;
                let adapter = &host::adapters()[state.adapter];
                let readback = host::buffer::Buffer::new(&state.native, adapter.physical, 20, 3).unwrap();
                let recording = host::command::Recording::new(&state.native, adapter.family).unwrap();
                for (level, extent, offset) in [(0, [2, 2, 1], 0), (1, [1, 1, 1], 16)] {
                    recording.copy_image(readback.handle, (*copied).image.handle, false, &host::command::ImageCopy {
                        offset, row_length: 0, image_height: 0, subresource: [1, level, 0, 1],
                        origin: [0; 3], extent,
                    });
                }
                assert!(recording.close());
                assert!(recording.submit(&state.native));
                let result = std::slice::from_raw_parts(readback.mapping().unwrap().cast::<u32>(), 5);
                assert_eq!(result, &[source[3], updated[0], source[3], updated[2], mip]);
                let create_view: unsafe extern "win64" fn(
                    *const Interface, *const Texture2d, *const u32, *mut usize,
                ) -> i32 = std::mem::transmute(DEVICE_TABLE[9]);
                let clear: unsafe extern "win64" fn(*const Interface, *const TextureView, *const [f32; 4]) =
                    std::mem::transmute(CONTEXT_TABLE[50]);
                let mut view = 0;
                assert_eq!(create_view(device, copied, [28, 4, 1].as_ptr(), &mut view), 0);
                let view = view as *mut TextureView;
                let mut description = [0; 5];
                single_mip_view_desc(&*view, &mut description);
                assert_eq!(description, [28, 4, 1, 0, 0]);
                assert_eq!(texture_release(copied), 1);
                clear(context, view, &[1., 0., 0., 1.]);
                let mut resource = 0;
                image_view_resource(&*view, &mut resource);
                assert_eq!(resource, copied as usize);
                let recording = host::command::Recording::new(&state.native, adapter.family).unwrap();
                recording.copy_image(readback.handle, (*copied).image.handle, false, &host::command::ImageCopy {
                    offset: 16, row_length: 0, image_height: 0, subresource: [1, 1, 0, 1],
                    origin: [0; 3], extent: [1, 1, 1],
                });
                assert!(recording.close());
                assert!(recording.submit(&state.native));
                assert_eq!(readback.mapping().unwrap().cast::<u32>().add(4).read(), 0xff00_00ff);
                let create_uav: unsafe extern "win64" fn(
                    *const Interface, *const Texture2d, *const u32, *mut usize,
                ) -> i32 = std::mem::transmute(DEVICE_TABLE[8]);
                let clear_uav: unsafe extern "win64" fn(*const Interface, *const TextureView, *const [f32; 4]) =
                    std::mem::transmute(CONTEXT_TABLE[52]);
                let mut uav = 0;
                assert_eq!(create_uav(device, copied, [28, 4, 1].as_ptr(), &mut uav), 0);
                let uav = uav as *mut TextureView;
                let mut identity = 0;
                assert_eq!(image_view_query(&*uav, &UNORDERED_ACCESS_VIEW, &mut identity), 0);
                assert_eq!(image_view_release(uav), 1);
                let inspect_mip = || {
                    let recording = host::command::Recording::new(&state.native, adapter.family).unwrap();
                    recording.copy_image(readback.handle, (*copied).image.handle, false, &host::command::ImageCopy {
                        offset: 16, row_length: 0, image_height: 0, subresource: [1, 1, 0, 1],
                        origin: [0; 3], extent: [1, 1, 1],
                    });
                    assert!(recording.close());
                    assert!(recording.submit(&state.native));
                    readback.mapping().unwrap().cast::<u32>().add(4).read()
                };
                clear_uav(context, uav, &[0., 1., 0., 1.]);
                assert_eq!(inspect_mip(), 0xff00_ff00);
                let clear_uint: unsafe extern "win64" fn(*const Interface, *const TextureView, *const [u32; 4]) =
                    std::mem::transmute(CONTEXT_TABLE[51]);
                clear_uint(context, uav, &[0x112, 0x234, 0x356, 0x478]);
                assert_eq!(inspect_mip(), 0x7856_3412);
                let mut staging_texture = 0;
                let staging_desc = Texture2dDesc {
                    usage: USAGE_STAGING, bind: 0, cpu_access: CPU_READ | CPU_WRITE, misc: 0, ..writable
                };
                assert_eq!(create_texture(device, &staging_desc, ptr::null(), &mut staging_texture), 0);
                let staging_texture = staging_texture as *mut Texture2d;
                copy(context, staging_texture.cast(), copied.cast());
                let mut mapped = std::mem::MaybeUninit::uninit();
                assert_eq!(map(context, staging_texture.cast(), 1, 3, 0, mapped.as_mut_ptr()), 0);
                let mapped = mapped.assume_init();
                assert_eq!((mapped.row_pitch, mapped.depth_pitch), (4, 4));
                assert_eq!(mapped.data.cast::<u32>().read(), 0x7856_3412);
                mapped.data.cast::<u32>().write(0x0123_4567);
                unmap(context, staging_texture.cast(), 1);
                copy(context, copied.cast(), staging_texture.cast());
                assert_eq!(inspect_mip(), 0x0123_4567);
                let mut dynamic = 0;
                let dynamic_desc = Texture2dDesc {
                    width: 1, height: 1, mips: 1, usage: USAGE_DYNAMIC, bind: 8,
                    cpu_access: CPU_WRITE, misc: 0, ..writable
                };
                assert_eq!(create_texture(device, &dynamic_desc, ptr::null(), &mut dynamic), 0);
                let dynamic = dynamic as *mut Texture2d;
                let mut mapped = std::mem::MaybeUninit::uninit();
                assert_eq!(map(context, dynamic.cast(), 0, 1, 0, mapped.as_mut_ptr()), E_INVALIDARG);
                assert_eq!(map(context, dynamic.cast(), 0, 4, 0, mapped.as_mut_ptr()), 0);
                let memory = mapped.assume_init().data.cast::<u32>();
                memory.write(0xa1b2_c3d4);
                unmap(context, dynamic.cast(), 0);
                copy_region(context, staging_texture.cast(), 1, 0, 0, 0, dynamic.cast(), 0, ptr::null());
                let mut mapped = std::mem::MaybeUninit::uninit();
                assert_eq!(map(context, staging_texture.cast(), 1, 1, 0, mapped.as_mut_ptr()), 0);
                assert_eq!(mapped.assume_init().data.cast::<u32>().read(), 0xa1b2_c3d4);
                unmap(context, staging_texture.cast(), 1);
                assert_eq!(texture_release(dynamic), 0);
                assert_eq!(texture_release(staging_texture), 0);
                let mut top = 0;
                let mut all_mips = 0;
                assert_eq!(create_view(device, copied, ptr::null(), &mut top), 0);
                assert_eq!(create_srv(device, copied, ptr::null(), &mut all_mips), 0);
                clear(context, top as *const TextureView, &[0., 0., 1., 1.]);
                let generate: unsafe extern "win64" fn(*const Interface, *const TextureView) =
                    std::mem::transmute(CONTEXT_TABLE[54]);
                generate(context, all_mips as *const TextureView);
                assert_eq!(inspect_mip(), 0xffff_0000);
                assert_eq!(image_view_release(all_mips as *mut TextureView), 0);
                assert_eq!(image_view_release(top as *mut TextureView), 0);
                assert_eq!(image_view_release(uav), 0);
                assert_eq!(texture_release(copied), 1);
                assert_eq!(image_view_release(view), 0);
            }
            assert_eq!(texture_release(uploaded), 0);
            let array_desc = Texture2dDesc { array_size: 2, usage: USAGE_DEFAULT, bind: 0xa8, ..desc };
            let slice_one_mip_one = 0xaabb_0022u32;
            let array_data = [
                initial[0], initial[1], initial[0],
                TextureData { pixels: ptr::from_ref(&slice_one_mip_one).cast(), row_pitch: 4, _slice_pitch: 0 },
            ];
            let (mut array, mut staging_array) = (0, 0);
            assert_eq!(create_texture(device, &array_desc, array_data.as_ptr(), &mut array), 0);
            let staging_desc = Texture2dDesc {
                usage: USAGE_STAGING, bind: 0, cpu_access: CPU_READ, ..array_desc
            };
            assert_eq!(create_texture(device, &staging_desc, ptr::null(), &mut staging_array), 0);
            let array = array as *mut Texture2d;
            let staging_array = staging_array as *mut Texture2d;
            copy(context, staging_array.cast(), array.cast());
            for (subresource, expected) in [(1, mip), (3, slice_one_mip_one)] {
                let mut mapped = std::mem::MaybeUninit::uninit();
                assert_eq!(map(context, staging_array.cast(), subresource, 1, 0, mapped.as_mut_ptr()), 0);
                assert_eq!(mapped.assume_init().data.cast::<u32>().read(), expected);
                unmap(context, staging_array.cast(), subresource);
            }
            let mut all = 0;
            assert_eq!(create_srv(device, array, ptr::null(), &mut all), 0);
            let mut layout = [0; 6];
            srv_desc(&*(all as *const TextureView), &mut layout);
            assert_eq!(layout, [28, 5, 0, 2, 0, 2]);
            let create_rtv: unsafe extern "win64" fn(
                *const Interface, *const Texture2d, *const u32, *mut usize,
            ) -> i32 = std::mem::transmute(DEVICE_TABLE[9]);
            let mut selected = 0;
            assert_eq!(create_rtv(device, array, [28, 5, 1, 1, 1].as_ptr(), &mut selected), 0);
            let mut quality = 0;
            assert_eq!(check_multisample_quality_levels(device, 28, 4, &mut quality), 0);
            if quality != 0 {
                let mut multisampled = 0;
                let msaa = Texture2dDesc {
                    samples: 4, mips: 1, bind: 0x28, ..array_desc
                };
                assert_eq!(create_texture(device, &msaa, ptr::null(), &mut multisampled), 0);
                let multisampled = multisampled as *mut Texture2d;
                let mut target = 0;
                assert_eq!(create_rtv(device, multisampled, [28, 7, 1, 1, 0].as_ptr(), &mut target), 0);
                clear_render_target_view(context, target as *const TextureView, &[0., 1., 0., 1.]);
                let resolve: unsafe extern "win64" fn(
                    *const Interface, *const Texture2d, u32, *const Texture2d, u32, u32,
                ) = std::mem::transmute(CONTEXT_TABLE[57]);
                resolve(context, array, 2, multisampled, 1, 28);
                copy(context, staging_array.cast(), array.cast());
                let mut mapped = std::mem::MaybeUninit::uninit();
                assert_eq!(map(context, staging_array.cast(), 2, 1, 0, mapped.as_mut_ptr()), 0);
                assert_eq!(mapped.assume_init().data.cast::<u32>().read(), 0xff00_ff00);
                unmap(context, staging_array.cast(), 2);
                assert_eq!(image_view_release(target as *mut TextureView), 0);
                assert_eq!(texture_release(multisampled), 0);
            }
            let mut disjoint = 0;
            assert_eq!(create_srv(device, array, [28, 5, 1, 1, 0, 1].as_ptr(), &mut disjoint), 0);
            let set_targets: unsafe extern "win64" fn(*const Interface, u32, *const *const TextureView, usize) =
                std::mem::transmute(CONTEXT_TABLE[33]);
            let get_targets: unsafe extern "win64" fn(*const Interface, u32, *mut *const TextureView, *mut usize) =
                std::mem::transmute(CONTEXT_TABLE[89]);
            let inputs = [all as *const TextureView, disjoint as *const TextureView];
            let selected_view = selected as *const TextureView;
            set_resources(context, 0, 2, inputs.as_ptr());
            set_targets(context, 1, &selected_view, 0);
            let mut reads = [ptr::null(); 2];
            get_resources(context, 0, 2, reads.as_mut_ptr());
            assert_eq!(reads, [ptr::null(), inputs[1]]);
            assert_eq!(image_view_release(reads[1].cast_mut()), 1);
            set_resources(context, 0, 1, inputs.as_ptr());
            get_resources(context, 0, 1, reads.as_mut_ptr());
            assert!(reads[0].is_null());
            let mut bound_target = ptr::null();
            get_targets(context, 1, &mut bound_target, ptr::null_mut());
            assert_eq!(bound_target, selected_view);
            assert_eq!(image_view_release(bound_target.cast_mut()), 1);
            let make_uav: unsafe extern "win64" fn(
                *const Interface, *const Texture2d, *const u32, *mut usize,
            ) -> i32 = std::mem::transmute(DEVICE_TABLE[8]);
            let set_uavs: unsafe extern "win64" fn(
                *const Interface, u32, u32, *const *const TextureView, *const u32,
            ) = std::mem::transmute(CONTEXT_TABLE[68]);
            let get_uavs: unsafe extern "win64" fn(*const Interface, u32, u32, *mut *const TextureView) =
                std::mem::transmute(CONTEXT_TABLE[106]);
            let mut compute = 0;
            assert_eq!(make_uav(device, array, [28, 5, 1, 1, 1].as_ptr(), &mut compute), 0);
            let compute = compute as *mut TextureView;
            set_uavs(context, 7, 1, &compute.cast_const(), ptr::null());
            assert_eq!(image_view_release(compute), 0);
            get_targets(context, 1, &mut bound_target, ptr::null_mut());
            assert!(bound_target.is_null());
            let mut bound_uav = ptr::null();
            get_uavs(context, 7, 1, &mut bound_uav);
            assert_eq!(bound_uav, compute.cast_const());
            assert_eq!(image_view_release(bound_uav.cast_mut()), 0);
            set_targets(context, 1, &selected_view, 0);
            get_uavs(context, 7, 1, &mut bound_uav);
            assert!(bound_uav.is_null());
            set_targets(context, 0, ptr::null(), 0);
            set_resources(context, 0, 2, ptr::null());
            assert_eq!(image_view_release(disjoint as *mut TextureView), 0);
            let clear: unsafe extern "win64" fn(*const Interface, *const TextureView, *const [f32; 4]) =
                std::mem::transmute(CONTEXT_TABLE[50]);
            clear(context, selected as *const TextureView, &[1., 1., 0., 1.]);
            copy(context, staging_array.cast(), array.cast());
            for (subresource, expected) in [(1, mip), (3, 0xff00_ffff)] {
                let mut mapped = std::mem::MaybeUninit::uninit();
                assert_eq!(map(context, staging_array.cast(), subresource, 1, 0, mapped.as_mut_ptr()), 0);
                assert_eq!(mapped.assume_init().data.cast::<u32>().read(), expected);
                unmap(context, staging_array.cast(), subresource);
            }
            assert_eq!(image_view_release(selected as *mut TextureView), 0);
            assert_eq!(image_view_release(all as *mut TextureView), 0);
            assert_eq!(texture_release(staging_array), 0);
            assert_eq!(texture_release(array), 0);
            let cube_arrays = (*(*device).owner).native.cube_arrays;
            let faces = if cube_arrays { 12 } else { 6 };
            let cube_desc = Texture2dDesc {
                width: 4, height: 4, array_size: faces, mips: 2,
                usage: USAGE_DEFAULT, bind: 8, misc: TEXTURE_CUBE, ..desc
            };
            let mut cube = 0;
            assert_eq!(create_texture(device, &cube_desc, ptr::null(), &mut cube), 0);
            let cube = cube as *mut Texture2d;
            let mut view = 0;
            assert_eq!(create_srv(device, cube, ptr::null(), &mut view), 0);
            let mut layout = [0; 6];
            srv_desc(&*(view as *const TextureView), &mut layout);
            assert_eq!(layout, if cube_arrays { [28, 10, 0, 2, 0, 2] } else { [28, 9, 0, 2, 0, 0] });
            assert_eq!(image_view_release(view as *mut TextureView), 0);
            if cube_arrays {
                assert_eq!(create_srv(device, cube, [28, 10, 1, 1, 6, 2].as_ptr(), &mut view), E_INVALIDARG);
                assert_eq!(create_srv(device, cube, [28, 10, 1, 1, 6, 1].as_ptr(), &mut view), 0);
                let view = view as *mut TextureView;
                assert_eq!((*view).layers, [6, 6]);
                assert_eq!(image_view_release(view), 0);
            }
            assert_eq!(texture_release(cube), 0);
            check_stream_outputs(device, context);
            check_dxgi_device_latency(device);
            check_constant_bindings(device, context);
            let feature: unsafe extern "win64" fn(*const Interface, u32, *mut u8, u32) -> i32 =
                std::mem::transmute(DEVICE_TABLE[33]);
            let counter_info: unsafe extern "win64" fn(*const Interface, *mut [u32; 3]) =
                std::mem::transmute(DEVICE_TABLE[31]);
            let set_mode: unsafe extern "win64" fn(*const Interface, u32) -> i32 =
                std::mem::transmute(DEVICE_TABLE[41]);
            let get_mode: unsafe extern "win64" fn(*const Interface) -> u32 =
                std::mem::transmute(DEVICE_TABLE[42]);
            assert_eq!(get_mode(device), 0);
            assert_eq!(set_mode(device, 1), 0);
            assert_eq!(set_mode(device, 3), E_INVALIDARG);
            assert_eq!(get_mode(device), 1);
            let mut data = [u32::MAX; 3];
            assert_eq!(feature(device, 0, data.as_mut_ptr().cast(), 4), E_INVALIDARG);
            assert_eq!(data, [u32::MAX; 3]);
            assert_eq!(feature(device, 0, data.as_mut_ptr().cast(), 8), 0);
            assert_eq!(data, [1, 0, u32::MAX]);
            assert_eq!(feature(device, 1, data.as_mut_ptr().cast(), 4), 0);
            assert_eq!(feature(device, 4, data.as_mut_ptr().cast(), 4), 0);
            assert_eq!(data, [0, 0, u32::MAX]);
            let check_format: unsafe extern "win64" fn(*const Interface, u32, *mut u32) -> i32 =
                std::mem::transmute(DEVICE_TABLE[29]);
            let check_samples: unsafe extern "win64" fn(*const Interface, u32, u32, *mut u32) -> i32 =
                std::mem::transmute(DEVICE_TABLE[30]);
            let mut support = u32::MAX;
            assert_eq!(check_format(device, 57, &mut support), 0);
            assert_eq!(support, 4);
            assert_eq!(check_format(device, 28, &mut support), 0);
            assert_eq!(support & 0x7020, 0x7020); // Texture2D, mip levels, autogen, render target.
            assert_eq!(check_format(device, u32::MAX, &mut support), E_INVALIDARG);
            let mut format = [42, u32::MAX];
            assert_eq!(feature(device, 2, format.as_mut_ptr().cast(), 8), 0);
            assert_eq!(format, [42, 4]);
            assert_eq!(feature(device, 3, format.as_mut_ptr().cast(), 8), 0);
            assert_eq!(format, [42, 0]);
            assert_eq!(check_samples(device, 28, 4, &mut support), 0);
            assert_eq!(support, quality);
            assert_eq!(check_samples(device, 28, 0, &mut support), E_INVALIDARG);
            counter_info(device, &mut data);
            assert_eq!(data, [0; 3]);

            let mut dxgi = 0;
            // Use the Windows ABI bytes independently of the implementation's IID.
            let dxgi_iid: [u8; 16] = [
                0xfa, 0x77, 0xec, 0x54, 0x77, 0x13, 0xe6, 0x44, 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44,
                0xc8, 0x4c,
            ];
            let dxgi_iid = dxgi_iid.as_ptr().cast::<Guid>().read_unaligned();
            assert_eq!(query(device, &dxgi_iid, &mut dxgi), 0);
            assert_eq!(
                (*(dxgi as *const Interface))
                    .owner
                    .as_ref()
                    .unwrap()
                    .adapter,
                index
            );
            let value = [4u8, 5, 6];
            let set_data: unsafe extern "win64" fn(*const Interface, *const Guid, u32, *const u8) -> i32 =
                std::mem::transmute(DEVICE_TABLE[35]);
            let get_data: unsafe extern "win64" fn(*const Interface, *const Guid, *mut u32, *mut u8) -> i32 =
                std::mem::transmute(DXGI_TABLE[5]);
            let mut bytes = [0u8; 3];
            let mut size = bytes.len() as u32;
            assert_eq!(set_data(device, &dxgi_iid, size, value.as_ptr()), 0);
            assert_eq!(get_data(dxgi as *const Interface, &dxgi_iid, &mut size, bytes.as_mut_ptr()), 0);
            assert_eq!(bytes, value);
            release(dxgi as *const Interface);
            let data = [1u8, 3, 8, 21];
            let initial = data.as_ptr();
            let desc = BufferDesc {
                bytes: 4,
                usage: 3,
                bind: 0,
                cpu: 0x30000,
                misc: 0,
                stride: 0,
            };
            let mut buffer = 0;
            assert_eq!(create_buffer(device, &desc, &initial, &mut buffer), 0);
            let buffer = buffer as *mut Buffer;
            let residency: unsafe extern "win64" fn(
                *const Interface, *const *const Buffer, *mut u32, u32,
            ) -> i32 = std::mem::transmute(DXGI_TABLE[9]);
            let dxgi_interface = &(*(*device).owner).dxgi;
            let set_priority: unsafe extern "win64" fn(*const Interface, i32) -> i32 =
                std::mem::transmute(DXGI_TABLE[10]);
            let get_priority: unsafe extern "win64" fn(*const Interface, *mut i32) -> i32 =
                std::mem::transmute(DXGI_TABLE[11]);
            let mut priority = i32::MAX;
            assert_eq!(get_priority(dxgi_interface, ptr::null_mut()), E_POINTER);
            assert_eq!(get_priority(dxgi_interface, &mut priority), 0);
            assert_eq!(priority, 0);
            assert_eq!(set_priority(dxgi_interface, -7), 0);
            assert_eq!(set_priority(dxgi_interface, -8), E_INVALIDARG);
            assert_eq!(set_priority(dxgi_interface, (1 << 30) | 1), DXGI_UNSUPPORTED);
            assert_eq!(get_priority(dxgi_interface, &mut priority), 0);
            assert_eq!(priority, -7);
            let set_eviction: unsafe extern "win64" fn(*const Buffer, u32) =
                std::mem::transmute(BUFFER_TABLE[8]);
            let get_eviction: unsafe extern "win64" fn(*const Buffer) -> u32 =
                std::mem::transmute(BUFFER_TABLE[9]);
            assert_eq!(get_eviction(buffer), 0x7800_0000);
            set_eviction(buffer, 0x7800_0001);
            assert_eq!(get_eviction(buffer), 0x7800_0001);
            let resources = [buffer as *const Buffer, buffer as *const Buffer];
            let expected = if (*buffer).native.as_ref().unwrap().device_local_memory().unwrap() {
                1
            } else {
                2
            };
            let mut statuses = [u32::MAX; 3];
            assert_eq!(residency(dxgi_interface, resources.as_ptr(), statuses.as_mut_ptr(), 2), 0);
            assert_eq!(statuses, [expected, expected, u32::MAX]);
            let invalid = [resources[0], ptr::null()];
            statuses.fill(u32::MAX);
            assert_eq!(residency(dxgi_interface, invalid.as_ptr(), statuses.as_mut_ptr(), 2), E_INVALIDARG);
            assert_eq!(statuses, [u32::MAX; 3]);
            assert_eq!(release(device), 2);
            let mut output = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, buffer.cast(), 0, 3, 0, output.as_mut_ptr()), 0);
            let output = output.assume_init();
            assert_eq!(
                std::slice::from_raw_parts(output.data.cast::<u8>(), 4),
                &data
            );
            output.data.cast::<u8>().write(42);
            unmap(context, buffer.cast(), 0);
            let mut readback = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, buffer.cast(), 0, 1, 0, readback.as_mut_ptr()), 0);
            assert_eq!(readback.assume_init().data.cast::<u8>().read(), 42);
            unmap(context, buffer.cast(), 0);
            let mut context_device = 0;
            get_device(context, &mut context_device);
            let context_device = context_device as *const Interface;
            let mut destination = 0;
            assert_eq!(
                create_buffer(context_device, &desc, ptr::null(), &mut destination),
                0
            );
            release(context_device);
            let destination = destination as *mut Buffer;
            type CopyResource = unsafe extern "win64" fn(
                *const Interface, *const Buffer, *const Buffer,
            );
            type CopyRegion = unsafe extern "win64" fn(
                *const Interface, *const Buffer, u32, u32, u32, u32,
                *const Buffer, u32, *const BufferBox,
            );
            let copy: CopyResource = std::mem::transmute(CONTEXT_TABLE[47]);
            let copy_region: CopyRegion = std::mem::transmute(CONTEXT_TABLE[46]);
            copy(context, destination, buffer);
            let region = BufferBox { left: 0, top: 0, front: 0, right: 2, bottom: 1, back: 1 };
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, destination.cast(), 0, 1, 0, mapped.as_mut_ptr()), 0);
            let mapped = mapped.assume_init();
            let contents = || std::slice::from_raw_parts(mapped.data.cast::<u8>(), 4);
            assert_eq!(contents(), &[42, 3, 8, 21]);
            copy_region(context, destination, 0, 2, 0, 0, buffer, 0, &region);
            assert_eq!(contents(), &[42, 3, 8, 21]);
            unmap(context, destination.cast(), 0);

            copy_region(context, destination, 0, 2, 0, 0, buffer, 0, &region);
            copy_region(context, destination, 0, 3, 0, 0, buffer, 0, &region);
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, destination.cast(), 0, 1, 0, mapped.as_mut_ptr()), 0);
            assert_eq!(
                std::slice::from_raw_parts(mapped.assume_init().data.cast::<u8>(), 4),
                &[42, 3, 42, 3]
            );
            unmap(context, destination.cast(), 0);
            let mut default = 0;
            let owner = (*context).owner;
            let default_desc = BufferDesc { usage: 0, cpu: 0, ..desc };
            assert_eq!(create_buffer(&(*owner).device, &default_desc, ptr::null(), &mut default), 0);
            let default = default as *mut Buffer;
            assert!((*default).native.as_ref().unwrap().mapping().is_none());
            type Update = unsafe extern "win64" fn(
                *const Interface, *const Buffer, u32, *const BufferBox, *const u8, u32, u32,
            );
            let update: Update = std::mem::transmute(CONTEXT_TABLE[48]);
            update(context, default, 0, ptr::null(), [10u8, 20, 30, 40].as_ptr(), 0, 0);
            let partial = BufferBox { left: 1, right: 3, ..region };
            update(context, default, 0, &partial, [1u8, 2].as_ptr(), 0, 0);
            let invalid = BufferBox { right: 5, ..partial };
            update(context, default, 0, &invalid, [99u8; 4].as_ptr(), 0, 0);
            copy(context, destination, default);
            let mut readback = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, destination.cast(), 0, 1, 0, readback.as_mut_ptr()), 0);
            let readback = readback.assume_init();
            assert_eq!(std::slice::from_raw_parts(readback.data.cast::<u8>(), 4), &[10, 1, 2, 40]);
            unmap(context, destination.cast(), 0);
            let dynamic_desc = BufferDesc {
                usage: USAGE_DYNAMIC,
                bind: 1,
                cpu: CPU_WRITE,
                ..default_desc
            };
            let mut dynamic = 0;
            assert_eq!(create_buffer(&(*owner).device, &dynamic_desc, ptr::null(), &mut dynamic), 0);
            let dynamic = dynamic as *mut Buffer;
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, dynamic.cast(), 0, 1, 0, mapped.as_mut_ptr()), E_INVALIDARG);
            assert_eq!(map(context, dynamic.cast(), 0, 4, 0, mapped.as_mut_ptr()), 0);
            ptr::copy_nonoverlapping([5u8, 6, 7, 8].as_ptr(), mapped.assume_init().data.cast(), 4);
            unmap(context, dynamic.cast(), 0);
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, dynamic.cast(), 0, 5, 0, mapped.as_mut_ptr()), 0);
            mapped.assume_init().data.cast::<u8>().add(3).write(9);
            unmap(context, dynamic.cast(), 0);
            copy(context, destination, dynamic);
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, destination.cast(), 0, 1, 0, mapped.as_mut_ptr()), 0);
            assert_eq!(std::slice::from_raw_parts(mapped.assume_init().data.cast::<u8>(), 4), &[5, 6, 7, 9]);
            unmap(context, destination.cast(), 0);
            assert_eq!(buffer_release(dynamic), 0);
            let immutable_desc = BufferDesc { usage: USAGE_IMMUTABLE, bind: 1, ..default_desc };
            let mut immutable = usize::MAX;
            assert_eq!(
                create_buffer(&(*owner).device, &immutable_desc, ptr::null(), &mut immutable),
                E_INVALIDARG
            );
            assert_eq!(immutable, 0);
            let initial = [70u8, 80, 90, 100];
            assert_eq!(
                create_buffer(&(*owner).device, &immutable_desc, &initial.as_ptr(), &mut immutable),
                0
            );
            let immutable = immutable as *mut Buffer;
            assert!((*immutable).native.as_ref().unwrap().mapping().is_none());
            update(context, immutable, 0, ptr::null(), [0u8; 4].as_ptr(), 0, 0);
            copy(context, immutable, default);
            copy_region(context, immutable, 0, 1, 0, 0, default, 0, &region);
            copy(context, destination, immutable);
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, destination.cast(), 0, 1, 0, mapped.as_mut_ptr()), 0);
            assert_eq!(std::slice::from_raw_parts(mapped.assume_init().data.cast::<u8>(), 4), &initial);
            unmap(context, destination.cast(), 0);
            type SetVertices = unsafe extern "win64" fn(
                *const Interface, u32, u32, *const *const Buffer, *const u32, *const u32,
            );
            type GetVertices = unsafe extern "win64" fn(
                *const Interface, u32, u32, *mut *const Buffer, *mut u32, *mut u32,
            );
            let set_vertices: SetVertices = std::mem::transmute(CONTEXT_TABLE[18]);
            let get_vertices: GetVertices = std::mem::transmute(CONTEXT_TABLE[79]);
            let inputs = [immutable as *const Buffer, ptr::null()];
            set_vertices(context, 30, 2, inputs.as_ptr(), [4, 0].as_ptr(), [2, 0].as_ptr());
            assert_eq!(buffer_release(immutable), 0);
            let mut held = [ptr::null(); 2];
            let mut strides = [u32::MAX; 2];
            let mut offsets = [u32::MAX; 2];
            get_vertices(context, 30, 2, held.as_mut_ptr(), strides.as_mut_ptr(), offsets.as_mut_ptr());
            assert_eq!(held, inputs);
            assert_eq!(strides, [4, 0]);
            assert_eq!(offsets, [2, 0]);
            assert_eq!(buffer_release(held[0].cast_mut()), 0);
            set_vertices(context, 30, 1, ptr::null(), ptr::null(), ptr::null());
            get_vertices(context, 30, 2, held.as_mut_ptr(), strides.as_mut_ptr(), offsets.as_mut_ptr());
            assert_eq!(held, [ptr::null(); 2]);
            assert_eq!(strides, [0; 2]);
            assert_eq!(offsets, [0; 2]);
            assert_eq!(buffer_release(default), 0);
            assert_eq!(buffer_release(destination), 0);
            let index_desc = BufferDesc { bind: 2, ..immutable_desc };
            let mut index = 0;
            assert_eq!(create_buffer(&(*owner).device, &index_desc, &initial.as_ptr(), &mut index), 0);
            let index = index as *const Buffer;
            let set: unsafe extern "win64" fn(*const Interface, *const Buffer, u32, u32) =
                std::mem::transmute(CONTEXT_TABLE[19]);
            let get: unsafe extern "win64" fn(*const Interface, *mut *const Buffer, *mut u32, *mut u32) =
                std::mem::transmute(CONTEXT_TABLE[80]);

            set(context, index, 57, 2);
            assert_eq!(buffer_release(index.cast_mut()), 0);
            let mut bound = ptr::null();
            let mut format = 0;
            let mut offset = 0;
            get(context, &mut bound, &mut format, &mut offset);
            assert_eq!((bound, format, offset), (index, 57, 2));
            set(context, bound, 42, 2); // Misaligned R32 binding leaves the original intact.
            get(context, ptr::null_mut(), &mut format, &mut offset);
            assert_eq!((format, offset), (57, 2));
            clear_state(context);
            get(context, &mut bound, &mut format, &mut offset);
            assert_eq!((bound, format, offset), (ptr::null(), 0, 0));

            set(context, index, 42, 0);
            assert_eq!(buffer_release(index.cast_mut()), 0);
            let reason: unsafe extern "win64" fn(*const Interface) -> i32 =
                std::mem::transmute(DEVICE_TABLE[39]);
            assert_eq!(reason(&(*owner).device), 0);
            (*owner).native.observe_hresult(host::Device::REMOVED);
            assert_eq!(reason(&(*owner).device), host::Device::REMOVED);
            let mut failed = usize::MAX;
            assert_eq!(create_buffer(&(*owner).device, &desc, ptr::null(), &mut failed), host::Device::REMOVED);
            assert_eq!(failed, 0);
            let mut mapped = std::mem::MaybeUninit::uninit();
            assert_eq!(map(context, buffer.cast(), 0, 1, 0, mapped.as_mut_ptr()), host::Device::REMOVED);
            assert!(mapped.assume_init().data.is_null());
            // The final device release must also free this bound buffer.
            assert_eq!(release(context), 1);
            assert_eq!(buffer_release(buffer), 0);
        }
    }
}
