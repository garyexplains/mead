//! Guest command lists for recording sampler descriptor tables.
use super::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, Guid, Object, State, UNKNOWN, descriptors, host, output,
};
use std::{
    ptr,
    sync::{Arc, Mutex},
};

const ALLOCATOR: Guid = Guid(
    0x6102dee4,
    0xaf59,
    0x4b09,
    [0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24],
);
const COMMAND_LIST: Guid = Guid(
    0x7116d91c,
    0xe7e4,
    0x47ce,
    [0xb8, 0xc6, 0xec, 0x81, 0x68, 0xf4, 0x37, 0xe5],
);
const GRAPHICS_LIST: Guid = Guid(
    0x5b160d0f,
    0xac1b,
    0x4185,
    [0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55],
);
const E_FAIL: i32 = 0x80004005u32 as i32;

pub(super) fn supports_allocator(iid: &Guid) -> bool {
    [
        ALLOCATOR,
        descriptors::OBJECT,
        descriptors::CHILD,
        descriptors::PAGEABLE,
    ]
    .contains(iid)
}

pub(super) fn supports_list(iid: &Guid) -> bool {
    [
        GRAPHICS_LIST,
        COMMAND_LIST,
        descriptors::OBJECT,
        descriptors::CHILD,
    ]
    .contains(iid)
}

pub(super) struct List {
    // Destroy command buffers before releasing descriptor sets or layouts.
    recording: Mutex<Recording>,
    device: Arc<Object>,
}

struct Recording {
    native: host::command::Recording,
    bindings: Vec<DescriptorBinding>,
    graphics: GraphicsState,
    resources: Vec<Arc<Object>>,
    heaps: [Option<Arc<Object>>; 2],
    roots: [Option<Arc<Object>>; 2],
    pipeline: Option<Arc<Object>>,
    compute_tables: [Option<usize>; 64],
    compute_constants: [u32; 64],
    closed: bool,
    invalid: bool,
}

struct GraphicsState {
    target: Option<descriptors::TextureView>,
    viewport: Option<[f32; 6]>,
    scissor: Option<[i32; 4]>,
    vertex: Option<VertexView>,
    index: Option<IndexView>,
    triangle_list: bool,
    tables: [bool; 64],
    framebuffers: std::collections::HashMap<(usize, usize, u32), host::graphics::Framebuffer>,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            target: None,
            viewport: None,
            scissor: None,
            vertex: None,
            index: None,
            triangle_list: false,
            tables: [false; 64],
            framebuffers: Default::default(),
        }
    }
}

struct DescriptorBinding {
    native: host::layout::BoundTable,
    root: Arc<Object>,
    pending: Option<(Arc<Object>, u32, u64)>,
    required_storage: Vec<u32>,
}

impl Recording {
    fn new(device: &Object) -> Option<Self> {
        let State::Device(device) = &device.state else {
            return None;
        };
        let family = host::adapters()[device.index].family;
        Some(Self {
            native: host::command::Recording::new(&device.native, family)?,
            bindings: Vec::new(),
            graphics: GraphicsState::default(),
            resources: Vec::new(),
            heaps: [None, None],
            roots: [None, None],
            pipeline: None,
            compute_tables: [None; 64],
            compute_constants: [0; 64],
            closed: false,
            invalid: false,
        })
    }
}

unsafe fn retain(object: *const Object) -> Arc<Object> {
    unsafe {
        Arc::increment_strong_count(object);
        Arc::from_raw(object)
    }
}

pub(super) unsafe extern "win64" fn create_allocator(
    this: *const Object,
    kind: u32,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if !matches!(kind, 0 | 2) {
        return E_NOTIMPL;
    }
    if unsafe { *iid != UNKNOWN && !supports_allocator(&*iid) } {
        return E_NOINTERFACE;
    }
    unsafe { out.write(Object::new_ptr(State::CommandAllocator(retain(this), kind))) };
    0
}

pub(super) unsafe extern "win64" fn create_list(
    this: *const Object,
    node: u32,
    kind: u32,
    allocator: *const Object,
    pipeline: usize,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    if let Err(error) = unsafe { output(out) } {
        return error;
    }
    if node > 1 || iid.is_null() {
        return E_INVALIDARG;
    }
    if !matches!(kind, 0 | 2) || pipeline != 0 {
        return E_NOTIMPL;
    }
    if unsafe { *iid != UNKNOWN && !supports_list(&*iid) } {
        return E_NOINTERFACE;
    }
    if !unsafe { valid_allocator(this, allocator, kind) } {
        return E_INVALIDARG;
    }
    let Some(recording) = Recording::new(unsafe { &*this }) else {
        return E_FAIL;
    };
    let list = List {
        recording: Mutex::new(recording),
        device: unsafe { retain(this) },
    };
    unsafe { out.write(Object::new_ptr(State::CommandList(list, kind))) };
    0
}

unsafe fn valid_allocator(device: *const Object, allocator: *const Object, kind: u32) -> bool {
    if allocator.is_null()
        || unsafe { allocator.cast::<usize>().read() }
            != super::command_allocator_vtable().as_ptr() as usize
    {
        return false;
    }
    let State::CommandAllocator(parent, actual) = (unsafe { &(*allocator).state }) else {
        return false;
    };
    ptr::eq(Arc::as_ptr(parent), device) && *actual == kind
}

unsafe fn list<'a>(object: *const Object) -> (&'a List, u32) {
    let State::CommandList(list, kind) = (unsafe { &(*object).state }) else {
        unreachable!();
    };
    (list, *kind)
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let device = match unsafe { &(*this).state } {
        State::CommandAllocator(device, _) => device,
        State::CommandList(list, _) => &list.device,
        _ => unreachable!(),
    };
    unsafe { super::query(Arc::as_ptr(device), iid, out) }
}

pub(super) unsafe extern "win64" fn get_type(this: *const Object) -> u32 {
    unsafe { list(this).1 }
}

pub(super) unsafe extern "win64" fn close(this: *const Object) -> i32 {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    if recording.closed {
        return E_FAIL;
    }
    recording.closed = true;
    recording.invalid |= !recording.native.close();
    if recording.invalid { E_INVALIDARG } else { 0 }
}

pub(super) unsafe extern "win64" fn reset(
    this: *const Object,
    allocator: *const Object,
    pipeline: usize,
) -> i32 {
    if pipeline != 0 {
        return E_NOTIMPL;
    }
    let (list, kind) = unsafe { list(this) };
    if !unsafe { valid_allocator(Arc::as_ptr(&list.device), allocator, kind) } {
        return E_INVALIDARG;
    }
    let mut recording = list.recording.lock().unwrap();
    if !recording.closed {
        return E_FAIL;
    }
    let Some(replacement) = Recording::new(&list.device) else {
        return E_FAIL;
    };
    *recording = replacement;
    0
}

pub(super) unsafe extern "win64" fn heaps(
    this: *const Object,
    count: u32,
    heaps: *const *const Object,
) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    if count > 2 || count != 0 && heaps.is_null() {
        recording.invalid = true;
        return;
    }
    let mut selected = [None, None];
    for index in 0..count as usize {
        let heap = unsafe { heaps.add(index).read() };
        if heap.is_null()
            || unsafe { heap.cast::<usize>().read() }
                != super::descriptor_heap_vtable().as_ptr() as usize
        {
            recording.invalid = true;
            return;
        }
        let Some(kind) = descriptors::shader_heap_kind(&list.device, unsafe { &*heap }) else {
            recording.invalid = true;
            return;
        };
        if selected[kind].is_some() {
            recording.invalid = true;
            return;
        }
        selected[kind] = Some(unsafe { retain(heap) });
    }
    if recording
        .heaps
        .iter()
        .zip(&selected)
        .any(|(previous, next)| match (previous, next) {
            (Some(previous), Some(next)) => !Arc::ptr_eq(previous, next),
            (None, None) => false,
            _ => true,
        })
    {
        recording.compute_tables.fill(None);
        recording.graphics.tables.fill(false);
    }
    recording.heaps = selected;
}

fn set_root(this: *const Object, signature: *const Object, compute: bool) {
    let (list, kind) = unsafe { list(this) };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    if kind == 2 && !compute {
        recording.invalid = true;
        return;
    }
    if recording.roots[usize::from(compute)]
        .as_ref()
        .map(Arc::as_ptr)
        != Some(signature)
    {
        if compute {
            recording.compute_tables.fill(None);
            recording.compute_constants.fill(0);
        } else {
            recording.graphics.tables.fill(false);
        }
    }
    if signature.is_null() {
        recording.roots[usize::from(compute)] = None;
        return;
    }
    if unsafe { signature.cast::<usize>().read() }
        != super::root_signature_vtable().as_ptr() as usize
    {
        recording.invalid = true;
        return;
    }
    let State::RootSignature(root) = (unsafe { &(*signature).state }) else {
        unreachable!();
    };
    if !ptr::eq(Arc::as_ptr(&root.device), Arc::as_ptr(&list.device)) {
        recording.invalid = true;
        return;
    }
    recording.roots[usize::from(compute)] = Some(unsafe { retain(signature) });
}

fn set_table(this: *const Object, index: u32, handle: u64, compute: bool) {
    let (list, kind) = unsafe { list(this) };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    let bound = (|| {
        if kind == 2 && !compute {
            return None;
        }
        let root_obj = recording.roots[usize::from(compute)].as_ref()?;
        let State::RootSignature(root) = &root_obj.state else {
            return None;
        };
        let table = root.tables.get(index as usize)?;
        if table.constants.is_some() {
            return None;
        }
        let heap = recording.heaps[table.heap_kind()].as_ref()?;
        let pending = root
            .native
            .indexed()
            .then(|| (Arc::clone(heap), index, handle));
        let values = if pending.is_some() {
            table
                .ranges
                .iter()
                .map(|range| descriptors::GpuRange {
                    kind: range.kind,
                    count: range.count,
                    values: Vec::new(),
                })
                .collect()
        } else {
            descriptors::gpu_table(&list.device, heap, handle, table)?
        };
        let native = root
            .native
            .bind_table(recording.native.handle, compute, index, values)?;
        Some(DescriptorBinding {
            native,
            root: Arc::clone(root_obj),
            pending,
            required_storage: Vec::new(),
        })
    })();
    if let Some(binding) = bound {
        if compute {
            recording.compute_tables[index as usize] = Some(recording.bindings.len());
        } else {
            recording.graphics.tables[index as usize] = true;
        }
        recording.bindings.push(binding);
    } else {
        recording.invalid = true;
    }
}

fn set_constants(this: *const Object, index: u32, first: u32, words: &[u32], compute: bool) {
    let (list, kind) = unsafe { list(this) };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    let used = (|| {
        if kind == 2 && !compute {
            return None;
        }
        let root = recording.roots[usize::from(compute)].as_ref()?;
        let State::RootSignature(signature) = &root.state else {
            return None;
        };
        signature
            .native
            .push(recording.native.handle, index, first, words)?;
        Some(Arc::clone(root))
    })();
    if let Some(root) = used {
        if compute && !words.is_empty() {
            let mask = u32::MAX >> (32 - words.len());
            recording.compute_constants[index as usize] |= mask << first;
        }
        recording.resources.push(root);
    } else {
        recording.invalid = true;
    }
}

pub(super) extern "win64" fn graphics_constant(
    this: *const Object,
    index: u32,
    data: u32,
    first: u32,
) {
    set_constants(this, index, first, &[data], false);
}

pub(super) extern "win64" fn compute_constant(
    this: *const Object,
    index: u32,
    data: u32,
    first: u32,
) {
    set_constants(this, index, first, &[data], true);
}

unsafe fn set_array(
    this: *const Object,
    index: u32,
    count: u32,
    data: *const u32,
    first: u32,
    compute: bool,
) {
    if count == 0 {
        return;
    }
    if count > 64 || data.is_null() {
        unsafe { unsupported(this) };
        return;
    }
    set_constants(
        this,
        index,
        first,
        unsafe { std::slice::from_raw_parts(data, count as usize) },
        compute,
    );
}

pub(super) unsafe extern "win64" fn graphics_constants(
    this: *const Object,
    index: u32,
    count: u32,
    data: *const u32,
    first: u32,
) {
    unsafe { set_array(this, index, count, data, first, false) };
}

pub(super) unsafe extern "win64" fn compute_constants(
    this: *const Object,
    index: u32,
    count: u32,
    data: *const u32,
    first: u32,
) {
    unsafe { set_array(this, index, count, data, first, true) };
}

pub(super) extern "win64" fn graphics_root(this: *const Object, signature: *const Object) {
    set_root(this, signature, false);
}
pub(super) extern "win64" fn compute_root(this: *const Object, signature: *const Object) {
    set_root(this, signature, true);
}
pub(super) extern "win64" fn graphics_table(this: *const Object, index: u32, handle: u64) {
    set_table(this, index, handle, false);
}
pub(super) extern "win64" fn compute_table(this: *const Object, index: u32, handle: u64) {
    set_table(this, index, handle, true);
}

pub(super) unsafe extern "win64" fn copy_buffer(
    this: *const Object,
    dest: *const Object,
    dest_offset: u64,
    source: *const Object,
    source_offset: u64,
    length: u64,
) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed || length == 0 {
        return;
    }
    let device = Arc::as_ptr(&list.device);
    let (Some(target), Some(origin)) =
        (unsafe { super::resource::from_ptr(device, dest) }, unsafe {
            super::resource::from_ptr(device, source)
        })
    else {
        recording.invalid = true;
        return;
    };
    if !target.can_copy_to()
        || !origin.can_copy_from()
        || !target.contains(dest_offset, length)
        || !origin.contains(source_offset, length)
        || ptr::eq(dest, source)
            && !(source_offset + length <= dest_offset || dest_offset + length <= source_offset)
    {
        recording.invalid = true;
        return;
    }
    let (super::resource::Native::Buffer(origin), super::resource::Native::Buffer(target)) =
        (&origin.native, &target.native)
    else {
        recording.invalid = true;
        return;
    };
    recording.native.copy_buffer(
        origin.handle,
        source_offset,
        target.handle,
        dest_offset,
        length,
    );
    recording
        .resources
        .extend([unsafe { retain(dest) }, unsafe { retain(source) }]);
}

pub(super) unsafe extern "win64" fn set_pipeline(this: *const Object, pipeline: *const Object) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    if pipeline.is_null() {
        recording.invalid = true;
        return;
    }
    let vtable = unsafe { (*pipeline).vtable };
    let root = if vtable == super::compute_pipeline_vtable().as_ptr() as usize {
        let State::ComputePipeline(state) = (unsafe { &(*pipeline).state }) else {
            unreachable!();
        };
        &state.root
    } else if vtable == super::graphics_pipeline_vtable().as_ptr() as usize {
        let State::GraphicsPipeline(state) = (unsafe { &(*pipeline).state }) else {
            unreachable!();
        };
        &state.root
    } else {
        recording.invalid = true;
        return;
    };
    let State::RootSignature(root) = &root.state else {
        unreachable!();
    };
    if !Arc::ptr_eq(&root.device, &list.device) {
        recording.invalid = true;
        return;
    }
    if let State::ComputePipeline(state) = unsafe { &(*pipeline).state } {
        state.native.bind(recording.native.handle);
    }
    let pipeline = unsafe { retain(pipeline) };
    recording.resources.push(Arc::clone(&pipeline));
    recording.pipeline = Some(pipeline);
}

pub(super) unsafe extern "win64" fn dispatch(this: *const Object, x: u32, y: u32, z: u32) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed || x == 0 || y == 0 || z == 0 {
        return;
    }
    let Some(pipeline) = &recording.pipeline else {
        recording.invalid = true;
        return;
    };
    let State::ComputePipeline(state) = &pipeline.state else {
        unreachable!();
    };
    let dimensions_valid = match state.validator {
        super::indirect_shader::Validator::Dispatch => [x, y, z] == [1, 1, 1],
        super::indirect_shader::Validator::Draw => x <= 65535 && y == 1 && z == 1,
    };
    if !dimensions_valid
        || recording.roots[1]
            .as_ref()
            .is_none_or(|root| !Arc::ptr_eq(root, &state.root))
    {
        recording.invalid = true;
        return;
    }
    let descriptors = state.descriptors.clone();
    if state
        .constants
        .iter()
        .any(|&(index, mask)| recording.compute_constants[index] & mask != mask)
        || descriptors
            .iter()
            .any(|&(index, _)| recording.compute_tables[index].is_none())
    {
        recording.invalid = true;
        return;
    }
    state.native.dispatch(recording.native.handle, [x, y, z]);
    for (parameter, range) in descriptors {
        let index = recording.compute_tables[parameter].unwrap();
        let ranges = &mut recording.bindings[index].required_storage;
        if !ranges.contains(&range) {
            ranges.push(range);
        }
    }
}

pub(super) unsafe extern "win64" fn unsupported(this: *const Object) {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    recording.invalid = true;
}

pub(super) fn submit(parent: &Object, command: &Object) -> bool {
    let State::Device(device) = &parent.state else {
        return false;
    };
    let State::CommandList(list, 0) = &command.state else {
        return false;
    };
    if !ptr::eq(Arc::as_ptr(&list.device), parent) {
        return false;
    }
    let mut recording = list.recording.lock().unwrap();
    if !recording.closed || recording.invalid {
        return false;
    }
    let _queue = device.queue_lock.lock().unwrap();
    for binding in &mut recording.bindings {
        if let Some((heap, index, handle)) = &binding.pending {
            let State::RootSignature(root) = &binding.root.state else {
                return false;
            };
            let Some(values) =
                descriptors::gpu_table(parent, heap, *handle, &root.tables[*index as usize])
            else {
                return false;
            };
            for &range in &binding.required_storage {
                if !values.get(range as usize).is_some_and(|range| {
                    matches!(
                        range.values.as_slice(),
                        [(0, descriptors::GpuDescriptor::Buffer { uniform: false, .. })]
                    )
                }) {
                    return false;
                }
            }
            if binding.native.refresh(values).is_none() {
                return false;
            }
        }
    }
    recording.native.submit(device.native.queue)
}

pub(super) unsafe extern "win64" fn execute(
    this: *const Object,
    count: u32,
    commands: *const *const Object,
) {
    if count == 0 || commands.is_null() {
        return;
    }
    let State::Queue(parent, _) = (unsafe { &(*this).state }) else {
        return;
    };
    for &command in unsafe { std::slice::from_raw_parts(commands, count as usize) } {
        if command.is_null()
            || unsafe { command.cast::<usize>().read() }
                != super::command_list_vtable().as_ptr() as usize
            || !submit(parent, unsafe { &*command })
        {
            mead_rt::log(format_args!(
                "D3D12 ExecuteCommandLists: invalid or unsupported command list"
            ));
            return;
        }
    }
}

#[repr(C)]
pub(super) struct TextureLocation {
    pub resource: *const Object,
    pub kind: u32,
    pub location: TextureLocationValue,
}

#[repr(C)]
pub(super) union TextureLocationValue {
    pub mip: u32,
    pub footprint: PlacedFootprint,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct PlacedFootprint {
    pub offset: u64,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub pitch: u32,
}

#[repr(C)]
pub(super) struct Box3d {
    left: u32,
    top: u32,
    front: u32,
    right: u32,
    bottom: u32,
    back: u32,
}

fn texture_region(
    dest: &TextureLocation,
    origin: [u32; 3],
    src: &TextureLocation,
    source_box: Option<&Box3d>,
    buffer: &super::resource::Resource,
    image: &super::resource::Resource,
    upload: bool,
) -> Option<host::command::ImageCopy> {
    let (footprint, mip) = if upload { (src, dest) } else { (dest, src) };
    let mip = unsafe { mip.location.mip };
    if mip >= u32::from(image.desc.mip_levels) || origin[2] != 0 {
        return None;
    }
    let width = ((image.desc.width as u32) >> mip).max(1);
    let height = (image.desc.height >> mip).max(1);
    let PlacedFootprint {
        offset: base,
        format,
        width: fw,
        height: fh,
        depth,
        pitch: row_pitch,
    } = unsafe { footprint.location.footprint };
    let pixel = host::image::pixel_size(format)?;
    if format != image.desc.format
        || depth != 1
        || base % 512 != 0
        || row_pitch % 256 != 0
        || !row_pitch.is_multiple_of(pixel)
        || fw == 0
        || fh == 0
        || fw.checked_mul(pixel)? > row_pitch
    {
        return None;
    }
    let (sw, sh) = if upload { (fw, fh) } else { (width, height) };
    let selection = source_box
        .map(|area| {
            [
                area.left,
                area.top,
                area.front,
                area.right,
                area.bottom,
                area.back,
            ]
        })
        .unwrap_or([0, 0, 0, sw, sh, 1]);
    let [left, top, front, right, bottom, back] = selection;
    let w = right.checked_sub(left)?;
    let h = bottom.checked_sub(top)?;
    if front != 0 || back != 1 || right > sw || bottom > sh || w == 0 || h == 0 {
        return None;
    }
    let [bx, by, ix, iy] = if upload {
        [left, top, origin[0], origin[1]]
    } else {
        [origin[0], origin[1], left, top]
    };
    if bx.checked_add(w)? > fw
        || by.checked_add(h)? > fh
        || ix.checked_add(w)? > width
        || iy.checked_add(h)? > height
    {
        return None;
    }
    let offset = base
        .checked_add(u64::from(by) * u64::from(row_pitch))?
        .checked_add(u64::from(bx) * u64::from(pixel))?;
    // Vulkan buffer offsets must satisfy both the format and transfer alignment.
    let byte_count =
        (u64::from(h - 1) * u64::from(row_pitch)).checked_add(u64::from(w) * u64::from(pixel))?;
    if offset % 4 != 0 || !buffer.contains(offset, byte_count) {
        return None;
    }
    Some(host::command::ImageCopy {
        offset,
        row_length: row_pitch / pixel,
        image_height: 0,
        subresource: [1, mip, 0, 1],
        origin: [i32::try_from(ix).ok()?, i32::try_from(iy).ok()?, 0],
        extent: [w, h, 1],
    })
}

pub(super) unsafe extern "win64" fn copy_texture(
    this: *const Object,
    dest: *const TextureLocation,
    x: u32,
    y: u32,
    z: u32,
    src: *const TextureLocation,
    source_box: *const Box3d,
) {
    use super::resource::Native;
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    let result = (|| {
        let (dest, src) = (unsafe { dest.as_ref()? }, unsafe { src.as_ref()? });
        let device = Arc::as_ptr(&list.device);
        let output = unsafe { super::resource::from_ptr(device, dest.resource)? };
        let input = unsafe { super::resource::from_ptr(device, src.resource)? };
        let (buffer, image, upload) = match (dest.kind, src.kind, &output.native, &input.native) {
            (0, 1, Native::Image(_), Native::Buffer(_)) if input.can_copy_from() => {
                (input, output, true)
            }
            (1, 0, Native::Buffer(_), Native::Image(_)) if output.can_copy_to() => {
                (output, input, false)
            }
            _ => return None,
        };
        let transfer = texture_region(
            dest,
            [x, y, z],
            src,
            unsafe { source_box.as_ref() },
            buffer,
            image,
            upload,
        )?;
        let (Native::Buffer(buffer), Native::Image(image)) = (&buffer.native, &image.native) else {
            unreachable!();
        };
        recording
            .native
            .copy_image(buffer.handle, image.handle, upload, &transfer);
        recording
            .resources
            .extend([unsafe { retain(dest.resource) }, unsafe {
                retain(src.resource)
            }]);
        Some(())
    })();
    if result.is_none() {
        recording.invalid = true;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Transition {
    pub resource: *const Object,
    pub subresource: u32,
    pub before: u32,
    pub after: u32,
}

#[repr(C)]
pub(super) union BarrierValue {
    pub transition: Transition,
    pub uav_resource: *const Object,
}

#[repr(C)]
pub(super) struct Barrier {
    pub kind: u32,
    pub flags: u32,
    pub value: BarrierValue,
}

pub(super) unsafe extern "win64" fn resource_barriers(
    this: *const Object,
    count: u32,
    barriers: *const Barrier,
) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed || count == 0 {
        return;
    }
    let retained = (|| {
        if barriers.is_null() {
            return None;
        }
        let mut resources = Vec::new();
        for barrier in unsafe { std::slice::from_raw_parts(barriers, count as usize) } {
            if barrier.flags != 0 {
                return None;
            }
            let (pointer, subresource) = match barrier.kind {
                0 => {
                    let change = unsafe { barrier.value.transition };
                    (change.resource, change.subresource)
                }
                2 => {
                    let pointer = unsafe { barrier.value.uav_resource };
                    if pointer.is_null() {
                        continue;
                    } // Global UAV barrier.
                    (pointer, u32::MAX)
                }
                _ => return None,
            };
            let resource =
                unsafe { super::resource::from_ptr(Arc::as_ptr(&list.device), pointer)? };
            if subresource != u32::MAX && subresource >= u32::from(resource.desc.mip_levels) {
                return None;
            }
            resources.push(unsafe { retain(pointer) });
        }
        Some(resources)
    })();
    if let Some(resources) = retained {
        recording.native.resource_barrier();
        recording.resources.extend(resources);
    } else {
        recording.invalid = true;
    }
}

pub(super) unsafe extern "win64" fn clear_render_target(
    this: *const Object,
    handle: u64,
    color: *const [f32; 4],
    rect_count: u32,
    _: *const [i32; 4],
) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    let Some(target) = (rect_count == 0 && !color.is_null())
        .then(|| descriptors::render_target_view(&list.device, handle))
        .flatten()
    else {
        recording.invalid = true;
        return;
    };
    let State::Resource(resource) = &target.resource.state else {
        unreachable!();
    };
    let super::resource::Native::Image(image) = &resource.native else {
        unreachable!();
    };
    recording
        .native
        .clear_color(image.handle, target.first_mip, unsafe { &*color });
    recording.resources.push(target.resource);
}

pub(super) unsafe extern "win64" fn execute_indirect(
    this: *const Object,
    signature: *const Object,
    max_count: u32,
    _: *const Object,
    _: u64,
    _: *const Object,
    _: u64,
) {
    if max_count != 0 {
        unsafe { super::signature::trace_execution(signature) };
        unsafe { unsupported(this) };
    }
}

pub(super) extern "win64" fn reset_allocator(_: *const Object) -> i32 {
    // Every recording owns its Vulkan command pool and completes synchronously at submit.
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VertexView {
    address: u64,
    size: u32,
    stride: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct IndexView {
    address: u64,
    size: u32,
    format: u32,
}

pub(super) unsafe extern "win64" fn set_topology(this: *const Object, topology: u32) {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    if !recording.closed {
        recording.graphics.triangle_list = topology == 4;
    }
}

pub(super) unsafe extern "win64" fn set_viewports(
    this: *const Object,
    count: u32,
    viewports: *const [f32; 6],
) {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    if !recording.closed {
        recording.graphics.viewport =
            (count == 1 && !viewports.is_null()).then(|| unsafe { viewports.read_unaligned() });
    }
}

pub(super) unsafe extern "win64" fn set_scissors(
    this: *const Object,
    count: u32,
    rects: *const [i32; 4],
) {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    if !recording.closed {
        recording.graphics.scissor =
            (count == 1 && !rects.is_null()).then(|| unsafe { rects.read_unaligned() });
    }
}

pub(super) unsafe extern "win64" fn set_vertices(
    this: *const Object,
    slot: u32,
    count: u32,
    views: *const VertexView,
) {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    if !recording.closed && slot == 0 && count != 0 {
        recording.graphics.vertex =
            (count == 1 && !views.is_null()).then(|| unsafe { views.read_unaligned() });
    }
}

pub(super) unsafe extern "win64" fn set_indices(this: *const Object, view: *const IndexView) {
    let mut recording = unsafe { list(this).0 }.recording.lock().unwrap();
    if !recording.closed {
        recording.graphics.index = (!view.is_null()).then(|| unsafe { view.read_unaligned() });
    }
}

pub(super) unsafe extern "win64" fn set_targets(
    this: *const Object,
    count: u32,
    targets: *const u64,
    _: i32,
    depth: *const u64,
) {
    let list = unsafe { list(this).0 };
    let mut recording = list.recording.lock().unwrap();
    if !recording.closed {
        recording.graphics.target = (count == 1 && !targets.is_null() && depth.is_null())
            .then(|| {
                descriptors::render_target_view(&list.device, unsafe { targets.read_unaligned() })
            })
            .flatten();
    }
}

pub(super) unsafe extern "win64" fn draw_indexed(
    this: *const Object,
    count: u32,
    instances: u32,
    first: u32,
    base: i32,
    first_instance: u32,
) {
    if count == 0 || instances == 0 {
        return;
    }
    let (list, kind) = unsafe { list(this) };
    let mut recording = list.recording.lock().unwrap();
    if recording.closed {
        return;
    }
    if kind != 0
        || record_indexed(
            list,
            &mut recording,
            count,
            instances,
            first,
            base,
            first_instance,
        )
        .is_none()
    {
        super::trace(format_args!(
            "D3D12 DrawIndexedInstanced rejected by graphics recording"
        ));
        recording.invalid = true;
    }
}

fn record_indexed(
    list: &List,
    recording: &mut Recording,
    count: u32,
    instances: u32,
    first: u32,
    base: i32,
    first_instance: u32,
) -> Option<()> {
    let pipeline_object = Arc::clone(recording.pipeline.as_ref()?);
    let State::GraphicsPipeline(pipeline) = &pipeline_object.state else {
        return None;
    };
    let graphics = &mut recording.graphics;
    if !graphics.triangle_list
        || !Arc::ptr_eq(&pipeline.root, recording.roots[0].as_ref()?)
        || pipeline.tables.iter().any(|&index| !graphics.tables[index])
    {
        return None;
    }
    let target = graphics.target.as_ref()?;
    let State::Resource(texture) = &target.resource.state else {
        return None;
    };
    let super::resource::Native::Image(image) = &texture.native else {
        return None;
    };
    if texture.desc.format != pipeline.format {
        return None;
    }
    let size = [
        (texture.desc.width as u32 >> target.first_mip).max(1),
        (texture.desc.height >> target.first_mip).max(1),
    ];
    let viewport = graphics.viewport?;
    if viewport.iter().any(|value| !value.is_finite())
        || viewport[2] <= 0.0
        || viewport[3] <= 0.0
        || viewport[4] < 0.0
        || viewport[5] > 1.0
        || viewport[5] < viewport[4]
    {
        return None;
    }
    let [left, top, right, bottom] = graphics.scissor?;
    let left = left.clamp(0, size[0] as i32);
    let top = top.clamp(0, size[1] as i32);
    let right = right.clamp(left, size[0] as i32);
    let bottom = bottom.clamp(top, size[1] as i32);
    if left == right || top == bottom {
        return Some(());
    }
    let vertices = graphics.vertex?;
    let indices = graphics.index?;
    let (index_type, index_bytes) = match indices.format {
        57 => (0, 2), // R16_UINT
        42 => (1, 4), // R32_UINT
        _ => return None,
    };
    if vertices.stride != pipeline.stride
        || vertices.size < vertices.stride
        || indices.address % u64::from(index_bytes) != 0
        || first.checked_add(count)?.checked_mul(index_bytes)? > indices.size
    {
        return None;
    }
    let (vertex_object, vertex_offset) =
        super::resource::resolve(&list.device, vertices.address, u64::from(vertices.size))?;
    let (index_object, index_offset) =
        super::resource::resolve(&list.device, indices.address, u64::from(indices.size))?;
    let State::Resource(vertex_buffer) = &vertex_object.state else {
        return None;
    };
    let State::Resource(index_buffer) = &index_object.state else {
        return None;
    };
    let (
        super::resource::Native::Buffer(vertex_buffer),
        super::resource::Native::Buffer(index_buffer),
    ) = (&vertex_buffer.native, &index_buffer.native)
    else {
        return None;
    };
    let key = (
        Arc::as_ptr(&pipeline_object) as usize,
        Arc::as_ptr(&target.resource) as usize,
        target.first_mip,
    );
    let frame = match graphics.framebuffers.entry(key) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            let view = image.view(target.first_mip, 1, [0; 4])?;
            entry.insert(pipeline.native.framebuffer(view, size)?)
        }
    };
    pipeline.native.draw_indexed(
        recording.native.handle,
        frame,
        &host::graphics::IndexedDraw {
            viewport,
            scissor: host::graphics::Rect {
                offset: [left, top],
                extent: [(right - left) as u32, (bottom - top) as u32],
            },
            vertices: (vertex_buffer.handle, vertex_offset),
            indices: (index_buffer.handle, index_offset, index_type),
            count,
            instances,
            first,
            base,
            first_instance,
        },
    );
    recording
        .resources
        .extend([Arc::clone(&target.resource), vertex_object, index_object]);
    Some(())
}
