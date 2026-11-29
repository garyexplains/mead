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
const GRAPHICS_LIST1: Guid = Guid(
    0x553103fb, 0x1fe7, 0x4557, [0xbb, 0x38, 0x94, 0x6d, 0x7d, 0x0e, 0x7c, 0xa7],
);
const GRAPHICS_LIST2: Guid = Guid(
    0x38c3e585, 0xff17, 0x412c, [0x91, 0x50, 0x4f, 0xc6, 0xf9, 0xd7, 0x2a, 0x28],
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
        GRAPHICS_LIST1,
        GRAPHICS_LIST2,
        COMMAND_LIST,
        descriptors::OBJECT,
        descriptors::CHILD,
    ]
    .contains(iid)
}

pub(super) struct List {
    // Destroy command buffers before releasing descriptor sets or layouts.
    recording: Mutex<Arc<Mutex<Recording>>>,
    device: Arc<Object>,
}

struct Recording {
    native: host::command::Recording,
    bindings: Vec<DescriptorBinding>,
    uploads: Vec<host::buffer::Buffer>,
    clear_images: Vec<host::image::Image>,
    graphics: GraphicsState,
    resources: Vec<Arc<Object>>,
    queries: std::collections::HashMap<usize, QueryUse>,
    active_statistics: Option<(usize, u32)>,
    heaps: [Option<Arc<Object>>; 2],
    roots: [Option<Arc<Object>>; 2],
    pipeline: Option<Arc<Object>>,
    compute_tables: [Option<usize>; 64],
    compute_constants: [u32; 64],
    closed: bool,
    invalid: bool,
}

struct QueryUse {
    heap: Arc<Object>,
    writes: std::collections::HashSet<u32>,
    required: std::collections::HashSet<u32>,
}

impl QueryUse {
    fn heap(&self) -> &super::query_heap::Heap {
        let State::QueryHeap(heap) = &self.heap.state else { unreachable!() };
        heap
    }
}

impl Recording {
    unsafe fn query_use(&mut self, heap: *const Object) -> &mut QueryUse {
        self.queries.entry(heap as usize).or_insert_with(|| QueryUse {
            heap: unsafe { retain(heap) },
            writes: Default::default(),
            required: Default::default(),
        })
    }
}

struct GraphicsState {
    target: Option<descriptors::TextureView>,
    viewport: Option<[f32; 6]>,
    scissor: Option<[i32; 4]>,
    blend_constants: [f32; 4],
    vertex: Option<VertexView>,
    index: Option<IndexView>,
    topology: u32,
    tables: [bool; 64],
    clear_passes: Vec<host::graphics::ClearPass>,
    framebuffers: std::collections::HashMap<(usize, usize, u32, u32, [u32; 2], bool), host::graphics::Framebuffer>,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            target: None,
            viewport: None,
            scissor: None,
            blend_constants: [1.0; 4],
            vertex: None,
            index: None,
            topology: 0,
            tables: [false; 64],
            clear_passes: Vec::new(),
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
            uploads: Vec::new(),
            clear_images: Vec::new(),
            graphics: GraphicsState::default(),
            resources: Vec::new(),
            queries: Default::default(),
            active_statistics: None,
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

pub(super) unsafe fn retain(object: *const Object) -> Arc<Object> {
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
    if !matches!(kind, 0 | 2 | 3) {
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
    if !matches!(kind, 0 | 2 | 3) {
        return E_NOTIMPL;
    }
    if unsafe { *iid != UNKNOWN && !supports_list(&*iid) } {
        return E_NOINTERFACE;
    }
    if !unsafe { valid_allocator(this, allocator, kind) } {
        return E_INVALIDARG;
    }
    let Some(mut recording) = Recording::new(unsafe { &*this }) else {
        return E_FAIL;
    };
    if pipeline != 0 && !unsafe { bind_pipeline(this, kind, &mut recording, pipeline as *const Object) } {
        return E_INVALIDARG;
    }
    let list = List {
        recording: Mutex::new(Arc::new(Mutex::new(recording))),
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
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return E_FAIL;
    }
    recording.closed = true;
    if recording.active_statistics.is_some() {
        recording.invalid = true;
        return E_INVALIDARG;
    }
    recording.invalid |= !recording.native.close();
    if recording.invalid { E_INVALIDARG } else { 0 }
}

pub(super) unsafe extern "win64" fn reset(
    this: *const Object,
    allocator: *const Object,
    pipeline: usize,
) -> i32 {
    let (list, kind) = unsafe { list(this) };
    let device = Arc::as_ptr(&list.device);
    if !unsafe { valid_allocator(device, allocator, kind) } {
        return E_INVALIDARG;
    }
    let mut active = list.recording.lock().unwrap();
    if !active.lock().unwrap().closed {
        return E_FAIL;
    }
    let Some(mut replacement) = Recording::new(&list.device) else {
        return E_FAIL;
    };
    if pipeline != 0 && !unsafe { bind_pipeline(device, kind, &mut replacement, pipeline as *const Object) } {
        return E_INVALIDARG;
    }
    *active = Arc::new(Mutex::new(replacement));
    0
}

pub(super) unsafe extern "win64" fn heaps(
    this: *const Object,
    count: u32,
    heaps: *const *const Object,
) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if kind == 3 {
        recording.invalid = true;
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
        let roots = recording.roots.clone();
        for (lane, root) in roots.iter().enumerate() {
            let tables = match root.as_deref().map(|root| &root.state) {
                Some(State::RootSignature(root)) => &root.tables[..],
                _ => &[],
            };
            for index in 0..64 {
                if !tables.get(index).is_some_and(|table| table.root_buffer_kind().is_some()) {
                    if lane == 0 {
                        recording.graphics.tables[index] = false;
                    } else {
                        recording.compute_tables[index] = None;
                    }
                }
            }
        }
    }
    recording.heaps = selected;
}

fn set_root(this: *const Object, signature: *const Object, compute: bool) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if kind == 3 || kind == 2 && !compute {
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
    let signature = unsafe { retain(signature) };
    if root.native.bind_static_samplers(recording.native.handle, compute) {
        recording.resources.push(signature.clone());
    }
    recording.roots[usize::from(compute)] = Some(signature);
}

fn set_table(this: *const Object, index: u32, handle: u64, compute: bool) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let bound = (|| {
        if kind == 3 || kind == 2 && !compute {
            return None;
        }
        let root_obj = recording.roots[usize::from(compute)].as_ref()?;
        let State::RootSignature(root) = &root_obj.state else {
            return None;
        };
        let table = root.tables.get(index as usize)?;
        if table.constants.is_some() || table.descriptor.is_some() {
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

fn set_root_buffer(this: *const Object, index: u32, address: u64, compute: bool, descriptor_kind: u32) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let binding = (|| {
        let uniform = descriptor_kind == 2;
        let alignment = if uniform { 256 } else { 4 };
        if kind == 3 || kind == 2 && !compute || !address.is_multiple_of(alignment) {
            return None;
        }
        let root_obj = recording.roots[usize::from(compute)].as_ref()?;
        let State::RootSignature(root) = &root_obj.state else { return None };
        if root.tables.get(index as usize)?.root_buffer_kind()? != descriptor_kind {
            return None;
        }
        let (resource, offset) = super::resource::resolve(&list.device, address, 1)?;
        let State::Resource(buffer) = &resource.state else { return None };
        if !buffer.can_copy_from()
            || descriptor_kind == 1 && (buffer.desc.flags & 4 == 0 || !buffer.can_copy_to())
            || descriptor_kind == 0 && buffer.desc.flags & 8 != 0
        {
            return None;
        }
        let State::Device(device) = &list.device.state else { return None };
        let limits = device.native.binding_limits;
        let (alignment, maximum) = if uniform {
            (limits.uniform_alignment, limits.uniform_range.min(65_536))
        } else {
            (limits.storage_alignment, limits.storage_range)
        };
        if !offset.is_multiple_of(alignment) || maximum == 0 {
            return None;
        }
        // A root descriptor has no size field. Bind the remaining bytes up
        // to the limits of the Vulkan descriptor and its D3D12 view type.
        let length = (buffer.desc.width - offset).min(maximum);
        let values = vec![descriptors::GpuRange {
            kind: descriptor_kind,
            count: 1,
            values: vec![(0, descriptors::GpuDescriptor::Buffer { resource, offset, length, uniform })],
        }];
        let native = root.native.bind_table(recording.native.handle, compute, index, values)?;
        Some(DescriptorBinding {
            native, root: Arc::clone(root_obj), pending: None, required_storage: Vec::new(),
        })
    })();
    if let Some(binding) = binding {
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

macro_rules! root_buffer_setter {
    ($name:ident, $compute:expr, $kind:expr) => {
        pub(super) extern "win64" fn $name(this: *const Object, index: u32, address: u64) {
            set_root_buffer(this, index, address, $compute, $kind);
        }
    };
}

root_buffer_setter!(compute_root_cbv, true, 2);
root_buffer_setter!(graphics_root_cbv, false, 2);
root_buffer_setter!(compute_root_srv, true, 0);
root_buffer_setter!(graphics_root_srv, false, 0);
root_buffer_setter!(compute_root_uav, true, 1);
root_buffer_setter!(graphics_root_uav, false, 1);

fn set_constants(this: *const Object, index: u32, first: u32, words: &[u32], compute: bool) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let used = (|| {
        if kind == 3 || kind == 2 && !compute {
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

pub(super) unsafe extern "win64" fn begin_query(
    this: *const Object, heap: *const Object, kind: u32, index: u32,
) {
    let (list, list_kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let Some(query) = (unsafe { super::query_heap::from_ptr(heap, &list.device) })
        .filter(|query| matches!(kind, 3 | 10) && query.accepts(list_kind, kind) && index < query.count)
        .filter(|_| recording.active_statistics.is_none()) else {
        recording.invalid = true;
        return;
    };
    unsafe { recording.query_use(heap) };
    recording.active_statistics = Some((heap as usize, index));
    query.pool.begin(&recording.native, index);
}

pub(super) unsafe extern "win64" fn end_query(
    this: *const Object, heap: *const Object, kind: u32, index: u32,
) {
    let (list, list_kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let Some(query) = (unsafe { super::query_heap::from_ptr(heap, &list.device) })
        .filter(|query| query.accepts(list_kind, kind) && index < query.count) else {
        recording.invalid = true;
        return;
    };
    if matches!(kind, 3 | 10) {
        if recording.active_statistics != Some((heap as usize, index)) {
            recording.invalid = true;
            return;
        }
        recording.active_statistics = None;
        query.pool.end(&recording.native, index);
    } else {
        query.pool.record(&recording.native, index);
    }
    unsafe { recording.query_use(heap) }.writes.insert(index);
}

pub(super) unsafe extern "win64" fn resolve_query_data(
    this: *const Object, heap: *const Object, kind: u32, start: u32, count: u32,
    destination: *const Object, offset: u64,
) {
    let (list, list_kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed || count == 0 {
        return;
    }
    let Some(end) = start.checked_add(count) else {
        recording.invalid = true;
        return;
    };
    let Some(query) = (unsafe { super::query_heap::from_ptr(heap, &list.device) })
        .filter(|query| query.accepts(list_kind, kind) && end <= query.count) else {
        recording.invalid = true;
        return;
    };
    if recording.active_statistics.is_some_and(|(active_heap, index)| {
        active_heap == heap as usize && (start..end).contains(&index)
    }) {
        recording.invalid = true;
        return;
    }
    let Some(target) = (unsafe { super::resource::from_ptr(Arc::as_ptr(&list.device), destination) })
        .filter(|target| offset % 8 == 0 &&
            offset.checked_add(u64::from(count) * query.stride()).is_some_and(|end| end <= target.desc.width))
    else {
        recording.invalid = true;
        return;
    };
    let super::resource::Native::Buffer(buffer) = &target.native else {
        recording.invalid = true;
        return;
    };
    // A resolve that precedes a local write needs a completed earlier submission.
    let timestamps = unsafe { recording.query_use(heap) };
    timestamps.required.extend((start..end).filter(|index| !timestamps.writes.contains(index)));
    query.pool.resolve(&recording.native, start, count, buffer.handle, offset, query.stride());
    recording.resources.push(unsafe { retain(destination) });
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
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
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
    record_buffer_copy(&mut recording, dest, dest_offset, target, source, source_offset, origin, length);
}

pub(super) unsafe extern "win64" fn copy_resource(
    this: *const Object,
    dest: *const Object,
    source: *const Object,
) {
    let list = unsafe { list(this).0 };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let device = Arc::as_ptr(&list.device);
    let (Some(target), Some(origin)) = (
        unsafe { super::resource::from_ptr(device, dest) },
        unsafe { super::resource::from_ptr(device, source) },
    ) else {
        recording.invalid = true;
        return;
    };
    if ptr::eq(dest, source) || target.desc.width != origin.desc.width {
        recording.invalid = true;
        return;
    }
    use super::resource::Native;
    match (&target.native, &origin.native) {
        (Native::Buffer(_), Native::Buffer(_)) => {
            record_buffer_copy(&mut recording, dest, 0, target, source, 0, origin, origin.desc.width);
        }
        (Native::Image(target_image), Native::Image(origin_image))
            if target.desc.height == origin.desc.height
                && target.desc.depth == origin.desc.depth
                && target.desc.mip_levels == origin.desc.mip_levels
                && copy_formats_compatible(target.desc.format, origin.desc.format)
                && target.desc.samples == origin.desc.samples =>
        {
            recording.native.copy_texture_layers(
                origin_image.handle,
                target_image.handle,
                target.desc.width as u32,
                target.desc.height,
                target.desc.mip_levels,
                u32::from(target.desc.depth),
            );
            recording.resources.extend([unsafe { retain(dest) }, unsafe { retain(source) }]);
        }
        _ => recording.invalid = true,
    }
}

pub(super) unsafe extern "win64" fn resolve_subresource(
    this: *const Object, dest: *const Object, dest_index: u32,
    source: *const Object, source_index: u32, format: u32,
) {
    unsafe { resolve_color(this, dest, dest_index, source, source_index, format, None, false) };
}

pub(super) unsafe extern "win64" fn resolve_subresource_region(
    this: *const Object, dest: *const Object, dest_index: u32, x: u32, y: u32,
    source: *const Object, source_index: u32, source_rect: *const [i32; 4], format: u32,
    mode: u32,
) {
    const DECOMPRESS: u32 = 0;
    const AVERAGE: u32 = 3;
    if !matches!(mode, DECOMPRESS | AVERAGE) {
        unsafe { unsupported(this) };
        return;
    }
    let rect = (!source_rect.is_null()).then(|| unsafe { source_rect.read_unaligned() });
    unsafe {
        resolve_color(this, dest, dest_index, source, source_index, format, Some(([x, y], rect)), mode == DECOMPRESS)
    };
}

unsafe fn resolve_color(
    this: *const Object, dest: *const Object, dest_index: u32,
    source: *const Object, source_index: u32, format: u32,
    area: Option<([u32; 2], Option<[i32; 4]>)>,
    decompress: bool,
) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let resolve = || {
        if kind != 0 || ptr::eq(source, dest) && (!decompress || source_index != dest_index) {
            return None;
        }
        let device = Arc::as_ptr(&list.device);
        let source_resource = unsafe { super::resource::from_ptr(device, source)? };
        let dest_resource = unsafe { super::resource::from_ptr(device, dest)? };
        let super::resource::Native::Image(source_image) = &source_resource.native else { return None };
        let super::resource::Native::Image(dest_image) = &dest_resource.native else { return None };
        let src = &source_resource.desc;
        let dst = &dest_resource.desc;
        let samples_match = if decompress { src.samples == dst.samples } else { src.samples > 1 && dst.samples == 1 };
        if !samples_match || src.format != format || dst.format != format || !dest_resource.is_default_heap()
        {
            return None;
        }
        let (src_mip, src_layer) = src.mip_and_layer(source_index)?;
        let (dst_mip, dst_layer) = dst.mip_and_layer(dest_index)?;
        let extent = |desc: &super::resource::Desc, mip: u32| {
            [((desc.width as u32) >> mip).max(1), (desc.height >> mip).max(1)]
        };
        let [src_width, src_height] = extent(src, src_mip);
        let [dst_width, dst_height] = extent(dst, dst_mip);
        if area.is_none() && [src_width, src_height] != [dst_width, dst_height] {
            return None;
        }
        let ([x, y], rect) = area.unwrap_or(([0, 0], None));
        let [left, top, right, bottom] = rect.unwrap_or([0, 0, src_width as i32, src_height as i32]);
        if left < 0 || top < 0 || right <= left || bottom <= top
            || right as u32 > src_width || bottom as u32 > src_height
        {
            return None;
        }
        if ptr::eq(source, dest) && [x, y] != [left as u32, top as u32] {
            return None;
        }
        let width = (right - left) as u32;
        let height = (bottom - top) as u32;
        if x.checked_add(width)? > dst_width || y.checked_add(height)? > dst_height {
            return None;
        }
        Some((source_image.handle, dest_image.handle, host::command::TextureCopy {
            source_subresource: [1, src_mip, src_layer, 1], source_offset: [left, top, 0],
            dest_subresource: [1, dst_mip, dst_layer, 1], dest_offset: [x as i32, y as i32, 0],
            extent: [width, height, 1],
        }))
    };
    if let Some((source_image, dest_image, region)) = resolve() {
        if !decompress {
            recording.native.resolve_image(source_image, dest_image, &region);
        } else if ptr::eq(source, dest) {
            // Vulkan tracks color compression internally. An in-place resolve
            // has no data to copy, but still orders access to the image.
            recording.native.resource_barrier();
        } else {
            recording.native.copy_texture_regions(source_image, dest_image, &[region]);
        }
        recording.resources.extend([unsafe { retain(source) }, unsafe { retain(dest) }]);
    } else {
        recording.invalid = true;
    }
}

fn record_buffer_copy(
    recording: &mut Recording,
    dest: *const Object,
    dest_offset: u64,
    target: &super::resource::Resource,
    source: *const Object,
    source_offset: u64,
    origin: &super::resource::Resource,
    length: u64,
) {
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
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if !unsafe { bind_pipeline(Arc::as_ptr(&list.device), kind, &mut recording, pipeline) } {
        recording.invalid = true;
    }
}

pub(super) unsafe extern "win64" fn clear_state(this: *const Object, pipeline: *const Object) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    // Framebuffers, descriptor bindings, and resources may still be used by
    // commands already recorded in the same Vulkan command buffer.
    recording.graphics = GraphicsState {
        blend_constants: [0.0; 4],
        clear_passes: std::mem::take(&mut recording.graphics.clear_passes),
        framebuffers: std::mem::take(&mut recording.graphics.framebuffers),
        ..GraphicsState::default()
    };
    recording.heaps = [None, None];
    recording.roots = [None, None];
    recording.pipeline = None;
    recording.compute_tables.fill(None);
    recording.compute_constants.fill(0);
    if !pipeline.is_null()
        && !unsafe { bind_pipeline(Arc::as_ptr(&list.device), kind, &mut recording, pipeline) }
    {
        recording.invalid = true;
    }
}

unsafe fn bind_pipeline(
    device: *const Object,
    kind: u32,
    recording: &mut Recording,
    pipeline: *const Object,
) -> bool {
    if kind == 3 || pipeline.is_null() {
        return false;
    }
    let vtable = unsafe { (*pipeline).vtable };
    let root = if vtable == super::compute_pipeline_vtable().as_ptr() as usize {
        let State::ComputePipeline(state) = (unsafe { &(*pipeline).state }) else {
            unreachable!();
        };
        &state.root
    } else if kind == 0 && vtable == super::graphics_pipeline_vtable().as_ptr() as usize {
        let State::GraphicsPipeline(state) = (unsafe { &(*pipeline).state }) else {
            unreachable!();
        };
        &state.root
    } else {
        return false;
    };
    let State::RootSignature(root) = &root.state else {
        unreachable!();
    };
    if !ptr::eq(Arc::as_ptr(&root.device), device) {
        return false;
    }
    if let State::ComputePipeline(state) = unsafe { &(*pipeline).state } {
        state.native.bind(recording.native.handle);
    }
    let pipeline = unsafe { retain(pipeline) };
    recording.resources.push(Arc::clone(&pipeline));
    recording.pipeline = Some(pipeline);
    true
}

pub(super) unsafe extern "win64" fn dispatch(this: *const Object, x: u32, y: u32, z: u32) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed || x == 0 || y == 0 || z == 0 {
        return;
    }
    if kind == 3 {
        recording.invalid = true;
        return;
    }
    let Some(pipeline) = &recording.pipeline else {
        recording.invalid = true;
        return;
    };
    let State::ComputePipeline(state) = &pipeline.state else {
        recording.invalid = true;
        return;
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

#[repr(C)]
pub(super) struct ImmediateWrite {
    destination: u64,
    value: u32,
}

pub(super) unsafe extern "win64" fn write_buffer_immediate(
    this: *const Object, count: u32, parameters: *const ImmediateWrite, modes: *const u32,
) {
    if count == 0 {
        return;
    }
    let (list, _) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if parameters.is_null() {
        recording.invalid = true;
        return;
    }
    let State::Device(device) = &list.device.state else { unreachable!() };
    let marker = device.native.write_buffer_marker;
    let writes = (0..count as usize).map(|index| {
        let parameter = unsafe { parameters.add(index).read_unaligned() };
        let mode = if modes.is_null() { 0 } else { unsafe { modes.add(index).read_unaligned() } };
        if parameter.destination & 3 != 0 || mode > 2 || (mode != 0 && marker.is_none()) {
            return None;
        }
        let (resource, offset) = super::resource::resolve(&list.device, parameter.destination, 4)?;
        let State::Resource(target) = &resource.state else { unreachable!() };
        if !target.can_copy_to() {
            return None;
        }
        Some((resource, offset, parameter.value, mode))
    }).collect::<Option<Vec<_>>>();
    let Some(writes) = writes else {
        recording.invalid = true;
        return;
    };
    for (resource, offset, value, mode) in writes {
        let State::Resource(target) = &resource.state else { unreachable!() };
        let super::resource::Native::Buffer(buffer) = &target.native else { unreachable!() };
        if mode == 0 {
            recording.native.fill_buffer(buffer.handle, offset, 4, value);
        } else {
            let stage = if mode == 1 { 1 } else { 0x2000 }; // TOP_OF_PIPE / BOTTOM_OF_PIPE
            unsafe { marker.unwrap()(recording.native.handle, stage, buffer.handle, offset, value) };
        }
        recording.resources.push(resource);
    }
}

pub(super) unsafe extern "win64" fn unsupported(this: *const Object) {
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    recording.invalid = true;
}

#[cfg(test)]
pub(super) fn submit(parent: &Object, command: &Object) -> bool {
    let State::Device(device) = &parent.state else {
        return false;
    };
    let State::CommandList(list, _) = &command.state else {
        return false;
    };
    if !ptr::eq(Arc::as_ptr(&list.device), parent) {
        return false;
    }
    let active = Arc::clone(&list.recording.lock().unwrap());
    submit_recording(parent, device, &active)
}

fn submit_recording(parent: &Object, device: &super::Device, active: &Mutex<Recording>) -> bool {
    let mut recording = active.lock().unwrap();
    if !recording.closed || recording.invalid {
        return false;
    }
    let _queue = device.queue_lock.lock().unwrap();
    for timing in recording.queries.values() {
        if !timing.required.is_subset(&timing.heap().completed.lock().unwrap()) {
            return false;
        }
    }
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
    if !recording.native.submit(&device.native) {
        return false;
    }
    for timing in recording.queries.values() {
        timing.heap().completed.lock().unwrap().extend(&timing.writes);
    }
    true
}

pub(super) unsafe extern "win64" fn execute(
    this: *const Object,
    count: u32,
    commands: *const *const Object,
) {
    if count == 0 || commands.is_null() {
        return;
    }
    let State::Queue(parent, desc, work) = (unsafe { &(*this).state }) else {
        return;
    };
    let mut recordings = Vec::new();
    for &command in unsafe { std::slice::from_raw_parts(commands, count as usize) } {
        if command.is_null()
            || unsafe { command.cast::<usize>().read() }
                != super::command_list_vtable().as_ptr() as usize
        {
            return;
        }
        let (list, kind) = unsafe { list(command) };
        if kind != desc.kind || !Arc::ptr_eq(&list.device, parent) {
            return;
        }
        recordings.push(Arc::clone(&list.recording.lock().unwrap()));
    }
    let submission = QueuedSubmission { recordings, parent: Arc::clone(parent) };
    work.run(move || submission.submit());
}

struct QueuedSubmission {
    // Keep the device alive until the queued recordings have been dropped.
    recordings: Vec<Arc<Mutex<Recording>>>,
    parent: Arc<Object>,
}

impl QueuedSubmission {
    fn submit(self) -> i32 {
        let State::Device(device) = &self.parent.state else { unreachable!() };
        for recording in &self.recordings {
            if !submit_recording(&self.parent, device, recording) {
                mead_rt::log!(format_args!("D3D12 ExecuteCommandLists: invalid or unsupported command list"));
                break;
            }
        }
        0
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
    pub(super) left: u32,
    pub(super) top: u32,
    pub(super) front: u32,
    pub(super) right: u32,
    pub(super) bottom: u32,
    pub(super) back: u32,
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
    let (mip, layer) = image.desc.mip_and_layer(unsafe { mip.location.mip })?;
    if origin[2] != 0 || image.desc.samples != 1 {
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
        subresource: [1, mip, layer, 1],
        origin: [i32::try_from(ix).ok()?, i32::try_from(iy).ok()?, 0],
        extent: [w, h, 1],
    })
}

fn copy_formats_compatible(source: u32, dest: u32) -> bool {
    source == dest || matches!((source, dest), (28 | 29, 28 | 29) | (87 | 91, 87 | 91))
}

fn image_copy_region(
    source: &super::resource::Desc,
    source_subresource: u32,
    dest: &super::resource::Desc,
    dest_subresource: u32,
    [x, y, z]: [u32; 3],
    region: Option<&Box3d>,
) -> Option<host::command::TextureCopy> {
    let (source_mip, source_layer) = source.mip_and_layer(source_subresource)?;
    let (dest_mip, dest_layer) = dest.mip_and_layer(dest_subresource)?;
    if !copy_formats_compatible(source.format, dest.format) || source.samples != dest.samples
        || source.samples != 1 && (region.is_some() || x != 0 || y != 0)
        || z != 0
    {
        return None;
    }
    let source_width = ((source.width as u32) >> source_mip).max(1);
    let source_height = (source.height >> source_mip).max(1);
    let bounds = Box3d { left: 0, top: 0, front: 0, right: source_width, bottom: source_height, back: 1 };
    let region = region.unwrap_or(&bounds);
    if region.front != 0 || region.back != 1
        || region.right > source_width || region.bottom > source_height
    {
        return None;
    }
    let width = region.right.checked_sub(region.left)?;
    let height = region.bottom.checked_sub(region.top)?;
    let dest_width = ((dest.width as u32) >> dest_mip).max(1);
    let dest_height = (dest.height >> dest_mip).max(1);
    if width == 0 || height == 0 || x.checked_add(width)? > dest_width || y.checked_add(height)? > dest_height {
        return None;
    }
    Some(host::command::TextureCopy {
        source_subresource: [1, source_mip, source_layer, 1],
        source_offset: [region.left.try_into().ok()?, region.top.try_into().ok()?, 0],
        dest_subresource: [1, dest_mip, dest_layer, 1],
        dest_offset: [x.try_into().ok()?, y.try_into().ok()?, 0],
        extent: [width, height, 1],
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
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let result = (|| {
        let (dest, src) = (unsafe { dest.as_ref()? }, unsafe { src.as_ref()? });
        let device = Arc::as_ptr(&list.device);
        let output = unsafe { super::resource::from_ptr(device, dest.resource)? };
        let input = unsafe { super::resource::from_ptr(device, src.resource)? };
        if let (0, 0, Native::Image(target), Native::Image(origin)) =
            (dest.kind, src.kind, &output.native, &input.native)
        {
            let (dest_mip, source_mip) = unsafe { (dest.location.mip, src.location.mip) };
            if target.handle == origin.handle && dest_mip == source_mip {
                return None;
            }
            let region = image_copy_region(
                &input.desc, source_mip, &output.desc, dest_mip, [x, y, z],
                unsafe { source_box.as_ref() },
            )?;
            recording.native.copy_texture_regions(origin.handle, target.handle, &[region]);
            recording.resources.extend([unsafe { retain(dest.resource) }, unsafe { retain(src.resource) }]);
            return Some(());
        }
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
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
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
            if subresource != u32::MAX && subresource >= resource.desc.subresource_count() {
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
    rects: *const [i32; 4],
) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if kind != 0 {
        recording.invalid = true;
        return;
    }
    let Some(target) = (!color.is_null() && (rect_count == 0 || !rects.is_null()))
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
    let color = unsafe { color.read_unaligned() };
    let layers = [target.first_layer, target.layers];
    if rect_count == 0 {
        recording.native.clear_color_layers(image.handle, target.first_mip, &color, layers);
    } else {
        let State::Device(device) = &list.device.state else { unreachable!() };
        let size = [
            ((resource.desc.width as u32) >> target.first_mip).max(1),
            (resource.desc.height >> target.first_mip).max(1),
        ];
        let pass = host::image::vk_format(resource.desc.format)
            .zip(image.view_layers(target.first_mip, 1, [0; 4], layers, target.array))
            .and_then(|(format, view)| host::graphics::ClearPass::new(
                &device.native, format, view, size, target.layers, resource.desc.samples,
            ));
        let Some(pass) = pass else {
            recording.invalid = true;
            return;
        };
        for index in 0..rect_count as usize {
            let [left, top, right, bottom] = unsafe { rects.add(index).read_unaligned() };
            let [left, right] = [left, right].map(|x| x.clamp(0, size[0] as i32));
            let [top, bottom] = [top, bottom].map(|y| y.clamp(0, size[1] as i32));
            if left < right && top < bottom {
                let area = host::graphics::Rect {
                    offset: [left, top],
                    extent: [(right - left) as u32, (bottom - top) as u32],
                };
                pass.clear(recording.native.handle, area, &color);
            }
        }
        recording.graphics.clear_passes.push(pass);
    }
    recording.resources.push(target.resource);
}

pub(super) unsafe extern "win64" fn clear_uav_uint(
    this: *const Object, gpu: u64, cpu: u64, resource: *const Object,
    values: *const [u32; 4], rect_count: u32, rects: *const [i32; 4],
) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if !matches!(kind, 0 | 2) || values.is_null() || (rect_count != 0 && rects.is_null()) {
        recording.invalid = true;
        return;
    }
    let values = unsafe { values.read_unaligned() };
    let result = (|| {
        let heap = recording.heaps[0].as_ref()?;
        if let Some((target, offset, length, has_format)) = descriptors::clear_uav_buffer(&list.device, heap, gpu, cpu, false) {
            if Arc::as_ptr(&target) != resource || (!has_format && rect_count != 0) {
                return None;
            }
            let State::Resource(resource) = &target.state else { unreachable!() };
            let super::resource::Native::Buffer(buffer) = &resource.native else { unreachable!() };
            unsafe {
                fill_uav_buffer(&recording.native, buffer.handle, offset, length, values[0], rect_count, rects);
            }
            recording.resources.push(target);
        } else {
            let target = descriptors::clear_uav_image(&list.device, heap, gpu, cpu)?;
            if Arc::as_ptr(&target.resource) != resource {
                return None;
            }
            let rects = if rect_count == 0 { &[] } else {
                unsafe { std::slice::from_raw_parts(rects, rect_count as usize) }
            };
            clear_uav_image_uint(&list.device, &mut recording, target, values, rects)?;
        }
        Some(())
    })();
    if result.is_none() {
        recording.invalid = true;
    }
}

unsafe fn fill_uav_buffer(
    commands: &host::command::Recording, buffer: usize, offset: u64, length: u64,
    value: u32, rect_count: u32, rects: *const [i32; 4],
) {
    if rect_count == 0 {
        commands.fill_buffer(buffer, offset, length, value);
        return;
    }
    let elements = (length / 4) as i32;
    let mut filled = false;
    for index in 0..rect_count as usize {
        let [left, top, right, bottom] = unsafe { rects.add(index).read_unaligned() };
        let [left, right] = [left, right].map(|x| x.clamp(0, elements));
        if top <= 0 && bottom > 0 && left < right {
            if filled {
                commands.resource_barrier(); // Rectangles can overlap.
            }
            commands.fill_buffer(buffer, offset + left as u64 * 4, (right - left) as u64 * 4, value);
            filled = true;
        }
    }
}

fn clear_uav_image_uint(
    device: &Object, recording: &mut Recording, view: descriptors::TextureView,
    values: [u32; 4], rects: &[[i32; 4]],
) -> Option<()> {
    let State::Device(device) = &device.state else { return None };
    let State::Resource(texture) = &view.resource.state else { return None };
    let super::resource::Native::Image(image) = &texture.native else { return None };
    let (pixel, pixel_size) = host::image::uint_clear_pixel(texture.desc.format, values)?;
    let mip = view.first_mip;
    let width = ((texture.desc.width as u32) >> mip).max(1) as i32;
    let height = (texture.desc.height >> mip).max(1) as i32;
    let full = [[0, 0, width, height]];
    let rects = if rects.is_empty() { &full } else { rects };
    let rects = rects.iter().map(|&[left, top, right, bottom]| {
        [left.clamp(0, width), top.clamp(0, height), right.clamp(0, width), bottom.clamp(0, height)]
    }).filter(|&[left, top, right, bottom]| left < right && top < bottom);
    let Some(max_width) = rects.clone().map(|[left, _, right, _]| (right - left) as usize).max() else {
        return Some(());
    };
    // Reuse a coherent strip of identical texels for every destination region.
    let rows = (height as usize).min(32);
    let size = max_width * rows * pixel_size;
    let physical = host::adapters()[device.index].physical;
    let upload = host::buffer::Buffer::new(&device.native, physical, size as u64, 2).ok()?;
    let contents = unsafe { std::slice::from_raw_parts_mut(upload.mapping()?.cast::<u8>(), size) };
    for texel in contents.chunks_exact_mut(pixel_size) {
        texel.copy_from_slice(&pixel[..pixel_size]);
    }
    for [left, top, right, bottom] in rects {
        for y in (top..bottom).step_by(rows) {
            for layer in view.first_layer..view.first_layer + view.layers {
                let copy = host::command::ImageCopy {
                    offset: 0, row_length: 0, image_height: 0, subresource: [1, mip, layer, 1],
                    origin: [left, y, 0], extent: [(right - left) as u32, (bottom - y).min(rows as i32) as u32, 1],
                };
                recording.native.copy_image(upload.handle, image.handle, true, &copy);
            }
        }
    }
    recording.uploads.push(upload);
    recording.resources.push(view.resource);
    Some(())
}

pub(super) unsafe extern "win64" fn clear_uav_float(
    this: *const Object, gpu: u64, cpu: u64, resource: *const Object,
    color: *const [f32; 4], rect_count: u32, rects: *const [i32; 4],
) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if !matches!(kind, 0 | 2) || color.is_null() || (rect_count != 0 && rects.is_null()) {
        recording.invalid = true;
        return;
    }
    if let Some((target, offset, length, _)) = recording.heaps[0].as_ref().and_then(|heap| {
        descriptors::clear_uav_buffer(&list.device, heap, gpu, cpu, true)
    }) {
        if Arc::as_ptr(&target) != resource {
            recording.invalid = true;
            return;
        }
        let State::Resource(resource) = &target.state else { unreachable!() };
        let super::resource::Native::Buffer(buffer) = &resource.native else { unreachable!() };
        let value = unsafe { color.cast::<f32>().read_unaligned() };
        unsafe {
            fill_uav_buffer(&recording.native, buffer.handle, offset, length, value.to_bits(), rect_count, rects);
        }
        recording.resources.push(target);
        return;
    }
    let target = recording.heaps[0].as_ref().and_then(|heap| {
        descriptors::clear_uav_image(&list.device, heap, gpu, cpu)
    });
    let Some(target) = target.filter(|target| {
        Arc::as_ptr(&target.resource) == resource
    }) else {
        recording.invalid = true;
        return;
    };
    let State::Resource(resource) = &target.resource.state else { unreachable!() };
    let super::resource::Native::Image(image) = &resource.native else { unreachable!() };
    let color = unsafe { color.read_unaligned() };
    if rect_count == 0 {
        recording.native.clear_color_layers(
            image.handle, target.first_mip, &color, [target.first_layer, target.layers],
        );
    } else {
        let rects = unsafe { std::slice::from_raw_parts(rects, rect_count as usize) };
        if !clear_uav_float_rects(&list.device, &mut recording, resource, image, &target, &color, rects) {
            recording.invalid = true;
            return;
        }
    }
    recording.resources.push(target.resource);
}

fn clear_uav_float_rects(
    device: &Object, recording: &mut Recording, resource: &super::resource::Resource,
    image: &host::image::Image, view: &descriptors::TextureView, color: &[f32; 4], rects: &[[i32; 4]],
) -> bool {
    let State::Device(device) = &device.state else { return false };
    let mip = view.first_mip;
    let width = ((resource.desc.width as u32) >> mip).max(1) as i32;
    let height = (resource.desc.height >> mip).max(1) as i32;
    let rects = rects.iter().map(|&[left, top, right, bottom]| {
        [left.clamp(0, width), top.clamp(0, height), right.clamp(0, width), bottom.clamp(0, height)]
    }).filter(|&[left, top, right, bottom]| left < right && top < bottom);
    let [tile_width, tile_height] = rects.clone().fold([0, 0], |[w, h], [l, t, r, b]| {
        [w.max(r - l), h.max(b - t)]
    }).map(|size| size.min(256));
    if tile_width == 0 {
        return true;
    }
    let desc = super::resource::Desc {
        width: tile_width as u64, height: tile_height as u32, depth: 1, mip_levels: 1,
        flags: 8, // No shader or attachment usage on the scratch image.
        ..resource.desc
    };
    let physical = host::adapters()[device.index].physical;
    let Some(tile) = host::image::Image::new(&device.native, physical, &desc) else {
        return false;
    };
    recording.native.initialize_image(tile.handle, 1);
    recording.native.clear_color(tile.handle, 0, color);
    for [left, top, right, bottom] in rects {
        for y in (top..bottom).step_by(tile_height as usize) {
            for x in (left..right).step_by(tile_width as usize) {
                for layer in view.first_layer..view.first_layer + view.layers {
                    let copy = host::command::TextureCopy {
                        source_subresource: [1, 0, 0, 1], source_offset: [0; 3],
                        dest_subresource: [1, mip, layer, 1], dest_offset: [x, y, 0],
                        extent: [(right - x).min(tile_width) as u32, (bottom - y).min(tile_height) as u32, 1],
                    };
                    recording.native.copy_texture_regions(tile.handle, image.handle, &[copy]);
                }
            }
        }
    }
    recording.clear_images.push(tile);
    true
}

#[repr(C)]
pub(super) struct DiscardRegion {
    rect_count: u32,
    rects: *const [i32; 4],
    first_subresource: u32,
    subresource_count: u32,
}

pub(super) unsafe extern "win64" fn discard_resource(
    this: *const Object, resource: *const Object, region: *const DiscardRegion,
) {
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    let Some(target) = (unsafe { super::resource::from_ptr(Arc::as_ptr(&list.device), resource) })
        .filter(|target| kind == 0 || kind == 2 && target.desc.flags & 4 != 0)
    else {
        recording.invalid = true;
        return;
    };
    let total = target.desc.subresource_count();
    let (first, count, partial) = if region.is_null() {
        (0, total, false)
    } else {
        let region = unsafe { region.read_unaligned() };
        if region.first_subresource >= total
            || region.subresource_count > total - region.first_subresource
            || region.rect_count != 0 && (region.rects.is_null() || target.desc.dimension == 1)
        {
            recording.invalid = true;
            return;
        }
        (region.first_subresource, region.subresource_count, region.rect_count != 0)
    };
    if count == 0 {
        return;
    }
    match &target.native {
        super::resource::Native::Image(image) if !partial => {
            recording.native.discard_image(image.handle, first, count, u32::from(target.desc.mip_levels));
        }
        // A whole-mip Vulkan discard would also invalidate pixels outside
        // partial rectangles. Preserving the discarded contents is allowed.
        _ => recording.native.resource_barrier(),
    }
    recording.resources.push(unsafe { retain(resource) });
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
        if mead_rt::trace_enabled("MEAD_TRACE_D3D12") {
            unsafe { super::signature::trace_execution(signature) };
        }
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
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if !recording.closed {
        recording.graphics.topology = topology;
    }
}

pub(super) unsafe extern "win64" fn set_viewports(
    this: *const Object,
    count: u32,
    viewports: *const [f32; 6],
) {
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if !recording.closed {
        recording.graphics.viewport =
            (count == 1 && !viewports.is_null()).then(|| unsafe { viewports.read_unaligned() });
    }
}

pub(super) unsafe extern "win64" fn set_blend_factor(this: *const Object, factor: *const [f32; 4]) {
    let list = unsafe { list(this).0 };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if !recording.closed {
        recording.graphics.blend_constants = if factor.is_null() {
            [1.0; 4]
        } else {
            unsafe { factor.read_unaligned() }
        };
    }
}

pub(super) unsafe extern "win64" fn set_scissors(
    this: *const Object,
    count: u32,
    rects: *const [i32; 4],
) {
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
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
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if !recording.closed && slot == 0 && count != 0 {
        recording.graphics.vertex =
            (count == 1 && !views.is_null()).then(|| unsafe { views.read_unaligned() });
    }
}

pub(super) unsafe extern "win64" fn set_indices(this: *const Object, view: *const IndexView) {
    let active = unsafe { list(this).0 }.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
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
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if !recording.closed {
        recording.graphics.target = (count == 1 && !targets.is_null() && depth.is_null())
            .then(|| {
                descriptors::render_target_view(&list.device, unsafe { targets.read_unaligned() })
            })
            .flatten();
    }
}

pub(super) unsafe extern "win64" fn draw(
    this: *const Object,
    count: u32,
    instances: u32,
    first: u32,
    first_instance: u32,
) {
    unsafe { draw_internal(this, count, instances, first, None, first_instance) }
}

pub(super) unsafe extern "win64" fn draw_indexed(
    this: *const Object,
    count: u32,
    instances: u32,
    first: u32,
    base: i32,
    first_instance: u32,
) {
    unsafe { draw_internal(this, count, instances, first, Some(base), first_instance) }
}

unsafe fn draw_internal(
    this: *const Object,
    count: u32,
    instances: u32,
    first: u32,
    base: Option<i32>,
    first_instance: u32,
) {
    if count == 0 || instances == 0 {
        return;
    }
    let (list, kind) = unsafe { list(this) };
    let active = list.recording.lock().unwrap();
    let mut recording = active.lock().unwrap();
    if recording.closed {
        return;
    }
    if kind != 0
        || record_draw(list, &mut recording, count, instances, first, base, first_instance).is_none()
    {
        super::trace!(format_args!("D3D12 draw rejected by graphics recording"));
        recording.invalid = true;
    }
}

fn record_draw(
    list: &List,
    recording: &mut Recording,
    count: u32,
    instances: u32,
    first: u32,
    base: Option<i32>,
    first_instance: u32,
) -> Option<()> {
    let pipeline_object = Arc::clone(recording.pipeline.as_ref()?);
    let State::GraphicsPipeline(pipeline) = &pipeline_object.state else {
        return None;
    };
    let graphics = &mut recording.graphics;
    let native = match graphics.topology {
        4 => &pipeline.triangles,
        5 => &pipeline.strip,
        _ => return None,
    };
    if !Arc::ptr_eq(&pipeline.root, recording.roots[0].as_ref()?)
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
    if texture.desc.format != pipeline.format || texture.desc.samples != pipeline.samples {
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
    if vertices.stride != pipeline.stride || vertices.size < vertices.stride {
        return None;
    }
    let (vertex_object, vertex_offset) =
        super::resource::resolve(&list.device, vertices.address, u64::from(vertices.size))?;
    let State::Resource(vertex_buffer) = &vertex_object.state else {
        return None;
    };
    let super::resource::Native::Buffer(vertex_buffer) = &vertex_buffer.native else {
        return None;
    };
    let (indices, index_object) = if let Some(base) = base {
        let indices = graphics.index?;
        let (index_type, index_bytes) = match indices.format {
            57 => (0, 2), // R16_UINT
            42 => (1, 4), // R32_UINT
            _ => return None,
        };
        if graphics.topology == 5 && pipeline.strip_cut != 0
            && pipeline.strip_cut != index_type + 1
        {
            return None;
        }
        if indices.address % u64::from(index_bytes) != 0
            || first.checked_add(count)?.checked_mul(index_bytes)? > indices.size
        {
            return None;
        }
        let (object, offset) =
            super::resource::resolve(&list.device, indices.address, u64::from(indices.size))?;
        let State::Resource(buffer) = &object.state else {
            return None;
        };
        let super::resource::Native::Buffer(buffer) = &buffer.native else {
            return None;
        };
        let binding = (buffer.handle, offset, index_type, base);
        (Some(binding), Some(object))
    } else {
        if !vertex_range_fits(first, count, vertices.stride, vertices.size) {
            return None;
        }
        (None, None)
    };
    let key = (
        Arc::as_ptr(&pipeline_object) as usize,
        Arc::as_ptr(&target.resource) as usize,
        target.first_mip,
        graphics.topology,
        [target.first_layer, target.layers],
        target.array,
    );
    let frame = match graphics.framebuffers.entry(key) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            let view = image.view_layers(
                target.first_mip, 1, [0; 4], [target.first_layer, target.layers], target.array,
            )?;
            entry.insert(native.framebuffer(view, size, target.layers)?)
        }
    };
    native.draw(
        recording.native.handle,
        frame,
        &host::graphics::Draw {
            viewport,
            scissor: host::graphics::Rect {
                offset: [left, top],
                extent: [(right - left) as u32, (bottom - top) as u32],
            },
            blend_constants: graphics.blend_constants,
            vertices: (vertex_buffer.handle, vertex_offset),
            indices,
            count,
            instances,
            first,
            first_instance,
        },
    );
    recording
        .resources
        .extend([Arc::clone(&target.resource), vertex_object, pipeline_object]);
    recording.resources.extend(index_object);
    Some(())
}

fn vertex_range_fits(first: u32, count: u32, stride: u32, size: u32) -> bool {
    first
        .checked_add(count)
        .and_then(|end| end.checked_mul(stride))
        .is_some_and(|end| end <= size)
}

#[cfg(test)]
mod tests {
    use super::vertex_range_fits;

    #[test]
    fn direct_draw_checks_the_entire_vertex_range() {
        assert!(vertex_range_fits(2, 3, 20, 100));
        assert!(!vertex_range_fits(2, 3, 20, 99));
        assert!(!vertex_range_fits(u32::MAX, 1, 20, 100));
        assert!(!vertex_range_fits(0, u32::MAX, 20, u32::MAX));
    }
}

#[cfg(test)]
mod blend_tests {
    use super::*;

    // Vertex shader copies a float4 vertex to Position. Fragment shader writes
    // opaque red. Neither shader uses descriptors.
    fn test_render_shader(fragment: bool) -> Vec<u32> {
        use super::super::indirect_shader::Module;
        let mut module = Module { words: vec![0x0723_0203, 0x10000, 0, 15, 0], next_id: 15 };
        module.emit(17, &[1]); // Shader capability
        module.emit(14, &[0, 1]); // Logical, GLSL450
        if fragment {
            module.emit(15, &[4, 1, 0x6e69_616d, 0, 8]); // Fragment main
            module.emit(16, &[1, 7]); // OriginUpperLeft
            module.emit(71, &[8, 30, 0]); // Output location
        } else {
            module.emit(15, &[0, 1, 0x6e69_616d, 0, 7, 8]); // Vertex main
            module.emit(71, &[7, 30, 0]); // Input location
            module.emit(71, &[8, 11, 0]); // BuiltIn Position
        }
        module.emit(19, &[2]); // void
        module.emit(33, &[3, 2]); // void()
        module.emit(22, &[4, 32]); // float
        module.emit(23, &[5, 4, 4]); // float4
        module.emit(32, &[6, 3, 5]); // output pointer
        if fragment {
            module.emit(43, &[4, 10, 1.0f32.to_bits()]);
            module.emit(43, &[4, 11, 0]);
            module.emit(44, &[5, 12, 10, 11, 11, 10]);
        } else {
            module.emit(32, &[9, 1, 5]); // input pointer
            module.emit(59, &[9, 7, 1]);
        }
        module.emit(59, &[6, 8, 3]);
        module.emit(54, &[2, 1, 0, 3]);
        module.emit(248, &[13]);
        if !fragment {
            module.emit(61, &[5, 12, 7]);
        }
        module.emit(62, &[8, 12]);
        module.emit(253, &[]);
        module.emit(56, &[]);
        module.words
    }

    #[test]
    fn draws_to_distinct_array_slices_of_one_render_target() {
        use super::super::{graphics, release, resource, root};
        unsafe {
            let mut device = ptr::null();
            let status = super::super::D3D12CreateDevice(ptr::null(), 0xb000, &super::super::DEVICE, &mut device);
            if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(status, 0);
            let State::Device(state) = &(*device).state else { unreachable!() };
            let serialized = root::serialize(&[], 0);
            let mut signature = ptr::null();
            assert_eq!(root::create(device, 0, serialized.as_ptr(), serialized.len(), &UNKNOWN, &mut signature), 0);
            let State::RootSignature(root) = &(*signature).state else { unreachable!() };
            let config = host::graphics::Config {
                layout: root.native.handle(), format: 37, // VK_FORMAT_R8G8B8A8_UNORM
                samples: 1,
                vertex: &test_render_shader(false), fragment: &test_render_shader(true),
                attributes: &[[0, 0, 109, 0]], // VK_FORMAT_R32G32B32A32_SFLOAT
                stride: 16, blend: [0, 1, 0, 0, 1, 0, 0, 15],
                topology: 3, primitive_restart: false, cull: 0, front: 0, sample_mask: u32::MAX,
            };
            let native = || host::graphics::Pipeline::new(&state.native, &config, 0).unwrap();
            let pipeline = Object::new_ptr(State::GraphicsPipeline(graphics::Pipeline {
                cache: None, triangles: native(), strip: native(), strip_cut: 0,
                root: retain(signature), format: 28, samples: 1, stride: 16, tables: [0; 3],
            }));
            let properties = resource::HeapProperties {
                kind: 4, cpu_page: 3, memory_pool: 1, creation_node: 1, visible_nodes: 1,
            };
            let texture_desc = resource::Desc {
                dimension: 3, alignment: 0, width: 2, height: 2, depth: 2, mip_levels: 2,
                format: 28, samples: 1, sample_quality: 0, layout: 0, flags: 1,
            };
            let mut texture = ptr::null();
            assert_eq!(resource::committed(device, &properties, 0, &texture_desc, 0, ptr::null(), &UNKNOWN, &mut texture), 0);
            let mut vertex = ptr::null();
            let vertex_desc = resource::Desc {
                dimension: 1, width: 48, height: 1, depth: 1, mip_levels: 1, format: 0, layout: 1, flags: 0,
                ..texture_desc
            };
            let upload = resource::HeapProperties { kind: 2, cpu_page: 0, memory_pool: 0, ..properties };
            assert_eq!(resource::committed(device, &upload, 0, &vertex_desc, 0xac3, ptr::null(), &UNKNOWN, &mut vertex), 0);
            let vertices = [[-1.0f32, -1.0, 0.0, 1.0], [3.0, -1.0, 0.0, 1.0], [-1.0, 3.0, 0.0, 1.0]];
            let mut mapped = ptr::null_mut();
            assert_eq!(resource::map(vertex, 0, ptr::null(), &mut mapped), 0);
            ptr::copy_nonoverlapping(vertices.as_ptr(), mapped.cast(), 3);
            let mut heap = ptr::null();
            assert_eq!(descriptors::create_heap(device, [2u32, 2, 0, 0].as_ptr().cast(), &UNKNOWN, &mut heap), 0);
            let mut base = 0;
            descriptors::cpu_start(heap, &mut base);
            let stride = u64::from(descriptors::increment(device, 2));
            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(create_allocator(device, 0, &UNKNOWN, &mut allocator), 0);
            assert_eq!(create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut list), 0);
            set_pipeline(list, pipeline);
            graphics_root(list, signature);
            // The test pipeline reads no descriptors.
            {
                let active = super::list(list).0.recording.lock().unwrap();
                active.lock().unwrap().graphics.tables[0] = true;
            }
            set_topology(list, 4);
            set_viewports(list, 1, &[0.0, 0.0, 2.0, 2.0, 0.0, 1.0]);
            set_vertices(list, 0, 1, &VertexView { address: resource::address(vertex), size: 48, stride: 16 });
            let mut query_heap = ptr::null();
            let mut extended_heap = ptr::null();
            let mut statistics = ptr::null();
            if state.native.pipeline_statistics {
                assert_eq!(super::super::query_heap::create(
                    device, [2u32, 1, 0].as_ptr().cast(), &UNKNOWN, &mut query_heap,
                ), 0);
                assert_eq!(super::super::query_heap::create(
                    device, [7u32, 1, 0].as_ptr().cast(), &UNKNOWN, &mut extended_heap,
                ), 0);
                let readback = resource::HeapProperties { kind: 3, ..upload };
                let desc = resource::Desc { width: 88 + 112, ..vertex_desc };
                assert_eq!(resource::committed(
                    device, &readback, 0, &desc, 0x400, ptr::null(), &UNKNOWN, &mut statistics,
                ), 0);
                let mut mapped = ptr::null_mut();
                assert_eq!(resource::map(statistics, 0, ptr::null(), &mut mapped), 0);
                mapped.cast::<u8>().write_bytes(0xff, 200);
                begin_query(list, query_heap, 3, 0);
            }
            for layer in 0..2u32 {
                let handle = base + u64::from(layer) * stride;
                let rtv = [28u32, 5, 0, layer, 1, 0];
                descriptors::render_target(device, texture as usize, rtv.as_ptr().cast(), handle);
                set_targets(list, 1, &handle, 0, ptr::null());
                set_scissors(list, 1, &[layer as i32, 0, layer as i32 + 1, 2]);
                draw(list, 3, 1, 0, 0);
            }
            if !query_heap.is_null() {
                end_query(list, query_heap, 3, 0);
                resolve_query_data(list, query_heap, 3, 0, 1, statistics, 0);
                begin_query(list, extended_heap, 10, 0);
                draw(list, 3, 1, 0, 0);
                end_query(list, extended_heap, 10, 0);
                resolve_query_data(list, extended_heap, 10, 0, 1, statistics, 88);
            }
            assert_eq!(close(list), 0);
            assert!(submit(&*device, &*list));
            if !query_heap.is_null() {
                let mut mapped = ptr::null_mut();
                assert_eq!(resource::map(statistics, 0, ptr::null(), &mut mapped), 0);
                let counters = mapped.cast::<[u64; 11]>().read();
                assert_eq!(&counters[..3], &[6, 2, 6]);
                assert!(counters[7] > 0);
                assert_eq!(counters[10], 0);
                let extended = mapped.cast::<u64>().add(11).cast::<[u64; 14]>().read();
                assert_eq!(&extended[..3], &[3, 1, 3]);
                assert_eq!(&extended[11..], &[0; 3]);
                release(statistics);
                release(query_heap);
                release(extended_heap);
            }
            let mut pixels = [0u32; 4];
            for (layer, expected) in [[0xff0000ff, 0, 0xff0000ff, 0], [0, 0xff0000ff, 0, 0xff0000ff]].into_iter().enumerate() {
                assert_eq!(resource::read_subresource(texture, pixels.as_mut_ptr().cast(), 8, 0, layer as u32 * 2, ptr::null()), 0);
                assert_eq!(pixels, expected);
            }
            assert_eq!(reset(list, allocator, 0), 0);
            // Discard mip 1 of slice 0 and mip 0 of slice 1. The first mip of
            // slice 0 must survive, regardless of what happens to discarded pixels.
            let region = DiscardRegion {
                rect_count: 0, rects: ptr::null(), first_subresource: 1, subresource_count: 2,
            };
            discard_resource(list, texture, &region);
            assert_eq!(close(list), 0);
            assert!(submit(&*device, &*list));
            assert_eq!(resource::read_subresource(texture, pixels.as_mut_ptr().cast(), 8, 0, 0, ptr::null()), 0);
            assert_eq!(pixels, [0xff0000ff, 0, 0xff0000ff, 0]);
            for object in [list, allocator, heap, vertex, texture, pipeline, signature, device] {
                release(object);
            }
        }
    }

    #[test]
    fn command_list2_immediate_writes_reach_vulkan_buffer() {
        use super::super::{release, resource};
        unsafe {
            let mut device = ptr::null();
            let status = super::super::D3D12CreateDevice(ptr::null(), 0xb000, &super::super::DEVICE, &mut device);
            if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(status, 0);
            let properties = resource::HeapProperties {
                kind: 3, cpu_page: 0, memory_pool: 0, creation_node: 1, visible_nodes: 1,
            };
            let desc = resource::Desc {
                dimension: 1, alignment: 0, width: 16, height: 1, depth: 1, mip_levels: 1,
                format: 0, samples: 1, sample_quality: 0, layout: 1, flags: 0,
            };
            let mut buffer = ptr::null();
            assert_eq!(resource::committed(device, &properties, 0, &desc, 0x400, ptr::null(), &UNKNOWN, &mut buffer), 0);
            let mut allocator = ptr::null();
            let mut command = ptr::null();
            assert_eq!(create_allocator(device, 0, &UNKNOWN, &mut allocator), 0);
            assert_eq!(create_list(device, 0, 0, allocator, 0, &GRAPHICS_LIST2, &mut command), 0);
            let address = resource::address(buffer);
            let table = super::super::command_list_vtable();
            let write: unsafe extern "win64" fn(*const Object, u32, *const ImmediateWrite, *const u32) =
                std::mem::transmute(table[66]);
            let parameters = [
                ImmediateWrite { destination: address + 4, value: 0x1122_3344 },
                ImmediateWrite { destination: address + 12, value: 0xcafe_5678 },
            ];
            write(command, 2, parameters.as_ptr(), ptr::null());
            assert_eq!(close(command), 0);
            assert!(submit(&*device, &*command));
            let mut data = ptr::null_mut();
            assert_eq!(resource::map(buffer, 0, ptr::null(), &mut data), 0);
            assert_eq!(data.cast::<u32>().add(1).read(), parameters[0].value);
            assert_eq!(data.cast::<u32>().add(3).read(), parameters[1].value);
            let State::Device(state) = &(*device).state else { unreachable!() };
            let mut options = [0u32; 5];
            assert_eq!(super::super::device_check_feature(device, 21, options.as_mut_ptr().cast(), 20), 0);
            assert_eq!(options[2], if state.native.write_buffer_marker.is_some() { 0xd } else { 0 });
            assert_eq!(reset(command, allocator, 0), 0);
            let markers = [
                ImmediateWrite { destination: address, value: 0x139a_2001 },
                ImmediateWrite { destination: address + 8, value: 0x139a_2002 },
            ];
            write(command, 2, markers.as_ptr(), [1u32, 2].as_ptr());
            if options[2] != 0 {
                assert_eq!(close(command), 0);
                assert!(submit(&*device, &*command));
                assert_eq!(data.cast::<u32>().read(), markers[0].value);
                assert_eq!(data.cast::<u32>().add(2).read(), markers[1].value);
            } else {
                assert_ne!(close(command), 0);
            }
            for object in [command, allocator, buffer, device] {
                release(object);
            }
        }
    }

    #[test]
    fn output_merger_blend_factor_defaults_and_resets() {
        unsafe {
            let mut device = ptr::null();
            let result = super::super::D3D12CreateDevice(
                ptr::null(), 0xb000, &UNKNOWN, &mut device,
            );
            if result != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(result, 0);
            let mut allocator = ptr::null();
            let mut command = ptr::null();
            assert_eq!(create_allocator(device, 0, &UNKNOWN, &mut allocator), 0);
            assert_eq!(create_list(device, 0, 0, allocator, 0, &UNKNOWN, &mut command), 0);
            let set: unsafe extern "win64" fn(*const Object, *const [f32; 4]) =
                std::mem::transmute(super::super::command_list_vtable()[23]);
            let clear: unsafe extern "win64" fn(*const Object, *const Object) =
                std::mem::transmute(super::super::command_list_vtable()[11]);
            let current = || list(command).0.recording.lock().unwrap().lock().unwrap().graphics.blend_constants;
            let factor = [0.25, 0.5, 0.75, 1.0];
            assert_eq!(current(), [1.0; 4]);
            set(command, &factor);
            assert_eq!(current(), factor);
            set(command, ptr::null());
            assert_eq!(current(), [1.0; 4]);
            set(command, &factor);
            set_topology(command, 4);
            clear(command, ptr::null());
            assert_eq!(current(), [0.0; 4]);
            assert_eq!(list(command).0.recording.lock().unwrap().lock().unwrap().graphics.topology, 0);
            assert_eq!(close(command), 0);
            assert_eq!(reset(command, allocator, 0), 0);
            assert_eq!(current(), [1.0; 4]);
            assert_eq!(super::super::release(command), 0);
            assert_eq!(super::super::release(allocator), 0);
            assert_eq!(super::super::release(device), 0);
        }
    }
}
