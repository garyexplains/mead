//! Vulkan descriptor set layouts and their owning pipeline layout.
use super::{Device, Handle};
use crate::d3d12::{
    descriptors::{GpuDescriptor, GpuRange},
    root::{allowed_stages, StaticSampler, Table},
    Object, State,
};
use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::c_void,
    ptr,
    sync::{Arc, OnceLock},
};

struct Api {
    create_set: unsafe extern "C" fn(Handle, *const SetInfo, *const c_void, *mut Handle) -> i32,
    destroy_set: unsafe extern "C" fn(Handle, Handle, *const c_void),
    create_pipeline:
        unsafe extern "C" fn(Handle, *const PipelineInfo, *const c_void, *mut Handle) -> i32,
    destroy_pipeline: unsafe extern "C" fn(Handle, Handle, *const c_void),
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let library = HostLibrary::load("libvulkan.so.1")?;
        unsafe {
            Some(Api {
                create_set: std::mem::transmute(library.symbol("vkCreateDescriptorSetLayout")?),
                destroy_set: std::mem::transmute(library.symbol("vkDestroyDescriptorSetLayout")?),
                create_pipeline: std::mem::transmute(library.symbol("vkCreatePipelineLayout")?),
                destroy_pipeline: std::mem::transmute(library.symbol("vkDestroyPipelineLayout")?),
            })
        }
    })
    .as_ref()
}

#[repr(C)]
struct Binding {
    binding: u32,
    descriptor_type: u32,
    count: u32,
    stages: u32,
    immutable_samplers: *const Handle,
}

#[repr(C)]
struct SetInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    count: u32,
    bindings: *const Binding,
}

#[repr(C)]
struct PipelineInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    set_count: u32,
    set_layouts: *const Handle,
    push_constants_count: u32,
    push_constants: *const c_void,
}

#[repr(C)]
struct PushConstants {
    stages: u32,
    offset: u32,
    size: u32,
}

pub(in crate::d3d12) struct Layout {
    api: &'static Api,
    device: Handle,
    pipeline: Handle,
    sets: Vec<Handle>,
    mapping: Vec<Option<usize>>,
    root_storage: Vec<bool>,
    constant_offsets: Vec<Option<(u32, u32)>>,
    indexed: bool,
    push_stages: u32,
    static_pool: Handle,
    static_set: Handle,
    static_samplers: Vec<Handle>,
}

const MUTABLE: u32 = 1_000_351_000;
const UPDATE_AFTER_BIND: u32 = 0x2;

#[repr(C)]
struct TypeList {
    count: u32,
    types: *const u32,
}

impl TypeList {
    fn new(types: &[u32]) -> Self {
        Self {
            count: types.len() as u32,
            types: types.as_ptr(),
        }
    }
}

#[repr(C)]
struct MutableTypes {
    kind: u32,
    next: *const c_void,
    count: u32,
    lists: *const TypeList,
}

impl MutableTypes {
    fn new(lists: &[TypeList]) -> Self {
        Self {
            kind: 1_000_351_002,
            next: ptr::null(),
            count: lists.len() as u32,
            lists: lists.as_ptr(),
        }
    }
}

#[repr(C)]
struct BindingFlags {
    kind: u32,
    next: *const c_void,
    count: u32,
    flags: *const u32,
}

fn descriptor_type(range_kind: u32) -> u32 {
    match range_kind {
        0 => 2, // VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE
        1 => 3, // VK_DESCRIPTOR_TYPE_STORAGE_IMAGE
        2 => 6, // VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER
        3 => 0, // VK_DESCRIPTOR_TYPE_SAMPLER
        _ => unreachable!(),
    }
}

impl Layout {
    pub(in crate::d3d12) fn new(device: &Device, tables: &[Table], samplers: &[StaticSampler], root_flags: u32) -> Option<Self> {
        let api = api()?;
        let indexed = device.indexing.is_some();
        if tables
            .iter()
            .filter(|table| table.constants.is_none())
            .count() + usize::from(!samplers.is_empty())
            > 4
        {
            return None;
        }
        let usage = |stages: u32| {
            let mut counts = [0u32; 5];
            for table in tables
                .iter()
                .filter(|table| layout_stages(root_flags, table.visibility) & stages != 0)
            {
                for range in &table.ranges {
                    counts[range.kind as usize] =
                        counts[range.kind as usize].saturating_add(range.count);
                    if (indexed || table.root_buffer_kind().is_some()) && range.kind < 2 {
                        counts[4] = counts[4].saturating_add(range.count);
                    }
                }
            }
            counts[3] += samplers.iter().filter(|sampler| layout_stages(root_flags, sampler[12]) & stages != 0).count() as u32;
            counts
        };
        let fits = |counts: [u32; 5], limits: [u32; 5]| {
            counts
                .into_iter()
                .zip(limits)
                .all(|(count, limit)| count <= limit)
        };
        if let Some(limits) = device.indexing {
            let totals = usage(u32::MAX);
            if !fits(totals, limits.per_pipeline)
                || totals[..4]
                    .iter()
                    .map(|&count| u64::from(count))
                    .sum::<u64>()
                    > u64::from(limits.pools_total)
            {
                return None;
            }
            for bit in 0..6 {
                let stage = usage(1 << bit);
                if !fits(stage, limits.per_stage)
                    || stage[..4]
                        .iter()
                        .map(|&count| u64::from(count))
                        .sum::<u64>()
                        > u64::from(limits.stage_total)
                {
                    return None;
                }
            }
        } else {
            for bit in 0..6 {
                if !fits(usage(1 << bit), [16, 4, 12, 16, 4]) {
                    return None;
                }
            }
        }
        let mut layout = Self {
            api,
            device: device.handle,
            pipeline: 0,
            sets: Vec::new(),
            mapping: Vec::new(),
            root_storage: Vec::new(),
            constant_offsets: Vec::new(),
            indexed,
            push_stages: 0,
            static_pool: 0,
            static_set: 0,
            static_samplers: Vec::new(),
        };
        let mut size = 0;
        let mut stages = 0;
        for table in tables {
            let root_storage = matches!(table.root_buffer_kind(), Some(0 | 1));
            let indexed = indexed && !root_storage;
            layout.root_storage.push(root_storage);
            if let Some([_, _, count]) = table.constants {
                layout.mapping.push(None);
                layout.constant_offsets.push(Some((size, count)));
                size += count * 4;
                stages |= layout_stages(root_flags, table.visibility);
                continue;
            }
            layout.mapping.push(Some(layout.sets.len()));
            layout.constant_offsets.push(None);
            let bindings: Vec<_> = table
                .ranges
                .iter()
                .enumerate()
                .map(|(index, range)| Binding {
                    binding: index as u32,
                    descriptor_type: if root_storage {
                        7 // VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                    } else if indexed && range.kind < 2 {
                        MUTABLE
                    } else {
                        descriptor_type(range.kind)
                    },
                    count: range.count,
                    stages: layout_stages(root_flags, table.visibility),
                    immutable_samplers: ptr::null(),
                })
                .collect();
            let types: Vec<_> = table
                .ranges
                .iter()
                .map(|range| {
                    TypeList::new(match range.kind {
                        0 => &[2, 7],
                        1 => &[3, 7],
                        _ => &[],
                    })
                })
                .collect();
            let mutable = MutableTypes::new(&types);
            let flags = vec![0x5; bindings.len()]; // UPDATE_AFTER_BIND | PARTIALLY_BOUND
            let binding_flags = BindingFlags {
                kind: 1_000_161_000,
                next: (&mutable as *const MutableTypes).cast(),
                count: flags.len() as u32,
                flags: flags.as_ptr(),
            };
            let info = SetInfo {
                kind: 32,
                next: if indexed {
                    (&binding_flags as *const BindingFlags).cast()
                } else {
                    ptr::null()
                },
                flags: if indexed { UPDATE_AFTER_BIND } else { 0 },
                count: bindings.len() as u32,
                bindings: bindings.as_ptr(),
            };
            let mut set = 0;
            if unsafe { (api.create_set)(device.handle, &info, ptr::null(), &mut set) } != 0 {
                return None;
            }
            layout.sets.push(set);
        }
        if !samplers.is_empty() {
            layout.create_static_set(samplers, root_flags)?;
        }
        // The Vulkan 1.0 minimum push-constant storage is 128 bytes.
        if size > 128 {
            return None;
        }
        let push = PushConstants {
            stages,
            offset: 0,
            size,
        };
        layout.push_stages = stages;
        let info = PipelineInfo {
            kind: 30,
            next: ptr::null(),
            flags: 0,
            set_count: layout.sets.len() as u32,
            set_layouts: layout.sets.as_ptr(),
            push_constants_count: u32::from(size != 0),
            push_constants: if size == 0 {
                ptr::null()
            } else {
                (&push as *const PushConstants).cast()
            },
        };
        let mut pipeline = 0;
        if unsafe { (api.create_pipeline)(device.handle, &info, ptr::null(), &mut pipeline) } != 0 {
            return None;
        }
        layout.pipeline = pipeline;
        Some(layout)
    }

    fn create_static_set(&mut self, samplers: &[StaticSampler], root_flags: u32) -> Option<()> {
        let api = bindings()?;
        for sampler in samplers {
            let [filter, u, v, w, bias, anisotropy, comparison, border, min_lod, max_lod, ..] = *sampler;
            let color = match border {
                0 => [0.0f32; 4],
                1 => [0., 0., 0., 1.],
                2 => [1.; 4],
                _ => return None,
            }.map(f32::to_bits);
            let info = sampler_info([
                filter, u, v, w, bias, anisotropy, comparison, color[0], color[1],
                color[2], color[3], min_lod, max_lod,
            ])?;
            let mut handle = 0;
            if unsafe { (api.create_sampler)(self.device, &info, ptr::null(), &mut handle) } != 0 {
                return None;
            }
            self.static_samplers.push(handle);
        }
        let bindings: Vec<_> = samplers.iter().zip(&self.static_samplers).enumerate()
            .map(|(index, (sampler, handle))| Binding {
                binding: index as u32, descriptor_type: 0, count: 1,
                stages: layout_stages(root_flags, sampler[12]), immutable_samplers: handle,
            }).collect();
        let info = SetInfo {
            kind: 32, next: ptr::null(), flags: 0,
            count: bindings.len() as u32, bindings: bindings.as_ptr(),
        };
        let mut layout = 0;
        if unsafe { (self.api.create_set)(self.device, &info, ptr::null(), &mut layout) } != 0 {
            return None;
        }
        self.sets.push(layout);
        let size = [0, samplers.len() as u32];
        let pool = PoolInfo {
            kind: 33, next: ptr::null(), flags: 0, max_sets: 1, count: 1, sizes: &size,
        };
        if unsafe { (api.create_pool)(self.device, &pool, ptr::null(), &mut self.static_pool) } != 0 {
            return None;
        }
        let info = AllocateInfo {
            kind: 34, next: ptr::null(), pool: self.static_pool, count: 1, layouts: &layout,
        };
        if unsafe { (api.allocate)(self.device, &info, &mut self.static_set) } != 0 {
            return None;
        }
        Some(())
    }

    pub(in crate::d3d12) fn bind_static_samplers(&self, command: Handle, compute: bool) -> bool {
        if self.static_set == 0 {
            return false;
        }
        unsafe {
            (bindings().unwrap().bind)(
                command, u32::from(compute), self.pipeline, self.sets.len() as u32 - 1,
                1, &self.static_set, 0, ptr::null(),
            );
        }
        true
    }

}

impl Drop for Layout {
    fn drop(&mut self) {
        unsafe {
            if self.pipeline != 0 {
                (self.api.destroy_pipeline)(self.device, self.pipeline, ptr::null());
            }
            if self.static_pool != 0 {
                (bindings().unwrap().destroy_pool)(self.device, self.static_pool, ptr::null());
            }
            for set in self.sets.drain(..) {
                (self.api.destroy_set)(self.device, set, ptr::null());
            }
            for sampler in self.static_samplers.drain(..) {
                (bindings().unwrap().destroy_sampler)(self.device, sampler, ptr::null());
            }
        }
    }
}

fn layout_stages(root_flags: u32, visibility: u32) -> u32 {
    let stages = allowed_stages(root_flags, visibility);
    if stages == 0 {
        // Keep a valid layout for an unused parameter. Shader lookup still
        // excludes it from every stage denied by the D3D12 signature.
        allowed_stages(0, visibility)
    } else {
        stages
    }
}

#[repr(C)]
struct SamplerInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    mag: u32,
    min: u32,
    mip: u32,
    address: [u32; 3],
    bias: f32,
    anisotropy: u32,
    max_anisotropy: f32,
    compare: u32,
    compare_op: u32,
    min_lod: f32,
    max_lod: f32,
    border: u32,
    unnormalized: u32,
}

#[repr(C)]
struct PoolInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    max_sets: u32,
    count: u32,
    sizes: *const [u32; 2],
}

#[repr(C)]
struct AllocateInfo {
    kind: u32,
    next: *const c_void,
    pool: Handle,
    count: u32,
    layouts: *const Handle,
}

#[repr(C)]
struct ImageInfo {
    sampler: Handle,
    view: Handle,
    layout: u32,
}

#[repr(C)]
struct Write {
    kind: u32,
    next: *const c_void,
    set: Handle,
    binding: u32,
    array_element: u32,
    count: u32,
    descriptor_type: u32,
    images: *const ImageInfo,
    buffers: *const BufferInfo,
    views: *const c_void,
}

#[repr(C)]
struct BufferInfo {
    buffer: Handle,
    offset: u64,
    range: u64,
}

struct BindingApi {
    create_sampler:
        unsafe extern "C" fn(Handle, *const SamplerInfo, *const c_void, *mut Handle) -> i32,
    destroy_sampler: unsafe extern "C" fn(Handle, Handle, *const c_void),
    create_pool: unsafe extern "C" fn(Handle, *const PoolInfo, *const c_void, *mut Handle) -> i32,
    destroy_pool: unsafe extern "C" fn(Handle, Handle, *const c_void),
    allocate: unsafe extern "C" fn(Handle, *const AllocateInfo, *mut Handle) -> i32,
    update: unsafe extern "C" fn(Handle, u32, *const Write, u32, *const c_void),
    bind: unsafe extern "C" fn(Handle, u32, Handle, u32, u32, *const Handle, u32, *const u32),
    push: unsafe extern "C" fn(Handle, Handle, u32, u32, u32, *const u32),
}

fn bindings() -> Option<&'static BindingApi> {
    static API: OnceLock<Option<BindingApi>> = OnceLock::new();
    API.get_or_init(|| {
        let library = HostLibrary::load("libvulkan.so.1")?;
        macro_rules! load {
            ($name:literal) => {
                unsafe { std::mem::transmute(library.symbol($name)?) }
            };
        }
        Some(BindingApi {
            create_sampler: load!("vkCreateSampler"),
            destroy_sampler: load!("vkDestroySampler"),
            create_pool: load!("vkCreateDescriptorPool"),
            destroy_pool: load!("vkDestroyDescriptorPool"),
            allocate: load!("vkAllocateDescriptorSets"),
            update: load!("vkUpdateDescriptorSets"),
            bind: load!("vkCmdBindDescriptorSets"),
            push: load!("vkCmdPushConstants"),
        })
    })
    .as_ref()
}

pub(in crate::d3d12) struct BoundTable {
    api: &'static BindingApi,
    device: Handle,
    pool: Handle,
    set: Handle,
    samplers: Vec<Handle>,
    views: Vec<super::image::ImageView>,
    resources: Vec<Arc<Object>>,
}

fn sampler_info(words: [u32; 13]) -> Option<SamplerInfo> {
    let [filter, u, v, w, bias, _, comparison, r, g, b, a, min_lod, max_lod] = words;
    // Point/linear modes and optional comparison. Anisotropy and min/max
    // reduction require Vulkan device features this backend does not enable.
    if filter & !0x95 != 0 {
        return None;
    }
    let address = |mode| match mode {
        1..=4 => Some(mode - 1),
        _ => None,
    };
    let border = if [u, v, w].contains(&4) {
        match [r, g, b, a].map(f32::from_bits) {
            [0.0, 0.0, 0.0, 0.0] => 0,
            [0.0, 0.0, 0.0, 1.0] => 2,
            [1.0, 1.0, 1.0, 1.0] => 4,
            _ => return None,
        }
    } else {
        0
    };
    let [bias, min_lod, max_lod] = [bias, min_lod, max_lod].map(f32::from_bits);
    if !bias.is_finite()
        || bias.abs() > 2.0
        || !min_lod.is_finite()
        || !max_lod.is_finite()
        || min_lod > max_lod
        || filter & 0x80 != 0 && !(1..=8).contains(&comparison)
    {
        return None;
    }
    Some(SamplerInfo {
        kind: 31,
        next: ptr::null(),
        flags: 0,
        mag: (filter >> 2) & 1,
        min: (filter >> 4) & 1,
        mip: filter & 1,
        address: [address(u)?, address(v)?, address(w)?],
        bias,
        anisotropy: 0,
        max_anisotropy: 1.0,
        compare: u32::from(filter & 0x80 != 0),
        compare_op: comparison.saturating_sub(1).min(7),
        min_lod,
        max_lod,
        border,
        unnormalized: 0,
    })
}

impl Layout {
    pub(in crate::d3d12) fn push(
        &self,
        command: Handle,
        root_index: u32,
        first: u32,
        words: &[u32],
    ) -> Option<()> {
        let (offset, count) = (*self.constant_offsets.get(root_index as usize)?)?;
        if first.checked_add(words.len() as u32)? > count {
            return None;
        }
        if !words.is_empty() {
            unsafe {
                (bindings()?.push)(
                    command,
                    self.pipeline,
                    self.push_stages,
                    offset + first * 4,
                    (words.len() * 4) as u32,
                    words.as_ptr(),
                )
            };
        }
        Some(())
    }

    pub(in crate::d3d12) fn handle(&self) -> Handle {
        self.pipeline
    }

    pub(in crate::d3d12) fn set_number(&self, root_index: usize) -> Option<u32> {
        self.mapping.get(root_index)?.map(|set| set as u32)
    }

    pub(in crate::d3d12) fn indexed(&self) -> bool {
        self.indexed
    }

    pub(in crate::d3d12) fn bind_table(
        &self,
        command: Handle,
        compute: bool,
        index: u32,
        table: Vec<GpuRange>,
    ) -> Option<BoundTable> {
        let api = bindings()?;
        let set_index = (*self.mapping.get(index as usize)?)?;
        let set_layout = self.sets.get(set_index)?;
        let root_storage = *self.root_storage.get(index as usize)?;
        let indexed = self.indexed && !root_storage;
        if !indexed
            && table
                .iter()
                .any(|range| range.values.len() != range.count as usize)
        {
            return None;
        }
        let mut totals = [0; 4];
        for range in &table {
            totals[range.kind as usize] += range.count;
        }
        let mut pool_sizes = Vec::new();
        let mut types = Vec::new();
        if indexed && totals[0] + totals[1] != 0 {
            pool_sizes.push([MUTABLE, totals[0] + totals[1]]);
            types.push(TypeList::new(&[2, 3, 7]));
        }
        for (kind, count) in totals.into_iter().enumerate() {
            if count != 0 && (!indexed || kind >= 2) {
                pool_sizes.push([if root_storage { 7 } else { descriptor_type(kind as u32) }, count]);
                types.push(TypeList::new(&[]));
            }
        }
        let mutable = MutableTypes::new(&types);
        let pool = PoolInfo {
            kind: 33,
            next: if indexed {
                (&mutable as *const MutableTypes).cast()
            } else {
                ptr::null()
            },
            flags: if indexed { UPDATE_AFTER_BIND } else { 0 },
            max_sets: 1,
            count: pool_sizes.len() as u32,
            sizes: pool_sizes.as_ptr(),
        };
        let mut bound = BoundTable {
            api,
            device: self.device,
            pool: 0,
            set: 0,
            samplers: Vec::new(),
            views: Vec::new(),
            resources: Vec::new(),
        };
        unsafe {
            if (api.create_pool)(self.device, &pool, ptr::null(), &mut bound.pool) != 0 {
                return None;
            }
            let info = AllocateInfo {
                kind: 34,
                next: ptr::null(),
                pool: bound.pool,
                count: 1,
                layouts: set_layout,
            };
            if (api.allocate)(self.device, &info, &mut bound.set) != 0 {
                return None;
            }
        }
        bound.populate(table, indexed || root_storage)?;
        unsafe {
            (api.bind)(
                command,
                u32::from(compute),
                self.pipeline,
                set_index as u32,
                1,
                &bound.set,
                0,
                ptr::null(),
            )
        };
        Some(bound)
    }
}

impl BoundTable {
    pub(in crate::d3d12) fn refresh(&mut self, table: Vec<GpuRange>) -> Option<()> {
        // Stage new handles so failed writes leave the old descriptor set valid.
        let mut pending = Self {
            api: self.api,
            device: self.device,
            pool: 0,
            set: self.set,
            samplers: Vec::new(),
            views: Vec::new(),
            resources: Vec::new(),
        };
        pending.populate(table, true)?;
        std::mem::swap(&mut self.samplers, &mut pending.samplers);
        std::mem::swap(&mut self.views, &mut pending.views);
        std::mem::swap(&mut self.resources, &mut pending.resources);
        Some(())
    }

    fn populate(&mut self, table: Vec<GpuRange>, indexed: bool) -> Option<()> {
        let populated = table.iter().map(|range| range.values.len()).sum::<usize>();
        let mut buffer_infos = Vec::with_capacity(populated);
        let mut image_infos = Vec::with_capacity(populated);
        let mut writes = Vec::with_capacity(populated);
        let mut sampler_cache = std::collections::HashMap::<[u32; 13], Handle>::new();
        for (binding, range) in table.into_iter().enumerate() {
            for (element, descriptor) in range.values {
                let mut write = Write {
                    kind: 35,
                    next: ptr::null(),
                    set: self.set,
                    binding: binding as u32,
                    array_element: element,
                    count: 1,
                    descriptor_type: descriptor_type(range.kind),
                    images: ptr::null(),
                    buffers: ptr::null(),
                    views: ptr::null(),
                };
                match descriptor {
                    GpuDescriptor::Sampler(words) => {
                        let sampler = if let Some(&handle) = sampler_cache.get(&words) {
                            handle
                        } else {
                            let info = sampler_info(words)?;
                            let mut handle = 0;
                            if unsafe {
                                (self.api.create_sampler)(
                                    self.device,
                                    &info,
                                    ptr::null(),
                                    &mut handle,
                                )
                            } != 0
                            {
                                return None;
                            }
                            sampler_cache.insert(words, handle);
                            self.samplers.push(handle);
                            handle
                        };
                        let offset = image_infos.len();
                        image_infos.push(ImageInfo {
                            sampler,
                            view: 0,
                            layout: 0,
                        });
                        write.images = unsafe { image_infos.as_ptr().add(offset) };
                    }
                    GpuDescriptor::Buffer {
                        resource,
                        offset,
                        length,
                        uniform,
                    } => {
                        if !uniform && !indexed {
                            return None;
                        }
                        write.descriptor_type = if uniform { 6 } else { 7 };
                        let State::Resource(buffer) = &resource.state else {
                            return None;
                        };
                        let crate::d3d12::resource::Native::Buffer(buffer) = &buffer.native else {
                            return None;
                        };
                        let index = buffer_infos.len();
                        buffer_infos.push(BufferInfo {
                            buffer: buffer.handle,
                            offset,
                            range: length,
                        });
                        write.buffers = unsafe { buffer_infos.as_ptr().add(index) };
                        self.resources.push(resource);
                    }
                    GpuDescriptor::Image(texture) => {
                        let State::Resource(resource) = &texture.resource.state else {
                            return None;
                        };
                        let crate::d3d12::resource::Native::Image(image) = &resource.native else {
                            return None;
                        };
                        let layers = [texture.first_layer, texture.layers];
                        let view = if texture.cube {
                            image.view_cube(texture.first_mip, texture.mips, layers, texture.array)
                        } else {
                            image.view_layers(texture.first_mip, texture.mips, [0; 4], layers, texture.array)
                        }?;
                        let offset = image_infos.len();
                        image_infos.push(ImageInfo {
                            sampler: 0,
                            view: view.handle,
                            layout: 1,
                        });
                        write.images = unsafe { image_infos.as_ptr().add(offset) };
                        self.views.push(view);
                        self.resources.push(texture.resource);
                    }
                }
                writes.push(write);
            }
        }
        unsafe {
            (self.api.update)(
                self.device,
                writes.len() as u32,
                writes.as_ptr(),
                0,
                ptr::null(),
            )
        };
        Some(())
    }
}

impl Drop for BoundTable {
    fn drop(&mut self) {
        unsafe {
            if self.pool != 0 {
                (self.api.destroy_pool)(self.device, self.pool, ptr::null());
            }
            for &sampler in &self.samplers {
                (self.api.destroy_sampler)(self.device, sampler, ptr::null());
            }
        }
    }
}
