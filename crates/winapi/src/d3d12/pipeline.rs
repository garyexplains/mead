//! D3D12 compute pipeline creation.
use super::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, Guid, Object, State, UNKNOWN, descriptors, host,
    indirect_shader, output, query,
};
use std::{ptr, sync::Arc};

const PIPELINE: Guid = Guid(
    0x765a30f3,
    0xf624,
    0x4c6f,
    [0xa8, 0x28, 0xac, 0xe9, 0x48, 0x62, 0x24, 0x45],
);

#[repr(C)]
struct ShaderBytecode {
    data: *const u8,
    size: usize,
}

#[repr(C)]
pub(super) struct Desc {
    root: *const Object,
    shader: ShaderBytecode,
    node: u32,
    cache: ShaderBytecode,
    flags: u32,
}

pub(super) struct Pipeline {
    pub cache: Option<Vec<u8>>,
    pub native: host::compute::Pipeline,
    pub root: Arc<Object>,
    pub descriptors: Vec<(usize, u32)>,
    pub validator: indirect_shader::Validator,
    pub constants: [(usize, u32); 2],
}

pub(super) fn supports(iid: &Guid) -> bool {
    [
        PIPELINE,
        descriptors::OBJECT,
        descriptors::CHILD,
        descriptors::PAGEABLE,
    ]
    .contains(iid)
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
    if *iid != UNKNOWN && !supports(iid) {
        return E_NOINTERFACE;
    }
    if desc.root.is_null()
        || unsafe { desc.root.cast::<usize>().read() }
            != super::root_signature_vtable().as_ptr() as usize
        || desc.node > 1
        || desc.shader.data.is_null()
        || desc.shader.size == 0
        || desc.shader.size > isize::MAX as usize
        || desc.flags != 0
    {
        return E_INVALIDARG;
    }
    let State::RootSignature(root) = (unsafe { &(*desc.root).state }) else {
        unreachable!();
    };
    if !ptr::eq(Arc::as_ptr(&root.device), this) {
        return E_INVALIDARG;
    }
    let code = unsafe { std::slice::from_raw_parts(desc.shader.data, desc.shader.size) };
    super::trace!(format_args!(
        "D3D12 CreateComputePipelineState(bytes={})",
        code.len()
    ));
    let Some(validator) = indirect_shader::recognized(code) else {
        return E_NOTIMPL;
    };
    let (Some((offset_index, offset)), Some((extra_index, extra))) =
        (root.constant_offset(0, 0), root.constant_offset(1, 1))
    else {
        return E_INVALIDARG;
    };
    let emit = || {
        let dst = root.descriptor_binding(1, 0, 0, 0x20)?;
        let first = root.descriptor_binding(0, 0, 0, 0x20)?;
        match validator {
            indirect_shader::Validator::Dispatch => Some((
                indirect_shader::spirv(first.1, dst.1, [offset, extra]),
                vec![first, dst],
            )),
            indirect_shader::Validator::Draw => {
                let source = root.descriptor_binding(0, 0, 1, 0x20)?;
                if root.tables[offset_index].constants?[2] < 2 {
                    return None;
                }
                Some((
                    indirect_shader::draw_spirv(
                        [first.1, source.1, dst.1],
                        [offset, offset + 4, extra],
                    ),
                    vec![first, source, dst],
                ))
            }
        }
    };
    let Some((spirv, descriptors)) = emit() else {
        return E_INVALIDARG;
    };
    if !root.native.indexed() && descriptors.iter().any(|(index, _)| {
        !matches!(root.tables[*index].root_buffer_kind(), Some(0 | 1))
    }) {
        return E_NOTIMPL;
    }
    let State::Device(device) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let cache = match unsafe { host::cache::Cache::new(&device.native, desc.cache.data, desc.cache.size) } {
        Ok(cache) => cache,
        Err(error) => return error,
    };
    let Some(native) = host::compute::Pipeline::new(&device.native, root.native.handle(), &spirv, cache.handle)
    else {
        return 0x80004005u32 as i32;
    };
    let root = unsafe {
        Arc::increment_strong_count(desc.root);
        Arc::from_raw(desc.root)
    };
    unsafe {
        out.write(Object::new_ptr(State::ComputePipeline(Pipeline {
            cache: cache.bytes(),
            native,
            root,
            descriptors: descriptors
                .into_iter()
                .map(|(index, (_, binding))| (index, binding))
                .collect(),
            validator,
            constants: [
                (
                    offset_index,
                    if validator == indirect_shader::Validator::Draw {
                        3
                    } else {
                        1
                    },
                ),
                (extra_index, 1),
            ],
        })))
    };
    0
}

pub(super) unsafe extern "win64" fn get_device(
    this: *const Object,
    iid: *const Guid,
    out: *mut *const Object,
) -> i32 {
    let State::ComputePipeline(pipeline) = (unsafe { &(*this).state }) else {
        unreachable!();
    };
    let State::RootSignature(root) = &pipeline.root.state else {
        unreachable!();
    };
    unsafe { query(Arc::as_ptr(&root.device), iid, out) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::d3d12::{D3D12CreateDevice, DEVICE, command, release, resource, root};

    #[test]
    fn dispatch_validator_preserves_valid_arguments_and_zeros_invalid_arguments() {
        check_validator(false, false);
    }

    #[test]
    fn draw_validator_handles_indexed_nonindexed_and_invalid_arguments() {
        check_validator(true, false);
    }

    #[test]
    fn dispatch_validator_executes_with_root_storage_buffers() {
        check_validator(false, true);
    }

    fn check_validator(draw: bool, root_buffers: bool) {
        unsafe {
            let mut device = ptr::null();
            let result = D3D12CreateDevice(ptr::null(), 0xb000, &DEVICE, &mut device);
            let required = std::env::var_os("MEAD_TEST_REQUIRE_INDEXING").is_some()
                || root_buffers && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_some();
            if result != 0 && !required {
                return;
            }
            assert_eq!(result, 0);
            let State::Device(state) = &(*device).state else {
                unreachable!();
            };
            if !root_buffers && state.native.indexing.is_none() {
                release(device);
                assert!(!required);
                return;
            }
            let table = |kind, offset, register| root::Table {
                visibility: 0,
                constants: None,
                descriptor: None,
                ranges: vec![root::Range {
                    kind,
                    register,
                    space: 0,
                    count: 1,
                    heap_offset: offset,
                    append_offset: false,
                    flags: 0,
                }],
            };
            let constant = |register, space, count| root::Table {
                visibility: 0,
                constants: Some([register, space, count]),
                descriptor: None,
                ranges: Vec::new(),
            };
            let buffer_parameter = |kind, offset, register| {
                if root_buffers {
                    root::descriptor_parameter(3 + kind, 0, register, 0, 0).unwrap()
                } else {
                    table(kind, offset, register)
                }
            };
            let mut params = vec![
                constant(0, 0, if draw { 2 } else { 1 }),
                buffer_parameter(0, 0, 0),
                buffer_parameter(1, 1, 0),
                constant(1, 1, 1),
            ];
            if draw {
                params.push(table(0, 2, 1));
            }
            let serialized = root::serialize(&params, if root_buffers { 0x3e } else { 0 });
            let marker = if draw {
                indirect_shader::DRAW_MARKER
            } else {
                indirect_shader::MARKER
            };
            let mut signature = ptr::null();
            assert_eq!(
                root::create(
                    device,
                    0,
                    serialized.as_ptr(),
                    serialized.len(),
                    &UNKNOWN,
                    &mut signature
                ),
                0
            );
            let mut desc = Desc {
                root: signature,
                shader: ShaderBytecode {
                    data: marker.as_ptr(),
                    size: marker.len(),
                },
                node: 0,
                cache: ShaderBytecode {
                    data: ptr::null(),
                    size: 0,
                },
                flags: 0,
            };
            let mut pso = ptr::null();
            assert_eq!(create(device, &desc, &PIPELINE, &mut pso), 0);
            {
                let table = pso.cast::<*const usize>().read();
                let get_cache: unsafe extern "win64" fn(
                    *const Object, *mut *mut crate::d3dcompiler::Blob,
                ) -> i32 = std::mem::transmute(table.add(8).read());
                let mut blob = ptr::null_mut();
                assert_eq!(get_cache(pso, &mut blob), 0);
                desc.cache = ShaderBytecode {
                    data: crate::d3dcompiler::buffer(blob),
                    size: crate::d3dcompiler::size(blob),
                };
                assert!(desc.cache.size >= 32);
                let mut recreated = ptr::null();
                assert_eq!(create(device, &desc, &PIPELINE, &mut recreated), 0);
                assert_eq!(super::super::release(recreated), 0);
                crate::d3dcompiler::release(blob);
            }

            let allocate = |kind, width, flags, state| {
                let properties = resource::HeapProperties {
                    kind,
                    cpu_page: 0,
                    memory_pool: 0,
                    creation_node: 1,
                    visible_nodes: 1,
                };
                let desc = resource::Desc {
                    dimension: 1,
                    alignment: 0,
                    width,
                    height: 1,
                    depth: 1,
                    mip_levels: 1,
                    format: 0,
                    samples: 1,
                    sample_quality: 0,
                    layout: 1,
                    flags,
                };
                let mut buffer = ptr::null();
                assert_eq!(
                    resource::committed(
                        device,
                        &properties,
                        0,
                        &desc,
                        state,
                        ptr::null(),
                        &UNKNOWN,
                        &mut buffer
                    ),
                    0
                );
                buffer
            };
            let input_bytes = if draw { 64 } else { 32 };
            let output_bytes = if draw { 96 } else { 24 };
            let storage_alignment = state.native.binding_limits.storage_alignment.max(4);
            assert!(storage_alignment.is_power_of_two() && storage_alignment <= 256);
            let buffer_offset = if root_buffers { storage_alignment } else { 0 };
            let src = allocate(2, input_bytes + buffer_offset, 0, 0xac3);
            let metadata = draw.then(|| allocate(2, 48, 0, 0xac3));
            let dst = allocate(1, output_bytes + buffer_offset, 4, 8);
            let output = allocate(3, output_bytes, 0, 0x400);
            let mut input_map = ptr::null_mut();
            let mut output_map = ptr::null_mut();
            assert_eq!(resource::map(src, 0, ptr::null(), &mut input_map), 0);
            let input_map = input_map.add(buffer_offset as usize);
            assert_eq!(resource::map(output, 0, ptr::null(), &mut output_map), 0);
            let heap_desc = [0u32, if draw { 3 } else { 2 }, 1, 0];
            let mut heap = ptr::null();
            assert_eq!(
                descriptors::create_heap(device, heap_desc.as_ptr().cast(), &UNKNOWN, &mut heap),
                0
            );
            let mut cpu = 0;
            let mut gpu = 0;
            descriptors::cpu_start(heap, &mut cpu);
            descriptors::gpu_start(heap, &mut gpu);
            let increment = u64::from(descriptors::increment(device, 0));
            let srv = [39u32, 1, 0x1688, 0, 0, 0, (input_bytes / 4) as u32, 0, 1, 0];
            let uav = [39u32, 1, 0, 0, (output_bytes / 4) as u32, 0, 0, 0, 1, 0];
            descriptors::shader_resource(
                device,
                src as usize,
                srv.as_ptr().cast(),
                cpu + if draw { 2 * increment } else { 0 },
            );
            if let Some(metadata) = metadata {
                let mut map = ptr::null_mut();
                assert_eq!(resource::map(metadata, 0, ptr::null(), &mut map), 0);
                map.cast::<[u32; 12]>()
                    .write([0, 0, 20, 4, 0x80000004, 8, 20, 4, 9, 16, 2, 4]);
                let view = [39u32, 1, 0x1688, 0, 0, 0, 12, 0, 1, 0];
                descriptors::shader_resource(device, metadata as usize, view.as_ptr().cast(), cpu);
            }
            descriptors::unordered_access(
                device,
                dst as usize,
                0,
                uav.as_ptr().cast(),
                cpu + increment,
            );
            let mut allocator = ptr::null();
            let mut list = ptr::null();
            assert_eq!(
                command::create_allocator(device, 0, &UNKNOWN, &mut allocator),
                0
            );
            assert_eq!(
                command::create_list(device, 0, 0, allocator, allocator as usize, &UNKNOWN, &mut list),
                E_INVALIDARG
            );
            assert!(list.is_null());
            assert_eq!(
                command::create_list(device, 0, 0, allocator, pso as usize, &UNKNOWN, &mut list),
                0
            );
            if draw {
                assert_eq!(command::close(list), 0);
                assert_eq!(command::reset(list, allocator, allocator as usize), E_INVALIDARG);
                assert_eq!(command::reset(list, allocator, pso as usize), 0);
            }
            command::compute_root(list, signature);
            if root_buffers {
                let table = list.cast::<*const usize>().read();
                let set_srv: extern "win64" fn(*const Object, u32, u64) =
                    std::mem::transmute(table.add(39).read());
                let set_uav: extern "win64" fn(*const Object, u32, u64) =
                    std::mem::transmute(table.add(41).read());
                set_srv(list, 1, resource::address(src) + buffer_offset);
                set_uav(list, 2, resource::address(dst) + buffer_offset);
            } else {
                command::heaps(list, 1, &heap);
                command::compute_table(list, 1, gpu);
                command::compute_table(list, 2, gpu);
            }
            if draw {
                command::compute_table(list, 4, gpu);
                command::compute_constants(list, 0, 2, [0u32, 3].as_ptr().cast(), 0);
                command::compute_constant(list, 3, 0, 0);
            } else {
                command::compute_constant(list, 0, 1, 0);
                command::compute_constant(list, 3, 4, 0);
            }
            command::dispatch(list, 1, 1, 1);
            command::clear_state(list, ptr::null());
            let barrier = command::Barrier {
                kind: 2,
                flags: 0,
                value: command::BarrierValue { uav_resource: dst },
            };
            command::resource_barriers(list, 1, &barrier);
            command::copy_buffer(list, output, 0, dst, buffer_offset, output_bytes);
            assert_eq!(command::close(list), 0);
            if draw {
                input_map
                    .cast::<[u32; 13]>()
                    .write([3, 1, 2, 0, 6, 1, 4, 0xfffffffe, 0, 10, 1, 0, 0]);
                assert!(command::submit(&*device, &*list));
                let actual = output_map.cast::<[u32; 24]>().read();
                assert_eq!(&actual[..7], &[2, 0, 0, 3, 1, 2, 0]);
                assert_eq!(&actual[8..16], &[0xfffffffe, 0, 0, 6, 1, 4, 0xfffffffe, 0]);
                assert_eq!(&actual[16..23], &[0; 7]);
            } else {
                for (input, expected) in [
                    ([4, 8, 65535], [4, 8, 65535, 4, 8, 65535]),
                    ([65536, 1, 2], [0; 6]),
                ] {
                    input_map
                        .cast::<u32>()
                        .add(2)
                        .cast::<[u32; 3]>()
                        .write(input);
                    assert!(command::submit(&*device, &*list));
                    assert_eq!(output_map.cast::<[u32; 6]>().read(), expected);
                }
            }
            for object in [list, allocator, heap, output, dst, src, pso, signature]
                .into_iter()
                .chain(metadata)
                .chain([device])
            {
                assert_eq!(release(object), 0);
            }
        }
    }
}
