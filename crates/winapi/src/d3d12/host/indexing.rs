//! Vulkan features and limits used for large, sparse D3D12 descriptor tables.
use super::{Handle, Properties};
use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::{c_char, c_void, CStr},
    ptr,
};

pub(super) const API_1_2: u32 = (1 << 22) | (2 << 12);
pub(super) const MUTABLE_EXTENSION: &CStr = c"VK_EXT_mutable_descriptor_type";

#[repr(C)]
struct Extension {
    name: [c_char; 256],
    version: u32,
}

#[repr(C)]
pub(super) struct Mutable {
    kind: u32,
    next: *const c_void,
    value: u32,
}

impl Mutable {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            kind: 1_000_351_000,
            next: ptr::null(),
            value: u32::from(enabled),
        }
    }
}

#[repr(C)]
pub(super) struct Features {
    kind: u32,
    next: *mut c_void,
    values: [u32; 20],
}

impl Features {
    fn new() -> Self {
        Self {
            kind: 1_000_161_001,
            next: ptr::null_mut(),
            values: [0; 20],
        }
    }

    pub(super) fn enable(mutable: &mut Mutable) -> Self {
        let mut features = Self::new();
        features.next = (mutable as *mut Mutable).cast();
        for index in [4, 10, 11, 12, 13, 17] {
            features.values[index] = 1;
        }
        features
    }
}

#[repr(C)]
struct CoreFeatures {
    kind: u32,
    next: *mut c_void,
    values: [u32; 55],
}

#[repr(C)]
struct IndexLimits {
    kind: u32,
    next: *mut c_void,
    values: [u32; 23],
}

#[repr(C)]
struct CoreProperties {
    kind: u32,
    next: *mut c_void,
    props: Properties,
}

#[derive(Clone, Copy)]
pub(in crate::d3d12) struct Limits {
    pub per_stage: [u32; 5],
    pub per_pipeline: [u32; 5],
    pub stage_total: u32,
    pub pools_total: u32,
    pub core_features: [u32; 55],
}

impl Limits {
    pub(in crate::d3d12) fn supports_wgpu_tier2(self) -> bool {
        // wgpu aliases its 2,048-entry sampler heap at two register ranges.
        const MINIMUM: [u32; 5] = [1_000_000, 64, 14, 4096, 64];
        self.per_stage
            .into_iter()
            .zip(MINIMUM)
            .all(|(available, required)| available >= required)
            && self
                .per_pipeline
                .into_iter()
                .zip(MINIMUM)
                .all(|(available, required)| available >= required)
            && self.stage_total >= 1_000_000
            && self.pools_total >= 1_000_000
    }
}

pub(super) fn supports_extension(library: &HostLibrary, physical: Handle, name: &CStr) -> Option<bool> {
    let enumerate: unsafe extern "C" fn(Handle, *const c_char, *mut u32, *mut Extension) -> i32 =
        unsafe { std::mem::transmute(library.symbol("vkEnumerateDeviceExtensionProperties")?) };
    let mut count = 0;
    if unsafe { enumerate(physical, ptr::null(), &mut count, ptr::null_mut()) } != 0 {
        return None;
    }
    let mut entries = Vec::with_capacity(count as usize);
    if unsafe { enumerate(physical, ptr::null(), &mut count, entries.as_mut_ptr()) } != 0 {
        return None;
    }
    unsafe { entries.set_len(count as usize) };
    Some(
        entries
            .iter()
            .any(|entry| unsafe { CStr::from_ptr(entry.name.as_ptr()) } == name),
    )
}

pub(super) fn query(library: &HostLibrary, physical: Handle) -> Option<Limits> {
    if !supports_extension(library, physical, MUTABLE_EXTENSION)? {
        return None;
    }
    let features: unsafe extern "C" fn(Handle, *mut CoreFeatures) =
        unsafe { std::mem::transmute(library.symbol("vkGetPhysicalDeviceFeatures2")?) };
    let properties: unsafe extern "C" fn(Handle, *mut CoreProperties) =
        unsafe { std::mem::transmute(library.symbol("vkGetPhysicalDeviceProperties2")?) };
    let mut mutable = Mutable::new(false);
    let mut descriptor = Features::new();
    descriptor.next = (&mut mutable as *mut Mutable).cast();
    let mut core = CoreFeatures {
        kind: 1_000_059_000,
        next: (&mut descriptor as *mut Features).cast(),
        values: [0; 55],
    };
    unsafe { features(physical, &mut core) };
    if mutable.value == 0
        || [4, 10, 11, 12, 13, 17]
            .into_iter()
            .any(|index| descriptor.values[index] == 0)
    {
        return None;
    }
    // shaderSampledImageArrayDynamicIndexing in VkPhysicalDeviceFeatures.
    const DYNAMIC_INDEXING: usize = 34;
    if core.values[DYNAMIC_INDEXING] == 0 {
        return None;
    }
    let mut limits = IndexLimits {
        kind: 1_000_161_002,
        next: ptr::null_mut(),
        values: [0; 23],
    };
    let mut summary = CoreProperties {
        kind: 1_000_059_001,
        next: (&mut limits as *mut IndexLimits).cast(),
        props: unsafe { std::mem::zeroed() },
    };
    unsafe { properties(physical, &mut summary) };
    let v = limits.values;
    let mut core_features = [0; 55];
    core_features[0] = core.values[0]; // robustBufferAccess
    core_features[DYNAMIC_INDEXING] = 1;
    Some(Limits {
        per_stage: [v[11], v[12], v[9], v[8], v[10]],
        per_pipeline: [v[20], v[21], v[16], v[15], v[18]],
        stage_total: v[14],
        pools_total: v[0],
        core_features,
    })
}
