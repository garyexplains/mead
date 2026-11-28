//! Media Foundation platform lifetime and memory buffers for Linux guests.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::sync::atomic::{AtomicU32, Ordering};

mod source_resolver;
pub use source_resolver::MFCreateSourceResolver;

mod topology_loader;
pub use topology_loader::MFCreateTopoLoader;

mod topology;
pub use topology::MFCreateTopology;

mod topology_node;
pub use topology_node::MFCreateTopologyNode;

mod renderer;
mod video_renderer;
pub use renderer::{MFCreateAudioRenderer, MFCreateAudioRendererActivate, MFCreateVideoRendererActivate};

mod sink_writer;
mod wave_writer;
mod mp4_writer;
mod host_codec;
pub use sink_writer::{MFCreateSinkWriterFromMediaSink, MFCreateSinkWriterFromURL};

mod source_reader;
pub use source_reader::MFCreateSourceReaderFromMediaSource;

mod aggregate_source;
pub use aggregate_source::MFCreateAggregateSource;

mod audio_capture;
mod device_source;
pub use device_source::{MFCreateDeviceSource, MFEnumDeviceSources};

mod descriptors;
pub use descriptors::{MFCreatePresentationDescriptor, MFCreateStreamDescriptor};

mod clock;
pub use clock::{MFCreatePresentationClock, MFCreateSystemTimeSource, MFGetSystemTime};

mod session;
pub use session::MFCreateMediaSession;

mod events;
pub use events::{MFCreateEventQueue, MFCreateMediaEvent};

mod collection;
pub use collection::MFCreateCollection;

mod async_result;
pub use async_result::{MFCreateAsyncResult, MFInvokeCallback};

struct Unknown(usize);

impl Unknown {
    unsafe fn call_ref_method(pointer: usize, index: usize) {
        let table = unsafe { *(pointer as *const *const usize) };
        let method: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(*table.add(index)) };
        unsafe { method(pointer) };
    }

    unsafe fn retain(pointer: usize) -> Option<Self> {
        if pointer == 0 {
            return None;
        }
        unsafe { Self::call_ref_method(pointer, 1) };
        Some(Self(pointer))
    }

    unsafe fn copy_pointer(&self) -> usize {
        unsafe { Self::call_ref_method(self.0, 1) };
        self.0
    }
}

impl Drop for Unknown {
    fn drop(&mut self) {
        unsafe { Self::call_ref_method(self.0, 2) };
    }
}

const INVALID: i32 = 0x8007_0057u32 as i32;
const POINTER: i32 = 0x8000_4003u32 as i32;
static STARTUPS: AtomicU32 = AtomicU32::new(0);

pub extern "win64" fn MFStartup(version: u32, flags: u32) -> i32 {
    if !matches!(version, 0x0001_0070 | 0x0002_0070) {
        return 0xc00d_36e3u32 as i32;
    }
    if flags & !1 != 0 {
        return INVALID;
    }
    STARTUPS.fetch_add(1, Ordering::Relaxed);
    0
}

pub extern "win64" fn MFShutdown() -> i32 {
    let mut count = STARTUPS.load(Ordering::Relaxed);
    while count != 0 {
        match STARTUPS.compare_exchange_weak(count, count - 1, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(current) => count = current,
        }
    }
    0
}

#[repr(C)]
struct Buffer {
    vtable: &'static BufferVtable,
    references: AtomicU32,
    data: *mut u8,
    layout: Layout,
    capacity: u32,
    length: AtomicU32,
    locks: AtomicU32,
}

#[repr(C)]
struct BufferVtable {
    query: unsafe extern "win64" fn(&Buffer, *const u128, *mut usize) -> i32,
    add_ref: extern "win64" fn(&Buffer) -> u32,
    release: unsafe extern "win64" fn(*mut Buffer) -> u32,
    lock: unsafe extern "win64" fn(&Buffer, *mut *mut u8, *mut u32, *mut u32) -> i32,
    unlock: extern "win64" fn(&Buffer) -> i32,
    get_length: unsafe extern "win64" fn(&Buffer, *mut u32) -> i32,
    set_length: extern "win64" fn(&Buffer, u32) -> i32,
    get_capacity: unsafe extern "win64" fn(&Buffer, *mut u32) -> i32,
}

static VTABLE: BufferVtable = BufferVtable {
    query,
    add_ref,
    release,
    lock,
    unlock,
    get_length,
    set_length,
    get_capacity,
};

pub unsafe extern "win64" fn MFCreateAlignedMemoryBuffer(
    capacity: u32,
    alignment_mask: u32,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let alignment = alignment_mask as usize + 1;
    let Ok(layout) = Layout::from_size_align(capacity.max(1) as usize, alignment.max(16)) else {
        return INVALID;
    };
    if !alignment.is_power_of_two() {
        return INVALID;
    }
    let data = unsafe { alloc_zeroed(layout) };
    if data.is_null() {
        return 0x8007_000eu32 as i32;
    }
    let buffer = Box::new(Buffer {
        vtable: &VTABLE,
        references: AtomicU32::new(1),
        data,
        layout,
        capacity,
        length: AtomicU32::new(0),
        locks: AtomicU32::new(0),
    });
    unsafe { output.write_unaligned(Box::into_raw(buffer) as usize) };
    0
}

unsafe extern "win64" fn query(buffer: &Buffer, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000 | 0x073545c668898dbc42b88799045fa593
    ) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(buffer);
    unsafe { output.write_unaligned(buffer as *const Buffer as usize) };
    0
}

extern "win64" fn add_ref(buffer: &Buffer) -> u32 {
    buffer.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(buffer: *mut Buffer) -> u32 {
    let count = unsafe { (*buffer).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        let buffer = unsafe { Box::from_raw(buffer) };
        unsafe { dealloc(buffer.data, buffer.layout) };
    }
    count
}

unsafe extern "win64" fn lock(
    buffer: &Buffer,
    data: *mut *mut u8,
    maximum: *mut u32,
    current: *mut u32,
) -> i32 {
    if data.is_null() {
        return POINTER;
    }
    buffer.locks.fetch_add(1, Ordering::Relaxed);
    unsafe {
        data.write_unaligned(buffer.data);
        if !maximum.is_null() {
            maximum.write_unaligned(buffer.capacity);
        }
        if !current.is_null() {
            current.write_unaligned(buffer.length.load(Ordering::Relaxed));
        }
    }
    0
}

extern "win64" fn unlock(buffer: &Buffer) -> i32 {
    let mut count = buffer.locks.load(Ordering::Relaxed);
    while count != 0 {
        match buffer.locks.compare_exchange_weak(
            count,
            count - 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return 0,
            Err(current) => count = current,
        }
    }
    0
}

unsafe extern "win64" fn get_length(buffer: &Buffer, output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(buffer.length.load(Ordering::Relaxed)) };
    0
}

extern "win64" fn set_length(buffer: &Buffer, length: u32) -> i32 {
    if length > buffer.capacity {
        return INVALID;
    }
    buffer.length.store(length, Ordering::Relaxed);
    0
}

unsafe extern "win64" fn get_capacity(buffer: &Buffer, output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(buffer.capacity) };
    0
}

#[test]
fn aligned_media_buffer_keeps_capacity_and_current_length_distinct() {
    let mut address = 0;
    assert_eq!(
        unsafe { MFCreateAlignedMemoryBuffer(97, 63, &mut address) },
        0
    );
    let buffer = unsafe { &*(address as *const Buffer) };
    assert_eq!(set_length(buffer, 98), INVALID);
    assert_eq!(set_length(buffer, 17), 0);
    let mut data = std::ptr::null_mut();
    let mut capacity = 0;
    let mut length = 0;
    assert_eq!(
        unsafe { lock(buffer, &mut data, &mut capacity, &mut length) },
        0
    );
    assert_eq!(data as usize % 64, 0);
    assert_eq!((capacity, length), (97, 17));
    assert_eq!(unlock(buffer), 0);
    assert_eq!(unsafe { release(address as *mut Buffer) }, 0);
}

pub unsafe extern "win64" fn MFTEnum(
    category: *const [u8; 16],
    _flags: u32,
    input: *const [u8; 32],
    output: *const [u8; 32],
    _attributes: usize,
    clsids: *mut usize,
    count: *mut u32,
) -> i32 {
    unsafe { enum_transforms(category, 1, input, output, clsids, count, false) }
}

pub unsafe extern "win64" fn MFTEnumEx(
    category: *const [u8; 16],
    flags: u32,
    input: *const [u8; 32],
    output: *const [u8; 32],
    activates: *mut usize,
    count: *mut u32,
) -> i32 {
    let flags = if flags & 7 == 0 { flags | 1 } else { flags };
    unsafe { enum_transforms(category, flags, input, output, activates, count, true) }
}

unsafe fn enum_transforms(
    category: *const [u8; 16],
    selection: u32,
    input: *const [u8; 32],
    output: *const [u8; 32],
    results: *mut usize,
    count: *mut u32,
    activation: bool,
) -> i32 {
    use crate::advapi32::{RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, registry_values};
    use std::ptr::null_mut;

    if category.is_null() || results.is_null() || count.is_null() {
        return INVALID;
    }
    unsafe {
        results.write_unaligned(0);
        count.write_unaligned(0);
    }
    let mut guid = [0u16; 39];
    if unsafe { crate::ole::StringFromGUID2(category.cast(), guid.as_mut_ptr(), 39) } == 0 {
        return INVALID;
    }
    let category = String::from_utf16_lossy(&guid[1..37]);
    let path = format!(r"MediaFoundation\Transforms\Categories\{category}");
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut key = 0;
    let status = unsafe { RegOpenKeyExW(0x8000_0000, path.as_ptr(), 0, 0x20019, &mut key) };
    if status == 2 {
        return 0; // No transforms registered for this category.
    }
    if status != 0 {
        return (0x8007_0000 | status as u32) as i32;
    }
    let input = if input.is_null() {
        None
    } else {
        Some(unsafe { input.read_unaligned() })
    };
    let output = if output.is_null() {
        None
    } else {
        Some(unsafe { output.read_unaligned() })
    };
    let result = (|| -> Result<Vec<[u8; 16]>, i32> {
        let mut matches = Vec::new();
        for index in 0..u32::MAX {
            let mut name = [0u16; 64];
            let mut length = name.len() as u32;
            let status = RegEnumKeyExW(
                key,
                index,
                name.as_mut_ptr(),
                &mut length,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if status == 259 {
                break;
            }
            if status == 234 {
                continue;
            }
            if status != 0 {
                return Err((0x8007_0000 | status as u32) as i32);
            }
            let name = String::from_utf16_lossy(&name[..length as usize]);
            let bracketed: Vec<_> = format!("{{{name}}}").encode_utf16().chain([0]).collect();
            let mut clsid = [0; 16];
            if unsafe { crate::ole::CLSIDFromString(bracketed.as_ptr(), &mut clsid) } != 0 {
                continue;
            }
            let path = format!(r"HKCR\MediaFoundation\Transforms\{name}");
            let values = registry_values(&path, &["MFTFlags", "InputTypes", "OutputTypes"])
                .map_err(|error| (0x8007_0000 | error as u32) as i32)?;
            let flags = values[0]
                .as_ref()
                .and_then(|(kind, data)| {
                    (*kind == 4)
                        .then(|| data.as_slice().try_into().ok().map(u32::from_le_bytes))
                        .flatten()
                })
                .unwrap_or(0);
            let kind = if flags & 7 == 0 { 1 } else { flags & 7 };
            if kind & selection == 0 || flags & 0x28 & !selection != 0 {
                continue;
            }
            if [input, output]
                .iter()
                .zip(&values[1..])
                .all(|(requested, value)| {
                    requested.as_ref().is_none_or(|requested| {
                        value.as_ref().is_some_and(|(kind, bytes)| {
                            *kind == 3 && bytes.chunks_exact(32).any(|entry| entry == requested)
                        })
                    })
                })
            {
                matches.push(clsid);
            }
        }
        Ok(matches)
    })();
    RegCloseKey(key);
    let matches = match result {
        Ok(matches) if matches.is_empty() => return 0,
        Ok(matches) => matches,
        Err(error) => return error,
    };
    let entry_size = if activation {
        std::mem::size_of::<usize>()
    } else {
        16
    };
    let memory = crate::ole::CoTaskMemAlloc(matches.len() * entry_size);
    if memory == 0 {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        if activation {
            for (index, clsid) in matches.iter().enumerate() {
                (memory as *mut usize)
                    .add(index)
                    .write(media_type::transform_activation(*clsid));
            }
        } else {
            std::ptr::copy_nonoverlapping(matches.as_ptr(), memory as *mut [u8; 16], matches.len());
        }
        results.write_unaligned(memory);
        count.write_unaligned(matches.len() as u32);
    }
    0
}

pub unsafe extern "win64" fn MFTGetInfo(
    clsid: *const [u8; 16],
    name: *mut usize,
    input_types: *mut usize,
    input_count: *mut u32,
    output_types: *mut usize,
    output_count: *mut u32,
    attributes: *mut usize,
) -> i32 {
    for pointer in [name, input_types, output_types, attributes] {
        if !pointer.is_null() {
            unsafe { pointer.write_unaligned(0) };
        }
    }
    for pointer in [input_count, output_count] {
        if !pointer.is_null() {
            unsafe { pointer.write_unaligned(0) };
        }
    }
    if clsid.is_null() {
        return INVALID;
    }
    if !attributes.is_null() {
        return 0x8000_4001u32 as i32; // E_NOTIMPL
    }
    let mut guid = [0u16; 39];
    if unsafe { crate::ole::StringFromGUID2(clsid.cast(), guid.as_mut_ptr(), 39) } == 0 {
        return INVALID;
    }
    let clsid = String::from_utf16_lossy(&guid[1..37]);
    let path = format!(r"MediaFoundation\Transforms\{clsid}");
    let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut key = 0;
    let status =
        unsafe { crate::advapi32::open_existing_key(0x8000_0000, wide.as_ptr(), &mut key) };
    if status != 0 {
        return (0x8007_0000 | status as u32) as i32;
    }
    crate::advapi32::RegCloseKey(key);
    let values = match crate::advapi32::registry_values(
        &format!("HKCR\\{path}"),
        &["", "InputTypes", "OutputTypes"],
    ) {
        Ok(values) => values,
        Err(error) => return (0x8007_0000 | error as u32) as i32,
    };
    unsafe {
        publish_transform_info(
            &values,
            name,
            input_types,
            input_count,
            output_types,
            output_count,
        )
    }
}

unsafe fn publish_transform_info(
    values: &[Option<(u32, Vec<u8>)>],
    name: *mut usize,
    input_types: *mut usize,
    input_count: *mut u32,
    output_types: *mut usize,
    output_count: *mut u32,
) -> i32 {
    let mut buffers = [0; 3];
    let mut counts = [0; 2];
    let destinations = [name, input_types, output_types];
    for (index, value) in values.iter().enumerate() {
        let Some((kind, bytes)) = value else { continue };
        let valid = if index == 0 {
            *kind == 1 && bytes.len() % 2 == 0 && bytes.ends_with(&[0, 0])
        } else {
            *kind == 3 && bytes.len() % 32 == 0
        };
        if !valid || bytes.is_empty() {
            continue;
        }
        if index != 0 {
            counts[index - 1] = (bytes.len() / 32) as u32;
        }
        if destinations[index].is_null() {
            continue;
        }
        let buffer = crate::ole::CoTaskMemAlloc(bytes.len());
        if buffer == 0 {
            for allocated in buffers {
                crate::ole::CoTaskMemFree(allocated as *mut u8);
            }
            return 0x8007_000eu32 as i32;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, bytes.len()) };
        buffers[index] = buffer;
    }
    for (pointer, value) in destinations.into_iter().zip(buffers) {
        if !pointer.is_null() {
            unsafe { pointer.write_unaligned(value) };
        }
    }
    for (pointer, value) in [input_count, output_count].into_iter().zip(counts) {
        if !pointer.is_null() {
            unsafe { pointer.write_unaligned(value) };
        }
    }
    0
}

#[test]
fn transform_info_returns_owned_name_and_type_arrays() {
    let values = [Some((1, vec![65, 0, 0, 0])), Some((3, vec![7; 32])), None];
    let mut name = 0;
    let mut input = 0;
    let mut count = 0;
    assert_eq!(
        unsafe {
            publish_transform_info(
                &values,
                &mut name,
                &mut input,
                &mut count,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    assert_eq!(count, 1);
    assert_eq!(
        unsafe { std::slice::from_raw_parts(name as *const u16, 2) },
        &[65, 0]
    );
    assert_eq!(
        unsafe { std::slice::from_raw_parts(input as *const u8, 32) },
        &[7; 32]
    );
    crate::ole::CoTaskMemFree(name as *mut u8);
    crate::ole::CoTaskMemFree(input as *mut u8);
}

pub unsafe extern "win64" fn MFFrameRateToAverageTimePerFrame(
    numerator: u32,
    denominator: u32,
    output: *mut u64,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    // Media Foundation rounds the common broadcast rates to their
    // conventional durations and truncates the general conversion.
    let ticks = match (numerator, denominator) {
        (0, _) => 0,
        (24_000, 1001) => 417_188,
        (24, 1) => 416_667,
        (30_000, 1001) => 333_667,
        (60, 1) => 166_667,
        _ => u64::from(denominator) * 10_000_000 / u64::from(numerator),
    };
    unsafe { output.write_unaligned(ticks) };
    0
}

pub unsafe extern "win64" fn MFGetStrideForBitmapInfoHeader(
    format: u32,
    width: u32,
    output: *mut i32,
) -> i32 {
    const INVALID_MEDIA_TYPE: i32 = 0xc00d_36b4u32 as i32;
    if output.is_null() {
        return POINTER;
    }
    let width = i64::from(width);
    let padded = |bytes: i64| (bytes + 3) & !3;
    let stride = match format {
        20 => -padded(width * 3), // D3DFMT_R8G8B8
        21 | 22 | 31 | 32 | 35 => -(width * 4),
        23 | 24 => -padded(width * 2),
        41 | 50 => -padded(width),
        80 | 81 => padded(width * 2),
        113 => -(width * 8), // D3DFMT_A16B16G16R16F
        118 => -(width / 8), // D3DFMT_A1
        fourcc => match &fourcc.to_le_bytes() {
            b"4Pxx" => -(width / 2),
            b"AYUV" => width * 4,
            b"I420" | b"IMC2" | b"IMC4" | b"IYUV" | b"NV11" | b"NV12" | b"YV12" => width,
            b"IMC1" | b"IMC3" => padded(width * 2),
            b"P010" | b"UYVY" | b"YUY2" | b"YVYU" => width * 2,
            _ => {
                unsafe { output.write_unaligned(0) };
                return INVALID_MEDIA_TYPE;
            }
        },
    };
    let Ok(stride) = i32::try_from(stride) else {
        unsafe { output.write_unaligned(0) };
        return INVALID;
    };
    unsafe { output.write_unaligned(stride) };
    0
}

#[test]
fn media_foundation_bitmap_stride_respects_natural_format_alignment() {
    let cases = [
        (20, 1, -4),
        (23, 3, -8),
        (u32::from_le_bytes(*b"NV12"), 3, 3),
        (u32::from_le_bytes(*b"P010"), 3, 6),
        (u32::from_le_bytes(*b"IMC3"), 3, 8),
    ];
    let mut stride = 0;
    for (format, width, expected) in cases {
        assert_eq!(
            unsafe { MFGetStrideForBitmapInfoHeader(format, width, &mut stride) },
            0
        );
        assert_eq!(stride, expected);
    }
    assert_eq!(
        unsafe { MFGetStrideForBitmapInfoHeader(u32::from_le_bytes(*b"H264"), 1, &mut stride) },
        0xc00d_36b4u32 as i32
    );
    assert_eq!(stride, 0);
}

mod media_type;
pub use media_type::{MFCreateAttributes, MFCreateMediaType};

mod sample;
pub use sample::{MFCreateSample, MFCreateVideoSampleFromSurface};
