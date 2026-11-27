//! Enhanced metafile storage and header access.

use std::collections::HashMap;
use std::sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};

const HEADER: u32 = 1;
const EOF: u32 = 14;
const HEADER_MIN: usize = 88;
const EOF_MIN: usize = 20;
const BAD_FORMAT: u32 = 11;
const INVALID_HANDLE: u32 = 6;

struct Metafile {
    bytes: Vec<u8>,
    header_size: usize,
}

static FILES: LazyLock<Mutex<HashMap<usize, Arc<Metafile>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicUsize = AtomicUsize::new(0x100e_0000);

fn dword(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn file_size(prefix: &[u8]) -> Option<usize> {
    if dword(prefix, 0)? != HEADER || dword(prefix, 40)? != 0x464d_4520 {
        return None;
    }
    let size = dword(prefix, 48)? as usize;
    let header_size = dword(prefix, 4)? as usize;
    if header_size < HEADER_MIN || header_size % 4 != 0 || size < header_size + EOF_MIN {
        return None;
    }
    Some(size)
}

fn validate(bytes: &[u8]) -> Option<(usize, usize)> {
    let size = file_size(bytes)?;
    let bytes = bytes.get(..size)?;
    let header_size = dword(bytes, 4)? as usize;
    let expected = dword(bytes, 52)?;
    let description_units = dword(bytes, 60)? as usize;
    if description_units != 0 {
        let description = dword(bytes, 64)? as usize;
        let end = description.checked_add(description_units.checked_mul(2)?)?;
        if description < HEADER_MIN || description % 2 != 0 || end > header_size {
            return None;
        }
    }
    let mut position = header_size;
    let mut count = 1;
    while position < size {
        let record = bytes.get(position..)?;
        let kind = dword(record, 0)?;
        let length = dword(record, 4)? as usize;
        let next = position.checked_add(length)?;
        if kind == HEADER || length < 8 || length % 4 != 0 || next > size {
            return None;
        }
        count += 1;
        if kind == EOF {
            return (length >= EOF_MIN && next == size && count == expected)
                .then_some((size, header_size));
        }
        position = next;
    }
    None
}

fn insert(bytes: Vec<u8>, header_size: usize) -> usize {
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    FILES
        .lock()
        .unwrap()
        .insert(handle, Arc::new(Metafile { bytes, header_size }));
    handle
}

fn load_file(path: &std::path::Path) -> Result<usize, u32> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(|error| crate::storage::file_error(&error))?;
    let mut header = [0; HEADER_MIN];
    file.read_exact(&mut header).map_err(|_| BAD_FORMAT)?;
    let size = file_size(&header).ok_or(BAD_FORMAT)?;
    if file
        .metadata()
        .map_err(|error| crate::storage::file_error(&error))?
        .len()
        < size as u64
    {
        return Err(BAD_FORMAT);
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| 8u32)?;
    // Grow the buffer as the file is read, including when the file is truncated
    // after the size check.
    bytes.extend_from_slice(&header);
    file.take((size - HEADER_MIN) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD_FORMAT)?;
    let (_, header_size) = validate(&bytes).ok_or(BAD_FORMAT)?;
    Ok(insert(bytes, header_size))
}

pub unsafe extern "win64" fn GetEnhMetaFileW(name: *const u16) -> usize {
    let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
        mead_rt::set_guest_last_error(87);
        return 0;
    };
    match crate::storage::host_path(&name)
        .map_err(|error| crate::storage::file_error(&error))
        .and_then(|path| load_file(&path))
    {
        Ok(handle) => handle,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn SetEnhMetaFileBits(size: u32, data: *const u8) -> usize {
    if data.is_null() || size == 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let source = unsafe { std::slice::from_raw_parts(data, size as usize) };
    let Some((length, header_size)) = validate(source) else {
        mead_rt::set_guest_last_error(BAD_FORMAT);
        return 0;
    };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(length).is_err() {
        mead_rt::set_guest_last_error(8);
        return 0;
    }
    bytes.extend_from_slice(&source[..length]);
    insert(bytes, header_size)
}

unsafe fn copy_metafile(handle: usize, capacity: u32, output: *mut u8, header_only: bool) -> u32 {
    let files = FILES.lock().unwrap();
    let Some(file) = files.get(&handle) else {
        mead_rt::set_guest_last_error(INVALID_HANDLE);
        return 0;
    };
    let length = if header_only {
        file.header_size
    } else {
        file.bytes.len()
    };
    if output.is_null() {
        return length as u32;
    }
    let count = length.min(capacity as usize);
    unsafe { output.copy_from_nonoverlapping(file.bytes.as_ptr(), count) };
    count as u32
}

pub unsafe extern "win64" fn GetEnhMetaFileHeader(
    handle: usize,
    size: u32,
    output: *mut u8,
) -> u32 {
    unsafe { copy_metafile(handle, size, output, true) }
}

pub unsafe extern "win64" fn GetEnhMetaFileBits(handle: usize, size: u32, output: *mut u8) -> u32 {
    unsafe { copy_metafile(handle, size, output, false) }
}

pub extern "win64" fn DeleteEnhMetaFile(handle: usize) -> i32 {
    if FILES.lock().unwrap().remove(&handle).is_none() {
        mead_rt::set_guest_last_error(INVALID_HANDLE);
        return 0;
    }
    1
}

struct BitmapRecord<'a> {
    target: [i32; 4],
    source: [i32; 4],
    info: &'a [u8],
    pixels: &'a [u8],
    rop: u32,
}

enum DrawRecord<'a> {
    Bitmap(BitmapRecord<'a>),
    StretchMode(i32),
}

fn signed(bytes: &[u8], offset: usize) -> Option<i32> {
    dword(bytes, offset).map(|value| value as i32)
}

fn range(record: &[u8], offset: usize) -> Option<&[u8]> {
    let start = dword(record, offset)? as usize;
    let length = dword(record, offset + 4)? as usize;
    if start < 80 {
        return None;
    }
    record.get(start..start.checked_add(length)?)
}

fn map_extent(origin: i32, length: i32, bounds: [i32; 2], target: [i32; 2]) -> Option<[i32; 2]> {
    let span = i128::from(bounds[1]) - i128::from(bounds[0]) + 1;
    if span <= 0 {
        return None;
    }
    let scale = i128::from(target[1]) - i128::from(target[0]);
    let map =
        |p: i128| i128::from(target[0]) + ((p - i128::from(bounds[0])) * scale).div_euclid(span);
    let start = map(i128::from(origin));
    let end = map(i128::from(origin) + i128::from(length));
    Some([i32::try_from(start).ok()?, i32::try_from(end - start).ok()?])
}

fn bitmap_record<'a>(
    record: &'a [u8],
    bounds: [i32; 4],
    dest: [i32; 4],
) -> Option<BitmapRecord<'a>> {
    let info = range(record, 48)?;
    let pixels = range(record, 56)?;
    let header = dword(info, 0)? as usize;
    if header < 40 || header > info.len() || dword(record, 64)? != 0 || dword(info, 16)? != 0 {
        return None;
    }
    let width = usize::try_from(signed(info, 4)?).ok()?;
    let height = signed(info, 8)?.checked_abs()? as usize;
    let format = dword(info, 12)?;
    let bits = match format {
        0x0018_0001 => 24,
        0x0020_0001 => 32,
        _ => return None,
    };
    let stride = width.checked_mul(bits)?.div_ceil(32).checked_mul(4)?;
    if width == 0 || height == 0 || stride.checked_mul(height)? > pixels.len() {
        return None;
    }
    let source = [
        signed(record, 32)?,
        signed(record, 36)?,
        signed(record, 40)?,
        signed(record, 44)?,
    ];
    for (origin, length, limit) in [
        (source[0], source[2], width),
        (source[1], source[3], height),
    ] {
        let end = origin.checked_add(length)?;
        if origin.min(end) < 0 || origin.max(end) as usize > limit || length == 0 {
            return None;
        }
    }
    let [x, w] = map_extent(
        signed(record, 24)?,
        signed(record, 72)?,
        [bounds[0], bounds[2]],
        [dest[0], dest[2]],
    )?;
    let [y, h] = map_extent(
        signed(record, 28)?,
        signed(record, 76)?,
        [bounds[1], bounds[3]],
        [dest[1], dest[3]],
    )?;
    Some(BitmapRecord {
        target: [x, y, w, h],
        source,
        info,
        pixels,
        rop: dword(record, 68)?,
    })
}

fn playback_records(file: &Metafile, dest: [i32; 4]) -> Result<Vec<DrawRecord<'_>>, u32> {
    let bounds = [8, 12, 16, 20].map(|offset| signed(&file.bytes, offset).unwrap());
    let mut output = Vec::new();
    let mut remaining = &file.bytes[file.header_size..];
    while !remaining.is_empty() {
        // The loader has already validated the framing of each record.
        let kind = dword(remaining, 0).unwrap();
        let length = dword(remaining, 4).unwrap() as usize;
        let (record, rest) = remaining.split_at(length);
        remaining = rest;
        match kind {
            14 => break,
            17 if signed(record, 8) == Some(1) => {} // MM_TEXT
            21 => {
                let mode = signed(record, 8)
                    .filter(|mode| (1..=4).contains(mode))
                    .ok_or(BAD_FORMAT)?;
                output.push(DrawRecord::StretchMode(mode));
            }
            81 => output.push(DrawRecord::Bitmap(
                bitmap_record(record, bounds, dest).ok_or(BAD_FORMAT)?,
            )),
            _ => return Err(50),
        }
    }
    Ok(output)
}

pub unsafe extern "win64" fn PlayEnhMetaFile(
    dc: usize,
    handle: usize,
    bounds: *const [i32; 4],
) -> i32 {
    use super::linux_gdi::{RestoreDC, SaveDC, SetStretchBltMode, StretchDIBits};
    if bounds.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let file = FILES.lock().unwrap().get(&handle).cloned();
    let Some(file) = file else {
        mead_rt::set_guest_last_error(INVALID_HANDLE);
        return 0;
    };
    let dest = unsafe { bounds.read_unaligned() };
    let records = match playback_records(&file, dest) {
        Ok(records) => records,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            return 0;
        }
    };
    let level = SaveDC(dc);
    if level == 0 {
        mead_rt::set_guest_last_error(INVALID_HANDLE);
        return 0;
    }
    let success = records.into_iter().all(|record| match record {
        DrawRecord::StretchMode(mode) => SetStretchBltMode(dc, mode) != 0,
        DrawRecord::Bitmap(bitmap) => {
            let [x, y, w, h] = bitmap.target;
            let [sx, sy, sw, sh] = bitmap.source;
            w == 0
                || h == 0
                || unsafe {
                    StretchDIBits(
                        dc,
                        x,
                        y,
                        w,
                        h,
                        sx,
                        sy,
                        sw,
                        sh,
                        bitmap.pixels.as_ptr(),
                        bitmap.info.as_ptr(),
                        0,
                        bitmap.rop,
                    )
                } != 0
        }
    });
    RestoreDC(dc, level);
    i32::from(success)
}

pub(super) fn contains(handle: usize) -> bool {
    handle >= 0x100e_0000
        && handle < NEXT.load(Ordering::Relaxed)
        && FILES.lock().unwrap().contains_key(&handle)
}

#[test]
fn metafile_copies_bits_and_rejects_invalid_record_lengths() {
    let mut data = [0u8; HEADER_MIN + EOF_MIN];
    for (offset, value) in [
        (0, HEADER),
        (4, HEADER_MIN as u32),
        (40, 0x464d_4520),
        (44, 0x10000),
        (48, data.len() as u32),
        (52, 2),
        (HEADER_MIN, EOF),
        (HEADER_MIN + 4, EOF_MIN as u32),
        (HEADER_MIN + 16, EOF_MIN as u32),
    ] {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    let original = data;
    let handle = unsafe { SetEnhMetaFileBits(data.len() as u32, data.as_ptr()) };
    assert_ne!(handle, 0);
    data.fill(0);
    assert_eq!(super::linux_gdi::GetObjectType(handle), 13);
    assert_eq!(
        unsafe { GetEnhMetaFileHeader(handle, 0, std::ptr::null_mut()) },
        HEADER_MIN as u32
    );
    let mut output = [0xaa; 8];
    assert_eq!(
        unsafe { GetEnhMetaFileHeader(handle, 4, output.as_mut_ptr()) },
        4
    );
    assert_eq!(&output[..4], &original[..4]);
    assert_eq!(&output[4..], &[0xaa; 4]);
    assert_eq!(
        unsafe { GetEnhMetaFileBits(handle, data.len() as u32, data.as_mut_ptr()) },
        data.len() as u32
    );
    assert_eq!(data, original);
    assert_eq!(DeleteEnhMetaFile(handle), 1);
    assert_eq!(DeleteEnhMetaFile(handle), 0);
    data[HEADER_MIN + 4] = 0;
    assert_eq!(
        unsafe { SetEnhMetaFileBits(data.len() as u32, data.as_ptr()) },
        0
    );
}

#[test]
fn playback_scales_embedded_pixels_and_rejects_out_of_bounds_data() {
    use super::{CreateCompatibleDC, DeleteDC, DeleteObject, SelectObject, linux_gdi};

    let mut data = vec![0; HEADER_MIN + 124 + EOF_MIN];
    let size = data.len() as u32;
    let mut store = |offset: usize, value: u32| {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    for (offset, value) in [
        (0, HEADER),
        (4, HEADER_MIN as u32),
        (40, 0x464d_4520),
        (44, 0x10000),
        (48, size),
        (52, 3),
    ] {
        store(offset, value);
    }
    for (offset, value) in [
        (0, 81),
        (4, 124),
        (40, 1),
        (44, 1),
        (48, 80),
        (52, 40),
        (56, 120),
        (60, 4),
        (68, 0x00cc_0020),
        (72, 1),
        (76, 1),
        (80, 40),
        (84, 1),
        (88, 1),
        (92, 0x0020_0001),
        (120, 0x00ff_0000),
        (124, EOF),
        (128, EOF_MIN as u32),
    ] {
        store(HEADER_MIN + offset, value);
    }
    let dc = CreateCompatibleDC(0);
    let bitmap = unsafe { linux_gdi::CreateBitmap(3, 3, 1, 32, std::ptr::null()) };
    assert_ne!(SelectObject(dc, bitmap), 0);
    let handle = unsafe { SetEnhMetaFileBits(size, data.as_ptr()) };
    assert_ne!(handle, 0);
    assert_eq!(unsafe { PlayEnhMetaFile(dc, handle, &[1, 1, 3, 3]) }, 1);
    let pixels = linux_gdi::bitmap_image(bitmap).unwrap().pixels;
    assert_eq!(pixels[4], 0xffff_0000);
    assert_eq!(pixels[8], 0xffff_0000);
    assert_ne!(pixels[0], 0xffff_0000);
    assert_eq!(DeleteEnhMetaFile(handle), 1);
    data[HEADER_MIN + 60] = 3;
    let handle = unsafe { SetEnhMetaFileBits(size, data.as_ptr()) };
    assert_ne!(handle, 0);
    assert_eq!(unsafe { PlayEnhMetaFile(dc, handle, &[0, 0, 3, 3]) }, 0);
    assert_eq!(linux_gdi::bitmap_image(bitmap).unwrap().pixels, pixels);
    assert_eq!(DeleteEnhMetaFile(handle), 1);
    assert_eq!(DeleteDC(dc), 1);
    assert_eq!(DeleteObject(bitmap), 1);
}

struct Recording {
    path: Option<std::path::PathBuf>,
    frame: Option<[i32; 4]>,
    description: Vec<u16>,
    device: [i32; 4],
    bounds: Option<[i32; 4]>,
    records: Vec<u8>,
    count: u32,
}

const RECORDING_BASE: usize = 0x101e_0000;
static RECORDINGS: Mutex<std::collections::BTreeMap<usize, Recording>> =
    Mutex::new(std::collections::BTreeMap::new());
static NEXT_RECORDING: AtomicUsize = AtomicUsize::new(RECORDING_BASE);

pub(super) fn is_recording(handle: usize) -> bool {
    handle >= RECORDING_BASE
        && handle < NEXT_RECORDING.load(Ordering::Relaxed)
        && RECORDINGS.lock().unwrap().contains_key(&handle)
}

pub unsafe extern "win64" fn CreateEnhMetaFileW(
    reference: usize,
    name: *const u16,
    frame: *const [i32; 4],
    description: *const u16,
) -> usize {
    let path = if name.is_null() {
        None
    } else {
        let Some(name) = (unsafe { mead_rt::wide_to_string(name) }) else {
            return 0;
        };
        match crate::storage::writable_host_path(&name) {
            Ok(path) => Some(path),
            Err(error) => {
                mead_rt::set_guest_last_error(crate::storage::file_error(&error));
                return 0;
            }
        }
    };
    let mut units = Vec::new();
    if !description.is_null() {
        for index in 0..32768 {
            let unit = unsafe { description.add(index).read_unaligned() };
            units.push(unit);
            if units.ends_with(&[0, 0]) {
                break;
            }
        }
        if !units.ends_with(&[0, 0]) {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
    }
    let width = super::GetDeviceCaps(reference, 8);
    let height = super::GetDeviceCaps(reference, 10);
    let mm = |pixels, dpi: i32| {
        ((i64::from(pixels) * 254 + 5 * i64::from(dpi)) / (10 * i64::from(dpi.max(1)))) as i32
    };
    let device = [
        width,
        height,
        mm(width, super::GetDeviceCaps(reference, 88)),
        mm(height, super::GetDeviceCaps(reference, 90)),
    ];
    let handle = NEXT_RECORDING.fetch_add(1, Ordering::Relaxed);
    RECORDINGS.lock().unwrap().insert(
        handle,
        Recording {
            path,
            frame: (!frame.is_null()).then(|| unsafe { frame.read_unaligned() }),
            description: units,
            device,
            bounds: None,
            records: Vec::new(),
            count: 0,
        },
    );
    handle
}

fn store(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(super) unsafe fn record_dib(
    dc: usize,
    target: [i32; 4],
    source: [i32; 4],
    bits: *const u8,
    info: *const u8,
    usage: u32,
    rop: u32,
) -> Option<i32> {
    if dc < RECORDING_BASE || dc >= NEXT_RECORDING.load(Ordering::Relaxed) {
        return None;
    }
    let mut recordings = RECORDINGS.lock().unwrap();
    let recording = recordings.get_mut(&dc)?;
    let encode = || -> Option<(Vec<u8>, [i32; 4])> {
        if bits.is_null() || info.is_null() || usage != 0 {
            return None;
        }
        let read = |offset| unsafe { info.add(offset).cast::<u32>().read_unaligned() };
        if read(0) < 40 || read(16) != 0 {
            return None;
        }
        let width = usize::try_from(read(4) as i32).ok()?;
        let height = (read(8) as i32).checked_abs()? as usize;
        let depth = match read(12) {
            0x0018_0001 => 24,
            0x0020_0001 => 32,
            _ => return None,
        };
        if width == 0 || height == 0 {
            return None;
        }
        for (origin, length, limit) in [
            (source[0], source[2], width),
            (source[1], source[3], height),
        ] {
            let end = origin.checked_add(length)?;
            if length == 0 || origin.min(end) < 0 || origin.max(end) as usize > limit {
                return None;
            }
        }
        let data_len = width
            .checked_mul(depth)?
            .div_ceil(32)
            .checked_mul(4)?
            .checked_mul(height)?;
        let record_len = 120usize.checked_add(data_len)?;
        let file_len = recording
            .records
            .len()
            .checked_add(record_len)?
            .checked_add(HEADER_MIN + EOF_MIN + recording.description.len() * 2 + 3)?;
        if file_len > u32::MAX as usize {
            return None;
        }
        let [x, y, w, h] = target;
        if w == 0 || h == 0 {
            return None;
        }
        let right = x.checked_add(w)?;
        let bottom = y.checked_add(h)?;
        let bounds = [
            x.min(right),
            y.min(bottom),
            x.max(right) - 1,
            y.max(bottom) - 1,
        ];
        let mut record = Vec::new();
        record.try_reserve_exact(record_len).ok()?;
        record.resize(120, 0);
        for (offset, value) in [
            (0, 81),
            (4, record_len as u32),
            (48, 80),
            (52, 40),
            (56, 120),
            (60, data_len as u32),
            (68, rop),
        ] {
            store(&mut record, offset, value);
        }
        let fields = bounds.into_iter().chain([x, y]).chain(source);
        for (index, value) in fields.enumerate() {
            store(&mut record, 8 + index * 4, value as u32);
        }
        store(&mut record, 72, w as u32);
        store(&mut record, 76, h as u32);
        record[80..120].copy_from_slice(unsafe { std::slice::from_raw_parts(info, 40) });
        store(&mut record, 80, 40);
        // Uncompressed true-color records use no palette or embedded profile.
        record[112..120].fill(0);
        record.extend_from_slice(unsafe { std::slice::from_raw_parts(bits, data_len) });
        Some((record, bounds))
    };
    let Some((record, bounds)) = encode() else {
        mead_rt::set_guest_last_error(87);
        return Some(0);
    };
    recording.records.extend(record);
    recording.count += 1;
    recording.bounds = Some(recording.bounds.map_or(bounds, |previous| {
        [
            previous[0].min(bounds[0]),
            previous[1].min(bounds[1]),
            previous[2].max(bounds[2]),
            previous[3].max(bounds[3]),
        ]
    }));
    Some(source[3].abs())
}

pub extern "win64" fn CloseEnhMetaFile(dc: usize) -> usize {
    let Some(recording) = RECORDINGS.lock().unwrap().remove(&dc) else {
        mead_rt::set_guest_last_error(INVALID_HANDLE);
        return 0;
    };
    let header_size = (HEADER_MIN + recording.description.len() * 2).next_multiple_of(4);
    let size = header_size + recording.records.len() + EOF_MIN;
    let mut bytes = vec![0; header_size];
    let bounds = recording.bounds.unwrap_or([0, 0, -1, -1]);
    let frame = recording.frame.unwrap_or_else(|| {
        let [w, h, mmw, mmh] = recording.device;
        let scale = |pixels, millimeters, screen: i32| {
            (i64::from(pixels) * i64::from(millimeters) * 100 / i64::from(screen.max(1)))
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
        };
        [
            scale(bounds[0], mmw, w),
            scale(bounds[1], mmh, h),
            scale(bounds[2], mmw, w),
            scale(bounds[3], mmh, h),
        ]
    });
    for (index, value) in bounds.into_iter().chain(frame).enumerate() {
        store(&mut bytes, 8 + index * 4, value as u32);
    }
    for (index, value) in recording.device.into_iter().enumerate() {
        store(&mut bytes, 72 + index * 4, value as u32);
    }
    for (offset, value) in [
        (0, HEADER),
        (4, header_size as u32),
        (40, 0x464d_4520),
        (44, 0x10000),
        (48, size as u32),
        (52, recording.count + 2),
        (56, 1),
        (60, recording.description.len() as u32),
        (
            64,
            if recording.description.is_empty() {
                0
            } else {
                HEADER_MIN as u32
            },
        ),
    ] {
        store(&mut bytes, offset, value);
    }
    for (pair, unit) in bytes[HEADER_MIN..]
        .chunks_exact_mut(2)
        .zip(recording.description)
    {
        pair.copy_from_slice(&unit.to_le_bytes());
    }
    bytes.extend(recording.records);
    let mut eof = [0; EOF_MIN];
    store(&mut eof, 0, EOF);
    store(&mut eof, 4, EOF_MIN as u32);
    store(&mut eof, 16, EOF_MIN as u32);
    bytes.extend(eof);
    if let Some(path) = recording.path {
        if let Err(error) = std::fs::write(path, &bytes) {
            mead_rt::set_guest_last_error(crate::storage::file_error(&error));
            return 0;
        }
    }
    insert(bytes, header_size)
}

#[test]
fn recording_round_trips_a_dib_and_consumes_the_context() {
    use super::{CreateCompatibleDC, DeleteDC, DeleteObject, SelectObject, linux_gdi};

    let description = [65u16, 0, 66, 0, 0];
    let reference = 0;
    let recording = unsafe {
        CreateEnhMetaFileW(
            reference,
            std::ptr::null(),
            &[0, 0, 100, 100],
            description.as_ptr(),
        )
    };
    assert_eq!(linux_gdi::GetObjectType(recording), 12);
    let info = [40u32, 1, 1, 0x0020_0001, 0, 4, 0, 0, 0, 0];
    let pixel = 0x0000_ff00u32;
    assert_eq!(
        unsafe {
            linux_gdi::StretchDIBits(
                recording,
                3,
                4,
                1,
                1,
                0,
                0,
                1,
                1,
                (&pixel as *const u32).cast(),
                info.as_ptr().cast(),
                0,
                0x00cc_0020,
            )
        },
        1
    );
    let handle = CloseEnhMetaFile(recording);
    assert_ne!(handle, 0);
    assert_eq!(CloseEnhMetaFile(recording), 0);
    let mut header = [0u8; HEADER_MIN + 12];
    assert_eq!(
        unsafe { GetEnhMetaFileHeader(handle, header.len() as u32, header.as_mut_ptr()) },
        header.len() as u32
    );
    assert_eq!(dword(&header, 52), Some(3));
    assert_eq!(dword(&header, 60), Some(5));
    let dc = CreateCompatibleDC(0);
    let bitmap = unsafe { linux_gdi::CreateBitmap(1, 1, 1, 32, std::ptr::null()) };
    assert_ne!(SelectObject(dc, bitmap), 0);
    assert_eq!(unsafe { PlayEnhMetaFile(dc, handle, &[0, 0, 1, 1]) }, 1);
    assert_eq!(
        linux_gdi::bitmap_image(bitmap).unwrap().pixels,
        [0xff00_ff00]
    );
    assert_eq!(DeleteEnhMetaFile(handle), 1);
    assert_eq!(DeleteDC(dc), 1);
    assert_eq!(DeleteObject(bitmap), 1);
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn convert_wmf(bytes: &[u8], recording: usize) -> Result<(), u32> {
    if !matches!(word(bytes, 0), Some(1 | 2)) || word(bytes, 2) != Some(9) {
        return Err(BAD_FORMAT);
    }
    let length = (dword(bytes, 6).ok_or(BAD_FORMAT)? as usize)
        .checked_mul(2)
        .ok_or(BAD_FORMAT)?;
    let mut records = bytes.get(18..length).ok_or(BAD_FORMAT)?;
    while !records.is_empty() {
        let length = (dword(records, 0).ok_or(BAD_FORMAT)? as usize)
            .checked_mul(2)
            .filter(|length| *length >= 6)
            .ok_or(BAD_FORMAT)?;
        let record = records.get(..length).ok_or(BAD_FORMAT)?;
        records = &records[length..];
        let parameters = &record[6..];
        let param = |index| word(parameters, index * 2);
        let coordinate = |index| {
            param(index)
                .map(|value| i32::from(value as i16))
                .ok_or(BAD_FORMAT)
        };
        let (base, usage) = match word(record, 4).unwrap() {
            0 if parameters.is_empty() && records.is_empty() => return Ok(()),
            0 => return Err(BAD_FORMAT),
            0x0103 if param(0) == Some(1) => continue, // MM_TEXT.
            0x0f43 => (3, param(2).ok_or(BAD_FORMAT)?), // META_STRETCHDIB.
            0x0b41 => (2, 0),                          // META_DIBSTRETCHBLT.
            _ => return Err(50),
        };
        let source = [
            coordinate(base + 3)?,
            coordinate(base + 2)?,
            coordinate(base + 1)?,
            coordinate(base)?,
        ];
        let target = [
            coordinate(base + 7)?,
            coordinate(base + 6)?,
            coordinate(base + 5)?,
            coordinate(base + 4)?,
        ];
        let info = parameters.get((base + 8) * 2..).ok_or(BAD_FORMAT)?;
        let header_size = dword(info, 0)
            .filter(|size| *size >= 40)
            .ok_or(BAD_FORMAT)? as usize;
        if usage != 0 || dword(info, 16) != Some(0) {
            return Err(50);
        }
        let width = usize::try_from(signed(info, 4).ok_or(BAD_FORMAT)?).map_err(|_| BAD_FORMAT)?;
        let height = signed(info, 8)
            .and_then(i32::checked_abs)
            .ok_or(BAD_FORMAT)? as usize;
        let depth = match dword(info, 12) {
            Some(0x0018_0001) => 24,
            Some(0x0020_0001) => 32,
            _ => return Err(50),
        };
        let stride = width.checked_mul(depth).ok_or(BAD_FORMAT)?.div_ceil(32) * 4;
        let pixels = stride.checked_mul(height).ok_or(BAD_FORMAT)?;
        // A true-color header can still carry an optional optimization table.
        let colors = dword(info, 32).ok_or(BAD_FORMAT)? as usize;
        let start = colors
            .checked_mul(4)
            .and_then(|size| size.checked_add(header_size))
            .ok_or(BAD_FORMAT)?;
        let end = start.checked_add(pixels).ok_or(BAD_FORMAT)?;
        let bits = info.get(start..end).ok_or(BAD_FORMAT)?;
        let rop = dword(parameters, 0).ok_or(BAD_FORMAT)?;
        if unsafe {
            record_dib(
                recording,
                target,
                source,
                bits.as_ptr(),
                info.as_ptr(),
                0,
                rop,
            )
        }
        .unwrap_or(0)
            == 0
        {
            return Err(BAD_FORMAT);
        }
    }
    Err(BAD_FORMAT)
}

pub unsafe extern "win64" fn SetWinMetaFileBits(
    size: u32,
    data: *const u8,
    reference: usize,
    picture: *const i32,
) -> usize {
    if data.is_null() || size < 18 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let mut frame = None;
    if !picture.is_null() {
        let [mode, width, height] = unsafe { picture.cast::<[i32; 3]>().read_unaligned() };
        if !matches!(mode, 1 | 7 | 8) {
            mead_rt::set_guest_last_error(50);
            return 0;
        }
        if matches!(mode, 7 | 8) && width > 0 && height > 0 {
            frame = Some([0, 0, width, height]);
        }
    }
    let recording = unsafe {
        CreateEnhMetaFileW(
            reference,
            std::ptr::null(),
            frame.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
            std::ptr::null(),
        )
    };
    if recording == 0 {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
    if let Err(error) = convert_wmf(bytes, recording) {
        RECORDINGS.lock().unwrap().remove(&recording);
        mead_rt::set_guest_last_error(error);
        return 0;
    }
    CloseEnhMetaFile(recording)
}

#[test]
fn converts_classic_stretch_dib_and_rejects_short_bitmap_data() {
    let mut bytes = vec![0; 18 + 72 + 6];
    let total = bytes.len() as u32;
    for (offset, value) in [
        (0, 1u16),
        (2, 9),
        (4, 0x300),
        (22, 0x0f43),
        (30, 1),
        (32, 1),
        (38, 1),
        (40, 1),
    ] {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (6, total / 2),
        (18, 36),
        (24, 0x00cc_0020),
        (46, 40),
        (50, 1),
        (54, 1),
        (58, 0x0020_0001),
        (86, 0x0000_ff00),
        (90, 3),
    ] {
        store(&mut bytes, offset, value);
    }
    let picture = [8, 100, 200];
    let handle = unsafe { SetWinMetaFileBits(total, bytes.as_ptr(), 0, picture.as_ptr()) };
    assert_ne!(handle, 0);
    let file = FILES.lock().unwrap().get(&handle).cloned().unwrap();
    assert_eq!(dword(&file.bytes, 32), Some(100));
    assert_eq!(dword(&file.bytes, 36), Some(200));
    let records = playback_records(&file, [0, 0, 1, 1]).unwrap();
    let [DrawRecord::Bitmap(bitmap)] = records.as_slice() else {
        panic!("expected bitmap")
    };
    assert_eq!(bitmap.pixels, &0x0000_ff00u32.to_le_bytes());
    assert_eq!(DeleteEnhMetaFile(handle), 1);
    store(&mut bytes, 54, 2);
    assert_eq!(
        unsafe { SetWinMetaFileBits(total, bytes.as_ptr(), 0, picture.as_ptr()) },
        0
    );
}
