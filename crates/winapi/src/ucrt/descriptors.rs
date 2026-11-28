//! CRT file descriptor ownership over Mead's Win32 handles.

use crate::{msvcrt, storage};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

const EBADF: i32 = 9;
const EMFILE: i32 = 24;
const EINVAL: i32 = 22;
const O_TEXT: i32 = 0x4000;
const O_BINARY: i32 = 0x8000;
const O_WTEXT: i32 = 0x10000;
const O_U16TEXT: i32 = 0x20000;
const O_U8TEXT: i32 = 0x40000;
const CRT_PERMISSION_BITS: i32 = 0x180;
const CRT_WRITE_PERMISSION: i32 = 0x80;
static CREATION_MASK: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

const LIMIT: usize = 8192;

#[derive(Clone)]
struct Descriptor {
    handle: usize,
    mode: i32,
    input: Arc<Mutex<TextInput>>,
}

#[derive(Default)]
struct TextInput {
    pending: std::collections::VecDeque<u8>,
    low_surrogate: Option<u16>,
    eof: bool,
}

impl Descriptor {
    fn new(handle: usize, mode: i32) -> Self {
        Self { handle, mode, input: Arc::default() }
    }
}

static DESCRIPTORS: LazyLock<Mutex<Vec<Option<Descriptor>>>> = LazyLock::new(|| {
    Mutex::new(
        [
            mead_console::HSTD_INPUT,
            mead_console::HSTD_OUTPUT,
            mead_console::HSTD_ERROR,
        ]
        .map(|handle| {
            Some(Descriptor::new(handle, O_TEXT))
        })
        .to_vec(),
    )
});

const LEGACY_BLOCK_SIZE: usize = 32;

#[repr(C)]
struct LegacyIoInfo {
    handle: AtomicUsize,
    flags: AtomicU8,
    reserved: [u8; 47],
}

const _: () = assert!(std::mem::size_of::<LegacyIoInfo>() == 56);

struct LegacyIoTable {
    entries: Box<[LegacyIoInfo]>,
    blocks: Box<[usize]>,
}

static LEGACY_IO: OnceLock<LegacyIoTable> = OnceLock::new();

pub(crate) fn legacy_io_table() -> usize {
    let descriptors = DESCRIPTORS.lock().unwrap();
    LEGACY_IO.get_or_init(|| {
        let entries = (0..LIMIT).map(|_| LegacyIoInfo {
            handle: AtomicUsize::new(usize::MAX),
            flags: AtomicU8::new(0),
            reserved: [0; 47],
        }).collect::<Box<[_]>>();
        for (fd, entry) in descriptors.iter().enumerate() {
            update_legacy_entry(&entries[fd], entry.as_ref());
        }
        let blocks = entries.chunks_exact(LEGACY_BLOCK_SIZE)
            .map(|block| block.as_ptr() as usize).collect();
        LegacyIoTable { entries, blocks }
    }).blocks.as_ptr() as usize
}

fn update_legacy_entry(info: &LegacyIoInfo, entry: Option<&Descriptor>) {
    let (handle, flags) = entry.map_or((usize::MAX, 0), |entry| {
        let kind = match storage::GetFileType(entry.handle) {
            2 => 0x40, // FDEV
            3 => 0x08, // FPIPE
            _ => 0,
        };
        let text = if entry.mode == O_BINARY { 0 } else { 0x80 };
        (entry.handle, 1 | kind | text)
    });
    info.handle.store(handle, Relaxed);
    info.flags.store(flags, Relaxed);
}

fn sync_legacy_entry(fd: usize, entry: Option<&Descriptor>) {
    if let Some(table) = LEGACY_IO.get() {
        update_legacy_entry(&table.entries[fd], entry);
    }
}

fn legacy_detached(fd: usize) -> bool {
    LEGACY_IO.get().and_then(|table| table.entries.get(fd))
        .is_some_and(|info| info.handle.load(Relaxed) == usize::MAX)
}

fn errno(code: i32) -> i32 {
    unsafe { (msvcrt::_errno() as *mut i32).write(code) };
    -1
}

fn allocate(table: &mut Vec<Option<Descriptor>>, descriptor: Descriptor) -> Result<i32, i32> {
    if let Some(index) = table.iter().position(Option::is_none) {
        sync_legacy_entry(index, Some(&descriptor));
        table[index] = Some(descriptor);
        return Ok(index as i32);
    }
    if table.len() == LIMIT {
        return Err(EMFILE);
    }
    sync_legacy_entry(table.len(), Some(&descriptor));
    table.push(Some(descriptor));
    Ok((table.len() - 1) as i32)
}

fn lookup(table: &[Option<Descriptor>], fd: i32) -> Result<Descriptor, i32> {
    table
        .get(fd as usize)
        .cloned()
        .flatten()
        .filter(|entry| !legacy_detached(fd as usize) && storage::is_crt_file_handle(entry.handle))
        .ok_or(EBADF)
}

fn duplicate(entry: Descriptor) -> Result<Descriptor, i32> {
    if let Some(handle) = storage::anonymous_pipe::duplicate(entry.handle) {
        return Ok(Descriptor { handle, ..entry });
    }
    let handle = storage::duplicate_file_handle(entry.handle).map_err(|error| {
        match error.raw_os_error() {
            Some(23 | 24) => EMFILE,
            _ => EBADF,
        }
    })?;
    Ok(Descriptor { handle, ..entry })
}

fn mode(flags: i32) -> i32 {
    if flags & O_BINARY != 0 {
        O_BINARY
    } else if flags & O_TEXT != 0 {
        O_TEXT
    } else if flags & O_U8TEXT != 0 {
        O_U8TEXT
    } else if flags & O_U16TEXT != 0 {
        O_U16TEXT
    } else if flags & O_WTEXT != 0 {
        O_WTEXT
    } else {
        let mut default = O_TEXT;
        unsafe { super::get_fmode(&mut default) };
        default
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn descriptor_uses_utf8(fd: i32) -> bool {
    lookup(&DESCRIPTORS.lock().unwrap(), fd).is_ok_and(|entry| entry.mode == O_U8TEXT)
}

#[cfg(target_os = "linux")]
pub(crate) fn clear_descriptor_eof(fd: i32) {
    let entry = lookup(&DESCRIPTORS.lock().unwrap(), fd);
    if let Ok(entry) = entry {
        entry.input.lock().unwrap().eof = false;
    }
}

pub(crate) fn close_stream_descriptor(fd: i32, handle: usize) {
    let mut table = DESCRIPTORS.lock().unwrap();
    let Some(slot) = table.get_mut(fd as usize) else { return };
    if slot.as_ref().is_some_and(|entry| entry.handle == handle) {
        *slot = None;
        let detached = legacy_detached(fd as usize);
        sync_legacy_entry(fd as usize, None);
        drop(table);
        if !detached {
            storage::CloseHandle(handle);
        }
    }
}

pub extern "win64" fn get_osfhandle(fd: i32) -> usize {
    lookup(&DESCRIPTORS.lock().unwrap(), fd).map_or_else(
        |error| {
            errno(error);
            usize::MAX
        },
        |entry| entry.handle,
    )
}

pub extern "win64" fn open_osfhandle(handle: usize, flags: i32) -> i32 {
    if !storage::is_crt_file_handle(handle) {
        return errno(EBADF);
    }
    allocate(
        &mut DESCRIPTORS.lock().unwrap(),
        Descriptor::new(handle, mode(flags)),
    )
    .unwrap_or_else(errno)
}

pub extern "win64" fn umask(mask: i32) -> i32 {
    CREATION_MASK.swap(mask, std::sync::atomic::Ordering::Relaxed)
}

pub unsafe extern "win64" fn umask_s(mask: i32, previous: *mut i32) -> i32 {
    if previous.is_null() || mask & !CRT_PERMISSION_BITS != 0 {
        errno(EINVAL);
        return EINVAL;
    }
    unsafe { previous.write_unaligned(umask(mask)) };
    0
}

pub unsafe extern "win64" fn open_fd(path: *const u8, flags: i32, permissions: i32) -> i32 {
    if path.is_null() {
        return errno(EINVAL);
    }
    let path = unsafe { std::ffi::CStr::from_ptr(path.cast()) };
    let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
    unsafe { open_wide_fd(wide.as_ptr(), flags, permissions) }
}

fn sharing_flags(sharing: i32, flags: i32) -> Option<u32> {
    let sharing = match sharing {
        0x10 => 0, // _SH_DENYRW
        0x20 => 1, // _SH_DENYWR
        0x30 => 2, // _SH_DENYRD
        0x40 => 3, // _SH_DENYNO
        0x80 => u32::from(flags & 3 == 0), // _SH_SECURE
        _ => return None,
    };
    Some(sharing)
}

pub unsafe extern "win64" fn sopen(path: *const u8, flags: i32, sharing: i32, permissions: i32) -> i32 {
    let wide = unsafe { storage::ansi_path(path) };
    unsafe { wsopen(wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), flags, sharing, permissions) }
}

pub unsafe extern "win64" fn wsopen(path: *const u16, flags: i32, sharing: i32, permissions: i32) -> i32 {
    let Some(share) = sharing_flags(sharing, flags) else { return errno(EINVAL) };
    unsafe { open_wide_with_share(path, flags, permissions, share) }
}

pub unsafe extern "win64" fn sopen_s(
    output: *mut i32, path: *const u8, flags: i32, sharing: i32, permissions: i32,
) -> i32 {
    let wide = unsafe { storage::ansi_path(path) };
    unsafe { wsopen_s(output, wide.as_ref().map_or(std::ptr::null(), |path| path.as_ptr()), flags, sharing, permissions) }
}

pub unsafe extern "win64" fn wsopen_s(
    output: *mut i32, path: *const u16, flags: i32, sharing: i32, permissions: i32,
) -> i32 {
    if output.is_null() {
        errno(EINVAL);
        return EINVAL;
    }
    let fd = unsafe { wsopen(path, flags, sharing, permissions) };
    unsafe { output.write_unaligned(fd) };
    if fd < 0 {
        unsafe { (msvcrt::_errno() as *const i32).read() }
    } else {
        0
    }
}

pub unsafe extern "win64" fn open_wide_fd(path: *const u16, flags: i32, permissions: i32) -> i32 {
    unsafe { open_wide_with_share(path, flags, permissions, 7) }
}

unsafe fn open_wide_with_share(path: *const u16, flags: i32, permissions: i32, share: u32) -> i32 {
    const APPEND: i32 = 0x8;
    const CREATE: i32 = 0x100;
    const TRUNCATE: i32 = 0x200;
    const EXCLUSIVE: i32 = 0x400;
    const TEMPORARY: i32 = 0x40;
    const READ: u32 = 0x8000_0000;
    const WRITE: u32 = 0x4000_0000;
    let access = flags & 3;
    let writable = matches!(access, 1 | 2);
    let append = flags & APPEND != 0 && writable;
    let create = flags & CREATE != 0;
    let truncate = flags & TRUNCATE != 0;
    let exclusive = create && flags & EXCLUSIVE != 0;
    if path.is_null() || access == 3 || (truncate && !writable)
        || (create && permissions & !CRT_PERMISSION_BITS != 0)
    {
        return errno(EINVAL);
    }
    let disposition = match (exclusive, create, truncate && !append) {
        (true, _, _) => 1,
        (_, true, true) => 2,
        (_, true, false) => 4,
        (_, false, true) => 5,
        _ => 3,
    };
    let mut translation = mode(flags);
    let unicode = matches!(translation, O_WTEXT | O_U16TEXT | O_U8TEXT);
    let open = |access, disposition, attributes| unsafe {
        storage::CreateFileW(path, access, share | if flags & TEMPORARY != 0 { 4 } else { 0 }, std::ptr::null(), disposition, attributes, 0)
    };
    let desired = if access != 1 { READ } else { 0 }
        | if append { 4 } else if writable { WRITE } else { 0 };
    let readonly = create
        && permissions & !CREATION_MASK.load(std::sync::atomic::Ordering::Relaxed) & CRT_WRITE_PERMISSION == 0;
    let attributes = if flags & TEMPORARY != 0 { 0x0400_0000 } else { 0 }
        | u32::from(readonly);
    let handle = open(desired, disposition, attributes);
    if handle == usize::MAX {
        return errno(io_error());
    }
    let finish = (|| {
        if truncate && append && !exclusive {
            storage::crt_set_file_length(handle, 0)?;
        }
        if let Some(length) = unicode.then(|| storage::disk_file_size(handle).ok()).flatten() {
            if length == 0 && writable {
                let bom: &[u8] = if translation == O_U8TEXT { b"\xef\xbb\xbf" } else { b"\xff\xfe" };
                if write_handle(handle, bom)? != bom.len() {
                    return Err(5);
                }
            } else if length != 0 && (access != 1 || append) {
                let probe = if access == 1 { open(READ, 3, 0) } else { handle };
                if probe != usize::MAX {
                    let detected = read_bom(probe);
                    if probe != handle {
                        storage::CloseHandle(probe);
                    }
                    if let Some((mode, bytes)) = detected {
                        translation = mode;
                        if access != 1 {
                            storage::crt_seek(handle, bytes, 0, i64::MAX as u64).map_err(|_| 5)?;
                        }
                    } else if access != 1 {
                        storage::crt_seek(handle, 0, 0, i64::MAX as u64).map_err(|_| 5)?;
                    }
                }
            }
        }
        allocate(&mut DESCRIPTORS.lock().unwrap(), Descriptor::new(handle, translation))
    })();
    finish.unwrap_or_else(|error| {
        storage::CloseHandle(handle);
        errno(error)
    })
}

fn read_bom(handle: usize) -> Option<(i32, i64)> {
    let mut bytes = [0; 3];
    let count = read_handle(handle, &mut bytes).ok()?;
    match &bytes[..count] {
        [0xef, 0xbb, 0xbf] => Some((O_U8TEXT, 3)),
        [0xff, 0xfe, ..] => Some((O_U16TEXT, 2)),
        _ => None,
    }
}

pub extern "win64" fn setmode(fd: i32, mode: i32) -> i32 {
    if !matches!(mode, O_TEXT | O_BINARY | O_WTEXT | O_U16TEXT | O_U8TEXT) {
        return errno(EINVAL);
    }
    let mut table = DESCRIPTORS.lock().unwrap();
    if lookup(&table, fd).is_err() {
        return errno(EBADF);
    }
    let entry = table[fd as usize].as_mut().unwrap();
    let previous = std::mem::replace(&mut entry.mode, mode);
    sync_legacy_entry(fd as usize, Some(entry));
    previous
}

pub extern "win64" fn dup(fd: i32) -> i32 {
    let mut table = DESCRIPTORS.lock().unwrap();
    let result = lookup(&table, fd).and_then(duplicate).and_then(|entry| {
        let handle = entry.handle;
        allocate(&mut table, entry).inspect_err(|_| {
            storage::CloseHandle(handle);
        })
    });
    result.unwrap_or_else(errno)
}

pub extern "win64" fn dup2(source: i32, target: i32) -> i32 {
    if !(0..LIMIT as i32).contains(&target) {
        return errno(EBADF);
    }
    let old = {
        let mut table = DESCRIPTORS.lock().unwrap();
        let entry = match lookup(&table, source) {
            Ok(_) if source == target => return 0,
            Ok(entry) => entry,
            Err(error) => return errno(error),
        };
        let entry = match duplicate(entry) {
            Ok(entry) => entry,
            Err(error) => return errno(error),
        };
        if table.len() <= target as usize {
            table.resize(target as usize + 1, None);
        }
        let detached = legacy_detached(target as usize);
        sync_legacy_entry(target as usize, Some(&entry));
        table[target as usize].replace(entry).filter(|_| !detached)
    };
    if let Some(old) = old {
        storage::CloseHandle(old.handle);
    }
    0
}

pub extern "win64" fn close_fd(fd: i32) -> i32 {
    let (entry, detached) = {
        let mut table = DESCRIPTORS.lock().unwrap();
        let entry = table.get_mut(fd as usize).and_then(Option::take);
        let detached = legacy_detached(fd as usize);
        if entry.is_some() {
            sync_legacy_entry(fd as usize, None);
        }
        (entry, detached)
    };
    match entry {
        Some(entry) if detached || storage::CloseHandle(entry.handle) != 0 => 0,
        _ => errno(EBADF),
    }
}

fn io_error() -> i32 {
    match mead_rt::guest_last_error() {
        2 | 3 => 2, // ENOENT
        5 | 32 => 13, // EACCES
        80 | 183 => 17, // EEXIST
        6 => EBADF,
        87 => EINVAL,
        109 | 232 => 32, // EPIPE
        112 => 28, // ENOSPC
        _ => 5, // EIO
    }
}

fn read_handle(handle: usize, target: &mut [u8]) -> Result<usize, i32> {
    let mut count = 0;
    if unsafe { storage::ReadFile(handle, target.as_mut_ptr(), target.len() as u32, &mut count, std::ptr::null_mut()) } != 0 {
        Ok(count as usize)
    } else if mead_rt::guest_last_error() == 109 {
        Ok(0)
    } else {
        Err(io_error())
    }
}

fn read_descriptor(entry: Descriptor, output: &mut [u8]) -> Result<usize, i32> {
    let mut state = entry.input.lock().unwrap();
    if entry.mode != O_BINARY && state.eof {
        return Ok(0);
    }
    if matches!(entry.mode, O_WTEXT | O_U16TEXT | O_U8TEXT) {
        return read_unicode(entry.handle, entry.mode, &mut state, output);
    }
    let mut count = output.len().min(state.pending.len());
    if count != 0 {
        for (target, byte) in output.iter_mut().zip(state.pending.drain(..count)) {
            *target = byte;
        }
    } else {
        count = read_handle(entry.handle, output)?;
    }
    if entry.mode == O_BINARY {
        return Ok(count);
    }
    let mut consumed = 0;
    let mut written = 0;
    while consumed < count {
        let byte = output[consumed];
        consumed += 1;
        if byte == 0x1a {
            state.eof = true;
            break;
        }
        let mut translated = byte;
        if byte == b'\r' {
            if consumed < count {
                if output[consumed] == b'\n' {
                    translated = b'\n';
                    consumed += 1;
                }
            } else {
                let next = state.pending.pop_front().or_else(|| {
                    let mut byte = [0];
                    (read_handle(entry.handle, &mut byte) == Ok(1)).then_some(byte[0])
                });
                if let Some(next) = next {
                    if next == b'\n' {
                        translated = b'\n';
                    } else {
                        state.pending.push_front(next);
                    }
                }
            }
        }
        output[written] = translated;
        written += 1;
    }
    Ok(written)
}

fn ensure_unicode_bytes(handle: usize, state: &mut TextInput, needed: usize) -> Result<(), i32> {
    while state.pending.len() < needed {
        let mut extra = [0; 4];
        let missing = needed - state.pending.len();
        let count = read_handle(handle, &mut extra[..missing])?;
        if count == 0 {
            break;
        }
        state.pending.extend(&extra[..count]);
    }
    Ok(())
}

fn next_unicode(handle: usize, mode: i32, state: &mut TextInput) -> Result<(u32, usize), i32> {
    const EILSEQ: i32 = 42;
    let first = state.pending[0];
    if mode != O_U8TEXT {
        ensure_unicode_bytes(handle, state, 2)?;
        if state.pending.len() < 2 {
            state.pending.clear();
            return Err(EILSEQ);
        }
        return Ok((u32::from(u16::from_le_bytes([first, state.pending[1]])), 2));
    }
    let width = match first {
        0..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => {
            state.pending.pop_front();
            return Err(EILSEQ);
        }
    };
    ensure_unicode_bytes(handle, state, width)?;
    let mut encoded = [0; 4];
    for (out, &byte) in encoded[..width].iter_mut().zip(&state.pending) {
        *out = byte;
    }
    let scalar = std::str::from_utf8(&encoded[..width]).ok().and_then(|text| text.chars().next());
    if let Some(scalar) = scalar {
        return Ok((scalar as u32, width));
    }
    state.pending.pop_front();
    Err(EILSEQ)
}

fn read_unicode(handle: usize, mode: i32, state: &mut TextInput, output: &mut [u8]) -> Result<usize, i32> {
    let mut written = 0;
    if let Some(low) = state.low_surrogate.take() {
        output[..2].copy_from_slice(&low.to_le_bytes());
        written = 2;
    } else if state.pending.is_empty() {
        let mut bytes = [0; 4096];
        let size = output.len().min(bytes.len());
        let count = read_handle(handle, &mut bytes[..size])?;
        state.pending.extend(&bytes[..count]);
    }

    while written < output.len() && !state.pending.is_empty() {
        let (mut scalar, width) = match next_unicode(handle, mode, state) {
            Ok(value) => value,
            Err(error) => return if written == 0 { Err(error) } else { Ok(written) },
        };
        state.pending.drain(..width);
        if scalar == 0x1a {
            state.eof = true;
            state.pending.clear();
            break;
        }
        if scalar == 13 {
            let newline = if mode == O_U8TEXT { &b"\n"[..] } else { &b"\n\0"[..] };
            if ensure_unicode_bytes(handle, state, newline.len()).is_ok()
                && state.pending.iter().take(newline.len()).copied().eq(newline.iter().copied())
            {
                state.pending.drain(..newline.len());
                scalar = 10;
            }
        }
        if scalar > 0xffff {
            let supplementary = scalar - 0x10000;
            let high = 0xd800 + (supplementary >> 10) as u16;
            let low = 0xdc00 + (supplementary & 0x3ff) as u16;
            output[written..written + 2].copy_from_slice(&high.to_le_bytes());
            written += 2;
            if written == output.len() {
                state.low_surrogate = Some(low);
                break;
            }
            scalar = u32::from(low);
        }
        output[written..written + 2].copy_from_slice(&(scalar as u16).to_le_bytes());
        written += 2;
    }
    Ok(written)
}

pub unsafe extern "win64" fn read_fd(fd: i32, output: *mut u8, size: u32) -> i32 {
    let entry = match lookup(&DESCRIPTORS.lock().unwrap(), fd) {
        Ok(entry) => entry,
        Err(error) => return errno(error),
    };
    if size == 0 {
        return 0;
    }
    let unicode = matches!(entry.mode, O_WTEXT | O_U16TEXT | O_U8TEXT);
    if output.is_null() || size > i32::MAX as u32 || (unicode && size % 2 != 0) {
        return errno(EINVAL);
    }
    let output = unsafe { std::slice::from_raw_parts_mut(output, size as usize) };
    read_descriptor(entry, output).map_or_else(errno, |count| count as i32)
}

fn write_handle(handle: usize, bytes: &[u8]) -> Result<usize, i32> {
    let mut count = 0;
    if unsafe { storage::WriteFile(handle, bytes.as_ptr(), bytes.len() as u32, &mut count, std::ptr::null_mut()) } != 0 {
        Ok(count as usize)
    } else {
        Err(io_error())
    }
}

fn write_unicode(handle: usize, mode: i32, input: &[u8]) -> i32 {
    let mut output = [0u8; 4096];
    let mut ends = [0usize; 2048];
    let mut consumed = 0;
    while consumed < input.len() {
        let mut bytes = 0;
        let mut units = 0;
        let mut source = consumed;
        while source < input.len() && bytes <= output.len() - 4 && units <= ends.len() - 2 {
            let first = u16::from_le_bytes([input[source], input[source + 1]]);
            source += 2;
            let mut encoded = [0; 4];
            let data: &[u8] = if first == 10 {
                if mode == O_U8TEXT { b"\r\n" } else { b"\r\0\n\0" }
            } else if mode == O_U8TEXT {
                let scalar = if (0xd800..=0xdbff).contains(&first) && source < input.len() {
                    let second = u16::from_le_bytes([input[source], input[source + 1]]);
                    if (0xdc00..=0xdfff).contains(&second) {
                        source += 2;
                        0x10000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second) - 0xdc00
                    } else {
                        u32::from(first)
                    }
                } else {
                    u32::from(first)
                };
                char::from_u32(scalar).unwrap_or(char::REPLACEMENT_CHARACTER)
                    .encode_utf8(&mut encoded).as_bytes()
            } else {
                encoded[..2].copy_from_slice(&first.to_le_bytes());
                &encoded[..2]
            };
            output[bytes..bytes + data.len()].copy_from_slice(data);
            bytes += data.len();
            // A surrogate pair counts as two input units, but both become
            // consumed only when the full encoded scalar has been written.
            while consumed + units * 2 < source {
                ends[units] = bytes;
                units += 1;
            }
        }
        let mut written = 0;
        while written < bytes {
            match write_handle(handle, &output[written..bytes]) {
                Ok(0) => break,
                Ok(count) => written += count,
                Err(error) => {
                    consumed += ends[..units].partition_point(|&end| end <= written) * 2;
                    return if consumed == 0 { errno(error) } else { consumed as i32 };
                }
            }
        }
        consumed += ends[..units].partition_point(|&end| end <= written) * 2;
        if written != bytes {
            break;
        }
    }
    consumed as i32
}

pub unsafe extern "win64" fn write_fd(fd: i32, input: *const u8, size: u32) -> i32 {
    let entry = match lookup(&DESCRIPTORS.lock().unwrap(), fd) {
        Ok(entry) => entry,
        Err(error) => return errno(error),
    };
    if size == 0 {
        return 0;
    }
    let unicode = matches!(entry.mode, O_WTEXT | O_U16TEXT | O_U8TEXT);
    if input.is_null() || size > i32::MAX as u32 || (unicode && size % 2 != 0) {
        return errno(EINVAL);
    }
    let input = unsafe { std::slice::from_raw_parts(input, size as usize) };
    if unicode {
        return write_unicode(entry.handle, entry.mode, input);
    }
    if entry.mode == O_BINARY {
        return write_handle(entry.handle, input).map_or_else(errno, |count| count as i32);
    }
    let mut written = 0;
    for part in input.split_inclusive(|&byte| byte == b'\n') {
        let newline = part.ends_with(b"\n");
        let plain = &part[..part.len() - usize::from(newline)];
        if !plain.is_empty() {
            match write_handle(entry.handle, plain) {
                Ok(count) => {
                    written += count;
                    if count < plain.len() {
                        break;
                    }
                }
                Err(error) => return if written == 0 { errno(error) } else { written as i32 },
            }
        }
        if newline {
            match write_handle(entry.handle, b"\r\n") {
                Ok(2) => written += 1,
                Ok(1) => match write_handle(entry.handle, b"\n") {
                    Ok(1) => written += 1,
                    Ok(_) => break,
                    Err(error) => return if written == 0 { errno(error) } else { written as i32 },
                },
                Ok(_) => break,
                Err(error) => return if written == 0 { errno(error) } else { written as i32 },
            }
        }
    }
    written as i32
}

fn seek(fd: i32, offset: i64, origin: u32, max_position: u64, reset: bool) -> i64 {
    let entry = lookup(&DESCRIPTORS.lock().unwrap(), fd);
    let result = entry.and_then(|entry| {
        if origin > 2 {
            return Err(EINVAL);
        }
        let mut input = entry.input.lock().unwrap();
        let pending = input.pending.len() as i64;
        let offset = if origin == 1 { offset.checked_sub(pending).ok_or(EINVAL)? } else { offset };
        storage::crt_seek(entry.handle, if reset { offset } else { 0 }, origin, max_position)
            .map(|position| {
                if reset {
                    *input = TextInput::default();
                    position as i64
                } else {
                    (position as i64).saturating_sub(pending)
                }
            })
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotSeekable => 29, // ESPIPE
                std::io::ErrorKind::InvalidInput => EINVAL,
                _ => 5, // EIO
            })
    });
    result.unwrap_or_else(|error| i64::from(errno(error)))
}

pub extern "win64" fn seek_fd(fd: i32, offset: i32, origin: u32) -> i32 {
    seek(fd, i64::from(offset), origin, i32::MAX as u64, true) as i32
}

pub extern "win64" fn seek_fd64(fd: i32, offset: i64, origin: u32) -> i64 {
    seek(fd, offset, origin, i64::MAX as u64, true)
}

pub extern "win64" fn tell_fd(fd: i32) -> i32 {
    seek(fd, 0, 1, i32::MAX as u64, false) as i32
}

pub extern "win64" fn tell_fd64(fd: i32) -> i64 {
    seek(fd, 0, 1, i64::MAX as u64, false)
}

pub extern "win64" fn commit_fd(fd: i32) -> i32 {
    use std::io::ErrorKind;

    let flush_error = |error: std::io::Error| match error.kind() {
        ErrorKind::NotSeekable => 29,      // ESPIPE
        ErrorKind::PermissionDenied => 13, // EACCES
        ErrorKind::StorageFull => 28,      // ENOSPC
        _ => 5,                            // EIO
    };
    let target = {
        let table = DESCRIPTORS.lock().unwrap();
        lookup(&table, fd)
            .and_then(|entry| storage::file_flush_target(entry.handle).map_err(flush_error))
    };
    // The duplicate keeps the file alive without holding either handle table
    // locked over a potentially slow disk flush.
    match target {
        Ok(Some(file)) => file
            .sync_all()
            .map_or_else(|error| errno(flush_error(error)), |()| 0),
        Ok(None) => 0,
        Err(code) => errno(code),
    }
}

pub extern "win64" fn eof_fd(fd: i32) -> i32 {
    let entry = lookup(&DESCRIPTORS.lock().unwrap(), fd);
    let result = entry.and_then(|entry| {
        let input = entry.input.lock().unwrap();
        if entry.mode != O_BINARY && input.eof {
            return Ok(1);
        }
        if !input.pending.is_empty() || (entry.mode != O_BINARY && input.low_surrogate.is_some()) {
            return Ok(0);
        }
        storage::crt_end_of_file(entry.handle)
            .map(i32::from)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotSeekable => 29, // ESPIPE
                _ => 5,                                // EIO
            })
    });
    result.unwrap_or_else(errno)
}

fn length(fd: i32, max_length: u64) -> i64 {
    let table = DESCRIPTORS.lock().unwrap();
    let result = lookup(&table, fd).and_then(|entry| {
        let length = storage::disk_file_size(entry.handle).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotSeekable => 29, // ESPIPE
            _ => 5,                                // EIO
        })?;
        if length > max_length {
            return Err(EINVAL);
        }
        Ok(length as i64)
    });
    result.unwrap_or_else(|error| i64::from(errno(error)))
}

pub extern "win64" fn length_fd(fd: i32) -> i32 {
    length(fd, i32::MAX as u64) as i32
}

pub extern "win64" fn length_fd64(fd: i32) -> i64 {
    length(fd, i64::MAX as u64)
}

pub extern "win64" fn resize_fd64(fd: i32, size: i64) -> i32 {
    let result = u64::try_from(size).map_err(|_| EINVAL).and_then(|size| {
        let table = DESCRIPTORS.lock().unwrap();
        let entry = lookup(&table, fd)?;
        storage::crt_set_file_length(entry.handle, size)
    });
    match result {
        Ok(()) => 0,
        Err(code) => {
            errno(code);
            code
        }
    }
}

pub extern "win64" fn resize_fd(fd: i32, size: i32) -> i32 {
    if resize_fd64(fd, i64::from(size)) == 0 {
        0
    } else {
        -1
    }
}

pub unsafe extern "win64" fn pipe_fds(output: *mut i32, _size: u32, flags: i32) -> i32 {
    if output.is_null() {
        return errno(EINVAL);
    }
    let mut table = DESCRIPTORS.lock().unwrap();
    if table.len() - table.iter().filter(|entry| entry.is_none()).count() > LIMIT - 2 {
        return errno(EMFILE);
    }
    let (reader, writer) = match storage::anonymous_pipe::create(flags & 0x80 == 0) {
        Ok(handles) => handles,
        Err(error) => return errno(if error == 5 { 13 } else { EMFILE }),
    };
    unsafe {
        output.write_unaligned(
            allocate(
                &mut table,
                Descriptor::new(reader, mode(flags)),
            )
            .unwrap(),
        );
        output.add(1).write_unaligned(
            allocate(
                &mut table,
                Descriptor::new(writer, mode(flags)),
            )
            .unwrap(),
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    static TEST_DESCRIPTORS: Mutex<()> = Mutex::new(());

    #[cfg(target_os = "linux")]
    #[test]
    fn crt_creation_mask_only_marks_new_guest_files_readonly() {
        const CHILD: &str = "MEAD_TEST_CRT_CREATION_MASK";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "ucrt::descriptors::tests::crt_creation_mask_only_marks_new_guest_files_readonly"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
            return;
        }
        let dir = std::env::temp_dir().join(format!("mead-crt-creation-mask-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let existing = dir.join("existing");
        std::fs::write(&existing, b"existing").unwrap();
        let new = dir.join("new");
        let wide = |path: &std::path::Path| {
            path.to_str().unwrap().encode_utf16().chain([0]).collect::<Vec<_>>()
        };
        let existing = wide(&existing);
        let new = wide(&new);
        assert_eq!(umask(CRT_WRITE_PERMISSION), 0);
        let created = unsafe { open_wide_fd(new.as_ptr(), O_BINARY | 0x101, CRT_PERMISSION_BITS) };
        assert!(created >= 0);
        assert_eq!(unsafe { write_fd(created, b"x".as_ptr(), 1) }, 1);
        assert_eq!(close_fd(created), 0);
        let reopened = unsafe { open_wide_fd(existing.as_ptr(), O_BINARY | 0x101, CRT_PERMISSION_BITS) };
        assert!(reopened >= 0);
        assert_eq!(close_fd(reopened), 0);
        assert_eq!(unsafe { storage::GetFileAttributesW(new.as_ptr()) } & 1, 1);
        assert_eq!(unsafe { storage::GetFileAttributesW(existing.as_ptr()) } & 1, 0);
        assert_eq!(unsafe { open_wide_fd(new.as_ptr(), O_BINARY | 1, 0) }, -1);
        assert_eq!(umask(0), CRT_WRITE_PERMISSION);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unicode_open_writes_and_detects_bom_and_preserves_encoding_on_append() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        let path = std::env::temp_dir().join(format!("mead-crt-bom-{}", std::process::id()));
        let narrow = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let read = |fd, output: &mut [u8]| unsafe { read_fd(fd, output.as_mut_ptr(), output.len() as u32) };
        let write = |fd, input: &[u8]| unsafe { write_fd(fd, input.as_ptr(), input.len() as u32) };
        let fd = unsafe { open_wide_fd(wide.as_ptr(), O_U8TEXT | 1 | 0x100 | 0x200, 0x180) };
        assert!(fd >= 3);
        assert_eq!(write(fd, &[b'A', 0, b'\n', 0]), 4);
        assert_eq!(close_fd(fd), 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"\xef\xbb\xbfA\r\n");

        let fd = unsafe { open_fd(narrow.as_ptr().cast(), O_U16TEXT | 1 | 8, 0) };
        assert!(fd >= 3);
        assert_eq!(write(fd, &[b'B', 0]), 2);
        assert_eq!(close_fd(fd), 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"\xef\xbb\xbfA\r\nB");

        let fd = unsafe { open_wide_fd(wide.as_ptr(), O_WTEXT, 0) };
        assert!(fd >= 3);
        assert_eq!(tell_fd(fd), 3);
        let mut output = [0; 16];
        assert_eq!(read(fd, &mut output), 6);
        assert_eq!(&output[..6], &[b'A', 0, b'\n', 0, b'B', 0]);
        assert_eq!(close_fd(fd), 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unicode_descriptor_reads_translate_split_characters_and_text_eof() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        for mode in [O_WTEXT, O_U16TEXT, O_U8TEXT] {
            let mut pipe = [-1; 2];
            assert_eq!(unsafe { pipe_fds(pipe.as_mut_ptr(), 0, O_BINARY) }, 0);
            let text = "é😀\r\n\u{1a}ignored";
            let source = if mode == O_U8TEXT {
                text.as_bytes().to_vec()
            } else {
                text.encode_utf16().flat_map(u16::to_le_bytes).collect()
            };
            assert_eq!(unsafe { write_fd(pipe[1], source.as_ptr(), source.len() as u32) }, source.len() as i32);
            assert_eq!(close_fd(pipe[1]), 0);
            assert_eq!(setmode(pipe[0], mode), O_BINARY);
            let mut unit = [0; 2];
            assert_eq!(unsafe { read_fd(pipe[0], unit.as_mut_ptr(), 1) }, -1);
            let mut decoded = Vec::new();
            loop {
                let count = unsafe { read_fd(pipe[0], unit.as_mut_ptr(), 2) };
                if count == 0 {
                    break;
                }
                assert_eq!(count, 2);
                decoded.push(u16::from_le_bytes(unit));
            }
            assert_eq!(String::from_utf16_lossy(&decoded), "é😀\n");
            assert_eq!(eof_fd(pipe[0]), 1);
            assert_eq!(close_fd(pipe[0]), 0);
        }
    }

    #[test]
    fn unicode_descriptor_writes_expand_newlines_and_count_input_bytes() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        for mode in [O_WTEXT, O_U16TEXT, O_U8TEXT] {
            let mut pipe = [-1; 2];
            assert_eq!(unsafe { pipe_fds(pipe.as_mut_ptr(), 0, O_BINARY) }, 0);
            assert_eq!(setmode(pipe[1], mode), O_BINARY);
            let input: Vec<u8> = "é😀\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert_eq!(unsafe { write_fd(pipe[1], input.as_ptr(), 3) }, -1);
            assert_eq!(unsafe { write_fd(pipe[1], input.as_ptr(), input.len() as u32) }, input.len() as i32);
            assert_eq!(close_fd(pipe[1]), 0);
            let mut output = [0; 32];
            let count = unsafe { read_fd(pipe[0], output.as_mut_ptr(), output.len() as u32) };
            let expected = if mode == O_U8TEXT {
                "é😀\r\n".as_bytes().to_vec()
            } else {
                "é😀\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect()
            };
            assert_eq!(count, expected.len() as i32);
            assert_eq!(&output[..count as usize], expected);
            assert_eq!(close_fd(pipe[0]), 0);
        }
    }

    #[test]
    fn descriptor_io_translates_text_and_preserves_binary() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        let path = std::env::temp_dir().join(format!("mead-crt-translated-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let handle = unsafe { storage::CreateFileW(wide.as_ptr(), 0xc000_0000, 7, ptr::null(), 3, 0, 0) };
        let fd = open_osfhandle(handle, O_TEXT);
        assert!(fd >= 3);
        let data = b"a\nb\rX\x1az";
        assert_eq!(unsafe { write_fd(fd, data.as_ptr(), data.len() as u32) }, data.len() as i32);
        assert_eq!(std::fs::read(&path).unwrap(), b"a\r\nb\rX\x1az");
        assert_eq!(seek_fd(fd, 0, 0), 0);
        let mut output = [0u8; 16];
        assert_eq!(unsafe { read_fd(fd, output.as_mut_ptr(), 2) }, 2);
        assert_eq!(&output[..2], b"a\n");
        assert_eq!(unsafe { read_fd(fd, output.as_mut_ptr(), 2) }, 2);
        assert_eq!(&output[..2], b"b\r");
        assert_eq!(tell_fd(fd), 5);
        assert_eq!(unsafe { read_fd(fd, output.as_mut_ptr(), 2) }, 1);
        assert_eq!(output[0], b'X');
        assert_eq!(unsafe { read_fd(fd, output.as_mut_ptr(), 16) }, 0);
        assert_eq!(eof_fd(fd), 1);
        assert_eq!(seek_fd(fd, 0, 0), 0);
        assert_eq!(setmode(fd, O_BINARY), O_TEXT);
        assert_eq!(unsafe { read_fd(fd, output.as_mut_ptr(), 16) }, 8);
        assert_eq!(&output[..8], b"a\r\nb\rX\x1az");
        assert_eq!(close_fd(fd), 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn crt_resize_preserves_offsets_and_zero_fills_extended_files() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        let path = std::env::temp_dir().join(format!("mead-crt-resize-{}", std::process::id()));
        std::fs::write(&path, b"contents").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let handle =
            unsafe { storage::CreateFileW(wide.as_ptr(), 0xc000_0000, 7, ptr::null(), 3, 0, 0) };
        let fd = open_osfhandle(handle, O_BINARY);
        assert!(fd >= 3);
        assert_eq!(seek_fd(fd, 7, 0), 7);
        assert_eq!(resize_fd(fd, 3), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(eof_fd(fd), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(std::fs::read(&path).unwrap(), b"con");
        assert_eq!(resize_fd64(fd, 5), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(std::fs::read(&path).unwrap(), b"con\0\0");
        assert_eq!(resize_fd64(fd, -1), EINVAL);
        assert_eq!(resize_fd(fd, -1), -1);
        assert_eq!(length_fd(fd), 5);
        assert_eq!(commit_fd(fd), 0);
        assert_eq!(tell_fd(fd), 7);
        assert_eq!(seek_fd(fd, -1, 2), 4);
        assert_eq!(eof_fd(fd), 0);
        assert_eq!(seek_fd(fd, 0, 2), 5);
        assert_eq!(eof_fd(fd), 1);
        assert_eq!(tell_fd(fd), 5);
        assert_eq!(close_fd(fd), 0);
        assert_eq!(eof_fd(fd), -1);
        assert_eq!(commit_fd(fd), -1);
        assert_eq!(unsafe { (msvcrt::_errno() as *const i32).read() }, EBADF);
        assert_eq!(resize_fd64(fd, 0), EBADF);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn crt_descriptors_own_handles_and_share_file_offsets_after_duplication() {
        let _guard = TEST_DESCRIPTORS.lock().unwrap();
        let path =
            std::env::temp_dir().join(format!("mead-crt-descriptors-{}", std::process::id()));
        std::fs::write(&path, b"contents").unwrap();
        let wide: Vec<_> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        unsafe {
            let original =
                storage::CreateFileW(wide.as_ptr(), 0x8000_0000, 7, ptr::null(), 3, 0, 0);
            let fd = open_osfhandle(original, O_BINARY);
            assert!(fd >= 3);
            assert_eq!(get_osfhandle(fd), original);
            let duplicate = dup(fd);
            assert!(duplicate >= 3 && duplicate != fd);
            assert_ne!(get_osfhandle(duplicate), original);
            assert_eq!(
                storage::SetFilePointerEx(original, 4, ptr::null_mut(), 0),
                1
            );
            assert_eq!(tell_fd(duplicate), 4);
            assert_eq!(resize_fd64(fd, 3), EBADF);
            assert_eq!(length_fd(duplicate), 8);
            assert_eq!(length_fd64(fd), 8);
            assert_eq!(tell_fd(fd), 4);
            assert_eq!(seek_fd(duplicate, -1, 2), 7);
            assert_eq!(tell_fd(fd), 7);
            let large_offset = 1i64 << 33;
            assert_eq!(seek_fd64(fd, large_offset, 0), large_offset);
            assert_eq!(tell_fd64(duplicate), large_offset);
            assert_eq!(tell_fd(fd), -1);
            assert_eq!(seek_fd(fd, 1, 1), -1);
            assert_eq!(tell_fd64(fd), large_offset);
            assert_eq!(seek_fd64(fd, -1, 0), -1);
            assert_eq!(seek_fd64(fd, 0, 3), -1);
            assert_eq!(tell_fd64(fd), large_offset);
            #[cfg(target_os = "linux")]
            {
                let backing = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                backing.set_len(large_offset as u64 + 17).unwrap();
                assert_eq!(length_fd64(duplicate), large_offset + 17);
                assert_eq!(length_fd(fd), -1);
                assert_eq!(tell_fd64(fd), large_offset);
                backing.set_len(8).unwrap();
            }
            assert_eq!(seek_fd(fd, 4, 0), 4);
            assert_eq!(dup2(fd, fd), 0);

            let mut pipe = [-1; 2];
            assert_eq!(pipe_fds(pipe.as_mut_ptr(), 0, O_BINARY), 0);
            assert_eq!(tell_fd(pipe[0]), -1);
            assert_eq!(length_fd64(pipe[0]), -1);
            let writer = get_osfhandle(pipe[1]);
            let writer_copy = dup(pipe[1]);
            assert!(writer_copy >= 3);
            assert_eq!(dup2(fd, pipe[1]), 0);
            assert!(!storage::is_crt_file_handle(writer));
            let mut count = 0;
            assert_eq!(
                storage::WriteFile(
                    get_osfhandle(writer_copy),
                    b"x".as_ptr(),
                    1,
                    &mut count,
                    ptr::null_mut()
                ),
                1
            );
            assert_eq!(count, 1);
            let mut byte = 0;
            assert_eq!(
                storage::ReadFile(
                    get_osfhandle(pipe[0]),
                    &mut byte,
                    1,
                    &mut count,
                    ptr::null_mut()
                ),
                1
            );
            assert_eq!(byte, b'x');
            assert_eq!(close_fd(fd), 0);
            assert_eq!(close_fd(fd), -1);
            assert_eq!(length_fd(fd), -1);
            assert_eq!((msvcrt::_errno() as *const i32).read(), EBADF);
            assert_eq!(tell_fd(pipe[1]), 4);
            assert_eq!(tell_fd(duplicate), 4);
            assert_eq!(close_fd(writer_copy), 0);
            assert_eq!(
                storage::ReadFile(
                    get_osfhandle(pipe[0]),
                    &mut byte,
                    1,
                    &mut count,
                    ptr::null_mut(),
                ),
                0
            );
            assert_eq!(count, 0);
            assert_eq!(mead_rt::guest_last_error(), 109);
            for fd in [duplicate, pipe[0], pipe[1]] {
                assert_eq!(close_fd(fd), 0);
            }
        }
        std::fs::remove_file(path).unwrap();
    }
}
