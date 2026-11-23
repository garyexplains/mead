//! Synchronous native directory enumeration for guest file handles.

use super::{filetime, wildcard_matches, with_file, HostFile};
use std::collections::{HashMap, VecDeque};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::sync::{LazyLock, Mutex};

type Entries = VecDeque<(Vec<u16>, Metadata)>;
static DIRECTORIES: LazyLock<Mutex<HashMap<usize, Entries>>> = LazyLock::new(Default::default);

const INVALID_HANDLE: i32 = 0xc000_0008_u32 as i32;
const INVALID_CLASS: i32 = 0xc000_0003_u32 as i32;
const NOT_DIRECTORY: i32 = 0xc000_0103_u32 as i32;
const NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
const BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;

pub(crate) fn close(handle: usize) {
    DIRECTORIES.lock().unwrap().remove(&handle);
}

pub(crate) fn query(
    handle: usize,
    class: u32,
    pattern: Option<String>,
    restart: bool,
    single: bool,
    output: &mut [u8],
) -> Result<usize, i32> {
    let header: usize = match class {
        1 => 64,   // FileDirectoryInformation
        2 => 68,   // FileFullDirectoryInformation
        3 => 94,   // FileBothDirectoryInformation
        12 => 12,  // FileNamesInformation
        37 => 104, // FileIdBothDirectoryInformation
        38 => 80,  // FileIdFullDirectoryInformation
        _ => return Err(INVALID_CLASS),
    };
    let mut directories = DIRECTORIES.lock().unwrap();
    if restart || !directories.contains_key(&handle) {
        let entries = with_file(handle, |object| {
            let HostFile::Disk { file, .. } = object else {
                return Err(INVALID_HANDLE);
            };
            use std::os::fd::AsRawFd;
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            let iterator = std::fs::read_dir(path).map_err(|_| NOT_DIRECTORY)?;
            Ok(iterator
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    if pattern
                        .as_ref()
                        .is_some_and(|pattern| !wildcard_matches(pattern, &name))
                    {
                        return None;
                    }
                    Some((name.encode_utf16().collect(), entry.metadata().ok()?))
                })
                .collect())
        })
        .ok_or(INVALID_HANDLE)??;
        directories.insert(handle, entries);
    }

    let entries = directories.get_mut(&handle).unwrap();
    if entries.is_empty() {
        return Err(NO_MORE_FILES);
    }
    let mut offset = 0;
    let mut previous = None;
    let mut used = 0;
    while let Some((name, metadata)) = entries.front() {
        let name_bytes = name.len() * 2;
        let end = offset + header + name_bytes;
        if end > output.len() {
            if previous.is_none() {
                return Err(BUFFER_OVERFLOW);
            }
            break;
        }
        if let Some(previous) = previous {
            put_u32(output, previous, (offset - previous) as u32);
        }
        let entry = &mut output[offset..end];
        entry.fill(0);
        if class == 12 {
            put_u32(entry, 8, name_bytes as u32);
        } else {
            let (low, high) = filetime(metadata);
            let time = u64::from(low) | (u64::from(high) << 32);
            for offset in [8, 16, 24, 32] {
                put_u64(entry, offset, time);
            }
            put_u64(entry, 40, metadata.len());
            put_u64(entry, 48, metadata.blocks() * 512);
            put_u32(entry, 56, if metadata.is_dir() { 0x10 } else { 0x80 });
            put_u32(entry, 60, name_bytes as u32);
            match class {
                37 => put_u64(entry, 96, metadata.ino()),
                38 => put_u64(entry, 72, metadata.ino()),
                _ => {}
            }
        }
        for (bytes, unit) in entry[header..].chunks_exact_mut(2).zip(name) {
            bytes.copy_from_slice(&unit.to_le_bytes());
        }
        entries.pop_front();
        used = end;
        if single {
            break;
        }
        previous = Some(offset);
        offset = end.next_multiple_of(8);
        let padding_end = offset.min(output.len());
        output[end..padding_end].fill(0);
    }
    Ok(used)
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
