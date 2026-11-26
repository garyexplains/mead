//! Synchronous native directory enumeration for guest file handles.

use super::{file_basic_times, path_attributes, wildcard_matches, with_file, HostFile};
use std::collections::{HashMap, VecDeque};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::sync::{LazyLock, Mutex};

struct Scan {
    pattern: Option<String>,
    entries: VecDeque<(Vec<u16>, Metadata, u32)>,
}
static DIRECTORIES: LazyLock<Mutex<HashMap<usize, Scan>>> = LazyLock::new(Default::default);

const INVALID_HANDLE: i32 = 0xc000_0008_u32 as i32;
const INVALID_CLASS: i32 = 0xc000_0003_u32 as i32;
const NOT_DIRECTORY: i32 = 0xc000_0103_u32 as i32;
const NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
const NO_SUCH_FILE: i32 = 0xc000_000f_u32 as i32;
const INFO_LENGTH_MISMATCH: i32 = 0xc000_0004_u32 as i32;
const BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;

pub(crate) fn close(handle: usize) {
    DIRECTORIES.lock().unwrap().remove(&handle);
}

fn read_entries(
    handle: usize,
    pattern: Option<&str>,
) -> Result<VecDeque<(Vec<u16>, Metadata, u32)>, (i32, usize)> {
    use std::os::fd::AsRawFd;
    let file = with_file(handle, |object| match object {
        HostFile::Disk { file, .. } => file.try_clone().map_err(|_| (0xc000_009au32 as i32, 0)),
        _ => Err((INVALID_HANDLE, 0)),
    })
    .ok_or((INVALID_HANDLE, 0))??;
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let iterator = std::fs::read_dir(path).map_err(|_| (NOT_DIRECTORY, 0))?;
    Ok(iterator
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if pattern.is_some_and(|pattern| !wildcard_matches(pattern, &name)) {
                return None;
            }
            let metadata = entry.metadata().ok()?;
            let attributes = path_attributes(&entry.path(), &metadata);
            Some((name.encode_utf16().collect(), metadata, attributes))
        })
        .collect())
}

fn record_header(class: u32) -> Result<usize, (i32, usize)> {
    Ok(match class {
        1 => 64,   // FileDirectoryInformation
        2 => 68,   // FileFullDirectoryInformation
        3 => 94,   // FileBothDirectoryInformation
        12 => 12,  // FileNamesInformation
        37 => 104, // FileIdBothDirectoryInformation
        38 => 80,  // FileIdFullDirectoryInformation
        60 => 88,  // FileIdExtdDirectoryInformation
        63 => 114, // FileIdExtdBothDirectoryInformation
        78 => 80,  // FileId64ExtdDirectoryInformation
        79 => 106, // FileId64ExtdBothDirectoryInformation
        80 => 96,  // FileIdAllExtdDirectoryInformation
        81 => 122, // FileIdAllExtdBothDirectoryInformation
        _ => return Err((INVALID_CLASS, 0)),
    })
}

pub(crate) fn query(
    handle: usize,
    class: u32,
    pattern: Option<String>,
    restart: bool,
    single: bool,
    output: &mut [u8],
) -> Result<usize, (i32, usize)> {
    let header = record_header(class)?;
    let mut directories = DIRECTORIES.lock().unwrap();
    let first_query = !directories.contains_key(&handle);
    if restart || first_query {
        // The first query captures the search expression for this handle.
        let pattern = match directories.get(&handle) {
            Some(scan) => scan.pattern.clone(),
            None => pattern,
        };
        let entries = read_entries(handle, pattern.as_deref())?;
        directories.insert(handle, Scan { pattern, entries });
    }

    let scan = directories.get_mut(&handle).unwrap();
    write_entries(scan, class, header, first_query, restart, single, output)
}

pub(crate) fn query_without_cursor(
    handle: usize,
    class: u32,
    pattern: Option<String>,
    single: bool,
    output: &mut [u8],
) -> Result<usize, (i32, usize)> {
    let header = record_header(class)?;
    let pattern = DIRECTORIES
        .lock()
        .unwrap()
        .get(&handle)
        .map_or(pattern, |scan| scan.pattern.clone());
    let entries = read_entries(handle, pattern.as_deref())?;
    write_entries(
        &mut Scan { pattern, entries },
        class,
        header,
        true,
        true,
        single,
        output,
    )
}

fn write_entries(
    scan: &mut Scan,
    class: u32,
    header: usize,
    first_query: bool,
    restart: bool,
    single: bool,
    output: &mut [u8],
) -> Result<usize, (i32, usize)> {
    let entries = &mut scan.entries;
    if entries.is_empty() {
        let status = if first_query && scan.pattern.is_some() {
            NO_SUCH_FILE
        } else {
            NO_MORE_FILES
        };
        return Err((status, 0));
    }
    let mut offset = 0;
    let mut previous = None;
    let mut used = 0;
    while let Some((name, metadata, attributes)) = entries.front() {
        let name_bytes = name.len() * 2;
        let full_end = offset + header + name_bytes;
        let truncated = full_end > output.len();
        if truncated {
            if previous.is_some() {
                break;
            }
            if !(first_query || restart) {
                return Ok(0);
            }
            if output.len() < header {
                return Err((INFO_LENGTH_MISMATCH, 0));
            }
        }
        let end = if truncated {
            output.len() & !1
        } else {
            full_end
        };
        if let Some(previous) = previous {
            put_u32(output, previous, (offset - previous) as u32);
        }
        let entry = &mut output[offset..end];
        entry.fill(0);
        if class == 12 {
            put_u32(entry, 8, name_bytes as u32);
        } else {
            for (offset, time) in [8, 16, 24, 32].into_iter().zip(file_basic_times(metadata)) {
                put_u64(entry, offset, time);
            }
            put_u64(entry, 40, metadata.len());
            put_u64(entry, 48, metadata.blocks() * 512);
            put_u32(entry, 56, *attributes);
            put_u32(entry, 60, name_bytes as u32);
            match class {
                37 => put_u64(entry, 96, metadata.ino()),
                38 | 60 | 63 | 78 | 79 => put_u64(entry, 72, metadata.ino()),
                80 | 81 => {
                    put_u64(entry, 72, metadata.ino());
                    put_u64(entry, 80, metadata.ino());
                }
                _ => {}
            }
        }
        for (bytes, unit) in entry[header..].chunks_exact_mut(2).zip(name) {
            bytes.copy_from_slice(&unit.to_le_bytes());
        }
        if truncated {
            return Err((BUFFER_OVERFLOW, end));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{CloseHandle, CreateFileW};
    use std::{
        fs, ptr,
        time::{Duration, UNIX_EPOCH},
    };

    #[test]
    fn extended_directory_records_report_timestamps_and_inode_identity() {
        let path = std::env::temp_dir().join(format!("mead-nt-directory-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        for name in ["one", "second"] {
            let file = fs::File::create(path.join(name)).unwrap();
            file.set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH + Duration::from_secs(123))
                    .set_modified(UNIX_EPOCH + Duration::from_secs(456)),
            )
            .unwrap();
        }

        let wide: Vec<u16> = path.to_string_lossy().encode_utf16().chain([0]).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x8000_0000,
                7,
                ptr::null(),
                3,
                0x0200_0000,
                0,
            )
        };
        assert_ne!(handle, usize::MAX);
        let mut case_flags = [u32::MAX; 2];
        assert_eq!(
            unsafe {
                crate::storage::GetFileInformationByHandleEx(
                    handle,
                    23,
                    case_flags.as_mut_ptr().cast(),
                    8,
                )
            },
            1
        );
        assert_eq!(case_flags, [0, u32::MAX]);
        let clear = 0u32;
        assert_eq!(
            unsafe {
                crate::storage::SetFileInformationByHandle(
                    handle,
                    23,
                    ptr::from_ref(&clear).cast(),
                    4,
                )
            },
            0
        );
        assert_eq!(mead_rt::guest_last_error(), 5);
        let attributes_handle =
            unsafe { CreateFileW(wide.as_ptr(), 0x100, 7, ptr::null(), 3, 0x0200_0000, 0) };
        assert_ne!(attributes_handle, usize::MAX);
        assert_eq!(
            unsafe {
                crate::storage::SetFileInformationByHandle(
                    attributes_handle,
                    23,
                    ptr::from_ref(&clear).cast(),
                    4,
                )
            },
            1
        );
        let enabled = 1u32;
        assert_eq!(
            unsafe {
                crate::storage::SetFileInformationByHandle(
                    attributes_handle,
                    23,
                    ptr::from_ref(&enabled).cast(),
                    4,
                )
            },
            0
        );
        assert_eq!(mead_rt::guest_last_error(), 50);
        assert_eq!(CloseHandle(attributes_handle), 1);
        let mut case_status = [0usize; 2];
        case_flags[0] = u32::MAX;
        assert_eq!(
            unsafe {
                crate::ntdll::NtQueryInformationFile(
                    handle,
                    case_status.as_mut_ptr().cast(),
                    case_flags.as_mut_ptr().cast(),
                    4,
                    71,
                )
            },
            0
        );
        assert_eq!(case_status, [0, 4]);
        assert_eq!(case_flags, [0, u32::MAX]);
        let mut result = [0xab; 256];
        let mut iosb = [0usize; 2];
        let status = unsafe {
            crate::ntdll::NtQueryDirectoryFile(
                handle,
                0,
                0,
                0,
                iosb.as_mut_ptr().cast(),
                result.as_mut_ptr(),
                result.len() as u32,
                60,
                0,
                ptr::null(),
                1,
            )
        };
        assert_eq!(status, 0);
        let read_u32 = |at| u32::from_le_bytes(result[at..at + 4].try_into().unwrap());
        let read_u64 = |at| u64::from_le_bytes(result[at..at + 8].try_into().unwrap());
        let next = read_u32(0) as usize;
        assert!(next > 0 && next % 8 == 0);
        assert_eq!(read_u32(next), 0);
        let mut names = Vec::new();
        for offset in [0, next] {
            let name_len = read_u32(offset + 60) as usize;
            let name = String::from_utf16(
                &result[offset + 88..offset + 88 + name_len]
                    .chunks_exact(2)
                    .map(|unit| u16::from_le_bytes(unit.try_into().unwrap()))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            let metadata = fs::metadata(path.join(&name)).unwrap();
            assert_eq!(
                [
                    read_u64(offset + 8),
                    read_u64(offset + 16),
                    read_u64(offset + 24),
                    read_u64(offset + 32)
                ],
                file_basic_times(&metadata)
            );
            assert_ne!(read_u64(offset + 16), read_u64(offset + 24));
            assert_eq!(read_u32(offset + 68), 0);
            assert_eq!(read_u64(offset + 72), metadata.ino());
            assert_eq!(read_u64(offset + 80), 0);
            names.push(name);
        }
        names.sort();
        assert_eq!(names, ["one", "second"]);
        let used = next + 88 + read_u32(next + 60) as usize;
        assert_eq!(iosb, [0, used]);
        assert!(result[used.next_multiple_of(8)..]
            .iter()
            .all(|byte| *byte == 0xab));
        assert!(query(handle, 60, None, true, true, &mut result).is_ok());
        let first = result;
        let mut iosb = [0usize; 2];
        assert_eq!(
            unsafe {
                crate::ntdll::NtQueryDirectoryFileEx(
                    handle,
                    0,
                    0,
                    0,
                    iosb.as_mut_ptr().cast(),
                    result.as_mut_ptr(),
                    result.len() as u32,
                    60,
                    0x12,
                    ptr::null(),
                )
            },
            0
        );
        assert_eq!(result[..iosb[1]], first[..iosb[1]]);
        assert!(query(handle, 60, None, false, true, &mut result).is_ok());
        assert_ne!(result[88..90], first[88..90]);
        assert_eq!(
            query(handle, 60, None, false, true, &mut result),
            Err((NO_MORE_FILES, 0))
        );
        for (flags, expected) in [
            (3, 0),
            (2, 0),
            (2, NO_MORE_FILES),
            (4, 0xc000_00bbu32 as i32),
        ] {
            iosb = [usize::MAX; 2];
            let status = unsafe {
                crate::ntdll::NtQueryDirectoryFileEx(
                    handle,
                    0,
                    0,
                    0,
                    iosb.as_mut_ptr().cast(),
                    result.as_mut_ptr(),
                    result.len() as u32,
                    60,
                    flags,
                    ptr::null(),
                )
            };
            assert_eq!(status, expected);
            assert_eq!(iosb[0] as u32, expected as u32);
            if status == 0 {
                assert_eq!(u32::from_le_bytes(result[..4].try_into().unwrap()), 0);
                assert!(iosb[1] > 88 && iosb[1] <= 100);
            } else {
                assert_eq!(iosb[1], 0);
            }
        }
        for (first, next, name_offset) in [(11, 10, 104), (15, 14, 68), (20, 19, 88)] {
            let mut names = Vec::new();
            for class in [first, next] {
                assert_eq!(
                    unsafe {
                        crate::storage::GetFileInformationByHandleEx(
                            handle,
                            class,
                            result.as_mut_ptr(),
                            120,
                        )
                    },
                    1
                );
                assert_eq!(u32::from_le_bytes(result[..4].try_into().unwrap()), 0);
                let len = u32::from_le_bytes(result[60..64].try_into().unwrap()) as usize;
                let name = String::from_utf16(
                    &result[name_offset..name_offset + len]
                        .chunks_exact(2)
                        .map(|unit| u16::from_le_bytes(unit.try_into().unwrap()))
                        .collect::<Vec<_>>(),
                )
                .unwrap();
                names.push(name);
            }
            names.sort();
            assert_eq!(names, ["one", "second"]);
            assert_eq!(
                unsafe {
                    crate::storage::GetFileInformationByHandleEx(
                        handle,
                        next,
                        result.as_mut_ptr(),
                        120,
                    )
                },
                0
            );
            assert_eq!(mead_rt::guest_last_error(), 18);
        }
        for (class, name_offset, alias_offset) in [
            (63, 114, 88),
            (78, 80, 80),
            (79, 106, 80),
            (80, 96, 96),
            (81, 122, 96),
        ] {
            let used = query(handle, class, None, true, true, &mut result).unwrap();
            let name_length = u32::from_le_bytes(result[60..64].try_into().unwrap()) as usize;
            assert_eq!(used, name_offset + name_length);
            assert!(result[alias_offset..name_offset]
                .iter()
                .all(|&byte| byte == 0));
            let name = String::from_utf16(
                &result[name_offset..used]
                    .chunks_exact(2)
                    .map(|unit| u16::from_le_bytes(unit.try_into().unwrap()))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            let inode = fs::metadata(path.join(name)).unwrap().ino();
            assert_eq!(
                u64::from_le_bytes(result[72..80].try_into().unwrap()),
                inode
            );
            if matches!(class, 80 | 81) {
                assert_eq!(
                    u64::from_le_bytes(result[80..88].try_into().unwrap()),
                    inode
                );
                assert_eq!(u64::from_le_bytes(result[88..96].try_into().unwrap()), 0);
            }
        }
        let mut short = [0xab; 91];
        assert_eq!(
            query(handle, 60, None, true, true, &mut short),
            Err((BUFFER_OVERFLOW, 90))
        );
        assert!(u32::from_le_bytes(short[60..64].try_into().unwrap()) >= 6);
        assert_ne!(&short[88..90], &[0xab; 2]);
        assert_eq!(short[90], 0xab);
        assert_eq!(query(handle, 60, None, false, true, &mut short), Ok(0));
        assert!(query(handle, 60, None, false, true, &mut result).unwrap() > 90);
        assert_eq!(CloseHandle(handle), 1);

        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x8000_0000,
                7,
                ptr::null(),
                3,
                0x0200_0000,
                0,
            )
        };
        assert_eq!(
            query(
                handle,
                60,
                Some("missing.txt".into()),
                false,
                false,
                &mut result
            ),
            Err((NO_SUCH_FILE, 0))
        );
        assert_eq!(
            query(handle, 60, Some("*".into()), true, false, &mut result),
            Err((NO_MORE_FILES, 0))
        );
        assert_eq!(CloseHandle(handle), 1);
        fs::remove_dir_all(path).unwrap();
    }
}
