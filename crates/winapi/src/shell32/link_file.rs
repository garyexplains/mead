//! Shell Link header and StringData shared by shell selection and PE32 COM.
use std::{io::Read, os::unix::fs::OpenOptionsExt};

const SHELL_LINK_CLASS: u128 = 0x46000000000000c00000000000021401;
const MAX_LINK_SIZE: u64 = 16 * 1024 * 1024;

pub struct LinkData<'a> {
    pub header: &'a [u8],
    pub strings: [Vec<u16>; 5],
    pub relative: Vec<u16>,
    pub extra: &'a [u8],
    pub id_list: Option<&'a [u8]>,
}

pub fn read_link_data(bytes: &[u8]) -> Option<LinkData<'_>> {
    read_link_with_environment(bytes, crate::storage::lookup_guest_env)
}

fn read_link_with_environment(
    mut bytes: &[u8],
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<LinkData<'_>> {
    let header = take(&mut bytes, 76)?;
    if dword(header, 0)? != 76 || header[4..20] != SHELL_LINK_CLASS.to_le_bytes() {
        return None;
    }
    let flags = dword(header, 20)?;
    let id_list = if flags & 1 != 0 {
        let size = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().ok()?);
        let list = take(&mut bytes, usize::from(size))?;
        crate::shell32::valid_serialized_pidl(list).then_some(list)
    } else {
        None
    };
    let link_info_target = if flags & 2 != 0 {
        let size = dword(bytes, 0)? as usize;
        let info = take(&mut bytes, size)?;
        if flags & 0x100 != 0 {
            None
        } else {
            match dword(info, 8)? {
                flags if flags & 1 != 0 => Some(local_link_info(info)?),
                flags if flags & 2 != 0 => Some(network_link_info(info)?),
                _ => None,
            }
        }
    } else {
        None
    };
    let mut strings = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for (text, bit) in strings.iter_mut().zip([4, 8, 16, 32, 64]) {
        if flags & bit != 0 {
            let count = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().ok()?);
            *text = if flags & 0x80 != 0 {
                utf16(take(&mut bytes, usize::from(count) * 2)?)
            } else {
                ansi(take(&mut bytes, usize::from(count))?)?
            };
        }
    }
    let relative = strings[1].clone();
    if let Some(target) = link_info_target {
        strings[1] = target;
    } else if relative.is_empty() {
        // The ID list was validated against its containing byte range.
        if let Some(target) =
            id_list.and_then(|list| unsafe { crate::shell32::item_path(list.as_ptr().cast()) })
        {
            strings[1] = target.encode_utf16().collect();
        }
    }
    const HAS_ENVIRONMENT_TARGET: u32 = 0x200;
    const PREFER_ENVIRONMENT_TARGET: u32 = 0x0200_0000;
    if flags & HAS_ENVIRONMENT_TARGET != 0
        && (strings[1].is_empty() || flags & PREFER_ENVIRONMENT_TARGET != 0)
    {
        if let Some(target) = environment_target(bytes, lookup) {
            strings[1] = target;
        }
    }
    Some(LinkData {
        header,
        strings,
        relative,
        extra: bytes,
        id_list,
    })
}

fn environment_target(
    mut extra: &[u8],
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<Vec<u16>> {
    const BLOCK_SIZE: usize = 0x314;
    const SIGNATURE: u32 = 0xa000_0001;
    loop {
        let size = dword(extra, 0)? as usize;
        if size < 8 {
            return None;
        }
        let block = take(&mut extra, size)?;
        if size != BLOCK_SIZE || dword(block, 4)? != SIGNATURE {
            continue;
        }
        let wide = offset_string(&block[268..], 0, 0, true)?;
        let target = if wide.is_empty() {
            offset_string(&block[8..268], 0, 0, false)?
        } else {
            wide
        };
        let target = String::from_utf16(&target).ok()?;
        let mut remaining = target.as_str();
        let mut expanded = String::new();
        while let Some((prefix, variable)) = remaining.split_once('%') {
            expanded.push_str(prefix);
            let (name, suffix) = variable.split_once('%')?;
            expanded.push_str(&lookup(name)?);
            remaining = suffix;
        }
        expanded.push_str(remaining);
        return (!expanded.is_empty()).then(|| expanded.encode_utf16().collect());
    }
}

pub fn shortcut_target(path: &str) -> Option<String> {
    if !path
        .get(path.len().saturating_sub(4)..)?
        .eq_ignore_ascii_case(".lnk")
    {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(crate::storage::host_path(path).ok()?)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_LINK_SIZE + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_LINK_SIZE {
        return None;
    }
    let link = read_link_data(&bytes)?;
    let target = String::from_utf16(&link.strings[1]).ok()?;
    if target.is_empty() {
        return None;
    }
    let target = if target.starts_with(['/', '\\']) || target.as_bytes().get(1) == Some(&b':') {
        target
    } else {
        let directory = crate::shell32::filesystem_parent_path(path)?;
        crate::shell32::join_item_path(&directory, &target)
    };
    Some(target)
}

fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (data, rest) = bytes.split_at_checked(count)?;
    *bytes = rest;
    Some(data)
}

fn dword(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|word| u16::from_le_bytes([word[0], word[1]]))
        .collect()
}

fn ansi(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let length = i32::try_from(bytes.len()).ok()?;
    let mut output = vec![0; bytes.len()];
    let written = unsafe {
        crate::kernel32::MultiByteToWideChar(
            0,
            0,
            bytes.as_ptr(),
            length,
            output.as_mut_ptr(),
            length,
        )
    };
    if written <= 0 {
        return None;
    }
    output.truncate(written as usize);
    Some(output)
}

pub fn local_link_info(info: &[u8]) -> Option<Vec<u16>> {
    let header = dword(info, 4)? as usize;
    if (header != 28 && header < 36) || header > info.len() || dword(info, 8)? & 1 == 0 {
        return None;
    }
    let mut path = link_info_string(info, header, 16, 28)?;
    path.extend(link_info_string(info, header, 24, 32)?);
    Some(path)
}

fn link_info_string(
    info: &[u8],
    header: usize,
    ansi_field: usize,
    wide_field: usize,
) -> Option<Vec<u16>> {
    let wide = if header >= 36 {
        dword(info, wide_field)? as usize
    } else {
        0
    };
    let offset = if wide == 0 {
        dword(info, ansi_field)? as usize
    } else {
        wide
    };
    offset_string(info, header, offset, wide != 0)
}

fn offset_string(block: &[u8], minimum: usize, offset: usize, wide: bool) -> Option<Vec<u16>> {
    let bytes = block.get(offset..).filter(|_| offset >= minimum)?;
    if wide {
        let count = bytes.chunks_exact(2).position(|word| word == [0, 0])?;
        Some(utf16(&bytes[..count * 2]))
    } else {
        ansi(&bytes[..bytes.iter().position(|&byte| byte == 0)?])
    }
}

fn network_link_info(info: &[u8]) -> Option<Vec<u16>> {
    let header = dword(info, 4)? as usize;
    if (header != 28 && header < 36) || header > info.len() {
        return None;
    }
    let offset = dword(info, 20)? as usize;
    let network = info.get(offset..).filter(|_| offset >= header)?;
    let size = dword(network, 0)? as usize;
    let network = network.get(..size).filter(|block| block.len() >= 20)?;
    let ansi = dword(network, 8)? as usize;
    let (minimum, offset, wide) = if ansi > 20 {
        (28, dword(network, 20)? as usize, true)
    } else {
        (20, ansi, false)
    };
    let mut target = offset_string(network, minimum, offset, wide)?;
    if !target.starts_with(&[92, 92]) || target.len() <= 2 {
        return None;
    }
    let suffix = link_info_string(info, header, 24, 32)?;
    let separator = |unit: &u16| matches!(*unit, 47 | 92);
    let suffix = suffix.iter().skip_while(|unit| separator(unit));
    if suffix.clone().next().is_some() {
        while target.last().is_some_and(separator) {
            target.pop();
        }
        target.push(92);
        target.extend(suffix);
    }
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_environment_targets_and_honors_the_preference_flag() {
        let stored: Vec<_> = r"C:\fallback\item.txt".encode_utf16().collect();
        for (unicode, preferred) in [(false, false), (true, true)] {
            let mut header = vec![0; 76];
            header[..4].copy_from_slice(&76u32.to_le_bytes());
            header[4..20].copy_from_slice(&SHELL_LINK_CLASS.to_le_bytes());
            let flags = if preferred { 0x0200_0288u32 } else { 0x200u32 };
            header[20..24].copy_from_slice(&flags.to_le_bytes());
            if preferred {
                header.extend((stored.len() as u16).to_le_bytes());
                header.extend(stored.iter().copied().flat_map(u16::to_le_bytes));
            }
            let mut block = vec![0; 0x314];
            block[..4].copy_from_slice(&0x314u32.to_le_bytes());
            block[4..8].copy_from_slice(&0xa000_0001u32.to_le_bytes());
            let ansi = b"%ROOT%\\ansi.txt";
            block[8..8 + ansi.len()].copy_from_slice(ansi);
            if unicode {
                let wide: Vec<_> = r"%ROOT%\λ.txt"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                block[268..268 + wide.len()].copy_from_slice(&wide);
            }
            header.extend(block);
            header.extend([0; 4]);
            let target = read_link_with_environment(&header, |name| {
                (name == "ROOT").then(|| r"D:\Files".to_owned())
            })
            .unwrap();
            let expected = if unicode {
                r"D:\Files\λ.txt"
            } else {
                r"D:\Files\ansi.txt"
            };
            assert_eq!(
                target.strings[1],
                expected.encode_utf16().collect::<Vec<_>>()
            );
            let unresolved = read_link_with_environment(&header, |_| None).unwrap();
            assert_eq!(
                unresolved.strings[1],
                if preferred {
                    stored.clone()
                } else {
                    Vec::new()
                }
            );
        }
    }

    #[test]
    fn reads_ansi_and_unicode_network_link_paths_with_bounded_offsets() {
        let put = |bytes: &mut [u8], offset: usize, value: usize| {
            bytes[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
        };
        for unicode in [false, true] {
            let header = if unicode { 28 } else { 20 };
            let mut network = vec![0; header];
            put(&mut network, 8, header);
            network.extend(b"\\\\server\\share\0");
            if unicode {
                let offset = network.len();
                put(&mut network, 20, offset);
                network.extend(
                    r"\\server\λ"
                        .encode_utf16()
                        .chain([0])
                        .flat_map(u16::to_le_bytes),
                );
            }
            let network_size = network.len();
            put(&mut network, 0, network_size);
            let mut info = vec![0; 28];
            put(&mut info, 4, 28);
            put(&mut info, 8, 2);
            put(&mut info, 20, 28);
            put(&mut info, 24, 28 + network_size);
            info.extend(network);
            info.extend(b"folder\\file.txt\0");
            let length = info.len();
            put(&mut info, 0, length);
            let expected = if unicode {
                r"\\server\λ\folder\file.txt"
            } else {
                r"\\server\share\folder\file.txt"
            };
            assert_eq!(
                network_link_info(&info).unwrap(),
                expected.encode_utf16().collect::<Vec<_>>()
            );
            put(&mut info, 28 + 8, network_size + 10);
            put(&mut info, 28 + 20, network_size + 10);
            assert!(network_link_info(&info).is_none());
        }
    }

    #[test]
    fn reads_filesystem_target_id_list_and_ignores_malformed_id_lists() {
        let mut link = vec![0; 76];
        link[..4].copy_from_slice(&76u32.to_le_bytes());
        link[4..20].copy_from_slice(&SHELL_LINK_CLASS.to_le_bytes());
        link[20..24].copy_from_slice(&1u32.to_le_bytes());
        let target: Vec<_> = r"C:\Files\example.txt".encode_utf16().collect();
        let id = crate::shell32::filesystem_item_units(&target).unwrap();
        link.extend(((id.len() * 2) as u16).to_le_bytes());
        link.extend(id.into_iter().flat_map(u16::to_le_bytes));
        link.extend([0; 4]);
        assert_eq!(read_link_data(&link).unwrap().strings[1], target);

        link[78..80].copy_from_slice(&1u16.to_le_bytes());
        assert!(read_link_data(&link).unwrap().strings[1].is_empty());
    }

    #[test]
    fn shortcut_traversal_rejects_named_pipes_without_waiting() {
        let path =
            std::env::temp_dir().join(format!("mead-shortcut-pipe-{}.lnk", std::process::id()));
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let result = shortcut_target(path.to_str().unwrap());
        std::fs::remove_file(path).unwrap();
        assert_eq!(result, None);
    }
}
