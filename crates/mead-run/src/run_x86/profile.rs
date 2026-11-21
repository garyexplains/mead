//! The single-value profile operations used by installer dialogs.
use std::{fs, io, path::PathBuf};

unsafe fn text(value: u32) -> Option<String> {
    unsafe { mead_rt::wide_to_string(value as *const u16) }
}

fn path(name: &str) -> io::Result<PathBuf> {
    mead_winapi::storage::installer_destination(name)
}

fn read(path: &PathBuf) -> io::Result<String> {
    let bytes = fs::read(path)?;
    if let Some(units) = bytes.strip_prefix(b"\xff\xfe") {
        Ok(String::from_utf16_lossy(
            &units
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        ))
    } else {
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn section(line: &str) -> Option<&str> {
    line.trim().strip_prefix('[')?.strip_suffix(']')
}

pub(super) unsafe fn write(args: &[u32]) -> u32 {
    let (Some(group), Some(key), Some(name)) =
        (unsafe { text(args[0]) }, unsafe { text(args[1]) }, unsafe {
            text(args[3])
        })
    else {
        return 0;
    };
    let value = unsafe { text(args[2]) };
    let result = (|| -> io::Result<()> {
        let path = path(&name)?;
        let existing = match read(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        let mut lines: Vec<String> = existing.lines().map(str::to_owned).collect();
        if let Some(start) = lines
            .iter()
            .position(|line| section(line).is_some_and(|name| name.eq_ignore_ascii_case(&group)))
        {
            let end = lines[start + 1..]
                .iter()
                .position(|line| section(line).is_some())
                .map_or(lines.len(), |i| start + 1 + i);
            let index = (start + 1..end).find(|&i| {
                lines[i]
                    .split_once('=')
                    .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case(&key))
            });
            match (index, value.as_deref()) {
                (Some(i), Some(value)) => lines[i] = format!("{key}={value}"),
                (None, Some(value)) => lines.insert(end, format!("{key}={value}")),
                (Some(i), None) => {
                    lines.remove(i);
                }
                (None, None) => {}
            }
        } else if let Some(value) = value {
            lines.extend([format!("[{group}]"), format!("{key}={value}")]);
        }
        let contents = lines.join("\r\n") + "\r\n";
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(contents.encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(path, bytes)
    })();
    u32::from(result.is_ok())
}

pub(super) unsafe fn get(args: &[u32]) -> u32 {
    let (Some(group), Some(key), Some(name)) =
        (unsafe { text(args[0]) }, unsafe { text(args[1]) }, unsafe {
            text(args[5])
        })
    else {
        return 0;
    };
    if args[3] == 0 || args[4] == 0 {
        return 0;
    }
    let fallback = unsafe { text(args[2]) }.unwrap_or_default();
    let value = path(&name)
        .and_then(|path| read(&path))
        .ok()
        .and_then(|contents| {
            contents
                .lines()
                .skip_while(|line| {
                    !section(line).is_some_and(|name| name.eq_ignore_ascii_case(&group))
                })
                .skip(1)
                .take_while(|line| section(line).is_none())
                .filter_map(|line| line.split_once('='))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case(&key))
                .map(|(_, value)| value.trim().to_owned())
        })
        .unwrap_or(fallback);
    let units: Vec<_> = value
        .encode_utf16()
        .take(args[4].saturating_sub(1) as usize)
        .collect();
    let out = args[3] as *mut u16;
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), out, units.len());
        out.add(units.len()).write(0);
    }
    units.len() as u32
}
