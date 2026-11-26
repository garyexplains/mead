//! File DACL metadata for guest drives. Linux access checks remain in effect.
use std::ffi::{CString, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const ATTRIBUTE: &std::ffi::CStr = c"user.mead.dacl";
const DACL: u32 = 4;
const PROTECTED: u32 = 0x8000_0000;
const UNPROTECTED: u32 = 0x2000_0000;
const FILE: u32 = 1;
const DEFAULT_ACL: [u8; 28] = [
    2, 0, 28, 0, 1, 0, 0, 0, // ACL
    0, 3, 20, 0, 0xff, 1, 0x1f, 0, // ACCESS_ALLOWED_ACE, FILE_ALL_ACCESS
    1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0, // OWNER RIGHTS SID
];

unsafe extern "C" {
    fn lgetxattr(path: *const c_char, key: *const c_char, value: *mut c_void, size: usize)
    -> isize;
    fn lsetxattr(
        path: *const c_char,
        key: *const c_char,
        value: *const c_void,
        size: usize,
        flags: i32,
    ) -> i32;
}

fn host_path(name: *const u16, write: bool) -> Result<(PathBuf, PathBuf), u32> {
    let name = unsafe { mead_rt::wide_to_string(name) }
        .filter(|name| !name.is_empty())
        .ok_or(87u32)?;
    crate::storage::drives::security_path(&name, write)
        .ok_or(50u32)?
        .map_err(|error| crate::storage::file_error(&error))
}

fn c_path(path: &Path) -> Result<CString, u32> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| 123)
}

fn read_dacl(path: &Path) -> Result<Option<(bool, Vec<u8>)>, u32> {
    let path = c_path(path)?;
    let mut bytes = vec![0u8; u16::MAX as usize + 1];
    let size = unsafe {
        lgetxattr(
            path.as_ptr(),
            ATTRIBUTE.as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size < 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(61 | 95) => Ok(None), // ENODATA, EOPNOTSUPP
            _ => Err(crate::storage::file_error(&error)),
        };
    }
    bytes.truncate(size as usize);
    let Some((&protected, acl)) = bytes.split_first() else {
        return Err(1336);
    };
    if protected > 1
        || (!acl.is_empty()
            && unsafe { super::security_descriptor::acl_extent(acl.as_ptr(), acl.len()) }.is_none())
    {
        return Err(1336);
    }
    Ok(Some((protected != 0, acl.to_vec())))
}

fn inherited_acl(acl: &[u8], directories: usize, target_directory: bool) -> Vec<u8> {
    let mut inherited = vec![acl[0], 0, 0, 0, 0, 0, 0, 0];
    let mut count = 0u16;
    let mut offset = 8;
    for _ in 0..u16::from_le_bytes([acl[4], acl[5]]) {
        let length = u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]) as usize;
        let ace = &acl[offset..offset + length];
        offset += length;
        let flags = ace[1];
        let container = flags & 2 != 0;
        let object = flags & 1 != 0;
        let no_propagate = flags & 4 != 0;
        if directories > 1 && no_propagate
            || target_directory && !(container || object && !no_propagate)
            || !target_directory && !object
        {
            continue;
        }
        let mut new_flags = flags & !0x1f | 0x10; // INHERITED_ACE
        if target_directory && !no_propagate {
            new_flags |= flags & 3;
            if !container {
                new_flags |= 8; // INHERIT_ONLY_ACE
            }
        }
        let start = inherited.len();
        inherited.extend_from_slice(ace);
        inherited[start + 1] = new_flags;
        count += 1;
    }
    let length = inherited.len() as u16;
    inherited[2..4].copy_from_slice(&length.to_le_bytes());
    inherited[4..6].copy_from_slice(&count.to_le_bytes());
    inherited
}

fn effective_dacl(path: &Path, root: &Path) -> Result<(u16, Vec<u8>), u32> {
    let is_directory = path
        .metadata()
        .map_err(|error| crate::storage::file_error(&error))?
        .is_dir();
    if let Some((protected, acl)) = read_dacl(path)? {
        return Ok((if protected { 0x1000 } else { 0 }, acl));
    }
    for (distance, parent) in path
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(root))
        .enumerate()
    {
        if let Some((protected, acl)) = read_dacl(parent)? {
            if !acl.is_empty() {
                let inherited = inherited_acl(&acl, distance + 1, is_directory);
                if inherited.len() > 8 {
                    return Ok((0x0400, inherited));
                }
            }
            if protected {
                break;
            }
        }
    }
    Ok((0, DEFAULT_ACL.to_vec()))
}

pub unsafe extern "win64" fn GetNamedSecurityInfoW(
    name: *const u16,
    kind: u32,
    information: u32,
    owner: *mut usize,
    group: *mut usize,
    dacl: *mut usize,
    sacl: *mut usize,
    descriptor: *mut usize,
) -> u32 {
    for output in [owner, group, dacl, sacl, descriptor] {
        if !output.is_null() {
            unsafe { output.write_unaligned(0) };
        }
    }
    if descriptor.is_null() {
        return 87;
    }
    if kind != FILE || information != DACL {
        return 50;
    }
    let (path, root) = match host_path(name, false) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let (control, acl) = match effective_dacl(&path, &root) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let address = crate::kernel32::LocalAlloc(0x40, 20 + acl.len());
    if address == 0 {
        return 8;
    }
    let data = address as *mut u8;
    unsafe {
        data.write(1);
        data.add(2).cast::<u16>().write_unaligned(0x8004 | control);
        if !acl.is_empty() {
            data.add(16).cast::<u32>().write_unaligned(20);
            std::ptr::copy_nonoverlapping(acl.as_ptr(), data.add(20), acl.len());
            if !dacl.is_null() {
                dacl.write_unaligned(address + 20);
            }
        }
        descriptor.write_unaligned(address);
    }
    0
}

pub unsafe extern "win64" fn SetNamedSecurityInfoW(
    name: *const u16,
    kind: u32,
    information: u32,
    _owner: *const u8,
    _group: *const u8,
    dacl: *const u8,
    _sacl: *const u8,
) -> u32 {
    if kind != FILE
        || information & !(PROTECTED | UNPROTECTED) != DACL
        || information & (PROTECTED | UNPROTECTED) == PROTECTED | UNPROTECTED
    {
        return 50;
    }
    let (path, _) = match host_path(name, true) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let protected = match information & (PROTECTED | UNPROTECTED) {
        PROTECTED => true,
        UNPROTECTED => false,
        _ => match read_dacl(&path) {
            Ok(value) => value.is_some_and(|(protected, _)| protected),
            Err(error) => return error,
        },
    };
    let mut bytes = vec![u8::from(protected)];
    if !dacl.is_null() {
        let Some((_, _, length)) =
            (unsafe { super::security_descriptor::acl_extent(dacl, usize::MAX) })
        else {
            return 1336;
        };
        bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(dacl, length) });
    }
    write_dacl(&path, &bytes).err().unwrap_or(0)
}

fn write_dacl(path: &Path, bytes: &[u8]) -> Result<(), u32> {
    let path = c_path(path)?;
    if unsafe {
        lsetxattr(
            path.as_ptr(),
            ATTRIBUTE.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
        )
    } != 0
    {
        return Err(crate::storage::file_error(&std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn dacl_metadata_persists_and_inherits_without_changing_host_mode() {
    use std::os::unix::fs::PermissionsExt;

    let temp = std::env::temp_dir().join(format!("mead-file-dacl-{}", std::process::id()));
    let _ = std::fs::remove_dir(&temp);
    std::fs::create_dir(&temp).unwrap();
    let result = std::panic::catch_unwind(|| {
        let mode = temp.metadata().unwrap().permissions().mode();
        let mut stored = vec![1];
        stored.extend_from_slice(&DEFAULT_ACL);
        write_dacl(&temp, &stored).unwrap();
        assert_eq!(
            effective_dacl(&temp, &temp).unwrap(),
            (0x1000, DEFAULT_ACL.to_vec())
        );
        let child = temp.join("child");
        std::fs::write(&child, []).unwrap();
        let (control, acl) = effective_dacl(&child, &temp).unwrap();
        assert_eq!(control, 0x0400);
        assert_eq!(acl[9], 0x10);
        assert_eq!(&acl[12..], &DEFAULT_ACL[12..]);
        assert_eq!(temp.metadata().unwrap().permissions().mode(), mode);
    });
    std::fs::remove_dir_all(&temp).unwrap();
    result.unwrap();
}
