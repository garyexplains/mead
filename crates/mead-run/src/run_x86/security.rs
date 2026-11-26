//! 32-bit SID and access-token layouts for Mead's virtual Windows user.
use super::{Allocations, low_allocate};
use std::{ptr, sync::Mutex};

pub const PROCESS_TOKEN: u32 = 0x2_0088;
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

pub unsafe fn dispatch(
    name: &str,
    a: &[u32],
    allocations: &Mutex<Allocations>,
) -> Option<(u32, u32)> {
    Some(match name {
        "ConvertSidToStringSidA" | "ConvertSidToStringSidW" | "ConvertStringSidToSidA" | "ConvertStringSidToSidW" => {
            let result = (|| {
                if a[0] == 0 || a[1] == 0 {
                    return Err(87);
                }
                let bytes = unsafe {
                    mead_winapi::advapi32::sid_conversion_data(
                        a[0] as *const u8, name.starts_with("ConvertSidTo"), name.ends_with('W'),
                    )
                }.ok_or(1337u32)?;
                let address = low_allocate(allocations, bytes.len());
                if address == 0 {
                    return Err(8);
                }
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
                    (a[1] as *mut u32).write_unaligned(address);
                }
                Ok(())
            })();
            if let Err(error) = result {
                mead_rt::set_guest_last_error(error);
            }
            (2, u32::from(result.is_ok()))
        }
        "ConvertStringSecurityDescriptorToSecurityDescriptorW" => {
            (4, unsafe { convert_descriptor(a, allocations) }.into())
        }
        "GetSecurityDescriptorOwner" | "GetSecurityDescriptorGroup"
        | "GetSecurityDescriptorDacl" | "GetSecurityDescriptorSacl" => {
            let index = match name {
                "GetSecurityDescriptorOwner" => 0,
                "GetSecurityDescriptorGroup" => 1,
                "GetSecurityDescriptorSacl" => 2,
                _ => 3,
            };
            let acl = index >= 2;
            let count = if acl { 4 } else { 3 };
            if a[1..count].contains(&0) {
                mead_rt::set_guest_last_error(87);
                return Some((count as u32, 0));
            }
            let mut present = 0u8;
            let mut component = 0u32;
            let mut defaulted = 0u8;
            let status = unsafe {
                mead_winapi::ntdll::get_security_descriptor_component(
                    a[0] as *const u8, &mut present, (&mut component as *mut u32).cast(),
                    &mut defaulted, index, true,
                )
            };
            if status != 0 {
                mead_rt::set_guest_last_error(1338);
                return Some((count as u32, 0));
            }
            unsafe {
                if acl {
                    (a[1] as *mut u32).write_unaligned(u32::from(present));
                }
                (a[count - 2] as *mut u32).write_unaligned(component);
                (a[count - 1] as *mut u32).write_unaligned(u32::from(defaulted));
            }
            (count as u32, 1)
        }
        "IsValidSecurityDescriptor" => (1, u32::from(unsafe {
            mead_winapi::ntdll::length_security_descriptor(a[0] as *const u8, true)
        }.is_some())),
        "GetSecurityDescriptorControl" => {
            if a[1] == 0 || a[2] == 0 {
                mead_rt::set_guest_last_error(87);
                return Some((3, 0));
            }
            let mut revision = 0;
            let status = unsafe {
                mead_winapi::ntdll::RtlGetControlSecurityDescriptor(
                    a[0] as *const u8, a[1] as *mut u16, &mut revision,
                )
            };
            if status != 0 {
                mead_rt::set_guest_last_error(1338);
                (3, 0)
            } else {
                unsafe { (a[2] as *mut u32).write_unaligned(revision) };
                (3, 1)
            }
        }
        "InitializeSecurityDescriptor" => {
            if a[0] == 0 || a[1] != 1 {
                mead_rt::set_guest_last_error(87);
                (2, 0)
            } else {
                let descriptor = a[0] as *mut u8;
                unsafe {
                    ptr::write_bytes(descriptor, 0, 20);
                    descriptor.write(1);
                }
                (2, 1)
            }
        }
        "SetSecurityDescriptorOwner" | "SetSecurityDescriptorGroup" | "SetSecurityDescriptorSacl" => {
            let index = match name {
                "SetSecurityDescriptorOwner" => 0,
                "SetSecurityDescriptorGroup" => 1,
                _ => 2,
            };
            let count = if index == 2 { 4 } else { 3 };
            let status = unsafe {
                mead_winapi::ntdll::set_security_descriptor_component(
                    a[0] as *mut u8, index != 2 || a[1] != 0, a[count - 2] as usize,
                    a[count - 1] != 0, index, true,
                )
            };
            if status != 0 {
                mead_rt::set_guest_last_error(mead_winapi::ntdll::RtlNtStatusToDosError(status));
            }
            (count as u32, u32::from(status == 0))
        }
        "SetSecurityDescriptorDacl" => {
            let descriptor = a[0] as *mut u8;
            if descriptor.is_null() || unsafe { descriptor.read() } != 1 {
                mead_rt::set_guest_last_error(87);
                (4, 0)
            } else {
                let flags = unsafe { descriptor.add(2).cast::<u16>() };
                let old = unsafe { flags.read_unaligned() };
                if old & 0x8000 != 0 {
                    mead_rt::set_guest_last_error(1338);
                    (4, 0)
                } else {
                    let mut control = old & !0x000c;
                    if a[1] != 0 {
                        control |= 0x0004;
                        if a[3] != 0 {
                            control |= 0x0008;
                        }
                        unsafe { descriptor.add(16).cast::<u32>().write_unaligned(a[2]) };
                    }
                    unsafe { flags.write_unaligned(control) };
                    (4, 1)
                }
            }
        }
        "GetUserNameW" if a[1] != 0 => {
            let name: Vec<_> = "Default".encode_utf16().chain([0]).collect();
            let size = a[1] as *mut u32;
            let capacity = unsafe { size.read_unaligned() } as usize;
            unsafe { size.write_unaligned(name.len() as u32) };
            if a[0] == 0 || capacity < name.len() {
                mead_rt::set_guest_last_error(122);
                (2, 0)
            } else {
                unsafe { ptr::copy_nonoverlapping(name.as_ptr(), a[0] as *mut u16, name.len()) };
                (2, 1)
            }
        }
        "OpenProcessToken" if a[2] != 0 => {
            unsafe { (a[2] as *mut u32).write_unaligned(PROCESS_TOKEN) };
            (3, 1)
        }
        "OpenThreadToken" => {
            mead_rt::set_guest_last_error(1008); // ERROR_NO_TOKEN
            (4, 0)
        }
        "SetEntriesInAclW" => (4, unsafe { set_entries(a, allocations) }),
        "SetNamedSecurityInfoW" => {
            let result = unsafe { set_named_security(a) };
            if result != 0 && std::env::var_os("MEAD_TRACE_X86").is_some() {
                mead_rt::log(format_args!(
                    "SetNamedSecurityInfoW status {result}, fields {:x?}",
                    &a[1..7]
                ));
            }
            (7, result)
        }
        "InitializeAcl" => {
            if a[0] == 0 || !(8..=u16::MAX as u32).contains(&a[1]) || !matches!(a[2], 2 | 4) {
                mead_rt::set_guest_last_error(87);
                (3, 0)
            } else {
                let data = a[0] as *mut u8;
                unsafe {
                    data.write_bytes(0, a[1] as usize);
                    data.write(a[2] as u8);
                    data.add(2).cast::<u16>().write_unaligned(a[1] as u16);
                }
                (3, 1)
            }
        }
        "AllocateAndInitializeSid" => {
            if a[0] == 0 || a[1] > 8 || a[10] == 0 {
                mead_rt::set_guest_last_error(87);
                return Some((11, 0));
            }
            let count = a[1] as usize;
            let address = low_allocate(allocations, 8 + 4 * count);
            if address == 0 {
                mead_rt::set_guest_last_error(8);
                return Some((11, 0));
            }
            unsafe {
                let sid = address as *mut u8;
                sid.write(1);
                sid.add(1).write(count as u8);
                ptr::copy_nonoverlapping(a[0] as *const u8, sid.add(2), 6);
                ptr::copy_nonoverlapping(a[2..].as_ptr(), sid.add(8).cast(), count);
                (a[10] as *mut u32).write_unaligned(address);
            }
            (11, 1)
        }
        "FreeSid" => {
            allocations.lock().unwrap().remove(&a[0]);
            (1, 0)
        }
        "EqualSid" => (
            2,
            u32::from(
                unsafe { sid(a[0]).zip(sid(a[1])) }.is_some_and(|(left, right)| left == right),
            ),
        ),
        "GetTokenInformation" => {
            let result = unsafe { token_information(a) };
            (5, result.into())
        }
        _ => return None,
    })
}

unsafe fn sid<'a>(address: u32) -> Option<&'a [u8]> {
    if address == 0 {
        return None;
    }
    let ptr = address as *const u8;
    let count = unsafe { ptr.add(1).read() } as usize;
    if unsafe { ptr.read() } != 1 || count > 15 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, 8 + 4 * count) })
}

unsafe fn token_information(a: &[u32]) -> bool {
    if a[0] != PROCESS_TOKEN || a[4] == 0 {
        mead_rt::set_guest_last_error(87);
        return false;
    }
    // An administrator inside the guest prefix has no extra host privileges.
    let (size, value) = match a[1] {
        2 => (12 + ADMINISTRATORS.len(), 1), // TokenGroups
        18 => (4, 1),                        // TokenElevationTypeDefault
        20 => (4, 1),                        // TokenElevation
        _ => {
            mead_rt::set_guest_last_error(87);
            return false;
        }
    };
    unsafe { (a[4] as *mut u32).write_unaligned(size as u32) };
    if a[2] == 0 || (a[3] as usize) < size {
        mead_rt::set_guest_last_error(122);
        return false;
    }
    unsafe {
        let out = a[2] as *mut u32;
        out.write_unaligned(value);
        if a[1] == 2 {
            out.add(1).write_unaligned(a[2] + 12);
            out.add(2).write_unaligned(7); // Mandatory, enabled by default, enabled.
            ptr::copy_nonoverlapping(
                ADMINISTRATORS.as_ptr(),
                out.add(3).cast(),
                ADMINISTRATORS.len(),
            );
        }
    }
    true
}

unsafe fn acl_bytes<'a>(address: u32) -> Option<&'a [u8]> {
    if address == 0 {
        return None;
    }
    let header = address as *const u8;
    if !matches!(unsafe { header.read() }, 2 | 4) {
        return None;
    }
    let len = unsafe { header.add(2).cast::<u16>().read_unaligned() } as usize;
    if len < 8 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(header, len) })
}

unsafe fn set_entries(a: &[u32], allocations: &Mutex<Allocations>) -> u32 {
    if a[3] == 0 || (a[0] != 0 && a[1] == 0) || a[0] > 4096 {
        return 87;
    }
    unsafe { (a[3] as *mut u32).write_unaligned(0) };
    let mut entries = Vec::<Vec<u8>>::new();
    if a[2] != 0 {
        let Some(acl) = (unsafe { acl_bytes(a[2]) }) else {
            return 1336;
        };
        let count = u16::from_le_bytes([acl[4], acl[5]]);
        let mut rest = &acl[8..];
        for _ in 0..count {
            let Some(size) = rest.get(2..4) else {
                return 1336;
            };
            let size = u16::from_le_bytes([size[0], size[1]]) as usize;
            if size < 8 || size > rest.len() {
                return 1336;
            }
            let (ace, tail) = rest.split_at(size);
            entries.push(ace.to_vec());
            rest = tail;
        }
    }
    for index in 0..a[0] as usize {
        let fields = unsafe { (a[1] as *const [u32; 8]).add(index).read_unaligned() };
        let [
            permissions,
            mode,
            inheritance,
            multiple,
            operation,
            form,
            _,
            trustee,
        ] = fields;
        if multiple != 0 || operation != 0 || form != 0 || inheritance & !0x1f != 0 {
            return 50; // Only SID trustees and file inheritance bits.
        }
        let Some(principal) = (unsafe { sid(trustee) }) else {
            return 1337;
        };
        if matches!(mode, 2 | 4) {
            entries.retain(|ace| !matches!(ace[0], 0 | 1) || &ace[8..] != principal);
        }
        if mode == 4 {
            continue;
        }
        let kind = match mode {
            1 | 2 => 0,
            3 => 1,
            _ => return 50,
        };
        let mut ace = vec![kind, inheritance as u8];
        ace.extend(((8 + principal.len()) as u16).to_le_bytes());
        ace.extend(permissions.to_le_bytes());
        ace.extend(principal);
        if kind == 1 {
            entries.insert(0, ace);
        } else {
            entries.push(ace);
        }
    }
    let length = 8 + entries.iter().map(Vec::len).sum::<usize>();
    if length > u16::MAX as usize {
        return 1336;
    }
    let mut acl = vec![2, 0];
    acl.extend((length as u16).to_le_bytes());
    acl.extend((entries.len() as u16).to_le_bytes());
    acl.extend([0, 0]);
    acl.extend(entries.into_iter().flatten());
    let address = low_allocate(allocations, acl.len());
    if address == 0 {
        return 8;
    }
    unsafe {
        ptr::copy_nonoverlapping(acl.as_ptr(), address as *mut u8, acl.len());
        (a[3] as *mut u32).write_unaligned(address);
    }
    0
}

unsafe fn set_named_security(a: &[u32]) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    const DACL: u32 = 4;
    const PROTECTED_DACL: u32 = 0x8000_0000;
    const UNPROTECTED_DACL: u32 = 0x2000_0000;
    const OWNER: u32 = 1;
    let system = mead_winapi::advapi32::parse_sid_text("SY").unwrap();
    let admins = mead_winapi::advapi32::parse_sid_text("BA").unwrap();
    if a[0] == 0
        || a[1] != 1
        || a[2] & !(OWNER | DACL | PROTECTED_DACL | UNPROTECTED_DACL) != 0
        || a[4] != 0
        || a[6] != 0
    {
        return 50;
    }
    if a[2] & OWNER != 0
        && !(unsafe { sid(a[3]) }).is_some_and(|owner| owner == system || owner == admins)
    {
        return 50;
    }
    let name = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
    let target = match mead_winapi::storage::installer_destination(&name) {
        Ok(path) => path,
        Err(_) => return 5,
    };
    let metadata = match std::fs::metadata(&target) {
        Ok(info) => info,
        Err(error) => {
            return if error.kind() == std::io::ErrorKind::NotFound {
                2
            } else {
                5
            };
        }
    };

    let acl = unsafe { acl_bytes(a[5]) };
    if a[2] & UNPROTECTED_DACL != 0 && (a[5] == 0 || acl.is_some_and(|acl| acl[4..6] == [0, 0])) {
        let parent_mode = target
            .parent()
            .and_then(|path| std::fs::metadata(path).ok())
            .map_or(0, |parent| parent.permissions().mode());
        let mode = metadata.permissions().mode();
        let permitted = mode & (!0o077 | (parent_mode & 0o077));
        if mode != permitted
            && std::fs::set_permissions(&target, std::fs::Permissions::from_mode(permitted))
                .is_err()
        {
            return 5;
        }
        return 0;
    }
    let Some(acl) = acl else {
        return 1336;
    };
    // System and administrator map to the Linux owner. Guest read/execute
    // grants can retain existing group/other bits, but never broaden them.
    let everyone = mead_winapi::advapi32::parse_sid_text("WD").unwrap();
    let users = mead_winapi::advapi32::parse_sid_text("BU").unwrap();
    let mut public_mode = 0;
    let count = u16::from_le_bytes([acl[4], acl[5]]);
    let mut rest = &acl[8..];
    for _ in 0..count {
        let Some(size) = rest.get(2..4) else {
            return 1336;
        };
        let size = u16::from_le_bytes([size[0], size[1]]) as usize;
        if size < 8 || size > rest.len() {
            return 1336;
        }
        let (ace, tail) = rest.split_at(size);
        if ace[0] != 0 {
            return 50;
        }
        let principal = &ace[8..];
        let rights = u32::from_le_bytes(ace[4..8].try_into().unwrap());
        if principal == everyone || principal == users {
            if rights & !0xa000_0000 != 0 {
                return 50;
            }
            if rights & 0x8000_0000 != 0 {
                public_mode |= 0o044;
            }
            if rights & 0x2000_0000 != 0 {
                public_mode |= 0o011;
            }
        } else if (principal != system && principal != admins)
            || !matches!(rights, 0x001f_01ff | 0x1000_0000)
        {
            return 50;
        }
        rest = tail;
    }
    if count == 0 {
        return 50;
    }
    let permissions = metadata.permissions();
    let mode = permissions.mode();
    let permitted = mode & (!0o077 | public_mode);
    if mode != permitted
        && std::fs::set_permissions(target, std::fs::Permissions::from_mode(permitted)).is_err()
    {
        return 5;
    }
    0
}

/// Convert an ordinary SDDL DACL to a SECURITY_DESCRIPTOR_RELATIVE.
fn descriptor(text: &str) -> Option<Vec<u8>> {
    let mut acl = text.strip_prefix("D:")?;
    let mut control = 0x8004u16; // SELF_RELATIVE | DACL_PRESENT
    while !acl.is_empty() && !acl.starts_with('(') {
        let (rest, flag) = if let Some(rest) = acl.strip_prefix("AI") {
            (rest, 0x0400)
        } else if let Some(rest) = acl.strip_prefix("AR") {
            (rest, 0x0100)
        } else {
            (acl.strip_prefix('P')?, 0x1000)
        };
        control |= flag;
        acl = rest;
    }
    let mut result = vec![0u8; 28];
    result[0] = 1;
    result[2..4].copy_from_slice(&control.to_le_bytes());
    result[16..20].copy_from_slice(&20u32.to_le_bytes());
    result[20] = 2; // ACL_REVISION for ordinary allow/deny ACEs
    let mut count = 0u16;
    while !acl.is_empty() {
        let (ace, rest) = acl.strip_prefix('(')?.split_once(')')?;
        acl = rest;
        let fields: Vec<_> = ace.split(';').collect();
        let [kind, flags, rights, "", "", principal] = fields.as_slice() else {
            return None;
        };
        let kind = match *kind {
            "A" => 0,
            "D" => 1,
            _ => return None,
        };
        let flags = tokens(
            flags,
            &[("OI", 1), ("CI", 2), ("NP", 4), ("IO", 8), ("ID", 16)],
        )? as u8;
        let rights = access_mask(rights)?;
        let principal = mead_winapi::advapi32::parse_sid_text(principal)?;
        let length = (8 + principal.len()) as u16;
        result.extend([kind, flags]);
        result.extend(length.to_le_bytes());
        result.extend(rights.to_le_bytes());
        result.extend(principal);
        count = count.checked_add(1)?;
    }
    let length = u16::try_from(result.len() - 20).ok()?;
    result[22..24].copy_from_slice(&length.to_le_bytes());
    result[24..26].copy_from_slice(&count.to_le_bytes());
    Some(result)
}

fn tokens(mut text: &str, table: &[(&str, u32)]) -> Option<u32> {
    let mut value = 0;
    while !text.is_empty() {
        let (tail, bit) = table
            .iter()
            .find_map(|&(name, bit)| text.strip_prefix(name).map(|tail| (tail, bit)))?;
        text = tail;
        value |= bit;
    }
    Some(value)
}

fn access_mask(text: &str) -> Option<u32> {
    let (symbolic, numeric) = match text.split_once("0x") {
        Some((prefix, hex)) => (prefix, u32::from_str_radix(hex, 16).ok()?),
        None => (text, 0),
    };
    Some(
        numeric
            | tokens(
                symbolic,
                &[
                    ("GA", 0x10000000),
                    ("GR", 0x80000000),
                    ("GW", 0x40000000),
                    ("GX", 0x20000000),
                    ("FA", 0x001f01ff),
                    ("FR", 0x00120089),
                    ("FW", 0x00120116),
                    ("FX", 0x001200a0),
                    ("RC", 0x00020000),
                    ("SD", 0x00010000),
                    ("WD", 0x00040000),
                    ("WO", 0x00080000),
                ],
            )?,
    )
}

unsafe fn convert_descriptor(a: &[u32], allocations: &Mutex<Allocations>) -> bool {
    if a[0] == 0 || a[2] == 0 {
        mead_rt::set_guest_last_error(87);
        return false;
    }
    if a[1] != 1 {
        mead_rt::set_guest_last_error(1305);
        return false;
    }
    let text = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
    let Some(data) = descriptor(&text) else {
        mead_rt::set_guest_last_error(1336);
        return false;
    };
    let address = low_allocate(allocations, data.len());
    if address == 0 {
        mead_rt::set_guest_last_error(8);
        return false;
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), address as *mut u8, data.len());
        (a[2] as *mut u32).write_unaligned(address);
        if a[3] != 0 {
            (a[3] as *mut u32).write_unaligned(data.len() as u32)
        };
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_allow_aces_to_self_relative_dacl() {
        let data = descriptor("D:(A;;GA;;;SY)(A;;GRGW0x00100000;;;WD)").unwrap();
        assert_eq!(&data[2..4], &0x8004u16.to_le_bytes());
        assert_eq!(&data[16..20], &20u32.to_le_bytes());
        assert_eq!(&data[24..26], &2u16.to_le_bytes());
        assert_eq!(&data[52..56], &0xc0100000u32.to_le_bytes());
        assert!(descriptor("D:(A;;0xjunk;;;WD)").is_none());
    }
}
