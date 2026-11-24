//! Guest access-token state. Restricted tokens cannot use the unrestricted launcher.
use super::{process_token, store_process_token, ProcessTokenHandle, GUEST_USER_SID};
use mead_rt as rt;
use std::{
    ptr,
    sync::{Arc, Mutex},
};

const TOKEN_DUPLICATE: u32 = 2;
const TOKEN_QUERY: u32 = 8;
const TOKEN_ADJUST_DEFAULT: u32 = 0x80;

#[derive(Clone)]
pub(super) struct Token {
    integrity: u32,
    user_attributes: u32,
    kind: u32,
    impersonation: u32,
    groups: Vec<(Vec<u8>, u32)>,
    privileges: Vec<(u64, u32)>,
    restrictors: Vec<Vec<u8>>,
    default_dacl: Vec<u8>,
    restricted: bool,
}

impl Default for Token {
    fn default() -> Self {
        Self {
            integrity: 0x2000,
            user_attributes: 0,
            kind: 1,
            impersonation: 2,
            groups: vec![
                (vec![1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], 7), // Everyone
                (vec![1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0], 7), // Authenticated Users
                (
                    vec![1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
                    0xc000_0007,
                ),
            ],
            privileges: vec![(23, 3)], // SeChangeNotifyPrivilege
            restrictors: Vec::new(),
            default_dacl: default_acl(),
            restricted: false,
        }
    }
}

fn default_acl() -> Vec<u8> {
    let mut acl = vec![2, 0, 44, 0, 1, 0, 0, 0, 0, 0, 36, 0];
    acl.extend_from_slice(&0x1000_0000u32.to_le_bytes()); // GENERIC_ALL
    acl.extend_from_slice(&GUEST_USER_SID);
    acl
}

pub(super) fn is_restricted(handle: &ProcessTokenHandle) -> bool {
    handle.state.lock().unwrap().restricted
}

fn fail(error: u32) -> i32 {
    rt::set_guest_last_error(error);
    0
}

unsafe fn sid(input: *const u8) -> Option<Vec<u8>> {
    if input.is_null() {
        return None;
    }
    let [revision, count] = unsafe { input.cast::<[u8; 2]>().read_unaligned() };
    if revision != 1 || count > 15 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(input, 8 + usize::from(count) * 4) }.to_vec())
}

unsafe fn sid_list(count: u32, input: *const u8) -> Option<Vec<Vec<u8>>> {
    if count > 1024 || (count != 0 && input.is_null()) {
        return None;
    }
    (0..count as usize)
        .map(|index| {
            let pointer = unsafe { input.add(index * 16).cast::<*const u8>().read_unaligned() };
            unsafe { sid(pointer) }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateRestrictedToken(
    source: usize,
    flags: u32,
    disable_count: u32,
    disable: *const u8,
    delete_count: u32,
    delete: *const u8,
    restrict_count: u32,
    restrict: *const u8,
    output: *mut usize,
) -> i32 {
    const DISABLE_MAX_PRIVILEGE: u32 = 1;
    if output.is_null() || flags & !DISABLE_MAX_PRIVILEGE != 0 {
        return fail(87);
    }
    unsafe { output.write_unaligned(0) };
    let Some(source) = process_token(source) else {
        return fail(6);
    };
    if source.access & TOKEN_DUPLICATE == 0 {
        return fail(5);
    }
    let Some(disabled) = (unsafe { sid_list(disable_count, disable) }) else {
        return fail(87);
    };
    let Some(restrictors) = (unsafe { sid_list(restrict_count, restrict) }) else {
        return fail(87);
    };
    if flags & DISABLE_MAX_PRIVILEGE == 0
        && (delete_count > 1024 || (delete_count != 0 && delete.is_null()))
    {
        return fail(87);
    }
    let mut token = source.state.lock().unwrap().clone();
    if disabled.iter().any(|sid| sid == &GUEST_USER_SID) {
        token.user_attributes |= 0x10;
    }
    for (sid, attributes) in &mut token.groups {
        if disabled.contains(sid) {
            *attributes = (*attributes & !6) | 0x10; // SE_GROUP_USE_FOR_DENY_ONLY
        }
    }
    if flags & DISABLE_MAX_PRIVILEGE != 0 {
        token.privileges.retain(|&(luid, _)| luid == 23);
    } else {
        for index in 0..delete_count as usize {
            let luid = unsafe { delete.add(index * 12).cast::<u64>().read_unaligned() };
            token.privileges.retain(|&(candidate, _)| candidate != luid);
        }
    }
    if !restrictors.is_empty() {
        if token.restrictors.is_empty() {
            token.restrictors = restrictors;
        } else {
            token.restrictors.retain(|sid| restrictors.contains(sid));
        }
    }
    token.restricted = true;
    let handle = store_process_token(ProcessTokenHandle {
        access: source.access,
        current_process: false,
        state: Arc::new(Mutex::new(token)),
    });
    if handle == 0 {
        return fail(8);
    }
    unsafe { output.write_unaligned(handle) };
    1
}

pub unsafe extern "win64" fn DuplicateTokenEx(
    source: usize,
    access: u32,
    attributes: *const u8,
    level: u32,
    kind: u32,
    output: *mut usize,
) -> i32 {
    if output.is_null() || !matches!(kind, 1 | 2) || level > 3 {
        return fail(87);
    }
    unsafe { output.write_unaligned(0) };
    if !attributes.is_null() {
        return fail(50);
    }
    let Some(source) = process_token(source) else {
        return fail(6);
    };
    if source.access & TOKEN_DUPLICATE == 0 {
        return fail(5);
    }
    let access = if access == 0 || access == 0x0200_0000 {
        source.access
    } else {
        access
    };
    if access & !source.access != 0 {
        return fail(5);
    }
    let mut token = source.state.lock().unwrap().clone();
    if kind == 2 && token.kind == 2 && level > token.impersonation {
        return fail(1346); // ERROR_BAD_IMPERSONATION_LEVEL
    }
    token.kind = kind;
    token.impersonation = level;
    let handle = store_process_token(ProcessTokenHandle {
        access,
        current_process: false,
        state: Arc::new(Mutex::new(token)),
    });
    if handle == 0 {
        return fail(8);
    }
    unsafe { output.write_unaligned(handle) };
    1
}

pub unsafe extern "win64" fn SetTokenInformation(
    handle: usize,
    class: u32,
    data: *const u8,
    size: u32,
) -> i32 {
    if !matches!(class, 6 | 25) {
        return fail(50);
    }
    if data.is_null() || size < if class == 6 { 8 } else { 28 } {
        return fail(87);
    }
    let Some(handle) = process_token(handle) else {
        return fail(6);
    };
    if handle.access & TOKEN_ADJUST_DEFAULT == 0 || handle.current_process {
        return fail(5);
    }
    let pointer = unsafe { data.cast::<*const u8>().read_unaligned() };
    if class == 6 {
        let mut token = handle.state.lock().unwrap();
        if !token.restricted {
            return fail(50);
        }
        if pointer.is_null() {
            token.default_dacl.clear();
            return 1;
        }
        if unsafe { crate::advapi32::security_descriptor::IsValidAcl(pointer) } == 0 {
            return fail(1336);
        }
        let length = usize::from(unsafe { pointer.add(2).cast::<u16>().read_unaligned() });
        token.default_dacl = unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec();
        return 1;
    }
    let Some(sid) = (unsafe { sid(pointer) }) else {
        return fail(1337);
    };
    if sid.len() != 12 || sid[..8] != [1, 1, 0, 0, 0, 0, 0, 16] {
        return fail(1337);
    }
    let level = u32::from_le_bytes(sid[8..].try_into().unwrap());
    let mut token = handle.state.lock().unwrap();
    if !token.restricted || level > token.integrity {
        return fail(5);
    }
    token.integrity = level;
    1
}

pub(super) unsafe fn query(
    token: &Token,
    class: u32,
    out: *mut u8,
    capacity: u32,
    required: *mut u32,
) -> Option<i32> {
    let integrity = [1, 1, 0, 0, 0, 0, 0, 16]
        .into_iter()
        .chain(token.integrity.to_le_bytes())
        .collect::<Vec<_>>();
    let (header, entries): (usize, Vec<(&[u8], u32)>) = match class {
        1 => (0, vec![(&GUEST_USER_SID, token.user_attributes)]),
        2 => (
            8,
            token
                .groups
                .iter()
                .map(|(sid, attr)| (sid.as_slice(), *attr))
                .collect(),
        ),
        11 => (
            8,
            token
                .restrictors
                .iter()
                .map(|sid| (sid.as_slice(), 7))
                .collect(),
        ),
        25 => (0, vec![(&integrity, 0x60)]),
        28 => (
            8,
            token
                .groups
                .iter()
                .filter(|(_, attr)| *attr & 0xc000_0000 == 0xc000_0000)
                .map(|(sid, attr)| (sid.as_slice(), *attr))
                .collect(),
        ),
        3 | 6 | 8 | 9 | 21 | 40 => (0, Vec::new()),
        _ => return None,
    };
    let size = match class {
        3 => 4 + 12 * token.privileges.len(),
        6 => 8 + token.default_dacl.len(),
        8 | 9 | 21 | 40 => 4,
        2 | 11 | 28 if entries.is_empty() => 4,
        _ => header + 16 * entries.len() + entries.iter().map(|(sid, _)| sid.len()).sum::<usize>(),
    };
    if !required.is_null() {
        unsafe { required.write_unaligned(size as u32) };
    }
    if out.is_null() || (capacity as usize) < size {
        return Some(fail(122));
    }
    unsafe { out.write_bytes(0, size) };
    if class == 3 {
        unsafe {
            out.cast::<u32>()
                .write_unaligned(token.privileges.len() as u32)
        };
        for (index, &(luid, attributes)) in token.privileges.iter().enumerate() {
            let entry = unsafe { out.add(4 + 12 * index) };
            unsafe {
                entry.cast::<u64>().write_unaligned(luid);
                entry.add(8).cast::<u32>().write_unaligned(attributes);
            }
        }
    } else if class == 6 {
        if !token.default_dacl.is_empty() {
            unsafe {
                let dacl = out.add(8);
                ptr::copy_nonoverlapping(
                    token.default_dacl.as_ptr(),
                    dacl,
                    token.default_dacl.len(),
                );
                out.cast::<usize>().write_unaligned(dacl as usize);
            }
        }
    } else if let Some(value) = match class {
        8 => Some(token.kind),
        9 => Some(token.impersonation),
        21 => Some(u32::from(token.restricted)),
        40 => Some(u32::from(!token.restrictors.is_empty())),
        _ => None,
    } {
        unsafe { out.cast::<u32>().write_unaligned(value) };
    } else {
        if header != 0 {
            unsafe { out.cast::<u32>().write_unaligned(entries.len() as u32) };
        }
        let mut offset = header + 16 * entries.len();
        for (index, (sid, attributes)) in entries.into_iter().enumerate() {
            unsafe {
                let entry = out.add(header + 16 * index);
                let destination = out.add(offset);
                ptr::copy_nonoverlapping(sid.as_ptr(), destination, sid.len());
                entry.cast::<usize>().write_unaligned(destination as usize);
                entry.add(8).cast::<u32>().write_unaligned(attributes);
            }
            offset += sid.len();
        }
    }
    Some(1)
}

pub(super) unsafe fn query_handle(
    handle: usize,
    class: u32,
    out: *mut u8,
    size: u32,
    required: *mut u32,
) -> Option<i32> {
    if handle == (-4isize) as usize {
        return unsafe { query(&Token::default(), class, out, size, required) };
    }
    let Some(token) = process_token(handle) else {
        return Some(fail(6));
    };
    if token.access & TOKEN_QUERY == 0 {
        return Some(fail(5));
    }
    let token = token.state.lock().unwrap();
    unsafe { query(&token, class, out, size, required) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restrictions_are_owned_by_the_new_token_and_block_unrestricted_launch() {
        let mut original = 0;
        let mut restricted = 0;
        let everyone = [1u8, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let attrs = [everyone.as_ptr() as usize, 0];
        unsafe {
            let process = super::super::GetCurrentProcess();
            assert_eq!(
                super::super::OpenProcessToken(process, 0x8a, &mut original),
                1
            );
            assert_eq!(
                CreateRestrictedToken(
                    original,
                    1,
                    1,
                    attrs.as_ptr().cast(),
                    0,
                    ptr::null(),
                    1,
                    attrs.as_ptr().cast(),
                    &mut restricted,
                ),
                1
            );
            assert_ne!(restricted, original);
            let mut duplicate = 0;
            assert_eq!(
                super::super::DuplicateHandle(
                    process,
                    restricted,
                    process,
                    &mut duplicate,
                    8,
                    0,
                    0
                ),
                1
            );
            assert!(Arc::ptr_eq(
                &process_token(duplicate).unwrap().state,
                &process_token(restricted).unwrap().state,
            ));
            assert_eq!(process_token(duplicate).unwrap().access, 8);
            assert_eq!(super::super::close_process_token(duplicate), Some(1));
            let mut output = [0u8; 128];
            let mut length = 0;
            assert_eq!(
                query_handle(restricted, 2, output.as_mut_ptr(), 128, &mut length),
                Some(1)
            );
            assert_eq!(
                u32::from_le_bytes(output[16..20].try_into().unwrap()) & 0x16,
                0x10
            );
            assert_eq!(
                query_handle(original, 2, output.as_mut_ptr(), 128, &mut length),
                Some(1)
            );
            assert_eq!(u32::from_le_bytes(output[16..20].try_into().unwrap()), 7);
            assert_eq!(
                query_handle(restricted, 11, output.as_mut_ptr(), 128, &mut length),
                Some(1)
            );
            assert_eq!(u32::from_le_bytes(output[..4].try_into().unwrap()), 1);
            assert_eq!(&output[24..36], &everyone);
            assert_eq!(
                super::super::CreateProcessAsUserW(
                    restricted,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    0,
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                ),
                0
            );
            assert_eq!(rt::guest_last_error(), 50);
        }
        assert_eq!(super::super::close_process_token(restricted), Some(1));
        assert_eq!(super::super::close_process_token(original), Some(1));
    }
}
