//! Guest access-token state. Restricted tokens cannot use the unrestricted launcher.
use super::{process_token, store_process_token, ProcessTokenHandle, GUEST_USER_SID};
use mead_rt as rt;
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    ptr,
    sync::{Arc, LazyLock, Mutex, OnceLock},
};

const TOKEN_DUPLICATE: u32 = 2;
const TOKEN_QUERY: u32 = 8;
const TOKEN_ADJUST_DEFAULT: u32 = 0x80;

#[derive(Clone)]
pub(crate) struct Token {
    integrity: u32,
    user_attributes: u32,
    kind: u32,
    impersonation: u32,
    groups: Vec<(Vec<u8>, u32)>,
    privileges: Vec<(u64, u32)>,
    restrictors: Vec<Vec<u8>>,
    default_dacl: Vec<u8>,
    restricted: bool,
    id: u64,
    modified_id: u64,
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
            id: next_token_id(),
            modified_id: next_token_id(),
        }
    }
}

impl Token {
    pub(crate) fn integrity(&self) -> u32 {
        self.integrity
    }
}

impl Token {
    pub(crate) fn authorization_groups(&self) -> Vec<(Vec<u8>, u32)> {
        self.groups.clone()
    }
}

pub(crate) fn authorization_sids(handle: usize) -> Result<(Vec<(Vec<u8>, u32)>, Vec<Vec<u8>>), u32> {
    let state = if handle == (-4isize) as usize {
        primary()
    } else {
        let token = process_token(handle).ok_or(6u32)?;
        if token.access & TOKEN_QUERY == 0 {
            return Err(5);
        }
        token.state
    };
    let token = state.lock().unwrap();
    Ok((token.authorization_groups(), token.restrictors.clone()))
}

pub(crate) fn effective_integrity() -> u32 {
    let token = IMPERSONATION.with(|token| token.borrow().clone()).unwrap_or_else(primary);
    let integrity = token.lock().unwrap().integrity;
    integrity
}

fn next_token_id() -> u64 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    (u64::from(super::GetCurrentProcessId()) << 32) | u64::from(NEXT.fetch_add(1, Ordering::Relaxed))
}

fn default_acl() -> Vec<u8> {
    let mut acl = vec![2, 0, 44, 0, 1, 0, 0, 0, 0, 0, 36, 0];
    acl.extend_from_slice(&0x1000_0000u32.to_le_bytes()); // GENERIC_ALL
    acl.extend_from_slice(&GUEST_USER_SID);
    acl
}

const TOKEN_ASSIGN_PRIMARY: u32 = 1;
static PRIMARY: LazyLock<Arc<Mutex<Token>>> = LazyLock::new(Default::default);
static ISOLATED_PRIMARY: OnceLock<Arc<Mutex<Token>>> = OnceLock::new();

pub(super) fn primary() -> Arc<Mutex<Token>> {
    ISOLATED_PRIMARY.get().unwrap_or(&PRIMARY).clone()
}

pub(super) fn launch_token(handle: &ProcessTokenHandle) -> Result<Option<Token>, u32> {
    let token = handle.state.lock().unwrap();
    if token.kind != 1 {
        return Err(1349); // ERROR_BAD_TOKEN_TYPE
    }
    if !token.restricted {
        return Ok(None);
    }
    if handle.access & (TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY)
        != TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY
    {
        return Err(5);
    }
    Ok(Some(token.clone()))
}

impl Token {
    pub(super) fn send(&self, mut output: impl Write) -> io::Result<()> {
        fn word(output: &mut impl Write, value: u32) -> io::Result<()> {
            output.write_all(&value.to_le_bytes())
        }

        fn bytes(output: &mut impl Write, value: &[u8]) -> io::Result<()> {
            word(output, value.len() as u32)?;
            output.write_all(value)
        }

        for value in [self.integrity, self.user_attributes, self.impersonation, u32::from(self.restricted)] {
            word(&mut output, value)?;
        }
        output.write_all(&self.id.to_le_bytes())?;
        output.write_all(&self.modified_id.to_le_bytes())?;
        word(&mut output, self.groups.len() as u32)?;
        for (sid, attributes) in &self.groups {
            bytes(&mut output, sid)?;
            word(&mut output, *attributes)?;
        }
        word(&mut output, self.privileges.len() as u32)?;
        for (luid, attributes) in &self.privileges {
            output.write_all(&luid.to_le_bytes())?;
            word(&mut output, *attributes)?;
        }
        word(&mut output, self.restrictors.len() as u32)?;
        for sid in &self.restrictors {
            bytes(&mut output, sid)?;
        }
        bytes(&mut output, &self.default_dacl)
    }

    fn receive(mut input: impl Read, kind: u32) -> io::Result<Self> {
        fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
            let mut value = [0; N];
            input.read_exact(&mut value)?;
            Ok(value)
        }

        fn word(input: &mut impl Read) -> io::Result<u32> {
            Ok(u32::from_le_bytes(read(input)?))
        }

        fn count(input: &mut impl Read, maximum: u32) -> io::Result<usize> {
            let size = word(input)?;
            if size > maximum {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(size as usize)
        }

        fn bytes(input: &mut impl Read, maximum: u32) -> io::Result<Vec<u8>> {
            let mut output = vec![0; count(input, maximum)?];
            input.read_exact(&mut output)?;
            Ok(output)
        }

        let integrity = word(&mut input)?;
        let user_attributes = word(&mut input)?;
        let impersonation = word(&mut input)?;
        let restricted = match word(&mut input)? {
            0 => false,
            1 => true,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let id = u64::from_le_bytes(read(&mut input)?);
        let modified_id = u64::from_le_bytes(read(&mut input)?);
        let groups = (0..count(&mut input, 1024)?)
            .map(|_| Ok((bytes(&mut input, 68)?, word(&mut input)?)))
            .collect::<io::Result<_>>()?;
        let privileges = (0..count(&mut input, 1024)?)
            .map(|_| Ok((u64::from_le_bytes(read(&mut input)?), word(&mut input)?)))
            .collect::<io::Result<_>>()?;
        let restrictors = (0..count(&mut input, 1024)?)
            .map(|_| bytes(&mut input, 68))
            .collect::<io::Result<_>>()?;
        let default_dacl = bytes(&mut input, u16::MAX.into())?;
        Ok(Self {
            integrity, user_attributes, kind, impersonation, groups,
            privileges, restrictors, default_dacl, restricted, id, modified_id,
        })
    }
}

pub(super) fn receive_primary(input: impl Read) -> io::Result<()> {
    let token = Token::receive(input, 1)?;
    if !token.restricted {
        return Err(io::ErrorKind::InvalidData.into());
    }
    ISOLATED_PRIMARY.set(Arc::new(Mutex::new(token)))
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

thread_local! {
    static IMPERSONATION: RefCell<Option<Arc<Mutex<Token>>>> = const { RefCell::new(None) };
}

pub(super) fn receive_impersonation(mut input: impl Read) -> io::Result<()> {
    let mut present = [0];
    input.read_exact(&mut present)?;
    let state = match present[0] {
        0 => None,
        1 => Some(Arc::new(Mutex::new(Token::receive(input, 2)?))),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    IMPERSONATION.set(state);
    Ok(())
}

pub unsafe extern "win64" fn SetThreadToken(thread: *const usize, handle: usize) -> i32 {
    const TOKEN_IMPERSONATE: u32 = 4;
    let state = if handle == 0 {
        None
    } else {
        let Some(token) = process_token(handle) else { return fail(6) };
        if token.access & TOKEN_IMPERSONATE == 0 {
            rt::log(format_args!("SetThreadToken: token lacks TOKEN_IMPERSONATE ({:#x})", token.access));
            return fail(5);
        }
        if token.state.lock().unwrap().kind != 2 {
            rt::log(format_args!("SetThreadToken: supplied token is primary"));
            return fail(1349);
        }
        Some(token.state)
    };
    let thread = if thread.is_null() { super::CURRENT_THREAD } else { unsafe { thread.read_unaligned() } };
    if thread == super::CURRENT_THREAD {
        IMPERSONATION.set(state);
        return 1;
    }
    let Some(gate) = super::child_thread_handle(thread) else {
        return fail(if super::THREAD_EXIT_CODES.lock().unwrap().contains_key(&thread) { 50 } else { 6 });
    };
    if gate.access & 0x0080 == 0 {
        return fail(5);
    }
    let mut gate = gate.thread.startup_gate.lock().unwrap();
    let Some(gate) = gate.as_mut().filter(|gate| gate.is_suspended()) else { return fail(50) };
    let state = state.as_ref().map(|token| token.lock().unwrap());
    match gate.send_impersonation_token(state.as_deref()) {
        Ok(()) => 1,
        Err(error) => {
            rt::log(format_args!("SetThreadToken: isolated child rejected token: {error}"));
            fail(crate::storage::file_error(&error))
        }
    }
}

pub unsafe extern "win64" fn OpenThreadToken(
    thread: usize, access: u32, _open_as_self: i32, output: *mut usize,
) -> i32 {
    if output.is_null() {
        return fail(87);
    }
    unsafe { output.write_unaligned(0) };
    let state = if thread == super::CURRENT_THREAD {
        IMPERSONATION.with(|token| token.borrow().clone())
    } else {
        // The parent may query the acknowledged token while it owns the live
        // startup gate. The child takes ownership once resumed.
        if access & !TOKEN_QUERY != 0 {
            return fail(5);
        }
        let gate = super::child_thread_handle(thread);
        let Some(gate) = gate else {
            return fail(if super::THREAD_EXIT_CODES.lock().unwrap().contains_key(&thread) { 50 } else { 6 });
        };
        if gate.access & super::THREAD_QUERY_ACCESS == 0 {
            return fail(5);
        }
        let gate = gate.thread.startup_gate.lock().unwrap();
        let Some(gate) = gate.as_ref().filter(|gate| gate.is_suspended()) else { return fail(50) };
        gate.impersonation_token()
    };
    let Some(state) = state else {
        return fail(1008); // ERROR_NO_TOKEN
    };
    let handle = store_process_token(ProcessTokenHandle { access, current_process: false, state });
    if handle == 0 {
        return fail(8);
    }
    unsafe { output.write_unaligned(handle) };
    1
}

#[track_caller]
fn fail(error: u32) -> i32 {
    if error != 122 && std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        let location = std::panic::Location::caller();
        rt::log(format_args!("Guest token operation failed at {location} with error {error}"));
    }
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

pub unsafe extern "win64" fn CheckTokenMembership(
    handle: usize,
    input_sid: *const u8,
    member: *mut i32,
) -> i32 {
    const SE_GROUP_ENABLED: u32 = 4;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
    if member.is_null() {
        return fail(87);
    }
    unsafe { member.write_unaligned(0) };
    let Some(sid) = (unsafe { sid(input_sid) }) else {
        return fail(1337); // ERROR_INVALID_SID
    };
    let state = if handle == 0 {
        IMPERSONATION.with(|token| token.borrow().clone()).unwrap_or_else(primary)
    } else {
        let Some(token) = process_token(handle) else { return fail(6) };
        if token.access & TOKEN_QUERY == 0 {
            return fail(5);
        }
        token.state
    };
    let token = state.lock().unwrap();
    if handle != 0 && token.kind != 2 {
        return fail(1349); // ERROR_BAD_TOKEN_TYPE
    }
    let enabled = (sid == GUEST_USER_SID && token.user_attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0)
        || token.groups.iter().any(|(group, attributes)| {
            group == &sid && attributes & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY) == SE_GROUP_ENABLED
        });
    let allowed = token.restrictors.is_empty() || token.restrictors.contains(&sid);
    unsafe { member.write_unaligned(i32::from(enabled && allowed)) };
    1
}

pub unsafe extern "win64" fn AdjustTokenPrivileges(
    handle: usize,
    disable_all: i32,
    requested: *const u8,
    size: u32,
    previous: *mut u8,
    required: *mut u32,
) -> i32 {
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
    const ENABLED: u32 = 2;
    const REMOVED: u32 = 4;
    let Some(handle) = process_token(handle) else { return fail(6) };
    if handle.access & TOKEN_ADJUST_PRIVILEGES == 0
        || (!previous.is_null() && handle.access & TOKEN_QUERY == 0)
    {
        return fail(5);
    }
    if (!previous.is_null() && required.is_null())
        || (disable_all == 0 && requested.is_null())
    {
        return fail(87);
    }
    let mut token = handle.state.lock().unwrap();
    let mut updated = token.privileges.clone();
    let mut missing = false;
    if disable_all != 0 {
        for (_, attributes) in &mut updated {
            *attributes &= !ENABLED;
        }
    } else {
        let count = unsafe { requested.cast::<u32>().read_unaligned() };
        if count > 1024 {
            return fail(87);
        }
        for index in 0..count as usize {
            let entry = unsafe { requested.add(4 + index * 12) };
            let luid = unsafe { entry.cast::<u64>().read_unaligned() };
            let flags = unsafe { entry.add(8).cast::<u32>().read_unaligned() };
            if let Some(index) = updated.iter().position(|&(candidate, _)| candidate == luid) {
                if flags & REMOVED != 0 {
                    updated.remove(index);
                } else {
                    let attributes = &mut updated[index].1;
                    *attributes = (*attributes & !ENABLED) | (flags & ENABLED);
                }
            } else {
                missing = true;
            }
        }
    }
    if !previous.is_null() {
        // Removed privileges cannot be restored through PreviousState.
        let changed: Vec<_> = token.privileges.iter().filter(|&&(luid, flags)| {
            updated.iter().any(|&(candidate, new_flags)| candidate == luid && new_flags != flags)
        }).collect();
        let bytes = 4 + changed.len() as u32 * 12;
        unsafe { required.write_unaligned(bytes) };
        if size < bytes {
            return fail(122);
        }
        unsafe { previous.cast::<u32>().write_unaligned(changed.len() as u32) };
        for (index, &&(luid, attributes)) in changed.iter().enumerate() {
            let entry = unsafe { previous.add(4 + index * 12) };
            unsafe {
                entry.cast::<u64>().write_unaligned(luid);
                entry.add(8).cast::<u32>().write_unaligned(attributes);
            }
        }
    }
    if updated != token.privileges {
        token.privileges = updated;
        token.modified_id = next_token_id();
    }
    rt::set_guest_last_error(if missing { 1300 } else { 0 });
    1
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
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        rt::log(format_args!(
            "CreateRestrictedToken flags={flags:#x}, disabled={disable_count}, deleted={delete_count}, restricting={restrict_count}"
        ));
    }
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
    token.id = next_token_id();
    token.modified_id = next_token_id();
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

pub unsafe extern "win64" fn DuplicateToken(
    source: usize,
    level: u32,
    output: *mut usize,
) -> i32 {
    const TOKEN_IMPERSONATE: u32 = 4;
    unsafe {
        duplicate_token(source, Some(TOKEN_IMPERSONATE | TOKEN_QUERY), level, 2, output, 0)
    }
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
    if !attributes.is_null() {
        unsafe { output.write_unaligned(0) };
        return fail(50);
    }
    unsafe { duplicate_token(source, None, level, kind, output, access) }
}

unsafe fn duplicate_token(
    source: usize,
    legacy_access: Option<u32>,
    level: u32,
    kind: u32,
    output: *mut usize,
    access: u32,
) -> i32 {
    if output.is_null() || !matches!(kind, 1 | 2) || level > 3 {
        return fail(87);
    }
    unsafe { output.write_unaligned(0) };
    let Some(source) = process_token(source) else {
        return fail(6);
    };
    if source.access & TOKEN_DUPLICATE == 0 {
        return fail(5);
    }
    let access = if let Some(legacy_access) = legacy_access {
        legacy_access
    } else if access == 0 || access == 0x0200_0000 {
        source.access
    } else {
        access
    };
    if legacy_access.is_none() && access & !source.access != 0 {
        return fail(5);
    }
    let mut token = source.state.lock().unwrap().clone();
    token.id = next_token_id();
    token.modified_id = next_token_id();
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
    // TOKEN_MANDATORY_LABEL can refer to a SID outside the input structure.
    if data.is_null() || size < if class == 6 { 8 } else { 16 } {
        return fail(87);
    }
    let Some(handle) = process_token(handle) else {
        return fail(6);
    };
    if handle.access & TOKEN_ADJUST_DEFAULT == 0 || (class == 6 && handle.current_process) {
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
            token.modified_id = next_token_id();
            return 1;
        }
        if unsafe { crate::advapi32::security_descriptor::IsValidAcl(pointer) } == 0 {
            return fail(1336);
        }
        let length = usize::from(unsafe { pointer.add(2).cast::<u16>().read_unaligned() });
        token.default_dacl = unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec();
        token.modified_id = next_token_id();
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
    token.modified_id = next_token_id();
    1
}

#[cfg(test)]
#[test]
fn a_restricted_primary_token_can_only_lower_its_integrity() {
    let state = Arc::new(Mutex::new(Token { restricted: true, ..Token::default() }));
    let handle = store_process_token(ProcessTokenHandle {
        access: TOKEN_ADJUST_DEFAULT,
        current_process: true,
        state: state.clone(),
    });
    assert_ne!(handle, 0);
    let set_level = |level: u32| {
        let sid = [0x0000_0101u32, 0x1000_0000, level];
        let label = [sid.as_ptr() as usize, 0x20];
        unsafe { SetTokenInformation(handle, 25, label.as_ptr().cast(), 16) }
    };
    assert_eq!(set_level(0x1000), 1);
    assert_eq!(set_level(0x2000), 0);
    assert_eq!(state.lock().unwrap().integrity, 0x1000);
    assert_eq!(super::close_process_token(handle), Some(1));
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
        3 | 6 | 8 | 9 | 10 | 21 | 40 => (0, Vec::new()),
        _ => return None,
    };
    let size = match class {
        3 => 4 + 12 * token.privileges.len(),
        6 => 8 + token.default_dacl.len(),
        8 | 9 | 21 | 40 => 4,
        10 => 56,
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
    } else if class == 10 {
        unsafe {
            out.cast::<u64>().write_unaligned(token.id);
            out.add(8).cast::<u64>().write_unaligned(0x3e7); // Guest logon session
            out.add(16).cast::<i64>().write_unaligned(i64::MAX);
            out.add(24).cast::<u32>().write_unaligned(token.kind);
            out.add(28).cast::<u32>().write_unaligned(token.impersonation);
            out.add(32).cast::<u32>().write_unaligned(token.default_dacl.len() as u32);
            out.add(40).cast::<u32>().write_unaligned(token.groups.len() as u32);
            out.add(44).cast::<u32>().write_unaligned(token.privileges.len() as u32);
            out.add(48).cast::<u64>().write_unaligned(token.modified_id);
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
    if size != 0 && std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        rt::log(format_args!("GetTokenInformation({handle:#x}, class={class}, size={size})"));
    }
    if handle == (-4isize) as usize {
        return unsafe { query(&primary().lock().unwrap(), class, out, size, required) };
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
    fn duplicate_token_creates_a_queryable_impersonation_token() {
        let source = store_process_token(ProcessTokenHandle {
            access: TOKEN_DUPLICATE,
            current_process: false,
            state: Arc::new(Mutex::new(Token::default())),
        });
        let mut output = 0;
        assert_eq!(unsafe { DuplicateToken(source, 2, &mut output) }, 1);
        let duplicate = process_token(output).unwrap();
        assert_eq!(duplicate.access, TOKEN_QUERY | 4);
        let token = duplicate.state.lock().unwrap();
        assert_eq!((token.kind, token.impersonation), (2, 2));
        assert_eq!(super::super::close_process_token(output), Some(1));
        assert_eq!(super::super::close_process_token(source), Some(1));
    }

    #[test]
    fn removed_privilege_cannot_be_enabled_again() {
        let state = Arc::new(Mutex::new(Token::default()));
        let handle = store_process_token(ProcessTokenHandle {
            access: 0x20 | TOKEN_QUERY,
            current_process: false,
            state: state.clone(),
        });
        let mut request = [1u32, 23, 0, 4];
        let mut previous = [0u32; 4];
        let mut required = 0;
        let adjust = |request: &[u32; 4], size, previous: &mut [u32; 4], required: &mut u32| unsafe {
            AdjustTokenPrivileges(handle, 0, request.as_ptr().cast(), size, previous.as_mut_ptr().cast(), required)
        };
        assert_eq!(adjust(&request, 0, &mut previous, &mut required), 0);
        assert_eq!(required, 4);
        assert_eq!(state.lock().unwrap().privileges, [(23, 3)]);
        assert_eq!(adjust(&request, 16, &mut previous, &mut required), 1);
        assert_eq!(previous[0], 0);
        assert!(state.lock().unwrap().privileges.is_empty());
        request[3] = 2;
        assert_eq!(adjust(&request, 16, &mut previous, &mut required), 1);
        assert_eq!(rt::guest_last_error(), 1300);
        assert_eq!(super::super::close_process_token(handle), Some(1));
    }

    #[test]
    fn membership_respects_enabled_groups_and_restricting_sids() {
        let mut token = Token::default();
        token.kind = 2;
        let everyone = token.groups[0].0.clone();
        let state = Arc::new(Mutex::new(token));
        let handle = store_process_token(ProcessTokenHandle {
            access: TOKEN_QUERY,
            current_process: false,
            state: state.clone(),
        });
        let mut member = 0;
        let check = |member: &mut i32| unsafe {
            CheckTokenMembership(handle, everyone.as_ptr(), member)
        };
        assert_eq!(check(&mut member), 1);
        assert_eq!(member, 1);
        state.lock().unwrap().restrictors.push(GUEST_USER_SID.to_vec());
        assert_eq!(check(&mut member), 1);
        assert_eq!(member, 0);
        {
            let mut token = state.lock().unwrap();
            token.restrictors = vec![everyone.clone()];
            token.groups[0].1 = 0x10;
        }
        assert_eq!(check(&mut member), 1);
        assert_eq!(member, 0);
        assert_eq!(super::super::close_process_token(handle), Some(1));
    }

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
            assert_eq!(rt::guest_last_error(), 5);
        }
        assert_eq!(super::super::close_process_token(restricted), Some(1));
        assert_eq!(super::super::close_process_token(original), Some(1));
    }
}
