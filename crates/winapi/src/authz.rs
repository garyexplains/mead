//! Guest authorization contexts and discretionary access checks.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::advapi32::security_descriptor::{
    acl_extent, descriptor_component, IsValidSecurityDescriptor,
};
use crate::kernel32::{linux_tokens, GUEST_USER_SID};

const INVALID_PARAMETER: u32 = 87;
const INVALID_HANDLE: u32 = 6;
const NOT_SUPPORTED: u32 = 50;
const ACCESS_DENIED: u32 = 5;
const INVALID_ACL: u32 = 1336;
const INVALID_SD: u32 = 1338;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_RIGHTS: u32 = 0xf000_0000;
const DACL_RIGHTS: u32 = 0x001f_ffff;
const OWNER_ACCESS: u32 = 0x0006_0000; // READ_CONTROL | WRITE_DAC
const PRINCIPAL_SELF: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0];
const OWNER_RIGHTS: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];

static NEXT: AtomicUsize = AtomicUsize::new(0x1070_0000);
static MANAGERS: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());
static CONTEXTS: Mutex<BTreeMap<usize, Arc<Context>>> = Mutex::new(BTreeMap::new());

struct Context {
    user: Vec<u8>,
    groups: Vec<(Vec<u8>, u32)>,
    restricting: Vec<Vec<u8>>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Request {
    desired: u32,
    principal: *const u8,
    objects: usize,
    object_count: u32,
    arguments: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Reply {
    count: u32,
    granted: *mut u32,
    audit: *mut u32,
    error: *mut u32,
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

unsafe fn initialize(out: *mut usize) -> bool {
    if out.is_null() {
        fail(INVALID_PARAMETER);
        false
    } else {
        unsafe { out.write_unaligned(0) };
        true
    }
}

unsafe fn sid(pointer: *const u8) -> Option<Vec<u8>> {
    let length = unsafe { crate::advapi32::security_descriptor::GetLengthSid(pointer) };
    (length != 0).then(|| unsafe { std::slice::from_raw_parts(pointer, length as usize).to_vec() })
}

pub unsafe extern "win64" fn AuthzInitializeResourceManager(
    flags: u32,
    access_callback: usize,
    compute_callback: usize,
    free_callback: usize,
    _name: *const u16,
    out: *mut usize,
) -> i32 {
    if !unsafe { initialize(out) } {
        return 0;
    }
    if flags & !0x7 != 0 {
        return fail(INVALID_PARAMETER);
    }
    if flags & !1 != 0 || access_callback != 0 || compute_callback != 0 || free_callback != 0 {
        return fail(NOT_SUPPORTED);
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    MANAGERS.lock().unwrap().insert(handle);
    unsafe { out.write_unaligned(handle) };
    1
}

pub extern "win64" fn AuthzFreeResourceManager(handle: usize) -> i32 {
    if MANAGERS.lock().unwrap().remove(&handle) {
        1
    } else {
        fail(INVALID_HANDLE)
    }
}

pub extern "win64" fn AuthzFreeContext(handle: usize) -> i32 {
    if CONTEXTS.lock().unwrap().remove(&handle).is_some() {
        1
    } else {
        fail(INVALID_HANDLE)
    }
}

fn publish_context(context: Context, out: *mut usize) -> i32 {
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    CONTEXTS.lock().unwrap().insert(handle, Arc::new(context));
    unsafe { out.write_unaligned(handle) };
    1
}

fn valid_manager(handle: usize) -> bool {
    handle == 0 || MANAGERS.lock().unwrap().contains(&handle)
}

pub unsafe extern "win64" fn AuthzInitializeContextFromToken(
    flags: u32,
    token: usize,
    manager: usize,
    _expiration: *const i64,
    _id: u64,
    _groups: usize,
    out: *mut usize,
) -> i32 {
    if !unsafe { initialize(out) } {
        return 0;
    }
    if manager == 0 || !valid_manager(manager) {
        return fail(INVALID_HANDLE);
    }
    if flags != 0 {
        return fail(INVALID_PARAMETER);
    }
    let (groups, restricting) = match linux_tokens::authorization_sids(token) {
        Ok(sids) => sids,
        Err(error) => return fail(error),
    };
    publish_context(
        Context {
            user: GUEST_USER_SID.to_vec(),
            groups,
            restricting,
        },
        out,
    )
}

pub unsafe extern "win64" fn AuthzInitializeContextFromSid(
    flags: u32,
    user: *const u8,
    manager: usize,
    _expiration: *const i64,
    _id: u64,
    _groups: usize,
    out: *mut usize,
) -> i32 {
    if !unsafe { initialize(out) } {
        return 0;
    }
    if !valid_manager(manager) {
        return fail(INVALID_HANDLE);
    }
    if flags & !0x0e != 0 {
        return fail(INVALID_PARAMETER);
    }
    if flags & 0x0c != 0 {
        return fail(NOT_SUPPORTED);
    }
    let Some(user) = (unsafe { sid(user) }) else {
        return fail(1337);
    };
    let groups = if flags & 2 != 0 {
        Vec::new()
    } else if user == GUEST_USER_SID {
        linux_tokens::Token::default().authorization_groups()
    } else {
        return fail(1332); // ERROR_NONE_MAPPED
    };
    publish_context(
        Context {
            user,
            groups,
            restricting: Vec::new(),
        },
        out,
    )
}

struct Ace {
    kind: u8,
    mask: u32,
    sid: Vec<u8>,
}

unsafe fn read_aces(acl: usize) -> Result<Vec<Ace>, u32> {
    let pointer = acl as *const u8;
    let (count, used, _) = unsafe { acl_extent(pointer, usize::MAX) }.ok_or(INVALID_ACL)?;
    let data = unsafe { std::slice::from_raw_parts(pointer, used) };
    let mut aces = Vec::new();
    let mut offset = 8;
    for _ in 0..count {
        let kind = data[offset];
        let flags = data[offset + 1];
        let size = u16::from_le_bytes([data[offset + 2], data[offset + 3]]) as usize;
        let bytes = &data[offset..offset + size];
        offset += size;
        if flags & 8 != 0 {
            continue;
        } // INHERIT_ONLY_ACE
        if kind > 1 {
            return Err(NOT_SUPPORTED);
        }
        if size < 16 {
            return Err(INVALID_ACL);
        }
        let mask = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if mask & GENERIC_RIGHTS != 0 {
            return Err(NOT_SUPPORTED);
        }
        let sid = &bytes[8..];
        if sid[0] != 1 || sid[1] > 15 || sid.len() != 8 + usize::from(sid[1]) * 4 {
            return Err(INVALID_ACL);
        }
        aces.push(Ace {
            kind,
            mask: mask & DACL_RIGHTS,
            sid: sid.to_vec(),
        });
    }
    Ok(aces)
}

fn evaluate(
    aces: &[Ace],
    owner: bool,
    principal: Option<&[u8]>,
    matches: impl Fn(&[u8], bool) -> bool,
) -> u32 {
    let mut granted = if owner && !aces.iter().any(|ace| ace.sid == OWNER_RIGHTS) {
        OWNER_ACCESS
    } else {
        0
    };
    let mut denied = 0;
    for ace in aces {
        let deny = ace.kind == 1;
        let applicable = if ace.sid == OWNER_RIGHTS {
            owner
        } else if ace.sid == PRINCIPAL_SELF {
            principal.is_some_and(|sid| matches(sid, deny))
        } else {
            matches(&ace.sid, deny)
        };
        if applicable {
            if deny {
                denied |= ace.mask & !granted;
            } else {
                granted |= ace.mask & !denied;
            }
        }
    }
    granted
}

unsafe fn allowed(
    context: &Context,
    security: *const u8,
    principal: Option<&[u8]>,
) -> Result<u32, u32> {
    if unsafe { IsValidSecurityDescriptor(security) } == 0 {
        return Err(INVALID_SD);
    }
    let (sacl, _, _) = unsafe { descriptor_component(security, 2, false) }.ok_or(INVALID_SD)?;
    if sacl != 0 {
        // Unsupported SACL semantics include mandatory labels and resource claims.
        let (count, _, _) =
            unsafe { acl_extent(sacl as *const u8, usize::MAX) }.ok_or(INVALID_ACL)?;
        if count != 0 {
            return Err(NOT_SUPPORTED);
        }
    }
    let (acl, _, _) = unsafe { descriptor_component(security, 3, false) }.ok_or(INVALID_SD)?;
    if acl == 0 {
        return Ok(DACL_RIGHTS);
    } // Null or absent DACL grants specific and standard rights.
    let (owner, _, _) = unsafe { descriptor_component(security, 0, false) }.ok_or(INVALID_SD)?;
    let owner = unsafe { sid(owner as *const u8) };
    let matches = |sid: &[u8], deny| {
        context.user == sid
            || context.groups.iter().any(|(group, flags)| {
                group == sid
                    && if flags & 0x10 != 0 {
                        deny
                    } else {
                        flags & 4 != 0
                    }
            })
    };
    let is_owner = owner.as_deref().is_some_and(|owner| {
        context.user == owner
            || context
                .groups
                .iter()
                .any(|(group, flags)| group == owner && flags & 0x1c == 0x0c)
    });
    let aces = unsafe { read_aces(acl) }?;
    let mut result = evaluate(&aces, is_owner, principal, matches);
    if !context.restricting.is_empty() {
        let restricted = |sid: &[u8], _| context.restricting.iter().any(|value| value == sid);
        result &= evaluate(
            &aces,
            owner
                .as_deref()
                .is_some_and(|owner| restricted(owner, false)),
            principal,
            restricted,
        );
    }
    Ok(result)
}

pub unsafe extern "win64" fn AuthzAccessCheck(
    flags: u32,
    handle: usize,
    request: *const Request,
    audit_event: usize,
    security: *const u8,
    other: usize,
    other_count: u32,
    reply: *const Reply,
    cache: *mut usize,
) -> i32 {
    if !cache.is_null() {
        unsafe { cache.write_unaligned(0) };
    }
    if request.is_null() || reply.is_null() || security.is_null() {
        return fail(INVALID_PARAMETER);
    }
    let request = unsafe { request.read_unaligned() };
    let reply = unsafe { reply.read_unaligned() };
    if reply.count == 0 || reply.error.is_null() || reply.granted.is_null() {
        return fail(INVALID_PARAMETER);
    }
    let context = CONTEXTS.lock().unwrap().get(&handle).cloned();
    let Some(context) = context else {
        return fail(INVALID_HANDLE);
    };
    if flags != 0
        || audit_event != 0
        || other != 0
        || other_count != 0
        || !cache.is_null()
        || request.objects != 0
        || request.object_count != 0
        || request.desired & GENERIC_RIGHTS != 0
    {
        return fail(NOT_SUPPORTED);
    }
    let principal = unsafe { sid(request.principal) };
    if !request.principal.is_null() && principal.is_none() {
        return fail(1337);
    }
    let access = match unsafe { allowed(&context, security, principal.as_deref()) } {
        Ok(access) => access,
        Err(error) => return fail(error),
    };
    let desired = request.desired & !MAXIMUM_ALLOWED;
    let maximum = request.desired & MAXIMUM_ALLOWED != 0;
    let result = if desired & !access != 0 || (maximum && access == 0) {
        ACCESS_DENIED
    } else {
        0
    };
    unsafe {
        reply.error.write_unaligned(result);
        reply.granted.write_unaligned(if result != 0 {
            0
        } else if maximum {
            access
        } else {
            desired
        });
        if !reply.audit.is_null() {
            reply.audit.write_unaligned(0);
        }
    }
    1
}

#[test]
fn authz_checks_ordered_aces_and_token_groups() {
    use crate::advapi32::security_descriptor::{
        InitializeSecurityDescriptor, SetSecurityDescriptorDacl,
    };

    let everyone = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let mut acl = vec![2, 0, 0, 0, 2, 0, 0, 0];
    for (kind, mask, sid) in [
        (1, 2u32, everyone.as_slice()),
        (0, 3, GUEST_USER_SID.as_slice()),
    ] {
        acl.extend([kind, 0]);
        acl.extend(((8 + sid.len()) as u16).to_le_bytes());
        acl.extend(mask.to_le_bytes());
        acl.extend(sid);
    }
    let size = acl.len() as u16;
    acl[2..4].copy_from_slice(&size.to_le_bytes());
    let mut descriptor = [0u8; 40];
    let mut manager = 0;
    let mut context = 0;
    let mut granted = u32::MAX;
    let mut error = u32::MAX;
    let reply = Reply {
        count: 1,
        granted: &mut granted,
        error: &mut error,
        audit: std::ptr::null_mut(),
    };
    let mut request = Request {
        desired: MAXIMUM_ALLOWED,
        principal: std::ptr::null(),
        objects: 0,
        object_count: 0,
        arguments: 0,
    };
    unsafe {
        assert_eq!(InitializeSecurityDescriptor(descriptor.as_mut_ptr(), 1), 1);
        assert_eq!(
            SetSecurityDescriptorDacl(descriptor.as_mut_ptr(), 1, acl.as_ptr(), 0),
            1
        );
        assert_eq!(
            AuthzInitializeResourceManager(1, 0, 0, 0, std::ptr::null(), &mut manager),
            1
        );
        assert_eq!(
            AuthzInitializeContextFromToken(
                0,
                (-4isize) as usize,
                manager,
                std::ptr::null(),
                0,
                0,
                &mut context
            ),
            1
        );
    }
    let check = |context, request: &Request| unsafe {
        AuthzAccessCheck(
            0,
            context,
            request,
            0,
            descriptor.as_ptr(),
            0,
            0,
            &reply,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(check(context, &request), 1);
    assert_eq!((granted, error), (1, 0));
    request.desired = 2;
    assert_eq!(check(context, &request), 1);
    assert_eq!((granted, error), (0, ACCESS_DENIED));
    assert_eq!(AuthzFreeContext(context), 1);
    assert_eq!(
        unsafe {
            AuthzInitializeContextFromSid(
                2,
                GUEST_USER_SID.as_ptr(),
                manager,
                std::ptr::null(),
                0,
                0,
                &mut context,
            )
        },
        1
    );
    assert_eq!(check(context, &request), 1);
    assert_eq!((granted, error), (2, 0));
    assert_eq!(AuthzFreeContext(context), 1);
    assert_eq!(AuthzFreeResourceManager(manager), 1);
}
