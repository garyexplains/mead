use std::ptr;

const SELF_RELATIVE: u16 = 0x8000;
const SACL_PRESENT: u16 = 0x10;
const DACL_PRESENT: u16 = 0x04;

struct Descriptor {
    control: u16,
    components: [usize; 4],
    limit: usize,
}

impl Descriptor {
    unsafe fn read(base: *const u8) -> Option<Self> {
        if base.is_null() {
            return None;
        }
        let limit = mead_rt::arena()
            .tracked_size(base as usize)
            .unwrap_or(usize::MAX);
        if limit < 4 || unsafe { base.read() } != 1 {
            return None;
        }
        let control = unsafe { base.add(2).cast::<u16>().read_unaligned() };
        let mut components = [0; 4];
        if control & SELF_RELATIVE != 0 {
            if limit < 20 {
                return None;
            }
            for (index, component) in components.iter_mut().enumerate() {
                let offset =
                    unsafe { base.add(4 + 4 * index).cast::<u32>().read_unaligned() } as usize;
                if offset != 0 {
                    if offset < 20 || offset % 4 != 0 || offset >= limit {
                        return None;
                    }
                    *component = (base as usize).checked_add(offset)?;
                }
            }
        } else {
            if limit < 40 {
                return None;
            }
            components = unsafe { base.add(8).cast::<[usize; 4]>().read_unaligned() };
        }
        Some(Self {
            control,
            components,
            limit,
        })
    }

    fn remaining(&self, base: *const u8, component: usize) -> usize {
        if self.control & SELF_RELATIVE == 0 {
            usize::MAX
        } else {
            self.limit - (component - base as usize)
        }
    }
}

// The caller must supply readable memory for the structure. When Mead owns the
// buffer, also check offsets and lengths against the tracked allocation.
pub(super) unsafe fn acl_extent(acl: *const u8, available: usize) -> Option<(u16, usize, usize)> {
    if acl.is_null() || available < 8 {
        return None;
    }
    let header = unsafe { acl.cast::<[u8; 8]>().read_unaligned() };
    let size = u16::from_le_bytes([header[2], header[3]]) as usize;
    let count = u16::from_le_bytes([header[4], header[5]]);
    if !(2..=4).contains(&header[0]) || size < 8 || size > available {
        return None;
    }
    let mut used = 8;
    for _ in 0..count {
        if size - used < 4 {
            return None;
        }
        let bytes = unsafe { acl.add(used + 2).cast::<u16>().read_unaligned() } as usize;
        if bytes < 4 || bytes % 4 != 0 || bytes > size - used {
            return None;
        }
        used += bytes;
    }
    Some((count, used, size))
}

pub(crate) unsafe fn copy_desktop_dacl(base: *const u8, expected: &[u8]) -> Option<Vec<u8>> {
    let descriptor = unsafe { Descriptor::read(base) }?;
    let allowed = SELF_RELATIVE | DACL_PRESENT | (DACL_PRESENT << 1);
    let [owner, group, sacl, dacl] = descriptor.components;
    if descriptor.control & !allowed != 0
        || descriptor.control & DACL_PRESENT == 0
        || owner != 0
        || group != 0
        || sacl != 0
        || dacl == 0
    {
        return None;
    }
    let (_, used, _) = unsafe { acl_extent(dacl as *const u8, descriptor.remaining(base, dacl)) }?;
    let mut acl = unsafe { std::slice::from_raw_parts(dacl as *const u8, used) }.to_vec();
    let mut entries = &acl[8..];
    // The only extra trustee supported by the desktop model is Restricted Code.
    // Chromium denies it access when constructing its private desktop.
    const RESTRICTED_CODE_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0];
    while entries.starts_with(&[1, 0, 20, 0]) && entries.get(8..20) == Some(&RESTRICTED_CODE_SID) {
        entries = &entries[20..];
    }
    if entries != &expected[8..] {
        return None;
    }
    acl[2..4].copy_from_slice(&(used as u16).to_le_bytes());
    Some(acl)
}

pub unsafe extern "win64" fn IsValidSecurityDescriptor(base: *const u8) -> i32 {
    let Some(descriptor) = (unsafe { Descriptor::read(base) }) else {
        return 0;
    };
    for &sid in &descriptor.components[..2] {
        if sid != 0 {
            let available = descriptor.remaining(base, sid);
            if unsafe { sid_length(sid as *const u8, available) }.is_none() {
                return 0;
            }
        }
    }
    for (index, flag) in [(2, SACL_PRESENT), (3, DACL_PRESENT)] {
        let acl = descriptor.components[index];
        if acl != 0
            && descriptor.control & flag != 0
            && unsafe { acl_extent(acl as *const u8, descriptor.remaining(base, acl)) }.is_none()
        {
            return 0;
        }
    }
    1
}

unsafe fn sid_length(sid: *const u8, available: usize) -> Option<usize> {
    if sid.is_null() || available < 8 {
        return None;
    }
    let [revision, count] = unsafe { sid.cast::<[u8; 2]>().read_unaligned() };
    let length = 8 + 4 * usize::from(count);
    (revision == 1 && count <= 15 && length <= available).then_some(length)
}

pub unsafe extern "win64" fn IsValidSid(sid: *const u8) -> i32 {
    i32::from(unsafe { sid_length(sid, usize::MAX) }.is_some())
}

pub unsafe extern "win64" fn GetLengthSid(sid: *const u8) -> u32 {
    unsafe { sid_length(sid, usize::MAX) }.unwrap_or(0) as u32
}

pub unsafe extern "win64" fn LookupAccountSidW(
    system: *const u16,
    sid: *const u8,
    name: *mut u16,
    name_size: *mut u32,
    domain: *mut u16,
    domain_size: *mut u32,
    use_type: *mut u32,
) -> i32 {
    let system = unsafe { mead_rt::wide_to_string(system) };
    unsafe {
        lookup_account_sid(
            system.as_deref(), sid, (name, name_size), (domain, domain_size), use_type,
        )
    }
}

pub unsafe extern "win64" fn LookupAccountSidA(
    system: *const u8,
    sid: *const u8,
    name: *mut u8,
    name_size: *mut u32,
    domain: *mut u8,
    domain_size: *mut u32,
    use_type: *mut u32,
) -> i32 {
    let system = (!system.is_null())
        .then(|| unsafe { std::ffi::CStr::from_ptr(system.cast()) }.to_string_lossy());
    unsafe {
        lookup_account_sid(
            system.as_deref(), sid, (name, name_size), (domain, domain_size), use_type,
        )
    }
}

pub unsafe extern "win64" fn LookupAccountSidLocalW(
    sid: *const u8,
    name: *mut u16,
    name_size: *mut u32,
    domain: *mut u16,
    domain_size: *mut u32,
    use_type: *mut u32,
) -> i32 {
    unsafe { lookup_account_sid(None, sid, (name, name_size), (domain, domain_size), use_type) }
}

pub unsafe extern "win64" fn LookupAccountSidLocalA(
    sid: *const u8,
    name: *mut u8,
    name_size: *mut u32,
    domain: *mut u8,
    domain_size: *mut u32,
    use_type: *mut u32,
) -> i32 {
    unsafe { lookup_account_sid(None, sid, (name, name_size), (domain, domain_size), use_type) }
}

struct Account {
    sid: &'static [u8],
    name: &'static str,
    domain: &'static str,
    kind: u32,
}

const ACCOUNTS: &[Account] = &[
    Account { sid: &crate::kernel32::GUEST_USER_SID, name: "Default", domain: "MEAD", kind: 1 },
    Account { sid: &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], name: "Everyone", domain: "", kind: 5 },
    Account { sid: &[1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0], name: "Authenticated Users", domain: "NT AUTHORITY", kind: 5 },
    Account { sid: &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0], name: "SYSTEM", domain: "NT AUTHORITY", kind: 5 },
    Account { sid: &[1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0], name: "LOCAL SERVICE", domain: "NT AUTHORITY", kind: 5 },
    Account { sid: &[1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0], name: "NETWORK SERVICE", domain: "NT AUTHORITY", kind: 5 },
    Account { sid: &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0], name: "Administrators", domain: "BUILTIN", kind: 4 },
    Account { sid: &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0], name: "Users", domain: "BUILTIN", kind: 4 },
];

fn local_account_system(system: Option<&str>) -> bool {
    let system = system.unwrap_or("").trim_start_matches('\\');
    system.is_empty() || system == "." || system.eq_ignore_ascii_case("MEAD")
}

unsafe fn lookup_account_sid<T: From<u8>>(
    system: Option<&str>,
    sid: *const u8,
    (name, name_size): (*mut T, *mut u32),
    (domain, domain_size): (*mut T, *mut u32),
    use_type: *mut u32,
) -> i32 {
    if name_size.is_null() || domain_size.is_null() || use_type.is_null() {
        return fail(87); // ERROR_INVALID_PARAMETER
    }
    let Some(length) = (unsafe { sid_length(sid, usize::MAX) }) else {
        return fail(1337); // ERROR_INVALID_SID
    };
    if !local_account_system(system) {
        return fail(1722); // RPC_S_SERVER_UNAVAILABLE
    }
    let sid = unsafe { std::slice::from_raw_parts(sid, length) };
    let Some(&Account { name: account, domain: authority, kind, .. }) =
        ACCOUNTS.iter().find(|account| account.sid == sid)
    else {
        return fail(1332); // ERROR_NONE_MAPPED
    };
    // Mead's account and authority names are ASCII in both guest encodings.
    let name_len = account.len() as u32;
    let domain_len = authority.len() as u32;
    if name.is_null() || domain.is_null()
        || unsafe { name_size.read_unaligned() } <= name_len
        || unsafe { domain_size.read_unaligned() } <= domain_len
    {
        unsafe {
            name_size.write_unaligned(name_len + 1);
            domain_size.write_unaligned(domain_len + 1);
        }
        return fail(122); // ERROR_INSUFFICIENT_BUFFER
    }
    for (output, text) in [(name, account), (domain, authority)] {
        for (index, unit) in text.bytes().chain([0]).enumerate() {
            unsafe { output.add(index).write_unaligned(T::from(unit)) };
        }
    }
    unsafe {
        name_size.write_unaligned(name_len);
        domain_size.write_unaligned(domain_len);
        use_type.write_unaligned(kind);
    }
    1
}

pub unsafe extern "win64" fn LookupAccountNameW(
    system: *const u16, name: *const u16, sid: *mut u8, sid_size: *mut u32,
    domain: *mut u16, domain_size: *mut u32, use_type: *mut u32,
) -> i32 {
    let system = unsafe { mead_rt::wide_to_string(system) };
    let name = unsafe { mead_rt::wide_to_string(name) };
    unsafe {
        lookup_account_name(system.as_deref(), name.as_deref(), (sid, sid_size), (domain, domain_size), use_type)
    }
}

pub unsafe extern "win64" fn LookupAccountNameA(
    system: *const u8, name: *const u8, sid: *mut u8, sid_size: *mut u32,
    domain: *mut u8, domain_size: *mut u32, use_type: *mut u32,
) -> i32 {
    let read = |value: *const u8| {
        (!value.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(value.cast()) }.to_string_lossy())
    };
    let system = read(system);
    let name = read(name);
    unsafe {
        lookup_account_name(system.as_deref(), name.as_deref(), (sid, sid_size), (domain, domain_size), use_type)
    }
}

unsafe fn lookup_account_name<T: From<u8>>(
    system: Option<&str>, name: Option<&str>, (sid, sid_size): (*mut u8, *mut u32),
    (domain, domain_size): (*mut T, *mut u32), use_type: *mut u32,
) -> i32 {
    let Some(name) = name else { return fail(87) };
    if sid_size.is_null() || domain_size.is_null() || use_type.is_null() {
        return fail(87);
    }
    if !local_account_system(system) {
        return fail(1722);
    }
    let (qualifier, name) = name.split_once('\\').map_or((None, name), |(prefix, name)| {
        (Some(if prefix == "." { "MEAD" } else { prefix }), name)
    });
    let Some(account) = ACCOUNTS.iter().find(|account| {
        account.name.eq_ignore_ascii_case(name)
            && qualifier.is_none_or(|prefix| account.domain.eq_ignore_ascii_case(prefix))
    }) else {
        return fail(1332);
    };
    let sid_len = account.sid.len() as u32;
    let domain_len = account.domain.len() as u32;
    if sid.is_null() || domain.is_null()
        || unsafe { sid_size.read_unaligned() } < sid_len
        || unsafe { domain_size.read_unaligned() } <= domain_len
    {
        unsafe {
            sid_size.write_unaligned(sid_len);
            domain_size.write_unaligned(domain_len + 1);
        }
        return fail(122);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(account.sid.as_ptr(), sid, sid_len as usize);
        for (index, unit) in account.domain.bytes().chain([0]).enumerate() {
            domain.add(index).write_unaligned(T::from(unit));
        }
        sid_size.write_unaligned(sid_len);
        domain_size.write_unaligned(domain_len);
        use_type.write_unaligned(account.kind);
    }
    1
}

pub unsafe extern "win64" fn CopySid(size: u32, destination: *mut u8, sid: *const u8) -> i32 {
    let Some(length) = (unsafe { sid_length(sid, usize::MAX) }) else {
        return fail(1337);
    };
    if destination.is_null() {
        return fail(87);
    }
    if (size as usize) < length {
        return fail(122);
    }
    unsafe { ptr::copy(sid, destination, length) };
    1
}

pub unsafe extern "win64" fn EqualSid(left: *const u8, right: *const u8) -> i32 {
    let Some(length) = (unsafe { sid_length(left, usize::MAX) }) else {
        return 0;
    };
    if unsafe { sid_length(right, usize::MAX) } != Some(length) {
        return 0;
    }
    unsafe {
        i32::from(
            std::slice::from_raw_parts(left, length) == std::slice::from_raw_parts(right, length),
        )
    }
}

pub unsafe extern "win64" fn GetSecurityDescriptorControl(
    base: *const u8,
    control: *mut u16,
    revision: *mut u32,
) -> i32 {
    if control.is_null() || revision.is_null() {
        return fail(87);
    }
    let Some(descriptor) = (unsafe { Descriptor::read(base) }) else {
        return fail(1338);
    };
    unsafe {
        control.write_unaligned(descriptor.control);
        revision.write_unaligned(1);
    }
    1
}

unsafe fn get_acl(
    base: *const u8,
    present: *mut i32,
    acl: *mut usize,
    defaulted: *mut i32,
    flag: u16,
    index: usize,
) -> i32 {
    if present.is_null() || acl.is_null() || defaulted.is_null() {
        return fail(87);
    }
    let Some(descriptor) = (unsafe { Descriptor::read(base) }) else {
        return fail(1338);
    };
    let has_acl = descriptor.control & flag != 0;
    unsafe {
        present.write_unaligned(i32::from(has_acl));
        acl.write_unaligned(if has_acl {
            descriptor.components[index]
        } else {
            0
        });
        defaulted.write_unaligned(i32::from(has_acl && descriptor.control & (flag << 1) != 0));
    }
    1
}

pub unsafe extern "win64" fn GetSecurityDescriptorSacl(
    base: *const u8,
    present: *mut i32,
    acl: *mut usize,
    defaulted: *mut i32,
) -> i32 {
    unsafe { get_acl(base, present, acl, defaulted, SACL_PRESENT, 2) }
}

pub unsafe extern "win64" fn GetSecurityDescriptorDacl(
    base: *const u8,
    present: *mut i32,
    acl: *mut usize,
    defaulted: *mut i32,
) -> i32 {
    unsafe { get_acl(base, present, acl, defaulted, DACL_PRESENT, 3) }
}

unsafe fn get_sid(base: *const u8, sid: *mut usize, defaulted: *mut i32, index: usize) -> i32 {
    if sid.is_null() || defaulted.is_null() {
        return fail(87);
    }
    let Some(descriptor) = (unsafe { Descriptor::read(base) }) else {
        return fail(1338);
    };
    unsafe {
        sid.write_unaligned(descriptor.components[index]);
        defaulted.write_unaligned(i32::from(descriptor.control & (1 << index) != 0));
    }
    1
}

pub unsafe extern "win64" fn GetSecurityDescriptorOwner(
    base: *const u8,
    owner: *mut usize,
    defaulted: *mut i32,
) -> i32 {
    unsafe { get_sid(base, owner, defaulted, 0) }
}

pub unsafe extern "win64" fn GetSecurityDescriptorGroup(
    base: *const u8,
    group: *mut usize,
    defaulted: *mut i32,
) -> i32 {
    unsafe { get_sid(base, group, defaulted, 1) }
}

pub unsafe extern "win64" fn InitializeSecurityDescriptor(base: *mut u8, revision: u32) -> i32 {
    if base.is_null() {
        return fail(87);
    }
    if revision != 1 {
        return fail(1305);
    }
    unsafe {
        base.write_bytes(0, 40);
        base.write(1);
    }
    1
}

pub unsafe extern "win64" fn SetSecurityDescriptorDacl(
    base: *mut u8,
    present: i32,
    acl: *const u8,
    defaulted: i32,
) -> i32 {
    let Some(descriptor) = (unsafe { Descriptor::read(base) }) else {
        return fail(1338);
    };
    if descriptor.control & SELF_RELATIVE != 0 {
        return fail(1338);
    }
    let mut control = descriptor.control & !(DACL_PRESENT | (DACL_PRESENT << 1));
    if present != 0 {
        control |= DACL_PRESENT;
        if defaulted != 0 {
            control |= DACL_PRESENT << 1;
        }
        unsafe { base.add(32).cast::<*const u8>().write_unaligned(acl) };
    }
    unsafe { base.add(2).cast::<u16>().write_unaligned(control) };
    1
}

pub unsafe extern "win64" fn InitializeAcl(acl: *mut u8, length: u32, revision: u32) -> i32 {
    if acl.is_null() || !(8..=65535).contains(&length) {
        return fail(87);
    }
    if !(2..=4).contains(&revision) {
        return fail(1305); // ERROR_UNKNOWN_REVISION
    }
    let length = (length & !3) as u16;
    let [lo, hi] = length.to_le_bytes();
    unsafe { acl.cast::<[u8; 8]>().write_unaligned([revision as u8, 0, lo, hi, 0, 0, 0, 0]) };
    1
}

pub unsafe extern "win64" fn IsValidAcl(acl: *const u8) -> i32 {
    i32::from(unsafe { acl_extent(acl, usize::MAX) }.is_some())
}

pub unsafe extern "win64" fn AddMandatoryAce(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    policy: u32,
    label: *const u8,
) -> i32 {
    if !matches!(revision, 2 | 4) {
        return fail(1305); // ERROR_UNKNOWN_REVISION
    }
    if flags & !0x1f != 0 || policy & !7 != 0 {
        return fail(87);
    }
    let Some((count, used, total)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return fail(1336);
    };
    if unsafe { GetLengthSid(label) } != 12
        || unsafe { label.cast::<[u8; 8]>().read_unaligned() } != [1, 1, 0, 0, 0, 0, 0, 16]
    {
        return fail(1337);
    }
    const ACE_SIZE: usize = 20;
    if total - used < ACE_SIZE {
        return fail(1344); // ERROR_ALLOTTED_SPACE_EXCEEDED
    }
    unsafe {
        let ace = acl.add(used);
        ace.cast::<[u8; 4]>().write_unaligned([0x11, flags as u8, ACE_SIZE as u8, 0]);
        ace.add(4).cast::<u32>().write_unaligned(policy);
        ptr::copy(label, ace.add(8), 12);
        acl.write(acl.read().max(revision as u8));
        acl.add(4).cast::<u16>().write_unaligned(count + 1);
    }
    1
}

pub unsafe extern "win64" fn GetAclInformation(
    acl: *const u8,
    output: *mut u8,
    size: u32,
    class: u32,
) -> i32 {
    let required = match class {
        1 => 4,
        2 => 12,
        _ => return fail(87),
    };
    if output.is_null() || size < required {
        return fail(122);
    }
    let Some((count, used, total)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return fail(1336);
    };
    unsafe {
        if class == 1 {
            output.cast::<u32>().write_unaligned(u32::from(acl.read()));
        } else {
            output.cast::<[u32; 3]>().write_unaligned([
                u32::from(count),
                used as u32,
                (total - used) as u32,
            ]);
        }
    }
    1
}

pub unsafe extern "win64" fn GetAce(acl: *const u8, index: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return fail(87);
    }
    let Some((count, _, _)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return fail(1336);
    };
    if index >= u32::from(count) {
        return fail(87);
    }
    let mut ace = unsafe { acl.add(8) };
    for _ in 0..index {
        let bytes = unsafe { ace.add(2).cast::<u16>().read_unaligned() };
        ace = unsafe { ace.add(usize::from(bytes)) };
    }
    unsafe { ptr::write_unaligned(output, ace as usize) };
    1
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn lookup_account_name_accepts_qualified_names_and_returns_sid() {
        use super::*;
        let name: Vec<u16> = r".\default".encode_utf16().chain([0]).collect();
        let null = std::ptr::null_mut::<u8>();
        let (mut sid_size, mut domain_size, mut kind) = (0, 0, 0);
        let mut sid = [0; crate::kernel32::GUEST_USER_SID.len()];
        let mut domain = [0; 5];
        unsafe {
            assert_eq!(LookupAccountNameW(
                std::ptr::null(), name.as_ptr(), null, &mut sid_size,
                std::ptr::null_mut(), &mut domain_size, &mut kind,
            ), 0);
            assert_eq!(mead_rt::guest_last_error(), 122);
            assert_eq!((sid_size, domain_size), (28, 5));
            assert_eq!(LookupAccountNameA(
                null, b"mead\\DEFAULT\0".as_ptr(), sid.as_mut_ptr(), &mut sid_size,
                domain.as_mut_ptr(), &mut domain_size, &mut kind,
            ), 1);
            assert_eq!(LookupAccountNameA(
                null, b"BUILTIN\\Default\0".as_ptr(), sid.as_mut_ptr(), &mut sid_size,
                domain.as_mut_ptr(), &mut domain_size, &mut kind,
            ), 0);
            assert_eq!(mead_rt::guest_last_error(), 1332);
        }
        assert_eq!(sid, crate::kernel32::GUEST_USER_SID);
        assert_eq!(&domain, b"MEAD\0");
        assert_eq!((sid_size, domain_size, kind), (28, 4, 1));
    }

    #[test]
    fn lookup_account_sid_local_exports_report_both_required_sizes() {
        // Both calls use null output buffers, but retain their exact output types.
        macro_rules! check {
            ($export:literal, $char:ty) => {{
                type Lookup = unsafe extern "win64" fn(
                    *const u8, *mut $char, *mut u32, *mut $char, *mut u32, *mut u32,
                ) -> i32;
                let lookup: Lookup = unsafe {
                    std::mem::transmute(crate::resolve_function($export).unwrap())
                };
                let (mut name, mut domain, mut kind) = (0, 0, 0);
                let sid = crate::kernel32::GUEST_USER_SID.as_ptr();
                let null = std::ptr::null_mut();
                assert_eq!(unsafe { lookup(sid, null, &mut name, null, &mut domain, &mut kind) }, 0);
                assert_eq!(mead_rt::guest_last_error(), 122);
                assert_eq!((name, domain), (8, 5));
            }};
        }
        check!("LookupAccountSidLocalA", u8);
        check!("LookupAccountSidLocalW", u16);
    }

    #[test]
    fn lookup_account_sid_resolves_guest_user_and_reports_required_capacity() {
        type Lookup = unsafe extern "win64" fn(
            *const u16, *const u8, *mut u16, *mut u32, *mut u16, *mut u32, *mut u32,
        ) -> i32;
        let address = crate::resolve_function("LookupAccountSidW").unwrap();
        assert_eq!(crate::resolve_function("LookupAccountSidWStub"), Some(address));
        let lookup: Lookup = unsafe { std::mem::transmute(address) };
        let mut name_size = 0;
        let mut domain_size = 0;
        let mut kind = 0;
        let sid = crate::kernel32::GUEST_USER_SID.as_ptr();
        let null = std::ptr::null_mut();
        unsafe {
            assert_eq!(lookup(null, sid, null, &mut name_size, null, &mut domain_size, &mut kind), 0);
            assert_eq!(mead_rt::guest_last_error(), 122);
            assert_eq!((name_size, domain_size), (8, 5));
            let mut name = [0u16; 8];
            let mut domain = [0u16; 5];
            assert_eq!(lookup(
                null, sid, name.as_mut_ptr(), &mut name_size, domain.as_mut_ptr(),
                &mut domain_size, &mut kind,
            ), 1);
            assert_eq!((name_size, domain_size, kind), (7, 4, 1));
            assert_eq!(String::from_utf16_lossy(&name[..7]), "Default");
            assert_eq!(String::from_utf16_lossy(&domain[..4]), "MEAD");
            let unknown = [1, 1, 0, 0, 0, 0, 0, 5, 255, 0, 0, 0];
            assert_eq!(lookup(null, unknown.as_ptr(), null, &mut name_size, null, &mut domain_size, &mut kind), 0);
            assert_eq!(mead_rt::guest_last_error(), 1332);
        }

        type LookupAnsi = unsafe extern "win64" fn(
            *const u8, *const u8, *mut u8, *mut u32, *mut u8, *mut u32, *mut u32,
        ) -> i32;
        let address = crate::resolve_function("LookupAccountSidA").unwrap();
        let lookup_ansi: LookupAnsi = unsafe { std::mem::transmute(address) };
        let expected_name = b"Administrators\0";
        let expected_domain = b"BUILTIN\0";
        let mut name = [0xff; b"Administrators\0".len()];
        let mut domain = [0xff; b"BUILTIN\0".len()];
        let administrators = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        let system = b"mead\0".as_ptr();
        unsafe {
            assert_eq!(lookup_ansi(
                system, administrators.as_ptr(), name.as_mut_ptr(), &mut name_size,
                domain.as_mut_ptr(), &mut domain_size, &mut kind,
            ), 0);
            assert_eq!(mead_rt::guest_last_error(), 122);
            assert_eq!((name_size, domain_size), (name.len() as u32, domain.len() as u32));
            assert_eq!(lookup_ansi(
                system, administrators.as_ptr(), name.as_mut_ptr(), &mut name_size,
                domain.as_mut_ptr(), &mut domain_size, &mut kind,
            ), 1);
        }
        assert_eq!((name_size, domain_size, kind), (14, 7, 4));
        assert_eq!(&name, expected_name);
        assert_eq!(&domain, expected_domain);
    }

    #[test]
    fn mandatory_ace_stores_integrity_sid_and_policy() {
        use super::*;
        let mut acl = [0u8; 28];
        let label = [1u8, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0];
        unsafe {
            assert_eq!(InitializeAcl(acl.as_mut_ptr(), 28, 2), 1);
            assert_eq!(AddMandatoryAce(acl.as_mut_ptr(), 2, 0, 3, label.as_ptr()), 1);
            let mut ace = 0;
            assert_eq!(GetAce(acl.as_ptr(), 0, &mut ace), 1);
            assert_eq!(ace, acl.as_ptr().add(8) as usize);
            assert_eq!(AddMandatoryAce(acl.as_mut_ptr(), 2, 0, 1, label.as_ptr()), 0);
        }
        assert_eq!(&acl[8..16], &[0x11, 0, 20, 0, 3, 0, 0, 0]);
        assert_eq!(&acl[16..], &label);
    }

    use super::*;

    #[test]
    fn validates_and_reads_the_token_label_acl() {
        let mut token = 0;
        let mut descriptor = 0;
        let mut sacl = 0;
        unsafe {
            let process = crate::kernel32::GetCurrentProcess();
            assert_eq!(
                crate::kernel32::OpenProcessToken(process, 0x20000, &mut token),
                1
            );
            assert_eq!(
                crate::advapi32::GetSecurityInfo(
                    token,
                    6,
                    0x10,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut sacl,
                    &mut descriptor,
                ),
                0
            );
            let base = descriptor as *mut u8;
            assert_eq!(IsValidSecurityDescriptor(base), 1);
            let (mut present, mut acl, mut defaulted) = (0, 0, -1);
            assert_eq!(
                GetSecurityDescriptorSacl(base, &mut present, &mut acl, &mut defaulted),
                1
            );
            assert_eq!((present, acl, defaulted), (1, sacl, 0));
            let mut info = [0u32; 3];
            assert_eq!(
                GetAclInformation(acl as *const u8, info.as_mut_ptr().cast(), 12, 2),
                1
            );
            assert_eq!(info, [1, 28, 0]);
            let mut ace = 0;
            assert_eq!(GetAce(acl as *const u8, 0, &mut ace), 1);
            assert_eq!(ace, acl + 8);

            base.add(12).cast::<u32>().write_unaligned(48);
            assert_eq!(IsValidSecurityDescriptor(base), 0);
            base.add(12).cast::<u32>().write_unaligned(20);
            (ace as *mut u8).add(2).cast::<u16>().write_unaligned(24);
            assert_eq!(IsValidSecurityDescriptor(base), 0);
            crate::kernel32::LocalFree(descriptor);
            assert_eq!(crate::kernel32::close_process_token(token), Some(1));
        }
    }
}

#[repr(C)]
pub struct Trustee {
    multiple: *const Trustee,
    operation: u32,
    form: u32,
    kind: u32,
    value: *const u8,
}

#[repr(C)]
pub struct ExplicitAccess {
    permissions: u32,
    mode: u32,
    inheritance: u32,
    trustee: Trustee,
}

pub unsafe extern "win64" fn BuildTrusteeWithSidW(output: *mut Trustee, sid: *const u8) {
    if !output.is_null() {
        unsafe {
            output.write_unaligned(Trustee {
                multiple: ptr::null(),
                operation: 0,
                form: 0,
                kind: 0,
                value: sid,
            });
        }
    }
}

pub unsafe extern "win64" fn SetEntriesInAclW(
    count: u32,
    input: *const ExplicitAccess,
    old_acl: *const u8,
    output: *mut usize,
) -> u32 {
    if output.is_null() || (count != 0 && input.is_null()) || count > u16::MAX.into() {
        return 87;
    }
    unsafe { output.write_unaligned(0) };
    let mut entries = Vec::<Vec<u8>>::new();
    let mut revision = 2;
    if !old_acl.is_null() {
        let Some((_, used, _)) = (unsafe { acl_extent(old_acl, usize::MAX) }) else {
            return 1336;
        };
        revision = unsafe { old_acl.read() };
        let mut rest = unsafe { std::slice::from_raw_parts(old_acl.add(8), used - 8) };
        while !rest.is_empty() {
            let length = usize::from(u16::from_le_bytes([rest[2], rest[3]]));
            let (ace, tail) = rest.split_at(length);
            entries.push(ace.to_vec());
            rest = tail;
        }
    }
    for index in 0..count as usize {
        let entry = unsafe { input.add(index).read_unaligned() };
        let trustee = entry.trustee;
        if !trustee.multiple.is_null()
            || trustee.operation != 0
            || trustee.form != 0
            || entry.inheritance & !0x1f != 0
        {
            return 50;
        }
        let Some(length) = (unsafe { sid_length(trustee.value, usize::MAX) }) else {
            return 1337;
        };
        let sid = unsafe { std::slice::from_raw_parts(trustee.value, length) };
        if matches!(entry.mode, 2 | 4) {
            entries.retain(|ace| !matches!(ace[0], 0 | 1) || ace.get(8..) != Some(sid));
        }
        let kind = match entry.mode {
            1 | 2 => 0,
            3 => 1,
            4 => continue,
            _ => return 50,
        };
        let mut ace = vec![kind, entry.inheritance as u8];
        ace.extend(((8 + length) as u16).to_le_bytes());
        ace.extend(entry.permissions.to_le_bytes());
        ace.extend_from_slice(sid);
        let position = if kind == 1 {
            0
        } else {
            entries
                .iter()
                .position(|ace| ace[0] == 0)
                .unwrap_or(entries.len())
        };
        entries.insert(position, ace);
    }
    let length = 8 + entries.iter().map(Vec::len).sum::<usize>();
    let Ok(acl_length) = u16::try_from(length) else {
        return 1336;
    };
    let mut acl = vec![revision, 0];
    acl.extend(acl_length.to_le_bytes());
    acl.extend((entries.len() as u16).to_le_bytes());
    acl.extend([0, 0]);
    acl.extend(entries.into_iter().flatten());
    let address = crate::kernel32::LocalAlloc(0, length);
    if address == 0 {
        return 8;
    }
    unsafe {
        ptr::copy_nonoverlapping(acl.as_ptr(), address as *mut u8, length);
        output.write_unaligned(address);
    }
    0
}
