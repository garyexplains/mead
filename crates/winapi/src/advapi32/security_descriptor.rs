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
        unsafe { Self::read_layout(base, false) }
    }

    unsafe fn read_layout(base: *const u8, x86: bool) -> Option<Self> {
        unsafe { Self::read_bounded(base, x86, usize::MAX) }
    }

    unsafe fn read_bounded(base: *const u8, x86: bool, supplied: usize) -> Option<Self> {
        if base.is_null() {
            return None;
        }
        let limit = mead_rt::arena()
            .tracked_size(base as usize)
            .unwrap_or(usize::MAX)
            .min(supplied);
        if limit < 4 || unsafe { base.read() } != 1 {
            return None;
        }
        let control = unsafe { base.add(2).cast::<u16>().read_unaligned() };
        let mut components = [0; 4];
        if control & SELF_RELATIVE != 0 || x86 {
            if limit < 20 {
                return None;
            }
            for (index, component) in components.iter_mut().enumerate() {
                let offset =
                    unsafe { base.add(4 + 4 * index).cast::<u32>().read_unaligned() } as usize;
                if control & SELF_RELATIVE == 0 {
                    *component = offset;
                } else if offset != 0 {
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
pub(crate) unsafe fn acl_extent(acl: *const u8, available: usize) -> Option<(u16, usize, usize)> {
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

pub(crate) unsafe fn descriptor_component(
    base: *const u8, index: usize, x86: bool,
) -> Option<(usize, bool, bool)> {
    let descriptor = unsafe { Descriptor::read_layout(base, x86) }?;
    let (present, default_flag) = match index {
        0 | 1 => (true, 1 << index),
        2 => (descriptor.control & SACL_PRESENT != 0, SACL_PRESENT << 1),
        3 => (descriptor.control & DACL_PRESENT != 0, DACL_PRESENT << 1),
        _ => return None,
    };
    let component = if present { descriptor.components[index] } else { 0 };
    Some((component, present, present && descriptor.control & default_flag != 0))
}

unsafe fn component_sizes(base: *const u8, descriptor: &Descriptor) -> Option<[usize; 4]> {
    let mut sizes = [0; 4];
    for (index, component) in descriptor.components.into_iter().enumerate() {
        if component == 0 {
            continue;
        }
        let available = descriptor.remaining(base, component);
        if index < 2 {
            sizes[index] = unsafe { sid_length(component as *const u8, available) }?;
        } else {
            let flag = if index == 2 { SACL_PRESENT } else { DACL_PRESENT };
            if descriptor.control & flag != 0 {
                sizes[index] = unsafe { acl_extent(component as *const u8, available) }?.2;
            }
        }
    }
    Some(sizes)
}

pub(crate) unsafe fn valid_relative_descriptor(base: *const u8, size: u32, required: u32) -> bool {
    let Some(descriptor) = (unsafe { Descriptor::read_bounded(base, false, size as usize) }) else {
        return false;
    };
    if descriptor.control & SELF_RELATIVE == 0 {
        return false;
    }
    if (required & 1 != 0 && descriptor.components[0] == 0)
        || (required & 2 != 0 && descriptor.components[1] == 0)
        || (required & 4 != 0 && descriptor.control & DACL_PRESENT == 0)
        || (required & 8 != 0 && descriptor.control & SACL_PRESENT == 0)
    {
        return false;
    }
    unsafe { component_sizes(base, &descriptor) }.is_some()
}

pub(crate) unsafe fn descriptor_length(base: *const u8, x86: bool) -> Option<u32> {
    let descriptor = unsafe { Descriptor::read_layout(base, x86) }?;
    let header = if x86 || descriptor.control & SELF_RELATIVE != 0 { 20 } else { 40 };
    let sizes = unsafe { component_sizes(base, &descriptor) }?;
    u32::try_from(header + sizes.into_iter().sum::<usize>()).ok()
}

pub(crate) unsafe fn copy_security_descriptor(
    source: *const u8, output: *mut u8, x86: bool,
    allocate: impl Fn(usize) -> usize, free: impl Fn(usize),
) -> i32 {
    if source.is_null() || output.is_null() {
        return 0xc000_000du32 as i32;
    }
    if unsafe { source.read() } != 1 {
        return 0xc000_0058u32 as i32;
    }
    let Some(descriptor) = (unsafe { Descriptor::read_layout(source, x86) }) else {
        return 0xc000_0079u32 as i32;
    };
    let Some(sizes) = (unsafe { component_sizes(source, &descriptor) }) else {
        return 0xc000_0079u32 as i32;
    };
    if descriptor.control & SELF_RELATIVE != 0 {
        // The caller provides the destination storage. Keep the source offsets.
        let mut capacity = u32::MAX;
        return unsafe { make_self_relative(source, output, &mut capacity, x86, false) };
    }
    let mut pointers = [0usize; 4];
    for (index, size) in sizes.into_iter().enumerate() {
        if size == 0 {
            continue;
        }
        let address = allocate(size);
        if address == 0 {
            for address in pointers.into_iter().filter(|&address| address != 0) {
                free(address);
            }
            return 0xc000_0017u32 as i32; // STATUS_NO_MEMORY
        }
        unsafe { ptr::copy_nonoverlapping(descriptor.components[index] as *const u8, address as *mut u8, size) };
        pointers[index] = address;
    }
    let header_size = if x86 { 20 } else { 40 };
    unsafe {
        ptr::copy(source, output, header_size);
        for (index, address) in pointers.into_iter().enumerate() {
            if x86 {
                output.add(4 + index * 4).cast::<u32>().write_unaligned(address as u32);
            } else {
                output.add(8 + index * 8).cast::<usize>().write_unaligned(address);
            }
        }
    }
    0
}

pub(crate) unsafe fn make_self_relative(
    base: *const u8, output: *mut u8, size: *mut u32, x86: bool, absolute_only: bool,
) -> i32 {
    if base.is_null() || size.is_null() {
        return 0xc000_000du32 as i32;
    }
    let Some(descriptor) = (unsafe { Descriptor::read_layout(base, x86) }) else {
        return 0xc000_0079u32 as i32;
    };
    let relative = descriptor.control & SELF_RELATIVE != 0;
    if relative && absolute_only {
        return 0xc000_00e7u32 as i32; // STATUS_BAD_DESCRIPTOR_FORMAT
    }
    let Some(sizes) = (unsafe { component_sizes(base, &descriptor) }) else {
        return 0xc000_0079u32 as i32;
    };
    let required = if relative {
        descriptor.components.into_iter().zip(sizes).filter(|&(_, length)| length != 0)
            .map(|(component, length)| component - base as usize + length).max().unwrap_or(20)
    } else {
        20 + sizes.into_iter().sum::<usize>()
    };
    if (unsafe { size.read_unaligned() } as usize) < required {
        unsafe { size.write_unaligned(required as u32) };
        return 0xc000_0023u32 as i32;
    }
    if output.is_null() {
        return 0xc000_000du32 as i32;
    }
    if relative {
        unsafe { ptr::copy(base, output, required) };
        return 0;
    }
    // Stage the packed descriptor so the destination may overlap the source.
    let mut packed = vec![0u8; required];
    packed[0] = 1;
    packed[1] = unsafe { base.add(1).read() };
    packed[2..4].copy_from_slice(&(descriptor.control | SELF_RELATIVE).to_le_bytes());
    let mut offset = 20;
    for (index, (component, length)) in descriptor.components.into_iter().zip(sizes).enumerate() {
        if length != 0 {
            let field = 4 + index * 4;
            packed[field..field + 4].copy_from_slice(&(offset as u32).to_le_bytes());
            unsafe { ptr::copy_nonoverlapping(component as *const u8, packed.as_mut_ptr().add(offset), length) };
            offset += length;
        }
    }
    unsafe { ptr::copy_nonoverlapping(packed.as_ptr(), output, required) };
    0
}

pub(crate) unsafe fn self_relative_to_absolute(
    base: *const u8, outputs: [(*mut u8, *mut u32); 5], x86: bool,
) -> i32 {
    const INVALID: i32 = 0xc000_000du32 as i32;
    const INVALID_DESCRIPTOR: i32 = 0xc000_0079u32 as i32;
    if outputs.iter().any(|(_, size)| size.is_null()) {
        return INVALID;
    }
    let Some(descriptor) = (unsafe { Descriptor::read_layout(base, x86) }) else {
        return INVALID_DESCRIPTOR;
    };
    if descriptor.control & SELF_RELATIVE == 0 {
        return INVALID;
    }
    let Some(sizes) = (unsafe { component_sizes(base, &descriptor) }) else {
        return INVALID_DESCRIPTOR;
    };
    let header_size = if x86 { 20 } else { 40 };
    let required = [header_size, sizes[0], sizes[1], sizes[2], sizes[3]];
    let mut too_small = false;
    for ((_, size), required) in outputs.into_iter().zip(required) {
        if (unsafe { size.read_unaligned() } as usize) < required {
            unsafe { size.write_unaligned(required as u32) };
            too_small = true;
        }
    }
    if too_small {
        return 0xc000_0023u32 as i32;
    }
    if outputs.iter().zip(required).any(|((buffer, _), size)| size != 0 && buffer.is_null()) {
        return INVALID;
    }
    let mut header = [0u8; 40];
    unsafe { ptr::copy_nonoverlapping(base, header.as_mut_ptr(), 4) };
    header[2..4].copy_from_slice(&(descriptor.control & !SELF_RELATIVE).to_le_bytes());
    let data = std::array::from_fn::<_, 4, _>(|index| {
        let size = sizes[index];
        if size == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(descriptor.components[index] as *const u8, size) }.to_vec()
        }
    });
    for (index, bytes) in data.iter().enumerate() {
        if bytes.is_empty() {
            continue;
        }
        let buffer = outputs[index + 1].0;
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len()) };
        let pointer = buffer as usize;
        if x86 {
            let field = 4 + index * 4;
            header[field..field + 4].copy_from_slice(&(pointer as u32).to_le_bytes());
        } else {
            let field = 8 + index * 8;
            header[field..field + 8].copy_from_slice(&pointer.to_le_bytes());
        }
    }
    unsafe { ptr::copy_nonoverlapping(header.as_ptr(), outputs[0].0, header_size) };
    0
}

const RM_CONTROL_VALID: u16 = 0x4000;

pub unsafe extern "win64" fn GetSecurityDescriptorRMControl(base: *const u8, rm: *mut u8) -> u32 {
    if base.is_null() || rm.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let flags = unsafe { base.add(2).cast::<u16>().read_unaligned() };
    if flags & RM_CONTROL_VALID == 0 {
        return 13; // ERROR_INVALID_DATA
    }
    unsafe { rm.write(base.add(1).read()) };
    0
}

pub unsafe extern "win64" fn SetSecurityDescriptorRMControl(base: *mut u8, rm: *const u8) -> u32 {
    if base.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let control = unsafe { base.add(2).cast::<u16>() };
    let flags = unsafe { control.read_unaligned() };
    let (value, flags) = if rm.is_null() {
        (0, flags & !RM_CONTROL_VALID)
    } else {
        (unsafe { rm.read() }, flags | RM_CONTROL_VALID)
    };
    unsafe {
        base.add(1).write(value);
        control.write_unaligned(flags);
    }
    0
}

pub unsafe extern "win64" fn GetSecurityDescriptorLength(base: *const u8) -> u32 {
    unsafe { crate::ntdll::RtlLengthSecurityDescriptor(base) }
}

pub unsafe extern "win64" fn SetSecurityDescriptorControl(base: *mut u8, mask: u16, bits: u16) -> i32 {
    let status = unsafe { crate::ntdll::RtlSetControlSecurityDescriptor(base, mask, bits) };
    if status == 0 { 1 } else { fail(crate::ntdll::RtlNtStatusToDosError(status)) }
}

pub unsafe extern "win64" fn MakeSelfRelativeSD(
    base: *const u8, output: *mut u8, size: *mut u32,
) -> i32 {
    let status = unsafe { make_self_relative(base, output, size, false, false) };
    if status == 0 { 1 } else { fail(crate::ntdll::RtlNtStatusToDosError(status)) }
}

pub unsafe extern "win64" fn MakeAbsoluteSD(
    base: *const u8, absolute: *mut u8, absolute_size: *mut u32,
    dacl: *mut u8, dacl_size: *mut u32, sacl: *mut u8, sacl_size: *mut u32,
    owner: *mut u8, owner_size: *mut u32, group: *mut u8, group_size: *mut u32,
) -> i32 {
    let status = unsafe {
        crate::ntdll::RtlSelfRelativeToAbsoluteSD(
            base, absolute, absolute_size, dacl, dacl_size, sacl, sacl_size,
            owner, owner_size, group, group_size,
        )
    };
    if status == 0 { 1 } else { fail(crate::ntdll::RtlNtStatusToDosError(status)) }
}

unsafe fn sid_length(sid: *const u8, available: usize) -> Option<usize> {
    if sid.is_null() || available < 8 {
        return None;
    }
    let [revision, count] = unsafe { sid.cast::<[u8; 2]>().read_unaligned() };
    let length = 8 + 4 * usize::from(count);
    (revision == 1 && count <= 15 && length <= available).then_some(length)
}

pub unsafe fn sid_text(sid: *const u8) -> Option<String> {
    use std::fmt::Write;
    let length = unsafe { sid_length(sid, usize::MAX) }?;
    let bytes = unsafe { std::slice::from_raw_parts(sid, length) };
    let mut authority = [0; 8];
    authority[2..].copy_from_slice(&bytes[2..8]);
    let authority = u64::from_be_bytes(authority);
    let mut text = if authority <= u32::MAX as u64 {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012x}")
    };
    for part in bytes[8..].chunks_exact(4) {
        let _ = write!(text, "-{}", u32::from_le_bytes(part.try_into().unwrap()));
    }
    Some(text)
}

pub fn parse_sid_text(principal: &str) -> Option<Vec<u8>> {
    let principal = match principal {
        "SY" => "S-1-5-18", "BA" => "S-1-5-32-544", "BU" => "S-1-5-32-545",
        "WD" => "S-1-1-0", "AU" => "S-1-5-11", "LS" => "S-1-5-19", "NS" => "S-1-5-20",
        principal => principal,
    };
    let principal = principal.strip_prefix("S-1-").or_else(|| principal.strip_prefix("s-1-"))?;
    let mut fields = principal.split('-');
    fn number(field: &str) -> Option<u64> {
        if let Some(hex) = field.strip_prefix("0x").or_else(|| field.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()
        } else {
            field.parse().ok()
        }
    }
    let authority = number(fields.next()?)?;
    if authority >= 1 << 48 {
        return None;
    }
    let mut result = vec![1, 0];
    result.extend(&authority.to_be_bytes()[2..]);
    for field in fields {
        if result[1] == 15 {
            return None;
        }
        let sub = u32::try_from(number(field)?).ok()?;
        result.extend(sub.to_le_bytes());
        result[1] += 1;
    }
    Some(result)
}

pub unsafe fn sid_conversion_data(input: *const u8, to_text: bool, wide: bool) -> Option<Vec<u8>> {
    if input.is_null() {
        return None;
    }
    if to_text {
        let text = unsafe { sid_text(input) }?;
        Some(if wide {
            text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
        } else {
            let mut bytes = text.into_bytes();
            bytes.push(0);
            bytes
        })
    } else {
        let text = if wide {
            unsafe { mead_rt::wide_to_string(input.cast()) }?
        } else {
            unsafe { std::ffi::CStr::from_ptr(input.cast()) }.to_str().ok()?.to_owned()
        };
        parse_sid_text(&text)
    }
}

unsafe fn convert_sid(input: *const u8, output: *mut usize, to_text: bool, wide: bool) -> i32 {
    if input.is_null() || output.is_null() {
        return fail(87);
    }
    let Some(bytes) = (unsafe { sid_conversion_data(input, to_text, wide) }) else {
        return fail(1337);
    };
    let address = crate::kernel32::LocalAlloc(0, bytes.len());
    if address == 0 {
        return fail(8);
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
        output.write_unaligned(address);
    }
    1
}

pub unsafe extern "win64" fn ConvertSidToStringSidA(input: *const u8, output: *mut usize) -> i32 {
    unsafe { convert_sid(input, output, true, false) }
}

pub unsafe extern "win64" fn ConvertSidToStringSidW(input: *const u8, output: *mut usize) -> i32 {
    unsafe { convert_sid(input, output, true, true) }
}

pub unsafe extern "win64" fn ConvertStringSidToSidA(input: *const u8, output: *mut usize) -> i32 {
    unsafe { convert_sid(input, output, false, false) }
}

pub unsafe extern "win64" fn ConvertStringSidToSidW(input: *const u8, output: *mut usize) -> i32 {
    unsafe { convert_sid(input, output, false, true) }
}

fn well_known_sid(kind: u32) -> Option<Vec<u8>> {
    let name = match kind {
        0 => "S-1-0-0", 1 => "S-1-1-0", 2 => "S-1-2-0",
        3 => "S-1-3-0", 4 => "S-1-3-1", 5 => "S-1-3-2", 6 => "S-1-3-3",
        7 => "S-1-5", 8 => "S-1-5-1", 9 => "S-1-5-2", 10 => "S-1-5-3",
        11 => "S-1-5-4", 12 => "S-1-5-6", 13 => "S-1-5-7", 14 => "S-1-5-8",
        15 => "S-1-5-9", 16 => "S-1-5-10", 17 => "S-1-5-11", 18 => "S-1-5-12",
        19 => "S-1-5-13", 20 => "S-1-5-14", 22 => "S-1-5-18", 23 => "S-1-5-19",
        24 => "S-1-5-20", 25 => "S-1-5-32",
        26..=34 => return parse_sid_text(&format!("S-1-5-32-{}", 544 + kind - 26)),
        35..=37 => return parse_sid_text(&format!("S-1-5-32-{}", 554 + kind - 35)),
        65..=68 => return parse_sid_text(&format!("S-1-16-{}", (kind - 65) * 4096)),
        _ => return None,
    };
    parse_sid_text(name)
}

pub unsafe extern "win64" fn CreateWellKnownSid(
    kind: u32, domain: *const u8, output: *mut u8, size: *mut u32,
) -> i32 {
    if size.is_null() {
        return fail(87);
    }
    let domain_size = if domain.is_null() {
        None
    } else {
        let Some(length) = (unsafe { sid_length(domain, usize::MAX) }) else { return fail(87) };
        Some(length)
    };
    let sid = if let Some(sid) = well_known_sid(kind) {
        sid
    } else if let (38..=50, Some(length @ 8..=64)) = (kind, domain_size) {
        const RID: [u32; 13] = [500, 501, 502, 512, 513, 514, 515, 516, 517, 518, 519, 520, 553];
        let mut sid = unsafe { std::slice::from_raw_parts(domain, length) }.to_vec();
        sid[1] += 1;
        sid.extend(RID[(kind - 38) as usize].to_le_bytes());
        sid
    } else {
        return fail(87);
    };
    let capacity = unsafe { size.read_unaligned() };
    if capacity < sid.len() as u32 {
        unsafe { size.write_unaligned(sid.len() as u32) };
        return fail(122);
    }
    if output.is_null() {
        return fail(87);
    }
    unsafe {
        ptr::copy_nonoverlapping(sid.as_ptr(), output, sid.len());
        size.write_unaligned(sid.len() as u32);
    }
    1
}

pub unsafe extern "win64" fn IsWellKnownSid(sid: *const u8, kind: u32) -> i32 {
    let Some(expected) = well_known_sid(kind) else { return 0 };
    unsafe { EqualSid(sid, expected.as_ptr()) }
}

fn account_domain(sid: &[u8]) -> Option<&[u8]> {
    if sid.len() < 12 || sid[2..8] != [0, 0, 0, 0, 0, 5] {
        return None;
    }
    match u32::from_le_bytes(sid[8..12].try_into().unwrap()) {
        21 => sid.get(8..24),
        32 => Some(&sid[8..12]),
        _ => None,
    }
}

pub unsafe extern "win64" fn GetWindowsAccountDomainSid(
    sid: *const u8, output: *mut u8, size: *mut u32,
) -> i32 {
    let Some(length) = (unsafe { sid_length(sid, usize::MAX) }) else { return fail(1337) };
    if size.is_null() {
        return fail(87);
    }
    let sid = unsafe { std::slice::from_raw_parts(sid, length) };
    let Some(domain) = account_domain(sid).filter(|domain| domain.len() == 16) else {
        return fail(1258); // ERROR_NON_DOMAIN_SID
    };
    let mut bytes = [0u8; 24];
    bytes[..8].copy_from_slice(&sid[..8]);
    bytes[1] = 4;
    bytes[8..].copy_from_slice(domain);
    let capacity = unsafe { size.read_unaligned() };
    unsafe { size.write_unaligned(24) };
    if output.is_null() {
        return fail(87);
    }
    if capacity < 24 {
        return fail(122);
    }
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    1
}

pub unsafe extern "win64" fn EqualDomainSid(
    left: *const u8, right: *const u8, equal: *mut i32,
) -> i32 {
    let lengths = unsafe { sid_length(left, usize::MAX).zip(sid_length(right, usize::MAX)) };
    let Some((left_size, right_size)) = lengths else { return fail(1337) };
    if equal.is_null() {
        return fail(87);
    }
    let left = unsafe { std::slice::from_raw_parts(left, left_size) };
    let right = unsafe { std::slice::from_raw_parts(right, right_size) };
    let Some((left_domain, right_domain)) = account_domain(left).zip(account_domain(right)) else {
        return fail(1258);
    };
    let same = if left_domain.len() == 4 && right_domain.len() == 4 {
        left == right
    } else {
        left_domain == right_domain
    };
    unsafe { equal.write_unaligned(i32::from(same)) };
    mead_rt::set_guest_last_error(0);
    1
}

pub unsafe extern "win64" fn IsValidSid(sid: *const u8) -> i32 {
    i32::from(unsafe { sid_length(sid, usize::MAX) }.is_some())
}

pub unsafe extern "win64" fn GetLengthSid(sid: *const u8) -> u32 {
    unsafe { sid_length(sid, usize::MAX) }.unwrap_or(0) as u32
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct Account {
    sid: &'static [u8],
    name: &'static str,
    domain: &'static str,
    kind: u32,
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn local_account_system(system: Option<&str>) -> bool {
    let system = system.unwrap_or("").trim_start_matches('\\');
    system.is_empty() || system == "." || system.eq_ignore_ascii_case("MEAD")
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

pub unsafe extern "win64" fn SetSecurityDescriptorOwner(
    base: *mut u8, component: usize, defaulted: i32,
) -> i32 {
    let status = unsafe {
        crate::ntdll::set_security_descriptor_component(base, true, component, defaulted != 0, 0, false)
    };
    if status == 0 { 1 } else { fail(crate::ntdll::RtlNtStatusToDosError(status)) }
}

pub unsafe extern "win64" fn SetSecurityDescriptorGroup(
    base: *mut u8, component: usize, defaulted: i32,
) -> i32 {
    let status = unsafe {
        crate::ntdll::set_security_descriptor_component(base, true, component, defaulted != 0, 1, false)
    };
    if status == 0 { 1 } else { fail(crate::ntdll::RtlNtStatusToDosError(status)) }
}

pub unsafe extern "win64" fn SetSecurityDescriptorSacl(
    base: *mut u8, present: i32, component: usize, defaulted: i32,
) -> i32 {
    let status = unsafe {
        crate::ntdll::set_security_descriptor_component(base, present != 0, component, defaulted != 0, 2, false)
    };
    if status == 0 { 1 } else { fail(crate::ntdll::RtlNtStatusToDosError(status)) }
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
    match unsafe { query_acl_information(acl, output, size, class) } {
        Ok(()) => 1,
        Err(error) => fail(error),
    }
}

pub(crate) unsafe fn query_acl_information(
    acl: *const u8, output: *mut u8, size: u32, class: u32,
) -> Result<(), u32> {
    let required = match class {
        1 => 4,
        2 => 12,
        _ => return Err(87),
    };
    if output.is_null() || size < required {
        return Err(122);
    }
    let Some((count, used, total)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return Err(1336);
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
    Ok(())
}

pub unsafe extern "win64" fn GetAce(acl: *const u8, index: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return fail(87);
    }
    match unsafe { acl_ace(acl, index) } {
        Ok(ace) => {
            unsafe { ptr::write_unaligned(output, ace as usize) };
            1
        }
        Err(error) => fail(error),
    }
}

pub(crate) unsafe fn acl_ace(acl: *const u8, index: u32) -> Result<*const u8, u32> {
    let Some((count, _, _)) = (unsafe { acl_extent(acl, usize::MAX) }) else {
        return Err(1336);
    };
    if index >= u32::from(count) {
        return Err(87);
    }
    let mut ace = unsafe { acl.add(8) };
    for _ in 0..index {
        let bytes = unsafe { ace.add(2).cast::<u16>().read_unaligned() };
        ace = unsafe { ace.add(usize::from(bytes)) };
    }
    Ok(ace)
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

#[cfg(all(test, target_os = "linux"))]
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
