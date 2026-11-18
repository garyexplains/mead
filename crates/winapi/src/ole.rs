//! COM plumbing needed by `diskpart.exe` — init lifecycle + GUID helpers.
//! `CoCreateInstance` returns `E_NOINTERFACE` for now; the guest's failure
//! handling treats that as "feature unavailable".

use mead_rt as rt;

static COM_STATE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub extern "win64" fn CoInitializeEx(_reserved: *mut u8, co_init: u32) -> i32 {
    use std::sync::atomic::Ordering;
    let prev = COM_STATE.fetch_add(1, Ordering::SeqCst);
    rt::log(format_args!("CoInitializeEx(apartment=0x{co_init:X})"));
    if prev == 0 {
        rt::log(format_args!("CoInitializeEx -> S_OK"));
        0 // S_OK (first init)
    } else {
        rt::log(format_args!("CoInitializeEx -> S_FALSE"));
        1 // S_FALSE (already initialized)
    }
}

pub extern "win64" fn CoUninitialize() {
    use std::sync::atomic::Ordering;
    COM_STATE.fetch_sub(1, Ordering::SeqCst);
}

/// `S_OK` — claiming success for a process-level layer with no meaning here.
pub extern "win64" fn CoInitializeSecurity(
    _descriptor: *const u8,
    _authn: u32,
    _list: *const u8,
    _reserved: *const u8,
    _level: u32,
    _imp: u32,
    _caps: u32,
    _caps2: u32,
    _reserved3: *mut u8,
) -> i32 {
    rt::log(format_args!("CoInitializeSecurity -> S_OK (stub)"));
    0
}

/// No COM classes implemented; the guest should degrade gracefully.
pub unsafe extern "win64" fn CoCreateInstance(
    _clsid: *const u8,
    _outer: *const u8,
    _context: u32,
    _iid: *const u8,
    _out: *mut u8,
) -> i32 {
    let clsid = unsafe { format_guid_raw(_clsid) };
    let iid = unsafe { format_guid_raw(_iid) };
    rt::log(format_args!(
        "CoCreateInstance(CLSID={clsid}, context=0x{_context:X}, IID={iid}) -> E_NOINTERFACE"
    ));
    rt::set_guest_last_error(0x80004002);
    0x80004002u32 as i32 // E_NOINTERFACE
}

unsafe fn format_guid_raw(guid: *const u8) -> String {
    if guid.is_null() {
        return "<null>".to_string();
    }
    let bytes = std::slice::from_raw_parts(guid, 16);
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// Generate a GUID in-process (random-ish, uniqueness over perfection).
pub unsafe extern "win64" fn CoCreateGuid(guid: *mut u8) -> i32 {
    if guid.is_null() {
        return 0x80070057u32 as i32; // E_POINTER
    }
    fill_pseudo_guid(unsafe { std::slice::from_raw_parts_mut(guid, 16) });
    0 // S_OK
}

/// `StringFromGUID2`: wide form `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` into
/// a guest buffer of `count` wchars. Returns chars written (with NUL).
pub unsafe extern "win64" fn StringFromGUID2(guid: *const u8, buffer: *mut u16, count: i32) -> i32 {
    if guid.is_null() || buffer.is_null() || count < 39 {
        return 0;
    }
    let g = unsafe { std::slice::from_raw_parts(guid, 16) };
    let text = format!(
        "{{{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    );
    let wide: Vec<u16> = text.encode_utf16().collect();
    if wide.len() + 1 > count as usize {
        return 0;
    }
    unsafe {
        for (i, v) in wide.iter().enumerate() {
            buffer.add(i).write(*v);
        }
        buffer.add(wide.len()).write(0);
    }
    (wide.len() + 1) as i32
}

/// Nothing owns arena memory here; a no-op for now.
pub extern "win64" fn CoTaskMemFree(_ptr: *mut u8) {}

mod pseudo_guid {
    use std::sync::atomic::AtomicU64;

    /// xorshift64* counter seeded with time+pid: GUID uniqueness for the
    /// lifetime of one mead process (no security claims).
    pub static STATE: AtomicU64 = AtomicU64::new(0);

    pub fn next() -> u64 {
        use std::sync::atomic::Ordering;
        let mut x = STATE.load(Ordering::SeqCst);
        if x == 0 {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x5DEECE66D)
                ^ (std::process::id() as u64) << 32
                ^ 0x9E3779B97F4A7C15;
            x = seed | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        STATE.store(x, Ordering::SeqCst);
        x
    }
}

/// Fill a 16-byte GUID with pseudo-random bits (version 4 style nibbles).
pub fn fill_pseudo_guid(out: &mut [u8]) {
    let mut i = 0;
    while i < out.len() {
        let batch = pseudo_guid::next();
        let bytes = batch.to_le_bytes();
        let take = (out.len() - i).min(8);
        out[i..i + take].copy_from_slice(&bytes[..take]);
        i += take;
    }
    // Version/variant bits for visual plausibility.
    out[7] = (out[7] & 0x0F) | 0x40;
    out[8] = (out[8] & 0x3F) | 0x80;
}

/// Parse a wide GUID string of canonical form (braces optional).
pub fn parse_guid_from_wide(wide16: &[u16]) -> Option<[u8; 16]> {
    let text = String::from_utf16_lossy(wide16);
    let trimmed = text.trim_matches(|c| c == '{' || c == '}');
    let mut hex: Vec<u8> = Vec::with_capacity(32);
    for chunk in trimmed.split('-') {
        if chunk.len() % 2 != 0 {
            return None;
        }
        for pair in chunk.as_bytes().chunks(2) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair.get(1).map(|b| *b as char).unwrap_or('0')).to_digit(16)?;
            hex.push((hi * 16 + lo) as u8);
        }
    }
    if hex.len() != 16 {
        return None;
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&hex);
    Some(guid)
}
