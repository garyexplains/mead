//! COM initialization, GUID helpers, and supported object factories.

use mead_rt as rt;
pub(crate) mod automation;
#[cfg(target_os = "linux")]
pub(crate) mod automation_array;
#[cfg(target_os = "linux")]
pub(crate) mod file_dialog;

static COM_STATE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub extern "win64" fn CoInitialize(reserved: *mut u8) -> i32 {
    CoInitializeEx(reserved, 2) // COINIT_APARTMENTTHREADED
}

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

unsafe extern "win64" fn com_query_interface(
    this: usize,
    riid: *const u8,
    ppv: *mut usize,
) -> i32 {
    let iid = format_guid_raw(riid);
    rt::log(format_args!(
        "VDS!QueryInterface(this=0x{this:X}, IID={iid}) -> S_OK"
    ));
    if ppv.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    ppv.write(this);
    0 // S_OK
}

extern "win64" fn com_add_ref(_this: usize) -> u32 {
    2
}

extern "win64" fn com_release(_this: usize) -> u32 {
    1
}

unsafe extern "win64" fn vds_enum_next(
    _this: usize,
    _celt: u32,
    pp_object_array: *mut usize,
    pc_fetched: *mut u32,
) -> i32 {
    if !pp_object_array.is_null() {
        pp_object_array.write(0);
    }
    if !pc_fetched.is_null() {
        pc_fetched.write(0);
    }
    1 // S_FALSE (0 objects returned: diskless runtime)
}

extern "win64" fn vds_enum_skip(_this: usize, _celt: u32) -> i32 {
    1 // S_FALSE
}

extern "win64" fn vds_enum_reset(_this: usize) -> i32 {
    0 // S_OK
}

unsafe extern "win64" fn vds_enum_clone(this: usize, pp_enum: *mut usize) -> i32 {
    if !pp_enum.is_null() {
        pp_enum.write(this);
    }
    0 // S_OK
}

fn vds_empty_enum_object() -> usize {
    static ENUM_OBJ: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *ENUM_OBJ.get_or_init(|| {
        let vtbl = rt::arena().alloc_usize_array(8);
        unsafe {
            vtbl.add(0).write(com_query_interface as *const () as usize);
            vtbl.add(1).write(com_add_ref as *const () as usize);
            vtbl.add(2).write(com_release as *const () as usize);
            vtbl.add(3).write(vds_enum_next as *const () as usize);
            vtbl.add(4).write(vds_enum_skip as *const () as usize);
            vtbl.add(5).write(vds_enum_reset as *const () as usize);
            vtbl.add(6).write(vds_enum_clone as *const () as usize);
        }
        rt::arena().alloc_usize(vtbl as usize) as usize
    })
}

extern "win64" fn vds_service_ok(_this: usize) -> i32 {
    0 // S_OK
}

unsafe extern "win64" fn vds_service_get_properties(_this: usize, props: *mut u8) -> i32 {
    if !props.is_null() {
        // VDS_SERVICE_PROP (16 bytes on x64): LPWSTR pwszVersion, ULONG ulFlags
        let ver: Vec<u16> = "10.0.26100.1".encode_utf16().collect();
        let ver_ptr = rt::arena().alloc_utf16(&ver) as usize;
        props.cast::<usize>().write_unaligned(ver_ptr);
        props.add(8).cast::<u32>().write_unaligned(0);
    }
    0 // S_OK
}

unsafe extern "win64" fn vds_service_query_providers(
    _this: usize,
    masks: u32,
    pp_enum: *mut usize,
) -> i32 {
    rt::log(format_args!(
        "IVdsService::QueryProviders(masks=0x{masks:X}) -> empty enumerator"
    ));
    if !pp_enum.is_null() {
        pp_enum.write(vds_empty_enum_object());
    }
    0 // S_OK
}

unsafe extern "win64" fn vds_service_query_disks(_this: usize, pp_enum: *mut usize) -> i32 {
    if !pp_enum.is_null() {
        pp_enum.write(vds_empty_enum_object());
    }
    0 // S_OK
}

unsafe extern "win64" fn vds_service_get_object(
    _this: usize,
    _obj_id: *const u8,
    _obj_type: u32,
    pp_unk: *mut usize,
) -> i32 {
    if !pp_unk.is_null() {
        pp_unk.write(0);
    }
    0x8004_2405u32 as i32 // VDS_E_OBJECT_NOT_FOUND
}

unsafe extern "win64" fn vds_service_query_drive_letters(
    _this: usize,
    _first: u16,
    count: u32,
    arr: *mut u8,
) -> i32 {
    if !arr.is_null() && count > 0 {
        // VDS_DRIVE_LETTER_PROP is 24 bytes on x64
        std::ptr::write_bytes(arr, 0, (count as usize) * 24);
    }
    0 // S_OK
}

unsafe extern "win64" fn vds_service_query_fs_types(
    _this: usize,
    pp_props: *mut usize,
    p_count: *mut i32,
) -> i32 {
    if !pp_props.is_null() {
        pp_props.write(0);
    }
    if !p_count.is_null() {
        p_count.write(0);
    }
    0 // S_OK
}

unsafe extern "win64" fn vds_service_advise(
    _this: usize,
    _sink: usize,
    cookie: *mut u32,
) -> i32 {
    if !cookie.is_null() {
        cookie.write(1);
    }
    0 // S_OK
}

extern "win64" fn vds_service_u32_ok(_this: usize, _arg: u32) -> i32 {
    0 // S_OK
}

fn vds_service_object() -> usize {
    static SERVICE_OBJ: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SERVICE_OBJ.get_or_init(|| {
        let vtbl = rt::arena().alloc_usize_array(32);
        unsafe {
            vtbl.add(0).write(com_query_interface as *const () as usize);
            vtbl.add(1).write(com_add_ref as *const () as usize);
            vtbl.add(2).write(com_release as *const () as usize);
            vtbl.add(3).write(vds_service_ok as *const () as usize); // IsServiceReady
            vtbl.add(4).write(vds_service_ok as *const () as usize); // WaitForServiceReady
            vtbl.add(5)
                .write(vds_service_get_properties as *const () as usize); // GetProperties
            vtbl.add(6)
                .write(vds_service_query_providers as *const () as usize); // QueryProviders
            vtbl.add(7)
                .write(vds_service_query_disks as *const () as usize); // QueryMaskedDisks
            vtbl.add(8)
                .write(vds_service_query_disks as *const () as usize); // QueryUnallocatedDisks
            vtbl.add(9)
                .write(vds_service_get_object as *const () as usize); // GetObject
            vtbl.add(10)
                .write(vds_service_query_drive_letters as *const () as usize); // QueryDriveLetters
            vtbl.add(11)
                .write(vds_service_query_fs_types as *const () as usize); // QueryFileSystemTypes
            vtbl.add(12).write(vds_service_ok as *const () as usize); // Reenumerate
            vtbl.add(13).write(vds_service_ok as *const () as usize); // Refresh
            vtbl.add(14).write(vds_service_ok as *const () as usize); // CleanupObsoleteMountPoints
            vtbl.add(15).write(vds_service_advise as *const () as usize); // Advise
            vtbl.add(16).write(vds_service_u32_ok as *const () as usize); // Unadvise
            vtbl.add(17).write(vds_service_ok as *const () as usize); // Reboot
            vtbl.add(18).write(vds_service_u32_ok as *const () as usize); // SetFlags
            vtbl.add(19).write(vds_service_u32_ok as *const () as usize); // ClearFlags
            for slot in 20..32 {
                vtbl.add(slot).write(vds_service_ok as *const () as usize);
            }
        }
        rt::arena().alloc_usize(vtbl as usize) as usize
    })
}

unsafe extern "win64" fn vds_loader_load_service(
    _this: usize,
    machine_name: *const u16,
    pp_service: *mut usize,
) -> i32 {
    let machine = rt::wide_to_string(machine_name).unwrap_or_default();
    rt::log(format_args!(
        "IVdsServiceLoader::LoadService(machine={machine:?}) -> S_OK (diskless IVdsService)"
    ));
    if pp_service.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    pp_service.write(vds_service_object());
    0 // S_OK
}

fn vds_loader_object() -> usize {
    static LOADER_OBJ: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LOADER_OBJ.get_or_init(|| {
        let vtbl = rt::arena().alloc_usize_array(8);
        unsafe {
            vtbl.add(0).write(com_query_interface as *const () as usize);
            vtbl.add(1).write(com_add_ref as *const () as usize);
            vtbl.add(2).write(com_release as *const () as usize);
            vtbl.add(3)
                .write(vds_loader_load_service as *const () as usize);
            for slot in 4..8 {
                vtbl.add(slot).write(vds_service_ok as *const () as usize);
            }
        }
        rt::arena().alloc_usize(vtbl as usize) as usize
    })
}

/// `CoCreateInstance` — return our diskless `IVdsServiceLoader` COM object
/// for `CLSID_VdsLoader` (`61ED389C-65D5-2847-AEEE-C80952F0ECDE` in raw bytes),
/// or `E_NOINTERFACE` for unimplemented COM classes.
pub unsafe extern "win64" fn CoCreateInstance(
    _clsid: *const u8,
    _outer: *const u8,
    _context: u32,
    _iid: *const u8,
    out: *mut u8,
) -> i32 {
    let clsid = unsafe { format_guid_raw(_clsid) };
    #[cfg(target_os = "linux")]
    if let Some(status) = unsafe { file_dialog::create(&clsid, _iid, _outer, out.cast()) } {
        return status;
    }
    let iid = unsafe { format_guid_raw(_iid) };
    // CLSID_VdsLoader {9C38ED61-D565-4728-AEEE-C80952F0ECDE} in little-endian memory order:
    if clsid == "61ED389C65D52847AEEEC80952F0ECDE" && !out.is_null() {
        let obj = vds_loader_object();
        out.cast::<usize>().write_unaligned(obj);
        rt::log(format_args!(
            "CoCreateInstance(CLSID_VdsLoader, context=0x{_context:X}, IID={iid}) -> S_OK (0x{obj:X})"
        ));
        return 0; // S_OK
    }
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

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CLSIDFromProgID(prog_id: *const u16, clsid: *mut [u8; 16]) -> i32 {
    const INVALID_CLASS_STRING: i32 = 0x8004_01f3u32 as i32;
    let Some(prog_id) = (unsafe { rt::wide_to_string(prog_id) }) else {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    };
    if clsid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    if prog_id.is_empty() || prog_id.contains(['\\', '/']) {
        return INVALID_CLASS_STRING;
    }
    for hive in [r"HKCU\Software\Classes", "HKCR", r"HKLM\Software\Classes"] {
        let key = format!(r"{hive}\{prog_id}\CLSID");
        if let Ok(Some(value)) = crate::advapi32::installer_registry_string(&key, "") {
            if let Some(guid) = parse_com_guid(&value) {
                unsafe { clsid.write_unaligned(guid) };
                return 0;
            }
        }
    }
    let builtin = match prog_id.to_ascii_lowercase().as_str() {
        "msxml2.domdocument" | "msxml2.domdocument.3.0" => Some(0x21e21ff80000b989_11d3c551f5078f32u128),
        _ => None,
    };
    if let Some(id) = builtin {
        unsafe { clsid.write_unaligned(id.to_le_bytes()) };
        return 0;
    }
    rt::log(format_args!("CLSIDFromProgID({prog_id:?}) -> CO_E_CLASSSTRING"));
    INVALID_CLASS_STRING
}

fn parse_com_guid(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}'
        || ![9, 14, 19, 24].into_iter().all(|i| bytes[i] == b'-')
    {
        return None;
    }
    let mut guid = parse_guid_from_wide(&text.encode_utf16().collect::<Vec<_>>())?;
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    Some(guid)
}

pub unsafe extern "win64" fn IIDFromString(text: *const u16, guid: *mut [u8; 16]) -> i32 {
    if guid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let value = unsafe { rt::wide_to_string(text) };
    if value.as_ref().is_some_and(|value| value.encode_utf16().count() != 38) {
        return 0x8007_0057u32 as i32;
    }
    let Some(parsed) = value.as_deref().map_or(Some([0; 16]), parse_com_guid) else {
        return 0x8004_01f4u32 as i32; // CO_E_IIDSTRING
    };
    unsafe { guid.write_unaligned(parsed) };
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CLSIDFromString(text: *const u16, guid: *mut [u8; 16]) -> i32 {
    if text.is_null() {
        return unsafe { IIDFromString(text, guid) };
    }
    if unsafe { text.read_unaligned() } == b'{' as u16 {
        let status = unsafe { IIDFromString(text, guid) };
        return if status == 0 || guid.is_null() { status } else { 0x8004_01f3u32 as i32 };
    }
    unsafe { CLSIDFromProgID(text, guid) }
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
        g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    );
    for (index, unit) in text.encode_utf16().chain([0]).enumerate() {
        unsafe { buffer.add(index).write_unaligned(unit) };
    }
    39
}

pub unsafe extern "win64" fn StringFromCLSID(guid: *const u8, output: *mut *mut u16) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { output.write_unaligned(std::ptr::null_mut()) };
    if guid.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let buffer = CoTaskMemAlloc(39 * 2) as *mut u16;
    if buffer.is_null() {
        return 0x8007_000eu32 as i32;
    }
    unsafe {
        StringFromGUID2(guid, buffer, 39);
        output.write_unaligned(buffer);
    }
    0
}

pub extern "win64" fn CoTaskMemFree(pointer: *mut u8) {
    rt::arena().forget_tracked(pointer as usize);
}

pub extern "win64" fn CoTaskMemRealloc(pointer: usize, bytes: usize) -> usize {
    if pointer == 0 {
        return CoTaskMemAlloc(bytes);
    }
    if bytes == 0 {
        CoTaskMemFree(pointer as *mut u8);
        return 0;
    }
    if rt::arena().tracked_size(pointer).is_none() {
        return 0;
    }
    crate::kernel32::HeapReAlloc(crate::kernel32::GetProcessHeap(), 0, pointer, bytes)
}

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

pub extern "win64" fn CoTaskMemAlloc(bytes: usize) -> usize {
    if bytes == 0 {
        return 0;
    }
    mead_rt::arena().alloc_tracked(bytes, 16) as usize
}

pub unsafe extern "win64" fn CoCreateFreeThreadedMarshaler(
    _unk_outer: usize,
    ppunk_marshal: *mut usize,
) -> i32 {
    if !ppunk_marshal.is_null() {
        ppunk_marshal.write(0);
    }
    0 // S_OK
}

pub extern "win64" fn CoWaitForMultipleHandles(
    _flags: u32,
    _timeout: u32,
    _c_handles: u32,
    _handles: *const usize,
    _lpdw_index: *mut u32,
) -> i32 {
    0
}

pub extern "win64" fn PropVariantClear(_pvar: *mut u8) -> i32 {
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HStringHeader {
    flags: u32,
    length: u32,
    reserved: [u32; 2],
    data: *const u16,
}

#[repr(C)]
struct OwnedHString {
    header: HStringHeader,
    _data: Box<[u16]>,
}

const HSTRING_REFERENCE: u32 = 1;

pub unsafe extern "win64" fn WindowsCreateString(
    source_string: *const u16,
    length: u32,
    string: *mut usize,
) -> i32 {
    if string.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { string.write_unaligned(0) };
    if length == 0 {
        return 0;
    }
    if source_string.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    let units = unsafe { std::slice::from_raw_parts(source_string, length as usize) };
    let data: Box<[u16]> = units.iter().copied().chain(std::iter::once(0)).collect();
    let owned = Box::new(OwnedHString {
        header: HStringHeader { flags: 0, length, reserved: [0; 2], data: data.as_ptr() },
        _data: data,
    });
    unsafe { string.write_unaligned(Box::into_raw(owned) as usize) };
    0
}

pub unsafe extern "win64" fn WindowsCreateStringReference(
    source_string: *const u16,
    length: u32,
    header: *mut u8,
    string: *mut usize,
) -> i32 {
    if string.is_null() || header.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { string.write_unaligned(0) };
    if length == 0 {
        return 0;
    }
    if source_string.is_null() {
        return 0x8000_4003u32 as i32;
    }
    if unsafe { source_string.add(length as usize).read_unaligned() } != 0 {
        return 0x8007_0057u32 as i32;
    }
    unsafe {
        header.cast::<HStringHeader>().write_unaligned(HStringHeader {
            flags: HSTRING_REFERENCE,
            length,
            reserved: [0; 2],
            data: source_string,
        });
        string.write_unaligned(header as usize);
    }
    0
}

pub unsafe extern "win64" fn WindowsDeleteString(string: usize) -> i32 {
    if string != 0 {
        let header = unsafe { (string as *const HStringHeader).read_unaligned() };
        if header.flags & HSTRING_REFERENCE == 0 {
            drop(unsafe { Box::from_raw(string as *mut OwnedHString) });
        }
    }
    0
}

pub unsafe extern "win64" fn WindowsGetStringRawBuffer(
    string: usize,
    length: *mut u32,
) -> *const u16 {
    static EMPTY: [u16; 1] = [0];
    let (data, size) = if string == 0 {
        (EMPTY.as_ptr(), 0)
    } else {
        let header = unsafe { (string as *const HStringHeader).read_unaligned() };
        (header.data, header.length)
    };
    if !length.is_null() {
        unsafe { length.write_unaligned(size) };
    }
    data
}

#[cfg(target_os = "linux")]
mod ui_settings;

pub unsafe extern "win64" fn RoGetActivationFactory(
    _activatable_class_id: usize,
    _iid: *const u8,
    factory: *mut usize,
) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let mut length = 0;
        let data = unsafe { WindowsGetStringRawBuffer(_activatable_class_id, &mut length) };
        let name = unsafe { std::slice::from_raw_parts(data, length as usize) };
        if ui_settings::is_class(name) {
            return unsafe { ui_settings::get_factory(_iid, factory) };
        }
    }
    if !factory.is_null() {
        factory.write(0);
    }
    0x8004_0154u32 as i32 // REGDB_E_CLASSNOTREG (triggers classic Win32 fallback in Notepad)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RoActivateInstance(class_id: usize, instance: *mut usize) -> i32 {
    if instance.is_null() {
        return 0x8007_0057u32 as i32;
    }
    unsafe { instance.write_unaligned(0) };
    let mut length = 0;
    let data = unsafe { WindowsGetStringRawBuffer(class_id, &mut length) };
    let name = unsafe { std::slice::from_raw_parts(data, length as usize) };
    if ui_settings::is_class(name) {
        return unsafe { ui_settings::activate(0, instance) };
    }
    0x8004_0154u32 as i32 // REGDB_E_CLASSNOTREG
}

pub extern "win64" fn SetRestrictedErrorInfo(_err: usize) -> i32 {
    0
}

pub extern "win64" fn RoInitialize(_multithreaded: u32) -> i32 {
    0 // S_OK
}

pub extern "win64" fn RoUninitialize() {}

pub unsafe extern "win64" fn RoGetMatchingRestrictedErrorInfo(
    _hr: i32,
    pp_restricted: *mut usize,
) -> i32 {
    if !pp_restricted.is_null() {
        pp_restricted.write(0);
    }
    0x8000_4005u32 as i32
}

pub extern "win64" fn DelayLoadFailureHook(_dll_name: *const u8, _proc_name: *const u8) -> usize {
    0
}

pub unsafe extern "win64" fn PSGetPropertyDescriptionListFromString(
    _prop_list: *const u16,
    _riid: *const u8,
    ppv: *mut usize,
) -> i32 {
    if !ppv.is_null() {
        ppv.write(0);
    }
    0x8000_4002u32 as i32
}

pub unsafe extern "win64" fn PropVariantToStringVectorAlloc(
    _propvar: *const u8,
    pprgsz: *mut usize,
    pc_elem: *mut u32,
) -> i32 {
    if !pprgsz.is_null() {
        pprgsz.write(0);
    }
    if !pc_elem.is_null() {
        pc_elem.write(0);
    }
    0x8000_4005u32 as i32
}

pub extern "win64" fn OpenPrinterW(
    _printer_name: *mut u16,
    _ph_printer: *mut usize,
    _default: *const u8,
) -> i32 {
    0
}

pub extern "win64" fn GetPrinterDriverW(
    _hprinter: usize,
    _env: *mut u16,
    _level: u32,
    _driver_info: *mut u8,
    _cb_buf: u32,
    _pcb_needed: *mut u32,
) -> i32 {
    0
}

pub extern "win64" fn ClosePrinter(_hprinter: usize) -> i32 {
    1
}

pub unsafe extern "win64" fn FindMimeFromData(
    _pbc: usize,
    _url: *const u16,
    _buffer: *const u8,
    _size: u32,
    _mime_proposed: *const u16,
    _mime_flags: u32,
    ppwz_mime_out: *mut *mut u16,
    _reserved: u32,
) -> i32 {
    if !ppwz_mime_out.is_null() {
        ppwz_mime_out.write(std::ptr::null_mut());
    }
    0x8000_4005u32 as i32
}


#[cfg(target_os = "linux")]
pub extern "win64" fn OleInitialize(reserved: *mut u8) -> i32 {
    CoInitializeEx(reserved, 2)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn OleUninitialize() {
    CoUninitialize();
}

#[cfg(target_os = "linux")]
static DROP_TARGETS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<usize, usize>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(target_os = "linux")]
unsafe fn drop_target_ref(target: usize, method: usize) {
    let vtable = unsafe { (target as *const *const usize).read() };
    let callback: unsafe extern "win64" fn(usize) -> u32 = unsafe { std::mem::transmute(vtable.add(method).read()) };
    unsafe { callback(target) };
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RegisterDragDrop(window: usize, target: usize) -> i32 {
    if crate::user32::IsWindow(window) == 0 { return 0x8004_0102u32 as i32; }
    if target == 0 { return 0x8007_0057u32 as i32; }
    let mut targets = DROP_TARGETS.lock().unwrap();
    if targets.contains_key(&window) { return 0x8004_0101u32 as i32; }
    targets.insert(window, target);
    drop(targets);
    unsafe { drop_target_ref(target, 1) };
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn RevokeDragDrop(window: usize) -> i32 {
    let target = DROP_TARGETS.lock().unwrap().remove(&window);
    let Some(target) = target else { return 0x8004_0100u32 as i32; };
    unsafe { drop_target_ref(target, 2) };
    0
}
