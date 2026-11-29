//! Process-local ETW provider registration and opt-in event logging.

use std::{
    cell::Cell,
    collections::HashMap,
    ptr,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const INVALID_PARAMETER: u32 = 87;
const INVALID_HANDLE: u32 = 6;
const NOT_SUPPORTED: u32 = 50;
const ARITHMETIC_OVERFLOW: u32 = 534;
const MAX_DATA: usize = 65536 - 80;
const LOCAL_TRACE_SESSION: u64 = 1;
const INPRIVATE: u32 = 2;

struct Provider {
    id: [u8; 16],
    traits: Vec<u8>,
    typed_descriptors: bool,
    module: Option<String>,
    binary_tracking: bool,
}

static NEXT: AtomicU64 = AtomicU64::new(1);
static PROVIDERS: LazyLock<Mutex<HashMap<u64, Provider>>> = LazyLock::new(Default::default);
static TRACE: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("MEAD_TRACE_ETW").is_some_and(|value| value == "1"));

thread_local! {
    static ACTIVITY_ID: Cell<[u8; 16]> = const { Cell::new([0; 16]) };
}

pub unsafe extern "win64" fn EventActivityIdControl(operation: u32, activity: *mut u8) -> u32 {
    if activity.is_null() || !(1..=5).contains(&operation) {
        return INVALID_PARAMETER;
    }
    let activity = activity.cast::<[u8; 16]>();
    let mut created = [0; 16];
    if matches!(operation, 3 | 5) {
        if unsafe { crate::prng::ProcessPrng(created.as_mut_ptr(), created.len()) } == 0 {
            return 31; // ERROR_GEN_FAILURE
        }
        created[7] = (created[7] & 0x0f) | 0x40;
        created[8] = (created[8] & 0x3f) | 0x80;
    }
    ACTIVITY_ID.with(|current| unsafe {
        match operation {
            1 => activity.write_unaligned(current.get()),
            2 => current.set(activity.read_unaligned()),
            3 => activity.write_unaligned(created),
            4 => {
                let previous = current.replace(activity.read_unaligned());
                activity.write_unaligned(previous);
            }
            5 => {
                let previous = current.replace(created);
                activity.write_unaligned(previous);
            }
            _ => unreachable!(),
        }
    });
    0
}

pub fn local_etw_trace_enabled() -> bool {
    cfg!(debug_assertions) && *TRACE
}

pub unsafe extern "win64" fn EventRegister(
    id: *const u8,
    callback: usize,
    context: usize,
    output: *mut u64,
) -> u32 {
    let module = crate::kernel32::find_guest_dll_by_address(callback)
        .and_then(crate::kernel32::get_guest_dll_path)
        .map(|path| {
            #[cfg(target_os = "linux")]
            if let Some(guest) = crate::storage::dos_path(std::path::Path::new(&path)) {
                return guest;
            }
            path
        });
    let status = unsafe { register_etw_provider(id, output, module) };
    if status == 0 && callback != 0 && local_etw_trace_enabled() {
        let enable: unsafe extern "win64" fn(*const u8, u32, u8, u64, u64, *const u8, usize) =
            unsafe { std::mem::transmute(callback) };
        let source = [0u8; 16]; // An already-enabled provider has no controller source ID.
        unsafe { enable(source.as_ptr(), 1, 0, 0, 0, ptr::null(), context) };
    }
    status
}

pub unsafe fn register_etw_provider(
    id: *const u8,
    output: *mut u64,
    module: Option<String>,
) -> u32 {
    if output.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe { output.write_unaligned(0) };
    if id.is_null() {
        return INVALID_PARAMETER;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    let id = unsafe { id.cast::<[u8; 16]>().read_unaligned() };
    PROVIDERS.lock().unwrap().insert(
        handle,
        Provider {
            id,
            traits: Vec::new(),
            typed_descriptors: false,
            module: module.or_else(|| mead_rt::guest_args().into_iter().next()),
            binary_tracking: false,
        },
    );
    unsafe { output.write_unaligned(handle) };
    0
}

pub extern "win64" fn EventUnregister(handle: u64) -> u32 {
    if PROVIDERS.lock().unwrap().remove(&handle).is_some() {
        0
    } else {
        INVALID_HANDLE
    }
}

pub unsafe extern "win64" fn EventSetInformation(
    handle: u64,
    class: u32,
    buffer: *const u8,
    length: u32,
) -> u32 {
    let mut providers = PROVIDERS.lock().unwrap();
    let Some(provider) = providers.get_mut(&handle) else {
        return INVALID_PARAMETER;
    };
    if buffer.is_null() && length != 0 {
        return INVALID_PARAMETER;
    }
    match class {
        0 if length == 0 => provider.binary_tracking = true,
        0 => return INVALID_PARAMETER,
        2 => {
            if !(3..=u16::MAX as u32).contains(&length) {
                return INVALID_PARAMETER;
            }
            let traits = unsafe { std::slice::from_raw_parts(buffer, length as usize) };
            if usize::from(u16::from_le_bytes([traits[0], traits[1]])) != traits.len()
                || !traits[2..].contains(&0)
            {
                return INVALID_PARAMETER;
            }
            provider.traits = traits.to_vec();
            provider.typed_descriptors = true;
        }
        3 if length == 1 => provider.typed_descriptors = unsafe { buffer.read() } != 0,
        3 => return INVALID_PARAMETER,
        _ => return NOT_SUPPORTED,
    }
    0
}

pub extern "win64" fn EventProviderEnabled(handle: u64, _level: u8, _keyword: u64) -> u8 {
    u8::from(local_etw_trace_enabled() && PROVIDERS.lock().unwrap().contains_key(&handle))
}

pub extern "win64" fn EventEnabled(handle: u64, descriptor: *const u8) -> u8 {
    if descriptor.is_null() {
        0
    } else {
        EventProviderEnabled(handle, 0, 0)
    }
}

pub unsafe extern "win64" fn EventWrite(
    handle: u64,
    descriptor: *const u8,
    count: u32,
    data: *const u8,
) -> u32 {
    unsafe { EventWriteTransfer(handle, descriptor, ptr::null(), ptr::null(), count, data) }
}

pub unsafe extern "win64" fn EventWriteString(
    handle: u64,
    level: u8,
    keyword: u64,
    message: *const u16,
) -> u32 {
    if message.is_null() {
        return INVALID_PARAMETER;
    }
    if !PROVIDERS.lock().unwrap().contains_key(&handle) {
        return INVALID_HANDLE;
    }
    if !local_etw_trace_enabled() {
        return 0;
    }
    let Some(length) =
        (0..MAX_DATA / 2).find(|&index| unsafe { message.add(index).read_unaligned() == 0 })
    else {
        return ARITHMETIC_OVERFLOW;
    };
    let mut descriptor = [0u8; 16];
    descriptor[4] = level;
    descriptor[8..16].copy_from_slice(&keyword.to_le_bytes());
    let data = DataDescriptor {
        address: message as u64,
        size: ((length + 1) * 2) as u32,
        kind: 0,
    };
    unsafe { EventWrite(handle, descriptor.as_ptr(), 1, ptr::from_ref(&data).cast()) }
}

#[repr(C)]
struct DataDescriptor {
    address: u64,
    size: u32,
    kind: u32,
}

pub unsafe extern "win64" fn EventWriteTransfer(
    handle: u64,
    descriptor: *const u8,
    activity: *const u8,
    related: *const u8,
    count: u32,
    data: *const u8,
) -> u32 {
    unsafe { EventWriteEx(handle, descriptor, 0, 0, activity, related, count, data) }
}

pub unsafe extern "win64" fn EventWriteEx(
    handle: u64,
    descriptor: *const u8,
    filter: u64,
    flags: u32,
    activity: *const u8,
    related: *const u8,
    count: u32,
    data: *const u8,
) -> u32 {
    let enabled = match local_trace_enabled(local_etw_trace_enabled(), filter, flags) {
        Ok(enabled) => enabled,
        Err(status) => return status,
    };
    unsafe {
        write_event(
            handle,
            descriptor,
            activity,
            related,
            count,
            data,
            enabled,
            |event| {
                mead_rt::log!(event);
            },
        )
    }
}

fn local_trace_enabled(enabled: bool, filter: u64, flags: u32) -> Result<bool, u32> {
    if flags & !INPRIVATE != 0 {
        return Err(INVALID_PARAMETER);
    }
    // The diagnostic sink is session bit zero and opts out of private events.
    Ok(enabled && filter & LOCAL_TRACE_SESSION == 0 && flags & INPRIVATE == 0)
}

unsafe fn write_event(
    handle: u64,
    descriptor: *const u8,
    activity: *const u8,
    related: *const u8,
    count: u32,
    data: *const u8,
    enabled: bool,
    emit: impl FnOnce(std::fmt::Arguments<'_>),
) -> u32 {
    if descriptor.is_null() || count > 128 || (count != 0 && data.is_null()) {
        return INVALID_PARAMETER;
    }
    let (provider, traits, typed, binary) = {
        let providers = PROVIDERS.lock().unwrap();
        let Some(provider) = providers.get(&handle) else {
            return INVALID_HANDLE;
        };
        if !enabled {
            return 0;
        }
        (
            provider.id,
            provider.traits.clone(),
            provider.typed_descriptors,
            provider
                .module
                .as_ref()
                .filter(|_| provider.binary_tracking)
                .cloned(),
        )
    };
    let descriptor = unsafe { descriptor.cast::<[u8; 16]>().read_unaligned() };
    let guid = |value: *const u8| {
        (!value.is_null()).then(|| unsafe { value.cast::<[u8; 16]>().read_unaligned() })
    };
    let mut payload = Vec::new();
    let mut kinds = Vec::new();
    for index in 0..count as usize {
        let entry = unsafe { data.cast::<DataDescriptor>().add(index).read_unaligned() };
        let size = entry.size as usize;
        if size > MAX_DATA - payload.len() {
            return ARITHMETIC_OVERFLOW;
        }
        if size != 0 {
            if entry.address == 0 {
                return INVALID_PARAMETER;
            }
            payload.extend_from_slice(unsafe {
                std::slice::from_raw_parts(entry.address as *const u8, size)
            });
        }
        if typed {
            kinds.push((entry.kind & 0xff, entry.size));
        }
    }
    emit(format_args!(
        "ETW provider={provider:02x?} descriptor={descriptor:02x?} activity={:02x?} related={:02x?} traits={traits:02x?} binary={binary:?} fields={kinds:?} data={payload:02x?}",
        guid(activity).or_else(|| ACTIVITY_ID.with(|current| {
            let id = current.get();
            (id != [0; 16]).then_some(id)
        })),
        guid(related),
    ));
    0
}

#[test]
fn registration_tracks_metadata_and_records_event_payload() {
    let mut handle = 0;
    let id = [42u8; 16];
    let descriptor = [1u8; 16];
    let bytes = [0x12u8, 0xabu8];
    let data = DataDescriptor {
        address: bytes.as_ptr() as u64,
        size: 2,
        kind: 1,
    };
    unsafe {
        assert_eq!(
            register_etw_provider(id.as_ptr(), &mut handle, Some("C:\\provider.dll".into())),
            0
        );
        assert_ne!(handle, 0);
        let traits = [4u8, 0, b'A', 0];
        assert_eq!(EventSetInformation(handle, 2, traits.as_ptr(), 4), 0);
        assert_eq!(EventSetInformation(handle, 3, [1u8].as_ptr(), 1), 0);
        let mut activity = [0x42u8; 16];
        assert_eq!(EventActivityIdControl(2, activity.as_mut_ptr()), 0);
        let mut output = String::new();
        assert_eq!(
            write_event(
                handle,
                descriptor.as_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                ptr::from_ref(&data).cast(),
                true,
                |message| output = message.to_string()
            ),
            0
        );
        assert!(output.contains("data=[12, ab]"));
        assert!(output.contains("activity=Some([42, 42"));
        assert!(output.contains("fields=[(1, 2)]"));
        assert!(output.contains("binary=None"));
        assert_eq!(EventSetInformation(handle, 0, ptr::null(), 0), 0);
        assert_eq!(
            write_event(
                handle,
                descriptor.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                true,
                |message| output = message.to_string()
            ),
            0
        );
        assert!(output.contains("provider.dll"));
        assert_eq!(EventUnregister(handle), 0);
        assert_eq!(
            EventWrite(handle, descriptor.as_ptr(), 0, ptr::null()),
            INVALID_HANDLE
        );
    }
}

#[test]
fn activity_control_swaps_and_creates_thread_local_identifiers() {
    let mut activity = [0x42u8; 16];
    unsafe {
        assert_eq!(EventActivityIdControl(2, activity.as_mut_ptr()), 0);
        assert_eq!(EventActivityIdControl(5, activity.as_mut_ptr()), 0);
        assert_eq!(activity, [0x42; 16]);
        assert_eq!(EventActivityIdControl(4, activity.as_mut_ptr()), 0);
        assert_ne!(activity, [0x42; 16]);
        assert_ne!(activity, [0; 16]);
    }
    std::thread::spawn(|| {
        let mut isolated = [1u8; 16];
        assert_eq!(
            unsafe { EventActivityIdControl(1, isolated.as_mut_ptr()) },
            0
        );
        assert_eq!(isolated, [0; 16]);
    })
    .join()
    .unwrap();
}

#[test]
fn extended_writes_filter_local_and_private_events() {
    assert_eq!(local_trace_enabled(true, 0, 0), Ok(true));
    assert_eq!(local_trace_enabled(true, 2, 0), Ok(true));
    assert_eq!(local_trace_enabled(true, 1, 0), Ok(false));
    assert_eq!(local_trace_enabled(true, 0, INPRIVATE), Ok(false));
    assert_eq!(local_trace_enabled(false, 0, 0), Ok(false));
    assert_eq!(local_trace_enabled(true, 0, 0x8000), Err(INVALID_PARAMETER));
}

#[test]
fn registration_notifies_enabled_provider_without_holding_provider_lock() {
    #[repr(C)]
    struct State {
        handle: u64,
        notified: bool,
    }
    unsafe extern "win64" fn enabled(
        source: *const u8,
        state: u32,
        level: u8,
        any: u64,
        all: u64,
        filter: *const u8,
        context: usize,
    ) {
        let data = unsafe { &mut *(context as *mut State) };
        data.notified = !source.is_null()
            && unsafe { source.cast::<[u8; 16]>().read_unaligned() } == [0; 16]
            && (state, level, any, all) == (1, 0, 0, 0)
            && filter.is_null()
            && EventProviderEnabled(data.handle, 0, 0) == 1;
    }
    let mut state = State {
        handle: 0,
        notified: false,
    };
    let context = ptr::from_mut(&mut state) as usize;
    assert_eq!(
        unsafe {
            EventRegister(
                [17u8; 16].as_ptr(),
                enabled as *const () as usize,
                context,
                &mut state.handle,
            )
        },
        0
    );
    assert_eq!(state.notified, local_etw_trace_enabled());
    assert_eq!(EventUnregister(state.handle), 0);
}
