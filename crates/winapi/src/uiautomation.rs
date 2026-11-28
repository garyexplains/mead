//! Same-thread UI Automation provider discovery and event subscriptions.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::ole::automation::SysAllocStringLen;
use crate::user32;

const INVALID: i32 = 0x8007_0057u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const NOT_IMPLEMENTED: i32 = 0x8000_4001u32 as i32;
const UNAVAILABLE: i32 = 0x8004_0201u32 as i32;
const UIA_ROOT: isize = -25;
const PROPERTY_CHANGED: i32 = 20004;
const NOTIFICATION: i32 = 20035;
const RAW_PROVIDER: u128 = 0x4cd2a2debe9a6686433286fdd6dd68d1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Value {
    kind: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

impl Value {
    fn new(kind: u16, value: usize) -> Self {
        Self {
            kind,
            reserved: [0; 3],
            value: [value, 0],
        }
    }
}

struct Provider(usize);
impl Provider {
    unsafe fn retain(pointer: usize) -> Self {
        let provider = Self(pointer);
        let add_ref: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(provider.method(1)) };
        unsafe { add_ref(pointer) };
        provider
    }

    fn method(&self, slot: usize) -> usize {
        unsafe { (*(self.0 as *const *const usize)).add(slot).read() }
    }

    fn property(&self, id: i32, out: *mut Value) -> i32 {
        let property: unsafe extern "win64" fn(usize, i32, *mut Value) -> i32 =
            unsafe { std::mem::transmute(self.method(5)) };
        unsafe { property(self.0, id, out) }
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(self.method(2)) };
        unsafe { release(self.0) };
    }
}

#[repr(C)]
struct HostProvider {
    table: &'static HostTable,
    hwnd: usize,
}

#[repr(transparent)]
struct HostTable([*const (); 7]);
unsafe impl Sync for HostTable {}

static HOST: HostTable = HostTable([
    query as _,
    add_ref as _,
    release as _,
    options as _,
    pattern as _,
    property as _,
    no_host as _,
]);

unsafe extern "win64" fn query(
    this: *const HostProvider,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if iid.is_null() {
        return INVALID;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        RAW_PROVIDER | 0x46000000000000c00000000000000000
    ) {
        return NO_INTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write_unaligned(this as usize);
    }
    0
}

unsafe extern "win64" fn add_ref(this: *const HostProvider) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn release(this: *const HostProvider) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

unsafe extern "win64" fn options(_: &HostProvider, out: *mut i32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(1) }; // ProviderOptions_ClientSideProvider
    0
}

unsafe extern "win64" fn no_host(_: &HostProvider, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    0
}

unsafe extern "win64" fn pattern(this: &HostProvider, _: i32, out: *mut usize) -> i32 {
    unsafe { no_host(this, out) }
}

unsafe extern "win64" fn property(this: &HostProvider, id: i32, out: *mut Value) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(Value::new(0, 0)) };
    if user32::IsWindow(this.hwnd) == 0 {
        return UNAVAILABLE;
    }
    let value = match id {
        30002 => Value::new(3, crate::kernel32::GetCurrentProcessId() as usize),
        30020 => Value::new(3, this.hwnd),
        30010 => Value::new(
            11,
            if user32::IsWindowEnabled(this.hwnd) != 0 {
                0xffff
            } else {
                0
            },
        ),
        30022 => Value::new(
            11,
            if user32::IsWindowVisible(this.hwnd) == 0 {
                0xffff
            } else {
                0
            },
        ),
        30005 | 30012 => {
            let mut units = [0u16; 512];
            let count = unsafe {
                if id == 30005 {
                    user32::GetWindowTextW(this.hwnd, units.as_mut_ptr(), 512)
                } else {
                    user32::GetClassNameW(this.hwnd, units.as_mut_ptr(), 512)
                }
            };
            Value::new(
                8,
                unsafe { SysAllocStringLen(units.as_ptr(), count.max(0) as u32) } as usize,
            )
        }
        _ => Value::new(0, 0),
    };
    unsafe { out.write_unaligned(value) };
    0
}

pub extern "win64" fn UiaHostProviderFromHwnd(hwnd: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if user32::IsWindow(hwnd) == 0 {
        return INVALID;
    }
    let provider = Arc::new(HostProvider { table: &HOST, hwnd });
    unsafe { out.write_unaligned(Arc::into_raw(provider) as usize) };
    0
}

struct Pending {
    hwnd: usize,
    token: usize,
    provider: Option<Provider>,
}

#[derive(Clone)]
struct Event {
    provider: Arc<Provider>,
    id: i32,
    callback: usize,
    properties: Vec<i32>,
}

thread_local! {
    static PENDING: RefCell<Vec<Pending>> = const { RefCell::new(Vec::new()) };
    static NODES: RefCell<BTreeMap<usize, Arc<Provider>>> = const { RefCell::new(BTreeMap::new()) };
    static EVENTS: RefCell<BTreeMap<usize, Event>> = const { RefCell::new(BTreeMap::new()) };
}
static NEXT: AtomicUsize = AtomicUsize::new(0x1090_0000);

pub unsafe extern "win64" fn UiaReturnRawElementProvider(
    hwnd: usize,
    wp: usize,
    object: isize,
    provider: usize,
) -> isize {
    if object != UIA_ROOT || provider == 0 {
        return 0;
    }
    if !PENDING.with(|pending| {
        pending
            .borrow()
            .last()
            .is_some_and(|entry| entry.hwnd == hwnd && entry.token == wp)
    }) {
        return 0;
    }
    let provider = unsafe { Provider::retain(provider) };
    let previous = PENDING.with(|pending| {
        pending
            .borrow_mut()
            .last_mut()
            .unwrap()
            .provider
            .replace(provider)
    });
    drop(previous);
    wp as isize
}

pub extern "win64" fn UiaNodeFromHandle(hwnd: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if unsafe { user32::GetWindowThreadProcessId(hwnd, std::ptr::null_mut()) }
        != crate::kernel32::GetCurrentThreadId()
    {
        return UNAVAILABLE;
    }
    let token = NEXT.fetch_add(1, Ordering::Relaxed);
    PENDING.with(|pending| {
        pending.borrow_mut().push(Pending {
            hwnd,
            token,
            provider: None,
        })
    });
    let result = user32::SendMessageW(hwnd, 0x003d, token, UIA_ROOT); // WM_GETOBJECT
    let pending = PENDING.with(|pending| pending.borrow_mut().pop().unwrap());
    let provider = match pending.provider.filter(|_| result == token as isize) {
        Some(provider) => provider,
        None => {
            let mut host = 0;
            let status = UiaHostProviderFromHwnd(hwnd, &mut host);
            if status < 0 {
                return status;
            }
            Provider(host)
        }
    };
    NODES.with(|nodes| nodes.borrow_mut().insert(token, Arc::new(provider)));
    unsafe { out.write_unaligned(token) };
    0
}

pub extern "win64" fn UiaNodeRelease(node: usize) -> i32 {
    let removed = NODES.with(|nodes| nodes.borrow_mut().remove(&node));
    i32::from(removed.is_some())
}

pub extern "win64" fn UiaGetPropertyValue(node: usize, id: i32, out: *mut Value) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(Value::new(0, 0)) };
    let provider = NODES.with(|nodes| nodes.borrow().get(&node).cloned());
    provider.map_or(UNAVAILABLE, |provider| provider.property(id, out))
}

pub unsafe extern "win64" fn UiaAddEvent(
    node: usize,
    id: i32,
    callback: usize,
    scope: u32,
    properties: *const i32,
    count: i32,
    cache: usize,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    if callback == 0 || count < 0 || (count > 0 && properties.is_null()) {
        return INVALID;
    }
    if cache != 0 || scope != 1 {
        return NOT_IMPLEMENTED;
    }
    let provider = NODES.with(|nodes| nodes.borrow().get(&node).cloned());
    let Some(provider) = provider else {
        return UNAVAILABLE;
    };
    let properties = (0..count as usize)
        .map(|i| unsafe { properties.add(i).read_unaligned() })
        .collect();
    let token = NEXT.fetch_add(1, Ordering::Relaxed);
    EVENTS.with(|events| {
        events.borrow_mut().insert(
            token,
            Event {
                provider,
                id,
                callback,
                properties,
            },
        )
    });
    unsafe { out.write_unaligned(token) };
    0
}

pub extern "win64" fn UiaRemoveEvent(event: usize) -> i32 {
    let removed = EVENTS.with(|events| events.borrow_mut().remove(&event));
    if removed.is_some() {
        0
    } else {
        INVALID
    }
}

pub extern "win64" fn UiaClientsAreListening() -> i32 {
    EVENTS.with(|events| i32::from(!events.borrow().is_empty()))
}

#[repr(C)]
struct EventArgs {
    kind: i32,
    id: i32,
}

#[repr(C)]
struct PropertyArgs {
    base: EventArgs,
    property: i32,
    previous: Value,
    current: Value,
}

#[repr(C)]
struct NotificationArgs {
    base: EventArgs,
    kind: i32,
    processing: i32,
    text: usize,
    activity: usize,
}

fn dispatch(provider: usize, id: i32, property: Option<i32>, args: *const EventArgs) -> i32 {
    if provider == 0 {
        return INVALID;
    }
    let listeners = EVENTS.with(|events| {
        events
            .borrow()
            .values()
            .filter(|event| {
                event.id == id
                    && event.provider.0 == provider
                    && property.is_none_or(|property| {
                        event.properties.is_empty() || event.properties.contains(&property)
                    })
            })
            .cloned()
            .collect::<Vec<_>>()
    });
    for listener in listeners {
        let callback: unsafe extern "win64" fn(*const EventArgs, usize, usize) =
            unsafe { std::mem::transmute(listener.callback) };
        unsafe { callback(args, 0, 0) };
    }
    0
}

pub extern "win64" fn UiaRaiseAutomationEvent(provider: usize, id: i32) -> i32 {
    dispatch(provider, id, None, &EventArgs { kind: 0, id })
}

// Windows x64 passes 24-byte VARIANT arguments by reference.
pub unsafe extern "win64" fn UiaRaiseAutomationPropertyChangedEvent(
    provider: usize,
    id: i32,
    previous: *const Value,
    current: *const Value,
) -> i32 {
    if previous.is_null() || current.is_null() {
        return INVALID;
    }
    let args = PropertyArgs {
        base: EventArgs {
            kind: 1,
            id: PROPERTY_CHANGED,
        },
        property: id,
        previous: unsafe { previous.read_unaligned() },
        current: unsafe { current.read_unaligned() },
    };
    dispatch(provider, PROPERTY_CHANGED, Some(id), &args.base)
}

pub extern "win64" fn UiaRaiseNotificationEvent(
    provider: usize,
    kind: i32,
    processing: i32,
    text: usize,
    activity: usize,
) -> i32 {
    if !(0..=4).contains(&kind) || !(0..=4).contains(&processing) {
        return INVALID;
    }
    let args = NotificationArgs {
        base: EventArgs {
            kind: 7,
            id: NOTIFICATION,
        },
        kind,
        processing,
        text,
        activity,
    };
    dispatch(provider, NOTIFICATION, None, &args.base)
}

#[test]
fn uia_discovers_a_window_and_delivers_local_events() {
    use std::sync::atomic::AtomicU32;

    static EVENT: AtomicU32 = AtomicU32::new(0);
    extern "win64" fn callback(args: &EventArgs, _: usize, _: usize) {
        EVENT.store(args.id as u32, Ordering::Relaxed);
    }

    static RETURNED: AtomicU32 = AtomicU32::new(0);
    extern "win64" fn wndproc(hwnd: usize, message: u32, wp: usize, lp: isize) -> isize {
        if message != 0x003d {
            return user32::DefWindowProcW(hwnd, message, wp, lp);
        }
        let mut pointer = 0;
        assert_eq!(UiaHostProviderFromHwnd(hwnd, &mut pointer), 0);
        let provider = Provider(pointer);
        let result = unsafe { UiaReturnRawElementProvider(hwnd, wp, lp, provider.0) };
        RETURNED.store(u32::from(result != 0), Ordering::Relaxed);
        result
    }

    let class: Vec<_> = "mead-uia-provider-test".encode_utf16().chain([0]).collect();
    let mut registration = [0usize; 10];
    registration[0] = 0x50;
    registration[1] = wndproc as *const () as usize;
    registration[8] = class.as_ptr() as usize;
    assert_ne!(
        unsafe { user32::RegisterClassExW(registration.as_ptr().cast()) },
        0
    );
    let hwnd = unsafe {
        user32::CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            80,
            40,
            0,
            0,
            0,
            0,
        )
    };
    assert_ne!(hwnd, 0);
    let mut node = 0;
    assert_eq!(UiaNodeFromHandle(hwnd, &mut node), 0);
    assert_eq!(RETURNED.load(Ordering::Relaxed), 1);
    let mut value = Value::new(0, 0);
    assert_eq!(UiaGetPropertyValue(node, 30020, &mut value), 0);
    assert_eq!((value.kind, value.value[0]), (3, hwnd));
    let provider = NODES.with(|nodes| nodes.borrow().get(&node).unwrap().clone());
    assert_eq!(UiaClientsAreListening(), 0);
    let mut event = 0;
    assert_eq!(
        unsafe {
            UiaAddEvent(
                node,
                20009,
                callback as *const () as usize,
                1,
                std::ptr::null(),
                0,
                0,
                &mut event,
            )
        },
        0
    );
    assert_eq!(UiaClientsAreListening(), 1);
    assert_eq!(UiaRaiseAutomationEvent(provider.0, 20009), 0);
    assert_eq!(EVENT.load(Ordering::Relaxed), 20009);
    assert_eq!(UiaRemoveEvent(event), 0);
    assert_eq!(UiaClientsAreListening(), 0);
    assert_eq!(user32::DestroyWindow(hwnd), 1);
    assert_eq!(UiaGetPropertyValue(node, 30020, &mut value), UNAVAILABLE);
    assert_eq!(UiaNodeRelease(node), 1);
}
