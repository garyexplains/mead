//! Media Foundation event objects and synchronous/asynchronous queue delivery.

use super::{
    INVALID, POINTER, Unknown, async_result,
    media_type::{self, MediaType, Value, Variant},
    topology_node::write_output,
};
use std::collections::VecDeque;
use std::sync::{
    Condvar, Mutex, OnceLock,
    atomic::{AtomicU32, AtomicUsize, Ordering},
};

const EVENT_IID: u128 = 0xa3da01f108c3a2bb4e39f10cdf598932;
const QUEUE_IID: u128 = 0x81653138b6e28eb548b6225636f846fc;
const UNKNOWN_IID: u128 = 0x46000000000000c00000000000000000;
const NO_EVENTS: i32 = 0xc00d3e80u32 as i32;
const SHUTDOWN: i32 = 0xc00d3e85u32 as i32;
const MULTIPLE_SUBSCRIBERS: i32 = 0xc00d36dau32 as i32;
const MULTIPLE_BEGIN: i32 = 0xc00d36d9u32 as i32;
const SAME_BEGIN: i32 = 0x000d36d8;
static NEXT_QUEUE: AtomicUsize = AtomicUsize::new(1);

#[repr(C)]
pub(super) struct Event {
    pub(super) attributes: MediaType,
    kind: u32,
    extended: u128,
    status: i32,
    value: Option<Value>,
}

pub(super) fn event_vtable() -> &'static [usize; 37] {
    static TABLE: OnceLock<[usize; 37]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 37];
        table[..33].copy_from_slice(media_type::attributes_vtable());
        table[0] = event_query as *const () as usize;
        table[2] = event_release as *const () as usize;
        table[33] = event_type as *const () as usize;
        table[34] = event_extended as *const () as usize;
        table[35] = event_status as *const () as usize;
        table[36] = event_value as *const () as usize;
        table
    })
}

unsafe extern "win64" fn event_query(event: &Event, iid: *const u128, output: *mut usize) -> i32 {
    if !iid.is_null() && !output.is_null() && unsafe { iid.read_unaligned() } == EVENT_IID {
        media_type::add_ref(&event.attributes);
        return write_output(output, event as *const Event as usize);
    }
    unsafe { media_type::query(&event.attributes, iid, output) }
}

unsafe extern "win64" fn event_release(event: *mut Event) -> u32 {
    let count = unsafe { (*event).attributes.release_ref() };
    if count == 0 {
        drop(unsafe { Box::from_raw(event) });
    }
    count
}

extern "win64" fn event_type(event: &Event, output: *mut u32) -> i32 {
    write_output(output, event.kind)
}

extern "win64" fn event_extended(event: &Event, output: *mut u128) -> i32 {
    write_output(output, event.extended)
}

extern "win64" fn event_status(event: &Event, output: *mut i32) -> i32 {
    write_output(output, event.status)
}

extern "win64" fn event_value(event: &Event, output: *mut Variant) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    match event.value.clone().map(media_type::variant).transpose() {
        Ok(value) => write_output(
            output,
            value.unwrap_or(Variant {
                kind: 0,
                reserved: [0; 3],
                low: 0,
                high: 0,
            }),
        ),
        Err(error) => error,
    }
}

pub(super) fn new_event(kind: u32, extended: u128, status: i32, value: Option<Value>) -> Unknown {
    Unknown(Box::into_raw(Box::new(Event {
        attributes: MediaType::new(event_vtable().as_ptr()),
        kind,
        extended,
        status,
        value,
    })) as usize)
}

pub unsafe extern "win64" fn MFCreateMediaEvent(
    kind: u32,
    extended: *const u128,
    status: i32,
    value: *const u8,
    output: *mut usize,
) -> i32 {
    if output.is_null() || extended.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let value = if value.is_null() || unsafe { value.cast::<u16>().read_unaligned() } == 0 {
        None
    } else {
        match unsafe { media_type::read_variant(value.cast()) } {
            Ok(value) => Some(value),
            Err(error) => return error,
        }
    };
    let object = new_event(kind, unsafe { extended.read_unaligned() }, status, value);
    write_output(output, unsafe { object.copy_pointer() })
}

struct Subscriber {
    callback: Unknown,
    state: Option<Unknown>,
}

enum Subscription {
    Waiting(Subscriber),
    Dispatched { callback: usize, state: usize },
}

#[derive(Default)]
struct State {
    events: VecDeque<Unknown>,
    subscriber: Option<Subscription>,
    shutdown: bool,
}

#[repr(C)]
pub(super) struct Queue {
    table: &'static Table,
    references: AtomicU32,
    identity: usize,
    state: Mutex<State>,
    ready: Condvar,
}

#[repr(C)]
struct Table {
    query: unsafe extern "win64" fn(&Queue, *const u128, *mut usize) -> i32,
    add_ref: extern "win64" fn(&Queue) -> u32,
    release: unsafe extern "win64" fn(*mut Queue) -> u32,
    get: unsafe extern "win64" fn(&Queue, u32, *mut usize) -> i32,
    begin: unsafe extern "win64" fn(&Queue, usize, usize) -> i32,
    end: unsafe extern "win64" fn(&Queue, usize, *mut usize) -> i32,
    queue: unsafe extern "win64" fn(&Queue, usize) -> i32,
    queue_variant: unsafe extern "win64" fn(&Queue, u32, *const u128, i32, *const Variant) -> i32,
    queue_unknown: unsafe extern "win64" fn(&Queue, u32, *const u128, i32, usize) -> i32,
    shutdown: extern "win64" fn(&Queue) -> i32,
}

static TABLE: Table = Table {
    query,
    add_ref,
    release,
    get,
    begin,
    end,
    queue,
    queue_variant,
    queue_unknown,
    shutdown,
};

pub unsafe extern "win64" fn MFCreateEventQueue(output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let queue = Box::new(Queue {
        table: &TABLE,
        references: AtomicU32::new(1),
        identity: NEXT_QUEUE.fetch_add(1, Ordering::Relaxed),
        state: Mutex::new(State::default()),
        ready: Condvar::new(),
    });
    write_output(output, Box::into_raw(queue) as usize)
}

unsafe extern "win64" fn query(queue: &Queue, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, QUEUE_IID | UNKNOWN_IID) {
        return 0x80004002u32 as i32;
    }
    add_ref(queue);
    write_output(output, queue as *const Queue as usize)
}

extern "win64" fn add_ref(queue: &Queue) -> u32 {
    queue.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(queue: *mut Queue) -> u32 {
    let count = unsafe { (*queue).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(queue) });
    }
    count
}

pub(super) unsafe extern "win64" fn get(queue: &Queue, flags: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if flags & !1 != 0 {
        return INVALID;
    }
    let mut state = queue.state.lock().unwrap();
    loop {
        if state.shutdown {
            return SHUTDOWN;
        }
        if state.subscriber.is_some() {
            return MULTIPLE_SUBSCRIBERS;
        }
        if let Some(event) = state.events.pop_front() {
            drop(state);
            return write_output(output, unsafe { event.copy_pointer() });
        }
        if flags & 1 != 0 {
            return NO_EVENTS;
        }
        state = queue.ready.wait(state).unwrap();
    }
}

fn dispatch(queue: &Queue) -> i32 {
    let (event, subscriber) = {
        let mut state = queue.state.lock().unwrap();
        if state.events.is_empty() || !matches!(state.subscriber, Some(Subscription::Waiting(_))) {
            return 0;
        }
        let Some(Subscription::Waiting(subscriber)) = state.subscriber.take() else {
            unreachable!()
        };
        state.subscriber = Some(Subscription::Dispatched {
            callback: subscriber.callback.0,
            state: subscriber.state.as_ref().map_or(0, |state| state.0),
        });
        (state.events.pop_front().unwrap(), subscriber)
    };
    let mut result = 0;
    let status = unsafe {
        async_result::MFCreateAsyncResult(
            event.0,
            subscriber.callback.0,
            subscriber.state.as_ref().map_or(0, |state| state.0),
            &mut result,
        )
    };
    let status = if status < 0 {
        status
    } else {
        let result = Unknown(result);
        unsafe {
            async_result::mark_event(result.0, queue.identity);
            async_result::queue_callback(result.0 as *mut u8)
        }
    };
    if status < 0 {
        let mut state = queue.state.lock().unwrap();
        if !state.shutdown {
            state.events.push_front(event);
            state.subscriber = None;
        }
        queue.ready.notify_all();
    }
    status
}

pub(super) unsafe extern "win64" fn begin(queue: &Queue, callback: usize, state: usize) -> i32 {
    let Some(callback_ref) = (unsafe { Unknown::retain(callback) }) else {
        return POINTER;
    };
    let subscriber = Subscriber {
        callback: callback_ref,
        state: unsafe { Unknown::retain(state) },
    };
    {
        let mut inner = queue.state.lock().unwrap();
        if inner.shutdown {
            return SHUTDOWN;
        }
        if let Some(existing) = inner.subscriber.as_ref() {
            let (old_callback, old_state) = match existing {
                Subscription::Waiting(subscriber) => (
                    subscriber.callback.0,
                    subscriber.state.as_ref().map_or(0, |state| state.0),
                ),
                Subscription::Dispatched { callback, state } => (*callback, *state),
            };
            return if callback != old_callback {
                MULTIPLE_SUBSCRIBERS
            } else if state != old_state {
                MULTIPLE_BEGIN
            } else {
                SAME_BEGIN
            };
        }
        inner.subscriber = Some(Subscription::Waiting(subscriber));
        queue.ready.notify_all();
    }
    dispatch(queue)
}

pub(super) unsafe extern "win64" fn end(queue: &Queue, result: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if queue.state.lock().unwrap().shutdown {
        return SHUTDOWN;
    }
    let status = unsafe { async_result::end_event(result, queue.identity, output) };
    if status >= 0 {
        let mut state = queue.state.lock().unwrap();
        state.subscriber = None;
        queue.ready.notify_all();
    }
    status
}

pub(super) fn push(queue: &Queue, event: Unknown) -> i32 {
    {
        let mut state = queue.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.events.push_back(event);
        queue.ready.notify_one();
    }
    dispatch(queue)
}

unsafe extern "win64" fn queue(queue: &Queue, event: usize) -> i32 {
    match unsafe { Unknown::retain(event) } {
        Some(event) => push(queue, event),
        None => POINTER,
    }
}

pub(super) unsafe extern "win64" fn queue_variant(
    queue: &Queue,
    kind: u32,
    extended: *const u128,
    status: i32,
    value: *const Variant,
) -> i32 {
    let mut event = 0;
    let created = unsafe { MFCreateMediaEvent(kind, extended, status, value.cast(), &mut event) };
    if created < 0 {
        return created;
    }
    push(queue, Unknown(event))
}

pub(super) unsafe extern "win64" fn queue_unknown(
    queue: &Queue,
    kind: u32,
    extended: *const u128,
    status: i32,
    value: usize,
) -> i32 {
    if extended.is_null() {
        return POINTER;
    }
    let value =
        (value != 0).then(|| Value::Unknown(unsafe { media_type::ComReference::retain(value) }));
    push(
        queue,
        new_event(kind, unsafe { extended.read_unaligned() }, status, value),
    )
}

pub(super) extern "win64" fn shutdown(queue: &Queue) -> i32 {
    let (events, subscriber) = {
        let mut state = queue.state.lock().unwrap();
        state.shutdown = true;
        queue.ready.notify_all();
        (std::mem::take(&mut state.events), state.subscriber.take())
    };
    drop(events);
    drop(subscriber);
    0
}

#[test]
fn queued_media_events_preserve_fifo_and_variant_values() {
    unsafe {
        let mut queue_pointer = 0;
        assert_eq!(MFCreateEventQueue(&mut queue_pointer), 0);
        let queue_ref = Unknown(queue_pointer);
        let queue = &*(queue_ref.0 as *const Queue);
        let mut output = 0;
        assert_eq!(get(queue, 1, &mut output), NO_EVENTS);
        let extended = 0x1234;
        let value = Variant {
            kind: 19,
            reserved: [0; 3],
            low: 42,
            high: 0,
        };
        assert_eq!(queue_variant(queue, 10, &extended, 7, &value), 0);
        assert_eq!(queue_unknown(queue, 11, &0, 0, 0), 0);
        assert_eq!(get(queue, 1, &mut output), 0);
        let event = Unknown(output);
        let event = &*(event.0 as *const Event);
        let mut kind = 0;
        let mut status = 0;
        let mut identifier = 0;
        let mut got_value = std::mem::MaybeUninit::uninit();
        assert_eq!(event_type(event, &mut kind), 0);
        assert_eq!(event_status(event, &mut status), 0);
        assert_eq!(event_extended(event, &mut identifier), 0);
        assert_eq!(event_value(event, got_value.as_mut_ptr()), 0);
        let got_value = got_value.assume_init();
        assert_eq!(
            (kind, status, identifier, got_value.low),
            (10, 7, extended, 42)
        );
        assert_eq!(get(queue, 1, &mut output), 0);
        drop(Unknown(output));
        assert_eq!(shutdown(queue), 0);
        assert_eq!(get(queue, 1, &mut output), SHUTDOWN);
    }
}
