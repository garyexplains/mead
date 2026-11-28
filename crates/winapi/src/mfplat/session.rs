//! IMFMediaSession topology and event lifecycle.

use super::{
    INVALID, POINTER, Unknown,
    events::{self, Event, Queue},
    media_type::{self, Value, Variant},
    topology::{self, Topology},
    topology_loader,
    topology_node::write_output,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU32, Ordering},
};

const SESSION: u128 = 0x27116c3e2eba14824dee21d090377834;
const EVENT_GENERATOR: u128 = 0x7d1e030cdcea2cb64b89bcd52cd0bd52;
const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
const NOT_FOUND: i32 = 0xc00d36d5u32 as i32;
const SHUTDOWN: i32 = 0xc00d3e85u32 as i32;
const UNSUPPORTED: i32 = 0x80004001u32 as i32;
const TOPOLOGY_SET: u32 = 101;
const TOPOLOGIES_CLEARED: u32 = 102;
const CLOSED_EVENT: u32 = 106;
const TOPOLOGY_STATUS: u32 = 111;
const TOPOLOGY_STATUS_ATTRIBUTE: u128 = 0x3bc4a78f5f6d9ead454b9a5330c5018d;

#[repr(C)]
struct Session {
    table: &'static Table,
    references: AtomicU32,
    state: Mutex<State>,
    events: Unknown,
    clock: Unknown,
}

#[derive(Default)]
struct State {
    phase: Phase,
    topology: Option<Arc<Unknown>>,
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Open,
    Closed,
    Shutdown,
}

#[repr(C)]
struct Table {
    query: unsafe extern "win64" fn(&Session, *const u128, *mut usize) -> i32,
    add_ref: extern "win64" fn(&Session) -> u32,
    release: unsafe extern "win64" fn(*mut Session) -> u32,
    get_event: unsafe extern "win64" fn(&Session, u32, *mut usize) -> i32,
    begin_event: unsafe extern "win64" fn(&Session, usize, usize) -> i32,
    end_event: unsafe extern "win64" fn(&Session, usize, *mut usize) -> i32,
    queue_event: unsafe extern "win64" fn(&Session, u32, *const u128, i32, *const Variant) -> i32,
    set_topology: unsafe extern "win64" fn(&Session, u32, usize) -> i32,
    clear_topologies: extern "win64" fn(&Session) -> i32,
    start: extern "win64" fn(&Session, *const u128, *const Variant) -> i32,
    pause: extern "win64" fn(&Session) -> i32,
    stop: extern "win64" fn(&Session) -> i32,
    close: extern "win64" fn(&Session) -> i32,
    shutdown: extern "win64" fn(&Session) -> i32,
    clock: extern "win64" fn(&Session, *mut usize) -> i32,
    capabilities: extern "win64" fn(&Session, *mut u32) -> i32,
    full_topology: unsafe extern "win64" fn(&Session, u32, u64, *mut usize) -> i32,
}

static TABLE: Table = Table {
    query,
    add_ref,
    release,
    get_event,
    begin_event,
    end_event,
    queue_event,
    set_topology,
    clear_topologies,
    start,
    pause: playback_control,
    stop: playback_control,
    close,
    shutdown,
    clock,
    capabilities,
    full_topology,
};

impl Session {
    fn queue(&self) -> &Queue {
        unsafe { &*(self.events.0 as *const Queue) }
    }

    fn event(&self, kind: u32, status: i32, topology: Option<&Unknown>) -> i32 {
        let value = topology.map(|topology| {
            Value::Unknown(unsafe { media_type::ComReference::retain(topology.0) })
        });
        events::push(self.queue(), events::new_event(kind, 0, status, value))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        events::shutdown(self.queue());
    }
}

pub unsafe extern "win64" fn MFCreateMediaSession(_: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let mut queue = 0;
    let status = unsafe { events::MFCreateEventQueue(&mut queue) };
    if status < 0 {
        return status;
    }
    let session = Box::new(Session {
        table: &TABLE,
        references: AtomicU32::new(1),
        state: Mutex::new(State::default()),
        events: Unknown(queue),
        clock: super::clock::create_session_clock(),
    });
    write_output(output, Box::into_raw(session) as usize)
}

unsafe extern "win64" fn query(session: &Session, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(
        unsafe { iid.read_unaligned() },
        SESSION | EVENT_GENERATOR | IUNKNOWN
    ) {
        return 0x80004002u32 as i32;
    }
    add_ref(session);
    write_output(output, session as *const Session as usize)
}

extern "win64" fn add_ref(session: &Session) -> u32 {
    session.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(session: *mut Session) -> u32 {
    let count = unsafe { (*session).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(session) });
    }
    count
}

unsafe extern "win64" fn get_event(session: &Session, flags: u32, output: *mut usize) -> i32 {
    unsafe { events::get(session.queue(), flags, output) }
}
unsafe extern "win64" fn begin_event(session: &Session, callback: usize, state: usize) -> i32 {
    unsafe { events::begin(session.queue(), callback, state) }
}
unsafe extern "win64" fn end_event(session: &Session, result: usize, output: *mut usize) -> i32 {
    unsafe { events::end(session.queue(), result, output) }
}
unsafe extern "win64" fn queue_event(
    session: &Session,
    kind: u32,
    extended: *const u128,
    status: i32,
    value: *const Variant,
) -> i32 {
    unsafe { events::queue_variant(session.queue(), kind, extended, status, value) }
}

fn open(phase: &Phase) -> Result<(), i32> {
    match phase {
        Phase::Open => Ok(()),
        Phase::Closed => Err(INVALID_REQUEST),
        Phase::Shutdown => Err(SHUTDOWN),
    }
}

unsafe extern "win64" fn set_topology(session: &Session, flags: u32, input: usize) -> i32 {
    if flags & !7 != 0 || input == 0 && flags & 4 == 0 {
        return INVALID;
    }
    if input != 0 && unsafe { (input as *const *const usize).read() } != topology::vtable().as_ptr()
    {
        return INVALID;
    }
    if let Err(error) = open(&session.state.lock().unwrap().phase) {
        return error;
    }
    let topology = if input == 0 {
        Ok(None)
    } else if flags & 2 != 0 {
        Ok(unsafe { Unknown::retain(input) }.map(Arc::new))
    } else {
        unsafe { topology_loader::resolve_topology(input) }.map(|graph| Some(Arc::new(graph)))
    };
    let previous;
    {
        let mut state = session.state.lock().unwrap();
        if let Err(error) = open(&state.phase) {
            return error;
        }
        let topology = match topology {
            Ok(topology) => topology,
            Err(status) => return session.event(TOPOLOGY_SET, status, None),
        };
        previous = std::mem::replace(&mut state.topology, topology.clone());
        let queued = session.event(TOPOLOGY_SET, 0, topology.as_deref());
        if queued < 0 {
            return queued;
        }
        if let Some(topology) = topology {
            let value = Value::Unknown(unsafe { media_type::ComReference::retain(topology.0) });
            let event = events::new_event(TOPOLOGY_STATUS, 0, 0, Some(value));
            let object = unsafe { &*(event.0 as *const Event) };
            unsafe {
                media_type::set_u32_value(&object.attributes, &TOPOLOGY_STATUS_ATTRIBUTE, 100)
            };
            let queued = events::push(session.queue(), event);
            if queued < 0 {
                return queued;
            }
        }
    }
    drop(previous);
    0
}

extern "win64" fn clear_topologies(session: &Session) -> i32 {
    let mut state = session.state.lock().unwrap();
    if let Err(error) = open(&state.phase) {
        return error;
    }
    let previous = state.topology.take();
    let status = session.event(TOPOLOGIES_CLEARED, 0, None);
    drop(state);
    drop(previous);
    status
}

extern "win64" fn playback_control(session: &Session) -> i32 {
    let state = session.state.lock().unwrap();
    match open(&state.phase) {
        Err(status) => status,
        Ok(()) if state.topology.is_none() => INVALID_REQUEST,
        Ok(()) => UNSUPPORTED,
    }
}

extern "win64" fn start(session: &Session, _: *const u128, _: *const Variant) -> i32 {
    playback_control(session)
}

extern "win64" fn close(session: &Session) -> i32 {
    let mut state = session.state.lock().unwrap();
    if let Err(error) = open(&state.phase) {
        return error;
    }
    state.phase = Phase::Closed;
    let previous = state.topology.take();
    let status = session.event(CLOSED_EVENT, 0, None);
    drop(state);
    drop(previous);
    status
}

extern "win64" fn shutdown(session: &Session) -> i32 {
    let previous = {
        let mut state = session.state.lock().unwrap();
        if state.phase == Phase::Shutdown {
            return SHUTDOWN;
        }
        state.phase = Phase::Shutdown;
        state.topology.take()
    };
    drop(previous);
    events::shutdown(session.queue())
}

extern "win64" fn clock(session: &Session, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if session.state.lock().unwrap().phase == Phase::Shutdown {
        return SHUTDOWN;
    }
    write_output(output, unsafe { session.clock.copy_pointer() })
}

extern "win64" fn capabilities(session: &Session, output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    if session.state.lock().unwrap().phase == Phase::Shutdown {
        return SHUTDOWN;
    }
    write_output(output, 0)
}

unsafe extern "win64" fn full_topology(
    session: &Session,
    flags: u32,
    id: u64,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if flags & !1 != 0 {
        return INVALID;
    }
    let graph = {
        let state = session.state.lock().unwrap();
        if state.phase == Phase::Shutdown {
            return SHUTDOWN;
        }
        state.topology.clone()
    };
    let Some(graph) = graph else {
        return NOT_FOUND;
    };
    let topology = unsafe { &*(graph.0 as *const Topology) };
    if flags & 1 == 0 && topology.id.load(Ordering::Relaxed) != id {
        return NOT_FOUND;
    }
    write_output(output, unsafe { graph.copy_pointer() })
}

#[test]
fn session_sets_topology_and_delivers_lifecycle_events() {
    unsafe {
        let (mut session, mut graph, mut output) = (0, 0, 0);
        assert_eq!(MFCreateMediaSession(0, &mut session), 0);
        assert_eq!(topology::MFCreateTopology(&mut graph), 0);
        let session_owner = Unknown(session);
        let graph_owner = Unknown(graph);
        let session = &*(session_owner.0 as *const Session);
        assert_eq!(set_topology(session, 2, graph_owner.0), 0);
        assert_eq!(full_topology(session, 1, 0, &mut output), 0);
        assert_eq!(output, graph);
        drop(Unknown(output));
        assert_eq!(close(session), 0);
        let get_type: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
            std::mem::transmute(events::event_vtable()[33]);
        for expected in [TOPOLOGY_SET, TOPOLOGY_STATUS, CLOSED_EVENT] {
            assert_eq!(get_event(session, 1, &mut output), 0);
            let event = Unknown(output);
            let mut kind = 0;
            assert_eq!(get_type(event.0, &mut kind), 0);
            assert_eq!(kind, expected);
        }
        assert_eq!(set_topology(session, 2, graph_owner.0), INVALID_REQUEST);
        assert_eq!(shutdown(session), 0);
        assert_eq!(get_event(session, 1, &mut output), SHUTDOWN);
    }
}
