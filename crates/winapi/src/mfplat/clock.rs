//! Presentation clocks with an injectable Media Foundation time source.

use super::{INVALID, POINTER, Unknown, topology_node::write_output};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU32, Ordering},
};

const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const CLOCK: u128 = 0x30858184d5d51a9b413918b82eb1e945;
const TIME_SOURCE: u128 = 0x39e1e5c866163b8641c2f76f7ff12cce;
const PRESENTATION_CLOCK: u128 = 0x05a810a909b082ab4f558ea9868ce85c;
const NO_SOURCE: i32 = 0xc00d9c41u32 as i32;
const ALREADY_SET: i32 = 0xc00d9c42u32 as i32;
const INVALID_REQUEST: i32 = 0xc00d36b2u32 as i32;
const FREQUENCY: u64 = 10_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum Phase {
    Invalid = 0,
    Running = 1,
    Stopped = 2,
    Paused = 3,
}

struct State {
    source: Option<Arc<Unknown>>,
    sinks: Vec<Arc<Unknown>>,
    phase: Phase,
    offset: i64,
    origin: i64,
    continuity: u32,
}

#[repr(C)]
struct Clock {
    table: *const usize,
    references: AtomicU32,
    system: bool,
    state: Mutex<State>,
}

#[repr(C)]
struct Properties {
    correlation_rate: u64,
    id: [u8; 16],
    flags: u32,
    frequency: u64,
    tolerance: u32,
    jitter: u32,
}

pub extern "win64" fn MFGetSystemTime() -> i64 {
    let mut counter = 0;
    let mut frequency = 0;
    unsafe {
        crate::kernel32::QueryPerformanceCounter(&mut counter);
        crate::kernel32::QueryPerformanceFrequency(&mut frequency);
    }
    if frequency <= 0 {
        return 0;
    }
    ((counter as i128 * FREQUENCY as i128) / frequency as i128) as i64
}

fn vtable(system: bool) -> *const usize {
    static SOURCE: OnceLock<[usize; 9]> = OnceLock::new();
    static PRESENTATION: OnceLock<[usize; 16]> = OnceLock::new();
    let common = || {
        [
            query as *const () as usize,
            add_ref as *const () as usize,
            release as *const () as usize,
            characteristics as *const () as usize,
            correlated as *const () as usize,
            continuity as *const () as usize,
            phase as *const () as usize,
            properties as *const () as usize,
        ]
    };
    if system {
        SOURCE
            .get_or_init(|| {
                let mut table = [0; 9];
                table[..8].copy_from_slice(&common());
                table[8] = underlying as *const () as usize;
                table
            })
            .as_ptr()
    } else {
        PRESENTATION
            .get_or_init(|| {
                let mut table = [0; 16];
                table[..8].copy_from_slice(&common());
                table[8..].copy_from_slice(&[
                    set_source as *const () as usize,
                    get_source as *const () as usize,
                    get_time as *const () as usize,
                    add_sink as *const () as usize,
                    remove_sink as *const () as usize,
                    start as *const () as usize,
                    stop as *const () as usize,
                    pause as *const () as usize,
                ]);
                table
            })
            .as_ptr()
    }
}

fn create(system: bool, source: Option<Arc<Unknown>>, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let clock = Box::new(Clock {
        table: vtable(system),
        references: AtomicU32::new(1),
        system,
        state: Mutex::new(State {
            source,
            sinks: Vec::new(),
            phase: if system {
                Phase::Running
            } else {
                Phase::Invalid
            },
            offset: 0,
            origin: 0,
            continuity: 0,
        }),
    });
    write_output(output, Box::into_raw(clock) as usize)
}

pub unsafe extern "win64" fn MFCreatePresentationClock(output: *mut usize) -> i32 {
    create(false, None, output)
}

pub unsafe extern "win64" fn MFCreateSystemTimeSource(output: *mut usize) -> i32 {
    create(true, None, output)
}

pub(super) fn create_session_clock() -> Unknown {
    let mut source = 0;
    let mut clock = 0;
    create(true, None, &mut source);
    create(false, Some(Arc::new(Unknown(source))), &mut clock);
    Unknown(clock)
}

unsafe extern "win64" fn query(this: &Clock, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if iid.is_null() {
        return POINTER;
    }
    let iid = unsafe { iid.read_unaligned() };
    if !matches!(iid, IUNKNOWN | CLOCK)
        && iid
            != if this.system {
                TIME_SOURCE
            } else {
                PRESENTATION_CLOCK
            }
    {
        return 0x80004002u32 as i32;
    }
    add_ref(this);
    write_output(output, this as *const Clock as usize)
}

extern "win64" fn add_ref(this: &Clock) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Clock) -> u32 {
    let count = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    count
}

unsafe fn call_source(source: &Unknown, slot: usize, a: usize, b: usize, c: usize) -> i32 {
    let table = unsafe { *(source.0 as *const *const usize) };
    unsafe { crate::user32::call_guest_win64(table.add(slot).read(), source.0, a, b, c) as i32 }
}

fn snapshot_source(this: &Clock) -> Result<Arc<Unknown>, i32> {
    this.state.lock().unwrap().source.clone().ok_or(NO_SOURCE)
}

fn now(source: &Unknown) -> Result<(i64, i64), i32> {
    let (mut time, mut system) = (0, 0);
    let status = unsafe {
        call_source(
            source,
            4,
            0,
            &mut time as *mut i64 as usize,
            &mut system as *mut i64 as usize,
        )
    };
    if status < 0 {
        Err(status)
    } else {
        Ok((time, system))
    }
}

unsafe extern "win64" fn characteristics(this: &Clock, output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    if this.system {
        return write_output(output, 0x0e);
    }
    let source = match snapshot_source(this) {
        Ok(source) => source,
        Err(error) => return error,
    };
    let status = unsafe { call_source(&source, 3, output as usize, 0, 0) };
    if status >= 0 {
        unsafe { output.write_unaligned(output.read_unaligned() & !4) };
    }
    status
}

fn position(state: &State, now: i64) -> i64 {
    if state.phase == Phase::Running {
        state
            .offset
            .saturating_add(now.saturating_sub(state.origin))
    } else {
        state.offset
    }
}

unsafe extern "win64" fn correlated(
    this: &Clock,
    reserved: u32,
    clock: *mut i64,
    system: *mut i64,
) -> i32 {
    if clock.is_null() || system.is_null() {
        return POINTER;
    }
    if reserved != 0 {
        return INVALID;
    }
    if this.system {
        let now = MFGetSystemTime();
        write_output(clock, now);
        return write_output(system, now);
    }
    let source = match snapshot_source(this) {
        Ok(source) => source,
        Err(error) => return error,
    };
    let (now, system_time) = match now(&source) {
        Ok(now) => now,
        Err(error) => return error,
    };
    let state = this.state.lock().unwrap();
    if !state
        .source
        .as_ref()
        .is_some_and(|present| Arc::ptr_eq(present, &source))
    {
        return INVALID_REQUEST;
    }
    write_output(clock, position(&state, now));
    write_output(system, system_time)
}

extern "win64" fn continuity(this: &Clock, output: *mut u32) -> i32 {
    write_output(output, this.state.lock().unwrap().continuity)
}

extern "win64" fn phase(this: &Clock, reserved: u32, output: *mut u32) -> i32 {
    if reserved != 0 {
        return INVALID;
    }
    write_output(output, this.state.lock().unwrap().phase as u32)
}

unsafe extern "win64" fn properties(this: &Clock, output: *mut Properties) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    if this.system {
        return write_output(
            output,
            Properties {
                correlation_rate: 0,
                id: [0; 16],
                flags: 0,
                frequency: FREQUENCY,
                tolerance: 50_000,
                jitter: 10_000,
            },
        );
    }
    let source = match snapshot_source(this) {
        Ok(source) => source,
        Err(error) => return error,
    };
    unsafe { call_source(&source, 7, output as usize, 0, 0) }
}

extern "win64" fn underlying(this: &Clock, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    add_ref(this);
    write_output(output, this as *const Clock as usize)
}

unsafe extern "win64" fn set_source(this: &Clock, pointer: usize) -> i32 {
    if pointer == this as *const Clock as usize {
        return INVALID;
    }
    if pointer == 0 {
        return POINTER;
    }
    let table = unsafe { *(pointer as *const *const usize) };
    let mut source = 0;
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.read(),
            pointer,
            &TIME_SOURCE as *const u128 as usize,
            &mut source as *mut usize as usize,
            0,
        ) as i32
    };
    if status < 0 {
        return status;
    }
    if source == 0 {
        return INVALID;
    }
    let source = Unknown(source);
    let previous = {
        let mut state = this.state.lock().unwrap();
        if state.phase == Phase::Running {
            return INVALID_REQUEST;
        }
        state.continuity = state.continuity.wrapping_add(1);
        state.source.replace(Arc::new(source))
    };
    drop(previous);
    0
}

unsafe extern "win64" fn get_source(this: &Clock, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    match snapshot_source(this) {
        Ok(source) => write_output(output, unsafe { source.copy_pointer() }),
        Err(error) => error,
    }
}

unsafe extern "win64" fn get_time(this: &Clock, output: *mut i64) -> i32 {
    let mut system = 0;
    unsafe { correlated(this, 0, output, &mut system) }
}

unsafe extern "win64" fn add_sink(this: &Clock, pointer: usize) -> i32 {
    let Some(sink) = (unsafe { Unknown::retain(pointer) }) else {
        return POINTER;
    };
    let mut state = this.state.lock().unwrap();
    if state.sinks.iter().any(|known| known.0 == pointer) {
        return INVALID;
    }
    state.sinks.push(Arc::new(sink));
    0
}

extern "win64" fn remove_sink(this: &Clock, pointer: usize) -> i32 {
    let removed = {
        let mut state = this.state.lock().unwrap();
        let Some(index) = state.sinks.iter().position(|known| known.0 == pointer) else {
            return 0;
        };
        state.sinks.remove(index)
    };
    drop(removed);
    0
}

fn transition(this: &Clock, next: Phase, offset: Option<i64>) -> i32 {
    let source = match snapshot_source(this) {
        Ok(source) => source,
        Err(error) => return error,
    };
    let (now, system) = match now(&source) {
        Ok(now) => now,
        Err(error) => return error,
    };
    let (sinks, slot, position) = {
        let mut state = this.state.lock().unwrap();
        if !state
            .source
            .as_ref()
            .is_some_and(|present| Arc::ptr_eq(present, &source))
        {
            return INVALID_REQUEST;
        }
        if next == state.phase && offset.is_none() {
            return ALREADY_SET;
        }
        if next == Phase::Paused && state.phase != Phase::Running {
            return INVALID_REQUEST;
        }
        let slot = match next {
            Phase::Running if state.phase == Phase::Paused && offset.is_none() => 6,
            Phase::Running => 3,
            Phase::Stopped => 4,
            Phase::Paused => 5,
            Phase::Invalid => unreachable!(),
        };
        if offset.is_some() || next == Phase::Stopped {
            state.continuity = state.continuity.wrapping_add(1);
        }
        state.offset = offset.unwrap_or_else(|| position(&state, now));
        state.origin = now;
        state.phase = next;
        (state.sinks.clone(), slot, state.offset)
    };
    for sink in sinks {
        unsafe { call_source(&sink, slot, system as usize, position as usize, 0) };
    }
    0
}

extern "win64" fn start(this: &Clock, offset: i64) -> i32 {
    transition(this, Phase::Running, (offset != i64::MAX).then_some(offset))
}
extern "win64" fn stop(this: &Clock) -> i32 {
    transition(this, Phase::Stopped, None)
}
extern "win64" fn pause(this: &Clock) -> i32 {
    transition(this, Phase::Paused, None)
}

#[test]
fn presentation_time_advances_pauses_and_resumes() {
    let owner = create_session_clock();
    let clock = unsafe { &*(owner.0 as *const Clock) };
    let mut state = 0;
    let mut first = 0;
    let mut later = 0;
    assert_eq!(phase(clock, 0, &mut state), 0);
    assert_eq!(state, Phase::Invalid as u32);
    let mut source = 0;
    assert_eq!(unsafe { get_source(clock, &mut source) }, 0);
    let source = Unknown(source);
    assert_eq!(unsafe { set_source(clock, source.0) }, 0);
    assert_eq!(start(clock, 123_456), 0);
    assert_eq!(unsafe { get_time(clock, &mut first) }, 0);
    assert!(first >= 123_456);
    assert_eq!(pause(clock), 0);
    assert_eq!(unsafe { get_time(clock, &mut first) }, 0);
    std::thread::sleep(std::time::Duration::from_millis(1));
    assert_eq!(unsafe { get_time(clock, &mut later) }, 0);
    assert_eq!(first, later);
    assert_eq!(start(clock, i64::MAX), 0);
    std::thread::sleep(std::time::Duration::from_millis(1));
    assert_eq!(unsafe { get_time(clock, &mut later) }, 0);
    assert!(later > first);
    assert_eq!(stop(clock), 0);
    assert_eq!(phase(clock, 0, &mut state), 0);
    assert_eq!(state, Phase::Stopped as u32);
}
