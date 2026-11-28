//! Media Foundation source that presents the streams of several child sources.

use super::{
    descriptors,
    events::{self, Queue},
    media_type::Variant,
    topology_node::write_output,
    Unknown, INVALID, POINTER,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock, Weak},
};

const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const SOURCE: u128 = 0x668ac792b4a66b9c40c8aec7279a808d;
const STREAM: u128 = 0x5f82ec0611a742aa443f4ec6d182108f;
const GENERATOR: u128 = 0x7d1e030cdcea2cb64b89bcd52cd0bd52;
const CALLBACK: u128 = 0x7e4315ff7cab6a8d4f2a2354a27003cf;
const NO_INTERFACE: i32 = 0x80004002u32 as i32;
const REQUEST: i32 = 0xc00d36b2u32 as i32;
const SHUTDOWN: i32 = 0xc00d3e85u32 as i32;
const MAX_STREAMS: usize = 4096;

#[repr(C)]
struct Source {
    table: &'static [usize; 13],
    children: Vec<Child>,
    presentation: Unknown,
    events: Unknown,
    state: Mutex<State>,
    control: Mutex<()>,
    characteristics: u32,
}

struct Child {
    source: Unknown,
    presentation: Unknown,
    descriptors: Vec<Descriptor>,
}

struct Descriptor {
    original_id: u32,
    original: Unknown,
    aggregate: Unknown,
}

struct State {
    shutdown: bool,
    active: Vec<bool>,
    subscribed: Vec<bool>,
    ended: Vec<bool>,
    streams: BTreeMap<(usize, u32), Weak<Stream>>,
    generation: Option<Transition>,
}

struct Transition {
    event: u32,
    pending: Vec<bool>,
}

#[repr(C)]
struct Stream {
    table: &'static [usize; 10],
    source: Weak<Source>,
    child: Unknown,
    descriptor: Unknown,
}

#[repr(C)]
struct Relay {
    table: &'static [usize; 5],
    source: Weak<Source>,
    child: usize,
}

macro_rules! slots {
    ($($method:expr),+ $(,)?) => { [$(($method) as *const () as usize),+] };
}

unsafe fn call(object: usize, method: usize, a: usize, b: usize, c: usize) -> i32 {
    let table = unsafe { *(object as *const *const usize) };
    unsafe { crate::user32::call_guest_win64(table.add(method).read(), object, a, b, c) as i32 }
}

fn arg<T>(pointer: *const T) -> usize {
    pointer as usize
}

fn status(result: i32) -> Result<(), i32> {
    if result < 0 {
        Err(result)
    } else {
        Ok(())
    }
}

fn pointer(result: i32, output: usize) -> Result<Unknown, i32> {
    status(result)?;
    if output == 0 {
        Err(POINTER)
    } else {
        Ok(Unknown(output))
    }
}

fn get_object(object: usize, slot: usize) -> Result<Unknown, i32> {
    let mut out = 0;
    pointer(unsafe { call(object, slot, arg(&mut out), 0, 0) }, out)
}

fn number(object: usize, slot: usize) -> Result<u32, i32> {
    let mut out = 0;
    status(unsafe { call(object, slot, arg(&mut out), 0, 0) })?;
    Ok(out)
}

fn entry(presentation: usize, index: usize) -> Result<(bool, Unknown), i32> {
    let (mut selected, mut out) = (0i32, 0);
    let entry = pointer(
        unsafe { call(presentation, 34, index, arg(&mut selected), arg(&mut out)) },
        out,
    )?;
    Ok((selected != 0, entry))
}

fn indexed(object: usize, slot: usize, index: usize) -> Result<Unknown, i32> {
    let mut out = 0;
    pointer(unsafe { call(object, slot, index, arg(&mut out), 0) }, out)
}

fn duplicate_descriptor(original: &Unknown, id: u32) -> Result<Unknown, i32> {
    let handler = get_object(original.0, 34)?;
    let count = number(handler.0, 4)? as usize;
    if count == 0 || count > MAX_STREAMS {
        return Err(INVALID);
    }
    let owned_types = (0..count)
        .map(|index| indexed(handler.0, 5, index))
        .collect::<Result<Vec<_>, _>>()?;
    let types = owned_types.iter().map(|value| value.0).collect::<Vec<_>>();
    let mut output = 0;
    let descriptor = pointer(
        unsafe {
            descriptors::MFCreateStreamDescriptor(id, count as u32, types.as_ptr(), &mut output)
        },
        output,
    )?;
    status(unsafe { call(original.0, 32, descriptor.0, 0, 0) })?;
    if let Ok(current) = get_object(handler.0, 7) {
        let target = get_object(descriptor.0, 34)?;
        status(unsafe { call(target.0, 6, current.0, 0, 0) })?;
    }
    Ok(descriptor)
}

fn collect_sources(collection: usize) -> Result<(Vec<Child>, Unknown, u32), i32> {
    let count = number(collection, 3)? as usize;
    if count == 0 || count > MAX_STREAMS {
        return Err(INVALID);
    }
    let mut children = Vec::new();
    let mut descriptors = Vec::new();
    let mut features = 0xee;
    let mut union = 0;
    for index in 0..count {
        let object = indexed(collection, 4, index)?;
        let mut source = 0;
        let source = pointer(
            unsafe { call(object.0, 0, arg(&SOURCE), arg(&mut source), 0) },
            source,
        )?;
        if children
            .iter()
            .any(|child: &Child| child.source.0 == source.0)
        {
            return Err(INVALID);
        }
        let characteristics = number(source.0, 7)?;
        features &= characteristics;
        union |= characteristics & 0x9; // Live and slow seek are inherited from any child.
        let presentation = get_object(source.0, 8)?;
        let stream_count = number(presentation.0, 33)? as usize;
        if stream_count == 0 || stream_count > MAX_STREAMS - descriptors.len() {
            return Err(INVALID);
        }
        let mut child_descriptors = Vec::new();
        for index in 0..stream_count {
            let (selected, original) = entry(presentation.0, index)?;
            let original_id = number(original.0, 33)?;
            let aggregate = duplicate_descriptor(&original, descriptors.len() as u32)?;
            descriptors.push((aggregate.0, selected));
            child_descriptors.push(Descriptor {
                original_id,
                original,
                aggregate,
            });
        }
        children.push(Child {
            source,
            presentation,
            descriptors: child_descriptors,
        });
    }
    let entries = descriptors
        .iter()
        .map(|(pointer, _)| *pointer)
        .collect::<Vec<_>>();
    let mut output = 0;
    let presentation = pointer(
        unsafe {
            descriptors::MFCreatePresentationDescriptor(
                entries.len() as u32,
                entries.as_ptr(),
                &mut output,
            )
        },
        output,
    )?;
    for (index, &(_, selected)) in descriptors.iter().enumerate() {
        if selected {
            status(unsafe { call(presentation.0, 35, index, 0, 0) })?;
        }
    }
    Ok((children, presentation, features | union))
}

pub unsafe extern "win64" fn MFCreateAggregateSource(collection: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    if collection == 0 {
        return POINTER;
    }
    let (children, presentation, characteristics) = match collect_sources(collection) {
        Ok(value) => value,
        Err(result) => return result,
    };
    let mut queue = 0;
    let events = match pointer(unsafe { events::MFCreateEventQueue(&mut queue) }, queue) {
        Ok(queue) => queue,
        Err(result) => return result,
    };
    let initial = vec![false; children.len()];
    let source = Arc::new(Source {
        table: source_table(),
        children,
        presentation,
        events,
        state: Mutex::new(State {
            shutdown: false,
            active: initial.clone(),
            subscribed: initial.clone(),
            ended: initial,
            streams: BTreeMap::new(),
            generation: None,
        }),
        control: Mutex::new(()),
        characteristics,
    });
    write_output(out, Arc::into_raw(source) as usize)
}

fn source_table() -> &'static [usize; 13] {
    static TABLE: OnceLock<[usize; 13]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            query_source,
            keep::<Source>,
            release::<Source>,
            get_event,
            begin_event,
            end_event,
            queue_event,
            characteristics,
            presentation,
            start,
            stop,
            pause,
            shutdown
        )
    })
}

fn stream_table() -> &'static [usize; 10] {
    static TABLE: OnceLock<[usize; 10]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            query_stream,
            keep::<Stream>,
            release::<Stream>,
            stream_get,
            stream_begin,
            stream_end,
            stream_queue,
            stream_source,
            stream_descriptor,
            request_sample
        )
    })
}

fn relay_table() -> &'static [usize; 5] {
    static TABLE: OnceLock<[usize; 5]> = OnceLock::new();
    TABLE.get_or_init(|| {
        slots!(
            query_relay,
            keep::<Relay>,
            release::<Relay>,
            relay_parameters,
            invoke
        )
    })
}

unsafe extern "win64" fn keep<T>(this: *const T) -> u32 {
    unsafe { Arc::increment_strong_count(this) };
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    Arc::strong_count(&owner) as u32
}

unsafe extern "win64" fn release<T>(this: *const T) -> u32 {
    let owner = unsafe { Arc::from_raw(this) };
    (Arc::strong_count(&owner) - 1) as u32
}

unsafe fn query<T>(this: *const T, iid: *const u128, out: *mut usize, known: &[u128]) -> i32 {
    if out.is_null() || iid.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    let iid = unsafe { iid.read_unaligned() };
    if iid != IUNKNOWN && !known.contains(&iid) {
        return NO_INTERFACE;
    }
    unsafe { keep(this) };
    write_output(out, this as usize)
}

unsafe extern "win64" fn query_source(
    this: *const Source,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(this, iid, out, &[GENERATOR, SOURCE]) }
}
unsafe extern "win64" fn query_stream(
    this: *const Stream,
    iid: *const u128,
    out: *mut usize,
) -> i32 {
    unsafe { query(this, iid, out, &[GENERATOR, STREAM]) }
}
unsafe extern "win64" fn query_relay(this: *const Relay, iid: *const u128, out: *mut usize) -> i32 {
    unsafe { query(this, iid, out, &[CALLBACK]) }
}

impl Source {
    fn queue(&self) -> &Queue {
        unsafe { &*(self.events.0 as *const Queue) }
    }

    fn announce(&self, event: u32, status: i32, value: usize) {
        unsafe { events::queue_unknown(self.queue(), event, &0, status, value) };
    }

    fn check(&self) -> Result<(), i32> {
        if self.state.lock().unwrap().shutdown {
            Err(SHUTDOWN)
        } else {
            Ok(())
        }
    }

    fn subscribe(self: &Arc<Self>, child: usize) -> Result<(), i32> {
        {
            let mut state = self.state.lock().unwrap();
            if state.shutdown {
                return Err(SHUTDOWN);
            }
            if state.subscribed[child] {
                return Ok(());
            }
            state.subscribed[child] = true;
        }
        let relay = Unknown(Arc::into_raw(Arc::new(Relay {
            table: relay_table(),
            source: Arc::downgrade(self),
            child,
        })) as usize);
        let result = status(unsafe { call(self.children[child].source.0, 4, relay.0, 0, 0) });
        if result.is_err() {
            self.state.lock().unwrap().subscribed[child] = false;
        }
        result
    }

    fn transition(&self, child: usize, event: u32, status: i32) {
        let settled = {
            let mut state = self.state.lock().unwrap();
            let Some(transition) = state.generation.as_mut() else {
                return;
            };
            if transition.event != event || !transition.pending[child] {
                return;
            }
            transition.pending[child] = false;
            if status < 0 || !transition.pending.iter().any(|pending| *pending) {
                state.generation = None;
                true
            } else {
                false
            }
        };
        if settled {
            self.announce(event, status, 0);
        }
    }
}

unsafe extern "win64" fn get_event(this: &Source, flags: u32, out: *mut usize) -> i32 {
    unsafe { events::get(this.queue(), flags, out) }
}
unsafe extern "win64" fn begin_event(this: &Source, callback: usize, state: usize) -> i32 {
    unsafe { events::begin(this.queue(), callback, state) }
}
unsafe extern "win64" fn end_event(this: &Source, result: usize, out: *mut usize) -> i32 {
    unsafe { events::end(this.queue(), result, out) }
}
unsafe extern "win64" fn queue_event(
    this: &Source,
    kind: u32,
    extended: *const u128,
    status: i32,
    value: *const Variant,
) -> i32 {
    unsafe { events::queue_variant(this.queue(), kind, extended, status, value) }
}

extern "win64" fn characteristics(this: &Source, out: *mut u32) -> i32 {
    this.check()
        .map_or_else(|hr| hr, |_| write_output(out, this.characteristics))
}

extern "win64" fn presentation(this: &Source, out: *mut usize) -> i32 {
    this.check().map_or_else(
        |hr| hr,
        |_| unsafe { call(this.presentation.0, 37, arg(out), 0, 0) },
    )
}

fn selected_children(this: &Source, requested: usize) -> Result<Vec<Option<Unknown>>, i32> {
    if requested == 0 {
        return Err(POINTER);
    }
    let expected = this
        .children
        .iter()
        .map(|child| child.descriptors.len())
        .sum();
    if number(requested, 33)? as usize != expected {
        return Err(INVALID);
    }
    let mut offset = 0;
    let mut selections = Vec::new();
    for child in &this.children {
        let cloned = get_object(child.presentation.0, 37)?;
        let mut active = false;
        for (index, descriptor) in child.descriptors.iter().enumerate() {
            let (selected, entry) = entry(requested, offset)?;
            if entry.0 != descriptor.aggregate.0 {
                return Err(INVALID);
            }
            offset += 1;
            status(unsafe { call(cloned.0, if selected { 35 } else { 36 }, index, 0, 0) })?;
            if selected {
                let output_handler = get_object(entry.0, 34)?;
                if let Ok(media) = get_object(output_handler.0, 7) {
                    let input_handler = get_object(descriptor.original.0, 34)?;
                    status(unsafe { call(input_handler.0, 6, media.0, 0, 0) })?;
                }
                active = true;
            }
        }
        selections.push(active.then_some(cloned));
    }
    if !selections.iter().any(Option::is_some) {
        return Err(INVALID);
    }
    Ok(selections)
}

unsafe extern "win64" fn start(
    this: *const Source,
    requested: usize,
    format: *const u128,
    position: *const Variant,
) -> i32 {
    let owner = std::mem::ManuallyDrop::new(unsafe { Arc::from_raw(this) });
    let this = &*owner;
    let Ok(_control) = this.control.try_lock() else {
        return REQUEST;
    };
    let start = || {
        this.check()?;
        if this.state.lock().unwrap().generation.is_some() {
            return Err(REQUEST);
        }
        let selections = selected_children(this, requested)?;
        let active = selections.iter().map(Option::is_some).collect::<Vec<_>>();
        for (index, &selected) in active.iter().enumerate() {
            if selected {
                owner.subscribe(index)?;
            }
        }
        let previous = {
            let mut state = this.state.lock().unwrap();
            state.ended.fill(false);
            state.generation = Some(Transition {
                event: 201,
                pending: active.clone(),
            });
            std::mem::replace(&mut state.active, active)
        };
        let mut started = previous.clone();
        for (index, (child, selection)) in this.children.iter().zip(selections).enumerate() {
            let selected = selection.is_some();
            let result = match selection {
                Some(selection) => unsafe {
                    call(child.source.0, 9, selection.0, arg(format), arg(position))
                },
                None if previous[index] => unsafe { call(child.source.0, 10, 0, 0, 0) },
                None => 0,
            };
            if result < 0 {
                this.state.lock().unwrap().generation = None;
                for (child, active) in this.children.iter().zip(&started) {
                    if *active {
                        unsafe { call(child.source.0, 10, 0, 0, 0) };
                    }
                }
                this.state.lock().unwrap().active.fill(false);
                return Err(result);
            }
            started[index] = selected;
        }
        Ok(())
    };
    start().err().unwrap_or(0)
}

fn control(this: &Source, method: usize, event: u32) -> i32 {
    let Ok(_control) = this.control.try_lock() else {
        return REQUEST;
    };
    let active = {
        let mut state = this.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        if state.generation.is_some() {
            return REQUEST;
        }
        let active = state.active.clone();
        if !active.iter().any(|value| *value) {
            return REQUEST;
        }
        state.generation = Some(Transition {
            event,
            pending: active.clone(),
        });
        active
    };
    for (index, (child, active)) in this.children.iter().zip(active).enumerate() {
        if !active {
            continue;
        }
        let result = unsafe { call(child.source.0, method, 0, 0, 0) };
        if result < 0 {
            this.state.lock().unwrap().generation = None;
            return result;
        }
        if method == 10 {
            this.state.lock().unwrap().active[index] = false;
        }
    }
    0
}

extern "win64" fn stop(this: &Source) -> i32 {
    control(this, 10, 207)
}
extern "win64" fn pause(this: &Source) -> i32 {
    control(this, 11, 209)
}

extern "win64" fn shutdown(this: &Source) -> i32 {
    let Ok(_control) = this.control.try_lock() else {
        return REQUEST;
    };
    {
        let mut state = this.state.lock().unwrap();
        if state.shutdown {
            return SHUTDOWN;
        }
        state.shutdown = true;
    }
    events::shutdown(this.queue());
    for child in &this.children {
        unsafe { call(child.source.0, 12, 0, 0, 0) };
    }
    0
}

impl Drop for Source {
    fn drop(&mut self) {
        events::shutdown(self.queue());
    }
}

extern "win64" fn relay_parameters(_: &Relay, _: *mut u32, _: *mut u32) -> i32 {
    0x80004001u32 as i32
}

fn stream_event(
    source: &Arc<Source>,
    index: usize,
    event: &Unknown,
    kind: u32,
    hr: i32,
) -> Result<(), i32> {
    let mut value = Variant {
        kind: 0,
        reserved: [0; 3],
        low: 0,
        high: 0,
    };
    status(unsafe { call(event.0, 36, arg(&mut value), 0, 0) })?;
    if value.kind != 13 || value.low == 0 {
        crate::ole::PropVariantClear((&mut value as *mut Variant).cast());
        return Err(INVALID);
    }
    let child = Unknown(value.low as usize);
    let descriptor = get_object(child.0, 8)?;
    let id = number(descriptor.0, 33)?;
    let mapping = source.children[index]
        .descriptors
        .iter()
        .find(|descriptor| descriptor.original_id == id)
        .ok_or(INVALID)?;
    let stream = {
        let mut state = source.state.lock().unwrap();
        if state.shutdown || !state.active[index] {
            return Ok(());
        }
        let key = (index, id);
        if let Some(stream) = state
            .streams
            .get(&key)
            .and_then(Weak::upgrade)
            .filter(|stream| stream.child.0 == child.0)
        {
            stream
        } else {
            let stream = Arc::new(Stream {
                table: stream_table(),
                source: Arc::downgrade(source),
                child,
                descriptor: unsafe { Unknown::retain(mapping.aggregate.0).unwrap() },
            });
            state.streams.insert(key, Arc::downgrade(&stream));
            stream
        }
    };
    let stream = Unknown(Arc::into_raw(stream) as usize);
    source.announce(kind, hr, stream.0);
    Ok(())
}

unsafe extern "win64" fn invoke(this: &Relay, result: usize) -> i32 {
    let Some(source) = this.source.upgrade() else {
        return SHUTDOWN;
    };
    if source.check().is_err() {
        return SHUTDOWN;
    }
    let child = &source.children[this.child].source;
    let mut output = 0;
    let event = match pointer(
        unsafe { call(child.0, 5, result, arg(&mut output), 0) },
        output,
    ) {
        Ok(event) => event,
        Err(result) => {
            source.state.lock().unwrap().subscribed[this.child] = false;
            source.announce(1, result, 0);
            return result;
        }
    };
    let mut hr = 0;
    unsafe { call(event.0, 35, arg(&mut hr), 0, 0) };
    match number(event.0, 33) {
        Ok(kind @ (205 | 206)) if hr >= 0 => {
            if let Err(error) = stream_event(&source, this.child, &event, kind, hr) {
                source.announce(1, error, 0);
            }
        }
        Ok(kind @ (201 | 207 | 209)) => source.transition(this.child, kind, hr),
        Ok(203) => source.transition(this.child, 201, hr),
        Ok(211) => {
            let ended = {
                let mut state = source.state.lock().unwrap();
                if !state.active[this.child] || state.ended[this.child] {
                    false
                } else {
                    state.ended[this.child] = true;
                    state
                        .active
                        .iter()
                        .zip(&state.ended)
                        .all(|(&active, &ended)| !active || ended)
                }
            };
            if ended {
                source.announce(211, hr, 0);
            }
        }
        Ok(_) => {
            events::push(source.queue(), event);
        }
        _ => {}
    }
    if source.check().is_err() {
        return SHUTDOWN;
    }
    let result = unsafe { call(child.0, 4, arg(this), 0, 0) };
    if result < 0 {
        source.state.lock().unwrap().subscribed[this.child] = false;
        source.announce(1, result, 0);
    }
    result
}

unsafe extern "win64" fn stream_get(this: &Stream, flags: u32, out: *mut usize) -> i32 {
    unsafe { call(this.child.0, 3, flags as usize, arg(out), 0) }
}
extern "win64" fn stream_begin(this: &Stream, callback: usize, state: usize) -> i32 {
    unsafe { call(this.child.0, 4, callback, state, 0) }
}
unsafe extern "win64" fn stream_end(this: &Stream, result: usize, out: *mut usize) -> i32 {
    unsafe { call(this.child.0, 5, result, arg(out), 0) }
}
unsafe extern "win64" fn stream_queue(
    this: &Stream,
    event: u32,
    extension: *const u128,
    status: i32,
    value: *const Variant,
) -> i32 {
    let table = unsafe { *(this.child.0 as *const *const usize) };
    let method: unsafe extern "win64" fn(usize, u32, *const u128, i32, *const Variant) -> i32 =
        unsafe { std::mem::transmute(table.add(6).read()) };
    unsafe { method(this.child.0, event, extension, status, value) }
}
extern "win64" fn stream_source(this: &Stream, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, 0);
    match this
        .source
        .upgrade()
        .filter(|source| source.check().is_ok())
    {
        Some(source) => write_output(out, Arc::into_raw(source) as usize),
        None => SHUTDOWN,
    }
}
extern "win64" fn stream_descriptor(this: &Stream, out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    write_output(out, unsafe { this.descriptor.copy_pointer() })
}
extern "win64" fn request_sample(this: &Stream, token: usize) -> i32 {
    unsafe { call(this.child.0, 9, token, 0, 0) }
}
