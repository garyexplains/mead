//! IMFTopologyNode attributes, associated objects, and stream connections.

use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};

use super::{
    INVALID, POINTER, Unknown,
    media_type::{self, MediaType},
};

const IID: u128 = 0x30c45dd5cfba3f824bc8f6da83cf873a;
const NOT_FOUND: i32 = 0xc00d36d5u32 as i32;
const INVALID_INDEX: i32 = 0xc00d36bfu32 as i32;
const FAIL: i32 = 0x80004005u32 as i32;

static CONNECTIONS: Mutex<()> = Mutex::new(());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
pub(super) struct Node {
    attributes: MediaType,
    pub(super) kind: u32,
    pub(super) id: AtomicU64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    object: Option<Arc<Unknown>>,
    inputs: Streams,
    outputs: Streams,
}

#[derive(Default)]
struct Streams {
    count: u32,
    types: BTreeMap<u32, Arc<Unknown>>,
    edges: BTreeMap<u32, (Unknown, u32)>,
}

pub(super) fn vtable() -> &'static [usize; 49] {
    static TABLE: OnceLock<[usize; 49]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 49];
        table[..33].copy_from_slice(media_type::attributes_vtable());
        table[0] = query as *const () as usize;
        table[2] = release as *const () as usize;
        let methods = [
            set_object as *const (),
            get_object as _,
            get_kind as _,
            get_id as _,
            set_id as _,
            input_count as _,
            output_count as _,
            connect as _,
            disconnect as _,
            get_input as _,
            get_output as _,
            set_output_type as _,
            get_output_type as _,
            set_input_type as _,
            get_input_type as _,
            clone_from as _,
        ];
        for (slot, method) in table[33..].iter_mut().zip(methods) {
            *slot = method as usize;
        }
        table
    })
}

pub unsafe extern "win64" fn MFCreateTopologyNode(kind: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if kind > 3 {
        return INVALID;
    }
    let id = (u64::from(std::process::id()) << 32) | NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let node = Box::new(Node {
        attributes: MediaType::new(vtable().as_ptr()),
        kind,
        id: AtomicU64::new(id),
        state: Mutex::new(State::default()),
    });
    unsafe { output.write_unaligned(Box::into_raw(node) as usize) };
    0
}

unsafe extern "win64" fn query(node: &Node, iid: *const u128, output: *mut usize) -> i32 {
    if !iid.is_null() && !output.is_null() && unsafe { iid.read_unaligned() } == IID {
        media_type::add_ref(&node.attributes);
        unsafe { output.write_unaligned(address(node)) };
        return 0;
    }
    unsafe { media_type::query(&node.attributes, iid, output) }
}

unsafe extern "win64" fn release(node: *mut Node) -> u32 {
    let count = unsafe { (*node).attributes.release_ref() };
    if count == 0 {
        drop(unsafe { Box::from_raw(node) });
    }
    count
}

fn address(node: &Node) -> usize {
    node as *const Node as usize
}

pub(super) unsafe fn native_node(pointer: usize) -> bool {
    pointer != 0 && unsafe { (pointer as *const *const usize).read() } == vtable().as_ptr()
}

pub(super) fn write_output<T>(output: *mut T, value: T) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(value) };
    0
}

unsafe extern "win64" fn set_object(node: &Node, pointer: usize) -> i32 {
    let object = unsafe { Unknown::retain(pointer) }.map(Arc::new);
    let previous = std::mem::replace(&mut node.state.lock().unwrap().object, object);
    drop(previous);
    0
}

unsafe fn get_object_ref(object: Option<Arc<Unknown>>, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    if let Some(object) = object {
        unsafe { output.write_unaligned(object.copy_pointer()) };
        0
    } else {
        unsafe { output.write_unaligned(0) };
        NOT_FOUND
    }
}

unsafe extern "win64" fn get_object(node: &Node, output: *mut usize) -> i32 {
    let object = node.state.lock().unwrap().object.clone();
    unsafe { get_object_ref(object, output) }
}

extern "win64" fn get_kind(node: &Node, output: *mut u32) -> i32 {
    write_output(output, node.kind)
}

extern "win64" fn get_id(node: &Node, output: *mut u64) -> i32 {
    write_output(output, node.id.load(Ordering::Relaxed))
}

extern "win64" fn set_id(node: &Node, id: u64) -> i32 {
    node.id.store(id, Ordering::Relaxed);
    0
}

extern "win64" fn input_count(node: &Node, output: *mut u32) -> i32 {
    write_output(output, node.state.lock().unwrap().inputs.count)
}

extern "win64" fn output_count(node: &Node, output: *mut u32) -> i32 {
    write_output(output, node.state.lock().unwrap().outputs.count)
}

fn unlink(node: &Node, index: u32, released: &mut Vec<Unknown>) -> bool {
    let edge = node.state.lock().unwrap().outputs.edges.remove(&index);
    let Some((peer, input)) = edge else {
        return false;
    };
    let other = unsafe { &*(peer.0 as *const Node) };
    if let Some((back, _)) = other.state.lock().unwrap().inputs.edges.remove(&input) {
        released.push(back);
    }
    released.push(peer);
    true
}

pub(super) unsafe extern "win64" fn connect(
    node: &Node,
    output: u32,
    peer: usize,
    input: u32,
) -> i32 {
    if !unsafe { native_node(peer) } || output == u32::MAX || input == u32::MAX {
        return INVALID;
    }
    let other = unsafe { &*(peer as *const Node) };
    if node.kind == 0 || other.kind == 1 {
        return FAIL;
    }
    let mut released = Vec::new();
    let _lock = CONNECTIONS.lock().unwrap();
    unlink(node, output, &mut released);
    let incoming = other
        .state
        .lock()
        .unwrap()
        .inputs
        .edges
        .get(&input)
        .map(|(source, stream)| (source.0, *stream));
    if let Some((source, stream)) = incoming {
        unlink(unsafe { &*(source as *const Node) }, stream, &mut released);
    }
    let forward = unsafe { Unknown::retain(peer) }.unwrap();
    let backward = unsafe { Unknown::retain(address(node)) }.unwrap();
    {
        let mut state = node.state.lock().unwrap();
        state.outputs.count = state.outputs.count.max(output + 1);
        state.outputs.edges.insert(output, (forward, input));
    }
    {
        let mut state = other.state.lock().unwrap();
        state.inputs.count = state.inputs.count.max(input + 1);
        state.inputs.edges.insert(input, (backward, output));
    }
    0
}

extern "win64" fn disconnect(node: &Node, output: u32) -> i32 {
    let mut released = Vec::new();
    let _lock = CONNECTIONS.lock().unwrap();
    if unlink(node, output, &mut released) {
        0
    } else {
        NOT_FOUND
    }
}

unsafe fn get_edge(
    node: &Node,
    index: u32,
    peer: *mut usize,
    stream: *mut u32,
    input: bool,
) -> i32 {
    if peer.is_null() || stream.is_null() {
        return POINTER;
    }
    unsafe { peer.write_unaligned(0) };
    let _lock = CONNECTIONS.lock().unwrap();
    let state = node.state.lock().unwrap();
    let streams = if input { &state.inputs } else { &state.outputs };
    if let Some((target, target_index)) = streams.edges.get(&index) {
        unsafe {
            peer.write_unaligned(target.copy_pointer());
            stream.write_unaligned(*target_index);
        }
        0
    } else if index >= streams.count {
        INVALID_INDEX
    } else {
        NOT_FOUND
    }
}

unsafe extern "win64" fn get_input(
    node: &Node,
    index: u32,
    peer: *mut usize,
    stream: *mut u32,
) -> i32 {
    unsafe { get_edge(node, index, peer, stream, true) }
}
unsafe extern "win64" fn get_output(
    node: &Node,
    index: u32,
    peer: *mut usize,
    stream: *mut u32,
) -> i32 {
    unsafe { get_edge(node, index, peer, stream, false) }
}

unsafe fn set_type(node: &Node, index: u32, object: usize, input: bool) -> i32 {
    if index == u32::MAX || input && node.kind == 3 && index != 0 {
        return INVALID;
    }
    if (input && node.kind == 1) || (!input && node.kind == 0) {
        return FAIL;
    }
    let preferred = unsafe { Unknown::retain(object) }.map(Arc::new);
    let previous = {
        let mut state = node.state.lock().unwrap();
        let streams = if input {
            &mut state.inputs
        } else {
            &mut state.outputs
        };
        streams.count = streams.count.max(index + 1);
        if let Some(preferred) = preferred {
            streams.types.insert(index, preferred)
        } else {
            streams.types.remove(&index)
        }
    };
    drop(previous);
    0
}

unsafe fn get_type(node: &Node, index: u32, output: *mut usize, input: bool) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let preferred = {
        let state = node.state.lock().unwrap();
        let streams = if input { &state.inputs } else { &state.outputs };
        if index >= streams.count {
            unsafe { output.write_unaligned(0) };
            return INVALID_INDEX;
        }
        streams.types.get(&index).cloned()
    };
    unsafe { get_object_ref(preferred, output) }
}

pub(super) unsafe extern "win64" fn set_output_type(node: &Node, index: u32, object: usize) -> i32 {
    unsafe { set_type(node, index, object, false) }
}
pub(super) unsafe extern "win64" fn get_output_type(
    node: &Node,
    index: u32,
    output: *mut usize,
) -> i32 {
    unsafe { get_type(node, index, output, false) }
}
pub(super) unsafe extern "win64" fn set_input_type(node: &Node, index: u32, object: usize) -> i32 {
    unsafe { set_type(node, index, object, true) }
}
pub(super) unsafe extern "win64" fn get_input_type(
    node: &Node,
    index: u32,
    output: *mut usize,
) -> i32 {
    unsafe { get_type(node, index, output, true) }
}

pub(super) unsafe extern "win64" fn clone_from(node: &Node, source: usize) -> i32 {
    if !unsafe { native_node(source) } {
        return INVALID;
    }
    if address(node) == source {
        return 0;
    }
    let source = unsafe { &*(source as *const Node) };
    if source.kind != node.kind {
        return INVALID;
    }
    let (object, inputs, outputs) = {
        let state = source.state.lock().unwrap();
        (
            state.object.clone(),
            (state.inputs.count, state.inputs.types.clone()),
            (state.outputs.count, state.outputs.types.clone()),
        )
    };
    let previous = {
        let mut state = node.state.lock().unwrap();
        state.inputs.count = state.inputs.count.max(inputs.0);
        state.outputs.count = state.outputs.count.max(outputs.0);
        (
            std::mem::replace(&mut state.object, object),
            std::mem::replace(&mut state.inputs.types, inputs.1),
            std::mem::replace(&mut state.outputs.types, outputs.1),
        )
    };
    drop(previous);
    node.id
        .store(source.id.load(Ordering::Relaxed), Ordering::Relaxed);
    unsafe { media_type::copy_all(&source.attributes, &node.attributes) }
}

#[test]
fn reconnecting_an_input_releases_the_old_edge() {
    unsafe {
        let (mut first, mut second, mut sink) = (0, 0, 0);
        assert_eq!(MFCreateTopologyNode(1, &mut first), 0);
        assert_eq!(MFCreateTopologyNode(1, &mut second), 0);
        assert_eq!(MFCreateTopologyNode(0, &mut sink), 0);
        let first_node = &*(first as *const Node);
        let second_node = &*(second as *const Node);
        let sink_node = &*(sink as *const Node);
        assert_eq!(connect(first_node, 2, sink, 3), 0);
        assert_eq!(connect(second_node, 1, sink, 3), 0);
        let (mut peer, mut stream) = (0, 0);
        assert_eq!(get_output(first_node, 2, &mut peer, &mut stream), NOT_FOUND);
        assert_eq!(get_input(sink_node, 3, &mut peer, &mut stream), 0);
        assert_eq!((peer, stream), (second, 1));
        assert_eq!(release(peer as *mut Node), 2);
        assert_eq!(disconnect(second_node, 1), 0);
        assert_eq!(release(first as *mut Node), 0);
        assert_eq!(release(second as *mut Node), 0);
        assert_eq!(release(sink as *mut Node), 0);
    }
}

pub(super) fn disconnect_all(node: &Node) {
    let mut released = Vec::new();
    let _lock = CONNECTIONS.lock().unwrap();
    let outputs = node
        .state
        .lock()
        .unwrap()
        .outputs
        .edges
        .keys()
        .copied()
        .collect::<Vec<_>>();
    for output in outputs {
        unlink(node, output, &mut released);
    }
    let inputs = node
        .state
        .lock()
        .unwrap()
        .inputs
        .edges
        .values()
        .map(|(source, stream)| (source.0, *stream))
        .collect::<Vec<_>>();
    for (source, stream) in inputs {
        unlink(unsafe { &*(source as *const Node) }, stream, &mut released);
    }
}

pub(super) fn outgoing(node: &Node) -> Vec<(u32, usize, u32)> {
    let _lock = CONNECTIONS.lock().unwrap();
    node.state
        .lock()
        .unwrap()
        .outputs
        .edges
        .iter()
        .map(|(&output, (peer, input))| (output, peer.0, *input))
        .collect()
}
