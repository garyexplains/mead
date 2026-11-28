//! IMFTopology graph ownership and node enumeration.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};

use super::{
    INVALID, POINTER, Unknown, collection,
    media_type::{self, MediaType},
    topology_node::{self, Node, write_output},
};

const IID: u128 = 0x33c45dd5cfba3f824bc8f6da83cf873a;
const INVALID_INDEX: i32 = 0xc00d36bfu32 as i32;
const NOT_FOUND: i32 = 0xc00d36d5u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007000eu32 as i32;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
pub(super) struct Topology {
    pub(super) attributes: MediaType,
    pub(super) id: AtomicU64,
    pub(super) nodes: Mutex<Vec<Arc<Unknown>>>,
}

impl Drop for Topology {
    fn drop(&mut self) {
        disconnect_nodes(self.nodes.get_mut().unwrap());
    }
}

pub(super) fn vtable() -> &'static [usize; 43] {
    static TABLE: OnceLock<[usize; 43]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 43];
        table[..33].copy_from_slice(media_type::attributes_vtable());
        table[0] = query as *const () as usize;
        table[2] = release as *const () as usize;
        let methods = [
            get_id as *const (),
            add_node as _,
            remove_node as _,
            get_count as _,
            get_node as _,
            clear as _,
            clone_from as _,
            get_node_by_id as _,
            source_nodes as _,
            output_nodes as _,
        ];
        for (slot, method) in table[33..].iter_mut().zip(methods) {
            *slot = method as usize;
        }
        table
    })
}

pub unsafe extern "win64" fn MFCreateTopology(output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let topology = Box::new(Topology {
        attributes: MediaType::new(vtable().as_ptr()),
        id: AtomicU64::new(NEXT_ID.fetch_add(1, Ordering::Relaxed)),
        nodes: Mutex::new(Vec::new()),
    });
    write_output(output, Box::into_raw(topology) as usize)
}

unsafe extern "win64" fn query(this: &Topology, iid: *const u128, output: *mut usize) -> i32 {
    if !iid.is_null() && !output.is_null() && unsafe { iid.read_unaligned() } == IID {
        media_type::add_ref(&this.attributes);
        return write_output(output, this as *const Topology as usize);
    }
    unsafe { media_type::query(&this.attributes, iid, output) }
}

unsafe extern "win64" fn release(this: *mut Topology) -> u32 {
    let count = unsafe { (*this).attributes.release_ref() };
    if count == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    count
}

pub(super) fn native_node(reference: &Unknown) -> &Node {
    // Only pointers with the native topology-node vtable enter this graph.
    unsafe { &*(reference.0 as *const Node) }
}

fn disconnect_nodes(nodes: &[Arc<Unknown>]) {
    for node in nodes {
        topology_node::disconnect_all(native_node(node));
    }
}

extern "win64" fn get_id(this: &Topology, output: *mut u64) -> i32 {
    write_output(output, this.id.load(Ordering::Relaxed))
}

unsafe extern "win64" fn add_node(this: &Topology, pointer: usize) -> i32 {
    if pointer == 0 {
        return POINTER;
    }
    if !unsafe { topology_node::native_node(pointer) } {
        return INVALID;
    }
    let node = unsafe { Unknown::retain(pointer) }.unwrap();
    let id = native_node(&node).id.load(Ordering::Relaxed);
    let mut nodes = this.nodes.lock().unwrap();
    if nodes
        .iter()
        .any(|present| native_node(present).id.load(Ordering::Relaxed) == id)
    {
        return INVALID;
    }
    if nodes.len() == usize::from(u16::MAX) || nodes.try_reserve(1).is_err() {
        return OUT_OF_MEMORY;
    }
    nodes.push(Arc::new(node));
    0
}

extern "win64" fn remove_node(this: &Topology, pointer: usize) -> i32 {
    let removed = {
        let mut nodes = this.nodes.lock().unwrap();
        let Some(index) = nodes.iter().position(|node| node.0 == pointer) else {
            return INVALID;
        };
        nodes.remove(index)
    };
    topology_node::disconnect_all(native_node(&removed));
    0
}

extern "win64" fn get_count(this: &Topology, output: *mut u16) -> i32 {
    write_output(output, this.nodes.lock().unwrap().len() as u16)
}

unsafe fn return_node(node: Option<Arc<Unknown>>, output: *mut usize, missing: i32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    if let Some(node) = node {
        write_output(output, unsafe { node.copy_pointer() })
    } else {
        write_output(output, 0);
        missing
    }
}

unsafe extern "win64" fn get_node(this: &Topology, index: u16, output: *mut usize) -> i32 {
    let node = this.nodes.lock().unwrap().get(index as usize).cloned();
    unsafe { return_node(node, output, INVALID_INDEX) }
}

unsafe extern "win64" fn get_node_by_id(this: &Topology, id: u64, output: *mut usize) -> i32 {
    let node = this
        .nodes
        .lock()
        .unwrap()
        .iter()
        .find(|node| native_node(node).id.load(Ordering::Relaxed) == id)
        .cloned();
    unsafe { return_node(node, output, NOT_FOUND) }
}

extern "win64" fn clear(this: &Topology) -> i32 {
    let nodes = std::mem::take(&mut *this.nodes.lock().unwrap());
    disconnect_nodes(&nodes);
    0
}

pub(super) unsafe extern "win64" fn clone_from(this: &Topology, source: usize) -> i32 {
    if source == 0 || unsafe { (source as *const *const usize).read() } != vtable().as_ptr() {
        return INVALID;
    }
    let source = unsafe { &*(source as *const Topology) };
    if std::ptr::eq(this, source) {
        return 0;
    }

    let originals = source.nodes.lock().unwrap().clone();
    let mut copies = Vec::with_capacity(originals.len());
    let mut indices = HashMap::with_capacity(originals.len());
    for original in &originals {
        let mut copy = 0;
        let status =
            unsafe { topology_node::MFCreateTopologyNode(native_node(original).kind, &mut copy) };
        if status < 0 {
            return status;
        }
        let copy = Arc::new(Unknown(copy));
        let status = unsafe { topology_node::clone_from(native_node(&copy), original.0) };
        if status < 0 {
            return status;
        }
        indices.insert(original.0, copies.len());
        copies.push(copy);
    }

    for (index, original) in originals.iter().enumerate() {
        for (output, peer, input) in topology_node::outgoing(native_node(original)) {
            if let Some(&target) = indices.get(&peer) {
                let status = unsafe {
                    topology_node::connect(
                        native_node(&copies[index]),
                        output,
                        copies[target].0,
                        input,
                    )
                };
                if status < 0 {
                    disconnect_nodes(&copies);
                    return status;
                }
            }
        }
    }

    let status = unsafe { media_type::copy_all(&source.attributes, &this.attributes) };
    if status < 0 {
        disconnect_nodes(&copies);
        return status;
    }
    this.id
        .store(source.id.load(Ordering::Relaxed), Ordering::Relaxed);
    let previous = std::mem::replace(&mut *this.nodes.lock().unwrap(), copies);
    disconnect_nodes(&previous);
    0
}

fn nodes_of_kind(this: &Topology, kind: u32, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let entries = this
        .nodes
        .lock()
        .unwrap()
        .iter()
        .filter(|node| native_node(node).kind == kind)
        .cloned()
        .map(Some)
        .collect();
    write_output(output, collection::collection_from_entries(entries))
}

extern "win64" fn source_nodes(this: &Topology, output: *mut usize) -> i32 {
    nodes_of_kind(this, 1, output)
}

extern "win64" fn output_nodes(this: &Topology, output: *mut usize) -> i32 {
    nodes_of_kind(this, 0, output)
}

#[test]
fn cloning_a_topology_copies_nodes_and_edges() {
    unsafe {
        let (mut graph, mut clone, mut source, mut sink) = (0, 0, 0, 0);
        assert_eq!(MFCreateTopology(&mut graph), 0);
        assert_eq!(MFCreateTopology(&mut clone), 0);
        assert_eq!(topology_node::MFCreateTopologyNode(1, &mut source), 0);
        assert_eq!(topology_node::MFCreateTopologyNode(0, &mut sink), 0);
        let graph_ref = &*(graph as *const Topology);
        let clone_ref = &*(clone as *const Topology);
        assert_eq!(add_node(graph_ref, source), 0);
        assert_eq!(add_node(graph_ref, sink), 0);
        assert_eq!(add_node(graph_ref, source), INVALID);
        assert_eq!(
            topology_node::connect(&*(source as *const Node), 2, sink, 3),
            0
        );
        assert_eq!(clone_from(clone_ref, graph), 0);
        assert_eq!(clear(graph_ref), 0);
        let source_id = (*(source as *const Node)).id.load(Ordering::Relaxed);
        let mut copied = 0;
        assert_eq!(get_node_by_id(clone_ref, source_id, &mut copied), 0);
        assert_ne!(copied, source);
        let edges = topology_node::outgoing(&*(copied as *const Node));
        assert_eq!(edges.len(), 1);
        assert_eq!((edges[0].0, edges[0].2), (2, 3));
        assert_ne!(edges[0].1, sink);
        drop(Unknown(copied));
        drop(Unknown(source));
        drop(Unknown(sink));
        assert_eq!(release(graph as *mut Topology), 0);
        assert_eq!(release(clone as *mut Topology), 0);
    }
}
