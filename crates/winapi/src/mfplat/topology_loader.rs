//! IMFTopoLoader support for directly connected media types.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};

use super::{
    INVALID, POINTER, Unknown, media_type,
    topology::{self, Topology},
    topology_node::{self, Node, write_output},
};

const IID: u128 = 0xcdc798799fdf6ab54643f660de9a6157;
const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const CANNOT_CONNECT: i32 = 0xc00d5213u32 as i32;
const UNSUPPORTED: i32 = 0xc00d5214u32 as i32;
const LOOP: i32 = 0xc00d5216u32 as i32;
const RESOLUTION_STATUS: u128 = 0xdc18d62d42d5c4974e38b031494bbcde;

#[repr(C)]
struct Loader {
    table: &'static Vtable,
    references: AtomicU32,
}

#[repr(C)]
struct Vtable {
    query: unsafe extern "win64" fn(&Loader, *const u128, *mut usize) -> i32,
    add_ref: extern "win64" fn(&Loader) -> u32,
    release: unsafe extern "win64" fn(*mut Loader) -> u32,
    load: unsafe extern "win64" fn(&Loader, usize, *mut usize, usize) -> i32,
}

static VTABLE: Vtable = Vtable {
    query,
    add_ref,
    release,
    load,
};

pub unsafe extern "win64" fn MFCreateTopoLoader(output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let loader = Box::new(Loader {
        table: &VTABLE,
        references: AtomicU32::new(1),
    });
    write_output(output, Box::into_raw(loader) as usize)
}

unsafe extern "win64" fn query(this: &Loader, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if iid.is_null() {
        return POINTER;
    }
    if !matches!(unsafe { iid.read_unaligned() }, IID | IUNKNOWN) {
        return 0x80004002u32 as i32;
    }
    add_ref(this);
    write_output(output, this as *const Loader as usize)
}

extern "win64" fn add_ref(this: &Loader) -> u32 {
    this.references.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut Loader) -> u32 {
    let refs = unsafe { (*this).references.fetch_sub(1, Ordering::AcqRel) } - 1;
    if refs == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    refs
}

fn validate_graph(kinds: &[u32], edges: &[Vec<(u32, usize, u32)>]) -> Result<(), i32> {
    if kinds.is_empty() {
        return Err(UNSUPPORTED);
    }
    let mut incoming = vec![0usize; kinds.len()];
    for (_, peer, _) in edges.iter().flatten() {
        incoming[*peer] += 1;
    }
    let mut ready = VecDeque::new();
    for (index, &kind) in kinds.iter().enumerate() {
        if incoming[index] == 0 {
            if kind != 1 || edges[index].is_empty() {
                return Err(UNSUPPORTED);
            }
            ready.push_back(index);
        }
        if edges[index].is_empty() && kind != 0 {
            return Err(UNSUPPORTED);
        }
    }
    let mut visited = 0;
    while let Some(index) = ready.pop_front() {
        visited += 1;
        for (_, peer, _) in &edges[index] {
            incoming[*peer] -= 1;
            if incoming[*peer] == 0 {
                ready.push_back(*peer);
            }
        }
    }
    if visited != kinds.len() {
        return Err(LOOP);
    }
    Ok(())
}

unsafe fn connect_types(source: &Node, output: u32, sink: &Node, input: u32) -> Result<(), i32> {
    let (mut left, mut right) = (0, 0);
    unsafe {
        topology_node::get_output_type(source, output, &mut left);
        topology_node::get_input_type(sink, input, &mut right);
    }
    let left = (left != 0).then(|| Unknown(left));
    let right = (right != 0).then(|| Unknown(right));
    let status = match (&left, &right) {
        (Some(left), Some(right)) if left.0 == right.0 => 0,
        (Some(left), Some(right)) => {
            let mut flags = 0u32;
            let table = unsafe { *(left.0 as *const *const usize) };
            let method = unsafe { table.add(35).read() }; // IMFMediaType::IsEqual
            let result = unsafe {
                crate::user32::call_guest_win64(
                    method,
                    left.0,
                    right.0,
                    &mut flags as *mut u32 as usize,
                    0,
                )
            } as i32;
            if result != 0 {
                return Err(CANNOT_CONNECT);
            }
            0
        }
        (Some(left), None) => unsafe { topology_node::set_input_type(sink, input, left.0) },
        (None, Some(right)) => unsafe { topology_node::set_output_type(source, output, right.0) },
        (None, None) => return Err(CANNOT_CONNECT),
    };
    if status < 0 { Err(status) } else { Ok(()) }
}

unsafe fn resolve(graph: &Topology) -> Result<(), i32> {
    let nodes = graph.nodes.lock().unwrap().clone();
    let indices: HashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.0, index))
        .collect();
    let kinds: Vec<_> = nodes
        .iter()
        .map(|node| topology::native_node(node).kind)
        .collect();
    let edges = nodes
        .iter()
        .map(|node| {
            topology_node::outgoing(topology::native_node(node))
                .into_iter()
                .map(|(output, peer, input)| {
                    indices
                        .get(&peer)
                        .map(|&index| (output, index, input))
                        .ok_or(UNSUPPORTED)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_graph(&kinds, &edges)?;
    for (index, streams) in edges.iter().enumerate() {
        for &(output, peer, input) in streams {
            unsafe {
                connect_types(
                    topology::native_node(&nodes[index]),
                    output,
                    topology::native_node(&nodes[peer]),
                    input,
                )
            }?;
        }
    }
    let status = unsafe { media_type::set_u32_value(&graph.attributes, &RESOLUTION_STATUS, 0) };
    if status < 0 { Err(status) } else { Ok(()) }
}

unsafe extern "win64" fn load(
    _: &Loader,
    input: usize,
    output: *mut usize,
    _current: usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if input == 0 {
        return INVALID;
    }
    match unsafe { resolve_topology(input) } {
        Ok(graph) => write_output(output, unsafe { graph.copy_pointer() }),
        Err(error) => error,
    }
}

pub(super) unsafe fn resolve_topology(input: usize) -> Result<Unknown, i32> {
    let mut copy = 0;
    let status = unsafe { topology::MFCreateTopology(&mut copy) };
    if status < 0 {
        return Err(status);
    }
    let copy = Unknown(copy);
    let graph = unsafe { &*(copy.0 as *const Topology) };
    let status = unsafe { topology::clone_from(graph, input) };
    if status < 0 {
        return Err(status);
    }
    unsafe { resolve(graph) }?;
    Ok(copy)
}

#[test]
fn topology_loader_rejects_cycles_and_unconnected_sources() {
    assert_eq!(validate_graph(&[1, 0], &[vec![(0, 1, 0)], vec![]]), Ok(()));
    assert_eq!(validate_graph(&[1], &[vec![]]), Err(UNSUPPORTED));
    assert_eq!(
        validate_graph(
            &[1, 2, 2, 0],
            &[
                vec![(0, 1, 0)],
                vec![(0, 2, 0)],
                vec![(0, 1, 1), (1, 3, 0)],
                vec![]
            ]
        ),
        Err(LOOP)
    );
}

#[test]
fn topology_loader_propagates_preferred_type_to_the_copy() {
    unsafe {
        let (mut graph, mut source, mut sink, mut media, mut loader, mut resolved) =
            (0, 0, 0, 0, 0, 0);
        assert_eq!(topology::MFCreateTopology(&mut graph), 0);
        assert_eq!(topology_node::MFCreateTopologyNode(1, &mut source), 0);
        assert_eq!(topology_node::MFCreateTopologyNode(0, &mut sink), 0);
        let graph = Unknown(graph);
        let source = Unknown(source);
        let sink = Unknown(sink);
        assert_eq!(media_type::MFCreateMediaType(&mut media), 0);
        let media = Unknown(media);
        let add: unsafe extern "win64" fn(usize, usize) -> i32 =
            std::mem::transmute(topology::vtable()[34]);
        assert_eq!(add(graph.0, source.0), 0);
        assert_eq!(add(graph.0, sink.0), 0);
        assert_eq!(
            topology_node::connect(topology::native_node(&source), 0, sink.0, 0),
            0
        );
        assert_eq!(
            topology_node::set_output_type(topology::native_node(&source), 0, media.0),
            0
        );
        assert_eq!(MFCreateTopoLoader(&mut loader), 0);
        let loader = Unknown(loader);
        assert_eq!(
            load(&*(loader.0 as *const Loader), graph.0, &mut resolved, 0),
            0
        );
        let resolved = Unknown(resolved);
        let copied_sinks = &*(resolved.0 as *const Topology);
        let nodes = copied_sinks.nodes.lock().unwrap();
        let mut actual = 0;
        assert_eq!(
            topology_node::get_input_type(topology::native_node(&nodes[1]), 0, &mut actual),
            0
        );
        assert_eq!(actual, media.0);
        drop(Unknown(actual));
        assert!(topology_node::get_input_type(topology::native_node(&sink), 0, &mut actual) < 0);
    }
}
