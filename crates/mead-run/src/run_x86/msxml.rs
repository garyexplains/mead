//! Read-only XML DOM and PE32 COM vtables for the MSXML document classes.

use super::{allocate_bstr, ExecutableMapping, Runtime};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

const DOCUMENT: u128 = 0x603e984fc0000eb2_11d27b362933bf81;
const DOCUMENT2: u128 = DOCUMENT + 0x14;
const IMPLEMENTATION: u128 = DOCUMENT + 14;
const NODE: u128 = DOCUMENT - 1;
const ELEMENT: u128 = DOCUMENT + 5;
const ATTRIBUTE: u128 = DOCUMENT + 4;
const LIST: u128 = DOCUMENT + 1;
const MAP: u128 = DOCUMENT + 2;
const PARSE_ERROR: u128 = 0x82787af800006f83_11d2272f3efaa426;
const UNKNOWN: u128 = 0x46000000000000c0_0000000000000000;
const DISPATCH: u128 = UNKNOWN | 0x20400;
const ENUM_VARIANT: u128 = UNKNOWN | 0x20404;
const CLASS: u128 = 0xb40b994fc0002eb3_11d39c73f6d90f11;
const CLASS30: u128 = 0x21e21ff80000b989_11d3c551f5078f32;
const POINTER: u32 = 0x80004003;
const NOT_IMPL: u32 = 0x80004001;
const INVALID: u32 = 0x80070057;

// Argument counts include this. PE32 VARIANT values occupy four stack words.
const NODE_ARGS: &[u32] = &[
    3, 1, 1, 2, 4, 6, 9, 2, 2, 5, 2, 2, 2, 2, 2, 2, 2, 2, 7, 4, 3, 3, 2, 2, 3, 2, 2, 2, 2, 2, 2, 5,
    2, 2, 2, 3, 3, 3, 2, 2, 2, 2, 6,
];
const DOC_ARGS: &[u32] = &[
    2, 2, 2, 2, 3, 2, 3, 3, 3, 4, 3, 3, 3, 8, 3, 6, 2, 2, 2, 2, 2, 1, 3, 5, 2, 2, 2, 2, 2, 2, 5, 5,
    5, 2, 2, 5, 2, 6, 3,
];
const ELEMENT_ARGS: &[u32] = &[2, 3, 6, 2, 3, 3, 3, 3, 1];
const ATTRIBUTE_ARGS: &[u32] = &[2, 2, 5];
const LIST_ARGS: &[u32] = &[3, 2, 2, 1, 2];
const MAP_ARGS: &[u32] = &[3, 3, 3, 3, 2, 4, 4, 2, 1, 2];
const ERROR_ARGS: &[u32] = &[2; 7];
const ENUM_ARGS: &[u32] = &[4, 2, 1, 2];
const IMPLEMENTATION_ARGS: &[u32] = &[4];

pub fn args() -> impl Iterator<Item = u32> {
    [
        NODE_ARGS,
        DOC_ARGS,
        ELEMENT_ARGS,
        ATTRIBUTE_ARGS,
        LIST_ARGS,
        MAP_ARGS,
        ERROR_ARGS,
        ENUM_ARGS,
        IMPLEMENTATION_ARGS,
    ]
    .into_iter()
    .flatten()
    .copied()
}

const DOC_END: usize = 82;
const ELEMENT_END: usize = DOC_END + 9;
const ATTRIBUTE_END: usize = ELEMENT_END + 3;
const LIST_END: usize = ATTRIBUTE_END + 5;
const MAP_END: usize = LIST_END + 10;
const ERROR_END: usize = MAP_END + ERROR_ARGS.len();
const ENUM_END: usize = ERROR_END + ENUM_ARGS.len();

#[derive(Default)]
struct Settings {
    asynchronous: bool,
    validate: bool,
    external: bool,
    whitespace: bool,
    selection_language: Option<String>,
    selection_namespaces: String,
}

#[derive(Default)]
struct Model {
    source: String,
    nodes: Vec<Node>,
    namespaces: Arc<RwLock<HashMap<String, String>>>,
}

#[derive(Default)]
struct Node {
    name: String,
    local: String,
    namespace: String,
    prefix: String,
    value: String,
    kind: u32,
    span: std::ops::Range<usize>,
    parent: Option<usize>,
    children: Vec<usize>,
    attributes: Vec<usize>,
}

#[derive(Default, Clone)]
struct ParseError {
    reason: String,
    source_line: Option<String>,
    line: u32,
    column: u32,
    url: String,
}

enum Kind {
    Document {
        model: Arc<Model>,
        settings: Settings,
        error: ParseError,
        url: String,
    },
    Node(Arc<Model>, usize),
    Collection(Arc<Model>, Arc<[usize]>, usize, bool),
    Enumerator(Arc<Model>, Arc<[usize]>, usize),
    Error(ParseError),
    Implementation,
}

pub struct Object {
    _memory: ExecutableMapping,
    refs: u32,
    kind: Kind,
}

impl Kind {
    fn supports(&self, iid: u128) -> bool {
        if matches!(self, Self::Enumerator(..)) {
            return matches!(iid, UNKNOWN | ENUM_VARIANT);
        }
        matches!(iid, UNKNOWN | DISPATCH)
            || match self {
                Self::Document { .. } => matches!(iid, NODE | DOCUMENT | DOCUMENT2),
                Self::Node(model, index) => {
                    iid == NODE
                        || (iid == ELEMENT && model.nodes[*index].kind == 1)
                        || (iid == ATTRIBUTE && model.nodes[*index].kind == 2)
                }
                Self::Collection(_, _, _, map) => iid == if *map { MAP } else { LIST },
                Self::Error(_) => iid == PARSE_ERROR,
                Self::Implementation => iid == IMPLEMENTATION,
                Self::Enumerator(..) => false,
            }
    }

    fn slots(&self) -> impl Iterator<Item = usize> {
        let (base, extra) = match self {
            Self::Document { .. } => (DOC_END, 0..0),
            Self::Node(model, i) if model.nodes[*i].kind == 1 => (43, DOC_END..ELEMENT_END),
            Self::Node(model, i) if model.nodes[*i].kind == 2 => (43, ELEMENT_END..ATTRIBUTE_END),
            Self::Node(..) => (43, 0..0),
            Self::Collection(_, _, _, false) => (7, ATTRIBUTE_END..LIST_END),
            Self::Collection(_, _, _, true) => (7, LIST_END..MAP_END),
            Self::Error(_) => (7, MAP_END..ERROR_END),
            Self::Enumerator(..) => (3, ERROR_END..ENUM_END),
            Self::Implementation => (7, ENUM_END..ENUM_END + IMPLEMENTATION_ARGS.len()),
        };
        (0..base).chain(extra)
    }
}

fn guid(address: u32) -> u128 {
    if address == 0 {
        0
    } else {
        unsafe { (address as *const u128).read_unaligned() }
    }
}

fn object(runtime: &Runtime, objects: &mut HashMap<u32, Object>, kind: Kind) -> Result<u32, u32> {
    let mut memory = ExecutableMapping::allocate_x86(4096, 0).map_err(|_| 0x8007000eu32)?;
    let base = memory.base() as u32;
    let words = memory.as_mut_ptr().cast::<u32>();
    unsafe { words.write(base + 4) };
    for (i, slot) in kind.slots().enumerate() {
        unsafe {
            words
                .add(i + 1)
                .write(runtime.gates.import(runtime.xml_offset + slot))
        };
    }
    objects.insert(
        base,
        Object {
            _memory: memory,
            refs: 1,
            kind,
        },
    );
    Ok(base)
}

pub fn create(runtime: &Runtime, a: &[u32]) -> Option<u32> {
    if !matches!(guid(a[0]), CLASS | CLASS30) {
        return None;
    }
    Some(
        (|| -> Result<u32, u32> {
            put(a[4], 0u32)?;
            if a[1] != 0 {
                return Err(0x80040110);
            }
            let kind = Kind::Document {
                model: Arc::new(Model::default()),
                settings: Settings {
                    asynchronous: true,
                    validate: true,
                    external: true,
                    ..Settings::default()
                },
                error: ParseError::default(),
                url: String::new(),
            };
            if !kind.supports(guid(a[3])) {
                return Err(0x80004002);
            }
            let mut objects = runtime.xml_objects.lock().unwrap();
            put(a[4], object(runtime, &mut objects, kind)?)?;
            Ok(0)
        })()
        .unwrap_or_else(|error| error),
    )
}

fn put<T>(address: u32, value: T) -> Result<(), u32> {
    if address == 0 {
        return Err(POINTER);
    }
    unsafe { (address as *mut T).write_unaligned(value) };
    Ok(())
}

fn text(address: u32) -> String {
    unsafe { mead_rt::wide_to_string(address as *const u16) }.unwrap_or_default()
}

fn bstr(runtime: &Runtime, address: u32, value: &str) -> Result<(), u32> {
    put(address, 0u32)?;
    let wide: Vec<u16> = value.encode_utf16().collect();
    let pointer = unsafe { allocate_bstr(&runtime.allocations, 0, wide.len() as u32) };
    if pointer == 0 {
        return Err(0x8007000e);
    }
    unsafe { std::ptr::copy_nonoverlapping(wide.as_ptr(), pointer as *mut u16, wide.len()) };
    put(address, pointer)
}

fn variant(runtime: &Runtime, address: u32, value: Option<&str>) -> Result<u32, u32> {
    put(address, [0u32; 4])?;
    if let Some(value) = value {
        bstr(runtime, address + 8, value)?;
        put(address, 8u16)?;
    } else {
        put(address, 1u16)?;
    }
    Ok(if value.is_some() { 0 } else { 1 })
}

fn parse(source: String, whitespace: bool) -> Result<Model, ParseError> {
    let parsed = roxmltree::Document::parse(&source).map_err(|error| {
        let pos = error.pos();
        ParseError {
            reason: error.to_string(),
            source_line: source.lines().nth(pos.row.saturating_sub(1) as usize).map(str::to_owned),
            line: pos.row,
            column: pos.col,
            ..ParseError::default()
        }
    })?;
    let mut nodes = Vec::<Node>::new();
    let mut ids = HashMap::new();
    for item in parsed.root().descendants() {
        if !whitespace && item.is_text() && item.text().is_some_and(|s| s.trim().is_empty()) {
            continue;
        }
        let parent = item.parent().and_then(|p| ids.get(&p.id()).copied());
        let id = nodes.len();
        ids.insert(item.id(), id);
        let (kind, local) = match item.node_type() {
            roxmltree::NodeType::Root => (9, "#document"),
            roxmltree::NodeType::Element => (1, item.tag_name().name()),
            roxmltree::NodeType::Text => (3, "#text"),
            roxmltree::NodeType::Comment => (8, "#comment"),
            roxmltree::NodeType::PI => (7, item.pi().unwrap().target),
        };
        let namespace = item.tag_name().namespace().unwrap_or_default();
        // Read the actual lexical prefix, since multiple prefixes can map to one URI.
        let span = item.range();
        let prefix = if item.is_element() {
            let name = source[span.start + 1..]
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or_default();
            name.split_once(':').map_or("", |(prefix, _)| prefix)
        } else {
            ""
        };
        let qualified = |prefix: &str, local: &str| {
            if prefix.is_empty() {
                local.to_owned()
            } else {
                format!("{prefix}:{local}")
            }
        };
        nodes.push(Node {
            name: qualified(prefix, local),
            local: local.into(),
            namespace: namespace.into(),
            prefix: prefix.into(),
            value: item
                .text()
                .filter(|_| !item.is_element())
                .or_else(|| item.pi().and_then(|pi| pi.value))
                .unwrap_or_default()
                .into(),
            kind,
            span,
            parent,
            ..Node::default()
        });
        if let Some(parent) = parent {
            nodes[parent].children.push(id);
        }
        for attr in item.attributes() {
            let attr_id = nodes.len();
            let attr_ns = attr.namespace().unwrap_or_default();
            let range = attr.range();
            let prefix = source[range.clone()]
                .split_once('=')
                .map_or("", |(name, _)| name)
                .split_once(':')
                .map_or("", |(prefix, _)| prefix);
            nodes.push(Node {
                name: qualified(prefix, attr.name()),
                local: attr.name().into(),
                namespace: attr_ns.into(),
                prefix: prefix.into(),
                value: attr.value().into(),
                kind: 2,
                span: range,
                parent: Some(id),
                ..Node::default()
            });
            nodes[id].attributes.push(attr_id);
        }
    }
    Ok(Model {
        source,
        nodes,
        ..Model::default()
    })
}

impl Model {
    fn descendants(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let mut pending = Vec::from_iter(self.nodes[index].children.iter().rev().copied());
        std::iter::from_fn(move || {
            let next = pending.pop()?;
            pending.extend(self.nodes[next].children.iter().rev().copied());
            Some(next)
        })
    }

    fn select(
        &self,
        index: usize,
        query: &str,
        namespaces: &HashMap<String, String>,
    ) -> Vec<usize> {
        if query.contains('|') {
            let mut selected: Vec<_> = query
                .split('|')
                .flat_map(|branch| self.select(index, branch, namespaces))
                .collect();
            selected.sort_unstable();
            selected.dedup();
            return selected;
        }
        let mut current = vec![index];
        let mut query = query.trim();
        if query.starts_with('/') {
            current = vec![0];
        }
        while !query.is_empty() {
            let descend = query.starts_with("//");
            query = query
                .strip_prefix("//")
                .or_else(|| query.strip_prefix('/'))
                .unwrap_or(query);
            let end = query.find('/').unwrap_or(query.len());
            let (part, rest) = query.split_at(end);
            query = rest;
            if part == "." {
                continue;
            }
            let (attribute, name) = part
                .strip_prefix('@')
                .map_or((false, part), |name| (true, name));
            let matches = |id: &usize| {
                let node = &self.nodes[*id];
                match name {
                    "*" => node.kind == if attribute { 2 } else { 1 },
                    "node()" => true,
                    "text()" => node.kind == 3,
                    _ => {
                        if let Some((prefix, local)) = name.split_once(':') {
                            namespaces
                                .get(prefix)
                                .is_some_and(|uri| *uri == node.namespace)
                                && (node.local == local || local == "*")
                        } else {
                            name == node.name
                        }
                    }
                }
            };
            current = current
                .into_iter()
                .flat_map(|id| {
                    if attribute {
                        let ids: Vec<_> = if descend {
                            std::iter::once(id).chain(self.descendants(id)).collect()
                        } else {
                            vec![id]
                        };
                        ids.into_iter()
                            .flat_map(|i| self.nodes[i].attributes.iter().copied())
                            .collect::<Vec<_>>()
                    } else if descend {
                        self.descendants(id).collect()
                    } else {
                        self.nodes[id].children.clone()
                    }
                })
                .filter(matches)
                .collect();
        }
        current
    }
}

enum Output {
    Status(u32),
    Object(u32, Option<Kind>),
    Variants(Arc<Model>, Vec<usize>),
}

fn node_output(model: &Arc<Model>, address: u32, id: Option<usize>) -> Output {
    Output::Object(address, id.map(|id| Kind::Node(model.clone(), id)))
}

fn collection(model: &Arc<Model>, address: u32, ids: Vec<usize>, map: bool) -> Output {
    Output::Object(address, Some(Kind::Collection(model.clone(), ids.into(), 0, map)))
}

fn boolean(address: u32, value: bool) -> Result<(), u32> {
    put(address, if value { -1i16 } else { 0 })
}

fn read_node(
    runtime: &Runtime,
    model: &Arc<Model>,
    id: usize,
    slot: usize,
    a: &[u32],
) -> Result<Output, u32> {
    let node = model.nodes.get(id);
    let children = node.map_or(&[][..], |n| n.children.as_slice());
    let attributes = node.map_or(&[][..], |n| n.attributes.as_slice());
    let item_value = node
        .filter(|n| matches!(n.kind, 2 | 3 | 4 | 7 | 8))
        .map(|n| n.value.as_str());
    let type_ = node.map_or(9, |n| n.kind);
    match slot {
        7 | DOC_END | ELEMENT_END => {
            bstr(runtime, a[1], node.map_or("#document", |n| n.name.as_str()))?
        }
        8 | 30 | 92 => return Ok(Output::Status(variant(runtime, a[1], item_value)?)),
        10 => put(a[1], type_)?,
        11 => return Ok(node_output(model, a[1], node.and_then(|n| n.parent))),
        12 => return Ok(collection(model, a[1], children.to_vec(), false)),
        13 => return Ok(node_output(model, a[1], children.first().copied())),
        14 => return Ok(node_output(model, a[1], children.last().copied())),
        15 | 16 => {
            let sibling = node.and_then(|n| n.parent).and_then(|parent| {
                let siblings = &model.nodes[parent].children;
                let index = siblings.iter().position(|&child| child == id)?;
                let index = if slot == 15 {
                    index.checked_sub(1)?
                } else {
                    index + 1
                };
                siblings.get(index).copied()
            });
            return Ok(node_output(model, a[1], sibling));
        }
        17 => {
            return Ok(if type_ == 1 {
                collection(model, a[1], attributes.to_vec(), true)
            } else {
                Output::Object(a[1], None)
            })
        }
        22 => boolean(a[1], !children.is_empty())?,
        25 => bstr(
            runtime,
            a[1],
            match type_ {
                1 => "element",
                2 => "attribute",
                3 => "text",
                7 => "processinginstruction",
                8 => "comment",
                _ => "document",
            },
        )?,
        26 => {
            let value: String = if let Some(value) = item_value {
                value.into()
            } else if node.is_some() {
                model
                    .descendants(id)
                    .filter_map(|i| {
                        let node = &model.nodes[i];
                        (node.kind == 3).then_some(node.value.as_str())
                    })
                    .collect()
            } else {
                String::new()
            };
            bstr(runtime, a[1], &value)?;
        }
        28 | 38 => boolean(a[1], true)?,
        34 => bstr(
            runtime,
            a[1],
            if id == 0 {
                &model.source
            } else {
                node.and_then(|n| model.source.get(n.span.clone()))
                    .unwrap_or("")
            },
        )?,
        36 | 37 => {
            let query = text(a[1]);
            let results = if node.is_some() {
                model.select(id, &query, &model.namespaces.read().unwrap())
            } else {
                vec![]
            };
            if runtime.trace {
                mead_rt::log(format_args!(
                    "MSXML select {query:?} on node {id}: {} results",
                    results.len()
                ));
            }
            return Ok(if slot == 36 {
                collection(model, a[2], results, false)
            } else {
                node_output(model, a[2], results.first().copied())
            });
        }
        39..=41 => bstr(
            runtime,
            a[1],
            node.map_or("", |n| match slot {
                39 => &n.namespace,
                40 => &n.prefix,
                _ => &n.local,
            }),
        )?,
        55 | 89 => {
            let name = text(a[1]);
            let ids = if node.is_some() {
                model
                    .descendants(id)
                    .filter(|&i| {
                        let n = &model.nodes[i];
                        n.kind == 1 && (name == "*" || name == n.name)
                    })
                    .collect()
            } else {
                vec![]
            };
            return Ok(collection(model, a[2], ids, false));
        }
        83 | 86 => {
            let name = text(a[1]);
            let attr = attributes
                .iter()
                .copied()
                .find(|&id| model.nodes[id].name == name);
            if slot == 86 {
                return Ok(node_output(model, a[2], attr));
            }
            return Ok(Output::Status(variant(
                runtime,
                a[2],
                attr.map(|id| model.nodes[id].value.as_str()),
            )?));
        }
        _ => return Err(NOT_IMPL),
    };
    Ok(Output::Status(0))
}

fn parse_file(path: &str) -> Result<String, String> {
    let path = mead_winapi::storage::host_path(path).map_err(|error| error.to_string())?;
    let data = std::fs::read(path).map_err(|error| error.to_string())?;
    decode_xml(&data)
}

fn utf8_document(source: &str) -> std::borrow::Cow<'_, str> {
    // The model keeps decoded source text. Keep the XML declaration consistent
    // with the bytes we write, even for documents originally loaded as UTF-16.
    let Some(declaration) = source.strip_prefix("<?xml")
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .and_then(|rest| rest.split_once("?>").map(|(declaration, _)| declaration))
    else {
        return source.into();
    };
    let Some((prefix, rest)) = declaration.split_once("encoding") else {
        return source.into();
    };
    let Some(value) = rest.trim_start().strip_prefix('=').map(str::trim_start) else {
        return source.into();
    };
    let Some(quote @ ('"' | '\'')) = value.chars().next() else {
        return source.into();
    };
    let Some(end) = value[1..].find(quote) else {
        return source.into();
    };
    let start = "<?xml".len() + prefix.len() + "encoding".len() + rest.len() - value.len() + 1;
    let mut output = source.to_owned();
    output.replace_range(start..start + end, "UTF-8");
    output.into()
}

unsafe fn save_document(source: &str, destination: &[u32]) -> u32 {
    let path = match destination[0] as u16 {
        8 => destination[2],
        0x4008 if destination[2] != 0 => unsafe {
            (destination[2] as *const u32).read_unaligned()
        },
        0x4008 => return INVALID,
        _ => return 1,
    };
    if path == 0 {
        return INVALID;
    }
    unsafe { super::write_guest_file(path as *const u16, utf8_document(source).as_bytes()) }
}

const STREAM: u128 = UNKNOWN | 0x0c;
const SEQUENTIAL_STREAM: u128 = 0x3d774400aa00e5ad_11ce2a1c0c733a30;

unsafe fn stream_method(object: u32, index: usize) -> u32 {
    let table = unsafe { (object as *const u32).read_unaligned() };
    unsafe { (table as *const u32).add(index).read_unaligned() }
}

const STREAM_FAILURE: u32 = 0x80004005;

fn with_stream<T>(
    unknown: u32,
    base: u32,
    mut call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
    operation: impl FnOnce(u32, &mut dyn FnMut(u32, &[u32]) -> std::io::Result<u32>) -> Result<T, u32>,
) -> Result<T, u32> {
    if unknown == 0 {
        return Err(INVALID);
    }
    let query = unsafe { stream_method(unknown, 0) };
    for iid in [STREAM, SEQUENTIAL_STREAM] {
        put(base, iid)?;
        put(base + 16, 0u32)?;
        let status = call(query, &[unknown, base, base + 16]).map_err(|_| STREAM_FAILURE)?;
        if status != 0 {
            continue;
        }
        let stream = unsafe { ((base + 16) as *const u32).read_unaligned() };
        if stream == 0 {
            return Err(STREAM_FAILURE);
        }
        let release = unsafe { stream_method(stream, 2) };
        let result = operation(stream, &mut call);
        let released = call(release, &[stream]);
        let value = result?;
        released.map_err(|_| STREAM_FAILURE)?;
        return Ok(value);
    }
    Err(INVALID)
}

fn save_stream(
    source: &str,
    unknown: u32,
    call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
) -> Result<u32, u32> {
    let source = utf8_document(source);
    let bytes = source.as_bytes();
    let length = u32::try_from(bytes.len()).map_err(|_| INVALID)?;
    let size = 32usize.checked_add(bytes.len().max(1)).ok_or(INVALID)?;
    let mut scratch = ExecutableMapping::allocate_x86(size, 0).map_err(|_| 0x8007000eu32)?;
    let base = scratch.base() as u32;
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), scratch.as_mut_ptr().add(32), bytes.len())
    };
    with_stream(unknown, base, call, |stream, call| {
        let write = unsafe { stream_method(stream, 4) };
        put(base + 20, 0u32)?;
        let status = call(write, &[stream, base + 32, length, base + 20]).map_err(|_| STREAM_FAILURE)?;
        if (status as i32) < 0 {
            return Err(status);
        }
        let written = unsafe { ((base + 20) as *const u32).read_unaligned() };
        if written != length {
            return Err(0x80030070); // STG_E_MEDIUMFULL
        }
        Ok(status)
    })
}

fn read_stream(
    unknown: u32,
    call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
) -> Result<Result<String, String>, u32> {
    const CHUNK: u32 = 4096;
    let scratch = ExecutableMapping::allocate_x86(32 + CHUNK as usize, 0)
        .map_err(|_| 0x8007000eu32)?;
    let base = scratch.base() as u32;
    let bytes = with_stream(unknown, base, call, |stream, call| {
        let read = unsafe { stream_method(stream, 3) };
        let mut bytes = Vec::new();
        loop {
            put(base + 20, 0u32)?;
            let status = call(read, &[stream, base + 32, CHUNK, base + 20])
                .map_err(|_| STREAM_FAILURE)?;
            if (status as i32) < 0 {
                return Err(status);
            }
            let count = unsafe { ((base + 20) as *const u32).read_unaligned() };
            if count > CHUNK {
                return Err(STREAM_FAILURE);
            }
            bytes.try_reserve(count as usize).map_err(|_| 0x8007000eu32)?;
            let chunk = unsafe {
                std::slice::from_raw_parts((base + 32) as *const u8, count as usize)
            };
            bytes.extend_from_slice(chunk);
            if status == 1 || count == 0 {
                return Ok(bytes);
            }
        }
    })?;
    Ok(decode_xml(&bytes))
}

fn decode_xml(data: &[u8]) -> Result<String, String> {
    if let Some(rest) = data
        .strip_prefix(&[0xff, 0xfe])
        .or_else(|| data.strip_prefix(&[0xfe, 0xff]))
    {
        if rest.len() % 2 != 0 {
            return Err("Incomplete UTF-16 code unit".into());
        }
        let little = data[0] == 0xff;
        let units: Vec<_> = rest
            .chunks_exact(2)
            .map(|b| {
                if little {
                    u16::from_le_bytes([b[0], b[1]])
                } else {
                    u16::from_be_bytes([b[0], b[1]])
                }
            })
            .collect();
        String::from_utf16(&units).map_err(|error| error.to_string())
    } else {
        std::str::from_utf8(data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data))
            .map(str::to_owned)
            .map_err(|error| error.to_string())
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ByteArray32 {
    dimensions: u16,
    features: u16,
    element_size: u32,
    locks: u32,
    data: u32,
    elements: u32,
    lower_bound: i32,
}

fn decode_byte_array(address: u32) -> Result<Result<String, String>, u32> {
    if address == 0 {
        return Err(INVALID);
    }
    let array = unsafe { (address as *const ByteArray32).read_unaligned() };
    if array.dimensions != 1
        || array.element_size != 1
        || array.elements > i32::MAX as u32
        || (array.elements != 0
            && (array.data == 0 || array.data.checked_add(array.elements).is_none()))
    {
        return Err(INVALID);
    }
    let bytes = if array.elements == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(array.data as *const u8, array.elements as usize) }
    };
    Ok(decode_xml(bytes))
}

fn invoke(
    runtime: &Runtime, kind: &mut Kind, slot: usize, a: &[u32],
    stream_source: Option<Result<String, String>>,
) -> Result<Output, u32> {
    match kind {
        Kind::Document {
            model,
            settings,
            error,
            url,
        } => match slot {
            43 => return Ok(Output::Object(a[1], None)),
            44 => return Ok(Output::Object(a[1], Some(Kind::Implementation))),
            45 => {
                return Ok(node_output(
                    model,
                    a[1],
                    model.nodes.first().and_then(|root| {
                        root.children
                            .iter()
                            .copied()
                            .find(|&id| model.nodes[id].kind == 1)
                    }),
                ))
            }
            58 | 65 => {
                let result_address = if slot == 65 { a[2] } else { a[5] };
                boolean(result_address, false)?;
                let (source, location) = if slot == 65 {
                    (Ok(text(a[1])), String::new())
                } else if let Some(source) = stream_source {
                    (source, String::new())
                } else if a[1] & 0xffff == 8 {
                    let path = text(a[3]);
                    (parse_file(&path), path)
                } else if a[1] & 0xffff == 0x2011 {
                    // VT_ARRAY | VT_UI1
                    (decode_byte_array(a[3])?, String::new())
                } else {
                    if runtime.trace {
                        mead_rt::log(format_args!(
                            "IXMLDOMDocument::load unsupported VARIANT type {:#x}",
                            a[1] & 0xffff
                        ));
                    }
                    return Err(INVALID);
                };
                match source
                    .map_err(|reason| ParseError {
                        reason,
                        ..ParseError::default()
                    })
                    .and_then(|source| parse(source, settings.whitespace))
                {
                    Ok(mut parsed) => {
                        parsed.namespaces = model.namespaces.clone();
                        *model = Arc::new(parsed);
                        *error = ParseError::default();
                        *url = location;
                        boolean(result_address, true)?;
                    }
                    Err(mut failure) => {
                        *model = Arc::new(Model {
                            namespaces: model.namespaces.clone(),
                            ..Model::default()
                        });
                        failure.url = location;
                        *error = failure;
                        url.clear();
                        return Ok(Output::Status(1));
                    }
                }
            }
            59 => put(a[1], if model.nodes.is_empty() { 0u32 } else { 4 })?,
            60 => return Ok(Output::Object(a[1], Some(Kind::Error(error.clone())))),
            61 => bstr(runtime, a[1], url)?,
            62 => boolean(a[1], settings.asynchronous)?,
            63 => settings.asynchronous = a[1] as u16 != 0,
            67 => boolean(a[1], settings.validate)?,
            68 => settings.validate = a[1] as u16 != 0,
            69 => boolean(a[1], settings.external)?,
            70 => settings.external = a[1] as u16 != 0,
            71 => boolean(a[1], settings.whitespace)?,
            72 => settings.whitespace = a[1] as u16 != 0,
            80 if a[2] & 0xffff == 8 => {
                let value = text(a[4]);
                match text(a[1]).as_str() {
                    "SelectionLanguage" if matches!(value.as_str(), "XPath" | "XSLPattern") => {
                        settings.selection_language = Some(value);
                    }
                    "SelectionNamespaces" => {
                        let xml = format!("<context {value}/>");
                        let doc = roxmltree::Document::parse(&xml).map_err(|_| INVALID)?;
                        *model.namespaces.write().unwrap() = doc
                            .root_element()
                            .namespaces()
                            .filter_map(|ns| ns.name().map(|name| (name.into(), ns.uri().into())))
                            .collect();
                        settings.selection_namespaces = value;
                    }
                    _ => return Err(INVALID),
                }
            }
            81 => {
                let name = text(a[1]);
                let value = match name.as_str() {
                    "SelectionLanguage" => settings
                        .selection_language
                        .as_deref()
                        .unwrap_or("XSLPattern"),
                    "SelectionNamespaces" => &settings.selection_namespaces,
                    _ => return Err(INVALID),
                };
                return Ok(Output::Status(variant(runtime, a[2], Some(value))?));
            }
            _ => return read_node(runtime, model, 0, slot, a),
        },
        Kind::Node(model, id) => return read_node(runtime, model, *id, slot, a),
        Kind::Collection(model, ids, cursor, map) => {
            let slot = if *map {
                slot - LIST_END
            } else {
                slot - ATTRIBUTE_END
            };
            match (*map, slot) {
                (false, 0) | (true, 3) => {
                    return Ok(node_output(model, a[2], ids.get(a[1] as usize).copied()))
                }
                (false, 1) | (true, 4) => put(a[1], ids.len() as u32)?,
                (false, 2) | (true, 7) => {
                    let item = ids.get(*cursor).copied();
                    if item.is_some() {
                        *cursor += 1;
                    }
                    return Ok(node_output(model, a[1], item));
                }
                (false, 3) | (true, 8) => *cursor = 0,
                (false, 4) | (true, 9) => {
                    let enumerator = Kind::Enumerator(model.clone(), ids.clone(), 0);
                    return Ok(Output::Object(a[1], Some(enumerator)));
                }
                (true, 0) => {
                    let name = text(a[1]);
                    let item = ids.iter().copied().find(|&id| model.nodes[id].name == name);
                    return Ok(node_output(model, a[2], item));
                }
                (true, 5) => {
                    let name = text(a[1]);
                    let uri = text(a[2]);
                    let item = ids.iter().copied().find(|&id| {
                        let node = &model.nodes[id];
                        node.local == name && node.namespace == uri
                    });
                    return Ok(node_output(model, a[3], item));
                }
                _ => return Err(NOT_IMPL),
            }
        }
        Kind::Enumerator(model, ids, cursor) => return enumerate(model, ids, cursor, slot, a),
        Kind::Implementation if slot == ENUM_END => {
            if a[1] == 0 || a[3] == 0 {
                return Err(INVALID);
            }
            let feature = text(a[1]);
            let version = (a[2] != 0).then(|| text(a[2]));
            boolean(a[3], supports_feature(&feature, version.as_deref()))?;
        }
        Kind::Implementation => return Err(NOT_IMPL),
        Kind::Error(error) => match slot - MAP_END {
            0 => put(
                a[1],
                if error.reason.is_empty() {
                    0u32
                } else {
                    0xc00ce556
                },
            )?,
            1 => bstr(runtime, a[1], &error.url)?,
            2 => bstr(runtime, a[1], &error.reason)?,
            3 => match &error.source_line {
                Some(line) => bstr(runtime, a[1], line)?,
                None => put(a[1], 0u32)?,
            },
            4 => put(a[1], error.line)?,
            5 => put(a[1], error.column)?,
            6 => put(a[1], 0u32)?,
            _ => return Err(NOT_IMPL),
        },
    }
    Ok(Output::Status(0))
}

fn supports_feature(feature: &str, version: Option<&str>) -> bool {
    version.is_none_or(|version| version == "1.0")
        && ["XML", "DOM", "MS-DOM"].iter().any(|name| feature.eq_ignore_ascii_case(name))
}

fn enumerate(
    model: &Arc<Model>, ids: &Arc<[usize]>, cursor: &mut usize, slot: usize, a: &[u32],
) -> Result<Output, u32> {
    match slot.checked_sub(ERROR_END).ok_or(NOT_IMPL)? {
        0 => {
            if a[3] != 0 {
                put(a[3], 0u32)?;
            }
            if a[1] == 0 {
                return Ok(Output::Status(0));
            }
            if a[2] == 0 || (a[3] == 0 && a[1] != 1) {
                return Err(POINTER);
            }
            let count = (a[1] as usize).min(ids.len() - *cursor);
            Ok(Output::Variants(model.clone(), ids[*cursor..*cursor + count].to_vec()))
        }
        1 => {
            let skipped = (a[1] as usize).min(ids.len() - *cursor);
            *cursor += skipped;
            Ok(Output::Status(u32::from(skipped != a[1] as usize)))
        }
        2 => {
            *cursor = 0;
            Ok(Output::Status(0))
        }
        3 => {
            let copy = Kind::Enumerator(model.clone(), ids.clone(), *cursor);
            Ok(Output::Object(a[1], Some(copy)))
        }
        _ => Err(NOT_IMPL),
    }
}

pub fn call(runtime: &Arc<Runtime>, slot: usize, a: &[u32]) -> u32 {
    let result = (|| -> Result<u32, u32> {
        if slot == 66 {
            let model = {
                let objects = runtime.xml_objects.lock().unwrap();
                let object = objects.get(&a[0]).ok_or(POINTER)?;
                let Kind::Document { model, .. } = &object.kind else {
                    return Err(INVALID);
                };
                model.clone()
            };
            // Stream implementations are guest COM objects and may call back into MSXML.
            if a[1] as u16 == 13 {
                return save_stream(&model.source, a[3], |method, args| {
                    runtime.call_guest(method, args)
                });
            }
            return Ok(unsafe { save_document(&model.source, &a[1..]) });
        }
        let stream_source = if slot == 58 && a[1] as u16 == 13 {
            boolean(a[5], false)?;
            {
                let objects = runtime.xml_objects.lock().unwrap();
                let obj = objects.get(&a[0]).ok_or(POINTER)?;
                if !matches!(&obj.kind, Kind::Document { .. }) {
                    return Err(INVALID);
                }
            }
            Some(read_stream(a[3], |method, args| runtime.call_guest(method, args))?)
        } else {
            None
        };
        let mut objects = runtime.xml_objects.lock().unwrap();
        let object = objects.get_mut(&a[0]).ok_or(POINTER)?;
        let output = match slot {
            0 => {
                put(a[2], 0u32)?;
                if !object.kind.supports(guid(a[1])) {
                    return Err(0x80004002);
                }
                object.refs += 1;
                put(a[2], a[0])?;
                return Ok(0);
            }
            1 => {
                object.refs += 1;
                return Ok(object.refs);
            }
            2 => {
                object.refs -= 1;
                let remaining = object.refs;
                if remaining == 0 {
                    objects.remove(&a[0]);
                }
                return Ok(remaining);
            }
            3 => {
                put(a[1], 0u32)?;
                return Ok(0);
            }
            4..=6 => return Err(NOT_IMPL),
            _ => invoke(runtime, &mut object.kind, slot, a, stream_source)?,
        };
        match output {
            Output::Status(status) => Ok(status),
            Output::Variants(model, ids) => {
                let len = ids.len() as u32;
                let bytes = len.checked_mul(16).ok_or(INVALID)?;
                a[2].checked_add(bytes).ok_or(INVALID)?;
                let mut nodes = Vec::with_capacity(ids.len());
                for id in ids {
                    match self::object(runtime, &mut objects, Kind::Node(model.clone(), id)) {
                        Ok(node) => nodes.push(node),
                        Err(error) => {
                            for node in nodes {
                                objects.remove(&node);
                            }
                            return Err(error);
                        }
                    }
                }
                for (index, node) in nodes.into_iter().enumerate() {
                    put(a[2] + index as u32 * 16, [9u32, 0, node, 0])?; // VT_DISPATCH
                }
                if a[3] != 0 {
                    put(a[3], len)?;
                }
                let Kind::Enumerator(_, _, cursor) = &mut objects.get_mut(&a[0]).unwrap().kind else {
                    unreachable!();
                };
                *cursor += len as usize;
                Ok(u32::from(len != a[1]))
            }
            Output::Object(address, kind) => {
                put(address, 0u32)?;
                let Some(kind) = kind else {
                    return Ok(1);
                };
                put(address, self::object(runtime, &mut objects, kind)?)?;
                Ok(0)
            }
        }
    })()
    .unwrap_or_else(|error| error);
    if matches!(slot, 36 | 37) && result <= 1 {
        mead_rt::set_guest_last_error(0);
    }
    if runtime.trace && result & 0x8000_0000 != 0 {
        mead_rt::log(format_args!(
            "MSXML slot {slot} failed with HRESULT {result:#x}"
        ));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom_implementation_reports_supported_features_and_vtable() {
        assert!(Kind::Implementation.supports(IMPLEMENTATION));
        assert!(!Kind::Implementation.supports(DOCUMENT));
        let signature: Vec<_> = Kind::Implementation.slots()
            .map(|slot| args().nth(slot).unwrap())
            .collect();
        assert_eq!(signature, [3, 1, 1, 2, 4, 6, 9, 4]);
        assert!(supports_feature("mS-dOm", None));
        assert!(supports_feature("Xml", Some("1.0")));
        assert!(!supports_feature("Xml", Some("2.0")));
        assert!(!supports_feature("HTML", None));
    }

    #[test]
    fn node_enumerator_exposes_com_slots_and_clones_position() {
        let model = Arc::new(Model::default());
        let ids = Arc::from([1, 2, 3]);
        let mut cursor = 0;
        assert!(matches!(
            enumerate(&model, &ids, &mut cursor, ERROR_END + 1, &[0, 2]),
            Ok(Output::Status(0))
        ));
        let Ok(Output::Object(_, Some(copy))) =
            enumerate(&model, &ids, &mut cursor, ERROR_END + 3, &[0, 1])
        else {
            panic!("expected a clone at the current position");
        };
        assert!(copy.supports(ENUM_VARIANT));
        assert!(!copy.supports(DISPATCH));
        let signature: Vec<u32> = copy.slots().map(|slot| args().nth(slot).unwrap()).collect();
        assert_eq!(signature, [3, 1, 1, 4, 2, 1, 2]);
        assert!(matches!(
            enumerate(&model, &ids, &mut cursor, ERROR_END + 2, &[0]),
            Ok(Output::Status(0))
        ));
        assert_eq!(cursor, 0);
        let Kind::Enumerator(model, ids, mut cloned_cursor) = copy else { unreachable!() };
        assert_eq!(cloned_cursor, 2);
        assert!(matches!(
            enumerate(&model, &ids, &mut cloned_cursor, ERROR_END, &[0, 1, 1, 0]),
            Ok(Output::Variants(_, items)) if items == [3]
        ));
        assert!(matches!(
            enumerate(&model, &ids, &mut cloned_cursor, ERROR_END + 1, &[0, 2]),
            Ok(Output::Status(1))
        ));
        assert_eq!(cloned_cursor, 3);
    }

    #[test]
    fn loads_utf16_from_a_com_stream_and_releases_it_on_error() {
        let memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let stream = memory.base() as u32;
        let vtable = stream + 16;
        put(stream, vtable).unwrap();
        put(vtable, [1u32, 0, 2, 3]).unwrap();
        let source = format!("<Bundle>{}</Bundle>", "λ".repeat(5000));
        let bytes: Vec<_> = [0xff, 0xfe].into_iter()
            .chain(source.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();

        for fail in [false, true] {
            let mut offset = 0;
            let mut releases = 0;
            let result = read_stream(stream, |method, args| {
                assert_eq!(args[0], stream);
                match method {
                    1 => {
                        assert_eq!(guid(args[1]), STREAM);
                        put(args[2], stream).unwrap();
                        Ok(0)
                    }
                    2 => {
                        releases += 1;
                        Ok(1)
                    }
                    3 if fail && offset != 0 => Ok(0x8003001e),
                    3 => {
                        let count = (bytes.len() - offset).min(args[2] as usize);
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                bytes.as_ptr().add(offset), args[1] as *mut u8, count,
                            );
                        }
                        put(args[3], count as u32).unwrap();
                        offset += count;
                        Ok(u32::from(count < args[2] as usize))
                    }
                    _ => panic!("unexpected stream method {method}"),
                }
            });
            assert_eq!(releases, 1);
            if fail {
                assert_eq!(result, Err(0x8003001e));
            } else {
                assert_eq!(result.unwrap().unwrap(), source);
            }
        }
    }

    #[test]
    fn saves_to_sequential_stream_and_releases_on_write_failure() {
        let memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let stream = memory.base() as u32;
        let vtable = stream + 16;
        put(stream, vtable).unwrap();
        put(vtable, [1u32, 0, 2, 0, 3]).unwrap();
        let source = "<Bundle>λ</Bundle>";
        for (write_status, short_write, expected) in [
            (0, false, Ok(0)),
            (0, true, Err(0x80030070)),
            (0x80030005, false, Err(0x80030005)),
        ] {
            let mut calls = Vec::new();
            let result = save_stream(source, stream, |method, args| {
                calls.push(method);
                assert_eq!(args[0], stream);
                match method {
                    1 => match guid(args[1]) {
                        STREAM => Ok(0x80004002),
                        SEQUENTIAL_STREAM => {
                            put(args[2], stream).unwrap();
                            Ok(0)
                        }
                        iid => panic!("unexpected stream interface {iid:x}"),
                    },
                    2 => Ok(1),
                    3 => {
                        let bytes = unsafe {
                            std::slice::from_raw_parts(args[1] as *const u8, args[2] as usize)
                        };
                        assert_eq!(bytes, source.as_bytes());
                        put(args[3], args[2] - u32::from(short_write)).unwrap();
                        Ok(write_status)
                    }
                    _ => panic!("unexpected stream method {method}"),
                }
            });
            assert_eq!(result, expected);
            assert_eq!(calls, [1, 1, 3, 2]);
        }
    }

    #[test]
    fn saves_document_as_utf8_through_pe32_bstr() {
        let mut memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let base = memory.base() as u32;
        let path = std::env::temp_dir().join(format!("mead-msxml-{}-{base:x}.xml", std::process::id()));
        let wide: Vec<u16> = path.to_str().unwrap().encode_utf16().chain([0]).collect();
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), memory.as_mut_ptr().cast(), wide.len());
        }
        let source = "<?xml version='1.0' encoding = 'UTF-16' standalone='yes'?><Bundle>λ</Bundle>";
        assert_eq!(unsafe { save_document(source, &[8, 0, base, 0]) }, 0);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert_eq!(saved, source.replace("'UTF-16'", "'UTF-8'"));
        assert!(parse(saved, false).is_ok());
        put(base + 512, base).unwrap();
        assert_eq!(unsafe { save_document("<Short/>", &[0x4008, 0, base + 512, 0]) }, 0);
        let saved = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(saved, "<Short/>");
    }

    #[test]
    fn loads_xml_bytes_from_pe32_safearray() {
        let mut memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let address = memory.base() as u32;
        let bytes = b"\xef\xbb\xbf<Bundle/>";
        let mut array = ByteArray32 {
            dimensions: 1,
            features: 0,
            element_size: 1,
            locks: 0,
            data: address + 32,
            elements: bytes.len() as u32,
            lower_bound: 7,
        };
        unsafe {
            memory.as_mut_ptr().cast::<ByteArray32>().write(array);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), memory.as_mut_ptr().add(32), bytes.len());
        }
        assert_eq!(decode_byte_array(address).unwrap().unwrap(), "<Bundle/>");

        array.dimensions = 2;
        unsafe { memory.as_mut_ptr().cast::<ByteArray32>().write(array) };
        assert_eq!(decode_byte_array(address), Err(INVALID));
        assert_eq!(decode_byte_array(0), Err(INVALID));
        assert_eq!(decode_xml(&[0xff, 0xfe, 0x3c, 0]).unwrap(), "<");
        assert!(decode_xml(&[0xfe, 0xff, 0]).is_err());
    }

    #[test]
    fn reads_namespaced_manifest_and_attributes() {
        let model = parse(
            "<Bundle xmlns='urn:bundle'>\n <Payload Id='one'/><Group><Payload Id='two'/></Group>\n</Bundle>".into(),
            false,
        ).ok().unwrap();
        let namespaces = HashMap::from([("b".to_owned(), "urn:bundle".to_owned())]);
        let ids = model.select(0, "/b:Bundle//b:Payload/@Id", &namespaces);
        assert_eq!(
            ids.iter()
                .map(|&id| model.nodes[id].value.as_str())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
        let root = model.nodes[0].children[0];
        assert_eq!(model.nodes[root].children.len(), 2);
        assert!(parse("<invalid>".into(), false).is_err());
    }
}
