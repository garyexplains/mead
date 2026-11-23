//! Read-only XML DOM and PE32 COM vtables for the MSXML document classes.

use super::{allocate_bstr, ExecutableMapping, Runtime};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

const DOCUMENT: u128 = 0x603e984fc0000eb2_11d27b362933bf81;
const DOCUMENT2: u128 = DOCUMENT + 0x14;
const NODE: u128 = DOCUMENT - 1;
const ELEMENT: u128 = DOCUMENT + 5;
const ATTRIBUTE: u128 = DOCUMENT + 4;
const LIST: u128 = DOCUMENT + 1;
const MAP: u128 = DOCUMENT + 2;
const PARSE_ERROR: u128 = 0x82787af800006f83_11d2272f3efaa426;
const UNKNOWN: u128 = 0x46000000000000c0_0000000000000000;
const DISPATCH: u128 = UNKNOWN | 0x20400;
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

pub fn args() -> impl Iterator<Item = u32> {
    [
        NODE_ARGS,
        DOC_ARGS,
        ELEMENT_ARGS,
        ATTRIBUTE_ARGS,
        LIST_ARGS,
        MAP_ARGS,
        ERROR_ARGS,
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
    Collection(Arc<Model>, Vec<usize>, usize, bool),
    Error(ParseError),
}

pub struct Object {
    _memory: ExecutableMapping,
    refs: u32,
    kind: Kind,
}

impl Kind {
    fn supports(&self, iid: u128) -> bool {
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
            Self::Error(_) => (7, MAP_END..MAP_END + ERROR_ARGS.len()),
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
}

fn node_output(model: &Arc<Model>, address: u32, id: Option<usize>) -> Output {
    Output::Object(address, id.map(|id| Kind::Node(model.clone(), id)))
}

fn collection(model: &Arc<Model>, address: u32, ids: Vec<usize>, map: bool) -> Output {
    Output::Object(address, Some(Kind::Collection(model.clone(), ids, 0, map)))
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

fn invoke(runtime: &Runtime, kind: &mut Kind, slot: usize, a: &[u32]) -> Result<Output, u32> {
    match kind {
        Kind::Document {
            model,
            settings,
            error,
            url,
        } => match slot {
            43 => return Ok(Output::Object(a[1], None)),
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
            3 => bstr(runtime, a[1], "")?,
            4 => put(a[1], error.line)?,
            5 => put(a[1], error.column)?,
            6 => put(a[1], 0u32)?,
            _ => return Err(NOT_IMPL),
        },
    }
    Ok(Output::Status(0))
}

pub fn call(runtime: &Runtime, slot: usize, a: &[u32]) -> u32 {
    let result = (|| -> Result<u32, u32> {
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
            _ => invoke(runtime, &mut object.kind, slot, a)?,
        };
        match output {
            Output::Status(status) => Ok(status),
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
