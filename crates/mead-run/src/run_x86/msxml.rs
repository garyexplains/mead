//! XML DOM and PE32 COM vtables for the MSXML document classes.

mod automation_value;
mod binary_value;
mod dtd;
mod temporal_value;
mod dispatch_invoke;
mod dispatch_names;

use super::{allocate_bstr, ExecutableMapping, Runtime};
use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{Arc, RwLock, atomic::{AtomicBool, Ordering}},
};

const DOCUMENT: u128 = 0x603e984fc0000eb2_11d27b362933bf81;
const DOCUMENT2: u128 = DOCUMENT + 0x14;
const DOCUMENT3: u128 = DOCUMENT + 0x15;
const IMPLEMENTATION: u128 = DOCUMENT + 14;
const NODE: u128 = DOCUMENT - 1;
const ELEMENT: u128 = DOCUMENT + 5;
const ATTRIBUTE: u128 = DOCUMENT + 4;
const CHARACTER_DATA: u128 = DOCUMENT + 3;
const TEXT_NODE: u128 = DOCUMENT + 6;
const COMMENT: u128 = DOCUMENT + 7;
const PROCESSING_INSTRUCTION: u128 = DOCUMENT + 8;
const CDATA: u128 = DOCUMENT + 9;
const DOCUMENT_TYPE: u128 = DOCUMENT + 10;
const NOTATION: u128 = DOCUMENT + 11;
const ENTITY: u128 = DOCUMENT + 12;
const ENTITY_REFERENCE: u128 = DOCUMENT + 13;
const DOCUMENT_FRAGMENT: u128 = 0x82787af800006f83_11d2272f3efaa413;
const LIST: u128 = DOCUMENT + 1;
const MAP: u128 = DOCUMENT + 2;
const PARSE_ERROR: u128 = 0x82787af800006f83_11d2272f3efaa426;
const UNKNOWN: u128 = 0x46000000000000c0_0000000000000000;
const DISPATCH: u128 = UNKNOWN | 0x20400;
const ENUM_VARIANT: u128 = UNKNOWN | 0x20404;
const LEGACY_CLASS: u128 = 0x603e984fc0000eb2_11d27b362933bf90;
const CLASS: u128 = 0xb40b994fc0002eb3_11d39c73f6d90f11;
const CLASS30: u128 = 0x21e21ff80000b989_11d3c551f5078f32;
const CLASS60: u128 = 0xe551329640005fa6_11d4f19288d96a05;
const POINTER: u32 = 0x80004003;
const NOT_IMPL: u32 = 0x80004001;
const INVALID: u32 = 0x80070057;
const XDR_DATATYPES: &str = "urn:schemas-microsoft-com:datatypes";
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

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
const DOCTYPE_ARGS: &[u32] = &[2, 2, 2];
const DECLARATION_ARGS: &[u32] = &[2, 2, 2];
const DOCUMENT3_ARGS: &[u32] = &[3, 4];
const PI_ARGS: &[u32] = &[2, 2, 2];
const CHARACTER_ARGS: &[u32] = &[2, 2, 2, 4, 2, 3, 3, 4, 3];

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
        CHARACTER_ARGS,
        PI_ARGS,
        DOCTYPE_ARGS,
        DECLARATION_ARGS,
        DOCUMENT3_ARGS,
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
const CHARACTER_START: usize = ENUM_END + IMPLEMENTATION_ARGS.len();
const PI_START: usize = CHARACTER_START + CHARACTER_ARGS.len();
const DOCTYPE_START: usize = PI_START + PI_ARGS.len();
const DECLARATION_START: usize = DOCTYPE_START + DOCTYPE_ARGS.len();

const DOCUMENT3_START: usize = DECLARATION_START + DECLARATION_ARGS.len();
const VALIDATE_DOCUMENT: usize = 79;
const VALIDATE_NODE: usize = DOCUMENT3_START;
const IMPORT_NODE: usize = DOCUMENT3_START + 1;
const VALIDATE_NODE_MEMBER: dispatch_names::Member = ("validateNode", 207, &["node", "error"]);
const IMPORT_NODE_MEMBER: dispatch_names::Member = ("importNode", 208, &["node", "deep", "clone"]);

#[derive(Clone, Default)]
struct Settings {
    version6: bool,
    asynchronous: bool,
    validate: bool,
    external: bool,
    whitespace: bool,
    prohibit_dtd: bool,
    max_element_depth: u32,
    max_xml_size: u32,
    selection_language: Option<String>,
    selection_namespaces: String,
}

#[derive(Default)]
struct Model {
    source: Arc<str>,
    dtd_attributes: Arc<dtd::AttributeTypes>,
    dtd_declarations: Arc<[dtd::Declaration]>,
    structural_edits: AtomicBool,
    nodes: RwLock<Vec<Node>>,
    removed_child_spans: RwLock<Vec<std::ops::Range<usize>>>,
    namespaces: Arc<RwLock<HashMap<String, String>>>,
}

#[derive(Clone, Default)]
struct Node {
    name: String,
    local: String,
    namespace: String,
    prefix: String,
    value: String,
    kind: u32,
    span: std::ops::Range<usize>,
    serialized: Option<String>,
    parent: Option<usize>,
    children: Vec<usize>,
    attributes: Vec<usize>,
    lexical_namespaces: Vec<(String, String)>,
    attribute_changed: bool,
    attribute_defaulted: bool,
    attribute_removed: bool,
    inserted_character: bool,
    declaration: Option<dtd::Declaration>,
}

#[derive(Default, Clone)]
struct ParseError {
    code: u32,
    reason: String,
    source_line: Option<String>,
    line: u32,
    column: u32,
    file_position: u32,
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
    Collection(Arc<Model>, CollectionItems, usize),
    Enumerator(Arc<Model>, Arc<[usize]>, usize),
    Error(ParseError),
    Implementation,
}

enum CollectionItems {
    List(Arc<[usize]>),
    Children(usize),
    Attributes(usize),
    DeclarationMap(Arc<[usize]>),
}

pub struct Object {
    _memory: ExecutableMapping,
    refs: u32,
    owner: Option<u32>,
    kind: Kind,
}

impl Kind {
    fn supports(&self, iid: u128) -> bool {
        if matches!(self, Self::Enumerator(..)) {
            return matches!(iid, UNKNOWN | ENUM_VARIANT);
        }
        matches!(iid, UNKNOWN | DISPATCH)
            || match self {
                Self::Document { settings, .. } => matches!(iid, NODE | DOCUMENT | DOCUMENT2)
                    || (settings.version6 && iid == DOCUMENT3),
                Self::Node(model, index) => {
                    iid == NODE || match model.nodes.read().unwrap()[*index].kind {
                        1 => iid == ELEMENT,
                        2 => iid == ATTRIBUTE,
                        3 => matches!(iid, CHARACTER_DATA | TEXT_NODE),
                        4 => matches!(iid, CHARACTER_DATA | TEXT_NODE | CDATA),
                        8 => matches!(iid, CHARACTER_DATA | COMMENT),
                        10 => iid == DOCUMENT_TYPE,
                        5 => iid == ENTITY_REFERENCE,
                        6 => iid == ENTITY,
                        12 => iid == NOTATION,
                        7 => iid == PROCESSING_INSTRUCTION,
                        11 => iid == DOCUMENT_FRAGMENT,
                        _ => false,
                    }
                }
                Self::Collection(_, items, _) => iid == match items {
                    CollectionItems::List(_) | CollectionItems::Children(_) => LIST,
                    CollectionItems::Attributes(_) | CollectionItems::DeclarationMap(_) => MAP,
                },
                Self::Error(_) => iid == PARSE_ERROR,
                Self::Implementation => iid == IMPLEMENTATION,
                Self::Enumerator(..) => false,
            }
    }

    fn dispatch_member(&self, name: &str) -> Option<&'static dispatch_names::Member> {
        use dispatch_names as names;
        if matches!(self, Self::Document { settings, .. } if settings.version6) {
            if name.eq_ignore_ascii_case(IMPORT_NODE_MEMBER.0) {
                return Some(&IMPORT_NODE_MEMBER);
            }
            if name.eq_ignore_ascii_case(VALIDATE_NODE_MEMBER.0) {
                return Some(&VALIDATE_NODE_MEMBER);
            }
        }
        let (primary, inherited, node_base) = match self {
            Self::Document { .. } => (names::DOCUMENT2, names::DOCUMENT, names::NODE),
            Self::Node(model, id) => match model.nodes.read().unwrap()[*id].kind {
                1 => (names::ELEMENT, names::NODE, &[][..]),
                2 => (names::ATTRIBUTE, names::NODE, &[][..]),
                3 | 4 => (names::TEXT, names::CHARACTER, names::NODE),
                8 => (names::CHARACTER, names::NODE, &[][..]),
                7 => (names::PI, names::NODE, &[][..]),
                6 => (names::ENTITY, names::NODE, &[][..]),
                12 => (names::NOTATION, names::NODE, &[][..]),
                10 => (names::DOCTYPE, names::NODE, &[][..]),
                _ => (names::NODE, &[][..], &[][..]),
            },
            Self::Collection(_, CollectionItems::List(_) | CollectionItems::Children(_), _) =>
                (names::LIST, &[][..], &[][..]),
            Self::Collection(_, CollectionItems::Attributes(_) | CollectionItems::DeclarationMap(_), _) => (names::MAP, &[][..], &[][..]),
            Self::Error(_) => (names::ERROR, &[][..], &[][..]),
            Self::Implementation => (names::IMPLEMENTATION, &[][..], &[][..]),
            Self::Enumerator(..) => return None,
        };
        primary.iter().chain(inherited).chain(node_base)
            .find(|(member, ..)| name.eq_ignore_ascii_case(member))
    }

    fn slots(&self) -> impl Iterator<Item = usize> {
        let (base, extra) = match self {
            Self::Document { settings, .. } if settings.version6 =>
                (DOC_END, DOCUMENT3_START..DOCUMENT3_START + DOCUMENT3_ARGS.len()),
            Self::Document { .. } => (DOC_END, 0..0),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 1 => (43, DOC_END..ELEMENT_END),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 2 => (43, ELEMENT_END..ATTRIBUTE_END),
            Self::Node(model, i) if matches!(model.nodes.read().unwrap()[*i].kind, 3 | 4) =>
                (43, CHARACTER_START..CHARACTER_START + CHARACTER_ARGS.len()),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 8 =>
                (43, CHARACTER_START..CHARACTER_START + CHARACTER_ARGS.len() - 1),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 7 =>
                (43, PI_START..PI_START + PI_ARGS.len()),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 10 =>
                (43, DOCTYPE_START..DOCTYPE_START + DOCTYPE_ARGS.len()),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 6 =>
                (43, DECLARATION_START..DECLARATION_START + DECLARATION_ARGS.len()),
            Self::Node(model, i) if model.nodes.read().unwrap()[*i].kind == 12 =>
                (43, DECLARATION_START..DECLARATION_START + 2),
            Self::Node(..) => (43, 0..0),
            Self::Collection(_, CollectionItems::List(_) | CollectionItems::Children(_), _) => (7, ATTRIBUTE_END..LIST_END),
            Self::Collection(_, CollectionItems::Attributes(_) | CollectionItems::DeclarationMap(_), _) => (7, LIST_END..MAP_END),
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

fn object(
    runtime: &Runtime,
    objects: &mut HashMap<u32, Object>,
    kind: Kind,
    owner: Option<u32>,
) -> Result<u32, u32> {
    let owner = owner.filter(|_| matches!(kind, Kind::Node(..) | Kind::Collection(..) | Kind::Enumerator(..)));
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
    if let Some(owner) = owner {
        objects.get_mut(&owner).unwrap().refs += 1;
    }
    objects.insert(
        base,
        Object {
            _memory: memory,
            refs: 1,
            owner,
            kind,
        },
    );
    Ok(base)
}

fn release(objects: &mut HashMap<u32, Object>, address: u32) -> u32 {
    let object = objects.get_mut(&address).unwrap();
    object.refs -= 1;
    let remaining = object.refs;
    if remaining == 0 {
        let removed = objects.remove(&address).unwrap();
        if let Some(owner) = removed.owner {
            release(objects, owner);
        }
    }
    remaining
}

pub fn create(runtime: &Runtime, a: &[u32]) -> Option<u32> {
    let class = guid(a[0]);
    is_document_class(class).then(|| create_instance(runtime, class, a[1], a[3], a[4]))
}

pub(super) fn dll_can_unload_now(runtime: &Runtime) -> u32 {
    // Both DLL names share the same built-in XML object store.
    u32::from(super::shell_link::has_xml_factories(runtime)
        || *runtime.xml_server_locks.lock().unwrap() != 0
        || !runtime.xml_objects.lock().unwrap().is_empty())
}

pub(super) unsafe fn dll_get_class_object(
    runtime: &Runtime, dll: &str, class: u32, iid: u32, output: u32,
) -> u32 {
    if let Err(status) = put(output, 0u32) {
        return status;
    }
    if class == 0 || iid == 0 {
        return INVALID;
    }
    let supported = if dll.eq_ignore_ascii_case("msxml6.dll") {
        guid(class) == CLASS60
    } else {
        matches!(guid(class), LEGACY_CLASS | CLASS | CLASS30)
    };
    if !supported {
        return 0x8004_0111; // CLASS_E_CLASSNOTAVAILABLE
    }
    unsafe { super::shell_link::class_object(runtime, &[class, 1, 0, iid, output]) }
        .unwrap_or(0x8004_0111)
}

pub(super) fn is_document_class(class: u128) -> bool {
    matches!(class, LEGACY_CLASS | CLASS | CLASS30 | CLASS60)
}

pub(super) fn create_instance(runtime: &Runtime, class: u128, outer: u32, iid: u32, output: u32) -> u32 {
    (|| -> Result<u32, u32> {
        put(output, 0u32)?;
        if outer != 0 {
            return Err(0x80040110);
        }
        let kind = Kind::Document {
            model: Arc::new(Model::default()),
            settings: Settings {
                asynchronous: true,
                validate: true,
                version6: class == CLASS60,
                prohibit_dtd: class == CLASS60,
                external: class != CLASS60,
                max_element_depth: 5000,
                ..Settings::default()
            },
            error: ParseError::default(),
            url: String::new(),
        };
        if !kind.supports(guid(iid)) {
            return Err(0x80004002);
        }
        let mut objects = runtime.xml_objects.lock().unwrap();
        put(output, object(runtime, &mut objects, kind, None)?)?;
        Ok(0)
    })()
    .unwrap_or_else(|error| error)
}

fn get_dispatch_ids(kind: &Kind, args: &[u32]) -> Result<u32, u32> {
    const UNKNOWN_NAME: u32 = 0x8002_0006;
    const UNKNOWN_INTERFACE: u32 = 0x8002_0001;
    let [_, iid, names, count, _, output] = args[..6].try_into().unwrap();
    if iid == 0 || names == 0 || count == 0 || output == 0 {
        return Err(INVALID);
    }
    if guid(iid) != 0 {
        return Err(UNKNOWN_INTERFACE);
    }
    let bytes = count.checked_mul(4).ok_or(INVALID)?;
    names.checked_add(bytes).ok_or(INVALID)?;
    output.checked_add(bytes).ok_or(INVALID)?;
    let name_at = |index: u32| text(unsafe { ((names + index * 4) as *const u32).read_unaligned() });
    let member = kind.dispatch_member(&name_at(0));
    let mut status = 0;
    for index in 0..count {
        let id = member.and_then(|(_, id, params)| {
            if index == 0 {
                Some(*id)
            } else {
                let name = name_at(index);
                params.iter().position(|p| name.eq_ignore_ascii_case(p)).map(|id| id as i32)
            }
        }).unwrap_or(-1);
        if id == -1 {
            status = UNKNOWN_NAME;
        }
        put(output + index * 4, id)?;
    }
    Ok(status)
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

const XML_PARSE_ERROR: u32 = 0xc00c_e556;

fn error_position(source: &str, row: u32, column: u32) -> (Option<String>, u32, u32) {
    let mut lines = source.split('\n');
    let mut preceding = 0usize;
    for line in lines.by_ref().take(row.saturating_sub(1) as usize) {
        preceding += line.encode_utf16().count() + 1;
    }
    let Some(line) = lines.next() else {
        return (None, column, preceding.min(i32::MAX as usize) as u32);
    };
    let line = line.strip_suffix('\r').unwrap_or(line);
    let before_error: usize = line.chars().take(column.saturating_sub(1) as usize)
        .map(char::len_utf16).sum();
    let clamp = |count: usize| count.min(i32::MAX as usize) as u32;
    (Some(line.to_owned()), clamp(before_error + 1), clamp(preceding + before_error))
}

fn doctype_span(source: &str) -> Option<(std::ops::Range<usize>, &str)> {
    let mut rest = source.trim_start_matches('\u{feff}').trim_start();
    while rest.starts_with("<?") || rest.starts_with("<!--") {
        let close = if rest.starts_with("<?") { "?>" } else { "-->" };
        rest = rest[rest.find(close)? + close.len()..].trim_start();
    }
    let start = source.len() - rest.len();
    let body = rest.strip_prefix("<!DOCTYPE")?;
    let name = body.trim_start().split(|c: char| c.is_whitespace() || c == '[' || c == '>').next()?;
    let mut offset = "<!DOCTYPE".len();
    let mut bracket = false;
    let mut quote = None;
    while offset < rest.len() {
        if quote.is_none() {
            let token = &rest[offset..];
            if token.starts_with("<!--") || token.starts_with("<?") {
                let close = if token.starts_with("<!--") { "-->" } else { "?>" };
                offset += token.find(close)? + close.len();
                continue;
            }
        }
        let character = rest[offset..].chars().next()?;
        match (quote, character) {
            (Some(delimiter), c) if delimiter == c => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, '[') => bracket = true,
            (None, ']') => bracket = false,
            (None, '>') if !bracket => return Some((start..start + offset + 1, name)),
            _ => {}
        }
        offset += character.len_utf8();
    }
    None
}

#[cfg(test)]
fn parse(source: String, whitespace: bool) -> Result<Model, ParseError> {
    parse_document(source, whitespace, false, 0)
}

fn parse_document(
    source: String, whitespace: bool, prohibit_dtd: bool, max_element_depth: u32,
) -> Result<Model, ParseError> {
    let options = roxmltree::ParsingOptions { allow_dtd: !prohibit_dtd, ..Default::default() };
    let parsed = roxmltree::Document::parse_with_options(&source, options).map_err(|error| {
        use roxmltree::Error;
        let code = match &error {
            Error::UnexpectedCloseTag(..) => 0xc00c_e56d,
            Error::DuplicatedAttribute(..) | Error::DuplicatedNamespace(..) => 0xc00c_e554,
            Error::NoRootNode => 0xc00c_e558,
            Error::InvalidXmlPrefixUri(..) | Error::UnexpectedXmlUri(..)
                | Error::UnexpectedXmlnsUri(..) | Error::InvalidElementNamePrefix(..) => 0xc00c_e568,
            _ => XML_PARSE_ERROR,
        };
        let pos = error.pos();
        let (source_line, column, file_position) = error_position(&source, pos.row, pos.col);
        ParseError {
            code,
            reason: error.to_string(),
            source_line,
            line: pos.row,
            column,
            file_position,
            ..ParseError::default()
        }
    })?;
    let declaration = doctype_span(&source);
    let dtd_attributes = declaration.as_ref()
        .map(|(span, _)| dtd::attribute_types(&source[span.clone()])).unwrap_or_default();
    let dtd_declarations = declaration.as_ref()
        .map(|(span, _)| dtd::named_declarations(&source[span.clone()])).unwrap_or_default();
    let doctype = declaration.as_ref().map(|(span, _)| &source[span.clone()]);
    let defaults = doctype.map(dtd::attribute_constraints).unwrap_or_default();
    let mut default_values = HashMap::new();
    let mut nodes = Vec::<Node>::new();
    let mut depths = Vec::new();
    let mut ids = HashMap::new();
    for item in parsed.root().descendants() {
        if item.parent().is_some_and(|parent| parent.is_root())
            && (item.is_comment() || item.is_pi())
            && declaration.as_ref().is_some_and(|(span, _)| span.contains(&item.range().start))
        {
            continue;
        }
        if !whitespace && item.is_text() && item.text().is_some_and(|s| s.trim().is_empty()) {
            continue;
        }
        let parent = item.parent().and_then(|p| ids.get(&p.id()).copied());
        if max_element_depth != 0 {
            let depth = parent.map_or(0, |parent: usize| depths[parent]) + u32::from(item.is_element());
            if depth > max_element_depth {
                let position = parsed.text_pos_at(item.range().start);
                let (source_line, column, file_position) = error_position(&source, position.row, position.col);
                return Err(ParseError {
                    code: 0x8000_4004, // E_ABORT
                    reason: "Maximum element depth exceeded".into(),
                    source_line,
                    line: position.row,
                    column,
                    file_position,
                    ..ParseError::default()
                });
            }
            depths.resize(nodes.len(), 0);
            depths.push(depth);
        }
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
            lexical_namespaces: if kind == 1 {
                item.namespaces().filter(|ns| ns.name() != Some("xml"))
                    .map(|ns| (ns.name().unwrap_or_default().into(), ns.uri().into())).collect()
            } else {
                Vec::new()
            },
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
        if let Some(defaults) = defaults.get(nodes[id].name.as_str()) {
            for &(name, ref constraint) in defaults {
                let Some(literal) = constraint.default else { continue };
                if constraint.kind == "ID" || name == "xmlns" || name.starts_with("xmlns:")
                    || nodes[id].attributes.iter().any(|&attr| nodes[attr].name == name)
                {
                    continue;
                }
                let (prefix, local) = name.split_once(':').unwrap_or(("", name));
                let namespace = if prefix.is_empty() {
                    ""
                } else if let Some(uri) = item.lookup_namespace_uri(Some(prefix)) {
                    uri
                } else {
                    continue;
                };
                let Some(value) = default_values.entry(literal)
                    .or_insert_with(|| dtd::decode_attribute_default(doctype.unwrap(), literal)) else { continue };
                let value = if constraint.cdata {
                    value.clone()
                } else {
                    value.split(' ').filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
                };
                let attr = nodes.len();
                let offset = nodes[id].span.start + 1 + nodes[id].name.len();
                nodes.push(Node {
                    name: name.into(), local: local.into(), prefix: prefix.into(), namespace: namespace.into(),
                    value, kind: 2, span: offset..offset, parent: Some(id),
                    attribute_changed: true, attribute_defaulted: true, ..Node::default()
                });
                nodes[id].attributes.push(attr);
            }
        }
    }
    if let Some((span, name)) = declaration {
        let index = nodes.len();
        let position = nodes[0].children.iter().position(|&id| nodes[id].span.start > span.start)
            .unwrap_or(nodes[0].children.len());
        nodes[0].children.insert(position, index);
        nodes.push(Node {
            name: name.into(), local: name.into(), kind: 10, span, parent: Some(0),
            ..Node::default()
        });
    }
    Ok(Model {
        source: source.into(),
        dtd_attributes: Arc::new(dtd_attributes),
        dtd_declarations: dtd_declarations.into(),
        nodes: RwLock::new(nodes),
        ..Model::default()
    })
}

impl Model {
    fn clone_subtree(&self, root: usize, deep: bool) -> Self {
        let mut copy = Self {
            source: self.source.clone(),
            dtd_attributes: self.dtd_attributes.clone(),
            dtd_declarations: self.dtd_declarations.clone(),
            structural_edits: AtomicBool::new(self.structural_edits.load(Ordering::Relaxed)),
            removed_child_spans: RwLock::new(self.removed_child_spans.read().unwrap().clone()),
            namespaces: Arc::new(RwLock::new(self.namespaces.read().unwrap().clone())),
            ..Self::default()
        };
        let nodes = self.nodes.read().unwrap();
        let Some(original) = nodes.get(root) else {
            return copy;
        };
        let copied = copy.nodes.get_mut().unwrap();
        let mut pending = vec![(root, None)];
        while let Some((old_index, parent)) = pending.pop() {
            let mut node = nodes[old_index].clone();
            let index = copied.len();
            node.parent = parent.map(|(index, _): (usize, bool)| index);
            if let Some((parent, attribute)) = parent {
                let owner = &mut copied[parent];
                if attribute {
                    owner.attributes.push(index);
                } else {
                    owner.children.push(index);
                }
            }
            if deep || node.kind == 2 {
                pending.extend(node.children.iter().rev().map(|&child| (child, Some((index, false)))));
            }
            pending.extend(node.attributes.iter().rev().map(|&attribute| (attribute, Some((index, true)))));
            node.children.clear();
            node.attributes.clear();
            copied.push(node);
        }
        if !deep {
            if original.kind == 9 {
                copy.source = Arc::default();
            } else if original.kind == 1 && original.serialized.is_none() {
                let markup = &self.source[original.span.clone()];
                copied[0].serialized = Some(empty_element(markup));
            }
        }
        copy
    }

    fn node_xml<'a>(&'a self, node: &'a Node) -> &'a str {
        if node.kind == 9 {
            &self.source
        } else {
            node.serialized.as_deref().unwrap_or_else(|| {
                self.source.get(node.span.clone()).unwrap_or_default()
            })
        }
    }

    fn edited_xml(&self, index: usize) -> Cow<'_, str> {
        let nodes = self.nodes.read().unwrap();
        let Some(node) = nodes.get(index) else {
            return Cow::Borrowed(&self.source);
        };
        if self.structural_edits.load(Ordering::Relaxed) && matches!(node.kind, 1 | 9 | 11) {
            return Cow::Owned(self.render_tree(&nodes, index, None).0);
        }
        let original = self.node_xml(node);
        let serialized_attribute = |attr: &Node| format!("{}=\"{}\"", attr.name, escape_attribute(&attr.value));
        if node.kind == 2 && node.attribute_changed {
            return Cow::Owned(serialized_attribute(node));
        }
        if !matches!(node.kind, 1 | 9) {
            return Cow::Owned(original.to_owned());
        }
        let start = if node.kind == 9 { 0 } else { node.span.start };
        let end = start + original.len();
        let in_range = |span: &std::ops::Range<usize>| span.start >= start && span.end <= end;
        let removed_children = self.removed_child_spans.read().unwrap();
        let mut patches: Vec<_> = nodes.iter().filter_map(|entry| {
            let edited_attribute = entry.kind == 2 && (entry.attribute_changed || entry.attribute_removed);
            let edited_character = matches!(entry.kind, 3 | 4 | 7 | 8)
                && entry.serialized.is_some() && (!entry.span.is_empty() || entry.inserted_character);
            ((edited_attribute || edited_character) && in_range(&entry.span))
                .then_some((&entry.span, Some(entry)))
        }).collect();
        patches.extend(removed_children.iter().filter(|span| {
            in_range(span) && (node.kind == 9 || **span != node.span)
        }).map(|span| (span, None)));
        patches.sort_by_key(|(span, entry)| {
            let position = entry.filter(|entry| entry.inserted_character)
                .and_then(|entry| entry.parent.map(|parent| (entry, parent)))
                .and_then(|(entry, parent)| nodes[parent].children.iter()
                    .position(|&id| std::ptr::eq(&nodes[id], entry)))
                .unwrap_or(0);
            // Insertions at a boundary precede a replacement beginning there.
            (span.start, !span.is_empty(), std::cmp::Reverse(span.end), position)
        });
        let mut result = String::new();
        let mut cursor = 0;
        for (span, attribute) in patches {
            let offset = span.start - start;
            if offset < cursor {
                continue;
            }
            result.push_str(&original[cursor..offset]);
            if let Some(attribute) = attribute.filter(|attr| !attr.attribute_removed) {
                if attribute.kind == 2 {
                    if span.is_empty() {
                        result.push(' ');
                    }
                    result.push_str(&serialized_attribute(attribute));
                } else if let Some(serialized) = &attribute.serialized {
                    result.push_str(serialized);
                }
            }
            cursor = span.end - start;
        }
        result.push_str(&original[cursor..]);
        Cow::Owned(result)
    }

    fn render_tree(&self, nodes: &[Node], root: usize, focus: Option<usize>) -> (String, Option<usize>) {
        use std::fmt::Write;
        let mut result = String::new();
        if nodes[root].kind == 9 && self.source.starts_with("<?xml ") {
            if let Some(end) = self.source.find("?>") {
                result.push_str(&self.source[..end + 2]);
            }
        }
        let mut focus_offset = None;
        let mut pending = vec![(root, false)];
        while let Some((id, closing)) = pending.pop() {
            let node = &nodes[id];
            if closing {
                let _ = write!(result, "</{}>", node.name);
                continue;
            }
            if focus == Some(id) {
                focus_offset = Some(result.len());
            }
            match node.kind {
                9 | 11 => pending.extend(node.children.iter().rev().map(|&id| (id, false))),
                1 => {
                    let _ = write!(result, "<{}", node.name);
                    let mut namespaces = node.lexical_namespaces.clone();
                    let mut bind = |prefix: &str, uri: &str| {
                        if prefix == "xml" || prefix == "xmlns" || (!prefix.is_empty() && uri.is_empty()) {
                            return;
                        }
                        if let Some((_, existing)) = namespaces.iter_mut().find(|(key, _)| key == prefix) {
                            *existing = uri.to_owned();
                        } else {
                            namespaces.push((prefix.into(), uri.into()));
                        }
                    };
                    let inherited_default = || {
                        let ancestors = std::iter::successors(node.parent, |&id| nodes[id].parent);
                        ancestors.filter_map(|id| {
                            let ancestor = &nodes[id];
                            if ancestor.kind != 1 {
                                None
                            } else if ancestor.prefix.is_empty() {
                                Some(ancestor.namespace.as_str())
                            } else {
                                ancestor.lexical_namespaces.iter()
                                    .find(|(prefix, _)| prefix.is_empty())
                                    .map(|(_, uri)| uri.as_str())
                            }
                        }).next().is_some_and(|uri| !uri.is_empty())
                    };
                    if !node.prefix.is_empty() || !node.namespace.is_empty() || inherited_default() {
                        bind(&node.prefix, &node.namespace);
                    }
                    for attr in node.attributes.iter().map(|&id| &nodes[id]).filter(|a| !a.attribute_removed) {
                        if !attr.prefix.is_empty() {
                            bind(&attr.prefix, &attr.namespace);
                        }
                    }
                    for (prefix, uri) in namespaces {
                        let declared = if prefix.is_empty() { "xmlns".into() } else { format!("xmlns:{prefix}") };
                        if !node.attributes.iter().any(|&id| {
                            !nodes[id].attribute_removed && nodes[id].name == declared
                        }) {
                            let _ = write!(result, " {declared}=\"{}\"", escape_attribute(&uri));
                        }
                    }
                    for attr in node.attributes.iter().map(|&id| &nodes[id]).filter(|a| !a.attribute_removed) {
                        let _ = write!(result, " {}=\"{}\"", attr.name, escape_attribute(&attr.value));
                    }
                    if node.children.is_empty() {
                        result.push_str("/>");
                    } else {
                        result.push('>');
                        pending.push((id, true));
                        pending.extend(node.children.iter().rev().map(|&id| (id, false)));
                    }
                }
                _ => result.push_str(self.node_xml(node)),
            }
        }
        (result, focus_offset)
    }

    fn attributes(&self, element: usize) -> Vec<usize> {
        let nodes = self.nodes.read().unwrap();
        nodes[element].attributes.iter().copied().filter(|&id| !nodes[id].attribute_removed).collect()
    }

    fn find_xml_id(&self, value: &str) -> Option<usize> {
        if value.is_empty() || self.nodes.read().unwrap().is_empty() {
            return None;
        }
        self.descendants(0).find(|&id| {
            let nodes = self.nodes.read().unwrap();
            let element = &nodes[id];
            let declared = self.dtd_attributes.get(&element.name);
            element.attributes.iter().any(|&id| {
                let attr = &nodes[id];
                let xml_id = attr.local == "id" && attr.namespace == XML_NAMESPACE;
                let dtd_id = declared.and_then(|types| types.get(&attr.name)) == Some(&true);
                !attr.attribute_removed && (xml_id || dtd_id)
                    && attr.value.split_ascii_whitespace().eq([value])
            })
        })
    }

    fn entity_declaration(&self, name: &str) -> Option<&dtd::Declaration> {
        self.dtd_declarations.iter().find(|item| item.kind == 6 && item.name == name)
    }

    fn entity_text(&self, name: &str) -> Option<String> {
        let declaration = self.entity_declaration(name)?;
        if declaration.system_id.is_some() {
            return None;
        }
        let (span, _) = doctype_span(&self.source)?;
        let xml = format!("{}<meadEntity>&{name};</meadEntity>", &self.source[span]);
        let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
        let document = roxmltree::Document::parse_with_options(&xml, options).ok()?;
        Some(document.root_element().descendants().filter(|node| node.is_text())
            .filter_map(|node| node.text()).collect())
    }

    fn declaration_map(&self, kind: u32) -> Kind {
        let nodes = self.dtd_declarations.iter().filter(|item| item.kind == kind)
            .map(declaration_node).collect::<Vec<_>>();
        let ids = (0..nodes.len()).collect::<Vec<_>>();
        let model = Self { nodes: RwLock::new(nodes), ..Self::default() };
        Kind::Collection(Arc::new(model), CollectionItems::DeclarationMap(ids.into()), 0)
    }

    fn data_type(&self, index: usize) -> Option<String> {
        let nodes = self.nodes.read().unwrap();
        nodes.get(index)?.attributes.iter().find_map(|&id| {
            let attr = &nodes[id];
            (!attr.attribute_removed && attr.namespace == XDR_DATATYPES && attr.local == "dt")
                .then(|| attr.value.clone())
        })
    }

    fn descendant_text(&self, index: usize) -> String {
        let ids: Vec<_> = self.descendants(index).collect();
        let nodes = self.nodes.read().unwrap();
        let mut text = String::new();
        for id in ids {
            let node = &nodes[id];
            match node.kind {
                3 | 4 => text.push_str(&node.value),
                5 => {
                    if let Some(expansion) = self.entity_text(&node.name) {
                        text.push_str(&expansion);
                    }
                }
                _ => {}
            }
        }
        text
    }

    fn descendants(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let mut pending = Vec::from_iter(self.nodes.read().unwrap()[index].children.iter().rev().copied());
        std::iter::from_fn(move || {
            let next = pending.pop()?;
            pending.extend(self.nodes.read().unwrap()[next].children.iter().rev().copied());
            Some(next)
        })
    }

    fn xpath_document_axis(&self, index: usize, following: bool) -> Vec<usize> {
        let (start, siblings) = {
            let nodes = self.nodes.read().unwrap();
            let attribute = nodes[index].kind == 2;
            let start = if attribute { nodes[index].parent } else { Some(index) };
            let mut siblings = Vec::new();
            let mut current = start;
            while let Some(child) = current {
                let Some(parent) = nodes[child].parent else { break };
                let children = &nodes[parent].children;
                if let Some(position) = children.iter().position(|&node| node == child) {
                    if following {
                        siblings.extend(children[position + 1..].iter().copied());
                    } else {
                        siblings.extend(children[..position].iter().rev().copied());
                    }
                }
                current = Some(parent);
            }
            (start.filter(|_| attribute && following), siblings)
        };
        let mut result = start.into_iter().flat_map(|node| self.descendants(node)).collect::<Vec<_>>();
        for sibling in siblings {
            let first = result.len();
            result.extend(std::iter::once(sibling).chain(self.descendants(sibling)));
            if !following {
                result[first..].reverse();
            }
        }
        result
    }

    fn xpath_string_value(&self, index: usize) -> String {
        let nodes = self.nodes.read().unwrap();
        let node = &nodes[index];
        match node.kind {
            1 | 9 | 11 => {
                drop(nodes);
                self.descendant_text(index)
            }
            5 => {
                let name = node.name.clone();
                drop(nodes);
                self.entity_text(&name).unwrap_or_default()
            }
            _ => node.value.clone(),
        }
    }

    fn select(
        &self,
        index: usize,
        query: &str,
        namespaces: &HashMap<String, String>,
    ) -> Vec<usize> {
        if xpath_separator(query, '|').is_some() {
            let mut branches = query;
            let mut selected = Vec::new();
            while let Some(separator) = xpath_separator(branches, '|') {
                selected.extend(self.select(index, &branches[..separator], namespaces));
                branches = &branches[separator + 1..];
            }
            selected.extend(self.select(index, branches, namespaces));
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
            let end = xpath_separator(query, '/').unwrap_or(query.len());
            let (part, rest) = query.split_at(end);
            query = rest;
            let Some((part, predicates)) = xpath_step_predicates(part) else {
                return Vec::new();
            };
            let explicit_axis = match part {
                "." => Some((XPathAxis::SelfNode, "node()")),
                ".." => Some((XPathAxis::Parent, "node()")),
                _ => part.split_once("::").and_then(|(axis, name)| {
                    let axis = match axis.trim_end() {
                        "descendant" => XPathAxis::Descendant,
                        "descendant-or-self" => XPathAxis::DescendantOrSelf,
                        "self" => XPathAxis::SelfNode,
                        "parent" => XPathAxis::Parent,
                        "ancestor" => XPathAxis::Ancestor,
                        "ancestor-or-self" => XPathAxis::AncestorOrSelf,
                        "following" => XPathAxis::Following,
                        "preceding" => XPathAxis::Preceding,
                        "following-sibling" => XPathAxis::FollowingSibling,
                        "preceding-sibling" => XPathAxis::PrecedingSibling,
                        _ => return None,
                    };
                    Some((axis, name.trim_start()))
                }),
            };
            let (attribute, name) = if let Some((_, name)) = explicit_axis {
                (false, name)
            } else if let Some(step) = xpath_child_or_attribute(part) {
                step
            } else {
                return Vec::new();
            };
            let matches = |id: &usize| {
                let nodes = self.nodes.read().unwrap();
                let node = &nodes[*id];
                match name {
                    "*" => node.kind == if attribute { 2 } else { 1 },
                    "node()" => true,
                    "text()" => matches!(node.kind, 3 | 4),
                    "comment()" => node.kind == 8,
                    "processing-instruction()" => node.kind == 7,
                    _ => {
                        xpath_name_matches(node, name, namespaces)
                    }
                }
            };
            let mut seen = std::collections::HashSet::new();
            let explicit = explicit_axis.is_some();
            current = current.into_iter().flat_map(|id| {
                if descend && explicit {
                    std::iter::once(id).chain(self.descendants(id)).collect::<Vec<_>>()
                } else {
                    vec![id]
                }
            }).flat_map(|id| {
                let candidates = if let Some((axis, _)) = explicit_axis {
                    match axis {
                        XPathAxis::SelfNode => vec![id],
                        XPathAxis::Parent => self.nodes.read().unwrap()[id].parent.into_iter().collect(),
                        XPathAxis::Ancestor | XPathAxis::AncestorOrSelf => {
                            let nodes = self.nodes.read().unwrap();
                            let start = if matches!(axis, XPathAxis::AncestorOrSelf) {
                                Some(id)
                            } else {
                                nodes[id].parent
                            };
                            std::iter::successors(start, |&node| nodes[node].parent).collect()
                        }
                        XPathAxis::Following | XPathAxis::Preceding => {
                            self.xpath_document_axis(id, matches!(axis, XPathAxis::Following))
                        }
                        XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling => {
                            let nodes = self.nodes.read().unwrap();
                            nodes[id].parent.and_then(|parent| {
                                let siblings = &nodes[parent].children;
                                let index = siblings.iter().position(|&sibling| sibling == id)?;
                                Some(if matches!(axis, XPathAxis::FollowingSibling) {
                                    siblings[index + 1..].to_vec()
                                } else {
                                    siblings[..index].iter().rev().copied().collect()
                                })
                            }).unwrap_or_default()
                        }
                        XPathAxis::Descendant => self.descendants(id).collect(),
                        XPathAxis::DescendantOrSelf => std::iter::once(id).chain(self.descendants(id)).collect(),
                    }
                } else if attribute {
                    let contexts: Vec<_> = if descend {
                        std::iter::once(id).chain(self.descendants(id)).collect()
                    } else {
                        vec![id]
                    };
                    contexts.into_iter().flat_map(|context| self.attributes(context))
                        .collect::<Vec<_>>()
                } else if descend {
                    self.descendants(id).collect()
                } else {
                    self.nodes.read().unwrap()[id].children.clone()
                };
                let mut candidates: Vec<_> = candidates.into_iter().filter(matches).collect();
                for &predicate in &predicates {
                    let nodes = self.nodes.read().unwrap();
                    let group = |candidate: usize| {
                        if explicit { None } else { nodes[candidate].parent }
                    };
                    match predicate {
                        XPathPredicate::Position(operator, position) => {
                            let mut sibling_positions = HashMap::<Option<usize>, usize>::new();
                            candidates.retain(|&candidate| {
                                let matched = sibling_positions.entry(group(candidate)).or_default();
                                *matched += 1;
                                operator.matches(*matched, position)
                            });
                        }
                        XPathPredicate::Last => {
                            let mut parents = std::collections::HashSet::new();
                            candidates.reverse();
                            candidates.retain(|&candidate| parents.insert(group(candidate)));
                            candidates.reverse();
                        }
                        XPathPredicate::StringValue(equal, value) => {
                            drop(nodes);
                            candidates.retain(|&candidate| {
                                (self.xpath_string_value(candidate) == value) == equal
                            });
                        }
                        XPathPredicate::Text(comparison) => {
                            candidates.retain(|&candidate| nodes[candidate].children.iter().any(|&index| {
                                let child = &nodes[index];
                                matches!(child.kind, 3 | 4)
                                    && comparison.is_none_or(|(equal, value)| (child.value == value) == equal)
                            }));
                        }
                        XPathPredicate::Child(name, comparison) => {
                            drop(nodes);
                            candidates.retain(|&candidate| {
                                let children: Vec<_> = {
                                    let nodes = self.nodes.read().unwrap();
                                    nodes[candidate].children.iter().copied().filter(|&index| {
                                        nodes[index].kind == 1 && xpath_name_matches(&nodes[index], name, namespaces)
                                    }).collect()
                                };
                                children.into_iter().any(|child| {
                                    comparison.is_none_or(|(equal, value)| {
                                        (self.xpath_string_value(child) == value) == equal
                                    })
                                })
                            });
                        }
                        XPathPredicate::Attribute(name, comparison) => {
                            candidates.retain(|&candidate| nodes[candidate].attributes.iter().any(|&index| {
                                let attribute = &nodes[index];
                                !attribute.attribute_removed
                                    && xpath_name_matches(attribute, name, namespaces)
                                    && comparison.is_none_or(|(equal, value)| (attribute.value == value) == equal)
                            }));
                        }
                    }
                }
                candidates
            }).filter(|id| seen.insert(*id)).collect();
            if explicit_axis.is_some_and(|(axis, _)| matches!(axis, XPathAxis::Ancestor | XPathAxis::AncestorOrSelf
                | XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling
                | XPathAxis::Following | XPathAxis::Preceding))
                && current.len() > 1
            {
                let root = {
                    let nodes = self.nodes.read().unwrap();
                    std::iter::successors(Some(current[0]), |&node| nodes[node].parent).last().unwrap()
                };
                let order: HashMap<_, _> = std::iter::once(root).chain(self.descendants(root))
                    .flat_map(|node| std::iter::once(node).chain(self.attributes(node)))
                    .enumerate().map(|(position, node)| (node, position)).collect();
                current.sort_by_key(|node| order.get(node).copied().unwrap_or(usize::MAX));
            }
        }
        current
    }
}

#[derive(Clone, Copy)]
enum XPathAxis {
    SelfNode,
    Parent,
    Ancestor,
    AncestorOrSelf,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    Descendant,
    DescendantOrSelf,
}

fn xpath_separator(query: &str, separator: char) -> Option<usize> {
    let mut quote = None;
    let mut brackets = 0usize;
    for (index, character) in query.char_indices() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
        } else {
            match character {
                '\'' | '"' => quote = Some(character),
                character if character == separator && brackets == 0 => return Some(index),
                '[' => brackets += 1,
                ']' => brackets = brackets.saturating_sub(1),
                _ => {}
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum XPathPredicate<'a> {
    Position(PositionOperator, usize),
    Last,
    Text(Option<(bool, &'a str)>),
    StringValue(bool, &'a str),
    Attribute(&'a str, Option<(bool, &'a str)>),
    Child(&'a str, Option<(bool, &'a str)>),
}

#[derive(Clone, Copy)]
enum PositionOperator {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

impl PositionOperator {
    fn matches(self, position: usize, operand: usize) -> bool {
        match self {
            Self::Equal => position == operand,
            Self::NotEqual => position != operand,
            Self::Less => position < operand,
            Self::LessEqual => position <= operand,
            Self::Greater => position > operand,
            Self::GreaterEqual => position >= operand,
        }
    }
}

fn xpath_step_predicates(step: &str) -> Option<(&str, Vec<XPathPredicate<'_>>)> {
    let Some(start) = step.find('[') else {
        return Some((step.trim(), Vec::new()));
    };
    let (name, mut rest) = step.split_at(start);
    let mut predicates = Vec::new();
    while let Some(body) = rest.strip_prefix('[') {
        let end = xpath_separator(body, ']')?;
        predicates.push(xpath_predicate(&body[..end])?);
        rest = body[end + 1..].trim_start();
    }
    rest.is_empty().then_some((name.trim(), predicates))
}

fn xpath_predicate(predicate: &str) -> Option<XPathPredicate<'_>> {
    let predicate = predicate.trim();
    if let Ok(position) = predicate.parse::<usize>() {
        return Some(XPathPredicate::Position(PositionOperator::Equal, position));
    }
    if predicate == "last()" {
        return Some(XPathPredicate::Last);
    }
    if let Some(comparison) = predicate.strip_prefix("position()") {
        let comparison = comparison.trim_start();
        let (operator, operand) = [
            ("!=", PositionOperator::NotEqual),
            ("<=", PositionOperator::LessEqual),
            (">=", PositionOperator::GreaterEqual),
            ("=", PositionOperator::Equal),
            ("<", PositionOperator::Less),
            (">", PositionOperator::Greater),
        ].into_iter().find_map(|(token, operator)| {
            comparison.strip_prefix(token).map(|operand| (operator, operand))
        })?;
        return Some(XPathPredicate::Position(operator, operand.trim().parse().ok()?));
    }
    if let Some(comparison) = predicate.strip_prefix("text()") {
        let comparison = comparison.trim_start();
        if comparison.is_empty() {
            return Some(XPathPredicate::Text(None));
        }
        return Some(XPathPredicate::Text(Some(xpath_text_comparison(comparison)?)));
    }
    if let Some(comparison) = predicate.strip_prefix('.') {
        let (equal, value) = xpath_text_comparison(comparison)?;
        return Some(XPathPredicate::StringValue(equal, value));
    }
    let (test, comparison) = if let Some(operator) = predicate.find(['!', '=']) {
        let (name, operand) = predicate.split_at(operator);
        (name.trim(), Some(xpath_text_comparison(operand)?))
    } else {
        (predicate, None)
    };
    let (attribute, name) = xpath_child_or_attribute(test)?;
    if name.is_empty() || name.contains(|character: char| {
        character.is_whitespace() || matches!(character, '/' | '[' | ']' | '(' | ')' | '\'' | '"' | '|')
    }) {
        return None;
    }
    Some(if attribute {
        XPathPredicate::Attribute(name, comparison)
    } else {
        XPathPredicate::Child(name, comparison)
    })
}

fn xpath_child_or_attribute(step: &str) -> Option<(bool, &str)> {
    if let Some(name) = step.strip_prefix('@') {
        return Some((true, name.trim_start()));
    }
    match step.split_once("::") {
        Some((axis, name)) => match axis.trim_end() {
            "child" => Some((false, name.trim_start())),
            "attribute" => Some((true, name.trim_start())),
            _ => None,
        },
        None => Some((false, step)),
    }
}

fn xpath_text_comparison(comparison: &str) -> Option<(bool, &str)> {
    let comparison = comparison.trim_start();
    let (equal, operand) = if let Some(operand) = comparison.strip_prefix("!=") {
        (false, operand)
    } else {
        (true, comparison.strip_prefix('=')?)
    };
    Some((equal, xpath_string_literal(operand)?))
}

fn xpath_string_literal(value: &str) -> Option<&str> {
    let value = value.trim();
    let delimiter = value.chars().next().filter(|&c| matches!(c, '\'' | '"'))?;
    let literal = value.strip_prefix(delimiter)?.strip_suffix(delimiter)?;
    (!literal.contains(delimiter)).then_some(literal)
}

fn xpath_name_matches(node: &Node, name: &str, namespaces: &HashMap<String, String>) -> bool {
    if name == "*" {
        true
    } else if let Some((prefix, local)) = name.split_once(':') {
        namespaces.get(prefix).is_some_and(|uri| *uri == node.namespace)
            && (node.local == local || local == "*")
    } else {
        name == node.name
    }
}

fn escape_attribute(value: &str) -> String {
    value.replace('&', "&amp;")
        .replace('<', "&lt;").replace('"', "&quot;")
        .replace('\r', "&#13;").replace('\n', "&#10;").replace('\t', "&#9;")
}

fn detached_node(kind: u32, name: String, namespace: String) -> Result<Kind, u32> {
    if matches!(kind, 3 | 4 | 8) {
        return character_node(kind, String::new());
    }
    if kind == 7 {
        return processing_instruction(name, String::new());
    }
    if kind == 11 {
        return Ok(detached(Node { name: "#document-fragment".into(), kind, ..Node::default() }));
    }
    if !matches!(kind, 1 | 2 | 5) {
        return Err(INVALID);
    }
    if kind == 5 && (name.contains(':') || !namespace.is_empty()) {
        return Err(INVALID);
    }
    let (prefix, local) = name.split_once(':').unwrap_or(("", &name));
    // Parse a single unqualified name and compare it exactly to reject markup,
    // whitespace, and incomplete names while accepting XML's Unicode names.
    let valid_name = |part: &str| {
        let markup = format!("<{part}/>");
        roxmltree::Document::parse(&markup).is_ok_and(|doc| {
            let root = doc.root_element();
            root.tag_name().name() == part && root.tag_name().namespace().is_none()
        })
    };
    if !valid_name(local) || (name.contains(':') && !valid_name(prefix)) {
        return Err(INVALID);
    }
    let mut serialized = match kind {
        1 => format!("<{name}"),
        2 => format!("{name}=\"\""),
        5 => format!("&{name};"),
        _ => unreachable!(),
    };
    if kind == 1 {
        if !namespace.is_empty() {
            let declaration = if prefix.is_empty() { "xmlns".into() } else { format!("xmlns:{prefix}") };
            let escaped = escape_attribute(&namespace);
            serialized.push_str(&format!(" {declaration}=\"{escaped}\""));
        }
        serialized.push_str("/>");
    }
    let node = Node {
        local: local.to_owned(),
        prefix: prefix.to_owned(),
        name,
        namespace,
        kind,
        serialized: Some(serialized),
        ..Node::default()
    };
    Ok(detached(node))
}

fn declaration_node(item: &dtd::Declaration) -> Node {
    Node {
        name: item.name.clone(), local: item.name.clone(), kind: item.kind,
        value: item.replacement.clone(), serialized: Some(item.markup.clone()),
        declaration: Some(item.clone()), ..Node::default()
    }
}

fn detached(node: Node) -> Kind {
    Kind::Node(Arc::new(Model { nodes: RwLock::new(vec![node]), ..Model::default() }), 0)
}

fn creation_type(variant_type: u16, value: u32) -> Result<u32, u32> {
    match variant_type {
        16 | 17 => Ok(u32::from(value as u8)), // VT_I1, VT_UI1
        2 | 18 => Ok(u32::from(value as u16)), // VT_I2, VT_UI2
        3 | 19 | 22 | 23 => Ok(value), // VT_I4, VT_UI4, VT_INT, VT_UINT
        8 => match text(value).trim() {
            "element" => Ok(1),
            "attribute" => Ok(2),
            "text" => Ok(3),
            "cdatasection" => Ok(4),
            "comment" => Ok(8),
            "processinginstruction" => Ok(7),
            "entityreference" => Ok(5),
            "documentfragment" => Ok(11),
            name => name.parse().map_err(|_| INVALID),
        },
        _ => Err(INVALID),
    }
}

fn serialize_instruction(target: &str, value: &str) -> Result<String, u32> {
    if value.contains("?>") {
        return Err(INVALID);
    }
    let markup = if value.is_empty() { format!("<?{target}?>") } else { format!("<?{target} {value}?>") };
    let probe = format!("{markup}<root/>");
    let document = roxmltree::Document::parse(&probe).map_err(|_| INVALID)?;
    if target != "xml" && !document.root().children().next()
        .and_then(|node| node.pi()).is_some_and(|pi| pi.target == target)
    {
        return Err(INVALID);
    }
    Ok(markup)
}

fn processing_instruction(target: String, value: String) -> Result<Kind, u32> {
    let serialized = serialize_instruction(&target, &value)?;
    Ok(detached(Node {
        local: target.clone(), name: target, kind: 7, value,
        serialized: Some(serialized), ..Node::default()
    }))
}

fn serialize_character(kind: u32, value: &str) -> Result<String, u32> {
    Ok(match kind {
        3 => value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
            .replace('\r', "&#13;"),
        4 => format!("<![CDATA[{}]]>", value.replace("]]>", "]]]]><![CDATA[>")),
        8 if !value.contains("--") && !value.ends_with('-') => format!("<!--{value}-->"),
        _ => return Err(INVALID),
    })
}

fn character_node(kind: u32, value: String) -> Result<Kind, u32> {
    let name = match kind {
        3 => "#text",
        4 => "#cdata-section",
        8 => "#comment",
        _ => return Err(INVALID),
    };
    Ok(detached(Node {
        name: name.into(), kind, serialized: Some(serialize_character(kind, &value)?),
        value, ..Node::default()
    }))
}

fn character_method(
    runtime: &Runtime, model: &Arc<Model>, id: usize, node: &Node, slot: usize, a: &[u32],
) -> Result<Output, u32> {
    let operation = slot - CHARACTER_START;
    let units = node.value.encode_utf16().collect::<Vec<_>>();
    let range = |offset: u32, count: u32| {
        if (offset as i32) < 0 || (count as i32) < 0 || offset as usize > units.len() {
            return Err(INVALID);
        }
        let start = offset as usize;
        Ok(start..start + (count as usize).min(units.len() - start))
    };
    let new_value = match operation {
        0 => {
            bstr(runtime, a[1], &node.value)?;
            return Ok(Output::Status(0));
        }
        1 => text(a[1]),
        2 => {
            put(a[1], units.len() as u32)?;
            return Ok(Output::Status(0));
        }
        3 => {
            let substring = String::from_utf16(&units[range(a[1], a[2])?]).map_err(|_| INVALID)?;
            bstr(runtime, a[3], &substring)?;
            return Ok(Output::Status(0));
        }
        4 => format!("{}{}", node.value, text(a[1])),
        5..=7 => {
            let (count, replacement) = match operation {
                5 => (0, text(a[2])),
                6 => (a[2], String::new()),
                7 => (a[2], text(a[3])),
                _ => unreachable!(),
            };
            let location = range(a[1], count)?;
            let mut modified = units;
            modified.splice(location, replacement.encode_utf16());
            String::from_utf16(&modified).map_err(|_| INVALID)?
        }
        8 if matches!(node.kind, 3 | 4) => {
            if a[2] == 0 {
                return Err(INVALID);
            }
            put(a[2], 0u32)?;
            let location = range(a[1], 0)?.start;
            if location == units.len() {
                return Ok(Output::Status(1));
            }
            let first = String::from_utf16(&units[..location]).map_err(|_| INVALID)?;
            let second = String::from_utf16(&units[location..]).map_err(|_| INVALID)?;
            let first_xml = serialize_character(node.kind, &first)?;
            let second_xml = serialize_character(node.kind, &second)?;
            let second_id = {
                let mut nodes = model.nodes.write().unwrap();
                let second_id = nodes.len();
                let mut second_node = node.clone();
                second_node.value = second;
                second_node.serialized = Some(second_xml);
                second_node.span = node.span.end..node.span.end;
                second_node.inserted_character = node.parent.is_some();
                if let Some(parent) = node.parent {
                    let siblings = &mut nodes[parent].children;
                    let index = siblings.iter().position(|&child| child == id).ok_or(INVALID)?;
                    siblings.insert(index + 1, second_id);
                }
                nodes[id].value = first;
                nodes[id].serialized = Some(first_xml);
                nodes.push(second_node);
                second_id
            };
            return Ok(node_output(model, a[2], Some(second_id)));
        }
        _ => return Err(NOT_IMPL),
    };
    update_character(model, id, node.kind, new_value)?;
    Ok(Output::Status(0))
}

fn update_character(model: &Model, id: usize, kind: u32, value: String) -> Result<(), u32> {
    let serialized = serialize_character(kind, &value)?;
    let mut nodes = model.nodes.write().unwrap();
    nodes[id].value = value;
    nodes[id].serialized = Some(serialized);
    Ok(())
}

fn opening_tag_end(markup: &str) -> Option<usize> {
    let mut quote = None;
    for (index, ch) in markup.char_indices() {
        match (quote, ch) {
            (Some(delimiter), ch) if delimiter == ch => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (None, '>') => return Some(index),
            _ => {}
        }
    }
    None
}

fn empty_element(markup: &str) -> String {
    let Some(end) = opening_tag_end(markup) else { return markup.to_owned() };
    let start = markup[..end].trim_end_matches('/');
    format!("{start}/>")
}

enum Output {
    Status(u32),
    Object(u32, Option<Kind>),
    Variants(Arc<Model>, Vec<usize>),
}

fn node_output(model: &Arc<Model>, address: u32, id: Option<usize>) -> Output {
    Output::Object(address, id.map(|id| Kind::Node(model.clone(), id)))
}

fn collection(model: &Arc<Model>, address: u32, ids: Vec<usize>) -> Output {
    Output::Object(address, Some(Kind::Collection(model.clone(), CollectionItems::List(ids.into()), 0)))
}

fn boolean(address: u32, value: bool) -> Result<(), u32> {
    put(address, if value { -1i16 } else { 0 })
}

fn detach_attribute(attribute: &mut Node) {
    attribute.attribute_removed = true;
    attribute.parent = None;
}

fn remove_attribute(model: &Model, nodes: &mut Vec<Node>, id: usize) -> Result<(), u32> {
    let attribute = &nodes[id];
    let replacement = attribute.parent.and_then(|parent| {
        let (span, _) = doctype_span(&model.source)?;
        let doctype = &model.source[span];
        let constraints = dtd::attribute_constraints(doctype);
        let (_, constraint) = constraints.get(nodes[parent].name.as_str())?.iter()
            .find(|(name, constraint)| *name == attribute.name && constraint.kind != "ID")?;
        let mut value = dtd::decode_attribute_default(doctype, constraint.default?)?;
        if !constraint.cdata {
            value = value.split(' ').filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ");
        }
        let replacement = Node {
            name: attribute.name.clone(),
            local: attribute.local.clone(),
            namespace: attribute.namespace.clone(),
            prefix: attribute.prefix.clone(),
            kind: 2,
            value,
            ..Node::default()
        };
        Some((parent, replacement))
    });
    if let Some((parent, replacement)) = replacement {
        let replacement = insert_attribute(model, nodes, parent, replacement)?;
        nodes[replacement].attribute_defaulted = true;
    }
    detach_attribute(&mut nodes[id]);
    Ok(())
}

fn attribute_variant(words: [u32; 4]) -> Result<String, u32> {
    let value = automation_value::Value::read(words)?;
    if value.kind == 1 { Ok(String::new()) } else { value.string() }
}

fn typed_scalar(kind: &str, value: &str) -> Result<Option<(u32, u64)>, u32> {
    const TYPE_MISMATCH: u32 = 0x8002_0005;
    let text = value.trim();
    if let Some(kind) = temporal_value::DateType::from_datatype(kind) {
        return Ok(Some((7, kind.parse(text)?.to_bits())));
    }
    macro_rules! integer {
        ($type:ty, $vartype:expr) => {
            ($vartype, text.parse::<$type>().map_err(|_| TYPE_MISMATCH)? as u64)
        };
    }
    let (vartype, bits) = match kind {
        "i1" => integer!(i8, 16),
        "i2" => integer!(i16, 2),
        "i4" | "int" => integer!(i32, 3),
        "i8" => integer!(i64, 20),
        "ui1" => integer!(u8, 17),
        "ui2" => integer!(u16, 18),
        "ui4" => integer!(u32, 19),
        "ui8" => integer!(u64, 21),
        "r4" => (4, u64::from(text.parse::<f32>().map_err(|_| TYPE_MISMATCH)?.to_bits())),
        "r8" | "float" => (5, text.parse::<f64>().map_err(|_| TYPE_MISMATCH)?.to_bits()),
        "fixed.14.4" => (6, temporal_value::currency(text)?),
        "boolean" => (11, match text {
            "1" | "true" => 0xffff,
            "0" | "false" => 0,
            _ => return Err(TYPE_MISMATCH),
        }),
        _ => return Ok(None),
    };
    Ok(Some((vartype, bits)))
}

fn typed_element_value(runtime: &Runtime, model: &Model, id: usize, output: u32) -> Result<u32, u32> {
    let value = model.descendant_text(id);
    put(output, [0u32; 4])?;
    if let Some(kind) = model.data_type(id) {
        if let Some(encoding) = binary_value::Encoding::from_datatype(&kind) {
            let bytes = encoding.decode(&value)?;
            let status = unsafe { super::safearray::init_byte_variant(&runtime.allocations, &bytes, output) };
            return if status == 0 { Ok(0) } else { Err(status) };
        }
        if let Some((vartype, bits)) = typed_scalar(&kind, &value)? {
            put(output, [vartype, 0, bits as u32, (bits >> 32) as u32])?;
            return Ok(0);
        }
    }
    variant(runtime, output, Some(&value))
}

fn set_element_type(model: &Model, id: usize, kind: String) -> Result<(), u32> {
    let value = model.descendant_text(id);
    if let Some(encoding) = binary_value::Encoding::from_datatype(&kind) {
        encoding.decode(&value)?;
    } else if typed_scalar(&kind, &value)?.is_none() && kind != "string" {
        return Err(INVALID);
    }
    let mut nodes = model.nodes.write().unwrap();
    let element = &nodes[id];
    let existing = element.attributes.iter().copied().find(|&index| {
        let attribute = &nodes[index];
        !attribute.attribute_removed && attribute.namespace == XDR_DATATYPES && attribute.local == "dt"
    });
    let attribute = if let Some(existing) = existing {
        existing
    } else {
        let available = |prefix: &str| {
            (element.prefix != prefix || element.namespace == XDR_DATATYPES)
                && !element.lexical_namespaces.iter().any(|(key, uri)| key == prefix && uri != XDR_DATATYPES)
                && !element.attributes.iter().any(|&id| {
                    let attr = &nodes[id];
                    !attr.attribute_removed && ((attr.prefix == prefix && attr.namespace != XDR_DATATYPES)
                        || (attr.prefix == "xmlns" && attr.local == prefix && attr.value != XDR_DATATYPES))
                })
        };
        let mut prefix = "dt".to_owned();
        for suffix in 1.. {
            if available(&prefix) {
                break;
            }
            prefix = format!("dt{suffix}");
        }
        let attribute = Node {
            name: format!("{prefix}:dt"), local: "dt".into(), prefix,
            namespace: XDR_DATATYPES.into(), kind: 2, ..Node::default()
        };
        model.structural_edits.store(true, Ordering::Relaxed);
        insert_attribute(model, &mut nodes, id, attribute)?
    };
    nodes[attribute].value = kind;
    nodes[attribute].attribute_changed = true;
    nodes[attribute].attribute_defaulted = false;
    Ok(())
}

fn set_element_text(model: &Model, id: usize, value: String) -> Result<(), u32> {
    let text = if value.is_empty() {
        None
    } else {
        Some(Node {
            name: "#text".into(), kind: 3, parent: Some(id),
            serialized: Some(serialize_character(3, &value)?), value, ..Node::default()
        })
    };
    let mut nodes = model.nodes.write().unwrap();
    let children = std::mem::take(&mut nodes[id].children);
    for child in children {
        nodes[child].parent = None;
        nodes[child].inserted_character = false;
    }
    if let Some(text) = text {
        let index = nodes.len();
        nodes.push(text);
        nodes[id].children.push(index);
    }
    model.structural_edits.store(true, Ordering::Relaxed);
    Ok(())
}

fn read_node(
    runtime: &Runtime,
    model: &Arc<Model>,
    id: usize,
    slot: usize,
    a: &[u32],
) -> Result<Output, u32> {
    let node = model.nodes.read().unwrap().get(id).cloned();
    let node = node.as_ref();
    let children = node.map_or(&[][..], |n| n.children.as_slice());
    let attributes = node.map_or_else(Vec::new, |_| model.attributes(id));
    let type_ = node.map_or(9, |n| n.kind);
    if let Some(node) = node.filter(|node| node.kind == 7) {
        match slot {
            PI_START => {
                bstr(runtime, a[1], &node.name)?;
                return Ok(Output::Status(0));
            }
            slot if slot == PI_START + 1 => {
                bstr(runtime, a[1], &node.value)?;
                return Ok(Output::Status(0));
            }
            slot if slot == PI_START + 2 || matches!(slot, 9 | 27 | 31) => {
                let value = if matches!(slot, 9 | 31) {
                    attribute_variant(a[1..5].try_into().unwrap())?
                } else {
                    text(a[1])
                };
                let serialized = serialize_instruction(&node.name, &value)?;
                let mut nodes = model.nodes.write().unwrap();
                nodes[id].value = value;
                nodes[id].serialized = Some(serialized);
                return Ok(Output::Status(0));
            }
            _ => {}
        }
    }
    if matches!(type_, 3 | 4 | 8) {
        if slot >= CHARACTER_START {
            return character_method(runtime, model, id, node.unwrap(), slot, a);
        }
        if matches!(slot, 9 | 27 | 31) {
            let value = if slot == 27 { text(a[1]) } else { attribute_variant(a[1..5].try_into().unwrap())? };
            update_character(model, id, type_, value)?;
            return Ok(Output::Status(0));
        }
    }
    if type_ == 2 && matches!(slot, 9 | 27 | 31 | 93) {
        let value = if slot == 27 {
            text(a[1])
        } else {
            attribute_variant(a[1..5].try_into().unwrap())?
        };
        let mut nodes = model.nodes.write().unwrap();
        nodes[id].value = value;
        nodes[id].attribute_changed = true;
        nodes[id].attribute_defaulted = false;
        return Ok(Output::Status(0));
    }
    if type_ == 1 && matches!(slot, 84 | 85) {
        let name = text(a[1]);
        let mut nodes = model.nodes.write().unwrap();
        let attribute = attributes.iter().copied().find(|&id| nodes[id].name == name);
        if slot == 85 {
            if let Some(attribute) = attribute {
                remove_attribute(model, &mut nodes, attribute)?;
            }
            return Ok(Output::Status(0));
        }
        let value = attribute_variant(a[2..6].try_into().unwrap())?;
        let attribute = match attribute {
            Some(attribute) => attribute,
            None => {
                let Kind::Node(detached, _) = detached_node(2, name, String::new())? else {
                    unreachable!()
                };
                let attribute = detached.nodes.write().unwrap().pop().unwrap();
                insert_attribute(model, &mut nodes, id, attribute)?
            }
        };
        nodes[attribute].value = value;
        nodes[attribute].attribute_changed = true;
        nodes[attribute].attribute_defaulted = false;
        return Ok(Output::Status(0));
    }
    let item_value = node
        .filter(|n| matches!(n.kind, 2 | 3 | 4 | 7 | 8))
        .map(|n| n.value.as_str());
    match slot {
        DOCTYPE_START if type_ == 10 => bstr(runtime, a[1], &node.unwrap().name)?,
        slot if type_ == 10 && matches!(slot.checked_sub(DOCTYPE_START), Some(1 | 2)) => {
            let kind = if slot == DOCTYPE_START + 1 { 6 } else { 12 };
            return Ok(Output::Object(a[1], Some(model.declaration_map(kind))));
        }
        slot if matches!(type_, 6 | 12) && slot >= DECLARATION_START => {
            let declaration = node.and_then(|node| node.declaration.as_ref()).ok_or(INVALID)?;
            return match slot - DECLARATION_START {
                0 => Ok(Output::Status(variant(runtime, a[1], declaration.public_id.as_deref())?)),
                1 => Ok(Output::Status(variant(runtime, a[1], declaration.system_id.as_deref())?)),
                2 if type_ == 6 => {
                    bstr(runtime, a[1], &declaration.notation)?;
                    Ok(Output::Status(0))
                }
                _ => Err(NOT_IMPL),
            };
        }
        7 | DOC_END | ELEMENT_END => {
            bstr(runtime, a[1], node.map_or("#document", |n| n.name.as_str()))?
        }
        27 if type_ == 1 => set_element_text(model, id, text(a[1]))?,
        31 if type_ == 1 => {
            let words: [u32; 4] = a[1..5].try_into().unwrap();
            let kind = model.data_type(id);
            let encoding = kind.as_deref().and_then(binary_value::Encoding::from_datatype);
            let value = if let Some(encoding) = encoding {
                match words[0] as u16 {
                    0x2011 => with_byte_array(words[2], |bytes| encoding.encode(bytes))?,
                    0x6011 if words[2] != 0 => {
                        let array = unsafe { (words[2] as *const u32).read_unaligned() };
                        with_byte_array(array, |bytes| encoding.encode(bytes))?
                    }
                    _ => {
                        let value = attribute_variant(words)?;
                        encoding.decode(&value)?;
                        value
                    }
                }
            } else {
                let input = automation_value::Value::read(words)?;
                let value = match (kind.as_deref(), input.kind) {
                    (Some("boolean"), 11) =>
                        if input.data as u16 == 0 { "0" } else { "1" }.into(),
                    (Some("fixed.14.4"), 6) => temporal_value::currency_text(input.data as i64),
                    (Some(kind), 7) => {
                        let date = temporal_value::DateType::from_datatype(kind).ok_or(0x8002_0005u32)?;
                        date.format(f64::from_bits(input.data))?
                    }
                    _ => attribute_variant(words)?,
                };
                if let Some(kind) = kind {
                    typed_scalar(&kind, &value)?;
                }
                value
            };
            set_element_text(model, id, value)?;
        }
        33 if type_ == 1 => set_element_type(model, id, text(a[1]))?,
        30 if type_ == 1 => return Ok(Output::Status(typed_element_value(runtime, model, id, a[1])?)),
        32 => return Ok(Output::Status(variant(runtime, a[1], model.data_type(id).as_deref())?)),
        8 | 30 | 92 => return Ok(Output::Status(variant(runtime, a[1], item_value)?)),
        10 => put(a[1], type_)?,
        11 => {
            let parent = node.and_then(|n| n.parent);
            return Ok(node_output(model, a[1], parent));
        }
        12 => return Ok(Output::Object(a[1], Some(Kind::Collection(
            model.clone(), CollectionItems::Children(id), 0,
        )))),
        13 => return Ok(node_output(model, a[1], children.first().copied())),
        14 => return Ok(node_output(model, a[1], children.last().copied())),
        15 | 16 => {
            let sibling = node.and_then(|n| n.parent).and_then(|parent| {
                let nodes = model.nodes.read().unwrap();
                let siblings = &nodes[parent].children;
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
                Output::Object(a[1], Some(Kind::Collection(model.clone(), CollectionItems::Attributes(id), 0)))
            } else {
                Output::Object(a[1], None)
            })
        }
        22 => boolean(a[1], !children.is_empty())?,
        24 => {
            let clone = Arc::new(model.clone_subtree(id, a[1] as u16 != 0));
            return Ok(node_output(&clone, a[2], Some(0)));
        }
        25 => bstr(
            runtime,
            a[1],
            match type_ {
                1 => "element",
                2 => "attribute",
                3 => "text",
                4 => "cdatasection",
                5 => "entityreference",
                6 => "entity",
                12 => "notation",
                7 => "processinginstruction",
                8 => "comment",
                10 => "documenttype",
                11 => "documentfragment",
                _ => "document",
            },
        )?,
        26 => {
            let value: String = if type_ == 6 {
                node.unwrap().value.clone()
            } else if let Some(value) = item_value {
                value.into()
            } else if node.is_some() {
                model.descendant_text(id)
            } else {
                String::new()
            };
            bstr(runtime, a[1], &value)?;
        }
        28 => boolean(a[1], !node.is_some_and(|node| node.attribute_defaulted))?,
        38 => boolean(a[1], true)?,
        34 => {
            bstr(runtime, a[1], &model.edited_xml(id))?;
        }
        36 | 37 => {
            let query = text(a[1]);
            let results = if node.is_some() {
                model.select(id, &query, &model.namespaces.read().unwrap())
            } else {
                vec![]
            };
            if runtime.trace {
                mead_rt::log!(format_args!(
                    "MSXML select {query:?} on node {id}: {} results",
                    results.len()
                ));
            }
            return Ok(if slot == 36 {
                collection(model, a[2], results)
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
                        let nodes = model.nodes.read().unwrap();
                        let n = &nodes[i];
                        n.kind == 1 && (name == "*" || name == n.name)
                    })
                    .collect()
            } else {
                vec![]
            };
            return Ok(collection(model, a[2], ids));
        }
        90 if type_ == 1 => normalize_element(model, id)?,
        83 | 86 => {
            let nodes = model.nodes.read().unwrap();
            let name = text(a[1]);
            let attr = attributes
                .iter()
                .copied()
                .find(|&id| nodes[id].name == name);
            if slot == 86 {
                return Ok(node_output(model, a[2], attr));
            }
            return Ok(Output::Status(variant(
                runtime,
                a[2],
                attr.map(|id| nodes[id].value.as_str()),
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

/// Extract a filename from the PE32 VARIANT passed to load or save.
fn variant_filename(value: &[u32]) -> Result<Option<u32>, u32> {
    let path = match value[0] as u16 {
        8 => value[2],
        0x4008 if value[2] != 0 => unsafe { (value[2] as *const u32).read_unaligned() },
        0x4008 => return Err(INVALID),
        _ => return Ok(None),
    };
    if path == 0 {
        return Err(INVALID);
    }
    Ok(Some(path))
}

unsafe fn save_document(source: &str, destination: &[u32]) -> u32 {
    match variant_filename(destination) {
        Ok(Some(path)) => unsafe {
            super::write_guest_file(path as *const u16, utf8_document(source).as_bytes())
        },
        Ok(None) => 1,
        Err(status) => status,
    }
}

const STREAM: u128 = UNKNOWN | 0x0c;
const PERSIST_STREAM: u128 = UNKNOWN | 0x109;
const PERSIST_STREAM_INIT: u128 = 0x13c72e2b00082dae_101b4e077fd52380;
const SEQUENTIAL_STREAM: u128 = 0x3d774400aa00e5ad_11ce2a1c0c733a30;

unsafe fn stream_method(object: u32, index: usize) -> u32 {
    let table = unsafe { (object as *const u32).read_unaligned() };
    unsafe { (table as *const u32).add(index).read_unaligned() }
}

const STREAM_FAILURE: u32 = 0x80004005;

fn with_source_interface<T>(
    unknown: u32,
    base: u32,
    interfaces: &[u128],
    mut call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
    operation: impl FnOnce(u32, &mut dyn FnMut(u32, &[u32]) -> std::io::Result<u32>) -> Result<T, u32>,
) -> Result<Option<T>, u32> {
    if unknown == 0 {
        return Err(INVALID);
    }
    let query = unsafe { stream_method(unknown, 0) };
    for &iid in interfaces {
        put(base, iid)?;
        put(base + 16, 0u32)?;
        let status = call(query, &[unknown, base, base + 16]).map_err(|_| STREAM_FAILURE)?;
        if status == 0x8000_4002 { // E_NOINTERFACE
            continue;
        }
        if status != 0 {
            return Err(status);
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
        return Ok(Some(value));
    }
    Ok(None)
}

fn with_stream<T>(
    unknown: u32,
    base: u32,
    call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
    operation: impl FnOnce(u32, &mut dyn FnMut(u32, &[u32]) -> std::io::Result<u32>) -> Result<T, u32>,
) -> Result<T, u32> {
    with_source_interface(unknown, base, &[STREAM, SEQUENTIAL_STREAM], call, operation)?
        .ok_or(INVALID)
}

fn read_dom_source(
    unknown: u32,
    call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
    free: impl FnOnce(u32),
) -> Result<Option<String>, u32> {
    let scratch = ExecutableMapping::allocate_x86(24, 0).map_err(|_| 0x8007000eu32)?;
    let base = scratch.base() as u32;
    with_source_interface(unknown, base, &[DOCUMENT], call, |document, call| {
        let get_xml = unsafe { stream_method(document, 34) };
        let output = base + 20;
        put(output, 0u32)?;
        let status = call(get_xml, &[document, output]).map_err(|_| STREAM_FAILURE);
        let xml = unsafe { (output as *const u32).read_unaligned() };
        let result = status.and_then(|status| {
            if (status as i32) < 0 {
                return Err(status);
            }
            if xml == 0 {
                return Ok(String::new());
            }
            let header = xml.checked_sub(4).ok_or(INVALID)?;
            let bytes = unsafe { (header as *const u32).read_unaligned() };
            if bytes % 2 != 0 || xml.checked_add(bytes).is_none() || xml % 2 != 0 {
                return Err(INVALID);
            }
            let units = unsafe { std::slice::from_raw_parts(xml as *const u16, bytes as usize / 2) };
            String::from_utf16(units).map_err(|_| INVALID)
        });
        if xml != 0 {
            free(xml);
        }
        result
    })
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
) -> Result<Option<Result<String, String>>, u32> {
    const CHUNK: u32 = 4096;
    let scratch = ExecutableMapping::allocate_x86(32 + CHUNK as usize, 0)
        .map_err(|_| 0x8007000eu32)?;
    let base = scratch.base() as u32;
    let bytes = with_source_interface(unknown, base, &[STREAM, SEQUENTIAL_STREAM], call, |stream, call| {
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
    Ok(bytes.map(|bytes| decode_xml(&bytes)))
}

fn read_persisted_source(
    unknown: u32,
    stream: u32,
    mut call: impl FnMut(u32, &[u32]) -> std::io::Result<u32>,
) -> Result<Option<Result<String, String>>, u32> {
    let scratch = ExecutableMapping::allocate_x86(20, 0).map_err(|_| 0x8007000eu32)?;
    let saved = with_source_interface(
        unknown, scratch.base() as u32, &[PERSIST_STREAM, PERSIST_STREAM_INIT], &mut call,
        |source, call| {
            let save = unsafe { stream_method(source, 6) };
            let status = call(save, &[source, stream, 0]).map_err(|_| STREAM_FAILURE)?;
            if (status as i32) < 0 { Err(status) } else { Ok(()) }
        },
    )?;
    if saved.is_none() {
        return Ok(None);
    }
    let seek = unsafe { stream_method(stream, 5) };
    let status = call(seek, &[stream, 0, 0, 0, 0]).map_err(|_| STREAM_FAILURE)?;
    if (status as i32) < 0 {
        return Err(status);
    }
    read_stream(stream, call)?.map(Some).ok_or(STREAM_FAILURE)
}

fn external_xml_source(runtime: &Arc<Runtime>, unknown: u32) -> Result<Result<String, String>, u32> {
    let call = |method, args: &[u32]| runtime.call_guest(method, args);
    let free = |xml| super::free_bstr(&runtime.allocations, xml);
    if let Some(xml) = read_dom_source(unknown, call, free)? {
        return Ok(Ok(xml));
    }
    if let Some(xml) = read_stream(unknown, call)? {
        return Ok(xml);
    }

    let stream = unsafe { super::lock_bytes::create_memory_stream(runtime, 0, 0) };
    if stream == 0 {
        return Err(0x8007000e);
    }
    let result = read_persisted_source(unknown, stream, call);
    unsafe { super::lock_bytes::call_stream(runtime, 2, &[stream]) };
    result?.ok_or(INVALID)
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
    with_byte_array(address, decode_xml)
}

fn with_byte_array<T>(address: u32, read: impl FnOnce(&[u8]) -> T) -> Result<T, u32> {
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
    Ok(read(bytes))
}

fn invoke(
    runtime: &Runtime, kind: &mut Kind, slot: usize, a: &[u32],
    object_source: Option<Result<String, String>>,
) -> Result<Output, u32> {
    match kind {
        Kind::Document {
            model,
            settings,
            error,
            url,
        } => match slot {
            24 => {
                let clone = Kind::Document {
                    model: Arc::new(model.clone_subtree(0, a[1] as u16 != 0)),
                    settings: Settings { max_xml_size: 0, ..settings.clone() },
                    error: ParseError::default(),
                    url: String::new(),
                };
                return Ok(Output::Object(a[2], Some(clone)));
            }
            23 => return Ok(Output::Object(a[1], None)),
            43 => {
                let nodes = model.nodes.read().unwrap();
                let declaration = nodes.first().and_then(|root| root.children.iter().copied()
                    .find(|&id| nodes[id].kind == 10));
                return Ok(node_output(model, a[1], declaration));
            }
            44 => return Ok(Output::Object(a[1], Some(Kind::Implementation))),
            45 => return Ok(node_output(model, a[1], document_root(model))),
            52 => {
                put(a[3], 0u32)?;
                return Ok(Output::Object(a[3], Some(processing_instruction(text(a[1]), text(a[2]))?)));
            }
            49..=51 => {
                put(a[2], 0u32)?;
                let kind = match slot { 49 => 3, 50 => 8, 51 => 4, _ => unreachable!() };
                return Ok(Output::Object(a[2], Some(character_node(kind, text(a[1]))?)));
            }
            47 | 48 | 53 | 54 | 56 => {
                let (kind, name, namespace, output) = match slot {
                    47 => (Ok(1), a[1], 0, a[2]),
                    48 => (Ok(11), 0, 0, a[1]),
                    53 => (Ok(2), a[1], 0, a[2]),
                    54 => (Ok(5), a[1], 0, a[2]),
                    56 => (creation_type(a[1] as u16, a[3]), a[5], a[6], a[7]),
                    _ => unreachable!(),
                };
                if output == 0 {
                    return Err(INVALID);
                }
                put(output, 0u32)?;
                let node = detached_node(kind?, text(name), text(namespace))?;
                return Ok(Output::Object(output, Some(node)));
            }
            57 => {
                if a[2] == 0 {
                    return Err(INVALID);
                }
                return Ok(node_output(model, a[2], model.find_xml_id(&text(a[1]))));
            }
            58 | 65 => {
                let result_address = if slot == 65 { a[2] } else { a[5] };
                if result_address != 0 {
                    boolean(result_address, false)?;
                }
                let (source, location) = if slot == 65 {
                    (Ok(text(a[1])), String::new())
                } else if let Some(source) = object_source {
                    (source, String::new())
                } else if let Some(filename) = variant_filename(&a[1..5])? {
                    let path = text(filename);
                    (parse_file(&path), path)
                } else if a[1] & 0xffff == 0x2011 {
                    // VT_ARRAY | VT_UI1
                    (decode_byte_array(a[3])?, String::new())
                } else {
                    if runtime.trace {
                        mead_rt::log!(format_args!(
                            "IXMLDOMDocument::load unsupported VARIANT type {:#x}",
                            a[1] & 0xffff
                        ));
                    }
                    return Err(INVALID);
                };
                match source
                    .map_err(|reason| ParseError {
                        code: XML_PARSE_ERROR,
                        reason,
                        ..ParseError::default()
                    })
                    .and_then(|source| {
                        let limit = settings.max_xml_size as usize * 1024;
                        if limit != 0 && source.encode_utf16().take(limit + 1).count() > limit {
                            return Err(ParseError {
                                code: 0x8000_4004, // E_ABORT
                                reason: "Maximum XML size exceeded".into(),
                                ..ParseError::default()
                            });
                        }
                        let parsed = parse_document(
                            source, settings.whitespace, settings.prohibit_dtd, settings.max_element_depth,
                        )?;
                        if settings.version6 && settings.validate && doctype_span(&parsed.source).is_some() {
                            if let Ok(error) = validate_model(&parsed, None) {
                                if error.code != 0 {
                                    return Err(error);
                                }
                            }
                        }
                        Ok(parsed)
                    })
                {
                    Ok(mut parsed) => {
                        parsed.namespaces = model.namespaces.clone();
                        *model = Arc::new(parsed);
                        *error = ParseError::default();
                        *url = location;
                        if result_address != 0 {
                            boolean(result_address, true)?;
                        }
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
            59 => {
                if a[1] == 0 {
                    return Err(INVALID);
                }
                // The synchronous loader has no pending work, even on an empty document.
                const READYSTATE_COMPLETE: u32 = 4;
                put(a[1], READYSTATE_COMPLETE)?;
            }
            60 => return Ok(Output::Object(a[1], Some(Kind::Error(error.clone())))),
            61 => bstr(runtime, a[1], url)?,
            62 => boolean(a[1], settings.asynchronous)?,
            63 => settings.asynchronous = a[1] as u16 != 0,
            64 => {
                // Loads complete synchronously in this backend. With no load
                // pending, abort leaves the current document and error intact.
            }
            67 => boolean(a[1], settings.validate)?,
            68 => settings.validate = a[1] as u16 != 0,
            69 => boolean(a[1], settings.external)?,
            70 => settings.external = a[1] as u16 != 0,
            71 => boolean(a[1], settings.whitespace)?,
            72 => settings.whitespace = a[1] as u16 != 0,
            77 => {
                // There is no attached schema collection until schema assignment is supported.
                const VT_NULL: u32 = 1;
                put(a[1], [VT_NULL, 0, 0, 0])?;
                return Ok(Output::Status(1));
            }
            78 => {
                // Empty variants and null interface pointers detach a schema collection.
                let kind = a[1] as u16;
                match kind {
                    0 | 1 => {}
                    9 | 13 if a[3] == 0 => {}
                    9 | 13 => return Err(NOT_IMPL),
                    _ => return Err(0x8000_4005),
                }
            }
            80 if text(a[1]) == "MaxXMLSize" => {
                let value = automation_value::Value::read(a[2..6].try_into().unwrap())?.long()?;
                if value > (1 << 22) - 1 {
                    return Err(INVALID);
                }
                settings.max_xml_size = value;
            }
            80 if text(a[1]) == "MaxElementDepth" => {
                let value = automation_value::Value::read(a[2..6].try_into().unwrap())?;
                let depth = value.long()? as i32;
                if depth < 0 {
                    return Err(INVALID);
                }
                settings.max_element_depth = depth as u32;
            }
            80 if text(a[1]).eq_ignore_ascii_case("ProhibitDTD") => {
                let value = automation_value::Value::read(a[2..6].try_into().unwrap())?;
                settings.prohibit_dtd = value.boolean()? != 0;
            }
            80 => {
                let name = text(a[1]);
                let argument = automation_value::Value::read(a[2..6].try_into().unwrap())?;
                if name.eq_ignore_ascii_case("ValidateOnParse") {
                    if !settings.version6 {
                        return Err(0x8000_4005);
                    }
                    settings.validate = argument.boolean()? != 0;
                } else if name.eq_ignore_ascii_case("SelectionLanguage") {
                    let value = argument.string()?;
                    let language = ["XPath", "XSLPattern"].into_iter()
                        .find(|language| value.eq_ignore_ascii_case(language))
                        .ok_or(0x8000_4005u32)?;
                    settings.selection_language = Some(language.into());
                } else if name == "SelectionNamespaces" && argument.kind == 8 {
                    let value = argument.string()?;
                    let xml = format!("<context {value}/>");
                    let doc = roxmltree::Document::parse(&xml).map_err(|_| INVALID)?;
                    let root = doc.root_element();
                    if root.range() != (0..xml.len()) || root.attributes().len() != 0 {
                        return Err(INVALID);
                    }
                    *model.namespaces.write().unwrap() = root.namespaces()
                        .filter_map(|ns| ns.name().map(|name| (name.into(), ns.uri().into())))
                        .collect();
                    settings.selection_namespaces = value;
                } else {
                    return Err(INVALID);
                }
            }
            81 => {
                let name = text(a[1]);
                if name.eq_ignore_ascii_case("ValidateOnParse") {
                    if !settings.version6 {
                        return Err(0x8000_4005);
                    }
                    let value = if settings.validate { 0xffff } else { 0 };
                    put(a[2], [11u32, 0, value, 0])?;
                    return Ok(Output::Status(0));
                }
                if name == "MaxXMLSize" {
                    put(a[2], [3u32, 0, settings.max_xml_size, 0])?;
                    return Ok(Output::Status(0));
                }
                if name == "MaxElementDepth" {
                    put(a[2], [3u32, 0, settings.max_element_depth, 0])?;
                    return Ok(Output::Status(0));
                }
                if name.eq_ignore_ascii_case("ProhibitDTD") {
                    let value = if settings.prohibit_dtd { 0xffff } else { 0 };
                    put(a[2], [11u32, 0, value, 0])?;
                    return Ok(Output::Status(0));
                }
                let value = match name.as_str() {
                    name if name.eq_ignore_ascii_case("SelectionLanguage") => settings
                        .selection_language
                        .as_deref()
                        .unwrap_or(if settings.version6 { "XPath" } else { "XSLPattern" }),
                    "SelectionNamespaces" => &settings.selection_namespaces,
                    _ => return Err(INVALID),
                };
                return Ok(Output::Status(variant(runtime, a[2], Some(value))?));
            }
            _ => return read_node(runtime, model, 0, slot, a),
        },
        Kind::Node(model, id) => return read_node(runtime, model, *id, slot, a),
        Kind::Collection(model, items, cursor) => {
            let (map, base, ids) = match items {
                CollectionItems::List(ids) => (false, ATTRIBUTE_END, ids.clone()),
                CollectionItems::Children(parent) => {
                    let nodes = model.nodes.read().unwrap();
                    let ids = nodes.get(*parent).map_or(&[][..], |node| node.children.as_slice());
                    (false, ATTRIBUTE_END, Arc::from(ids))
                }
                CollectionItems::Attributes(element) => (true, LIST_END, Arc::from(model.attributes(*element))),
                CollectionItems::DeclarationMap(ids) => (true, LIST_END, ids.clone()),
            };
            let slot = slot.checked_sub(base).ok_or(NOT_IMPL)?;
            match (map, slot) {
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
                    let enumerator = Kind::Enumerator(model.clone(), ids, 0);
                    return Ok(Output::Object(a[1], Some(enumerator)));
                }
                (true, 0 | 2 | 5 | 6) => {
                    let name = text(a[1]);
                    let qualified = matches!(slot, 5 | 6);
                    let uri = qualified.then(|| text(a[2]));
                    let output = a[if qualified { 3 } else { 2 }];
                    put(output, 0u32)?;
                    let item = {
                        let nodes = model.nodes.read().unwrap();
                        ids.iter().copied().find(|&id| {
                            let node = &nodes[id];
                            match &uri {
                                Some(uri) => node.local == name && node.namespace == *uri,
                                None => node.name == name,
                            }
                        })
                    };
                    if matches!(slot, 2 | 6) && matches!(items, CollectionItems::DeclarationMap(_)) {
                        return Err(0x8000_4005);
                    }
                    if let Some(id) = item.filter(|_| matches!(slot, 2 | 6)) {
                        let mut nodes = model.nodes.write().unwrap();
                        remove_attribute(model, &mut nodes, id)?;
                        // Preserve iteration over the same next item when an earlier item is removed.
                        if ids[..(*cursor).min(ids.len())].contains(&id) {
                            *cursor -= 1;
                        }
                    }
                    return Ok(node_output(model, output, item));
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
            0 => put(a[1], error.code)?,
            1 => bstr(runtime, a[1], &error.url)?,
            2 => bstr(runtime, a[1], &error.reason)?,
            3 => match &error.source_line {
                Some(line) => bstr(runtime, a[1], line)?,
                None => put(a[1], 0u32)?,
            },
            4 => put(a[1], error.line)?,
            5 => put(a[1], error.column)?,
            6 => {
                put(a[1], error.file_position)?;
                return Ok(Output::Status(u32::from(error.code == 0)));
            }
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

fn attribute_offset(model: &Model, element: &Node) -> Result<usize, u32> {
    if model.structural_edits.load(Ordering::Relaxed) {
        return Ok(0);
    }
    let markup = model.node_xml(element);
    let end = opening_tag_end(markup).ok_or(INVALID)?;
    Ok(element.span.start + end - usize::from(markup[..end].ends_with('/')))
}

fn insert_attribute(
    model: &Model, nodes: &mut Vec<Node>, element: usize, mut attribute: Node,
) -> Result<usize, u32> {
    let offset = attribute_offset(model, &nodes[element])?;
    attribute.span = offset..offset;
    attribute.parent = Some(element);
    attribute.attribute_changed = true;
    attribute.attribute_defaulted = false;
    attribute.attribute_removed = false;
    let index = nodes.len();
    nodes.push(attribute);
    nodes[element].attributes.push(index);
    Ok(index)
}

fn set_attribute_node(
    runtime: &Runtime, objects: &mut HashMap<u32, Object>, target: u32, attribute: u32,
    output: u32, named_item: bool,
) -> Result<u32, u32> {
    if output != 0 {
        put(output, 0u32)?;
    }
    if attribute == 0 {
        return Err(INVALID);
    }
    const FAIL: u32 = 0x8000_4005;
    let target = objects.get(&target).ok_or(POINTER)?;
    let owner = target.owner;
    let (model, element) = match &target.kind {
        Kind::Node(model, element) if !named_item => (model.clone(), *element),
        Kind::Collection(model, CollectionItems::Attributes(element), _) if named_item => {
            (model.clone(), *element)
        }
        _ => return Err(INVALID),
    };
    let Kind::Node(source, index) = &objects.get(&attribute).ok_or(FAIL)?.kind else {
        return Err(FAIL);
    };
    let (source, index) = (source.clone(), *index);
    let incoming = source.nodes.read().unwrap()[index].clone();
    if incoming.kind != 2 || incoming.parent.is_some() {
        return Err(FAIL);
    }
    let replaced = {
        let nodes = model.nodes.read().unwrap();
        let element = &nodes[element];
        if element.kind != 1 {
            return Err(INVALID);
        }
        attribute_offset(&model, element)?;
        element.attributes.iter().copied().find(|&id| {
            !nodes[id].attribute_removed && nodes[id].name == incoming.name
        })
    };
    let replaced_output = if output != 0 && !named_item {
        replaced.map(|id| object(runtime, objects, Kind::Node(model.clone(), id), owner)).transpose()?
    } else {
        None
    };
    let insertion = {
        let mut nodes = model.nodes.write().unwrap();
        let index = insert_attribute(&model, &mut nodes, element, incoming)?;
        if let Some(replaced) = replaced {
            detach_attribute(&mut nodes[replaced]);
        }
        index
    };
    // Every extant wrapper for the detached node now refers to the attached node.
    let mut previous_owners = Vec::new();
    for wrapper in objects.values_mut() {
        if let Kind::Node(node_model, node) = &wrapper.kind {
            if *node == index && Arc::ptr_eq(node_model, &source) {
                wrapper.kind = Kind::Node(model.clone(), insertion);
                if wrapper.owner != owner {
                    previous_owners.push(wrapper.owner);
                    wrapper.owner = owner;
                }
            }
        }
    }
    if let Some(owner) = owner {
        objects.get_mut(&owner).unwrap().refs += previous_owners.len() as u32;
    }
    for previous_owner in previous_owners.into_iter().flatten() {
        release(objects, previous_owner);
    }
    if output != 0 {
        if named_item {
            objects.get_mut(&attribute).unwrap().refs += 1;
            put(output, attribute)?;
        } else if let Some(previous) = replaced_output {
            put(output, previous)?;
        }
    }
    Ok(0)
}

fn document_root(model: &Model) -> Option<usize> {
    let nodes = model.nodes.read().unwrap();
    nodes.first()?.children.iter().copied().find(|&id| nodes[id].kind == 1)
}

fn collect_dtd_ids<'a>(
    nodes: &'a [Node], root: usize, skip: Option<usize>, types: &dtd::AttributeTypes,
) -> std::collections::HashSet<&'a str> {
    let mut ids = std::collections::HashSet::new();
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        if Some(id) == skip {
            continue;
        }
        let node = &nodes[id];
        if let Some(attributes) = types.get(&node.name) {
            for &id in &node.attributes {
                let attribute = &nodes[id];
                if Some(id) != skip && !attribute.attribute_removed
                    && attributes.get(&attribute.name) == Some(&true)
                {
                    let value = attribute.value.trim_matches(' ');
                    if dtd::is_xml_name(value) {
                        ids.insert(value);
                    }
                }
            }
        }
        pending.extend(node.children.iter().copied());
    }
    ids
}

fn validate_dom(
    runtime: &Runtime, objects: &mut HashMap<u32, Object>, document: u32,
    node: Option<u32>, output: u32,
) -> Result<u32, u32> {
    if output != 0 {
        put(output, 0u32)?;
    }
    let Kind::Document { model, settings, .. } = &objects.get(&document).ok_or(POINTER)?.kind else {
        return Err(INVALID);
    };
    let target = if let Some(node) = node {
        if !settings.version6 || node == 0 || output == 0 {
            return Err(INVALID);
        }
        let failure = 0x8000_4005;
        let source = objects.get(&node).ok_or(failure)?;
        let Kind::Node(source_model, id) = &source.kind else {
            return Err(failure);
        };
        if source.owner != Some(document)
            || !matches!(source_model.nodes.read().unwrap()[*id].kind, 1 | 2)
            || document_root(model).is_none()
        {
            return Err(failure);
        }
        Some((source_model.as_ref(), *id))
    } else {
        None
    };
    let error = validate_model(model, target)?;
    let status = u32::from(error.code != 0);
    if output != 0 {
        put(output, object(runtime, objects, Kind::Error(error), None)?)?;
    }
    Ok(status)
}

fn validate_model(model: &Model, target: Option<(&Model, usize)>) -> Result<ParseError, u32> {
    let focus = match target {
        None => Some(0),
        Some((tree, index)) if std::ptr::eq(model, tree) && tree.nodes.read().unwrap()[index].kind == 1 => Some(index),
        _ => None,
    };
    let focus = focus.filter(|&focus| model.structural_edits.load(Ordering::Relaxed)
        && doctype_span(&model.source).is_some_and(|(span, _)| {
            let doctype = &model.source[span];
            !doctype.contains('%') && !doctype.split('[').next().unwrap_or(doctype)
                .split_ascii_whitespace().any(|word| matches!(word, "SYSTEM" | "PUBLIC"))
        })
        && model.descendants(focus).any(|index| model.nodes.read().unwrap()[index].kind == 5));
    if let Some(focus) = focus {
        // Reparse the current tree in its namespace context. The serialized
        // start tag identifies the same element after replacement nodes are added.
        let (xml, offset) = model.render_tree(&model.nodes.read().unwrap(), 0, Some(focus));
        if let Some(offset) = offset {
            return match parse_document(xml, true, false, 0) {
                Ok(expanded) if target.is_none() => validate_model(&expanded, None),
                Ok(expanded) => {
                    let expanded_focus = expanded.nodes.read().unwrap().iter()
                        .position(|node| node.kind == 1 && node.span.start == offset)
                        .ok_or(NOT_IMPL)?;
                    validate_model(&expanded, Some((&expanded, expanded_focus)))
                }
                Err(error) => Ok(error),
            };
        }
    }

    let root = document_root(model);
    let doctype = doctype_span(&model.source);
    let (code, reason) = match (root, doctype) {
        (None, _) => (0xc00c_e223, "The document does not contain a root element.".into()),
        (Some(_), None) => (0xc00c_e224, "The document has no DTD or schema.".into()),
        (Some(root), Some((_, name))) if target.is_none()
            && model.nodes.read().unwrap()[root].name != name =>
            (0xc00c_e013, "The root element does not match the document type.".into()),
        (Some(root), Some((span, _))) => {
            let (tree, focus) = target.unwrap_or((model, root));
            let doctype = &model.source[span];
            let constraints = dtd::attribute_constraints(doctype);
            let models = dtd::element_models(doctype);
            let header = doctype.split('[').next().unwrap_or(doctype);
            let complete_declarations = !doctype.contains('%')
                && !header.split_ascii_whitespace().any(|word| matches!(word, "SYSTEM" | "PUBLIC"));
            let nodes = tree.nodes.read().unwrap();
            let notation_exists = |name: &str| {
                model.dtd_declarations.iter().any(|item| item.kind == 12 && item.name == name)
            };
            let unparsed_entity_exists = |name: &str| {
                model.entity_declaration(name).is_some_and(|entity| notation_exists(&entity.notation))
            };
            let attribute = (nodes[focus].kind == 2).then_some(&nodes[focus]);
            let mut pending = if let Some(attr) = attribute {
                attr.parent.into_iter().collect::<Vec<_>>()
            } else {
                vec![focus]
            };
            let mut violation = None;
            let mut undeclared = None;
            let mut undeclared_attribute = None;
            let same_tree = std::ptr::eq(tree, model);
            let document_nodes = (!same_tree).then(|| model.nodes.read().unwrap());
            let mut fully_checked = complete_declarations;
            let mut ids = if complete_declarations {
                collect_dtd_ids(
                    document_nodes.as_deref().unwrap_or(&nodes), root,
                    same_tree.then_some(focus), &model.dtd_attributes,
                ).into_iter().map(str::to_owned).collect()
            } else {
                std::collections::HashSet::new()
            };
            let mut references = Vec::new();
            while let Some(id) = pending.pop() {
                let element = &nodes[id];
                if element.kind != 1 {
                    continue;
                }
                if attribute.is_none() {
                    if element.children.iter().any(|&id| nodes[id].kind == 5) {
                        fully_checked = false;
                    }
                    match models.get(element.name.as_str()).copied() {
                        Some("EMPTY") if !element.children.is_empty() => {
                            let child = &nodes[element.children[0]];
                            let code = if child.kind == 1 { 0xc00c_e014 } else { 0xc00c_e018 };
                            violation = Some((code, format!("Element '{}' must be empty.", element.name)));
                            break;
                        }
                        Some(declaration) if declaration.starts_with('(') => {
                            let children: Vec<_> = element.children.iter().map(|&id| &nodes[id]).collect();
                            if let Some(code) = dtd::element_content_error(declaration, &children) {
                                violation = Some((code, format!("Invalid content in element '{}'.", element.name)));
                                break;
                            }
                        }
                        None if complete_declarations => {
                            undeclared.get_or_insert(element.name.as_str());
                        }
                        _ => {}
                    }
                    fully_checked &= models.get(element.name.as_str())
                        .is_some_and(|declaration| dtd::supports_element_model(declaration));
                }
                let attributes = constraints.get(element.name.as_str()).map_or(&[][..], Vec::as_slice);
                if complete_declarations
                    && attributes.iter().filter(|(_, constraint)| constraint.kind == "ID").count() > 1
                {
                    violation = Some((0xc00c_e017, format!("Element '{}' declares more than one ID attribute.", element.name)));
                    break;
                }
                if complete_declarations
                    && attributes.iter().filter(|(_, constraint)| constraint.kind == "NOTATION").count() > 1
                {
                    violation = Some((0xc00c_e017, format!("Element '{}' declares more than one NOTATION attribute.", element.name)));
                    break;
                }
                if let Some(attr) = attribute {
                    if complete_declarations && !attributes.iter().any(|(name, _)| *name == attr.name) {
                        undeclared_attribute = Some(attr.name.clone());
                    }
                } else if complete_declarations && undeclared_attribute.is_none() {
                    let names = element.attributes.iter().map(|&id| &nodes[id])
                        .filter(|attr| !attr.attribute_removed).map(|attr| attr.name.clone())
                        .chain(element.lexical_namespaces.iter().map(|(prefix, _)| {
                            if prefix.is_empty() { "xmlns".into() } else { format!("xmlns:{prefix}") }
                        }));
                    undeclared_attribute = names.into_iter()
                        .find(|name| !attributes.iter().any(|(declared, _)| *declared == name));
                }
                violation = {
                    attributes.iter().find_map(|(name, constraint)| {
                        if attribute.is_some_and(|attr| *name != attr.name) {
                            return None;
                        }
                        let identity = matches!(constraint.kind, "ID" | "IDREF" | "IDREFS");
                        fully_checked &= constraint.cdata || identity
                            || matches!(constraint.kind, "NMTOKEN" | "NMTOKENS")
                            || constraint.enumeration.is_some()
                            || matches!(constraint.kind, "ENTITY" | "ENTITIES");
                        if constraint.kind == "NOTATION" && complete_declarations
                            && (models.get(element.name.as_str()) == Some(&"EMPTY")
                                || !constraint.enumeration.is_some_and(|values| {
                                    values.split('|').all(|value| notation_exists(value.trim()))
                                }))
                        {
                            return Some((0xc00c_e017, format!("Attribute '{name}' has an invalid NOTATION declaration.")));
                        }
                        let actual = element.attributes.iter().map(|&id| &nodes[id])
                            .find(|attr| !attr.attribute_removed && attr.name == *name)
                            .map(|attr| attr.value.as_str())
                            .or_else(|| element.lexical_namespaces.iter().find_map(|(prefix, value)| {
                                let matches = if prefix.is_empty() { *name == "xmlns" }
                                    else { name.strip_prefix("xmlns:") == Some(prefix.as_str()) };
                                matches.then_some(value.as_str())
                            }));
                        let mut default = None;
                        if actual.is_none() {
                            if constraint.required {
                                return Some((0xc00c_e020, format!("Required attribute '{name}' is missing.")));
                            }
                            if let Some(literal) = constraint.default {
                                default = dtd::decode_attribute_default(doctype, literal);
                                fully_checked &= default.is_some();
                            }
                        } else if let (Some(literal), Some(actual)) = (constraint.fixed, actual) {
                            match dtd::matches_fixed_attribute(doctype, literal, constraint.cdata, actual) {
                                Some(false) => return Some((0xc00c_e016, format!("Attribute '{name}' differs from its fixed value."))),
                                None => fully_checked = false,
                                Some(true) => {}
                            }
                        }
                        let actual = if constraint.kind == "ID" {
                            if constraint.default.is_some() {
                                return Some((0xc00c_e017, format!("ID attribute '{name}' has an invalid default.")));
                            }
                            actual?
                        } else {
                            actual.or(default.as_deref())?
                        };
                        if let Some(values) = constraint.enumeration {
                            let token = actual.trim_matches(' ');
                            if !values.split('|').any(|value| value.trim_matches(|c: char| c.is_ascii_whitespace()) == token) {
                                return Some((0xc00c_e017, format!("Attribute '{name}' has an invalid value.")));
                            }
                        }
                        let token = actual.trim_matches(' ');
                        let tokens = || token.split(' ').filter(|part| !part.is_empty());
                        let valid = match constraint.kind {
                            "ID" | "IDREF" => dtd::is_xml_name(token),
                            "IDREFS" => !token.is_empty() && tokens().all(dtd::is_xml_name),
                            "ENTITY" => dtd::is_xml_name(token)
                                && (!complete_declarations || unparsed_entity_exists(token)),
                            "ENTITIES" => !token.is_empty() && tokens().all(|name| {
                                dtd::is_xml_name(name)
                                    && (!complete_declarations || unparsed_entity_exists(name))
                            }),
                            "NMTOKEN" => dtd::is_xml_nmtoken(token),
                            "NMTOKENS" => !token.is_empty() && tokens().all(dtd::is_xml_nmtoken),
                            _ => true,
                        };
                        if !valid {
                            return Some((0xc00c_e017, format!("Attribute '{name}' has an invalid value.")));
                        }
                        match constraint.kind {
                            "ID" if !ids.insert(token.to_owned()) => {
                                return Some((0xc00c_e200, format!("Duplicate ID '{token}'.")));
                            }
                            "IDREF" | "IDREFS" => {
                                references.extend(tokens().map(str::to_owned));
                            }
                            _ => {}
                        }
                        None
                    })
                };
                if violation.is_some() {
                    break;
                }
                if attribute.is_none() {
                    pending.extend(element.children.iter().rev().copied());
                }
            }
            if violation.is_none() && complete_declarations {
                if let Some(reference) = references.into_iter().find(|reference| !ids.contains(reference)) {
                    violation = Some((0xc00c_e00e, format!("ID reference '{reference}' has no matching element.")));
                }
            }
            if let Some(name) = undeclared.filter(|_| violation.is_none()) {
                violation = Some((0xc00c_e00d, format!("Element '{name}' is not declared in the DTD.")));
            }
            if let Some(name) = undeclared_attribute.filter(|_| violation.is_none()) {
                violation = Some((0xc00c_e015, format!("Attribute '{name}' is not declared in the DTD.")));
            }
            match violation {
                Some(error) => error,
                None if fully_checked => (0, String::new()),
                None => return Err(NOT_IMPL),
            }
        }
    };
    Ok(ParseError { code, reason, ..ParseError::default() })
}

fn set_document_element(
    runtime: &Runtime, objects: &mut HashMap<u32, Object>, document: u32, element: u32,
) -> Result<u32, u32> {
    let Kind::Document { model, .. } = &objects.get(&document).ok_or(POINTER)?.kind else {
        return Err(INVALID);
    };
    let Kind::Node(element_model, id) = &objects.get(&element).ok_or(INVALID)?.kind else {
        return Err(INVALID);
    };
    if element_model.nodes.read().unwrap()[*id].kind != 1 {
        return Err(INVALID);
    }
    let root = document_root(model);
    let Some(root) = root else {
        return insert_child(objects, document, element, 0, 0, false);
    };
    let reference = object(runtime, objects, Kind::Node(model.clone(), root), Some(document))?;
    let status = insert_child(objects, document, element, reference, 0, true);
    release(objects, reference);
    status
}

fn normalize_element(model: &Model, id: usize) -> Result<(), u32> {
    let mut nodes = model.nodes.write().unwrap();
    let mut pending = vec![id];
    let mut changed = false;
    while let Some(parent) = pending.pop() {
        let children = nodes[parent].children.clone();
        let mut previous: Option<usize> = None;
        let mut retained = Vec::with_capacity(children.len());
        for child in children {
            if nodes[child].kind != 3 {
                previous = None;
                if nodes[child].kind == 1 {
                    pending.push(child);
                }
                retained.push(child);
                continue;
            }
            if !nodes[child].value.is_empty() {
                if let Some(previous) = previous {
                    let joined = format!("{}{}", nodes[previous].value, nodes[child].value);
                    nodes[previous].serialized = Some(serialize_character(3, &joined)?);
                    nodes[previous].value = joined;
                } else {
                    previous = Some(child);
                    retained.push(child);
                    continue;
                }
            }
            nodes[child].parent = None;
            nodes[child].inserted_character = false;
            changed = true;
        }
        nodes[parent].children = retained;
    }
    if changed {
        model.structural_edits.store(true, Ordering::Relaxed);
    }
    Ok(())
}

fn insert_child(
    objects: &mut HashMap<u32, Object>, parent: u32, child: u32, reference: u32, output: u32, replace: bool,
) -> Result<u32, u32> {
    if output != 0 {
        put(output, 0u32)?;
    }
    let target = objects.get(&parent).ok_or(POINTER)?;
    let (destination, parent_id, owner) = match &target.kind {
        Kind::Document { model, .. } => (model.clone(), 0, Some(parent)),
        Kind::Node(model, index) => (model.clone(), *index, target.owner),
        _ => return Err(INVALID),
    };
    let Kind::Node(source, child_id) = &objects.get(&child).ok_or(INVALID)?.kind else {
        return Err(INVALID);
    };
    let (source, child_id) = (source.clone(), *child_id);
    if replace && reference == 0 {
        return Err(INVALID);
    }
    let before = if reference == 0 {
        None
    } else {
        let Kind::Node(reference, index) = &objects.get(&reference).ok_or(INVALID)?.kind else {
            return Err(INVALID);
        };
        if !Arc::ptr_eq(reference, &destination) {
            return Err(INVALID);
        }
        Some(*index)
    };
    let same_model = Arc::ptr_eq(&destination, &source);
    let (incoming, incoming_kinds) = {
        let nodes = source.nodes.read().unwrap();
        let node = &nodes[child_id];
        let incoming = if node.kind == 11 { node.children.clone() } else { vec![child_id] };
        let kinds = incoming.iter().map(|&id| nodes[id].kind).collect::<Vec<_>>();
        (incoming, kinds)
    };
    {
        let nodes = destination.nodes.read().unwrap();
        let parent_kind = nodes.get(parent_id).map_or(9, |node| node.kind);
        if !matches!(parent_kind, 1 | 9 | 11) || incoming_kinds.iter().any(|kind| {
            !matches!(kind, 1 | 3..=5 | 7 | 8)
                || (parent_kind == 9 && !matches!(kind, 1 | 7 | 8))
        }) {
            return Err(INVALID);
        }
        if let Some(before) = before {
            if replace && nodes.get(before).is_some_and(|node| node.kind == 10) {
                return Err(0x8000_4005);
            }
            if !nodes.get(parent_id).is_some_and(|node| node.children.contains(&before)) {
                return Err(INVALID);
            }
        }
        if same_model {
            let mut current = Some(parent_id);
            while let Some(index) = current {
                if index == child_id || incoming.contains(&index) {
                    return Err(INVALID);
                }
                current = nodes.get(index).and_then(|node| node.parent);
            }
        }
        if parent_kind == 9 {
            let existing_roots = nodes.get(parent_id).map_or(0, |node| {
                node.children.iter().filter(|&&id| {
                    nodes[id].kind == 1
                        && (!same_model || !incoming.contains(&id))
                        && (!replace || before != Some(id))
                }).count()
            });
            if existing_roots + incoming_kinds.iter().filter(|&&kind| kind == 1).count() > 1 {
                return Err(INVALID);
            }
        }
    }
    let noop = same_model && before == Some(child_id);
    if !noop && (!incoming.is_empty() || replace) {
        let insertions = if same_model {
            let mut nodes = destination.nodes.write().unwrap();
            for &id in &incoming {
                if let Some(old_parent) = nodes[id].parent {
                    nodes[old_parent].children.retain(|&child| child != id);
                }
            }
            incoming
        } else {
            let mut original = source.nodes.write().unwrap();
            let mut nodes = destination.nodes.write().unwrap();
            if nodes.is_empty() {
                nodes.push(Node { name: "#document".into(), kind: 9, ..Node::default() });
            }
            for &id in &incoming {
                if let Some(old_parent) = original[id].parent.take() {
                    original[old_parent].children.retain(|&child| child != id);
                    source.structural_edits.store(true, Ordering::Relaxed);
                }
            }
            let mut moved = HashMap::new();
            let mut pending = incoming.iter().rev().map(|&id| (id, None)).collect::<Vec<_>>();
            while let Some((index, parent)) = pending.pop() {
                let mut node = original[index].clone();
                let next = nodes.len();
                moved.insert(index, next);
                node.parent = parent.map(|(id, _): (usize, bool)| id);
                if let Some((id, attribute)) = parent {
                    if attribute { nodes[id].attributes.push(next); } else { nodes[id].children.push(next); }
                }
                pending.extend(node.children.iter().rev().map(|&child| (child, Some((next, false)))));
                pending.extend(node.attributes.iter().rev().filter(|&&id| !original[id].attribute_removed)
                    .map(|&attribute| (attribute, Some((next, true)))));
                if !matches!(node.kind, 1 | 2 | 9 | 11) {
                    node.serialized = Some(source.node_xml(&node).to_owned());
                }
                node.span = 0..0;
                node.inserted_character = false;
                node.children.clear();
                node.attributes.clear();
                nodes.push(node);
            }
            drop(nodes);
            drop(original);
            move_node_wrappers(objects, &source, &destination, &moved, owner);
            incoming.into_iter().map(|id| moved[&id]).collect()
        };
        let mut nodes = destination.nodes.write().unwrap();
        let children = &mut nodes[parent_id].children;
        let position = before.and_then(|before| children.iter().position(|&id| id == before))
            .unwrap_or(children.len());
        let end = position + usize::from(replace);
        children.splice(position..end, insertions.iter().copied());
        if replace {
            let removed = &mut nodes[before.unwrap()];
            removed.parent = None;
            removed.inserted_character = false;
        }
        for id in insertions {
            nodes[id].parent = Some(parent_id);
        }
        destination.structural_edits.store(true, Ordering::Relaxed);
    }
    if output != 0 {
        let returned = if replace { reference } else { child };
        objects.get_mut(&returned).unwrap().refs += 1;
        put(output, returned)?;
    }
    Ok(0)
}

fn move_node_wrappers(
    objects: &mut HashMap<u32, Object>, source: &Arc<Model>, destination: &Arc<Model>,
    moved: &HashMap<usize, usize>, owner: Option<u32>,
) {
    let mut previous_owners = Vec::new();
    for wrapper in objects.values_mut() {
        let location = match &mut wrapper.kind {
            Kind::Node(model, index) |
            Kind::Collection(model, CollectionItems::Children(index) | CollectionItems::Attributes(index), _) => {
                Some((model, index))
            }
            _ => None,
        };
        if let Some((model, index)) = location {
            if let Some(&new_index) = moved.get(index).filter(|_| Arc::ptr_eq(model, source)) {
                *model = destination.clone();
                *index = new_index;
                if wrapper.owner != owner {
                    previous_owners.push(wrapper.owner);
                    wrapper.owner = owner;
                }
            }
        }
    }
    if let Some(owner) = owner {
        objects.get_mut(&owner).unwrap().refs += previous_owners.len() as u32;
    }
    for owner in previous_owners.into_iter().flatten() {
        release(objects, owner);
    }
}

fn remove_child(
    objects: &mut HashMap<u32, Object>, parent: u32, child: u32, output: u32,
) -> Result<u32, u32> {
    if output != 0 {
        put(output, 0u32)?;
    }
    let (model, parent_id) = match &objects.get(&parent).ok_or(POINTER)?.kind {
        Kind::Document { model, .. } => (model, 0),
        Kind::Node(model, id) => (model, *id),
        _ => return Err(INVALID),
    };
    let Kind::Node(child_model, child_id) = &objects.get(&child).ok_or(INVALID)?.kind else {
        return Err(INVALID);
    };
    if !Arc::ptr_eq(model, child_model) {
        return Err(INVALID);
    }
    {
        let mut nodes = model.nodes.write().unwrap();
        let position = nodes[parent_id].children.iter().position(|id| id == child_id).ok_or(INVALID)?;
        if nodes[*child_id].kind == 10 {
            return Err(0x8000_4005);
        }
        nodes[parent_id].children.remove(position);
        nodes[*child_id].parent = None;
        nodes[*child_id].inserted_character = false;
        let span = nodes[*child_id].span.clone();
        if !span.is_empty() {
            model.removed_child_spans.write().unwrap().push(span);
        }
    }
    if output != 0 {
        objects.get_mut(&child).unwrap().refs += 1;
        put(output, child)?;
    }
    Ok(0)
}

fn remove_attribute_node(
    objects: &mut HashMap<u32, Object>, element: u32, attribute: u32, output: u32,
) -> Result<u32, u32> {
    if output != 0 {
        put(output, 0u32)?;
    }
    let Kind::Node(model, element_id) = &objects.get(&element).ok_or(POINTER)?.kind else {
        return Err(INVALID);
    };
    let Kind::Node(attribute_model, attribute_id) = &objects.get(&attribute).ok_or(INVALID)?.kind else {
        return Err(INVALID);
    };
    if !Arc::ptr_eq(model, attribute_model) {
        return Err(INVALID);
    }
    {
        let mut nodes = model.nodes.write().unwrap();
        let node = &mut nodes[*attribute_id];
        if node.kind != 2 || node.parent != Some(*element_id) {
            return Err(INVALID);
        }
        remove_attribute(model, &mut nodes, *attribute_id)?;
    }
    if output != 0 {
        objects.get_mut(&attribute).unwrap().refs += 1;
        put(output, attribute)?;
    }
    Ok(0)
}

pub fn call(runtime: &Arc<Runtime>, slot: usize, a: &[u32]) -> u32 {
    let result = (|| -> Result<u32, u32> {
        if slot == 6 {
            return dispatch_invoke::invoke(runtime, a);
        }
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
            let xml = model.edited_xml(0);
            if a[1] as u16 == 13 {
                return save_stream(&xml, a[3], |method, args| {
                    runtime.call_guest(method, args)
                });
            }
            return Ok(unsafe { save_document(&xml, &a[1..]) });
        }
        let object_source = if slot == 58 && matches!(a[1] as u16, 9 | 13) {
            boolean(a[5], false)?;
            let document_source = {
                let objects = runtime.xml_objects.lock().unwrap();
                let obj = objects.get(&a[0]).ok_or(POINTER)?;
                if !matches!(&obj.kind, Kind::Document { .. }) {
                    return Err(INVALID);
                }
                match objects.get(&a[3]).map(|obj| &obj.kind) {
                    Some(Kind::Document { model, .. }) => Some(model.clone()),
                    Some(_) => return Err(INVALID),
                    None => None,
                }
            };
            Some(match document_source {
                Some(model) => Ok(model.edited_xml(0).into_owned()),
                None => external_xml_source(runtime, a[3])?,
            })
        } else {
            None
        };
        let mut objects = runtime.xml_objects.lock().unwrap();
        if slot == VALIDATE_NODE {
            return validate_dom(runtime, &mut objects, a[0], Some(a[1]), a[2]);
        }
        if slot == VALIDATE_DOCUMENT {
            return validate_dom(runtime, &mut objects, a[0], None, a[1]);
        }
        if slot == IMPORT_NODE {
            put(a[3], 0u32)?;
            let destination = objects.get(&a[0]).ok_or(POINTER)?;
            if !matches!(&destination.kind, Kind::Document { settings, .. } if settings.version6) {
                return Err(INVALID);
            }
            const FAIL: u32 = 0x8000_4005;
            let source = objects.get(&a[1]).ok_or(FAIL)?;
            let Kind::Node(model, id) = &source.kind else {
                return Err(FAIL);
            };
            if matches!(model.nodes.read().unwrap()[*id].kind, 6 | 9 | 10 | 12) {
                return Err(FAIL);
            }
            let clone = Arc::new(model.clone_subtree(*id, a[2] as u16 != 0));
            let address = object(runtime, &mut objects, Kind::Node(clone, 0), Some(a[0]))?;
            put(a[3], address)?;
            return Ok(0);
        }
        if slot == 87 || slot == LIST_END + 1 {
            return set_attribute_node(runtime, &mut objects, a[0], a[1], a[2], slot != 87);
        }
        if matches!(slot, 18 | 21) {
            let (before, output) = if slot == 18 {
                let before = match a[2] as u16 {
                    0 | 1 => 0,
                    9 | 13 => a[4],
                    _ => return Err(INVALID),
                };
                (before, a[6])
            } else {
                (0, a[2])
            };
            return insert_child(&mut objects, a[0], a[1], before, output, false);
        }
        if slot == 46 {
            return set_document_element(runtime, &mut objects, a[0], a[1]);
        }
        if slot == 19 {
            return insert_child(&mut objects, a[0], a[1], a[2], a[3], true);
        }
        if slot == 20 {
            return remove_child(&mut objects, a[0], a[1], a[2]);
        }
        if slot == 88 {
            return remove_attribute_node(&mut objects, a[0], a[1], a[2]);
        }
        if matches!(slot, 26 | 29) {
            let source = objects.get(&a[0]).ok_or(POINTER)?;
            if let Kind::Node(model, id) = &source.kind {
                let node = model.nodes.read().unwrap()[*id].clone();
                let owner = source.owner;
                let owner_model = owner.and_then(|owner| match &objects.get(&owner)?.kind {
                    Kind::Document { model, .. } => Some(model.as_ref()),
                    _ => None,
                });
                if slot == 26 && node.kind == 5 {
                    let declarations = if model.entity_declaration(&node.name).is_some() {
                        model
                    } else {
                        owner_model.unwrap_or(model)
                    };
                    let value = declarations.entity_text(&node.name).unwrap_or_default();
                    bstr(runtime, a[1], &value)?;
                    return Ok(0);
                }
                if slot == 29 {
                    if a[1] == 0 {
                        return Err(INVALID);
                    }
                    put(a[1], 0u32)?;
                    let declaration = match node.kind {
                        5 => model.entity_declaration(&node.name).or_else(|| {
                            owner_model?.entity_declaration(&node.name)
                        }),
                        6 => node.declaration.as_ref().filter(|item| !item.notation.is_empty())
                            .and_then(|entity| {
                                [Some(model.as_ref()), owner_model].into_iter().flatten()
                                    .flat_map(|model| model.dtd_declarations.iter())
                                    .find(|item| item.kind == 12 && item.name == entity.notation)
                            }),
                        _ => None,
                    };
                    let Some(declaration) = declaration else {
                        return Ok(1);
                    };
                    let kind = detached(declaration_node(declaration));
                    put(a[1], object(runtime, &mut objects, kind, owner)?)?;
                    return Ok(0);
                }
            } else if slot == 29 && matches!(source.kind, Kind::Document { .. }) {
                if a[1] == 0 {
                    return Err(INVALID);
                }
                put(a[1], 0u32)?;
                return Ok(1);
            }
        }
        let object = objects.get_mut(&a[0]).ok_or(POINTER)?;
        let owner = if matches!(object.kind, Kind::Document { .. }) {
            Some(a[0])
        } else {
            object.owner
        };
        if slot == 23 && matches!(object.kind, Kind::Node(..)) {
            put(a[1], 0u32)?;
            if let Some(owner) = owner {
                objects.get_mut(&owner).unwrap().refs += 1;
                put(a[1], owner)?;
                return Ok(0);
            }
            return Ok(1);
        }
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
            2 => return Ok(release(&mut objects, a[0])),
            3 => {
                put(a[1], 0u32)?;
                return Ok(0);
            }
            5 => return get_dispatch_ids(&object.kind, a),
            4 => {
                put(a[3], 0u32)?;
                return Err(0x8002_000b); // DISP_E_BADINDEX, zero type-info entries
            }
            _ => invoke(runtime, &mut object.kind, slot, a, object_source)?,
        };
        match output {
            Output::Status(status) => Ok(status),
            Output::Variants(model, ids) => {
                let len = ids.len() as u32;
                let bytes = len.checked_mul(16).ok_or(INVALID)?;
                a[2].checked_add(bytes).ok_or(INVALID)?;
                let mut nodes = Vec::with_capacity(ids.len());
                for id in ids {
                    match self::object(runtime, &mut objects, Kind::Node(model.clone(), id), owner) {
                        Ok(node) => nodes.push(node),
                        Err(error) => {
                            for node in nodes {
                                release(&mut objects, node);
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
                if let (Some(owner), Kind::Node(model, 0)) = (owner, &kind) {
                    let document = objects.get_mut(&owner).unwrap();
                    if let Kind::Document { model: current, .. } = &document.kind {
                        if Arc::ptr_eq(model, current) {
                            document.refs += 1;
                            put(address, owner)?;
                            return Ok(0);
                        }
                    }
                }
                put(address, self::object(runtime, &mut objects, kind, owner)?)?;
                Ok(0)
            }
        }
    })()
    .unwrap_or_else(|error| error);
    if matches!(slot, 36 | 37) && result <= 1 {
        mead_rt::set_guest_last_error(0);
    }
    if runtime.trace && result & 0x8000_0000 != 0 {
        mead_rt::log!(format_args!(
            "MSXML slot {slot} failed with HRESULT {result:#x}"
        ));
    }
    result
}

#[cfg(test)]
pub(super) fn verify_document_nodes(runtime: &Arc<Runtime>) {
    use super::low_allocate;
    let scratch = low_allocate(&runtime.allocations, 416);
    assert_ne!(scratch, 0);
    let output = scratch + 32;
    let xml = scratch + 64;
    put(scratch, CLASS30).unwrap();
    put(scratch + 16, DOCUMENT).unwrap();
    let markup: Vec<_> = "<root flag='old'><child>abcd</child></root>".encode_utf16().chain([0]).collect();
    unsafe { std::ptr::copy_nonoverlapping(markup.as_ptr(), xml as *mut u16, markup.len()) };
    let read = |address| unsafe { (address as *const u32).read_unaligned() };
    let invoke = |object, slot: u32, rest: &[u32]| {
        let table = read(object);
        let method = read(table + slot * 4);
        let args = std::iter::once(object).chain(rest.iter().copied()).collect::<Vec<_>>();
        runtime.call_guest(method, &args).unwrap()
    };
    assert_eq!(create(runtime, &[scratch, 0, 1, scratch + 16, output]), Some(0));
    let document = read(output);
    assert_eq!(invoke(document, 59, &[0]), INVALID);
    assert_eq!(invoke(document, 59, &[output]), 0);
    assert_eq!(read(output), 4);
    assert_eq!(invoke(document, 77, &[output]), 1);
    assert_eq!(unsafe { (output as *const [u32; 4]).read_unaligned() }, [1, 0, 0, 0]);
    assert_eq!(invoke(document, 78, &[13, 0, 0, 0]), 0);
    assert_eq!(invoke(document, 78, &[3, 0, 42, 0]), 0x8000_4005);
    assert_eq!(invoke(document, 3, &[output]), 0);
    assert_eq!(read(output), 0);
    put(output, u32::MAX).unwrap();
    assert_eq!(invoke(document, 4, &[0, 0, output]), 0x8002_000b);
    assert_eq!(read(output), 0);
    let property = low_allocate(&runtime.allocations, 80);
    assert_ne!(property, 0);
    let name: Vec<u16> = "selectionlanguage".encode_utf16().chain([0]).collect();
    unsafe { std::ptr::copy_nonoverlapping(name.as_ptr(), property as *mut u16, name.len()) };
    assert_eq!(invoke(document, 81, &[property, output]), 0);
    let default_language = read(output + 8);
    assert_eq!(text(default_language), "XSLPattern");
    runtime.allocations.lock().unwrap().remove(&(default_language - 4));
    put(property + 40, [120u16, 112, 97, 116, 104, 0]).unwrap();
    put(property + 56, property + 40).unwrap();
    assert_eq!(invoke(document, 80, &[property, 0x4008, 0, property + 56, 0]), 0);
    assert_eq!(invoke(document, 81, &[property, output]), 0);
    assert_eq!(read(output), 8);
    assert_eq!(text(read(output + 8)), "XPath");
    let iid_null = scratch + 192;
    let names = scratch + 208;
    let member = scratch + 216;
    let parameter = scratch + 240;
    put(iid_null, 0u128).unwrap();
    put(names, [member, parameter]).unwrap();
    put(member, [76u16, 79, 65, 68, 120, 109, 108, 0]).unwrap(); // LOADxml
    put(parameter, [80u16, 0]).unwrap(); // p
    assert_eq!(invoke(document, 5, &[iid_null, names, 2, 0, output]), 0);
    assert_eq!([read(output), read(output + 4)], [63, 0]);
    put(parameter, [88u16, 0]).unwrap(); // unknown parameter
    assert_eq!(invoke(document, 5, &[iid_null, names, 2, 0, output]), 0x8002_0006);
    assert_eq!([read(output), read(output + 4)], [63, u32::MAX]);

    let parameters = scratch + 256;
    let arguments = scratch + 272;
    let error_index = scratch + 320;
    put(parameters, [0u32; 4]).unwrap();
    assert_eq!(invoke(document, 6, &[201, iid_null, 0, 2, parameters, output, 0, error_index]), 1);
    assert_eq!(unsafe { (output as *const [u32; 4]).read_unaligned() }, [1, 0, 0, 0]);
    assert_eq!(invoke(document, 47, &[member, output]), 0);
    let first_root = read(output);
    assert_eq!(invoke(document, 46, &[first_root]), 0);
    assert_eq!(invoke(document, 47, &[member, output]), 0);
    let replacement_root = read(output);
    let property_put = scratch + 336;
    put(property_put, -3i32).unwrap();
    put(parameters, [arguments, property_put, 1, 1]).unwrap();
    put(arguments, [9u32, 0, replacement_root, 0]).unwrap();
    assert_eq!(invoke(document, 6, &[40, iid_null, 0, 8, parameters, output, 0, error_index]), 0);
    assert_eq!(invoke(first_root, 11, &[output]), 1);
    assert_eq!(invoke(replacement_root, 11, &[output]), 0);
    assert_eq!(read(output), document);
    invoke(document, 2, &[]);
    invoke(first_root, 2, &[]);
    invoke(replacement_root, 2, &[]);
    put(parameters, [arguments, 0, 1, 0]).unwrap();
    put(arguments, [9u32, 0, 0, 0]).unwrap();
    let load = &[63, iid_null, 0, 1, parameters, output, 0, error_index];
    assert_eq!(invoke(document, 6, load), 0x8002_0005);
    assert_eq!(read(error_index), 0);
    let depth_name = scratch + 376;
    let depth_text: Vec<u16> = "MaxElementDepth".encode_utf16().chain([0]).collect();
    unsafe { std::ptr::copy_nonoverlapping(depth_text.as_ptr(), depth_name as *mut u16, depth_text.len()) };
    assert_eq!(invoke(document, 81, &[depth_name, output]), 0);
    assert_eq!(read(output + 8), 5000);
    assert_eq!(invoke(document, 80, &[depth_name, 3, 0, 1, 0]), 0);
    assert_eq!(invoke(document, 65, &[xml, 0]), 1);
    assert_eq!(invoke(document, 60, &[output]), 0);
    let parse_error = read(output);
    assert_eq!(invoke(parse_error, 7, &[output]), 0);
    assert_eq!(read(output), 0x8000_4004);
    invoke(parse_error, 2, &[]);
    assert_eq!(invoke(document, 80, &[depth_name, 3, 0, 2, 0]), 0);
    let size_name = low_allocate(&runtime.allocations, 24);
    assert_ne!(size_name, 0);
    put(size_name, [77u16, 97, 120, 88, 77, 76, 83, 105, 122, 101, 0]).unwrap();
    let large = format!("<r>{}</r>", "a".repeat(1018));
    let large: Vec<u16> = large.encode_utf16().chain([0]).collect();
    let large_xml = low_allocate(&runtime.allocations, large.len() * 2);
    assert_ne!(large_xml, 0);
    unsafe { std::ptr::copy_nonoverlapping(large.as_ptr(), large_xml as *mut u16, large.len()) };
    assert_eq!(invoke(document, 80, &[size_name, 3, 0, 1, 0]), 0);
    assert_eq!(invoke(document, 81, &[size_name, output]), 0);
    assert_eq!(read(output + 8), 1);
    assert_eq!(invoke(document, 65, &[large_xml, 0]), 1);
    assert_eq!(invoke(document, 80, &[size_name, 3, 0, 0, 0]), 0);
    assert_eq!(invoke(document, 65, &[large_xml, 0]), 0);
    assert_eq!(invoke(document, 65, &[xml, 0]), 0);
    assert_eq!(create(runtime, &[scratch, 0, 1, scratch + 16, output]), Some(0));
    let destination = read(output);
    for kind in [9, 13] {
        assert_eq!(invoke(destination, 58, &[kind, 0, document, 0, output]), 0);
        assert_eq!(read(output) as u16, u16::MAX);
        assert_eq!(invoke(destination, 34, &[output]), 0);
        assert_eq!(text(read(output)), text(xml));
        super::free_bstr(&runtime.allocations, read(output));
    }
    assert_eq!(invoke(destination, 2, &[]), 0);
    put(arguments, [8u32, 0, xml, 0]).unwrap();
    assert_eq!(invoke(document, 6, load), 0);
    assert_eq!(read(output), 11);
    assert_eq!(read(output + 8) as u16, u16::MAX);
    put(parameters, [0u32; 4]).unwrap();
    assert_eq!(invoke(document, 6, &[40, iid_null, 0, 2, parameters, output, 0, 0]), 0);
    assert_eq!(read(output), 9);
    invoke(read(output + 8), 2, &[]);
    assert_eq!(invoke(document, 45, &[output]), 0);
    let saved_root = read(output);
    let parent_query = low_allocate(&runtime.allocations, 320);
    assert_ne!(parent_query, 0);
    let expression: Vec<u16> = "../child::root[attribute::flag!='new'][child::child='abcd'][1]/descendant::child[last()]/ancestor::root[1]/self::root/attribute::flag".encode_utf16().chain([0]).collect();
    unsafe { std::ptr::copy_nonoverlapping(expression.as_ptr(), parent_query as *mut u16, expression.len()) };
    assert_eq!(invoke(saved_root, 37, &[parent_query, output]), 0);
    let selected = read(output);
    assert_ne!(selected, 0);
    assert_eq!(invoke(selected, 7, &[output]), 0);
    assert_eq!(text(read(output)), "flag");
    invoke(selected, 2, &[]);
    assert_eq!(invoke(document, 6, &[62, iid_null, 0, 1, parameters, 0, 0, 0]), 0);
    assert_eq!(invoke(document, 45, &[output]), 0);
    assert_ne!(read(output), 0);
    invoke(read(output), 2, &[]);
    let fragment_iid = scratch + 352;
    put(fragment_iid, DOCUMENT_FRAGMENT).unwrap();
    assert_eq!(invoke(document, 48, &[output]), 0);
    let fragment = read(output);
    assert_eq!(invoke(fragment, 0, &[fragment_iid, output]), 0);
    assert_eq!(read(output), fragment);
    invoke(fragment, 2, &[]);
    assert_eq!(invoke(fragment, 10, &[output]), 0);
    assert_eq!(read(output), 11);
    assert_eq!(invoke(fragment, 23, &[output]), 0);
    assert_eq!(read(output), document);
    invoke(document, 2, &[]);
    assert_eq!(invoke(fragment, 2, &[]), 0);
    put(output, saved_root).unwrap();
    let root = read(output);
    assert_eq!(invoke(root, 17, &[output]), 0);
    let map = read(output);
    assert_eq!(invoke(map, 11, &[output]), 0); // length
    assert_eq!(read(output), 1);
    let indirect = scratch + 352;
    put(indirect, 0i16).unwrap();
    put(parameters, [arguments, 0, 1, 0]).unwrap();
    put(arguments, [0x4002u32, 0, indirect, 0]).unwrap(); // VT_BYREF | VT_I2
    assert_eq!(invoke(map, 6, &[0, iid_null, 0, 2, parameters, output, 0, error_index]), 0);
    assert_eq!(read(output), 9);
    invoke(read(output + 8), 2, &[]);

    let name = scratch + 144;
    let value = scratch + 176;
    put(name, [102u16, 108, 97, 103, 0]).unwrap(); // flag
    assert_eq!(invoke(document, 49, &[name, output]), 0);
    let data_node = read(output);
    put(fragment_iid, TEXT_NODE).unwrap();
    assert_eq!(invoke(data_node, 0, &[fragment_iid, output]), 0);
    invoke(data_node, 2, &[]);
    assert_eq!(invoke(data_node, 45, &[output]), 0);
    assert_eq!(read(output), 4);
    assert_eq!(invoke(data_node, 47, &[name]), 0);
    assert_eq!(invoke(data_node, 46, &[2, 4, output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "agfl");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(data_node, 2, &[]), 0);
    put(fragment_iid, PROCESSING_INSTRUCTION).unwrap();
    assert_eq!(invoke(document, 52, &[name, 0, output]), 0);
    let instruction = read(output);
    assert_eq!(invoke(instruction, 0, &[fragment_iid, output]), 0);
    invoke(instruction, 2, &[]);
    assert_eq!(invoke(instruction, 43, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "flag");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(instruction, 45, &[name]), 0);
    assert_eq!(invoke(instruction, 34, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "<?flag flag?>");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(instruction, 2, &[]), 0);
    put(fragment_iid, ENTITY_REFERENCE).unwrap();
    assert_eq!(invoke(document, 54, &[name, output]), 0);
    let reference = read(output);
    assert_eq!(invoke(reference, 0, &[fragment_iid, output]), 0);
    invoke(reference, 2, &[]);
    assert_eq!(invoke(reference, 34, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "&flag;");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(reference, 2, &[]), 0);
    put(value, [38u16, 34, 10, 0]).unwrap(); // & followed by quote and newline
    let named_ids = scratch + 336;
    put(named_ids, [0i32, 1]).unwrap();
    put(parameters, [arguments, named_ids, 2, 2]).unwrap();
    put(arguments, [8u32, 0, name, 0]).unwrap();
    put(arguments + 16, [9u32, 0, 0, 0]).unwrap();
    let qualified = &[87, iid_null, 0, 1, parameters, output, 0, error_index];
    assert_eq!(invoke(map, 6, qualified), 0x8002_0005);
    assert_eq!(read(error_index), 1);
    put(arguments + 16, [8u32, 0, 0, 0]).unwrap();
    assert_eq!(invoke(map, 6, qualified), 0);
    assert_eq!(read(output), 9);
    invoke(read(output + 8), 2, &[]);
    assert_eq!(invoke(root, 47, &[name, output]), 0); // IXMLDOMElement::getAttributeNode
    let attribute = read(output);
    assert_eq!(invoke(root, 47, &[name, output]), 0);
    let alias = read(output);
    assert_eq!(invoke(attribute, 9, &[8, 0, value, 0]), 0);
    assert_eq!(invoke(alias, 8, &[output]), 0);
    let bstr = read(output + 8);
    assert_eq!(text(bstr), "&\"\n");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(document, 34, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), r#"<root flag="&amp;&quot;&#10;"><child>abcd</child></root>"#);
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(root, 45, &[name, 8, 0, value, 0]), 0); // setAttribute
    assert_eq!(invoke(root, 46, &[name]), 0); // removeAttribute
    assert_eq!(invoke(map, 11, &[output]), 0);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(map, 7, &[name, output]), 1); // getNamedItem

    assert_eq!(invoke(root, 47, &[name, output]), 1);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(document, 34, &[output]), 0);
    let bstr = read(output);
    let serialized = text(bstr);
    assert_eq!(serialized, "<root ><child>abcd</child></root>");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(alias, 8, &[output]), 0);
    let bstr = read(output + 8);
    assert_eq!(text(bstr), "&\"\n");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(root, 45, &[name, 8, 0, value, 0]), 0);
    assert_eq!(invoke(root, 47, &[name, output]), 0);
    let inserted = read(output);
    assert_ne!(inserted, alias);
    assert_eq!(invoke(root, 34, &[output]), 0);
    let bstr = read(output);
    let rendered = text(bstr);
    let parsed = roxmltree::Document::parse(&rendered).unwrap();
    assert_eq!(parsed.root_element().attribute("flag"), Some("&\"\n"));
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(map, 11, &[output]), 0);
    assert_eq!(read(output), 1);
    assert_eq!(invoke(map, 9, &[name, output]), 0); // removeNamedItem
    let removed = read(output);
    assert_eq!(invoke(removed, 11, &[output]), 1);
    assert_eq!(invoke(map, 11, &[output]), 0);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(root, 49, &[removed, output]), 0x8007_0057);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(root, 45, &[name, 8, 0, value, 0]), 0);
    assert_eq!(invoke(root, 47, &[name, output]), 0);
    let attached = read(output);
    assert_eq!(invoke(root, 49, &[attached, output]), 0); // removeAttributeNode
    assert_eq!(read(output), attached);
    assert_eq!(invoke(attached, 2, &[]), 1);
    assert_eq!(invoke(attached, 2, &[]), 0);
    assert_eq!(invoke(map, 8, &[removed, output]), 0); // setNamedItem
    assert_eq!(read(output), removed);
    assert_eq!(invoke(removed, 2, &[]), 1);
    assert_eq!(invoke(document, 53, &[name, output]), 0); // createAttribute
    let replacement = read(output);
    assert_eq!(invoke(replacement, 9, &[8, 0, value, 0]), 0);
    assert_eq!(invoke(root, 48, &[replacement, output]), 0); // setAttributeNode
    let previous = read(output);
    assert_ne!(previous, 0);
    assert_eq!(invoke(previous, 11, &[output]), 1);
    assert_eq!(invoke(replacement, 11, &[output]), 0);
    let parent = read(output);
    assert_eq!(invoke(parent, 2, &[]), 0);
    assert_eq!(invoke(map, 11, &[output]), 0);
    assert_eq!(read(output), 1);
    invoke(previous, 2, &[]);
    invoke(replacement, 2, &[]);
    invoke(removed, 2, &[]);
    invoke(map, 2, &[]);
    invoke(inserted, 2, &[]);
    invoke(alias, 2, &[]);
    invoke(attribute, 2, &[]);
    assert_eq!(invoke(root, 11, &[output]), 0);
    assert_eq!(read(output), document);
    invoke(document, 2, &[]);
    assert_eq!(invoke(root, 12, &[output]), 0);
    let nodes = read(output);
    invoke(document, 2, &[]);
    assert_eq!(invoke(nodes, 7, &[0, output]), 0);
    let child = read(output);
    assert_eq!(invoke(root, 20, &[child, output]), 0);
    assert_eq!(read(output), child);
    assert_eq!(invoke(child, 2, &[]), 1);
    assert_eq!(invoke(child, 11, &[output]), 1);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(nodes, 8, &[output]), 0);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(root, 34, &[output]), 0);
    let bstr = read(output);
    let saved = text(bstr);
    let parsed = roxmltree::Document::parse(&saved).unwrap();
    assert_eq!(parsed.root_element().children().count(), 0);
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(child, 34, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "<child>abcd</child>");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(child, 13, &[output]), 0); // firstChild
    let original_text = read(output);
    assert_eq!(invoke(original_text, 51, &[2, output]), 0); // splitText
    let tail = read(output);
    assert_eq!(invoke(original_text, 51, &[1, output]), 0);
    let middle = read(output);
    assert_eq!(invoke(tail, 51, &[2, output]), 1);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(child, 34, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "<child>abcd</child>");
    assert_eq!(invoke(child, 20, &[middle, 0]), 0);
    assert_eq!(invoke(child, 34, &[output]), 0);
    let after_removal = read(output);
    assert_eq!(text(after_removal), "<child>acd</child>");
    runtime.allocations.lock().unwrap().remove(&(after_removal - 4));
    assert_eq!(invoke(document, 47, &[name, output]), 0);
    let appended = read(output);
    assert_eq!(invoke(child, 21, &[appended, output]), 0);
    assert_eq!(read(output), appended);
    assert_eq!(invoke(appended, 2, &[]), 1);
    assert_eq!(invoke(child, 18, &[appended, 9, 0, original_text, 0, output]), 0);
    assert_eq!(read(output), appended);
    assert_eq!(invoke(appended, 2, &[]), 1);
    assert_eq!(invoke(appended, 21, &[child, output]), INVALID);
    assert_eq!(invoke(child, 34, &[output]), 0);
    let inserted_xml = read(output);
    let markup = text(inserted_xml);
    let parsed = roxmltree::Document::parse(&markup).unwrap();
    let rendered_root = parsed.root_element();
    assert_eq!(rendered_root.first_element_child().unwrap().tag_name().name(), "flag");
    assert_eq!(rendered_root.last_child().unwrap().text(), Some("acd"));
    runtime.allocations.lock().unwrap().remove(&(inserted_xml - 4));
    assert_eq!(invoke(document, 48, &[output]), 0);
    let batch = read(output);
    assert_eq!(invoke(batch, 12, &[output]), 0);
    let batch_children = read(output);
    assert_eq!(invoke(document, 47, &[name, output]), 0);
    let first = read(output);
    assert_eq!(invoke(batch, 21, &[first, 0]), 0);
    assert_eq!(invoke(document, 47, &[name, output]), 0);
    let second = read(output);
    assert_eq!(invoke(batch, 21, &[second, 0]), 0);
    assert_eq!(invoke(document, 21, &[batch, 0]), INVALID);
    assert_eq!(invoke(batch_children, 8, &[output]), 0);
    assert_eq!(read(output), 2);
    assert_eq!(invoke(child, 19, &[batch, appended, output]), 0);
    assert_eq!(read(output), appended);
    assert_eq!(invoke(appended, 2, &[]), 1);
    assert_eq!(invoke(batch_children, 8, &[output]), 0);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(first, 16, &[output]), 0);
    let next = read(output);
    assert_eq!(invoke(next, 11, &[output]), 0);
    invoke(read(output), 2, &[]);
    invoke(next, 2, &[]);
    assert_eq!(invoke(child, 34, &[output]), 0);
    let result = read(output);
    let markup = text(result);
    let parsed = roxmltree::Document::parse(&markup).unwrap();
    assert_eq!(parsed.root_element().children().filter(roxmltree::Node::is_element).count(), 2);
    runtime.allocations.lock().unwrap().remove(&(result - 4));
    invoke(first, 2, &[]);
    invoke(second, 2, &[]);
    invoke(batch_children, 2, &[]);
    invoke(batch, 2, &[]);
    assert_eq!(invoke(appended, 2, &[]), 0);
    invoke(middle, 2, &[]);
    assert_eq!(invoke(child, 51, &[]), 0); // IXMLDOMElement::normalize
    assert_eq!(invoke(tail, 11, &[output]), 1);
    assert_eq!(invoke(original_text, 26, &[output]), 0);
    let data = read(output);
    assert_eq!(text(data), "acd");
    runtime.allocations.lock().unwrap().remove(&(data - 4));
    invoke(tail, 2, &[]);
    invoke(original_text, 2, &[]);
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    invoke(root, 2, &[]);
    invoke(nodes, 2, &[]);
    assert_eq!(invoke(child, 23, &[output]), 0);
    assert_eq!(read(output), document);
    assert_eq!(invoke(document, 23, &[output]), 1);
    assert_eq!(read(output), 0);
    invoke(document, 2, &[]);
    invoke(child, 2, &[]);
    assert!(runtime.xml_objects.lock().unwrap().is_empty());
    let typed_markup = r#"<root xmlns:d="urn:schemas-microsoft-com:datatypes"><child xml:id="flag" d:dt="i4">42</child><child id="plain"/></root>"#;
    let units: Vec<_> = typed_markup.encode_utf16().chain([0]).collect();
    let typed_xml = low_allocate(&runtime.allocations, (units.len() * 2).max(512));
    assert_ne!(typed_xml, 0);
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), typed_xml as *mut u16, units.len()) };
    assert_eq!(create(runtime, &[scratch, 0, 1, scratch + 16, output]), Some(0));
    let typed_document = read(output);
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    put(name, [102u16, 108, 97, 103, 0]).unwrap();
    assert_eq!(invoke(typed_document, 57, &[name, output]), 0);
    let typed_node = read(output);
    assert_eq!(invoke(typed_document, 79, &[output]), 1);
    let validation_error = read(output);
    assert_eq!(invoke(validation_error, 7, &[output]), 0);
    assert_eq!(read(output), 0xc00c_e224);
    invoke(validation_error, 2, &[]);
    put(scratch, CLASS60).unwrap();
    put(fragment_iid, DOCUMENT3).unwrap();
    assert_eq!(create(runtime, &[scratch, 0, 1, fragment_iid, output]), Some(0));
    let destination = read(output);
    let selection_language = "SelectionLanguage".encode_utf16().chain([0]).collect::<Vec<_>>();
    let language_name = low_allocate(&runtime.allocations, selection_language.len() * 2);
    assert_ne!(language_name, 0);
    unsafe { std::ptr::copy_nonoverlapping(selection_language.as_ptr(), language_name as *mut u16, selection_language.len()) };
    assert_eq!(invoke(destination, 81, &[language_name, output]), 0);
    let default_language = read(output + 8);
    assert_eq!(text(default_language), "XPath");
    let mut allocations = runtime.allocations.lock().unwrap();
    allocations.remove(&(default_language - 4));
    allocations.remove(&language_name);
    drop(allocations);
    assert_eq!(invoke(destination, 82, &[typed_node, output]), 0x8000_4005);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(destination, 79, &[output]), 1);
    let validation_error = read(output);
    assert_eq!(invoke(validation_error, 7, &[output]), 0);
    assert_eq!(read(output), 0xc00c_e223);
    invoke(validation_error, 2, &[]);
    for (deep, expected) in [(0, 0), (0xffff, 0xffff)] {
        assert_eq!(invoke(destination, 83, &[typed_node, deep, output]), 0);
        let imported = read(output);
        assert_eq!(invoke(imported, 11, &[output]), 1);
        assert_eq!(read(output), 0);
        assert_eq!(invoke(imported, 22, &[output]), 0);
        assert_eq!(read(output) as u16, expected);
        assert_eq!(invoke(imported, 23, &[output]), 0);
        assert_eq!(read(output), destination);
        invoke(destination, 2, &[]);
        invoke(imported, 2, &[]);
    }
    assert_eq!(invoke(destination, 83, &[typed_document, 0xffff, output]), 0x8000_4005);
    assert_eq!(read(output), 0);
    let write_wide = |address, value: &str| {
        let units: Vec<_> = value.encode_utf16().chain([0]).collect();
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len()) };
    };
    write_wide(name, "ProhibitDTD");
    assert_eq!(invoke(destination, 80, &[name, 11, 0, 0, 0]), 0);
    write_wide(typed_xml, "<!DOCTYPE root [<!ELEMENT root (item,item)><!ELEMENT item EMPTY><!ATTLIST item key CDATA #REQUIRED>]><root><item key='yes'/><item/></root>");
    write_wide(name, "ValidateOnParse");
    assert_eq!(invoke(destination, 81, &[name, output]), 0);
    assert_eq!(read(output + 8), 0xffff);
    assert_eq!(invoke(destination, 65, &[typed_xml, output]), 1);
    assert_eq!(invoke(destination, 60, &[output]), 0);
    let parse_error = read(output);
    assert_eq!(invoke(parse_error, 7, &[output]), 0);
    assert_eq!(read(output), 0xc00c_e020);
    invoke(parse_error, 2, &[]);
    assert_eq!(invoke(destination, 80, &[name, 11, 0, 0, 0]), 0);
    assert_eq!(invoke(destination, 67, &[output]), 0);
    assert_eq!(read(output) as u16, 0);
    assert_eq!(invoke(destination, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(destination, 45, &[output]), 0);
    let root = read(output);
    for (slot, expected) in [(13, 0), (14, 0xc00c_e020)] {
        assert_eq!(invoke(root, slot, &[output]), 0);
        let item = read(output);
        assert_eq!(invoke(destination, 82, &[item, output]), u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
        invoke(item, 2, &[]);
    }
    assert_eq!(invoke(root, 13, &[output]), 0);
    let first = read(output);
    write_wide(name, "key");
    assert_eq!(invoke(first, 47, &[name, output]), 0);
    let attr = read(output);
    assert_eq!(invoke(destination, 82, &[attr, output]), 0);
    let error = read(output);
    assert_eq!(invoke(error, 7, &[output]), 0);
    assert_eq!(read(output), 0);
    invoke(error, 2, &[]);
    invoke(attr, 2, &[]);
    invoke(first, 2, &[]);
    invoke(root, 2, &[]);
    for (target, expected) in [("outside", 0), ("missing", 0xc00c_e00e)] {
        write_wide(typed_xml, &format!(
            "<!DOCTYPE root [<!ELEMENT root (item,item)><!ELEMENT item EMPTY><!ATTLIST item key ID #IMPLIED link IDREF #IMPLIED>]><root><item link='{target}'/><item key='outside'/></root>"
        ));
        assert_eq!(invoke(destination, 65, &[typed_xml, output]), 0);
        assert_eq!(invoke(destination, 45, &[output]), 0);
        let root = read(output);
        assert_eq!(invoke(root, 13, &[output]), 0);
        let item = read(output);
        assert_eq!(invoke(destination, 82, &[item, output]), u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
        invoke(item, 2, &[]);
        invoke(root, 2, &[]);
    }
    invoke(destination, 2, &[]);
    put(scratch, CLASS30).unwrap();
    assert_eq!(invoke(typed_node, 30, &[output]), 0);
    assert_eq!([read(output), read(output + 8)], [3, 42]);
    assert_eq!(invoke(typed_node, 32, &[output]), 0);
    let bstr = read(output + 8);
    assert_eq!(text(bstr), "i4");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    put(name, [105u16, 50, 0]).unwrap(); // i2
    assert_eq!(invoke(typed_node, 33, &[name]), 0);
    assert_eq!(invoke(typed_node, 31, &[3, 0, 123, 0]), 0);
    assert_eq!(invoke(typed_node, 31, &[3, 0, 32768, 0]), 0x8002_0005);
    assert_eq!(invoke(typed_node, 30, &[output]), 0);
    assert_eq!(read(output), 2);
    assert_eq!(read(output + 8) as u16, 123);
    assert_eq!(invoke(typed_node, 16, &[output]), 0);
    let untyped = read(output);
    put(value, [52u16, 50, 0]).unwrap(); // 42
    assert_eq!(invoke(untyped, 27, &[value]), 0);
    assert_eq!(invoke(untyped, 33, &[name]), 0);
    assert_eq!(invoke(untyped, 34, &[output]), 0);
    let bstr = read(output);
    let serialized = text(bstr);
    let parsed = roxmltree::Document::parse(&serialized).unwrap();
    assert_eq!(parsed.root_element().attribute((XDR_DATATYPES, "dt")), Some("i2"));
    assert_eq!(parsed.root_element().text(), Some("42"));
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    put(name, [98u16, 105, 110, 46, 104, 101, 120, 0]).unwrap(); // bin.hex
    put(value, [48u16, 48, 102, 102, 0]).unwrap(); // 00ff
    assert_eq!(invoke(untyped, 27, &[value]), 0);
    assert_eq!(invoke(untyped, 33, &[name]), 0);
    assert_eq!(invoke(untyped, 30, &[output]), 0);
    assert_eq!(read(output), 0x2011);
    let array = read(output + 8);
    assert_eq!(with_byte_array(array, |bytes| bytes.to_vec()), Ok(vec![0, 255]));
    put(value, [0u16]).unwrap();
    assert_eq!(invoke(untyped, 27, &[value]), 0);
    put(name, [98u16, 105, 110, 46, 98, 97, 115, 101, 54, 52, 0]).unwrap(); // bin.base64
    assert_eq!(invoke(untyped, 33, &[name]), 0);
    assert_eq!(invoke(untyped, 31, &[0x2011, 0, array, 0]), 0);
    assert_eq!(unsafe { super::safearray::destroy(&runtime.allocations, array) }, 0);
    assert_eq!(invoke(untyped, 26, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "AP8=");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    write_wide(name, "dateTime");
    write_wide(xml, "1899-12-29T06:00:00");
    assert_eq!(invoke(untyped, 27, &[xml]), 0);
    assert_eq!(invoke(untyped, 33, &[name]), 0);
    assert_eq!(invoke(untyped, 30, &[output]), 0);
    assert_eq!(read(output), 7);
    let date = unsafe { ((output + 8) as *const f64).read_unaligned() };
    assert_eq!(date, -1.25);
    let date = 2.5f64.to_bits();
    assert_eq!(invoke(untyped, 31, &[7, 0, date as u32, (date >> 32) as u32]), 0);
    assert_eq!(invoke(untyped, 26, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "1900-01-01T12:00:00");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    write_wide(name, "fixed.14.4");
    write_wide(xml, "-12.3456");
    assert_eq!(invoke(untyped, 27, &[xml]), 0);
    assert_eq!(invoke(untyped, 33, &[name]), 0);
    assert_eq!(invoke(untyped, 30, &[output]), 0);
    assert_eq!(read(output), 6);
    assert_eq!(unsafe { ((output + 8) as *const i64).read_unaligned() }, -123456);
    invoke(untyped, 2, &[]);
    put(name, [112u16, 108, 97, 105, 110, 0]).unwrap();
    assert_eq!(invoke(typed_document, 57, &[name, output]), 1);
    assert_eq!(read(output), 0);
    invoke(typed_node, 2, &[]);
    assert_eq!(invoke(typed_document, 60, &[output]), 0);
    let no_error = read(output);
    assert_eq!(invoke(no_error, 13, &[output]), 1);
    assert_eq!(read(output), 0);
    invoke(no_error, 2, &[]);
    write_wide(xml, "<root>\r\n  😀</wrong>");
    assert_eq!(invoke(typed_document, 65, &[xml, output]), 1);
    assert_eq!(invoke(typed_document, 60, &[output]), 0);
    let error = read(output);
    for (slot, expected) in [(7, 0xc00c_e56d), (11, 2), (12, 5), (13, 12)] {
        assert_eq!(invoke(error, slot, &[output]), 0);
        assert_eq!(read(output), expected);
    }
    assert_eq!(invoke(error, 10, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "  😀</wrong>");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    invoke(error, 2, &[]);
    write_wide(typed_xml,
        "<!DOCTYPE root [<!ENTITY word 'hello'><!NOTATION media SYSTEM 'image/png'><!ENTITY picture SYSTEM 'picture.png' NDATA media><!ATTLIST root key ID #REQUIRED>]><root key=' a '>&word;</root>",
    );
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(typed_document, 43, &[output]), 0);
    let declaration = read(output);
    put(fragment_iid, DOCUMENT_TYPE).unwrap();
    assert_eq!(invoke(declaration, 0, &[fragment_iid, output]), 0);
    invoke(declaration, 2, &[]);
    assert_eq!(invoke(declaration, 43, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "root");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(typed_document, 45, &[output]), 0);
    let parsed_root = read(output);
    assert_eq!(invoke(parsed_root, 26, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "hello");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    write_wide(name, "a");
    assert_eq!(invoke(typed_document, 57, &[name, output]), 0);
    let found = read(output);
    assert_eq!(invoke(found, 7, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "root");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    invoke(found, 2, &[]);
    write_wide(name, "word");
    assert_eq!(invoke(typed_document, 54, &[name, output]), 0);
    let entity_ref = read(output);
    assert_eq!(invoke(entity_ref, 29, &[output]), 0);
    let definition = read(output);
    put(fragment_iid, ENTITY).unwrap();
    assert_eq!(invoke(definition, 0, &[fragment_iid, output]), 0);
    invoke(definition, 2, &[]);
    invoke(definition, 2, &[]);
    assert_eq!(invoke(entity_ref, 26, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "hello");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(parsed_root, 21, &[entity_ref, 0]), 0);
    assert_eq!(invoke(parsed_root, 26, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "hellohello");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    invoke(entity_ref, 2, &[]);
    invoke(parsed_root, 2, &[]);
    assert_eq!(invoke(declaration, 44, &[output]), 0);
    let entities = read(output);
    write_wide(name, "word");
    assert_eq!(invoke(entities, 7, &[name, output]), 0);
    let entity = read(output);
    assert_eq!(invoke(entity, 26, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "hello");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    assert_eq!(invoke(entities, 9, &[name, output]), 0x8000_4005);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(entity, 29, &[output]), 1);
    assert_eq!(read(output), 0);
    assert_eq!(invoke(entity, 29, &[0]), INVALID);
    invoke(entity, 2, &[]);
    write_wide(name, "picture");
    assert_eq!(invoke(entities, 7, &[name, output]), 0);
    let unparsed = read(output);
    assert_eq!(invoke(unparsed, 29, &[output]), 0);
    let definition = read(output);
    put(fragment_iid, NOTATION).unwrap();
    assert_eq!(invoke(definition, 0, &[fragment_iid, output]), 0);
    assert_eq!(invoke(definition, 7, &[output]), 0);
    let bstr = read(output);
    assert_eq!(text(bstr), "media");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    invoke(definition, 2, &[]);
    invoke(definition, 2, &[]);
    invoke(unparsed, 2, &[]);
    assert_eq!(invoke(typed_document, 29, &[output]), 1);
    assert_eq!(read(output), 0);
    invoke(entities, 2, &[]);
    assert_eq!(invoke(declaration, 45, &[output]), 0);
    let notations = read(output);
    write_wide(name, "media");
    assert_eq!(invoke(notations, 7, &[name, output]), 0);
    let notation = read(output);
    assert_eq!(invoke(notation, 44, &[output]), 0);
    let bstr = read(output + 8);
    assert_eq!(text(bstr), "image/png");
    runtime.allocations.lock().unwrap().remove(&(bstr - 4));
    invoke(notation, 2, &[]);
    invoke(notations, 2, &[]);
    invoke(declaration, 2, &[]);
    write_wide(typed_xml, "<!DOCTYPE root [<!ATTLIST child code CDATA #REQUIRED>]><root><child/></root>");
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(typed_document, 79, &[output]), 1);
    let validation_error = read(output);
    assert_eq!(invoke(validation_error, 7, &[output]), 0);
    assert_eq!(read(output), 0xc00c_e020);
    assert_eq!(invoke(validation_error, 9, &[output]), 0);
    let reason = read(output);
    assert!(text(reason).contains("'code'"));
    runtime.allocations.lock().unwrap().remove(&(reason - 4));
    invoke(validation_error, 2, &[]);
    write_wide(typed_xml, "<!DOCTYPE root [<!ENTITY expected 'yes'><!ATTLIST root code CDATA #FIXED '&expected;'>]><root code='no'/>");
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(typed_document, 79, &[output]), 1);
    let validation_error = read(output);
    assert_eq!(invoke(validation_error, 7, &[output]), 0);
    assert_eq!(read(output), 0xc00c_e016);
    invoke(validation_error, 2, &[]);
    write_wide(typed_xml, "<!DOCTYPE root [<!ATTLIST root mode (on | off) #REQUIRED>]><root mode='On'/>");
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(typed_document, 79, &[output]), 1);
    let validation_error = read(output);
    assert_eq!(invoke(validation_error, 7, &[output]), 0);
    assert_eq!(read(output), 0xc00c_e017);
    invoke(validation_error, 2, &[]);
    for (children, expected) in [
        ("<item key='same'/><item key='same'/>", 0xc00c_e200),
        ("<item links='later missing'/><item key='later'/>", 0xc00c_e00e),
    ] {
        write_wide(typed_xml, &format!(
            "<!DOCTYPE root [<!ATTLIST item key ID #IMPLIED links IDREFS #IMPLIED>]><root>{children}</root>"
        ));
        assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
        assert_eq!(invoke(typed_document, 79, &[output]), 1);
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
    }
    for (markup, expected) in [
        ("<!DOCTYPE root [<!ELEMENT root EMPTY>]><root><child/></root>", 0xc00c_e014),
        ("<!DOCTYPE root [<!ELEMENT root EMPTY>]><root>text</root>", 0xc00c_e018),
        ("<!DOCTYPE root [<!ELEMENT root ANY>]><root><child/></root>", 0xc00c_e00d),
        ("<!DOCTYPE root [<!ELEMENT root EMPTY>]><root extra='1'/>", 0xc00c_e015),
        ("<!DOCTYPE root [<!ELEMENT root ( #PCDATA | b | i )*><!ELEMENT b EMPTY><!ELEMENT i EMPTY>]><root>text <b/> and <i/></root>", 0),
        ("<!DOCTYPE root [<!ELEMENT root (#PCDATA|b)*><!ELEMENT i EMPTY>]><root><i/></root>", 0xc00c_e014),
    ] {
        write_wide(typed_xml, markup);
        assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
        assert_eq!(invoke(typed_document, 79, &[output]), u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
    }
    for (children, expected) in [
        ("<a/><b/><c/><b/><d/>", 0),
        ("<a/><d/>", 0xc00c_e014),
        ("<a/><b/>text", 0xc00c_e018),
        ("", 0xc00c_e011),
    ] {
        write_wide(typed_xml, &format!(
            "<!DOCTYPE root [<!ELEMENT root (a,(b|c)+,d?)><!ELEMENT a EMPTY><!ELEMENT b EMPTY><!ELEMENT c EMPTY><!ELEMENT d EMPTY>]><root>{children}</root>"
        ));
        assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
        let status = invoke(typed_document, 79, &[output]);
        assert_eq!(status, u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
    }
    write_wide(typed_xml, "<!DOCTYPE root [<!ELEMENT root (item+)><!ELEMENT item EMPTY><!ATTLIST item key ID #IMPLIED to IDREF #IMPLIED mode (on|off) #IMPLIED note CDATA #IMPLIED>]><root><item to='later'/><item key='later' mode='on' note='ok'/></root>");
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(typed_document, 79, &[output]), 0);
    invoke(read(output), 2, &[]);
    for (values, expected) in [("one='1:a' many='é  .two'", 0), ("one='a!' many='one'", 0xc00c_e017),
        ("one='a' many='  '", 0xc00c_e017)]
    {
        write_wide(typed_xml, &format!(
            "<!DOCTYPE root [<!ELEMENT root EMPTY><!ATTLIST root one NMTOKEN #REQUIRED many NMTOKENS #REQUIRED>]><root {values}/>"
        ));
        assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
        assert_eq!(invoke(typed_document, 79, &[output]), u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
    }
    for (values, expected) in [
        ("image='one' images='one two' format='png'", 0),
        ("image='parsed' images='one' format='png'", 0xc00c_e017),
        ("image='one' images='one missing' format='png'", 0xc00c_e017),
        ("image='one' images='one' format='missing'", 0xc00c_e017),
    ] {
        let markup = format!(concat!(
            "<!DOCTYPE root [<!ELEMENT root ANY><!NOTATION png SYSTEM 'image/png'>",
            "<!ENTITY one SYSTEM 'one.png' NDATA png><!ENTITY two SYSTEM 'two.png' NDATA png>",
            "<!ENTITY parsed 'text'><!ATTLIST root image ENTITY #REQUIRED ",
            "images ENTITIES #REQUIRED format NOTATION (png) #REQUIRED>]><root {}/>"
        ), values);
        let input = low_allocate(&runtime.allocations, (markup.encode_utf16().count() + 1) * 2);
        assert_ne!(input, 0);
        write_wide(input, &markup);
        assert_eq!(invoke(typed_document, 65, &[input, output]), 0);
        assert_eq!(invoke(typed_document, 79, &[output]), u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
        runtime.allocations.lock().unwrap().remove(&input);
    }
    for (target, expected) in [("found", 0), ("missing", 0xc00c_e00e)] {
        write_wide(typed_xml, &format!(concat!(
            "<!DOCTYPE root [<!ELEMENT root EMPTY><!ENTITY ref '{}'>",
            "<!ATTLIST root key ID #REQUIRED link IDREF '&ref;'>]><root key='found'/>"
        ), target));
        assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
        assert_eq!(invoke(typed_document, 79, &[output]), u32::from(expected != 0));
        let error = read(output);
        assert_eq!(invoke(error, 7, &[output]), 0);
        assert_eq!(read(output), expected);
        invoke(error, 2, &[]);
    }
    write_wide(typed_xml, "<!DOCTYPE root [<!ELEMENT root EMPTY><!ATTLIST root mode CDATA 'auto'>]><root/>");
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 0);
    assert_eq!(invoke(typed_document, 45, &[output]), 0);
    let root = read(output);
    write_wide(name, "mode");
    assert_eq!(invoke(root, 47, &[name, output]), 0);
    let attr = read(output);
    assert_eq!(invoke(attr, 28, &[output]), 0);
    assert_eq!(read(output) as u16, 0);
    assert_eq!(invoke(attr, 26, &[output]), 0);
    let value = read(output);
    assert_eq!(text(value), "auto");
    runtime.allocations.lock().unwrap().remove(&(value - 4));
    assert_eq!(invoke(attr, 27, &[name]), 0);
    assert_eq!(invoke(attr, 28, &[output]), 0);
    assert_eq!(read(output) as u16, 0xffff);
    assert_eq!(invoke(root, 49, &[attr, output]), 0);
    assert_eq!(read(output), attr);
    invoke(attr, 2, &[]);
    assert_eq!(invoke(root, 47, &[name, output]), 0);
    let restored = read(output);
    assert_ne!(restored, attr);
    assert_eq!(invoke(restored, 28, &[output]), 0);
    assert_eq!(read(output) as u16, 0);
    assert_eq!(invoke(restored, 26, &[output]), 0);
    let value = read(output);
    assert_eq!(text(value), "auto");
    runtime.allocations.lock().unwrap().remove(&(value - 4));
    invoke(restored, 2, &[]);
    invoke(attr, 2, &[]);
    invoke(root, 2, &[]);
    write_wide(name, "ProhibitDTD");
    assert_eq!(invoke(typed_document, 80, &[name, 11, 0, 0xffff, 0]), 0);
    assert_eq!(invoke(typed_document, 65, &[typed_xml, output]), 1);
    assert_eq!(invoke(typed_document, 43, &[output]), 1);
    assert_eq!(invoke(typed_document, 2, &[]), 0);
    runtime.allocations.lock().unwrap().remove(&typed_xml);
    runtime.allocations.lock().unwrap().remove(&scratch);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_entity_replacement_elements_inserted_into_the_dom() {
        let source = "<!DOCTYPE root [<!ELEMENT root (item)><!ELEMENT item EMPTY><!ENTITY item '<item/>'><!ENTITY wrong 'text'>]><root/>";
        for (name, expected) in [("item", 0), ("wrong", 0xc00c_e018), ("missing", XML_PARSE_ERROR)] {
            let model = parse_document(source.into(), false, false, 5000)
                .unwrap_or_else(|error| panic!("parse failed: {}", error.reason));
            let root = document_root(&model).unwrap();
            let Kind::Node(detached, entity) = detached_node(5, name.into(), String::new()).unwrap() else {
                unreachable!();
            };
            {
                let mut nodes = model.nodes.write().unwrap();
                let mut reference = detached.nodes.read().unwrap()[entity].clone();
                reference.parent = Some(root);
                let index = nodes.len();
                nodes.push(reference);
                nodes[root].children.push(index);
            }
            model.structural_edits.store(true, Ordering::Relaxed);
            assert_eq!(validate_model(&model, None).unwrap().code, expected, "{name}");
            assert_eq!(validate_model(&model, Some((&model, root))).unwrap().code, expected, "{name}");
        }
    }

    #[test]
    fn validates_one_id_attribute_per_element_type() {
        let declarations = [
            ("key ID #IMPLIED", 0),
            ("key ID #IMPLIED other ID #IMPLIED", 0xc00c_e017),
            ("key ID 'default'", 0xc00c_e017),
        ];
        for (attributes, expected) in declarations {
            let xml = format!("<!DOCTYPE root [<!ELEMENT root EMPTY><!ATTLIST root {attributes}>]><root/>");
            let model = parse_document(xml, false, false, 5000)
                .unwrap_or_else(|error| panic!("parse failed: {}", error.reason));
            assert_eq!(validate_model(&model, None).unwrap().code, expected, "{attributes}");
        }
    }

    #[test]
    fn validates_notation_declarations_even_when_attribute_is_absent() {
        for (element_model, notation_declarations, attributes, content, expected) in [
            ("ANY", "<!NOTATION gif SYSTEM 'image/gif'>", "format NOTATION (gif) #IMPLIED", " format='gif'", 0),
            ("ANY", "", "format NOTATION (gif) #IMPLIED", "", 0xc00c_e017),
            ("EMPTY", "<!NOTATION gif SYSTEM 'image/gif'>", "format NOTATION (gif) #IMPLIED", "", 0xc00c_e017),
            ("ANY", "<!NOTATION gif SYSTEM 'image/gif'>", "format NOTATION (gif) #IMPLIED other NOTATION (gif) #IMPLIED", "", 0xc00c_e017),
        ] {
            let xml = format!("<!DOCTYPE root [<!ELEMENT root {element_model}>{notation_declarations}<!ATTLIST root {attributes}>]><root{content}/>");
            let model = parse_document(xml, false, false, 5000)
                .unwrap_or_else(|error| panic!("parse failed: {}", error.reason));
            let error = validate_model(&model, None).unwrap();
            assert_eq!(error.code, expected, "{attributes} on {element_model}");
        }
    }

    #[test]
    fn created_element_and_attribute_expose_detached_node_data() {
        let Kind::Node(model, index) = detached_node(1, "p:élément".into(), "urn:mead".into())
            .unwrap_or_else(|status| panic!("{status:#x}")) else { unreachable!() };
        let nodes = model.nodes.read().unwrap();
        let node = &nodes[index];
        assert_eq!((&*node.local, &*node.prefix, &*node.namespace), ("élément", "p", "urn:mead"));
        assert_eq!(model.node_xml(node), r#"<p:élément xmlns:p="urn:mead"/>"#);
        assert!(node.parent.is_none());
        drop(nodes);
        assert!(Kind::Node(model, index).supports(ELEMENT));

        let attribute = detached_node(2, "test".into(), String::new()).unwrap_or_else(|status| panic!("{status:#x}"));
        assert!(attribute.supports(ATTRIBUTE));
        assert!(matches!(attribute, Kind::Node(ref model, id) if model.node_xml(&model.nodes.read().unwrap()[id]) == r#"test="""#));
        for name in ["", "missing:", ":missing", "two:many:parts", "a x='y'", "a/><b"] {
            assert!(matches!(detached_node(1, name.into(), String::new()), Err(INVALID)));
        }
        assert_eq!(creation_type(16, 0xdead_be01), Ok(1));
        assert_eq!(creation_type(2, 0xdead_0002), Ok(2));
    }

    #[test]
    fn clone_subtree_detaches_root_and_preserves_attributes_and_child_order() {
        let source = r#"<outer><item flag=">"><first/><second/></item></outer>"#;
        let model = parse(source.into(), false).unwrap_or_else(|error| panic!("{}", error.reason));
        let outer = model.nodes.read().unwrap()[0].children[0];
        let item = model.nodes.read().unwrap()[outer].children[0];

        let shallow = model.clone_subtree(item, false);
        let shallow_nodes = shallow.nodes.read().unwrap();
        assert_eq!(shallow_nodes.len(), 2);
        let root = &shallow_nodes[0];
        assert!(root.parent.is_none());
        assert!(root.children.is_empty());
        assert_eq!(shallow.node_xml(root), r#"<item flag=">"/>"#);
        let attribute = &shallow_nodes[root.attributes[0]];
        assert_eq!((&*attribute.name, &*attribute.value, attribute.parent), ("flag", ">", Some(0)));

        let deep = model.clone_subtree(item, true);
        let deep_nodes = deep.nodes.read().unwrap();
        let root = &deep_nodes[0];
        assert!(root.parent.is_none());
        assert_eq!(deep.node_xml(root), r#"<item flag=">"><first/><second/></item>"#);
        let names: Vec<_> = root.children.iter().map(|&id| deep_nodes[id].name.as_str()).collect();
        assert_eq!(names, ["first", "second"]);
        assert!(root.children.iter().all(|&id| deep_nodes[id].parent == Some(0)));
        assert_eq!(model.nodes.read().unwrap()[item].parent, Some(outer));

        let empty_document = model.clone_subtree(0, false);
        assert!(empty_document.nodes.read().unwrap()[0].children.is_empty());
        assert_eq!(empty_document.node_xml(&empty_document.nodes.read().unwrap()[0]), "");
        let full_document = model.clone_subtree(0, true);
        assert_eq!(full_document.node_xml(&full_document.nodes.read().unwrap()[0]), source);
    }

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
    fn loads_persisted_xml_and_rewinds_before_reading() {
        let memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let source = memory.base() as u32;
        let stream = source + 4;
        let table = source + 16;
        put(source, table).unwrap();
        put(stream, table).unwrap();
        put(table, [1u32, 0, 2, 3, 0, 5, 6]).unwrap();
        let xml = b"<saved/>";
        for (interface, failure) in [(PERSIST_STREAM, 0), (PERSIST_STREAM_INIT, 0), (PERSIST_STREAM, STREAM_FAILURE)] {
            let mut calls = Vec::new();
            let mut position = 0;
            let result = read_persisted_source(source, stream, |method, args| {
                calls.push(method);
                match method {
                    1 if args[0] == source && guid(args[1]) != interface => Ok(0x80004002),
                    1 => {
                        let expected = if args[0] == source { interface } else { STREAM };
                        assert_eq!(guid(args[1]), expected);
                        put(args[2], args[0]).unwrap();
                        Ok(0)
                    }
                    2 => Ok(1),
                    6 => {
                        assert_eq!(args, [source, stream, 0]);
                        position = xml.len();
                        Ok(failure)
                    }
                    5 => {
                        assert_eq!(args, [stream, 0, 0, 0, 0]);
                        assert_eq!(position, xml.len());
                        position = 0;
                        Ok(0)
                    }
                    3 => {
                        assert_eq!(args[0], stream);
                        assert_eq!(position, 0);
                        unsafe { std::ptr::copy_nonoverlapping(xml.as_ptr(), args[1] as *mut u8, xml.len()) };
                        put(args[3], xml.len() as u32).unwrap();
                        Ok(1)
                    }
                    _ => unreachable!(),
                }
            });
            if failure != 0 {
                assert_eq!(result, Err(failure));
                assert_eq!(calls, [1, 6, 2]);
            } else {
                assert_eq!(result, Ok(Some(Ok("<saved/>".into()))));
                let expected = [1, 6, 2, 5, 1, 3, 2];
                assert_eq!(&calls[usize::from(interface == PERSIST_STREAM_INIT)..], expected);
            }
        }
    }

    #[test]
    fn loads_an_external_dom_and_releases_its_interface_and_xml() {
        let memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
        let unknown = memory.base() as u32;
        let document = unknown + 4;
        let vtable = unknown + 16;
        let xml = unknown + 516;
        put(unknown, vtable).unwrap();
        put(document, vtable).unwrap();
        put(vtable, 1u32).unwrap();
        put(vtable + 8, 2u32).unwrap();
        put(vtable + 34 * 4, 3u32).unwrap();
        let source: Vec<_> = "<root>λ</root>".encode_utf16().collect();
        put(xml - 4, (source.len() * 2) as u32).unwrap();
        unsafe { std::ptr::copy_nonoverlapping(source.as_ptr(), xml as *mut u16, source.len()) };
        for status in [0, STREAM_FAILURE] {
            let mut calls = Vec::new();
            let mut freed = None;
            let result = read_dom_source(unknown, |method, args| {
                calls.push(method);
                match method {
                    1 => {
                        assert_eq!(args[0], unknown);
                        assert_eq!(guid(args[1]), DOCUMENT);
                        put(args[2], document).unwrap();
                        Ok(0)
                    }
                    2 => {
                        assert_eq!(args, [document]);
                        Ok(1)
                    }
                    3 => {
                        assert_eq!(args[0], document);
                        put(args[1], xml).unwrap();
                        Ok(status)
                    }
                    _ => unreachable!(),
                }
            }, |value| freed = Some(value));
            assert_eq!(calls, [1, 3, 2]);
            assert_eq!(freed, Some(xml));
            assert_eq!(result, if status == 0 { Ok(Some("<root>λ</root>".into())) } else { Err(status) });
        }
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
                assert_eq!(result.unwrap().unwrap().unwrap(), source);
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
    fn loads_and_saves_document_paths_through_pe32_bstr() {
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
        let filename = variant_filename(&[0x4008, 0, base + 512, 0]).unwrap().unwrap();
        assert_eq!(parse_file(&text(filename)).unwrap(), "<Short/>");
        assert_eq!(variant_filename(&[0x4008, 0, 0, 0]), Err(INVALID));
        put(base + 512, 0u32).unwrap();
        assert_eq!(variant_filename(&[0x4008, 0, base + 512, 0]), Err(INVALID));
        std::fs::remove_file(path).unwrap();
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
    fn xpath_document_axes_cross_subtrees_in_axis_order() {
        let model = parse("<r><left><item id='a'><inner/></item></left><right><item id='b'/><item id='c'/></right></r>".into(), false)
            .unwrap_or_else(|error| panic!("{}", error.reason));
        let ns = HashMap::new();
        let items = model.select(0, "//item", &ns);
        assert_eq!(model.select(0, "//item[@id='a']/following::item[1]", &ns), [items[1]]);
        assert_eq!(model.select(0, "//item[@id='c']/preceding::item", &ns), items[..2]);
        assert_eq!(model.select(0, "//item[@id='c']/preceding::item[1]", &ns), [items[1]]);
        assert!(model.select(0, "//item[@id='a']/following::inner", &ns).is_empty());
        assert!(model.select(0, "//item[@id='c']/preceding::right", &ns).is_empty());
        assert_eq!(model.select(0, "//item[@id='a']/@id/following::inner", &ns).len(), 1);
    }

    #[test]
    fn xpath_sibling_axes_select_nearest_and_restore_document_order() {
        let model = parse("<r id='root'><item id='a'/><!-- gap --><item id='b'/><item id='c'/></r>".into(), false)
            .unwrap_or_else(|error| panic!("{}", error.reason));
        let namespaces = HashMap::new();
        let items = model.select(0, "/r/item", &namespaces);
        assert_eq!(model.select(0, "/r/item[1]/following-sibling::item[1]", &namespaces), [items[1]]);
        assert_eq!(model.select(0, "/r/item[3]/preceding-sibling::item[1]", &namespaces), [items[1]]);
        assert_eq!(model.select(0, "/r/item[3]/preceding-sibling::item", &namespaces), items[..2]);
        assert_eq!(model.select(0, "/r/item[1]/following-sibling::comment()[1]", &namespaces).len(), 1);
        assert!(model.select(0, "/r/@id/following-sibling::node()", &namespaces).is_empty());
    }

    #[test]
    fn xpath_ancestor_positions_count_nearest_first() {
        let model = parse("<r><group><group><item/></group></group></r>".into(), false)
            .unwrap_or_else(|error| panic!("{}", error.reason));
        let ns = HashMap::new();
        let outer = model.select(0, "/r/group", &ns)[0];
        let inner = model.select(0, "/r/group/group", &ns)[0];
        assert_eq!(model.select(0, "//item/ancestor::group", &ns), [outer, inner]);
        assert_eq!(model.select(0, "//item/ancestor::group[1]", &ns), [inner]);
        assert_eq!(model.select(0, "//item/ancestor::group[last()]", &ns), [outer]);
        assert_eq!(model.select(0, "//item/ancestor-or-self::*[1]", &ns), model.select(0, "//item", &ns));
    }

    #[test]
    fn xpath_child_predicates_compare_element_string_values() {
        let source = "<r xmlns:p='urn:test'><item><p:name>a<b>b</b></p:name></item><item><p:name>c</p:name></item><item/></r>";
        let model = parse(source.into(), false).unwrap_or_else(|error| panic!("{}", error.reason));
        let namespaces = HashMap::from([("q".into(), "urn:test".into())]);
        assert_eq!(model.select(0, "//item[q:name]", &namespaces).len(), 2);
        assert_eq!(model.select(0, "//item[q:name='ab']", &namespaces).len(), 1);
        assert_eq!(model.select(0, "//item[q:name!='ab']", &namespaces).len(), 1);
        assert_eq!(model.select(0, "//item[*]", &namespaces).len(), 2);
        assert_eq!(model.select(0, "/child::r/child::item[child::q:name='ab']", &namespaces).len(), 1);
        assert_eq!(model.select(0, "//child::item[child::q:name]", &namespaces).len(), 2);
        assert!(model.select(0, "//item[name]", &namespaces).is_empty());
    }

    #[test]
    fn xpath_text_predicates_match_direct_text_nodes() {
        let source = "<r><item>a<![CDATA[/b]]></item><item><b>a/b</b></item><item>a/b<!--x-->other</item><item/></r>";
        let model = parse(source.into(), false).unwrap_or_else(|error| panic!("{}", error.reason));
        let namespaces = HashMap::new();
        assert_eq!(model.select(0, "//item[text()]", &namespaces).len(), 2);
        let equal = model.select(0, "//item[text()='a/b']", &namespaces);
        assert_eq!(equal.len(), 2);
        assert_eq!(model.select(0, "//item[.='a/b']", &namespaces).len(), 2);
        assert_eq!(model.select(0, "//item[.!='a/b']", &namespaces).len(), 2);
        let unequal = model.select(0, "//item[text()!='a/b']", &namespaces);
        assert_eq!(unequal, vec![equal[1]]);
    }

    #[test]
    fn xpath_attribute_predicates_resolve_names_and_quoted_separators() {
        let source = "<r xmlns:q='urn:test'><item q:key='a/b|c'/><item key='other'/><item/></r>";
        let model = parse(source.into(), false).unwrap_or_else(|error| panic!("{}", error.reason));
        let namespaces = HashMap::from([("p".into(), "urn:test".into())]);
        assert_eq!(model.select(0, "//item[@p:key='a/b|c']", &namespaces).len(), 1);
        assert_eq!(model.select(0, "//item[@key] | //item[@p:key]", &namespaces).len(), 2);
        assert_eq!(model.select(0, "//item[@key][1]", &namespaces).len(), 1);
        assert!(model.select(0, "//item[1][@key]", &namespaces).is_empty());
        assert_eq!(model.select(0, "//item[@p:key='a/b|c'][1]", &namespaces).len(), 1);
        assert!(model.select(0, "//item[@key][", &namespaces).is_empty());
        assert_eq!(model.select(0, "//item[@key!='missing']", &namespaces).len(), 1);
        assert_eq!(model.select(0, "//item[@p:key != 'different']", &namespaces).len(), 1);
        assert_eq!(model.select(0, "//item[@*!='other']", &namespaces).len(), 1);
        assert!(model.select(0, "//item[@missing!='value']", &namespaces).is_empty());
        assert!(model.select(0, "//item[@key! 'other']", &namespaces).is_empty());
        assert_eq!(model.select(0, "//item[attribute::p:key='a/b|c']/attribute::p:key", &namespaces).len(), 1);
        assert!(model.select(0, "//item[@key='missing']", &namespaces).is_empty());
    }

    #[test]
    fn xpath_numeric_predicates_are_relative_to_each_parent() {
        let source = "<r><g><item id='a'/><item id='b'/></g><g><item id='c'/><item id='d'/></g></r>";
        let model = parse(source.into(), false).unwrap_or_else(|error| panic!("{}", error.reason));
        let namespaces = HashMap::new();
        let selected = model.select(0, "//item[2]/@id", &namespaces);
        let nodes = model.nodes.read().unwrap();
        let values: Vec<_> = selected.iter().map(|&id| nodes[id].value.as_str()).collect();
        assert_eq!(values, ["b", "d"]);
        drop(nodes);
        assert_eq!(model.select(0, "//item[last()]/@id", &namespaces), selected);
        assert_eq!(model.select(0, "//item[position() > 1]/@id", &namespaces), selected);
        assert_eq!(model.select(0, "//item[position() <= 1][last()]", &namespaces).len(), 2);
        let explicit = model.select(0, "/r/descendant::item[2]/@id", &namespaces);
        assert_eq!(explicit, selected[..1]);
        assert_eq!(model.select(0, "/r/descendant-or-self::r", &namespaces), model.select(0, "/r", &namespaces));
        assert!(model.select(0, "/r/descendant::r", &namespaces).is_empty());
        assert!(model.select(0, "//item[0]", &namespaces).is_empty());
    }

    #[test]
    fn xpath_selects_comments_and_processing_instructions() {
        let model = parse("<root><!-- note --><?target data?><item/></root>".into(), false).unwrap_or_else(|error| panic!("{}", error.reason));
        let namespaces = HashMap::new();
        for (query, kind) in [("//comment()", 8), ("//processing-instruction()", 7)] {
            let selected = model.select(0, query, &namespaces);
            assert_eq!(selected.len(), 1);
            assert_eq!(model.nodes.read().unwrap()[selected[0]].kind, kind);
        }
        assert_eq!(model.select(0, "/root/item/parent::root[1]/self::root", &namespaces),
            model.select(0, "/root", &namespaces));
        assert!(model.select(0, "/root/item/parent::root[2]", &namespaces).is_empty());
        assert!(model.select(0, "/root/item/self::root", &namespaces).is_empty());
        assert_eq!(model.select(0, "/root//../item", &namespaces).len(), 1);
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
                .map(|&id| model.nodes.read().unwrap()[id].value.clone())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
        let root = model.nodes.read().unwrap()[0].children[0];
        assert_eq!(model.nodes.read().unwrap()[root].children.len(), 2);
        assert!(parse("<invalid>".into(), false).is_err());
    }
}
