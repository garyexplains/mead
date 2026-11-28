//! XmlLite streams backed by guest COM objects.
mod writer;
use std::{
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};
pub use writer::CreateXmlWriter;

const INVALID: i32 = 0x8007_0057u32 as i32;
const NO_INTERFACE: i32 = 0x8000_4002u32 as i32;
const UNSUPPORTED: i32 = 0x8000_4001u32 as i32;
const BAD_XML: i32 = 0xc00c_ee20u32 as i32;
const LIMIT: usize = 64 * 1024 * 1024;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const SEQUENTIAL_STREAM: u128 = 0x3d774400aa00e5ad11ce2a1c0c733a30;
const XML_READER: u128 = 0x30900d4bfe693db64095709d7279fc81;

struct Vtable<const N: usize>([*const (); N]);
// Function pointers in this vtable are immutable.
unsafe impl<const N: usize> Sync for Vtable<N> {}

static READER_VTABLE: Vtable<26> = Vtable([
    query as _,
    add_ref as _,
    release as _,
    set_input as _,
    get_property as _,
    set_property as _,
    read as _,
    get_node_type as _,
    first_attribute as _,
    next_attribute as _,
    attribute_by_name as _,
    move_to_element as _,
    qualified_name as _,
    namespace_uri as _,
    local_name as _,
    prefix as _,
    get_value as _,
    value_chunk as _,
    base_uri as _,
    is_default as _,
    is_empty_element as _,
    line_number as _,
    line_position as _,
    attribute_count as _,
    depth as _,
    is_eof as _,
]);

#[repr(C)]
struct Reader {
    vtable: *const *const (),
    refs: AtomicU32,
    input: usize,
    events: Vec<Event>,
    source: String,
    position: Option<usize>,
    attribute: Option<usize>,
    value_offset: usize,
    state: u32,
    error: i32,
    max_depth: u32,
}

#[derive(Default)]
struct Name {
    qualified: Vec<u16>,
    local: Vec<u16>,
    prefix: Vec<u16>,
    namespace: Vec<u16>,
}

impl Name {
    fn new(qualified: &str, local: &str, namespace: Option<&str>) -> Self {
        Self {
            qualified: wide(qualified),
            local: wide(local),
            prefix: wide(qualified.split_once(':').map_or("", |(prefix, _)| prefix)),
            namespace: wide(namespace.unwrap_or("")),
        }
    }
}

struct Attribute {
    name: Name,
    value: Vec<u16>,
}

struct Event {
    kind: u32,
    name: Name,
    value: Vec<u16>,
    attributes: Vec<Attribute>,
    empty: bool,
    depth: u32,
    offset: usize,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn tag_name(source: &str) -> &str {
    let name = source.trim_start_matches(['<', '/']);
    name.split(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '='))
        .next()
        .unwrap_or("")
}

fn parse(source: &str, max_depth: u32) -> Result<Vec<Event>, i32> {
    use roxmltree::NodeType;
    let options = roxmltree::ParsingOptions {
        nodes_limit: 500_000,
        ..Default::default()
    };
    let document = roxmltree::Document::parse_with_options(source, options).map_err(|_| BAD_XML)?;
    let mut events = Vec::new();
    let mut pending: Vec<_> = document
        .root()
        .children()
        .rev()
        .map(|node| (node, false, 0))
        .collect();
    while let Some((node, end, depth)) = pending.pop() {
        let range = node.range();
        let raw = &source[range.clone()];
        let mut event = Event {
            kind: 0,
            name: Name::default(),
            value: wide(""),
            attributes: Vec::new(),
            empty: false,
            depth,
            offset: if end {
                raw.rfind("</")
                    .map_or(range.start, |offset| range.start + offset)
            } else {
                range.start
            },
        };
        match node.node_type() {
            NodeType::Root => continue,
            NodeType::Element => {
                let tag = node.tag_name();
                let empty = raw.ends_with("/>") && !node.has_children();
                event.kind = if end { 15 } else { 1 };
                event.empty = empty;
                event.name = Name::new(tag_name(raw), tag.name(), tag.namespace());
                if !end {
                    if max_depth != 0 && depth >= max_depth {
                        return Err(BAD_XML);
                    }
                    if !empty {
                        pending.push((node, true, depth));
                        pending
                            .extend(node.children().rev().map(|child| (child, false, depth + 1)));
                    }
                    for attribute in node.attributes() {
                        let raw = &source[attribute.range()];
                        event.attributes.push(Attribute {
                            name: Name::new(tag_name(raw), attribute.name(), attribute.namespace()),
                            value: wide(attribute.value()),
                        });
                    }
                }
            }
            NodeType::Text => {
                let text = node.text().unwrap_or("");
                event.kind = if raw.starts_with("<![CDATA[") {
                    4
                } else if text
                    .bytes()
                    .all(|c| matches!(c, b' ' | b'\r' | b'\n' | b'\t'))
                {
                    13
                } else {
                    3
                };
                event.value = wide(text);
            }
            NodeType::Comment => {
                event.kind = 8;
                event.value = wide(node.text().unwrap_or(""));
            }
            NodeType::PI => {
                let pi = node.pi().unwrap();
                event.kind = 7;
                event.name = Name::new(pi.target, pi.target, None);
                event.value = wide(pi.value.unwrap_or(""));
            }
        }
        events.push(event);
    }
    Ok(events)
}

unsafe fn method(object: usize, index: usize) -> usize {
    unsafe { (*(object as *const *const usize)).add(index).read() }
}

unsafe fn release_stream(stream: usize) {
    if stream != 0 {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(method(stream, 2)) };
        unsafe { release(stream) };
    }
}

fn read_source(stream: usize) -> Result<String, i32> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let read: unsafe extern "win64" fn(usize, *mut u8, u32, *mut u32) -> i32 =
        unsafe { std::mem::transmute(method(stream, 3)) };
    loop {
        let mut count = 0;
        let status = unsafe { read(stream, buffer.as_mut_ptr(), buffer.len() as u32, &mut count) };
        if status < 0 {
            return Err(status);
        }
        if count == 0 {
            break;
        }
        let count = count as usize;
        if count > buffer.len() || bytes.len() + count > LIMIT {
            return Err(BAD_XML);
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    if let Some(data) = bytes
        .strip_prefix(&[0xff, 0xfe])
        .or_else(|| bytes.strip_prefix(&[0xfe, 0xff]))
    {
        if data.len() % 2 != 0 {
            return Err(BAD_XML);
        }
        let little = bytes[0] == 0xff;
        let units: Vec<_> = data
            .chunks_exact(2)
            .map(|pair| {
                let unit = [pair[0], pair[1]];
                if little {
                    u16::from_le_bytes(unit)
                } else {
                    u16::from_be_bytes(unit)
                }
            })
            .collect();
        return String::from_utf16(&units).map_err(|_| BAD_XML);
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        bytes.drain(..3);
    }
    String::from_utf8(bytes).map_err(|_| BAD_XML)
}

impl Reader {
    fn event(&self) -> Option<&Event> {
        self.position.and_then(|position| self.events.get(position))
    }

    fn attribute(&self) -> Option<&Attribute> {
        self.event()?.attributes.get(self.attribute?)
    }

    fn name(&self) -> Option<&Name> {
        self.attribute()
            .map(|attribute| &attribute.name)
            .or_else(|| self.event().map(|event| &event.name))
    }

    fn value(&self) -> &[u16] {
        self.attribute()
            .map(|attribute| attribute.value.as_slice())
            .or_else(|| self.event().map(|event| event.value.as_slice()))
            .unwrap_or(&[0])
    }

    fn select_attribute(&mut self, index: usize) -> i32 {
        if self
            .event()
            .is_some_and(|event| index < event.attributes.len())
        {
            self.attribute = Some(index);
            self.value_offset = 0;
            0
        } else {
            1
        }
    }
}

pub unsafe extern "win64" fn CreateXmlReader(
    iid: *const u128,
    output: *mut usize,
    allocator: usize,
) -> i32 {
    if output.is_null() || iid.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | XML_READER) {
        return NO_INTERFACE;
    }
    if allocator != 0 {
        return UNSUPPORTED;
    }
    let reader = Box::new(Reader {
        vtable: READER_VTABLE.0.as_ptr(),
        refs: AtomicU32::new(1),
        input: 0,
        events: Vec::new(),
        source: String::new(),
        position: None,
        attribute: None,
        value_offset: 0,
        state: 4,
        error: 0,
        max_depth: 256,
    });
    unsafe { output.write_unaligned(Box::into_raw(reader) as usize) };
    0
}

unsafe extern "win64" fn query(reader: *mut Reader, iid: *const u128, output: *mut usize) -> i32 {
    if output.is_null() || iid.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | XML_READER) {
        return NO_INTERFACE;
    }
    unsafe {
        add_ref(reader);
        output.write_unaligned(reader as usize)
    };
    0
}

unsafe extern "win64" fn add_ref(reader: *mut Reader) -> u32 {
    unsafe { (*reader).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "win64" fn release(reader: *mut Reader) -> u32 {
    let remaining = unsafe { (*reader).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if remaining == 0 {
        let reader = unsafe { Box::from_raw(reader) };
        unsafe { release_stream(reader.input) };
    }
    remaining
}

unsafe fn query_stream(input: usize) -> Result<usize, i32> {
    if input == 0 {
        return Ok(0);
    }
    let mut stream = 0;
    let query: unsafe extern "win64" fn(usize, *const u128, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(input, 0)) };
    let status = unsafe { query(input, &SEQUENTIAL_STREAM, &mut stream) };
    if status < 0 {
        Err(status)
    } else if stream == 0 {
        Err(NO_INTERFACE)
    } else {
        Ok(stream)
    }
}

unsafe extern "win64" fn set_input(reader: &mut Reader, input: usize) -> i32 {
    let stream = match unsafe { query_stream(input) } {
        Ok(stream) => stream,
        Err(error) => return error,
    };
    unsafe { release_stream(std::mem::replace(&mut reader.input, stream)) };
    reader.events.clear();
    reader.source.clear();
    reader.position = None;
    reader.attribute = None;
    reader.value_offset = 0;
    reader.state = if stream == 0 { 4 } else { 0 };
    reader.error = 0;
    0
}

unsafe extern "win64" fn get_property(reader: &Reader, property: u32, output: *mut isize) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    let value = match property {
        1 => 2, // document conformance
        4 => 0, // prohibit DTDs
        5 => reader.state as isize,
        6 => reader.max_depth as isize,
        _ => return UNSUPPORTED,
    };
    unsafe { output.write_unaligned(value) };
    0
}

extern "win64" fn set_property(reader: &mut Reader, property: u32, value: isize) -> i32 {
    match (property, value) {
        (1, 2) | (4, 0) => 0,
        (6, value) if (0..=i64::from(u32::MAX) as isize).contains(&value) => {
            reader.max_depth = value as u32;
            0
        }
        _ => UNSUPPORTED,
    }
}

unsafe extern "win64" fn read(reader: &mut Reader, output: *mut u32) -> i32 {
    if !output.is_null() {
        unsafe { output.write_unaligned(0) };
    }
    if reader.state == 2 {
        return reader.error;
    }
    if matches!(reader.state, 3 | 4) {
        return 1;
    }
    if reader.state == 0 {
        match read_source(reader.input).and_then(|source| {
            let events = parse(&source, reader.max_depth)?;
            Ok((source, events))
        }) {
            Ok((source, events)) => {
                reader.source = source;
                reader.events = events;
            }
            Err(error) => {
                reader.state = 2;
                reader.error = error;
                return error;
            }
        }
    }
    let next = reader.position.map_or(0, |index| index + 1);
    reader.attribute = None;
    reader.value_offset = 0;
    reader.position = None;
    let Some(event) = reader.events.get(next) else {
        reader.state = 3;
        return 1;
    };
    reader.state = 1;
    reader.position = Some(next);
    if !output.is_null() {
        unsafe { output.write_unaligned(event.kind) };
    }
    0
}

unsafe fn number(output: *mut u32, value: u32) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(value) };
    0
}

unsafe extern "win64" fn get_node_type(reader: &Reader, output: *mut u32) -> i32 {
    let kind = if reader.attribute.is_some() {
        2
    } else {
        reader.event().map_or(0, |event| event.kind)
    };
    unsafe { number(output, kind) }
}

extern "win64" fn first_attribute(reader: &mut Reader) -> i32 {
    reader.select_attribute(0)
}
extern "win64" fn next_attribute(reader: &mut Reader) -> i32 {
    reader.select_attribute(reader.attribute.map_or(0, |index| index + 1))
}

unsafe extern "win64" fn attribute_by_name(
    reader: &mut Reader,
    local: *const u16,
    namespace: *const u16,
) -> i32 {
    let Some(local) = (unsafe { mead_rt::wide_to_string(local) }) else {
        return INVALID;
    };
    let namespace = unsafe { mead_rt::wide_to_string(namespace) }.unwrap_or_default();
    let local = wide(&local);
    let namespace = wide(&namespace);
    let index = reader.event().and_then(|event| {
        event.attributes.iter().position(|attribute| {
            attribute.name.local == local && attribute.name.namespace == namespace
        })
    });
    index.map_or(1, |index| reader.select_attribute(index))
}

extern "win64" fn move_to_element(reader: &mut Reader) -> i32 {
    reader.value_offset = 0;
    if reader.attribute.take().is_some() {
        0
    } else {
        1
    }
}

unsafe fn string_result(output: *mut *const u16, length: *mut u32, data: &[u16]) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    let data = if data.is_empty() { &[0] } else { data };
    unsafe {
        output.write_unaligned(data.as_ptr());
        if !length.is_null() {
            length.write_unaligned(data.len() as u32 - 1);
        }
    }
    0
}

macro_rules! name_property {
    ($function:ident, $field:ident) => {
        unsafe extern "win64" fn $function(
            reader: &Reader,
            output: *mut *const u16,
            length: *mut u32,
        ) -> i32 {
            unsafe {
                string_result(
                    output,
                    length,
                    reader.name().map_or(&[], |name| &name.$field),
                )
            }
        }
    };
}
name_property!(qualified_name, qualified);
name_property!(local_name, local);
name_property!(namespace_uri, namespace);
name_property!(prefix, prefix);

unsafe extern "win64" fn get_value(
    reader: &Reader,
    output: *mut *const u16,
    length: *mut u32,
) -> i32 {
    unsafe { string_result(output, length, reader.value()) }
}

unsafe extern "win64" fn value_chunk(
    reader: &mut Reader,
    output: *mut u16,
    capacity: u32,
    written: *mut u32,
) -> i32 {
    if output.is_null() || written.is_null() {
        return INVALID;
    }
    let value = reader.value();
    let remaining = &value[reader.value_offset..value.len() - 1];
    let take = remaining.len().min(capacity as usize);
    unsafe {
        ptr::copy_nonoverlapping(remaining.as_ptr(), output, take);
        written.write_unaligned(take as u32);
    }
    reader.value_offset += take;
    if take == 0 { 1 } else { 0 }
}

unsafe extern "win64" fn base_uri(_: &Reader, output: *mut *const u16, length: *mut u32) -> i32 {
    unsafe { string_result(output, length, &[0]) }
}

extern "win64" fn is_default(_: &Reader) -> i32 {
    0
}
extern "win64" fn is_empty_element(reader: &Reader) -> i32 {
    i32::from(reader.attribute.is_none() && reader.event().is_some_and(|event| event.empty))
}
extern "win64" fn is_eof(reader: &Reader) -> i32 {
    i32::from(reader.state == 3)
}

macro_rules! event_number {
    ($function:ident, $value:expr) => {
        unsafe extern "win64" fn $function(reader: &Reader, output: *mut u32) -> i32 {
            unsafe { number(output, reader.event().map_or(0, $value)) }
        }
    };
}
unsafe extern "win64" fn line_number(reader: &Reader, output: *mut u32) -> i32 {
    let line = reader.event().map_or(0, |event| {
        1 + reader.source.as_bytes()[..event.offset]
            .iter()
            .filter(|&&byte| byte == b'\n')
            .count() as u32
    });
    unsafe { number(output, line) }
}

unsafe extern "win64" fn line_position(reader: &Reader, output: *mut u32) -> i32 {
    let column = reader.event().map_or(0, |event| {
        1 + reader.source[..event.offset]
            .rsplit('\n')
            .next()
            .unwrap_or("")
            .chars()
            .count() as u32
    });
    unsafe { number(output, column) }
}
event_number!(attribute_count, |event| event.attributes.len() as u32);
unsafe extern "win64" fn depth(reader: &Reader, output: *mut u32) -> i32 {
    unsafe {
        number(
            output,
            reader.event().map_or(0, |event| {
                event.depth + u32::from(reader.attribute.is_some())
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_reader_walks_elements_attributes_and_end_of_stream() {
        let xml =
            br#"<root><file mode="r>"><name>x&amp;y</name><empty flag="&gt;"/></file></root>"#;
        let stream =
            unsafe { crate::ole::file_stream::SHCreateMemStream(xml.as_ptr(), xml.len() as u32) };
        assert_ne!(stream, 0);
        let mut reader = 0;
        assert_eq!(unsafe { CreateXmlReader(&XML_READER, &mut reader, 0) }, 0);
        let reader = reader as *mut Reader;
        let mut kind = 0;
        let mut value = ptr::null();
        unsafe {
            assert_eq!(set_input(&mut *reader, stream), 0);
            release_stream(stream);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(kind, 1);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(first_attribute(&mut *reader), 0);
            assert_eq!(get_value(&*reader, &mut value, ptr::null_mut()), 0);
            assert_eq!(mead_rt::wide_to_string(value).as_deref(), Some("r>"));
            assert_eq!(next_attribute(&mut *reader), 1);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(kind, 3);
            assert_eq!(get_value(&*reader, &mut value, ptr::null_mut()), 0);
            assert_eq!(mead_rt::wide_to_string(value).as_deref(), Some("x&y"));
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(kind, 15);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(kind, 1);
            assert_eq!(is_empty_element(&*reader), 1);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(kind, 15);
            assert_eq!(read(&mut *reader, &mut kind), 0);
            assert_eq!(kind, 15);
            assert_eq!(read(&mut *reader, &mut kind), 1);
            assert_eq!(is_eof(&*reader), 1);
            assert_eq!(release(reader), 0);
        }
    }
}
