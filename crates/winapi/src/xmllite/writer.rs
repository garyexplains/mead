use super::{
    INVALID, NO_INTERFACE, UNKNOWN, UNSUPPORTED, Vtable, method, query_stream, release_stream,
};
use std::sync::atomic::{AtomicU32, Ordering};

const XML_WRITER: u128 = 0x30900d4bfe693db64095709d7279fc88;
const BAD_STATE: i32 = 0x8007_139fu32 as i32;
const WRITE_FAULT: i32 = 0x8003_001du32 as i32;

static WRITER_VTABLE: Vtable<32> = Vtable([
    query as _,
    add_ref as _,
    release as _,
    set_output as _,
    get_property as _,
    set_property as _,
    write_attributes as _,
    attribute as _,
    cdata as _,
    char_entity as _,
    chars as _,
    comment as _,
    doc_type as _,
    element_string as _,
    end_document as _,
    end_element as _,
    entity_ref as _,
    full_end_element as _,
    name as _,
    nm_token as _,
    write_attributes as _,
    write_attributes as _,
    processing_instruction as _,
    qualified_name as _,
    raw as _,
    raw_chars as _,
    start_document as _,
    start_element as _,
    string as _,
    surrogate_entity as _,
    whitespace as _,
    flush as _,
]);

struct Element {
    name: String,
    open: bool,
    has_text: bool,
    has_child: bool,
    attributes: Vec<String>,
}

#[repr(C)]
struct Writer {
    vtable: *const *const (),
    refs: AtomicU32,
    output: usize,
    buffer: String,
    sent: usize,
    elements: Vec<Element>,
    indent: bool,
    bom: bool,
    omit_declaration: bool,
    fragment: bool,
    initialized: bool,
    root_written: bool,
    ended: bool,
}

pub unsafe extern "win64" fn CreateXmlWriter(
    iid: *const u128,
    output: *mut usize,
    allocator: usize,
) -> i32 {
    if output.is_null() || iid.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | XML_WRITER) {
        return NO_INTERFACE;
    }
    if allocator != 0 {
        return UNSUPPORTED;
    }
    let writer = Box::new(Writer {
        vtable: WRITER_VTABLE.0.as_ptr(),
        refs: AtomicU32::new(1),
        output: 0,
        buffer: String::new(),
        sent: 0,
        elements: Vec::new(),
        indent: false,
        bom: true,
        omit_declaration: false,
        fragment: false,
        initialized: false,
        root_written: false,
        ended: false,
    });
    unsafe { output.write_unaligned(Box::into_raw(writer) as usize) };
    0
}

unsafe extern "win64" fn query(writer: *mut Writer, iid: *const u128, output: *mut usize) -> i32 {
    if iid.is_null() || output.is_null() {
        return INVALID;
    }
    unsafe { output.write_unaligned(0) };
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | XML_WRITER) {
        return NO_INTERFACE;
    }
    unsafe {
        add_ref(writer);
        output.write_unaligned(writer as usize)
    };
    0
}

unsafe extern "win64" fn add_ref(writer: *mut Writer) -> u32 {
    unsafe { (*writer).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "win64" fn release(writer: *mut Writer) -> u32 {
    let remaining = unsafe { (*writer).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if remaining == 0 {
        let mut writer = unsafe { Box::from_raw(writer) };
        flush(&mut writer);
        unsafe { release_stream(writer.output) };
    }
    remaining
}

unsafe extern "win64" fn set_output(writer: &mut Writer, output: usize) -> i32 {
    let stream = match unsafe { query_stream(output) } {
        Ok(stream) => stream,
        Err(error) => return error,
    };
    let status = flush(writer);
    if status < 0 {
        unsafe { release_stream(stream) };
        return status;
    }
    unsafe { release_stream(std::mem::replace(&mut writer.output, stream)) };
    writer.elements.clear();
    writer.initialized = false;
    writer.root_written = false;
    writer.ended = false;
    0
}

unsafe extern "win64" fn get_property(writer: &Writer, property: u32, output: *mut isize) -> i32 {
    if output.is_null() {
        return INVALID;
    }
    let value = match property {
        1 => writer.indent as isize,
        2 => writer.bom as isize,
        3 => writer.omit_declaration as isize,
        4 => {
            if writer.fragment {
                1
            } else {
                2
            }
        }
        _ => return UNSUPPORTED,
    };
    unsafe { output.write_unaligned(value) };
    0
}

extern "win64" fn set_property(writer: &mut Writer, property: u32, value: isize) -> i32 {
    match property {
        1 => writer.indent = value != 0,
        2 => writer.bom = value != 0,
        3 => writer.omit_declaration = value != 0,
        4 if matches!(value, 1 | 2) && !writer.initialized => writer.fragment = value == 1,
        _ => return UNSUPPORTED,
    }
    0
}

fn escape(output: &mut String, value: &str, attribute: bool) {
    for ch in value.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' if attribute => output.push_str("&quot;"),
            '\t' if attribute => output.push_str("&#x9;"),
            '\n' if attribute => output.push_str("&#xA;"),
            '\r' => output.push_str("&#xD;"),
            ch => output.push(ch),
        }
    }
}

fn valid_char(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn valid_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
        && chars.all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

unsafe fn text(pointer: *const u16) -> String {
    unsafe { mead_rt::wide_to_string(pointer) }.unwrap_or_default()
}

impl Writer {
    fn ready(&self) -> bool {
        self.output != 0 && !self.ended
    }

    fn initialize(&mut self) {
        if !self.initialized && self.bom {
            self.buffer.push('\u{feff}');
        }
        self.initialized = true;
    }

    fn indent(&mut self, depth: usize) {
        self.buffer.push_str("\r\n");
        for _ in 0..depth {
            self.buffer.push_str("  ");
        }
    }

    fn close_start(&mut self) {
        if let Some(element) = self.elements.last_mut().filter(|element| element.open) {
            self.buffer.push('>');
            element.open = false;
        }
    }

    fn begin(&mut self, name: String) -> i32 {
        if !self.ready() || (self.elements.is_empty() && self.root_written && !self.fragment) {
            return BAD_STATE;
        }
        if !valid_name(&name) {
            return INVALID;
        }
        self.initialize();
        self.close_start();
        if let Some(parent) = self.elements.last_mut() {
            parent.has_child = true;
            if self.indent && !parent.has_text {
                self.indent(self.elements.len());
            }
        } else {
            if self.indent && self.buffer.len() > 3 {
                self.indent(0);
            }
            self.root_written = true;
        }
        self.buffer.push('<');
        self.buffer.push_str(&name);
        self.elements.push(Element {
            name,
            open: true,
            has_text: false,
            has_child: false,
            attributes: Vec::new(),
        });
        0
    }

    fn content(&mut self, value: &str, escaped: bool) -> i32 {
        if !self.ready()
            || (!self.fragment
                && self.elements.is_empty()
                && !value
                    .chars()
                    .all(|ch| matches!(ch, ' ' | '\t' | '\r' | '\n')))
        {
            return BAD_STATE;
        }
        if !value.chars().all(valid_char) {
            return INVALID;
        }
        if value.is_empty() {
            return 0;
        }
        self.initialize();
        self.close_start();
        if let Some(element) = self.elements.last_mut() {
            element.has_text = true;
        }
        if escaped {
            escape(&mut self.buffer, value, false);
        } else {
            self.buffer.push_str(value);
        }
        0
    }

    fn end(&mut self, full: bool) -> i32 {
        let Some(element) = self.elements.pop() else {
            return BAD_STATE;
        };
        if element.open && !full {
            self.buffer.push_str(" />");
        } else {
            if element.open {
                self.buffer.push('>');
            }
            if self.indent && element.has_child && !element.has_text {
                self.indent(self.elements.len());
            }
            self.buffer.push_str("</");
            self.buffer.push_str(&element.name);
            self.buffer.push('>');
        }
        0
    }
}

extern "win64" fn start_document(writer: &mut Writer, standalone: u32) -> i32 {
    if standalone > 2 {
        return INVALID;
    }
    if !writer.ready() || writer.initialized || writer.fragment {
        return BAD_STATE;
    }
    writer.initialize();
    if !writer.omit_declaration {
        writer
            .buffer
            .push_str("<?xml version=\"1.0\" encoding=\"utf-8\"");
        match standalone {
            1 => writer.buffer.push_str(" standalone=\"yes\""),
            2 => writer.buffer.push_str(" standalone=\"no\""),
            _ => {}
        }
        writer.buffer.push_str("?>");
    }
    0
}

extern "win64" fn end_document(writer: &mut Writer) -> i32 {
    if !writer.ready() || (!writer.fragment && !writer.root_written) {
        return BAD_STATE;
    }
    while !writer.elements.is_empty() {
        writer.end(false);
    }
    writer.ended = true;
    0
}

unsafe extern "win64" fn start_element(
    writer: &mut Writer,
    prefix: *const u16,
    local: *const u16,
    namespace: *const u16,
) -> i32 {
    if !unsafe { text(prefix) }.is_empty() || !unsafe { text(namespace) }.is_empty() {
        return UNSUPPORTED;
    }
    writer.begin(unsafe { text(local) })
}

unsafe extern "win64" fn attribute(
    writer: &mut Writer,
    prefix: *const u16,
    local: *const u16,
    namespace: *const u16,
    value: *const u16,
) -> i32 {
    if !unsafe { text(prefix) }.is_empty() || !unsafe { text(namespace) }.is_empty() {
        return UNSUPPORTED;
    }
    let local = unsafe { text(local) };
    let value = unsafe { text(value) };
    if !valid_name(&local) || !value.chars().all(valid_char) {
        return INVALID;
    }
    let Some(element) = writer.elements.last_mut().filter(|element| element.open) else {
        return BAD_STATE;
    };
    if element.attributes.contains(&local) {
        return INVALID;
    }
    writer.buffer.push(' ');
    writer.buffer.push_str(&local);
    writer.buffer.push_str("=\"");
    escape(&mut writer.buffer, &value, true);
    writer.buffer.push('"');
    element.attributes.push(local);
    0
}

unsafe extern "win64" fn element_string(
    writer: &mut Writer,
    prefix: *const u16,
    local: *const u16,
    namespace: *const u16,
    value: *const u16,
) -> i32 {
    let value = unsafe { text(value) };
    if !value.chars().all(valid_char) {
        return INVALID;
    }
    let status = unsafe { start_element(writer, prefix, local, namespace) };
    if status < 0 {
        return status;
    }
    writer.content(&value, true);
    writer.end(false)
}

extern "win64" fn end_element(writer: &mut Writer) -> i32 {
    writer.end(false)
}
extern "win64" fn full_end_element(writer: &mut Writer) -> i32 {
    writer.end(true)
}

unsafe extern "win64" fn string(writer: &mut Writer, value: *const u16) -> i32 {
    writer.content(&unsafe { text(value) }, true)
}

unsafe extern "win64" fn raw(writer: &mut Writer, value: *const u16) -> i32 {
    writer.content(&unsafe { text(value) }, false)
}

unsafe fn counted(writer: &mut Writer, value: *const u16, size: u32, escaped: bool) -> i32 {
    if size == 0 {
        return writer.content("", escaped);
    }
    if value.is_null() {
        return INVALID;
    }
    let units: Vec<_> = (0..size as usize)
        .map(|index| unsafe { value.add(index).read_unaligned() })
        .collect();
    let Ok(value) = String::from_utf16(&units) else {
        return INVALID;
    };
    writer.content(&value, escaped)
}

unsafe extern "win64" fn chars(writer: &mut Writer, value: *const u16, size: u32) -> i32 {
    unsafe { counted(writer, value, size, true) }
}
unsafe extern "win64" fn raw_chars(writer: &mut Writer, value: *const u16, size: u32) -> i32 {
    unsafe { counted(writer, value, size, false) }
}

unsafe extern "win64" fn whitespace(writer: &mut Writer, value: *const u16) -> i32 {
    let value = unsafe { text(value) };
    if !value
        .chars()
        .all(|ch| matches!(ch, ' ' | '\t' | '\r' | '\n'))
    {
        return INVALID;
    }
    writer.content(&value, false)
}

unsafe extern "win64" fn name(writer: &mut Writer, value: *const u16) -> i32 {
    let value = unsafe { text(value) };
    if !valid_name(&value) {
        return INVALID;
    }
    writer.content(&value, false)
}

unsafe extern "win64" fn nm_token(writer: &mut Writer, value: *const u16) -> i32 {
    let value = unsafe { text(value) };
    if value.is_empty()
        || !value
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, ':' | '_' | '-' | '.'))
    {
        return INVALID;
    }
    writer.content(&value, false)
}

unsafe extern "win64" fn qualified_name(
    writer: &mut Writer,
    local: *const u16,
    namespace: *const u16,
) -> i32 {
    if !unsafe { text(namespace) }.is_empty() {
        return UNSUPPORTED;
    }
    unsafe { name(writer, local) }
}

unsafe extern "win64" fn cdata(writer: &mut Writer, value: *const u16) -> i32 {
    let value = unsafe { text(value) };
    if value.contains("]]>") {
        return INVALID;
    }
    writer.content(&format!("<![CDATA[{value}]]>"), false)
}

unsafe extern "win64" fn comment(writer: &mut Writer, value: *const u16) -> i32 {
    let value = unsafe { text(value) };
    if value.contains("--") || value.ends_with('-') || !value.chars().all(valid_char) {
        return INVALID;
    }
    if !writer.ready() {
        return BAD_STATE;
    }
    writer.initialize();
    writer.close_start();
    writer.buffer.push_str("<!--");
    writer.buffer.push_str(&value);
    writer.buffer.push_str("-->");
    0
}

unsafe extern "win64" fn processing_instruction(
    writer: &mut Writer,
    target: *const u16,
    value: *const u16,
) -> i32 {
    let target = unsafe { text(target) };
    let value = unsafe { text(value) };
    if !valid_name(&target)
        || target.eq_ignore_ascii_case("xml")
        || value.contains("?>")
        || !value.chars().all(valid_char)
    {
        return INVALID;
    }
    if !writer.ready() {
        return BAD_STATE;
    }
    writer.initialize();
    writer.close_start();
    writer.buffer.push_str(&format!("<?{target} {value}?>"));
    0
}

extern "win64" fn char_entity(writer: &mut Writer, unit: u16) -> i32 {
    let Some(ch) = char::from_u32(u32::from(unit)).filter(|&ch| valid_char(ch)) else {
        return INVALID;
    };
    writer.content(&format!("&#x{:X};", u32::from(ch)), false)
}

extern "win64" fn surrogate_entity(writer: &mut Writer, low: u16, high: u16) -> i32 {
    let Ok(decoded) = String::from_utf16(&[high, low]) else {
        return INVALID;
    };
    let mut chars = decoded.chars();
    let Some(ch) = chars.next().filter(|&ch| u32::from(ch) >= 0x10000) else {
        return INVALID;
    };
    writer.content(&format!("&#x{:X};", u32::from(ch)), false)
}

unsafe extern "win64" fn entity_ref(writer: &mut Writer, entity: *const u16) -> i32 {
    let entity = unsafe { text(entity) };
    if !matches!(entity.as_str(), "amp" | "apos" | "quot" | "lt" | "gt") {
        return UNSUPPORTED;
    }
    writer.content(&format!("&{entity};"), false)
}

extern "win64" fn write_attributes(_: &mut Writer, _: usize, _: i32) -> i32 {
    UNSUPPORTED
}
extern "win64" fn doc_type(
    _: &mut Writer,
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: *const u16,
) -> i32 {
    UNSUPPORTED
}

extern "win64" fn flush(writer: &mut Writer) -> i32 {
    if writer.buffer.is_empty() {
        return 0;
    }
    if writer.output == 0 {
        return BAD_STATE;
    }
    let write: unsafe extern "win64" fn(usize, *const u8, u32, *mut u32) -> i32 =
        unsafe { std::mem::transmute(method(writer.output, 4)) };
    let mut offset = writer.sent;
    let bytes = writer.buffer.as_bytes();
    while offset < bytes.len() {
        let remaining = (bytes.len() - offset).min(u32::MAX as usize);
        let mut written = 0;
        let status = unsafe {
            write(
                writer.output,
                bytes[offset..].as_ptr(),
                remaining as u32,
                &mut written,
            )
        };
        if written as usize > remaining {
            return WRITE_FAULT;
        }
        offset += written as usize;
        writer.sent = offset;
        if status < 0 || written == 0 {
            return if status < 0 { status } else { WRITE_FAULT };
        }
    }
    writer.buffer.clear();
    writer.sent = 0;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_writer_flushes_parseable_utf8_and_escapes_values() {
        let wide = super::super::wide;
        let null = std::ptr::null();
        let stream = unsafe { crate::ole::file_stream::SHCreateMemStream(std::ptr::null(), 0) };
        let mut writer = 0;
        assert_ne!(stream, 0);
        assert_eq!(unsafe { CreateXmlWriter(&XML_WRITER, &mut writer, 0) }, 0);
        let writer = writer as *mut Writer;
        unsafe {
            assert_eq!(set_output(&mut *writer, stream), 0);
            assert_eq!(set_property(&mut *writer, 1, 1), 0);
            assert_eq!(start_document(&mut *writer, 0), 0);
            assert_eq!(
                start_element(&mut *writer, null, wide("xar").as_ptr(), null),
                0
            );
            assert_eq!(
                attribute(
                    &mut *writer,
                    null,
                    wide("name").as_ptr(),
                    null,
                    wide("\"&\n").as_ptr()
                ),
                0
            );
            assert_eq!(
                element_string(
                    &mut *writer,
                    null,
                    wide("file").as_ptr(),
                    null,
                    wide("a&b").as_ptr()
                ),
                0
            );
            assert_eq!(end_document(&mut *writer), 0);
            assert_eq!(flush(&mut *writer), 0);
            assert_eq!(release(writer), 0);
            let seek: unsafe extern "win64" fn(usize, i64, u32, *mut u64) -> i32 =
                std::mem::transmute(method(stream, 5));
            assert_eq!(seek(stream, 0, 0, std::ptr::null_mut()), 0);
        }
        let xml = super::super::read_source(stream).unwrap();
        unsafe { release_stream(stream) };
        let document = roxmltree::Document::parse(&xml).unwrap();
        let root = document.root_element();
        assert_eq!(root.attribute("name"), Some("\"&\n"));
        assert_eq!(root.first_element_child().unwrap().text(), Some("a&b"));
    }
}
