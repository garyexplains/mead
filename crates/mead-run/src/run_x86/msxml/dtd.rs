//! Attribute type declarations from the XML internal DTD subset.

mod content_model;

use std::collections::HashMap;

pub(super) type AttributeTypes = HashMap<String, HashMap<String, bool>>;

fn unquoted(text: &str, target: char) -> Option<usize> {
    let mut quote = None;
    for (offset, ch) in text.char_indices() {
        match (quote, ch) {
            (Some(delimiter), ch) if delimiter == ch => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (None, ch) if ch == target => return Some(offset),
            _ => {}
        }
    }
    None
}

fn token<'a>(text: &mut &'a str) -> Option<&'a str> {
    let rest = text.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let first = rest.chars().next()?;
    let end = match first {
        '\'' | '"' => 1 + rest[1..].find(first)? + 1,
        '(' => rest.find(')')? + 1,
        _ => rest
            .find(|ch: char| ch.is_ascii_whitespace() || ch == '(')
            .unwrap_or(rest.len()),
    };
    *text = &rest[end..];
    Some(&rest[..end])
}

fn declarations(doctype: &str) -> impl Iterator<Item = &str> {
    let mut rest = unquoted(doctype, '[').map_or("", |start| &doctype[start + 1..]);
    std::iter::from_fn(move || {
        loop {
            rest = rest.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
            if rest.starts_with("<!--") || rest.starts_with("<?") {
                let end = if rest.starts_with("<!--") {
                    "-->"
                } else {
                    "?>"
                };
                rest = &rest[rest.find(end)? + end.len()..];
                continue;
            }
            if !rest.starts_with("<!") {
                return None;
            }
            let end = unquoted(rest, '>')? + 1;
            let declaration = &rest[..end];
            rest = &rest[end..];
            return Some(declaration);
        }
    })
}

pub(super) fn element_models(doctype: &str) -> HashMap<&str, &str> {
    let mut elements = HashMap::new();
    for markup in declarations(doctype) {
        let Some(mut fields) = markup.strip_prefix("<!ELEMENT")
            .filter(|fields| fields.starts_with(char::is_whitespace))
        else {
            continue;
        };
        if let Some(name) = token(&mut fields) {
            elements.entry(name).or_insert(fields.trim_end_matches('>').trim());
        }
    }
    elements
}

fn mixed_content_names(declaration: &str) -> Option<Vec<&str>> {
    let body = declaration.strip_prefix('(')?;
    let (body, repeated) = if let Some(body) = body.strip_suffix(")*") {
        (body, true)
    } else {
        (body.strip_suffix(')')?, false)
    };
    let mut parts = body.split('|').map(str::trim);
    if parts.next()? != "#PCDATA" {
        return None;
    }
    let mut names = Vec::new();
    for name in parts {
        if !repeated || !is_xml_name(name) || names.contains(&name) {
            return None;
        }
        names.push(name);
    }
    Some(names)
}

pub(super) fn supports_element_model(declaration: &str) -> bool {
    matches!(declaration, "ANY" | "EMPTY")
        || mixed_content_names(declaration).is_some()
        || content_model::ContentModel::parse(declaration).is_some()
}

pub(super) fn element_content_error(
    declaration: &str, children: &[&super::Node],
) -> Option<u32> {
    if let Some(allowed) = mixed_content_names(declaration) {
        return children.iter().any(|child| child.kind == 1 && !allowed.contains(&child.name.as_str()))
            .then_some(0xc00c_e014);
    }
    let model = content_model::ContentModel::parse(declaration)?;
    if children.iter().any(|child| child.kind == 4 || (child.kind == 3
        && !child.value.chars().all(|ch| matches!(ch, ' ' | '\t' | '\r' | '\n'))))
    {
        return Some(0xc00c_e018);
    }
    let names = children.iter().filter(|child| child.kind == 1).map(|child| child.name.as_str());
    (!model.matches(names)).then_some(if children.is_empty() { 0xc00c_e011 } else { 0xc00c_e014 })
}

fn visit_attributes<'a>(doctype: &'a str, mut visit: impl FnMut(&'a str, &'a str, &'a str, &'a str, Option<&'a str>, Option<&'a str>)) {
    for markup in declarations(doctype) {
        let declaration = &markup[..markup.len() - 1];
        let Some(mut fields) = declaration
            .strip_prefix("<!ATTLIST")
            .filter(|value| value.starts_with(char::is_whitespace))
        else {
            continue;
        };
        let Some(element) = token(&mut fields) else {
            continue;
        };
        while let Some(attribute) = token(&mut fields) {
            let Some(kind) = token(&mut fields) else {
                break;
            };
            let enumeration = if kind == "NOTATION" {
                let Some(values) = token(&mut fields) else { break };
                values
            } else {
                kind
            };
            let enumeration = enumeration.strip_prefix('(').and_then(|values| values.strip_suffix(')'));
            let Some(default) = token(&mut fields) else {
                break;
            };
            let fixed = if default == "#FIXED" {
                let Some(value) = token(&mut fields) else { break };
                Some(value)
            } else {
                None
            };
            visit(element, attribute, kind, default, fixed, enumeration);
        }
    }
}

pub(super) fn attribute_types(doctype: &str) -> AttributeTypes {
    let mut types = AttributeTypes::new();
    visit_attributes(doctype, |element, attribute, kind, _, _, _| {
        types.entry(element.to_owned()).or_default()
            .entry(attribute.to_owned()).or_insert(kind == "ID");
    });
    types
}

pub(super) struct AttributeConstraint<'a> {
    pub kind: &'a str,
    pub required: bool,
    pub default: Option<&'a str>,
    pub fixed: Option<&'a str>,
    pub cdata: bool,
    pub enumeration: Option<&'a str>,
}

pub(super) fn attribute_constraints(doctype: &str) -> HashMap<&str, Vec<(&str, AttributeConstraint<'_>)>> {
    let mut seen = std::collections::HashSet::new();
    let mut constraints = HashMap::<_, Vec<_>>::new();
    visit_attributes(doctype, |element, attribute, kind, default, fixed, enumeration| {
        if !seen.insert((element, attribute)) {
            return;
        }
        let required = default == "#REQUIRED";
        let default = fixed.or_else(|| literal(default).map(|_| default));
        let constraint = AttributeConstraint {
            kind, required, default, fixed, cdata: kind == "CDATA", enumeration,
        };
        constraints.entry(element).or_default().push((attribute, constraint));
    });
    constraints
}

fn xml_name_start(ch: char) -> bool {
        matches!(ch, ':' | 'A'..='Z' | '_' | 'a'..='z' | '\u{c0}'..='\u{d6}'
            | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}'
            | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}'
            | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}'
            | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
}

fn xml_name_char(ch: char) -> bool {
    xml_name_start(ch)
        || matches!(ch, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
}

pub(super) fn is_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(xml_name_start) && chars.all(xml_name_char)
}

pub(super) fn is_xml_nmtoken(token: &str) -> bool {
    !token.is_empty() && token.chars().all(xml_name_char)
}

pub(super) fn decode_attribute_default(doctype: &str, literal: &str) -> Option<String> {
    // Reuse the XML parser for entity expansion and XML attribute normalization.
    let xml = format!("{doctype}<meadDefaultAttribute value={literal}/>");
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let xml = roxmltree::Document::parse_with_options(&xml, options).ok()?;
    xml.root_element().attribute("value").map(str::to_owned)
}

pub(super) fn matches_fixed_attribute(
    doctype: &str, literal: &str, cdata: bool, actual: &str,
) -> Option<bool> {
    let expected = decode_attribute_default(doctype, literal)?;
    if cdata {
        Some(actual == expected)
    } else {
        let tokens = |value| str::split(value, ' ').filter(|token| !token.is_empty());
        Some(tokens(actual).eq(tokens(&expected)))
    }
}

#[derive(Clone, Default)]
pub(super) struct Declaration {
    pub name: String,
    pub kind: u32,
    pub markup: String,
    pub public_id: Option<String>,
    pub system_id: Option<String>,
    pub notation: String,
    pub replacement: String,
}

fn literal(value: &str) -> Option<&str> {
    let delimiter = value.chars().next()?;
    if !matches!(delimiter, '\'' | '"') || value.len() < 2 {
        return None;
    }
    value[1..].strip_suffix(delimiter)
}

pub(super) fn named_declarations(doctype: &str) -> Vec<Declaration> {
    let mut names = std::collections::HashSet::new();
    declarations(doctype)
        .filter_map(|markup| {
            let content = &markup[..markup.len() - 1];
            let (kind, mut fields) = if let Some(fields) = content.strip_prefix("<!ENTITY") {
                (6, fields)
            } else if let Some(fields) = content.strip_prefix("<!NOTATION") {
                (12, fields)
            } else {
                return None;
            };
            let name = token(&mut fields)?;
            if name.starts_with('%') {
                return None;
            }
            let value = token(&mut fields)?;
            let mut item = Declaration {
                name: name.into(),
                kind,
                markup: markup.into(),
                ..Declaration::default()
            };
            match value {
                "PUBLIC" => {
                    item.public_id = Some(literal(token(&mut fields)?)?.into());
                    if let Some(system) = token(&mut fields) {
                        item.system_id = Some(literal(system)?.into());
                    }
                }
                "SYSTEM" => item.system_id = Some(literal(token(&mut fields)?)?.into()),
                literal_value if kind == 6 => item.replacement = literal(literal_value)?.into(),
                _ => return None,
            }
            if kind == 6 && token(&mut fields) == Some("NDATA") {
                item.notation = token(&mut fields)?.into();
            }
            names.insert((kind, name)).then_some(item)
        })
        .collect()
}

#[test]
fn reads_id_declarations_without_confusing_quoted_or_commented_markup() {
    let dtd = r#"<!DOCTYPE root SYSTEM "path[external]" [
        <!-- <!ATTLIST item ignored ID #IMPLIED> -->
        <!ENTITY fake "<!ATTLIST item bogus ID #IMPLIED>">
        <!ATTLIST item mode (a|b) "a" kind NOTATION (gif|png) #IMPLIED
                       title CDATA #FIXED "x > y" key ID #REQUIRED>
        <!ATTLIST item title ID #IMPLIED>
        <!ATTLIST item alias ID #IMPLIED>
    ]>"#;
    let map = attribute_types(dtd);
    assert_eq!(map["item"]["key"], true);
    assert_eq!(map["item"]["alias"], true);
    assert_eq!(map["item"]["title"], false);
    assert!(!map["item"].contains_key("bogus"));
    assert!(!map["item"].contains_key("ignored"));
}
