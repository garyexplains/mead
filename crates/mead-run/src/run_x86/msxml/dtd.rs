//! Attribute type declarations from the XML internal DTD subset.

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

pub(super) fn attribute_types(doctype: &str) -> AttributeTypes {
    let mut types = AttributeTypes::new();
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
        let attributes = types.entry(element.to_owned()).or_default();
        while let Some(attribute) = token(&mut fields) {
            let Some(kind) = token(&mut fields) else {
                break;
            };
            if kind == "NOTATION" && token(&mut fields).is_none() {
                break;
            }
            let Some(default) = token(&mut fields) else {
                break;
            };
            if default == "#FIXED" && token(&mut fields).is_none() {
                break;
            }
            attributes
                .entry(attribute.to_owned())
                .or_insert(kind == "ID");
        }
    }
    types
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
