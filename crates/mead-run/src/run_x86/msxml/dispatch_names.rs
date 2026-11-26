//! Automation names and DISPIDs for the MSXML interfaces exposed by Mead.

pub(super) type Member = (&'static str, i32, &'static [&'static str]);

pub(super) const NODE: &[Member] = &[
    ("nodeName", 2, &["p"]),
    ("nodeValue", 3, &["var1"]),
    ("nodeType", 4, &["domNodeType"]),
    ("parentNode", 6, &["parent"]),
    ("childNodes", 7, &["outList"]),
    ("firstChild", 8, &["domNode"]),
    ("lastChild", 9, &["domNode"]),
    ("previousSibling", 10, &["domNode"]),
    ("nextSibling", 11, &["domNode"]),
    ("attributes", 12, &["attributeMap"]),
    ("insertBefore", 13, &["newNode", "var1", "outOldNode"]),
    ("replaceChild", 14, &["newNode", "oldNode", "outOldNode"]),
    ("removeChild", 15, &["domNode", "oldNode"]),
    ("appendChild", 16, &["newNode", "outNewNode"]),
    ("hasChildNodes", 17, &["pbool"]),
    ("ownerDocument", 18, &["domDocument"]),
    ("cloneNode", 19, &["pbool", "outNode"]),
    ("nodeTypeString", 21, &["p"]),
    ("text", 24, &["p"]),
    ("specified", 22, &["pbool"]),
    ("definition", 23, &["domNode"]),
    ("nodeTypedValue", 25, &["var1"]),
    ("dataType", 26, &["var1"]),
    ("xml", 27, &["p"]),
    ("transformNode", 28, &["domNode", "p"]),
    ("selectNodes", 29, &["p", "outList"]),
    ("selectSingleNode", 30, &["p", "outNode"]),
    ("parsed", 31, &["pbool"]),
    ("namespaceURI", 32, &["p"]),
    ("prefix", 33, &["p"]),
    ("baseName", 34, &["p"]),
    ("transformNodeToObject", 35, &["domNode", "var1"]),
];

pub(super) const DOCUMENT: &[Member] = &[
    ("doctype", 38, &["docType"]),
    ("implementation", 39, &["impl"]),
    ("documentElement", 40, &["domElement"]),
    ("createElement", 41, &["p", "domElement"]),
    ("createDocumentFragment", 42, &["docFrag"]),
    ("createTextNode", 43, &["p", "text"]),
    ("createComment", 44, &["p", "comment"]),
    ("createCDATASection", 45, &["p", "cdata"]),
    ("createProcessingInstruction", 46, &["target", "data", "pi"]),
    ("createAttribute", 47, &["p", "attribute"]),
    ("createEntityReference", 49, &["p", "entityRef"]),
    ("getElementsByTagName", 50, &["p", "resultList"]),
    ("createNode", 54, &["var", "name", "uri", "node"]),
    ("nodeFromID", 56, &["id", "node"]),
    ("load", 58, &["var1", "pbool"]),
    ("readyState", -525, &["value"]),
    ("parseError", 59, &["err"]),
    ("url", 60, &["p"]),
    ("async", 61, &["pbool"]),
    ("abort", 62, &[]),
    ("loadXML", 63, &["p", "pbool"]),
    ("save", 64, &["var1"]),
    ("validateOnParse", 65, &["pbool"]),
    ("resolveExternals", 66, &["pbool"]),
    ("preserveWhiteSpace", 67, &["pbool"]),
    ("onreadystatechange", 68, &["var1"]),
    ("ondataavailable", 69, &["var1"]),
    ("ontransformnode", 70, &["var1"]),
];

pub(super) const DOCUMENT2: &[Member] = &[
    ("namespaces", 200, &["schemaCollection"]),
    ("schemas", 201, &["var1"]),
    ("validate", 202, &["err"]),
    ("setProperty", 203, &["p", "var"]),
    ("getProperty", 204, &["p", "var"]),
];

pub(super) const ELEMENT: &[Member] = &[
    ("tagName", 97, &["p"]),
    ("getAttribute", 99, &["p", "var"]),
    ("setAttribute", 100, &["p", "var"]),
    ("removeAttribute", 101, &["p"]),
    ("getAttributeNode", 102, &["p", "attributeNode"]),
    ("setAttributeNode", 103, &["domAttribute", "attributeNode"]),
    (
        "removeAttributeNode",
        104,
        &["domAttribute", "attributeNode"],
    ),
    ("getElementsByTagName", 105, &["p", "resultList"]),
    ("normalize", 106, &[]),
];

pub(super) const ATTRIBUTE: &[Member] = &[("name", 118, &["p"]), ("value", 120, &["var1"])];

pub(super) const LIST: &[Member] = &[
    ("item", 0, &["lIndex", "outNode"]),
    ("length", 74, &["lLength"]),
    ("nextNode", 76, &["outNode"]),
    ("reset", 77, &[]),
    ("_newEnum", -4, &["ppUnk"]),
];

pub(super) const MAP: &[Member] = &[
    ("getNamedItem", 83, &["p", "outNode"]),
    ("setNamedItem", 84, &["newNode", "outNode"]),
    ("removeNamedItem", 85, &["p", "outNode"]),
    ("item", 0, &["lIndex", "outNode"]),
    ("length", 74, &["lLength"]),
    ("getQualifiedItem", 87, &["name", "uri", "outNode"]),
    ("removeQualifiedItem", 88, &["name", "uri", "outNode"]),
    ("nextNode", 89, &["outNode"]),
    ("reset", 90, &[]),
    ("_newEnum", -4, &["ppUnk"]),
];

pub(super) const ERROR: &[Member] = &[
    ("errorCode", 0, &["errCode"]),
    ("url", 178, &["p"]),
    ("reason", 179, &["p"]),
    ("srcText", 180, &["p"]),
    ("line", 181, &["lineNo"]),
    ("linepos", 182, &["linePos"]),
    ("filepos", 183, &["filePos"]),
];

pub(super) const IMPLEMENTATION: &[Member] =
    &[("hasFeature", 145, &["feature", "version", "pbool"])];

pub(super) const CHARACTER: &[Member] = &[
    ("data", 109, &["p"]),
    ("length", 110, &["len"]),
    ("substringData", 111, &["offset", "count", "p"]),
    ("appendData", 112, &["p"]),
    ("insertData", 113, &["offset", "p"]),
    ("deleteData", 114, &["offset", "count"]),
    ("replaceData", 115, &["offset", "count", "p"]),
];

pub(super) const TEXT: &[Member] = &[("splitText", 123, &["offset", "txtNode"])];

pub(super) const PI: &[Member] = &[("target", 127, &["p"]), ("data", 128, &["p"])];

pub(super) const DOCTYPE: &[Member] = &[
    ("name", 131, &["p"]),
    ("entities", 132, &["entityMap"]),
    ("notations", 133, &["notationMap"]),
];

pub(super) const ENTITY: &[Member] = &[
    ("publicId", 140, &["id1"]),
    ("systemId", 141, &["id1"]),
    ("notationName", 142, &["p"]),
];
pub(super) const NOTATION: &[Member] = &[("publicId", 136, &["id"]), ("systemId", 137, &["id"])];
