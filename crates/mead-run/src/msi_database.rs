//! Read-only access to the relational tables in an MSI compound file.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const TABLE_MARKER: char = '\u{4840}';
const ALPHABET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn decode_name(encoded: &str) -> String {
    let mut name = String::new();
    for ch in encoded.chars() {
        match ch as u32 {
            value @ 0x3800..=0x47ff => {
                let pair = (value - 0x3800) as usize;
                name.push(ALPHABET[pair & 63] as char);
                name.push(ALPHABET[pair >> 6] as char);
            }
            value @ 0x4800..=0x483f => name.push(ALPHABET[(value - 0x4800) as usize] as char),
            _ => name.push(ch),
        }
    }
    name
}

fn read_stream(file: &mut cfb::CompoundFile<File>, path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.open_stream(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn unsigned(bytes: &[u8]) -> u32 {
    let mut value = [0; 4];
    value[..bytes.len()].copy_from_slice(bytes);
    u32::from_le_bytes(value)
}

struct StringPool {
    strings: Vec<Option<String>>,
    reference_width: usize,
}

impl StringPool {
    fn read(pool: &[u8], data: &[u8]) -> io::Result<Self> {
        let mut entries = pool.chunks_exact(4);
        let header = entries
            .next()
            .ok_or_else(|| invalid("missing MSI string pool header"))?;
        if !entries.remainder().is_empty() {
            return Err(invalid("truncated MSI string pool entry"));
        }
        let flags = unsigned(header);
        let code_page = flags & 0x7fff_ffff;
        let encoding = match code_page {
            0 => Some(encoding_rs::WINDOWS_1252),
            65001 => Some(encoding_rs::UTF_8),
            874 | 1250..=1258 => {
                encoding_rs::Encoding::for_label(format!("windows-{code_page}").as_bytes())
            }
            932 => Some(encoding_rs::SHIFT_JIS),
            936 => Some(encoding_rs::GBK),
            949 => Some(encoding_rs::EUC_KR),
            950 => Some(encoding_rs::BIG5),
            _ => None,
        };
        let mut strings = vec![None];
        let mut remaining = data;
        while let Some(entry) = entries.next() {
            let mut length = unsigned(&entry[..2]) as usize;
            if length == 0 {
                if unsigned(&entry[2..]) == 0 {
                    strings.push(None);
                    continue;
                }
                length = unsigned(
                    entries
                        .next()
                        .ok_or_else(|| invalid("truncated long MSI string length"))?,
                ) as usize;
            }
            let (bytes, rest) = remaining
                .split_at_checked(length)
                .ok_or_else(|| invalid("truncated MSI string data"))?;
            remaining = rest;
            let value = if bytes.is_ascii() {
                String::from_utf8(bytes.to_vec()).unwrap()
            } else {
                encoding
                    .ok_or_else(|| invalid(format!("unsupported MSI code page {code_page}")))?
                    .decode_without_bom_handling_and_without_replacement(bytes)
                    .ok_or_else(|| invalid(format!("invalid MSI string in code page {code_page}")))?
                    .into_owned()
            };
            strings.push(Some(value));
        }
        if !remaining.is_empty() {
            return Err(invalid("unreferenced bytes in MSI string data"));
        }
        Ok(Self {
            strings,
            reference_width: if flags >> 31 == 0 { 2 } else { 3 },
        })
    }

    fn get(&self, index: u32) -> io::Result<&str> {
        self.strings
            .get(index as usize)
            .and_then(Option::as_deref)
            .ok_or_else(|| invalid(format!("invalid MSI string reference {index}")))
    }
}

#[derive(Clone, Copy)]
enum Kind {
    String,
    Int16,
    Int32,
    Binary,
}

impl Kind {
    fn from_flags(flags: i32) -> io::Result<Self> {
        if flags & !0x1000 == 0x0900 {
            return Ok(Self::Binary);
        }
        if flags & 0x0800 != 0 {
            return Ok(Self::String);
        }
        match flags & 0xff {
            2 => Ok(Self::Int16),
            4 => Ok(Self::Int32),
            _ => Err(invalid(format!("unsupported MSI column type {flags:#x}"))),
        }
    }

    fn width(self, string_width: usize) -> usize {
        match self {
            Self::String => string_width,
            Self::Int16 | Self::Binary => 2,
            Self::Int32 => 4,
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Value<'a> {
    Null,
    String(&'a str),
    Integer(i32),
    Binary,
}

fn read_rows<'a>(
    bytes: &[u8],
    columns: &[Kind],
    pool: &'a StringPool,
) -> io::Result<Vec<Vec<Value<'a>>>> {
    let width: usize = columns
        .iter()
        .map(|kind| kind.width(pool.reference_width))
        .sum();
    if width == 0 || bytes.len() % width != 0 {
        return Err(invalid("invalid MSI table size"));
    }
    let count = bytes.len() / width;
    let mut rows: Vec<_> = (0..count)
        .map(|_| Vec::with_capacity(columns.len()))
        .collect();
    let mut remaining = bytes;
    for kind in columns {
        let size = kind.width(pool.reference_width);
        let (column, rest) = remaining.split_at(count * size);
        remaining = rest;
        for (row, raw) in rows.iter_mut().zip(column.chunks_exact(size)) {
            let raw = unsigned(raw);
            let value = if raw == 0 {
                Value::Null
            } else {
                match kind {
                    Kind::String => Value::String(pool.get(raw)?),
                    Kind::Int16 => Value::Integer(raw as i32 - 0x8000),
                    Kind::Int32 => Value::Integer((raw ^ 0x8000_0000) as i32),
                    Kind::Binary => Value::Binary,
                }
            };
            row.push(value);
        }
    }
    Ok(rows)
}

pub(crate) struct Column {
    name: String,
    kind: Kind,
}

pub(crate) struct Database {
    file: cfb::CompoundFile<File>,
    streams: BTreeMap<String, PathBuf>,
    pool: StringPool,
    tables: BTreeMap<String, Vec<Column>>,
}

impl Database {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let mut file = cfb::open(path)?;
        let mut streams = BTreeMap::new();
        for entry in file.read_root_storage().filter(|entry| entry.is_stream()) {
            if let Some(encoded) = entry.name().strip_prefix(TABLE_MARKER) {
                let name = decode_name(encoded);
                if streams
                    .insert(name.clone(), entry.path().to_owned())
                    .is_some()
                {
                    return Err(invalid(format!("duplicate MSI stream {name}")));
                }
            }
        }
        let mut stream = |name: &str| -> io::Result<Vec<u8>> {
            let path = streams
                .get(name)
                .ok_or_else(|| invalid(format!("missing MSI stream {name}")))?;
            read_stream(&mut file, path)
        };
        let pool = StringPool::read(&stream("_StringPool")?, &stream("_StringData")?)?;
        let mut tables = BTreeMap::new();
        if streams.contains_key("_Tables") {
            for row in read_rows(&stream("_Tables")?, &[Kind::String], &pool)? {
                let [Value::String(name)] = row.as_slice() else {
                    return Err(invalid("missing MSI table name"));
                };
                if tables.insert(name.to_string(), Vec::new()).is_some() {
                    return Err(invalid(format!("duplicate MSI table {name}")));
                }
            }
        }
        let mut columns = BTreeMap::<_, BTreeMap<i32, Column>>::new();
        if !tables.is_empty() || streams.contains_key("_Columns") {
            for row in read_rows(
                &stream("_Columns")?,
                &[Kind::String, Kind::Int16, Kind::String, Kind::Int16],
                &pool,
            )? {
                let [Value::String(table), Value::Integer(number), Value::String(name), Value::Integer(flags)] =
                    row.as_slice()
                else {
                    return Err(invalid("invalid MSI column definition"));
                };
                let column = Column {
                    name: name.to_string(),
                    kind: Kind::from_flags(*flags)?,
                };
                if columns
                    .entry(table.to_string())
                    .or_default()
                    .insert(*number, column)
                    .is_some()
                {
                    return Err(invalid(format!(
                        "duplicate column number in MSI table {table}"
                    )));
                }
            }
        }
        for (name, schema) in columns {
            let table = tables
                .get_mut(&name)
                .ok_or_else(|| invalid(format!("undeclared MSI table {name}")))?;
            for (index, column) in schema {
                if index as usize != table.len() + 1 {
                    return Err(invalid(format!(
                        "nonconsecutive columns in MSI table {name}"
                    )));
                }
                table.push(column);
            }
        }
        Ok(Self {
            file,
            streams,
            pool,
            tables,
        })
    }

    pub(crate) fn table(&mut self, name: &str) -> io::Result<(&[Column], Vec<Vec<Value<'_>>>)> {
        let columns = self
            .tables
            .get(name)
            .filter(|columns| !columns.is_empty())
            .ok_or_else(|| invalid(format!("unknown MSI table {name}")))?;
        // MSI storage can omit streams for tables with no rows.
        let bytes = self
            .streams
            .get(name)
            .map(|path| read_stream(&mut self.file, path))
            .transpose()?
            .unwrap_or_default();
        let kinds: Vec<_> = columns.iter().map(|column| column.kind).collect();
        let rows = read_rows(&bytes, &kinds, &self.pool)
            .map_err(|error| invalid(format!("MSI table {name}: {error}")))?;
        Ok((columns, rows))
    }
}

pub fn inspect(path: &Path, table: Option<&str>) -> io::Result<()> {
    use std::io::Write;

    let mut database = Database::open(path)?;
    let mut stdout = io::stdout().lock();
    if let Some(table) = table {
        let (columns, rows) = database.table(table)?;
        let names: Vec<_> = columns.iter().map(|column| column.name.as_str()).collect();
        writeln!(stdout, "{}", names.join("\t"))?;
        for row in rows {
            let fields: Vec<_> = row
                .into_iter()
                .map(|value| match value {
                    Value::Null => String::new(),
                    Value::String(value) => value
                        .replace('\\', "\\\\")
                        .replace('\t', "\\t")
                        .replace('\r', "\\r")
                        .replace('\n', "\\n"),
                    Value::Integer(value) => value.to_string(),
                    Value::Binary => "<binary>".to_owned(),
                })
                .collect();
            writeln!(stdout, "{}", fields.join("\t"))?;
        }
    } else {
        for table in database.tables.keys() {
            writeln!(stdout, "{table}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_mixed_stream_names() {
        assert_eq!(decode_name("\u{380a}\u{483e}名"), "A0.名");
    }

    #[test]
    fn reads_column_major_rows_with_long_string_references() {
        let mut header = 0x8000_04e4u32.to_le_bytes().to_vec();
        header.extend([4, 0, 1, 0, 0, 0, 0, 0]);
        let pool = StringPool::read(&header, b"caf\xe9").unwrap();
        let bytes = [1, 0, 0, 0, 0, 0, 0xff, 0x7f, 0, 0x80];
        assert_eq!(
            read_rows(&bytes, &[Kind::String, Kind::Int16], &pool).unwrap(),
            [
                vec![Value::String("café"), Value::Integer(-1)],
                vec![Value::Null, Value::Integer(0)]
            ]
        );
        assert!(read_rows(&bytes[..9], &[Kind::String, Kind::Int16], &pool).is_err());
        assert!(pool.get(2).is_err());
    }
}
