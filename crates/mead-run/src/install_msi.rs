//! First Linux MSI profile: a fresh silent installation of PuTTY 0.85 x64.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mead_winapi::{advapi32, storage};

const PUTTY: &str = "{3B0346D3-155D-43E5-9561-B9BE51CF2EB6}";
const VERSION_KEY: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion";
const EXECUTE_ACTIONS: &[&str] = &[
    "AppSearch",
    "CostInitialize",
    "FileCost",
    "CostFinalize",
    "InstallValidate",
    "InstallInitialize",
    "InstallFiles",
    "InstallFinalize",
    "CreateShortcuts",
    "PublishFeatures",
    "PublishProduct",
    "FindRelatedProducts",
    "LaunchConditions",
    "ValidateProductID",
    "MigrateFeatureStates",
    "ProcessComponents",
    "UnpublishFeatures",
    "RemoveRegistryValues",
    "RemoveShortcuts",
    "RemoveEnvironmentStrings",
    "RemoveFiles",
    "WriteRegistryValues",
    "WriteEnvironmentStrings",
    "RegisterUser",
    "RegisterProduct",
    "RemoveExistingProducts",
];

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub(crate) struct TemporaryDirectory(pub(crate) PathBuf);

impl TemporaryDirectory {
    pub(crate) fn new(parent: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let path = parent.join(format!(
            ".mead-msi-{}-{}",
            std::process::id(),
            stamp.as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract(archive: &Path, destination: &Path, files: &[&str]) -> io::Result<()> {
    let status = Command::new("7z")
        .args(["e", "-y", "-bd", "-spd"])
        .arg(format!("-o{}", destination.display()))
        .arg("--")
        .arg(archive)
        .args(files)
        .stdout(Stdio::null())
        .status()
        .map_err(|error| io::Error::other(format!("cannot run 7z: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(invalid(format!(
            "7z could not extract {}",
            archive.display()
        )))
    }
}

struct Database {
    streams: TemporaryDirectory,
    strings: Vec<String>,
}

impl Database {
    fn open(path: &Path) -> io::Result<Self> {
        let streams = TemporaryDirectory::new(&std::env::temp_dir())?;
        extract(
            path,
            &streams.0,
            &[
                "!_StringPool",
                "!_StringData",
                "!Property",
                "!Directory",
                "!Component",
                "!Feature",
                "!FeatureComponents",
                "!File",
                "!Media",
                "!Registry",
                "!InstallExecuteSequence",
                "!RegLocator",
            ],
        )?;
        let pool = fs::read(streams.0.join("!_StringPool"))?;
        let data = fs::read(streams.0.join("!_StringData"))?;
        if !pool.starts_with(&[0xe4, 4, 0, 0]) || pool.len() % 4 != 0 {
            return Err(invalid("unsupported MSI string pool"));
        }
        // Non-ASCII strings become lossy only in UI metadata, which this
        // profile does not use. Reject their use in selected install rows.
        let mut strings = vec![String::new()];
        let mut rest = data.as_slice();
        for entry in pool[4..].chunks_exact(4) {
            let length = u16::from_le_bytes([entry[0], entry[1]]) as usize;
            let (bytes, next) = rest
                .split_at_checked(length)
                .ok_or_else(|| invalid("truncated MSI string data"))?;
            strings.push(if bytes.is_ascii() {
                String::from_utf8(bytes.to_vec()).unwrap()
            } else {
                "\u{fffd}".into()
            });
            rest = next;
        }
        if !rest.is_empty() {
            return Err(invalid("unsupported MSI string pool encoding"));
        }
        Ok(Self { streams, strings })
    }

    /// MSI table streams store each column contiguously.
    fn rows(&self, table: &str, schema: &str) -> io::Result<Vec<Vec<&str>>> {
        let bytes = fs::read(self.streams.0.join(format!("!{table}")))?;
        let width: usize = schema
            .bytes()
            .map(|kind| if kind == b'l' { 4 } else { 2 })
            .sum();
        if bytes.len() % width != 0 {
            return Err(invalid(format!("unexpected MSI {table} layout")));
        }
        let count = bytes.len() / width;
        let mut rows = vec![Vec::with_capacity(schema.len()); count];
        let mut column = bytes.as_slice();
        for kind in schema.bytes() {
            let size = if kind == b'l' { 4 } else { 2 };
            let (values, remaining) = column.split_at(size * count);
            for (row, value) in rows.iter_mut().zip(values.chunks_exact(size)) {
                let value = if kind == b's' {
                    self.strings
                        .get(u16::from_le_bytes(value.try_into().unwrap()) as usize)
                        .ok_or_else(|| invalid(format!("invalid MSI string index in {table}")))?
                } else {
                    // Keep numeric values available as a separate binary column.
                    ""
                };
                row.push(value);
            }
            column = remaining;
        }
        Ok(rows)
    }

    fn numbers(&self, table: &str, schema: &str, index: usize) -> io::Result<Vec<i64>> {
        let bytes = fs::read(self.streams.0.join(format!("!{table}")))?;
        let widths: Vec<_> = schema
            .bytes()
            .map(|kind| if kind == b'l' { 4 } else { 2 })
            .collect();
        let count = bytes.len() / widths.iter().sum::<usize>();
        let start = widths[..index].iter().sum::<usize>() * count;
        let width = widths[index];
        let bias = 1i64 << (width * 8 - 1);
        Ok(bytes[start..start + width * count]
            .chunks_exact(width)
            .map(|value| {
                let raw = if width == 2 {
                    i64::from(u16::from_le_bytes(value.try_into().unwrap()))
                } else {
                    i64::from(u32::from_le_bytes(value.try_into().unwrap()))
                };
                raw - bias
            })
            .collect())
    }
}

pub(crate) fn leaf(name: &str) -> io::Result<&str> {
    let name = name.rsplit('|').next().unwrap_or(name);
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name.is_ascii()
        || name.ends_with([' ', '.'])
        || name
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|".contains(c))
    {
        return Err(invalid(format!(
            "invalid MSI file or directory name {name:?}"
        )));
    }
    Ok(name)
}

fn registry_format(value: &str, files: &HashMap<&str, String>) -> io::Result<String> {
    let mut result = String::new();
    let mut rest = value;
    while let Some((literal, reference)) = rest.split_once('[') {
        let (id, tail) = reference
            .strip_prefix('#')
            .and_then(|reference| reference.split_once(']'))
            .ok_or_else(|| invalid("unsupported formatted MSI registry value"))?;
        result.push_str(literal);
        result.push_str(
            files
                .get(id)
                .ok_or_else(|| invalid("unknown MSI file reference"))?,
        );
        rest = tail;
    }
    result.push_str(rest);
    if !result.is_ascii() || result.starts_with('#') {
        return Err(invalid("unsupported MSI registry value"));
    }
    Ok(result)
}

pub fn run(path: &Path, args: &[String]) -> io::Result<()> {
    if args.len() != 1 || !matches!(args[0].to_ascii_lowercase().as_str(), "/qn" | "/quiet") {
        return Err(invalid(
            "use mead run <package.msi> /qn for a silent install",
        ));
    }
    let (path, _) = storage::initialize_drives(path)?;
    let db = Database::open(&path)?;

    let properties = db.rows("Property", "ss")?;
    if !properties.iter().any(|row| row == &["ProductCode", PUTTY]) {
        return Err(invalid("this silent MSI profile supports PuTTY 0.85 x64"));
    }
    let sequence = db.rows("InstallExecuteSequence", "ssi")?;
    if sequence
        .iter()
        .any(|row| !EXECUTE_ACTIONS.contains(&row[0]) || !row[1].is_empty())
        || !["InstallFiles", "WriteRegistryValues", "InstallFinalize"]
            .iter()
            .all(|action| sequence.iter().any(|row| row[0] == *action))
    {
        return Err(invalid("MSI has an unsupported silent install sequence"));
    }

    for row in db.rows("RegLocator", "sissi")? {
        let key = format!("HKLM\\{}", row[2]);
        if advapi32::installer_registry_string(&key, row[3])?.is_some_and(|value| !value.is_empty())
        {
            return Err(invalid(
                "remove the legacy PuTTY installation before installing this MSI",
            ));
        }
    }

    let dirs = db.rows("Directory", "sss")?;
    let directory = dirs
        .iter()
        .find(|row| row[0] == "INSTALLDIR" && row[1] == "ProgramFiles64Folder")
        .ok_or_else(|| invalid("unsupported MSI installation directory"))?;
    let programs = advapi32::installer_registry_string(VERSION_KEY, "ProgramFilesDir")?
        .unwrap_or_else(|| r"C:\Program Files".to_owned());
    let target = format!(
        "{}\\{}",
        programs.trim_end_matches('\\'),
        leaf(directory[2])?
    );
    let destination = storage::installer_destination(&target)?;
    if destination.symlink_metadata().is_ok() {
        return Err(invalid(format!(
            "{target} already exists; this profile supports fresh installs"
        )));
    }

    let feature_schema = "ssssiisi";
    let feature_rows = db.rows("Feature", feature_schema)?;
    let levels = db.numbers("Feature", feature_schema, 5)?;
    let features: HashSet<_> = feature_rows
        .iter()
        .zip(levels)
        .filter(|(_, level)| *level == 1)
        .map(|(row, _)| row[0])
        .collect();
    let components: HashSet<_> = db
        .rows("FeatureComponents", "ss")?
        .into_iter()
        .filter(|row| features.contains(row[0]))
        .map(|row| row[1])
        .collect();
    let component_rows = db.rows("Component", "sssiss")?;

    let media = db.rows("Media", "ilssss")?;
    let [medium] = media.as_slice() else {
        return Err(invalid("expected one embedded cabinet"));
    };
    let cabinet = leaf(
        medium[3]
            .strip_prefix('#')
            .ok_or_else(|| invalid("expected an embedded cabinet"))?,
    )?;
    extract(&path, &db.streams.0, &[cabinet])?;

    let file_schema = "ssslssil";
    let rows = db.rows("File", file_schema)?;
    let sizes = db.numbers("File", file_schema, 3)?;
    let mut file_paths = HashMap::new();
    let mut file_names = HashSet::new();
    let mut plan = Vec::new();
    for (row, size) in rows.iter().zip(sizes) {
        if !components.contains(row[1]) {
            continue;
        }
        if !component_rows.iter().any(|component| {
            component[0] == row[1] && component[2] == "INSTALLDIR" && component[4].is_empty()
        }) {
            return Err(invalid("unsupported MSI file component"));
        }
        let id = leaf(row[0])?;
        let file = leaf(row[2])?;
        if !file_names.insert(file.to_ascii_lowercase())
            || file_paths.insert(id, format!("{target}\\{file}")).is_some()
        {
            return Err(invalid("duplicate MSI file"));
        }
        plan.push((id, file, u64::try_from(size).map_err(io::Error::other)?));
    }
    if plan.is_empty() {
        return Err(invalid("MSI has no files to install"));
    }

    let registry_schema = "sissss";
    let mut registry = Vec::new();
    for (row, root) in db
        .rows("Registry", registry_schema)?
        .into_iter()
        .zip(db.numbers("Registry", registry_schema, 1)?)
    {
        if !components.contains(row[5]) {
            continue;
        }
        let hive = match root {
            0 => r"HKLM\Software\Classes",
            2 => "HKLM",
            _ => return Err(invalid("unsupported MSI registry root")),
        };
        if !row[2].is_ascii() || !row[3].is_ascii() {
            return Err(invalid("unsupported MSI registry name"));
        }
        registry.push((
            format!("{hive}\\{}", row[2]),
            row[3].to_owned(),
            registry_format(row[4], &file_paths)?,
        ));
    }

    let parent = destination
        .parent()
        .ok_or_else(|| invalid("missing installation parent"))?;
    fs::create_dir_all(parent)?;
    let stage = TemporaryDirectory::new(parent)?;
    let payload = db.streams.0.join("payload");
    fs::create_dir(&payload)?;
    let ids: Vec<_> = plan.iter().map(|(id, _, _)| *id).collect();
    extract(&db.streams.0.join(cabinet), &payload, &ids)?;
    for (id, name, size) in &plan {
        let source = payload.join(id);
        let metadata = source.symlink_metadata()?;
        if !metadata.is_file() || metadata.len() != *size {
            return Err(invalid(format!(
                "MSI cabinet entry {id} has unexpected contents"
            )));
        }
        fs::copy(source, stage.0.join(name))?;
    }
    // Hard-link each staged file into a newly owned directory. Creation
    // fails if another install already owns the destination.
    fs::create_dir(&destination)?;
    let mut copied = Vec::new();
    let result = (|| {
        for (_, name, _) in &plan {
            let installed = destination.join(name);
            fs::hard_link(stage.0.join(name), &installed)?;
            copied.push(installed);
        }
        advapi32::installer_registry_write_strings(registry)
    })();
    if let Err(error) = result {
        for path in copied {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&destination);
        return Err(error);
    }
    #[cfg(debug_assertions)]
    println!("Installed {} PuTTY files in {target}", plan.len());
    #[cfg(debug_assertions)]
    println!("MSI shortcut, PATH, and maintenance actions are outside this profile.");
    Ok(())
}
