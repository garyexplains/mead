//! DOS drive names and current directories for the Linux guest process.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const DRIVE_DEFAULTS: &str =
    "# Drive roots. Relative paths are resolved here.\nC = C\n# D = /path/to/another/drive\n";
const RUNTIME_DEFAULT: &str =
    "# Allow DLLs from shared Windows runtime directories.\nuse_external_runtimes = true\n";
const NETWORK_PROFILE: &str = r"HKCU\Software\Mead\NetworkDrives";

struct Mount {
    root: PathBuf,
    read_only: bool,
    network_identity: Option<(u64, u64)>,
    current: Vec<String>,
}

fn check_network_root(root: &Path, identity: Option<(u64, u64)>) -> io::Result<()> {
    if let Some(expected) = identity {
        let current = fs::metadata(root)?;
        if (current.dev(), current.ino()) != expected {
            return Err(missing_drive());
        }
    }
    Ok(())
}

struct Drives {
    mounts: BTreeMap<u8, Mount>,
    active: u8,
    use_external_runtimes: bool,
}

static DRIVES: OnceLock<Mutex<Drives>> = OnceLock::new();

#[derive(Clone)]
struct DosPath {
    drive: u8,
    parts: Vec<String>,
}

impl DosPath {
    fn name(&self) -> String {
        format!("{}:\\{}", char::from(self.drive), self.parts.join("\\"))
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "unsupported DOS path")
}

fn missing_drive() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "unmapped DOS drive")
}

fn access_denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "path outside writable drive",
    )
}

fn case_insensitive_entry(parent: &Path, name: &str) -> PathBuf {
    let exact = parent.join(name);
    if exact.symlink_metadata().is_ok() {
        return exact;
    }
    fs::read_dir(parent)
        .ok()
        .and_then(|entries| {
            entries.flatten().find(|entry| {
                entry.file_name().to_str()
                    .is_some_and(|entry_name| entry_name.eq_ignore_ascii_case(name))
            })
        })
        .map_or(exact, |entry| entry.path())
}

impl Drives {
    fn parse(&self, raw: &str) -> io::Result<DosPath> {
        self.parse_with_aliases(raw, 0)
    }

    fn parse_with_aliases(&self, raw: &str, depth: u8) -> io::Result<DosPath> {
        let text = raw.replace('/', "\\");
        let extended = text
            .strip_prefix(r"\\?\")
            .or_else(|| text.strip_prefix(r"\??\"));
        let text = extended.unwrap_or(&text);
        if text.starts_with(r"\\")
            || text.starts_with(r"\.\")
            || (extended.is_some()
                && !matches!(text.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic()))
        {
            return Err(invalid_path());
        }
        let (drive, remaining) = match text.as_bytes() {
            [letter, b':', ..] if letter.is_ascii_alphabetic() => {
                (letter.to_ascii_uppercase(), &text[2..])
            }
            _ => (self.active, text),
        };
        if let Some(target) = super::dos_drive_target(drive) {
            let Some(target) = target.strip_prefix(r"\??\") else {
                return Err(invalid_path());
            };
            if depth >= 26
                || !matches!(target.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
            {
                return Err(invalid_path());
            }
            let mut suffix = Vec::new();
            for part in remaining.split('\\') {
                match part {
                    "" | "." => {}
                    ".." => {
                        suffix.pop();
                    }
                    _ => suffix.push(part),
                }
            }
            let expanded = format!("{}\\{}", target.trim_end_matches('\\'), suffix.join("\\"));
            return self.parse_with_aliases(&expanded, depth + 1);
        }
        let mount = self.mounts.get(&drive).ok_or_else(missing_drive)?;
        let mut parts = if remaining.starts_with('\\') {
            Vec::new()
        } else {
            mount.current.clone()
        };
        for part in remaining.split('\\') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ if part.contains([':', '\0']) => return Err(invalid_path()),
                _ => parts.push(part.to_owned()),
            }
        }
        Ok(DosPath { drive, parts })
    }

    fn to_host(&self, path: &DosPath, write: bool) -> io::Result<PathBuf> {
        let mount = &self.mounts[&path.drive];
        if write && mount.read_only {
            return Err(access_denied());
        }
        check_network_root(&mount.root, mount.network_identity)?;
        let mut resolved = mount.root.clone();
        for component in &path.parts {
            let next = case_insensitive_entry(&resolved, component);
            match next.canonicalize() {
                Ok(target) if target.starts_with(&mount.root) => resolved = target,
                Ok(_) => return Err(access_denied()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // Never follow a dangling link when creating a file.
                    if next.symlink_metadata().is_ok() {
                        return Err(access_denied());
                    }
                    resolved = next;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(resolved)
    }

    fn long_path(&self, raw: &str) -> io::Result<String> {
        let text = raw.replace('/', "\\");
        self.parse(&text)?; // Validate the namespace and drive first.
        let namespace = if text.starts_with(r"\\?\") || text.starts_with(r"\??\") { 4 } else { 0 };
        let body = &text[namespace..];
        let prefix = namespace + if body.as_bytes().get(1) == Some(&b':') { 2 } else { 0 };
        let root = prefix + usize::from(text[prefix..].starts_with('\\'));
        let mut dos = self.parse(&text[..root])?;
        let mut output = text[..root].to_owned();
        for (index, part) in text[root..].split('\\').enumerate() {
            if index != 0 {
                output.push('\\');
            }
            match part {
                "" | "." => output.push_str(part),
                ".." => {
                    dos.parts.pop();
                    output.push_str(part);
                }
                _ => {
                    let parent = self.to_host(&dos, false)?;
                    let entry = case_insensitive_entry(&parent, part);
                    entry.symlink_metadata()?;
                    let name = entry.file_name().and_then(|name| name.to_str()).ok_or_else(invalid_path)?;
                    dos.parts.push(name.to_owned());
                    output.push_str(name);
                }
            }
        }
        self.to_host(&dos, false)?.metadata()?;
        Ok(output)
    }

    fn hard_link(&self, source: &str, destination: &str) -> io::Result<()> {
        let mut source = self.parse(source)?;
        let mut destination = self.parse(destination)?;
        if source.drive != destination.drive {
            return Err(io::ErrorKind::CrossesDevices.into());
        }
        let source_name = source.parts.pop().ok_or_else(access_denied)?;
        let destination_name = destination.parts.pop().ok_or_else(access_denied)?;
        let source_dir = self.to_host(&source, true)?;
        let destination_dir = self.to_host(&destination, true)?;
        for parent in [&source_dir, &destination_dir] {
            if !parent.is_dir() {
                return Err(io::ErrorKind::NotADirectory.into());
            }
        }
        // Resolve the parents, leaving the final entries intact. A source
        // symlink is linked as an entry, and a dangling destination still exists.
        let source = case_insensitive_entry(&source_dir, &source_name);
        let destination = case_insensitive_entry(&destination_dir, &destination_name);
        super::create_hard_link(&source, &destination)
    }

    fn from_host(&self, host: &Path) -> Option<DosPath> {
        self.mounts
            .iter()
            .filter_map(|(&drive, mount)| {
                let rest = host.strip_prefix(&mount.root).ok()?;
                let parts: Vec<_> = rest
                    .iter()
                    .map(|part| part.to_str().map(str::to_owned))
                    .collect::<Option<_>>()?;
                Some((mount.root.components().count(), DosPath { drive, parts }))
            })
            .max_by_key(|(depth, dos)| (*depth, std::cmp::Reverse(dos.drive)))
            .map(|(_, dos)| dos)
    }

    fn current(&self) -> DosPath {
        DosPath {
            drive: self.active,
            parts: self.mounts[&self.active].current.clone(),
        }
    }
}

fn read_config(dir: &Path) -> io::Result<String> {
    fs::create_dir_all(dir)?;
    let path = dir.join("mead.conf");
    match fs::read_to_string(&path) {
        Ok(text) => return Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let drives = match fs::read_to_string(dir.join("drives.conf")) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => DRIVE_DEFAULTS.to_owned(),
        Err(error) => return Err(error),
    };
    let text = format!("{RUNTIME_DEFAULT}\n{drives}");
    let temporary = dir.join(format!(".mead.conf.{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(text.as_bytes())?;
        match fs::hard_link(&temporary, &path) {
            Ok(()) => Ok(text),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => fs::read_to_string(&path),
            Err(error) => Err(error),
        }
    })();
    let _ = fs::remove_file(temporary);
    result
}

fn read_drives(dir: &Path, home: Option<&Path>) -> io::Result<Drives> {
    let text = format!("C = C\n{}", read_config(dir)?);
    let mut use_external_runtimes = true;
    let mut roots = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (letter, value) = line.split_once('=').ok_or_else(invalid_path)?;
        if letter.trim().eq_ignore_ascii_case("use_external_runtimes") {
            use_external_runtimes = match value.trim() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "mead.conf: use_external_runtimes must be true or false",
                    ));
                }
            };
            continue;
        }
        let [letter] = letter.trim().as_bytes() else {
            return Err(invalid_path());
        };
        let value = value.trim();
        if !letter.is_ascii_alphabetic() || value.is_empty() {
            return Err(invalid_path());
        }
        let root = if value == "~" || value.starts_with("~/") {
            home.ok_or_else(invalid_path)?
                .join(value.strip_prefix("~/").unwrap_or(""))
        } else {
            dir.join(value)
        };
        roots.insert(letter.to_ascii_uppercase(), root);
    }
    let mounts = roots
        .into_iter()
        .map(|(letter, root)| {
            fs::create_dir_all(&root)?;
            Ok((
                letter,
                Mount {
                    root: root.canonicalize()?,
                    read_only: false,
                    network_identity: None,
                    current: Vec::new(),
                },
            ))
        })
        .collect::<io::Result<_>>()?;
    Ok(Drives {
        mounts,
        active: b'C',
        use_external_runtimes,
    })
}

fn inherited_drive_key(letter: u8) -> String {
    format!("MEAD_INHERITED_DRIVE_{}", char::from(letter))
}

fn inherited_network_drive_key(letter: u8) -> String {
    format!("MEAD_INHERITED_NETWORK_DRIVE_{}", char::from(letter))
}

/// Keep transient drive letters stable when a guest starts another PE.
pub(crate) fn inherit(command: &mut std::process::Command) {
    let Some(drives) = DRIVES.get() else { return };
    let drives = drives.lock().unwrap();
    inherit_mounts(&drives, command);
}

fn inherit_mounts(drives: &Drives, command: &mut std::process::Command) {
    // A child may inherit the host environment of a guest which disconnected
    // a mapping that it received from its own parent.
    for letter in b'A'..=b'Z' {
        command.env_remove(inherited_network_drive_key(letter));
    }
    for (&letter, mount) in &drives.mounts {
        if mount.network_identity.is_some() {
            command.env(inherited_network_drive_key(letter), &mount.root);
        } else if mount.read_only {
            command.env(inherited_drive_key(letter), &mount.root);
        }
    }
}

pub(crate) fn initialize(image: &Path) -> io::Result<(PathBuf, String)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let config = super::config_dir()?;
    let mut drives = read_drives(&config, home.as_deref())?;
    let network_mounts = (b'A'..=b'Z').filter_map(|letter| {
        std::env::var_os(inherited_network_drive_key(letter)).map(|root| (letter, root))
    });
    for (letter, root) in network_mounts {
        let Some(root) = PathBuf::from(root).canonicalize().ok().filter(|root| root.is_dir())
        else { continue };
        if !matches!(smb_connection(&root), Ok(Some(_))) {
            continue;
        }
        if let Ok(mount) = network_mount(root) {
            drives.mounts.entry(letter).or_insert(mount);
        }
    }
    for letter in b'D'..=b'Z' {
        if let Some(root) = std::env::var_os(inherited_drive_key(letter))
            .and_then(|path| PathBuf::from(path).canonicalize().ok())
            .filter(|root| root.is_dir())
        {
            drives.mounts.entry(letter).or_insert(Mount {
                root,
                read_only: true,
                network_identity: None,
                current: Vec::new(),
            });
        }
    }
    if let Some(mounts) = fs::read_to_string("/proc/self/mountinfo").ok()
        .filter(|mounts| mounts.contains(" - cifs ") || mounts.contains(" - smb3 "))
    {
        let names: Vec<_> = (b'A'..=b'Z').map(|letter| char::from(letter).to_string()).collect();
        let keys: Vec<_> = names.iter().map(String::as_str).collect();
        if let Ok(values) = crate::advapi32::registry_values(NETWORK_PROFILE, &keys) {
            for (letter, entry) in (b'A'..=b'Z').zip(values) {
                if drives.mounts.contains_key(&letter) {
                    continue;
                }
                let Some((1, value)) = entry else { continue };
                let units: Vec<_> = value.chunks_exact(2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                    .take_while(|&unit| unit != 0).collect();
                if let Some(mount) = smb_mount_target(&String::from_utf16_lossy(&units), &mounts)
                    .and_then(|root| network_mount(root).ok())
                {
                    drives.mounts.insert(letter, mount);
                }
            }
        }
    }
    if let Some(cwd) = std::env::current_dir()
        .ok()
        .and_then(|cwd| drives.from_host(&cwd))
    {
        drives.active = cwd.drive;
        drives.mounts.get_mut(&cwd.drive).unwrap().current = cwd.parts;
    }
    let dos_name = image.to_str().filter(|name| {
        matches!(
            name.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic()
        )
    });
    let image = if let Some(name) = dos_name {
        drives.to_host(&drives.parse(name)?, false)?
    } else {
        image.to_owned()
    }
    .canonicalize()?;
    if drives.from_host(&image).is_none() {
        let letter = (b'D'..=b'Z')
            .rev()
            .find(|letter| !drives.mounts.contains_key(letter))
            .ok_or_else(missing_drive)?;
        drives.mounts.insert(
            letter,
            Mount {
                root: image.parent().ok_or_else(invalid_path)?.to_path_buf(),
                read_only: true,
                network_identity: None,
                current: Vec::new(),
            },
        );
    }
    let name = drives.from_host(&image).ok_or_else(invalid_path)?.name();
    DRIVES
        .set(Mutex::new(drives))
        .map_err(|_| io::Error::other("DOS drives already initialized"))?;
    Ok((image, name))
}

pub(crate) fn external_dll_allowed(path: &Path) -> bool {
    let Some(drives) = DRIVES.get() else {
        return true;
    };
    let drives = drives.lock().unwrap();
    drives.external_dll_allowed(path)
}

impl Drives {
    fn external_dll_allowed(&self, path: &Path) -> bool {
        if self.use_external_runtimes {
            return true;
        }
        let root = &self.mounts[&b'C'].root;
        !shared_runtime_path(root, path)
            && !path
                .canonicalize()
                .is_ok_and(|absolute| shared_runtime_path(root, &absolute))
    }
}

fn shared_runtime_path(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut components = relative.iter().map(|part| part.to_string_lossy());
    let Some(first) = components.next() else {
        return false;
    };
    if first.eq_ignore_ascii_case("Runtimes") {
        return true;
    }
    let Some(second) = components.next() else {
        return false;
    };
    if first.eq_ignore_ascii_case("Windows") {
        return ["System32", "SysWOW64", "WinSxS", "Microsoft.NET"]
            .iter()
            .any(|name| second.eq_ignore_ascii_case(name));
    }
    ["Program Files", "Program Files (x86)"]
        .iter()
        .any(|name| first.eq_ignore_ascii_case(name))
        && ["dotnet", "Java", "Eclipse Adoptium"]
            .iter()
            .any(|name| second.eq_ignore_ascii_case(name))
}

pub(super) fn dos_device_target(raw: &str) -> Option<String> {
    let drives = DRIVES.get()?.lock().unwrap();
    let path = drives.parse(raw).ok()?;
    Some(format!(r"\??\{}", path.name()))
}

pub(crate) fn host_path(raw: &str, write: bool) -> Option<io::Result<PathBuf>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some(
        drives
            .parse(raw)
            .and_then(|dos| drives.to_host(&dos, write)),
    )
}

pub(super) fn is_read_only(raw: &str) -> bool {
    let Some(drives) = DRIVES.get() else { return false };
    let drives = drives.lock().unwrap();
    drives.parse(raw).is_ok_and(|dos| drives.mounts[&dos.drive].read_only)
}

pub(super) fn hard_link(source: &str, destination: &str) -> Option<io::Result<()>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some(drives.hard_link(source, destination))
}

pub(super) fn move_file(source: &str, target: &str) -> Option<io::Result<()>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some((|| {
        let mut from = drives.parse(source)?;
        let mut to = drives.parse(target)?;
        let from_name = from.parts.pop().ok_or_else(access_denied)?;
        let to_name = to.parts.pop().ok_or_else(access_denied)?;
        let from_parent = drives.to_host(&from, true)?;
        let to_parent = drives.to_host(&to, true)?;
        let source = case_insensitive_entry(&from_parent, &from_name);
        let found = case_insensitive_entry(&to_parent, &to_name);
        if found != source && found.symlink_metadata().is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        super::move_file_no_replace(&source, &to_parent.join(to_name), from.drive != to.drive)
    })())
}

pub(crate) fn writable_directory_entry(raw: &str) -> Option<io::Result<PathBuf>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some((|| {
        let mut path = drives.parse(raw)?;
        let name = path.parts.pop().ok_or_else(access_denied)?;
        let parent = drives.to_host(&path, true)?;
        // Keep the final entry intact so deletion can unlink a symbolic link.
        Ok(case_insensitive_entry(&parent, &name))
    })())
}

pub(crate) fn rename_child(parent: &str, old: &str, new: &str) -> Option<io::Result<()>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some((|| {
        let parent = drives.to_host(&drives.parse(parent)?, true)?;
        let source = case_insensitive_entry(&parent, old);
        let existing = case_insensitive_entry(&parent, new);
        if existing != source && existing.symlink_metadata().is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        super::rename_without_replacement(&source, &parent.join(new))
    })())
}

pub(crate) fn security_path(raw: &str, write: bool) -> Option<io::Result<(PathBuf, PathBuf)>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some((|| {
        let path = drives.parse(raw)?;
        let root = drives.mounts[&path.drive].root.clone();
        Ok((drives.to_host(&path, write)?, root))
    })())
}

pub(crate) fn search_path(raw: &str) -> Option<io::Result<(PathBuf, String)>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some((|| {
        if raw.is_empty() || raw.ends_with(['/', '\\']) {
            return Err(invalid_path());
        }
        let mut path = drives.parse(raw)?;
        let pattern = path.parts.pop().ok_or_else(invalid_path)?;
        Ok((drives.to_host(&path, false)?, pattern))
    })())
}

pub(super) fn long_path(raw: &str) -> Option<io::Result<String>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some(drives.long_path(raw))
}

pub(crate) fn absolute(raw: &str) -> Option<io::Result<String>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some(drives.parse(raw).map(|dos| {
        let mut name = dos.name();
        if raw.ends_with(['/', '\\']) && !dos.parts.is_empty() {
            name.push('\\');
        }
        name
    }))
}

pub(crate) fn guest_path(host: &Path) -> Option<Option<String>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some(drives.from_host(host).map(|dos| dos.name()))
}

pub(crate) fn current() -> Option<String> {
    Some(DRIVES.get()?.lock().unwrap().current().name())
}

pub(crate) fn current_on_drive(drive: u8) -> Option<String> {
    let drives = DRIVES.get()?.lock().unwrap();
    let mount = drives.mounts.get(&drive)?;
    Some(DosPath { drive, parts: mount.current.clone() }.name())
}

pub(crate) fn network_connection(letter: u8) -> Result<String, u32> {
    let drives = DRIVES.get().ok_or(1200u32)?;
    let mount = drives.lock().unwrap().mounts.get(&letter)
        .map(|mount| (mount.root.clone(), mount.network_identity));
    let disconnected = match mount {
        Some((root, identity)) => match check_network_root(&root, identity).and_then(|()| smb_connection(&root)) {
            Ok(Some(name)) => return Ok(name),
            Ok(None) if identity.is_none() => return Err(2250), // ERROR_NOT_CONNECTED
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(1222), // ERROR_NO_NETWORK
            _ => 2250,
        },
        None => 1200, // ERROR_BAD_DEVICE
    };
    let saved = crate::advapi32::installer_registry_string(NETWORK_PROFILE, &char::from(letter).to_string())
        .map_err(|_| 1205u32)?;
    if saved.is_some() {
        return Err(1201); // ERROR_CONNECTION_UNAVAIL
    }
    Err(disconnected)
}

pub(crate) fn smb_connection(root: &Path) -> io::Result<Option<String>> {
    let canonical = root.canonicalize()?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(smb_mount_name(&canonical, &mounts))
}

fn network_mount(root: PathBuf) -> io::Result<Mount> {
    let metadata = fs::metadata(&root)?;
    if !metadata.is_dir() {
        return Err(invalid_path());
    }
    Ok(Mount {
        root,
        read_only: false,
        network_identity: Some((metadata.dev(), metadata.ino())),
        current: Vec::new(),
    })
}

pub(crate) fn connect_smb(letter: u8, remote: &str, remember: bool) -> Result<(), u32> {
    let drives = DRIVES.get().ok_or(1222u32)?;
    let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(|_| 1222u32)?;
    let target = smb_mount_target(remote, &mounts).ok_or(67u32)?; // ERROR_BAD_NET_NAME
    let mount = network_mount(target).map_err(|_| 67u32)?;
    let mut drives = drives.lock().unwrap();
    if drives.mounts.contains_key(&letter) {
        return Err(85); // ERROR_ALREADY_ASSIGNED
    }
    if remember {
        crate::advapi32::installer_registry_write_strings(vec![
            (NETWORK_PROFILE.to_owned(), char::from(letter).to_string(), remote.to_owned()),
        ]).map_err(|_| 1205u32)?; // ERROR_CANNOT_OPEN_PROFILE
    }
    drives.mounts.insert(letter, mount);
    Ok(())
}

pub(crate) fn disconnect_smb(letter: u8, forget: bool) -> Result<(), u32> {
    let mut drives = DRIVES.get().ok_or(2250u32)?.lock().unwrap();
    let active = drives.mounts.get(&letter).is_some_and(|mount| mount.network_identity.is_some());
    let name = char::from(letter).to_string();
    if forget {
        let saved = crate::advapi32::installer_registry_string(NETWORK_PROFILE, &name).map_err(|_| 1205u32)?;
        if !active && saved.is_none() {
            return Err(2250);
        }
        crate::advapi32::remove_registry_value(NETWORK_PROFILE, &name).map_err(|_| 1205u32)?;
    } else if !active {
        return Err(2250); // ERROR_NOT_CONNECTED
    }
    if active {
        drives.mounts.remove(&letter);
        if drives.active == letter {
            drives.active = b'C';
        }
    }
    Ok(())
}

fn smb_mount_target(remote: &str, mounts: &str) -> Option<PathBuf> {
    mounts.lines().filter_map(|line| {
        let (mount, details) = line.split_once(" - ")?;
        if !matches!(details.split_whitespace().next()?, "cifs" | "smb3") {
            return None;
        }
        Some(PathBuf::from(decode_mount_field(mount.split_whitespace().nth(4)?)))
    }).find(|target| {
        smb_mount_name(target, mounts)
            .is_some_and(|name| name.eq_ignore_ascii_case(remote.trim_end_matches('\\')))
    })
}

pub(crate) fn active_drive_root() -> Option<io::Result<PathBuf>> {
    let drives = DRIVES.get()?.lock().unwrap();
    let mount = drives.mounts.get(&drives.active)?;
    Some(check_network_root(&mount.root, mount.network_identity).map(|()| mount.root.clone()))
}

fn decode_mount_field(field: &str) -> std::ffi::OsString {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let mut decoded = Vec::with_capacity(field.len());
    let mut bytes = field.as_bytes().iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            let octal: Vec<_> = bytes.by_ref().take(3).collect();
            if let Ok(text) = std::str::from_utf8(&octal) {
                if let Ok(value) = u8::from_str_radix(text, 8) {
                    decoded.push(value);
                    continue;
                }
            }
            decoded.push(byte);
            decoded.extend(octal);
        } else {
            decoded.push(byte);
        }
    }
    OsString::from_vec(decoded)
}

#[cfg(target_os = "linux")]
fn smb_mount_name(path: &Path, mounts: &str) -> Option<String> {

    let (_, suffix, filesystem, source, root) = mounts.lines().filter_map(|line| {
        let (mount, details) = line.split_once(" - ")?;
        let mut fields = mount.split_whitespace();
        let root = fields.nth(3)?;
        let target = PathBuf::from(decode_mount_field(fields.next()?));
        let suffix = path.strip_prefix(&target).ok()?;
        let mut details = details.split_whitespace();
        Some((target.components().count(), suffix, details.next()?, details.next()?, root))
    }).max_by_key(|entry| entry.0)?;

    if !matches!(filesystem, "cifs" | "smb3") {
        return None;
    }
    let source = decode_mount_field(source);
    let source = source.to_str()?.strip_prefix("//")?;
    let mounted = PathBuf::from(decode_mount_field(root));
    let mut relative = mounted.strip_prefix("/").ok()?.to_path_buf();
    if !suffix.as_os_str().is_empty() {
        relative.push(suffix);
    }
    let mut unc = format!(r"\\{}", source.trim_end_matches('/').replace('/', "\\"));
    if !relative.as_os_str().is_empty() {
        unc.push('\\');
        unc.push_str(&relative.to_str()?.replace('/', "\\"));
    }
    Some(unc)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn network_drive_connection_uses_the_deepest_mount() {
    use std::path::Path;
    let mounts = concat!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
        "2 1 0:4 /team /mnt/shared\\040files rw - cifs //server/share rw\n",
        "3 2 0:5 / /mnt/shared\\040files/local rw - tmpfs tmpfs rw\n",
    );
    assert_eq!(
        smb_mount_name(Path::new("/mnt/shared files/project"), mounts).as_deref(),
        Some(r"\\server\share\team\project"),
    );
    assert_eq!(smb_mount_name(Path::new("/mnt/shared files/local"), mounts), None);
    assert_eq!(
        smb_mount_target(r"\\SERVER\SHARE\team", mounts).as_deref(),
        Some(Path::new("/mnt/shared files")),
    );
    assert_eq!(smb_mount_target(r"\\server\share\missing", mounts), None);
}

pub(crate) fn set_current(raw: &str) -> Option<io::Result<()>> {
    let mut drives = DRIVES.get()?.lock().unwrap();
    Some((|| {
        let dos = drives.parse(raw)?;
        if !drives.to_host(&dos, false)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "not a guest directory",
            ));
        }
        drives.active = dos.drive;
        drives.mounts.get_mut(&dos.drive).unwrap().current = dos.parts;
        Ok(())
    })())
}

pub(crate) fn mask() -> Option<u32> {
    Some(
        DRIVES
            .get()?
            .lock()
            .unwrap()
            .mounts
            .keys()
            .fold(0, |mask, letter| mask | 1 << (letter - b'A')),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_drive_profile_reports_an_offline_mapping() {
        const CHILD: &str = "MEAD_TEST_OFFLINE_NETWORK_PROFILE";
        if std::env::var_os(CHILD).is_some() {
            let path_is_network = |path: &str| {
                let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
                let ansi = std::ffi::CString::new(path).unwrap();
                let result = unsafe { super::super::PathIsNetworkPathW(wide.as_ptr()) };
                assert_eq!(unsafe { super::super::PathIsNetworkPathA(ansi.as_ptr().cast()) }, result);
                result
            };
            initialize(&std::env::current_exe().unwrap()).unwrap();
            assert_eq!(network_connection(b'X'), Err(1200));
            assert_eq!(path_is_network(r"x:\folder"), 0);
            assert_eq!(path_is_network(r"\\server\share"), 1);
            assert_eq!(path_is_network(r"C:\folder"), 0);
            crate::advapi32::installer_registry_write_strings(vec![
                (NETWORK_PROFILE.to_owned(), "X".to_owned(), r"\\mead-offline-test\share".to_owned()),
            ]).unwrap();
            assert_eq!(network_connection(b'X'), Err(1201));
            assert_eq!(path_is_network(r"x:\folder"), 1);
            assert_eq!(super::super::IsNetDrive(23), 1);
            assert_eq!(super::super::IsNetDrive(-1), 0);
            assert_eq!(disconnect_smb(b'X', true), Ok(()));
            assert_eq!(network_connection(b'X'), Err(1200));
            assert_eq!(path_is_network(r"x:\folder"), 0);
            return;
        }
        let fixture = Fixture::new();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "storage::drives::tests::network_drive_profile_reports_an_offline_mapping"])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &fixture.0)
            .env_remove(inherited_drive_key(b'X'))
            .env_remove(inherited_network_drive_key(b'X'))
            .output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    }

    #[test]
    fn child_inherits_network_mappings_and_clears_disconnected_letters() {
        let fixture = Fixture::new();
        let mut drives = read_drives(&fixture.0, None).unwrap();
        let root = fixture.0.join("share");
        fs::create_dir(&root).unwrap();
        drives.mounts.insert(b'X', network_mount(root.clone()).unwrap());
        let mut command = std::process::Command::new("mead");
        let key = inherited_network_drive_key(b'X');
        inherit_mounts(&drives, &mut command);
        assert_eq!(
            command.get_envs().find(|(name, _)| *name == key.as_str()),
            Some((std::ffi::OsStr::new(&key), Some(root.as_os_str()))),
        );
        drives.mounts.remove(&b'X');
        inherit_mounts(&drives, &mut command);
        assert_eq!(
            command.get_envs().find(|(name, _)| *name == key.as_str()),
            Some((std::ffi::OsStr::new(&key), None)),
        );
    }

    #[test]
    fn network_drive_rejects_a_replacement_at_the_mount_path() {
        let fixture = Fixture::new();
        let mut drives = read_drives(&fixture.0, None).unwrap();
        let root = fixture.0.join("share");
        fs::create_dir(&root).unwrap();
        drives.mounts.insert(b'X', network_mount(root.clone()).unwrap());
        let file = drives.parse(r"X:\file.txt").unwrap();
        assert_eq!(drives.to_host(&file, true).unwrap(), root.join("file.txt"));
        fs::rename(&root, fixture.0.join("old-share")).unwrap();
        fs::create_dir(&root).unwrap();
        assert_eq!(drives.to_host(&file, true).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(drives.to_host(&file, false).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("mead-drive-test-{}-{id}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn long_path_preserves_relative_paths_and_recovers_disk_spelling() {
        let fixture = Fixture::new();
        let drives = read_drives(&fixture.0, None).unwrap();
        let root = &drives.mounts[&b'C'].root;
        fs::create_dir(root.join("Setup Files")).unwrap();
        fs::write(root.join("Setup Files/ReadMe.txt"), b"data").unwrap();
        let cases = [
            (r"C:\setup files\readme.txt", r"C:\Setup Files\ReadMe.txt"),
            (r".\setup files\readme.txt", r".\Setup Files\ReadMe.txt"),
            (r"\\?\C:\setup files\readme.txt", r"\\?\C:\Setup Files\ReadMe.txt"),
        ];
        for (input, expected) in cases {
            assert_eq!(drives.long_path(input).unwrap(), expected);
        }
        assert_eq!(drives.long_path("missing").unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn hard_link_preserves_entries_and_drive_boundaries() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let fixture = Fixture::new();
        fs::write(fixture.0.join("mead.conf"), "D = D\n").unwrap();
        let mut drives = read_drives(&fixture.0, None).unwrap();
        let root = &drives.mounts[&b'C'].root;
        fs::create_dir(root.join("Files")).unwrap();
        fs::write(root.join("Source.txt"), b"original").unwrap();
        drives.hard_link(r"c:\source.txt", r"C:\files\Copy.txt").unwrap();
        fs::write(root.join("Files/Copy.txt"), b"updated").unwrap();
        assert_eq!(fs::read(root.join("Source.txt")).unwrap(), b"updated");

        symlink("missing", root.join("Dangling")).unwrap();
        drives.hard_link(r"C:\dangling", r"C:\Linked").unwrap();
        assert_eq!(
            root.join("Linked").symlink_metadata().unwrap().ino(),
            root.join("Dangling").symlink_metadata().unwrap().ino()
        );
        for (destination, expected) in [
            (r"C:\FILES\COPY.TXT", io::ErrorKind::AlreadyExists),
            (r"C:\DANGLING", io::ErrorKind::AlreadyExists),
            (r"C:\missing\copy.txt", io::ErrorKind::NotADirectory),
            (r"D:\copy.txt", io::ErrorKind::CrossesDevices),
        ] {
            assert_eq!(
                drives.hard_link(r"C:\Source.txt", destination).unwrap_err().kind(),
                expected
            );
        }

        symlink(&drives.mounts[&b'D'].root, root.join("Outside")).unwrap();
        assert_eq!(
            drives.hard_link(r"C:\Source.txt", r"C:\Outside\copy.txt").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        drives.mounts.get_mut(&b'C').unwrap().read_only = true;
        assert_eq!(
            drives.hard_link(r"C:\Source.txt", r"C:\Second.txt").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn creates_default_config_and_loads_custom_roots() {
        let fixture = Fixture::new();
        let dir = fixture.0.canonicalize().unwrap();
        let defaults = read_drives(&dir, None).unwrap();
        assert_eq!(defaults.mounts[&b'C'].root, dir.join("C"));
        assert!(defaults.use_external_runtimes);
        let custom = "C = data folder\nD = ~/extra\nuse_external_runtimes = false\n";
        fs::write(dir.join("mead.conf"), custom).unwrap();
        let drives = read_drives(&dir, Some(&dir)).unwrap();
        assert_eq!(drives.mounts[&b'C'].root, dir.join("data folder"));
        assert_eq!(drives.mounts[&b'D'].root, dir.join("extra"));
        assert!(
            !drives.external_dll_allowed(&dir.join("data folder/Windows/System32/runtime.dll"))
        );
        assert!(!drives.external_dll_allowed(&dir.join("data folder/Runtimes/dotnet/runtime.dll")));
        assert!(drives.external_dll_allowed(&dir.join("data folder/Apps/runtime.dll")));
        assert_eq!(fs::read_to_string(dir.join("mead.conf")).unwrap(), custom);
    }

    #[test]
    fn carries_legacy_drive_mappings_into_general_config() {
        let fixture = Fixture::new();
        let legacy = "D = extra\n";
        fs::write(fixture.0.join("drives.conf"), legacy).unwrap();
        let drives = read_drives(&fixture.0, None).unwrap();
        assert!(drives.use_external_runtimes);
        assert_eq!(
            drives.mounts[&b'D'].root,
            fixture.0.canonicalize().unwrap().join("extra")
        );
        assert!(
            fs::read_to_string(fixture.0.join("mead.conf"))
                .unwrap()
                .ends_with(legacy)
        );
    }

    #[test]
    fn resolves_dos_roots_relative_paths_and_case() {
        let fixture = Fixture::new();
        let root = fixture.0.canonicalize().unwrap();
        let c = root.join("C");
        let d = root.join("D");
        fs::create_dir_all(c.join("Setup")).unwrap();
        fs::create_dir(&d).unwrap();
        let drives = Drives {
            mounts: BTreeMap::from([
                (
                    b'C',
                    Mount {
                        root: c.clone(),
                        current: vec!["Setup".into()],
                        read_only: false,
                        network_identity: None,
                    },
                ),
                (
                    b'D',
                    Mount {
                        root: d.clone(),
                        current: Vec::new(),
                        read_only: true,
                        network_identity: None,
                    },
                ),
            ]),
            active: b'C',
            use_external_runtimes: true,
        };
        for input in [
            r"C:hello.txt",
            "hello.txt",
            r"\\?\C:\setup\hello.txt",
            "/setup/hello.txt",
        ] {
            let dos = drives.parse(input).unwrap();
            assert_eq!(
                drives.to_host(&dos, true).unwrap(),
                c.join("Setup/hello.txt")
            );
        }
        let dos = drives.parse(r"C:\..\..\hello.txt").unwrap();
        assert_eq!(drives.to_host(&dos, true).unwrap(), c.join("hello.txt"));
        assert_eq!(drives.from_host(&d).unwrap().name(), "D:\\");
        assert!(drives.parse(r"E:\hello.txt").is_err());
        assert!(drives.parse(r"\\server\share").is_err());
        assert!(drives
            .to_host(&drives.parse("D:hello.txt").unwrap(), true)
            .is_err());
        std::os::unix::fs::symlink(&d, c.join("Outside")).unwrap();
        assert!(drives
            .to_host(&drives.parse(r"C:\Outside\hello.txt").unwrap(), true)
            .is_err());
    }
}
