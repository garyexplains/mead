//! DOS drive names and current directories for the Linux guest process.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const DRIVE_DEFAULTS: &str =
    "# Drive roots. Relative paths are resolved here.\nC = C\n# D = /path/to/another/drive\n";
const RUNTIME_DEFAULT: &str =
    "# Allow DLLs from shared Windows runtime directories.\nuse_external_runtimes = true\n";

struct Mount {
    root: PathBuf,
    read_only: bool,
    current: Vec<String>,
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

impl Drives {
    fn parse(&self, raw: &str) -> io::Result<DosPath> {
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
        let mut resolved = mount.root.clone();
        for component in &path.parts {
            let mut next = resolved.join(component);
            if next.symlink_metadata().is_err() {
                if let Ok(entries) = fs::read_dir(&resolved) {
                    if let Some(entry) = entries.flatten().find(|entry| {
                        entry
                            .file_name()
                            .to_str()
                            .is_some_and(|name| name.eq_ignore_ascii_case(component))
                    }) {
                        next = entry.path();
                    }
                }
            }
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

/// Keep transient read-only drive letters stable when a guest starts another PE.
pub(crate) fn inherit(command: &mut std::process::Command) {
    let Some(drives) = DRIVES.get() else { return };
    let drives = drives.lock().unwrap();
    for (&letter, mount) in &drives.mounts {
        if mount.read_only {
            command.env(inherited_drive_key(letter), &mount.root);
        }
    }
}

pub(crate) fn initialize(image: &Path) -> io::Result<(PathBuf, String)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let config = super::config_dir()?;
    let mut drives = read_drives(&config, home.as_deref())?;
    for letter in b'D'..=b'Z' {
        if let Some(root) = std::env::var_os(inherited_drive_key(letter))
            .and_then(|path| PathBuf::from(path).canonicalize().ok())
            .filter(|root| root.is_dir())
        {
            drives.mounts.entry(letter).or_insert(Mount {
                root,
                read_only: true,
                current: Vec::new(),
            });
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

pub(crate) fn host_path(raw: &str, write: bool) -> Option<io::Result<PathBuf>> {
    let drives = DRIVES.get()?.lock().unwrap();
    Some(
        drives
            .parse(raw)
            .and_then(|dos| drives.to_host(&dos, write)),
    )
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
                    },
                ),
                (
                    b'D',
                    Mount {
                        root: d.clone(),
                        current: Vec::new(),
                        read_only: true,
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
