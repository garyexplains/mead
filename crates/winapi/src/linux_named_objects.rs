//! Named objects shared by a Mead process and the guest processes it launches.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const DIRECTORY_ENV: &str = "MEAD_NAMED_OBJECT_DIR";
static DIRECTORY: OnceLock<Option<(PathBuf, bool)>> = OnceLock::new();

unsafe extern "C" {
    fn atexit(callback: extern "C" fn()) -> i32;
}

extern "C" fn cleanup() {
    if let Some(Some((path, true))) = DIRECTORY.get() {
        let _ = fs::remove_dir_all(path);
    }
}

pub(crate) fn directory() -> io::Result<&'static Path> {
    DIRECTORY
        .get_or_init(|| {
            if let Some(path) = std::env::var_os(DIRECTORY_ENV) {
                return Some((PathBuf::from(path), false));
            }
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?;
            let path = std::env::temp_dir().join(format!(
                "mead-ipc-{}-{}",
                std::process::id(),
                stamp.as_nanos()
            ));
            DirBuilder::new().mode(0o700).create(&path).ok()?;
            unsafe {
                atexit(cleanup);
            }
            Some((path, true))
        })
        .as_ref()
        .map(|(path, _)| path.as_path())
        .ok_or_else(|| io::Error::other("cannot create guest object directory"))
}

pub(crate) fn inherit(command: &mut std::process::Command) {
    if let Some(Some((path, _))) = DIRECTORY.get() {
        command.env(DIRECTORY_ENV, path);
    }
}

pub(crate) struct NamedFile {
    pub file: File,
    created: Option<PathBuf>,
}

impl NamedFile {
    pub(crate) fn open(
        kind: &str,
        name: &str,
        initialize: Option<impl FnOnce(&File) -> io::Result<()>>,
    ) -> io::Result<(Self, bool)> {
        use std::fmt::Write;
        if name.is_empty() || name.len() > 120 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid object name",
            ));
        }
        let mut filename = kind.to_owned();
        for byte in name.bytes() {
            let _ = write!(filename, "{byte:02x}");
        }
        let path = directory()?.join(filename);
        let mut options = OpenOptions::new();
        options.read(true).write(true).mode(0o600);
        if let Some(initialize) = initialize {
            match options.clone().create_new(true).open(&path) {
                Ok(file) => {
                    let entry = Self {
                        file,
                        created: Some(path),
                    };
                    initialize(&entry.file)?;
                    return Ok((entry, true));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Ok((
            Self {
                file: options.open(path)?,
                created: None,
            },
            false,
        ))
    }
}

impl Drop for NamedFile {
    fn drop(&mut self) {
        if let Some(path) = &self.created {
            let _ = fs::remove_file(path);
        }
    }
}
