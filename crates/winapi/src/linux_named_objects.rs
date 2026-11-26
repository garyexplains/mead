//! Named objects shared by a Mead process and the guest processes it launches.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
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
    path: PathBuf,
    lifetime: File,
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
        let directory = directory()?;
        let path = directory.join(&filename);
        let lifetime_path = directory.join(format!("{filename}.ref"));
        let _namespace = lock_namespace(directory)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).mode(0o600);
        let lifetime = options
            .clone()
            .create(true)
            .truncate(false)
            .open(&lifetime_path)?;
        // Keep lifetime locks independent of the locks used for data access.
        // The namespace lock serializes creation, open and last-close cleanup.
        let (file, created) = match lifetime.try_lock() {
            Ok(()) => {
                // A process can exit without running Drop. No shared locks
                // means any state left at this path belongs to an old object.
                remove_if_present(&path)?;
                let Some(initialize) = initialize else {
                    remove_if_present(&lifetime_path)?;
                    return Err(io::Error::from(io::ErrorKind::NotFound));
                };
                let file = options.create_new(true).open(&path)?;
                if let Err(error) = initialize(&file) {
                    let _ = remove_if_present(&path);
                    return Err(error);
                }
                lifetime.unlock()?;
                (file, true)
            }
            Err(TryLockError::WouldBlock) => (options.open(&path)?, false),
            Err(TryLockError::Error(error)) => return Err(error),
        };
        lifetime.lock_shared()?;
        Ok((
            Self {
                file,
                path,
                lifetime,
            },
            created,
        ))
    }
}

fn lock_namespace(directory: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(directory.join(".namespace.lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

impl Drop for NamedFile {
    fn drop(&mut self) {
        let Some(directory) = self.path.parent() else {
            return;
        };
        let Ok(_namespace) = lock_namespace(directory) else {
            return;
        };
        // Release our shared reference before checking for other live handles.
        if self.lifetime.unlock().is_ok() && self.lifetime.try_lock().is_ok() {
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(self.path.with_extension("ref"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn open_test_object(create: bool) -> io::Result<(NamedFile, bool)> {
        NamedFile::open(
            "test-",
            "last-close",
            create.then_some(|file: &File| file.set_len(8)),
        )
    }

    #[test]
    fn child_handle_keeps_name_alive_until_last_close() {
        const CHILD: &str = "MEAD_NAMED_OBJECT_TEST_CHILD";
        const TEST: &str =
            "linux_named_objects::tests::child_handle_keeps_name_alive_until_last_close";
        if std::env::var_os(CHILD).is_some() {
            use std::io::Write;
            let (object, created) = open_test_object(false).unwrap();
            assert!(!created);
            std::io::stdout()
                .write_all(b"named object opened\n")
                .unwrap();
            std::io::stdout().flush().unwrap();
            assert_eq!(
                std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap(),
                0
            );
            drop(object);
            return;
        }

        use std::io::{BufRead, BufReader, Read};
        let (creator, created) = open_test_object(true).unwrap();
        assert!(created);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        inherit(&mut command);
        let mut child = command.spawn().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        assert!(
            stdout
                .by_ref()
                .lines()
                .any(|line| line.unwrap().contains("named object opened"))
        );
        drop(creator);
        let reopened = open_test_object(false);
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let (object, created) = reopened.unwrap();
        assert!(!created);
        drop(object);
        assert!(
            matches!(open_test_object(false), Err(error) if error.kind() == io::ErrorKind::NotFound)
        );
    }
}
