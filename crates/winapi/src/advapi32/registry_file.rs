use super::{initial_registry, RegValue, Registry};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::{Arc, LazyLock, Mutex};
use std::path::Path;

const HEADER: &[u8] = b"MEADREG\x01";

// Writers replace the registry file while holding registry.lock. Include inode
// and change time so readers also notice in-place changes to the snapshot.
#[derive(PartialEq, Eq)]
struct SnapshotId {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<fs::Metadata> for SnapshotId {
    fn from(metadata: fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

static READ_SNAPSHOT: Mutex<Option<(SnapshotId, Arc<Registry>)>> = Mutex::new(None);

pub(super) fn read<T>(operation: impl FnOnce(&Registry) -> Result<T, i32>) -> Result<T, i32> {
    let store = snapshot()?;
    operation(&store)
}

pub(super) fn snapshot() -> Result<Arc<Registry>, i32> {
    let dir = crate::storage::config_dir().map_err(registry_error)?;
    snapshot_at(&dir)
}

fn snapshot_at(dir: &Path) -> Result<Arc<Registry>, i32> {
    static DEFAULT: LazyLock<Arc<Registry>> = LazyLock::new(|| Arc::new(initial_registry()));
    let _lock = lock_registry(dir, false)?;
    let mut file = match File::open(dir.join("registry.dat")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Arc::clone(&DEFAULT)),
        Err(error) => return Err(registry_error(error)),
    };
    let id = SnapshotId::from(file.metadata().map_err(registry_error)?);
    let mut cache = READ_SNAPSHOT.lock().unwrap();
    if let Some((_, store)) = cache.as_ref().filter(|(cached, _)| *cached == id) {
        return Ok(Arc::clone(store));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(registry_error)?;
    let store = Arc::new(decode(&bytes).ok_or(1015)?);
    *cache = Some((id, Arc::clone(&store)));
    Ok(store)
}

pub(super) fn access<T>(
    write: bool,
    operation: impl FnOnce(&mut Registry) -> Result<T, i32>,
) -> Result<T, i32> {
    let dir = crate::storage::config_dir().map_err(registry_error)?;
    access_at(&dir, write, operation)
}

fn access_at<T>(
    dir: &Path,
    write: bool,
    operation: impl FnOnce(&mut Registry) -> Result<T, i32>,
) -> Result<T, i32> {
    let _lock = lock_registry(dir, write)?;
    let path = dir.join("registry.dat");
    let mut store = match fs::read(&path) {
        Ok(bytes) => decode(&bytes).ok_or(1015)?, // ERROR_REGISTRY_CORRUPT
        Err(error) if error.kind() == io::ErrorKind::NotFound => initial_registry(),
        Err(error) => return Err(registry_error(error)),
    };
    let result = operation(&mut store)?;
    if write {
        let temp = dir.join("registry.dat.tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temp)
            .map_err(registry_error)?;
        encode(&mut file, &store).map_err(registry_error)?;
        file.sync_all().map_err(registry_error)?;
        fs::rename(temp, path).map_err(registry_error)?;
        File::open(dir)
            .and_then(|file| file.sync_all())
            .map_err(registry_error)?;
    }
    Ok(result)
}

fn lock_registry(dir: &Path, write: bool) -> Result<File, i32> {
    fs::create_dir_all(dir).map_err(registry_error)?;
    // Lock a separate file so replacing the snapshot keeps the lock inode stable.
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("registry.lock"))
        .map_err(registry_error)?;
    if write {
        lock.lock()
    } else {
        lock.lock_shared()
    }
    .map_err(registry_error)?;
    Ok(lock)
}

pub(super) fn flush() -> Result<(), i32> {
    let dir = crate::storage::config_dir().map_err(registry_error)?;
    let _lock = lock_registry(&dir, true)?;
    match File::open(dir.join("registry.dat")) {
        Ok(file) => file.sync_all().map_err(registry_error)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(registry_error(error)),
    }
    File::open(&dir).and_then(|file| file.sync_all()).map_err(registry_error)
}

fn registry_error(error: io::Error) -> i32 {
    match error.kind() {
        io::ErrorKind::PermissionDenied => 5, // ERROR_ACCESS_DENIED
        _ => 1016,                            // ERROR_REGISTRY_IO_FAILED
    }
}

fn write_count(file: &mut impl Write, count: usize) -> io::Result<()> {
    let count = u32::try_from(count).map_err(io::Error::other)?;
    file.write_all(&count.to_le_bytes())
}

fn write_bytes(file: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    write_count(file, bytes.len())?;
    file.write_all(bytes)
}

fn encode(file: &mut impl Write, store: &Registry) -> io::Result<()> {
    file.write_all(HEADER)?;
    write_count(file, store.len())?;
    for (path, values) in store {
        write_bytes(file, path.as_bytes())?;
        write_count(file, values.len())?;
        for (name, value) in values {
            write_bytes(file, name.as_bytes())?;
            file.write_all(&value.kind.to_le_bytes())?;
            write_bytes(file, &value.bytes)?;
        }
    }
    Ok(())
}

fn read_u32(bytes: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?))
}

fn read_bytes<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = read_u32(bytes)? as usize;
    bytes.split_off(..len)
}

fn decode(bytes: &[u8]) -> Option<Registry> {
    let mut bytes = bytes.strip_prefix(HEADER)?;
    let mut store = Registry::new();
    let keys = read_u32(&mut bytes)?;
    for _ in 0..keys {
        let path = str::from_utf8(read_bytes(&mut bytes)?).ok()?;
        let count = read_u32(&mut bytes)?;
        let values = store.entry(path.to_owned()).or_default();
        for _ in 0..count {
            let name = str::from_utf8(read_bytes(&mut bytes)?).ok()?;
            let kind = read_u32(&mut bytes)?;
            let data = read_bytes(&mut bytes)?.to_vec();
            values.insert(name.to_owned(), RegValue { kind, bytes: data });
        }
    }
    bytes.is_empty().then_some(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn registry_survives_processes_and_concurrent_writers() {
        const WORKER: &str = "MEAD_REGISTRY_TEST_WORKER";
        const KEY: &str = r"HKCU\software\mead";
        if let Ok(action) = std::env::var(WORKER) {
            match action.as_str() {
                "first" | "second" => access(true, |store| {
                    store.entry(KEY.into()).or_default().insert(
                        action,
                        RegValue {
                            kind: 3,
                            bytes: vec![0, 255, 0],
                        },
                    );
                    Ok(())
                })
                .unwrap(),
                "delete" => access(true, |store| {
                    let values = store.get_mut(KEY).unwrap();
                    assert_eq!(values["first"].kind, 3);
                    assert_eq!(values["first"].bytes, [0, 255, 0]);
                    assert!(values.remove("second").is_some());
                    Ok(())
                })
                .unwrap(),
                "query" => access(false, |store| {
                    let values = &store[KEY];
                    assert_eq!(values["first"].bytes, [0, 255, 0]);
                    assert!(!values.contains_key("second"));
                    Ok(())
                })
                .unwrap(),
                _ => unreachable!(),
            }
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "mead-registry-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let worker = |action: &str| {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "advapi32::registry_file::tests::registry_survives_processes_and_concurrent_writers",
                ])
                .env(WORKER, action)
                .env("MEAD_CONFIG_DIR", &dir)
                .spawn()
                .unwrap()
        };
        let mut first = worker("first");
        let mut second = worker("second");
        assert!(first.wait().unwrap().success());
        assert!(second.wait().unwrap().success());
        assert!(snapshot_at(&dir).unwrap()[KEY].contains_key("second"));
        assert!(worker("delete").wait().unwrap().success());
        assert!(!snapshot_at(&dir).unwrap()[KEY].contains_key("second"));
        assert!(worker("query").wait().unwrap().success());
        fs::remove_dir_all(dir).unwrap();
    }
}
