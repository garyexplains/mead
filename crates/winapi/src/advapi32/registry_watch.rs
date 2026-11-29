//! Registry and resolver change notifications shared by the guest's watchers.

use super::{group_policy, registry_file, registry_watch_snapshot, Registry};
use crate::sync::{duplicate_event_for_signal, ResetEvent, SetEvent};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};

const RESOLVER: &str = "/etc/resolv.conf";
static HUB: Mutex<Option<Hub>> = Mutex::new(None);
#[cfg(test)]
static KEY_REGISTERED: std::sync::Condvar = std::sync::Condvar::new();

struct Hub {
    store: Arc<Registry>,
    resolver: String,
    keys: Vec<KeyWatch>,
}

enum Completion {
    Event(usize),
    Sync(mpsc::Sender<i32>),
}

impl Completion {
    fn signal(&self, status: i32) {
        match self {
            Self::Event(event) => {
                SetEvent(*event);
                crate::storage::CloseHandle(*event);
            }
            Self::Sync(sender) => {
                let _ = sender.send(status);
            }
        }
    }
}

struct KeyWatch {
    key: usize,
    path: String,
    recursive: bool,
    filter: u32,
    watches_resolver: bool,
    baseline: (bool, Registry),
    completion: Completion,
}

// Install the directory watch before reading the baseline. Registration and
// processing share this lock so a write racing with registration is observed.
fn with_hub<T>(operation: impl FnOnce(&mut Hub) -> Result<T, i32>) -> Result<T, i32> {
    let mut slot = HUB.lock().unwrap();
    if slot.is_none() {
        let directory = crate::storage::config_dir().map_err(|_| 1016)?;
        fs::create_dir_all(&directory).map_err(|_| 1016)?;
        let sources = Sources::new(directory, PathBuf::from(RESOLVER)).map_err(|_| 1016)?;
        let store = registry_file::snapshot()?;
        let resolver = fs::read_to_string(RESOLVER).unwrap_or_default();
        std::thread::Builder::new()
            .name("mead-registry-watch".into())
            .spawn(move || observe(sources))
            .map_err(|_| 8)?;
        *slot = Some(Hub {
            store,
            resolver,
            keys: Vec::new(),
        });
    }
    operation(slot.as_mut().unwrap())
}

pub(super) fn with_snapshot<T>(
    operation: impl FnOnce(&Registry) -> Result<T, i32>,
) -> Result<T, i32> {
    with_hub(|hub| {
        hub.refresh(registry_file::snapshot()?, None);
        operation(&hub.store)
    })
}

pub(super) fn register_key(
    key: usize,
    predefined: bool,
    recursive: bool,
    filter: u32,
    event: usize,
    asynchronous: bool,
) -> i32 {
    let receiver = with_hub(|hub| {
        if !predefined && !super::OPEN_KEYS.lock().unwrap().contains_key(&key) {
            return Err(6);
        }
        let path = super::resolve_key_path(key, std::ptr::null());
        let watches_resolver = path == super::TCPIP_PARAMETERS
            || recursive
                && super::TCPIP_PARAMETERS
                    .strip_prefix(&path)
                    .is_some_and(|rest| rest.starts_with('\\'));
        let resolver = watches_resolver.then(|| fs::read_to_string(RESOLVER).unwrap_or_default());
        hub.refresh(registry_file::snapshot()?, resolver);
        let resolver = watches_resolver.then_some(hub.resolver.as_str());
        let baseline = registry_watch_snapshot(&hub.store, &path, recursive, filter, resolver);
        let (completion, receiver) = if asynchronous {
            let event = duplicate_event_for_signal(event).map_err(|error| error as i32)?;
            ResetEvent(event);
            (Completion::Event(event), None)
        } else {
            let (sender, receiver) = mpsc::channel();
            (Completion::Sync(sender), Some(receiver))
        };
        hub.keys.push(KeyWatch {
            key,
            path,
            recursive,
            filter,
            watches_resolver,
            baseline,
            completion,
        });
        #[cfg(test)]
        KEY_REGISTERED.notify_all();
        Ok(receiver)
    });
    match receiver {
        Ok(Some(receiver)) => receiver.recv().unwrap_or(1016),
        Ok(None) => 0,
        Err(error) => error,
    }
}

pub(super) fn key_closed(key: usize) {
    if let Some(hub) = HUB.lock().unwrap().as_mut() {
        hub.keys.retain(|watch| {
            if watch.key != key {
                return true;
            }
            watch.completion.signal(0);
            false
        });
    }
}

fn observe(mut sources: Sources) {
    loop {
        let changes = sources.wait();
        let mut slot = HUB.lock().unwrap();
        let Ok(changes) = changes else {
            if let Some(hub) = slot.take() {
                for watch in hub.keys {
                    watch.completion.signal(1016); // ERROR_REGISTRY_IO_FAILED
                }
            }
            return;
        };
        let hub = slot.as_mut().unwrap();
        let store = if changes.registry {
            registry_file::snapshot()
        } else {
            Ok(Arc::clone(&hub.store))
        };
        let Ok(store) = store else {
            let status = store.unwrap_err();
            for watch in hub.keys.drain(..) {
                watch.completion.signal(status);
            }
            continue;
        };
        let resolver = changes
            .resolver
            .then(|| fs::read_to_string(&sources.resolver).unwrap_or_default());
        hub.refresh(store, resolver);
    }
}

impl Hub {
    fn refresh(&mut self, store: Arc<Registry>, resolver: Option<String>) {
        let registry_changed = !Arc::ptr_eq(&store, &self.store);
        let resolver_changed = resolver
            .as_ref()
            .is_some_and(|config| *config != self.resolver);
        if let Some(resolver) = resolver {
            self.resolver = resolver;
        }
        if registry_changed {
            group_policy::registry_changed(&store);
        }
        self.keys.retain(|watch| {
            if !registry_changed && !(watch.watches_resolver && resolver_changed) {
                return true;
            }
            let resolver = watch.watches_resolver.then_some(self.resolver.as_str());
            if watch.baseline
                == registry_watch_snapshot(
                    &store,
                    &watch.path,
                    watch.recursive,
                    watch.filter,
                    resolver,
                )
            {
                return true;
            }
            watch.completion.signal(0);
            false
        });
        self.store = store;
    }
}

const LOST_WATCH: u32 =
    libc::IN_IGNORED | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_UNMOUNT;
const DIRECTORY_EVENTS: u32 = libc::IN_MOVED_TO
    | libc::IN_MOVED_FROM
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;
const FILE_EVENTS: u32 =
    libc::IN_CLOSE_WRITE | libc::IN_ATTRIB | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;

struct Watch {
    descriptor: i32,
    name: Option<Vec<u8>>,
    registry: bool,
}

#[derive(Default)]
struct Changes {
    registry: bool,
    resolver: bool,
}

impl Changes {
    const BOTH: Self = Self {
        registry: true,
        resolver: true,
    };

    fn any(&self) -> bool {
        self.registry || self.resolver
    }
}

struct Sources {
    fd: OwnedFd,
    registry: PathBuf,
    resolver: PathBuf,
    watches: Vec<Watch>,
}

fn inotify() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Sources {
    fn new(directory: PathBuf, resolver: PathBuf) -> io::Result<Self> {
        let mut sources = Self {
            fd: inotify()?,
            registry: directory.join("registry.dat"),
            resolver,
            watches: Vec::new(),
        };
        sources.install()?;
        Ok(sources)
    }

    fn install(&mut self) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        watch_file(fd, &mut self.watches, &self.registry, true)?;
        watch_file(fd, &mut self.watches, &self.resolver, false)
    }

    fn rearm(&mut self) -> io::Result<Changes> {
        let replacement = inotify()?;
        let previous = std::mem::replace(&mut self.fd, replacement);
        self.watches.clear();
        self.install()?;
        drop(previous);
        // Refresh both snapshots after the new queue is armed.
        Ok(Changes::BOTH)
    }

    fn wait(&mut self) -> io::Result<Changes> {
        loop {
            let fd = self.fd.as_raw_fd();
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if poll.revents & libc::POLLIN == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }

            let mut changes = Changes::default();
            let mut rearm = false;
            let mut buffer = [0u8; 8192];
            let size = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if size <= 0 {
                if size < 0
                    && matches!(
                        io::Error::last_os_error().kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    )
                {
                    continue;
                }
                return Err(if size < 0 {
                    io::Error::last_os_error()
                } else {
                    io::Error::from_raw_os_error(libc::EIO)
                });
            }
            let mut bytes = &buffer[..size as usize];
            let header = std::mem::size_of::<libc::inotify_event>();
            while bytes.len() >= header {
                let event = unsafe {
                    bytes
                        .as_ptr()
                        .cast::<libc::inotify_event>()
                        .read_unaligned()
                };
                let Some((record, rest)) = bytes.split_at_checked(header + event.len as usize)
                else {
                    break;
                };
                bytes = rest;
                let name = record[header..]
                    .split(|&byte| byte == 0)
                    .next()
                    .unwrap_or_default();
                if event.mask & (LOST_WATCH | libc::IN_Q_OVERFLOW) != 0 {
                    rearm = true;
                    break;
                }
                for watch in self
                    .watches
                    .iter()
                    .filter(|watch| watch.descriptor == event.wd)
                {
                    if let Some(expected) = &watch.name {
                        if name == expected {
                            rearm = true;
                        }
                    } else if watch.registry {
                        changes.registry = true;
                    } else {
                        changes.resolver = true;
                    }
                }
            }
            if rearm {
                return self.rearm();
            }
            if changes.any() {
                return Ok(changes);
            }
        }
    }
}

fn watch_file(fd: i32, watches: &mut Vec<Watch>, path: &Path, registry: bool) -> io::Result<()> {
    let add = |path: &Path, mask| {
        let path = CString::new(path.as_os_str().as_bytes())?;
        let wd = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask | libc::IN_MASK_ADD) };
        if wd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(wd)
        }
    };
    let missing = |error: &io::Error| {
        matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
    };

    // Watch each parent before examining its child. If a component is absent,
    // its parent wakes us when it appears. Follow symlinks explicitly so this
    // also covers missing directories and files at a dangling link target.
    let mut remaining = std::path::absolute(path)?;
    let mut links = 0;
    'resolve: loop {
        let mut resolved = PathBuf::from("/");
        let mut components = remaining.components().peekable();
        while let Some(component) = components.next() {
            let name = match component {
                Component::Normal(name) => name,
                Component::ParentDir => {
                    resolved.pop();
                    continue;
                }
                _ => continue,
            };
            let parent = match add(&resolved, DIRECTORY_EVENTS | libc::IN_ONLYDIR) {
                Ok(wd) => wd,
                Err(error) if missing(&error) => return Ok(()),
                Err(error) => return Err(error),
            };
            watches.push(Watch {
                descriptor: parent,
                name: Some(name.as_bytes().to_vec()),
                registry,
            });

            let path = resolved.join(name);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if missing(&error) => return Ok(()),
                Err(error) => return Err(error),
            };
            if metadata.is_symlink() {
                links += 1;
                if links > 40 {
                    return Ok(());
                }
                let target = match fs::read_link(&path) {
                    Ok(target) => target,
                    Err(error) if missing(&error) || error.raw_os_error() == Some(libc::EINVAL) => {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let suffix = components.map(Component::as_os_str).collect::<PathBuf>();
                remaining = resolved.join(target).join(suffix);
                continue 'resolve;
            }

            if components.peek().is_none() {
                match add(&path, FILE_EVENTS) {
                    Ok(wd) => watches.push(Watch {
                        descriptor: wd,
                        name: None,
                        registry,
                    }),
                    Err(error) if missing(&error) => {}
                    Err(error) => return Err(error),
                }
                return Ok(());
            }
            if !metadata.is_dir() {
                return Ok(());
            }
            resolved = path;
        }
        return Ok(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{wait_single, CreateEventW, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use std::process::Command;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn temp_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "mead-registry-watch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn registry_change_notifications_cross_processes_and_complete_on_close() {
        const TEST: &str = "advapi32::registry_watch::tests::registry_change_notifications_cross_processes_and_complete_on_close";
        const MODE: &str = "MEAD_WATCH_TEST_MODE";
        const KEY: &str = r"HKCU\software\policies\mead";

        fn write(key: &str) {
            registry_file::access(true, |store| {
                store.entry(key.into()).or_default().insert(
                    "sample".into(),
                    super::super::RegValue {
                        kind: 3,
                        bytes: vec![4, 2],
                    },
                );
                Ok(())
            })
            .unwrap();
        }

        let worker = |directory: &Path, mode: &str| {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env("MEAD_CONFIG_DIR", directory)
                .env(MODE, mode)
                .status()
                .unwrap()
                .success()
        };

        match std::env::var(MODE).as_deref() {
            Ok("unrelated") => write(r"HKCU\software\another-key"),
            Ok("write") => write(KEY),
            Ok("watch") => {
                let directory = crate::storage::config_dir().unwrap();
                let key = super::super::allocate_key_handle(KEY.into());
                let new_event =
                    || unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                let event = new_event();
                let policy = new_event();
                assert_eq!(
                    super::super::RegNotifyChangeKeyValue(key, 0, 4, event, 1),
                    0
                );
                assert_eq!(group_policy::RegisterGPNotification(policy, 0), 1);
                assert!(worker(&directory, "unrelated"));
                assert_eq!(wait_single(event, 40), WAIT_TIMEOUT);
                assert_eq!(wait_single(policy, 0), WAIT_TIMEOUT);
                assert!(worker(&directory, "write"));
                assert_eq!(wait_single(event, 2_000), WAIT_OBJECT_0);
                assert_eq!(wait_single(policy, 2_000), WAIT_OBJECT_0);
                assert_eq!(group_policy::UnregisterGPNotification(policy), 1);

                assert_eq!(
                    super::super::RegNotifyChangeKeyValue(key, 0, 4, event, 1),
                    0
                );
                assert_eq!(wait_single(event, 0), WAIT_TIMEOUT);
                let (send, recv) = mpsc::channel();
                let thread = std::thread::spawn(move || {
                    send.send(super::super::RegNotifyChangeKeyValue(key, 0, 4, 0, 0))
                        .unwrap();
                });
                let (hub, timeout) = KEY_REGISTERED
                    .wait_timeout_while(
                        HUB.lock().unwrap(),
                        Duration::from_secs(2),
                        |hub| hub.as_ref().unwrap().keys.len() != 2,
                    )
                    .unwrap();
                assert!(!timeout.timed_out(), "synchronous registry watch was not registered");
                drop(hub);
                assert_eq!(super::super::RegCloseKey(key), 0);
                assert_eq!(wait_single(event, 0), WAIT_OBJECT_0);
                assert_eq!(recv.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
                thread.join().unwrap();
                crate::storage::CloseHandle(event);
                crate::storage::CloseHandle(policy);
            }
            _ => {
                let directory = temp_path();
                let passed = worker(&directory, "watch");
                let _ = fs::remove_dir_all(directory);
                assert!(passed);
            }
        }
    }

    #[test]
    fn registry_resolver_watch_follows_an_atomic_symlink_replacement() {
        use std::os::unix::fs::symlink;

        let directory = temp_path();
        let resolver = directory.join("etc/resolv.conf");
        let original = directory.join("run/a/resolv.conf");
        let replacement = directory.join("run/b/resolv.conf");
        for file in [&resolver, &original, &replacement] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
        }
        fs::write(&original, "nameserver 192.0.2.1\n").unwrap();
        fs::write(&replacement, "nameserver 192.0.2.2\n").unwrap();
        symlink(&original, &resolver).unwrap();
        let mut sources = Sources::new(directory.clone(), resolver.clone()).unwrap();

        let link = resolver.with_extension("new");
        symlink(&replacement, &link).unwrap();
        fs::rename(link, &resolver).unwrap();
        let (send, recv) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            send.send(sources.wait().unwrap().resolver).unwrap();
            send.send(sources.wait().unwrap().resolver).unwrap();
        });
        let timeout = Duration::from_secs(2);
        assert!(recv.recv_timeout(timeout).unwrap());
        fs::write(&replacement, "nameserver 192.0.2.3\n").unwrap();
        assert!(recv.recv_timeout(timeout).unwrap());
        thread.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn resolver_watch_recovers_when_a_dangling_target_directory_appears() {
        use std::os::unix::fs::symlink;

        let directory = temp_path();
        let resolver = directory.join("etc/resolv.conf");
        let target = directory.join("run/generated/resolv.conf");
        fs::create_dir_all(resolver.parent().unwrap()).unwrap();
        symlink("../run/generated/resolv.conf", &resolver).unwrap();
        let mut sources = Sources::new(directory.clone(), resolver).unwrap();
        let (send, recv) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            send.send(sources.wait().unwrap().resolver).unwrap();
            send.send(sources.wait().unwrap().resolver).unwrap();
        });

        let staged = directory.join("staged/generated/resolv.conf");
        fs::create_dir_all(staged.parent().unwrap()).unwrap();
        fs::write(staged, "nameserver 192.0.2.1\n").unwrap();
        fs::rename(directory.join("staged"), directory.join("run")).unwrap();
        assert!(recv.recv_timeout(Duration::from_secs(2)).unwrap());
        fs::write(&target, "nameserver 192.0.2.2\n").unwrap();
        assert!(recv.recv_timeout(Duration::from_secs(2)).unwrap());
        thread.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }
}
