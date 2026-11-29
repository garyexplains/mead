//! Inotify readiness for the file-backed synchronization objects. Waiters
//! recheck the object state after a notification.

use super::{shared_mutex::MutexWatch, KernelObject, ObjectTable, OBJECTS};
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

#[cfg(target_env = "gnu")]
use super::mutex_futex::{subscribe_legacy, Relay};
#[cfg(target_env = "gnu")]
use crate::linux_wake::Wake;
#[cfg(target_env = "gnu")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[cfg(target_env = "gnu")]
struct FutexFallback {
    relay: Option<Relay>,
    wake: Arc<Wake>,
    unsupported: Arc<AtomicBool>,
}

static BACKING_GENERATION: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(super) fn event_exported() {
    BACKING_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Release);
}

pub(crate) struct ObjectWaitFiles {
    generation: usize,
    changes: Option<ObjectChanges>,
}

impl ObjectWaitFiles {
    pub(crate) fn open(handles: &[usize]) -> io::Result<Self> {
        Self::install(&OBJECTS.lock().unwrap(), handles)
    }

    pub(super) fn install(objects: &ObjectTable, handles: &[usize]) -> io::Result<Self> {
        Ok(Self {
            generation: BACKING_GENERATION.load(std::sync::atomic::Ordering::Acquire),
            changes: ObjectChanges::install(objects, handles)?,
        })
    }

    pub(crate) fn refresh(&mut self, handles: &[usize]) -> io::Result<()> {
        if self.backing_changed() {
            *self = Self::open(handles)?;
        }
        self.refresh_files()
    }

    pub(super) fn refresh_locked(
        &mut self,
        objects: &ObjectTable,
        handles: &[usize],
    ) -> io::Result<()> {
        if self.backing_changed() {
            *self = Self::install(objects, handles)?;
        }
        self.refresh_files()
    }

    fn backing_changed(&self) -> bool {
        self.generation != BACKING_GENERATION.load(std::sync::atomic::Ordering::Acquire)
    }

    fn refresh_files(&mut self) -> io::Result<()> {
        if let Some(changes) = &mut self.changes {
            changes.refresh()?;
        }
        Ok(())
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.changes.as_ref().map_or(-1, ObjectChanges::fd)
    }

    pub(crate) fn changed(&self) -> bool {
        self.changes.as_ref().is_some_and(ObjectChanges::changed)
    }
}

struct ObjectChanges {
    inotify: OwnedFd,
    epoll: Option<OwnedFd>,
    mutexes: Vec<MutexWatch>,
    owners: HashMap<u32, OwnedFd>,
    snapshots: Vec<u32>,
    #[cfg(target_env = "gnu")]
    fallback: Option<FutexFallback>,
}

impl ObjectChanges {
    pub(super) fn install(objects: &ObjectTable, handles: &[usize]) -> io::Result<Option<Self>> {
        let mut mutexes = Vec::new();
        let files = handles
            .iter()
            .filter_map(|handle| match objects.get(handle) {
                Some(KernelObject::NamedEvent(event)) => Some((event.file_fd(), libc::IN_MODIFY)),
                Some(KernelObject::NamedSemaphore(semaphore)) => {
                    Some((semaphore.file_fd(), libc::IN_MODIFY))
                }
                Some(KernelObject::SharedEvent(event)) => Some((event.file_fd(), libc::IN_ATTRIB)),
                Some(KernelObject::SharedMutex(mutex)) => {
                    let watch = mutex.watch();
                    let fd = watch.file_fd();
                    mutexes.push(watch);
                    Some((fd, libc::IN_ATTRIB))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if files.is_empty() {
            return Ok(None);
        }
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let inotify = unsafe { OwnedFd::from_raw_fd(fd) };
        for (file, mask) in files {
            // Follow the descriptor to its inode, even if the name was replaced.
            let path = CString::new(format!("/proc/self/fd/{file}")).unwrap();
            if unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let epoll = if mutexes.is_empty() || !cfg!(target_env = "gnu") {
            None
        } else {
            let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let epoll = unsafe { OwnedFd::from_raw_fd(raw) };
            add_descriptor(&epoll, &inotify, 0)?;
            Some(epoll)
        };
        Ok(Some(Self {
            inotify,
            epoll,
            mutexes,
            owners: HashMap::new(),
            snapshots: Vec::new(),
            #[cfg(target_env = "gnu")]
            fallback: None,
        }))
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.epoll.as_ref().unwrap_or(&self.inotify).as_raw_fd()
    }

    pub(crate) fn refresh(&mut self) -> io::Result<()> {
        let mut events = [0u8; 4096];
        // Extra records left queued keep the descriptor readable for another check.
        unsafe {
            libc::read(
                self.inotify.as_raw_fd(),
                events.as_mut_ptr().cast(),
                events.len(),
            )
        };
        if self.mutexes.is_empty() {
            return Ok(());
        }
        #[cfg(target_env = "gnu")]
        if let Some(epoll) = &self.epoll {
            if !discard_exited_owners(epoll, &mut self.owners)
                && !self.changed()
                && self
                    .fallback
                    .as_ref()
                    .and_then(|fallback| fallback.relay.as_ref())
                    .is_some_and(Relay::is_running)
            {
                return Ok(());
            }
            if let Some(fallback) = &mut self.fallback {
                fallback.relay.take();
                fallback.wake.clear();
            }
            self.snapshots.clear();
            self.snapshots
                .extend(self.mutexes.iter().map(MutexWatch::owner_word));
            let owner = |word: u32| word & libc::FUTEX_TID_MASK;
            let waiting_thread = crate::kernel32::GetCurrentThreadId();
            let mut futex_watches = Vec::new();
            self.owners
                .retain(|tid, _| self.snapshots.iter().any(|&word| owner(word) == *tid));
            for tid in self
                .snapshots
                .iter()
                .copied()
                .map(owner)
                .filter(|tid| *tid != 0 && *tid != waiting_thread)
            {
                if let std::collections::hash_map::Entry::Vacant(entry) = self.owners.entry(tid) {
                    // PIDFD_THREAD is O_EXCL and names the exact owner thread,
                    // even when it is not its process's group leader.
                    let raw = opener(tid);
                    if raw < 0 {
                        futex_watches.push(tid);
                        continue;
                    }
                    let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
                    if add_descriptor(epoll, &fd, tid).is_ok() {
                        entry.insert(fd);
                    } else {
                        futex_watches.push(tid);
                    }
                }
            }
            if !futex_watches.is_empty() {
                let watches = self
                    .mutexes
                    .iter()
                    .cloned()
                    .zip(self.snapshots.iter().copied())
                    .filter(|(_, word)| futex_watches.contains(&owner(*word)))
                    .collect();
                self.start_relay(watches)?;
            }
            return Ok(());
        }
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn changed(&self) -> bool {
        #[cfg(target_env = "gnu")]
        if self.epoll.is_some() {
            return self
                .mutexes
                .iter()
                .zip(&self.snapshots)
                .any(|(mutex, &word)| (mutex.owner_word() ^ word) & !libc::FUTEX_WAITERS != 0);
        }
        false
    }

    #[cfg(target_env = "gnu")]
    fn start_relay(&mut self, watches: Vec<(MutexWatch, u32)>) -> io::Result<()> {
        if self.fallback.is_none() {
            let wake = Arc::new(Wake::new()?);
            add_descriptor(self.epoll.as_ref().unwrap(), wake.as_ref(), 0)?;
            self.fallback = Some(FutexFallback {
                relay: None,
                wake,
                unsupported: Arc::new(AtomicBool::new(false)),
            });
        }
        let fallback = self.fallback.as_mut().unwrap();
        #[cfg(test)]
        if super::mutex_futex::force_legacy() {
            fallback.unsupported.store(true, Ordering::Release);
        }
        if fallback.unsupported.load(Ordering::Acquire) {
            for (mutex, word) in watches {
                subscribe_legacy(mutex, word, &fallback.wake)?;
            }
        } else {
            fallback.relay = Some(Relay::start(
                watches,
                fallback.wake.clone(),
                fallback.unsupported.clone(),
            )?);
        }
        Ok(())
    }
}

#[cfg(target_env = "gnu")]
fn opener(tid: u32) -> libc::c_long {
    #[cfg(test)]
    if std::env::var_os("MEAD_TEST_MUTEX_FUTEX").is_some() || super::mutex_futex::force_legacy() {
        return -1;
    }
    unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) }
}

#[cfg(target_env = "gnu")]
fn discard_exited_owners(epoll: &OwnedFd, owners: &mut HashMap<u32, OwnedFd>) -> bool {
    if owners.is_empty() {
        return false;
    }
    // The two untagged sources are inotify and the futex relay. Their
    // readiness is handled separately.
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 66];
    let count = unsafe {
        libc::epoll_wait(
            epoll.as_raw_fd(),
            events.as_mut_ptr(),
            events.len() as i32,
            0,
        )
    };
    let mut removed = false;
    for event in &events[..count.max(0) as usize] {
        let tid = event.u64 as u32;
        if tid != 0 {
            // A new owner can have the same TID after the old thread exits.
            removed |= owners.remove(&tid).is_some();
        }
    }
    removed
}

fn add_descriptor(epoll: &OwnedFd, file: &impl AsRawFd, tid: u32) -> io::Result<()> {
    let mut event = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: u64::from(tid),
    };
    let result = unsafe {
        libc::epoll_ctl(
            epoll.as_raw_fd(),
            libc::EPOLL_CTL_ADD,
            file.as_raw_fd(),
            &mut event,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[test]
fn cross_process_named_objects_wake_object_and_message_waits() {
    use crate::sync::{
        CreateEventW, CreateSemaphoreW, MsgWaitForMultipleObjectsEx, OpenEventW, OpenSemaphoreW,
        ReleaseSemaphore, SetEvent, WaitForMultipleObjects, WAIT_OBJECT_0,
    };
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::ptr::{null, null_mut};

    const CHILD: &str = "MEAD_TEST_NAMED_CHANGE_CHILD";
    const TEST: &str =
        "sync::object_changes::cross_process_named_objects_wake_object_and_message_waits";
    let prefix =
        std::env::var(CHILD).unwrap_or_else(|_| format!("named-change-{}", std::process::id()));
    let name = |suffix| {
        format!("{prefix}-{suffix}")
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let event_name = name("event");
    let semaphore_name = name("semaphore");
    if std::env::var_os(CHILD).is_some() {
        let event = unsafe { OpenEventW(2, 0, event_name.as_ptr()) };
        let semaphore = unsafe { OpenSemaphoreW(2, 0, semaphore_name.as_ptr()) };
        assert_ne!(event, 0);
        assert_ne!(semaphore, 0);
        let mut byte = [0];
        std::io::stdin().read_exact(&mut byte).unwrap();
        assert_eq!(SetEvent(event), 1);
        assert_eq!(unsafe { ReleaseSemaphore(semaphore, 1, null_mut()) }, 1);
        return;
    }

    for message_wait in [false, true] {
        let event = unsafe { CreateEventW(null(), 0, 0, event_name.as_ptr()) };
        let semaphore = unsafe { CreateSemaphoreW(null(), 0, 1, semaphore_name.as_ptr()) };
        assert_ne!(event, 0);
        assert_ne!(semaphore, 0);
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", TEST])
            .env(CHILD, &prefix)
            .stdin(Stdio::piped());
        crate::linux_named_objects::inherit(&mut child);
        let mut child = child.spawn().unwrap();

        let mut input = child.stdin.take().unwrap();
        let handles = [event, semaphore];
        input.write_all(&[0]).unwrap();
        let result = if message_wait {
            // An object can wake a message wait without a queued message.
            unsafe { MsgWaitForMultipleObjectsEx(1, &semaphore, 2_000, 8, 0) }
        } else {
            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 1, 2_000) }
        };
        assert_eq!(result, WAIT_OBJECT_0);
        assert!(child.wait().unwrap().success());
        for handle in handles {
            assert_eq!(crate::storage::CloseHandle(handle), 1);
        }
    }
}

#[test]
fn waits_adopt_the_backing_file_of_an_exported_event() {
    use super::{close_sync_handle, export_event, shared_event, CreateEventW};
    use std::ptr::null;

    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    let mut files = ObjectWaitFiles::open(&[event]).unwrap();
    assert_eq!(files.fd(), -1);

    let (descriptor, access) = export_event(event, 0, true).unwrap();
    files.refresh(&[event]).unwrap();
    assert!(files.fd() >= 0);
    let remote = shared_event::Event::restore(descriptor, access).unwrap();
    assert_eq!(remote.set(true), Ok(false));

    let mut file = libc::pollfd {
        fd: files.fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut file, 1, 0) }, 1);
    assert_ne!(file.revents & libc::POLLIN, 0);
    assert_eq!(super::wait_single(event, 0), super::WAIT_OBJECT_0);
    assert_eq!(close_sync_handle(event), Some(1));
}

#[cfg(target_env = "gnu")]
#[test]
fn recursive_mutex_wait_does_not_watch_its_own_thread() {
    use super::{close_sync_handle, CreateMutexW, ReleaseMutex};
    use std::ptr::null;
    let owned = unsafe { CreateMutexW(null(), 1, null()) };
    assert_ne!(owned, 0);
    let mut changes = ObjectChanges::install(&OBJECTS.lock().unwrap(), &[owned])
        .unwrap()
        .unwrap();
    changes.refresh().unwrap();
    assert!(changes.owners.is_empty());
    assert!(changes.fallback.is_none());
    assert_eq!(ReleaseMutex(owned), 1);
    assert_eq!(close_sync_handle(owned), Some(1));
}

#[cfg(target_env = "gnu")]
#[test]
fn ready_owner_descriptor_is_removed_from_the_wait_set() {
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    let epoll = unsafe { OwnedFd::from_raw_fd(raw) };
    let raw = unsafe { libc::eventfd(1, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    assert!(raw >= 0);
    // An exited thread's pidfd also stays readable until it is closed.
    let exited = unsafe { OwnedFd::from_raw_fd(raw) };
    let tid = 42;
    add_descriptor(&epoll, &exited, tid).unwrap();
    let mut owners = HashMap::from([(tid, exited)]);
    assert!(discard_exited_owners(&epoll, &mut owners));
    assert!(owners.is_empty());

    let mut ready = libc::pollfd {
        fd: epoll.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut ready, 1, 0) }, 0);
}
