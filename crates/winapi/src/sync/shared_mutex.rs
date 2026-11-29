//! Process-shared recursive mutexes with Linux owner-death recovery.

use crate::linux_named_objects::NamedFile;
use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::c_void,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::MetadataExt,
    ptr::NonNull,
    sync::{
        Arc, LazyLock, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

pub(super) const RIGHTS: u32 = 0x001f_0001 | 2;
pub(super) const WAIT: u32 = 0x0010_0000;
const OWNER_DEAD: i32 = 130;
const SIZE: usize = 40; // sizeof(pthread_mutex_t), Linux x86-64

unsafe extern "C" {
    fn memfd_create(name: *const i8, flags: u32) -> i32;
    fn mmap(
        address: *mut c_void,
        size: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, size: usize) -> i32;
    fn pthread_mutexattr_init(attr: *mut i32) -> i32;
    fn pthread_mutexattr_destroy(attr: *mut i32) -> i32;
    fn pthread_mutexattr_setpshared(attr: *mut i32, shared: i32) -> i32;
    fn pthread_mutexattr_setrobust(attr: *mut i32, robust: i32) -> i32;
    fn pthread_mutexattr_settype(attr: *mut i32, kind: i32) -> i32;
    fn pthread_mutex_init(mutex: *mut c_void, attr: *const i32) -> i32;
    fn pthread_mutex_trylock(mutex: *mut c_void) -> i32;
    fn pthread_mutex_consistent(mutex: *mut c_void) -> i32;
    fn pthread_mutex_unlock(mutex: *mut c_void) -> i32;
}

fn check(error: i32) -> io::Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

struct Mapping {
    file: File,
    pointer: NonNull<c_void>,
    retain_on_drop: AtomicBool,
    remote: AtomicBool,
}

// The address stays mapped for the lifetime of the Arc. pthread synchronizes its state.
unsafe impl Send for Mapping {}
unsafe impl Sync for Mapping {}

impl Drop for Mapping {
    fn drop(&mut self) {
        if !self.retain_on_drop.load(Ordering::Acquire) {
            unsafe { munmap(self.pointer.as_ptr(), SIZE) };
        }
    }
}

struct OwnedMutex {
    mapping: Option<Arc<Mapping>>,
    count: usize,
}

impl Drop for OwnedMutex {
    fn drop(&mut self) {
        if let Some(mapping) = self.mapping.take() {
            // The kernel walks the robust list after thread-local destructors.
            // An owner exiting without releasing must leave this mapping
            // reachable even if another thread closes the last handle now.
            mapping.retain_on_drop.store(true, Ordering::Release);
        }
    }
}

thread_local! {
    static OWNED: RefCell<HashMap<usize, OwnedMutex>> = RefCell::new(HashMap::new());
}

type FileIdentity = (u64, u64);
static NAMED_MAPPINGS: LazyLock<std::sync::Mutex<HashMap<FileIdentity, Weak<Mapping>>>> =
    LazyLock::new(Default::default);

pub(super) struct Mutex {
    mapping: Arc<Mapping>,
    pub(super) access: u32,
    _named: Option<NamedFile>,
}

#[derive(Clone)]
pub(super) struct MutexWatch(Arc<Mapping>);

impl MutexWatch {
    #[cfg(target_env = "gnu")]
    pub(super) fn owner_word(&self) -> u32 {
        // The first word of glibc's x86-64 robust mutex is the kernel
        // futex word. Only pthread and the kernel change ownership.
        self.futex_word().load(Ordering::Acquire)
    }

    #[cfg(target_env = "gnu")]
    pub(super) fn futex_word(&self) -> &AtomicU32 {
        unsafe { &*self.0.pointer.as_ptr().cast::<AtomicU32>() }
    }

    pub(super) fn file_fd(&self) -> i32 {
        self.0.file.as_raw_fd()
    }
}

impl Mutex {
    fn map(file: File, access: u32) -> io::Result<Self> {
        let raw = unsafe { mmap(std::ptr::null_mut(), SIZE, 3, 1, file.as_raw_fd(), 0) };
        if raw as usize == usize::MAX {
            return Err(io::Error::last_os_error());
        }
        let pointer = NonNull::new(raw).expect("non-null mutex mapping");
        Ok(Self {
            mapping: Arc::new(Mapping {
                file,
                pointer,
                retain_on_drop: AtomicBool::new(false),
                remote: AtomicBool::new(false),
            }),
            access,
            _named: None,
        })
    }

    pub(super) fn create(initial_owner: bool) -> io::Result<Self> {
        let fd = unsafe { memfd_create(c"mead-mutex".as_ptr(), 1) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(SIZE as u64)?;
        let mutex = Self::map_named(&file, RIGHTS)?;
        mutex.initialize()?;
        if initial_owner && mutex.acquire().is_none() {
            return Err(io::Error::other("new mutex could not be acquired"));
        }
        Ok(mutex)
    }

    fn initialize(&self) -> io::Result<()> {
        unsafe {
            let mut attr = 0;
            check(pthread_mutexattr_init(&mut attr))?;
            let result = check(pthread_mutexattr_setpshared(&mut attr, 1))
                .and_then(|()| check(pthread_mutexattr_setrobust(&mut attr, 1)))
                .and_then(|()| check(pthread_mutexattr_settype(&mut attr, 1)))
                .and_then(|()| check(pthread_mutex_init(self.mapping.pointer.as_ptr(), &attr)));
            pthread_mutexattr_destroy(&mut attr);
            result?;
        }
        Ok(())
    }

    pub(super) fn open_named(
        name: &str,
        initial_owner: Option<bool>,
        access: u32,
    ) -> io::Result<(Self, bool)> {
        let mut initialized = None;
        let initialize = initial_owner.map(|owned| {
            let initialized = &mut initialized;
            move |file: &File| {
                file.set_len(SIZE as u64)?;
                let mutex = Self::map_named(file, access)?;
                mutex.initialize()?;
                if owned && mutex.acquire().is_none() {
                    return Err(io::Error::other("new mutex could not be acquired"));
                }
                *initialized = Some(mutex);
                Ok(())
            }
        });
        let (file, created) = NamedFile::open("mutex-", name, initialize)?;
        let mut mutex = match initialized {
            Some(mutex) => mutex,
            None => Self::map_named(&file.file, access)?,
        };
        mutex.mapping.remote.store(true, Ordering::Release);
        mutex._named = Some(file);
        Ok((mutex, created))
    }

    fn map_named(file: &File, access: u32) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let identity = (metadata.dev(), metadata.ino());
        let mut mappings = NAMED_MAPPINGS.lock().unwrap();
        if let Some(mapping) = mappings.get(&identity).and_then(Weak::upgrade) {
            return Ok(Self {
                mapping,
                access,
                _named: None,
            });
        }
        mappings.retain(|_, mapping| mapping.strong_count() != 0);
        let mutex = Self::map(file.try_clone()?, access)?;
        mappings.insert(identity, Arc::downgrade(&mutex.mapping));
        Ok(mutex)
    }

    pub(super) fn restore(fd: OwnedFd, access: u32) -> io::Result<Self> {
        let file = File::from(fd);
        if access & !RIGHTS != 0 || file.metadata()?.len() != SIZE as u64 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mutex = Self::map_named(&file, access)?;
        mutex.mapping.remote.store(true, Ordering::Release);
        Ok(mutex)
    }

    pub(super) fn export(&self) -> io::Result<OwnedFd> {
        let descriptor = self.mapping.file.try_clone()?;
        self.mapping.remote.store(true, Ordering::Release);
        Ok(descriptor.into())
    }

    pub(super) fn watch(&self) -> MutexWatch {
        MutexWatch(self.mapping.clone())
    }

    // Returns whether the newly acquired mutex was abandoned.
    pub(super) fn acquire(&self) -> Option<bool> {
        let pointer = self.mapping.pointer.as_ptr();
        let result = unsafe { pthread_mutex_trylock(pointer) };
        if result != 0 && result != OWNER_DEAD {
            return None;
        }
        if result == OWNER_DEAD && unsafe { pthread_mutex_consistent(pointer) } != 0 {
            unsafe { pthread_mutex_unlock(pointer) };
            return None;
        }
        OWNED.with(|owned| {
            let mut owned = owned.borrow_mut();
            let entry = owned.entry(pointer as usize).or_insert_with(|| OwnedMutex {
                mapping: Some(self.mapping.clone()),
                count: 0,
            });
            entry.count += 1;
        });
        Some(result == OWNER_DEAD)
    }

    pub(super) fn owned_depth(&self) -> u32 {
        let pointer = self.mapping.pointer.as_ptr() as usize;
        OWNED.with(|owned| {
            owned
                .borrow()
                .get(&pointer)
                .map_or(0, |entry| entry.count as u32)
        })
    }

    pub(super) fn release(&self) -> bool {
        let pointer = self.mapping.pointer.as_ptr();
        if unsafe { pthread_mutex_unlock(pointer) } != 0 {
            return false;
        }
        let outermost = OWNED.with(|owned| {
            let mut owned = owned.borrow_mut();
            if let Some(entry) = owned.get_mut(&(pointer as usize)) {
                entry.count -= 1;
                if entry.count == 0 {
                    entry.mapping.take();
                    owned.remove(&(pointer as usize));
                    return true;
                }
            }
            false
        });
        if outermost && self.mapping.remote.load(Ordering::Acquire) {
            let fd = self.mapping.file.as_raw_fd();
            // Other processes wait on metadata for an ordinary unlock and
            // on the owner's pidfd for kernel-driven abandonment.
            while unsafe { libc::futimens(fd, std::ptr::null()) } < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicated_mutex_reports_owner_death() {
        let (send, receive) = std::sync::mpsc::channel();
        let (finish, ready) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            let mutex = Mutex::create(true).unwrap();
            send.send(mutex.export().unwrap()).unwrap();
            ready.recv().unwrap();
        });
        let mutex = Mutex::restore(receive.recv().unwrap(), RIGHTS).unwrap();
        assert_eq!(mutex.acquire(), None);
        finish.send(()).unwrap();
        owner.join().unwrap();
        assert_eq!(mutex.acquire(), Some(true));
        assert_eq!(mutex.acquire(), Some(false));
        assert!(mutex.release());
        assert!(mutex.release());
        assert!(!mutex.release());
    }
    #[test]
    fn shared_mutex_waits_for_remote_release_and_thread_exit() {
        use crate::sync::{MsgWaitForMultipleObjectsEx, ReleaseMutex, WAIT_OBJECT_0, WAIT_TIMEOUT, restore_mutex, wait_single};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        const CHILD: &str = "MEAD_TEST_SHARED_MUTEX_CHILD";
        const TEST: &str = "sync::shared_mutex::tests::shared_mutex_waits_for_remote_release_and_thread_exit";
        if let Some(mode) = std::env::var_os(CHILD) {
            let abandon = mode == "abandon";
            let owner = std::thread::spawn(move || {
                let mutex = Mutex::create(true).unwrap();
                // Mark the mutex exported and keep the descriptor live.
                let file = mutex.export().unwrap();
                println!("ready {}", file.as_raw_fd());
                std::io::stdout().flush().unwrap();
                std::io::stdin().read_exact(&mut [0]).unwrap();
                if !abandon {
                    assert!(mutex.release());
                    // Force the parent to observe release while the owner lives.
                    std::io::stdin().read_exact(&mut [0]).unwrap();
                }
            });
            owner.join().unwrap();
            if abandon {
                // A thread pidfd must wake the waiter before this process exits.
                std::io::stdin().read_exact(&mut [0]).unwrap();
            }
            return;
        }
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), libc::O_EXCL) };
        if pidfd >= 0 {
            unsafe { libc::close(pidfd as i32) };
        }
        for abandon in [false, true] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, if abandon { "abandon" } else { "release" })
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut writer = child.stdin.take().unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let file = (&mut stdout)
                .lines()
                .find_map(|line| line.unwrap().split_once("ready ")?.1.parse::<u32>().ok())
                .unwrap();
            let file = File::options().read(true).write(true)
                .open(format!("/proc/{}/fd/{file}", child.id())).unwrap();
            let handle = restore_mutex(file.into(), RIGHTS).unwrap();
            assert_eq!(wait_single(handle, 20), WAIT_TIMEOUT);
            let (entered, check) = std::sync::mpsc::channel();
            let waiter = std::thread::spawn(move || {
                entered.send(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap();
                let status = if abandon {
                    unsafe { MsgWaitForMultipleObjectsEx(1, &handle, 2_000, 8, 0) }
                } else {
                    wait_single(handle, 2_000)
                };
                if matches!(status, WAIT_OBJECT_0 | 0x80) {
                    assert_eq!(ReleaseMutex(handle), 1);
                }
                status
            });
            let tid = check.recv().unwrap();
            let switches = || {
                std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).unwrap()
                    .lines().find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
                    .unwrap().trim().parse::<u64>().unwrap()
            };
            std::thread::sleep(Duration::from_millis(40));
            let before = switches();
            std::thread::sleep(Duration::from_millis(250));
            let idle = switches() - before;
            writer.write_all(&[0]).unwrap();
            assert_eq!(waiter.join().unwrap(), if abandon { 0x80 } else { WAIT_OBJECT_0 });
            writer.write_all(&[0]).unwrap();
            assert!(child.wait().unwrap().success());
            assert_eq!(crate::storage::CloseHandle(handle), 1);
            println!("shared mutex abandon={abandon}: {idle} idle wakeups over 250 ms");
            if cfg!(target_env = "gnu") && pidfd >= 0 {
                assert!(idle <= 3);
            }
        }
    }

}
