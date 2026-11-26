//! Directory change notification buffers backed by Linux inotify.
use super::{file_error, with_file, HostFile};
use mead_rt as rt;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::ffi::OsStrExt,
    unix::fs::OpenOptionsExt,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, LazyLock, Mutex};

unsafe extern "C" {
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, path: *const std::ffi::c_char, mask: u32) -> i32;
    fn inotify_rm_watch(fd: i32, watch: i32) -> i32;
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    ready: i16,
}

const ACCESS: u32 = 1;
const MODIFY: u32 = 2;
const ATTRIB: u32 = 4;
const MOVED_FROM: u32 = 0x40;
const MOVED_TO: u32 = 0x80;
const CREATE: u32 = 0x100;
const DELETE: u32 = 0x200;
const DELETE_SELF: u32 = 0x400;
const MOVE_SELF: u32 = 0x800;
const OVERFLOW: u32 = 0x4000;
const IGNORED: u32 = 0x8000;
const IS_DIRECTORY: u32 = 0x4000_0000;
const NAME_EVENTS: u32 = MOVED_FROM | MOVED_TO | CREATE | DELETE;
const PENDING: usize = 0x103;
const CANCELLED: usize = 0xc000_0120;
const INVALID_HANDLE: usize = 0xc000_0008;
const IO_ERROR: usize = 0xc000_0185;

struct Watch {
    root: File,
    queue: File,
    paths: HashMap<i32, PathBuf>,
    subtree: bool,
    mask: u32,
    filter: u32,
}

struct Request {
    buffer: usize,
    capacity: usize,
    overlapped: usize,
    owner: u32,
}

struct Directory {
    watch: Arc<Mutex<Watch>>,
    pending: Option<Arc<Request>>,
}

static DIRECTORIES: LazyLock<Mutex<HashMap<usize, Directory>>> = LazyLock::new(Default::default);
static COMPLETED: Condvar = Condvar::new();

impl Watch {
    fn new(root: File, subtree: bool, filter: u32) -> io::Result<Self> {
        let fd = unsafe { inotify_init1(0x800 | 0x80000) }; // O_NONBLOCK | O_CLOEXEC
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut mask = DELETE_SELF | MOVE_SELF | NAME_EVENTS;
        if filter & (0x4 | 0x40 | 0x100) != 0 {
            mask |= ATTRIB;
        }
        if filter & (0x8 | 0x10) != 0 {
            mask |= MODIFY;
        }
        if filter & 0x20 != 0 {
            mask |= ACCESS;
        }
        let mut watch = Self {
            root,
            queue: unsafe { File::from_raw_fd(fd) },
            paths: HashMap::new(),
            subtree,
            mask,
            filter,
        };
        watch.refresh()?;
        Ok(watch)
    }

    fn refresh(&mut self) -> io::Result<()> {
        // Resolve through the open directory descriptor so a name replacement
        // cannot silently retarget the watch to a different root directory.
        fn add_tree(
            watch: &Watch,
            directory: &File,
            relative: &Path,
            paths: &mut HashMap<i32, PathBuf>,
        ) -> io::Result<()> {
            let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
            let name = CString::new(path.as_os_str().as_bytes())?;
            let id = unsafe {
                inotify_add_watch(
                    watch.queue.as_raw_fd(),
                    name.as_ptr(),
                    watch.mask | 0x0100_0000,
                )
            };
            if id < 0 {
                return Err(io::Error::last_os_error());
            }
            // A mount reaching the same inode twice must not cause cycles.
            if paths.contains_key(&id) {
                return Ok(());
            }
            paths.insert(id, relative.to_path_buf());
            if watch.subtree {
                for entry in std::fs::read_dir(path)?.flatten() {
                    if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                        continue;
                    }
                    let dir = match OpenOptions::new()
                        .read(true)
                        .custom_flags(0x10000 | 0x20000) // O_DIRECTORY | O_NOFOLLOW
                        .open(entry.path())
                    {
                        Ok(dir) => dir,
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            continue
                        }
                        Err(error) => return Err(error),
                    };
                    match add_tree(watch, &dir, &relative.join(entry.file_name()), paths) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Ok(())
        }
        let mut paths = HashMap::new();
        add_tree(self, &self.root, Path::new(""), &mut paths)?;
        for &id in self.paths.keys().filter(|id| !paths.contains_key(id)) {
            unsafe { inotify_rm_watch(self.queue.as_raw_fd(), id) };
        }
        self.paths = paths;
        Ok(())
    }

    fn read(&mut self, capacity: usize) -> io::Result<Option<Vec<u8>>> {
        let mut data = [0u8; 65536];
        let count = match self.queue.read(&mut data) {
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        let mut output = Vec::new();
        let mut last = None;
        let mut offset = 0;
        let mut refresh = false;
        let mut overflow = false;
        while offset + 16 <= count {
            let word = |index| u32::from_ne_bytes(data[index..index + 4].try_into().unwrap());
            let watched = word(offset) as i32;
            let mask = word(offset + 4);
            let length = word(offset + 12) as usize;
            let begin = offset + 16;
            offset = begin + length;
            if offset > count {
                break;
            }
            if mask & OVERFLOW != 0 {
                overflow = true;
                refresh = true;
                continue;
            }
            if mask & IGNORED != 0 {
                continue;
            }
            let Some(path) = self.paths.get(&watched) else {
                continue;
            };
            if path.as_os_str().is_empty() && mask & DELETE_SELF != 0 {
                return Err(io::ErrorKind::NotFound.into());
            }
            let directory = mask & IS_DIRECTORY != 0;
            refresh |= self.subtree && directory && mask & NAME_EVENTS != 0;
            let name = &data[begin..offset];
            let name = &name[..name
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(name.len())];
            if name.is_empty() {
                continue;
            }
            let action = if mask & NAME_EVENTS != 0 {
                if self.filter & if directory { 2 } else { 1 } == 0 {
                    continue;
                }
                match mask & NAME_EVENTS {
                    CREATE => 1,
                    DELETE => 2,
                    MOVED_FROM => 4,
                    MOVED_TO => 5,
                    _ => continue,
                }
            } else if (mask & MODIFY != 0 && self.filter & (0x8 | 0x10) != 0)
                || (mask & ATTRIB != 0 && self.filter & (0x4 | 0x10 | 0x40 | 0x100) != 0)
                || (mask & ACCESS != 0 && self.filter & 0x20 != 0)
            {
                3
            } else {
                continue;
            };
            let relative = path.join(std::ffi::OsStr::from_bytes(name));
            let name: Vec<u16> = relative
                .to_string_lossy()
                .replace('/', "\\")
                .encode_utf16()
                .collect();
            let start = output.len();
            let size = (12 + name.len() * 2).next_multiple_of(4);
            if start + size > capacity {
                overflow = true;
                continue;
            }
            if let Some(previous) = last {
                output[previous..previous + 4]
                    .copy_from_slice(&((start - previous) as u32).to_le_bytes());
            }
            last = Some(start);
            output.extend_from_slice(&[0; 4]);
            output.extend_from_slice(&u32::to_le_bytes(action));
            output.extend_from_slice(&((name.len() * 2) as u32).to_le_bytes());
            for unit in name {
                output.extend_from_slice(&unit.to_le_bytes());
            }
            output.resize(start + size, 0);
        }
        if refresh {
            self.refresh()?;
        }
        if overflow {
            return Ok(Some(Vec::new()));
        }
        Ok((!output.is_empty()).then_some(output))
    }
}

unsafe fn finish(handle: usize, request: &Request, data: &[u8], status: usize) {
    let overlapped = request.overlapped as *mut usize;
    let event = unsafe { overlapped.add(3).read_unaligned() } & !1;
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), request.buffer as *mut u8, data.len());
        overlapped.add(1).write_unaligned(data.len());
        overlapped.write_unaligned(status);
    }
    crate::sync::io_completion::complete_file_status(handle, data.len(), overlapped.cast(), status);
    if event != 0 {
        crate::sync::SetEvent(event);
    }
    COMPLETED.notify_all();
}

fn worker(handle: usize, watch: Arc<Mutex<Watch>>, request: Arc<Request>) {
    loop {
        let mut directories = DIRECTORIES.lock().unwrap();
        let Some(directory) = directories.get_mut(&handle) else {
            return;
        };
        if !directory
            .pending
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &request))
        {
            return;
        }
        let result = watch.lock().unwrap().read(request.capacity);
        match result {
            Ok(None) => {
                drop(directories);
                let fd = watch.lock().unwrap().queue.as_raw_fd();
                let mut descriptor = PollFd {
                    fd,
                    events: 1,
                    ready: 0,
                }; // POLLIN
                   // Bound the wait so an idle worker can notice cancellation.
                unsafe { poll(&mut descriptor, 1, 100) };
            }
            result => {
                directory.pending.take();
                let (data, status) = match result {
                    Ok(Some(data)) => (data, 0),
                    Err(error) => (
                        Vec::new(),
                        if error.kind() == io::ErrorKind::NotFound {
                            INVALID_HANDLE
                        } else {
                            IO_ERROR
                        },
                    ),
                    Ok(None) => unreachable!(),
                };
                unsafe { finish(handle, &request, &data, status) };
                return;
            }
        }
    }
}

pub(super) fn cancel(handle: usize, overlapped: usize, owner: Option<u32>) -> bool {
    let mut directories = DIRECTORIES.lock().unwrap();
    let Some(directory) = directories.get_mut(&handle) else {
        return false;
    };
    if !directory.pending.as_ref().is_some_and(|request| {
        (overlapped == 0 || request.overlapped == overlapped)
            && owner.is_none_or(|thread| thread == request.owner)
    }) {
        return false;
    }
    let request = directory.pending.take().unwrap();
    unsafe { finish(handle, &request, &[], CANCELLED) };
    true
}

pub(super) fn close(handle: usize) {
    let mut directories = DIRECTORIES.lock().unwrap();
    if let Some(request) = directories
        .remove(&handle)
        .and_then(|directory| directory.pending)
    {
        unsafe { finish(handle, &request, &[], CANCELLED) };
    }
}

pub(super) fn wait(handle: usize, overlapped: usize) {
    let directories = DIRECTORIES.lock().unwrap();
    drop(
        COMPLETED
            .wait_while(directories, |directories| {
                directories
                    .get(&handle)
                    .and_then(|directory| directory.pending.as_ref())
                    .is_some_and(|request| request.overlapped == overlapped)
            })
            .unwrap(),
    );
}

pub unsafe extern "win64" fn ReadDirectoryChangesW(
    handle: usize,
    buffer: *mut u8,
    capacity: u32,
    subtree: i32,
    filter: u32,
    returned: *mut u32,
    overlapped: *mut usize,
    completion: usize,
) -> i32 {
    let fail = |error| {
        rt::set_guest_last_error(error);
        0
    };
    if buffer.is_null()
        || capacity == 0
        || (buffer as usize) & 3 != 0
        || filter == 0
        || filter & !0x17f != 0
        || (overlapped.is_null() && returned.is_null())
    {
        return fail(87);
    }
    if completion != 0 {
        return fail(50);
    }
    let synchronous = overlapped.is_null();
    let mut local = [0usize, 0, 0, 1]; // Do not post a synchronous request to an I/O completion port.
    let overlapped = if synchronous {
        local.as_mut_ptr()
    } else {
        overlapped
    };
    let request = Arc::new(Request {
        buffer: buffer as usize,
        capacity: capacity as usize,
        overlapped: overlapped as usize,
        owner: crate::kernel32::GetCurrentThreadId(),
    });
    let watch = with_file(handle, |entry| -> Result<_, u32> {
        let HostFile::Disk {
            file,
            granted_access,
            ..
        } = entry
        else {
            return Err(6);
        };
        if !file
            .metadata()
            .map_err(|error| file_error(&error))?
            .is_dir()
        {
            return Err(267);
        }
        if *granted_access & 1 == 0 {
            return Err(5);
        } // FILE_LIST_DIRECTORY
        let mut directories = DIRECTORIES.lock().unwrap();
        if directories
            .get(&handle)
            .is_some_and(|directory| directory.pending.is_some())
        {
            return Err(170);
        }
        let reuse = directories.get(&handle).is_some_and(|directory| {
            let watch = directory.watch.lock().unwrap();
            watch.filter == filter && watch.subtree == (subtree != 0)
        });
        if !reuse {
            let root = file.try_clone().map_err(|error| file_error(&error))?;
            let watch =
                Watch::new(root, subtree != 0, filter).map_err(|error| file_error(&error))?;
            directories.insert(
                handle,
                Directory {
                    watch: Arc::new(Mutex::new(watch)),
                    pending: None,
                },
            );
        }
        let directory = directories.get_mut(&handle).unwrap();
        unsafe {
            overlapped.write_unaligned(PENDING);
            overlapped.add(1).write_unaligned(0);
            let event = overlapped.add(3).read_unaligned() & !1;
            if event != 0 {
                crate::sync::ResetEvent(event);
            }
        }
        directory.pending = Some(request.clone());
        Ok(directory.watch.clone())
    })
    .unwrap_or(Err(6));
    let watch = match watch {
        Ok(watch) => watch,
        Err(error) => return fail(error),
    };
    if std::thread::Builder::new()
        .spawn(move || worker(handle, watch, request))
        .is_err()
    {
        cancel(handle, overlapped as usize, None);
        return fail(8);
    }
    if synchronous {
        wait(handle, overlapped as usize);
        unsafe { returned.write_unaligned(local[1] as u32) };
        if local[0] != 0 {
            return fail(crate::ntdll::RtlNtStatusToDosError(local[0] as i32));
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{push_file, CloseHandle, FileDisposition};
    use crate::sync::io_completion::{CreateIoCompletionPort, GetQueuedCompletionStatus};

    #[test]
    fn posts_recursive_utf16_notifications_and_cancelled_requests() {
        let path = std::env::temp_dir().join(format!("mead-dir-watch-{}", std::process::id()));
        let nested = path.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let handle = push_file(HostFile::Disk {
            file: File::open(&path).unwrap(),
            path: String::new(),
            disposition: FileDisposition::Keep,
            granted_access: 1,
            mode: 0,
        });
        let port = CreateIoCompletionPort(handle, 0, 42, 0);
        assert_ne!(port, 0);
        let mut buffer = [0u32; 128];
        let mut overlapped = [0usize; 4];
        let mut bytes = 0;
        let mut key = 0;
        let mut completed = 0usize;
        let bytes_ptr = buffer.as_mut_ptr().cast::<u8>();
        let overlapped_ptr = overlapped.as_mut_ptr();
        unsafe {
            assert_eq!(
                ReadDirectoryChangesW(
                    handle,
                    bytes_ptr,
                    512,
                    1,
                    1,
                    std::ptr::null_mut(),
                    overlapped_ptr,
                    0
                ),
                1
            );
            std::fs::write(nested.join("α.txt"), b"data").unwrap();
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut completed, 5000),
                1
            );
            assert_eq!(key, 42);
            assert_eq!(completed, overlapped_ptr as usize);
            let name =
                std::slice::from_raw_parts(bytes_ptr.add(12).cast::<u16>(), buffer[2] as usize / 2);
            assert_eq!(buffer[0], 0);
            assert_eq!(buffer[1], 1);
            assert_eq!(String::from_utf16(name).unwrap(), "nested\\α.txt");
            assert!(bytes >= buffer[2] + 12);

            assert_eq!(
                ReadDirectoryChangesW(
                    handle,
                    bytes_ptr,
                    512,
                    1,
                    1,
                    std::ptr::null_mut(),
                    overlapped_ptr,
                    0
                ),
                1
            );
            assert_eq!(
                crate::storage::named_pipe::CancelIoEx(handle, overlapped_ptr as usize),
                1
            );
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut completed, 5000),
                0
            );
            assert_eq!(rt::guest_last_error(), 995);
            assert_eq!(completed, overlapped_ptr as usize);
        }
        assert_eq!(CloseHandle(handle), 1);
        assert_eq!(CloseHandle(port), 1);
        std::fs::remove_dir_all(path).unwrap();
    }
}
