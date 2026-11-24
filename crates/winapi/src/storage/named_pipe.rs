//! Local guest named pipes backed by private Unix sockets.

use mead_rt as rt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, LazyLock, Mutex, OnceLock, Weak,
};

pub(super) mod overlapped;

static NEXT: AtomicUsize = AtomicUsize::new(0x6100_0000);
static PIPES: LazyLock<Mutex<HashMap<usize, Arc<Pipe>>>> = LazyLock::new(Default::default);

struct Server {
    listener: Arc<BoundListener>,
    overlapped: bool,
}

struct BoundListener {
    socket: UnixListener,
    path: PathBuf,
    instances: u32,
    overlapped: bool,
}

static LISTENERS: LazyLock<Mutex<HashMap<PathBuf, Weak<BoundListener>>>> =
    LazyLock::new(Default::default);

impl Drop for BoundListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct Reader {
    stream: File,
    remaining: usize,
}

struct Connection {
    reader: Mutex<Reader>,
    writer: Mutex<File>,
    control: UnixStream,
}

struct Pipe {
    server: Option<Server>,
    connection: OnceLock<Connection>,
    messages: bool,
    read_messages: AtomicBool,
    nonblocking: AtomicBool,
    closed: AtomicBool,
}

impl Connection {
    fn new(stream: UnixStream) -> io::Result<Self> {
        Ok(Self {
            reader: Mutex::new(Reader {
                stream: File::from(OwnedFd::from(stream.try_clone()?)),
                remaining: 0,
            }),
            writer: Mutex::new(File::from(OwnedFd::from(stream.try_clone()?))),
            control: stream,
        })
    }
}

fn push(pipe: Pipe) -> usize {
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    PIPES.lock().unwrap().insert(handle, Arc::new(pipe));
    handle
}

fn get(handle: usize) -> Option<Arc<Pipe>> {
    PIPES.lock().unwrap().get(&handle).cloned()
}

pub fn is_pipe_path(path: &str) -> bool {
    path.get(..9).is_some_and(|prefix| {
        [r"\\.\pipe\", r"\\?\pipe\"].iter().any(|form| prefix.eq_ignore_ascii_case(form))
    })
}

/// Accept a self-relative descriptor with no owner, group or DACL and a
/// single mandatory label for untrusted integrity with no policy bits.
/// This label imposes no access checks beyond the private socket namespace.
pub(super) unsafe fn uses_default_access(descriptor: *const u8) -> bool {
    let header = unsafe { std::slice::from_raw_parts(descriptor, 20) };
    const HEADER: [u8; 20] = [
        1, 0, 0x10, 0x80, // Revision, SE_SELF_RELATIVE | SE_SACL_PRESENT
        0, 0, 0, 0, // Owner
        0, 0, 0, 0, // Group
        20, 0, 0, 0, // SACL offset
        0, 0, 0, 0, // DACL
    ];
    if header != HEADER {
        return false;
    }
    const LABEL: [u8; 28] = [
        2, 0, 28, 0, 1, 0, 0, 0, // ACL header
        0x11, 0, 20, 0, 0, 0, 0, 0, // SYSTEM_MANDATORY_LABEL_ACE, policy zero
        1, 1, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, // S-1-16-0
    ];
    let acl = unsafe { descriptor.add(20) };
    let acl_header = unsafe { std::slice::from_raw_parts(acl, 8) };
    acl_header == &LABEL[..8]
        && unsafe { std::slice::from_raw_parts(acl.add(8), 20) == &LABEL[8..] }
}

fn socket_path(path: &str, messages: bool) -> io::Result<PathBuf> {
    use std::fmt::Write;
    if !is_pipe_path(path) || path.len() <= 9 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let digest = Sha256::digest(path[9..].to_ascii_lowercase().as_bytes());
    let mut name = String::from(if messages { "pm-" } else { "pb-" });
    for byte in &digest[..16] {
        let _ = write!(name, "{byte:02x}");
    }
    Ok(crate::linux_named_objects::directory()?.join(name))
}

pub fn create(path: &str, open_mode: u32, mode: u32, instances: u32) -> usize {
    const OVERLAPPED: u32 = 0x4000_0000;
    if open_mode & 3 != 3 || instances == 0 || mode & 1 != 0 {
        rt::set_guest_last_error(50);
        return usize::MAX;
    }
    let messages = mode & 4 != 0;
    let overlapped = open_mode & OVERLAPPED != 0;
    let socket = socket_path(path, messages).and_then(|path| {
        let mut listeners = LISTENERS.lock().unwrap();
        if let Some(listener) = listeners.get(&path).and_then(Weak::upgrade) {
            if open_mode & 0x0008_0000 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into()); // FILE_FLAG_FIRST_PIPE_INSTANCE
            }
            if !overlapped || !listener.overlapped || instances != listener.instances {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            if instances != 255 && Arc::strong_count(&listener) > instances as usize {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            return Ok(Server { listener, overlapped });
        }
        listeners.retain(|_, listener| listener.strong_count() != 0);
        let socket = UnixListener::bind(&path)?;
        let listener = Arc::new(BoundListener { socket, path: path.clone(), instances, overlapped });
        if overlapped {
            listener.socket.set_nonblocking(true)?;
        }
        listeners.insert(path, Arc::downgrade(&listener));
        Ok(Server { listener, overlapped })
    });
    match socket {
        Ok(server) => push(Pipe {
            server: Some(server),
            connection: OnceLock::new(),
            messages,
            read_messages: AtomicBool::new(mode & 2 != 0),
            nonblocking: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }),
        Err(error) => {
            rt::set_guest_last_error(if error.kind() == io::ErrorKind::AddrInUse {
                231
            } else {
                super::file_error(&error)
            });
            usize::MAX
        }
    }
}

pub fn open(path: &str) -> usize {
    for messages in [false, true] {
        let Some(stream) = socket_path(path, messages)
            .ok()
            .and_then(|path| UnixStream::connect(path).ok())
        else {
            continue;
        };
        if let Ok(connection) = Connection::new(stream) {
            return push(Pipe {
                server: None,
                connection: OnceLock::from(connection),
                messages,
                read_messages: AtomicBool::new(false),
                nonblocking: AtomicBool::new(false),
                closed: AtomicBool::new(false),
            });
        }
    }
    rt::set_guest_last_error(2);
    usize::MAX
}

pub fn connect(handle: usize, overlapped: usize) -> i32 {
    if overlapped != 0 {
        return unsafe { overlapped::connect(handle, overlapped as *mut u8) };
    }
    let Some(pipe) = get(handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    let Some(server) = &pipe.server else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if pipe.connection.get().is_some() {
        rt::set_guest_last_error(535);
        return 0;
    }
    match server.listener.socket.accept().and_then(|(stream, _)| {
        stream.set_nonblocking(pipe.nonblocking.load(Ordering::Relaxed))?;
        Connection::new(stream)
    }) {
        Ok(connection) => {
            if pipe.connection.set(connection).is_err() || server.overlapped {
                rt::set_guest_last_error(535); // ERROR_PIPE_CONNECTED
                0
            } else {
                1
            }
        }
        Err(error) => {
            rt::set_guest_last_error(if error.kind() == io::ErrorKind::WouldBlock {
                536
            } else {
                super::file_error(&error)
            });
            0
        }
    }
}

pub fn set_mode(handle: usize, mode: u32) -> i32 {
    let Some(pipe) = get(handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if mode & !3 != 0 || (mode & 2 != 0 && !pipe.messages) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let nonblocking = mode & 1 != 0;
    let result = if let Some(connection) = pipe.connection.get() {
        connection.control.set_nonblocking(nonblocking)
    } else if let Some(server) = &pipe.server {
        server.listener.socket.set_nonblocking(nonblocking || server.overlapped)
    } else {
        Ok(())
    };
    if let Err(error) = result {
        rt::set_guest_last_error(super::file_error(&error));
        return 0;
    }
    pipe.nonblocking.store(nonblocking, Ordering::Relaxed);
    pipe.read_messages.store(mode & 2 != 0, Ordering::Relaxed);
    1
}

pub fn contains(handle: usize) -> bool {
    get(handle).is_some()
}

pub(super) fn inheritable(handle: usize) -> bool {
    get(handle).is_some_and(|pipe| {
        pipe.server.is_none() && !pipe.messages && pipe.connection.get().is_some()
    })
}

pub(super) fn export_client(handle: usize) -> io::Result<OwnedFd> {
    let pipe = get(handle).ok_or(io::ErrorKind::NotFound)?;
    if pipe.server.is_some() || pipe.messages {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let connection = pipe.connection.get().ok_or(io::ErrorKind::NotConnected)?;
    Ok(connection.control.try_clone()?.into())
}

pub(crate) fn export_connected(handle: usize) -> io::Result<OwnedFd> {
    let pipe = get(handle).ok_or(io::ErrorKind::NotFound)?;
    if pipe.messages || pipe.nonblocking.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let connection = pipe.connection.get().ok_or(io::ErrorKind::NotConnected)?;
    Ok(connection.control.try_clone()?.into())
}

pub(crate) fn receive_connected(fd: OwnedFd) -> io::Result<usize> {
    let stream = UnixStream::from(fd);
    stream.peer_addr()?;
    Ok(push(Pipe {
        server: None,
        connection: OnceLock::from(Connection::new(stream)?),
        messages: false,
        read_messages: AtomicBool::new(false),
        nonblocking: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    }))
}

pub(super) fn restore_client(handle: usize, descriptor: OwnedFd) -> bool {
    if !(0x6100_0000..0x6200_0000).contains(&handle) {
        return false;
    }
    let stream = UnixStream::from(descriptor);
    if stream.peer_addr().is_err() {
        return false;
    }
    let Ok(connection) = Connection::new(stream) else { return false };
    let mut pipes = PIPES.lock().unwrap();
    if pipes.contains_key(&handle) {
        return false;
    }
    pipes.insert(handle, Arc::new(Pipe {
        server: None,
        connection: OnceLock::from(connection),
        messages: false,
        read_messages: AtomicBool::new(false),
        nonblocking: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    }));
    NEXT.fetch_max(handle + 1, Ordering::Relaxed);
    true
}

pub fn close(handle: usize) -> bool {
    let pipe = PIPES.lock().unwrap().remove(&handle);
    if let Some(pipe) = pipe {
        pipe.closed.store(true, Ordering::Release);
        overlapped::cancel(handle, 0, None);
        super::inherited_files::forget(handle);
        true
    } else {
        false
    }
}

pub(super) fn completion_capable(handle: usize) -> bool {
    get(handle).is_some_and(|pipe| !pipe.messages)
}

pub extern "win64" fn CancelIo(handle: usize) -> i32 {
    if !contains(handle) && !super::can_complete_io(handle) {
        rt::set_guest_last_error(6);
        return 0;
    }
    let owner = Some(crate::kernel32::GetCurrentThreadId());
    overlapped::cancel(handle, 0, owner);
    super::directory_changes::cancel(handle, 0, owner);
    crate::winsock::overlapped::cancel(handle, 0, owner);
    1
}

pub extern "win64" fn CancelIoEx(handle: usize, overlapped: usize) -> i32 {
    if !contains(handle) && !super::can_complete_io(handle) {
        rt::set_guest_last_error(6);
        return 0;
    }
    if overlapped::cancel(handle, overlapped, None) || super::directory_changes::cancel(handle, overlapped, None)
        || crate::winsock::overlapped::cancel(handle, overlapped, None) {
        1
    } else {
        rt::set_guest_last_error(1168);
        0
    }
}

pub fn read(handle: usize, buffer: &mut [u8]) -> Option<Result<(usize, bool), u32>> {
    let pipe = get(handle)?;
    let mut read = || -> io::Result<_> {
        let mut read = pipe
            .connection
            .get()
            .ok_or(io::ErrorKind::NotConnected)?
            .reader
            .lock()
            .unwrap();
        if buffer.is_empty() {
            return Ok((0, false));
        }
        if !pipe.messages {
            return Ok((read.stream.read(buffer)?, false));
        }
        if read.remaining == 0 {
            let mut size = [0u8; 4];
            read.stream.read_exact(&mut size)?;
            read.remaining = u32::from_le_bytes(size) as usize;
        }
        let count = buffer.len().min(read.remaining);
        read.stream.read_exact(&mut buffer[..count])?;
        read.remaining -= count;
        Ok((
            count,
            read.remaining != 0 && pipe.read_messages.load(Ordering::Relaxed),
        ))
    };
    Some(read().map_err(|_| 109))
}

pub fn write(handle: usize, buffer: &[u8]) -> Option<Result<usize, u32>> {
    let pipe = get(handle)?;
    let write = || -> io::Result<usize> {
        let mut stream = pipe
            .connection
            .get()
            .ok_or(io::ErrorKind::NotConnected)?
            .writer
            .lock()
            .unwrap();
        if pipe.messages {
            stream.write_all(&(buffer.len() as u32).to_le_bytes())?;
        }
        stream.write_all(buffer)?;
        Ok(buffer.len())
    };
    Some(write().map_err(|_| 109))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_client_handle_survives_recursive_launch() {
        const CHILD: &str = "MEAD_TEST_INHERITED_PIPE_HANDLE";
        const SECTION: &str = "MEAD_TEST_INHERITED_SECTION_HANDLE";
        const EXCLUDED: &str = "MEAD_TEST_EXCLUDED_SECTION_HANDLE";
        if let Ok(handle) = std::env::var(CHILD) {
            super::super::restore_inherited_files();
            let handle = handle.parse().unwrap();
            let section = std::env::var(SECTION).unwrap().parse().unwrap();
            let excluded = std::env::var(EXCLUDED).unwrap().parse().unwrap();
            let view = super::super::MapViewOfFile(section, 4, 0, 0, 4096);
            assert_ne!(view, 0);
            assert_eq!(unsafe { (view as *const u8).read() }, 73);
            assert_eq!(super::super::MapViewOfFile(section, 2, 0, 0, 4096), 0);
            assert_eq!(rt::guest_last_error(), 5);
            assert_eq!(super::super::MapViewOfFile(excluded, 4, 0, 0, 4096), 0);
            assert_eq!(super::super::UnmapViewOfFile(view), 1);
            assert_eq!(super::super::CloseHandle(section), 1);
            let mut object_type = [0u8; 168];
            let mut returned = 0;
            assert_eq!(
                unsafe {
                    crate::ntdll::NtQueryObject(
                        handle, 2, object_type.as_mut_ptr(), object_type.len() as u32, &mut returned,
                    )
                },
                0
            );
            assert_eq!(returned, 114);
            assert_eq!(&object_type[104..114], b"F\0i\0l\0e\0\0\0");
            assert_eq!(write(handle, b"child"), Some(Ok(5)));
            assert!(close(handle));
            return;
        }
        let path = r"\\.\pipe\mead-inherited-client-test";
        let server = create(path, 3, 0, 1);
        assert_ne!(server, usize::MAX);
        let client = open(path);
        assert_ne!(client, usize::MAX);
        assert_eq!(connect(server, 0), 1);
        assert_eq!(super::super::SetHandleInformation(client, 1, 1), 1);

        let source = unsafe {
            super::super::CreateFileMappingW(usize::MAX, std::ptr::null(), 4, 0, 4096, std::ptr::null())
        };
        assert_ne!(source, 0);
        let view = super::super::MapViewOfFile(source, 2, 0, 0, 4096);
        assert_ne!(view, 0);
        unsafe { (view as *mut u8).write(73) };
        let section = super::super::duplicate_file_mapping(source, 5, false, true).unwrap().unwrap();
        assert_eq!(super::super::SetHandleInformation(source, 1, 1), 1);

        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "storage::named_pipe::tests::connected_client_handle_survives_recursive_launch"])
            .env(CHILD, client.to_string())
            .env(SECTION, section.to_string())
            .env(EXCLUDED, source.to_string());
        super::super::inherited_files::pass(&mut command, true, Some(&[client, section])).unwrap();
        assert!(command.status().unwrap().success());

        let mut buffer = [0; 5];
        assert_eq!(read(server, &mut buffer), Some(Ok((5, false))));
        assert_eq!(&buffer, b"child");
        assert_eq!(super::super::UnmapViewOfFile(view), 1);
        assert_eq!(super::super::CloseHandle(section), 1);
        assert_eq!(super::super::CloseHandle(source), 1);
        assert!(close(client));
        assert!(close(server));
    }

    #[test]
    fn ansi_pipe_server_accepts_extended_path_client() {
        let server = unsafe { super::super::CreateNamedPipeA(
            c"\\\\.\\pipe\\mead-ansi-extended-test".as_ptr().cast(),
            3, 0, 1, 0, 0, 0, std::ptr::null(),
        ) };
        assert_ne!(server, usize::MAX);
        let client = open(r"\\?\pipe\mead-ansi-extended-test");
        assert_ne!(client, usize::MAX);
        assert_eq!(connect(server, 0), 1);
        assert!(close(client));
        assert!(close(server));
    }

    #[test]
    fn overlapped_server_accepts_a_client_that_connected_first() {
        let path = r"\\.\pipe\mead-overlapped-connect-test";
        let server = create(path, 0x4000_0003, 0, 1);
        assert_ne!(server, usize::MAX, "last error {}", rt::guest_last_error());
        let client = open(path);
        assert_ne!(client, usize::MAX);
        assert_eq!(connect(server, 0), 0);
        assert_eq!(rt::guest_last_error(), 535);
        assert_eq!(write(client, b"a"), Some(Ok(1)));
        let mut buffer = [0; 1];
        assert_eq!(read(server, &mut buffer), Some(Ok((1, false))));
        assert_eq!(&buffer, b"a");
        assert!(close(client));
        assert!(close(server));
    }

    #[test]
    fn overlapped_pipe_instances_share_a_listener_and_complete_independently() {
        use crate::sync::io_completion::{CreateIoCompletionPort, GetQueuedCompletionStatus};
        let path = r"\\.\pipe\mead-overlapped-instance-test";
        let first = create(path, 0x4000_0003, 0, 2);
        let second = create(path, 0x4000_0003, 0, 2);
        assert_ne!(first, usize::MAX);
        assert_ne!(second, usize::MAX);
        assert_eq!(create(path, 0x4000_0003, 0, 2), usize::MAX);
        assert_eq!(rt::guest_last_error(), 231);
        let port = CreateIoCompletionPort(first, 0, 1, 0);
        assert_ne!(port, 0);
        assert_eq!(CreateIoCompletionPort(second, port, 2, 0), port);
        let mut first_connect = [0usize; 4];
        let mut second_connect = [0usize; 4];
        for (server, operation) in [(first, &mut first_connect), (second, &mut second_connect)] {
            assert_eq!(connect(server, operation.as_mut_ptr() as usize), 0);
            assert_eq!(rt::guest_last_error(), 997);
        }
        let client = open(path);
        assert_ne!(client, usize::MAX);
        let (mut bytes, mut key, mut completed) = (0, 0, 0);
        let mut dequeue = || unsafe {
            let result = GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut completed, 2000);
            (result, key)
        };
        let (result, connected) = dequeue();
        assert_eq!(result, 1);
        assert!(matches!(connected, 1 | 2));
        let pending = if connected == 1 { second } else { first };
        assert_eq!(CancelIoEx(pending, 0), 1);
        assert_eq!(dequeue(), (0, 3 - connected));
        assert_eq!(rt::guest_last_error(), 995);
        for handle in [first, second, client, port] {
            assert_eq!(crate::storage::CloseHandle(handle), 1);
        }
    }

    #[test]
    fn message_pipe_reports_remaining_bytes() {
        let (left, right) = UnixStream::pair().unwrap();
        let linked = |stream| {
            push(Pipe {
                server: None,
                connection: OnceLock::from(Connection::new(stream).unwrap()),
                messages: true,
                read_messages: AtomicBool::new(true),
                nonblocking: AtomicBool::new(false),
                closed: AtomicBool::new(false),
            })
        };
        let server = linked(left);
        let client = linked(right);
        assert_eq!(write(client, b"hello"), Some(Ok(5)));
        let mut buffer = [0; 3];
        assert_eq!(read(server, &mut buffer), Some(Ok((3, true))));
        assert_eq!(&buffer, b"hel");
        assert_eq!(read(server, &mut buffer), Some(Ok((2, false))));
        assert_eq!(&buffer[..2], b"lo");
        assert!(close(client));
        assert!(close(server));
    }
}

pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(PIPES.lock().unwrap().keys().copied());
}
