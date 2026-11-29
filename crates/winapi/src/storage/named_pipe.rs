//! Local guest named pipes backed by private Unix sockets.

use mead_rt as rt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, LazyLock, Mutex, Weak,
};

pub(super) mod overlapped;

static NEXT: AtomicUsize = AtomicUsize::new(0x6100_0000);
static PIPES: LazyLock<Mutex<HashMap<usize, Arc<Pipe>>>> = LazyLock::new(Default::default);

static AVAILABILITY: (Mutex<u64>, std::sync::Condvar) = (Mutex::new(0), std::sync::Condvar::new());

fn availability_changed() {
    let mut generation = AVAILABILITY.0.lock().unwrap();
    *generation = generation.wrapping_add(1);
    AVAILABILITY.1.notify_all();
}

struct Server {
    listener: Arc<BoundListener>,
    overlapped: bool,
}

struct BoundListener {
    socket: UnixListener,
    path: PathBuf,
    instances: u32,
    default_timeout: u32,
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
    connection: Mutex<Option<Arc<Connection>>>,
    messages: bool,
    read_messages: AtomicBool,
    nonblocking: AtomicBool,
    closed: AtomicBool,
}

impl Pipe {
    fn connection(&self) -> Option<Arc<Connection>> {
        self.connection.lock().unwrap().clone()
    }

    fn install_connection(&self, connection: Connection) -> io::Result<()> {
        let mut current = self.connection.lock().unwrap();
        if current.is_some() || self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        *current = Some(Arc::new(connection));
        Ok(())
    }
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
    availability_changed();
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

#[cfg(test)]
pub(crate) fn create(path: &str, open_mode: u32, mode: u32, instances: u32) -> usize {
    create_with_timeout(path, open_mode, mode, instances, 0)
}

pub fn create_with_timeout(path: &str, open_mode: u32, mode: u32, instances: u32, timeout: u32) -> usize {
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
        let listener = Arc::new(BoundListener {
            socket, path: path.clone(), instances,
            default_timeout: if timeout == 0 { 50 } else { timeout },
            overlapped,
        });
        if overlapped {
            listener.socket.set_nonblocking(true)?;
        }
        listeners.insert(path, Arc::downgrade(&listener));
        Ok(Server { listener, overlapped })
    });
    match socket {
        Ok(server) => push(Pipe {
            server: Some(server),
            connection: Mutex::new(None),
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

fn pipe_availability(paths: &[PathBuf; 2]) -> Result<(bool, u32), u32> {
    let pipes = PIPES.lock().unwrap();
    let mut timeout = None;
    for pipe in pipes.values() {
        let Some(server) = &pipe.server else { continue };
        if !paths.contains(&server.listener.path) || pipe.closed.load(Ordering::Acquire) {
            continue;
        }
        // An unaccepted connection already occupies the next accept slot.
        let mut descriptor = libc::pollfd {
            fd: server.listener.socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let queued = unsafe { libc::poll(&mut descriptor, 1, 0) } > 0
            && descriptor.revents & libc::POLLIN != 0;
        if pipe.connection.lock().unwrap().is_none() && !queued {
            return Ok((true, server.listener.default_timeout));
        }
        timeout = Some(server.listener.default_timeout);
    }
    if let Some(timeout) = timeout {
        Ok((false, timeout))
    } else if paths.iter().any(|path| path.exists()) {
        Err(50) // An external listener has no local instance state.
    } else {
        Err(2)
    }
}

fn wait_for_availability(
    timeout: u32,
    mut availability: impl FnMut() -> Result<(bool, u32), u32>,
) -> Result<(), u32> {
    let started = Instant::now();
    let mut generation = *AVAILABILITY.0.lock().unwrap();
    let (mut ready, default_timeout) = availability()?;
    let timeout = if timeout == 0 { default_timeout } else { timeout };
    let deadline = (timeout != u32::MAX)
        .then(|| started + Duration::from_millis(u64::from(timeout)));
    loop {
        if ready {
            return Ok(());
        }
        let current = AVAILABILITY.0.lock().unwrap();
        let current = if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(121); // ERROR_SEM_TIMEOUT
            }
            let (current, _) = AVAILABILITY.1.wait_timeout_while(current, remaining, |current| *current == generation).unwrap();
            if *current == generation {
                return Err(121);
            }
            current
        } else {
            AVAILABILITY.1.wait_while(current, |current| *current == generation).unwrap()
        };
        generation = *current;
        drop(current);
        ready = availability()?.0;
    }
}

pub unsafe extern "win64" fn WaitNamedPipeW(path: *const u16, timeout: u32) -> i32 {
    let fail = |error| {
        rt::set_guest_last_error(error);
        0
    };
    let Some(path) = (unsafe { rt::wide_to_string(path) }) else { return fail(87) };
    let paths = match socket_path(&path, false).and_then(|bytes| {
        socket_path(&path, true).map(|messages| [bytes, messages])
    }) {
        Ok(paths) => paths,
        Err(error) => return fail(super::file_error(&error)),
    };
    match wait_for_availability(timeout, || pipe_availability(&paths)) {
        Ok(()) => 1,
        Err(error) => fail(error),
    }
}

#[test]
fn named_pipe_wait_reports_busy_timeout_and_existing_availability() {
    assert_eq!(wait_for_availability(0, || Ok((false, 1))), Err(121));
    let mut observations = 0;
    assert_eq!(wait_for_availability(50, || {
        observations += 1;
        if observations == 1 {
            availability_changed();
        }
        Ok((observations >= 2, 0))
    }), Ok(()));
    assert_eq!(wait_for_availability(u32::MAX, || Err(2)), Err(2));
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
                connection: Mutex::new(Some(Arc::new(connection))),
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
    if pipe.connection().is_some() {
        rt::set_guest_last_error(535);
        return 0;
    }
    match server.listener.socket.accept().and_then(|(stream, _)| {
        stream.set_nonblocking(pipe.nonblocking.load(Ordering::Relaxed))?;
        Connection::new(stream)
    }) {
        Ok(connection) => {
            if pipe.install_connection(connection).is_err() || server.overlapped {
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

pub extern "win64" fn DisconnectNamedPipe(handle: usize) -> i32 {
    let Some(pipe) = get(handle).filter(|pipe| pipe.server.is_some()) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if !overlapped::disconnect(handle, &pipe) {
        rt::set_guest_last_error(233); // ERROR_PIPE_NOT_CONNECTED
        return 0;
    }
    1
}

pub unsafe extern "win64" fn SetNamedPipeHandleState(
    handle: usize,
    mode: *const u32,
    max_collection_count: *const u32,
    collect_data_timeout: *const u32,
) -> i32 {
    let Some(pipe) = get(handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if !max_collection_count.is_null() || !collect_data_timeout.is_null() {
        rt::set_guest_last_error(50); // Remote collection settings are unsupported by local pipes.
        return 0;
    }
    if mode.is_null() {
        return 1;
    }
    let mode = unsafe { mode.read_unaligned() };
    if mode & !3 != 0 || (mode & 2 != 0 && !pipe.messages) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let nonblocking = mode & 1 != 0;
    let result = if let Some(connection) = pipe.connection() {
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
        pipe.server.is_none() && !pipe.messages && pipe.connection().is_some()
    })
}

pub(super) fn export_client(handle: usize) -> io::Result<OwnedFd> {
    let pipe = get(handle).ok_or(io::ErrorKind::NotFound)?;
    if pipe.server.is_some() || pipe.messages {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let connection = pipe.connection().ok_or(io::ErrorKind::NotConnected)?;
    Ok(connection.control.try_clone()?.into())
}

pub(crate) fn export_connected(handle: usize) -> io::Result<OwnedFd> {
    let pipe = get(handle).ok_or(io::ErrorKind::NotFound)?;
    if pipe.messages || pipe.nonblocking.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let connection = pipe.connection().ok_or(io::ErrorKind::NotConnected)?;
    Ok(connection.control.try_clone()?.into())
}

pub(crate) fn receive_connected(fd: OwnedFd) -> io::Result<usize> {
    let stream = UnixStream::from(fd);
    stream.peer_addr()?;
    Ok(push(Pipe {
        server: None,
        connection: Mutex::new(Some(Arc::new(Connection::new(stream)?))),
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
        connection: Mutex::new(Some(Arc::new(connection))),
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
        availability_changed();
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

pub(super) fn available_bytes(fd: i32) -> io::Result<usize> {
    let mut bytes: i32 = 0;
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut bytes as *mut i32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes.max(0) as usize)
}

fn peek_socket(fd: i32, buffer: &mut [u8]) -> Result<usize, u32> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let read = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    match read {
        0 => Err(109),
        n if n > 0 => Ok(n as usize),
        _ => {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock { Ok(0) } else { Err(super::file_error(&error)) }
        }
    }
}

fn peek_named(handle: usize, output: &mut [u8]) -> Option<Result<(usize, usize, usize), u32>> {
    let pipe = get(handle)?;
    Some((|| {
        let connection = pipe.connection().ok_or(233u32)?;
        let reader = connection.reader.lock().unwrap();
        let fd = connection.control.as_raw_fd();
        let available = available_bytes(fd).map_err(|error| super::file_error(&error))?;
        if available == 0 {
            peek_socket(fd, &mut [0])?; // Distinguish an idle connection from EOF.
            return Ok((0, 0, reader.remaining));
        }
        if !pipe.messages {
            let count = output.len().min(available);
            let copied = peek_socket(fd, &mut output[..count])?;
            return Ok((copied, available, 0));
        }
        let mut data = Vec::new();
        data.try_reserve_exact(available).map_err(|_| 8u32)?;
        data.resize(available, 0);
        let count = peek_socket(fd, &mut data)?;
        data.truncate(count);
        let mut offset = 0;
        let mut remaining = reader.remaining;
        let mut total = 0;
        let mut first = None;
        while offset < data.len() {
            if remaining == 0 {
                let Some(header) = data.get(offset..offset + 4) else { break };
                remaining = u32::from_le_bytes(header.try_into().unwrap()) as usize;
                offset += 4;
            }
            let bytes = remaining.min(data.len() - offset);
            first.get_or_insert((offset, bytes, remaining));
            total += bytes;
            offset += bytes;
            remaining = 0;
        }
        let (start, bytes, length) = first.unwrap_or((0, 0, reader.remaining));
        let copied = bytes.min(output.len());
        output[..copied].copy_from_slice(&data[start..start + copied]);
        Ok((copied, total, length.saturating_sub(copied)))
    })())
}

pub unsafe extern "win64" fn PeekNamedPipe(
    handle: usize, buffer: *mut u8, size: u32, read: *mut u32, available: *mut u32, remaining: *mut u32,
) -> i32 {
    let output = if buffer.is_null() || size == 0 {
        &mut [][..]
    } else {
        unsafe { std::slice::from_raw_parts_mut(buffer, size as usize) }
    };
    let result = peek_named(handle, output).or_else(|| {
        super::anonymous_pipe::peek(handle, output).map(|result| result.map(|(read, total)| (read, total, 0)))
    });
    match result.unwrap_or(Err(6)) {
        Ok((copied, total, left)) => {
            for (out, value) in [(read, copied), (available, total), (remaining, left)] {
                if !out.is_null() {
                    unsafe { out.write_unaligned(value.min(u32::MAX as usize) as u32) };
                }
            }
            1
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn TransactNamedPipe(
    handle: usize,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
    received: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    let result = (|| -> Result<bool, u32> {
        if received.is_null() || (input.is_null() && input_size != 0)
            || (output.is_null() && output_size != 0)
        {
            return Err(87);
        }
        unsafe { received.write_unaligned(0) };
        let pipe = get(handle).ok_or(6u32)?;
        if !pipe.messages || !pipe.read_messages.load(Ordering::Relaxed) {
            return Err(87);
        }
        if !overlapped.is_null() || pipe.nonblocking.load(Ordering::Relaxed) {
            return Err(50);
        }
        let connection = pipe.connection().ok_or(233u32)?;
        let mut reader = connection.reader.lock().unwrap();
        if reader.remaining != 0 {
            return Err(234);
        }
        {
            let mut writer = connection.writer.lock().unwrap();
            writer.write_all(&input_size.to_le_bytes()).map_err(|_| 109u32)?;
            if input_size != 0 {
                let input = unsafe { std::slice::from_raw_parts(input, input_size as usize) };
                writer.write_all(input).map_err(|_| 109u32)?;
            }
        }
        let mut size = [0; 4];
        reader.stream.read_exact(&mut size).map_err(|_| 109u32)?;
        reader.remaining = u32::from_le_bytes(size) as usize;
        let count = reader.remaining.min(output_size as usize);
        if count != 0 {
            let output = unsafe { std::slice::from_raw_parts_mut(output, count) };
            reader.stream.read_exact(output).map_err(|_| 109u32)?;
        }
        reader.remaining -= count;
        unsafe { received.write_unaligned(count as u32) };
        Ok(reader.remaining == 0)
    })();
    match result {
        Ok(true) => 1,
        Ok(false) => {
            rt::set_guest_last_error(234); // ERROR_MORE_DATA
            0
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub fn read(handle: usize, buffer: &mut [u8]) -> Option<Result<(usize, bool), u32>> {
    let pipe = get(handle)?;
    let mut read = || -> io::Result<_> {
        let connection = pipe.connection().ok_or(io::ErrorKind::NotConnected)?;
        let mut read = connection.reader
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
        let connection = pipe.connection().ok_or(io::ErrorKind::NotConnected)?;
        let mut stream = connection.writer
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
    fn transaction_preserves_unread_reply_bytes() {
        let (left, right) = UnixStream::pair().unwrap();
        let linked = |stream| push(Pipe {
            server: None,
            connection: Mutex::new(Some(Arc::new(Connection::new(stream).unwrap()))),
            messages: true,
            read_messages: AtomicBool::new(true),
            nonblocking: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        let server = linked(left);
        let client = linked(right);
        let worker = std::thread::spawn(move || {
            let mut request = [0; 16];
            assert_eq!(read(server, &mut request), Some(Ok((4, false))));
            assert_eq!(&request[..4], b"ping");
            assert_eq!(write(server, b"reply"), Some(Ok(5)));
            assert!(close(server));
        });
        let mut output = [0; 3];
        let mut received = 0;
        assert_eq!(unsafe {
            TransactNamedPipe(client, b"ping".as_ptr(), 4, output.as_mut_ptr(), 3,
                              &mut received, std::ptr::null_mut())
        }, 0);
        assert_eq!(rt::guest_last_error(), 234);
        assert_eq!(received, 3);
        assert_eq!(&output, b"rep");
        assert_eq!(read(client, &mut output), Some(Ok((2, false))));
        assert_eq!(&output[..2], b"ly");
        assert!(close(client));
        worker.join().unwrap();
    }

    #[test]
    fn message_pipe_reports_remaining_bytes() {
        let (left, right) = UnixStream::pair().unwrap();
        let linked = |stream| {
            push(Pipe {
                server: None,
                connection: Mutex::new(Some(Arc::new(Connection::new(stream).unwrap()))),
                messages: true,
                read_messages: AtomicBool::new(false),
                nonblocking: AtomicBool::new(false),
                closed: AtomicBool::new(false),
            })
        };
        let server = linked(left);
        let client = linked(right);
        assert_eq!(unsafe {
            SetNamedPipeHandleState(server, &2, std::ptr::null(), std::ptr::null())
        }, 1);
        assert_eq!(write(client, b"hello"), Some(Ok(5)));
        let mut buffer = [0; 3];
        assert_eq!(read(server, &mut buffer), Some(Ok((3, true))));
        assert_eq!(&buffer, b"hel");
        assert_eq!(read(server, &mut buffer), Some(Ok((2, false))));
        assert_eq!(&buffer[..2], b"lo");
        assert_eq!(unsafe {
            SetNamedPipeHandleState(server, &0, std::ptr::null(), std::ptr::null())
        }, 1);
        assert_eq!(write(client, b"world"), Some(Ok(5)));
        assert_eq!(read(server, &mut buffer), Some(Ok((3, false))));
        assert_eq!(&buffer, b"wor");
        assert!(close(client));
        assert!(close(server));
    }
}

pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(PIPES.lock().unwrap().keys().copied());
}

#[test]
fn peek_copies_without_consuming_and_counts_message_payload() {
    let (server, client) = UnixStream::pair().unwrap();
    let register = |stream| push(Pipe {
        server: None,
        connection: Mutex::new(Some(Arc::new(Connection::new(stream).unwrap()))),
        messages: true,
        read_messages: AtomicBool::new(true),
        nonblocking: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    });
    let server = register(server);
    let client = register(client);
    assert_eq!(write(client, b"hello").unwrap(), Ok(5));
    assert_eq!(write(client, b"world").unwrap(), Ok(5));
    let mut bytes = [0; 2];
    assert_eq!(peek_named(server, &mut bytes), Some(Ok((2, 10, 3))));
    assert_eq!(&bytes, b"he");
    let mut message = [0; 5];
    assert_eq!(read(server, &mut message), Some(Ok((5, false))));
    assert_eq!(&message, b"hello");
    assert!(close(client));
    assert!(close(server));

    let (source, sink) = super::anonymous_pipe::create(false).unwrap();
    assert_eq!(super::anonymous_pipe::write(sink, b"abc"), Some(Ok(3)));
    assert_eq!(super::anonymous_pipe::peek(source, &mut bytes), Some(Ok((2, 3))));
    assert_eq!(&bytes, b"ab");
    assert_eq!(super::anonymous_pipe::read(source, &mut bytes), Some(Ok(2)));
    assert_eq!(&bytes, b"ab");
    super::CloseHandle(source);
    super::CloseHandle(sink);
}

#[test]
fn disconnect_drops_old_peer_and_allows_connection_replacement() {
    let (server, peer) = UnixStream::pair().unwrap();
    let handle = push(Pipe {
        server: None,
        connection: Mutex::new(Some(Arc::new(Connection::new(server).unwrap()))),
        messages: false,
        read_messages: AtomicBool::new(false),
        nonblocking: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    });
    let pipe = get(handle).unwrap();
    let old_connection = Arc::downgrade(&pipe.connection().unwrap());
    assert!(overlapped::disconnect(handle, &pipe));
    assert!(old_connection.upgrade().is_none());
    assert!(!overlapped::disconnect(handle, &pipe));
    let mut buffer = [0; 1];
    peer.set_nonblocking(true).unwrap();
    assert_eq!(File::from(OwnedFd::from(peer)).read(&mut buffer).unwrap(), 0);
    let (server, replacement) = UnixStream::pair().unwrap();
    pipe.install_connection(Connection::new(server).unwrap()).unwrap();
    File::from(OwnedFd::from(replacement)).write_all(b"x").unwrap();
    assert_eq!(read(handle, &mut buffer), Some(Ok((1, false))));
    assert_eq!(&buffer, b"x");
    assert!(close(handle));
}
