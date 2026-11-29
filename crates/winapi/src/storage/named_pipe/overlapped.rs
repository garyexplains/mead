//! Overlapped guest byte-pipe operations backed by nonblocking socket calls.
use super::{get, Connection, Pipe};
use mead_rt as rt;
use std::{
    collections::HashMap,
    io,
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Condvar, LazyLock, Mutex,
    },
};

const STATUS_PENDING: usize = 0x103;
const STATUS_CANCELLED: usize = 0xc000_0120;
const STATUS_PIPE_BROKEN: usize = 0xc000_014b;
const STATUS_INSUFFICIENT_RESOURCES: usize = 0xc000_009a;

unsafe extern "C" {
    fn recv(fd: i32, buffer: *mut u8, length: usize, flags: i32) -> isize;
    fn send(fd: i32, buffer: *const u8, length: usize, flags: i32) -> isize;
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Direction {
    Read,
    Write,
    Connect,
}

impl Direction {
    const ALL: [Self; 3] = [Self::Read, Self::Write, Self::Connect];
}

struct Request {
    id: usize,
    thread: u32,
    overlapped: usize,
    buffer: usize,
    length: usize,
    transferred: usize,
    wake: Option<Arc<crate::linux_wake::Wake>>,
}
type Key = (usize, Direction);
static REQUESTS: LazyLock<Mutex<HashMap<Key, Request>>> = LazyLock::new(Default::default);
static COMPLETED: Condvar = Condvar::new();
static NEXT: AtomicUsize = AtomicUsize::new(1);

unsafe fn attempt(request: &mut Request, fd: i32, direction: Direction) -> Option<usize> {
    if request.length == 0 {
        if direction == Direction::Write {
            return Some(0);
        }
        // A zero-byte overlapped read is a readiness probe. Leave the
        // byte queued for the following read and report EOF separately.
        let mut byte = 0u8;
        loop {
            match unsafe { recv(fd, &mut byte, 1, 0x42) } { // MSG_PEEK | MSG_DONTWAIT
                1 => return Some(0),
                0 => return Some(STATUS_PIPE_BROKEN),
                _ => match io::Error::last_os_error().kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => return None,
                    _ => return Some(STATUS_PIPE_BROKEN),
                },
            }
        }
    }
    loop {
        let remaining = request.length - request.transferred;
        let pointer = (request.buffer + request.transferred) as *mut u8;
        let count = unsafe {
            match direction {
                Direction::Read => recv(fd, pointer, remaining, 0x40), // MSG_DONTWAIT
                Direction::Write => send(fd, pointer, remaining, 0x4040), // Also MSG_NOSIGNAL
                Direction::Connect => unreachable!(),
            }
        };
        match count {
            0 => return Some(STATUS_PIPE_BROKEN),
            1.. => {
                request.transferred += count as usize;
                if direction == Direction::Read || request.transferred == request.length {
                    return Some(0);
                }
            }
            _ => match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return None,
                _ => return Some(STATUS_PIPE_BROKEN),
            },
        }
    }
}

unsafe fn finish(handle: usize, request: Request, status: usize) {
    let overlapped = request.overlapped as *mut u8;
    let event = unsafe { overlapped.add(24).cast::<usize>().read_unaligned() } & !1;
    unsafe {
        overlapped
            .add(8)
            .cast::<usize>()
            .write_unaligned(request.transferred);
        overlapped.cast::<usize>().write_unaligned(status);
    }
    crate::sync::io_completion::complete_file_status(
        handle,
        request.transferred,
        overlapped,
        status,
    );
    if event != 0 {
        crate::sync::SetEvent(event);
    }
    COMPLETED.notify_all();
}

pub(in crate::storage) unsafe fn result(
    handle: usize, overlapped: *const u8, count: *mut u32, wait: bool,
) -> i32 {
    let mut requests = REQUESTS.lock().unwrap();
    let pending = |requests: &HashMap<Key, Request>| {
        Direction::ALL.into_iter().any(|direction| {
            requests.get(&(handle, direction))
                .is_some_and(|request| request.overlapped == overlapped as usize)
        })
    };
    if wait {
        requests = COMPLETED.wait_while(requests, |requests| pending(requests)).unwrap();
    }
    let status = unsafe { overlapped.cast::<usize>().read_unaligned() };
    if pending(&requests) || status == STATUS_PENDING {
        rt::set_guest_last_error(996); // ERROR_IO_INCOMPLETE
        return 0;
    }
    let transferred = unsafe { overlapped.add(8).cast::<usize>().read_unaligned() };
    unsafe { count.write_unaligned(transferred as u32) };
    if status as i32 >= 0 {
        return 1;
    }
    rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status as i32));
    0
}

fn worker(key: Key, id: usize, pipe: Arc<Pipe>, connection: Option<Arc<Connection>>, wake: Arc<crate::linux_wake::Wake>) {
    let fd = if key.1 == Direction::Connect {
        pipe.server.as_ref().unwrap().listener.socket.as_raw_fd()
    } else {
        connection.as_ref().unwrap().control.as_raw_fd()
    };
    let events = if key.1 == Direction::Write { libc::POLLOUT } else { libc::POLLIN };
    loop {
        let ready = wake.wait(fd, events);
        if matches!(ready, Ok(false)) {
            return;
        }
        let mut requests = REQUESTS.lock().unwrap();
        let Some(request) = requests.get_mut(&key).filter(|request| request.id == id) else {
            return;
        };
        let status = if ready.is_ok() {
            if key.1 == Direction::Connect {
                match accept(&pipe) {
                    Ok(()) => Some(0),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
                    Err(_) => Some(STATUS_PIPE_BROKEN),
                }
            } else {
                unsafe { attempt(request, fd, key.1) }
            }
        } else {
            Some(STATUS_PIPE_BROKEN)
        };
        if let Some(status) = status {
            unsafe { finish(key.0, requests.remove(&key).unwrap(), status) };
            return;
        }
    }
}

fn accept(pipe: &Pipe) -> io::Result<()> {
    let server = pipe.server.as_ref().unwrap();
    loop {
        match server.listener.socket.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(pipe.nonblocking.load(Ordering::Relaxed))?;
                return pipe.install_connection(Connection::new(stream)?);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

pub(super) unsafe fn connect(handle: usize, overlapped: *mut u8) -> i32 {
    let Some(pipe) = get(handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    let mut requests = REQUESTS.lock().unwrap();
    if pipe.closed.load(Ordering::Acquire) || pipe.server.as_ref().is_none_or(|server| !server.overlapped) {
        rt::set_guest_last_error(6);
        return 0;
    }
    let key = (handle, Direction::Connect);
    if requests.contains_key(&key)
        || requests.values().any(|request| request.overlapped == overlapped as usize)
    {
        rt::set_guest_last_error(170);
        return 0;
    }
    if pipe.connection().is_some() {
        rt::set_guest_last_error(535);
        return 0;
    }
    match accept(&pipe) {
        Ok(()) => {
            rt::set_guest_last_error(535); // Client connected before ConnectNamedPipe.
            return 0;
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => {
            rt::set_guest_last_error(super::super::file_error(&error));
            return 0;
        }
    }
    let event = unsafe { overlapped.add(24).cast::<usize>().read_unaligned() } & !1;
    if event != 0 {
        crate::sync::ResetEvent(event);
    }
    let Ok(wake) = crate::linux_wake::Wake::new().map(Arc::new) else {
        rt::set_guest_last_error(8);
        return 0;
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let request = Request {
        wake: Some(Arc::clone(&wake)),
        id,
        thread: crate::kernel32::GetCurrentThreadId(),
        overlapped: overlapped as usize,
        buffer: 0,
        length: 0,
        transferred: 0,
    };
    unsafe {
        overlapped.cast::<usize>().write_unaligned(STATUS_PENDING);
        overlapped.add(8).cast::<usize>().write_unaligned(0);
    }
    requests.insert(key, request);
    if std::thread::Builder::new().spawn(move || worker(key, id, pipe, None, wake)).is_err() {
        requests.remove(&key);
        unsafe { overlapped.cast::<usize>().write_unaligned(STATUS_INSUFFICIENT_RESOURCES) };
        rt::set_guest_last_error(8);
        return 0;
    }
    rt::set_guest_last_error(997);
    0
}

unsafe fn submit(
    handle: usize,
    buffer: usize,
    length: u32,
    count: *mut u32,
    overlapped: *mut u8,
    direction: Direction,
) -> i32 {
    let Some(pipe) = get(handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    let mut requests = REQUESTS.lock().unwrap();
    if pipe.closed.load(Ordering::Acquire) {
        rt::set_guest_last_error(6);
        return 0;
    }
    let Some(connection) = pipe.connection().filter(|_| !pipe.messages) else {
        rt::set_guest_last_error(if pipe.messages { 50 } else { 233 });
        return 0;
    };
    let key = (handle, direction);
    if requests.contains_key(&key)
        || requests
            .values()
            .any(|request| request.overlapped == overlapped as usize)
    {
        rt::set_guest_last_error(170);
        return 0;
    }
    let mut request = Request {
        wake: None,
        id: NEXT.fetch_add(1, Ordering::Relaxed),
        thread: crate::kernel32::GetCurrentThreadId(),
        overlapped: overlapped as usize,
        buffer,
        length: length as usize,
        transferred: 0,
    };
    let event = unsafe { overlapped.add(24).cast::<usize>().read_unaligned() } & !1;
    if event != 0 {
        crate::sync::ResetEvent(event);
    }
    if let Some(status) =
        unsafe { attempt(&mut request, connection.control.as_raw_fd(), direction) }
    {
        if status != 0 {
            // A synchronous failure does not enqueue a completion packet.
            unsafe {
                overlapped.cast::<usize>().write_unaligned(status);
                overlapped
                    .add(8)
                    .cast::<usize>()
                    .write_unaligned(request.transferred);
            }
            rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status as i32));
            return 0;
        }
        if !count.is_null() {
            unsafe { count.write_unaligned(request.transferred as u32) };
        }
        unsafe { finish(handle, request, status) };
        return 1;
    }

    let Ok(wake) = crate::linux_wake::Wake::new().map(Arc::new) else {
        unsafe {
            overlapped.cast::<usize>().write_unaligned(STATUS_INSUFFICIENT_RESOURCES);
            overlapped.add(8).cast::<usize>().write_unaligned(request.transferred);
        }
        rt::set_guest_last_error(8);
        return 0;
    };
    request.wake = Some(Arc::clone(&wake));
    unsafe {
        overlapped.cast::<usize>().write_unaligned(STATUS_PENDING);
        overlapped.add(8).cast::<usize>().write_unaligned(0);
    }
    let id = request.id;
    requests.insert(key, request);
    if std::thread::Builder::new()
        .spawn(move || worker(key, id, pipe, Some(connection), wake))
        .is_err()
    {
        let request = requests.remove(&key).unwrap();
        unsafe {
            overlapped
                .cast::<usize>()
                .write_unaligned(STATUS_INSUFFICIENT_RESOURCES)
        };
        unsafe {
            overlapped
                .add(8)
                .cast::<usize>()
                .write_unaligned(request.transferred)
        };
        rt::set_guest_last_error(8);
        return 0;
    }
    rt::set_guest_last_error(997); // ERROR_IO_PENDING
    0
}

pub(in crate::storage) unsafe fn read(
    handle: usize,
    buffer: *mut u8,
    length: u32,
    count: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    unsafe {
        submit(
            handle,
            buffer as usize,
            length,
            count,
            overlapped,
            Direction::Read,
        )
    }
}

pub(in crate::storage) unsafe fn write(
    handle: usize,
    buffer: *const u8,
    length: u32,
    count: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    unsafe {
        submit(
            handle,
            buffer as usize,
            length,
            count,
            overlapped,
            Direction::Write,
        )
    }
}

pub(super) fn disconnect(handle: usize, pipe: &Pipe) -> bool {
    let mut requests = REQUESTS.lock().unwrap();
    let mut current = pipe.connection.lock().unwrap();
    let Some(connection) = current.take() else { return false };
    let _ = connection.control.shutdown(std::net::Shutdown::Both);
    super::availability_changed();
    for direction in [Direction::Read, Direction::Write] {
        if let Some(request) = requests.remove(&(handle, direction)) {
            if let Some(wake) = &request.wake { wake.signal(); }
            unsafe { finish(handle, request, STATUS_PIPE_BROKEN) };
        }
    }
    true
}

pub(super) fn cancel(handle: usize, overlapped: usize, thread: Option<u32>) -> bool {
    let mut requests = REQUESTS.lock().unwrap();
    let mut cancelled = false;
    for direction in Direction::ALL {
        let key = (handle, direction);
        if requests.get(&key).is_some_and(|request| {
            (overlapped == 0 || request.overlapped == overlapped)
                && thread.is_none_or(|id| id == request.thread)
        }) {
            let request = requests.remove(&key).unwrap();
            if let Some(wake) = &request.wake { wake.signal(); }
            unsafe { finish(handle, request, STATUS_CANCELLED) };
            cancelled = true;
        }
    }
    cancelled
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::io_completion::{CreateIoCompletionPort, GetQueuedCompletionStatus};
    use std::{
        io::Write,
        os::unix::net::UnixStream,
        sync::atomic::AtomicBool,
    };

    #[test]
    fn pending_read_posts_data_and_cancellation_completions() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let pipe = super::super::push(Pipe {
            server: None,
            connection: Mutex::new(Some(Arc::new(super::super::Connection::new(reader).unwrap()))),
            messages: false,
            read_messages: AtomicBool::new(false),
            nonblocking: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        let port = CreateIoCompletionPort(pipe, 0, 31, 0);
        assert_ne!(port, 0);
        let mut buffer = [0u8; 8];
        let mut operation = [0usize; 4];
        let state = operation.as_mut_ptr().cast();
        let (mut count, mut key, mut completed) = (0, 0, 0);
        unsafe {
            assert_eq!(read(pipe, buffer.as_mut_ptr(), 0, &mut count, state), 0);
            assert_eq!(rt::guest_last_error(), 997);
            assert_eq!(crate::storage::GetOverlappedResult(pipe, state, &mut count, 0), 0);
            assert_eq!(rt::guest_last_error(), 996);
            writer.write_all(b"mojo").unwrap();
            assert_eq!(crate::storage::GetOverlappedResult(pipe, state, &mut count, 1), 1);
            assert_eq!(count, 0);
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut count, &mut key, &mut completed, 2000),
                1
            );
            assert_eq!((count, key, completed), (0, 31, state as usize));
            assert_eq!(read(pipe, buffer.as_mut_ptr(), 8, &mut count, state), 1);
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut count, &mut key, &mut completed, 2000),
                1
            );
            assert_eq!((count, key, completed), (4, 31, state as usize));
            assert_eq!(&buffer[..4], b"mojo");

            assert_eq!(read(pipe, buffer.as_mut_ptr(), 8, &mut count, state), 0);
            assert_eq!(rt::guest_last_error(), 997);
            assert_eq!(super::super::CancelIoEx(pipe, state as usize), 1);
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut count, &mut key, &mut completed, 2000),
                0
            );
            assert_eq!(rt::guest_last_error(), 995);
            assert_eq!((count, key, completed), (0, 31, state as usize));

            assert_eq!(read(pipe, buffer.as_mut_ptr(), 0, &mut count, state), 0);
            assert_eq!(rt::guest_last_error(), 997);
            drop(writer);
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut count, &mut key, &mut completed, 2000),
                0
            );
            assert_eq!(rt::guest_last_error(), 109);
        }
        assert_eq!(crate::storage::CloseHandle(pipe), 1);
        assert_eq!(crate::storage::CloseHandle(port), 1);
    }
}
