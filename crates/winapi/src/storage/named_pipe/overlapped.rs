//! Overlapped guest byte-pipe operations backed by nonblocking socket calls.
use super::{get, Pipe};
use mead_rt as rt;
use std::{
    collections::HashMap,
    io,
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, LazyLock, Mutex,
    },
};

const STATUS_PENDING: usize = 0x103;
const STATUS_CANCELLED: usize = 0xc000_0120;
const STATUS_PIPE_BROKEN: usize = 0xc000_014b;
const STATUS_INSUFFICIENT_RESOURCES: usize = 0xc000_009a;

unsafe extern "C" {
    fn recv(fd: i32, buffer: *mut u8, length: usize, flags: i32) -> isize;
    fn send(fd: i32, buffer: *const u8, length: usize, flags: i32) -> isize;
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
}
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    returned: i16,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Direction {
    Read,
    Write,
}

struct Request {
    id: usize,
    thread: u32,
    overlapped: usize,
    buffer: usize,
    length: usize,
    transferred: usize,
}
type Key = (usize, Direction);
static REQUESTS: LazyLock<Mutex<HashMap<Key, Request>>> = LazyLock::new(Default::default);
static NEXT: AtomicUsize = AtomicUsize::new(1);

fn result_error(status: usize) -> u32 {
    match status {
        STATUS_CANCELLED => 995,
        STATUS_PIPE_BROKEN => 109,
        STATUS_INSUFFICIENT_RESOURCES => 8,
        _ => 31,
    }
}

unsafe fn attempt(request: &mut Request, fd: i32, direction: Direction) -> Option<usize> {
    if request.length == 0 {
        return Some(0);
    }
    loop {
        let remaining = request.length - request.transferred;
        let pointer = (request.buffer + request.transferred) as *mut u8;
        let count = unsafe {
            match direction {
                Direction::Read => recv(fd, pointer, remaining, 0x40), // MSG_DONTWAIT
                Direction::Write => send(fd, pointer, remaining, 0x4040), // Also MSG_NOSIGNAL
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
}

fn worker(key: Key, id: usize, pipe: Arc<Pipe>) {
    let fd = pipe.connection.get().unwrap().control.as_raw_fd();
    let mut poll_fd = PollFd {
        fd,
        events: if key.1 == Direction::Read { 1 } else { 4 },
        returned: 0,
    };
    loop {
        let ready = unsafe { poll(&mut poll_fd, 1, 25) };
        let mut requests = REQUESTS.lock().unwrap();
        let Some(request) = requests.get_mut(&key).filter(|request| request.id == id) else {
            return;
        };
        let status = if ready > 0 {
            unsafe { attempt(request, fd, key.1) }
        } else if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            Some(STATUS_PIPE_BROKEN)
        } else {
            None
        };
        if let Some(status) = status {
            unsafe { finish(key.0, requests.remove(&key).unwrap(), status) };
            return;
        }
    }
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
    let Some(connection) = pipe.connection.get().filter(|_| !pipe.messages) else {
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
            rt::set_guest_last_error(result_error(status));
            return 0;
        }
        if !count.is_null() {
            unsafe { count.write_unaligned(request.transferred as u32) };
        }
        unsafe { finish(handle, request, status) };
        return 1;
    }

    unsafe {
        overlapped.cast::<usize>().write_unaligned(STATUS_PENDING);
        overlapped.add(8).cast::<usize>().write_unaligned(0);
    }
    let id = request.id;
    requests.insert(key, request);
    if std::thread::Builder::new()
        .spawn(move || worker(key, id, pipe))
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

pub(super) fn cancel(handle: usize, overlapped: usize, thread: Option<u32>) -> bool {
    let mut requests = REQUESTS.lock().unwrap();
    let mut cancelled = false;
    for direction in [Direction::Read, Direction::Write] {
        let key = (handle, direction);
        if requests.get(&key).is_some_and(|request| {
            (overlapped == 0 || request.overlapped == overlapped)
                && thread.is_none_or(|id| id == request.thread)
        }) {
            unsafe { finish(handle, requests.remove(&key).unwrap(), STATUS_CANCELLED) };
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
        sync::{atomic::AtomicBool, OnceLock},
    };

    #[test]
    fn pending_read_posts_data_and_cancellation_completions() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let pipe = super::super::push(Pipe {
            server: None,
            connection: OnceLock::from(super::super::Connection::new(reader).unwrap()),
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
            assert_eq!(read(pipe, buffer.as_mut_ptr(), 8, &mut count, state), 0);
            assert_eq!(rt::guest_last_error(), 997);
            writer.write_all(b"mojo").unwrap();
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
        }
        assert_eq!(crate::storage::CloseHandle(pipe), 1);
        assert_eq!(crate::storage::CloseHandle(port), 1);
    }
}
