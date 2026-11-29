use super::{error, host_getsockopt, ioctlsocket};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

const EPOLL_IN: u32 = libc::EPOLLIN as u32;
const EPOLL_OUT: u32 = libc::EPOLLOUT as u32;
const EPOLL_PRI: u32 = libc::EPOLLPRI as u32;
const EPOLL_RDHUP: u32 = libc::EPOLLRDHUP as u32;
const EPOLL_ERR: u32 = libc::EPOLLERR as u32;
const EPOLL_HUP: u32 = libc::EPOLLHUP as u32;

const READ: i32 = 1;
const WRITE: i32 = 2;
const OOB: i32 = 4;
const ACCEPT: i32 = 8;
const CONNECT: i32 = 16;
const CLOSE: i32 = 32;

#[derive(Default)]
enum Status {
    #[default]
    New,
    Connecting,
    Connected,
    Listening,
}

#[derive(Default)]
struct Socket {
    status: Status,
    interest: i32,
    datagram: bool,
    epoll_mask: u32,
    generation: u32,
    delivered: i32,
    window: usize,
    message: u32,
    event: Option<EventHandle>,
    pending: NetworkEvents,
}

struct EventHandle(usize);

impl Drop for EventHandle {
    fn drop(&mut self) {
        crate::sync::close_sync_handle(self.0);
    }
}

#[repr(C)]
#[derive(Default)]
pub(super) struct NetworkEvents {
    mask: i32,
    errors: [i32; 10],
}

static SOCKETS: LazyLock<Mutex<HashMap<usize, Socket>>> = LazyLock::new(Default::default);

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    ready: i16,
}

unsafe extern "C" {
    fn ppoll(
        fds: *mut PollFd,
        count: usize,
        timeout: *const [i64; 2],
        signal_mask: *const std::ffi::c_void,
    ) -> i32;
}

pub(super) unsafe extern "win64" fn select(
    _nfds: i32,
    read: *mut u8,
    write: *mut u8,
    except: *mut u8,
    timeout: *const [i32; 2],
) -> i32 {
    use std::time::{Duration, Instant};
    const POLL_IN: i16 = 1;
    const POLL_PRI: i16 = 2;
    const POLL_OUT: i16 = 4;
    const POLL_ERR: i16 = 8;
    const POLL_HUP: i16 = 16;
    const POLL_NVAL: i16 = 32;

    let duration = if timeout.is_null() {
        None
    } else {
        let [seconds, micros] = unsafe { timeout.read_unaligned() };
        if seconds < 0 || !(0..1_000_000).contains(&micros) {
            return super::failed(10022);
        }
        Some(Duration::new(seconds as u64, micros as u32 * 1000))
    };
    let mut sets = [(read, POLL_IN, 0..0), (write, POLL_OUT, 0..0), (except, POLL_PRI, 0..0)];
    let mut entries = Vec::new();
    for (set, events, range) in &mut sets {
        if set.is_null() {
            continue;
        }
        let count = unsafe { set.cast::<u32>().read_unaligned() } as usize;
        if count > 64 {
            return super::failed(10022);
        }
        let start = entries.len();
        for index in 0..count {
            let socket = unsafe { set.add(8 + index * 8).cast::<usize>().read_unaligned() };
            if !known(socket) {
                return super::failed(10038);
            }
            entries.push(PollFd { fd: socket as i32, events: *events, ready: 0 });
        }
        *range = start..entries.len();
    }
    if entries.is_empty() {
        return super::failed(10022);
    }

    let started = Instant::now();
    let ready = loop {
        let remaining = duration.map(|duration| {
            let duration = duration.saturating_sub(started.elapsed());
            [duration.as_secs() as i64, i64::from(duration.subsec_nanos())]
        });
        let timeout_ptr = remaining.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
        let result = unsafe { ppoll(entries.as_mut_ptr(), entries.len(), timeout_ptr, std::ptr::null()) };
        if result < 0 {
            return super::result(result);
        }
        let mut ready = 0;
        for entry in &mut entries {
            if entry.ready & POLL_NVAL != 0 {
                return super::failed(10038);
            }
            let failed_connect = entry.ready & (POLL_ERR | POLL_HUP) != 0
                && SOCKETS.lock().unwrap().get(&(entry.fd as usize))
                    .is_some_and(|socket| matches!(socket.status, Status::Connecting));
            let matches = match entry.events {
                POLL_IN => !failed_connect && entry.ready & (POLL_IN | POLL_HUP | POLL_ERR) != 0,
                POLL_OUT => !failed_connect && entry.ready & (POLL_OUT | POLL_ERR) != 0,
                _ => failed_connect || entry.ready & POLL_PRI != 0,
            };
            if matches {
                entry.ready = entry.events;
                ready += 1;
            } else if entry.ready != 0 {
                // poll always reports terminal events. Ignore this descriptor
                // for the rest of the wait when none applies to this set.
                entry.ready = 0;
                entry.fd = -1;
            }
        }
        if ready != 0 || result == 0 {
            break ready;
        }
    };
    for (set, _, range) in sets {
        if set.is_null() {
            continue;
        }
        let mut count = 0;
        for entry in &entries[range] {
            if entry.ready != 0 {
                unsafe { set.add(8 + count * 8).cast::<usize>().write_unaligned(entry.fd as usize) };
                count += 1;
            }
        }
        unsafe { set.cast::<u32>().write_unaligned(count as u32) };
    }
    ready
}

pub(super) fn connected(fd: usize) {
    set_status(fd, Status::Connected);
}

#[test]
fn select_filters_win64_sets_and_counts_ready_entries() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::ptr::null_mut;

    let (reader, mut writer) = UnixStream::pair().unwrap();
    let reader_fd = reader.as_raw_fd() as usize;
    let writer_fd = writer.as_raw_fd() as usize;
    track(reader_fd, false);
    track(writer_fd, false);
    writer.write_all(b"x").unwrap();
    let mut read = [2usize, reader_fd, writer_fd];
    let mut write = [1usize, writer_fd];
    let timeout = [0, 0];
    let ready = unsafe {
        select(
            0,
            read.as_mut_ptr().cast(),
            write.as_mut_ptr().cast(),
            null_mut(),
            &timeout,
        )
    };
    forget(reader_fd);
    forget(writer_fd);
    assert_eq!(ready, 2);
    assert_eq!(&read[..2], &[1, reader_fd]);
    assert_eq!(write, [1, writer_fd]);
}
pub(super) fn connecting(fd: usize) {
    set_status(fd, Status::Connecting);
}
pub(super) fn listening(fd: usize) {
    set_status(fd, Status::Listening);
}

fn set_status(fd: usize, status: Status) {
    let mut sockets = SOCKETS.lock().unwrap();
    let socket = sockets.entry(fd).or_default();
    socket.status = status;
    update(fd, socket, false);
}

pub(super) fn track(fd: usize, datagram: bool) {
    SOCKETS.lock().unwrap().insert(
        fd,
        Socket {
            datagram,
            ..Socket::default()
        },
    );
}

pub(super) fn known(fd: usize) -> bool {
    SOCKETS.lock().unwrap().contains_key(&fd)
}

pub(super) fn forget(fd: usize) -> bool {
    let mut sockets = SOCKETS.lock().unwrap();
    let Some(mut socket) = sockets.remove(&fd) else {
        return false;
    };
    socket.interest = 0;
    update(fd, &mut socket, false);
    true
}

pub(super) fn rearm(fd: usize, mask: i32) {
    let mut sockets = SOCKETS.lock().unwrap();
    if let Some(socket) = sockets.get_mut(&fd) {
        let reenabled = socket.delivered & mask != 0;
        socket.delivered &= !mask;
        // When FIN follows buffered data, a receive can make FD_CLOSE ready
        // without changing the kernel's readiness bits.
        let check_close = mask & READ != 0 && socket.interest & !socket.delivered & CLOSE != 0;
        if reenabled || check_close {
            update(fd, socket, true);
        }
    }
}

pub(super) fn recheck_close(fd: usize) {
    if !matches!(EPOLL.get(), Some(Some(_))) {
        return;
    }
    let mut sockets = SOCKETS.lock().unwrap();
    if let Some(socket) = sockets.get_mut(&fd) {
        if socket.interest & !socket.delivered & CLOSE != 0 {
            update(fd, socket, true);
        }
    }
}

pub(super) extern "win64" fn WSAAsyncSelect(
    fd: usize,
    window: usize,
    message: u32,
    mask: i32,
) -> i32 {
    register(fd, window, message, 0, mask)
}

pub(super) extern "win64" fn WSAEventSelect(fd: usize, event: usize, mask: i32) -> i32 {
    register(fd, 0, 0, event, mask)
}

fn register(fd: usize, window: usize, message: u32, event: usize, mask: i32) -> i32 {
    if mask != 0 {
        if ioctlsocket(fd, 0x8004_667e, &mut 1) != 0 {
            return -1;
        }
        if EPOLL.get_or_init(start_epoll).is_none() {
            return super::failed(10055);
        }
    }
    let event = if event != 0 && mask != 0 {
        let Ok(handle) = crate::sync::duplicate_event_for_signal(event) else {
            return super::failed(10022);
        };
        Some(EventHandle(handle))
    } else {
        None
    };
    let mut sockets = SOCKETS.lock().unwrap();
    let Some(socket) = sockets.get_mut(&fd) else {
        return super::failed(10038);
    };
    socket.interest = mask;
    socket.delivered = 0;
    socket.window = window;
    socket.message = message;
    socket.event = event;
    socket.pending = NetworkEvents::default();
    if !update(fd, socket, true) {
        socket.interest = 0;
        socket.event = None;
        update(fd, socket, false);
        return super::failed(10055);
    }
    0
}

pub(super) unsafe extern "win64" fn WSAEnumNetworkEvents(
    fd: usize,
    event: usize,
    output: *mut NetworkEvents,
) -> i32 {
    if output.is_null() {
        return super::failed(10014);
    }
    let mut sockets = SOCKETS.lock().unwrap();
    let Some(socket) = sockets.get_mut(&fd) else {
        return super::failed(10038);
    };
    if event != 0 {
        crate::sync::ResetEvent(event);
    }
    unsafe { output.write(std::mem::take(&mut socket.pending)) };
    0
}

static EPOLL: OnceLock<Option<Arc<OwnedFd>>> = OnceLock::new();
static GENERATION: AtomicU32 = AtomicU32::new(1);

fn start_epoll() -> Option<Arc<OwnedFd>> {
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let epoll = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
    let worker = epoll.clone();
    std::thread::Builder::new()
        .name("mead-winsock-events".into())
        .spawn(move || monitor(&worker))
        .ok()?;
    Some(epoll)
}

impl Socket {
    fn host_mask(&self) -> u32 {
        let mask = self.interest & !self.delivered;
        if mask & (READ | WRITE | OOB | ACCEPT | CONNECT | CLOSE) == 0 {
            return 0;
        }
        match self.status {
            Status::Connecting => EPOLL_OUT,
            Status::Listening => {
                if mask & ACCEPT != 0 {
                    EPOLL_IN
                } else {
                    0
                }
            }
            Status::Connected | Status::New if self.datagram => {
                (if mask & READ != 0 { EPOLL_IN } else { 0 })
                    | (if mask & WRITE != 0 { EPOLL_OUT } else { 0 })
            }
            Status::Connected => {
                (if mask & READ != 0 { EPOLL_IN } else { 0 })
                    | (if mask & WRITE != 0 { EPOLL_OUT } else { 0 })
                    | (if mask & OOB != 0 { EPOLL_PRI } else { 0 })
                    | (if mask & CLOSE != 0 { EPOLL_RDHUP } else { 0 })
            }
            Status::New => 0,
        }
    }
}

fn update(fd: usize, socket: &mut Socket, force: bool) -> bool {
    let mask = socket.host_mask();
    if mask == socket.epoll_mask && (!force || mask == 0) {
        return true;
    }
    let Some(Some(epoll)) = EPOLL.get() else {
        return false;
    };
    let operation = match (socket.epoll_mask, mask) {
        (_, 0) => libc::EPOLL_CTL_DEL,
        (0, _) => libc::EPOLL_CTL_ADD,
        _ => libc::EPOLL_CTL_MOD,
    };
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed);
    let mut event = libc::epoll_event {
        // Edge notification avoids spinning on HUP or on FIN with unread data.
        // Explicit re-arming uses MOD to recheck readiness at the current level.
        events: mask | libc::EPOLLET as u32,
        u64: (u64::from(generation) << 32) | fd as u64,
    };
    if unsafe { libc::epoll_ctl(epoll.as_raw_fd(), operation, fd as i32, &mut event) } < 0 {
        return false;
    }
    socket.generation = generation;
    socket.epoll_mask = mask;
    true
}

fn monitor(epoll: &OwnedFd) {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 32];
    loop {
        let count = unsafe { libc::epoll_wait(epoll.as_raw_fd(), events.as_mut_ptr(), 32, -1) };
        if count < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        let mut sockets = SOCKETS.lock().unwrap();
        for &event in &events[..count as usize] {
            let fd = event.u64 as u32 as usize;
            let Some(socket) = sockets.get_mut(&fd) else {
                continue;
            };
            // A queued event may belong to an older registration or a reused fd.
            if socket.generation != (event.u64 >> 32) as u32 || socket.epoll_mask == 0 {
                continue;
            }
            record_ready(fd, socket, event.events);
            update(fd, socket, false);
        }
    }
}

fn socket_error(fd: usize) -> i32 {
    let mut value = 0i32;
    let mut length = 4;
    let result = unsafe {
        host_getsockopt(
            fd as i32,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut value as *mut i32).cast(),
            &mut length,
        )
    };
    if result < 0 {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    } else {
        value
    }
}

fn record_ready(fd: usize, socket: &mut Socket, ready: u32) {
    if matches!(socket.status, Status::Connecting)
        && ready & (EPOLL_OUT | EPOLL_ERR | EPOLL_HUP) != 0
    {
        let err = socket_error(fd);
        notify(fd, socket, CONNECT, if err == 0 { 0 } else { error(err) });
        socket.status = if err == 0 {
            Status::Connected
        } else {
            Status::New
        };
    }
    if matches!(socket.status, Status::Listening) && ready & EPOLL_IN != 0 {
        notify(fd, socket, ACCEPT, 0);
    }
    if socket.datagram {
        // An empty datagram is still readable.
        if ready & EPOLL_IN != 0 {
            notify(fd, socket, READ, 0);
        }
        if ready & EPOLL_OUT != 0 {
            notify(fd, socket, WRITE, 0);
        }
    } else if matches!(socket.status, Status::Connected) {
        if ready & EPOLL_PRI != 0 {
            notify(fd, socket, OOB, 0);
        }
        if ready & (EPOLL_IN | EPOLL_RDHUP | EPOLL_ERR | EPOLL_HUP) != 0 {
            let mut byte = 0;
            let received = unsafe {
                super::host_recv(fd as i32, &mut byte, 1, libc::MSG_PEEK | libc::MSG_DONTWAIT)
            };
            if received > 0 {
                notify(fd, socket, READ, 0);
            } else if received == 0 {
                notify(fd, socket, CLOSE, 0);
            } else if ready & EPOLL_ERR != 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ECONNRESET);
                notify(fd, socket, CLOSE, error(err));
            }
        }
        if ready & EPOLL_OUT != 0 {
            notify(fd, socket, WRITE, 0);
        }
    }
}

fn notify(fd: usize, socket: &mut Socket, kind: i32, error: i32) {
    if socket.interest & kind == 0 || socket.delivered & kind != 0 {
        return;
    }
    socket.delivered |= kind;
    if socket.window != 0 {
        crate::user32::PostMessageW(
            socket.window,
            socket.message,
            fd,
            ((error << 16) | kind) as isize,
        );
    } else if let Some(event) = &socket.event {
        socket.pending.mask |= kind;
        socket.pending.errors[kind.trailing_zeros() as usize] = error;
        crate::sync::SetEvent(event.0);
    }
}

#[test]
fn event_select_wakes_without_a_message_pump_and_reports_close_after_data() {
    use crate::sync::{wait_single, CreateEventW, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::ptr::null;

    let (reader, mut writer) = UnixStream::pair().unwrap();
    let fd = reader.as_raw_fd() as usize;
    track(fd, false);
    connected(fd);

    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    assert_ne!(event, 0);
    assert_eq!(WSAEventSelect(fd, event, READ | CLOSE), 0);
    assert_eq!(wait_single(event, 0), WAIT_TIMEOUT);
    writer.write_all(b"xy").unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();

    let next = || {
        assert_eq!(wait_single(event, 2_000), WAIT_OBJECT_0);
        let mut events = NetworkEvents::default();
        assert_eq!(unsafe { WSAEnumNetworkEvents(fd, event, &mut events) }, 0);
        events
    };
    let mut byte = 0;
    for expected in [b'x', b'y'] {
        assert_eq!(next().mask, READ);
        assert_eq!(unsafe { super::recv(fd, &mut byte, 1, 0) }, 1);
        assert_eq!(byte, expected);
    }
    let close = next();
    assert_eq!(close.mask, CLOSE);
    assert_eq!(close.errors[CLOSE.trailing_zeros() as usize], 0);
    assert_eq!(wait_single(event, 0), WAIT_TIMEOUT);
    assert_eq!(WSAEventSelect(fd, 0, 0), 0);
    assert!(forget(fd));
    crate::storage::CloseHandle(event);
}

#[test]
fn async_select_posts_to_the_registered_window() {
    use crate::sync::MsgWaitForMultipleObjectsEx;
    use crate::user32::{CreateWindowExW, DestroyWindow, GetQueueStatus, PeekMessageW};
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::ptr::null;

    const MESSAGE: u32 = 0x83a2;
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let window =
        unsafe { CreateWindowExW(0, class.as_ptr(), null(), 0, 0, 0, 16, 16, 0, 0, 0, 0) };
    assert_ne!(window, 0);
    let (reader, mut writer) = UnixStream::pair().unwrap();
    let fd = reader.as_raw_fd() as usize;
    track(fd, false);
    connected(fd);
    assert_eq!(WSAAsyncSelect(fd, window, MESSAGE, READ), 0);
    writer.write_all(b"x").unwrap();

    const QS_POSTMESSAGE: u32 = 8;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut message = [0u8; 48];
    loop {
        GetQueueStatus(QS_POSTMESSAGE);
        if unsafe { PeekMessageW(message.as_mut_ptr(), window, MESSAGE, MESSAGE, 1) } != 0 {
            break;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(!remaining.is_zero(), "socket notification did not arrive");
        let _ = unsafe {
            MsgWaitForMultipleObjectsEx(0, null(), remaining.as_millis() as u32 + 1, QS_POSTMESSAGE, 0)
        };
    }
    assert_eq!(usize::from_ne_bytes(message[16..24].try_into().unwrap()), fd);
    assert_eq!(isize::from_ne_bytes(message[24..32].try_into().unwrap()), READ as isize);
    assert!(forget(fd));
    assert_eq!(DestroyWindow(window), 1);
}
