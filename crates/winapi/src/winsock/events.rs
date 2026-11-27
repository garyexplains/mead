use super::{error, host_getsockopt, ioctlsocket};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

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
    delivered: i32,
    window: usize,
    message: u32,
    event: usize,
    pending: NetworkEvents,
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
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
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
    track(reader_fd);
    track(writer_fd);
    writer.write_all(b"x").unwrap();
    let mut read = [2usize, reader_fd, writer_fd];
    let mut write = [1usize, writer_fd];
    let timeout = [0, 0];
    let ready = unsafe {
        select(0, read.as_mut_ptr().cast(), write.as_mut_ptr().cast(), null_mut(), &timeout)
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
    SOCKETS.lock().unwrap().entry(fd).or_default().status = status;
}

pub(super) fn track(fd: usize) {
    SOCKETS.lock().unwrap().insert(fd, Socket::default());
}

pub(super) fn known(fd: usize) -> bool {
    SOCKETS.lock().unwrap().contains_key(&fd)
}

pub(super) fn forget(fd: usize) -> bool {
    SOCKETS.lock().unwrap().remove(&fd).is_some()
}

pub(super) fn rearm(fd: usize, mask: i32) {
    if let Some(socket) = SOCKETS.lock().unwrap().get_mut(&fd) {
        socket.delivered &= !mask;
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
    if mask != 0 && ioctlsocket(fd, 0x8004_667e, &mut 1) != 0 {
        return -1;
    }
    let mut sockets = SOCKETS.lock().unwrap();
    let socket = sockets.entry(fd).or_default();
    socket.interest = mask;
    socket.delivered = 0;
    socket.window = window;
    socket.message = message;
    socket.event = event;
    socket.pending = NetworkEvents::default();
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
    pump();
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

pub(crate) fn pump() {
    let mut sockets = SOCKETS.lock().unwrap();
    for (&fd, socket) in sockets.iter_mut() {
        let mask = socket.interest & !socket.delivered;
        if mask == 0 {
            continue;
        }
        let mut events = 0;
        if mask & (READ | ACCEPT | CLOSE) != 0 {
            events |= 1;
        }
        if mask & (WRITE | CONNECT) != 0 {
            events |= 4;
        }
        if mask & OOB != 0 {
            events |= 2;
        }
        let mut p = PollFd {
            fd: fd as i32,
            events,
            ready: 0,
        };
        if unsafe { poll(&mut p, 1, 0) } <= 0 {
            continue;
        }
        if matches!(socket.status, Status::Connecting) && p.ready & 0x1c != 0 {
            let mut err: i32 = 0;
            let mut len = 4;
            unsafe {
                host_getsockopt(fd as i32, 1, 4, (&mut err as *mut i32).cast(), &mut len);
            }
            notify(fd, socket, CONNECT, if err == 0 { 0 } else { error(err) });
            socket.status = if err == 0 {
                Status::Connected
            } else {
                Status::New
            };
        }
        if matches!(socket.status, Status::Listening) && p.ready & 1 != 0 {
            notify(fd, socket, ACCEPT, 0);
        }
        if matches!(socket.status, Status::Connected) {
            if p.ready & 2 != 0 {
                notify(fd, socket, OOB, 0);
            }
            if p.ready & 1 != 0 {
                let mut byte = 0;
                let received = unsafe { super::host_recv(fd as i32, &mut byte, 1, 0x42) }; // PEEK | DONTWAIT
                if received > 0 {
                    notify(fd, socket, READ, 0);
                }
                if received == 0 {
                    notify(fd, socket, CLOSE, 0);
                }
            } else if p.ready & 0x18 != 0 {
                notify(fd, socket, CLOSE, 0);
            }
            if p.ready & 4 != 0 {
                notify(fd, socket, WRITE, 0);
            }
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
    } else if socket.event != 0 {
        socket.pending.mask |= kind;
        socket.pending.errors[kind.trailing_zeros() as usize] = error;
        crate::sync::SetEvent(socket.event);
    }
}
