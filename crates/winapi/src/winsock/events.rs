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
}

pub(super) fn connected(fd: usize) {
    set_status(fd, Status::Connected);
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
