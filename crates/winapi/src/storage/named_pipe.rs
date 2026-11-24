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
    Arc, LazyLock, Mutex, OnceLock,
};

static NEXT: AtomicUsize = AtomicUsize::new(0x6100_0000);
static PIPES: LazyLock<Mutex<HashMap<usize, Arc<Pipe>>>> = LazyLock::new(Default::default);

struct Server {
    socket: UnixListener,
    path: PathBuf,
    overlapped: bool,
}

impl Drop for Server {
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
    path.get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\.\pipe\"))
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
    let socket = socket_path(path, messages).and_then(|path| {
        let socket = UnixListener::bind(&path)?;
        let server = Server { socket, path, overlapped: open_mode & OVERLAPPED != 0 };
        if server.overlapped {
            server.socket.set_nonblocking(true)?;
        }
        Ok(server)
    });
    match socket {
        Ok(server) => push(Pipe {
            server: Some(server),
            connection: OnceLock::new(),
            messages,
            read_messages: AtomicBool::new(mode & 2 != 0),
            nonblocking: AtomicBool::new(false),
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
            });
        }
    }
    rt::set_guest_last_error(2);
    usize::MAX
}

pub fn connect(handle: usize, overlapped: usize) -> i32 {
    if overlapped != 0 {
        rt::set_guest_last_error(50);
        return 0;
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
    match server.socket.accept().and_then(|(stream, _)| {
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
        server.socket.set_nonblocking(nonblocking || server.overlapped)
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

pub fn close(handle: usize) -> bool {
    PIPES.lock().unwrap().remove(&handle).is_some()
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
    fn message_pipe_reports_remaining_bytes() {
        let (left, right) = UnixStream::pair().unwrap();
        let linked = |stream| {
            push(Pipe {
                server: None,
                connection: OnceLock::from(Connection::new(stream).unwrap()),
                messages: true,
                read_messages: AtomicBool::new(true),
                nonblocking: AtomicBool::new(false),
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
