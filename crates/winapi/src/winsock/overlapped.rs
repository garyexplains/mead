//! Scatter/gather socket I/O and Win64 overlapped completion.
use super::{error, events, failed, rearm};
use crate::linux_socket::{IoVec, MsgHdr, recvmsg, sendmsg};
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::{Arc, Condvar, LazyLock, Mutex};

const PENDING: usize = 0x103;
const CANCELLED: usize = 0xc000_0120;

#[repr(C)]
pub(super) struct Buffer {
    length: u32,
    data: *mut c_void,
}

#[derive(Clone, Copy)]
enum Direction {
    Send,
    Receive,
}

enum Address {
    None,
    Target([u8; 28], u32),
    Source {
        buffer: usize,
        length: usize,
        capacity: u32,
    },
}

struct Request {
    vectors: Vec<IoVec>,
    direction: Direction,
    flags: i32,
    overlapped: usize,
    owner: u32,
    wait_readable: bool,
    address: Address,
}

struct PendingRequest {
    owner: u32,
    wake: Arc<crate::linux_wake::Wake>,
}

type Requests = HashMap<(usize, usize), PendingRequest>;
static REQUESTS: LazyLock<Mutex<Requests>> = LazyLock::new(Default::default);
static COMPLETED: Condvar = Condvar::new();

pub(crate) fn wait_for_completion(fd: usize, overlapped: usize) {
    let requests = REQUESTS.lock().unwrap();
    drop(
        COMPLETED
            .wait_while(requests, |requests| {
                requests.contains_key(&(fd, overlapped))
            })
            .unwrap(),
    );
}

impl Request {
    fn attempt(&self, fd: usize, nonblocking: bool) -> Result<(usize, u32), i32> {
        let mut probe = 0u8;
        let probe_vector = IoVec {
            base: ptr::from_mut(&mut probe) as usize,
            length: 1,
        };
        let mut message = MsgHdr {
            name: ptr::null_mut(),
            name_len: 0,
            io: self.vectors.as_ptr(),
            io_count: self.vectors.len(),
            control: ptr::null_mut(),
            control_len: 0,
            flags: 0,
        };
        let mut source = [0u8; 28];
        match &self.address {
            Address::None => {}
            Address::Target(address, length) => {
                message.name = address.as_ptr().cast_mut().cast();
                message.name_len = *length;
            }
            Address::Source { .. } => {
                message.name = source.as_mut_ptr().cast();
                message.name_len = source.len() as u32;
            }
        }
        let mut flags = self.flags | if nonblocking { 0x40 } else { 0 }; // MSG_DONTWAIT
        if self.wait_readable {
            // Windows overlapped zero-byte stream reads signal readiness.
            // Peek at one byte so Linux waits for data or EOF without consuming it.
            message.io = &probe_vector;
            message.io_count = 1;
            flags |= 2; // MSG_PEEK
        }
        loop {
            let result = unsafe {
                match self.direction {
                    Direction::Send => sendmsg(fd as i32, &message, flags | 0x4000), // MSG_NOSIGNAL
                    Direction::Receive => recvmsg(fd as i32, &mut message, flags),
                }
            };
            if result >= 0 {
                if let Address::Source {
                    buffer,
                    length,
                    capacity,
                } = self.address
                {
                    let mut size = message.name_len;
                    if size > capacity || size as usize > source.len() {
                        return Err(10014);
                    }
                    unsafe {
                        super::output_address(source.as_mut_ptr(), &mut size);
                        ptr::copy_nonoverlapping(source.as_ptr(), buffer as *mut u8, size as usize);
                        (length as *mut u32).write_unaligned(size);
                    }
                }
                let flags = if message.flags & 0x20 != 0 { 0x8000 } else { 0 }; // MSG_PARTIAL
                return Ok((
                    if self.wait_readable {
                        0
                    } else {
                        result as usize
                    },
                    flags,
                ));
            }
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(22);
            if errno != 4 {
                return Err(error(errno));
            }
        }
    }
}

fn finish(fd: usize, overlapped: usize, bytes: usize, status: usize) {
    let words = overlapped as *mut usize;
    let event = unsafe { words.add(3).read_unaligned() } & !1;
    unsafe {
        words.add(1).write_unaligned(bytes);
        words.write_unaligned(status);
    }
    crate::sync::io_completion::complete_file_status(fd, bytes, words.cast(), status);
    if event != 0 {
        crate::sync::SetEvent(event);
    }
    COMPLETED.notify_all();
}

fn worker(fd: usize, request: Request, wake: Arc<crate::linux_wake::Wake>) {
    let key = (fd, request.overlapped);
    let events = match request.direction {
        Direction::Send => libc::POLLOUT,
        Direction::Receive => libc::POLLIN,
    };
    loop {
        let mut requests = REQUESTS.lock().unwrap();
        if !requests
            .get(&key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.wake, &wake))
        {
            return;
        }
        match request.attempt(fd, true) {
            Err(10035) => {
                drop(requests);
                match wake.wait(fd as i32, events) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(_) => {
                        let mut requests = REQUESTS.lock().unwrap();
                        if requests.get(&key).is_some_and(|entry| Arc::ptr_eq(&entry.wake, &wake)) {
                            requests.remove(&key);
                            finish(fd, request.overlapped, 0, 0xc007_0000 | 10038);
                        }
                        return;
                    }
                }
            }
            result => {
                requests.remove(&key);
                if matches!(request.direction, Direction::Receive) {
                    events::recheck_close(fd);
                }
                let (bytes, status) = match result {
                    Ok((bytes, _)) => (bytes, 0),
                    Err(error) => (0, 0xc007_0000 | error as usize),
                };
                finish(fd, request.overlapped, bytes, status);
                return;
            }
        }
    }
}

fn cancel_requests(
    requests: &mut Requests,
    fd: usize,
    overlapped: usize,
    owner: Option<u32>,
) -> bool {
    let mut cancelled = false;
    requests.retain(|&(socket, address), request| {
        if socket == fd
            && (overlapped == 0 || address == overlapped)
            && owner.is_none_or(|owner| request.owner == owner)
        {
            request.wake.signal();
            finish(fd, address, 0, CANCELLED);
            cancelled = true;
            false
        } else {
            true
        }
    });
    cancelled
}

pub(crate) fn cancel(fd: usize, overlapped: usize, owner: Option<u32>) -> bool {
    cancel_requests(&mut REQUESTS.lock().unwrap(), fd, overlapped, owner)
}

pub(super) fn close(fd: usize) -> bool {
    let mut requests = REQUESTS.lock().unwrap();
    if !events::forget(fd) {
        return false;
    }
    cancel_requests(&mut requests, fd, 0, None);
    crate::sync::io_completion::detach_file(fd);
    // Close before releasing the lock so a newly allocated socket cannot be
    // mistaken for the previous owner of the same descriptor.
    unsafe { super::host_close(fd as i32) };
    true
}

unsafe fn submit(
    fd: usize,
    buffers: *const Buffer,
    count: u32,
    bytes: *mut u32,
    flags: i32,
    flags_out: *mut u32,
    overlapped: usize,
    completion: usize,
    direction: Direction,
    address: Address,
) -> i32 {
    if buffers.is_null() || !(1..=1024).contains(&count) || (bytes.is_null() && overlapped == 0) {
        return failed(10014);
    }
    if completion != 0 {
        return failed(10045);
    }
    let mut vectors = Vec::with_capacity(count as usize);
    let mut total = 0usize;
    for index in 0..count as usize {
        let buffer = unsafe { buffers.add(index).read_unaligned() };
        if buffer.data.is_null() && buffer.length != 0 {
            return failed(10014);
        }
        total += buffer.length as usize;
        if total > i32::MAX as usize {
            return failed(10022);
        }
        vectors.push(IoVec {
            base: buffer.data as usize,
            length: buffer.length as usize,
        });
    }
    let mut requests = REQUESTS.lock().unwrap();
    if !events::known(fd) {
        return failed(10038);
    }
    let wait_readable =
        overlapped != 0 && total == 0 && matches!(direction, Direction::Receive) && {
            let mut socket_type = 0i32;
            let mut size = 4;
            let result = unsafe {
                super::host_getsockopt(
                    fd as i32,
                    1,
                    3,
                    ptr::from_mut(&mut socket_type).cast(),
                    &mut size,
                )
            };
            result == 0 && socket_type == 1 // SO_TYPE == SOCK_STREAM
        };
    let request = Request {
        vectors,
        flags,
        direction,
        overlapped,
        owner: crate::kernel32::GetCurrentThreadId(),
        wait_readable,
        address,
    };
    if overlapped == 0 {
        drop(requests);
        let result = request.attempt(fd, false);
        match direction {
            Direction::Receive => rearm(fd, 1 | 4),
            Direction::Send if result == Err(10035) => rearm(fd, 2),
            Direction::Send => {}
        }
        return match result {
            Ok((count, flags)) => {
                unsafe {
                    bytes.write_unaligned(count as u32);
                    if !flags_out.is_null() {
                        flags_out.write_unaligned(flags);
                    }
                }
                0
            }
            Err(error) => failed(error),
        };
    }
    let key = (fd, overlapped);
    if requests.contains_key(&key) {
        return failed(10022);
    }
    let words = overlapped as *mut usize;
    let result = request.attempt(fd, true);
    match direction {
        Direction::Receive => rearm(fd, 1 | 4),
        Direction::Send if result == Err(10035) => rearm(fd, 2),
        Direction::Send => {}
    }
    match result {
        Ok((count, flags)) => {
            unsafe {
                if !bytes.is_null() {
                    bytes.write_unaligned(count as u32);
                }
                if !flags_out.is_null() {
                    flags_out.write_unaligned(flags);
                }
            }
            finish(fd, overlapped, count, 0);
            0
        }
        Err(10035) => {
            let Ok(wake) = crate::linux_wake::Wake::new().map(Arc::new) else {
                return failed(10055);
            };
            unsafe {
                words.write_unaligned(PENDING);
                words.add(1).write_unaligned(0);
                let event = words.add(3).read_unaligned() & !1;
                if event != 0 {
                    crate::sync::ResetEvent(event);
                }
            }
            requests.insert(key, PendingRequest { owner: request.owner, wake: Arc::clone(&wake) });
            if std::thread::Builder::new()
                .spawn(move || worker(fd, request, wake))
                .is_err()
            {
                requests.remove(&key);
                unsafe { words.write_unaligned(0xc007_0000 | 10055) };
                return failed(10055);
            }
            failed(997)
        }
        Err(error) => failed(error),
    }
}

pub(super) unsafe extern "win64" fn WSASend(
    fd: usize,
    buffers: *const Buffer,
    count: u32,
    bytes: *mut u32,
    flags: u32,
    overlapped: usize,
    completion: usize,
) -> i32 {
    if flags & !1 != 0 {
        return failed(10045);
    }
    unsafe {
        submit(
            fd,
            buffers,
            count,
            bytes,
            flags as i32,
            ptr::null_mut(),
            overlapped,
            completion,
            Direction::Send,
            Address::None,
        )
    }
}

pub(super) unsafe extern "win64" fn WSARecv(
    fd: usize,
    buffers: *const Buffer,
    count: u32,
    bytes: *mut u32,
    flags: *mut u32,
    overlapped: usize,
    completion: usize,
) -> i32 {
    if flags.is_null() {
        return failed(10014);
    }
    let value = unsafe { flags.read_unaligned() };
    if value & !0xb != 0 {
        return failed(10045);
    }
    let host_flags = (value & 3) | if value & 8 != 0 { 0x100 } else { 0 };
    unsafe {
        submit(
            fd,
            buffers,
            count,
            bytes,
            host_flags as i32,
            flags,
            overlapped,
            completion,
            Direction::Receive,
            Address::None,
        )
    }
}

pub(super) unsafe extern "win64" fn sendto(
    socket: usize, data: *const u8, length: i32, flags: i32,
    target: *const u8, target_length: i32,
) -> i32 {
    if length < 0 || flags & !5 != 0 {
        return failed(10022);
    }
    let buffer = Buffer { length: length as u32, data: data.cast_mut().cast() };
    let mut sent = 0;
    let status = unsafe {
        WSASendTo(socket, &buffer, 1, &mut sent, flags as u32, target, target_length, 0, 0)
    };
    if status == 0 { sent as i32 } else { status }
}

pub(super) unsafe extern "win64" fn recvfrom(
    socket: usize, data: *mut u8, length: i32, flags: i32,
    source: *mut u8, source_length: *mut i32,
) -> i32 {
    if length < 0 || flags & !0xb != 0 {
        return failed(10022);
    }
    if !source.is_null() && (source_length.is_null() || unsafe { source_length.read_unaligned() } < 16) {
        return failed(10014);
    }
    let buffer = Buffer { length: length as u32, data: data.cast() };
    let (mut received, mut flags) = (0, flags as u32);
    let status = unsafe {
        WSARecvFrom(socket, &buffer, 1, &mut received, &mut flags, source, source_length.cast(), 0, 0)
    };
    if status != 0 {
        status
    } else if flags & 0x8000 != 0 {
        failed(10040) // WSAEMSGSIZE: the buffer still contains the received prefix.
    } else {
        received as i32
    }
}

pub(super) unsafe extern "win64" fn WSASendTo(
    fd: usize,
    buffers: *const Buffer,
    count: u32,
    bytes: *mut u32,
    flags: u32,
    target: *const u8,
    target_length: i32,
    overlapped: usize,
    completion: usize,
) -> i32 {
    if flags & !5 != 0 {
        return failed(10045);
    }
    let address = if target.is_null() && target_length == 0 {
        Address::None
    } else if let Some(target) = super::input_address(target, target_length) {
        Address::Target(target, target_length as u32)
    } else {
        return failed(10014);
    };
    unsafe {
        submit(
            fd,
            buffers,
            count,
            bytes,
            flags as i32,
            ptr::null_mut(),
            overlapped,
            completion,
            Direction::Send,
            address,
        )
    }
}

pub(super) unsafe extern "win64" fn WSARecvFrom(
    fd: usize,
    buffers: *const Buffer,
    count: u32,
    bytes: *mut u32,
    flags: *mut u32,
    source: *mut u8,
    source_length: *mut u32,
    overlapped: usize,
    completion: usize,
) -> i32 {
    if flags.is_null() || (!source.is_null() && source_length.is_null()) {
        return failed(10014);
    }
    let value = unsafe { flags.read_unaligned() };
    if value & !0xb != 0 {
        return failed(10045);
    }
    let host_flags = (value & 3) | if value & 8 != 0 { 0x100 } else { 0 };
    let address = if source.is_null() {
        Address::None
    } else {
        let capacity = unsafe { source_length.read_unaligned() };
        if capacity < 16 {
            return failed(10014);
        }
        Address::Source {
            buffer: source as usize,
            length: source_length as usize,
            capacity,
        }
    };
    unsafe {
        submit(
            fd,
            buffers,
            count,
            bytes,
            host_flags as i32,
            flags,
            overlapped,
            completion,
            Direction::Receive,
            address,
        )
    }
}

pub(super) unsafe extern "win64" fn WSAGetOverlappedResult(
    fd: usize,
    overlapped: *const usize,
    bytes: *mut u32,
    wait: i32,
    flags: *mut u32,
) -> i32 {
    if overlapped.is_null() || bytes.is_null() || flags.is_null() {
        failed(10014);
        return 0;
    }
    let mut requests = REQUESTS.lock().unwrap();
    if !events::known(fd) {
        failed(10038);
        return 0;
    }
    if wait != 0 {
        requests = COMPLETED
            .wait_while(requests, |requests| {
                requests.contains_key(&(fd, overlapped as usize))
            })
            .unwrap();
    }
    let status = unsafe { overlapped.read_unaligned() };
    if requests.contains_key(&(fd, overlapped as usize)) || status == PENDING {
        failed(996);
        return 0;
    }
    if status != 0 {
        failed(crate::ntdll::RtlNtStatusToDosError(status as i32) as i32);
        return 0;
    }
    unsafe {
        bytes.write_unaligned(overlapped.add(1).read_unaligned() as u32);
        flags.write_unaligned(0);
    }
    1
}

pub(super) unsafe extern "win64" fn WSAIoctl(
    fd: usize,
    code: u32,
    input: *const u32,
    input_size: u32,
    output: *mut u32,
    output_size: u32,
    bytes: *mut u32,
    overlapped: usize,
    completion: usize,
) -> i32 {
    if !events::known(fd) {
        return failed(10038);
    }
    if bytes.is_null() && overlapped == 0 {
        return failed(10014);
    }
    if !bytes.is_null() {
        unsafe { bytes.write_unaligned(0) };
    }
    if completion != 0 {
        return failed(10045);
    }
    const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
    let (mut value, size) = match code {
        SIO_KEEPALIVE_VALS if !input.is_null() && input_size >= 12 => {
            let [enabled, time, interval] = unsafe { input.cast::<[u32; 3]>().read_unaligned() };
            let set_option = |level, option, value: u32| {
                super::result(unsafe {
                    super::host_setsockopt(
                        fd as i32,
                        level,
                        option,
                        ptr::from_ref(&value).cast(),
                        4,
                    )
                })
            };
            // Windows uses milliseconds. Linux TCP_KEEPIDLE and TCP_KEEPINTVL
            // use seconds, so round up to avoid probing sooner than requested.
            if enabled != 0
                && (set_option(6, 4, time.div_ceil(1000).max(1)) != 0
                    || set_option(6, 5, interval.div_ceil(1000).max(1)) != 0)
            {
                return -1;
            }
            if set_option(1, 9, u32::from(enabled != 0)) != 0 {
                return -1;
            }
            (0, 0)
        }
        0x8004_667e if !input.is_null() && input_size >= 4 => {
            (unsafe { input.read_unaligned() }, 0)
        }
        0x4004_667f if !output.is_null() && output_size >= 4 => (0, 4),
        SIO_KEEPALIVE_VALS | 0x8004_667e | 0x4004_667f => return failed(10014),
        _ => {
            mead_rt::log!(format_args!(
                "WSAIoctl unsupported code={code:#010x}, input={input_size}, output={output_size}"
            ));
            return failed(10045);
        }
    };
    if code != SIO_KEEPALIVE_VALS && super::ioctlsocket(fd, code, &mut value) != 0 {
        return -1;
    }
    unsafe {
        if size != 0 {
            output.write_unaligned(value);
        }
        if !bytes.is_null() {
            bytes.write_unaligned(size);
        }
    }
    if overlapped != 0 {
        finish(fd, overlapped, size as usize, 0);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::io_completion::{CreateIoCompletionPort, GetQueuedCompletionStatus};
    use std::io::{Read, Write};

    #[test]
    fn datagram_ordinals_report_truncation_and_preserve_received_prefix() {
        let mut pair = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) }, 0);
        let [sender, receiver] = pair.map(|fd| fd as usize);
        events::track(sender, true);
        events::track(receiver, true);
        assert_eq!(super::super::resolve_ordinal(17), Some(recvfrom as *const () as usize));
        assert_eq!(super::super::resolve_ordinal(20), Some(sendto as *const () as usize));

        let mut short = [0u8; 2];
        unsafe {
            assert_eq!(sendto(sender, b"abc".as_ptr(), 3, 0, ptr::null(), 0), 3);
            assert_eq!(recvfrom(receiver, short.as_mut_ptr(), 2, 0, ptr::null_mut(), ptr::null_mut()), -1);
        }
        assert_eq!(super::super::LAST_ERROR.get(), 10040);
        assert_eq!(short, *b"ab");
        assert_eq!(super::super::closesocket(sender), 0);
        assert_eq!(super::super::closesocket(receiver), 0);
    }

    #[test]
    fn datagram_scatter_gather_returns_the_sender_address() {
        let sender = super::super::socket(2, 2, 0);
        let receiver = super::super::socket(2, 2, 0);
        assert_ne!(sender, usize::MAX);
        assert_ne!(receiver, usize::MAX);
        let mut target = [0u8; 16];
        target[0] = 2;
        target[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(super::super::bind(receiver, target.as_ptr(), 16), 0);
        assert_eq!(
            unsafe { super::super::getsockname(receiver, target.as_mut_ptr(), &mut 16) },
            0
        );
        let mut message = *b"abc";
        let mut received = [0u8; 3];
        let mut bytes = 0;
        let mut flags = 0;
        let mut source = [0u8; 16];
        let mut source_length = 16;
        unsafe {
            let output = Buffer {
                length: 3,
                data: message.as_mut_ptr().cast(),
            };
            let input = Buffer {
                length: 3,
                data: received.as_mut_ptr().cast(),
            };
            assert_eq!(
                WSASendTo(sender, &output, 1, &mut bytes, 0, target.as_ptr(), 16, 0, 0),
                0
            );
            assert_eq!(bytes, 3);
            assert_eq!(
                WSARecvFrom(
                    receiver,
                    &input,
                    1,
                    &mut bytes,
                    &mut flags,
                    source.as_mut_ptr(),
                    &mut source_length,
                    0,
                    0
                ),
                0
            );
        }
        assert_eq!(super::super::closesocket(sender), 0);
        assert_eq!(super::super::closesocket(receiver), 0);
        assert_eq!(received, message);
        assert_eq!(source_length, 16);
        assert_eq!(&source[4..8], &[127, 0, 0, 1]);
        assert_ne!(&source[2..4], &[0, 0]);
    }

    #[test]
    fn winsock_scatter_gather_http_posts_io_completion() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_be_bytes();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = [0; 18];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"GET / HTTP/1.0\r\n\r\n");
            stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        });
        let fd = super::super::socket(2, 1, 6);
        assert_ne!(fd, usize::MAX);
        let address = [
            2u8, 0, port[0], port[1], 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(super::super::connect(fd, address.as_ptr(), 16), 0);
        let completion = CreateIoCompletionPort(fd, 0, 123, 0);
        assert_ne!(completion, 0);
        let mut recv = [0u8; 32];
        let receive_buffer = Buffer {
            length: 32,
            data: recv.as_mut_ptr().cast(),
        };
        let readiness_buffer = Buffer {
            length: 0,
            data: ptr::null_mut(),
        };
        let mut receive_overlapped = [0usize; 4];
        let mut send_overlapped = [0usize; 4];
        let mut flags = 0;
        let mut bytes = 0;
        let mut key = 0;
        let mut completed = 0;
        let send = [
            Buffer {
                length: 6,
                data: b"GET / ".as_ptr().cast_mut().cast(),
            },
            Buffer {
                length: 12,
                data: b"HTTP/1.0\r\n\r\n".as_ptr().cast_mut().cast(),
            },
        ];
        unsafe {
            assert_eq!(
                WSARecv(
                    fd,
                    &readiness_buffer,
                    1,
                    ptr::null_mut(),
                    &mut flags,
                    receive_overlapped.as_mut_ptr() as usize,
                    0
                ),
                -1
            );
            assert_eq!(super::super::WSAGetLastError(), 997);
            assert_eq!(
                WSASend(
                    fd,
                    send.as_ptr(),
                    2,
                    &mut bytes,
                    0,
                    send_overlapped.as_mut_ptr() as usize,
                    0
                ),
                0
            );
            assert_eq!(bytes, 18);
            let mut seen = [false; 2];
            for _ in 0..2 {
                assert_eq!(
                    GetQueuedCompletionStatus(
                        completion,
                        &mut bytes,
                        &mut key,
                        &mut completed,
                        3000
                    ),
                    1
                );
                assert_eq!(key, 123);
                if completed == send_overlapped.as_ptr() as usize {
                    assert_eq!(bytes, 18);
                    seen[0] = true;
                } else {
                    assert_eq!(completed, receive_overlapped.as_ptr() as usize);
                    assert_eq!(bytes, 0);
                    seen[1] = true;
                }
            }
            assert_eq!(seen, [true, true]);
            assert_eq!(
                WSARecv(fd, &receive_buffer, 1, &mut bytes, &mut flags, 0, 0),
                0
            );
            assert_eq!(&recv[..bytes as usize], b"HTTP/1.0 200 OK\r\n\r\n");
        }
        assert_eq!(super::super::closesocket(fd), 0);
        assert_eq!(crate::storage::CloseHandle(completion), 1);
        server.join().unwrap();
    }
}
