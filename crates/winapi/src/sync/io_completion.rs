//! Guest I/O completion packet queues and file associations.

use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Condvar, LazyLock, Mutex, Weak,
};
use std::time::Duration;

use mead_rt as rt;

#[repr(C)]
#[derive(Clone, Copy)]
struct Packet {
    key: usize,
    overlapped: usize,
    status: usize,
    bytes: u32,
}

#[derive(Default)]
struct Queue {
    closed: bool,
    packets: VecDeque<Packet>,
}

#[derive(Default)]
struct Port {
    queue: Mutex<Queue>,
    ready: Condvar,
}

#[derive(Default)]
struct Handles {
    ports: HashMap<usize, Arc<Port>>,
    files: HashMap<usize, (usize, usize)>,
}

const PORT_BASE: usize = 0x6600_0000;
static HANDLES: LazyLock<Mutex<Handles>> = LazyLock::new(Default::default);
static NEXT_PORT: AtomicUsize = AtomicUsize::new(PORT_BASE);

pub(crate) fn detach_file(handle: usize) {
    HANDLES.lock().unwrap().files.remove(&handle);
}

pub(crate) fn close(handle: usize) -> Option<i32> {
    if !(PORT_BASE..PORT_BASE + 0x0100_0000).contains(&handle) {
        return None;
    }
    let mut handles = HANDLES.lock().unwrap();
    let Some(port) = handles.ports.remove(&handle) else {
        rt::set_guest_last_error(6);
        return Some(0);
    };
    handles.files.retain(|_, (port, _)| *port != handle);
    let mut queue = port.queue.lock().unwrap();
    queue.closed = true;
    port.ready.notify_all();
    Some(1)
}

pub extern "win64" fn CreateIoCompletionPort(
    file: usize,
    existing_port: usize,
    key: usize,
    _concurrency: u32,
) -> usize {
    if file == usize::MAX && existing_port != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if file != usize::MAX && !crate::storage::can_complete_io(file) {
        rt::set_guest_last_error(6);
        return 0;
    }
    let mut handles = HANDLES.lock().unwrap();
    if handles.files.contains_key(&file) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let port = if existing_port == 0 {
        let handle = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        handles.ports.insert(handle, Arc::new(Port::default()));
        handle
    } else if handles.ports.contains_key(&existing_port) {
        existing_port
    } else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if file != usize::MAX {
        handles.files.insert(file, (port, key));
    }
    port
}

fn post(port: &Port, packet: Packet) -> bool {
    let mut queue = port.queue.lock().unwrap();
    if queue.closed {
        return false;
    }
    queue.packets.push_back(packet);
    port.ready.notify_one();
    true
}

pub(crate) struct JobNotifications {
    port: Weak<Port>,
    key: usize,
}

impl JobNotifications {
    pub(crate) fn new(handle: usize, key: usize) -> Option<Self> {
        let handles = HANDLES.lock().unwrap();
        Some(Self { port: Arc::downgrade(handles.ports.get(&handle)?), key })
    }

    pub(crate) fn send(&self, message: u32, pid: u32) {
        if let Some(port) = self.port.upgrade() {
            post(&port, Packet {
                key: self.key,
                overlapped: pid as usize,
                status: 0,
                bytes: message,
            });
        }
    }
}

pub(crate) fn complete_file(file: usize, bytes: usize, overlapped: *mut u8) {
    complete_file_status(file, bytes, overlapped, 0);
}

pub(crate) fn complete_file_status(file: usize, bytes: usize, overlapped: *mut u8, status: usize) {
    if overlapped.is_null()
        || unsafe { overlapped.add(24).cast::<usize>().read_unaligned() } & 1 != 0
    {
        return;
    }
    let handles = HANDLES.lock().unwrap();
    let Some(&(port, key)) = handles.files.get(&file) else {
        return;
    };
    if let Some(port) = handles.ports.get(&port) {
        if status != 0 && std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
            rt::log(format_args!(
                "I/O completion file={file:#x}, key={key:#x}, overlapped={overlapped:p}, status={status:#x}"
            ));
        }
        post(
            port,
            Packet {
                key,
                overlapped: overlapped as usize,
                status,
                bytes: bytes as u32,
            },
        );
    }
}

pub extern "win64" fn PostQueuedCompletionStatus(
    handle: usize,
    bytes: u32,
    key: usize,
    overlapped: usize,
) -> i32 {
    let port = HANDLES.lock().unwrap().ports.get(&handle).cloned();
    if port.is_some_and(|port| {
        post(
            &port,
            Packet {
                key,
                overlapped,
                status: 0,
                bytes,
            },
        )
    }) {
        1
    } else {
        rt::set_guest_last_error(6);
        0
    }
}

fn dequeue(
    handle: usize,
    timeout: u32,
    capacity: usize,
    mut output: impl FnMut(usize, Packet),
) -> Result<usize, u32> {
    let port = HANDLES
        .lock()
        .unwrap()
        .ports
        .get(&handle)
        .cloned()
        .ok_or(6u32)?;
    let queue = port.queue.lock().unwrap();
    let unavailable = |queue: &mut Queue| !queue.closed && queue.packets.is_empty();
    let mut queue = if timeout == u32::MAX {
        port.ready.wait_while(queue, unavailable).unwrap()
    } else {
        port.ready
            .wait_timeout_while(queue, Duration::from_millis(timeout.into()), unavailable)
            .unwrap()
            .0
    };
    if queue.closed {
        return Err(735); // ERROR_ABANDONED_WAIT_0
    }
    let count = capacity.min(queue.packets.len());
    if count == 0 {
        return Err(258);
    }
    for index in 0..count {
        output(index, queue.packets.pop_front().unwrap());
    }
    Ok(count)
}

pub unsafe extern "win64" fn GetQueuedCompletionStatus(
    handle: usize,
    bytes: *mut u32,
    key: *mut usize,
    overlapped: *mut usize,
    timeout: u32,
) -> i32 {
    if bytes.is_null() || key.is_null() || overlapped.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { overlapped.write_unaligned(0) };
    let mut status = 0;
    match dequeue(handle, timeout, 1, |_, packet| unsafe {
        status = packet.status;
        bytes.write_unaligned(packet.bytes);
        key.write_unaligned(packet.key);
        overlapped.write_unaligned(packet.overlapped);
    }) {
        Ok(_) if status == 0 => 1,
        Ok(_) => {
            rt::set_guest_last_error(crate::ntdll::RtlNtStatusToDosError(status as i32));
            0
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

pub unsafe extern "win64" fn GetQueuedCompletionStatusEx(
    handle: usize,
    entries: *mut u8,
    capacity: u32,
    removed: *mut u32,
    timeout: u32,
    _alertable: i32,
) -> i32 {
    if entries.is_null() || removed.is_null() || capacity == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { removed.write_unaligned(0) };
    match dequeue(handle, timeout, capacity as usize, |index, packet| unsafe {
        entries
            .add(index * std::mem::size_of::<Packet>())
            .cast::<Packet>()
            .write_unaligned(packet);
    }) {
        Ok(count) => {
            unsafe { removed.write_unaligned(count as u32) };
            1
        }
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posted_packets_keep_byte_counts_keys_and_order() {
        let port = CreateIoCompletionPort(usize::MAX, 0, 0, 0);
        assert_ne!(port, 0);
        assert_eq!(PostQueuedCompletionStatus(port, 3, 4, 5), 1);
        assert_eq!(PostQueuedCompletionStatus(port, 6, 7, 8), 1);
        let mut packets = [(0, 0, 0); 2];
        assert_eq!(
            dequeue(port, 0, 2, |index, packet| {
                packets[index] = (packet.bytes, packet.key, packet.overlapped)
            }),
            Ok(2)
        );
        assert_eq!(packets, [(3, 4, 5), (6, 7, 8)]);
        assert_eq!(dequeue(port, 0, 1, |_, _| unreachable!()), Err(258));
        assert_eq!(close(port), Some(1));
    }
}

pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(HANDLES.lock().unwrap().ports.keys().copied());
}
