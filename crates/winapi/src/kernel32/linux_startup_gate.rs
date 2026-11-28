//! Private bootstrap channel for isolated guests. It carries only selected
//! guest objects and the command that releases the suspended startup.
use std::{
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::Stdio,
    ptr,
    sync::{Arc, Mutex},
    time::Duration,
};

pub(crate) const ENV: &str = "MEAD_ISOLATED_STARTUP_GATE";
const RESUME: u8 = 1;
const OBJECT: u8 = 2;
const PREPARE: u8 = 3;
const PRIMARY_TOKEN: u8 = 4;
const IMPERSONATION_TOKEN: u8 = 5;
const ALLOCATE: u8 = 6;
const READ_MEMORY: u8 = 7;
const WRITE_MEMORY: u8 = 8;
const FREE: u8 = 9;
const PROTECT: u8 = 10;
const DUPLICATE_OBJECT: u8 = 11;
const GUEST_ENVIRONMENT: u8 = 12;
const PRESENTATION_CHANNEL: u8 = 13;
const EXPORT_OBJECT: u8 = 14;
pub(super) const EVENT_TAG: u32 = 0x8000_0000;
pub(super) const MUTEX_TAG: u32 = 0x4000_0000;
pub(super) const PIPE_TAG: u32 = 0x2000_0000;
pub(super) const FILE_TAG: u32 = 0x1000_0000;
const FILE_OVERLAPPED: u32 = 1;
const FILE_SEQUENTIAL: u32 = 2;
const FILE_TRANSFER_FLAGS: u32 = FILE_OVERLAPPED | FILE_SEQUENTIAL;
pub(super) const MAX_TRANSFER: usize = 16 * 1024 * 1024;

pub(super) fn disk_file_tag(mode: u32) -> u32 {
    let mut tag = FILE_TAG;
    if mode & crate::storage::FILE_SYNCHRONOUS_IO_NONALERT == 0 {
        tag |= FILE_OVERLAPPED;
    }
    if mode & crate::storage::FILE_SEQUENTIAL_ONLY != 0 {
        tag |= FILE_SEQUENTIAL;
    }
    tag
}

pub(super) fn is_disk_file_tag(tag: u32) -> bool {
    tag & !FILE_TRANSFER_FLAGS == FILE_TAG
}

fn read_number<const N: usize>(socket: &mut UnixStream) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    socket.read_exact(&mut bytes)?;
    Ok(bytes)
}

use crate::linux_socket::{IoVec, MsgHdr, recvmsg, sendmsg};

// The trailing padding is the difference between CMSG_LEN and CMSG_SPACE.
#[repr(C)]
struct Control {
    length: usize,
    level: i32,
    kind: i32,
    fd: i32,
    padding: u32,
}

const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const CONTROL_LENGTH: usize = 20;

unsafe extern "C" {
    fn dup2(source: i32, destination: i32) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

fn message(byte: &mut u8, io: &mut IoVec, control: &mut Control) -> MsgHdr {
    *io = IoVec {
        base: ptr::from_mut(byte) as usize,
        length: 1,
    };
    MsgHdr {
        name: ptr::null_mut(),
        name_len: 0,
        io,
        io_count: 1,
        control: ptr::from_mut(control).cast(),
        control_len: size_of::<Control>(),
        flags: 0,
    }
}

pub(crate) struct Gate {
    socket: UnixStream,
    impersonation: Option<Arc<Mutex<super::linux_tokens::Token>>>,
    suspend_count: u32,
}

impl Gate {
    pub(crate) fn new() -> io::Result<(Self, Stdio)> {
        let (parent, child) = UnixStream::pair()?;
        Ok((Self::from_socket(parent), Stdio::from(OwnedFd::from(child))))
    }

    pub(super) fn for_command(command: &mut std::process::Command) -> io::Result<Self> {
        use std::os::unix::process::CommandExt;

        let (parent, child) = UnixStream::pair()?;
        command.env(ENV, format!("fd:{}", child.as_raw_fd()));
        unsafe {
            command.pre_exec(move || {
                if fcntl(child.as_raw_fd(), 2, 0) < 0 { // F_SETFD
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(Self::from_socket(parent))
    }

    fn from_socket(socket: UnixStream) -> Self {
        Self { socket, impersonation: None, suspend_count: 1 }
    }

    pub(super) fn is_suspended(&self) -> bool {
        self.suspend_count != 0
    }

    pub(super) fn suspend_count_mut(&mut self) -> &mut u32 {
        &mut self.suspend_count
    }

    pub(crate) fn send_object(
        &mut self,
        handle: usize,
        access: u32,
        fd: OwnedFd,
    ) -> io::Result<()> {
        send_descriptor(&self.socket, OBJECT, &fd)?;
        self.socket.write_all(&handle.to_le_bytes())?;
        self.socket.write_all(&access.to_le_bytes())
    }

    pub(crate) fn send_presentation_channel(&mut self, fd: OwnedFd) -> io::Result<()> {
        send_descriptor(&self.socket, PRESENTATION_CHANNEL, &fd)
    }

    pub(super) fn duplicate_object(&mut self, access: u32, fd: OwnedFd) -> Result<usize, u32> {
        self.socket.write_all(&[DUPLICATE_OBJECT]).map_err(|_| 109u32)?;
        self.send_object(0, access, fd).map_err(|_| 109u32)?;
        self.memory_result()?;
        read_number(&mut self.socket).map(usize::from_le_bytes).map_err(|_| 109)
    }

    pub(super) fn export_object(&mut self, source: usize, close: bool) -> Result<usize, u32> {
        self.socket.write_all(&[EXPORT_OBJECT]).map_err(|_| 109u32)?;
        self.socket.write_all(&source.to_le_bytes()).map_err(|_| 109u32)?;
        self.socket.write_all(&[u8::from(close)]).map_err(|_| 109u32)?;
        self.memory_result()?;
        let (handle, access, fd) = receive_object(&mut self.socket).map_err(|_| 109u32)?;
        if handle != 0 {
            return Err(13);
        }
        let result = if access == PIPE_TAG && (0x6100_0000..0x6200_0000).contains(&source) {
            crate::storage::named_pipe::receive_connected(fd)
        } else if (0x6500_0000..0x6600_0000).contains(&source) && access & !0x1f == 0 {
            crate::storage::receive_exported_section(fd, access)
        } else {
            return Err(13);
        };
        result.map_err(|error| crate::storage::file_error(&error))
    }

    pub(crate) fn send_environment(&mut self, block: &[u16]) -> io::Result<()> {
        if block.len() > crate::storage::MAX_ENVIRONMENT_UNITS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.socket.write_all(&[GUEST_ENVIRONMENT])?;
        self.socket.write_all(&(block.len() as u32).to_le_bytes())?;
        let bytes: Vec<_> = block.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        self.socket.write_all(&bytes)
    }

    pub(crate) fn send_primary_token(&mut self, token: &super::linux_tokens::Token) -> io::Result<()> {
        self.socket.write_all(&[PRIMARY_TOKEN])?;
        token.send(&mut self.socket)
    }

    pub(super) fn send_impersonation_token(&mut self, token: Option<&super::linux_tokens::Token>) -> io::Result<()> {
        self.socket.write_all(&[IMPERSONATION_TOKEN, u8::from(token.is_some())])?;
        if let Some(token) = token {
            token.send(&mut self.socket)?;
        }
        let mut reply = [0];
        self.socket.read_exact(&mut reply)?;
        if reply != [IMPERSONATION_TOKEN] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.impersonation = token.map(|token| Arc::new(Mutex::new(token.clone())));
        Ok(())
    }

    pub(super) fn impersonation_token(&self) -> Option<Arc<Mutex<super::linux_tokens::Token>>> {
        self.impersonation.clone()
    }

    pub(crate) fn prepare(&mut self) -> io::Result<usize> {
        self.socket.write_all(&[PREPARE])?;
        self.socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut peb = [0; size_of::<usize>()];
        self.socket.read_exact(&mut peb)?;
        Ok(usize::from_le_bytes(peb))
    }

    pub(super) fn allocate_memory(
        &mut self, address: usize, size: usize, kind: u32, flags: u32,
    ) -> Result<usize, u32> {
        self.memory_operation(ALLOCATE, address, size, kind, flags)?;
        let result = read_number(&mut self.socket).map_err(|_| 109u32)?;
        Ok(usize::from_le_bytes(result))
    }

    pub(super) fn free_memory(&mut self, address: usize, size: usize, kind: u32) -> Result<(), u32> {
        self.memory_operation(FREE, address, size, kind, 0)
    }

    pub(super) fn protect_memory(&mut self, address: usize, size: usize, flags: u32) -> Result<u32, u32> {
        self.memory_operation(PROTECT, address, size, 0, flags)?;
        read_number(&mut self.socket).map(u32::from_le_bytes).map_err(|_| 109)
    }

    pub(super) fn read_memory(&mut self, address: usize, bytes: &mut [u8]) -> Result<(), u32> {
        self.transfer_memory(READ_MEMORY, address, &[], bytes)
    }

    pub(super) fn write_memory(&mut self, address: usize, bytes: &[u8]) -> Result<(), u32> {
        self.transfer_memory(WRITE_MEMORY, address, bytes, &mut [])
    }

    fn transfer_memory(
        &mut self, operation: u8, address: usize, input: &[u8], output: &mut [u8],
    ) -> Result<(), u32> {
        let size = input.len().max(output.len());
        if size > MAX_TRANSFER { return Err(87) }
        self.memory_request(operation, address, size).map_err(|_| 109u32)?;
        self.socket.write_all(input).map_err(|_| 109u32)?;
        self.memory_result()?;
        self.socket.read_exact(output).map_err(|_| 109u32)
    }

    fn memory_operation(
        &mut self, operation: u8, address: usize, size: usize, kind: u32, flags: u32,
    ) -> Result<(), u32> {
        self.memory_request(operation, address, size).map_err(|_| 109u32)?;
        self.socket.write_all(&kind.to_le_bytes()).map_err(|_| 109u32)?;
        self.socket.write_all(&flags.to_le_bytes()).map_err(|_| 109u32)?;
        self.memory_result()
    }

    fn memory_request(&mut self, operation: u8, address: usize, size: usize) -> io::Result<()> {
        self.socket.write_all(&[operation])?;
        self.socket.write_all(&address.to_le_bytes())?;
        self.socket.write_all(&size.to_le_bytes())
    }

    fn memory_result(&mut self) -> Result<(), u32> {
        match read_number(&mut self.socket).map(u32::from_le_bytes).map_err(|_| 109u32)? {
            0 => Ok(()),
            error => Err(error),
        }
    }

    pub(crate) fn release(&mut self) -> io::Result<()> {
        self.socket.write_all(&[RESUME])?;
        self.suspend_count = 0;
        self.impersonation = None;
        Ok(())
    }
}

/// The isolated launcher supplies the bootstrap socket as fd 0. Restore null
/// stdin before handing control to the guest.
pub struct PendingStartup(UnixStream);

struct StartupImage<'a> {
    bytes: &'a mut [u8],
    sections: &'a [mead_pe::SectionHeader],
}

impl StartupImage<'_> {
    fn transfer(&mut self, address: usize, bytes: &mut [u8], write: bool) -> bool {
        let Some(start) = address.checked_sub(self.bytes.as_ptr() as usize) else {
            return false;
        };
        let Some(end) = start.checked_add(bytes.len()) else { return false };
        let Some(region) = self.bytes.get_mut(start..end) else { return false };
        let allowed = self.sections.iter().any(|section| {
            let first = section.virtual_address as usize;
            let length = section.virtual_size.max(section.size_of_raw_data) as usize;
            const EXECUTE: u32 = 0x2000_0000;
            const READ: u32 = 0x4000_0000;
            const WRITE: u32 = 0x8000_0000;
            let flags = section.characteristics;
            start >= first && end - first <= length
                && if write { flags & (WRITE | EXECUTE) == WRITE } else { flags & READ != 0 }
        });
        if !allowed {
            return false;
        }
        if write {
            region.copy_from_slice(bytes);
        } else {
            bytes.copy_from_slice(region);
        }
        true
    }
}

impl PendingStartup {
    pub fn wait(self, peb: usize) -> io::Result<()> {
        self.wait_inner(peb, None)
    }

    /// `peb` must point to the live writable PEB of the suspended x64 guest.
    pub unsafe fn wait_with_image(
        self, peb: usize, bytes: &mut [u8], sections: &[mead_pe::SectionHeader],
    ) -> io::Result<()> {
        self.wait_inner(peb, Some(StartupImage { bytes, sections }))
    }

    fn wait_inner(mut self, peb: usize, mut image: Option<StartupImage<'_>>) -> io::Result<()> {
        if peb != 0 && super::linux_ntdll_image::base().is_none() {
            return Err(io::Error::other("could not map the guest ntdll image"));
        }
        self.0.write_all(&peb.to_le_bytes())?;
        loop {
            let mut command = [0];
            self.0.read_exact(&mut command)?;
            match command[0] {
                RESUME => {
                    std::thread::Builder::new().name("mead-handle-transfer".into()).spawn(move || {
                        let _ = serve_running_child(self.0);
                    })?;
                    return Ok(());
                }
                IMPERSONATION_TOKEN => {
                    super::linux_tokens::receive_impersonation(&mut self.0)?;
                    self.0.write_all(&[IMPERSONATION_TOKEN])?;
                }
                DUPLICATE_OBJECT => duplicate_guest_object(&mut self.0)?,
                EXPORT_OBJECT => export_guest_object(&mut self.0)?,
                ALLOCATE | FREE | PROTECT | READ_MEMORY | WRITE_MEMORY if peb != 0 => {
                    self.memory_command(command[0], peb, image.as_mut())?;
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }

    fn memory_command(
        &mut self, operation: u8, peb: usize, image: Option<&mut StartupImage<'_>>,
    ) -> io::Result<()> {
        use super::linux_virtual_memory as memory;
        let address = usize::from_le_bytes(read_number(&mut self.0)?);
        let size = usize::from_le_bytes(read_number(&mut self.0)?);
        if matches!(operation, ALLOCATE | FREE | PROTECT) {
            let kind = u32::from_le_bytes(read_number(&mut self.0)?);
            let flags = u32::from_le_bytes(read_number(&mut self.0)?);
            let (error, result) = match operation {
                ALLOCATE => {
                    let address = memory::allocate(address, size, kind, flags);
                    (if address == 0 { mead_rt::guest_last_error() } else { 0 }, address)
                }
                FREE => {
                    let freed = memory::free(address, size, kind);
                    (if freed == 0 { mead_rt::guest_last_error() } else { 0 }, 0)
                }
                PROTECT => {
                    let mut old = 0;
                    let error = match memory::protect(address, size, flags, &mut old) {
                        Some(1) => 0,
                        Some(_) => mead_rt::guest_last_error(),
                        None => match super::linux_ntdll_image::protect_text(address, size, flags) {
                            Some(Ok(previous)) => { old = previous; 0 }
                            Some(Err(error)) => error,
                            None => 487, // ERROR_INVALID_ADDRESS
                        },
                    };
                    (error, old as usize)
                }
                _ => unreachable!(),
            };
            self.0.write_all(&error.to_le_bytes())?;
            if error == 0 {
                match operation {
                    ALLOCATE => self.0.write_all(&result.to_le_bytes())?,
                    PROTECT => self.0.write_all(&(result as u32).to_le_bytes())?,
                    _ => {}
                }
            }
            return Ok(());
        }
        if size > MAX_TRANSFER {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let write = operation == WRITE_MEMORY;
        let mut bytes = vec![0; size];
        if write {
            self.0.read_exact(&mut bytes)?;
        }
        let success = bytes.is_empty()
            || (write && image.is_some() && unsafe { clear_app_shim(peb, address, &bytes) })
            || image.is_some_and(|image| image.transfer(address, &mut bytes, write))
            || (if write {
                super::linux_ntdll_image::write_text(address, &bytes)
            } else {
                super::linux_ntdll_image::read_image(address, &mut bytes)
            })
            || memory::transfer(address, &mut bytes, write);
        let error = if success { 0u32 } else { 299 }; // ERROR_PARTIAL_COPY
        self.0.write_all(&error.to_le_bytes())?;
        if success && !write {
            self.0.write_all(&bytes)?;
        }
        Ok(())
    }
}

// A matching address requires a writable x64 guest PEB at `peb`.
unsafe fn clear_app_shim(peb: usize, address: usize, bytes: &[u8]) -> bool {
    const SHIM_DATA_OFFSET: usize = 0x2d8;
    if peb.checked_add(SHIM_DATA_OFFSET) != Some(address) || bytes != [0; size_of::<usize>()] {
        return false;
    }
    // The suspended x64 guest owns the full PEB page. Keep the startup
    // channel's write permission limited to clearing this pointer.
    unsafe { (address as *mut usize).write_unaligned(0) };
    true
}

pub fn prepare() -> io::Result<Option<PendingStartup>> {
    let Some(source) = std::env::var_os(ENV) else {
        return Ok(None);
    };
    std::env::remove_var(ENV);
    if let Some(fd) = source.to_str().and_then(|source| source.strip_prefix("fd:"))
        .and_then(|fd| fd.parse::<i32>().ok()).filter(|&fd| fd >= 3)
    {
        if unsafe { fcntl(fd, 2, 1) } < 0 { // F_SETFD, FD_CLOEXEC
            return Err(io::Error::last_os_error());
        }
        let mut socket = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
        receive(&mut socket)?;
        return Ok(Some(PendingStartup(socket)));
    }
    if source != "1" {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let fd = unsafe { fcntl(0, 1030, 3) }; // F_DUPFD_CLOEXEC
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut socket = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let null = File::open("/dev/null")?;
    if unsafe { dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    receive(&mut socket)?;
    Ok(Some(PendingStartup(socket)))
}

fn send_descriptor(socket: &UnixStream, mut byte: u8, fd: &OwnedFd) -> io::Result<()> {
    let mut io = IoVec {
        base: 0,
        length: 0,
    };
    let mut control = Control {
        length: CONTROL_LENGTH,
        level: SOL_SOCKET,
        kind: SCM_RIGHTS,
        fd: fd.as_raw_fd(),
        padding: 0,
    };
    let message = message(&mut byte, &mut io, &mut control);
    let sent = loop {
        let result = unsafe { sendmsg(socket.as_raw_fd(), &message, 0x4000) }; // MSG_NOSIGNAL
        if result >= 0 {
            break result;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    if sent != 1 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn receive_packet(socket: &mut UnixStream) -> io::Result<(u8, Option<OwnedFd>)> {
    let mut byte = 0;
    let mut io = IoVec {
        base: 0,
        length: 0,
    };
    let mut control = Control {
        length: 0,
        level: 0,
        kind: 0,
        fd: -1,
        padding: 0,
    };
    let mut message = message(&mut byte, &mut io, &mut control);
    let read = loop {
        let result = unsafe { recvmsg(socket.as_raw_fd(), &mut message, 0x4000_0000) }; // MSG_CMSG_CLOEXEC
        if result >= 0 {
            break result;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let descriptor = if message.control_len >= CONTROL_LENGTH
        && control.level == SOL_SOCKET
        && control.kind == SCM_RIGHTS
        && control.fd >= 0
    {
        Some(unsafe { OwnedFd::from_raw_fd(control.fd) })
    } else {
        None
    };
    if read == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if message.flags & 8 != 0 || match &descriptor {
        Some(_) => control.length != CONTROL_LENGTH,
        None => message.control_len != 0,
    } {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((byte, descriptor))
}

fn read_object(socket: &mut UnixStream, fd: OwnedFd) -> io::Result<(usize, u32, OwnedFd)> {
    let handle = usize::from_le_bytes(read_number(socket)?);
    let access = u32::from_le_bytes(read_number(socket)?);
    Ok((handle, access, fd))
}

fn duplicate_guest_object(socket: &mut UnixStream) -> io::Result<()> {
    let (handle, access, fd) = receive_object(socket)?;
    let result = if handle != 0 {
        Err(io::ErrorKind::InvalidData.into())
    } else if access & EVENT_TAG != 0 {
        crate::sync::restore_event(fd, access & !EVENT_TAG)
    } else if access & MUTEX_TAG != 0 {
        crate::sync::restore_mutex(fd, access & !MUTEX_TAG)
    } else if access == PIPE_TAG {
        crate::storage::named_pipe::receive_connected(fd)
    } else if is_disk_file_tag(access) {
        let mut mode = 0;
        if access & FILE_OVERLAPPED == 0 {
            mode |= crate::storage::FILE_SYNCHRONOUS_IO_NONALERT;
        }
        if access & FILE_SEQUENTIAL != 0 {
            mode |= crate::storage::FILE_SEQUENTIAL_ONLY;
        }
        crate::storage::receive_disk_file(fd, mode)
    } else {
        crate::storage::receive_duplicated_section(fd, access)
    };
    match result {
        Ok(handle) => {
            socket.write_all(&0u32.to_le_bytes())?;
            socket.write_all(&handle.to_le_bytes())
        }
        Err(error) => socket.write_all(&crate::storage::file_error(&error).to_le_bytes()),
    }
}

fn export_guest_object(socket: &mut UnixStream) -> io::Result<()> {
    let source = usize::from_le_bytes(read_number(socket)?);
    let [close] = read_number(socket)?;
    if close > 1 {
        return socket.write_all(&87u32.to_le_bytes());
    }
    let object = if (0x6500_0000..0x6600_0000).contains(&source) {
        crate::storage::export_section_with_access(source, None)
    } else if (0x6100_0000..0x6200_0000).contains(&source) {
        crate::storage::named_pipe::export_connected(source).map(|fd| (fd, PIPE_TAG))
    } else {
        return socket.write_all(&6u32.to_le_bytes());
    };
    if close != 0 {
        crate::storage::CloseHandle(source);
    }
    match object {
        Ok((fd, access)) => {
            socket.write_all(&0u32.to_le_bytes())?;
            send_descriptor(socket, OBJECT, &fd)?;
            socket.write_all(&0usize.to_le_bytes())?;
            socket.write_all(&access.to_le_bytes())
        }
        Err(error) => socket.write_all(&crate::storage::file_error(&error).to_le_bytes()),
    }
}

fn serve_running_child(mut socket: UnixStream) -> io::Result<()> {
    loop {
        match read_number(&mut socket)? {
            [DUPLICATE_OBJECT] => duplicate_guest_object(&mut socket)?,
            [EXPORT_OBJECT] => export_guest_object(&mut socket)?,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn receive_object(socket: &mut UnixStream) -> io::Result<(usize, u32, OwnedFd)> {
    match receive_packet(socket)? {
        (OBJECT, Some(fd)) => read_object(socket, fd),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn receive(socket: &mut UnixStream) -> io::Result<()> {
    loop {
        match receive_packet(socket)? {
            (PREPARE, None) => return Ok(()),
            (PRIMARY_TOKEN, None) => super::linux_tokens::receive_primary(&mut *socket)?,
            (GUEST_ENVIRONMENT, None) => {
                let count = u32::from_le_bytes(read_number(socket)?) as usize;
                if !(2..=crate::storage::MAX_ENVIRONMENT_UNITS).contains(&count) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let mut bytes = vec![0; count * 2];
                socket.read_exact(&mut bytes)?;
                let block: Vec<_> = bytes.chunks_exact(2)
                    .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                    .collect();
                crate::storage::replace_guest_environment(&block)?;
            }
            (PRESENTATION_CHANNEL, Some(fd)) => {
                crate::user32::linux_desktop::receive_presentation_channel(fd)?;
            }
            (OBJECT, Some(fd)) => {
                let (handle, access, fd) = read_object(socket, fd)?;
                if !crate::storage::inherited_files::restore_isolated(handle, access, fd) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_child_preserves_duplicated_disk_file_mode() {
        let (parent, child) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || serve_running_child(child));
        let mut gate = Gate::from_socket(parent);
        for expected in [0x20, 0, 0x24, 0x4] {
            let fd = std::fs::File::open("/proc/self/exe").unwrap().into();
            let duplicate = gate.duplicate_object(disk_file_tag(expected), fd).unwrap();
            assert_eq!(crate::storage::nt_file_scalar_information(duplicate, 16), Ok(u64::from(expected)));
            assert_eq!(crate::storage::CloseHandle(duplicate), 1);
        }
        drop(gate);
        assert_eq!(worker.join().unwrap().unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn running_child_exports_section_and_closes_source_handle() {
        let section = unsafe {
            crate::storage::CreateFileMappingW(usize::MAX, ptr::null(), 4, 0, 4096, ptr::null())
        };
        assert_ne!(section, 0);
        let child_view = crate::storage::MapViewOfFile(section, 2, 0, 0, 0);
        assert_ne!(child_view, 0);
        unsafe { (child_view as *mut u8).write(0x5a) };
        let (parent, child) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || serve_running_child(child));
        let mut gate = Gate::from_socket(parent);
        let duplicate = gate.export_object(section, true).unwrap();
        assert_ne!(section, duplicate);
        assert!(crate::storage::file_mapping_size(section).is_none());
        let parent_view = crate::storage::MapViewOfFile(duplicate, 4, 0, 0, 0);
        assert_ne!(parent_view, 0);
        assert_eq!(unsafe { (parent_view as *const u8).read() }, 0x5a);
        assert_eq!(crate::storage::MapViewOfFile(duplicate, 0x24, 0, 0, 0), 0);
        assert_eq!(crate::storage::UnmapViewOfFile(parent_view), 1);
        assert_eq!(crate::storage::UnmapViewOfFile(child_view), 1);
        assert_eq!(crate::storage::CloseHandle(duplicate), 1);
        drop(gate);
        assert_eq!(worker.join().unwrap().unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn running_child_receives_a_connected_pipe_as_a_new_handle() {
        let path = r"\\.\pipe\mead-running-duplicate-test";
        let server = crate::storage::named_pipe::create(path, 3, 0, 1);
        let client = crate::storage::named_pipe::open(path);
        assert_ne!(server, usize::MAX);
        assert_ne!(client, usize::MAX);
        assert_eq!(crate::storage::named_pipe::connect(server, 0), 1);
        let fd = crate::storage::named_pipe::export_connected(server).unwrap();
        let (parent, child) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || serve_running_child(child));
        let mut gate = Gate::from_socket(parent);
        let duplicate = gate.duplicate_object(PIPE_TAG, fd).unwrap();
        assert_ne!(duplicate, server);
        assert_eq!(crate::storage::CloseHandle(server), 1);
        let recovered = gate.export_object(duplicate, true).unwrap();
        assert!(!crate::storage::named_pipe::contains(duplicate));
        assert_eq!(crate::storage::named_pipe::write(client, b"x"), Some(Ok(1)));
        let mut bytes = [0];
        assert_eq!(crate::storage::named_pipe::read(recovered, &mut bytes), Some(Ok((1, false))));
        assert_eq!(bytes, *b"x");
        assert_eq!(crate::storage::CloseHandle(client), 1);
        assert_eq!(crate::storage::CloseHandle(recovered), 1);
        drop(gate);
        assert_eq!(worker.join().unwrap().unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn startup_can_clear_only_the_app_shim_pointer_in_the_peb() {
        let mut peb = [0xffu8; 0x1000];
        let base = peb.as_mut_ptr() as usize;
        unsafe {
            assert!(!clear_app_shim(base, base + 0x2d0, &[0; 8]));
            assert!(!clear_app_shim(base, base + 0x2d8, &[1; 8]));
            assert!(clear_app_shim(base, base + 0x2d8, &[0; 8]));
        }
        assert_eq!(&peb[0x2d7..0x2e1], &[0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0xff]);
    }

    #[test]
    fn startup_image_transfers_only_permitted_section_ranges() {
        let mut bytes = [0u8; 64];
        let base = bytes.as_ptr() as usize;
        let section = |start, characteristics| mead_pe::SectionHeader {
            name: String::new(), virtual_size: 16, virtual_address: start,
            size_of_raw_data: 0, pointer_to_raw_data: 0, characteristics,
        };
        let sections = [section(16, 0x6000_0000), section(32, 0xc000_0000)];
        let mut image = StartupImage { bytes: &mut bytes, sections: &sections };
        assert!(image.transfer(base + 32, &mut [42], true));
        let mut data = [0];
        assert!(image.transfer(base + 32, &mut data, false));
        assert_eq!(data, [42]);
        assert!(!image.transfer(base + 16, &mut [1], true));
        assert!(!image.transfer(base + 47, &mut [1, 2], true));
        assert!(!image.transfer(base, &mut [1], true));
    }

    #[test]
    fn suspended_child_protects_private_memory() {
        let (parent, mut child) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            receive(&mut child).unwrap();
            PendingStartup(child).wait(42).unwrap();
        });
        let mut parent = Gate::from_socket(parent);
        assert_eq!(parent.prepare().unwrap(), 42);
        let address = parent.allocate_memory(0, 4096, 0x3000, 4).unwrap();
        parent.write_memory(address, b"test").unwrap();
        assert_eq!(parent.protect_memory(address, 4, 0x20), Ok(4));
        assert_eq!(parent.write_memory(address, b"fail"), Err(299));
        let mut bytes = [0; 4];
        parent.read_memory(address, &mut bytes).unwrap();
        assert_eq!(&bytes, b"test");
        assert_eq!(parent.protect_memory(address, 4, 4), Ok(0x20));
        parent.free_memory(address, 4096, 0x4000).unwrap(); // Keep the reservation during validation.
        assert_eq!(parent.protect_memory(address, 4, 4), Err(487));
        parent.free_memory(address, 0, 0x8000).unwrap();
        parent.release().unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn suspended_child_exposes_read_only_ntdll_image() {
        let (parent, mut child) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            receive(&mut child).unwrap();
            PendingStartup(child).wait(42).unwrap();
        });
        let mut parent = Gate::from_socket(parent);
        assert_eq!(parent.prepare().unwrap(), 42);
        let base = super::super::linux_ntdll_image::base().unwrap();
        let mut signature = [0; 2];
        parent.read_memory(base, &mut signature).unwrap();
        assert_eq!(&signature, b"MZ");
        assert_eq!(parent.write_memory(base, b"XX"), Err(299));
        parent.release().unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn closing_the_gate_does_not_release_the_child() {
        let (parent, mut child) = UnixStream::pair().unwrap();
        drop(parent);
        assert_eq!(
            receive(&mut child).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let (parent, mut child) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            receive(&mut child).unwrap();
            PendingStartup(child).wait(42).unwrap();
        });
        let mut parent = Gate::from_socket(parent);
        assert_eq!(parent.prepare().unwrap(), 42);
        parent.release().unwrap();
        worker.join().unwrap();
    }
}
