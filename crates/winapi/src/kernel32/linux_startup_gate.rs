//! Private bootstrap channel for isolated guests. It carries only selected
//! guest objects and the command that releases the suspended startup.
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::Stdio,
    ptr,
};

pub(crate) const ENV: &str = "MEAD_ISOLATED_STARTUP_GATE";
const RESUME: u8 = 1;
const OBJECT: u8 = 2;

#[repr(C)]
struct IoVec {
    base: *mut c_void,
    length: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    name_len: u32,
    io: *mut IoVec,
    io_count: usize,
    control: *mut Control,
    control_len: usize,
    flags: i32,
}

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
    fn sendmsg(fd: i32, message: *const MsgHdr, flags: i32) -> isize;
    fn recvmsg(fd: i32, message: *mut MsgHdr, flags: i32) -> isize;
    fn dup2(source: i32, destination: i32) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

fn message(byte: &mut u8, io: &mut IoVec, control: &mut Control) -> MsgHdr {
    *io = IoVec {
        base: ptr::from_mut(byte).cast(),
        length: 1,
    };
    MsgHdr {
        name: ptr::null_mut(),
        name_len: 0,
        io,
        io_count: 1,
        control,
        control_len: size_of::<Control>(),
        flags: 0,
    }
}

pub(crate) struct Gate(UnixStream);

impl Gate {
    pub(crate) fn new() -> io::Result<(Self, Stdio)> {
        let (parent, child) = UnixStream::pair()?;
        Ok((Self(parent), Stdio::from(OwnedFd::from(child))))
    }

    pub(crate) fn send_object(
        &mut self,
        handle: usize,
        access: u32,
        fd: OwnedFd,
    ) -> io::Result<()> {
        let mut byte = OBJECT;
        let mut io = IoVec {
            base: ptr::null_mut(),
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
            let result = unsafe { sendmsg(self.0.as_raw_fd(), &message, 0x4000) }; // MSG_NOSIGNAL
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
        self.0.write_all(&handle.to_le_bytes())?;
        self.0.write_all(&access.to_le_bytes())
    }

    pub(crate) fn release(&mut self) -> io::Result<()> {
        self.0.write_all(&[RESUME])
    }
}

/// The isolated launcher supplies the bootstrap socket as fd 0. Restore null
/// stdin before handing control to the guest.
pub fn wait() -> io::Result<()> {
    if std::env::var_os(ENV).is_none() {
        return Ok(());
    }
    std::env::remove_var(ENV);
    let fd = unsafe { fcntl(0, 1030, 3) }; // F_DUPFD_CLOEXEC
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut socket = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let null = File::open("/dev/null")?;
    if unsafe { dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    receive(&mut socket)
}

fn receive(socket: &mut UnixStream) -> io::Result<()> {
    loop {
        let mut byte = 0;
        let mut io = IoVec {
            base: ptr::null_mut(),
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
        if byte == RESUME && descriptor.is_none() && message.control_len == 0 {
            return Ok(());
        }
        let Some(descriptor) = descriptor.filter(|_| {
            byte == OBJECT && control.length == CONTROL_LENGTH && message.flags & 8 == 0
            // MSG_CTRUNC
        }) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let (mut handle, mut access) = ([0; size_of::<usize>()], [0; 4]);
        socket.read_exact(&mut handle)?;
        socket.read_exact(&mut access)?;
        if !crate::storage::inherited_files::restore_isolated(
            usize::from_le_bytes(handle),
            u32::from_le_bytes(access),
            descriptor,
        ) {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_the_gate_does_not_release_the_child() {
        let (parent, mut child) = UnixStream::pair().unwrap();
        drop(parent);
        assert_eq!(
            receive(&mut child).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let (parent, mut child) = UnixStream::pair().unwrap();
        Gate(parent).release().unwrap();
        receive(&mut child).unwrap();
    }
}
