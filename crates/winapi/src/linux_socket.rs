//! Shared Linux socket message ABI for vectored I/O and descriptor transfer.
use std::ffi::c_void;

#[repr(C)]
pub(crate) struct IoVec {
    pub base: usize,
    pub length: usize,
}

#[repr(C)]
pub(crate) struct MsgHdr {
    pub name: *mut c_void,
    pub name_len: u32,
    pub io: *const IoVec,
    pub io_count: usize,
    pub control: *mut c_void,
    pub control_len: usize,
    pub flags: i32,
}

unsafe extern "C" {
    pub(crate) fn sendmsg(fd: i32, message: *const MsgHdr, flags: i32) -> isize;
    pub(crate) fn recvmsg(fd: i32, message: *mut MsgHdr, flags: i32) -> isize;
}
