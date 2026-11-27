//! Network management buffer allocation for guest callers.

pub unsafe extern "win64" fn NetApiBufferAllocate(size: u32, output: *mut usize) -> u32 {
    if output.is_null() {
        return 87;
    }
    let address = crate::kernel32::GlobalAlloc(0, size.max(1) as usize);
    unsafe { output.write_unaligned(address) };
    if address == 0 { 8 } else { 0 }
}

pub extern "win64" fn NetApiBufferFree(buffer: usize) -> u32 {
    if buffer == 0 {
        return 0;
    }
    if crate::kernel32::heap_block_size(buffer).is_none() {
        return 87;
    }
    crate::kernel32::GlobalFree(buffer);
    0
}

pub unsafe extern "win64" fn NetApiBufferSize(buffer: usize, output: *mut u32) -> u32 {
    if output.is_null() {
        return 87;
    }
    let Some(size) =
        crate::kernel32::heap_block_size(buffer).and_then(|size| u32::try_from(size).ok())
    else {
        return 87;
    };
    unsafe { output.write_unaligned(size) };
    0
}

#[test]
fn netapi_buffers_report_size_and_reject_double_free() {
    let mut buffer = 0;
    let mut size = 0;
    assert_eq!(unsafe { NetApiBufferAllocate(47, &mut buffer) }, 0);
    assert_ne!(buffer, 0);
    assert_eq!(unsafe { NetApiBufferSize(buffer, &mut size) }, 0);
    assert_eq!(size, 47);
    assert_eq!(NetApiBufferFree(buffer), 0);
    assert_eq!(NetApiBufferFree(buffer), 87);
    assert_eq!(NetApiBufferFree(0), 0);
}

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::OnceLock;

type SmbHandle = *mut c_void;
type SmbOpen = unsafe extern "C" fn(SmbHandle, *const c_char) -> SmbHandle;
type SmbClose = unsafe extern "C" fn(SmbHandle, SmbHandle) -> i32;
type SmbRead = unsafe extern "C" fn(SmbHandle, SmbHandle) -> *const SmbEntry;

#[repr(C)]
struct SmbEntry {
    kind: u32,
    length: u32,
    comment_length: u32,
    comment: *const c_char,
    name_length: u32,
    name: [c_char; 1],
}

unsafe extern "C" fn anonymous(
    _context: SmbHandle,
    _server: *const c_char,
    _share: *const c_char,
    _domain: *mut c_char,
    _domain_length: i32,
    user: *mut c_char,
    user_length: i32,
    password: *mut c_char,
    password_length: i32,
) {
    if user_length > 0 && !user.is_null() {
        unsafe { user.write(0) };
    }
    if password_length > 0 && !password.is_null() {
        unsafe { password.write(0) };
    }
}

struct SmbClient {
    new_context: unsafe extern "C" fn() -> SmbHandle,
    init_context: unsafe extern "C" fn(SmbHandle) -> SmbHandle,
    free_context: unsafe extern "C" fn(SmbHandle, i32) -> i32,
    set_auth: unsafe extern "C" fn(SmbHandle, typeof_auth::Callback),
    timeout: unsafe extern "C" fn(SmbHandle, i32),
    open: unsafe extern "C" fn(SmbHandle) -> SmbOpen,
    close: unsafe extern "C" fn(SmbHandle) -> SmbClose,
    read: unsafe extern "C" fn(SmbHandle) -> SmbRead,
}

mod typeof_auth {
    use super::{SmbHandle, c_char};
    pub(super) type Callback = unsafe extern "C" fn(
        SmbHandle,
        *const c_char,
        *const c_char,
        *mut c_char,
        i32,
        *mut c_char,
        i32,
        *mut c_char,
        i32,
    );
}

impl SmbClient {
    fn get() -> Option<&'static Self> {
        static CLIENT: OnceLock<Option<SmbClient>> = OnceLock::new();
        CLIENT
            .get_or_init(|| {
                let lib = mead_host::linux_x11::HostLibrary::load("libsmbclient.so.0")?;
                unsafe {
                    Some(Self {
                        new_context: std::mem::transmute(lib.symbol("smbc_new_context")?),
                        init_context: std::mem::transmute(lib.symbol("smbc_init_context")?),
                        free_context: std::mem::transmute(lib.symbol("smbc_free_context")?),
                        set_auth: std::mem::transmute(
                            lib.symbol("smbc_setFunctionAuthDataWithContext")?,
                        ),
                        timeout: std::mem::transmute(lib.symbol("smbc_setTimeout")?),
                        open: std::mem::transmute(lib.symbol("smbc_getFunctionOpendir")?),
                        close: std::mem::transmute(lib.symbol("smbc_getFunctionClosedir")?),
                        read: std::mem::transmute(lib.symbol("smbc_getFunctionReaddir")?),
                    })
                }
            })
            .as_ref()
    }
}

struct Context<'a>(&'a SmbClient, SmbHandle);
impl Drop for Context<'_> {
    fn drop(&mut self) {
        unsafe { (self.0.free_context)(self.1, 1) };
    }
}

struct Share {
    name: Vec<u16>,
    comment: Vec<u16>,
    kind: u32,
}

fn server_url(server: &str) -> Option<CString> {
    let name = server.strip_prefix(r"\\").unwrap_or(server);
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return None;
    }
    CString::new(format!("smb://{name}/")).ok()
}

fn smb_error() -> u32 {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => 5,
        Some(libc::ENOMEM) => 8,
        Some(libc::ETIMEDOUT) => 1460,
        _ => 53,
    }
}

fn shares(server: &CStr) -> Result<Vec<Share>, u32> {
    let client = SmbClient::get().ok_or(50u32)?;
    let context = unsafe { (client.new_context)() };
    if context.is_null() {
        return Err(8);
    }
    let _context = Context(client, context);
    unsafe {
        (client.set_auth)(context, anonymous);
        (client.timeout)(context, 3000);
        if (client.init_context)(context).is_null() {
            return Err(smb_error());
        }
        let directory = (client.open)(context)(context, server.as_ptr());
        if directory.is_null() {
            return Err(smb_error());
        }
        let read = (client.read)(context);
        let mut shares = Vec::new();
        let status = loop {
            libc::__errno_location().write(0);
            let entry = read(context, directory);
            if entry.is_null() {
                break if libc::__errno_location().read() == 0 {
                    Ok(())
                } else {
                    Err(smb_error())
                };
            }
            let entry = &*entry;
            let kind = match entry.kind {
                3..=6 => entry.kind - 3,
                _ => continue,
            };
            let name = CStr::from_ptr(entry.name.as_ptr()).to_string_lossy();
            let comment = if entry.comment.is_null() {
                std::borrow::Cow::Borrowed("")
            } else {
                CStr::from_ptr(entry.comment).to_string_lossy()
            };
            shares.push(Share {
                name: name.encode_utf16().chain([0]).collect(),
                comment: comment.encode_utf16().chain([0]).collect(),
                kind,
            });
        };
        (client.close)(context)(context, directory);
        status?;
        shares.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(shares)
    }
}

fn pack_shares(shares: &[Share], level: u32, preferred: u32) -> Result<(usize, usize), u32> {
    let stride = if level == 0 { 8 } else { 24 };
    let mut bytes = 0usize;
    let count = shares
        .iter()
        .take_while(|share| {
            let strings = share.name.len() + if level == 0 { 0 } else { share.comment.len() };
            let Some(next) = bytes.checked_add(stride + strings * 2) else {
                return false;
            };
            if next > preferred as usize {
                return false;
            }
            bytes = next;
            true
        })
        .count();
    if count == 0 {
        return Ok((0, 0));
    }
    let mut allocation = 0;
    let status = unsafe { NetApiBufferAllocate(bytes as u32, &mut allocation) };
    if status != 0 {
        return Err(status);
    }
    let mut strings = unsafe { (allocation as *mut u8).add(count * stride).cast::<u16>() };
    for (index, share) in shares[..count].iter().enumerate() {
        let entry = unsafe { (allocation as *mut u8).add(index * stride) };
        unsafe {
            entry.cast::<usize>().write(strings as usize);
            strings.copy_from_nonoverlapping(share.name.as_ptr(), share.name.len());
            strings = strings.add(share.name.len());
            if level == 1 {
                entry.add(8).cast::<u32>().write(share.kind);
                entry.add(12).cast::<u32>().write(0);
                entry.add(16).cast::<usize>().write(strings as usize);
                strings.copy_from_nonoverlapping(share.comment.as_ptr(), share.comment.len());
                strings = strings.add(share.comment.len());
            }
        }
    }
    Ok((allocation, count))
}

pub unsafe extern "win64" fn NetShareEnum(
    server: *const u16,
    level: u32,
    output: *mut usize,
    preferred: u32,
    read: *mut u32,
    total: *mut u32,
    resume: *mut u32,
) -> u32 {
    if output.is_null() || read.is_null() || total.is_null() {
        return 87;
    }
    unsafe {
        output.write_unaligned(0);
        read.write_unaligned(0);
        total.write_unaligned(0);
    }
    if !matches!(level, 0 | 1) {
        return 124;
    }
    let name = if server.is_null() {
        "localhost".to_owned()
    } else {
        let Some(server) = (unsafe { mead_rt::wide_to_string(server) }) else {
            return 87;
        };
        server
    };
    let Some(url) = server_url(&name) else {
        return 123;
    };
    let shares = match shares(&url) {
        Ok(shares) => shares,
        Err(error) => return error,
    };
    let start = if resume.is_null() {
        0
    } else {
        (unsafe { resume.read_unaligned() }) as usize
    };
    let Some(remaining) = shares.get(start..) else {
        return 87;
    };
    let (buffer, count) = match pack_shares(remaining, level, preferred) {
        Ok(result) => result,
        Err(error) => return error,
    };
    let more = count < remaining.len();
    unsafe {
        output.write_unaligned(buffer);
        read.write_unaligned(count as u32);
        total.write_unaligned(shares.len() as u32);
        if !resume.is_null() {
            resume.write_unaligned(if more { (start + count) as u32 } else { 0 });
        }
    }
    if more { 234 } else { 0 }
}

#[test]
fn share_packing_obeys_preferred_size_and_guest_pointer_layout() {
    let share = || Share {
        name: vec![65, 0],
        comment: vec![66, 0],
        kind: 3,
    };
    let shares = [share(), share()];
    assert_eq!(pack_shares(&shares, 1, 31), Ok((0, 0)));
    let (buffer, count) = pack_shares(&shares, 1, 32).unwrap();
    assert_eq!(count, 1);
    unsafe {
        let entry = buffer as *const usize;
        assert_eq!(*(entry.read() as *const u16), 65);
        assert_eq!(entry.add(1).cast::<u32>().read(), 3);
        assert_eq!(*(entry.add(2).read() as *const u16), 66);
    }
    assert_eq!(NetApiBufferFree(buffer), 0);
    let (buffer, count) = pack_shares(&shares, 0, 24).unwrap();
    assert_eq!(count, 2);
    unsafe {
        let entries = buffer as *const usize;
        assert_eq!(*(entries.read() as *const u16), 65);
        assert_eq!(*(entries.add(1).read() as *const u16), 65);
    }
    assert_eq!(NetApiBufferFree(buffer), 0);
    assert!(server_url(r"\\server\share").is_none());
    assert_eq!(
        server_url(r"\\server").unwrap().to_bytes(),
        b"smb://server/"
    );
}
