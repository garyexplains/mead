//! SSPI dispatch table and package discovery for Linux guests.
mod credentials;
mod packages;
pub(crate) use credentials::handshake::records::QueryContextAttributes as QueryContextAttributesA;
pub(crate) use credentials::handshake::records::QueryContextAttributes as QueryContextAttributesW;
pub(crate) use credentials::handshake::records::{DecryptMessage, EncryptMessage};
pub(crate) use credentials::handshake::{
    ApplyControlToken, DeleteSecurityContext, SetContextAttributesA,
};
use credentials::handshake::{Buffers, free_buffer, initialize};

const OK: i32 = 0;
const INVALID_HANDLE: i32 = 0x8009_0301u32 as i32;
const UNSUPPORTED: i32 = 0x8009_0302u32 as i32;
const PACKAGE_NOT_FOUND: i32 = 0x8009_0305u32 as i32;
const INVALID_PARAMETER: i32 = 0x8009_035du32 as i32;

#[repr(C)]
pub struct SecurityFunctionTable {
    version: u32,
    functions: [*const (); 27],
}

unsafe impl Sync for SecurityFunctionTable {}

pub unsafe extern "win64" fn EnumerateSecurityPackagesW(
    count: *mut u32,
    packages: *mut usize,
) -> i32 {
    unsafe { packages::enumerate(count, packages, true) }
}
pub unsafe extern "win64" fn EnumerateSecurityPackagesA(
    count: *mut u32,
    packages: *mut usize,
) -> i32 {
    unsafe { packages::enumerate(count, packages, false) }
}
pub unsafe extern "win64" fn QuerySecurityPackageInfoW(
    name: *const u16,
    package: *mut usize,
) -> i32 {
    let name = unsafe { mead_rt::wide_to_string(name) };
    unsafe { packages::query(name.as_deref(), package, true) }
}
pub unsafe extern "win64" fn QuerySecurityPackageInfoA(
    name: *const u8,
    package: *mut usize,
) -> i32 {
    let name = (!name.is_null())
        .then(|| unsafe { std::ffi::CStr::from_ptr(name.cast()) }.to_string_lossy());
    unsafe { packages::query(name.as_deref(), package, false) }
}

pub unsafe extern "win64" fn AcquireCredentialsHandleW(
    _principal: *const u16,
    package: *const u16,
    usage: u32,
    _logon_id: usize,
    data: usize,
    _get_key: usize,
    _argument: usize,
    credential: *mut [usize; 2],
    expiration: *mut u64,
) -> i32 {
    let package = unsafe { mead_rt::wide_to_string(package) };
    unsafe { acquire_credentials(package.as_deref(), usage, data, credential, expiration) }
}

pub unsafe extern "win64" fn AcquireCredentialsHandleA(
    _principal: *const u8,
    package: *const u8,
    usage: u32,
    _logon_id: usize,
    data: usize,
    _get_key: usize,
    _argument: usize,
    credential: *mut [usize; 2],
    expiration: *mut u64,
) -> i32 {
    let package = (!package.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(package.cast()) });
    let package = package.map(|package| package.to_string_lossy());
    unsafe { acquire_credentials(package.as_deref(), usage, data, credential, expiration) }
}

unsafe fn acquire_credentials(
    package: Option<&str>,
    usage: u32,
    data: usize,
    credential: *mut [usize; 2],
    expiration: *mut u64,
) -> i32 {
    if credential.is_null() {
        return INVALID_PARAMETER;
    }
    unsafe { credential.write_unaligned([0; 2]) };
    if !expiration.is_null() {
        unsafe { expiration.write_unaligned(0) };
    }
    let Some(package) = package else {
        return INVALID_PARAMETER;
    };
    if !packages::is_schannel(package) {
        return PACKAGE_NOT_FOUND;
    }
    if !matches!(usage, 1 | 2) {
        return UNSUPPORTED;
    }
    match unsafe { credentials::acquire(data, usage == 1) } {
        Ok(handle) => {
            unsafe { credential.write_unaligned(handle) };
            OK
        }
        Err(error) => error,
    }
}

pub unsafe extern "win64" fn FreeCredentialsHandle(handle: *mut [usize; 2]) -> i32 {
    if handle.is_null() {
        return INVALID_HANDLE;
    }
    let status = credentials::free(unsafe { handle.read_unaligned() });
    if status == OK {
        unsafe { handle.write_unaligned([0; 2]) };
    }
    status
}

pub unsafe extern "win64" fn InitializeSecurityContextA(
    credential: *const [usize; 2],
    existing: *const [usize; 2],
    target: *const u8,
    flags: u32,
    _: u32,
    _: u32,
    input: *mut Buffers,
    _: u32,
    output_handle: *mut [usize; 2],
    output: *mut Buffers,
    attributes: *mut u32,
    expiry: *mut u64,
) -> i32 {
    let target = (!target.is_null())
        .then(|| unsafe { std::ffi::CStr::from_ptr(target.cast()) }.to_string_lossy());
    unsafe {
        initialize(
            credential,
            existing,
            target.as_deref(),
            false,
            flags,
            input,
            output_handle,
            output,
            attributes,
            expiry,
        )
    }
}

pub unsafe extern "win64" fn InitializeSecurityContextW(
    credential: *const [usize; 2],
    existing: *const [usize; 2],
    target: *const u16,
    flags: u32,
    _: u32,
    _: u32,
    input: *mut Buffers,
    _: u32,
    output_handle: *mut [usize; 2],
    output: *mut Buffers,
    attributes: *mut u32,
    expiry: *mut u64,
) -> i32 {
    let target = unsafe { mead_rt::wide_to_string(target) };
    unsafe {
        initialize(
            credential,
            existing,
            target.as_deref(),
            false,
            flags,
            input,
            output_handle,
            output,
            attributes,
            expiry,
        )
    }
}

pub unsafe extern "win64" fn AcceptSecurityContext(
    credential: *const [usize; 2],
    existing: *const [usize; 2],
    input: *mut Buffers,
    flags: u32,
    _: u32,
    output_handle: *mut [usize; 2],
    output: *mut Buffers,
    attributes: *mut u32,
    expiry: *mut u64,
) -> i32 {
    if flags & 2 != 0 {
        // ASC_REQ_MUTUAL_AUTH
        return UNSUPPORTED;
    }
    unsafe {
        initialize(
            credential,
            existing,
            None,
            true,
            flags,
            input,
            output_handle,
            output,
            attributes,
            expiry,
        )
    }
}

pub extern "win64" fn FreeContextBuffer(buffer: usize) -> i32 {
    if buffer == 0 || free_buffer(buffer) || packages::free(buffer) {
        OK
    } else {
        INVALID_HANDLE
    }
}

extern "win64" fn invalid_handle() -> i32 {
    INVALID_HANDLE
}
extern "win64" fn unsupported() -> i32 {
    UNSUPPORTED
}

static TABLE: SecurityFunctionTable = SecurityFunctionTable {
    version: 1,
    functions: [
        EnumerateSecurityPackagesW as _, // EnumerateSecurityPackages
        invalid_handle as _,             // QueryCredentialsAttributes
        AcquireCredentialsHandleW as _,
        FreeCredentialsHandle as _,
        std::ptr::null(), // Reserved2
        InitializeSecurityContextW as _,
        AcceptSecurityContext as _,
        invalid_handle as _, // CompleteAuthToken
        DeleteSecurityContext as _,
        ApplyControlToken as _,
        QueryContextAttributesW as _,
        invalid_handle as _, // ImpersonateSecurityContext
        invalid_handle as _, // RevertSecurityContext
        invalid_handle as _, // MakeSignature
        invalid_handle as _, // VerifySignature
        FreeContextBuffer as _,
        QuerySecurityPackageInfoW as _,
        std::ptr::null(),    // Reserved3
        std::ptr::null(),    // Reserved4
        invalid_handle as _, // ExportSecurityContext
        unsupported as _,    // ImportSecurityContext
        invalid_handle as _, // AddCredentials
        std::ptr::null(),    // Reserved8
        invalid_handle as _, // QuerySecurityContextToken
        EncryptMessage as _,
        DecryptMessage as _,
        SetContextAttributesA as _,
    ],
};

pub extern "win64" fn InitSecurityInterfaceW() -> *const SecurityFunctionTable {
    &TABLE
}

#[test]
fn sspi_table_reports_unavailable_packages_and_clears_outputs() {
    unsafe {
        let table = &*InitSecurityInterfaceW();
        let enumerate: unsafe extern "win64" fn(*mut u32, *mut usize) -> i32 =
            std::mem::transmute(table.functions[0]);
        let query: unsafe extern "win64" fn(*const u16, *mut usize) -> i32 =
            std::mem::transmute(table.functions[16]);
        let (mut count, mut package) = (1, 1);
        assert_eq!(enumerate(&mut count, &mut package), OK);
        if credentials::host_tls_available() {
            assert_eq!(count, 2);
            assert_ne!(package, 0);
            assert_eq!(FreeContextBuffer(package), OK);
        } else {
            assert_eq!((count, package), (0, 0));
        }
        package = 1;
        assert_eq!(
            query([b'X' as u16, 0].as_ptr(), &mut package),
            PACKAGE_NOT_FOUND
        );
        assert_eq!(package, 0);
        assert!(table.functions[4].is_null());
        assert_eq!(std::mem::offset_of!(SecurityFunctionTable, functions), 8);
    }
}

#[test]
fn ansi_credentials_clear_outputs_for_unavailable_packages() {
    let mut credential = [1; 2];
    let mut expiration = 1;
    assert_eq!(
        unsafe {
            AcquireCredentialsHandleA(
                std::ptr::null(),
                c"Unknown Security Package".as_ptr().cast(),
                2,
                0,
                0,
                0,
                0,
                &mut credential,
                &mut expiration,
            )
        },
        PACKAGE_NOT_FOUND
    );
    assert_eq!(credential, [0; 2]);
    assert_eq!(expiration, 0);
    assert_eq!(FreeContextBuffer(0), OK);
}

#[test]
fn schannel_credentials_accept_tls12_and_release_handle() {
    let mut policy = [0u32; 20];
    policy[0] = 4; // SCHANNEL_CRED_VERSION
    policy[14] = 0x800; // SP_PROT_TLS1_2_CLIENT
    let mut credential = [0; 2];
    unsafe {
        let status = AcquireCredentialsHandleA(
            std::ptr::null(),
            c"Microsoft Unified Security Protocol Provider"
                .as_ptr()
                .cast(),
            2,
            0,
            policy.as_ptr() as usize,
            0,
            0,
            &mut credential,
            std::ptr::null_mut(),
        );
        if status == UNSUPPORTED && !credentials::host_tls_available() {
            return;
        }
        assert_eq!(status, OK);
        assert_ne!(credential, [0; 2]);
        assert_eq!(FreeCredentialsHandle(&mut credential), OK);
        assert_eq!(credential, [0; 2]);
        assert_eq!(FreeCredentialsHandle(&mut credential), INVALID_HANDLE);
    }
}
