//! Per-thread COM error information shared by OLE Automation and WinRT.

use std::sync::atomic::{AtomicU32, Ordering};

const INVALID_ARG: i32 = 0x8007_0057u32 as i32;
const POINTER: i32 = 0x8000_4003u32 as i32;
const IERROR_INFO: u128 = 0x4600_0000_0000_00c0_0000_0000_1cf2_b120;
const IRESTRICTED_ERROR_INFO: u128 = 0x7eb6_fe93_dd16_bca7_427d_4c88_82ba_7092;

thread_local! {
    static ERROR_INFO: std::cell::RefCell<Option<ErrorInfo>> = const { std::cell::RefCell::new(None) };
}

struct ErrorInfo(usize);

impl ErrorInfo {
    unsafe fn invoke(object: usize, slot: usize, arg1: usize, arg2: usize) -> usize {
        let table = unsafe { (object as *const *const usize).read() };
        let method = unsafe { table.add(slot).read() };
        unsafe { crate::user32::call_guest_win64(method, object, arg1, arg2, 0) }
    }

    unsafe fn query(object: usize, iid: &u128, output: *mut usize) -> i32 {
        unsafe { Self::invoke(object, 0, iid as *const u128 as usize, output as usize) as i32 }
    }
}

impl Drop for ErrorInfo {
    fn drop(&mut self) {
        unsafe { Self::invoke(self.0, 2, 0, 0) };
    }
}

fn replace(info: Option<ErrorInfo>) {
    // Release outside the TLS borrow because Release can reenter COM.
    drop(ERROR_INFO.with(|current| current.replace(info)));
}

pub fn clear_thread_error_info() {
    replace(None);
}

// WinRT defaults to attaching error information to the COM channel.
static REPORTING_FLAGS: AtomicU32 = AtomicU32::new(0x4);

pub extern "win64" fn RoSetErrorReportingFlags(flags: u32) -> i32 {
    if flags & !0xf != 0 {
        return INVALID_ARG;
    }
    REPORTING_FLAGS.store(flags, Ordering::Relaxed);
    0
}

pub unsafe extern "win64" fn RoGetErrorReportingFlags(output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(REPORTING_FLAGS.load(Ordering::Relaxed)) };
    0
}

pub extern "win64" fn RoClearError() {
    clear_thread_error_info();
}

pub unsafe extern "win64" fn SetErrorInfo(reserved: u32, object: usize) -> i32 {
    if reserved != 0 {
        return INVALID_ARG;
    }
    let info = (object != 0).then(|| {
        unsafe { ErrorInfo::invoke(object, 1, 0, 0) };
        ErrorInfo(object)
    });
    replace(info);
    0
}

pub unsafe extern "win64" fn GetErrorInfo(reserved: u32, output: *mut usize) -> i32 {
    if reserved != 0 || output.is_null() {
        return INVALID_ARG;
    }
    let info = ERROR_INFO.with(|current| current.take());
    let object = info.map_or(0, |info| {
        let object = info.0;
        std::mem::forget(info);
        object
    });
    unsafe { output.write_unaligned(object) };
    i32::from(object == 0)
}

pub unsafe extern "win64" fn SetRestrictedErrorInfo(object: usize) -> i32 {
    if object == 0 {
        replace(None);
        return 0;
    }
    let mut classic = 0;
    let status = unsafe { ErrorInfo::query(object, &IERROR_INFO, &mut classic) };
    if status >= 0 && classic != 0 {
        replace(Some(ErrorInfo(classic)));
    }
    status
}

pub unsafe extern "win64" fn GetRestrictedErrorInfo(output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    let Some(info) = ERROR_INFO.with(|current| current.take()) else {
        return 1;
    };
    let status = unsafe { ErrorInfo::query(info.0, &IRESTRICTED_ERROR_INFO, output) };
    if status < 0 {
        unsafe { output.write_unaligned(0) };
        return 1;
    }
    0
}

const IUNKNOWN: u128 = 0x4600_0000_0000_00c0_0000_0000_0000_0000;

#[repr(C)]
struct OriginatedError {
    restricted: *const usize,
    classic: *const usize,
    refs: std::sync::atomic::AtomicU32,
    status: i32,
    description: Vec<u16>,
    context: ErrorContext,
}

#[derive(Default)]
struct ErrorContext {
    restricted: Vec<u16>,
    capability: Vec<u16>,
    reference: Vec<u16>,
    frames: std::sync::Mutex<Vec<usize>>,
}

impl OriginatedError {
    fn allocate(status: i32, description: Vec<u16>, context: ErrorContext) -> usize {
        Box::into_raw(Box::new(Self {
            restricted: RESTRICTED_TABLE.as_ptr(),
            classic: CLASSIC_TABLE.as_ptr(),
            refs: 1.into(),
            status,
            description,
            context,
        })) as usize
    }
}

unsafe fn query_originated(
    this: *mut OriginatedError,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if iid.is_null() {
        return POINTER;
    }
    let address = match unsafe { iid.read_unaligned() } {
        IUNKNOWN | IRESTRICTED_ERROR_INFO => this as usize,
        IERROR_INFO => (unsafe { &raw mut (*this).classic }) as usize,
        _ => return 0x8000_4002u32 as i32,
    };
    unsafe {
        restricted_add_ref(this);
        output.write_unaligned(address);
    }
    0
}

unsafe extern "win64" fn restricted_query(
    this: *mut OriginatedError,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    unsafe { query_originated(this, iid, output) }
}

unsafe extern "win64" fn restricted_add_ref(this: *mut OriginatedError) -> u32 {
    unsafe {
        (*this)
            .refs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }
}

unsafe extern "win64" fn restricted_release(this: *mut OriginatedError) -> u32 {
    let count = unsafe {
        (*this)
            .refs
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            - 1
    };
    if count == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    count
}

unsafe extern "win64" fn error_details(
    this: *const OriginatedError,
    description: *mut usize,
    status: *mut i32,
    restricted: *mut usize,
    capability: *mut usize,
) -> i32 {
    if !status.is_null() {
        unsafe { status.write_unaligned((*this).status) };
    }
    let error = unsafe { &*this };
    let fields = [
        (description, error.description.as_slice()),
        (restricted, error.context.restricted.as_slice()),
        (capability, error.context.capability.as_slice()),
    ];
    let mut result = 0;
    for (output, text) in fields {
        if !output.is_null() {
            let copied = unsafe { copy_error_text(text, output) };
            if copied < 0 {
                result = copied;
            }
        }
    }
    result
}

unsafe fn copy_error_text(text: &[u16], output: *mut usize) -> i32 {
    let bstr = if text.is_empty() {
        std::ptr::null_mut()
    } else {
        unsafe { super::automation::SysAllocStringLen(text.as_ptr(), text.len() as u32) }
    };
    unsafe { output.write_unaligned(bstr as usize) };
    if bstr.is_null() && !text.is_empty() {
        0x8007_000eu32 as i32
    } else {
        0
    }
}

unsafe extern "win64" fn empty_string(_this: usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    0
}

unsafe fn from_classic(this: *mut usize) -> *mut OriginatedError {
    unsafe {
        this.cast::<u8>()
            .sub(std::mem::offset_of!(OriginatedError, classic))
            .cast()
    }
}

unsafe extern "win64" fn classic_query(
    this: *mut usize,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    unsafe { query_originated(from_classic(this), iid, output) }
}

unsafe extern "win64" fn classic_add_ref(this: *mut usize) -> u32 {
    unsafe { restricted_add_ref(from_classic(this)) }
}

unsafe extern "win64" fn classic_description(this: *mut usize, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let error = unsafe { &*from_classic(this) };
    unsafe { copy_error_text(&error.description, output) }
}

unsafe extern "win64" fn classic_release(this: *mut usize) -> u32 {
    unsafe { restricted_release(from_classic(this)) }
}

unsafe extern "win64" fn empty_guid(_this: usize, output: *mut u128) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    0
}

unsafe extern "win64" fn empty_help_context(_this: usize, output: *mut u32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    0
}

unsafe extern "win64" fn error_reference(this: *const OriginatedError, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { copy_error_text(&(*this).context.reference, output) }
}

static RESTRICTED_TABLE: std::sync::LazyLock<[usize; 5]> = std::sync::LazyLock::new(|| {
    [
        restricted_query as *const () as usize,
        restricted_add_ref as *const () as usize,
        restricted_release as *const () as usize,
        error_details as *const () as usize,
        error_reference as *const () as usize,
    ]
});

static CLASSIC_TABLE: std::sync::LazyLock<[usize; 8]> = std::sync::LazyLock::new(|| {
    [
        classic_query as *const () as usize,
        classic_add_ref as *const () as usize,
        classic_release as *const () as usize,
        empty_guid as *const () as usize,
        empty_string as *const () as usize,
        classic_description as *const () as usize,
        empty_string as *const () as usize,
        empty_help_context as *const () as usize,
    ]
});

pub unsafe extern "win64" fn RoOriginateError(status: i32, message: usize) -> i32 {
    if status >= 0 {
        return 0;
    }
    let mut length = 0;
    let text = unsafe { super::WindowsGetStringRawBuffer(message, &mut length) };
    unsafe {
        RoOriginateErrorW(
            status,
            length,
            if message == 0 { std::ptr::null() } else { text },
        )
    }
}

pub unsafe fn originate_error_message(
    status: i32,
    max_chars: u32,
    message: *const u16,
) -> Vec<u16> {
    if message.is_null() {
        let code = status as u32;
        let system_code = if code >> 16 == 0x8007 {
            code & 0xffff
        } else {
            code
        };
        crate::resources::lookup_message_table(code)
            .or_else(|| crate::resources::lookup_message_table(system_code))
            .unwrap_or_else(|| "Unspecified error".to_owned())
            .trim_end()
            .encode_utf16()
            .take(512)
            .collect()
    } else {
        let limit = if max_chars == 0 {
            512
        } else {
            max_chars.min(512)
        };
        (0..limit as usize)
            .map(|index| unsafe { message.add(index).read_unaligned() })
            .take_while(|&unit| unit != 0)
            .collect()
    }
}

pub unsafe extern "win64" fn RoOriginateErrorW(
    status: i32,
    max_chars: u32,
    message: *const u16,
) -> i32 {
    if status >= 0 {
        return 0;
    }

    let mut text = unsafe { originate_error_message(status, max_chars, message) };
    if text.is_empty() {
        return 0;
    }

    let flags = REPORTING_FLAGS.load(Ordering::Relaxed);
    if flags & 2 != 0 || (flags & 1 == 0 && crate::kernel32::IsDebuggerPresent() != 0) {
        let length = text.len();
        text.push(0);
        let args = [status as u32 as usize, length, text.as_ptr() as usize];
        unsafe { crate::kernel32::RaiseException(0x4008_0201, 0, 3, args.as_ptr() as usize) };
        text.pop();
    }
    if flags & 0xc == 4 {
        let (mut apartment, mut qualifier) = (0, 0);
        if unsafe { super::CoGetApartmentType(&mut apartment, &mut qualifier) } >= 0 {
            let info = ErrorInfo(OriginatedError::allocate(
                status,
                text,
                ErrorContext::default(),
            ));
            unsafe { SetRestrictedErrorInfo(info.0) };
        }
    }
    1
}

unsafe fn read_error_details(current: usize) -> (i32, i32, [usize; 3]) {
    let mut stored_status = 0;
    let table = unsafe { (current as *const *const usize).read() };
    let details: unsafe extern "win64" fn(
        usize,
        *mut usize,
        *mut i32,
        *mut usize,
        *mut usize,
    ) -> i32 = unsafe { std::mem::transmute(table.add(3).read()) };
    let mut description = 0;
    let mut restricted = 0;
    let mut capability = 0;
    let hr = unsafe {
        details(
            current,
            &mut description,
            &mut stored_status,
            &mut restricted,
            &mut capability,
        )
    };
    (hr, stored_status, [description, restricted, capability])
}

unsafe fn reported_status(current: usize) -> Option<i32> {
    let (hr, status, fields) = unsafe { read_error_details(current) };
    for bstr in fields {
        unsafe { super::automation::SysFreeString(bstr as *mut u16) };
    }
    (hr >= 0).then_some(status)
}

unsafe fn inherited_context(current: usize) -> ErrorContext {
    let (hr, _, [description, restricted, capability]) = unsafe { read_error_details(current) };
    let table = unsafe { (current as *const *const usize).read() };
    let reference_method: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
        unsafe { std::mem::transmute(table.add(4).read()) };
    let mut reference = 0;
    let reference_hr = unsafe { reference_method(current, &mut reference) };
    let take_text = |value: usize, success: bool| {
        let bstr = value as *mut u16;
        let text = if success && !bstr.is_null() {
            let length = unsafe { super::automation::SysStringLen(bstr) };
            unsafe { std::slice::from_raw_parts(bstr, length as usize) }.to_vec()
        } else {
            Vec::new()
        };
        unsafe { super::automation::SysFreeString(bstr) };
        text
    };
    let description = take_text(description, hr >= 0);
    let restricted = take_text(restricted, hr >= 0);
    ErrorContext {
        restricted: if description.is_empty() {
            restricted
        } else {
            description
        },
        capability: take_text(capability, hr >= 0),
        reference: take_text(reference, reference_hr >= 0),
        frames: std::sync::Mutex::new(
            unsafe { originated_frames(current) }
                .map_or_else(Vec::new, |frames| frames.lock().unwrap().clone()),
        ),
    }
}

pub unsafe extern "win64" fn RoTransformError(old: i32, new: i32, message: usize) -> i32 {
    if old == new || (old >= 0 && new >= 0) {
        return 0;
    }
    let mut length = 0;
    let data = if message == 0 {
        std::ptr::null()
    } else {
        unsafe { super::WindowsGetStringRawBuffer(message, &mut length) }
    };
    unsafe { RoTransformErrorW(old, new, length, data) }
}

pub unsafe extern "win64" fn RoTransformErrorW(
    old: i32,
    new: i32,
    limit: u32,
    message: *const u16,
) -> i32 {
    if old == new || (old >= 0 && new >= 0) {
        return 0;
    }
    let mut text = unsafe { originate_error_message(new, limit, message) };
    if text.is_empty() {
        return 0;
    }
    let flags = REPORTING_FLAGS.load(Ordering::Relaxed);
    if flags & 2 != 0 || (flags & 1 == 0 && crate::kernel32::IsDebuggerPresent() != 0) {
        let length = text.len();
        text.push(0);
        let args = [
            old as u32 as usize,
            new as u32 as usize,
            length,
            text.as_ptr() as usize,
        ];
        unsafe { crate::kernel32::RaiseException(0x4008_0202, 0, 4, args.as_ptr() as usize) };
        text.pop();
    }
    let (mut apartment, mut qualifier) = (0, 0);
    if flags & 0xc != 4 || unsafe { super::CoGetApartmentType(&mut apartment, &mut qualifier) } < 0
    {
        return 1;
    }

    let mut previous = 0;
    if unsafe { RoGetMatchingRestrictedErrorInfo(old, &mut previous) } < 0 {
        return 0;
    }
    let context = if previous == 0 {
        ErrorContext::default()
    } else {
        let previous = ErrorInfo(previous);
        unsafe { inherited_context(previous.0) }
    };
    let info = ErrorInfo(OriginatedError::allocate(new, text, context));
    i32::from(unsafe { SetRestrictedErrorInfo(info.0) } >= 0)
}

unsafe fn originated_frames<'a>(error: usize) -> Option<&'a std::sync::Mutex<Vec<usize>>> {
    let table = unsafe { (error as *const *const usize).read() };
    (table == RESTRICTED_TABLE.as_ptr())
        .then(|| unsafe { &(*(error as *const OriginatedError)).context.frames })
}

#[unsafe(naked)]
pub unsafe extern "win64" fn RoCaptureErrorContext(_status: i32) -> i32 {
    std::arch::naked_asm!(
        "mov rdx, [rsp]",
        "mov r8, rbp",
        "mov r9, rsp",
        "jmp {capture}",
        capture = sym capture_error_context,
    );
}

unsafe extern "win64" fn capture_error_context(
    status: i32,
    caller: usize,
    mut frame: usize,
    stack: usize,
) -> i32 {
    let mut info = 0;
    let result = unsafe { RoGetMatchingRestrictedErrorInfo(status, &mut info) };
    if result != 0 || info == 0 {
        return result;
    }
    let info = ErrorInfo(info);
    if let Some(saved) = unsafe { originated_frames(info.0) } {
        let mut frames = vec![caller];
        #[cfg(target_os = "linux")]
        let bounds = mead_host::linux::GuestThreadEnvironment::stack_mapping(stack);
        #[cfg(windows)]
        let bounds = {
            let (limit, base): (usize, usize);
            unsafe {
                std::arch::asm!(
                    "mov {limit}, gs:[0x10]",
                    "mov {base}, gs:[0x08]",
                    limit = out(reg) limit,
                    base = out(reg) base,
                    options(readonly, nostack, preserves_flags),
                );
            }
            (limit..base).contains(&stack).then_some((limit, base))
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        let bounds: Option<(usize, usize)> = None;
        if let Some((limit, base)) = bounds {
            while frames.len() < 32
                && frame >= stack.max(limit)
                && frame & 7 == 0
                && frame.checked_add(16).is_some_and(|end| end <= base)
            {
                let [next, address] = unsafe { (frame as *const [usize; 2]).read() };
                if address == 0 {
                    break;
                }
                frames.push(address);
                if next <= frame {
                    break;
                }
                frame = next;
            }
        }
        *saved.lock().unwrap() = frames;
    }
    0
}

pub fn terminate_winrt_error(status: u32) -> ! {
    mead_rt::log!(format_args!(
        "RoFailFastWithErrorContext(HRESULT {status:#010x})"
    ));
    unsafe { crate::kernel32::RaiseFailFastException(std::ptr::null(), std::ptr::null(), 0) }
}

pub unsafe extern "win64" fn RoFailFastWithErrorContext(status: i32) -> ! {
    ERROR_INFO.with(|current| {
        if let Some(info) = current.borrow().as_ref() {
            let classic = info.0 as *mut usize;
            if unsafe { classic.cast::<*const usize>().read() } == CLASSIC_TABLE.as_ptr() {
                let error = unsafe { &*from_classic(classic) };
                if let Ok(frames) = error.context.frames.try_lock() {
                    if !frames.is_empty() {
                        mead_rt::log!(format_args!("WinRT fail-fast stack: {frames:016x?}"));
                    }
                }
            }
        }
    });
    // A fail-fast does not return or execute guest cleanup.
    terminate_winrt_error(status as u32)
}

pub unsafe extern "win64" fn RoReportUnhandledError(info: usize) -> i32 {
    if info == 0 {
        return POINTER;
    }
    let result = unsafe { SetRestrictedErrorInfo(info) };
    if result >= 0 {
        if let Some(status) = unsafe { reported_status(info) } {
            mead_rt::log!(format_args!(
                "Unhandled WinRT error (HRESULT {:#010x})",
                status as u32
            ));
            if let Some(frames) = unsafe { originated_frames(info) } {
                let frames = frames.lock().unwrap();
                if !frames.is_empty() {
                    mead_rt::log!(format_args!("WinRT error stack: {frames:016x?}"));
                }
            }
        }
    }
    result
}

pub unsafe extern "win64" fn RoGetMatchingRestrictedErrorInfo(
    status: i32,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    unsafe { output.write_unaligned(0) };
    if status >= 0 {
        return 1;
    }

    let mut current = 0;
    unsafe { GetRestrictedErrorInfo(&mut current) };
    let mut matching = None;
    if current != 0 {
        let info = ErrorInfo(current);
        if unsafe { reported_status(current) } == Some(status) {
            matching = Some(info);
        }
    }

    let info = matching.unwrap_or_else(|| {
        ErrorInfo(OriginatedError::allocate(
            status,
            Vec::new(),
            ErrorContext::default(),
        ))
    });
    let result = unsafe { SetRestrictedErrorInfo(info.0) };
    if result >= 0 {
        unsafe { output.write_unaligned(info.0) };
        std::mem::forget(info);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

    #[repr(C)]
    struct Mock {
        table: *const usize,
        refs: AtomicU32,
        restricted: bool,
    }

    unsafe extern "win64" fn query(this: &Mock, iid: *const u128, out: *mut usize) -> i32 {
        match unsafe { iid.read_unaligned() } {
            IERROR_INFO => {}
            IRESTRICTED_ERROR_INFO if this.restricted => {}
            _ => return 0x8000_4002u32 as i32,
        }
        add_ref(this);
        unsafe { out.write(this as *const Mock as usize) };
        0
    }

    extern "win64" fn add_ref(this: &Mock) -> u32 {
        this.refs.fetch_add(1, Relaxed) + 1
    }

    extern "win64" fn release(this: &Mock) -> u32 {
        this.refs.fetch_sub(1, Relaxed) - 1
    }

    #[test]
    fn classic_and_restricted_errors_share_consuming_thread_slot() {
        let table = [
            query as *const () as usize,
            add_ref as *const () as usize,
            release as *const () as usize,
        ];
        let classic = Mock {
            table: table.as_ptr(),
            refs: AtomicU32::new(1),
            restricted: false,
        };
        let restricted = Mock {
            table: table.as_ptr(),
            refs: AtomicU32::new(1),
            restricted: true,
        };
        let classic_ptr = &classic as *const Mock as usize;
        let restricted_ptr = &restricted as *const Mock as usize;
        unsafe {
            let mut out = usize::MAX;
            assert_eq!(SetErrorInfo(0, classic_ptr), 0);
            assert_eq!(classic.refs.load(Relaxed), 2);
            assert_eq!(GetRestrictedErrorInfo(&mut out), 1);
            assert_eq!(out, 0);
            assert_eq!(classic.refs.load(Relaxed), 1);
            assert_eq!(SetRestrictedErrorInfo(restricted_ptr), 0);
            std::thread::spawn(|| {
                let mut out = usize::MAX;
                assert_eq!(GetErrorInfo(0, &mut out), 1);
                assert_eq!(out, 0);
            })
            .join()
            .unwrap();
            assert_eq!(GetErrorInfo(0, &mut out), 0);
            assert_eq!(out, restricted_ptr);
            assert_eq!(release(&restricted), 1);
            assert_eq!(SetErrorInfo(0, restricted_ptr), 0);
            assert_eq!(GetRestrictedErrorInfo(&mut out), 0);
            assert_eq!(out, restricted_ptr);
            assert_eq!(release(&restricted), 1);
            assert_eq!(GetErrorInfo(0, &mut out), 1);
            assert_eq!(out, 0);
        }
    }
}

#[cfg(test)]
#[test]
fn matching_error_preserves_identity_and_replaces_different_status() {
    let access_denied = 0x8007_0005u32 as i32;
    let mut first = 0;
    let mut second = 0;
    unsafe {
        assert_eq!(
            RoGetMatchingRestrictedErrorInfo(access_denied, &mut first),
            0
        );
        assert_ne!(first, 0);
        assert_eq!(
            RoGetMatchingRestrictedErrorInfo(access_denied, &mut second),
            0
        );
        assert_eq!(second, first);
        drop(ErrorInfo(second));
        assert_eq!(RoGetMatchingRestrictedErrorInfo(0, &mut second), 1);
        assert_eq!(second, 0);
        assert_eq!(GetRestrictedErrorInfo(&mut second), 0);
        assert_eq!(second, first);
        drop(ErrorInfo(second));
        assert_eq!(RoReportUnhandledError(0), POINTER);
        assert_eq!(RoReportUnhandledError(first), 0);

        let invalid = 0x8007_0057u32 as i32;
        assert_eq!(RoGetMatchingRestrictedErrorInfo(invalid, &mut second), 0);
        assert_ne!(second, first);
        let mut status = 0;
        assert_eq!(
            error_details(
                second as *const OriginatedError,
                std::ptr::null_mut(),
                &mut status,
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        assert_eq!(status, invalid);
        drop(ErrorInfo(first));
        drop(ErrorInfo(second));
        RoClearError();
        assert_eq!(GetRestrictedErrorInfo(&mut second), 1);
        assert_eq!(second, 0);
        RoClearError();
    }
}

#[cfg(test)]
#[test]
fn originates_bounded_messages_only_when_reporting_flags_allow_it() {
    let denied = 0x8007_0005u32 as i32;
    let text = [b'A' as u16, b'B' as u16, b'C' as u16, 0];
    assert!(super::CoInitializeEx(std::ptr::null_mut(), 2) >= 0);
    assert_eq!(RoSetErrorReportingFlags(4), 0);
    unsafe {
        assert_eq!(RoOriginateErrorW(0, 0, text.as_ptr()), 0);
        assert_eq!(RoOriginateErrorW(denied, 2, text.as_ptr()), 1);
        let mut error = 0;
        assert_eq!(GetRestrictedErrorInfo(&mut error), 0);
        let mut description = 0;
        let mut status = 0;
        assert_eq!(
            error_details(
                error as *const OriginatedError,
                &mut description,
                &mut status,
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        assert_eq!(status, denied);
        let bstr = description as *mut u16;
        assert_eq!(super::automation::SysStringLen(bstr), 2);
        assert_eq!(std::slice::from_raw_parts(bstr, 2), &text[..2]);
        super::automation::SysFreeString(bstr);
        drop(ErrorInfo(error));

        assert_eq!(RoOriginateErrorW(denied, 2, text.as_ptr()), 1);
        let invalid = 0x8007_0057u32 as i32;
        assert_eq!(RoTransformErrorW(denied, denied, 0, text.as_ptr()), 0);
        assert_eq!(RoCaptureErrorContext(denied), 0);
        assert_eq!(RoTransformErrorW(denied, invalid, 3, text.as_ptr()), 1);
        assert_eq!(GetRestrictedErrorInfo(&mut error), 0);
        let frames = originated_frames(error).unwrap().lock().unwrap();
        assert_ne!(frames[0], 0);
        drop(frames);
        let (hr, status, [description, restricted, capability]) = read_error_details(error);
        assert_eq!((hr, status, capability), (0, invalid, 0));
        assert_ne!(description, 0);
        assert_ne!(restricted, 0);
        assert_eq!(
            std::slice::from_raw_parts(description as *const u16, 3),
            &text[..3]
        );
        assert_eq!(
            std::slice::from_raw_parts(restricted as *const u16, 2),
            &text[..2]
        );
        super::automation::SysFreeString(description as *mut u16);
        super::automation::SysFreeString(restricted as *mut u16);
        drop(ErrorInfo(error));

        assert_eq!(RoSetErrorReportingFlags(12), 0);
        assert_eq!(RoOriginateErrorW(denied, 0, std::ptr::null()), 1);
        assert_eq!(GetRestrictedErrorInfo(&mut error), 1);
        assert_eq!(error, 0);
    }
    assert_eq!(RoSetErrorReportingFlags(4), 0);
    super::CoUninitialize();
}

#[cfg(target_os = "linux")]
#[test]
fn fail_fast_terminates_with_default_or_supplied_exception_code() {
    const CHILD: &str = "MEAD_TEST_WINRT_FAILFAST_CHILD";
    match std::env::var(CHILD).as_deref() {
        Ok("default") => unsafe { RoFailFastWithErrorContext(0) },
        Ok("record") => {
            let code = 0xe042_004du32;
            unsafe {
                crate::kernel32::RaiseFailFastException(
                    (&raw const code).cast(),
                    std::ptr::null(),
                    0,
                )
            };
        }
        _ => {}
    }
    for (mode, expected) in [("default", 2), ("record", 0x4d)] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ole::error_info::fail_fast_terminates_with_default_or_supplied_exception_code",
                "--nocapture",
            ])
            .env(CHILD, mode)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "mode {mode}");
    }
}
