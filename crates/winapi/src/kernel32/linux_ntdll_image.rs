//! In-memory PE module for the Rust ntdll exports exposed to x64 guests.
use mead_host::linux::ExecutableMapping;
use std::sync::{Mutex, OnceLock};

const TEXT: usize = 0x1000;
const EXPORT: usize = 0x4000;
const SIZE: usize = 0x7000;
const SLOT: usize = 32;
const SHARED_DATA: u64 = 0x7ffe_0000;
const PREFERRED_BASE: u64 = 0x0000_7ff8_1000_0000;

const EXPORT_NAMES: &[&str] = &[
    "DbgBreakPoint",
    "DbgUserBreakPoint",
    "NtCancelSynchronousIoFile",
    "NtDelayExecution",
    "NtClearEvent",
    "NtClose",
    "NtCreateMutant",
    "NtCreateNamedPipeFile",
    "NtDeviceIoControlFile",
    "NtFlushBuffersFile",
    "NtFlushBuffersFileEx",
    "NtFsControlFile",
    "NtMapViewOfSection",
    "NtOpenFile",
    "NtOpenMutant",
    "NtOpenProcess",
    "NtOpenProcessToken",
    "NtOpenProcessTokenEx",
    "NtOpenThread",
    "NtOpenThreadToken",
    "NtOpenThreadTokenEx",
    "NtQueryDirectoryFile",
    "NtQueryDirectoryFileEx",
    "NtCreateEvent",
    "NtOpenEvent",
    "NtQueryEvent",
    "NtQueryInformationFile",
    "NtQueryInformationProcess",
    "NtQueryInformationToken",
    "NtQueryObject",
    "NtQuerySection",
    "NtCreateSemaphore",
    "NtOpenSemaphore",
    "NtQuerySemaphore",
    "NtQueryPerformanceCounter",
    "NtQuerySystemInformation",
    "NtQuerySystemInformationEx",
    "NtQuerySystemTime",
    "NtQueryVolumeInformationFile",
    "NtReadFile",
    "NtReleaseMutant",
    "NtReleaseSemaphore",
    "NtResetEvent",
    "NtSetEvent",
    "NtSetEventBoostPriority",
    "NtSetInformationFile",
    "NtSetInformationProcess",
    "NtSetInformationThread",
    "NtSignalAndWaitForSingleObject",
    "NtUnmapViewOfSection",
    "NtWaitForMultipleObjects",
    "NtWaitForSingleObject",
    "NtWriteFile",
    "NtYieldExecution",
    "RtlAcquireSRWLockExclusive",
    "RtlAcquireSRWLockShared",
    "RtlCreateSecurityDescriptor",
    "RtlLengthSecurityDescriptor",
    "RtlValidSecurityDescriptor",
    "RtlGetOwnerSecurityDescriptor",
    "RtlGetGroupSecurityDescriptor",
    "RtlGetSaclSecurityDescriptor",
    "RtlGetDaclSecurityDescriptor",
    "RtlSetOwnerSecurityDescriptor",
    "RtlSetGroupSecurityDescriptor",
    "RtlSetSaclSecurityDescriptor",
    "RtlSetDaclSecurityDescriptor",
    "RtlGetControlSecurityDescriptor",
    "RtlSetControlSecurityDescriptor",
    "RtlValidRelativeSecurityDescriptor",
    "RtlSelfRelativeToAbsoluteSD",
    "RtlCopySecurityDescriptor",
    "RtlMakeSelfRelativeSD",
    "RtlAbsoluteToSelfRelativeSD",
    "RtlSetInformationAcl",
    "RtlMapGenericMask",
    "RtlAreAllAccessesGranted",
    "RtlAreAnyAccessesGranted",
    "RtlQueryInformationAcl",
    "RtlCreateAcl",
    "RtlValidAcl",
    "RtlFirstFreeAce",
    "RtlAddAccessAllowedAce",
    "RtlAddAccessAllowedAceEx",
    "RtlAddAccessDeniedAce",
    "RtlAddAccessDeniedAceEx",
    "RtlAddAccessAllowedObjectAce",
    "RtlAddAccessDeniedObjectAce",
    "RtlAddAuditAccessObjectAce",
    "RtlAddAuditAccessAce",
    "RtlAddAuditAccessAceEx",
    "RtlAddAce",
    "RtlDeleteAce",
    "RtlGetAce",
    "RtlConvertSidToUnicodeString",
    "RtlAllocateAndInitializeSid",
    "RtlFreeSid",
    "RtlLengthRequiredSid",
    "RtlLengthSid",
    "RtlValidSid",
    "RtlEqualSid",
    "RtlEqualPrefixSid",
    "RtlCopySid",
    "RtlInitializeSid",
    "RtlIdentifierAuthoritySid",
    "RtlSubAuthorityCountSid",
    "RtlSubAuthoritySid",
    "RtlCopyLuid",
    "RtlEqualLuid",
    "RtlCopyLuidAndAttributesArray",
    "RtlUniform",
    "RtlComputeCrc32",
    "RtlCompareMemory",
    "RtlCompareMemoryUlong",
    "RtlCopyMemory",
    "RtlCopyMemoryNonTemporal",
    "RtlValidateUnicodeString",
    "RtlFindCharInUnicodeString",
    "RtlHashUnicodeString",
    "RtlUpcaseUnicodeString",
    "RtlDowncaseUnicodeString",
    "RtlUpcaseUnicodeChar",
    "RtlDowncaseUnicodeChar",
    "RtlCompareUnicodeStrings",
    "RtlCompareUnicodeString",
    "RtlEqualComputerName",
    "RtlEqualDomainName",
    "RtlAnsiCharToUnicodeChar",
    "RtlIsTextUnicode",
    "RtlEqualUnicodeString",
    "RtlPrefixUnicodeString",
    "RtlCreateUnicodeStringFromAsciiz",
    "RtlDeleteCriticalSection",
    "RtlDosPathNameToNtPathName_U",
    "RtlDosPathNameToRelativeNtPathName_U_WithStatus",
    "RtlEnterCriticalSection",
    "RtlFillMemory",
    "RtlFillMemoryUlong",
    "RtlInitializeBitMap",
    "RtlSetBits",
    "RtlClearBits",
    "RtlAreBitsSet",
    "RtlAreBitsClear",
    "RtlSetAllBits",
    "RtlClearAllBits",
    "RtlNumberOfSetBits",
    "RtlFindLastBackwardRunClear",
    "RtlFindLastBackwardRunSet",
    "RtlFindClearRuns",
    "RtlFindSetRuns",
    "RtlFindNextForwardRunClear",
    "RtlFindNextForwardRunSet",
    "RtlFindLongestRunClear",
    "RtlFindLongestRunSet",
    "RtlFindClearBits",
    "RtlFindSetBits",
    "RtlFindClearBitsAndSet",
    "RtlFindSetBitsAndClear",
    "RtlNumberOfClearBits",
    "RtlFindLeastSignificantBit",
    "RtlFindMostSignificantBit",
    "RtlFreeHeap",
    "RtlCreateUnicodeString",
    "RtlEraseUnicodeString",
    "RtlDuplicateUnicodeString",
    "RtlAnsiStringToUnicodeSize",
    "RtlOemStringToUnicodeSize",
    "RtlxAnsiStringToUnicodeSize",
    "RtlxOemStringToUnicodeSize",
    "RtlUnicodeStringToAnsiSize",
    "RtlUnicodeStringToOemSize",
    "RtlxUnicodeStringToAnsiSize",
    "RtlxUnicodeStringToOemSize",
    "RtlMultiByteToUnicodeN",
    "RtlOemToUnicodeN",
    "RtlUnicodeToMultiByteN",
    "RtlUnicodeToOemN",
    "RtlUTF8ToUnicodeN",
    "RtlUnicodeToUTF8N",
    "RtlAnsiStringToUnicodeString",
    "RtlOemStringToUnicodeString",
    "RtlUnicodeStringToAnsiString",
    "RtlUnicodeStringToOemString",
    "RtlMultiByteToUnicodeSize",
    "RtlUpcaseUnicodeStringToAnsiString",
    "RtlUpcaseUnicodeStringToOemString",
    "RtlUpcaseUnicodeToMultiByteN",
    "RtlUpcaseUnicodeToOemN",
    "RtlUnicodeStringToCountedOemString",
    "RtlUpcaseUnicodeStringToCountedOemString",
    "RtlUnicodeToMultiByteSize",
    "RtlFreeAnsiString",
    "RtlFreeOemString",
    "RtlFreeUnicodeString",
    "RtlGetSystemTimePrecise",
    "RtlIsCurrentProcess",
    "RtlIsCurrentThread",
    "RtlCaptureStackBackTrace",
    "RtlWalkFrameChain",
    "RtlIsProcessorFeaturePresent",
    "RtlGetCurrentProcessorNumberEx",
    "RtlGetNtProductType",
    "RtlGetProductInfo",
    "RtlGetVersion",
    "RtlGUIDFromString",
    "RtlStringFromGUID",
    "RtlCharToInteger",
    "RtlIntegerToChar",
    "RtlLargeIntegerToChar",
    "RtlInt64ToUnicodeString",
    "RtlIntegerToUnicodeString",
    "RtlUnicodeStringToInteger",
    "RtlCopyUnicodeString",
    "RtlAppendUnicodeToString",
    "RtlAppendUnicodeStringToString",
    "RtlAppendAsciizToString",
    "RtlAppendStringToString",
    "RtlCopyString",
    "RtlUpperString",
    "RtlUpperChar",
    "RtlCompareString",
    "RtlEqualString",
    "RtlPrefixString",
    "RtlInitAnsiString",
    "RtlInitAnsiStringEx",
    "RtlInitString",
    "RtlInitUnicodeString",
    "RtlInitUnicodeStringEx",
    "RtlInitializeConditionVariable",
    "RtlInitializeCriticalSection",
    "RtlInitializeCriticalSectionAndSpinCount",
    "RtlInitializeCriticalSectionEx",
    "RtlInitializeSRWLock",
    "RtlLeaveCriticalSection",
    "RtlMoveMemory",
    "RtlGetCurrentPeb",
    "RtlGetNtGlobalFlags",
    "RtlGetLastNtStatus",
    "RtlGetLastWin32Error",
    "RtlSetLastWin32Error",
    "RtlRestoreLastWin32Error",
    "RtlSetLastWin32ErrorAndNtStatusFromNtStatus",
    "RtlNtStatusToDosErrorNoTeb",
    "RtlNtStatusToDosError",
    "RtlQueryPerformanceCounter",
    "RtlQueryPerformanceFrequency",
    "RtlReleaseRelativeName",
    "RtlReleaseSRWLockExclusive",
    "RtlReleaseSRWLockShared",
    "RtlRunOnceBeginInitialize",
    "RtlRunOnceComplete",
    "RtlRunOnceExecuteOnce",
    "RtlRunOnceInitialize",
    "RtlSecondsSince1970ToTime",
    "RtlSecondsSince1980ToTime",
    "RtlSetCriticalSectionSpinCount",
    "RtlSleepConditionVariableCS",
    "RtlSleepConditionVariableSRW",
    "RtlTimeToTimeFields",
    "RtlTimeFieldsToTime",
    "RtlTimeToElapsedTimeFields",
    "RtlTimeToSecondsSince1970",
    "RtlTimeToSecondsSince1980",
    "RtlTryAcquireSRWLockExclusive",
    "RtlTryAcquireSRWLockShared",
    "RtlIsCriticalSectionLocked",
    "RtlIsCriticalSectionLockedByThread",
    "RtlTryEnterCriticalSection",
    "RtlWaitOnAddress",
    "RtlWakeAddressAll",
    "RtlWakeAddressSingle",
    "RtlWakeAllConditionVariable",
    "RtlWakeConditionVariable",
    "RtlZeroMemory",
    "ZwClearEvent",
    "ZwCreateMutant",
    "ZwDelayExecution",
    "ZwOpenMutant",
    "ZwCreateEvent",
    "ZwOpenEvent",
    "ZwQueryEvent",
    "ZwCreateSemaphore",
    "ZwOpenSemaphore",
    "ZwQuerySemaphore",
    "ZwReleaseMutant",
    "ZwReleaseSemaphore",
    "ZwResetEvent",
    "ZwSetEvent",
    "ZwSetEventBoostPriority",
    "ZwSignalAndWaitForSingleObject",
    "ZwYieldExecution",
];

struct Module {
    base: usize,
    names: Vec<&'static str>,
}

static MODULE: OnceLock<Option<Module>> = OnceLock::new();

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: usize) {
    bytes[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

fn shared_data() -> Option<()> {
    let mut mapping = ExecutableMapping::allocate(0x1000, SHARED_DATA).ok()?;
    if mapping.base() != SHARED_DATA {
        return None;
    }
    // Force the software interrupt path for both the original function and
    // copies of it, including Chromium's saved original service thunk.
    unsafe {
        mapping.as_mut_ptr().add(0x308).write(1);
        for feature in 0..64 {
            mapping.as_mut_ptr().add(0x274 + feature)
                .write(super::RtlIsProcessorFeaturePresent(feature as u32));
        }
    }
    if unsafe { mprotect(mapping.as_mut_ptr().cast(), 0x1000, 1) } != 0 {
        return None;
    }
    std::mem::forget(mapping);
    Some(())
}

unsafe extern "C" {
    fn mprotect(address: *mut std::ffi::c_void, length: usize, protection: i32) -> i32;
}

fn write_service(code: &mut [u8], service: u32) {
    code[..4].copy_from_slice(&[0x4c, 0x8b, 0xd1, 0xb8]);
    code[4..8].copy_from_slice(&service.to_le_bytes());
    // Check the read-only shared page and take the interrupt path.
    code[8..24].copy_from_slice(&[
        0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 1, 0x75, 3, 0x0f, 0x05, 0xc3, 0xcd, 0x2e, 0xc3,
    ]);
}

fn create() -> Option<Module> {
    let mut exports: Vec<_> = EXPORT_NAMES
        .iter()
        .filter_map(|&name| crate::resolve_function(name).map(|handler| (name, handler)))
        .collect();
    exports.sort_unstable_by_key(|&(name, _)| name);
    let count = exports.len();
    let names_size = exports
        .iter()
        .map(|(name, _)| name.len() + 1)
        .sum::<usize>();
    if count * SLOT > EXPORT - TEXT || EXPORT + 40 + count * 10 + 10 + names_size > SIZE {
        return None;
    }
    shared_data()?;
    mead_host::linux::install_crash_reporter();
    let mut mapping = ExecutableMapping::allocate(SIZE, PREFERRED_BASE).ok()?;
    let base = mapping.base() as usize;
    let bytes = unsafe { std::slice::from_raw_parts_mut(mapping.as_mut_ptr(), SIZE) };
    bytes[..2].copy_from_slice(b"MZ");
    put_u32(bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(bytes, 0x84, 0x8664);
    put_u16(bytes, 0x86, 2);
    put_u16(bytes, 0x94, 0xf0);
    put_u16(bytes, 0x96, 0x2022); // DLL, executable, large-address aware
    let optional = 0x98;
    put_u16(bytes, optional, 0x20b);
    put_u32(bytes, optional + 4, EXPORT - TEXT);
    put_u32(bytes, optional + 8, SIZE - EXPORT);
    put_u32(bytes, optional + 20, TEXT);
    bytes[optional + 24..optional + 32].copy_from_slice(&(base as u64).to_le_bytes());
    put_u32(bytes, optional + 32, 0x1000);
    // Raw offsets match RVAs so the ordinary PE reader can inspect this image.
    put_u32(bytes, optional + 36, 0x200);
    put_u32(bytes, optional + 56, SIZE);
    put_u32(bytes, optional + 60, TEXT);
    put_u16(bytes, optional + 68, 3);
    put_u32(bytes, optional + 108, 16);
    put_u32(bytes, optional + 112, EXPORT);
    let sections = optional + 0xf0;
    for (index, (name, start, end, flags)) in [
        (b".text\0\0\0", TEXT, EXPORT, 0x6000_0020),
        (b".edata\0\0", EXPORT, SIZE, 0x4000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let header = sections + index * 40;
        bytes[header..header + 8].copy_from_slice(name);
        put_u32(bytes, header + 8, end - start);
        put_u32(bytes, header + 12, start);
        put_u32(bytes, header + 16, end - start);
        put_u32(bytes, header + 20, start);
        put_u32(bytes, header + 36, flags);
    }

    let functions = EXPORT + 40;
    let names = functions + count * 4;
    let ordinals = names + count * 4;
    let module_name = ordinals + count * 2;
    let dll = b"ntdll.dll\0";
    bytes[module_name..module_name + dll.len()].copy_from_slice(dll);
    let mut string = module_name + dll.len();
    put_u32(bytes, EXPORT + 12, module_name);
    put_u32(bytes, EXPORT + 16, 1);
    put_u32(bytes, EXPORT + 20, count);
    put_u32(bytes, EXPORT + 24, count);
    put_u32(bytes, EXPORT + 28, functions);
    put_u32(bytes, EXPORT + 32, names);
    put_u32(bytes, EXPORT + 36, ordinals);
    for (index, (name, handler)) in exports.iter().enumerate() {
        let code = TEXT + index * SLOT;
        if name.starts_with("Nt") {
            let service = mead_host::linux::register_win64_service(index, *handler)?;
            write_service(&mut bytes[code..code + SLOT], service);
        } else {
            // Indirect jump through the handler address.
            bytes[code..code + 6].copy_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
            bytes[code + 6..code + 14].copy_from_slice(&(*handler as u64).to_le_bytes());
        }
        put_u32(bytes, functions + 4 * index, code);
        put_u32(bytes, names + 4 * index, string);
        put_u16(bytes, ordinals + 2 * index, index as u16);
        bytes[string..string + name.len()].copy_from_slice(name.as_bytes());
        string += name.len() + 1;
    }
    put_u32(bytes, optional + 116, string - EXPORT);

    if unsafe {
        mprotect(base as *mut _, TEXT, 1) != 0
            || mprotect((base + TEXT) as *mut _, EXPORT - TEXT, 5) != 0
            || mprotect((base + EXPORT) as *mut _, SIZE - EXPORT, 1) != 0
    } {
        return None;
    }
    // Built-in modules remain loaded until their guest process exits.
    std::mem::forget(mapping);
    Some(Module {
        base,
        names: exports.into_iter().map(|(name, _)| name).collect(),
    })
}

pub(super) fn base() -> Option<usize> {
    MODULE
        .get_or_init(create)
        .as_ref()
        .map(|module| module.base)
}

pub(super) fn containing(address: usize) -> Option<usize> {
    let base = MODULE.get()?.as_ref()?.base;
    (base..base + SIZE).contains(&address).then_some(base)
}

static TEXT_PROTECTION: Mutex<u32> = Mutex::new(0x20);

fn text_range(address: usize, length: usize) -> Option<usize> {
    let base = containing(address)?;
    let start = address - base;
    (length != 0 && start >= TEXT && start < EXPORT && length <= EXPORT - start).then_some(base)
}

// Only the built-in code page can be reprotected by the startup broker, and
// only while the guest is suspended. Headers and export data stay read-only.
pub(super) fn protect_text(address: usize, length: usize, flags: u32) -> Option<Result<u32, u32>> {
    let base = text_range(address, length)?;
    let protection = match flags {
        0x04 | 0x08 => 3,
        0x20 => 5,
        0x40 | 0x80 => 7,
        _ => return Some(Err(87)),
    };
    let mut previous = TEXT_PROTECTION.lock().unwrap();
    if unsafe { mprotect((base + TEXT) as *mut _, EXPORT - TEXT, protection) } != 0 {
        return Some(Err(5));
    }
    Some(Ok(std::mem::replace(&mut *previous, flags)))
}

pub(super) fn write_text(address: usize, bytes: &[u8]) -> bool {
    if text_range(address, bytes.len()).is_none() {
        return false;
    }
    let protection = TEXT_PROTECTION.lock().unwrap();
    if !matches!(*protection, 0x04 | 0x08 | 0x40 | 0x80) {
        return false;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
    true
}

pub(super) fn read_image(address: usize, output: &mut [u8]) -> bool {
    let Some(base) = containing(address) else {
        return false;
    };
    if output.len() > SIZE - (address - base) {
        return false;
    }
    // Serialize with startup writes. The image remains readable for its lifetime.
    let _protection = TEXT_PROTECTION.lock().unwrap();
    let source = unsafe { std::slice::from_raw_parts(address as *const u8, output.len()) };
    output.copy_from_slice(source);
    true
}

pub(super) fn export(module: usize, name: &str) -> Option<usize> {
    let image = MODULE
        .get()?
        .as_ref()
        .filter(|image| image.base == module)?;
    let index = image.names.binary_search(&name).ok()?;
    Some(module + TEXT + index * SLOT)
}

pub(super) fn export_ordinal(module: usize, ordinal: u32) -> Option<usize> {
    let image = MODULE
        .get()?
        .as_ref()
        .filter(|image| image.base == module)?;
    let index = ordinal.checked_sub(1)? as usize;
    (index < image.names.len()).then_some(module + TEXT + index * SLOT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_section_service_maps_and_unmaps_a_shared_view() {
        type Map = unsafe extern "win64" fn(
            usize,
            usize,
            *mut usize,
            usize,
            usize,
            *mut i64,
            *mut usize,
            u32,
            u32,
            u32,
        ) -> i32;
        let map: Map =
            unsafe { std::mem::transmute(export(base().unwrap(), "NtMapViewOfSection").unwrap()) };
        let section = unsafe {
            crate::storage::CreateFileMappingW(
                usize::MAX,
                std::ptr::null(),
                4,
                0,
                0x20000,
                std::ptr::null(),
            )
        };
        assert_ne!(section, 0);
        let process = super::super::GetCurrentProcess();
        let mut address = 0;
        let mut offset = 0x10001;
        let mut length = 1;
        assert_eq!(
            unsafe {
                map(
                    section,
                    process,
                    &mut address,
                    0,
                    0,
                    &mut offset,
                    &mut length,
                    2,
                    0,
                    4,
                )
            },
            0
        );
        assert_eq!(offset, 0x10000);
        assert_eq!(length, 4096);
        assert_eq!(address & 0xffff, 0);
        unsafe { (address as *mut u8).write(42) };
        let view = crate::storage::MapViewOfFile(section, 4, 0, 0x10000, 4096);
        assert_ne!(view, 0);
        assert_eq!(unsafe { (view as *const u8).read() }, 42);
        assert_eq!(crate::ntdll::NtUnmapViewOfSection(process, address), 0);
        assert_eq!(
            crate::ntdll::NtUnmapViewOfSection(process, address) as u32,
            0xc000_0019
        );
        assert_eq!(crate::storage::UnmapViewOfFile(view), 1);
        assert_eq!(crate::storage::CloseHandle(section), 1);
    }

    #[test]
    fn native_open_process_returns_a_query_only_handle() {
        let call = export(base().unwrap(), "NtOpenProcess").unwrap();
        let call: unsafe extern "win64" fn(*mut usize, u32, *const u8, *const usize) -> i32 =
            unsafe { std::mem::transmute(call) };
        let pid = super::super::GetCurrentProcessId();
        let client = [pid as usize, 0];
        let mut handle = 0;
        assert_eq!(
            unsafe { call(&mut handle, 0x1000, std::ptr::null(), client.as_ptr()) },
            0
        );
        assert_eq!(super::super::GetProcessId(handle), pid);
        let open_token = export(base().unwrap(), "NtOpenProcessTokenEx").unwrap();
        let open_token: unsafe extern "win64" fn(usize, u32, u32, *mut usize) -> i32 =
            unsafe { std::mem::transmute(open_token) };
        let mut token = 0;
        assert_eq!(unsafe { open_token(handle, 8, 0, &mut token) }, 0);
        assert_ne!(token, 0);
        assert_eq!(crate::storage::CloseHandle(token), 1);
        assert_eq!(super::super::TerminateProcess(handle, 0), 0);
        assert_eq!(mead_rt::guest_last_error(), 5);
        assert_eq!(crate::storage::CloseHandle(handle), 1);
        assert_eq!(
            unsafe { call(&mut handle, 1, std::ptr::null(), client.as_ptr()) } as u32,
            0xc000_0022
        );
        assert_eq!(handle, 0);
    }

    #[test]
    fn copied_nt_service_entry_dispatches_to_winapi() {
        let module = base().unwrap();
        let service = export(module, "NtOpenThread").unwrap();
        let mut copy = ExecutableMapping::allocate(4096, 0).unwrap();
        unsafe { std::ptr::copy_nonoverlapping(service as *const u8, copy.as_mut_ptr(), SLOT) };
        type OpenThread = unsafe extern "win64" fn(*mut usize, u32, *const u8, *const usize) -> i32;
        let call: OpenThread = unsafe { std::mem::transmute(copy.base() as usize) };
        let mut handle = usize::MAX;
        let client = [0, 0];
        let status = unsafe { call(&mut handle, 0, std::ptr::null(), client.as_ptr()) };
        assert_eq!(status as u32, 0xc000_000b);
        assert_eq!(handle, 0);
    }

    #[test]
    fn mapped_ntdll_exports_callable_win64_entries() {
        let module = base().unwrap();
        let bytes = unsafe { std::slice::from_raw_parts(module as *const u8, SIZE) };
        let image = mead_pe::Image::parse(bytes).unwrap();
        let exports = image.exports().unwrap();
        assert_eq!(exports.dll_name, "ntdll.dll");
        let entry = exports
            .exports
            .iter()
            .find(|entry| entry.name.as_deref() == Some("RtlFindLeastSignificantBit"))
            .unwrap();
        let mead_pe::ExportTarget::Rva(rva) = entry.target else {
            panic!("expected a thunk")
        };
        let address = module + rva as usize;
        assert_eq!(export(module, "RtlFindLeastSignificantBit"), Some(address));
        for name in [
            "RtlInitializeBitMap",
            "RtlSetBits",
            "RtlNumberOfSetBits",
            "RtlIsCriticalSectionLocked",
            "RtlIsCriticalSectionLockedByThread",
        ] {
            assert!(export(module, name).is_some(), "missing synthetic export {name}");
        }
        assert_eq!(export_ordinal(module, entry.ordinal), Some(address));
        assert_eq!(containing(address), Some(module));
        let call: extern "win64" fn(u64) -> i8 = unsafe { std::mem::transmute(address) };
        assert_eq!(call(0x40), 6);
    }
}
