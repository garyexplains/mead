//! mead-winapi — the Win32 layer guests import against.
#![allow(non_snake_case)] // stubs deliberately carry the exact Windows API names
#![allow(clippy::missing_safety_doc)] // guest-ABI stubs; safety model is documented in lib.rs

#[cfg(target_os = "linux")]
mod bcrypt;
#[cfg(target_os = "linux")]
mod wintrust;
#[cfg(target_os = "linux")]
mod wininet;
#[cfg(target_os = "linux")]
mod winhttp;
#[cfg(target_os = "linux")]
pub mod crypt32;
pub mod host;
pub mod kernel32;
#[cfg(target_os = "linux")]
mod linux_named_objects;
pub mod math;
pub mod msvcrt;
pub mod ntdll;
#[cfg(target_os = "linux")]
mod ntdll_unwind;
pub mod ole;
pub mod prng;
pub mod resources;
pub mod rpcrt;
pub mod shell32;
pub mod shims;
pub mod storage;
pub mod sync;
pub mod synonyms;
pub mod trap;
pub mod ucrt;
pub mod user32;
pub mod version;
#[cfg(target_os = "linux")]
pub mod vulkan;
#[cfg(target_os = "linux")]
mod d3d12;
#[cfg(target_os = "linux")]
mod d3dcompiler;
#[cfg(target_os = "linux")]
mod dwrite;
#[cfg(target_os = "linux")]
mod winmm;
#[cfg(target_os = "linux")]
mod winsock;
#[cfg(target_os = "linux")]
mod linux_socket;
#[cfg(target_os = "linux")]
mod iphlpapi;

pub mod advapi32;

use mead_pe::{Image, Symbol};

/// Cast a typed function item to a host address (two-step per the
/// `function_casts_as_integer` lint).
macro_rules! fn_addr {
    ($f:expr) => {
        $f as *const () as usize
    };
}

#[cfg(target_os = "linux")]
mod opengl;

/// Allocate an arena-backed NUL-terminated narrow string and return its
/// pointer. Guest-visible allocations are stable for the process lifetime.
#[cfg(target_os = "linux")]
pub(crate) fn alloc_c_string(bytes: &[u8]) -> usize {
    let ptr = mead_rt::arena().alloc_bytes_aligned(bytes.len() + 1, 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        ptr.add(bytes.len()).write(0);
    }
    ptr as usize
}

/// Allocate an RWX pool for generated trampolines (the Vulkan forwarding
/// shims). The mapping is leaked for the process lifetime, matching the
/// arena's "guest lifetime == process lifetime" rule.
#[cfg(target_os = "linux")]
pub fn host_executable_pool(size: usize) -> &'static mut [u8] {
    let mut pool = mead_host::linux::ExecutableMapping::allocate(size.max(0x1000), 0)
        .expect("executable pool allocation");
    let slice = unsafe { std::slice::from_raw_parts_mut(pool.as_mut_ptr(), size.max(0x1000)) };
    // Keep the mapping for the process lifetime; the slice remains valid.
    std::mem::forget(pool);
    slice
}

/// Outcome of binding one image's whole static import table.
#[derive(Debug, Clone, Default)]
pub struct BindStatus {
    /// Symbols bound to mead handlers.
    pub bound: usize,
    /// `(dll, symbol)` pairs that had no handler.
    pub missed: Vec<(String, String)>,
    #[cfg(target_os = "linux")]
    missed_slots: Vec<u32>,
}

impl BindStatus {
    /// All symbols bound?
    pub fn complete(&self) -> bool {
        self.missed.is_empty()
    }
}

/// Resolve a *function* import by symbol name to a host function address.
///
/// Binding is name-keyed: apiset virtual DLLs (`api-ms-win-…`) resolve to the
/// same handler as their classic parents, which mirrors how the real API-set
/// indirection works.
pub fn resolve_function(name: &str) -> Option<usize> {
    if let Some(stripped) = name.strip_prefix("_o_") {
        if let Some(addr) = resolve_function(stripped) {
            return Some(addr);
        }
    }
    match name {
        #[cfg(target_os = "linux")]
        "CreateDXGIFactory" | "CreateDXGIFactory1" => Some(fn_addr!(d3d12::CreateDXGIFactory1)),
        #[cfg(target_os = "linux")]
        "CreateDXGIFactory2" => Some(fn_addr!(d3d12::CreateDXGIFactory2)),
        #[cfg(target_os = "linux")]
        "D3D11CreateDevice" => Some(fn_addr!(d3d12::d3d11::D3D11CreateDevice)),
        #[cfg(target_os = "linux")]
        "DCompositionCreateDevice" => Some(fn_addr!(d3d12::dcomp::DCompositionCreateDevice)),
        #[cfg(target_os = "linux")]
        "D3D12CreateDevice" => Some(fn_addr!(d3d12::D3D12CreateDevice)),
        #[cfg(target_os = "linux")]
        "D3D12SerializeRootSignature" => Some(fn_addr!(d3d12::D3D12SerializeRootSignature)),
        #[cfg(target_os = "linux")]
        "D3D12SerializeVersionedRootSignature" => Some(fn_addr!(d3d12::D3D12SerializeVersionedRootSignature)),
        #[cfg(target_os = "linux")]
        "D3D12CreateRootSignatureDeserializer" => Some(fn_addr!(d3d12::D3D12CreateRootSignatureDeserializer)),
        #[cfg(target_os = "linux")]
        "D3D12CreateVersionedRootSignatureDeserializer" => Some(fn_addr!(d3d12::D3D12CreateVersionedRootSignatureDeserializer)),
        #[cfg(target_os = "linux")]
        "D3DCompile" => Some(fn_addr!(d3dcompiler::D3DCompile)),
        #[cfg(target_os = "linux")]
        "D3DCreateBlob" => Some(fn_addr!(d3dcompiler::D3DCreateBlob)),
        #[cfg(target_os = "linux")]
        "waveOutGetNumDevs" => Some(fn_addr!(winmm::waveOutGetNumDevs)),
        #[cfg(target_os = "linux")]
        "waveOutOpen" => Some(fn_addr!(winmm::waveOutOpen)),
        #[cfg(target_os = "linux")]
        "timeGetTime" => Some(fn_addr!(winmm::timeGetTime)),
        #[cfg(target_os = "linux")]
        "timeBeginPeriod" => Some(fn_addr!(winmm::timeBeginPeriod)),
        #[cfg(target_os = "linux")]
        "timeEndPeriod" => Some(fn_addr!(winmm::timeEndPeriod)),
        #[cfg(target_os = "linux")]
        "CreatePipe" => Some(fn_addr!(storage::anonymous_pipe::CreatePipe)),
        // --- kernel32 -----------------------------------------------------
        "GetCurrentProcess" => Some(fn_addr!(kernel32::GetCurrentProcess)),
        #[cfg(target_os = "linux")]
        "IsWow64Process" => Some(fn_addr!(kernel32::IsWow64Process)),
        #[cfg(target_os = "linux")]
        "IsWow64Process2" => Some(fn_addr!(kernel32::IsWow64Process2)),
        #[cfg(target_os = "linux")]
        "GetProcessHandleCount" => Some(fn_addr!(kernel32::GetProcessHandleCount)),
        #[cfg(target_os = "linux")]
        "GetProcessId" => Some(fn_addr!(kernel32::GetProcessId)),
        #[cfg(target_os = "linux")]
        "ProcessIdToSessionId" => Some(fn_addr!(kernel32::ProcessIdToSessionId)),
        "GetCurrentProcessId" => Some(fn_addr!(kernel32::GetCurrentProcessId)),
        "GetCurrentThreadId" => Some(fn_addr!(kernel32::GetCurrentThreadId)),
        #[cfg(target_os = "linux")]
        "GetThreadId" => Some(fn_addr!(kernel32::GetThreadId)),
        #[cfg(target_os = "linux")]
        "GetProcessIdOfThread" => Some(fn_addr!(kernel32::GetProcessIdOfThread)),
        "GetSystemTimeAsFileTime" => Some(fn_addr!(kernel32::GetSystemTimeAsFileTime)),
        "GetTickCount" => Some(fn_addr!(kernel32::GetTickCount)),
        "QueryInterruptTime" => Some(fn_addr!(kernel32::QueryInterruptTime)),
        "QueryInterruptTimePrecise" => Some(fn_addr!(kernel32::QueryInterruptTimePrecise)),
        "QueryUnbiasedInterruptTime" => Some(fn_addr!(kernel32::QueryUnbiasedInterruptTime)),
        "QueryUnbiasedInterruptTimePrecise" => Some(fn_addr!(kernel32::QueryUnbiasedInterruptTimePrecise)),
        "GetTickCount64" => Some(fn_addr!(kernel32::GetTickCount64)),
        #[cfg(target_os = "linux")]
        "QueryProcessCycleTime" => Some(fn_addr!(kernel32::QueryProcessCycleTime)),
        #[cfg(target_os = "linux")]
        "QueryThreadCycleTime" => Some(fn_addr!(kernel32::QueryThreadCycleTime)),
        #[cfg(target_os = "linux")]
        "GetThreadTimes" => Some(fn_addr!(kernel32::GetThreadTimes)),
        "GetSystemTimes" => Some(fn_addr!(kernel32::GetSystemTimes)),
        #[cfg(target_os = "linux")]
        "GetProcessTimes" => Some(fn_addr!(kernel32::GetProcessTimes)),
        "NtQueryPerformanceCounter" => Some(fn_addr!(ntdll::NtQueryPerformanceCounter)),
        "NtQuerySystemTime" => Some(fn_addr!(ntdll::NtQuerySystemTime)),
        "RtlGetSystemTimePrecise" => Some(fn_addr!(ntdll::RtlGetSystemTimePrecise)),
        "RtlQueryPerformanceCounter" => Some(fn_addr!(kernel32::QueryPerformanceCounter)),
        "RtlQueryPerformanceFrequency" => Some(fn_addr!(kernel32::QueryPerformanceFrequency)),
        "QueryPerformanceCounter" => Some(fn_addr!(kernel32::QueryPerformanceCounter)),
        "RtlCaptureContext" => Some(fn_addr!(kernel32::RtlCaptureContext)),
        "RtlRestoreContext" => Some(fn_addr!(kernel32::RtlRestoreContext)),
        "NtContinue" | "ZwContinue" => Some(fn_addr!(kernel32::NtContinue)),
        #[cfg(target_os = "linux")]
        "RtlDeleteGrowableFunctionTable" => Some(fn_addr!(ntdll_unwind::RtlDeleteGrowableFunctionTable)),
        #[cfg(target_os = "linux")]
        "RtlGrowFunctionTable" => Some(fn_addr!(ntdll_unwind::RtlGrowFunctionTable)),
        #[cfg(target_os = "linux")]
        "RtlAddGrowableFunctionTable" => Some(fn_addr!(ntdll_unwind::RtlAddGrowableFunctionTable)),
        "RtlLookupFunctionEntry" => Some(fn_addr!(kernel32::RtlLookupFunctionEntry)),
        "RtlVirtualUnwind" => Some(fn_addr!(kernel32::RtlVirtualUnwind)),
        "SetUnhandledExceptionFilter" => Some(fn_addr!(kernel32::SetUnhandledExceptionFilter)),
        "TerminateProcess" => Some(fn_addr!(kernel32::TerminateProcess)),
        "UnhandledExceptionFilter" => Some(fn_addr!(kernel32::UnhandledExceptionFilter)),
        "GetStdHandle" => Some(fn_addr!(kernel32::GetStdHandle)),
        "GetStartupInfoA" | "GetStartupInfoW" => Some(fn_addr!(synonyms::GetStartupInfoW)),
        "GetModuleHandleW" => Some(fn_addr!(synonyms::GetModuleHandleW)),
        #[cfg(target_os = "linux")]
        "QueueUserAPC" => Some(fn_addr!(kernel32::linux_apc::QueueUserAPC)),
        #[cfg(target_os = "linux")]
        "SleepEx" => Some(fn_addr!(kernel32::linux_apc::SleepEx)),
        #[cfg(target_os = "linux")]
        "NtTestAlert" | "ZwTestAlert" => Some(fn_addr!(kernel32::linux_apc::NtTestAlert)),
        "Sleep" => Some(fn_addr!(synonyms::Sleep)),

        // diskpart kernel32 surface
        #[cfg(target_os = "linux")]
        "LockFile" => Some(fn_addr!(storage::file_lock::LockFile)),
        #[cfg(target_os = "linux")]
        "LockFileEx" => Some(fn_addr!(storage::file_lock::LockFileEx)),
        #[cfg(target_os = "linux")]
        "UnlockFile" => Some(fn_addr!(storage::file_lock::UnlockFile)),
        #[cfg(target_os = "linux")]
        "UnlockFileEx" => Some(fn_addr!(storage::file_lock::UnlockFileEx)),
        #[cfg(target_os = "linux")]
        "CloseHandle" => Some(fn_addr!(storage::close_guest_handle)),
        #[cfg(not(target_os = "linux"))]
        "CloseHandle" => Some(fn_addr!(storage::CloseHandle)),
        "CreateFileA" => Some(fn_addr!(storage::CreateFileA)),
        "CreateFileW" => Some(fn_addr!(storage::CreateFileW)),
        "DeviceIoControl" => Some(fn_addr!(kernel32::DeviceIoControl)),
        "ExitProcess" => Some(fn_addr!(kernel32::ExitProcess)),
        "ExpandEnvironmentStringsW" => Some(fn_addr!(kernel32::ExpandEnvironmentStringsW)),
        "FormatMessageW" => Some(fn_addr!(kernel32::FormatMessageW)),
        "FreeLibrary" => Some(fn_addr!(kernel32::FreeLibrary)),
        "DisableThreadLibraryCalls" => Some(fn_addr!(kernel32::DisableThreadLibraryCalls)),
        "GetComputerNameW" => Some(fn_addr!(kernel32::GetComputerNameW)),
        #[cfg(target_os = "linux")]
        "GetComputerNameExW" => Some(fn_addr!(kernel32::GetComputerNameExW)),
        #[cfg(target_os = "linux")]
        "GetAdaptersAddresses" => Some(fn_addr!(iphlpapi::GetAdaptersAddresses)),
        #[cfg(target_os = "linux")]
        "NotifyAddrChange" => Some(fn_addr!(iphlpapi::NotifyAddrChange)),
        #[cfg(target_os = "linux")]
        "CancelIPChangeNotify" => Some(fn_addr!(iphlpapi::CancelIPChangeNotify)),
        "GetConsoleMode" => Some(fn_addr!(kernel32::GetConsoleMode)),
        "GetConsoleOutputCP" => Some(fn_addr!(kernel32::GetConsoleOutputCP)),
        "GetProcessHeaps" => Some(fn_addr!(kernel32::GetProcessHeaps)),
        "GetProcessHeap" => Some(fn_addr!(kernel32::GetProcessHeap)),
        "GetProcAddress" => Some(fn_addr!(kernel32::GetProcAddress)),
        "GetEnvironmentVariableW" => Some(fn_addr!(kernel32::GetEnvironmentVariableW)),
        "GetTempPathW" => Some(fn_addr!(kernel32::GetTempPathW)),
        "GetTempPath2W" => Some(fn_addr!(kernel32::GetTempPath2W)),
        "GetThreadDescription" => Some(fn_addr!(kernel32::GetThreadDescription)),
        "SetThreadDescription" => Some(fn_addr!(kernel32::SetThreadDescription)),
        "GetFullPathNameA" => Some(fn_addr!(kernel32::GetFullPathNameA)),
        "GetLongPathNameW" => Some(fn_addr!(storage::GetLongPathNameW)),
        "GetFullPathNameW" => Some(fn_addr!(kernel32::GetFullPathNameW)),
        "CreateDirectoryA" => Some(fn_addr!(kernel32::CreateDirectoryA)),
        "CreateDirectoryW" => Some(fn_addr!(kernel32::CreateDirectoryW)),
        "HeapCreate" => Some(fn_addr!(kernel32::HeapCreate)),
        "HeapDestroy" => Some(fn_addr!(kernel32::HeapDestroy)),
        "HeapAlloc" => Some(fn_addr!(kernel32::HeapAlloc)),
        "HeapReAlloc" => Some(fn_addr!(kernel32::HeapReAlloc)),
        "HeapFree" => Some(fn_addr!(kernel32::HeapFree)),
        "HeapValidate" => Some(fn_addr!(kernel32::HeapValidate)),
        "HeapSize" => Some(fn_addr!(kernel32::HeapSize)),
        "GetCurrentThread" => Some(fn_addr!(kernel32::GetCurrentThread)),
        "GetModuleHandleA" => Some(fn_addr!(kernel32::GetModuleHandleA)),
        "GetModuleHandleExW" => Some(fn_addr!(kernel32::GetModuleHandleExW)),
        "GetModuleHandleExA" => Some(fn_addr!(kernel32::GetModuleHandleExA)),
        #[cfg(target_os = "linux")]
        "K32EnumProcessModules" | "EnumProcessModules" => Some(fn_addr!(kernel32::K32EnumProcessModules)),
        "FlsAlloc" => Some(fn_addr!(kernel32::FlsAlloc)),
        "FlsFree" => Some(fn_addr!(kernel32::FlsFree)),
        "FlsSetValue" => Some(fn_addr!(kernel32::FlsSetValue)),
        "FlsGetValue" => Some(fn_addr!(kernel32::FlsGetValue)),
        "TlsAlloc" => Some(fn_addr!(kernel32::TlsAlloc)),
        "TlsFree" => Some(fn_addr!(kernel32::TlsFree)),
        "TlsSetValue" => Some(fn_addr!(kernel32::TlsSetValue)),
        "TlsGetValue" => Some(fn_addr!(kernel32::TlsGetValue)),
        "InitializeCriticalSection" => Some(fn_addr!(kernel32::InitializeCriticalSection)),
        "InitializeCriticalSectionAndSpinCount" => {
            Some(fn_addr!(kernel32::InitializeCriticalSectionAndSpinCount))
        }
        "InitializeCriticalSectionEx" => Some(fn_addr!(kernel32::InitializeCriticalSectionEx)),
        "EnterCriticalSection" => Some(fn_addr!(kernel32::EnterCriticalSection)),
        "TryEnterCriticalSection" => Some(fn_addr!(kernel32::TryEnterCriticalSection)),
        "SetCriticalSectionSpinCount" | "RtlSetCriticalSectionSpinCount" => Some(fn_addr!(kernel32::SetCriticalSectionSpinCount)),
        "LeaveCriticalSection" => Some(fn_addr!(kernel32::LeaveCriticalSection)),
        "DeleteCriticalSection" => Some(fn_addr!(kernel32::DeleteCriticalSection)),
        "EncodePointer" => Some(fn_addr!(kernel32::EncodePointer)),
        "DecodePointer" => Some(fn_addr!(kernel32::DecodePointer)),
        "IsProcessorFeaturePresent" => Some(fn_addr!(kernel32::IsProcessorFeaturePresent)),
        "IsDebuggerPresent" => Some(fn_addr!(kernel32::IsDebuggerPresent)),
        "GetCommandLineW" => Some(fn_addr!(kernel32::GetCommandLineW)),
        "GetCommandLineA" => Some(fn_addr!(kernel32::GetCommandLineA)),
        "GetACP" => Some(fn_addr!(kernel32::GetACP)),
        "SetFileApisToOEM" => Some(fn_addr!(kernel32::SetFileApisToOEM)),
        "SetFileApisToANSI" => Some(fn_addr!(kernel32::SetFileApisToANSI)),
        "GetOEMCP" => Some(fn_addr!(kernel32::GetOEMCP)),
        "IsValidCodePage" => Some(fn_addr!(kernel32::IsValidCodePage)),
        "GetCPInfoExW" => Some(fn_addr!(kernel32::GetCPInfoExW)),
        "GetCPInfo" => Some(fn_addr!(kernel32::GetCPInfo)),
        "LCMapStringW" => Some(fn_addr!(kernel32::LCMapStringW)),
        "GetStringTypeW" => Some(fn_addr!(kernel32::GetStringTypeW)),
        #[cfg(target_os = "linux")]
        "VirtualProtectEx" => Some(fn_addr!(kernel32::VirtualProtectEx)),
        "VirtualProtect" => Some(fn_addr!(kernel32::VirtualProtect)),
        "VirtualQuery" => Some(fn_addr!(kernel32::VirtualQuery)),
        #[cfg(target_os = "linux")]
        "GetProcessImageFileNameA" | "K32GetProcessImageFileNameA" => Some(fn_addr!(kernel32::GetProcessImageFileNameA)),
        #[cfg(target_os = "linux")]
        "GetProcessImageFileNameW" | "K32GetProcessImageFileNameW" => Some(fn_addr!(kernel32::GetProcessImageFileNameW)),
        "QueryFullProcessImageNameW" | "QueryFullProcessImageNameWStub" => Some(fn_addr!(kernel32::QueryFullProcessImageNameW)),
        #[cfg(target_os = "linux")]
        "QueryFullProcessImageNameA" => Some(fn_addr!(kernel32::QueryFullProcessImageNameA)),
        #[cfg(target_os = "linux")]
        "GetProcessIoCounters" => Some(fn_addr!(kernel32::GetProcessIoCounters)),
        #[cfg(target_os = "linux")]
        "GetPerformanceInfo" | "K32GetPerformanceInfo" => Some(fn_addr!(kernel32::GetPerformanceInfo)),
        #[cfg(target_os = "linux")]
        "GetProcessMemoryInfo" | "K32GetProcessMemoryInfo" => Some(fn_addr!(kernel32::GetProcessMemoryInfo)),
        #[cfg(target_os = "linux")]
        "GlobalMemoryStatus" => Some(fn_addr!(kernel32::GlobalMemoryStatus)),
        #[cfg(target_os = "linux")]
        "GlobalMemoryStatusEx" => Some(fn_addr!(kernel32::GlobalMemoryStatusEx)),
        #[cfg(target_os = "linux")]
        "CallNtPowerInformation" | "NtPowerInformation" => Some(fn_addr!(kernel32::CallNtPowerInformation)),
        #[cfg(target_os = "linux")]
        "SetThreadExecutionState" => Some(fn_addr!(kernel32::SetThreadExecutionState)),
        "GetSystemPowerStatus" => Some(fn_addr!(kernel32::GetSystemPowerStatus)),
        "GetSystemInfo" => Some(fn_addr!(kernel32::GetSystemInfo)),
        "RtlPcToFileHeader" => Some(fn_addr!(kernel32::RtlPcToFileHeader)),
        "RtlUnwindEx" => Some(fn_addr!(kernel32::RtlUnwindEx)),
        "RaiseException" => Some(fn_addr!(kernel32::RaiseException)),
        "ResolveDelayLoadedAPI" => Some(fn_addr!(kernel32::ResolveDelayLoadedAPI)),
        "SetStdHandle" => Some(fn_addr!(kernel32::SetStdHandle)),
        "AddVectoredExceptionHandler" | "RtlAddVectoredExceptionHandler" => Some(fn_addr!(kernel32::AddVectoredExceptionHandler)),
        "AddVectoredContinueHandler" | "RtlAddVectoredContinueHandler" =>
            Some(fn_addr!(kernel32::AddVectoredContinueHandler)),
        "RemoveVectoredContinueHandler" | "RtlRemoveVectoredContinueHandler" =>
            Some(fn_addr!(kernel32::RemoveVectoredContinueHandler)),
        "RemoveVectoredExceptionHandler" | "RtlRemoveVectoredExceptionHandler" => {
            Some(fn_addr!(kernel32::RemoveVectoredExceptionHandler))
        }
        "SetThreadStackGuarantee" => Some(fn_addr!(kernel32::SetThreadStackGuarantee)),
        "InitializeSListHead" | "RtlInitializeSListHead" => Some(fn_addr!(kernel32::InitializeSListHead)),
        #[cfg(target_arch = "x86_64")]
        "InterlockedPushEntrySList" | "RtlInterlockedPushEntrySList" =>
            Some(fn_addr!(kernel32::InterlockedPushEntrySList)),
        #[cfg(target_arch = "x86_64")]
        "InterlockedFlushSList" | "RtlInterlockedFlushSList" =>
            Some(fn_addr!(kernel32::InterlockedFlushSList)),
        "OpenEventA" => Some(fn_addr!(sync::OpenEventA)),
        "OpenEventW" => Some(fn_addr!(sync::OpenEventW)),
        "CreateEventW" => Some(fn_addr!(sync::CreateEventW)),
        "CreateEventA" => Some(fn_addr!(sync::CreateEventA)),
        "SetEvent" => Some(fn_addr!(sync::SetEvent)),
        "ResetEvent" => Some(fn_addr!(sync::ResetEvent)),
        "OpenMutexA" => Some(fn_addr!(sync::OpenMutexA)),
        "OpenMutexW" => Some(fn_addr!(sync::OpenMutexW)),
        "CreateMutexW" => Some(fn_addr!(sync::CreateMutexW)),
        "CreateMutexA" => Some(fn_addr!(sync::CreateMutexA)),
        "ReleaseMutex" => Some(fn_addr!(sync::ReleaseMutex)),
        "CreateWaitableTimerExW" => Some(fn_addr!(sync::CreateWaitableTimerExW)),
        "CreateWaitableTimerW" => Some(fn_addr!(sync::CreateWaitableTimerW)),
        "SetWaitableTimer" => Some(fn_addr!(sync::SetWaitableTimer)),
        "CancelWaitableTimer" => Some(fn_addr!(sync::CancelWaitableTimer)),
        "WaitForSingleObject" => Some(fn_addr!(sync::WaitForSingleObject)),
        "SignalObjectAndWait" => Some(fn_addr!(sync::SignalObjectAndWait)),
        "WaitForSingleObjectEx" => Some(fn_addr!(sync::WaitForSingleObjectEx)),
        #[cfg(target_os = "linux")]
        "RegisterWaitForSingleObject" => Some(fn_addr!(sync::registered_wait::RegisterWaitForSingleObject)),
        #[cfg(target_os = "linux")]
        "UnregisterWait" => Some(fn_addr!(sync::registered_wait::UnregisterWait)),
        #[cfg(target_os = "linux")]
        "UnregisterWaitEx" => Some(fn_addr!(sync::registered_wait::UnregisterWaitEx)),
        "WaitForMultipleObjects" => Some(fn_addr!(sync::WaitForMultipleObjects)),
        "WaitForMultipleObjectsEx" => Some(fn_addr!(sync::WaitForMultipleObjectsEx)),
        #[cfg(target_os = "linux")]
        "NtCreateSemaphore" | "ZwCreateSemaphore" => Some(fn_addr!(ntdll::NtCreateSemaphore)),
        #[cfg(target_os = "linux")]
        "NtOpenSemaphore" | "ZwOpenSemaphore" => Some(fn_addr!(ntdll::NtOpenSemaphore)),
        #[cfg(target_os = "linux")]
        "NtQuerySemaphore" | "ZwQuerySemaphore" => Some(fn_addr!(ntdll::NtQuerySemaphore)),
        #[cfg(target_os = "linux")]
        "NtCreateMutant" | "ZwCreateMutant" => Some(fn_addr!(ntdll::NtCreateMutant)),
        #[cfg(target_os = "linux")]
        "NtOpenMutant" | "ZwOpenMutant" => Some(fn_addr!(ntdll::NtOpenMutant)),
        #[cfg(target_os = "linux")]
        "NtReleaseMutant" | "ZwReleaseMutant" => Some(fn_addr!(ntdll::NtReleaseMutant)),
        #[cfg(target_os = "linux")]
        "NtReleaseSemaphore" | "ZwReleaseSemaphore" => Some(fn_addr!(ntdll::NtReleaseSemaphore)),
        #[cfg(target_os = "linux")]
        "NtCreateEvent" | "ZwCreateEvent" => Some(fn_addr!(ntdll::NtCreateEvent)),
        #[cfg(target_os = "linux")]
        "NtOpenEvent" | "ZwOpenEvent" => Some(fn_addr!(ntdll::NtOpenEvent)),
        #[cfg(target_os = "linux")]
        "NtQueryEvent" | "ZwQueryEvent" => Some(fn_addr!(ntdll::NtQueryEvent)),
        #[cfg(target_os = "linux")]
        "NtSetEvent" | "ZwSetEvent" => Some(fn_addr!(ntdll::NtSetEvent)),
        #[cfg(target_os = "linux")]
        "NtSetEventBoostPriority" | "ZwSetEventBoostPriority" => {
            Some(fn_addr!(ntdll::NtSetEventBoostPriority))
        }
        #[cfg(target_os = "linux")]
        "NtResetEvent" | "ZwResetEvent" => Some(fn_addr!(ntdll::NtResetEvent)),
        #[cfg(target_os = "linux")]
        "NtClearEvent" | "ZwClearEvent" => Some(fn_addr!(ntdll::NtClearEvent)),
        #[cfg(target_os = "linux")]
        "NtSignalAndWaitForSingleObject" | "ZwSignalAndWaitForSingleObject" => {
            Some(fn_addr!(ntdll::NtSignalAndWaitForSingleObject))
        }
        #[cfg(target_os = "linux")]
        "NtWaitForSingleObject" => Some(fn_addr!(ntdll::NtWaitForSingleObject)),
        #[cfg(target_os = "linux")]
        "NtWaitForMultipleObjects" => Some(fn_addr!(ntdll::NtWaitForMultipleObjects)),
        #[cfg(target_os = "linux")]
        "NtDelayExecution" | "ZwDelayExecution" => Some(fn_addr!(ntdll::NtDelayExecution)),
        #[cfg(target_os = "linux")]
        "NtYieldExecution" | "ZwYieldExecution" => Some(fn_addr!(ntdll::NtYieldExecution)),
        #[cfg(target_os = "linux")]
        "RtlWaitOnAddress" => Some(fn_addr!(ntdll::RtlWaitOnAddress)),
        #[cfg(target_os = "linux")]
        "RtlWakeAddressSingle" => Some(fn_addr!(sync::WakeByAddressSingle)),
        #[cfg(target_os = "linux")]
        "RtlWakeAddressAll" => Some(fn_addr!(sync::WakeByAddressAll)),
        "WaitOnAddress" => Some(fn_addr!(sync::WaitOnAddress)),
        "WakeByAddressSingle" => Some(fn_addr!(sync::WakeByAddressSingle)),
        "WakeByAddressAll" => Some(fn_addr!(sync::WakeByAddressAll)),
        "AcquireSRWLockExclusive" => Some(fn_addr!(sync::AcquireSRWLockExclusive)),
        "ReleaseSRWLockExclusive" => Some(fn_addr!(sync::ReleaseSRWLockExclusive)),
        "AcquireSRWLockShared" => Some(fn_addr!(sync::AcquireSRWLockShared)),
        "ReleaseSRWLockShared" => Some(fn_addr!(sync::ReleaseSRWLockShared)),
        "TryAcquireSRWLockExclusive" => Some(fn_addr!(sync::TryAcquireSRWLockExclusive)),
        #[cfg(target_os = "linux")]
        "RtlInitializeSRWLock" => Some(fn_addr!(sync::InitializeSRWLock)),
        #[cfg(target_os = "linux")]
        "RtlAcquireSRWLockExclusive" => Some(fn_addr!(sync::AcquireSRWLockExclusive)),
        #[cfg(target_os = "linux")]
        "RtlAcquireSRWLockShared" => Some(fn_addr!(sync::AcquireSRWLockShared)),
        #[cfg(target_os = "linux")]
        "RtlReleaseSRWLockExclusive" => Some(fn_addr!(sync::ReleaseSRWLockExclusive)),
        #[cfg(target_os = "linux")]
        "RtlReleaseSRWLockShared" => Some(fn_addr!(sync::ReleaseSRWLockShared)),
        #[cfg(target_os = "linux")]
        "RtlTryAcquireSRWLockExclusive" => Some(fn_addr!(sync::TryAcquireSRWLockExclusive)),
        #[cfg(target_os = "linux")]
        "RtlTryAcquireSRWLockShared" => Some(fn_addr!(sync::TryAcquireSRWLockShared)),
        "InitializeSRWLock" => Some(fn_addr!(sync::InitializeSRWLock)),
        "TryAcquireSRWLockShared" => Some(fn_addr!(sync::TryAcquireSRWLockShared)),
        "InitializeConditionVariable" => Some(fn_addr!(sync::InitializeConditionVariable)),
        #[cfg(target_os = "linux")]
        "SleepConditionVariableCS" => Some(fn_addr!(sync::SleepConditionVariableCS)),
        "SleepConditionVariableSRW" => Some(fn_addr!(sync::SleepConditionVariableSRW)),
        "WakeConditionVariable" => Some(fn_addr!(sync::WakeConditionVariable)),
        "WakeAllConditionVariable" => Some(fn_addr!(sync::WakeAllConditionVariable)),
        "InitOnceInitialize" => Some(fn_addr!(sync::InitOnceInitialize)),
        "RtlRunOnceInitialize" => Some(fn_addr!(sync::InitOnceInitialize)),
        "RtlRunOnceBeginInitialize" => Some(fn_addr!(sync::RtlRunOnceBeginInitialize)),
        "RtlRunOnceComplete" => Some(fn_addr!(sync::RtlRunOnceComplete)),
        "RtlRunOnceExecuteOnce" => Some(fn_addr!(sync::RtlRunOnceExecuteOnce)),
        "InitOnceBeginInitialize" => Some(fn_addr!(sync::InitOnceBeginInitialize)),
        #[cfg(target_os = "linux")]
        "CreateIoCompletionPort" => Some(fn_addr!(sync::io_completion::CreateIoCompletionPort)),
        #[cfg(target_os = "linux")]
        "PostQueuedCompletionStatus" => Some(fn_addr!(sync::io_completion::PostQueuedCompletionStatus)),
        #[cfg(target_os = "linux")]
        "GetQueuedCompletionStatus" => Some(fn_addr!(sync::io_completion::GetQueuedCompletionStatus)),
        #[cfg(target_os = "linux")]
        "GetQueuedCompletionStatusEx" => Some(fn_addr!(sync::io_completion::GetQueuedCompletionStatusEx)),
        "InitOnceExecuteOnce" => Some(fn_addr!(sync::InitOnceExecuteOnce)),
        "InitOnceComplete" => Some(fn_addr!(sync::InitOnceComplete)),
        "CreateEventExA" => Some(fn_addr!(sync::CreateEventExA)),
        "CreateEventExW" => Some(fn_addr!(sync::CreateEventExW)),
        "CreateMutexExA" => Some(fn_addr!(sync::CreateMutexExA)),
        "CreateMutexExW" => Some(fn_addr!(sync::CreateMutexExW)),
        "CreateSemaphoreA" => Some(fn_addr!(sync::CreateSemaphoreA)),
        "CreateSemaphoreW" => Some(fn_addr!(sync::CreateSemaphoreW)),
        "CreateSemaphoreExA" => Some(fn_addr!(sync::CreateSemaphoreExA)),
        "CreateSemaphoreExW" => Some(fn_addr!(sync::CreateSemaphoreExW)),
        "OpenSemaphoreA" => Some(fn_addr!(sync::OpenSemaphoreA)),
        "OpenSemaphoreW" => Some(fn_addr!(sync::OpenSemaphoreW)),
        "ReleaseSemaphore" => Some(fn_addr!(sync::ReleaseSemaphore)),
        "LoadLibraryA" => Some(fn_addr!(kernel32::LoadLibraryA)),
        "LoadLibraryW" => Some(fn_addr!(kernel32::LoadLibraryW)),
        "LoadLibraryExW" => Some(fn_addr!(kernel32::LoadLibraryExW)),
        "LoadLibraryExA" => Some(fn_addr!(kernel32::LoadLibraryExA)),
        "GlobalAlloc" => Some(fn_addr!(kernel32::GlobalAlloc)),
        "GlobalReAlloc" => Some(fn_addr!(kernel32::GlobalReAlloc)),
        "GlobalHandle" => Some(fn_addr!(kernel32::GlobalHandle)),
        "GlobalFlags" => Some(fn_addr!(kernel32::GlobalFlags)),
        "GlobalLock" => Some(fn_addr!(kernel32::GlobalLock)),
        "GlobalUnlock" => Some(fn_addr!(kernel32::GlobalUnlock)),
        "GlobalSize" => Some(fn_addr!(kernel32::GlobalSize)),
        "GlobalFree" => Some(fn_addr!(kernel32::GlobalFree)),
        "lstrcpynA" => Some(fn_addr!(kernel32::lstrcpynA)),
        "lstrcpynW" => Some(fn_addr!(kernel32::lstrcpynW)),
        #[cfg(target_os = "linux")]
        "strtof" => Some(fn_addr!(msvcrt::strtof)),
        "strtoul" => Some(fn_addr!(msvcrt::strtoul)),
        "strtol" => Some(fn_addr!(msvcrt::strtol)),
        "isspace" => Some(fn_addr!(msvcrt::isspace)),
        "isalpha" => Some(fn_addr!(msvcrt::isalpha)),
        "isdigit" => Some(fn_addr!(msvcrt::isdigit)),
        "isprint" => Some(fn_addr!(msvcrt::isprint)),
        "atoi" | "atol" => Some(fn_addr!(msvcrt::atoi)),
        "strnlen" => Some(fn_addr!(msvcrt::strnlen)),
        "strncat" => Some(fn_addr!(msvcrt::strncat)),
        "isxdigit" => Some(fn_addr!(msvcrt::isxdigit)),
        "_strnicmp" => Some(fn_addr!(msvcrt::_strnicmp)),
        "_strlwr" => Some(fn_addr!(msvcrt::_strlwr)),
        "strncpy" => Some(fn_addr!(msvcrt::strncpy)),
        "ispunct" => Some(fn_addr!(msvcrt::ispunct)),
        "strcspn" => Some(fn_addr!(msvcrt::strcspn)),
        "strlen" => Some(fn_addr!(msvcrt::strlen)),
        "strcpy" => Some(fn_addr!(msvcrt::strcpy)),
        "strcpy_s" => Some(fn_addr!(msvcrt::strcpy_s)),
        "strcat" => Some(fn_addr!(msvcrt::strcat)),
        "tolower" => Some(fn_addr!(msvcrt::tolower)),
        "toupper" => Some(fn_addr!(msvcrt::toupper)),
        "wcslen" => Some(fn_addr!(msvcrt::wcslen)),
        "wcscpy" => Some(fn_addr!(msvcrt::wcscpy)),
        "strcmp" => Some(fn_addr!(msvcrt::strcmp)),
        "strncmp" => Some(fn_addr!(msvcrt::strncmp)),
        "_stricmp" | "_mbsicmp" => Some(fn_addr!(msvcrt::_stricmp)),
        "lstrlenW" => Some(fn_addr!(kernel32::lstrlenW)),
        "lstrcatW" => Some(fn_addr!(kernel32::lstrcatW)),
        "lstrcpyW" => Some(fn_addr!(kernel32::lstrcpyW)),
        "QueryPerformanceFrequency" => Some(fn_addr!(kernel32::QueryPerformanceFrequency)),
        "GdiFlush" => Some(fn_addr!(user32::GdiFlush)),
        "GetFileType" => Some(fn_addr!(storage::GetFileType)),
        #[cfg(target_os = "linux")]
        "CreateNamedPipeA" => Some(fn_addr!(storage::CreateNamedPipeA)),
        #[cfg(target_os = "linux")]
        "CreateNamedPipeW" => Some(fn_addr!(storage::CreateNamedPipeW)),
        #[cfg(target_os = "linux")]
        "ConnectNamedPipe" => Some(fn_addr!(storage::ConnectNamedPipe)),
        #[cfg(target_os = "linux")]
        "CancelIoEx" => Some(fn_addr!(storage::named_pipe::CancelIoEx)),
        #[cfg(target_os = "linux")]
        "ReadDirectoryChangesW" => Some(fn_addr!(storage::directory_changes::ReadDirectoryChangesW)),
        #[cfg(target_os = "linux")]
        "GetOverlappedResult" => Some(fn_addr!(storage::GetOverlappedResult)),
        #[cfg(target_os = "linux")]
        "CancelIo" => Some(fn_addr!(storage::named_pipe::CancelIo)),
        #[cfg(target_os = "linux")]
        "BCryptOpenAlgorithmProvider" => Some(fn_addr!(bcrypt::BCryptOpenAlgorithmProvider)),
        #[cfg(target_os = "linux")]
        "BCryptGetProperty" => Some(fn_addr!(bcrypt::BCryptGetProperty)),
        #[cfg(target_os = "linux")]
        "BCryptCreateHash" => Some(fn_addr!(bcrypt::BCryptCreateHash)),
        #[cfg(target_os = "linux")]
        "BCryptHashData" => Some(fn_addr!(bcrypt::BCryptHashData)),
        #[cfg(target_os = "linux")]
        "BCryptFinishHash" => Some(fn_addr!(bcrypt::BCryptFinishHash)),
        #[cfg(target_os = "linux")]
        "BCryptDestroyHash" => Some(fn_addr!(bcrypt::BCryptDestroyHash)),
        #[cfg(target_os = "linux")]
        "BCryptCloseAlgorithmProvider" => Some(fn_addr!(bcrypt::BCryptCloseAlgorithmProvider)),
        #[cfg(target_os = "linux")]
        "BCryptEnumContextFunctions" => Some(fn_addr!(bcrypt::BCryptEnumContextFunctions)),
        #[cfg(target_os = "linux")]
        "WinVerifyTrust" => Some(fn_addr!(wintrust::WinVerifyTrust)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        "wsprintfW" => Some(fn_addr!(user32::wsprintfW)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        "wvsprintfW" => Some(fn_addr!(user32::wvsprintfW)),
        #[cfg(target_os = "linux")]
        "GetFileVersionInfoW" => Some(fn_addr!(version::GetFileVersionInfoW)),
        #[cfg(target_os = "linux")]
        "GetMenuItemID" => Some(fn_addr!(user32::linux_ui::GetMenuItemID)),
        #[cfg(target_os = "linux")]
        "FindWindowW" => Some(fn_addr!(user32::FindWindowW)),
        #[cfg(target_os = "linux")]
        "GetClassNameW" => Some(fn_addr!(user32::GetClassNameW)),
        #[cfg(target_os = "linux")]
        "SetCoalescableTimer" => Some(fn_addr!(user32::SetCoalescableTimer)),
        #[cfg(target_os = "linux")]
        "GetDpiForSystem" => Some(fn_addr!(user32::GetDpiForSystem)),
        #[cfg(target_os = "linux")]
        "GetSystemMetricsForDpi" => Some(fn_addr!(user32::GetSystemMetricsForDpi)),
        #[cfg(target_os = "linux")]
        "AdjustWindowRectExForDpi" => Some(fn_addr!(user32::AdjustWindowRectExForDpi)),
        #[cfg(target_os = "linux")]
        "GetWindowDpiAwarenessContext" => Some(fn_addr!(user32::GetWindowDpiAwarenessContext)),
        #[cfg(target_os = "linux")]
        "AreDpiAwarenessContextsEqual" => Some(fn_addr!(user32::AreDpiAwarenessContextsEqual)),
        #[cfg(target_os = "linux")]
        "GetScaleFactorForMonitor" => Some(fn_addr!(user32::GetScaleFactorForMonitor)),
        #[cfg(target_os = "linux")]
        "GetNativeSystemInfo" => Some(fn_addr!(kernel32::GetNativeSystemInfo)),
        #[cfg(target_os = "linux")]
        "AreFileApisANSI" => Some(fn_addr!(kernel32::AreFileApisANSI)),
        #[cfg(target_os = "linux")]
        "GetSystemTimePreciseAsFileTime" => Some(fn_addr!(kernel32::GetSystemTimePreciseAsFileTime)),
        #[cfg(target_os = "linux")]
        "RtlGetNtVersionNumbers" => Some(fn_addr!(kernel32::RtlGetNtVersionNumbers)),
        #[cfg(target_os = "linux")]
        "GetProductInfo" => Some(fn_addr!(kernel32::GetProductInfo)),
        "PathIsNetworkPathW" => Some(fn_addr!(storage::PathIsNetworkPathW)),
        #[cfg(target_os = "linux")]
        "PathIsRelativeW" => Some(fn_addr!(storage::PathIsRelativeW)),
        #[cfg(target_os = "linux")]
        "OleInitialize" => Some(fn_addr!(ole::OleInitialize)),
        #[cfg(target_os = "linux")]
        "OleUninitialize" => Some(fn_addr!(ole::OleUninitialize)),
        #[cfg(target_os = "linux")]
        "FlsGetValue2" => Some(fn_addr!(kernel32::FlsGetValue2)),
        #[cfg(target_os = "linux")]
        "GetUserDefaultLocaleName" => Some(fn_addr!(kernel32::linux_nls::GetUserDefaultLocaleName)),
        #[cfg(target_os = "linux")]
        "IsValidLocaleName" => Some(fn_addr!(kernel32::linux_nls::IsValidLocaleName)),
        #[cfg(target_os = "linux")]
        "LCIDToLocaleName" => Some(fn_addr!(kernel32::linux_nls::LCIDToLocaleName)),
        #[cfg(target_os = "linux")]
        "LocaleNameToLCID" => Some(fn_addr!(kernel32::linux_nls::LocaleNameToLCID)),
        #[cfg(target_os = "linux")]
        "EnumSystemLocalesEx" => Some(fn_addr!(kernel32::linux_nls::EnumSystemLocalesEx)),
        #[cfg(target_os = "linux")]
        "GetLocaleInfoEx" => Some(fn_addr!(kernel32::linux_nls::GetLocaleInfoEx)),
        #[cfg(any(windows, target_os = "linux"))]
        "SystemTimeToTzSpecificLocalTimeEx" => Some(fn_addr!(kernel32::SystemTimeToTzSpecificLocalTimeEx)),
        #[cfg(any(windows, target_os = "linux"))]
        "TzSpecificLocalTimeToSystemTimeEx" => Some(fn_addr!(kernel32::TzSpecificLocalTimeToSystemTimeEx)),
        #[cfg(any(target_os = "linux", windows))]
        "TzSpecificLocalTimeToSystemTime" => Some(fn_addr!(kernel32::TzSpecificLocalTimeToSystemTime)),
        #[cfg(any(windows, target_os = "linux"))]
        "SystemTimeToTzSpecificLocalTime" => Some(fn_addr!(kernel32::SystemTimeToTzSpecificLocalTime)),
        #[cfg(target_os = "linux")]
        "GetTimeFormatEx" => Some(fn_addr!(kernel32::linux_nls::GetTimeFormatEx)),
        #[cfg(target_os = "linux")]
        "GetDateFormatEx" => Some(fn_addr!(kernel32::linux_nls::GetDateFormatEx)),
        #[cfg(target_os = "linux")]
        "GetBufferedPaintBits" => Some(fn_addr!(user32::GetBufferedPaintBits)),
        #[cfg(target_os = "linux")]
        "BufferedPaintClear" => Some(fn_addr!(user32::BufferedPaintClear)),
        #[cfg(target_os = "linux")]
        "BufferedPaintSetAlpha" => Some(fn_addr!(user32::BufferedPaintSetAlpha)),
        #[cfg(target_os = "linux")]
        "BeginBufferedAnimation" => Some(fn_addr!(user32::BeginBufferedAnimation)),
        #[cfg(target_os = "linux")]
        "EndBufferedAnimation" => Some(fn_addr!(user32::EndBufferedAnimation)),
        #[cfg(target_os = "linux")]
        "BufferedPaintRenderAnimation" => Some(fn_addr!(user32::BufferedPaintRenderAnimation)),
        #[cfg(target_os = "linux")]
        "BufferedPaintStopAllAnimations" => Some(fn_addr!(user32::BufferedPaintStopAllAnimations)),
        #[cfg(target_os = "linux")]
        "BufferedPaintInit" => Some(fn_addr!(user32::BufferedPaintInit)),
        #[cfg(target_os = "linux")]
        "BufferedPaintUnInit" => Some(fn_addr!(user32::BufferedPaintUnInit)),
        #[cfg(target_os = "linux")]
        "BeginBufferedPaint" => Some(fn_addr!(user32::BeginBufferedPaint)),
        #[cfg(target_os = "linux")]
        "EndBufferedPaint" => Some(fn_addr!(user32::EndBufferedPaint)),
        #[cfg(target_os = "linux")]
        "GetBufferedPaintDC" => Some(fn_addr!(user32::GetBufferedPaintDC)),
        #[cfg(target_os = "linux")]
        "GetBufferedPaintTargetDC" => Some(fn_addr!(user32::GetBufferedPaintTargetDC)),
        #[cfg(target_os = "linux")]
        "GetBufferedPaintTargetRect" => Some(fn_addr!(user32::GetBufferedPaintTargetRect)),
        #[cfg(target_os = "linux")]
        "InitializeFlatSB" => Some(fn_addr!(user32::InitializeFlatSB)),
        #[cfg(target_os = "linux")]
        "UninitializeFlatSB" => Some(fn_addr!(user32::UninitializeFlatSB)),
        #[cfg(target_os = "linux")]
        "FlatSB_GetScrollProp" => Some(fn_addr!(user32::FlatSB_GetScrollProp)),
        #[cfg(target_os = "linux")]
        "FlatSB_SetScrollProp" => Some(fn_addr!(user32::FlatSB_SetScrollProp)),
        #[cfg(target_os = "linux")]
        "FlatSB_GetScrollPos" | "GetScrollPos" => Some(fn_addr!(user32::GetScrollPos)),
        #[cfg(target_os = "linux")]
        "FlatSB_SetScrollPos" => Some(fn_addr!(user32::SetScrollPos)),
        #[cfg(target_os = "linux")]
        "FlatSB_SetScrollInfo" => Some(fn_addr!(user32::SetScrollInfo)),
        #[cfg(target_os = "linux")]
        "FlatSB_GetScrollInfo" => Some(fn_addr!(user32::GetScrollInfo)),
        #[cfg(target_os = "linux")]
        "FlatSB_SetScrollRange" => Some(fn_addr!(user32::SetScrollRange)),
        #[cfg(target_os = "linux")]
        "SetScrollRange" => Some(fn_addr!(user32::SetScrollRange)),
        #[cfg(target_os = "linux")]
        "FlatSB_GetScrollRange" => Some(fn_addr!(user32::GetScrollRange)),
        #[cfg(target_os = "linux")]
        "GetScrollRange" => Some(fn_addr!(user32::GetScrollRange)),
        #[cfg(target_os = "linux")]
        "SetScrollInfo" => Some(fn_addr!(user32::linux_scroll::SetScrollInfo)),
        #[cfg(target_os = "linux")]
        "GetScrollInfo" => Some(fn_addr!(user32::linux_scroll::GetScrollInfo)),
        #[cfg(target_os = "linux")]
        "SetCaretPos" => Some(fn_addr!(user32::linux_caret::SetCaretPos)),
        #[cfg(target_os = "linux")]
        "GetCaretPos" => Some(fn_addr!(user32::GetCaretPos)),
        #[cfg(target_os = "linux")]
        "HideCaret" => Some(fn_addr!(user32::linux_caret::HideCaret)),
        #[cfg(target_os = "linux")]
        "ShowCaret" => Some(fn_addr!(user32::linux_caret::ShowCaret)),
        #[cfg(target_os = "linux")]
        "DestroyCaret" => Some(fn_addr!(user32::linux_caret::DestroyCaret)),
        #[cfg(target_os = "linux")]
        "CreateCaret" => Some(fn_addr!(user32::linux_caret::CreateCaret)),
        #[cfg(target_os = "linux")]
        "GetCaretBlinkTime" => Some(fn_addr!(user32::linux_caret::GetCaretBlinkTime)),
        #[cfg(target_os = "linux")]
        "SetCaretBlinkTime" => Some(fn_addr!(user32::linux_caret::SetCaretBlinkTime)),
        #[cfg(target_os = "linux")]
        "MapWindowPoints" => Some(fn_addr!(user32::MapWindowPoints)),
        #[cfg(target_os = "linux")]
        "ChangeWindowMessageFilterEx" => Some(fn_addr!(user32::ChangeWindowMessageFilterEx)),
        #[cfg(target_os = "linux")]
        "PathCanonicalizeW" => Some(fn_addr!(storage::PathCanonicalizeW)),
        #[cfg(target_os = "linux")]
        "CreateBitmap" => Some(fn_addr!(user32::linux_gdi::CreateBitmap)),
        #[cfg(target_os = "linux")]
        "GetUpdateRgn" => Some(fn_addr!(user32::linux_gdi::GetUpdateRgn)),
        #[cfg(target_os = "linux")]
        "CreateRectRgnIndirect" => Some(fn_addr!(user32::linux_gdi::CreateRectRgnIndirect)),
        #[cfg(target_os = "linux")]
        "IntersectClipRect" => Some(fn_addr!(user32::linux_gdi::IntersectClipRect)),
        #[cfg(target_os = "linux")]
        "RestoreDC" => Some(fn_addr!(user32::linux_gdi::RestoreDC)),
        #[cfg(target_os = "linux")]
        "SaveDC" => Some(fn_addr!(user32::linux_gdi::SaveDC)),
        #[cfg(target_os = "linux")]
        "GetWindowSubclass" => Some(fn_addr!(user32::linux_subclass::GetWindowSubclass)),
        #[cfg(target_os = "linux")]
        "RemoveWindowSubclass" => Some(fn_addr!(user32::linux_subclass::RemoveWindowSubclass)),
        #[cfg(target_os = "linux")]
        "GetStringTypeExW" => Some(fn_addr!(kernel32::linux_nls::GetStringTypeExW)),
        #[cfg(target_os = "linux")]
        "LCMapStringEx" => Some(fn_addr!(kernel32::linux_nls::LCMapStringEx)),
        #[cfg(target_os = "linux")]
        "CompareStringEx" => Some(fn_addr!(kernel32::linux_nls::CompareStringEx)),
        #[cfg(target_os = "linux")]
        "FreeSid" => Some(fn_addr!(advapi32::FreeSid)),
        #[cfg(target_os = "linux")]
        "AllocateAndInitializeSid" => Some(fn_addr!(advapi32::AllocateAndInitializeSid)),
        "UnregisterApplicationRestart" => Some(fn_addr!(kernel32::UnregisterApplicationRestart)),
        "GetApplicationRestartSettings" => Some(fn_addr!(kernel32::GetApplicationRestartSettings)),
        #[cfg(any(target_os = "linux", windows))]
        "FindNextStreamW" => Some(fn_addr!(storage::FindNextStreamW)),
        #[cfg(any(target_os = "linux", windows))]
        "FindFirstStreamW" => Some(fn_addr!(storage::FindFirstStreamW)),
        #[cfg(target_os = "linux")]
        "WinHttpGetIEProxyConfigForCurrentUser" => Some(fn_addr!(winhttp::WinHttpGetIEProxyConfigForCurrentUser)),
        #[cfg(target_os = "linux")]
        "InternetCrackUrlW" => Some(fn_addr!(wininet::InternetCrackUrlW)),
        #[cfg(target_os = "linux")]
        "EnableThemeDialogTexture" => Some(fn_addr!(user32::EnableThemeDialogTexture)),
        #[cfg(target_os = "linux")]
        "SetWindowTheme" => Some(fn_addr!(user32::SetWindowTheme)),
        #[cfg(target_os = "linux")]
        "DwmGetColorizationColor" => Some(fn_addr!(user32::DwmGetColorizationColor)),
        #[cfg(target_os = "linux")]
        "DwmGetCompositionTimingInfo" => Some(fn_addr!(user32::DwmGetCompositionTimingInfo)),
        #[cfg(target_os = "linux")]
        "RemoveClipboardFormatListener" => Some(fn_addr!(user32::RemoveClipboardFormatListener)),
        #[cfg(target_os = "linux")]
        "AddClipboardFormatListener" => Some(fn_addr!(user32::AddClipboardFormatListener)),
        #[cfg(target_os = "linux")]
        "LockWindowUpdate" => Some(fn_addr!(user32::LockWindowUpdate)),
        #[cfg(target_os = "linux")]
        "GdiAlphaBlend" | "AlphaBlend" => Some(fn_addr!(user32::linux_gdi::GdiAlphaBlend)),
        #[cfg(target_os = "linux")]
        "SetDefaultDllDirectories" => Some(fn_addr!(kernel32::SetDefaultDllDirectories)),
        #[cfg(target_os = "linux")]
        "AddDllDirectory" => Some(fn_addr!(kernel32::AddDllDirectory)),
        #[cfg(target_os = "linux")]
        "RemoveDllDirectory" => Some(fn_addr!(kernel32::RemoveDllDirectory)),
        #[cfg(target_os = "linux")]
        "AssocQueryStringW" => Some(fn_addr!(shell32::AssocQueryStringW)),
        #[cfg(target_os = "linux")]
        "ImageList_Remove" => Some(fn_addr!(user32::linux_imagelist::ImageList_Remove)),
        #[cfg(target_os = "linux")]
        "ImageList_SetIconSize" => Some(fn_addr!(user32::linux_imagelist::ImageList_SetIconSize)),
        #[cfg(target_os = "linux")]
        "ImmGetContext" => Some(fn_addr!(user32::ImmGetContext)),
        #[cfg(target_os = "linux")]
        "RevokeDragDrop" => Some(fn_addr!(ole::RevokeDragDrop)),
        #[cfg(target_os = "linux")]
        "RegisterDragDrop" => Some(fn_addr!(ole::RegisterDragDrop)),
        #[cfg(target_os = "linux")]
        "CryptMsgGetParam" => Some(fn_addr!(crypt32::CryptMsgGetParam)),
        #[cfg(target_os = "linux")]
        "CertCloseStore" => Some(fn_addr!(crypt32::CertCloseStore)),
        #[cfg(target_os = "linux")]
        "CryptProtectMemory" => Some(fn_addr!(crypt32::CryptProtectMemory)),
        #[cfg(target_os = "linux")]
        "CryptUnprotectMemory" => Some(fn_addr!(crypt32::CryptUnprotectMemory)),
        #[cfg(target_os = "linux")]
        "CryptMsgClose" => Some(fn_addr!(crypt32::CryptMsgClose)),
        #[cfg(target_os = "linux")]
        "CryptQueryObject" => Some(fn_addr!(crypt32::CryptQueryObject)),
        "GetLastError" => Some(fn_addr!(kernel32::GetLastError)),
        "SetLastError" => Some(fn_addr!(kernel32::SetLastError)),
        "GetModuleFileNameW" => Some(fn_addr!(kernel32::GetModuleFileNameW)),
        #[cfg(target_os = "linux")]
        "GetVersionExA" => Some(fn_addr!(kernel32::GetVersionExA)),
        "GetVersionExW" => Some(fn_addr!(kernel32::GetVersionExW)),
        "VerifyVersionInfoW" => Some(fn_addr!(kernel32::VerifyVersionInfoW)),
        "VerSetConditionMask" => Some(fn_addr!(kernel32::VerSetConditionMask)),
        "GetWindowsDirectoryW" => Some(fn_addr!(storage::GetWindowsDirectoryW)),
        "HeapQueryInformation" => Some(fn_addr!(kernel32::HeapQueryInformation)),
        "HeapSetInformation" => Some(fn_addr!(kernel32::HeapSetInformation)),
        "LoadStringW" => Some(fn_addr!(kernel32::LoadStringW)),
        "LoadStringA" => Some(fn_addr!(kernel32::LoadStringA)),
        "FindResourceW" => Some(fn_addr!(kernel32::FindResourceW)),
        "FindResourceA" => Some(fn_addr!(kernel32::FindResourceA)),
        "FindResourceExW" => Some(fn_addr!(kernel32::FindResourceExW)),
        "FindResourceExA" => Some(fn_addr!(kernel32::FindResourceExA)),
        "EnumResourceTypesW" => Some(fn_addr!(resources::EnumResourceTypesW)),
        "EnumResourceTypesA" => Some(fn_addr!(resources::EnumResourceTypesA)),
        "EnumResourceNamesW" => Some(fn_addr!(resources::EnumResourceNamesW)),
        "EnumResourceNamesA" => Some(fn_addr!(resources::EnumResourceNamesA)),
        "EnumResourceLanguagesW" => Some(fn_addr!(resources::EnumResourceLanguagesW)),
        "EnumResourceLanguagesA" => Some(fn_addr!(resources::EnumResourceLanguagesA)),
        "FreeResource" => Some(fn_addr!(kernel32::FreeResource)),
        "LoadResource" => Some(fn_addr!(kernel32::LoadResource)),
        "LockResource" => Some(fn_addr!(kernel32::LockResource)),
        "SizeofResource" => Some(fn_addr!(kernel32::SizeofResource)),
        "LocalAlloc" => Some(fn_addr!(kernel32::LocalAlloc)),
        "LocalFree" => Some(fn_addr!(kernel32::LocalFree)),
        "LocalLock" => Some(fn_addr!(kernel32::LocalLock)),
        "LocalUnlock" => Some(fn_addr!(kernel32::LocalUnlock)),
        "LocalSize" => Some(fn_addr!(kernel32::LocalSize)),
        "LocalReAlloc" => Some(fn_addr!(kernel32::LocalReAlloc)),
        "GetModuleFileNameA" => Some(fn_addr!(kernel32::GetModuleFileNameA)),
        "K32GetModuleFileNameExW" => Some(fn_addr!(kernel32::K32GetModuleFileNameExW)),
        "MulDiv" => Some(fn_addr!(kernel32::MulDiv)),
        "CompareStringOrdinal" => Some(fn_addr!(kernel32::CompareStringOrdinal)),
        "FindStringOrdinal" => Some(fn_addr!(kernel32::FindStringOrdinal)),
        "lstrcmpiW" => Some(fn_addr!(kernel32::lstrcmpiW)),
        "FoldStringW" => Some(fn_addr!(kernel32::FoldStringW)),
        "OutputDebugStringA" => Some(fn_addr!(kernel32::OutputDebugStringA)),
        "OutputDebugStringW" => Some(fn_addr!(kernel32::OutputDebugStringW)),
        "DebugBreak" | "DbgBreakPoint" | "DbgUserBreakPoint" => Some(fn_addr!(kernel32::DebugBreak)),
        "GetUserDefaultUILanguage" => Some(fn_addr!(kernel32::GetUserDefaultUILanguage)),
        #[cfg(target_os = "linux")]
        "SetThreadPreferredUILanguages" => Some(fn_addr!(kernel32::SetThreadPreferredUILanguages)),
        #[cfg(target_os = "linux")]
        "GetThreadPreferredUILanguages" => Some(fn_addr!(kernel32::GetThreadPreferredUILanguages)),
        #[cfg(target_os = "linux")]
        "IsValidLocale" => Some(fn_addr!(kernel32::IsValidLocale)),
        "GetLocaleInfoA" => Some(fn_addr!(kernel32::GetLocaleInfoA)),
        "GetLocaleInfoW" => Some(fn_addr!(kernel32::GetLocaleInfoW)),
        "FindNLSString" => Some(fn_addr!(kernel32::FindNLSString)),
        "GetLocalTime" => Some(fn_addr!(kernel32::GetLocalTime)),
        "GetDateFormatW" => Some(fn_addr!(kernel32::GetDateFormatW)),
        "GetTimeFormatW" => Some(fn_addr!(kernel32::GetTimeFormatW)),
        "GetProcessMitigationPolicy" => Some(fn_addr!(kernel32::GetProcessMitigationPolicy)),
        #[cfg(target_os = "linux")]
        "SetProcessMitigationPolicy" => Some(fn_addr!(kernel32::SetProcessMitigationPolicy)),
        "OpenProcessToken" => Some(fn_addr!(kernel32::OpenProcessToken)),
        #[cfg(target_os = "linux")]
        "GetUserProfileDirectoryW" => Some(fn_addr!(kernel32::GetUserProfileDirectoryW)),
        #[cfg(target_os = "linux")]
        "RegisterGPNotification" => Some(fn_addr!(advapi32::group_policy::RegisterGPNotification)),
        #[cfg(target_os = "linux")]
        "UnregisterGPNotification" => Some(fn_addr!(advapi32::group_policy::UnregisterGPNotification)),
        #[cfg(target_os = "linux")]
        "GetUserNameW" => Some(fn_addr!(kernel32::GetUserNameW)),
        #[cfg(target_os = "linux")]
        "CreateRestrictedToken" => Some(fn_addr!(kernel32::linux_tokens::CreateRestrictedToken)),
        #[cfg(target_os = "linux")]
        "CheckTokenMembership" => Some(fn_addr!(kernel32::linux_tokens::CheckTokenMembership)),
        #[cfg(target_os = "linux")]
        "AdjustTokenPrivileges" => Some(fn_addr!(kernel32::linux_tokens::AdjustTokenPrivileges)),
        #[cfg(target_os = "linux")]
        "DuplicateTokenEx" => Some(fn_addr!(kernel32::linux_tokens::DuplicateTokenEx)),
        #[cfg(target_os = "linux")]
        "SetTokenInformation" => Some(fn_addr!(kernel32::linux_tokens::SetTokenInformation)),
        "GetSidSubAuthorityCount" => Some(fn_addr!(advapi32::GetSidSubAuthorityCount)),
        "GetSidSubAuthority" => Some(fn_addr!(advapi32::GetSidSubAuthority)),
        "GetTokenInformation" => Some(fn_addr!(kernel32::GetTokenInformation)),
        "CreateThreadpoolTimer" => Some(fn_addr!(kernel32::CreateThreadpoolTimer)),
        "SetThreadpoolTimer" => Some(fn_addr!(kernel32::SetThreadpoolTimer)),
        "SetThreadpoolTimerEx" => Some(fn_addr!(kernel32::SetThreadpoolTimerEx)),
        "IsThreadpoolTimerSet" => Some(fn_addr!(kernel32::IsThreadpoolTimerSet)),
        "WaitForThreadpoolTimerCallbacks" => {
            Some(fn_addr!(kernel32::WaitForThreadpoolTimerCallbacks))
        }
        "CloseThreadpoolTimer" => Some(fn_addr!(kernel32::CloseThreadpoolTimer)),
        "CreateProcessW" => Some(fn_addr!(kernel32::CreateProcessW)),
        "CreateProcessAsUserW" => Some(fn_addr!(kernel32::CreateProcessAsUserW)),
        #[cfg(target_os = "linux")]
        "AssignProcessToJobObject" => Some(fn_addr!(kernel32::linux_jobs::AssignProcessToJobObject)),
        #[cfg(target_os = "linux")]
        "QueryInformationJobObject" => Some(fn_addr!(kernel32::linux_jobs::QueryInformationJobObject)),
        #[cfg(target_os = "linux")]
        "TerminateJobObject" => Some(fn_addr!(kernel32::linux_jobs::TerminateJobObject)),
        #[cfg(target_os = "linux")]
        "SetInformationJobObject" => Some(fn_addr!(kernel32::linux_jobs::SetInformationJobObject)),
        #[cfg(target_os = "linux")]
        "CreateJobObjectW" => Some(fn_addr!(kernel32::linux_jobs::CreateJobObjectW)),
        "IsTextUnicode" => Some(fn_addr!(kernel32::IsTextUnicode)),
        "VirtualAlloc" => Some(fn_addr!(kernel32::VirtualAlloc)),
        "VirtualFree" => Some(fn_addr!(kernel32::VirtualFree)),
        #[cfg(target_os = "linux")]
        "VirtualAllocEx" => Some(fn_addr!(kernel32::VirtualAllocEx)),
        #[cfg(target_os = "linux")]
        "VirtualFreeEx" => Some(fn_addr!(kernel32::VirtualFreeEx)),
        #[cfg(target_os = "linux")]
        "WriteProcessMemory" => Some(fn_addr!(kernel32::WriteProcessMemory)),
        "ReadProcessMemory" => Some(fn_addr!(kernel32::ReadProcessMemory)),
        "QueueUserWorkItem" => Some(fn_addr!(kernel32::QueueUserWorkItem)),
        "CreateThread" => Some(fn_addr!(kernel32::CreateThread)),
        "GetExitCodeThread" => Some(fn_addr!(kernel32::GetExitCodeThread)),
        #[cfg(target_os = "linux")]
        "FreeLibraryAndExitThread" => Some(fn_addr!(kernel32::FreeLibraryAndExitThread)),
        "ExitThread" => Some(fn_addr!(kernel32::ExitThread)),
        "SwitchToThread" => Some(fn_addr!(kernel32::SwitchToThread)),
        "SetThreadPriority" => Some(fn_addr!(kernel32::SetThreadPriority)),
        "GetThreadPriority" => Some(fn_addr!(kernel32::GetThreadPriority)),
        #[cfg(target_os = "linux")]
        "GetPriorityClass" => Some(fn_addr!(kernel32::GetPriorityClass)),
        #[cfg(target_os = "linux")]
        "SetPriorityClass" => Some(fn_addr!(kernel32::SetPriorityClass)),
        "OpenThread" => Some(fn_addr!(kernel32::OpenThread)),
        "ResumeThread" => Some(fn_addr!(kernel32::ResumeThread)),
        "GetExitCodeProcess" => Some(fn_addr!(kernel32::GetExitCodeProcess)),
        "InitializeProcThreadAttributeList" => {
            Some(fn_addr!(kernel32::InitializeProcThreadAttributeList))
        }
        "UpdateProcThreadAttribute" => Some(fn_addr!(kernel32::UpdateProcThreadAttribute)),
        "DeleteProcThreadAttributeList" => Some(fn_addr!(kernel32::DeleteProcThreadAttributeList)),
        "DuplicateHandle" => Some(fn_addr!(kernel32::DuplicateHandle)),
        #[cfg(target_os = "linux")]
        "OpenProcess" => Some(fn_addr!(kernel32::OpenProcess)),
        #[cfg(target_os = "linux")]
        "SetHandleInformation" => Some(fn_addr!(storage::SetHandleInformation)),
        #[cfg(target_os = "linux")]
        "GetHandleInformation" => Some(fn_addr!(storage::GetHandleInformation)),
        "SetErrorMode" => Some(fn_addr!(kernel32::SetErrorMode)),
        "GetErrorMode" => Some(fn_addr!(kernel32::GetErrorMode)),
        "GetThreadErrorMode" => Some(fn_addr!(kernel32::GetThreadErrorMode)),
        "SetThreadErrorMode" => Some(fn_addr!(kernel32::SetThreadErrorMode)),
        #[cfg(target_os = "linux")]
        "GetPackageFamilyName" => Some(fn_addr!(kernel32::GetPackageFamilyName)),
        "GetThreadLocale" => Some(fn_addr!(kernel32::GetThreadLocale)),
        "ConvertDefaultLocale" => Some(fn_addr!(kernel32::ConvertDefaultLocale)),
        "SetThreadLocale" => Some(fn_addr!(kernel32::SetThreadLocale)),
        "GetUserDefaultLCID" => Some(fn_addr!(kernel32::GetUserDefaultLCID)),
        "GetUserDefaultLangID" => Some(fn_addr!(kernel32::GetUserDefaultLangID)),
        "GetVersion" => Some(fn_addr!(kernel32::GetVersion)),
        "GetSystemTime" => Some(fn_addr!(kernel32::GetSystemTime)),
        "SetLocalTime" => Some(fn_addr!(kernel32::SetLocalTime)),
        "SystemTimeToFileTime" => Some(fn_addr!(kernel32::SystemTimeToFileTime)),
        "FileTimeToSystemTime" => Some(fn_addr!(kernel32::FileTimeToSystemTime)),
        #[cfg(any(target_os = "linux", windows))]
        "FileTimeToDosDateTime" => Some(fn_addr!(kernel32::FileTimeToDosDateTime)),
        #[cfg(any(target_os = "linux", windows))]
        "DosDateTimeToFileTime" => Some(fn_addr!(kernel32::DosDateTimeToFileTime)),
        #[cfg(any(target_os = "linux", windows))]
        "LocalFileTimeToFileTime" => Some(fn_addr!(kernel32::LocalFileTimeToFileTime)),
        "FileTimeToLocalFileTime" => Some(fn_addr!(kernel32::FileTimeToLocalFileTime)),
        "CompareFileTime" => Some(fn_addr!(kernel32::CompareFileTime)),
        #[cfg(any(target_os = "linux", windows))]
        "GetNumaAvailableMemoryNode" => Some(fn_addr!(kernel32::GetNumaAvailableMemoryNode)),
        #[cfg(any(target_os = "linux", windows))]
        "GetNumaAvailableMemoryNodeEx" => Some(fn_addr!(kernel32::GetNumaAvailableMemoryNodeEx)),
        "GetNumaHighestNodeNumber" => Some(fn_addr!(kernel32::GetNumaHighestNodeNumber)),
        #[cfg(any(target_os = "linux", windows))]
        "GetNumaNodeProcessorMask" => Some(fn_addr!(kernel32::GetNumaNodeProcessorMask)),
        #[cfg(any(target_os = "linux", windows))]
        "GetNumaProcessorNode" => Some(fn_addr!(kernel32::GetNumaProcessorNode)),
        #[cfg(any(target_os = "linux", windows))]
        "GetNumaProcessorNodeEx" => Some(fn_addr!(kernel32::GetNumaProcessorNodeEx)),
        "GetNumaNodeProcessorMaskEx" => Some(fn_addr!(kernel32::GetNumaNodeProcessorMaskEx)),
        #[cfg(any(target_os = "linux", windows))]
        "GetCurrentProcessorNumber" => Some(fn_addr!(kernel32::GetCurrentProcessorNumber)),
        #[cfg(any(target_os = "linux", windows))]
        "GetCurrentProcessorNumberEx" => Some(fn_addr!(kernel32::GetCurrentProcessorNumberEx)),
        #[cfg(windows)]
        "GetActiveProcessorCount" => Some(fn_addr!(kernel32::GetActiveProcessorCount)),
        #[cfg(windows)]
        "GetMaximumProcessorCount" => Some(fn_addr!(kernel32::GetMaximumProcessorCount)),
        #[cfg(windows)]
        "GetActiveProcessorGroupCount" => Some(fn_addr!(kernel32::GetActiveProcessorGroupCount)),
        #[cfg(windows)]
        "GetMaximumProcessorGroupCount" => Some(fn_addr!(kernel32::GetMaximumProcessorGroupCount)),
        #[cfg(target_os = "linux")]
        "GetActiveProcessorCount" | "GetMaximumProcessorCount" => Some(fn_addr!(kernel32::GetActiveProcessorCount)),
        #[cfg(target_os = "linux")]
        "GetActiveProcessorGroupCount" | "GetMaximumProcessorGroupCount" =>
            Some(fn_addr!(kernel32::GetActiveProcessorGroupCount)),
        #[cfg(any(target_os = "linux", windows))]
        "SetThreadAffinityMask" => Some(fn_addr!(kernel32::SetThreadAffinityMask)),
        #[cfg(any(target_os = "linux", windows))]
        "SetThreadGroupAffinity" => Some(fn_addr!(kernel32::SetThreadGroupAffinity)),
        #[cfg(any(target_os = "linux", windows))]
        "GetProcessAffinityMask" => Some(fn_addr!(kernel32::GetProcessAffinityMask)),
        #[cfg(any(target_os = "linux", windows))]
        "GetProcessGroupAffinity" => Some(fn_addr!(kernel32::GetProcessGroupAffinity)),
        #[cfg(any(target_os = "linux", windows))]
        "GetLogicalProcessorInformation" => Some(fn_addr!(kernel32::GetLogicalProcessorInformation)),
        #[cfg(any(target_os = "linux", windows))]
        "GetLogicalProcessorInformationEx" => Some(fn_addr!(kernel32::GetLogicalProcessorInformationEx)),
        #[cfg(any(target_os = "linux", windows))]
        "SetProcessAffinityMask" => Some(fn_addr!(kernel32::SetProcessAffinityMask)),
        "GetThreadGroupAffinity" => Some(fn_addr!(kernel32::GetThreadGroupAffinity)),
        "lstrcmpW" => Some(fn_addr!(kernel32::lstrcmpW)),
        "ApiSetQueryApiSetPresence" => Some(fn_addr!(kernel32::ApiSetQueryApiSetPresence)),
        "SetConsoleMode" => Some(fn_addr!(kernel32::SetConsoleMode)),
        "ReadConsoleW" => Some(fn_addr!(kernel32::ReadConsoleW)),
        "GetConsoleScreenBufferInfo" => Some(fn_addr!(kernel32::GetConsoleScreenBufferInfo)),
        #[cfg(target_os = "linux")]
        "GetConsoleCursorInfo" => Some(fn_addr!(kernel32::GetConsoleCursorInfo)),
        "SetConsoleTextAttribute" => Some(fn_addr!(kernel32::SetConsoleTextAttribute)),
        "SetConsoleCursorPosition" => Some(fn_addr!(kernel32::SetConsoleCursorPosition)),
        "ScrollConsoleScreenBufferW" => Some(fn_addr!(kernel32::ScrollConsoleScreenBufferW)),
        "FillConsoleOutputCharacterW" => Some(fn_addr!(kernel32::FillConsoleOutputCharacterW)),
        "FillConsoleOutputAttribute" => Some(fn_addr!(kernel32::FillConsoleOutputAttribute)),
        "FlushConsoleInputBuffer" => Some(fn_addr!(kernel32::FlushConsoleInputBuffer)),
        "SetConsoleTitleW" => Some(fn_addr!(kernel32::SetConsoleTitleW)),
        "GetConsoleTitleW" => Some(fn_addr!(kernel32::GetConsoleTitleW)),
        "GetConsoleWindow" => Some(fn_addr!(kernel32::GetConsoleWindow)),
        "NeedCurrentDirectoryForExePathW" => {
            Some(fn_addr!(kernel32::NeedCurrentDirectoryForExePathW))
        }
        "RegisterApplicationRestart" => Some(fn_addr!(kernel32::RegisterApplicationRestart)),
        "SetConsoleCtrlHandler" => Some(fn_addr!(kernel32::SetConsoleCtrlHandler)),
        "SetThreadUILanguage" => Some(fn_addr!(kernel32::SetThreadUILanguage)),
        "GetThreadUILanguage" => Some(fn_addr!(kernel32::GetThreadUILanguage)),
        "WideCharToMultiByte" => Some(fn_addr!(kernel32::WideCharToMultiByte)),
        "MultiByteToWideChar" => Some(fn_addr!(kernel32::MultiByteToWideChar)),
        "WriteConsoleW" => Some(fn_addr!(kernel32::WriteConsoleW)),
        "WriteFile" => Some(fn_addr!(storage::WriteFile)),
        "ReadFile" => Some(fn_addr!(storage::ReadFile)),
        "GetFileAttributesA" => Some(fn_addr!(storage::GetFileAttributesA)),
        "GetFileAttributesW" => Some(fn_addr!(storage::GetFileAttributesW)),
        "GetFileInformationByHandle" => Some(fn_addr!(storage::GetFileInformationByHandle)),
        "GetFileInformationByHandleEx" => Some(fn_addr!(storage::GetFileInformationByHandleEx)),
        "SetFileInformationByHandle" => Some(fn_addr!(storage::SetFileInformationByHandle)),
        "GetFileTime" => Some(fn_addr!(storage::GetFileTime)),
        "SetFileTime" => Some(fn_addr!(storage::SetFileTime)),
        "DeleteFileA" => Some(fn_addr!(storage::DeleteFileA)),
        "DeleteFileW" => Some(fn_addr!(storage::DeleteFileW)),
        "MoveFileW" => Some(fn_addr!(storage::MoveFileW)),
        "MoveFileExW" => Some(fn_addr!(storage::MoveFileExW)),
        "FindFirstFileExW" => Some(fn_addr!(storage::FindFirstFileExW)),
        "FindNextFileW" => Some(fn_addr!(storage::FindNextFileW)),
        #[cfg(target_os = "linux")]
        "FindFirstChangeNotificationW" => Some(fn_addr!(storage::FindFirstChangeNotificationW)),
        "FindClose" => Some(fn_addr!(storage::FindClose)),
        "FlushFileBuffers" => Some(fn_addr!(storage::FlushFileBuffers)),
        "SetFilePointerEx" => Some(fn_addr!(storage::SetFilePointerEx)),
        "SetEndOfFile" => Some(fn_addr!(storage::SetEndOfFile)),
        "GetFileAttributesExW" => Some(fn_addr!(storage::GetFileAttributesExW)),
        "FindFirstFileA" => Some(fn_addr!(storage::FindFirstFileA)),
        "FindNextFileA" => Some(fn_addr!(storage::FindNextFileA)),
        "FindFirstFileW" => Some(fn_addr!(storage::FindFirstFileW)),
        "GetDiskFreeSpaceW" => Some(fn_addr!(storage::GetDiskFreeSpaceW)),
        "GetDiskFreeSpaceExW" => Some(fn_addr!(storage::GetDiskFreeSpaceExW)),
        "GetDiskFreeSpaceA" => Some(fn_addr!(storage::GetDiskFreeSpaceA)),
        "GetDiskFreeSpaceExA" => Some(fn_addr!(storage::GetDiskFreeSpaceExA)),
        "SetCurrentDirectoryA" => Some(fn_addr!(storage::SetCurrentDirectoryA)),
        "SetCurrentDirectoryW" => Some(fn_addr!(storage::SetCurrentDirectoryW)),
        #[cfg(target_os = "linux")]
        "OpenFileMappingW" => Some(fn_addr!(storage::named_mapping::OpenFileMappingW)),
        "CreateFileMappingW" => Some(fn_addr!(storage::CreateFileMappingW)),
        #[cfg(target_os = "linux")]
        "ImageNtHeader" => Some(fn_addr!(storage::ImageNtHeader)),
        "MapViewOfFile" => Some(fn_addr!(storage::MapViewOfFile)),
        "UnmapViewOfFile" => Some(fn_addr!(storage::UnmapViewOfFile)),
        "PathFileExistsW" => Some(fn_addr!(storage::PathFileExistsW)),
        "PathRemoveFileSpecW" => Some(fn_addr!(storage::PathRemoveFileSpecW)),
        "PathMatchSpecW" => Some(fn_addr!(storage::PathMatchSpecW)),
        "PathIsFileSpecW" => Some(fn_addr!(storage::PathIsFileSpecW)),
        "PathFindFileNameW" => Some(fn_addr!(storage::PathFindFileNameW)),
        #[cfg(target_os = "linux")]
        "IStream_Read" => Some(fn_addr!(ole::file_stream::IStream_Read)),
        #[cfg(target_os = "linux")]
        "IStream_Write" => Some(fn_addr!(ole::file_stream::IStream_Write)),
        #[cfg(target_os = "linux")]
        "IStream_Reset" => Some(fn_addr!(ole::file_stream::IStream_Reset)),
        #[cfg(target_os = "linux")]
        "IStream_Size" => Some(fn_addr!(ole::file_stream::IStream_Size)),
        #[cfg(target_os = "linux")]
        "ILIsEqual" => Some(fn_addr!(shell32::ILIsEqual)),
        #[cfg(target_os = "linux")]
        "ILIsParent" => Some(fn_addr!(shell32::ILIsParent)),
        #[cfg(target_os = "linux")]
        "ILFindChild" => Some(fn_addr!(shell32::ILFindChild)),
        #[cfg(target_os = "linux")]
        "ILFindLastID" => Some(fn_addr!(shell32::item_id::ILFindLastID)),
        #[cfg(target_os = "linux")]
        "ILRemoveLastID" => Some(fn_addr!(shell32::item_id::ILRemoveLastID)),
        #[cfg(target_os = "linux")]
        "ILClone" => Some(fn_addr!(shell32::item_id::ILClone)),
        #[cfg(target_os = "linux")]
        "ILCloneFirst" => Some(fn_addr!(shell32::item_id::ILCloneFirst)),
        #[cfg(target_os = "linux")]
        "ILCombine" => Some(fn_addr!(shell32::item_id::ILCombine)),
        #[cfg(target_os = "linux")]
        "ILGetNext" => Some(fn_addr!(shell32::item_id::ILGetNext)),
        #[cfg(target_os = "linux")]
        "ILFree" => Some(fn_addr!(ole::CoTaskMemFree)),
        #[cfg(target_os = "linux")]
        "ILGetSize" => Some(fn_addr!(shell32::ILGetSize)),
        #[cfg(target_os = "linux")]
        "ILCreateFromPathA" => Some(fn_addr!(shell32::item_id::ILCreateFromPathA)),
        #[cfg(target_os = "linux")]
        "ILCreateFromPath" | "ILCreateFromPathW" => Some(fn_addr!(shell32::item_id::ILCreateFromPathW)),
        #[cfg(target_os = "linux")]
        "SHILCreateFromPath" => Some(fn_addr!(shell32::item_id::SHILCreateFromPath)),
        #[cfg(target_os = "linux")]
        "SHParseDisplayName" => Some(fn_addr!(shell32::item_id::SHParseDisplayName)),
        #[cfg(target_os = "linux")]
        "ILLoadFromStream" => Some(fn_addr!(ole::file_stream::ILLoadFromStream)),
        #[cfg(target_os = "linux")]
        "ILSaveToStream" => Some(fn_addr!(ole::file_stream::ILSaveToStream)),
        #[cfg(target_os = "linux")]
        "SHOpenRegStreamA" => Some(fn_addr!(ole::file_stream::SHOpenRegStreamA)),
        #[cfg(target_os = "linux")]
        "SHOpenRegStreamW" => Some(fn_addr!(ole::file_stream::SHOpenRegStreamW)),
        #[cfg(target_os = "linux")]
        "SHOpenRegStream2A" => Some(fn_addr!(ole::file_stream::SHOpenRegStream2A)),
        #[cfg(target_os = "linux")]
        "SHOpenRegStream2W" => Some(fn_addr!(ole::file_stream::SHOpenRegStream2W)),
        #[cfg(target_os = "linux")]
        "SHCreateMemStream" => Some(fn_addr!(ole::file_stream::SHCreateMemStream)),
        #[cfg(target_os = "linux")]
        "SHCreateStreamOnFileA" => Some(fn_addr!(ole::file_stream::SHCreateStreamOnFileA)),
        #[cfg(target_os = "linux")]
        "SHCreateStreamOnFileW" => Some(fn_addr!(ole::file_stream::SHCreateStreamOnFileW)),
        #[cfg(target_os = "linux")]
        "SHCreateStreamOnFileEx" => Some(fn_addr!(ole::file_stream::SHCreateStreamOnFileEx)),
        "PathRemoveExtensionW" => Some(fn_addr!(storage::PathRemoveExtensionW)),
        "UrlCreateFromPathW" => Some(fn_addr!(storage::UrlCreateFromPathW)),
        "UrlCreateFromPathA" => Some(fn_addr!(storage::UrlCreateFromPathA)),
        "UrlUnescapeA" => Some(fn_addr!(storage::UrlUnescapeA)),
        "UrlUnescapeW" => Some(fn_addr!(storage::UrlUnescapeW)),
        "UrlEscapeA" => Some(fn_addr!(storage::UrlEscapeA)),
        "UrlEscapeW" => Some(fn_addr!(storage::UrlEscapeW)),
        "UrlGetPartA" => Some(fn_addr!(storage::UrlGetPartA)),
        "UrlGetPartW" => Some(fn_addr!(storage::UrlGetPartW)),
        "UrlApplySchemeA" => Some(fn_addr!(storage::UrlApplySchemeA)),
        "UrlApplySchemeW" => Some(fn_addr!(storage::UrlApplySchemeW)),
        "UrlCompareA" => Some(fn_addr!(storage::UrlCompareA)),
        "UrlCompareW" => Some(fn_addr!(storage::UrlCompareW)),
        "HashData" => Some(fn_addr!(storage::url_hash::HashData)),
        "UrlHashA" => Some(fn_addr!(storage::url_hash::UrlHashA)),
        "UrlHashW" => Some(fn_addr!(storage::url_hash::UrlHashW)),
        "PathIsURLW" => Some(fn_addr!(storage::PathIsURLW)),
        "UrlIsA" => Some(fn_addr!(storage::UrlIsA)),
        "UrlIsW" => Some(fn_addr!(storage::UrlIsW)),
        "UrlIsOpaqueA" => Some(fn_addr!(storage::UrlIsOpaqueA)),
        "UrlIsOpaqueW" => Some(fn_addr!(storage::UrlIsOpaqueW)),
        "UrlIsNoHistoryA" => Some(fn_addr!(storage::UrlIsNoHistoryA)),
        "UrlIsNoHistoryW" => Some(fn_addr!(storage::UrlIsNoHistoryW)),
        "UrlGetLocationA" => Some(fn_addr!(storage::UrlGetLocationA)),
        "UrlGetLocationW" => Some(fn_addr!(storage::UrlGetLocationW)),
        "PathIsURLA" => Some(fn_addr!(storage::PathIsURLA)),
        "ParseURLW" => Some(fn_addr!(storage::ParseURLW)),
        "ParseURLA" => Some(fn_addr!(storage::ParseURLA)),
        "PathCreateFromUrlW" => Some(fn_addr!(storage::PathCreateFromUrlW)),
        "PathCreateFromUrlAlloc" => Some(fn_addr!(storage::PathCreateFromUrlAlloc)),
        "PathCreateFromUrlA" => Some(fn_addr!(storage::PathCreateFromUrlA)),
        "PathFindExtensionW" => Some(fn_addr!(storage::PathFindExtensionW)),
        "SHStrDupW" => Some(fn_addr!(storage::SHStrDupW)),
        "GetLogicalDriveStringsW" => Some(fn_addr!(storage::GetLogicalDriveStringsW)),
        "GetLogicalDriveStringsA" => Some(fn_addr!(storage::GetLogicalDriveStringsA)),
        "GetLogicalDrives" => Some(fn_addr!(storage::GetLogicalDrives)),
        "GetDriveTypeW" => Some(fn_addr!(storage::GetDriveTypeW)),
        "GetDriveTypeA" => Some(fn_addr!(storage::GetDriveTypeA)),
        "SetFileAttributesW" => Some(fn_addr!(storage::SetFileAttributesW)),
        "GetVolumeInformationW" => Some(fn_addr!(storage::GetVolumeInformationW)),
        "GetVolumeInformationA" => Some(fn_addr!(storage::GetVolumeInformationA)),
        #[cfg(target_os = "linux")]
        "GetVolumeInformationByHandleW" => Some(fn_addr!(storage::GetVolumeInformationByHandleW)),
        "GetVolumePathNameW" => Some(fn_addr!(storage::GetVolumePathNameW)),
        "GetVolumePathNameA" => Some(fn_addr!(storage::GetVolumePathNameA)),
        "GetCompressedFileSizeA" => Some(fn_addr!(storage::GetCompressedFileSizeA)),
        "GetCompressedFileSizeW" => Some(fn_addr!(storage::GetCompressedFileSizeW)),
        "GetFileSizeEx" => Some(fn_addr!(storage::GetFileSizeEx)),
        "GetFileSize" => Some(fn_addr!(storage::GetFileSize)),
        "SetFilePointer" => Some(fn_addr!(storage::SetFilePointer)),
        "RemoveDirectoryW" => Some(fn_addr!(storage::RemoveDirectoryW)),
        "CopyFileW" => Some(fn_addr!(storage::CopyFileW)),
        "MoveFileWithProgressW" => Some(fn_addr!(storage::MoveFileWithProgressW)),
        "CreateHardLinkW" => Some(fn_addr!(storage::CreateHardLinkW)),
        "CreateSymbolicLinkW" => Some(fn_addr!(storage::CreateSymbolicLinkW)),
        "SetEnvironmentVariableW" => Some(fn_addr!(storage::SetEnvironmentVariableW)),
        "SetEnvironmentStringsW" => Some(fn_addr!(storage::SetEnvironmentStringsW)),
        "SearchPathW" => Some(fn_addr!(storage::SearchPathW)),
        #[cfg(target_os = "linux")]
        "_wunlink" => Some(fn_addr!(msvcrt::linux_stdio::wunlink)),
        #[cfg(target_os = "linux")]
        "_wmkdir" => Some(fn_addr!(msvcrt::linux_stdio::wmkdir)),
        #[cfg(target_os = "linux")]
        "_waccess" => Some(fn_addr!(msvcrt::linux_stdio::waccess)),
        #[cfg(target_os = "linux")]
        "_wchmod" => Some(fn_addr!(msvcrt::linux_stdio::wchmod)),
        #[cfg(target_os = "linux")]
        "_getcwd" => Some(fn_addr!(msvcrt::linux_stdio::getcwd)),
        #[cfg(target_os = "linux")]
        "_stat64i32" => Some(fn_addr!(msvcrt::linux_stdio::stat64i32)),
        #[cfg(target_os = "linux")]
        "_wfullpath" => Some(fn_addr!(msvcrt::linux_stdio::wfullpath)),
        #[cfg(target_os = "linux")]
        "GetFinalPathNameByHandleW" => Some(fn_addr!(storage::GetFinalPathNameByHandleW)),
        "GetCurrentDirectoryA" => Some(fn_addr!(storage::GetCurrentDirectoryA)),
        "GetCurrentDirectoryW" => Some(fn_addr!(storage::GetCurrentDirectoryW)),
        #[cfg(target_os = "linux")]
        "GetSystemDirectoryA" => Some(fn_addr!(storage::GetSystemDirectoryA)),
        "GetSystemDirectoryW" => Some(fn_addr!(storage::GetSystemDirectoryW)),
        "GetEnvironmentStringsW" => Some(fn_addr!(storage::GetEnvironmentStringsW)),
        "FreeEnvironmentStringsW" => Some(fn_addr!(storage::FreeEnvironmentStringsW)),

        // --- msvcrt (old) --------------------------------------------------
        "?terminate@@YAXXZ" => Some(fn_addr!(msvcrt::terminate_)),
        "__C_specific_handler" => Some(fn_addr!(msvcrt::__C_specific_handler)),
        "__set_app_type" => Some(fn_addr!(msvcrt::__set_app_type)),
        "__setusermatherr" => Some(fn_addr!(msvcrt::__setusermatherr)),
        "__getmainargs" => Some(fn_addr!(msvcrt::__getmainargs)),
        "__wgetmainargs" => Some(fn_addr!(msvcrt::__wgetmainargs)),
        "_amsg_exit" => Some(fn_addr!(msvcrt::_amsg_exit)),
        "_cexit" => Some(fn_addr!(msvcrt::_cexit)),
        "_exit" => Some(fn_addr!(msvcrt::_exit)),
        "_initterm" => Some(fn_addr!(msvcrt::_initterm)),
        "_XcptFilter" => Some(fn_addr!(msvcrt::_XcptFilter)),
        "exit" => Some(fn_addr!(msvcrt::exit)),
        "memset" => Some(fn_addr!(msvcrt::memset)),
        "memcpy" => Some(fn_addr!(msvcrt::memcpy)),
        "memmove" => Some(fn_addr!(msvcrt::memmove)),
        "memcmp" => Some(fn_addr!(msvcrt::memcmp)),

        // --- UCRT scalar math ---------------------------------------------
        "acos" => Some(fn_addr!(math::acos)),
        "acosf" => Some(fn_addr!(math::acosf)),
        "acosh" => Some(fn_addr!(math::acosh)),
        "acoshf" => Some(fn_addr!(math::acoshf)),
        "asin" => Some(fn_addr!(math::asin)),
        "asinf" => Some(fn_addr!(math::asinf)),
        "asinh" => Some(fn_addr!(math::asinh)),
        "asinhf" => Some(fn_addr!(math::asinhf)),
        "atan" => Some(fn_addr!(math::atan)),
        "atan2" => Some(fn_addr!(math::atan2)),
        "atan2f" => Some(fn_addr!(math::atan2f)),
        "atanf" => Some(fn_addr!(math::atanf)),
        "cbrt" => Some(fn_addr!(math::cbrt)),
        "cbrtf" => Some(fn_addr!(math::cbrtf)),
        "ceil" => Some(fn_addr!(math::ceil)),
        "ceilf" => Some(fn_addr!(math::ceilf)),
        "cos" => Some(fn_addr!(math::cos)),
        "cosf" => Some(fn_addr!(math::cosf)),
        "cosh" => Some(fn_addr!(math::cosh)),
        "coshf" => Some(fn_addr!(math::coshf)),
        "exp" => Some(fn_addr!(math::exp)),
        "exp2" => Some(fn_addr!(math::exp2)),
        "exp2f" => Some(fn_addr!(math::exp2f)),
        "expf" => Some(fn_addr!(math::expf)),
        "floor" => Some(fn_addr!(math::floor)),
        "floorf" => Some(fn_addr!(math::floorf)),
        "fma" => Some(fn_addr!(math::fma)),
        "fmaf" => Some(fn_addr!(math::fmaf)),
        "fmod" => Some(fn_addr!(math::fmod)),
        "fmodf" => Some(fn_addr!(math::fmodf)),
        "hypot" => Some(fn_addr!(math::hypot)),
        "lroundf" => Some(fn_addr!(math::lroundf)),
        "_hypotf" => Some(fn_addr!(math::hypotf)),
        "log" => Some(fn_addr!(math::log)),
        "log10" => Some(fn_addr!(math::log10)),
        "log1p" => Some(fn_addr!(math::log1p)),
        "log1pf" => Some(fn_addr!(math::log1pf)),
        "log2" => Some(fn_addr!(math::log2)),
        "log2f" => Some(fn_addr!(math::log2f)),
        "logf" => Some(fn_addr!(math::logf)),
        "pow" => Some(fn_addr!(math::pow)),
        "powf" => Some(fn_addr!(math::powf)),
        "round" => Some(fn_addr!(math::round)),
        "roundf" => Some(fn_addr!(math::roundf)),
        "sin" => Some(fn_addr!(math::sin)),
        "sinf" => Some(fn_addr!(math::sinf)),
        "sinh" => Some(fn_addr!(math::sinh)),
        "sinhf" => Some(fn_addr!(math::sinhf)),
        "tan" => Some(fn_addr!(math::tan)),
        "tanf" => Some(fn_addr!(math::tanf)),
        "tanh" => Some(fn_addr!(math::tanh)),
        "tanhf" => Some(fn_addr!(math::tanhf)),
        "trunc" => Some(fn_addr!(math::trunc)),
        "truncf" => Some(fn_addr!(math::truncf)),

        // --- USER32: the synthesized window surface -------------------------
        "GetClassInfoExW" => Some(fn_addr!(user32::GetClassInfoExW)),
        "RegisterClassExW" => Some(fn_addr!(user32::RegisterClassExW)),
        "RegisterClassW" => Some(fn_addr!(user32::RegisterClassW)),
        "UnregisterClassW" => Some(fn_addr!(user32::UnregisterClassW)),
        #[cfg(target_os = "linux")]
        "RegisterClassA" => Some(fn_addr!(user32::linux_ansi::RegisterClassA)),
        #[cfg(target_os = "linux")]
        "CreateWindowExA" => Some(fn_addr!(user32::linux_ansi::CreateWindowExA)),
        #[cfg(target_os = "linux")]
        "DialogBoxParamA" => Some(fn_addr!(user32::linux_ansi::DialogBoxParamA)),
        #[cfg(target_os = "linux")]
        "CreateDialogParamA" => Some(fn_addr!(user32::linux_ansi::CreateDialogParamA)),
        #[cfg(target_os = "linux")]
        "MessageBoxA" => Some(fn_addr!(user32::linux_ansi::MessageBoxA)),
        #[cfg(target_os = "linux")]
        "SetWindowTextA" => Some(fn_addr!(user32::linux_ansi::SetWindowTextA)),
        #[cfg(target_os = "linux")]
        "SetDlgItemTextA" => Some(fn_addr!(user32::linux_ansi::SetDlgItemTextA)),
        #[cfg(target_os = "linux")]
        "GetDlgItemTextA" => Some(fn_addr!(user32::linux_ansi::GetDlgItemTextA)),
        #[cfg(target_os = "linux")]
        "GetWindowTextA" => Some(fn_addr!(user32::linux_ansi::GetWindowTextA)),
        #[cfg(target_os = "linux")]
        "GetWindowTextLengthA" => Some(fn_addr!(user32::linux_ansi::GetWindowTextLengthA)),
        #[cfg(target_os = "linux")]
        "SendMessageA" => Some(fn_addr!(user32::linux_ansi::SendMessageA)),
        #[cfg(target_os = "linux")]
        "SendDlgItemMessageA" => Some(fn_addr!(user32::linux_ansi::SendDlgItemMessageA)),
        #[cfg(target_os = "linux")]
        "InsertMenuA" => Some(fn_addr!(user32::linux_ansi::InsertMenuA)),
        #[cfg(target_os = "linux")]
        "GetMessageA" => Some(fn_addr!(user32::GetMessageW)),
        #[cfg(target_os = "linux")]
        "DispatchMessageA" => Some(fn_addr!(user32::DispatchMessageW)),
        #[cfg(target_os = "linux")]
        "DefWindowProcA" => Some(fn_addr!(user32::DefWindowProcW)),
        #[cfg(target_os = "linux")]
        "DefDlgProcA" => Some(fn_addr!(user32::linux_dialog_template::DefDlgProcA)),
        #[cfg(target_os = "linux")]
        "GetWindowLongPtrA" => Some(fn_addr!(user32::GetWindowLongPtrW)),
        #[cfg(target_os = "linux")]
        "SetWindowLongPtrA" => Some(fn_addr!(user32::SetWindowLongPtrW)),
        #[cfg(target_os = "linux")]
        "PeekMessageA" => Some(fn_addr!(user32::PeekMessageW)),
        #[cfg(target_os = "linux")]
        "PostMessageA" => Some(fn_addr!(user32::PostMessageW)),
        #[cfg(target_os = "linux")]
        "IsDialogMessageA" => Some(fn_addr!(user32::IsDialogMessageW)),
        "CreateWindowExW" => Some(fn_addr!(user32::CreateWindowExW)),
        "DestroyWindow" => Some(fn_addr!(user32::DestroyWindow)),
        "IsWindow" => Some(fn_addr!(user32::IsWindow)),
        "IsWindowVisible" => Some(fn_addr!(user32::IsWindowVisible)),
        "ShowWindow" => Some(fn_addr!(user32::ShowWindow)),
        "MoveWindow" => Some(fn_addr!(user32::MoveWindow)),
        "SetWindowPos" => Some(fn_addr!(user32::SetWindowPos)),
        "GetWindowRect" => Some(fn_addr!(user32::GetWindowRect)),
        "GetClientRect" => Some(fn_addr!(user32::GetClientRect)),
        "GetWindowTextW" => Some(fn_addr!(user32::GetWindowTextW)),
        "GetWindowTextLengthW" => Some(fn_addr!(user32::GetWindowTextLengthW)),
        "SetWindowTextW" => Some(fn_addr!(user32::SetWindowTextW)),
        "AdjustWindowRectEx" => Some(fn_addr!(user32::AdjustWindowRectEx)),
        "GetWindowLongPtrW" => Some(fn_addr!(user32::GetWindowLongPtrW)),
        "GetWindowLongW" => Some(fn_addr!(user32::GetWindowLongPtrW)),
        "SetWindowLongPtrW" => Some(fn_addr!(user32::SetWindowLongPtrW)),
        "SetWindowLongW" => Some(fn_addr!(user32::SetWindowLongPtrW)),
        "GetSystemMetrics" => Some(fn_addr!(user32::GetSystemMetrics)),
        "MonitorFromRect" => Some(fn_addr!(user32::MonitorFromRect)),
        "MonitorFromPoint" => Some(fn_addr!(user32::MonitorFromPoint)),
        "MonitorFromWindow" => Some(fn_addr!(user32::MonitorFromWindow)),
        "GetMonitorInfoW" => Some(fn_addr!(user32::GetMonitorInfoW)),
        "EnumDisplaySettingsW" => Some(fn_addr!(user32::EnumDisplaySettingsW)),
        "EnumDisplayMonitors" => Some(fn_addr!(user32::EnumDisplayMonitors)),
        #[cfg(target_os = "linux")]
        "GetDisplayConfigBufferSizes" => Some(fn_addr!(user32::GetDisplayConfigBufferSizes)),
        #[cfg(target_os = "linux")]
        "EnumDisplayDevicesW" => Some(fn_addr!(user32::EnumDisplayDevicesW)),
        "GetDpiForWindow" => Some(fn_addr!(user32::GetDpiForWindow)),
        "IsProcessDPIAware" => Some(fn_addr!(user32::IsProcessDPIAware)),
        "SetProcessDPIAware" => Some(fn_addr!(user32::SetProcessDPIAware)),
        "GetDC" => Some(fn_addr!(user32::GetDC)),
        #[cfg(target_os = "linux")]
        "GetDesktopWindow" => Some(fn_addr!(user32::GetDesktopWindow)),
        #[cfg(target_os = "linux")]
        "WindowFromDC" => Some(fn_addr!(user32::WindowFromDC)),
        "ReleaseDC" => Some(fn_addr!(user32::ReleaseDC)),
        #[cfg(target_os = "linux")]
        "ChoosePixelFormat" => Some(fn_addr!(opengl::choose_pixel_format)),
        #[cfg(target_os = "linux")]
        "DescribePixelFormat" => Some(fn_addr!(opengl::describe_pixel_format)),
        #[cfg(target_os = "linux")]
        "GetPixelFormat" => Some(fn_addr!(opengl::get_pixel_format)),
        #[cfg(target_os = "linux")]
        "SetPixelFormat" => Some(fn_addr!(opengl::set_pixel_format)),
        #[cfg(target_os = "linux")]
        "SwapBuffers" => Some(fn_addr!(opengl::swap_buffers)),
        "GetDeviceCaps" => Some(fn_addr!(user32::GetDeviceCaps)),
        "DeleteObject" => Some(fn_addr!(user32::DeleteObject)),
        "CreateRectRgn" => Some(fn_addr!(user32::CreateRectRgn)),
        "BeginPaint" => Some(fn_addr!(user32::BeginPaint)),
        "EndPaint" => Some(fn_addr!(user32::EndPaint)),
        "FillRect" => Some(fn_addr!(user32::FillRect)),
        "FrameRect" => Some(fn_addr!(user32::FrameRect)),
        "DrawTextW" => Some(fn_addr!(user32::DrawTextW)),
        #[cfg(target_os = "linux")]
        "GetSysColor" => Some(fn_addr!(user32::GetSysColor)),
        "GetSysColorBrush" => Some(fn_addr!(user32::GetSysColorBrush)),
        "SetRect" => Some(fn_addr!(user32::SetRect)),
        "CreateSolidBrush" => Some(fn_addr!(user32::CreateSolidBrush)),
        "GetStockObject" => Some(fn_addr!(user32::GetStockObject)),
        "SelectObject" => Some(fn_addr!(user32::SelectObject)),
        "SetBkMode" => Some(fn_addr!(user32::SetBkMode)),
        "SetTextColor" => Some(fn_addr!(user32::SetTextColor)),
        "SetBkColor" => Some(fn_addr!(user32::SetBkColor)),
        "TextOutW" => Some(fn_addr!(user32::TextOutW)),
        #[cfg(target_os = "linux")]
        "CreateFontA" => Some(fn_addr!(user32::linux_ansi::CreateFontA)),
        #[cfg(target_os = "linux")]
        "GetTextMetricsA" => Some(fn_addr!(user32::linux_ansi::GetTextMetricsA)),
        #[cfg(target_os = "linux")]
        "ExtTextOutA" => Some(fn_addr!(user32::linux_ansi::ExtTextOutA)),
        #[cfg(target_os = "linux")]
        "TextOutA" => Some(fn_addr!(user32::linux_ansi::TextOutA)),
        #[cfg(target_os = "linux")]
        "GetTextExtentPoint32A" => Some(fn_addr!(user32::linux_ansi::GetTextExtentPoint32A)),
        #[cfg(target_os = "linux")]
        "LoadCursorA" => Some(fn_addr!(user32::linux_ansi::LoadCursorA)),
        #[cfg(target_os = "linux")]
        "LoadIconA" => Some(fn_addr!(user32::linux_ansi::LoadIconA)),
        #[cfg(target_os = "linux")]
        "GetTextExtentPointA" => Some(fn_addr!(user32::linux_ansi::GetTextExtentPoint32A)),
        #[cfg(target_os = "linux")]
        "SetTextAlign" => Some(fn_addr!(user32::linux_gdi::SetTextAlign)),
        #[cfg(target_os = "linux")]
        "GetObjectW" => Some(fn_addr!(user32::linux_gdi::GetObjectW)),
        #[cfg(target_os = "linux")]
        "GetObjectA" => Some(fn_addr!(user32::linux_gdi::GetObjectA)),
        #[cfg(target_os = "linux")]
        "GetTextExtentExPointW" => Some(fn_addr!(user32::linux_gdi::GetTextExtentExPointW)),
        #[cfg(target_os = "linux")]
        "GetTextExtentExPointA" => Some(fn_addr!(user32::linux_ansi::GetTextExtentExPointA)),
        #[cfg(target_os = "linux")]
        "CreateFontIndirectA" => Some(fn_addr!(user32::linux_ansi::CreateFontIndirectA)),
        "ExtTextOutW" => Some(fn_addr!(user32::ExtTextOutW)),
        "Rectangle" => Some(fn_addr!(user32::Rectangle)),
        "CreateFontW" => Some(fn_addr!(user32::CreateFontW)),
        "GetDlgItem" => Some(fn_addr!(user32::GetDlgItem)),
        "SetDlgItemTextW" => Some(fn_addr!(user32::SetDlgItemTextW)),
        #[cfg(target_os = "linux")]
        "SetDlgItemInt" => Some(fn_addr!(user32::SetDlgItemInt)),
        #[cfg(target_os = "linux")]
        "GetDlgItemInt" => Some(fn_addr!(user32::GetDlgItemInt)),
        "GetDlgItemTextW" => Some(fn_addr!(user32::GetDlgItemTextW)),
        "SendDlgItemMessageW" => Some(fn_addr!(user32::SendDlgItemMessageW)),
        "GetDlgCtrlID" => Some(fn_addr!(user32::GetDlgCtrlID)),
        "EnableWindow" => Some(fn_addr!(user32::EnableWindow)),
        "IsWindowEnabled" => Some(fn_addr!(user32::IsWindowEnabled)),
        "SetFocus" => Some(fn_addr!(user32::SetFocus)),
        "GetFocus" => Some(fn_addr!(user32::GetFocus)),
        "CreateMenu" => Some(fn_addr!(user32::CreateMenu)),
        "CreatePopupMenu" => Some(fn_addr!(user32::CreatePopupMenu)),
        "DestroyMenu" => Some(fn_addr!(user32::DestroyMenu)),
        "AppendMenuW" => Some(fn_addr!(user32::AppendMenuW)),
        "InsertMenuW" => Some(fn_addr!(user32::InsertMenuW)),
        "SetMenu" => Some(fn_addr!(user32::SetMenu)),
        "GetMenu" => Some(fn_addr!(user32::GetMenu)),
        #[cfg(target_os = "linux")]
        "GetMenuStringW" => Some(fn_addr!(user32::linux_ui::GetMenuStringW)),
        #[cfg(target_os = "linux")]
        "GetMenuState" => Some(fn_addr!(user32::linux_ui::GetMenuState)),
        #[cfg(target_os = "linux")]
        "ModifyMenuW" => Some(fn_addr!(user32::linux_ui::ModifyMenuW)),
        #[cfg(target_os = "linux")]
        "RemoveMenu" => Some(fn_addr!(user32::linux_ui::RemoveMenu)),
        #[cfg(target_os = "linux")]
        "DeleteMenu" => Some(fn_addr!(user32::linux_ui::DeleteMenu)),
        #[cfg(target_os = "linux")]
        "CheckMenuRadioItem" => Some(fn_addr!(user32::linux_ui::CheckMenuRadioItem)),
        #[cfg(target_os = "linux")]
        "EnumChildWindows" => Some(fn_addr!(user32::EnumChildWindows)),
        #[cfg(target_os = "linux")]
        "GetMenuItemCount" => Some(fn_addr!(user32::linux_ui::GetMenuItemCount)),
        #[cfg(target_os = "linux")]
        "GetMenuItemInfoW" => Some(fn_addr!(user32::linux_ui::GetMenuItemInfoW)),
        #[cfg(target_os = "linux")]
        "InsertMenuItemW" => Some(fn_addr!(user32::linux_ui::InsertMenuItemW)),
        #[cfg(target_os = "linux")]
        "SetMenuItemInfoW" => Some(fn_addr!(user32::linux_ui::SetMenuItemInfoW)),
        #[cfg(target_os = "linux")]
        "IsChild" => Some(fn_addr!(user32::IsChild)),
        #[cfg(target_os = "linux")]
        "SetParent" => Some(fn_addr!(user32::SetParent)),
        #[cfg(target_os = "linux")]
        "GetParent" => Some(fn_addr!(user32::GetParent)),
        "GetAncestor" => Some(fn_addr!(user32::GetAncestor)),
        "IsRectEmpty" => Some(fn_addr!(user32::IsRectEmpty)),
        "GetSubMenu" => Some(fn_addr!(user32::GetSubMenu)),
        "GetSystemMenu" => Some(fn_addr!(user32::GetSystemMenu)),
        "DrawMenuBar" => Some(fn_addr!(user32::DrawMenuBar)),
        "CheckMenuItem" => Some(fn_addr!(user32::CheckMenuItem)),
        "EnableMenuItem" => Some(fn_addr!(user32::EnableMenuItem)),
        "TrackPopupMenu" => Some(fn_addr!(user32::TrackPopupMenu)),
        "SetTimer" => Some(fn_addr!(user32::SetTimer)),
        "KillTimer" => Some(fn_addr!(user32::KillTimer)),
        "OpenClipboard" => Some(fn_addr!(user32::OpenClipboard)),
        "CloseClipboard" => Some(fn_addr!(user32::CloseClipboard)),
        "EmptyClipboard" => Some(fn_addr!(user32::EmptyClipboard)),
        "IsClipboardFormatAvailable" => Some(fn_addr!(user32::IsClipboardFormatAvailable)),
        "SetClipboardData" => Some(fn_addr!(user32::SetClipboardData)),
        "GetClipboardData" => Some(fn_addr!(user32::GetClipboardData)),
        "RegisterClipboardFormatW" => Some(fn_addr!(user32::RegisterClipboardFormatW)),
        "LoadMenuW" => Some(fn_addr!(user32::LoadMenuW)),
        "LoadMenuA" => Some(fn_addr!(user32::LoadMenuA)),
        "LoadMenuIndirectW" => Some(fn_addr!(user32::LoadMenuIndirectW)),
        "CreateAcceleratorTableW" => Some(fn_addr!(user32::CreateAcceleratorTableW)),
        "CreateAcceleratorTableA" => Some(fn_addr!(user32::CreateAcceleratorTableA)),
        "CopyAcceleratorTableW" => Some(fn_addr!(user32::CopyAcceleratorTableW)),
        "CopyAcceleratorTableA" => Some(fn_addr!(user32::CopyAcceleratorTableA)),
        "DestroyAcceleratorTable" => Some(fn_addr!(user32::DestroyAcceleratorTable)),
        "LoadAcceleratorsW" => Some(fn_addr!(user32::LoadAcceleratorsW)),
        "LoadAcceleratorsA" => Some(fn_addr!(user32::LoadAcceleratorsA)),
        "TranslateAcceleratorW" => Some(fn_addr!(user32::TranslateAcceleratorW)),
        "TranslateAcceleratorA" => Some(fn_addr!(user32::TranslateAcceleratorA)),
        "DialogBoxParamW" => Some(fn_addr!(user32::DialogBoxParamW)),
        "DialogBoxIndirectParamW" => Some(fn_addr!(user32::DialogBoxIndirectParamW)),
        "CreateDialogParamW" => Some(fn_addr!(user32::CreateDialogParamW)),
        "CreateDialogIndirectParamW" => Some(fn_addr!(user32::CreateDialogIndirectParamW)),
        #[cfg(target_os = "linux")]
        "GetDialogBaseUnits" => Some(fn_addr!(user32::GetDialogBaseUnits)),
        #[cfg(target_os = "linux")]
        "MapDialogRect" => Some(fn_addr!(user32::MapDialogRect)),
        "EndDialog" => Some(fn_addr!(user32::EndDialog)),
        "IsDialogMessageW" => Some(fn_addr!(user32::IsDialogMessageW)),
        "InitCommonControls" => Some(fn_addr!(user32::InitCommonControls)),
        "InitCommonControlsEx" => Some(fn_addr!(user32::InitCommonControlsEx)),
        "GetOpenFileNameW" => Some(fn_addr!(user32::GetOpenFileNameW)),
        "GetSaveFileNameW" => Some(fn_addr!(user32::GetSaveFileNameW)),
        "CommDlgExtendedError" => Some(fn_addr!(user32::CommDlgExtendedError)),
        "ChooseColorW" => Some(fn_addr!(user32::ChooseColorW)),
        "ChooseFontW" => Some(fn_addr!(user32::ChooseFontW)),
        "PageSetupDlgW" => Some(fn_addr!(user32::PageSetupDlgW)),
        "PrintDlgExW" => Some(fn_addr!(user32::PrintDlgExW)),
        "FindTextW" => Some(fn_addr!(user32::FindTextW)),
        "ReplaceTextW" => Some(fn_addr!(user32::ReplaceTextW)),
        "GetFileTitleW" => Some(fn_addr!(user32::GetFileTitleW)),
        "CreateFontIndirectW" => Some(fn_addr!(user32::CreateFontIndirectW)),
        "CreateCompatibleDC" => Some(fn_addr!(user32::CreateCompatibleDC)),
        "DeleteDC" => Some(fn_addr!(user32::DeleteDC)),
        "CreateDIBSection" => Some(fn_addr!(user32::CreateDIBSection)),
        "GetDIBits" => Some(fn_addr!(user32::GetDIBits)),
        "CreateCompatibleBitmap" => Some(fn_addr!(user32::CreateCompatibleBitmap)),
        "BitBlt" => Some(fn_addr!(user32::BitBlt)),
        "GetTextMetricsW" => Some(fn_addr!(user32::GetTextMetricsW)),
        "GetTextExtentPoint32W" => Some(fn_addr!(user32::GetTextExtentPoint32W)),
        "CreatePen" => Some(fn_addr!(user32::CreatePen)),
        "MoveToEx" => Some(fn_addr!(user32::MoveToEx)),
        "LineTo" => Some(fn_addr!(user32::LineTo)),
        #[cfg(target_os = "linux")]
        "CreateToolbarEx" => Some(fn_addr!(user32::linux_bars::CreateToolbarEx)),
        "CharPrevExA" => Some(fn_addr!(user32::CharPrevExA)),
        "CharNextW" => Some(fn_addr!(user32::CharNextW)),
        "CharUpperW" => Some(fn_addr!(user32::CharUpperW)),
        "SetThreadDpiAwarenessContext" => Some(fn_addr!(user32::SetThreadDpiAwarenessContext)),
        #[cfg(target_os = "linux")]
        "SystemParametersInfoW" => Some(fn_addr!(user32::SystemParametersInfoW)),
        "SystemParametersInfoForDpi" => Some(fn_addr!(user32::SystemParametersInfoForDpi)),
        #[cfg(target_os = "linux")]
        "LoadBitmapW" => Some(fn_addr!(user32::LoadBitmapW)),
        "LoadImageW" => Some(fn_addr!(user32::LoadImageW)),
        "GetWindowPlacement" => Some(fn_addr!(user32::GetWindowPlacement)),
        "SetWindowPlacement" => Some(fn_addr!(user32::SetWindowPlacement)),
        "SetScrollPos" => Some(fn_addr!(user32::SetScrollPos)),
        "DrawTextExW" => Some(fn_addr!(user32::DrawTextExW)),
        "DrawFocusRect" => Some(fn_addr!(user32::DrawFocusRect)),
        "SetActiveWindow" => Some(fn_addr!(user32::SetActiveWindow)),
        "IsIconic" => Some(fn_addr!(user32::IsIconic)),
        "IsZoomed" => Some(fn_addr!(user32::IsZoomed)),
        "MessageBeep" => Some(fn_addr!(user32::MessageBeep)),
        "CheckDlgButton" => Some(fn_addr!(user32::CheckDlgButton)),
        "CheckRadioButton" => Some(fn_addr!(user32::CheckRadioButton)),
        "IsDlgButtonChecked" => Some(fn_addr!(user32::IsDlgButtonChecked)),
        #[cfg(target_os = "linux")]
        "CreateWindowStationW" => Some(fn_addr!(user32::CreateWindowStationW)),
        #[cfg(target_os = "linux")]
        "CloseWindowStation" => Some(fn_addr!(user32::CloseWindowStation)),
        #[cfg(target_os = "linux")]
        "SetProcessWindowStation" => Some(fn_addr!(user32::SetProcessWindowStation)),
        #[cfg(target_os = "linux")]
        "CreateDesktopW" => Some(fn_addr!(user32::CreateDesktopW)),
        #[cfg(target_os = "linux")]
        "CloseDesktop" => Some(fn_addr!(user32::CloseDesktop)),
        #[cfg(target_os = "linux")]
        "GetThreadDesktop" => Some(fn_addr!(user32::GetThreadDesktop)),
        #[cfg(target_os = "linux")]
        "SetThreadDesktop" => Some(fn_addr!(user32::SetThreadDesktop)),
        #[cfg(target_os = "linux")]
        "GetProcessWindowStation" => Some(fn_addr!(user32::GetProcessWindowStation)),
        #[cfg(target_os = "linux")]
        "GetUserObjectInformationW" => Some(fn_addr!(user32::GetUserObjectInformationW)),
        "SetWinEventHook" => Some(fn_addr!(user32::SetWinEventHook)),
        "UnhookWinEvent" => Some(fn_addr!(user32::UnhookWinEvent)),
        "NotifyWinEvent" => Some(fn_addr!(user32::NotifyWinEvent)),
        "SetMapMode" => Some(fn_addr!(user32::SetMapMode)),
        "SetViewportExtEx" => Some(fn_addr!(user32::SetViewportExtEx)),
        "SetWindowExtEx" => Some(fn_addr!(user32::SetWindowExtEx)),
        "LPtoDP" => Some(fn_addr!(user32::LPtoDP)),
        "GetTextFaceW" => Some(fn_addr!(user32::GetTextFaceW)),
        #[cfg(target_os = "linux")]
        "EnumFontFamiliesExW" => Some(fn_addr!(user32::linux_fonts::EnumFontFamiliesExW)),
        #[cfg(target_os = "linux")]
        "GetFontData" => Some(fn_addr!(user32::linux_fonts::GetFontData)),
        "EnumFontsW" => Some(fn_addr!(user32::EnumFontsW)),
        "CreateDCW" => Some(fn_addr!(user32::CreateDCW)),
        "StartDocW" => Some(fn_addr!(user32::StartDocW)),
        "EndDoc" => Some(fn_addr!(user32::EndDoc)),
        "StartPage" => Some(fn_addr!(user32::StartPage)),
        "EndPage" => Some(fn_addr!(user32::EndPage)),
        "AbortDoc" => Some(fn_addr!(user32::AbortDoc)),
        "SetAbortProc" => Some(fn_addr!(user32::SetAbortProc)),
        "CreateStatusWindowW" => Some(fn_addr!(user32::CreateStatusWindowW)),
        #[cfg(target_os = "linux")]
        "ImageList_Create" => Some(fn_addr!(user32::linux_imagelist::ImageList_Create)),
        #[cfg(not(target_os = "linux"))]
        "ImageList_Create" => Some(fn_addr!(user32::ImageList_Create)),
        #[cfg(target_os = "linux")]
        "ImageList_Destroy" => Some(fn_addr!(user32::linux_imagelist::ImageList_Destroy)),
        #[cfg(not(target_os = "linux"))]
        "ImageList_Destroy" => Some(fn_addr!(user32::ImageList_Destroy)),
        #[cfg(target_os = "linux")]
        "ImageList_SetBkColor" => Some(fn_addr!(user32::linux_imagelist::ImageList_SetBkColor)),
        #[cfg(not(target_os = "linux"))]
        "ImageList_SetBkColor" => Some(fn_addr!(user32::ImageList_SetBkColor)),
        #[cfg(target_os = "linux")]
        "ImageList_ReplaceIcon" => Some(fn_addr!(user32::linux_imagelist::ImageList_ReplaceIcon)),
        #[cfg(not(target_os = "linux"))]
        "ImageList_ReplaceIcon" => Some(fn_addr!(user32::ImageList_ReplaceIcon)),
        #[cfg(target_os = "linux")]
        "ImageList_Draw" => Some(fn_addr!(user32::linux_imagelist::ImageList_Draw)),
        #[cfg(not(target_os = "linux"))]
        "ImageList_Draw" => Some(fn_addr!(user32::ImageList_Draw)),
        #[cfg(target_os = "linux")]
        "ImageList_GetIconSize" => Some(fn_addr!(user32::linux_imagelist::ImageList_GetIconSize)),
        #[cfg(not(target_os = "linux"))]
        "ImageList_GetIconSize" => Some(fn_addr!(user32::ImageList_GetIconSize)),
        "GetDpiForMonitor" => Some(fn_addr!(user32::GetDpiForMonitor)),
        #[cfg(target_os = "linux")]
        "DWriteCreateFactory" => Some(fn_addr!(dwrite::DWriteCreateFactory)),
        #[cfg(target_os = "linux")]
        "SetProcessDpiAwareness" => Some(fn_addr!(user32::SetProcessDpiAwareness)),
        "DefWindowProcW" => Some(fn_addr!(user32::DefWindowProcW)),
        "RegisterWindowMessageA" => Some(fn_addr!(user32::RegisterWindowMessageA)),
        "RegisterWindowMessageW" => Some(fn_addr!(user32::RegisterWindowMessageW)),
        "PeekMessageW" => Some(fn_addr!(user32::PeekMessageW)),
        "GetMessageExtraInfo" => Some(fn_addr!(user32::GetMessageExtraInfo)),
        "SetMessageExtraInfo" => Some(fn_addr!(user32::SetMessageExtraInfo)),
        #[cfg(target_os = "linux")]
        "GetMessageTime" => Some(fn_addr!(user32::GetMessageTime)),
        #[cfg(target_os = "linux")]
        "GetDoubleClickTime" => Some(fn_addr!(user32::GetDoubleClickTime)),
        #[cfg(target_os = "linux")]
        "SetDoubleClickTime" => Some(fn_addr!(user32::SetDoubleClickTime)),
        "GetMessageW" => Some(fn_addr!(user32::GetMessageW)),
        "PostQuitMessage" => Some(fn_addr!(user32::PostQuitMessage)),
        "UpdateWindow" => Some(fn_addr!(user32::UpdateWindow)),
        "TranslateMessage" => Some(fn_addr!(user32::TranslateMessage)),
        "DispatchMessageW" => Some(fn_addr!(user32::DispatchMessageW)),
        #[cfg(target_os = "linux")]
        "MsgWaitForMultipleObjects" => Some(fn_addr!(user32::MsgWaitForMultipleObjects)),
        "MsgWaitForMultipleObjectsEx" => Some(fn_addr!(sync::MsgWaitForMultipleObjectsEx)),
        #[cfg(target_os = "linux")]
        "GetQueueStatus" => Some(fn_addr!(user32::GetQueueStatus)),
        "GetForegroundWindow" => Some(fn_addr!(user32::GetForegroundWindow)),
        "SetForegroundWindow" => Some(fn_addr!(user32::SetForegroundWindow)),
        "GetActiveWindow" => Some(fn_addr!(user32::GetActiveWindow)),
        #[cfg(target_os = "linux")]
        "GetWindowThreadProcessId" => Some(fn_addr!(user32::GetWindowThreadProcessId)),
        #[cfg(target_os = "linux")]
        "GetGUIThreadInfo" => Some(fn_addr!(user32::GetGUIThreadInfo)),
        #[cfg(target_os = "linux")]
        "PostThreadMessageW" => Some(fn_addr!(user32::PostThreadMessageW)),
        "PostMessageW" => Some(fn_addr!(user32::PostMessageW)),
        "TaskDialogIndirect" => Some(fn_addr!(user32::ComctlTaskDialogIndirect)),
        "MessageBoxW" => Some(fn_addr!(user32::MessageBoxW)),
        #[cfg(target_os = "linux")]
        "SetWindowsHookExW" => Some(fn_addr!(user32::linux_hooks::SetWindowsHookExW)),
        #[cfg(target_os = "linux")]
        "UnhookWindowsHookEx" => Some(fn_addr!(user32::linux_hooks::UnhookWindowsHookEx)),
        #[cfg(target_os = "linux")]
        "CallNextHookEx" => Some(fn_addr!(user32::linux_hooks::CallNextHookEx)),
        "SendMessageW" => Some(fn_addr!(user32::SendMessageW)),
        "CallWindowProcW" => Some(fn_addr!(user32::CallWindowProcW)),
        "ClientToScreen" => Some(fn_addr!(user32::ClientToScreen)),
        "ScreenToClient" => Some(fn_addr!(user32::ScreenToClient)),
        "ValidateRect" => Some(fn_addr!(user32::ValidateRect)),
        "GetUpdateRect" => Some(fn_addr!(user32::GetUpdateRect)),
        "InvalidateRect" => Some(fn_addr!(user32::InvalidateRect)),
        "InvalidateRgn" => Some(fn_addr!(user32::InvalidateRgn)),
        "RegisterRawInputDevices" => Some(fn_addr!(user32::RegisterRawInputDevices)),
        "GetRawInputData" => Some(fn_addr!(user32::GetRawInputData)),
        "RedrawWindow" => Some(fn_addr!(user32::RedrawWindow)),
        "ProcessPrng" => Some(fn_addr!(prng::ProcessPrng)),
        #[cfg(target_os = "linux")]
        "SystemFunction036" => Some(fn_addr!(prng::SystemFunction036)),
        #[cfg(target_os = "linux")]
        "rand_s" => Some(fn_addr!(msvcrt::rand_s)),
        "GetPropW" => Some(fn_addr!(user32::GetPropW)),
        "SetPropW" => Some(fn_addr!(user32::SetPropW)),
        "RemovePropW" => Some(fn_addr!(user32::RemovePropW)),
        "LoadCursorW" => Some(fn_addr!(user32::LoadCursorW)),
        "LoadIconW" => Some(fn_addr!(user32::LoadIconW)),
        "DestroyIcon" => Some(fn_addr!(user32::DestroyIcon)),
        "GetCapture" => Some(fn_addr!(user32::GetCapture)),
        "WindowFromPoint" => Some(fn_addr!(user32::WindowFromPoint)),
        "SetCapture" => Some(fn_addr!(user32::SetCapture)),
        "ReleaseCapture" => Some(fn_addr!(user32::ReleaseCapture)),
        "TrackMouseEvent" => Some(fn_addr!(user32::TrackMouseEvent)),
        "GetCursorPos" => Some(fn_addr!(user32::GetCursorPos)),
        "SetCursorPos" => Some(fn_addr!(user32::SetCursorPos)),
        "GetClipCursor" => Some(fn_addr!(user32::GetClipCursor)),
        "ClipCursor" => Some(fn_addr!(user32::ClipCursor)),
        "ShowCursor" => Some(fn_addr!(user32::ShowCursor)),
        "SetCursor" => Some(fn_addr!(user32::SetCursor)),
        "GetKeyState" => Some(fn_addr!(user32::GetKeyState)),
        "GetAsyncKeyState" => Some(fn_addr!(user32::GetAsyncKeyState)),
        #[cfg(target_os = "linux")]
        "SetKeyboardState" => Some(fn_addr!(user32::linux_keyboard::SetKeyboardState)),
        #[cfg(target_os = "linux")]
        "ToAsciiEx" => Some(fn_addr!(user32::linux_keyboard::ToAsciiEx)),
        "GetKeyboardState" => Some(fn_addr!(user32::GetKeyboardState)),
        "GetKeyboardLayout" => Some(fn_addr!(user32::GetKeyboardLayout)),
        "MapVirtualKeyW" => Some(fn_addr!(user32::MapVirtualKeyW)),
        "MapVirtualKeyExW" => Some(fn_addr!(user32::MapVirtualKeyExW)),
        "ToUnicodeEx" => Some(fn_addr!(user32::ToUnicodeEx)),

        // --- ntdll file I/O -------------------------------------------------
        "NtCreateNamedPipeFile" => Some(fn_addr!(ntdll::NtCreateNamedPipeFile)),
        "NtOpenFile" => Some(fn_addr!(ntdll::NtOpenFile)),
        "NtWriteFile" => Some(fn_addr!(ntdll::NtWriteFile)),
        "NtReadFile" => Some(fn_addr!(ntdll::NtReadFile)),
        "RtlGetVersion" => Some(fn_addr!(ntdll::RtlGetVersion)),
        #[cfg(target_os = "linux")]
        "RtlGetDeviceFamilyInfoEnum" => Some(fn_addr!(ntdll::RtlGetDeviceFamilyInfoEnum)),
        "RtlNtStatusToDosError" => Some(fn_addr!(ntdll::RtlNtStatusToDosError)),
        "RtlGetThreadErrorMode" => Some(fn_addr!(ntdll::RtlGetThreadErrorMode)),
        "RtlSetThreadErrorMode" => Some(fn_addr!(ntdll::RtlSetThreadErrorMode)),
        #[cfg(target_os = "linux")]
        "NtDeviceIoControlFile" => Some(fn_addr!(ntdll::NtDeviceIoControlFile)),
        #[cfg(target_os = "linux")]
        "GetSecurityInfo" => Some(fn_addr!(advapi32::GetSecurityInfo)),
        #[cfg(target_os = "linux")]
        "GetNamedSecurityInfoW" => Some(fn_addr!(advapi32::file_security::GetNamedSecurityInfoW)),
        #[cfg(target_os = "linux")]
        "SetNamedSecurityInfoW" => Some(fn_addr!(advapi32::file_security::SetNamedSecurityInfoW)),
        #[cfg(target_os = "linux")]
        "SetSecurityInfo" => Some(fn_addr!(advapi32::SetSecurityInfo)),
        #[cfg(target_os = "linux")]
        "IsValidSecurityDescriptor" => Some(fn_addr!(advapi32::security_descriptor::IsValidSecurityDescriptor)),
        #[cfg(target_os = "linux")]
        "GetSecurityDescriptorControl" => Some(fn_addr!(advapi32::security_descriptor::GetSecurityDescriptorControl)),
        #[cfg(target_os = "linux")]
        "GetSecurityDescriptorDacl" => Some(fn_addr!(advapi32::security_descriptor::GetSecurityDescriptorDacl)),
        #[cfg(target_os = "linux")]
        "GetSecurityDescriptorSacl" => Some(fn_addr!(advapi32::security_descriptor::GetSecurityDescriptorSacl)),
        #[cfg(target_os = "linux")]
        "GetAclInformation" => Some(fn_addr!(advapi32::security_descriptor::GetAclInformation)),
        #[cfg(target_os = "linux")]
        "GetAce" => Some(fn_addr!(advapi32::security_descriptor::GetAce)),
        "NtClose" => Some(fn_addr!(ntdll::NtClose)),
        #[cfg(target_os = "linux")]
        "NtOpenProcess" => Some(fn_addr!(ntdll::NtOpenProcess)),
        "NtOpenProcessToken" => Some(fn_addr!(ntdll::NtOpenProcessToken)),
        #[cfg(target_os = "linux")]
        "NtOpenProcessTokenEx" => Some(fn_addr!(ntdll::NtOpenProcessTokenEx)),
        #[cfg(target_os = "linux")]
        "NtOpenThread" => Some(fn_addr!(ntdll::NtOpenThread)),
        "NtOpenThreadToken" => Some(fn_addr!(ntdll::NtOpenThreadToken)),
        #[cfg(target_os = "linux")]
        "NtOpenThreadTokenEx" => Some(fn_addr!(ntdll::NtOpenThreadTokenEx)),
        "NtQueryInformationToken" => Some(fn_addr!(ntdll::NtQueryInformationToken)),
        "NtQueryInformationProcess" => Some(fn_addr!(ntdll::NtQueryInformationProcess)),
        #[cfg(target_os = "linux")]
        "NtSetInformationThread" => Some(fn_addr!(ntdll::NtSetInformationThread)),
        "NtSetInformationProcess" => Some(fn_addr!(ntdll::NtSetInformationProcess)),
        #[cfg(target_os = "linux")]
        "NtFlushBuffersFile" => Some(fn_addr!(ntdll::NtFlushBuffersFile)),
        #[cfg(target_os = "linux")]
        "NtFlushBuffersFileEx" => Some(fn_addr!(ntdll::NtFlushBuffersFileEx)),
        #[cfg(target_os = "linux")]
        "NtQueryInformationFile" => Some(fn_addr!(ntdll::NtQueryInformationFile)),
        #[cfg(target_os = "linux")]
        "NtQueryAttributesFile" => Some(fn_addr!(ntdll::NtQueryAttributesFile)),
        #[cfg(target_os = "linux")]
        "NtQueryFullAttributesFile" => Some(fn_addr!(ntdll::NtQueryFullAttributesFile)),
        #[cfg(target_os = "linux")]
        "NtMapViewOfSection" => Some(fn_addr!(ntdll::NtMapViewOfSection)),
        #[cfg(target_os = "linux")]
        "NtUnmapViewOfSection" => Some(fn_addr!(ntdll::NtUnmapViewOfSection)),
        #[cfg(target_os = "linux")]
        "NtQuerySection" => Some(fn_addr!(ntdll::NtQuerySection)),
        #[cfg(target_os = "linux")]
        "NtQueryObject" => Some(fn_addr!(ntdll::NtQueryObject)),
        #[cfg(target_os = "linux")]
        "NtQueryDirectoryFile" => Some(fn_addr!(ntdll::NtQueryDirectoryFile)),
        #[cfg(target_os = "linux")]
        "NtQueryDirectoryFileEx" => Some(fn_addr!(ntdll::NtQueryDirectoryFileEx)),
        #[cfg(target_os = "linux")]
        "NtQuerySystemInformation" => Some(fn_addr!(ntdll::NtQuerySystemInformation)),
        #[cfg(target_os = "linux")]
        "NtQuerySystemInformationEx" => Some(fn_addr!(ntdll::NtQuerySystemInformationEx)),
        "NtQueryVolumeInformationFile" => Some(fn_addr!(ntdll::NtQueryVolumeInformationFile)),
        "NtSetInformationFile" => Some(fn_addr!(ntdll::NtSetInformationFile)),
        "NtFsControlFile" => Some(fn_addr!(ntdll::NtFsControlFile)),
        "NtCancelSynchronousIoFile" => Some(fn_addr!(ntdll::NtCancelSynchronousIoFile)),
        #[cfg(target_os = "linux")]
        "RtlInitializeConditionVariable" => Some(fn_addr!(sync::InitializeConditionVariable)),
        #[cfg(target_os = "linux")]
        "RtlWakeConditionVariable" => Some(fn_addr!(sync::WakeConditionVariable)),
        #[cfg(target_os = "linux")]
        "RtlWakeAllConditionVariable" => Some(fn_addr!(sync::WakeAllConditionVariable)),
        #[cfg(target_os = "linux")]
        "RtlSleepConditionVariableCS" => Some(fn_addr!(ntdll::RtlSleepConditionVariableCS)),
        #[cfg(target_os = "linux")]
        "RtlSleepConditionVariableSRW" => Some(fn_addr!(ntdll::RtlSleepConditionVariableSRW)),
        "RtlDeleteCriticalSection" => Some(fn_addr!(ntdll::RtlDeleteCriticalSection)),
        "RtlEnterCriticalSection" => Some(fn_addr!(ntdll::RtlEnterCriticalSection)),
        "RtlInitializeCriticalSection" => Some(fn_addr!(ntdll::RtlInitializeCriticalSection)),
        "RtlInitializeCriticalSectionAndSpinCount" => Some(fn_addr!(ntdll::RtlInitializeCriticalSectionAndSpinCount)),
        "RtlInitializeCriticalSectionEx" => Some(fn_addr!(ntdll::RtlInitializeCriticalSectionEx)),
        "RtlLeaveCriticalSection" => Some(fn_addr!(ntdll::RtlLeaveCriticalSection)),
        "RtlTryEnterCriticalSection" => Some(fn_addr!(ntdll::RtlTryEnterCriticalSection)),
        "RtlValidateHeap" => Some(fn_addr!(ntdll::RtlValidateHeap)),
        "RtlFreeHeap" => Some(fn_addr!(ntdll::RtlFreeHeap)),
        "RtlCreateUnicodeStringFromAsciiz" => {
            Some(fn_addr!(ntdll::RtlCreateUnicodeStringFromAsciiz))
        }
        "RtlFreeUnicodeString" => Some(fn_addr!(ntdll::RtlFreeUnicodeString)),
        "RtlDosPathNameToNtPathName_U" => Some(fn_addr!(ntdll::RtlDosPathNameToNtPathName_U)),
        "RtlDosPathNameToRelativeNtPathName_U_WithStatus" => Some(fn_addr!(
            ntdll::RtlDosPathNameToRelativeNtPathName_U_WithStatus
        )),
        "RtlReleaseRelativeName" => Some(fn_addr!(ntdll::RtlReleaseRelativeName)),
        "RtlFindLeastSignificantBit" => Some(fn_addr!(ntdll::RtlFindLeastSignificantBit)),

        // --- UCRT startup surface -----------------------------------------
        "_c_exit" => Some(fn_addr!(msvcrt::_c_exit)),
        "_initterm_e" => Some(fn_addr!(ucrt::initterm_e)),
        "_initialize_onexit_table" => Some(fn_addr!(ucrt::initialize_onexit_table)),
        "_register_onexit_function" => Some(fn_addr!(ucrt::register_onexit_function)),
        "_execute_onexit_table" => Some(fn_addr!(ucrt::execute_onexit_table)),
        "__std_type_info_destroy_list" => Some(fn_addr!(ucrt::std_type_info_destroy_list)),
        "_register_thread_local_exe_atexit_callback" => {
            Some(fn_addr!(ucrt::register_thread_local_exe_atexit_callback))
        }
        "getenv_s" => Some(fn_addr!(ucrt::getenv_s)),
        "_wgetenv" => Some(fn_addr!(ucrt::wgetenv)),
        "_wgetenv_s" => Some(fn_addr!(ucrt::wgetenv_s)),
        "_get_narrow_winmain_command_line" => Some(fn_addr!(ucrt::get_narrow_winmain_command_line)),
        "getenv" => Some(fn_addr!(ucrt::getenv)),
        "_get_initial_narrow_environment" => Some(fn_addr!(ucrt::get_initial_narrow_environment)),
        "_initialize_narrow_environment" => Some(fn_addr!(ucrt::initialize_narrow_environment)),
        "_configure_narrow_argv" => Some(fn_addr!(ucrt::configure_narrow_argv)),
        "_configure_wide_argv" => Some(fn_addr!(ucrt::configure_wide_argv)),
        "_initialize_wide_environment" => Some(fn_addr!(ucrt::initialize_wide_environment)),
        "_get_wide_winmain_command_line" => Some(fn_addr!(ucrt::get_wide_winmain_command_line)),
        "_invalid_parameter_noinfo" => Some(fn_addr!(ucrt::invalid_parameter_noinfo)),
        "__current_exception" => Some(fn_addr!(ucrt::current_exception)),
        "__current_exception_context" => Some(fn_addr!(ucrt::current_exception_context)),
        "__std_exception_copy" => Some(fn_addr!(ucrt::std_exception_copy)),
        "__std_exception_destroy" => Some(fn_addr!(ucrt::std_exception_destroy)),
        "__stdio_common_vswprintf" => Some(fn_addr!(ucrt::stdio_common_vswprintf)),
        "__stdio_common_vswprintf_s" => Some(fn_addr!(ucrt::stdio_common_vswprintf_s)),
        "__stdio_common_vsprintf_s" => Some(fn_addr!(ucrt::stdio_common_vsprintf_s)),
        "__stdio_common_vsnprintf_s" => Some(fn_addr!(ucrt::stdio_common_vsnprintf_s)),
        "__stdio_common_vsscanf" => Some(fn_addr!(ucrt::stdio_common_vsscanf)),
        "__stdio_common_vsprintf" => Some(fn_addr!(ucrt::stdio_common_vsprintf)),
        "__stdio_common_vfprintf" => Some(fn_addr!(ucrt::stdio_common_vfprintf)),
        "__stdio_common_vswscanf" => Some(fn_addr!(ucrt::stdio_common_vswscanf)),
        #[cfg(target_os = "linux")]
        "_time64" => Some(fn_addr!(ucrt::linux_time::time64)),
        #[cfg(target_os = "linux")]
        "_ftime64" => Some(fn_addr!(ucrt::linux_time::ftime64)),
        #[cfg(target_os = "linux")]
        "_localtime64" => Some(fn_addr!(ucrt::linux_time::localtime64)),
        #[cfg(target_os = "linux")]
        "_localtime64_s" => Some(fn_addr!(ucrt::linux_time::localtime64_s)),
        "__acrt_iob_func" => Some(fn_addr!(ucrt::acrt_iob_func)),
        "__pctype_func" => Some(fn_addr!(ucrt::pctype_func)),
        "___lc_locale_name_func" => Some(fn_addr!(ucrt::lc_locale_name_func)),
        "___lc_codepage_func" => Some(fn_addr!(ucrt::lc_codepage_func)),
        "_lock_locales" => Some(fn_addr!(ucrt::lock_locales)),
        "_unlock_locales" => Some(fn_addr!(ucrt::unlock_locales)),
        "_isatty" => Some(fn_addr!(msvcrt::_isatty)),
        "_get_osfhandle" => Some(fn_addr!(ucrt::get_osfhandle)),
        "_open" => Some(fn_addr!(ucrt::open_fd)),
        "_wopen" => Some(fn_addr!(ucrt::open_wide_fd)),
        "_open_osfhandle" => Some(fn_addr!(ucrt::open_osfhandle)),
        "_setmode" => Some(fn_addr!(ucrt::setmode)),
        "_dup" => Some(fn_addr!(ucrt::dup)),
        "_dup2" => Some(fn_addr!(ucrt::dup2)),
        "_read" => Some(fn_addr!(ucrt::read_fd)),
        "_write" => Some(fn_addr!(ucrt::write_fd)),
        "_close" => Some(fn_addr!(ucrt::close_fd)),
        "_tell" => Some(fn_addr!(ucrt::tell_fd)),
        "_commit" => Some(fn_addr!(ucrt::commit_fd)),
        "_eof" => Some(fn_addr!(ucrt::eof_fd)),
        "_telli64" => Some(fn_addr!(ucrt::tell_fd64)),
        "_lseek" => Some(fn_addr!(ucrt::seek_fd)),
        "_chsize" => Some(fn_addr!(ucrt::resize_fd)),
        "_chsize_s" => Some(fn_addr!(ucrt::resize_fd64)),
        "_filelength" => Some(fn_addr!(ucrt::length_fd)),
        "_filelengthi64" => Some(fn_addr!(ucrt::length_fd64)),
        "_lseeki64" => Some(fn_addr!(ucrt::seek_fd64)),
        "_pipe" => Some(fn_addr!(ucrt::pipe_fds)),
        "_wpopen" => Some(fn_addr!(ucrt::wpopen)),
        "_pclose" => Some(fn_addr!(ucrt::pclose)),
        "_getch" => Some(fn_addr!(ucrt::getch)),
        "_local_unwind" => Some(fn_addr!(ucrt::local_unwind)),
        "__intrinsic_setjmp" => Some(fn_addr!(ucrt::intrinsic_setjmp)),
        "longjmp" => Some(fn_addr!(ucrt::longjmp)),
        "_beginthreadex" => Some(fn_addr!(ucrt::beginthreadex)),
        "_endthreadex" => Some(fn_addr!(ucrt::endthreadex)),
        "atexit" | "_crt_atexit" => Some(fn_addr!(msvcrt::atexit)),
        "__p___argc" => Some(fn_addr!(ucrt::p_argc)),
        "__p___argv" => Some(fn_addr!(ucrt::p_argv)),
        "__p__commode" => Some(fn_addr!(ucrt::p_commode)),
        "__p__fmode" => Some(fn_addr!(ucrt::p_fmode)),
        "_set_new_mode" => Some(fn_addr!(ucrt::set_new_mode)),
        "_set_app_type" => Some(fn_addr!(ucrt::set_app_type)),
        "_set_fmode" => Some(fn_addr!(ucrt::set_fmode)),
        "_configthreadlocale" => Some(fn_addr!(ucrt::config_thread_locale)),
        "_seh_filter_exe" => Some(fn_addr!(ucrt::seh_filter_exe)),
        "strerror" => Some(fn_addr!(ucrt::strerror)),
        "terminate" => Some(fn_addr!(msvcrt::terminate_)),

        // diskpart msvcrt surface — heap/errno/locale/lock bookkeeping
        "malloc" => Some(fn_addr!(msvcrt::malloc)),
        "_msize" => Some(fn_addr!(msvcrt::_msize)),
        "calloc" => Some(fn_addr!(msvcrt::calloc)),
        "realloc" => Some(fn_addr!(msvcrt::realloc)),
        "free" => Some(fn_addr!(msvcrt::free)),
        "qsort" => Some(fn_addr!(msvcrt::qsort)),
        "srand" => Some(fn_addr!(msvcrt::srand)),
        "rand" => Some(fn_addr!(msvcrt::rand)),
        "_time32" => Some(fn_addr!(msvcrt::_time32)),
        "_ultoa" => Some(fn_addr!(msvcrt::_ultoa)),
        "_ultoa_s" => Some(fn_addr!(msvcrt::_ultoa_s)),
        #[cfg(target_os = "linux")]
        "fopen" => Some(fn_addr!(msvcrt::linux_stdio::fopen)),
        #[cfg(target_os = "linux")]
        "fopen_s" => Some(fn_addr!(msvcrt::linux_stdio::fopen_s)),
        #[cfg(target_os = "linux")]
        "_fsopen" => Some(fn_addr!(msvcrt::linux_stdio::fsopen)),
        #[cfg(target_os = "linux")]
        "_wfsopen" => Some(fn_addr!(msvcrt::linux_stdio::wfsopen)),
        #[cfg(target_os = "linux")]
        "fgetc" | "getc" => Some(fn_addr!(msvcrt::linux_stdio::fgetc)),
        #[cfg(target_os = "linux")]
        "fread" => Some(fn_addr!(msvcrt::linux_stdio::fread)),
        #[cfg(target_os = "linux")]
        "fwrite" => Some(fn_addr!(msvcrt::linux_stdio::fwrite)),
        #[cfg(target_os = "linux")]
        "fseek" => Some(fn_addr!(msvcrt::linux_stdio::fseek)),
        #[cfg(target_os = "linux")]
        "ftell" => Some(fn_addr!(msvcrt::linux_stdio::ftell)),
        #[cfg(target_os = "linux")]
        "_fseeki64" => Some(fn_addr!(msvcrt::linux_stdio::fseeki64)),
        #[cfg(target_os = "linux")]
        "_ftelli64" => Some(fn_addr!(msvcrt::linux_stdio::ftelli64)),
        #[cfg(target_os = "linux")]
        "fputc" => Some(fn_addr!(msvcrt::linux_stdio::fputc)),
        #[cfg(target_os = "linux")]
        "fputs" => Some(fn_addr!(msvcrt::linux_stdio::fputs)),
        #[cfg(target_os = "linux")]
        "ungetc" => Some(fn_addr!(msvcrt::linux_stdio::ungetc)),
        #[cfg(target_os = "linux")]
        "_get_stream_buffer_pointers" => Some(fn_addr!(msvcrt::linux_stdio::stream_buffer_pointers)),
        #[cfg(target_os = "linux")]
        "clearerr" => Some(fn_addr!(msvcrt::linux_stdio::clearerr)),
        #[cfg(target_os = "linux")]
        "clearerr_s" => Some(fn_addr!(msvcrt::linux_stdio::clearerr_s)),
        #[cfg(target_os = "linux")]
        "rewind" => Some(fn_addr!(msvcrt::linux_stdio::rewind)),
        "feof" => Some(fn_addr!(msvcrt::feof)),
        "ferror" => Some(fn_addr!(msvcrt::ferror)),
        "fflush" => Some(fn_addr!(msvcrt::fflush)),
        "fgets" => Some(fn_addr!(msvcrt::fgets)),
        "??3@YAXPEAX@Z" => Some(fn_addr!(msvcrt::operator_delete)),
        "abort" => Some(fn_addr!(msvcrt::abort)),
        "_errno" => Some(fn_addr!(msvcrt::_errno)),
        "setlocale" => Some(fn_addr!(msvcrt::setlocale)),
        "setvbuf" => Some(fn_addr!(msvcrt::setvbuf)),
        "_lock" => Some(fn_addr!(msvcrt::_lock)),
        "_unlock" => Some(fn_addr!(msvcrt::_unlock)),
        "_onexit" => Some(fn_addr!(msvcrt::_onexit)),
        "__dllonexit" => Some(fn_addr!(msvcrt::__dllonexit)),
        "_purecall" => Some(fn_addr!(msvcrt::_purecall)),
        "_query_new_mode" => Some(fn_addr!(ucrt::query_new_mode)),
        "_query_app_type" => Some(fn_addr!(ucrt::query_app_type)),
        "_get_fmode" => Some(fn_addr!(ucrt::get_fmode)),
        "_set_new_handler" => Some(fn_addr!(msvcrt::_set_new_handler)),
        "_query_new_handler" => Some(fn_addr!(msvcrt::_query_new_handler)),
        "_callnewh" => Some(fn_addr!(msvcrt::_callnewh)),

        // scalar conversions
        "_wtoi" => Some(fn_addr!(msvcrt::_wtoi)),
        "_wtol" => Some(fn_addr!(msvcrt::_wtol)),
        "_wtoi64" => Some(fn_addr!(msvcrt::_wtoi64)),
        "_wcstoui64" => Some(fn_addr!(msvcrt::_wcstoui64)),
        "wcstol" => Some(fn_addr!(msvcrt::wcstol)),
        "wcstoul" => Some(fn_addr!(msvcrt::wcstoul)),
        "_ltow" => Some(fn_addr!(msvcrt::_ltow)),
        "_ultow" => Some(fn_addr!(msvcrt::_ultow)),
        "_ui64tow" => Some(fn_addr!(msvcrt::_ui64tow)),

        // wchar helpers
        "_wcsicmp" => Some(fn_addr!(msvcrt::_wcsicmp)),
        "_wcsnicmp" => Some(fn_addr!(msvcrt::_wcsnicmp)),
        "_wcsupr" => Some(fn_addr!(msvcrt::_wcsupr)),
        "wcschr" => Some(fn_addr!(msvcrt::wcschr)),
        "wcsrchr" => Some(fn_addr!(msvcrt::wcsrchr)),
        "wcsstr" => Some(fn_addr!(msvcrt::wcsstr)),
        "wcspbrk" => Some(fn_addr!(msvcrt::wcspbrk)),
        "wcsspn" => Some(fn_addr!(msvcrt::wcsspn)),
        "wcscmp" => Some(fn_addr!(msvcrt::wcscmp)),
        "wcsncmp" => Some(fn_addr!(msvcrt::wcsncmp)),
        "wcsnlen" => Some(fn_addr!(msvcrt::wcsnlen)),
        "_wcslwr" => Some(fn_addr!(msvcrt::_wcslwr)),

        // ctype
        "iswalpha" => Some(fn_addr!(msvcrt::iswalpha)),
        "iswdigit" => Some(fn_addr!(msvcrt::iswdigit)),
        "iswspace" => Some(fn_addr!(msvcrt::iswspace)),
        "iswxdigit" => Some(fn_addr!(msvcrt::iswxdigit)),
        "towupper" => Some(fn_addr!(msvcrt::towupper)),
        "towlower" => Some(fn_addr!(msvcrt::towlower)),

        // formatting / scanning
        "swscanf" => Some(fn_addr!(msvcrt::swscanf)),
        "_vsnwprintf" => Some(fn_addr!(msvcrt::_vsnwprintf)),

        // FILE machinery
        "__iob_func" => Some(fn_addr!(msvcrt::__iob_func)),
        "_wfopen" => Some(fn_addr!(msvcrt::_wfopen)),
        "fclose" => Some(fn_addr!(msvcrt::fclose)),
        #[cfg(target_os = "linux")]
        "fputwc" => Some(fn_addr!(msvcrt::linux_stdio::fputwc)),
        #[cfg(target_os = "linux")]
        "fgetws" => Some(fn_addr!(msvcrt::linux_stdio::fgetws)),
        #[cfg(target_os = "linux")]
        "fputws" => Some(fn_addr!(msvcrt::linux_stdio::fputws)),
        "fgetwc" => Some(fn_addr!(msvcrt::fgetwc)),

        // C++ runtime symbols
        "??0exception@@QEAA@AEBQEBD@Z" => Some(fn_addr!(msvcrt::exception_ctor_str)),
        "??0exception@@QEAA@AEBQEBDH@Z" => Some(fn_addr!(msvcrt::exception_ctor_str_int)),
        "??0exception@@QEAA@AEBV0@@Z" => Some(fn_addr!(msvcrt::exception_ctor_copy)),
        "??1exception@@UEAA@XZ" => Some(fn_addr!(msvcrt::exception_dtor)),
        "??1type_info@@UEAA@XZ" => Some(fn_addr!(msvcrt::type_info_dtor)),
        "?what@exception@@UEBAPEBDXZ" => Some(fn_addr!(msvcrt::exception_what)),
        "__CxxFrameHandler3" => Some(fn_addr!(msvcrt::__CxxFrameHandler3)),
        "__CxxFrameHandler4" => Some(fn_addr!(msvcrt::__CxxFrameHandler4)),
        #[cfg(target_os = "linux")]
        "_CxxThrowException" => Some(fn_addr!(msvcrt::linux_eh::throw)),
        #[cfg(not(target_os = "linux"))]
        "_CxxThrowException" => Some(fn_addr!(msvcrt::_CxxThrowException)),

        // --- advapi32 ------------------------------------------------------
        "EventActivityIdControl" | "EtwEventActivityIdControl" => Some(fn_addr!(advapi32::EventActivityIdControl)),
        "EventWriteEx" | "EtwEventWriteEx" => Some(fn_addr!(advapi32::EventWriteEx)),
        "EventWriteString" | "EtwEventWriteString" => Some(fn_addr!(advapi32::EventWriteString)),
        "EventRegister" | "EtwEventRegister" => Some(fn_addr!(advapi32::EventRegister)),
        "EventSetInformation" | "EtwEventSetInformation" => Some(fn_addr!(advapi32::EventSetInformation)),
        "EventWriteTransfer" | "EtwEventWriteTransfer" => Some(fn_addr!(advapi32::EventWriteTransfer)),
        "EventWrite" | "EtwEventWrite" => Some(fn_addr!(advapi32::EventWrite)),
        "EventEnabled" | "EtwEventEnabled" => Some(fn_addr!(advapi32::EventEnabled)),
        "EventProviderEnabled" | "EtwEventProviderEnabled" => Some(fn_addr!(advapi32::EventProviderEnabled)),
        #[cfg(target_os = "linux")]
        "RegOpenKeyExA" => Some(fn_addr!(advapi32::linux_ansi::RegOpenKeyExA)),
        #[cfg(target_os = "linux")]
        "RegCreateKeyExA" => Some(fn_addr!(advapi32::linux_ansi::RegCreateKeyExA)),
        #[cfg(target_os = "linux")]
        "RegDeleteKeyA" => Some(fn_addr!(advapi32::linux_ansi::RegDeleteKeyA)),
        #[cfg(target_os = "linux")]
        "RegEnumKeyA" => Some(fn_addr!(advapi32::linux_ansi::RegEnumKeyA)),
        #[cfg(target_os = "linux")]
        "RegSetValueExA" => Some(fn_addr!(advapi32::linux_ansi::RegSetValueExA)),
        #[cfg(target_os = "linux")]
        "RegQueryValueExA" => Some(fn_addr!(advapi32::linux_ansi::RegQueryValueExA)),
        #[cfg(target_os = "linux")]
        "GetUserNameA" => Some(fn_addr!(advapi32::linux_ansi::GetUserNameA)),
        "RegOpenKeyW" => Some(fn_addr!(advapi32::RegOpenKeyW)),
        "RegOpenKeyExW" => Some(fn_addr!(advapi32::RegOpenKeyExW)),
        "RegCreateKeyW" => Some(fn_addr!(advapi32::RegCreateKeyW)),
        "RegCreateKeyExW" => Some(fn_addr!(advapi32::RegCreateKeyExW)),
        "RegSetValueExW" => Some(fn_addr!(advapi32::RegSetValueExW)),
        "RegQueryValueExW" => Some(fn_addr!(advapi32::RegQueryValueExW)),
        "RegGetValueW" => Some(fn_addr!(advapi32::RegGetValueW)),
        "RegDeleteValueW" => Some(fn_addr!(advapi32::RegDeleteValueW)),
        "RegCloseKey" => Some(fn_addr!(advapi32::RegCloseKey)),
        #[cfg(target_os = "linux")]
        "RegNotifyChangeKeyValue" => Some(fn_addr!(advapi32::RegNotifyChangeKeyValue)),
        "EventUnregister" | "EtwEventUnregister" => Some(fn_addr!(advapi32::EventUnregister)),
        "RegSetKeyValueW" => Some(fn_addr!(advapi32::RegSetKeyValueW)),
        "RegQueryInfoKeyW" => Some(fn_addr!(advapi32::RegQueryInfoKeyW)),
        "RegDeleteKeyExW" => Some(fn_addr!(advapi32::RegDeleteKeyExW)),
        "RegEnumValueW" => Some(fn_addr!(advapi32::RegEnumValueW)),
        "EncryptFileW" => Some(fn_addr!(advapi32::EncryptFileW)),
        "EncryptFileA" => Some(fn_addr!(advapi32::EncryptFileA)),
        "DecryptFileA" => Some(fn_addr!(advapi32::DecryptFileA)),
        "FileEncryptionStatusA" => Some(fn_addr!(advapi32::FileEncryptionStatusA)),
        "DecryptFileW" => Some(fn_addr!(advapi32::DecryptFileW)),
        "FileEncryptionStatusW" => Some(fn_addr!(advapi32::FileEncryptionStatusW)),
        "DuplicateEncryptionInfoFile" => Some(fn_addr!(advapi32::DuplicateEncryptionInfoFile)),
        "RegEnumKeyExW" => Some(fn_addr!(advapi32::RegEnumKeyExW)),
        "GetFileSecurityW" => Some(fn_addr!(advapi32::GetFileSecurityW)),
        #[cfg(not(target_os = "linux"))]
        "GetSecurityDescriptorOwner" => Some(fn_addr!(advapi32::GetSecurityDescriptorOwner)),
        #[cfg(target_os = "linux")]
        "GetSecurityDescriptorOwner" => Some(fn_addr!(advapi32::security_descriptor::GetSecurityDescriptorOwner)),
        #[cfg(target_os = "linux")]
        "GetSecurityDescriptorGroup" => Some(fn_addr!(advapi32::security_descriptor::GetSecurityDescriptorGroup)),
        #[cfg(target_os = "linux")]
        "IsValidAcl" => Some(fn_addr!(advapi32::security_descriptor::IsValidAcl)),
        #[cfg(target_os = "linux")]
        "InitializeAcl" => Some(fn_addr!(advapi32::security_descriptor::InitializeAcl)),
        #[cfg(target_os = "linux")]
        "AddMandatoryAce" => Some(fn_addr!(advapi32::security_descriptor::AddMandatoryAce)),
        #[cfg(target_os = "linux")]
        "InitializeSecurityDescriptor" => Some(fn_addr!(advapi32::security_descriptor::InitializeSecurityDescriptor)),
        #[cfg(target_os = "linux")]
        "SetSecurityDescriptorDacl" => Some(fn_addr!(advapi32::security_descriptor::SetSecurityDescriptorDacl)),
        #[cfg(target_os = "linux")]
        "BuildTrusteeWithSidW" => Some(fn_addr!(advapi32::security_descriptor::BuildTrusteeWithSidW)),
        #[cfg(target_os = "linux")]
        "SetEntriesInAclW" => Some(fn_addr!(advapi32::security_descriptor::SetEntriesInAclW)),
        #[cfg(target_os = "linux")]
        "IsValidSid" => Some(fn_addr!(advapi32::security_descriptor::IsValidSid)),
        #[cfg(target_os = "linux")]
        "GetLengthSid" => Some(fn_addr!(advapi32::security_descriptor::GetLengthSid)),
        #[cfg(target_os = "linux")]
        "CopySid" => Some(fn_addr!(advapi32::security_descriptor::CopySid)),
        #[cfg(target_os = "linux")]
        "EqualSid" => Some(fn_addr!(advapi32::security_descriptor::EqualSid)),
        #[cfg(target_os = "linux")]
        "SetThreadToken" => Some(fn_addr!(kernel32::linux_tokens::SetThreadToken)),
        #[cfg(target_os = "linux")]
        "OpenThreadToken" => Some(fn_addr!(kernel32::linux_tokens::OpenThreadToken)),
        "RevertToSelf" => Some(fn_addr!(advapi32::RevertToSelf)),

        // --- COM (ole) -----------------------------------------------------
        "CoInitialize" => Some(fn_addr!(ole::CoInitialize)),
        "CoInitializeEx" => Some(fn_addr!(ole::CoInitializeEx)),
        "CoUninitialize" => Some(fn_addr!(ole::CoUninitialize)),
        "RoInitialize" => Some(fn_addr!(ole::RoInitialize)),
        "RoUninitialize" => Some(fn_addr!(ole::RoUninitialize)),
        "CoInitializeSecurity" => Some(fn_addr!(ole::CoInitializeSecurity)),
        #[cfg(target_os = "linux")]
        "CoGetClassObject" => Some(fn_addr!(ole::CoGetClassObject)),
        "CoCreateInstance" => Some(fn_addr!(ole::CoCreateInstance)),
        #[cfg(target_os = "linux")]
        "CreateBindCtx" => Some(fn_addr!(ole::CreateBindCtx)),
        #[cfg(target_os = "linux")]
        "GetRunningObjectTable" => Some(fn_addr!(ole::GetRunningObjectTable)),
        #[cfg(target_os = "linux")]
        "CreateStreamOnHGlobal" => Some(fn_addr!(ole::file_stream::CreateStreamOnHGlobal)),
        #[cfg(target_os = "linux")]
        "GetHGlobalFromStream" => Some(fn_addr!(ole::file_stream::GetHGlobalFromStream)),
        #[cfg(target_os = "linux")]
        "CreateILockBytesOnHGlobal" => Some(fn_addr!(ole::file_stream::CreateILockBytesOnHGlobal)),
        #[cfg(target_os = "linux")]
        "GetHGlobalFromILockBytes" => Some(fn_addr!(ole::file_stream::GetHGlobalFromILockBytes)),
        "CoCreateGuid" => Some(fn_addr!(ole::CoCreateGuid)),
        "CoTaskMemFree" => Some(fn_addr!(ole::CoTaskMemFree)),
        #[cfg(target_os = "linux")]
        "ReleaseStgMedium" => Some(fn_addr!(ole::ReleaseStgMedium)),
        "CoTaskMemRealloc" => Some(fn_addr!(ole::CoTaskMemRealloc)),
        #[cfg(target_os = "linux")]
        "CoGetMalloc" => Some(fn_addr!(shell32::item_id::CoGetMalloc)),
        "CoTaskMemAlloc" => Some(fn_addr!(ole::CoTaskMemAlloc)),
        "CoCreateFreeThreadedMarshaler" => Some(fn_addr!(ole::CoCreateFreeThreadedMarshaler)),
        "CoWaitForMultipleHandles" => Some(fn_addr!(ole::CoWaitForMultipleHandles)),
        "SysAllocString" => Some(fn_addr!(ole::automation::SysAllocString)),
        #[cfg(target_os = "linux")]
        "SafeArrayDestroy" => Some(fn_addr!(ole::automation_array::SafeArrayDestroy)),
        #[cfg(target_os = "linux")]
        "SafeArrayCopy" => Some(fn_addr!(ole::automation_array::SafeArrayCopy)),
        #[cfg(target_os = "linux")]
        "SafeArrayGetDim" => Some(fn_addr!(ole::automation_array::SafeArrayGetDim)),
        #[cfg(target_os = "linux")]
        "SafeArrayGetUBound" => Some(fn_addr!(ole::automation_array::SafeArrayGetUBound)),
        #[cfg(target_os = "linux")]
        "SafeArrayGetLBound" => Some(fn_addr!(ole::automation_array::SafeArrayGetLBound)),
        #[cfg(target_os = "linux")]
        "SafeArrayGetElemsize" => Some(fn_addr!(ole::automation_array::SafeArrayGetElemsize)),
        #[cfg(target_os = "linux")]
        "SafeArrayLock" => Some(fn_addr!(ole::automation_array::SafeArrayLock)),
        #[cfg(target_os = "linux")]
        "SafeArrayUnlock" => Some(fn_addr!(ole::automation_array::SafeArrayUnlock)),
        #[cfg(target_os = "linux")]
        "SafeArrayAccessData" => Some(fn_addr!(ole::automation_array::SafeArrayAccessData)),
        #[cfg(target_os = "linux")]
        "SafeArrayUnaccessData" => Some(fn_addr!(ole::automation_array::SafeArrayUnaccessData)),
        #[cfg(target_os = "linux")]
        "SafeArrayPutElement" => Some(fn_addr!(ole::automation_array::SafeArrayPutElement)),
        #[cfg(target_os = "linux")]
        "SafeArrayGetElement" => Some(fn_addr!(ole::automation_array::SafeArrayGetElement)),
        #[cfg(target_os = "linux")]
        "SafeArrayPtrOfIndex" => Some(fn_addr!(ole::automation_array::SafeArrayPtrOfIndex)),
        #[cfg(target_os = "linux")]
        "SafeArrayGetVartype" => Some(fn_addr!(ole::automation_array::SafeArrayGetVartype)),
        #[cfg(target_os = "linux")]
        "SafeArrayCreateVector" => Some(fn_addr!(ole::automation_array::SafeArrayCreateVector)),
        #[cfg(target_os = "linux")]
        "SafeArrayCreate" => Some(fn_addr!(ole::automation_array::SafeArrayCreate)),
        #[cfg(target_os = "linux")]
        "VariantInit" => Some(fn_addr!(ole::automation::VariantInit)),
        #[cfg(target_os = "linux")]
        "VarBstrCmp" => Some(fn_addr!(ole::automation::VarBstrCmp)),
        #[cfg(target_os = "linux")]
        "LoadRegTypeLib" => Some(fn_addr!(ole::automation::LoadRegTypeLib)),
        "SysAllocStringLen" => Some(fn_addr!(ole::automation::SysAllocStringLen)),
        "SysFreeString" => Some(fn_addr!(ole::automation::SysFreeString)),
        "SysStringLen" => Some(fn_addr!(ole::automation::SysStringLen)),
        "VariantClear" => Some(fn_addr!(ole::automation::VariantClear)),
        "VariantCopy" => Some(fn_addr!(ole::automation::VariantCopy)),
        "SysStringByteLen" => Some(fn_addr!(ole::automation::SysStringByteLen)),
        "SysAllocStringByteLen" => Some(fn_addr!(ole::automation::SysAllocStringByteLen)),
        #[cfg(target_os = "linux")]
        "PropVariantCopy" => Some(fn_addr!(ole::property_store::PropVariantCopy)),
        "PropVariantClear" => Some(fn_addr!(ole::PropVariantClear)),
        "WindowsCreateString" => Some(fn_addr!(ole::WindowsCreateString)),
        "WindowsCreateStringReference" => Some(fn_addr!(ole::WindowsCreateStringReference)),
        "WindowsDeleteString" => Some(fn_addr!(ole::WindowsDeleteString)),
        "WindowsGetStringRawBuffer" => Some(fn_addr!(ole::WindowsGetStringRawBuffer)),
        "RoGetActivationFactory" => Some(fn_addr!(ole::RoGetActivationFactory)),
        #[cfg(target_os = "linux")]
        "RoActivateInstance" => Some(fn_addr!(ole::RoActivateInstance)),
        "SetRestrictedErrorInfo" => Some(fn_addr!(ole::SetRestrictedErrorInfo)),
        "RoGetMatchingRestrictedErrorInfo" => Some(fn_addr!(ole::RoGetMatchingRestrictedErrorInfo)),
        "DelayLoadFailureHook" => Some(fn_addr!(ole::DelayLoadFailureHook)),
        #[cfg(target_os = "linux")]
        "PSCreateMemoryPropertyStore" => Some(fn_addr!(ole::property_store::PSCreateMemoryPropertyStore)),
        #[cfg(target_os = "linux")]
        "PSGetPropertyKeyFromName" => Some(fn_addr!(ole::PSGetPropertyKeyFromName)),
        #[cfg(target_os = "linux")]
        "PSGetNameFromPropertyKey" => Some(fn_addr!(ole::PSGetNameFromPropertyKey)),
        #[cfg(target_os = "linux")]
        "PSPropertyKeyFromString" => Some(fn_addr!(ole::PSPropertyKeyFromString)),
        #[cfg(target_os = "linux")]
        "PSStringFromPropertyKey" => Some(fn_addr!(ole::PSStringFromPropertyKey)),
        #[cfg(target_os = "linux")]
        "PSFormatForDisplay" => Some(fn_addr!(ole::PSFormatForDisplay)),
        #[cfg(target_os = "linux")]
        "PSFormatForDisplayAlloc" => Some(fn_addr!(ole::PSFormatForDisplayAlloc)),
        #[cfg(target_os = "linux")]
        "PSEnumeratePropertyDescriptions" => Some(fn_addr!(ole::PSEnumeratePropertyDescriptions)),
        #[cfg(target_os = "linux")]
        "PSGetPropertySystem" => Some(fn_addr!(ole::PSGetPropertySystem)),
        #[cfg(target_os = "linux")]
        "PSGetPropertyDescription" => Some(fn_addr!(ole::PSGetPropertyDescription)),
        #[cfg(target_os = "linux")]
        "PSGetPropertyDescriptionByName" => Some(fn_addr!(ole::PSGetPropertyDescriptionByName)),
        "PSGetPropertyDescriptionListFromString" => {
            Some(fn_addr!(ole::PSGetPropertyDescriptionListFromString))
        }
        "InitPropVariantFromStringVector" => Some(fn_addr!(ole::InitPropVariantFromStringVector)),
        "PropVariantToBoolean" => Some(fn_addr!(ole::PropVariantToBoolean)),
        "PropVariantToDouble" => Some(fn_addr!(ole::PropVariantToDouble)),
        "PropVariantToDoubleWithDefault" => Some(fn_addr!(ole::PropVariantToDoubleWithDefault)),
        "PropVariantToBooleanWithDefault" => Some(fn_addr!(ole::PropVariantToBooleanWithDefault)),
        "PropVariantToInt16" => Some(fn_addr!(ole::PropVariantToInt16)),
        "PropVariantToInt32" => Some(fn_addr!(ole::PropVariantToInt32)),
        "PropVariantToInt64" => Some(fn_addr!(ole::PropVariantToInt64)),
        "PropVariantToUInt16" => Some(fn_addr!(ole::PropVariantToUInt16)),
        "PropVariantToUInt32" => Some(fn_addr!(ole::PropVariantToUInt32)),
        "PropVariantToUInt64" => Some(fn_addr!(ole::PropVariantToUInt64)),
        "PropVariantToInt16WithDefault" => Some(fn_addr!(ole::PropVariantToInt16WithDefault)),
        "PropVariantToInt32WithDefault" => Some(fn_addr!(ole::PropVariantToInt32WithDefault)),
        "PropVariantToInt64WithDefault" => Some(fn_addr!(ole::PropVariantToInt64WithDefault)),
        "PropVariantToUInt16WithDefault" => Some(fn_addr!(ole::PropVariantToUInt16WithDefault)),
        "PropVariantToUInt32WithDefault" => Some(fn_addr!(ole::PropVariantToUInt32WithDefault)),
        "PropVariantToUInt64WithDefault" => Some(fn_addr!(ole::PropVariantToUInt64WithDefault)),
        "PropVariantToString" => Some(fn_addr!(ole::PropVariantToString)),
        "InitPropVariantFromFileTime" => Some(fn_addr!(ole::InitPropVariantFromFileTime)),
        "InitPropVariantFromFileTimeVector" => Some(fn_addr!(ole::InitPropVariantFromFileTimeVector)),
        "PropVariantGetFileTimeElem" => Some(fn_addr!(ole::PropVariantGetFileTimeElem)),
        "PropVariantToFileTimeVector" => Some(fn_addr!(ole::PropVariantToFileTimeVector)),
        "PropVariantToFileTimeVectorAlloc" => Some(fn_addr!(ole::PropVariantToFileTimeVectorAlloc)),
        "PropVariantGetElementCount" => Some(fn_addr!(ole::PropVariantGetElementCount)),
        "VariantGetElementCount" => Some(fn_addr!(ole::VariantGetElementCount)),
        "InitVariantFromFileTime" => Some(fn_addr!(ole::InitVariantFromFileTime)),
        "PropVariantToStringWithDefault" => Some(fn_addr!(ole::PropVariantToStringWithDefault)),
        "VariantToStringWithDefault" => Some(fn_addr!(ole::VariantToStringWithDefault)),
        "PropVariantToGUID" => Some(fn_addr!(ole::PropVariantToGUID)),
        "InitPropVariantFromCLSID" => Some(fn_addr!(ole::InitPropVariantFromCLSID)),
        "InitPropVariantFromGUIDAsString" => Some(fn_addr!(ole::InitPropVariantFromGUIDAsString)),
        "InitPropVariantFromGUIDAsBuffer" => Some(fn_addr!(ole::InitPropVariantFromGUIDAsBuffer)),
        "InitPropVariantFromBuffer" => Some(fn_addr!(ole::InitPropVariantFromBuffer)),
        #[cfg(target_os = "linux")]
        "InitVariantFromBuffer" => Some(fn_addr!(ole::automation_array::InitVariantFromBuffer)),
        "PropVariantToBuffer" => Some(fn_addr!(ole::PropVariantToBuffer)),
        "VariantToBuffer" => Some(fn_addr!(ole::VariantToBuffer)),
        "InitVariantFromGUIDAsString" => Some(fn_addr!(ole::InitVariantFromGUIDAsString)),
        "VariantToGUID" => Some(fn_addr!(ole::VariantToGUID)),
        #[cfg(target_os = "linux")]
        "PropVariantToFileTime" => Some(fn_addr!(ole::PropVariantToFileTime)),
        "PropVariantToStringAlloc" => Some(fn_addr!(ole::PropVariantToStringAlloc)),
        "PropVariantToStringVectorAlloc" => Some(fn_addr!(ole::PropVariantToStringVectorAlloc)),
        "OpenPrinterW" => Some(fn_addr!(ole::OpenPrinterW)),
        "GetPrinterDriverW" => Some(fn_addr!(ole::GetPrinterDriverW)),
        "ClosePrinter" => Some(fn_addr!(ole::ClosePrinter)),
        "FindMimeFromData" => Some(fn_addr!(ole::FindMimeFromData)),
        #[cfg(target_os = "linux")]
        "CLSIDFromProgID" => Some(fn_addr!(ole::CLSIDFromProgID)),
        #[cfg(target_os = "linux")]
        "CLSIDFromString" => Some(fn_addr!(ole::CLSIDFromString)),
        "IIDFromString" => Some(fn_addr!(ole::IIDFromString)),
        "StringFromCLSID" | "StringFromIID" => Some(fn_addr!(ole::StringFromCLSID)),
        "StringFromGUID2" => Some(fn_addr!(ole::StringFromGUID2)),

        // --- RPCRT4 ---------------------------------------------------------
        "UuidCreate" => Some(fn_addr!(rpcrt::UuidCreate)),
        "UuidFromStringW" => Some(fn_addr!(rpcrt::UuidFromStringW)),
        "UuidToStringW" => Some(fn_addr!(rpcrt::UuidToStringW)),
        "RpcStringFreeW" => Some(fn_addr!(rpcrt::RpcStringFreeW)),

        // --- version ---------------------------------------------------------
        "GetFileVersionInfoExW" => Some(fn_addr!(version::GetFileVersionInfoExW)),
        "GetFileVersionInfoSizeW" => Some(fn_addr!(version::GetFileVersionInfoSizeW)),
        "GetFileVersionInfoSizeExW" => Some(fn_addr!(version::GetFileVersionInfoSizeExW)),
        "VerQueryValueW" => Some(fn_addr!(version::VerQueryValueW)),

        // --- shell32 -------------------------------------------------------
        "CommandLineToArgvW" => Some(fn_addr!(shell32::CommandLineToArgvW)),
        "ShellExecuteW" => Some(fn_addr!(shell32::ShellExecuteW)),
        "ShellExecuteExW" => Some(fn_addr!(shell32::ShellExecuteExW)),
        "DragAcceptFiles" => Some(fn_addr!(shell32::DragAcceptFiles)),
        #[cfg(target_os = "linux")]
        "SHGetFolderPathA" => Some(fn_addr!(shell32::SHGetFolderPathA)),
        "ColorRGBToHLS" => Some(fn_addr!(shell32::ColorRGBToHLS)),
        "ColorHLSToRGB" => Some(fn_addr!(shell32::ColorHLSToRGB)),
        "SHGetFolderPathW" => Some(fn_addr!(shell32::SHGetFolderPathW)),
        #[cfg(target_os = "linux")]
        "SHGetSpecialFolderLocation" => Some(fn_addr!(shell32::item_id::SHGetSpecialFolderLocation)),
        #[cfg(target_os = "linux")]
        "SHGetNameFromIDList" => Some(fn_addr!(shell32::item_id::SHGetNameFromIDList)),
        #[cfg(target_os = "linux")]
        "SHGetPathFromIDListA" => Some(fn_addr!(shell32::item_id::SHGetPathFromIDListA)),
        #[cfg(target_os = "linux")]
        "SHGetPathFromIDListEx" => Some(fn_addr!(shell32::item_id::SHGetPathFromIDListEx)),
        #[cfg(target_os = "linux")]
        "SHGetPathFromIDListW" => Some(fn_addr!(shell32::item_id::SHGetPathFromIDListW)),
        #[cfg(target_os = "linux")]
        "SHGetMalloc" => Some(fn_addr!(shell32::item_id::SHGetMalloc)),
        #[cfg(target_os = "linux")]
        "SHBindToParent" => Some(fn_addr!(shell32::folder::SHBindToParent)),
        #[cfg(target_os = "linux")]
        "SHBindToFolderIDListParent" => Some(fn_addr!(shell32::folder::SHBindToFolderIDListParent)),
        #[cfg(target_os = "linux")]
        "SHGetDesktopFolder" => Some(fn_addr!(shell32::folder::SHGetDesktopFolder)),
        "SHGetKnownFolderPath" => Some(fn_addr!(shell32::SHGetKnownFolderPath)),
        #[cfg(target_os = "linux")]
        "SHGetKnownFolderIDList" => Some(fn_addr!(shell32::SHGetKnownFolderIDList)),
        #[cfg(target_os = "linux")]
        "SHCreateItemInKnownFolder" => Some(fn_addr!(ole::file_dialog::SHCreateItemInKnownFolder)),
        #[cfg(target_os = "linux")]
        "SetCurrentProcessExplicitAppUserModelID" => Some(fn_addr!(shell32::SetCurrentProcessExplicitAppUserModelID)),
        #[cfg(target_os = "linux")]
        "GetCurrentProcessExplicitAppUserModelID" => Some(fn_addr!(shell32::GetCurrentProcessExplicitAppUserModelID)),
        #[cfg(target_os = "linux")]
        "SHCreateItemFromIDList" => Some(fn_addr!(ole::file_dialog::SHCreateItemFromIDList)),
        #[cfg(target_os = "linux")]
        "SHGetIDListFromObject" => Some(fn_addr!(ole::file_dialog::SHGetIDListFromObject)),
        #[cfg(target_os = "linux")]
        "SHGetItemFromDataObject" => Some(fn_addr!(ole::file_dialog::SHGetItemFromDataObject)),
        #[cfg(target_os = "linux")]
        "SHCreateItemFromRelativeName" => Some(fn_addr!(ole::file_dialog::SHCreateItemFromRelativeName)),
        #[cfg(target_os = "linux")]
        "SHCreateShellItemArrayFromIDLists" => {
            Some(fn_addr!(ole::file_dialog::SHCreateShellItemArrayFromIDLists))
        }
        #[cfg(target_os = "linux")]
        "SHCreateShellItemArrayFromShellItem" => {
            Some(fn_addr!(ole::file_dialog::SHCreateShellItemArrayFromShellItem))
        }
        #[cfg(target_os = "linux")]
        "SHCreateShellItemArrayFromDataObject" => {
            Some(fn_addr!(ole::file_dialog::SHCreateShellItemArrayFromDataObject))
        }
        #[cfg(target_os = "linux")]
        "SHGetPropertyStoreFromParsingName" => Some(fn_addr!(ole::property_store::SHGetPropertyStoreFromParsingName)),
        "SHCreateItemFromParsingName" => Some(fn_addr!(shell32::SHCreateItemFromParsingName)),
        "ShellAboutW" => Some(fn_addr!(shell32::ShellAboutW)),
        "DragQueryFileA" => Some(fn_addr!(shell32::DragQueryFileA)),
        "DragQueryFileW" => Some(fn_addr!(shell32::DragQueryFileW)),
        "DragQueryPoint" => Some(fn_addr!(shell32::DragQueryPoint)),
        "DragFinish" => Some(fn_addr!(shell32::DragFinish)),
        "SHAddToRecentDocs" => Some(fn_addr!(shell32::SHAddToRecentDocs)),
        "BrandingFormatString" => Some(fn_addr!(shell32::BrandingFormatString)),
        "DoSHChangeNotify" => Some(fn_addr!(shell32::DoSHChangeNotify)),
        "ShellExecuteWorker" => Some(fn_addr!(shell32::ShellExecuteWorker)),
        "GetVDMCurrentDirectoriesStub" => Some(fn_addr!(shell32::GetVDMCurrentDirectoriesStub)),
        "MessageBeepStub" => Some(fn_addr!(shell32::MessageBeepStub)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetCancelConnection2W" | "WNetCancelConnection2WStub" => Some(fn_addr!(shell32::WNetCancelConnection2W)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetAddConnection2W" | "WNetAddConnection2WStub" => Some(fn_addr!(shell32::WNetAddConnection2W)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetConnectionW" | "WNetGetConnectionWStub" => Some(fn_addr!(shell32::WNetGetConnectionW)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetConnectionA" => Some(fn_addr!(shell32::WNetGetConnectionA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetUserA" => Some(fn_addr!(shell32::WNetGetUserA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetUserW" => Some(fn_addr!(shell32::WNetGetUserW)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetProviderNameA" => Some(fn_addr!(shell32::WNetGetProviderNameA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetProviderNameW" => Some(fn_addr!(shell32::WNetGetProviderNameW)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetNetworkInformationA" => Some(fn_addr!(shell32::WNetGetNetworkInformationA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetNetworkInformationW" => Some(fn_addr!(shell32::WNetGetNetworkInformationW)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetUniversalNameA" => Some(fn_addr!(shell32::WNetGetUniversalNameA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetGetUniversalNameW" => Some(fn_addr!(shell32::WNetGetUniversalNameW)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetAddConnection2A" => Some(fn_addr!(shell32::WNetAddConnection2A)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetCancelConnection2A" => Some(fn_addr!(shell32::WNetCancelConnection2A)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetAddConnectionA" => Some(fn_addr!(shell32::WNetAddConnectionA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetAddConnectionW" => Some(fn_addr!(shell32::WNetAddConnectionW)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetCancelConnectionA" => Some(fn_addr!(shell32::WNetCancelConnectionA)),
        #[cfg(any(target_os = "linux", windows))]
        "WNetCancelConnectionW" => Some(fn_addr!(shell32::WNetCancelConnectionW)),
        #[cfg(any(target_os = "linux", windows))]
        "LookupAccountSidW" | "LookupAccountSidWStub" => Some(fn_addr!(advapi32::LookupAccountSidW)),
        #[cfg(any(target_os = "linux", windows))]
        "LookupAccountSidA" => Some(fn_addr!(advapi32::LookupAccountSidA)),
        #[cfg(any(target_os = "linux", windows))]
        "LookupAccountNameA" => Some(fn_addr!(advapi32::LookupAccountNameA)),
        #[cfg(any(target_os = "linux", windows))]
        "LookupAccountNameW" => Some(fn_addr!(advapi32::LookupAccountNameW)),
        #[cfg(target_os = "linux")]
        "LookupAccountSidLocalA" => Some(fn_addr!(advapi32::LookupAccountSidLocalA)),
        #[cfg(target_os = "linux")]
        "LookupAccountSidLocalW" => Some(fn_addr!(advapi32::LookupAccountSidLocalW)),
        #[cfg(not(any(target_os = "linux", windows)))]
        "LookupAccountSidWStub" => Some(fn_addr!(shell32::LookupAccountSidWStub)),
        #[cfg(any(target_os = "linux", windows))]
        "FindFirstStreamWStub" => Some(fn_addr!(storage::FindFirstStreamW)),
        #[cfg(any(target_os = "linux", windows))]
        "FindNextStreamWStub" => Some(fn_addr!(storage::FindNextStreamW)),
        #[cfg(not(any(target_os = "linux", windows)))]
        "FindFirstStreamWStub" => Some(fn_addr!(shell32::FindFirstStreamWStub)),
        #[cfg(not(any(target_os = "linux", windows)))]
        "FindNextStreamWStub" => Some(fn_addr!(shell32::FindNextStreamWStub)),
        "SaferWorker" => Some(fn_addr!(shell32::SaferWorker)),
        "CmdBatNotificationStub" => Some(fn_addr!(shell32::CmdBatNotificationStub)),

        _ => None,
    }
}

/// Resolve a *data* import (pointer export) to a host address holding the value.
pub fn resolve_data(dll: &str, name: &str) -> Option<usize> {
    match name {
        // NOTE: these must CALL the accessors — the slot receives the
        // data pointer they return, not the address of the accessor itself
        // (a fn_addr! here would point the guest's store into our .text).
        "_iob" if dll.eq_ignore_ascii_case("msvcrt.dll") => Some(msvcrt::__iob_func()),
        "_commode" => Some(msvcrt::_commode()),
        "_fmode" => Some(msvcrt::_fmode()),
        "_acmdln" => Some(msvcrt::_acmdln_ptr()),
        "_wcmdln" => Some(msvcrt::_wcmdln_ptr(dll)),
        _ => None,
    }
}

/// Resolve a bare ordinal import (`dll!#ordinal`) to a host function address.
pub fn resolve_ordinal(dll: &str, ordinal: u16) -> Option<usize> {
    let lower = dll.to_ascii_lowercase();
    let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
    match (stem, ordinal) {
        #[cfg(target_os = "linux")]
        ("shlwapi", 1) => Some(fn_addr!(storage::ParseURLA)),
        ("shlwapi", 2) => Some(fn_addr!(storage::ParseURLW)),
        #[cfg(target_os = "linux")]
        ("shlwapi", 12) => Some(fn_addr!(ole::file_stream::SHCreateMemStream)),
        #[cfg(target_os = "linux")]
        ("shlwapi", 184) => Some(fn_addr!(ole::file_stream::IStream_Read)),
        #[cfg(target_os = "linux")]
        ("shlwapi", 212) => Some(fn_addr!(ole::file_stream::IStream_Write)),
        #[cfg(target_os = "linux")]
        ("shlwapi", 213) => Some(fn_addr!(ole::file_stream::IStream_Reset)),
        #[cfg(target_os = "linux")]
        ("shlwapi", 214) => Some(fn_addr!(ole::file_stream::IStream_Size)),
        #[cfg(target_os = "linux")]
        ("shell32", 16) => Some(fn_addr!(shell32::item_id::ILFindLastID)),
        #[cfg(target_os = "linux")]
        ("shell32", 17) => Some(fn_addr!(shell32::item_id::ILRemoveLastID)),
        #[cfg(target_os = "linux")]
        ("shell32", 18) => Some(fn_addr!(shell32::item_id::ILClone)),
        #[cfg(target_os = "linux")]
        ("shell32", 19) => Some(fn_addr!(shell32::item_id::ILCloneFirst)),
        #[cfg(target_os = "linux")]
        ("shell32", 25) => Some(fn_addr!(shell32::item_id::ILCombine)),
        #[cfg(target_os = "linux")]
        ("shell32", 21) => Some(fn_addr!(shell32::ILIsEqual)),
        #[cfg(target_os = "linux")]
        ("shell32", 23) => Some(fn_addr!(shell32::ILIsParent)),
        #[cfg(target_os = "linux")]
        ("shell32", 24) => Some(fn_addr!(shell32::ILFindChild)),
        #[cfg(target_os = "linux")]
        ("shell32", 152) => Some(fn_addr!(shell32::ILGetSize)),
        #[cfg(target_os = "linux")]
        ("shell32", 26) => Some(fn_addr!(ole::file_stream::ILLoadFromStream)),
        #[cfg(target_os = "linux")]
        ("shell32", 27) => Some(fn_addr!(ole::file_stream::ILSaveToStream)),
        #[cfg(target_os = "linux")]
        ("shell32", 28) => Some(fn_addr!(shell32::item_id::SHILCreateFromPath)),
        #[cfg(target_os = "linux")]
        ("shell32", 157) => Some(fn_addr!(shell32::item_id::ILCreateFromPathW)),
        #[cfg(target_os = "linux")]
        ("shell32", 189) => Some(fn_addr!(shell32::item_id::ILCreateFromPathA)),
        #[cfg(target_os = "linux")]
        ("shell32", 190) => Some(fn_addr!(shell32::item_id::ILCreateFromPathW)),
        #[cfg(target_os = "linux")]
        ("shell32", 153) => Some(fn_addr!(shell32::item_id::ILGetNext)),
        #[cfg(target_os = "linux")]
        ("shell32", 155) => Some(fn_addr!(ole::CoTaskMemFree)),
        #[cfg(target_os = "linux")]
        ("ws2_32" | "wsock32", ordinal) => winsock::resolve_ordinal(ordinal),
        ("oleaut32", 2) => Some(fn_addr!(ole::automation::SysAllocString)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 16) => Some(fn_addr!(ole::automation_array::SafeArrayDestroy)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 17) => Some(fn_addr!(ole::automation_array::SafeArrayGetDim)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 19) => Some(fn_addr!(ole::automation_array::SafeArrayGetUBound)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 20) => Some(fn_addr!(ole::automation_array::SafeArrayGetLBound)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 18) => Some(fn_addr!(ole::automation_array::SafeArrayGetElemsize)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 21) => Some(fn_addr!(ole::automation_array::SafeArrayLock)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 22) => Some(fn_addr!(ole::automation_array::SafeArrayUnlock)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 23) => Some(fn_addr!(ole::automation_array::SafeArrayAccessData)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 24) => Some(fn_addr!(ole::automation_array::SafeArrayUnaccessData)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 26) => Some(fn_addr!(ole::automation_array::SafeArrayPutElement)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 25) => Some(fn_addr!(ole::automation_array::SafeArrayGetElement)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 27) => Some(fn_addr!(ole::automation_array::SafeArrayCopy)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 148) => Some(fn_addr!(ole::automation_array::SafeArrayPtrOfIndex)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 77) => Some(fn_addr!(ole::automation_array::SafeArrayGetVartype)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 411) => Some(fn_addr!(ole::automation_array::SafeArrayCreateVector)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 15) => Some(fn_addr!(ole::automation_array::SafeArrayCreate)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 8) => Some(fn_addr!(ole::automation::VariantInit)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 314) => Some(fn_addr!(ole::automation::VarBstrCmp)),
        ("oleaut32", 4) => Some(fn_addr!(ole::automation::SysAllocStringLen)),
        ("oleaut32", 6) => Some(fn_addr!(ole::automation::SysFreeString)),
        ("oleaut32", 7) => Some(fn_addr!(ole::automation::SysStringLen)),
        ("oleaut32", 9) => Some(fn_addr!(ole::automation::VariantClear)),
        ("oleaut32", 10) => Some(fn_addr!(ole::automation::VariantCopy)),
        ("oleaut32", 149) => Some(fn_addr!(ole::automation::SysStringByteLen)),
        ("oleaut32", 150) => Some(fn_addr!(ole::automation::SysAllocStringByteLen)),
        #[cfg(target_os = "linux")]
        ("oleaut32", 162) => Some(fn_addr!(ole::automation::LoadRegTypeLib)),
        #[cfg(target_os = "linux")]
        ("comctl32", 17) => Some(fn_addr!(user32::InitCommonControls)),
        ("comctl32", 345) => Some(fn_addr!(user32::ComctlTaskDialogIndirect)),
        ("comctl32", 380) => Some(fn_addr!(user32::ComctlLoadIconMetric)),
        ("comctl32", 381) => Some(fn_addr!(user32::ComctlLoadIconWithScaleDown)),
        #[cfg(target_os = "linux")]
        ("comctl32", 411) => Some(fn_addr!(user32::linux_subclass::GetWindowSubclass)),
        #[cfg(target_os = "linux")]
        ("comctl32", 412) => Some(fn_addr!(user32::linux_subclass::RemoveWindowSubclass)),
        ("comctl32", 410) => Some(fn_addr!(user32::ComctlSetWindowSubclass)),
        ("comctl32", 413) => Some(fn_addr!(user32::ComctlDefSubclassProc)),
        ("api-ms-win-shcore-path-l1-1-0" | "shcore", 170) => Some(fn_addr!(storage::PathIsNetworkPathW)),
        ("wldp", 2 | 10) => Some(fn_addr!(shell32::WldpStub)),
        _ => None,
    }
}

fn resolve_named_import(dll: &str, name: &str) -> Option<usize> {
    #[cfg(target_os = "linux")]
    if let Some(address) = kernel32::resolve_main_export_for_import(dll, name) {
        return Some(address);
    }
    #[cfg(target_os = "linux")]
    if dll.eq_ignore_ascii_case("ws2_32.dll") || dll.eq_ignore_ascii_case("wsock32.dll") {
        return winsock::resolve(name);
    }
    #[cfg(target_os = "linux")]
    if dll.eq_ignore_ascii_case("opengl32.dll") {
        return opengl::resolve(name);
    }
    #[cfg(target_os = "linux")]
    if dll.eq_ignore_ascii_case("ntdll.dll") {
        if let Some(address) = kernel32::builtin_ntdll_export(name) {
            return Some(address);
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(address) = ole::resolve_propsys_export(dll, name) {
        return Some(address);
    }
    resolve_function(name).or_else(|| resolve_data(dll, name))
}

/// Report whether a symbol is currently resolvable for an import from `dll`.
///
/// Runners use this after `bind_image` to decide which IAT slots need
/// diagnostic trap stubs. Keep it aligned with the binder: in particular,
/// ordinal imports and already-loaded guest DLL exports are real resolutions,
/// not trap candidates.
pub fn is_import_resolved(dll: &str, symbol: &Symbol) -> bool {
    match symbol {
        Symbol::Name { name, .. } => resolve_named_import(dll, name)
            .or_else(|| {
                let module = kernel32::find_loaded_guest_dll(dll)?;
                kernel32::resolve_guest_dll_export_by_name(module, name)
            })
            .is_some(),
        Symbol::Ordinal(ordinal) => resolve_ordinal(dll, *ordinal)
            .or_else(|| {
                let module = kernel32::find_loaded_guest_dll(dll)?;
                kernel32::resolve_guest_dll_export_by_ordinal(module, *ordinal as u32)
            })
            .is_some(),
    }
}

/// Bind every static import of `img`, writing each resolved host address into
/// the mapping through `put(rva, value)`.
///
/// `iat_rva` from the PE crate identifies each library's slot array; slot *i*
/// is `iat_rva + 8*i` for PE32+ (4 bytes on PE32, which phase 1 does not execute).
pub fn bind_image(img: &Image<'_>, mut put: impl FnMut(u32, u64)) -> BindStatus {
    let mut status = BindStatus::default();
    for lib in img.imports() {
        #[cfg(target_os = "linux")]
        kernel32::register_translated_import(&lib.dll_name);
        for (i, symbol) in lib.imports.iter().enumerate() {
            let addr = match symbol {
                Symbol::Name { name, .. } => resolve_named_import(&lib.dll_name, name)
                    .or_else(|| {
                        let dll_mod = kernel32::load_guest_dll_for_import(&lib.dll_name)?;
                        kernel32::resolve_guest_dll_export_by_name(dll_mod, name)
                    }),
                Symbol::Ordinal(ord) => resolve_ordinal(&lib.dll_name, *ord).or_else(|| {
                    let dll_mod = kernel32::load_guest_dll_for_import(&lib.dll_name)?;
                    kernel32::resolve_guest_dll_export_by_ordinal(dll_mod, *ord as u32)
                }),
            };
            match addr {
                Some(addr) => {
                    status.bound += 1;
                    let slot = lib.iat_rva + (i as u32) * 8; // PE32+ slot stride
                    put(slot, addr as u64);
                }
                None => {
                    let label = match symbol {
                        Symbol::Name { name, .. } => name.clone(),
                        Symbol::Ordinal(ord) => format!("#{ord}"),
                    };
                    status.missed.push((lib.dll_name.clone(), label));
                    #[cfg(target_os = "linux")]
                    status.missed_slots.push(lib.iat_rva + (i as u32) * 8);
                }
            }
        }
    }
    status
}

/// Pre-bind every delay-load import (`.didat` `pIAT` slots) of `img`, writing
/// resolved host addresses through `put(rva, value)`.
pub fn bind_delay_imports(img: &Image<'_>, mut put: impl FnMut(u32, u64)) -> BindStatus {
    let mut status = BindStatus::default();
    for lib in img.delay_imports() {
        for (i, symbol) in lib.imports.iter().enumerate() {
            let addr = match symbol {
                Symbol::Name { name, .. } => resolve_named_import(&lib.dll_name, name)
                    .or_else(|| {
                        let dll_mod = kernel32::load_guest_dll_for_import(&lib.dll_name)?;
                        kernel32::resolve_guest_dll_export_by_name(dll_mod, name)
                    }),
                Symbol::Ordinal(ord) => resolve_ordinal(&lib.dll_name, *ord).or_else(|| {
                    let dll_mod = kernel32::load_guest_dll_for_import(&lib.dll_name)?;
                    kernel32::resolve_guest_dll_export_by_ordinal(dll_mod, *ord as u32)
                }),
            };
            match addr {
                Some(addr) => {
                    status.bound += 1;
                    let slot = lib.iat_rva + (i as u32) * 8;
                    put(slot, addr as u64);
                }
                None => {
                    let label = match symbol {
                        Symbol::Name { name, .. } => name.clone(),
                        Symbol::Ordinal(ord) => format!("#{ord}"),
                    };
                    status.missed.push((lib.dll_name.clone(), label));
                    #[cfg(target_os = "linux")]
                    status.missed_slots.push(lib.iat_rva + (i as u32) * 8);
                }
            }
        }
    }
    status
}
